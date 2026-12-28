/* gcm.c - the GCM format plugin, version 1 (vgplugin.h): a Nintendo GameCube disc image (.gcm, or the same bytes as
 * .iso), its file system listed. It is a listed-only format: every file is one range of the image, so list gives
 * VG_IN_CONTAINER extents and there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (big-endian). The disc header, boot.bin, is the first 0x440 bytes: the game code at 0, the GameCube magic
 * 0xC2339F3D at 0x1C, the main executable's (DOL) offset at 0x420, the file system table's (FST) offset and size at
 * 0x424 and 0x428. bi2.bin follows (0x2000 bytes at 0x440), then the apploader at 0x2440 (a 0x20-byte header whose
 * words at 0x14 and 0x18 are its code's and its trailer's sizes). A DOL is a 0x100-byte header of 7 text and 11 data
 * sections (their file offsets at 0x00, sizes at 0x90); its bytes end where its last section ends. The FST is entries of
 * 12 bytes, then the names (NUL-terminated): an entry is a flag byte (0 file, 1 folder), the 24-bit offset of its name,
 * then for a file its byte offset on the disc and its size, for a folder its parent's index and the index just past
 * its last descendant. Entry 0 is the root folder, its last word the number of entries.
 *
 * MEMBERS, as Dolphin extracts a disc: "sys/boot.bin", "sys/bi2.bin", "sys/apploader.img", "sys/main.dol",
 * "sys/fst.bin", and each FST file as "files/" and its path. Names go through arcnames.h's rules (UTF-8 when they are,
 * else Windows-1252; a Japanese disc's Shift-JIS names thus read as Windows-1252, the same bytes always the same path;
 * duplicates take "~2"). The bytes between the members (the padding Nintendo's mastering left) belong to no member.
 *
 * Hostile input: an FST of at most 64 MiB and 4 M entries; a folder's range must lie within its parent's and past
 * itself (so the walk ends), every name within the name table, every file and system part within the image (a part
 * running past it is refused, not cut: an image cut short should not list as though it were whole).
 *
 * WIIPART, version 1, reads a Wii partition's DECRYPTED data (no hashes: 0x7C00 bytes a sector, as RVZ keeps it and the RVZ
 * plugin lists it as "partition NN.bin") the same way: the same header, bi2, apploader, DOL and FST, but with the Wii's
 * magic 0x5D1C9EA3 at 0x18 and every offset the header and the FST give (the DOL's, the FST's and its size, each file's)
 * in 4-byte units. Its members are named as GCM's.
 *
 * GCM, VERSION 2 (coded; record layout 1). The same disc, its padding made again. Nintendo's mastering fills every stretch
 * of a GameCube disc no file uses with pseudo-random bytes made from the disc's ID, its disc number and the place
 * (gcjunk.h): 284 MB of Super Mario Sunshine's 1.46 GB, 373 MB of The Wind Waker's. Version 1 lists the files and leaves
 * that noise to whatever stores the image's other bytes; version 2 keeps a few bytes of record instead.
 *   CONTENT: every byte of the image that a member covers (the members' ranges merged where they touch or overlap: two
 *   FST files of the same bytes share them), in image order, back to back. Its members are version 1's, of the same
 *   paths and sizes, as ranges of the content (VG_IN_CONTENT).
 *   RECORD: every stretch between the merged ranges (a GAP) is cut into runs: PADDING (the bytes the generator makes
 *   for the ID and disc number of the image's own header, bytes 0-3 and 6), ZEROS, and RAW bytes (kept). A run of
 *   padding or zeros starts where at least 32 such bytes follow (or they run to the gap's end); anything else is raw,
 *   one byte at a time, until such a run starts. Decode refuses an image with more than 256 MiB of raw bytes.
 *   RECORD LAYOUT 1: the raw bytes back to back in image order, then the INDEX (varints: the image's size, the
 *   content's size, the raw bytes' size, the ID as a 32-bit big-endian word, the disc number, the number of segments,
 *   then each segment in image order as its length times 4 plus its kind: 0 content, 1 zeros, 2 padding, 3 raw), then
 *   a 24-byte trailer: "VGGCMR01", the index's offset and its length (64-bit little-endian). Decode makes the whole
 *   image again from its own member ranges and the record and compares it before it succeeds.
 *
 * Not read by version 1: an encrypted Wii disc (the library takes Wii discs decrypted, as the user decided 2026-11-29),
 * and the GameCube's multi-disc FST sharing (a second disc's FST is read like any other).
 */
#include "arcnames.h"
#include "gcjunk.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GC_MAGIC 0xC2339F3Du
#define WII_MAGIC 0x5D1C9EA3u
#define BOOT 0x440u
#define BI2 0x2000u
#define APPLOADER 0x2440u
#define FST_MAX (64u << 20)
#define ENTRIES_MAX (4u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static int gcm_recognise(const vg_reader *r)
{
    unsigned char m[4];
    if (r->size < APPLOADER + 0x20 || rd(r, 0x1C, m, 4)) return 0;
    return be32(m) == GC_MAGIC;
}

/* the DOL's size from its header: where its last section ends */
static int dol_size(const vg_reader *r, uint64_t at, uint64_t *size)
{
    unsigned char h[0x100];
    if (rd(r, at, h, sizeof h)) return VG_ERR;
    uint64_t end = 0x100;
    for (int i = 0; i < 18; ++i) {
        const uint64_t o = be32(h + 4 * i), n = be32(h + 0x90 + 4 * i);
        if (n && o + n > end) end = o + n;
    }
    if (end > r->size - at) return VG_ERR;
    *size = end;
    return VG_OK;
}

typedef struct strbuf { char *p; size_t n, cap; } strbuf;
static int sb_add(strbuf *b, const void *p, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 4096;
        while (c < b->n + n + 1) c *= 2;
        char *q = realloc(b->p, c);
        if (!q) return VG_ERR;
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, p, n);
    b->n += n;
    return VG_OK;
}

/* GCM 2's content: the image's ranges that members cover, merged (sorted, none touching another), back to back */
typedef struct gmap { uint64_t *a, *b, *c; size_t n; } gmap;   /* ranges [a, b) of the image, c: where each begins in the content */

static uint64_t gmap_to_content(const gmap *m, uint64_t at)
{
    size_t lo = 0, hi = m->n;
    while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (m->a[mid] <= at) lo = mid; else hi = mid; }
    return m->c[lo] + (at - m->a[lo]);
}

/* shift 0: a GameCube disc (byte offsets); 2: a Wii partition's decrypted data (offsets in 4-byte units). map: NULL
 * (version 1: ranges of the image), else GCM 2's content map (ranges of the content) */
static int list_shift_map(const vg_reader *r, unsigned shift, const gmap *map, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const char *who = shift ? "WIIPART" : "GCM";
    unsigned char h[BOOT], ah[0x20];
    if (rd(r, 0, h, BOOT) || (shift ? be32(h + 0x18) != WII_MAGIC : be32(h + 0x1C) != GC_MAGIC)) { seterr(err, errlen, "%s: no disc header", who); return VG_ERR; }
    if (rd(r, APPLOADER, ah, sizeof ah)) { seterr(err, errlen, "%s: no apploader", who); return VG_ERR; }
    const uint64_t app_n = 0x20ull + be32(ah + 0x14) + be32(ah + 0x18);
    const uint64_t dol = (uint64_t)be32(h + 0x420) << shift, fst = (uint64_t)be32(h + 0x424) << shift, fst_n = (uint64_t)be32(h + 0x428) << shift;
    uint64_t dol_n = 0;
    if (app_n > r->size - APPLOADER) { seterr(err, errlen, "%s: the apploader runs past the image", who); return VG_ERR; }
    if (dol < APPLOADER || dol_size(r, dol, &dol_n)) { seterr(err, errlen, "%s: the main executable runs past the image", who); return VG_ERR; }
    if (fst_n < 12 || fst_n > FST_MAX || fst > r->size || fst_n > r->size - fst) { seterr(err, errlen, "%s: the file system table does not fit", who); return VG_ERR; }
    unsigned char *t = malloc((size_t)fst_n);
    if (!t) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    if (rd(r, fst, t, (size_t)fst_n)) { free(t); seterr(err, errlen, "%s: the file system table does not read", who); return VG_ERR; }
    const uint32_t count = be32(t + 8);
    if (t[0] != 1 || count == 0 || count > ENTRIES_MAX || (uint64_t)count * 12 > fst_n) { free(t); seterr(err, errlen, "%s: the file system table's root is damaged", who); return VG_ERR; }
    const unsigned char *names = t + (size_t)count * 12;
    const size_t names_n = (size_t)fst_n - (size_t)count * 12;
    /* the entries, with their paths: "files/" + folders + name */
    vgarc_entry *e = calloc((size_t)count + 5, sizeof *e);
    size_t *path_at = calloc((size_t)count + 5, sizeof *path_at);
    uint32_t *stack = malloc(sizeof(uint32_t) * ((size_t)count + 1));
    uint32_t *stack_end = malloc(sizeof(uint32_t) * ((size_t)count + 1));
    size_t *stack_len = malloc(sizeof(size_t) * ((size_t)count + 1));
    strbuf paths = { 0 }, cur = { 0 };
    int rc = VG_ERR;
    if (!e || !path_at || !stack || !stack_end || !stack_len) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    static const char *const sys[5] = { "sys/boot.bin", "sys/bi2.bin", "sys/apploader.img", "sys/main.dol", "sys/fst.bin" };
    const uint64_t sat[5] = { 0, BOOT, APPLOADER, dol, fst }, sn[5] = { BOOT, BI2, app_n, dol_n, fst_n };
    size_t ne = 0;
    for (int i = 0; i < 5; ++i) {
        path_at[ne] = paths.n;
        if (sb_add(&paths, sys[i], strlen(sys[i]) + 1)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
        e[ne].name_n = strlen(sys[i]);
        e[ne].at = sat[i];
        e[ne].n = sn[i];
        e[ne].kind = VG_FILE;
        ne++;
    }
    if (sb_add(&cur, "files", 5)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    size_t depth = 0;
    stack[0] = 0; stack_end[0] = count; stack_len[0] = cur.n;
    for (uint32_t i = 1; i < count; ++i) {
        const unsigned char *x = t + (size_t)i * 12;
        while (depth && i >= stack_end[depth]) depth--;
        cur.n = stack_len[depth];
        const uint32_t no = (uint32_t)x[1] << 16 | (uint32_t)x[2] << 8 | x[3];
        if (no >= names_n) { seterr(err, errlen, "%s: entry %u's name is past the name table", who, i); goto done; }
        const unsigned char *nm = names + no;
        const unsigned char *z = memchr(nm, 0, names_n - no);
        if (!z) { seterr(err, errlen, "%s: entry %u's name has no end", who, i); goto done; }
        if (sb_add(&cur, "/", 1) || sb_add(&cur, nm, (size_t)(z - nm))) { seterr(err, errlen, "%s: out of memory", who); goto done; }
        if (x[0] == 1) {
            const uint32_t parent = be32(x + 4), next = be32(x + 8);
            if (parent != stack[depth] || next <= i || next > stack_end[depth]) { seterr(err, errlen, "%s: folder entry %u is damaged", who, i); goto done; }
            depth++;
            stack[depth] = i; stack_end[depth] = next; stack_len[depth] = cur.n;
            e[ne].kind = VG_DIR;
        } else if (x[0] == 0) {
            const uint64_t at = (uint64_t)be32(x + 4) << shift, n = be32(x + 8);
            if (at > r->size || n > r->size - at) { seterr(err, errlen, "%s: file entry %u runs past the image", who, i); goto done; }
            e[ne].kind = VG_FILE;
            e[ne].at = at;
            e[ne].n = n;
        } else { seterr(err, errlen, "%s: entry %u has flag %u", who, i, x[0]); goto done; }
        path_at[ne] = paths.n;
        e[ne].name_n = cur.n;
        if (sb_add(&paths, cur.p, cur.n + 0) || sb_add(&paths, "", 1)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
        ne++;
    }
    for (size_t i = 0; i < ne; ++i) {
        e[i].name = (const unsigned char *)paths.p + path_at[i];
        if (map && e[i].kind == VG_FILE && e[i].n) e[i].at = gmap_to_content(map, e[i].at);
    }
    rc = vgarc_emit(e, ne, 0, map ? VG_IN_CONTENT : VG_IN_CONTAINER, shift ? "wiipart" : "gcm", fn, user, err, errlen);
done:
    free(t); free(e); free(path_at); free(stack); free(stack_end); free(stack_len); free(paths.p); free(cur.p);
    return rc;
}

static int list_shift(const vg_reader *r, unsigned shift, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_shift_map(r, shift, NULL, fn, user, err, errlen); }
static int gcm_list(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_shift(r, 0, fn, user, err, errlen); }
static int wiipart_list(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_shift(r, 2, fn, user, err, errlen); }

/* a Wii partition's decrypted data: the Wii magic, and an FST the header places inside it (an encrypted disc's own
 * header, which also has the magic, places none) */
static int wiipart_recognise(const vg_reader *r)
{
    unsigned char h[BOOT];
    if (r->size < APPLOADER + 0x20 || rd(r, 0, h, BOOT) || be32(h + 0x18) != WII_MAGIC) return 0;
    const uint64_t fst = (uint64_t)be32(h + 0x424) << 2, n = (uint64_t)be32(h + 0x428) << 2;
    return fst >= APPLOADER && n >= 12 && fst <= r->size && n <= r->size - fst;
}

const vg_plugin vg_plugin_wiipart = {
    VG_PLUGIN_ABI, "WIIPART", 1,
    "A Wii partition's decrypted data (RVZ's partition NN.bin): its system files and FST file system (listed, not coded)",
    wiipart_recognise, wiipart_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_gcm = {
    VG_PLUGIN_ABI, "GCM", 1,
    "Nintendo GameCube disc image: its system files and FST file system (listed, not coded)",
    gcm_recognise, gcm_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- GCM 2: the image coded, its padding made again ------------------------------------------------------------------
 *
 * (See the top of this file: CONTENT, RECORD LAYOUT 1.) */

#define G2_MAGIC "VGGCMR01"
#define G2_TRAILER 24u
#define G2_MINRUN 32u                  /* a run of padding or zeros shorter than this (not ending its gap) is kept raw */
#define G2_RAW_MAX (256ull << 20)      /* raw bytes kept in the record, at most */
#define G2_SEGS_MAX (1u << 22)
#define G2_CHUNK (1u << 20)
enum { G2_CONTENT = 0, G2_ZERO = 1, G2_JUNK = 2, G2_RAW = 3 };

typedef struct g2seg { uint64_t at, n, src; uint32_t kind; } g2seg;   /* src: content or record offset (C, R) */
typedef struct g2segs { g2seg *s; size_t n, cap; int oom; } g2segs;

static void g2_add(g2segs *S, uint32_t kind, uint64_t at, uint64_t n, uint64_t src)
{
    if (!n) return;
    if (S->n && S->s[S->n - 1].kind == kind && kind != G2_CONTENT && S->s[S->n - 1].at + S->s[S->n - 1].n == at &&
        (kind != G2_RAW || S->s[S->n - 1].src + S->s[S->n - 1].n == src)) { S->s[S->n - 1].n += n; return; }
    if (S->n == S->cap) {
        size_t c = S->cap ? S->cap * 2 : 256;
        g2seg *q = S->n >= G2_SEGS_MAX ? NULL : realloc(S->s, c * sizeof *q);
        if (!q) { S->oom = 1; return; }
        S->s = q; S->cap = c;
    }
    g2seg x = { at, n, src, kind };
    S->s[S->n++] = x;
}

static int collect_extent(void *user, const vg_member *m)
{
    g2segs *S = user;
    for (size_t i = 0; i < m->nextents; ++i) g2_add(S, G2_CONTENT, m->extents[i].at, m->extents[i].n, 0);
    return S->oom ? VG_STOP : VG_OK;
}

static int cmp_seg(const void *x, const void *y)
{
    const g2seg *a = x, *b = y;
    return a->at < b->at ? -1 : a->at > b->at ? 1 : a->n < b->n ? -1 : a->n > b->n;
}

static void gmap_free(gmap *m) { free(m->a); free(m->b); free(m->c); memset(m, 0, sizeof *m); }

/* the content map: every member's range of the image, merged */
static int gmap_make(const vg_reader *r, gmap *m, char *err, size_t errlen)
{
    memset(m, 0, sizeof *m);
    g2segs S = { 0 };
    if (list_shift(r, 0, collect_extent, &S, err, errlen) != VG_OK) { free(S.s); return VG_ERR; }
    if (S.oom) { free(S.s); seterr(err, errlen, "GCM: out of memory"); return VG_ERR; }
    qsort(S.s, S.n, sizeof *S.s, cmp_seg);
    m->a = malloc((S.n + 1) * sizeof *m->a); m->b = malloc((S.n + 1) * sizeof *m->b); m->c = malloc((S.n + 1) * sizeof *m->c);
    if (!m->a || !m->b || !m->c) { free(S.s); gmap_free(m); seterr(err, errlen, "GCM: out of memory"); return VG_ERR; }
    uint64_t c = 0;
    for (size_t i = 0; i < S.n; ++i) {
        const uint64_t a = S.s[i].at, b = a + S.s[i].n;
        if (m->n && a <= m->b[m->n - 1]) { if (b > m->b[m->n - 1]) { c += b - m->b[m->n - 1]; m->b[m->n - 1] = b; } continue; }
        m->a[m->n] = a; m->b[m->n] = b; m->c[m->n] = c; c += b - a; m->n++;
    }
    free(S.s);
    if (!m->n) { gmap_free(m); seterr(err, errlen, "GCM: no member has bytes"); return VG_ERR; }
    return VG_OK;
}

static int gcm2_list(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    gmap m;
    if (gmap_make(r, &m, err, errlen) != VG_OK) return VG_ERR;
    int rc = list_shift_map(r, 0, &m, fn, user, err, errlen);
    gmap_free(&m);
    return rc;
}

/* ---- varints and the index ---- */

typedef struct obuf { unsigned char *p; size_t n, cap; int oom; } obuf;
static void ob_put(obuf *b, const void *p, size_t n)
{
    if (b->oom) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q; b->cap = c;
    }
    memcpy(b->p + b->n, p, n);
    b->n += n;
}
static void ob_v(obuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t k = 0;
    do { t[k] = (unsigned char)(v & 127); v >>= 7; if (v) t[k] |= 128; k++; } while (v);
    ob_put(b, t, k);
}
static int ib_v(const unsigned char *p, size_t n, size_t *at, uint64_t *v)
{
    uint64_t x = 0;
    for (unsigned s = 0; s < 64; s += 7) {
        if (*at >= n) return VG_ERR;
        const unsigned char c = p[(*at)++];
        x |= (uint64_t)(c & 127) << s;
        if (!(c & 128)) { *v = x; return VG_OK; }
    }
    return VG_ERR;
}
static void le64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static uint64_t rle64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }

/* what an encoder works from */
typedef struct g2 {
    const vg_reader *content, *record;
    uint64_t size, content_size, raw_size;
    unsigned char id[4];
    unsigned disc;
    g2seg *s;
    size_t n;
} g2;

static void g2_free(g2 *g) { if (g) { free(g->s); free(g); } }

/* the index read and checked: segments in image order, tiling it, their content and record ranges in order */
static g2 *g2_read(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[G2_TRAILER];
    if (record->size < G2_TRAILER || record->read(record->ctx, record->size - G2_TRAILER, t, G2_TRAILER) != VG_OK ||
        memcmp(t, G2_MAGIC, 8) != 0) { seterr(err, errlen, "GCM: not a GCM 2 record (\"" G2_MAGIC "\")"); return NULL; }
    const uint64_t io = rle64(t + 8), il = rle64(t + 16);
    if (io > record->size - G2_TRAILER || il > record->size - G2_TRAILER - io || il > (64u << 20)) { seterr(err, errlen, "GCM: the record's index is out of place"); return NULL; }
    unsigned char *ix = malloc(il ? (size_t)il : 1);
    g2 *g = calloc(1, sizeof *g);
    if (!ix || !g) { free(ix); free(g); seterr(err, errlen, "GCM: out of memory"); return NULL; }
    g->content = content; g->record = record;
    size_t p = 0;
    uint64_t id = 0, disc = 0, nseg = 0;
    int bad = record->read(record->ctx, io, ix, (size_t)il) != VG_OK || ib_v(ix, il, &p, &g->size) || ib_v(ix, il, &p, &g->content_size) ||
              ib_v(ix, il, &p, &g->raw_size) || ib_v(ix, il, &p, &id) || ib_v(ix, il, &p, &disc) || ib_v(ix, il, &p, &nseg) ||
              id > 0xFFFFFFFFu || disc > 255 || nseg > G2_SEGS_MAX || g->raw_size != io;
    if (!bad) {
        g->id[0] = (unsigned char)(id >> 24); g->id[1] = (unsigned char)(id >> 16); g->id[2] = (unsigned char)(id >> 8); g->id[3] = (unsigned char)id;
        g->disc = (unsigned)disc;
        g->s = malloc((size_t)(nseg ? nseg : 1) * sizeof *g->s);
        if (!g->s) { free(ix); g2_free(g); seterr(err, errlen, "GCM: out of memory"); return NULL; }
        uint64_t at = 0, c = 0, rr = 0;
        for (uint64_t i = 0; i < nseg && !bad; ++i) {
            uint64_t v;
            if (ib_v(ix, il, &p, &v) || (v >> 2) == 0 || (v >> 2) > g->size - at) { bad = 1; break; }
            g2seg x = { at, v >> 2, 0, (uint32_t)(v & 3) };
            if (x.kind == G2_CONTENT) { x.src = c; c += x.n; }
            else if (x.kind == G2_RAW) { x.src = rr; rr += x.n; }
            at += x.n;
            g->s[g->n++] = x;
        }
        bad = bad || p != il || at != g->size || c != g->content_size || rr != g->raw_size || (content && content->size != c);
    }
    free(ix);
    if (bad) { g2_free(g); seterr(err, errlen, "GCM: the record's index is damaged"); return NULL; }
    return g;
}

static int g2_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    g2 *g = encoder;
    unsigned char *o = buf;
    if (at > g->size || n > g->size - at) { seterr(err, errlen, "GCM: bytes past the image"); return VG_ERR; }
    size_t lo = 0, hi = g->n;
    while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (g->s[mid].at <= at) lo = mid; else hi = mid; }
    for (size_t i = lo; n; ++i) {
        const g2seg *x = &g->s[i];
        const uint64_t off = at - x->at;
        size_t k = (size_t)(x->n - off < n ? x->n - off : n);
        int rc = VG_OK;
        switch (x->kind) {
        case G2_CONTENT: rc = g->content->read(g->content->ctx, x->src + off, o, k); break;
        case G2_ZERO: memset(o, 0, k); break;
        case G2_JUNK: gcjunk_fill(g->id, g->disc, at, o, k); break;
        default: rc = g->record->read(g->record->ctx, x->src + off, o, k); break;
        }
        if (rc != VG_OK) { seterr(err, errlen, "GCM: the content or the record does not read"); return VG_ERR; }
        o += k; at += k; n -= k;
    }
    return VG_OK;
}

static uint64_t gcm2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    g2 *g = g2_read(content, record, err, errlen);
    if (!g) return UINT64_MAX;
    const uint64_t n = g->size;
    g2_free(g);
    return n;
}
static void *gcm2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return g2_read(content, record, err, errlen); }
static void gcm2_encoder_close(void *encoder) { g2_free(encoder); }

/* a gap [a, b) of the image cut into padding, zeros and raw bytes (raw bytes appended to R) */
typedef struct g2gap { const vg_reader *r; unsigned char id[4]; unsigned disc; unsigned char *x, *j; } g2gap;

static int g2_gap(g2gap *G, uint64_t a, uint64_t b, g2segs *S, obuf *R)
{
    uint32_t mode = G2_RAW;
    for (uint64_t p = a; p < b;) {
        const size_t w = (size_t)(b - p < G2_CHUNK ? b - p : G2_CHUNK);
        const size_t look = (size_t)(b - p - w < G2_MINRUN ? b - p - w : G2_MINRUN);
        if (G->r->read(G->r->ctx, p, G->x, w + look) != VG_OK) return VG_ERR;
        gcjunk_fill(G->id, G->disc, p, G->j, w + look);
        const unsigned char *x = G->x, *j = G->j;
        const size_t end = w + look;          /* the bytes at hand; the gap ends at `end` when look < G2_MINRUN */
        const int gap_ends = look < G2_MINRUN;
        size_t i = 0;
        while (i < w) {
            if (mode == G2_JUNK && x[i] == j[i]) { size_t k = i; while (k < w && x[k] == j[k]) k++; g2_add(S, G2_JUNK, p + i, k - i, 0); i = k; continue; }
            if (mode == G2_ZERO && x[i] == 0) { size_t k = i; while (k < w && x[k] == 0) k++; g2_add(S, G2_ZERO, p + i, k - i, 0); i = k; continue; }
            /* a new run: padding, else zeros, when they run G2_MINRUN bytes or to the gap's end */
            size_t kj = i, kz = i;
            while (kj < end && kj - i < G2_MINRUN && x[kj] == j[kj]) kj++;
            while (kz < end && kz - i < G2_MINRUN && x[kz] == 0) kz++;
            if (kj - i == G2_MINRUN || (kj == end && gap_ends && kj > i)) mode = G2_JUNK;
            else if (kz - i == G2_MINRUN || (kz == end && gap_ends && kz > i)) mode = G2_ZERO;
            else {
                mode = G2_RAW;
                g2_add(S, G2_RAW, p + i, 1, R->n);
                ob_put(R, x + i, 1);
                if (R->n > G2_RAW_MAX) return VG_ERR;
                i++;
            }
        }
        p += w;
        if (S->oom || R->oom) return VG_ERR;
    }
    return VG_OK;
}

typedef struct g2mem { const unsigned char *p; uint64_t n; } g2mem;
static int g2_memread(void *ctx, uint64_t at, void *buf, size_t n)
{
    const g2mem *m = ctx;
    if (at > m->n || n > m->n - at) return VG_ERR;
    memcpy(buf, m->p + at, n);
    return VG_OK;
}

/* the content read from the image itself (decode's check): content offsets through the map */
typedef struct g2cview { const vg_reader *r; const gmap *m; } g2cview;
static int g2_contentread(void *ctx, uint64_t at, void *buf, size_t n)
{
    const g2cview *v = ctx;
    const gmap *m = v->m;
    unsigned char *o = buf;
    while (n) {
        size_t lo = 0, hi = m->n;
        while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (m->c[mid] <= at) lo = mid; else hi = mid; }
        const uint64_t off = at - m->c[lo], len = m->b[lo] - m->a[lo];
        if (off >= len) return VG_ERR;
        const size_t k = (size_t)(len - off < n ? len - off : n);
        if (v->r->read(v->r->ctx, m->a[lo] + off, o, k) != VG_OK) return VG_ERR;
        o += k; at += k; n -= k;
    }
    return VG_OK;
}

static int gcm2_decode(const vg_reader *r, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    gmap m;
    if (!gcm_recognise(r)) { seterr(err, errlen, "GCM: not a GameCube disc image"); return VG_ERR; }
    if (gmap_make(r, &m, err, errlen) != VG_OK) return VG_ERR;
    g2segs S = { 0 };
    obuf R = { 0 }, I = { 0 };
    g2gap G = { r, { 0 }, 0, malloc(G2_CHUNK + G2_MINRUN), malloc(G2_CHUNK + G2_MINRUN) };
    unsigned char h[8], *y = malloc(G2_CHUNK);
    int rc = VG_ERR;
    if (!G.x || !G.j || !y) { seterr(err, errlen, "GCM: out of memory"); goto done; }
    if (r->read(r->ctx, 0, h, 8) != VG_OK) { seterr(err, errlen, "GCM: the header does not read"); goto done; }
    memcpy(G.id, h, 4);
    G.disc = h[6];
    /* the segments, and the content written as it goes */
    uint64_t at = 0, c = 0;
    for (size_t i = 0; i <= m.n; ++i) {
        const uint64_t a = i < m.n ? m.a[i] : r->size;
        if (a > at && g2_gap(&G, at, a, &S, &R) != VG_OK) {
            seterr(err, errlen, S.oom || R.oom ? "GCM: out of memory" : R.n > G2_RAW_MAX ? "GCM: more than 256 MiB between the files is neither padding nor zeros" : "GCM: the image does not read");
            goto done;
        }
        if (i == m.n) break;
        g2_add(&S, G2_CONTENT, m.a[i], m.b[i] - m.a[i], c);
        for (uint64_t p = m.a[i]; p < m.b[i];) {
            const size_t k = (size_t)(m.b[i] - p < G2_CHUNK ? m.b[i] - p : G2_CHUNK);
            if (r->read(r->ctx, p, y, k) != VG_OK || content->write(content->ctx, y, k) != VG_OK) { seterr(err, errlen, "GCM: the image does not read, or the content does not write"); goto done; }
            p += k;
        }
        c += m.b[i] - m.a[i];
        at = m.b[i];
    }
    if (S.oom) { seterr(err, errlen, "GCM: out of memory"); goto done; }
    /* the record: raw bytes, the index, the trailer */
    ob_v(&I, r->size); ob_v(&I, c); ob_v(&I, R.n);
    ob_v(&I, (uint64_t)G.id[0] << 24 | (uint64_t)G.id[1] << 16 | (uint64_t)G.id[2] << 8 | G.id[3]); ob_v(&I, G.disc);
    ob_v(&I, S.n);
    for (size_t i = 0; i < S.n; ++i) ob_v(&I, S.s[i].n << 2 | S.s[i].kind);
    unsigned char t[G2_TRAILER];
    memcpy(t, G2_MAGIC, 8); le64(t + 8, R.n); le64(t + 16, I.n);
    if (I.oom) { seterr(err, errlen, "GCM: out of memory"); goto done; }
    /* the check: the image made again from the image's own member ranges (the content's bytes) and the record */
    {
        obuf all = { 0 };
        ob_put(&all, R.p, R.n); ob_put(&all, I.p, I.n); ob_put(&all, t, G2_TRAILER);
        if (all.oom) { free(all.p); seterr(err, errlen, "GCM: out of memory"); goto done; }
        g2 *g = NULL;
        {
            g2mem rm = { all.p, all.n };
            vg_reader rec = { &rm, all.n, g2_memread };
            g = g2_read(NULL, &rec, err, errlen);
            if (g) {
                g2cview cv = { r, &m };
                vg_reader cr = { &cv, c, g2_contentread };
                g->content = &cr;
                int ok = 1;
                for (uint64_t p = 0; p < r->size && ok;) {
                    const size_t k = (size_t)(r->size - p < G2_CHUNK ? r->size - p : G2_CHUNK);
                    ok = g2_encode(g, p, y, k, err, errlen) == VG_OK && r->read(r->ctx, p, G.x, k) == VG_OK && memcmp(y, G.x, k) == 0;
                    p += k;
                }
                g2_free(g);
                if (!ok) { free(all.p); seterr(err, errlen, "GCM: the image is not made again bit for bit"); goto done; }
            }
        }
        if (!g) { free(all.p); goto done; }
        if (record->write(record->ctx, all.p, all.n) != VG_OK) { free(all.p); seterr(err, errlen, "GCM: the record does not write"); goto done; }
        free(all.p);
    }
    rc = VG_OK;
done:
    gmap_free(&m); free(S.s); free(R.p); free(I.p); free(G.x); free(G.j); free(y);
    return rc;
}

const vg_plugin vg_plugin_gcm2 = {
    VG_PLUGIN_ABI, "GCM", 2,
    "Nintendo GameCube disc image, coded: its system files and FST files back to back, the padding between them made again from the disc's ID",
    gcm_recognise, gcm2_list, gcm2_decode, gcm2_encoded_size, gcm2_encoder_open, g2_encode, gcm2_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
