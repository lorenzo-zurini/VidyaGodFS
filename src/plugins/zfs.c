/* zfs.c - the ZFS format plugin, version 1 (vgplugin.h): Interstate '76's .zfs archives (I76.ZFS, the Nitro Pack's
 * nitro.zfs). Segments, record and listing: segrec.h. It reads no side inputs.
 *
 * THE FORMAT (little-endian). A 28-byte header: "ZFSF", the version (1), the names' length L (16), the entries a
 * directory block holds B (100), the file count N, a 32-bit 0, the first directory block's offset. A DIRECTORY BLOCK:
 * the next block's offset (0: the last), then B entries of L + 20 bytes: the name (NUL-padded), the data's offset, the
 * file's index (0, 1, 2, ...), the stored size, a time, then a word: the method in its low byte and the decoded size in
 * its upper 24 bits. Entries past the N-th (in the last block) are unused. The blocks and the files' data lie back to
 * back after the header (each block before the files it names). Methods: 0 stored (the decoded size 0), 2 an LZO1X
 * stream, 4 an LZO1Y stream (lztok.h), each to exactly its stored size.
 *
 * RECORD LAYOUT ZFS/1 (segrec.h, trailer magic VGZFS001). SEGMENTS: the header, the directory blocks and any gap: RAW. A
 * stored file: SR_STORED. An LZO1X file: kind LZO1XM (its record the LZ model's body, lzmodel.h) when the model makes
 * the stream and is smaller than its ops, else kind LZO1X (its record the ops, lztok.h); an LZO1Y file: kind LZO1Y (its
 * ops: the LZ model has no LZO1Y syntax yet). A stream no generator makes again is SR_KEEP (its bytes in the record).
 * CONTENT: the files' decoded bytes in the container's order. MEMBERS: every file by its name, at its decoded bytes.
 * Arguments are 0. No compressor is vendored (LZO is GPL): the ops and the model are exact whatever made the streams.
 *
 * VERSION 2 (arc-codecs2, 12-22; RECORD LAYOUT ZFS/2, trailer magic VGZFS002): version 1's, and an LZO1Y file is kind
 * LZO1YM (6: its record the LZ model's body, lzmodel.h's LZM_LZO1Y) when the model makes the stream and is smaller than
 * its ops, else kind LZO1Y as before. Version 1 reads only its own records, version 2 only its own.
 *
 * VERSION 3 (arc-codecs2-b, 12-22; RECORD LAYOUT ZFS/3, trailer magic VGZFS003): version 2's kinds, and kinds X97 (7)
 * and Y97 (8): an LZO1X or LZO1Y file made again as LZO 1.0x's 999 made it in 1997 (lzo999.h: LZO999_V1997), its record
 * the predictor's corrections (a fraction of a percent of the stream: I76's are 0.2% for LZO1X, 0.55% for LZO1Y). A file
 * whose corrections are none it takes, or not smaller than its ops, falls back to version 2's kinds.
 */
#include "lzmodel.h"
#include "lzo999.h"
#include "lztok.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

enum { K_LZO1X = SR_CODED, K_LZO1XM = SR_CODED + 1, K_LZO1Y = SR_CODED + 2, K_LZO1YM = SR_CODED + 3, K_X97 = SR_CODED + 4, K_Y97 = SR_CODED + 5 };
#define ZFS_MAX_FILE (16u << 20)   /* a file's decoded size is 24 bits */

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct zent { uint64_t off, ss, ds, content_at, idx; unsigned method; char name[257]; } zent;
typedef struct zblk { uint64_t at, n; } zblk;
typedef struct zarc { zent *e; size_t ne; zblk *b; size_t nb; uint64_t content; } zarc;

static void zfree(zarc *a) { free(a->e); free(a->b); memset(a, 0, sizeof *a); }

static int by_at(const void *x, const void *y)
{
    const zblk *a = x, *b = y;
    return a->at < b->at ? -1 : a->at > b->at;
}

static int by_off(const void *x, const void *y)
{
    const zent *a = x, *b = y;
    if (a->off != b->off) return a->off < b->off ? -1 : 1;
    return a->idx < b->idx ? -1 : a->idx > b->idx;   /* (empty files may share an offset: the directory's order) */
}

/* reads the header and the directory; the entries sorted by offset, their content places set; refuses overlaps */
static int zopen(zarc *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char h[28];
    if (c->size < 28 || sr_rd(c, 0, h, 28) != VG_OK || memcmp(h, "ZFSF", 4) != 0 || rd32(h + 4) != 1) {
        sr_seterr(err, errlen, "zfs: not a version 1 .zfs (\"ZFSF\")"); return VG_ERR;
    }
    uint64_t L = rd32(h + 8), B = rd32(h + 12), N = rd32(h + 16), first = rd32(h + 24);
    if (L < 1 || L > 256 || B < 1 || B > 65536 || N > VG_MAX_MEMBERS || rd32(h + 20) != 0) {
        sr_seterr(err, errlen, "zfs: a header out of bounds"); return VG_ERR;
    }
    const uint64_t es = L + 20, bs = 4 + B * es, nb = N ? (N + B - 1) / B : 0;
    if (nb > c->size / bs) { sr_seterr(err, errlen, "zfs: more directory blocks than the archive holds"); return VG_ERR; }
    a->e = calloc(N ? (size_t)N : 1, sizeof *a->e);
    a->b = calloc(nb ? (size_t)nb : 1, sizeof *a->b);
    unsigned char *blk = malloc((size_t)bs);
    if (!a->e || !a->b || !blk) { free(blk); zfree(a); sr_seterr(err, errlen, "zfs: out of memory"); return VG_ERR; }
    uint64_t p = first, lo = 28;
    for (uint64_t k = 0; k < nb; ++k) {
        if (p < lo || p > c->size || c->size - p < bs || sr_rd(c, p, blk, (size_t)bs) != VG_OK) {
            free(blk); zfree(a); sr_seterr(err, errlen, "zfs: directory block %llu is not inside the archive after the one before", (unsigned long long)k); return VG_ERR;
        }
        a->b[a->nb++] = (zblk){ p, bs };
        lo = p + bs;
        for (uint64_t j = 0; j < B && a->ne < N; ++j) {
            const unsigned char *e = blk + 4 + j * es;
            zent *z = &a->e[a->ne];
            size_t nl = 0;
            while (nl < L && e[nl]) ++nl;
            memcpy(z->name, e, nl);
            z->name[nl] = 0;
            uint32_t w = rd32(e + L + 16);
            z->idx = a->ne;
            z->off = rd32(e + L);
            z->ss = rd32(e + L + 8);
            z->method = w & 0xFF;
            z->ds = z->method == 0 ? z->ss : w >> 8;
            if (rd32(e + L + 4) != a->ne || (z->method != 0 && z->method != 2 && z->method != 4) || z->off > c->size || z->ss > c->size - z->off ||
                z->ss > ZFS_MAX_FILE * 2u) {
                free(blk); zfree(a); sr_seterr(err, errlen, "zfs: entry %zu is out of bounds (its index, method %u, place or size)", a->ne, z->method); return VG_ERR;
            }
            ++a->ne;
        }
        uint64_t next = rd32(blk);
        if ((k + 1 < nb) != (next != 0)) { free(blk); zfree(a); sr_seterr(err, errlen, "zfs: the directory's blocks do not chain to its file count"); return VG_ERR; }
        p = next;
    }
    free(blk);
    qsort(a->e, a->ne, sizeof *a->e, by_off);
    /* no file overlaps another, a directory block or the header: every region in offset order after the one before */
    zblk *r = malloc((a->ne + a->nb + 1) * sizeof *r);
    if (!r) { zfree(a); sr_seterr(err, errlen, "zfs: out of memory"); return VG_ERR; }
    size_t nr = 0;
    r[nr++] = (zblk){ 0, 28 };
    for (size_t i = 0; i < a->nb; ++i) r[nr++] = a->b[i];
    uint64_t cat = 0;
    for (size_t i = 0; i < a->ne; ++i) {
        a->e[i].content_at = cat;
        cat += a->e[i].ds;
        if (a->e[i].ss) r[nr++] = (zblk){ a->e[i].off, a->e[i].ss };
    }
    qsort(r, nr, sizeof *r, by_at);
    for (size_t i = 1; i < nr; ++i)
        if (r[i].at < r[i - 1].at + r[i - 1].n) {
            sr_seterr(err, errlen, "zfs: the data at %llu overlaps what is before it", (unsigned long long)r[i].at);
            free(r); zfree(a); return VG_ERR;
        }
    free(r);
    a->content = cat;
    return VG_OK;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = s->kind >= K_LZO1X && s->kind <= K_LZO1Y && s->arg == 0 && s->n <= 2u * ZFS_MAX_FILE && s->c_n <= ZFS_MAX_FILE && s->r_n <= SR_MAX_SEG;
    if (!ok) sr_seterr(err, errlen, "zfs: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int g_check2(const sr_seg *s, char *err, size_t errlen)
{
    int ok = s->kind >= K_LZO1X && s->kind <= K_LZO1YM && s->arg == 0 && s->n <= 2u * ZFS_MAX_FILE && s->c_n <= ZFS_MAX_FILE && s->r_n <= SR_MAX_SEG;
    if (!ok) sr_seterr(err, errlen, "zfs: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    char e2[160];
    if (s->kind == K_LZO1XM || s->kind == K_LZO1YM) {
        int y = s->kind == K_LZO1YM;
        if (lzm_build(state, y ? LZM_LZO1Y : LZM_LZO1X, rec, (size_t)s->r_n, content, 0, s->c_n, out, (size_t)s->n, e2, sizeof e2)) {
            sr_seterr(err, errlen, "zfs: an LZO1%c file's model does not make it (%s)", y ? 'Y' : 'X', e2); return VG_ERR;
        }
    } else if ((s->kind == K_LZO1X ? lzt_lzo1x_build : lzt_lzo1y_build)(rec, (size_t)s->r_n, content, s->c_n, out, (size_t)s->n)) {
        sr_seterr(err, errlen, "zfs: an LZO1%c file's ops do not make it", s->kind == K_LZO1X ? 'X' : 'Y'); return VG_ERR;
    }
    return VG_OK;
}

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head; (void)head_n;
    lzm_ctx *x = lzm_ctx_new();
    if (!x) sr_seterr(err, errlen, "zfs: out of memory");
    return x;
}

static void g_free(void *state) { lzm_ctx_free(state); }

static const sr_plugin SP = { "zfs", { 'V', 'G', 'Z', 'F', 'S', '0', '0', '1' }, 3, gen, g_new, g_free, g_check };
static const sr_plugin SP2 = { "zfs", { 'V', 'G', 'Z', 'F', 'S', '0', '0', '2' }, 4, gen, g_new, g_free, g_check2 };

/* version 3: the model's context and lzo999's work area */
typedef struct z3 { lzm_ctx *x; lzo999 *w; } z3;

static int g_check3(const sr_seg *s, char *err, size_t errlen)
{
    int ok = s->kind >= K_LZO1X && s->kind <= K_Y97 && s->arg == 0 && s->n <= 2u * ZFS_MAX_FILE && s->c_n <= ZFS_MAX_FILE && s->r_n <= SR_MAX_SEG;
    if (!ok) sr_seterr(err, errlen, "zfs: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    z3 *z = state;
    if (s->kind < K_X97) return gen(z->x, src, i, s, content, rec, out, err, errlen);
    int y = s->kind == K_Y97;
    if (lzo999_variant(z->w, y ? LZO999_1Y : LZO999_1X, LZO999_V1997) ||
        lzo999_build(z->w, content, (size_t)s->c_n, s->r_n ? rec : NULL, (size_t)s->r_n, out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "zfs: an LZO1%c file is not made again by its corrections", y ? 'Y' : 'X'); return VG_ERR;
    }
    return VG_OK;
}

static void *g_new3(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head; (void)head_n;
    z3 *z = calloc(1, sizeof *z);
    if (z) { z->x = lzm_ctx_new(); z->w = lzo999_new(); }
    if (!z || !z->x || !z->w) { if (z) { lzm_ctx_free(z->x); lzo999_free(z->w); free(z); } sr_seterr(err, errlen, "zfs: out of memory"); return NULL; }
    return z;
}

static void g_free3(void *state) { z3 *z = state; if (z) { lzm_ctx_free(z->x); lzo999_free(z->w); free(z); } }

static const sr_plugin SP3 = { "zfs", { 'V', 'G', 'Z', 'F', 'S', '0', '0', '3' }, 6, gen3, g_new3, g_free3, g_check3 };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int zfs_recognise(const vg_reader *c)
{
    unsigned char h[28];
    return c->size >= 28 && sr_rd(c, 0, h, 28) == VG_OK && memcmp(h, "ZFSF", 4) == 0 && rd32(h + 4) == 1 && rd32(h + 8) >= 1 &&
           rd32(h + 8) <= 256 && rd32(h + 12) >= 1 && rd32(h + 24) >= 28 && rd32(h + 24) < c->size;
}

static int zfs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    zarc a;
    if (zopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "zfs: out of memory"); goto done; }
    for (size_t i = 0; i < a.ne; ++i)
        if (sr_list_add(l, (const unsigned char *)a.e[i].name, strlen(a.e[i].name), a.e[i].content_at, a.e[i].ds, err, errlen) != VG_OK) goto done;
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    zfree(&a);
    return rc;
}

/* the RAW bytes [pos, to): the header, directory blocks and gaps */
static int raw_to(sr_build *b, const vg_reader *c, uint64_t *pos, uint64_t to, char *err, size_t errlen)
{
    if (to <= *pos) return VG_OK;
    if (sr_raw(b, c, *pos, to - *pos, err, errlen) != VG_OK) return VG_ERR;
    *pos = to;
    return VG_OK;
}

static int zfs_decode_v(const sr_plugin *SPv, const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    const int v3 = SPv == &SP3, v2 = SPv == &SP2 || v3;
    zarc a;
    if (zopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nsto = 0, nx = 0, nxm = 0, ny = 0, nym = 0, nx97 = 0, ny97 = 0, nkeep = 0, maxs = 1, maxd = 1;
    for (size_t i = 0; i < a.ne; ++i) {
        if (a.e[i].ss > maxs) maxs = a.e[i].ss;
        if (a.e[i].ds > maxd) maxd = a.e[i].ds;
    }
    unsigned char *src = malloc((size_t)maxs), *dec = malloc((size_t)maxd), *ops = malloc((size_t)maxs + 8);
    lzm_memory mem, memy;   /* (what LZO1X streams teach the next ones, and LZO1Y streams) */
    memset(&mem, 0, sizeof mem);
    mem.trust = 1;   /* each body is checked as its segment (sr_check) */
    memy = mem;
    sr_build *b = sr_build_new(SPv, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!src || !dec || !ops) { sr_seterr(err, errlen, "zfs: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < a.ne; ++i) {
        const zent *z = &a.e[i];
        if (!z->ss) continue;   /* (an empty file: no bytes of the container) */
        if (raw_to(b, c, &pos, z->off, err, errlen) != VG_OK) goto done;
        if (z->method == 0) {
            if (sr_stored(b, c, z->off, z->ss, err, errlen) != VG_OK) goto done;
            ++nsto;
            pos = z->off + z->ss;
            continue;
        }
        int y = z->method == 4;
        size_t on = 0, used = 0;
        uint64_t got = 0;
        char e2[256] = "";
        if (sr_rd(c, z->off, src, (size_t)z->ss) != VG_OK) { sr_seterr(err, errlen, "zfs: the archive does not read"); goto done; }
        if ((y ? lzt_lzo1y_split : lzt_lzo1x_split)(src, (size_t)z->ss, dec, 0, z->ds, ops, &on, &got, &used, e2, sizeof e2) || got != z->ds) {
            sr_seterr(err, errlen, "zfs: file %s does not decode to its %llu bytes %s", z->name, (unsigned long long)z->ds, e2); goto done;
        }
        int r = 0;
        if (v3 && used == z->ss) {   /* (1997's 999 and its corrections, when smaller than the ops) */
            lzo999 *w9 = ((z3 *)sr_build_state(b))->w;
            unsigned char *corr = NULL;
            size_t cn = 0;
            if (!lzo999_variant(w9, y ? LZO999_1Y : LZO999_1X, LZO999_V1997) && !lzo999_corrections(w9, src, (size_t)z->ss, dec, (size_t)z->ds, &corr, &cn) && cn < on) {
                uint32_t k9 = y ? K_Y97 : K_X97;
                r = sr_check(b, sr_build_count(b), k9, 0, src, z->ss, dec, z->ds, cn ? corr : NULL, cn, err, errlen);
                if (r > 0 && sr_put(b, k9, 0, z->ss, dec, z->ds, cn ? corr : NULL, cn, err, errlen) != VG_OK) r = -1;
                if (r > 0) { if (y) ++ny97; else ++nx97; }
            }
            free(corr);
            if (r < 0) goto done;
        }
        if (!r && used == z->ss && (!y || v2)) {
            unsigned char *body = NULL;
            size_t nbody = 0;
            uint32_t km = y ? K_LZO1YM : K_LZO1XM;
            int m = lzm_make(v3 ? ((z3 *)sr_build_state(b))->x : sr_build_state(b), y ? LZM_LZO1Y : LZM_LZO1X, ops, on, dec, 0, z->ds, y ? &memy : &mem, &body, &nbody, e2, sizeof e2);
            if (m < 0) { sr_seterr(err, errlen, "zfs: out of memory"); goto done; }
            if (m && nbody < on) {
                r = sr_check(b, sr_build_count(b), km, 0, src, z->ss, dec, z->ds, body, nbody, err, errlen);
                if (r > 0 && sr_put(b, km, 0, z->ss, dec, z->ds, body, nbody, err, errlen) != VG_OK) r = -1;
                if (r > 0) { if (y) ++nym; else ++nxm; }
            }
            free(body);
            if (r < 0) goto done;
        }
        if (!r && used == z->ss) {
            uint32_t k = y ? K_LZO1Y : K_LZO1X;
            r = sr_check(b, sr_build_count(b), k, 0, src, z->ss, dec, z->ds, ops, on, err, errlen);
            if (r < 0) goto done;
            if (r && sr_put(b, k, 0, z->ss, dec, z->ds, ops, on, err, errlen) != VG_OK) goto done;
            if (r) { if (y) ++ny; else ++nx; }
        }
        if (!r) {   /* (bytes after the stream's end, or a stream no generator makes again: kept) */
            if (sr_keep(b, src, z->ss, dec, z->ds, err, errlen) != VG_OK) goto done;
            ++nkeep;
        }
        pos = z->off + z->ss;
    }
    if (raw_to(b, c, &pos, c->size, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
    {
        if (v3) sr_seterr(err, errlen, "zfs: %llu stored files, %llu LZO1X by 1997's 999, %llu by the model, %llu by ops, %llu LZO1Y by 1997's 999, %llu by the model, %llu by ops, %llu kept",
                          (unsigned long long)nsto, (unsigned long long)nx97, (unsigned long long)nxm, (unsigned long long)nx, (unsigned long long)ny97,
                          (unsigned long long)nym, (unsigned long long)ny, (unsigned long long)nkeep);
        else sr_seterr(err, errlen, "zfs: %llu stored files, %llu LZO1X by the model, %llu LZO1X by ops, %llu LZO1Y by the model, %llu LZO1Y by ops, %llu kept",
                       (unsigned long long)nsto, (unsigned long long)nxm, (unsigned long long)nx, (unsigned long long)nym, (unsigned long long)ny,
                       (unsigned long long)nkeep);
    }
done:
    sr_build_free(b);
    free(src); free(dec); free(ops);
    zfree(&a);
    return rc;
}

static int zfs_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return zfs_decode_v(&SP, c, content, record, err, errlen); }
static int zfs3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return zfs_decode_v(&SP3, c, content, record, err, errlen); }
static uint64_t zfs3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP3, content, record, err, errlen); }
static void *zfs3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP3, content, record, err, errlen); }
static int zfs2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return zfs_decode_v(&SP2, c, content, record, err, errlen); }
static uint64_t zfs2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *zfs2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP2, content, record, err, errlen); }

static uint64_t zfs_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *zfs_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int zfs_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void zfs_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t zfs_record_kept(const vg_reader *record);
static uint64_t zfs2_record_kept(const vg_reader *record);
static uint64_t zfs3_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_zfs = {
    VG_PLUGIN_ABI, "ZFS", 1,
    "Interstate '76 .zfs archive (\"ZFSF\"): stored files, LZO1X files by the LZ model or their ops, LZO1Y files by their ops",
    zfs_recognise, zfs_list, zfs_decode, zfs_encoded_size, zfs_encoder_open, zfs_encode, zfs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zfs_record_kept
};

/* ---- arc-codecs2 (12-22): ZFS 2, LZO1Y files by the LZ model ---- */
const vg_plugin vg_plugin_zfs2 = {
    VG_PLUGIN_ABI, "ZFS", 2,
    "Interstate '76 .zfs archive (\"ZFSF\"): stored files, LZO1X and LZO1Y files by the LZ model or their ops; record ZFS/2",
    zfs_recognise, zfs_list, zfs2_decode, zfs2_encoded_size, zfs2_encoder_open, zfs_encode, zfs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zfs2_record_kept
};

/* ---- arc-codecs2-b (12-22): ZFS 3, LZO 1.0x's 999 made again from its corrections ---- */
const vg_plugin vg_plugin_zfs3 = {
    VG_PLUGIN_ABI, "ZFS", 3,
    "Interstate '76 .zfs archive (\"ZFSF\"): stored files, LZO1X and LZO1Y files as 1997's lzo 999 made them (corrections), else the LZ model or their ops; record ZFS/3",
    zfs_recognise, zfs_list, zfs3_decode, zfs3_encoded_size, zfs3_encoder_open, zfs_encode, zfs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zfs3_record_kept
};

/* ---- record_kept (vgplugin.h): every coded kind keeps ops (LZO1X, LZO1Y), a model's body (LZO1XM, LZO1YM) or the
 * predictor's corrections (X97, Y97); SR_KEEP keeps its bytes ---- */
static uint64_t zfs_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, NULL); }
static uint64_t zfs2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, NULL); }
static uint64_t zfs3_record_kept(const vg_reader *record) { return sr_record_kept(&SP3, record, 0, NULL); }
