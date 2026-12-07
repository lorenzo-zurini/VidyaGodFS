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
 * Not read by version 1: an encrypted Wii disc (the library takes Wii discs decrypted, as the user decided 2026-11-29),
 * and the GameCube's multi-disc FST sharing (a second disc's FST is read like any other).
 */
#include "arcnames.h"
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

/* shift 0: a GameCube disc (byte offsets); 2: a Wii partition's decrypted data (offsets in 4-byte units) */
static int list_shift(const vg_reader *r, unsigned shift, vg_member_fn fn, void *user, char *err, size_t errlen)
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
    for (size_t i = 0; i < ne; ++i) e[i].name = (const unsigned char *)paths.p + path_at[i];
    rc = vgarc_emit(e, ne, 0, VG_IN_CONTAINER, shift ? "wiipart" : "gcm", fn, user, err, errlen);
done:
    free(t); free(e); free(path_at); free(stack); free(stack_end); free(stack_len); free(paths.p); free(cur.p);
    return rc;
}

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
};

const vg_plugin vg_plugin_gcm = {
    VG_PLUGIN_ABI, "GCM", 1,
    "Nintendo GameCube disc image: its system files and FST file system (listed, not coded)",
    gcm_recognise, gcm_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL,
};
