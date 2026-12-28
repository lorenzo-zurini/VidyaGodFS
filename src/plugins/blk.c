/* blk.c - the BLK format plugin, version 1 (vgplugin.h): BioShock's and BioShock 2's bulk content files (.blk in
 * Content/BulkContent: 2-subbayLevel.blk, DynamicBulkFileTextures.blk, DynamicBulkFileTextures_0.blk, …), with SIDE
 * INPUT 1 the folder's Catalog.bdc. A listed-only format: every object's bulk data is one range of the .blk
 * (VG_IN_CONTAINER), so there is no decode and no encoder.
 *
 * A .blk has no header: it is the bulk data of the textures (their mips, as the engine streams them: raw, uncompressed)
 * and animation groups of the game's maps, each at a 32 KiB boundary, zeros between them and before the first. Where
 * each object's data is lives only in the catalog, which lists every .blk of its folder (BioShock 2 ships a text dump
 * of it, BulkContentCatalogText.txt: "ObjectName, ObjectPackage, ObjectDataFlags, RealDataOffset, DataSize,
 * ExportMapGUID").
 *
 * THE CATALOG (little-endian; a COMPACT INDEX is Unreal's: a byte of sign (0x80), "more" (0x40) and 6 bits, then bytes
 * of "more" (0x80) and 7 bits; a STRING is a compact index of UTF-16 characters, its NUL among them, then the
 * characters): a compact index 0, a 64-bit float (when it was made), 4 bytes, the number of .blk files (compact), then per
 * file: a 64-bit float, its name (a string), the number of its objects (compact), then per object: its name and its
 * package (strings), its flags, its offset in the .blk, its size, its size again and its export's index (32-bit each).
 * Every catalog seen (BioShock: 16 files; BioShock 2: 5 single-player, 1 multiplayer) has flags 0 and the two sizes
 * equal; anything else is refused (a layout not seen). The catalog must be read to its last byte.
 *
 * WHICH FILE OF THE CATALOG this .blk is: the plugin sees no names, so it is the catalog file whose objects end within
 * the last 32 KiB of the container (the end of its last object at most the container's size and less than 32 KiB
 * before it: BioShock 2's multiplayer file has 16 zero bytes after its last object). Exactly one file must fit: copies
 * of one file, byte for byte the same (its time, name and objects), are that file (BioShock 2's 2013 single-player
 * catalog lists each DLC file 27 times); two different files that fit, or none, refuse.
 *
 * MEMBERS: every object as "<package>/<name>" (UTF-16 made UTF-8; arcnames.h's rule: '/' and '\' separate folders, a
 * later object of the same path gets "~2"), its bytes the one range [offset, offset + size). Bytes in no member: the
 * zeros between objects and after the last.
 * Recognised (without the catalog): the first 32 KiB all zeros (no object starts before 32 KiB) and a byte other than 0
 * in the next 32 KiB (the first object starts at 32 KiB: in all 26 real files the first such byte is at 32,768 to
 * 50,816; arc-recognise, 12-22: without it CD audio tracks, whose 2-second pregap is 352,800 zero bytes, and files of
 * zeros were taken), and no disc's volume descriptor there (an ISO 9660 image has the same 32 KiB of zeros, its system
 * area, then "\1CD001" at 32 KiB; High Sierra's "CDROM" at 32 KiB + 9 and UDF's "BEA01", "NSR02", ... are refused too).
 * What it lists is unchanged, so the version stays. A weak signature: the converter offers .blk files only.
 *
 * Bounds (catalogs come from peers): a catalog of at most 64 MiB, read whole; at most 65536 files and VG_MAX_MEMBERS
 * objects in all; a string of at most 1024 characters; every object inside the container.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BLK_CATALOG_MAX (64u << 20)
#define BLK_FILES_MAX 65536u
#define BLK_STR_MAX 1024u
#define BLK_ALIGN 32768u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct cur { const unsigned char *p; size_t n, i; int bad; } cur;

/* Unreal's compact index; refused past 32 bits or negative where a count is read */
static int64_t cidx(cur *c)
{
    if (c->i >= c->n) { c->bad = 1; return 0; }
    unsigned b = c->p[c->i++];
    const int neg = (b & 0x80) != 0;
    uint64_t v = b & 0x3f;
    if (b & 0x40) {
        unsigned sh = 6;
        do {
            if (c->i >= c->n || sh > 27) { c->bad = 1; return 0; }
            b = c->p[c->i++];
            v |= (uint64_t)(b & 0x7f) << sh;
            sh += 7;
        } while (b & 0x80);
    }
    return neg ? -(int64_t)v : (int64_t)v;
}
static void skip(cur *c, size_t k) { if (c->n - c->i < k) c->bad = 1; else c->i += k; }
static uint32_t u32(cur *c) { if (c->n - c->i < 4) { c->bad = 1; return 0; } c->i += 4; return rd32(c->p + c->i - 4); }
/* a string: where its UTF-16 characters are (its NUL dropped) */
static const unsigned char *ustr(cur *c, size_t *chars)
{
    const int64_t k = cidx(c);
    if (c->bad || k < 1 || k > BLK_STR_MAX || c->n - c->i < (size_t)k * 2) { c->bad = 1; return NULL; }
    const unsigned char *s = c->p + c->i;
    c->i += (size_t)k * 2;
    if (s[2 * (k - 1)] || s[2 * (k - 1) + 1]) { c->bad = 1; return NULL; }   /* (its last character the NUL) */
    *chars = (size_t)k - 1;
    return s;
}

/* UTF-16 to UTF-8 (a lone surrogate as U+FFFD); the bytes written */
static size_t utf8_of(const unsigned char *s, size_t chars, char *o)
{
    size_t q = 0;
    for (size_t i = 0; i < chars; i++) {
        uint32_t u = (uint32_t)s[2 * i] | (uint32_t)s[2 * i + 1] << 8;
        if (u >= 0xD800 && u < 0xDC00 && i + 1 < chars) {
            const uint32_t w = (uint32_t)s[2 * i + 2] | (uint32_t)s[2 * i + 3] << 8;
            if (w >= 0xDC00 && w < 0xE000) { u = 0x10000 + ((u - 0xD800) << 10) + (w - 0xDC00); i++; }
            else u = 0xFFFD;
        } else if (u >= 0xD800 && u < 0xE000) u = 0xFFFD;
        if (u < 0x80) o[q++] = (char)u;
        else if (u < 0x800) { o[q++] = (char)(0xC0 | u >> 6); o[q++] = (char)(0x80 | (u & 63)); }
        else if (u < 0x10000) { o[q++] = (char)(0xE0 | u >> 12); o[q++] = (char)(0x80 | ((u >> 6) & 63)); o[q++] = (char)(0x80 | (u & 63)); }
        else { o[q++] = (char)(0xF0 | u >> 18); o[q++] = (char)(0x80 | ((u >> 12) & 63)); o[q++] = (char)(0x80 | ((u >> 6) & 63)); o[q++] = (char)(0x80 | (u & 63)); }
    }
    return q;
}

typedef struct bfile { size_t first, n; uint64_t end; size_t at, len; } bfile;   /* a catalog file: its objects, their end, its bytes */

/* One pass over the catalog: every file's objects counted and checked, each file's end; with `want` (a file's index),
 * that file's objects into e (names into the names buffer). VG_OK or VG_ERR. */
static int catalog_pass(const unsigned char *d, size_t n, bfile **files, size_t *nfiles, size_t want, vgarc_entry *e,
                        char *names, char *err, size_t errlen)
{
    cur c = { d, n, 0, 0 };
    if (cidx(&c) != 0 || c.bad) { seterr(err, errlen, "blk: not a bulk content catalog (Catalog.bdc)"); return VG_ERR; }
    skip(&c, 8 + 4);
    const int64_t nf = cidx(&c);
    if (c.bad || nf < 1 || nf > BLK_FILES_MAX) { seterr(err, errlen, "blk: the catalog lists no files it could hold"); return VG_ERR; }
    bfile *F = NULL;
    if (files) { F = calloc((size_t)nf, sizeof *F); if (!F) { seterr(err, errlen, "blk: out of memory"); return VG_ERR; } }
    size_t total = 0, q = 0;
    for (int64_t f = 0; f < nf; f++) {
        size_t k;
        const size_t fat = c.i;
        skip(&c, 8);
        ustr(&c, &k);
        const int64_t m = cidx(&c);
        if (c.bad || m < 0 || (uint64_t)m > VG_MAX_MEMBERS - total) { seterr(err, errlen, "blk: the catalog's file %lld does not read", (long long)f); free(F); return VG_ERR; }
        uint64_t end = 0;
        for (int64_t j = 0; j < m; j++) {
            size_t na, nb;
            const unsigned char *a = ustr(&c, &na), *b = ustr(&c, &nb);
            const uint32_t flags = u32(&c), off = u32(&c), size = u32(&c), size2 = u32(&c);
            u32(&c);   /* (its export's index) */
            if (c.bad) { seterr(err, errlen, "blk: the catalog's file %lld ends inside its objects", (long long)f); free(F); return VG_ERR; }
            if (flags || size != size2) {
                seterr(err, errlen, "blk: an object with flags %u and sizes %u, %u: a layout not seen", flags, size, size2);
                free(F); return VG_ERR;
            }
            if ((uint64_t)off + size > end) end = (uint64_t)off + size;
            if (e && (size_t)f == want) {
                char *o = names + q;
                size_t w = utf8_of(b, nb, o);
                o[w++] = '/';
                w += utf8_of(a, na, o + w);
                e[j].name = (const unsigned char *)o; e[j].name_n = w;
                e[j].at = size ? off : 0; e[j].n = size;
                q += w;
            }
        }
        if (F) { F[f].first = total; F[f].n = (size_t)m; F[f].end = end; F[f].at = fat; F[f].len = c.i - fat; }
        total += (size_t)m;
    }
    if (c.i != c.n) { seterr(err, errlen, "blk: %zu bytes after the catalog's last file", c.n - c.i); free(F); return VG_ERR; }
    if (files) { *files = F; *nfiles = (size_t)nf; }
    return VG_OK;
}

static int blk_recognise(const vg_reader *c)
{
    /* the first 32 KiB zeros and (arc-recognise, 12-22) the first object at 32 KiB: a byte other than 0 within the next
     * 32 KiB (or to the end) */
    if (c->size <= BLK_ALIGN) return 0;
    const size_t n = c->size < 2 * BLK_ALIGN ? (size_t)c->size : 2 * BLK_ALIGN;
    unsigned char *b = malloc(n);
    if (!b) return 0;
    int ok = c->read(c->ctx, 0, b, n) == VG_OK, any = 0;
    for (size_t i = 0; ok && i < BLK_ALIGN; i++) ok = b[i] == 0;
    for (size_t i = BLK_ALIGN; ok && !any && i < n; i++) any = b[i] != 0;
    /* (a disc image has the same 32 KiB of zeros, its system area, then its volume descriptors at 32 KiB: an ISO 9660,
     * High Sierra or UDF identifier there is a disc's, never bulk data) */
    static const char *const VD[] = { "CD001", "CDROM", "BEA01", "NSR02", "NSR03", "TEA01", "BOOT2", "CDW02" };
    for (size_t k = 0; ok && any && n >= BLK_ALIGN + 14 && k < sizeof VD / sizeof VD[0]; ++k)
        if (!memcmp(b + BLK_ALIGN + 1, VD[k], 5) || !memcmp(b + BLK_ALIGN + 9, VD[k], 5)) ok = 0;
    free(b);
    return ok && any;
}

static int blk_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const vg_reader *cat = &sides[0];
    if (cat->size < 16 || cat->size > BLK_CATALOG_MAX) { seterr(err, errlen, "blk: a catalog of %llu bytes is not one read", (unsigned long long)cat->size); return VG_ERR; }
    unsigned char *d = malloc((size_t)cat->size);
    bfile *F = NULL;
    size_t nf = 0;
    vgarc_entry *e = NULL;
    char *names = NULL;
    int rc = VG_ERR;
    if (!d) { seterr(err, errlen, "blk: out of memory"); return VG_ERR; }
    if (cat->read(cat->ctx, 0, d, (size_t)cat->size) != VG_OK) { seterr(err, errlen, "blk: the catalog does not read"); goto done; }
    if (catalog_pass(d, (size_t)cat->size, &F, &nf, 0, NULL, NULL, err, errlen)) goto done;
    size_t pick = nf;
    for (size_t f = 0; f < nf; f++) {
        if (!F[f].n || F[f].end > c->size || c->size - F[f].end >= BLK_ALIGN) continue;
        if (pick != nf) {
            /* (a copy of the same file, byte for byte, is that file: BioShock 2's 2013 catalog lists its DLC files 27 times) */
            if (F[f].len == F[pick].len && memcmp(d + F[f].at, d + F[pick].at, F[f].len) == 0) continue;
            seterr(err, errlen, "blk: two of the catalog's files fit a container of %llu bytes", (unsigned long long)c->size);
            goto done;
        }
        pick = f;
    }
    if (pick == nf) { seterr(err, errlen, "blk: none of the catalog's %zu files ends where this container does (%llu bytes)", nf, (unsigned long long)c->size); goto done; }
    e = calloc(F[pick].n, sizeof *e);
    names = malloc((size_t)cat->size * 2 + 16);   /* (UTF-8 of UTF-16: at most 3 bytes for 2, plus a '/' per object) */
    if (!e || !names) { seterr(err, errlen, "blk: out of memory"); goto done; }
    if (catalog_pass(d, (size_t)cat->size, NULL, NULL, pick, e, names, err, errlen)) goto done;
    rc = vgarc_emit(e, F[pick].n, 0, VG_IN_CONTAINER, "blk", fn, user, err, errlen);
done:
    free(names); free(e); free(F); free(d);
    return rc;
}

const vg_plugin vg_plugin_blk = {
    VG_PLUGIN_ABI, "BLK", 1,
    "BioShock and BioShock 2 bulk content (.blk; side 1: the folder's Catalog.bdc): each object's bulk data (textures' mips, animation groups) a member",
    blk_recognise, NULL, NULL, NULL, NULL, NULL, NULL,
    1, blk_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
