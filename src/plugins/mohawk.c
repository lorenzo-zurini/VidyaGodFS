/* mohawk.c - the MOHAWK format plugin, version 1 (vgplugin.h): Cyan's Mohawk archives (Myst Masterpiece Edition's
 * .DAT files, Riven's .MHK files, as ScummVM's MohawkArchive reads them). Listed only: every resource is one range of
 * the archive. It reads no side inputs.
 *
 * THE FORMAT (big-endian): "MHWK", the archive's length less 8 (32-bit), "RSRC", a version (16-bit, 0x100), a 16-bit
 * compaction field, the archive's length (32-bit), the RESOURCE DIRECTORY's offset (32-bit), and the FILE TABLE's
 * offset from the directory and its length (16-bit each). The directory: the name strings' offset (from the directory)
 * and the number of types (16-bit each), then per type its tag (4 bytes: "PICT", "tMOV", "tWAV", …), its resource
 * table's offset and its name table's offset (from the directory, 16-bit each). A resource table: a count, then per
 * resource its id and its file's number in the file table (from 1; 16-bit each). A name table: a count, then per name
 * its string's offset (from the strings) and the file's number it names. The file table: a count (32-bit), then per
 * file its offset (32-bit), its size (24-bit: 16-bit low, 8-bit high), a flags byte (its low 3 bits the size's bits 24
 * to 26) and 16 bits more.
 *
 * MEMBERS: every resource as "TAG/NNNNN" (its id, five digits; then " " and its name when the name table names it, any
 * '/' or '\' in the name as %2F and %5C), its range the file's: from its offset, its size, but never past the next
 * file's offset or the directory (Riven's tMOV entries state sizes past their movies, as ScummVM notes; the next file is
 * where the movie ends). A file no resource names is "files/NNNNN" (its number). Recognised: "MHWK" and "RSRC", the two
 * lengths the archive's, and a directory and file table that lie inside it.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "mohawk"
#define MHK_DIR_MAX (64u << 20)
#define MHK_REACH (5ull * 65536 + 8)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static uint32_t be16(const unsigned char *p) { return (uint32_t)p[0] << 8 | p[1]; }
static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

typedef struct mfile { uint64_t at, n; int named; } mfile;

static int cmp_u64(const void *a, const void *b)
{
    const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* the directory region (from the directory's offset to the file table's end) read whole */
static int load(const vg_reader *c, unsigned char **dir, uint64_t *dat, size_t *dn, size_t *ft, char *err, size_t errlen)
{
    unsigned char h[28];
    if (c->size < 28 || c->size > UINT32_MAX || rd(c, 0, h, 28) != VG_OK || memcmp(h, "MHWK", 4) != 0 || memcmp(h + 8, "RSRC", 4) != 0) {
        seterr(err, errlen, WHO ": not a Mohawk archive (\"MHWK\", \"RSRC\")");
        return VG_ERR;
    }
    const uint64_t at = be32(h + 20);
    const uint32_t fto = be16(h + 24), fts = be16(h + 26);
    if ((uint64_t)be32(h + 4) + 8 != c->size || be32(h + 16) != c->size || at < 28 || at > c->size) {
        seterr(err, errlen, WHO ": its lengths are not the archive's");
        return VG_ERR;
    }
    /* the region: the directory's types and tables, the strings and the file table (all within 64 KiB of offsets
     * from the directory, plus the file table's entries) */
    uint64_t end = at + (uint64_t)fto + 4;
    if (end > c->size) { seterr(err, errlen, WHO ": the file table lies past the end"); return VG_ERR; }
    unsigned char cnt[4];
    if (rd(c, at + fto, cnt, 4) != VG_OK) return VG_ERR;
    const uint64_t nf = be32(cnt);
    if (nf > VG_MAX_MEMBERS || nf * 10 > c->size - end) { seterr(err, errlen, WHO ": a file table of %llu files", (unsigned long long)nf); return VG_ERR; }
    end += nf * 10;
    uint64_t want = end - at;
    if (want < MHK_REACH) want = MHK_REACH;   /* (16-bit offsets and counts reach this far) */
    if (want > c->size - at) want = c->size - at;
    if (want > MHK_DIR_MAX) { seterr(err, errlen, WHO ": a directory of %llu bytes", (unsigned long long)want); return VG_ERR; }
    (void)fts;
    unsigned char *d = malloc((size_t)want);
    if (!d) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (rd(c, at, d, (size_t)want) != VG_OK) { free(d); seterr(err, errlen, WHO ": the directory does not read"); return VG_ERR; }
    *dir = d;
    *dat = at;
    *dn = (size_t)want;
    *ft = fto;
    return VG_OK;
}

static int parse(const vg_reader *c, vgarc_entry **out, size_t *nout, char **names, char *err, size_t errlen)
{
    unsigned char *d;
    uint64_t at;
    size_t dn, ft;
    if (load(c, &d, &at, &dn, &ft, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    mfile *F = NULL;
    vgarc_entry *e = NULL;
    char *nm = NULL;
    size_t ne = 0, cap = 0, nmn = 0, nmcap = 0;
    const uint32_t nf = be32(d + ft);
    F = calloc(nf ? nf : 1, sizeof *F);
    uint64_t *sorted = calloc(nf + 2, sizeof *sorted);
    if (!F || !sorted) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    for (uint32_t i = 0; i < nf; ++i) {
        const unsigned char *r = d + ft + 4 + 10 * (size_t)i;
        F[i].at = be32(r);
        F[i].n = (uint64_t)be16(r + 4) | (uint64_t)r[6] << 16 | (uint64_t)(r[7] & 7) << 24;
        if (F[i].at > c->size) { seterr(err, errlen, WHO ": file %u lies past the end", i + 1); goto done; }
        sorted[i] = F[i].at;
    }
    sorted[nf] = at;
    sorted[nf + 1] = c->size;
    qsort(sorted, nf + 2, sizeof *sorted, cmp_u64);
    for (uint32_t i = 0; i < nf; ++i) {   /* (the least bound above its offset: binary search) */
        size_t lo = 0, hi = nf + 2;
        while (lo < hi) { const size_t mid = lo + (hi - lo) / 2; if (sorted[mid] <= F[i].at) lo = mid + 1; else hi = mid; }
        const uint64_t lim = lo < nf + 2 ? sorted[lo] : c->size;
        if (F[i].n > lim - F[i].at) F[i].n = lim - F[i].at;
    }
    if (dn < 4) goto badd;
    const uint32_t sto = be16(d), nt = be16(d + 2);
    if (4 + 8ull * nt > dn) goto badd;
    for (uint32_t t = 0; t < nt; ++t) {
        const unsigned char *ty = d + 4 + 8 * (size_t)t;
        const uint32_t rto = be16(ty + 4), nto = be16(ty + 6);
        if ((size_t)rto + 2 > dn || (size_t)nto + 2 > dn) goto badd;
        const uint32_t nr = be16(d + rto), nn = be16(d + nto);
        if ((size_t)rto + 2 + 4ull * nr > dn || (size_t)nto + 2 + 4ull * nn > dn) goto badd;
        for (uint32_t k = 0; k < nr; ++k) {
            const uint32_t id = be16(d + rto + 2 + 4 * k), ix = be16(d + rto + 4 + 4 * k);
            if (!ix || ix > nf) { seterr(err, errlen, WHO ": a resource names file %u of %u", ix, nf); goto done; }
            char path[600];
            int pl = snprintf(path, sizeof path, "%c%c%c%c/%05u", ty[0], ty[1], ty[2], ty[3], id);
            for (int q = 0; q < 4; ++q) if (ty[q] == '/' || ty[q] == '\\' || ty[q] < 0x20) path[q] = '_';
            for (uint32_t j = 0; j < nn; ++j) {
                if (be16(d + nto + 4 + 4 * j) != ix) continue;
                const size_t so = (size_t)sto + be16(d + nto + 2 + 4 * j);
                if (so >= dn) goto badd;
                path[pl++] = ' ';
                for (size_t s = so; s < dn && d[s] && pl < 590; ++s) {
                    if (d[s] == '/' || d[s] == '\\') pl += snprintf(path + pl, sizeof path - (size_t)pl, "%%%02X", d[s]);
                    else path[pl++] = (char)d[s];
                }
                path[pl] = 0;
                break;
            }
            F[ix - 1].named = 1;
            if (nmn + (size_t)pl + 1 > nmcap) {
                size_t c2 = nmcap ? nmcap * 2 : 65536;
                while (c2 < nmn + (size_t)pl + 1) c2 *= 2;
                char *q = realloc(nm, c2);
                if (!q) { seterr(err, errlen, WHO ": out of memory"); goto done; }
                nm = q;
                nmcap = c2;
            }
            if (ne == cap) {
                cap = cap ? cap * 2 : 256;
                vgarc_entry *q = realloc(e, cap * sizeof *q);
                if (!q) { seterr(err, errlen, WHO ": out of memory"); goto done; }
                e = q;
            }
            memcpy(nm + nmn, path, (size_t)pl);
            memset(&e[ne], 0, sizeof e[ne]);
            e[ne].name = (const unsigned char *)(uintptr_t)nmn;   /* (an offset until the names stop moving) */
            e[ne].name_n = (size_t)pl;
            e[ne].at = F[ix - 1].n ? F[ix - 1].at : 0;
            e[ne].n = F[ix - 1].n;
            ++ne;
            nmn += (size_t)pl;
            if (ne > VG_MAX_MEMBERS) { seterr(err, errlen, WHO ": too many resources"); goto done; }
        }
    }
    for (uint32_t i = 0; i < nf; ++i) {
        if (F[i].named) continue;
        char path[32];
        const int pl = snprintf(path, sizeof path, "files/%05u", i + 1);
        if (nmn + (size_t)pl + 1 > nmcap) {
            size_t c2 = nmcap ? nmcap * 2 : 65536;
            while (c2 < nmn + (size_t)pl + 1) c2 *= 2;
            char *q = realloc(nm, c2);
            if (!q) { seterr(err, errlen, WHO ": out of memory"); goto done; }
            nm = q;
            nmcap = c2;
        }
        if (ne == cap) {
            cap = cap ? cap * 2 : 256;
            vgarc_entry *q = realloc(e, cap * sizeof *q);
            if (!q) { seterr(err, errlen, WHO ": out of memory"); goto done; }
            e = q;
        }
        memcpy(nm + nmn, path, (size_t)pl);
        memset(&e[ne], 0, sizeof e[ne]);
        e[ne].name = (const unsigned char *)(uintptr_t)nmn;
        e[ne].name_n = (size_t)pl;
        e[ne].at = F[i].n ? F[i].at : 0;
        e[ne].n = F[i].n;
        ++ne;
        nmn += (size_t)pl;
    }
    for (size_t i = 0; i < ne; ++i) e[i].name = (const unsigned char *)nm + (uintptr_t)e[i].name;
    *out = e;
    *nout = ne;
    *names = nm;
    e = NULL;
    nm = NULL;
    rc = VG_OK;
    goto done;
badd:
    seterr(err, errlen, WHO ": the resource directory does not add up");
done:
    free(d);
    free(F);
    free(sorted);
    free(e);
    free(nm);
    return rc;
}

static int mh_recognise(const vg_reader *c)
{
    vgarc_entry *e = NULL;
    size_t n;
    char *nm = NULL;
    if (parse(c, &e, &n, &nm, NULL, 0) != VG_OK) return 0;
    free(e);
    free(nm);
    return 1;
}
static int mh_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e = NULL;
    size_t n;
    char *nm = NULL;
    if (parse(c, &e, &n, &nm, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(e);
    free(nm);
    return rc;
}

const vg_plugin vg_plugin_mohawk = {
    VG_PLUGIN_ABI, "MOHAWK", 1,
    "Cyan's Mohawk archive (\"MHWK\": Myst Masterpiece Edition .DAT, Riven .MHK): typed resources, each a range",
    mh_recognise, mh_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
