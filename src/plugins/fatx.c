/* fatx.c - the FATX format plugin, version 1 (vgplugin.h): the Xbox's file system, on a whole Xbox hard disk (the guest
 * disk of xemu's QCOW2 image: its partitions at their fixed places) or on one partition or memory unit image. A listed
 * format: every file is ranges of the image. It reads no side inputs.
 *
 * THE FORMAT (the Xbox's FATX, as xboxdevwiki and the real disk describe it; little-endian). A PARTITION begins with a
 * 4 KiB header: "FATX", the volume id, the sectors per cluster (512-byte sectors; 32 on the hard disk: 16 KiB clusters),
 * the root directory's first cluster (1), then 0xFF filler. Its FAT follows at 4 KiB: one entry per cluster, 16-bit when
 * the partition has fewer than 0xFFF0 clusters, else 32-bit (clusters = (partition size - 4 KiB) / cluster size, as
 * the disk's own FATs fit), padded to a multiple of 4 KiB; entry 0 is the media byte, a free cluster 0, a chain's end
 * 0xFFF8-0xFFFF (0xFFFFFFF8-0xFFFFFFFF). Clusters are numbered from 1, cluster 1 the first after the FAT. A DIRECTORY is
 * a chain of clusters of 64-byte entries: the name's length (0x00 or 0xFF: the end; 0xE5: deleted), attributes (0x10 a
 * directory), the name (42 bytes), the first cluster, the size, and three FAT timestamps.
 * THE HARD DISK (no partition table: the Xbox's fixed layout): the config area (0 to 0x80000), X 0x80000, Y 0x2EE80000, Z
 * 0x5DC80000 (cache, 0x2EE00000 bytes each), C 0x8CA80000 (system, 0x1F400000), E 0xABE80000 (data, 0x1312D6000), and
 * F from 0x1DD156000 to the disk's end when a FATX header is there (larger disks).
 *
 * MEMBERS: a whole disk's partitions as folders "X", "Y", "Z", "C", "E" (and "F"), every directory and file under its
 * name; one partition's image: its files at the top. A file is the clusters its FAT chain names (contiguous ones as one
 * extent), its last cut to the size. Names are bytes as they are (UTF-8 when valid, else Windows-1252), '/' '\' and
 * control bytes as %XX, "." and ".." as %2E...; a name taken twice in a folder gets "~2".
 *
 * Bounds: at most 2^22 members, a chain at most its size's clusters (a longer one, a cycle, a cluster past the
 * partition or a free one in a chain: the file or directory is refused), directories at most 64 deep, each directory
 * read once.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "fatx"
#define MAX_DEPTH 64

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
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- a partition ---------------------------------------------------------------------------------------------- */

typedef struct part {
    uint64_t at, size, cs, data;   /* where it is, its bytes, the cluster size, where cluster 1 begins */
    uint32_t ncl, root;
    int fat32;
    unsigned char *fat;            /* the FAT, whole */
    size_t fatn;
    unsigned char *seen;           /* directories read (by cluster) */
    uint32_t *stamp, file;         /* the file whose chain last passed each cluster (a chain that loops)*/
} part;

static int part_open(const vg_reader *c, uint64_t at, uint64_t size, part *P)
{
    memset(P, 0, sizeof *P);
    unsigned char h[16];
    if (size < 8192 || rd(c, at, h, 16) != VG_OK || memcmp(h, "FATX", 4) != 0) return VG_ERR;
    uint32_t spc = le32(h + 8);
    if (spc == 0 || spc > 1024 || (spc & (spc - 1))) return VG_ERR;
    P->at = at; P->size = size; P->cs = 512ull * spc; P->root = le32(h + 12);
    uint64_t ncl = (size - 4096) / P->cs;
    if (ncl == 0 || ncl > 0x0FFFFFF0u) return VG_ERR;
    P->ncl = (uint32_t)ncl;
    P->fat32 = ncl >= 0xFFF0;
    uint64_t fn = ((uint64_t)ncl + 1) * (P->fat32 ? 4u : 2u);
    fn = (fn + 4095) & ~(uint64_t)4095;
    P->data = 4096 + fn;
    if (P->data >= size || fn > (256u << 20)) return VG_ERR;
    P->fatn = (size_t)fn;
    P->fat = malloc(P->fatn);
    P->seen = calloc((size_t)ncl + 2, 1);
    P->stamp = calloc((size_t)ncl + 2, sizeof *P->stamp);
    if (!P->fat || !P->seen || !P->stamp || rd(c, at + 4096, P->fat, P->fatn) != VG_OK) { free(P->fat); free(P->seen); free(P->stamp); return VG_ERR; }
    if (P->root == 0 || P->root > ncl) { free(P->fat); free(P->seen); free(P->stamp); return VG_ERR; }
    return VG_OK;
}
static void part_close(part *P) { free(P->fat); free(P->seen); free(P->stamp); memset(P, 0, sizeof *P); }

static uint32_t fat_next(const part *P, uint32_t cl)
{
    if (P->fat32) { uint32_t v = le32(P->fat + 4ull * cl); return v >= 0xFFFFFFF0u ? 0xFFFFFFFFu : v; }
    uint32_t v = (uint32_t)P->fat[2ull * cl] | (uint32_t)P->fat[2ull * cl + 1] << 8;
    return v >= 0xFFF0 ? 0xFFFFFFFFu : v;
}
static uint64_t cl_at(const part *P, uint32_t cl) { return P->at + P->data + (uint64_t)(cl - 1) * P->cs; }

/* ---- the listing ---------------------------------------------------------------------------------------------- */

typedef struct ment { char *path; uint32_t kind; uint64_t size; size_t x0, nx; } ment;
typedef struct lst {
    ment *m; size_t n, cap;
    vg_extent *x; size_t nx, capx;
    int oom;
} lst;

static void add_x(lst *L, uint64_t at, uint64_t n)
{
    if (L->nx && L->x[L->nx - 1].at + L->x[L->nx - 1].n == at) { L->x[L->nx - 1].n += n; return; }
    if (L->nx == L->capx) {
        size_t c = L->capx ? L->capx * 2 : 1024;
        vg_extent *q = realloc(L->x, c * sizeof *q);
        if (!q) { L->oom = 1; return; }
        L->x = q; L->capx = c;
    }
    L->x[L->nx].at = at; L->x[L->nx].n = n; L->nx++;
}
static ment *add_m(lst *L, const char *path, uint32_t kind)
{
    if (L->n >= VG_MAX_MEMBERS) { L->oom = 2; return NULL; }
    if (L->n == L->cap) {
        size_t c = L->cap ? L->cap * 2 : 256;
        ment *q = realloc(L->m, c * sizeof *q);
        if (!q) { L->oom = 1; return NULL; }
        L->m = q; L->cap = c;
    }
    ment *e = &L->m[L->n];
    e->path = strdup(path);
    if (!e->path) { L->oom = 1; return NULL; }
    e->kind = kind; e->size = 0; e->x0 = L->nx; e->nx = 0;
    L->n++;
    return e;
}

/* the chain of a file of `size` bytes from cl: its extents into L (the member's last); VG_OK or VG_ERR */
static int chain_extents(part *P, uint32_t cl, uint64_t size, lst *L, ment *e)
{
    uint64_t need = (size + P->cs - 1) / P->cs, left = size;
    P->file++;
    for (uint64_t k = 0; k < need; ++k) {
        if (cl < 1 || cl > P->ncl || P->stamp[cl] == P->file) return VG_ERR;
        P->stamp[cl] = P->file;
        uint64_t take = left < P->cs ? left : P->cs;
        add_x(L, cl_at(P, cl), take);
        left -= take;
        if (k + 1 < need) {
            uint32_t nx = fat_next(P, cl);
            if (nx == 0xFFFFFFFFu || nx == 0) return VG_ERR;
            cl = nx;
        }
    }
    e->nx = L->nx - e->x0;
    e->size = size;
    return L->oom ? VG_ERR : VG_OK;
}

/* a name into out (room 42 * 3 + 8): bytes as %XX where a path may not have them */
static size_t clean_name(const unsigned char *s, size_t n, char *out)
{
    size_t k = 0;
    int dots = 1;
    for (size_t i = 0; i < n; ++i) if (s[i] != '.') dots = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned ch = s[i];
        if (ch < 0x20 || ch == 0x7F || ch == '/' || ch == '\\' || ch == '%' || (dots && n <= 2)) k += (size_t)sprintf(out + k, "%%%02X", ch);
        else out[k++] = (char)ch;
    }
    out[k] = 0;
    return k;
}

/* cp1252 bytes to UTF-8 unless valid UTF-8 (in place into out) */
static void to_utf8(const char *in, char *out, size_t cap)
{
    const unsigned char *s = (const unsigned char *)in;
    size_t n = strlen(in), i = 0, k = 0;
    int valid = 1;
    while (i < n && valid) {
        unsigned c = s[i];
        size_t L = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
        if (!L || i + L > n) { valid = 0; break; }
        for (size_t j = 1; j < L; ++j) if ((s[i + j] & 0xC0) != 0x80) valid = 0;
        i += L;
    }
    if (valid) { snprintf(out, cap, "%s", in); return; }
    static const unsigned short W[32] = { 0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
                                          0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178 };
    for (i = 0; i < n && k + 8 < cap; ++i) {
        unsigned c = s[i];
        if (c < 0x80) { out[k++] = (char)c; continue; }
        unsigned u = c >= 0xA0 ? c : W[c - 0x80];
        if (!u) { k += (size_t)snprintf(out + k, cap - k, "%%%02X", c); continue; }
        if (u < 0x800) { out[k++] = (char)(0xC0 | u >> 6); out[k++] = (char)(0x80 | (u & 63)); }
        else { out[k++] = (char)(0xE0 | u >> 12); out[k++] = (char)(0x80 | (u >> 6 & 63)); out[k++] = (char)(0x80 | (u & 63)); }
    }
    out[k] = 0;
}

static int has_path(const lst *L, size_t from, const char *p)
{
    for (size_t i = from; i < L->n; ++i) if (strcmp(L->m[i].path, p) == 0) return 1;
    return 0;
}

/* directory `cl` of P under `base` ("" or "X/..."): its entries into L, recursively */
static int walk_dir(const vg_reader *c, part *P, uint32_t cl, const char *base, int depth, lst *L, char *err, size_t errlen)
{
    if (depth > MAX_DEPTH) { seterr(err, errlen, WHO ": directories nested past %d", MAX_DEPTH); return VG_ERR; }
    if (cl < 1 || cl > P->ncl || P->seen[cl]) { seterr(err, errlen, WHO ": a directory chain that loops or leaves the partition"); return VG_ERR; }
    size_t first = L->n;
    unsigned char *buf = malloc((size_t)P->cs);
    if (!buf) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    int rc = VG_ERR, end = 0;
    for (uint64_t guard = 0; !end; ++guard) {
        if (cl < 1 || cl > P->ncl || P->seen[cl] || guard > P->ncl) { seterr(err, errlen, WHO ": a directory chain that loops or leaves the partition"); goto out; }
        P->seen[cl] = 1;
        if (rd(c, cl_at(P, cl), buf, (size_t)P->cs) != VG_OK) { seterr(err, errlen, WHO ": a directory cluster past the image"); goto out; }
        for (uint64_t o = 0; o + 64 <= P->cs; o += 64) {
            const unsigned char *e = buf + o;
            unsigned nl = e[0];
            if (nl == 0x00 || nl == 0xFF) { end = 1; break; }
            if (nl == 0xE5) continue;
            if (nl > 42) { seterr(err, errlen, WHO ": a name of %u bytes", nl); goto out; }
            char nm[42 * 3 + 8], u8[42 * 9 + 8], path[VG_MAX_PATH];
            clean_name(e + 2, nl, nm);
            to_utf8(nm, u8, sizeof u8);
            int k = snprintf(path, sizeof path, "%s%s%s", base, *base ? "/" : "", u8);
            if (k < 0 || (size_t)k >= sizeof path - 8) { seterr(err, errlen, WHO ": a path too long"); goto out; }
            for (int dup = 2; has_path(L, first, path); ++dup) snprintf(path + k, 8, "~%d", dup);
            uint32_t fc = le32(e + 44);
            uint64_t sz = le32(e + 48);
            if (e[1] & 0x10) {
                ment *m = add_m(L, path, VG_DIR);
                if (!m) { seterr(err, errlen, WHO ": out of memory or too many members"); goto out; }
                if (walk_dir(c, P, fc, path, depth + 1, L, err, errlen) != VG_OK) goto out;
            } else {
                ment *m = add_m(L, path, VG_FILE);
                if (!m) { seterr(err, errlen, WHO ": out of memory or too many members"); goto out; }
                if (sz && chain_extents(P, fc, sz, L, m) != VG_OK) { seterr(err, errlen, WHO ": %s: a cluster chain that does not hold its size", path); goto out; }
            }
        }
        if (!end) {
            uint32_t nx = fat_next(P, cl);
            if (nx == 0xFFFFFFFFu) end = 1;
            else cl = nx;
        }
    }
    rc = VG_OK;
out:
    free(buf);
    return rc;
}

/* ---- the image's partitions ------------------------------------------------------------------------------------ */

static const struct { const char *name; uint64_t at, size; } HDD[] = {
    { "X", 0x80000ull, 0x2EE00000ull }, { "Y", 0x2EE80000ull, 0x2EE00000ull }, { "Z", 0x5DC80000ull, 0x2EE00000ull },
    { "C", 0x8CA80000ull, 0x1F400000ull }, { "E", 0xABE80000ull, 0x1312D6000ull },
};
#define F_AT 0x1DD156000ull

static int is_fatx(const vg_reader *c, uint64_t at)
{
    unsigned char h[4];
    return rd(c, at, h, 4) == VG_OK && memcmp(h, "FATX", 4) == 0;
}
/* 1: a whole Xbox hard disk; 2: one partition; 0: neither */
static int kind_of(const vg_reader *c)
{
    if (is_fatx(c, 0)) return 2;
    if (c->size >= F_AT && is_fatx(c, HDD[3].at) && is_fatx(c, HDD[4].at)) return 1;
    return 0;
}

static int ment_cmp(const void *a, const void *b) { return strcmp(((const ment *)a)->path, ((const ment *)b)->path); }

static int fatx_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    int k = kind_of(c);
    if (!k) { seterr(err, errlen, WHO ": not a FATX partition or an Xbox hard disk"); return VG_ERR; }
    lst L;
    memset(&L, 0, sizeof L);
    int rc = VG_ERR;
    part P;
    memset(&P, 0, sizeof P);
    if (k == 2) {
        if (part_open(c, 0, c->size, &P) != VG_OK) { seterr(err, errlen, WHO ": a partition header that does not fit"); goto out; }
        if (walk_dir(c, &P, P.root, "", 0, &L, err, errlen) != VG_OK) goto out;
        part_close(&P);
    } else {
        for (int i = 0; i < 6; ++i) {
            const char *nm = i < 5 ? HDD[i].name : "F";
            uint64_t at = i < 5 ? HDD[i].at : F_AT, size = i < 5 ? HDD[i].size : (c->size > F_AT ? c->size - F_AT : 0);
            if (!size || !is_fatx(c, at)) continue;   /* (an unformatted partition: no folder) */
            if (at + size > c->size) { seterr(err, errlen, WHO ": partition %s past the disk's end", nm); goto out; }
            if (part_open(c, at, size, &P) != VG_OK) { seterr(err, errlen, WHO ": partition %s's header does not fit", nm); goto out; }
            if (!add_m(&L, nm, VG_DIR)) { seterr(err, errlen, WHO ": out of memory"); goto out; }
            if (walk_dir(c, &P, P.root, nm, 0, &L, err, errlen) != VG_OK) goto out;
            part_close(&P);
        }
    }
    if (L.oom) { seterr(err, errlen, WHO ": out of memory or too many members"); goto out; }
    qsort(L.m, L.n, sizeof *L.m, ment_cmp);
    for (size_t i = 0; i < L.n; ++i) {
        const ment *e = &L.m[i];
        vg_member M = { e->path, e->kind == VG_DIR ? 0 : e->size, e->kind, VG_IN_CONTAINER, NULL, e->nx, e->nx ? L.x + e->x0 : NULL };
        int r = fn(user, &M);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, WHO ": the listing was refused"); goto out; }
    }
    rc = VG_OK;
out:
    part_close(&P);
    for (size_t i = 0; i < L.n; ++i) free(L.m[i].path);
    free(L.m); free(L.x);
    return rc;
}

static int fatx_recognise(const vg_reader *c)
{
    int k = kind_of(c);
    if (!k) return 0;
    part P;
    if (part_open(c, k == 2 ? 0 : HDD[3].at, k == 2 ? c->size : HDD[3].size, &P) != VG_OK) return 0;
    part_close(&P);
    return 1;
}

const vg_plugin vg_plugin_fatx = {
    VG_PLUGIN_ABI, "FATX", 1,
    "The Xbox's FATX file system: a whole Xbox hard disk (partitions X, Y, Z, C, E, F at their fixed places) or one "
    "partition or memory unit image; every directory and file as ranges of the image",
    fatx_recognise, fatx_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
