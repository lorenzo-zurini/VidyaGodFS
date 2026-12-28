/* rvz.c - the RVZ format plugin, version 1 (vgplugin.h): Dolphin's RVZ disc images of GameCube and Wii discs. It reads
 * no side inputs.
 *
 * THE FORMAT (big-endian; Dolphin's docs/WiaAndRvz.md describes it). A 0x48-byte file head ("RVZ\x01", versions, the
 * disc struct's size and SHA-1, the ISO's and the file's sizes, the head's SHA-1), the DISC STRUCT (disc type, method,
 * level, chunk size, the disc's first 0x80 bytes, where the partition entries, the raw-data entries and the group
 * entries are; the latter two compressed by the method), then GROUPS of compressed data at 4-byte aligned offsets.
 * The disc is described by RAW-DATA entries (a disc range, kept as it is; its start rounded down to 32 KiB) and, on a
 * Wii disc, PARTITION entries (two data runs per partition, pd[0] and pd[1], of 32 KiB sectors whose data is kept
 * DECRYPTED and without hashes: 0x7C00 bytes a sector). Each entry names its groups; a group holds a chunk of its data
 * (chunk_size bytes of raw data, or chunk_size / 0x8000 sectors of partition data). A group's entry: its offset / 4, its
 * size (bit 31: compressed by the method, else stored; size 0: every byte zero), and its RVZ-packed size (0: not packed).
 * A partition group's bytes start with hash exception lists (a 16-bit count, then 22 bytes each; padded to 4 bytes when
 * stored). PACKING: runs of a 32-bit size, bit 31 clear: that many bytes follow; set: 68 bytes of seed follow and the run is
 * Nintendo's pseudo-random padding (a lagged Fibonacci generator, j 32, k 521) from that seed. Groups with the same bytes
 * share one offset.
 *
 * CONTENT. A GameCube disc: the disc image, "disc.iso", every raw range at its own offset (the GCM plugin's). A Wii disc:
 * each raw range ("raw/<its disc offset, 10 hex digits>.bin": the disc header, partition tables, tickets, TMDs, H3
 * tables, as they are), then each partition's decrypted data ("partition <nn>.bin", pd[0]'s sectors then pd[1]'s, 0x7C00
 * bytes a sector): the partitions stay decrypted as RVZ keeps them (no key is used; the library takes Wii discs
 * decrypted, the user's decision of 2026-11-29). In both, PADDING RUNS ARE ZEROS: the generator's bytes are not data
 * (gigabytes of noise that no storage shrinks: 1.3 of Luigi's Mansion's 1.46 GB); the RVZ file keeps only their seeds,
 * and so does the record. (So a member is the disc as Dolphin's scrubbing sees it: the padding between files zero, every
 * file as it is.)
 *
 * RECORD. Every file byte outside the groups' bytes (the heads, the entry tables, alignment) is kept as SPANS, of which only
 * the stretches that are not zero are stored. Per group that owns its bytes (the first of those sharing them): its kind
 * (0 stored; 1 made by the method's encoder, for zstd 1.5.2 at level 19, zstd152/zs152.c; 2 a zstd model, zsmodel.h;
 * 3 its bytes kept), its exception lists' bytes, its stored padding, its packing runs (size, and for padding its seed, or nothing when the
 * seed is zero). The encoder makes a group's bytes from the content and these, and gives no byte of 16 groups until their
 * CRC-32 is the record's. Layout: kept stretches, then blobs (model bodies, kept groups) in group order, then the INDEX of
 * varints and a 24-byte trailer "VGRVZR01", the index's offset and length.
 *
 * Groups compressed with bzip2, LZMA or LZMA2 (Dolphin offers them; no RVZ in the library uses them: every one is zstd at
 * level 19) are decoded like any other: bzip2 groups made again by bzip2 1.0.x's compressor (bz2x.h) at the level, LZMA2
 * groups by xz 5.4.5's preset of the level (lzmaenc.h: Dolphin links liblzma), LZMA groups kept as their bytes (no
 * encoder here makes liblzma's LZMA1); any group no encoder makes again is kept (kind 3). Not read by version 1 (refused): WIA files. Bounds: chunk sizes 32 KiB to 4 MiB, at most 2^22 groups, 1024 raw entries, 64 partitions,
 * 3328 exceptions a list.
 */
#include "bz2x.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "vgplugin.h"
#include "zsdec.h"
#include "zsengine.h"
#include "zsmodel.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEAD 0x48u
#define WII_SECTOR 0x8000u
#define WII_DATA 0x7C00u
#define MAX_CHUNK (4u << 20)
#define MAX_GROUPS (1u << 22)
#define MAX_RAW 1024u
#define MAX_PARTS 64u
#define MAX_EXC 3328u
#define GROUPS_CRC 16u
#define TRAILER 24u
#define SEED 68u
static const unsigned char TRAILER_MAGIC[8] = { 'V', 'G', 'R', 'V', 'Z', 'R', '0', '1' };

enum { K_STORED = 0, K_MADE = 1, K_MODEL = 2, K_KEPT = 3 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint64_t be(const unsigned char *p, int n) { uint64_t v = 0; for (int i = 0; i < n; ++i) v = v << 8 | p[i]; return v; }
static uint64_t le64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static void put_be32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- the container's structure ------------------------------------------------------------------------------------ */

typedef struct region {
    int part;                    /* -1: raw data; else the partition */
    int pd;                      /* (partition) 0 or 1 */
    uint64_t start, n;           /* raw: the disc range (start rounded down to 32 KiB); partition: first sector, data bytes */
    uint32_t sectors;            /* (partition) its sectors */
    uint32_t g0, ng;
    uint64_t content_at;
} region;
typedef struct grp {
    uint64_t off;                /* in the file */
    uint32_t size;               /* its bytes in the file (0: all zero) */
    uint32_t packed;             /* RVZ packed size (0: not packed) */
    uint8_t compressed;
    uint32_t region, k;          /* its region and its index within */
    uint64_t dec;                /* its data's bytes (without exception lists) */
    uint64_t content_at;
    uint32_t owner;              /* the group whose bytes it shares (itself when it owns them) */
} grp;
typedef struct span { uint64_t at, n; } span;
typedef struct rvz {
    uint64_t size, iso;
    uint32_t type, method, chunk, ngroups, nparts, nraw;
    int32_t level;
    unsigned char props[7];      /* the method's data (LZMA: 5 property bytes; LZMA2: 1) */
    region *r;
    uint32_t nr;
    grp *g;
    span head;                   /* the heads, entry tables: their ranges (all must lie in spans) */
    span tables[3];
    uint64_t content_size;
} rvz;

static void rvz_free(rvz *z) { free(z->r); free(z->g); z->r = NULL; z->g = NULL; }

/* a zstd frame in memory decoded to exactly `want` bytes (or, want UINT64_MAX, whatever it holds, up to cap) */
typedef struct membuf { const unsigned char *p; size_t n; } membuf;
typedef struct sinkbuf { unsigned char *p; size_t n, cap; int over; } sinkbuf;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const membuf *m = ctx;
    if (at > m->n || n > m->n - at) return -1;
    memcpy(buf, m->p + at, n);
    return 0;
}
static int sink_put(void *ctx, const unsigned char *p, size_t n)
{
    sinkbuf *s = ctx;
    if (n > s->cap - s->n) { s->over = 1; return 1; }
    memcpy(s->p + s->n, p, n);
    s->n += n;
    return 0;
}
static int zstd_whole(const unsigned char *in, size_t n, unsigned char *out, size_t cap, size_t *made)
{
    membuf m = { in, n };
    sinkbuf s = { out, 0, cap, 0 };
    uint64_t used = 0, produced = 0;
    char e[128];
    if (zsd_frame(mem_read, &m, 0, n, NULL, sink_put, &s, &used, &produced, e, sizeof e) != 0 || s.over || used != n) return -1;
    *made = s.n;
    return 0;
}

/* a group's (or table's) bytes decompressed by the disc's method: 0, or -1 when they do not decode exactly */
static int decompress_any(const struct rvz *z, const unsigned char *in, size_t n, unsigned char *out, size_t cap, size_t *made);

static int cmp_region(const void *a, const void *b)
{
    const region *x = a, *y = b;
    if (x->part != y->part) return x->part < y->part ? -1 : 1;   /* raw (-1) first */
    if (x->part < 0) return x->start < y->start ? -1 : x->start > y->start ? 1 : 0;
    return x->pd - y->pd;
}

static int decompress_any(const rvz *z, const unsigned char *in, size_t n, unsigned char *out, size_t cap, size_t *made)
{
    if (z->method == 5) return zstd_whole(in, n, out, cap, made);
    if (z->method == 2) {
        size_t used = 0;
        return bz2x_decompress(out, cap, made, in, n, &used) == 0 && used == n ? 0 : -1;
    }
    if (z->method == 3) {
        /* (until its end mark or its input's end: room for more than cap, so a stream that fills cap exactly still meets
         * its end mark) */
        size_t used = 0;
        int status = 0;
        unsigned char *t = malloc(cap + 64);
        if (!t) return -1;
        const int ok = lzma1_decode_mem(z->props, in, n, t, cap + 64, LZ1_UNTIL, made, &used, &status) == 0 && used == n &&
                       status != LZ1_STATUS_FULL && *made <= cap;
        if (ok) memcpy(out, t, *made);
        free(t);
        return ok ? 0 : -1;
    }
    if (z->method == 4) {
        const unsigned p = z->props[0];
        const uint32_t dict = p == 40 ? 0xFFFFFFFFu : (2u | (p & 1u)) << (p / 2 + 11);
        lz2dec *dd = lz2dec_new(dict);
        if (!dd) return -1;
        size_t inl = n, outl = cap;
        const int r = lz2dec_run(dd, in, &inl, out, &outl);
        lz2dec_free(dd);
        *made = outl;
        return r == LZ2_END && inl == n ? 0 : -1;
    }
    return -1;
}

static int rvz_parse(const vg_reader *r, rvz *z, char *err, size_t errlen)
{
    memset(z, 0, sizeof *z);
    unsigned char h[HEAD], d[0x200];
    if (rd(r, 0, h, HEAD)) { seterr(err, errlen, "RVZ: no head"); return VG_ERR; }
    if (memcmp(h, "WIA\x01", 4) == 0) { seterr(err, errlen, "RVZ: a WIA file (not read by version 1)"); return VG_ERR; }
    if (memcmp(h, "RVZ\x01", 4) != 0) { seterr(err, errlen, "RVZ: no RVZ head"); return VG_ERR; }
    const uint32_t dsize = (uint32_t)be(h + 12, 4);
    z->size = r->size;
    z->iso = be(h + 0x24, 8);
    if (dsize < 0xDC || dsize > sizeof d || rd(r, HEAD, d, dsize)) { seterr(err, errlen, "RVZ: the disc struct does not read"); return VG_ERR; }
    z->head.at = 0;
    z->head.n = HEAD + dsize;
    z->type = (uint32_t)be(d + 0, 4);
    z->method = (uint32_t)be(d + 4, 4);
    z->level = (int32_t)(uint32_t)be(d + 8, 4);
    z->chunk = (uint32_t)be(d + 12, 4);
    const unsigned char *q = d + 16 + 0x80;
    z->nparts = (uint32_t)be(q, 4);
    const uint32_t pts = (uint32_t)be(q + 4, 4);
    const uint64_t poff = be(q + 8, 8);
    z->nraw = (uint32_t)be(q + 36, 4);
    const uint64_t roff = be(q + 40, 8);
    const uint32_t rsz = (uint32_t)be(q + 48, 4);
    z->ngroups = (uint32_t)be(q + 52, 4);
    const uint64_t goff = be(q + 56, 8);
    const uint32_t gsz = (uint32_t)be(q + 64, 4);
    if (z->method != 0 && (z->method < 2 || z->method > 5)) { seterr(err, errlen, "RVZ: compression method %u", z->method); return VG_ERR; }
    memcpy(z->props, q + 69, 7);
    if ((z->method == 3 && (q[68] != 5 || z->props[0] >= 9 * 5 * 5)) || (z->method == 4 && (q[68] != 1 || z->props[0] > 40))) { seterr(err, errlen, "RVZ: the LZMA properties"); return VG_ERR; }
    const int pow2 = !(z->chunk & (z->chunk - 1));
    if (z->chunk < 0x8000 || z->chunk > MAX_CHUNK || (z->chunk < (2u << 20) ? !pow2 : z->chunk % (2u << 20))) { seterr(err, errlen, "RVZ: chunk size %u", z->chunk); return VG_ERR; }
    if (z->nparts > MAX_PARTS || (z->nparts && pts < 48) || pts > 1024 || z->nraw > MAX_RAW || z->ngroups > MAX_GROUPS || z->iso > (1ull << 40)) {
        seterr(err, errlen, "RVZ: %u partitions, %u raw entries, %u groups", z->nparts, z->nraw, z->ngroups);
        return VG_ERR;
    }
    if (poff > r->size || (uint64_t)z->nparts * pts > r->size - poff || roff > r->size || rsz > r->size - roff || goff > r->size || gsz > r->size - goff) {
        seterr(err, errlen, "RVZ: an entry table runs past the file");
        return VG_ERR;
    }
    z->tables[0].at = poff; z->tables[0].n = (uint64_t)z->nparts * pts;
    z->tables[1].at = roff; z->tables[1].n = rsz;
    z->tables[2].at = goff; z->tables[2].n = gsz;
    unsigned char *pt = malloc(z->tables[0].n ? (size_t)z->tables[0].n : 1), *rc = malloc(rsz ? rsz : 1), *gc = malloc(gsz ? gsz : 1);
    unsigned char *rawt = malloc((size_t)z->nraw * 24 + 1), *grt = malloc((size_t)z->ngroups * 12 + 1);
    int ok = pt && rc && gc && rawt && grt && !rd(r, poff, pt, (size_t)z->tables[0].n) && !rd(r, roff, rc, rsz) && !rd(r, goff, gc, gsz);
    size_t m1 = 0, m2 = 0;
    if (ok) {
        if (z->method) ok = !decompress_any(z, rc, rsz, rawt, (size_t)z->nraw * 24, &m1) && !decompress_any(z, gc, gsz, grt, (size_t)z->ngroups * 12, &m2);
        else { ok = rsz <= (size_t)z->nraw * 24 && gsz <= (size_t)z->ngroups * 12; if (ok) { memcpy(rawt, rc, rsz); memcpy(grt, gc, gsz); m1 = rsz; m2 = gsz; } }
        ok = ok && m1 == (size_t)z->nraw * 24 && m2 == (size_t)z->ngroups * 12;
    }
    z->r = calloc((size_t)z->nraw + 2u * z->nparts + 1, sizeof *z->r);
    z->g = calloc((size_t)z->ngroups + 1, sizeof *z->g);
    if (!ok || !z->r || !z->g) { free(pt); free(rc); free(gc); free(rawt); free(grt); rvz_free(z); seterr(err, errlen, "RVZ: the entry tables do not read"); return VG_ERR; }
    for (uint32_t i = 0; i < z->nraw; ++i) {
        const unsigned char *e = rawt + 24 * i;
        const uint64_t o = be(e, 8), n = be(e + 8, 8);
        region *x = &z->r[z->nr++];
        x->part = -1;
        x->start = o - o % WII_SECTOR;
        x->n = o + n - x->start;
        x->g0 = (uint32_t)be(e + 16, 4);
        x->ng = (uint32_t)be(e + 20, 4);
        if (o + n < o || o + n > z->iso) ok = 0;
    }
    for (uint32_t p = 0; p < z->nparts; ++p)
        for (int j = 0; j < 2; ++j) {
            const unsigned char *e = pt + (size_t)p * pts + 16 + 16 * j;
            region *x = &z->r[z->nr++];
            x->part = (int)p;
            x->pd = j;
            x->start = be(e, 4);
            x->sectors = (uint32_t)be(e + 4, 4);
            x->n = (uint64_t)x->sectors * WII_DATA;
            x->g0 = (uint32_t)be(e + 8, 4);
            x->ng = (uint32_t)be(e + 12, 4);
        }
    free(pt); free(rc); free(gc); free(rawt);
    qsort(z->r, z->nr, sizeof *z->r, cmp_region);
    /* the groups: each in one region, the count its data needs */
    for (uint32_t i = 0; i < z->ngroups; ++i) z->g[i].region = UINT32_MAX;
    const uint32_t spg = z->chunk / WII_SECTOR;
    uint64_t at = 0;
    for (uint32_t i = 0; ok && i < z->nr; ++i) {
        region *x = &z->r[i];
        const uint64_t unit = x->part < 0 ? z->chunk : (uint64_t)spg * WII_DATA;
        if (x->ng != (x->n + unit - 1) / unit || x->g0 > z->ngroups || x->ng > z->ngroups - x->g0) { ok = 0; break; }
        if (z->nparts == 0) {
            if (i && x->start < z->r[i - 1].start + z->r[i - 1].n) { ok = 0; break; }
            x->content_at = x->start;
        } else { x->content_at = at; at += x->n; }
        for (uint32_t k = 0; k < x->ng; ++k) {
            grp *g = &z->g[x->g0 + k];
            if (g->region != UINT32_MAX) { ok = 0; break; }
            g->region = i;
            g->k = k;
            g->dec = x->n - (uint64_t)k * unit < unit ? x->n - (uint64_t)k * unit : unit;
            g->content_at = x->content_at + (uint64_t)k * unit;
        }
    }
    z->content_size = z->nparts ? at : z->iso;
    for (uint32_t i = 0; ok && i < z->ngroups; ++i) {
        grp *g = &z->g[i];
        const unsigned char *e = grt + 12 * (size_t)i;
        g->off = be(e, 4) * 4;
        g->size = (uint32_t)be(e + 4, 4) & 0x7FFFFFFFu;
        g->compressed = (unsigned char)(be(e + 4, 4) >> 31);
        g->packed = (uint32_t)be(e + 8, 4);
        g->owner = i;
        if (g->region == UINT32_MAX || g->off > r->size || g->size > r->size - g->off || (g->compressed && z->method == 0)) ok = 0;
    }
    free(grt);
    if (!ok) { rvz_free(z); seterr(err, errlen, "RVZ: the entries do not describe the disc"); return VG_ERR; }
    return VG_OK;
}

/* the groups' slots in file order (shared offsets: one slot, its owner the lowest group; the sharers' sizes must agree) */
typedef struct slot { uint64_t at; uint32_t n, owner; } slot;
static int cmp_slot(const void *a, const void *b)
{
    const slot *x = a, *y = b;
    if (x->at != y->at) return x->at < y->at ? -1 : 1;
    return x->owner < y->owner ? -1 : x->owner > y->owner;
}
static int slots_of(rvz *z, slot **out, uint32_t *nout, span **sp, size_t *nsp)
{
    slot *s = malloc(sizeof *s * ((size_t)z->ngroups + 1));
    span *x = malloc(sizeof *x * ((size_t)z->ngroups + 2));
    if (!s || !x) { free(s); free(x); return -1; }
    uint32_t n = 0;
    for (uint32_t i = 0; i < z->ngroups; ++i)
        if (z->g[i].size) { s[n].at = z->g[i].off; s[n].n = z->g[i].size; s[n].owner = i; n++; }
    qsort(s, n, sizeof *s, cmp_slot);
    uint32_t m = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (m && s[m - 1].at == s[i].at) {
            if (s[m - 1].n != s[i].n) { free(s); free(x); return -1; }
            z->g[s[i].owner].owner = s[m - 1].owner;
            continue;
        }
        if (m && s[m - 1].at + s[m - 1].n > s[i].at) { free(s); free(x); return -1; }
        s[m++] = s[i];
    }
    size_t k = 0;
    uint64_t pos = 0;
    for (uint32_t i = 0; i < m; ++i) {
        if (s[i].at > pos) { x[k].at = pos; x[k].n = s[i].at - pos; k++; }
        pos = s[i].at + s[i].n;
    }
    if (pos < z->size) { x[k].at = pos; x[k].n = z->size - pos; k++; }
    /* the heads and tables lie in spans */
    const span need[4] = { z->head, z->tables[0], z->tables[1], z->tables[2] };
    for (int i = 0; i < 4; ++i) {
        if (!need[i].n) continue;
        size_t lo = 0, hi = k;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (x[mid].at + x[mid].n <= need[i].at) lo = mid + 1; else hi = mid; }
        if (lo == k || need[i].at < x[lo].at || need[i].at + need[i].n > x[lo].at + x[lo].n) { free(s); free(x); return -1; }
    }
    *out = s; *nout = m; *sp = x; *nsp = k;
    return 0;
}

static int rvz_recognise(const vg_reader *r)
{
    unsigned char h[16];
    return r->size >= HEAD + 0xDC && rd(r, 0, h, 16) == VG_OK && memcmp(h, "RVZ\x01", 4) == 0;
}

static int rvz_list(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rvz z;
    if (rvz_parse(r, &z, err, errlen)) return VG_ERR;
    if (!z.nparts) {
        vg_extent x = { 0, z.iso };
        vg_member m = { "disc.iso", z.iso, VG_FILE, VG_IN_CONTENT, NULL, z.iso ? 1 : 0, &x };
        (void)fn(user, &m);
        rvz_free(&z);
        return VG_OK;
    }
    /* "partition NN.bin" (each partition's two runs, adjacent in the content) sort before "raw/..." */
    int stop = 0;
    for (uint32_t p = 0; p < z.nparts && !stop; ++p) {
        uint64_t at = UINT64_MAX, n = 0;
        for (uint32_t i = 0; i < z.nr; ++i)
            if (z.r[i].part == (int)p) { if (at == UINT64_MAX) at = z.r[i].content_at; n += z.r[i].n; }
        char name[32];
        snprintf(name, sizeof name, "partition %02u.bin", p);
        vg_extent x = { at == UINT64_MAX ? 0 : at, n };
        vg_member m = { name, n, VG_FILE, VG_IN_CONTENT, NULL, n ? 1 : 0, &x };
        stop = fn(user, &m) == VG_STOP;
    }
    if (!stop) {
        vg_member d = { "raw", 0, VG_DIR, VG_IN_CONTENT, NULL, 0, NULL };
        stop = fn(user, &d) == VG_STOP;
    }
    for (uint32_t i = 0; i < z.nr && !stop; ++i) {
        if (z.r[i].part >= 0) continue;
        char name[32];
        snprintf(name, sizeof name, "raw/%010llx.bin", (unsigned long long)z.r[i].start);
        vg_extent x = { z.r[i].content_at, z.r[i].n };
        vg_member m = { name, z.r[i].n, VG_FILE, VG_IN_CONTENT, NULL, z.r[i].n ? 1 : 0, &x };
        stop = fn(user, &m) == VG_STOP;
    }
    rvz_free(&z);
    return VG_OK;
}

/* ---- varints ------------------------------------------------------------------------------------------------------ */

typedef struct obuf { unsigned char *p; size_t n, cap; int bad; } obuf;
static void ob_put(obuf *o, const void *p, size_t n)
{
    if (o->bad || !n) return;
    if (o->n + n > o->cap) {
        size_t c = o->cap ? o->cap * 2 : 4096;
        while (c < o->n + n) c *= 2;
        unsigned char *q = realloc(o->p, c);
        if (!q) { o->bad = 1; return; }
        o->p = q; o->cap = c;
    }
    memcpy(o->p + o->n, p, n);
    o->n += n;
}
static void ob_v(obuf *o, uint64_t v) { unsigned char b[10]; size_t n = 0; do { b[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) b[n] |= 0x80; n++; } while (v); ob_put(o, b, n); }
static void ob_u32(obuf *o, uint32_t v) { unsigned char b[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ob_put(o, b, 4); }
typedef struct ibuf { const unsigned char *p; size_t n, at; int bad; } ibuf;
static uint64_t ib_v(ibuf *b)
{
    uint64_t v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (b->at >= b->n) { b->bad = 1; return 0; }
        const unsigned char x = b->p[b->at++];
        v |= (uint64_t)(x & 0x7f) << s;
        if (!(x & 0x80)) return v;
    }
    b->bad = 1;
    return 0;
}
static const unsigned char *ib_bytes(ibuf *b, size_t n)
{
    if (b->at > b->n || n > b->n - b->at) { b->bad = 1; return NULL; }
    const unsigned char *p = b->p + b->at;
    b->at += n;
    return p;
}
static uint32_t ib_u32(ibuf *b) { const unsigned char *p = ib_bytes(b, 4); return p ? (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24 : 0; }

/* ---- a group's payload -------------------------------------------------------------------------------------------- */

/* What a group's payload (its bytes, decompressed) holds besides its data: its exception lists, its stored padding, its
 * packing runs. Parsed from the payload at decode; read from the record at encode. */
typedef struct run { uint32_t size; uint8_t junk, zero; const unsigned char *seed; } run;
typedef struct gdesc {
    const unsigned char *exc;    /* the exception lists' bytes */
    uint32_t exc_n, pad_n;
    const unsigned char *pad;
    run *runs;                   /* (packed) */
    uint32_t nruns;
} gdesc;

/* parses a payload p[0, n) of group g; with data (when not NULL) the group's data is written there (padding as zeros) */
static int parse_payload(const rvz *z, const grp *g, const unsigned char *p, size_t n, gdesc *d, unsigned char *data)
{
    memset(d, 0, sizeof *d);
    size_t at = 0;
    if (z->r[g->region].part >= 0) {
        const uint32_t lists = z->chunk >= (2u << 20) ? z->chunk / (2u << 20) : 1;
        for (uint32_t l = 0; l < lists; ++l) {
            if (n - at < 2) return -1;
            const uint32_t ne = (uint32_t)be(p + at, 2);
            if (ne > MAX_EXC || (n - at - 2) / 22 < ne) return -1;
            at += 2 + 22u * ne;
        }
        d->exc = p;
        d->exc_n = (uint32_t)at;
        if (!g->compressed) {
            d->pad = p + at;
            d->pad_n = (uint32_t)((4 - at % 4) % 4);
            if (n - at < d->pad_n) return -1;
            at += d->pad_n;
        }
    }
    if (!g->packed) {
        if (n - at != g->dec) return -1;
        if (data) memcpy(data, p + at, (size_t)g->dec);
        return 0;
    }
    if (n - at != g->packed) return -1;
    uint64_t out = 0;
    size_t cap = 0;
    while (at < n) {
        if (n - at < 4) return -1;
        uint32_t sz = (uint32_t)be(p + at, 4);
        at += 4;
        run x = { sz & 0x7FFFFFFFu, (uint8_t)(sz >> 31), 0, NULL };
        if (x.junk) {
            if (n - at < SEED) return -1;
            x.seed = p + at;
            x.zero = 1;
            for (int i = 0; i < (int)SEED; ++i) if (p[at + i]) { x.zero = 0; break; }
            at += SEED;
        } else {
            if (n - at < x.size) return -1;
            if (data && x.size <= g->dec - out) memcpy(data + out, p + at, x.size);
            at += x.size;
        }
        if (x.size > g->dec - out) return -1;
        if (data && x.junk) memset(data + out, 0, x.size);
        out += x.size;
        if (d->nruns == cap) {
            cap = cap ? cap * 2 : 16;
            run *q = realloc(d->runs, cap * sizeof *q);
            if (!q) return -1;
            d->runs = q;
        }
        d->runs[d->nruns++] = x;
    }
    return out == g->dec ? 0 : -1;
}

/* the payload again from the group's data (from the content; padding zeros there) and its description; its size */
static size_t build_payload(const rvz *z, const grp *g, const gdesc *d, const unsigned char *data, unsigned char *out)
{
    size_t at = 0;
    if (z->r[g->region].part >= 0) {
        memcpy(out, d->exc, d->exc_n);
        at = d->exc_n;
        if (!g->compressed) { memcpy(out + at, d->pad, d->pad_n); at += d->pad_n; }
    }
    if (!g->packed) { memcpy(out + at, data, (size_t)g->dec); return at + (size_t)g->dec; }
    uint64_t pos = 0;
    for (uint32_t i = 0; i < d->nruns; ++i) {
        const run *x = &d->runs[i];
        put_be32(out + at, x->size | (uint32_t)x->junk << 31);
        at += 4;
        if (x->junk) {
            if (x->zero) memset(out + at, 0, SEED);
            else memcpy(out + at, x->seed, SEED);
            at += SEED;
        } else { memcpy(out + at, data + pos, x->size); at += x->size; }
        pos += x->size;
    }
    return at;
}

/* the most a payload can take: exception lists, padding, and runs (a run per 1 byte would be absurd: bounded by the
 * packed size the entry states) */
static size_t payload_cap(const rvz *z, const grp *g)
{
    const uint32_t lists = z->chunk >= (2u << 20) ? z->chunk / (2u << 20) : 1;
    return (size_t)lists * (2 + 22 * MAX_EXC) + 4 + (size_t)(g->packed > g->dec ? g->packed : g->dec);
}

/* a payload compressed as Dolphin compresses it, by the method's encoder here: zstd 1.5.2 at level 19 (ZSTD_compress2
 * with the size pledged, no checksum), bzip2 1.0.x at the level (BZ2_bzCompress of the whole payload), LZMA2 by xz's
 * preset of the level (liblzma's raw encoder; the dictionary must be the preset's); 0 when none here makes it */
static size_t method_made(const rvz *z, bz2x_enc **bz, const unsigned char *p, size_t n, unsigned char *out, size_t cap)
{
    if (z->method == 5) {
        if (z->level != 19) return 0;
        const vgzs_cfg c = { 19, VGZS_ATTACH, 0, 0, 1, n };
        return zs152_enc_once(&c, NULL, 0, p, n, out, cap);
    }
    if (z->method == 2) {
        if (z->level < 1 || z->level > 9) return 0;
        if (!*bz && !(*bz = bz2x_enc_new())) return 0;
        return bz2x_compress(*bz, out, cap, p, n, (unsigned)z->level);
    }
    if (z->method == 4) {
        if (z->level < 0 || z->level > 9) return 0;
        const uint32_t dict = xz545_preset_dict((unsigned)z->level);
        const unsigned pr = z->props[0];
        if (pr == 40 || dict != ((2u | (pr & 1u)) << (pr / 2 + 11))) return 0;
        xz545_lzma2 *x = xz545_lzma2_new((unsigned)z->level);
        if (!x) return 0;
        size_t in = n, made = cap;
        const int r = xz545_lzma2_code(x, p, &in, out, &made, 1);
        xz545_lzma2_free(x);
        return r == 1 && in == n ? made : 0;
    }
    return 0;
}

/* ---- decode ------------------------------------------------------------------------------------------------------- */

typedef struct kept { uint64_t at, n, rec; } kept;

static int keep_sparse(vg_writer *w, uint64_t *rec_at, obuf *ix, uint64_t *last, uint64_t at, const unsigned char *p, size_t n, uint64_t *count)
{
    size_t i = 0;
    while (i < n) {
        while (i < n && !p[i]) i++;
        if (i == n) break;
        size_t j = i, zeros = 0;
        while (j < n && zeros < 16) { if (p[j]) zeros = 0; else zeros++; j++; }
        const size_t len = j - zeros - i;
        if (w->write(w->ctx, p + i, len)) return VG_ERR;
        ob_v(ix, at + i - *last);
        ob_v(ix, len);
        *last = at + i + len;
        *rec_at += len;
        (*count)++;
        i = j;
    }
    return VG_OK;
}

static int rvz_decode(const vg_reader *r, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    rvz z;
    if (rvz_parse(r, &z, err, errlen)) return VG_ERR;
    slot *s = NULL;
    span *sp = NULL;
    uint32_t ns = 0;
    size_t nsp = 0;
    obuf ix = { 0 }, kix = { 0 }, gix = { 0 };
    unsigned char *file = NULL, *pay = NULL, *data = NULL, *made = NULL, *zero = NULL, *tmp = NULL;
    uint32_t *gcrc = NULL, *scrc = NULL;
    unsigned char *smade = NULL;
    bz2x_enc *bz = NULL;
    uint64_t rec_at = 0, nkept = 0, last = 0;
    int rc = VG_ERR;
    if (slots_of(&z, &s, &ns, &sp, &nsp)) { seterr(err, errlen, "RVZ: groups overlap each other or the entry tables"); goto done; }
    const size_t big = (size_t)z.chunk + (size_t)(z.chunk >= (2u << 20) ? z.chunk / (2u << 20) : 1) * (2 + 22 * MAX_EXC) + 64;
    file = malloc(big * 2);
    pay = malloc(big * 2);
    data = malloc(z.chunk);
    made = malloc(big * 2 + 1024);
    zero = calloc(1, 1u << 20);
    tmp = malloc(1u << 20);
    gcrc = calloc(ns / GROUPS_CRC + 2, sizeof *gcrc);
    scrc = calloc((size_t)ns + 1, sizeof *scrc);     /* per slot (decode meets them in content order, the CRCs run in file order) */
    smade = calloc((size_t)ns + 1, 1);
    if (!file || !pay || !data || !made || !zero || !tmp || !gcrc || !scrc || !smade) { seterr(err, errlen, "RVZ: out of memory"); goto done; }
    /* the spans' nonzero stretches */
    for (size_t i = 0; i < nsp; ++i)
        for (uint64_t at = 0; at < sp[i].n;) {
            const size_t n = sp[i].n - at < (1u << 20) ? (size_t)(sp[i].n - at) : (1u << 20);
            if (rd(r, sp[i].at + at, tmp, n) || keep_sparse(record, &rec_at, &kix, &last, sp[i].at + at, tmp, n, &nkept)) { seterr(err, errlen, "RVZ: the file does not read"); goto done; }
            at += n;
        }
    /* the content, in content order: region by region, group by group */
    uint64_t cat = 0;
    for (uint32_t ri = 0; ri < z.nr; ++ri) {
        const region *x = &z.r[ri];
        if (x->content_at > cat) {   /* (a GameCube disc's ranges no raw entry covers: zeros) */
            for (uint64_t k = x->content_at - cat; k;) { const size_t n = k < (1u << 20) ? (size_t)k : (1u << 20); if (content->write(content->ctx, zero, n)) goto wfail; k -= n; }
            cat = x->content_at;
        }
        for (uint32_t k = 0; k < x->ng; ++k) {
            const grp *g = &z.g[x->g0 + k];
            if (!g->size) memset(data, 0, (size_t)g->dec);
            else {
                if (g->size > big * 2 || rd(r, g->off, file, g->size)) { seterr(err, errlen, "RVZ: group %u does not read", x->g0 + k); goto done; }
                size_t pn = g->size;
                const unsigned char *pp = file;
                if (g->compressed) {
                    if (decompress_any(&z, file, g->size, pay, payload_cap(&z, g), &pn)) { seterr(err, errlen, "RVZ: group %u does not decompress", x->g0 + k); goto done; }
                    pp = pay;
                }
                gdesc dsc;
                if (parse_payload(&z, g, pp, pn, &dsc, data)) { free(dsc.runs); seterr(err, errlen, "RVZ: group %u's data does not read", x->g0 + k); goto done; }
                if (g->owner == x->g0 + k) {
                    /* the record's entry: kind, exceptions, padding, runs */
                    const uint32_t gi = x->g0 + k;
                    int kind = K_STORED;
                    unsigned char *body = NULL;
                    size_t nbody = 0;
                    if (g->compressed) {
                        const size_t m = method_made(&z, &bz, pp, pn, made, big * 2 + 1024);
                        if (m == g->size && memcmp(made, file, m) == 0) kind = K_MADE;
                        else if (z.method != 5) kind = K_KEPT;
                        else {
                            char why[128];
                            kind = zsm_make(file, g->size, pp, pn, NULL, &body, &nbody, NULL, why, sizeof why) == 1 ? K_MODEL : K_KEPT;
                        }
                    }
                    ob_v(&gix, gi);
                    ob_v(&gix, (uint64_t)kind);
                    if (z.r[g->region].part >= 0) {
                        ob_v(&gix, dsc.exc_n); ob_put(&gix, dsc.exc, dsc.exc_n);
                        if (!g->compressed) ob_put(&gix, dsc.pad, dsc.pad_n);
                    }
                    if (g->packed) {
                        ob_v(&gix, dsc.nruns);
                        for (uint32_t i = 0; i < dsc.nruns; ++i) {
                            const run *u = &dsc.runs[i];
                            ob_v(&gix, (uint64_t)u->size << 2 | (uint64_t)u->junk << 1 | u->zero);
                            if (u->junk && !u->zero) ob_put(&gix, u->seed, SEED);
                        }
                    }
                    /* a check of the rebuild: the payload from the data and the description must be the payload */
                    const size_t bn = build_payload(&z, g, &dsc, data, made);
                    if (bn != pn || memcmp(made, pp, pn) != 0) { free(dsc.runs); free(body); seterr(err, errlen, "RVZ: group %u is not made again", gi); goto done; }
                    if (kind == K_MODEL) {
                        ob_v(&gix, nbody);
                        if (record->write(record->ctx, body, nbody)) { free(dsc.runs); free(body); goto wfail; }
                        rec_at += nbody;
                    } else if (kind == K_KEPT) {
                        if (record->write(record->ctx, file, g->size)) { free(dsc.runs); goto wfail; }
                        rec_at += g->size;
                    }
                    free(body);
                    if (kind != K_KEPT) {
                        /* the slot index of this group: its CRC group */
                        size_t lo = 0, hi = ns;
                        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (s[mid].at < g->off) lo = mid + 1; else hi = mid; }
                        scrc[lo] = (uint32_t)crc32(0, file, g->size);
                        smade[lo] = 1;
                    }
                }
                free(dsc.runs);
            }
            if (content->write(content->ctx, data, (size_t)g->dec)) goto wfail;
            cat += g->dec;
        }
    }
    if (cat < z.content_size)
        for (uint64_t k = z.content_size - cat; k;) { const size_t n = k < (1u << 20) ? (size_t)k : (1u << 20); if (content->write(content->ctx, zero, n)) goto wfail; k -= n; }
    /* the slots' CRCs, in file order, sixteen at a time */
    for (uint32_t i = 0; i < ns; ++i)
        if (smade[i]) gcrc[i / GROUPS_CRC] = (uint32_t)crc32_combine(gcrc[i / GROUPS_CRC], scrc[i], (z_off_t)s[i].n);
    /* the index */
    ob_v(&ix, z.size);
    ob_v(&ix, nsp);
    for (size_t i = 0; i < nsp; ++i) { ob_v(&ix, sp[i].at); ob_v(&ix, sp[i].n); }
    ob_v(&ix, nkept);
    ob_put(&ix, kix.p, kix.n);
    ob_put(&ix, gix.p, gix.n);
    for (uint32_t i = 0; i < (ns + GROUPS_CRC - 1) / GROUPS_CRC; ++i) ob_u32(&ix, gcrc[i]);
    unsigned char t[TRAILER];
    memcpy(t, TRAILER_MAGIC, 8);
    for (int i = 0; i < 8; ++i) { t[8 + i] = (unsigned char)(rec_at >> (8 * i)); t[16 + i] = (unsigned char)((uint64_t)ix.n >> (8 * i)); }
    if (ix.bad || kix.bad || gix.bad || record->write(record->ctx, ix.p, ix.n) || record->write(record->ctx, t, TRAILER)) goto wfail;
    rc = VG_OK;
    goto done;
wfail:
    seterr(err, errlen, "RVZ: the content or the record does not write");
done:
    rvz_free(&z);
    free(s); free(sp); free(ix.p); free(kix.p); free(gix.p); free(file); free(pay); free(data); free(made); free(zero); free(tmp); free(gcrc); free(scrc); free(smade);
    if (bz) bz2x_enc_free(bz);
    return rc;
}

/* ---- the encoder -------------------------------------------------------------------------------------------------- */

typedef struct gent {           /* an owning group's record entry */
    uint8_t kind;
    uint64_t ix_at;              /* where its exceptions, padding and runs begin in the index */
    uint64_t rec_at, rec_n;      /* (model, kept) its blob */
} gent;

typedef struct enc {
    const vg_reader *content, *record;
    rvz z;
    slot *s;
    uint32_t ns;
    span *sp;
    size_t nsp;
    kept *k;
    size_t nk;
    unsigned char *ix;
    size_t ixn;
    gent *ge;                    /* per group (owners only filled) */
    uint32_t *gcrc;
    uint32_t cur;                /* the CRC group made (UINT32_MAX: none) */
    unsigned char *gbuf, *data, *pay;
    bz2x_enc *bz;
    uint64_t gofs[GROUPS_CRC + 1];
    size_t big;
} enc;

static void enc_free(enc *e)
{
    if (!e) return;
    rvz_free(&e->z);
    free(e->s); free(e->sp); free(e->k); free(e->ix); free(e->ge); free(e->gcrc); free(e->gbuf); free(e->data); free(e->pay);
    if (e->bz) bz2x_enc_free(e->bz);
    free(e);
}

static int fill_kept(const enc *e, uint64_t at, unsigned char *p, size_t n)
{
    memset(p, 0, n);
    size_t lo = 0, hi = e->nk;
    while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->k[mid].at + e->k[mid].n <= at) lo = mid + 1; else hi = mid; }
    for (size_t i = lo; i < e->nk && e->k[i].at < at + n; ++i) {
        const uint64_t a = e->k[i].at > at ? e->k[i].at : at, b = e->k[i].at + e->k[i].n < at + n ? e->k[i].at + e->k[i].n : at + n;
        if (rd(e->record, e->k[i].rec + (a - e->k[i].at), p + (a - at), (size_t)(b - a))) return VG_ERR;
    }
    return VG_OK;
}

static int span_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    enc *e = ctx;
    size_t lo = 0, hi = e->nsp;
    while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->sp[mid].at + e->sp[mid].n <= at) lo = mid + 1; else hi = mid; }
    if (lo == e->nsp || at < e->sp[lo].at || n > e->sp[lo].at + e->sp[lo].n - at) return VG_ERR;
    return fill_kept(e, at, buf, n);
}

static int read_trailer(const vg_reader *record, unsigned char **ix, uint64_t *at, uint64_t *n, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) || memcmp(t, TRAILER_MAGIC, 8) != 0) { seterr(err, errlen, "RVZ: not an RVZ record"); return VG_ERR; }
    *at = le64(t + 8);
    *n = le64(t + 16);
    if (*n > (1ull << 30) || *at > record->size - TRAILER || *n != record->size - TRAILER - *at) { seterr(err, errlen, "RVZ: the record's index does not fit"); return VG_ERR; }
    *ix = malloc(*n ? (size_t)*n : 1);
    if (!*ix || rd(record, *at, *ix, (size_t)*n)) { free(*ix); *ix = NULL; seterr(err, errlen, "RVZ: the record does not read"); return VG_ERR; }
    return VG_OK;
}

/* reads a group's description from the index at e->ge[gi].ix_at (runs into *runs, malloc'd) */
static int read_desc(enc *e, uint32_t gi, gdesc *d, ibuf *b)
{
    const grp *g = &e->z.g[gi];
    memset(d, 0, sizeof *d);
    b->p = e->ix; b->n = e->ixn; b->at = (size_t)e->ge[gi].ix_at; b->bad = 0;
    if (e->z.r[g->region].part >= 0) {
        const uint64_t n = ib_v(b);
        if (n > payload_cap(&e->z, g)) return -1;
        d->exc_n = (uint32_t)n;
        d->exc = ib_bytes(b, (size_t)n);
        if (!g->compressed) { d->pad_n = (uint32_t)((4 - n % 4) % 4); d->pad = ib_bytes(b, d->pad_n); }
    }
    if (g->packed) {
        const uint64_t nr = ib_v(b);
        if (b->bad || nr > g->dec + 1 || nr > e->ixn) return -1;
        d->runs = malloc((nr ? nr : 1) * sizeof *d->runs);
        if (!d->runs) return -1;
        uint64_t sum = 0;
        for (uint64_t i = 0; i < nr; ++i) {
            const uint64_t v = ib_v(b);
            run *x = &d->runs[i];
            x->size = (uint32_t)(v >> 2); x->junk = (v >> 1) & 1; x->zero = v & 1;
            x->seed = x->junk && !x->zero ? ib_bytes(b, SEED) : NULL;
            if ((v >> 2) > 0x7FFFFFFFu || (x->zero && !x->junk)) return -1;
            sum += x->size;
        }
        d->nruns = (uint32_t)nr;
        if (sum != g->dec) return -1;
    }
    return b->bad ? -1 : 0;
}

static void *rvz_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char *ix = NULL;
    uint64_t ix_at = 0, ix_n = 0;
    if (read_trailer(record, &ix, &ix_at, &ix_n, err, errlen)) return NULL;
    enc *e = calloc(1, sizeof *e);
    if (!e) { free(ix); seterr(err, errlen, "RVZ: out of memory"); return NULL; }
    e->content = content; e->record = record; e->ix = ix; e->ixn = (size_t)ix_n; e->cur = UINT32_MAX;
    ibuf b = { ix, (size_t)ix_n, 0, 0 };
    const uint64_t size = ib_v(&b), nsp = ib_v(&b);
    if (b.bad || nsp > ix_n) goto bad;
    e->sp = malloc((nsp ? nsp : 1) * sizeof *e->sp);
    if (!e->sp) goto bad;
    e->nsp = (size_t)nsp;
    uint64_t prev = 0;
    for (size_t i = 0; i < e->nsp; ++i) {
        e->sp[i].at = ib_v(&b); e->sp[i].n = ib_v(&b);
        if (b.bad || e->sp[i].at < prev || (i && e->sp[i].at == prev) || !e->sp[i].n || e->sp[i].n > size || e->sp[i].at > size - e->sp[i].n) goto bad;
        prev = e->sp[i].at + e->sp[i].n;
    }
    const uint64_t nk = ib_v(&b);
    if (b.bad || nk > ix_n) goto bad;
    e->k = malloc((nk ? nk : 1) * sizeof *e->k);
    if (!e->k) goto bad;
    uint64_t rat = 0, lastk = 0;
    for (uint64_t i = 0; i < nk; ++i) {
        const uint64_t d = ib_v(&b), n = ib_v(&b);
        kept *x = &e->k[e->nk++];
        x->at = lastk + d; x->n = n; x->rec = rat;
        if (b.bad || !n || x->at > size || n > size - x->at || n > ix_at - rat) goto bad;
        rat += n;
        lastk = x->at + n;
    }
    /* the container's structure, from the spans */
    vg_reader vr = { e, size, span_read };
    if (rvz_parse(&vr, &e->z, err, errlen)) { enc_free(e); return NULL; }
    span *sp2 = NULL;
    size_t n2 = 0;
    if (slots_of(&e->z, &e->s, &e->ns, &sp2, &n2)) goto bad;
    int same = n2 == e->nsp;
    for (size_t i = 0; same && i < n2; ++i) same = sp2[i].at == e->sp[i].at && sp2[i].n == e->sp[i].n;
    free(sp2);
    if (!same) goto bad;
    for (size_t i = 0; i < e->nk; ++i) {   /* every kept stretch in a span */
        size_t lo = 0, hi = e->nsp;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->sp[mid].at + e->sp[mid].n <= e->k[i].at) lo = mid + 1; else hi = mid; }
        if (lo == e->nsp || e->k[i].at < e->sp[lo].at || e->k[i].at + e->k[i].n > e->sp[lo].at + e->sp[lo].n) goto bad;
    }
    /* the owners' entries, in content order (the order decode wrote them) */
    e->ge = calloc(e->z.ngroups + 1, sizeof *e->ge);
    if (!e->ge) goto bad;
    for (uint32_t ri = 0; ri < e->z.nr; ++ri)
        for (uint32_t k = 0; k < e->z.r[ri].ng; ++k) {
            const uint32_t gi = e->z.r[ri].g0 + k;
            const grp *g = &e->z.g[gi];
            if (!g->size || g->owner != gi) continue;
            if (ib_v(&b) != gi || b.bad) goto bad;
            const uint64_t kind = ib_v(&b);
            if (kind > K_KEPT || (kind != K_STORED) != (g->compressed != 0)) goto bad;
            e->ge[gi].kind = (uint8_t)kind;
            e->ge[gi].ix_at = b.at;
            gdesc d;
            ibuf b2;
            const int r2 = read_desc(e, gi, &d, &b2);
            free(d.runs);
            if (r2) goto bad;
            b.at = b2.at;
            if (kind == K_MODEL) { e->ge[gi].rec_n = ib_v(&b); e->ge[gi].rec_at = rat; }
            else if (kind == K_KEPT) { e->ge[gi].rec_n = g->size; e->ge[gi].rec_at = rat; }
            if (b.bad || e->ge[gi].rec_n > ix_at - rat) goto bad;
            rat += e->ge[gi].rec_n;
        }
    const uint32_t ngc = (e->ns + GROUPS_CRC - 1) / GROUPS_CRC;
    e->gcrc = malloc((ngc ? ngc : 1) * sizeof *e->gcrc);
    if (!e->gcrc) goto bad;
    for (uint32_t i = 0; i < ngc; ++i) e->gcrc[i] = ib_u32(&b);
    if (b.bad || b.at != b.n || rat != ix_at) goto bad;
    if (content->size != e->z.content_size) { seterr(err, errlen, "RVZ: the content is %llu bytes, the record wants %llu", (unsigned long long)content->size, (unsigned long long)e->z.content_size); enc_free(e); return NULL; }
    e->big = (size_t)e->z.chunk + (size_t)(e->z.chunk >= (2u << 20) ? e->z.chunk / (2u << 20) : 1) * (2 + 22 * MAX_EXC) + 64;
    e->gbuf = malloc(e->big * 2 * GROUPS_CRC);
    e->data = malloc(e->z.chunk);
    e->pay = malloc(e->big * 2);
    if (!e->gbuf || !e->data || !e->pay) goto bad;
    return e;
bad:
    seterr(err, errlen, "RVZ: the record does not read");
    enc_free(e);
    return NULL;
}

/* slot i's bytes into p (at most e->big * 2) */
static int make_slot(enc *e, uint32_t i, unsigned char *p, char *err, size_t errlen)
{
    const uint32_t gi = e->s[i].owner;
    const grp *g = &e->z.g[gi];
    const gent *x = &e->ge[gi];
    if (x->kind == K_KEPT) return rd(e->record, x->rec_at, p, g->size) ? (seterr(err, errlen, "RVZ: the record does not read"), VG_ERR) : VG_OK;
    if (rd(e->content, g->content_at, e->data, (size_t)g->dec)) { seterr(err, errlen, "RVZ: the content does not read"); return VG_ERR; }
    gdesc d;
    ibuf b;
    if (read_desc(e, gi, &d, &b)) { free(d.runs); seterr(err, errlen, "RVZ: the record does not read"); return VG_ERR; }
    unsigned char *out = x->kind == K_STORED ? p : e->pay;
    const size_t pn = build_payload(&e->z, g, &d, e->data, out);
    free(d.runs);
    size_t n = pn;
    if (x->kind == K_MADE) n = method_made(&e->z, &e->bz, e->pay, pn, p, e->big * 2);
    else if (x->kind == K_MODEL) {
        unsigned char *body = malloc(x->rec_n ? (size_t)x->rec_n : 1);
        if (!body || rd(e->record, x->rec_at, body, (size_t)x->rec_n) || zsm_build(body, (size_t)x->rec_n, e->pay, pn, NULL, p, g->size, err, errlen) != 0) {
            free(body);
            if (!err[0]) seterr(err, errlen, "RVZ: group %u's model does not build", gi);
            return VG_ERR;
        }
        free(body);
        n = g->size;
    }
    if (n != g->size) { seterr(err, errlen, "RVZ: group %u is not made again", gi); return VG_ERR; }
    return VG_OK;
}

static int make_crc_group(enc *e, uint32_t c, char *err, size_t errlen)
{
    uint32_t crc = 0;
    uint64_t at = 0;
    for (uint32_t j = 0; j < GROUPS_CRC; ++j) {
        const uint32_t i = c * GROUPS_CRC + j;
        e->gofs[j] = at;
        if (i >= e->ns) continue;
        if (make_slot(e, i, e->gbuf + at, err, errlen)) return VG_ERR;
        if (e->ge[e->s[i].owner].kind != K_KEPT) crc = (uint32_t)crc32(crc, e->gbuf + at, e->s[i].n);
        at += e->s[i].n;
    }
    e->gofs[GROUPS_CRC] = at;
    if (crc != e->gcrc[c]) { seterr(err, errlen, "RVZ: groups %u-%u are not made again (their CRC differs)", c * GROUPS_CRC, c * GROUPS_CRC + GROUPS_CRC - 1); return VG_ERR; }
    e->cur = c;
    return VG_OK;
}

static int rvz_encode(void *ep, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = ep;
    unsigned char *p = buf;
    if (at > e->z.size || n > e->z.size - at) { seterr(err, errlen, "RVZ: past the file's end"); return VG_ERR; }
    while (n) {
        size_t lo = 0, hi = e->nsp;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->sp[mid].at + e->sp[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo < e->nsp && at >= e->sp[lo].at) {
            const uint64_t k = e->sp[lo].at + e->sp[lo].n - at < n ? e->sp[lo].at + e->sp[lo].n - at : n;
            if (fill_kept(e, at, p, (size_t)k)) { seterr(err, errlen, "RVZ: the record does not read"); return VG_ERR; }
            p += k; at += k; n -= (size_t)k;
            continue;
        }
        lo = 0; hi = e->ns;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->s[mid].at + e->s[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo == e->ns || at < e->s[lo].at) { seterr(err, errlen, "RVZ: no group at %llu", (unsigned long long)at); return VG_ERR; }
        const uint32_t c = (uint32_t)lo / GROUPS_CRC;
        if (e->cur != c && make_crc_group(e, c, err, errlen)) { e->cur = UINT32_MAX; return VG_ERR; }
        const uint64_t in = at - e->s[lo].at, k = e->s[lo].n - in < n ? e->s[lo].n - in : n;
        memcpy(p, e->gbuf + e->gofs[lo % GROUPS_CRC] + in, (size_t)k);
        p += k; at += k; n -= (size_t)k;
    }
    return VG_OK;
}

static uint64_t rvz_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    (void)content;
    unsigned char *ix = NULL;
    uint64_t at, n;
    if (read_trailer(record, &ix, &at, &n, err, errlen)) return UINT64_MAX;
    ibuf b = { ix, (size_t)n, 0, 0 };
    const uint64_t size = ib_v(&b);
    free(ix);
    if (b.bad) { seterr(err, errlen, "RVZ: the record does not read"); return UINT64_MAX; }
    return size;
}

static void rvz_encoder_close(void *e) { enc_free(e); }

const vg_plugin vg_plugin_rvz = {
    VG_PLUGIN_ABI, "RVZ", 1,
    "Dolphin RVZ disc images (zstd made again; bzip2, LZMA, LZMA2 kept): the GameCube disc, or a Wii disc's raw areas and decrypted partitions; padding as zeros",
    rvz_recognise, rvz_list, rvz_decode, rvz_encoded_size, rvz_encoder_open, rvz_encode, rvz_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
