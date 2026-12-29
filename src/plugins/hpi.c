/* hpi.c - the HPI format plugin, version 1 (vgplugin.h): Cavedog's HAPI archives, Total Annihilation's (1997: .hpi,
 * .ufo, .ccx, .gp3; version 0x00010000) and Total Annihilation: Kingdoms' (1999: .hpi, .kmp; version 0x00020000).
 * Segments, record and listing: segrec.h. It reads no side inputs.
 *
 * CHUNKS. Both versions keep compressed data as SQSH chunks: "SQSH", a byte (2), the method (1 LZ77, 2 zlib), a flag
 * (1: the data is scrambled), the data's size, its decoded size and the sum of its bytes as stored (32-bit
 * little-endian each), then the data. Scrambled data's byte x is (b ^ x) + x of the stream's byte b (x its index, mod
 * 256). LZ77 is lzsst.h's lzsst_nel_ta (Mark Nelson's tree as Cavedog used it); Cavedog's packer wrote one byte more
 * after the stream's end marker, kept here as it is. zlib: a zlib stream (RFC 1950) whose deflate stream is a unit
 * (deflate.h: zlib's setting, else the model, else its tokens; the Adler-32 is the unit's tail).
 *
 * VERSION 1 (Total Annihilation). A 20-byte header: "HAPI", 0x00010000, the directory's end, a header key and the
 * directory's start (all 32-bit little-endian). With a key k other than 0, every byte at offset p from the directory's
 * start on is stored as ~((p ^ K) ^ b) of its byte b, K = ~(4k | k >> 6) (its low 8 bits). The directory, its offsets
 * the file's own: a folder is a count and the offset of its entries; an entry is the offset of its NUL-terminated name,
 * the offset of its data and a byte (1: a folder, whose data is a folder; 0: a file, whose data is the offset of its
 * bytes, its size and a byte: 0 stored, else compressed). A compressed file is a table of its chunks' sizes (32-bit
 * each, one per 65536 decoded bytes), then its chunks back to back.
 *
 * VERSION 2 (Kingdoms). A 32-byte header: "HAPI", 0x00020000, the offset and size of the directory, the offset and size
 * of the names, the offset of the data and of the last bytes (32-bit little-endian each); no key. The directory and the
 * names are each a SQSH chunk (zlib), or as they are (a small block: a map's names). A folder is 20 bytes (its name's offset in the names, the offset and count of its
 * folders, the offset and count of its files); a file is 24 (its name's offset, its data's offset in the archive, its
 * decoded size, its stored size: 0 stored, else one SQSH chunk of that size, its date and its checksum).
 *
 * PIECES: every stored file's bytes and every chunk's data (two files naming the very same data share it). Everything
 * else (the headers, directories, names, chunk tables and chunk headers, gaps) is kept RAW (as stored: keyed bytes stay
 * keyed). CONTENT: each piece's decoded bytes, in container order. MEMBERS: every file at its pieces' decoded bytes, named
 * by its path ('/' between folders).
 * SEGMENTS: a stored file of an archive without a key is SR_STORED, with one K_KEYED (its bytes keyed again by place). A
 * chunk is K_CHUNK (arg: its method, and 4 when scrambled) when made again: LZ77 by lzsst_nel_ta (its record: the bytes
 * after the end marker), zlib by its unit (its record: the stream's 2 header bytes, the stream's length and the unit's,
 * varints, then the unit); else SR_KEEP. The HEAD: version 1's key byte K (or none). A chunk that does not decode to its
 * stated size refuses the archive.
 *
 * Bounds: a directory of at most 64 MiB, a chunk of at most SR_MAX_SEG bytes stored and decoded, folders nested at most
 * 64 deep.
 */
#include "cutshort.h"
#include "deflate.h"
#include "lzsst.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define DIR_MAX (64u << 20)
#define DEPTH_MAX 64
#define TAIL_MAX 16u
#define SQSH 19u
enum { K_KEYED = SR_CODED, K_CHUNK = SR_CODED + 1 };
enum { M_LZ = 1, M_ZLIB = 2, A_SCRAMBLED = 4, A_DAMAGED = 8 };   /* (A_DAMAGED: version 2, in memory only) */
#define VG_CUT 2   /* (version 2) hopen's answer for an archive cut short: err holds vg_cut_short's message */

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a piece: a stored file (chunk 0) or a chunk's data */
typedef struct hpiece { uint64_t at, n, dn, content_at; uint32_t kind; } hpiece;   /* kind: 0 stored, else the chunk's method | A_SCRAMBLED */
typedef struct hfile { uint64_t name, size, first; uint32_t npieces, name_len; } hfile;

typedef struct harc {
    int ver;
    int pv;                        /* the plugin version reading it (2: cut short and damaged chunks noted) */
    uint64_t cut;                  /* (version 2) the bytes the format says the archive has, when more than the file's */
    int keyed;
    unsigned char key;
    unsigned char *names;          /* every path, NUL-separated */
    size_t names_n, names_cap;
    hfile *f;
    size_t nf, capf;
    hpiece *p;
    size_t np, capp;
    uint64_t *chunkhdr;            /* (version 1 and 2) where each chunk's header is, by piece: UINT64_MAX for a stored file */
} harc;

static void hfree(harc *a) { free(a->names); free(a->f); free(a->p); free(a->chunkhdr); memset(a, 0, sizeof *a); }

static void unkey(const harc *a, uint64_t at, unsigned char *b, size_t n)
{
    if (!a->keyed) return;
    for (size_t i = 0; i < n; ++i) b[i] = (unsigned char)(((at + i) ^ a->key) ^ (unsigned char)~b[i]);
}
static void rekey(unsigned char key, uint64_t at, unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) b[i] = (unsigned char)~(((at + i) ^ key) ^ b[i]);
}
static void unscramble(unsigned char *b, size_t n)
{
    for (size_t x = 0; x < n; ++x) b[x] = (unsigned char)((unsigned char)(b[x] - (unsigned char)x) ^ (unsigned char)x);
}
static void scramble(unsigned char *b, size_t n)
{
    for (size_t x = 0; x < n; ++x) b[x] = (unsigned char)((unsigned char)(b[x] ^ (unsigned char)x) + (unsigned char)x);
}

static int add_name(harc *a, const char *s, size_t n, uint64_t *at)
{
    if (a->names_n + n + 1 > a->names_cap) {
        size_t cap = a->names_cap ? a->names_cap * 2 : 4096;
        while (cap < a->names_n + n + 1) cap *= 2;
        unsigned char *q = realloc(a->names, cap);
        if (!q) return -1;
        a->names = q;
        a->names_cap = cap;
    }
    *at = a->names_n;
    memcpy(a->names + a->names_n, s, n);
    a->names[a->names_n + n] = 0;
    a->names_n += n + 1;
    return 0;
}

static int add_file(harc *a, const char *path, size_t n, uint64_t size)
{
    if (a->nf >= VG_MAX_MEMBERS) return -1;
    if (a->nf == a->capf) {
        size_t cap = a->capf ? a->capf * 2 : 256;
        hfile *q = realloc(a->f, cap * sizeof *q);
        if (!q) return -1;
        a->f = q;
        a->capf = cap;
    }
    hfile *f = &a->f[a->nf];
    if (add_name(a, path, n, &f->name)) return -1;
    f->name_len = (uint32_t)n;
    f->size = size;
    f->first = a->np;
    f->npieces = 0;
    a->nf++;
    return 0;
}

static int add_piece(harc *a, uint64_t at, uint64_t n, uint64_t dn, uint32_t kind, uint64_t hdr)
{
    if (a->np == a->capp) {
        size_t cap = a->capp ? a->capp * 2 : 1024;
        hpiece *q = realloc(a->p, cap * sizeof *q);
        uint64_t *h = realloc(a->chunkhdr, cap * sizeof *h);
        if (q) a->p = q;
        if (h) a->chunkhdr = h;
        if (!q || !h) return -1;
        a->capp = cap;
    }
    hpiece *p = &a->p[a->np];
    p->at = at; p->n = n; p->dn = dn; p->kind = kind; p->content_at = 0;
    a->chunkhdr[a->np] = hdr;
    a->np++;
    a->f[a->nf - 1].npieces++;
    return 0;
}

/* (version 2) the archive says it has `need` bytes: noted when that is more than the file's (cut short) */
static void past(harc *a, uint64_t need, uint64_t size) { if (a->pv >= 2 && need > size && need > a->cut) a->cut = need; }

/* a chunk's header at `at` (unkeyed): its method | scrambled, sizes; 0 or -1 */
static int chunk_head(harc *a, const vg_reader *c, uint64_t at, uint32_t *kind, uint64_t *cs, uint64_t *us)
{
    unsigned char h[SQSH];
    if (at > c->size || c->size - at < SQSH) past(a, at + SQSH, c->size);
    if (at > c->size || c->size - at < SQSH || sr_rd(c, at, h, SQSH) != VG_OK) return -1;
    unkey(a, at, h, SQSH);
    if (memcmp(h, "SQSH", 4) || (h[5] != M_LZ && h[5] != M_ZLIB) || h[6] > 1) return -1;
    *kind = h[5] | (h[6] ? A_SCRAMBLED : 0);
    *cs = rd32(h + 7);
    *us = rd32(h + 11);
    if (*cs <= SR_MAX_SEG && *cs > c->size - at - SQSH) past(a, at + SQSH + *cs, c->size);
    if (*cs > SR_MAX_SEG || *us > SR_MAX_SEG || *cs > c->size - at - SQSH) return -1;
    return 0;
}

/* ---- version 1 ---------------------------------------------------------------------------------------------------- */

typedef struct v1ctx { harc *a; const vg_reader *c; const unsigned char *dir; uint64_t d0, d1; char path[VG_MAX_PATH + 1]; } v1ctx;

static int v1_rd(v1ctx *v, uint64_t at, size_t n, const unsigned char **p)
{
    if (at < v->d0 || at > v->d1 || n > v->d1 - at) return -1;
    *p = v->dir + (at - v->d0);
    return 0;
}

static int v1_folder(v1ctx *v, uint64_t at, size_t plen, int depth, char *err, size_t errlen)
{
    const unsigned char *h;
    if (depth > DEPTH_MAX || v1_rd(v, at, 8, &h)) { sr_seterr(err, errlen, "hpi: a folder at %llu does not read", (unsigned long long)at); return -1; }
    uint64_t n = rd32(h), el = rd32(h + 4);
    if (n > (v->d1 - v->d0) / 9) { sr_seterr(err, errlen, "hpi: a folder's count does not fit the directory"); return -1; }
    for (uint64_t i = 0; i < n; ++i) {
        const unsigned char *e, *nm, *fd;
        if (v1_rd(v, el + 9 * i, 9, &e)) { sr_seterr(err, errlen, "hpi: an entry does not read"); return -1; }
        uint64_t no = rd32(e), dof = rd32(e + 4);
        if (v1_rd(v, no, 1, &nm)) { sr_seterr(err, errlen, "hpi: a name does not read"); return -1; }
        const unsigned char *z = memchr(nm, 0, (size_t)(v->d1 - no));
        if (!z) { sr_seterr(err, errlen, "hpi: a name does not end"); return -1; }
        size_t k = (size_t)(z - nm), q = plen;
        if (q + k + 1 > VG_MAX_PATH) { sr_seterr(err, errlen, "hpi: a path is too long"); return -1; }
        if (q) v->path[q++] = '/';
        memcpy(v->path + q, nm, k);
        q += k;
        if (e[8]) {
            if (v1_folder(v, dof, q, depth + 1, err, errlen)) return -1;
            continue;
        }
        if (v1_rd(v, dof, 9, &fd)) { sr_seterr(err, errlen, "hpi: a file's entry does not read"); return -1; }
        uint64_t off = rd32(fd), size = rd32(fd + 4);
        unsigned flag = fd[8];
        if (add_file(v->a, v->path, q, size)) { sr_seterr(err, errlen, "hpi: out of memory (or more than %u files)", VG_MAX_MEMBERS); return -1; }
        if (!flag) {
            if (off > v->c->size || size > v->c->size - off) { past(v->a, off + size, v->c->size); sr_seterr(err, errlen, "hpi: a stored file lies past the end"); return -1; }
            if (size && add_piece(v->a, off, size, size, 0, UINT64_MAX)) { sr_seterr(err, errlen, "hpi: out of memory"); return -1; }
            continue;
        }
        uint64_t nc = (size + 65535) / 65536;
        if (off > v->c->size || nc * 4 > v->c->size - off) { past(v->a, off + nc * 4, v->c->size); sr_seterr(err, errlen, "hpi: a file's chunk table lies past the end"); return -1; }
        uint64_t ca = off + 4 * nc, sum = 0;
        for (uint64_t j = 0; j < nc; ++j) {
            uint32_t kind;
            uint64_t cs, us;
            if (chunk_head(v->a, v->c, ca, &kind, &cs, &us)) { sr_seterr(err, errlen, "hpi: a chunk at %llu does not read", (unsigned long long)ca); return -1; }
            if (add_piece(v->a, ca + SQSH, cs, us, kind, ca)) { sr_seterr(err, errlen, "hpi: out of memory"); return -1; }
            ca += SQSH + cs;
            sum += us;
        }
        if (sum != size) { sr_seterr(err, errlen, "hpi: a file's chunks decode to %llu bytes, not %llu", (unsigned long long)sum, (unsigned long long)size); return -1; }
    }
    return 0;
}

/* ---- version 2 ---------------------------------------------------------------------------------------------------- */

/* the block of n bytes at `at`: a whole SQSH chunk (zlib or LZ77) decoded, or (not a chunk: Kingdoms keeps a small
 * block as it is) its bytes, into a new buffer */
static unsigned char *unsqsh(harc *a, const vg_reader *c, uint64_t at, uint64_t n, uint64_t *dn)
{
    uint32_t kind;
    uint64_t cs, us;
    unsigned char m[4];
    if (n < 4 || n > DIR_MAX || sr_rd(c, at, m, 4) != VG_OK) return NULL;
    if (memcmp(m, "SQSH", 4)) {
        unsigned char *d = malloc((size_t)n);
        if (!d || sr_rd(c, at, d, (size_t)n) != VG_OK) { free(d); return NULL; }
        *dn = n;
        return d;
    }
    if (chunk_head(a, c, at, &kind, &cs, &us) || cs + SQSH > n) return NULL;
    unsigned char *s = malloc((size_t)cs + 1), *d = malloc((size_t)us + 1);
    if (!s || !d || sr_rd(c, at + SQSH, s, (size_t)cs) != VG_OK) goto bad;
    unkey(a, at + SQSH, s, (size_t)cs);
    if (kind & A_SCRAMBLED) unscramble(s, (size_t)cs);
    if ((kind & 3) == M_ZLIB) {
        uLongf dl = (uLongf)us;
        if (uncompress(d, &dl, s, (uLong)cs) != Z_OK || dl != us) goto bad;
    } else {
        size_t got;
        if (lzsst_nel_ta_decode(s, (size_t)cs, d, (size_t)us, &got) == SIZE_MAX || got != us) goto bad;
    }
    free(s);
    *dn = us;
    return d;
bad:
    free(s);
    free(d);
    return NULL;
}

typedef struct v2ctx { harc *a; const vg_reader *c; const unsigned char *dir, *nm; uint64_t dn, nn; char path[VG_MAX_PATH + 1]; } v2ctx;

static int v2_name(v2ctx *v, uint64_t at, size_t *k)
{
    if (at >= v->nn) return -1;
    const unsigned char *z = memchr(v->nm + at, 0, (size_t)(v->nn - at));
    if (!z) return -1;
    *k = (size_t)(z - (v->nm + at));
    return 0;
}

static int v2_folder(v2ctx *v, uint64_t at, size_t plen, int depth, char *err, size_t errlen)
{
    if (depth > DEPTH_MAX || at > v->dn || v->dn - at < 20) { sr_seterr(err, errlen, "hpi: a folder does not read"); return -1; }
    const unsigned char *h = v->dir + at;
    uint64_t sd = rd32(h + 4), nsd = rd32(h + 8), fo = rd32(h + 12), nfo = rd32(h + 16);
    if (sd > v->dn || nsd > (v->dn - sd) / 20 || fo > v->dn || nfo > (v->dn - fo) / 24) { sr_seterr(err, errlen, "hpi: a folder's lists do not fit the directory"); return -1; }
    for (uint64_t i = 0; i < nfo; ++i) {
        const unsigned char *e = v->dir + fo + 24 * i;
        size_t k, q = plen;
        if (v2_name(v, rd32(e), &k)) { sr_seterr(err, errlen, "hpi: a file's name does not read"); return -1; }
        if (q + k + 1 > VG_MAX_PATH) { sr_seterr(err, errlen, "hpi: a path is too long"); return -1; }
        if (q) v->path[q++] = '/';
        memcpy(v->path + q, v->nm + rd32(e), k);
        q += k;
        uint64_t off = rd32(e + 4), us = rd32(e + 8), cs = rd32(e + 12);
        if (add_file(v->a, v->path, q, us)) { sr_seterr(err, errlen, "hpi: out of memory (or more than %u files)", VG_MAX_MEMBERS); return -1; }
        if (!cs) {
            if (off > v->c->size || us > v->c->size - off) { past(v->a, off + us, v->c->size); sr_seterr(err, errlen, "hpi: a stored file lies past the end"); return -1; }
            if (us && add_piece(v->a, off, us, us, 0, UINT64_MAX)) { sr_seterr(err, errlen, "hpi: out of memory"); return -1; }
            continue;
        }
        uint32_t kind;
        uint64_t ccs, cus;
        if (v->a->pv >= 2 && (off > v->c->size || cs > v->c->size - off)) past(v->a, off + cs, v->c->size);
        if (chunk_head(v->a, v->c, off, &kind, &ccs, &cus) || ccs + SQSH != cs || cus != us) { sr_seterr(err, errlen, "hpi: a file's chunk at %llu does not read as its entry states", (unsigned long long)off); return -1; }
        if (add_piece(v->a, off + SQSH, ccs, cus, kind, off)) { sr_seterr(err, errlen, "hpi: out of memory"); return -1; }
    }
    for (uint64_t i = 0; i < nsd; ++i) {
        const unsigned char *e = v->dir + sd + 20 * i;
        size_t k, q = plen;
        if (v2_name(v, rd32(e), &k)) { sr_seterr(err, errlen, "hpi: a folder's name does not read"); return -1; }
        if (q + k + 1 > VG_MAX_PATH) { sr_seterr(err, errlen, "hpi: a path is too long"); return -1; }
        if (q) v->path[q++] = '/';
        memcpy(v->path + q, v->nm + rd32(e), k);
        q += k;
        if (v2_folder(v, sd + 20 * i, q, depth + 1, err, errlen)) return -1;
    }
    return 0;
}

/* ---- the archive --------------------------------------------------------------------------------------------------- */

/* (cut not NULL: version 2) a head whose directory or names lie past the file's end is cut short: 0 with *cut the bytes
 * the head says the archive has (0 otherwise) */
static int head_ok_c(const vg_reader *c, unsigned char h[32], int *ver, uint64_t *cut)
{
    if (cut) *cut = 0;
    if (c->size < 20 || sr_rd(c, 0, h, 20) != VG_OK || memcmp(h, "HAPI", 4)) return 0;
    uint32_t v = rd32(h + 4);
    if (v == 0x00010000u) {
        uint64_t end = rd32(h + 8), start = rd32(h + 16);
        *ver = 1;
        if (cut && start >= 20 && start + 8 <= end && end - start <= DIR_MAX && end > c->size) *cut = end;
        return start >= 20 && start + 8 <= end && end <= c->size && end - start <= DIR_MAX;
    }
    if (v == 0x00020000u) {
        if (c->size < 32 && cut) { *cut = 32; *ver = 2; return 0; }
        if (c->size < 32 || sr_rd(c, 0, h, 32) != VG_OK) return 0;
        uint64_t da = rd32(h + 8), dn = rd32(h + 12), na = rd32(h + 16), nn = rd32(h + 20);
        *ver = 2;
        if (cut && dn >= 20 && nn >= 1 && (da + dn > c->size || na + nn > c->size)) *cut = da + dn > na + nn ? da + dn : na + nn;
        return da <= c->size && dn <= c->size - da && na <= c->size && nn <= c->size - na && dn >= 20 && nn >= 1;
    }
    return 0;
}
static int head_ok(const vg_reader *c, unsigned char h[32], int *ver) { return head_ok_c(c, h, ver, NULL); }

/* sort pieces by place (stable), give each its content place, refuse overlaps; files point at their pieces by index */
static int hplan(harc *a, const vg_reader *c, uint64_t *ord_out, char *err, size_t errlen)
{
    (void)c;
    uint64_t *ord = ord_out;
    for (size_t i = 0; i < a->np; ++i) ord[i] = i;
    /* merge sort by (at, n) */
    uint64_t *tmp = malloc((a->np ? a->np : 1) * sizeof *tmp);
    if (!tmp) { sr_seterr(err, errlen, "hpi: out of memory"); return -1; }
    for (size_t w = 1; w < a->np; w *= 2) {
        for (size_t lo = 0; lo < a->np; lo += 2 * w) {
            size_t mid = lo + w < a->np ? lo + w : a->np, hi = lo + 2 * w < a->np ? lo + 2 * w : a->np, i = lo, j = mid, k = lo;
            while (i < mid && j < hi) {
                const hpiece *x = &a->p[ord[i]], *y = &a->p[ord[j]];
                tmp[k++] = (x->at < y->at || (x->at == y->at && x->n <= y->n)) ? ord[i++] : ord[j++];
            }
            while (i < mid) tmp[k++] = ord[i++];
            while (j < hi) tmp[k++] = ord[j++];
        }
        memcpy(ord, tmp, a->np * sizeof *ord);
    }
    free(tmp);
    uint64_t end = 0, cat = 0;
    const hpiece *prev = NULL;
    for (size_t k = 0; k < a->np; ++k) {
        hpiece *p = &a->p[ord[k]];
        if (prev && p->at == prev->at && p->n == prev->n) {
            if (p->dn != prev->dn || p->kind != prev->kind) { sr_seterr(err, errlen, "hpi: two files share bytes but not their sizes"); return -1; }
            p->content_at = prev->content_at;
            ord[k] = UINT64_MAX;   /* (a duplicate: no segment of its own) */
            continue;
        }
        uint64_t lo = a->chunkhdr[ord[k]] != UINT64_MAX ? a->chunkhdr[ord[k]] : p->at;
        if (lo < end) { sr_seterr(err, errlen, "hpi: data at %llu overlaps other data", (unsigned long long)p->at); return -1; }
        p->content_at = cat;
        cat += p->dn;
        end = p->at + p->n;
        prev = p;
    }
    return 0;
}

static int hopen_v(harc *a, const vg_reader *c, int pv, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    a->pv = pv;
    unsigned char h[32];
    int ver;
    uint64_t hcut = 0;
    if (!head_ok_c(c, h, &ver, pv >= 2 ? &hcut : NULL)) {
        if (hcut) { vg_cut_short(err, errlen, hcut, c->size); return VG_CUT; }
        sr_seterr(err, errlen, "hpi: not a HAPI archive (version 1 or 2, its directory inside it)");
        return VG_ERR;
    }
    a->ver = ver;
    a->pv = pv;
    if (ver == 1) {
        uint32_t hk = rd32(h + 12);
        a->keyed = hk != 0;
        a->key = (unsigned char)~((hk * 4) | (hk >> 6));
        v1ctx v = { a, c, NULL, rd32(h + 16), rd32(h + 8), { 0 } };
        unsigned char *dir = malloc((size_t)(v.d1 - v.d0) + 1);
        if (!dir) { sr_seterr(err, errlen, "hpi: out of memory"); return VG_ERR; }
        if (sr_rd(c, v.d0, dir, (size_t)(v.d1 - v.d0)) != VG_OK) { free(dir); sr_seterr(err, errlen, "hpi: the directory does not read"); return VG_ERR; }
        unkey(a, v.d0, dir, (size_t)(v.d1 - v.d0));
        v.dir = dir;
        int r = v1_folder(&v, v.d0, 0, 0, err, errlen);
        free(dir);
        if (r && a->cut) { uint64_t k = a->cut; hfree(a); vg_cut_short(err, errlen, k, c->size); return VG_CUT; }
        if (r) { hfree(a); return VG_ERR; }
    } else {
        uint64_t dn = 0, nn = 0;
        unsigned char *dir = unsqsh(a, c, rd32(h + 8), rd32(h + 12), &dn), *nm = unsqsh(a, c, rd32(h + 16), rd32(h + 20), &nn);
        if (!dir || !nm || dn < 20) { free(dir); free(nm); sr_seterr(err, errlen, "hpi: the directory or the names do not decode"); return VG_ERR; }
        v2ctx v = { a, c, dir, nm, dn, nn, { 0 } };
        int r = v2_folder(&v, 0, 0, 0, err, errlen);
        free(dir);
        free(nm);
        if (r && a->cut) { uint64_t k = a->cut; hfree(a); vg_cut_short(err, errlen, k, c->size); return VG_CUT; }
        if (r) { hfree(a); return VG_ERR; }
    }
    return VG_OK;
}

/* ---- (version 2) damaged as shipped -------------------------------------------------------------------------------- *
 * A chunk is DAMAGED when the sum of its stored bytes (unkeyed, still scrambled) is not its header's checksum, or its data
 * does not decode to the size its header states (zlib: inflate fails or stops elsewhere; LZ77: the decoder fails or makes
 * another count). A file with a damaged chunk is kept exactly as shipped: every chunk of it is SR_STORED (its data's bytes
 * as they are in the archive, keyed and scrambled as stored), and it is listed as "<its path>.sqsh", its size the chunks'
 * stored bytes. Files sharing a damaged chunk's data are damaged with it. Each chunk is decoded once (list too). */
typedef struct atix { uint64_t at, i; } atix;
static int by_at(const void *x, const void *y)
{
    const atix *a = x, *b = y;
    return a->at < b->at ? -1 : a->at > b->at ? 1 : (a->i > b->i) - (a->i < b->i);
}
static int hdamage(harc *a, const vg_reader *c, uint64_t *ndamaged, char *err, size_t errlen)
{
    *ndamaged = 0;
    if (!a->np) return VG_OK;
    unsigned char *dmg = calloc(a->np, 1), *s = NULL, *d = NULL;
    atix *ord = malloc(a->np * sizeof *ord);
    size_t scap = 0, dcap = 0;
    int rc = VG_ERR;
    if (!dmg || !ord) { sr_seterr(err, errlen, "hpi: out of memory"); goto done; }
    for (size_t i = 0; i < a->np; ++i) {
        const hpiece *q = &a->p[i];
        if (!q->kind || a->chunkhdr[i] == UINT64_MAX) continue;
        unsigned char h[SQSH];
        if (sr_rd(c, a->chunkhdr[i], h, SQSH) != VG_OK) { sr_seterr(err, errlen, "hpi: the archive does not read"); goto done; }
        unkey(a, a->chunkhdr[i], h, SQSH);
        if (q->n + 1 > scap) { free(s); scap = (size_t)q->n + 1; s = malloc(scap); }
        if (q->dn + 1 > dcap) { free(d); dcap = (size_t)q->dn + 1; d = malloc(dcap); }
        if (!s || !d) { scap = dcap = 0; sr_seterr(err, errlen, "hpi: out of memory"); goto done; }
        if (sr_rd(c, q->at, s, (size_t)q->n) != VG_OK) { sr_seterr(err, errlen, "hpi: the archive does not read"); goto done; }
        unkey(a, q->at, s, (size_t)q->n);
        uint32_t sum = 0;
        for (size_t k = 0; k < q->n; ++k) sum += s[k];
        if (sum != rd32(h + 15)) { dmg[i] = 1; continue; }
        if (q->kind & A_SCRAMBLED) unscramble(s, (size_t)q->n);
        if ((q->kind & 3) == M_ZLIB) {
            uLongf dl = (uLongf)q->dn;
            if (uncompress(d, &dl, s, (uLong)q->n) != Z_OK || dl != q->dn) dmg[i] = 1;
        } else {
            size_t got;
            if (lzsst_nel_ta_decode(s, (size_t)q->n, d, (size_t)q->dn, &got) == SIZE_MAX || got != q->dn) dmg[i] = 1;
        }
    }
    /* the closure: a file with a damaged chunk is damaged whole; a chunk's data shared by files is damaged in each */
    for (size_t i = 0; i < a->np; ++i) { ord[i].at = a->p[i].at; ord[i].i = i; }
    qsort(ord, a->np, sizeof *ord, by_at);
    for (int changed = 1; changed;) {
        changed = 0;
        for (size_t f = 0; f < a->nf; ++f) {
            const hfile *F = &a->f[f];
            int any = 0;
            for (uint32_t k = 0; k < F->npieces; ++k) any |= dmg[F->first + k];
            if (any) for (uint32_t k = 0; k < F->npieces; ++k) if (!dmg[F->first + k]) { dmg[F->first + k] = 1; changed = 1; }
        }
        for (size_t lo = 0; lo < a->np;) {
            size_t hi = lo;
            int any = 0;
            while (hi < a->np && ord[hi].at == ord[lo].at) any |= dmg[ord[hi++].i];
            if (any) for (size_t k = lo; k < hi; ++k) if (!dmg[ord[k].i]) { dmg[ord[k].i] = 1; changed = 1; }
            lo = hi;
        }
    }
    for (size_t i = 0; i < a->np; ++i)
        if (dmg[i]) { a->p[i].kind |= A_DAMAGED; a->p[i].dn = a->p[i].n; ++*ndamaged; }
    for (size_t f = 0; f < a->nf; ++f) {
        hfile *F = &a->f[f];
        if (!F->npieces || !(a->p[F->first].kind & A_DAMAGED)) continue;
        F->size = 0;
        for (uint32_t k = 0; k < F->npieces; ++k) F->size += a->p[F->first + k].n;
    }
    rc = VG_OK;
done:
    free(dmg); free(ord); free(s); free(d);
    return rc;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

typedef struct gstate { lzsst *w; vgu_cursor *uc; int keyed; unsigned char key; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    if (head_n > 1) { sr_seterr(err, errlen, "hpi: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (g) { g->w = lzsst_new(); g->uc = vgu_cursor_new(); }
    if (!g || !g->w || !g->uc) {
        if (g) { lzsst_free(g->w); if (g->uc) vgu_cursor_free(g->uc); }
        free(g);
        sr_seterr(err, errlen, "hpi: out of memory");
        return NULL;
    }
    g->keyed = head_n == 1;
    g->key = head_n ? head[0] : 0;
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    lzsst_free(g->w);
    vgu_cursor_free(g->uc);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = 0;
    if (s->kind == K_KEYED) ok = s->arg == 0 && s->r_n == 0 && s->c_n == s->n;
    else if (s->kind == K_CHUNK) {
        unsigned m = s->arg & 3;
        ok = !(s->arg & ~7u) && (m == M_LZ ? s->r_n <= TAIL_MAX : m == M_ZLIB ? s->r_n >= 4 : 0);
    }
    if (!ok) { sr_seterr(err, errlen, "hpi: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

typedef struct mem { const unsigned char *p; } mem;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((mem *)ctx)->p + at, n); return VG_OK; }

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *g = state;
    const size_t n = (size_t)s->n;
    if (s->kind == K_KEYED) {
        if (!g->keyed) { sr_seterr(err, errlen, "hpi: a keyed segment in an archive without a key"); return VG_ERR; }
        memcpy(out, content, n);
        rekey(g->key, s->at, out, n);
        return VG_OK;
    }
    if ((s->arg & 3) == M_LZ) {
        size_t tl = (size_t)s->r_n;
        if (tl > n || lzsst_nel_ta(g->w, content, (size_t)s->c_n, out, n - tl) != n - tl) { sr_seterr(err, errlen, "hpi: LZ77 does not make a chunk again"); return VG_ERR; }
        memcpy(out + n - tl, rec, tl);
    } else {
        size_t p = 2;
        uint64_t used, un;
        const size_t rn = (size_t)s->r_n;
        if (n < 2 || sr_get_v(rec, rn, &p, &used) || sr_get_v(rec, rn, &p, &un) || un > rn - p || used > n - 2) goto bad;
        memcpy(out, rec, 2);
        mem cm = { content }, rm = { rec };
        vg_reader cr = { &cm, s->c_n, mem_read }, rr = { &rm, rn, mem_read };
        vgu_unit u = { p, p + un, 0, s->c_n, 0, n - 2, used, NULL, 0 };
        if (vgu_check(g->uc, &rr, p, p + un, err, errlen) != VG_OK) return VG_ERR;
        if (vgu_cursor_open(g->uc, &cr, &rr, &u, err, errlen) != VG_OK || vgu_cursor_read(g->uc, 0, out + 2, n - 2, err, errlen) != VG_OK) return VG_ERR;
    }
    if (s->arg & A_SCRAMBLED) scramble(out, n);
    if (g->keyed) rekey(g->key, s->at, out, n);
    return VG_OK;
bad:
    sr_seterr(err, errlen, "hpi: a chunk's record does not read");
    return VG_ERR;
}

static const sr_plugin SP = { "hpi", { 'V', 'G', 'H', 'A', 'P', 'I', 'R', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP2 = { "hpi", { 'V', 'G', 'H', 'A', 'P', 'I', 'R', '2' }, 2, gen, g_new, g_free, g_check };   /* (version 2's layout) */

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int hpi_recognise(const vg_reader *c)
{
    unsigned char h[32];
    int ver;
    return head_ok(c, h, &ver);
}

static int list_v(const vg_reader *c, vg_member_fn fn, void *user, int pv, char *err, size_t errlen)
{
    harc a;
    if (hopen_v(&a, c, pv, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    uint64_t *ord = malloc((a.np ? a.np : 1) * sizeof *ord), nd = 0;
    char *nm = malloc(VG_MAX_PATH + 8);
    if (!l || !ord || !nm) { sr_seterr(err, errlen, "hpi: out of memory"); goto done; }
    if (pv >= 2 && hdamage(&a, c, &nd, err, errlen)) goto done;
    if (hplan(&a, c, ord, err, errlen)) goto done;
    for (size_t i = 0; i < a.nf; ++i) {
        const hfile *f = &a.f[i];
        uint64_t at = f->npieces ? a.p[f->first].content_at : 0;
        for (uint32_t k = 1; k < f->npieces; ++k)   /* a file's chunks lie back to back in the content */
            if (a.p[f->first + k].content_at != a.p[f->first + k - 1].content_at + a.p[f->first + k - 1].dn) { sr_seterr(err, errlen, "hpi: a file's chunks are not back to back"); goto done; }
        size_t k = f->name_len;
        memcpy(nm, a.names + f->name, k);
        if (f->npieces && (a.p[f->first].kind & A_DAMAGED)) { memcpy(nm + k, ".sqsh", 5); k += 5; }   /* (version 2: as shipped) */
        if (k > VG_MAX_PATH) { sr_seterr(err, errlen, "hpi: a path is too long"); goto done; }
        if (sr_list_add(l, (const unsigned char *)nm, k, at, f->size, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    free(ord);
    free(nm);
    sr_list_free(l);
    hfree(&a);
    return rc;
}
static int hpi_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, fn, user, 1, err, errlen); }

typedef struct rbuf { unsigned char *p; size_t n, cap; } rbuf;
static int rb_w(void *ctx, const void *d, size_t n)
{
    rbuf *b = ctx;
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 4096;
        while (cap < b->n + n) cap *= 2;
        unsigned char *q = realloc(b->p, cap);
        if (!q) return VG_ERR;
        b->p = q;
        b->cap = cap;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
    return VG_OK;
}

static int decode_v(const vg_reader *c, vg_writer *content, vg_writer *record, int pv, char *err, size_t errlen)
{
    harc a;
    if (hopen_v(&a, c, pv, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nst = 0, nkeyed = 0, nlz = 0, nzf = 0, nzo = 0, nkeep = 0, tails = 0, ndmg = 0;
    unsigned char *src = NULL, *dec = NULL;
    rbuf cw = { 0 }, rec = { 0 };
    lzsst *w = lzsst_new();
    vgz_search *zs = vgz_search_new();
    uint64_t *ord = malloc((a.np ? a.np : 1) * sizeof *ord);
    sr_build *b = NULL;
    if (!w || !zs || !ord) { sr_seterr(err, errlen, "hpi: out of memory"); goto done; }
    if (pv >= 2 && hdamage(&a, c, &ndmg, err, errlen)) goto done;
    if (hplan(&a, c, ord, err, errlen)) goto done;
    b = sr_build_new(pv >= 2 ? &SP2 : &SP, content, record, a.keyed ? &a.key : NULL, a.keyed ? 1 : 0, err, errlen);
    if (!b) goto done;
    size_t srccap = 0, deccap = 0;
    uint64_t pos = 0;
    for (size_t k = 0; k < a.np; ++k) {
        if (ord[k] == UINT64_MAX) continue;
        const hpiece *q = &a.p[ord[k]];
        if (sr_raw(b, c, pos, q->at - pos, err, errlen) != VG_OK) goto done;
        pos = q->at + q->n;
        if (q->kind & A_DAMAGED) {   /* (version 2) as shipped */
            if (sr_stored(b, c, q->at, q->n, err, errlen) != VG_OK) goto done;
            continue;
        }
        if (!q->kind && !a.keyed) {
            if (sr_stored(b, c, q->at, q->n, err, errlen) != VG_OK) goto done;
            ++nst;
            continue;
        }
        if (q->n > srccap || q->dn + 1 > deccap) {
            free(src); free(dec);
            srccap = q->n > srccap ? (size_t)q->n : srccap;
            deccap = q->dn + 1 > deccap ? (size_t)q->dn + 1 : deccap;
            src = malloc(srccap ? srccap : 1);
            dec = malloc(deccap);
            if (!src || !dec) { sr_seterr(err, errlen, "hpi: out of memory"); goto done; }
        }
        if (!q->kind) {   /* a stored file of a keyed archive: in pieces of SR_MAX_SEG */
            for (uint64_t o = 0; o < q->n; o += SR_MAX_SEG) {
                size_t m = q->n - o < SR_MAX_SEG ? (size_t)(q->n - o) : SR_MAX_SEG;
                if (m > srccap) { free(src); srccap = m; src = malloc(m); if (!src) { sr_seterr(err, errlen, "hpi: out of memory"); goto done; } }
                if (sr_rd(c, q->at + o, src, m) != VG_OK) { sr_seterr(err, errlen, "hpi: the archive does not read"); goto done; }
                unsigned char *pl = malloc(m);
                if (!pl) { sr_seterr(err, errlen, "hpi: out of memory"); goto done; }
                memcpy(pl, src, m);
                unkey(&a, q->at + o, pl, m);
                int r = sr_check(b, sr_build_count(b), K_KEYED, 0, src, m, pl, m, NULL, 0, err, errlen);
                if (r > 0) r = sr_put(b, K_KEYED, 0, m, pl, m, NULL, 0, err, errlen) == VG_OK ? 1 : -1;
                free(pl);
                if (r < 0 || !r) { if (!r) sr_seterr(err, errlen, "hpi: a keyed file is not keyed again"); goto done; }
            }
            ++nkeyed;
            continue;
        }
        if (sr_rd(c, q->at, src, (size_t)q->n) != VG_OK) { sr_seterr(err, errlen, "hpi: the archive does not read"); goto done; }
        /* the stream: unkeyed, unscrambled (src stays as stored) */
        unsigned char *st = malloc((size_t)q->n + 1);
        if (!st) { sr_seterr(err, errlen, "hpi: out of memory"); goto done; }
        memcpy(st, src, (size_t)q->n);
        unkey(&a, q->at, st, (size_t)q->n);
        if (q->kind & A_SCRAMBLED) unscramble(st, (size_t)q->n);
        int r = 0;
        rec.n = 0;
        if ((q->kind & 3) == M_LZ) {
            size_t got, used = lzsst_nel_ta_decode(st, (size_t)q->n, dec, (size_t)q->dn, &got);
            if (used == SIZE_MAX || got != q->dn) {
                free(st); sr_seterr(err, errlen, "hpi: the LZ77 chunk at %llu does not decode to its %llu bytes", (unsigned long long)q->at, (unsigned long long)q->dn); goto done;
            }
            if (q->n - used <= TAIL_MAX) {
                r = sr_check(b, sr_build_count(b), K_CHUNK, q->kind, src, q->n, dec, q->dn, st + used, q->n - used, err, errlen);
                if (r > 0) { r = sr_put(b, K_CHUNK, q->kind, q->n, dec, q->dn, st + used, q->n - used, err, errlen) == VG_OK ? 1 : -1; if (r > 0) { ++nlz; tails += q->n - used; } }
            }
            if (!r && pv >= 2) {
                free(st); sr_seterr(err, errlen, "hpi: a plugin gap: the LZ77 chunk at %llu is not Cavedog's packer's (%llu bytes after its end marker)", (unsigned long long)q->at, (unsigned long long)(q->n - used)); goto done;
            }
        } else {
            if (q->n < 6) { free(st); sr_seterr(err, errlen, "hpi: a zlib chunk with no room for its header"); goto done; }
            mem mm = { st };
            vg_reader sr = { &mm, q->n, mem_read };
            cw.n = 0;
            rbuf unit = { 0 };
            vg_writer W = { &cw, rb_w }, U = { &unit, rb_w };
            vgu_decode_args ua = { &sr, 2, q->n - 2, q->dn, NULL, 0, &W, &U, 0, NULL, NULL, zs, NULL, NULL };
            vgu_decode_result res;
            char why[256];
            if (pv >= 2) {   /* (version 2) exact encoders only: the zlib family, Info-ZIP's deflate, the Iron Plague's setting */
                if (vgu_decode_exact_with(&ua, VGU_X_IZIP | VGU_X_IZ6H, &res, why, sizeof why) != VG_OK || cw.n != q->dn) {
                    free(unit.p); free(st); sr_seterr(err, errlen, "hpi: a plugin gap: the zlib chunk at %llu (%llu bytes) is made by no exact encoder here (%s)", (unsigned long long)q->at, (unsigned long long)q->dn, why); goto done;
                }
            } else if (vgu_decode(&ua, &res, why, sizeof why) != VG_OK || cw.n != q->dn) {
                free(unit.p); free(st); sr_seterr(err, errlen, "hpi: the zlib chunk at %llu does not decode to its %llu bytes", (unsigned long long)q->at, (unsigned long long)q->dn); goto done;
            }
            memcpy(dec, cw.p, (size_t)q->dn);
            unsigned char t[20];
            int bad = rb_w(&rec, st, 2) != VG_OK || rb_w(&rec, t, sr_put_v(t, res.used)) != VG_OK || rb_w(&rec, t, sr_put_v(t, unit.n)) != VG_OK ||
                      rb_w(&rec, unit.p, unit.n) != VG_OK;
            free(unit.p);
            if (bad) { free(st); sr_seterr(err, errlen, "hpi: out of memory"); goto done; }
            r = sr_check(b, sr_build_count(b), K_CHUNK, q->kind, src, q->n, dec, q->dn, rec.p, rec.n, err, errlen);
            if (r > 0) { r = sr_put(b, K_CHUNK, q->kind, q->n, dec, q->dn, rec.p, rec.n, err, errlen) == VG_OK ? 1 : -1; if (r > 0) { if (res.kind == VGU_FAMILY) ++nzf; else ++nzo; } }
        }
        free(st);
        if (r < 0) goto done;
        if (!r && pv >= 2) { sr_seterr(err, errlen, "hpi: a plugin gap: the chunk at %llu is not made again", (unsigned long long)q->at); goto done; }
        if (!r) {
            if (sr_keep(b, src, q->n, dec, q->dn, err, errlen) != VG_OK) goto done;
            ++nkeep;
        }
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "hpi: version %d%s: %llu stored, %llu keyed, %llu LZ77 chunks made again (%llu bytes after their ends kept), %llu zlib chunks by zlib's setting, %llu by their units otherwise, %llu kept, %llu damaged as shipped",
                  a.ver, a.keyed ? " (keyed)" : "", (unsigned long long)nst, (unsigned long long)nkeyed, (unsigned long long)nlz, (unsigned long long)tails,
                  (unsigned long long)nzf, (unsigned long long)nzo, (unsigned long long)nkeep, (unsigned long long)ndmg);
done:
    sr_build_free(b);
    if (zs) vgz_search_free(zs);
    lzsst_free(w);
    free(ord);
    free(cw.p);
    free(rec.p);
    free(src);
    free(dec);
    hfree(&a);
    return rc;
}
static int hpi_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, content, record, 1, err, errlen); }

static uint64_t hpi_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *hpi_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int hpi_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void hpi_encoder_close(void *e) { sr_enc_close(e); }

/* ---- stage2-archives (12-16): Total Annihilation's and Kingdoms' HPI ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t hpi_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_hpi = {
    VG_PLUGIN_ABI, "HPI", 1,
    "Cavedog HAPI archive (Total Annihilation .hpi .ufo .ccx .gp3, Kingdoms .hpi .kmp): keyed and scrambled SQSH chunks, LZ77 made again as Cavedog's packer made it, zlib by its unit",
    hpi_recognise, hpi_list, hpi_decode, hpi_encoded_size, hpi_encoder_open, hpi_encode, hpi_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = hpi_record_kept
};

/* ---- record_kept (vgplugin.h): K_KEYED (no record bytes) and an LZ77 K_CHUNK (the bytes after the end marker) are
 * exact; a zlib K_CHUNK keeps its deflate unit unless it is a family unit (after the zlib header and two varints:
 * layout); SR_KEEP keeps its bytes ---- */
static uint64_t hpi_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    if (s->kind != K_CHUNK || (s->arg & 3) != M_ZLIB) return 0;
    return sr_unit_kept(s, record, 2, 2);
}
static uint64_t hpi_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, hpi_kept_seg); }

/* ---- version 2 (arc-misc4, 12-29: no fallbacks) ----------------------------------------------------------------------
 * VERSION 2 lists, decodes and encodes as version 1 except in four things.
 *   - Every exact path of version 1 is kept (stored and keyed files, LZ77 chunks made again by lzsst_nel_ta with the bytes
 *     after their end marker, zlib chunks by a setting of the zlib family) and it adds Info-ZIP's deflate (deflate.h's
 *     VGU_X_IZIP, unit kind 7) and the setting Total Annihilation: Kingdoms' Iron Plague packer used (VGU_X_IZ6H: Info-ZIP's
 *     level 6, hash bits 15, a 16 KiB literal buffer). Found from the streams: of the 1,516 chunks of IPData.hpi,
 *     IPEnglish.hpi and IPMissions.hpi, the 83 no zlib setting makes are Info-ZIP's: 34 at settings VGU_X_IZIP tries, 49
 *     only at VGU_X_IZ6H's.
 *   - NO FALLBACK: a chunk no exact encoder makes refuses the archive ("a plugin gap"): no model, no tokens, no SR_KEEP.
 *     record_kept is 0 for every record it writes, and its encoder refuses a record that keeps anything.
 *   - DAMAGED AS SHIPPED (hdamage above): a chunk whose checksum or decoded size is not its header's is kept as it is, its
 *     file listed as "<path>.sqsh".
 *   - CUT SHORT: an archive whose directory, names, chunk tables or data lie past the file's end is recognised and refused
 *     in list and decode with "cut short: the format says N bytes, the file has M" (cutshort.h).
 * RECORD LAYOUT HPI/2: segrec with version 1's kinds and the trailer "VGHAPIR2"; version 1 refuses it and version 2 refuses
 * an HPI/1 record. Recognition is version 1's, plus archives cut short: the converter needs nothing new. */
static int hpi_recognise2(const vg_reader *c)
{
    unsigned char h[32];
    int ver;
    uint64_t cut = 0;
    return head_ok_c(c, h, &ver, &cut) || cut != 0;
}
static int hpi_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, fn, user, 2, err, errlen); }
static int hpi_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, content, record, 2, err, errlen); }
static uint64_t hpi_record_kept2(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, hpi_kept_seg); }
static uint64_t hpi_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *hpi_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    if (hpi_record_kept2(record) != 0) { sr_seterr(err, errlen, "hpi: the record is not an HPI 2 record that keeps nothing"); return NULL; }
    return sr_enc_open(&SP2, content, record, err, errlen);
}

const vg_plugin vg_plugin_hpi2 = {
    VG_PLUGIN_ABI, "HPI", 2,
    "Cavedog HAPI archive (Total Annihilation, Kingdoms): keyed and scrambled SQSH chunks, LZ77 made again as Cavedog's packer made it, "
    "zlib by the zlib family or Info-ZIP's deflate (Kingdoms' Iron Plague), else refused (no fallback); damaged chunks kept as shipped",
    hpi_recognise2, hpi_list2, hpi_decode2, hpi_encoded_size2, hpi_encoder_open2, hpi_encode, hpi_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = hpi_record_kept2
};
