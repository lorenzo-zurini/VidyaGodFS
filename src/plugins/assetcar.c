/* assetcar.c - the ASSETCAR format plugin, version 1 (vgplugin.h): Apple asset catalogs (Assets.car, compiled by actool
 * from .xcassets: the icons and images of macOS and iOS apps), their LZFSE-compressed renditions decoded. Segments,
 * record and listing: segrec.h. It reads no side inputs.
 *
 * THE FORMAT. A BOM store (big-endian): "BOMStore", the version (1), the number of blocks, the block index's offset and
 * length, the variables' offset and length. The block index: a count, then per block its address and length. The
 * variables: a count, then per variable its block, a name length and the name ("CARHEADER", "RENDITIONS", "FACETKEYS",
 * "KEYFORMAT", ...). A variable's block is a tree ("tree", a version, the root path's block, a block size, a path count);
 * a path is a leaf flag (16 bits), an entry count (16 bits), the next and previous paths, then per entry its value's
 * block and its key's block. RENDITIONS' values are renditions (little-endian from here): "CTSI" (stored "ISTC"), a
 * version, flags, the width and height, a scale, the pixel format ("BGRA", "GA8 ", "DATA", ...), a colour space, a
 * time, a layout, the name (128 bytes), the TLVs' length, 8 bytes, the payload's length (184 bytes in all), the TLVs, then
 * the payload. A bitmap payload compressed by chunks is "CELM" (stored "MLEC"), a version, the compression (3 LZVN, 4
 * LZFSE, ...), the chunk count, then per chunk "KCBC" (stored "KCBC"), two words, its row count, its length and an LZFSE
 * stream of that length (lzfsex.h: "bvx2", "bvxn", "bvx-" blocks to "bvx$").
 *
 * CONTENT: every rendition's decoded chunks, in container order (raw pixels, rows of the bitmap). MEMBERS: one per
 * rendition with chunks that decode, its name (the rendition's file name: "AppIcon_512x512@2x.png"; a name met twice
 * gets "~2"), its chunks' decoded bytes back to back. Everything else (the BOM's blocks, trees, keys, uncompressed and
 * other renditions, chunk headers) stays as it is in the record.
 *
 * RECORD LAYOUT ASSETCAR/1 (segrec.h, trailer magic "VGACAR01"; no head). SR_RAW for every byte outside the chunk
 * streams. K_LZFSE (3): a chunk's stream made again by lzfsex_encode from its decoded bytes, arg 0 (an output room of
 * twice the input and 4 KiB: Apple's actool's choice for every real stream met) or arg 1 (a room of exactly the stream's
 * length: a stream that fell back to a raw block); no record bytes. SR_KEEP: a stream neither makes (kept, its decoded
 * bytes still the content).
 *
 * Recognised: a BOM store with a RENDITIONS tree holding one chunked LZFSE or LZVN rendition at least (a catalog with
 * none, as Strife: Veteran Edition's, holds nothing to decode and is left as it is).
 *
 * Bounds: at most 2^20 blocks and 2^20 renditions; a stream and its decoded bytes of at most SR_MAX_SEG each.
 *
 * VERSION 2 (arc-re6, 12-22) decodes as version 1 and also:
 *   - renditions whose payload is "CELM" with compression 2: ONE gzip member (RFC 1952) of the length the CELM header's
 *     fourth word states, its pixels (ScummVM's iOS catalog: 30 renditions, zlib's level 6). The 10-byte gzip header
 *     (flags 0: no name, extra or comment) stays in the record as raw bytes; the deflate stream and its 8-byte trailer
 *     (CRC-32, size) are a K_GZIP segment: a deflate UNIT (deflate.h: the zlib family's setting, else the model, else its
 *     tokens) whose tail is the trailer. Its record bytes: the stream's length and the unit's length (varints), then the
 *     unit. Listed only when the stream inflates to its end and the trailer holds (its CRC-32 and size).
 *   - raw data renditions ("DWAR", stored "RAWD": a version word and a length, then the bytes: ScummVM's PDFs and JSON):
 *     the bytes as they are, SR_STORED, a member by the rendition's name. One of no bytes is no member.
 *   - LZFSE streams Xcode's newer encoder made (Riven's ScummVM tvOS catalog: 18 chunks of 1.25 to 2.6 MiB the reference
 *     makes otherwise): K_LZFSE arg 2, the input encoded in windows (lzfsex_encode_win: the first ending at 786,432, then
 *     every 523,888 bytes), and arg 3, the same windows from the second (1,310,320). Both rooms are arg 0's.
 * Every other rendition (Apple's image codecs: RLE 1, palette 8, deepmap 10 and 11, blurred 6...) stays in the record, as
 * in version 1 (image internals). RECORD LAYOUT ASSETCAR/2: segrec.h with the trailer magic "VGACAR02", kinds K_LZFSE
 * (args 0 to 3) and K_GZIP; no head. Recognised: a BOM store with a RENDITIONS tree holding one rendition at least that
 * version 2 decodes (chunked LZFSE or LZVN, gzip, or raw data of at least one byte).
 */
#include "deflate.h"
#include "lzfsex.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdlib.h>
#include <string.h>
#include <zlib.h>

enum { K_LZFSE = SR_CODED, K_GZIP = SR_CODED + 1 };
enum { PK_LZFSE = 0, PK_GZIP = 1, PK_DATA = 2 };   /* (a piece's kind) */
#define MAX_BLOCKS (1u << 20)
#define CSI_HEAD 184u

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct cpiece { uint64_t at, n, dn; uint32_t rend, kind; } cpiece;   /* a chunk stream (version 2: or gzip, or data); rend: its rendition */
typedef struct crend { char name[129]; } crend;
typedef struct carp { cpiece *p; size_t np, capp; crend *r; size_t nr, capr; int oom; } carp;

static void car_free(carp *c) { free(c->p); free(c->r); memset(c, 0, sizeof *c); }

static int by_at(const void *a, const void *b)
{
    const cpiece *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

/* the decoded size of the stream at [at, at + n) (SIZE_MAX: it does not decode to its end there) */
static size_t stream_dn(const vg_reader *c, uint64_t at, uint64_t n)
{
    if (n > SR_MAX_SEG) return SIZE_MAX;
    unsigned char *s = malloc(n ? (size_t)n : 1), *o = malloc(SR_MAX_SEG);
    size_t dn = 0, u = SIZE_MAX;
    if (s && o && sr_rd(c, at, s, (size_t)n) == VG_OK) u = lzfsex_decode(s, (size_t)n, o, SR_MAX_SEG, &dn);
    free(s); free(o);
    return u == n ? dn : SIZE_MAX;
}

/* (version 2) inflates a raw deflate stream src[0, n) whose last 8 bytes are a gzip trailer: its decoded bytes into *out
 * (malloc'd) and their count, or SIZE_MAX when the stream does not end exactly 8 bytes before n or the trailer does not
 * hold. out may be NULL (the size only). */
static size_t gz_inflate(const unsigned char *src, size_t n, unsigned char **out)
{
    if (out) *out = NULL;
    if (n < 10) return SIZE_MAX;
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return SIZE_MAX;
    size_t cap = 1u << 16, dn = 0;
    unsigned char *o = malloc(cap);
    int r = Z_OK;
    z.next_in = (unsigned char *)src;
    z.avail_in = (uInt)(n - 8);
    while (o && r == Z_OK) {
        if (dn == cap) {
            if (cap >= SR_MAX_SEG) break;
            unsigned char *q = realloc(o, cap * 2);
            if (!q) break;
            o = q;
            cap *= 2;
        }
        z.next_out = o + dn;
        z.avail_out = (uInt)(cap - dn);
        r = inflate(&z, Z_NO_FLUSH);
        dn = cap - z.avail_out;
        if (r == Z_BUF_ERROR && z.avail_out) break;   /* (out of input before its end) */
        if (r == Z_BUF_ERROR) r = Z_OK;
    }
    int ok = o && r == Z_STREAM_END && z.avail_in == 0;
    inflateEnd(&z);
    if (ok) {
        const unsigned char *t = src + n - 8;
        uint32_t crc = (uint32_t)crc32(0L, o, (uInt)dn);
        ok = le32(t) == crc && le32(t + 4) == (uint32_t)dn;
    }
    if (!ok) { free(o); return SIZE_MAX; }
    if (out) *out = o;
    else free(o);
    return dn;
}

static int add_piece(carp *P, uint64_t at, uint64_t n, uint64_t dn, uint32_t kind, char *err, size_t errlen)
{
    if (P->np == P->capp) {
        size_t cap = P->capp ? P->capp * 2 : 64;
        cpiece *qq = realloc(P->p, cap * sizeof *qq);
        if (!qq) { sr_seterr(err, errlen, "assetcar: out of memory"); return VG_ERR; }
        P->p = qq;
        P->capp = cap;
    }
    P->p[P->np++] = (cpiece){ at, n, dn, (uint32_t)P->nr, kind };
    return VG_OK;
}

/* the catalog's chunk streams (sorted by place, not overlapping) and renditions; VG_OK or VG_ERR with err set. v2: also
 * gzip and raw data renditions (version 2) */
static int parse(const vg_reader *c, carp *P, int sizes, int v2, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[32];
    if (c->size < 32 || sr_rd(c, 0, h, 32) != VG_OK || memcmp(h, "BOMStore", 8) || be32(h + 8) != 1) {
        sr_seterr(err, errlen, "assetcar: not a BOM store"); return VG_ERR;
    }
    uint64_t io = be32(h + 16), il = be32(h + 20), vo = be32(h + 24), vl = be32(h + 28);
    if (io > c->size || il > c->size - io || il < 4 || vo > c->size || vl > c->size - vo || vl < 4 || il > 8u * MAX_BLOCKS + 4 || vl > (1u << 20)) {
        sr_seterr(err, errlen, "assetcar: the block index or the variables do not fit"); return VG_ERR;
    }
    unsigned char *ix = malloc((size_t)il), *vs = malloc((size_t)vl), *seen = NULL;
    int rc = VG_ERR;
    if (!ix || !vs) { sr_seterr(err, errlen, "assetcar: out of memory"); goto done; }
    if (sr_rd(c, io, ix, (size_t)il) != VG_OK || sr_rd(c, vo, vs, (size_t)vl) != VG_OK) { sr_seterr(err, errlen, "assetcar: the file does not read"); goto done; }
    uint32_t nb = be32(ix);
    if (nb > (il - 4) / 8) { sr_seterr(err, errlen, "assetcar: the block index is cut short"); goto done; }
#define BADDR(i) ((uint64_t)be32(ix + 4 + 8 * (size_t)(i)))
#define BLEN(i) ((uint64_t)be32(ix + 8 + 8 * (size_t)(i)))
#define BOK(i) ((i) < nb && BADDR(i) <= c->size && BLEN(i) <= c->size - BADDR(i))
    /* the RENDITIONS variable */
    uint32_t nv = be32(vs), tree = UINT32_MAX;
    size_t p = 4;
    for (uint32_t i = 0; i < nv && p + 5 <= vl; ++i) {
        uint32_t bi = be32(vs + p);
        size_t ln = vs[p + 4];
        if (p + 5 + ln > vl) break;
        if (ln == 10 && memcmp(vs + p + 5, "RENDITIONS", 10) == 0) tree = bi;
        p += 5 + ln;
    }
    if (tree == UINT32_MAX || !BOK(tree) || BLEN(tree) < 20) { sr_seterr(err, errlen, "assetcar: no RENDITIONS tree"); goto done; }
    unsigned char t[20], pg[12];
    seen = calloc((size_t)nb / 8 + 1, 1);
    if (!seen) { sr_seterr(err, errlen, "assetcar: out of memory"); goto done; }
    if (sr_rd(c, BADDR(tree), t, 20) != VG_OK || memcmp(t, "tree", 4)) { sr_seterr(err, errlen, "assetcar: RENDITIONS is not a tree"); goto done; }
    /* down to the first leaf, then along the leaves */
    uint32_t path = be32(t + 8);
    for (unsigned depth = 0;; ++depth) {
        if (depth > 64 || !BOK(path) || BLEN(path) < 12 || sr_rd(c, BADDR(path), pg, 12) != VG_OK) { sr_seterr(err, errlen, "assetcar: a tree path does not read"); goto done; }
        if (pg[0] | pg[1]) break;   /* (a leaf) */
        unsigned char e[4];
        if ((pg[2] << 8 | pg[3]) == 0 || BLEN(path) < 16 || sr_rd(c, BADDR(path) + 12, e, 4) != VG_OK) { sr_seterr(err, errlen, "assetcar: an index path leads nowhere"); goto done; }
        path = be32(e);
    }
    for (unsigned guard = 0; path && guard < MAX_BLOCKS; ++guard) {
        if (!BOK(path) || BLEN(path) < 12 || sr_rd(c, BADDR(path), pg, 12) != VG_OK) { sr_seterr(err, errlen, "assetcar: a tree path does not read"); goto done; }
        unsigned cnt = (unsigned)(pg[2] << 8 | pg[3]);
        if ((uint64_t)12 + 8ull * cnt > BLEN(path)) { sr_seterr(err, errlen, "assetcar: a tree path is cut short"); goto done; }
        for (unsigned k = 0; k < cnt; ++k) {
            unsigned char e[8];
            if (sr_rd(c, BADDR(path) + 12 + 8 * k, e, 4) != VG_OK) goto done;
            uint32_t vb = be32(e);
            if (!BOK(vb) || BLEN(vb) < CSI_HEAD || (seen[vb >> 3] >> (vb & 7) & 1)) continue;
            seen[vb >> 3] |= (unsigned char)(1u << (vb & 7));   /* (a rendition two keys name is one) */
            unsigned char csi[CSI_HEAD];
            uint64_t va = BADDR(vb), vn = BLEN(vb);
            if (sr_rd(c, va, csi, CSI_HEAD) != VG_OK || memcmp(csi, "ISTC", 4)) continue;
            uint64_t body = CSI_HEAD + (uint64_t)le32(csi + 168);
            unsigned char mh[16];
            size_t np0 = P->np;
            int good = 1;
            if (v2 && body + 12 <= vn && sr_rd(c, va + body, mh, 12) == VG_OK && memcmp(mh, "DWAR", 4) == 0) {
                /* (version 2) raw data: its bytes as they are */
                uint64_t ln = le32(mh + 8);
                if (!ln || ln > vn - body - 12) continue;
                if (add_piece(P, va + body + 12, ln, ln, PK_DATA, err, errlen) != VG_OK) goto done;
            } else if (body + 16 > vn || sr_rd(c, va + body, mh, 16) != VG_OK || memcmp(mh, "MLEC", 4)) continue;
            else if (v2 && le32(mh + 8) == 2) {
                /* (version 2) one gzip member: its 10-byte header stays raw, its stream and trailer are the piece */
                uint64_t gl = le32(mh + 12);
                unsigned char gh[10];
                if (gl < 18 || gl > vn - body - 16 || gl - 10 > SR_MAX_SEG || sr_rd(c, va + body + 16, gh, 10) != VG_OK || gh[0] != 0x1F || gh[1] != 0x8B || gh[2] != 8 || gh[3] != 0) continue;
                if (add_piece(P, va + body + 26, gl - 10, 0, PK_GZIP, err, errlen) != VG_OK) goto done;
                if (sizes) {
                    unsigned char *g = malloc((size_t)gl - 10);
                    size_t dn = SIZE_MAX;
                    if (g && sr_rd(c, va + body + 26, g, (size_t)gl - 10) == VG_OK) dn = gz_inflate(g, (size_t)gl - 10, NULL);
                    free(g);
                    if (dn == SIZE_MAX) good = 0;
                    else P->p[P->np - 1].dn = dn;
                }
            } else if (le32(mh + 8) != 3 && le32(mh + 8) != 4) continue;
            else {
                uint32_t nch = le32(mh + 12);
                uint64_t q = body + 16;
                good = nch > 0 && nch <= 4096;
                for (uint32_t j = 0; j < nch && good; ++j) {
                    unsigned char kh[20];
                    if (q + 20 > vn || sr_rd(c, va + q, kh, 20) != VG_OK || memcmp(kh, "KCBC", 4) || le32(kh + 16) > vn - q - 20) { good = 0; break; }
                    uint64_t ln = le32(kh + 16);
                    if (ln && add_piece(P, va + q + 20, ln, 0, PK_LZFSE, err, errlen) != VG_OK) goto done;
                    q += 20 + ln;
                }
                /* only a rendition whose every chunk decodes is a member (listing decodes: no header states the sizes) */
                for (size_t j = np0; j < P->np && good && sizes; ++j)
                    if ((P->p[j].dn = stream_dn(c, P->p[j].at, P->p[j].n)) == SIZE_MAX) good = 0;
            }
            if (!good || P->np == np0) { P->np = np0; continue; }
            if (P->nr == P->capr) {
                size_t cap = P->capr ? P->capr * 2 : 64;
                crend *rr = realloc(P->r, cap * sizeof *rr);
                if (!rr) { sr_seterr(err, errlen, "assetcar: out of memory"); goto done; }
                P->r = rr;
                P->capr = cap;
            }
            memcpy(P->r[P->nr].name, csi + 40, 128);
            P->r[P->nr].name[128] = 0;
            if (!P->r[P->nr].name[0]) strcpy(P->r[P->nr].name, "rendition");
            if (++P->nr > MAX_BLOCKS) { sr_seterr(err, errlen, "assetcar: too many renditions"); goto done; }
        }
        path = be32(pg + 4);
    }
    /* sorted by place; a block met twice (two keys of one rendition) is one */
    qsort(P->p, P->np, sizeof *P->p, by_at);
    size_t w = 0;
    for (size_t i = 0; i < P->np; ++i) {
        if (w && P->p[i].at == P->p[w - 1].at && P->p[i].n == P->p[w - 1].n) continue;
        if (w && P->p[i].at < P->p[w - 1].at + P->p[w - 1].n) { sr_seterr(err, errlen, "assetcar: renditions overlap"); goto done; }
        P->p[w++] = P->p[i];
    }
    P->np = w;
    if (!P->np) { sr_seterr(err, errlen, v2 ? "assetcar: no rendition version 2 decodes (nothing to decode: the catalog stays as it is)" : "assetcar: no compressed rendition (nothing to decode: the catalog stays as it is)"); goto done; }
    rc = VG_OK;
done:
    free(ix); free(vs); free(seen);
    if (rc != VG_OK) car_free(P);
    return rc;
}

/* ---- segments ------------------------------------------------------------------------------------------------------ */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_LZFSE || s->arg > 1 || s->r_n) { sr_seterr(err, errlen, "assetcar: a segment does not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int g_check2(const sr_seg *s, char *err, size_t errlen)
{
    int ok = s->kind == K_LZFSE ? s->arg <= 3 && !s->r_n : s->kind == K_GZIP ? s->arg == 0 && s->r_n >= 2 && s->n >= 8 : 0;
    if (!ok) { sr_seterr(err, errlen, "assetcar: a segment does not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static size_t room(uint64_t c_n, uint64_t n, uint32_t arg) { return arg == 1 ? (size_t)n : (size_t)c_n * 2 + 4096; }

/* an LZFSE segment made again (args 0 and 1: the reference; 2 and 3: Xcode's newer encoder's windows) */
static int gen_lzfse(const sr_seg *s, const unsigned char *content, unsigned char *out, char *err, size_t errlen)
{
    size_t cap = room(s->c_n, s->n, s->arg);
    unsigned char *o = cap <= s->n ? out : malloc(cap);
    if (!o) { sr_seterr(err, errlen, "assetcar: out of memory"); return VG_ERR; }
    size_t m = s->arg < 2 ? lzfsex_encode(content, (size_t)s->c_n, o, cap)
                          : lzfsex_encode_win(content, (size_t)s->c_n, o, cap, LZFSEX_XCODE_FIRST + (s->arg == 3 ? LZFSEX_XCODE_STEP : 0), LZFSEX_XCODE_STEP);
    int ok = m == s->n;
    if (ok && o != out) memcpy(out, o, (size_t)s->n);
    if (o != out) free(o);
    if (!ok) { sr_seterr(err, errlen, "assetcar: an LZFSE stream is not made again"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i; (void)rec;
    return gen_lzfse(s, content, out, err, errlen);
}

typedef struct mem { const unsigned char *p; } mem;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((mem *)ctx)->p + at, n); return VG_OK; }

/* (version 2) a gzip segment: its stream and trailer from its unit */
static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    if (s->kind == K_LZFSE) return gen_lzfse(s, content, out, err, errlen);
    vgu_cursor *uc = state;
    size_t p = 0;
    uint64_t used, un;
    const size_t rn = (size_t)s->r_n;
    if (sr_get_v(rec, rn, &p, &used) || sr_get_v(rec, rn, &p, &un) || un != rn - p || used > s->n) {
        sr_seterr(err, errlen, "assetcar: a gzip segment's record does not read");
        return VG_ERR;
    }
    mem cm = { content }, rm = { rec };
    vg_reader cr = { &cm, s->c_n, mem_read }, rr = { &rm, rn, mem_read };
    vgu_unit u = { p, p + un, 0, s->c_n, 0, s->n, used, NULL, 0 };
    if (vgu_check(uc, &rr, p, p + un, err, errlen) != VG_OK) return VG_ERR;
    if (vgu_cursor_open(uc, &cr, &rr, &u, err, errlen) != VG_OK || vgu_cursor_read(uc, 0, out, (size_t)s->n, err, errlen) != VG_OK) return VG_ERR;
    return VG_OK;
}

static void *g_new(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, "assetcar: the record's head does not read"); return NULL; }
    return (void *)1;
}

static void g_free(void *s) { (void)s; }

static void *g_new2(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, "assetcar: the record's head does not read"); return NULL; }
    vgu_cursor *uc = vgu_cursor_new();
    if (!uc) sr_seterr(err, errlen, "assetcar: out of memory");
    return uc;
}

static void g_free2(void *s) { if (s) vgu_cursor_free(s); }

static const sr_plugin SP = { "assetcar", { 'V', 'G', 'A', 'C', 'A', 'R', '0', '1' }, 1, gen, g_new, g_free, g_check };
static const sr_plugin SP2 = { "assetcar", { 'V', 'G', 'A', 'C', 'A', 'R', '0', '2' }, 2, gen2, g_new2, g_free2, g_check2 };

static int car_recognise_v(const vg_reader *c, int v2)
{
    carp P;
    char e[8];
    if (parse(c, &P, 0, v2, e, sizeof e) != VG_OK) return 0;
    car_free(&P);
    return 1;
}

static int car_list_v(const vg_reader *c, int v2, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    carp P;
    if (parse(c, &P, 1, v2, err, errlen) != VG_OK) return VG_ERR;
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) { sr_seterr(err, errlen, "assetcar: out of memory"); goto done; }
    /* a rendition's chunks lie back to back (one payload): its member is their decoded bytes */
    uint64_t at = 0;
    for (size_t i = 0; i < P.np;) {
        size_t j = i;
        uint64_t n = 0;
        while (j < P.np && P.p[j].rend == P.p[i].rend) n += P.p[j++].dn;
        if (sr_list_add(l, (const unsigned char *)P.r[P.p[i].rend].name, strlen(P.r[P.p[i].rend].name), at, n, err, errlen) != VG_OK) goto done;
        at += n;
        i = j;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    car_free(&P);
    return rc;
}

typedef struct rbuf { unsigned char *p; size_t n, cap; } rbuf;
static int rb_w(void *ctx, const void *b, size_t n)
{
    rbuf *r = ctx;
    if (r->n + n > r->cap) {
        size_t cap = r->cap ? r->cap : 4096;
        while (cap < r->n + n) cap *= 2;
        unsigned char *q = realloc(r->p, cap);
        if (!q) return VG_ERR;
        r->p = q;
        r->cap = cap;
    }
    if (n) memcpy(r->p + r->n, b, n);
    r->n += n;
    return VG_OK;
}

static int car_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    carp P;
    if (parse(c, &P, 1, v2, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t made = 0, newer = 0, kept = 0, gz = 0, gzkept = 0, data = 0, pos = 0;
    unsigned char *src = NULL, *dec = NULL;
    rbuf rec = { 0 }, unit = { 0 }, cw = { 0 };
    vgz_search *zs = v2 ? vgz_search_new() : NULL;
    sr_build *b = (v2 && !zs) ? NULL : sr_build_new(v2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b) { if (v2 && !zs) sr_seterr(err, errlen, "assetcar: out of memory"); goto done; }
    for (size_t i = 0; i < P.np; ++i) {
        const cpiece *q = &P.p[i];
        if (q->at > pos && sr_raw(b, c, pos, q->at - pos, err, errlen) != VG_OK) goto done;
        pos = q->at + q->n;
        if (q->kind == PK_DATA) {
            if (sr_stored(b, c, q->at, q->n, err, errlen) != VG_OK) goto done;
            ++data;
            continue;
        }
        free(src); free(dec);
        dec = NULL;
        src = malloc((size_t)q->n);
        if (!src) { sr_seterr(err, errlen, "assetcar: out of memory"); goto done; }
        if (sr_rd(c, q->at, src, (size_t)q->n) != VG_OK) { sr_seterr(err, errlen, "assetcar: the file does not read"); goto done; }
        if (q->kind == PK_GZIP) {
            if (gz_inflate(src, (size_t)q->n, &dec) != q->dn) { sr_seterr(err, errlen, "assetcar: a gzip rendition no longer decodes"); goto done; }
            mem mm = { src };
            vg_reader sr = { &mm, q->n, mem_read };
            rec.n = unit.n = cw.n = 0;
            vg_writer W = { &cw, rb_w }, U = { &unit, rb_w };
            vgu_decode_args ua = { &sr, 0, q->n, q->dn, NULL, 0, &W, &U, 0, NULL, NULL, zs, NULL, NULL };
            vgu_decode_result res;
            char why[256];
            int r = 0;
            if (vgu_decode(&ua, &res, why, sizeof why) == VG_OK && cw.n == q->dn && memcmp(cw.p, dec, (size_t)q->dn) == 0) {
                unsigned char t[20];
                if (rb_w(&rec, t, sr_put_v(t, res.used)) != VG_OK || rb_w(&rec, t, sr_put_v(t, unit.n)) != VG_OK || rb_w(&rec, unit.p, unit.n) != VG_OK) {
                    sr_seterr(err, errlen, "assetcar: out of memory"); goto done;
                }
                r = sr_check(b, sr_build_count(b), K_GZIP, 0, src, q->n, dec, q->dn, rec.p, rec.n, err, errlen);
                if (r < 0) goto done;
                if (r && sr_put(b, K_GZIP, 0, q->n, dec, q->dn, rec.p, rec.n, err, errlen) != VG_OK) goto done;
            }
            if (r) ++gz;
            else { if (sr_keep(b, src, q->n, dec, q->dn, err, errlen) != VG_OK) goto done; ++gzkept; }
            continue;
        }
        dec = malloc((size_t)q->dn + 64);
        size_t dn = 0;
        if (!dec) { sr_seterr(err, errlen, "assetcar: out of memory"); goto done; }
        if (lzfsex_decode(src, (size_t)q->n, dec, (size_t)q->dn + 64, &dn) != q->n || dn != q->dn) {
            sr_seterr(err, errlen, "assetcar: a stream no longer decodes"); goto done;
        }
        int r = 0;
        for (uint32_t arg = 0; arg < (v2 ? 4u : 2u) && !r; ++arg) {
            if (arg >= 2 && q->dn <= LZFSEX_XCODE_FIRST) break;   /* (no window: the reference's bytes, tried already) */
            r = sr_check(b, sr_build_count(b), K_LZFSE, arg, src, q->n, dec, q->dn, NULL, 0, err, errlen);
            if (r < 0) goto done;
            if (r && sr_put(b, K_LZFSE, arg, q->n, dec, q->dn, NULL, 0, err, errlen) != VG_OK) goto done;
            if (r && arg >= 2) ++newer;
        }
        if (r) ++made;
        else { if (sr_keep(b, src, q->n, dec, q->dn, err, errlen) != VG_OK) goto done; ++kept; }
    }
    if (pos < c->size && sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) {
        if (v2)
            sr_seterr(err, errlen, "assetcar: %zu renditions, %llu LZFSE streams made again (%llu by Xcode's newer windows), %llu kept, %llu gzip made again, %llu kept, %llu raw data",
                      P.nr, (unsigned long long)made, (unsigned long long)newer, (unsigned long long)kept, (unsigned long long)gz, (unsigned long long)gzkept, (unsigned long long)data);
        else
            sr_seterr(err, errlen, "assetcar: %zu renditions, %llu LZFSE streams made again, %llu kept", P.nr, (unsigned long long)made, (unsigned long long)kept);
    }
done:
    free(src); free(dec); free(rec.p); free(unit.p); free(cw.p);
    sr_build_free(b);
    if (zs) vgz_search_free(zs);
    car_free(&P);
    return rc;
}

static int car_recognise(const vg_reader *c) { return car_recognise_v(c, 0); }
static int car_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return car_list_v(c, 0, fn, user, err, errlen); }
static int car_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return car_decode_v(c, 0, content, record, err, errlen); }
static uint64_t car_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *car_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int car_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void car_encoder_close(void *e) { sr_enc_close(e); }

static int car_recognise2(const vg_reader *c) { return car_recognise_v(c, 1); }
static int car_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return car_list_v(c, 1, fn, user, err, errlen); }
static int car_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return car_decode_v(c, 1, content, record, err, errlen); }
static uint64_t car_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *car_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP2, content, record, err, errlen); }

/* ---- arc-codecs2 (12-22): Apple asset catalogs ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t assetcar_record_kept(const vg_reader *record);
static uint64_t assetcar2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_assetcar = {
    VG_PLUGIN_ABI, "ASSETCAR", 1,
    "Apple asset catalog (Assets.car, a BOM store): its LZFSE renditions decoded and made again by Apple's encoder; record ASSETCAR/1",
    car_recognise, car_list, car_decode, car_encoded_size, car_encoder_open, car_encode, car_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = assetcar_record_kept
};

/* ---- arc-re6 (12-22) ---- */
const vg_plugin vg_plugin_assetcar2 = {
    VG_PLUGIN_ABI, "ASSETCAR", 2,
    "Apple asset catalog (Assets.car) as version 1, and its gzip and raw data renditions, and LZFSE streams of Xcode's newer encoder (its windows); record ASSETCAR/2",
    car_recognise2, car_list2, car_decode2, car_encoded_size2, car_encoder_open2, car_encode, car_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = assetcar2_record_kept
};

/* ---- record_kept (vgplugin.h): K_LZFSE is exact (lzfsex_encode, no record bytes); K_GZIP keeps its deflate unit unless
 * it is a family unit (after two varints: layout). RAW renditions in the record are layout to this count. ---- */
static uint64_t assetcar_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    return sr_unit_kept(s, record, 0, 2);
}
static uint64_t assetcar_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
static uint64_t assetcar2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 1u, assetcar_kept_seg); }
