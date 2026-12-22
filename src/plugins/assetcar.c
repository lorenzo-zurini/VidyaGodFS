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
 */
#include "lzfsex.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

enum { K_LZFSE = SR_CODED };
#define MAX_BLOCKS (1u << 20)
#define CSI_HEAD 184u

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct cpiece { uint64_t at, n, dn; uint32_t rend; } cpiece;   /* a chunk stream; rend: its rendition */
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

/* the catalog's chunk streams (sorted by place, not overlapping) and renditions; VG_OK or VG_ERR with err set */
static int parse(const vg_reader *c, carp *P, int sizes, char *err, size_t errlen)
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
            if (body + 16 > vn || sr_rd(c, va + body, mh, 16) != VG_OK || memcmp(mh, "MLEC", 4) || (le32(mh + 8) != 3 && le32(mh + 8) != 4)) continue;
            uint32_t nch = le32(mh + 12);
            uint64_t q = body + 16;
            size_t np0 = P->np;
            int good = nch > 0 && nch <= 4096;
            for (uint32_t j = 0; j < nch && good; ++j) {
                unsigned char kh[20];
                if (q + 20 > vn || sr_rd(c, va + q, kh, 20) != VG_OK || memcmp(kh, "KCBC", 4) || le32(kh + 16) > vn - q - 20) { good = 0; break; }
                uint64_t ln = le32(kh + 16);
                if (ln) {
                    if (P->np == P->capp) {
                        size_t cap = P->capp ? P->capp * 2 : 64;
                        cpiece *qq = realloc(P->p, cap * sizeof *qq);
                        if (!qq) { sr_seterr(err, errlen, "assetcar: out of memory"); goto done; }
                        P->p = qq;
                        P->capp = cap;
                    }
                    P->p[P->np++] = (cpiece){ va + q + 20, ln, 0, (uint32_t)P->nr };
                }
                q += 20 + ln;
            }
            /* only a rendition whose every chunk decodes is a member (listing decodes: no header states the sizes) */
            for (size_t j = np0; j < P->np && good && sizes; ++j)
                if ((P->p[j].dn = stream_dn(c, P->p[j].at, P->p[j].n)) == SIZE_MAX) good = 0;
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
    if (!P->np) { sr_seterr(err, errlen, "assetcar: no compressed rendition (nothing to decode: the catalog stays as it is)"); goto done; }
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

static size_t room(uint64_t c_n, uint64_t n, uint32_t arg) { return arg ? (size_t)n : (size_t)c_n * 2 + 4096; }

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i; (void)rec;
    size_t cap = room(s->c_n, s->n, s->arg);
    unsigned char *o = cap <= s->n ? out : malloc(cap);
    if (!o) { sr_seterr(err, errlen, "assetcar: out of memory"); return VG_ERR; }
    size_t m = lzfsex_encode(content, (size_t)s->c_n, o, cap);
    int ok = m == s->n;
    if (ok && o != out) memcpy(out, o, (size_t)s->n);
    if (o != out) free(o);
    if (!ok) { sr_seterr(err, errlen, "assetcar: an LZFSE stream is not made again"); return VG_ERR; }
    return VG_OK;
}

static void *g_new(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, "assetcar: the record's head does not read"); return NULL; }
    return (void *)1;
}

static void g_free(void *s) { (void)s; }

static const sr_plugin SP = { "assetcar", { 'V', 'G', 'A', 'C', 'A', 'R', '0', '1' }, 1, gen, g_new, g_free, g_check };

static int car_recognise(const vg_reader *c)
{
    carp P;
    char e[8];
    if (parse(c, &P, 0, e, sizeof e) != VG_OK) return 0;
    car_free(&P);
    return 1;
}

static int car_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    carp P;
    if (parse(c, &P, 1, err, errlen) != VG_OK) return VG_ERR;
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

static int car_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    carp P;
    if (parse(c, &P, 1, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t made = 0, kept = 0, pos = 0;
    unsigned char *src = NULL, *dec = NULL, *re = NULL;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    for (size_t i = 0; i < P.np; ++i) {
        const cpiece *q = &P.p[i];
        if (q->at > pos && sr_raw(b, c, pos, q->at - pos, err, errlen) != VG_OK) goto done;
        free(src); free(dec);
        src = malloc((size_t)q->n);
        dec = malloc((size_t)q->dn + 64);
        size_t dn = 0;
        if (!src || !dec) { sr_seterr(err, errlen, "assetcar: out of memory"); goto done; }
        if (sr_rd(c, q->at, src, (size_t)q->n) != VG_OK || lzfsex_decode(src, (size_t)q->n, dec, (size_t)q->dn + 64, &dn) != q->n || dn != q->dn) {
            sr_seterr(err, errlen, "assetcar: a stream no longer decodes"); goto done;
        }
        int r = 0;
        for (uint32_t arg = 0; arg < 2 && !r; ++arg) {
            r = sr_check(b, sr_build_count(b), K_LZFSE, arg, src, q->n, dec, q->dn, NULL, 0, err, errlen);
            if (r < 0) goto done;
            if (r && sr_put(b, K_LZFSE, arg, q->n, dec, q->dn, NULL, 0, err, errlen) != VG_OK) goto done;
        }
        if (r) ++made;
        else { if (sr_keep(b, src, q->n, dec, q->dn, err, errlen) != VG_OK) goto done; ++kept; }
        pos = q->at + q->n;
    }
    if (pos < c->size && sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "assetcar: %zu renditions, %llu LZFSE streams made again, %llu kept", P.nr, (unsigned long long)made, (unsigned long long)kept);
done:
    free(src); free(dec); free(re);
    sr_build_free(b);
    car_free(&P);
    return rc;
}

static uint64_t car_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *car_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int car_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void car_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs2 (12-22): Apple asset catalogs ---- */
const vg_plugin vg_plugin_assetcar = {
    VG_PLUGIN_ABI, "ASSETCAR", 1,
    "Apple asset catalog (Assets.car, a BOM store): its LZFSE renditions decoded and made again by Apple's encoder; record ASSETCAR/1",
    car_recognise, car_list, car_decode, car_encoded_size, car_encoder_open, car_encode, car_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
