/* oodle.c - Oodle's LZ streams decoded, and made again exactly from their decoded bytes and a record (oodle.h).
 *
 * Our own code, written from the bit format as observed in real streams (Kraken in Unreal Engine 5's IoStore, ...): no
 * RAD code, and no code of the GPL reimplementations (one served only as a black-box oracle in scratch, its output
 * compared with ours; never read into, linked with or shipped beside this file).
 *
 * One walker reads a stream in three modes: DECODE (the decoded bytes), MAKE (DECODE, and every payload the encoder
 * here gives back from its symbols becomes a hole) and BUILD (the stream again over the record's kept bytes: each hole
 * is made from the decoded bytes, a literal array's symbols from the chunk's parse run over them).
 */
#include "oodle.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { W_DECODE = 0, W_MAKE = 1, W_BUILD = 2 };
enum { P_RAW = 1, P_HUFF = 2, P_RLE = 3, P_RLEF = 4, P_HUFFH = 5 };

#define CHUNK 0x20000u

static const unsigned char RMAGIC[8] = { 'V', 'G', 'O', 'O', 'D', '1', 0, 0 };
static const unsigned char RMAGIC2[8] = { 'V', 'G', 'O', 'O', 'D', '2', 0, 0 };
static const unsigned char RMAGIC3[8] = { 'V', 'G', 'O', 'O', 'D', '3', 0, 0 };
static const unsigned char RMAGIC4[8] = { 'V', 'G', 'O', 'O', 'D', '4', 0, 0 };
static const unsigned char *const RMAGICS[5] = { NULL, RMAGIC, RMAGIC2, RMAGIC3, RMAGIC4 };

typedef struct hole { size_t at, n; } hole;

/* a canonical Huffman code: per symbol its code (MSB-first) and length (0: absent) */
typedef struct hcode { uint16_t code[256]; uint8_t len[256]; uint16_t rcode[256]; } hcode;   /* rcode: the code bit-reversed (as written) */

typedef struct pend {          /* BUILD: a hole to fill once its symbols are known */
    int kind;                  /* P_RAW, P_HUFF, P_RLE */
    const unsigned char *sym;
    size_t nsym;
    size_t at, n;
    size_t ce;                 /* P_RLE: the end of its commands (they run from at + n up to it); P_RLEF: from at */
    unsigned char *front;      /* P_RLEF: where its data bytes go (n of them; owned) */
    size_t hlen;               /* P_HUFFH: its code lengths header's bytes (at), then the payload (at + hlen, n bytes) */
    int htype;                 /* P_HUFF: 1 one set of three streams, 2 two halves */
    hcode hc;
} pend;

static int rle_front(const unsigned char *sym, size_t dsz, const unsigned char *lo, const unsigned char *ce, unsigned char *front, size_t F);

typedef struct octx {
    int mode;
    unsigned char *s; size_t n;        /* the stream */
    unsigned char *d; size_t dn;       /* the decoded bytes (BUILD: the given content, only read) */
    hole *h; size_t nh, caph, hi;      /* MAKE: found; BUILD: the record's, hi the next */
    pend *p; size_t np, capp;
    ood_stats *st;
    unsigned char *enc; size_t encap;  /* MAKE: an encoder's output */
    char *err; size_t errlen;
    int model;                         /* MAKE: the parse model over each LZ chunk (OOD/2, OOD/3) */
    int layout;                        /* the record's layout (1 to 4) */
    int hdrs;                          /* Huffman code length headers predicted (layouts 3 and 4) */
    struct km *M;                      /* its finder and probabilities (made when first needed) */
    size_t lzord;                      /* the LZ chunks met so far */
    struct kbody { size_t ord; const unsigned char *p; size_t n; unsigned char *own; } *b;
    size_t nb, capb, bi;               /* the bodies: MAKE made; BUILD the record's, bi the next */
    struct kcmd *cm; size_t cmcap;     /* a chunk's parse */
    unsigned char *k2;                 /* MAKE: a second set of chunk buffers (the parse made again) */
} octx;

static int fail(octx *c, const char *fmt, ...)
{
    if (c->err && c->errlen && !c->err[0]) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(c->err, c->errlen, fmt, ap);
        va_end(ap);
    }
    return -1;
}

/* ---- MSB-first bits, forward or backward over a byte range ----------------------------------------------------- */

typedef struct mbr { const unsigned char *s; size_t len; size_t bit; int back; } mbr;

static inline unsigned mbr_byte(const mbr *b, size_t i) { return i >= b->len ? 0u : b->back ? b->s[b->len - 1 - i] : b->s[i]; }

static inline uint32_t mbr_peek(const mbr *b)
{
    size_t i = b->bit >> 3;
    uint64_t v = 0;
    for (int k = 0; k < 5; ++k) v = v << 8 | mbr_byte(b, i + (size_t)k);
    return (uint32_t)(v >> (8 - (b->bit & 7)));
}

static inline uint32_t mbr_read(mbr *b, unsigned n)
{
    if (!n) return 0;
    uint32_t r = mbr_peek(b) >> (32 - n);
    b->bit += n;
    return r;
}

static inline unsigned clz32(uint32_t v) { return v ? (unsigned)__builtin_clz(v) : 32u; }
static inline size_t mbr_bytes(const mbr *b) { return (b->bit + 7) >> 3; }   /* bytes begun */

static inline int zz(uint32_t v) { return (int)(v >> 1) ^ -(int)(v & 1); }

/* ---- Huffman ----------------------------------------------------------------------------------------------------- */

typedef struct hset {          /* the code lengths a header gives: per length its symbols in header order */
    uint8_t sym[12][256];
    int cnt[12];
    int nsyms;
} hset;

static int hset_push(hset *H, int sym, int len)
{
    if (len < 1 || len > 11 || sym < 0 || sym > 255 || H->cnt[len] >= 256) return -1;
    H->sym[len][H->cnt[len]++] = (uint8_t)sym;
    H->nsyms++;
    return 0;
}

static int read_fluff(mbr *b, int nsyms)
{
    if (nsyms == 256) return 0;
    int x = 257 - nsyms;
    if (x > nsyms) x = nsyms;
    x *= 2;
    int y = 32 - (int)clz32((uint32_t)(x - 1));
    uint32_t v = mbr_peek(b) >> (32 - y);
    uint32_t z = (1u << y) - (uint32_t)x;
    if ((v >> 1) >= z) { b->bit += (size_t)y; return (int)(v - z); }
    b->bit += (size_t)(y - 1);
    return (int)(v >> 1);
}

/* the present symbols as ranges: P (fluff) widths at w, nsyms symbols in all; into rs/rn, their count or -1 */
static int read_ranges(mbr *b, int nsyms, int P, const uint8_t *w, int *rs, int *rn)
{
    int nr = P >> 1, si = 0, used = 0;
    if (P & 1) {
        int v = *w++;
        if (v >= 8) return -1;
        si = (int)mbr_read(b, (unsigned)v + 1) + (1 << (v + 1)) - 1;
    }
    for (int i = 0; i < nr; ++i) {
        int v = w[0];
        if (v >= 9) return -1;
        int num = (int)mbr_read(b, (unsigned)v) + (1 << v);
        v = w[1];
        if (v >= 8) return -1;
        int space = (int)mbr_read(b, (unsigned)v + 1) + (1 << (v + 1)) - 1;
        rs[i] = si; rn[i] = num;
        used += num;
        si += num + space;
        w += 2;
    }
    if (si >= 256 || used >= nsyms || si + nsyms - used > 256) return -1;
    rs[nr] = si; rn[nr] = nsyms - used;
    return nr + 1;
}

/* Golomb-Rice values: n unary counts (zeros ended by a one) */
static int read_unary(mbr *b, uint8_t *v, int n)
{
    for (int i = 0; i < n; ++i) {
        unsigned k = 0;
        for (;;) {
            uint32_t p = mbr_peek(b);
            unsigned z = clz32(p);
            if (z < 32) { k += z; b->bit += z + 1; break; }
            k += 32; b->bit += 32;
            if (k > 255 || (b->bit >> 3) > b->len) return -1;
        }
        if (k > 255) return -1;
        v[i] = (uint8_t)k;
    }
    return 0;
}

static int huff_header_old(mbr *b, hset *H)
{
    if (mbr_read(b, 1)) {
        int forced = (int)mbr_read(b, 2);
        unsigned maxlz = 20u >> forced;
        int skip0 = (int)mbr_read(b, 1);
        int sym = 0, avg = 32;
        int state = skip0;   /* 0: a run of absent symbols next; 1: a run of present ones */
        for (;;) {
            if (state == 0) {
                uint32_t p = mbr_peek(b);
                if (!(p & 0xff000000u)) return -1;
                unsigned lz = clz32(p);
                sym += (int)mbr_read(b, 2 * (lz + 1)) - 2 + 1;
                if (sym >= 256) break;
            }
            state = 0;
            uint32_t p = mbr_peek(b);
            if (!(p & 0xff000000u)) return -1;
            unsigned lz = clz32(p);
            int n = (int)mbr_read(b, 2 * (lz + 1)) - 2 + 1;
            if (sym + n > 256) return -1;
            while (n--) {
                p = mbr_peek(b);
                lz = clz32(p);
                if (lz > maxlz) return -1;
                int v = (int)mbr_read(b, lz + (unsigned)forced + 1) + (int)((lz - 1) * (1u << forced));
                int len = zz((uint32_t)v) + ((avg + 2) >> 2);
                if (len < 1 || len > 11) return -1;
                avg = len + ((3 * avg + 2) >> 2);
                if (hset_push(H, sym++, len)) return -1;
            }
            if (sym == 256) break;
        }
        if (sym != 256 || H->nsyms < 2) return -1;
        return 0;
    }
    int num = (int)mbr_read(b, 8);
    if (num == 0) return -1;
    if (num == 1) { H->sym[0][0] = (uint8_t)mbr_read(b, 8); H->nsyms = 1; return 0; }
    int clb = (int)mbr_read(b, 3);
    if (clb > 4) return -1;
    for (int i = 0; i < num; ++i) {
        int sym = (int)mbr_read(b, 8);
        int len = (int)mbr_read(b, (unsigned)clb) + 1;
        if (hset_push(H, sym, len)) return -1;
    }
    return 0;
}

static int huff_header_new(mbr *b, hset *H)
{
    int forced = (int)mbr_read(b, 2);
    int num = (int)mbr_read(b, 8) + 1;
    int fluff = read_fluff(b, num);
    uint8_t v[512 + 16];
    if (num + fluff > 512) return -1;
    memset(v, 0, sizeof v);
    if (read_unary(b, v, num + fluff)) return -1;
    uint32_t cl[256];
    for (int i = 0; i < num; ++i) cl[i] = (uint32_t)v[i] << forced | mbr_read(b, (unsigned)forced);
    int lens[256];
    uint32_t run = 0x1e;
    for (int i = 0; i < num; ++i) {
        int d = zz(cl[i]);
        lens[i] = d + (int)(run >> 2) + 1;
        if (lens[i] < 1 || lens[i] > 11) return -1;
        run += (uint32_t)d;
    }
    int rs[260], rn[260];
    int nr = read_ranges(b, num, fluff, v + num, rs, rn);
    if (nr <= 0) return -1;
    int k = 0;
    for (int i = 0; i < nr; ++i)
        for (int j = 0; j < rn[i]; ++j)
            if (hset_push(H, rs[i] + j, lens[k++])) return -1;
    return 0;
}

/* canonical codes from the lengths; -1 when the code is not complete */
static int hset_codes(const hset *H, hcode *hc)
{
    memset(hc, 0, sizeof *hc);
    uint32_t next = 0, slots = 0;
    for (int L = 1; L <= 11; ++L) {
        for (int i = 0; i < H->cnt[L]; ++i) {
            int s = H->sym[L][i];
            if (hc->len[s]) return -1;
            hc->len[s] = (uint8_t)L;
            hc->code[s] = (uint16_t)next++;
            uint32_t r = 0, cc = hc->code[s];
            for (int b = 0; b < L; ++b) { r = r << 1 | (cc & 1); cc >>= 1; }
            hc->rcode[s] = (uint16_t)r;
            slots += 1u << (11 - L);
        }
        next <<= 1;
    }
    return slots == 2048 ? 0 : -1;
}

static inline uint32_t rev(uint32_t c, int L)
{
    uint32_t r = 0;
    for (int i = 0; i < L; ++i) { r = r << 1 | (c & 1); c >>= 1; }
    return r;
}

typedef struct hlut { uint8_t sym[2048], len[2048]; } hlut;

static void hlut_make(const hcode *hc, hlut *T)
{
    for (int s = 0; s < 256; ++s) {
        int L = hc->len[s];
        if (!L) continue;
        uint32_t r = rev(hc->code[s], L);
        for (uint32_t k = 0; k < (1u << (11 - L)); ++k) { T->sym[r | k << L] = (uint8_t)s; T->len[r | k << L] = (uint8_t)L; }
    }
}

/* LSB-first bits over bytes, forward or backward */
typedef struct lbr { const unsigned char *s; size_t len, i; int back; uint64_t acc; int cnt; uint64_t used; } lbr;

static inline void lbr_fill(lbr *b)
{
    while (b->cnt <= 56) {
        unsigned byte = b->i < b->len ? (b->back ? b->s[b->len - 1 - b->i] : b->s[b->i]) : 0u;
        b->i++;
        b->acc |= (uint64_t)byte << b->cnt;
        b->cnt += 8;
    }
}

static inline int lbr_sym(lbr *b, const hlut *T)
{
    if (b->cnt < 11) lbr_fill(b);
    unsigned x = (unsigned)(b->acc & 2047);
    int L = T->len[x];
    b->acc >>= L; b->cnt -= L; b->used += (uint64_t)L;
    return T->sym[x];
}

/* stream order of the three: symbol i comes from stream ORD3[i % 3] (0: forward from the start, 1: backward from
 * the end, 2: forward from the split) */
static const int ORD3[3] = { 0, 1, 2 };

static int huff3_decode(const unsigned char *src, size_t n, size_t split, unsigned char *out, size_t cnt, const hlut *T)
{
    if (split > n) return -1;
    lbr r[3];
    memset(r, 0, sizeof r);
    r[0].s = src; r[0].len = split;
    r[1].s = src + split; r[1].len = n - split; r[1].back = 1;
    r[2].s = src + split; r[2].len = n - split;
    for (size_t i = 0; i < cnt; ++i) out[i] = (unsigned char)lbr_sym(&r[ORD3[i % 3]], T);
    if ((r[0].used + 7) >> 3 != split) return -1;
    if (((r[1].used + 7) >> 3) + ((r[2].used + 7) >> 3) != n - split) return -1;
    return 0;
}

/* LSB-first writer */
typedef struct lbw { unsigned char *p; size_t n, cap; uint64_t acc; int cnt; } lbw;

static inline int lbw_put(lbw *w, uint32_t v, int L)
{
    w->acc |= (uint64_t)v << w->cnt;
    w->cnt += L;
    while (w->cnt >= 8) {
        if (w->n >= w->cap) return -1;
        w->p[w->n++] = (unsigned char)w->acc;
        w->acc >>= 8; w->cnt -= 8;
    }
    return 0;
}

static inline int lbw_end(lbw *w)
{
    if (w->cnt > 0) { if (w->n >= w->cap) return -1; w->p[w->n++] = (unsigned char)w->acc; }
    w->acc = 0; w->cnt = 0;
    return 0;
}

/* one set of three streams for sym[0, cnt) into dst (room cap): its bytes (A, C, B reversed) and *split, or -1 */
static long huff3_encode(const hcode *hc, const unsigned char *sym, size_t cnt, unsigned char *dst, size_t cap, size_t *split)
{
    lbw w[3];
    unsigned char *buf = malloc(3 * (cap + 8));
    if (!buf) return -1;
    for (int k = 0; k < 3; ++k) { memset(&w[k], 0, sizeof w[k]); w[k].p = buf + (size_t)k * (cap + 8); w[k].cap = cap + 8; }
    for (size_t i = 0; i < cnt; ++i) {
        int s = sym[i], L = hc->len[s];
        if (!L) { free(buf); return -1; }
        if (lbw_put(&w[ORD3[i % 3]], hc->rcode[s], L)) { free(buf); return -1; }
    }
    for (int k = 0; k < 3; ++k) if (lbw_end(&w[k])) { free(buf); return -1; }
    size_t tot = w[0].n + w[1].n + w[2].n;
    if (tot > cap) { free(buf); return -1; }
    memcpy(dst, w[0].p, w[0].n);
    memcpy(dst + w[0].n, w[2].p, w[2].n);
    for (size_t i = 0; i < w[1].n; ++i) dst[tot - 1 - i] = w[1].p[i];
    *split = w[0].n;
    free(buf);
    return (long)tot;
}

/* a Huffman payload (after its header): type 1 or 2 */
static long huff_payload_encode(int type, const hcode *hc, const unsigned char *sym, size_t cnt, unsigned char *dst, size_t cap)
{
    size_t split;
    if (type == 1) {
        if (cap < 2) return -1;
        long k = huff3_encode(hc, sym, cnt, dst + 2, cap - 2, &split);
        if (k < 0 || split > 0xffff) return -1;
        dst[0] = (unsigned char)split; dst[1] = (unsigned char)(split >> 8);
        return k + 2;
    }
    size_t half = (cnt + 1) >> 1;
    if (cap < 7) return -1;
    long a = huff3_encode(hc, sym, half, dst + 5, cap - 5, &split);
    if (a < 0 || split > 0xffff) return -1;
    dst[3] = (unsigned char)split; dst[4] = (unsigned char)(split >> 8);
    size_t mid = 2 + (size_t)a;                   /* from after the 3-byte split to the second half */
    if (mid > 0xffffff || 3 + mid + 2 > cap) return -1;
    dst[0] = (unsigned char)mid; dst[1] = (unsigned char)(mid >> 8); dst[2] = (unsigned char)(mid >> 16);
    long b = huff3_encode(hc, sym + half, cnt - half, dst + 3 + mid + 2, cap - 3 - mid - 2, &split);
    if (b < 0 || split > 0xffff) return -1;
    dst[3 + mid] = (unsigned char)split; dst[3 + mid + 1] = (unsigned char)(split >> 8);
    return (long)(3 + mid + 2 + (size_t)b);
}

static int huff_payload_decode(int type, const hlut *T, const unsigned char *src, size_t n, unsigned char *out, size_t cnt)
{
    if (type == 1) {
        if (n < 3) return -1;
        size_t split = (size_t)src[0] | (size_t)src[1] << 8;
        return huff3_decode(src + 2, n - 2, split, out, cnt, T);
    }
    if (n < 6) return -1;
    size_t mid = (size_t)src[0] | (size_t)src[1] << 8 | (size_t)src[2] << 16;
    src += 3; n -= 3;
    if (mid > n || mid < 2 || n - mid < 2) return -1;
    size_t sl = (size_t)src[0] | (size_t)src[1] << 8;
    size_t half = (cnt + 1) >> 1;
    if (huff3_decode(src + 2, mid - 2, sl, out, half, T)) return -1;
    size_t sr = (size_t)src[mid] | (size_t)src[mid + 1] << 8;
    return huff3_decode(src + mid + 2, n - mid - 2, sr, out + half, cnt - half, T);
}

/* ---- Huffman code lengths predicted, and Kraken's header for them ------------------------------------------------
 *
 * Kraken's code lengths are the optimal ones limited to 11 bits for the array's symbol counts on 80 per cent of the
 * library's arrays: PACKAGE-MERGE, the symbols in order of count then value, a list's leaves before its packages on
 * equal weight. Its header is then fixed by the lengths (all of the library's): up to 4 symbols the older sparse header
 * (symbols in order, each length in as few bits as the longest needs), else the newer header with the fewest forced
 * low bits (0 to 3) that make it shortest. A header made this way that is the very bytes of the stream is a hole. */

typedef struct pmitem { uint64_t w; int16_t leaf; int16_t a; } pmitem;   /* a leaf (its symbol), or a package (a, a+1 below) */

static void pm_count(pmitem *const *lv, int k, int i, uint8_t *len)
{
    if (lv[k][i].leaf >= 0) { len[lv[k][i].leaf]++; return; }
    pm_count(lv, k - 1, lv[k][i].a, len);
    pm_count(lv, k - 1, lv[k][i].a + 1, len);
}

/* lengths for counts cnt[256] (symbols of count 0 get none); -1 when fewer than 2 symbols */
static int pm_lengths(const uint32_t *cnt, uint8_t *len)
{
    int sym[256], n = 0;
    for (int x = 0; x < 256; ++x) if (cnt[x]) sym[n++] = x;
    memset(len, 0, 256);
    if (n < 2) return -1;
    for (int i = 1; i < n; ++i) for (int j = i; j > 0 && cnt[sym[j]] < cnt[sym[j - 1]]; --j) { int t = sym[j]; sym[j] = sym[j - 1]; sym[j - 1] = t; }
    pmitem buf[11][512], *lv[11];
    int ln[11];
    for (int i = 0; i < n; ++i) { buf[0][i].w = cnt[sym[i]]; buf[0][i].leaf = (int16_t)sym[i]; buf[0][i].a = -1; }
    lv[0] = buf[0]; ln[0] = n;
    for (int k = 1; k < 11; ++k) {
        int np = ln[k - 1] / 2, a = 0, b = 0, m = 0;
        lv[k] = buf[k];
        while (a < n || b < np) {
            uint64_t pw = b < np ? lv[k - 1][2 * b].w + lv[k - 1][2 * b + 1].w : 0;
            if (a < n && (b >= np || buf[0][a].w <= pw)) buf[k][m++] = buf[0][a++];
            else { buf[k][m].w = pw; buf[k][m].leaf = -1; buf[k][m].a = (int16_t)(2 * b); m++; b++; }
        }
        ln[k] = m;
    }
    for (int i = 0; i < 2 * n - 2 && i < ln[10]; ++i) pm_count(lv, 10, i, len);
    return 0;
}

typedef struct hbits { unsigned char b[600]; size_t n; } hbits;   /* MSB-first */
static void hb_put(hbits *h, uint32_t v, int nb) { for (int i = nb - 1; i >= 0; --i) { if (h->n < 8 * sizeof h->b) { if ((v >> i) & 1) h->b[h->n >> 3] |= (unsigned char)(0x80 >> (h->n & 7)); } h->n++; } }

static void hdr_sparse(const uint8_t *len, hbits *h)
{
    int num = 0, mx = 0;
    for (int x = 0; x < 256; ++x) if (len[x]) { num++; if (len[x] > mx) mx = len[x]; }
    int clb = mx > 1 ? 32 - (int)clz32((uint32_t)(mx - 1)) : 0;
    hb_put(h, 0, 2); hb_put(h, (uint32_t)num, 8); hb_put(h, (uint32_t)clb, 3);
    for (int x = 0; x < 256; ++x) if (len[x]) { hb_put(h, (uint32_t)x, 8); hb_put(h, len[x] - 1u, clb); }
}

static void hdr_new(const uint8_t *len, int forced, hbits *h)
{
    int num = 0, rs[256], rn[256], nr = 0;
    for (int x = 0; x < 256; ++x) {
        if (!len[x]) continue;
        num++;
        if (nr && rs[nr - 1] + rn[nr - 1] == x) rn[nr - 1]++;
        else { rs[nr] = x; rn[nr] = 1; nr++; }
    }
    int wv[600], nw = 0, fb[600];
    uint32_t fv[600];
    int P = 2 * (nr - 1) + (rs[0] > 0);
    if (rs[0] > 0) { int v = 31 - (int)clz32((uint32_t)rs[0] + 1) - 1; wv[nw] = v; fv[nw] = (uint32_t)rs[0] + 1 - (1u << (v + 1)); fb[nw++] = v + 1; }
    for (int i = 0; i + 1 < nr; ++i) {
        int v = 31 - (int)clz32((uint32_t)rn[i]); wv[nw] = v; fv[nw] = (uint32_t)rn[i] - (1u << v); fb[nw++] = v;
        int space = rs[i + 1] - rs[i] - rn[i];
        v = 31 - (int)clz32((uint32_t)space + 1) - 1; wv[nw] = v; fv[nw] = (uint32_t)space + 1 - (1u << (v + 1)); fb[nw++] = v + 1;
    }
    hb_put(h, 1, 1); hb_put(h, 0, 1);
    hb_put(h, (uint32_t)forced, 2); hb_put(h, (uint32_t)(num - 1), 8);
    if (num != 256) {
        int x = 257 - num; if (x > num) x = num; x *= 2;
        int y = 32 - (int)clz32((uint32_t)(x - 1));
        uint32_t z = (1u << y) - (uint32_t)x;
        if ((uint32_t)P < z) hb_put(h, (uint32_t)P, y - 1); else hb_put(h, (uint32_t)P + z, y);
    }
    uint32_t cv[256];
    int k = 0;
    uint32_t run = 0x1e;
    for (int x = 0; x < 256; ++x) {
        if (!len[x]) continue;
        int d = len[x] - (int)(run >> 2) - 1;
        cv[k++] = d >= 0 ? (uint32_t)(2 * d) : (uint32_t)(-2 * d - 1);
        run += (uint32_t)d;
    }
    for (int i = 0; i < num; ++i) { hb_put(h, 0, (int)(cv[i] >> forced)); hb_put(h, 1, 1); }
    for (int i = 0; i < nw; ++i) { hb_put(h, 0, wv[i]); hb_put(h, 1, 1); }
    for (int i = 0; i < num; ++i) hb_put(h, cv[i] & ((1u << forced) - 1), forced);
    for (int i = 0; i < nw; ++i) hb_put(h, fv[i], fb[i]);
}

/* Kraken's header for lengths len (as it chooses): into h (bytes ceil(n / 8), zeros after); -1 when too long */
static int hdr_make(const uint8_t *len, hbits *h)
{
    int num = 0;
    for (int x = 0; x < 256; ++x) num += len[x] != 0;
    memset(h, 0, sizeof *h);
    if (num <= 4) hdr_sparse(len, h);
    else {
        size_t best = SIZE_MAX; int bf = 0;
        for (int f = 0; f < 4; ++f) { hbits t; memset(&t, 0, sizeof t); hdr_new(len, f, &t); if (t.n < best) { best = t.n; bf = f; } }
        hdr_new(len, bf, h);
    }
    return h->n <= 8 * sizeof h->b ? 0 : -1;
}

/* the lengths package-merge gives sym[0, n) as a header set and canonical codes; -1 when it gives none */
static int hpredict(const unsigned char *sym, size_t n, uint8_t *len, hcode *hc)
{
    uint32_t cnt[256] = { 0 };
    for (size_t i = 0; i < n; ++i) cnt[sym[i]]++;
    if (pm_lengths(cnt, len)) return -1;
    hset H;
    memset(&H, 0, sizeof H);
    for (int L = 1; L <= 11; ++L) for (int x = 0; x < 256; ++x) if (len[x] == L && hset_push(&H, x, L)) return -1;
    return hset_codes(&H, hc);
}

/* ---- holes and pending fills ------------------------------------------------------------------------------------ */

static int hole_add(octx *c, size_t at, size_t n)
{
    if (!n) return 0;
    if (c->nh && c->h[c->nh - 1].at + c->h[c->nh - 1].n > at) return fail(c, "oodle: holes out of order");
    if (c->nh == c->caph) {
        size_t nc = c->caph ? c->caph * 2 : 64;
        hole *nh = realloc(c->h, nc * sizeof *nh);
        if (!nh) return fail(c, "oodle: out of memory");
        c->h = nh; c->caph = nc;
    }
    c->h[c->nh].at = at; c->h[c->nh].n = n; c->nh++;
    if (c->st) { c->st->holes++; c->st->hole_bytes += n; }
    return 0;
}

/* BUILD: whether the record has a hole at [at, at+n) (then it is taken) */
static int hole_take(octx *c, size_t at, size_t n)
{
    if (!n) return 0;   /* an empty payload is never a hole (one may start where it is) */
    if (c->hi < c->nh && c->h[c->hi].at == at) {
        if (c->h[c->hi].n != n) return fail(c, "oodle: a hole of %zu bytes where the stream has %zu", c->h[c->hi].n, n), -1;
        c->hi++;
        return 1;
    }
    return 0;
}

static pend *pend_add(octx *c)
{
    if (c->np == c->capp) {
        size_t nc = c->capp ? c->capp * 2 : 16;
        pend *np = realloc(c->p, nc * sizeof *np);
        if (!np) return NULL;
        c->p = np; c->capp = nc;
    }
    pend *q = &c->p[c->np++];
    memset(q, 0, sizeof *q);
    return q;
}

static void pend_free(octx *c)
{
    for (size_t i = 0; i < c->np; ++i) if (c->p[i].kind == P_RLEF) free(c->p[i].front);
    c->np = 0;
}

static int pend_fill(octx *c)
{
    int r = 0;
    /* an RLE array's data bytes first (an outer one was added after the arrays inside it) */
    for (size_t i = c->np; i-- > 0 && !r;) {
        pend *q = &c->p[i];
        if (q->kind == P_RLEF && rle_front(q->sym, q->nsym, c->s + q->at, c->s + q->ce, q->front, q->n))
            r = fail(c, "oodle: an RLE array's data bytes are not made again");
    }
    for (size_t i = 0; i < c->np && !r; ++i) {
        pend *q = &c->p[i];
        if (q->kind == P_RLE) {
            if (rle_front(q->sym, q->nsym, c->s + q->at + q->n, c->s + q->ce, c->s + q->at, q->n))
                r = fail(c, "oodle: an RLE hole is not made again");
        } else if (q->kind == P_RAW) {
            if (q->nsym != q->n) r = fail(c, "oodle: a raw hole does not match its symbols");
            else memcpy(c->s + q->at, q->sym, q->n);
        } else if (q->kind == P_HUFFH) {
            uint8_t len[256];
            hcode hc;
            hbits h;
            if (hpredict(q->sym, q->nsym, len, &hc) || hdr_make(len, &h) || (h.n + 7) / 8 != q->hlen)
                r = fail(c, "oodle: a predicted Huffman header is not made again at its size");
            else {
                memcpy(c->s + q->at, h.b, q->hlen);
                long k = huff_payload_encode(q->htype, &hc, q->sym, q->nsym, c->s + q->at + q->hlen, q->n);
                if (k != (long)q->n) r = fail(c, "oodle: a Huffman hole is not made again at its size");
            }
        } else if (q->kind == P_HUFF) {
            long k = huff_payload_encode(q->htype, &q->hc, q->sym, q->nsym, c->s + q->at, q->n);
            if (k != (long)q->n) r = fail(c, "oodle: a Huffman hole is not made again at its size");
        }
    }
    pend_free(c);
    return r;
}

/* ---- entropy arrays ------------------------------------------------------------------------------------------- */

static long arr(octx *c, size_t at, size_t end, unsigned char *out, size_t cap, size_t *outn, int lit, int depth);

static int ensure_enc(octx *c, size_t n)
{
    if (c->encap >= n) return 0;
    unsigned char *e = realloc(c->enc, n);
    if (!e) return -1;
    c->enc = e; c->encap = n;
    return 0;
}

/* RLE commands over a command buffer [cp, ce): data bytes from its front, commands from its end. Into out (exactly
 * dsz bytes); *front: the data bytes read. 0 or -1. */
static int rle_run(const unsigned char *cp, const unsigned char *ce, unsigned char *out, size_t dsz, size_t *front)
{
    unsigned char *o = out, *oe = out + dsz;
    const unsigned char *cp0 = cp;
    unsigned rb = 0;
    while (cp < ce) {
        unsigned cmd = ce[-1];
        size_t cpy = 0, rl = 0;
        if (cmd - 1u >= 0x2fu) { ce--; cpy = (size_t)((~cmd) & 0xF); rl = cmd >> 4; }
        else if (cmd >= 0x10) {
            if (ce - cp < 2) return -1;
            unsigned data = ((unsigned)ce[-2] | (unsigned)ce[-1] << 8) - 4096u;
            ce -= 2; cpy = data & 0x3F; rl = data >> 6;
        } else if (cmd == 1) {
            if (ce - cp < 2) return -1;
            rb = *cp++;
            ce--;
            continue;
        } else if (cmd >= 9) {
            if (ce - cp < 2) return -1;
            rl = (size_t)(((unsigned)ce[-2] | (unsigned)ce[-1] << 8) - 0x8ffu) * 128;
            ce -= 2;
        } else {
            if (ce - cp < 2) return -1;
            cpy = (size_t)(((unsigned)ce[-2] | (unsigned)ce[-1] << 8) - 511u) * 64;
            ce -= 2;
        }
        if ((size_t)(oe - o) < cpy || (size_t)(oe - o) - cpy < rl || (size_t)(ce - cp) < cpy) return -1;
        memcpy(o, cp, cpy); cp += cpy; o += cpy;
        memset(o, (int)rb, rl); o += rl;
    }
    if (cp != ce || o != oe) return -1;
    if (front) *front = (size_t)(cp - cp0);
    return 0;
}

/* An RLE array's data bytes (copied bytes and run bytes, read from its front) again from its symbols and its commands
 * (read backward from ce down to lo): exactly F bytes into front. 0, or -1 when they do not come out exactly. A run
 * byte is the byte of the next run that uses it (0 when no run does). */
static int rle_front(const unsigned char *sym, size_t dsz, const unsigned char *lo, const unsigned char *ce, unsigned char *front, size_t F)
{
    size_t f = 0, o = 0;
    size_t pending = SIZE_MAX;   /* the front byte a run byte still waits for */
    while (ce > lo) {
        unsigned cmd = ce[-1];
        size_t cpy = 0, rl = 0;
        if (cmd - 1u >= 0x2fu) { ce--; cpy = (size_t)((~cmd) & 0xF); rl = cmd >> 4; }
        else if (cmd >= 0x10) {
            if (ce - lo < 2) return -1;
            unsigned data = ((unsigned)ce[-2] | (unsigned)ce[-1] << 8) - 4096u;
            ce -= 2; cpy = data & 0x3F; rl = data >> 6;
        } else if (cmd == 1) {
            ce--;
            if (f >= F) return -1;
            if (pending != SIZE_MAX) front[pending] = 0;
            pending = f++;
            continue;
        } else if (cmd >= 9) {
            if (ce - lo < 2) return -1;
            rl = (size_t)(((unsigned)ce[-2] | (unsigned)ce[-1] << 8) - 0x8ffu) * 128;
            ce -= 2;
        } else {
            if (ce - lo < 2) return -1;
            cpy = (size_t)(((unsigned)ce[-2] | (unsigned)ce[-1] << 8) - 511u) * 64;
            ce -= 2;
        }
        if (cpy > F - f || cpy > dsz - o) return -1;
        memcpy(front + f, sym + o, cpy); f += cpy; o += cpy;
        if (rl > dsz - o) return -1;
        if (rl && pending != SIZE_MAX) { front[pending] = sym[o]; pending = SIZE_MAX; }
        o += rl;
    }
    if (pending != SIZE_MAX) front[pending] = 0;
    return ce == lo && f == F && o == dsz ? 0 : -1;
}

/* One entropy array at s[at, end): decoded into out (room cap), *outn; the bytes it takes, or -1. lit: its symbols
 * come from the decoded bytes (a hole may be made of its payload). */
static long arr(octx *c, size_t at, size_t end, unsigned char *out, size_t cap, size_t *outn, int lit, int depth)
{
    if (depth > 4) return fail(c, "oodle: arrays nest too deep");
    if (end < at || end - at < 2) return fail(c, "oodle: an array runs past its chunk");
    const unsigned char *s = c->s + at;
    int type = (s[0] >> 4) & 7;
    size_t hl, src_size, dsz;
    if (type == 0) {
        if (s[0] >= 0x80) { src_size = ((size_t)s[0] << 8 | s[1]) & 0xFFF; hl = 2; }
        else {
            if (end - at < 3) return fail(c, "oodle: an array runs past its chunk");
            src_size = (size_t)s[0] << 16 | (size_t)s[1] << 8 | s[2];
            if (src_size & ~(size_t)0x3ffff) return fail(c, "oodle: a raw array's reserved bits are set");
            hl = 3;
        }
        if (src_size > cap || src_size > end - at - hl) return fail(c, "oodle: a raw array of %zu bytes does not fit", src_size);
        size_t p = at + hl;
        if (c->st) c->st->arrays[0]++;
        if (c->mode == W_BUILD) {
            int t = hole_take(c, p, src_size);
            if (t < 0) return -1;
            if (t) {
                pend *q = pend_add(c);
                if (!q) return fail(c, "oodle: out of memory");
                q->kind = P_RAW; q->sym = out; q->nsym = src_size; q->at = p; q->n = src_size;
                *outn = src_size;
                return (long)(hl + src_size);
            }
        }
        memcpy(out, c->s + p, src_size);
        if (c->mode == W_MAKE && lit && hole_add(c, p, src_size)) return -1;
        *outn = src_size;
        return (long)(hl + src_size);
    }
    if (s[0] >= 0x80) {
        if (end - at < 3) return fail(c, "oodle: an array runs past its chunk");
        uint32_t bits = (uint32_t)s[0] << 16 | (uint32_t)s[1] << 8 | s[2];
        src_size = bits & 0x3ff;
        dsz = src_size + ((bits >> 10) & 0x3ff) + 1;
        hl = 3;
    } else {
        if (end - at < 5) return fail(c, "oodle: an array runs past its chunk");
        uint32_t bits = (uint32_t)s[1] << 24 | (uint32_t)s[2] << 16 | (uint32_t)s[3] << 8 | s[4];
        src_size = bits & 0x3ffff;
        dsz = ((bits >> 18 | (uint32_t)s[0] << 14) & 0x3FFFF) + 1;
        if (src_size >= dsz) return fail(c, "oodle: an array is not smaller than its bytes");
        hl = 5;
    }
    if (src_size > end - at - hl || dsz > cap) return fail(c, "oodle: an array of %zu bytes (%zu decoded) does not fit", src_size, dsz);
    size_t p = at + hl, pe = p + src_size;
    if (c->st) c->st->arrays[type]++;
    *outn = dsz;
    switch (type) {
    case 2: case 4: {
        if (c->mode == W_BUILD && c->hdrs && c->hi + 1 < c->nh && c->h[c->hi].at == p && c->h[c->hi].at + c->h[c->hi].n == c->h[c->hi + 1].at &&
            c->h[c->hi + 1].at + c->h[c->hi + 1].n == pe) {
            /* its header and its payload holes: both from its symbols */
            pend *x = pend_add(c);
            if (!x) return fail(c, "oodle: out of memory");
            x->kind = P_HUFFH; x->sym = out; x->nsym = dsz; x->at = p; x->hlen = c->h[c->hi].n; x->n = c->h[c->hi + 1].n; x->htype = type >> 1;
            c->hi += 2;
            return (long)(hl + src_size);
        }
        mbr b = { c->s + p, src_size, 0, 0 };
        hset H;
        memset(&H, 0, sizeof H);
        int r;
        if (!mbr_read(&b, 1)) { r = huff_header_old(&b, &H); if (c->st) c->st->huff_old++; }
        else if (!mbr_read(&b, 1)) { r = huff_header_new(&b, &H); if (c->st) c->st->huff_new++; }
        else r = -1;
        if (r) return fail(c, "oodle: a Huffman header does not read");
        size_t q = p + mbr_bytes(&b);
        if (q > pe) return fail(c, "oodle: a Huffman header runs past its array");
        if (H.nsyms == 1) {
            memset(out, H.sym[0][0], dsz);
            return (long)(hl + src_size);
        }
        hcode hc;
        if (hset_codes(&H, &hc)) return fail(c, "oodle: a Huffman code is not complete");
        int htype = type >> 1;
        if (c->mode == W_BUILD) {
            int t = hole_take(c, q, pe - q);
            if (t < 0) return -1;
            if (t) {
                pend *x = pend_add(c);
                if (!x) return fail(c, "oodle: out of memory");
                x->kind = P_HUFF; x->sym = out; x->nsym = dsz; x->at = q; x->n = pe - q; x->htype = htype; x->hc = hc;
                return (long)(hl + src_size);
            }
        }
        hlut *T = malloc(sizeof *T);
        if (!T) return fail(c, "oodle: out of memory");
        hlut_make(&hc, T);
        int bad = huff_payload_decode(htype, T, c->s + q, pe - q, out, dsz);
        free(T);
        if (bad) return fail(c, "oodle: a Huffman array does not decode");
        if (c->mode == W_MAKE && lit) {
            if (ensure_enc(c, pe - q + 64)) return fail(c, "oodle: out of memory");
            long k = huff_payload_encode(htype, &hc, out, dsz, c->enc, pe - q + 64);
            if (k == (long)(pe - q) && memcmp(c->enc, c->s + q, pe - q) == 0) {
                if (c->hdrs) {
                    /* the header too, when the predicted lengths and Kraken's writer give its very bytes */
                    uint8_t plen[256];
                    hcode phc;
                    hbits h;
                    int same = hpredict(out, dsz, plen, &phc) == 0 && hdr_make(plen, &h) == 0 && (h.n + 7) / 8 == q - p &&
                               memcmp(h.b, c->s + p, q - p) == 0;
                    for (int x = 0; same && x < 256; ++x) same = plen[x] == hc.len[x];
                    if (same) { if (hole_add(c, p, q - p)) return -1; if (c->st) c->st->hdr_holes++; }
                }
                if (hole_add(c, q, pe - q)) return -1;
            }
            else if (c->st && lit == 1) c->st->kept_lit++;
        }
        return (long)(hl + src_size);
    }
    case 5: {
        if (src_size < 6) return fail(c, "oodle: a recursive array is too short");
        int nsub = c->s[p] & 0x7f;
        if (nsub < 2) return fail(c, "oodle: a recursive array of %d parts", nsub);
        if (c->s[p] & 0x80) return fail(c, "oodle: a multi-array (not read by this decoder)");
        size_t q = p + 1, o = 0;
        while (nsub--) {
            size_t k;
            long u = arr(c, q, pe, out + o, dsz - o, &k, lit, depth + 1);
            if (u < 0) return -1;
            q += (size_t)u; o += k;
        }
        if (o != dsz || q != pe) return fail(c, "oodle: a recursive array's parts do not add up");
        return (long)(hl + src_size);
    }
    case 3: {
        /* RLE. A literal array's data bytes (read from its front) may be a hole: then they come again from its symbols
         * and its commands. Its first byte 0: the command buffer is the rest; else an array coded at its start decodes
         * to the buffer's first bytes, the rest following as they are (that array a hole when it is the data bytes). */
        if (src_size <= 1) {
            if (src_size != 1) return fail(c, "oodle: an empty RLE array");
            memset(out, c->s[p], dsz);
            return (long)(hl + src_size);
        }
        size_t F = 0;
        if (c->s[p] == 0) {
            if (lit && c->mode == W_BUILD && c->hi < c->nh && c->h[c->hi].at == p + 1 && c->h[c->hi].n < src_size - 1) {
                size_t n0 = c->h[c->hi++].n;
                pend *x = pend_add(c);
                if (!x) return fail(c, "oodle: out of memory");
                x->kind = P_RLE; x->sym = out; x->nsym = dsz; x->at = p + 1; x->n = n0; x->ce = pe;
                return (long)(hl + src_size);
            }
            if (rle_run(c->s + p + 1, c->s + pe, out, dsz, &F)) return fail(c, "oodle: an RLE array does not decode");
            if (c->mode == W_MAKE && lit) {
                int made = 0;
                if (F && F < src_size - 1) {
                    if (ensure_enc(c, F)) return fail(c, "oodle: out of memory");
                    if (rle_front(out, dsz, c->s + p + 1 + F, c->s + pe, c->enc, F) == 0 && memcmp(c->enc, c->s + p + 1, F) == 0) {
                        if (hole_add(c, p + 1, F)) return -1;
                        made = 1;
                    }
                }
                if (!made && c->st && lit == 1) c->st->kept_lit++;
            }
            return (long)(hl + src_size);
        }
        size_t cap2 = dsz + src_size + 64;
        unsigned char *buf = malloc(cap2 + src_size);
        if (!buf) return fail(c, "oodle: out of memory");
        size_t np0 = c->np, nh0 = c->nh, k;
        long u = arr(c, p, pe, buf, cap2, &k, lit, depth + 1);
        if (u <= 0) { free(buf); return -1; }
        if (c->mode == W_BUILD && c->np > np0) {
            /* its data bytes are holes: they come from its symbols, then the holes from them */
            pend *x = pend_add(c);
            if (!x) { free(buf); return fail(c, "oodle: out of memory"); }
            x->kind = P_RLEF; x->sym = out; x->nsym = dsz; x->front = buf; x->n = k; x->at = p + (size_t)u; x->ce = pe;
            return (long)(hl + src_size);
        }
        memcpy(buf + k, c->s + p + u, src_size - (size_t)u);
        int bad = rle_run(buf, buf + k + (src_size - (size_t)u), out, dsz, &F);
        if (!bad && c->mode == W_MAKE && lit) {
            int keep = c->nh > nh0 && F == k;
            if (keep) {
                if (ensure_enc(c, k + 1)) { free(buf); return fail(c, "oodle: out of memory"); }
                keep = rle_front(out, dsz, c->s + p + u, c->s + pe, c->enc, k) == 0 && memcmp(c->enc, buf, k) == 0;
            }
            if (!keep) {
                while (c->nh > nh0) { c->nh--; if (c->st) { c->st->holes--; c->st->hole_bytes -= c->h[c->nh].n; } }
                if (c->st && lit == 1) c->st->kept_lit++;
            }
        }
        free(buf);
        if (bad) return fail(c, "oodle: an RLE array does not decode");
        return (long)(hl + src_size);
    }
    case 1:
        /* tANS: no stream in the library has one, so no reader of it here could be checked: refused */
        return fail(c, "oodle: a tANS array (not read by this decoder)");
    default:
        return fail(c, "oodle: an array of type %d", type);
    }
}

/* ---- Kraken ----------------------------------------------------------------------------------------------------- */

static int read_dist(mbr *b, unsigned v, uint32_t *out)
{
    if (v < 0xF0) {
        unsigned n = (v >> 4) + 4;
        uint32_t x = mbr_read(b, n);
        *out = ((((uint32_t)1 << n) | x) << 4) + (v & 0xF) - 248;
    } else {
        unsigned n = v - 0xF0 + 4;
        if (n > 20) return -1;
        uint32_t x = mbr_read(b, n);
        uint32_t r = 8322816u + ((((uint32_t)1 << n) | x) << 12);
        *out = r + mbr_read(b, 12);
    }
    return 0;
}

static int read_len(mbr *b, uint32_t *v)
{
    unsigned lz = clz32(mbr_peek(b));
    if (lz > 12) return -1;
    b->bit += lz;
    *v = mbr_read(b, lz + 7) - 64;
    return 0;
}

typedef struct kbuf {
    unsigned char *lit, *cmd, *offp, *lenp;
    int32_t *off, *len;
} kbuf;

/* ---- the parse model (record layout OOD/2) ------------------------------------------------------------------------
 *
 * A Kraken LZ chunk's parse (each command's literal count, match length, distance and which recent distance it names)
 * coded against what a match finder over the decoded bytes predicts, with an adaptive binary range coder (LZMA's):
 *   - at each position of the chunk, whether a match starts there; the context: the longest match the finder sees there
 *     (0 to 15+), whether a recent distance gives it, and how many literals precede (0, 1-2, 3+);
 *   - the match's distance among the CANDIDATES (the three recent distances giving 2 bytes or more, then the stream's
 *     earlier positions with the same 4 bytes, nearest first, 32 at most, giving 4 or more; repeats dropped): first as
 *     one of the candidates that is longer than every one before it (Kraken takes the first that reaches its length:
 *     99 per cent of matches on the real streams), counted from the longest; else as another candidate; else whole;
 *   - its length: whether it is all the distance gives (always, on the real streams), else the length;
 *   - which recent distance the command names when its distance is one (the first, else two bits).
 * The parse then gives the chunk's command, offset and length arrays (their payloads holes when the encoder here gives
 * them back from their code lengths, as literals are) and its raw bit streams (a hole). Integers only; the finder and
 * the probabilities carry from chunk to chunk of a stream, and a chunk whose parse the model does not make keeps its
 * arrays (its probabilities as they were before it). */

#define KM_MAXN ((size_t)64 << 20)   /* the decoded bytes of a stream the model takes, at most */
#define KM_DEPTH 32
#define KM_HBITS 16

typedef struct rcenc { unsigned char *p; size_t n, cap; uint64_t low; uint32_t range; unsigned cache; uint64_t csize; int oom; } rcenc;
typedef struct rcdec { const unsigned char *p; size_t n, i; uint32_t range, code; } rcdec;

static void rce_byte(rcenc *e, unsigned b)
{
    if (e->n == e->cap) {
        size_t nc = e->cap ? e->cap * 2 : 4096;
        unsigned char *q = realloc(e->p, nc);
        if (!q) { e->oom = 1; return; }
        e->p = q; e->cap = nc;
    }
    e->p[e->n++] = (unsigned char)b;
}
static void rce_shift(rcenc *e)
{
    if ((uint32_t)e->low < 0xFF000000u || (e->low >> 32) != 0) {
        unsigned carry = (unsigned)(e->low >> 32), t = e->cache;
        do { rce_byte(e, (t + carry) & 0xFF); t = 0xFF; } while (--e->csize != 0);
        e->cache = (unsigned)(e->low >> 24) & 0xFF;
    }
    e->csize++;
    e->low = (e->low & 0x00FFFFFFu) << 8;
}
static void rce_init(rcenc *e) { memset(e, 0, sizeof *e); e->range = 0xFFFFFFFFu; e->csize = 1; }
static void rce_bit(rcenc *e, uint16_t *pr, int bit)
{
    uint32_t bound = (e->range >> 11) * *pr;
    if (!bit) { e->range = bound; *pr = (uint16_t)(*pr + ((2048 - *pr) >> 5)); }
    else { e->low += bound; e->range -= bound; *pr = (uint16_t)(*pr - (*pr >> 5)); }
    while (e->range < (1u << 24)) { e->range <<= 8; rce_shift(e); }
}
static void rce_direct(rcenc *e, uint32_t v, int nb)
{
    while (nb--) {
        e->range >>= 1;
        if ((v >> nb) & 1) e->low += e->range;
        while (e->range < (1u << 24)) { e->range <<= 8; rce_shift(e); }
    }
}
static void rce_flush(rcenc *e) { for (int i = 0; i < 5; ++i) rce_shift(e); }

static unsigned rcd_byte(rcdec *d) { return d->i < d->n ? d->p[d->i++] : (d->i++, 0u); }
static int rcd_init(rcdec *d, const unsigned char *p, size_t n)
{
    d->p = p; d->n = n; d->i = 0; d->range = 0xFFFFFFFFu; d->code = 0;
    if (n < 5 || p[0] != 0) return -1;
    for (int i = 0; i < 5; ++i) d->code = d->code << 8 | rcd_byte(d);
    return 0;
}
static int rcd_bit(rcdec *d, uint16_t *pr)
{
    uint32_t bound = (d->range >> 11) * *pr;
    int bit;
    if (d->code < bound) { d->range = bound; *pr = (uint16_t)(*pr + ((2048 - *pr) >> 5)); bit = 0; }
    else { d->code -= bound; d->range -= bound; *pr = (uint16_t)(*pr - (*pr >> 5)); bit = 1; }
    while (d->range < (1u << 24)) { d->range <<= 8; d->code = d->code << 8 | rcd_byte(d); }
    return bit;
}
static uint32_t rcd_direct(rcdec *d, int nb)
{
    uint32_t v = 0;
    while (nb--) {
        d->range >>= 1;
        uint32_t b = d->code >= d->range;
        if (b) d->code -= d->range;
        v = v << 1 | b;
        while (d->range < (1u << 24)) { d->range <<= 8; d->code = d->code << 8 | rcd_byte(d); }
    }
    return v;
}

typedef struct kprob {
    uint16_t m[8 * 8 * 3], pmx[5][4], ex[8], nb[32], lmax[4], lg[24], can[3];
} kprob;

typedef struct km {
    kprob P;
    int32_t *head, *prev;          /* positions by their 4 bytes (chains) */
    int32_t *head8, *prev8;        /* and by their 8 bytes (long matches far back) */
    size_t hp;
    int c4, c8, d4, d8;            /* how deep the context's and the candidates' looks go along each chain (the layout's) */
} km;

static void kprob_init(kprob *P) { uint16_t *q = (uint16_t *)(void *)P; for (size_t i = 0; i < sizeof *P / 2; ++i) q[i] = 1024; }

/* the chains' depths of each layout (the context's look along the 4-byte and the 8-byte chain, then the candidates'):
 * OOD/2 32 everywhere; OOD/3 2, 1, 4, 2 (measured on the library's streams: about twice OOD/2's speed, most of its
 * size gain kept) */
enum { KM3_C4 = 2, KM3_C8 = 1, KM3_D4 = 4, KM3_D8 = 2 };
static km *km_new(size_t dn, int layout)
{
    if (dn > KM_MAXN) return NULL;
    km *M = calloc(1, sizeof *M);
    if (!M) return NULL;
    if (layout == 3) { M->c4 = KM3_C4; M->c8 = KM3_C8; M->d4 = KM3_D4; M->d8 = KM3_D8; }   /* (OOD/2 and OOD/4: full) */
    else { M->c4 = M->c8 = M->d4 = M->d8 = KM_DEPTH; }
    M->head = malloc(sizeof(int32_t) << KM_HBITS);
    M->prev = malloc((dn ? dn : 1) * sizeof(int32_t));
    M->head8 = malloc(sizeof(int32_t) << KM_HBITS);
    M->prev8 = malloc((dn ? dn : 1) * sizeof(int32_t));
    if (!M->head || !M->prev || !M->head8 || !M->prev8) { free(M->head); free(M->prev); free(M->head8); free(M->prev8); free(M); return NULL; }
    memset(M->head, 0xFF, sizeof(int32_t) << KM_HBITS);
    memset(M->head8, 0xFF, sizeof(int32_t) << KM_HBITS);
    kprob_init(&M->P);
    return M;
}
static void km_free(km *M) { if (M) { free(M->head); free(M->prev); free(M->head8); free(M->prev8); free(M); } }

static inline int km_le(void) { const uint16_t one = 1; unsigned char b; memcpy(&b, &one, 1); return b == 1; }
static inline unsigned km_hash(const unsigned char *p) { return (uint32_t)((uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24) * 2654435761u >> (32 - KM_HBITS); }
static inline unsigned km_hash8(const unsigned char *p)
{
    uint64_t v = (uint64_t)p[0] | (uint64_t)p[1] << 8 | (uint64_t)p[2] << 16 | (uint64_t)p[3] << 24 | (uint64_t)p[4] << 32 |
                 (uint64_t)p[5] << 40 | (uint64_t)p[6] << 48 | (uint64_t)p[7] << 56;
    return (unsigned)((v * 0x9E3779B97F4A7C15ull) >> (64 - KM_HBITS));
}

/* (lim: the end of the chunk being read. A position's hash takes bytes before it only, so making and building see the
 * same bytes: the next chunk's are not decoded yet when a record is made) */
static void km_insert_to(km *M, const unsigned char *d, size_t lim, size_t q)
{
    /* (both hashes from one load while 8 bytes are there: the same values as km_hash and km_hash8) */
    if (!M->c8 && !M->d8) {   /* (no 8-byte chain: the 4-byte one alone) */
        for (; M->hp < q; M->hp++) {
            if (M->hp + 4 <= lim) { unsigned h = km_hash(d + M->hp); M->prev[M->hp] = M->head[h]; M->head[h] = (int32_t)M->hp; }
            else M->prev[M->hp] = -1;
        }
        return;
    }
    for (; M->hp < q && M->hp + 8 <= lim; M->hp++) {
        uint64_t v;
        memcpy(&v, d + M->hp, 8);
        if (!km_le()) v = __builtin_bswap64(v);
        unsigned h4 = (uint32_t)v * 2654435761u >> (32 - KM_HBITS), h8 = (unsigned)((v * 0x9E3779B97F4A7C15ull) >> (64 - KM_HBITS));
        M->prev[M->hp] = M->head[h4]; M->head[h4] = (int32_t)M->hp;
        M->prev8[M->hp] = M->head8[h8]; M->head8[h8] = (int32_t)M->hp;
    }
    for (; M->hp < q; M->hp++) {
        if (M->hp + 4 <= lim) { unsigned h = km_hash(d + M->hp); M->prev[M->hp] = M->head[h]; M->head[h] = (int32_t)M->hp; }
        else M->prev[M->hp] = -1;
        if (M->hp + 8 <= lim) { unsigned h = km_hash8(d + M->hp); M->prev8[M->hp] = M->head8[h]; M->head8[h] = (int32_t)M->hp; }
        else M->prev8[M->hp] = -1;
    }
}

/* the length of the match at q from `from`, up to end: eight bytes at a time, the first differing byte found from
 * their XOR */
static inline size_t km_len(const unsigned char *d, size_t from, size_t q, size_t end)
{
    size_t k = 0, lim = end - q;
    while (k + 8 <= lim) {
        uint64_t a, b;
        memcpy(&a, d + from + k, 8); memcpy(&b, d + q + k, 8);
        uint64_t x = a ^ b;
        if (x) return k + (size_t)(km_le() ? __builtin_ctzll(x) : __builtin_clzll(x)) / 8;
        k += 8;
    }
    while (k < lim && d[from + k] == d[q + k]) k++;
    return k;
}

typedef struct kcand { uint32_t dist, len; } kcand;

static inline uint32_t km_rd32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t km_rd64(const unsigned char *p) { uint64_t v; memcpy(&v, p, 8); return v; }

/* a match's length at q from `from`, at most `cap` (and the chunk's end) */
static inline size_t km_len_cap(const unsigned char *d, size_t from, size_t q, size_t end, size_t cap)
{
    return km_len(d, from, q, end - q < cap ? end : q + cap);
}

/* The context at q, quickly: the longest match the candidates give and the longest a recent distance gives, each only
 * up to 16 (the contexts do not tell longer ones apart), as km_cands finds them (the same candidates, the same rules):
 * a position with no match needs nothing more. */
static void km_ctx(const struct km *M, const unsigned char *d, size_t q, size_t dend, const uint32_t R[3], size_t *best, size_t *rbest);

/* the candidates at q (chunk end dend): their count; *best the longest, *brec whether a recent distance gives it */
static int km_cands(const km *M, const unsigned char *d, size_t q, size_t dend, const uint32_t R[3], kcand *cl, size_t *best, size_t *rbest)
{
    int n = 0;
    *best = 0; *rbest = 0;
    for (int k = 0; k < 3; ++k) {
        uint32_t dist = R[k];
        if (dist > q) continue;
        int dup = 0;
        for (int j = 0; j < n; ++j) dup |= cl[j].dist == dist;
        if (dup) continue;
        size_t L = km_len(d, q - dist, q, dend);
        if (L < 2) continue;
        cl[n].dist = dist; cl[n].len = (uint32_t)L; n++;
        if (L > *rbest) *rbest = L;
    }
    if (q + 4 <= dend) {
        int32_t cand = M->head[km_hash(d + q)];
        for (int dep = 0; cand >= 0 && dep < M->d4; ++dep, cand = M->prev[cand]) {
            uint32_t dist = (uint32_t)(q - (size_t)cand);
            int dup = 0;
            for (int j = 0; j < n; ++j) dup |= cl[j].dist == dist;
            if (dup) continue;
            size_t L = km_len(d, (size_t)cand, q, dend);
            if (L < 4) continue;
            cl[n].dist = dist; cl[n].len = (uint32_t)L; n++;
            if (L > *best) *best = L;
        }
    }
    if (q + 8 <= dend) {
        int32_t cand = M->head8[km_hash8(d + q)];
        for (int dep = 0; cand >= 0 && dep < M->d8; ++dep, cand = M->prev8[cand]) {
            uint32_t dist = (uint32_t)(q - (size_t)cand);
            int dup = 0;
            for (int j = 0; j < n; ++j) dup |= cl[j].dist == dist;
            if (dup) continue;
            size_t L = km_len(d, (size_t)cand, q, dend);
            if (L < 8) continue;
            cl[n].dist = dist; cl[n].len = (uint32_t)L; n++;
            if (L > *best) *best = L;
        }
    }
    return n;
}

static void km_ctx(const km *M, const unsigned char *d, size_t q, size_t dend, const uint32_t R[3], size_t *best, size_t *rbest)
{
    size_t b = 0, rb = 0;
    for (int k = 0; k < 3; ++k) {
        uint32_t dist = R[k];
        if (dist > q || q + 2 > dend || d[q - dist] != d[q] || d[q + 1 - dist] != d[q + 1]) continue;
        size_t L = km_len_cap(d, q - dist, q, dend, 16);
        if (L > rb) rb = L;
    }
    if (q + 4 <= dend) {
        uint32_t w = km_rd32(d + q);
        int32_t cand = M->head[km_hash(d + q)];
        for (int dep = 0; cand >= 0 && dep < M->c4; ++dep, cand = M->prev[cand]) {
            if (km_rd32(d + cand) != w) continue;
            uint32_t dist = (uint32_t)(q - (size_t)cand);
            if (dist == R[0] || dist == R[1] || dist == R[2]) continue;   /* (a recent distance: counted there) */
            size_t L = km_len_cap(d, (size_t)cand, q, dend, 16);
            if (L > b) { b = L; if (b >= 16) break; }
        }
    }
    if (b < 16 && q + 8 <= dend) {
        uint64_t w = km_rd64(d + q);
        int32_t cand = M->head8[km_hash8(d + q)];
        for (int dep = 0; cand >= 0 && dep < M->c8; ++dep, cand = M->prev8[cand]) {
            if (km_rd64(d + cand) != w) continue;
            uint32_t dist = (uint32_t)(q - (size_t)cand);
            if (dist == R[0] || dist == R[1] || dist == R[2]) continue;
            size_t L = km_len_cap(d, (size_t)cand, q, dend, 16);
            if (L > b) { b = L; if (b >= 16) break; }
        }
    }
    *best = b; *rbest = rb;
}

typedef struct kcmd { uint32_t ll, ml, dist; uint8_t idx; } kcmd;

/* The model over a chunk's positions [from, dend): encodes cm[0, *ncm) into E, or decodes into cm (room maxcm) from D.
 * 0, or -1 (a parse the model cannot express, or a body that does not decode to one). */
static int km_run(km *M, const unsigned char *d, size_t from, size_t dend, rcenc *E, rcdec *D, kcmd *cm, size_t *ncm, size_t maxcm)
{
    kprob *P = &M->P;
    uint32_t R[3] = { 8, 8, 8 };
    size_t q = from, ci = 0, ll = 0, n = E ? *ncm : 0;
    size_t mstart = E && n ? from + cm[0].ll : SIZE_MAX;
    kcand cl[2 * KM_DEPTH + 4];
    while (q < dend) {
        km_insert_to(M, d, dend, q);
        size_t best, rbest;
        km_ctx(M, d, q, dend, R, &best, &rbest);
        static const uint8_t BK[17] = { 0, 0, 1, 2, 3, 4, 4, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7 };
        int b = BK[best > 16 ? 16 : best], rb = BK[rbest > 16 ? 16 : rbest], lb = ll == 0 ? 0 : ll < 3 ? 1 : 2;
        uint16_t *pm = &P->m[(b * 8 + rb) * 3 + lb];
        int ism;
        if (E) { ism = q == mstart; rce_bit(E, pm, ism); }
        else ism = rcd_bit(D, pm);
        if (!ism) { q++; ll++; continue; }
        size_t b2, rb2;
        int nc = km_cands(M, d, q, dend, R, cl, &b2, &rb2);
        /* the distance: a prefix maximum (from the longest), another candidate, or whole */
        int pmi[2 * KM_DEPTH + 4], npm = 0;
        uint32_t mx = 0;
        for (int j = 0; j < nc; ++j) if (cl[j].len > mx) { mx = cl[j].len; pmi[npm++] = j; }
        uint32_t dist = 0;
        int found = 0, pctx = npm > 4 ? 4 : npm;
        if (E) dist = cm[ci].dist;
        for (int i = 0; i < npm && !found; ++i) {
            int j = pmi[npm - 1 - i];
            uint16_t *pr = &P->pmx[pctx][i > 3 ? 3 : i];
            int hit;
            if (E) { hit = cl[j].dist == dist; rce_bit(E, pr, hit); }
            else hit = rcd_bit(D, pr);
            if (hit) { dist = cl[j].dist; found = 1; }
        }
        for (int j = 0, k = 0; j < nc && !found; ++j) {
            int inpm = 0;
            for (int i = 0; i < npm; ++i) inpm |= pmi[i] == j;
            if (inpm) continue;
            uint16_t *pr = &P->ex[k > 7 ? 7 : k];
            k++;
            int hit;
            if (E) { hit = cl[j].dist == dist; rce_bit(E, pr, hit); }
            else hit = rcd_bit(D, pr);
            if (hit) { dist = cl[j].dist; found = 1; }
        }
        if (!found) {
            /* whole: its bit length (a 5-bit tree), then the bits under its top one */
            int nb = 1;
            if (E) { if (dist == 0) return -1; nb = 32 - (int)clz32(dist); }
            unsigned t = 1;
            for (int i = 4; i >= 0; --i) {
                int bit;
                if (E) { bit = ((nb - 1) >> i) & 1; rce_bit(E, &P->nb[t], bit); }
                else bit = rcd_bit(D, &P->nb[t]);
                t = t << 1 | (unsigned)bit;
            }
            nb = (int)(t - 32) + 1;
            if (E) rce_direct(E, dist & ((1u << (nb - 1)) - 1), nb - 1);
            else dist = (1u << (nb - 1)) | rcd_direct(D, nb - 1);
        }
        if (dist == 0 || dist > q) return -1;
        /* the length */
        size_t lmax = km_len(d, q - dist, q, dend);
        size_t L;
        uint16_t *pl = &P->lmax[lmax < 4 ? 0 : lmax < 8 ? 1 : lmax < 16 ? 2 : 3];
        int ismax;
        if (E) { L = cm[ci].ml; if (L > lmax || L < 2) return -1; ismax = L == lmax; rce_bit(E, pl, ismax); }
        else ismax = rcd_bit(D, pl);
        if (ismax) L = lmax;
        else {
            /* L - 1 (1 or more) as Elias gamma: its bit count in unary (adaptive), then the bits under its top one */
            uint32_t v = E ? (uint32_t)(L - 1) : 0;
            int nbits = E ? 32 - (int)clz32(v) : 1;
            if (E) { for (int k = 1; k < nbits; ++k) rce_bit(E, &P->lg[k > 23 ? 23 : k], 1); if (nbits < 32) rce_bit(E, &P->lg[nbits > 23 ? 23 : nbits], 0); rce_direct(E, v & ((1u << (nbits - 1)) - 1), nbits - 1); }
            else {
                while (nbits < 32 && rcd_bit(D, &P->lg[nbits > 23 ? 23 : nbits])) nbits++;
                v = (1u << (nbits - 1)) | rcd_direct(D, nbits - 1);
                L = (size_t)v + 1;
            }
            if (L < 2 || L >= lmax) return -1;
        }
        /* which recent distance it names */
        int k0 = -1;
        for (int k = 0; k < 3 && k0 < 0; ++k) if (R[k] == dist) k0 = k;
        unsigned idx;
        if (k0 < 0) { idx = 3; if (E && cm[ci].idx != 3) return -1; }
        else {
            int canon;
            if (E) { canon = cm[ci].idx == (unsigned)k0; rce_bit(E, &P->can[k0], canon); }
            else canon = rcd_bit(D, &P->can[k0]);
            if (canon) idx = (unsigned)k0;
            else if (E) { idx = cm[ci].idx; rce_direct(E, idx, 2); }
            else idx = rcd_direct(D, 2);
            if (idx < 3 && R[idx] != dist) return -1;
        }
        if (!E) {
            if (ci >= maxcm) return -1;
            cm[ci].ll = (uint32_t)ll; cm[ci].ml = (uint32_t)L; cm[ci].dist = dist; cm[ci].idx = (uint8_t)idx;
        }
        if (idx == 3) { R[2] = R[1]; R[1] = R[0]; R[0] = dist; }
        else { uint32_t o = R[idx]; for (unsigned k = idx; k > 0; --k) R[k] = R[k - 1]; R[0] = o; }
        ci++;
        q += L; ll = 0;
        if (E) mstart = ci < n ? q + cm[ci].ll : SIZE_MAX;
    }
    if (E) return ci == n && q == dend ? 0 : -1;
    *ncm = ci;
    return q == dend ? 0 : -1;
}

/* MSB-first bit writer */
typedef struct mbw { unsigned char *p; size_t n, cap; uint32_t acc; int cnt; } mbw;
static int mbw_put(mbw *w, uint32_t v, int nb)
{
    for (int i = nb - 1; i >= 0; --i) {
        w->acc = w->acc << 1 | ((v >> i) & 1);
        if (++w->cnt == 8) { if (w->n >= w->cap) return -1; w->p[w->n++] = (unsigned char)w->acc; w->acc = 0; w->cnt = 0; }
    }
    return 0;
}
static int mbw_end(mbw *w) { return w->cnt ? mbw_put(w, 0, 8 - w->cnt) : 0; }

/* The chunk's arrays and raw bits again from its parse: the command bytes, the packed distances (*noff), the packed
 * lengths (*nlen), the distances and lengths as the runs read them, and the raw bit streams into raw (exactly rawn
 * bytes, the room the chunk has for them). 0, or -1 (a parse the format does not write this way, or another size). */
static int kgen(const kcmd *cm, size_t n, kbuf *K, size_t *noff, size_t *nlen, size_t lencap, unsigned char *raw, size_t rawn)
{
    size_t no = 0, nl = 0, nbig = 0;
    uint32_t big[512];
    for (size_t i = 0; i < n; ++i) {
        uint32_t ll = cm[i].ll, ml = cm[i].ml;
        if (ml < 2) return -1;
        K->cmd[i] = (unsigned char)((ll < 3 ? ll : 3) | (ml <= 16 ? ml - 2 : 15) << 2 | (uint32_t)cm[i].idx << 6);
        uint32_t vs[2]; int nv = 0;
        if (ll >= 3) vs[nv++] = ll - 3;
        if (ml > 16) vs[nv++] = ml - 17;
        for (int k = 0; k < nv; ++k) {
            if (nl >= lencap) return -1;
            if (vs[k] < 255) K->lenp[nl] = (unsigned char)vs[k];
            else { if (nbig >= 512) return -1; K->lenp[nl] = 255; big[nbig++] = vs[k] - 255; }
            K->len[nl] = (int32_t)(vs[k] + 3);
            nl++;
        }
        if (cm[i].idx == 3) K->off[no++] = -(int32_t)cm[i].dist;
    }
    mbw A = { raw, 0, rawn, 0, 0 };
    unsigned char *bb = malloc(rawn + 8);
    if (!bb) return -1;
    mbw B = { bb, 0, rawn + 8, 0, 0 };
    int bad = 0;
    { uint32_t u = (uint32_t)nbig + 1; int nn = 31 - (int)clz32(u); bad |= mbw_put(&B, 0, nn) | mbw_put(&B, u, nn + 1); }
    for (size_t i = 0; i < no && !bad; ++i) {
        mbw *w = i & 1 ? &B : &A;
        uint32_t dist = (uint32_t)-K->off[i];
        if (dist < 8) { bad = 1; break; }
        uint32_t t = dist + 248, u = t >> 4;
        int nn = 31 - (int)clz32(u);
        if (nn <= 18) {
            K->offp[i] = (unsigned char)((nn - 4) << 4 | (int)(t & 15));
            bad |= mbw_put(w, u - (1u << nn), nn);
        } else {
            if (dist < 8322816u) { bad = 1; break; }
            uint32_t t2 = dist - 8322816u, u2 = t2 >> 12;
            int n2 = 31 - (int)clz32(u2);
            if (n2 < 4 || n2 > 20) { bad = 1; break; }
            K->offp[i] = (unsigned char)(0xF0 + n2 - 4);
            bad |= mbw_put(w, u2 - (1u << n2), n2) | mbw_put(w, t2 & 0xFFF, 12);
        }
    }
    for (size_t i = 0; i < nbig && !bad; ++i) {
        uint32_t t = big[i] + 64;
        int nb = 32 - (int)clz32(t), lz = nb - 7;
        if (lz > 12) { bad = 1; break; }
        mbw *w = i & 1 ? &B : &A;
        bad |= mbw_put(w, 0, lz) | mbw_put(w, t, nb);
    }
    bad = bad || mbw_end(&A) || mbw_end(&B) || A.n + B.n != rawn;
    if (!bad) for (size_t i = 0; i < B.n; ++i) raw[rawn - 1 - i] = bb[i];
    free(bb);
    *noff = no; *nlen = nl;
    return bad ? -1 : 0;
}


static int kraken_chunk(octx *c, kbuf *K, size_t at, size_t end, size_t dpos, size_t dcount, int mode)
{
    size_t p = at, skip = 0;
    if (mode > 1) return fail(c, "oodle: a Kraken chunk of mode %d", mode);
    if (end - at < 13) return fail(c, "oodle: a Kraken chunk is too short");
    if (dpos == 0) {
        if (c->mode != W_BUILD) memcpy(c->d, c->s + p, 8);
        p += 8; skip = 8;
    }
    if (c->s[p] & 0x80) return fail(c, "oodle: a Kraken chunk with excess bytes (not read by this decoder)");
    size_t nlit, ncmd, noff, nlen;
    long u;
    if ((u = arr(c, p, end, K->lit, dcount, &nlit, 1, 0)) < 0) return -1;
    p += (size_t)u;
    /* the parse's arrays: holes too when the model makes the parse (lit 2) */
    int pk = c->model || c->mode == W_BUILD ? 2 : 0;
    size_t nh0 = c->nh, ord = c->lzord++;
    if ((u = arr(c, p, end, K->cmd, dcount, &ncmd, pk, 0)) < 0) return -1;
    p += (size_t)u;
    if (end - p < 3) return fail(c, "oodle: a Kraken chunk is cut short");
    if (c->s[p] & 0x80) return fail(c, "oodle: a Kraken chunk with scaled offsets (not read by this decoder)");
    if ((u = arr(c, p, end, K->offp, ncmd, &noff, pk, 0)) < 0) return -1;
    p += (size_t)u;
    if ((u = arr(c, p, end, K->lenp, dcount >> 2, &nlen, pk, 0)) < 0) return -1;
    p += (size_t)u;
    if (c->mode == W_BUILD && c->bi < c->nb && c->b[c->bi].ord == ord) {
        /* the parse from the model's body, then its arrays and raw bits from it */
        struct kbody *bd = &c->b[c->bi++];
        if (!c->M && !(c->M = km_new(c->dn, c->layout))) return fail(c, "oodle: no parse model for this stream (out of memory, or over %zu bytes)", (size_t)KM_MAXN);
        if (c->cmcap < dcount) { struct kcmd *q = realloc(c->cm, dcount * sizeof *q); if (!q) return fail(c, "oodle: out of memory"); c->cm = q; c->cmcap = dcount; }
        rcdec D;
        size_t ncm = 0, no2, nl2;
        if (rcd_init(&D, bd->p, bd->n) || km_run(c->M, c->d, dpos + skip, dpos + dcount, NULL, &D, c->cm, &ncm, c->cmcap) || ncm != ncmd)
            return fail(c, "oodle: a chunk's parse body does not decode");
        unsigned char *raw = malloc(end - p);
        if (!raw) return fail(c, "oodle: out of memory");
        if (kgen(c->cm, ncm, K, &no2, &nl2, dcount >> 2, raw, end - p) || no2 != noff || nl2 != nlen) { free(raw); return fail(c, "oodle: a chunk's parse does not make its arrays"); }
        int t = hole_take(c, p, end - p);
        if (t < 0) { free(raw); return -1; }
        if (t) memcpy(c->s + p, raw, end - p);
        free(raw);
        goto runs;
    }
    {
    /* the raw bits */
    mbr fa = { c->s + p, end - p, 0, 0 }, fb = { c->s + p, end - p, 0, 1 };
    if (mbr_peek(&fb) < 0x2000) return fail(c, "oodle: a Kraken chunk's length count does not read");
    unsigned lz = clz32(mbr_peek(&fb));
    fb.bit += lz;
    uint32_t nbig = mbr_read(&fb, lz + 1) - 1;
    if (nbig > 512) return fail(c, "oodle: a Kraken chunk with %u long lengths", nbig);
    for (size_t i = 0; i < noff; ++i) {
        uint32_t dd;
        if (read_dist(i & 1 ? &fb : &fa, K->offp[i], &dd)) return fail(c, "oodle: a Kraken distance does not read");
        K->off[i] = -(int32_t)dd;
    }
    uint32_t big[512];
    for (uint32_t i = 0; i < nbig; ++i)
        if (read_len(i & 1 ? &fb : &fa, &big[i])) return fail(c, "oodle: a Kraken length does not read");
    if (mbr_bytes(&fa) + mbr_bytes(&fb) != end - p) return fail(c, "oodle: a Kraken chunk's bit streams do not meet");
    uint32_t bi = 0;
    for (size_t i = 0; i < nlen; ++i) {
        uint32_t v = K->lenp[i];
        if (v == 255) { if (bi >= nbig) return fail(c, "oodle: a Kraken chunk lacks long lengths"); v = big[bi++] + 255; }
        K->len[i] = (int32_t)(v + 3);
    }
    if (bi != nbig) return fail(c, "oodle: a Kraken chunk's long lengths are left over");
    }
runs:;
    int capture = c->mode == W_MAKE && c->model && c->M;
    if (capture && c->cmcap < dcount) { struct kcmd *q = realloc(c->cm, dcount * sizeof *q); if (!q) capture = 0; else { c->cm = q; c->cmcap = dcount; } }

    /* the runs */
    int extract = c->mode == W_BUILD;
    unsigned char *d = c->d;
    size_t pos = dpos + skip, dend = dpos + dcount, li = 0, oi = 0, ni = 0;
    int32_t R[3] = { -8, -8, -8 }, last = -8;
    for (size_t ci = 0; ci < ncmd; ++ci) {
        unsigned f = K->cmd[ci];
        size_t ll = f & 3, ml = (f >> 2) & 0xF;
        unsigned idx = f >> 6;
        if (ll == 3) { if (ni >= nlen) return fail(c, "oodle: a Kraken chunk lacks lengths"); ll = (size_t)K->len[ni++]; }
        if (ll > dend - pos || ll > nlit - li) return fail(c, "oodle: Kraken literals run past the chunk");
        if (ll && mode == 0 && (uint64_t)(-(int64_t)last) > pos) return fail(c, "oodle: a Kraken literal before the stream");
        if (extract) {
            for (size_t k = 0; k < ll; ++k) K->lit[li + k] = (unsigned char)(d[pos + k] - (mode == 0 ? d[pos + k + (size_t)(int64_t)last] : 0));
        } else {
            for (size_t k = 0; k < ll; ++k) d[pos + k] = (unsigned char)(K->lit[li + k] + (mode == 0 ? d[pos + k + (size_t)(int64_t)last] : 0));
        }
        pos += ll; li += ll;
        int32_t o;
        if (idx == 3) {
            if (oi >= noff) return fail(c, "oodle: a Kraken chunk lacks distances");
            o = K->off[oi++];
            R[2] = R[1]; R[1] = R[0]; R[0] = o;
        } else {
            o = R[idx];
            for (unsigned k = idx; k > 0; --k) R[k] = R[k - 1];
            R[0] = o;
        }
        last = o;
        if (o >= 0 || (uint64_t)(-(int64_t)o) > pos) return fail(c, "oodle: a Kraken match reaches before the stream");
        size_t mlen;
        if (ml != 15) mlen = ml + 2;
        else { if (ni >= nlen) return fail(c, "oodle: a Kraken chunk lacks lengths"); mlen = 14 + (size_t)K->len[ni++]; }
        if (mlen > dend - pos) return fail(c, "oodle: a Kraken match runs past the chunk");
        if (!extract) { size_t from = pos - (size_t)(-(int64_t)o); for (size_t k = 0; k < mlen; ++k) d[pos + k] = d[from + k]; }
        if (capture) { c->cm[ci].ll = (uint32_t)ll; c->cm[ci].ml = (uint32_t)mlen; c->cm[ci].dist = (uint32_t)(-(int64_t)o); c->cm[ci].idx = (uint8_t)idx; }
        pos += mlen;
    }
    if (oi != noff || ni != nlen) return fail(c, "oodle: a Kraken chunk's streams are left over");
    size_t rest = dend - pos;
    if (rest != nlit - li) return fail(c, "oodle: a Kraken chunk's literals do not add up");
    if (rest && mode == 0 && (uint64_t)(-(int64_t)last) > pos) return fail(c, "oodle: a Kraken literal before the stream");
    if (extract) {
        for (size_t k = 0; k < rest; ++k) K->lit[li + k] = (unsigned char)(d[pos + k] - (mode == 0 ? d[pos + k + (size_t)(int64_t)last] : 0));
    } else {
        for (size_t k = 0; k < rest; ++k) d[pos + k] = (unsigned char)(K->lit[li + k] + (mode == 0 ? d[pos + k + (size_t)(int64_t)last] : 0));
    }
    if (capture) {
        /* the model: a body when it makes this very parse, and the arrays and raw bits come back from the parse */
        km *M = c->M;
        kprob save = M->P;
        rcenc E;
        rce_init(&E);
        size_t ncm = ncmd, no2 = 0, nl2 = 0;
        int ok = km_run(M, d, dpos + skip, dpos + dcount, &E, NULL, c->cm, &ncm, 0) == 0;
        rce_flush(&E);
        ok = ok && !E.oom;
        kbuf K2 = { c->k2, c->k2 + CHUNK, c->k2 + 2 * CHUNK, c->k2 + 4 * CHUNK, (int32_t *)(void *)(c->k2 + 5 * (size_t)CHUNK), (int32_t *)(void *)(c->k2 + 9 * (size_t)CHUNK) };
        unsigned char *raw = ok ? malloc(end - p) : NULL;
        ok = ok && raw && kgen(c->cm, ncmd, &K2, &no2, &nl2, dcount >> 2, raw, end - p) == 0 && no2 == noff && nl2 == nlen &&
             memcmp(raw, c->s + p, end - p) == 0 && memcmp(K2.cmd, K->cmd, ncmd) == 0 && memcmp(K2.offp, K->offp, noff) == 0 &&
             memcmp(K2.lenp, K->lenp, nlen) == 0;
        free(raw);
        if (ok && c->nb == c->capb) {
            size_t nc = c->capb ? c->capb * 2 : 16;
            struct kbody *q = realloc(c->b, nc * sizeof *q);
            if (!q) ok = 0; else { c->b = q; c->capb = nc; }
        }
        if (ok && hole_add(c, p, end - p) == 0) {
            struct kbody *bd = &c->b[c->nb++];
            bd->ord = ord; bd->own = E.p; bd->p = E.p; bd->n = E.n;
            if (c->st) { c->st->model_chunks++; c->st->body_bytes += E.n; }
        } else {
            free(E.p);
            M->P = save;
            while (c->nh > nh0) { c->nh--; if (c->st) { c->st->holes--; c->st->hole_bytes -= c->h[c->nh].n; } }
        }
    }
    return 0;
}


/* ---- the walk ------------------------------------------------------------------------------------------------ */

static int walk(octx *c)
{
    kbuf K;
    memset(&K, 0, sizeof K);
    size_t pos = 0, dpos = 0;
    int codec = -1, rc = -1;
    /* literals, commands, offsets, lengths (a quarter chunk), then the distances and the lengths (4 bytes each) */
    unsigned char *mem = malloc(14 * (size_t)CHUNK);
    if (!mem) return fail(c, "oodle: out of memory");
    K.lit = mem; K.cmd = mem + CHUNK; K.offp = mem + 2 * CHUNK; K.lenp = mem + 4 * CHUNK;
    K.off = (int32_t *)(void *)(mem + 5 * (size_t)CHUNK);
    K.len = (int32_t *)(void *)(mem + 9 * (size_t)CHUNK);
    unsigned char *ent = malloc(CHUNK);   /* BUILD: an entropy chunk's bytes */
    if (!ent) { free(mem); return fail(c, "oodle: out of memory"); }
    while (dpos < c->dn) {
        if ((dpos & (OOD_BLOCK - 1)) == 0) {
            if (c->n - pos < 2) { fail(c, "oodle: the stream ends before its decoded size"); goto out; }
            unsigned b0 = c->s[pos], b1 = c->s[pos + 1];
            if ((b0 & 0xF) != 0xC || (b0 & 0x30)) { fail(c, "oodle: no block header at byte %zu", pos); goto out; }
            int cd = (int)(b1 & 0x7F);
            if (codec < 0) codec = cd;
            if (cd != codec) { fail(c, "oodle: a stream of more than one codec"); goto out; }
            if (cd != OOD_KRAKEN) { fail(c, "oodle: codec %d (%s: not read by this decoder)", cd, cd == 10 || cd == 11 ? "Mermaid or Selkie" : cd == 12 ? "Leviathan" : cd == 5 ? "LZNA" : "another codec"); goto out; }
            if (b1 & 0x80) { fail(c, "oodle: per-quantum checksums (not read by this decoder)"); goto out; }
            pos += 2;
            if (b0 & 0x40) {
                size_t k = c->dn - dpos < OOD_BLOCK ? c->dn - dpos : OOD_BLOCK;
                if (c->n - pos < k) { fail(c, "oodle: a stored block runs past the stream"); goto out; }
                if (c->mode == W_BUILD) {
                    int t = hole_take(c, pos, k);
                    if (t < 0) goto out;
                    if (t) memcpy(c->s + pos, c->d + dpos, k);
                    else if (memcmp(c->s + pos, c->d + dpos, k)) { fail(c, "oodle: a stored block differs"); goto out; }
                } else {
                    memcpy(c->d + dpos, c->s + pos, k);
                    if (c->mode == W_MAKE && hole_add(c, pos, k)) goto out;
                }
                pos += k; dpos += k;
                continue;
            }
        }
        size_t dleft = OOD_BLOCK - (dpos & (OOD_BLOCK - 1));
        if (dleft > c->dn - dpos) dleft = c->dn - dpos;
        if (c->n - pos < 3) { fail(c, "oodle: a quantum header runs past the stream"); goto out; }
        uint32_t v = (uint32_t)c->s[pos] << 16 | (uint32_t)c->s[pos + 1] << 8 | c->s[pos + 2];
        pos += 3;
        if ((v & 0x3ffff) == 0x3ffff) {
            if ((v >> 18) != 1 || pos >= c->n) { fail(c, "oodle: a quantum header this decoder does not read"); goto out; }
            if (c->mode != W_BUILD) memset(c->d + dpos, c->s[pos], dleft);
            if (c->st) c->st->quanta_fill++;
            pos += 1; dpos += dleft;
            continue;
        }
        size_t qsize = (v & 0x3ffff) + 1;
        if (qsize > dleft || qsize > c->n - pos) { fail(c, "oodle: a quantum of %zu bytes does not fit", qsize); goto out; }
        if (qsize == dleft) {
            if (c->st) c->st->quanta_raw++;
            if (c->mode == W_BUILD) {
                int t = hole_take(c, pos, qsize);
                if (t < 0) goto out;
                if (t) memcpy(c->s + pos, c->d + dpos, qsize);
            } else {
                memcpy(c->d + dpos, c->s + pos, qsize);
                if (c->mode == W_MAKE && hole_add(c, pos, qsize)) goto out;
            }
            pos += qsize; dpos += dleft;
            continue;
        }
        size_t qend = pos + qsize, qd = dpos, qdend = dpos + dleft;
        while (qd < qdend) {
            size_t dcount = qdend - qd < CHUNK ? qdend - qd : CHUNK;
            if (qend - pos < 4) { fail(c, "oodle: a chunk header runs past its quantum"); goto out; }
            uint32_t ch = (uint32_t)c->s[pos] << 16 | (uint32_t)c->s[pos + 1] << 8 | c->s[pos + 2];
            if (!(ch & 0x800000)) {
                size_t k;
                unsigned char *o = c->d + qd;
                if (c->mode == W_BUILD) { memcpy(ent, c->d + qd, dcount); o = ent; }
                long u = arr(c, pos, qend, o, dcount, &k, 1, 0);
                if (u < 0) goto out;
                if (k != dcount) { fail(c, "oodle: an entropy chunk of %zu bytes for %zu", k, dcount); goto out; }
                if (c->st) c->st->chunks_ent++;
                if (c->mode == W_BUILD && pend_fill(c)) goto out;
                pos += (size_t)u;
            } else {
                pos += 3;
                size_t used = ch & 0x7FFFF;
                int mode = (int)((ch >> 19) & 0xF);
                if (qend - pos < used) { fail(c, "oodle: a chunk runs past its quantum"); goto out; }
                if (used < dcount) {
                    int r = kraken_chunk(c, &K, pos, pos + used, qd, dcount, mode);
                    if (r) goto out;
                    if (c->st) c->st->chunks_lz++;
                    if (c->mode == W_BUILD && pend_fill(c)) goto out;
                } else if (used > dcount || mode != 0) {
                    fail(c, "oodle: a chunk of %zu bytes for %zu", used, dcount); goto out;
                } else {
                    if (c->st) c->st->chunks_raw++;
                    if (c->mode == W_BUILD) {
                        int t = hole_take(c, pos, used);
                        if (t < 0) goto out;
                        if (t) memcpy(c->s + pos, c->d + qd, used);
                    } else {
                        memcpy(c->d + qd, c->s + pos, used);
                        if (c->mode == W_MAKE && hole_add(c, pos, used)) goto out;
                    }
                }
                pos += used;
            }
            qd += dcount;
        }
        if (pos != qend) { fail(c, "oodle: a quantum's chunks do not fill it"); goto out; }
        dpos = qdend;
    }
    if (pos != c->n) { fail(c, "oodle: %zu bytes after the stream", c->n - pos); goto out; }
    if (c->mode == W_BUILD && c->hi != c->nh) { fail(c, "oodle: the record's holes are not all in the stream"); goto out; }
    rc = 0;
out:
    pend_free(c);
    free(mem);
    free(ent);
    return rc;
}

/* ---- public ---------------------------------------------------------------------------------------------------- */

int ood_codec(const unsigned char *src, size_t n)
{
    if (n < 2 || (src[0] & 0xF) != 0xC || (src[0] & 0x30)) return -1;
    int cd = src[1] & 0x7F;
    return cd == OOD_KRAKEN || cd == OOD_MERMAID || cd == OOD_SELKIE || cd == OOD_LEVIATHAN || cd == OOD_LZNA ? cd : -1;
}

int ood_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, char *err, size_t errlen)
{
    octx c;
    memset(&c, 0, sizeof c);
    if (err && errlen) err[0] = 0;
    c.mode = W_DECODE; c.s = (unsigned char *)(uintptr_t)src; c.n = n; c.d = dst; c.dn = dn; c.err = err; c.errlen = errlen;
    int r = walk(&c);
    free(c.h); free(c.p); free(c.enc);
    return r;
}

static size_t put_varint(unsigned char *p, uint64_t v)
{
    size_t k = 0;
    while (v >= 0x80) { p[k++] = (unsigned char)(v | 0x80); v >>= 7; }
    p[k++] = (unsigned char)v;
    return k;
}

static int get_varint(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t r = 0;
    for (int sh = 0; sh < 64; sh += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        r |= (uint64_t)(b & 0x7f) << sh;
        if (!(b & 0x80)) { *v = r; return 0; }
    }
    return -1;
}

static void ctx_free(octx *c)
{
    free(c->h); free(c->p); free(c->enc);
    km_free(c->M);
    for (size_t i = 0; i < c->nb; ++i) free(c->b[i].own);
    free(c->b); free(c->cm); free(c->k2);
}

/* a record of layout 1 or 2 (2: the parse model when model is set) */
static int rec_make(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, int layout, int model,
                    unsigned char **rec, size_t *recn, ood_stats *st, char *err, size_t errlen)
{
    octx c;
    memset(&c, 0, sizeof c);
    if (err && errlen) err[0] = 0;
    *rec = NULL; *recn = 0;
    unsigned char *d = malloc(dn ? dn : 1);
    if (!d) return fail(&c, "oodle: out of memory");
    c.mode = W_MAKE; c.s = (unsigned char *)(uintptr_t)src; c.n = n; c.d = d; c.dn = dn; c.st = st; c.err = err; c.errlen = errlen;
    c.layout = layout;
    c.hdrs = layout >= 3;
    if (layout >= 2 && layout <= 4 && model) {
        c.M = km_new(dn, layout);
        c.k2 = malloc(14 * (size_t)CHUNK);
        c.model = c.M && c.k2;
    }
    int r = walk(&c);
    if (!r && memcmp(d, dec, dn)) r = fail(&c, "oodle: the stream does not decode to the given bytes");
    free(d);
    unsigned char *out = NULL;
    if (!r) {
        size_t kept = n, bodies = 0;
        for (size_t i = 0; i < c.nh; ++i) kept -= c.h[i].n;
        for (size_t i = 0; i < c.nb; ++i) bodies += c.b[i].n;
        size_t cap = 8 + 10 * 4 + c.nh * 20 + c.nb * 20 + kept + bodies;
        out = malloc(cap);
        if (!out) r = fail(&c, "oodle: out of memory");
        else {
            size_t k = 0;
            memcpy(out, RMAGICS[layout], 8); k = 8;
            k += put_varint(out + k, n);
            k += put_varint(out + k, dn);
            k += put_varint(out + k, c.nh);
            size_t prev = 0;
            for (size_t i = 0; i < c.nh; ++i) {
                k += put_varint(out + k, c.h[i].at - prev);
                k += put_varint(out + k, c.h[i].n);
                prev = c.h[i].at + c.h[i].n;
            }
            if (layout >= 2) {
                k += put_varint(out + k, c.nb);
                size_t po = 0;
                for (size_t i = 0; i < c.nb; ++i) { k += put_varint(out + k, c.b[i].ord - po); k += put_varint(out + k, c.b[i].n); po = c.b[i].ord + 1; }
            }
            prev = 0;
            for (size_t i = 0; i <= c.nh; ++i) {
                size_t to = i < c.nh ? c.h[i].at : n;
                memcpy(out + k, src + prev, to - prev); k += to - prev;
                if (i < c.nh) prev = c.h[i].at + c.h[i].n;
            }
            for (size_t i = 0; i < c.nb; ++i) { memcpy(out + k, c.b[i].p, c.b[i].n); k += c.b[i].n; }
            *rec = out; *recn = k;
        }
    }
    ctx_free(&c);
    if (r) { free(out); *rec = NULL; *recn = 0; return -1; }
    /* checked: the stream again from the record */
    unsigned char *chk = malloc(n ? n : 1);
    if (!chk) { free(out); *rec = NULL; return -1; }
    if (ood_build(*rec, *recn, dec, dn, chk, n, err, errlen) || memcmp(chk, src, n)) {
        if (err && errlen && !err[0]) snprintf(err, errlen, "oodle: the record does not make the stream again");
        free(chk); free(out); *rec = NULL; *recn = 0;
        return -1;
    }
    free(chk);
    return 0;
}

int ood_record(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
               ood_stats *st, char *err, size_t errlen)
{
    return rec_make(src, n, dec, dn, 1, 0, rec, recn, st, err, errlen);
}

int ood_record2(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
                ood_stats *st, char *err, size_t errlen)
{
    ood_stats s1;
    memset(&s1, 0, sizeof s1);
    if (rec_make(src, n, dec, dn, 2, 1, rec, recn, &s1, err, errlen) == 0) {
        if (st) {
            st->holes += s1.holes; st->hole_bytes += s1.hole_bytes; st->kept_lit += s1.kept_lit; st->huff_old += s1.huff_old;
            st->huff_new += s1.huff_new; st->chunks_lz += s1.chunks_lz; st->chunks_ent += s1.chunks_ent; st->chunks_raw += s1.chunks_raw;
            st->quanta_raw += s1.quanta_raw; st->quanta_fill += s1.quanta_fill; st->model_chunks += s1.model_chunks; st->body_bytes += s1.body_bytes;
            for (int i = 0; i < 8; ++i) st->arrays[i] += s1.arrays[i];
        }
        return 0;
    }
    /* the model's record does not check: layout 2 without bodies (the parse kept as it is) */
    return rec_make(src, n, dec, dn, 2, 0, rec, recn, st, err, errlen);
}

/* layouts 3 and 4: the model (shallow, full) and the predicted headers; a model record that does not check is
 * made again without bodies */
static int rec_layout(int layout, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
                      ood_stats *st, char *err, size_t errlen)
{
    ood_stats s1;
    memset(&s1, 0, sizeof s1);
    if (rec_make(src, n, dec, dn, layout, 1, rec, recn, &s1, err, errlen) == 0) {
        if (st) { st->holes += s1.holes; st->hole_bytes += s1.hole_bytes; st->model_chunks += s1.model_chunks; st->body_bytes += s1.body_bytes; st->hdr_holes += s1.hdr_holes; }
        return 0;
    }
    return rec_make(src, n, dec, dn, layout, 0, rec, recn, st, err, errlen);
}

int ood_record3(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
                ood_stats *st, char *err, size_t errlen) { return rec_layout(3, src, n, dec, dn, rec, recn, st, err, errlen); }
int ood_record4(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
                ood_stats *st, char *err, size_t errlen) { return rec_layout(4, src, n, dec, dn, rec, recn, st, err, errlen); }


/* a record's header: its sizes, layout, holes' count and where they begin */
static int parse_rec(const unsigned char *rec, size_t recn, uint64_t *n, uint64_t *dn, uint64_t *nh, size_t *hp, int *layout)
{
    if (!rec || recn < 8) return -1;
    if (!memcmp(rec, RMAGIC, 8)) *layout = 1;
    else if (!memcmp(rec, RMAGIC2, 8)) *layout = 2;
    else if (!memcmp(rec, RMAGIC3, 8)) *layout = 3;
    else if (!memcmp(rec, RMAGIC4, 8)) *layout = 4;
    else return -1;
    size_t i = 8;
    if (get_varint(rec, recn, &i, n) || get_varint(rec, recn, &i, dn) || get_varint(rec, recn, &i, nh)) return -1;
    if (*n > ((uint64_t)1 << 40) || *dn > OOD_MAX || *nh > *n) return -1;
    *hp = i;
    return 0;
}

int ood_record_sizes(const unsigned char *rec, size_t recn, uint64_t *n, uint64_t *dn)
{
    uint64_t nh;
    size_t hp;
    int layout;
    return parse_rec(rec, recn, n, dn, &nh, &hp, &layout);
}

int ood_build(const unsigned char *rec, size_t recn, const unsigned char *dec, size_t dn, unsigned char *dst, size_t cap,
              char *err, size_t errlen)
{
    octx c;
    memset(&c, 0, sizeof c);
    if (err && errlen) err[0] = 0;
    c.err = err; c.errlen = errlen;
    uint64_t n, rdn, nh;
    size_t i;
    int layout;
    if (parse_rec(rec, recn, &n, &rdn, &nh, &i, &layout)) return fail(&c, "oodle: not an OOD/1 to OOD/4 record");
    c.layout = layout;
    c.hdrs = layout >= 3;
    if (rdn != dn) return fail(&c, "oodle: the record is for %llu decoded bytes, not %zu", (unsigned long long)rdn, dn);
    if (n > cap) return fail(&c, "oodle: no room for the stream");
    c.h = malloc((nh ? nh : 1) * sizeof *c.h);
    if (!c.h) return fail(&c, "oodle: out of memory");
    c.nh = (size_t)nh;
    uint64_t prev = 0;
    for (size_t k = 0; k < c.nh; ++k) {
        uint64_t gap, len;
        if (get_varint(rec, recn, &i, &gap) || get_varint(rec, recn, &i, &len) || gap > n - prev || len > n - prev - gap || !len) {
            ctx_free(&c); return fail(&c, "oodle: the record's holes do not read");
        }
        c.h[k].at = (size_t)(prev + gap); c.h[k].n = (size_t)len;
        prev = prev + gap + len;
    }
    uint64_t total_b = 0;
    if (layout >= 2) {
        uint64_t nbd;
        if (get_varint(rec, recn, &i, &nbd) || nbd > recn) { ctx_free(&c); return fail(&c, "oodle: the record's bodies do not read"); }
        c.b = calloc(nbd ? (size_t)nbd : 1, sizeof *c.b);
        if (!c.b) { ctx_free(&c); return fail(&c, "oodle: out of memory"); }
        c.nb = (size_t)nbd;
        uint64_t po = 0;
        for (size_t k = 0; k < c.nb; ++k) {
            uint64_t g, len;
            if (get_varint(rec, recn, &i, &g) || get_varint(rec, recn, &i, &len) || g > ((uint64_t)1 << 40) || len > recn || len < 5) {
                ctx_free(&c); return fail(&c, "oodle: the record's bodies do not read");
            }
            c.b[k].ord = (size_t)(po + g); c.b[k].n = (size_t)len;
            po = po + g + 1;
            total_b += len;
        }
    }
    size_t at = 0;
    for (size_t k = 0; k <= c.nh; ++k) {
        size_t to = k < c.nh ? c.h[k].at : (size_t)n;
        if (to - at > recn - i) { ctx_free(&c); return fail(&c, "oodle: the record is cut short"); }
        memcpy(dst + at, rec + i, to - at); i += to - at;
        if (k < c.nh) { memset(dst + to, 0, c.h[k].n); at = to + c.h[k].n; }
    }
    if (total_b != recn - i) { ctx_free(&c); return fail(&c, "oodle: the record's bodies do not fill its end"); }
    for (size_t k = 0; k < c.nb; ++k) { c.b[k].p = rec + i; i += c.b[k].n; }
    c.mode = W_BUILD; c.s = dst; c.n = (size_t)n; c.d = (unsigned char *)(uintptr_t)dec; c.dn = dn;
    int r = walk(&c);
    if (!r && c.bi != c.nb) r = fail(&c, "oodle: the record's bodies are not all in the stream");
    ctx_free(&c);
    return r;
}

/* ---- FORMS (arc-oodle-e): streams whose every block is in a form the decoded bytes alone make, OOD/F records -------- */

static const unsigned char FORM_MAGIC[8] = { 'V', 'G', 'O', 'O', 'D', 'F', '1', 0 };
#define FORM_BLOCKS_MAX ((OOD_MAX / OOD_BLOCK) + 1)

static size_t form_put_var(unsigned char *p, uint64_t v)
{
    size_t k = 0;
    while (v >= 0x80) { p[k++] = (unsigned char)(v | 0x80); v >>= 7; }
    p[k++] = (unsigned char)v;
    return k;
}

static int form_get_var(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int sh = 0; sh < 64; sh += 7) {
        if (*i >= n) return -1;
        unsigned char b = p[(*i)++];
        *v |= (uint64_t)(b & 0x7F) << sh;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

/* the block header pair (b0, b1) of a Kraken block as the forms take it: low nibble 0xC, bits 4-5 clear, codec 6, no
 * checksums (bit 6 of b0, a stored block, and bit 7, a restart, are the form's own) */
static int form_hdr_ok(unsigned b0, unsigned b1) { return (b0 & 0xF) == 0xC && !(b0 & 0x30) && b1 == OOD_KRAKEN; }

int ood_form(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn)
{
    *rec = NULL;
    *recn = 0;
    if (dn == 0 || (uint64_t)dn > OOD_MAX) return -1;
    size_t nb = (dn + OOD_BLOCK - 1) / OOD_BLOCK;
    unsigned char *r = malloc(8 + 20 + 3 * nb);
    if (!r) return -1;
    memcpy(r, FORM_MAGIC, 8);
    size_t k = 8;
    k += form_put_var(r + k, n);
    k += form_put_var(r + k, dn);
    size_t pos = 0, dpos = 0;
    while (dpos < dn) {
        size_t bl = dn - dpos < OOD_BLOCK ? dn - dpos : OOD_BLOCK;
        if (n - pos < 2 || !form_hdr_ok(src[pos], src[pos + 1])) goto no;
        unsigned b0 = src[pos], b1 = src[pos + 1];
        pos += 2;
        int kind;
        if (b0 & 0x40) {
            /* a stored block: its decoded bytes as they are */
            if (n - pos < bl || memcmp(src + pos, dec + dpos, bl)) goto no;
            pos += bl;
            kind = OOD_FORM_STORED_BLOCK;
        } else {
            if (n - pos < 3) goto no;
            uint32_t v = (uint32_t)src[pos] << 16 | (uint32_t)src[pos + 1] << 8 | src[pos + 2];
            if (v == (1u << 18 | 0x3ffffu)) {
                /* one byte repeated */
                if (n - pos < 4) goto no;
                for (size_t i = 0; i < bl; ++i) if (dec[dpos + i] != src[pos + 3]) goto no;
                pos += 4;
                kind = OOD_FORM_FILL;
            } else if (v == (uint32_t)(bl - 1)) {
                /* a stored quantum (its size equals the block's decoded size, no flag bits) */
                if (n - pos - 3 < bl || memcmp(src + pos + 3, dec + dpos, bl)) goto no;
                pos += 3 + bl;
                kind = OOD_FORM_STORED_QUANTUM;
            } else goto no;
        }
        r[k++] = (unsigned char)b0;
        r[k++] = (unsigned char)b1;
        r[k++] = (unsigned char)kind;
        dpos += bl;
    }
    if (pos != n) goto no;
    *rec = r;
    *recn = k;
    return 0;
no:
    free(r);
    return -1;
}

/* the record's sizes and where its blocks begin; 0 or -1 */
static int form_parse(const unsigned char *rec, size_t recn, uint64_t *n, uint64_t *dn, size_t *at)
{
    size_t i = 8;
    if (recn < 8 || memcmp(rec, FORM_MAGIC, 8) || form_get_var(rec, recn, &i, n) || form_get_var(rec, recn, &i, dn)) return -1;
    if (*dn == 0 || *dn > OOD_MAX || *n > OOD_MAX + 3 * FORM_BLOCKS_MAX + 16) return -1;
    uint64_t nb = (*dn + OOD_BLOCK - 1) / OOD_BLOCK;
    if (recn - i != 3 * nb) return -1;
    /* the compressed size the forms give must be the one stated */
    uint64_t want = 0, left = *dn;
    for (uint64_t b = 0; b < nb; ++b) {
        const unsigned char *f = rec + i + 3 * b;
        uint64_t bl = left < OOD_BLOCK ? left : OOD_BLOCK;
        left -= bl;
        if (!form_hdr_ok(f[0], f[1])) return -1;
        if (f[2] == OOD_FORM_STORED_BLOCK) { if (!(f[0] & 0x40)) return -1; want += 2 + bl; }
        else if (f[2] == OOD_FORM_STORED_QUANTUM) { if (f[0] & 0x40) return -1; want += 5 + bl; }
        else if (f[2] == OOD_FORM_FILL) { if (f[0] & 0x40) return -1; want += 6; }
        else return -1;
    }
    if (want != *n) return -1;
    *at = i;
    return 0;
}

int ood_form_sizes(const unsigned char *rec, size_t recn, uint64_t *n, uint64_t *dn)
{
    size_t at;
    return form_parse(rec, recn, n, dn, &at);
}

int ood_form_build(const unsigned char *rec, size_t recn, const unsigned char *dec, size_t dn, unsigned char *dst, size_t cap,
                   char *err, size_t errlen)
{
    octx c;
    memset(&c, 0, sizeof c);
    c.err = err; c.errlen = errlen;
    if (err && errlen) err[0] = 0;
    uint64_t n, rdn;
    size_t at;
    if (form_parse(rec, recn, &n, &rdn, &at)) return fail(&c, "oodle: not an OOD/F record");
    if (rdn != dn) return fail(&c, "oodle: the record is for %llu decoded bytes, not %zu", (unsigned long long)rdn, dn);
    if (n > cap) return fail(&c, "oodle: no room for the stream");
    size_t pos = 0, dpos = 0;
    for (const unsigned char *f = rec + at; dpos < dn; f += 3) {
        size_t bl = dn - dpos < OOD_BLOCK ? dn - dpos : OOD_BLOCK;
        dst[pos++] = f[0];
        dst[pos++] = f[1];
        if (f[2] == OOD_FORM_STORED_BLOCK) { memcpy(dst + pos, dec + dpos, bl); pos += bl; }
        else if (f[2] == OOD_FORM_STORED_QUANTUM) {
            dst[pos++] = (unsigned char)((bl - 1) >> 16); dst[pos++] = (unsigned char)((bl - 1) >> 8); dst[pos++] = (unsigned char)(bl - 1);
            memcpy(dst + pos, dec + dpos, bl); pos += bl;
        } else {
            for (size_t i = 1; i < bl; ++i) if (dec[dpos + i] != dec[dpos]) return fail(&c, "oodle: a filled block's bytes are not one byte repeated");
            dst[pos++] = 0x07; dst[pos++] = 0xFF; dst[pos++] = 0xFF; dst[pos++] = dec[dpos];
        }
        dpos += bl;
    }
    return 0;
}
