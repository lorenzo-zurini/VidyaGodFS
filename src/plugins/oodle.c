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
enum { P_RAW = 1, P_HUFF = 2, P_RLE = 3, P_RLEF = 4 };

#define CHUNK 0x20000u

static const unsigned char RMAGIC[8] = { 'V', 'G', 'O', 'O', 'D', '1', 0, 0 };

typedef struct hole { size_t at, n; } hole;

/* a canonical Huffman code: per symbol its code (MSB-first) and length (0: absent) */
typedef struct hcode { uint16_t code[256]; uint8_t len[256]; } hcode;

typedef struct pend {          /* BUILD: a hole to fill once its symbols are known */
    int kind;                  /* P_RAW, P_HUFF, P_RLE */
    const unsigned char *sym;
    size_t nsym;
    size_t at, n;
    size_t ce;                 /* P_RLE: the end of its commands (they run from at + n up to it); P_RLEF: from at */
    unsigned char *front;      /* P_RLEF: where its data bytes go (n of them; owned) */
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
        if (lbw_put(&w[ORD3[i % 3]], rev(hc->code[s], L), L)) { free(buf); return -1; }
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
            if (k == (long)(pe - q) && memcmp(c->enc, c->s + q, pe - q) == 0) { if (hole_add(c, q, pe - q)) return -1; }
            else if (c->st) c->st->kept_lit++;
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
                if (!made && c->st) c->st->kept_lit++;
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
                if (c->st) c->st->kept_lit++;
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
    if ((u = arr(c, p, end, K->cmd, dcount, &ncmd, 0, 0)) < 0) return -1;
    p += (size_t)u;
    if (end - p < 3) return fail(c, "oodle: a Kraken chunk is cut short");
    if (c->s[p] & 0x80) return fail(c, "oodle: a Kraken chunk with scaled offsets (not read by this decoder)");
    if ((u = arr(c, p, end, K->offp, ncmd, &noff, 0, 0)) < 0) return -1;
    p += (size_t)u;
    if ((u = arr(c, p, end, K->lenp, dcount >> 2, &nlen, 0, 0)) < 0) return -1;
    p += (size_t)u;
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

int ood_record(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
               ood_stats *st, char *err, size_t errlen)
{
    octx c;
    memset(&c, 0, sizeof c);
    if (err && errlen) err[0] = 0;
    *rec = NULL; *recn = 0;
    unsigned char *d = malloc(dn ? dn : 1);
    if (!d) return fail(&c, "oodle: out of memory");
    c.mode = W_MAKE; c.s = (unsigned char *)(uintptr_t)src; c.n = n; c.d = d; c.dn = dn; c.st = st; c.err = err; c.errlen = errlen;
    int r = walk(&c);
    if (!r && memcmp(d, dec, dn)) r = fail(&c, "oodle: the stream does not decode to the given bytes");
    free(d);
    unsigned char *out = NULL;
    if (!r) {
        size_t kept = n;
        for (size_t i = 0; i < c.nh; ++i) kept -= c.h[i].n;
        size_t cap = 8 + 10 * 3 + c.nh * 20 + kept;
        out = malloc(cap);
        if (!out) r = fail(&c, "oodle: out of memory");
        else {
            size_t k = 0;
            memcpy(out, RMAGIC, 8); k = 8;
            k += put_varint(out + k, n);
            k += put_varint(out + k, dn);
            k += put_varint(out + k, c.nh);
            size_t prev = 0;
            for (size_t i = 0; i < c.nh; ++i) {
                k += put_varint(out + k, c.h[i].at - prev);
                k += put_varint(out + k, c.h[i].n);
                prev = c.h[i].at + c.h[i].n;
            }
            prev = 0;
            for (size_t i = 0; i <= c.nh; ++i) {
                size_t to = i < c.nh ? c.h[i].at : n;
                memcpy(out + k, src + prev, to - prev); k += to - prev;
                if (i < c.nh) prev = c.h[i].at + c.h[i].n;
            }
            *rec = out; *recn = k;
        }
    }
    free(c.h); free(c.p); free(c.enc);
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

static int parse_rec(const unsigned char *rec, size_t recn, uint64_t *n, uint64_t *dn, uint64_t *nh, size_t *hp)
{
    if (!rec || recn < 8 || memcmp(rec, RMAGIC, 8)) return -1;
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
    return parse_rec(rec, recn, n, dn, &nh, &hp);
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
    if (parse_rec(rec, recn, &n, &rdn, &nh, &i)) return fail(&c, "oodle: not an OOD/1 record");
    if (rdn != dn) return fail(&c, "oodle: the record is for %llu decoded bytes, not %zu", (unsigned long long)rdn, dn);
    if (n > cap) return fail(&c, "oodle: no room for the stream");
    c.h = malloc((nh ? nh : 1) * sizeof *c.h);
    if (!c.h) return fail(&c, "oodle: out of memory");
    c.nh = (size_t)nh;
    uint64_t prev = 0;
    for (size_t k = 0; k < c.nh; ++k) {
        uint64_t gap, len;
        if (get_varint(rec, recn, &i, &gap) || get_varint(rec, recn, &i, &len) || gap > n - prev || len > n - prev - gap || !len) {
            free(c.h); return fail(&c, "oodle: the record's holes do not read");
        }
        c.h[k].at = (size_t)(prev + gap); c.h[k].n = (size_t)len;
        prev = prev + gap + len;
    }
    size_t at = 0;
    for (size_t k = 0; k <= c.nh; ++k) {
        size_t to = k < c.nh ? c.h[k].at : (size_t)n;
        if (to - at > recn - i) { free(c.h); return fail(&c, "oodle: the record is cut short"); }
        memcpy(dst + at, rec + i, to - at); i += to - at;
        if (k < c.nh) { memset(dst + to, 0, c.h[k].n); at = to + c.h[k].n; }
    }
    if (i != recn) { free(c.h); return fail(&c, "oodle: bytes after the record"); }
    c.mode = W_BUILD; c.s = dst; c.n = (size_t)n; c.d = (unsigned char *)(uintptr_t)dec; c.dn = dn;
    int r = walk(&c);
    free(c.h); free(c.p); free(c.enc);
    return r;
}
