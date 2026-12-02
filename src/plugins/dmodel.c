/* dmodel.c - the model unit: any deflate stream again from its content and a small correction (dmodel.h says what the
 * unit holds and why).
 *
 * One routine runs the model both ways: run_block and tok_step take an actual block (making a record: each decision is
 * coded) or none (making the stream again: each decision is decoded, and the block is sent). Every decision goes
 * through rc_bit, rc_direct, rc_tree or rc_gamma, which code the value they are given or return the one they decode, so
 * the two directions cannot drift apart: the encoder is the decoder run on the record.
 */
#include "dmodel.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

#define WSIZE 32768u
#define RING 65536u
#define RMASK 65535u
#define MAXM 258u
#define RANK_MAX 8192u               /* chain steps a distance's rank may take (past them: the distance whole) */
#define AHEAD 600u                   /* content a token's step reads past its position, at most */
#define EST_BYTES (32u << 10)        /* the content an estimate of the parameters runs over */
#define EST_BIG (256u << 10)         /* the content a cheaper choice is confirmed over */
#define EST_EVALS 32                 /* parameter sets an estimate tries, at most */
#define EST_SMALL 2048u              /* below this much content no estimate is made */

static const uint16_t LBASE[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t LEXT[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t DBASE[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
                                    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t DEXT[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11,
                                  12, 12, 13, 13 };
static const uint8_t CLORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

static int ilog2(uint32_t v) { int n = 0; while (v >>= 1) n++; return n; }

/* a match length's code (0..28, the symbol less 257) and a distance's (0..29) */
static int lcode(uint32_t L)
{
    if (L == 258) return 28;
    uint32_t v = L - 3;
    if (v < 8) return (int)v;
    int n = ilog2(v);
    return 4 * (n - 1) + (int)((v >> (n - 2)) & 3);
}
static int dcode(uint32_t D)
{
    uint32_t v = D - 1;
    if (v < 4) return (int)v;
    int n = ilog2(v);
    return 2 * n + (int)((v >> (n - 1)) & 1);
}

static size_t put_v(unsigned char *p, uint64_t v)
{
    size_t n = 0;
    do { p[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) p[n] |= 0x80; n++; } while (v);
    return n;
}

/* ---- bits out ------------------------------------------------------------------------------------------------------ */

typedef struct bout {
    unsigned char *p;
    size_t n, cap;
    uint64_t acc;
    int nacc;                  /* below 8 between calls */
    uint64_t bits;             /* the stream's bit position (the bits of p and acc end there) */
    int err;
} bout;

static int bo_reserve(bout *o, size_t more)
{
    if (o->n + more <= o->cap) return 0;
    size_t cap = o->cap ? o->cap : 4096;
    while (cap < o->n + more) cap *= 2;
    unsigned char *q = realloc(o->p, cap);
    if (!q) { o->err = 1; return -1; }
    o->p = q;
    o->cap = cap;
    return 0;
}

/* (room reserved before) */
static inline void bo_put(bout *o, uint32_t v, int k)
{
    o->acc |= (uint64_t)v << o->nacc;
    o->nacc += k;
    o->bits += (uint64_t)k;
    while (o->nacc >= 8) {
        o->p[o->n++] = (unsigned char)o->acc;
        o->acc >>= 8;
        o->nacc -= 8;
    }
}

/* ---- the range coder ----------------------------------------------------------------------------------------------- */

/* the probability that a bit is 0, in 1/65536, as two estimates (one quick, one slow) averaged */
typedef struct prob { uint16_t a, b; } prob;

static inline unsigned pget(const prob *p) { return ((unsigned)p->a + p->b) >> 1; }
static inline void pupd(prob *p, int bit)
{
    if (bit) { p->a = (uint16_t)(p->a - (p->a >> 4)); p->b = (uint16_t)(p->b - (p->b >> 7)); }
    else { p->a = (uint16_t)(p->a + ((65536u - p->a) >> 4)); p->b = (uint16_t)(p->b + ((65536u - p->b) >> 7)); }
}
static void pinit(prob *p, size_t n, unsigned v) { for (size_t i = 0; i < n; i++) p[i].a = p[i].b = (uint16_t)v; }

typedef struct rcoder {
    int dec;
    uint32_t range;
    /* encoding (LZMA's carry-less coder) */
    uint64_t low;
    uint64_t csz;
    unsigned char cache;
    unsigned char *o;
    size_t on, ocap;
    int oom;
    /* decoding */
    const unsigned char *i;
    size_t in, ipos;
    uint32_t code;
} rcoder;

static void rc_out(rcoder *c, unsigned char b)
{
    if (c->on == c->ocap) {
        size_t cap = c->ocap ? c->ocap * 2 : 4096;
        unsigned char *q = realloc(c->o, cap);
        if (!q) { c->oom = 1; return; }
        c->o = q;
        c->ocap = cap;
    }
    c->o[c->on++] = b;
}

static void rc_shift(rcoder *c)
{
    if ((uint32_t)c->low < 0xFF000000u || (c->low >> 32) != 0) {
        unsigned char t = c->cache;
        do { rc_out(c, (unsigned char)(t + (unsigned char)(c->low >> 32))); t = 0xFF; } while (--c->csz);
        c->cache = (unsigned char)((uint32_t)c->low >> 24);
    }
    c->csz++;
    c->low = (uint64_t)((uint32_t)c->low << 8);
}

/* encoding into c->o from its start (the buffer is kept) */
static void rc_enc_init(rcoder *c)
{
    c->dec = 0;
    c->range = 0xFFFFFFFFu;
    c->low = 0;
    c->csz = 1;
    c->cache = 0;
    c->on = 0;
    c->oom = 0;
}

static void rc_enc_flush(rcoder *c) { for (int i = 0; i < 5; i++) rc_shift(c); }

static inline uint32_t rc_in(rcoder *c) { return c->ipos < c->in ? c->i[c->ipos++] : (c->ipos++, 0u); }

static void rc_dec_init(rcoder *c, const unsigned char *p, size_t n)
{
    c->dec = 1;
    c->i = p;
    c->in = n;
    c->ipos = 0;
    c->code = 0;
    c->range = 0xFFFFFFFFu;
    for (int k = 0; k < 5; k++) c->code = (c->code << 8) | rc_in(c);
}

static inline int rc_bit(rcoder *c, prob *p, int bit)
{
    uint32_t bound = (c->range >> 16) * pget(p);
    if (c->dec) {
        if (c->code < bound) { c->range = bound; bit = 0; }
        else { c->code -= bound; c->range -= bound; bit = 1; }
        pupd(p, bit);
        while (c->range < (1u << 24)) { c->range <<= 8; c->code = (c->code << 8) | rc_in(c); }
    } else {
        bit = bit != 0;
        if (!bit) c->range = bound;
        else { c->low += bound; c->range -= bound; }
        pupd(p, bit);
        while (c->range < (1u << 24)) { c->range <<= 8; rc_shift(c); }
    }
    return bit;
}

/* k bits with no model, the highest first */
static uint32_t rc_direct(rcoder *c, uint32_t v, int k)
{
    uint32_t r = 0;
    for (int i = k - 1; i >= 0; --i) {
        c->range >>= 1;
        int b;
        if (c->dec) { b = c->code >= c->range; if (b) c->code -= c->range; }
        else { b = (int)((v >> i) & 1); if (b) c->low += c->range; }
        r = r << 1 | (uint32_t)b;
        while (c->range < (1u << 24)) {
            c->range <<= 8;
            if (c->dec) c->code = (c->code << 8) | rc_in(c); else rc_shift(c);
        }
    }
    return r;
}

/* a k-bit value through a tree of 2^k probabilities */
static uint32_t rc_tree(rcoder *c, prob *t, int k, uint32_t v)
{
    uint32_t m = 1;
    for (int i = k - 1; i >= 0; --i) m = m << 1 | (uint32_t)rc_bit(c, &t[m], (int)((v >> i) & 1));
    return m - (1u << k);
}

/* A value below 2^23: its bit count less one in unary, then its bits below the top one (the first two modelled). */
typedef struct gam { prob u[24]; prob m[24][3]; } gam;

static uint32_t rc_gamma(rcoder *c, gam *g, uint32_t v)
{
    uint32_t x = v + 1;
    int n = c->dec ? 0 : ilog2(x), k = 0;
    while (k < 23 && rc_bit(c, &g->u[k], k < n)) k++;
    n = k;
    uint32_t r = 1;
    for (int i = n - 1; i >= 0; --i) {
        int want = (int)((x >> i) & 1), at = n - 1 - i, b;
        if (at == 0) b = rc_bit(c, &g->m[n][0], want);
        else if (at == 1) b = rc_bit(c, &g->m[n][1 + (r & 1)], want);
        else b = (int)rc_direct(c, (uint32_t)want, 1);
        r = r << 1 | (uint32_t)b;
    }
    return r - 1;
}

/* ---- Huffman codes ----------------------------------------------------------------------------------------------- */

typedef struct hcode { uint16_t code[288]; uint8_t len[288]; } hcode;

static uint32_t reverse(uint32_t c, int n)
{
    uint32_t r = 0;
    for (int i = 0; i < n; ++i) { r = (r << 1) | (c & 1); c >>= 1; }
    return r;
}

/* canonical codes (bit-reversed, lowest bit sent first) from lengths; over-subscribed lengths are refused */
static int hc_build(hcode *h, const uint8_t *lens, int n)
{
    uint16_t count[16] = { 0 };
    for (int i = 0; i < n; ++i) { if (lens[i] > 15) return -1; count[lens[i]]++; }
    count[0] = 0;
    int left = 1;
    for (int l = 1; l <= 15; ++l) { left <<= 1; left -= count[l]; if (left < 0) return -1; }
    uint32_t next[16], code = 0;
    next[0] = 0;
    for (int l = 1; l <= 15; ++l) { code = (code + count[l - 1]) << 1; next[l] = code; }
    memset(h->len, 0, sizeof h->len);
    for (int i = 0; i < n; ++i) {
        h->len[i] = lens[i];
        h->code[i] = lens[i] ? (uint16_t)reverse(next[lens[i]]++, lens[i]) : 0;
    }
    return 0;
}

#define FASTBITS 10
typedef struct hdec {
    uint16_t fast[1 << FASTBITS];
    uint16_t count[16];
    uint16_t sym[288];
} hdec;

static int hd_build(hdec *h, const uint8_t *lens, int n)
{
    hcode c;
    if (hc_build(&c, lens, n)) return -1;
    memset(h->count, 0, sizeof h->count);
    memset(h->fast, 0, sizeof h->fast);
    for (int i = 0; i < n; ++i) h->count[lens[i]]++;
    h->count[0] = 0;
    uint16_t offs[16];
    offs[1] = 0;
    for (int l = 1; l < 15; ++l) offs[l + 1] = (uint16_t)(offs[l] + h->count[l]);
    for (int i = 0; i < n; ++i)
        if (lens[i]) h->sym[offs[lens[i]]++] = (uint16_t)i;
    for (int i = 0; i < n; ++i)
        if (lens[i] && lens[i] <= FASTBITS)
            for (uint32_t j = c.code[i]; j < (1u << FASTBITS); j += 1u << lens[i]) h->fast[j] = (uint16_t)(i << 4 | lens[i]);
    return 0;
}

static int hd_decode(const hdec *h, uint64_t bits, int *len)
{
    uint16_t e = h->fast[bits & ((1u << FASTBITS) - 1)];
    if (e) { *len = e & 15; return e >> 4; }
    int code = 0, first = 0, index = 0;
    for (int l = 1; l <= 15; ++l) {
        code |= (int)((bits >> (l - 1)) & 1);
        int count = h->count[l];
        if (code < first + count) { *len = l; return h->sym[index + (code - first)]; }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

/* ---- zlib's trees (trees.c's build_tree, gen_bitlen, scan_tree, send_tree, build_bl_tree, send_all_trees) ---------- */

#define HEAP_SIZE 573

/* the code lengths zlib gives the frequencies f[0, elems) at most maxlen bits long */
static void zl_build(const uint32_t *f, int elems, int maxlen, uint8_t *out)
{
    uint32_t freq[HEAP_SIZE];
    uint16_t dad[HEAP_SIZE], len[HEAP_SIZE];
    uint8_t depth[HEAP_SIZE];
    int heap[HEAP_SIZE + 1], heap_len = 0, heap_max = HEAP_SIZE, max_code = -1, n, m;
    uint16_t bl_count[16];
    memset(len, 0, sizeof len);
    memset(dad, 0, sizeof dad);
    for (n = 0; n < elems; n++) {
        freq[n] = f[n];
        if (f[n]) { heap[++heap_len] = max_code = n; depth[n] = 0; }
    }
    while (heap_len < 2) {
        int node = heap[++heap_len] = (max_code < 2 ? ++max_code : 0);
        freq[node] = 1;
        depth[node] = 0;
    }
#define SMALLER(a, b) (freq[a] < freq[b] || (freq[a] == freq[b] && depth[a] <= depth[b]))
#define DOWNHEAP(k0)                                                                                \
    do {                                                                                            \
        int k_ = (k0), v_ = heap[k_], j_ = k_ << 1;                                                 \
        while (j_ <= heap_len) {                                                                    \
            if (j_ < heap_len && SMALLER(heap[j_ + 1], heap[j_])) j_++;                             \
            if (SMALLER(v_, heap[j_])) break;                                                       \
            heap[k_] = heap[j_]; k_ = j_; j_ <<= 1;                                                 \
        }                                                                                           \
        heap[k_] = v_;                                                                              \
    } while (0)
    for (n = heap_len / 2; n >= 1; n--) DOWNHEAP(n);
    int node = elems;
    do {
        n = heap[1];
        heap[1] = heap[heap_len--];
        DOWNHEAP(1);
        m = heap[1];
        heap[--heap_max] = n;
        heap[--heap_max] = m;
        freq[node] = freq[n] + freq[m];
        depth[node] = (uint8_t)((depth[n] >= depth[m] ? depth[n] : depth[m]) + 1);
        dad[n] = dad[m] = (uint16_t)node;
        heap[1] = node++;
        DOWNHEAP(1);
    } while (heap_len >= 2);
    heap[--heap_max] = heap[1];
#undef DOWNHEAP
#undef SMALLER
    /* gen_bitlen */
    memset(bl_count, 0, sizeof bl_count);
    len[heap[heap_max]] = 0;
    int overflow = 0, h, bits;
    for (h = heap_max + 1; h < HEAP_SIZE; h++) {
        n = heap[h];
        bits = len[dad[n]] + 1;
        if (bits > maxlen) { bits = maxlen; overflow++; }
        len[n] = (uint16_t)bits;
        if (n > max_code) continue;
        bl_count[bits]++;
    }
    if (overflow) {
        do {
            bits = maxlen - 1;
            while (bl_count[bits] == 0) bits--;
            bl_count[bits]--;
            bl_count[bits + 1] = (uint16_t)(bl_count[bits + 1] + 2);
            bl_count[maxlen]--;
            overflow -= 2;
        } while (overflow > 0);
        for (bits = maxlen; bits != 0; bits--) {
            n = bl_count[bits];
            while (n != 0) {
                m = heap[--h];
                if (m > max_code) continue;
                len[m] = (uint16_t)bits;
                n--;
            }
        }
    }
    for (n = 0; n < elems; n++) out[n] = (uint8_t)(n <= max_code && freq[n] && n < elems ? len[n] : 0);
}

/* scan_tree's counts of the code-length symbols for lengths l[0, n) (n = max_code + 1) */
static void zl_scan(const uint8_t *l, int n, uint32_t *blf)
{
    int prevlen = -1, nextlen = l[0], count = 0, max_count = 7, min_count = 4;
    if (nextlen == 0) { max_count = 138; min_count = 3; }
    for (int i = 0; i < n; i++) {
        int curlen = nextlen;
        nextlen = i + 1 < n ? l[i + 1] : 0xffff;
        if (++count < max_count && curlen == nextlen) continue;
        else if (count < min_count) blf[curlen] += (uint32_t)count;
        else if (curlen != 0) { if (curlen != prevlen) blf[curlen]++; blf[16]++; }
        else if (count <= 10) blf[17]++;
        else blf[18]++;
        count = 0;
        prevlen = curlen;
        if (nextlen == 0) { max_count = 138; min_count = 3; }
        else if (curlen == nextlen) { max_count = 6; min_count = 3; }
        else { max_count = 7; min_count = 4; }
    }
}

static void zl_send(bout *o, const uint8_t *l, int n, const hcode *bl)
{
    int prevlen = -1, nextlen = l[0], count = 0, max_count = 7, min_count = 4;
    if (nextlen == 0) { max_count = 138; min_count = 3; }
    for (int i = 0; i < n; i++) {
        int curlen = nextlen;
        nextlen = i + 1 < n ? l[i + 1] : 0xffff;
        if (++count < max_count && curlen == nextlen) continue;
        else if (count < min_count) { do { bo_put(o, bl->code[curlen], bl->len[curlen]); } while (--count != 0); }
        else if (curlen != 0) {
            if (curlen != prevlen) { bo_put(o, bl->code[curlen], bl->len[curlen]); count--; }
            bo_put(o, bl->code[16], bl->len[16]);
            bo_put(o, (uint32_t)(count - 3), 2);
        } else if (count <= 10) { bo_put(o, bl->code[17], bl->len[17]); bo_put(o, (uint32_t)(count - 3), 3); }
        else { bo_put(o, bl->code[18], bl->len[18]); bo_put(o, (uint32_t)(count - 11), 7); }
        count = 0;
        prevlen = curlen;
        if (nextlen == 0) { max_count = 138; min_count = 3; }
        else if (curlen == nextlen) { max_count = 6; min_count = 3; }
        else { max_count = 7; min_count = 4; }
    }
}

/* A dynamic header as zlib sends it for the lengths l (286 literal/length codes, then 30 distance codes): the codes
 * counted up to the last one used, the code-length code zlib builds for them. (o has room for 1024 bytes.) */
static void zl_header(const uint8_t *l, bout *o)
{
    int lcodes = 286, dcodes = 30;
    while (lcodes > 257 && !l[lcodes - 1]) lcodes--;
    while (dcodes > 1 && !l[286 + dcodes - 1]) dcodes--;
    uint32_t blf[19] = { 0 };
    zl_scan(l, lcodes, blf);
    zl_scan(l + 286, dcodes, blf);
    uint8_t bll[19];
    zl_build(blf, 19, 7, bll);
    int maxb;
    for (maxb = 18; maxb >= 3; maxb--) if (bll[CLORDER[maxb]]) break;
    if (maxb < 3) maxb = 3;
    hcode bl;
    hc_build(&bl, bll, 19);
    bo_put(o, (uint32_t)(lcodes - 257), 5);
    bo_put(o, (uint32_t)(dcodes - 1), 5);
    bo_put(o, (uint32_t)(maxb + 1 - 4), 4);
    for (int r = 0; r <= maxb; r++) bo_put(o, bll[CLORDER[r]], 3);
    zl_send(o, l, lcodes, &bl);
    zl_send(o, l + 286, dcodes, &bl);
}

/* ---- the stream, parsed ------------------------------------------------------------------------------------------ */

/* a token: a literal's byte, or 1 << 31 | (sent as code 284 + 31) << 30 | length << 16 | distance - 1 */
#define TOK_MATCH 0x80000000u
#define TOK_ALT 0x40000000u

typedef struct pblock {
    int final, type;
    uint32_t pad, padn, len;          /* a stored block's padding (padn bits) and LEN */
    uint32_t *tok;
    size_t ntok, tcap;
    uint64_t c0, c1;                  /* its content positions */
    uint64_t ob0;                     /* where it starts in the stream (bits) */
    int zser;                         /* a dynamic header zlib's zl_header makes from its lengths */
    int hlit, hdist, hclen;
    uint8_t cll[19];
    uint16_t cls[320];                /* the code-length symbols, each sym | extra << 5 */
    int ncls;
    uint8_t lens[316];
    uint32_t epad, epadn;             /* the last block: the padding after it */
} pblock;

typedef struct parser {
    const unsigned char *s;
    size_t sn;
    uint64_t pos;                     /* bits */
    unsigned char *C;                 /* the history, then the content */
    uint64_t cn, ccap, cmax;
    int done;
    hdec lit, dist, cl, flit, fdist;
    const char *why;
} parser;

static inline uint64_t pk(const parser *P)
{
    uint64_t b = P->pos >> 3, v = 0;
    if (b + 8 <= P->sn) {
        const unsigned char *q = P->s + b;
        v = (uint64_t)q[0] | (uint64_t)q[1] << 8 | (uint64_t)q[2] << 16 | (uint64_t)q[3] << 24 | (uint64_t)q[4] << 32 |
            (uint64_t)q[5] << 40 | (uint64_t)q[6] << 48 | (uint64_t)q[7] << 56;
    } else {
        for (int i = 0; i < 8; i++) if (b + (uint64_t)i < P->sn) v |= (uint64_t)P->s[b + (uint64_t)i] << (8 * i);
    }
    return v >> (P->pos & 7);
}

static inline int p_need(parser *P, int k) { if (P->pos + (uint64_t)k > (uint64_t)P->sn * 8) { P->why = "the stream ends early"; return -1; } return 0; }

static inline uint32_t p_get(parser *P, int k)
{
    if (!k) return 0;
    uint32_t v = (uint32_t)(pk(P) & ((1ull << k) - 1));
    P->pos += (uint64_t)k;
    return v;
}

static int p_sym(parser *P, const hdec *h)
{
    int len = 0, s = hd_decode(h, pk(P), &len);
    if (s < 0) { P->why = "a code its tables do not have"; return -1; }
    if (p_need(P, len)) return -1;
    P->pos += (uint64_t)len;
    return s;
}

static int p_out(parser *P, unsigned char b)
{
    if (P->cn == P->ccap) {
        if (P->cn >= P->cmax) { P->why = "it inflates past what a model unit holds"; return -1; }
        uint64_t cap = P->ccap * 2;
        if (cap > P->cmax) cap = P->cmax;
        unsigned char *q = realloc(P->C, (size_t)cap);
        if (!q) { P->why = "out of memory"; return -2; }
        P->C = q;
        P->ccap = cap;
    }
    P->C[P->cn++] = b;
    return 0;
}

static int tok_push(pblock *B, uint32_t t)
{
    if (B->ntok == B->tcap) {
        if (B->ntok >= VGM_BLOCK_MAX) return -1;
        size_t cap = B->tcap ? B->tcap * 2 : 4096;
        uint32_t *q = realloc(B->tok, cap * sizeof *q);
        if (!q) return -2;
        B->tok = q;
        B->tcap = cap;
    }
    B->tok[B->ntok++] = t;
    return 0;
}

/* whether the stream's bits [at, at + o->bits) are o's */
static int bits_equal(const parser *P, uint64_t at, const bout *o)
{
    parser Q = *P;
    Q.pos = at;
    for (size_t i = 0; i < o->n; i++) if (p_get(&Q, 8) != o->p[i]) return 0;
    if (o->nacc && p_get(&Q, o->nacc) != (uint32_t)(o->acc & ((1u << o->nacc) - 1))) return 0;
    return 1;
}

/* The next block. 0, -1 (not deflate, or past a limit: P->why), -2 (out of memory). */
static int parse_block(parser *P, pblock *B)
{
    B->ntok = 0;
    B->ob0 = P->pos;
    B->c0 = P->cn;
    B->epad = B->epadn = 0;
    if (p_need(P, 3)) return -1;
    B->final = (int)p_get(P, 1);
    B->type = (int)p_get(P, 2);
    if (B->type == 0) {
        B->padn = (uint32_t)((8 - (P->pos & 7)) & 7);
        if (p_need(P, (int)B->padn + 32)) return -1;
        B->pad = p_get(P, (int)B->padn);
        B->len = p_get(P, 16);
        uint32_t nlen = p_get(P, 16);
        if (nlen != (~B->len & 0xffff)) { P->why = "a stored block's NLEN is not its LEN's complement"; return -1; }
        if (p_need(P, (int)0) || P->pos / 8 + B->len > P->sn) { P->why = "the stream ends early"; return -1; }
        for (uint32_t i = 0; i < B->len; i++) { int r = p_out(P, P->s[P->pos / 8 + i]); if (r) return r; }
        P->pos += 8ull * B->len;
    } else if (B->type == 3) {
        P->why = "block type 3";
        return -1;
    } else {
        const hdec *L = &P->flit, *D = &P->fdist;
        if (B->type == 2) {
            uint64_t h0 = P->pos;
            if (p_need(P, 14)) return -1;
            B->hlit = (int)p_get(P, 5) + 257;
            B->hdist = (int)p_get(P, 5) + 1;
            B->hclen = (int)p_get(P, 4) + 4;
            if (B->hlit > 286 || B->hdist > 30) { P->why = "a dynamic block counts more codes than deflate has"; return -1; }
            if (p_need(P, 3 * B->hclen)) return -1;
            uint8_t cl[19] = { 0 };
            memset(B->cll, 0, sizeof B->cll);
            for (int i = 0; i < B->hclen; i++) cl[CLORDER[i]] = B->cll[i] = (uint8_t)p_get(P, 3);
            if (hd_build(&P->cl, cl, 19)) { P->why = "an over-subscribed code-length code"; return -1; }
            uint8_t l[320];
            int i = 0, total = B->hlit + B->hdist;
            B->ncls = 0;
            while (i < total) {
                int s = p_sym(P, &P->cl);
                if (s < 0) return -1;
                if (s < 16) { B->cls[B->ncls++] = (uint16_t)s; l[i++] = (uint8_t)s; continue; }
                int eb = s == 16 ? 2 : s == 17 ? 3 : 7, base = s == 18 ? 11 : 3;
                if (p_need(P, eb)) return -1;
                uint32_t e = p_get(P, eb);
                int rep = base + (int)e, v = 0;
                if (s == 16) { if (!i) { P->why = "a repeat before the first length"; return -1; } v = l[i - 1]; }
                if (i + rep > total) { P->why = "code lengths run past their codes"; return -1; }
                B->cls[B->ncls++] = (uint16_t)(s | (int)e << 5);
                while (rep--) l[i++] = (uint8_t)v;
            }
            memset(B->lens, 0, sizeof B->lens);
            memcpy(B->lens, l, (size_t)B->hlit);
            memcpy(B->lens + 286, l + B->hlit, (size_t)B->hdist);
            if (!B->lens[256]) { P->why = "no end-of-block code"; return -1; }
            if (hd_build(&P->lit, B->lens, 286) || hd_build(&P->dist, B->lens + 286, 30)) {
                P->why = "an over-subscribed code"; return -1;
            }
            /* is it the header zlib sends for its lengths? */
            unsigned char hb[1024];
            bout o = { hb, 0, sizeof hb, 0, 0, 0, 0 };
            zl_header(B->lens, &o);
            B->zser = o.bits == P->pos - h0 && bits_equal(P, h0, &o);
            L = &P->lit;
            D = &P->dist;
        }
        for (;;) {
            int s = p_sym(P, L);
            if (s < 0) return -1;
            if (s < 256) {
                int r = tok_push(B, (uint32_t)s);
                if (r == -1) { P->why = "a block with more symbols than a model unit holds"; return -1; }
                if (r) return r;
                r = p_out(P, (unsigned char)s);
                if (r) return r;
                continue;
            }
            if (s == 256) break;
            if (s > 285) { P->why = "length code 286 or 287"; return -1; }
            int eb = LEXT[s - 257];
            if (p_need(P, eb)) return -1;
            uint32_t e = p_get(P, eb), len = LBASE[s - 257] + e;
            int alt = s == 284 && e == 31;
            int ds = p_sym(P, D);
            if (ds < 0) return -1;
            if (ds > 29) { P->why = "distance code 30 or 31"; return -1; }
            if (p_need(P, DEXT[ds])) return -1;
            uint32_t dist = DBASE[ds] + p_get(P, DEXT[ds]);
            if (dist > P->cn) { P->why = "a distance before the stream's history"; return -1; }
            int r = tok_push(B, TOK_MATCH | (alt ? TOK_ALT : 0) | len << 16 | (dist - 1));
            if (r == -1) { P->why = "a block with more symbols than a model unit holds"; return -1; }
            if (r) return r;
            for (uint32_t k = 0; k < len; k++) { r = p_out(P, P->C[P->cn - dist]); if (r) return r; }
        }
    }
    B->c1 = P->cn;
    if (B->final) {
        B->epadn = (uint32_t)((8 - (P->pos & 7)) & 7);
        if (p_need(P, (int)B->epadn)) return -1;
        B->epad = p_get(P, (int)B->epadn);
        P->done = 1;
    }
    return 0;
}

static void parser_restart(parser *P, uint64_t H)
{
    P->pos = 0;
    P->cn = H;
    P->done = 0;
    P->why = NULL;
}

/* ---- the model ----------------------------------------------------------------------------------------------------- */

typedef struct ctxs {
    prob ism[6][3][2];               /* match or literal: the predicted length's class, the lookahead, the token before */
    prob lne[6][3], lgt[6][3];       /* the length: not the predicted one; longer than it */
    prob dne[6][3];                  /* the predicted length's distance: not the predicted one */
    gam gless, gmore, graw;
    prob alt;
    prob resc[2];                    /* a distance the chain does not give, by whether the length was predicted */
    gam grank[2];
    prob dtree[64];
    prob type[3][4], fin[2], pad, epad, slen, csame, cend;
    gam gcnt;
    prob hnz, hnb, hlen[16][16], clt[32];
} ctxs;

typedef struct model {
    vgm_params P;
    unsigned hshift, hmask;
    uint32_t *head;                  /* 1 << 16: each hash's latest position + 1 */
    uint32_t *prev;                  /* RING: position & RMASK -> the position before it with its hash, + 1 */
    uint32_t *head2, *prev2;         /* the same over KEY2 bytes (the ranks of matches that long or longer) */
    const unsigned char *wb;         /* the content window: position p is wb[p - wbase] */
    uint64_t wbase, wlen;
    uint64_t end;                    /* the content's end (positions count from the history's start) */
    uint64_t ins, pos;
    int cvalid;
    uint64_t cpos;
    uint32_t clen, cdist;
    int prevm;
    int last_type;
    uint32_t last_cnt;
    ctxs X;
    int (*fill)(void *u, struct model *m, uint64_t lo, uint64_t hi);
    void *fu;
    uint64_t work;                   /* chain steps taken (the estimate weighs parameters by it) */
    uint64_t nhdr, nhdr_pred;        /* dynamic headers coded, and those zlib's trees predicted whole */
    const char *why;
} model;

#define BY(m, p) ((m)->wb[(p) - (m)->wbase])

#ifdef VGM_STATS
uint64_t vgm_st[16];
#define ST(i) (vgm_st[i]++)
#else
#define ST(i) ((void)0)
#endif

static void ctx_init(ctxs *X)
{
    pinit((prob *)X, sizeof *X / sizeof(prob), 32768);
    /* priors: predictions mostly hold */
    pinit(&X->lne[0][0], sizeof X->lne / sizeof(prob), 56000);
    pinit(&X->resc[0], 2, 61000);
    pinit(&X->dne[0][0], sizeof X->dne / sizeof(prob), 56000);
    for (int i = 0; i < 2; i++) pinit(&X->grank[i].u[0], 1, 58000);
    pinit(&X->pad, 1, 62000);
    pinit(&X->epad, 1, 62000);
    pinit(&X->hnz, 1, 48000);
    pinit(&X->hnb, 1, 48000);
}

static void model_params(model *m, const vgm_params *P)
{
    m->P = *P;
    m->hshift = (P->hash_bits + 2u) / 3u;
    m->hmask = (1u << P->hash_bits) - 1u;
}

static inline uint32_t mhash(const model *m, uint64_t p)
{
    return (((uint32_t)BY(m, p) << (2 * m->hshift)) ^ ((uint32_t)BY(m, p + 1) << m->hshift) ^ BY(m, p + 2)) & m->hmask;
}

#define KEY2 6u

static inline uint32_t mhash2(const model *m, uint64_t p)
{
    const unsigned char *q = &BY(m, p);
    uint64_t x = (uint64_t)q[0] | (uint64_t)q[1] << 8 | (uint64_t)q[2] << 16 | (uint64_t)q[3] << 24 | (uint64_t)q[4] << 32 |
                 (uint64_t)q[5] << 40;
    return (uint32_t)((x * 0x9E3779B97F4A7C15ull) >> 49);
}

/* p in the second chains (when its KEY2 bytes are all there) */
static inline void m_insert2(model *m, uint64_t p)
{
    if (p + KEY2 > m->end) return;
    uint32_t h = mhash2(m, p);
    m->prev2[p & RMASK] = m->head2[h];
    m->head2[h] = (uint32_t)p + 1;
}

static inline void m_insert(model *m, uint64_t p)
{
    uint32_t h = mhash(m, p);
    m->prev[p & RMASK] = m->head[h];
    m->head[h] = (uint32_t)p + 1;
    m_insert2(m, p);
}

static inline void ins_to(model *m, uint64_t x)
{
    for (; m->ins <= x; m->ins++)
        if (m->ins + 2 < m->end) m_insert(m, m->ins);
}

/* the first candidate at p (its position + 1, 0: none), p hashed when it is next */
static inline uint32_t first_cand(model *m, uint64_t p)
{
    if (p > m->ins) m->ins = p;
    if (p + 2 >= m->end) { if (p == m->ins) m->ins++; return 0; }
    if (p == m->ins) {
        uint32_t h = mhash(m, p), c = m->head[h];
        m->prev[p & RMASK] = c;
        m->head[h] = (uint32_t)p + 1;
        m_insert2(m, p);
        m->ins++;
        return c;
    }
    return m->prev[p & RMASK];
}

static inline uint32_t mlen(const unsigned char *a, const unsigned char *b, uint32_t max)
{
    uint32_t n = 0;
#if defined(__GNUC__) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    while (n + 8 <= max) {
        uint64_t x, y;
        memcpy(&x, a + n, 8);
        memcpy(&y, b + n, 8);
        uint64_t d = x ^ y;
        if (d) return n + (uint32_t)(__builtin_ctzll(d) >> 3);
        n += 8;
    }
#endif
    while (n < max && a[n] == b[n]) n++;
    return n;
}

/* zlib's longest_match: the longest match at p longer than prevlen (and its distance; 0 when none is longer) */
static uint32_t longest(model *m, uint64_t p, uint32_t cur, uint32_t prevlen, uint32_t *dist)
{
    const vgm_params *P = &m->P;
    uint32_t chain = P->chain;
    if (prevlen >= P->good) chain >>= 2;
    uint64_t rem = m->end - p;
    uint32_t maxl = rem < MAXM ? (uint32_t)rem : MAXM;
    uint32_t nice = P->nice < maxl ? P->nice : maxl;
    uint32_t best = prevlen;
    *dist = 0;
    if (best >= maxl || !chain) return best;
    const unsigned char *s = &BY(m, p);
    uint64_t lim = p > P->max_dist ? p - P->max_dist : 0;
    while (cur && (uint64_t)(cur - 1) >= lim) {
        uint64_t q = cur - 1;
        const unsigned char *t = &BY(m, q);
        if (t[best] == s[best] && t[best - 1] == s[best - 1] && t[0] == s[0] && t[1] == s[1]) {
            uint32_t len = mlen(t, s, maxl);
            if (len > best) {
                best = len;
                *dist = (uint32_t)(p - q);
                if (len >= nice) break;
            }
        }
        if (!--chain) break;
        uint32_t nx = m->prev[q & RMASK];
        if (nx >= cur) break;
        cur = nx;
    }
    m->work += P->chain - chain + 1;
    return best;
}

/* the rank of distance D among the chain's candidates at p that match at least L bytes, nearest first; UINT32_MAX when
 * the chain does not give it within RANK_MAX steps */
static uint32_t rank_of(const model *m, const uint32_t *prev, uint64_t p, uint32_t cur, uint32_t L, uint32_t D)
{
    uint64_t target = p - D, lim = p > WSIZE ? p - WSIZE : 0;
    const unsigned char *s = &BY(m, p);
    uint32_t r = 0;
    for (uint32_t steps = 0; cur && (uint64_t)(cur - 1) >= lim && steps < RANK_MAX; steps++) {
        uint64_t q = cur - 1;
#ifdef VGM_STATS
        if (q == target) { vgm_st[8]++; vgm_st[9] += steps; if (steps > 64) vgm_st[10]++; if (steps > 256) vgm_st[11]++; if (steps > 1024) vgm_st[12]++; if (r == 0) vgm_st[13]++; }
#endif
        if (q == target) return r;
        if (q < target) break;
        const unsigned char *t = &BY(m, q);
        if (t[L - 1] == s[L - 1] && mlen(t, s, L) >= L) r++;
        uint32_t nx = prev[q & RMASK];
        if (nx >= cur) break;
        cur = nx;
    }
    return UINT32_MAX;
}

/* the distance of the candidate of rank r (0: none) */
static uint32_t dist_of(const model *m, const uint32_t *prev, uint64_t p, uint32_t cur, uint32_t L, uint32_t r)
{
    uint64_t lim = p > WSIZE ? p - WSIZE : 0;
    const unsigned char *s = &BY(m, p);
    for (uint32_t steps = 0; cur && (uint64_t)(cur - 1) >= lim && steps < RANK_MAX; steps++) {
        uint64_t q = cur - 1;
        const unsigned char *t = &BY(m, q);
        if (t[L - 1] == s[L - 1] && mlen(t, s, L) >= L) { if (!r) return (uint32_t)(p - q); r--; }
        uint32_t nx = prev[q & RMASK];
        if (nx >= cur) break;
        cur = nx;
    }
    return 0;
}

static inline int win_need(model *m, uint64_t lo, uint64_t hi)
{
    if (hi > m->end) hi = m->end;
    if (lo >= m->wbase && hi <= m->wbase + m->wlen) return 0;
    if (!m->fill || m->fill(m->fu, m, lo, hi)) { m->why = "its content does not read"; return -1; }
    return 0;
}

/* A fresh model at content position s: its chains from the WSIZE bytes before s. */
static int model_reset(model *m, uint64_t s)
{
    memset(m->head, 0, sizeof(uint32_t) << m->P.hash_bits);
    memset(m->head2, 0, sizeof(uint32_t) << 15);
    m->ins = s > WSIZE ? s - WSIZE : 0;
    if (win_need(m, m->ins, s + AHEAD)) return -1;
    if (s) ins_to(m, s - 1);
    m->pos = s;
    m->cvalid = 0;
    m->prevm = 0;
    m->last_type = 2;
    m->last_cnt = 0;
    ctx_init(&m->X);
    return 0;
}

/* One token at m->pos: coded from *t (making a record), or decoded into *t. */
static int tok_step(model *m, rcoder *c, uint32_t *t)
{
    uint64_t p = m->pos;
    ctxs *X = &m->X;
    int enc = !c->dec;
    if (p >= m->end) { m->why = "a token past the content's end"; return -1; }
    if (p + AHEAD > m->wbase + m->wlen && m->wbase + m->wlen < m->end && win_need(m, p > WSIZE ? p - WSIZE : 0, p + AHEAD))
        return -1;
    uint32_t L0, D0 = 0;
    int hc = 1;
    if (m->cvalid && m->cpos == p) {
        L0 = m->clen;
        D0 = m->cdist;
    } else {
        uint32_t c0 = first_cand(m, p);
        hc = c0 != 0 && (uint64_t)(c0 - 1) + WSIZE >= p;
        L0 = longest(m, p, c0, 2, &D0);
        if (L0 < 3 || (m->P.lazy && m->P.too_far && L0 == 3 && D0 > 4096)) L0 = 0;
    }
    m->cvalid = 0;
    int lz = 0;
    uint32_t L1 = 0, D1 = 0;
    if (m->P.lazy && L0 >= 3 && L0 < m->P.max_lazy && p + 1 < m->end) {
        uint32_t c1 = first_cand(m, p + 1);
        L1 = longest(m, p + 1, c1, L0, &D1);
        lz = L1 > L0 ? 1 : 2;
    }
    int lb = L0 == 0 ? hc : L0 == 3 ? 2 : L0 <= 5 ? 3 : L0 <= 10 ? 4 : 5;
    int pred_lit = L0 < 3 || lz == 1;
    if (!rc_bit(c, &X->ism[lb][lz][m->prevm], enc ? (int)(*t >> 31) : 0)) {
        if (!pred_lit) ST(0);
        if (lz == 1) { m->cvalid = 1; m->cpos = p + 1; m->clen = L1; m->cdist = D1; }
        *t = BY(m, p);
        m->pos = p + 1;
        m->prevm = 0;
        return 0;
    }
    uint32_t L = enc ? (*t >> 16) & 0x1FF : 0, D = enc ? (*t & 0x7FFF) + 1 : 0, alt = enc ? (*t >> 30) & 1 : 0;
    if (pred_lit) ST(1);
    if (L != L0) ST(2);
    if (L == L0 && D != D0) ST(3);
    uint64_t rem = m->end - p;
    uint32_t maxl = rem < MAXM ? (uint32_t)rem : MAXM;
    if (L0 >= 3) {
        if (!rc_bit(c, &X->lne[lb][lz], L != L0)) L = L0;
        else if (!rc_bit(c, &X->lgt[lb][lz], L > L0)) {
            uint32_t v = rc_gamma(c, &X->gless, enc ? L0 - 1 - L : 0);
            if (v + 4 > L0) { m->why = "a match shorter than 3"; return -1; }
            L = L0 - 1 - v;
        } else {
            uint32_t v = rc_gamma(c, &X->gmore, enc ? L - L0 - 1 : 0);
            if (v > MAXM) { m->why = "a match longer than 258"; return -1; }
            L = L0 + 1 + v;
        }
    } else {
        uint32_t v = rc_gamma(c, &X->graw, enc ? L - 3 : 0);
        if (v > MAXM) { m->why = "a match longer than 258"; return -1; }
        L = 3 + v;
    }
    if (L > maxl) { m->why = "a match runs past the content"; return -1; }
    alt = L == MAXM ? (uint32_t)rc_bit(c, &X->alt, (int)alt) : 0;
    /* the chain the rank counts in: over KEY2 bytes when the match is that long (its candidates are fewer) */
    const uint32_t *chain = m->prev;
    uint32_t cur = first_cand(m, p);   /* (p is hashed: its chain) */
    if (L >= KEY2) { chain = m->prev2; cur = m->prev2[p & RMASK]; }
    int eq = L == L0;
    if (eq && !rc_bit(c, &X->dne[lb][lz], enc ? D != D0 : 0)) {
        D = D0;   /* the predicted match: no walk */
    } else {
    uint32_t r = enc ? rank_of(m, chain, p, cur, L, D) : 0;
    if (r == UINT32_MAX) ST(4);
    if (!rc_bit(c, &X->resc[eq], r == UINT32_MAX)) {
        r = rc_gamma(c, &X->grank[eq], r);
        if (!enc) D = dist_of(m, chain, p, cur, L, r);
        if (!D) { m->why = "a distance the chain does not give"; return -1; }
    } else {
        uint32_t dc = rc_tree(c, X->dtree, 5, enc ? (uint32_t)dcode(D) : 0);
        if (dc > 29) { m->why = "distance code 30 or 31"; return -1; }
        D = DBASE[dc] + rc_direct(c, enc ? D - DBASE[dc] : 0, DEXT[dc]);
    }
    }
    if (D > p || D > WSIZE) { m->why = "a distance before the content's start"; return -1; }
    *t = TOK_MATCH | (alt ? TOK_ALT : 0) | L << 16 | (D - 1);
    if (m->P.lazy || L <= m->P.max_lazy) ins_to(m, p + L - 1);
    else if (m->ins < p + L) m->ins = p + L;
    m->pos = p + L;
    m->prevm = 1;
    return 0;
}

typedef struct tokbuf { uint32_t *t; size_t n, cap; } tokbuf;

static int tb_push(tokbuf *b, uint32_t t)
{
    if (b->n == b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 8192;
        uint32_t *q = realloc(b->t, cap * sizeof *q);
        if (!q) return -1;
        b->t = q;
        b->cap = cap;
    }
    b->t[b->n++] = t;
    return 0;
}

/* the symbol counts of a block's tokens (the end-of-block code once) */
static void freqs(const uint32_t *T, size_t n, uint32_t *f)
{
    memset(f, 0, 316 * sizeof *f);
    for (size_t i = 0; i < n; i++) {
        uint32_t t = T[i];
        if (!(t & TOK_MATCH)) { f[t & 255]++; continue; }
        uint32_t L = (t >> 16) & 0x1FF;
        f[257 + ((t & TOK_ALT) ? 27 : lcode(L))]++;
        f[286 + dcode((t & 0x7FFF) + 1)]++;
    }
    f[256] = 1;
}

/* One block, coded from *in (o NULL), or decoded and sent to o (in NULL). *fin: it was the last. */
static int run_block(model *m, rcoder *c, const pblock *in, bout *o, tokbuf *tb, int *fin)
{
    int enc = !c->dec;
    ctxs *X = &m->X;
    int type = (int)rc_tree(c, X->type[m->last_type], 2, enc ? (uint32_t)in->type : 0);
    if (type == 3) { m->why = "block type 3"; return -1; }
    m->last_type = type;
    uint32_t pad = 0, padn = 0, len = 0;
    uint64_t c0 = m->pos;
    const uint32_t *T = NULL;
    size_t nt = 0;
    uint8_t lens[316];
    unsigned char hbuf[1024];
    bout hb = { hbuf, 0, sizeof hbuf, 0, 0, 0, 0 };
    if (type == 0) {
        padn = enc ? in->padn : (uint32_t)((8 - ((o->bits + 3) & 7)) & 7);
        if (padn && rc_bit(c, &X->pad, enc ? in->pad != 0 : 0)) pad = rc_direct(c, enc ? in->pad : 0, (int)padn);
        uint64_t rem = m->end - m->pos;
        uint32_t guess = rem < 65535 ? (uint32_t)rem : 65535;
        len = rc_bit(c, &X->slen, enc ? in->len != guess : 0) ? rc_direct(c, enc ? in->len : 0, 16) : guess;
        if (len > rem) { m->why = "a stored block runs past the content"; return -1; }
        if (len) {
            if (win_need(m, m->pos > WSIZE ? m->pos - WSIZE : 0, m->pos + len + AHEAD)) return -1;
            ins_to(m, m->pos + len - 1);
        }
        m->pos += len;
        m->cvalid = 0;
    } else {
        uint32_t cnt = 0;
        int toend = 0;
        if (rc_bit(c, &X->csame, enc ? in->ntok != m->last_cnt : 0)) {
            if (!rc_bit(c, &X->cend, enc ? in->c1 != m->end : 0)) toend = 1;
            else cnt = rc_gamma(c, &X->gcnt, enc ? (uint32_t)in->ntok : 0);
        } else {
            cnt = m->last_cnt;
        }
        if (cnt > VGM_BLOCK_MAX) { m->why = "a block too long"; return -1; }
        if (enc) {
            T = in->tok;
            nt = in->ntok;
            for (size_t i = 0; i < nt; i++) { uint32_t t = T[i]; if (tok_step(m, c, &t)) return -1; }
        } else {
            tb->n = 0;
            for (uint32_t i = 0; toend ? m->pos < m->end : i < cnt; i++) {
                if (tb->n >= VGM_BLOCK_MAX) { m->why = "a block too long"; return -1; }
                uint32_t t = 0;
                if (tok_step(m, c, &t)) return -1;
                if (tb_push(tb, t)) { m->why = "out of memory"; return -1; }
            }
            T = tb->t;
            nt = tb->n;
        }
        m->last_cnt = (uint32_t)nt;
        if (type == 2) {
            uint32_t f[316];
            uint8_t pl[316];
            freqs(T, nt, f);
            zl_build(f, 286, 15, pl);
            zl_build(f + 286, 30, 15, pl + 286);
            ST(5);
            if (enc && !in->zser) ST(6);
            if (enc && memcmp(in->lens, pl, sizeof pl)) ST(7);
            m->nhdr++;
            if (!rc_bit(c, &X->hnz, enc ? !in->zser : 0)) {
                if (!rc_bit(c, &X->hnb, enc ? memcmp(in->lens, pl, sizeof pl) != 0 : 0)) { memcpy(lens, pl, sizeof lens); m->nhdr_pred++; }
                else for (int i = 0; i < 316; i++) lens[i] = (uint8_t)rc_tree(c, X->hlen[pl[i]], 4, enc ? in->lens[i] : 0);
                if (o) zl_header(lens, &hb);
            } else {
                /* the header's own elements */
                int hlit = (int)rc_direct(c, enc ? (uint32_t)in->hlit - 257 : 0, 5) + 257;
                int hdist = (int)rc_direct(c, enc ? (uint32_t)in->hdist - 1 : 0, 5) + 1;
                int hclen = (int)rc_direct(c, enc ? (uint32_t)in->hclen - 4 : 0, 4) + 4;
                if (hlit > 286 || hdist > 30) { m->why = "a header with too many codes"; return -1; }
                uint8_t cll[19] = { 0 }, cl[19] = { 0 };
                for (int i = 0; i < hclen; i++) cl[CLORDER[i]] = cll[i] = (uint8_t)rc_direct(c, enc ? in->cll[i] : 0, 3);
                hcode clc;
                if (hc_build(&clc, cl, 19)) { m->why = "an over-subscribed code-length code"; return -1; }
                bo_put(&hb, (uint32_t)(hlit - 257), 5);
                bo_put(&hb, (uint32_t)(hdist - 1), 5);
                bo_put(&hb, (uint32_t)(hclen - 4), 4);
                for (int i = 0; i < hclen; i++) bo_put(&hb, cll[i], 3);
                uint8_t l[320];
                int i = 0, total = hlit + hdist, k = 0;
                while (i < total) {
                    if (k >= 320) { m->why = "a header too long"; return -1; }
                    uint32_t s = rc_tree(c, X->clt, 5, enc ? (uint32_t)(in->cls[k] & 31) : 0);
                    if (s > 18 || !clc.len[s]) { m->why = "a code-length symbol its code does not have"; return -1; }
                    if (hb.n + 8 > hb.cap) { m->why = "a header too long"; return -1; }
                    bo_put(&hb, clc.code[s], clc.len[s]);
                    k++;
                    if (s < 16) { l[i++] = (uint8_t)s; continue; }
                    int eb = s == 16 ? 2 : s == 17 ? 3 : 7, base = s == 18 ? 11 : 3, v = 0;
                    uint32_t e = rc_direct(c, enc ? (uint32_t)(in->cls[k - 1] >> 5) : 0, eb);
                    bo_put(&hb, e, eb);
                    int rep = base + (int)e;
                    if (s == 16) { if (!i) { m->why = "a repeat before the first length"; return -1; } v = l[i - 1]; }
                    if (i + rep > total) { m->why = "code lengths past their codes"; return -1; }
                    while (rep--) l[i++] = (uint8_t)v;
                }
                memset(lens, 0, sizeof lens);
                memcpy(lens, l, (size_t)hlit);
                memcpy(lens + 286, l + hlit, (size_t)hdist);
            }
            if (!lens[256]) { m->why = "no end-of-block code"; return -1; }
        }
    }
    int f = rc_bit(c, &X->fin[m->pos == m->end], enc ? in->final : 0);
    if (o) {
        /* the block's bits */
        if (bo_reserve(o, nt * 6 + hb.n + 64 + len)) { m->why = "out of memory"; return -1; }
        bo_put(o, (uint32_t)f, 1);
        bo_put(o, (uint32_t)type, 2);
        if (type == 0) {
            bo_put(o, pad, (int)padn);
            bo_put(o, len, 16);
            bo_put(o, ~len & 0xffff, 16);
            for (uint32_t i = 0; i < len; i++) o->p[o->n++] = BY(m, c0 + i);
            o->bits += 8ull * len;
        } else {
            hcode lc, dc;
            if (type == 1) {
                for (int i = 0; i < 288; i++) lens[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
                hc_build(&lc, lens, 288);
                uint8_t d5[30];
                memset(d5, 5, sizeof d5);
                hc_build(&dc, d5, 30);
            } else {
                if (hc_build(&lc, lens, 286) || hc_build(&dc, lens + 286, 30)) { m->why = "an over-subscribed code"; return -1; }
                for (size_t i = 0; i < hb.n; i++) bo_put(o, hb.p[i], 8);
                if (hb.nacc) bo_put(o, (uint32_t)(hb.acc & ((1u << hb.nacc) - 1)), hb.nacc);
            }
            for (size_t i = 0; i < nt; i++) {
                uint32_t t = T[i];
                if (!(t & TOK_MATCH)) {
                    if (!lc.len[t]) { m->why = "a literal its code cannot send"; return -1; }
                    bo_put(o, lc.code[t], lc.len[t]);
                    continue;
                }
                uint32_t L = (t >> 16) & 0x1FF, D = (t & 0x7FFF) + 1;
                int ls = (t & TOK_ALT) ? 27 : lcode(L), ds = dcode(D);
                if (!lc.len[257 + ls] || !dc.len[ds]) { m->why = "a match its codes cannot send"; return -1; }
                bo_put(o, lc.code[257 + ls], lc.len[257 + ls]);
                bo_put(o, L - LBASE[ls], LEXT[ls]);
                bo_put(o, dc.code[ds], dc.len[ds]);
                bo_put(o, D - DBASE[ds], DEXT[ds]);
            }
            bo_put(o, lc.code[256], lc.len[256]);
        }
    }
    if (f) {
        uint32_t epad = 0, epadn = enc ? in->epadn : (uint32_t)((8 - (o->bits & 7)) & 7);
        if (epadn && rc_bit(c, &X->epad, enc ? in->epad != 0 : 0)) epad = rc_direct(c, enc ? in->epad : 0, (int)epadn);
        if (o) bo_put(o, epad, (int)epadn);
    }
    *fin = f;
    return 0;
}

/* ---- making a unit ------------------------------------------------------------------------------------------------- */

typedef struct segi {
    uint64_t c0;                     /* content offset, from the stream's first inflated byte */
    uint64_t obit;                   /* stream bit offset */
    uint8_t partial;                 /* the obit % 8 bits already sent in its byte */
    uint64_t nblocks;
    uint64_t rec_at, rec_n;          /* its coded bytes, from the first segment's */
} segi;

static int model_alloc(model *m)
{
    memset(m, 0, sizeof *m);
    m->head = malloc(sizeof(uint32_t) << 16);
    m->prev = calloc(RING, sizeof(uint32_t));
    m->head2 = malloc(sizeof(uint32_t) << 15);
    m->prev2 = calloc(RING, sizeof(uint32_t));
    return m->head && m->prev && m->head2 && m->prev2 ? 0 : -1;
}

static void model_free(model *m)
{
    free(m->head); free(m->prev); free(m->head2); free(m->prev2);
    m->head = m->prev = m->head2 = m->prev2 = NULL;
}

/* the coded size of the estimate blocks with parameters P (SIZE_MAX: they do not code), and the chain steps taken */
static size_t est_cost(model *m, rcoder *c, const vgm_params *P, pblock *B, int nb, uint64_t H, uint64_t *work)
{
    model_params(m, P);
    m->work = 0;
    if (model_reset(m, H)) return SIZE_MAX;
    rc_enc_init(c);
    for (int i = 0; i < nb; i++) {
        int fin;
        if (run_block(m, c, &B[i], NULL, NULL, &fin)) return SIZE_MAX;
    }
    rc_enc_flush(c);
    *work = m->work;
    return c->oom ? SIZE_MAX : c->on;
}

static const struct { uint8_t lazy; uint16_t good, ml, nice; uint32_t chain; } ZL[10] = {
    { 0, 0, 0, 0, 0 }, { 0, 4, 4, 8, 4 }, { 0, 4, 5, 16, 8 }, { 0, 4, 6, 32, 32 }, { 1, 4, 4, 16, 16 },
    { 1, 8, 16, 32, 32 }, { 1, 8, 16, 128, 128 }, { 1, 8, 32, 128, 256 }, { 1, 32, 128, 258, 1024 },
    { 1, 32, 258, 258, 4096 } };

static vgm_params zl_params(int level, int hash_bits, uint32_t max_dist)
{
    vgm_params p;
    p.lazy = ZL[level].lazy;
    p.too_far = p.lazy;
    p.hash_bits = (uint8_t)hash_bits;
    p.good = ZL[level].good;
    p.max_lazy = ZL[level].ml;
    p.nice = ZL[level].nice;
    p.chain = ZL[level].chain;
    p.max_dist = max_dist;
    return p;
}

static int params_valid(const vgm_params *p)
{
    return p->lazy <= 1 && p->too_far <= 1 && p->hash_bits >= 8 && p->hash_bits <= 16 && p->good >= 1 && p->good <= MAXM &&
           p->max_lazy >= 1 && p->max_lazy <= MAXM && p->nice >= 3 && p->nice <= MAXM && p->chain >= 1 &&
           p->chain <= 65535 && p->max_dist >= 1 && p->max_dist <= WSIZE;
}

static int same_params(const vgm_params *a, const vgm_params *b)
{
    return a->lazy == b->lazy && a->too_far == b->too_far && a->hash_bits == b->hash_bits && a->good == b->good &&
           a->max_lazy == b->max_lazy && a->nice == b->nice && a->chain == b->chain && a->max_dist == b->max_dist;
}

static uint16_t clamp16(uint32_t v, uint32_t lo, uint32_t hi) { return (uint16_t)(v < lo ? lo : v > hi ? hi : v); }

/* the parameter sets one step from b */
static int neighbours(const vgm_params *b, vgm_params *out)
{
    int n = 0;
    vgm_params p;
#define NB(stmt) do { p = *b; stmt; if (params_valid(&p) && !same_params(&p, b)) out[n++] = p; } while (0)
    NB(p.chain = b->chain * 2 > 65535 ? 65535 : b->chain * 2);
    NB(p.chain = b->chain / 2 ? b->chain / 2 : 1);
    NB(p.nice = clamp16(b->nice * 2u, 3, MAXM));
    NB(p.nice = clamp16(b->nice / 2u, 3, MAXM));
    NB(p.max_lazy = clamp16(b->max_lazy * 2u, 1, MAXM));
    NB(p.max_lazy = clamp16(b->max_lazy / 2u, 1, MAXM));
    NB(p.good = clamp16(b->good * 2u, 1, MAXM));
    NB(p.good = clamp16(b->good / 2u, 1, MAXM));
    NB(p.lazy = !b->lazy);
    NB(p.too_far = !b->too_far);
    /* the farthest distance: zlib's for the next window size down or up, or the whole 32 KiB */
    {
        int w = 9;
        while (w < 15 && (1u << w) - 262 < b->max_dist) w++;
        if (w > 9) NB(p.max_dist = (1u << (w - 1)) - 262);
        if (b->max_dist < WSIZE - 262) NB(p.max_dist = (1u << (w + 1)) - 262);
        NB(p.max_dist = WSIZE);
    }
    NB(p.hash_bits = (uint8_t)(b->hash_bits + 1));
    NB(p.hash_bits = (uint8_t)(b->hash_bits - 1));
#undef NB
    return n;
}

static int seen(const vgm_params *list, int n, const vgm_params *p)
{
    for (int i = 0; i < n; i++) if (same_params(&list[i], p)) return 1;
    return 0;
}

/* Chooses the parameters on the estimate blocks: zlib's levels, then one parameter at a time while it codes smaller.
 * Rebuilding runs the same search, so the choice is the set with the fewest chain steps among those coding within a
 * quarter of the smallest (reads come before a few bytes of record). */
static vgm_params estimate(model *m, rcoder *c, pblock *B, int nb, uint64_t H, int hint_bits, uint32_t hint_dist,
                           const vgm_memory *mem, vgm_params *smallest)
{
    vgm_params tried[EST_EVALS + 16];
    size_t tsize[EST_EVALS + 16];
    uint64_t twork[EST_EVALS + 16];
    int nt = 0, bi = -1;
    int hb = hint_bits ? hint_bits : 15;
#define TRY(pp)                                                                                         \
    do {                                                                                                \
        tried[nt] = (pp);                                                                               \
        tsize[nt] = est_cost(m, c, &tried[nt], B, nb, H, &twork[nt]);                                   \
        if (tsize[nt] != SIZE_MAX && (bi < 0 || tsize[nt] < tsize[bi])) bi = nt;                        \
        nt++;                                                                                           \
    } while (0)
    if (mem->have) TRY(mem->p);
    for (int lv = 1; lv <= 9; lv++) {
        vgm_params p = zl_params(lv, hb, hint_dist);
        if (!seen(tried, nt, &p)) TRY(p);
    }
    if (bi < 0) return *smallest = zl_params(6, 15, WSIZE - 262);
    while (nt < EST_EVALS) {
        vgm_params nbs[20], from = tried[bi];
        int nn = neighbours(&from, nbs), was = bi;
        for (int i = 0; i < nn && nt < EST_EVALS; i++) if (!seen(tried, nt, &nbs[i])) TRY(nbs[i]);
        if (bi == was) break;
    }
#undef TRY
    size_t limit = tsize[bi] + tsize[bi] / 4 + 8;
    int pick = bi;
    for (int i = 0; i < nt; i++)
        if (tsize[i] <= limit && (twork[i] < twork[pick] || (twork[i] == twork[pick] && tsize[i] < tsize[pick]))) pick = i;
    *smallest = tried[bi];
    return tried[pick];
}

static void pblock_free(pblock *B) { free(B->tok); B->tok = NULL; B->tcap = B->ntok = 0; }

typedef struct sample { pblock *b; int n, cap; int hint; uint32_t maxd; } sample;

static void sample_free(sample *S) { for (int i = 0; i < S->cap; i++) pblock_free(&S->b[i]); free(S->b); memset(S, 0, sizeof *S); }

/* The stream's first `bytes` of content as estimate blocks: each one fixed and not the last, the last one cut there.
 * Also what the blocks hint: memLevel from the first one's symbols (zlib ends a block when its symbol buffer fills), the
 * farthest distance. 0, -1 (the stream reads differently), -2 (out of memory). */
static int sample_make(parser *P, uint64_t H, uint64_t bytes, sample *S)
{
    parser_restart(P, H);
    while (!P->done && P->cn - H < bytes) {
        if (S->n == S->cap) {
            int cap = S->cap ? S->cap * 2 : 8;
            pblock *q = realloc(S->b, (size_t)cap * sizeof *q);
            if (!q) return -2;
            memset(q + S->cap, 0, (size_t)(cap - S->cap) * sizeof *q);
            S->b = q;
            S->cap = cap;
        }
        pblock *b = &S->b[S->n];
        int r = parse_block(P, b);
        if (r) return r == -2 ? -2 : -1;
        if (S->n == 0 && !b->final && b->type != 0) {
            uint32_t k = (uint32_t)b->ntok + 1;
            if ((k & (k - 1)) == 0 && k >= 128 && k <= 32768) S->hint = ilog2(k) + 1;
        }
        S->n++;
        b->final = 0;
        if (b->type == 0) continue;
        b->type = 1;
        if (P->cn - H > bytes) {
            uint64_t p = b->c0;
            size_t i = 0;
            for (; i < b->ntok && p < H + bytes; i++) p += (b->tok[i] & TOK_MATCH) ? (b->tok[i] >> 16) & 0x1FF : 1;
            b->ntok = i;
            b->c1 = p;
        }
        for (size_t j = 0; j < b->ntok; j++)
            if ((b->tok[j] & TOK_MATCH) && (b->tok[j] & 0x7FFF) + 1 > S->maxd) S->maxd = (b->tok[j] & 0x7FFF) + 1;
    }
    return 0;
}

/* Checks one segment: the encoder run on its coded bytes alone must give the stream's bits [s->obit, obit_end). */
static int verify_seg(model *m, const parser *P, uint64_t H, const segi *s, const unsigned char *code, uint64_t obit_end,
                      bout *o, tokbuf *tb)
{
    rcoder c;
    memset(&c, 0, sizeof c);
    if (model_reset(m, H + s->c0)) return -1;
    rc_dec_init(&c, code, (size_t)s->rec_n);
    o->n = 0;
    o->acc = s->partial;
    o->nacc = (int)(s->obit & 7);
    o->bits = s->obit;
    o->err = 0;
    for (uint64_t k = 0; k < s->nblocks; k++) {
        int fin;
        if (run_block(m, &c, NULL, o, tb, &fin)) return -1;
        if (fin && k + 1 != s->nblocks) return -1;
    }
    if (o->bits != obit_end || c.ipos > c.in + 4) return -1;
    if (memcmp(o->p, P->s + s->obit / 8, o->n) != 0) return -1;
    if (o->nacc && (P->s[obit_end / 8] & ((1u << o->nacc) - 1)) != (o->acc & ((1u << o->nacc) - 1))) return -1;
    return 0;
}

static int rdall(const vg_reader *r, uint64_t at, unsigned char *buf, uint64_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    while (n) {
        size_t k = n > (1u << 30) ? (1u << 30) : (size_t)n;
        if (r->read(r->ctx, at, buf, k) != VG_OK) return VG_ERR;
        at += k; buf += k; n -= k;
    }
    return VG_OK;
}

int vgm_make(const vgu_decode_args *a, vgm_memory *mem, vgm_made *out, char *err, size_t errlen)
{
    memset(out, 0, sizeof *out);
    if (a->n > VGM_CONTENT_MAX) { seterr(err, errlen, "model: a stream too long"); return 0; }
    int rc = 0;
    parser P;
    memset(&P, 0, sizeof P);
    model M;
    int have_m = 0;
    rcoder C;
    memset(&C, 0, sizeof C);
    pblock B;
    memset(&B, 0, sizeof B);
    sample E1, E2;
    memset(&E1, 0, sizeof E1);
    memset(&E2, 0, sizeof E2);
    segi *seg = NULL;
    size_t nseg = 0, segcap = 0;
    unsigned char *code = NULL;
    size_t ncode = 0, codecap = 0;
    bout vo;
    memset(&vo, 0, sizeof vo);
    tokbuf tb = { NULL, 0, 0 };
    unsigned char *S = malloc(a->n ? (size_t)a->n : 1);
    uint64_t used = 0, end = 0;
    vgm_params prm;
    uint64_t H = a->history ? (a->nhistory < WSIZE ? a->nhistory : WSIZE) : 0;
    uint64_t cmax = H + (a->max_out < VGM_CONTENT_MAX ? a->max_out : VGM_CONTENT_MAX);
    P.ccap = H + 65536 < cmax ? H + 65536 : cmax;
    P.C = malloc(P.ccap ? (size_t)P.ccap : 1);
    if (!S || !P.C) { rc = -1; goto done; }
    if (rdall(a->container, a->at, S, a->n) != VG_OK) { seterr(err, errlen, "model: the container does not read"); goto done; }
    P.s = S;
    P.sn = (size_t)a->n;
    P.cmax = cmax;
    if (H) memcpy(P.C, a->history + a->nhistory - H, (size_t)H);
    {
        uint8_t l[288];
        for (int i = 0; i < 288; i++) l[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        hd_build(&P.flit, l, 288);
        memset(l, 5, 30);
        hd_build(&P.fdist, l, 30);
    }
    /* pass 1: the whole stream inflated (it must be deflate, and fit) */
    parser_restart(&P, H);
    while (!P.done) {
        int r = parse_block(&P, &B);
        if (r == -2) { rc = -1; goto done; }
        if (r) { seterr(err, errlen, "model: %s", P.why ? P.why : "not deflate"); goto done; }
    }
    used = (P.pos + 7) / 8;
    end = P.cn;
    if (model_alloc(&M)) { rc = -1; goto done; }
    have_m = 1;
    M.wb = P.C;
    M.wbase = 0;
    M.wlen = end;
    M.end = end;
    /* pass 2: the parameters, from the first EST_BYTES of content; a cheaper set than the smallest is kept only when it
     * is still within a quarter of it over the first EST_BIG */
    if (end - H < EST_SMALL || (mem->have && (mem->streak >= 3 || end - H < EST_BYTES / 2 ||
                                              (mem->estimates >= 64 && end - H < EST_BIG)))) {
        prm = mem->have ? mem->p : zl_params(6, 15, WSIZE - 262);
    } else {
        int r = sample_make(&P, H, EST_BYTES, &E1);
        if (r) { rc = r == -2 ? -1 : 0; seterr(err, errlen, "model: the stream reads differently"); goto done; }
        uint32_t hd;
        if (E1.maxd > WSIZE - 262) hd = WSIZE;
        else { int w = 9; while ((1u << w) - 262 < E1.maxd) w++; hd = (1u << w) - 262; }
        vgm_params small;
        prm = estimate(&M, &C, E1.b, E1.n, H, E1.hint, hd, mem, &small);
        if (!same_params(&prm, &small) && end - H > EST_BYTES) {
            r = sample_make(&P, H, EST_BIG, &E2);
            if (r) { rc = r == -2 ? -1 : 0; seterr(err, errlen, "model: the stream reads differently"); goto done; }
            uint64_t w1, w2;
            size_t k1 = est_cost(&M, &C, &prm, E2.b, E2.n, H, &w1), k2 = est_cost(&M, &C, &small, E2.b, E2.n, H, &w2);
            if (k1 > k2 + k2 / 4 + 8) prm = small;
        }
        mem->estimates++;
        if (mem->have && same_params(&prm, &mem->p)) mem->streak++;
        else { mem->p = prm; mem->have = 1; mem->streak = 1; }
    }
#ifdef VGM_STATS
    if (getenv("VGM_LEVEL")) prm = zl_params(atoi(getenv("VGM_LEVEL")), getenv("VGM_HASH") ? atoi(getenv("VGM_HASH")) : 15, WSIZE - 262);
    memset(vgm_st, 0, sizeof vgm_st);
#endif
    model_params(&M, &prm);
    M.nhdr = M.nhdr_pred = 0;
    uint64_t hdr = 0, hdr_pred = 0;
    /* pass 3: the segments, each checked as soon as it is coded */
    parser_restart(&P, H);
    uint64_t s0 = H, ob0 = 0, nb = 0;
    if (model_reset(&M, H)) goto done;
    rc_enc_init(&C);
    for (;;) {
        int last = P.done;
        if (last || (nb && P.cn - s0 >= VGM_SEG)) {
            rc_enc_flush(&C);
            if (C.oom) { rc = -1; goto done; }
            if (nseg == segcap) {
                size_t cap = segcap ? segcap * 2 : 8;
                segi *q = realloc(seg, cap * sizeof *q);
                if (!q) { rc = -1; goto done; }
                seg = q;
                segcap = cap;
            }
            segi *s = &seg[nseg++];
            s->c0 = s0 - H;
            s->obit = ob0;
            s->partial = (uint8_t)((ob0 & 7) ? S[ob0 / 8] & ((1u << (ob0 & 7)) - 1) : 0);
            s->nblocks = nb;
            s->rec_at = ncode;
            s->rec_n = C.on;
            if (ncode + C.on > codecap) {
                size_t cap = codecap ? codecap : 4096;
                while (cap < ncode + C.on) cap *= 2;
                unsigned char *q = realloc(code, cap);
                if (!q) { rc = -1; goto done; }
                code = q;
                codecap = cap;
            }
            memcpy(code + ncode, C.o, C.on);
            ncode += C.on;
            if (ncode > used / 2 + 256) { seterr(err, errlen, "model: no smaller than the stream's tokens"); goto done; }
            if (verify_seg(&M, &P, H, s, code + s->rec_at, last ? used * 8 : P.pos, &vo, &tb)) {
                if (vo.err) { rc = -1; goto done; }
                seterr(err, errlen, "model: a segment does not make the stream again (%s)", M.why ? M.why : "other bits");
                goto done;
            }
            if (last) break;
            s0 = P.cn;
            ob0 = P.pos;
            nb = 0;
            if (model_reset(&M, s0)) goto done;
            rc_enc_init(&C);
        }
        uint64_t at = P.cn;
        int r = parse_block(&P, &B);
        if (r) { rc = r == -2 ? -1 : 0; seterr(err, errlen, "model: the stream reads differently"); goto done; }
        if (M.pos != at) { seterr(err, errlen, "model: lost its place"); goto done; }
        int fin;
        uint64_t h0 = M.nhdr, h1 = M.nhdr_pred;
        if (run_block(&M, &C, &B, NULL, NULL, &fin)) { seterr(err, errlen, "model: %s", M.why ? M.why : "?"); goto done; }
        hdr += M.nhdr - h0;
        hdr_pred += M.nhdr_pred - h1;
        if (C.oom) { rc = -1; goto done; }
        nb++;
    }
    /* the body */
    {
        size_t hn = 1 + 2 + 5 * 10 + 4 * 10 + nseg * 40;
        unsigned char *body = malloc(hn + ncode);
        if (!body) { rc = -1; goto done; }
        size_t n = 0;
        body[n++] = VGM_VERSION;
        body[n++] = (unsigned char)(prm.lazy | prm.too_far << 1);
        body[n++] = prm.hash_bits;
        n += put_v(body + n, prm.good);
        n += put_v(body + n, prm.max_lazy);
        n += put_v(body + n, prm.nice);
        n += put_v(body + n, prm.chain);
        n += put_v(body + n, prm.max_dist);
        n += put_v(body + n, H);
        n += put_v(body + n, end - H);
        n += put_v(body + n, used);
        n += put_v(body + n, nseg);
        for (size_t i = 0; i < nseg; i++) {
            n += put_v(body + n, seg[i].c0 - (i ? seg[i - 1].c0 : 0));
            n += put_v(body + n, seg[i].obit - (i ? seg[i - 1].obit : 0));
            if (seg[i].obit & 7) body[n++] = seg[i].partial;
            n += put_v(body + n, seg[i].nblocks);
            n += put_v(body + n, seg[i].rec_n);
        }
        memcpy(body + n, code, ncode);
        n += ncode;
        out->body = body;
        out->nbody = n;
        out->produced = end - H;
        out->used = used;
        /* the last 32 KiB of the history and the content (the next MSZIP block's history), then the content handed over */
        if (a->window) {
            uint64_t k = end < WSIZE ? end : WSIZE;
            memcpy(a->window, P.C + end - k, (size_t)k);
            if (a->nwindow) *a->nwindow = (size_t)k;
        }
        if (H) memmove(P.C, P.C + H, (size_t)(end - H));
        out->content = P.C;
        P.C = NULL;
        mem->made++;
        mem->headers += hdr;
        mem->headers_predicted += hdr_pred;
        rc = 1;
    }
done:
    if (rc < 0) seterr(err, errlen, "model: out of memory");
    free(S);
    free(P.C);
    if (have_m) model_free(&M);
    free(C.o);
    pblock_free(&B);
    sample_free(&E1);
    sample_free(&E2);
    free(seg);
    free(code);
    free(vo.p);
    free(tb.t);
    return rc;
}

/* ---- reading a body ------------------------------------------------------------------------------------------------ */

typedef struct brd {
    const vg_reader *r;
    uint64_t at, end;
    unsigned char buf[4096];
    uint64_t bat;
    size_t bn;
    int bad;
} brd;

static int b_byte(brd *b)
{
    if (b->at >= b->end) { b->bad = 1; return 0; }
    if (b->at < b->bat || b->at >= b->bat + b->bn) {
        uint64_t k = b->end - b->at;
        if (k > sizeof b->buf) k = sizeof b->buf;
        if (b->r->read(b->r->ctx, b->at, b->buf, (size_t)k) != VG_OK) { b->bad = 1; b->bn = 0; return 0; }
        b->bat = b->at;
        b->bn = (size_t)k;
    }
    return b->buf[b->at++ - b->bat];
}

static uint64_t b_v(brd *b)
{
    uint64_t v = 0;
    for (int s = 0; s < 64; s += 7) {
        int c = b_byte(b);
        if (b->bad) return 0;
        v |= (uint64_t)(c & 0x7f) << s;
        if (!(c & 0x80)) return v;
    }
    b->bad = 1;
    return 0;
}

typedef struct bhead {
    vgm_params p;
    uint64_t H, produced, used, nseg;
    segi *seg;
    uint64_t code_at;                /* where the coded bytes begin in the record */
} bhead;

/* exact: the body ends at end (else it ends at or before it: a unit's tail may follow) */
static int read_head(const vg_reader *r, uint64_t at, uint64_t end, int exact, bhead *h, char *err, size_t errlen)
{
    memset(h, 0, sizeof *h);
    if (at > end || end > r->size) { seterr(err, errlen, "model: a unit outside its record"); return VG_ERR; }
    brd *b = malloc(sizeof *b);
    if (!b) { seterr(err, errlen, "model: out of memory"); return VG_ERR; }
    b->r = r; b->at = at; b->end = end; b->bat = 0; b->bn = 0; b->bad = 0;
    int ver = b_byte(b);
    if (!b->bad && ver != VGM_VERSION) {
        free(b);
        seterr(err, errlen, "model: a unit of version %d, which this build does not know", ver);
        return VG_ERR;
    }
    int fl = b_byte(b);
    h->p.lazy = fl & 1;
    h->p.too_far = (fl >> 1) & 1;
    h->p.hash_bits = (uint8_t)b_byte(b);
    uint64_t good = b_v(b), ml = b_v(b), nice = b_v(b), chain = b_v(b), md = b_v(b);
    h->p.good = (uint16_t)(good > 65535 ? 0 : good);
    h->p.max_lazy = (uint16_t)(ml > 65535 ? 0 : ml);
    h->p.nice = (uint16_t)(nice > 65535 ? 0 : nice);
    h->p.chain = (uint32_t)(chain > 65535 ? 0 : chain);
    h->p.max_dist = (uint32_t)(md > WSIZE ? 0 : md);
    h->H = b_v(b);
    h->produced = b_v(b);
    h->used = b_v(b);
    h->nseg = b_v(b);
    const char *why = NULL;
    if (b->bad) why = "its body ends early";
    else if ((fl & ~3) || !params_valid(&h->p)) why = "its parameters are not the model's";
    else if (h->H > WSIZE || h->produced > VGM_CONTENT_MAX || !h->used || !h->nseg || h->nseg > h->used) why = "its sizes do not hold";
    if (!why) {
        h->seg = malloc((size_t)h->nseg * sizeof *h->seg);
        if (!h->seg) { free(b); seterr(err, errlen, "model: out of memory"); return VG_ERR; }
        uint64_t c0 = 0, ob = 0, rat = 0;
        for (uint64_t i = 0; i < h->nseg && !why; i++) {
            segi *s = &h->seg[i];
            uint64_t dc = b_v(b), dob = b_v(b);
            if (i && (!dob || dc > h->produced - c0 || dob > h->used * 8 - ob)) { why = "its segments do not follow each other"; break; }
            if (!i && (dc || dob)) { why = "its first segment is not at its start"; break; }
            c0 += dc;
            ob += dob;
            s->c0 = c0;
            s->obit = ob;
            s->partial = (ob & 7) ? (uint8_t)b_byte(b) : 0;
            if ((s->partial >> (ob & 7)) != 0) why = "a segment's partial byte has bits past its place";
            s->nblocks = b_v(b);
            s->rec_n = b_v(b);
            s->rec_at = rat;
            if (!s->nblocks || s->rec_n > end - at) why = "a segment's sizes do not hold";
            rat += s->rec_n;
            if (b->bad) why = "its body ends early";
        }
        if (!why && (ob >= h->used * 8 || (exact ? b->at + rat != end : rat > end - b->at))) why = "its coded bytes are not its body's";
        h->code_at = b->at;
    }
    free(b);
    if (why) { free(h->seg); h->seg = NULL; seterr(err, errlen, "model: a unit %s", why); return VG_ERR; }
    return VG_OK;
}

int vgm_check(const vg_reader *record, uint64_t at, uint64_t end, char *err, size_t errlen)
{
    bhead h;
    if (read_head(record, at, end, 0, &h, err, errlen) != VG_OK) return VG_ERR;
    free(h.seg);
    return VG_OK;
}

typedef struct memrd { const unsigned char *p; } memrd;
static int memrd_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((memrd *)ctx)->p + at, n); return VG_OK; }

int vgm_describe(const unsigned char *body, size_t n, vgm_params *p, uint64_t *nseg, uint64_t *coded, uint64_t *seg_byte,
                 size_t seg_max)
{
    memrd m = { body };
    vg_reader r = { &m, n, memrd_read };
    bhead h;
    if (read_head(&r, 0, n, 1, &h, NULL, 0) != VG_OK) return VG_ERR;
    if (p) *p = h.p;
    if (nseg) *nseg = h.nseg;
    if (coded) *coded = n - h.code_at;
    for (size_t i = 0; seg_byte && i < seg_max && i < h.nseg; i++) seg_byte[i] = h.seg[i].obit / 8;
    free(h.seg);
    return VG_OK;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

#define WCH (1u << 20)
#define WCAP (WSIZE + AHEAD + 2 * WCH)

struct vgm_cursor {
    model m;
    rcoder rc;
    bout o;
    tokbuf tb;
    bhead h;
    const vg_reader *content, *record;
    uint64_t cbase;                  /* the content offset of position 0 (the history's first byte) */
    unsigned char *wbuf;
    unsigned char *code;
    size_t codecap;
    int open, active;
    uint64_t si, blk_left;
    int done;
    uint64_t pfirst;                 /* o.p[pi] is stream byte pfirst */
    size_t pi;
};

static int cur_fill(void *u, model *m, uint64_t lo, uint64_t hi)
{
    vgm_cursor *c = u;
    if (hi - lo > WCAP) return -1;
    uint64_t nlo = lo, nhi = lo + WCAP < m->end ? lo + WCAP : m->end;
    uint64_t ohi = m->wbase + m->wlen;
    /* keep what the old window has of the new one */
    uint64_t keep_lo = nlo > m->wbase ? nlo : m->wbase, keep_hi = ohi < nhi ? ohi : nhi;
    uint64_t have = 0;
    if (m->wlen && keep_lo < keep_hi && keep_lo == nlo) {
        memmove(c->wbuf, c->wbuf + (keep_lo - m->wbase), (size_t)(keep_hi - keep_lo));
        have = keep_hi - keep_lo;
    }
    if (nhi - nlo > have) {
        if (c->content->read(c->content->ctx, c->cbase + nlo + have, c->wbuf + have, (size_t)(nhi - nlo - have)) != VG_OK) {
            m->wlen = 0; return -1;
        }
    }
    m->wb = c->wbuf;
    m->wbase = nlo;
    m->wlen = nhi - nlo;
    return 0;
}

vgm_cursor *vgm_cursor_new(void)
{
    vgm_cursor *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->wbuf = malloc(WCAP);
    if (!c->wbuf || model_alloc(&c->m)) { model_free(&c->m); free(c->wbuf); free(c); return NULL; }
    c->m.fill = cur_fill;
    c->m.fu = c;
    return c;
}

void vgm_cursor_free(vgm_cursor *c)
{
    if (!c) return;
    model_free(&c->m);
    free(c->wbuf);
    free(c->code);
    free(c->o.p);
    free(c->tb.t);
    free(c->h.seg);
    free(c);
}

int vgm_cursor_open(vgm_cursor *c, const vg_reader *content, uint64_t content_at, uint64_t content_n, uint64_t hist_n,
                    const vg_reader *record, uint64_t body_at, uint64_t body_end, uint64_t used, char *err, size_t errlen)
{
    c->open = c->active = 0;
    free(c->h.seg);
    c->h.seg = NULL;
    if (read_head(record, body_at, body_end, 1, &c->h, err, errlen) != VG_OK) return VG_ERR;
    if (c->h.produced != content_n || c->h.used != used || c->h.H > hist_n || content_at > content->size ||
        content_n > content->size - content_at) {
        seterr(err, errlen, "model: a unit whose sizes are not its container's"); return VG_ERR;
    }
    for (uint64_t i = 0; i < c->h.nseg; i++)
        if (c->h.seg[i].c0 > content_n) { seterr(err, errlen, "model: a segment past its content"); return VG_ERR; }
    c->content = content;
    c->record = record;
    c->cbase = content_at - c->h.H;
    model_params(&c->m, &c->h.p);
    c->m.end = c->h.H + content_n;
    c->m.wbase = 0;
    c->m.wlen = 0;
    c->open = 1;
    return VG_OK;
}

/* starts segment i's model and coder (the output goes on as it is) */
static int seg_start(vgm_cursor *c, uint64_t i)
{
    const segi *s = &c->h.seg[i];
    if (s->rec_n > c->codecap) {
        unsigned char *q = realloc(c->code, (size_t)s->rec_n);
        if (!q) { c->m.why = "out of memory"; return -1; }
        c->code = q;
        c->codecap = (size_t)s->rec_n;
    }
    if (s->rec_n && rdall(c->record, c->h.code_at + s->rec_at, c->code, s->rec_n) != VG_OK) { c->m.why = "its record does not read"; return -1; }
    c->m.why = NULL;
    if (model_reset(&c->m, c->h.H + s->c0)) return -1;
    rc_dec_init(&c->rc, c->code, (size_t)s->rec_n);
    c->si = i;
    c->blk_left = s->nblocks;
    return 0;
}

static int seek_seg(vgm_cursor *c, uint64_t i)
{
    c->active = 0;
    const segi *s = &c->h.seg[i];
    c->o.n = 0;
    c->o.acc = s->partial;
    c->o.nacc = (int)(s->obit & 7);
    c->o.bits = s->obit;
    c->o.err = 0;
    c->pfirst = s->obit >> 3;
    c->pi = 0;
    c->done = 0;
    if (seg_start(c, i)) return -1;
    c->active = 1;
    return 0;
}

/* one more block (into the next segment when this one is done) */
static int cur_step(vgm_cursor *c)
{
    if (c->done) { c->m.why = "it is read past its end"; return -1; }
    if (!c->blk_left) {
        if (c->si + 1 >= c->h.nseg) { c->m.why = "its last segment ends before its last block"; return -1; }
        const segi *s = &c->h.seg[c->si + 1];
        if (c->o.bits != s->obit || (uint8_t)(c->o.acc & ((1u << c->o.nacc) - 1)) != s->partial) {
            c->m.why = "a segment does not start where the one before ends"; return -1;
        }
        if (seg_start(c, c->si + 1)) return -1;
    }
    int fin;
    if (run_block(&c->m, &c->rc, NULL, &c->o, &c->tb, &fin)) return -1;
    c->blk_left--;
    if (fin) {
        if (c->blk_left || c->si + 1 != c->h.nseg) { c->m.why = "its last block comes early"; return -1; }
        if (c->o.bits != c->h.used * 8) { c->m.why = "it ends elsewhere than its stream"; return -1; }
        c->done = 1;
    } else if (c->o.bits > c->h.used * 8) {
        c->m.why = "it runs past its stream";
        return -1;
    }
    return 0;
}

int vgm_cursor_read(vgm_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen)
{
    unsigned char *out = buf;
    if (!c->open || off > c->h.used || n > c->h.used - off) { seterr(err, errlen, "model: read past a unit's stream"); return VG_ERR; }
    while (n) {
        if (c->active && off >= c->pfirst && off < c->pfirst + (c->o.n - c->pi)) {
            size_t skip = (size_t)(off - c->pfirst);
            c->pi += skip;
            c->pfirst += skip;
            size_t k = c->o.n - c->pi;
            if (k > n) k = n;
            memcpy(out, c->o.p + c->pi, k);
            c->pi += k;
            c->pfirst += k;
            out += k;
            off += k;
            n -= k;
            continue;
        }
        /* the segment off is in */
        size_t lo = 0, hi = (size_t)c->h.nseg;
        while (hi - lo > 1) { size_t md = (lo + hi) / 2; if (c->h.seg[md].obit / 8 <= off) lo = md; else hi = md; }
        if (!c->active || off < c->pfirst || lo > c->si) {
            if (seek_seg(c, lo)) goto fail;
            if (off < c->pfirst) { c->m.why = "its segments are out of order"; goto fail; }
        }
        /* drop what is given, make more */
        c->pfirst += c->o.n - c->pi;
        c->o.n = 0;
        c->pi = 0;
        if (cur_step(c)) goto fail;
    }
    return VG_OK;
fail:
    c->active = 0;
    seterr(err, errlen, "model: the stream does not encode: %s", c->m.why ? c->m.why : "its record is not one");
    return VG_ERR;
}
