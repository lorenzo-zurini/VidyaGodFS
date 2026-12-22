/* lzmodel.c - the LZ model: a byte-oriented LZ77 stream's ops again from its decoded bytes and a small correction
 * (lzmodel.h says what a body holds and why).
 *
 * One routine runs the model both ways: run() takes the stream's parsed matches (making a body: each decision is coded)
 * or none (making the ops again: each decision is decoded). Every decision goes through rc_bit, rc_direct, rc_tree or
 * rc_gamma, which code the value they are given or return the one they decode, so the two directions cannot drift
 * apart: the encoder is the decoder run on the body.
 */
#include "lzmodel.h"
#include "lztok.h"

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

static int ilog2(uint32_t v) { int n = 0; while (v >>= 1) n++; return n; }

static size_t put_v(unsigned char *p, uint64_t v)
{
    size_t n = 0;
    do { p[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) p[n] |= 0x80; n++; } while (v);
    return n;
}

static int get_v(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t x = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned c = p[(*i)++];
        x |= (uint64_t)(c & 0x7f) << s;
        if (!(c & 0x80)) { *v = x; return 0; }
    }
    return -1;
}

/* ---- the range coder (dmodel.c's: LZMA's carry-less coder, two adaptation rates mixed) --------------------------- */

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
    uint64_t low;
    uint64_t csz;
    unsigned char cache;
    unsigned char *o;
    size_t on, ocap;
    int oom;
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

static uint32_t rc_tree(rcoder *c, prob *t, int k, uint32_t v)
{
    uint32_t m = 1;
    for (int i = k - 1; i >= 0; --i) m = m << 1 | (uint32_t)rc_bit(c, &t[m], (int)((v >> i) & 1));
    return m - (1u << k);
}

/* a value below 2^30: its bit count less one in unary, then its bits below the top one (the first two modelled) */
typedef struct gam { prob u[31]; prob m[31][3]; } gam;

static uint32_t rc_gamma(rcoder *c, gam *g, uint32_t v)
{
    uint32_t x = v + 1;
    int n = c->dec ? 0 : ilog2(x), k = 0;
    while (k < 30 && rc_bit(c, &g->u[k], k < n)) k++;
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

/* ---- the formats ----------------------------------------------------------------------------------------------- */

/* a match: its position in W, its length and distance */
typedef struct tk { uint32_t pos, len, dist; } tk;

typedef struct fmtinfo { uint32_t lmin, lmax, dmax; } fmtinfo;
static const fmtinfo FI[6] = { { 0, 0, 0 }, { 2, 1u << 30, 49151 }, { 3, 1028, 131072 }, { 3, 273, 4096 }, { 2, 258, 131071 },
                                { 2, 1u << 30, 49151 } };
#define FMT_MAX LZM_LZO1Y
#define IS_LZO(f) ((f) == LZM_LZO1X || (f) == LZM_LZO1Y)

#define LZO_D2 1024u      /* an LZO1X 2-byte match, at most this far back */

/* whether the format sends a match of L bytes D back after `run` literals */
static inline int allowed(int fmt, uint32_t L, uint32_t D, uint32_t run)
{
    if (D == 0) return 0;
    switch (fmt) {
    case LZM_LZO1X:
    case LZM_LZO1Y: return L == 2 ? run >= 1 && run <= 3 && D <= LZO_D2 : L >= 3 && D <= 49151;
    case LZM_REFPACK: return L >= 3 && L <= 1028 && (L == 3 ? D <= 1024 : L == 4 ? D <= 16384 : D <= 131072);
    case LZM_YAZ0: return L >= 3 && L <= 273 && D <= 4096;
    case LZM_QLZ3: return L >= 2 && L <= 258 && D <= 131071 && (L >= 3 || D >= 1);
    }
    return 0;
}

/* a growing byte buffer */
typedef struct bbuf { unsigned char *p; size_t n, cap; int oom; } bbuf;

static int bb_room(bbuf *b, size_t more)
{
    if (b->n + more <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->n + more) cap *= 2;
    unsigned char *q = realloc(b->p, cap);
    if (!q) { b->oom = 1; return -1; }
    b->p = q;
    b->cap = cap;
    return 0;
}
static inline void bb_put(bbuf *b, unsigned v) { if (b->n < b->cap || !bb_room(b, 1)) b->p[b->n++] = (unsigned char)v; }

/* The stream as the model sees it: its head (kept whole), its matches, and per BOUNDARY k (0 to the number of matches:
 * the instruction bytes the format sends between two decisions) where its bytes begin in the ops. */
typedef struct parsed {
    size_t head;
    tk *t;
    size_t n, cap;
    uint32_t *seg;                   /* n + 2: boundary k is ops [seg[k], seg[k + 1]) */
    uint32_t pad;                    /* Yaz0: the last flag byte's bits past the stream's end */
    int npad;
} parsed;

static int tk_push(parsed *P, uint32_t pos, uint32_t len, uint32_t dist)
{
    if (P->n == P->cap) {
        size_t cap = P->cap ? P->cap * 2 : 1024;
        tk *q = realloc(P->t, cap * sizeof *q);
        if (!q) return -2;
        P->t = q;
        P->cap = cap;
    }
    P->t[P->n].pos = pos;
    P->t[P->n].len = len;
    P->t[P->n].dist = dist;
    P->n++;
    return 0;
}

/* the format's state between boundaries as it sends them */
typedef struct fstate {
    int st;                          /* LZO1X: the literals the last instruction gave (4: a literal run; -1: none yet) */
    uint64_t items;                  /* Yaz0: the items (literals and matches) sent */
} fstate;

/* -- LZO1X -- */

typedef struct lzcur { const unsigned char *p; size_t n, i; } lzcur;

static int lz_ext(lzcur *c, uint64_t base, uint64_t *v)
{
    uint64_t z = 0;
    while (c->i < c->n && c->p[c->i] == 0) { z += 255; ++c->i; if (z > (1u << 30)) return -1; }
    if (c->i >= c->n) return -1;
    *v = base + z + c->p[c->i++];
    return 0;
}

/* one instruction from c (lztok.c's reading): 0 read, 1 the end, -1 not an instruction */
static int lz_next(lzcur *c, int *state, uint64_t *mlen, uint64_t *dist, uint64_t *lit, int y)
{
    if (c->i >= c->n) return -1;
    unsigned t = c->p[c->i++];
    *mlen = 0;
    *dist = 0;
    if (*state < 0) {
        if (t > 17) { *lit = t - 17u; *state = *lit >= 4 ? 4 : (int)*lit; return 0; }
        *state = 0;
    }
    if (t < 16) {
        if (*state == 0) {
            uint64_t L = t;
            if (t == 0 && lz_ext(c, 15, &L)) return -1;
            *lit = L + 3;
            *state = 4;
            return 0;
        }
        if (c->i >= c->n) return -1;
        unsigned h = c->p[c->i++];
        if (*state < 4) { *dist = ((uint64_t)h << 2) + (t >> 2) + 1; *mlen = 2; }
        else { *dist = ((uint64_t)h << 2) + (t >> 2) + (y ? 1025 : 2049); *mlen = 3; }
        *lit = t & 3;
    } else if (t < 32) {
        uint64_t L = t & 7;
        if (L == 0 && lz_ext(c, 7, &L)) return -1;
        if (c->n - c->i < 2) return -1;
        unsigned d = (unsigned)c->p[c->i] | (unsigned)c->p[c->i + 1] << 8;
        c->i += 2;
        *dist = ((uint64_t)(t & 8) << 11) + (d >> 2);
        if (*dist == 0) { *lit = 0; return 1; }
        *dist += 0x4000;
        *mlen = L + 2;
        *lit = d & 3;
    } else if (t < 64) {
        uint64_t L = t & 31;
        if (L == 0 && lz_ext(c, 31, &L)) return -1;
        if (c->n - c->i < 2) return -1;
        unsigned d = (unsigned)c->p[c->i] | (unsigned)c->p[c->i + 1] << 8;
        c->i += 2;
        *dist = (d >> 2) + 1;
        *mlen = L + 2;
        *lit = d & 3;
    } else {
        if (c->i >= c->n) return -1;
        unsigned h = c->p[c->i++];
        if (y) { *dist = ((uint64_t)h << 2) + ((t >> 2) & 3) + 1; *mlen = (t >> 4) - 1; }   /* LZO1Y's M2 */
        else { *dist = ((uint64_t)h << 3) + ((t >> 2) & 7) + 1; *mlen = t < 128 ? 3 + ((t >> 5) & 1) : 5 + ((t >> 5) & 3); }
        *lit = t & 3;
    }
    *state = (int)*lit;
    return 0;
}

static int lzo_parse(const unsigned char *ops, size_t n, uint64_t H, uint64_t dn, parsed *P, int y)
{
    lzcur c = { ops, n, 0 };
    int state = -1;
    uint64_t o = H;
    P->head = 0;
    size_t starts_cap = 0;
    for (;;) {
        size_t start = c.i;
        uint64_t mlen, dist, lit;
        int r = lz_next(&c, &state, &mlen, &dist, &lit, y);
        if (r < 0) return -1;
        if (r == 1) break;
        if (mlen) {
            if (dist > o || mlen > H + dn - o) return -1;
            if (tk_push(P, (uint32_t)o, (uint32_t)mlen, (uint32_t)dist)) return -2;
            if (P->n + 2 > starts_cap) {
                size_t cap = P->cap + 2;
                uint32_t *q = realloc(P->seg, cap * sizeof *q);
                if (!q) return -2;
                P->seg = q;
                starts_cap = cap;
            }
            P->seg[P->n] = (uint32_t)start;   /* boundary n (the match just pushed is n - 1) begins at its instruction */
            o += mlen;
        }
        if (lit > H + dn - o) return -1;
        o += lit;
    }
    if (c.i != n || o != H + dn) return -1;
    uint32_t *q = realloc(P->seg, (P->n + 2) * sizeof *q);
    if (!q) return -2;
    P->seg = q;
    P->seg[0] = 0;
    P->seg[P->n + 1] = (uint32_t)n;
    return 0;
}

static void lzo_lits(bbuf *o, uint32_t R)
{
    if (R - 3 <= 15) { bb_put(o, R - 3); return; }
    bb_put(o, 0);
    uint32_t t = R - 18;
    while (t > 255) { t -= 255; bb_put(o, 0); }
    bb_put(o, t);
}

static void lzo_ext(bbuf *o, uint32_t t) { while (t > 255) { t -= 255; bb_put(o, 0); } bb_put(o, t); }

/* syn bit 0 clear: a 3-byte match 2049 to 3072 back after a literal run is sent in 2 bytes (lzo1x_999); set: in 4
 * (lzo1x_1). Bit 2: every match of 3 bytes or more in 3 or more (16-63), none in 2 (an encoder of one kind of match). */
static void lzo_match(bbuf *o, int st, uint32_t L, uint32_t D, uint32_t lb, int syn, int y)
{
    if (st < 0) st = 0;
    if (L == 2) {
        uint32_t off = D - 1;
        bb_put(o, ((off & 3) << 2) | lb);
        bb_put(o, off >> 2);
    } else if (y && L <= 14 && D <= 1024 && !(syn & 4)) {   /* LZO1Y's M2 */
        uint32_t off = D - 1;
        bb_put(o, ((L + 1) << 4) | ((off & 3) << 2) | lb);
        bb_put(o, off >> 2);
    } else if (!y && L <= 8 && D <= 2048 && !(syn & 4)) {
        uint32_t off = D - 1;
        bb_put(o, ((L - 1) << 5) | ((off & 7) << 2) | lb);
        bb_put(o, off >> 3);
    } else if (!(syn & 5) && L == 3 && D > (y ? 1024u : 2048u) && D <= (y ? 2048u : 3072u) && st == 4) {
        uint32_t off = D - (y ? 1025 : 2049);
        bb_put(o, ((off & 3) << 2) | lb);
        bb_put(o, off >> 2);
    } else if (D <= 16384) {
        uint32_t off = D - 1;
        if (L <= 33) bb_put(o, 32 | (L - 2));
        else { bb_put(o, 32); lzo_ext(o, L - 33); }
        bb_put(o, ((off & 63) << 2) | lb);
        bb_put(o, (off >> 6) & 255);
    } else {
        uint32_t off = D - 16384, k = (off & 0x4000) >> 11;
        if (L <= 9) bb_put(o, 16 | k | (L - 2));
        else { bb_put(o, 16 | k); lzo_ext(o, L - 9); }
        bb_put(o, ((off & 63) << 2) | lb);
        bb_put(o, (off >> 6) & 255);
    }
}

/* -- RefPack -- */

static int rp_head(const unsigned char *p, size_t n, size_t *len, uint64_t *size)
{
    if (n < 2 || (p[0] & 0x3E) != 0x10 || p[1] != 0xFB) return -1;
    size_t w = (p[0] & 0x80) ? 4 : 3, k = 2 + ((p[0] & 1) ? w : 0);
    if (n < k + w) return -1;
    uint64_t s = 0;
    for (size_t i = 0; i < w; ++i) s = s << 8 | p[k + i];
    *len = k + w;
    *size = s;
    return 0;
}

static int rp_parse(const unsigned char *p, size_t n, uint64_t H, uint64_t dn, parsed *P)
{
    size_t h;
    uint64_t want;
    if (rp_head(p, n, &h, &want)) return -1;
    P->head = h;
    size_t i = h, scap = 0;
    uint64_t o = H;
    for (;;) {
        if (i >= n) return -1;
        unsigned b0 = p[i++];
        uint64_t lit, mlen = 0, dist = 0;
        int end = 0;
        if (b0 < 0x80) {
            if (n - i < 1) return -1;
            unsigned b1 = p[i++];
            lit = b0 & 3;
            mlen = ((b0 & 0x1C) >> 2) + 3;
            dist = ((uint64_t)(b0 & 0x60) << 3) + b1 + 1;
        } else if (b0 < 0xC0) {
            if (n - i < 2) return -1;
            unsigned b1 = p[i], b2 = p[i + 1];
            i += 2;
            lit = (b1 >> 6) & 3;
            mlen = (b0 & 0x3F) + 4;
            dist = ((uint64_t)(b1 & 0x3F) << 8) + b2 + 1;
        } else if (b0 < 0xE0) {
            if (n - i < 3) return -1;
            unsigned b1 = p[i], b2 = p[i + 1], b3 = p[i + 2];
            i += 3;
            lit = b0 & 3;
            mlen = ((uint64_t)(b0 & 0x0C) << 6) + b3 + 5;
            dist = ((uint64_t)(b0 & 0x10) << 12) + ((uint64_t)b1 << 8) + b2 + 1;
        } else if (b0 < 0xFC) {
            lit = ((uint64_t)(b0 & 0x1F) << 2) + 4;
        } else {
            lit = b0 & 3;
            end = 1;
        }
        if (lit > H + dn - o) return -1;
        o += lit;
        if (end) break;
        if (mlen) {
            if (dist > o || mlen > H + dn - o) return -1;
            if (tk_push(P, (uint32_t)o, (uint32_t)mlen, (uint32_t)dist)) return -2;
            if (P->n + 2 > scap) {
                size_t cap = P->cap + 2;
                uint32_t *q = realloc(P->seg, cap * sizeof *q);
                if (!q) return -2;
                P->seg = q;
                scap = cap;
            }
            P->seg[P->n] = (uint32_t)i;   /* boundary n begins after match n - 1's opcode */
            o += mlen;
        }
    }
    if (i != n || o != H + dn) return -1;
    uint32_t *q = realloc(P->seg, (P->n + 2) * sizeof *q);
    if (!q) return -2;
    P->seg = q;
    P->seg[0] = (uint32_t)h;
    P->seg[P->n + 1] = (uint32_t)n;
    return 0;
}

static void rp_lits(bbuf *o, uint32_t *R)
{
    while (*R > 3) {
        uint32_t k = *R & ~3u;
        if (k > 112) k = 112;
        bb_put(o, 0xE0 + (k >> 2) - 1);
        *R -= k;
    }
}

static void rp_match(bbuf *o, uint32_t L, uint32_t D, uint32_t lits)
{
    uint32_t off = D - 1;
    if (L <= 10 && D <= 1024) {
        bb_put(o, ((off >> 3) & 0x60) | ((L - 3) << 2) | lits);
        bb_put(o, off & 255);
    } else if (L <= 67 && D <= 16384) {
        bb_put(o, 0x80 | (L - 4));
        bb_put(o, (lits << 6) | (off >> 8));
        bb_put(o, off & 255);
    } else {
        bb_put(o, 0xC0 | ((off >> 12) & 0x10) | (((L - 5) >> 6) & 0x0C) | lits);
        bb_put(o, (off >> 8) & 255);
        bb_put(o, off & 255);
        bb_put(o, (L - 5) & 255);
    }
}

/* -- Yaz0 -- */

static int yz_parse(const unsigned char *p, size_t n, uint64_t H, uint64_t dn, parsed *P)
{
    if (n < 16 || memcmp(p, "Yaz0", 4)) return -1;
    P->head = 16;
    size_t i = 16, scap = 0;
    uint64_t o = H, end = H + dn;
    while (o < end) {
        if (i >= n) return -1;
        unsigned f = p[i++];
        for (int b = 7; b >= 0; --b) {
            if (o >= end) {
                P->npad = b + 1;
                P->pad = f & ((1u << (b + 1)) - 1);
                break;
            }
            if (f >> b & 1) { o++; continue; }
            if (n - i < 2) return -1;
            unsigned b0 = p[i], b1 = p[i + 1];
            i += 2;
            uint64_t dist = ((uint64_t)(b0 & 15) << 8 | b1) + 1, mlen;
            if (b0 >> 4) mlen = (b0 >> 4) + 2;
            else { if (i >= n) return -1; mlen = (uint64_t)p[i++] + 0x12; }
            if (dist > o || mlen > end - o) return -1;
            if (tk_push(P, (uint32_t)o, (uint32_t)mlen, (uint32_t)dist)) return -2;
            if (P->n + 2 > scap) {
                size_t cap = P->cap + 2;
                uint32_t *q = realloc(P->seg, cap * sizeof *q);
                if (!q) return -2;
                P->seg = q;
                scap = cap;
            }
            P->seg[P->n] = (uint32_t)i;
            o += mlen;
        }
    }
    if (i != n) return -1;
    uint32_t *q = realloc(P->seg, (P->n + 2) * sizeof *q);
    if (!q) return -2;
    P->seg = q;
    P->seg[0] = 16;
    P->seg[P->n + 1] = (uint32_t)n;
    return 0;
}

/* the flag byte of the 8 items from position pos (the next match T[k]) */
static unsigned yz_flag(const tk *T, size_t M, size_t k, uint64_t pos, uint64_t end, uint32_t pad, int npad)
{
    unsigned f = 0;
    for (int b = 7; b >= 0; --b) {
        if (pos >= end) { f |= pad & ((1u << (b + 1)) - 1); (void)npad; break; }
        if (k < M && T[k].pos == pos) { pos += T[k].len; k++; continue; }
        f |= 1u << b;
        pos++;
    }
    return f;
}

/* -- QuickLZ level 3 -- */

static const unsigned char QBITLUT[16] = { 4, 0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0 };

static uint32_t rd32le(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a match code's length in bytes from its first byte, and its offset and length */
static unsigned qz_codelen(unsigned b) { return (b & 3) == 0 ? 1 : (b & 3) != 3 ? 2 : (b & 127) != 3 ? 3 : 4; }
static void qz_code(const unsigned char *p, unsigned k, uint32_t *off, uint32_t *ml)
{
    uint32_t f = 0;
    for (unsigned j = 0; j < k; ++j) f |= (uint32_t)p[j] << (8 * j);
    if ((f & 3) == 0) { *off = (f & 0xff) >> 2; *ml = 3; }
    else if ((f & 2) == 0) { *off = (f & 0xffff) >> 2; *ml = 3; }
    else if ((f & 1) == 0) { *off = (f & 0xffff) >> 6; *ml = ((f >> 2) & 15) + 3; }
    else if ((f & 127) != 3) { *off = (f >> 7) & 0x1ffff; *ml = ((f >> 2) & 0x1f) + 2; }
    else { *off = f >> 15; *ml = ((f >> 7) & 255) + 3; }
}

static int qz_parse(const unsigned char *p, size_t n, uint64_t H, uint64_t dn, parsed *P)
{
    P->head = 0;
    if (dn == 0) return -1;
    size_t i = 0, scap = 0;
    uint64_t o = 0;
    int64_t last_ms = (int64_t)dn - 1 - 10;
    uint32_t cw = 1;
    for (;;) {
        if (cw == 1) {
            if (n - i < 4) return -1;
            cw = rd32le(p + i);
            i += 4;
        }
        if (cw & 1) {
            cw >>= 1;
            if (i >= n) return -1;
            unsigned k = qz_codelen(p[i]);
            if (n - i < k) return -1;
            uint32_t off, ml;
            qz_code(p + i, k, &off, &ml);
            i += k;
            if (off == 0 || off > H + o || dn - o < 4 || ml > dn - o - 4) return -1;
            if (tk_push(P, (uint32_t)(H + o), ml, off)) return -2;
            if (P->n + 2 > scap) {
                size_t cap = P->cap + 2;
                uint32_t *q = realloc(P->seg, cap * sizeof *q);
                if (!q) return -2;
                P->seg = q;
                scap = cap;
            }
            P->seg[P->n] = (uint32_t)i;
            o += ml;
        } else if ((int64_t)o < last_ms) {
            unsigned k = QBITLUT[cw & 15];
            if (dn - o < k) return -1;
            cw >>= k;
            o += k;
        } else {
            while (o < dn) {
                if (cw == 1) { if (n - i < 4) return -1; i += 4; cw = 1u << 31; }
                o++;
                cw >>= 1;
            }
            break;
        }
    }
    if (i != n) return -1;
    uint32_t *q = realloc(P->seg, (P->n + 2) * sizeof *q);
    if (!q) return -2;
    P->seg = q;
    P->seg[0] = 0;
    P->seg[P->n + 1] = (uint32_t)n;
    return 0;
}

/* the control word of the 31 decisions from position pos (the next match T[k]) */
static uint32_t qz_word(const tk *T, size_t M, size_t k, uint64_t pos, uint64_t end)
{
    uint32_t w = 1u << 31;
    for (int b = 0; b < 31 && pos < end; ++b) {
        if (k < M && T[k].pos == pos) { w |= 1u << b; pos += T[k].len; k++; }
        else pos++;
    }
    return w;
}

static void qz_match(bbuf *o, uint32_t L, uint32_t D)
{
    uint32_t f;
    unsigned k;
    if (L == 3 && D <= 63) { f = D << 2; k = 1; }
    else if (L == 3 && D <= 16383) { f = D << 2 | 1; k = 2; }
    else if (L >= 3 && L <= 18 && D <= 1023) { f = D << 6 | (L - 3) << 2 | 2; k = 2; }
    else if (L <= 33) { f = D << 7 | (L - 2) << 2 | 3; k = 3; }
    else { f = D << 15 | (L - 3) << 7 | 3; k = 4; }
    for (unsigned j = 0; j < k; ++j) bb_put(o, (f >> (8 * j)) & 255);
}

/* Boundary k's bytes as the format's encoder sends them (st: the state before; updated). */
static void emit_seg(int fmt, int syn, fstate *fs, const tk *T, size_t M, size_t k, uint64_t H, uint64_t end, uint32_t pad,
                     int npad, bbuf *o)
{
    if (IS_LZO(fmt)) {
        if (k == 0) {
            uint32_t R = (uint32_t)((M ? T[0].pos : end) - H);
            if (R) {
                /* syn bit 1: the first run as any other (LZO 1's lzo1x_1), not in the first byte's own form */
                if (fs->st < 0 && R <= 238 && (R < 4 || !(syn & 2))) { bb_put(o, R + 17); fs->st = R >= 4 ? 4 : (int)R; }
                else { lzo_lits(o, R); fs->st = 4; }
            }
        } else {
            const tk *m = &T[k - 1];
            uint32_t R = (uint32_t)((k < M ? T[k].pos : end) - (m->pos + m->len));
            lzo_match(o, fs->st, m->len, m->dist, R <= 3 ? R : 0, syn, fmt == LZM_LZO1Y);
            if (R > 3) { lzo_lits(o, R); fs->st = 4; }
            else fs->st = (int)R;
        }
        if (k == M) { bb_put(o, 17); bb_put(o, 0); bb_put(o, 0); }
    } else if (fmt == LZM_REFPACK) {
        uint32_t a = (uint32_t)(k ? T[k - 1].pos + T[k - 1].len : H);
        uint32_t R = (uint32_t)((k < M ? T[k].pos : end) - a);
        rp_lits(o, &R);
        if (k < M) rp_match(o, T[k].len, T[k].dist, R);
        else bb_put(o, 0xFC | R);
    } else if (fmt == LZM_QLZ3) {
        uint64_t pos = k ? T[k - 1].pos + T[k - 1].len : H, stop = k < M ? T[k].pos + T[k].len : end;
        size_t j = k;
        while (pos < stop) {
            if (fs->items % 31 == 0) {
                uint32_t w = qz_word(T, M, j, pos, end);
                for (int b = 0; b < 4; ++b) bb_put(o, (w >> (8 * b)) & 255);
            }
            fs->items++;
            if (j < M && T[j].pos == pos) { qz_match(o, T[j].len, T[j].dist); pos += T[j].len; j++; }
            else pos++;
        }
    } else {
        uint64_t pos = k ? T[k - 1].pos + T[k - 1].len : H, stop = k < M ? T[k].pos + T[k].len : end;
        size_t j = k;
        while (pos < stop) {
            if (fs->items % 8 == 0) bb_put(o, yz_flag(T, M, j, pos, end, pad, npad));
            fs->items++;
            if (j < M && T[j].pos == pos) {
                uint32_t off = T[j].dist - 1, L = T[j].len;
                if (L <= 17) { bb_put(o, ((L - 2) << 4) | (off >> 8)); bb_put(o, off & 255); }
                else { bb_put(o, off >> 8); bb_put(o, off & 255); bb_put(o, L - 0x12); }
                pos += L;
                j++;
            } else {
                pos++;
            }
        }
    }
}

/* the state after boundary k's actual bytes s[0, n) (an escape: they are not the encoder's) */
static void state_after(int fmt, fstate *fs, const tk *T, size_t M, size_t k, uint64_t H, uint64_t end, const unsigned char *s,
                        size_t n)
{
    if (IS_LZO(fmt)) {
        lzcur c = { s, n, 0 };
        while (c.i < n) {
            uint64_t a, b, l;
            if (lz_next(&c, &fs->st, &a, &b, &l, fmt == LZM_LZO1Y)) break;
        }
    } else if (fmt == LZM_YAZ0 || fmt == LZM_QLZ3) {
        /* items are the stream's whatever its bytes: count them */
        uint64_t pos = k ? T[k - 1].pos + T[k - 1].len : H, stop = k < M ? T[k].pos + T[k].len : end;
        fs->items += stop - pos - (k < M ? T[k].len - 1 : 0);
    }
}

/* ---- the predictor ------------------------------------------------------------------------------------------- */

#define HB_MIN 10u
#define HB_MAX 16u
#define DEPTH_MAX 8u
#define RING (1u << 18)
#define RMASK (RING - 1)
#define NCAND 16u                /* the candidates a missed distance is coded among (nearest first) */

typedef struct ctxs {
    gam grun;                     /* a run of correct predictions */
    prob islit[7];                /* a predicted match missed: the step is a literal (by the predicted length's class) */
    prob same[7];                 /* ... a match at the predicted distance */
    prob inlist[2];               /* a distance among the candidates (by whether a match was predicted) */
    gam gidx[2];
    prob dtree[64];               /* a distance coded whole: its bit count, then its bits */
    prob lfull[2];                /* the length: all the distance gives (by whether it is the predicted one) */
    gam gshort[2];
    prob esc[2];                  /* a boundary's instruction bytes kept whole: at a match (a miss), at the end */
    gam gesc;
    prob ebyte[256];
    prob pad;
} ctxs;

typedef struct model {
    int fmt;
    lzm_params P;
    const unsigned char *W;
    uint32_t base, end;           /* the first position a match may reach, the content's end */
    uint32_t *head, *prev;        /* the hash chain over 4-byte keys (every position) */
    uint32_t *head3;              /* per 3-byte hash its latest position + 1 */
    uint32_t hb;                  /* their hash bits (from the stream's size) */
    uint16_t *head2;              /* LZO1X's 2-byte matches: per 2-byte key its latest position + 1, its low 16 bits (use2) */
    int use2;
    uint32_t ins;                 /* positions below it are in the chains */
    uint32_t lp, lh;              /* the position the last search hashed, and its hash (ins_to takes it from there) */
    uint32_t *slot;               /* finder 1 and 2: one position (+ 1) per hash, as a fast encoder keeps them */
    uint32_t next_search, lit0;   /* skipping: the next position the encoder looks at, where its literal run began */
    uint32_t dmax, lmax;
    uint32_t stop;                /* estimating: the content position it stops at (the syntax not coded) */
    int est;
    uint64_t esc_max;             /* an escape's bytes, at most (the ops') */
    ctxs X;
    const char *why;
} model;

static inline uint32_t h3(const model *m, const unsigned char *q)
{
    return (((uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16) * 2654435761u) >> (32 - m->hb);
}

static inline uint32_t rd32u(const unsigned char *q) { uint32_t v; memcpy(&v, q, 4); return v; }

static inline uint32_t h4(const model *m, const unsigned char *q) { return (rd32u(q) * 2246822519u) >> (32 - m->hb); }

#define NICE 32u                  /* finder 0: a match this long ends the search */

static inline void ins_to(model *m, uint32_t x)
{
    uint32_t e3 = m->end >= 2 ? m->end - 2 : 0, e4 = m->end >= 3 ? m->end - 3 : 0, q = m->ins;
    if (m->P.finder) {
        /* the fast encoders' finders keep no chain: per 3-byte hash its latest position only (a missed distance's one
         * candidate) */
        for (; q < x && q < e3; q++) m->head3[h3(m, m->W + q)] = q + 1;
        if (m->ins < x) m->ins = x;
        return;
    }
    for (; q < x; q++) {
        const unsigned char *w = m->W + q;
        if (m->use2 && q + 1 < m->end) m->head2[(uint32_t)w[0] | (uint32_t)w[1] << 8] = (uint16_t)(q + 1);
        if (q >= e3) continue;
        m->head3[h3(m, w)] = q + 1;
        if (q >= e4) continue;
        uint32_t h = q == m->lp ? m->lh : h4(m, w);
        m->prev[q & RMASK] = m->head[h];
        m->head[h] = q + 1;
    }
    if (m->ins < x) m->ins = x;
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

static inline uint32_t maxlen_at(const model *m, uint32_t p)
{
    uint32_t r = m->end - p;
    if (m->fmt == LZM_QLZ3) r = r > 4 ? r - 4 : 0;   /* a QuickLZ match ends 4 bytes before the chunk's end at the latest */
    return r < m->lmax ? r : m->lmax;
}

static inline uint32_t window_lo(const model *m, uint32_t p) { return p - m->base > m->dmax ? p - m->dmax : m->base; }

/* Finder 0: the longest match the format sends among the P.depth nearest candidates of p's 4-byte chain (of equal ones
 * the nearest, or the farthest; a match of NICE bytes ends the search); else the nearest 3-byte match (the latest
 * position of p's 3-byte hash, when it holds p's 3 bytes and the format sends it); else LZO1X's 2-byte match, the
 * nearest. 0: none (or shorter than P.minm). The chains hold the positions below p. */
static inline uint32_t chain_look(model *m, uint32_t p, uint32_t run, uint32_t *dist)
{
    const lzm_params *P = &m->P;
    uint32_t maxl = maxlen_at(m, p), best = 0, bd = 0;
    *dist = 0;
    if (maxl < 2) return 0;
    uint32_t lim = window_lo(m, p);
    const unsigned char *s = m->W + p;
    if (maxl >= 4) {
        uint32_t h = h4(m, s), cur = m->head[h], s4 = rd32u(s), nice = maxl < NICE ? maxl : NICE;
        m->lp = p;
        m->lh = h;
        for (uint32_t d = P->depth; d && cur && cur - 1 >= lim; d--) {
            uint32_t q = cur - 1;
            const unsigned char *t = m->W + q;
            uint32_t at = P->far && best ? best - 1 : best;
            if (rd32u(t) == s4 && t[at] == s[at]) {
                uint32_t len = mlen(t, s, maxl);
                if ((len > best || (P->far && len == best)) && allowed(m->fmt, len, p - q, run)) {
                    best = len;
                    bd = p - q;
                    if (len >= nice && !P->far) break;
                }
            }
            uint32_t nx = m->prev[q & RMASK];
            if (nx >= cur) break;
            cur = nx;
        }
    }
    if (best < 3 && maxl >= 3) {
        uint32_t c = m->head3[h3(m, s)];
        if (c && c - 1 >= lim) {
            const unsigned char *t = m->W + c - 1;
            if (t[0] == s[0] && t[1] == s[1] && t[2] == s[2] && allowed(m->fmt, 3, p - (c - 1), run)) {
                best = mlen(t, s, maxl) >= 4 ? 0 : 3;   /* (a longer one is the chain's to find) */
                if (best) bd = p - (c - 1);
            }
        }
    }
    if (best < 3 && m->use2 && run >= 1 && run <= 3) {
        /* the latest position of p's 2 bytes, from its low 16 bits: taken when it is within 1024 and holds them */
        uint32_t e = m->head2[(uint32_t)s[0] | (uint32_t)s[1] << 8], d = (uint32_t)(p + 1 - e) & 0xFFFFu;
        best = 0;
        if (e && d >= 1 && d <= LZO_D2 && d <= p - m->base && s[-(int64_t)d] == s[0] && s[1 - (int64_t)d] == s[1]) { best = 2; bd = d; }
    }
    if (best < P->minm || best < FI[m->fmt].lmin) return 0;
    *dist = bd;
    return best;
}

/* A fast encoder's look at p (finder 1: LZO 1's lzo1x_1, its hash of 4 bytes and a 3-byte match, 4 when farther than
 * 2048; finder 2: LZO 2's, its multiplicative hash of 4 bytes and a 4-byte match): the match its slot gives, 0 when
 * none. The slot then holds p. */
static uint32_t slot_look(model *m, uint32_t p, uint32_t *dist)
{
    const unsigned char *s = m->W + p;
    uint32_t mask = (1u << m->P.hbits) - 1, d;
    *dist = 0;
    if (m->P.finder == 1) {
        uint32_t dx = ((((uint32_t)s[3] << 6 ^ s[2]) << 5 ^ s[1]) << 5) ^ s[0];
        d = ((0x21u * dx) >> 5) & mask;
    } else {
        uint32_t dv = (uint32_t)s[0] | (uint32_t)s[1] << 8 | (uint32_t)s[2] << 16 | (uint32_t)s[3] << 24;
        d = (uint32_t)(0x1824429du * dv) >> (32 - m->P.hbits);
    }
    uint32_t c = m->slot[d];
    m->slot[d] = p + 1;
    if (!c) return 0;
    uint32_t q = c - 1, off = p - q;
    if (q >= p || off > m->dmax || q < m->base) return 0;
    const unsigned char *t = m->W + q;
    if (m->P.finder == 1) {
        if (off > 2048 && t[3] != s[3]) return 0;
        if (t[0] != s[0] || t[1] != s[1] || t[2] != s[2]) return 0;
    } else if (memcmp(t, s, 4) != 0) {
        return 0;
    }
    uint32_t L = mlen(t, s, maxlen_at(m, p));
    if (L < m->P.minm || !allowed(m->fmt, L, off, 3)) return 0;
    *dist = off;
    return L;
}

/* The prediction at p after `run` literals (its chains up to date): a match's length and distance, or 0 (a literal). */
static inline uint32_t predict(model *m, uint32_t p, uint32_t run, uint32_t *dist)
{
    if (!m->P.finder) return chain_look(m, p, run, dist);
    *dist = 0;
    /* a fast encoder looks at p only when it is not too near the end, nor skipped */
    if (p < m->next_search || p + m->P.margin >= m->end || p + 4 > m->end || p < m->base + m->P.start) return 0;
    uint32_t L = slot_look(m, p, dist);
    m->next_search = p + 1 + (m->P.skip ? (p - m->lit0) >> m->P.skip : 0);
    return L;
}

/* The candidates a missed distance is coded among, nearest first (the predicted distance left out): the nearest
 * positions of p's 4-byte chain that hold p's 4 bytes (finder 0), then the latest position of p's 3-byte hash. */
static uint32_t cands(const model *m, uint32_t p, uint32_t skipd, uint32_t *out)
{
    uint32_t maxl = maxlen_at(m, p), n = 0, lim = window_lo(m, p);
    if (maxl < 3) return 0;
    const unsigned char *s = m->W + p;
    if (!m->P.finder && maxl >= 4) {
        uint32_t cur = m->head[h4(m, s)], s4 = rd32u(s);
        for (uint32_t steps = 0; cur && cur - 1 >= lim && n < NCAND - 1 && steps < 4 * NCAND; steps++) {
            uint32_t q = cur - 1;
            if (rd32u(m->W + q) == s4 && p - q != skipd) out[n++] = p - q;
            uint32_t nx = m->prev[q & RMASK];
            if (nx >= cur) break;
            cur = nx;
        }
    }
    uint32_t c = m->head3[h3(m, s)];
    if (c && c - 1 >= lim) {
        const unsigned char *t = m->W + c - 1;
        uint32_t d = p - (c - 1);
        int dup = d == skipd;
        for (uint32_t i = 0; i < n && !dup; i++) dup = out[i] == d;
        if (!dup && t[0] == s[0] && t[1] == s[1] && t[2] == s[2]) out[n++] = d;
    }
    return n;
}

static void ctx_init(ctxs *X)
{
    pinit((prob *)X, sizeof *X / sizeof(prob), 32768);
    pinit(&X->esc[0], 2, 60000);
    pinit(&X->lfull[0], 2, 50000);
    pinit(&X->pad, 1, 62000);
}

static int lclass(uint32_t L) { return L == 0 ? 0 : L == 2 ? 1 : L == 3 ? 2 : L <= 5 ? 3 : L <= 10 ? 4 : L <= 32 ? 5 : 6; }

/* ---- the run: every decision, coded (P given) or decoded (P NULL) ------------------------------------------------- */

typedef struct escs { uint32_t *at; uint32_t *len; size_t n, cap; bbuf bytes; } escs;

static int esc_push(escs *E, uint32_t k, const unsigned char *s, size_t n)
{
    if (E->n == E->cap) {
        size_t cap = E->cap ? E->cap * 2 : 16;
        uint32_t *a = realloc(E->at, cap * sizeof *a), *b;
        if (!a) return -1;
        E->at = a;
        b = realloc(E->len, cap * sizeof *b);
        if (!b) return -1;
        E->len = b;
        E->cap = cap;
    }
    E->at[E->n] = k;
    E->len[E->n] = (uint32_t)E->bytes.n;
    E->n++;
    if (bb_room(&E->bytes, n)) return -1;
    memcpy(E->bytes.p + E->bytes.n, s, n);
    E->bytes.n += n;
    return 0;
}

/* One boundary's escape: coded (act: its actual bytes when they are not the encoder's, NULL when they are) or decoded
 * (its bytes into E, as boundary k). 1: an escape, 0: none, -1: an error (m->why). */
static int esc_step(model *m, rcoder *c, int last, const unsigned char *act, size_t an, escs *E, uint32_t k, bbuf *tmp,
                    uint64_t *nesc)
{
    int enc = !c->dec;
    ctxs *X = &m->X;
    if (!rc_bit(c, &X->esc[last], enc && act != NULL)) return 0;
    (*nesc)++;
    uint32_t n = rc_gamma(c, &X->gesc, enc ? (uint32_t)an : 0);
    if (!enc && n > m->esc_max) { m->why = "an escape too long"; return -1; }
    tmp->n = 0;
    if (bb_room(tmp, n)) { m->why = "out of memory"; return -1; }
    for (uint32_t i = 0; i < n; i++) tmp->p[tmp->n++] = (unsigned char)rc_tree(c, X->ebyte, 8, enc ? act[i] : 0);
    if (E && esc_push(E, k, tmp->p, n)) { m->why = "out of memory"; return -1; }
    return 1;
}

/* Which boundaries the format's encoder does not send as the stream has them (escaped: their bytes kept whole):
 * esc[k] for k = 0 .. the number of matches. 0, or -1 out of memory. */
static int escapes_of(int fmt, int syn, const parsed *P, const unsigned char *ops, uint64_t H, uint64_t end, unsigned char *esc)
{
    bbuf o = { 0 };
    fstate fs = { -1, 0 };
    for (size_t k = 0; k <= P->n; k++) {
        fstate f0 = fs;
        o.n = 0;
        emit_seg(fmt, syn, &fs, P->t, P->n, k, H, end, P->pad, P->npad, &o);
        if (o.oom) { free(o.p); return -1; }
        const unsigned char *a = ops + P->seg[k];
        size_t an = P->seg[k + 1] - P->seg[k];
        esc[k] = o.n != an || memcmp(o.p, a, an) != 0;
        if (esc[k]) { fs = f0; state_after(fmt, &fs, P->t, P->n, k, H, end, a, an); }
    }
    free(o.p);
    return 0;
}

/* A step the prediction does not give: coded from the actual (*L, *D; *L 0: a literal), or decoded into them. L0, D0:
 * the prediction. esc: the boundary this match ends is escaped (coding; its bytes in ebytes) */
static int miss(model *m, rcoder *c, uint32_t p, uint32_t run, uint32_t L0, uint32_t D0, uint32_t *L, uint32_t *D)
{
    int enc = !c->dec;
    ctxs *X = &m->X;
    int prm = L0 != 0, lc = lclass(L0);
    if (prm && rc_bit(c, &X->islit[lc], enc ? *L == 0 : 0)) { *L = 0; *D = 0; return 0; }
    int same = prm ? rc_bit(c, &X->same[lc], enc ? *D == D0 : 0) : 0;
    uint32_t dist = D0;
    if (!same) {
        uint32_t cv[NCAND], nc = cands(m, p, prm ? D0 : 0, cv), idx = UINT32_MAX;
        if (enc) for (uint32_t i = 0; i < nc; i++) if (cv[i] == *D) { idx = i; break; }
        if (rc_bit(c, &X->inlist[prm], idx != UINT32_MAX)) {
            idx = rc_gamma(c, &X->gidx[prm], idx);
            if (idx >= nc) { m->why = "a candidate the chain does not have"; return -1; }
            dist = cv[idx];
        } else {
            uint32_t b = rc_tree(c, X->dtree, 5, enc ? (uint32_t)ilog2(*D) : 0);
            if (b > 17) { m->why = "a distance too far"; return -1; }
            dist = (1u << b) | rc_direct(c, enc ? *D & ((1u << b) - 1) : 0, (int)b);
        }
    }
    if (!dist || dist > p - m->base) { m->why = "a distance before the content's start"; return -1; }
    uint32_t full = mlen(m->W + p - dist, m->W + p, maxlen_at(m, p)), len;
    if (rc_bit(c, &X->lfull[same], enc ? *L == full : 1)) len = full;
    else {
        uint32_t v = rc_gamma(c, &X->gshort[same], enc ? full - 1 - *L : 0);
        if (v + 1 > full) { m->why = "a match shorter than none"; return -1; }
        len = full - 1 - v;
    }
    if (len < FI[m->fmt].lmin || !allowed(m->fmt, len, dist, run)) { m->why = "a match the format does not send"; return -1; }
    *L = len;
    *D = dist;
    return 0;
}

/* Runs the model over the content [H, end): the actual steps against the predictions, as runs of correct predictions
 * and the misses between them. Coding: in is the parse, esc its escaped boundaries (NULL: estimating), ops the ops.
 * Decoding: out->P gets the matches, out->E the escapes; the boundaries' bytes are made after (emit_all). */
static int run(model *m, rcoder *c, const parsed *in, const unsigned char *esc, const unsigned char *ops, parsed *outP,
               escs *E, uint64_t H, uint64_t *nesc)
{
    int enc = !c->dec;
    ctxs *X = &m->X;
    uint32_t p = (uint32_t)H, run = 0, end = m->stop < m->end ? m->stop : m->end;
    size_t k = 0;
    bbuf tmp = { 0 };
    const tk *T = enc ? in->t : NULL;
    size_t M = enc ? in->n : 0;
    int rc = -1;
    uint32_t hits = 0, left = 0;
    int have = 0;
    while (p < end) {
        ins_to(m, p);
        uint32_t D0, L0 = predict(m, p, run, &D0), L, D;
        int hit;
        if (enc) {
            int am = k < M && T[k].pos == p;
            L = am ? T[k].len : 0;
            D = am ? T[k].dist : 0;
            hit = L == L0 && (!L || (D == D0 && !(esc && esc[k])));
            if (!hit) { rc_gamma(c, &X->grun, hits); hits = 0; }
            else hits++;
        } else {
            /* a run's count: that many correct predictions, then a miss (the last run ends with the content) */
            if (!have) { left = rc_gamma(c, &X->grun, 0); have = 1; }
            if (left) { left--; hit = 1; }
            else { hit = 0; have = 0; }
            L = L0;
            D = D0;
        }
        if (!hit) {
            if (miss(m, c, p, run, L0, D0, &L, &D)) goto done;
        }
        if (!L) {
            p++;
            run++;
            continue;
        }
        if (L > end - p && !m->est) { m->why = "a match past the content's end"; goto done; }
        if (!enc && tk_push(outP, p, L, D)) { m->why = "out of memory"; goto done; }
        if (!hit && !m->est) {
            /* the boundary this match ends: kept whole? */
            const unsigned char *act = NULL;
            size_t an = 0;
            if (enc && esc[k]) { act = ops + in->seg[k]; an = in->seg[k + 1] - in->seg[k]; }
            if (esc_step(m, c, 0, act, an, E, (uint32_t)(enc ? k : outP->n - 1), &tmp, nesc) < 0) goto done;
        }
        k++;
        p += L;
        run = 0;
        m->next_search = p;
        m->lit0 = p;
    }
    if (enc && hits) rc_gamma(c, &X->grun, hits);
    if (!enc && have && left && !m->est) { m->why = "a run past the content's end"; goto done; }
    if (m->est) {
    } else if (enc) {
        if (k != M || p != m->end) { m->why = "the matches are not the content's"; goto done; }
        if (m->fmt == LZM_YAZ0 && in->npad) {
            if (rc_bit(c, &X->pad, in->pad != 0)) rc_direct(c, in->pad, in->npad);
        }
        const unsigned char *act = esc[M] ? ops + in->seg[M] : NULL;
        if (esc_step(m, c, 1, act, in->seg[M + 1] - in->seg[M], NULL, (uint32_t)M, &tmp, nesc) < 0) goto done;
    } else {
        if (p != m->end) { m->why = "the steps run past the content's end"; goto done; }
        if (m->fmt == LZM_YAZ0) {
            uint64_t items = 0;
            uint32_t q = (uint32_t)H;
            for (size_t i = 0; i < outP->n; i++) { items += outP->t[i].pos - q + 1; q = outP->t[i].pos + outP->t[i].len; }
            items += m->end - q;
            outP->npad = (int)((8 - items % 8) % 8);
            outP->pad = 0;
            if (outP->npad && rc_bit(c, &X->pad, 0)) outP->pad = rc_direct(c, 0, outP->npad);
        }
        if (esc_step(m, c, 1, NULL, 0, E, (uint32_t)outP->n, &tmp, nesc) < 0) goto done;
    }
    rc = 0;
done:
    free(tmp.p);
    return rc;
}

/* the ops from the decoded matches and escapes (the head first) */
static int emit_all(int fmt, int syn, const parsed *P, const escs *E, uint64_t H, uint64_t end, const unsigned char *head,
                    size_t nhead, bbuf *o)
{
    if (bb_room(o, nhead)) return -1;
    memcpy(o->p, head, nhead);
    o->n = nhead;
    fstate fs = { -1, 0 };
    size_t e = 0;
    for (size_t k = 0; k <= P->n; k++) {
        if (e < E->n && E->at[e] == k) {
            size_t a = E->len[e], b = e + 1 < E->n ? E->len[e + 1] : E->bytes.n;
            if (bb_room(o, b - a)) return -1;
            memcpy(o->p + o->n, E->bytes.p + a, b - a);
            state_after(fmt, &fs, P->t, P->n, k, H, end, o->p + o->n, b - a);
            o->n += b - a;
            e++;
        } else {
            emit_seg(fmt, syn, &fs, P->t, P->n, k, H, end, P->pad, P->npad, o);
        }
        if (o->oom) return -1;
    }
    return e == E->n ? 0 : -1;
}

/* ---- bodies ------------------------------------------------------------------------------------------------------ */

static int params_valid(const lzm_params *p)
{
    return p->finder <= 2 && p->syn <= 7 && p->far <= 1 && p->minm >= 2 && p->minm <= 8 && p->hbits >= 10 &&
           p->hbits <= 18 && p->skip <= 16 && p->depth >= 1 && p->depth <= DEPTH_MAX;
}

static lzm_params default_params(int fmt)
{
    lzm_params p;
    memset(&p, 0, sizeof p);
    p.finder = 0;
    p.minm = IS_LZO(fmt) ? 2 : 3;
    p.hbits = 14;
    p.depth = 4;
    return p;
}

static int model_alloc(model *m)
{
    memset(m, 0, sizeof *m);
    /* (a chain's entry is written before it is read: only the heads and the slots start cleared, in model_start) */
    m->head = malloc(sizeof(uint32_t) << HB_MAX);
    m->head3 = malloc(sizeof(uint32_t) << HB_MAX);
    m->prev = malloc(sizeof(uint32_t) * RING);
    m->head2 = malloc(sizeof(uint16_t) << 16);
    m->slot = malloc(sizeof(uint32_t) << 18);
    return m->head && m->head3 && m->prev && m->head2 && m->slot ? 0 : -1;
}

static void model_free(model *m)
{
    free(m->head); free(m->head3); free(m->prev); free(m->head2); free(m->slot);
    m->head = m->head3 = m->prev = m->slot = NULL;
    m->head2 = NULL;
}

struct lzm_ctx { model m; bbuf ops; };

lzm_ctx *lzm_ctx_new(void)
{
    lzm_ctx *x = calloc(1, sizeof *x);
    if (!x) return NULL;
    if (model_alloc(&x->m)) { model_free(&x->m); free(x); return NULL; }
    return x;
}

void lzm_ctx_free(lzm_ctx *x)
{
    if (!x) return;
    model_free(&x->m);
    free(x->ops.p);
    free(x);
}

static void model_start(model *m, int fmt, const lzm_params *P, const unsigned char *W, uint64_t H, uint64_t dn)
{
    m->fmt = fmt;
    m->P = *P;
    m->W = W;
    m->end = (uint32_t)(H + dn);
    m->dmax = FI[fmt].dmax;
    m->lmax = FI[fmt].lmax;
    m->base = 0;
    m->ins = H > m->dmax ? (uint32_t)(H - m->dmax) : 0;
    /* the 3-byte chain's hash bits: from the positions it holds (a small stream clears a small table) */
    uint32_t n = m->end - m->ins, hb = HB_MIN;
    while (hb < HB_MAX && (2u << hb) < n) hb++;   /* about two positions a hash: a table that stays in the cache */
    m->hb = hb;
    if (!P->finder) memset(m->head, 0, sizeof(uint32_t) << hb);
    memset(m->head3, 0, sizeof(uint32_t) << hb);
    m->use2 = IS_LZO(fmt) && P->minm <= 2 && !P->finder;
    if (m->use2) memset(m->head2, 0, sizeof(uint16_t) << 16);
    if (P->finder) memset(m->slot, 0, sizeof(uint32_t) << P->hbits);
    m->next_search = m->lit0 = (uint32_t)H;
    m->lp = UINT32_MAX;
    m->why = NULL;
    m->stop = m->end;
    m->est = 0;
    ctx_init(&m->X);
}

#define SYN_OF(fmt, p) ((int)(p)->syn)

static size_t body_head(unsigned char *b, int fmt, const lzm_params *p, uint64_t ops_n, size_t nhead)
{
    size_t n = 0;
    b[n++] = LZM_VERSION;
    b[n++] = (unsigned char)fmt;
    b[n++] = (unsigned char)(p->finder | p->syn << 2 | p->far << 5);
    b[n++] = p->minm;
    b[n++] = p->hbits;
    b[n++] = p->skip;
    b[n++] = p->start;
    b[n++] = p->margin;
    b[n++] = p->depth;
    n += put_v(b + n, ops_n);
    n += put_v(b + n, nhead);
    return n;
}

typedef struct bhead { int fmt; lzm_params p; uint64_t ops_n, nhead; size_t at; } bhead;

static int read_head(const unsigned char *b, size_t n, bhead *h)
{
    memset(h, 0, sizeof *h);
    size_t i = 0;
    if (n < 8 || b[0] != LZM_VERSION) return -1;
    h->fmt = b[1];
    if (h->fmt < LZM_LZO1X || h->fmt > FMT_MAX || (b[2] & ~63)) return -1;
    h->p.finder = b[2] & 3;
    h->p.syn = (b[2] >> 2) & 7;
    h->p.far = (b[2] >> 5) & 1;
    h->p.minm = b[3];
    h->p.hbits = b[4];
    h->p.skip = b[5];
    h->p.start = b[6];
    h->p.margin = b[7];
    if (n < 9) return -1;
    h->p.depth = b[8];
    i = 9;
    if (get_v(b, n, &i, &h->ops_n) || get_v(b, n, &i, &h->nhead)) return -1;
    if (!params_valid(&h->p) || h->nhead > n - i || h->ops_n > LZM_MAX || h->nhead > h->ops_n) return -1;
    h->at = i;
    return 0;
}

int lzm_describe(const unsigned char *body, size_t nbody, int *fmt, uint64_t *ops_n, lzm_params *p)
{
    bhead h;
    if (read_head(body, nbody, &h)) return -1;
    if (fmt) *fmt = h.fmt;
    if (ops_n) *ops_n = h.ops_n;
    if (p) *p = h.p;
    return 0;
}

static void parsed_free(parsed *P) { free(P->t); free(P->seg); memset(P, 0, sizeof *P); }
static void escs_free(escs *E) { free(E->at); free(E->len); free(E->bytes.p); memset(E, 0, sizeof *E); }

/* the ops again from a body into o */
static int decode_body(model *m, const bhead *h, const unsigned char *body, size_t nbody, const unsigned char *W, uint64_t H,
                       uint64_t dn, bbuf *o, char *err, size_t errlen)
{
    parsed P;
    memset(&P, 0, sizeof P);
    escs E;
    memset(&E, 0, sizeof E);
    rcoder c;
    memset(&c, 0, sizeof c);
    uint64_t nesc = 0;
    int rc = -1;
    model_start(m, h->fmt, &h->p, W, H, dn);
    m->esc_max = h->ops_n;
    size_t code = h->at + (size_t)h->nhead;
    rc_dec_init(&c, body + code, nbody - code);
    if (run(m, &c, NULL, NULL, NULL, &P, &E, H, &nesc)) {
        seterr(err, errlen, "lzmodel: the body does not decode (%s)", m->why ? m->why : "?");
        goto done;
    }
    if (c.ipos > c.in + 4) { seterr(err, errlen, "lzmodel: the body ends early"); goto done; }
    o->n = 0;
    if (emit_all(h->fmt, SYN_OF(h->fmt, &h->p), &P, &E, H, H + dn, body + h->at, (size_t)h->nhead, o)) {
        seterr(err, errlen, "lzmodel: out of memory");
        goto done;
    }
    if (o->n != h->ops_n) { seterr(err, errlen, "lzmodel: the body makes %zu bytes of ops, not %llu", o->n, (unsigned long long)h->ops_n); goto done; }
    rc = 0;
done:
    parsed_free(&P);
    escs_free(&E);
    return rc;
}

int lzm_ops(lzm_ctx *x, int fmt, const unsigned char *body, size_t nbody, const unsigned char *W, uint64_t hist,
            uint64_t dn, unsigned char *ops, size_t cap, size_t *ops_n, char *err, size_t errlen)
{
    bhead h;
    if (read_head(body, nbody, &h) || h.fmt != fmt) { seterr(err, errlen, "lzmodel: not a body of this format"); return -1; }
    if (hist + dn > LZM_MAX || h.ops_n > cap) { seterr(err, errlen, "lzmodel: a body larger than its room"); return -1; }
    lzm_ctx *own = x ? NULL : lzm_ctx_new();
    if (!x && !(x = own)) { seterr(err, errlen, "lzmodel: out of memory"); return -1; }
    int rc = decode_body(&x->m, &h, body, nbody, W, hist, dn, &x->ops, err, errlen);
    if (!rc) { memcpy(ops, x->ops.p, x->ops.n); *ops_n = x->ops.n; }
    lzm_ctx_free(own);
    return rc;
}

/* the stream from its ops and its decoded bytes dec[0, dn): exactly cs bytes into dst. 0, or -1 */
static int rp_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs)
{
    size_t h, i;
    uint64_t want, o = 0, w;
    if (rp_head(ops, ops_n, &h, &want) || h > cs) return -1;
    memcpy(dst, ops, h);
    i = w = h;
    for (;;) {
        if (i >= ops_n) return -1;
        size_t st = i;
        unsigned b0 = ops[i++];
        uint64_t lit, mlen = 0;
        int end = 0;
        if (b0 < 0x80) { if (ops_n - i < 1) return -1; lit = b0 & 3; mlen = ((b0 & 0x1C) >> 2) + 3; i += 1; }
        else if (b0 < 0xC0) { if (ops_n - i < 2) return -1; lit = (ops[i] >> 6) & 3; mlen = (b0 & 0x3F) + 4; i += 2; }
        else if (b0 < 0xE0) { if (ops_n - i < 3) return -1; lit = b0 & 3; mlen = ((uint64_t)(b0 & 0x0C) << 6) + ops[i + 2] + 5; i += 3; }
        else if (b0 < 0xFC) lit = ((uint64_t)(b0 & 0x1F) << 2) + 4;
        else { lit = b0 & 3; end = 1; }
        if (i - st > cs - w || lit > dn - o || lit > cs - w - (i - st)) return -1;
        memcpy(dst + w, ops + st, i - st);
        w += i - st;
        memcpy(dst + w, dec + o, (size_t)lit);
        w += lit;
        o += lit;
        if (end) break;
        if (mlen > dn - o) return -1;
        o += mlen;
    }
    return i == ops_n && o == dn && w == cs ? 0 : -1;
}

static int yz_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs)
{
    if (ops_n < 16 || cs < 16) return -1;
    memcpy(dst, ops, 16);
    size_t i = 16, w = 16;
    uint64_t o = 0;
    while (o < dn) {
        if (i >= ops_n || w >= cs) return -1;
        unsigned f = ops[i++];
        dst[w++] = (unsigned char)f;
        for (int b = 7; b >= 0 && o < dn; --b) {
            if (f >> b & 1) { if (w >= cs) return -1; dst[w++] = dec[o++]; continue; }
            if (ops_n - i < 2) return -1;
            unsigned b0 = ops[i];
            size_t k = (b0 >> 4) ? 2 : 3;
            if (ops_n - i < k || cs - w < k) return -1;
            uint64_t L = (b0 >> 4) ? (uint64_t)(b0 >> 4) + 2 : (uint64_t)ops[i + 2] + 0x12;
            memcpy(dst + w, ops + i, k);
            i += k;
            w += k;
            if (L > dn - o) return -1;
            o += L;
        }
    }
    return i == ops_n && w == cs ? 0 : -1;
}

int lzm_build(lzm_ctx *x, int fmt, const unsigned char *body, size_t nbody, const unsigned char *W, uint64_t hist,
              uint64_t dn, unsigned char *dst, size_t cs, char *err, size_t errlen)
{
    bhead h;
    if (read_head(body, nbody, &h) || h.fmt != fmt) { seterr(err, errlen, "lzmodel: not a body of this format"); return -1; }
    if (hist + dn > LZM_MAX || h.ops_n > cs) { seterr(err, errlen, "lzmodel: a body larger than its stream"); return -1; }
    lzm_ctx *own = x ? NULL : lzm_ctx_new();
    if (!x && !(x = own)) { seterr(err, errlen, "lzmodel: out of memory"); return -1; }
    int rc = decode_body(&x->m, &h, body, nbody, W, hist, dn, &x->ops, err, errlen);
    if (!rc) {
        const unsigned char *dec = W + hist;
        int r = fmt == LZM_LZO1X ? lzt_lzo1x_build(x->ops.p, x->ops.n, dec, dn, dst, cs)
                : fmt == LZM_LZO1Y ? lzt_lzo1y_build(x->ops.p, x->ops.n, dec, dn, dst, cs)
                : fmt == LZM_REFPACK ? rp_build(x->ops.p, x->ops.n, dec, dn, dst, cs)
                : fmt == LZM_YAZ0 ? yz_build(x->ops.p, x->ops.n, dec, dn, dst, cs) : lzt_qlz3_build(x->ops.p, x->ops.n, dec, dn, dst, cs);
        if (r) { seterr(err, errlen, "lzmodel: the ops do not make a stream of %zu bytes", cs); rc = -1; }
    }
    lzm_ctx_free(own);
    return rc;
}

/* the coded bytes of the parse with parameters P (SIZE_MAX: they do not code), into c->o */
static size_t code_with(model *m, rcoder *c, int fmt, const lzm_params *P, const parsed *in, const unsigned char *esc,
                        const unsigned char *ops, const unsigned char *W, uint64_t H, uint64_t dn, uint64_t *nesc)
{
    model_start(m, fmt, P, W, H, dn);
    rc_enc_init(c);
    *nesc = 0;
    if (run(m, c, in, esc, ops, NULL, NULL, H, nesc)) return SIZE_MAX;
    rc_enc_flush(c);
    return c->oom ? SIZE_MAX : c->on;
}

#define EST_BYTES (64u << 10)        /* the content an estimate of the parameters runs over */
#define EST_SMALL 4096u              /* below this much content a stream takes the parameters it is given */

/* The syntax that sends the most boundaries as the stream has them (LZO1X: its two choices; the others have one). */
static int syn_choice(int fmt, const parsed *P, const unsigned char *ops, uint64_t H, uint64_t end, uint64_t *mis)
{
    int best = 0, nsyn = IS_LZO(fmt) ? 8 : 1;
    uint64_t bmis = UINT64_MAX;
    bbuf o = { 0 };
    for (int syn = 0; syn < nsyn; syn++) {
        fstate fs = { -1, 0 };
        uint64_t miss = 0;
        for (size_t k = 0; k <= P->n && miss < bmis; k++) {
            fstate f0 = fs;
            o.n = 0;
            emit_seg(fmt, syn, &fs, P->t, P->n, k, H, end, P->pad, P->npad, &o);
            const unsigned char *a = ops + P->seg[k];
            size_t an = P->seg[k + 1] - P->seg[k];
            if (o.n != an || memcmp(o.p, a, an)) {
                miss++;
                fs = f0;
                state_after(fmt, &fs, P->t, P->n, k, H, end, a, an);
            }
        }
        if (miss < bmis) { bmis = miss; best = syn; }
    }
    free(o.p);
    *mis = bmis;
    return best;
}

/* the coded size of the content's first bytes (to `stop`) with parameters P, the syntax not coded (SIZE_MAX: none) */
static size_t est_cost(model *m, rcoder *c, int fmt, const lzm_params *P, const parsed *in, const unsigned char *W, uint64_t H,
                       uint64_t dn, uint32_t stop)
{
    model_start(m, fmt, P, W, H, dn);
    m->stop = stop;
    m->est = 1;
    rc_enc_init(c);
    uint64_t ne = 0;
    if (run(m, c, in, NULL, NULL, NULL, NULL, H, &ne)) return SIZE_MAX;
    rc_enc_flush(c);
    return c->oom ? SIZE_MAX : c->on;
}

static int same_params(const lzm_params *a, const lzm_params *b)
{
    return a->finder == b->finder && a->far == b->far && a->minm == b->minm && a->hbits == b->hbits && a->skip == b->skip &&
           a->start == b->start && a->margin == b->margin && a->depth == b->depth;
}

/* the candidate parameter sets, cheapest first: the encoders whose ways the model knows */
static int candidates(int fmt, lzm_params *out)
{
    int n = 0;
    lzm_params p = default_params(fmt);
    if (IS_LZO(fmt)) {
        lzm_params q = p;
        q.finder = 1; q.minm = 3; q.start = 4; q.margin = 13;
        q.hbits = 15; out[n++] = q;                                 /* LZO 1's lzo1x_1 (and LZO Professional's) */
        q.hbits = 14; out[n++] = q;
        q = p;
        q.finder = 2; q.minm = 4; q.hbits = 14; q.skip = 5; q.start = 4; q.margin = 20;
        out[n++] = q;                                               /* LZO 2's lzo1x_1 */
    }
    /* a greedy parse: the longest of the nearest few candidates, the nearest of equal ones */
    for (uint8_t d = 1; d <= DEPTH_MAX; d *= 2) { p.depth = d; out[n++] = p; }
    p.depth = 4;
    p.far = 1; out[n++] = p;                                        /* ... of equal ones the farthest */
    if (IS_LZO(fmt)) { p.far = 0; p.minm = 3; out[n++] = p; }  /* ... with no 2-byte matches */
    return n;
}

static lzm_params estimate(model *m, rcoder *c, int fmt, const parsed *in, const unsigned char *W, uint64_t H, uint64_t dn,
                           const lzm_memory *mem)
{
    lzm_params cand[17];
    int n = candidates(fmt, cand), bi = -1;
    if (mem && mem->have) {
        /* the parameters the streams before took come first: kept while they code within the margin */
        int j = 0;
        for (int i = 0; i < n; i++) if (!same_params(&cand[i], &mem->p)) cand[j++] = cand[i];
        memmove(cand + 1, cand, (size_t)j * sizeof *cand);
        cand[0] = mem->p;
        n = j + 1;
    }
    uint32_t stop = (uint32_t)(H + (dn < EST_BYTES ? dn : EST_BYTES));
    size_t bs = SIZE_MAX, sz[17];
    for (int i = 0; i < n; i++) {
        sz[i] = est_cost(m, c, fmt, &cand[i], in, W, H, dn, stop);
        if (sz[i] < bs) { bs = sz[i]; bi = i; }
    }
    if (bi < 0) return default_params(fmt);
    /* the first (the memory's, then the cheapest to run) of the sets coding within 6% of the smallest (speed first) */
    size_t lim = bs + bs / 16 + 4;
    for (int i = 0; i < n; i++) if (sz[i] <= lim) return cand[i];
    return cand[bi];
}

int lzm_make(lzm_ctx *x, int fmt, const unsigned char *ops, size_t ops_n, const unsigned char *W, uint64_t hist, uint64_t dn,
             lzm_memory *mem, unsigned char **body, size_t *nbody, char *err, size_t errlen)
{
    *body = NULL;
    *nbody = 0;
    if (fmt < LZM_LZO1X || fmt > FMT_MAX) { seterr(err, errlen, "lzmodel: no format %d", fmt); return 0; }
    if (hist + dn > LZM_MAX || ops_n > LZM_MAX) { seterr(err, errlen, "lzmodel: a stream too long"); return 0; }
    parsed P;
    memset(&P, 0, sizeof P);
    rcoder c;
    memset(&c, 0, sizeof c);
    int rc = 0;
    unsigned char *escf = NULL;
    lzm_ctx *own = x ? NULL : lzm_ctx_new();
    if (!x && !(x = own)) { seterr(err, errlen, "lzmodel: out of memory"); return -1; }
    model *mp = &x->m;
    int r = IS_LZO(fmt) ? lzo_parse(ops, ops_n, hist, dn, &P, fmt == LZM_LZO1Y) : fmt == LZM_REFPACK ? rp_parse(ops, ops_n, hist, dn, &P)
                                                                                   : fmt == LZM_YAZ0 ? yz_parse(ops, ops_n, hist, dn, &P)
                                                                                   : qz_parse(ops, ops_n, hist, dn, &P);
    if (r == -2) { rc = -1; goto done; }
    if (r) { seterr(err, errlen, "lzmodel: the ops do not read"); goto done; }
    /* the matches must be the content's */
    for (size_t i = 0; i < P.n; i++) {
        const tk *t = &P.t[i];
        for (uint32_t j = 0; j < t->len; j++)
            if (W[t->pos + j] != W[t->pos - t->dist + j]) { seterr(err, errlen, "lzmodel: a match is not its content's"); goto done; }
    }
    /* the parameters: the memory's, or an estimate (the first streams, and now and then) */
    lzm_params prm;
    uint64_t mis;
    int syn = syn_choice(fmt, &P, ops, hist, hist + dn, &mis);
    if (mem && mem->have && (mem->streak >= 3 || dn < EST_SMALL) && (mem->made + mem->refused) % 64 != 0) {
        prm = mem->p;
    } else {
        prm = estimate(mp, &c, fmt, &P, W, hist, dn, mem);
        if (mem) {
            mem->estimates++;
            if (mem->have && same_params(&prm, &mem->p)) mem->streak++;
            else { mem->streak = 1; mem->have = 1; mem->p = prm; }
        }
    }
    prm.syn = (uint8_t)syn;
    escf = malloc(P.n + 1);
    if (!escf || escapes_of(fmt, syn, &P, ops, hist, hist + dn, escf)) { rc = -1; goto done; }
    uint64_t nesc;
    size_t best = code_with(mp, &c, fmt, &prm, &P, escf, ops, W, hist, dn, &nesc);
    if (c.oom) { rc = -1; goto done; }
    if (best == SIZE_MAX) { seterr(err, errlen, "lzmodel: %s", mp->why ? mp->why : "the stream does not code"); goto done; }
    {
        unsigned char hb[64];
        size_t hn = body_head(hb, fmt, &prm, ops_n, P.head);
        if ((uint64_t)(hn + P.head + best) * 5 > (uint64_t)ops_n * 4) {
            /* not clearly smaller than the ops (a fifth less at least): the caller keeps them */
            seterr(err, errlen, "lzmodel: a body of %zu bytes for %zu bytes of ops: not worth it", hn + P.head + best, ops_n);
            goto done;
        }
        unsigned char *b = malloc(hn + P.head + best);
        if (!b) { rc = -1; goto done; }
        memcpy(b, hb, hn);
        memcpy(b + hn, ops, P.head);
        memcpy(b + hn + P.head, c.o, best);
        size_t bn = hn + P.head + best;
        /* the check: the ops again from the body alone */
        bhead h;
        char e2[160];
        if (!(mem && mem->trust) &&
            (read_head(b, bn, &h) || decode_body(mp, &h, b, bn, W, hist, dn, &x->ops, e2, sizeof e2) || x->ops.n != ops_n ||
             memcmp(x->ops.p, ops, ops_n))) {
            free(b);
            seterr(err, errlen, "lzmodel: the body does not make the ops again");
            goto done;
        }
        *body = b;
        *nbody = bn;
        rc = 1;
        if (mem) { mem->made++; mem->escapes += nesc; }
    }
done:
    if (rc == 0 && mem) mem->refused++;
    if (rc < 0) seterr(err, errlen, "lzmodel: out of memory");
    lzm_ctx_free(own);
    parsed_free(&P);
    free(c.o);
    free(escf);
    return rc;
}
