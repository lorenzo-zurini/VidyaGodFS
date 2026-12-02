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
static const fmtinfo FI[5] = { { 0, 0, 0 }, { 2, 1u << 30, 49151 }, { 3, 1028, 131072 }, { 3, 273, 4096 }, { 2, 258, 131071 } };
#define FMT_MAX LZM_QLZ3

#define LZO_D2 1024u      /* an LZO1X 2-byte match, at most this far back */

/* whether the format sends a match of L bytes D back after `run` literals */
static inline int allowed(int fmt, uint32_t L, uint32_t D, uint32_t run)
{
    if (D == 0) return 0;
    switch (fmt) {
    case LZM_LZO1X: return L == 2 ? run >= 1 && run <= 3 && D <= LZO_D2 : L >= 3 && D <= 49151;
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
static int lz_next(lzcur *c, int *state, uint64_t *mlen, uint64_t *dist, uint64_t *lit)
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
        else { *dist = ((uint64_t)h << 2) + (t >> 2) + 2049; *mlen = 3; }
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
        *dist = ((uint64_t)h << 3) + ((t >> 2) & 7) + 1;
        *mlen = t < 128 ? 3 + ((t >> 5) & 1) : 5 + ((t >> 5) & 3);
        *lit = t & 3;
    }
    *state = (int)*lit;
    return 0;
}

static int lzo_parse(const unsigned char *ops, size_t n, uint64_t H, uint64_t dn, parsed *P)
{
    lzcur c = { ops, n, 0 };
    int state = -1;
    uint64_t o = H;
    P->head = 0;
    size_t starts_cap = 0;
    for (;;) {
        size_t start = c.i;
        uint64_t mlen, dist, lit;
        int r = lz_next(&c, &state, &mlen, &dist, &lit);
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
static void lzo_match(bbuf *o, int st, uint32_t L, uint32_t D, uint32_t lb, int syn)
{
    if (st < 0) st = 0;
    if (L == 2) {
        uint32_t off = D - 1;
        bb_put(o, ((off & 3) << 2) | lb);
        bb_put(o, off >> 2);
    } else if (L <= 8 && D <= 2048 && !(syn & 4)) {
        uint32_t off = D - 1;
        bb_put(o, ((L - 1) << 5) | ((off & 7) << 2) | lb);
        bb_put(o, off >> 3);
    } else if (!(syn & 5) && L == 3 && D <= 3072 && st == 4) {
        uint32_t off = D - 2049;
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
    if (fmt == LZM_LZO1X) {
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
            lzo_match(o, fs->st, m->len, m->dist, R <= 3 ? R : 0, syn);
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
    if (fmt == LZM_LZO1X) {
        lzcur c = { s, n, 0 };
        while (c.i < n) {
            uint64_t a, b, l;
            if (lz_next(&c, &fs->st, &a, &b, &l)) break;
        }
    } else if (fmt == LZM_YAZ0 || fmt == LZM_QLZ3) {
        /* items are the stream's whatever its bytes: count them */
        uint64_t pos = k ? T[k - 1].pos + T[k - 1].len : H, stop = k < M ? T[k].pos + T[k].len : end;
        fs->items += stop - pos - (k < M ? T[k].len - 1 : 0);
    }
}

/* ---- the match finder ------------------------------------------------------------------------------------------ */

#define HB 16u
#define RING (1u << 18)
#define RMASK (RING - 1)
#define RANK_MAX 16384u          /* chain steps a distance's rank may take (past them: the distance whole) */
#define LAZY_MAX 32u             /* a predicted match this long or longer: the next position is not looked at */

typedef struct ctxs {
    prob ism[7][5][3];            /* match or literal: the predicted length's class, the run, what the next position offers */
    prob lne[7][3], lgt[7][3];
    prob dne[7][3];
    gam gless, gmore, graw;
    prob resc[2];
    gam grank[2];
    prob dtree[64];
    prob esc[2];
    gam gesc;
    prob ebyte[256];
    prob pad;
} ctxs;

typedef struct model {
    int fmt;
    lzm_params P;
    const unsigned char *W;
    uint32_t base, end;           /* the first position a match may reach (the window's), the content's end */
    uint32_t *head, *prev;
    uint32_t *head2, *prev2;      /* the same over 2-byte keys (LZO1X's 2-byte matches) */
    uint32_t ins;                 /* positions below it are in the chains */
    uint32_t *slot;               /* finder 1 and 2: one position (+ 1) per hash, as a fast encoder keeps them */
    uint32_t next_search, lit0;   /* skipping: the next position the encoder looks at, where its literal run began */
    uint32_t dmax, lmax;
    uint32_t stop;                /* estimating: the content position it stops at (the syntax not coded) */
    int est;
    uint64_t esc_max;             /* an escape's bytes, at most (the ops') */
    ctxs X;
    uint64_t steps;
    const char *why;
} model;

static inline uint32_t h3(const unsigned char *q) { return (((uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16) * 2654435761u) >> (32 - HB); }

static inline void ins_to(model *m, uint32_t x)
{
    for (; m->ins < x; m->ins++) {
        uint32_t q = m->ins;
        if (q + 1 >= m->end) continue;
        if (m->head2) {
            uint32_t h2 = (uint32_t)m->W[q] | (uint32_t)m->W[q + 1] << 8;
            m->prev2[q & RMASK] = m->head2[h2];
            m->head2[h2] = q + 1;
        }
        if (q + 2 >= m->end) continue;
        uint32_t h = h3(m->W + q);
        m->prev[q & RMASK] = m->head[h];
        m->head[h] = q + 1;
    }
}

static inline uint32_t key2(const model *m, uint32_t p) { return (uint32_t)m->W[p] | (uint32_t)m->W[p + 1] << 8; }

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

/* The predicted match at p after `run` literals: the longest the format sends (of equal ones the nearest, or the
 * farthest), at least P.minm long; 0 when none. p must be in the chains' reach (ins_to(p) done). */
static uint32_t longest(model *m, uint32_t p, uint32_t run, uint32_t *dist)
{
    const lzm_params *P = &m->P;
    uint32_t maxl = maxlen_at(m, p), best = 0, bd = 0;
    *dist = 0;
    if (maxl < 2) return 0;
    uint32_t nice = P->nice < maxl ? P->nice : maxl;
    uint32_t lim = p - m->base > m->dmax ? p - m->dmax : m->base;
    if (maxl >= 3) {
        const unsigned char *s = m->W + p;
        uint32_t cur = m->head[h3(s)], chain = P->chain;
        while (cur && cur - 1 >= lim) {
            uint32_t q = cur - 1;
            const unsigned char *t = m->W + q;
            uint32_t at = P->far && best ? best - 1 : best;   /* (far: a candidate as long as the best is one too) */
            if (t[at] == s[at] && t[0] == s[0] && t[1] == s[1] && t[2] == s[2]) {
                uint32_t len = mlen(t, s, maxl);
                if ((len > best || (P->far && len == best)) && allowed(m->fmt, len, p - q, run)) {
                    best = len;
                    bd = p - q;
                    if (len >= nice && !P->far) break;
                }
            }
            if (!--chain) break;
            uint32_t nx = m->prev[q & RMASK];
            if (nx >= cur) break;
            cur = nx;
        }
        m->steps += P->chain - chain;
    }
    if (best < 3 && m->fmt == LZM_LZO1X && P->minm <= 2 && run >= 1 && run <= 3) {
        /* a 2-byte match, the nearest */
        uint32_t lim2 = p - m->base > LZO_D2 ? p - LZO_D2 : m->base, cur = m->head2[key2(m, p)];
        best = 0;
        if (cur && cur - 1 == p) cur = m->prev2[p & RMASK];
        if (cur && cur - 1 >= lim2) { best = 2; bd = p - (cur - 1); }
    }
    if (best < P->minm || best < FI[m->fmt].lmin) return 0;
    *dist = bd;
    return best;
}

/* A fast encoder's look at p (finder 1: LZO 1's lzo1x_1, its hash of 4 bytes and a 3-byte match, 4 when farther than
 * 2048; finder 2: LZO 2's, its multiplicative hash of 4 bytes and a 4-byte match): the match its slot gives, 0 when
 * none (*why: 1 a candidate that does not match, 2 no candidate). The slot then holds p. */
static uint32_t slot_look(model *m, uint32_t p, uint32_t *dist, int *why)
{
    const unsigned char *s = m->W + p;
    uint32_t mask = (1u << m->P.hbits) - 1, d;
    *dist = 0;
    *why = 2;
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
    *why = 1;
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
    *why = 0;
    *dist = off;
    return L;
}

/* the rank of distance D among the candidates at p of at least L bytes that the format sends, nearest first;
 * UINT32_MAX when they do not give it */
static uint32_t rank_of(model *m, uint32_t p, uint32_t L, uint32_t D, uint32_t run)
{
    uint32_t target = p - D, r = 0;
    if (L == 2) {
        if (!allowed(m->fmt, 2, D, run)) return UINT32_MAX;
        uint32_t cur = m->head2[key2(m, p)];
        while (cur) {
            uint32_t q = cur - 1;
            if (q == target) return r;
            if (q < target) break;
            if (q < p) r++;
            uint32_t nx = m->prev2[q & RMASK];
            if (nx >= cur) break;
            cur = nx;
        }
        return UINT32_MAX;
    }
    uint32_t lim = p - m->base > m->dmax ? p - m->dmax : m->base;
    const unsigned char *s = m->W + p;
    uint32_t cur = m->head[h3(s)];
    for (uint32_t steps = 0; cur && cur - 1 >= lim && steps < RANK_MAX; steps++) {
        uint32_t q = cur - 1;
        if (q == target) return r;
        if (q < target) break;
        const unsigned char *t = m->W + q;
        if (t[L - 1] == s[L - 1] && mlen(t, s, L) >= L && allowed(m->fmt, L, p - q, run)) r++;
        uint32_t nx = m->prev[q & RMASK];
        if (nx >= cur) break;
        cur = nx;
    }
    return UINT32_MAX;
}

/* the distance of the candidate of rank r (0: none) */
static uint32_t dist_of(model *m, uint32_t p, uint32_t L, uint32_t r, uint32_t run)
{
    if (L == 2) {
        uint32_t cur = m->head2[key2(m, p)];
        while (cur) {
            uint32_t q = cur - 1;
            if (q < p) {
                if (!allowed(m->fmt, 2, p - q, run)) return 0;
                if (!r) return p - q;
                r--;
            }
            uint32_t nx = m->prev2[q & RMASK];
            if (nx >= cur) break;
            cur = nx;
        }
        return 0;
    }
    uint32_t lim = p - m->base > m->dmax ? p - m->dmax : m->base;
    const unsigned char *s = m->W + p;
    uint32_t cur = m->head[h3(s)];
    for (uint32_t steps = 0; cur && cur - 1 >= lim && steps < RANK_MAX; steps++) {
        uint32_t q = cur - 1;
        const unsigned char *t = m->W + q;
        if (t[L - 1] == s[L - 1] && mlen(t, s, L) >= L && allowed(m->fmt, L, p - q, run)) { if (!r) return p - q; r--; }
        uint32_t nx = m->prev[q & RMASK];
        if (nx >= cur) break;
        cur = nx;
    }
    return 0;
}

static void ctx_init(ctxs *X)
{
    pinit((prob *)X, sizeof *X / sizeof(prob), 32768);
    pinit(&X->lne[0][0], sizeof X->lne / sizeof(prob), 58000);
    pinit(&X->dne[0][0], sizeof X->dne / sizeof(prob), 58000);
    pinit(&X->resc[0], 2, 62000);
    for (int i = 0; i < 2; i++) pinit(&X->grank[i].u[0], 1, 58000);
    pinit(&X->esc[0], 2, 63000);
    pinit(&X->pad, 1, 62000);
}

static int lclass(uint32_t L) { return L == 0 ? 0 : L == 2 ? 1 : L == 3 ? 2 : L <= 5 ? 3 : L <= 10 ? 4 : L <= 32 ? 5 : 6; }

/* ---- the run: every decision, coded (P given) or decoded (P NULL) ------------------------------------------------- */

typedef struct escs { uint32_t *at; uint32_t *len; size_t n, cap; bbuf bytes; } escs;

typedef struct run_out {
    parsed *P;                       /* decoding: the matches found (and the escapes in E) */
    escs *E;
} run_out;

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

/* One boundary's syntax as a body is made: the encoder's (fs goes on from it), or its actual bytes whole (an escape: fs
 * goes on from them). */
static int boundary(model *m, rcoder *c, int syn, fstate *fs, const tk *T, size_t M, size_t k, uint64_t H, const parsed *in,
                    const unsigned char *ops, bbuf *tmp, uint64_t *nesc)
{
    const unsigned char *act = ops + in->seg[k];
    size_t an = in->seg[k + 1] - in->seg[k];
    fstate f0 = *fs;
    tmp->n = 0;
    emit_seg(m->fmt, syn, fs, T, M, k, H, m->end, in->pad, in->npad, tmp);
    if (tmp->oom) { m->why = "out of memory"; return -1; }
    int isesc = tmp->n != an || memcmp(tmp->p, act, an) != 0;
    int r = esc_step(m, c, k == M, isesc ? act : NULL, an, NULL, (uint32_t)k, tmp, nesc);
    if (r > 0) {
        *fs = f0;
        state_after(m->fmt, fs, T, M, k, H, m->end, act, an);
    }
    return r;
}

/* Runs the model over the content [H, end). Coding: in is the parse (its matches, boundaries), ops the actual ops.
 * Decoding: out->P gets the matches, out->E the escapes; the boundaries' bytes are made after (emit). */
static int run(model *m, rcoder *c, int syn, const parsed *in, const unsigned char *ops, parsed *outP, escs *E, uint64_t H,
               uint64_t *nesc)
{
    int enc = !c->dec;
    ctxs *X = &m->X;
    uint32_t p = (uint32_t)H, run = 0;
    size_t k = 0;
    fstate fs = { -1, 0 };
    bbuf tmp = { 0 };
    const tk *T = enc ? in->t : NULL;
    size_t M = enc ? in->n : 0;
    int rc = -1;
    /* (decoding: the boundaries' bytes are made after every match is known, so `boundary` only codes there) */
    uint32_t L0 = 0, D0 = 0, nxtL = 0, nxtD = 0;
    int have_next = 0;
    while (p < m->end && p < m->stop) {
        ins_to(m, p);
        int lz = 0;
        if (m->P.finder) {
            /* a fast encoder looks at p only when it is not too near the end, nor skipped */
            int why = 2;
            L0 = 0;
            if (p >= m->next_search && p + m->P.margin < m->end && p + 4 <= m->end && p >= H + m->P.start) {
                L0 = slot_look(m, p, &D0, &why);
                m->next_search = p + 1 + (m->P.skip ? (p - m->lit0) >> m->P.skip : 0);
            }
            lz = L0 ? 0 : why;
        } else {
            if (have_next) { L0 = nxtL; D0 = nxtD; have_next = 0; }
            else L0 = longest(m, p, run, &D0);
            if (L0 && L0 < LAZY_MAX && p + 1 < m->end) {
                ins_to(m, p + 1);
                nxtL = longest(m, p + 1, run + 1, &nxtD);
                have_next = 1;
                lz = nxtL > L0 ? 2 : 1;
            }
        }
        int lb = lclass(L0), rb = run < 4 ? (int)run : 4;
        int ism = enc ? (k < M && T[k].pos == p) : 0;
        ism = rc_bit(c, &X->ism[lb][rb][lz], ism);
        if (!ism) {
            p++;
            run++;
            continue;   /* the next position's prediction was made (with run + 1) */
        }
        have_next = 0;
        uint32_t L = enc ? T[k].len : 0, D = enc ? T[k].dist : 0, maxl = maxlen_at(m, p);
        int cl = lz;
        if (L0) {
            if (!rc_bit(c, &X->lne[lb][cl], L != L0)) L = L0;
            else if (!rc_bit(c, &X->lgt[lb][cl], L > L0)) {
                uint32_t v = rc_gamma(c, &X->gless, enc ? L0 - 1 - L : 0);
                if (v + FI[m->fmt].lmin >= L0) { m->why = "a match shorter than the format's"; goto done; }
                L = L0 - 1 - v;
            } else {
                uint32_t v = rc_gamma(c, &X->gmore, enc ? L - L0 - 1 : 0);
                if (v >= maxl) { m->why = "a match past the content's end"; goto done; }
                L = L0 + 1 + v;
            }
        } else {
            uint32_t v = rc_gamma(c, &X->graw, enc ? L - FI[m->fmt].lmin : 0);
            if (v >= maxl) { m->why = "a match past the content's end"; goto done; }
            L = FI[m->fmt].lmin + v;
        }
        if (L > maxl || L < FI[m->fmt].lmin) { m->why = "a match the content cannot hold"; goto done; }
        int eq = L == L0;
        if (eq && !rc_bit(c, &X->dne[lb][cl], enc ? D != D0 : 0)) {
            D = D0;
        } else {
            uint32_t r = enc ? rank_of(m, p, L, D, run) : 0;
            if (!rc_bit(c, &X->resc[eq], r == UINT32_MAX)) {
                r = rc_gamma(c, &X->grank[eq], r);
                if (!enc) D = dist_of(m, p, L, r, run);
                if (!D) { m->why = "a distance the chain does not give"; goto done; }
            } else {
                uint32_t b = rc_tree(c, X->dtree, 5, enc ? (uint32_t)ilog2(D) : 0);
                if (b > 17) { m->why = "a distance too far"; goto done; }
                D = (1u << b) | rc_direct(c, enc ? D & ((1u << b) - 1) : 0, (int)b);
            }
        }
        if (D > p - m->base || !allowed(m->fmt, L, D, run)) { m->why = "a match the format does not send"; goto done; }
        if (!enc && tk_push(outP, p, L, D)) { m->why = "out of memory"; goto done; }
        /* the boundary this match ends (its syntax) */
        if (m->est) {
        } else if (enc) {
            if (boundary(m, c, syn, &fs, T, M, k, H, in, ops, &tmp, nesc) < 0) goto done;
        } else if (esc_step(m, c, 0, NULL, 0, E, (uint32_t)(outP->n - 1), &tmp, nesc) < 0) {
            goto done;
        }
        k++;
        p += L;
        run = 0;
        m->next_search = p;
        m->lit0 = p;
    }
    if (m->est) {
    } else if (enc) {
        if (k != M) { m->why = "the matches are not the content's"; goto done; }
        if (m->fmt == LZM_YAZ0 && in->npad) {
            if (rc_bit(c, &X->pad, in->pad != 0)) rc_direct(c, in->pad, in->npad);
        }
        if (boundary(m, c, syn, &fs, T, M, k, H, in, ops, &tmp, nesc) < 0) goto done;
    } else {
        if (m->fmt == LZM_YAZ0) {
            /* the pad's width is the stream's: items modulo 8 (known once every match is) */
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
           p->hbits <= 18 && p->skip <= 16 && p->nice >= 4 && p->chain >= 1 && p->chain <= 65535;
}

static lzm_params default_params(int fmt)
{
    lzm_params p;
    memset(&p, 0, sizeof p);
    p.finder = 0;
    p.minm = fmt == LZM_LZO1X ? 2 : 3;
    p.hbits = 14;
    p.nice = 65535;
    p.chain = 1024;
    return p;
}

static int model_alloc(model *m)
{
    memset(m, 0, sizeof *m);
    /* (a chain's entry is written before it is read: only the heads and the slots start cleared, in model_start) */
    m->head = malloc(sizeof(uint32_t) << HB);
    m->prev = malloc(sizeof(uint32_t) * RING);
    m->head2 = malloc(sizeof(uint32_t) << 16);
    m->prev2 = malloc(sizeof(uint32_t) * RING);
    m->slot = malloc(sizeof(uint32_t) << 18);
    return m->head && m->prev && m->head2 && m->prev2 && m->slot ? 0 : -1;
}

static void model_free(model *m)
{
    free(m->head); free(m->prev); free(m->head2); free(m->prev2); free(m->slot);
    m->head = m->prev = m->head2 = m->prev2 = m->slot = NULL;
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
    memset(m->head, 0, sizeof(uint32_t) << HB);
    memset(m->head2, 0, sizeof(uint32_t) << 16);
    if (P->finder) memset(m->slot, 0, sizeof(uint32_t) << P->hbits);
    m->next_search = m->lit0 = (uint32_t)H;
    m->ins = H > m->dmax ? (uint32_t)(H - m->dmax) : 0;
    m->steps = 0;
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
    n += put_v(b + n, p->nice);
    n += put_v(b + n, p->chain);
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
    i = 8;
    uint64_t nice, chain;
    if (get_v(b, n, &i, &nice) || get_v(b, n, &i, &chain) || get_v(b, n, &i, &h->ops_n) || get_v(b, n, &i, &h->nhead)) return -1;
    if (nice > 65535 || chain > 65535) return -1;
    h->p.nice = (uint16_t)nice;
    h->p.chain = (uint32_t)chain;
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
    if (run(m, &c, SYN_OF(h->fmt, &h->p), NULL, NULL, &P, &E, H, &nesc)) {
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
                : fmt == LZM_REFPACK ? rp_build(x->ops.p, x->ops.n, dec, dn, dst, cs)
                : fmt == LZM_YAZ0 ? yz_build(x->ops.p, x->ops.n, dec, dn, dst, cs) : lzt_qlz3_build(x->ops.p, x->ops.n, dec, dn, dst, cs);
        if (r) { seterr(err, errlen, "lzmodel: the ops do not make a stream of %zu bytes", cs); rc = -1; }
    }
    lzm_ctx_free(own);
    return rc;
}

/* the coded bytes of the parse with parameters P (SIZE_MAX: they do not code), into c->o */
static size_t code_with(model *m, rcoder *c, int fmt, const lzm_params *P, const parsed *in, const unsigned char *ops,
                        const unsigned char *W, uint64_t H, uint64_t dn, uint64_t *nesc)
{
    model_start(m, fmt, P, W, H, dn);
    rc_enc_init(c);
    *nesc = 0;
    if (run(m, c, SYN_OF(fmt, P), in, ops, NULL, NULL, H, nesc)) return SIZE_MAX;
    rc_enc_flush(c);
    return c->oom ? SIZE_MAX : c->on;
}

#define EST_BYTES (64u << 10)        /* the content an estimate of the parameters runs over */
#define EST_SMALL 4096u              /* below this much content a stream takes the parameters it is given */

/* The syntax that sends the most boundaries as the stream has them (LZO1X: its two choices; the others have one). */
static int syn_choice(int fmt, const parsed *P, const unsigned char *ops, uint64_t H, uint64_t end, uint64_t *mis)
{
    int best = 0, nsyn = fmt == LZM_LZO1X ? 8 : 1;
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
    if (run(m, c, P->syn, in, NULL, NULL, NULL, H, &ne)) return SIZE_MAX;
    rc_enc_flush(c);
    return c->oom ? SIZE_MAX : c->on;
}

static int same_params(const lzm_params *a, const lzm_params *b)
{
    return a->finder == b->finder && a->far == b->far && a->minm == b->minm && a->hbits == b->hbits && a->skip == b->skip &&
           a->start == b->start && a->margin == b->margin && a->nice == b->nice && a->chain == b->chain;
}

/* the candidate parameter sets: the encoders whose ways the model knows */
static int candidates(int fmt, lzm_params *out)
{
    int n = 0;
    lzm_params p = default_params(fmt);
    out[n++] = p;                                                   /* an optimal parse: the longest, the nearest */
    p.chain = 256; out[n++] = p;                                    /* ... found sooner */
    p.chain = 64; out[n++] = p;
    p = default_params(fmt);
    p.far = 1; out[n++] = p;                                        /* of equal candidates the farthest */
    p = default_params(fmt);
    if (fmt == LZM_LZO1X) {
        p.minm = 3; out[n++] = p;                                   /* ... with no 2-byte matches */
        p = default_params(fmt);
        p.finder = 1; p.minm = 3; p.start = 4; p.margin = 13;
        p.hbits = 15; out[n++] = p;                                 /* LZO 1's lzo1x_1 (and LZO Professional's) */
        p.hbits = 14; out[n++] = p;
        p = default_params(fmt);
        p.finder = 2; p.minm = 4; p.hbits = 14; p.skip = 5; p.start = 4; p.margin = 20;
        out[n++] = p;                                               /* LZO 2's lzo1x_1 */
        p.hbits = 15; out[n++] = p;
    } else {
        p.chain = 16; out[n++] = p;                                 /* a shallow search */
    }
    return n;
}

static lzm_params estimate(model *m, rcoder *c, int fmt, const parsed *in, const unsigned char *W, uint64_t H, uint64_t dn,
                           const lzm_memory *mem)
{
    lzm_params cand[16];
    int n = candidates(fmt, cand), bi = -1;
    if (mem && mem->have) {
        int dup = 0;
        for (int i = 0; i < n; i++) dup |= same_params(&cand[i], &mem->p);
        if (!dup && n < 16) { memmove(cand + 1, cand, (size_t)n * sizeof *cand); cand[0] = mem->p; n++; }
    }
    uint32_t stop = (uint32_t)(H + (dn < EST_BYTES ? dn : EST_BYTES));
    size_t bs = SIZE_MAX, sz[16];
    uint64_t steps[16];
    for (int i = 0; i < n; i++) {
        sz[i] = est_cost(m, c, fmt, &cand[i], in, W, H, dn, stop);
        steps[i] = m->steps;
        if (sz[i] < bs) { bs = sz[i]; bi = i; }
    }
    if (bi < 0) return default_params(fmt);
    /* of the sets coding within 2% of the smallest, the one whose searches take the fewest steps (rebuilding runs the
     * same searches) */
    size_t lim = bs + bs / 50 + 4;
    int pick = bi;
    for (int i = 0; i < n; i++)
        if (sz[i] <= lim && steps[i] < steps[pick]) pick = i;
    return cand[pick];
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
    lzm_ctx *own = x ? NULL : lzm_ctx_new();
    if (!x && !(x = own)) { seterr(err, errlen, "lzmodel: out of memory"); return -1; }
    model *mp = &x->m;
    int r = fmt == LZM_LZO1X ? lzo_parse(ops, ops_n, hist, dn, &P) : fmt == LZM_REFPACK ? rp_parse(ops, ops_n, hist, dn, &P)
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
    uint64_t nesc;
    size_t best = code_with(mp, &c, fmt, &prm, &P, ops, W, hist, dn, &nesc);
    if (c.oom) { rc = -1; goto done; }
    if (best == SIZE_MAX) { seterr(err, errlen, "lzmodel: %s", mp->why ? mp->why : "the stream does not code"); goto done; }
    {
        unsigned char hb[64];
        size_t hn = body_head(hb, fmt, &prm, ops_n, P.head);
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
    return rc;
}
