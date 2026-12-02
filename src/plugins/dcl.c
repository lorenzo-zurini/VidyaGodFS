/* dcl.c - PKWARE DCL implode streams: explode, and implode exactly as PKWARE's implode (dcl.h). The implode is adapted
 * from StormLib's pklib (src/pklib/implode.c, Ladislav Zezula's reimplementation of PKWARE's), under its licence:
 *
 * The MIT License (MIT)
 * Copyright (c) 1999-2013 Ladislav Zezula
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
 * documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit
 * persons to whom the Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
 * WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
 * OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
#include "dcl.h"

#include <stdlib.h>
#include <string.h>

typedef unsigned char u8;

/* ---- the format's codes ----------------------------------------------------------------------------------------- */

/* code lengths, as runs (count, length): the ASCII literals (256), the distance codes (64); the length codes (16) */
static const u8 ASC_RUNS[][2] = {
    { 1, 11 }, { 8, 12 }, { 1, 8 }, { 1, 7 }, { 2, 12 }, { 1, 7 }, { 12, 12 }, { 1, 13 }, { 5, 12 }, { 1, 4 }, { 1, 10 },
    { 1, 8 }, { 1, 12 }, { 1, 10 }, { 1, 12 }, { 1, 10 }, { 1, 8 }, { 2, 7 }, { 1, 8 }, { 1, 9 }, { 1, 7 }, { 1, 6 },
    { 1, 7 }, { 1, 8 }, { 1, 7 }, { 1, 6 }, { 4, 7 }, { 1, 8 }, { 2, 7 }, { 2, 8 }, { 1, 12 }, { 1, 11 }, { 1, 7 },
    { 1, 9 }, { 1, 11 }, { 1, 12 }, { 1, 6 }, { 1, 7 }, { 2, 6 }, { 1, 5 }, { 1, 7 }, { 2, 8 }, { 1, 6 }, { 1, 11 },
    { 1, 9 }, { 1, 6 }, { 1, 7 }, { 2, 6 }, { 1, 7 }, { 1, 11 }, { 3, 6 }, { 1, 7 }, { 1, 9 }, { 1, 8 }, { 2, 9 },
    { 1, 11 }, { 1, 8 }, { 1, 11 }, { 1, 9 }, { 1, 12 }, { 1, 8 }, { 1, 12 }, { 1, 5 }, { 3, 6 }, { 1, 5 }, { 3, 6 },
    { 1, 5 }, { 1, 11 }, { 1, 7 }, { 1, 5 }, { 1, 6 }, { 2, 5 }, { 1, 6 }, { 1, 10 }, { 4, 5 }, { 1, 8 }, { 1, 7 },
    { 2, 8 }, { 1, 10 }, { 2, 11 }, { 3, 12 }, { 48, 13 }, { 48, 12 }, { 1, 13 }, { 1, 12 }, { 3, 13 }, { 1, 12 },
    { 3, 13 }, { 1, 12 }, { 4, 13 }, { 1, 12 }, { 3, 13 }, { 3, 12 }, { 11, 13 },
};
static const u8 DIST_RUNS[][2] = { { 1, 2 }, { 2, 4 }, { 4, 5 }, { 15, 6 }, { 26, 7 }, { 16, 8 } };
static const u8 LEN_LEN[16] = { 3, 2, 3, 3, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 7, 7 };
/* a length code's extra bits: 0 for the first 8, then 1 to 8 (its base: the sum of the sizes before it) */
static unsigned len_extra(unsigned i) { return i < 8 ? 0 : i - 7; }
static unsigned len_base(unsigned i) { return i < 8 ? i : 8 + (1u << (i - 7)) - 2; }

#define MAXL 13

typedef struct code {
    unsigned n;              /* symbols */
    u8 len[256];
    uint16_t sent[256];      /* the code as sent: its bits inverted, its first bit lowest */
    uint16_t cnt[MAXL + 1];  /* codes per length */
    uint16_t sym[256];       /* symbols by (length, symbol) */
} code;

static void code_make(code *c, unsigned n, const u8 *lens)
{
    memset(c, 0, sizeof *c);
    c->n = n;
    memcpy(c->len, lens, n);
    for (unsigned s = 0; s < n; ++s) c->cnt[lens[s]]++;
    unsigned k = 0, v = 0;
    for (unsigned l = 1; l <= MAXL; ++l) {
        v <<= 1;
        for (unsigned s = 0; s < n; ++s) {
            if (lens[s] != l) continue;
            unsigned inv = ~v & ((1u << l) - 1), r = 0;
            for (unsigned b = 0; b < l; ++b) r |= ((inv >> b) & 1) << (l - 1 - b);
            c->sent[s] = (uint16_t)r;
            c->sym[k++] = (uint16_t)s;
            ++v;
        }
    }
}

static void runs(u8 *lens, const u8 (*r)[2], size_t nr)
{
    size_t k = 0;
    for (size_t i = 0; i < nr; ++i)
        for (unsigned j = 0; j < r[i][0]; ++j) lens[k++] = r[i][1];
}

static void codes_make(code *asc, code *len, code *dist)
{
    u8 l[256];
    if (asc) { runs(l, ASC_RUNS, sizeof ASC_RUNS / sizeof *ASC_RUNS); code_make(asc, 256, l); }
    code_make(len, 16, LEN_LEN);
    runs(l, DIST_RUNS, sizeof DIST_RUNS / sizeof *DIST_RUNS);
    code_make(dist, 64, l);
}

#define MAXREP 0x204u              /* the longest repetition */
#define WINSZ 0x2204u              /* the window: dictionary (up to 4 KiB), a 4 KiB load, MAXREP ahead */
#define OFFS WINSZ                 /* after the window: the sorted pair positions, 16-bit little-endian */
#define NHASH 0x900u

typedef struct imp {
    u8 mem[WINSZ + 2 * WINSZ];
    uint16_t first[NHASH];         /* per pair hash: where its positions begin in the sorted list */
    uint16_t kmp[MAXREP + 2];      /* the repetition's own prefix links */
    u8 obuf[0x802];
    unsigned ob, obits;
    unsigned dist;                 /* the found repetition's distance, minus 1 */
    unsigned dsize, dbits;
    u8 lbits[0x306];               /* per literal (0-255) and length (2-519 at 254 + length): bits and code */
    uint16_t lcode[0x306];
    u8 dcbits[64], dccode[64];
    const u8 *in;
    size_t inn, inat;
    u8 *out;
    size_t cap, len;
} imp;

struct dcl {
    imp s;                         /* implode's state: cleared before every implode */
    code asc, lc, dc;
    uint16_t lt[128], dt[256], at[1u << MAXL];   /* explode's lookups */
};


/* ---- explode ------------------------------------------------------------------------------------------------------- */

/* the bits after the header, lowest first, through a 64-bit accumulator (bits past the input's end read as 0) */
typedef struct bits { const u8 *p; size_t n, pos; uint64_t acc; unsigned have; } bits;

static inline void fill(bits *b)
{
    while (b->have <= 56) {
        if (b->pos < b->n) b->acc |= (uint64_t)b->p[b->pos] << b->have;
        b->pos++;
        b->have += 8;
    }
}

static inline unsigned take(bits *b, unsigned k)
{
    if (b->have < k) fill(b);
    unsigned v = (unsigned)(b->acc & ((1u << k) - 1));
    b->acc >>= k;
    b->have -= k;
    return v;
}

/* PKWARE's reader keeps 8 bits loaded past those it has taken */
static inline int held(const bits *b)
{
    uint64_t at = (uint64_t)b->pos * 8 - b->have;
    return (at + 7) / 8 + 1 <= b->n;
}

/* a lookup by the next `w` bits: symbol | length << 9 */
typedef struct look { unsigned w; const uint16_t *t; } look;

static void look_make(const code *c, unsigned w, uint16_t *t)
{
    for (unsigned s = 0; s < c->n; ++s)
        for (unsigned k = 0; k < (1u << (w - c->len[s])); ++k) t[c->sent[s] | k << c->len[s]] = (uint16_t)(s | c->len[s] << 9);
}

dcl *dcl_new(void)
{
    dcl *w = calloc(1, sizeof *w);
    if (!w) return NULL;
    codes_make(&w->asc, &w->lc, &w->dc);
    look_make(&w->lc, 7, w->lt);
    look_make(&w->dc, 8, w->dt);
    look_make(&w->asc, MAXL, w->at);
    return w;
}

void dcl_free(dcl *w) { free(w); }

static inline unsigned decode(bits *b, const look *l)
{
    if (b->have < l->w) fill(b);
    unsigned e = l->t[b->acc & ((1u << l->w) - 1)];
    b->acc >>= e >> 9;
    b->have -= e >> 9;
    return e & 511;
}

int dcl_explode(dcl *w, const unsigned char *src, size_t n, unsigned char *dst, size_t cap, size_t *len)
{
    if (n < 5) return -1;
    unsigned mode = src[0], dbits = src[1];
    if (dbits < 4 || dbits > 6 || mode > 1) return -1;
    const look ll = { 7, w->lt }, dl = { 8, w->dt }, al = { MAXL, w->at };
    bits b = { src + 2, n - 2, 0, 0, 0 };
    size_t o = 0;
    for (;;) {
        unsigned f = take(&b, 1);
        if (!held(&b)) return -1;
        if (!f) {
            unsigned v = mode ? decode(&b, &al) : take(&b, 8);
            if (!held(&b) || o >= cap) return -1;
            dst[o++] = (u8)v;
            continue;
        }
        unsigned li = decode(&b, &ll);
        if (!held(&b)) return -1;
        unsigned eb = len_extra(li), ex = take(&b, eb);
        if (li == 15 && ex == 255) break;   /* the end marker (its extra bits may run past the input) */
        if (!held(&b)) return -1;
        size_t ml = len_base(li) + ex + 2;
        unsigned dcode = decode(&b, &dl);
        if (!held(&b)) return -1;
        unsigned lowb = ml == 2 ? 2 : dbits;
        size_t dist = (((size_t)dcode << lowb) | take(&b, lowb)) + 1;
        if (!held(&b) || ml > cap - o) return -1;
        if (dist <= o) {
            const u8 *m = dst + o - dist;
            for (size_t k = 0; k < ml; ++k) dst[o + k] = m[k];
            o += ml;
        } else {
            for (size_t k = 0; k < ml; ++k, ++o) dst[o] = o >= dist ? dst[o - dist] : 0;
        }
    }
    *len = o;
    return 0;
}

/* ---- implode -------------------------------------------------------------------------------------------------------- */



static inline unsigned pair_hash(const u8 *m, unsigned i) { return m[i] * 4u + m[i + 1] * 5u; }
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
static inline unsigned offs_at(const imp *w, unsigned k) { uint16_t v; memcpy(&v, w->mem + OFFS + 2 * k, 2); return v; }
static inline void offs_put(imp *w, unsigned k, unsigned v) { uint16_t x = (uint16_t)v; memcpy(w->mem + OFFS + 2 * k, &x, 2); }
#else
static inline unsigned offs_at(const imp *w, unsigned k) { return w->mem[OFFS + 2 * k] | (unsigned)w->mem[OFFS + 2 * k + 1] << 8; }
static inline void offs_put(imp *w, unsigned k, unsigned v) { w->mem[OFFS + 2 * k] = (u8)v; w->mem[OFFS + 2 * k + 1] = (u8)(v >> 8); }
#endif

/* the positions [b, e) sorted by pair hash, then position; first[] at each hash's start */
static void sort_pairs(imp *w, unsigned b, unsigned e)
{
    uint16_t *f = w->first;
    memset(f, 0, sizeof w->first);
    for (unsigned i = b; i < e; ++i) f[pair_hash(w->mem, i)]++;
    uint16_t sum = 0;
    for (unsigned h = 0; h < NHASH; ++h) { sum = (uint16_t)(sum + f[h]); f[h] = sum; }
    for (unsigned i = e; i-- > b;) {
        unsigned h = pair_hash(w->mem, i);
        f[h]--;
        offs_put(w, f[h], i);
    }
}

static void emit(imp *w, const u8 *p, size_t k)
{
    if (w->len < w->cap) memcpy(w->out + w->len, p, w->cap - w->len < k ? w->cap - w->len : k);
    w->len += k;
}

static void flush_out(imp *w)
{
    emit(w, w->obuf, 0x800);
    u8 s1 = w->obuf[0x800], s2 = w->obuf[w->ob];
    w->ob -= 0x800;
    memset(w->obuf, 0, sizeof w->obuf);
    if (w->ob) w->obuf[0] = s1;
    if (w->obits) w->obuf[w->ob] = s2;
}

/* nb bits of v (v may hold more bits above them: PKWARE's coder lets them through to the next byte, as here) */
static void put_bits(imp *w, unsigned nb, unsigned long v)
{
    if (nb > 8) {
        put_bits(w, 8, v);
        v >>= 8;
        nb -= 8;
    }
    unsigned ob = w->obits;
    w->obuf[w->ob] |= (u8)(v << ob);
    w->obits += nb;
    if (w->obits > 8) {
        w->ob++;
        v >>= 8 - ob;
        w->obuf[w->ob] = (u8)v;
        w->obits &= 7;
    } else {
        w->obits &= 7;
        if (!w->obits) w->ob++;
    }
    if (w->ob >= 0x800) flush_out(w);
}

/* the longest repetition of the bytes at `in` within the dictionary (the most recent of the longest), as PKWARE finds
 * it: its length (0: none), its distance minus 1 in w->dist */
static unsigned find_rep(imp *w, unsigned in)
{
    const u8 *m = w->mem;
    const unsigned h = pair_hash(m, in), lowest = (uint16_t)(in - w->dsize + 1), limit = in - 1;
    unsigned k = w->first[h];
    if (offs_at(w, k) < lowest) {
        while (offs_at(w, k) < lowest) ++k;
        w->first[h] = (uint16_t)k;
    }
    unsigned prev = offs_at(w, k);
    if (prev >= limit) return 0;
    unsigned rep = 1, eq = 0;
    for (;;) {
        if (m[in] == m[prev] && m[in + rep - 1] == m[prev + rep - 1]) {
            /* the pair is taken as equal (its hash is): the count goes on from its third byte */
            unsigned p = prev + 1, q = in + 1;
            eq = 2;
            while (eq < MAXREP) {
                ++p;
                ++q;
                if (m[p] != m[q]) break;
                ++eq;
            }
            if (eq >= rep) {
                w->dist = in - p + eq - 1;
                if ((rep = eq) > 10) break;
            }
        }
        ++k;
        prev = offs_at(w, k);
        if (prev >= limit) return rep >= 2 ? rep : 0;
    }
    if (eq == MAXREP) {
        w->dist--;
        return eq;
    }
    if (offs_at(w, k + 1) >= limit) return rep;
    /* a longer repetition at a later occurrence: occurrences that reach the end of the one found, by the found bytes'
     * own prefix links */
    uint16_t *kmp = w->kmp;
    kmp[0] = 0xFFFF;
    kmp[1] = 0;
    uint16_t di = 0;
    unsigned oir = 1;
    while (oir < rep) {
        if (m[in + oir] != m[in + di]) {
            di = kmp[di];
            if (di != 0xFFFF) continue;
        }
        kmp[++oir] = ++di;
    }
    prev = offs_at(w, k);
    unsigned pend = prev + rep, rep2 = rep;
    for (;;) {
        rep2 = kmp[rep2];
        if (rep2 == 0xFFFF) rep2 = 0;
        do {
            ++k;
            prev = offs_at(w, k);
            if (prev >= limit) return rep;
        } while (prev + rep2 < pend);
        const u8 pre = m[in + rep - 2];
        if (pre == m[prev + rep - 2]) {
            if (prev + rep2 != pend) {
                pend = prev;
                rep2 = 0;
            }
        } else {
            do {
                ++k;
                prev = offs_at(w, k);
                if (prev >= limit) return rep;
            } while (m[prev + rep - 2] != pre || m[prev] != m[in]);
            pend = prev + 2;
            rep2 = 2;
        }
        while (m[pend] == m[in + rep2]) {
            if (++rep2 >= MAXREP) break;
            ++pend;
        }
        if (rep2 >= rep) {
            w->dist = in - prev - 1;
            if ((rep = rep2) == MAXREP) return rep;
            while (oir < rep2) {
                if (m[in + oir] != m[in + di]) {
                    di = kmp[di];
                    if (di != 0xFFFF) continue;
                }
                kmp[++oir] = ++di;
            }
        }
    }
}

static void put_lit(imp *w, unsigned c) { put_bits(w, w->lbits[c], w->lcode[c]); }

static void put_rep(imp *w, unsigned rep)
{
    put_bits(w, w->lbits[rep + 0xFE], w->lcode[rep + 0xFE]);
    if (rep == 2) {
        put_bits(w, w->dcbits[w->dist >> 2], w->dccode[w->dist >> 2]);
        put_bits(w, 2, w->dist & 3);
    } else {
        put_bits(w, w->dcbits[w->dist >> w->dbits], w->dccode[w->dist >> w->dbits]);
        put_bits(w, w->dbits, w->dist & (w->dsize / 64 - 1));
    }
}

/* up to k input bytes into the window at `at` */
static size_t load(imp *w, unsigned at, size_t k)
{
    size_t r = w->inn - w->inat < k ? w->inn - w->inat : k;
    memcpy(w->mem + at, w->in + w->inat, r);
    w->inat += r;
    return r;
}

static void tables(imp *w, const dcl *cd, unsigned mode)
{
    const code *const asc = &cd->asc, *const lc = &cd->lc, *const dc = &cd->dc;
    for (unsigned c = 0; c < 256; ++c) {
        /* a literal: a 0 flag bit, then its 8 bits or its code */
        w->lbits[c] = (u8)(mode ? asc->len[c] + 1 : 9);
        w->lcode[c] = (uint16_t)((mode ? asc->sent[c] : c) * 2);
    }
    unsigned k = 0x100;
    for (unsigned i = 0; i < 16; ++i)
        for (unsigned e = 0; e < (1u << len_extra(i)); ++e, ++k) {
            /* a length: a 1 flag bit, its code, its extra bits */
            w->lbits[k] = (u8)(len_extra(i) + lc->len[i] + 1);
            w->lcode[k] = (uint16_t)((e << (lc->len[i] + 1)) | (unsigned)lc->sent[i] * 2 | 1);
        }
    for (unsigned i = 0; i < 64; ++i) {
        w->dcbits[i] = dc->len[i];
        w->dccode[i] = (u8)dc->sent[i];
    }
}

int dcl_implode(dcl *c, const unsigned char *in, size_t n, unsigned mode, unsigned dbits, unsigned char *out, size_t cap,
                size_t *len)
{
    if (mode > 1 || dbits < 4 || dbits > 6) return -1;
    imp *w = &c->s;
    /* the work area starts cleared: PKWARE's search reads bytes past the input, which then hold what this call put */
    memset(w, 0, sizeof *w);
    w->dbits = dbits;
    w->dsize = 64u << dbits;
    w->in = in;
    w->inn = n;
    w->out = out;
    w->cap = cap;
    tables(w, c, mode);
    const unsigned ds = w->dsize;
    unsigned ip = ds + MAXREP;
    int ended = 0, phase = 0;
    w->obuf[0] = (u8)mode;
    w->obuf[1] = (u8)dbits;
    w->ob = 2;
    while (!ended) {
        size_t got = load(w, ds + MAXREP, 0x1000);
        if (got < 0x1000) {
            if (got == 0 && phase == 0) break;
            ended = 1;
        }
        unsigned iend = ds + (unsigned)got + (ended ? MAXREP : 0);
        if (phase == 0) {
            sort_pairs(w, ip, iend + 1);
            phase = ds == 0x1000 ? 1 : 2;
        } else if (phase == 1) {
            sort_pairs(w, ip - ds + MAXREP, iend + 1);
            phase = 2;
        } else {
            sort_pairs(w, ip - ds, iend + 1);
        }
        while (ip < iend) {
            unsigned rep = find_rep(w, ip);
            while (rep) {
                if (rep == 2 && w->dist >= 0x100) break;
                if (ended && ip + rep > iend) {
                    rep = iend - ip;
                    if (rep < 2 || (rep == 2 && w->dist >= 0x100)) break;
                    goto put;
                }
                if (rep >= 8 || ip + 1 >= iend) goto put;
                {
                    /* one byte later: a repetition 2 longer, or 1 longer when this one is 128 or more back */
                    unsigned srep = rep, sdist = w->dist;
                    rep = find_rep(w, ip + 1);
                    if (rep > srep && (rep > srep + 1 || sdist > 0x80)) {
                        put_lit(w, w->mem[ip]);
                        ++ip;
                        continue;
                    }
                    rep = srep;
                    w->dist = sdist;
                }
put:
                put_rep(w, rep);
                ip += rep;
                goto next;
            }
            put_lit(w, w->mem[ip]);
            ++ip;
next:;
        }
        if (!ended) {
            ip -= 0x1000;
            memmove(w->mem, w->mem + 0x1000, ds + MAXREP);
        }
    }
    put_bits(w, w->lbits[0x305], w->lcode[0x305]);
    if (w->obits) w->ob++;
    emit(w, w->obuf, w->ob);
    *len = w->len;
    return 0;
}
