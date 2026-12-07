/* d7z.c - 7-Zip's Deflate encoder, emulated (d7z.h): deflate.h's unit kind 4.
 *
 * Clean-room: written from the encoder's observable behaviour and RFC 1951 (see d7z.h); 7-Zip's Deflate encoder source
 * (LGPL) was not read or copied. Two pieces are adapted from the LZMA SDK, whose author placed them in the public domain:
 *
 *   LzFind.c -- Match finder for LZ algorithms : Igor Pavlov : Public domain
 *     the binary-tree match finder over 3-byte "Zip" hashes (Bt3Zip_MatchFinder_GetMatches, GetMatchesSpec1), fitted
 *     to one buffer in memory;
 *   HuffEnc.c -- functions for Huffman encoding : 2023-03-04 : Igor Pavlov : Public domain
 *     Huffman_Generate, its symbols sorted with qsort (the same order: by count, then symbol).
 */
#include "d7z.h"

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

/* ---- the emulation's constants (D7Z_VERSION 1) ----------------------------------------------------------------- */

#define FAST_BYTES 32u
#define CYCLES 32u
#define WINDOW 32768u
#define NOPT 4096u
#define BLOCK_TOKENS 11264u
#define BLOCK_BYTES 60923u
#define PRICE_UNIT 16u
#define ZERO_LITLEN (11u * PRICE_UNIT)
#define ZERO_DIST (6u * PRICE_UNIT)
#define INIT_LIT 140u
#define INIT_LEN 104u
#define INIT_DIST 80u
#define RING 8192u                         /* positions whose matches are kept */
#define MAXPAIRS 40u

static const uint16_t LBASE[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t LEXTRA[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t DBASE[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t DEXTRA[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
static const uint8_t CLORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

static uint8_t lslot_tab[259];
static uint8_t dslot_lo[512], dslot_hi[256];
static int tables_ready;

static void tables(void)
{
    if (tables_ready) return;
    for (int s = 0, L = 3; s < 29; s++) for (; L < (s < 28 ? LBASE[s + 1] : 259); L++) lslot_tab[L] = (uint8_t)s;
    lslot_tab[258] = 28;
    for (int s = 0; s < 30; s++)
        for (uint32_t d = DBASE[s]; d < (s < 29 ? DBASE[s + 1] : 32769u); d++) {
            if (d <= 512) dslot_lo[d - 1] = (uint8_t)s;
            else dslot_hi[(d - 1) >> 7] = (uint8_t)s;
        }
    tables_ready = 1;
}
static unsigned dslot(uint32_t d) { return d <= 512 ? dslot_lo[d - 1] : dslot_hi[(d - 1) >> 7]; }

/* ---- Huffman codes (adapted from the LZMA SDK's HuffEnc.c, public domain) ------------------------------------- */

#define HB 10u
#define HMASK ((1u << HB) - 1)

static int cmp_u32(const void *a, const void *b) { uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b; return x < y ? -1 : x > y; }

/* lens of numSymbols symbols (<= 1024) from their counts, no code longer than maxLen */
static void huffman(const uint32_t *freqs, uint8_t *lens, unsigned numSymbols, unsigned maxLen)
{
    uint32_t p[1024], num = 0;
    for (unsigned i = 0; i < numSymbols; i++) {
        uint32_t f = freqs[i];
        if (f == 0) lens[i] = 0;
        else p[num++] = i | (f << HB);
    }
    qsort(p, num, sizeof p[0], cmp_u32);
    if (num < 2) {
        unsigned minCode = 0, maxCode = 1;
        if (num == 1) { maxCode = p[0] & HMASK; if (maxCode == 0) maxCode++; }
        lens[minCode] = lens[maxCode] = 1;
        return;
    }
    uint32_t b = 0, e = 0, i = 0;
    do {
        uint32_t n, m, freq;
        n = (i != num && (b == e || (p[i] >> HB) <= (p[b] >> HB))) ? i++ : b++;
        freq = p[n] & ~HMASK;
        p[n] = (p[n] & HMASK) | (e << HB);
        m = (i != num && (b == e || (p[i] >> HB) <= (p[b] >> HB))) ? i++ : b++;
        freq += p[m] & ~HMASK;
        p[m] = (p[m] & HMASK) | (e << HB);
        p[e] = (p[e] & HMASK) | freq;
        e++;
    } while (num - e > 1);
    uint32_t lc[17] = { 0 };
    p[--e] &= HMASK;
    lc[1] = 2;
    while (e != 0) {
        uint32_t len = (p[p[--e] >> HB] >> HB) + 1;
        p[e] = (p[e] & HMASK) | (len << HB);
        if (len >= maxLen) for (len = maxLen - 1; lc[len] == 0; len--) {}
        lc[len]--;
        lc[len + 1] += 2;
    }
    i = 0;
    for (uint32_t len = maxLen; len != 0; len--)
        for (uint32_t k = lc[len]; k != 0; k--) lens[p[i++] & HMASK] = (uint8_t)len;
}

/* canonical codes, bit-reversed for writing */
static void codes_of(const uint8_t *lens, unsigned n, uint16_t *code)
{
    unsigned cnt[16] = { 0 }, next[16];
    for (unsigned i = 0; i < n; i++) cnt[lens[i]]++;
    cnt[0] = 0;
    unsigned c = 0;
    for (unsigned b = 1; b < 16; b++) { c = (c + cnt[b - 1]) << 1; next[b] = c; }
    for (unsigned i = 0; i < n; i++) {
        unsigned L = lens[i], v = 0;
        if (!L) { code[i] = 0; continue; }
        unsigned x = next[L]++;
        for (unsigned k = 0; k < L; k++) { v = (v << 1) | (x & 1); x >>= 1; }
        code[i] = (uint16_t)v;
    }
}

/* ---- the match finder (adapted from the LZMA SDK's LzFind.c, public domain) ----------------------------------- */

typedef struct finder {
    const uint8_t *buf;
    uint32_t n;                            /* the content's bytes */
    uint32_t next;                         /* the next position to visit (0-based) */
    uint32_t *hash;                        /* 65536 */
    uint32_t *son;                         /* 2 * (WINDOW + 1) */
    uint32_t crc[256];
    uint32_t *pairs;                       /* RING * 2 * MAXPAIRS: each position's (len, dist), longest last */
    uint8_t *npairs;                       /* RING */
} finder;

static void finder_free(finder *f) { free(f->hash); free(f->son); free(f->pairs); free(f->npairs); memset(f, 0, sizeof *f); }

static int finder_init(finder *f, const uint8_t *buf, uint32_t n)
{
    memset(f, 0, sizeof *f);
    f->buf = buf;
    f->n = n;
    f->hash = calloc(65536, sizeof *f->hash);
    f->son = calloc(2 * (size_t)(WINDOW + 1), sizeof *f->son);
    f->pairs = malloc((size_t)RING * 2 * MAXPAIRS * sizeof *f->pairs);
    f->npairs = malloc(RING);
    if (!f->hash || !f->son || !f->pairs || !f->npairs) { finder_free(f); return -1; }
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t r = i;
        for (int j = 0; j < 8; j++) r = (r >> 1) ^ (0xEDB88320u & (0u - (r & 1)));
        f->crc[i] = r;
    }
    return 0;
}

/* LzFind's GetMatchesSpec1: the binary tree at this position updated, its matches longer than maxLen written as (len,
 * delta - 1) pairs */
static uint32_t *spec1(uint32_t lenLimit, uint32_t curMatch, uint32_t pos, const uint8_t *cur, uint32_t *son, uint32_t cbp,
                       uint32_t cbs, uint32_t cutValue, uint32_t *d, uint32_t maxLen)
{
    uint32_t *ptr0 = son + ((size_t)cbp << 1) + 1, *ptr1 = son + ((size_t)cbp << 1);
    unsigned len0 = 0, len1 = 0;
    uint32_t cmCheck = pos < cbs ? 0 : pos - cbs;
    if (cmCheck < curMatch)
        do {
            const uint32_t delta = pos - curMatch;
            uint32_t *pair = son + ((size_t)(cbp - delta + (cbp < delta ? cbs : 0)) << 1);
            const uint8_t *pb = cur - delta;
            unsigned len = len0 < len1 ? len0 : len1;
            const uint32_t pair0 = pair[0];
            if (pb[len] == cur[len]) {
                if (++len != lenLimit && pb[len] == cur[len])
                    while (++len != lenLimit)
                        if (pb[len] != cur[len]) break;
                if (maxLen < len) {
                    maxLen = len;
                    *d++ = len;
                    *d++ = delta - 1;
                    if (len == lenLimit) { *ptr1 = pair0; *ptr0 = pair[1]; return d; }
                }
            }
            if (pb[len] < cur[len]) { *ptr1 = curMatch; curMatch = pair[1]; ptr1 = pair + 1; len1 = len; }
            else { *ptr0 = curMatch; curMatch = pair[0]; ptr0 = pair; len0 = len; }
        } while (--cutValue && cmCheck < curMatch);
    *ptr0 = *ptr1 = 0;
    return d;
}

/* visits the next position: its matches into the ring */
static void finder_step(finder *f)
{
    uint32_t i = f->next++, pos = i + 1, avail = f->n - i;
    uint32_t lenLimit = avail < FAST_BYTES ? avail : FAST_BYTES;
    uint32_t *out = f->pairs + (size_t)(i % RING) * 2 * MAXPAIRS;
    uint8_t np = 0;
    if (lenLimit >= 3) {
        const uint8_t *cur = f->buf + i;
        uint32_t hv = ((cur[2] | ((uint32_t)cur[0] << 8)) ^ f->crc[cur[1]]) & 0xFFFF;
        uint32_t curMatch = f->hash[hv];
        f->hash[hv] = pos;
        uint32_t *e = spec1(lenLimit, curMatch, pos, cur, f->son, pos % (WINDOW + 1), WINDOW + 1, CYCLES, out, 2);
        np = (uint8_t)((e - out) / 2);
        for (unsigned k = 0; k < np; k++) out[2 * k + 1] += 1;
        if (np && out[2 * (np - 1)] == FAST_BYTES) {
            /* the longest match goes on past the fast bytes */
            uint32_t L = FAST_BYTES, d = out[2 * (np - 1) + 1], lim = avail < 258 ? avail : 258;
            while (L < lim && cur[L] == cur[(int64_t)L - d]) L++;
            out[2 * (np - 1)] = L;
        }
    }
    f->npairs[i % RING] = np;
}

/* the matches at position q (q within the ring behind the furthest position visited) */
static const uint32_t *finder_at(finder *f, uint32_t q, unsigned *np)
{
    while (f->next <= q) finder_step(f);
    *np = f->npairs[q % RING];
    return f->pairs + (size_t)(q % RING) * 2 * MAXPAIRS;
}

/* ---- prices and the parse ----------------------------------------------------------------------------------- */

typedef struct prices { uint32_t lit[288], dist[30]; uint32_t lenp[259], distp[30]; } prices;   /* lenp, distp: with extra bits */
typedef struct tok { uint16_t len; uint16_t dist; } tok;   /* len 0: a literal (its byte is the content's) */

static void prices_derive(prices *P)
{
    for (uint32_t L = 3; L <= 258; L++) { unsigned ls = lslot_tab[L]; P->lenp[L] = P->lit[257 + ls] + LEXTRA[ls] * PRICE_UNIT; }
    for (unsigned d = 0; d < 30; d++) P->distp[d] = P->dist[d] + DEXTRA[d] * PRICE_UNIT;
}
static void prices_initial(prices *P)
{
    for (int s = 0; s < 288; s++) P->lit[s] = s < 256 ? INIT_LIT : INIT_LEN;
    for (int s = 0; s < 30; s++) P->dist[s] = INIT_DIST;
    prices_derive(P);
}
static void prices_of(prices *P, const uint8_t *ll, const uint8_t *dl)
{
    for (int s = 0; s < 288; s++) P->lit[s] = s < 286 && ll[s] ? ll[s] * PRICE_UNIT : ZERO_LITLEN;
    for (int s = 0; s < 30; s++) P->dist[s] = dl[s] ? dl[s] * PRICE_UNIT : ZERO_DIST;
    prices_derive(P);
}


typedef struct opt { uint32_t price, prev; uint16_t len, dist; } opt;

typedef struct emu {
    finder f;
    const uint8_t *buf;
    uint32_t n;
    prices P;
    opt *O;                                /* NOPT + 300 */
    tok q[NOPT + 8];                       /* the predicted stretch */
    uint32_t nq, iq;
} emu;

/* the next stretch from pos into e->q */
static void stretch(emu *E, uint32_t pos)
{
    const prices *P = &E->P;
    unsigned np;
    const uint32_t *pr = finder_at(&E->f, pos, &np);
    E->nq = E->iq = 0;
    if (!np) { E->q[E->nq++] = (tok){ 0, 0 }; return; }
    uint32_t mainLen = pr[2 * (np - 1)];
    if (mainLen > FAST_BYTES) { E->q[E->nq++] = (tok){ (uint16_t)mainLen, (uint16_t)pr[2 * np - 1] }; return; }
    opt *O = E->O;
    for (uint32_t i = 0; i <= mainLen; i++) O[i].price = 0xFFFFFFFFu;
    O[0].price = 0;
    O[1].price = P->lit[E->buf[pos]]; O[1].prev = 0; O[1].len = 0;
    {
        uint32_t L = 3;
        for (unsigned k = 0; k < np; k++) {
            uint32_t d = pr[2 * k + 1], dp = P->distp[dslot(d)];
            for (; L <= pr[2 * k]; L++) {
                uint32_t c = P->lenp[L] + dp;
                if (c < O[L].price) { O[L].price = c; O[L].prev = 0; O[L].len = (uint16_t)L; O[L].dist = (uint16_t)d; }
            }
        }
    }
    uint32_t lenEnd = mainLen, cur = 0, tail_len = 0, tail_dist = 0;
    for (;;) {
        cur++;
        if (cur == lenEnd || cur >= NOPT) break;
        uint32_t q = pos + cur;
        unsigned n2;
        const uint32_t *p2 = finder_at(&E->f, q, &n2);
        uint32_t newLen = n2 ? p2[2 * (n2 - 1)] : 0;
        if (newLen > FAST_BYTES) { tail_len = newLen; tail_dist = p2[2 * n2 - 1]; break; }
        uint32_t cp = O[cur].price;
        if (cur + 1 > lenEnd) { lenEnd = cur + 1; O[lenEnd].price = 0xFFFFFFFFu; }
        uint32_t l = cp + P->lit[E->buf[q]];
        if (l < O[cur + 1].price) { O[cur + 1].price = l; O[cur + 1].prev = cur; O[cur + 1].len = 0; }
        if (!n2) continue;
        while (lenEnd < cur + newLen) O[++lenEnd].price = 0xFFFFFFFFu;
        uint32_t L = 3;
        opt *Oc = O + cur;
        for (unsigned k = 0; k < n2; k++) {
            uint32_t d = p2[2 * k + 1], base = cp + P->distp[dslot(d)];
            for (; L <= p2[2 * k]; L++) {
                uint32_t c = base + P->lenp[L];
                if (c < Oc[L].price) { Oc[L].price = c; Oc[L].prev = cur; Oc[L].len = (uint16_t)L; Oc[L].dist = (uint16_t)d; }
            }
        }
    }
    /* the path back from cur, then the long match */
    uint32_t k2 = 0;
    for (uint32_t at = cur; at; at = O[at].prev) k2++;
    E->nq = k2;
    for (uint32_t at = cur, j = k2; at; at = O[at].prev) E->q[--j] = (tok){ O[at].len, O[at].len ? O[at].dist : 0 };
    if (tail_len) E->q[E->nq++] = (tok){ (uint16_t)tail_len, (uint16_t)tail_dist };
}

static int emu_init(emu *E, const uint8_t *buf, uint32_t n)
{
    memset(E, 0, sizeof *E);
    tables();
    E->buf = buf;
    E->n = n;
    E->O = malloc((NOPT + 300) * sizeof *E->O);
    if (!E->O || finder_init(&E->f, buf, n)) { free(E->O); return -1; }
    prices_initial(&E->P);
    return 0;
}
static void emu_free(emu *E) { finder_free(&E->f); free(E->O); }

/* the code lengths of a block's tokens (the rule in d7z.h) */
static void block_lens(const uint8_t *buf, uint32_t at, const tok *t, uint32_t nt, uint8_t *ll, uint8_t *dl)
{
    uint32_t fl[286] = { 0 }, fd[30] = { 0 };
    for (uint32_t i = 0; i < nt; i++) {
        if (!t[i].len) { fl[buf[at]]++; at++; }
        else { fl[257 + lslot_tab[t[i].len]]++; fd[dslot(t[i].dist)]++; at += t[i].len; }
    }
    fl[256] = 1;
    unsigned m = nt > 7000 ? 11 : nt >= 2000 ? 10 : 9;
    huffman(fl, ll, 286, m);
    huffman(fd, dl, 30, m);
}

/* ---- deflate in: a stream's blocks and tokens --------------------------------------------------------------- */

typedef struct dblock {
    uint8_t type, final, kept;             /* kept: code lengths not the rule's (dynamic) */
    uint32_t start, n;                     /* content */
    uint32_t t0, nt;                       /* tokens in the stream's token array */
    uint8_t ll[286], dl[30];               /* a dynamic block's code lengths */
} dblock;

typedef struct parsed {
    dblock *b;
    size_t nb, capb;
    tok *t;
    size_t nt, capt;
    uint8_t *out;
    uint64_t n, cap;
    uint64_t used;
} parsed;

static void parsed_free(parsed *p) { free(p->b); free(p->t); free(p->out); memset(p, 0, sizeof *p); }

typedef struct bitin { const uint8_t *p; uint64_t n, bit; int bad; } bitin;
static uint32_t gb(bitin *b, unsigned k)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < k; i++, b->bit++) {
        if ((b->bit >> 3) >= b->n) { b->bad = 1; return 0; }
        v |= (uint32_t)((b->p[b->bit >> 3] >> (b->bit & 7)) & 1) << i;
    }
    return v;
}
typedef struct hdec { uint16_t cnt[16], sym[320]; } hdec;
static int hbuild(hdec *h, const uint8_t *l, unsigned n)
{
    memset(h, 0, sizeof *h);
    for (unsigned i = 0; i < n; i++) h->cnt[l[i]]++;
    h->cnt[0] = 0;
    int left = 1;
    for (int i = 1; i < 16; i++) { left <<= 1; left -= h->cnt[i]; if (left < 0) return -1; }
    uint16_t off[16];
    off[1] = 0;
    for (int i = 1; i < 15; i++) off[i + 1] = (uint16_t)(off[i] + h->cnt[i]);
    for (unsigned i = 0; i < n; i++) if (l[i]) h->sym[off[l[i]]++] = (uint16_t)i;
    return 0;
}
static int hget(bitin *b, const hdec *h)
{
    int code = 0, first = 0, idx = 0;
    for (int len = 1; len < 16; len++) {
        code |= (int)gb(b, 1);
        if (b->bad) return -1;
        int c = h->cnt[len];
        if (code - c < first) return h->sym[idx + (code - first)];
        idx += c; first += c; first <<= 1; code <<= 1;
    }
    return -1;
}

static int pput(parsed *p, uint8_t c)
{
    if (p->n == p->cap) {
        uint64_t nc = p->cap ? p->cap * 2 : 1u << 16;
        if (nc > D7Z_CONTENT_MAX) nc = D7Z_CONTENT_MAX;
        if (nc <= p->n) return -1;
        uint8_t *q = realloc(p->out, (size_t)nc);
        if (!q) return -1;
        p->out = q; p->cap = nc;
    }
    p->out[p->n++] = c;
    return 0;
}
static int tput(parsed *p, tok t)
{
    if (p->nt == p->capt) {
        size_t nc = p->capt ? p->capt * 2 : 4096;
        tok *q = realloc(p->t, nc * sizeof *q);
        if (!q) return -1;
        p->t = q; p->capt = nc;
    }
    p->t[p->nt++] = t;
    return 0;
}

/* the stream src[0, n): 0, or -1 (not a stream this unit takes: why in err) */
static int inflate_parse(const uint8_t *src, uint64_t n, parsed *p, char *err, size_t errlen)
{
    memset(p, 0, sizeof *p);
    bitin b = { src, n, 0, 0 };
    for (;;) {
        if (p->nb == p->capb) {
            size_t nc = p->capb ? p->capb * 2 : 16;
            dblock *q = realloc(p->b, nc * sizeof *q);
            if (!q) { seterr(err, errlen, "d7z: out of memory"); return -1; }
            p->b = q; p->capb = nc;
        }
        dblock *k = &p->b[p->nb++];
        memset(k, 0, sizeof *k);
        k->final = (uint8_t)gb(&b, 1);
        k->type = (uint8_t)gb(&b, 2);
        k->start = (uint32_t)p->n;
        k->t0 = (uint32_t)p->nt;
        if (b.bad || k->type == 3) { seterr(err, errlen, "d7z: not a deflate stream"); return -1; }
        if (k->type == 0) {
            if (gb(&b, (unsigned)((8 - (b.bit & 7)) & 7)) != 0) { seterr(err, errlen, "d7z: a stored block's padding is not zero"); return -1; }
            uint32_t len = gb(&b, 16), nlen = gb(&b, 16);
            if (b.bad || (len ^ nlen) != 0xFFFF || (b.bit >> 3) + len > n) { seterr(err, errlen, "d7z: a stored block does not read"); return -1; }
            for (uint32_t i = 0; i < len; i++) if (pput(p, src[(b.bit >> 3) + i])) { seterr(err, errlen, "d7z: too big or out of memory"); return -1; }
            b.bit += 8ull * len;
        } else {
            hdec hl, hd;
            uint8_t L[320];
            if (k->type == 1) {
                int i = 0;
                for (; i < 144; i++) L[i] = 8;
                for (; i < 256; i++) L[i] = 9;
                for (; i < 280; i++) L[i] = 7;
                for (; i < 288; i++) L[i] = 8;
                for (i = 0; i < 30; i++) L[288 + i] = 5;
                hbuild(&hl, L, 288); hbuild(&hd, L + 288, 30);
            } else {
                unsigned hlit = gb(&b, 5) + 257, hdist = gb(&b, 5) + 1, hclen = gb(&b, 4) + 4;
                uint8_t cl[19] = { 0 };
                for (unsigned i = 0; i < hclen; i++) cl[CLORDER[i]] = (uint8_t)gb(&b, 3);
                hdec hc;
                if (b.bad || hlit > 286 || hdist > 30 || hbuild(&hc, cl, 19)) { seterr(err, errlen, "d7z: a dynamic header does not read"); return -1; }
                unsigned i = 0;
                while (i < hlit + hdist) {
                    int s = hget(&b, &hc);
                    unsigned rep = 0, val = 0;
                    if (s < 0) { seterr(err, errlen, "d7z: a dynamic header does not read"); return -1; }
                    if (s < 16) { L[i++] = (uint8_t)s; continue; }
                    if (s == 16) { if (!i) { seterr(err, errlen, "d7z: a repeat before any length"); return -1; } rep = 3 + gb(&b, 2); val = L[i - 1]; }
                    else if (s == 17) rep = 3 + gb(&b, 3);
                    else rep = 11 + gb(&b, 7);
                    if (i + rep > hlit + hdist) { seterr(err, errlen, "d7z: a dynamic header runs over"); return -1; }
                    while (rep--) L[i++] = (uint8_t)val;
                }
                memset(k->ll, 0, sizeof k->ll); memset(k->dl, 0, sizeof k->dl);
                memcpy(k->ll, L, hlit); memcpy(k->dl, L + hlit, hdist);
                if (hbuild(&hl, k->ll, 286) || hbuild(&hd, k->dl, 30)) { seterr(err, errlen, "d7z: a dynamic block's codes are not prefix codes"); return -1; }
            }
            for (;;) {
                int s = hget(&b, &hl);
                if (s < 0 || s > 285) { seterr(err, errlen, "d7z: a symbol does not read"); return -1; }
                if (s < 256) { if (pput(p, (uint8_t)s) || tput(p, (tok){ 0, 0 })) { seterr(err, errlen, "d7z: too big or out of memory"); return -1; } continue; }
                if (s == 256) break;
                unsigned ls = (unsigned)s - 257;
                uint32_t len = LBASE[ls] + gb(&b, LEXTRA[ls]);
                int ds = hget(&b, &hd);
                if (ds < 0 || ds > 29) { seterr(err, errlen, "d7z: a distance does not read"); return -1; }
                uint32_t dist = DBASE[ds] + gb(&b, DEXTRA[ds]);
                if (b.bad || dist > p->n || dist > WINDOW || len > 258) { seterr(err, errlen, "d7z: a match reaches before the stream"); return -1; }
                for (uint32_t r = 0; r < len; r++) if (pput(p, p->out[p->n - dist])) { seterr(err, errlen, "d7z: too big or out of memory"); return -1; }
                if (tput(p, (tok){ (uint16_t)len, (uint16_t)dist })) { seterr(err, errlen, "d7z: out of memory"); return -1; }
            }
        }
        k->n = (uint32_t)(p->n - k->start);
        k->nt = (uint32_t)(p->nt - k->t0);
        if (k->final) break;
        if (b.bad) { seterr(err, errlen, "d7z: the stream ends inside a block"); return -1; }
    }
    if (b.bad) { seterr(err, errlen, "d7z: the stream ends inside a block"); return -1; }
    /* the padding after the last block: zeros */
    if ((b.bit & 7) && gb(&b, (unsigned)(8 - (b.bit & 7))) != 0) { seterr(err, errlen, "d7z: the last padding is not zero"); return -1; }
    p->used = b.bit >> 3;
    return 0;
}

/* ---- deflate out ------------------------------------------------------------------------------------------- */

typedef struct bitout { uint8_t *p; uint64_t cap, bit; int over; } bitout;
static void pb(bitout *o, uint32_t v, unsigned k)
{
    for (unsigned i = 0; i < k; i++, o->bit++) {
        if ((o->bit >> 3) >= o->cap) { o->over = 1; return; }
        if (!(o->bit & 7)) o->p[o->bit >> 3] = 0;
        o->p[o->bit >> 3] |= (uint8_t)(((v >> i) & 1) << (o->bit & 7));
    }
}

/* the code-length runs zlib sends over L[0, n): symbols and their extra bits */
static unsigned runs(const uint8_t *L, unsigned n, uint8_t *sym, uint8_t *ext)
{
    int prev = -1, nextlen = L[0], count = 0, max_count = 7, min_count = 4;
    unsigned k = 0;
    if (nextlen == 0) { max_count = 138; min_count = 3; }
    for (unsigned i = 0; i < n; i++) {
        int cur = nextlen;
        nextlen = i + 1 < n ? L[i + 1] : -1;
        if (++count < max_count && cur == nextlen) continue;
        if (count < min_count) { for (int q = 0; q < count; q++) { sym[k] = (uint8_t)cur; ext[k++] = 0; } }
        else if (cur != 0) { if (cur != prev) { sym[k] = (uint8_t)cur; ext[k++] = 0; count--; } sym[k] = 16; ext[k++] = (uint8_t)(count - 3); }
        else if (count <= 10) { sym[k] = 17; ext[k++] = (uint8_t)(count - 3); }
        else { sym[k] = 18; ext[k++] = (uint8_t)(count - 11); }
        count = 0;
        prev = cur;
        if (nextlen == 0) { max_count = 138; min_count = 3; }
        else if (cur == nextlen) { max_count = 6; min_count = 3; }
        else { max_count = 7; min_count = 4; }
    }
    return k;
}

static void put_tokens(bitout *o, const uint8_t *buf, uint32_t at, const tok *t, uint32_t nt, const uint8_t *ll, const uint8_t *dl,
                       const uint16_t *lc, const uint16_t *dc)
{
    for (uint32_t i = 0; i < nt; i++) {
        if (!t[i].len) { pb(o, lc[buf[at]], ll[buf[at]]); at++; continue; }
        unsigned ls = lslot_tab[t[i].len], ds = dslot(t[i].dist);
        pb(o, lc[257 + ls], ll[257 + ls]);
        pb(o, t[i].len - LBASE[ls], LEXTRA[ls]);
        pb(o, dc[ds], dl[ds]);
        pb(o, t[i].dist - DBASE[ds], DEXTRA[ds]);
        at += t[i].len;
    }
    pb(o, lc[256], ll[256]);
}

static void put_block(bitout *o, const uint8_t *buf, const dblock *k, const tok *t)
{
    pb(o, k->final, 1);
    pb(o, k->type, 2);
    if (k->type == 0) {
        pb(o, 0, (unsigned)((8 - (o->bit & 7)) & 7));
        pb(o, k->n, 16);
        pb(o, ~k->n & 0xFFFF, 16);
        for (uint32_t i = 0; i < k->n; i++) pb(o, buf[k->start + i], 8);
        return;
    }
    uint8_t ll[288], dl[30];
    uint16_t lc[288], dc[30];
    if (k->type == 1) {
        int i = 0;
        for (; i < 144; i++) ll[i] = 8;
        for (; i < 256; i++) ll[i] = 9;
        for (; i < 280; i++) ll[i] = 7;
        for (; i < 288; i++) ll[i] = 8;
        for (i = 0; i < 30; i++) dl[i] = 5;
        codes_of(ll, 288, lc); codes_of(dl, 30, dc);
        put_tokens(o, buf, k->start, t, k->nt, ll, dl, lc, dc);
        return;
    }
    memcpy(ll, k->ll, 286); ll[286] = ll[287] = 0;
    memcpy(dl, k->dl, 30);
    unsigned hlit = 286, hdist = 30;
    while (hlit > 257 && !ll[hlit - 1]) hlit--;
    while (hdist > 1 && !dl[hdist - 1]) hdist--;
    uint8_t sym[320], ext[320];
    unsigned nr = runs(ll, hlit, sym, ext);            /* (the two tables' runs apart, as zlib sends them) */
    nr += runs(dl, hdist, sym + nr, ext + nr);
    uint32_t cf[19] = { 0 };
    for (unsigned i = 0; i < nr; i++) cf[sym[i]]++;
    uint8_t cl[19];
    uint16_t cc[19];
    huffman(cf, cl, 19, 7);
    codes_of(cl, 19, cc);
    unsigned hclen = 19;
    while (hclen > 4 && !cl[CLORDER[hclen - 1]]) hclen--;
    pb(o, hlit - 257, 5); pb(o, hdist - 1, 5); pb(o, hclen - 4, 4);
    for (unsigned i = 0; i < hclen; i++) pb(o, cl[CLORDER[i]], 3);
    for (unsigned i = 0; i < nr; i++) {
        pb(o, cc[sym[i]], cl[sym[i]]);
        if (sym[i] == 16) pb(o, ext[i], 2); else if (sym[i] == 17) pb(o, ext[i], 3); else if (sym[i] == 18) pb(o, ext[i], 7);
    }
    codes_of(ll, 288, lc); codes_of(dl, 30, dc);
    put_tokens(o, buf, k->start, t, k->nt, ll, dl, lc, dc);
}

/* ---- the body ---------------------------------------------------------------------------------------------- */

typedef struct obuf { uint8_t *p; size_t n, cap; int oom; } obuf;
static void ob_put(obuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 256;
        while (c < b->n + n) c *= 2;
        uint8_t *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q; b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void ob_v(obuf *b, uint64_t v) { uint8_t t[10]; int k = 0; do { t[k] = (uint8_t)(v & 127); v >>= 7; if (v) t[k] |= 128; k++; } while (v); ob_put(b, t, (size_t)k); }
typedef struct ib { const uint8_t *p; size_t n, i; int bad; } ib;
static uint64_t ib_v(ib *c)
{
    uint64_t v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (c->i >= c->n) { c->bad = 1; return 0; }
        uint8_t x = c->p[c->i++];
        v |= (uint64_t)(x & 127) << s;
        if (!(x & 128)) return v;
    }
    c->bad = 1;
    return 0;
}

/* ---- the emulation driver: one block's tokens (make: predicted against the stream's, corrections written; build: the
 * corrections read and the tokens made) -------------------------------------------------------------------------- */

/* make: tokens t[0, nt) of a block from `at`; their corrections to cb (count first) */
static int predict_block(emu *E, uint32_t at, const tok *t, uint32_t nt, obuf *cb, uint64_t *ncorr)
{
    obuf tmp = { 0 };
    uint64_t nc = 0, last = 0;
    E->nq = E->iq = 0;
    uint32_t pos = at;
    for (uint32_t i = 0; i < nt; i++) {
        if (E->iq == E->nq) stretch(E, pos);
        tok p = E->q[E->iq++];
        if (p.len != t[i].len || (p.len && p.dist != t[i].dist)) {
            ob_v(&tmp, i - last); ob_v(&tmp, t[i].len); if (t[i].len) ob_v(&tmp, t[i].dist);
            last = i;
            nc++;
            E->nq = E->iq = 0;   /* the emulation goes on from the next token */
        }
        pos += t[i].len ? t[i].len : 1;
    }
    ob_v(cb, nc);
    ob_put(cb, tmp.p, tmp.n);
    free(tmp.p);
    *ncorr += nc;
    return tmp.oom ? -1 : 0;
}

/* build: a block of nt tokens from `at` (its corrections at c) into t */
static int make_block(emu *E, uint32_t at, uint32_t end, ib *c, tok *t, uint32_t nt)
{
    uint64_t nc = ib_v(c), next = UINT64_MAX, i_c = 0;
    if (c->bad || nc > nt) return -1;
    if (nc) next = ib_v(c);
    E->nq = E->iq = 0;
    uint32_t pos = at;
    for (uint32_t i = 0; i < nt; i++) {
        tok x;
        if (i_c < nc && i == next) {
            uint64_t L = ib_v(c), d = 0;
            if (L) d = ib_v(c);
            if (c->bad || (L && (L < 3 || L > 258 || d < 1 || d > WINDOW || d > pos))) return -1;
            x = (tok){ (uint16_t)L, (uint16_t)d };
            i_c++;
            if (i_c < nc) { uint64_t g = ib_v(c); next = i + g; if (g == 0) return -1; }
            E->nq = E->iq = 0;
        } else {
            if (E->iq == E->nq) stretch(E, pos);
            x = E->q[E->iq++];
        }
        uint32_t step = x.len ? x.len : 1;
        if (step > end - pos) return -1;
        t[i] = x;
        pos += step;
    }
    return pos == end && i_c == nc && !c->bad ? 0 : -1;
}

/* a stored block's tokens as the emulation would have parsed its range (they set the next block's prices) */
static uint32_t parse_range(emu *E, uint32_t at, uint32_t end, tok *t, uint32_t cap)
{
    uint32_t pos = at, nt = 0;
    E->nq = E->iq = 0;
    while (pos < end && nt < cap) {
        if (E->iq == E->nq) stretch(E, pos);
        tok x = E->q[E->iq++];
        uint32_t step = x.len ? x.len : 1;
        if (step > end - pos) break;
        t[nt++] = x;
        pos += step;
    }
    return nt;
}

/* ---- make, build ------------------------------------------------------------------------------------------- */

int d7z_build(const unsigned char *body, size_t nbody, const unsigned char *content, uint64_t produced, unsigned char *out,
              uint64_t used, char *err, size_t errlen)
{
    ib c = { body, nbody, 0, 0 };
    uint64_t ver = ib_v(&c), fb = ib_v(&c), cy = ib_v(&c), csize = ib_v(&c), u = ib_v(&c), nb = ib_v(&c);
    if (c.bad || ver != D7Z_VERSION || fb != FAST_BYTES || cy != CYCLES || csize != produced || u != used || produced > D7Z_CONTENT_MAX ||
        nb == 0 || nb > produced / 1 + 1) {
        seterr(err, errlen, "d7z: a body this build does not read"); return VG_ERR;
    }
    emu *E = malloc(sizeof *E);
    tok *t = malloc(sizeof(tok) * (BLOCK_TOKENS * 8 + 70000));
    uint32_t tcap = BLOCK_TOKENS * 8 + 70000;
    int rc = VG_ERR;
    if (!E || !t || emu_init(E, content, (uint32_t)produced)) { free(E); free(t); seterr(err, errlen, "d7z: out of memory"); return VG_ERR; }
    bitout o = { out, used, 0, 0 };
    uint32_t pos = 0;
    for (uint64_t b = 0; b < nb; b++) {
        if (c.i >= c.n) { seterr(err, errlen, "d7z: the body ends early"); goto done; }
        uint8_t fl = c.p[c.i++];
        uint64_t n = ib_v(&c);
        dblock k;
        memset(&k, 0, sizeof k);
        k.type = fl & 3; k.final = (fl >> 2) & 1; k.kept = (fl >> 3) & 1;
        if (c.bad || k.type == 3 || (fl & 0xF0) || n > produced - pos || (k.final != (b + 1 == nb)) || (k.type == 0 && n > 65535)) {
            seterr(err, errlen, "d7z: a block that does not read"); goto done;
        }
        k.start = pos; k.n = (uint32_t)n;
        if (k.type == 0) {
            k.nt = parse_range(E, pos, pos + k.n, t, tcap);
        } else {
            uint64_t nt = ib_v(&c);
            if (c.bad || nt > n || nt > tcap) { seterr(err, errlen, "d7z: a block's token count does not read"); goto done; }
            k.nt = (uint32_t)nt;
            if (make_block(E, pos, pos + k.n, &c, t, k.nt)) { seterr(err, errlen, "d7z: a block's corrections do not read"); goto done; }
        }
        if (k.type == 2) {
            if (k.kept) {
                if (c.n - c.i < 158) { seterr(err, errlen, "d7z: kept code lengths do not read"); goto done; }
                for (int s = 0; s < 316; s++) { uint8_t v = (uint8_t)((c.p[c.i + s / 2] >> (4 * (s & 1))) & 15); if (s < 286) k.ll[s] = v; else k.dl[s - 286] = v; }
                c.i += 158;
            } else block_lens(content, pos, t, k.nt, k.ll, k.dl);
        }
        put_block(&o, content, &k, t);
        if (o.over) { seterr(err, errlen, "d7z: the stream is longer than its record says"); goto done; }
        /* the next block's prices */
        if (k.type == 2) prices_of(&E->P, k.ll, k.dl);
        else { uint8_t ll[286], dl[30]; block_lens(content, pos, t, k.nt, ll, dl); prices_of(&E->P, ll, dl); }
        pos += k.n;
    }
    if (o.bit & 7) pb(&o, 0, (unsigned)(8 - (o.bit & 7)));
    if (pos != produced || (o.bit >> 3) != used || c.i != c.n || o.over) { seterr(err, errlen, "d7z: the stream is not the size its record says"); goto done; }
    rc = VG_OK;
done:
    emu_free(E);
    free(E);
    free(t);
    return rc;
}

int d7z_make(const vgu_decode_args *a, d7z_made *m, char *err, size_t errlen)
{
    memset(m, 0, sizeof *m);
    if (a->history && a->nhistory) { seterr(err, errlen, "d7z: a stream with history"); return 0; }
    uint64_t n = a->n;
    if (n > D7Z_CONTENT_MAX) { seterr(err, errlen, "d7z: too big"); return 0; }
    uint8_t *src = malloc(n ? (size_t)n : 1);
    if (!src) return -1;
    if (n && a->container->read(a->container->ctx, a->at, src, (size_t)n) != VG_OK) { free(src); seterr(err, errlen, "d7z: the container does not read"); return 0; }
    parsed p;
    if (inflate_parse(src, n, &p, err, errlen)) { free(src); parsed_free(&p); return 0; }
    if (p.n > a->max_out) { free(src); parsed_free(&p); seterr(err, errlen, "d7z: inflates past its limit"); return 0; }
    emu *E = malloc(sizeof *E);
    obuf body = { 0 };
    int rc = 0;
    tok *st = malloc(sizeof(tok) * (BLOCK_TOKENS * 8 + 70000));
    uint8_t *re = malloc(p.used ? (size_t)p.used : 1);
    if (!E || !st || !re || emu_init(E, p.out, (uint32_t)p.n)) { free(E); E = NULL; rc = -1; goto done; }
    ob_v(&body, D7Z_VERSION); ob_v(&body, FAST_BYTES); ob_v(&body, CYCLES); ob_v(&body, p.n); ob_v(&body, p.used); ob_v(&body, p.nb);
    for (size_t b = 0; b < p.nb; b++) {
        dblock *k = &p.b[b];
        uint8_t ll[286], dl[30];
        if (k->type == 2) {
            block_lens(p.out, k->start, p.t + k->t0, k->nt, ll, dl);
            k->kept = memcmp(ll, k->ll, 286) != 0 || memcmp(dl, k->dl, 30) != 0;
        }
        uint8_t fl = (uint8_t)(k->type | (k->final << 2) | (k->kept << 3));
        ob_put(&body, &fl, 1);
        ob_v(&body, k->n);
        if (k->type == 0) {
            uint32_t nt = parse_range(E, k->start, k->start + k->n, st, BLOCK_TOKENS * 8 + 70000);
            block_lens(p.out, k->start, st, nt, ll, dl);
        } else {
            ob_v(&body, k->nt);
            uint64_t before = m->corrections;
            if (predict_block(E, k->start, p.t + k->t0, k->nt, &body, &m->corrections)) { rc = -1; goto done; }
            /* a stream the emulation does not follow is not 7-Zip's: stop early on the first block */
            if (b == 0 && k->nt >= 64 && (m->corrections - before) * 10 > k->nt) { seterr(err, errlen, "d7z: not 7-Zip's (the first block's tokens are not predicted)"); goto done; }
            if (k->type == 1) block_lens(p.out, k->start, p.t + k->t0, k->nt, ll, dl);
        }
        if (k->type == 2) {
            if (k->kept) {
                uint8_t nib[158] = { 0 };
                for (int s = 0; s < 316; s++) nib[s / 2] |= (uint8_t)((s < 286 ? k->ll[s] : k->dl[s - 286]) << (4 * (s & 1)));
                ob_put(&body, nib, 158);
            }
            prices_of(&E->P, k->ll, k->dl);
        } else prices_of(&E->P, ll, dl);
        if (body.oom) { rc = -1; goto done; }
    }
    if (body.oom) { rc = -1; goto done; }
    if (body.n * 4 > p.used) { seterr(err, errlen, "d7z: not 7-Zip's (too many corrections)"); goto done; }
    /* made again bit for bit */
    memset(re, 0, (size_t)p.used);
    int built = d7z_build(body.p, body.n, p.out, p.n, re, p.used, err, errlen);
    if (getenv("D7Z_DEBUG")) {
        uint64_t d = 0; while (d < p.used && re[d] == src[d]) d++;
        uint64_t bit = d * 8; size_t kb = 0; /* the block the first difference is in */
        fprintf(stderr, "d7z: build %d, first difference at byte %llu of %llu\n", built, (unsigned long long)d, (unsigned long long)p.used);
        (void)bit; (void)kb;
    }
    if (built != VG_OK || memcmp(re, src, (size_t)p.used) != 0) {
        if (!*err) seterr(err, errlen, "d7z: the stream is not made again bit for bit");
        goto done;
    }
    if (a->window && a->nwindow) {
        size_t w = p.n < WINDOW ? (size_t)p.n : WINDOW;
        memcpy(a->window, p.out + p.n - w, w);
        *a->nwindow = w;
    }
    m->body = body.p; body.p = NULL;
    m->nbody = body.n;
    m->content = p.out; p.out = NULL;
    m->produced = p.n;
    m->used = p.used;
    m->blocks = p.nb;
    rc = 1;
done:
    if (E) emu_free(E);
    free(E);
    free(st);
    free(re);
    free(body.p);
    free(src);
    parsed_free(&p);
    return rc;
}

int d7z_check(const vg_reader *record, uint64_t at, uint64_t end, char *err, size_t errlen)
{
    uint8_t h[64];
    size_t n = end - at < sizeof h ? (size_t)(end - at) : sizeof h;
    if (at > end || end > record->size || (n && record->read(record->ctx, at, h, n) != VG_OK)) { seterr(err, errlen, "d7z: a body outside its record"); return VG_ERR; }
    ib c = { h, n, 0, 0 };
    uint64_t ver = ib_v(&c), fb = ib_v(&c), cy = ib_v(&c);
    if (c.bad || ver != D7Z_VERSION || fb != FAST_BYTES || cy != CYCLES) { seterr(err, errlen, "d7z: a body of version %llu, which this build does not read", (unsigned long long)ver); return VG_ERR; }
    return VG_OK;
}

/* ---- the cursor -------------------------------------------------------------------------------------------- */

struct d7z_cursor {
    const vg_reader *content, *record;
    uint64_t content_at, content_n, body_at, body_end, used;
    uint8_t *stream;                       /* made at the first read */
};

d7z_cursor *d7z_cursor_new(void) { return calloc(1, sizeof(d7z_cursor)); }
void d7z_cursor_free(d7z_cursor *c) { if (c) { free(c->stream); free(c); } }

int d7z_cursor_open(d7z_cursor *c, const vg_reader *content, uint64_t content_at, uint64_t content_n, const vg_reader *record,
                    uint64_t body_at, uint64_t body_end, uint64_t used, char *err, size_t errlen)
{
    if (c->stream && c->content == content && c->record == record && c->content_at == content_at && c->body_at == body_at &&
        c->body_end == body_end && c->used == used && c->content_n == content_n)
        return VG_OK;   /* (the same unit again: its stream is kept) */
    free(c->stream);
    c->stream = NULL;
    if (content_n > D7Z_CONTENT_MAX || used > D7Z_CONTENT_MAX * 2) { seterr(err, errlen, "d7z: a unit past its limits"); return VG_ERR; }
    c->content = content; c->record = record; c->content_at = content_at; c->content_n = content_n;
    c->body_at = body_at; c->body_end = body_end; c->used = used;
    return d7z_check(record, body_at, body_end, err, errlen);
}

int d7z_cursor_read(d7z_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen)
{
    if (off > c->used || n > c->used - off) { seterr(err, errlen, "d7z: read past the stream"); return VG_ERR; }
    if (!c->stream) {
        uint8_t *body = malloc(c->body_end - c->body_at ? (size_t)(c->body_end - c->body_at) : 1);
        uint8_t *cont = malloc(c->content_n ? (size_t)c->content_n : 1);
        uint8_t *s = malloc(c->used ? (size_t)c->used : 1);
        int ok = body && cont && s && c->record->read(c->record->ctx, c->body_at, body, (size_t)(c->body_end - c->body_at)) == VG_OK &&
                 (!c->content_n || c->content->read(c->content->ctx, c->content_at, cont, (size_t)c->content_n) == VG_OK);
        if (!ok) { free(body); free(cont); free(s); seterr(err, errlen, "d7z: out of memory, or the record or content does not read"); return VG_ERR; }
        int r = d7z_build(body, (size_t)(c->body_end - c->body_at), cont, c->content_n, s, c->used, err, errlen);
        free(body);
        free(cont);
        if (r != VG_OK) { free(s); return VG_ERR; }
        c->stream = s;
    }
    memcpy(buf, c->stream + off, n);
    return VG_OK;
}
