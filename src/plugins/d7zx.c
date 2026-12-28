/* d7zx.c - 7-Zip's Deflate encoder, exact (d7zx.h): deflate.h's unit kind 5.
 *
 * Clean-room: written from the encoder's observable behaviour and RFC 1951; 7-Zip's source (LGPL) was never opened, read
 * or searched. Two pieces are adapted from the LZMA SDK, whose author placed them in the public domain (through d7z.c):
 *
 *   LzFind.c -- Match finder for LZ algorithms : Igor Pavlov : Public domain
 *     the binary-tree match finder over 3-byte "Zip" hashes (Bt3Zip_MatchFinder_GetMatches, GetMatchesSpec1), fitted
 *     to a sliding window over a stream of any size;
 *   HuffEnc.c -- functions for Huffman encoding : 2023-03-04 : Igor Pavlov : Public domain
 *     Huffman_Generate, its symbols sorted with qsort (the same order: by count, then symbol).
 *
 * THE ORACLE AND THE METHOD. 7-Zip 26.06's 7z (Linux, x64) was run as a black box in scratch on real content (the scummvm
 * tarball Myst ships, 501 MB; its first 4 MB and 600 KB; Paradox DLC zip members; synthetic data) at each level and with
 * -ma, -mfb, -mpass and -mmc spelled out. Its streams were parsed block by block and token by token and compared with
 * this encoder's; each rule below names the observation it came from.
 *
 * WHAT WAS FOUND (the levels; d7zx.h): -mx1..4 give one stream, -mx5 and 6 another, -mx7 and 8 a third, -mx9 a fourth.
 * "-mx9 -mfb=32 -mpass=1" and "-mx1 -ma=1" give -mx5's bytes, "-mx5 -ma=0" -mx1's, "-mx5 -mfb=64 -mpass=3" -mx7's and
 * "-mx5 -mfb=128 -mpass=10" -mx9's: a level is only the four parameters. The cycles default to 16 + fb / 2: -mx9 equals
 * -mmc=80 and differs from 32, 48 and 64; -mx7 equals -mmc=48; "-mfb=258" equals -mmc=145 and differs from 32.
 *
 * (The rules of the parser, the blocks and the codes follow at each piece of code.)
 */
#include "d7zx.h"

#include <stdlib.h>
#include <string.h>

#define WINDOW 32768u
#define NOPT 4096u
#define MATCH_MAX 258u
#define BUFCAP (1u << 20)
#define PRICE_UNIT 16u
/* RULE (multiple passes): a top block's first parse keeps every position's matches for the parses after it, one entry
 * per position and two per (length, distance) pair, and stops when they reach MATCH_MEMORY entries: at a stretch's
 * start, or inside a stretch before a position's matches are taken (the stretch then ends there). Positions inside a
 * match longer than the fast bytes, taken at once or after a path, take none (they are skipped, never parsed again).
 * Found on random 'a'/'b' bytes (200 and 400 KB), whose top blocks 7z -mpass=2 cuts at 45 to 49 KB: the entries from
 * each top block's start to its end, with this encoder's matches, are 653,286 to 653,301 (the limit crossed at the
 * last position), except two blocks at 653,774 and 653,763, where a match of 34 and 38 bytes (over 32 fast bytes) had
 * been taken whole; counting no entries for the positions it covers puts those cuts at the limit too. One pass keeps
 * no matches and has no such cut (Myst's 501 MB at -mx5). */
#define MATCH_MEMORY 653286u

static const uint16_t LBASE[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t LEXTRA[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t DBASE[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t DEXTRA[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
static const uint8_t CLORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

static uint8_t lslot_tab[259];
static uint8_t dslot_lo[512], dslot_hi[256];
static uint32_t crc_tab[256];
static volatile int tables_ready;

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
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t r = i;
        for (int j = 0; j < 8; j++) r = (r >> 1) ^ (0xEDB88320u & (0u - (r & 1)));
        crc_tab[i] = r;
    }
    tables_ready = 1;
}
static unsigned dslot(uint32_t d) { return d <= 512 ? dslot_lo[d - 1] : dslot_hi[(d - 1) >> 7]; }

void d7zx_level(int level, d7zx_params *p)
{
    p->algo = level >= 5;
    p->fb = level >= 9 ? 128 : level >= 7 ? 64 : 32;
    p->passes = level >= 9 ? 10 : level >= 7 ? 3 : 1;
    p->mc = 16 + p->fb / 2;
}

int d7zx_params_valid(const d7zx_params *p)
{
    return p->algo <= 1 && p->fb >= 3 && p->fb <= MATCH_MAX && p->passes >= 1 && p->passes <= 15 && p->mc >= 1 && p->mc <= 65535 ? 0 : -1;
}

/* ---- Huffman codes (adapted from the LZMA SDK's HuffEnc.c, public domain) ----------------------------------------- */

#define HB 10u
#define HMASK ((1u << HB) - 1)

static int cmp_u32(const void *a, const void *b) { uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b; return x < y ? -1 : x > y; }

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

static void fixed_lens(uint8_t *ll, uint8_t *dl)
{
    int i = 0;
    for (; i < 144; i++) ll[i] = 8;
    for (; i < 256; i++) ll[i] = 9;
    for (; i < 280; i++) ll[i] = 7;
    for (; i < 288; i++) ll[i] = 8;
    for (i = 0; i < 30; i++) dl[i] = 5;
}

/* ---- the encoder's state ---------------------------------------------------------------------------------------- */

typedef struct tok { uint16_t len, dist; } tok;   /* len 0: a literal (its byte is the content's) */
typedef struct opt { uint32_t price, prev; uint16_t len, dist; } opt;
typedef struct prices { uint32_t lit[288], dist[30]; uint32_t lenp[259], distp[30]; } prices;
typedef struct xtab {                      /* a block being priced: its codes, where it is, what it became */
    uint8_t ll[288], dl[30];
    uint64_t pos, bsize, limit;
    uint8_t use_sub, store, fixed;
} xtab;
typedef struct dhead {
    unsigned hlit, hdist, hclen, nr;
    uint8_t cl[19], sym[320], ext[320];
    uint16_t cc[19];
    uint64_t bits;                         /* the header's bits after the block's 3 */
} dhead;

struct d7zx {
    d7zx_params p;
    uint64_t n;                            /* the content's bytes */
    d7zx_pull_fn pull;
    void *ctx;
    int failed;
    /* the content window: bytes [ib_base, ib_base + ib_n) */
    uint8_t *ib;
    uint64_t ib_base;
    size_t ib_n;
    /* the match finder */
    uint32_t *hash;                        /* 65536 */
    uint32_t *son;                         /* 2 * (WINDOW + 1) */
    uint64_t fnext;                        /* the next position it visits */
    uint64_t norm;                         /* positions are kept as (i + 1 - norm) */
    /* every visited position's matches from ms_base on: (len, dist) pairs, longest last */
    uint64_t ms_base;
    uint32_t *ms_off;                      /* per position: where its pairs start in ms_pairs */
    uint8_t *ms_np;
    size_t ms_cap;
    uint16_t *ms_pairs;
    size_t ms_pn, ms_pcap;
    /* the blocks (d7zx_params' passes: ndiv levels of halves, npasses parses per price) */
    unsigned ndiv, npasses;
    size_t vbs;                            /* a top block's first parse ends at this many tokens */
    xtab *tabs;                            /* 2 << ndiv tables, from 1 (the top block); 2t and 2t + 1 are t's halves */
    int second;                            /* the top block's first parse is done */
    uint64_t top_end;                      /* where it ended */
    uint64_t mcount;                       /* the match memory its first parse took (one per position, two per pair) */
    uint64_t skip_to;                      /* positions before this, inside a long match taken, take none */
    uint8_t newll[288], newdl[30];         /* the code lengths of the latest parse */
    uint32_t fl[286], fd[30];              /* its symbol counts */
    dhead head;                            /* its dynamic header */
    /* the parse */
    prices P;
    opt *O;                                /* NOPT + MATCH_MAX + 8 */
    tok *t;                                /* a block's tokens */
    size_t nt, tcap;
    uint64_t pos;                          /* the next content byte to parse */
    /* the output */
    uint8_t *ob;
    size_t on, ocap;                       /* bytes ready, the first `oshift` of them already given */
    size_t ogiven;
    uint32_t acc;                          /* bits not yet in a byte */
    unsigned nacc;
    uint64_t out_pos;                      /* stream bytes given before ob[0] */
    int done;
};

/* ---- the content window ----------------------------------------------------------------------------------------- */

/* bytes [from, to) in the window, to clamped to the content's end; bytes before keep (the furthest back still needed)
 * may be dropped to make room */
static int need(d7zx *e, uint64_t to, uint64_t keep)
{
    if (to > e->n) to = e->n;
    if (to <= e->ib_base + e->ib_n) return 0;
    if (to - keep > BUFCAP) return -1;   /* (cannot happen: the encoder never looks this far apart) */
    if (to - e->ib_base > BUFCAP) {
        if (keep < e->ib_base) return -1;
        size_t drop = (size_t)(keep - e->ib_base);
        memmove(e->ib, e->ib + drop, e->ib_n - drop);
        e->ib_base += drop;
        e->ib_n -= drop;
    }
    /* pull ahead in large pieces, never past the content */
    uint64_t want = e->ib_base + BUFCAP;
    if (want > e->n) want = e->n;
    size_t k = (size_t)(want - (e->ib_base + e->ib_n));
    if (e->pull(e->ctx, e->ib + e->ib_n, k) != 0) { e->failed = 1; return -1; }
    e->ib_n += k;
    return 0;
}
static inline const uint8_t *at(const d7zx *e, uint64_t i) { return e->ib + (size_t)(i - e->ib_base); }

/* the furthest back the encoder still needs: the window before the finder, and the parse's position */
static uint64_t keep_from(const d7zx *e)
{
    uint64_t k = e->fnext < e->pos ? e->fnext : e->pos;
    if (k > e->ms_base) k = e->ms_base;
    return k > WINDOW + 8 ? k - WINDOW - 8 : 0;
}

/* ---- the match finder (adapted from the LZMA SDK's LzFind.c, public domain) -------------------------------------- */

/* LzFind's GetMatchesSpec1: the binary tree at this position updated, its matches longer than maxLen written as (len,
 * delta) pairs */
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
                    *d++ = delta;
                    if (len == lenLimit) { *ptr1 = pair0; *ptr0 = pair[1]; return d; }
                }
            }
            if (pb[len] < cur[len]) { *ptr1 = curMatch; curMatch = pair[1]; ptr1 = pair + 1; len1 = len; }
            else { *ptr0 = curMatch; curMatch = pair[0]; ptr0 = pair; len0 = len; }
        } while (--cutValue && cmCheck < curMatch);
    *ptr0 = *ptr1 = 0;
    return d;
}

/* LzFind's Hc_GetMatchesSpec (the fast algorithm's finder, a hash chain): the chain at this position walked for up to
 * cutValue earlier positions with the same hash, its matches longer than maxLen written as (len, delta) pairs */
static uint32_t *hc_spec(uint32_t lenLimit, uint32_t curMatch, uint32_t pos, const uint8_t *cur, uint32_t *son, uint32_t cbp,
                         uint32_t cbs, uint32_t cutValue, uint32_t *d, uint32_t maxLen)
{
    son[cbp] = curMatch;
    do {
        if (curMatch == 0) break;
        uint32_t delta = pos - curMatch;
        if (delta >= cbs) break;
        curMatch = son[cbp - delta + (delta > cbp ? cbs : 0)];
        const uint8_t *pb = cur - delta;
        if (pb[maxLen] == cur[maxLen]) {
            uint32_t len = 0;
            while (len < lenLimit && pb[len] == cur[len]) len++;
            if (len == lenLimit) { *d++ = len; *d++ = delta; return d; }
            if (maxLen < len) { maxLen = len; *d++ = len; *d++ = delta; }
        }
    } while (--cutValue);
    return d;
}

static int ms_room(d7zx *e, uint64_t i, size_t pairs)
{
    size_t k = (size_t)(i - e->ms_base);
    if (k >= e->ms_cap) {
        size_t c = e->ms_cap ? e->ms_cap * 2 : 1u << 16;
        uint32_t *o = realloc(e->ms_off, c * sizeof *o);
        if (!o) return -1;
        e->ms_off = o;
        uint8_t *np = realloc(e->ms_np, c);
        if (!np) return -1;
        e->ms_np = np;
        e->ms_cap = c;
    }
    if (!e->ms_pairs || e->ms_pn + 2 * pairs > e->ms_pcap) {
        size_t c = e->ms_pcap ? e->ms_pcap : 1u << 18;
        while (c < e->ms_pn + 2 * pairs) c *= 2;
        uint16_t *q = realloc(e->ms_pairs, c * sizeof *q);
        if (!q) return -1;
        e->ms_pairs = q;
        e->ms_pcap = c;
    }
    return 0;
}

static void normalize(d7zx *e)
{
    uint32_t sub = (uint32_t)(e->fnext + 1 - e->norm) - (WINDOW + 1);
    for (size_t i = 0; i < 65536; i++) e->hash[i] = e->hash[i] > sub ? e->hash[i] - sub : 0;
    for (size_t i = 0; i < 2 * (size_t)(WINDOW + 1); i++) e->son[i] = e->son[i] > sub ? e->son[i] - sub : 0;
    e->norm += sub;
}

/* visits the finder's next position: its matches into the store. -1: out of memory or the pull failed */
static int finder_step(d7zx *e)
{
    uint64_t i = e->fnext;
    if (need(e, i + MATCH_MAX + 1, keep_from(e))) return -1;
    if ((uint32_t)(i + 1 - e->norm) >= 0xF0000000u) normalize(e);
    uint32_t pos = (uint32_t)(i + 1 - e->norm), cbp = (uint32_t)((i + 1) % (WINDOW + 1));
    uint64_t avail = e->n - i;
    uint32_t lenLimit = avail < e->p.fb ? (uint32_t)avail : e->p.fb;
    uint32_t pr[2 * 260];
    unsigned np = 0;
    if (lenLimit >= 3) {
        const uint8_t *cur = at(e, i);
        uint32_t hv = ((cur[2] | ((uint32_t)cur[0] << 8)) ^ crc_tab[cur[1]]) & 0xFFFF;
        uint32_t curMatch = e->hash[hv];
        e->hash[hv] = pos;
        uint32_t *end = e->p.algo ? spec1(lenLimit, curMatch, pos, cur, e->son, cbp, WINDOW + 1, e->p.mc, pr, 2)
                                  : hc_spec(lenLimit, curMatch, pos, cur, e->son, cbp, WINDOW + 1, e->p.mc, pr, 2);
        np = (unsigned)((end - pr) / 2);
        if (np && pr[2 * (np - 1)] == e->p.fb && e->p.fb < MATCH_MAX) {
            /* the longest match is extended past the fast bytes, up to 258 */
            uint32_t L = e->p.fb, d = pr[2 * (np - 1) + 1];
            uint32_t lim = avail < MATCH_MAX ? (uint32_t)avail : MATCH_MAX;
            while (L < lim && cur[L] == cur[(int64_t)L - d]) L++;
            pr[2 * (np - 1)] = L;
        }
    } else {
        /* LzFind moves past a position too near the end without hashing it */
    }
    if (ms_room(e, i, np)) return -1;
    if (i >= e->skip_to) e->mcount += 1 + 2 * (uint64_t)np;
    size_t k = (size_t)(i - e->ms_base);
    e->ms_off[k] = (uint32_t)e->ms_pn;
    e->ms_np[k] = (uint8_t)np;
    for (unsigned j = 0; j < 2 * np; j++) e->ms_pairs[e->ms_pn++] = (uint16_t)pr[j];
    e->fnext++;
    return 0;
}

/* position q's matches (q at or after ms_base) */
static const uint16_t *matches_at(d7zx *e, uint64_t q, unsigned *np)
{
    while (e->fnext <= q) if (finder_step(e)) { *np = 0; return NULL; }
    size_t k = (size_t)(q - e->ms_base);
    *np = e->ms_np[k];
    return e->ms_pairs + e->ms_off[k];
}

/* drops the stored matches of positions before b */
static void ms_rebase(d7zx *e, uint64_t b)
{
    if (b <= e->ms_base) return;
    size_t k = (size_t)(b - e->ms_base), nk = (size_t)(e->fnext - e->ms_base);
    if (k > nk) k = nk;
    size_t p0 = k < nk ? e->ms_off[k] : e->ms_pn;
    memmove(e->ms_pairs, e->ms_pairs + p0, (e->ms_pn - p0) * sizeof *e->ms_pairs);
    e->ms_pn -= p0;
    for (size_t j = k; j < nk; j++) { e->ms_off[j - k] = e->ms_off[j] - (uint32_t)p0; e->ms_np[j - k] = e->ms_np[j]; }
    e->ms_base += k;
}

/* ---- prices ------------------------------------------------------------------------------------------------------ */

static void prices_derive(prices *P)
{
    for (uint32_t L = 3; L <= 258; L++) { unsigned ls = lslot_tab[L]; P->lenp[L] = P->lit[257 + ls] + LEXTRA[ls] * PRICE_UNIT; }
    for (unsigned d = 0; d < 30; d++) P->distp[d] = P->dist[d] + DEXTRA[d] * PRICE_UNIT;
}
/* the next block's prices: RULE (d7z.c, checked again here): the code lengths the block before had, a symbol it did
 * not use costing 11 bits (a distance 6) */
static void prices_of(prices *P, const uint8_t *ll, const uint8_t *dl)
{
    for (int s = 0; s < 288; s++) P->lit[s] = s < 286 && ll[s] ? ll[s] * PRICE_UNIT : 11u * PRICE_UNIT;
    for (int s = 0; s < 30; s++) P->dist[s] = dl[s] ? dl[s] * PRICE_UNIT : 6u * PRICE_UNIT;
    prices_derive(P);
}


/* ---- the parse: one stretch of tokens from pos (d7z.c's rules) --------------------------------------------------- */

static int tput(d7zx *e, tok x)
{
    if (e->nt == e->tcap) {
        size_t c = e->tcap ? e->tcap * 2 : 16384;
        tok *q = realloc(e->t, c * sizeof *q);
        if (!q) return -1;
        e->t = q;
        e->tcap = c;
    }
    e->t[e->nt++] = x;
    return 0;
}

/* Appends the stretch from e->pos to the block's tokens and moves e->pos past it. RULES (d7z.c, from 7-Zip's streams):
 * a longest match past the fast bytes is taken at once; else a shortest path runs forward over the positions the
 * matches reach, strictly cheaper wins (the first path found keeps a tie), stopping where no match reaches further, at
 * NOPT positions, or where a position's longest match is past the fast bytes (that match follows the path). */
/* position q's matches with none past limit: a longer one is cut to end there (as the finder cuts them at the content's
 * end) and the ones after it dropped; fewer than 3 bytes before limit, none */
static const uint16_t *clipped_at(d7zx *e, uint64_t q, uint64_t limit, unsigned *np, uint16_t *tmp)
{
    const uint16_t *pr = matches_at(e, q, np);
    if (!pr || limit - q >= MATCH_MAX) return pr;
    uint32_t rem = (uint32_t)(limit - q);
    if (rem < 3) { *np = 0; return pr; }
    unsigned k = 0;
    for (; k < *np; k++) {
        tmp[2 * k] = pr[2 * k]; tmp[2 * k + 1] = pr[2 * k + 1];
        if (pr[2 * k] >= rem) { tmp[2 * k] = (uint16_t)rem; k++; break; }
    }
    *np = k;
    return tmp;
}

/* the fast algorithm's step (-ma=0, -mx1 to -mx4). RULES: the longest match the finder gives at this position, else a
 * literal; its finder is a HASH CHAIN over the same 3-byte hashes (LzFind's Hc3Zip, hc_spec), walked for the cycles.
 * Found on Myst's first 4 MB at -mx1: the longest match of the binary tree parts from 7z at token 74 (7z takes 26,31
 * where the tree finds 27,72 and 30,229), and of 8,745 oracle matches in the first 60 KB, 5,260 are the tree's longest
 * and the others are shorter and nearer, as a chain cut after 32 cycles finds them; with the hash chain every stream
 * of the battery at -mx1 (fast bytes 16 to 258, cycles 8 to 145, passes 1 to 10) and 32 MB of Myst are exact. The
 * blocks, their division and their codes follow the same rules as the normal algorithm's. */
static int fast_step(d7zx *e, uint64_t limit)
{
    unsigned np;
    uint16_t c1[2 * 260];
    const uint16_t *pr = clipped_at(e, e->pos, limit, &np, c1);
    if (!pr) return -1;
    if (!np) { e->pos++; return tput(e, (tok){ 0, 0 }); }
    uint32_t len = pr[2 * (np - 1)];
    e->pos += len;
    if (len > e->p.fb) e->skip_to = e->pos;
    return tput(e, (tok){ (uint16_t)len, pr[2 * np - 1] });
}

static int stretch(d7zx *e, uint64_t limit)
{
    if (!e->p.algo) return fast_step(e, limit);
    const prices *P = &e->P;
    uint64_t pos = e->pos;
    unsigned np;
    uint16_t c1[2 * 260], c2[2 * 260];
    const uint16_t *pr = clipped_at(e, pos, limit, &np, c1);
    if (!pr) return -1;
    if (!np) { e->pos++; return tput(e, (tok){ 0, 0 }); }
    uint32_t mainLen = pr[2 * (np - 1)];
    if (mainLen > e->p.fb) { e->pos += mainLen; e->skip_to = e->pos; return tput(e, (tok){ (uint16_t)mainLen, pr[2 * np - 1] }); }
    opt *O = e->O;
    for (uint32_t i = 0; i <= mainLen; i++) O[i].price = 0xFFFFFFFFu;
    O[0].price = 0;
    O[1].price = P->lit[*at(e, pos)]; O[1].prev = 0; O[1].len = 0;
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
        uint64_t q = pos + cur;
        unsigned n2;
        if (!e->second && e->ndiv > 1 && e->mcount >= MATCH_MEMORY) break;
        const uint16_t *p2 = clipped_at(e, q, limit, &n2, c2);
        if (!p2) return -1;
        uint32_t newLen = n2 ? p2[2 * (n2 - 1)] : 0;
        if (newLen > e->p.fb) { tail_len = newLen; tail_dist = p2[2 * n2 - 1]; break; }
        uint32_t cp = O[cur].price;
        if (cur + 1 > lenEnd) { lenEnd = cur + 1; O[lenEnd].price = 0xFFFFFFFFu; }
        uint32_t l = cp + P->lit[*at(e, q)];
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
    for (uint32_t a = cur; a; a = O[a].prev) k2++;
    size_t first = e->nt;
    for (uint32_t j = 0; j < k2; j++) if (tput(e, (tok){ 0, 0 })) return -1;
    for (uint32_t a = cur, j = k2; a; a = O[a].prev) e->t[first + --j] = (tok){ O[a].len, O[a].len ? O[a].dist : 0 };
    e->pos += cur;
    if (tail_len) { e->pos += tail_len; e->skip_to = e->pos; if (tput(e, (tok){ (uint16_t)tail_len, (uint16_t)tail_dist })) return -1; }
    return 0;
}

/* ---- blocks ------------------------------------------------------------------------------------------------------ */

/* RULE (d7z.c; Myst's blocks): a top block's first parse ends at the first stretch boundary where it holds the token
 * limit (11264 with one pass) or BLOCK_BYTES content bytes, or at the content's end */
#define BLOCK_BYTES 60923u

/* the code lengths of a block's tokens. RULE (d7z.c's, one threshold corrected): the Huffman codes of the symbol counts,
 * end of block counted once, limited to 11 bits when the block has more than 7000 tokens, 10 when it has more than
 * 2000, else 9. d7z.c had "10 from 2000": Myst's block 16,929 holds exactly 2,000 tokens and the oracle's codes are
 * limited to 9 bits there (its literal 58 has 9 bits where a 10-bit limit gives 10). */
static void block_lens(const d7zx *e, uint64_t a, const tok *t, size_t nt, uint8_t *ll, uint8_t *dl, uint32_t *fl, uint32_t *fd)
{
    memset(fl, 0, 286 * sizeof *fl);
    memset(fd, 0, 30 * sizeof *fd);
    for (size_t i = 0; i < nt; i++) {
        if (!t[i].len) { fl[*at(e, a)]++; a++; }
        else { fl[257 + lslot_tab[t[i].len]]++; fd[dslot(t[i].dist)]++; a += t[i].len; }
    }
    fl[256] = 1;
    unsigned m = nt > 18000 ? 12 : nt > 7000 ? 11 : nt > 2000 ? 10 : 9;
    huffman(fl, ll, 286, m);
    huffman(fd, dl, 30, m);
}

/* ---- bits out ---------------------------------------------------------------------------------------------------- */

static int ob_room(d7zx *e, size_t k)
{
    if (e->on + k <= e->ocap) return 0;
    if (e->ogiven) {
        memmove(e->ob, e->ob + e->ogiven, e->on - e->ogiven);
        e->out_pos += e->ogiven;
        e->on -= e->ogiven;
        e->ogiven = 0;
        if (e->on + k <= e->ocap) return 0;
    }
    size_t c = e->ocap ? e->ocap : 1u << 16;
    while (c < e->on + k) c *= 2;
    uint8_t *q = realloc(e->ob, c);
    if (!q) return -1;
    e->ob = q;
    e->ocap = c;
    return 0;
}
/* (room reserved by the caller) */
static inline void pb(d7zx *e, uint32_t v, unsigned k)
{
    e->acc |= (v & ((1u << k) - 1)) << e->nacc;
    e->nacc += k;
    while (e->nacc >= 8) { e->ob[e->on++] = (uint8_t)e->acc; e->acc >>= 8; e->nacc -= 8; }
}
static void pb_align(d7zx *e) { if (e->nacc) pb(e, 0, 8 - e->nacc); }

/* the code-length runs zlib sends over L[0, n). RULE (d7z.c): 7-Zip's dynamic headers send them so */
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

static void make_head(const uint8_t *ll, const uint8_t *dl, dhead *h)
{
    h->hlit = 286; h->hdist = 30;
    while (h->hlit > 257 && !ll[h->hlit - 1]) h->hlit--;
    while (h->hdist > 1 && !dl[h->hdist - 1]) h->hdist--;
    h->nr = runs(ll, h->hlit, h->sym, h->ext);
    h->nr += runs(dl, h->hdist, h->sym + h->nr, h->ext + h->nr);
    uint32_t cf[19] = { 0 };
    for (unsigned i = 0; i < h->nr; i++) cf[h->sym[i]]++;
    huffman(cf, h->cl, 19, 7);
    codes_of(h->cl, 19, h->cc);
    h->hclen = 19;
    while (h->hclen > 4 && !h->cl[CLORDER[h->hclen - 1]]) h->hclen--;
    h->bits = 5 + 5 + 4 + 3 * h->hclen;
    for (unsigned i = 0; i < h->nr; i++) h->bits += h->cl[h->sym[i]] + (h->sym[i] == 16 ? 2 : h->sym[i] == 17 ? 3 : h->sym[i] == 18 ? 7 : 0);
}

static void put_tokens(d7zx *e, uint64_t a, const tok *t, size_t nt, const uint8_t *ll, const uint8_t *dl, const uint16_t *lc,
                       const uint16_t *dc)
{
    for (size_t i = 0; i < nt; i++) {
        if (!t[i].len) { uint8_t c = *at(e, a); pb(e, lc[c], ll[c]); a++; continue; }
        unsigned ls = lslot_tab[t[i].len], ds = dslot(t[i].dist);
        pb(e, lc[257 + ls], ll[257 + ls]);
        pb(e, t[i].len - LBASE[ls], LEXTRA[ls]);
        pb(e, dc[ds], dl[ds]);
        pb(e, t[i].dist - DBASE[ds], DEXTRA[ds]);
        a += t[i].len;
    }
    pb(e, lc[256], ll[256]);
}


/* the bits of the block's tokens under codes ll, dl (end of block included) */
static uint64_t token_bits(const uint32_t *fl, const uint32_t *fd, const uint8_t *ll, const uint8_t *dl)
{
    uint64_t b = 0;
    for (int s = 0; s < 286; s++) b += (uint64_t)fl[s] * (ll[s] + (s >= 257 ? LEXTRA[s - 257] : 0));
    for (int s = 0; s < 30; s++) b += (uint64_t)fd[s] * (dl[s] + DEXTRA[s]);
    return b;
}

/* Writes the block of tokens e->t from content a to a + nb. RULES:
 *   - A block is stored when 8 * (its bytes + 5) is at most its dynamic form's bits (the 3 block bits, the header and
 *     the tokens with the end of block), else dynamic. Found over Myst's 21,891 blocks (6,092 of them stored): with the
 *     oracle's block types forced on this encoder and each block's prices logged, the only stored price that orders
 *     every block as the oracle does, whatever the bit position, is a constant 40 bits plus the bytes (the true cost,
 *     with the padding to a byte from the actual position, misorders four blocks, the first at content 17,262,417:
 *     stored 90,290 bits there against 90,289 dynamic, and the oracle stored it); a tie goes to stored.
 *   - The fixed codes are never used: on 1 to 200 bytes of text 7z writes stored blocks (up to 50 bytes) or dynamic ones
 *     (100 and 200 bytes: 79 and 133 bytes of stream where fixed codes would take 66 and 132), and no oracle stream
 *     tested has a fixed block.
 *   - The block's code lengths set the next block's prices whatever it was written as (stored blocks included: Myst's
 *     blocks after stored ones follow from them). */
static uint64_t store_price(uint64_t nb) { return 8 * (nb + 5); }

/* the dynamic block of the tokens e->t (from content a): its code lengths into e->newll, e->newdl, its bits (the 3 block
 * bits, the header, the tokens and the end of block) */
static uint64_t make_tables(d7zx *e, uint64_t a)
{
    block_lens(e, a, e->t, e->nt, e->newll, e->newdl, e->fl, e->fd);
    e->newll[286] = e->newll[287] = 0;
    make_head(e->newll, e->newdl, &e->head);
    return 3 + e->head.bits + token_bits(e->fl, e->fd, e->newll, e->newdl);
}

static int write_stored(d7zx *e, uint64_t a, uint64_t nb, int final)
{
    if (ob_room(e, (size_t)nb + 16)) return -1;
    pb(e, (uint32_t)final, 1);
    pb(e, 0, 2);
    pb_align(e);
    pb(e, (uint32_t)nb, 16);
    pb(e, (uint32_t)(~nb & 0xFFFF), 16);
    for (uint64_t i = 0; i < nb; i++) e->ob[e->on++] = *at(e, a + i);
    return 0;
}

/* the tokens e->t from a as a dynamic block with the code lengths make_tables gave */
static int write_dynamic(d7zx *e, uint64_t a, uint64_t bits, int final)
{
    uint16_t lc[288], dc[30];
    const dhead *h = &e->head;
    if (ob_room(e, (size_t)(bits / 8) + 16)) return -1;
    pb(e, (uint32_t)final, 1);
    pb(e, 2, 2);
    pb(e, h->hlit - 257, 5); pb(e, h->hdist - 1, 5); pb(e, h->hclen - 4, 4);
    for (unsigned i = 0; i < h->hclen; i++) pb(e, h->cl[CLORDER[i]], 3);
    for (unsigned i = 0; i < h->nr; i++) {
        pb(e, h->cc[h->sym[i]], h->cl[h->sym[i]]);
        if (h->sym[i] == 16) pb(e, h->ext[i], 2); else if (h->sym[i] == 17) pb(e, h->ext[i], 3); else if (h->sym[i] == 18) pb(e, h->ext[i], 7);
    }
    codes_of(e->newll, 288, lc); codes_of(e->newdl, 30, dc);
    put_tokens(e, a, e->t, e->nt, e->newll, e->newdl, lc, dc);
    return 0;
}

/* One parse of [pos0, ...): the top block's first parse ends at the token limit, BLOCK_BYTES, the match memory or the
 * content's end; every later parse at `req` bytes or at `limit` (never past the top block's end), past which no token
 * goes, its matches cut to end there.
 *
 * RULES OF THE PASSES (-mpass=N; found on Myst's first 4 MB at -mpass 2, 3 and 10, then checked on the battery of
 * synthetic inputs at -mx7, -mx9, -mpass 4, 11 and 15 and on 32 MB of Myst at -mx7 and -mx9). With N > 1:
 *   - a top block is priced by parsing it twice (N - 8 times above 10 passes), each parse priced by the codes of the
 *     parse before; then, while there are divisions left (min(N, 10) levels in all) and it has at least 128 tokens, its
 *     halves are priced the same way from its codes: the first asked for half its bytes (and ending past that at a
 *     stretch's end, as 7z's do: 15,267 and 15,208 bytes for a 30,475-byte half), the second the rest, both at least
 *     64 bytes. The halves are used when they cost less than the block (strictly), and a block's price is the least of
 *     its dynamic, fixed (below), stored and halves' prices. 7z -mpass=2 cuts Myst's first 60,950-byte block into
 *     30,475 and 30,475, -mpass=3 into 15,267, 15,208 and 30,475.
 *   - the token limit of a top block's first parse is 7168 + 4096 times the levels (11264 with one pass), and the code
 *     lengths may reach 12 bits above 18000 tokens;
 *   - a block of at most FIXED_MAX tokens is also priced with the fixed codes, parsed again with their prices, and
 *     written so when that is cheaper (strictly) than its dynamic form: -mpass=10 writes a 243-byte fixed block 667,136
 *     bytes into Myst's tarball; one pass never writes one;
 *   - each block written as a dynamic one is parsed once more, priced by its own codes, and written with that parse's
 *     codes; a fixed one is parsed again with the fixed codes;
 *   - the next top block is priced by the top block's own codes after its two parses (not by the last block written:
 *     with those, Myst's second top block parts from 7z's at its sixth token). */
static uint64_t try_block(d7zx *e, uint64_t pos0, uint64_t req, uint64_t limit)
{
    e->pos = pos0;
    e->nt = 0;
    if (e->second && limit > e->top_end) limit = e->top_end;
    for (;;) {
        if (e->pos - pos0 >= req) break;
        if (!e->second ? (e->pos >= e->n || e->nt >= e->vbs || (e->ndiv > 1 && e->mcount >= MATCH_MEMORY)) : e->pos >= limit) break;
        if (stretch(e, e->second ? limit : e->n)) return UINT64_MAX;
    }
    if (!e->second) e->top_end = e->pos;
    e->second = 1;
    return e->pos - pos0;
}

/* table ti's block parsed npasses times, each pass priced by the codes of the one before (the first by the table's own
 * code lengths); the table keeps the last pass's code lengths and size. Its dynamic price, or UINT64_MAX. */
static uint64_t try_dyn(d7zx *e, unsigned ti, unsigned npasses, uint64_t limit)
{
    xtab *t = &e->tabs[ti];
    prices_of(&e->P, t->ll, t->dl);
    uint64_t req = t->bsize, act = 0, price = 0;
    for (unsigned p = 0; p < npasses; p++) {
        act = try_block(e, t->pos, req, limit);
        if (act == UINT64_MAX) return UINT64_MAX;
        req = act;
        price = make_tables(e, t->pos);
        prices_of(&e->P, e->newll, e->newdl);
    }
    memcpy(t->ll, e->newll, sizeof t->ll);
    memcpy(t->dl, e->newdl, sizeof t->dl);
    t->bsize = act;
    return price;
}

/* table ti's block parsed once with the fixed codes' prices; its price with the fixed codes, or UINT64_MAX */
#define FIXED_MAX 256u
static uint64_t try_fixed(d7zx *e, unsigned ti, uint64_t limit)
{
    xtab *t = &e->tabs[ti];
    uint8_t fll[288], fdl[30];
    fixed_lens(fll, fdl);
    prices_of(&e->P, fll, fdl);
    uint64_t act = try_block(e, t->pos, t->bsize, limit);
    if (act == UINT64_MAX) return UINT64_MAX;
    uint32_t fl[286], fd[30];
    uint8_t ll[288], dl[30];
    block_lens(e, t->pos, e->t, e->nt, ll, dl, fl, fd);
    return 3 + token_bits(fl, fd, fll, fdl);
}

/* table ti's price: its dynamic block's, or its stored block's when that is no more; with divisions left, its halves'
 * when they cost less (each half starting from this block's codes; the first half asked for half its bytes, the second
 * the rest, neither going past this block's end) */
static uint64_t get_price(d7zx *e, unsigned ti, unsigned ndiv, uint64_t limit)
{
    xtab *t = &e->tabs[ti];
    uint64_t price = try_dyn(e, ti, e->npasses, limit);
    if (price == UINT64_MAX) return UINT64_MAX;
    size_t nvalues = e->nt;
    uint64_t pos_after = e->pos;
    t->fixed = 0;
    if (e->ndiv > 1 && nvalues <= FIXED_MAX) {
        uint64_t fp = try_fixed(e, ti, limit);
        if (fp == UINT64_MAX) return UINT64_MAX;
        t->fixed = fp < price;
        if (t->fixed) price = fp;
    }
    uint64_t sto = store_price(t->bsize);
    t->store = sto <= price;
    if (t->store) price = sto;
    t->use_sub = 0;
    t->limit = limit;
    if (ndiv > 1 && nvalues >= 128) {
        xtab *t0 = &e->tabs[2 * ti], *t1 = &e->tabs[2 * ti + 1];
        uint64_t end = t->pos + t->bsize;
        memcpy(t0->ll, t->ll, sizeof t->ll); memcpy(t0->dl, t->dl, sizeof t->dl);
        t0->bsize = t->bsize >> 1;
        t0->pos = t->pos;
        uint64_t sub = get_price(e, 2 * ti, ndiv - 1, end);
        if (sub == UINT64_MAX) return UINT64_MAX;
        uint64_t b2 = t->bsize - t0->bsize;
        if (t0->bsize >= 64 && b2 >= 64) {
            memcpy(t1->ll, t->ll, sizeof t->ll); memcpy(t1->dl, t->dl, sizeof t->dl);
            t1->bsize = b2;
            t1->pos = t0->pos + t0->bsize;
            uint64_t s1 = get_price(e, 2 * ti + 1, ndiv - 1, end);
            if (s1 == UINT64_MAX) return UINT64_MAX;
            sub += s1;
            t->use_sub = sub < price;
            if (t->use_sub) price = sub;
        }
    }
    e->pos = pos_after;
    return price;
}

/* writes table ti's block, or its halves */
static int code_block(d7zx *e, unsigned ti, int final)
{
    xtab *t = &e->tabs[ti];
    if (t->use_sub) return code_block(e, 2 * ti, 0) || code_block(e, 2 * ti + 1, final) ? -1 : 0;
    if (t->store) return write_stored(e, t->pos, t->bsize, final);
    if (t->fixed) {
        uint16_t lc[288], dc[30];
        uint8_t fll[288], fdl[30];
        fixed_lens(fll, fdl);
        if (try_fixed(e, ti, t->pos + t->bsize) == UINT64_MAX) return -1;
        if (ob_room(e, (size_t)e->nt * 4 + 16)) return -1;
        pb(e, (uint32_t)final, 1);
        pb(e, 1, 2);
        codes_of(fll, 288, lc); codes_of(fdl, 30, dc);
        put_tokens(e, t->pos, e->t, e->nt, fll, fdl, lc, dc);
        return 0;
    }
    uint64_t bits;
    if (e->ndiv > 1) {
        /* parsed once more, priced by its own codes */
        if (try_dyn(e, ti, 1, t->pos + t->bsize) == UINT64_MAX) return -1;
        bits = 3 + e->head.bits + token_bits(e->fl, e->fd, e->newll, e->newdl);
    } else {
        /* (one pass: the tokens and codes are the ones its price was taken with) */
        bits = 3 + e->head.bits + token_bits(e->fl, e->fd, e->newll, e->newdl);
    }
    return write_dynamic(e, t->pos, bits, final);
}

/* one top block: parsed, divided, written */
static int next_block(d7zx *e)
{
    uint64_t a = e->pos;
    ms_rebase(e, a);
    e->nt = 0;
    /* (an empty content is one block like any other: one pass stores it, as 7z -mx5 does, "01 00 00 FF FF"; several
     * passes write it with the fixed codes, as 7z -mx7 and 7-Zip 9.20 do, "03 00") */
    xtab *t = &e->tabs[1];
    memcpy(t->ll, e->newll, sizeof t->ll);
    memcpy(t->dl, e->newdl, sizeof t->dl);
    t->pos = a;
    t->bsize = BLOCK_BYTES;
    e->second = 0;
    e->mcount = 0;
    for (uint64_t q = a; q < e->fnext; q++) e->mcount += 1 + 2 * (uint64_t)e->ms_np[q - e->ms_base];
    if (get_price(e, 1, e->ndiv, e->n) == UINT64_MAX) return -1;
    if (need(e, e->top_end, keep_from(e) < a ? keep_from(e) : a)) return -1;
    if (code_block(e, 1, e->top_end == e->n)) return -1;
    memcpy(e->newll, t->ll, sizeof t->ll);
    memcpy(e->newdl, t->dl, sizeof t->dl);
    e->pos = e->top_end;
    ms_rebase(e, e->pos);
    return 0;
}

/* ---- the interface ----------------------------------------------------------------------------------------------- */

int d7zx_makes(const d7zx_params *p) { return !d7zx_params_valid(p); }

d7zx *d7zx_new(const d7zx_params *p, uint64_t content_n, d7zx_pull_fn pull, void *ctx)
{
    if (!d7zx_makes(p)) return NULL;
    tables();
    d7zx *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->p = *p;
    e->n = content_n;
    e->pull = pull;
    e->ctx = ctx;
    e->ib = malloc(BUFCAP);
    e->hash = calloc(65536, sizeof *e->hash);
    e->son = calloc(2 * (size_t)(WINDOW + 1), sizeof *e->son);
    e->O = malloc((NOPT + MATCH_MAX + 8) * sizeof *e->O);
    e->ndiv = p->passes < 10 ? p->passes : 10;
    e->npasses = p->passes == 1 ? 1 : p->passes <= 10 ? 2 : 2 + p->passes - 10;
    e->vbs = (7u << 10) + (1u << 12) * (size_t)e->ndiv;
    e->tabs = malloc(((size_t)2 << e->ndiv) * sizeof *e->tabs);
    if (!e->ib || !e->hash || !e->son || !e->O || !e->tabs) { d7zx_free(e); return NULL; }
    /* the first block's prices, as code lengths. RULE: a literal costs 8 bits, a length code and a distance code 10
     * bits together (here 5 and 5; only their sum is ever used), plus their extra bits. Found by scanning uniform
     * prices (in 1/16 bits) over the first block of 7z -mx5 on 200 KB of Myst's tarball: the fixed codes' lengths part
     * from the oracle at token 376 (3,71 then 3,19 against two literals and 4,19), d7z.c's 8.75 and 6.5 + 5 bits at
     * token 3739, and every pair with the literal at 8 bits and the length and distance at 10 bits together gives the
     * oracle's 8,827 tokens; the first blocks of every stream tested since agree. */
    for (int s = 0; s < 288; s++) e->newll[s] = s < 256 ? 8 : 5;
    for (int s = 0; s < 30; s++) e->newdl[s] = 5;
    return e;
}

void d7zx_free(d7zx *e)
{
    if (!e) return;
    free(e->ib); free(e->hash); free(e->son); free(e->ms_off); free(e->ms_np); free(e->ms_pairs);
    free(e->O); free(e->t); free(e->ob); free(e->tabs);
    free(e);
}

int d7zx_more(d7zx *e, const uint8_t **out, size_t *n)
{
    *out = NULL;
    *n = 0;
    if (e->failed) return -1;
    if (e->ogiven < e->on) {
        *out = e->ob + e->ogiven; *n = e->on - e->ogiven; e->ogiven = e->on;
        return 1;
    }
    if (e->done) return 0;
    e->out_pos += e->ogiven;
    e->on = e->ogiven = 0;
    if (next_block(e)) { e->failed = 1; return -1; }
    if (e->pos >= e->n) {
        if (ob_room(e, 2)) { e->failed = 1; return -1; }
        pb_align(e);
        e->done = 1;
    }
    *out = e->ob; *n = e->on; e->ogiven = e->on;
    return 1;
}

uint64_t d7zx_out_pos(const d7zx *e) { return e->out_pos + e->ogiven; }
uint64_t d7zx_in_pos(const d7zx *e) { return e->ib_base + e->ib_n; }

/* ---- snapshots --------------------------------------------------------------------------------------------------- */

struct d7zx_snap {
    d7zx e;                                /* the scalars; its pointers are not used */
    uint32_t *hash, *son;
    uint32_t *ms_off;
    uint8_t *ms_np;
    uint16_t *ms_pairs;
    size_t nms;
    uint8_t *pend;                         /* output bytes made but not given */
    size_t npend;
    uint64_t from;                         /* the content offset the restored encoder pulls from */
};

d7zx_snap *d7zx_save(const d7zx *e)
{
    if (e->failed) return NULL;
    d7zx_snap *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->e = *e;
    s->nms = (size_t)(e->fnext - e->ms_base);
    s->npend = e->on - e->ogiven;
    s->hash = malloc(65536 * sizeof *s->hash);
    s->son = malloc(2 * (size_t)(WINDOW + 1) * sizeof *s->son);
    s->ms_off = malloc((s->nms + 1) * sizeof *s->ms_off);
    s->ms_np = malloc(s->nms + 1);
    s->ms_pairs = malloc((e->ms_pn + 1) * sizeof *s->ms_pairs);
    s->pend = malloc(s->npend + 1);
    if (!s->hash || !s->son || !s->ms_off || !s->ms_np || !s->ms_pairs || !s->pend) { d7zx_snap_free(s); return NULL; }
    memcpy(s->hash, e->hash, 65536 * sizeof *s->hash);
    memcpy(s->son, e->son, 2 * (size_t)(WINDOW + 1) * sizeof *s->son);
    if (s->nms) { memcpy(s->ms_off, e->ms_off, s->nms * sizeof *s->ms_off); memcpy(s->ms_np, e->ms_np, s->nms); }
    if (e->ms_pn) memcpy(s->ms_pairs, e->ms_pairs, e->ms_pn * sizeof *s->ms_pairs);
    if (s->npend) memcpy(s->pend, e->ob + e->ogiven, s->npend);
    s->from = keep_from(e);
    return s;
}

void d7zx_snap_free(d7zx_snap *s)
{
    if (!s) return;
    free(s->hash); free(s->son); free(s->ms_off); free(s->ms_np); free(s->ms_pairs); free(s->pend);
    free(s);
}

uint64_t d7zx_snap_out_pos(const d7zx_snap *s) { return s->e.out_pos + s->e.ogiven; }
uint64_t d7zx_snap_pull_from(const d7zx_snap *s) { return s->from; }

d7zx *d7zx_restore(const d7zx_snap *s, d7zx_pull_fn pull, void *ctx)
{
    d7zx *e = d7zx_new(&s->e.p, s->e.n, pull, ctx);
    if (!e) return NULL;
    uint8_t *ib = e->ib;
    uint32_t *hash = e->hash, *son = e->son;
    opt *O = e->O;
    xtab *tabs = e->tabs;
    *e = s->e;
    e->pull = pull; e->ctx = ctx;
    e->ib = ib; e->hash = hash; e->son = son; e->O = O; e->tabs = tabs;
    e->ms_off = NULL; e->ms_np = NULL; e->ms_pairs = NULL; e->ms_cap = e->ms_pcap = 0;
    e->t = NULL; e->tcap = 0; e->nt = 0;
    e->ob = NULL; e->ocap = 0;
    memcpy(e->hash, s->hash, 65536 * sizeof *e->hash);
    memcpy(e->son, s->son, 2 * (size_t)(WINDOW + 1) * sizeof *e->son);
    /* the stored matches */
    e->ms_pn = 0;
    if (s->nms && ms_room(e, e->ms_base + s->nms - 1, s->e.ms_pn / 2 + 1)) { d7zx_free(e); return NULL; }
    if (s->nms) { memcpy(e->ms_off, s->ms_off, s->nms * sizeof *e->ms_off); memcpy(e->ms_np, s->ms_np, s->nms); }
    if (s->e.ms_pn) memcpy(e->ms_pairs, s->ms_pairs, s->e.ms_pn * sizeof *e->ms_pairs);
    e->ms_pn = s->e.ms_pn;
    /* the content window from s->from */
    e->ib_base = s->from;
    e->ib_n = 0;
    uint64_t upto = s->e.ib_base + s->e.ib_n;
    if (upto > s->from) {
        size_t k = (size_t)(upto - s->from);
        if (k > BUFCAP || pull(ctx, e->ib, k) != 0) { d7zx_free(e); return NULL; }
        e->ib_n = k;
    }
    /* the output not yet given */
    e->out_pos = d7zx_snap_out_pos(s);
    e->on = e->ogiven = 0;
    if (s->npend) {
        if (ob_room(e, s->npend)) { d7zx_free(e); return NULL; }
        memcpy(e->ob, s->pend, s->npend);
        e->on = s->npend;
    }
    return e;
}
