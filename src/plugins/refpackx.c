/* refpackx.c - EA's RefPack streams made again exactly (refpackx.h). Our own code (arc-refpack, 12-28).
 *
 * HOW IT WAS FOUND (no encoder's source was read; every behaviour comes from the bytes the encoders write):
 *   - SimCity 4's QFS resources (Maxis): all 3,903 streams of EP1.dat were decoded and their opcodes compared with a
 *     greedy parse of their decoded bytes. Longest match, nearest of equals, and RefPack's literal runs (112, then a
 *     multiple of 4, then 0 to 3 on the next code) gave 1,678 exactly; every other one first differed where the original
 *     took a shorter match nearer (4 bytes at 512 back, a 2-byte code) over a longer one farther (5 bytes at 1,164 back,
 *     a 3-byte code). Taking the match of greatest length less code size, the first of equals, made all 3,903 again.
 *   - EA Canada's library as the Command & Conquer Generals source ships it (GPL 3: only built in scratch and run as a
 *     black box over the same 3,903 decoded streams and synthetic files; never read): the very same choices everywhere
 *     but at the ends: it stops 4 bytes short of the end (a match there is cut, or the bytes are literals) and does not
 *     search the last 7 positions (a match that would start 7 bytes from the end was literals in 47 streams; at 8 it is
 *     searched). Synthetic files settled the rest on it: a match exactly 131,072 back is not used (131,071 is), no limit
 *     on the chains (three-letter random text, 300 KB, and 200 KB of two bytes made again exactly), runs of one byte and
 *     long repeats (matches cut at 1,028).
 *   - Harry Potter: Quidditch World Cup's 502 .ccd streams: never a match farther than 16,383 back (the longest distance in
 *     all of them); with that window and the library's ends, all 502 exactly. Dungeon Keeper 2's 2,015 WAD streams and
 *     Porsche Unleashed's 78 files: SimCity 4's ends, all exactly. FIFA 2005's 16,983 files: the library's, all exactly.
 * SPEED: the parse visits a position's candidates nearest first and needs only those that could do better: a later
 * candidate is farther, so its code is no smaller for the same length, and (by the code sizes) only a LONGER match can
 * be worth more; a candidate is skipped unless its byte at the best length agrees, and the walk ends at a match as long
 * as can be. The results are the same as the plain walk's (each test compares with the oracles' streams). */
#include "refpackx.h"

#include <stdlib.h>
#include <string.h>

#define HBITS 17
#define HSIZE (1u << HBITS)
#define WMASK (RPX_WINDOW - 1)

typedef struct sink {
    unsigned char *out;          /* write: the buffer (NULL in check mode) */
    const unsigned char *want;   /* check: the expected bytes */
    size_t cap, n;               /* write: room; check: want's length. n: bytes sent so far */
    int bad;                     /* check: a byte differed (or ran past want) */
} sink;

static inline void put1(sink *s, unsigned v)
{
    if (s->want) { if (s->n >= s->cap || s->want[s->n] != (unsigned char)v) s->bad = 1; }
    else if (s->n < s->cap) s->out[s->n] = (unsigned char)v;
    ++s->n;
}
static inline void putn(sink *s, const unsigned char *p, size_t k)
{
    if (s->want) { if (k > s->cap - (s->n < s->cap ? s->n : s->cap) || memcmp(s->want + s->n, p, k) != 0) s->bad = 1; }
    else if (s->n < s->cap) memcpy(s->out + s->n, p, k <= s->cap - s->n ? k : s->cap - s->n);
    s->n += k;
}

/* literals dec[at, at + lit) before a match (or the end): runs of 112, then the largest multiple of 4; returns the 0 to 3
 * left (they ride on the next code) */
static size_t lits(sink *s, const unsigned char *dec, size_t at, size_t lit)
{
    while (lit >= 4 && !s->bad) {
        size_t k = lit > 112 ? 112 : (lit & ~(size_t)3);
        put1(s, 0xE0 + (unsigned)(k >> 2) - 1);
        putn(s, dec + at, k);
        at += k;
        lit -= k;
    }
    return lit;
}

static inline unsigned cost(size_t len, size_t d) { return (len <= 10 && d <= 1024) ? 2 : (len <= 67 && d <= 16384) ? 3 : 4; }
static inline unsigned hash3(const unsigned char *p) { return ((unsigned)p[0] << 9 ^ (unsigned)p[1] << 4 ^ p[2]) & (HSIZE - 1); }

/* each variant's ends and window (refpackx.h) */
static const struct { size_t tail, minleft, window; } VARS[RPX_VARIANTS] = {
    { 0, 0, 0 },
    { 0, 3, RPX_WINDOW },        /* RPX_TOEND */
    { 4, 8, RPX_WINDOW },        /* RPX_EAC */
    { 4, 8, 16384 },             /* RPX_EAC16 */
};

/* the parse into s; 0, or -1 when out of memory or v is not a variant */
static int parse(const unsigned char *dec, size_t n, int v, sink *s)
{
    if (v <= 0 || v >= RPX_VARIANTS) return -1;
    const size_t tail = VARS[v].tail, minleft = VARS[v].minleft, window = VARS[v].window;
    int32_t *head = malloc(sizeof(int32_t) * HSIZE), *prev = malloc(sizeof(int32_t) * RPX_WINDOW);
    if (!head || !prev) { free(head); free(prev); return -1; }
    memset(head, 0xFF, sizeof(int32_t) * HSIZE);
    const size_t lim = n > tail ? n - tail : 0;
    size_t i = 0, lit0 = 0;
    while (i < n && !s->bad) {
        size_t best = 0, bd = 0;
        long bv = 0;
        if (i + 3 <= lim && n - i >= minleft) {
            size_t mx = lim - i;
            if (mx > RPX_MAXLEN) mx = RPX_MAXLEN;
            const unsigned char *p = dec + i;
            for (int32_t c = head[hash3(p)]; c >= 0 && i - (size_t)c < window; c = prev[(size_t)c & WMASK]) {
                const unsigned char *q = dec + c;
                if (q[best] != p[best] || q[0] != p[0] || q[1] != p[1] || q[2] != p[2]) continue;   /* (best < mx always) */
                size_t L = 3;
                while (L < mx && q[L] == p[L]) ++L;
                if (L <= best) continue;
                const size_t d = i - (size_t)c;
                if ((L < 4 && d > 1024) || (L < 5 && d > 16384)) continue;
                const long w = (long)L - (long)cost(L, d);
                if (w > bv) { bv = w; best = L; bd = d; if (L == mx) break; }
            }
        }
        size_t step = best ? best : 1;
        for (size_t k = 0; k < step; ++k, ++i)
            if (i + 3 <= n) { unsigned h = hash3(dec + i); prev[i & WMASK] = head[h]; head[h] = (int32_t)i; }
        if (best) {
            const size_t at = i - best;   /* where the match begins */
            size_t l = lits(s, dec, lit0, at - lit0);
            const size_t dd = bd - 1;
            const unsigned c = cost(best, bd);
            if (c == 2) { put1(s, (unsigned)((dd >> 8) << 5 | (best - 3) << 2 | l)); put1(s, dd & 0xFF); }
            else if (c == 3) { put1(s, 0x80 | (unsigned)(best - 4)); put1(s, (unsigned)(l << 6 | dd >> 8)); put1(s, dd & 0xFF); }
            else { put1(s, 0xC0 | (unsigned)((dd >> 16) << 4 | ((best - 5) >> 8) << 2 | l)); put1(s, (dd >> 8) & 0xFF); put1(s, dd & 0xFF); put1(s, (best - 5) & 0xFF); }
            putn(s, dec + at - l, l);
            lit0 = i;
        }
    }
    if (!s->bad) {
        size_t l = lits(s, dec, lit0, n - lit0);
        put1(s, 0xFC | (unsigned)l);
        putn(s, dec + n - l, l);
    }
    free(head);
    free(prev);
    return 0;
}

size_t rpx_encode(const unsigned char *dec, size_t n, int v, unsigned char *out, size_t cap)
{
    if (n > 0x7FFFFFFFu) return 0;
    sink s = { out, NULL, cap, 0, 0 };
    return parse(dec, n, v, &s) == 0 ? s.n : 0;
}

int rpx_check(const unsigned char *dec, size_t n, int v, const unsigned char *ops, size_t ops_n)
{
    if (n > 0x7FFFFFFFu) return 0;
    sink s = { NULL, ops, ops_n, 0, 0 };
    if (parse(dec, n, v, &s) != 0) return v > 0 && v < RPX_VARIANTS ? -1 : 0;
    return !s.bad && s.n == ops_n;
}

int rpx_find(const unsigned char *dec, size_t n, const unsigned char *ops, size_t ops_n)
{
    for (int v = 1; v < RPX_VARIANTS; ++v) {
        int r = rpx_check(dec, n, v, ops, ops_n);
        if (r != 0) return r < 0 ? -1 : v;
    }
    return 0;
}
