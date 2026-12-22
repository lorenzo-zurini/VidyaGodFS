/* pre2lz.h - a small writer of Resident Evil 2 PC LZ + Huffman streams (re2lz.h's layout) for the tests: flat codes
 * (every main symbol 9 bits, every distance class 4 bits: complete codes), a greedy parse of the nearest match of 3 to
 * 258 bytes over a hash of 3 bytes (not the game's: its streams need fixes), blocks of at most `per` items. */
#ifndef PRE2LZ_H
#define PRE2LZ_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct p2w { unsigned char *p; size_t n; unsigned cur, fill; } p2w;
static void p2_bit(p2w *w, unsigned b) { w->cur = w->cur << 1 | (b & 1); if (++w->fill == 8) { w->p[w->n++] = (unsigned char)w->cur; w->cur = w->fill = 0; } }
static void p2_bits(p2w *w, unsigned v, unsigned k) { while (k--) p2_bit(w, v >> k); }
static void p2_gamma(p2w *w, unsigned v) { unsigned z = 0; while ((v >> (z + 1)) > 0) ++z; for (unsigned i = 0; i < z; ++i) p2_bit(w, 0); p2_bits(w, v, z + 1); }

/* the code lengths of a block: pre code {9: 1 bit}, main all 9, distance all 4 */
static void p2_tables(p2w *w)
{
    for (unsigned i = 0; i < 16; ++i) {   /* pre: lengths 0 ... 0, 1 at symbol 9, then 0 */
        if (i == 9 || i == 10) { p2_bit(w, 1); p2_gamma(w, 1); }   /* (0 ^ 1 = 1, then 1 ^ 1 = 0) */
        else p2_bit(w, 0);
    }
    p2_bit(w, 1);                       /* the first run is coded */
    p2_gamma(w, 1); p2_bit(w, 0);       /* one value: 9 (pre symbol 9: code 0) */
    p2_gamma(w, 511);                   /* then 511 zeros: the same length again */
    p2_bit(w, 1); p2_gamma(w, 4);       /* distance: 4, then the same */
    for (unsigned i = 1; i < 16; ++i) p2_bit(w, 0);
}

/* the longest match at k (3 to 258 bytes, within 16384, the nearest of equal ones) by brute force: *D its distance */
static unsigned p2_longest(const unsigned char *d, size_t n, size_t k, unsigned *D)
{
    unsigned best = 0;
    for (size_t dist = 1; dist <= k && dist <= 16384; ++dist) {
        unsigned L = 0;
        while (L < 258 && k + L < n && d[k + L - dist] == d[k + L]) ++L;
        if (L > best) { best = L; *D = (unsigned)dist; if (L == 258) break; }
    }
    return best >= 3 ? best : 0;
}

/* the stream of d[0, n) into out (room: about n * 9 / 8 + n / 4 + 64); its length. exact: the parse re2lz's predictor
 * makes (the longest match, the nearest of equal ones, a literal when the next position's is longer: no fixes) */
static size_t pre2lz_write_x(const unsigned char *d, size_t n, unsigned per, const unsigned char head[4], unsigned char *out, int exact)
{
    p2w w = { out, 0, 0, 0 };
    memcpy(out, head, 4);
    w.n = 4;
    int32_t *hh = malloc(sizeof(int32_t) << 14);
    for (size_t i = 0; i < (1u << 14); ++i) hh[i] = -1;
    /* the items first (literal: len 0), then the blocks */
    size_t cap = n + 1, ni = 0;
    uint32_t *it = malloc(cap * sizeof *it);
    for (size_t k = 0; k < n;) {
        unsigned L = 0, D = 0;
        if (exact) {
            unsigned D2 = 0;
            L = p2_longest(d, n, k, &D);
            if (L && k + 1 < n && p2_longest(d, n, k + 1, &D2) > L) L = 0;
        } else if (k + 3 <= n) {
            unsigned h = ((unsigned)d[k] << 8 ^ (unsigned)d[k + 1] << 4 ^ d[k + 2]) & 0x3FFF;
            int32_t c = hh[h];
            if (c >= 0 && k - (size_t)c <= 16384 && !memcmp(d + c, d + k, 3)) {
                L = 3;
                while (L < 258 && k + L < n && d[c + L] == d[k + L]) ++L;
                D = (unsigned)(k - (size_t)c);
            }
            hh[h] = (int32_t)k;
        }
        if (L >= 3) { it[ni++] = (uint32_t)(L << 16 | D); k += L; }
        else { it[ni++] = d[k]; ++k; }
    }
    size_t i = 0;
    while (i < ni) {
        size_t cnt = ni - i < per ? ni - i : per;
        p2_bits(&w, (unsigned)(cnt & 255), 8);
        p2_bits(&w, (unsigned)(cnt >> 8), 8);
        p2_tables(&w);
        for (size_t j = 0; j < cnt; ++j, ++i) {
            uint32_t x = it[i];
            if (x < 256) { p2_bits(&w, x, 9); continue; }
            unsigned L = x >> 16, v = (x & 0xFFFF) - 1, c = 0;
            while ((v >> c) > 0) ++c;
            p2_bits(&w, 253 + L, 9);
            p2_bits(&w, c, 4);
            if (c > 1) p2_bits(&w, v - (1u << (c - 1)), c - 1);
        }
    }
    p2_bits(&w, 0, 16);
    while (w.fill) p2_bit(&w, 0);
    free(hh); free(it);
    return w.n;
}

static size_t pre2lz_write(const unsigned char *d, size_t n, unsigned per, const unsigned char head[4], unsigned char *out)
{
    return pre2lz_write_x(d, n, per, head, out, 0);
}

#endif
