/* arjkat.h - the inputs of test_arj's known answers for ARJ's own encoder (arjenc.h). The same bytes were written to
 * files and compressed by ARJ 2.41a and 2.50a under DOSBox-X (agent arj, 12-29); test_arj.c holds the size and CRC-32 of
 * each stream ARJ made, and checks that arjenc makes the same stream. Deterministic, no library calls.
 *
 * Kinds:
 *   0  words: text of a 400-word vocabulary with line breaks (many short matches, long hash chains)
 *   1  records: 32-byte records of small integers with runs of zeros (binary data: long chains of equal and colliding
 *      trigrams, the budget's groups and the "one more entry" rule)
 *   2  mixed: blocks of words, records and noise (slides of the 31,744-byte buffer, far matches near the window's edge)
 *   3  planted: a de Bruijn sequence of order 3 over 64 symbols (no trigram twice: no match at all) with one 24-byte
 *      string planted at n - 400 and again `seed` bytes before it (the window's end-of-file cap: 26,107 in -m1,
 *      26,619 in -jm and -jm1)
 *   4  planted 3: the same with a 3-byte string (a match of 3 is not taken farther than 16,385 back)
 *   5  a walk with no match: a 24-byte string, then `seed` colliders of its first three bytes (hash-equal, last two
 *      bytes equal, first byte not), then the string again 400 bytes before the end (ARJ examines one entry more when
 *      its walk ends with no match: 256 colliders still reach the string in 2.41a's -m1, 257 do not)
 */
#ifndef ARJKAT_H
#define ARJKAT_H

#include <stddef.h>
#include <stdint.h>

static uint32_t kat_rnd(uint32_t *x) { *x = *x * 1103515245u + 12345u; return *x >> 16; }

static void kat_words(unsigned char *o, size_t n, uint32_t *x)
{
    static char words[400][12];
    static int made;
    if (!made) {
        uint32_t y = 11;
        for (int i = 0; i < 400; ++i) {
            int l = 2 + (int)(kat_rnd(&y) % 8);
            for (int j = 0; j < l; ++j) words[i][j] = (char)('a' + kat_rnd(&y) % 26);
            words[i][l] = 0;
        }
        made = 1;
    }
    size_t k = 0, col = 0;
    while (k < n) {
        const char *w = words[kat_rnd(x) % 400];
        for (; *w && k < n; ++w, ++col) o[k++] = (unsigned char)*w;
        if (k < n) { if (col > 60) { o[k++] = '\r'; if (k < n) o[k++] = '\n'; col = 0; } else { o[k++] = ' '; ++col; } }
    }
}

static void kat_records(unsigned char *o, size_t n, uint32_t *x)
{
    for (size_t k = 0; k < n; ++k) {
        size_t f = k % 32;
        if (f < 4) o[k] = (unsigned char)((k / 32) >> (8 * f));
        else if (f < 12) o[k] = (unsigned char)(kat_rnd(x) % 4 == 0 ? kat_rnd(x) % 8 : 0);
        else if (f < 20) o[k] = 0;
        else o[k] = (unsigned char)(kat_rnd(x) % 3 == 0 ? 0xA5 : (kat_rnd(x) & 0x30));
    }
}

/* a de Bruijn sequence B(64, 3) of symbols 64-127 into o[0, n) (n at most 262,144) */
static void kat_debruijn(unsigned char *o, size_t n)
{
    unsigned char a[16] = { 0 };
    size_t k = 0;
    /* the standard recursion, made iterative (Lyndon words of length dividing 3, in order) */
    int t = 1;
    a[0] = 0;
    for (;;) {
        if (3 % t == 0) for (int j = 1; j <= t && k < n; ++j) o[k++] = (unsigned char)(64 + a[j]);
        /* next Lyndon word (Duval) */
        for (int j = t + 1; j <= 3; ++j) a[j] = a[j - t];
        t = 3;
        while (t > 0 && a[t] == 63) --t;
        if (t == 0) break;
        a[t]++;
    }
    while (k < n) { o[k] = (unsigned char)(64 + k % 64); ++k; }
}

/* fills o[0, n) with kind's bytes from seed */
static void kat_input(int kind, uint32_t seed, unsigned char *o, size_t n)
{
    uint32_t x = seed * 2654435761u + 1;
    if (kind == 3 || kind == 4) {
        kat_debruijn(o, n);
        size_t p = n - 400, q = p - seed;
        for (int i = 0; i < (kind == 3 ? 24 : 3); ++i) o[q + (size_t)i] = o[p + (size_t)i] = (unsigned char)(200 + (i * 7) % 56);
        return;
    }
    if (kind == 5) {
        kat_debruijn(o, n);
        static const unsigned char head[24] = { 0xD8, 0xD9, 0xDA, 0xF0, 0xF1, 0xE2, 0xF3, 0xE4, 0xF5, 0xE6, 0xF7, 0xE8,
                                                0xF9, 0xEA, 0xFB, 0xEC, 0xFD, 0xEE, 0xFF, 0xE0, 0xC1, 0xE2, 0xC3, 0xE4 };
        size_t p = n - 400, q = p - 10 * (size_t)seed - 40;
        for (int i = 0; i < 24; ++i) o[q + (size_t)i] = o[p + (size_t)i] = head[i];
        for (uint32_t c = 0; c < seed; ++c) {   /* colliders: (16k + 8, D9, DA), k = 0..15 but not 13 (0xD8) */
            unsigned k = c % 15; if (k >= 13) ++k;
            size_t at = q + 30 + 10 * (size_t)c;
            o[at] = (unsigned char)(16 * k + 8); o[at + 1] = 0xD9; o[at + 2] = 0xDA;
        }
        return;
    }
    if (kind == 0) { kat_words(o, n, &x); return; }
    if (kind == 1) { kat_records(o, n, &x); return; }
    size_t k = 0;
    while (k < n) {
        size_t len = 1000 + kat_rnd(&x) % 7000;
        if (len > n - k) len = n - k;
        unsigned t = kat_rnd(&x) % 3;
        if (t == 0) kat_words(o + k, len, &x);
        else if (t == 1) kat_records(o + k, len, &x);
        else for (size_t i = 0; i < len; ++i) o[k + i] = (unsigned char)kat_rnd(&x);
        k += len;
    }
}

#endif
