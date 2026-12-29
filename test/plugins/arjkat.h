/* arjkat.h - the inputs of test_arj's known answers for ARJ's own encoder (arjenc.h). The same bytes were written to
 * files and compressed by ARJ 2.41a and 2.50a under DOSBox-X (agent arj, 12-29); test_arj.c holds the size and CRC-32 of
 * each stream ARJ made, and checks that arjenc makes the same stream. Deterministic, no library calls.
 *
 * Kinds:
 *   0  words: text of a 400-word vocabulary with line breaks (many short matches, long hash chains)
 *   1  records: 32-byte records of small integers with runs of zeros (binary data: long chains of equal and colliding
 *      trigrams, the budget's groups and the "one more entry" rule)
 *   2  mixed: blocks of words, records and noise (slides of the 31,744-byte buffer, far matches near the window's edge)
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

/* fills o[0, n) with kind's bytes from seed */
static void kat_input(int kind, uint32_t seed, unsigned char *o, size_t n)
{
    uint32_t x = seed * 2654435761u + 1;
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
