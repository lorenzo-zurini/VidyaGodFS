/* pcodec.h - inputs for the codec tests (test_lz4x.c, test_dcl.c): deterministic data of a few kinds, and a hash to
 * compare an encoder's output with the one the original library made (its known answers, recorded once from it). */
#ifndef PCODEC_H
#define PCODEC_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint64_t pc_state;
static uint32_t pc_rnd(void) { pc_state ^= pc_state << 13; pc_state ^= pc_state >> 7; pc_state ^= pc_state << 17; return (uint32_t)pc_state; }

/* n bytes of kind k (seeded by k and n): 0 random, 1 words, 2 runs, 3 records with changes, 4 a mix with far copies,
 * 5 two letters */
static void pc_data(int k, unsigned char *p, size_t n)
{
    static const char *words[] = { "the ", "tunnel ", "station ", "lantern ", "goblin ", "rune ", "\r\n", "  ", "0x00, ",
                                   "return ", "struct ", "{ ", "} ", "match ", "offset " };
    pc_state = 0x9E3779B97F4A7C15ull ^ ((uint64_t)k << 40) ^ n;
    size_t i = 0;
    switch (k) {
    case 0: for (; i < n; ++i) p[i] = (unsigned char)pc_rnd(); break;
    case 1: while (i < n) { const char *w = words[pc_rnd() % 15]; while (*w && i < n) p[i++] = (unsigned char)*w++; } break;
    case 2:
        while (i < n) {
            /* one call per statement: the order C leaves open between two calls in one expression never matters */
            unsigned char b = (unsigned char)(pc_rnd() % 4 ? pc_rnd() % 3 : pc_rnd());
            size_t most = pc_rnd() % 8 ? 20 : 2000;
            size_t l = 1 + pc_rnd() % most;
            while (l-- && i < n) p[i++] = b;
        }
        break;
    case 3: {
        unsigned char r[40];
        for (int j = 0; j < 40; ++j) r[j] = (unsigned char)pc_rnd();
        while (i < n) { for (int j = 0; j < 40 && i < n; ++j) p[i++] = pc_rnd() % 10 ? r[j] : (unsigned char)pc_rnd(); if (pc_rnd() % 50 == 0) { size_t at = pc_rnd() % 40; r[at] = (unsigned char)pc_rnd(); } }
        break;
    }
    case 4:
        while (i < n) {
            size_t l = 1 + pc_rnd() % 3000;
            if (l > n - i) l = n - i;
            unsigned m = pc_rnd() % 3;
            if (m == 0 && i > 0) { size_t off = 1 + pc_rnd() % (i < 70000 ? i : 70000); for (size_t j = 0; j < l; ++j) p[i + j] = p[i + j - off]; }
            else if (m == 1) { for (size_t j = 0; j < l; ++j) p[i + j] = (unsigned char)('a' + pc_rnd() % 6); }
            else { for (size_t j = 0; j < l; ++j) p[i + j] = (unsigned char)pc_rnd(); }
            i += l;
        }
        break;
    default: for (; i < n; ++i) p[i] = "ab"[pc_rnd() % 2]; break;
    }
}

static uint64_t pc_hash(const unsigned char *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull;
    return h;
}

#endif
