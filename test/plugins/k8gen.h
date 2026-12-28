/* k8gen.h - the inputs of the lzo999 level 8 known answers (test_xrdb3.c's V8, test_rfa3.c's and test_forge3.c's V8N): each
 * kind made from a fixed seed, its oracle answer taken from liblzo2 2.10 run as a black box in scratch (lzo999.h). Kinds 0
 * to 3: words, copies, period 8, a 4-symbol alphabet; 10 to 16: designed for one rule each. */
#ifndef VG_K8GEN_H
#define VG_K8GEN_H
#include <stdint.h>
#include <string.h>

static uint64_t k8_s;
static inline uint64_t k8_rnd(void) { k8_s ^= k8_s << 13; k8_s ^= k8_s >> 7; k8_s ^= k8_s << 17; return k8_s; }
static inline void k8_make(int kind, size_t n, unsigned char *d)
{
    static const char *w[] = { "[logic]\r\n", "active = ", "walker@", "sr_idle", "\r\n", "on_info = {+", "}\r\n", "1 ", "        ", "texture" };
    k8_s = 0xA5A5F00Dull + (uint64_t)kind * 131u + n;
    size_t i = 0;
    if (kind == 0) while (i < n) { const char *s = w[k8_rnd() % 10]; for (size_t j = 0; s[j] && i < n; ++j) d[i++] = (unsigned char)s[j]; }
    else if (kind == 1) { while (i < n) { if (i > 64 && k8_rnd() % 3) { size_t D = 1 + k8_rnd() % (i < 30000 ? i : 30000), L = 3 + k8_rnd() % 60; for (size_t j = 0; j < L && i < n; ++j, ++i) d[i] = d[i - D]; } else d[i++] = (unsigned char)(k8_rnd() % 40 + 'A'); } }
    else if (kind == 2) { for (; i < n; ++i) d[i] = i >= 8 && k8_rnd() % 5 ? d[i - 8] : (unsigned char)k8_rnd(); }
    else if (kind == 3) { for (; i < n; ++i) d[i] = (unsigned char)(i % 3 ? k8_rnd() % 4 : ' '); }
    else if (kind == 10 || kind == 11) {
        /* random bytes; at 4000 a run whose match at 3500 back is 128 (kind 10) or 127 (kind 11) bytes, and one place on a
         * match of 138 bytes 2500 back: the 128-byte lookahead limit decides */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        size_t L1 = kind == 10 ? 128 : 127;
        memcpy(d + 4000 - 3500, d + 4000, L1); d[4000 - 3500 + L1] = (unsigned char)(d[4000 + L1] ^ 0x5a);
        memcpy(d + 4001 - 2500, d + 4001, 138); d[4001 - 2500 + 138] = (unsigned char)(d[4001 + 138] ^ 0xa5);
    } else if (kind == 13) {
        /* arc-lzo8: random bytes; at 26,000 a 10-byte match 20,000 back, an exact 9 48 back and an exact 8 16 back: lzo1x_999
         * level 8 codes 8@16 (the 10-to-8 step first; lengths exact) */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        const size_t P = 26000;
        memcpy(d + P - 20000 + 0, d + P, 10); d[P - 20000 + 10] = (unsigned char)(d[P + 10] ^ 0x33);
        memcpy(d + P - 48, d + P, 9); d[P - 48 + 9] = (unsigned char)(d[P + 9] ^ 0x44);
        memcpy(d + P - 16, d + P, 8); d[P - 16 + 8] = (unsigned char)(d[P + 8] ^ 0x55);
    } else if (kind == 14 || kind == 15) {
        /* arc-lzo8: random bytes; a 20-byte copy, 18 literals, then at P an 11-byte match 3,000 back and one place on a
         * match of 13 (kind 14) or 12 (kind 15) bytes 5,000 back: the run crossing 18 costs one byte of gain, so 13 wins
         * and 12 does not */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        const size_t P = 9000, L2 = kind == 14 ? 13 : 12;
        memcpy(d + P - 38, d + P - 38 - 700, 20); d[P - 18] = (unsigned char)(d[P - 18 - 700] ^ 0x11);
        memcpy(d + P + 1, d + P + 1 - 5000, L2); d[P + 1 + L2] = (unsigned char)(d[P + 1 - 5000 + L2] ^ 0x22);
        memcpy(d + P - 3000, d + P, 11); d[P - 3000 + 11] = (unsigned char)(d[P + 11] ^ 0x66);
    } else if (kind == 16) {
        /* arc-lzo8: random bytes; at 37,000 a 32-byte match 20,000 back that the shorter-code step makes 31 bytes 10,000 back,
         * and one place on a 60-byte match 36,000 back behind 600 places of the same 3 bytes: the lookahead walks the
         * whole chain (31 is under 32) and the 60 wins */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        const size_t P = 37000;
        memcpy(d + 1001, d + P + 1, 60); d[1061] = (unsigned char)(d[P + 61] ^ 0x77);
        memcpy(d + 17000, d + P, 32); d[17032] = (unsigned char)(d[P + 32] ^ 0x88);
        memcpy(d + 27000, d + P, 31); d[27031] = (unsigned char)(d[P + 31] ^ 0x99);
        for (int k = 0; k < 600; ++k) { size_t at = 2000 + 7 * (size_t)k; memcpy(d + at, d + P + 1, 3); d[at + 3] = (unsigned char)(d[P + 4] ^ 0xaa); }
    } else {
        /* kind 12: a far copy of "fe 0a fe" + 40 bytes, then 2,048 copies of the 3-gram "AA 4f 04" (which shares the bucket of
         * "fe 0a fe"), each followed by 4 random bytes, then the target "fe 0a fe" + 40 bytes: the chain is used up */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        static const unsigned char T3[3] = { 0xfe, 0x0a, 0xfe }, Q3[3] = { 0xAA, 0x4f, 0x04 };
        size_t at = 300;
        memcpy(d + at, T3, 3); size_t far = at; at += 3 + 40;
        for (int k = 0; k < 2048 && at + 8 < n; ++k) { memcpy(d + at, Q3, 3); at += 7; }
        at += 20;
        memcpy(d + at, T3, 3); memcpy(d + at + 3, d + far + 3, 40);
    }
}
static inline uint64_t k8_fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; } return h; }

typedef struct { int kind; size_t n; size_t len; uint64_t fnv; } k8a;

#endif
