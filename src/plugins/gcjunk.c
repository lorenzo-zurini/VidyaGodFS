/* gcjunk.c - Nintendo's disc padding (gcjunk.h: the algorithm). */
#include "gcjunk.h"

#include <string.h>

#define K 521u
#define J 32u
#define SEEDW 17u

static void forward(uint32_t *s)
{
    for (unsigned i = 0; i < J; ++i) s[i] ^= s[i + K - J];
    for (unsigned i = J; i < K; ++i) s[i] ^= s[i - J];
}

/* the state of the block at disc offset b (a multiple of GCJUNK_BLOCK), ready to give its first 2084 bytes */
static void block_state(const unsigned char id[4], unsigned disc, uint64_t b, uint32_t *s)
{
    uint32_t seed = ((uint32_t)id[2] << 24 | (uint32_t)id[1] << 16 | (uint32_t)(uint8_t)(id[3] + id[2]) << 8 |
                     (uint32_t)(uint8_t)(id[0] + id[1])) ^ (uint32_t)disc;
    uint32_t n = seed * 0x260BCD5u ^ (uint32_t)(b / GCJUNK_BLOCK) * 0x1EF29123u;
    for (unsigned i = 0; i < SEEDW; ++i) {
        uint32_t w = 0;
        for (unsigned k = 0; k < 32; ++k) {
            n = n * 0x5D588B65u + 1u;
            w = w >> 1 | (n & 0x80000000u);
        }
        s[i] = w;
    }
    s[16] ^= s[0] >> 9 ^ s[16] << 23;
    for (unsigned i = SEEDW; i < K; ++i) s[i] = s[i - 17] << 23 ^ s[i - 16] >> 9 ^ s[i - 1];
    for (unsigned i = 0; i < K; ++i) s[i] = (s[i] & 0xFF00FFFFu) | (s[i] >> 2 & 0x00FF0000u);
    for (int i = 0; i < 4; ++i) forward(s);
}

void gcjunk_fill(const unsigned char id[4], unsigned disc, uint64_t at, unsigned char *out, size_t n)
{
    uint32_t s[K];
    unsigned char bytes[4 * K];
    while (n) {
        const uint64_t b = at - at % GCJUNK_BLOCK;
        size_t off = (size_t)(at - b);
        size_t take = GCJUNK_BLOCK - off;
        if (take > n) take = n;
        block_state(id, disc, b, s);
        for (size_t skip = off / (4 * K); skip; --skip) forward(s);
        off %= 4 * K;
        size_t left = take;
        unsigned char *o = out;
        for (;;) {
            for (unsigned i = 0; i < K; ++i) {
                bytes[4 * i] = (unsigned char)(s[i] >> 24);
                bytes[4 * i + 1] = (unsigned char)(s[i] >> 16);
                bytes[4 * i + 2] = (unsigned char)(s[i] >> 8);
                bytes[4 * i + 3] = (unsigned char)s[i];
            }
            size_t k = 4 * K - off;
            if (k > left) k = left;
            memcpy(o, bytes + off, k);
            o += k;
            left -= k;
            off = 0;
            if (!left) break;
            forward(s);
        }
        out += take;
        at += take;
        n -= take;
    }
}
