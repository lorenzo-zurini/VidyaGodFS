/* sha1.c - SHA-1 from FIPS 180-4 (sections 5.1.1, 6.1). See sha1.h. */
#include "sha1.h"

#include <string.h>

static uint32_t rol(uint32_t x, int k) { return (x << k) | (x >> (32 - k)); }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static void block(vg_sha1 *s, const uint8_t *p)
{
    uint32_t w[80], a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    for (int i = 0; i < 16; ++i) w[i] = be32(p + 4 * i);
    for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20) f = (b & c) | (~b & d), k = 0x5A827999u;
        else if (i < 40) f = b ^ c ^ d, k = 0x6ED9EBA1u;
        else if (i < 60) f = (b & c) | (b & d) | (c & d), k = 0x8F1BBCDCu;
        else f = b ^ c ^ d, k = 0xCA62C1D6u;
        const uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e;
}

void vg_sha1_init(vg_sha1 *s)
{
    static const uint32_t h0[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    memcpy(s->h, h0, sizeof h0);
    s->n = 0;
    s->bn = 0;
}

void vg_sha1_update(vg_sha1 *s, const void *data, size_t n)
{
    const uint8_t *p = data;
    s->n += n;
    while (n && s->bn) { s->b[s->bn++] = *p++; --n; if (s->bn == 64) { block(s, s->b); s->bn = 0; } }
    while (n >= 64) { block(s, p); p += 64; n -= 64; }
    while (n) { s->b[s->bn++] = *p++; --n; }
}

void vg_sha1_final(vg_sha1 *s, uint8_t out[20])
{
    const uint64_t bits = s->n * 8;
    const uint8_t one = 0x80, zero = 0;
    vg_sha1_update(s, &one, 1);
    while (s->bn != 56) vg_sha1_update(s, &zero, 1);
    uint8_t len[8];
    for (int i = 0; i < 8; ++i) len[i] = (uint8_t)(bits >> (56 - 8 * i));
    vg_sha1_update(s, len, 8);
    for (int i = 0; i < 5; ++i) { out[4 * i] = (uint8_t)(s->h[i] >> 24); out[4 * i + 1] = (uint8_t)(s->h[i] >> 16); out[4 * i + 2] = (uint8_t)(s->h[i] >> 8); out[4 * i + 3] = (uint8_t)s->h[i]; }
}
