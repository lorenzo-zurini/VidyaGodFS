/* sha256.c - SHA-256 (FIPS 180-4): see sha256.h. The compression function is written round by round (the message
 * schedule kept in a 16-word ring), which the compiler keeps in registers. */
#include "sha256.h"

#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define S0(x) (ROR(x, 2) ^ ROR(x, 13) ^ ROR(x, 22))
#define S1(x) (ROR(x, 6) ^ ROR(x, 11) ^ ROR(x, 25))
#define s0(x) (ROR(x, 7) ^ ROR(x, 18) ^ ((x) >> 3))
#define s1(x) (ROR(x, 17) ^ ROR(x, 19) ^ ((x) >> 10))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) | ((z) & ((x) | (y))))

static inline uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

/* blocks of 64 bytes at p, n of them */
static void blocks(uint32_t h[8], const uint8_t *p, size_t n)
{
    while (n--) {
        uint32_t w[16];
        for (int i = 0; i < 16; ++i) w[i] = be32(p + 4 * i);
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
#define R(i, W)                                                                                                             \
        do {                                                                                                                \
            uint32_t t1 = k + S1(e) + CH(e, f, g) + K[i] + (W);                                                             \
            uint32_t t2 = S0(a) + MAJ(a, b, c);                                                                             \
            k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;                                              \
        } while (0)
        for (int i = 0; i < 16; ++i) R(i, w[i]);
        for (int i = 16; i < 64; ++i) {
            uint32_t x = w[(i - 16) & 15] + s0(w[(i - 15) & 15]) + w[(i - 7) & 15] + s1(w[(i - 2) & 15]);
            w[i & 15] = x;
            R(i, x);
        }
#undef R
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
        p += 64;
    }
}

void vg_sha256_init(vg_sha256 *s)
{
    static const uint32_t H0[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memcpy(s->h, H0, sizeof H0);
    s->n = 0;
    s->bn = 0;
}

void vg_sha256_update(vg_sha256 *s, const void *pv, size_t n)
{
    const uint8_t *p = pv;
    s->n += n;
    if (s->bn) {
        size_t k = 64 - s->bn < n ? 64 - s->bn : n;
        memcpy(s->b + s->bn, p, k);
        s->bn += (uint32_t)k; p += k; n -= k;
        if (s->bn < 64) return;
        blocks(s->h, s->b, 1);
        s->bn = 0;
    }
    if (n >= 64) { blocks(s->h, p, n / 64); p += n & ~(size_t)63; n &= 63; }
    if (n) { memcpy(s->b, p, n); s->bn = (uint32_t)n; }
}

void vg_sha256_final(vg_sha256 *s, uint8_t out[32])
{
    uint64_t bits = s->n * 8;
    uint8_t pad[72] = { 0x80 };
    size_t pn = (s->bn < 56 ? 56 : 120) - s->bn;
    for (int i = 0; i < 8; ++i) pad[pn + i] = (uint8_t)(bits >> (56 - 8 * i));
    uint64_t keep = s->n;
    vg_sha256_update(s, pad, pn + 8);
    s->n = keep;
    for (int i = 0; i < 8; ++i) { out[4 * i] = (uint8_t)(s->h[i] >> 24); out[4 * i + 1] = (uint8_t)(s->h[i] >> 16); out[4 * i + 2] = (uint8_t)(s->h[i] >> 8); out[4 * i + 3] = (uint8_t)s->h[i]; }
}

void vg_sha256_of(const void *p, size_t n, uint8_t out[32])
{
    vg_sha256 s;
    vg_sha256_init(&s);
    vg_sha256_update(&s, p, n);
    vg_sha256_final(&s, out);
}
