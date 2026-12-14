/* idea.c - IDEA (see idea.h), written from the algorithm's definition. */
#include "idea.h"

#include <string.h>

/* a * b modulo 65537, a word of 0 standing for 65536 */
static inline uint16_t mul(uint32_t a, uint32_t b)
{
    if (!a) return (uint16_t)(0x10001u - b);
    if (!b) return (uint16_t)(0x10001u - a);
    uint32_t p = a * b, lo = p & 0xFFFF, hi = p >> 16;
    return (uint16_t)(lo - hi + (lo < hi));
}

/* the multiplicative inverse modulo 65537 (0 and 1 are their own), by Euclid */
static uint16_t inv(uint16_t x)
{
    if (x <= 1) return x;
    int32_t t0 = 0, t1 = 1, r0 = 0x10001, r1 = x;
    while (r1) {
        int32_t q = r0 / r1, t = r0 - q * r1;
        r0 = r1; r1 = t;
        t = t0 - q * t1; t0 = t1; t1 = t;
    }
    if (t0 < 0) t0 += 0x10001;
    return (uint16_t)t0;
}

void vg_idea_init(vg_idea *k, const uint8_t key[16])
{
    /* the 52 encryption subkeys: the key's eight words, then the key rotated left by 25 bits, eight words at a time */
    uint8_t r[16];
    memcpy(r, key, 16);
    for (int i = 0; i < 52; ++i) {
        int w = i & 7;
        k->ek[i] = (uint16_t)(r[2 * w] << 8 | r[2 * w + 1]);
        if (w == 7) {
            uint8_t s[16];
            for (int j = 0; j < 16; ++j) {   /* left by 25 = left by 3 bytes and 1 bit */
                int a = (j + 3) & 15, b = (j + 4) & 15;
                s[j] = (uint8_t)(r[a] << 1 | r[b] >> 7);
            }
            memcpy(r, s, 16);
        }
    }
    /* the decryption subkeys: round r's multiplications inverted and its additions negated, taken from round 8 - r; the
     * middle two additions swap places except in the first and last transform; each round's two MA keys as they are */
    const uint16_t *e = k->ek;
    uint16_t *d = k->dk;
    for (int r8 = 0; r8 <= 8; ++r8) {
        const uint16_t *s = e + 6 * (8 - r8);
        int swap = r8 != 0 && r8 != 8;
        d[6 * r8 + 0] = inv(s[0]);
        d[6 * r8 + 1] = (uint16_t)-(swap ? s[2] : s[1]);
        d[6 * r8 + 2] = (uint16_t)-(swap ? s[1] : s[2]);
        d[6 * r8 + 3] = inv(s[3]);
        if (r8 < 8) {
            d[6 * r8 + 4] = e[6 * (7 - r8) + 4];
            d[6 * r8 + 5] = e[6 * (7 - r8) + 5];
        }
    }
}

static void crypt(const uint16_t *z, const uint8_t in[8], uint8_t out[8])
{
    uint32_t x1 = (uint32_t)in[0] << 8 | in[1], x2 = (uint32_t)in[2] << 8 | in[3];
    uint32_t x3 = (uint32_t)in[4] << 8 | in[5], x4 = (uint32_t)in[6] << 8 | in[7];
    for (int r = 0; r < 8; ++r, z += 6) {
        x1 = mul(x1, z[0]);
        x2 = (x2 + z[1]) & 0xFFFF;
        x3 = (x3 + z[2]) & 0xFFFF;
        x4 = mul(x4, z[3]);
        uint32_t t2 = mul(x1 ^ x3, z[4]);
        uint32_t t1 = mul((t2 + (x2 ^ x4)) & 0xFFFF, z[5]);
        t2 = (t1 + t2) & 0xFFFF;
        x1 ^= t1;
        x4 ^= t2;
        t2 ^= x2;
        x2 = x3 ^ t1;
        x3 = t2;
    }
    uint32_t y1 = mul(x1, z[0]), y2 = (x3 + z[1]) & 0xFFFF, y3 = (x2 + z[2]) & 0xFFFF, y4 = mul(x4, z[3]);
    out[0] = (uint8_t)(y1 >> 8); out[1] = (uint8_t)y1;
    out[2] = (uint8_t)(y2 >> 8); out[3] = (uint8_t)y2;
    out[4] = (uint8_t)(y3 >> 8); out[5] = (uint8_t)y3;
    out[6] = (uint8_t)(y4 >> 8); out[7] = (uint8_t)y4;
}

void vg_idea_encrypt(const vg_idea *k, const uint8_t in[8], uint8_t out[8]) { crypt(k->ek, in, out); }
void vg_idea_decrypt(const vg_idea *k, const uint8_t in[8], uint8_t out[8]) { crypt(k->dk, in, out); }

void vg_idea_ecb(const vg_idea *k, int decrypt, uint8_t *p, size_t nblocks)
{
    const uint16_t *z = decrypt ? k->dk : k->ek;
    for (size_t i = 0; i < nblocks; ++i, p += 8) crypt(z, p, p);
}

int vg_idea_selftest(void)
{
    /* the published vector of the algorithm's authors: under the key 0001 0002 ... 0008, 0000 0001 0002 0003 encrypts
     * to 11FB ED2B 0198 6DE5; then a block of every byte value through both directions under a key of every nibble */
    static const uint8_t k1[16] = { 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8 };
    static const uint8_t p1[8] = { 0, 0, 0, 1, 0, 2, 0, 3 }, c1[8] = { 0x11, 0xFB, 0xED, 0x2B, 0x01, 0x98, 0x6D, 0xE5 };
    vg_idea k;
    uint8_t b[8], key[16];
    vg_idea_init(&k, k1);
    vg_idea_encrypt(&k, p1, b);
    if (memcmp(b, c1, 8)) return -1;
    vg_idea_decrypt(&k, b, b);
    if (memcmp(b, p1, 8)) return -1;
    for (int i = 0; i < 16; ++i) key[i] = (uint8_t)(i * 0x11);
    vg_idea_init(&k, key);
    for (int v = 0; v < 256; v += 8) {
        uint8_t q[8];
        for (int i = 0; i < 8; ++i) q[i] = (uint8_t)(v + i);
        vg_idea_encrypt(&k, q, b);
        if (!memcmp(b, q, 8)) return -1;
        vg_idea_decrypt(&k, b, b);
        if (memcmp(b, q, 8)) return -1;
    }
    return 0;
}
