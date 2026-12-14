/* test_zcrypt.c - the ZIP members' ciphers (zcrypt.h): known answers (ZipCrypto's checked against Python's zipfile
 * decrypter, CryEngine 2's against a reference that decrypted all 846 of Crysis Warhead's method 6 entries to deflate
 * streams with their CRC-32s), decrypt and encrypt each other's inverse over random lengths and pieces, states written
 * and read back, and keys this module does not run refused. */
#include "ptest.h"
#include "zcrypt.h"

static uint64_t rs = 0x2545F4914F6CDD1Dull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static size_t unhex(const char *h, unsigned char *out)
{
    size_t n = 0;
    for (; h[0] && h[1]; h += 2) {
        unsigned v;
        sscanf(h, "%2x", &v);
        out[n++] = (unsigned char)v;
    }
    return n;
}

static const unsigned char CRY2_KEY[68] = {
    0xBE, 0xBA, 0xFE, 0xCA,
    23, 50, 38, 42, 11, 52, 4, 41, 63, 3, 18, 8, 16, 22, 6, 48, 21, 19, 40, 61, 17, 9, 55, 14, 34, 36, 37, 0, 59, 51, 53, 47,
    54, 56, 27, 7, 10, 29, 20, 33, 35, 44, 62, 13, 25, 58, 60, 15, 39, 28, 30, 5, 12, 43, 1, 45, 46, 24, 32, 26, 31, 49, 57, 2 };

static void known_answers(void)
{
    /* ZipCrypto: password "kat password", header 0x30..0x3A then the check byte 0xA7, then 40 bytes (i * 7 + 3) */
    {
        unsigned char ct[64], pt[64], back[64];
        size_t n = unhex("33bdb7063c3ec30cbaa6da7040b0ccbb0e71310d1eccd95969861e257ae43336c38c80975ef5713db8d2492181f19044a7400cff", ct);
        CHECK(n == 52);
        vgzc_state s, s2;
        unsigned check = 0;
        const unsigned char pw[] = "kat password";
        vgzc_start(VGZC_ZIPCRYPTO, pw, sizeof pw - 1, 0, ct, &s, &check);
        CHECK(check == 0xA7);
        s2 = s;
        vgzc_decrypt(VGZC_ZIPCRYPTO, pw, &s, ct + 12, pt, 40);
        int ok = 1;
        for (int i = 0; i < 40; ++i) ok &= pt[i] == (unsigned char)(i * 7 + 3);
        CHECK(ok);
        vgzc_encrypt(VGZC_ZIPCRYPTO, pw, &s2, pt, back, 40);
        CHECK(!memcmp(back, ct + 12, 40) && !memcmp(&s, &s2, sizeof s));
    }
    /* CryEngine 2: Crysis Warhead's key, seed 0x12345678, 150 bytes (i * 13 + 5): two whole blocks and a short one */
    {
        unsigned char ct[160], pt[160], back[160];
        size_t n = unhex("632d3d0586bd7ea3fd361bf9303611e64a7a1d1734bff0b12766a2bf2cd317128b10eeb7295ab2196193164208a2201e8a20794f878beecf"
                         "2a59cd4a4e86d3315e893a730d961b5987c2e19ae8a16dc7d964510a7d7d5043a48e7f139c5c5829c0cd5823a8749b89cba6659f0fa2448991"
                         "68822bf2ba7513dfb29aeecda6fd52830b63a37d9935130a9fd3a59508cd0eb7bb10903bca", ct);
        CHECK(n == 150);
        vgzc_state s, s2;
        vgzc_start(VGZC_CRY2, CRY2_KEY, 68, 0x12345678u, NULL, &s, NULL);
        s2 = s;
        vgzc_decrypt(VGZC_CRY2, CRY2_KEY, &s, ct, pt, 150);
        int ok = 1;
        for (int i = 0; i < 150; ++i) ok &= pt[i] == (unsigned char)(i * 13 + 5);
        CHECK(ok);
        vgzc_encrypt(VGZC_CRY2, CRY2_KEY, &s2, pt, back, 150);
        CHECK(!memcmp(back, ct, 150) && !memcmp(&s, &s2, sizeof s));
    }
}

/* encrypt then decrypt gives the bytes back, whole or in pieces of whole blocks (the last one short), in place too */
static void inverse(void)
{
    unsigned char *p = malloc(300000), *c = malloc(300000), *c2 = malloc(300000), *d = malloc(300000);
    const unsigned char pw[] = "reiyt79fds87fdsHHfdsJK7fdddf89yvufi";
    unsigned char hdr[12];
    int ok = 1, pieces = 1, inplace = 1;
    for (int round = 0; round < 60; ++round) {
        int kind = round % 2 ? VGZC_CRY2 : VGZC_ZIPCRYPTO;
        const unsigned char *key = kind == VGZC_CRY2 ? CRY2_KEY : pw;
        size_t kn = kind == VGZC_CRY2 ? 68 : sizeof pw - 1, n = (size_t)(rnd() % (round < 10 ? 200 : 300000)), B = vgzc_block(kind);
        uint32_t seed = (uint32_t)rnd();
        for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)rnd();
        for (int i = 0; i < 12; ++i) hdr[i] = (unsigned char)rnd();
        vgzc_state a, b;
        vgzc_start(kind, key, kn, seed, hdr, &a, NULL);
        b = a;
        vgzc_encrypt(kind, key, &a, p, c, n);
        vgzc_decrypt(kind, key, &b, c, d, n);
        ok &= !memcmp(p, d, n) && !memcmp(&a, &b, sizeof a);
        /* in pieces */
        vgzc_start(kind, key, kn, seed, hdr, &a, NULL);
        for (size_t at = 0; at < n;) {
            size_t k = (size_t)(rnd() % 5 + 1) * B * (size_t)(rnd() % 300 + 1);
            if (k > n - at) k = n - at;
            vgzc_encrypt(kind, key, &a, p + at, c2 + at, k);
            at += k;
        }
        pieces &= !memcmp(c, c2, n);
        /* in place */
        memcpy(d, c, n);
        vgzc_start(kind, key, kn, seed, hdr, &b, NULL);
        vgzc_decrypt(kind, key, &b, d, d, n);
        inplace &= !memcmp(d, p, n);
        /* the ciphertext is not the plaintext (the cipher does something) */
        if (n > 64) ok &= memcmp(p, c, n) != 0;
    }
    CHECK(ok);
    CHECK(pieces);
    CHECK(inplace);
    free(p); free(c); free(c2); free(d);
}

static void states_and_keys(void)
{
    vgzc_state s = { { 0x01020304u, 0xA0B0C0D0u, 0xDEADBEEFu } }, t;
    unsigned char b[12];
    vgzc_state_put(VGZC_ZIPCRYPTO, &s, b);
    CHECK(b[0] == 4 && b[3] == 1 && b[4] == 0xD0 && b[11] == 0xDE);
    vgzc_state_get(VGZC_ZIPCRYPTO, b, &t);
    CHECK(!memcmp(&s, &t, sizeof s));
    vgzc_state_put(VGZC_CRY2, &s, b);
    vgzc_state_get(VGZC_CRY2, b, &t);
    CHECK(t.k[0] == s.k[0] && t.k[1] == 0 && t.k[2] == 0 && vgzc_state_bytes(VGZC_CRY2) == 4 && vgzc_state_bytes(VGZC_ZIPCRYPTO) == 12);
    CHECK(vgzc_header(VGZC_ZIPCRYPTO) == 12 && vgzc_header(VGZC_CRY2) == 0 && vgzc_block(VGZC_CRY2) == 64 && vgzc_block(VGZC_ZIPCRYPTO) == 1);
    unsigned char k[68];
    memcpy(k, CRY2_KEY, 68);
    CHECK(vgzc_key_ok(VGZC_CRY2, k, 68));
    CHECK(!vgzc_key_ok(VGZC_CRY2, k, 67));
    k[10] = k[11];                                   /* a permutation no more */
    CHECK(!vgzc_key_ok(VGZC_CRY2, k, 68));
    k[10] = 64;
    CHECK(!vgzc_key_ok(VGZC_CRY2, k, 68));
    CHECK(vgzc_key_ok(VGZC_ZIPCRYPTO, k, 1) && !vgzc_key_ok(VGZC_ZIPCRYPTO, k, 0) && !vgzc_key_ok(VGZC_ZIPCRYPTO, k, VGZC_KEY_MAX + 1));
    CHECK(!vgzc_key_ok(3, k, 1) && !vgzc_key_ok(0, k, 1));
}

int main(void)
{
    known_answers();
    inverse();
    states_and_keys();
    return PTEST_DONE();
}
