/* test_idea.c - the IDEA cipher (src/plugins/idea.c): the algorithm's published vector, blocks of Cradle of Rome's
 * res.pak under the game's key (its directory's first block is "Levels\E", its runs of zeros one block repeated), keys
 * and blocks whose words are 0 or 0xFFFF (65536 and 65535 in the multiplication: vectors made by a separate
 * implementation, 2026-12-14), both directions inverse to each other over many keys, and the ECB call the same as one
 * block at a time. */
#include "ptest.h"

#include "idea.h"

static uint64_t s = 0x243F6A8885A308D3ull;
static uint8_t r8(void) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return (uint8_t)s; }

static int hex(const char *h, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; ++i) { unsigned v; if (sscanf(h + 2 * i, "%2x", &v) != 1) return 0; out[i] = (uint8_t)v; }
    return 1;
}

static int vec(const char *key, const char *pt, const char *ct)
{
    uint8_t k[16], p[8], c[8], b[8];
    hex(key, k, 16); hex(pt, p, 8); hex(ct, c, 8);
    vg_idea x;
    vg_idea_init(&x, k);
    vg_idea_encrypt(&x, p, b);
    int ok = memcmp(b, c, 8) == 0;
    vg_idea_decrypt(&x, c, b);
    ok = ok && memcmp(b, p, 8) == 0;
    if (!ok) fprintf(stderr, "  vector %s %s %s fails\n", key, pt, ct);
    return ok;
}

int main(void)
{
    CHECK(vg_idea_selftest() == 0);
    CHECK(vec("00010002000300040005000600070008", "0000000100020003", "11fbed2b01986de5"));
    /* Cradle of Rome (MoleBox's key in its stub): the directory's first block, and the block of zeros */
    CHECK(vec("94b699bee4b06230843263a9137877f6", "4c6576656c735c45", "17b7d7c5f8e6c359"));
    CHECK(vec("94b699bee4b06230843263a9137877f6", "0000000000000000", "93843a7425c047e8"));
    CHECK(vec("00000000000000000000000000000000", "0000000000000000", "0001000100000000"));
    CHECK(vec("ffffffffffffffffffffffffffffffff", "ffffffffffffffff", "cd1ab2c1211041fb"));
    CHECK(vec("000102030405060708090a0b0c0d0e0f", "0000ffff00010000", "c41014060e6f753d"));
    /* inverse over many keys and blocks; ECB is block by block */
    int inv_ok = 1, ecb_ok = 1, moved = 1;
    for (int t = 0; t < 2000; ++t) {
        uint8_t k[16], p[64], q[64];
        for (int i = 0; i < 16; ++i) k[i] = t % 7 == 0 ? (uint8_t)(r8() & 1 ? 0 : 0xFF) : r8();
        for (int i = 0; i < 64; ++i) p[i] = r8();
        vg_idea x;
        vg_idea_init(&x, k);
        memcpy(q, p, 64);
        vg_idea_ecb(&x, 0, q, 8);
        for (int b = 0; b < 8; ++b) {
            uint8_t one[8];
            vg_idea_encrypt(&x, p + 8 * b, one);
            if (memcmp(one, q + 8 * b, 8)) ecb_ok = 0;
        }
        if (!memcmp(p, q, 64)) moved = 0;
        vg_idea_ecb(&x, 1, q, 8);
        if (memcmp(p, q, 64)) inv_ok = 0;
    }
    CHECK(inv_ok);
    CHECK(ecb_ok);
    CHECK(moved);
    return PTEST_DONE();
}
