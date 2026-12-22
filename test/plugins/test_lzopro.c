/* test_lzopro.c - LZO Professional's compressor reproduced (src/plugins/lzopro.c): known answers (the sizes and hashes
 * of its output for fixed inputs and buffer offsets, recorded once from this code, which made every LZO block of eleven
 * real Dishonored and BioShock Infinite packages again byte for byte: the format's record of the algorithm), every
 * output decoding to its input (lztok.h's LZO1X reader), the offset search, the boundary sizes and a too small room.
 *
 * --kat prints the known answers instead of checking them. */
#include "lzopro.h"
#include "lztok.h"
#include "pcodec.h"
#include "ptest.h"

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; } return h; }

/* the output decodes to the input */
static int decodes(const unsigned char *c, size_t cn, const unsigned char *in, size_t n)
{
    unsigned char *out = malloc(n + 64), *ops = malloc(cn + 64);
    size_t on = 0, used = 0;
    uint64_t made = 0;
    char err[128];
    int ok = lzt_lzo1x_split(c, cn, out, 0, n, ops, &on, &made, &used, err, sizeof err) == 0 && made == n && used == cn && memcmp(out, in, n) == 0;
    free(out); free(ops);
    return ok;
}

static const uint64_t EDGES_HASH = 0x5483ae107fa98ad0ull;
static const size_t KA_LEN[7] = { 41613, 56088, 68176, 3442, 5024, 145, 128912 };
static const uint64_t KA_HASH[7] = { 0xed9beda011964c92ull, 0x1852ebd682b61031ull, 0xf5a7de6ed8dc8ef0ull, 0x0a4705280515a73aull, 0xd7d86bbf8a07d2d4ull, 0x40c5c7865050b0a5ull, 0xb307117e8ddffa92ull };

static const struct { int kind; size_t n; uint32_t A; size_t len; uint64_t hash; } KA[] = {
    { 1, 131072, 0, 0, 0 },     /* words: matches of every kind */
    { 3, 131072, 48, 0, 0 },    /* records with changes, a buffer offset off 64 KiB */
    { 4, 100000, 0, 0, 0 },     /* far copies (M4) */
    { 2, 131072, 16, 0, 0 },    /* runs (long lengths) */
    { 0, 5000, 0, 0, 0 },       /* random: literals */
    { 1, 200, 0, 0, 0 },        /* small: a literal run of 17 + n */
    { 9, 131072, 0, 0, 0 },     /* random, a few repeats after long literal runs: the skipping decides which are found */
};

int main(int argc, char **argv)
{
    int kat = argc > 1 && strcmp(argv[1], "--kat") == 0;
    for (size_t i = 0; i < sizeof KA / sizeof KA[0]; ++i) {
        unsigned char *in = malloc(KA[i].n), *c = malloc(LZOPRO_BOUND(KA[i].n));
        if (KA[i].kind == 9) {   /* random bytes; every 20 to 99 bytes, 4 to 11 bytes again from up to 4000 back */
            pc_data(0, in, KA[i].n);
            pc_state = 77;
            for (size_t k = 5000; k + 16 < KA[i].n; k += 20 + pc_rnd() % 80) { size_t from = k - 1 - pc_rnd() % 4000, l = 4 + pc_rnd() % 8; memcpy(in + k, in + from, l); }
        } else pc_data(KA[i].kind, in, KA[i].n);
        size_t cn = lzopro_compress(in, KA[i].n, KA[i].A, c, LZOPRO_BOUND(KA[i].n));
        CHECK(cn > 0 && decodes(c, cn, in, KA[i].n));
        if (kat) printf("    { %d, %zu, %u, %zu, 0x%016llxull },\n", KA[i].kind, KA[i].n, KA[i].A, cn, (unsigned long long)fnv(c, cn));
        else CHECK(cn == KA_LEN[i] && fnv(c, cn) == KA_HASH[i]);
        uint32_t A = 9999;
        CHECK(lzopro_find(in, KA[i].n, c, cn, &A) == 1 && A <= KA[i].A);
        unsigned char *c2 = malloc(LZOPRO_BOUND(KA[i].n));
        CHECK(lzopro_compress(in, KA[i].n, A, c2, LZOPRO_BOUND(KA[i].n)) == cn && memcmp(c2, c, cn) == 0);
        if (cn > 8) { c[cn / 2] ^= 0x20; CHECK(lzopro_find(in, KA[i].n, c, cn, &A) == 0); }
        CHECK(lzopro_compress(in, KA[i].n, KA[i].A, c2, cn / 2) == 0);   /* too small a room: nothing */
        free(in); free(c); free(c2);
    }
    /* blocks of every size from 0 to 299 bytes, with matches up to their end: one known hash of all their outputs */
    {
        uint64_t h = 0xcbf29ce484222325ull;
        unsigned char in[300], c[LZOPRO_BOUND(300)];
        pc_state = 5;
        for (size_t k = 0; k < sizeof in; ++k) in[k] = (unsigned char)(k % 9 < 5 ? "match"[k % 9] : pc_rnd() % 4);
        for (size_t n = 0; n < sizeof in; ++n) {
            size_t cn = lzopro_compress(in, n, 0, c, sizeof c);
            CHECK(cn >= 3 && decodes(c, cn, in, n));
            for (size_t k = 0; k < cn; ++k) { h ^= c[k]; h *= 0x100000001b3ull; }
        }
        if (kat) printf("    edges 0x%016llxull\n", (unsigned long long)h);
        else CHECK(h == EDGES_HASH);
    }
    /* the sizes at the edges: nothing looked at under 14 bytes (all literals), then the first matches */
    for (size_t n = 0; n < 40; ++n) {
        unsigned char in[64], c[LZOPRO_BOUND(64)];
        for (size_t k = 0; k < n; ++k) in[k] = (unsigned char)("abab"[k % 4]);
        size_t cn = lzopro_compress(in, n, 0, c, sizeof c);
        CHECK(cn >= 3 && decodes(c, cn, in, n));
        if (n <= 13) CHECK(cn == (n ? n + 1 : 0) + 3);
    }
    return PTEST_DONE();
}
