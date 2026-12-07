/* test_bz2x.c - bzip2 (src/plugins/bz2x.c, bz2xenc.c, bz2xsort.c): the encoder's streams against the ones bzip2 1.0.8
 * made of the same inputs (known answers recorded once from the original 1.0.8 built as a test oracle: lengths and
 * hashes; block sizes 1-9, blocks ending with a run open across their end, the fallback sort below 10000 bytes and when
 * the main sort's budget runs out, periodic blocks, several blocks), the code length builder and the decode tables (one
 * hash over 3000 inputs, and a longest code too short for the symbols refused), one-block encoding, and the decoder: every stream back
 * (its input a byte at a time, its output a few bytes at a time), what a stream takes of its input, streams back to
 * back, another encoder's stream (randomised blocks, codes of 20 bits, an extra selector, runs of 259), every one-bit
 * flip and every shorter prefix of two streams read or refused as 1.0.8 reads or refuses them, and hand-made streams: a
 * run of four without its count, more selectors than 18002 (1.0.8's verdicts, known answers).
 */
#include "bz2x.h"
#include "pcodec.h"
#include "ptest.h"

typedef struct { int kind; size_t n; int level; size_t len; uint64_t hash; } kat_stream;

/* ---- known answers of bzip2 1.0.8 (BZ2_bzBuffToBuffCompress, work factor 30; BZ2_bzDecompress) ---- */
static const kat_stream KS[] = {
    { 0, 0, 1, 14, 0xd15ed03e2cd01382ull },
    { 0, 0, 9, 14, 0xca74f32da5933c7aull },
    { 1, 1, 9, 37, 0x45eb907e60b1a897ull },
    { 6, 4, 9, 39, 0xadffdd4ea7f6f98bull },
    { 6, 5, 9, 39, 0x312c285467cff8efull },
    { 6, 255, 9, 37, 0x9ceb07d00faa690eull },
    { 6, 256, 9, 37, 0xfaef6ae8817fdc38ull },
    { 6, 260, 9, 40, 0x49eeb199cb5c0b7aull },
    { 1, 9999, 9, 1313, 0x803183171f504227ull },
    { 1, 10000, 9, 1319, 0xe4acd4d67b7a7889ull },
    { 1, 10001, 9, 1296, 0xefd3507a5c77ccb9ull },
    { 0, 50000, 3, 47714, 0x09409531aad3949eull },
    { 7, 60000, 9, 47, 0x2595208ef92d4561ull },
    { 9, 200000, 2, 4998, 0x440775cb6210374cull },
    { 3, 99980, 1, 33278, 0xf0b4de55876859daull },
    { 3, 99981, 1, 32577, 0x244d5a6cc9eecf46ull },
    { 3, 99982, 1, 32076, 0xcadd3cec98b2be61ull },
    { 3, 99986, 1, 32346, 0x170c839b9bafd814ull },
    { 0, 99981, 1, 92549, 0x1dad6747c6efaa30ull },
    { 0, 99987, 1, 92493, 0x1330de87a5cc2454ull },
    { 2, 400000, 1, 5207, 0xffd4420e9df22b8dull },
    { 8, 300000, 2, 2803, 0xde012d2902e57d73ull },
    { 6, 1000000, 1, 42, 0x49557e23ec8a4e04ull },
    { 4, 3000000, 9, 1524455, 0xb856dc57dfd4907aull },
    { 5, 250000, 5, 40145, 0xc70ef3f8c0b90b3bull },
    { 1, 700000, 7, 75144, 0x0a301a39d485e283ull },
    { 7, 3000, 9, 45, 0xc5f64fa2e35a5db0ull },
    { 7, 9999, 9, 45, 0x9c0cfa9691879109ull },
    { 7, 30000, 9, 46, 0x35f7fab6dcaeb877ull },
    { 10, 5050, 9, 338, 0xcb7b05cbd7961729ull },
    { 10, 50500, 9, 386, 0x13e72bd726177e28ull },
    { 10, 909000, 9, 853, 0x95645c2fa1460f2dull },
    { 9, 2000, 9, 110, 0x1a16a4ed35eb3053ull },
    { 11, 450, 9, 43, 0xa2d7b262e9c67745ull },
    { 11, 4500, 9, 49, 0x470df6874ad96538ull },
    { 11, 9999, 1, 52, 0x19a705e0576e53a5ull },
    { 11, 45000, 9, 55, 0xcbcee73316bdf2d0ull },
    { 11, 450000, 5, 86, 0x55f1710654d8ec9cull },
    { 12, 50, 9, 43, 0xfafa51e6d81d93fbull },
    { 12, 120, 9, 44, 0x2db24db2aaba7982ull },
    { 12, 300, 9, 46, 0xd5f3efa9d4c71662ull },
    { 12, 2000, 9, 48, 0xc821e0d63be36c71ull },
};
#define KAT_HUFF 0x8393d3a735bc850bull
/* A: 526 bytes; 35 of its 4208 one-bit flips read (hash), 0 shorter prefixes read */
#define FLIPS_A_OK 35
#define FLIPS_A_HASH 0x164dd2da3d315a27ull
/* B: 1.0.8 reads it: 0, 3000 bytes (the input's: 1), taking 724 of 724 */
static const unsigned char SB[724] = {
    0x42, 0x5a, 0x68, 0x31, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xe6, 0x6d, 0x77, 0x65, 0x80, 0x01,
    0xe9, 0x59, 0x80, 0x00, 0x12, 0x60, 0x04, 0x40, 0x00, 0x3b, 0xe7, 0x9e, 0x4a, 0x30, 0x01, 0xfa,
    0x36, 0x2d, 0x88, 0x6f, 0xd6, 0x53, 0x26, 0x49, 0x4d, 0x34, 0x03, 0x46, 0x86, 0xfd, 0x3d, 0x22,
    0x68, 0xa9, 0xb5, 0x3d, 0x26, 0x06, 0x81, 0x7f, 0x15, 0x20, 0x26, 0xa7, 0xa8, 0xd3, 0x49, 0x9a,
    0x7a, 0xa4, 0xa1, 0x85, 0x0e, 0xb8, 0xc7, 0x8c, 0x7b, 0xf5, 0x79, 0xb8, 0xc6, 0x86, 0xde, 0x0c,
    0xf7, 0x76, 0xd0, 0xd6, 0xc6, 0x37, 0xc8, 0xc6, 0xf8, 0xc6, 0xd8, 0xe3, 0x64, 0x48, 0x80, 0xd5,
    0x54, 0xac, 0x0b, 0x95, 0x6e, 0xa4, 0x5d, 0x17, 0x55, 0x3d, 0x65, 0xa2, 0x2d, 0x57, 0x30, 0xd6,
    0x67, 0x69, 0x6a, 0xa8, 0x52, 0x21, 0x33, 0x25, 0x12, 0xea, 0x2b, 0x22, 0x68, 0xab, 0x2f, 0x15,
    0xa0, 0x79, 0x6b, 0x28, 0x48, 0xcd, 0x9e, 0x8d, 0x6a, 0x08, 0x88, 0x63, 0x09, 0x94, 0x3b, 0xb5,
    0x05, 0x9a, 0x6a, 0x02, 0x7a, 0x4a, 0xa2, 0xac, 0x89, 0x12, 0x9c, 0x42, 0x77, 0xa4, 0xd8, 0x51,
    0x9a, 0x8e, 0x92, 0x14, 0x40, 0x55, 0xe4, 0x66, 0x98, 0xa6, 0xf3, 0x58, 0x94, 0xea, 0x70, 0xea,
    0xf2, 0xf4, 0xe6, 0x66, 0xae, 0x75, 0x78, 0x26, 0xf5, 0x5a, 0x59, 0xa7, 0x83, 0x05, 0x5c, 0xcd,
    0xae, 0xa6, 0xd9, 0x67, 0xad, 0xa5, 0xc8, 0x81, 0xd2, 0x06, 0xc8, 0x1b, 0x82, 0x7c, 0xaa, 0x70,
    0x2f, 0xd0, 0xb2, 0xa7, 0x48, 0x1d, 0xbb, 0x35, 0x11, 0x51, 0x10, 0x4d, 0x50, 0x52, 0xa6, 0x40,
    0x9d, 0x08, 0x74, 0x2e, 0xa2, 0x1e, 0x44, 0x38, 0x3c, 0x4a, 0x79, 0x54, 0xd8, 0x5e, 0x45, 0x85,
    0xee, 0x89, 0x98, 0x86, 0x97, 0x91, 0x82, 0x22, 0x17, 0xd7, 0xb4, 0x20, 0x82, 0x05, 0xc9, 0xb8,
    0x60, 0x37, 0x0e, 0x01, 0x31, 0x03, 0x10, 0x31, 0x21, 0xd0, 0x52, 0x94, 0x48, 0x24, 0xa9, 0x8c,
    0x48, 0x17, 0xc8, 0x21, 0x10, 0x46, 0x70, 0x04, 0x61, 0x04, 0xc8, 0x20, 0x54, 0x12, 0x81, 0xc2,
    0x8e, 0x60, 0xd7, 0x99, 0x82, 0x22, 0x82, 0x9a, 0x22, 0x22, 0x2c, 0x64, 0x81, 0x0f, 0x25, 0x45,
    0x0f, 0x71, 0x09, 0xc4, 0x25, 0x04, 0x48, 0x69, 0xdc, 0x82, 0x22, 0x92, 0x29, 0xa4, 0xaa, 0xbd,
    0xc7, 0xda, 0x5e, 0x55, 0x3d, 0x41, 0x35, 0x5d, 0xa1, 0xc8, 0x5d, 0x74, 0x40, 0xc9, 0x0c, 0xe4,
    0x2b, 0x20, 0x4c, 0x00, 0x40, 0xb8, 0x90, 0x06, 0x61, 0x00, 0x39, 0x35, 0x44, 0x24, 0x52, 0x20,
    0xa4, 0x0e, 0x79, 0x8a, 0x0a, 0xc9, 0x32, 0x9a, 0xc8, 0xe0, 0x93, 0xc9, 0x2c, 0x00, 0x04, 0x2a,
    0xcc, 0x02, 0x40, 0x93, 0x00, 0x22, 0x00, 0x01, 0xdf, 0x3c, 0xf2, 0x52, 0x80, 0x10, 0xf6, 0x65,
    0x8e, 0x52, 0x11, 0x4f, 0xc4, 0x68, 0xa4, 0x00, 0x19, 0x00, 0xd4, 0xf1, 0x34, 0x54, 0x00, 0x00,
    0x02, 0x4d, 0x2a, 0x86, 0x86, 0x47, 0xa8, 0x06, 0x80, 0x53, 0x46, 0x80, 0x34, 0x00, 0x00, 0x54,
    0x54, 0x68, 0x49, 0x88, 0xd0, 0xf5, 0x1a, 0x7a, 0x6a, 0x63, 0x01, 0x60, 0xf3, 0xbf, 0xab, 0x9f,
    0xc6, 0xf9, 0xde, 0x71, 0xbe, 0x1b, 0x6d, 0x82, 0xb5, 0xdb, 0x19, 0x68, 0x6d, 0x6a, 0x9a, 0xc8,
    0xe2, 0x40, 0x8c, 0x61, 0xc8, 0x53, 0x36, 0x6d, 0x6c, 0x96, 0x20, 0x0b, 0x0a, 0x85, 0x10, 0xe8,
    0xa2, 0xed, 0xb3, 0x05, 0x37, 0xab, 0x45, 0x6b, 0x0e, 0x84, 0xa0, 0x10, 0x65, 0xe5, 0x3b, 0xa7,
    0x95, 0x44, 0x82, 0x4b, 0x73, 0x09, 0xb8, 0x6f, 0x0e, 0x44, 0xb9, 0x97, 0x14, 0x41, 0xb6, 0x5e,
    0xa6, 0x1a, 0xd0, 0x9c, 0x05, 0x4d, 0xb7, 0x3a, 0xb2, 0x60, 0x03, 0x16, 0x34, 0x15, 0x4a, 0x10,
    0x6c, 0x4a, 0xc1, 0x39, 0x49, 0x34, 0xb2, 0xa8, 0xa7, 0x53, 0x33, 0x02, 0x55, 0x0c, 0x0d, 0x53,
    0xb1, 0x20, 0xc5, 0xc5, 0xd2, 0x97, 0x75, 0x2a, 0xec, 0x12, 0x85, 0x39, 0x4e, 0x41, 0x4c, 0xa2,
    0x61, 0xc4, 0x55, 0x3a, 0x0c, 0x64, 0x99, 0x9c, 0x80, 0x1a, 0x1f, 0x80, 0xd3, 0xc3, 0x34, 0xb6,
    0x2d, 0x9e, 0x2f, 0x47, 0x9b, 0x05, 0x43, 0xb2, 0x1f, 0xd0, 0x95, 0x0e, 0x64, 0x3b, 0x3d, 0xec,
    0xb2, 0xd4, 0xab, 0x56, 0xdb, 0x4a, 0x59, 0x26, 0x64, 0x72, 0x27, 0x32, 0x26, 0xa9, 0x18, 0xbc,
    0x09, 0xd4, 0xef, 0x45, 0xb2, 0x38, 0x43, 0xa0, 0x77, 0x84, 0xa8, 0x7c, 0x93, 0x12, 0x1c, 0x41,
    0x1c, 0x98, 0x45, 0x99, 0xf1, 0x3f, 0x51, 0xb6, 0xaa, 0x5b, 0x41, 0x28, 0xda, 0xca, 0x8c, 0xad,
    0x89, 0x68, 0x22, 0x35, 0xb2, 0xad, 0x8d, 0x14, 0x1b, 0x4a, 0x8d, 0xb2, 0xb1, 0x70, 0x10, 0xe4,
    0x13, 0x4c, 0x89, 0xe8, 0x8e, 0x61, 0x33, 0x0e, 0x95, 0x36, 0x42, 0xc6, 0x55, 0x2d, 0x49, 0xa4,
    0xeb, 0x54, 0xaa, 0x08, 0x8c, 0x46, 0x30, 0x58, 0xac, 0x45, 0x34, 0x90, 0x36, 0x01, 0xb5, 0x90,
    0xc0, 0x11, 0xac, 0x80, 0x63, 0x24, 0x62, 0x31, 0x18, 0x82, 0x88, 0xaa, 0x28, 0xaa, 0xa1, 0xd0,
    0x81, 0x9a, 0x1d, 0x88, 0xd7, 0x59, 0x26, 0x68, 0x62, 0x43, 0x22, 0x69, 0x22, 0x77, 0x92, 0x1e,
    0xd2, 0x43, 0xf0, 0x8c, 0x11, 0xb5, 0x92, 0xd9, 0x1f, 0xe2, 0xee, 0x48, 0xa7, 0x0a, 0x12, 0x1a,
    0x19, 0x12, 0xfd, 0xc0,
};
/* B: 724 bytes; 23 of its 5792 one-bit flips read (hash), 0 shorter prefixes read */
#define FLIPS_B_OK 23
#define FLIPS_B_HASH 0x6352b9403afc6d40ull
/* C1 ("xyaaaaza a" with runs of at most 3: four 'a' then 'z' read as a count): 1.0.8 refuses it (its CRC); C2 ("xyaaaa",
 * its block's bytes those six: four 'a' at the end without a count, the CRC right for them): 1.0.8 refuses it */
static const unsigned char SC1[43] = {
    0x42, 0x5a, 0x68, 0x31, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x2c, 0xad, 0x59, 0x46, 0x00, 0x00,
    0x03, 0x01, 0x80, 0x20, 0x00, 0x00, 0x70, 0x20, 0x00, 0x21, 0x9a, 0x68, 0x33, 0x4d, 0x30, 0x92,
    0x27, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0x2c, 0xad, 0x59, 0x46,
};
static const unsigned char SC2[41] = {
    0x42, 0x5a, 0x68, 0x31, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x2c, 0x33, 0x05, 0x45, 0x00, 0x00,
    0x02, 0x01, 0x80, 0x20, 0x00, 0x00, 0x60, 0x20, 0x00, 0x21, 0x26, 0x41, 0x98, 0x90, 0xb8, 0xbb,
    0x92, 0x29, 0xc2, 0x84, 0x81, 0x61, 0x98, 0x2a, 0x28,
};
#define SC1_READ (-1)
#define SC2_READ (-1)

/* the inputs: kinds 0-5 pcodec's; 6 one byte (251); 7 "abc" repeated; 8 runs of 4 bytes; 9 a random part repeated (not
 * a whole number of times); 10 101 random bytes repeated (a block that repeats itself: the order of its equal rotations,
 * so its original pointer, is the block sort's own); 11 nine of 'a' and 'b' repeated (the same, with many ties);
 * 12 "baacabacaa" repeated (small: where the fallback sort's tie order and the main sort's differ) */
static void kat_data(int k, unsigned char *p, size_t n)
{
    if (k < 6) { pc_data(k, p, n); return; }
    pc_state = 0x1234567ull ^ ((uint64_t)k << 32) ^ n;
    switch (k) {
    case 6: memset(p, 0xfb, n); break;
    case 7: for (size_t i = 0; i < n; ++i) p[i] = "abc"[i % 3]; break;
    case 8: { size_t i = 0; while (i < n) { unsigned char b = (unsigned char)(pc_rnd() % 4); size_t l = 1 + pc_rnd() % (pc_rnd() % 4 ? 6 : 1000); while (l-- && i < n) p[i++] = b; } break; }
    case 10: { unsigned char r[101]; for (int i = 0; i < 101; ++i) r[i] = (unsigned char)pc_rnd(); for (size_t i = 0; i < n; ++i) p[i] = r[i % 101]; break; }
    case 11: { unsigned char r[9]; for (int i = 0; i < 9; ++i) r[i] = (unsigned char)('a' + pc_rnd() % 2); for (size_t i = 0; i < n; ++i) p[i] = r[i % 9]; break; }
    case 12: for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)"baacabacaa"[i % 10]; break;
    default: { size_t per = 1 + n / 97; for (size_t i = 0; i < n; ++i) p[i] = i < per ? (unsigned char)pc_rnd() : p[i - per]; break; }
    }
}

static bz2x_enc *E;

static unsigned char *compress_new(const unsigned char *d, size_t n, int level, size_t *len)
{
    unsigned char *o = malloc(BZ2X_BOUND(n));
    *len = o ? bz2x_compress(E, o, BZ2X_BOUND(n), d, n, (unsigned)level) : SIZE_MAX;
    return o;
}

/* a decoder fed `chunk` bytes at a time, giving `ocap` at a time */
typedef struct feed { const unsigned char *p; size_t n, at, chunk; } feed;
static size_t feed_fn(void *u, unsigned char *buf, size_t cap)
{
    feed *f = u;
    size_t k = f->n - f->at;
    if (k > cap) k = cap;
    if (k > f->chunk) k = f->chunk;
    memcpy(buf, f->p + f->at, k);
    f->at += k;
    return k;
}
static int decode_pieces(bz2x_dec *d, const unsigned char *s, size_t n, size_t chunk, size_t ocap, unsigned char *out, size_t cap,
                         size_t *on, uint64_t *used)
{
    feed f = { s, n, 0, chunk };
    bz2x_dec_start(d, feed_fn, &f);
    size_t o = 0;
    for (;;) {
        size_t k, want = cap - o < ocap ? cap - o : ocap;
        int r = bz2x_dec_read(d, out + o, want, &k);
        o += k;
        if (r == BZ2X_END) { *on = o; *used = bz2x_dec_used(d); return 0; }
        if (r != BZ2X_MORE || o == cap) return -1;
    }
}

/* how many times the block magic 0x314159265359 sits at some bit of s */
static int block_magics(const unsigned char *s, size_t n)
{
    int c = 0;
    uint64_t w = 0;
    for (size_t p = 0; p < 8 * n; ++p) {
        w = (w << 1 | ((s[p >> 3] >> (7 - (p & 7))) & 1)) & 0xffffffffffffull;
        if (p >= 47 && w == 0x314159265359ull) c++;
    }
    return c;
}

static int bit(const unsigned char *s, uint64_t p) { return (s[p >> 3] >> (7 - (p & 7))) & 1; }

static void case_streams(void)
{
    bz2x_dec *d = bz2x_dec_new();
    for (size_t i = 0; i < sizeof KS / sizeof *KS; ++i) {
        const kat_stream *k = &KS[i];
        unsigned char *in = malloc(k->n ? k->n : 1);
        kat_data(k->kind, in, k->n);
        size_t len;
        unsigned char *s = compress_new(in, k->n, k->level, &len);
        int same = len == k->len && pc_hash(s, len) == k->hash;
        CHECK(same);
        if (!same) fprintf(stderr, "  kind %d, %zu bytes, block size %d: %zu bytes, not 1.0.8's %zu\n", k->kind, k->n, k->level, len, k->len);
        /* no room for it: refused */
        if (len != SIZE_MAX && len > 0) {
            unsigned char *t = malloc(len);
            CHECK(bz2x_compress(E, t, len - 1, in, k->n, (unsigned)k->level) == SIZE_MAX);
            CHECK(bz2x_compress(E, t, len, in, k->n, (unsigned)k->level) == len && memcmp(t, s, len) == 0);
            free(t);
        }
        /* back, whole; then with junk after it (not taken) */
        unsigned char *out = malloc(k->n + 16);
        size_t on = 0, used = 0;
        CHECK(bz2x_decompress(out, k->n + 16, &on, s, len, &used) == 0 && on == k->n && memcmp(out, in, on) == 0 && used == len);
        unsigned char *j = malloc(len + 50);
        memcpy(j, s, len);
        for (int q = 0; q < 50; ++q) j[len + q] = (unsigned char)(q * 37 + 1);
        CHECK(bz2x_decompress(out, k->n + 16, &on, j, len + 50, &used) == 0 && on == k->n && used == len);
        /* one byte short of its output: refused */
        if (k->n) CHECK(bz2x_decompress(out, k->n - 1, &on, s, len, &used) != 0);
        /* in pieces */
        if (k->n <= 300000) {
            uint64_t u = 0;
            CHECK(decode_pieces(d, s, len, 1, 7, out, k->n + 16, &on, &u) == 0 && on == k->n && memcmp(out, in, on) == 0 && u == len);
        }
        free(in); free(s); free(out); free(j);
    }
    bz2x_dec_free(d);
}

static void case_huff(void)
{
    uint64_t h = 0;
    pc_state = 77;
    for (int it = 0; it < 3000; ++it) {
        int alpha = 3 + (int)(pc_rnd() % 256);
        int32_t f[258];
        unsigned mode = pc_rnd() % 4;
        for (int i = 0; i < alpha; ++i) { uint32_t r = pc_rnd(); f[i] = mode == 0 ? (int32_t)(r % 1000) : mode == 1 ? (int32_t)(r % 3 ? 0 : r % 20000) : mode == 2 ? (int32_t)(1u << (r % 12)) : (int32_t)(r % 2 ? 1 : 5000); }
        int minbits = 0;
        while ((1 << minbits) < alpha) minbits++;
        int maxlen = it % 3 == 0 ? minbits + 1 + it % 3 : it % 3 == 1 ? 17 : 20;
        if (maxlen > 20) maxlen = 20;
        uint8_t l[258];
        CHECK(bz2x_code_lengths(l, f, alpha, maxlen) == 0);
        h = h * 31 + pc_hash(l, (size_t)alpha);
        int32_t lim[23], base[23], perm[258];
        int mn = 32, mx = 0;
        for (int i = 0; i < alpha; ++i) { if (l[i] < mn) mn = l[i]; if (l[i] > mx) mx = l[i]; }
        bz2x_decode_tables(lim, base, perm, l, mn, mx, alpha);
        h = h * 31 + pc_hash((unsigned char *)lim, sizeof lim);
        h = h * 31 + pc_hash((unsigned char *)base, sizeof base);
        h = h * 31 + pc_hash((unsigned char *)perm, (size_t)alpha * 4);
    }
    CHECK(h == KAT_HUFF);
    /* 16 symbols, 9 counts of 1 and 7 of 50000: at most 4 bits, made (the counts end at 1s and 2s, a complete tree); at
     * most 3 bits, refused (bzip2's loop never ends there) */
    int32_t f[16];
    for (int i = 0; i < 16; ++i) f[i] = i < 9 ? 1 : 50000;
    uint8_t l[16];
    CHECK(bz2x_code_lengths(l, f, 16, 3) == -1);
    CHECK(bz2x_code_lengths(l, f, 16, 4) == 0);
    int mx = 0;
    for (int i = 0; i < 16; ++i) if (l[i] > mx) mx = l[i];
    CHECK(mx == 4);
}

static void case_block(void)
{
    static const struct { int kind; size_t n; int level; } B[] = {
        { 1, 1, 9 }, { 1, 5000, 9 }, { 6, 1000, 1 }, { 7, 60000, 9 }, { 2, 80000, 1 }, { 6, 5000000, 1 }, { 6, 5200000, 1 },
        { 3, 99980, 1 }, { 3, 99981, 1 }, { 3, 99982, 1 }, { 3, 99986, 1 }, { 0, 99981, 1 }, { 0, 99982, 1 }, { 0, 99983, 1 },
        { 0, 99987, 1 }, { 0, 899980, 9 }, { 0, 899983, 9 }, { 0, 1000000, 9 },
    };
    int made = 0, refused = 0;
    for (size_t i = 0; i < sizeof B / sizeof *B; ++i) {
        unsigned char *in = malloc(B[i].n);
        kat_data(B[i].kind, in, B[i].n);
        const unsigned char *bits;
        uint64_t nbits;
        uint32_t crc;
        int r = bz2x_block(E, in, B[i].n, (unsigned)B[i].level, &bits, &nbits, &crc);
        unsigned char *mine = NULL;   /* its bits, kept: the encoder's next use overwrites them */
        if (r == 0) {
            mine = malloc((size_t)(nbits / 8) + 9);
            memcpy(mine, bits, (size_t)(nbits / 8) + 9);
        }
        size_t len;
        unsigned char *s = compress_new(in, B[i].n, B[i].level, &len);
        int nm = block_magics(s, len);
        if (r == 0) {
            made++;
            /* the stream is "BZh", this block, the end marker, the combined CRC (this block's) and its padding */
            int ok = nm == 1 && 8 * (uint64_t)len - (32 + nbits + 80) < 8 && crc == bz2x_crc(in, B[i].n);
            for (uint64_t p = 0; ok && p < nbits; ++p) ok = bit(mine, p) == bit(s, 32 + p);
            for (uint64_t p = nbits; ok && p < nbits + 64; ++p) ok = bit(mine, p) == 0;   /* zeros after it */
            CHECK(ok);
        } else {
            refused++;
            CHECK(r == -1 && nm >= 2);
        }
        free(in); free(s); free(mine);
    }
    CHECK(made >= 9 && refused >= 4);
    CHECK(bz2x_block(E, (const unsigned char *)"", 0, 9, NULL, NULL, NULL) == -1);
}

typedef struct flipsum { unsigned long ok; uint64_t h; unsigned long prefixes; } flipsum;
static flipsum flips(const unsigned char *s, size_t n)
{
    flipsum f = { 0, 0, 0 };
    unsigned char *c = malloc(n), *out = malloc(1u << 24);
    for (size_t p = 0; p < 8 * n; ++p) {
        memcpy(c, s, n);
        c[p >> 3] ^= (unsigned char)(0x80 >> (p & 7));
        size_t on, used;
        if (bz2x_decompress(out, 1u << 24, &on, c, n, &used) == 0) {
            f.ok++;
            f.h = f.h * 1000003 + p;
            f.h = f.h * 1000003 + on;
            f.h = f.h * 1000003 + used;
            f.h = f.h * 1000003 + pc_hash(out, on);
        }
    }
    for (size_t k = 0; k < n; ++k) { size_t on, used; if (bz2x_decompress(out, 1u << 24, &on, s, k, &used) == 0) f.prefixes++; }
    free(c); free(out);
    return f;
}

static void case_damaged(void)
{
    /* A: bzip2's own stream */
    unsigned char d[3000];
    kat_data(1, d, sizeof d);
    size_t len;
    unsigned char *s = compress_new(d, sizeof d, 9, &len);
    flipsum f = flips(s, len);
    CHECK(f.ok == FLIPS_A_OK && f.h == FLIPS_A_HASH && f.prefixes == 0);
    fprintf(stderr, "  A: %zu bytes, %lu of %zu one-bit flips read\n", len, f.ok, 8 * len);
    free(s);
    /* B: another encoder's (randomised blocks, 20-bit codes, an extra selector, runs of 259) */
    unsigned char want[3000], out[8000];
    kat_data(1, want, sizeof want);
    size_t on, used;
    CHECK(bz2x_decompress(out, sizeof out, &on, SB, sizeof SB, &used) == 0 && on == sizeof want && memcmp(out, want, on) == 0 && used == sizeof SB);
    f = flips(SB, sizeof SB);
    CHECK(f.ok == FLIPS_B_OK && f.h == FLIPS_B_HASH && f.prefixes == 0);
    fprintf(stderr, "  B: %zu bytes, %lu of %zu one-bit flips read\n", sizeof SB, f.ok, 8 * sizeof SB);
    /* C: runs of 3 + 1 inside a block (read as a run of 4 and a count: bytes not the CRC's, refused); a block that
     * ends in four of a byte without the count (its CRC right for those bytes: 1.0.8 refuses it all the same) */
    CHECK(bz2x_decompress(out, sizeof out, &on, SC1, sizeof SC1, &used) == SC1_READ);
    CHECK(bz2x_decompress(out, sizeof out, &on, SC2, sizeof SC2, &used) == SC2_READ && SC2_READ != 0);
}

/* a stream of one block holding "a": RUNA, then the end of block; nsel selectors (all table 0 but the one at `bad`,
 * written as table 2 of 2: out of range), two tables of lengths 1, 2, 2 */
typedef struct c3w { unsigned char *p; size_t n; uint64_t acc; unsigned nacc; } c3w;
static void c3_put(c3w *w, uint32_t v, unsigned k)
{
    for (unsigned i = k; i-- > 0;) {
        w->acc = w->acc << 1 | ((v >> i) & 1);
        if (++w->nacc == 8) { w->p[w->n++] = (unsigned char)w->acc; w->nacc = 0; w->acc = 0; }
    }
}
static size_t c3_stream(unsigned char *out, unsigned nsel, long bad)
{
    c3w w = { out, 0, 0, 0 };
    uint32_t crc = bz2x_crc((const unsigned char *)"a", 1);
    c3_put(&w, 0x425a68, 24); c3_put(&w, '9', 8);
    c3_put(&w, 0x314159, 24); c3_put(&w, 0x265359, 24);
    c3_put(&w, crc, 32);
    c3_put(&w, 0, 1);
    c3_put(&w, 0, 24);                       /* the original pointer */
    c3_put(&w, 0x0200, 16);                  /* bytes 0x60-0x6f */
    c3_put(&w, 0x4000, 16);                  /* 'a' (0x61) */
    c3_put(&w, 2, 3);
    c3_put(&w, nsel, 15);
    for (unsigned i = 0; i < nsel; ++i) { if ((long)i == bad) c3_put(&w, 3, 2); c3_put(&w, 0, 1); }
    for (int t = 0; t < 2; ++t) {
        c3_put(&w, 1, 5);                    /* RUNA 1 */
        c3_put(&w, 0, 1);
        c3_put(&w, 2, 2); c3_put(&w, 0, 1);  /* RUNB 2 */
        c3_put(&w, 0, 1);                    /* end of block 2 */
    }
    c3_put(&w, 0, 1);                        /* RUNA: "0" */
    c3_put(&w, 3, 2);                        /* the end of block: "11" */
    c3_put(&w, 0x177245, 24); c3_put(&w, 0x385090, 24);
    c3_put(&w, crc, 32);
    while (w.nacc) c3_put(&w, 0, 1);
    return w.n;
}

/* more selectors than 18002 (1.0.8 reads them all, every one checked, and uses the first 18002), none, one out of range
 * (1.0.8's verdicts) */
static void case_selectors(void)
{
    static unsigned char st[8000];
    static const struct { unsigned nsel; long bad; int read; } C[] = {
        { 1, -1, 0 }, { 18002, -1, 0 }, { 18003, -1, 0 }, { 32767, -1, 0 }, { 32767, 30000, -1 }, { 32767, 5, -1 }, { 0, -1, -1 },
    };
    for (size_t i = 0; i < sizeof C / sizeof *C; ++i) {
        size_t n = c3_stream(st, C[i].nsel, C[i].bad), on = 0, used = 0;
        unsigned char out[16];
        int r = bz2x_decompress(out, sizeof out, &on, st, n, &used);
        CHECK(r == C[i].read && (r != 0 || (on == 1 && out[0] == 'a' && used == n)));
    }
}

static void case_multi(void)
{
    unsigned char a[5000], b[7000];
    kat_data(4, a, sizeof a);
    kat_data(2, b, sizeof b);
    size_t la, lb;
    unsigned char *sa = compress_new(a, sizeof a, 1, &la), *sb = compress_new(b, sizeof b, 9, &lb);
    unsigned char *both = malloc(la + lb), out[8000];
    memcpy(both, sa, la);
    memcpy(both + la, sb, lb);
    bz2x_dec *d = bz2x_dec_new();
    size_t on;
    uint64_t used;
    CHECK(decode_pieces(d, both, la + lb, 3, 100, out, sizeof out, &on, &used) == 0 && on == sizeof a && memcmp(out, a, on) == 0 && used == la);
    CHECK(decode_pieces(d, both + la, lb, 1000, 1u << 20, out, sizeof out, &on, &used) == 0 && on == sizeof b && memcmp(out, b, on) == 0 && used == lb);
    /* refused, and refused again */
    both[la + 5] ^= 0x20;
    size_t k;
    feed f = { both + la, lb, 0, 64 };
    bz2x_dec_start(d, feed_fn, &f);
    int r;
    do r = bz2x_dec_read(d, out, sizeof out, &k); while (r == BZ2X_MORE);
    CHECK(r == BZ2X_BAD && bz2x_dec_read(d, out, sizeof out, &k) == BZ2X_BAD && k == 0);
    /* not a stream: refused */
    CHECK(bz2x_decompress(out, sizeof out, &on, (const unsigned char *)"BZh0", 4, NULL) == -1);
    CHECK(bz2x_decompress(out, sizeof out, &on, (const unsigned char *)"BZh9", 4, NULL) == -1);
    CHECK(bz2x_decompress(out, sizeof out, &on, (const unsigned char *)"", 0, NULL) == -1);
    /* the empty stream: 14 bytes, nothing in it */
    unsigned char e[64];
    CHECK(bz2x_compress(E, e, sizeof e, (const unsigned char *)"", 0, 9) == 14);
    CHECK(bz2x_decompress(out, sizeof out, &on, e, 14, NULL) == 0 && on == 0);
    bz2x_dec_free(d);
    free(sa); free(sb); free(both);
}

int main(void)
{
    E = bz2x_enc_new();
    CHECK(E != NULL);
    if (!E) return PTEST_DONE();
    fprintf(stderr, "streams against bzip2 1.0.8's\n");
    case_streams();
    fprintf(stderr, "code lengths and decode tables\n");
    case_huff();
    fprintf(stderr, "one block\n");
    case_block();
    fprintf(stderr, "damaged streams, other encoders' streams\n");
    case_damaged();
    fprintf(stderr, "more selectors than 18002\n");
    case_selectors();
    fprintf(stderr, "streams back to back, refusals\n");
    case_multi();
    bz2x_enc_free(E);
    (void)ptest_reader; (void)ptest_writer; (void)ptest_slurp;
    return PTEST_DONE();
}
