/* test_lzo1x1.c - lzo1x1 (src/plugins/lzo1x1.c), the clean-room LZO1X compressor of LZO 1.08's lzo1x_1. Known answers:
 * nine generated inputs (words, zeros, 16-byte periodic blocks, random, copies at distances 2,047 to 49,152, and the
 * small and first-literal-run edges: 13, 14, 238 and 239 bytes) whose streams, as LZO 1.08's lzo1x_1 made them (run
 * once in scratch as a black-box oracle, its work memory zeroed: lengths and FNV-1a hashes below), lzo1x1 makes again;
 * every stream decodes back to its input; lzo1x1_is accepts its own streams and refuses a stream another LZO1X
 * compressor made of the same bytes (LZO Professional's), a stream one byte longer, and one with a byte changed. */
#include "lzo1x1.h"
#include "lzopro.h"
#include "lztok.h"
#include "ptest.h"
#pragma GCC diagnostic ignored "-Wunused-function"

/* the test inputs of test_lzo1x1.c (shared with the scratch tool that took their known answers from the oracle) */
static uint64_t ka_s;
static uint64_t ka_rnd(void) { ka_s ^= ka_s << 13; ka_s ^= ka_s >> 7; ka_s ^= ka_s << 17; return ka_s; }
/* kind 0: words; 1: zeros; 2: 16-byte periodic blocks with changes (DDS-like); 3: random; 4: copies at the far distances */
static size_t ka_make(int kind, size_t n, unsigned char *d)
{
    ka_s = 0x1234567ull + (uint64_t)kind * 977u + n;
    static const char *w[] = { "texture ", "\x00\x00\x80\x3f", "level_", "mesh ", "\xff\xff\x00\x00", "= 1\r\n" };
    size_t i = 0;
    switch (kind) {
    case 0: while (i < n) { int k = (int)(ka_rnd() % 9); if (k >= 6) { d[i++] = (unsigned char)ka_rnd(); continue; } for (const char *p = w[k]; *p && i < n; ++p) d[i++] = (unsigned char)*p; } break;
    case 1: for (; i < n; ++i) d[i] = 0; break;
    case 2: for (; i < n; ++i) d[i] = i >= 16 && ka_rnd() % 7 ? d[i - 16] : (unsigned char)ka_rnd(); break;
    case 3: for (; i < n; ++i) d[i] = (unsigned char)ka_rnd(); break;
    default: {
        static const size_t dist[] = { 2047, 2048, 2049, 16384, 16385, 49151, 49152 };
        for (; i < n; ++i) d[i] = (unsigned char)ka_rnd();
        size_t at = 49200;
        for (int r = 0; r < 40 && at + 64 < n; ++r) { size_t D = dist[r % 7]; size_t L = 3 + (size_t)(ka_rnd() % 40); memcpy(d + at, d + at - D, L); at += L + 50 + (size_t)(ka_rnd() % 300); }
    } }
    return n;
}
static uint64_t ka_fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; } return h; }

typedef struct { int kind; size_t n; size_t len; uint64_t fnv; } ka;
static const ka KA[] = {
    { 0, 100000, 40314, 0xcb33ca41ad988655ull },
    { 1, 70000, 287, 0x4f78686595f153b6ull },
    { 2, 300000, 156632, 0xc77dbd899a28a1f3ull },
    { 3, 5000, 5024, 0xcbbbf6086ffec91eull },
    { 4, 120000, 119964, 0x5b9639b55d935298ull },
    { 0, 13, 17, 0x4531c7e3023e2bdcull },
    { 3, 238, 242, 0x02629d07fdea899cull },
    { 3, 239, 244, 0x58056ff356ba1c91ull },
    { 0, 14, 18, 0x2daa5f760108e4c5ull },
};

static unsigned char d[400000], o[LZO1X1_BOUND(400000)], back[400000], ops[LZO1X1_BOUND(400000) + 8];

int main(void)
{
    for (size_t k = 0; k < sizeof KA / sizeof KA[0]; ++k) {
        ka_make(KA[k].kind, KA[k].n, d);
        size_t m = lzo1x1_compress(d, KA[k].n, o, sizeof o);
        CHECK(m == KA[k].len && ka_fnv(o, m) == KA[k].fnv);
        if (m != KA[k].len || ka_fnv(o, m) != KA[k].fnv) fprintf(stderr, "  known answer %zu: %zu bytes, want %zu\n", k, m, KA[k].len);
        size_t on = 0, used = 0;
        uint64_t got = 0;
        char err[128];
        CHECK(lzt_lzo1x_split(o, m, back, 0, KA[k].n, ops, &on, &got, &used, err, sizeof err) == 0 && got == KA[k].n && used == m
              && memcmp(back, d, KA[k].n) == 0);
        CHECK(lzo1x1_is(d, KA[k].n, o, m) == 1);
        if (m > 8) {
            o[m / 2] ^= 1;
            CHECK(lzo1x1_is(d, KA[k].n, o, m) == 0);
            o[m / 2] ^= 1;
            CHECK(lzo1x1_is(d, KA[k].n, o, m + 1) == 0 || m + 1 > sizeof o);
        }
        /* another compressor's stream of the same bytes (LZO Professional's lzo1x_1_15 shape) is not this one's */
        if (KA[k].n > 1000 && KA[k].kind != 1 && KA[k].kind != 3) {
            static unsigned char p[LZOPRO_BOUND(400000)];
            size_t pm = lzopro_compress(d, KA[k].n, 0, p, sizeof p);
            CHECK(pm > 0 && lzo1x1_is(d, KA[k].n, p, pm) == 0);
        }
    }
    /* too little room: 0, never a write past it */
    ka_make(0, 1000, d);
    CHECK(lzo1x1_compress(d, 1000, o, 50) == 0);
    /* an empty input: the end marker alone */
    CHECK(lzo1x1_compress(d, 0, o, sizeof o) == 3 && o[0] == 0x11 && o[1] == 0 && o[2] == 0);
    return PTEST_DONE();
}
