/* test_lzhuf.c - LZHUF (src/plugins/lzhuf.c): round trips of every kind of data at the sizes where the code changes
 * (empty, one byte, around the lookahead, around the ring, long enough for the counts to be halved many times), with
 * Okumura's parameters and X-Ray's; the encoder's decisions pinned by known answers (recorded from this encoder once it
 * had made X-Ray's own file lists bit for bit: Call of Pripyat-era Anomaly's configs.db0, 80,761 bytes, and Shadow of
 * Chernobyl's gamedata.db9, 31,371 bytes); streams cut short refused; an encoder given too little room writes nothing
 * past it. */
#include "lzhuf.h"
#include "ptest.h"
#pragma GCC diagnostic ignored "-Wunused-function"
#include "pcodec.h"

static void round_trips(void)
{
    static const size_t sizes[] = { 0, 1, 2, 3, 59, 60, 61, 120, 4035, 4036, 4096, 4097, 70000, 300000 };
    const lzhuf_params *ps[2] = { &lzhuf_okumura, &lzhuf_xray };
    lzhuf *w = lzhuf_new();
    unsigned char *d = malloc(300000), *e = malloc(300000 + 300000 / 4 + 64), *o = malloc(300001);
    int bad = 0;
    for (int pi = 0; pi < 2; ++pi)
        for (int k = 0; k <= 5; ++k)
            for (size_t si = 0; si < sizeof sizes / sizeof sizes[0]; ++si) {
                size_t n = sizes[si];
                pc_data(k, d, n);
                size_t cap = n + n / 4 + 64, m = lzhuf_encode(w, ps[pi], d, n, e, cap);
                if (m > cap) { ++bad; continue; }
                o[n] = 0xA5;
                size_t u = lzhuf_decode(w, ps[pi], e, m, o, n);
                if (u != m || memcmp(o, d, n) || o[n] != 0xA5) { ++bad; fprintf(stderr, "  params %d kind %d size %zu: %zu of %zu\n", pi, k, n, u, m); }
            }
    CHECK(bad == 0);
    free(d); free(e); free(o);
    lzhuf_free(w);
}

typedef struct ka { int x; int kind; size_t n; size_t len; uint64_t hash; } ka;

static void known_answers(void)
{
    static const ka K[] = {
        { 1, 1, 100000, 18032, 0x30a0e3b4518b4994ull }, { 1, 4, 100000, 72017, 0x6485f9d08f023fdcull },
        { 1, 3, 50000, 15092, 0xcc14f0d7dedb5eeeull }, { 0, 1, 100000, 18032, 0x30a0e3b4518b4994ull },
        { 0, 2, 50000, 1748, 0xc5df01725caf9dc6ull }, { 1, 0, 50000, 50164, 0x05d165e1f42d8aa4ull }, { 0, 0, 50000, 50147, 0xe21b4b1921ffb2cbull },
    };
    lzhuf *w = lzhuf_new();
    unsigned char *d = malloc(100000), *e = malloc(200000);
    for (size_t i = 0; i < sizeof K / sizeof K[0]; ++i) {
        pc_data(K[i].kind, d, K[i].n);
        size_t m = lzhuf_encode(w, K[i].x ? &lzhuf_xray : &lzhuf_okumura, d, K[i].n, e, 200000);
        uint64_t h = pc_hash(e, m);
        CHECK(m == K[i].len && h == K[i].hash);
        if (m != K[i].len || h != K[i].hash) fprintf(stderr, "  { %d, %d, %zu, %zu, 0x%016llxull },\n", K[i].x, K[i].kind, K[i].n, m, (unsigned long long)h);
    }
    free(d); free(e);
    lzhuf_free(w);
}

static void refusals(void)
{
    lzhuf *w = lzhuf_new();
    unsigned char d[20000], e[30000], o[20000];
    pc_data(1, d, sizeof d);
    size_t m = lzhuf_encode(w, &lzhuf_xray, d, sizeof d, e, sizeof e);
    CHECK(m < sizeof d);
    /* cut short: refused (the bits run out before the bytes are made) */
    CHECK(lzhuf_decode(w, &lzhuf_xray, e, m / 2, o, sizeof d) == SIZE_MAX);
    /* the other parameters: other bytes, or refused */
    size_t u = lzhuf_decode(w, &lzhuf_okumura, e, m, o, sizeof d);
    CHECK(u == m || u == SIZE_MAX);
    /* parameters out of range */
    lzhuf_params bad = { 3, 2, 0x4000 };
    CHECK(lzhuf_encode(w, &bad, d, 100, e, sizeof e) == SIZE_MAX && lzhuf_decode(w, &bad, e, m, o, 100) == SIZE_MAX);
    bad.f = 200;
    CHECK(lzhuf_encode(w, &bad, d, 100, e, sizeof e) == SIZE_MAX);
    /* too little room: the length is still told, nothing written past the room */
    memset(e, 0x5A, sizeof e);
    size_t k = lzhuf_encode(w, &lzhuf_xray, d, sizeof d, e, 100);
    CHECK(k == m);
    int clean = 1;
    for (size_t i = 100; i < sizeof e; ++i) if (e[i] != 0x5A) clean = 0;
    CHECK(clean);
    /* garbage decodes to something or is refused, never past its room */
    for (int r = 0; r < 200; ++r) {
        for (size_t i = 0; i < 3000; ++i) e[i] = (unsigned char)pc_rnd();
        o[5000] = 0x77;
        (void)lzhuf_decode(w, &lzhuf_xray, e, 3000, o, 5000);
        CHECK(o[5000] == 0x77);
    }
    lzhuf_free(w);
}

int main(void)
{
    fprintf(stderr, "LZHUF\n");
    round_trips();
    known_answers();
    refusals();
    return PTEST_DONE();
}
