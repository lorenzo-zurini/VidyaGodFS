/* test_dcp2.c - Dwango's CP2 deflate (dcp2.h): known answers and properties (arc-pkzip, 12-29).
 *
 * The known answers are the SHA-256 of the streams a second, independent model of the same maker makes (written in
 * Python while the maker was being found: it makes DW203.001's seven real streams bit for bit too) over inputs both
 * generate with the same little generator. Each input reaches one of the maker's habits: many matches over many chunks
 * and blocks (alpha16), text, long zero gaps (trees past 15 bits), copies at 20,000 and 30,100 bytes (the ring's
 * eviction), runs (trees and the code-length code), a short and an empty input, three byte values (a run of 138 zero
 * code lengths). */
#include "ptest.h"
#include "dcp2.h"
#include "sha256.h"

#include <zlib.h>

static uint32_t lcg_x;
static unsigned lcg(void) { lcg_x = (lcg_x * 1103515245u + 12345u) & 0x7FFFFFFFu; return lcg_x >> 16; }

typedef struct { const char *name; size_t n; size_t out_n; const char *sha; } kat;

static const kat KAT[] = {
    { "alpha16_40000", 40000, 23341, "552b9737a8c6837fe33d4e2b8f821d17b4bdc1e11e48da89c2aee9e3333aa978" },
    { "words_30000", 30000, 5059, "80c6ab9be29203ef951ae7ff1d09ac41bc9d591b4eee956845aa24c92456fc25" },
    { "sparse_50000", 50000, 1409, "96983fae52cc0b935bf4cdf51b22d0a2e5034e581e81438a338e01a2fcbc6263" },
    { "far_36000", 36000, 36198, "9efc65d6e8b32301ce6b0baa7fb25b316170f8b447b10ad44804a11f0ac8c66d" },
    { "small_100", 100, 60, "eb74d8ef49e0d9cc732078ec44fc5aa61f0ad369d25948a6dba872ab1fc12dff" },
    { "empty", 0, 12, "3d8f5c04c0d262d85188187b9564ef1175014681fbaa3646d7332a57f99a9b0a" },
    { "runs_20000", 20000, 984, "68abf1e341f46d9f8d2e7c733564630d44e2cef9f0faa252366dbf75f56d81eb" },
    { "gap_10000", 10000, 2589, "168428a62a7e48b6eb4989d562eac4ba3caaf575ddea6b28fbf7c616b244c2ba" },   /* (three byte values: a run of 138 zero lengths) */
    { "high_10000", 10000, 2586, "99474f07129c1b72f2705430e4b5626b6baf9ebd7d68457a7d4aa7fae086cdbe" },  /* (the code lengths begin with 200 zeros) */
};

static unsigned char *make_input(int k, size_t *n)
{
    static const char *const W[] = { "the ", "quick ", "brown ", "fox ", "jumps ", "over ", "lazy ", "dog ", "and ", "then ", "some ", "more ", "text, ", "again. " };
    unsigned char *d = calloc(60000, 1);
    size_t m = 0;
    switch (k) {
    case 0: lcg_x = 1; for (m = 0; m < 40000; ++m) d[m] = (unsigned char)(lcg() % 16 + 65); break;
    case 1: lcg_x = 2;
        while (m < 30000) { const char *w = W[lcg() % 14]; for (size_t i = 0; w[i] && m < 30000; ++i) d[m++] = (unsigned char)w[i]; }
        break;
    case 2: lcg_x = 3; m = 50000; for (size_t i = 0; i < m; i += 97) d[i] = (unsigned char)(lcg() & 255); break;
    case 3: lcg_x = 4; m = 36000; for (size_t i = 0; i < m; ++i) d[i] = (unsigned char)(lcg() & 255);
        for (int j = 0; j < 60; ++j) {
            size_t a = (size_t)j * 500 + 31000, b = (size_t)j * 500 + 20500;
            if (a + 8 < m) memcpy(d + a, d + a - 30100, 3);
            if (b + 8 < m) memcpy(d + b, d + b - 20000, 4);
        }
        break;
    case 4: lcg_x = 5; m = 100; for (size_t i = 0; i < m; ++i) d[i] = (unsigned char)(lcg() % 8 + 48); break;
    case 5: m = 0; break;
    case 6: lcg_x = 6;
        while (m < 20000) { unsigned L = lcg() % 40 + 1, c = lcg() % 4; for (unsigned i = 0; i < L && m < 20000; ++i) d[m++] = (unsigned char)(c * 60); }
        break;
    case 7: lcg_x = 7; { static const unsigned char V[3] = { 0x41, 0x42, 0x0A }; for (m = 0; m < 10000; ++m) d[m] = V[lcg() % 3]; } break;
    case 8: lcg_x = 8; for (m = 0; m < 10000; ++m) d[m] = (unsigned char)(200 + lcg() % 3); break;
    }
    *n = m;
    return d;
}

static void hex(const uint8_t *h, char *s) { for (int i = 0; i < 32; ++i) sprintf(s + 2 * i, "%02x", h[i]); }

static int inflates_to(const unsigned char *z, size_t zn, const unsigned char *d, size_t n)
{
    unsigned char *o = malloc(n + 16);
    z_stream s;
    memset(&s, 0, sizeof s);
    inflateInit2(&s, -15);
    s.next_in = (unsigned char *)z; s.avail_in = (uInt)zn; s.next_out = o; s.avail_out = (uInt)n + 16;
    int r = inflate(&s, Z_FINISH);
    int ok = r == Z_STREAM_END && s.total_out == n && s.avail_in == 0 && (n == 0 || memcmp(o, d, n) == 0);
    inflateEnd(&s);
    free(o);
    return ok;
}

static void case_kat(void)
{
    dcp2_params P;
    dcp2_default(&P);
    for (int k = 0; k < (int)(sizeof KAT / sizeof KAT[0]); ++k) {
        size_t n;
        unsigned char *d = make_input(k, &n), *o = NULL;
        size_t on = 0;
        CHECK(n == KAT[k].n);
        CHECK(dcp2_encode(d, n, &P, &o, &on) == 0);
        uint8_t h[32];
        char hs[65];
        vg_sha256_of(o, on, h);
        hex(h, hs);
        CHECK(on == KAT[k].out_n);
        if (strcmp(hs, KAT[k].sha) != 0) { CHECK(0); fprintf(stderr, "  %s: %zu bytes, %s\n", KAT[k].name, on, hs); }
        CHECK(inflates_to(o, on, d, n));
        free(o);
        free(d);
    }
}

/* the habits, each as a property of the streams (independent of the known answers) */
static void case_habits(void)
{
    dcp2_params P;
    dcp2_default(&P);
    /* a long match across a chunk's end is cut there: the same 200 bytes copied 1000 bytes on make a stream that is
       longer when the copy straddles 4096 than when it does not */
    unsigned char *d = malloc(8192);
    lcg_x = 9;
    for (int i = 0; i < 8192; ++i) d[i] = (unsigned char)(lcg() & 255);
    unsigned char *a = NULL, *b = NULL;
    size_t an = 0, bn = 0;
    memcpy(d + 2500, d + 1500, 200);           /* inside chunk 0 */
    CHECK(dcp2_encode(d, 8192, &P, &a, &an) == 0);
    lcg_x = 9;
    for (int i = 0; i < 8192; ++i) d[i] = (unsigned char)(lcg() & 255);
    memcpy(d + 3950, d + 2950, 200);           /* across 4096 */
    CHECK(dcp2_encode(d, 8192, &P, &b, &bn) == 0);
    CHECK(bn > an);
    free(a); free(b);
    /* parameters: written, read back, refused when out of range */
    unsigned char buf[64];
    size_t q = 0, k = dcp2_put(&P, buf);
    dcp2_params R;
    CHECK(k >= 9 && dcp2_get(buf, k, &q, &R) == 0 && q == k && memcmp(&R, &P, sizeof R) == 0);
    buf[0] = 2; q = 0;
    CHECK(dcp2_get(buf, k, &q, &R) != 0);       /* another version */
    R = P; R.chunk = 3000; CHECK(dcp2_check(&R) != 0);
    R = P; R.ring = 4096; CHECK(dcp2_check(&R) != 0);
    R = P; R.nice = 300; CHECK(dcp2_check(&R) != 0);
    unsigned char *o = NULL;
    size_t on = 0;
    CHECK(dcp2_encode(d, 100, &R, &o, &on) != 0 && o == NULL);
    /* another block size makes another stream: the 8,192 tokens per block are a parameter, not an accident */
    R = P; R.block = 4096;
    unsigned char *x = NULL, *y = NULL;
    size_t xn = 0, yn = 0;
    size_t n;
    unsigned char *t = make_input(0, &n);
    CHECK(dcp2_encode(t, n, &P, &x, &xn) == 0 && dcp2_encode(t, n, &R, &y, &yn) == 0);
    CHECK(xn != yn || memcmp(x, y, xn) != 0);
    CHECK(inflates_to(y, yn, t, n));
    free(x); free(y); free(t); free(d);
}

int main(void)
{
    case_kat();
    case_habits();
    return PTEST_DONE();
}
