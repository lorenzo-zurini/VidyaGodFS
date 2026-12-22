/* test_nrv.c - the NRV codec module (nrv.h): streams of every kind and word size made here (pnrv.h, a greedy encoder of
 * our own) decode to their bytes and are made again bit for bit from their ops; short repeats, long runs, the last offset
 * again, offsets past each kind's far bound; a stream cut short, a damaged END, ops that do not fit, the wrong decoded
 * bytes: refused, never a crash. */
#include "pnrv.h"

static void one(int kind, int word, const unsigned char *d, size_t n, const char *label)
{
    ptest_buf s;
    pnrv_encode(&s, kind, word, d, n, 0x2000);
    unsigned char *out = malloc(n + 16), *ops = malloc(s.n), *back = malloc(s.n);
    size_t on = 0, used = 0, opsn = 0;
    int ok = nrv_decode(kind, word, s.p, s.n, out, n + 16, &on, &used, ops, &opsn) == 0 && on == n && used == s.n && memcmp(out, d, n) == 0;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  %s: does not decode (%zu of %zu, used %zu of %zu)\n", label, on, n, used, s.n);
    CHECK(nrv_rebuild(kind, word, ops, opsn, d, n, back, s.n) == 0 && memcmp(back, s.p, s.n) == 0);
    /* the ops are the stream less its literals */
    CHECK(opsn < s.n);
    /* refusals: a stream cut short, too little room, ops short by a byte, other bytes, another length */
    CHECK(nrv_decode(kind, word, s.p, s.n - 1, out, n + 16, &on, &used, NULL, NULL) != 0);
    if (n > 1) CHECK(nrv_decode(kind, word, s.p, s.n, out, n - 1, &on, &used, NULL, NULL) != 0);
    CHECK(nrv_rebuild(kind, word, ops, opsn - 1, d, n, back, s.n) != 0);
    CHECK(nrv_rebuild(kind, word, ops, opsn + 1, d, n, back, s.n) != 0);   /* (an op left over) */
    CHECK(nrv_rebuild(kind, word, ops, opsn, d, n, back, s.n + 1) != 0);
    if (n > 8) {
        unsigned char *d2 = malloc(n);
        memcpy(d2, d, n);
        d2[n - 1] ^= 1;
        /* other decoded bytes: another stream (a literal changed), or refused (a match's bytes are not the copy) */
        if (nrv_rebuild(kind, word, ops, opsn, d2, n, back, s.n) == 0) CHECK(memcmp(back, s.p, s.n) != 0);
        free(d2);
    }
    /* random damage never crashes */
    for (int r = 0; r < 200; ++r) {
        unsigned char *x = malloc(s.n);
        memcpy(x, s.p, s.n);
        x[ps_rnd() % s.n] ^= (unsigned char)(1u << (ps_rnd() % 8));
        (void)nrv_decode(kind, word, x, s.n, out, n + 16, &on, &used, NULL, NULL);
        (void)nrv_rebuild(kind, word, x, s.n, d, n, back, s.n);
        free(x);
    }
    free(out); free(ops); free(back); free(s.p);
}

int main(void)
{
    size_t n = 30000;
    unsigned char *d = malloc(n);
    for (size_t i = 0; i < n; ++i) {
        if (i < 6000) d[i] = (unsigned char)("the quick brown fox "[i % 20] ^ (i % 131 == 0));
        else if (i < 9000) d[i] = 0;                                     /* a long run */
        else if (i < 20000) d[i] = (unsigned char)(ps_rnd() & 0x0f);     /* short repeats, offsets everywhere */
        else if (i < 21000) d[i] = (unsigned char)ps_rnd();               /* (random: the copies below have one source) */
        else if (i < 21100) d[i] = d[i - 0xD00];                         /* offsets exactly at the far bounds */
        else if (i < 21200) d[i] = (unsigned char)ps_rnd();
        else if (i < 21300) d[i] = d[i - 0x500];
        else if (i < 21400) d[i] = (unsigned char)ps_rnd();
        else d[i] = d[i - 4000 + (i % 7)];                               /* offsets past 0x500 and 0xD00 */
    }
    static const int K[3] = { NRV_2B, NRV_2D, NRV_2E }, W[3] = { 32, 8, 16 };
    for (int k = 0; k < 3; ++k)
        for (int w = 0; w < 3; ++w) {
            char label[64];
            snprintf(label, sizeof label, "kind %d word %d", k, W[w]);
            one(K[k], W[w], d, n, label);
            one(K[k], W[w], d, 1, label);
        }
    CHECK(nrv_decode(3, 32, d, 10, d, 10, &n, &n, NULL, NULL) != 0);
    CHECK(nrv_decode(NRV_2B, 24, d, 10, d, 10, &n, &n, NULL, NULL) != 0);
    free(d);
    return PTEST_DONE();
}
