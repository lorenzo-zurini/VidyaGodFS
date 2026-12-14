/* test_lzmaenc19.c - the LZMA SDK 19.00's encoder (lzmaenc19.c), held to the bytes the SDK itself made.
 *
 * KNOWN ANSWERS: the lengths and CRC-32s below are of the property bytes and stream LzmaEncode of the LZMA SDK 19.00
 * (C/LzmaEnc.c and C/LzFind.c, built apart with _7ZIP_ST: they are not in the repository) made from the inputs
 * k19_make() makes (text, noise, a mix of literals and copies at the distances the parsers compare, a short text below
 * the dictionary's size so that the hash is sized for the input, runs, an empty input), at ten settings: Unity 2019.4's
 * (d 512 KiB, lc 3 lp 0 pb 2, fb 64, BT4, an end mark), fb 32 and 273, a 5,000,000-byte dictionary (written as 5 MiB,
 * where the SDK 9.20 writes 6 MiB), BT2 and BT3, HC4 in normal and fast mode, BT4 in fast mode, and lc 8 pb 4 with a
 * 4 KiB dictionary and fb 5. Each is made again exactly by lzma19_encode and by lzma19_next a piece at a time, and
 * decoded back by our decoder (lzmadec.h). A copy of the encoder taken after its first piece makes the same rest; the
 * SDK 9.20's encoder does not make these streams (a different encoder is being held); settings the SDK refuses are
 * refused, and an input that does not read is an error, never a crash. */
#include "ptest.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "lzmaenc19.h"

#include <stdint.h>
#include <zlib.h>

static uint32_t k19_rng;
static uint32_t k19_rnd(void) { k19_rng = k19_rng * 1664525u + 1013904223u; return k19_rng >> 8; }
enum { K19_INPUTS = 6 };
static const size_t K19_N[K19_INPUTS] = { 1500000, 300000, 2000000, 20000, 302400, 0 };
static void k19_make(int k, unsigned char *d)
{
    static const char *const W[] = { "kerbal ", "space ", "program ", "serenity ", "\n", "0123 ", "robotics ", "hinge " };
    const size_t n = K19_N[k];
    size_t i = 0;
    k19_rng = 1000u + (uint32_t)k;
    switch (k) {
    case 0: case 3:
        k19_rng = 1000u;
        while (i < n) { const char *w = W[k19_rnd() % 8]; for (size_t j = 0; w[j] && i < n; ++j) d[i++] = (unsigned char)w[j]; }
        break;
    case 1:
        for (; i < n; ++i) d[i] = (unsigned char)(k19_rnd() >> 8);
        break;
    case 2:
        while (i < n) {
            const unsigned c = k19_rnd() % 10;
            if (c < 3) { for (unsigned l = 1 + k19_rnd() % 40; l-- && i < n;) d[i++] = (unsigned char)(k19_rnd() >> 8); }
            else if (c < 6 && i > 70000) {
                static const size_t D[] = { 1, 4, 513, 32769, 65536 };
                const unsigned pick = k19_rnd() % 6;
                const size_t dist = pick < 5 ? D[pick] : 1 + k19_rnd() % (i - 1), l = 2 + k19_rnd() % 299;
                for (size_t j = 0; j < l && i < n; ++j, ++i) d[i] = d[i - dist];
            } else { const char *w = W[k19_rnd() % 8]; for (unsigned r = 1 + k19_rnd() % 5; r--;) for (size_t j = 0; w[j] && i < n; ++j) d[i++] = (unsigned char)w[j]; }
        }
        break;
    case 4:
        for (; i < 100000; ++i) d[i] = 0;
        for (; i < 100000 + 102400; ++i) d[i] = (unsigned char)(i - 100000);
        for (; i < n; ++i) d[i] = (unsigned char)("ab"[i & 1]);
        break;
    default: break;
    }
}

typedef struct { uint32_t dict; int lc, lp, pb, fb, em, algo, bt, hb; } k19_set;
static const k19_set SETS[] = {
    { 524288, 3, 0, 2, 64, 1, 1, 1, 4 }, { 65536, 3, 0, 2, 32, 0, 1, 1, 4 }, { 16777216, 3, 0, 2, 273, 1, 1, 1, 4 },
    { 5000000, 0, 2, 0, 128, 0, 1, 1, 4 }, { 65536, 4, 0, 2, 64, 0, 1, 1, 2 }, { 65536, 3, 0, 2, 64, 1, 1, 1, 3 },
    { 65536, 3, 1, 1, 64, 0, 1, 0, 4 }, { 65536, 3, 0, 2, 32, 0, 0, 0, 4 }, { 1048576, 3, 0, 2, 16, 1, 0, 1, 4 },
    { 4096, 8, 0, 4, 5, 0, 1, 1, 4 },
};
typedef struct { int input, set; size_t len; uint32_t crc; } k19_kat;
static const k19_kat KATS[] = {
    { 2, 0, 309988, 0x9F0D0DA5u },
    { 2, 1, 351910, 0x971FFA5Bu },
    { 2, 2, 284041, 0x2C447545u },
    { 2, 3, 286420, 0x625AADC1u },
    { 2, 4, 346167, 0x3A1A3AFEu },
    { 2, 5, 346155, 0x76072398u },
    { 2, 6, 355177, 0xD2E5F361u },
    { 2, 7, 360492, 0xD7C5860Bu },
    { 2, 8, 315769, 0x2DC6EA61u },
    { 2, 9, 511695, 0x2E77A1F2u },
    { 3, 0, 1557, 0xAF700DACu },
    { 3, 1, 1588, 0x19B51B9Bu },
    { 3, 2, 1557, 0x28618AA2u },
    { 3, 3, 1542, 0x10B87B50u },
    { 3, 4, 1552, 0xBC277E98u },
    { 3, 5, 1557, 0xF3288B3Cu },
    { 3, 6, 1656, 0x1FAE6768u },
    { 3, 7, 2153, 0x4B482634u },
    { 3, 8, 1686, 0xCA28735Eu },
    { 3, 9, 3626, 0x8C53EF5Fu },
    { 5, 0, 15, 0xE44F352Eu },
    { 5, 1, 10, 0x09176E3Au },
    { 5, 2, 15, 0x23CD9C10u },
    { 5, 3, 10, 0xE304D014u },
    { 5, 4, 10, 0xE220D539u },
    { 5, 5, 15, 0x79E60FBFu },
    { 5, 6, 10, 0xD11BCA30u },
    { 5, 7, 10, 0x09176E3Au },
    { 5, 8, 15, 0xEE5BAE2Cu },
    { 5, 9, 10, 0x0BFB32EAu },
    { 0, 0, 1800, 0xD3313440u },
    { 0, 1, 1831, 0x67F482E3u },
    { 0, 7, 2403, 0xBDF509E1u },
    { 1, 0, 304100, 0x61F70382u },
    { 1, 1, 304094, 0x1EE8C7C8u },
    { 1, 7, 304140, 0x296364FFu },
    { 4, 0, 367, 0xA2C5E182u },
    { 4, 1, 361, 0xB119A368u },
    { 4, 7, 361, 0xB119A368u },
};

static unsigned char *IN[K19_INPUTS];

typedef struct { const unsigned char *p; size_t n; size_t fail_at; } src;
static size_t src_read(void *a, uint64_t o, uint8_t *b, size_t n)
{
    const src *s = a;
    if (o >= s->n || o >= s->fail_at) return 0;
    if (n > s->n - o) n = (size_t)(s->n - o);
    memcpy(b, s->p + o, n);
    return n;
}

static void test_known_answers(void)
{
    for (size_t i = 0; i < sizeof KATS / sizeof KATS[0]; ++i) {
        const k19_kat *k = &KATS[i];
        const k19_set *t = &SETS[k->set];
        const size_t n = K19_N[k->input], cap = n * 2 + 65536;
        unsigned char *c = malloc(cap + 5), *o = malloc(n + 1);
        size_t len = cap;
        CHECK(lzma19_encode(IN[k->input], n, t->dict, t->lc, t->lp, t->pb, t->fb, t->algo, t->bt, t->hb, 0, t->em, c, c + 5, &len) == 0);
        const uint32_t crc = (uint32_t)crc32(0, c, (uInt)(len + 5));
        CHECK(len + 5 == k->len && crc == k->crc);
        if (len + 5 != k->len || crc != k->crc) fprintf(stderr, "  input %d set %d: %zu bytes %08X, want %zu %08X\n", k->input, k->set, len + 5, crc, k->len, k->crc);
        /* a piece at a time: the same bytes */
        src s = { IN[k->input], n, SIZE_MAX };
        lzma19 *e = lzma19_new(t->dict, t->lc, t->lp, t->pb, t->fb, t->algo, t->bt, t->hb, 0, t->em, src_read, &s, n);
        CHECK(e != NULL);
        if (e) {
            unsigned char pr[5];
            lzma19_props(e, pr);
            ptest_buf b = { 0 };
            ptest_buf_write(&b, pr, 5);
            int end = 0, bad = 0;
            while (!end) { const uint8_t *q; size_t m; if (lzma19_next(e, &q, &m, &end)) { bad = 1; break; } ptest_buf_write(&b, q, m); }
            CHECK(!bad && b.n == len + 5 && memcmp(b.p, c, b.n) == 0 && lzma19_out(e) + 5 == b.n);
            free(b.p);
            lzma19_free(e);
        }
        /* decoded back */
        size_t ol = 0, used = 0;
        int st = 0;
        CHECK(lzma1_decode_mem(c, c + 5, len, o, n, LZ1_EXACT, &ol, &used, &st) == 0 && ol == n && used == len && (n == 0 || !memcmp(o, IN[k->input], n)) &&
              st == (t->em ? LZ1_STATUS_MARK : LZ1_STATUS_NOMARK));
        free(c); free(o);
    }
}

static void test_clone_and_refusals(void)
{
    /* a copy after the first piece (of the 2 MB mix, Unity's setting) makes the same rest; so does a copy of the copy */
    const k19_set *t = &SETS[0];
    src s = { IN[2], K19_N[2], SIZE_MAX };
    lzma19 *e = lzma19_new(t->dict, t->lc, t->lp, t->pb, t->fb, t->algo, t->bt, t->hb, 0, t->em, src_read, &s, s.n);
    ptest_buf a = { 0 }, b = { 0 }, c = { 0 };
    lzma19 *copy = NULL, *copy2 = NULL;
    int end = 0, pieces = 0;
    size_t at1 = 0, at2 = 0;
    while (e && !end) {
        const uint8_t *q; size_t m;
        if (lzma19_next(e, &q, &m, &end)) break;
        ptest_buf_write(&a, q, m);
        if (++pieces == 1) { copy = lzma19_clone(e); at1 = a.n; CHECK(copy != NULL && lzma19_memory(copy) > t->dict); }
        if (pieces == 5) { at2 = a.n; }
    }
    CHECK(end && pieces > 5);
    ptest_buf_write(&b, a.p, at1);
    for (end = 0, pieces = 1; copy && !end;) {
        const uint8_t *q; size_t m;
        if (lzma19_next(copy, &q, &m, &end)) break;
        ptest_buf_write(&b, q, m);
        if (++pieces == 5) { copy2 = lzma19_clone(copy); CHECK(b.n == at2); }
    }
    CHECK(b.n == a.n && memcmp(a.p, b.p, a.n) == 0);
    ptest_buf_write(&c, a.p, at2);
    for (end = 0; copy2 && !end;) { const uint8_t *q; size_t m; if (lzma19_next(copy2, &q, &m, &end)) break; ptest_buf_write(&c, q, m); }
    CHECK(c.n == a.n && memcmp(a.p, c.p, a.n) == 0);
    /* once ended, it stays ended */
    { const uint8_t *q; size_t m; CHECK(e && lzma19_next(e, &q, &m, &end) == 0 && end && m == 0); }
    lzma19_free(e); lzma19_free(copy); lzma19_free(copy2);
    free(a.p); free(b.p); free(c.p);
    /* the SDK 9.20's encoder at the same setting makes another stream (the two encoders are not the same) */
    {
        const size_t n = K19_N[2], cap = n * 2 + 65536;
        unsigned char *x = malloc(cap + 5), *y = malloc(cap + 5);
        size_t lx = cap, ly = cap;
        CHECK(lzma19_encode(IN[2], n, t->dict, 3, 0, 2, 64, 1, 1, 4, 0, 1, x, x + 5, &lx) == 0);
        CHECK(lzma_sdk920_encode(IN[2], n, t->dict, 3, 0, 2, 64, 1, 1, 4, 1, y, y + 5, &ly) == 0);
        CHECK(!(lx == ly && memcmp(x, y, lx + 5) == 0));
        free(x); free(y);
    }
    /* settings the SDK refuses, and ones lzma19_new does */
    CHECK(lzma19_new(1u << 16, 9, 0, 2, 64, 1, 1, 4, 0, 0, src_read, &s, s.n) == NULL);
    CHECK(lzma19_new(1u << 16, 3, 5, 2, 64, 1, 1, 4, 0, 0, src_read, &s, s.n) == NULL);
    CHECK(lzma19_new(1u << 16, 3, 0, 5, 64, 1, 1, 4, 0, 0, src_read, &s, s.n) == NULL);
    CHECK(lzma19_new(0xFFFFFFF0u, 3, 0, 2, 64, 1, 1, 4, 0, 0, src_read, &s, s.n) == NULL);
    CHECK(lzma19_new(1u << 16, 3, 0, 2, 64, 2, 1, 4, 0, 0, src_read, &s, s.n) == NULL);
    CHECK(lzma19_new(1u << 16, 3, 0, 2, 64, 1, 1, 5, 0, 0, src_read, &s, s.n) == NULL);
    CHECK(lzma19_new(1u << 16, 3, 0, 2, 64, 1, 1, 4, 0, 0, NULL, &s, s.n) == NULL);
    /* an input shorter than it says: an error, not a crash */
    src sh = { IN[0], K19_N[0], 300000 };
    e = lzma19_new(1u << 16, 3, 0, 2, 64, 1, 1, 4, 0, 0, src_read, &sh, K19_N[0]);
    int r = 0;
    end = 0;
    for (int guard = 0; e && !end && r == 0 && guard < 1000; ++guard) { const uint8_t *q; size_t m; r = lzma19_next(e, &q, &m, &end); }
    CHECK(e && r != 0);
    lzma19_free(e);
    /* no room: lzma19_encode refuses */
    unsigned char small[64], pr[5];
    size_t ln = sizeof small;
    CHECK(lzma19_encode(IN[1], K19_N[1], 1u << 16, 3, 0, 2, 64, 1, 1, 4, 0, 0, pr, small, &ln) != 0);
}

int main(void)
{
    for (int k = 0; k < K19_INPUTS; ++k) { IN[k] = malloc(K19_N[k] + 1); k19_make(k, IN[k]); }
    fprintf(stderr, "known answers\n");
    test_known_answers();
    fprintf(stderr, "copies, refusals\n");
    test_clone_and_refusals();
    for (int k = 0; k < K19_INPUTS; ++k) free(IN[k]);
    return PTEST_DONE();
}
