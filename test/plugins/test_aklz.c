/* test_aklz.c - the AKLZ plugin (src/plugins/aklz.c) and LZSS.C's own streams (lzsst.h: lzsst_ok_abs). Codec: round
 * trips of several kinds of data with the ring filled with zeros and with spaces (matches reaching into the fill), the
 * encoder's decisions pinned by known answers (recorded once it made Skies of Arcadia Legends' AKLZ files bit for bit),
 * streams cut short refused. Plugin: a file made by the encoder (made again, no record bytes), a stream no LZSS.C makes
 * (a literal where a match was: kept), an empty file, a stream that does not reach its size (refused), damaged files
 * and records; then real files given on the command line. */
#include "lzsst.h"

#include "ppc.h"

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

#define KA_N1 21055
#define KA_H1 0xde6415a581da8bf9ull
#define KA_N2 6412
#define KA_H2 0x88491161bebc83b4ull

static unsigned char D[200000];

static void make(void)
{
    static const char *w[] = { "Vyse ", "Aika ", "Fina ", "\x83\x4b\x83\x8b", "\0\0\0\0", "Delphinus ", "  ", "\xff\xff" };
    size_t i = 0;
    while (i < sizeof D) { int k = (int)(rnd() % 8); size_t L = k == 4 ? 4 : k == 7 ? 2 : k == 3 ? 4 : strlen(w[k]); for (size_t j = 0; j < L && i < sizeof D; ++j) D[i++] = (unsigned char)w[k][j]; if (rnd() % 9 == 0 && i < sizeof D) D[i++] = (unsigned char)rnd(); }
}

static ptest_buf aklz(const unsigned char *d, size_t n)
{
    ptest_buf o = { 0 };
    static const unsigned char M[12] = { 'A', 'K', 'L', 'Z', '~', '?', 'Q', 'd', '=', 0xCC, 0xCC, 0xCD };
    wbytes(&o, M, 12);
    w8(&o, (unsigned)(n >> 24)); w8(&o, (unsigned)(n >> 16) & 255); w8(&o, (unsigned)(n >> 8) & 255); w8(&o, (unsigned)n & 255);
    lzsst *w = lzsst_new();
    unsigned char *s = malloc(n + n / 8 + 64);
    size_t m = lzsst_ok_abs(w, d, n, 0, s, n + n / 8 + 64);
    wbytes(&o, s, m);
    free(s);
    lzsst_free(w);
    return o;
}

static void case_codec(void)
{
    lzsst *w = lzsst_new();
    unsigned char *s = malloc(300000), *o = malloc(200001);
    static const size_t sizes[] = { 1, 2, 3, 17, 18, 19, 4078, 4096, 5000, 200000 };
    int bad = 0;
    for (int fill = 0; fill < 2; ++fill)
        for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; ++k) {
            size_t n = sizes[k];
            const unsigned char *d = D + (k * 31) % 1000;
            if (n > sizeof D - 1000) d = D;
            size_t m = lzsst_ok_abs(w, d, n, fill ? ' ' : 0, s, 300000);
            o[n] = 0x5A;
            if (lzsst_ok_abs_decode(s, m, fill ? ' ' : 0, o, n) != m || memcmp(o, d, n) || o[n] != 0x5A) { ++bad; fprintf(stderr, "  fill %d size %zu\n", fill, n); }
        }
    CHECK(bad == 0);
    /* matches into the fill: a run of the fill byte at the start */
    unsigned char z[300];
    memset(z, 0, sizeof z);
    size_t m = lzsst_ok_abs(w, z, sizeof z, 0, s, 300000);
    CHECK(m < 60 && lzsst_ok_abs_decode(s, m, 0, o, sizeof z) == m && memcmp(o, z, sizeof z) == 0);
    /* known answers */
    size_t m1 = lzsst_ok_abs(w, D, 100000, 0, s, 300000);
    uint64_t h1 = fnv(s, m1);
    size_t m2 = lzsst_ok_abs(w, D + 5, 30000, ' ', s, 300000);
    uint64_t h2 = fnv(s, m2);
    CHECK(m1 == KA_N1 && h1 == KA_H1 && m2 == KA_N2 && h2 == KA_H2);
    if (m1 != KA_N1 || h1 != KA_H1 || m2 != KA_N2 || h2 != KA_H2) fprintf(stderr, "  %zu 0x%016llxull %zu 0x%016llxull\n", m1, (unsigned long long)h1, m2, (unsigned long long)h2);
    /* cut short */
    m = lzsst_ok_abs(w, D, 5000, 0, s, 300000);
    CHECK(lzsst_ok_abs_decode(s, m / 2, 0, o, 5000) == SIZE_MAX);
    free(s); free(o);
    lzsst_free(w);
}

static void case_plugin(void)
{
    ptest_buf a = aklz(D, 70000);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 1);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("aklz", a.p, a.n, &c, &rec, 60, stats) && strstr(stats, "made again"));
    check_member(&l, &c, "data", D, 70000);
    CHECK(rec.n < 200);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("aklz", a.p, a.n, 120);
    fuzz_record("aklz", a.p, a.n, 200);
    /* a match turned into three literals (the same bytes, a stream LZSS.C does not make): kept */
    {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, 16);
        /* "ABCABCABC": literals A B C, then a match of 6 at ring place 0xFEE; written by hand both ways */
        static const unsigned char lit[] = { 0xFF, 'A', 'B', 'C', 'A', 'B', 'C', 'A', 'B', 0x01, 'C' };
        wbytes(&b, lit, sizeof lit);
        b.p[12] = 0; b.p[13] = 0; b.p[14] = 0; b.p[15] = 9;
        CHECK(round_trip("aklz-kept", b.p, b.n, &c, &rec, 20, stats) && strstr(stats, "kept"));
        CHECK(c.n == 9 && memcmp(c.p, "ABCABCABC", 9) == 0);
        free(c.p); free(rec.p);
        /* a size the stream does not reach: refused */
        b.p[15] = 40;
        CHECK(do_decode(b.p, b.n, &c, &rec, err) == VG_ERR && strstr(err, "does not decode"));
        free(c.p); free(rec.p);
        b.p[3] = 'X';
        vg_reader rb = ptest_reader(&m, b.p, b.n);
        CHECK(!P->recognise(&rb));
        free(b.p);
    }
    free(a.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("AKLZ", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    make();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "AKLZ\n");
    case_codec();
    case_plugin();
    return PTEST_DONE();
}
