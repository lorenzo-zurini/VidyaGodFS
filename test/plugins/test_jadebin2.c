/* test_jadebin2.c - JADEBIN version 2 (src/plugins/jadebin.c, arc-lzoexact): Beyond Good & Evil's compressed .bin with
 * every LZO1X chunk made exactly by lzo1x_1 (LZO 1.08, lzo1x1.c) and no fallback. Synthetic files: lzo1x_1 chunks and a
 * stored chunk (D = S, and D below S: version 1's stored path, inherited) round-trip with no record byte for an LZO
 * chunk; a file whose chunk another compressor made (LZO Professional's) is REFUSED (version 1 takes it); each version
 * refuses the other's record; damaged files and records. Then real files on the command line. */
#include "lzo1x1.h"
#include "lzopro.h"

#include "ppc.h"

static unsigned char D[1200000];

static void make(void)
{
    static const char *w[] = { "OBJ_Grp ", "\x00\x00\x80\x3f", "jade ", "\x26\x00\x16\xf2", "world.wol ", "\xff\xff\xff\xff" };
    static const size_t wn[] = { 8, 4, 5, 4, 10, 4 };
    size_t i = 0;
    while (i < sizeof D) {
        int k = (int)(rnd() % 8);
        if (k >= 6) { D[i++] = (unsigned char)rnd(); continue; }
        for (size_t j = 0; j < wn[k] && i < sizeof D; ++j) D[i++] = (unsigned char)w[k][j];
    }
}

/* chunks of sizes sz[] from D: kind 0 lzo1x_1, 1 stored (S = D), 2 stored with D = S - 5, 3 LZO Professional's stream;
 * then the 0 word and zeros to whole sectors (with the BigFile's size word) */
static ptest_buf jbin(const size_t *sz, const int *kind, int n)
{
    ptest_buf o = { 0 };
    unsigned char *s = malloc(LZO1X1_BOUND(600000) + LZOPRO_BOUND(600000));
    size_t at = 0;
    for (int i = 0; i < n; ++i) {
        if (kind[i] == 1 || kind[i] == 2) {
            w32(&o, (uint32_t)(kind[i] == 2 ? sz[i] - 5 : sz[i]));
            w32(&o, (uint32_t)sz[i]);
            wbytes(&o, D + at, sz[i]);
        } else {
            size_t m = kind[i] == 3 ? lzopro_compress(D + at, sz[i], 0, s, LZOPRO_BOUND(600000)) : lzo1x1_compress(D + at, sz[i], s, LZO1X1_BOUND(600000));
            w32(&o, (uint32_t)sz[i]);
            w32(&o, (uint32_t)m);
            wbytes(&o, s, m);
        }
        at += sz[i];
    }
    w32(&o, 0);
    while ((o.n + 4) % 2048) w8(&o, 0);
    free(s);
    return o;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("JADEBIN", 2);
    const vg_plugin *P1 = vg_plugin_find("JADEBIN", 1);
    CHECK(P != NULL && P1 != NULL);
    if (!P || !P1) return PTEST_DONE();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "JADEBIN 2\n");
    make();
    static const size_t sz[4] = { 512000, 95483, 300, 10912 };
    static const int kind[4] = { 0, 0, 1, 0 };
    ptest_buf a = jbin(sz, kind, 4);
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 1);
    ptest_buf c, rec;
    CHECK(round_trip("jadebin2", a.p, a.n, &c, &rec, 60, stats) && strstr(stats, "3 chunks by lzo1x_1, 1 stored"));
    fprintf(stderr, "  %s; record %zu of %zu\n", stats, rec.n, a.n);
    CHECK(rec.n < 200);   /* (sizes and kinds only: no stream bytes) */
    check_member(&l, &c, "data", D, 512000 + 95483 + 300 + 10912);
    free_listing(&l);
    /* each version refuses the other's record */
    {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P1->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        CHECK(P->record_kept && P->record_kept(&rr) == 0);   /* (record_kept, arc-lzo8: JADEBIN/2 keeps nothing) */
        ptest_buf c1 = { 0 }, r1 = { 0 };
        const vg_plugin *keep = P; P = P1;
        CHECK(do_decode(a.p, a.n, &c1, &r1, err) == VG_OK);
        P = keep;
        vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
        CHECK(P->encoded_size(&cr1, &rr1, err, sizeof err) == UINT64_MAX);
        CHECK(P->encoder_open(&cr1, &rr1, err, sizeof err) == NULL);
        CHECK(P->record_kept(&rr1) == UINT64_MAX);   /* (version 1's record does not read as JADEBIN/2) */
        free(c1.p); free(r1.p);
    }
    free(c.p); free(rec.p);
    fuzz_archive("jadebin2", a.p, a.n, 40);
    fuzz_record("jadebin2", a.p, a.n, 80);
    free(a.p);
    /* version 1's stored path, inherited: a stored chunk whose decoded size is below its stored size */
    {
        static const size_t s2[2] = { 7000, 4000 };
        static const int k2[2] = { 0, 2 };
        ptest_buf b = jbin(s2, k2, 2);
        CHECK(round_trip("jadebin2-stored", b.p, b.n, &c, &rec, 20, stats) && strstr(stats, "1 chunks by lzo1x_1, 1 stored"));
        CHECK(c.n == 11000 && memcmp(c.p, D, 11000) == 0);
        free(c.p); free(rec.p); free(b.p);
    }
    /* a chunk another compressor made: refused (a gap), where version 1 keeps it by its model */
    {
        static const size_t s3[3] = { 30000, 20000, 9000 };
        static const int k3[3] = { 0, 3, 0 };
        ptest_buf b = jbin(s3, k3, 3);
        CHECK(do_decode(b.p, b.n, &c, &rec, err) == VG_ERR && strstr(err, "does not make exactly"));
        free(c.p); free(rec.p);
        const vg_plugin *keep = P; P = P1;
        CHECK(do_decode(b.p, b.n, &c, &rec, err) == VG_OK);
        P = keep;
        free(c.p); free(rec.p); free(b.p);
    }
    return PTEST_DONE();
}
