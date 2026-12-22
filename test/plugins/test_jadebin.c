/* test_jadebin.c - the JADEBIN plugin (src/plugins/jadebin.c): Jade engine compressed .bin files. Synthetic files whose
 * LZO1X chunks are made by lzopro_compress (any LZO1X stream will do: the plugin keeps each one's model body or ops):
 * LZO chunks, a stored chunk (decoded size equal to and below its stored size), the 0 word and sector padding; the member
 * is the chunks' decoded bytes; refused: a non-zero padding byte, no 0 word, a decoded size the stream does not make, a
 * chunk past the end, no chunk, another kind of file; damaged files and records. Then real files on the command line. */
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

/* chunks of sizes sz[] from D (stored: kind 1 with S = D, kind 2 with D = S - 5), then the 0 word and zeros to a multiple
 * of 2048 (less 4: the BigFile's size word). bad: 1 a padding byte 1, 2 no 0 word (and no padding), 3 the first
 * chunk's D one more, 4 the last chunk's S past the end, 5 no chunk at all */
static ptest_buf jbin(const size_t *sz, const int *kind, int n, int bad)
{
    ptest_buf o = { 0 };
    unsigned char *s = malloc(LZOPRO_BOUND(600000));
    size_t at = 0;
    for (int i = 0; i < n && bad != 5; ++i) {
        if (kind[i]) {
            w32(&o, (uint32_t)(kind[i] == 2 ? sz[i] - 5 : sz[i]));
            w32(&o, (uint32_t)sz[i]);
            wbytes(&o, D + at, sz[i]);
        } else {
            size_t m = lzopro_compress(D + at, sz[i], 0, s, LZOPRO_BOUND(600000));
            w32(&o, (uint32_t)sz[i] + (bad == 3 && i == 0));
            w32(&o, (uint32_t)m + (bad == 4 && i == n - 1 ? 100u : 0u));
            wbytes(&o, s, m);
        }
        at += sz[i];
    }
    if (bad != 2) {
        w32(&o, 0);
        while ((o.n + 4) % 2048) w8(&o, 0);
    }
    if (bad == 1) o.p[o.n - 3] = 1;
    free(s);
    return o;
}

static int recognised(const ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    return P->recognise(&r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("JADEBIN", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "JADEBIN\n");
    make();
    static const size_t sz[4] = { 512000, 95483, 300, 10912 };
    static const int kind[4] = { 0, 0, 1, 0 };
    ptest_buf a = jbin(sz, kind, 4, 0);
    CHECK(recognised(&a));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 1);
    ptest_buf c, rec;
    CHECK(round_trip("jadebin", a.p, a.n, &c, &rec, 60, stats) && strstr(stats, "1 stored, 0 kept"));
    fprintf(stderr, "  %s; record %zu of %zu\n", stats, rec.n, a.n);
    check_member(&l, &c, "data", D, 512000 + 95483 + 300 + 10912);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("jadebin", a.p, a.n, 40);
    fuzz_record("jadebin", a.p, a.n, 80);
    free(a.p);
    /* a stored chunk whose decoded size is below its stored size (the record keeps it) */
    {
        static const size_t s2[2] = { 7000, 4000 };
        static const int k2[2] = { 0, 2 };
        ptest_buf b = jbin(s2, k2, 2, 0);
        CHECK(round_trip("jadebin-stored", b.p, b.n, &c, &rec, 20, stats) && strstr(stats, "1 stored"));
        CHECK(c.n == 11000 && memcmp(c.p, D, 11000) == 0);
        /* (arc-recognise) listed and decoded, but not recognised: every real stored chunk has S = D, and a "chunk" of 16
         * bytes stored in 270,324 then zeros is a Breath of Fire IV .DAT */
        CHECK(!recognised(&b));
        CHECK(do_list(b.p, b.n, &l, err) == VG_OK && l.n == 1); free_listing(&l);
        free(c.p); free(rec.p); free(b.p);
        static const size_t s3[2] = { 7000, 4000 };
        static const int k3[2] = { 0, 1 };
        b = jbin(s3, k3, 2, 0);
        CHECK(recognised(&b));
        free(b.p);
        ptest_buf f = { 0 };
        w32(&f, 16); w32(&f, 0x41FEC); w32(&f, 3); w32(&f, 2);   /* (8 + 0x41FEC + 8 + 4: whole sectors) */
        while (f.n < 8 + 0x41FEC) w8(&f, (unsigned char)rnd());
        for (int i = 0; i < 8; ++i) w8(&f, 0);
        CHECK((f.n + 4) % 2048 == 0 && !recognised(&f));
        free(f.p);
        /* Battlefield Vietnam's pathfinding maps: a 16-byte stored chunk, the 0 word, zeros to 4,104 bytes: not whole
         * sectors with the size word; the same padded to 4,092 bytes is a .bin */
        ptest_buf v = { 0 };
        w32(&v, 16); w32(&v, 16);
        for (int i = 0; i < 16; ++i) w8(&v, (unsigned char)(i * 7 + 1));
        while (v.n < 4104) w8(&v, 0);
        CHECK(!recognised(&v));
        v.n = 4092;
        CHECK(recognised(&v));
        free(v.p);
    }
    /* a tiny chunk (12 random bytes four times): a few ops, smaller than any model body: kept as ops */
    {
        unsigned char r[48];
        for (int i = 0; i < 12; ++i) r[i] = (unsigned char)rnd();
        for (int i = 12; i < 48; ++i) r[i] = r[i - 12];
        unsigned char st[128];
        size_t m = lzopro_compress(r, 48, 0, st, sizeof st);
        CHECK(m < 48);
        ptest_buf b = { 0 };
        w32(&b, 48); w32(&b, (uint32_t)m); wbytes(&b, st, m); w32(&b, 0);
        int ok = round_trip("jadebin-ops", b.p, b.n, &c, &rec, 10, stats);
        CHECK(ok && strstr(stats, "0 chunks by the model, 1 by their ops"));
        if (!strstr(stats, "1 by their ops")) fprintf(stderr, "  %s (stream %zu)\n", stats, m);
        free(c.p); free(rec.p); free(b.p);
    }
    /* refused */
    for (int bad = 1; bad <= 5; ++bad) {
        ptest_buf b = jbin(sz + 1, kind + 1, 3, bad);
        CHECK(!recognised(&b));
        CHECK(do_decode(b.p, b.n, &c, &rec, err) == VG_ERR);
        if (recognised(&b)) fprintf(stderr, "  bad %d recognised\n", bad);
        free(c.p); free(rec.p); free(b.p);
    }
    {
        ptest_buf b = { 0 };
        wbytes(&b, "RIFF\x24\x00\x00\x00WAVEfmt ", 16);
        w32(&b, 0); w32(&b, 0);
        CHECK(!recognised(&b));
        free(b.p);
    }
    return PTEST_DONE();
}
