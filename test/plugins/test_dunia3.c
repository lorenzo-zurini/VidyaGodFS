/* test_dunia3.c - DUNIA version 3 (src/plugins/dunia.c, arc-lzoexact): Far Cry 2 big files with every LZO1X file made
 * exactly by lzo1x_1 (LZO 1.08, lzo1x1.c) and no fallback. Synthetic pairs: stored files (decoded size 0 and equal),
 * lzo1x_1 files, an empty file, offsets in another order than the hashes: round-trip with no record byte for an LZO1X
 * file; version 2's inherited paths: Far Cry Instincts' DAT2 index (stored files); refused where version 2 falls back: a
 * stream another compressor made (LZO Professional's), a stream with a byte after its end; each version refuses the
 * other's record; damaged .dat files and records. Then real pairs on the command line (<x>.dat <x>.fat ...). */
#include "lzo1x1.h"
#include "lzopro.h"

#include "ppc.h"

static unsigned char TEXT[90000], RAND[5000];

typedef struct df { uint32_t hash; unsigned scheme; int us0; ptest_buf data; size_t us; } df;

static void make_pair(df *f, int nf, const int *order, ptest_buf *dat, ptest_buf *fat)
{
    uint64_t off[16];
    for (int k = 0; k < nf; ++k) { int i = order[k]; off[i] = dat->n; wbytes(dat, f[i].data.p, f[i].data.n); }
    w32(fat, 0x46415432u); w32(fat, 5); w32(fat, 0x301); w32(fat, (uint32_t)nf);
    for (int i = 0; i < nf; ++i) {
        uint32_t us = f[i].scheme ? (uint32_t)f[i].us : f[i].us0 ? 0 : (uint32_t)f[i].data.n;
        w32(fat, f[i].hash); w32(fat, us << 2 | f[i].scheme);
        w32(fat, (uint32_t)f[i].data.n | (uint32_t)(off[i] & 3) << 30); w32(fat, (uint32_t)(off[i] >> 2));
    }
    w32(fat, 0);
}

static void expect(const char *label, const ptest_buf *dat, const ptest_buf *fat, df *f, const unsigned char *const *want, int nf, const char *stats_want)
{
    SIDE = fat->p;
    SIDE_N = fat->n;
    listing l;
    char err[256];
    ptest_mem m;
    vg_reader r = ptest_reader(&m, dat->p, dat->n);
    CHECK(P->recognise(&r) == 0);   /* (never by its bytes alone: the converter offers it *.dat beside a .fat) */
    CHECK(do_list(dat->p, dat->n, &l, err) == VG_OK && l.order_ok && l.n == (size_t)nf);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip(label, dat->p, dat->n, &c, &rec, 80, stats));
    if (stats_want && !strstr(stats, stats_want)) { CHECK(0); fprintf(stderr, "  %s: %s (wanted %s)\n", label, stats, stats_want); }
    for (int i = 0; i < nf; ++i) {
        char nm[16];
        snprintf(nm, sizeof nm, "%08x", f[i].hash);
        check_member(&l, &c, nm, want[i], f[i].us);
    }
    fprintf(stderr, "  %s: %zu bytes, record %zu: %s\n", label, dat->n, rec.n, stats);
    free_listing(&l);
    free(c.p); free(rec.p);
}

static int refused(const ptest_buf *dat, const ptest_buf *fat)
{
    SIDE = fat->p;
    SIDE_N = fat->n;
    listing l;
    char err[256];
    ptest_buf c, rec;
    int no = do_list(dat->p, dat->n, &l, err) == VG_ERR && do_decode(dat->p, dat->n, &c, &rec, err) == VG_ERR;
    free_listing(&l);
    free(c.p); free(rec.p);
    return no;
}

/* listed, but its decode refused (version 3's gaps) */
static int decode_refused(const ptest_buf *dat, const ptest_buf *fat, char *err)
{
    SIDE = fat->p;
    SIDE_N = fat->n;
    ptest_buf c = { 0 }, rec = { 0 };
    int no = do_decode(dat->p, dat->n, &c, &rec, err) == VG_ERR;
    free(c.p); free(rec.p);
    return no;
}

static void make_dat2(df *f, int nf, const int *order, ptest_buf *dat, ptest_buf *fat)
{
    uint64_t off[16];
    for (int k = 0; k < nf; ++k) { int i = order[k]; off[i] = dat->n; wbytes(dat, f[i].data.p, f[i].data.n); }
    w32(fat, 0x32544144u); w32(fat, (uint32_t)nf);
    for (int i = 0; i < nf; ++i) { w32(fat, (uint32_t)off[i]); w32(fat, (uint32_t)f[i].data.n); w32(fat, f[i].hash); }
}

static void lzo(ptest_buf *o, const unsigned char *d, size_t n, int pro)
{
    unsigned char *s = malloc(LZO1X1_BOUND(n) + LZOPRO_BOUND(n));
    size_t m = pro ? lzopro_compress(d, n, 0, s, LZOPRO_BOUND(n)) : lzo1x1_compress(d, n, s, LZO1X1_BOUND(n));
    wbytes(o, s, m);
    free(s);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DUNIA", 3);
    const vg_plugin *P2 = vg_plugin_find("DUNIA", 2);
    CHECK(P != NULL && P2 != NULL);
    if (!P || !P2) return PTEST_DONE();
    if (argc > 2) { for (int i = 1; i + 1 < argc; i += 2) real_file(argv[i], argv[i + 1]); return PTEST_DONE(); }
    fprintf(stderr, "DUNIA 3\n");
    for (size_t i = 0; i < sizeof TEXT; ++i) TEXT[i] = (unsigned char)("<entity name=\"crate_01\" pos=\"12 0 4\"/>\r\n"[i % 41] ^ (rnd() % 23 == 0));
    for (size_t i = 0; i < sizeof RAND; ++i) RAND[i] = (unsigned char)rnd();
    df f[5] = { { 0x0107928Eu, 1, 0, { 0 }, 40000 }, { 0x30B6B3E4u, 0, 1, { 0 }, 3000 }, { 0x5A5A0001u, 0, 0, { 0 }, 0 },
                { 0x93054B0Cu, 0, 0, { 0 }, 5000 }, { 0xEC0A2110u, 1, 0, { 0 }, 30000 } };
    lzo(&f[0].data, TEXT, 40000, 0);
    wbytes(&f[1].data, TEXT + 100, 3000);
    wbytes(&f[3].data, RAND, 5000);
    lzo(&f[4].data, TEXT + 50000, 30000, 0);
    const unsigned char *want[5] = { TEXT, TEXT + 100, NULL, RAND, TEXT + 50000 };
    const int order[5] = { 4, 1, 2, 0, 3 };
    ptest_buf dat = { 0 }, fat = { 0 };
    make_pair(f, 5, order, &dat, &fat);
    expect("dunia 3", &dat, &fat, f, want, 5, "2 stored files, 2 LZO1X by lzo1x_1");
    /* sizes and kinds only: the record is small */
    {
        SIDE = fat.p; SIDE_N = fat.n;
        ptest_buf c = { 0 }, rec = { 0 };
        char err[256];
        CHECK(do_decode(dat.p, dat.n, &c, &rec, err) == VG_OK && rec.n < 200);
        /* each version refuses the other's record */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        ptest_mem sm;
        vg_reader sd = ptest_reader(&sm, fat.p, fat.n);
        CHECK(P2->encoded_size_sides(&cr, &rr, &sd, err, sizeof err) == UINT64_MAX);
        ptest_buf c2 = { 0 }, r2 = { 0 };
        const vg_plugin *keep = P; P = P2;
        CHECK(do_decode(dat.p, dat.n, &c2, &r2, err) == VG_OK);
        P = keep;
        ptest_mem cm2, rm2;
        vg_reader cr2 = ptest_reader(&cm2, c2.p, c2.n), rr2 = ptest_reader(&rm2, r2.p, r2.n);
        CHECK(P->encoder_open_sides(&cr2, &rr2, &sd, err, sizeof err) == NULL);
        /* record_kept (arc-lzo8): DUNIA/3 keeps nothing; version 2's record does not read as one */
        CHECK(P->record_kept && P->record_kept(&rr) == 0);
        CHECK(P->record_kept(&rr2) == UINT64_MAX);
        free(c.p); free(rec.p); free(c2.p); free(r2.p);
    }
    fuzz_archive("dunia 3", dat.p, dat.n, 100);
    fuzz_record("dunia 3", dat.p, dat.n, 100);
    free(dat.p); free(fat.p);
    /* refused where version 2 falls back: another compressor's stream; a byte after the stream's end */
    for (int bad = 0; bad < 2; ++bad) {
        ptest_buf g = { 0 };
        lzo(&g, TEXT + 7000, 20000, bad == 0);
        if (bad == 1) w8(&g, 0x5a);
        df h[2] = { { 0x11111111u, 1, 0, g, 20000 }, { 0x22222222u, 0, 0, { 0 }, 2000 } };
        wbytes(&h[1].data, RAND, 2000);
        const int o2[2] = { 0, 1 };
        ptest_buf d2 = { 0 }, f2 = { 0 };
        make_pair(h, 2, o2, &d2, &f2);
        char err[256];
        CHECK(decode_refused(&d2, &f2, err) && strstr(err, "does not make exactly"));
        const vg_plugin *keep = P; P = P2;
        CHECK(!decode_refused(&d2, &f2, err));
        P = keep;
        free(d2.p); free(f2.p); free(g.p); free(h[1].data.p);
    }
    /* version 2's DAT2 path, inherited */
    {
        df g[3] = { { 0x0107928Eu, 0, 0, { 0 }, 2000 }, { 0x93054B0Cu, 0, 0, { 0 }, 4000 }, { 0xEC0A2110u, 0, 0, { 0 }, 1500 } };
        wbytes(&g[0].data, TEXT, 2000); wbytes(&g[1].data, RAND, 4000); wbytes(&g[2].data, TEXT + 3000, 1500);
        const unsigned char *w2[3] = { TEXT, RAND, TEXT + 3000 };
        const int o3[3] = { 2, 0, 1 };
        ptest_buf d3 = { 0 }, f3 = { 0 };
        make_dat2(g, 3, o3, &d3, &f3);
        expect("dunia 3 DAT2", &d3, &f3, g, w2, 3, "3 stored files");
        free(d3.p); free(f3.p);
        for (int i = 0; i < 3; ++i) free(g[i].data.p);
    }
    for (int i = 0; i < 5; ++i) free(f[i].data.p);
    SIDE = NULL; SIDE_N = 0;
    return PTEST_DONE();
}
