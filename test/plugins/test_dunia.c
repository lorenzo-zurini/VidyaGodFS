/* test_dunia.c - the DUNIA plugin (src/plugins/dunia.c): Far Cry 2 big files, a .dat with its .fat as the side input.
 * Synthetic pairs: stored files (decoded size 0 and equal to the stored one), LZO1X files (made here by a greedy LZO1X
 * writer), an empty file, offsets in another order than the hashes, a stream with a byte after its end (kept); damaged
 * .dat files and records; refusals (another magic or version, a scheme of 2, overlapping files, files not ending at the
 * .dat's end, a file past it); then real pairs given on the command line (<x>.dat <x>.fat ...).
 * DUNIA 2: every case above again (Far Cry 2's FAT2 pairs list, decode and close as version 1's, with the very same
 * content and record), and Far Cry Instincts' "DAT2" index: four stored files (one empty: three stored segments) whose entries (offset, size,
 * hash) are in hash order, not the .dat's; refused by version 1; refused by version 2: a count that does not fill the
 * .fat, overlapping files, a file past the .dat, a byte after the last file; damaged .dat files and records. Real pairs
 * are run through version 2. */
#include "ppc.h"

static unsigned char TEXT[90000], RAND[5000];

typedef struct df { uint32_t hash; unsigned scheme; int us0; ptest_buf data; size_t us; } df;

/* the .dat (the files in `order`) and the .fat (the entries in hash order, as given) */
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

static void case_dunia(void)
{
    df f[5] = { { 0x0018FA3Cu, 1, 0, { 0 }, 40000 }, { 0x20C23D45u, 0, 1, { 0 }, 3000 }, { 0x50F54D66u, 0, 0, { 0 }, 700 },
                { 0x5FC31DD5u, 0, 1, { 0 }, 0 }, { 0xA3C947C6u, 1, 0, { 0 }, 9000 } };
    lzo1x(&f[0].data, TEXT, 40000);
    wbytes(&f[1].data, RAND, 3000);
    wbytes(&f[2].data, RAND + 3000, 700);
    lzo1x(&f[4].data, TEXT + 50000, 9000);
    const unsigned char *want[5] = { TEXT, RAND, RAND + 3000, NULL, TEXT + 50000 };
    const int order[5] = { 2, 0, 3, 4, 1 };
    ptest_buf dat = { 0 }, fat = { 0 };
    make_pair(f, 5, order, &dat, &fat);
    expect("dunia", &dat, &fat, f, want, 5, "2 stored files");
    fuzz_archive("dunia", dat.p, dat.n, 200);
    fuzz_record("dunia", dat.p, dat.n, 300);
    {
        ptest_buf x = { 0 };
        wbytes(&x, fat.p, fat.n);
        p32(x.p + 4, 9);                               /* (another version: Far Cry 3's) */
        CHECK(refused(&dat, &x));
        memcpy(x.p, fat.p, fat.n);
        p32(x.p + 16 + 4, g32(x.p + 16 + 4) | 2);      /* (scheme 3) */
        CHECK(refused(&dat, &x));
        memcpy(x.p, fat.p, fat.n);
        p32(x.p + 16 + 16 + 12, 0);                    /* (the second file at 0: over the first in the .dat) */
        CHECK(refused(&dat, &x));
        memcpy(x.p, fat.p, fat.n);
        p32(x.p + 16 + 32 + 8, 701);                   /* (a stored file a byte longer: past the next one) */
        CHECK(refused(&dat, &x));
        memcpy(x.p, fat.p, fat.n);
        p32(x.p + 16 + 32 + 4, 5 << 2);                /* (a stored file stating another decoded size) */
        CHECK(refused(&dat, &x));
        memcpy(x.p, fat.p, fat.n);
        p32(x.p + 12, 1);                              /* (one entry: the files end before the .dat's end) */
        CHECK(refused(&dat, &x));
        memcpy(x.p, fat.p, fat.n);
        p32(x.p + 12, 0x10000000u);                    /* (a count past the .fat) */
        CHECK(refused(&dat, &x));
        free(x.p);
        ptest_buf d2 = { 0 };
        wbytes(&d2, dat.p, dat.n); w8(&d2, 0);         /* (a byte after the last file) */
        CHECK(refused(&d2, &fat));
        free(d2.p);
    }
    free(dat.p); free(fat.p);
    /* a byte after an LZO1X stream's end: the file is kept whole */
    w8(&f[4].data, 0x5A);
    ptest_buf kd = { 0 }, kf = { 0 };
    make_pair(f, 5, order, &kd, &kf);
    expect("dunia kept", &kd, &kf, f, want, 5, "1 kept");
    free(kd.p); free(kf.p);
    for (int i = 0; i < 5; ++i) free(f[i].data.p);
    SIDE = NULL;
    SIDE_N = 0;
}

/* Far Cry Instincts: the .dat (the files in `order`) and its "DAT2" index (entries in the given (hash) order) */
static void make_dat2(df *f, int nf, const int *order, ptest_buf *dat, ptest_buf *fat)
{
    uint64_t off[16];
    for (int k = 0; k < nf; ++k) { int i = order[k]; off[i] = dat->n; wbytes(dat, f[i].data.p, f[i].data.n); }
    w32(fat, 0x32544144u); w32(fat, (uint32_t)nf);
    for (int i = 0; i < nf; ++i) { w32(fat, (uint32_t)off[i]); w32(fat, (uint32_t)f[i].data.n); w32(fat, f[i].hash); }
}

static void case_dat2(void)
{
    df f[4] = { { 0x0107928Eu, 0, 0, { 0 }, 2000 }, { 0x30B6B3E4u, 0, 0, { 0 }, 0 }, { 0x93054B0Cu, 0, 0, { 0 }, 4000 },
                { 0xEC0A2110u, 0, 0, { 0 }, 1500 } };
    wbytes(&f[0].data, TEXT, 2000);
    wbytes(&f[2].data, RAND, 4000);
    wbytes(&f[3].data, TEXT + 3000, 1500);
    const unsigned char *want[4] = { TEXT, NULL, RAND, TEXT + 3000 };
    const int order[4] = { 3, 1, 0, 2 };
    ptest_buf dat = { 0 }, fat = { 0 };
    make_dat2(f, 4, order, &dat, &fat);
    const vg_plugin *keep = P;
    P = vg_plugin_find("DUNIA", 1);
    CHECK(refused(&dat, &fat));   /* (version 1 reads only FAT2 version 5) */
    P = keep;
    expect("dunia 2 DAT2", &dat, &fat, f, want, 4, "3 stored files");   /* (the empty file has no bytes of the .dat) */
    fuzz_archive("dunia 2 DAT2", dat.p, dat.n, 200);
    fuzz_record("dunia 2 DAT2", dat.p, dat.n, 200);
    {
        ptest_buf x = { 0 };
        wbytes(&x, fat.p, fat.n);
        p32(x.p + 4, 5);                               /* (a count past the index) */
        CHECK(refused(&dat, &x));
        memcpy(x.p, fat.p, fat.n);
        p32(x.p + 4, 3);                               /* (a count short of the index) */
        CHECK(refused(&dat, &x));
        memcpy(x.p, fat.p, fat.n);
        p32(x.p + 8, 1600);                            /* (the first file over the second's bytes) */
        CHECK(refused(&dat, &x));
        memcpy(x.p, fat.p, fat.n);
        p32(x.p + 8 + 24 + 4, 4001);                   /* (the last file a byte past the .dat) */
        CHECK(refused(&dat, &x));
        free(x.p);
        ptest_buf d2 = { 0 };
        wbytes(&d2, dat.p, dat.n); w8(&d2, 0);         /* (a byte after the last file) */
        CHECK(refused(&d2, &fat));
        free(d2.p);
    }
    free(dat.p); free(fat.p);
    for (int i = 0; i < 4; ++i) free(f[i].data.p);
    SIDE = NULL;
    SIDE_N = 0;
}

/* version 2 decodes a FAT2 pair to version 1's very content and record */
static void case_same_as_v1(void)
{
    df f[2] = { { 0x11111111u, 1, 0, { 0 }, 30000 }, { 0x22222222u, 0, 0, { 0 }, 900 } };
    lzo1x(&f[0].data, TEXT + 100, 30000);
    wbytes(&f[1].data, RAND + 100, 900);
    const int order[2] = { 1, 0 };
    ptest_buf dat = { 0 }, fat = { 0 };
    make_pair(f, 2, order, &dat, &fat);
    SIDE = fat.p; SIDE_N = fat.n;
    ptest_buf c1, r1, c2, r2;
    char err[256];
    const vg_plugin *keep = P;
    P = vg_plugin_find("DUNIA", 1);
    CHECK(do_decode(dat.p, dat.n, &c1, &r1, err) == VG_OK);
    P = vg_plugin_find("DUNIA", 2);
    CHECK(do_decode(dat.p, dat.n, &c2, &r2, err) == VG_OK);
    CHECK(c1.n == c2.n && r1.n == r2.n && !memcmp(c1.p, c2.p, c1.n) && !memcmp(r1.p, r2.p, r1.n));
    P = keep;
    free(c1.p); free(r1.p); free(c2.p); free(r2.p); free(dat.p); free(fat.p);
    for (int i = 0; i < 2; ++i) free(f[i].data.p);
    SIDE = NULL; SIDE_N = 0;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DUNIA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 1 && P->list_sides && P->decode_sides && P->encoder_open_sides && !P->list && !P->decode);
    static const char *words[] = { "<package>", "TBX", "\nHSEM", "<object ", "worlds/", "fc2 ", "Data_Win32 ", "1.0 " };
    for (size_t i = 0; i < sizeof TEXT;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < sizeof TEXT; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < sizeof RAND; ++i) RAND[i] = (unsigned char)rnd();
    fprintf(stderr, "Far Cry 2 big files\n");
    case_dunia();
    P = vg_plugin_find("DUNIA", 2);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 1 && P->list_sides && P->decode_sides && P->encoder_open_sides && !P->list && !P->decode);
    fprintf(stderr, "DUNIA 2: Far Cry 2 big files again, then Far Cry Instincts' DAT2\n");
    case_dunia();
    case_same_as_v1();
    case_dat2();
    for (int i = 1; i + 1 < argc; i += 2) real_file(argv[i], argv[i + 1]);
    return PTEST_DONE();
}
