/* test_cpacnt.c - the CPACNT plugin (src/plugins/cpacnt.c): Ubisoft CPA's .cnt archives. An archive made here (masked
 * names, folders and a file with none, masked files of every size mod 4 (the last bytes left as they are), a key of 0,
 * two files sharing one range) lists every file at its unmasked bytes and is made again bit for bit; an archive with
 * plain names; damaged archives and records; then real archives given on the command line. */
#include "ppc.h"

typedef struct cf { int dir; const char *name; const unsigned char *d; size_t n; uint32_t key; int share; } cf;

static ptest_buf make_cnt(const char **dirs, int nd, const cf *f, int nf, int masked, unsigned char mkey)
{
    ptest_buf h = { 0 }, data = { 0 }, a = { 0 };
    w32(&h, (uint32_t)nd); w32(&h, (uint32_t)nf); w8(&h, (unsigned)masked); w8(&h, 1); w8(&h, mkey);
    for (int i = 0; i < nd; ++i) { w32(&h, (uint32_t)strlen(dirs[i])); for (const char *q = dirs[i]; *q; ++q) w8(&h, (unsigned char)*q ^ (masked ? mkey : 0)); }
    w8(&h, 63);
    size_t dirsize = h.n;
    for (int i = 0; i < nf; ++i) dirsize += 8 + strlen(f[i].name) + 16;
    uint32_t off[16];
    for (int i = 0; i < nf; ++i) {
        if (f[i].share) { off[i] = off[i - 1]; continue; }
        off[i] = (uint32_t)(dirsize + data.n);
        size_t m = f[i].n - f[i].n % 4;
        for (size_t k = 0; k < f[i].n; ++k) w8(&data, k < m ? f[i].d[k] ^ (unsigned char)(f[i].key >> (8 * (k % 4))) : f[i].d[k]);
    }
    for (int i = 0; i < nf; ++i) {
        w32(&h, (uint32_t)f[i].dir); w32(&h, (uint32_t)strlen(f[i].name));
        for (const char *q = f[i].name; *q; ++q) w8(&h, (unsigned char)*q ^ (masked ? mkey : 0));
        w32(&h, f[i].key); w32(&h, 0xC0FFEEu + (uint32_t)i); w32(&h, off[i]); w32(&h, (uint32_t)f[i].n);
    }
    wbytes(&a, h.p, h.n); wbytes(&a, data.p, data.n);
    free(h.p); free(data.p);
    return a;
}

static unsigned char D[50000];

static void case_made(int masked)
{
    const char *dirs[] = { "Menu\\Special", "Level" };
    cf f[] = {
        { 1, "Bar.gf", D, 5001, 0x84u, 0 },
        { 1, "BigBoss.gf", D + 100, 4002, 0x8D9A1766u, 0 },
        { 1, "Copy.gf", D + 100, 4002, 0x8D9A1766u, 1 },
        { 0, "Carota.gf", D + 7, 3003, 0x00617961u, 0 },
        { 0, "Plain.gf", D + 9, 3000, 0, 0 },
        { -1, "root.gf", D + 11, 4, 0x12345678u, 0 },
    };
    ptest_buf a = make_cnt(dirs, 2, f, 6, masked, 0x9A);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("cnt", a.p, a.n, &c, &rec, 60, stats));
    CHECK(strstr(stats, "4 files unmasked, 1 stored") != NULL);
    check_member(&l, &c, "Level/Bar.gf", D, 5001);
    check_member(&l, &c, "Level/BigBoss.gf", D + 100, 4002);
    check_member(&l, &c, "Level/Copy.gf", D + 100, 4002);
    check_member(&l, &c, "Menu/Special/Carota.gf", D + 7, 3003);
    check_member(&l, &c, "Menu/Special/Plain.gf", D + 9, 3000);
    check_member(&l, &c, "root.gf", D + 11, 4);
    CHECK(rec.n < 600);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("cnt", a.p, a.n, 150);
    fuzz_record("cnt", a.p, a.n, 200);
    /* not tiling the archive (a byte more at the end): not recognised; a folder index past the folders: refused */
    ptest_buf b = { 0 };
    wbytes(&b, a.p, a.n); w8(&b, 0);
    ptest_mem mb;
    vg_reader rb = ptest_reader(&mb, b.p, b.n);
    CHECK(!P->recognise(&rb));
    free(b.p);
    size_t first = 11 + 4 + 12 + 4 + 5 + 1;   /* the first file's folder */
    p32(a.p + first, 7);
    CHECK(!P->recognise(&r) && do_list(a.p, a.n, &l, err) == VG_ERR);
    free_listing(&l);
    free(a.p);
}

/* (arc-recmem, 12-23) recognise walks the directory in a window and decides itself while the files are in archive order;
 * out of order it goes on to the full reading. Both ways, and the refusals the walk decides. */
static int recog(const ptest_buf *a) { ptest_mem m; vg_reader r = ptest_reader(&m, a->p, a->n); return P->recognise(&r); }

static void case_walk(void)
{
    const char *dirs[] = { "Level" };
    cf f[] = {
        { 0, "A.gf", D, 2001, 0x11223344u, 0 },
        { 0, "B.gf", D + 50, 3002, 0x55667788u, 0 },
        { 0, "B2.gf", D + 50, 3002, 0x55667788u, 1 },
        { -1, "C.gf", D + 90, 1003, 0, 0 },
    };
    ptest_buf a = make_cnt(dirs, 1, f, 4, 1, 0x5A);
    CHECK(recog(&a));
    const size_t e0 = 11 + 4 + 5 + 1, esz[4] = { 8 + 4 + 16, 8 + 4 + 16, 8 + 5 + 16, 8 + 4 + 16 };
    size_t at[4];
    at[0] = e0;
    for (int i = 1; i < 4; ++i) at[i] = at[i - 1] + esz[i - 1];
    const size_t dend = at[3] + esz[3];
    /* the directory's entries in another order (C first, then B2, A, B): the files out of archive order, still tiling */
    {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, e0);
        const int order[4] = { 3, 2, 0, 1 };
        for (int k = 0; k < 4; ++k) wbytes(&b, a.p + at[order[k]], esz[order[k]]);
        wbytes(&b, a.p + dend, a.n - dend);
        CHECK(b.n == a.n && recog(&b));
        listing l;
        char err[256];
        CHECK(do_list(b.p, b.n, &l, err) == VG_OK && l.n == 5);   /* (four files and a folder) */
        free_listing(&l);
        /* and out of order with a gap: one data byte more for C (its size), so the pieces no longer tile */
        p32(b.p + e0 + 8 + 4 + 12, 1004);
        CHECK(!recog(&b));
        free(b.p);
    }
    /* in order: a gap between A and B (B and B2 one byte later, C's size one less) */
    {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        for (int i = 1; i <= 2; ++i) p32(b.p + at[i] + esz[i] - 8, (uint32_t)(dend + 2001 + 1));
        p32(b.p + at[3] + esz[3] - 8, (uint32_t)(dend + 2001 + 3002 + 1));
        p32(b.p + at[3] + esz[3] - 4, 1002);
        CHECK(!recog(&b));
        free(b.p);
    }
    /* in order: B overlapping A by a byte */
    {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        for (int i = 1; i <= 2; ++i) p32(b.p + at[i] + esz[i] - 8, (uint32_t)(dend + 2000));
        CHECK(!recog(&b));
        free(b.p);
    }
    /* in order: B2 sharing B's bytes with another key */
    {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        p32(b.p + at[2] + esz[2] - 16, 0x55667789u);
        CHECK(!recog(&b));
        free(b.p);
    }
    /* the first file not at the directory's end (a byte of the directory taken for data), and no files of any size */
    {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        p32(b.p + at[0] + esz[0] - 8, (uint32_t)(dend - 1));
        p32(b.p + at[0] + esz[0] - 4, 2002);
        CHECK(!recog(&b));
        free(b.p);
    }
    /* a count of 4 Mi files in a few KiB: refused, nothing allocated for them (test_recmem checks the heap) */
    {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        p32(b.p + 4, 1u << 22);
        CHECK(!recog(&b));
        free(b.p);
    }
    free(a.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CPACNT", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(i % 7 ? rnd() : 0x35);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "CPA cnt archives\n");
    case_made(1);
    case_made(0);
    case_walk();
    return PTEST_DONE();
}
