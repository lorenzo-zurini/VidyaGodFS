/* test_icodf.c - the ICODF plugin (src/plugins/zwrap.c): ICO's DATA.DF. Synthetic archives: .DF files as raw deflate
 * streams (zlib's, made again exactly), stored files, names with old bytes after their NUL, non-zero padding; the
 * members are the decoded and stored bytes; refused: two files overlapping, a name with no NUL, a file inside the table,
 * more than 2,048 bytes after the last file, a count of 0; damaged archives and records. Real files on the command line
 * are read whole (small ones only; the 867 MB original is checked by a separate in-place run). */
#include <zlib.h>

#include "ppc.h"

static unsigned char D[400000];

static size_t raw_deflate(const unsigned char *in, size_t n, unsigned char *out, size_t cap, int level)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    z.next_in = (unsigned char *)in; z.avail_in = (uInt)n; z.next_out = out; z.avail_out = (uInt)cap;
    deflate(&z, Z_FINISH);
    size_t m = z.total_out;
    deflateEnd(&z);
    return m;
}

/* files: kind 0 deflated, 1 stored. bad: 1 overlap, 2 a name with no NUL, 3 a file inside the table, 4 3,000 bytes
 * after the last file, 5 a count of 0 */
static ptest_buf make_df(int bad)
{
    static const char *names[4] = { "COMMON.DF", "00.int", "MOTION2.DF", "data_EG01.jim" };
    static const size_t from[4] = { 0, 100000, 150000, 300000 }, len[4] = { 90000, 33000, 120000, 5000 };
    static const int kind[4] = { 0, 1, 0, 1 };
    unsigned char *s = malloc(200000), *body[4];
    size_t bn[4];
    for (int i = 0; i < 4; ++i) {
        body[i] = malloc(200000);
        if (kind[i] == 0) bn[i] = raw_deflate(D + from[i], len[i], body[i], 200000, i == 0 ? 9 : 6);
        else { memcpy(body[i], D + from[i], len[i]); bn[i] = len[i]; }
    }
    ptest_buf a = { 0 };
    w32(&a, bad == 5 ? 0u : 4u);
    uint32_t off[4], at = 8192;
    for (int i = 0; i < 4; ++i) { off[i] = at; at = (uint32_t)((at + bn[i] + 2047) & ~2047u); }
    if (bad == 1) off[2] = off[1] + 10;
    if (bad == 3) off[3] = 20;          /* the small last file inside the table, overlapping no other file */
    for (int i = 0; i < 4; ++i) {
        unsigned char nm[32];
        memset(nm, 0x7f, sizeof nm);                      /* old bytes after the NUL */
        memcpy(nm, names[i], strlen(names[i]) + (bad == 2 && i == 3 ? 0 : 1));
        if (bad == 2 && i == 3) memset(nm + strlen(names[i]), 'x', 32 - strlen(names[i]));
        wbytes(&a, nm, 32); w32(&a, off[i]); w32(&a, (uint32_t)bn[i]);
    }
    for (int i = 0; i < 4; ++i) {
        while (a.n < off[i]) w8(&a, (unsigned char)(a.n * 7));   /* padding with old bytes */
        if (bad == 1 && i == 2) a.n = off[2];
        if (bad == 3 && i == 3) continue;
        wbytes(&a, body[i], bn[i]);
    }
    if (bad == 4) for (int i = 0; i < 3000; ++i) w8(&a, 0);
    for (int i = 0; i < 4; ++i) free(body[i]);
    free(s);
    return a;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ICODF", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(i % 97 < 40 ? (uint64_t)(unsigned char)"jail boy queen yorda shadows castle "[i % 36] : rnd());
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "ICODF\n");
    ptest_buf a = make_df(0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 4);
    ptest_buf c, rec;
    CHECK(round_trip("icodf", a.p, a.n, &c, &rec, 60, stats) && strstr(stats, "2 stored, 2 deflated made again, 0 kept"));
    fprintf(stderr, "  %s; record %zu of %zu\n", stats, rec.n, a.n);
    check_member(&l, &c, "COMMON.DF", D, 90000);
    check_member(&l, &c, "MOTION2.DF", D + 150000, 120000);
    check_member(&l, &c, "00.int", D + 100000, 33000);
    check_member(&l, &c, "data_EG01.jim", D + 300000, 5000);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("icodf", a.p, a.n, 40);
    fuzz_record("icodf", a.p, a.n, 80);
    free(a.p);
    for (int bad = 1; bad <= 5; ++bad) {
        ptest_buf b = make_df(bad);
        vg_reader rb = ptest_reader(&m, b.p, b.n);
        CHECK(!P->recognise(&rb) && do_list(b.p, b.n, &l, err) == VG_ERR);
        if (P->recognise(&rb)) fprintf(stderr, "  bad %d recognised\n", bad);
        free(b.p);
    }
    return PTEST_DONE();
}
