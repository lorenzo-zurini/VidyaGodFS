/* test_bnupatch.c - the BNUPATCH plugin (src/plugins/bnupatch.c): Blizzard BNUpdate whole-file entries. A synthetic entry
 * (a 24-byte header, then a file) made again bit for bit with the file as its one member "data"; an empty file; the diff
 * kinds (0, 2, 4), a wrong header size, a wrong version, a nonzero checksum and a new size that is not the bytes after
 * the header all refused; damaged entries and records; then real entries given on the command line. */
#include "ppc.h"

extern const vg_plugin vg_plugin_bnupatch;

static ptest_buf entry(unsigned kind, uint32_t crc, uint32_t old, const unsigned char *d, size_t n, long size_delta)
{
    ptest_buf b = { 0 };
    w16(&b, 24); w8(&b, 4); w8(&b, kind);
    w32(&b, crc); w32(&b, old); w32(&b, (uint32_t)((long)n + size_delta));
    w32(&b, 0x444CE574u); w32(&b, 0x01C5B3E6u);   /* a FILETIME (2005) */
    if (n) wbytes(&b, d, n);
    return b;
}

static int recog(const ptest_buf *b)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, b->p, b->n);
    return P->recognise(&r);
}

int main(int argc, char **argv)
{
    P = &vg_plugin_bnupatch;
    unsigned char *d = malloc(70000);
    memcpy(d, "HM3W\0\0\0\0", 8);
    for (size_t i = 8; i < 70000; ++i) d[i] = (unsigned char)rnd();

    /* a whole file */
    ptest_buf e = entry(1, 0, 0, d, 70000, 0), c, r;
    CHECK(recog(&e));
    CHECK(round_trip("whole file", e.p, e.n, &c, &r, 60, NULL));
    listing l;
    char err[256] = "";
    CHECK(do_list(e.p, e.n, &l, err) == VG_OK);
    CHECK(l.n == 1 && l.order_ok);
    check_member(&l, &c, "data", d, 70000);
    CHECK(c.n == 70000);
    CHECK(r.n < 24 + 200);   /* the header and segrec's table and trailer: no file bytes */
    free_listing(&l);
    free(c.p); free(r.p);
    fuzz_archive("whole file", e.p, e.n, 300);
    fuzz_record("whole file", e.p, e.n, 300);

    /* an empty file */
    ptest_buf z = entry(1, 0, 0, d, 0, 0);
    CHECK(recog(&z));
    CHECK(round_trip("empty file", z.p, z.n, &c, &r, 4, NULL));
    CHECK(do_list(z.p, z.n, &l, err) == VG_OK && l.n == 1 && l.m[0].size == 0);
    free_listing(&l);
    free(c.p); free(r.p);

    /* not this plugin's: the diff kinds and broken headers */
    ptest_buf no[10] = { entry(0, 0x9FD95720u, 306945, d, 500, 0), entry(2, 0x98B9E1E7u, 812, d, 500, 0), entry(4, 0xDA6C5B31u, 57945, d, 500, 0),
                         entry(1, 7, 0, d, 500, 0), entry(1, 0, 0, d, 500, 1), entry(1, 0, 0, d, 500, -1), entry(1, 0, 0, d, 500, 0),
                         entry(0, 0, 0, d, 500, 0), entry(2, 0, 0, d, 500, 0), entry(4, 0, 0, d, 500, 0) };   /* (diffs with zero fields) */
    no[6].p[0] = 0x1C;   /* a header size other than 24 */
    int none = 1;
    for (int i = 0; i < 10; ++i) {
        if (recog(&no[i])) { none = 0; fprintf(stderr, "  case %d recognised\n", i); }
        if (do_decode(no[i].p, no[i].n, &c, &r, err) == VG_OK) { none = 0; fprintf(stderr, "  case %d decoded\n", i); }
        free(c.p); free(r.p);
        if (do_list(no[i].p, no[i].n, &l, err) == VG_OK) none = 0;
        free_listing(&l);
    }
    CHECK(none);
    ptest_buf v = entry(1, 0, 0, d, 500, 0);
    v.p[2] = 3;   /* another version */
    CHECK(!recog(&v));
    CHECK(do_decode(e.p, 23, &c, &r, err) != VG_OK);   /* cut inside the header */
    free(c.p); free(r.p);

    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    for (int i = 0; i < 10; ++i) free(no[i].p);
    free(v.p); free(e.p); free(z.p); free(d);
    return PTEST_DONE();
}
