/* test_j2samp.c - the J2SAMP plugin (src/plugins/j2samp.c): Jazz Jackrabbit 2's sample lists.
 *
 * A sample list built here as JJ2's are (records of a length and a RIFF "AS  " chunk with a "SAMP" chunk): every sample
 * listed as a range; refused: a RIFF size that is not the record's less 12, a form other than "AS  ", records that do
 * not reach the end, an empty stream; random damage never crashes it.
 *
 *   vgfs_ptest_j2samp                the synthetic tests
 *   vgfs_ptest_j2samp FILE…          real sample lists: listed
 */
#include "pxseg.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

/* bad: 1 the second RIFF size one more, 2 the second form "AX  ", 3 a byte after the last record */
static ptest_buf make(int bad)
{
    ptest_buf b = { 0 };
    const uint32_t len[3] = { 1656, 1924, 400 };
    for (int k = 0; k < 3; ++k) {
        w32(&b, len[k]);
        ptest_buf_write(&b, "RIFF", 4);
        w32(&b, len[k] - 12 + (bad == 1 && k == 1));
        ptest_buf_write(&b, bad == 2 && k == 1 ? "AX  " : "AS  ", 4);
        ptest_buf_write(&b, "SAMP", 4);
        w32(&b, len[k] - 20);
        for (uint32_t i = 24; i < len[k]; ++i) w8(&b, (unsigned)(i * 5 + (uint32_t)k));
    }
    if (bad == 3) w8(&b, 0);
    return b;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("J2SAMP", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    listing l;
    char err[256];
    ptest_buf x = make(0);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 3);
    const lmember *a = find_member(&l, "0000.as"), *b = find_member(&l, "0001.as"), *c = find_member(&l, "0002.as");
    CHECK(a && a->at == 4 && a->size == 1652 && !memcmp(x.p + a->at, "RIFF", 4));
    CHECK(b && b->at == 1656 + 4 && b->size == 1920);
    CHECK(c && c->at + c->size == x.n);
    free_listing(&l);
    xfuzz(x.p, x.n, NULL, 300);
    rr.size = 0;
    CHECK(!P->recognise(&rr));
    free(x.p);
    for (int bad = 1; bad <= 3; ++bad) {
        x = make(bad);
        rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR);
        free_listing(&l); free(x.p);
    }
    return PTEST_DONE();
}
