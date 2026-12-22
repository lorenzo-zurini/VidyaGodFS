/* test_smallarc5c.c - the arc-small5-c listed-only plugin of src/plugins/smallarc.c: JAUDIOAA (JAudio .baa). A synthetic
 * archive of every part type (members at their ranges, sizes from the parts' own headers), what it must refuse (a part
 * whose target lacks its magic, a range past the end, an unknown part type, no end tag, no parts), damage. Then real
 * files given on the command line. */
#include "ppc.h"

static unsigned char D[200000];

static void wbe(ptest_buf *b, uint32_t v) { w8(b, v >> 24); w8(b, (v >> 16) & 255); w8(b, (v >> 8) & 255); w8(b, v & 255); }

/* bad: 1 the bank's magic "IBNX", 2 the sequences' end past the file, 3 an unknown part "bzz ", 4 no ">_AA", 5 no parts */
static ptest_buf make_baa(int bad)
{
    ptest_buf a = { 0 };
    wbytes(&a, "AA_<", 4);
    const uint32_t hdr = bad == 5 ? 8 : 4 + 12 + 12 + 16 + 12 + 12 + 8 + 4, bst = hdr, bstn = bst + 300, ws = bstn + 200,
                   bnk = ws + 1000, bsc = bnk + 500, rarc = bsc + 64, end = rarc + 96;
    if (bad != 5) {
        wbytes(&a, "bst ", 4); wbe(&a, bst); wbe(&a, bstn);
        wbytes(&a, "bstn", 4); wbe(&a, bstn); wbe(&a, ws);
        wbytes(&a, "ws  ", 4); wbe(&a, 0); wbe(&a, ws); wbe(&a, 0);
        wbytes(&a, bad == 3 ? "bzz " : "bnk ", 4); wbe(&a, 0); wbe(&a, bnk);
        wbytes(&a, "bsc ", 4); wbe(&a, bsc); wbe(&a, bad == 2 ? end + 50 : rarc);
        wbytes(&a, "bfca", 4); wbe(&a, rarc);
    }
    if (bad != 4) wbytes(&a, ">_AA", 4); else wbytes(&a, "\0\0\0\0", 4);
    if (bad == 5) return a;
    wbytes(&a, D, 300); wbytes(&a, D + 300, 200);
    wbytes(&a, "WSYS", 4); wbe(&a, 1000); wbytes(&a, D + 500, 992);
    wbytes(&a, bad == 1 ? "IBNX" : "IBNK", 4); wbe(&a, 480); wbytes(&a, D + 1500, 492);
    wbytes(&a, D + 2000, 64);
    wbytes(&a, "RARC", 4); wbe(&a, 90); wbytes(&a, D + 3000, 88);
    return a;
}

static int recog(ptest_buf *a) { ptest_mem m; vg_reader r = ptest_reader(&m, a->p, a->n); return P->recognise(&r); }

int main(int argc, char **argv)
{
    P = vg_plugin_find("JAUDIOAA", 1);
    CHECK(P && !P->decode);
    if (!P) return PTEST_DONE();
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)rnd();
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            listing l;
            char err[256] = "";
            int rc = a ? do_list(a, n, &l, err) : VG_ERR;
            uint64_t in = 0;
            if (rc == VG_OK) for (size_t k = 0; k < l.n; ++k) { in += l.m[k].size; fprintf(stderr, "    %s %llu\n", l.m[k].path, (unsigned long long)l.m[k].size); }
            fprintf(stderr, "  %s: %s, %llu of %zu bytes in members\n", argv[i], rc == VG_OK ? "listed" : err, (unsigned long long)in, n);
            CHECK(rc == VG_OK);
            if (rc == VG_OK) free_listing(&l);
            free(a);
        }
        return PTEST_DONE();
    }
    fprintf(stderr, "JAUDIOAA\n");
    ptest_buf a = make_baa(0);
    CHECK(recog(&a));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 6);
    const lmember *m = find_member(&l, "wave_system_0.wsys");
    CHECK(m && m->size == 1000 && memcmp(a.p + m->at, "WSYS", 4) == 0);
    m = find_member(&l, "bank_0_0.bnk");
    CHECK(m && m->size == 480 && memcmp(a.p + m->at, "IBNK", 4) == 0);
    m = find_member(&l, "sound_table.bst");
    CHECK(m && m->size == 300 && memcmp(a.p + m->at, D, 300) == 0);
    m = find_member(&l, "sequences.bsc");
    CHECK(m && m->size == 64 && memcmp(a.p + m->at, D + 2000, 64) == 0);
    m = find_member(&l, "fx.arc");
    CHECK(m && m->size == 90);
    free_listing(&l);
    int still = 0;
    for (int k = 0; k < 300; ++k) {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        if (k % 3 == 2) b.n = (size_t)(rnd() % b.n);
        else for (int j = 0; j < 3; ++j) b.p[rnd() % b.n] ^= (unsigned char)(1 + rnd() % 255);
        if (do_list(b.p, b.n, &l, err) == VG_OK) {
            ++still;
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].size == 0 || (l.m[i].at <= b.n && l.m[i].size <= b.n - l.m[i].at));
        }
        free_listing(&l);
        free(b.p);
    }
    fprintf(stderr, "  jaudioaa: %d of 300 damaged files still listed\n", still);
    free(a.p);
    for (int bad = 1; bad <= 5; ++bad) {
        ptest_buf b = make_baa(bad);
        CHECK(!recog(&b) && do_list(b.p, b.n, &l, err) == VG_ERR);
        if (recog(&b)) fprintf(stderr, "  bad %d recognised\n", bad);
        free_listing(&l);
        free(b.p);
    }
    return PTEST_DONE();
}
