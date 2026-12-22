/* test_smallarc5d.c - the arc-small5-d listed-only plugin of src/plugins/smallarc.c: ICODFIN (ICO's inner .DF archives).
 * A synthetic archive (paths with folders, a path met three times, an empty file), what it must refuse (the 0xDD bytes
 * wrong, a name with no NUL, an empty name, sizes past the end, a byte after the last file, a count of 0), damage. Then
 * real files given on the command line. */
#include "ppc.h"

static unsigned char D[200000];

/* bad: 1 a 0xDC among the eight bytes, 2 a name with no NUL, 3 an empty name, 4 the last size one more, 5 a byte after
 * the files, 6 a count of 0 */
static ptest_buf make_dfin(int bad)
{
    static const char *names[5] = { "sound/ICO_SE/com_amb.bd", "icon/boy_blk.ico", "icon/boy_blk.ico", "icon/boy_blk.ico", "icon/icon.sys" };
    static const uint32_t sz[5] = { 3000, 960, 960, 0, 976 };
    ptest_buf a = { 0 };
    w32(&a, bad == 6 ? 0u : 5u);
    w32(&a, 16 + 548 * 5);
    for (int i = 0; i < 8; ++i) w8(&a, bad == 1 && i == 3 ? 0xDC : 0xDD);
    for (int i = 0; i < 5; ++i) {
        unsigned char nm[532];
        memset(nm, 0xFF, sizeof nm);
        memcpy(nm, names[i], strlen(names[i]) + 1);
        if (bad == 2 && i == 4) memset(nm, 'x', sizeof nm);
        if (bad == 3 && i == 1) nm[0] = 0;
        w32(&a, (uint32_t)i + 1); w32(&a, 94); w32(&a, 0); w32(&a, sz[i] + (bad == 4 && i == 4));
        wbytes(&a, nm, sizeof nm);
    }
    uint32_t from = 0;
    for (int i = 0; i < 5; ++i) { wbytes(&a, D + from, sz[i]); from += sz[i]; }
    if (bad == 5) w8(&a, 0);
    return a;
}

static int recog(ptest_buf *a) { ptest_mem m; vg_reader r = ptest_reader(&m, a->p, a->n); return P->recognise(&r); }

int main(int argc, char **argv)
{
    P = vg_plugin_find("ICODFIN", 1);
    CHECK(P && !P->decode);
    if (!P) return PTEST_DONE();
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)rnd();
    if (argc > 1) {
        uint64_t files = 0, in = 0, all = 0;
        int listed = 0;
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            listing l;
            char err[256] = "";
            int rc = a ? do_list(a, n, &l, err) : VG_ERR;
            CHECK(rc == VG_OK);
            if (rc == VG_OK) {
                ++listed;
                for (size_t k = 0; k < l.n; ++k) if (l.m[k].kind == VG_FILE) { ++files; in += l.m[k].size; }
                free_listing(&l);
            } else fprintf(stderr, "  %s: %s\n", argv[i], err);
            all += n;
            free(a);
        }
        fprintf(stderr, "  %d of %d listed, %llu files, %llu of %llu bytes in members\n", listed, argc - 1,
                (unsigned long long)files, (unsigned long long)in, (unsigned long long)all);
        return PTEST_DONE();
    }
    fprintf(stderr, "ICODFIN\n");
    ptest_buf a = make_dfin(0);
    CHECK(recog(&a));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    const lmember *m = find_member(&l, "sound/ICO_SE/com_amb.bd");
    CHECK(m && m->size == 3000 && m->at == 16 + 548 * 5 && memcmp(a.p + m->at, D, 3000) == 0);
    m = find_member(&l, "icon/boy_blk.ico~2");
    CHECK(m && m->size == 960 && memcmp(a.p + m->at, D + 3960, 960) == 0);
    m = find_member(&l, "icon/boy_blk.ico~3");
    CHECK(m && m->size == 0);
    m = find_member(&l, "icon/icon.sys");
    CHECK(m && m->size == 976 && m->at + 976 == a.n);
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
    fprintf(stderr, "  icodfin: %d of 300 damaged files still listed\n", still);
    free(a.p);
    for (int bad = 1; bad <= 6; ++bad) {
        ptest_buf b = make_dfin(bad);
        CHECK(!recog(&b) && do_list(b.p, b.n, &l, err) == VG_ERR);
        if (recog(&b)) fprintf(stderr, "  bad %d recognised\n", bad);
        free_listing(&l);
        free(b.p);
    }
    return PTEST_DONE();
}
