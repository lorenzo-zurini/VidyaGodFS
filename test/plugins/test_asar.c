/* test_asar.c - the ASAR plugin (src/plugins/asar.c): Electron .asar archives, listed. A synthetic archive (folders, an
 * empty folder, escaped names, an unpacked file and a link that are no members, a numeric offset, skipped keys with
 * arrays and nested objects), what it must refuse (each header word wrong, a file past the end, a bad escape, an offset
 * with a leading zero, bytes after the JSON, a root that is a file), damage. Then real files given on the command line. */
#include "ppc.h"

static unsigned char D[100000];

static const char *JSON_OK =
    "{\"files\":{\"dist\":{\"files\":{\"assets\":{\"files\":{\"icon.png\":{\"size\":600,\"offset\":\"0\","
    "\"integrity\":{\"algorithm\":\"SHA256\",\"hash\":\"ab\",\"blockSize\":4194304,\"blocks\":[\"ab\",\"cd\"]}}}},"
    "\"main.js\":{\"size\":1000,\"offset\":\"600\",\"executable\":true},"
    "\"caf\\u00e9 \\ud83d\\ude00.txt\":{\"size\":7,\"offset\":1600},"
    "\"native.node\":{\"size\":5000,\"unpacked\":true},"
    "\"empty\":{\"files\":{}},"
    "\"ln\":{\"link\":\"dist/main.js\"},"
    "\"zero\":{\"size\":0,\"offset\":\"1607\"}}},"
    "\"package.json\" : { \"size\" : 393 , \"offset\" : \"1607\" , \"x\": [1, -2.5e3, null, false, {\"a\": \"\\\"\"}] }}}";

/* bad: 1 the first word 5, 2 the payload size one less, 3 the string length 4 less (4 or more bytes of padding), 4 a file 1
 * byte past the end, 5 a bad escape, 6 an offset "0600", 7 a byte after the JSON, 8 a root that is a file, 9 a file
 * with no size */
static ptest_buf make_asar(int bad)
{
    char js[2048];
    snprintf(js, sizeof js, "%s", JSON_OK);
    if (bad == 4) { char *p = strstr(js, "\"size\" : 393"); memcpy(p, "\"size\" : 394", 12); }
    if (bad == 5) { char *p = strstr(js, "\\u00e9"); p[1] = 'x'; }
    if (bad == 6) { char *p = strstr(js, "\"600\""); memmove(p + 2, p + 1, strlen(p + 1) + 1); p[1] = '0'; }
    if (bad == 7) strcat(js, "x");
    if (bad == 8) snprintf(js, sizeof js, "{\"size\":10,\"offset\":\"0\"}");
    if (bad == 9) { char *p = strstr(js, "\"size\":1000,"); memset(p, ' ', 12); }
    const uint32_t l = (uint32_t)strlen(js), pl = 4 + (l + 3) / 4 * 4, s = pl + 4;
    ptest_buf a = { 0 };
    w32(&a, bad == 1 ? 5u : 4u);
    w32(&a, s);
    w32(&a, bad == 2 ? pl - 1 : pl);
    w32(&a, bad == 3 ? l - 4 : l);
    wbytes(&a, js, l);
    while (a.n % 4) w8(&a, 0);
    wbytes(&a, D, 2000);
    return a;
}

static int recog(ptest_buf *a) { ptest_mem m; vg_reader r = ptest_reader(&m, a->p, a->n); return P->recognise(&r); }

int main(int argc, char **argv)
{
    P = vg_plugin_find("ASAR", 1);
    CHECK(P && !P->decode && !P->nsides);
    if (!P) return PTEST_DONE();
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)rnd();
    if (argc > 1) {
        uint64_t files = 0, dirs = 0, in = 0, all = 0;
        int listed = 0;
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            listing l;
            char err[256] = "";
            int rc = a ? do_list(a, n, &l, err) : VG_ERR;
            CHECK(rc == VG_OK && l.order_ok && l.parents_ok);
            if (rc == VG_OK) {
                ++listed;
                for (size_t k = 0; k < l.n; ++k) {
                    if (l.m[k].kind == VG_FILE) { ++files; in += l.m[k].size; CHECK(l.m[k].at + l.m[k].size <= n); }
                    else ++dirs;
                }
                free_listing(&l);
            } else fprintf(stderr, "  %s: %s\n", argv[i], err);
            all += n;
            free(a);
        }
        fprintf(stderr, "  %d of %d listed, %llu files, %llu folders, %llu of %llu bytes in members\n", listed, argc - 1,
                (unsigned long long)files, (unsigned long long)dirs, (unsigned long long)in, (unsigned long long)all);
        return PTEST_DONE();
    }
    fprintf(stderr, "ASAR\n");
    ptest_buf a = make_asar(0);
    CHECK(recog(&a));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    const uint64_t base = a.n - 2000;
    const lmember *m = find_member(&l, "dist/assets/icon.png");
    CHECK(m && m->kind == VG_FILE && m->where == VG_IN_CONTAINER && m->size == 600 && m->at == base);
    m = find_member(&l, "dist/main.js");
    CHECK(m && m->size == 1000 && m->at == base + 600 && memcmp(a.p + m->at, D + 600, 1000) == 0);
    m = find_member(&l, "dist/caf\xc3\xa9 \xf0\x9f\x98\x80.txt");
    CHECK(m && m->size == 7 && m->at == base + 1600);
    m = find_member(&l, "package.json");
    CHECK(m && m->size == 393 && m->at + 393 == a.n);
    m = find_member(&l, "dist/zero");
    CHECK(m && m->kind == VG_FILE && m->size == 0);
    m = find_member(&l, "dist/empty");
    CHECK(m && m->kind == VG_DIR);
    CHECK(find_member(&l, "dist/assets") && find_member(&l, "dist"));
    CHECK(!find_member(&l, "dist/native.node") && !find_member(&l, "dist/ln"));
    CHECK(l.n == 8);
    free_listing(&l);
    int still = 0;
    for (int k = 0; k < 600; ++k) {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        if (k % 3 == 2) b.n = (size_t)(rnd() % b.n);
        else for (int j = 0; j < 2; ++j) b.p[rnd() % (base + 8)] ^= (unsigned char)(1 + rnd() % 255);
        if (do_list(b.p, b.n, &l, err) == VG_OK) {
            ++still;
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].size == 0 || (l.m[i].at <= b.n && l.m[i].size <= b.n - l.m[i].at));
        }
        free_listing(&l);
        free(b.p);
    }
    fprintf(stderr, "  asar: %d of 600 damaged files still listed\n", still);
    free(a.p);
    for (int bad = 1; bad <= 9; ++bad) {
        ptest_buf b = make_asar(bad);
        CHECK(!recog(&b) && do_list(b.p, b.n, &l, err) == VG_ERR);
        if (recog(&b)) fprintf(stderr, "  bad %d recognised\n", bad);
        free_listing(&l);
        free(b.p);
    }
    /* a deep tree: nesting past the limit is refused, not a crash */
    {
        ptest_buf j = { 0 };
        for (int i = 0; i < 3000; ++i) wbytes(&j, "{\"files\":{\"d\":", 14);
        wbytes(&j, "{\"files\":{}}", 12);
        for (int i = 0; i < 3000; ++i) wbytes(&j, "}}", 2);
        ptest_buf b = { 0 };
        const uint32_t pl = 4 + ((uint32_t)j.n + 3) / 4 * 4;
        w32(&b, 4); w32(&b, pl + 4); w32(&b, pl); w32(&b, (uint32_t)j.n);
        wbytes(&b, j.p, j.n);
        while (b.n % 4) w8(&b, 0);
        CHECK(!recog(&b));
        free(j.p);
        free(b.p);
    }
    return PTEST_DONE();
}
