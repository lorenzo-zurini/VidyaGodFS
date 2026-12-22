/* test_szdd.c - the SZDD and ISBOOT plugins (src/plugins/szdd.c). SZDD: files whose streams COMPRESS.EXE's parse makes
 * (made again with no record bytes), one another encoder wrote (made again from its fixes), bytes after the stream, an
 * empty file, a size the stream does not reach, the wrong method, damaged files and records. ISBOOT: a setup.boot of
 * three entries listed as its SZDD files, then refusals (a size off by one, a non-digit size, no SZDD after the strings,
 * a byte past the end) and damaged files. With file arguments: each real file is made again (SZDD) or listed (ISBOOT,
 * when its name ends in .boot) and its SZDD members made again. */
#include "mslz.h"

#include "pcodec.h"
#include "ppc.h"

static const unsigned char M8[8] = { 'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33 };

/* an SZDD file of d[0, n): the predictor's stream, or (stream given) that one */
static ptest_buf szdd(const unsigned char *d, size_t n, const unsigned char *stream, size_t sn, char missing)
{
    ptest_buf o = { 0 };
    wbytes(&o, M8, 8);
    w8(&o, 'A');
    w8(&o, (unsigned char)missing);
    w32(&o, (uint32_t)n);
    if (stream) { wbytes(&o, stream, sn); return o; }
    mslz *w = mslz_new();
    unsigned char *s = malloc(n + n / 8 + 64);
    size_t m = mslz_encode(w, MSLZ_SZDD, d, n, NULL, 0, s, n + n / 8 + 64);
    wbytes(&o, s, m);
    free(s);
    mslz_free(w);
    return o;
}

static void case_szdd(void)
{
    static unsigned char D[150000];
    pc_data(4, D, sizeof D);
    char err[256], stats[256];
    ptest_buf a = szdd(D, sizeof D, NULL, 0, 'L'), c, rec;
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 1);
    CHECK(round_trip("szdd", a.p, a.n, &c, &rec, 60, stats) && strcmp(stats, "szdd: made again") == 0);
    check_member(&l, &c, "data", D, sizeof D);
    CHECK(rec.n < 120);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("szdd", a.p, a.n, 90);
    fuzz_record("szdd", a.p, a.n, 200);

    /* another encoder's stream (all literals for the first 3000 bytes' first match, then greedy-nearest): fixes */
    {
        unsigned char s[40000];
        size_t k = 0, o = 0;
        pc_data(1, D, 20000);
        /* literals only: flag bytes of 0xFF */
        while (k < 20000) { s[o++] = 0xFF; for (int b = 0; b < 8 && k < 20000; ++b) s[o++] = D[k++]; }
        ptest_buf b = szdd(D, 20000, s, o, 'X');
        CHECK(round_trip("szdd-literals", b.p, b.n, &c, &rec, 30, stats) && strcmp(stats, "szdd: made again with fixes") == 0 && rec.n < 1500);
        CHECK(c.n == 20000 && memcmp(c.p, D, 20000) == 0);
        fprintf(stderr, "  literal-only stream of %zu bytes: record %zu\n", o, rec.n);
        free(c.p); free(rec.p);
        /* bytes after the stream: kept */
        w8(&b, 0x1A); w8(&b, 0); w8(&b, 0x55);
        CHECK(round_trip("szdd-tail", b.p, b.n, &c, &rec, 30, stats));
        free(c.p); free(rec.p);
        /* a size the stream does not reach: refused */
        p32(b.p + 10, 20000 + 4000);
        CHECK(do_decode(b.p, b.n, &c, &rec, err) == VG_ERR && strstr(err, "does not decode"));
        free(c.p); free(rec.p);
        /* another method: not SZDD's */
        p32(b.p + 10, 20000);
        b.p[8] = 'B';
        vg_reader rb = ptest_reader(&m, b.p, b.n);
        CHECK(!P->recognise(&rb) && do_list(b.p, b.n, &l, err) == VG_ERR);
        free_listing(&l);
        b.p[8] = 'A';
        b.p[4] = 0x89;
        rb = ptest_reader(&m, b.p, b.n);
        CHECK(!P->recognise(&rb));
        free(b.p);
    }
    /* a stream with one literal where COMPRESS.EXE's parse has a match: made again with its fix (a few bytes) */
    {
        static const unsigned char fx[] = { 1, 0xC8, 0x01, 0, 0 };   /* one fix: 200 items as predicted, then a literal */
        pc_data(1, D, 20000);
        mslz *w = mslz_new();
        unsigned char *s = malloc(30000);
        size_t sn = mslz_encode(w, MSLZ_SZDD, D, 20000, fx, sizeof fx, s, 30000);
        CHECK(sn > 100 && sn < 30000);
        ptest_buf b = szdd(D, 20000, s, sn, 'X');
        CHECK(round_trip("szdd-fixed", b.p, b.n, &c, &rec, 30, stats) && strcmp(stats, "szdd: made again with fixes") == 0);
        CHECK(c.n == 20000 && memcmp(c.p, D, 20000) == 0 && rec.n < 120);
        free(c.p); free(rec.p); free(b.p); free(s);
        mslz_free(w);
    }
    /* matches of 3 at random distances over "abab...": fixes bigger than the stream itself, so it is kept */
    {
        static unsigned char ab[30000];
        unsigned char *s = malloc(40000);
        for (size_t i = 0; i < sizeof ab; ++i) ab[i] = (unsigned char)("ab"[i & 1]);
        size_t k = 0, o = 0, fl = 0;
        int bit = 8;
        while (k < sizeof ab) {
            if (bit == 8) { fl = o++; s[fl] = 0; bit = 0; }
            if (k < 64 || sizeof ab - k < 3) { s[fl] |= (unsigned char)(1u << bit); s[o++] = ab[k++]; }
            else {
                unsigned dist = 2 * (1 + (unsigned)(rnd() % 30)), place = (4080u + (unsigned)k - dist) & 4095u;
                s[o++] = (unsigned char)place;
                s[o++] = (unsigned char)((place >> 4 & 0xF0) | 0);
                k += 3;
            }
            ++bit;
        }
        ptest_buf b = szdd(ab, sizeof ab, s, o, 'Y');
        CHECK(round_trip("szdd-kept", b.p, b.n, &c, &rec, 30, stats) && strcmp(stats, "szdd: kept") == 0 && rec.n > o);
        CHECK(c.n == sizeof ab && memcmp(c.p, ab, sizeof ab) == 0);
        free(c.p); free(rec.p); free(b.p); free(s);
    }
    /* an empty file */
    {
        ptest_buf b = szdd(D, 0, NULL, 0, 0);
        CHECK(b.n == 14);
        CHECK(round_trip("szdd-empty", b.p, b.n, &c, &rec, 4, stats) && strstr(stats, "empty"));
        CHECK(c.n == 0);
        free(c.p); free(rec.p);
        free(b.p);
    }
    free(a.p);
}

/* a setup.boot entry: the four strings, then the SZDD file */
static void boot_entry(ptest_buf *o, const char *stored, const char *real, const char *ver, const ptest_buf *f, int size_off)
{
    char num[32];
    snprintf(num, sizeof num, "%zu", f->n + (size_t)size_off);
    wbytes(o, stored, strlen(stored) + 1);
    wbytes(o, real, strlen(real) + 1);
    wbytes(o, ver, strlen(ver) + 1);
    wbytes(o, num, strlen(num) + 1);
    wbytes(o, f->p, f->n);
}

static void case_isboot(void)
{
    const vg_plugin *SZ = P;
    P = vg_plugin_find("ISBOOT", 1);
    CHECK(P != NULL);
    if (!P) { P = SZ; return; }
    static unsigned char D[30000];
    pc_data(1, D, sizeof D);
    ptest_buf f1 = szdd(D, 30000, NULL, 0, 'l'), f2 = szdd(D + 7, 9000, NULL, 0, 'e'), f3 = szdd(D, 0, NULL, 0, 0);
    ptest_buf b = { 0 };
    boot_entry(&b, "setup.dl_", "Setup.dll", "7.1.100.1248", &f1, 0);
    boot_entry(&b, "ISRT.dl_", "ISRT.dll", "7.1.100.1248", &f2, 0);
    boot_entry(&b, "empty.tx_", "empty.txt", "1", &f3, 0);
    char err[256];
    ptest_mem m;
    vg_reader r = ptest_reader(&m, b.p, b.n);
    CHECK(P->recognise(&r));
    listing l;
    CHECK(do_list(b.p, b.n, &l, err) == VG_OK && l.n == 3);
    const lmember *a = find_member(&l, "setup.dl_"), *e = find_member(&l, "ISRT.dl_"), *z = find_member(&l, "empty.tx_");
    CHECK(a && e && z);
    if (a && e && z) {
        CHECK(a->where == VG_IN_CONTAINER && a->size == f1.n && memcmp(b.p + a->at, f1.p, f1.n) == 0);
        CHECK(e->size == f2.n && memcmp(b.p + e->at, f2.p, f2.n) == 0);
        CHECK(z->size == 14 && memcmp(b.p + z->at, f3.p, 14) == 0);
    }
    free_listing(&l);
    /* refusals */
    struct { const char *what; int off; } bad[] = { { "size one more", 1 }, { "size one less", -1 } };
    for (size_t i = 0; i < 2; ++i) {
        ptest_buf x = { 0 };
        boot_entry(&x, "setup.dl_", "Setup.dll", "7", &f1, bad[i].off);
        vg_reader rx = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rx));
        if (P->recognise(&rx)) fprintf(stderr, "  isboot took a boot with its %s\n", bad[i].what);
        free(x.p);
    }
    {
        ptest_buf x = { 0 };
        boot_entry(&x, "setup.dl_", "Setup.dll", "7", &f1, 0);
        w8(&x, 0);   /* a byte past the end */
        vg_reader rx = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rx) && do_list(x.p, x.n, &l, err) == VG_ERR);
        free_listing(&l);
        x.n -= 1;
        x.p[x.n - f1.n] = 'X';   /* no SZDD after the strings */
        rx = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rx));
        x.p[x.n - f1.n] = 'S';
        rx = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rx));
        /* a control byte in a name: refused */
        x.p[3] = 0x01;
        rx = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rx));
        x.p[3] = 'u';
        size_t digits = x.n - f1.n - 2;   /* the size's last digit */
        x.p[digits] = 'a';
        rx = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rx));
        free(x.p);
    }
    /* a size that is no number: one character whose code is 48 + the size refused (not read as that number) */
    {
        ptest_buf small = szdd(D, 30, NULL, 0, 'x');
        CHECK(small.n > 14 && small.n < 200);
        ptest_buf x = { 0 };
        wbytes(&x, "a.tx_", 6); wbytes(&x, "a.txt", 6); wbytes(&x, "1", 2);
        w8(&x, (unsigned)('0' + small.n)); w8(&x, 0);
        wbytes(&x, small.p, small.n);
        vg_reader rx = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rx));
        free(x.p); free(small.p);
    }
    /* damaged boots list only ranges inside the file */
    int inside = 1;
    for (int k = 0; k < 300; ++k) {
        unsigned char *x = malloc(b.n);
        memcpy(x, b.p, b.n);
        for (int j = 0; j < 1 + k % 3; ++j) x[rnd() % 120] ^= (unsigned char)(1 + rnd() % 255);
        if (do_list(x, b.n, &l, err) == VG_OK)
            for (size_t i = 0; i < l.n; ++i) if (l.m[i].kind == VG_FILE && (l.m[i].at > b.n || l.m[i].size > b.n - l.m[i].at)) inside = 0;
        free_listing(&l);
        free(x);
    }
    CHECK(inside);
    free(b.p); free(f1.p); free(f2.p); free(f3.p);
    P = SZ;
}

/* a real setup.boot: listed, and every member made again by SZDD */
static void real_boot(const char *path)
{
    const vg_plugin *SZ = P;
    P = vg_plugin_find("ISBOOT", 1);
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    listing l;
    char err[256];
    if (!a || do_list(a, n, &l, err) != VG_OK) { CHECK(0); fprintf(stderr, "  %s: %s\n", path, a ? err : "does not read"); free(a); P = SZ; return; }
    P = SZ;
    for (size_t i = 0; i < l.n; ++i) {
        if (l.m[i].kind != VG_FILE) continue;
        ptest_buf c, r;
        char stats[256] = "";
        if (round_trip(l.m[i].path, a + l.m[i].at, (size_t)l.m[i].size, &c, &r, 20, stats))
            fprintf(stderr, "  %s#ISBOOT:%s: %llu bytes, content %zu, record %zu: %s\n", path, l.m[i].path, (unsigned long long)l.m[i].size, c.n, r.n, stats);
        free(c.p); free(r.p);
    }
    free_listing(&l);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("SZDD", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t L = strlen(argv[i]);
            if (L > 5 && strcmp(argv[i] + L - 5, ".boot") == 0) real_boot(argv[i]);
            else real_file(argv[i], NULL);
        }
        return PTEST_DONE();
    }
    fprintf(stderr, "SZDD, ISBOOT\n");
    case_szdd();
    case_isboot();
    return PTEST_DONE();
}
