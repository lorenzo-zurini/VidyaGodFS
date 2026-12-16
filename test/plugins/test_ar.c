/* test_ar.c - the AR plugin (Unix ar archives: static libraries, .deb): archives made here in each dialect list their
 * members at their data:
 *   GNU: a symbol table "/", a long-name table "//" (names ending "/\n"), short "name/" and long "/<n>" names, an odd
 *   member padded with "\n", two members of one name ("~2");
 *   BSD: "__.SYMDEF SORTED" and names "#1/<n>" held at the data's start (padded with NULs), the data after them;
 *   Microsoft: two "/" tables, long names ending in a NUL, a name holding a path ("C:\obj\x.obj" stays one part);
 *   Debian: "debian-binary", "control.tar.xz/".
 * An empty archive lists nothing; a header without "`\n", a size that is not a number or runs past the end, a long name
 * past its table and a BSD name past its member are refused; thin archives are not recognised; damaged archives never
 * crash. Extra arguments are real archives (their listing is printed). */
#include "psimple.h"

static const vg_plugin *P;

static void header(ptest_buf *b, const char *name, size_t size)
{
    char h[61];
    snprintf(h, sizeof h, "%-16s%-12s%-6s%-6s%-8s%-10zu`\n", name, "1700000000", "0", "0", "100644", size);
    b_put(b, h, 60);
}

static void member(ptest_buf *b, const char *name, const void *d, size_t n)
{
    header(b, name, n);
    b_put(b, d, n);
    if (n & 1) b_u8(b, '\n');
}

static const unsigned char *D;

static void case_gnu(void)
{
    ptest_buf a = { 0 }, ln = { 0 };
    b_put(&a, "!<arch>\n", 8);
    member(&a, "/", D, 40);
    const char *longnames = "a_very_long_object_name_indeed.o/\nanother_long_name_here.o/\n";
    member(&a, "//", longnames, strlen(longnames));
    size_t at[5];
    at[0] = a.n + 60; member(&a, "short.o/", D + 100, 1001);              /* odd: padded */
    at[1] = a.n + 60; member(&a, "/0", D + 2000, 500);
    at[2] = a.n + 60; member(&a, "/34", D + 3000, 64);
    at[3] = a.n + 60; member(&a, "short.o/", D + 4000, 77);               /* a second of the name */
    at[4] = a.n + 60; member(&a, "empty.o/", D, 0);
    (void)ln;
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a.p, a.n, &L, err) == VG_OK && L.order_ok);
    CHECK(L.n == 5);
    CHECK(ps_member_is(&L, "short.o", a.p, D + 100, 1001));
    CHECK(ps_member_is(&L, "a_very_long_object_name_indeed.o", a.p, D + 2000, 500));
    CHECK(ps_member_is(&L, "another_long_name_here.o", a.p, D + 3000, 64));
    CHECK(ps_member_is(&L, "short.o~2", a.p, D + 4000, 77));
    const lmember *m = ps_find(&L, "short.o~2");
    CHECK(m && m->at == at[3] && m->where == VG_IN_CONTAINER);
    m = ps_find(&L, "empty.o");
    CHECK(m && m->size == 0);
    CHECK(!ps_find(&L, "/") && !ps_find(&L, "//") && !ps_find(&L, "%2F"));
    ps_free_listing(&L);
    /* a long name past its table */
    unsigned char *x = malloc(a.n);
    memcpy(x, a.p, a.n);
    memcpy(x + at[2] - 60, "/9999           ", 16);
    CHECK(ps_list(P, x, a.n, &L, err) != VG_OK);
    /* a header without its "`\n", a size that is not a number, a size past the end */
    memcpy(x, a.p, a.n);
    x[at[1] - 2] = ' ';
    CHECK(ps_list(P, x, a.n, &L, err) != VG_OK && strstr(err, "header"));
    memcpy(x, a.p, a.n);
    x[at[1] - 60 + 48] = 'x';
    CHECK(ps_list(P, x, a.n, &L, err) != VG_OK);
    memcpy(x, a.p, a.n);
    memcpy(x + at[4] - 60 + 48, "99999     ", 10);
    CHECK(ps_list(P, x, a.n, &L, err) != VG_OK && strstr(err, "past"));
    /* cut in the middle of a member: refused */
    CHECK(ps_list(P, a.p, at[2] + 10, &L, err) != VG_OK);
    /* random damage never crashes, and a listing stays inside the archive */
    for (int k = 0; k < 3000; ++k) {
        memcpy(x, a.p, a.n);
        for (int f = 0; f < 3; ++f) x[ps_rnd() % a.n] = (unsigned char)ps_rnd();
        size_t xn = k % 5 == 1 ? (size_t)(ps_rnd() % a.n) : a.n;
        if (ps_list(P, x, xn, &L, err) == VG_OK) {
            for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].kind != VG_FILE || L.m[i].at + L.m[i].size <= xn);
            ps_free_listing(&L);
        }
    }
    free(x);
    free(a.p);
}

static void bsd_member(ptest_buf *b, const char *name, const void *d, size_t n, size_t pad)
{
    char h[17];
    const size_t ln = strlen(name) + pad;
    snprintf(h, sizeof h, "#1/%zu", ln);
    header(b, h, ln + n);
    b_put(b, name, strlen(name));
    b_zeros(b, pad);
    b_put(b, d, n);
    if ((ln + n) & 1) b_u8(b, '\n');
}

static void case_bsd(void)
{
    ptest_buf a = { 0 };
    b_put(&a, "!<arch>\n", 8);
    bsd_member(&a, "__.SYMDEF SORTED", D, 100, 4);
    const size_t at = a.n + 60 + 20;
    bsd_member(&a, "dxguid_a.o", D + 500, 333, 10);
    bsd_member(&a, "an_object_with_a_long_name.o", D + 1000, 2000, 4);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a.p, a.n, &L, err) == VG_OK && L.n == 2);
    CHECK(ps_member_is(&L, "dxguid_a.o", a.p, D + 500, 333));
    CHECK(ps_member_is(&L, "an_object_with_a_long_name.o", a.p, D + 1000, 2000));
    const lmember *m = ps_find(&L, "dxguid_a.o");
    CHECK(m && m->at == at);
    CHECK(!ps_find(&L, "__.SYMDEF SORTED"));
    ps_free_listing(&L);
    /* a name longer than its member */
    unsigned char *x = malloc(a.n);
    memcpy(x, a.p, a.n);
    memcpy(x + at - 20 - 60, "#1/9999         ", 16);
    CHECK(ps_list(P, x, a.n, &L, err) != VG_OK);
    free(x);
    free(a.p);
}

static void case_msvc_deb(void)
{
    ptest_buf a = { 0 };
    b_put(&a, "!<arch>\n", 8);
    member(&a, "/", D, 30);
    member(&a, "/", D, 50);
    const char ln[] = "C:\\obj\\first.obj\0D:\\build\\second.obj\0";
    member(&a, "//", ln, sizeof ln - 1);
    member(&a, "/0", D + 10, 99);
    member(&a, "/17", D + 20, 98);
    member(&a, "short.obj/", D + 30, 10);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a.p, a.n, &L, err) == VG_OK && L.n == 3);
    CHECK(ps_member_is(&L, "C:%5Cobj%5Cfirst.obj", a.p, D + 10, 99));
    CHECK(ps_member_is(&L, "D:%5Cbuild%5Csecond.obj", a.p, D + 20, 98));
    CHECK(ps_member_is(&L, "short.obj", a.p, D + 30, 10));
    ps_free_listing(&L);
    free(a.p);
    ptest_buf d = { 0 };
    b_put(&d, "!<arch>\n", 8);
    member(&d, "debian-binary", "2.0\n", 4);
    member(&d, "control.tar.xz/", D, 120);
    member(&d, "data.tar.xz", D + 200, 3001);
    CHECK(ps_list(P, d.p, d.n, &L, err) == VG_OK && L.n == 3);
    CHECK(ps_member_is(&L, "debian-binary", d.p, "2.0\n", 4));
    CHECK(ps_member_is(&L, "control.tar.xz", d.p, D, 120));
    CHECK(ps_member_is(&L, "data.tar.xz", d.p, D + 200, 3001));
    ps_free_listing(&L);
    free(d.p);
    /* empty: nothing; thin: not this format's; a first header without "`\n": not recognised */
    CHECK(ps_recognise(P, (const unsigned char *)"!<arch>\n", 8) == 1);
    CHECK(ps_list(P, (const unsigned char *)"!<arch>\n", 8, &L, err) == VG_OK && L.n == 0);
    ps_free_listing(&L);
    CHECK(ps_recognise(P, (const unsigned char *)"!<thin>\n", 8) == 0);
    unsigned char bad[68];
    memcpy(bad, "!<arch>\n", 8);
    memset(bad + 8, ' ', 60);
    CHECK(ps_recognise(P, bad, sizeof bad) == 0);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    const int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok);
    uint64_t bytes = 0;
    for (size_t i = 0; i < L.n; ++i) { bytes += L.m[i].size; CHECK(L.m[i].kind != VG_FILE || L.m[i].at + L.m[i].size <= n); }
    fprintf(stderr, "  %s: %zu bytes, %zu members of %llu bytes %s\n", path, n, L.n, (unsigned long long)bytes, ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("AR", 1);
    CHECK(P != NULL && P->nsides == 0 && P->list && !P->decode);
    if (!P) return PTEST_DONE();
    unsigned char *d = ps_bytes(8192, 1);
    D = d;
    fprintf(stderr, "ar archives\n");
    case_gnu();
    case_bsd();
    case_msvc_deb();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    free(d);
    return PTEST_DONE();
}
