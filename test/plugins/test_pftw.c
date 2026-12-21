/* test_pftw.c - the PFTW plugin (InstallShield PackageForTheWeb self-extractors, listed): programs built here with the
 * InstallShield 11 layout (named entries with their paths, versions and decimal sizes) and with the older stub32i layout
 * (settings, then a cabinet ending the file); the members are the stub and each file as ranges of the container, in
 * path order with their folders; a size that does not end the file, a version that is no version, a cabinet that does
 * not end the file are not recognised; hostile files never crash.
 *
 * Extra arguments are real self-extractors to list (read only), their members printed.
 */
#include "ppe.h"

static const vg_plugin *P;

static void entry(ptest_buf *b, const char *name, const char *path, const char *ver, const unsigned char *d, size_t n)
{
    char sz[32];
    snprintf(sz, sizeof sz, "%zu", n);
    b_put(b, name, strlen(name) + 1); b_put(b, path, strlen(path) + 1); b_put(b, ver, strlen(ver) + 1); b_put(b, sz, strlen(sz) + 1);
    b_put(b, d, n);
}

static void case_new(void)
{
    ptest_buf a;
    size_t E = ppe_make(&a, 3, 2000, NULL);
    unsigned char *c1 = ps_bytes(5000, 1), *h1 = ps_bytes(700, 0), *ex = ps_bytes(3000, 1);
    memcpy(c1, "ISc(", 4);
    size_t at1 = a.n + 10 + 16 + 8 + 5;
    entry(&a, "data1.cab", "Disk1\\data1.cab", "0.0.0.0", c1, 5000);
    entry(&a, "data1.hdr", "Disk1\\data1.hdr", "0.0.0.0", h1, 700);
    entry(&a, "setup.exe", "Disk1\\setup.exe", "11.50.0.42618", ex, 3000);
    entry(&a, "empty.txt", "Disk1\\empty.txt", "0.0.0.0", NULL, 0);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(l.n == 6);   /* Disk1/, four files, stub.exe */
    const lmember *m = ps_find(&l, "Disk1/data1.cab");
    CHECK(m && m->at == at1 && m->where == VG_IN_CONTAINER);
    CHECK(ps_member_is(&l, "Disk1/data1.cab", a.p, c1, 5000));
    CHECK(ps_member_is(&l, "Disk1/data1.hdr", a.p, h1, 700));
    CHECK(ps_member_is(&l, "Disk1/setup.exe", a.p, ex, 3000));
    CHECK(ps_member_is(&l, "Disk1/empty.txt", a.p, NULL, 0));
    CHECK(ps_member_is(&l, "stub.exe", a.p, a.p, E));
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, a.n, 300);
    /* signed: zero padding, then the signature */
    {
        ptest_buf s2 = { 0 };
        b_put(&s2, a.p, a.n);
        b_zeros(&s2, 3);
        unsigned char *sig = ps_bytes(600, 1);
        ppe_set_cert(&s2, (uint32_t)s2.n, 600);
        b_put(&s2, sig, 600);
        CHECK(ps_list(P, s2.p, s2.n, &l, err) == VG_OK && l.n == 6);
        ps_free_listing(&l);
        free(sig); free(s2.p);
    }
    /* one byte more: the entries no longer end the file */
    b_u8(&a, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.n--;
    /* a version with a letter */
    size_t v = 0;
    for (size_t i = E; i + 13 < a.n; ++i) if (memcmp(a.p + i, "11.50.0.42618", 13) == 0) { v = i; break; }
    a.p[v + 2] = 'x';
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(c1); free(h1); free(ex);
}

static void case_old(void)
{
    ptest_buf a;
    size_t E = ppe_make(&a, 2, 1500, NULL);
    unsigned char *set = ps_bytes(5499, 1), *cab = ps_bytes(9000, 1);
    memcpy(cab, "MSCF", 4);
    p32(cab + 4, 0);
    p32(cab + 8, 9000);
    b_u32(&a, 5499); b_put(&a, set, 5499); b_put(&a, cab, 9000);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3 && l.order_ok);
    CHECK(ps_member_is(&l, "package.cab", a.p, cab, 9000));
    CHECK(ps_member_is(&l, "settings.bin", a.p, set, 5499));
    CHECK(ps_member_is(&l, "stub.exe", a.p, a.p, E));
    ps_free_listing(&l);
    /* the cabinet's size does not end the file */
    p32(a.p + E + 4 + 5499 + 8, 8999);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    p32(a.p + E + 4 + 5499 + 8, 9000);
    /* signed (Adobe Reader 4.05 and 5.1): zero padding, then the signature */
    b_zeros(&a, 6);
    unsigned char *sig = ps_bytes(800, 1);
    ppe_set_cert(&a, (uint32_t)a.n, 800);
    b_put(&a, sig, 800);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3);
    CHECK(ps_member_is(&l, "package.cab", a.p, cab, 9000));
    ps_free_listing(&l);
    a.p[a.n - 800 - 2] = 1;                                   /* a padding byte that is not zero */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(sig);
    free(a.p); free(set); free(cab);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PFTW", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    case_new();
    case_old();
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        listing l;
        char err[256] = "";
        int ok = ps_list(P, x, n, &l, err) == VG_OK;
        CHECK(ok && l.order_ok);
        fprintf(stderr, "  %s: %zu members%s%s\n", argv[i], ok ? l.n : 0, ok ? "" : ": ", ok ? "" : err);
        if (ok) ps_free_listing(&l);
        free(x);
    }
    return PTEST_DONE();
}
