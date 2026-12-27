/* test_isse.c - the ISSE plugin (InstallShield's 16-bit self-extracting programs, listed): NE stubs built here (one
 * whose image ends with a resource, one whose image ends with a segment's relocation records), then files under
 * obfuscated paths; the members are the stub and each file by the last part of its path, as ranges of the container, in
 * path order, a name met again "~2"; a file that does not end the program, a path whose bytes de-obfuscate to a control
 * byte or that has no folder, and a program with no NE header are not recognised; hostile files never crash.
 *
 * Extra arguments are real self-extractors to list (read only), their members printed.
 */
#include "plist.h"

static const vg_plugin *P;
static const unsigned char K[8] = { 0x95, 0x6B, 0xD3, 0xB5, 0x49, 0x9D, 0x1F, 0xA0 };

static void p16(unsigned char *p, unsigned v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static unsigned char ror8(unsigned char x, unsigned s) { s &= 7; return s ? (unsigned char)(x >> s | x << (8 - s)) : x; }

/* an NE program: segment data at 0x100 (0x200 bytes) with 2 relocation records after it, a resource at res_at
 * (res_n bytes), non-resident names at 0x2F0 (10 bytes); returns where its image ends */
static size_t ne_make(ptest_buf *a, unsigned res_at, unsigned res_n)
{
    memset(a, 0, sizeof *a);
    size_t E = 0x312;
    if (res_at + res_n > E) E = res_at + res_n;
    unsigned char *d = ps_bytes(E, 1);
    memset(d, 0, 0x100);
    d[0] = 'M'; d[1] = 'Z'; p32(d + 0x3C, 0x40);
    unsigned char *n = d + 0x40;
    n[0] = 'N'; n[1] = 'E';
    p16(n + 0x1C, 1); p16(n + 0x20, 10); p16(n + 0x22, 0x40); p16(n + 0x24, 0x48); p16(n + 0x26, 0x66); p32(n + 0x2C, 0x2F0);
    p16(n + 0x32, 4);
    p16(d + 0x80, 0x10); p16(d + 0x82, 0x200); p16(d + 0x84, 0x0100); p16(d + 0x86, 0x200);   /* the segment */
    p16(d + 0x88, 4);                                                                          /* resources, shift 4 */
    p16(d + 0x8A, 0x800A); p16(d + 0x8C, 1); p32(d + 0x8E, 0);
    p16(d + 0x92, res_at >> 4); p16(d + 0x94, res_n >> 4); p16(d + 0x96, 0x30); p16(d + 0x98, 0x8001); p32(d + 0x9A, 0);
    p16(d + 0x9E, 0);
    p16(d + 0x300, 2);                                                                         /* 2 relocation records */
    b_put(a, d, E);
    free(d);
    return E;
}

static void entry(ptest_buf *a, const char *path, const unsigned char *d, size_t n)
{
    size_t L = strlen(path);
    b_u32(a, (uint32_t)L);
    for (size_t i = 0; i < L; ++i) b_u8(a, ror8((unsigned char)(path[i] ^ K[i & 7]), (unsigned)((i + 1) & 7)));
    b_u8(a, 0x21); b_u8(a, 0x27); b_u8(a, 0x01); b_u8(a, 0x82);   /* 1999-09-01 16:08:02 */
    b_u32(a, (uint32_t)n);
    b_put(a, d, n);
}

static void case_program(unsigned res_at, unsigned res_n, size_t want_e)
{
    ptest_buf a;
    size_t E = ne_make(&a, res_at, res_n);
    CHECK(E == want_e);
    unsigned char *cab = ps_bytes(6000, 1), *ex = ps_bytes(2500, 1), *tag = ps_bytes(100, 0), *dup = ps_bytes(300, 1);
    memcpy(cab, "ISc(", 4);
    const char *dir = "e:\\z6\\ZoneNT\\platform\\zsetup\\CDSetup\\MICROS~1\\DISKIM~1\\disk1\\";
    char p[300];
    snprintf(p, sizeof p, "%sdata1.cab", dir);
    const size_t at_cab = a.n + 4 + strlen(p) + 8;
    entry(&a, p, cab, 6000);
    snprintf(p, sizeof p, "%sDATA.TAG", dir); entry(&a, p, tag, 100);
    snprintf(p, sizeof p, "%sSETUP.EXE", dir); entry(&a, p, ex, 2500);
    snprintf(p, sizeof p, "%sempty.txt", dir); entry(&a, p, NULL, 0);
    entry(&a, "c:\\other\\data1.cab", dup, 300);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(l.n == 6);
    const lmember *m = ps_find(&l, "data1.cab");
    CHECK(m && m->at == at_cab && m->where == VG_IN_CONTAINER);
    CHECK(ps_member_is(&l, "data1.cab", a.p, cab, 6000));
    CHECK(ps_member_is(&l, "DATA.TAG", a.p, tag, 100));
    CHECK(ps_member_is(&l, "SETUP.EXE", a.p, ex, 2500));
    CHECK(ps_member_is(&l, "empty.txt", a.p, NULL, 0));
    CHECK(ps_member_is(&l, "data1.cab~2", a.p, dup, 300));
    CHECK(ps_member_is(&l, "stub.exe", a.p, a.p, E));
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, a.n, 300);
    /* one byte more: the files no longer end the program */
    b_u8(&a, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.n--;
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    /* a path byte that de-obfuscates to a control byte (the first byte of the first path: 'e' made 0x01) */
    {
        const unsigned char keep = a.p[E + 4];
        a.p[E + 4] = ror8((unsigned char)(0x01 ^ K[0]), 1);
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        a.p[E + 4] = keep;
        CHECK(ps_recognise(P, a.p, a.n) == 1);
    }
    /* no NE header */
    a.p[0x40] = 'P';
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.p[0x40] = 'N';
    free(a.p);
    /* a path with no folder */
    ne_make(&a, res_at, res_n);
    entry(&a, "data1.cab", cab, 6000);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    /* a path ending in a separator */
    ne_make(&a, res_at, res_n);
    entry(&a, "c:\\disk1\\", cab, 6000);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    free(cab); free(ex); free(tag); free(dup);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ISSE", 1);
    CHECK(P != NULL && P->nsides == 0 && P->list != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "a stub whose image ends with a resource\n");
    case_program(0x400, 0x200, 0x600);
    fprintf(stderr, "a stub whose image ends with relocation records\n");
    case_program(0x200, 0x100, 0x312);
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        listing l;
        char err[256] = "";
        int ok = ps_list(P, x, n, &l, err) == VG_OK;
        CHECK(ok && l.order_ok);
        fprintf(stderr, "  %s: %zu members%s%s\n", argv[i], ok ? l.n : 0, ok ? "" : ": ", ok ? "" : err);
        if (ok) {
            for (size_t k = 0; k < l.n; ++k) fprintf(stderr, "    %s %llu+%llu\n", l.m[k].path, (unsigned long long)l.m[k].at, (unsigned long long)l.m[k].size);
            ps_free_listing(&l);
        }
        free(x);
    }
    return PTEST_DONE();
}
