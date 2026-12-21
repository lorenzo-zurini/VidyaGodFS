/* test_is3ex.c - the IS3EX plugin (InstallShield 3 compressed packages, Stirling's .EX_): packages built here (the
 * signature and copyright, entries with their names and stored names, imploded streams, one with tail bytes, one that
 * does not explode), the members are the exploded files by name, everything round-trips bit for bit; streams that do not
 * follow each other or do not reach the end are not recognised; hostile files and records never crash.
 *
 * Extra arguments are real packages to round-trip too (read only).
 */
#include "psimple.h"
#include "dcl.h"

static const vg_plugin *P;

static ptest_buf implode(const unsigned char *d, size_t n, unsigned mode, unsigned dbits)
{
    dcl *W = dcl_new();
    size_t len = 0;
    dcl_implode(W, d, n, mode, dbits, NULL, 0, &len);
    ptest_buf z = { 0 };
    z.p = malloc(len + 8); z.cap = len + 8;
    dcl_implode(W, d, n, mode, dbits, z.p, len, &len);
    z.n = len;
    dcl_free(W);
    return z;
}

typedef struct f { const char *name, *stored; ptest_buf z; size_t orig; } f;

static ptest_buf build(f *fs, int nf)
{
    ptest_buf a = { 0 };
    const unsigned char sig[8] = { 0x2a, 0xab, 0x79, 0xd8, 0x00, 0x01, 0x00, 0x00 };
    b_put(&a, sig, 8);
    const char *cr = "Copyright (c) 1990-1995 Stirling Technologies, Inc. All Rights Reserve";
    b_put(&a, cr, strlen(cr));
    while (a.n < 78) b_u8(&a, 0);
    b_u32(&a, (uint32_t)nf);
    size_t hdr = a.n;
    for (int i = 0; i < nf; ++i) hdr += 22 + strlen(fs[i].name) + 2 + strlen(fs[i].stored);
    size_t at = hdr;
    for (int i = 0; i < nf; ++i) {
        b_u32(&a, (uint32_t)at); b_u32(&a, (uint32_t)fs[i].z.n); b_u32(&a, (uint32_t)fs[i].orig); b_zeros(&a, 8);
        b_u16(&a, (unsigned)strlen(fs[i].name)); b_put(&a, fs[i].name, strlen(fs[i].name));
        b_u16(&a, (unsigned)strlen(fs[i].stored)); b_put(&a, fs[i].stored, strlen(fs[i].stored));
        at += fs[i].z.n;
    }
    for (int i = 0; i < nf; ++i) b_put(&a, fs[i].z.p, fs[i].z.n);
    return a;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("IS3EX", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *t1 = ps_bytes(25000, 0), *t2 = ps_bytes(3000, 1);
    f fs[3] = { { "install.exe", "_ins0432._mp", implode(t1, 25000, 0, 6), 25000 }, { "boot16.exe", "_inj0432._mp", implode(t2, 3000, 1, 4), 3000 },
                { "raw.bin", "_raw._mp", { 0 }, 60 } };
    b_put(&fs[1].z, "\x33", 1);
    b_put(&fs[2].z, "\x07\x00", 2); b_put(&fs[2].z, t2, 58);
    ptest_buf a = build(fs, 3);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3 && l.order_ok);
    ptest_buf c, r;
    if (ps_round_trip(P, "is3ex", a.p, a.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "install.exe", c.p, t1, 25000));
        CHECK(ps_member_is(&l, "boot16.exe", c.p, t2, 3000));
        CHECK(ps_member_is(&l, "raw.bin", c.p, fs[2].z.p, fs[2].z.n));
        ps_hostile_record(P, &c, &r, a.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, 200, 200);
    b_u8(&a, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.n--;
    a.p[1] ^= 1;                                             /* the signature */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.p[1] ^= 1;
    p32(a.p + 82, a.p[82] + 1u);                              /* the first stream's offset one on */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    for (int i = 0; i < 3; ++i) free(fs[i].z.p);
    free(t1); free(t2);
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        if (ps_round_trip(P, argv[i], x, n, &c, &r, 20)) {
            fprintf(stderr, "  %s: content %zu, record %zu (container %zu)\n", argv[i], c.n, r.n, n);
            free(c.p); free(r.p);
        }
        free(x);
    }
    return PTEST_DONE();
}
