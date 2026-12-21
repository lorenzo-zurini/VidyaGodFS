/* test_issetup.c - the ISSETUP plugin (InstallShield 12+ Setup.exe with its files appended): setups built here (files
 * obfuscated whole, flag 2, and in 1024-byte blocks, flags 6; a file kept plain, flag 0; padding and a signature after
 * the last file; and none), the members are the stub and the plain files, everything round-trips bit for bit; the
 * obfuscation is checked against a known answer (the first bytes of an MSI file named "EAX4 Unified Redist.msi", as
 * Creative's redistributable stores them); a size past the end is not recognised; hostile files and records never crash.
 *
 * Extra arguments are real setups to round-trip too (read only).
 */
#include "ppe.h"

static const vg_plugin *P;

static unsigned char sw(unsigned char b) { return (unsigned char)(b << 4 | b >> 4); }

static void put_file(ptest_buf *a, const char *name, uint32_t flags, const unsigned char *d, size_t n)
{
    static const unsigned char M[4] = { 0x13, 0x35, 0x86, 0x07 };
    unsigned char blk[312] = { 0 };
    size_t nl = strlen(name);
    memcpy(blk, name, nl);
    p32(blk + 260, flags); p32(blk + 268, (uint32_t)n);
    b_put(a, blk, 312);
    for (size_t i = 0; i < n; ++i) {
        size_t o = (flags & 4) ? i % 1024 : i;
        unsigned char k = (unsigned char)(name[o % nl] ^ M[(o % nl) & 3]);
        b_u8(a, (flags & 2) ? sw((unsigned char)(~d[i] ^ k)) : d[i]);
    }
}

static size_t build(ptest_buf *a, int sign, const unsigned char *d1, const unsigned char *d2, const unsigned char *d3)
{
    size_t E = ppe_make(a, 3, 2000, NULL);
    unsigned char h[46] = "InstallShield";
    h[14] = 3;
    b_put(a, h, 46);
    put_file(a, "0x0409.ini", 2, d1, 4000);
    put_file(a, "Game Setup.msi", 6, d2, 50000);
    put_file(a, "plain.txt", 0, d3, 777);
    if (sign) { b_u8(a, 0); unsigned char *s = ps_bytes(900, 1); ppe_set_cert(a, (uint32_t)a->n, 900); b_put(a, s, 900); free(s); }
    return E;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ISSETUP", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *d1 = ps_bytes(4000, 0), *d2 = ps_bytes(50000, 1), *d3 = ps_bytes(777, 0);
    for (int sign = 0; sign <= 1; ++sign) {
        ptest_buf a;
        size_t E = build(&a, sign, d1, d2, d3);
        listing l;
        char err[256] = "";
        CHECK(ps_recognise(P, a.p, a.n) == 1);
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 4 && l.order_ok);
        ptest_buf c, r;
        if (ps_round_trip(P, sign ? "signed" : "unsigned", a.p, a.n, &c, &r, 100)) {
            CHECK(ps_member_is(&l, "0x0409.ini", c.p, d1, 4000));
            CHECK(ps_member_is(&l, "Game Setup.msi", c.p, d2, 50000));
            CHECK(ps_member_is(&l, "plain.txt", c.p, d3, 777));
            CHECK(ps_member_is(&l, "stub.exe", c.p, a.p, E));
            CHECK(r.n == 32 + 3 * 16 + 46 + 3 * 312 + 8 + (sign ? 901 : 0));
            ps_hostile_record(P, &c, &r, a.n, r.n, 200);
            free(c.p); free(r.p);
        }
        ps_free_listing(&l);
        ps_hostile_container(P, a.p, a.n, E + 46 + 312 * 2, 200);
        size_t keep = a.n;
        b_zeros(&a, 70000);                                  /* more than 64 KiB after the last file */
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        a.n = keep;
        p32(a.p + E + 46 + 268, 0x7fffffff);                 /* the first file's size past the end */
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        free(a.p);
    }
    /* the known answer: an MSI file's first 8 bytes under that name, as stored */
    {
        static const unsigned char stored[8] = { 0x97, 0x44, 0x03, 0xc2, 0xd6, 0xe2, 0xd0, 0x07 };
        static const unsigned char msi[8] = { 0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1 };
        ptest_buf a;
        ppe_make(&a, 1, 600, NULL);
        unsigned char h[46] = "InstallShield";
        h[14] = 1;
        b_put(&a, h, 46);
        put_file(&a, "EAX4 Unified Redist.msi", 2, msi, 8);
        CHECK(memcmp(a.p + a.n - 8, stored, 8) == 0);
        ptest_buf c, r;
        if (ps_round_trip(P, "known answer", a.p, a.n, &c, &r, 4)) {
            CHECK(memcmp(c.p + c.n - 8, msi, 8) == 0);
            free(c.p); free(r.p);
        }
        free(a.p);
    }
    free(d1); free(d2); free(d3);
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        ptest_buf c, r;
        if (ps_round_trip(P, argv[i], x, n, &c, &r, 20)) {
            fprintf(stderr, "  %s: content %zu, record %zu (container %zu)\n", argv[i], c.n, r.n, n);
            free(c.p); free(r.p);
        }
        free(x);
    }
    return PTEST_DONE();
}
