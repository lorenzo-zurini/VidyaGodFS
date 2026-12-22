/* test_fead.c - the FEAD plugin (NetOpSystems' FEAD Optimizer packages). A package is built here: a small PE, then a NOS
 * archive (a 7z archive's bytes under "NOS AG" and its version field) stored through the byte transform, then a trailer.
 * It decodes, its payload.7z is the standard 7z file, and it is made again bit for bit. Not recognised: a start header
 * whose CRC does not hold, an archive past the end. Damage never crashes.
 *
 * Extra arguments are real packages: each is decoded and made again bit for bit. */
#include "ppe.h"

#include <zlib.h>

static const vg_plugin *P;

static unsigned char ror1(unsigned char b) { return (unsigned char)(b >> 1 | b << 7); }
static unsigned char rol1(unsigned char b) { return (unsigned char)(b << 1 | b >> 7); }

static void make(ptest_buf *a, ptest_buf *z7, int damage)
{
    ppe_make(a, 1, 0x300, NULL);
    /* a 7z-shaped archive: 32-byte start header, 300 bytes of packed data, a 40-byte next header */
    unsigned char next[40];
    for (int i = 0; i < 40; ++i) next[i] = (unsigned char)(i * 7 + 1);
    ptest_buf s = { 0 };
    b_put(&s, "7z\xbc\xaf\x27\x1c", 6); b_u8(&s, 0); b_u8(&s, 4);
    unsigned char sh[20];
    for (int i = 0; i < 8; ++i) sh[i] = (unsigned char)(300 >> (8 * i));
    for (int i = 0; i < 8; ++i) sh[8 + i] = (unsigned char)(40 >> (8 * i));
    uint32_t nc = (uint32_t)crc32(0L, next, 40);
    for (int i = 0; i < 4; ++i) sh[16 + i] = (unsigned char)(nc >> (8 * i));
    b_u32(&s, (uint32_t)crc32(0L, sh, 20) ^ (damage == 1));
    b_put(&s, sh, 20);
    for (int i = 0; i < 300; ++i) b_u8(&s, (unsigned)(i * 13 + (i >> 3)));
    b_put(&s, next, 40);
    *z7 = s;
    /* the NOS archive: "NOS AG", the version field, the rest of the 7z after its 8-byte signature; transformed */
    ptest_buf n = { 0 };
    b_put(&n, "NOS AG", 6); b_put(&n, damage == 3 ? "\x01\x00\x03\x07" : "\x01\x00\x02\xff", 4);   /* (3: another version field, kept by the record) */ b_put(&n, s.p + 8, s.n - 8);
    for (size_t i = 0; i < n.n; ++i) n.p[i] = rol1((unsigned char)(rol1(n.p[i]) - 0xB2));
    b_put(a, n.p, damage == 2 ? n.n - 10 : n.n);
    if (damage != 2) b_put(a, "dialog settings trailer", 23);
    free(n.p);
    (void)ror1;
}

static void cases(void)
{
    ptest_buf a, z, c, r;
    make(&a, &z, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, "FEAD", a.p, a.n, &c, &r, 30)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3);
        CHECK(ps_member_is(&l, "payload.7z", c.p, z.p, z.n) && ps_member_is(&l, "trailer.bin", c.p, "dialog settings trailer", 23));
        CHECK(ps_find(&l, "stub.exe") && ps_find(&l, "stub.exe")->size == 0x800);
        ps_hostile_record(P, &c, &r, a.n, r.n, 100);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P, a.p, a.n, a.n, 200);
    free(a.p); free(z.p);
    make(&a, &z, 3);
    CHECK(ps_round_trip(P, "FEAD, another version field", a.p, a.n, &c, &r, 5));
    free(c.p); free(r.p); free(a.p); free(z.p);
    for (int d = 1; d <= 2; ++d) { make(&a, &z, d); CHECK(ps_recognise(P, a.p, a.n) == 0); free(a.p); free(z.p); }
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 40)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a, n, &l, err) == VG_OK && l.order_ok);
        fprintf(stderr, "%s: %zu bytes, %zu members, content %zu, record %zu (%.2f%%):", path, n, l.n, c.n, r.n, 100.0 * (double)r.n / (double)n);
        for (size_t i = 0; i < l.n; ++i) fprintf(stderr, " [%s %llu]", l.m[i].path, (unsigned long long)l.m[i].size);
        fprintf(stderr, "\n");
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("FEAD", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) cases();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
