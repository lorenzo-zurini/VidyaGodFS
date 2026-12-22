/* test_advinst.c - the ADVINST plugin, version 1: Advanced Installer EXE packages made here (a bootstrapper, language
 * DLLs stored as they are, a payload and an MSI stored under the 512-byte XOR, one shorter than 512 bytes XORed whole, an
 * empty INI; the file table, the footer ending "ADVINSTSFX"; unsigned, and signed: a PE whose security directory points
 * at a certificate after the footer and its zero padding) list the stub and every file by name, with the XOR undone in
 * the content, and are made again bit for bit from a record of the table, footer and signature. Tables and footers that
 * do not read are refused; damaged containers and records never crash.
 *
 * Extra arguments are real packages to code (read only).
 */
#include "plist.h"

static const vg_plugin *P;

typedef struct tf { const char *name; uint32_t kind, b, store; size_t n; unsigned char *d; } tf;

/* a package: the stub (a PE with a security directory when signed), the files, the table, the footer, then (signed)
 * the padding to 8 bytes and a certificate. what: 0 as made; 1 a storage of 3; 2 a gap between two files; 3 the footer's
 * count one short; 4 a footer whose offset field is wrong; 5 a GUID digit that is not hexadecimal; 6 a byte between the
 * last file and the table */
static void package(ptest_buf *b, tf *F, size_t nf, int signed_, int what)
{
    memset(b, 0, sizeof *b);
    b_put(b, "MZ", 2); b_zeros(b, 58); b_u32(b, 64);
    b_put(b, "PE\0\0", 4); b_u16(b, 0x14c); b_u16(b, 0); b_zeros(b, 12); b_u16(b, 224); b_u16(b, 0x102);
    const size_t opt = b->n;
    b_u16(b, 0x10b); b_zeros(b, 222);
    for (int k = 0; k < 700; ++k) b_u8(b, (unsigned)(k * 7 + 3));
    const uint32_t first = (uint32_t)b->n;
    uint32_t at[16];
    for (size_t i = 0; i < nf; ++i) {
        if (what == 2 && i == 2) b_u8(b, 0x55);
        at[i] = (uint32_t)b->n;
        for (size_t k = 0; k < F[i].n; ++k) b_u8(b, (F[i].store == 2 && k < 512) ? F[i].d[k] ^ 0xFFu : F[i].d[k]);
    }
    if (what == 6) b_u8(b, 0x66);
    const uint32_t table = (uint32_t)b->n;
    for (size_t i = 0; i < nf; ++i) {
        const size_t nl = strlen(F[i].name);
        b_u32(b, F[i].kind); b_u32(b, F[i].b); b_u32(b, what == 1 && i == 1 ? 3 : F[i].store); b_u32(b, (uint32_t)F[i].n); b_u32(b, at[i]);
        b_u32(b, (uint32_t)nl);
        for (size_t k = 0; k < nl; ++k) b_u16(b, (unsigned char)F[i].name[k]);
    }
    const uint32_t fo = (uint32_t)b->n;
    b_u32(b, 0); b_u32(b, what == 4 ? fo + 1 : fo); b_u32(b, (uint32_t)nf - (what == 3)); b_u32(b, 100); b_u32(b, fo); b_u32(b, table); b_u32(b, first);
    b_put(b, what == 5 ? "0F9CC2E881E8483D9B13E66772E8388G" : "0F9CC2E881E8483D9B13E66772E83888", 32);
    b_u32(b, 0x21A);
    b_put(b, "ADVINSTSFX", 10);
    if (signed_) {
        while (b->n % 8) b_u8(b, 0);
        const uint32_t cert = (uint32_t)b->n, cn = 64;
        b_u32(b, cn); b_u16(b, 0x200); b_u16(b, 2);
        for (uint32_t k = 8; k < cn; ++k) b_u8(b, (unsigned)(k * 11));
        p32(b->p + opt + 96 + 32, cert); p32(b->p + opt + 96 + 36, cn);
    }
}

static void files(tf *F)
{
    static const char *names[6] = { "1033.dll", "1049.dll", "decoder.dll", "ABC123\\FILES.7z", "ABC123\\small.bin", "Game_1.0.ini" };
    static const uint32_t kinds[6] = { 5, 5, 2, 8, 3, 0 }, bs[6] = { 12, 12, 8, 6, 7, 3 }, st[6] = { 0, 0, 0, 2, 2, 0 };
    static const size_t ns[6] = { 3000, 2500, 1200, 9000, 100, 0 };
    for (int i = 0; i < 6; ++i) {
        F[i].name = names[i]; F[i].kind = kinds[i]; F[i].b = bs[i]; F[i].store = st[i]; F[i].n = ns[i];
        F[i].d = ps_bytes(ns[i], i & 1);
        if (i == 3) memcpy(F[i].d, "7z\xBC\xAF\x27\x1C", 6);
    }
}

static void case_package(int signed_)
{
    tf F[6];
    files(F);
    ptest_buf a, c, r;
    package(&a, F, 6, signed_, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, signed_ ? "a signed package" : "an unsigned package", a.p, a.n, &c, &r, 60)) {
        listing l;
        char err[256] = "";
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(ps_member_is(&l, "stub.exe", c.p, a.p, 4 + 60 + 4 + 20 + 224 + 700));
        for (int i = 0; i < 6; ++i) {
            char nm[64];
            snprintf(nm, sizeof nm, "%s", F[i].name);
            for (char *q = nm; *q; ++q) if (*q == '\\') *q = '/';
            CHECK(ps_member_is(&l, nm, c.p, F[i].d, F[i].n));
        }
        CHECK(c.n == 4 + 60 + 4 + 20 + 224 + 700 + 3000 + 2500 + 1200 + 9000 + 100);
        fprintf(stderr, "  %zu bytes, content %zu, record %zu\n", a.n, c.n, r.n);
        CHECK(r.n < 600);
        /* the content holds the files un-XORed: the payload's first bytes are its 7z signature */
        const lmember *m = ps_find(&l, "ABC123/FILES.7z");
        CHECK(m && memcmp(c.p + m->at, "7z\xBC\xAF\x27\x1C", 6) == 0);
        ps_hostile_record(P, &c, &r, a.n, r.n, 100);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P, a.p, a.n, a.n, 120);
    free(a.p);
    for (int w = 1; w <= 6; ++w) {
        package(&a, F, 6, signed_, w);
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        char err[256] = "";
        CHECK(ps_decode(P, a.p, a.n, &c, &r, err) == VG_ERR && strstr(err, "advinst"));
        free(c.p); free(r.p); free(a.p);
    }
    /* signed: the footer must end before the certificate's padding; a padding byte that is not zero is refused */
    if (signed_) {
        package(&a, F, 6, 1, 0);
        size_t s = 0;
        for (size_t i = a.n - 80; i + 10 <= a.n; ++i) if (!memcmp(a.p + i, "ADVINSTSFX", 10)) s = i;
        if (s + 10 < a.n - 64) { a.p[s + 10] = 1; CHECK(ps_recognise(P, a.p, a.n) == 0); }
        free(a.p);
    }
    for (int i = 0; i < 6; ++i) free(F[i].d);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = pl_read_spec(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 20)) { fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", path, n, c.n, r.n); free(c.p); free(r.p); }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ADVINST", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    for (int i = 1; i < argc; ++i) real(argv[i]);
    if (argc > 1) return PTEST_DONE();
    fprintf(stderr, "an unsigned package\n");
    case_package(0);
    fprintf(stderr, "a signed package\n");
    case_package(1);
    CHECK(ps_recognise(P, (const unsigned char *)"MZ", 2) == 0);
    return PTEST_DONE();
}
