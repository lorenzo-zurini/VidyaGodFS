/* test_peovl.c - the PEOVL plugin, version 1: Windows programs made here with archives after their sections - a WiX
 * Burn bundle (its .wixburn header; a UX container, the engine's original signature, attached containers; a certificate
 * after them), a 7-Zip self-extractor (a 7z signature header with its CRC, the archive's end from its next header) -
 * list the program and each archive as ranges of the file, in path order. Programs with other overlays, damaged Burn
 * headers, containers past the end and cut files are not this plugin's; random damage never crashes it.
 *
 * Extra arguments are real files to list (read only): their members are printed.
 */
#include "psimple.h"

#include <zlib.h>

static const vg_plugin *P;

/* a PE32 program: headers, then `nsec` sections of 512 bytes each (one of them .wixburn holding `burn`, when given) */
static void program(ptest_buf *b, int pe64, const unsigned char *burn, size_t burn_n)
{
    const unsigned nsec = burn ? 3 : 2, opt = pe64 ? 240 : 224;
    b_put(b, "MZ", 2); b_zeros(b, 58); b_u32(b, 64);
    b_put(b, "PE\0\0", 4);
    b_u16(b, pe64 ? 0x8664 : 0x14c); b_u16(b, nsec); b_zeros(b, 12); b_u16(b, opt); b_u16(b, 0x102);
    size_t o = b->n;
    b_u16(b, pe64 ? 0x20b : 0x10b); b_zeros(b, opt - 2);
    (void)o;
    const char *names[3] = { ".text", burn ? ".wixburn" : ".rsrc", ".rsrc" };
    for (unsigned i = 0; i < nsec; ++i) {
        b_name(b, names[i], 8);
        b_u32(b, 512); b_u32(b, 0x1000 * (i + 1)); b_u32(b, 512); b_u32(b, 512 * (i + 1)); b_zeros(b, 16);
    }
    b_zeros(b, 512 - b->n);
    for (unsigned i = 0; i < nsec; ++i) {
        size_t s = b->n;
        if (burn && i == 1) b_put(b, burn, burn_n);
        else for (unsigned k = 0; k < 512; ++k) b_u8(b, (unsigned)(i * 31 + k));
        b_zeros(b, 512 - (b->n - s));
    }
}

/* a fake cabinet of n bytes ("MSCF" first: PEOVL only looks at that) */
static void cab(ptest_buf *b, size_t n, unsigned seed)
{
    b_put(b, "MSCF", 4);
    for (size_t k = 4; k < n; ++k) b_u8(b, (unsigned)(k * seed));
}

/* a Burn bundle: stub, UX container, (padding to 8, the original signature), attached containers, certificate */
static void bundle(ptest_buf *b, int pe64, unsigned ncont, const size_t *sizes, size_t sig_n, size_t cert_n)
{
    unsigned char w[512];
    memset(w, 0, sizeof w);
    p32(w, 0x00F14300u); p32(w + 4, 2);
    for (int k = 0; k < 16; ++k) w[8 + k] = (unsigned char)(0xA0 + k);
    uint32_t stub = pe64 ? 2048 : 2048;   /* three sections of 512 after 512 bytes of headers */
    p32(w + 24, stub);
    p32(w + 40, 1); p32(w + 44, ncont);
    for (unsigned i = 0; i < ncont; ++i) p32(w + 48 + 4 * i, (uint32_t)sizes[i]);
    uint32_t sig_at = (uint32_t)((stub + sizes[0] + 7) & ~(size_t)7);
    if (sig_n) { p32(w + 32, sig_at); p32(w + 36, (uint32_t)sig_n); }
    program(b, pe64, w, sizeof w);
    CHECK(b->n == stub);
    cab(b, sizes[0], 3);
    if (sig_n) { b_zeros(b, sig_at - b->n); for (size_t k = 0; k < sig_n; ++k) b_u8(b, 0x30 + (unsigned)k); }
    for (unsigned i = 1; i < ncont; ++i) cab(b, sizes[i], 5 + i);
    for (size_t k = 0; k < cert_n; ++k) b_u8(b, 0x55);
}

/* a 7-Zip self-extractor: the program, then a 7z archive (signature header right; `body` bytes, then a next header of
 * `nh` bytes), then `after` bytes */
static void sfx7z(ptest_buf *b, size_t body, size_t nh, size_t after)
{
    program(b, 0, NULL, 0);
    unsigned char h[32] = { '7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4 };
    for (int k = 0; k < 8; ++k) { h[12 + k] = (unsigned char)((uint64_t)body >> (8 * k)); h[20 + k] = (unsigned char)((uint64_t)nh >> (8 * k)); }
    p32(h + 28, 0x12345678u);
    p32(h + 8, (uint32_t)crc32(0, h + 12, 20));
    b_put(b, h, 32);
    for (size_t k = 0; k < body + nh; ++k) b_u8(b, (unsigned)(k * 13));
    for (size_t k = 0; k < after; ++k) b_u8(b, 0xEE);
}

static int member_at(const listing *l, const char *path, uint64_t at, uint64_t n)
{
    const lmember *m = ps_find(l, path);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return 0; }
    if (m->at != at || m->size != n || m->where != VG_IN_CONTAINER || m->kind != VG_FILE || m->nx != (n ? 1u : 0u)) {
        fprintf(stderr, "  %s at %llu+%llu, want %llu+%llu\n", path, (unsigned long long)m->at, (unsigned long long)m->size, (unsigned long long)at, (unsigned long long)n);
        return 0;
    }
    return 1;
}

static void case_burn(void)
{
    for (int pe64 = 0; pe64 < 2; ++pe64) {
        const size_t sizes[3] = { 3001, 50000, 777 };
        ptest_buf b = { 0 };
        bundle(&b, pe64, 3, sizes, 1234, 900);
        CHECK(ps_recognise(P, b.p, b.n) == 1);
        listing l;
        char err[256];
        CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 4 && l.order_ok);
        uint64_t sig_at = (2048 + 3001 + 7) & ~7ull, c1 = sig_at + 1234;
        CHECK(member_at(&l, "stub.exe", 0, 2048));
        CHECK(member_at(&l, "container0.cab", 2048, 3001));
        CHECK(member_at(&l, "container1.cab", c1, 50000));
        CHECK(member_at(&l, "container2.cab", c1 + 50000, 777));
        CHECK(memcmp(b.p + c1, "MSCF", 4) == 0);
        ps_free_listing(&l);
        if (!pe64) ps_hostile_container(P, b.p, b.n, 2600, 400);
        free(b.p);
    }
    /* no original signature: the attached container right after the UX container */
    {
        const size_t sizes[2] = { 4000, 9000 };
        ptest_buf b = { 0 };
        bundle(&b, 0, 2, sizes, 0, 0);
        listing l;
        char err[256];
        CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 3);
        CHECK(member_at(&l, "container1.cab", 2048 + 4000, 9000));
        ps_free_listing(&l);
        free(b.p);
    }
    /* twelve containers: path order puts container10.cab and container11.cab before container2.cab */
    {
        size_t sizes[12];
        for (int i = 0; i < 12; ++i) sizes[i] = 100 + (size_t)i;
        ptest_buf b = { 0 };
        bundle(&b, 0, 12, sizes, 0, 0);
        listing l;
        char err[256];
        CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 13 && l.order_ok);
        CHECK(l.n == 13 && strcmp(l.m[1].path, "container1.cab") == 0 && strcmp(l.m[2].path, "container10.cab") == 0 && strcmp(l.m[4].path, "container2.cab") == 0);
        ps_free_listing(&l);
        free(b.p);
    }
}

static void case_burn_refused(void)
{
    const size_t sizes[2] = { 3001, 5000 };
    ptest_buf b = { 0 };
    bundle(&b, 0, 2, sizes, 64, 0);
    unsigned char *x = malloc(b.n);
    const size_t w = 1024;   /* the .wixburn section's raw data */
    struct { size_t at; unsigned char v; const char *why; } bad[] = {
        { w + 0, 0x01, "magic" }, { w + 4, 3, "version" }, { w + 40, 2, "format" }, { w + 44, 0, "no containers" },
        { w + 24, 0x10, "stub size not the overlay" }, { 2048 + 1, 'X', "container 0 not a cabinet" },
        { w + 33, 0x40, "signature far after container 0" }, { w + 50, 0x7f, "container 0 past the end" },
    };
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; ++k) {
        memcpy(x, b.p, b.n);
        x[bad[k].at] = bad[k].v;
        int r = ps_recognise(P, x, b.n);
        CHECK(r == 0);
        if (r) fprintf(stderr, "  recognised with a damaged Burn header: %s\n", bad[k].why);
    }
    /* the program's sections end before the stub size the header gives (its last section 256 bytes, not 512): refused,
     * even though a cabinet begins at the stub size */
    memcpy(x, b.p, b.n);
    x[64 + 24 + 224 + 2 * 40 + 16] = 0; x[64 + 24 + 224 + 2 * 40 + 17] = 1;
    CHECK(ps_recognise(P, x, b.n) == 0);
    /* cut inside the last container */
    CHECK(ps_recognise(P, b.p, b.n - 10) == 0);
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n - 10, &l, err) == VG_ERR && strstr(err, "peovl"));
    ps_free_listing(&l);
    free(x);
    free(b.p);
}

static void case_7z(void)
{
    ptest_buf b = { 0 };
    sfx7z(&b, 40000, 99, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 2 && l.order_ok);
    CHECK(member_at(&l, "archive.7z", 1536, 32 + 40000 + 99));
    CHECK(member_at(&l, "stub.exe", 0, 1536));
    ps_free_listing(&l);
    free(b.p);
    /* bytes after the archive are in no member */
    b.p = NULL; b.n = b.cap = 0;
    sfx7z(&b, 500, 20, 333);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 2 && member_at(&l, "archive.7z", 1536, 552));
    ps_free_listing(&l);
    ps_hostile_container(P, b.p, b.n, 1600, 300);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    x[1536 + 15] ^= 1;   /* the start header's CRC */
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n);
    x[1536 + 29] ^= 1;   /* the next header's CRC: the start header's CRC no longer holds */
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n);
    x[1536 + 6] = 1;     /* major version 1 */
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 1536 + 32 + 500) == 0);   /* the next header past the end */
    free(x);
    free(b.p);
}

static void case_other(void)
{
    ptest_buf b = { 0 };
    program(&b, 0, NULL, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 0);   /* no overlay */
    b_put(&b, "PK\x03\x04", 4);
    unsigned char *junk = ps_bytes(100, 1);
    b_put(&b, junk, 100);
    free(junk);
    CHECK(ps_recognise(P, b.p, b.n) == 0);   /* a zip overlay: not this plugin's */
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_ERR);
    ps_free_listing(&l);
    b.p[0] = 'Z';
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 100) == 0);
    free(b.p);
}

static int show(void *u, const vg_member *m)
{
    (void)u;
    fprintf(stderr, "    %s  %llu bytes at %llu\n", m->path, (unsigned long long)m->size, (unsigned long long)(m->nextents ? m->extents[0].at : 0));
    return VG_OK;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PEOVL", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n;
            unsigned char *a = ptest_slurp(argv[i], &n);
            if (!a) { CHECK(0); continue; }
            ptest_mem m;
            vg_reader r = ptest_reader(&m, a, n);
            char err[256] = "";
            fprintf(stderr, "  %s (%zu bytes):\n", argv[i], n);
            int ok = P->recognise(&r) == 1 && P->list(&r, show, NULL, err, sizeof err) == VG_OK;
            CHECK(ok);
            if (!ok) fprintf(stderr, "    refused: %s\n", err);
            free(a);
        }
        return PTEST_DONE();
    }
    fprintf(stderr, "Burn bundles\n");
    case_burn();
    fprintf(stderr, "damaged Burn headers\n");
    case_burn_refused();
    fprintf(stderr, "7-Zip self-extractors\n");
    case_7z();
    fprintf(stderr, "other programs\n");
    case_other();
    return PTEST_DONE();
}
