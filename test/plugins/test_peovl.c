/* test_peovl.c - the PEOVL plugin, version 1: Windows programs made here with archives after their sections - a WiX
 * Burn bundle (its .wixburn header; a UX container, the engine's original signature, attached containers; a certificate
 * after them), a 7-Zip self-extractor (a 7z signature header with its CRC, the archive's end from its next header) -
 * list the program and each archive as ranges of the file, in path order. Programs with other overlays, damaged Burn
 * headers, containers past the end and cut files are not this plugin's; random damage never crashes it.
 *
 * Version 2 passes the same cases, and lists a WinRAR self-extractor (a RAR 4 archive after the sections, its main
 * header's CRC right: "archive.rar" and "stub.exe"; a RAR 5 signature too) and a WinZip self-extractor padded with zero
 * bytes (PE or a 16-bit stub: "archive.zip", from byte 0 to the end record's end); version 1 lists neither. A damaged
 * RAR main header, a padding byte that is not zero, and a ZIP without padding (the ZIP plugin's) are not version 2's.
 *
 * Version 3 passes version 2's cases, and lists a cabinet appended after the sections (WiX DTF's self-extracting custom
 * actions: "archive.cab" and "stub.exe"; bytes after the cabinet in no member); versions 1 and 2 list none. A cabinet
 * that runs past the file's end, one the CAB plugin does not recognise (another major version), one whose header's first
 * reserved word is not zero, and a cabinet that does not begin right where the sections end are not version 3's.
 *
 * Extra arguments are real files to list (read only, with version 3): their members are printed.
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

/* a RAR 4 archive: the marker, a main header (CRC-16 right), an end block (rar5: RAR 5's signature instead) */
static void rar4(ptest_buf *b, int rar5)
{
    if (rar5) {
        /* signature, then a main archive header: CRC32, size 3 (vint), type 1, flags 0, archive flags 0 */
        b_put(b, "Rar!\x1A\x07\x01\x00", 8);
        unsigned char h[4] = { 3, 1, 0, 0 };
        b_u32(b, (uint32_t)crc32(0, h, 4)); b_put(b, h, 4);
        for (int k = 0; k < 40; ++k) b_u8(b, (unsigned)(k * 7));
        return;
    }
    b_put(b, "Rar!\x1A\x07\x00", 7);
    unsigned char m[13] = { 0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0 };
    const uint32_t c = (uint32_t)crc32(0, m + 2, 11) & 0xFFFF;
    m[0] = (unsigned char)c; m[1] = (unsigned char)(c >> 8);
    b_put(b, m, 13);
    unsigned char e[7] = { 0, 0, 0x7B, 0x00, 0x40, 7, 0 };
    const uint32_t ce = (uint32_t)crc32(0, e + 2, 5) & 0xFFFF;
    e[0] = (unsigned char)ce; e[1] = (unsigned char)(ce >> 8);
    b_put(b, e, 7);
}

/* a stored ZIP of one file after the bytes already in b (offsets from the file's start), then `pad` bytes of `pv` */
static void zipsfx(ptest_buf *b, size_t pad, unsigned pv)
{
    const char *name = "driver.inf";
    const unsigned char data[] = "[Version]\r\nSignature=\"$CHICAGO$\"\r\n";
    const size_t dn = sizeof data - 1, nl = strlen(name);
    const uint32_t crc = (uint32_t)crc32(0, data, (uInt)dn), lh = (uint32_t)b->n;
    b_u32(b, 0x04034b50); b_u16(b, 10); b_u16(b, 0); b_u16(b, 0); b_u32(b, 0); b_u32(b, crc); b_u32(b, (uint32_t)dn); b_u32(b, (uint32_t)dn);
    b_u16(b, (unsigned)nl); b_u16(b, 0); b_put(b, name, nl); b_put(b, data, dn);
    const uint32_t cd = (uint32_t)b->n;
    b_u32(b, 0x02014b50); b_u16(b, 20); b_u16(b, 10); b_u16(b, 0); b_u16(b, 0); b_u32(b, 0); b_u32(b, crc); b_u32(b, (uint32_t)dn); b_u32(b, (uint32_t)dn);
    b_u16(b, (unsigned)nl); b_u16(b, 0); b_u16(b, 0); b_u16(b, 0); b_u16(b, 0); b_u32(b, 0); b_u32(b, lh); b_put(b, name, nl);
    const uint32_t cds = (uint32_t)b->n - cd;
    b_u32(b, 0x06054b50); b_u16(b, 0); b_u16(b, 0); b_u16(b, 1); b_u16(b, 1); b_u32(b, cds); b_u32(b, cd); b_u16(b, 0);
    for (size_t k = 0; k < pad; ++k) b_u8(b, k + 1 == pad ? pv : 0);
}

static void case_v2(const vg_plugin *P1, const vg_plugin *P2)
{
    listing l;
    char err[256];
    for (int r5 = 0; r5 < 2; ++r5) {
        ptest_buf b = { 0 };
        program(&b, r5, NULL, 0);
        const size_t ovl = b.n;
        rar4(&b, r5);
        CHECK(ps_recognise(P1, b.p, b.n) == 0);
        CHECK(ps_recognise(P2, b.p, b.n) == 1);
        CHECK(ps_list(P2, b.p, b.n, &l, err) == VG_OK && l.n == 2 && l.order_ok);
        CHECK(member_at(&l, "archive.rar", ovl, b.n - ovl) && member_at(&l, "stub.exe", 0, ovl));
        ps_free_listing(&l);
        ps_hostile_container(P2, b.p, b.n, b.n, 200);
        if (!r5) { b.p[ovl + 7 + 5] ^= 1; CHECK(ps_recognise(P2, b.p, b.n) == 0); }   /* the main header's size: its CRC fails */
        else { b.p[ovl + 6] = 2; CHECK(ps_recognise(P2, b.p, b.n) == 0); }           /* not a RAR signature */
        free(b.p);
    }
    for (int ne = 0; ne < 2; ++ne) {
        ptest_buf b = { 0 };
        if (ne) { b_put(&b, "MZ", 2); b_zeros(&b, 58); b_u32(&b, 64); b_put(&b, "NE", 2); for (int k = 0; k < 1000; ++k) b_u8(&b, (unsigned)(k * 3)); }
        else program(&b, 0, NULL, 0);
        ptest_buf z = { 0 };
        b_put(&z, b.p, b.n);
        zipsfx(&b, 300, 0);
        const size_t end = b.n - 300;
        CHECK(ps_recognise(P1, b.p, b.n) == 0);
        CHECK(ps_recognise(P2, b.p, b.n) == 1);
        CHECK(ps_list(P2, b.p, b.n, &l, err) == VG_OK && l.n == 1 && member_at(&l, "archive.zip", 0, end));
        ps_free_listing(&l);
        const vg_plugin *Z = vg_plugin_find("ZIP", 1);
        CHECK(Z && ps_recognise(Z, b.p, b.n) == 0 && ps_recognise(Z, b.p, end) == 1);   /* (the padding is why ZIP refuses it) */
        ps_hostile_container(P2, b.p, b.n, b.n, 200);
        CHECK(ps_recognise(P2, b.p, end) == 0);   /* no padding: the ZIP plugin's */
        b.p[b.n - 1] = 1;                          /* a padding byte not zero */
        CHECK(ps_recognise(P2, b.p, b.n) == 0);
        b.p[b.n - 1] = 0;
        b.p[end - 22 + 16] ^= 0x40;                /* the central directory's offset: ZIP refuses the archive */
        CHECK(ps_recognise(P2, b.p, b.n) == 0);
        zipsfx(&z, 1, 0);                          /* one byte of padding */
        CHECK(ps_recognise(P2, z.p, z.n) == 1);
        free(z.p);
        free(b.p);
    }
}

static int show(void *u, const vg_member *m)
{
    (void)u;
    fprintf(stderr, "    %s  %llu bytes at %llu\n", m->path, (unsigned long long)m->size, (unsigned long long)(m->nextents ? m->extents[0].at : 0));
    return VG_OK;
}

/* (version 3) a cabinet header the CAB plugin recognises (format 1.3, its size, its files' table at 44), n bytes */
static void realcab(ptest_buf *b, size_t n, unsigned major)
{
    b_put(b, "MSCF", 4); b_u32(b, 0); b_u32(b, (uint32_t)n); b_u32(b, 0); b_u32(b, 44); b_u32(b, 0);
    b_u8(b, 3); b_u8(b, major); b_u16(b, 1); b_u16(b, 1); b_u16(b, 0); b_u16(b, 0x1234); b_u16(b, 0);
    for (size_t k = 36; k < n; ++k) b_u8(b, (unsigned)(k * 11));
}

static void case_v3(const vg_plugin *P1, const vg_plugin *P2, const vg_plugin *P3)
{
    for (int pe64 = 0; pe64 < 2; ++pe64) {
        ptest_buf b = { 0 };
        program(&b, pe64, NULL, 0);
        const size_t stub = b.n;
        realcab(&b, 5000, 1);
        listing l;
        char err[256];
        CHECK(ps_recognise(P1, b.p, b.n) == 0 && ps_recognise(P2, b.p, b.n) == 0);
        CHECK(ps_recognise(P3, b.p, b.n) == 1);
        P = P3;
        CHECK(ps_list(P3, b.p, b.n, &l, err) == VG_OK && l.n == 2 && l.order_ok);
        CHECK(member_at(&l, "archive.cab", stub, 5000) && member_at(&l, "stub.exe", 0, stub));
        ps_free_listing(&l);
        /* bytes after the cabinet: in no member */
        for (int k = 0; k < 300; ++k) b_u8(&b, 0x5A);
        CHECK(ps_list(P3, b.p, b.n, &l, err) == VG_OK && l.n == 2 && member_at(&l, "archive.cab", stub, 5000));
        ps_free_listing(&l);
        /* a cabinet past the end; another major version; not where the sections end */
        CHECK(ps_recognise(P3, b.p, stub + 4999) == 0 && ps_list(P3, b.p, stub + 4999, &l, err) == VG_ERR);
        ps_free_listing(&l);
        b.p[stub + 25] = 2;
        CHECK(ps_recognise(P3, b.p, b.n) == 0);
        b.p[stub + 25] = 1;
        CHECK(ps_recognise(P3, b.p, b.n) == 1);
        b.p[stub + 4] = 1;   /* (a header's reserved word not zero: no cabinet) */
        CHECK(ps_recognise(P3, b.p, b.n) == 0);
        b.p[stub + 4] = 0;
        ptest_buf c = { 0 };
        program(&c, pe64, NULL, 0);
        b_u8(&c, 0);
        realcab(&c, 5000, 1);
        CHECK(ps_recognise(P3, c.p, c.n) == 0);
        free(c.p);
        free(b.p);
    }
}

int main(int argc, char **argv)
{
    const vg_plugin *P1 = vg_plugin_find("PEOVL", 1), *P2 = vg_plugin_find("PEOVL", 2), *P3 = vg_plugin_find("PEOVL", 3);
    P = argc > 1 ? P3 : P1;
    CHECK(P1 != NULL && P2 != NULL && P3 != NULL);
    if (!P1 || !P2 || !P3) return PTEST_DONE();
    CHECK(P2->nsides == 0 && !P2->decode && !P2->encoder_open);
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
    P = P2;
    fprintf(stderr, "version 2 on version 1's cases\n");
    case_burn(); case_burn_refused(); case_7z(); case_other();
    fprintf(stderr, "version 2: RAR and ZIP self-extractors\n");
    case_v2(P1, P2);
    P = P3;
    fprintf(stderr, "version 3 on version 1's cases\n");
    case_burn(); case_burn_refused(); case_7z(); case_other();
    fprintf(stderr, "version 3: a cabinet appended\n");
    case_v3(P1, P2, P3);
    return PTEST_DONE();
}
