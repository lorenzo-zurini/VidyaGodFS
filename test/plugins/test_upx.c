/* test_upx.c - the UPX plugin (UPX-packed programs). Packed programs are built here: a PE whose header page ends with
 * the 32-byte pack header ("UPX!", version, format 9, method, level, the Adler-32 sums and lengths, the filter and its
 * cto), the packed stream right after it (NRV2B, NRV2D or NRV2E at 32, 8 or 16-bit words: pnrv.h's encoder, or LZMA with
 * UPX's two property bytes), then a stub and resources. Code with E8/E9 calls goes through filter 0x26 first (its scan
 * and address bounds), and the content must be the code as it was. Each decodes and is made again bit for bit; its
 * member is the unpacked program. An LZMA stream is kept. Not recognised: a packed stream whose Adler-32 is not the
 * header's, an unknown method. Damaged programs and records never crash.
 *
 * Extra arguments are real packed programs: each is decoded and made again bit for bit. */
#include "pnrv.h"
#include "ppe.h"
#include "lzmaenc.h"

#include <zlib.h>

static const vg_plugin *P;

static unsigned char CODE[24000];

static void code_init(void)
{
    for (size_t i = 0; i < sizeof CODE; ++i) CODE[i] = (unsigned char)("\x55\x8b\xec\x83\xec\x10\x53\x56\x57\x90"[i % 10]);
    /* calls and jumps every so often: relative operands inside the code (converted) and far ones (not) */
    for (size_t i = 100; i + 5 < 16000; i += 37) {
        CODE[i] = (i % 3) ? 0xE8 : 0xE9;
        uint32_t rel = (uint32_t)((i * 7) % 15000) - (uint32_t)i;
        if (i % 11 == 0) rel = 0x40000000u;
        for (int k = 0; k < 4; ++k) CODE[i + 1 + k] = (unsigned char)(rel >> (8 * k));
    }
    for (size_t i = 16000; i < sizeof CODE; ++i) CODE[i] = (unsigned char)(i * 31 >> 3);
    /* two calls at the address bound: rel + i = 14999 (converted), 15000 (not) */
    {
        size_t at[2] = { 15910, 15960 };
        for (int k = 0; k < 2; ++k) {
            uint32_t rel = (uint32_t)(14999 + k) - (uint32_t)(at[k] + 1);
            CODE[at[k]] = 0xE8;
            for (int j = 0; j < 4; ++j) CODE[at[k] + 1 + (size_t)j] = (unsigned char)(rel >> (8 * j));
            CODE[at[k] + 5] = 0x90;
        }
    }
}

/* filter 0x26 as the packer applies it: scan [0, S), convert E8/E9 whose rel + i is below A */
static void filter26(unsigned char *u, size_t n, uint32_t S, uint32_t A, unsigned cto)
{
    size_t i = 0, lim = S < n ? S : n;
    while (i + 4 < lim) {
        unsigned ch = u[i++];
        while (((ch - 0xE8) & 0xFF) <= 1 && i + 4 <= lim) {
            uint32_t a = (uint32_t)u[i] | (uint32_t)u[i + 1] << 8 | (uint32_t)u[i + 2] << 16 | (uint32_t)u[i + 3] << 24;
            a += (uint32_t)i;
            if (a >= A) break;
            ch = u[i + 4];
            u[i] = (unsigned char)cto; u[i + 1] = (unsigned char)(a >> 16); u[i + 2] = (unsigned char)(a >> 8); u[i + 3] = (unsigned char)a;
            i += 5;
        }
    }
}

/* method: 2..10 NRV, 14 LZMA; filter 0 or 0x26 */
static void make(ptest_buf *a, unsigned method, unsigned filter)
{
    unsigned char *u = malloc(sizeof CODE);
    memcpy(u, CODE, sizeof CODE);
    unsigned cto = 0x0d;
    if (filter) filter26(u, sizeof CODE, 16000, 15000, cto);
    ptest_buf s = { 0 };
    if (method == 14) {
        size_t cap = sizeof CODE * 2, k = cap;
        unsigned char *b = malloc(cap);
        uint8_t pr[5];
        lzma_sdk4_encode(u, sizeof CODE, 1u << 16, 3, 0, 2, 64, 1, 1, 4, 0, pr, b, &k);
        b_u8(&s, (3 << 3) | 2); b_u8(&s, 3); b_put(&s, b, k);
        free(b);
    } else {
        static const int K[3] = { NRV_2B, NRV_2D, NRV_2E }, W[3] = { 32, 8, 16 };
        pnrv_encode(&s, K[(method - 2) / 3], W[(method - 2) % 3], u, sizeof CODE, 0x3000);
    }
    static const char *const names[3] = { "UPX0", "UPX1", ".rsrc" };
    ppe_make(a, 3, 0x300, names);
    /* the pack header in the header page's last 32 bytes, the stream from 0x400 on (over the sections' bytes) */
    a->n = 0x3e0;
    b_put(a, "UPX!", 4); b_u8(a, 13); b_u8(a, 9); b_u8(a, method); b_u8(a, 9);
    b_u32(a, (uint32_t)adler32(adler32(0L, Z_NULL, 0), u, sizeof CODE));   /* (of the bytes packed: the filter's output) */
    b_u32(a, (uint32_t)adler32(adler32(0L, Z_NULL, 0), s.p, (uInt)s.n));
    b_u32(a, (uint32_t)sizeof CODE); b_u32(a, (uint32_t)s.n); b_u32(a, 0x9000);
    b_u8(a, filter); b_u8(a, cto); b_u8(a, 0); b_u8(a, 0x5a);
    b_put(a, s.p, s.n);
    b_put(a, "\x60\xbe stub code \x61\xe9", 15);
    while (a->n % 512) b_u8(a, 0);
    b_put(a, "resources", 9);
    b_zeros(a, 100);
    free(s.p); free(u);
}

static void check_one(const char *label, unsigned method, unsigned filter, int kept)
{
    ptest_buf a, c, r;
    make(&a, method, filter);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, label, a.p, a.n, &c, &r, 20)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 1);
        CHECK(ps_member_is(&l, "unpacked.bin", c.p, CODE, sizeof CODE));
        /* the content is the code as it was, the filter undone */
        CHECK(c.n == sizeof CODE && memcmp(c.p, CODE, sizeof CODE) == 0);
        if (kept) CHECK(r.n > 1000); else CHECK(r.n < a.n);
        fprintf(stderr, "  %s: %zu bytes, record %zu\n", label, a.n, r.n);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a.p);
}

static void cases(void)
{
    code_init();
    check_one("NRV2B 32-bit", 2, 0, 0);
    check_one("NRV2B 32-bit, filter 0x26", 2, 0x26, 0);
    check_one("NRV2B 8-bit", 3, 0x26, 0);
    check_one("NRV2B 16-bit", 4, 0, 0);
    check_one("NRV2D 32-bit, filter 0x26", 5, 0x26, 0);
    check_one("NRV2D 16-bit", 7, 0, 0);
    check_one("NRV2E 32-bit, filter 0x26", 8, 0x26, 0);
    check_one("NRV2E 8-bit", 9, 0, 0);
    check_one("NRV2E 16-bit", 10, 0x26, 0);
    check_one("LZMA (kept), filter 0x26", 14, 0x26, 1);
    /* not recognised: the stream's Adler-32 wrong, an unknown method */
    {
        ptest_buf a;
        make(&a, 8, 0);
        a.p[0x3e0 + 12] ^= 1;
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        a.p[0x3e0 + 12] ^= 1;
        a.p[0x3e0 + 6] = 12;
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        a.p[0x3e0 + 6] = 8;
        CHECK(ps_recognise(P, a.p, a.n) == 1);
        /* the unpacked size one short: refused */
        ptest_buf c, r;
        char err[256] = "";
        a.p[0x3e0 + 16] -= 1;
        CHECK(ps_decode(P, a.p, a.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        free(a.p);
    }
    /* hostile */
    {
        ptest_buf a, c, r;
        make(&a, 8, 0x26);
        ps_hostile_container(P, a.p, a.n, a.n, 80);
        char err[256] = "";
        if (ps_decode(P, a.p, a.n, &c, &r, err) == VG_OK) ps_hostile_record(P, &c, &r, a.n, r.n, 80);
        free(c.p); free(r.p);
        free(a.p);
    }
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
    P = vg_plugin_find("UPX", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) cases();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
