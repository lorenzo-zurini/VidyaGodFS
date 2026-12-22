/* test_halotea.c - TEA (tea.c) against its published known answers; then the HALOTEA plugin, version 1: a 53-byte file
 * encrypted by another implementation (a Python script, Halo's key) decodes to its body and is made again; files made
 * here of every size mod 8 (so every way the last 8 bytes overlap the last whole block), long ones too, round-trip
 * (whole, in odd pieces, at random places); one whose trailer is not its MD5 keeps the trailer in the record and is
 * made again; one whose trailer is not hex, and short ones, are not recognised; damaged records are refused; damaged
 * files never crash it.
 *
 * Extra arguments are real Halo shader files (read only): each must decode with its MD5 trailer and be made again.
 */
#include "psimple.h"
#include "md5.h"
#include "tea.h"

static const vg_plugin *P;
static const uint32_t KEY[4] = { 0x3FFFFFDDu, 0x00007FC3u, 0x000000E5u, 0x003FFFEFu };

static void case_tea(void)
{
    uint32_t k0[4] = { 0, 0, 0, 0 }, v[2] = { 0, 0 };
    vg_tea_encrypt(k0, v);
    CHECK(v[0] == 0x41EA3A0Au && v[1] == 0x94BAA940u);
    vg_tea_decrypt(k0, v);
    CHECK(v[0] == 0 && v[1] == 0);
    uint32_t k1[4] = { 0x00112233u, 0x44556677u, 0x8899AABBu, 0xCCDDEEFFu }, w[2] = { 0x01234567u, 0x89ABCDEFu };
    vg_tea_encrypt(k1, w);
    CHECK(w[0] == 0x126C6B92u && w[1] == 0xC0653A3Eu);
    vg_tea_decrypt(k1, w);
    CHECK(w[0] == 0x01234567u && w[1] == 0x89ABCDEFu);
}

static void eblk(unsigned char *p)
{
    uint32_t v[2];
    memcpy(v, p, 8);          /* (little-endian host) */
    vg_tea_encrypt(KEY, v);
    memcpy(p, v, 8);
}

/* body + its trailer (the MD5 in hex and a NUL, or `trail` when given), encrypted as Halo does */
static unsigned char *halo_file(const unsigned char *body, size_t m, const unsigned char *trail, size_t *outn)
{
    size_t n = m + 33;
    unsigned char *x = malloc(n), d[16];
    memcpy(x, body, m);
    if (trail) memcpy(x + m, trail, 33);
    else {
        vg_md5_of(body, m, d);
        for (int i = 0; i < 16; ++i) snprintf((char *)x + m + 2 * i, 3, "%02x", d[i]);
        x[m + 32] = 0;
    }
    for (size_t i = 0; i + 8 <= n; i += 8) eblk(x + i);
    if (n % 8) eblk(x + n - 8);
    *outn = n;
    return x;
}

static void case_known(void)
{
    static const unsigned char ct[53] = { 0xe2, 0xf6, 0x37, 0x97, 0x0d, 0x79, 0x81, 0x0e, 0x12, 0x77, 0x2f, 0x33, 0xdf, 0xb8, 0x6c,
        0x98, 0x2b, 0x5b, 0x1b, 0x11, 0xea, 0x2e, 0x2d, 0x85, 0x12, 0x86, 0xe7, 0x2c, 0x37, 0x12, 0xaf, 0x5a, 0x38, 0xec, 0xf7, 0xdc,
        0x97, 0x88, 0x15, 0x57, 0xfe, 0x09, 0xdb, 0xad, 0x47, 0x8f, 0x9a, 0xd8, 0x1a, 0x39, 0x45, 0x58, 0xe6 };
    CHECK(ps_recognise(P, ct, 53) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, ct, 53, &L, err) == VG_OK && L.n == 1 && L.m[0].size == 20 && strcmp(L.m[0].path, "data") == 0);
    ps_free_listing(&L);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "known", ct, 53, &c, &r, 60));
    CHECK(c.n == 20 && memcmp(c.p, "halo shader body 123", 20) == 0 && r.n == 9 && r.p[8] == 0);
    free(c.p);
    free(r.p);
}

static void case_made(void)
{
    size_t sizes[] = { 8, 9, 10, 11, 12, 13, 14, 15, 16, 100, 65536 - 33, 65536 - 30, 65536 + 3, 200001 };
    for (size_t s = 0; s < sizeof sizes / sizeof *sizes; ++s) {
        size_t m = sizes[s], n;
        unsigned char *body = ps_bytes(m, (int)(s % 2)), *x = halo_file(body, m, NULL, &n);
        ptest_buf c, r;
        char label[64];
        snprintf(label, sizeof label, "%zu bytes", n);
        CHECK(ps_recognise(P, x, n) == 1);
        int ok = ps_round_trip(P, label, x, n, &c, &r, 120);
        CHECK(ok && c.n == m && memcmp(c.p, body, m) == 0 && r.n == 9 && r.p[8] == 0);
        if (ok && s == sizeof sizes / sizeof *sizes - 1) {
            ps_hostile_container(P, x, n, 64, 100);
            ps_hostile_record(P, &c, &r, n, 9, 100);
            unsigned char rr[9];
            memcpy(rr, r.p, 9);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rd = ptest_reader(&rm, rr, 9);
            rr[8] = 1;                                   /* says a trailer follows: none does */
            CHECK(P->encoder_open(&cr, &rd, label, sizeof label) == NULL);
            rr[8] = 2;
            CHECK(P->encoded_size(&cr, &rd, label, sizeof label) == UINT64_MAX);
            rr[8] = 0;
            rr[3] = 'X';
            CHECK(P->encoder_open(&cr, &rd, label, sizeof label) == NULL);
        }
        free(c.p);
        free(r.p);
        free(x);
        free(body);
    }
    /* a trailer in hex that is not the body's MD5: kept in the record */
    {
        unsigned char *body = ps_bytes(1001, 1), trail[33];
        memcpy(trail, "0123456789abcdef0123456789abcdef", 32);
        trail[32] = 0;
        size_t n;
        unsigned char *x = halo_file(body, 1001, trail, &n);
        ptest_buf c, r;
        CHECK(ps_recognise(P, x, n) == 1);
        int ok = ps_round_trip(P, "a trailer not its MD5", x, n, &c, &r, 80);
        CHECK(ok && c.n == 1001 && r.n == 42 && r.p[8] == 1 && memcmp(r.p + 9, trail, 33) == 0);
        free(c.p);
        free(r.p);
        free(x);
        free(body);
    }
}

static void case_refused(void)
{
    unsigned char *body = ps_bytes(500, 0), trail[33];
    memset(trail, 'g', 32);                          /* not hex */
    trail[32] = 0;
    size_t n;
    unsigned char *x = halo_file(body, 500, trail, &n);
    char err[256] = "";
    listing L;
    CHECK(ps_recognise(P, x, n) == 0);
    CHECK(ps_list(P, x, n, &L, err) == VG_ERR && strstr(err, "MD5"));
    ps_free_listing(&L);
    ptest_buf c, r;
    CHECK(ps_decode(P, x, n, &c, &r, err) == VG_ERR);
    free(c.p);
    free(r.p);
    memcpy(trail, "0123456789abcdef0123456789abcdef", 32);
    trail[32] = 'x';                                 /* no NUL */
    free(x);
    x = halo_file(body, 500, trail, &n);
    CHECK(ps_recognise(P, x, n) == 0);
    free(x);
    x = halo_file(body, 7, NULL, &n);                /* 40 bytes: too short */
    CHECK(ps_recognise(P, x, n) == 0);
    free(x);
    x = halo_file(body, 500, NULL, &n);
    CHECK(ps_recognise(P, x, n) == 1);
    CHECK(ps_recognise(P, x, n - 1) == 0);           /* cut short */
    free(x);
    free(body);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    CHECK(ps_recognise(P, a, n) == 1);
    ptest_buf c, r;
    int ok = ps_round_trip(P, path, a, n, &c, &r, 60);
    CHECK(ok && r.n == 9);
    fprintf(stderr, "  %s: %zu bytes, content %zu bytes, record %zu bytes (%s), made again: %s\n", path, n, c.n, r.n, r.n == 9 ? "the MD5 made again" : "the trailer kept", ok ? "yes" : "NO");
    free(c.p);
    free(r.p);
    free(a);
}

int main(int argc, char **argv)
{
    fprintf(stderr, "TEA known answers\n");
    case_tea();
    P = vg_plugin_find("HALOTEA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "a file encrypted elsewhere\n");
    case_known();
    fprintf(stderr, "files made here\n");
    case_made();
    fprintf(stderr, "refused\n");
    case_refused();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
