/* test_roviolua.c - AES (aes.c) against FIPS-197's known answers for all three key sizes, both directions; then the
 * ROVIOAES plugin, version 1: a 48-byte file encrypted by another implementation (Python's cryptography, Seasons' key)
 * decodes to its 7z bytes and is made again; files made here under every key, of sizes that leave 1 to 16 bytes of
 * padding and long enough for several checkpoints, round-trip (whole, in odd pieces, at random places); a file whose
 * padding is not PKCS#7's, one under no known key and one whose size is no multiple of 16 are refused or not
 * recognised; a damaged record is refused; damaged files never crash it.
 *
 * Extra arguments are real encrypted files (read only): each must decode to a 7z archive and be made again.
 */
#include "psimple.h"
#include "aes.h"

static const vg_plugin *P;

static int hexeq(const unsigned char *a, const char *hex)
{
    for (int i = 0; i < 16; ++i) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        if (a[i] != v) return 0;
    }
    return 1;
}

static void case_aes(void)
{
    unsigned char key[32], pt[16], ct[16], back[16];
    for (int i = 0; i < 32; ++i) key[i] = (unsigned char)i;
    for (int i = 0; i < 16; ++i) pt[i] = (unsigned char)(i * 0x11);
    const char *want[3] = { "69c4e0d86a7b0430d8cdb78070b4c55a", "dda97ca4864cdfe06eaf70a0ec0d7191", "8ea2b7ca516745bfeafc49904b496089" };
    for (int k = 0; k < 3; ++k) {
        vg_aes a;
        CHECK(vg_aes_init(&a, key, (size_t)(16 + 8 * k)) == 0);
        vg_aes_encrypt(&a, pt, ct);
        CHECK(hexeq(ct, want[k]));
        vg_aes_decrypt(&a, ct, back);
        CHECK(memcmp(back, pt, 16) == 0);
    }
    vg_aes a;
    CHECK(vg_aes_init(&a, key, 20) == -1);
}

static const char *KEYS[] = { "USCaPQpA4TSNVxMI1v9SK9UC0yZuAnb2", "zePhest5faQuX2S2Apre@4reChAtEvUt", "BIKhRT4ru6v6Y4D5sx9i9tm8jdYV8fKW", "RmgdZ0JenLFgWwkYvCL2lSahFbEhFec4" };

/* plaintext p (n bytes) padded and encrypted under key k, AES-256-CBC, IV zero */
static unsigned char *encrypt(const unsigned char *p, size_t n, int k, size_t *outn, int badpad)
{
    size_t pad = 16 - n % 16, m = n + pad;
    unsigned char *x = malloc(m), prev[16] = { 0 };
    memcpy(x, p, n);
    memset(x + n, (int)pad, pad);
    if (badpad) x[m - 1] = (unsigned char)(pad == 1 ? 2 : pad - 1);
    vg_aes a;
    vg_aes_init(&a, (const unsigned char *)KEYS[k], 32);
    for (size_t i = 0; i < m; i += 16) {
        for (int j = 0; j < 16; ++j) x[i + j] ^= prev[j];
        vg_aes_encrypt(&a, x + i, x + i);
        memcpy(prev, x + i, 16);
    }
    *outn = m;
    return x;
}

static void case_known(void)
{
    static const unsigned char ct[48] = { 0x02, 0x16, 0x3b, 0x7e, 0x76, 0xd3, 0x48, 0x3f, 0x3d, 0x28, 0x95, 0xd8, 0xb4, 0xfc, 0x7d, 0x79,
        0x30, 0x7a, 0xa9, 0x3c, 0xfa, 0x34, 0x3f, 0xc6, 0x9b, 0x55, 0x45, 0x46, 0xbf, 0x50, 0xd7, 0xaf, 0x91, 0xb3, 0x2f, 0x3f, 0x4b, 0x74,
        0xea, 0xd4, 0x14, 0x34, 0x9d, 0x60, 0xe9, 0xbc, 0x9a, 0x03 };
    unsigned char pt[40] = { 0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c };
    memcpy(pt + 6, "0123456789abcdefghijklmnopqrstuvwxyz", 34);
    CHECK(ps_recognise(P, ct, 48) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, ct, 48, &L, err) == VG_OK && L.n == 1 && L.m[0].size == 40 && L.m[0].where == VG_IN_CONTENT && strcmp(L.m[0].path, "data") == 0);
    ps_free_listing(&L);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "known", ct, 48, &c, &r, 50));
    CHECK(c.n == 40 && memcmp(c.p, pt, 40) == 0);
    CHECK(r.n == 16 && r.p[8] == 1);                     /* Seasons' key, no checkpoint */
    free(c.p);
    free(r.p);
}

static void case_made(void)
{
    size_t sizes[] = { 16, 31, 32, 47, 4096 * 16 - 1, 4096 * 16, 4096 * 16 * 3 + 5 };
    for (size_t s = 0; s < sizeof sizes / sizeof *sizes; ++s)
        for (int k = 0; k < 4; ++k) {
            unsigned char *p = ps_bytes(sizes[s], (int)((s + k) % 2));
            memcpy(p, "7z\xbc\xaf\x27\x1c", sizes[s] < 6 ? sizes[s] : 6);
            size_t n;
            unsigned char *x = encrypt(p, sizes[s], k, &n, 0);
            ptest_buf c, r;
            char label[64];
            snprintf(label, sizeof label, "%zu bytes, key %d", sizes[s], k);
            CHECK(ps_recognise(P, x, n) == 1);
            int ok = ps_round_trip(P, label, x, n, &c, &r, 120);
            CHECK(ok && c.n == sizes[s] && memcmp(c.p, p, sizes[s]) == 0);
            CHECK(ok && r.p[8] == k && r.n == 16 + 16 * ((n / 16 - 1) / 4096));
            if (!ok) { free(c.p); free(r.p); free(x); free(p); continue; }
            if (s == 6 && k == 1) {
                ps_hostile_container(P, x, n, 64, 200);
                /* a damaged record is refused, never misread */
                unsigned char *rr = malloc(r.n);
                memcpy(rr, r.p, r.n);
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, c.p, c.n), rd = ptest_reader(&rm, rr, r.n);
                rr[8] = 9;
                CHECK(P->encoder_open(&cr, &rd, label, sizeof label) == NULL);
                rr[8] = 1;
                rr[12] = 7;
                CHECK(P->encoded_size(&cr, &rd, label, sizeof label) == UINT64_MAX);
                rd = ptest_reader(&rm, rr, r.n - 1);
                rr[12] = r.p[12];
                CHECK(P->encoder_open(&cr, &rd, label, sizeof label) == NULL);
                rr[0] = 'X';
                rd = ptest_reader(&rm, rr, r.n);
                CHECK(P->encoder_open(&cr, &rd, label, sizeof label) == NULL);
                free(rr);
            }
            free(c.p);
            free(r.p);
            free(x);
            free(p);
        }
}

static void case_refused(void)
{
    unsigned char *p = ps_bytes(1000, 1);
    memcpy(p, "7z\xbc\xaf\x27\x1c", 6);
    size_t n;
    char err[256] = "";
    listing L;
    unsigned char *x = encrypt(p, 1000, 0, &n, 1);       /* padding not PKCS#7's */
    CHECK(ps_recognise(P, x, n) == 1);
    CHECK(ps_list(P, x, n, &L, err) == VG_ERR && strstr(err, "padding"));
    ps_free_listing(&L);
    ptest_buf c, r;
    CHECK(ps_decode(P, x, n, &c, &r, err) == VG_ERR);
    free(c.p);
    free(r.p);
    free(x);
    p[0] = 'X';                                          /* no 7z inside */
    x = encrypt(p, 1000, 2, &n, 0);
    CHECK(ps_recognise(P, x, n) == 0);
    CHECK(ps_list(P, x, n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    free(x);
    p[0] = '7';
    x = encrypt(p, 1000, 3, &n, 0);
    CHECK(ps_recognise(P, x, n) == 1);
    CHECK(ps_recognise(P, x, n - 1) == 0);               /* not a multiple of 16 */
    CHECK(ps_recognise(P, x, 16) == 0);                  /* too short */
    free(x);
    free(p);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    CHECK(ps_recognise(P, a, n) == 1);
    ptest_buf c, r;
    int ok = ps_round_trip(P, path, a, n, &c, &r, 200);
    CHECK(ok && c.n >= 6 && memcmp(c.p, "7z\xbc\xaf\x27\x1c", 6) == 0);
    fprintf(stderr, "  %s: %zu bytes, key %d, a 7z archive of %zu bytes, record %zu bytes, made again: %s\n", path, n, r.n > 8 ? r.p[8] : -1, c.n, r.n, ok ? "yes" : "NO");
    free(c.p);
    free(r.p);
    free(a);
}

int main(int argc, char **argv)
{
    fprintf(stderr, "AES known answers\n");
    case_aes();
    P = vg_plugin_find("ROVIOAES", 1);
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
