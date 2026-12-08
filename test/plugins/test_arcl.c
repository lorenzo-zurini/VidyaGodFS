/* test_arcl.c - the ARCL plugin (Sonic CD 2011's .arc): archives made here, their directory scrambled by a separate
 * writing of the generator ((s * 48271) mod 2^31 - 1 in 64 bits, not Schrage's), list every file (in a folder, empty,
 * padding between files) at its bytes; the generator's first draws for 76 entries are the reference decoder's
 * (arcl.py); a damaged directory, files outside the archive and names without a NUL are refused; damage never crashes.
 *
 * Extra arguments are real .arc files (their member count and bytes are printed; read only).
 */
#include "psimple.h"

static const vg_plugin *P;

static void scramble(unsigned char *d, size_t len, uint32_t n)
{
    uint64_t s = n;
    for (size_t i = 0; i < len; ++i) { s = s * 48271u % 0x7FFFFFFFu; d[i] ^= (unsigned char)(s % 255); }
}

typedef struct af { const char *name; size_t n; size_t pad; } af;

static unsigned char *make_arc(const af *f, int k, size_t *n)
{
    ptest_buf b = { 0 };
    b_put(&b, "ARCL", 4); b_u16(&b, (unsigned)k);
    const size_t dir = b.n;
    for (int i = 0; i < k; ++i) { b_name(&b, f[i].name, 32); b_u32(&b, 0); b_u32(&b, 0); }
    for (int i = 0; i < k; ++i) {
        p32(b.p + dir + 0x28 * i + 32, (uint32_t)b.n);
        p32(b.p + dir + 0x28 * i + 36, (uint32_t)f[i].n);
        for (size_t j = 0; j < f[i].n; ++j) b_u8(&b, (unsigned)(i * 37 + j * 11));
        b_zeros(&b, f[i].pad);
    }
    scramble(b.p + dir, 0x28u * (size_t)k, (uint32_t)k);
    *n = b.n;
    return b.p;
}

static void case_archive(void)
{
    const af f[] = { { "sounds/BackButton.wav", 3000, 1 }, { "Font18.fnt", 700, 0 }, { "help/sub/Background.png", 5000, 2 }, { "empty", 0, 0 } };
    size_t n;
    unsigned char *a = make_arc(f, 4, &n);
    CHECK(ps_recognise(P, a, n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
    const size_t at0 = 6 + 4 * 0x28;
    unsigned char *w = malloc(5000);
    for (size_t j = 0; j < 3000; ++j) w[j] = (unsigned char)(j * 11);
    CHECK(ps_member_is(&L, "sounds/BackButton.wav", a, w, 3000));
    for (size_t j = 0; j < 5000; ++j) w[j] = (unsigned char)(2 * 37 + j * 11);
    CHECK(ps_member_is(&L, "help/sub/Background.png", a, w, 5000));
    CHECK(ps_member_is(&L, "empty", a, w, 0));
    const lmember *m = ps_find(&L, "Font18.fnt");
    CHECK(m && m->where == VG_IN_CONTAINER && m->at == at0 + 3001 && m->size == 700);
    CHECK(L.n == 7);    /* four files, three folders */
    ps_free_listing(&L);
    /* refused: a file past the end, a file inside the directory, a name filling its 32 bytes, a count too big */
    unsigned char *x = malloc(n);
    for (int k = 0; k < 4; ++k) {
        memcpy(x, a, n);
        unsigned char *e = x + 6 + 0x28 * 2;
        scramble(x + 6, 4 * 0x28, 4);                       /* in the clear */
        if (k == 0) p32(e + 36, 6000);
        if (k == 1) p32(e + 32, 10);
        if (k == 2) memset(e, 'A', 32);
        scramble(x + 6, 4 * 0x28, 4);
        if (k == 3) x[4] = 200;
        CHECK(ps_recognise(P, x, n) == 0 && ps_list(P, x, n, &L, err) != VG_OK);
    }
    /* random damage never crashes */
    for (int k = 0; k < 2000; ++k) {
        memcpy(x, a, n);
        for (int j = 0; j < 3; ++j) x[ps_rnd() % (at0 + 8)] = (unsigned char)ps_rnd();
        const size_t xn = k % 7 == 3 ? (size_t)(ps_rnd() % n) : n;
        if (ps_recognise(P, x, xn) == 1 && ps_list(P, x, xn, &L, err) == VG_OK) ps_free_listing(&L);
    }
    free(x); free(w); free(a);
}

/* the test's generator gives the reference decoder's first draws for a 76-entry directory (arcl.py's
 * scramble(bytes(12), 76)); case_archive then holds the plugin to the test's generator */
static void case_known_answer(void)
{
    static const unsigned char want[12] = { 0xa6, 0xa2, 0x8d, 0x8a, 0x4b, 0x4b, 0x44, 0xd7, 0x1c, 0xae, 0xd6, 0x08 };
    unsigned char d[12] = { 0 };
    scramble(d, 12, 76);
    CHECK(memcmp(d, want, 12) == 0);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    const int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok && L.order_ok);
    uint64_t bytes = 0;
    for (size_t i = 0; ok && i < L.n; ++i) { bytes += L.m[i].size; CHECK(L.m[i].at + L.m[i].size <= n); }
    fprintf(stderr, "  %s: %zu bytes, %zu members, %llu bytes in no member %s\n", path, n, ok ? L.n : 0, (unsigned long long)(n - bytes), ok ? "" : err);
    if (ok) ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    P = vg_plugin_find("ARCL", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "Sonic CD archives\n");
    case_known_answer();
    case_archive();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
