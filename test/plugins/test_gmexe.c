/* test_gmexe.c - the GMEXE plugin (Game Maker 5, 6 and 7 games): programs built here with each version's layout after
 * random filler (5.x: the header and the substituted data stored; 6.x: the DLL and the game data as zlib streams, the
 * "READY" tag between them; 7.x: the settings with the icon's zlib stream, the DLL, the game data), the members are the
 * runner, the inflated DLL / icon / game data, everything round-trips bit for bit; a game stream no zlib setting makes
 * (hand-made stored blocks) is kept as its tokens and still made again; a damaged stream or a program with no header is
 * not recognised; hostile files and records never crash.
 *
 * Extra arguments are real Game Maker games to round-trip too (read only), their numbers printed.
 */
#include "ppe.h"
#include "vgseg.h"

#include <zlib.h>

static const vg_plugin *P;

static void zput(ptest_buf *b, const unsigned char *d, size_t n, int level)
{
    uLongf cn = compressBound(n);
    unsigned char *z = malloc(cn);
    compress2(z, &cn, d, n, level);
    b_u32(b, (uint32_t)cn);
    b_put(b, z, cn);
    free(z);
}

/* a zlib stream of stored blocks of 1000 bytes (no zlib setting makes it) */
static void zput_stored(ptest_buf *b, const unsigned char *d, size_t n)
{
    ptest_buf s = { 0 };
    b_u8(&s, 0x78); b_u8(&s, 0x01);
    for (size_t at = 0; at < n; at += 1000) {
        size_t k = n - at < 1000 ? n - at : 1000;
        b_u8(&s, at + k == n ? 1 : 0);
        b_u16(&s, (unsigned)k); b_u16(&s, (unsigned)~k & 0xffff);
        b_put(&s, d + at, k);
    }
    uLong ad = adler32(1, d, (uInt)n);
    for (int i = 3; i >= 0; --i) b_u8(&s, (ad >> (8 * i)) & 255);
    b_u32(b, (uint32_t)s.n);
    b_put(b, s.p, s.n);
    free(s.p);
}

static size_t filler_to(ptest_buf *b, size_t at)
{
    while (b->n < at) b_u8(b, (unsigned)ps_rnd());
    return b->n;
}

static void check_round(const char *label, ptest_buf *a, int expect_tokens)
{
    ptest_buf c, r;
    if (!ps_round_trip(P, label, a->p, a->n, &c, &r, 60)) { fprintf(stderr, "  %s failed\n", label); return; }
    vgs_stats st;
    char err[256];
    ptest_mem rm;
    vg_reader rr = ptest_reader(&rm, r.p, r.n);
    CHECK(vgs_record_stats("VGGMEX1", &rr, &st, err, sizeof err) == VG_OK);
    uint64_t other = st.ztokens + st.zmodel + st.z7 + st.raw;
    fprintf(stderr, "  %s: zlib pieces %llu family, %llu other (tokens %llu, model %llu, 7-Zip %llu, raw %llu)\n", label,
            (unsigned long long)st.zfamily, (unsigned long long)other, (unsigned long long)st.ztokens, (unsigned long long)st.zmodel,
            (unsigned long long)st.z7, (unsigned long long)st.raw);
    CHECK(st.raw == 0);
    CHECK(expect_tokens ? other >= 1 && st.zfamily == 1 : other == 0 && st.zfamily == 2);
    ps_hostile_record(P, &c, &r, a->n, r.n, 60);
    free(c.p); free(r.p);
}

static void case_gm5(void)
{
    ptest_buf a;
    size_t E = ppe_make(&a, 2, 3000, NULL);
    size_t H = filler_to(&a, (E + 777) & ~(size_t)3);
    b_u32(&a, 1230500); b_u32(&a, 390); b_u32(&a, 13665); b_u32(&a, 7); b_put(&a, "ABCDEFG", 7);
    unsigned char *d = ps_bytes(20000, 0);
    b_put(&a, d, 20000);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 2 && l.order_ok);
    const lmember *g = ps_find(&l, "game.gmd"), *rn = ps_find(&l, "runner.exe");
    CHECK(g && g->size == a.n - H && rn && rn->size == E && rn->where == VG_IN_CONTENT);
    ptest_buf c, r;
    if (ps_round_trip(P, "gm5", a.p, a.n, &c, &r, 40)) {
        CHECK(c.n == E + (a.n - H) && memcmp(c.p, a.p, E) == 0 && memcmp(c.p + E, a.p + H, a.n - H) == 0);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P, a.p, a.n, a.n, 150);
    /* no header: not this plugin's */
    a.p[H] ^= 1;
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    ps_free_listing(&l);
    free(d); free(a.p);
}

static void build6(ptest_buf *a, size_t *E, const unsigned char *dll, size_t dn, const unsigned char *game, size_t gn, int stored_game)
{
    *E = ppe_make(a, 3, 2500, NULL);
    filler_to(a, (*E + 5000) & ~(size_t)3);
    b_u32(a, 1234321); b_u32(a, 600); b_zeros(a, 12);
    b_u32(a, 9); b_put(a, "D3DX8.dll", 9);
    zput(a, dll, dn, 9);
    b_u32(a, 5); b_put(a, "READY", 5);
    if (stored_game) zput_stored(a, game, gn); else zput(a, game, gn, 6);
}

static void case_gm6(void)
{
    unsigned char *dll = ps_bytes(30000, 0), *game = ps_bytes(50000, 1);
    for (size_t i = 0; i < 50000; i += 3) game[i] = 0;          /* (compressible, a little) */
    ptest_buf a;
    size_t E;
    build6(&a, &E, dll, 30000, game, 50000, 0);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3 && l.order_ok);
    ptest_buf c, r;
    if (ps_round_trip(P, "gm6", a.p, a.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "D3DX8.dll", c.p, dll, 30000));
        CHECK(ps_member_is(&l, "game.gmd", c.p, game, 50000));
        CHECK(ps_member_is(&l, "runner.exe", c.p, a.p, E));
        free(c.p); free(r.p);
    }
    check_round("gm6 family", &a, 0);
    ps_hostile_container(P, a.p, a.n, a.n, 120);
    /* the game stream damaged: no longer a whole stream, not recognised */
    a.p[a.n - 30] ^= 0x55;
    a.p[a.n - 2000] ^= 0x55;
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    ps_free_listing(&l);
    free(a.p);
    /* a game stream no zlib setting makes: its tokens */
    build6(&a, &E, dll, 30000, game, 50000, 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3);
    check_round("gm6 tokens", &a, 1);
    ps_free_listing(&l);
    free(a.p); free(dll); free(game);
}

static void case_gm7(void)
{
    unsigned char *dll = ps_bytes(20000, 0), *game = ps_bytes(40000, 0), *icon = ps_bytes(5000, 2);
    icon[0] = 'B'; icon[1] = 'M';
    ptest_buf a;
    size_t E = ppe_make(&a, 2, 4000, NULL);
    filler_to(&a, (E + 12384) & ~(size_t)3);
    b_u32(&a, 1234321); b_u32(&a, 700); b_u32(&a, 0); b_u32(&a, 702);
    for (int i = 0; i < 20; ++i) b_u32(&a, (uint32_t)(i % 3 == 0));
    b_u32(&a, 0xffffffffu); b_u32(&a, 1);
    zput(&a, icon, 5000, 9);
    for (int i = 0; i < 8; ++i) b_u32(&a, (uint32_t)(i & 1));
    b_u32(&a, 9); b_put(&a, "D3DX8.dll", 9);
    zput(&a, dll, 20000, 9);
    zput(&a, game, 40000, 9);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 4 && l.order_ok);
    ptest_buf c, r;
    if (ps_round_trip(P, "gm7", a.p, a.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "icon.bmp", c.p, icon, 5000));
        CHECK(ps_member_is(&l, "D3DX8.dll", c.p, dll, 20000));
        CHECK(ps_member_is(&l, "game.gmd", c.p, game, 40000));
        CHECK(ps_member_is(&l, "runner.exe", c.p, a.p, E));
        free(c.p); free(r.p);
    }
    /* a version 800 header is not this plugin's */
    a.p[((E + 12384) & ~(size_t)3) + 4] = 0x20; a.p[((E + 12384) & ~(size_t)3) + 5] = 0x03;
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    ps_free_listing(&l);
    free(a.p); free(dll); free(game); free(icon);
}

static void case_gm81(void)
{
    ptest_buf a;
    size_t E = ppe_make(&a, 2, 3000, NULL);
    filler_to(&a, (E + 4000) & ~(size_t)3);
    for (int i = 0; i < 300; ++i) b_u32(&a, (uint32_t)(ps_rnd() & 0x7f7f7f7fu));   /* (no F7 byte: never the pattern) */
    size_t H = a.n;
    b_u32(&a, 0xF7000061u); b_u32(&a, 0x00140267u);
    unsigned char *d = ps_bytes(20000, 1);
    b_put(&a, d, 20000);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 2);
    const lmember *g = ps_find(&l, "game.gmd");
    CHECK(g && g->size == a.n - H);
    ptest_buf c, r;
    if (ps_round_trip(P, "gm81", a.p, a.n, &c, &r, 40)) {
        CHECK(c.n == E + (a.n - H) && memcmp(c.p + E, a.p + H, a.n - H) == 0);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    free(a.p); free(d);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); return; }
    listing l;
    char err[256] = "";
    int ok = ps_list(P, a, n, &l, err) == VG_OK;
    CHECK(ok);
    ptest_buf c, r;
    if (ok && ps_round_trip(P, path, a, n, &c, &r, 20)) {
        fprintf(stderr, "  %s: %zu members, content %zu, record %zu (container %zu)\n", path, l.n, c.n, r.n, n);
        free(c.p); free(r.p);
    }
    if (ok) ps_free_listing(&l);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GMEXE", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    case_gm5();
    case_gm6();
    case_gm7();
    case_gm81();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
