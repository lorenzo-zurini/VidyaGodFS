/* test_gm8data.c - the GM8DATA plugin (Game Maker 8.1 game data with its XOR off): data built here (the 40-byte header,
 * the settings' and the DLL's zlib streams, a game block), the members are the inflated settings and DLL and the game
 * block, everything round-trips bit for bit; a settings stream that does not inflate is not recognised; hostile files and
 * records never crash.
 *
 * Extra arguments are real files (GMDATA's content of an 8.1 game.gmd) to round-trip too.
 */
#include "psimple.h"

#include <zlib.h>

static const vg_plugin *P;

static void zput(ptest_buf *b, const unsigned char *d, size_t n, int level, int with_len)
{
    uLongf cn = compressBound(n);
    unsigned char *z = malloc(cn);
    compress2(z, &cn, d, n, level);
    if (with_len) b_u32(b, (uint32_t)cn);
    b_put(b, z, cn);
    free(z);
}

static void build(ptest_buf *a, const unsigned char *set, size_t sn, const unsigned char *dll, size_t dn, const unsigned char *game, size_t gn)
{
    memset(a, 0, sizeof *a);
    b_u32(a, 0xF7000061u); b_u32(a, 0x00140267u); b_u32(a, 438833879u); b_u32(a, 0x1234); b_u32(a, 331);
    b_zeros(a, 12); b_u32(a, 800);
    zput(a, set, sn, 9, 1);
    b_u32(a, 9); b_put(a, "D3DX8.dll", 9);
    zput(a, dll, dn, 9, 1);
    b_put(a, game, gn);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GM8DATA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *set = ps_bytes(9000, 0), *dll = ps_bytes(40000, 0), *game = ps_bytes(30000, 1);
    ptest_buf a;
    build(&a, set, 9000, dll, 40000, game, 30000);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3 && l.order_ok);
    ptest_buf c, r;
    if (ps_round_trip(P, "8.1 data", a.p, a.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "settings.dat", c.p, set, 9000));
        CHECK(ps_member_is(&l, "D3DX8.dll", c.p, dll, 40000));
        CHECK(ps_member_is(&l, "game.gm8", c.p, game, 30000));
        CHECK(r.n < 600);
        ps_hostile_record(P, &c, &r, a.n, r.n, 100);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, a.n, 150);
    /* the settings stream damaged (as when the XOR is still on): not recognised */
    CHECK(a.p[36] + 256u * a.p[37] > 100);                        /* (the damage below lies inside the settings' stream) */
    a.p[60] ^= 0xA5; a.p[61] ^= 0x5A; a.p[90] ^= 0x77;
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    /* no DLL name after the settings */
    free(a.p);
    build(&a, set, 9000, dll, 40000, game, 30000);
    size_t name_at = a.n - 30000 - 4 - 9 - 4;
    for (size_t i = 0; i < a.n; ++i) if (memcmp(a.p + i, "D3DX8.dll", 9) == 0) { name_at = i - 4; break; }
    a.p[name_at + 4 + 6] = 'x';                                 /* "D3DX8.xll" */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        if (ps_round_trip(P, argv[i], x, n, &c, &r, 20)) {
            fprintf(stderr, "  %s: content %zu, record %zu (container %zu)\n", argv[i], c.n, r.n, n);
            free(c.p); free(r.p);
        }
        free(x);
    }
    free(set); free(dll); free(game);
    return PTEST_DONE();
}
