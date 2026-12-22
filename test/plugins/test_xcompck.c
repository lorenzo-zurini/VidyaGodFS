/* test_xcompck.c - the XCOMPCK plugin (X-COM's .PCK sprite packs, side 1: the .TAB index): packs made here (16-bit
 * places as UFO's, 32-bit as Terror from the Deep's, a sprite with a run of 255 empty pixels whose count is 0xFF) list
 * every sprite at its bytes; an index whose places are not the pack's sprites, a pack cut short and a sprite whose end
 * comes early are refused; sprites taller than X-COM's are not recognised; damaged packs never crash.
 *
 * Extra arguments are real pairs "PACK.PCK:PACK.TAB" (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

/* a sprite: rows, then pixels and empty runs, then 0xFF */
static void sprite(ptest_buf *b, unsigned rows, unsigned seed, int big_run)
{
    b_u8(b, rows);
    for (unsigned i = 0; i < 20 + seed % 30; ++i) {
        if (i % 7 == 3) { b_u8(b, 0xFE); b_u8(b, big_run && i == 3 ? 0xFF : 1 + (seed + i) % 40); }
        else b_u8(b, (seed * 31 + i * 7) % 0xFE);
    }
    b_u8(b, 0xFF);
}

static int list_with(const unsigned char *a, size_t n, const unsigned char *t, size_t tn, listing *L, char *err)
{
    ptest_mem m, mt;
    vg_reader r = ptest_reader(&m, a, n), side = ptest_reader(&mt, t, tn);
    memset(L, 0, sizeof *L);
    L->order_ok = L->parents_ok = 1;
    return P->list_sides(&r, &side, ps_collect, L, err, 256);
}

static void case_pack(unsigned w)
{
    ptest_buf b = { 0 }, t = { 0 };
    uint32_t at[12];
    for (unsigned k = 0; k < 12; ++k) {
        at[k] = (uint32_t)b.n;
        if (w == 2) b_u16(&t, at[k]); else b_u32(&t, at[k]);
        sprite(&b, 32 + k % 5, k * 13 + 1, k == 4);   /* (drawn down past row 32, as X-COM's bottom-anchored frames) */
    }
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(list_with(b.p, b.n, t.p, t.n, &L, err) == VG_OK);
    CHECK(L.n == 12 && L.order_ok);
    for (unsigned k = 0; k < 12 && L.n == 12; ++k) {
        const uint32_t e = k + 1 < 12 ? at[k + 1] : (uint32_t)b.n;
        CHECK(L.m[k].where == VG_IN_CONTAINER && L.m[k].at == at[k] && L.m[k].size == e - at[k]);
    }
    CHECK(L.n == 12 && strcmp(L.m[0].path, "0000") == 0 && strcmp(L.m[11].path, "0011") == 0);
    ps_free_listing(&L);
    /* an index that is not this pack's: a place moved, the first not 0, one past the end, the pack cut short */
    unsigned char *x = malloc(t.n);
    memcpy(x, t.p, t.n);
    x[w * 3] = (unsigned char)(x[w * 3] + 1);
    CHECK(list_with(b.p, b.n, x, t.n, &L, err) != VG_OK);
    memcpy(x, t.p, t.n);
    x[0] = 1;
    CHECK(list_with(b.p, b.n, x, t.n, &L, err) != VG_OK);
    memcpy(x, t.p, t.n);
    if (w == 2) { x[t.n - 2] = 0xFF; x[t.n - 1] = 0xFF; } else p32(x + t.n - 4, 0x7FFFFFFF);
    CHECK(list_with(b.p, b.n, x, t.n, &L, err) != VG_OK);
    CHECK(list_with(b.p, b.n - 1, t.p, t.n, &L, err) != VG_OK);
    CHECK(list_with(b.p, b.n, t.p, t.n - 1, &L, err) != VG_OK);
    free(x);
    /* a sprite whose 0xFF comes early: the index no longer gives the pack's sprites */
    unsigned char *y = malloc(b.n);
    memcpy(y, b.p, b.n);
    y[at[2] + 2] = 0xFF;
    CHECK(list_with(y, b.n, t.p, t.n, &L, err) != VG_OK);
    /* random damage never crashes */
    for (int k = 0; k < 500; ++k) {
        memcpy(y, b.p, b.n);
        for (int f = 0; f < 3; ++f) y[ps_rnd() % b.n] = (unsigned char)ps_rnd();
        size_t yn = k % 5 == 1 ? (size_t)(ps_rnd() % b.n) : b.n;
        ptest_mem m;
        vg_reader r = ptest_reader(&m, y, yn);
        (void)P->recognise(&r);
        if (list_with(y, yn, t.p, t.n, &L, err) == VG_OK) ps_free_listing(&L);
    }
    free(y);
    free(b.p);
    free(t.p);
}

/* a single picture with no index (UFOGRAPH's SPK-like ICONS.PCK starts 0xFF 0xFF): not recognised */
static void case_not_pack(void)
{
    const unsigned char spk[] = { 0xFF, 0xFF, 0x00, 0x5A, 0xFE, 0xFF, 0x5D, 0xFD, 0xFF };
    CHECK(ps_recognise(P, spk, sizeof spk) == 0);
    const unsigned char cut[] = { 0x03, 0x10, 0x11, 0xFE };
    CHECK(ps_recognise(P, cut, sizeof cut) == 0);
    /* sprites no X-COM pack holds (Bloodborne's BC1 textures were taken for packs, 12-14): 64 empty rows or more at a
     * sprite's top; more than 64 rows of 32 pixels in all (empty rows, pixels, empty runs). 63 rows and 32 pixels, the
     * most a sprite may make, is one */
    const unsigned char tall[] = { 0x24, 0x21, 0x20, 0x00, 0xFF, 0x55, 0x56, 0x1C, 0xFF, 0x00, 0x00, 0x00, 0xFF };
    CHECK(ps_recognise(P, tall, sizeof tall) == 0);
    CHECK(ps_recognise(P, tall, 5) == 1);
    ptest_buf b = { 0 };
    b_u8(&b, 0);
    for (int k = 0; k < 8; ++k) { b_u8(&b, 0xFE); b_u8(&b, 0xFF); }   /* 8 x 255 = 2040 pixels */
    for (int k = 0; k < 8; ++k) b_u8(&b, 0x11);                      /* 2048 */
    b_u8(&b, 0xFF);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    b.p[b.n - 1] = 0x12; b_u8(&b, 0xFF);                               /* 2049 */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(b.p);
    unsigned char most[34] = { 63 };
    for (int k = 1; k < 33; ++k) most[k] = (unsigned char)k;
    most[33] = 0xFF;
    CHECK(ps_recognise(P, most, sizeof most) == 1);
    most[0] = 64;
    CHECK(ps_recognise(P, most, sizeof most) == 0);
    /* (arc-recognise) a sprite that ends by row 32 is no X-COM frame's (they are drawn from their bottom): 1,024 pixels
     * refused, 1,025 recognised; Far Cry's RGBA layer images, a 4-byte "sprite" a pixel, refused */
    const unsigned char low[] = { 32, 0xFF }, low1[] = { 32, 0x10, 0xFF }, low2[] = { 31, 0xFE, 33, 0xFF };   /* (992 + 33) */
    CHECK(ps_recognise(P, low, sizeof low) == 0);
    CHECK(ps_recognise(P, low1, sizeof low1) == 1);
    CHECK(ps_recognise(P, low2, sizeof low2) == 1);
    unsigned char rgba[4096];
    for (int k = 0; k < 4096; k += 4) { rgba[k] = rgba[k + 1] = rgba[k + 2] = (unsigned char)(10 + k % 20); rgba[k + 3] = 0xFF; }
    CHECK(ps_recognise(P, rgba, sizeof rgba) == 0);
    const unsigned char empty63[] = { 63, 0xFF }, empty64[] = { 64, 0xFF };   /* (empty rows alone: 2016 and 2048 pixels) */
    CHECK(ps_recognise(P, empty63, sizeof empty63) == 1);
    CHECK(ps_recognise(P, empty64, sizeof empty64) == 0);
    unsigned char more[35] = { 63 };
    for (int k = 1; k < 32; ++k) more[k] = (unsigned char)k;           /* 63 rows and 31 pixels */
    more[32] = 0xFE; more[33] = 2; more[34] = 0xFF;                    /* then a run of 2: 2049 */
    CHECK(ps_recognise(P, more, sizeof more) == 0);
}

static void real(const char *spec)
{
    char path[4096];
    snprintf(path, sizeof path, "%s", spec);
    char *colon = strrchr(path, ':');
    if (!colon) { CHECK(0); return; }
    *colon = 0;
    size_t n, tn;
    unsigned char *a = ptest_slurp(path, &n), *t = ptest_slurp(colon + 1, &tn);
    if (!a || !t) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); free(a); free(t); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    const int ok = list_with(a, n, t, tn, &L, err) == VG_OK;
    CHECK(ok);
    uint64_t bytes = 0;
    for (size_t i = 0; i < L.n; ++i) bytes += L.m[i].size;
    CHECK(!ok || bytes == n);
    fprintf(stderr, "  %s: %zu bytes, %zu sprites %s\n", path, n, L.n, ok ? "" : err);
    ps_free_listing(&L);
    free(a);
    free(t);
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    P = vg_plugin_find("XCOMPCK", 1);
    CHECK(P != NULL && P->nsides == 1 && P->list_sides && !P->decode_sides);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "X-COM sprite packs\n");
    case_pack(2);
    case_pack(4);
    case_not_pack();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
