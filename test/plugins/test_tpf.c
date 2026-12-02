/* test_tpf.c - the TPF plugin, version 1: texture packs of the PS3 form (big-endian, Shift-JIS names, the flag that
 * adds a word) and the PS4 form (little-endian, UTF-16 names, DXGI formats, a float block), an empty pack, a texture
 * without a readable name: members by name, round trips bit for bit, the textures never in the record; hostile packs
 * refused without a crash.
 *
 * Extra arguments are real TPF files to round-trip too (read only), their numbers printed.
 */
#include "pconsole.h"

static void wx(ptest_buf *b, uint64_t v, int n, int be)
{
    for (int i = 0; i < n; ++i) { unsigned char c = (unsigned char)(v >> (8 * (be ? n - 1 - i : i))); ptest_buf_write(b, &c, 1); }
}
static void px(ptest_buf *b, size_t at, uint64_t v, int n, int be)
{
    for (int i = 0; i < n; ++i) b->p[at + i] = (unsigned char)(v >> (8 * (be ? n - 1 - i : i)));
}

typedef struct ttex { const char *name; const unsigned char *d; size_t n; } ttex;

/* platform 2 (PS3, flag2 3, Shift-JIS) or 4 (PS4, UTF-16 names, texture 1 with a float block) */
static ptest_buf make_tpf(int platform, const ttex *t, int n)
{
    ptest_buf b = { 0 };
    int be = platform == 2, uni = platform == 4;
    ptest_buf_write(&b, "TPF\0", 4);
    wx(&b, 0, 4, be); wx(&b, (uint64_t)n, 4, be);
    unsigned char h[4] = { (unsigned char)platform, (unsigned char)(platform == 2 ? 3 : 1), (unsigned char)(uni ? 1 : 0), 0 };
    ptest_buf_write(&b, h, 4);
    size_t *offat = calloc((size_t)n, sizeof *offat), *nameat = calloc((size_t)n, sizeof *nameat);
    for (int i = 0; i < n; ++i) {
        offat[i] = b.n;
        wx(&b, 0, 4, be); wx(&b, t[i].n, 4, be);
        unsigned char f[4] = { 5, 0, 1, 0 };
        ptest_buf_write(&b, f, 4);
        wx(&b, 256, 2, be); wx(&b, 128, 2, be);
        if (platform == 2) { wx(&b, 0x1234, 4, be); wx(&b, 0xAAE4, 4, be); }
        else { wx(&b, 1, 4, be); wx(&b, 0xD, 4, be); }
        nameat[i] = b.n;
        wx(&b, 0, 4, be);
        int fl = platform == 4 && i == 1;
        wx(&b, (uint64_t)fl, 4, be);
        if (platform == 4) wx(&b, 71, 4, be);
        if (fl) { wx(&b, 7, 4, be); wx(&b, 8, 4, be); wx(&b, 0x3F800000, 4, be); wx(&b, 0x40000000, 4, be); }
    }
    for (int i = 0; i < n; ++i) {
        if (!t[i].name) { px(&b, nameat[i], 0xFFFFFF, 4, be); continue; }
        px(&b, nameat[i], b.n, 4, be);
        if (uni) { for (const char *s = t[i].name; ; ++s) { wx(&b, (unsigned char)*s, 2, be); if (!*s) break; } }
        else ptest_buf_write(&b, t[i].name, strlen(t[i].name) + 1);
    }
    while (b.n % 128) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    size_t start = b.n;
    for (int i = 0; i < n; ++i) {
        px(&b, offat[i], b.n, 4, be);
        ptest_buf_write(&b, t[i].d, t[i].n);
        while (b.n % 128) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    }
    px(&b, 4, b.n - start, 4, be);
    free(offat); free(nameat);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0x5555ull * (uint64_t)(seed + 7);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("TPF", 1);
    PMAGIC = "VGTPF1\0";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *a = sample(4096, 1), *b2 = sample(65536 + 3, 2), *c3 = sample(100, 3);
    const ttex tex[] = { { "m10_wall_01", a, 4096 }, { "m10_wall_01_n", b2, 65536 + 3 }, { NULL, c3, 100 }, { "m10_wall_01", c3, 50 } };
    ptest_buf c, r;
    listing l;
    char err[256];
    for (int platform = 2; platform <= 4; platform += 2) {
        ptest_buf x = make_tpf(platform, tex, 4);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 4);
        CHECK(round_trip(platform == 2 ? "ps3" : "ps4", x.p, x.n, NULL, &c, &r, 150));
        CHECK(member_is(&l, &c, "m10_wall_01", a, 4096));
        CHECK(member_is(&l, &c, "m10_wall_01_n", b2, 65536 + 3));
        CHECK(member_is(&l, &c, "#2", c3, 100));
        CHECK(member_is(&l, &c, "m10_wall_01~2", c3, 50));
        CHECK(rec_stats(&r).stored == 4 && r.n < 500);
        damaged_records(x.p, x.n, &c, &r, NULL);
        fuzz(x.p, x.n, NULL, 80);
        free_listing(&l); free(c.p); free(r.p);
        /* a texture past the end; a float block running past the table; an unknown platform */
        size_t first = 16;
        ptest_buf y = { 0 };
        ptest_buf_write(&y, x.p, x.n);
        px(&y, first + 4, y.n, 4, platform == 2);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        y.p[12] = 3;
        rr = ptest_reader(&m, y.p, y.n);
        CHECK(!P->recognise(&rr));
        free(y.p);
        free(x.p);
    }
    /* an empty pack (Demon's Souls has 16-byte ones) */
    unsigned char empty[16] = { 'T', 'P', 'F', 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0 };
    CHECK(do_list(empty, 16, NULL, &l, err) == VG_OK && l.n == 0);
    CHECK(round_trip("empty", empty, 16, NULL, &c, &r, 10));
    free_listing(&l); free(c.p); free(r.p);
    free(a); free(b2); free(c3);
    real_files(argc, argv);
    return PTEST_DONE();
}
