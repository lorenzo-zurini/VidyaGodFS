/* test_sarc.c - the SARC plugin, version 1: archives of both byte orders (Wii U big-endian, Switch little-endian), with
 * named and unnamed nodes, aligned data, an empty file and folders in names: members by name, round trips bit for
 * bit, no file's bytes in the record; hostile archives refused without a crash.
 *
 * Extra arguments are real SARC files to round-trip too (read only), their numbers printed.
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

typedef struct sf { const char *name; const unsigned char *d; size_t n; } sf;

static ptest_buf make_sarc(const sf *f, int n, int be)
{
    ptest_buf b = { 0 };
    ptest_buf_write(&b, "SARC", 4);
    wx(&b, 0x14, 2, be);
    unsigned char bom[2] = { be ? 0xFE : 0xFF, be ? 0xFF : 0xFE };
    ptest_buf_write(&b, bom, 2);
    wx(&b, 0, 4, be); wx(&b, 0, 4, be); wx(&b, 0x100, 2, be); wx(&b, 0, 2, be);
    ptest_buf_write(&b, "SFAT", 4);
    wx(&b, 0xC, 2, be); wx(&b, (uint64_t)n, 2, be); wx(&b, 0x65, 4, be);
    size_t nodes = b.n;
    for (int i = 0; i < n * 16; ++i) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    ptest_buf_write(&b, "SFNT", 4);
    wx(&b, 8, 2, be); wx(&b, 0, 2, be);
    size_t nb = b.n;
    for (int i = 0; i < n; ++i) {
        if (f[i].name) {
            px(&b, nodes + 16 * (size_t)i + 4, 0x01000000u | (uint32_t)((b.n - nb) / 4), 4, be);
            ptest_buf_write(&b, f[i].name, strlen(f[i].name) + 1);
            while ((b.n - nb) % 4) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
        }
        px(&b, nodes + 16 * (size_t)i, 0x1000u + (uint32_t)i, 4, be);
    }
    while (b.n % 0x100) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    size_t data = b.n;
    px(&b, 0x0C, data, 4, be);
    for (int i = 0; i < n; ++i) {
        while (b.n % 0x80) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
        px(&b, nodes + 16 * (size_t)i + 8, b.n - data, 4, be);
        ptest_buf_write(&b, f[i].d, f[i].n);
        px(&b, nodes + 16 * (size_t)i + 12, b.n - data, 4, be);
    }
    px(&b, 8, b.n, 4, be);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0xABCDEFull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("SARC", 1);
    PMAGIC = "VGSARC1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *a = sample(3000, 1), *b2 = sample(40000, 2);
    const sf files[] = { { "Actor/Pack/Enemy_Bokoblin.bxml", a, 3000 }, { "Model/Bokoblin.bfres", b2, 40000 }, { NULL, a, 17 }, { "empty.txt", a, 0 } };
    ptest_buf c, r;
    listing l;
    char err[256];
    for (int be = 0; be <= 1; ++be) {
        ptest_buf x = make_sarc(files, 4, be);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip(be ? "sarc-be" : "sarc-le", x.p, x.n, NULL, &c, &r, 150));
        CHECK(member_is(&l, &c, "Actor/Pack/Enemy_Bokoblin.bxml", a, 3000));
        CHECK(member_is(&l, &c, "Model/Bokoblin.bfres", b2, 40000));
        CHECK(member_is(&l, &c, "0x00001002", a, 17));
        CHECK(member_is(&l, &c, "empty.txt", a, 0));
        CHECK(rec_stats(&r).stored == 3 && r.n < 400);
        damaged_records(x.p, x.n, &c, &r, NULL);
        fuzz(x.p, x.n, NULL, 80);
        free_listing(&l); free(c.p); free(r.p);
        /* a node past the end; a name outside the table; a bad byte order mark */
        ptest_buf y = { 0 };
        ptest_buf_write(&y, x.p, x.n);
        px(&y, 0x20 + 12, y.n, 4, be);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        px(&y, 0x20 + 4, 0x0100FFFFu, 4, be);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        y.p[6] = 0x12;
        rr = ptest_reader(&m, y.p, y.n);
        CHECK(!P->recognise(&rr));
        free(y.p);
        free(x.p);
    }
    free(a); free(b2);
    real_files(argc, argv);
    return PTEST_DONE();
}
