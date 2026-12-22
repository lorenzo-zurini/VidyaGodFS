/* test_deaz.c - the DEAZ plugin (src/plugins/deaz.c): Jazz² Resurrection's packs ("DeaZ").
 *
 * Synthetic packs built here as Jazz² Resurrection writes them ("DeaZ", 1, the directory's length, the directory depth
 * first from an unnamed root, then the data): stored files and raw deflate files (flags 6) the zlib family makes again,
 * nested folders, an empty file; refused: unknown flags, a
 * file outside the data, bytes after the directory's last entry; random damage and damaged records never crash.
 *
 *   vgfs_ptest_deaz                the synthetic tests
 *   vgfs_ptest_deaz FILE…          real packs: listed, decoded and made again bit for bit
 */
#include "pconsole.h"

#include <zlib.h>

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 255); w8(b, (v >> 8) & 255); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static ptest_buf deflated(const unsigned char *d, size_t n, int level)
{
    ptest_buf b = { 0 };
    z_stream s;
    memset(&s, 0, sizeof s);
    deflateInit2(&s, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    b.cap = deflateBound(&s, (uLong)n);
    b.p = malloc(b.cap);
    s.next_in = (unsigned char *)d; s.avail_in = (uInt)n; s.next_out = b.p; s.avail_out = (uInt)b.cap;
    deflate(&s, Z_FINISH);
    b.n = s.total_out;
    deflateEnd(&s);
    return b;
}

static void file(ptest_buf *dir, ptest_buf *data, const char *name, const unsigned char *d, size_t n, int deflate_it, int bad)
{
    ptest_buf z = deflate_it ? deflated(d, n, 9) : (ptest_buf){ 0 };
    w8(dir, deflate_it ? 6 : 2);
    ptest_buf_write(dir, name, strlen(name) + 1);
    w32(dir, (uint32_t)data->n + (bad == 2 ? 1000000u : 0u));
    if (deflate_it) { w32(dir, (uint32_t)z.n); ptest_buf_write(data, z.p, z.n); free(z.p); }
    else { w32(dir, (uint32_t)n); ptest_buf_write(data, d, n); }
}

/* bad: 1 the palette's flags 3, 2 the last file past the data, 3 a byte after the directory */
static ptest_buf make_pak(const unsigned char *a, const unsigned char *b, const unsigned char *c0, int bad)
{
    ptest_buf dir = { 0 }, data = { 0 }, x = { 0 };
    w8(&dir, 1); w8(&dir, 0); w16(&dir, 3);                    /* the root: three children */
    w8(&dir, 1); ptest_buf_write(&dir, "Animations", 11); w16(&dir, 2);
    file(&dir, &data, "Main.palette", a, 1024, 1, 0);
    if (bad == 1) dir.p[dir.n - 8 - 13 - 1] = 3;
    w8(&dir, 1); ptest_buf_write(&dir, "_custom", 8); w16(&dir, 1);
    file(&dir, &data, "font_small.png.font", c0, 455, 1, 0);
    file(&dir, &data, "Diffuse.png", b, 5000, 0, 0);
    file(&dir, &data, "empty.res", a, 0, 0, bad);
    if (bad == 3) w8(&dir, 0);
    ptest_buf_write(&x, "DeaZ", 4); w8(&x, 1); w32(&x, (uint32_t)dir.n);
    ptest_buf_write(&x, dir.p, dir.n); ptest_buf_write(&x, data.p, data.n);
    free(dir.p); free(data.p);
    return x;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DEAZ", 1);
    PMAGIC = "VGDEAZ1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { real_files(argc, argv); return PTEST_DONE(); }
    unsigned char a[1024], b[5000], c0[455];
    for (int i = 0; i < 1024; ++i) a[i] = (unsigned char)(i / 4 * 3);
    for (int i = 0; i < 5000; ++i) b[i] = (unsigned char)(i * 2654435761u >> 13);
    for (int i = 0; i < 455; ++i) c0[i] = (unsigned char)("glyph width height kerning "[i % 27]);
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_pak(a, b, c0, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("deaz", x.p, x.n, NULL, &cont, &rec, 150));
        CHECK(member_is(&l, &cont, "Animations/Main.palette", a, 1024));
        CHECK(member_is(&l, &cont, "Animations/_custom/font_small.png.font", c0, 455));
        CHECK(member_is(&l, &cont, "Diffuse.png", b, 5000));
        CHECK(member_is(&l, &cont, "empty.res", a, 0));
        vgs_stats st = rec_stats(&rec);
        CHECK(st.deflate_family == 2 && st.stored == 1 && st.raw == 0);
        damaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 120);
        free_listing(&l); free(cont.p); free(rec.p);
        x.p[4] = 2;
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    for (int bad = 1; bad <= 3; ++bad) {
        static const char *why[4] = { "", "flags", "outside the data", "after the directory" };
        ptest_buf x = make_pak(a, b, c0, bad);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, why[bad]));
        if (!strstr(err, why[bad])) fprintf(stderr, "  bad %d: %s\n", bad, err);
        free_listing(&l); free(x.p);
    }
    return PTEST_DONE();
}
