/* test_nwn2tex.c - the NWN2TEX plugin (src/plugins/nwn2tex.c): the DDS textures inside NWN2's TRRN and WATR packets.
 *
 * A TRRN packet built here as the toolset writes it (name, texture names, colours, counts, vertices, triangles, two
 * length-prefixed DDS files, the grass count) and a WATR packet (fields, a length-prefixed DDS, the tile's x and y): the
 * DDS files listed as ranges; refused: a TRRN whose counts do not lead to its DDS, a name that is not text, a WATR whose
 * DDS does not end 8 bytes before the end or whose DDS header is not one; random damage never crashes it.
 *
 *   vgfs_ptest_nwn2tex                the synthetic tests
 *   vgfs_ptest_nwn2tex FILE…          real packets: listed
 */
#include "pxseg.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

static void dds(ptest_buf *b, size_t n, int seed)
{
    w32(b, (uint32_t)n);
    ptest_buf_write(b, "DDS ", 4);
    w32(b, 124);
    for (size_t i = 8; i < n; ++i) w8(b, (unsigned)(i * 7 + (size_t)seed));
}

static ptest_buf trrn(uint32_t v, uint32_t t, int bad)
{
    ptest_buf b = { 0 };
    const char *name = bad == 2 ? "tile\x01" : bad == 3 ? "" : "0020161202_willow_ext00x00y";
    for (int i = 0; i < 128; ++i) w8(&b, i < (int)strlen(name) ? (unsigned char)name[i] : 0);
    for (int i = 0; i < 192 + 72; ++i) w8(&b, (unsigned)i);
    w32(&b, v + (bad == 1)); w32(&b, t);
    for (uint32_t i = 0; i < 44 * v + 6 * t; ++i) w8(&b, (unsigned)(i * 13));
    dds(&b, 2000, 1);
    dds(&b, 3000, 2);
    w32(&b, 0);
    if (bad == 4) b.p[400 + 44 * v + 6 * t + 4 + 4] = 125;   /* (the first DDS header's size not 124) */
    return b;
}

static ptest_buf watr(int bad)
{
    ptest_buf b = { 0 };
    for (int i = 0; i < 700; ++i) w8(&b, (unsigned)(i * 3));
    dds(&b, 1500, 3);
    if (bad == 2) b.p[704 + 4] = 125;   /* (its DDS header's size not 124) */
    w32(&b, 2); w32(&b, bad == 1 ? 0 : 0);
    if (bad == 1) w32(&b, 0);
    return b;
}

/* (arc-recmem, 12-23) a water packet of `pre` field bytes, then the DDS's length and the DDS: the scan reads the packet
 * through 64 KiB windows, so DDS places on both sides of a window's edge must be found */
static ptest_buf watr_at(size_t pre)
{
    ptest_buf b = { 0 };
    for (size_t i = 0; i < pre; ++i) w8(&b, (unsigned)((i * 7) & 0x7F));
    dds(&b, 1500, 3);
    w32(&b, 2); w32(&b, 0);
    return b;
}

static void case_windows(void)
{
    static const size_t pre[] = { 65532, 65533, 65535, 65536, 65537, 131068, 131069, 131072, 200000 };
    listing l;
    char err[256];
    for (size_t k = 0; k < sizeof pre / sizeof *pre; ++k) {
        ptest_buf x = watr_at(pre[k]);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 1);
        const lmember *a = find_member(&l, "water.dds");
        CHECK(a && a->size == 1500 && a->at == pre[k] + 4 && a->at + 1500 + 8 == x.n);
        free_listing(&l);
        /* and a second DDS whose length also ends 8 bytes before the end: not one water packet */
        ptest_buf y = { 0 };
        ptest_buf_write(&y, x.p, 100);
        dds(&y, (unsigned)(x.n - 100 - 4 - 8), 3);
        memcpy(y.p + 100 + 4 + 128, x.p + 100 + 4 + 128, x.n - 100 - 4 - 128 - 8);   /* (the first packet inside the second's body) */
        w32(&y, 2); w32(&y, 0);
        CHECK(y.n == x.n);
        rr = ptest_reader(&m, y.p, y.n);
        CHECK(!P->recognise(&rr));
        free(x.p); free(y.p);
    }
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("NWN2TEX", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    listing l;
    char err[256];
    {
        ptest_buf x = trrn(25, 32, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 2);
        const lmember *a = find_member(&l, "colormap.dds"), *b = find_member(&l, "texmap.dds");
        CHECK(a && a->size == 2000 && !memcmp(x.p + a->at, "DDS ", 4) && a->at == 400 + 44 * 25 + 6 * 32 + 4);
        CHECK(b && b->size == 3000 && b->at == a->at + 2000 + 4 && !memcmp(x.p + b->at, "DDS ", 4));
        free_listing(&l);
        xfuzz(x.p, x.n, NULL, 300);
        free(x.p);
        for (int bad = 1; bad <= 4; ++bad) {
            x = trrn(25, 32, bad);
            rr = ptest_reader(&m, x.p, x.n);
            CHECK(!P->recognise(&rr));
            CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR);
            free_listing(&l); free(x.p);
        }
    }
    {
        ptest_buf x = watr(0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 1);
        const lmember *a = find_member(&l, "water.dds");
        CHECK(a && a->size == 1500 && a->at == 704 && a->at + 1500 + 8 == x.n);
        free_listing(&l);
        xfuzz(x.p, x.n, NULL, 200);
        free(x.p);
        for (int bad = 1; bad <= 2; ++bad) {
            x = watr(bad);
            rr = ptest_reader(&m, x.p, x.n);
            CHECK(!P->recognise(&rr));
            free(x.p);
        }
    }
    case_windows();
    return PTEST_DONE();
}
