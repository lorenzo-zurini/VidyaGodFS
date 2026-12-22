/* test_eatpk.c - the EATPK plugin (src/plugins/eatpk.c): the texture packs of NFS Underground 2 and Most Wanted.
 *
 * A synthetic bChunk file built here as the games' are (a 0xB3300000 pack holding its header chunks, among them the
 * name and the block table, and its data chunk with HUFF and JDLZ blocks and padding): every block a member named by
 * its hash and its codec's tag, its range the block's; two packs (the second's name gets "~2"); refused: a block outside
 * the data chunk, a block table not of 24-byte entries, a chunk running past its parent, a file not starting with a
 * pack; random damage never crashes it.
 *
 *   vgfs_ptest_eatpk                the synthetic tests
 *   vgfs_ptest_eatpk FILE…          real TEXTURES.BIN / VINYLS.BIN files: listed
 */
#include "pxseg.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* one pack at the buffer's end; bad: 1 the second block past the data, 2 a table of 25 bytes */
static void put_pack(ptest_buf *b, const char *name, int bad)
{
    const size_t start = b->n;
    w32(b, 0xB3300000u); w32(b, 0);
    w32(b, 0); w32(b, 8); for (int i = 0; i < 8; ++i) w8(b, 0);     /* (a padding chunk) */
    const size_t h = b->n;
    w32(b, 0xB3310000u); w32(b, 0);
    w32(b, 0x33310001u); w32(b, 124); w32(b, 5);
    for (int i = 0; i < 120; ++i) w8(b, i < (int)strlen(name) ? (unsigned char)name[i] : 0);
    w32(b, 0x33310003u); w32(b, bad == 2 ? 25 : 48);
    const size_t tab = b->n;
    for (int i = 0; i < (bad == 2 ? 25 : 48); ++i) w8(b, 0);
    p32(b->p + h + 4, (uint32_t)(b->n - h - 8));
    const size_t d = b->n;
    w32(b, 0xB3320000u); w32(b, 0);
    w32(b, 0x33320002u); w32(b, 0);
    for (int i = 0; i < 16; ++i) w8(b, 0x11);
    const size_t b0 = b->n;
    ptest_buf_write(b, "HUFF\x01\x10\0\0", 8); for (int i = 0; i < 300; ++i) w8(b, (unsigned)(i * 13));
    for (int i = 0; i < 12; ++i) w8(b, 0x11);
    const size_t b1 = b->n;
    ptest_buf_write(b, "JDLZ\x02\x10\0\0", 8); for (int i = 0; i < 100; ++i) w8(b, (unsigned)(i * 7));
    p32(b->p + d + 12, (uint32_t)(b->n - d - 16));
    p32(b->p + d + 4, (uint32_t)(b->n - d - 8));
    p32(b->p + start + 4, (uint32_t)(b->n - start - 8));
    if (bad != 2) {
        p32(b->p + tab, 0xC0FFEE01u); p32(b->p + tab + 4, (uint32_t)(b0 - start)); p32(b->p + tab + 8, 308); p32(b->p + tab + 12, 4096);
        p32(b->p + tab + 24, 0x0000BEEFu); p32(b->p + tab + 28, (uint32_t)(b1 - start)); p32(b->p + tab + 32, 108 + (bad == 1 ? 1 : 0)); p32(b->p + tab + 36, 900);
    }
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "-2")) { P = vg_plugin_find("EATPK", 2); XMAGIC = "VGEATPK2"; xreal_files(argc - 1, argv + 1); return PTEST_DONE(); }
    P = vg_plugin_find("EATPK", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    listing l;
    char err[256];
    {
        ptest_buf x = { 0 };
        put_pack(&x, "CARTEXTURES", 0);
        put_pack(&x, "CARTEXTURES", 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        const lmember *a = find_member(&l, "CARTEXTURES/c0ffee01.huff"), *b = find_member(&l, "CARTEXTURES/0000beef.jdlz"),
                      *c = find_member(&l, "CARTEXTURES~2/c0ffee01.huff");
        CHECK(a && a->size == 308 && memcmp(x.p + a->at, "HUFF", 4) == 0);
        CHECK(b && b->size == 108 && memcmp(x.p + b->at, "JDLZ", 4) == 0);
        CHECK(c && c->size == 308 && c->at > a->at && memcmp(x.p + c->at, "HUFF", 4) == 0);
        free_listing(&l);
        xfuzz(x.p, x.n, NULL, 300);
        rr.size = x.n - 1;   /* (the last chunk cut short) */
        CHECK(!P->recognise(&rr));
        x.p[3] = 0;   /* (the first chunk's id no longer 0xB3300000) */
        rr.size = x.n;
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    for (int bad = 1; bad <= 2; ++bad) {
        ptest_buf x = { 0 };
        put_pack(&x, "VINYLS", bad);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, bad == 1 ? "outside the pack" : "24 a texture"));
        free_listing(&l); free(x.p);
    }
    return PTEST_DONE();
}
