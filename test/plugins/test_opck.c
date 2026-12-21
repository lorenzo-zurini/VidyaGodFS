/* test_opck.c - the OPCK plugin (src/plugins/opck.c): the Oxygen engine's packs (Sonic 3 A.I.R.).
 *
 * A synthetic pack built here as the game's are ("OPCK", 3, 4 bytes, the directory's length and count, the entries of
 * path, offset and length, then the files): files listed under their folders as ranges, an empty file; refused: a
 * version other than 3, a file outside the data, a byte after the directory's last entry, a directory longer than the
 * pack; random damage never crashes it.
 *
 *   vgfs_ptest_opck                the synthetic tests
 *   vgfs_ptest_opck FILE…          real packs: listed
 */
#include "pxseg.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 255); w8(b, (v >> 8) & 255); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

/* bad: 1 version 4, 2 the last file one byte past the end, 3 a byte after the last entry */
static ptest_buf make_opck(const char **names, unsigned char *const *d, const size_t *n, int nf, int bad)
{
    ptest_buf dir = { 0 }, b = { 0 };
    size_t dl = 0;
    for (int k = 0; k < nf; ++k) dl += 10 + strlen(names[k]);
    if (bad == 3) dl += 1;
    uint32_t at = 20 + (uint32_t)dl;
    for (int k = 0; k < nf; ++k) {
        w16(&dir, (unsigned)strlen(names[k])); ptest_buf_write(&dir, names[k], strlen(names[k]));
        w32(&dir, at); w32(&dir, (uint32_t)n[k] + (bad == 2 && k == nf - 1));
        at += (uint32_t)n[k];
    }
    if (bad == 3) w8(&dir, 0);
    ptest_buf_write(&b, "OPCK", 4); w32(&b, bad == 1 ? 4 : 3); w32(&b, 0x24020201); w32(&b, (uint32_t)dir.n); w32(&b, (uint32_t)nf);
    ptest_buf_write(&b, dir.p, dir.n);
    for (int k = 0; k < nf; ++k) ptest_buf_write(&b, d[k], n[k]);
    free(dir.p);
    return b;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("OPCK", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    const char *names[3] = { "data/shader/hq2x.png", "data/content.json", "data/empty.txt" };
    size_t n[3] = { 2793, 118, 0 };
    unsigned char *d[3];
    for (int k = 0; k < 3; ++k) { d[k] = malloc(n[k] + 1); for (size_t i = 0; i < n[k]; ++i) d[k][i] = (unsigned char)(i * 11 + (size_t)k); }
    listing l;
    char err[256];
    {
        ptest_buf x = make_opck(names, d, n, 3, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        const lmember *a = find_member(&l, "data/shader/hq2x.png"), *b = find_member(&l, "data/content.json"), *e = find_member(&l, "data/empty.txt");
        CHECK(a && a->size == 2793 && memcmp(x.p + a->at, d[0], 2793) == 0);
        CHECK(b && b->size == 118 && memcmp(x.p + b->at, d[1], 118) == 0);
        CHECK(e && e->size == 0);
        free_listing(&l);
        xfuzz(x.p, x.n, NULL, 300);
        rr.size = 40;
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    for (int bad = 1; bad <= 3; ++bad) {
        static const char *why[4] = { "", "version 3", "outside the data", "after the directory" };
        ptest_buf x = make_opck(names, d, n, 3, bad);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, why[bad]));
        free_listing(&l); free(x.p);
    }
    for (int k = 0; k < 3; ++k) free(d[k]);
    return PTEST_DONE();
}
