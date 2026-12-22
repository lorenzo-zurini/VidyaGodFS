/* test_mohawk.c - the MOHAWK plugin (src/plugins/mohawk.c): Cyan's Mohawk archives.
 *
 * Synthetic archives built here as Myst Masterpiece Edition's (the directory after the files) and Riven's (the
 * directory first) are: two types, resources with and without names, a name holding a '/', a file no resource names, a
 * tMOV whose stated size runs past the next file (cut there), padding between files; refused: a resource naming a file
 * the table does not have, a type table that runs past the directory, lengths that are not the archive's; random
 * damage never crashes it.
 *
 *   vgfs_ptest_mohawk                the synthetic tests
 *   vgfs_ptest_mohawk FILE…          real archives: listed
 */
#include "pxseg.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void wb16(ptest_buf *b, unsigned v) { w8(b, (v >> 8) & 255); w8(b, v & 255); }
static void wb32(ptest_buf *b, uint32_t v) { for (int i = 3; i >= 0; --i) w8(b, (v >> (8 * i)) & 255); }
static void pb32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * (3 - i))); }
static void pb16(unsigned char *p, unsigned v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)("atrus gehn catherine linking book d'ni "[(i * 3 + (size_t)seed) % 39]);
    return d;
}

/* files: f0 PICT 100 "dock", f1 PICT 101 "gear/room", f2 tMOV 5 (stated 1000 bytes more), f3 unnamed; front: the directory first.
 * bad: 1 a resource naming file 9, 2 the second type's table offset past the directory, 3 the first length one off */
static ptest_buf make_mhk(const unsigned char *const *d, const size_t *n, int front, int bad)
{
    /* the directory, offsets from its start */
    ptest_buf dir = { 0 };
    wb16(&dir, 0); wb16(&dir, 2);                       /* strings' offset (patched), 2 types */
    const size_t t0 = dir.n;
    ptest_buf_write(&dir, "PICT", 4); wb16(&dir, 0); wb16(&dir, 0);
    ptest_buf_write(&dir, "tMOV", 4); wb16(&dir, 0); wb16(&dir, 0);
    const size_t r0 = dir.n;
    wb16(&dir, 2); wb16(&dir, 100); wb16(&dir, 1); wb16(&dir, 101); wb16(&dir, bad == 1 ? 9 : 2);
    const size_t n0 = dir.n;
    wb16(&dir, 2); wb16(&dir, 0); wb16(&dir, 1); wb16(&dir, 5); wb16(&dir, 2);
    const size_t r1 = dir.n;
    wb16(&dir, 1); wb16(&dir, 5); wb16(&dir, 3);
    const size_t n1 = dir.n;
    wb16(&dir, 0);
    const size_t st = dir.n;
    ptest_buf_write(&dir, "dock\0gear/room\0", 15);
    pb16(dir.p, (unsigned)st);
    pb16(dir.p + t0 + 4, (unsigned)r0); pb16(dir.p + t0 + 6, (unsigned)n0);
    pb16(dir.p + t0 + 12, bad == 2 ? 60000u : (unsigned)r1); pb16(dir.p + t0 + 14, (unsigned)n1);
    const size_t fto = dir.n;
    const size_t dl = fto + 4 + 10 * 4;
    /* file offsets */
    uint32_t off[4], at = front ? 28 + (uint32_t)dl : 28;
    for (int i = 0; i < 4; ++i) { off[i] = at; at += (uint32_t)n[i] + (i == 1 ? 6 : 0); }   /* (6 bytes of padding after file 1) */
    wb32(&dir, 4);
    for (int i = 0; i < 4; ++i) {
        const uint32_t sz = (uint32_t)n[i] + (i == 2 ? 1000 : 0);
        wb32(&dir, off[i]); wb16(&dir, sz & 0xFFFF); w8(&dir, (sz >> 16) & 255); w8(&dir, (sz >> 24) & 7); wb16(&dir, 0);
    }
    const uint32_t total = 28 + (uint32_t)dl + (at - (front ? 28 + (uint32_t)dl : 28));
    const uint32_t dat = front ? 28 : at;
    ptest_buf b = { 0 };
    ptest_buf_write(&b, "MHWK", 4); wb32(&b, total - 8 + (bad == 3)); ptest_buf_write(&b, "RSRC", 4);
    wb16(&b, 0x100); wb16(&b, 1); wb32(&b, total); wb32(&b, dat); wb16(&b, (unsigned)fto); wb16(&b, (unsigned)(dl - fto));
    if (front) ptest_buf_write(&b, dir.p, dir.n);
    for (int i = 0; i < 4; ++i) { ptest_buf_write(&b, d[i], n[i]); if (i == 1) for (int k = 0; k < 6; ++k) w8(&b, 0); }
    if (!front) ptest_buf_write(&b, dir.p, dir.n);
    (void)pb32;
    free(dir.p);
    return b;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("MOHAWK", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    const size_t n[4] = { 3000, 700, 20000, 50 };
    unsigned char *d[4];
    for (int i = 0; i < 4; ++i) d[i] = sample(n[i], i);
    listing l;
    char err[256];
    for (int front = 0; front <= 1; ++front) {
        ptest_buf x = make_mhk((const unsigned char *const *)d, n, front, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        if (l.n == 0) fprintf(stderr, "  list: %s\n", err);
        const lmember *a = find_member(&l, "PICT/00100 dock"), *b = find_member(&l, "PICT/00101 gear%2Froom"),
                      *c = find_member(&l, "tMOV/00005"), *u = find_member(&l, "files/00004");
        CHECK(a && a->size == 3000 && memcmp(x.p + a->at, d[0], 3000) == 0);
        CHECK(b && b->size == 700 && memcmp(x.p + b->at, d[1], 700) == 0);
        CHECK(c && c->size == 20000 && memcmp(x.p + c->at, d[2], 20000) == 0);
        CHECK(u && u->size == 50 && memcmp(x.p + u->at, d[3], 50) == 0);
        CHECK(find_member(&l, "files/00001") == NULL && find_member(&l, "files/00003") == NULL);   /* (named files are not listed twice) */
        free_listing(&l);
        xfuzz(x.p, x.n, NULL, 300);
        free(x.p);
    }
    for (int bad = 1; bad <= 3; ++bad) {
        ptest_buf x = make_mhk((const unsigned char *const *)d, n, 0, bad);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR);
        CHECK(bad != 1 || strstr(err, "names file 9"));
        CHECK(bad != 2 || strstr(err, "does not add up"));
        CHECK(bad != 3 || strstr(err, "lengths"));
        free_listing(&l); free(x.p);
    }
    for (int i = 0; i < 4; ++i) free(d[i]);
    return PTEST_DONE();
}
