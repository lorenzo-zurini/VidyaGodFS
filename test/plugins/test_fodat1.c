/* test_fodat1.c - the FODAT1 plugin (src/plugins/fodat.c): Fallout 1's MASTER.DAT and CRITTER.DAT.
 *
 * Synthetic data files built here as Fallout's are (big-endian: the folders, then per folder its files' entries, then
 * the data): stored files, LZSS files of several blocks made by Okumura's LZSS (segs.h, the ring afresh at each block)
 * and a stored block among them, all made again exactly; a damaged block kept RAW with the rest of its file; refused: a
 * file outside the data, files that overlap, a directory cut short, a file said to grow past 18 times; random damage and
 * damaged records never crash.
 *
 *   vgfs_ptest_fodat1                the synthetic tests
 *   vgfs_ptest_fodat1 FILE…          real data files: listed, decoded and made again bit for bit
 */
#include "pxseg.h"
#include "segs.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void wb32(ptest_buf *b, uint32_t v) { for (int i = 3; i >= 0; --i) w8(b, (v >> (8 * i)) & 255); }
static void pb32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * (3 - i))); }

typedef struct ff1 { const char *name; const unsigned char *d; size_t n; int lzss; } ff1;

/* an LZSS file: blocks of 4096 decoded bytes, the second stored ("raw") when raw */
static ptest_buf lzss_file(const unsigned char *d, size_t n, int raw)
{
    ptest_buf b = { 0 };
    unsigned char *z = malloc(20000);
    for (size_t at = 0, k = 0; at < n; at += 4096, ++k) {
        const size_t m = n - at < 4096 ? n - at : 4096;
        if (raw && k == 1) { w8(&b, 0x80 | (unsigned)(m >> 8)); w8(&b, m & 255); ptest_buf_write(&b, d + at, m); continue; }
        size_t zn = vgsc_olzss_encode(d + at, m, z, 20000);
        w8(&b, (unsigned)(zn >> 8)); w8(&b, zn & 255);
        ptest_buf_write(&b, z, zn);
    }
    free(z);
    return b;
}

/* bad: 1 the last file's offset past the end, 2 the second file starting inside the first, 4 an LZSS file's size 100
 * times its bytes (3, the directory cut, is made by cutting the file) */
static ptest_buf make_dat1(const ff1 *f, int n, int bad)
{
    ptest_buf data[8], b = { 0 };
    for (int i = 0; i < n; ++i) {
        if (f[i].lzss) data[i] = lzss_file(f[i].d, f[i].n, i == 0);
        else { memset(&data[i], 0, sizeof data[i]); ptest_buf_write(&data[i], f[i].d, f[i].n); }
    }
    wb32(&b, 2); wb32(&b, 10); wb32(&b, 0); wb32(&b, 0x12345678);
    w8(&b, 7); ptest_buf_write(&b, "ART\\INT", 7);
    w8(&b, 4); ptest_buf_write(&b, "TEXT", 4);
    size_t pos[8];
    for (int dir = 0; dir < 2; ++dir) {
        int cnt = 0;
        for (int i = 0; i < n; ++i) cnt += (i % 2) == dir;
        wb32(&b, (uint32_t)cnt); wb32(&b, 0); wb32(&b, 16); wb32(&b, 0x12345678);
        for (int i = 0; i < n; ++i) {
            if ((i % 2) != dir) continue;
            w8(&b, (unsigned)strlen(f[i].name)); ptest_buf_write(&b, f[i].name, strlen(f[i].name));
            wb32(&b, f[i].lzss ? 0x40 : 0x20);
            pos[i] = b.n;
            wb32(&b, 0); wb32(&b, (uint32_t)f[i].n * (bad == 4 && i == 0 ? 100u : 1u)); wb32(&b, f[i].lzss ? (uint32_t)data[i].n : 0);
        }
    }
    for (int i = 0; i < n; ++i) {
        pb32(b.p + pos[i], (uint32_t)b.n + (bad == 1 && i == n - 1 ? 1000000u : 0u) - (bad == 2 && i == 1 ? 3u : 0u));
        ptest_buf_write(&b, data[i].p, data[i].n);
        free(data[i].p);
    }
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)("vault dweller overseer water chip necropolis hub junktown "[(i * 3 + (size_t)seed + i / 57) % 58]);
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("FODAT1", 1);
    XMAGIC = NULL;
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    unsigned char *a = sample(13000, 1), *b = sample(3000, 2), *c0 = sample(700, 3);
    const ff1 files[3] = { { "IFACE.FRM", a, 13000, 1 }, { "MISC.MSG", b, 3000, 0 }, { "HERO.FRM", c0, 700, 1 } };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_dat1(files, 3, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        if (!l.n) fprintf(stderr, "  list: %s\n", err);
        CHECK(round_trip("fodat1", x.p, x.n, NULL, &cont, &rec, 150));
        CHECK(member_is(&l, &cont, "ART/INT/IFACE.FRM", a, 13000));
        CHECK(member_is(&l, &cont, "TEXT/MISC.MSG", b, 3000));
        CHECK(member_is(&l, &cont, "ART/INT/HERO.FRM", c0, 700));
        CHECK(rec.n < 600);
        fuzz(x.p, x.n, NULL, 100);
        free_listing(&l); free(cont.p); free(rec.p);
        /* a damaged block (the first block's first flag byte: all copies, reaching before the start): RAW, still exact */
        size_t at = 0;
        for (size_t i = 0; i + 9 < x.n; ++i) if (!memcmp(x.p + i, "IFACE.FRM", 9)) { at = i + 9 + 4; break; }
        const uint32_t off = (uint32_t)x.p[at] << 24 | (uint32_t)x.p[at + 1] << 16 | (uint32_t)x.p[at + 2] << 8 | x.p[at + 3];
        x.p[off + 2] = 0x00; x.p[off + 3] = 0xFF; x.p[off + 4] = 0xFF;
        CHECK(round_trip("fodat1-damaged", x.p, x.n, NULL, &cont, &rec, 50));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && member_is(&l, &cont, "TEXT/MISC.MSG", b, 3000));
        free_listing(&l); free(cont.p); free(rec.p); free(x.p);
    }
    for (int bad = 1; bad <= 4; ++bad) {
        static const char *why[5] = { "", "outside the data file", "overlap", "ends early", "18 times" };
        ptest_buf x = make_dat1(files, 3, bad == 3 ? 0 : bad);
        if (bad == 3) x.n = 60;   /* (the file cut inside the directory) */
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, why[bad]));
        if (!strstr(err, why[bad])) fprintf(stderr, "  bad %d: %s\n", bad, err);
        free_listing(&l); free(x.p);
    }
    /* a control byte in a file's name; a folder with no files */
    {
        ff1 g[3] = { files[0], files[1], files[2] };
        g[1].name = "MISC\x01.MSG";
        ptest_buf x = make_dat1(g, 3, 0);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "not text"));
        free_listing(&l); free(x.p);
        ptest_buf y = { 0 };
        wb32(&y, 1); wb32(&y, 10); wb32(&y, 0); wb32(&y, 0); w8(&y, 3); ptest_buf_write(&y, "ART", 3);
        wb32(&y, 0); wb32(&y, 0); wb32(&y, 16); wb32(&y, 0);
        for (int i = 0; i < 40; ++i) w8(&y, 0);
        CHECK(do_list(y.p, y.n, NULL, &l, err) == VG_ERR && strstr(err, "no files"));
        free_listing(&l); free(y.p);
    }
    /* a TGA's header (00 00 02 00, zeros, sizes) is not a Fallout data file */
    {
        unsigned char tga[200] = { 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0x20, 8 };
        for (int i = 18; i < 200; ++i) tga[i] = (unsigned char)(i * 37);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, tga, sizeof tga);
        CHECK(!P->recognise(&rr));
    }
    free(a); free(b); free(c0);
    return PTEST_DONE();
}
