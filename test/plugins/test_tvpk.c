/* test_tvpk.c - the TVPK plugin, version 1: a Troika pack of files (folders in names, two of one name, an empty one)
 * and a pack of empty folder entries (pack010.vpk's kind): members by name, round trips bit for bit, no file's bytes in
 * the record; a pack whose directory is past 1 MiB; hostile footers and directories refused without a crash; Valve's VPK,
 * a foreign file ending with a footer that fits, a name with a control byte and data no file covers are not taken for one.
 *
 * Extra arguments are real Troika VPK files to round-trip too (read only), their numbers printed.
 */
#include "pconsole.h"

static void w32(ptest_buf *b, uint32_t v) { unsigned char x[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ptest_buf_write(b, x, 4); }

typedef struct vf { const char *name; const unsigned char *d; size_t n; } vf;

static ptest_buf make_tvpk(const vf *f, int n, int kind)
{
    ptest_buf b = { 0 };
    uint32_t *off = calloc((size_t)n + 1, 4);
    for (int i = 0; i < n; ++i) { off[i] = f[i].n ? (uint32_t)b.n : 0; if (f[i].n) ptest_buf_write(&b, f[i].d, f[i].n); }
    uint32_t dir = (uint32_t)b.n;
    for (int i = 0; i < n; ++i) { w32(&b, (uint32_t)strlen(f[i].name)); ptest_buf_write(&b, f[i].name, strlen(f[i].name)); w32(&b, off[i]); w32(&b, (uint32_t)f[i].n); }
    w32(&b, (uint32_t)n); w32(&b, dir);
    unsigned char k = (unsigned char)kind;
    ptest_buf_write(&b, &k, 1);
    free(off);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0x5151ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("TVPK", 1);
    PMAGIC = "VGTVPK1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *a = sample(9000, 1), *b2 = sample(300, 2);
    const vf files[] = { { "sound/whispers/threat/daggers.wav", a, 9000 }, { "materials/models/x.vtf", b2, 300 }, { "sound/whispers/threat/daggers.wav", b2, 20 }, { "empty.txt", a, 0 } };
    ptest_buf c, r;
    listing l;
    char err[256];
    ptest_buf x = make_tvpk(files, 4, 0);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("tvpk", x.p, x.n, NULL, &c, &r, 150));
    CHECK(member_is(&l, &c, "sound/whispers/threat/daggers.wav", a, 9000));
    CHECK(member_is(&l, &c, "sound/whispers/threat/daggers.wav~2", b2, 20));
    CHECK(member_is(&l, &c, "materials/models/x.vtf", b2, 300));
    CHECK(member_is(&l, &c, "empty.txt", a, 0));
    CHECK(rec_stats(&r).stored == 3 && r.n < 400);
    damaged_records(x.p, x.n, &c, &r, NULL);
    fuzz(x.p, x.n, NULL, 100);
    free_listing(&l); free(c.p); free(r.p);
    /* a file past the directory; a directory that does not fill its place; a footer kind of 2 */
    ptest_buf y = { 0 };
    ptest_buf_write(&y, x.p, x.n);
    size_t e0 = 9000 + 300 + 20 + 4 + strlen(files[0].name);
    y.p[e0 + 4 + 3] = 0x7F;
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(y.p, x.p, x.n);
    y.p[y.n - 9] = 3;
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(y.p, x.p, x.n);
    y.p[y.n - 1] = 2;
    rr = ptest_reader(&m, y.p, y.n);
    CHECK(!P->recognise(&rr));
    free(y.p); free(x.p);
    /* the folder-entry pack */
    const vf dirs[] = { { "save", a, 0 }, { "cfg", a, 0 }, { "sound/whispers", a, 0 } };
    x = make_tvpk(dirs, 3, 1);
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n >= 3);
    CHECK(round_trip("tvpk-dirs", x.p, x.n, NULL, &c, &r, 20));
    free_listing(&l); free(c.p); free(r.p); free(x.p);
    /* Valve's VPK v1 header is not a Troika footer */
    unsigned char valve[64] = { 0x34, 0x12, 0xAA, 0x55, 1, 0, 0, 0, 20, 0, 0, 0 };
    rr = ptest_reader(&m, valve, sizeof valve);
    CHECK(!P->recognise(&rr));
    /* a foreign file of 2 MiB whose last 9 bytes are a footer that fits (one file, its directory from byte 100: 2 MiB
     * of it, past the 1 MiB that recognition once stopped reading at) is not a pack: its directory does not walk */
    {
        size_t n = 2u << 20;
        unsigned char *f = sample(n, 7);
        f[n - 9] = 1; f[n - 8] = f[n - 7] = f[n - 6] = 0;
        f[n - 5] = 100; f[n - 4] = f[n - 3] = f[n - 2] = 0; f[n - 1] = 0;
        rr = ptest_reader(&m, f, n);
        CHECK(!P->recognise(&rr));
        free(f);
    }
    /* a pack whose directory is past 1 MiB (40000 files): read in pieces, recognised and made again */
    {
        const int nf = 40000;
        vf *big = malloc(sizeof *big * (size_t)nf);
        char (*names)[40] = malloc(40 * (size_t)nf);
        for (int i = 0; i < nf; ++i) { snprintf(names[i], 40, "materials/models/props/%08d_x.vtf", i); big[i] = (vf){ names[i], a + (i % 100), 7 + (size_t)(i % 50) }; }
        x = make_tvpk(big, nf, 0);
        rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr) && x.n > (1u << 20));
        CHECK(round_trip("tvpk-big", x.p, x.n, NULL, &c, &r, 30));
        free(c.p); free(r.p);
        /* a name with a control byte; then data the files do not cover (a quarter more of it): not a pack */
        ptest_buf y2 = { 0 };
        ptest_buf_write(&y2, x.p, x.n);
        size_t dir = (size_t)(y2.p[y2.n - 5] | y2.p[y2.n - 4] << 8 | y2.p[y2.n - 3] << 16 | (size_t)y2.p[y2.n - 2] << 24);
        y2.p[dir + 4 + 3] = 0x01;
        rr = ptest_reader(&m, y2.p, y2.n);
        CHECK(!P->recognise(&rr));
        free(y2.p); free(x.p);
        free(big); free(names);
    }
    {
        const vf few[] = { { "a.bin", a, 9000 } };
        x = make_tvpk(few, 1, 0);
        ptest_buf y2 = { 0 };
        unsigned char pad0[4000];
        memset(pad0, 0x5A, sizeof pad0);
        ptest_buf_write(&y2, x.p, 9000);
        ptest_buf_write(&y2, pad0, sizeof pad0);   /* 4000 bytes no file claims: 30% of the data */
        size_t dir = y2.n;
        ptest_buf_write(&y2, x.p + 9000, x.n - 9000 - 9);
        unsigned char ft[9] = { 1, 0, 0, 0, (unsigned char)dir, (unsigned char)(dir >> 8), 0, 0, 0 };
        ptest_buf_write(&y2, ft, 9);
        rr = ptest_reader(&m, y2.p, y2.n);
        CHECK(!P->recognise(&rr));
        CHECK(do_decode(y2.p, y2.n, NULL, &c, &r, err) == VG_OK);   /* (decoding it, when asked, still works) */
        free(c.p); free(r.p); free(y2.p); free(x.p);
    }
    free(a); free(b2);
    real_files(argc, argv);
    return PTEST_DONE();
}
