/* test_tvpk.c - the TVPK plugin, version 1: a Troika pack of files (folders in names, two of one name, an empty one)
 * and a pack of empty folder entries (pack010.vpk's kind): members by name, round trips bit for bit, no file's bytes in
 * the record; hostile footers and directories refused without a crash; Valve's VPK is not taken for it.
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
    free(a); free(b2);
    real_files(argc, argv);
    return PTEST_DONE();
}
