/* test_pfs0.c - the PFS0 plugin, version 1: a PFS0 (as an eShop .nsp: NCA-like files, a ticket) and an HFS0 (as an
 * .xci's partition table, 64-byte entries with hashes): members by name, round trips bit for bit, no file's bytes in the
 * record; hostile tables refused without a crash.
 *
 * Extra arguments are real PFS0/HFS0 files to round-trip too (read only), their numbers printed.
 */
#include "pconsole.h"

static void w32(ptest_buf *b, uint32_t v) { unsigned char x[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ptest_buf_write(b, x, 4); }
static void w64(ptest_buf *b, uint64_t v) { w32(b, (uint32_t)v); w32(b, (uint32_t)(v >> 32)); }

typedef struct pf { const char *name; const unsigned char *d; size_t n; } pf;

static ptest_buf make_pfs(const char *magic, const pf *f, int n)
{
    ptest_buf b = { 0 }, s = { 0 };
    int hfs = magic[0] == 'H';
    uint32_t *no = calloc((size_t)n, 4);
    for (int i = 0; i < n; ++i) { no[i] = (uint32_t)s.n; ptest_buf_write(&s, f[i].name, strlen(f[i].name) + 1); }
    while (s.n % 32) { unsigned char z = 0; ptest_buf_write(&s, &z, 1); }
    ptest_buf_write(&b, magic, 4);
    w32(&b, (uint32_t)n); w32(&b, (uint32_t)s.n); w32(&b, 0);
    uint64_t off = 0;
    for (int i = 0; i < n; ++i) {
        w64(&b, off); w64(&b, f[i].n); w32(&b, no[i]);
        if (hfs) { w32(&b, 0x200); w64(&b, 0); for (int k = 0; k < 32; ++k) { unsigned char h = (unsigned char)(i * 7 + k); ptest_buf_write(&b, &h, 1); } }
        else w32(&b, 0);
        off += f[i].n;
    }
    ptest_buf_write(&b, s.p, s.n);
    for (int i = 0; i < n; ++i) ptest_buf_write(&b, f[i].d, f[i].n);
    free(s.p); free(no);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0x4242ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PFS0", 1);
    PMAGIC = "VGPFS01";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *a = sample(70000, 1), *b2 = sample(1234, 2);
    const pf files[] = { { "2e5c2a76e36ce2e7ede6a5a7a7024a35.nca", a, 70000 }, { "0100152000022000.tik", b2, 1234 }, { "x/y.cnmt.xml", b2, 10 }, { "empty", a, 0 } };
    ptest_buf c, r;
    listing l;
    char err[256];
    for (int h = 0; h <= 1; ++h) {
        ptest_buf x = make_pfs(h ? "HFS0" : "PFS0", files, 4);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 4);
        CHECK(round_trip(h ? "hfs0" : "pfs0", x.p, x.n, NULL, &c, &r, 150));
        CHECK(member_is(&l, &c, "2e5c2a76e36ce2e7ede6a5a7a7024a35.nca", a, 70000));
        CHECK(member_is(&l, &c, "0100152000022000.tik", b2, 1234));
        CHECK(member_is(&l, &c, "x%2Fy.cnmt.xml", b2, 10));          /* one path part: '/' escaped */
        CHECK(member_is(&l, &c, "empty", a, 0));
        CHECK(rec_stats(&r).stored == 3 && r.n < 400);
        damaged_records(x.p, x.n, &c, &r, NULL);
        fuzz(x.p, x.n, NULL, 80);
        free_listing(&l); free(c.p); free(r.p);
        /* a size past the end; a name past the string table; a count past the file */
        x.p[16 + 8 + 4] = 0x7F;
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        x.p[16 + 8 + 4] = 0;
        x.p[16 + 16] = 0xF0;
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        x.p[6] = 0x7F;
        rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    free(a); free(b2);
    real_files(argc, argv);
    return PTEST_DONE();
}
