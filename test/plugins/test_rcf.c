/* test_rcf.c - the RCF plugin, version 1: a cement library made as Scarface's are laid out (the directory sorted by hash,
 * the names in the order of the data, 2 KiB alignment), with an empty file: members by name ('\' separating folders),
 * round trips bit for bit, no file's bytes in the record; a name table that does not read gives hash names; hostile
 * libraries refused without a crash.
 *
 * Extra arguments are real RCF files to round-trip too (read only), their numbers printed.
 */
#include "pconsole.h"

static void w32(ptest_buf *b, uint32_t v) { unsigned char x[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ptest_buf_write(b, x, 4); }
static void p32(ptest_buf *b, size_t at, uint32_t v) { for (int i = 0; i < 4; ++i) b->p[at + i] = (unsigned char)(v >> (8 * i)); }
static void align(ptest_buf *b, size_t a) { while (b->n % a) { unsigned char z = 0; ptest_buf_write(b, &z, 1); } }

typedef struct rf { const char *name; uint32_t hash; const unsigned char *d; size_t n; } rf;

/* files in data order; the directory sorted by hash */
static ptest_buf make_rcf(const rf *f, int n)
{
    ptest_buf b = { 0 };
    char magic[32] = "ATG CORE CEMENT LIBRARY";
    ptest_buf_write(&b, magic, 32);
    unsigned char v[4] = { 2, 1, 0, 1 };
    ptest_buf_write(&b, v, 4);
    w32(&b, 0x3C); w32(&b, 12 * (uint32_t)n); w32(&b, 0); w32(&b, 0); w32(&b, 0); w32(&b, (uint32_t)n);
    size_t dir = b.n;
    for (int i = 0; i < n * 12; ++i) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    align(&b, 0x800);
    size_t nt = b.n;
    w32(&b, 0x800); w32(&b, 0);
    for (int i = 0; i < n; ++i) {
        w32(&b, 0x44D91780u + (uint32_t)i); w32(&b, 0x800); w32(&b, 0); w32(&b, (uint32_t)strlen(f[i].name) + 1);
        ptest_buf_write(&b, f[i].name, strlen(f[i].name) + 1);
        unsigned char z[3] = { 0, 0, 0 };
        ptest_buf_write(&b, z, 3);
    }
    p32(&b, 0x2C, (uint32_t)nt);
    p32(&b, 0x30, (uint32_t)(b.n - nt));
    uint32_t *off = calloc((size_t)n, 4);
    for (int i = 0; i < n; ++i) { align(&b, 0x800); off[i] = (uint32_t)b.n; ptest_buf_write(&b, f[i].d, f[i].n); }
    /* the directory by hash */
    int *ix = calloc((size_t)n, sizeof *ix);
    for (int i = 0; i < n; ++i) ix[i] = i;
    for (int i = 0; i < n; ++i) for (int j = i + 1; j < n; ++j) if (f[ix[j]].hash < f[ix[i]].hash) { int t = ix[i]; ix[i] = ix[j]; ix[j] = t; }
    for (int i = 0; i < n; ++i) { p32(&b, dir + 12 * (size_t)i, f[ix[i]].hash); p32(&b, dir + 12 * (size_t)i + 4, off[ix[i]]); p32(&b, dir + 12 * (size_t)i + 8, (uint32_t)f[ix[i]].n); }
    free(off); free(ix);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0x7171ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RCF", 1);
    PMAGIC = "VGRCF1\0";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *a = sample(5000, 1), *b2 = sample(3000, 2), *c3 = sample(10, 3);
    const rf files[] = { { "art\\movies\\dolby_51.bik", 0xA9563BCD, a, 5000 }, { "art\\movies\\dvd.bik", 0x1CF41A08, b2, 3000 },
                         { "ai\\common.dtr", 0x51893F37, c3, 10 }, { "empty.txt", 0x00000001, a, 0 } };
    ptest_buf c, r;
    listing l;
    char err[256];
    ptest_buf x = make_rcf(files, 4);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("rcf", x.p, x.n, NULL, &c, &r, 150));
    CHECK(member_is(&l, &c, "art/movies/dolby_51.bik", a, 5000));
    CHECK(member_is(&l, &c, "art/movies/dvd.bik", b2, 3000));
    CHECK(member_is(&l, &c, "ai/common.dtr", c3, 10));
    CHECK(member_is(&l, &c, "empty.txt", a, 0));
    CHECK(rec_stats(&r).stored == 3 && r.n < 600);
    damaged_records(x.p, x.n, &c, &r, NULL);
    fuzz(x.p, x.n, NULL, 80);
    free_listing(&l); free(c.p); free(r.p);
    /* a name table that does not read: hash names */
    ptest_buf y = { 0 };
    ptest_buf_write(&y, x.p, x.n);
    p32(&y, 0x30, 4);
    CHECK(do_list(y.p, y.n, NULL, &l, err) == VG_OK);
    CHECK(find_member(&l, "0xa9563bcd") != NULL && find_member(&l, "0x1cf41a08") != NULL);
    free_listing(&l);
    CHECK(round_trip("rcf-hashnames", y.p, y.n, NULL, &c, &r, 20));
    free(c.p); free(r.p);
    /* hostile: a file past the end, a directory size that is not 12 per file, another version */
    memcpy(y.p, x.p, x.n);
    p32(&y, 0x3C + 8, 0x7FFFFFFF);
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(y.p, x.p, x.n);
    p32(&y, 0x28, 13);
    rr = ptest_reader(&m, y.p, y.n);
    CHECK(!P->recognise(&rr));
    memcpy(y.p, x.p, x.n);
    y.p[0x20] = 1;
    CHECK(!P->recognise(&rr));
    free(y.p); free(x.p);
    free(a); free(b2); free(c3);
    real_files(argc, argv);
    return PTEST_DONE();
}
