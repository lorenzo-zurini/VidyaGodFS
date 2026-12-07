/* test_zipseq.c - the ZIPSEQ plugin, version 1: zips back to back after a stub, as Netscape's installers are (a stub, then
 * per file a scrambled header record and a zip of its own). A file made here (stored and deflated members, a folder two
 * zips name, a path two zips hold, gaps between zips, an entry whose disk is 1) lists every zip's members at their bytes
 * (stored ones in the file, deflated ones in the content), decodes and is made again bit for bit, whole, in pieces and
 * at random places; one zip alone, or zips further apart than a gap may be, are not ZIPSEQ's; damage never crashes it.
 *
 * Extra arguments are real files (or path:offset:size ranges) to code too (read only).
 */
#include "plist.h"

#include <zlib.h>

static const vg_plugin *P;

static void w16(ptest_buf *b, unsigned v) { b_u16(b, v); }

/* a zip of the files (name, data, n, deflate?) */
static void zip(ptest_buf *b, const char *const *names, const unsigned char *const *data, const size_t *n, const int *defl, int nf, unsigned edisk)
{
    size_t start = b->n, local[8];
    unsigned char *cd[8];
    size_t cn[8];
    for (int i = 0; i < nf; ++i) {
        unsigned char *c = malloc(n[i] + 64);
        size_t csz = n[i];
        if (defl[i]) {
            z_stream z;
            memset(&z, 0, sizeof z);
            deflateInit2(&z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
            z.next_in = (unsigned char *)data[i]; z.avail_in = (uInt)n[i]; z.next_out = c; z.avail_out = (uInt)(n[i] + 64);
            deflate(&z, Z_FINISH);
            csz = z.total_out;
            deflateEnd(&z);
        } else memcpy(c, data[i], n[i]);
        uLong crc = crc32(0, data[i], (uInt)n[i]);
        local[i] = b->n - start;
        size_t nl = strlen(names[i]);
        b_u32(b, 0x04034b50); w16(b, 20); w16(b, 0); w16(b, defl[i] ? 8 : 0); w16(b, 0x2a19); w16(b, 0x22cf);
        b_u32(b, (uint32_t)crc); b_u32(b, (uint32_t)csz); b_u32(b, (uint32_t)n[i]); w16(b, (unsigned)nl); w16(b, 0);
        b_put(b, names[i], nl); b_put(b, c, csz);
        cd[i] = c; cn[i] = csz;
        (void)cn;
    }
    size_t cdat = b->n - start;
    for (int i = 0; i < nf; ++i) {
        size_t nl = strlen(names[i]);
        b_u32(b, 0x02014b50); w16(b, 20); w16(b, 20); w16(b, 0); w16(b, defl[i] ? 8 : 0); w16(b, 0x2a19); w16(b, 0x22cf);
        b_u32(b, (uint32_t)crc32(0, data[i], (uInt)n[i])); b_u32(b, (uint32_t)cn[i]); b_u32(b, (uint32_t)n[i]);
        w16(b, (unsigned)nl); w16(b, 0); w16(b, 0); w16(b, edisk); w16(b, 0); b_u32(b, 0x20); b_u32(b, (uint32_t)local[i]);
        b_put(b, names[i], nl);
        free(cd[i]);
    }
    size_t cds = b->n - start - cdat;
    b_u32(b, 0x06054b50); w16(b, 0); w16(b, 0); w16(b, (unsigned)nf); w16(b, (unsigned)nf); b_u32(b, (uint32_t)cds); b_u32(b, (uint32_t)cdat); w16(b, 0);
}

/* Netscape's record before a zip: a length, scrambled bytes, the zip's size (written once the zip is made) */
static size_t gap(ptest_buf *b, size_t k)
{
    b_u32(b, (uint32_t)k);
    for (size_t i = 0; i < k; ++i) b_u8(b, (unsigned)(0xE8 ^ i * 37));
    b_u32(b, 0);
    return b->n - 4;
}

static void make(ptest_buf *b, int far, const unsigned char *t, const unsigned char *r)
{
    memset(b, 0, sizeof *b);
    b_put(b, "MZ", 2); b_put(b, r, 5000);                       /* the stub */
    const char *n1[] = { "cd.ini" };
    const unsigned char *d1[] = { t };
    size_t s1[] = { 2143 };
    int f1[] = { 1 };
    size_t g = gap(b, 41), z0 = b->n;
    zip(b, n1, d1, s1, f1, 1, 1);
    p32(b->p + g, (uint32_t)(b->n - z0));
    const char *n2[] = { "setup.exe", "lib/a.dll" };
    const unsigned char *d2[] = { r + 100, t + 3000 };
    size_t s2[] = { 4000, 20000 };
    int f2[] = { 0, 1 };
    if (far) b_zeros(b, 5000);
    g = gap(b, 42); z0 = b->n;
    zip(b, n2, d2, s2, f2, 2, 1);
    p32(b->p + g, (uint32_t)(b->n - z0));
    const char *n3[] = { "lib/b.dll", "cd.ini" };
    const unsigned char *d3[] = { t + 100, r + 4000 };
    size_t s3[] = { 7000, 333 };
    int f3[] = { 1, 0 };
    g = gap(b, 54); z0 = b->n;
    zip(b, n3, d3, s3, f3, 2, 0);
    p32(b->p + g, (uint32_t)(b->n - z0));
}

static void case_seq(void)
{
    unsigned char *t = ps_bytes(30000, 0), *r = ps_bytes(9000, 1);
    ptest_buf b, c, rec;
    make(&b, 0, t, r);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_recognise(vg_plugin_find("ZIP", 2), b.p, b.n) == 1);   /* (ZIP reads the last zip only) */
    if (ps_round_trip(P, "netscape", b.p, b.n, &c, &rec, 80)) {
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
        const lmember *m = ps_find(&L, "setup.exe");
        CHECK(m && m->size == 4000 && !memcmp((m->where == VG_IN_CONTAINER ? b.p : c.p) + m->at, r + 100, 4000));
        m = ps_find(&L, "cd.ini");
        CHECK(m && m->where == VG_IN_CONTENT && m->size == 2143 && !memcmp(c.p + m->at, t, 2143));
        m = ps_find(&L, "cd.ini~2");
        CHECK(m && m->size == 333 && !memcmp((m->where == VG_IN_CONTAINER ? b.p : c.p) + m->at, r + 4000, 333));
        m = ps_find(&L, "lib/a.dll");
        CHECK(m && m->where == VG_IN_CONTENT && !memcmp(c.p + m->at, t + 3000, 20000));
        m = ps_find(&L, "lib/b.dll");
        CHECK(m && !memcmp(c.p + m->at, t + 100, 7000));
        size_t dirs = 0;
        for (size_t i = 0; i < L.n; ++i) dirs += L.m[i].kind == VG_DIR;
        CHECK(dirs == 1 && L.n == 6);
        ps_free_listing(&L);
        fprintf(stderr, "  netscape: %zu bytes, content %zu, record %zu\n", b.n, c.n, rec.n);
        ps_hostile_record(P, &c, &rec, b.n, rec.n, 100);
        free(c.p); free(rec.p);
    }
    ps_hostile_container(P, b.p, b.n, b.n, 60);
    /* one zip alone: ZIP's, not ZIPSEQ's */
    ptest_buf one = { 0 };
    const char *n1[] = { "x" };
    const unsigned char *d1[] = { t };
    size_t s1[] = { 100 };
    int f1[] = { 0 };
    zip(&one, n1, d1, s1, f1, 1, 0);
    CHECK(ps_recognise(P, one.p, one.n) == 0);
    /* zips further apart than a gap may be: the chain stops there (the last two still chained: recognised; the first
     * zip's cd.ini is not listed, the last zip's is) */
    ptest_buf far;
    make(&far, 1, t, r);
    CHECK(ps_recognise(P, far.p, far.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, far.p, far.n, &L, err) == VG_OK && ps_find(&L, "lib/a.dll") && ps_find(&L, "cd.ini") && !ps_find(&L, "cd.ini~2"));
    ps_free_listing(&L);
    free(one.p); free(far.p); free(b.p); free(t); free(r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ZIPSEQ", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "a Netscape installer's zips\n");
    case_seq();
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *a = pl_read_spec(argv[i], &n);
        ptest_buf c, r;
        if (a && ps_round_trip(P, argv[i], a, n, &c, &r, 20)) { fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", argv[i], n, c.n, r.n); free(c.p); free(r.p); }
        else CHECK(0);
        free(a);
    }
    return PTEST_DONE();
}
