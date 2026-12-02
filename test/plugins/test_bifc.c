/* test_bifc.c - the BIFC plugin, version 1: a BIFC V1.0 made here (zlib blocks at several levels, a block whose Adler-32
 * is wrong, a block stating more than it decodes to, bytes after the last block) and a BIF V1.0 (.cbf) decode to their
 * BIF and are made again bit for bit, the member "data.bif" being exactly the BIF; the zlib family keeps a block's
 * record small; the BIFF plugin lists the content; damaged files and records are refused or read without a crash.
 *
 * Extra arguments are real compressed BIFs to round-trip too (read only).
 */
#include "psimple.h"

#include <zlib.h>

static const vg_plugin *P;

static void zblock(ptest_buf *b, const unsigned char *d, size_t n, int level, int stated_extra, int bad_adler)
{
    uLongf cn = compressBound(n) + 16;
    unsigned char *z = malloc(cn);
    compress2(z, &cn, d, n, level);
    if (bad_adler) z[cn - 1] ^= 0x55;
    b_u32(b, (uint32_t)(n + (size_t)stated_extra));
    b_u32(b, (uint32_t)cn);
    b_put(b, z, cn);
    free(z);
}

/* a small BIF to compress: two resources */
static unsigned char *small_bif(size_t *n)
{
    ptest_buf b;
    memset(&b, 0, sizeof b);
    unsigned char *t = ps_bytes(30000, 0), *r = ps_bytes(9000, 1);
    b_put(&b, "BIFFV1  ", 8); b_u32(&b, 2); b_u32(&b, 0); b_u32(&b, 20);
    b_u32(&b, 0); b_u32(&b, 52); b_u32(&b, 30000); b_u16(&b, 0x3F4); b_u16(&b, 0);
    b_u32(&b, 1); b_u32(&b, 52 + 30000); b_u32(&b, 9000); b_u16(&b, 0x3ED); b_u16(&b, 0);
    b_put(&b, t, 30000);
    b_put(&b, r, 9000);
    free(t);
    free(r);
    *n = b.n;
    return b.p;
}

static void case_bifc(void)
{
    size_t bn;
    unsigned char *bif = small_bif(&bn);
    ptest_buf b;
    memset(&b, 0, sizeof b);
    b_put(&b, "BIFCV1.0", 8);
    b_u32(&b, (uint32_t)bn);
    size_t o = 0;
    int k = 0;
    while (o < bn) {
        size_t m = bn - o < 8192 ? bn - o : 8192;
        zblock(&b, bif + o, m, k == 1 ? 1 : 9, 0, k == 2);
        o += m;
        ++k;
    }
    b_put(&b, "TAIL", 4);
    ptest_buf c, r;
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_round_trip(P, "bifc", b.p, b.n, &c, &r, 60));
    CHECK(c.n == bn && memcmp(c.p, bif, bn) == 0);
    fprintf(stderr, "  BIFC: %zu bytes, %d blocks, record %zu bytes\n", b.n, k, r.n);
    CHECK(r.n < 120 * (size_t)k + 8192);   /* family units, one block kept RAW */
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK && L.n == 1 && ps_member_is(&L, "data.bif", c.p, bif, bn));
    CHECK(L.m[0].where == VG_IN_CONTENT);
    ps_free_listing(&L);
    const vg_plugin *BF = vg_plugin_find("BIFF", 1);
    CHECK(BF && ps_recognise(BF, c.p, c.n) == 1);
    ps_hostile_record(P, &c, &r, b.n, r.n, 300);
    free(c.p);
    free(r.p);
    ps_hostile_container(P, b.p, b.n, 40, 60);
    /* a block that states more than it decodes to: kept RAW, the content filled with zeros */
    ptest_buf b2;
    memset(&b2, 0, sizeof b2);
    b_put(&b2, "BIFCV1.0", 8);
    b_u32(&b2, 10000);
    zblock(&b2, bif, 6000, 6, 0, 0);
    zblock(&b2, bif + 6000, 3000, 6, 1000, 0);
    CHECK(ps_round_trip(P, "bifc stated", b2.p, b2.n, &c, &r, 30));
    CHECK(c.n == 10000 && memcmp(c.p, bif, 9000) == 0 && c.p[9999] == 0);
    free(c.p);
    free(r.p);
    free(b2.p);
    free(b.p);
    /* BIF V1.0 */
    memset(&b, 0, sizeof b);
    b_put(&b, "BIF V1.0", 8);
    b_u32(&b, 11);
    b_put(&b, "AR100A.bif", 11);
    uLongf cn = compressBound(bn);
    unsigned char *z = malloc(cn);
    compress2(z, &cn, bif, bn, 1);
    b_u32(&b, (uint32_t)bn);
    b_u32(&b, (uint32_t)cn);
    b_put(&b, z, cn);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_round_trip(P, "cbf", b.p, b.n, &c, &r, 60));
    CHECK(c.n == bn && memcmp(c.p, bif, bn) == 0);
    CHECK(r.n < 200);
    free(c.p);
    free(r.p);
    /* its stream running past the file: not one */
    p32(b.p + 12 + 11 + 4, (uint32_t)cn + 1);
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(z);
    free(b.p);
    free(bif);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 20));
    fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", path, n, c.n, r.n);
    free(c.p);
    free(r.p);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("BIFC", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "compressed BIFs\n");
    case_bifc();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
