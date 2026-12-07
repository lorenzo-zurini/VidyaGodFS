/* test_ipk.c - the IPK plugin, version 1 (UbiArt bundles, version 3): a bundle made here (stored files, zlib streams
 * made by zlib at two levels, a stream zlib does not make (two stored blocks: the deflate model's or tokens), a stream
 * that does not decode (kept raw), an empty file, UTF-16 paths) decodes to every file's bytes, lists them by path in the
 * content, and is made again bit for bit; damaged bundles are refused or made again, never crash; another version, a
 * file kept in two places and a directory past the data are refused.
 *
 * Extra arguments are real bundles (or path:offset:size ranges) to code too (read only).
 */
#include "plist.h"

#include <zlib.h>

static const vg_plugin *P;

static void be(ptest_buf *b, uint32_t v) { for (int i = 3; i >= 0; --i) b_u8(b, (v >> (8 * i)) & 255); }

typedef struct ent { const char *name; const unsigned char *d; size_t n; size_t un; int places; } ent;

static void make(ptest_buf *b, const ent *E, size_t n, uint32_t version)
{
    ptest_buf dir = { 0 }, data = { 0 };
    for (size_t i = 0; i < n; ++i) {
        size_t off = data.n;
        b_put(&data, E[i].d, E[i].n);
        be(&dir, (uint32_t)E[i].places); be(&dir, (uint32_t)E[i].un); be(&dir, E[i].n == E[i].un ? 0 : (uint32_t)E[i].n);
        be(&dir, 0x01CCBEF4); be(&dir, 0x39E5D993);
        be(&dir, 0); be(&dir, (uint32_t)off);
        size_t nl = strlen(E[i].name);
        be(&dir, (uint32_t)nl);
        for (size_t k = 0; k < nl; ++k) { b_u8(&dir, 0); b_u8(&dir, (unsigned char)E[i].name[k]); }
    }
    memset(b, 0, sizeof *b);
    be(b, 0x50EC12BA); be(b, version); be(b, 0); be(b, (uint32_t)(48 + dir.n)); be(b, (uint32_t)n);
    be(b, 0); be(b, 1); be(b, 1); be(b, 0); be(b, 0x345429C7); be(b, 0); be(b, (uint32_t)n);
    b_put(b, dir.p, dir.n);
    b_put(b, data.p, data.n);
    free(dir.p); free(data.p);
}

static unsigned char *zl(const unsigned char *d, size_t n, int level, size_t *out)
{
    uLongf k = compressBound(n);
    unsigned char *z = malloc(k);
    compress2(z, &k, d, n, level);
    *out = k;
    return z;
}

static void case_bundle(void)
{
    unsigned char *t = ps_bytes(60000, 0), *r = ps_bytes(9000, 1);
    size_t z6n, z9n;
    unsigned char *z6 = zl(t, 30000, 6, &z6n), *z9 = zl(t + 10000, 40000, 9, &z9n);
    /* zlib header, two stored blocks (1000 and 2000 bytes), the Adler-32: no zlib level makes this */
    ptest_buf s = { 0 };
    b_u8(&s, 0x78); b_u8(&s, 0x01);
    b_u8(&s, 0); b_u16(&s, 1000); b_u16(&s, (unsigned)~1000 & 0xFFFF); b_put(&s, r, 1000);
    b_u8(&s, 1); b_u16(&s, 2000); b_u16(&s, (unsigned)~2000 & 0xFFFF); b_put(&s, r + 1000, 2000);
    uLong ad = adler32(1, r, 3000);
    be(&s, (uint32_t)ad);
    unsigned char junk[64];
    for (int i = 0; i < 64; ++i) junk[i] = (unsigned char)(i * 37 + 5);
    ent E[] = { { "itf_cooked/pc/a.tga.ckd", z6, z6n, 30000, 1 }, { "itf_cooked/pc/b.isc.ckd", r, 4000, 4000, 1 },
                { "common.alias", z9, z9n, 40000, 1 }, { "stored.png.ckd", s.p, s.n, 3000, 1 },
                { "empty.txt", NULL, 0, 0, 1 }, { "broken.ckd", junk, 64, 5000, 1 } };
    ptest_buf b, c, rec;
    make(&b, E, 6, 3);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    if (ps_round_trip(P, "bundle", b.p, b.n, &c, &rec, 80)) {
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
        CHECK(ps_member_is(&L, "itf_cooked/pc/a.tga.ckd", c.p, t, 30000));
        CHECK(ps_member_is(&L, "itf_cooked/pc/b.isc.ckd", c.p, r, 4000));
        CHECK(ps_member_is(&L, "common.alias", c.p, t + 10000, 40000));
        CHECK(ps_member_is(&L, "stored.png.ckd", c.p, r, 3000));
        CHECK(ps_member_is(&L, "empty.txt", c.p, NULL, 0));
        const lmember *m = ps_find(&L, "broken.ckd");
        CHECK(m && m->size == 5000 && m->where == VG_IN_CONTENT);
        ps_free_listing(&L);
        /* the record: the directory, the stored blocks' and the broken stream's bytes, the rest small */
        CHECK(rec.n < 48 + 400 + 3100 + 64 + 600);
        fprintf(stderr, "  bundle: %zu bytes, content %zu, record %zu\n", b.n, c.n, rec.n);
        ps_hostile_record(P, &c, &rec, b.n, rec.n, 150);
        free(c.p); free(rec.p);
    }
    ps_hostile_container(P, b.p, b.n, 48 + 400, 60);
    unsigned char *x = malloc(b.n);
    char err[256] = "";
    memcpy(x, b.p, b.n); x[7] = 5;   /* version 5 (Rayman Legends): not this plugin's */
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[47] = 7;  /* the count's second copy differs */
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[48 + 3] = 2;  /* a file kept in two places */
    CHECK(ps_decode(P, x, b.n, &c, &rec, err) == VG_ERR && strstr(err, "places"));
    free(c.p); free(rec.p);
    memcpy(x, b.p, b.n); x[48 + 24] = 0x7F;  /* the first file's offset past the data */
    CHECK(ps_decode(P, x, b.n, &c, &rec, err) == VG_ERR && strstr(err, "past"));
    free(c.p); free(rec.p);
    CHECK(ps_recognise(P, b.p, 40) == 0);
    free(x); free(b.p); free(s.p); free(z6); free(z9); free(t); free(r);
}

static void real(const char *spec)
{
    size_t n;
    unsigned char *a = pl_read_spec(spec, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, spec, a, n, &c, &r, 20)) { fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", spec, n, c.n, r.n); free(c.p); free(r.p); }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("IPK", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "a bundle\n");
    case_bundle();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
