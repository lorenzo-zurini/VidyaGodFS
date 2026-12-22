/* test_cmpak.c - the CMPAK plugin, version 1: Colin McRae Rally 2005's inner .pak (two sizes, an LZSS.C stream). A
 * .pak made here (LZSS.C's stream of a DDS texture) lists one member "data.dds", decodes to the texture and is made
 * again bit for bit with nothing of the stream in its record; one of other bytes is "data"; a stream LZSS.C does not
 * make (literals only) is kept RAW, still decoded to its bytes; not recognised: a compressed size that is not the file's
 * rest, decoded sizes no LZSS.C stream of that size has; damaged files and records never crash it.
 *
 *   vgfs_ptest_cmpak            the synthetic tests
 *   vgfs_ptest_cmpak FILE…      real .pak files: listed, decoded and made again bit for bit
 */
#include "psimple.h"

#include "segs.h"

static const vg_plugin *P;

static unsigned char *texture(size_t n, int dds)
{
    unsigned char *d = ps_bytes(n, 0);
    if (dds) { memcpy(d, "DDS |\0\0\0\x07\x10\x08\0", 12); for (size_t i = 128; i < n; i += 64) d[i] = (unsigned char)(i >> 6); }
    return d;
}

static void make_pak(ptest_buf *b, const unsigned char *d, size_t n, int literal_only)
{
    memset(b, 0, sizeof *b);
    size_t cap = n + n / 8 + 64;
    unsigned char *z = malloc(cap);
    size_t zn;
    if (!literal_only) zn = vgsc_olzss_encode(d, n, z, cap);
    else {   /* every token a literal: a flag byte of 8 ones before every 8 bytes */
        zn = 0;
        for (size_t i = 0; i < n; i += 8) {
            z[zn++] = 0xff;
            for (size_t k = i; k < i + 8 && k < n; ++k) z[zn++] = d[k];
        }
    }
    b_u32(b, (uint32_t)n); b_u32(b, (uint32_t)zn); b_put(b, z, zn);
    free(z);
}

static void case_pak(void)
{
    const size_t n = 32896;
    unsigned char *tex = texture(n, 1), *other = texture(5000, 0);
    ptest_buf b, c, r;
    listing l;
    char err[256] = "";
    make_pak(&b, tex, n, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1);
    CHECK(ps_round_trip(P, "cmpak", b.p, b.n, &c, &r, 200));
    CHECK(c.n == n && memcmp(c.p, tex, n) == 0);
    CHECK(ps_member_is(&l, "data.dds", c.p, tex, n) && l.m[0].where == VG_IN_CONTENT);
    CHECK(r.n < 200);   /* the head, the segments' table and the trailer: nothing of the stream */
    fprintf(stderr, "  cmpak: %zu bytes, record %zu\n", b.n, r.n);
    ps_hostile_record(P, &c, &r, b.n, r.n, 300);
    ps_free_listing(&l);
    free(c.p); free(r.p);
    /* recognise: the compressed size one more or less, a decoded size past 9 times the stream */
    b.p[4] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 0 && ps_list(P, b.p, b.n, &l, err) == VG_ERR);
    ps_free_listing(&l);
    b.p[4] -= 2;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[4] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    {
        ptest_buf x = { 0 };
        b_u32(&x, 9 * 20 + 1); b_u32(&x, 20); b_zeros(&x, 20);
        CHECK(ps_recognise(P, x.p, x.n) == 0);
        x.p[0] = 9 * 20;
        CHECK(ps_recognise(P, x.p, x.n) == 0);   /* (arc-classic-b: 28 bytes, and a first token not a literal: no longer) */
        free(x.p);
        /* (arc-classic-b) 28 bytes of a stream that opens with a literal and decodes: too small; 34 bytes of a stream
         * that decodes but opens with a match: not recognised */
        x = (ptest_buf){ 0 };
        b_u32(&x, 8); b_u32(&x, 20); b_u8(&x, 0xFF); for (int i = 0; i < 8; ++i) b_u8(&x, 'a' + (unsigned)i); b_u8(&x, 0xFF); for (int i = 0; i < 10; ++i) b_u8(&x, 'k');
        x.p[0] = 16;
        CHECK(ps_recognise(P, x.p, x.n) == 0);
        free(x.p);
        x = (ptest_buf){ 0 };
        b_u32(&x, 32); b_u32(&x, 26); b_u8(&x, 0x00); for (int i = 0; i < 8; ++i) { b_u8(&x, 0xEE); b_u8(&x, 0xF0); }
        b_u8(&x, 0xFF); for (int i = 0; i < 8; ++i) b_u8(&x, 'a' + (unsigned)i);
        CHECK(x.n == 34 && ps_recognise(P, x.p, x.n) == 0);
        free(x.p);
        x = (ptest_buf){ 0 };
        b_u32(&x, 9 * 20 + 1); b_u32(&x, 20); b_zeros(&x, 20);
        x.p[0] = 15;   /* (fewer than 8/9 of the stream less 2: no LZSS.C stream of 20 bytes decodes to so few) */
        CHECK(ps_recognise(P, x.p, x.n) == 0);
        free(x.p);
    }
    ps_hostile_container(P, b.p, b.n, 300, 300);
    free(b.p);
    /* other bytes: "data" */
    make_pak(&b, other, 5000, 0);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1 && ps_find(&l, "data"));
    CHECK(ps_round_trip(P, "cmpak-other", b.p, b.n, &c, &r, 50));
    CHECK(c.n == 5000 && memcmp(c.p, other, 5000) == 0);
    ps_free_listing(&l);
    free(c.p); free(r.p); free(b.p);
    /* literals only: valid, not what LZSS.C makes; kept RAW, still its bytes in the content */
    make_pak(&b, tex, 4000, 1);
    CHECK(ps_round_trip(P, "cmpak-literals", b.p, b.n, &c, &r, 50));
    CHECK(c.n == 4000 && memcmp(c.p, tex, 4000) == 0);
    CHECK(r.n > b.n);   /* (the stream kept whole) */
    free(c.p); free(r.p); free(b.p);
    free(tex); free(other);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1 && ps_list(P, a, n, &l, err) == VG_OK && l.n == 1);
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 20));
    printf("REAL %s | %zu bytes | %s %llu | record %zu\n", path, n, l.n ? l.m[0].path : "?", l.n ? (unsigned long long)l.m[0].size : 0ull, r.n);
    ps_free_listing(&l);
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CMPAK", 1);
    CHECK(P != NULL && P->decode != NULL && P->nsides == 0);
    if (!P) return PTEST_DONE();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real(argv[i]); return PTEST_DONE(); }
    case_pak();
    return PTEST_DONE();
}
