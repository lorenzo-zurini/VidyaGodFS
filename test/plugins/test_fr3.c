/* test_fr3.c - the FR3 plugin (OpenGOAL .fr3: an 8-byte decoded size, then a zstd frame): files made here with the
 * system's libzstd at level 1 (what OpenGOAL uses) and level 19 (which ZSTD 1's encoders make again) list one member,
 * the decoded bytes, and round-trip bit for bit; a head that is not the decoded size is refused; a file without the
 * frame magic at byte 8 is not recognised; damaged files and records never crash.
 *
 * Extra arguments are real .fr3 files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

#include <zstd.h>

extern const vg_plugin vg_plugin_fr3;
static const vg_plugin *P = &vg_plugin_fr3;

static ptest_buf fr3_make(const unsigned char *d, size_t n, int level, uint64_t head)
{
    ptest_buf b = { 0 };
    for (int i = 0; i < 8; ++i) b_u8(&b, (unsigned)(head >> (8 * i)) & 255);
    size_t cap = ZSTD_compressBound(n);
    unsigned char *z = malloc(cap);
    size_t zn = ZSTD_compress(z, cap, d, n, level);
    if (!ZSTD_isError(zn)) b_put(&b, z, zn);
    free(z);
    return b;
}

static void one(const char *label, size_t n, int kind, int level)
{
    unsigned char *d = ps_bytes(n, kind);
    ptest_buf f = fr3_make(d, n, level, n), c, r;
    CHECK(ps_recognise(P, f.p, f.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, f.p, f.n, &l, err) == VG_OK);
    CHECK(l.n == 1 && l.order_ok);
    if (ps_round_trip(P, label, f.p, f.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "data", c.p, d, n));
        CHECK(c.n == n);
        /* the record ends with the head and "VGFR3RC1" */
        CHECK(r.n >= 32 && memcmp(r.p + r.n - 24, "VGFR3RC1", 8) == 0 && memcmp(r.p + r.n - 32, f.p, 8) == 0);
        fprintf(stderr, "  %s: %zu bytes, record %zu\n", label, f.n, r.n);
        ps_hostile_record(P, &c, &r, f.n, r.n, 60);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, f.p, f.n, 40, 40);
    free(f.p);
    free(d);
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 20)) {
        fprintf(stderr, "  %s: %zu bytes, decoded %zu, record %zu\n", path, n, c.n, r.n);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    one("text, level 1", 300000, 0, 1);
    one("random, level 1", 20000, 1, 1);
    one("text, level 19", 200000, 0, 19);
    one("zeros, level 1", 100000, 2, 1);
    one("empty, level 1", 0, 0, 1);

    /* the head is not the decoded size: refused */
    {
        unsigned char *d = ps_bytes(5000, 0);
        ptest_buf f = fr3_make(d, 5000, 1, 4999), c, r;
        char err[256] = "";
        CHECK(ps_recognise(P, f.p, f.n) == 1);
        CHECK(ps_decode(P, f.p, f.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        /* no frame magic at byte 8: not recognised, list refused */
        f.p[8] ^= 1;
        CHECK(ps_recognise(P, f.p, f.n) == 0);
        listing l;
        CHECK(ps_list(P, f.p, f.n, &l, err) != VG_OK);
        ps_free_listing(&l);
        /* a frame with nothing before it (a plain .zst) is not an .fr3 */
        f.p[8] ^= 1;
        CHECK(ps_recognise(P, f.p + 8, f.n - 8) == 0);
        /* too short */
        CHECK(ps_recognise(P, f.p, 15) == 0);
        free(f.p);
        free(d);
    }
    /* another plugin's record is refused */
    {
        unsigned char *d = ps_bytes(9000, 0);
        ptest_buf f = fr3_make(d, 9000, 1, 9000), c, r;
        char err[256] = "";
        CHECK(ps_decode(P, f.p, f.n, &c, &r, err) == VG_OK);
        r.p[r.n - 17] ^= 1;   /* the magic's last byte */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        r.p[r.n - 17] ^= 1;
        r.p[r.n - 8] ^= 1;    /* the container's size */
        CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        free(c.p); free(r.p); free(f.p); free(d);
    }
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
