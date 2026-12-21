/* test_lzip.c - the LZIP plugin: lzip files made here (members whose LZMA stream the LZMA SDK 9.20's encoder makes at
 * lzip's settings: fast bytes 36 and 273, so MADE; one at fast bytes 50, which the plugin does not try: kept RAW), two
 * members back to back, bytes after the last: the member is the decoded bytes, every file is made again bit for bit, a
 * made unit leaves no stream in the record; a trailer that does not match its data and a stream cut short are refused;
 * damaged files and records never crash.
 *
 * Extra arguments are real .lz files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"
#include "lzmaenc.h"

#include <zlib.h>

extern const vg_plugin vg_plugin_lzip;
static const vg_plugin *P = &vg_plugin_lzip;

/* one member: dictionary 2^dlog, the SDK's stream at fast bytes fb with an end mark */
static uint32_t dict_of(unsigned b) { const uint32_t base = 1u << (b & 31); return base - (base / 16) * (b >> 5); }
static void member_v(ptest_buf *f, const unsigned char *d, size_t n, unsigned dlog, int fb, int version)
{
    const size_t start = f->n;
    b_put(f, "LZIP", 4); b_u8(f, (unsigned)version); b_u8(f, dlog);
    size_t cap = n + n / 2 + 1024, on = cap;
    unsigned char *z = malloc(cap), props[5];
    CHECK(lzma_sdk920_encode(d, n, dict_of(dlog), 3, 0, 2, fb, 1, 1, 4, 1, props, z, &on) == 0);
    b_put(f, z, on);
    free(z);
    b_u32(f, (uint32_t)crc32(0, d, (uInt)n));
    b_u32(f, (uint32_t)n); b_u32(f, (uint32_t)((uint64_t)n >> 32));
    if (version) {   /* (version 0, lzip before 1.4: no member size) */
        const uint64_t ms = f->n - start + 8;
        b_u32(f, (uint32_t)ms); b_u32(f, (uint32_t)(ms >> 32));
    }
}
static void member(ptest_buf *f, const unsigned char *d, size_t n, unsigned dlog, int fb) { member_v(f, d, n, dlog, fb, 1); }

static void one(const char *label, ptest_buf *f, const unsigned char *want, size_t wn, int made)
{
    ptest_buf c, r;
    CHECK(ps_recognise(P, f->p, f->n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, f->p, f->n, &l, err) == VG_OK);
    if (ps_round_trip(P, label, f->p, f->n, &c, &r, 40)) {
        CHECK(ps_member_is(&l, "data", c.p, want, wn));
        if (made) CHECK(r.n < 200);          /* headers, trailers, the index: no stream */
        else CHECK(r.n > f->n - 100);        /* the stream kept */
        fprintf(stderr, "  %s: %zu bytes, decoded %zu, record %zu\n", label, f->n, wn, r.n);
        ps_hostile_record(P, &c, &r, f->n, r.n, 100);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, f->p, f->n, 64, 60);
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
    unsigned char *t = ps_bytes(40000, 0);
    for (size_t i = 0; i < 40000; i += 97) t[i] = (unsigned char)ps_rnd();
    {
        ptest_buf f = { 0 };
        member(&f, t, 40000, 16, 36);
        one("fast bytes 36 (made)", &f, t, 40000, 1);
        free(f.p);
    }
    {
        ptest_buf f = { 0 };
        member(&f, t, 20000, 23, 273);
        member(&f, t + 20000, 20000, 16, 36);
        b_put(&f, "\0\0\0trailing", 11);
        one("two members, fast bytes 273 and 36, trailing bytes (made)", &f, t, 40000, 1);
        free(f.p);
    }
    {   /* a dictionary of 64 KiB less a sixteenth (61440), and a repeat 63000 bytes back that only a full 64 KiB reaches */
        unsigned char *u = malloc(100000);
        for (size_t i = 0; i < 100000; ++i) u[i] = i >= 63000 ? u[i - 63000] : (unsigned char)ps_rnd();
        ptest_buf f = { 0 };
        member(&f, u, 100000, 0x20 | 16, 36);
        one("a dictionary with a fraction (made)", &f, u, 100000, 1);
        free(f.p);
        free(u);
    }
    {
        ptest_buf f = { 0 };
        member(&f, t, 30000, 20, 50);
        one("fast bytes 50 (raw)", &f, t, 30000, 0);
        free(f.p);
    }
    {
        ptest_buf f = { 0 };
        member_v(&f, t, 9000, 16, 36, 0);
        member(&f, t + 9000, 1000, 16, 36);
        one("a version 0 member, then a version 1 one (made)", &f, t, 10000, 1);
        free(f.p);
    }
    {
        ptest_buf f = { 0 };
        member(&f, t, 0, 12, 36);
        one("empty", &f, t, 0, 1);
        free(f.p);
    }
    /* refused: a trailer whose CRC is not its data's; a stream cut short; not lzip */
    {
        ptest_buf f = { 0 }, c, r;
        char err[256] = "";
        member(&f, t, 5000, 16, 36);
        f.p[f.n - 20] ^= 1;
        CHECK(ps_decode(P, f.p, f.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        f.p[f.n - 20] ^= 1;
        CHECK(ps_decode(P, f.p, f.n - 30, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        f.p[4] = 2;   /* version 2 */
        CHECK(ps_recognise(P, f.p, f.n) == 0);
        f.p[4] = 1;
        f.p[5] = 30;  /* a dictionary over 512 MiB */
        CHECK(ps_recognise(P, f.p, f.n) == 0);
        free(f.p);
    }
    for (int i = 1; i < argc; ++i) real(argv[i]);
    free(t);
    return PTEST_DONE();
}
