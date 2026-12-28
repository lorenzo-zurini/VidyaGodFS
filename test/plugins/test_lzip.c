/* test_lzip.c - the LZIP plugin: lzip files made here (members whose LZMA stream the LZMA SDK 9.20's encoder makes at
 * lzip's settings: fast bytes 36 and 273, so MADE; one at fast bytes 50, which the plugin does not try: kept RAW), two
 * members back to back, bytes after the last: the member is the decoded bytes, every file is made again bit for bit, a
 * made unit leaves no stream in the record; a trailer that does not match its data and a stream cut short are refused;
 * damaged files and records never crash.
 *
 * Version 2 (arc-lzmazoo, no fallbacks; case_v2): known answers of lzlib's minilzip 1.13 (and 1.9, 1.11: the same bytes)
 * at -0, -3, -6 and -9, made here by lzlibenc.c and checked against them; version 1 keeps those streams raw, version 2
 * makes them (record_kept 0, "VGLZIPR2"); version 1's exact cases under version 2; the stream no setting makes (the SDK
 * at fast bytes 50) refused by version 2; the two layouts' encoders never close each other's records. LZIP_V2_ONLY runs it
 * alone.
 *
 * Extra arguments are real .lz files to round-trip too (read only), their numbers printed (version 2).
 */
#include "psimple.h"
#include "lzlibenc.h"
#include "lzmaenc.h"

#include <zlib.h>

extern const vg_plugin vg_plugin_lzip;
extern const vg_plugin vg_plugin_lzip2;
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

/* ---- version 2: lzlib's encoder (lzip's), no raw stream ---------------------------------------------------------- */

static uint64_t lks;
static uint64_t lkr(void) { lks ^= lks << 13; lks ^= lks >> 7; lks ^= lks << 17; return lks; }
/* the known answers' input: lines of words, stretches of 3-byte pixels (the generator minilzip's answers were made of) */
static unsigned char *la_input(size_t n, uint64_t seed)
{
    static const char *w[] = { "lzma ", "chunk ", "props ", "dict ", "xz ", "block\n", "filter ", "delta " };
    unsigned char *d = malloc(n);
    lks = seed;
    size_t i = 0;
    while (i < n) {
        if (lkr() % 4 == 0) {
            unsigned r = (unsigned)lkr() & 255, g = (unsigned)lkr() & 255, b = (unsigned)lkr() & 255;
            size_t L = 30 + lkr() % 200;
            while (L-- && i + 3 <= n) { d[i++] = (unsigned char)r; d[i++] = (unsigned char)g; d[i++] = (unsigned char)b; r += lkr() % 3; g += 1; }
            if (i + 3 > n) while (i < n) d[i++] = 0;
        } else { const char *x = w[lkr() % 8]; for (size_t j = 0; x[j] && i < n; ++j) d[i++] = (unsigned char)x[j]; }
    }
    return d;
}
static uint64_t fnv64(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; } return h; }

static void case_v2(void)
{
    const vg_plugin *P1 = &vg_plugin_lzip, *P2 = &vg_plugin_lzip2;
    CHECK(P2->record_kept != NULL);
    char err[256] = "";
    unsigned char *d = la_input(30000, 7);
    static const struct { int dict, mlen; size_t len; uint64_t h; } K[] = {   /* minilzip 1.13 -0, -6, -9, -3 */
        { 65535, 16, 24439, 0x0067c75881ce4dafull }, { 1 << 23, 36, 14130, 0x4a40867857b82ba7ull },
        { 1 << 25, 273, 13940, 0x92e5d486b2a3c937ull }, { 1 << 21, 8, 14154, 0x12791ab20c577fcbull },
    };
    for (size_t k = 0; k < sizeof K / sizeof K[0]; ++k) {
        ptest_buf f = { 0 }, c, r;
        size_t cap = 60000, on = cap;
        unsigned char *z = malloc(cap);
        CHECK(lzlibenc_member(d, 30000, K[k].dict, K[k].mlen, z, &on) == 0);
        const int ka = on == K[k].len && fnv64(z, on) == K[k].h;
        CHECK(ka);
        if (!ka) fprintf(stderr, "  known answer %zu: %zu bytes, %016llx\n", k, on, (unsigned long long)fnv64(z, on));
        b_put(&f, z, on);
        free(z);
        CHECK(ps_decode(P1, f.p, f.n, &c, &r, err) == VG_OK && r.n > f.n - 100);   /* version 1: the stream kept */
        free(c.p); free(r.p);
        char label[48];
        snprintf(label, sizeof label, "v2 lzlib level %zu", k);
        CHECK(ps_round_trip(P2, label, f.p, f.n, &c, &r, 20) && c.n == 30000 && memcmp(c.p, d, 30000) == 0 && r.n < 200);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->record_kept(&rr) == 0 && memcmp(r.p + r.n - 40, "VGLZIPR2", 8) == 0);
        CHECK(P1->encoder_open(&cr, &rr, err, sizeof err) == NULL && P1->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        if (k == 1) ps_hostile_record(P2, &c, &r, f.n, r.n, 120);
        free(c.p); free(r.p); free(f.p);
    }
    /* version 1's exact cases under version 2 (the SDK at fast bytes 36 and 273, a version 0 member, empty), and version 1's
     * records refused by version 2's encoder */
    {
        ptest_buf f = { 0 }, c, r, c1, r1;
        member(&f, d, 20000, 23, 273);
        member_v(&f, d + 20000, 9000, 16, 36, 0);
        member(&f, d, 0, 12, 36);
        b_put(&f, "tail", 4);
        CHECK(ps_round_trip(P2, "v2 sdk members", f.p, f.n, &c, &r, 20) && r.n < 300);
        ptest_mem cm, rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->record_kept(&rr) == 0);
        CHECK(ps_decode(P1, f.p, f.n, &c1, &r1, err) == VG_OK && c1.n == c.n && memcmp(c1.p, c.p, c.n) == 0);
        vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
        CHECK(P2->encoder_open(&cr1, &rr1, err, sizeof err) == NULL && P2->record_kept(&rr1) == UINT64_MAX);
        free(c.p); free(r.p); free(c1.p); free(r1.p); free(f.p);
    }
    /* the SDK at fast bytes 50 (no setting tried makes it): version 2 refuses, version 1 keeps it raw */
    {
        ptest_buf f = { 0 }, c, r;
        member(&f, d, 30000, 20, 50);
        CHECK(ps_decode(P2, f.p, f.n, &c, &r, err) == VG_ERR && strstr(err, "keeps no stream"));
        free(c.p); free(r.p);
        CHECK(ps_decode(P1, f.p, f.n, &c, &r, err) == VG_OK);
        free(c.p); free(r.p); free(f.p);
    }
    free(d);
}

int main(int argc, char **argv)
{
    if (getenv("LZIP_V2_ONLY")) { case_v2(); return PTEST_DONE(); }
    if (argc > 1) { P = &vg_plugin_lzip2; for (int i = 1; i < argc; ++i) real(argv[i]); return PTEST_DONE(); }   /* (real files: version 2) */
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
    fprintf(stderr, "version 2\n");
    case_v2();
    free(t);
    return PTEST_DONE();
}
