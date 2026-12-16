/* test_retropak.c - the RETROPAK plugin (src/plugins/retropak.c): Retro Studios' .pak 3.5 archives. Synthetic paks:
 * stored resources, Metroid Prime 2's compressed resources (LZO1X blocks of at most 0x4000 decoded bytes, made here by a
 * greedy LZO1X encoder; a block kept as it is under a negative size; padding up to 32 bytes), Metroid Prime's zlib
 * resources (zlib level 9), a resource whose first block size looks like a zlib header, two resources sharing their
 * bytes, an empty one; damaged paks and records; a resource that decodes to fewer bytes than it states; then real paks
 * given on the command line. */
#include <zlib.h>

#include "ppc.h"

static unsigned char *TEXT, *RAND;
static const size_t TEXT_N = 120000, RAND_N = 9000;

static void make_sources(void)
{
    static const char *words[] = { "TXTR", "CMDL", "Samus ", "Echoes ", "\x00\x00\x00\x01", "Dark Aether ", "\xff\xff", "ing " };
    TEXT = malloc(TEXT_N);
    RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; size_t wl = strlen(w) ? strlen(w) : 4; for (size_t k = 0; k < wl && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

static void wbe32(ptest_buf *b, uint32_t v) { w8(b, v >> 24); w8(b, (v >> 16) & 255); w8(b, (v >> 8) & 255); w8(b, v & 255); }
static void pbe32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

enum { R_STORED, R_LZO, R_LZO_RAWBLOCK, R_ZLIB, R_SHARE, R_EMPTY };
typedef struct rres { uint32_t id; const char *type; const unsigned char *d; size_t n; int how; } rres;

static void resource(ptest_buf *o, const rres *r)
{
    if (r->how == R_STORED) { wbytes(o, r->d, r->n); return; }
    wbe32(o, (uint32_t)r->n);
    if (r->how == R_ZLIB) {
        uLongf l = compressBound((uLong)r->n);
        unsigned char *z = malloc(l);
        compress2(z, &l, r->d, (uLong)r->n, 9);
        wbytes(o, z, l);
        free(z);
        return;
    }
    for (size_t at = 0; at < r->n; at += 0x4000) {
        size_t m = r->n - at < 0x4000 ? r->n - at : 0x4000;
        if (r->how == R_LZO_RAWBLOCK && at == 0x4000) {
            const unsigned v = (unsigned)(0x10000 - m);
            w8(o, v >> 8); w8(o, v & 255);
            wbytes(o, r->d + at, m);
            continue;
        }
        ptest_buf s = { 0 };
        lzo1x(&s, r->d + at, m);
        w8(o, (unsigned)(s.n >> 8)); w8(o, (unsigned)(s.n & 255));
        wbytes(o, s.p, s.n);
        free(s.p);
    }
}

static ptest_buf make_pak(const rres *r, int nr, int named)
{
    ptest_buf a = { 0 }, data = { 0 };
    uint32_t off[16], sz[16];
    size_t dir = 12 + (named ? 12 + 8 : 0) + 4 + 20 * (size_t)nr;
    dir = (dir + 31) & ~(size_t)31;
    for (int i = 0; i < nr; ++i) {
        if (r[i].how == R_SHARE) { off[i] = off[i - 1]; sz[i] = sz[i - 1]; continue; }
        if (r[i].how == R_EMPTY) { off[i] = (uint32_t)(dir + data.n); sz[i] = 0; continue; }
        off[i] = (uint32_t)(dir + data.n);
        resource(&data, &r[i]);
        while (data.n % 32) w8(&data, 0xA5);   /* (padding not zeros: kept as it is) */
        sz[i] = (uint32_t)(dir + data.n - off[i]);
    }
    w8(&a, 0); w8(&a, 3); w8(&a, 0); w8(&a, 5); wbe32(&a, 0);
    wbe32(&a, named ? 1 : 0);
    if (named) { wbytes(&a, "MLVL", 4); wbe32(&a, r[0].id); wbe32(&a, 8); wbytes(&a, "FrontEnd", 8); }
    wbe32(&a, (uint32_t)nr);
    for (int i = 0; i < nr; ++i) {
        int how = r[i].how == R_SHARE ? r[i - 1].how : r[i].how;
        wbe32(&a, how == R_STORED || how == R_EMPTY ? 0 : 1); wbytes(&a, r[i].type, 4); wbe32(&a, r[i].id); wbe32(&a, sz[i]); wbe32(&a, off[i]);
    }
    while (a.n < dir) w8(&a, 0);
    wbytes(&a, data.p, data.n);
    free(data.p);
    return a;
}

static void case_pak(void)
{
    rres r[] = {
        { 0x6D489F37, "MLVL", TEXT, 3008, R_STORED },          /* (a stored resource's size is its padded size) */
        { 0x00000001, "TXTR", TEXT + 100, 50000, R_LZO },        /* four blocks */
        { 0xDEADBEEF, "CMDL", TEXT + 7, 0x4000 + 1000, R_LZO_RAWBLOCK },
        { 0x12345678, "ANIM", TEXT + 999, 20000, R_ZLIB },
        { 0x0000BEEF, "STRG", RAND, RAND_N, R_LZO },
        { 0x0000BEF0, "STRG", RAND, RAND_N, R_SHARE },
        { 0x00000000, "DUMB", TEXT, 0, R_EMPTY },
        { 0x00000002, "TXTR", TEXT + 77, 777, R_LZO },
    };
    int nr = 8;
    ptest_buf a = make_pak(r, nr, 1);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rr));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 8);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("pak", a.p, a.n, &c, &rec, 80, stats));
    if (!strstr(stats, "1 stored, 5 compressed made again") || !strstr(stats, "1 as they are; 1 zlib), 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    for (int i = 0; i < nr; ++i) {
        char p[32];
        snprintf(p, sizeof p, "%08X.%s", r[i].id, r[i].type);
        check_member(&l, &c, p, r[i].d, r[i].n);
    }
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("pak", a.p, a.n, 150);
    fuzz_record("pak", a.p, a.n, 300);
    free(a.p);
    /* a block size that reads as a zlib header (0x0839: 2105 bytes, 0x0839 % 31 == 0): LZO first */
    {
        size_t n = 0;
        for (size_t len = 2000; len < 40000 && !n; ++len) {
            ptest_buf s = { 0 };
            lzo1x(&s, TEXT + 3, len);
            if ((s.n >> 8 & 0x0F) == 8 && s.n < 0x8000 && s.n % 31 == 0) n = len;
            free(s.p);
        }
        CHECK(n != 0);
        rres z[] = { { 7, "TXTR", TEXT + 3, n, R_LZO } };
        ptest_buf x = make_pak(z, 1, 0);
        CHECK(round_trip("zlib-like", x.p, x.n, &c, &rec, 20, stats));
        if (!strstr(stats, "0 zlib), 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        free(c.p); free(rec.p);
        free(x.p);
    }
    /* a resource stating more decoded bytes than its blocks make: refused; a resource past the end: refused */
    {
        rres z[] = { { 7, "TXTR", TEXT, 5000, R_LZO } };
        ptest_buf x = make_pak(z, 1, 0);
        pbe32(x.p + 64, 5001);
        ptest_buf c2, r2;
        CHECK(do_decode(x.p, x.n, &c2, &r2, err) == VG_ERR && strstr(err, "resource 00000007"));
        free(c2.p); free(r2.p);
        pbe32(x.p + 64, 5000);
        pbe32(x.p + 16 + 12, (uint32_t)x.n);   /* its stored size */
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "past"));
        free_listing(&l);
        /* not version 3.5 */
        x.p[3] = 6;
        vg_reader r3 = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&r3));
        free(x.p);
    }
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RETROPAK", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    fprintf(stderr, "Retro paks\n");
    case_pak();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    free(TEXT); free(RAND);
    return PTEST_DONE();
}
