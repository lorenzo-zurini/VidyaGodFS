/* test_retropak2.c - RETROPAK version 2 (src/plugins/retropak.c, arc-lzo8): Retro Studios' .pak 3.5 archives whose
 * resources are made exactly, with no fallback: Metroid Prime 2's LZO1X blocks by lzo999's V8N (lzo1x_999 level 8 alone,
 * clean room; its known answers are test_rfa3.c's) or V8 (with lzo1x_optimize), Metroid Prime's zlib streams by their
 * zlib family unit. Synthetic paks: stored resources, V8N and V8 blocks, a block kept as it is (negative size), a zlib
 * level 9 resource, two resources sharing their bytes, an empty one, padding not zeros (version 1's exact paths) round-trip
 * with no ops in the record and record_kept 0; REFUSED: blocks another compressor made (ppc.h's greedy LZO1X), every gap
 * counted, and a zlib stream no family unit makes (a stored block, then level 9 after a full flush); each version refuses the other's record; damaged paks and records;
 * then real paks given on the command line. */
#include <zlib.h>

#include "lzo999.h"

#include "ppc.h"

#include "k8gen.h"

static unsigned char *TEXT, *RAND, K3[0x4000];
static const size_t TEXT_N = 120000, RAND_N = 9000;

static void make_sources(void)
{
    static const char *words[] = { "TXTR", "CMDL", "Samus ", "Echoes ", "\x00\x00\x00\x01", "Dark Aether ", "\xff\xff", "ing " };
    TEXT = malloc(TEXT_N);
    RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; size_t wl = strlen(w) ? strlen(w) : 4; for (size_t k = 0; k < wl && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
    k8_make(3, sizeof K3, K3);   /* (a 4-symbol alphabet: level 8 + optimize differs from level 8 alone) */
}

static void wbe32(ptest_buf *b, uint32_t v) { w8(b, v >> 24); w8(b, (v >> 16) & 255); w8(b, (v >> 8) & 255); w8(b, v & 255); }

enum { R_STORED, R_LZO, R_LZO_RAWBLOCK, R_ZLIB, R_SHARE, R_EMPTY, R_GREEDY, R_OPT, R_ZRAW };

/* an LZO1X block as lzo999 makes it */
static void l8block(ptest_buf *o, const unsigned char *d, size_t n, int variant)
{
    lzo999 *w = lzo999_new();
    lzo999_variant(w, LZO999_1X, variant);
    unsigned char *b = malloc(n + n / 8 + 64);
    size_t m = lzo999_build(w, d, n, NULL, 0, b, n + n / 8 + 64);
    wbytes(o, b, m);
    free(b);
    lzo999_free(w);
}
typedef struct rres { uint32_t id; const char *type; const unsigned char *d; size_t n; int how; } rres;

static void resource(ptest_buf *o, const rres *r)
{
    if (r->how == R_STORED) { wbytes(o, r->d, r->n); return; }
    wbe32(o, (uint32_t)r->n);
    if (r->how == R_ZLIB || r->how == R_ZRAW) {
        uLongf l = compressBound((uLong)r->n);
        unsigned char *z = malloc(l);
        compress2(z, &l, r->d, (uLong)r->n, 9);
        if (r->how == R_ZRAW) {   /* (a stream no zlib level makes: its first block stored, then the rest at level 9) */
            z_stream zs; memset(&zs, 0, sizeof zs);
            deflateInit(&zs, 0);
            zs.next_in = (Bytef *)r->d; zs.avail_in = 1000; zs.next_out = z; zs.avail_out = (uInt)l;
            deflate(&zs, Z_FULL_FLUSH);
            deflateParams(&zs, 9, Z_DEFAULT_STRATEGY);
            zs.next_in = (Bytef *)r->d + 1000; zs.avail_in = (uInt)(r->n - 1000);
            deflate(&zs, Z_FINISH);
            l = zs.total_out;
            deflateEnd(&zs);
        }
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
        if (r->how == R_GREEDY && at == 0) lzo1x(&s, r->d + at, m);
        else l8block(&s, r->d + at, m, r->how == R_OPT && at == 0 ? LZO999_V8 : LZO999_V8N);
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
        int how = r[i].how == R_SHARE ? r[i - 1].how : r[i].how;   /* (R_GREEDY, R_OPT, R_ZRAW: compressed) */
        wbe32(&a, how == R_STORED || how == R_EMPTY ? 0 : 1); wbytes(&a, r[i].type, 4); wbe32(&a, r[i].id); wbe32(&a, sz[i]); wbe32(&a, off[i]);
    }
    while (a.n < dir) w8(&a, 0);
    wbytes(&a, data.p, data.n);
    free(data.p);
    return a;
}

static uint64_t kept_of(const vg_plugin *Q, const ptest_buf *rec)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, rec->p, rec->n);
    return Q->record_kept ? Q->record_kept(&r) : UINT64_MAX - 1;
}

static void case_pak2(void)
{
    rres r[] = {
        { 0x6D489F37, "MLVL", TEXT, 3008, R_STORED },
        { 0x00000001, "TXTR", TEXT + 100, 50000, R_LZO },        /* four blocks */
        { 0xDEADBEEF, "CMDL", TEXT + 7, 0x4000 + 1000, R_LZO_RAWBLOCK },
        { 0x12345678, "ANIM", TEXT + 999, 20000, R_ZLIB },
        { 0x0000BEEF, "STRG", RAND, RAND_N, R_LZO },
        { 0x0000BEF0, "STRG", RAND, RAND_N, R_SHARE },
        { 0x00000000, "DUMB", TEXT, 0, R_EMPTY },
        { 0x00000002, "TXTR", K3, sizeof K3, R_OPT },
    };
    int nr = 8;
    ptest_buf a = make_pak(r, nr, 1);
    listing l;
    char err[512];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 8);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("pak2", a.p, a.n, &c, &rec, 80, stats));
    if (!strstr(stats, "1 stored, 5 compressed made again (8 LZO blocks: 6 by lzo999 level 8 without optimize, 1 with it, 1 as they are; 1 zlib)")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    fprintf(stderr, "  pak2: %zu bytes, content %zu, record %zu: %s\n", a.n, c.n, rec.n, stats);
    for (int i = 0; i < nr; ++i) {
        char p[32];
        snprintf(p, sizeof p, "%08X.%s", r[i].id, r[i].type);
        check_member(&l, &c, p, r[i].d, r[i].n);
    }
    free_listing(&l);
    CHECK(kept_of(P, &rec) == 0);
    CHECK(rec.n < 1200);
    /* each version refuses the other's record */
    {
        const vg_plugin *P1 = vg_plugin_find("RETROPAK", 1);
        ptest_buf c1 = { 0 }, r1 = { 0 };
        const vg_plugin *keep = P; P = P1;
        CHECK(do_decode(a.p, a.n, &c1, &r1, err) == VG_OK);
        P = keep;
        ptest_mem cm, rm, cm1, rm1;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        vg_reader cr1 = ptest_reader(&cm1, c1.p, c1.n), rr1 = ptest_reader(&rm1, r1.p, r1.n);
        CHECK(P1->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        CHECK(P->encoder_open(&cr1, &rr1, err, sizeof err) == NULL);
        CHECK(kept_of(P, &r1) == UINT64_MAX);
        CHECK(kept_of(P1, &r1) > 0);
        free(c1.p); free(r1.p);
    }
    free(c.p); free(rec.p);
    fuzz_archive("pak2", a.p, a.n, 100);
    fuzz_record("pak2", a.p, a.n, 150);
    free(a.p);
    /* refused, where version 1 falls back: blocks another compressor made, every gap counted; a zlib stream no family
     * unit makes */
    {
        rres z[] = { { 7, "TXTR", TEXT, 5000, R_GREEDY }, { 8, "TXTR", TEXT + 9, 9000, R_LZO }, { 9, "TXTR", TEXT + 99, 40000, R_GREEDY } };
        ptest_buf x = make_pak(z, 3, 0);
        ptest_buf c2 = { 0 }, r2 = { 0 };
        CHECK(do_decode(x.p, x.n, &c2, &r2, err) == VG_ERR && strstr(err, "2 of 3 compressed resources") && strstr(err, "gaps"));
        if (!strstr(err, "2 of 3 compressed resources")) fprintf(stderr, "  refused: %s\n", err);
        free(c2.p); free(r2.p);
        const vg_plugin *keep = P; P = vg_plugin_find("RETROPAK", 1);
        CHECK(do_decode(x.p, x.n, &c2, &r2, err) == VG_OK);
        P = keep;
        free(c2.p); free(r2.p);
        free(x.p);
        rres y[] = { { 10, "ANIM", TEXT + 5, 30000, R_ZRAW } };
        x = make_pak(y, 1, 0);
        CHECK(do_decode(x.p, x.n, &c2, &r2, err) == VG_ERR);   /* (refused: no unit of the zlib family makes it) */
        free(c2.p); free(r2.p);
        free(x.p);
    }
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RETROPAK", 2);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open && P->record_kept);
    make_sources();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "RETROPAK 2\n");
    case_pak2();
    free(TEXT); free(RAND);
    return PTEST_DONE();
}
