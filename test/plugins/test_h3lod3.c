/* test_h3lod3.c - H3LOD version 3 (src/plugins/h3lod2.c): Horn of the Abyss's method 2 files (cut lzip members) MADE
 * AGAIN by lzmaenc.h's lzma_sdk920z_encode (the LZMA SDK 9.20 encoder with a mixing table of zeros, HotA.dll's), kind 4
 * of record layout H3LOD/2. Known answers for the encoder (values from the encoder that makes all 2,970 method 2 files of
 * HotA 1.8.0's HotA.lod bit for bit), one of them over an input where the binary tree's cut and the main hash's byte 3
 * decide; a HotA LOD with method 2 files at levels 0, 1 and 12, one made by another encoder (kept, as version 2 keeps
 * every one), stored, zlib and incompressible files, made again whole, in pieces and at random places, with a record
 * smaller than version 2's by the method 2 bytes; version 3 reading version 2's records, version 2 refusing version 3's;
 * kind 4 records whose settings are damaged refused; version 2's refusals; a plain LOD as version 2 reads it; hostile
 * containers and records (ppc.h). Then real files given on the command line. */
#include <zlib.h>

#include "lzmaenc.h"
#include "ppc.h"

static unsigned char *TEXT, *RAND, *TWICE;
static const size_t TEXT_N = 120000, RAND_N = 9000;

static void make_sources(void)
{
    static const char *words[] = { "AVWhota", ".def", "\x00\x00\x00", "Heroes ", "of the Abyss ", "\xff\xff\x96", "pcx", "ing " };
    TEXT = malloc(TEXT_N);
    RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; size_t wl = strlen(w) ? strlen(w) : 3; for (size_t k = 0; k < wl && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
    TWICE = malloc(12000);
    memcpy(TWICE, RAND, 6000);
    memcpy(TWICE + 6000, RAND, 6000);
}

static void zlib_of(ptest_buf *o, const unsigned char *d, size_t n, int level)
{
    uLongf cap = compressBound((uLong)n);
    unsigned char *b = malloc(cap);
    compress2(b, &cap, d, (uLong)n, level);
    wbytes(o, b, cap);
    free(b);
}

static void w64(ptest_buf *o, uint64_t v) { w32(o, (uint32_t)v); w32(o, (uint32_t)(v >> 32)); }

static const uint16_t MLEN[13] = { 5, 6, 7, 8, 10, 16, 20, 28, 36, 68, 132, 273, 273 };

/* a cut lzip member as HotA stores it: the level index, an LZMA stream (HotA's encoder, or SDK 9.20's when `other`), FF FF
 * FF FF, the decoded size and the member size + 5. dict: the encoder's dictionary (at least the data's size) */
static void lzip_cut(ptest_buf *o, const unsigned char *d, size_t n, unsigned level, uint32_t dict, int other)
{
    size_t cap = n * 2 + 4096, ol = cap;
    unsigned char *s = malloc(cap), props[5];
    const unsigned fb = level < 13 ? MLEN[level] : 5;
    CHECK((other ? lzma_sdk920_encode : lzma_sdk920z_encode)(d, n, dict, 3, 0, 2, (int)fb, 1, 1, 4, 1, props, s, &ol) == 0);
    const size_t at = o->n;
    w8(o, level);
    wbytes(o, s, ol);
    w32(o, 0xFFFFFFFFu);
    w64(o, (uint64_t)n);
    w64(o, (uint64_t)(o->n - at + 8) + 5);
    free(s);
}

static uint32_t fnv1a(const char *s)
{
    uint32_t h = 0x811c9dc5u;
    for (; *s; ++s) h = (h ^ (unsigned char)(*s >= 'A' && *s <= 'Z' ? *s + 32 : *s)) * 0x1000193u;
    return h;
}

/* method: 0 stored, 1 HotA's own coder, 2 a cut lzip member (HotA's encoder), 3 zlib, 4 a cut lzip member by SDK 9.20 */
typedef struct hf { const char *name; const unsigned char *d; size_t n; int method; unsigned level; uint32_t dict; } hf;

static ptest_buf make_hota(const hf *f, int nf, uint32_t K)
{
    ptest_buf a = { 0 }, data = { 0 };
    uint32_t at[16], cs[16];
    const size_t dir_end = 92 + 32 * (size_t)nf;
    for (int i = 0; i < nf; ++i) {
        at[i] = (uint32_t)(dir_end + data.n);
        size_t before = data.n;
        if (f[i].method == 3) zlib_of(&data, f[i].d, f[i].n, 6);
        else if (f[i].method == 2 || f[i].method == 4) lzip_cut(&data, f[i].d, f[i].n, f[i].level, f[i].dict, f[i].method == 4);
        else if (f[i].method == 1) { w8(&data, 1); wbytes(&data, f[i].d, f[i].n); }
        else wbytes(&data, f[i].d, f[i].n);
        cs[i] = f[i].method ? (uint32_t)(data.n - before) : 0;
    }
    wbytes(&a, "LOD\0", 4); w32(&a, 200); w32(&a, (uint32_t)nf); w32(&a, K);
    for (int i = 0; i < 76; ++i) w8(&a, (unsigned)rnd());
    for (int i = 0; i < nf; ++i) {
        w32(&a, fnv1a(f[i].name));
        w32(&a, at[i] ^ K); w32(&a, (uint32_t)f[i].n ^ K); w32(&a, cs[i] ^ K);
        w8(&a, (unsigned)(f[i].method == 4 ? 2 : f[i].method));
        for (int k = 0; k < 15; ++k) w8(&a, (unsigned)rnd());
    }
    wbytes(&a, data.p, data.n);
    free(data.p);
    return a;
}

static void hname(char *out, const char *name) { snprintf(out, 16, "%08x", (unsigned)fnv1a(name)); }

/* ---- the encoder's known answers -------------------------------------------------------------------------------------- */

static uint32_t crc_of_stream(const unsigned char *d, size_t n, uint32_t dict, int fb, int zero, size_t *len)
{
    size_t cap = n * 2 + 4096, ol = cap;
    unsigned char *s = malloc(cap), props[5];
    CHECK((zero ? lzma_sdk920z_encode : lzma_sdk920_encode)(d, n, dict, 3, 0, 2, fb, 1, 1, 4, 1, props, s, &ol) == 0);
    const uint32_t c = (uint32_t)crc32(0, s, (uInt)ol);
    *len = ol;
    free(s);
    return c;
}

static void case_known_answers(void)
{
    /* 60,000 random bytes over 6 values: the binary tree's buckets run deep, so its cut decides near the dictionary's end,
     * and the main hash's byte 3 counts (a table of zeros for bytes 0 and 3 alike, as HotA's 2,970 files need: with the
     * CRC table for byte 3 only, 269 of them come out otherwise) */
    {
        const size_t n = 60000;
        unsigned char *d = malloc(n);
        uint64_t x = 0x9E3779B97F4A7C15ull * 11u;
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        for (size_t i = 0; i < n; ++i) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; d[i] = (unsigned char)((uint32_t)x % 6u); }
        size_t len;
        const uint32_t c = crc_of_stream(d, n, 0x1000, 5, 1, &len);
        CHECK(c == 0x47820459u && len == 21999);
        if (c != 0x47820459u || len != 21999) fprintf(stderr, "  known answer (6 values): crc 0x%08x len %zu\n", (unsigned)c, len);
        free(d);
    }
    /* HotA's level 0 (4 KiB, fast bytes 5) and level 1 (64 KiB, 6), and fast bytes 273, over the test's text */
    struct { size_t n; uint32_t dict; int fb; uint32_t crc; size_t len; } k[] = {
        { 40000, 0x1000, 5, 0, 0 }, { 7000, 0x10000, 6, 0, 0 }, { 30000, 0x10000, 273, 0, 0 },
    };
    static const uint32_t want_crc[3] = { 0x57bcd26au, 0x7cf2004au, 0xecc0bc07u };
    static const size_t want_len[3] = { 6608, 1262, 3755 };
    for (int i = 0; i < 3; ++i) {
        size_t l0, l1;
        k[i].crc = crc_of_stream(TEXT, k[i].n, k[i].dict, k[i].fb, 1, &k[i].len);
        const uint32_t sdk = crc_of_stream(TEXT, k[i].n, k[i].dict, k[i].fb, 0, &l0);
        CHECK(k[i].crc == want_crc[i] && k[i].len == want_len[i]);
        CHECK(sdk != k[i].crc);   /* (the zero table changes the stream: SDK 9.20's own differs) */
        if (k[i].crc != want_crc[i] || k[i].len != want_len[i]) fprintf(stderr, "  known answer %d: crc 0x%08x len %zu\n", i, (unsigned)k[i].crc, k[i].len);
        /* a dictionary larger than the data, when this one is too, makes the same stream (h3lod2.c halves the level's) */
        if (k[i].dict < k[i].n) continue;
        const uint32_t big = crc_of_stream(TEXT, k[i].n, 0x400000, k[i].fb, 1, &l1);
        CHECK(big == k[i].crc && l1 == k[i].len);
    }
}

/* ---- HotA ---- */

static const uint32_t K = 0x18525487u;

static void case_hota(void)
{
    const vg_plugin *P2 = vg_plugin_find("H3LOD", 2), *P3 = vg_plugin_find("H3LOD", 3);
    CHECK(P2 && P3 && !P3->nsides && P3->decode && P3->encoder_open);
    if (!P2 || !P3) return;
    P = P3;
    hf f[9] = {
        { "AVWhota0.def", TEXT, 40000, 2, 0, 0x1000 },
        { "AVWhota0.msk", RAND, 14, 0, 0, 0 },
        { "SgBack.pcx", TEXT + 100, 25000, 3, 0, 0 },
        { "AVWhota1.def", TEXT + 3, 7000, 2, 1, 0x10000 },     /* level 1: 64 KiB, fast bytes 6 */
        { "rmg.txt", RAND + 50, 3000, 0, 0, 0 },
        { "other.def", TEXT + 9, 9000, 4, 0, 0x1000 },        /* SDK 9.20's own stream: kept */
        { "empty.txt", TEXT, 0, 0, 0, 0 },
        { "big.pcx", RAND, RAND_N, 2, 0, 0x1000 },             /* incompressible */
        { "last.txt", TWICE, 12000, 2, 12, 0x4000 },          /* level 12 (64 MiB, 273): distances past 4 KiB */
    };
    ptest_buf a = make_hota(f, 9, K);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256], stats[256] = "", nm[16];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 9);
    ptest_buf c, rec;
    CHECK(round_trip("hota", a.p, a.n, &c, &rec, 80, stats));
    if (!strstr(stats, "HotA, 9 files, 2 stored, 1 zlib made again, 0 kept, 4 lzip made again, 1 lzip kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    hname(nm, "AVWhota0.def"); check_member(&l, &c, nm, TEXT, 40000);
    hname(nm, "AVWhota1.def"); check_member(&l, &c, nm, TEXT + 3, 7000);
    hname(nm, "other.def"); check_member(&l, &c, nm, TEXT + 9, 9000);
    hname(nm, "big.pcx"); check_member(&l, &c, nm, RAND, RAND_N);
    hname(nm, "last.txt"); check_member(&l, &c, nm, TWICE, 12000);
    hname(nm, "SgBack.pcx"); check_member(&l, &c, nm, TEXT + 100, 25000);
    free_listing(&l);

    /* version 2: the same content, every method 2 file kept; version 3's record is smaller by the four made again */
    P = P2;
    ptest_buf c2, rec2;
    CHECK(round_trip("hota v2", a.p, a.n, &c2, &rec2, 20, stats));
    CHECK(c2.n == c.n && memcmp(c2.p, c.p, c.n) == 0);
    CHECK(rec.n + RAND_N < rec2.n);   /* (big.pcx's stream alone is over RAND_N bytes) */
    fprintf(stderr, "  hota: record %zu bytes (version 2: %zu)\n", rec.n, rec2.n);
    /* each record through the other version: version 3 reads version 2's, version 2 refuses version 3's (kind 4) */
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
    void *e = do_open(&cr, &rr, err);
    CHECK(e == NULL);
    if (e) P->encoder_close(e);
    P = P3;
    vg_reader cr2 = ptest_reader(&cm, c2.p, c2.n), rr2 = ptest_reader(&rm, rec2.p, rec2.n);
    CHECK(do_size(&cr2, &rr2, err) == a.n);
    e = do_open(&cr2, &rr2, err);
    CHECK(e != NULL);
    if (e) {
        unsigned char *o = malloc(a.n);
        CHECK(enc_range(e, 0, o, a.n) == VG_OK && memcmp(o, a.p, a.n) == 0);
        free(o);
        P->encoder_close(e);
    }

    /* a kind 4 record's settings damaged: the encoder byte, the fast bytes, the level; or its trailer bytes changed */
    {
        /* the first method 2 file's record bytes: right after the directory's raw bytes (92 + 9 * 32) in the record */
        const size_t at = 92 + 9 * 32;
        CHECK(rec.n > at + 23 && rec.p[at] == 0 && rec.p[at + 1] == 0xFF && rec.p[at + 21] == 1 && rec.p[at + 22] == 5);
        /* how: 1 refused; 2 refused or other bytes (another stream); 0 made, one byte off (the trailer's) */
        struct { const char *label; size_t off; unsigned char v; int how; } bad[] = {
            { "encoder 2", 21, 2, 1 }, { "encoder 0", 21, 0, 1 }, { "fast bytes 4", 22, 4, 1 }, { "fast bytes varint cut", 22, 0x80, 1 },
            { "level 13", 0, 13, 1 }, { "fast bytes 6", 22, 6, 2 }, { "level 1 (64 KiB)", 0, 1, 2 }, { "a trailer byte", 5, 0x77, 0 },
        };
        for (size_t k = 0; k < sizeof bad / sizeof bad[0]; ++k) {
            unsigned char *x = malloc(rec.n);
            memcpy(x, rec.p, rec.n);
            x[at + bad[k].off] = bad[k].v;
            vg_reader cx = ptest_reader(&cm, c.p, c.n), rx = ptest_reader(&rm, x, rec.n);
            void *ex = do_open(&cx, &rx, err);
            unsigned char *o = malloc(a.n);
            int made = ex && P->encode(ex, 0, o, a.n, err, sizeof err) == VG_OK;
            if (bad[k].how == 1) { CHECK(!made); if (made) fprintf(stderr, "  %s: not refused\n", bad[k].label); }
            else if (bad[k].how == 2) CHECK(!made || memcmp(o, a.p, a.n) != 0);
            else {
                CHECK(made && memcmp(o, a.p, a.n) != 0);
                size_t d = 0;
                while (d < a.n && o[d] == a.p[d]) ++d;
                size_t d2 = a.n;
                while (d2 > d && o[d2 - 1] == a.p[d2 - 1]) --d2;
                CHECK(d2 - d == 1);
            }
            if (ex) P->encoder_close(ex);
            free(o);
            free(x);
        }
    }
    free(c.p); free(rec.p); free(c2.p); free(rec2.p);
    fuzz_archive("hota", a.p, a.n, 60);
    fuzz_record("hota", a.p, a.n, 200);
    free(a.p);

    /* version 2's refusals hold: HotA's own coder, a level past the table */
    hf g[3] = { f[0], f[1], f[2] };
    g[0].method = 1;
    ptest_buf b = make_hota(g, 3, K);
    ptest_buf cb, rb;
    CHECK(do_decode(b.p, b.n, &cb, &rb, err) == VG_ERR);
    free(cb.p); free(rb.p); free(b.p);
    g[0] = f[0];
    g[0].level = 13;
    b = make_hota(g, 3, K);
    CHECK(do_decode(b.p, b.n, &cb, &rb, err) == VG_ERR);
    free(cb.p); free(rb.p); free(b.p);
}

/* ---- a plain LOD: as version 2 ---- */

static void case_plain(void)
{
    P = vg_plugin_find("H3LOD", 3);
    ptest_buf a = { 0 }, data = { 0 };
    const char *names[2] = { "CAMPBACK.pcx", "H1Roger.h3c" };
    uint32_t at[2], cs[2];
    at[0] = 92 + 64;
    zlib_of(&data, TEXT, 50000, 9);
    cs[0] = (uint32_t)data.n;
    at[1] = (uint32_t)(92 + 64 + data.n);
    wbytes(&data, RAND, 4000);
    cs[1] = 0;
    wbytes(&a, "LOD\0", 4); w32(&a, 200); w32(&a, 2);
    for (int i = 0; i < 80; ++i) w8(&a, 0);
    for (int i = 0; i < 2; ++i) {
        unsigned char nm[16] = { 0 };
        memcpy(nm, names[i], strlen(names[i]));
        wbytes(&a, nm, 16);
        w32(&a, at[i]); w32(&a, i ? 4000 : 50000); w32(&a, 2); w32(&a, cs[i]);
    }
    wbytes(&a, data.p, data.n);
    free(data.p);
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 2);
    ptest_buf c, rec;
    CHECK(round_trip("plain", a.p, a.n, &c, &rec, 30, stats));
    if (!strstr(stats, "plain, 2 files, 1 stored, 1 zlib made again, 0 kept, 0 lzip made again, 0 lzip kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "CAMPBACK.pcx", TEXT, 50000);
    check_member(&l, &c, "H1Roger.h3c", RAND, 4000);
    free_listing(&l);
    free(c.p); free(rec.p); free(a.p);
}

int main(int argc, char **argv)
{
    make_sources();
    fprintf(stderr, "H3LOD 3, the encoder's known answers\n");
    case_known_answers();
    fprintf(stderr, "H3LOD 3, HotA\n");
    case_hota();
    fprintf(stderr, "H3LOD 3, plain\n");
    case_plain();
    P = vg_plugin_find("H3LOD", 3);
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    return PTEST_DONE();
}
