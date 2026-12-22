/* test_assetcar.c - Apple's LZFSE (src/plugins/lzfsex.c) and the ASSETCAR plugin (src/plugins/assetcar.c). Codec: six
 * kinds of data at many sizes (LZVN below 4 KiB, LZFSE above, a raw block for noise) encoded and decoded back, the
 * encoder pinned by known answers, cut streams refused, a small room changing the choice (a raw block). Plugin: a BOM
 * store written here (the block index, the variables, a RENDITIONS tree of one leaf path, renditions with LZFSE chunks,
 * an uncompressed one, a rendition used by two keys, blocks in any order) listed and made again; a stream no encoder of
 * ours makes (kept); refusals and damage. With file arguments: each real Assets.car made again.
 *
 * Version 2 (arc-re6): a store with gzip renditions (zlib levels 6 and 9; one whose trailer's CRC-32 is wrong stays in the
 * record, unlisted), raw data renditions (one of no bytes is no member), LZFSE chunks over 786,432 bytes made by the
 * windowed encoder in each of its two schedules (arg 2 and 3, the reference making other bytes) and by the reference;
 * known answers for the windowed encoder; versions 1 and 2 refusing each other's records; a store of raw data only (version
 * 2 takes it, version 1 does not); damage. With file arguments (ASSETCAR_V=2): each real file under version 2. */
#include "lzfsex.h"

#include <zlib.h>

#include "pcodec.h"
#include "ppc.h"

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

static void case_codec(void)
{
    static const size_t sizes[] = { 0, 1, 4, 100, 4095, 4096, 5000, 70000, 300000 };
    unsigned char *d = malloc(300000), *s = malloc(700000), *o = malloc(300100);
    int bad = 0;
    for (int kind = 0; kind < 6; ++kind)
        for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; ++k) {
            size_t n = sizes[k], dn = 0;
            pc_data(kind, d, n);
            size_t m = lzfsex_encode(d, n, s, n * 2 + 4096);
            if (m == SIZE_MAX || lzfsex_decode(s, m, o, n + 100, &dn) != m || dn != n || (n && memcmp(o, d, n))) { ++bad; fprintf(stderr, "  kind %d size %zu\n", kind, n); }
        }
    CHECK(bad == 0);
    /* the block kinds: LZVN below 4 KiB, LZFSE v2 above, raw for noise */
    pc_data(1, d, 3000);
    CHECK(lzfsex_encode(d, 3000, s, 10000) != SIZE_MAX && memcmp(s, "bvxn", 4) == 0);
    pc_data(1, d, 50000);
    size_t m = lzfsex_encode(d, 50000, s, 110000);
    CHECK(m != SIZE_MAX && memcmp(s, "bvx2", 4) == 0 && memcmp(s + m - 4, "bvx$", 4) == 0);
    /* known answers (recorded once the encoder made Frostpunk's Assets.car's 27 streams byte for byte) */
    uint64_t h1 = fnv(s, m);
    pc_data(4, d, 120000);
    size_t m2 = lzfsex_encode(d, 120000, s, 250000);
    uint64_t h2 = fnv(s, m2);
#define KA_N1 10329
#define KA_H1 0x268f58e4d83153ebull
#define KA_N2 58906
#define KA_H2 0x23412cbe05f7b0c6ull
    CHECK(m == KA_N1 && h1 == KA_H1 && m2 == KA_N2 && h2 == KA_H2);
    if (m != KA_N1 || h1 != KA_H1 || m2 != KA_N2 || h2 != KA_H2) fprintf(stderr, "  known answers: %zu 0x%016llxull %zu 0x%016llxull\n", m, (unsigned long long)h1, m2, (unsigned long long)h2);
    /* cut streams */
    int cut = 0;
    size_t dn;
    for (size_t c = 0; c < m2; c += m2 / 30 + 1) if (lzfsex_decode(s, c, o, 300000, &dn) == SIZE_MAX) ++cut;
    CHECK(cut >= 29);
    /* too little room to decode */
    CHECK(lzfsex_decode(s, m2, o, 1000, &dn) == SIZE_MAX);
    /* noise in a room of its own size: a raw block */
    pc_data(0, d, 20000);
    m = lzfsex_encode(d, 20000, s, 20012);
    CHECK(m == 20012 && memcmp(s, "bvx-", 4) == 0);
    free(d); free(s); free(o);
}

/* ---- a BOM store ---------------------------------------------------------------------------------------------- */

static void wbe(ptest_buf *b, uint32_t v) { w8(b, v >> 24); w8(b, (v >> 16) & 255); w8(b, (v >> 8) & 255); w8(b, v & 255); }
static void pbe(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

typedef struct blk { ptest_buf b; } blk;

/* a rendition: CSI head, then "MLEC" with chunks of d split in nch parts (or, nch 0, d uncompressed) */
static ptest_buf rendition(const char *name, const unsigned char *d, size_t n, int nch, int junk_chunk)
{
    ptest_buf r = { 0 };
    wbytes(&r, "ISTC", 4); w32(&r, 1); w32(&r, 0); w32(&r, 64); w32(&r, (uint32_t)(n / 256 + 1)); w32(&r, 100);
    wbytes(&r, "BGRA", 4); w32(&r, 1); w32(&r, 0x5F000000); w16(&r, 10); w16(&r, 0);
    char nm[128];
    memset(nm, 0, sizeof nm);
    strncpy(nm, name, 127);
    wbytes(&r, nm, 128);
    w32(&r, 12); w32(&r, 0); w32(&r, 0); w32(&r, 0);   /* the TLVs' length, 8 bytes, the payload length (set below) */
    w32(&r, 0x3EC); w32(&r, 4); w32(&r, 0x11223344);   /* one TLV */
    size_t pay = r.n;
    if (!nch) { wbytes(&r, "DWAR", 4); wbytes(&r, d, n); }
    else {
        wbytes(&r, "MLEC", 4); w32(&r, 1); w32(&r, 4); w32(&r, (uint32_t)nch);
        unsigned char *s = malloc(n * 2 + 4096);
        for (int j = 0; j < nch; ++j) {
            size_t a = n * (size_t)j / (size_t)nch, e = n * (size_t)(j + 1) / (size_t)nch;
            size_t m = lzfsex_encode(d + a, e - a, s, (e - a) * 2 + 4096);
            if (j == junk_chunk) {   /* a stream no encoder of ours makes: a raw block where LZFSE would be */
                m = 0;
                memcpy(s, "bvx-", 4); p32(s + 4, (uint32_t)(e - a)); memcpy(s + 8, d + a, e - a); memcpy(s + 8 + e - a, "bvx$", 4);
                m = e - a + 12;
            }
            wbytes(&r, "KCBC", 4); w32(&r, 0); w32(&r, 0); w32(&r, 16); w32(&r, (uint32_t)m);
            wbytes(&r, s, m);
        }
        free(s);
    }
    p32(r.p + 180, (uint32_t)(r.n - pay));
    return r;
}

/* the store: blocks 1.. in the order given by `order` (a permutation of 1..nb), the RENDITIONS tree in block 1 */
static ptest_buf store(blk *b, int nb, const int *order, int nkeys, const int *val, const int *key)
{
    ptest_buf o = { 0 };
    wbytes(&o, "BOMStore", 8);
    wbe(&o, 1); wbe(&o, (uint32_t)nb); wbe(&o, 0); wbe(&o, 0); wbe(&o, 0); wbe(&o, 0);
    while (o.n < 512) w8(&o, 0);
    uint32_t addr[64], len[64];
    for (int i = 0; i < nb; ++i) { int k = order[i]; addr[k] = (uint32_t)o.n; len[k] = (uint32_t)b[k].b.n; wbytes(&o, b[k].b.p, b[k].b.n); w8(&o, 0xEE); }
    /* the leaf path (the last block number + 1) */
    int leaf = nb + 1;
    addr[leaf] = (uint32_t)o.n;
    w8(&o, 0); w8(&o, 1); w8(&o, 0); w8(&o, (unsigned)nkeys); wbe(&o, 0); wbe(&o, 0);
    for (int k = 0; k < nkeys; ++k) { wbe(&o, (uint32_t)val[k]); wbe(&o, (uint32_t)key[k]); }
    len[leaf] = (uint32_t)(o.n - addr[leaf]);
    /* the tree's block points at the leaf */
    pbe(o.p + addr[1] + 8, (uint32_t)leaf);
    /* the variables */
    uint32_t vo = (uint32_t)o.n;
    wbe(&o, 2); wbe(&o, 1); w8(&o, 10); wbytes(&o, "RENDITIONS", 10); wbe(&o, 2); w8(&o, 9); wbytes(&o, "CARHEADER", 9);
    uint32_t vl = (uint32_t)o.n - vo;
    uint32_t io = (uint32_t)o.n;
    wbe(&o, (uint32_t)leaf + 1); wbe(&o, 0); wbe(&o, 0);
    for (int k = 1; k <= leaf; ++k) { wbe(&o, addr[k]); wbe(&o, len[k]); }
    uint32_t il = (uint32_t)o.n - io;
    pbe(o.p + 16, io); pbe(o.p + 20, il); pbe(o.p + 24, vo); pbe(o.p + 28, vl);
    return o;
}

static void case_car(void)
{
    P = vg_plugin_find("ASSETCAR", 1);
    CHECK(P != NULL);
    if (!P) return;
    static unsigned char A[60000], B[9000], C[3000], D[20000];
    pc_data(3, A, sizeof A); pc_data(1, B, sizeof B); pc_data(2, C, sizeof C); pc_data(4, D, sizeof D);
    blk b[8];
    memset(b, 0, sizeof b);
    /* 1 the tree, 2 the CAR header, 3-7 renditions and keys */
    wbytes(&b[1].b, "tree", 4); wbe(&b[1].b, 1); wbe(&b[1].b, 0); wbe(&b[1].b, 4096); wbe(&b[1].b, 1); w8(&b[1].b, 0);
    wbytes(&b[2].b, "RATC", 4); w32(&b[2].b, 0x2D0); w32(&b[2].b, 5);
    b[3].b = rendition("AppIcon_512x512@2x.png", A, sizeof A, 4, -1);
    b[4].b = rendition("splash.png", B, sizeof B, 3, -1);
    b[5].b = rendition("tiny.png", C, sizeof C, 0, -1);
    b[6].b = rendition("splash.png", D, sizeof D, 2, 1);
    w32(&b[7].b, 0x01020304); w32(&b[7].b, 0);   /* a key */
    const int order[7] = { 1, 6, 2, 4, 7, 3, 5 };
    const int val[5] = { 3, 4, 5, 6, 3 }, key[5] = { 7, 7, 7, 7, 7 };
    ptest_buf a = store(b, 7, order, 5, val, key), c, rec;
    char stats[256] = "", err[256];
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    CHECK(round_trip("assetcar", a.p, a.n, &c, &rec, 60, stats));
    fprintf(stderr, "  assetcar: %zu bytes, record %zu: %s\n", a.n, rec.n, stats);
    CHECK(strstr(stats, "3 renditions, 8 LZFSE streams made again, 1 kept") != NULL);
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 3);
    check_member(&l, &c, "AppIcon_512x512@2x.png", A, sizeof A);
    const lmember *s1 = find_member(&l, "splash.png"), *s2 = find_member(&l, "splash.png~2");
    CHECK(s1 && s2 && s1->size + s2->size == sizeof B + sizeof D);
    if (s1 && s2) {
        const lmember *sb = s1->size == sizeof B ? s1 : s2, *sd = s1->size == sizeof B ? s2 : s1;
        check_member(&l, &c, sb->path, B, sizeof B);
        check_member(&l, &c, sd->path, D, sizeof D);
    }
    CHECK(find_member(&l, "tiny.png") == NULL);   /* (uncompressed: stays in the record) */
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("assetcar", a.p, a.n, 60);
    fuzz_record("assetcar", a.p, a.n, 150);
    /* refusals: no RENDITIONS variable, not a BOM store, a chunk running past its rendition */
    unsigned char *x = malloc(a.n);
    memcpy(x, a.p, a.n);
    size_t vo = (size_t)x[24] << 24 | (size_t)x[25] << 16 | (size_t)x[26] << 8 | x[27];
    x[vo + 9] = 'X';
    CHECK(do_list(x, a.n, &l, err) == VG_ERR && strstr(err, "RENDITIONS")); free_listing(&l);
    memcpy(x, a.p, a.n);
    x[0] = 'b';
    r = ptest_reader(&m, x, a.n);
    CHECK(!P->recognise(&r));
    free(x);
    /* a catalog with no compressed rendition: nothing to decode, refused */
    {
        const int val1[1] = { 5 }, key1[1] = { 7 };
        ptest_buf e = store(b, 7, order, 1, val1, key1);
        vg_reader re = ptest_reader(&m, e.p, e.n);
        CHECK(!P->recognise(&re) && do_list(e.p, e.n, &l, err) == VG_ERR && strstr(err, "no compressed rendition"));
        free_listing(&l);
        free(e.p);
    }
    for (int i = 0; i < 8; ++i) free(b[i].b.p);
    free(a.p);
}


/* ---- version 2 -------------------------------------------------------------------------------------------------- */

static void csi_head(ptest_buf *r, const char *name)
{
    wbytes(r, "ISTC", 4); w32(r, 1); w32(r, 0); w32(r, 64); w32(r, 64); w32(r, 100);
    wbytes(r, "BGRA", 4); w32(r, 1); w32(r, 0x5F000000); w16(r, 10); w16(r, 0);
    char nm[128];
    memset(nm, 0, sizeof nm);
    strncpy(nm, name, 127);
    wbytes(r, nm, 128);
    w32(r, 0); w32(r, 0); w32(r, 0); w32(r, 0);   /* no TLVs; the payload length set by the caller */
}

/* a gzip rendition: CELM compression 2, one gzip member made by zlib at `level` (crc_off: added to its CRC-32) */
static ptest_buf rend_gzip(const char *name, const unsigned char *d, size_t n, int level, uint32_t crc_off)
{
    ptest_buf r = { 0 };
    csi_head(&r, name);
    size_t pay = r.n;
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    size_t cap = deflateBound(&z, (uLong)n) + 64;
    unsigned char *s = malloc(cap);
    z.next_in = (unsigned char *)d; z.avail_in = (uInt)n; z.next_out = s; z.avail_out = (uInt)cap;
    deflate(&z, Z_FINISH);
    size_t m = cap - z.avail_out;
    deflateEnd(&z);
    wbytes(&r, "MLEC", 4); w32(&r, 0); w32(&r, 2); w32(&r, (uint32_t)(m + 18));
    static const unsigned char gh[10] = { 0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3 };
    wbytes(&r, gh, 10);
    wbytes(&r, s, m);
    w32(&r, (uint32_t)crc32(0L, d, (uInt)n) + crc_off);
    w32(&r, (uint32_t)n);
    free(s);
    p32(r.p + 180, (uint32_t)(r.n - pay));
    return r;
}

static ptest_buf rend_data(const char *name, const unsigned char *d, size_t n)
{
    ptest_buf r = { 0 };
    csi_head(&r, name);
    size_t pay = r.n;
    wbytes(&r, "DWAR", 4); w32(&r, 0); w32(&r, (uint32_t)n);
    wbytes(&r, d, n);
    p32(r.p + 180, (uint32_t)(r.n - pay));
    return r;
}

/* an LZFSE rendition of one chunk made by the windowed encoder (first: its first window; 0: the reference) */
static ptest_buf rend_win(const char *name, const unsigned char *d, size_t n, uint64_t first)
{
    ptest_buf r = { 0 };
    csi_head(&r, name);
    size_t pay = r.n;
    unsigned char *s = malloc(n * 2 + 4096);
    size_t m = first ? lzfsex_encode_win(d, n, s, n * 2 + 4096, first, LZFSEX_XCODE_STEP) : lzfsex_encode(d, n, s, n * 2 + 4096);
    wbytes(&r, "MLEC", 4); w32(&r, 1); w32(&r, 4); w32(&r, 1);
    wbytes(&r, "KCBC", 4); w32(&r, 0); w32(&r, 0); w32(&r, 16); w32(&r, (uint32_t)m);
    wbytes(&r, s, m);
    free(s);
    p32(r.p + 180, (uint32_t)(r.n - pay));
    return r;
}

/* runs of one 4-byte pattern long enough to cross the windows, between short stretches of noise */
static void runs(unsigned char *d, size_t n, uint32_t seed)
{
    uint32_t x = seed;
    size_t i = 0;
    while (i < n) {
        x = x * 1103515245u + 12345u;
        size_t run = 3000 + (x >> 8) % 9000, noise = 16 + (x >> 20) % 200;
        unsigned char pat[4] = { (unsigned char)x, (unsigned char)(x >> 8), (unsigned char)(x >> 16), (unsigned char)(x >> 24) };
        for (size_t k = 0; k < run && i < n; ++k) d[i++] = pat[k & 3];
        for (size_t k = 0; k < noise && i < n; ++k) { x = x * 1103515245u + 12345u; d[i++] = (unsigned char)(x >> 16); }
    }
}

static void case_car2(void)
{
    const vg_plugin *P1 = vg_plugin_find("ASSETCAR", 1);
    P = vg_plugin_find("ASSETCAR", 2);
    CHECK(P != NULL && P1 != NULL);
    if (!P || !P1) return;
    /* the windowed encoder: different bytes from the reference over a window's end, the same below it; known answers */
    const size_t BIG = 1400000;
    unsigned char *W = malloc(BIG), *W2 = malloc(BIG), *s = malloc(BIG * 2 + 4096), *o = malloc(BIG + 100);
    runs(W, BIG, 7);
    runs(W2, BIG, 1234567);
    size_t mr = lzfsex_encode(W, BIG, s, BIG * 2 + 4096);
    uint64_t hr = fnv(s, mr);
    size_t m2 = lzfsex_encode_win(W, BIG, s, BIG * 2 + 4096, LZFSEX_XCODE_FIRST, LZFSEX_XCODE_STEP), dn = 0;
    uint64_t h2 = fnv(s, m2);
    CHECK(lzfsex_decode(s, m2, o, BIG + 100, &dn) == m2 && dn == BIG && memcmp(o, W, BIG) == 0);
    size_t m3 = lzfsex_encode_win(W, BIG, s, BIG * 2 + 4096, LZFSEX_XCODE_FIRST + LZFSEX_XCODE_STEP, LZFSEX_XCODE_STEP);
    uint64_t h3 = fnv(s, m3);
    CHECK(lzfsex_decode(s, m3, o, BIG + 100, &dn) == m3 && dn == BIG && memcmp(o, W, BIG) == 0);
    CHECK(h2 != hr && h3 != hr && h2 != h3);
#define KW_N2 22196
#define KW_H2 0xebad2d012ca7a92cull
#define KW_N3 22196
#define KW_H3 0xd76b6c8d62015108ull
    CHECK(m2 == KW_N2 && h2 == KW_H2 && m3 == KW_N3 && h3 == KW_H3);
    if (m2 != KW_N2 || h2 != KW_H2 || m3 != KW_N3 || h3 != KW_H3) fprintf(stderr, "  windowed known answers: %zu 0x%016llxull %zu 0x%016llxull (reference %zu)\n", m2, (unsigned long long)h2, m3, (unsigned long long)h3, mr);
    {   /* a window that ends 4 bytes before the input does is still a window of its own (pinned: no real stream shows it) */
        const size_t E = LZFSEX_XCODE_FIRST + LZFSEX_XCODE_STEP + 4;
        unsigned char *Y = malloc(E), *t = malloc(E * 2 + 4096);
        runs(Y, E, 99);
        size_t me = lzfsex_encode_win(Y, E, t, E * 2 + 4096, LZFSEX_XCODE_FIRST, LZFSEX_XCODE_STEP);
        uint64_t he = fnv(t, me);
#define KW_NE 21284
#define KW_HE 0x6a9c303cba333aa2ull
        CHECK(me == KW_NE && he == KW_HE);
        if (me != KW_NE || he != KW_HE) fprintf(stderr, "  edge known answer: %zu 0x%016llxull\n", me, (unsigned long long)he);
        free(Y); free(t);
    }
    {   /* below the first window: the reference's bytes */
        size_t a = lzfsex_encode(W, 700000, s, 1404096);
        uint64_t ha = fnv(s, a);
        size_t b = lzfsex_encode_win(W, 700000, s, 1404096, LZFSEX_XCODE_FIRST, LZFSEX_XCODE_STEP);
        CHECK(a == b && ha == fnv(s, b));
    }
    static unsigned char A[60000], G[40000], H[25000], K[7000], D[3000], E[4000];
    pc_data(3, A, sizeof A); pc_data(1, G, sizeof G); pc_data(2, H, sizeof H); pc_data(4, K, sizeof K); pc_data(3, D, sizeof D); pc_data(1, E, sizeof E);
    blk b[16];
    memset(b, 0, sizeof b);
    wbytes(&b[1].b, "tree", 4); wbe(&b[1].b, 1); wbe(&b[1].b, 0); wbe(&b[1].b, 4096); wbe(&b[1].b, 1); w8(&b[1].b, 0);
    wbytes(&b[2].b, "RATC", 4); w32(&b[2].b, 0x2D0); w32(&b[2].b, 5);
    b[3].b = rendition("lzfse.png", A, sizeof A, 3, -1);
    b[4].b = rend_gzip("icon.png", G, sizeof G, 6, 0);
    b[5].b = rend_gzip("icon9.png", H, sizeof H, 9, 0);
    b[6].b = rend_gzip("badcrc.png", K, sizeof K, 6, 1);
    b[7].b = rend_data("doc.pdf", D, sizeof D);
    b[8].b = rend_data("empty.json", NULL, 0);
    b[9].b = rend_win("win2.png", W, BIG, LZFSEX_XCODE_FIRST);
    b[10].b = rend_win("win3.png", W2, BIG, LZFSEX_XCODE_FIRST + LZFSEX_XCODE_STEP);
    b[11].b = rend_win("ref.png", W2, BIG, 0);
    b[12].b = rend_data("doc.pdf", E, sizeof E);
    w32(&b[13].b, 0x01020304); w32(&b[13].b, 0);   /* a key */
    const int order[13] = { 1, 9, 2, 4, 13, 3, 5, 12, 6, 7, 11, 8, 10 };
    const int val[11] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 4 }, key[11] = { 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13 };
    ptest_buf a = store(b, 13, order, 11, val, key), c, rec;
    char stats[512] = "", err[256];
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    CHECK(round_trip("assetcar2", a.p, a.n, &c, &rec, 60, stats));
    fprintf(stderr, "  assetcar 2: %zu bytes, record %zu: %s\n", a.n, rec.n, stats);
    CHECK(strstr(stats, "8 renditions, 6 LZFSE streams made again (2 by Xcode's newer windows), 0 kept, 2 gzip made again, 0 kept, 2 raw data") != NULL);
    CHECK(rec.n >= 8 && memcmp(rec.p + rec.n - 64, "VGACAR02", 8) == 0);
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 8);
    check_member(&l, &c, "lzfse.png", A, sizeof A);
    check_member(&l, &c, "icon.png", G, sizeof G);
    check_member(&l, &c, "icon9.png", H, sizeof H);
    check_member(&l, &c, "win2.png", W, BIG);
    check_member(&l, &c, "win3.png", W2, BIG);
    check_member(&l, &c, "ref.png", W2, BIG);
    const lmember *d1 = find_member(&l, "doc.pdf"), *d2 = find_member(&l, "doc.pdf~2");
    CHECK(d1 && d2 && d1->size + d2->size == sizeof D + sizeof E);
    if (d1 && d2) {
        check_member(&l, &c, d1->size == sizeof D ? d1->path : d2->path, D, sizeof D);
        check_member(&l, &c, d1->size == sizeof D ? d2->path : d1->path, E, sizeof E);
    }
    CHECK(find_member(&l, "badcrc.png") == NULL && find_member(&l, "empty.json") == NULL);
    free_listing(&l);
    /* version 1 over the same store: its LZFSE renditions only, the windowed ones kept; the records refuse each other */
    {
        const vg_plugin *keep = P;
        ptest_buf c1, r1;
        char st1[256] = "";
        P = P1;
        CHECK(round_trip("assetcar1", a.p, a.n, &c1, &r1, 10, st1));
        CHECK(strstr(st1, "4 renditions, 4 LZFSE streams made again, 2 kept") != NULL);
        if (!strstr(st1, "4 renditions, 4 LZFSE streams made again, 2 kept")) fprintf(stderr, "  version 1: %s\n", st1);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c1.p, c1.n), rr = ptest_reader(&rm, r1.p, r1.n);
        CHECK(keep->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        vg_reader cr2 = ptest_reader(&cm, c.p, c.n), rr2 = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P1->encoded_size(&cr2, &rr2, err, sizeof err) == UINT64_MAX);
        free(c1.p); free(r1.p);
        P = keep;
    }
    free(c.p); free(rec.p);
    fuzz_archive("assetcar2", a.p, a.n, 30);
    fuzz_record("assetcar2", a.p, a.n, 80);
    /* raw data alone: version 2 takes it, version 1 does not; empty data and a bad gzip alone: listing refuses */
    {
        const int v1[2] = { 7, 12 }, k1[2] = { 13, 13 };
        ptest_buf e = store(b, 13, order, 2, v1, k1);
        vg_reader re = ptest_reader(&m, e.p, e.n);
        CHECK(P->recognise(&re) && !P1->recognise(&re));
        CHECK(do_list(e.p, e.n, &l, err) == VG_OK && l.n == 2);
        free_listing(&l);
        free(e.p);
        const int v0[2] = { 8, 6 };
        e = store(b, 13, order, 2, v0, k1);
        re = ptest_reader(&m, e.p, e.n);
        /* (recognise only looks; listing inflates and drops the gzip whose CRC-32 is wrong) */
        CHECK(P->recognise(&re) && do_list(e.p, e.n, &l, err) == VG_ERR && strstr(err, "no rendition version 2 decodes"));
        free_listing(&l);
        free(e.p);
    }
    /* a gzip whose stated length runs past its rendition, and one whose header has flags: not taken */
    {
        ptest_buf g = rend_gzip("long.png", G, 2000, 6, 0), g2 = rend_gzip("flags.png", G, 2000, 6, 0);
        p32(g.p + 184 + 12, (uint32_t)(g.n - 184 - 16 + 1));
        g2.p[184 + 16 + 3] = 8;
        blk bb[5];
        memset(bb, 0, sizeof bb);
        bb[1].b = b[1].b; bb[2].b = g; bb[3].b = g2;
        const int ord3[3] = { 1, 2, 3 }, vv[2] = { 2, 3 }, kk[2] = { 2, 2 };
        ptest_buf e = store(bb, 3, ord3, 2, vv, kk);
        vg_reader re = ptest_reader(&m, e.p, e.n);
        CHECK(!P->recognise(&re));
        free(e.p); free(g.p); free(g2.p);
    }
    for (int i = 0; i < 16; ++i) free(b[i].b.p);
    free(a.p);
    free(W); free(W2); free(s); free(o);
}

int main(int argc, char **argv)
{
    if (argc > 1) { P = vg_plugin_find("ASSETCAR", getenv("ASSETCAR_V") ? (uint32_t)atoi(getenv("ASSETCAR_V")) : 1); for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "LZFSE, ASSETCAR\n");
    case_codec();
    case_car();
    fprintf(stderr, "ASSETCAR 2\n");
    case_car2();
    return PTEST_DONE();
}
