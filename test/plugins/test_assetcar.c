/* test_assetcar.c - Apple's LZFSE (src/plugins/lzfsex.c) and the ASSETCAR plugin (src/plugins/assetcar.c). Codec: six
 * kinds of data at many sizes (LZVN below 4 KiB, LZFSE above, a raw block for noise) encoded and decoded back, the
 * encoder pinned by known answers, cut streams refused, a small room changing the choice (a raw block). Plugin: a BOM
 * store written here (the block index, the variables, a RENDITIONS tree of one leaf path, renditions with LZFSE chunks,
 * an uncompressed one, a rendition used by two keys, blocks in any order) listed and made again; a stream no encoder of
 * ours makes (kept); refusals and damage. With file arguments: each real Assets.car made again. */
#include "lzfsex.h"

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

int main(int argc, char **argv)
{
    if (argc > 1) { P = vg_plugin_find("ASSETCAR", 1); for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "LZFSE, ASSETCAR\n");
    case_codec();
    case_car();
    return PTEST_DONE();
}
