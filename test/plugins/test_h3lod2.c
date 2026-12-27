/* test_h3lod2.c - H3LOD version 2 (src/plugins/h3lod2.c): synthetic Heroes III LODs, plain (stored and zlib files after a
 * gap, as version 1 reads them) and Horn of the Abyss's (a key at offset 12, entries of an FNV-1a name hash and keyed
 * numbers, stored files, zlib files, cut lzip members at two levels, a hash twice), each made again bit for bit; what it
 * refuses (HotA's own coder, a cut lzip member whose trailer lies about either size, a level past the table, a stream
 * without its end mark, files that overlap); HotA's "plain" key 0x7E0213; hostile containers and records (ppc.h). Then
 * real files given on the command line. */
#include <zlib.h>

#include "lzmaenc.h"
#include "ppc.h"

static unsigned char *TEXT, *RAND, *TWICE;   /* (TWICE: 6000 random bytes twice, its matches 6000 back) */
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

/* a cut lzip member as HotA stores it: the level index, an LZMA stream (lc 3, lp 0, pb 2, an end mark), FF FF FF FF,
 * the decoded size and the member size + 5 */
static void lzip_cut(ptest_buf *o, const unsigned char *d, size_t n, unsigned level, uint32_t dict, int lie_size, int lie_member, int no_mark)
{
    size_t cap = n * 2 + 4096, ol = cap;
    unsigned char *s = malloc(cap), props[5];
    CHECK(lzma_sdk920_encode(d, n, dict, 3, 0, 2, 32, 1, 1, 4, !no_mark, props, s, &ol) == 0);
    const size_t at = o->n;
    w8(o, level);
    wbytes(o, s, ol);
    w32(o, 0xFFFFFFFFu);
    w64(o, (uint64_t)n + (uint64_t)lie_size);
    w64(o, (uint64_t)(o->n - at + 8) + 5 + (uint64_t)lie_member);
    free(s);
}

static uint32_t fnv1a(const char *s)
{
    uint32_t h = 0x811c9dc5u;
    for (; *s; ++s) h = (h ^ (unsigned char)(*s >= 'A' && *s <= 'Z' ? *s + 32 : *s)) * 0x1000193u;
    return h;
}

/* ---- plain ---- */

typedef struct pf { const char *name; const unsigned char *d; size_t n; int z; } pf;

static ptest_buf make_plain(const pf *f, int nf, size_t gap)
{
    ptest_buf a = { 0 }, data = { 0 };
    uint32_t at[16], cs[16];
    const size_t dir_end = 92 + 32 * (size_t)nf;
    for (size_t i = 0; i < gap; ++i) w8(&data, 0xEE);
    for (int i = nf - 1; i >= 0; --i) {   /* files out of directory order */
        at[i] = (uint32_t)(dir_end + data.n);
        size_t before = data.n;
        if (f[i].z) zlib_of(&data, f[i].d, f[i].n, 9); else wbytes(&data, f[i].d, f[i].n);
        cs[i] = f[i].z ? (uint32_t)(data.n - before) : 0;
    }
    wbytes(&a, "LOD\0", 4); w32(&a, 200); w32(&a, (uint32_t)nf);
    for (int i = 0; i < 80; ++i) w8(&a, 0);
    for (int i = 0; i < nf; ++i) {
        unsigned char nm[16] = { 0 };
        memcpy(nm, f[i].name, strlen(f[i].name));
        nm[15] = 0x5A;   /* (what follows the NUL is kept) */
        wbytes(&a, nm, 16);
        w32(&a, at[i]); w32(&a, (uint32_t)f[i].n); w32(&a, f[i].z ? 2 : 1); w32(&a, cs[i]);
    }
    wbytes(&a, data.p, data.n);
    free(data.p);
    return a;
}

static void case_plain(void)
{
    P = vg_plugin_find("H3LOD", 2);
    CHECK(P && !P->nsides && P->decode);
    pf f[4] = { { "CAMPBACK.pcx", TEXT, 50000, 1 }, { "H1Roger.h3c", RAND, 4000, 0 }, { "zero.txt", TEXT, 0, 0 }, { "QuestLog.txt", TEXT + 7, 30000, 1 } };
    ptest_buf a = make_plain(f, 4, 333);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 4);
    ptest_buf c, rec;
    CHECK(round_trip("plain", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "plain, 4 files, 1 stored, 2 zlib made again, 0 kept, 0 lzip kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "CAMPBACK.pcx", TEXT, 50000);
    check_member(&l, &c, "H1Roger.h3c", RAND, 4000);
    check_member(&l, &c, "QuestLog.txt", TEXT + 7, 30000);
    check_member(&l, &c, "zero.txt", TEXT, 0);
    /* version 1 lists the same members */
    const vg_plugin *P2 = P;
    P = vg_plugin_find("H3LOD", 1);
    listing l1;
    CHECK(P && do_list(a.p, a.n, &l1, err) == VG_OK && l1.n == 4 && strcmp(l1.m[0].path, l.m[0].path) == 0);
    free_listing(&l1);
    P = P2;
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("plain", a.p, a.n, 60);
    fuzz_record("plain", a.p, a.n, 150);
    free(a.p);
}

/* ---- HotA ---- */

typedef struct hf { const char *name; const unsigned char *d; size_t n; int method; unsigned level; int lie_size, lie_member, no_mark; } hf;

static ptest_buf make_hota(const hf *f, int nf, uint32_t K, int overlap)
{
    ptest_buf a = { 0 }, data = { 0 };
    uint32_t at[16], cs[16];
    const size_t dir_end = 92 + 32 * (size_t)nf;
    for (int i = 0; i < nf; ++i) {
        at[i] = (uint32_t)(dir_end + data.n - (overlap && i == 2 ? 3 : 0));
        size_t before = data.n;
        if (f[i].method == 3) zlib_of(&data, f[i].d, f[i].n, 6);
        else if (f[i].method == 2) lzip_cut(&data, f[i].d, f[i].n, f[i].level, f[i].level == 12 ? 0x4000000 : f[i].level ? 0x10000 : 0x1000, f[i].lie_size, f[i].lie_member, f[i].no_mark);
        else if (f[i].method == 1) { w8(&data, 1); wbytes(&data, f[i].d, f[i].n); }
        else wbytes(&data, f[i].d, f[i].n);
        cs[i] = f[i].method ? (uint32_t)(data.n - before) : 0;
    }
    wbytes(&a, "LOD\0", 4); w32(&a, 200); w32(&a, (uint32_t)nf); w32(&a, K);
    for (int i = 0; i < 76; ++i) w8(&a, (unsigned)rnd());   /* noise */
    for (int i = 0; i < nf; ++i) {
        w32(&a, fnv1a(f[i].name));
        w32(&a, at[i] ^ K); w32(&a, (uint32_t)f[i].n ^ K); w32(&a, cs[i] ^ K);
        w8(&a, (unsigned)f[i].method);
        for (int k = 0; k < 15; ++k) w8(&a, (unsigned)rnd());
    }
    wbytes(&a, data.p, data.n);
    free(data.p);
    return a;
}

static void hname(char *out, const char *name) { snprintf(out, 16, "%08x", (unsigned)fnv1a(name)); }

static void case_hota(void)
{
    P = vg_plugin_find("H3LOD", 2);
    const uint32_t K = 0x18525487u;
    hf f[9] = {
        { "AVWhota0.def", TEXT, 40000, 2, 0, 0, 0, 0 },
        { "AVWhota0.msk", RAND, 14, 0, 0, 0, 0, 0 },
        { "SgBack.pcx", TEXT + 100, 25000, 3, 0, 0, 0, 0 },
        { "AVWhota1.DEF", TEXT + 3, 7000, 2, 1, 0, 0, 0 },     /* level 1 (64 KiB); upper case: the same hash */
        { "rmg.txt", RAND + 50, 3000, 0, 0, 0, 0, 0 },
        { "avwhota1.def", TEXT + 9, 900, 3, 0, 0, 0, 0 },      /* the hash of entry 3 again: "~2" */
        { "empty.txt", TEXT, 0, 0, 0, 0, 0, 0 },
        { "big.pcx", RAND, RAND_N, 2, 0, 0, 0, 0 },            /* incompressible */
        { "last.txt", TWICE, 12000, 2, 12, 0, 0, 0 },         /* the table's last level (64 MiB): distances past 4 KiB */
    };
    ptest_buf a = make_hota(f, 9, K, 0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256], stats[256] = "", nm[16], nm2[24];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 9);
    ptest_buf c, rec;
    CHECK(round_trip("hota", a.p, a.n, &c, &rec, 80, stats));
    if (!strstr(stats, "HotA, 9 files, 2 stored, 2 zlib made again, 0 kept, 4 lzip kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    hname(nm, "AVWhota0.def"); check_member(&l, &c, nm, TEXT, 40000);
    hname(nm, "AVWhota0.msk"); check_member(&l, &c, nm, RAND, 14);
    hname(nm, "SgBack.pcx"); check_member(&l, &c, nm, TEXT + 100, 25000);
    hname(nm, "avwhota1.def"); check_member(&l, &c, nm, TEXT + 3, 7000);
    snprintf(nm2, sizeof nm2, "%s~2", nm); check_member(&l, &c, nm2, TEXT + 9, 900);
    hname(nm, "rmg.txt"); check_member(&l, &c, nm, RAND + 50, 3000);
    hname(nm, "empty.txt"); check_member(&l, &c, nm, TEXT, 0);
    hname(nm, "big.pcx"); check_member(&l, &c, nm, RAND, RAND_N);
    hname(nm, "last.txt"); check_member(&l, &c, nm, TWICE, 12000);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("hota", a.p, a.n, 90);
    fuzz_record("hota", a.p, a.n, 200);
    /* version 1 does not read it */
    const vg_plugin *P2 = P;
    P = vg_plugin_find("H3LOD", 1);
    listing l1;
    CHECK(do_list(a.p, a.n, &l1, err) == VG_ERR || l1.n != 9);
    free_listing(&l1);
    P = P2;
    free(a.p);

    /* refusals */
    struct { const char *label; int file, method, lie_size, lie_member, no_mark; unsigned level; int listed; } bad[] = {
        { "HotA's own coder (method 1)", 0, 1, 0, 0, 0, 0, 0 },
        { "a trailer's decoded size off by one", 0, 2, 1, 0, 0, 0, 1 },
        { "a trailer's member size off by one", 0, 2, 0, 1, 0, 0, 1 },
        { "a level past the table", 0, 2, 0, 0, 0, 13, 1 },
        { "no end mark", 0, 2, 0, 0, 1, 0, 1 },
    };
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; ++k) {
        hf g[3] = { f[0], f[1], f[2] };
        g[bad[k].file].method = bad[k].method;
        g[bad[k].file].lie_size = bad[k].lie_size;
        g[bad[k].file].lie_member = bad[k].lie_member;
        g[bad[k].file].no_mark = bad[k].no_mark;
        g[bad[k].file].level = bad[k].level;
        ptest_buf b = make_hota(g, 3, K, 0);
        vg_reader rb = ptest_reader(&m, b.p, b.n);
        listing lb;
        ptest_buf cb, rb2;
        const int listed = do_list(b.p, b.n, &lb, err) == VG_OK;
        CHECK(listed == bad[k].listed && P->recognise(&rb) == bad[k].listed);
        CHECK(do_decode(b.p, b.n, &cb, &rb2, err) == VG_ERR);
        if (listed != bad[k].listed) fprintf(stderr, "  %s: listed %d\n", bad[k].label, listed);
        free_listing(&lb);
        free(cb.p); free(rb2.p); free(b.p);
    }
    /* files that overlap: not this format */
    ptest_buf o = make_hota(f, 4, K, 1);
    vg_reader ro = ptest_reader(&m, o.p, o.n);
    CHECK(!P->recognise(&ro));
    free(o.p);
    /* the key 0x7E0213 is HotA.dll's "plain": the entries are read as names */
    ptest_buf q = make_hota(f, 2, 0x7E0213u, 0);
    vg_reader rq = ptest_reader(&m, q.p, q.n);
    CHECK(!P->recognise(&rq));   /* (its numbers are keyed, so read plain they point outside the file) */
    free(q.p);
}

int main(int argc, char **argv)
{
    make_sources();
    fprintf(stderr, "H3LOD 2, plain\n");
    case_plain();
    fprintf(stderr, "H3LOD 2, HotA\n");
    case_hota();
    P = vg_plugin_find("H3LOD", 2);
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    return PTEST_DONE();
}
