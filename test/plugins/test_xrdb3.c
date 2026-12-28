/* test_xrdb3.c - XRDB version 3 (src/plugins/xrdb.c, arc-lzoexact): S.T.A.L.K.E.R. archives whose LZO1X files are made
 * exactly, with no fallback: by lzo999's V8 (lzo1x_999 level 8 + optimize, clean room) or by version 2's predictor with
 * no correction (version 2's exact path, inherited). Known answers of V8: 32 generated inputs (5 of a 4-symbol alphabet that need the "both literals" rule, 4 designed: the 128-byte
 * lookahead limit, a bucket filled by another 3-gram) whose streams, as liblzo2
 * 2.10's lzo1x_999 at level 8 + lzo1x_optimize made them (run once in scratch as a black-box oracle: lengths and FNV-1a
 * hashes below), V8 makes again. Archives: V8 streams, version 2 predictor streams, stored files, a shared range, an empty
 * file and folders round-trip with no record byte for a stream; REFUSED: a stream another compressor made (ppc.h's
 * greedy LZO1X), a stream version 2 made only with a correction; each version refuses the other's record; damaged
 * archives and records. Then real archives on the command line. */
#include "lzhuf.h"
#include "lzo999.h"

#include "ppc.h"

/* the V8 known-answer inputs of test_xrdb3.c */
static uint64_t k8_s;
static uint64_t k8_rnd(void) { k8_s ^= k8_s << 13; k8_s ^= k8_s >> 7; k8_s ^= k8_s << 17; return k8_s; }
static void k8_make(int kind, size_t n, unsigned char *d)
{
    static const char *w[] = { "[logic]\r\n", "active = ", "walker@", "sr_idle", "\r\n", "on_info = {+", "}\r\n", "1 ", "        ", "texture" };
    k8_s = 0xA5A5F00Dull + (uint64_t)kind * 131u + n;
    size_t i = 0;
    if (kind == 0) while (i < n) { const char *s = w[k8_rnd() % 10]; for (size_t j = 0; s[j] && i < n; ++j) d[i++] = (unsigned char)s[j]; }
    else if (kind == 1) { while (i < n) { if (i > 64 && k8_rnd() % 3) { size_t D = 1 + k8_rnd() % (i < 30000 ? i : 30000), L = 3 + k8_rnd() % 60; for (size_t j = 0; j < L && i < n; ++j, ++i) d[i] = d[i - D]; } else d[i++] = (unsigned char)(k8_rnd() % 40 + 'A'); } }
    else if (kind == 2) { for (; i < n; ++i) d[i] = i >= 8 && k8_rnd() % 5 ? d[i - 8] : (unsigned char)k8_rnd(); }
    else if (kind == 3) { for (; i < n; ++i) d[i] = (unsigned char)(i % 3 ? k8_rnd() % 4 : ' '); }
    else if (kind == 10 || kind == 11) {
        /* random bytes; at 4000 a run whose match at 3500 back is 128 (kind 10) or 127 (kind 11) bytes, and one place on a
         * match of 138 bytes 2500 back: the 128-byte lookahead limit decides */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        size_t L1 = kind == 10 ? 128 : 127;
        memcpy(d + 4000 - 3500, d + 4000, L1); d[4000 - 3500 + L1] = (unsigned char)(d[4000 + L1] ^ 0x5a);
        memcpy(d + 4001 - 2500, d + 4001, 138); d[4001 - 2500 + 138] = (unsigned char)(d[4001 + 138] ^ 0xa5);
    } else if (kind == 13) {
        /* arc-lzo8: random bytes; at 26,000 a 10-byte match 20,000 back, an exact 9 48 back and an exact 8 16 back: lzo1x_999
         * level 8 codes 8@16 (the 10-to-8 step first; lengths exact) */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        const size_t P = 26000;
        memcpy(d + P - 20000 + 0, d + P, 10); d[P - 20000 + 10] = (unsigned char)(d[P + 10] ^ 0x33);
        memcpy(d + P - 48, d + P, 9); d[P - 48 + 9] = (unsigned char)(d[P + 9] ^ 0x44);
        memcpy(d + P - 16, d + P, 8); d[P - 16 + 8] = (unsigned char)(d[P + 8] ^ 0x55);
    } else if (kind == 14 || kind == 15) {
        /* arc-lzo8: random bytes; a 20-byte copy, 18 literals, then at P an 11-byte match 3,000 back and one place on a
         * match of 13 (kind 14) or 12 (kind 15) bytes 5,000 back: the run crossing 18 costs one byte of gain, so 13 wins
         * and 12 does not */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        const size_t P = 9000, L2 = kind == 14 ? 13 : 12;
        memcpy(d + P - 38, d + P - 38 - 700, 20); d[P - 18] = (unsigned char)(d[P - 18 - 700] ^ 0x11);
        memcpy(d + P + 1, d + P + 1 - 5000, L2); d[P + 1 + L2] = (unsigned char)(d[P + 1 - 5000 + L2] ^ 0x22);
        memcpy(d + P - 3000, d + P, 11); d[P - 3000 + 11] = (unsigned char)(d[P + 11] ^ 0x66);
    } else if (kind == 16) {
        /* arc-lzo8: random bytes; at 37,000 a 32-byte match 20,000 back that the shorter-code step makes 31 bytes 10,000 back,
         * and one place on a 60-byte match 36,000 back behind 600 places of the same 3 bytes: the lookahead walks the
         * whole chain (31 is under 32) and the 60 wins */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        const size_t P = 37000;
        memcpy(d + 1001, d + P + 1, 60); d[1061] = (unsigned char)(d[P + 61] ^ 0x77);
        memcpy(d + 17000, d + P, 32); d[17032] = (unsigned char)(d[P + 32] ^ 0x88);
        memcpy(d + 27000, d + P, 31); d[27031] = (unsigned char)(d[P + 31] ^ 0x99);
        for (int k = 0; k < 600; ++k) { size_t at = 2000 + 7 * (size_t)k; memcpy(d + at, d + P + 1, 3); d[at + 3] = (unsigned char)(d[P + 4] ^ 0xaa); }
    } else {
        /* kind 12: a far copy of "fe 0a fe" + 40 bytes, then 2,048 copies of the 3-gram "AA 4f 04" (which shares the bucket of
         * "fe 0a fe"), each followed by 4 random bytes, then the target "fe 0a fe" + 40 bytes: the chain is used up */
        for (; i < n; ++i) d[i] = (unsigned char)k8_rnd();
        static const unsigned char T3[3] = { 0xfe, 0x0a, 0xfe }, Q3[3] = { 0xAA, 0x4f, 0x04 };
        size_t at = 300;
        memcpy(d + at, T3, 3); size_t far = at; at += 3 + 40;
        for (int k = 0; k < 2048 && at + 8 < n; ++k) { memcpy(d + at, Q3, 3); at += 7; }
        at += 20;
        memcpy(d + at, T3, 3); memcpy(d + at + 3, d + far + 3, 40);
    }
}
static uint64_t k8_fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; } return h; }

typedef struct { int kind; size_t n; size_t len; uint64_t fnv; } k8a;
static const k8a K8[] = {
    { 0, 2000, 497, 0xdd8938f7af4737dbull },
    { 0, 30000, 4779, 0x74055e8585ff5e01ull },
    { 0, 100000, 14946, 0x070999ec019c737cull },
    { 0, 60000, 9165, 0x6e0561534ac2bb8aull },
    { 0, 5000, 1045, 0x413a169075feec64ull },
    { 0, 50000, 7763, 0xcb20573e87971e18ull },
    { 0, 120000, 17824, 0x0448dfa7ad32f8d6ull },
    { 1, 2000, 311, 0x66f8693d212ab7aeull },
    { 1, 30000, 3714, 0x9474595c40a33396ull },
    { 1, 100000, 12252, 0x15bcef3669aed866ull },
    { 1, 60000, 7159, 0xdb760f0966704b60ull },
    { 1, 5000, 641, 0xc9eae474ec996c2full },
    { 1, 50000, 6073, 0x391f24094a2f409full },
    { 1, 120000, 14662, 0x5ba8b3ca3cdb6d29ull },
    { 2, 2000, 1133, 0x71ef5baf2e6daf5bull },
    { 2, 30000, 15694, 0x20a782156ee8d465ull },
    { 2, 100000, 52569, 0x513692ab9068148full },
    { 2, 60000, 31377, 0xdba828bbfda66a27ull },
    { 2, 5000, 2617, 0x43c0f0e854decfdfull },
    { 2, 50000, 26408, 0x0dbbb2d48ba80439ull },
    { 2, 120000, 62650, 0x6b7b18d94a9e0556ull },
    { 3, 2000, 743, 0xf75b972154272a63ull },
    { 3, 5000, 1714, 0x045f68fc85566378ull },
    /* the 4-symbol inputs (kind 3) of 30,000 bytes and more: the reproducer of the "both literals" rule (12-28) */
    { 3, 30000, 9715, 0x7198276a03f549bbull },
    { 3, 100000, 32273, 0xe899f118ddddd8ccull },
    { 3, 60000, 19376, 0x122385bb2efa6d7eull },
    { 3, 50000, 16152, 0xad214214b799be8aull },
    { 3, 120000, 38803, 0x3e6dd2a6f8d735a9ull },
    /* designed: the 128-byte lookahead limit (128 and 127), and 2,048 copies of a 3-gram sharing the target's bucket */
    { 10, 9000, 8790, 0x543afca091995883ull },
    { 11, 9000, 8786, 0x54294ff5b3d15997ull },
    { 12, 16000, 12646, 0x569c50ba03ef8611ull },
    { 12, 17000, 13646, 0xd3ed0af921c7b461ull },
    /* arc-lzo8 (12-28): the shorter-code steps' order and exact lengths (13), the run crossing 18 (14, 15) */
    { 13, 30000, 30122, 0x975d2b8004b2eae7ull },
    { 14, 12000, 12023, 0x36388ea860763270ull },
    { 15, 12000, 12026, 0xf853a7d3c35b94e7ull },
    /* arc-lzo8: the lookahead's chain is cut by the match's length after its shorter-code step (16) */
    { 16, 40000, 38370, 0xdf49fdf50a3bc042ull },
};

static unsigned char *TEXT;
static const size_t TEXT_N = 120000;

static void make_sources(void)
{
    static const char *words[] = { "[logic]\r\n", "active = ", "walker@", "sr_idle", "\r\n", "on_info = {+", "}\r\n", "1 " };
    TEXT = malloc(TEXT_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
}

static uint32_t xr_rand(uint32_t *s, uint32_t range) { *s = 0x08088405u * *s + 1u; return (uint32_t)(((uint64_t)*s * range) >> 32); }
static void xr_mask(uint32_t it, uint32_t ts, uint32_t es, unsigned char *p, size_t n)
{
    unsigned char a[256];
    for (unsigned i = 0; i < 256; ++i) a[i] = (unsigned char)i;
    uint32_t s = ts;
    for (uint32_t i = 0; i < it; ++i) {
        uint32_t j = xr_rand(&s, 256), k = xr_rand(&s, 256);
        while (j == k) k = xr_rand(&s, 256);
        unsigned char t = a[j]; a[j] = a[k]; a[k] = t;
    }
    s = es;
    for (size_t i = 0; i < n; ++i) p[i] = a[p[i]] ^ (unsigned char)(xr_rand(&s, 256) & 0xFF);
}

enum { C_STORED = 0, C_LZO = 1, C_SHARE = 2, C_BADLZO = 3, C_L9 = 4, C_L9X = 5, C_L8 = 6, C_L8N = 7 };
typedef struct xf { const char *name; const unsigned char *d; size_t n; int coding; } xf;

/* an archive of files f[0, nf); key: 0 none, 1 worldwide, 2 russian; header: whether it has the 0x29A chunk */
static ptest_buf make_db(const xf *f, int nf, int header, int key)
{
    ptest_buf data = { 0 }, list = { 0 }, a = { 0 };
    const char *ini = "[header]\r\nauto_load = true\r\nentry_point = $fs_root$\\gamedata\\\r\n";
    size_t data_at = header ? 8 + strlen(ini) + 8 : 8;
    uint32_t off[32], cs[32], us[32];
    for (int i = 0; i < nf; ++i) {
        if (f[i].coding == C_SHARE) { off[i] = off[i - 1]; cs[i] = cs[i - 1]; us[i] = us[i - 1]; continue; }
        off[i] = (uint32_t)(data_at + data.n);
        us[i] = (uint32_t)f[i].n;
        if (f[i].coding == C_STORED) wbytes(&data, f[i].d, f[i].n);
        else if (f[i].coding == C_L8 || f[i].coding == C_L8N) {
            lzo999 *w = lzo999_new();
            lzo999_variant(w, LZO999_1X, f[i].coding == C_L8 ? LZO999_V8 : LZO999_V8N);
            unsigned char *o = malloc(f[i].n * 2 + 64);
            size_t m = lzo999_build(w, f[i].d, f[i].n, NULL, 0, o, f[i].n * 2 + 64);
            wbytes(&data, o, m);
            free(o);
            lzo999_free(w);
        } else if (f[i].coding == C_L9 || f[i].coding == C_L9X) {
            /* a stream as lzo1x_999 + optimize makes it (lzo999 with no corrections); C_L9X: with one correction, a
             * literal where the predictor would take its first match */
            lzo999 *w = lzo999_new();
            unsigned char *o = malloc(f[i].n * 2 + 64), corr[2] = { 0, 0 };
            size_t m = lzo999_build(w, f[i].d, f[i].n, NULL, 0, o, f[i].n * 2 + 64);
            if (f[i].coding == C_L9X) {
                /* the decision of the stream's first match, made a literal */
                size_t k;
                for (k = 1; k < 200; ++k) { corr[0] = (unsigned char)k; size_t m2 = lzo999_build(w, f[i].d, f[i].n, corr, 2, o, f[i].n * 2 + 64); if (m2 != m && m2 < f[i].n * 2) { m = m2; break; } }
            }
            wbytes(&data, o, m);
            free(o);
            lzo999_free(w);
        } else {
            ptest_buf s = { 0 };
            lzo1x(&s, f[i].d, f[i].n);
            if (f[i].coding == C_BADLZO) us[i] += 5;
            wbytes(&data, s.p, s.n);
            free(s.p);
        }
        cs[i] = (uint32_t)(data_at + data.n - off[i]);
        if (f[i].n == 0) off[i] = 872;   /* (an empty file's offset means nothing) */
    }
    /* the list: a folder first, then the files */
    const char *folder = "scripts\\";
    w16(&list, (unsigned)(16 + strlen(folder))); w32(&list, 0); w32(&list, 0); w32(&list, 0); wbytes(&list, folder, strlen(folder)); w32(&list, 0);
    for (int i = 0; i < nf; ++i) {
        size_t L = strlen(f[i].name);
        w16(&list, (unsigned)(16 + L)); w32(&list, us[i]); w32(&list, cs[i]); w32(&list, 0x12345678u + (uint32_t)i);
        wbytes(&list, f[i].name, L); w32(&list, off[i]);
    }
    lzhuf *w = lzhuf_new();
    size_t cap = list.n + list.n / 2 + 64;
    unsigned char *lz = malloc(4 + cap);
    p32(lz, (uint32_t)list.n);
    size_t ln = 4 + lzhuf_encode(w, &lzhuf_xray, list.p, list.n, lz + 4, cap);
    lzhuf_free(w);
    if (key == 1) xr_mask(1024, 6011979u, 24031979u, lz, ln);
    if (key == 2) xr_mask(2048, 20091958u, 20031955u, lz, ln);
    if (header) { w32(&a, 0x29A); w32(&a, (uint32_t)strlen(ini)); wbytes(&a, ini, strlen(ini)); }
    w32(&a, 0); w32(&a, (uint32_t)data.n); wbytes(&a, data.p, data.n);
    w32(&a, 0x80000001u); w32(&a, (uint32_t)ln); wbytes(&a, lz, ln);
    free(lz); free(data.p); free(list.p);
    return a;
}


static void known_answers(void)
{
    static unsigned char d[130000], o[200000];   /* (kind 16: 40,000) */
    lzo999 *w = lzo999_new();
    CHECK(lzo999_variant(w, LZO999_1X, LZO999_V8) == 0);
    CHECK(lzo999_variant(lzo999_new() /* (leaked: a one-off) */, LZO999_1Y, LZO999_V8) == -1);
    int bad = 0;
    for (size_t k = 0; k < sizeof K8 / sizeof K8[0]; ++k) {
        k8_make(K8[k].kind, K8[k].n, d);
        size_t m = lzo999_build(w, d, K8[k].n, NULL, 0, o, sizeof o);
        if (m != K8[k].len || k8_fnv(o, m) != K8[k].fnv) { bad++; fprintf(stderr, "  V8 known answer %zu (kind %d, %zu bytes): %zu, want %zu\n", k, K8[k].kind, K8[k].n, m, K8[k].len); }
        /* V8 takes no corrections */
        unsigned char *corr = NULL; size_t cn = 0;
        CHECK(lzo999_corrections(w, o, m, d, K8[k].n, &corr, &cn) == -1);
        free(corr);
    }
    CHECK(bad == 0);
    lzo999_free(w);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("XRDB", 3);
    const vg_plugin *P2 = vg_plugin_find("XRDB", 2);
    CHECK(P != NULL && P2 != NULL);
    if (!P || !P2) return PTEST_DONE();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "XRDB 3\n");
    known_answers();
    make_sources();
    /* a 245-byte piece the optimize pass changes (so only V8N makes it) */
    size_t k8n = 0;
    {
        lzo999 *a8 = lzo999_new(), *an = lzo999_new();
        lzo999_variant(a8, LZO999_1X, LZO999_V8); lzo999_variant(an, LZO999_1X, LZO999_V8N);
        unsigned char o1[600], o2[600];
        for (size_t k = 0; k < 4000; ++k) {
            size_t m1 = lzo999_build(a8, TEXT + k, 245, NULL, 0, o1, sizeof o1), m2 = lzo999_build(an, TEXT + k, 245, NULL, 0, o2, sizeof o2);
            if (m1 != m2 || memcmp(o1, o2, m1)) { k8n = k; break; }
        }
        CHECK(k8n != 0);
        lzo999_free(a8); lzo999_free(an);
    }
    xf f[] = {
        { "scripts\\a.script", TEXT, 30000, C_L8 },
        { "scripts\\copy.script", TEXT, 30000, C_SHARE },
        { "scripts\\b.script", TEXT + 3000, 50000, C_L8 },
        { "config\\c.ltx", TEXT + 99, 3000, C_STORED },
        { "config\\empty.ltx", TEXT, 0, C_STORED },
        { "config\\v2.ltx", TEXT + 7, 9000, C_L9 },
        { "levels\\level.ltx", TEXT + k8n, 245, C_L8N },
    };
    ptest_buf a = make_db(f, 7, 1, 0);
    listing l;
    char err[512], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    int ok = round_trip("xrdb3", a.p, a.n, &c, &rec, 80, stats);
    CHECK(ok && strstr(stats, "1 stored, 2 LZO1X by lzo999 level 8, 1 by level 8 without optimize, 1 by version 2's predictor"));
    if (!strstr(stats, "2 LZO1X by lzo999 level 8")) fprintf(stderr, "  %s\n", stats);
    /* (version 2's predictor with no correction: taken by level 8 when that makes it too, else by version 2's) */
    CHECK(strstr(stats, "by version 2's predictor") != NULL && strstr(stats, "1 by level 8 without optimize"));
    for (int i = 0; i < 7; ++i) {
        char path[64];
        strcpy(path, f[i].name);
        for (char *q = path; *q; ++q) if (*q == '\\') *q = '/';
        check_member(&l, &c, path, f[i].d, f[i].n);
    }
    fprintf(stderr, "  xrdb3: %zu bytes, content %zu, record %zu: %s\n", a.n, c.n, rec.n, stats);
    free_listing(&l);
    /* each version refuses the other's record */
    {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        ptest_buf c2 = { 0 }, r2 = { 0 };
        const vg_plugin *keep = P; P = P2;
        CHECK(do_decode(a.p, a.n, &c2, &r2, err) == VG_OK);
        P = keep;
        ptest_mem cm2, rm2;
        vg_reader cr2 = ptest_reader(&cm2, c2.p, c2.n), rr2 = ptest_reader(&rm2, r2.p, r2.n);
        CHECK(P->encoder_open(&cr2, &rr2, err, sizeof err) == NULL);
        /* record_kept (arc-lzo8): XRDB/3 keeps nothing; version 2's record does not read as one */
        CHECK(P->record_kept && P->record_kept(&rr) == 0);
        CHECK(P->record_kept(&rr2) == UINT64_MAX);
        free(c2.p); free(r2.p);
    }
    free(c.p); free(rec.p);
    fuzz_archive("xrdb3", a.p, a.n, 60);
    fuzz_record("xrdb3", a.p, a.n, 120);
    free(a.p);
    /* refused, where version 2 falls back: another compressor's stream; a stream version 2 made with one correction */
    for (int kind = 0; kind < 2; ++kind) {
        xf g[] = { { "scripts\\x.script", TEXT + 500, 20000, kind ? C_L9X : C_LZO }, { "config\\y.ltx", TEXT + 9, 2000, C_STORED } };
        ptest_buf b = make_db(g, 2, 1, 0);
        ptest_buf c3 = { 0 }, r3 = { 0 };
        CHECK(do_decode(b.p, b.n, &c3, &r3, err) == VG_ERR && strstr(err, "1 of 1 LZO1X files"));
        free(c3.p); free(r3.p);
        const vg_plugin *keep = P; P = P2;
        CHECK(do_decode(b.p, b.n, &c3, &r3, err) == VG_OK);
        P = keep;
        free(c3.p); free(r3.p); free(b.p);
    }
    free(TEXT);
    return PTEST_DONE();
}
