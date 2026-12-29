/* test_rfa3.c - RFA version 3 (src/plugins/rfa.c, arc-lzo8): Refractor archives whose LZO1X segments are made exactly,
 * with no fallback, by lzo999's V8N (lzo1x_999 level 8 with no optimize pass, clean room) or V8 (with it). Known answers
 * of V8N: seven inputs of k8gen.h whose streams, as liblzo2 2.10's lzo1x_999 at level 8 made them (run once in scratch as
 * a black-box oracle: lengths and FNV-1a hashes below), V8N makes again. Archives: V8N and V8 segments, a segment stored
 * as it is (version 1's path), files sharing their bytes, an empty file, and a stored archive (flag 0, version 1's path)
 * round-trip with no record byte for a stream and record_kept 0; REFUSED: a segment another compressor made (ppc.h's
 * greedy LZO1X), with every gap counted; each version refuses the other's record; damaged archives and records. Then
 * real archives on the command line. */
#include "lzo999.h"

#include "ppc.h"

#include "k8gen.h"

/* level 8, no optimize (lzo1x_999_compress_level(8) alone) */
static const k8a K8N[] = {
    { 0, 32768, 5231, 0x0ba24e0195979e6eull },
    { 1, 32768, 3968, 0x4f4bb87f1391c153ull },
    { 2, 32768, 17244, 0x409421ef4cce1829ull },
    { 3, 32768, 10553, 0x20515ebf98df5678ull },
    { 13, 30000, 30122, 0x975d2b8004b2eae7ull },
    { 14, 12000, 12023, 0x36388ea860763270ull },
    { 16, 40000, 38370, 0x518491883d130e70ull },
};

static void known_answers(void)
{
    static unsigned char d[65536], o[100000];
    lzo999 *w = lzo999_new();
    CHECK(w && lzo999_variant(w, LZO999_1X, LZO999_V8N) == 0);
    int bad = 0;
    for (size_t k = 0; k < sizeof K8N / sizeof K8N[0]; ++k) {
        k8_make(K8N[k].kind, K8N[k].n, d);
        size_t m = lzo999_build(w, d, K8N[k].n, NULL, 0, o, sizeof o);
        if (m != K8N[k].len || k8_fnv(o, m) != K8N[k].fnv) { bad++; fprintf(stderr, "  V8N known answer %zu (kind %d): %zu, want %zu\n", k, K8N[k].kind, m, K8N[k].len); }
    }
    CHECK(bad == 0);
    lzo999_free(w);
}

static unsigned char *TEXT, *MIXED, *RAND, K3[32768];
static const size_t TEXT_N = 200000, MIXED_N = 100000, RAND_N = 5000;

static void make_sources(void)
{
    static const char *words[] = { "bf1942 ", "objectTemplate.create ", "Spitfire ", "omaha ", "beach ", "\r\n", "var v_name\r\n", "include " };
    TEXT = malloc(TEXT_N); MIXED = malloc(MIXED_N); RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < MIXED_N; ++i) MIXED[i] = (unsigned char)(i % 6 ? 'a' + rnd() % 4 : rnd());
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
    k8_make(3, sizeof K3, K3);   /* (a 4-symbol alphabet: level 8 + optimize differs from level 8 alone) */
}

/* how a file's segments are made: level 8 without optimize, with it (its first segment), a stored second segment, a
 * greedy writer's (another compressor: refused), a file sharing the one before's bytes, an empty file */
enum { M_L8N, M_L8, M_SEGSTORED, M_GREEDY, M_SHARE, M_EMPTY };
typedef struct rf { const char *name; const unsigned char *d; size_t n; int mode; } rf;

static void seg(ptest_buf *o, const unsigned char *d, size_t n, int variant)
{
    lzo999 *w = lzo999_new();
    lzo999_variant(w, LZO999_1X, variant);
    unsigned char *b = malloc(n + n / 8 + 64);
    size_t m = lzo999_build(w, d, n, NULL, 0, b, n + n / 8 + 64);
    wbytes(o, b, m);
    free(b);
    lzo999_free(w);
}

static ptest_buf make_rfa(const rf *f, int nf, uint32_t flag)
{
    ptest_buf a = { 0 };
    uint32_t off[16], cs[16];
    w32(&a, 0); w32(&a, flag);
    for (int k = 0; k < 148; ++k) w8(&a, (unsigned)(k * 37 + 5));
    for (int i = 0; i < nf; ++i) {
        if (f[i].mode == M_SHARE) { off[i] = off[i - 1]; cs[i] = cs[i - 1]; continue; }
        if (f[i].mode == M_EMPTY) { off[i] = 0; cs[i] = 0; continue; }
        off[i] = (uint32_t)a.n;
        if (flag == 0) { wbytes(&a, f[i].d, f[i].n); cs[i] = (uint32_t)f[i].n; continue; }
        size_t ns = (f[i].n + 32767) / 32768;
        ptest_buf segs = { 0 }, tab = { 0 };
        w32(&tab, (uint32_t)ns);
        for (size_t s = 0; s < ns; ++s) {
            size_t at = s * 32768, k = f[i].n - at < 32768 ? f[i].n - at : 32768, before = segs.n;
            if (f[i].mode == M_SEGSTORED && s == 1) wbytes(&segs, f[i].d + at, k);
            else if (f[i].mode == M_GREEDY && s == 0) lzo1x(&segs, f[i].d + at, k);
            else seg(&segs, f[i].d + at, k, f[i].mode == M_L8 && s == 0 ? LZO999_V8 : LZO999_V8N);
            w32(&tab, (uint32_t)(segs.n - before)); w32(&tab, (uint32_t)k); w32(&tab, (uint32_t)before);
        }
        wbytes(&a, tab.p, tab.n); wbytes(&a, segs.p, segs.n);
        cs[i] = (uint32_t)(tab.n + segs.n);
        free(tab.p); free(segs.p);
    }
    p32(a.p, (uint32_t)a.n);
    w32(&a, (uint32_t)nf);
    for (int i = 0; i < nf; ++i) {
        w32(&a, (uint32_t)strlen(f[i].name)); wbytes(&a, f[i].name, strlen(f[i].name));
        w32(&a, cs[i]); w32(&a, (uint32_t)f[i].n); w32(&a, off[i]); w32(&a, 1253856); w32(&a, 0); w32(&a, 0);
    }
    w32(&a, 0x12345678);
    return a;
}

static uint64_t kept_of(const vg_plugin *Q, const ptest_buf *rec)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, rec->p, rec->n);
    return Q->record_kept ? Q->record_kept(&r) : UINT64_MAX - 1;
}

static void case_rfa3(void)
{
    const vg_plugin *P2 = vg_plugin_find("RFA", 2);
    CHECK(P2 != NULL);
    rf f[] = {
        { "ai/addBot.con", TEXT, 575, M_L8N },
        { "bf1942/levels/Omaha_Beach/init.con", TEXT + 1000, TEXT_N - 1000, M_L8N },
        { "bf1942/levels/Omaha_Beach/copy.con", TEXT + 1000, TEXT_N - 1000, M_SHARE },
        { "textures/mixed.dds", MIXED, MIXED_N, M_SEGSTORED },
        { "sound/noise.wav", RAND, RAND_N, M_L8N },
        { "empty.con", TEXT, 0, M_EMPTY },
        { "one.con", TEXT + 5, 1, M_L8N },
        { "objects/opt.con", K3, sizeof K3, M_L8 },
    };
    const int nf = 8;
    ptest_buf a = make_rfa(f, nf, 1);
    listing l;
    char err[512], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    CHECK(round_trip("rfa3", a.p, a.n, &c, &rec, 80, stats));
    /* (opt.con's one segment: level 8 + optimize differs from level 8 alone, so it is K3_L8) */
    {
        ptest_buf s8 = { 0 }, s8n = { 0 };
        seg(&s8, K3, sizeof K3, LZO999_V8); seg(&s8n, K3, sizeof K3, LZO999_V8N);
        CHECK(s8.n != s8n.n || memcmp(s8.p, s8n.p, s8.n));
        free(s8.p); free(s8n.p);
    }
    CHECK(strstr(stats, "rfa: 13 LZO1X segments by lzo999 level 8 without optimize, 1 with it, 1 segments stored, 0 files stored") != NULL);
    fprintf(stderr, "  rfa3: %zu bytes, content %zu, record %zu: %s\n", a.n, c.n, rec.n, stats);
    for (int i = 0; i < nf; ++i) check_member(&l, &c, f[i].name, f[i].d, f[i].n);
    free_listing(&l);
    CHECK(rec.n < 1200);                  /* (sizes, kinds and raw parts only: no stream bytes) */
    CHECK(kept_of(P, &rec) == 0);         /* (record_kept: nothing kept) */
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
        CHECK(kept_of(P, &r2) == UINT64_MAX);   /* (version 2's record does not read as RFA/3) */
        CHECK(kept_of(P2, &r2) > 0);            /* (version 2 keeps the model's bodies) */
        free(c2.p); free(r2.p);
    }
    free(c.p); free(rec.p);
    fuzz_archive("rfa3", a.p, a.n, 60);
    fuzz_record("rfa3", a.p, a.n, 120);
    free(a.p);
    /* refused, where version 2 falls back: segments another compressor made, every gap counted */
    {
        rf g[] = { { "a.con", TEXT, 70000, M_GREEDY }, { "b.con", TEXT + 3, 3000, M_L8N }, { "c.con", MIXED, 40000, M_GREEDY } };
        ptest_buf x = make_rfa(g, 3, 1);
        ptest_buf c3 = { 0 }, r3 = { 0 };
        CHECK(do_decode(x.p, x.n, &c3, &r3, err) == VG_ERR && strstr(err, "2 of 6 LZO1X segments") && strstr(err, "gaps"));
        if (!strstr(err, "2 of 6 LZO1X segments")) fprintf(stderr, "  refused: %s\n", err);
        free(c3.p); free(r3.p);
        const vg_plugin *keep = P; P = P2;
        CHECK(do_decode(x.p, x.n, &c3, &r3, err) == VG_OK);   /* (version 2 kept them: its model) */
        P = keep;
        free(c3.p); free(r3.p);
        free(x.p);
    }
    /* a segment that is not LZO1X and not stored: refused (as every version) */
    {
        rf g[] = { { "sound/noise.wav", RAND, RAND_N, M_L8N } };
        ptest_buf x = make_rfa(g, 1, 1);
        x.p[156 + 16] ^= 0xFF;   /* its stream's first byte */
        ptest_buf c3 = { 0 }, r3 = { 0 };
        CHECK(do_decode(x.p, x.n, &c3, &r3, err) == VG_ERR);
        free(c3.p); free(r3.p);
        free(x.p);
    }
    /* version 1's stored archive (flag 0), inherited */
    {
        rf g[] = { { "a/b.txt", TEXT, 3000, M_L8N }, { "c.bin", RAND, RAND_N, M_L8N } };
        ptest_buf s = make_rfa(g, 2, 0);
        ptest_buf c3, r3;
        CHECK(round_trip("rfa3 stored", s.p, s.n, &c3, &r3, 20, stats) && strstr(stats, "0 LZO1X segments by lzo999 level 8 without optimize, 0 with it, 0 segments stored, 2 files stored"));
        CHECK(kept_of(P, &r3) == 0);
        free(c3.p); free(r3.p);
        free(s.p);
    }
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RFA", 3);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open && P->record_kept);
    make_sources();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "RFA 3\n");
    known_answers();
    case_rfa3();
    free(TEXT); free(MIXED); free(RAND);
    return PTEST_DONE();
}
