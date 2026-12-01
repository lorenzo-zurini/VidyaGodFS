/* test_rfa.c - the RFA plugin (src/plugins/rfa.c): Refractor .rfa archives. Synthetic archives: files of one and of
 * many LZO1X segments (made here by a plain greedy LZO1X writer: first literals, literal runs short and long, matches of
 * every length with 0 to 3 literals after them), a segment stored as it is, files sharing their bytes, an empty file, a
 * stored archive (flag 0); damaged archives and records; then real archives given on the command line. */
#include "ppc.h"

static unsigned char *TEXT, *MIXED, *RAND;
static const size_t TEXT_N = 200000, MIXED_N = 100000, RAND_N = 5000;

static void make_sources(void)
{
    static const char *words[] = { "bf1942 ", "objectTemplate.create ", "Spitfire ", "omaha ", "beach ", "\r\n", "var v_name\r\n", "include " };
    TEXT = malloc(TEXT_N); MIXED = malloc(MIXED_N); RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < MIXED_N; ++i) MIXED[i] = (unsigned char)(i % 6 ? 'a' + rnd() % 4 : rnd());
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

static void ext(ptest_buf *o, size_t v) { while (v > 255) { w8(o, 0); v -= 255; } w8(o, (unsigned)v); }

/* a greedy LZO1X stream of d[0, n) */
static void lzo1x(ptest_buf *o, const unsigned char *d, size_t n)
{
    typedef struct tok { size_t lit_at, lit_n, ml, dist; } tok;   /* literals, then a match (ml 0: none, the end) */
    tok *t = malloc((n + 2) * sizeof *t);
    size_t nt = 0, anchor = 0, i = 1;
    while (i + 3 <= n) {
        size_t best = 0, bd = 0;
        for (size_t back = 1; back <= 2000 && back <= i; ++back) {
            size_t L = 0;
            while (i + L < n && L < 600 && d[i + L] == d[i - back + L]) ++L;
            if (L > best) { best = L; bd = back; }
        }
        if (best < 3) { ++i; continue; }
        tok x = { anchor, i - anchor, best, bd };
        t[nt++] = x;
        i += best;
        anchor = i;
    }
    tok last = { anchor, n - anchor, 0, 0 };
    t[nt++] = last;
    for (size_t k = 0; k < nt; ++k) {
        size_t L = t[k].lit_n;
        if (k == 0) {
            if (L <= 238) w8(o, (unsigned)(17 + L));
            else { w8(o, 0); ext(o, L - 18); }
            wbytes(o, d + t[k].lit_at, L);
        } else if (L >= 4) {                 /* a literal run after a match that ended with none */
            if (L <= 18) w8(o, (unsigned)(L - 3)); else { w8(o, 0); ext(o, L - 18); }
            wbytes(o, d + t[k].lit_at, L);
        }
        if (!t[k].ml) break;
        size_t after = t[k + 1].lit_n, bits = after <= 3 ? after : 0, ml = t[k].ml - 2;
        if (ml <= 31) w8(o, (unsigned)(32 | ml)); else { w8(o, 32); ext(o, ml - 31); }
        w16(o, (unsigned)((t[k].dist - 1) << 2 | bits));
        if (bits) wbytes(o, d + t[k + 1].lit_at, bits);
    }
    w8(o, 0x11); w8(o, 0); w8(o, 0);
    free(t);
}

enum { M_LZO, M_SEGSTORED, M_SHARE, M_EMPTY };
typedef struct rf { const char *name; const unsigned char *d; size_t n; int mode; } rf;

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
            else lzo1x(&segs, f[i].d + at, k);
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

static void check_all(const char *label, const ptest_buf *a, const rf *f, int nf, const char *want)
{
    listing l;
    char err[256];
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&r));
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip(label, a->p, a->n, &c, &rec, 80, stats));
    if (want && !strstr(stats, want)) { CHECK(0); fprintf(stderr, "  %s: %s (wanted %s)\n", label, stats, want); }
    for (int i = 0; i < nf; ++i) check_member(&l, &c, f[i].name, f[i].d, f[i].n);
    free_listing(&l);
    free(c.p); free(rec.p);
}

static void case_rfa(void)
{
    rf f[] = {
        { "ai/addBot.con", TEXT, 575, M_LZO },
        { "bf1942/levels/Omaha_Beach/init.con", TEXT + 1000, TEXT_N - 1000, M_LZO },
        { "bf1942/levels/Omaha_Beach/copy.con", TEXT + 1000, TEXT_N - 1000, M_SHARE },
        { "textures/mixed.dds", MIXED, MIXED_N, M_SEGSTORED },
        { "sound/noise.wav", RAND, RAND_N, M_LZO },
        { "empty.con", TEXT, 0, M_EMPTY },
        { "one.con", TEXT + 5, 1, M_LZO },
    };
    ptest_buf a = make_rfa(f, 7, 1);
    check_all("rfa", &a, f, 7, "rfa: 13 LZO1X segments by ops, 1 segments stored, 0 files stored");
    fuzz_archive("rfa", a.p, a.n, 200);
    fuzz_record("rfa", a.p, a.n, 300);
    /* a segment that is not LZO1X and not stored: refused */
    {
        ptest_buf x = make_rfa(f + 4, 1, 1);
        x.p[156 + 16] ^= 0xFF;   /* noise.wav's stream, its first byte (a literal count) */
        ptest_buf c, r;
        char err[256];
        CHECK(do_decode(x.p, x.n, &c, &r, err) == VG_ERR && strstr(err, "does not decode"));
        free(c.p); free(r.p);
        free(x.p);
    }
    /* a directory past the end: not recognised */
    {
        ptest_buf x = make_rfa(f, 1, 1);
        p32(x.p, (uint32_t)x.n);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&r));
        free(x.p);
    }
    free(a.p);
    /* a stored archive */
    rf g[] = { { "a/b.txt", TEXT, 3000, M_LZO }, { "c.bin", RAND, RAND_N, M_LZO } };
    ptest_buf s = make_rfa(g, 2, 0);
    check_all("stored", &s, g, 2, "0 LZO1X segments by ops, 0 segments stored, 2 files stored");
    free(s.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RFA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    fprintf(stderr, "Refractor archives\n");
    case_rfa();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    free(TEXT); free(MIXED); free(RAND);
    return PTEST_DONE();
}
