/* test_rfa.c - the RFA plugin, versions 1 and 2 (src/plugins/rfa.c): Refractor .rfa archives (version 2: the LZ model's
 * bodies, lzmodel.h, made again bit for bit in a third of version 1's record at most). Synthetic archives: files of one and of
 * many LZO1X segments (made here by a plain greedy LZO1X writer: first literals, literal runs short and long, matches of
 * every length with 0 to 3 literals after them), a segment stored as it is, files sharing their bytes, an empty file, a
 * stored archive (flag 0); damaged archives and records; data that only looks like an archive's header (a directory whose
 * first file list would refuse, as UE4 NavCollision exports of Little Nightmares) is not recognised, while an archive whose
 * first file reads and a later one does not is still recognised and refused (KSP's Launcher mainData object obj/5.94,
 * a Unity list of shader names, is one such look-alike); then real archives given on the command line. */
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
    /* version 2: the LZ model's bodies */
    later_version("rfa 2", vg_plugin_find("RFA", 2), a.p, a.n, "12 LZO1X segments by the model", 3.0);   /* (the 1-byte file: its ops are smaller) */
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

/* a directory by hand: the header (directory offset, flag), data bytes up to it, then the entries */
typedef struct ent { const char *name; uint32_t cs, us, off; } ent;
static ptest_buf hand_rfa(uint32_t flag, uint32_t data_n, const ent *e, int n)
{
    ptest_buf a = { 0 };
    w32(&a, 8 + data_n); w32(&a, flag);
    for (uint32_t k = 0; k < data_n; ++k) w8(&a, (unsigned)(k * 13 + 1));
    w32(&a, (uint32_t)n);
    for (int i = 0; i < n; ++i) { w32(&a, (uint32_t)strlen(e[i].name)); wbytes(&a, e[i].name, strlen(e[i].name)); w32(&a, e[i].cs); w32(&a, e[i].us); w32(&a, e[i].off); w32(&a, 0); w32(&a, 0); w32(&a, 0); }
    for (int k = 0; k < 40; ++k) w8(&a, (unsigned)(k * 7));   /* (bytes after it, as a NavCollision's go on) */
    return a;
}

static int recognised(const vg_plugin *Q, const ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    return Q->recognise(&r);
}

static void case_lookalike(void)
{
    {   /* (arc-classic-b) a directory of no files right after the header: not recognised */
        ptest_buf e = { 0 };
        w32(&e, 8); w32(&e, 0); w32(&e, 0); w32(&e, 0);
        const vg_plugin *R1 = vg_plugin_find("RFA", 1);
        CHECK(R1 && recognised(R1, &e) == 0);
        free(e.p);
    }
    const vg_plugin *Q[2] = { vg_plugin_find("RFA", 1), vg_plugin_find("RFA", 2) };
    char err[256];
    listing l;
    /* Little Nightmares' NavCollision_24 of SM_MusicBox: a directory at 36, one file "#", its sizes past the file */
    ent nav[] = { { "#", 0, 0x48000000u, 0x5D000000u } };
    ent stored_sizes[] = { { "a.con", 10, 11, 8 } };            /* stored, two sizes */
    ent no_stored[] = { { "a.con", 0, 5, 8 } };                  /* decoded bytes of none stored */
    ent in_header[] = { { "a.con", 10, 10, 4 } };                /* its data in the header */
    ent past_dir[] = { { "a.con", 30, 30, 20 } };                /* its data past the directory */
    ent good[] = { { "a.con", 10, 10, 8 }, { "b.con", 5, 5, 18 } };
    ent later_bad[] = { { "a.con", 10, 10, 8 }, { "b.con", 5, 6, 18 } };
    ent empty_first[] = { { "e.con", 0, 0, 0 }, { "a.con", 10, 10, 8 } };
    /* a Unity object read as an archive (KSP's Launcher mainData, obj/5.94: a list of 108 shader names, each a number, a
     * length and the name; "a directory" at 108, flag 1, a first file whose sizes and offset are the next names' bytes) */
    ent unity[] = { { "Hidden/Camera-DepthTexture", 131072, 4063232, 2097152 } };
    struct { const char *label; uint32_t flag, data_n; const ent *e; int n; int want; } C[] = {
        { "NavCollision", 0, 28, nav, 1, 0 }, { "stored, two sizes", 0, 40, stored_sizes, 1, 0 }, { "none stored", 0, 40, no_stored, 1, 0 },
        { "none stored, compressed", 1, 40, no_stored, 1, 0 },
        { "in the header", 0, 40, in_header, 1, 0 }, { "past the directory", 0, 40, past_dir, 1, 0 },
        { "a Unity name list", 1, 100, unity, 1, 0 },
        { "no files", 0, 40, good, 0, 0 },
        { "two good files", 0, 40, good, 2, 1 }, { "a later file bad", 0, 40, later_bad, 2, 1 }, { "an empty first file", 0, 40, empty_first, 2, 1 },
    };
    for (size_t i = 0; i < sizeof C / sizeof C[0]; ++i)
        for (int q = 0; q < 2; ++q) {
            ptest_buf a = hand_rfa(C[i].flag, C[i].data_n, C[i].e, C[i].n);
            int got = recognised(Q[q], &a);
            CHECK(got == C[i].want);
            if (got != C[i].want) fprintf(stderr, "  rfa %d %s: recognised %d\n", q + 1, C[i].label, got);
            /* what list does is unchanged: a look-alike and a later bad file are refused, the good ones listed */
            P = Q[q];
            int lr = do_list(a.p, a.n, &l, err);
            CHECK((lr == VG_OK) == ((C[i].want && C[i].e != later_bad) || C[i].n == 0));
            if (lr == VG_OK) free_listing(&l);
            free(a.p);
        }
    P = Q[0];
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
    case_lookalike();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    free(TEXT); free(MIXED); free(RAND);
    return PTEST_DONE();
}
