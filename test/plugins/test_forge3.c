/* test_forge3.c - FORGE version 3 (src/plugins/forge.c, arc-lzo8): Ubisoft .forge version 25 whose LZO1X chunks are made
 * exactly, with no fallback, by lzo999's V8N (lzo1x_999 level 8 alone, clean room; its known answers are test_rfa3.c's)
 * or V8 (with lzo1x_optimize). Synthetic forges: a plain datafile, datafiles of compressed sections (V8N chunks, a V8
 * chunk, chunks stored as they are, a chunk whose checksum is not its Adler-32: versions 1 and 2's exact paths), a forge
 * without a name table; REFUSED: chunks another compressor made (ppc.h's greedy LZO1X), every gap counted; each version
 * refuses the other's record; record_kept 0; damaged forges and records; then real forges given on the command line. */
#include "lzo999.h"

#include "ppc.h"

#include "k8gen.h"

#include <zlib.h>

static unsigned char *TEXT, *MIXED, *RAND, K3[32768];
static const size_t TEXT_N = 150000, MIXED_N = 80000, RAND_N = 40000;

static void make_sources(void)
{
    static const char *words[] = { "altair ", "acre ", "masyaf ", "templar ", "eagle ", "vision ", "Cell00340 ", "DataBlock " };
    TEXT = malloc(TEXT_N); MIXED = malloc(MIXED_N); RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < MIXED_N; ++i) MIXED[i] = (unsigned char)(i % 6 ? 'a' + rnd() % 4 : rnd());
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
    k8_make(3, sizeof K3, K3);   /* (a 4-symbol alphabet: level 8 + optimize differs from level 8 alone) */
}

/* a chunk as lzo999 makes it (variant V8N or V8) */
static void l8chunk(ptest_buf *o, const unsigned char *d, size_t n, int variant)
{
    lzo999 *w = lzo999_new();
    lzo999_variant(w, LZO999_1X, variant);
    unsigned char *b = malloc(n + n / 8 + 64);
    size_t m = lzo999_build(w, d, n, NULL, 0, b, n + n / 8 + 64);
    wbytes(o, b, m);
    free(b);
    lzo999_free(w);
}
static unsigned GREEDY, OPT;   /* per section chunk: made by ppc.h's greedy writer, by V8 (bit k) */

static const unsigned char MAGIC[8] = { 0x33, 0xAA, 0xFB, 0x57, 0x99, 0xFA, 0x04, 0x10 };
static void w64(ptest_buf *b, uint64_t v) { w32(b, (uint32_t)v); w32(b, (uint32_t)(v >> 32)); }
static void p64(unsigned char *p, uint64_t v) { p32(p, (uint32_t)v); p32(p + 4, (uint32_t)(v >> 32)); }
static void pad_to(ptest_buf *b, size_t at) { while (b->n < at) w8(b, 0); }

/* a section of d[0, n): chunks of 32 KiB; chunk k stored when stored_mask has bit k, its checksum wrong when bad has it */
static void section(ptest_buf *o, const unsigned char *d, size_t n, unsigned stored_mask, unsigned bad, unsigned type)
{
    size_t nch = (n + 32767) / 32768;
    ptest_buf tab = { 0 }, body = { 0 };
    for (size_t k = 0; k < nch; ++k) {
        size_t at = k * 32768, u = n - at < 32768 ? n - at : 32768;
        ptest_buf ch = { 0 };
        if (stored_mask & (1u << k)) wbytes(&ch, d + at, u);
        else if (GREEDY & (1u << k)) lzo1x(&ch, d + at, u);
        else l8chunk(&ch, d + at, u, (OPT & (1u << k)) ? LZO999_V8 : LZO999_V8N);
        w16(&tab, (unsigned)u); w16(&tab, (unsigned)ch.n);
        uint32_t a = (uint32_t)adler32(0, ch.p, (uInt)ch.n);
        w32(&body, (bad & (1u << k)) ? a ^ 0x1234 : a);
        wbytes(&body, ch.p, ch.n);
        free(ch.p);
    }
    wbytes(o, MAGIC, 8); w16(o, 1); w8(o, type); w16(o, 0x8000); w16(o, 0x8000); w16(o, (unsigned)nch);
    wbytes(o, tab.p, tab.n); wbytes(o, body.p, body.n);
    free(tab.p); free(body.p);
}

typedef struct df { const char *name; uint32_t id; int plain; const unsigned char *d1; size_t n1; const unsigned char *d2; size_t n2; unsigned sm, bad; } df;

static ptest_buf make_forge(const df *f, int nf, int named, unsigned type)
{
    ptest_buf a = { 0 };
    wbytes(&a, "scimitar", 9); w32(&a, 25); w64(&a, 0x40);
    pad_to(&a, 0x40);
    size_t ith = 0x40 + 40, idx = ith + 48, names = idx + 16 * (size_t)nf;
    w32(&a, (uint32_t)nf); w32(&a, 1); w64(&a, 0); w64(&a, UINT64_MAX); w32(&a, (uint32_t)nf); w32(&a, 2); w64(&a, ith);
    w32(&a, (uint32_t)nf); w32(&a, 1); w64(&a, idx); w64(&a, 0); w32(&a, 0); w32(&a, (uint32_t)nf - 1);
    w64(&a, named ? names : 0); w64(&a, named ? names + 188 * (size_t)nf : 0);
    size_t idx_at = a.n;
    for (int i = 0; i < nf; ++i) { w64(&a, 0); w32(&a, 0); w32(&a, 0); }
    if (named)
        for (int i = 0; i < nf; ++i) {
            size_t at = a.n;
            w32(&a, 0); w32(&a, f[i].id);
            pad_to(&a, at + 44);
            wbytes(&a, f[i].name, strlen(f[i].name));
            pad_to(&a, at + 188);
        }
    for (int i = 0; i < nf; ++i) {
        pad_to(&a, (a.n + 0x7FF) & ~(size_t)0x7FF);
        size_t off = a.n;
        wbytes(&a, "FILEDATA", 8); wbytes(&a, f[i].name, strlen(f[i].name));
        pad_to(&a, off + 440);
        size_t data = a.n;
        if (f[i].plain) wbytes(&a, f[i].d1, f[i].n1);
        else {
            section(&a, f[i].d1, f[i].n1, 0, 0, type);
            if (f[i].n2) section(&a, f[i].d2, f[i].n2, f[i].sm, f[i].bad, type);
        }
        size_t size = a.n - data;
        p32(a.p + off + 391, f[i].id); p32(a.p + off + 395, (uint32_t)size);
        p64(a.p + idx_at + 16 * (size_t)i, off); p32(a.p + idx_at + 16 * (size_t)i + 8, f[i].id); p32(a.p + idx_at + 16 * (size_t)i + 12, (uint32_t)size);
    }
    pad_to(&a, a.n + 300);
    return a;
}

static void expect(const char *label, const ptest_buf *a, const df *f, int nf, int named, const char *want)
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
    {
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, rec.p, rec.n);
        CHECK(P->record_kept && P->record_kept(&kr) == 0);   /* (record_kept: nothing kept) */
    }
    if (want && !strstr(stats, want)) { CHECK(0); fprintf(stderr, "  %s: %s (wanted %s)\n", label, stats, want); }
    for (int i = 0; i < nf; ++i) {
        char nm[64];
        if (named) snprintf(nm, sizeof nm, "%s", f[i].name); else snprintf(nm, sizeof nm, "%08x", f[i].id);
        unsigned char *want_d = malloc(f[i].n1 + f[i].n2 + 1);
        memcpy(want_d, f[i].d1, f[i].n1);
        if (!f[i].plain && f[i].n2) memcpy(want_d + f[i].n1, f[i].d2, f[i].n2);
        check_member(&l, &c, nm, want_d, f[i].n1 + (f[i].plain ? 0 : f[i].n2));
        free(want_d);
    }
    free_listing(&l);
    free(c.p); free(rec.p);
}

static void case_forge3(void)
{
    df f[] = {
        { "GlobalMetaFile", 0x10, 1, RAND, 170, NULL, 0, 0, 0 },
        { "SolomonTemple", 0x2051f9f1, 0, TEXT, 70000, MIXED, MIXED_N, 0, 0 },
        { "Cell00340_DataBlock", 0x2854d032, 0, TEXT + 5, 100, RAND, RAND_N, 0x3, 0x4 },
        { "Cell00325_DataBlock", 0x2854d031, 0, MIXED, 3000, TEXT, TEXT_N, 0x1, 0x2 },
        { "Opt_DataBlock", 0x2854d099, 0, K3, sizeof K3, NULL, 0, 0, 0 },
    };
    /* (OPT: every section's first chunk by V8; three of those differ from V8N and are counted "with it") */
    OPT = 1;
    ptest_buf a = make_forge(f, 5, 1, 1);
    OPT = 0;
    expect("forge3", &a, f, 5, 1, "forge: 1 plain datafiles, 10 LZO1X chunks by lzo999 level 8 without optimize, 3 with it, 3 stored chunks, 1 checksums kept");
    /* each version refuses the other's record */
    {
        const vg_plugin *P2 = vg_plugin_find("FORGE", 2);
        char err[256];
        ptest_buf c = { 0 }, rec = { 0 }, c2 = { 0 }, r2 = { 0 };
        CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_OK);
        const vg_plugin *keep = P; P = P2;
        CHECK(do_decode(a.p, a.n, &c2, &r2, err) == VG_OK);
        P = keep;
        ptest_mem cm, rm, cm2, rm2;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        vg_reader cr2 = ptest_reader(&cm2, c2.p, c2.n), rr2 = ptest_reader(&rm2, r2.p, r2.n);
        CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        CHECK(P->encoder_open(&cr2, &rr2, err, sizeof err) == NULL);
        CHECK(P->record_kept(&rr2) == UINT64_MAX);
        CHECK(rec.n < 16000 && r2.n > rec.n + 20000);   /* (layout only: headers, tables, padding; version 2 keeps the model's bodies) */
        fprintf(stderr, "  forge3: record %zu bytes (version 2: %zu) of %zu\n", rec.n, r2.n, a.n);
        free(c.p); free(rec.p); free(c2.p); free(r2.p);
    }
    fuzz_archive("forge3", a.p, a.n, 100);
    fuzz_record("forge3", a.p, a.n, 150);
    free(a.p);
    /* without a name table: by id (version 1's path) */
    ptest_buf b = make_forge(f, 2, 0, 1);
    expect("unnamed", &b, f, 2, 0, NULL);
    free(b.p);
    /* refused, where version 2 falls back: chunks another compressor made, every gap counted */
    {
        GREEDY = 0x5;   /* (chunks 0 and 2 of each section) */
        df g[] = { { "Greedy", 0x77, 0, TEXT, 100000, MIXED, 70000, 0, 0 } };
        ptest_buf x = make_forge(g, 1, 1, 1);
        GREEDY = 0;
        char err[512];
        ptest_buf c = { 0 }, r = { 0 };
        CHECK(do_decode(x.p, x.n, &c, &r, err) == VG_ERR && strstr(err, "4 of 7 LZO1X chunks") && strstr(err, "gaps"));
        if (!strstr(err, "4 of 7 LZO1X chunks")) fprintf(stderr, "  refused: %s\n", err);
        free(c.p); free(r.p);
        free(x.p);
    }
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("FORGE", 3);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open && P->record_kept);
    make_sources();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "FORGE 3\n");
    case_forge3();
    free(TEXT); free(MIXED); free(RAND);
    return PTEST_DONE();
}
