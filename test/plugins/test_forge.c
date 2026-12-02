/* test_forge.c - the FORGE plugin, versions 1 and 2 (src/plugins/forge.c; version 2: LZO1X chunks by the LZ model): Ubisoft .forge version 25. Synthetic forges: a plain datafile,
 * datafiles of compressed sections (LZO1X chunks made here by a plain LZO1X writer, chunks stored as they are, a chunk
 * whose checksum is not its Adler-32), a forge without a name table; damaged forges and records; then real forges given
 * on the command line. */
#include "ppc.h"

#include <zlib.h>

static unsigned char *TEXT, *MIXED, *RAND;
static const size_t TEXT_N = 150000, MIXED_N = 80000, RAND_N = 40000;

static void make_sources(void)
{
    static const char *words[] = { "altair ", "acre ", "masyaf ", "templar ", "eagle ", "vision ", "Cell00340 ", "DataBlock " };
    TEXT = malloc(TEXT_N); MIXED = malloc(MIXED_N); RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < MIXED_N; ++i) MIXED[i] = (unsigned char)(i % 6 ? 'a' + rnd() % 4 : rnd());
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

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
        if (stored_mask & (1u << k)) wbytes(&ch, d + at, u); else lzo1x(&ch, d + at, u);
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

static void case_forge(void)
{
    df f[] = {
        { "GlobalMetaFile", 0x10, 1, RAND, 170, NULL, 0, 0, 0 },
        { "SolomonTemple", 0x2051f9f1, 0, TEXT, 70000, MIXED, MIXED_N, 0, 0 },
        { "Cell00340_DataBlock", 0x2854d032, 0, TEXT + 5, 100, RAND, RAND_N, 0x3, 0x4 },
        { "Cell00325_DataBlock", 0x2854d031, 0, MIXED, 3000, TEXT, TEXT_N, 0x1, 0x2 },
    };
    ptest_buf a = make_forge(f, 4, 1, 1);
    expect("forge", &a, f, 4, 1, "forge: 1 plain datafiles, 12 LZO1X chunks by ops, 3 stored chunks, 1 checksums kept");
    /* version 2: the LZ model's bodies (a chunk whose checksum is kept keeps it before its body) */
    later_version("forge 2", vg_plugin_find("FORGE", 2), a.p, a.n, "12 LZO1X chunks by the model, 0 by ops, 3 stored chunks, 1 checksums kept", 3.0);
    fuzz_archive("forge", a.p, a.n, 200);
    fuzz_record("forge", a.p, a.n, 300);
    free(a.p);
    /* without a name table: by id */
    ptest_buf b = make_forge(f, 2, 0, 1);
    expect("unnamed", &b, f, 2, 0, NULL);
    /* a datafile header that does not name its datafile: refused */
    {
        char err[256];
        listing l;
        b.p[0x800 + 391] ^= 1;
        CHECK(do_list(b.p, b.n, &l, err) == VG_ERR && strstr(err, "header"));
        free_listing(&l);
    }
    free(b.p);
    /* a section of another type: refused */
    {
        ptest_buf x = make_forge(f + 1, 1, 1, 2);
        char err[256];
        listing l;
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "type 2"));
        free_listing(&l);
        free(x.p);
    }
    /* another version: not recognised */
    {
        ptest_buf x = make_forge(f, 1, 1, 1);
        p32(x.p + 9, 27);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&r));
        free(x.p);
    }
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("FORGE", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    fprintf(stderr, "Assassin's Creed forges\n");
    case_forge();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    free(TEXT); free(MIXED); free(RAND);
    return PTEST_DONE();
}
