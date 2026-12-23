/* test_cpamask.c - the CPAMASK plugin (src/plugins/cpamask.c). Level files are made here and masked by this file's own
 * writing of the two masks: a Rayman 2 .sna (seed, blocks walking to the end), a Tonic Trouble .sna (its path, blocks
 * with the extra byte), a Tonic Trouble .rtb (parts to the end) and a zero-rich Tonic Trouble level file, one past a 16 MiB piece; each decodes to its unmasked
 * bytes and is made again bit for bit; a LEVELS0.DAT (header sector, two index sectors where the sum of sines puts them,
 * three levels' tables in each copy, filler) lists every table and decodes to them unmasked; a stepped mask that adds the modulus back, a block running past the end, random
 * bytes, an unmasked level file: not recognised; damaged files and records; then real files given on the command
 * line. */
#include "ppc.h"

#include <math.h>

static const unsigned char K0[10] = { 0x41, 0x59, 0xBE, 0xC7, 0x0D, 0x99, 0x1C, 0xA3, 0x75, 0x3F };

static void mask_num(unsigned char *p, size_t n, uint32_t m, int schrage)
{
    for (size_t i = 0; i < n; ++i) {
        p[i] ^= (unsigned char)(m >> 8);
        uint32_t x = m ^ 0x075BD924u;
        int64_t v = (int64_t)16807 * (x % 127773u) - (int64_t)2836 * (x / 127773u);
        if (schrage && v < 0) v += 0x7FFFFFFF;
        m = (uint32_t)v;
    }
}

static void mask_win(unsigned char *p, size_t n)
{
    unsigned char key[10];
    memcpy(key, K0, 10);
    for (size_t i = 0; i < n; ++i) { p[i] ^= key[i % 10]; key[i % 10] = (unsigned char)(K0[i % 10] + p[i]); }
}

/* blocks: Rayman 2's (tt 0) or Tonic Trouble's (tt 1) */
static void blocks(ptest_buf *b, int tt, unsigned nb, int noisy)
{
    for (unsigned k = 0; k < nb; ++k) {
        w8(b, k % 7); w8(b, k);
        if (!tt) w8(b, 1);
        if (k % 4 == 3) { w32(b, 0xffffffffu); continue; }
        w32(b, 0x01000000u + k * 0x10000u);
        w32(b, (uint32_t)rnd()); w32(b, (uint32_t)rnd()); w32(b, (uint32_t)rnd());
        uint32_t size = k % 3 == 0 ? 0 : (uint32_t)(rnd() % 3000);
        w32(b, size);
        if (tt) w8(b, k & 1);
        for (uint32_t i = 0; i < size; ++i) w8(b, i % 5 && !noisy ? 0 : (unsigned)rnd());
    }
}

static ptest_buf r2_sna(int schrage)
{
    ptest_buf b = { 0 };
    w32(&b, 0x6AB5CC79u);
    blocks(&b, 0, 23, 0);
    mask_num(b.p + 4, b.n - 4, 0x6AB5CC79u, schrage);
    return b;
}

static ptest_buf tt_sna(int noisy)
{
    ptest_buf b = { 0 };
    const char *path = "GameData\\World\\Levels\\bar\\bar.sna";
    w8(&b, (unsigned)strlen(path));
    for (const char *q = path; *q; ++q) w8(&b, (unsigned char)*q ^ 0xA5);
    blocks(&b, 1, 17, noisy);
    mask_win(b.p, b.n);
    return b;
}

static ptest_buf tt_rtb(void)
{
    ptest_buf b = { 0 };
    w8(&b, 3);
    for (unsigned k = 0; k < 3; ++k) {
        w8(&b, 4 + k); w8(&b, 1);
        uint32_t cnt = 300 + 41 * k;
        w32(&b, cnt);
        for (uint32_t i = 0; i < cnt; ++i) { w32(&b, 0x0db50014u + 4 * i); w8(&b, 4 + (i & 1)); w8(&b, 1 + (i % 3)); }
    }
    mask_win(b.p, b.n);
    return b;
}

static ptest_buf tt_level(size_t n)
{
    ptest_buf b = { 0 };
    for (size_t i = 0; i < n; ++i) w8(&b, i % 3 ? 0 : (unsigned)rnd() % 9);
    mask_win(b.p, b.n);
    return b;
}

static uint32_t stepm(uint32_t m) { uint32_t x = m ^ 0x075BD924u; return 16807u * x - 0x7FFFFFFFu * (x / 127773u); }
static void put32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* a LEVELS0.DAT of `sectors` sectors, 3 levels, 2 copies; the tables' plain bytes in order of offset into *plain */
static ptest_buf levels_dat(unsigned sectors, ptest_buf *plain, size_t *ntables)
{
    const unsigned levels = 3, copies = 2;
    size_t n = 2048 + 2048 * (size_t)sectors;
    ptest_buf f = { 0 };
    for (size_t i = 0; i < n; ++i) w8(&f, (unsigned)rnd());
    uint32_t v[8] = { 0, sectors, levels * 4, 0, copies, 24, 2048, 2048 };
    uint32_t a = (uint32_t)rnd(), b = (uint32_t)rnd(), c = (uint32_t)rnd(), d = (uint32_t)rnd();
    put32(f.p, a); put32(f.p + 4, b); put32(f.p + 8, c); put32(f.p + 12, d);
    for (uint32_t k = 1; k < 8; ++k) put32(f.p + 16 + 4 * k, (v[k] ^ (b + k * d)) + (a + k * c));
    long isec[2];
    for (unsigned j = 0; j < copies; ++j) {
        double v9 = 1.06913;
        for (unsigned k = 0; k < j; ++k) { double x = (double)k; v9 = v9 - fabs((float)sin(x * x * 1.69314f)) * -0.69314f - -0.52658f; }
        double fr = floor(fmod(v9, 1.0) * 1000000.0) / 1000000.0;
        isec[j] = (long)floor((double)sectors * fr);
    }
    /* tables go into sectors after 8 that are not index sectors, in order of (copy, level, type) placed backwards */
    unsigned next = sectors - 1;
    *ntables = 0;
    size_t off_at[64];
    unsigned char *tp[64];
    size_t tn[64];
    for (unsigned j = 0; j < copies; ++j) {
        uint64_t base = 2048 + 2048 * (uint64_t)isec[j];
        uint32_t a2 = (uint32_t)rnd(), b2 = (uint32_t)rnd(), c2 = (uint32_t)rnd(), d2 = (uint32_t)rnd();
        put32(f.p + base, a2); put32(f.p + base + 4, b2); put32(f.p + base + 8, c2); put32(f.p + base + 12, d2);
        for (uint32_t e = 0; e < levels * 4; ++e) {
            while (next == isec[0] || next == isec[1]) next--;
            uint64_t o = 2048 + 2048 * (uint64_t)next;
            next--;
            /* the table */
            ptest_buf t = { 0 };
            w32(&t, (uint32_t)rnd());
            unsigned parts = 1 + e % 3;
            w8(&t, parts); w32(&t, (uint32_t)rnd());
            for (unsigned q = 0; q < parts; ++q) {
                uint32_t cnt = (uint32_t)(e * 7 + q * 3) % 200;
                w8(&t, q); w8(&t, e); w32(&t, cnt);
                for (uint32_t r = 0; r < cnt; ++r) { w32(&t, 0x01000000u + r * 4); w8(&t, q); w8(&t, 1); w8(&t, 0); w8(&t, 0); }
            }
            CHECK(t.n <= 2048);
            uint32_t m = stepm((uint32_t)(e / 4) | (uint32_t)(e % 4) << 8 | (uint32_t)j << 16 | (uint32_t)(255 - j) << 24);
            unsigned char *x = malloc(t.n);
            memcpy(x, t.p, t.n);
            for (size_t i = 0; i < t.n; ++i) { f.p[o + i] = t.p[i] ^ (unsigned char)(m >> 8); m = stepm(m); }
            put32(f.p + base + 16 + 4 * e, ((uint32_t)o ^ (b2 + e * d2)) + (a2 + e * c2));
            off_at[*ntables] = (size_t)o; tp[*ntables] = x; tn[*ntables] = t.n; (*ntables)++;
            free(t.p);
        }
    }
    /* plain: in order of offset */
    memset(plain, 0, sizeof *plain);
    for (size_t done = 0; done < *ntables; ++done) {
        size_t best = 0;
        for (size_t i = 1; i < *ntables; ++i) if (off_at[i] < off_at[best]) best = i;
        wbytes(plain, tp[best], tn[best]);
        off_at[best] = SIZE_MAX;
        free(tp[best]);
    }
    return f;
}

static void one(const char *what, const ptest_buf *f, size_t skip, const char *want)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, f->p, f->n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(f->p, f->n, &l, err) == VG_OK && l.n == 1);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip(what, f->p, f->n, &c, &rec, 40, stats) && strstr(stats, want));
    CHECK(c.n == f->n - skip && rec.n < 300);
    /* the content is the file unmasked */
    unsigned char *u = malloc(f->n);
    memcpy(u, f->p, f->n);
    if (skip) mask_num(u + 4, f->n - 4, 0x6AB5CC79u, 0);   /* (the number mask undoes itself) */
    if (!skip) {   /* (unmask the window by hand) */
        unsigned char key[10];
        memcpy(key, K0, 10);
        for (size_t i = 0; i < f->n; ++i) { unsigned char x = f->p[i]; u[i] = x ^ key[i % 10]; key[i % 10] = (unsigned char)(K0[i % 10] + x); }
    }
    CHECK(c.n == f->n - skip && memcmp(c.p, u + skip, c.n) == 0);
    fprintf(stderr, "  %s: %zu bytes, record %zu: %s\n", what, f->n, rec.n, stats);
    free(u);
    free_listing(&l);
    free(c.p); free(rec.p);
}

/* (arc-recmem, 12-23) a .sna with one block of `big` noisy bytes among small ones: recognise skips the block without
 * reading it (the number mask stepped over it, the window mask's key taken from the 10 bytes before the next head) */
static ptest_buf big_sna(int tt, uint32_t big)
{
    ptest_buf b = { 0 };
    const char *path = "GameData\\World\\Levels\\big\\big.sna";
    if (tt) { w8(&b, (unsigned)strlen(path)); for (const char *q = path; *q; ++q) w8(&b, (unsigned char)*q ^ 0xA5); }
    else w32(&b, 0x2C61E9A3u);
    for (unsigned k = 0; k < 9; ++k) {
        w8(&b, k % 7); w8(&b, k);
        if (!tt) w8(&b, 1);
        w32(&b, 0x01000000u + k * 0x10000u);
        w32(&b, (uint32_t)rnd()); w32(&b, (uint32_t)rnd()); w32(&b, (uint32_t)rnd());
        const uint32_t size = k == 4 ? big : k == 6 ? 70000 : (uint32_t)(rnd() % 300);
        w32(&b, size);
        if (tt) w8(&b, k & 1);
        for (uint32_t i = 0; i < size; ++i) w8(&b, (unsigned)rnd());
    }
    if (tt) mask_win(b.p, b.n);
    else mask_num(b.p + 4, b.n - 4, 0x2C61E9A3u, 0);
    return b;
}

typedef struct cnt { const unsigned char *p; uint64_t total; } cnt;
static int cnt_read(void *ctx, uint64_t at, void *buf, size_t n) { cnt *c = ctx; c->total += n; memcpy(buf, c->p + at, n); return VG_OK; }

static void case_skips(void)
{
    for (int tt = 0; tt < 2; ++tt) {
        ptest_buf b = big_sna(tt, 2000000);
        cnt c = { b.p, 0 };
        vg_reader r = { &c, b.n, cnt_read };
        CHECK(P->recognise(&r));
        if (c.total >= 512u << 10) fprintf(stderr, "  cpamask: %llu bytes read to recognise a %zu-byte file\n", (unsigned long long)c.total, b.n);
        CHECK(c.total < 512u << 10);
        listing l;
        char err[256];
        CHECK(do_list(b.p, b.n, &l, err) == VG_OK);
        free_listing(&l);
        free(b.p);
    }
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CPAMASK", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "CPA masks\n");
    ptest_buf a = r2_sna(0), b = tt_sna(0), b2 = tt_sna(1), c = tt_level(5000), d = tt_level(16777210u + 977);
    one("Rayman 2 .sna", &a, 4, "number mask");
    one("Tonic Trouble .sna", &b, 0, "window mask");
    one("Tonic Trouble .sna, few zeros", &b2, 0, "window mask");   /* (only its path and blocks tell) */
    one("Tonic Trouble level file", &c, 0, "window mask");
    ptest_buf t = tt_rtb();
    one("Tonic Trouble .rtb", &t, 0, "window mask");
    one("Tonic Trouble, two pieces", &d, 0, "window mask");
    case_skips();
    /* LEVELS0.DAT */
    {
        ptest_buf plain;
        size_t nt;
        ptest_buf f = levels_dat(80, &plain, &nt);
        ptest_mem mm;
        vg_reader rr = ptest_reader(&mm, f.p, f.n);
        CHECK(P->recognise(&rr));
        listing l;
        char err[256];
        CHECK(do_list(f.p, f.n, &l, err) == VG_OK && l.n == nt + 15);   /* (the tables and their 15 folders) */
        CHECK(find_member(&l, "level02/type3/copy01") != NULL && find_member(&l, "level00/type0/copy00") != NULL);
        ptest_buf cc, rec;
        char stats[256] = "";
        CHECK(round_trip("LEVELS0.DAT", f.p, f.n, &cc, &rec, 40, stats) && strstr(stats, "24 tables"));
        CHECK(cc.n == plain.n && memcmp(cc.p, plain.p, plain.n) == 0);
        fprintf(stderr, "  LEVELS0.DAT: %zu bytes, record %zu: %s\n", f.n, rec.n, stats);
        fuzz_archive("cpamask", f.p, f.n, 60);
        /* a size the header does not give: not recognised */
        rr = ptest_reader(&mm, f.p, f.n - 2048);
        CHECK(!P->recognise(&rr));
        free_listing(&l);
        free(cc.p); free(rec.p); free(f.p); free(plain.p);
    }
    fuzz_archive("cpamask", a.p, a.n, 120);
    fuzz_record("cpamask", a.p, a.n, 120);
    fuzz_record("cpamask", b.p, b.n, 120);
    /* not recognised: the mask that adds the modulus back (Park-Miller proper), a block past the end, random bytes, an
     * unmasked level file */
    ptest_buf e = r2_sna(1);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, e.p, e.n);
    CHECK(!P->recognise(&r));
    ptest_buf g = r2_sna(0);
    g.n -= 5;
    r = ptest_reader(&m, g.p, g.n);
    CHECK(!P->recognise(&r));
    unsigned char rb[20000];
    for (size_t i = 0; i < sizeof rb; ++i) rb[i] = (unsigned char)rnd();
    r = ptest_reader(&m, rb, sizeof rb);
    CHECK(!P->recognise(&r));
    for (size_t i = 0; i < sizeof rb; ++i) rb[i] = i % 3 ? 0 : (unsigned char)(rnd() % 9);
    r = ptest_reader(&m, rb, sizeof rb);
    CHECK(!P->recognise(&r));
    /* zero-rich both ways (a file of period 20: ten bytes that cancel the key, ten zeros): not recognised */
    {
        unsigned char z[20000];
        for (size_t i = 0; i < sizeof z; ++i) z[i] = i % 20 < 10 ? (unsigned char)(256 - K0[i % 10]) : 0;
        vg_reader rz = ptest_reader(&m, z, sizeof z);
        CHECK(!P->recognise(&rz));
    }
    free(b2.p);
    free(a.p); free(b.p); free(c.p); free(d.p); free(e.p); free(g.p); free(t.p);
    return PTEST_DONE();
}
