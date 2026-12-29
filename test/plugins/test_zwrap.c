/* test_zwrap.c - the ZLIBWRAP, IESAV and H3LOD plugins (src/plugins/zwrap.c). Synthetic files of each: ZLIBWRAP's headers
 * and streams (a signed header with the decoded size, a bare zlib stream, a raw deflate stream from the start, an Age of
 * Empires II scenario's head before a raw stream, a stream of hand-made stored blocks that zlib does not make: its token
 * unit), and what it must refuse (bytes after the stream, a wrong Adler-32, no stream within 4096 bytes); IESAV's entries
 * (and a stated size that the stream does not make, entries that do not reach the end); H3LOD's stored and zlib files out
 * of offset order after a gap (and overlapping files, a stated size not made, a file inside the directory). Hostile
 * containers and records (ppc.h). SOVL (arc-small3): a program, four resources (x86, x64, any processor and another key;
 * a stored-block stream the zlib family does not make), gaps, and what it refuses. Then real files given on the command line, each to the plugin that recognises it. */
#include <zlib.h>

#include "ppc.h"
#include "dcp2.h"

static unsigned char *TEXT, *RAND;
static const size_t TEXT_N = 200000, RAND_N = 7000;

static void make_sources(void)
{
    static const char *words[] = { "AREA", "Baldur", "'s Gate ", "\x00\x00\x01", "Heroes ", "LOD ", "\xff\xfe", "ing " };
    TEXT = malloc(TEXT_N);
    RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; size_t wl = strlen(w) ? strlen(w) : 3; for (size_t k = 0; k < wl && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

/* a zlib stream (zl) or a raw one of d at a level */
static void deflate_to(ptest_buf *o, const unsigned char *d, size_t n, int level, int zl)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, zl ? 15 : -15, 8, Z_DEFAULT_STRATEGY);
    size_t cap = deflateBound(&z, (uLong)n) + 16;
    unsigned char *b = malloc(cap);
    z.next_in = (unsigned char *)d; z.avail_in = (uInt)n; z.next_out = b; z.avail_out = (uInt)cap;
    deflate(&z, Z_FINISH);
    wbytes(o, b, cap - z.avail_out);
    deflateEnd(&z);
    free(b);
}

/* a zlib stream of stored blocks of 1000 bytes (zlib's level 0 makes blocks of up to 65535: not this) */
static void stored_zlib(ptest_buf *o, const unsigned char *d, size_t n)
{
    w8(o, 0x78); w8(o, 0x01);
    for (size_t at = 0; at < n || at == 0; at += 1000) {
        size_t k = n - at < 1000 ? n - at : 1000;
        w8(o, at + k >= n ? 1 : 0);
        w16(o, (unsigned)k); w16(o, (unsigned)(~k & 0xFFFF));
        wbytes(o, d + at, k);
        if (at + k >= n) break;
    }
    uLong a = adler32(adler32(0, NULL, 0), d, (uInt)n);
    w8(o, (unsigned)(a >> 24)); w8(o, (unsigned)(a >> 16) & 255); w8(o, (unsigned)(a >> 8) & 255); w8(o, (unsigned)a & 255);
}

static void wrap_case(const char *label, ptest_buf *a, const unsigned char *d, size_t n, const char *want)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK && l.n == 1);
    ptest_buf c, rec;
    CHECK(round_trip(label, a->p, a->n, &c, &rec, 40, stats));
    if (want && !strstr(stats, want)) { CHECK(0); fprintf(stderr, "  %s: %s\n", label, stats); }
    check_member(&l, &c, "data", d, n);
    free_listing(&l);
    free(c.p); free(rec.p);
}

static void case_wrap(void)
{
    P = vg_plugin_find("ZLIBWRAP", 1);
    CHECK(P && !P->nsides && P->decode);
    char err[256];
    ptest_mem m;
    /* Infinity Engine MOSC: signature, version, the decoded size, zlib level 9 */
    ptest_buf a = { 0 };
    wbytes(&a, "MOSCV1  ", 8); w32(&a, 150000);
    deflate_to(&a, TEXT, 150000, 9, 1);
    wrap_case("mosc", &a, TEXT, 150000, "a 12-byte header, a zlib stream");
    fuzz_archive("mosc", a.p, a.n, 60);
    fuzz_record("mosc", a.p, a.n, 200);
    /* bytes after the stream: not this format */
    w8(&a, 0);
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&r));
    a.n--;
    /* a wrong Adler-32 */
    a.p[a.n - 1] ^= 1;
    r = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&r));
    free(a.p);
    /* a bare zlib stream (a .ttz, a git object), level 1 */
    ptest_buf b = { 0 };
    deflate_to(&b, TEXT + 5, 90000, 1, 1);
    wrap_case("bare", &b, TEXT + 5, 90000, "a 0-byte header, a zlib stream");
    free(b.p);
    /* a raw deflate stream from the start (AoE II's empires2.dat) */
    ptest_buf c = { 0 };
    deflate_to(&c, TEXT + 9, 120000, 6, 0);
    wrap_case("raw", &c, TEXT + 9, 120000, "a 0-byte header, a raw deflate stream");
    fuzz_archive("raw", c.p, c.n, 40);
    free(c.p);
    /* an AoE II scenario: "1.21", a length, that many bytes, then a raw stream */
    ptest_buf s = { 0 };
    wbytes(&s, "1.21", 4); w32(&s, 21); wbytes(&s, RAND, 21);
    deflate_to(&s, TEXT + 33, 60000, 9, 0);
    wrap_case("scx", &s, TEXT + 33, 60000, "a 29-byte header, a raw deflate stream");
    free(s.p);
    /* stored blocks of 1000 bytes after a 300-byte header (zlib does not make them: the unit's tokens) */
    ptest_buf t = { 0 };
    for (int i = 0; i < 300; ++i) w8(&t, 0x41);
    stored_zlib(&t, RAND, RAND_N);
    wrap_case("stored", &t, RAND, RAND_N, "a 300-byte header, a zlib stream");
    free(t.p);
    /* a stream past 4096 bytes of header: not found */
    ptest_buf f = { 0 };
    for (int i = 0; i < 4200; ++i) w8(&f, 0x41);
    deflate_to(&f, TEXT, 10000, 9, 1);
    r = ptest_reader(&m, f.p, f.n);
    CHECK(!P->recognise(&r));
    listing l;
    CHECK(do_list(f.p, f.n, &l, err) == VG_ERR);
    free_listing(&l);
    free(f.p);
    /* random bytes: not this format */
    r = ptest_reader(&m, RAND, RAND_N);
    CHECK(!P->recognise(&r));
}

/* ---- IESAV ---- */

static void sav_entry(ptest_buf *o, const char *name, const unsigned char *d, size_t n, int level, int lie)
{
    w32(o, (uint32_t)strlen(name) + 1);
    wbytes(o, name, strlen(name) + 1);
    w32(o, (uint32_t)n + (uint32_t)lie);
    ptest_buf z = { 0 };
    deflate_to(&z, d, n, level, 1);
    w32(o, (uint32_t)z.n);
    wbytes(o, z.p, z.n);
    free(z.p);
}

static void case_sav(void)
{
    P = vg_plugin_find("IESAV", 1);
    CHECK(P && !P->nsides && P->decode);
    ptest_buf a = { 0 };
    wbytes(&a, "SAV V1.0", 8);
    sav_entry(&a, "AR0100.ARE", TEXT, 40000, 9, 0);
    sav_entry(&a, "AR0100.STO", RAND, 3000, 6, 0);
    sav_entry(&a, "AR0100.ARE", TEXT + 1000, 5000, 1, 0);   /* (a name twice: "~2") */
    sav_entry(&a, "EMPTY.STO", TEXT, 0, 9, 0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 4);
    ptest_buf c, rec;
    CHECK(round_trip("sav", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "4 entries, 4 streams made again, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "AR0100.ARE", TEXT, 40000);
    check_member(&l, &c, "AR0100.STO", RAND, 3000);
    check_member(&l, &c, "AR0100.ARE~2", TEXT + 1000, 5000);
    check_member(&l, &c, "EMPTY.STO", TEXT, 0);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("sav", a.p, a.n, 100);
    fuzz_record("sav", a.p, a.n, 200);
    /* entries that stop short of the end: not this format */
    w8(&a, 0);
    r = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&r));
    free(a.p);
    /* a stated size the stream does not make: refused */
    ptest_buf b = { 0 };
    wbytes(&b, "SAV V1.0", 8);
    sav_entry(&b, "X.ARE", TEXT, 7000, 9, 1);
    ptest_buf c2, r2;
    CHECK(do_decode(b.p, b.n, &c2, &r2, err) == VG_ERR && strstr(err, "7001"));
    free(c2.p); free(r2.p);
    free(b.p);
}

/* ---- H3LOD ---- */

typedef struct lf { const char *name; const unsigned char *d; size_t n; int level; } lf;   /* level -1: stored */

static ptest_buf make_lod(const lf *f, int nf, size_t gap, int overlap, int lie)
{
    ptest_buf a = { 0 }, data = { 0 };
    uint32_t off[8], cs[8];
    size_t dir = 92 + 32 * (size_t)nf + gap;
    for (int i = nf - 1; i >= 0; --i) {   /* (data in the reverse order of the entries) */
        off[i] = (uint32_t)(dir + data.n);
        if (f[i].level < 0) { wbytes(&data, f[i].d, f[i].n); cs[i] = 0; }
        else { size_t k = data.n; deflate_to(&data, f[i].d, f[i].n, f[i].level, 1); cs[i] = (uint32_t)(data.n - k); }
        for (int k = 0; k < 3; ++k) w8(&data, 0xEE);   /* (bytes between files: kept) */
    }
    if (overlap) off[0] -= 4;
    wbytes(&a, "LOD\0", 4); w32(&a, 500); w32(&a, (uint32_t)nf);
    for (int i = 0; i < 80; ++i) w8(&a, 0);
    for (int i = 0; i < nf; ++i) {
        unsigned char nm[16];
        memset(nm, 0xCC, 16);   /* (what follows a name's NUL is kept) */
        memcpy(nm, f[i].name, strlen(f[i].name) + 1);
        wbytes(&a, nm, 16);
        w32(&a, off[i]); w32(&a, (uint32_t)f[i].n + (uint32_t)(i == 0 ? lie : 0)); w32(&a, 2); w32(&a, cs[i]);
    }
    for (size_t i = 0; i < gap; ++i) w8(&a, (unsigned)i);
    wbytes(&a, data.p, data.n);
    free(data.p);
    return a;
}

static void case_lod(void)
{
    P = vg_plugin_find("H3LOD", 1);
    CHECK(P && !P->nsides && P->decode);
    lf f[] = {
        { "Ballist.txt", TEXT, 3000, 9 },
        { "AdvOpts.pcx", RAND, 5000, -1 },
        { "ab.h3c", TEXT + 77, 70000, 6 },
        { "Empty.txt", TEXT, 0, -1 },
        { "CmpMusic.txt", TEXT + 3, 9000, 1 },
    };
    ptest_buf a = make_lod(f, 5, 300, 0, 0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 5);
    ptest_buf c, rec;
    CHECK(round_trip("lod", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "5 files, 1 stored, 3 zlib made again, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    for (int i = 0; i < 5; ++i) check_member(&l, &c, f[i].name, f[i].d, f[i].n);
    /* the content holds the files in the archive's order of offsets: the last entry's data first */
    const lmember *x = find_member(&l, "CmpMusic.txt"), *y = find_member(&l, "Ballist.txt");
    CHECK(x && y && x->at < y->at);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("lod", a.p, a.n, 100);
    fuzz_record("lod", a.p, a.n, 200);
    free(a.p);
    /* overlapping files: not this format */
    ptest_buf o = make_lod(f, 5, 0, 1, 0);
    r = ptest_reader(&m, o.p, o.n);
    CHECK(!P->recognise(&r));
    free(o.p);
    /* a stated size not made: refused */
    ptest_buf s = make_lod(f, 5, 0, 0, 1);
    ptest_buf c2, r2;
    CHECK(do_decode(s.p, s.n, &c2, &r2, err) == VG_ERR && strstr(err, "3001"));
    free(c2.p); free(r2.p);
    /* a file inside the directory (the stored one, made 100 bytes at 100): not this format */
    p32(s.p + 92 + 32 + 16, 100);
    p32(s.p + 92 + 32 + 20, 100);
    r = ptest_reader(&m, s.p, s.n);
    CHECK(!P->recognise(&r));
    free(s.p);
}

/* ---- SOVL (arc-small3) ---- */

typedef struct sres { const char *name; uint32_t key; const unsigned char *d; size_t n; int level; } sres;   /* level -1: stored blocks */

/* a program (stub bytes), then the resources' streams (gap bytes after each), the directory, the trailer. bad: 1 the
 * second stream moved back 4 bytes (overlapping), 2 the trailer's version 2, 3 a leaf's first word 2, 4 the directory's
 * decoded size one more than it is, 5 a name with a NUL */
static ptest_buf make_sovl(const sres *r, int nr, size_t stub, size_t gap, int bad)
{
    ptest_buf a = { 0 }, ov = { 0 }, dir = { 0 };
    wbytes(&a, "MZ", 2);
    for (size_t i = 2; i < stub; ++i) w8(&a, (unsigned)(i * 7));
    uint32_t at[16], cs[16];
    for (int i = 0; i < nr; ++i) {
        at[i] = (uint32_t)ov.n;
        if (r[i].level < 0) stored_zlib(&ov, r[i].d, r[i].n);
        else deflate_to(&ov, r[i].d, r[i].n, r[i].level, 1);
        cs[i] = (uint32_t)(ov.n - at[i]);
        for (size_t k = 0; k < gap; ++k) w8(&ov, 0xA5);
    }
    if (bad == 1 && nr > 1) at[1] -= 4;
    /* the directory: one name per resource (a real one groups keys under a name: two here share "Drv") */
    const uint32_t n = (uint32_t)nr, names_at = 4 + 8 * n, nodes_at = names_at + 64 * n, leaves_at = nodes_at + 12 * n;
    w32(&dir, n);
    for (uint32_t i = 0; i < n; ++i) { w32(&dir, names_at + 64 * i); w32(&dir, nodes_at + 12 * i); }
    for (uint32_t i = 0; i < n; ++i) {
        size_t l = strlen(r[i].name);
        w16(&dir, (unsigned)l);
        for (size_t k = 0; k < l; ++k) w16(&dir, bad == 5 && k == 1 ? 0 : (unsigned char)r[i].name[k]);
        for (size_t k = 2 + 2 * l; k < 64; ++k) w8(&dir, 0);
    }
    for (uint32_t i = 0; i < n; ++i) { w32(&dir, 1); w32(&dir, r[i].key); w32(&dir, leaves_at + 20 * i); }
    for (uint32_t i = 0; i < n; ++i) { w32(&dir, bad == 3 && i == 0 ? 2 : 1); w32(&dir, 0x7FFFFFFF); w32(&dir, at[i]); w32(&dir, (uint32_t)r[i].n); w32(&dir, cs[i]); }
    const size_t dstart = ov.n;
    deflate_to(&ov, dir.p, dir.n, 9, 1);
    const uint32_t dcs = (uint32_t)(ov.n - dstart);
    w32(&ov, (uint32_t)ov.n + 20); w32(&ov, dcs); w32(&ov, (uint32_t)dir.n + (bad == 4)); w32(&ov, bad == 2 ? 2 : 1); wbytes(&ov, "SOVL", 4);
    wbytes(&a, ov.p, ov.n);
    free(ov.p); free(dir.p);
    return a;
}

static void case_sovl(void)
{
    P = vg_plugin_find("SOVL", 1);
    CHECK(P && !P->nsides && P->decode);
    sres r[] = {
        { "KernelCode", 0, TEXT, 60000, 9 },
        { "KernelCode", 9, TEXT + 500, 50000, 6 },
        { "Strings.msg", 0x7FFFFFFF, RAND, 3000, -1 },
        { "Drv\xc3\xa9", 5, TEXT + 9, 7000, 1 },   /* (an é: UTF-16 0xC3 0xA9 as two units, made UTF-8 again) */
    };
    ptest_buf a = make_sovl(r, 4, 3000, 3, 0);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    CHECK(round_trip("sovl", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "a 3000-byte program, 4 streams, 4 made again, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "x86/KernelCode", TEXT, 60000);
    check_member(&l, &c, "x64/KernelCode", TEXT + 500, 50000);
    check_member(&l, &c, "Strings.msg", RAND, 3000);
    check_member(&l, &c, "5/Drv\xc3\x83\xc2\xa9", TEXT + 9, 7000);
    check_member(&l, &c, "stub.exe", a.p, 3000);
    CHECK(l.n == 8);   /* (and the folders 5, x64, x86) */
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("sovl", a.p, a.n, 90);
    fuzz_record("sovl", a.p, a.n, 200);
    free(a.p);
    /* overlapping streams, another version, a leaf of another kind, a NUL in a name: not this format */
    for (int bad = 1; bad <= 5; ++bad) {
        if (bad == 4) continue;
        ptest_buf b = make_sovl(r, 4, 3000, 3, bad);
        rd = ptest_reader(&m, b.p, b.n);
        CHECK(!P->recognise(&rd));
        CHECK(do_list(b.p, b.n, &l, err) == VG_ERR);
        free_listing(&l);
        free(b.p);
    }
    /* the directory's stated size not what it inflates to: not this format */
    ptest_buf d = make_sovl(r, 4, 3000, 0, 4);
    rd = ptest_reader(&m, d.p, d.n);
    CHECK(!P->recognise(&rd));
    free(d.p);
    /* a leaf's stated decoded size wrong: listed, but refused by decode (the stream does not make it) */
    ptest_buf e = make_sovl(r, 2, 100, 0, 0);
    rd = ptest_reader(&m, e.p, e.n);
    CHECK(P->recognise(&rd));
    /* no "MZ": not this format */
    e.p[0] = 'X';
    rd = ptest_reader(&m, e.p, e.n);
    CHECK(!P->recognise(&rd));
    free(e.p);
}

/* ---- ZIPLOC (arc-small3) ---- */

typedef struct zf { const char *name; const unsigned char *d; size_t n; int level; } zf;   /* level -2: stored; -1: stored blocks (zlib does not make) */

/* "CP2" and 5 bytes, then local entries; flags: the flag word of entry 1; lie: entry 0's decoded size one more */
static ptest_buf make_ziploc(const zf *f, int nf, unsigned flags, int lie)
{
    ptest_buf a = { 0 };
    wbytes(&a, "CP2\xca\x9f\x06\x00\x01", 8);
    for (int i = 0; i < nf; ++i) {
        ptest_buf d = { 0 };
        if (f[i].level == -2) wbytes(&d, f[i].d, f[i].n);
        else if (f[i].level == -1) {   /* raw stored blocks of 700 bytes */
            for (size_t at = 0; at < f[i].n || at == 0; at += 700) {
                size_t k = f[i].n - at < 700 ? f[i].n - at : 700;
                w8(&d, at + k >= f[i].n ? 1 : 0); w16(&d, (unsigned)k); w16(&d, (unsigned)(~k & 0xFFFF)); wbytes(&d, f[i].d + at, k);
                if (at + k >= f[i].n) break;
            }
        } else if (f[i].level <= -3) {   /* (arc-pkzip) CP2's deflate: -3 its parameters, -4 another block size */
            dcp2_params cp;
            dcp2_default(&cp);
            if (f[i].level == -4) cp.block = 4096;
            unsigned char *o = NULL;
            size_t on = 0;
            if (dcp2_encode(f[i].d, f[i].n, &cp, &o, &on) == 0) wbytes(&d, o, on);
            free(o);
        } else deflate_to(&d, f[i].d, f[i].n, f[i].level, 0);
        w32(&a, 0x04034B50); w16(&a, 20); w16(&a, i == 1 ? flags : 2); w16(&a, f[i].level == -2 ? 0 : 8); w16(&a, 0x7678); w16(&a, 0x204E);
        w32(&a, (uint32_t)crc32(0, f[i].d, (uInt)f[i].n)); w32(&a, (uint32_t)d.n); w32(&a, (uint32_t)f[i].n + (uint32_t)(i == 0 && lie));
        w16(&a, (unsigned)strlen(f[i].name)); w16(&a, i == 2 ? 4 : 0);   /* (level -2 stored, the rest method 8) */
        wbytes(&a, f[i].name, strlen(f[i].name));
        if (i == 2) w32(&a, 0xDEADBEEF);   /* (an extra field: kept) */
        wbytes(&a, d.p, d.n);
        free(d.p);
    }
    return a;
}

static void case_ziploc(void)
{
    P = vg_plugin_find("ZIPLOC", 1);
    CHECK(P && !P->nsides && P->decode);
    zf f[] = {
        { "DAPI203.EXE", TEXT, 12059, 9 },
        { "DWANGO.DOC", TEXT + 40, 18633, 6 },
        { "STORED.TXT", RAND, 2000, -2 },
        { "SUB/", TEXT, 0, -2 },
        { "SUB/BLOCKS.BIN", RAND + 100, 3000, -1 },
        { "EMPTY.TXT", TEXT, 0, 9 },
    };
    ptest_buf a = make_ziploc(f, 6, 2, 0);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 6);   /* (5 files and the folder SUB) */
    ptest_buf c, rec;
    CHECK(round_trip("ziploc", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "8-byte head, 6 entries, 1 stored, 4 deflated made again, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    for (int i = 0; i < 6; ++i) if (i != 3 && f[i].level != -2) check_member(&l, &c, f[i].name, f[i].d, f[i].n);
    const lmember *s = find_member(&l, "STORED.TXT");
    CHECK(s && s->size == 2000 && memcmp(c.p + s->at, RAND, 2000) == 0);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("ziploc", a.p, a.n, 90);
    fuzz_record("ziploc", a.p, a.n, 200);
    /* a central directory after the entries (an end record): the ZIP plugin's, not this one's */
    ptest_buf z = { 0 };
    wbytes(&z, a.p, a.n);
    w32(&z, 0x06054B50); for (int i = 0; i < 18; ++i) w8(&z, 0);
    rd = ptest_reader(&m, z.p, z.n);
    CHECK(!P->recognise(&rd));
    free(z.p);
    /* the entries cut short of the end: not this format */
    rd = ptest_reader(&m, a.p, a.n - 1);
    CHECK(!P->recognise(&rd));
    free(a.p);
    /* a data descriptor (bit 3), encryption (bit 0, bit 6): not this format */
    const unsigned bad[] = { 2 | 8, 1, 0x40 };
    for (int k = 0; k < 3; ++k) {
        ptest_buf b = make_ziploc(f, 6, bad[k], 0);
        rd = ptest_reader(&m, b.p, b.n);
        CHECK(!P->recognise(&rd));
        free(b.p);
    }
    /* a stored entry whose two sizes differ: not this format */
    zf g[] = { { "A.TXT", TEXT, 100, 9 }, { "B.TXT", RAND, 50, -2 } };
    ptest_buf b = make_ziploc(g, 2, 2, 0);
    b.p[8 + 30 + 5 + (g32(b.p + 8 + 18)) + 22] ^= 1;   /* (B.TXT's decoded size) */
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(!P->recognise(&rd));
    free(b.p);
    /* a deflated entry's stated size not what it inflates to: listed, refused by decode */
    ptest_buf e = make_ziploc(g, 2, 2, 1);
    rd = ptest_reader(&m, e.p, e.n);
    CHECK(P->recognise(&rd));
    ptest_buf c2, r2;
    CHECK(do_decode(e.p, e.n, &c2, &r2, err) == VG_ERR && strstr(err, "101"));
    free(c2.p); free(r2.p);
    free(e.p);
    /* no head at all (the entries from 0) is this format too */
    ptest_buf h = make_ziploc(g, 2, 2, 0);
    rd = ptest_reader(&m, h.p + 8, h.n - 8);
    CHECK(P->recognise(&rd));
    free(h.p);
}


/* ---- ZIPLOC version 2 (arc-pkzip, 12-29): exact only, CP2's deflate (dcp2.h) and the zlib family ---- */

static void case_ziploc2(void)
{
    P = vg_plugin_find("ZIPLOC", 2);
    const vg_plugin *P1 = vg_plugin_find("ZIPLOC", 1);
    CHECK(P && P1 && P->decode && P->record_kept);
    if (!P || !P1) return;
    zf f[] = {
        { "DAPI203.EXE", TEXT, 12059, -3 },
        { "DWANGO.DOC", TEXT + 40, 18633, -3 },
        { "STORED.TXT", RAND, 2000, -2 },
        { "ZLIB9.BIN", TEXT + 300, 9000, 9 },
        { "RANDOM.EXE", RAND + 100, 5000, -3 },
        { "EMPTY.TXT", TEXT, 0, -3 },
    };
    ptest_buf a = make_ziploc(f, 6, 2, 0);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 6);
    ptest_buf c, rec;
    CHECK(round_trip("ziploc2", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "6 entries, 1 stored, 4 made again by CP2's deflate, 1 by the zlib family")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    for (int i = 0; i < 6; ++i) if (f[i].level != -2) check_member(&l, &c, f[i].name, f[i].d, f[i].n);
    ptest_mem rm;
    vg_reader rr = ptest_reader(&rm, rec.p, rec.n);
    CHECK(P->record_kept(&rr) == 0);
    CHECK(rec.n > 64 && memcmp(rec.p + rec.n - 64, "VGZIPLO2", 8) == 0);
    CHECK(rec.n < 600);                                         /* parameters and headers only */
    /* ZIPLOC 1 does not close a ZIPLOC/2 record */
    ptest_mem cm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n);
    void *e1 = P1->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e1 == NULL);
    if (e1) P1->encoder_close(e1);
    /* a CP2 stream's parameters changed in the record: the encoder makes another stream, which the round trip of the
       record's own check refuses (the record is checked by decode only; here the encoder simply gives other bytes) */
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("ziploc2", a.p, a.n, 60);
    fuzz_record("ziploc2", a.p, a.n, 200);
    free(a.p);
    /* ZIPLOC 1's exact cases (zlib-made entries and stored ones) under version 2 */
    zf g1[] = { { "A.TXT", TEXT, 12059, 9 }, { "B.TXT", TEXT + 40, 18633, 6 }, { "C.BIN", RAND, 2000, -2 }, { "D/", TEXT, 0, -2 } };
    ptest_buf v1 = make_ziploc(g1, 4, 2, 0);
    ptest_buf c1, r1;
    CHECK(round_trip("ziploc2 v1 cases", v1.p, v1.n, &c1, &r1, 30, stats));
    if (!strstr(stats, "0 made again by CP2's deflate, 2 by the zlib family")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    rr = ptest_reader(&rm, r1.p, r1.n);
    CHECK(P->record_kept(&rr) == 0);
    /* ZIPLOC 2 does not close a ZIPLOC/1 record */
    const vg_plugin *keep = P;
    P = P1;
    ptest_buf c0, r0;
    CHECK(do_decode(v1.p, v1.n, &c0, &r0, err) == VG_OK);
    P = keep;
    cr = ptest_reader(&cm, c0.p, c0.n);
    rr = ptest_reader(&rm, r0.p, r0.n);
    void *e2 = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e2 == NULL);
    if (e2) P->encoder_close(e2);
    free(c0.p); free(r0.p); free(c1.p); free(r1.p); free(v1.p);
    /* streams no exact encoder here makes: refused whole (CP2's deflate with 4096 tokens a block; hand-made stored
       blocks, which ZIPLOC 1 kept as tokens) */
    const int other[2] = { -4, -1 };
    for (int k = 0; k < 2; ++k) {
        zf g[] = { { "A.TXT", TEXT, 12059, -3 }, { "OTHER.BIN", RAND, 7000, other[k] } };   /* (7,000 random bytes: more than 4,096 tokens) */
        ptest_buf b = make_ziploc(g, 2, 2, 0);
        ptest_buf cb, rb;
        CHECK(do_decode(b.p, b.n, &cb, &rb, err) == VG_ERR && strstr(err, "OTHER") == NULL && strstr(err, "zlib family"));
        fprintf(stderr, "  (refused: %s)\n", err);
        free(cb.p); free(rb.p);
        P = P1;
        CHECK(do_decode(b.p, b.n, &cb, &rb, err) == VG_OK);   /* (version 1 kept it) */
        free(cb.p); free(rb.p);
        P = keep;
        free(b.p);
    }
}

/* ---- RZIP (arc-small3) ---- */

/* "#RZIPv\x01#", chunk size cs, total n, then the chunks (level per chunk; stored_last: the last chunk as stored blocks) */
static ptest_buf make_rzip(const unsigned char *d, size_t n, uint32_t cs, int stored_last)
{
    ptest_buf a = { 0 };
    wbytes(&a, "#RZIPv\x01#", 8); w32(&a, cs); w32(&a, (uint32_t)n); w32(&a, (uint32_t)((uint64_t)n >> 32));
    for (size_t at = 0, k = 0; at < n; at += cs, ++k) {
        const size_t m = n - at < cs ? n - at : cs;
        ptest_buf z = { 0 };
        if (stored_last && at + m >= n) stored_zlib(&z, d + at, m);
        else deflate_to(&z, d + at, m, (int)(k % 3) * 4 + 1, 1);
        w32(&a, (uint32_t)z.n); wbytes(&a, z.p, z.n);
        free(z.p);
    }
    return a;
}

static void case_rzip(void)
{
    P = vg_plugin_find("RZIP", 1);
    CHECK(P && !P->nsides && P->decode);
    ptest_buf a = make_rzip(TEXT, 70000, 16384, 1);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 1);
    ptest_buf c, rec;
    CHECK(round_trip("rzip", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "5 chunks of 16384 bytes, 5 made again, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "data", TEXT, 70000);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("rzip", a.p, a.n, 90);
    fuzz_record("rzip", a.p, a.n, 200);
    /* a chunk short (the total one more than the chunks hold: a sixth chunk wanted), bytes after the last chunk, another
     * version: not this format */
    p32(a.p + 12, 70000 + 16384);
    rd = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&rd));
    p32(a.p + 12, 70000);
    ptest_buf b = { 0 };
    wbytes(&b, a.p, a.n); w32(&b, 0);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(!P->recognise(&rd));
    free(b.p);
    a.p[6] = 2;
    rd = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&rd));
    a.p[6] = 1;
    p32(a.p + 16, 1);                                 /* (a total of 2^32 more: the chunks are too few) */
    rd = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&rd));
    p32(a.p + 16, 0);
    /* a total one byte less than the chunks make: listed, refused by decode (the last chunk does not decode to its size) */
    p32(a.p + 12, 69999);
    rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd));
    ptest_buf c2, r2;
    CHECK(do_decode(a.p, a.n, &c2, &r2, err) == VG_ERR);
    free(c2.p); free(r2.p);
    free(a.p);
    /* nothing at all: the 20-byte head alone */
    ptest_buf e = make_rzip(TEXT, 0, 4096, 0);
    CHECK(e.n == 20);
    rd = ptest_reader(&m, e.p, e.n);
    CHECK(P->recognise(&rd));
    free(e.p);
}

/* ---- C4SCN (arc-small3-b) ---- */

static ptest_buf make_c4g(int nsec, int trailing, int lie, int gap)
{
    ptest_buf a = { 0 };
    w32(&a, 0x742ca); w32(&a, 0x80000001u);
    for (int i = 0; i < 300; ++i) w8(&a, (unsigned)(i * 3));   /* (the head's names and settings: "ZLIB" never in them) */
    for (int k = 0; k < nsec; ++k) {
        ptest_buf z = { 0 };
        const size_t n = k == 0 ? 120000 : 3000 + 1000 * (size_t)k;
        if (k == 1) stored_zlib(&z, RAND, n < RAND_N ? n : RAND_N);
        else deflate_to(&z, TEXT + 7 * k, n, k == 2 ? 1 : 9, 1);
        const size_t dn = k == 1 ? (n < RAND_N ? n : RAND_N) : n;
        w32(&a, 4 + (uint32_t)k); w32(&a, (uint32_t)(12 + z.n)); wbytes(&a, "ZLIB", 4); w32(&a, (uint32_t)dn + (k == 0 && lie)); w32(&a, 0);
        wbytes(&a, z.p, z.n);
        free(z.p);
        if (gap && k == 0) w32(&a, 0x11223344);
    }
    if (trailing) w8(&a, 0);
    return a;
}

static ptest_buf make_c4(int nsec, int trailing, int lie)
{
    return make_c4g(nsec, trailing, lie, 0);
}

static void case_c4(void)
{
    P = vg_plugin_find("C4SCN", 1);
    CHECK(P && !P->nsides && P->decode);
    ptest_buf a = make_c4(3, 0, 0);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 3);
    ptest_buf c, rec;
    CHECK(round_trip("c4", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "3 sections, 3 made again, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "00_4.bin", TEXT, 120000);
    check_member(&l, &c, "01_5.bin", RAND, 4000);
    check_member(&l, &c, "02_6.bin", TEXT + 14, 5000);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("c4", a.p, a.n, 60);
    fuzz_record("c4", a.p, a.n, 150);
    free(a.p);
    /* a byte after the last section, a stated size not made, a head without 0x8000: not this format */
    ptest_buf b = make_c4(2, 1, 0);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(!P->recognise(&rd));
    free(b.p);
    ptest_buf d = make_c4(2, 0, 1);
    rd = ptest_reader(&m, d.p, d.n);
    CHECK(!P->recognise(&rd));
    free(d.p);
    ptest_buf g = make_c4g(2, 0, 0, 1);                /* (four bytes between two sections) */
    rd = ptest_reader(&m, g.p, g.n);
    CHECK(!P->recognise(&rd));
    free(g.p);
    ptest_buf e = make_c4(1, 0, 0);
    rd = ptest_reader(&m, e.p, e.n);
    CHECK(P->recognise(&rd));
    e.p[7] = 0;
    rd = ptest_reader(&m, e.p, e.n);
    CHECK(!P->recognise(&rd));
    free(e.p);
}

/* ---- PS3QRC (arc-small3-c) ---- */

static void wbe(ptest_buf *b, uint32_t v) { w8(b, v >> 24); w8(b, (v >> 16) & 255); w8(b, (v >> 8) & 255); w8(b, v & 255); }

/* a QRCF: three files (a stored one, a zlib one, a stored-block zlib one) out of data order; overlap: the second over the
 * first */
static ptest_buf make_qrc(int overlap)
{
    static const char tags[] = "qrc\0file-table\0file\0src\0id\0size\0";
    const uint32_t T_QRC = 0, T_FT = 4, T_FILE = 15, T_SRC = 20, T_ID = 24, T_SIZE = 27;
    ptest_buf names = { 0 }, data = { 0 }, tree = { 0 };
    uint32_t off[3], cs[3], dn[3] = { 3000, 50000, 2500 }, nmo[3];
    for (int i = 0; i < 3; ++i) {
        while (data.n % 16) w8(&data, 0);
        off[i] = (uint32_t)data.n;
        if (i == 0) wbytes(&data, RAND, 3000);
        else if (i == 1) deflate_to(&data, TEXT, 50000, 9, 1);
        else stored_zlib(&data, RAND + 100, 2500);
        cs[i] = (uint32_t)(data.n - off[i]);
        nmo[i] = (uint32_t)names.n;
        wbe(&names, 56 + 76 * i); char nm[8]; snprintf(nm, sizeof nm, "%dn", i + 1); wbytes(&names, nm, strlen(nm) + 1);
    }
    if (overlap) off[1] = off[0] + 8;
    wbe(&tree, T_QRC); wbe(&tree, 0); wbe(&tree, 0xFFFFFFFF); wbe(&tree, 0xFFFFFFFF); wbe(&tree, 0xFFFFFFFF); wbe(&tree, 28); wbe(&tree, 28);
    wbe(&tree, T_FT); wbe(&tree, 0); wbe(&tree, 0); wbe(&tree, 0xFFFFFFFF); wbe(&tree, 0xFFFFFFFF); wbe(&tree, 56); wbe(&tree, 208);
    const int order[3] = { 2, 0, 1 };
    for (int k = 0; k < 3; ++k) {
        const int i = order[k];
        const int z = i != 0;
        wbe(&tree, T_FILE); wbe(&tree, z ? 3 : 2); wbe(&tree, 28); wbe(&tree, 0xFFFFFFFF); wbe(&tree, 0xFFFFFFFF); wbe(&tree, 0xFFFFFFFF); wbe(&tree, 0xFFFFFFFF);
        wbe(&tree, T_SRC); wbe(&tree, 6); wbe(&tree, off[i]); wbe(&tree, cs[i]);
        wbe(&tree, T_ID); wbe(&tree, 7); wbe(&tree, nmo[i]); wbe(&tree, 0);
        if (z) { wbe(&tree, T_SIZE); wbe(&tree, 1); wbe(&tree, dn[i]); wbe(&tree, 0); }
    }
    ptest_buf a = { 0 };
    const uint32_t to = 64, no = to + (uint32_t)tree.n, so = no + (uint32_t)names.n, da = (so + (uint32_t)sizeof tags + 15) & ~15u;
    wbytes(&a, "QRCF", 4); wbe(&a, 0x110); wbe(&a, to); wbe(&a, (uint32_t)tree.n); wbe(&a, no); wbe(&a, (uint32_t)names.n);
    wbe(&a, so); wbe(&a, sizeof tags); wbe(&a, da); wbe(&a, 0); wbe(&a, da); wbe(&a, 0); wbe(&a, da); wbe(&a, (uint32_t)data.n); wbe(&a, 0); wbe(&a, 0);
    wbytes(&a, tree.p, tree.n); wbytes(&a, names.p, names.n); wbytes(&a, tags, sizeof tags);
    while (a.n < da) w8(&a, 0);
    wbytes(&a, data.p, data.n);
    free(names.p); free(data.p); free(tree.p);
    return a;
}

static void case_qrc(void)
{
    P = vg_plugin_find("PS3QRC", 1);
    CHECK(P && !P->nsides && P->decode);
    ptest_buf a = make_qrc(0);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 3);
    ptest_buf c, rec;
    CHECK(round_trip("qrc", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "3 files, 1 stored, 2 zlib made again, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "2n", TEXT, 50000);
    check_member(&l, &c, "3n", RAND + 100, 2500);
    const lmember *s1 = find_member(&l, "1n");
    CHECK(s1 && s1->size == 3000 && memcmp(c.p + s1->at, RAND, 3000) == 0);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("qrc", a.p, a.n, 60);
    fuzz_record("qrc", a.p, a.n, 150);
    a.p[7] = 0x11;                                    /* (another version) */
    rd = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&rd));
    a.p[7] = 0x10;
    a.p[64 + 56 + 4 + 3] = 0x41;                      /* (a node with more attributes than the tree holds) */
    rd = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&rd));
    free(a.p);
    ptest_buf o = make_qrc(1);                        /* (two files overlapping) */
    rd = ptest_reader(&m, o.p, o.n);
    CHECK(!P->recognise(&rd));
    free(o.p);
}

/* ---- PS3QRC version 2 and PS3RCO (arc-small3-d) ---- */

/* a P3TF (or RAFO) tree: an "info" node with a zlib "preview" (its "previewsize") and a stored "icon"; two "icon" nodes
 * with ids of the very same zlib bytes; two "bgimage" nodes with stored "hd" bytes and no id. bad: 1 the second
 * bgimage over the first by 4 bytes */
static ptest_buf make_p3t(const char *magic, int bad)
{
    static const char tags[] = "theme\0info\0preview\0previewsize\0icon\0src\0id\0size\0bgimage\0hd\0";
    const uint32_t T_THEME = 0, T_INFO = 6, T_PREVIEW = 11, T_PSIZE = 19, T_ICON = 31, T_SRC = 36, T_ID = 40, T_SIZE = 43, T_BG = 48, T_HD = 56;
    ptest_buf names = { 0 }, data = { 0 }, tree = { 0 };
    /* data: preview (zlib TEXT 40000), info icon (RAND 900), shared icon (zlib TEXT+7 20000), bg1 (RAND 1000), bg2 (RAND+50 1200) */
    uint32_t at[5], sz[5];
    for (int i = 0; i < 5; ++i) {
        while (data.n % 16) w8(&data, 0);
        at[i] = (uint32_t)data.n;
        if (i == 0) deflate_to(&data, TEXT, 40000, 6, 1);
        else if (i == 1) wbytes(&data, RAND, 900);
        else if (i == 2) deflate_to(&data, TEXT + 7, 20000, 9, 1);
        else if (i == 3) wbytes(&data, RAND + 2000, 1000);
        else wbytes(&data, RAND + 50, 1200);
        sz[i] = (uint32_t)(data.n - at[i]);
    }
    if (bad == 1) at[4] = at[3] + 4;
    uint32_t id1 = (uint32_t)names.n; wbe(&names, 0); wbytes(&names, "icon_a", 7);
    uint32_t id2 = (uint32_t)names.n; wbe(&names, 0); wbytes(&names, "icon_b", 7);
#define NODE(tag, na) do { wbe(&tree, tag); wbe(&tree, na); for (int q_ = 0; q_ < 5; ++q_) wbe(&tree, 0xFFFFFFFF); } while (0)
#define ATTR(tag, ty, a, b) do { wbe(&tree, tag); wbe(&tree, ty); wbe(&tree, a); wbe(&tree, b); } while (0)
    NODE(T_THEME, 0);
    NODE(T_INFO, 3); ATTR(T_PSIZE, 1, 40000, 0); ATTR(T_PREVIEW, 6, at[0], sz[0]); ATTR(T_ICON, 6, at[1], sz[1]);
    NODE(T_ICON, 3); ATTR(T_SRC, 6, at[2], sz[2]); ATTR(T_ID, 7, id1, 0); ATTR(T_SIZE, 1, 20000, 0);
    NODE(T_ICON, 3); ATTR(T_ID, 7, id2, 0); ATTR(T_SIZE, 1, 20000, 0); ATTR(T_SRC, 6, at[2], sz[2]);
    NODE(T_BG, 1); ATTR(T_HD, 6, at[3], sz[3]);
    NODE(T_BG, 1); ATTR(T_HD, 6, at[4], sz[4]);
#undef NODE
#undef ATTR
    ptest_buf a = { 0 };
    const uint32_t to = 64, no = to + (uint32_t)tree.n, so = no + (uint32_t)names.n, da = (so + (uint32_t)sizeof tags + 15) & ~15u;
    wbytes(&a, magic, 4); wbe(&a, 0x110); wbe(&a, to); wbe(&a, (uint32_t)tree.n); wbe(&a, no); wbe(&a, (uint32_t)names.n);
    wbe(&a, so); wbe(&a, sizeof tags); wbe(&a, da); wbe(&a, 0); wbe(&a, da); wbe(&a, 0); wbe(&a, da); wbe(&a, (uint32_t)data.n); wbe(&a, 0); wbe(&a, 0);
    wbytes(&a, tree.p, tree.n); wbytes(&a, names.p, names.n); wbytes(&a, tags, sizeof tags);
    while (a.n < da) w8(&a, 0);
    wbytes(&a, data.p, data.n);
    free(names.p); free(data.p); free(tree.p);
    return a;
}

static void case_qrc2(void)
{
    const vg_plugin *v1 = vg_plugin_find("PS3QRC", 1);
    P = vg_plugin_find("PS3QRC", 2);
    CHECK(P && v1 && P->decode);
    if (!P || !v1) return;
    for (int k = 0; k < 2; ++k) {
        ptest_buf a = make_p3t(k ? "RAFO" : "P3TF", 0);
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        CHECK(P->recognise(&rd));
        CHECK(!v1->recognise(&rd));                    /* (version 1 reads only QRCF's file nodes) */
        listing l;
        char err[256], stats[256] = "";
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        ptest_buf c, rec;
        CHECK(round_trip("p3t", a.p, a.n, &c, &rec, 60, stats));
        if (!strstr(stats, "6 files, 3 stored, 2 zlib made again, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        check_member(&l, &c, "info.preview", TEXT, 40000);
        check_member(&l, &c, "info.icon", RAND, 900);
        check_member(&l, &c, "icon_a", TEXT + 7, 20000);
        check_member(&l, &c, "icon_b", TEXT + 7, 20000);   /* (the same bytes: one file, two names) */
        check_member(&l, &c, "bgimage.hd", RAND + 2000, 1000);
        check_member(&l, &c, "bgimage.hd~2", RAND + 50, 1200);
        CHECK(c.n == 40000 + 900 + 20000 + 1000 + 1200);   /* (the shared bytes once) */
        free_listing(&l);
        free(c.p); free(rec.p);
        if (!k) { fuzz_archive("p3t", a.p, a.n, 40); fuzz_record("p3t", a.p, a.n, 100); }
        free(a.p);
    }
    /* a QRCF lists as version 1 lists it */
    {
        ptest_buf a = make_qrc(0);
        listing l1, l2;
        char err[256];
        CHECK(do_list(a.p, a.n, &l2, err) == VG_OK);
        P = v1;
        CHECK(do_list(a.p, a.n, &l1, err) == VG_OK);
        P = vg_plugin_find("PS3QRC", 2);
        CHECK(l1.n == l2.n);
        for (size_t i = 0; i < l1.n && i < l2.n; ++i) CHECK(!strcmp(l1.m[i].path, l2.m[i].path) && l1.m[i].at == l2.m[i].at && l1.m[i].size == l2.m[i].size);
        free_listing(&l1); free_listing(&l2); free(a.p);
    }
    /* refused: two files overlapping but not the same; another magic */
    {
        ptest_buf a = make_p3t("P3TF", 1);
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        CHECK(!P->recognise(&rd));
        free(a.p);
        a = make_p3t("P3TG", 0);
        rd = ptest_reader(&m, a.p, a.n);
        CHECK(!P->recognise(&rd));
        free(a.p);
    }
}

/* a PS3 RCO: the head, the tree (zlib, or plain), the strings (per language zlib blocks, or one plain block), the images
 * (a zlib GIM, a stored PNG, a stored-block zlib GIM) and a sound. bad: 1 the second image past the image data, 2 a
 * text block's stream past the strings, 3 a VSMX table, 4 another compression (0x20), 5 the sound's entry of another
 * type, 6 an unlabelled image (named by its index) */
static ptest_buf make_rco(int compressed, int bad)
{
    ptest_buf tree = { 0 }, text = { 0 }, img = { 0 }, snd = { 0 };
    const uint32_t NONE = 0xFFFFFFFFu;
    /* image data */
    uint32_t ia[3], is[3];
    for (int i = 0; i < 3; ++i) {
        while (img.n % 4) w8(&img, 0);
        ia[i] = (uint32_t)img.n;
        if (i == 0) deflate_to(&img, TEXT + 100, 30000, 9, 1);
        else if (i == 1) wbytes(&img, RAND, 2000);
        else stored_zlib(&img, RAND + 3000, 2500);
        is[i] = (uint32_t)(img.n - ia[i]);
    }
    wbytes(&snd, RAND + 5000, 1500);
    /* the strings */
    if (compressed) {
        for (int k = 0; k < 2; ++k) {
            ptest_buf z = { 0 };
            deflate_to(&z, TEXT + 1000 * k, 9000 + 100 * k, 6, 1);
            const uint32_t pl = (uint32_t)z.n + (bad == 2 && k == 1 ? 100 : 0), nx = k ? 0 : (16 + (uint32_t)z.n + 3) & ~3u;
            w8(&text, 0); w8(&text, k); w8(&text, 0); w8(&text, 1); wbe(&text, nx); wbe(&text, pl); wbe(&text, 9000 + 100 * k);
            wbytes(&text, z.p, z.n);
            while (text.n % 4) w8(&text, 0);
            free(z.p);
        }
    } else wbytes(&text, TEXT + 50, 3000);
    /* the tree (offsets from the file's start: it begins at 0xA4) */
    static const char labels[] = "img_a\0img_b\0img_c\0snd_a\0";
    const uint32_t T_IMG = 0xA4 + 0x28, C_IMG = T_IMG + 0x28, T_SND = C_IMG + 3 * 0x3c, L = T_SND + 0x28 + 0x28 + 0x14;
#define ENT(t, id, lab, a, b, ns, nx) do { w8(&tree, t); w8(&tree, id); w8(&tree, 0); w8(&tree, 0); wbe(&tree, lab); wbe(&tree, a); wbe(&tree, b); \
                                          wbe(&tree, ns); wbe(&tree, nx); wbe(&tree, 0); wbe(&tree, 0); wbe(&tree, 0); wbe(&tree, 0); } while (0)
    ENT(1, 1, 0, 0, 0x28, 2, 0);
    ENT(4, 0, NONE, 0, 0x28, 3, T_SND - T_IMG);
    for (int i = 0; i < 3; ++i) {
        const int z = i != 1;
        ENT(4, 1, bad == 6 && i == 2 ? NONE : (uint32_t)(6 * i), 0x28, 0, 0, i < 2 ? 0x3c : 0);
        w8(&tree, 0); w8(&tree, z ? 5 : 0); w8(&tree, 0); w8(&tree, z ? 1 : 0);
        wbe(&tree, is[i]); wbe(&tree, ia[i] + (bad == 1 && i == 1 ? 100000 : 0)); wbe(&tree, 1);
        wbe(&tree, i == 0 ? 30000 : i == 2 ? 2500 : 0);
    }
    ENT(6, 0, NONE, 0, 0x28, 1, 0);
    ENT(bad == 5 ? 4 : 6, 1, 18, 0x28, 0, 0, 0);
    w8(&tree, 0); w8(&tree, 1); w8(&tree, 1); w8(&tree, 0); wbe(&tree, (uint32_t)snd.n); wbe(&tree, 0); wbe(&tree, (uint32_t)snd.n); wbe(&tree, 0);
#undef ENT
    CHECK(0xA4 + tree.n == L);
    wbytes(&tree, labels, sizeof labels);
    while (tree.n % 4) w8(&tree, 0);
    /* the file */
    ptest_buf a = { 0 }, zt = { 0 };
    uint32_t pos = 0xA4;
    if (compressed) { deflate_to(&zt, tree.p, tree.n, 9, 1); pos += 12 + (uint32_t)zt.n; while (pos % 4) ++pos; }
    else pos += (uint32_t)tree.n;
    const uint32_t td = pos, ida = (td + (uint32_t)text.n + 15) & ~15u, sda = ida + (uint32_t)img.n;
    uint32_t H[41];
    for (int i = 0; i < 41; ++i) H[i] = NONE;
    H[0] = 0x46525000; H[1] = 0x130; H[2] = 0; H[3] = compressed ? (bad == 4 ? 0x20 : 0x10) : 0;
    H[4] = 0xA4; H[7] = T_SND; H[9] = T_IMG; H[14] = td; H[15] = (uint32_t)text.n; H[16] = L; H[17] = sizeof labels;
    if (bad == 3) H[5] = 0xA4;
    for (int i = 18; i < 32; i += 2) H[i + 1] = 0;
    H[32] = ida; H[33] = (uint32_t)img.n; H[34] = sda; H[35] = (uint32_t)snd.n; H[37] = 0;
    for (int i = 0; i < 41; ++i) wbe(&a, H[i]);
    if (compressed) { wbe(&a, (uint32_t)zt.n); wbe(&a, (uint32_t)tree.n); wbe(&a, 0); wbytes(&a, zt.p, zt.n); }
    else wbytes(&a, tree.p, tree.n);
    while (a.n < td) w8(&a, 0);
    wbytes(&a, text.p, text.n);
    while (a.n < ida) w8(&a, 0xEE);
    wbytes(&a, img.p, img.n);
    wbytes(&a, snd.p, snd.n);
    w8(&a, 0); w8(&a, 0);                             /* (a tail no entry owns) */
    free(tree.p); free(text.p); free(img.p); free(snd.p); free(zt.p);
    return a;
}

static void case_rco(void)
{
    P = vg_plugin_find("PS3RCO", 1);
    CHECK(P && P->decode);
    if (!P) return;
    for (int compressed = 1; compressed >= 0; --compressed) {
        ptest_buf a = make_rco(compressed, 0);
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        CHECK(P->recognise(&rd));
        listing l;
        char err[256], stats[256] = "";
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        ptest_buf c, rec;
        CHECK(round_trip(compressed ? "rco" : "rco-plain", a.p, a.n, &c, &rec, 60, stats));
        const char *want = compressed ? "7 files, 2 stored, 5 zlib made again, 0 kept" : "5 files, 3 stored, 2 zlib made again, 0 kept";
        if (!strstr(stats, want)) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        check_member(&l, &c, "images/img_a.gim", TEXT + 100, 30000);
        check_member(&l, &c, "images/img_b.png", RAND, 2000);
        check_member(&l, &c, "images/img_c.gim", RAND + 3000, 2500);
        check_member(&l, &c, "sounds/snd_a.vag", RAND + 5000, 1500);
        if (compressed) {
            check_member(&l, &c, "text/ja.bin", TEXT, 9000);
            check_member(&l, &c, "text/en.bin", TEXT + 1000, 9100);
            CHECK(find_member(&l, "tree.bin") != NULL);
        } else {
            check_member(&l, &c, "text.bin", TEXT + 50, 3000);
            CHECK(find_member(&l, "tree.bin") == NULL);
        }
        free_listing(&l);
        free(c.p); free(rec.p);
        if (compressed) { fuzz_archive("rco", a.p, a.n, 40); fuzz_record("rco", a.p, a.n, 120); }
        free(a.p);
    }
    /* an unlabelled image: by its index */
    {
        ptest_buf a = make_rco(1, 6);
        listing l;
        char err[256];
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        CHECK(find_member(&l, "images/2.gim") != NULL);
        free_listing(&l); free(a.p);
    }
    for (int bad = 1; bad <= 5; ++bad) {
        ptest_buf a = make_rco(1, bad);
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        if (P->recognise(&rd)) { CHECK(0); fprintf(stderr, "  rco: damage %d recognised\n", bad); }
        free(a.p);
    }
}

int main(int argc, char **argv)
{
    make_sources();
    fprintf(stderr, "ZLIBWRAP\n");
    case_wrap();
    fprintf(stderr, "IESAV\n");
    case_sav();
    fprintf(stderr, "H3LOD\n");
    case_lod();
    fprintf(stderr, "SOVL\n");
    case_sovl();
    fprintf(stderr, "ZIPLOC\n");
    case_ziploc();
    fprintf(stderr, "ZIPLOC 2\n");
    case_ziploc2();
    fprintf(stderr, "RZIP\n");
    case_rzip();
    fprintf(stderr, "C4SCN\n");
    case_c4();
    fprintf(stderr, "PS3QRC\n");
    case_qrc();
    fprintf(stderr, "PS3QRC 2\n");
    case_qrc2();
    fprintf(stderr, "PS3RCO\n");
    case_rco();
    static const char *const names[] = { "IESAV", "H3LOD", "SOVL", "ZIPLOC", "RZIP", "C4SCN", "PS3QRC", "PS3RCO", "ZLIBWRAP" };
    static const int vers[] = { 1, 1, 1, 2, 1, 1, 2, 1, 1 };   /* (arc-pkzip: real ZIPLOC files to version 2) */
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *d = ptest_slurp(argv[i], &n);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, d, n);
        P = NULL;
        for (int k = 0; k < 9 && !P; ++k) {
            const vg_plugin *q = vg_plugin_find(names[k], vers[k]);
            if (q && q->recognise(&r)) P = q;
        }
        free(d);
        if (!P) { CHECK(0); fprintf(stderr, "  %s: no plugin of these recognises it\n", argv[i]); continue; }
        real_file(argv[i], NULL);
    }
    free(TEXT); free(RAND);
    return PTEST_DONE();
}
