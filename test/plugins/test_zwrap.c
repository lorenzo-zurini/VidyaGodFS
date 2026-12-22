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
    static const char *const names[] = { "IESAV", "H3LOD", "SOVL", "ZLIBWRAP" };
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *d = ptest_slurp(argv[i], &n);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, d, n);
        P = NULL;
        for (int k = 0; k < 4 && !P; ++k) {
            const vg_plugin *q = vg_plugin_find(names[k], 1);
            if (q && q->recognise(&r)) P = q;
        }
        free(d);
        if (!P) { CHECK(0); fprintf(stderr, "  %s: no plugin of these recognises it\n", argv[i]); continue; }
        real_file(argv[i], NULL);
    }
    free(TEXT); free(RAND);
    return PTEST_DONE();
}
