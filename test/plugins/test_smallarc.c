/* test_smallarc.c - the listed-only plugins of src/plugins/smallarc.c: BOF4DAT, ELFGFX (both layouts), QTRCC, FUZE, PFPK and
 * TTDCAT, SDPA and FORGEDB. Synthetic files of each: members at their ranges (names, sizes, bytes), an empty member, and what each must
 * refuse (a table that does not chain to the end, a size past the end, a missing end mark, a compressed Qt resource, a
 * file inside the directory, damage anywhere: list refuses or lists ranges inside the file, never crashes). Then real
 * files given on the command line, each to the plugin that recognises it. */
#include "ppc.h"

static unsigned char D[50000];

static void listed(const char *label, ptest_buf *a, size_t want_n)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    int rc = do_list(a->p, a->n, &l, err);
    CHECK(rc == VG_OK && l.order_ok && l.n == want_n);
    if (rc != VG_OK || l.n != want_n) fprintf(stderr, "  %s: %s, %zu members\n", label, rc == VG_OK ? "listed" : err, l.n);
    free_listing(&l);
}

/* a member's bytes are the container's bytes at its range */
static void at_range(ptest_buf *a, const char *path, const unsigned char *want, size_t n)
{
    listing l;
    char err[256];
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK);
    const lmember *m = find_member(&l, path);
    CHECK(m != NULL);
    if (!m) fprintf(stderr, "  no member %s\n", path);
    else {
        CHECK(m->kind == VG_FILE && m->where == VG_IN_CONTAINER && m->size == n);
        CHECK(n == 0 || (m->at <= a->n && n <= a->n - m->at && memcmp(a->p + m->at, want, n) == 0));
    }
    free_listing(&l);
}

static int refused(ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    listing l;
    memset(&l, 0, sizeof l);   /* (recognised: do_list is not called, nothing to free) */
    char err[256];
    int no = !P->recognise(&r) && do_list(a->p, a->n, &l, err) == VG_ERR;
    free_listing(&l);
    return no;
}

/* damage: every listing that still succeeds keeps its ranges inside the file */
static void damage(const char *label, ptest_buf *a, int rounds)
{
    int still = 0;
    for (int k = 0; k < rounds; ++k) {
        ptest_buf b = { 0 };
        wbytes(&b, a->p, a->n);
        if (k % 3 == 2) b.n = (size_t)(rnd() % b.n);
        else for (int j = 0; j < 4; ++j) b.p[rnd() % b.n] ^= (unsigned char)(1 + rnd() % 255);
        listing l;
        char err[256];
        if (do_list(b.p, b.n, &l, err) == VG_OK) {
            ++still;
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].size == 0 || (l.m[i].at <= b.n && l.m[i].size <= b.n - l.m[i].at));
        }
        free_listing(&l);
        free(b.p);
    }
    fprintf(stderr, "  %s: %d of %d damaged files still listed\n", label, still, rounds);
}

static void case_bof4(void)
{
    P = vg_plugin_find("BOF4DAT", 1);
    CHECK(P && !P->decode);
    ptest_buf a = { 0 };
    uint32_t sz[3] = { 1000, 0, 7000 }, at = 48;
    for (int i = 0; i < 3; ++i) { w32(&a, at); w32(&a, sz[i]); w32(&a, i == 2 ? 0x00800001u : 3u); w32(&a, 0x46000u); at += sz[i]; }
    wbytes(&a, D, 1000); wbytes(&a, D + 5, 7000);
    listed("bof4", &a, 3);
    at_range(&a, "000.00000003", D, 1000);
    at_range(&a, "001.00000003", D, 0);
    at_range(&a, "002.00800001", D + 5, 7000);
    damage("bof4", &a, 300);
    w8(&a, 0);                       /* (not ending where the last entry ends) */
    CHECK(refused(&a));
    a.n--;
    p32(a.p + 16, 47);               /* (an entry not right after the one before) */
    CHECK(refused(&a));
    p32(a.p + 16, 48 + 1000);
    listed("bof4 restored", &a, 3);
    /* (arc-recognise) the kinds: a type of 0 to 7 in the low byte, a number above it only for type 1 */
    p32(a.p + 8, 0x08u);             /* (a type past 7) */
    CHECK(refused(&a));
    p32(a.p + 8, 0x103u);            /* (type 3 with a number above it) */
    CHECK(refused(&a));
    p32(a.p + 8, 0x07u);
    p32(a.p + 40, 0x101u);           /* (type 1 with its decoded size above it: fine) */
    listed("bof4 kinds", &a, 3);
    free(a.p);
    /* a GTA San Andreas RenderWare model whose clump head reads as one entry: offset 16 (the clump's type), its size,
     * the library's version stamp as the kind */
    ptest_buf g = { 0 };
    w32(&g, 0x10); w32(&g, 1000); w32(&g, 0x1803FFFFu); w32(&g, 1);
    wbytes(&g, D, 1000);
    CHECK(refused(&g));
    p32(g.p + 8, 0);
    listed("bof4 one entry", &g, 1);
    free(g.p);
}

static void field(ptest_buf *b, const char *s) { unsigned char f[256] = { 0 }; memcpy(f, s, strlen(s)); wbytes(b, f, 256); }

static void case_gfx(void)
{
    P = vg_plugin_find("ELFGFX", 1);
    CHECK(P && !P->decode);
    ptest_buf a = { 0 };
    field(&a, "gfx/ui/a/one.png"); field(&a, ""); field(&a, "3000"); wbytes(&a, D, 3000); field(&a, "ui/a/one");
    field(&a, "gfx/ui/a/two.jpg"); field(&a, ""); field(&a, "0"); field(&a, "ui/a/two");
    field(&a, "gfx/ui/a/three.png"); field(&a, ""); field(&a, "77"); wbytes(&a, D + 9, 77); field(&a, "ui/a/three");
    field(&a, "< THIS IS THE END OF A GFX FILE >");
    listed("gfx records", &a, 6);   /* (3 files, their folders gfx, gfx/ui, gfx/ui/a) */
    at_range(&a, "gfx/ui/a/one.png", D, 3000);
    at_range(&a, "gfx/ui/a/two.jpg", D, 0);
    at_range(&a, "gfx/ui/a/three.png", D + 9, 77);
    damage("gfx records", &a, 200);
    a.n -= 256;                      /* (no end mark) */
    CHECK(refused(&a));
    free(a.p);
    /* comic.gfx's index: count, then strings and offsets (1-, 2- and 4-byte) */
    ptest_buf c = { 0 };
    const char *nm[3] = { "gfx/c/pic_00.JPG", "gfx/c/pic_01.jpg", "gfx/c/pic_02.jpg" };
    uint32_t off[3] = { 0, 200, 70000 };
    w8(&c, 2); w8(&c, 3);
    for (int i = 0; i < 3; ++i) {
        w8(&c, 6); w8(&c, (unsigned)strlen(nm[i])); wbytes(&c, nm[i], strlen(nm[i]));
        if (off[i] < 256) { w8(&c, 2); w8(&c, off[i]); }
        else if (i == 1) { w8(&c, 3); w16(&c, off[i]); }
        else { w8(&c, 4); w32(&c, off[i]); }
    }
    size_t base = c.n;
    for (uint32_t k = 0; k < 70000 + 500; ++k) w8(&c, D[k % sizeof D]);
    listed("gfx index", &c, 5);
    at_range(&c, nm[0], c.p + base, 200);
    at_range(&c, nm[1], c.p + base + 200, 69800);
    at_range(&c, nm[2], c.p + base + 70000, 500);
    damage("gfx index", &c, 200);
    /* (the last offset, 4 bytes before the data, made 200: the same as the one before, not after it) */
    c.p[base - 4] = 200; c.p[base - 3] = 0; c.p[base - 2] = 0; c.p[base - 1] = 0;
    CHECK(refused(&c));
    free(c.p);
}

static void be32w(ptest_buf *b, uint32_t v) { w8(b, v >> 24); w8(b, (v >> 16) & 255); w8(b, (v >> 8) & 255); w8(b, v & 255); }
static void be16w(ptest_buf *b, unsigned v) { w8(b, (v >> 8) & 255); w8(b, v & 255); }
static void rname(ptest_buf *b, const char *s) { be16w(b, (unsigned)strlen(s)); be32w(b, 0x1234); for (const char *q = s; *q; ++q) be16w(b, (unsigned char)*q); }
static void rnode_dir(ptest_buf *b, uint32_t name, uint32_t cnt, uint32_t first) { be32w(b, name); be16w(b, 2); be32w(b, cnt); be32w(b, first); be32w(b, 0); be32w(b, 0); }
static void rnode_file(ptest_buf *b, uint32_t name, unsigned flags, uint32_t data) { be32w(b, name); be16w(b, flags); be16w(b, 0); be16w(b, 1); be32w(b, data); be32w(b, 0); be32w(b, 0); }

static ptest_buf make_rcc(unsigned flags2)
{
    /* root { icons/ { a.png, b.svg }, x.txt } */
    ptest_buf data = { 0 }, names = { 0 }, tree = { 0 };
    be32w(&data, 900); wbytes(&data, D, 900);
    be32w(&data, 0);
    be32w(&data, 333); wbytes(&data, D + 50, 333);
    uint32_t n_icons = (uint32_t)names.n; rname(&names, "icons");
    uint32_t n_x = (uint32_t)names.n; rname(&names, "x.txt");
    uint32_t n_a = (uint32_t)names.n; rname(&names, "a.png");
    uint32_t n_b = (uint32_t)names.n; rname(&names, "b\xE9.svg");   /* (a Latin-1 name: UTF-8 in the path) */
    rnode_dir(&tree, 0, 2, 1);
    rnode_dir(&tree, n_icons, 2, 3);
    rnode_file(&tree, n_x, 0, 904 + 4);
    rnode_file(&tree, n_a, 0, 0);
    rnode_file(&tree, n_b, flags2, 904);
    ptest_buf a = { 0 };
    wbytes(&a, "qres", 4); be32w(&a, 3);
    uint32_t d0 = 24, n0 = d0 + (uint32_t)data.n, t0 = n0 + (uint32_t)names.n;
    be32w(&a, t0); be32w(&a, d0); be32w(&a, n0); be32w(&a, 0);
    wbytes(&a, data.p, data.n); wbytes(&a, names.p, names.n); wbytes(&a, tree.p, tree.n);
    free(data.p); free(names.p); free(tree.p);
    return a;
}

static void case_rcc(void)
{
    P = vg_plugin_find("QTRCC", 1);
    CHECK(P && !P->decode);
    ptest_buf a = make_rcc(0);
    listed("rcc", &a, 4);   /* (3 files and the folder "icons") */
    at_range(&a, "icons/a.png", D, 900);
    at_range(&a, "icons/b\xC3\xA9.svg", D, 0);
    at_range(&a, "x.txt", D + 50, 333);
    damage("rcc", &a, 300);
    free(a.p);
    ptest_buf z = make_rcc(1);   /* (a zlib-compressed resource) */
    CHECK(refused(&z));
    free(z.p);
}

static void case_fuze(void)
{
    P = vg_plugin_find("FUZE", 1);
    CHECK(P && !P->decode);
    ptest_buf a = { 0 };
    wbytes(&a, "FUZE", 4); w32(&a, 1); w32(&a, 600); wbytes(&a, D, 600); wbytes(&a, "RIFF", 4); wbytes(&a, D + 1, 3000);
    listed("fuze", &a, 2);
    at_range(&a, "data.lip", D, 600);
    at_range(&a, "data.xwm", a.p + 612, 3004);
    p32(a.p + 8, (uint32_t)a.n);     /* (lip data past the end) */
    CHECK(refused(&a));
    p32(a.p + 8, 600);
    p32(a.p + 4, 2);                 /* (another version) */
    CHECK(refused(&a));
    free(a.p);
}

static void case_pfpk(void)
{
    P = vg_plugin_find("PFPK", 1);
    CHECK(P && !P->decode);
    const char *nm[3] = { "audio/music/level.ogg", "data/empty.xml", "images/a.png" };
    uint32_t sz[3] = { 5000, 0, 1234 };
    size_t dir = 8;
    for (int i = 0; i < 3; ++i) dir += 9 + strlen(nm[i]);
    ptest_buf a = { 0 };
    wbytes(&a, "PFPK", 4); w32(&a, 3);
    uint32_t at = (uint32_t)dir;
    for (int i = 0; i < 3; ++i) { w8(&a, (unsigned)strlen(nm[i])); wbytes(&a, nm[i], strlen(nm[i])); w32(&a, at); w32(&a, sz[i]); at += sz[i]; }
    wbytes(&a, D, 5000); wbytes(&a, D + 3, 1234);
    listed("pfpk", &a, 7);
    at_range(&a, "audio/music/level.ogg", D, 5000);
    at_range(&a, "data/empty.xml", D, 0);
    at_range(&a, "images/a.png", D + 3, 1234);
    damage("pfpk", &a, 300);
    p32(a.p + 8 + 1 + strlen(nm[0]), 10);   /* (a file inside the directory) */
    CHECK(refused(&a));
    p32(a.p + 8 + 1 + strlen(nm[0]), (uint32_t)dir);
    p32(a.p + 8 + 1 + strlen(nm[0]) + 4, 5000 + 1234 + 1);   /* (arc-recmem: a file past the end) */
    CHECK(refused(&a));
    free(a.p);
}

static void case_ttdcat(void)
{
    P = vg_plugin_find("TTDCAT", 1);
    CHECK(P && !P->decode);
    ptest_buf a = { 0 };
    uint32_t sz[3] = { 400, 0, 2000 }, at = 24;
    for (int i = 0; i < 3; ++i) { w32(&a, at); w32(&a, sz[i]); at += 3 + sz[i]; }
    for (int i = 0; i < 3; ++i) { w8(&a, 2); w8(&a, '0' + i); w8(&a, 0); wbytes(&a, D + i, sz[i]); }
    listed("ttdcat", &a, 3);
    at_range(&a, "000.wav", D, 400);
    at_range(&a, "001.wav", D, 0);
    at_range(&a, "002.wav", D + 2, 2000);
    damage("ttdcat", &a, 300);
    w8(&a, 0);
    CHECK(refused(&a));
    free(a.p);
}

static void case_sdpa(void)
{
    P = vg_plugin_find("SDPA", 1);
    CHECK(P && !P->decode);
    ptest_buf a = { 0 };
    uint32_t sz[3] = { 3000, 0, 444 }, at = 8 + 36;
    wbytes(&a, "SDPA", 4); w32(&a, 3);
    for (int i = 0; i < 3; ++i) { w32(&a, at); w32(&a, sz[i]); w32(&a, 44); at += sz[i]; }
    wbytes(&a, D, 3000); wbytes(&a, D + 1, 444);
    listed("sdpa", &a, 3);
    at_range(&a, "000.wav", D, 3000);
    at_range(&a, "001.wav", D, 0);
    at_range(&a, "002.wav", D + 1, 444);
    damage("sdpa", &a, 300);
    a.n--;                           /* (the last sound past the end) */
    CHECK(refused(&a));
    a.n++;
    w8(&a, 0);                       /* (a byte after the last sound) */
    CHECK(refused(&a));
    a.n--;
    p32(a.p + 8 + 12, 8 + 36 + 2999);   /* (not right after the one before) */
    CHECK(refused(&a));
    free(a.p);
}

static int forgedb_recognised(const ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    return P->recognise(&r);
}

static void case_forgedb(void)
{
    P = vg_plugin_find("FORGEDB", 1);
    CHECK(P && !P->decode);
    ptest_buf a = { 0 };
    w16(&a, 3);
    w32(&a, 0x90F1A34Cu); w32(&a, 90); w32(&a, 0x2631BF24u); w32(&a, 0); w32(&a, 0x2631BF24u); w32(&a, 4000);
    wbytes(&a, D, 90); wbytes(&a, D + 7, 4000);
    /* (arc-recognise) an empty object (no 8-byte head of type and size) is listed but not recognised */
    CHECK(!forgedb_recognised(&a));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 3);
    free_listing(&l);
    at_range(&a, "0000_90F1A34C", D, 90);
    at_range(&a, "0001_2631BF24", D, 0);
    at_range(&a, "0002_2631BF24", D + 7, 4000);
    damage("forgedb", &a, 300);
    w8(&a, 1);                       /* (one byte more than the sizes say) */
    CHECK(refused(&a));
    free(a.p);
    /* every object 8 bytes or more: recognised; one of 7: not */
    for (uint32_t s2 = 8; s2 >= 7; --s2) {
        ptest_buf b = { 0 };
        w16(&b, 3);
        w32(&b, 0x90F1A34Cu); w32(&b, 90); w32(&b, 0x2631BF24u); w32(&b, s2); w32(&b, 0x2631BF24u); w32(&b, 4000);
        wbytes(&b, D, 90); wbytes(&b, D + 90, s2); wbytes(&b, D + 7, 4000);
        if (s2 == 8) listed("forgedb", &b, 3);
        else CHECK(!forgedb_recognised(&b));
        free(b.p);
    }
    /* a WinHelp |CTXOMAP: a count of 1 and one empty object */
    ptest_buf c = { 0 };
    w16(&c, 1); w32(&c, 1); w32(&c, 0);
    CHECK(!forgedb_recognised(&c));
    free(c.p);
}

int main(int argc, char **argv)
{
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)rnd();
    fprintf(stderr, "BOF4DAT\n"); case_bof4();
    fprintf(stderr, "ELFGFX\n"); case_gfx();
    fprintf(stderr, "QTRCC\n"); case_rcc();
    fprintf(stderr, "FUZE\n"); case_fuze();
    fprintf(stderr, "PFPK\n"); case_pfpk();
    fprintf(stderr, "TTDCAT\n"); case_ttdcat();
    fprintf(stderr, "SDPA\n"); case_sdpa();
    fprintf(stderr, "FORGEDB\n"); case_forgedb();
    static const char *const names[] = { "BOF4DAT", "ELFGFX", "QTRCC", "FUZE", "PFPK", "TTDCAT", "SDPA", "FORGEDB" };
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *d = ptest_slurp(argv[i], &n);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, d, n);
        P = NULL;
        for (int k = 0; k < 8 && !P; ++k) {
            const vg_plugin *q = vg_plugin_find(names[k], 1);
            if (q && q->recognise(&r)) P = q;
        }
        listing l;
        char err[256];
        if (!P) { CHECK(0); fprintf(stderr, "  %s: no plugin of these recognises it\n", argv[i]); free(d); continue; }
        CHECK(do_list(d, n, &l, err) == VG_OK && l.order_ok);
        uint64_t bytes = 0;
        for (size_t k = 0; k < l.n; ++k) { bytes += l.m[k].size; CHECK(l.m[k].size == 0 || (l.m[k].at <= n && l.m[k].size <= n - l.m[k].at)); }
        fprintf(stderr, "  %s: %s, %zu members, %llu of %zu bytes\n", argv[i], P->name, l.n, (unsigned long long)bytes, n);
        free_listing(&l);
        free(d);
    }
    return PTEST_DONE();
}
