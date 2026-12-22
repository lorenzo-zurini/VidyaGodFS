/* test_xrdb.c - the XRDB plugin (src/plugins/xrdb.c): the X-Ray engine's .db archives. Synthetic archives: Call of
 * Pripyat's layout (a header chunk, the data, an LZHUF file list) with stored files, LZO1X files (made by ppc.h's greedy
 * LZO1X: the LZ model or the ops make them again), two files sharing one range, a file of no bytes and folders; Shadow
 * of Chernobyl's (no header, the list masked by the worldwide key, and by the russian one); damaged archives and
 * records; an LZO1X file that does not decode to its size; then real archives given on the command line. */
#include "lzhuf.h"
#include "lzo999.h"

#include "ppc.h"

static unsigned char *TEXT;
static const size_t TEXT_N = 120000;

static void make_sources(void)
{
    static const char *words[] = { "[logic]\r\n", "active = ", "walker@", "sr_idle", "\r\n", "on_info = {+", "}\r\n", "1 " };
    TEXT = malloc(TEXT_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
}

/* X-Ray's trivial encryptor, forward (the plugin has only its inverse) */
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

enum { C_STORED = 0, C_LZO = 1, C_SHARE = 2, C_BADLZO = 3, C_L9 = 4, C_L9X = 5 };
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
        else if (f[i].coding == C_L9 || f[i].coding == C_L9X) {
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

static void case_cop(void)
{
    xf f[] = {
        { "scripts\\xr_logic.script", TEXT, 40000, C_LZO },
        { "scripts\\copy.script", TEXT, 40000, C_SHARE },
        { "config\\system.ltx", TEXT + 500, 3000, C_STORED },
        { "config\\empty.ltx", TEXT, 0, C_STORED },
        { "textures\\big.dds", TEXT + 7, 70000, C_LZO },
        { "sounds\\a.ogg", TEXT + 100, 900, C_STORED },
    };
    const int nf = 6;
    ptest_buf a = make_db(f, nf, 1, 0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(find_member(&l, "scripts") && find_member(&l, "scripts")->kind == VG_DIR);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("cop", a.p, a.n, &c, &rec, 80, stats));
    if (!strstr(stats, "2 stored, 2 LZO1X by the model")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    for (int i = 0; i < nf; ++i) {
        char path[64];
        strcpy(path, f[i].name);
        for (char *q = path; *q; ++q) if (*q == '\\') *q = '/';
        check_member(&l, &c, path, f[i].d, f[i].n);
    }
    CHECK(c.n == 40000 + 3000 + 70000 + 900);
    fprintf(stderr, "  cop: %zu bytes, content %zu, record %zu\n", a.n, c.n, rec.n);
    CHECK(rec.n < a.n / 4);   /* the chunk heads, the header, the list, the model's bodies */
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("cop", a.p, a.n, 150);
    fuzz_record("cop", a.p, a.n, 300);
    free(a.p);
}

/* version 2 over an archive of lzo1x_999-shaped streams: the same content, a far smaller record */
static void case_v2(void)
{
    xf f[] = {
        { "scripts\\a.script", TEXT, 30000, C_L9 },
        { "scripts\\b.script", TEXT + 400, 20000, C_L9X },
        { "config\\c.ltx", TEXT + 99, 3000, C_STORED },
        { "config\\d.ltx", TEXT + 7, 9000, C_LZO },
    };
    ptest_buf a = make_db(f, 4, 1, 0);
    const vg_plugin *P2 = vg_plugin_find("XRDB", 2);
    CHECK(P2 != NULL);
    if (!P2) { free(a.p); return; }
    later_version("xrdb v2", P2, a.p, a.n, "2 LZO1X by lzo999", 3.0);
    free(a.p);
}

static void case_soc(void)
{
    xf f[] = {
        { "config\\text\\rus\\a.xml", TEXT + 11, 5000, C_STORED },
        { "sounds\\b.ogg", TEXT + 2000, 7000, C_STORED },
        { "sounds\\b_l.ogg", TEXT, 7000, C_SHARE },
    };
    for (int key = 1; key <= 2; ++key) {
        ptest_buf a = make_db(f, 3, 0, key);
        listing l;
        char err[256];
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 7);   /* config, config/text, config/text/rus, sounds and 3 files */
        ptest_buf c, rec;
        char stats[256] = "";
        CHECK(round_trip(key == 1 ? "soc ww" : "soc ru", a.p, a.n, &c, &rec, 40, stats));
        CHECK(strstr(stats, "2 stored, 0 LZO1X") != NULL);
        check_member(&l, &c, "sounds/b_l.ogg", TEXT + 2000, 7000);
        check_member(&l, &c, "config/text/rus/a.xml", TEXT + 11, 5000);
        CHECK(c.n == 12000);
        free_listing(&l);
        free(c.p); free(rec.p);
        /* another key: the list does not read */
        if (key == 1) {
            a.p[a.n - 10] ^= 0x55;
            CHECK(do_list(a.p, a.n, &l, err) == VG_ERR);
            free_listing(&l);
        }
        free(a.p);
    }
}

static void case_refusals(void)
{
    char err[256];
    listing l;
    /* an LZO1X file that does not make its stated size: refused */
    xf g[] = { { "a.script", TEXT, 3000, C_BADLZO } };
    ptest_buf x = make_db(g, 1, 1, 0);
    ptest_buf c, r;
    CHECK(do_decode(x.p, x.n, &c, &r, err) == VG_ERR && strstr(err, "not an LZO1X stream"));
    free(c.p); free(r.p);
    free(x.p);
    /* two files overlapping */
    xf h[] = { { "a", TEXT, 300, C_STORED }, { "b", TEXT + 300, 300, C_STORED } };
    x = make_db(h, 2, 0, 0);
    CHECK(do_list(x.p, x.n, &l, err) == VG_OK && l.n == 2);
    free_listing(&l);
    free(x.p);
    /* chunks that do not add up: not recognised */
    x = make_db(h, 2, 1, 0);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n - 1);
    CHECK(!P->recognise(&rr));
    rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    x.p[0] = 0x9B;   /* a first chunk neither the header nor the data */
    CHECK(!P->recognise(&rr));
    free(x.p);
    /* (arc-recognise) an X-Ray level file: chunks that add up, a chunk 0 and a chunk 1, but chunk 1 no file list (plain or
     * LZHUF): not recognised (the chunk walk alone took build.lights, level.hom) */
    for (int comp = 0; comp < 2; ++comp) {
        ptest_buf y = { 0 };
        w32(&y, 0); w32(&y, 24); wbytes(&y, TEXT, 24);
        w32(&y, comp ? 0x80000001u : 1u); w32(&y, 40); w32(&y, 400); wbytes(&y, TEXT + 100, 36);
        vg_reader ry = ptest_reader(&m, y.p, y.n);
        CHECK(!P->recognise(&ry));
        CHECK(do_list(y.p, y.n, &l, err) == VG_ERR);
        free_listing(&l);
        free(y.p);
    }
    /* and an archive whose LZHUF file list claims another decoded size: the chunks add up, the list does not read */
    x = make_db(h, 2, 0, 0);
    rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    const size_t dn_at = 8 + (size_t)x.p[4] + ((size_t)x.p[5] << 8) + ((size_t)x.p[6] << 16) + 8;
    x.p[dn_at] ^= 0x01;
    CHECK(!P->recognise(&rr));
    free(x.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("XRDB", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    if (getenv("XRDB_VERSION")) P = vg_plugin_find("XRDB", (uint32_t)atoi(getenv("XRDB_VERSION")));
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); free(TEXT); return PTEST_DONE(); }
    fprintf(stderr, "X-Ray archives\n");
    case_cop();
    case_v2();
    case_soc();
    case_refusals();
    free(TEXT);
    return PTEST_DONE();
}
