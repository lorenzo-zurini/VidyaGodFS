/* test_rbf.c - the RBF plugin, version 1: a Homeworld .big made here the way Relic's tool made them (LZSS files
 * compressed in archive order with one window never cleared between them, stored files between, names XORed) decodes
 * to its files and is made again bit for bit with no LZSS byte in its record (a stored file's bytes pass through the
 * window too); a file compressed from a clean window
 * where the chain says otherwise, and one that is not Nelson's LZSS at all, are kept RAW (still decoded in the
 * content); names read back; overlapping files and damaged archives and records are refused or read without a crash.
 *
 * Extra arguments are real Homeworld .big files to round-trip too (read only).
 */
#include "psimple.h"

#include "segs.h"

static const vg_plugin *P;

/* found by the Python port of Nelson's lzss.c that made Homeworld's files again (seeded search over a 4-letter
 * alphabet): a stream whose last match depends on the window it starts with */
static const char NL_X[] = "cbbbbbbaadcbbbbcbaadacccdaaddbcbbcabcacdaacbcdacaddabababbbaccaaabcadbdacabacaddcaaadbbbbddbadd";
static const char NL_PREV[] = "adaccdbcdcdacbcbdacabacdbabbdddaaaccaacaadbacaccbaacadbdabcdccbacdbdbcdcddcabcbbddacbbccdccbcaabacdaddcabbdccbbcadcbdaadaddbdcadddccccddcadddcbcbddbaccbcbdaaacdccddddcacdaabadcdbbddddcabcccacbaccdbcbbdbaacadaacacdaaabbdcbbdabbaaaabdddaacbbccbacaacbddaabdadabbbabbcadcdcdabdbdcddababbcdbacdcacdcdaadcbdbdccbdacacbbbabcbddbbccbddbcdbbdbcdcbdbbaacdabcadabbcbaaccbacabcbdccddbcbaccdadbdcabcacbadabdbcbdacbbdcdcaacaabaacbcaddbcacddcdabdbdbacbbbcbabccdabcbbddbbadbccbbbcadbbddbacacdbaaccbacdabcddccbaaaddaccadddbcacaccbabaadbccbbaccdbccbcbccbaaadabdddbcabbbbddaaddbbcaadbcaad";
static const unsigned char NL_WITH_WINDOW[76] = {
    0xB1, 0xD8, 0x80, 0x04, 0x76, 0x1B, 0x0D, 0x90, 0x00, 0x26, 0x00, 0x10, 0x00, 0x40, 0xD8, 0x6C, 0x60, 0x16, 0x00, 0x0A,
    0x00, 0x02, 0x42, 0xC8, 0x00, 0xF1, 0x00, 0x78, 0x58, 0x40, 0x42, 0x20, 0x18, 0x20, 0x0F, 0x80, 0x06, 0x04, 0x04, 0xA0,
    0x01, 0xC0, 0x01, 0x18, 0x00, 0xD0, 0x80, 0x0C, 0x20, 0x16, 0x00, 0x14, 0x80, 0x08, 0xC8, 0x03, 0xA0, 0x02, 0xE2, 0x01,
    0xD8, 0x80, 0x6C, 0x40, 0x7C, 0x40, 0x1D, 0x00, 0x06, 0x88, 0x07, 0x04, 0x03, 0x62, 0x00, 0x00,
};
static const unsigned char NL_ZERO_WINDOW[76] = {
    0xB1, 0xD8, 0x80, 0x04, 0x76, 0x1B, 0x0D, 0x90, 0x00, 0x26, 0x00, 0x10, 0x00, 0x40, 0xD8, 0x6C, 0x60, 0x16, 0x00, 0x0A,
    0x00, 0x02, 0x42, 0xC8, 0x00, 0xF1, 0x00, 0x78, 0x58, 0x40, 0x42, 0x20, 0x18, 0x20, 0x0F, 0x80, 0x06, 0x04, 0x04, 0xA0,
    0x01, 0xC0, 0x01, 0x18, 0x00, 0xD0, 0x80, 0x0C, 0x20, 0x16, 0x00, 0x14, 0x80, 0x08, 0xC8, 0x03, 0xA0, 0x02, 0xE2, 0x01,
    0xD8, 0x80, 0x6C, 0x40, 0x7C, 0x40, 0x1D, 0x00, 0x06, 0x88, 0x07, 0x04, 0x06, 0x22, 0x00, 0x00,
};

typedef struct rf { const char *name; const unsigned char *d; size_t n; int comp; int clean; int literal_only; const unsigned char *stream; size_t sn; } rf;

/* a literal-only Nelson stream: valid, but not what the encoder makes of compressible bytes */
static size_t literals(const unsigned char *d, size_t n, unsigned char *out)
{
    size_t o = 0;
    unsigned acc = 0, mask = 0x80;
#define BIT(v) do { if (v) acc |= mask; mask >>= 1; if (!mask) { out[o++] = (unsigned char)acc; acc = 0; mask = 0x80; } } while (0)
    for (size_t i = 0; i < n; ++i) { BIT(1); for (int k = 7; k >= 0; --k) BIT((d[i] >> k) & 1); }
    BIT(0);
    for (int k = 0; k < 12; ++k) BIT(0);
#undef BIT
    if (mask != 0x80) out[o++] = (unsigned char)acc;
    return o;
}

static void make(ptest_buf *b, const rf *f, size_t nf, int overlap)
{
    unsigned char win[4096];
    memset(win, 0, sizeof win);
    ptest_buf data;
    memset(&data, 0, sizeof data);
    uint32_t off[16], sn[16];
    size_t head = 15 + 32 * nf;
    for (size_t i = 0; i < nf; ++i) {
        size_t L = strlen(f[i].name);
        off[i] = (uint32_t)(head + data.n);
        unsigned mask = 0xD5;
        for (size_t k = 0; k <= L; ++k) { unsigned c = (unsigned char)f[i].name[k]; b_u8(&data, c ^ mask); mask = c; }
        if (!f[i].comp) {
            /* the tool compressed it too, and its bytes went through the window */
            b_put(&data, f[i].d, f[i].n);
            sn[i] = (uint32_t)f[i].n;
            for (size_t j = 0; j < f[i].n; ++j) win[(1 + j) & 4095] = f[i].d[j];
            continue;
        }
        size_t cap = f[i].n * 2 + 64;
        unsigned char *out = malloc(cap), zero[4096];
        memset(zero, 0, sizeof zero);
        size_t m = f[i].stream ? f[i].sn : f[i].literal_only ? literals(f[i].d, f[i].n, out) : vgsc_nlzss_encode(f[i].d, f[i].n, f[i].clean ? zero : win, out, cap);
        if (f[i].stream) memcpy(out, f[i].stream, f[i].sn);
        b_put(&data, out, m);
        sn[i] = (uint32_t)m;
        free(out);
        for (size_t j = 0; j < f[i].n; ++j) win[(1 + j) & 4095] = f[i].d[j];
    }
    if (overlap) off[nf - 1] = off[nf - 2] + 3;
    memset(b, 0, sizeof *b);
    b_put(b, "RBF1.23", 7);
    b_u32(b, (uint32_t)nf);
    b_u32(b, 1);
    for (size_t i = 0; i < nf; ++i) {
        b_u32(b, 0x11111111); b_u32(b, 0x22222222);
        b_u32(b, (uint32_t)strlen(f[i].name)); b_u32(b, sn[i]); b_u32(b, (uint32_t)f[i].n); b_u32(b, off[i]); b_u32(b, 0x38DBEA05);
        b_u8(b, (unsigned)f[i].comp); b_u8(b, 0xC9); b_u8(b, 0xCA); b_u8(b, 0xCB);
    }
    b_put(b, data.p, data.n);
    free(data.p);
}

static void case_rbf(void)
{
    unsigned char *t = ps_bytes(40000, 0), *r = ps_bytes(9000, 1);
    /* text with a tail that repeats bytes far back (the window decides the last match) */
    unsigned char *u = malloc(3000);
    memcpy(u, t, 3000);
    memset(u + 2990, 0, 10);
    rf f[] = {
        { "R1\\Ship.shp", t, 20000, 1, 0, 0, NULL, 0 },
        { "R1\\Small.shp", u, 3000, 1, 0, 0, NULL, 0 },
        { "Feman\\Raw.fib", r, 9000, 0, 0, 0, NULL, 0 },
        { "R2\\Other.shp", t + 1000, 7000, 1, 0, 0, NULL, 0 },
        { "Clean.txt", u, 3000, 1, 1, 0, NULL, 0 },
        { "Literal.txt", t + 7, 2000, 1, 0, 1, NULL, 0 },
        { "Last.txt", u + 10, 2990, 1, 0, 0, NULL, 0 },
    };
    ptest_buf b, c, rec;
    make(&b, f, 7, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_round_trip(P, "rbf", b.p, b.n, &c, &rec, 80));
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    CHECK(ps_member_is(&L, "R1/Ship.shp", c.p, t, 20000));
    CHECK(ps_member_is(&L, "R1/Small.shp", c.p, u, 3000));
    CHECK(ps_member_is(&L, "Feman/Raw.fib", c.p, r, 9000));
    CHECK(ps_member_is(&L, "R2/Other.shp", c.p, t + 1000, 7000));
    CHECK(ps_member_is(&L, "Clean.txt", c.p, u, 3000));
    CHECK(ps_member_is(&L, "Literal.txt", c.p, t + 7, 2000));
    CHECK(ps_member_is(&L, "Last.txt", c.p, u + 10, 2990));
    ps_free_listing(&L);
    /* the record: the head, the table and the names, then the literal stream kept RAW, and maybe the clean one */
    fprintf(stderr, "  RBF: %zu bytes, content %zu, record %zu\n", b.n, c.n, rec.n);
    CHECK(rec.n < 15 + 32 * 7 + 100 + 2300 + 1500 + 200);
    ps_hostile_record(P, &c, &rec, b.n, rec.n, 300);
    ps_hostile_container(P, b.p, b.n, 15 + 32 * 7, 120);
    free(c.p);
    free(rec.p);
    free(b.p);
    /* a chain of files whose windows matter: every one made again from the window before it */
    rf g[] = { { "a", u, 3000, 1, 0, 0, NULL, 0 }, { "b", u + 1, 2999, 1, 0, 0, NULL, 0 }, { "s", r, 4096, 0, 0, 0, NULL, 0 }, { "c", u + 2, 2998, 1, 0, 0, NULL, 0 }, { "d", u + 3, 2997, 1, 0, 0, NULL, 0 } };
    make(&b, g, 5, 0);
    CHECK(ps_round_trip(P, "rbf chain", b.p, b.n, &c, &rec, 30));
    CHECK(rec.n < 15 + 32 * 5 + 10 + 200);   /* no LZSS stream kept */
    free(c.p);
    free(rec.p);
    free(b.p);
    make(&b, f, 7, 1);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    b.p[3] = '2';
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(b.p);
    free(t);
    free(r);
    free(u);
}

/* a stream whose last match depends on its window: the encoder against the reference, then in an archive after a
 * stored file whose bytes are that window */
static void case_window(void)
{
    const unsigned char *x = (const unsigned char *)NL_X, *pv = (const unsigned char *)NL_PREV;
    size_t xn = strlen(NL_X), pn = strlen(NL_PREV);
    unsigned char win[4096], out[512];
    memset(win, 0, sizeof win);
    for (size_t j = 0; j < pn; ++j) win[(1 + j) & 4095] = pv[j];
    CHECK(vgsc_nlzss_encode(x, xn, win, out, sizeof out) == sizeof NL_WITH_WINDOW && memcmp(out, NL_WITH_WINDOW, sizeof NL_WITH_WINDOW) == 0);
    CHECK(vgsc_nlzss_encode(x, xn, NULL, out, sizeof out) == sizeof NL_ZERO_WINDOW && memcmp(out, NL_ZERO_WINDOW, sizeof NL_ZERO_WINDOW) == 0);
    CHECK(memcmp(NL_WITH_WINDOW, NL_ZERO_WINDOW, sizeof NL_ZERO_WINDOW) != 0);
    for (int stored = 0; stored < 2; ++stored) {
        rf f[] = { { "prev.txt", pv, pn, !stored, 0, 0, NULL, 0 }, { "x.txt", x, xn, 1, 0, 0, NL_WITH_WINDOW, sizeof NL_WITH_WINDOW } };
        ptest_buf b, c, rec;
        make(&b, f, 2, 0);
        CHECK(ps_round_trip(P, stored ? "window after a stored file" : "window after an LZSS file", b.p, b.n, &c, &rec, 20));
        CHECK(c.n == pn + xn && memcmp(c.p + pn, x, xn) == 0);
        CHECK(rec.n < 15 + 64 + 20 + 40 + 56);   /* neither stream kept */
        free(c.p);
        free(rec.p);
        free(b.p);
    }
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 20));
    fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", path, n, c.n, r.n);
    free(c.p);
    free(r.p);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RBF", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "a Homeworld .big\n");
    case_rbf();
    fprintf(stderr, "LZSS windows\n");
    case_window();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
