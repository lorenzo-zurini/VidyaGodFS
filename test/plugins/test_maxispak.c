/* test_maxispak.c - the MAXISPAK plugin (src/plugins/maxispak.c): packs made here (LZHUF.C's streams through lzhuf.c,
 * a name with bytes after its NUL, an empty file, an entry with bytes after its stream: kept, the per-member fallback),
 * their members, hostile files and records (ppc.h), and what is not this format. Then real files given on the command
 * line. */
#include "lzhuf.h"
#include "ppc.h"

static unsigned char D[200000];

static void entry(ptest_buf *a, lzhuf *w, const char *name, const unsigned char *d, size_t n, size_t extra, int lie)
{
    unsigned char *s = malloc(2 * n + 64);
    size_t sl = lzhuf_encode(w, &lzhuf_okumura, d, n, s, 2 * n + 64);
    unsigned char nm[13];
    memset(nm, 0xE1, 13);
    memcpy(nm, name, strlen(name) + 1);
    w32(a, (uint32_t)(sl + extra + 4)); wbytes(a, nm, 13); w32(a, (uint32_t)n + (lie ? 1 : 0)); wbytes(a, s, sl);
    for (size_t i = 0; i < extra; ++i) w8(a, 0x5A);
    free(s);
}

int main(int argc, char **argv)
{
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(i % 5000 < 2000 ? (uint64_t)(unsigned char)"FORM SCDH CNAM "[i % 15] : rnd() % 30);
    P = vg_plugin_find("MAXISPAK", 1);
    CHECK(P && !P->nsides && P->decode);
    lzhuf *w = lzhuf_new();
    ptest_buf a = { 0 };
    entry(&a, w, "BARCELON.SC2", D, 110000, 0, 0);
    entry(&a, w, "EMPTY.SC2", D, 0, 0, 0);
    entry(&a, w, "WILL0D.PCX", D + 7, 9000, 3, 0);   /* (bytes after its stream: not made again, kept) */
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 3);
    ptest_buf c, rec;
    CHECK(round_trip("maxis", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "3 entries, 1 made again, 1 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "BARCELON.SC2", D, 110000);
    check_member(&l, &c, "WILL0D.PCX", D + 7, 9000);
    check_member(&l, &c, "EMPTY.SC2", D, 0);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("maxis", a.p, a.n, 60);
    fuzz_record("maxis", a.p, a.n, 150);
    /* not this format: a byte after the last entry, a control byte in a name, a name without its NUL */
    w8(&a, 0);
    rd = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&rd));
    a.n--;
    a.p[4 + 2] = 0x07;
    rd = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&rd));
    a.p[4 + 2] = 'R';
    memset(a.p + 4, 'A', 13);
    rd = ptest_reader(&m, a.p, a.n);
    CHECK(!P->recognise(&rd));
    free(a.p);
    /* an entry of no stream that states bytes: not this format */
    ptest_buf e = { 0 };
    w32(&e, 4); wbytes(&e, "NONE.SC2\0\0\0\0\0", 13); w32(&e, 5);
    rd = ptest_reader(&m, e.p, e.n);
    CHECK(!P->recognise(&rd));
    free(e.p);
    /* a decoded size the stream does not make: listed, refused by decode */
    ptest_buf b = { 0 };
    entry(&b, w, "A.SC2", D, 5000, 0, 1);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(P->recognise(&rd));
    ptest_buf c2, r2;
    CHECK(do_decode(b.p, b.n, &c2, &r2, err) == VG_ERR && strstr(err, "does not decode"));
    free(c2.p); free(r2.p); free(b.p);
    lzhuf_free(w);
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    return PTEST_DONE();
}
