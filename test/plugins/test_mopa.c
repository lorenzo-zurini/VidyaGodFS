/* test_mopa.c - the MOPA plugin (src/plugins/mopa.c): Medal of Honor Pacific Assault's .rez archives. Synthetic
 * archives: stored files, LZSS files (made by lzsst.c's lzsst_ok_rel, whose decisions are pinned by known answers
 * below), run-length files (made here by hand: a run of 2, a run of 129 and more, a literal block of 127 taking the first
 * byte of a run as the packer does), an LZSS file whose last items depend on what the file before it left in the ring
 * (kept with those bytes), one whose last items depend on bytes no file left there (kept with its last bytes), streams
 * no packer rule makes (kept whole), an empty file, two files sharing their bytes; damaged archives and records; then
 * real archives given on the command line. */
#include "lzsst.h"
#include "sha256.h"

#include "ppc.h"

static unsigned char *TEXT, *RAND;
static const size_t TEXT_N = 150000, RAND_N = 30000;

static void make_sources(void)
{
    static const char *words[] = { "self ", "waitthread ", "anim/SayManager.scr::Init ", "end\r\n", "\r\n// ", "local.", "weapon ", "1 " };
    TEXT = malloc(TEXT_N);
    RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

static ptest_buf lz(const unsigned char *d, size_t n, const unsigned char *tail)
{
    ptest_buf o = { 0 };
    lzsst *w = lzsst_new();
    o.cap = n + n / 8 + 64;
    o.p = malloc(o.cap);
    o.n = lzsst_ok_rel(w, d, n, tail, o.p, o.cap);
    lzsst_free(w);
    return o;
}

enum { C_STORED = 0, C_LZ = 1, C_RLE = 2, C_SHARE = 9 };
typedef struct rfile { const char *name; const unsigned char *d; size_t n; int coding; const unsigned char *stream; size_t sn; } rfile;

static ptest_buf make_rez(const rfile *f, int nf)
{
    ptest_buf names = { 0 }, data = { 0 }, a = { 0 };
    uint32_t off[32], cs[32], nat[32];
    size_t dir = 32 + 16 * (size_t)nf;
    for (int i = 0; i < nf; ++i) { nat[i] = (uint32_t)(dir - 24 + names.n); wbytes(&names, f[i].name, strlen(f[i].name) + 1); }
    const size_t data_at = dir + names.n;
    for (int i = 0; i < nf; ++i) {
        if (f[i].coding == C_SHARE) { off[i] = off[i - 1]; cs[i] = cs[i - 1]; continue; }
        off[i] = (uint32_t)(data_at + data.n);
        if (f[i].stream) wbytes(&data, f[i].stream, f[i].sn);
        else if (f[i].coding == C_STORED) wbytes(&data, f[i].d, f[i].n);
        else { ptest_buf s = lz(f[i].d, f[i].n, NULL); wbytes(&data, s.p, s.n); free(s.p); }
        cs[i] = (uint32_t)(data_at + data.n - off[i]);
    }
    wbytes(&a, "MOPA", 4); w32(&a, 1); w32(&a, (uint32_t)(data_at - 24)); wbytes(&a, "LZSSRLE NONE", 12); w32(&a, 1); w32(&a, (uint32_t)nf);
    for (int i = 0; i < nf; ++i) {
        int c = f[i].coding == C_SHARE ? f[i - 1].coding : f[i].coding;
        w32(&a, off[i]); w32(&a, (uint32_t)f[i].n); w32(&a, nat[i] | (uint32_t)c << 29); w32(&a, cs[i]);
    }
    wbytes(&a, names.p, names.n);
    wbytes(&a, data.p, data.n);
    free(names.p);
    free(data.p);
    return a;
}

/* ---- known answers: the encoders' exact decisions --------------------------------------------------------------- */

static void sha_hex(const unsigned char *p, size_t n, char out[65])
{
    unsigned char h[32];
    vg_sha256_of(p, n, h);
    for (int i = 0; i < 32; ++i) sprintf(out + 2 * i, "%02x", h[i]);
}

static void case_known_answers(void)
{
    /* a text whose matches tie (equal lengths at several places) and run to 18, and bytes compared past the end */
    unsigned char d[6000];
    uint64_t s = 12345;
    for (size_t i = 0; i < sizeof d; ++i) { s = s * 6364136223846793005ull + 1442695040888963407ull; d[i] = (unsigned char)("abcab  \r\nxyz"[(s >> 33) % 12]); }
    ptest_buf o = lz(d, sizeof d, NULL);
    char h[65];
    sha_hex(o.p, o.n, h);
    if (strcmp(h, "272d3cb8f041808036f396c60fcc5b70e78e7d8a564d783db495e02adf7195c1") || o.n != 3828) { CHECK(0); fprintf(stderr, "  lzsst_ok_rel: %zu bytes, sha256 %s\n", o.n, h); }
    unsigned char back[6000];
    CHECK(lzsst_ok_rel_decode(o.p, o.n, back, sizeof back) == o.n && memcmp(back, d, sizeof d) == 0);
    free(o.p);
    /* with bytes past the end that the tree compares: another stream (the first length where they differ) */
    unsigned char tail[LZSST_OK_TAIL];
    memcpy(tail, d + 3, sizeof tail);
    size_t tn = 0;
    ptest_buf t2 = { 0 };
    for (size_t n = 100; n < 3000 && !tn; n += 7) {
        ptest_buf t1 = lz(d, n, NULL);
        t2 = lz(d, n, tail);
        if (t1.n != t2.n || memcmp(t1.p, t2.p, t1.n)) tn = n; else { free(t2.p); t2.p = NULL; }
        free(t1.p);
    }
    CHECK(tn != 0);
    sha_hex(t2.p, t2.n, h);
    if (strcmp(h, "f7d3834424f71051c1ae98e3c3be9b3b67ac290dc6f12e7cb1b48f485b5bb2c2") || tn != 625 || t2.n != 539) { CHECK(0); fprintf(stderr, "  lzsst_ok_rel with a tail: %zu: %zu bytes, sha256 %s\n", tn, t2.n, h); }
    free(t2.p);
    /* a hand-made stream decodes as the format says: flag 0x03 (two literals, then matches), a match 2 back of 3 bytes */
    const unsigned char st[] = { 0x03, 'a', 'b', 0xFE, 0x0F, 0x00, 0x2F };   /* "ab" + 3 from 2 back + 5 from 4096-0xF00 back? */
    unsigned char out[16];
    CHECK(lzsst_ok_rel_decode(st, 5, out, 5) == 5 && memcmp(out, "ababa", 5) == 0);
    CHECK(lzsst_ok_rel_decode(st, 7, out, 10) == SIZE_MAX);   /* a match reaching before the start */
}

/* the packer's run-length stream of a hand-made file: its bytes are known */
static void case_rle_known(void)
{
    ptest_buf d = { 0 }, want = { 0 };
    wbytes(&d, "AB", 2);                 /* literals A B, then a run of 2 C */
    w8(&d, 'C'); w8(&d, 'C');
    for (int i = 0; i < 131; ++i) w8(&d, 'Z');   /* a run of 129 and a run of 2 */
    for (int i = 0; i < 127; ++i) w8(&d, (unsigned)(i * 7 + 1) & 0x7F);   /* 127 literals (no two alike in a row) */
    w8(&d, 'Q'); w8(&d, 'Q'); w8(&d, 'Q');   /* the first Q joins the block of 127 (128), then a run of 2 */
    w8(&d, 'E');
    w8(&want, 1); wbytes(&want, "AB", 2);
    w8(&want, 255); w8(&want, 'C');
    w8(&want, 128); w8(&want, 'Z');
    w8(&want, 255); w8(&want, 'Z');
    w8(&want, 127); wbytes(&want, d.p + 135, 127); w8(&want, 'Q');
    w8(&want, 255); w8(&want, 'Q');
    w8(&want, 0); w8(&want, 'E');
    rfile f[] = { { "data/materialeditor.dat", d.p, d.n, C_RLE, want.p, want.n } };
    ptest_buf a = make_rez(f, 1), c, r;
    char stats[256] = "";
    CHECK(round_trip("rle", a.p, a.n, &c, &r, 20, stats));
    if (!strstr(stats, "1 run-length, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    CHECK(c.n == d.n && memcmp(c.p, d.p, d.n) == 0);
    free(a.p); free(c.p); free(r.p); free(d.p); free(want.p);
}

static void case_rez(void)
{
    /* the file before "tail.scr" leaves bytes past its end that change its last items */
    const unsigned char *A = TEXT;
    const size_t An = 5000;
    size_t Bn = 0;
    const unsigned char *B = NULL;
    unsigned char tail[LZSST_OK_TAIL];
    ptest_buf bs = { 0 };
    unsigned char ring[LZSST_N];   /* the packer's ring after A (byte k at place N - 18 + k; A covers every place) */
    for (size_t k = 0; k < An; ++k) ring[(LZSST_N - LZSST_OK_F + k) & (LZSST_N - 1)] = A[k];
    for (size_t off = 100; off < 60000 && !B; off += 37)
        for (size_t n = 40; n < 400 && !B; n += 13) {
            for (unsigned j = 0; j < LZSST_OK_TAIL; ++j) tail[j] = ring[(LZSST_N - LZSST_OK_F + n + j) & (LZSST_N - 1)];
            ptest_buf z = lz(TEXT + off, n, NULL), t = lz(TEXT + off, n, tail);
            if (z.n != t.n || memcmp(z.p, t.p, z.n)) { B = TEXT + off; Bn = n; bs = t; free(z.p); } else { free(z.p); free(t.p); }
        }
    CHECK(B != NULL);
    /* a stream made with bytes past its end that no file left: kept with its last bytes */
    unsigned char other[LZSST_OK_TAIL];
    memset(other, ' ', sizeof other);
    const unsigned char *C = NULL;
    size_t Cn = 0;
    ptest_buf cs = { 0 };
    for (size_t off = 70000; off < 140000 && !C; off += 41)
        for (size_t n = 40; n < 400 && !C; n += 11) {
            unsigned char zt[LZSST_OK_TAIL] = { 0 };
            ptest_buf z = lz(TEXT + off, n, zt), t = lz(TEXT + off, n, other);
            if (z.n != t.n || memcmp(z.p, t.p, z.n)) { C = TEXT + off; Cn = n; cs = t; free(z.p); } else { free(z.p); free(t.p); }
        }
    CHECK(C != NULL);
    /* a stream of literals only: decodes, but no packer rule makes it */
    ptest_buf lit = { 0 };
    for (size_t i = 0; i < 4000; i += 8) { w8(&lit, 0xFF); wbytes(&lit, TEXT + 9000 + i, 8); }
    /* a run-length stream as another coder would cut it (a literal block of 3 equal bytes) */
    const unsigned char odd_rle[] = { 2, 'x', 'x', 'x', 0x80, 'y' };
    const unsigned char odd_dec[] = { 'x', 'x', 'x', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y',
                                      'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y',
                                      'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y',
                                      'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y',
                                      'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y',
                                      'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y', 'y' };
    CHECK(sizeof odd_dec == 3 + 129);
    rfile f[] = {
        { "anim/aim.scr", TEXT, 20000, C_LZ, NULL, 0 },
        { "anim/crate_walk.scr", TEXT + 300, 47, C_STORED, NULL, 0 },
        { "global/a.scr", A, An, C_STORED, NULL, 0 },
        { "global/tail.scr", B, Bn, C_LZ, bs.p, bs.n },
        { "global/odd.scr", C, Cn, C_LZ, cs.p, cs.n },
        { "global/literal.scr", TEXT + 9000, 4000, C_LZ, lit.p, lit.n },
        { "maps/odd.til", odd_dec, sizeof odd_dec, C_RLE, odd_rle, sizeof odd_rle },
        { "maps/empty.til", TEXT, 0, C_STORED, NULL, 0 },
        { "maps/noise.til", RAND, RAND_N, C_LZ, NULL, 0 },
        { "maps/copy.til", RAND, RAND_N, C_SHARE, NULL, 0 },
        { "textures/big.dds", TEXT, TEXT_N, C_LZ, NULL, 0 },
    };
    int nf = 11;
    ptest_buf a = make_rez(f, nf);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("rez", a.p, a.n, &c, &rec, 80, stats));
    if (!strstr(stats, "2 stored, 5 LZSS made again (1 with their past-the-end bytes, 1 with their last bytes kept), 0 run-length, 2 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    for (int i = 0; i < nf; ++i) check_member(&l, &c, f[i].name, f[i].d, f[i].n);
    CHECK(rec.n < a.n / 20 + lit.n + 400);   /* the directory, the literal stream, little else */
    free_listing(&l);
    free(c.p); free(rec.p);
    /* the same past-the-end bytes left by an LZSS file before it, not a stored one: the ring after a decoded file */
    {
        rfile g[] = { { "global/a.scr", A, An, C_LZ, NULL, 0 }, { "global/tail.scr", B, Bn, C_LZ, bs.p, bs.n } };
        ptest_buf x = make_rez(g, 2), c2, r2;
        char st[256] = "";
        CHECK(round_trip("rez after lz", x.p, x.n, &c2, &r2, 80, st));
        if (!strstr(st, "0 stored, 2 LZSS made again (1 with their past-the-end bytes, 0 with their last bytes kept)")) { CHECK(0); fprintf(stderr, "  %s\n", st); }
        free(c2.p); free(r2.p); free(x.p);
    }
    fuzz_archive("rez", a.p, a.n, 150);
    fuzz_record("rez", a.p, a.n, 300);
    /* an LZSS file that decodes to fewer bytes than it states: refused */
    {
        rfile g[] = { { "x.scr", TEXT, 3000, C_LZ, NULL, 0 } };
        ptest_buf x = make_rez(g, 1);
        p32(x.p + 32 + 4, 3001);
        ptest_buf c2, r2;
        CHECK(do_decode(x.p, x.n, &c2, &r2, err) == VG_ERR && strstr(err, "does not decode"));
        free(c2.p); free(r2.p);
        /* two files overlapping, a file past the end, a coding of 3, a stored file of two sizes */
        free(x.p);
        rfile h[] = { { "a", TEXT, 300, C_STORED, NULL, 0 }, { "b", TEXT, 300, C_STORED, NULL, 0 } };
        x = make_rez(h, 2);
        p32(x.p + 48, g32(x.p + 32) + 10);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "overlaps"));
        free_listing(&l);
        x.p[48 + 8 + 3] |= 0x60;
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR);
        free_listing(&l);
        free(x.p);
        x = make_rez(h, 2);
        x.p[48 + 8 + 3] |= 0x20;   /* (coded: one size may differ from the other) */
        p32(x.p + 48 + 12, 100000);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "past"));
        free_listing(&l);
        p32(x.p + 48 + 12, 300);
        x.p[48 + 8 + 3] &= 0x1F;
        p32(x.p + 48 + 4, 301);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "two sizes"));
        free_listing(&l);
        /* not "MOPA" 1 with its codecs: not recognised */
        x.p[4] = 2;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        x.p[4] = 1; x.p[12] = 'X';
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    free(a.p);
    free(bs.p);
    free(cs.p);
    free(lit.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("MOPA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    fprintf(stderr, "Pacific Assault rez archives\n");
    case_known_answers();
    case_rle_known();
    case_rez();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    free(TEXT); free(RAND);
    return PTEST_DONE();
}
