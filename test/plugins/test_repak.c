/* test_repak.c - the REPAK plugin (src/plugins/repak.c) and its LZW (relzw.c): hand-made streams decode as the format
 * says (9-bit codes high bit first, the string being added, 256 the end); a stream of every kind of code (widened to 15
 * bits, cleared after 32768 entries: a 300 KB picture) is made again bit for bit, its bytes pinned by a known answer; a
 * stream no greedy encoder makes (literals where an entry exists) is kept whole; bytes after the end code are kept;
 * a stream with a code no dictionary has, one cut short and one whose padding bits are not zero are refused or not
 * recognised; damaged streams never crash. Extra arguments are real .pak files. */
#include "relzw.h"
#include "sha256.h"

#include "ppc.h"

typedef struct bwr { ptest_buf *b; uint32_t acc; unsigned n; } bwr;
static void put(bwr *w, unsigned v, unsigned bits)
{
    for (unsigned i = bits; i-- > 0;) {
        w->acc = w->acc << 1 | ((v >> i) & 1);
        if (++w->n == 8) { w8(w->b, w->acc & 255); w->acc = 0; w->n = 0; }
    }
}
static void flush(bwr *w, unsigned padbit) { while (w->n) put(w, padbit, 1); }

static void case_hand(void)
{
    /* "ABABA": A B 259(AB) 261(the string being added: ABA)... as greedy LZW sends it: A, B, 259, then 'A' */
    ptest_buf s = { 0 };
    bwr w = { &s, 0, 0 };
    put(&w, 'A', 9); put(&w, 'B', 9); put(&w, 259, 9); put(&w, 'A', 9); put(&w, 256, 9);
    flush(&w, 0);
    relzw *z = relzw_new();
    unsigned char out[64];
    size_t dn = 0;
    CHECK(relzw_decode(z, s.p, s.n, out, sizeof out, &dn) == s.n && dn == 5 && memcmp(out, "ABABA", 5) == 0);
    unsigned char e[64];
    CHECK(relzw_encode(z, (const unsigned char *)"ABABA", 5, e, sizeof e) == s.n && memcmp(e, s.p, s.n) == 0);
    ptest_buf c, r;
    char stats[256] = "";
    CHECK(round_trip("hand", s.p, s.n, &c, &r, 10, stats) && strstr(stats, "made again"));
    free(c.p); free(r.p);
    /* "AAAA": A, 259 (the string being added: AA), A: the KwKwK case */
    ptest_buf k = { 0 };
    bwr wk = { &k, 0, 0 };
    put(&wk, 'A', 9); put(&wk, 259, 9); put(&wk, 'A', 9); put(&wk, 256, 9);
    flush(&wk, 0);
    CHECK(relzw_decode(z, k.p, k.n, out, sizeof out, &dn) == k.n && dn == 4 && memcmp(out, "AAAA", 4) == 0);
    CHECK(relzw_encode(z, (const unsigned char *)"AAAA", 4, e, sizeof e) == k.n && memcmp(e, k.p, k.n) == 0);
    /* a code past the dictionary, a stream cut short, padding bits set */
    ptest_buf x = { 0 };
    bwr wx = { &x, 0, 0 };
    put(&wx, 'A', 9); put(&wx, 300, 9); put(&wx, 256, 9);
    flush(&wx, 0);
    CHECK(relzw_decode(z, x.p, x.n, out, sizeof out, &dn) == SIZE_MAX);
    CHECK(relzw_decode(z, s.p, s.n - 2, out, sizeof out, &dn) == SIZE_MAX);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(!P->recognise(&rr));
    ptest_buf y = { 0 };
    bwr wy = { &y, 0, 0 };
    put(&wy, 'A', 9); put(&wy, 'B', 9); put(&wy, 259, 9); put(&wy, 'A', 9); put(&wy, 256, 9);
    flush(&wy, 1);
    rr = ptest_reader(&m, y.p, y.n);
    CHECK(!P->recognise(&rr));
    /* literals where an entry exists: decodes, but no greedy encoder sends it: kept whole; then bytes after the end */
    ptest_buf l = { 0 };
    bwr wl = { &l, 0, 0 };
    put(&wl, 'A', 9); put(&wl, 'B', 9); put(&wl, 'A', 9); put(&wl, 'B', 9); put(&wl, 256, 9);
    flush(&wl, 0);
    CHECK(round_trip("literals", l.p, l.n, &c, &r, 10, stats) && strstr(stats, "kept"));
    free(c.p); free(r.p);
    relzw_free(z);
    free(s.p); free(k.p); free(x.p); free(y.p); free(l.p);
}

static void case_picture(void)
{
    /* a picture of runs, noise and repeats: enough strings to widen to 15 bits and clear */
    const size_t n = 300000;
    unsigned char *d = malloc(n);
    uint64_t s = 99;
    for (size_t i = 0; i < n; ++i) {
        s = s * 6364136223846793005ull + 1442695040888963407ull;
        d[i] = (unsigned char)(i % 4096 < 1000 ? 0x22 : (i / 7) % 3 == 0 ? (s >> 40) & 0x3F : d[i > 512 ? i - 512 : 0] ^ ((s >> 60) & 1));
    }
    relzw *z = relzw_new();
    ptest_buf o = { 0 };
    o.cap = n + n / 2;
    o.p = malloc(o.cap);
    o.n = relzw_encode(z, d, n, o.p, o.cap);
    unsigned char h[32];
    char hex[65];
    vg_sha256_of(o.p, o.n, h);
    for (int i = 0; i < 32; ++i) sprintf(hex + 2 * i, "%02x", h[i]);
    if (strcmp(hex, "56aea0e37688c3e9be7be958d347f40594059db0a98f11447cad1c094918c408") || o.n != 185927) { CHECK(0); fprintf(stderr, "  relzw_encode: %zu bytes, sha256 %s\n", o.n, hex); }
    unsigned char *back = malloc(n);
    size_t dn = 0;
    CHECK(relzw_decode(z, o.p, o.n, back, n, &dn) == o.n && dn == n && memcmp(back, d, n) == 0);
    /* it holds both control codes: widened to 15 bits, cleared */
    ptest_buf c, r;
    char stats[256] = "";
    CHECK(round_trip("picture", o.p, o.n, &c, &r, 60, stats) && strstr(stats, "made again"));
    CHECK(c.n == n && memcmp(c.p, d, n) == 0);
    listing l;
    char err[256];
    CHECK(do_list(o.p, o.n, &l, err) == VG_OK && l.n == 1);
    check_member(&l, &c, "data", d, n);
    free_listing(&l);
    free(c.p); free(r.p);
    /* bytes after the end code: kept */
    ptest_buf t = { 0 };
    wbytes(&t, o.p, o.n);
    wbytes(&t, "\x1a\x1a\x1a", 3);
    CHECK(round_trip("trailing", t.p, t.n, &c, &r, 20, stats));
    free(c.p); free(r.p);
    fuzz_archive("picture", o.p, o.n, 200);
    fuzz_record("picture", o.p, o.n, 200);
    relzw_free(z);
    free(o.p); free(t.p); free(back); free(d);
}

/* (arc-recognise) recognised only when the stream decodes to one whole PlayStation TIM */
static int recognised(const unsigned char *p, size_t n)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, p, n);
    return P->recognise(&r);
}

static void case_tim(void)
{
    /* a TIM: 10 00 00 00, 8 bits a pixel with a CLUT (9), a CLUT block of 256 x 1 words, an image block of 64 x 40 words */
    ptest_buf t = { 0 };
    w32(&t, 0x10); w32(&t, 9);
    w32(&t, 12 + 512); w16(&t, 0); w16(&t, 480); w16(&t, 256); w16(&t, 1);
    for (int i = 0; i < 256; ++i) w16(&t, (unsigned)(i * 37));
    w32(&t, 12 + 5120); w16(&t, 320); w16(&t, 0); w16(&t, 64); w16(&t, 40);
    for (int i = 0; i < 5120; ++i) w8(&t, (unsigned)((i / 64) ^ (i % 13)));
    relzw *z = relzw_new();
    unsigned char *o = malloc(2 * t.n + 64);
    size_t on = relzw_encode(z, t.p, t.n, o, 2 * t.n + 64);
    CHECK(recognised(o, on));
    /* the image block 2 bytes short of the picture's end: no whole TIM */
    p32(t.p + 8 + 524, 12 + 5118);
    on = relzw_encode(z, t.p, t.n, o, 2 * t.n + 64);
    CHECK(!recognised(o, on));
    p32(t.p + 8 + 524, 12 + 5120);
    t.p[4] = 10;   /* (16 bits a pixel with a CLUT: no TIM has it) */
    on = relzw_encode(z, t.p, t.n, o, 2 * t.n + 64);
    CHECK(!recognised(o, on));
    t.p[4] = 9;
    on = relzw_encode(z, t.p, t.n, o, 2 * t.n + 64);
    CHECK(recognised(o, on));
    /* a whole TIM and 2 bytes after it: not one whole TIM */
    {
        ptest_buf t2 = { 0 };
        wbytes(&t2, t.p, t.n); w8(&t2, 0); w8(&t2, 0);
        on = relzw_encode(z, t2.p, t2.n, o, 2 * t2.n + 64);
        CHECK(!recognised(o, on));
        free(t2.p);
    }
    /* the image block's length the pixels' alone (5,120: Resident Evil's backgrounds), and one byte off that */
    p32(t.p + 8 + 524, 5120);
    on = relzw_encode(z, t.p, t.n, o, 2 * t.n + 64);
    CHECK(recognised(o, on));
    p32(t.p + 8 + 524, 5119);
    on = relzw_encode(z, t.p, t.n, o, 2 * t.n + 64);
    CHECK(!recognised(o, on));
    p32(t.p + 8 + 524, 12 + 5120);
    /* a stream of other bytes ("ABABA"), and SimCity 4's 8-byte records that walk to an end code */
    on = relzw_encode(z, (const unsigned char *)"ABABA", 5, o, 64);
    CHECK(!recognised(o, on));
    static const unsigned char sc4[8] = { 0x02, 0x00, 0x00, 0x10, 0x32, 0x00, 0xaa, 0x00 };
    CHECK(!recognised(sc4, sizeof sc4));
    relzw_free(z);
    free(o); free(t.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("REPAK", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "Resident Evil PC paks\n");
    case_hand();
    case_picture();
    case_tim();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    return PTEST_DONE();
}
