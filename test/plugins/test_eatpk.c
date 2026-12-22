/* test_eatpk.c - the EATPK plugin (src/plugins/eatpk.c): the texture packs of NFS Underground 2 and Most Wanted.
 *
 * A synthetic bChunk file built here as the games' are (a 0xB3300000 pack holding its header chunks, among them the
 * name and the block table, and its data chunk with HUFF and JDLZ blocks and padding): every block a member named by
 * its hash and its codec's tag, its range the block's; two packs (the second's name gets "~2"); refused: a block outside
 * the data chunk, a block table not of 24-byte entries, a chunk running past its parent, a file not starting with a
 * pack; random damage never crashes it.
 *
 * Version 2: a pack whose HUFF block (an EA Huffman stream written here: 8-bit codes, runs, the clue as a literal) and
 * JDLZ block (a greedy writer here) decode and are made again exactly, a block of another tag stored; a HUFF stream
 * damaged at its end kept RAW.
 *
 *   vgfs_ptest_eatpk                the synthetic tests
 *   vgfs_ptest_eatpk FILE…          real TEXTURES.BIN / VINYLS.BIN files: listed (version 1)
 *   vgfs_ptest_eatpk -2 FILE…       the same, decoded and made again bit for bit (version 2)
 */
#include "pxseg.h"
#include "eacodec.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }
static void p32_(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* one pack at the buffer's end; bad: 1 the second block past the data, 2 a table of 25 bytes */
static void put_pack(ptest_buf *b, const char *name, int bad)
{
    const size_t start = b->n;
    w32(b, 0xB3300000u); w32(b, 0);
    w32(b, 0); w32(b, 8); for (int i = 0; i < 8; ++i) w8(b, 0);     /* (a padding chunk) */
    const size_t h = b->n;
    w32(b, 0xB3310000u); w32(b, 0);
    w32(b, 0x33310001u); w32(b, 124); w32(b, 5);
    for (int i = 0; i < 120; ++i) w8(b, i < (int)strlen(name) ? (unsigned char)name[i] : 0);
    w32(b, 0x33310003u); w32(b, bad == 2 ? 25 : 48);
    const size_t tab = b->n;
    for (int i = 0; i < (bad == 2 ? 25 : 48); ++i) w8(b, 0);
    p32(b->p + h + 4, (uint32_t)(b->n - h - 8));
    const size_t d = b->n;
    w32(b, 0xB3320000u); w32(b, 0);
    w32(b, 0x33320002u); w32(b, 0);
    for (int i = 0; i < 16; ++i) w8(b, 0x11);
    const size_t b0 = b->n;
    ptest_buf_write(b, "HUFF\x01\x10\0\0", 8); for (int i = 0; i < 300; ++i) w8(b, (unsigned)(i * 13));
    for (int i = 0; i < 12; ++i) w8(b, 0x11);
    const size_t b1 = b->n;
    ptest_buf_write(b, "JDLZ\x02\x10\0\0", 8); for (int i = 0; i < 100; ++i) w8(b, (unsigned)(i * 7));
    p32(b->p + d + 12, (uint32_t)(b->n - d - 16));
    p32(b->p + d + 4, (uint32_t)(b->n - d - 8));
    p32(b->p + start + 4, (uint32_t)(b->n - start - 8));
    if (bad != 2) {
        p32(b->p + tab, 0xC0FFEE01u); p32(b->p + tab + 4, (uint32_t)(b0 - start)); p32(b->p + tab + 8, 308); p32(b->p + tab + 12, 4096);
        p32(b->p + tab + 24, 0x0000BEEFu); p32(b->p + tab + 28, (uint32_t)(b1 - start)); p32(b->p + tab + 32, 108 + (bad == 1 ? 1 : 0)); p32(b->p + tab + 36, 900);
    }
}


/* ---- version 2: HUFF and JDLZ blocks written here (an oracle apart from eacodec.c) ------------------------------------ */

typedef struct bw { unsigned char *p; size_t n, bits; } bw;
static void bbit(bw *w, unsigned b) { if (!(w->bits & 7)) w->p[w->bits >> 3] = 0; if (b) w->p[w->bits >> 3] |= (unsigned char)(0x80u >> (w->bits & 7)); ++w->bits; }
static void bbits(bw *w, uint32_t v, unsigned k) { while (k--) bbit(w, (v >> k) & 1); }
static void bnum(bw *w, uint32_t v)
{
    if (v < 4) { bbit(w, 1); bbits(w, v, 2); return; }
    for (unsigned z = 1;; ++z) { const unsigned nb = z + 2; const uint32_t lo = (1u << nb) - 4; if (v < lo + (1u << nb)) { for (unsigned i = 0; i < z; ++i) bbit(w, 0); bbit(w, 1); bbits(w, v - lo, nb); return; } }
}

/* a HUFF block of d[0, n): every byte an 8-bit code (the table complete at length 8), runs of a repeated byte as the
 * clue and a count, the clue's own byte as a literal */
static ptest_buf huff_block(const unsigned char *d, size_t n, unsigned clue)
{
    ptest_buf b = { 0 };
    unsigned char *s = calloc(n * 3 + 2000, 1);
    bw w = { s, 0, 0 };
    bbits(&w, 0x30FB, 16); bbits(&w, (uint32_t)n, 24); bbits(&w, clue, 8);
    for (int L = 1; L < 8; ++L) bnum(&w, 0);
    bnum(&w, 256);
    for (int i = 0; i < 256; ++i) bnum(&w, 0);
    int prev = -1;
    for (size_t i = 0; i < n;) {
        if (prev >= 0 && d[i] == prev) {
            size_t R = 1;
            while (i + R < n && d[i + R] == d[i]) ++R;
            bbits(&w, clue, 8); bnum(&w, (uint32_t)R); i += R; prev = -1; continue;
        }
        if (d[i] == clue) { bbits(&w, clue, 8); bnum(&w, 0); bbit(&w, 0); bbits(&w, d[i], 8); prev = -1; }
        else { bbits(&w, d[i], 8); prev = d[i]; }
        ++i;
    }
    bbits(&w, clue, 8); bnum(&w, 0); bbit(&w, 1);
    const size_t sn = (w.bits + 7) / 8 + 1;   /* (and a byte after, as EA's tool writes now and then) */
    s[sn - 1] = 0;
    ptest_buf_write(&b, "HUFF\x01\x10\0\0", 8);
    p32_(&b, (uint32_t)n); p32_(&b, (uint32_t)sn);
    ptest_buf_write(&b, s, sn);
    free(s);
    return b;
}

/* the encoder rule on a tie: a table of lengths 1-5 (the clue, 0x50, at 5) and eight 8-bit codes (0x60-0x67); one repeated
 * 8-bit byte costs as much as a symbol (8 bits) as the clue and a NUMBER (5 + 3): EA's encoder keeps the symbol, so a
 * stream written that way has no override in its description, the same description length as one with no repeat */
static size_t huff_tie_desc(const unsigned char *d, size_t n, int *made)
{
    unsigned char s[64] = { 0 };
    bw w = { s, 0, 0 };
    bbits(&w, 0x30FB, 16); bbits(&w, (uint32_t)n, 24); bbits(&w, 0x50, 8);
    const unsigned counts[8] = { 1, 1, 1, 1, 1, 0, 0, 8 };
    for (int L = 0; L < 8; ++L) bnum(&w, counts[L]);
    bnum(&w, 16);
    for (int i = 0; i < 5; ++i) bnum(&w, 15);
    for (int i = 0; i < 7; ++i) bnum(&w, 0);
    for (size_t i = 0; i < n; ++i) {
        if (d[i] == 0x10) bbit(&w, 0);
        else bbits(&w, 0xF8u + (d[i] - 0x60u), 8);
    }
    bbits(&w, 0x1E, 5); bnum(&w, 0); bbit(&w, 1);
    const size_t sn = (w.bits + 7) / 8;
    unsigned char dec[16], *desc = NULL, out[64];
    size_t dn = 0;
    *made = 0;
    if (eahuff_decode(s, sn, dec, n, &desc, &dn) != 0) return 0;
    *made = !memcmp(dec, d, n) && eahuff_make(dec, n, desc, dn, out, sn) == 0 && !memcmp(out, s, sn) && dn > 46 && desc[46] == 0;
    free(desc);
    return dn;
}

static void huff_tie(void)
{
    static const unsigned char tie[6] = { 0x10, 0x61, 0x61, 0x10, 0x62, 0x10 }, none[6] = { 0x10, 0x61, 0x62, 0x10, 0x62, 0x10 };
    int m1, m2;
    const size_t a = huff_tie_desc(tie, 6, &m1), b = huff_tie_desc(none, 6, &m2);
    CHECK(m1 && m2 && a == b && a != 0);
}

/* a JDLZ block of d[0, n): greedy, a match at distance 1-16 (kind a) or 17-2064 (kind b) of 3 or more bytes, else a
 * literal; the flag bytes placed where the reader takes them */
static ptest_buf jdlz_block(const unsigned char *d, size_t n)
{
    ptest_buf b = { 0 };
    unsigned char *s = calloc(n * 2 + 64, 1);
    size_t w = 0, f1at = 0, f2at = 0;
    unsigned f1n = 0, f2n = 0;
    for (size_t p = 0; p < n;) {
        if (!f1n) { f1at = w++; f1n = 8; }
        if (!f2n) { f2at = w++; f2n = 8; }
        size_t bl = 0, bt = 0;
        for (size_t t = 1; t <= 2064 && t <= p; ++t) {
            const size_t mx = t <= 16 ? 4098 : 34;
            size_t L = 0;
            while (p + L < n && L < mx && d[p + L] == d[p + L - t]) ++L;
            if (L > bl) { bl = L; bt = t; }
        }
        if (bl >= 3) {
            s[f1at] |= (unsigned char)(1u << (8 - f1n)); --f1n;
            if (bt <= 16) { s[f2at] |= (unsigned char)(1u << (8 - f2n)); s[w++] = (unsigned char)(((bl - 3) >> 4 & 0xF0) | (bt - 1)); s[w++] = (unsigned char)((bl - 3) & 255); }
            else { s[w++] = (unsigned char)((((bt - 17) >> 3) & 0xE0) | (bl - 3)); s[w++] = (unsigned char)((bt - 17) & 255); }
            --f2n;
            p += bl;
        } else {
            --f1n;
            s[w++] = d[p++];
        }
    }
    ptest_buf_write(&b, "JDLZ\x02\x10\0\0", 8);
    p32_(&b, (uint32_t)n); p32_(&b, (uint32_t)(16 + w + 3));
    ptest_buf_write(&b, s, w);
    ptest_buf_write(&b, "\0\0\0", 3);   /* (bytes after the stream, kept) */
    free(s);
    return b;
}

/* one pack of a HUFF block and a JDLZ block (and one of another tag), made with the writers above */
static void version2(void)
{
    const vg_plugin *P1 = P;
    P = vg_plugin_find("EATPK", 2);
    XMAGIC = "VGEATPK2";
    CHECK(P != NULL && P->decode != NULL);
    if (!P) { P = P1; return; }
    huff_tie();
    unsigned char *tex = malloc(40000), *tex2 = malloc(20000);
    for (size_t i = 0; i < 40000; ++i) tex[i] = (unsigned char)(i % 700 < 300 ? 0x11 : (i * 7 / 5) & 0x7F);
    tex[100] = 0xEE; tex[101] = 0xEE;   /* (the clue's own byte: literals) */
    for (size_t i = 0; i < 20000; ++i) tex2[i] = (unsigned char)("texture vinyl decal carbon "[(i * 3 + i / 50) % 27]);
    ptest_buf h = huff_block(tex, 40000, 0xEE), j = jdlz_block(tex2, 20000), x = { 0 };
    w32(&x, 0xB3300000u); w32(&x, 0);
    const size_t start = 0;
    w32(&x, 0xB3310000u); w32(&x, 8 + 124 + 8 + 72);
    w32(&x, 0x33310001u); w32(&x, 124); w32(&x, 5);
    for (int i = 0; i < 120; ++i) w8(&x, i < 6 ? (unsigned)"VINYLS"[i] : 0);
    w32(&x, 0x33310003u); w32(&x, 72);
    const size_t tab = x.n;
    for (int i = 0; i < 72; ++i) w8(&x, 0);
    const size_t d = x.n;
    w32(&x, 0xB3320000u); w32(&x, 0); w32(&x, 0x33320002u); w32(&x, 0);
    for (int i = 0; i < 16; ++i) w8(&x, 0x11);
    const size_t b0 = x.n; ptest_buf_write(&x, h.p, h.n);
    for (int i = 0; i < 7; ++i) w8(&x, 0x11);
    const size_t b1 = x.n; ptest_buf_write(&x, j.p, j.n);
    const size_t b2 = x.n; ptest_buf_write(&x, "RAWB....", 8);
    p32(x.p + d + 12, (uint32_t)(x.n - d - 16)); p32(x.p + d + 4, (uint32_t)(x.n - d - 8)); p32(x.p + start + 4, (uint32_t)(x.n - 8));
    const size_t at[3] = { b0, b1, b2 }, sz[3] = { h.n, j.n, 8 }, dec[3] = { 40000, 20000, 8 };
    for (int i = 0; i < 3; ++i) { p32(x.p + tab + 24 * i, 0xA0000001u + (uint32_t)i); p32(x.p + tab + 24 * i + 4, (uint32_t)at[i]); p32(x.p + tab + 24 * i + 8, (uint32_t)sz[i]); p32(x.p + tab + 24 * i + 12, (uint32_t)dec[i]); }
    ptest_buf cont, rec;
    listing l;
    char err[256];
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("eatpk2", x.p, x.n, NULL, &cont, &rec, 150));
    CHECK(member_is(&l, &cont, "VINYLS/a0000001", tex, 40000));
    CHECK(member_is(&l, &cont, "VINYLS/a0000002", tex2, 20000));
    CHECK(member_is(&l, &cont, "VINYLS/a0000003", "RAWB....", 8));
    xs_stats st = xrec_stats(&rec);
    CHECK(st.coded == 2 && st.stored == 1 && st.raw == 0);
    xdamaged_records(x.p, x.n, &cont, &rec, NULL);
    fuzz(x.p, x.n, NULL, 60);
    free_listing(&l); free(cont.p); free(rec.p);
    /* a HUFF stream with its end damaged: RAW, still made again */
    x.p[b0 + h.n - 2] ^= 0xFF;
    CHECK(round_trip("eatpk2-damaged", x.p, x.n, NULL, &cont, &rec, 30));
    CHECK(xrec_stats(&rec).raw == 1);
    free(cont.p); free(rec.p);
    free(x.p); free(h.p); free(j.p); free(tex); free(tex2);
    P = P1;
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "-2")) { P = vg_plugin_find("EATPK", 2); XMAGIC = "VGEATPK2"; xreal_files(argc - 1, argv + 1); return PTEST_DONE(); }
    P = vg_plugin_find("EATPK", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    listing l;
    char err[256];
    {
        ptest_buf x = { 0 };
        put_pack(&x, "CARTEXTURES", 0);
        put_pack(&x, "CARTEXTURES", 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        const lmember *a = find_member(&l, "CARTEXTURES/c0ffee01.huff"), *b = find_member(&l, "CARTEXTURES/0000beef.jdlz"),
                      *c = find_member(&l, "CARTEXTURES~2/c0ffee01.huff");
        CHECK(a && a->size == 308 && memcmp(x.p + a->at, "HUFF", 4) == 0);
        CHECK(b && b->size == 108 && memcmp(x.p + b->at, "JDLZ", 4) == 0);
        CHECK(c && c->size == 308 && c->at > a->at && memcmp(x.p + c->at, "HUFF", 4) == 0);
        free_listing(&l);
        xfuzz(x.p, x.n, NULL, 300);
        rr.size = x.n - 1;   /* (the last chunk cut short) */
        CHECK(!P->recognise(&rr));
        x.p[3] = 0;   /* (the first chunk's id no longer 0xB3300000) */
        rr.size = x.n;
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    version2();
    for (int bad = 1; bad <= 2; ++bad) {
        ptest_buf x = { 0 };
        put_pack(&x, "VINYLS", bad);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, bad == 1 ? "outside the pack" : "24 a texture"));
        free_listing(&l); free(x.p);
    }
    return PTEST_DONE();
}
