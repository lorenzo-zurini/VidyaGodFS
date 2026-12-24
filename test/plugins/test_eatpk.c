/* test_eatpk.c - the EATPK plugin (src/plugins/eatpk.c): the texture packs of NFS Underground 2 and Most Wanted.
 *
 * A synthetic bChunk file built here as the games' are (a 0xB3300000 pack holding its header chunks, among them the
 * name and the block table, and its data chunk with HUFF and JDLZ blocks and padding): every block a member named by
 * its hash and its codec's tag, its range the block's; two packs (the second's name gets "~2"); refused: a block outside
 * the data chunk, a block table not of 24-byte entries, a chunk running past its parent, a file not starting with a
 * pack; random damage never crashes it.
 *
 * Version 3: EA's own encoders' known answers on synthetic data; a pack of blocks made by them (a mode byte each) and by
 * this test's writers (version 2's parameters behind it), all made again exactly, the record far below version 2's;
 * an EA block with a byte after its stream falls back.
 *
 * Version 2: a pack whose HUFF block (an EA Huffman stream written here: 8-bit codes, runs, the clue as a literal) and
 * JDLZ block (a greedy writer here) decode and are made again exactly, a block of another tag stored; a HUFF stream
 * damaged at its end kept RAW.
 *
 *   vgfs_ptest_eatpk                the synthetic tests
 *   vgfs_ptest_eatpk FILE…          real TEXTURES.BIN / VINYLS.BIN files: listed (version 1)
 *   vgfs_ptest_eatpk -2 FILE…       the same, decoded and made again bit for bit (version 2)
 *   vgfs_ptest_eatpk -3 FILE…       the same with version 3 (EA's own encoders)
 *   vgfs_ptest_eatpk -4 FILE…       the same with version 4 (also uncompressed packs and bundles: NFS U's TEX*TRACK.BIN,
 *                                   the .BUN files)
 *
 *   vgfs_ptest_eatpk -z FILE…       EALZC 1: real .lzc files decoded and made again bit for bit
 *
 * EALZC 1: a file of one JDLZ block made by EA's own encoder (the record a few bytes) and one made by this test's
 * writer (its ops); refused: a block size not the file's, a decoded size of 0, another head.
 *
 * Version 4: Underground's compressed pack (a 20-byte block table told apart by the texture list's count) decoded and
 * made again; an uncompressed pack (stored textures from the 128-aligned data base, the record only the bytes around
 * them), a bundle (padding, a model chunk, a section holding an uncompressed pack, a compressed pack) decoded and made
 * again; refused: textures out of offset order, a texture past the data, a file of models only; version 3's files give
 * version 3's very content and record.
 */
#include "pxseg.h"
#include "eacodec.h"

/* (the known answers of ea_known below) */
#define EA_HN 21363
#define EA_HH 0x6dd4ca22u
#define EA_JN 12931
#define EA_JH 0x64ece69cu
#define EA_MN 783289
#define EA_MH 0xfa0e1ed2u
#define EA_MJ 0xb2d2721du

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

/* ---- version 3: blocks made by EA's own encoders (eahuff_ea, eajdlz_ea) ------------------------------------------- */

static uint32_t fnv32(const unsigned char *p, size_t n) { uint32_t h = 2166136261u; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 16777619u; } return h; }

/* a pack of nb blocks (16 bytes of 0x11 before the first, 7 between), each texture's decoded size dec[i] */
static ptest_buf pack_of(const ptest_buf *blk, const size_t *dec, int nb)
{
    ptest_buf x = { 0 };
    w32(&x, 0xB3300000u); w32(&x, 0);
    w32(&x, 0xB3310000u); w32(&x, 8 + 124 + 8 + 24 * (uint32_t)nb);
    w32(&x, 0x33310001u); w32(&x, 124); w32(&x, 5);
    for (int i = 0; i < 120; ++i) w8(&x, i < 6 ? (unsigned)"VINYLS"[i] : 0);
    w32(&x, 0x33310003u); w32(&x, 24 * (uint32_t)nb);
    const size_t tab = x.n;
    for (int i = 0; i < 24 * nb; ++i) w8(&x, 0);
    const size_t d = x.n;
    w32(&x, 0xB3320000u); w32(&x, 0); w32(&x, 0x33320002u); w32(&x, 0);
    for (int i = 0; i < 16; ++i) w8(&x, 0x11);
    for (int k = 0; k < nb; ++k) {
        if (k) for (int i = 0; i < 7; ++i) w8(&x, 0x11);
        p32(x.p + tab + 24 * k, 0xA0000001u + (uint32_t)k); p32(x.p + tab + 24 * k + 4, (uint32_t)x.n);
        p32(x.p + tab + 24 * k + 8, (uint32_t)blk[k].n); p32(x.p + tab + 24 * k + 12, (uint32_t)dec[k]);
        ptest_buf_write(&x, blk[k].p, blk[k].n);
    }
    p32(x.p + d + 12, (uint32_t)(x.n - d - 16)); p32(x.p + d + 4, (uint32_t)(x.n - d - 8)); p32(x.p + 4, (uint32_t)(x.n - 8));
    return x;
}
static ptest_buf ea_huff_block(const unsigned char *d, size_t n)
{
    ptest_buf b = { 0 };
    unsigned char *s = malloc(n * 2 + 4096);
    const long sn = eahuff_ea(d, n, s, n * 2 + 4096);
    if (sn < 0) { free(s); return b; }
    ptest_buf_write(&b, "HUFF\x01\x10\0\0", 8);
    p32_(&b, (uint32_t)n); p32_(&b, (uint32_t)sn);
    ptest_buf_write(&b, s, (size_t)sn);
    free(s);
    return b;
}
static ptest_buf ea_jdlz_block(const unsigned char *d, size_t n, unsigned extra)
{
    ptest_buf b = { 0 };
    unsigned char *s = malloc(n * 2 + 4096);
    const long sn = eajdlz_ea(d, n, extra, s, n * 2 + 4096);
    if (sn > 0) ptest_buf_write(&b, s, (size_t)sn);
    free(s);
    return b;
}

/* known answers of EA's two encoders (their choices pinned on the games' 11,163 blocks, all made again exactly by this
 * code): texture-like bytes with runs of every length (past 252, and one of 40,000: past the 30,000 limit), every byte
 * value used (no unused stretch: the rarest byte is the clue, and the clue's own byte a literal), and bytes whose
 * counts climb like Fibonacci numbers (a Huffman tree deeper than 15: the length limit); JDLZ over text with near and
 * far repeats longer than 34 bytes, runs, and the byte after the source */
static void ea_known(void)
{
    const size_t N = 200000;
    unsigned char *t = malloc(N), *o = malloc(2 * N + 4096), *b = malloc(N);
    uint64_t s = 5;
    size_t p = 0;
    for (unsigned v = 0; v < 256 && p < N; ++v) t[p++] = (unsigned char)v;
    for (unsigned r = 1; p < 100000; ++r) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        const size_t run = r % 9 == 0 ? 300 + r : (s >> 20) % 6 + 1;
        const unsigned v = (unsigned)((s >> 8) % 23) * 11;
        for (size_t k = 0; k < run && p < 100000; ++k) t[p++] = (unsigned char)v;
    }
    memset(t + p, 0x42, 40000); p += 40000;
    {   /* Fibonacci counts: bytes 0xC0.. */
        size_t f0 = 1, f1 = 1;
        for (unsigned v = 0xC0; v < 0xD8 && p < N; ++v) { for (size_t k = 0; k < f1 && p < N; ++k) t[p++] = (unsigned char)(k & 1 ? 0x42 : v); const size_t f2 = f0 + f1; f0 = f1; f1 = f2; }
    }
    while (p < N) t[p] = (unsigned char)(p * 31 >> 3), ++p;
    const long hn = eahuff_ea(t, N, o, 2 * N + 4096);
    unsigned char *desc = NULL;
    size_t dl = 0;
    CHECK(hn > 0 && eahuff_decode(o, (size_t)hn, b, N, &desc, &dl) == 0 && memcmp(b, t, N) == 0);
    printf("  ea huff %ld %08x\n", hn, fnv32(o, hn > 0 ? (size_t)hn : 0));
    CHECK(hn == EA_HN && fnv32(o, (size_t)hn) == EA_HH);
    free(desc);
    for (size_t i = 0; i < N; ++i) t[i] = (unsigned char)("vinyl decal carbon kit hood "[(i * 3 + i / 61 + (i / 4999) * 5) % 28]);
    memset(t + 70000, 'z', 9000);
    for (size_t i = 120000; i < 120400; ++i) t[i] = t[i - 40];   /* (a repeat of 400 bytes from 40 back) */
    const long jn = eajdlz_ea(t, N, 0x5A, o, 2 * N + 4096);
    CHECK(jn > 0 && eajdlz_decode(o, (size_t)jn, b, N, &desc, &dl) == 0 && memcmp(b, t, N) == 0);
    printf("  ea jdlz %ld %08x\n", jn, fnv32(o, jn > 0 ? (size_t)jn : 0));
    CHECK(jn == EA_JN && fnv32(o, (size_t)jn) == EA_JH);
    free(desc);
    CHECK(eajdlz_ea(t, N, 0x5A, o, (size_t)jn - 1) < 0 && eahuff_ea(t, N, o, 100) < 0);   /* (no room: -1) */
    free(t); free(o); free(b);
}

/* many more inputs, one hash over all their streams: small alphabets of equal counts (ties in EA's tree scan), two
 * stretches of unused byte values (the clue's choice; a stretch at the top of the table), data ending in a run, runs of
 * every length, the clue's own byte; JDLZ over pieces copied from 1 to 40 bytes back
 * (long repeats from near and far, 16 back exactly) */
static void ea_many(void)
{
    const size_t N = 60000;
    unsigned char *t = malloc(N), *o = malloc(2 * N + 4096);
    uint32_t hh = 2166136261u, hj = 2166136261u;
    long total = 0;
    uint64_t s = 11;
#define RND() (s ^= s << 13, s ^= s >> 7, s ^= s << 17, s)
    for (int g = 0; g < 40; ++g) {
        const size_t n = 2000 + (size_t)g * 1400;
        const unsigned k = 2 + (unsigned)g % 37;
        for (size_t i = 0; i < n; ++i) {
            switch (g % 5) {
            case 0: t[i] = (unsigned char)((i * 7 + i / 3) % k * 3); break;   /* equal counts */
            case 1: t[i] = (unsigned char)(RND() % k + (i & 1 ? 0 : 0x90)); break;   /* two gaps: 0x00+k..0x90, 0x90+k..0xFF */
            case 2: { const size_t r = RND() % 9 + 1; for (size_t q = 0; q < r && i < n; ++q) t[i++] = (unsigned char)(RND() % k + 0x40); --i; break; }
            case 3: t[i] = (unsigned char)((RND() % 100 < 90) ? RND() % k : RND() % 256); break;   /* every byte, mostly few */
            default: t[i] = (unsigned char)(i < n / 2 ? i % k : 0x40 + i % (k + 1)); break;
            }
        }
        if (g % 4 == 3) memset(t + n - 700, t[n - 701], 700);   /* (the data ending in a run) */
        long m = eahuff_ea(t, n, o, 2 * N + 4096);
        if (m < 0) m = 0;
        for (long i = 0; i < m; ++i) { hh ^= o[i]; hh *= 16777619u; }
        total += m;
        size_t p = 0;
        while (p < n) {
            const size_t d = 1 + RND() % 40, L = RND() % 6 == 0 ? 35 + RND() % 200 : 3 + RND() % 30;
            if (p < d || RND() % 4 == 0) { t[p++] = (unsigned char)(0x61 + RND() % 6); continue; }
            for (size_t q = 0; q < L && p < n; ++q, ++p) t[p] = t[p - d];
        }
        m = eajdlz_ea(t, n, (unsigned)g, o, 2 * N + 4096);
        if (m < 0) m = 0;
        for (long i = 0; i < m; ++i) { hj ^= o[i]; hj *= 16777619u; }
        total += m;
    }
#undef RND
    {   /* the clue: the start of the longest stretch of unused byte values, a later one on a tie, one at the top counted
         * to 255. Every byte used but 0x40-0x45 (6) and 0xFB-0xFF (5): 0x40; with 0xFA unused too (6 at the top): 0xFA */
        for (int c = 0; c < 2; ++c) {
            const unsigned top = c ? 0xFA : 0xFB;
            size_t n = 0;
            for (unsigned v = 0; v < 256; ++v) if ((v < 0x40 || v > 0x45) && v < top) { t[n++] = (unsigned char)v; t[n++] = (unsigned char)(v * 7); }
            for (size_t i = 0; i < n; ++i) if ((t[i] >= 0x40 && t[i] <= 0x45) || t[i] >= top) t[i] = 0x11;
            const long m = eahuff_ea(t, n, o, 2 * N + 4096);
            CHECK(m > 6 && o[5] == (c ? 0xFA : 0x40));
        }
    }
    printf("  ea many %ld %08x %08x\n", total, hh, hj);
    CHECK(total == EA_MN && hh == EA_MH && hj == EA_MJ);
    free(t); free(o);
}

/* a pack of four blocks: HUFF and JDLZ made by EA's encoders (a mode byte each, and JDLZ's last literal), HUFF and JDLZ
 * made by this test's own writers (version 2's parameters behind a 1), and one of another tag: all decoded and made
 * again exactly, the record far smaller than version 2's for the same pack */
static void version3(void)
{
    const vg_plugin *P1 = P;
    const char *M1 = XMAGIC;
    P = vg_plugin_find("EATPK", 3);
    XMAGIC = "VGEATPK3";
    CHECK(P != NULL && P->decode != NULL);
    if (!P) { P = P1; XMAGIC = M1; return; }
    ea_known();
    ea_many();
    unsigned char *tex = malloc(40000), *tex2 = malloc(20000);
    for (size_t i = 0; i < 40000; ++i) tex[i] = (unsigned char)(i % 700 < 300 ? 0x11 : (i * 7 / 5) & 0x7F);
    tex[100] = 0xEE; tex[101] = 0xEE;
    for (size_t i = 0; i < 20000; ++i) tex2[i] = (unsigned char)("texture vinyl decal carbon "[(i * 3 + i / 50) % 27]);
    ptest_buf blk[5] = { ea_huff_block(tex, 40000), ea_jdlz_block(tex2, 20000, 0xC3), huff_block(tex, 40000, 0xEE), jdlz_block(tex2, 20000), { 0 } };
    ptest_buf_write(&blk[4], "RAWB....", 8);
    const size_t dec[5] = { 40000, 20000, 40000, 20000, 8 };
    CHECK(blk[0].n > 16 && blk[1].n > 16);
    ptest_buf x = pack_of(blk, dec, 5), cont, rec, cont2, rec2;
    listing l;
    char err[256];
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("eatpk3", x.p, x.n, NULL, &cont, &rec, 150));
    CHECK(member_is(&l, &cont, "VINYLS/a0000001", tex, 40000) && member_is(&l, &cont, "VINYLS/a0000002", tex2, 20000));
    CHECK(member_is(&l, &cont, "VINYLS/a0000003", tex, 40000) && member_is(&l, &cont, "VINYLS/a0000004", tex2, 20000));
    xs_stats st = xrec_stats(&rec);
    CHECK(st.coded == 4 && st.stored == 1 && st.raw == 0);
    {   /* the same pack under version 2: its record holds every block's description or ops */
        P = vg_plugin_find("EATPK", 2);
        XMAGIC = "VGEATPK2";
        CHECK(round_trip("eatpk2-same", x.p, x.n, NULL, &cont2, &rec2, 30));
        const size_t gaps = 16 + 4 * 7 + (x.n - 16 - 4 * 7 - blk[0].n - blk[1].n - blk[2].n - blk[3].n - 8);
        printf("  version 3 record %zu, version 2's %zu (bytes outside the blocks %zu)\n", rec.n, rec2.n, gaps);
        CHECK(rec.n + 1000 < rec2.n);
        free(cont2.p); free(rec2.p);
        P = vg_plugin_find("EATPK", 3);
        XMAGIC = "VGEATPK3";
    }
    xdamaged_records(x.p, x.n, &cont, &rec, NULL);
    fuzz(x.p, x.n, NULL, 60);
    free_listing(&l); free(cont.p); free(rec.p); free(x.p);
    {   /* only EA-made blocks: the record is the bytes outside them and the pieces' table, a few bytes a block */
        ptest_buf only = pack_of(blk, dec, 2);
        CHECK(round_trip("eatpk3-ea-only", only.p, only.n, NULL, &cont, &rec, 30));
        printf("  EA blocks only: record %zu\n", rec.n);
        CHECK(rec.n < 16 + 7 + 400);
        free(cont.p); free(rec.p);
        free(only.p);
        /* EA's HUFF block with a byte after its stream: no longer EA's own block, so version 2's description (coded) */
        ptest_buf more = { 0 };
        ptest_buf_write(&more, blk[0].p, blk[0].n);
        w8(&more, 0x77);
        ptest_buf one = pack_of(&more, dec, 1);
        CHECK(round_trip("eatpk3-fallback", one.p, one.n, NULL, &cont, &rec, 30));
        st = xrec_stats(&rec);
        CHECK(st.coded == 1 && st.raw == 0 && rec.n > 16 + 100);
        free(cont.p); free(rec.p); free(one.p); free(more.p);
    }
    for (int i = 0; i < 5; ++i) free(blk[i].p);
    free(tex); free(tex2);
    P = P1;
    XMAGIC = M1;
}

/* ---- version 4: uncompressed packs and bundles (arc-src3) -------------------------------------------------------------- */

/* an uncompressed pack at the buffer's end: n textures of sizes sz[] (bytes from tex[]), hashes 0xD0000001 + k, laid out
 * from the data base (the 0x33320002 data rounded up to 128 in the file) 128-aligned; swap: entries 0 and 1 swapped in the
 * table (offset order broken); past: the last texture's size one past the data */
static void raw_pack(ptest_buf *b, const char *name, const unsigned char *tex, const size_t *sz, int n, int swap, int past)
{
    const size_t start = b->n;
    w32(b, 0xB3300000u); w32(b, 0);
    const size_t h = b->n;
    w32(b, 0xB3310000u); w32(b, 0);
    w32(b, 0x33310001u); w32(b, 124); w32(b, 4);
    for (int i = 0; i < 120; ++i) w8(b, i < (int)strlen(name) ? (unsigned char)name[i] : 0);
    w32(b, 0x33310004u); w32(b, 124 * (uint32_t)n);
    const size_t tab = b->n;
    for (int i = 0; i < 124 * n; ++i) w8(b, 0);
    w32(b, 0x33310005u); w32(b, 32 * (uint32_t)n); for (int i = 0; i < 32 * n; ++i) w8(b, 0);
    p32(b->p + h + 4, (uint32_t)(b->n - h - 8));
    const size_t d = b->n;
    w32(b, 0xB3320000u); w32(b, 0);
    w32(b, 0x33320002u); w32(b, 0);
    while (b->n % 128) w8(b, 0x11);
    const size_t base = b->n;
    uint32_t off[8];
    for (int k = 0; k < n; ++k) {
        while ((b->n - base) % 128) w8(b, 0x22);
        off[k] = (uint32_t)(b->n - base);
        ptest_buf_write(b, tex, sz[k]);
        tex += sz[k];
    }
    for (int k = 0; k < n; ++k) {
        const int j = swap && k < 2 ? 1 - k : k;
        unsigned char *e = b->p + tab + 124 * (size_t)j;
        for (int i = 0; i < 23 && name[i]; ++i) e[12 + i] = (unsigned char)"TEXTURE_NAME_PADDED____"[i];
        p32(e + 36, 0xD0000001u + (uint32_t)k); p32(e + 48, off[k]); p32(e + 56, (uint32_t)sz[k] + (past && k == n - 1 ? 1 : 0));
    }
    p32(b->p + d + 12, (uint32_t)(b->n - d - 16)); p32(b->p + d + 4, (uint32_t)(b->n - d - 8));
    p32(b->p + start + 4, (uint32_t)(b->n - start - 8));
}

/* Underground's compressed pack: a texture list of 8 bytes a texture (0x33310002) and a block table of 20 (0x33310003) */
static ptest_buf pack20_of(const ptest_buf *blk, int nb)
{
    ptest_buf x = { 0 };
    w32(&x, 0xB3300000u); w32(&x, 0);
    w32(&x, 0xB3310000u); w32(&x, 8 + 124 + 8 + 8 * (uint32_t)nb + 8 + 20 * (uint32_t)nb);
    w32(&x, 0x33310001u); w32(&x, 124); w32(&x, 4);
    for (int i = 0; i < 120; ++i) w8(&x, i < 5 ? (unsigned)"VINYL"[i] : 0);
    w32(&x, 0x33310002u); w32(&x, 8 * (uint32_t)nb);
    for (int k = 0; k < nb; ++k) { w32(&x, 0xE0000001u + (uint32_t)k); w32(&x, 0); }
    w32(&x, 0x33310003u); w32(&x, 20 * (uint32_t)nb);
    const size_t tab = x.n;
    for (int i = 0; i < 20 * nb; ++i) w8(&x, 0);
    const size_t d = x.n;
    w32(&x, 0xB3320000u); w32(&x, 0); w32(&x, 0x33320002u); w32(&x, 0);
    while (x.n % 128) w8(&x, 0x11);
    for (int k = 0; k < nb; ++k) {
        while (x.n % 128) w8(&x, 0x22);
        p32(x.p + tab + 20 * k, 0xE0000001u + (uint32_t)k); p32(x.p + tab + 20 * k + 4, (uint32_t)x.n);
        p32(x.p + tab + 20 * k + 8, (uint32_t)blk[k].n); p32(x.p + tab + 20 * k + 12, 256);
        ptest_buf_write(&x, blk[k].p, blk[k].n);
    }
    p32(x.p + d + 12, (uint32_t)(x.n - d - 16)); p32(x.p + d + 4, (uint32_t)(x.n - d - 8)); p32(x.p + 4, (uint32_t)(x.n - 8));
    return x;
}

static void version4(void)
{
    const vg_plugin *P1 = P;
    const char *M1 = XMAGIC;
    const vg_plugin *P3 = vg_plugin_find("EATPK", 3);
    P = vg_plugin_find("EATPK", 4);
    XMAGIC = "VGEATPK3";   /* (version 4 writes EATPK/3's record layout) */
    CHECK(P != NULL && P->decode != NULL && P3 != NULL);
    if (!P || !P3) { P = P1; XMAGIC = M1; return; }
    unsigned char *tex = malloc(9000);
    for (size_t i = 0; i < 9000; ++i) tex[i] = (unsigned char)(i * 31 + i / 77);
    const size_t sz[3] = { 3000, 1000, 4500 };
    listing l;
    char err[256];
    ptest_buf cont, rec;
    {   /* an uncompressed pack alone (TEX1002TRACK.BIN): stored textures, the record only the bytes around them */
        ptest_buf x = { 0 };
        raw_pack(&x, "TRACK", tex, sz, 3, 0, 0);
        w32(&x, 0); w32(&x, 40); for (int i = 0; i < 40; ++i) w8(&x, 0);   /* (a padding chunk after it) */
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&r));
        CHECK(!P3->recognise(&r));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("eatpk4-raw", x.p, x.n, NULL, &cont, &rec, 100));
        CHECK(member_is(&l, &cont, "TRACK/d0000001", tex, 3000) && member_is(&l, &cont, "TRACK/d0000002", tex + 3000, 1000));
        CHECK(member_is(&l, &cont, "TRACK/d0000003", tex + 4000, 4500));
        xs_stats st = xrec_stats(&rec);
        CHECK(st.stored == 3 && st.coded == 0 && st.raw == 0 && cont.n == 8500);
        const lmember *a = find_member(&l, "TRACK/d0000001");
        CHECK(a && a->at % 128 == 0);
        free_listing(&l); free(cont.p); free(rec.p); free(x.p);
        x = (ptest_buf){ 0 };
        raw_pack(&x, "TRACK", tex, sz, 3, 1, 0);           /* the table out of offset order */
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "before the texture"));
        free_listing(&l); free(x.p);
        x = (ptest_buf){ 0 };
        raw_pack(&x, "TRACK", tex, sz, 3, 0, 1);           /* the last texture one byte past the data */
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "outside"));
        free_listing(&l); free(x.p);
    }
    {   /* a bundle: padding, a model chunk, an uncompressed pack inside a section, a compressed pack, padding */
        ptest_buf x = { 0 };
        w32(&x, 0); w32(&x, 8); for (int i = 0; i < 8; ++i) w8(&x, 0);
        w32(&x, 0x80134000u); w32(&x, 28); w32(&x, 0x00134001u); w32(&x, 20); for (int i = 0; i < 20; ++i) w8(&x, (unsigned)(0x40 + i));
        const size_t sec = x.n;
        w32(&x, 0x80034100u); w32(&x, 0);
        w32(&x, 0x00034101u); w32(&x, 12); for (int i = 0; i < 12; ++i) w8(&x, 0x33);
        raw_pack(&x, "STREAM", tex, sz, 2, 0, 0);
        p32(x.p + sec + 4, (uint32_t)(x.n - sec - 8));
        unsigned char *t2 = malloc(20000);
        for (size_t i = 0; i < 20000; ++i) t2[i] = (unsigned char)("decal carbon vinyl "[(i * 5 + i / 40) % 19]);
        ptest_buf blk[1] = { ea_huff_block(t2, 20000) };
        const size_t dec[1] = { 20000 };
        ptest_buf cp = pack_of(blk, dec, 1);
        ptest_buf_write(&x, cp.p, cp.n);
        w32(&x, 0); w32(&x, 4); w32(&x, 0);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&r));
        CHECK(!P3->recognise(&r));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("eatpk4-bundle", x.p, x.n, NULL, &cont, &rec, 100));
        CHECK(member_is(&l, &cont, "STREAM/d0000001", tex, 3000) && member_is(&l, &cont, "STREAM/d0000002", tex + 3000, 1000));
        CHECK(member_is(&l, &cont, "VINYLS~2/a0000001", t2, 20000));
        xs_stats st = xrec_stats(&rec);
        CHECK(st.stored == 2 && st.coded == 1 && st.raw == 0);
        xdamaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 40);
        free_listing(&l); free(cont.p); free(rec.p);
        r.size = x.n - 1;                                     /* the last chunk cut short */
        CHECK(!P->recognise(&r));
        free(x.p); free(cp.p); free(blk[0].p); free(t2);
    }
    {   /* Underground's compressed pack (20-byte block table): its JDLZ blocks decoded and made again */
        unsigned char *t3 = malloc(12000);
        for (size_t i = 0; i < 12000; ++i) t3[i] = (unsigned char)("flame tribal mask "[(i * 3 + i / 61) % 18]);
        ptest_buf blk[3] = { ea_jdlz_block(t3, 12000, 0), ea_jdlz_block(t3 + 1000, 9000, 0x41), jdlz_block(t3 + 500, 7000) };
        ptest_buf x = pack20_of(blk, 3);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&r));
        CHECK(!P3->recognise(&r));                            /* (version 3 reads its table as 24-byte entries) */
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("eatpk4-u1", x.p, x.n, NULL, &cont, &rec, 60));
        CHECK(member_is(&l, &cont, "VINYL/e0000001", t3, 12000) && member_is(&l, &cont, "VINYL/e0000002", t3 + 1000, 9000));
        CHECK(member_is(&l, &cont, "VINYL/e0000003", t3 + 500, 7000));
        xs_stats st = xrec_stats(&rec);
        CHECK(st.coded == 3 && st.raw == 0);
        free_listing(&l); free(cont.p); free(rec.p);
        CHECK(x.p[148] == 0x02 && x.p[151] == 0x33);
        p32(x.p + 148, 0x33310009u);                          /* no texture list: the table read as 24-byte entries */
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "24 a texture"));
        free_listing(&l);
        free(x.p); for (int i = 0; i < 3; ++i) free(blk[i].p);
        free(t3);
    }
    {   /* a bChunk file of models only (a car's GEOMETRY.BIN): not this format's */
        ptest_buf x = { 0 };
        w32(&x, 0x80134000u); w32(&x, 28); w32(&x, 0x00134001u); w32(&x, 20); for (int i = 0; i < 20; ++i) w8(&x, (unsigned)i);
        w32(&x, 0); w32(&x, 8); for (int i = 0; i < 8; ++i) w8(&x, 0);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&r));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "without a texture pack"));
        free_listing(&l); free(x.p);
    }
    {   /* version 3's files list and decode as under version 3: the same content and record */
        ptest_buf x = { 0 }, c3, r3;
        put_pack(&x, "CARTEXTURES", 0);
        CHECK(round_trip("eatpk4-v3file", x.p, x.n, NULL, &cont, &rec, 30));
        P = P3;
        CHECK(round_trip("eatpk3-v3file", x.p, x.n, NULL, &c3, &r3, 30));
        P = vg_plugin_find("EATPK", 4);
        CHECK(cont.n == c3.n && rec.n == r3.n && !memcmp(cont.p, c3.p, cont.n) && !memcmp(rec.p, r3.p, rec.n));
        free(cont.p); free(rec.p); free(c3.p); free(r3.p); free(x.p);
    }
    free(tex);
    P = P1;
    XMAGIC = M1;
}

/* ---- EALZC 1: a whole file in one JDLZ block (arc-src3) ------------------------------------------------------------------ */
static void ealzc(void)
{
    const vg_plugin *P1 = P;
    const char *M1 = XMAGIC;
    P = vg_plugin_find("EALZC", 1);
    XMAGIC = "VGEALZC1";
    CHECK(P != NULL && P->decode != NULL);
    if (!P) { P = P1; XMAGIC = M1; return; }
    unsigned char *d = malloc(30000);
    for (size_t i = 0; i < 30000; ++i) d[i] = (unsigned char)("bundle chunk solid texture "[(i * 7 + i / 33) % 27]);
    listing l;
    char err[256];
    ptest_buf cont, rec;
    {   /* EA's own block: the record a mode byte, its last literal and the piece table */
        ptest_buf x = ea_jdlz_block(d, 30000, 0x5A);
        CHECK(x.n > 16 && memcmp(x.p, "JDLZ", 4) == 0);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&r));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("ealzc-ea", x.p, x.n, NULL, &cont, &rec, 60));
        CHECK(member_is(&l, &cont, "data", d, 30000));
        xs_stats st = xrec_stats(&rec);
        CHECK(st.coded == 1 && st.raw == 0 && rec.n < 48 + 32);
        xdamaged_records(x.p, x.n, &cont, &rec, NULL);
        free_listing(&l); free(cont.p); free(rec.p);
        r.size = x.n - 1; CHECK(!P->recognise(&r));                 /* the block's size is not the file's */
        r.size = x.n;
        p32(x.p + 8, 0); CHECK(!P->recognise(&r)); p32(x.p + 8, 30000);
        x.p[4] = 3; CHECK(!P->recognise(&r)); x.p[4] = 2;
        CHECK(P->recognise(&r));
        free(x.p);
    }
    {   /* another encoder's block (this test's greedy writer): made again from its ops */
        ptest_buf x = jdlz_block(d, 30000);
        CHECK(round_trip("ealzc-ops", x.p, x.n, NULL, &cont, &rec, 30));
        xs_stats st = xrec_stats(&rec);
        CHECK(st.coded == 1 && st.raw == 0);
        CHECK(cont.n == 30000 && memcmp(cont.p, d, 30000) == 0);
        fuzz(x.p, x.n, NULL, 40);
        free(cont.p); free(rec.p); free(x.p);
    }
    free(d);
    P = P1;
    XMAGIC = M1;
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "-2")) { P = vg_plugin_find("EATPK", 2); XMAGIC = "VGEATPK2"; xreal_files(argc - 1, argv + 1); return PTEST_DONE(); }
    if (argc > 2 && !strcmp(argv[1], "-z")) { P = vg_plugin_find("EALZC", 1); XMAGIC = "VGEALZC1"; xreal_files(argc - 1, argv + 1); return PTEST_DONE(); }
    if (argc > 2 && !strcmp(argv[1], "-4")) { P = vg_plugin_find("EATPK", 4); XMAGIC = "VGEATPK3"; xreal_files(argc - 1, argv + 1); return PTEST_DONE(); }
    if (argc > 2 && !strcmp(argv[1], "-3")) { P = vg_plugin_find("EATPK", 3); XMAGIC = "VGEATPK3"; xreal_files(argc - 1, argv + 1); return PTEST_DONE(); }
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
    version3();
    version4();
    ealzc();
    for (int bad = 1; bad <= 2; ++bad) {
        ptest_buf x = { 0 };
        put_pack(&x, "VINYLS", bad);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, bad == 1 ? "outside the pack" : "24 a texture"));
        free_listing(&l); free(x.p);
    }
    return PTEST_DONE();
}
