/* test_stuffit.c - the STUFFIT plugin (src/plugins/stuffit.c) and its LZW and Huffman codecs (sitlzw.c, sithuff.c).
 * Codecs: LZW streams with clears and every kind of group padding made again from what the decoder gives back, whole and
 * piece by piece from the restart points; Huffman trees and codes. Plugin: a classic archive (a folder, a name with a
 * slash and a Mac OS Roman letter, LZW and Huffman forks of several pieces, a stored file, an Arsenic file with a
 * randomised block, an empty folder, an LZAH fork and an encrypted fork that stay in the record, an LZW fork with bytes
 * after its codes that is kept whole), made again bit for bit (whole, in pieces, at random places) with both forks as
 * members; a StuffIt 5 archive (folders, Arsenic forks of several blocks, a stored file, the folder chain's end); a
 * classic archive cut inside its last fork; not this plugin's (bad magic, header CRC, version); damaged archives and
 * records. Real archives on the command line. */
#include "ppc.h"
#include "sithuff.h"
#include "sitlzw.h"
#include "arsenic.h"

extern const vg_plugin vg_plugin_stuffit;

static inline void b8(ptest_buf *b, unsigned v) { w8(b, v); }
static inline void b16(ptest_buf *b, unsigned v) { w8(b, (v >> 8) & 0xFF); w8(b, v & 0xFF); }
static inline void b32(ptest_buf *b, uint32_t v) { b16(b, v >> 16); b16(b, v & 0xFFFF); }
static void put32be(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

static unsigned crc16arc(const unsigned char *p, size_t n)
{
    unsigned c = 0;
    for (size_t i = 0; i < n; ++i) { c ^= p[i]; for (int k = 0; k < 8; ++k) c = (c & 1) ? (c >> 1) ^ 0xA001u : c >> 1; }
    return c;
}

static uint32_t crc32z(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) { c ^= p[i]; for (int k = 0; k < 8; ++k) c = (c & 1) ? (c >> 1) ^ 0xEDB88320u : c >> 1; }
    return ~c;
}

/* ---- coders for the tests ------------------------------------------------------------------------------------------- */

typedef struct coded { unsigned char *p; size_t n; } coded;

static coded lzw_code(const uint8_t *d, size_t n, const uint64_t *clears, size_t ncl, const sitlzw_pad *pads, size_t np)
{
    coded c = { malloc(n * 2 + 64), 0 };
    sitlzw_piece pc = { clears, ncl, pads, np, 0, 0, NULL };
    c.n = sitlzw_encode(d, n, &pc, c.p, n * 2 + 64);
    CHECK(c.n != (size_t)-1);
    return c;
}

/* a Huffman tree from byte counts (two queues), written depth first as the stream begins */
static void tree_bits(sithuff_bw *w, const int *l, const int *r, int node)
{
    if (node < 256) { sithuff_bw_put(w, 1, 1); sithuff_bw_put(w, (uint64_t)node, 8); return; }
    sithuff_bw_put(w, 0, 1);
    tree_bits(w, l, r, l[node]);
    tree_bits(w, l, r, r[node]);
}

static coded huff_code(const uint8_t *d, size_t n)
{
    uint64_t f[512] = { 0 };
    int l[512], r[512], q[512], nq = 0;
    for (size_t i = 0; i < n; ++i) f[d[i]]++;
    for (int i = 0; i < 256; ++i) if (f[i]) q[nq++] = i;
    if (nq == 1) q[nq++] = (q[0] + 1) & 255;   /* two leaves at least: a real tree */
    int next = 256;
    while (nq > 1) {   /* the two least, by a plain scan */
        int a = 0;
        for (int i = 1; i < nq; ++i) if (f[q[i]] < f[q[a]]) a = i;
        int x = q[a]; q[a] = q[--nq];
        int b = 0;
        for (int i = 1; i < nq; ++i) if (f[q[i]] < f[q[b]]) b = i;
        int y = q[b];
        l[next] = x; r[next] = y; f[next] = f[x] + f[y];
        q[b] = next++;
    }
    coded c = { malloc(n * 3 + 1024), 0 };
    sithuff_bw w = { c.p, n * 3 + 1024, 0, 0 };
    tree_bits(&w, l, r, q[0]);
    sithuff_tree t;
    size_t tb;
    CHECK(sithuff_tree_read(c.p, (size_t)((w.bits + 7) / 8), &t, &tb) == 0 && tb == w.bits);
    CHECK(sithuff_put_codes(&w, &t, d, n) == 0 && !w.overflow);
    c.n = (size_t)((w.bits + 7) / 8);
    return c;
}

static coded ars_code(const uint8_t *d, size_t n, unsigned bb, int randomise)
{
    arsenic_block bl[1024];
    size_t nb = 0, i = 0, start = 0;
    uint64_t used = 0, cap = (1u << bb) - 40;
    while (i < n) {
        size_t j = i;
        while (j < n && d[j] == d[i] && j - i < 255) ++j;
        uint64_t w = j - i < 4 ? j - i : 5;
        if (used + w > cap) { memset(&bl[nb], 0, sizeof bl[nb]); bl[nb].dlen = i - start; bl[nb].primary = ARSENIC_ROW; bl[nb].rnd = (uint8_t)(randomise && nb == 1); ++nb; start = i; used = 0; }
        used += w;
        i = j;
    }
    memset(&bl[nb], 0, sizeof bl[nb]); bl[nb].dlen = n - start; bl[nb].primary = ARSENIC_ROW; bl[nb].rnd = (uint8_t)(randomise && nb == 1); ++nb;
    arsenic_params p = { bb, bl, nb, crc32z(d, n) };
    coded c = { malloc(n + n / 2 + 1024), 0 };
    uint64_t bits, db;
    CHECK(arsenic_encode(d, n, &p, c.p, n + n / 2 + 1024, &bits, &db) == 0);
    c.n = (size_t)((bits + 7) / 8);
    return c;
}

static void fill(uint8_t *d, size_t n, unsigned seed)
{
    uint64_t s = 0x9E3779B97F4A7C15ull * (seed + 1);
    size_t i = 0;
    while (i < n) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        size_t k = 1 + (size_t)(s % 300);
        if (k > n - i) k = n - i;
        unsigned t = (unsigned)(s >> 40) % 3;
        for (size_t j = 0; j < k; ++j) {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            d[i + j] = t == 0 ? (uint8_t)(s % 7) : t == 1 ? (uint8_t)("Warcraft III patch "[(i + j) % 19]) : (uint8_t)(s >> 24);
        }
        i += k;
    }
}

/* ---- the codecs ------------------------------------------------------------------------------------------------------ */

static void lzw_cases(void)
{
    size_t n = 400000;
    uint8_t *d = malloc(n), *o = malloc(n), *e = malloc(n * 2 + 64);
    fill(d, n, 1);
    uint64_t cl[3] = { 1000, 150000, 390000 };
    /* every padding kind: stale (compress's), zeros, and bytes of neither */
    sitlzw_pad pads[3];
    memset(pads, 0, sizeof pads);
    pads[1].kind = SITLZW_PAD_ZERO;
    pads[2].kind = SITLZW_PAD_BYTES;
    pads[2].n = 0;   /* (the encoder fills .bytes only up to the group's unused bytes; n is the decoder's account) */
    memset(pads[2].bytes, 0x5A, sizeof pads[2].bytes);
    coded c = lzw_code(d, n, cl, 3, pads, 3);
    uint64_t gcl[16], gsrc[16];
    size_t gpad[16];
    uint8_t gst[16][14];
    sitlzw_pad gp[64];
    sitlzw_info in = { gcl, gsrc, gpad, gst, 0, 16, gp, 0, 64, 0, 0 };
    size_t on;
    CHECK(sitlzw_decode(c.p, c.n, o, n, &on, &in) == 0 && on == n && memcmp(o, d, n) == 0);
    CHECK(in.nclears == 3 && gcl[0] == 1000 && gcl[1] == 150000 && gcl[2] == 390000 && in.used == c.n);
    size_t kinds[3] = { 0, 0, 0 };
    for (size_t i = 0; i < in.npads; ++i) kinds[gp[i].kind]++;
    fprintf(stderr, "  lzw: %zu clears, %zu early group ends (stale %zu, zero %zu, bytes %zu), %zu coded\n", in.nclears, in.npads, kinds[0], kinds[1], kinds[2], c.n);
    /* the first clear's group padding: kinds as given (stale, zero, bytes) when those groups end early */
    sitlzw_piece pc = { gcl, in.nclears, gp, in.npads, in.lastbits, 0, NULL };
    size_t k = sitlzw_encode(o, on, &pc, e, n * 2 + 64);
    CHECK(k == c.n && memcmp(e, c.p, k) == 0);
    /* piece by piece from the restart points */
    int pieces_ok = 1;
    for (size_t p = 0; p <= in.nclears && pieces_ok; ++p) {
        uint64_t s = p ? gsrc[p - 1] : 0, ds = p ? gcl[p - 1] : 0;
        int last = p == in.nclears;
        uint64_t es = last ? c.n : gsrc[p], de = last ? n : gcl[p];
        uint64_t rel = de - ds;
        size_t p0 = p ? gpad[p - 1] : 0, p1 = last ? in.npads : gpad[p];
        sitlzw_piece q = { last ? NULL : &rel, last ? 0 : 1, gp + p0, p1 - p0, last ? in.lastbits : 0, p > 0, p ? gst[p - 1] : NULL };
        size_t m = sitlzw_encode(o + ds, (size_t)(de - ds), &q, e, n * 2 + 64);
        pieces_ok = m == es - s && memcmp(e, c.p + s, m) == 0;
    }
    CHECK(pieces_ok);
    /* a known answer: this encoder's stream for fixed bytes, as made once it was checked bit for bit against StuffIt's
     * own (the groups, their padding, the widths, a dictionary filled before the clear, the clear) */
    {
        size_t kn0 = 60000;
        uint8_t *kd = malloc(kn0), *ko = malloc(2 * kn0);
        uint32_t ks = 12345;
        for (size_t i = 0; i < kn0; i++) {
            ks = ks * 1103515245u + 12345u;
            unsigned v = (ks >> 16) & 0xFF;
            kd[i] = (i / 97) % 3 == 0 ? (uint8_t)(v % 4) : (i / 97) % 3 == 1 ? (uint8_t)("StuffIt Arsenic "[i % 16]) : (uint8_t)v;
        }
        uint64_t kcl[1] = { 50000 };
        sitlzw_piece kp = { kcl, 1, NULL, 0, 0, 0, NULL };
        size_t kn = sitlzw_encode(kd, kn0, &kp, ko, 2 * kn0);
        CHECK(kn == 38923 && crc32z(ko, kn) == 0xE961220Du);
        free(kd); free(ko);
    }
    /* refused: clears out of order, outside the bytes */
    uint64_t bad[2] = { 500, 400 };
    sitlzw_piece pb = { bad, 2, NULL, 0, 0, 0, NULL };
    CHECK(sitlzw_encode(d, n, &pb, e, n * 2 + 64) == (size_t)-1);
    bad[0] = n + 1;
    pb.nclears = 1;
    CHECK(sitlzw_encode(d, n, &pb, e, n * 2 + 64) == (size_t)-1);
    /* a code past the dictionary: refused */
    unsigned char junk[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
    in.nclears = in.npads = 0;
    CHECK(sitlzw_decode(junk, 4, o, 100, &on, &in) != 0);
    free(c.p); free(d); free(o); free(e);
}

static void huff_cases(void)
{
    size_t n = 100000;
    uint8_t *d = malloc(n), *o = malloc(n);
    fill(d, n, 2);
    coded c = huff_code(d, n);
    sithuff_tree t;
    size_t tb, on;
    uint64_t eb;
    CHECK(sithuff_tree_read(c.p, c.n, &t, &tb) == 0);
    CHECK(sithuff_decode(&t, c.p, c.n, tb, o, n, &on, &eb) == 0 && on == n && memcmp(o, d, n) == 0);
    /* stopped at a bit, then on from there */
    size_t on2;
    uint64_t eb2;
    CHECK(sithuff_decode_to(&t, c.p, c.n, tb, 40000, o, n, &on, &eb) == 0 && eb >= 40000 && on < n);
    CHECK(sithuff_decode(&t, c.p, c.n, eb, o + on, n - on, &on2, &eb2) == 0 && on + on2 == n && memcmp(o, d, n) == 0);
    /* cut short: the whole codes only */
    CHECK(sithuff_decode(&t, c.p, c.n / 2, tb, o, n, &on, &eb) == 0 && on < n && on > n / 4 && eb <= (uint64_t)c.n / 2 * 8);
    /* a tree with a byte twice, a tree cut short */
    unsigned char twice[] = { 0x40, 0x20, 0x00 };   /* 0 1 00000000 1 00000000: leaf 0 twice */
    CHECK(sithuff_tree_read(twice, 3, &t, &tb) != 0);
    CHECK(sithuff_tree_read(c.p, 2, &t, &tb) != 0);
    free(c.p); free(d); free(o);
}

/* ---- archives ---------------------------------------------------------------------------------------------------------- */

/* a classic entry header (112 bytes, CRC filled) */
static void classic_hdr(ptest_buf *b, unsigned rm, unsigned dm, const char *name, uint32_t rl, uint32_t dl, uint32_t rc, uint32_t dc,
                        const uint8_t *rd, const uint8_t *dd)
{
    unsigned char h[112];
    memset(h, 0, sizeof h);
    h[0] = (unsigned char)rm; h[1] = (unsigned char)dm;
    size_t nl = strlen(name);
    h[2] = (unsigned char)nl;
    memcpy(h + 3, name, nl);
    memcpy(h + 66, "TEXTttxt", 8);
    put32be(h + 76, 0xB9599F1Du); put32be(h + 80, 0xB9599F1Du);
    put32be(h + 84, rl); put32be(h + 88, dl); put32be(h + 92, rc); put32be(h + 96, dc);
    unsigned rcrc = rd ? crc16arc(rd, rl) : 0, dcrc = dd ? crc16arc(dd, dl) : 0;
    h[100] = (unsigned char)(rcrc >> 8); h[101] = (unsigned char)rcrc; h[102] = (unsigned char)(dcrc >> 8); h[103] = (unsigned char)dcrc;
    unsigned hc = crc16arc(h, 110);
    h[110] = (unsigned char)(hc >> 8); h[111] = (unsigned char)hc;
    wbytes(b, h, 112);
}

static void classic_file(ptest_buf *b, const char *name, unsigned rm, const uint8_t *rd, size_t rl, coded rc, unsigned dm,
                         const uint8_t *dd, size_t dl, coded dc)
{
    classic_hdr(b, rm, dm, name, (uint32_t)rl, (uint32_t)dl, (uint32_t)rc.n, (uint32_t)dc.n, rd, dd);
    if (rc.n) wbytes(b, rc.p, rc.n);
    if (dc.n) wbytes(b, dc.p, dc.n);
}

static void classic_finish(ptest_buf *b, unsigned top)
{
    memcpy(b->p, "SIT!", 4);
    b->p[4] = (unsigned char)(top >> 8); b->p[5] = (unsigned char)top;
    put32be(b->p + 6, (uint32_t)b->n);
    memcpy(b->p + 10, "rLau", 4);
    b->p[14] = 2;
}

static int recog(const unsigned char *p, size_t n)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, p, n);
    return P->recognise(&r);
}

static void classic_cases(void)
{
    size_t n1 = 2600000, n2 = 3000000, n3 = 300000, n4 = 900000;
    uint8_t *d1 = malloc(n1), *d2 = malloc(n2), *d3 = malloc(n3), *d4 = malloc(n4), *d5 = malloc(5000);
    fill(d1, n1, 11); fill(d2, n2, 12); fill(d3, n3, 13); fill(d4, n4, 14); fill(d5, 5000, 15);
    /* a resource fork of LZW with clears far apart (pieces), a data fork of Huffman (pieces) */
    uint64_t cl[8] = { 700000, 1500000, 2200000, 2300000, 2350000, 2400000, 2450000, 2500000 };
    sitlzw_pad rp[8];   /* the clears' groups padded every way (zeros, bytes, compress's stale bytes), in turn */
    memset(rp, 0, sizeof rp);
    for (int i = 0; i < 8; ++i) {
        rp[i].kind = (uint8_t)(i % 3 == 0 ? SITLZW_PAD_ZERO : i % 3 == 1 ? SITLZW_PAD_BYTES : SITLZW_PAD_STALE);
        memset(rp[i].bytes, 0x40 + i, sizeof rp[i].bytes);
    }
    coded r1 = lzw_code(d1, n1, cl, 8, rp, 8), h2 = huff_code(d2, n2);
    coded none = { NULL, 0 }, st = { d5, 5000 };
    coded a3 = ars_code(d3, n3, 16, 1), a4 = ars_code(d4, n4, 17, 0);
    coded lz5 = lzw_code(d5, 5000, NULL, 0, NULL, 0);
    /* an LZW fork with 3 bytes after its codes: decoded, kept whole */
    coded lzj = { malloc(lz5.n + 3), lz5.n + 3 };
    memcpy(lzj.p, lz5.p, lz5.n);
    memcpy(lzj.p + lz5.n, "xyz", 3);
    ptest_buf b = { 0 };
    wbytes(&b, "SIT!\0\0\0\0\0\0rLau\2\0\0\0\0\0\0\0", 22);
    classic_hdr(&b, 32, 32, "Folder", 0, 0, 0, 0, NULL, NULL);
    classic_file(&b, "a/b \x8a", 2, d1, n1, r1, 3, d2, n2, h2);   /* "a/b ä" */
    classic_file(&b, "stored", 0, NULL, 0, none, 0, d5, 5000, st);
    classic_hdr(&b, 33, 33, "", 0, 0, 0, 0, NULL, NULL);
    classic_hdr(&b, 32, 32, "Empty", 0, 0, 0, 0, NULL, NULL);
    classic_hdr(&b, 33, 33, "", 0, 0, 0, 0, NULL, NULL);
    classic_file(&b, "arsenic", 15, d3, n3, a3, 15, d4, n4, a4);
    classic_file(&b, "lzah", 5, d5, 100, st, 0, d5, 5000, st);       /* LZAH: not decoded */
    classic_file(&b, "locked", 18, d5, 5000, lz5, 0, NULL, 0, none);  /* encrypted LZW: not decoded */
    classic_file(&b, "junk", 0, NULL, 0, none, 2, d5, 5000, lzj);
    classic_finish(&b, 4);
    CHECK(recog(b.p, b.n));
    ptest_buf c, r;
    char stats[256] = "";
    CHECK(round_trip("classic", b.p, b.n, &c, &r, 80, stats));
    fprintf(stderr, "  classic: %zu bytes, record %zu, content %zu (%s)\n", b.n, r.n, c.n, stats);
    listing l;
    char err[256] = "";
    CHECK(do_list(b.p, b.n, &l, err) == VG_OK);
    CHECK(l.order_ok && l.parents_ok);
    check_member(&l, &c, "Folder/a%2Fb \xc3\xa4", d2, n2);
    check_member(&l, &c, "Folder/a%2Fb \xc3\xa4.rsrc", d1, n1);
    check_member(&l, &c, "Folder/stored", d5, 5000);
    check_member(&l, &c, "arsenic", d4, n4);
    check_member(&l, &c, "arsenic.rsrc", d3, n3);
    check_member(&l, &c, "lzah", d5, 5000);
    check_member(&l, &c, "locked", d5, 0);
    check_member(&l, &c, "junk", d5, 5000);
    const lmember *em = find_member(&l, "Empty");
    CHECK(em && em->kind == VG_DIR);
    CHECK(find_member(&l, "lzah.rsrc") == NULL && find_member(&l, "locked.rsrc") == NULL);
    CHECK(l.n == 10);
    /* the coded forks are in the content, not the record: the record holds the LZAH and encrypted forks' bytes (5000
     * each), the junk fork kept (about lz5.n), headers and tables */
    CHECK(r.n < 5000 * 2 + lzj.n + 112 * 11 + 6000);
    CHECK(c.n == n1 + n2 + 5000 + n3 + n4 + 5000 + 5000);
    CHECK(strstr(stats, ", 1 kept") != NULL);
    free_listing(&l);
    free(c.p); free(r.p);
    fuzz_archive("classic", b.p, b.n, 6);
    fuzz_record("classic", b.p, b.n, 100);
    /* a small archive of every kind of fork, damaged many times */
    {
        ptest_buf s = { 0 };
        wbytes(&s, "SIT!\0\0\0\0\0\0rLau\2\0\0\0\0\0\0\0", 22);
        coded sl = lzw_code(d1, 3000, NULL, 0, NULL, 0), sh = huff_code(d2, 3000), sa = ars_code(d3, 3000, 10, 1);
        classic_hdr(&s, 32, 32, "F", 0, 0, 0, 0, NULL, NULL);
        classic_file(&s, "x", 2, d1, 3000, sl, 3, d2, 3000, sh);
        classic_hdr(&s, 33, 33, "", 0, 0, 0, 0, NULL, NULL);
        classic_file(&s, "y", 15, d3, 3000, sa, 0, d5, 300, (coded){ d5, 300 });
        classic_finish(&s, 2);
        CHECK(round_trip("small classic", s.p, s.n, &c, &r, 40, stats));
        CHECK(strstr(stats, ", 0 kept") != NULL);
        free(c.p); free(r.p);
        fuzz_archive("small classic", s.p, s.n, 300);
        fuzz_record("small classic", s.p, s.n, 300);
        free(sl.p); free(sh.p); free(sa.p); free(s.p);
    }

    /* cut inside the last fork: a Huffman data fork's whole codes are its member; an LZW fork cut is not decoded */
    ptest_buf t = { 0 };
    wbytes(&t, "SIT!\0\0\0\0\0\0rLau\2\0\0\0\0\0\0\0", 22);
    coded h5 = huff_code(d5, 5000);
    classic_file(&t, "cut", 2, d5, 5000, lz5, 3, d2, n2, h2);
    classic_finish(&t, 1);
    size_t cutn = t.n - h2.n / 3;
    CHECK(round_trip("cut", t.p, cutn, &c, &r, 40, NULL));
    CHECK(do_list(t.p, cutn, &l, err) == VG_OK);
    const lmember *cm = find_member(&l, "cut");
    CHECK(cm && cm->size > n2 / 2 && cm->size < n2 && memcmp(c.p + cm->at, d2, (size_t)cm->size) == 0);
    {   /* exactly the whole codes the cut fork holds */
        sithuff_tree ht;
        size_t htb, whole;
        uint64_t heb;
        uint8_t *tmp = malloc(n2);
        CHECK(sithuff_tree_read(h2.p, h2.n, &ht, &htb) == 0 && sithuff_decode(&ht, h2.p, h2.n - h2.n / 3, htb, tmp, n2, &whole, &heb) == 0);
        CHECK(cm && cm->size == whole);
        free(tmp);
    }
    check_member(&l, &c, "cut.rsrc", d5, 5000);
    free_listing(&l);
    free(c.p); free(r.p);
    ptest_buf t2 = { 0 };
    wbytes(&t2, "SIT!\0\0\0\0\0\0rLau\2\0\0\0\0\0\0\0", 22);
    classic_file(&t2, "cut2", 3, d5, 5000, h5, 2, d1, n1, r1);
    classic_finish(&t2, 1);
    CHECK(round_trip("cut LZW", t2.p, t2.n - 1000, &c, &r, 20, NULL));
    CHECK(do_list(t2.p, t2.n - 1000, &l, err) == VG_OK && l.n == 1 && find_member(&l, "cut2.rsrc"));
    free_listing(&l);
    free(c.p); free(r.p);

    /* not this plugin's */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n); x[10] = 'X';
    CHECK(!recog(x, b.n) && do_list(x, b.n, &l, err) != VG_OK);
    free_listing(&l);
    memcpy(x, b.p, b.n); x[22 + 50] ^= 1;   /* the first entry's header CRC */
    CHECK(!recog(x, b.n));
    memcpy(x, b.p, b.n); memcpy(x, "SIT?", 4);
    CHECK(!recog(x, b.n));
    free(x);
    free(r1.p); free(h2.p); free(a3.p); free(a4.p); free(lz5.p); free(lzj.p); free(h5.p);
    free(b.p); free(t.p); free(t2.p);
    free(d1); free(d2); free(d3); free(d4); free(d5);
}

/* StuffIt 5 entries */
static size_t sit5_folder(ptest_buf *b, const char *name, uint32_t prev, uint32_t parent, uint32_t first, unsigned count)
{
    size_t at = b->n, nl = strlen(name);
    b32(b, 0xA5A5A5A5u); b8(b, 1); b8(b, 0); b16(b, (unsigned)(48 + nl)); b8(b, 0); b8(b, 0x40);
    b32(b, 0xB9599F1Du); b32(b, 0xB9599F1Du); b32(b, prev); b32(b, 0); b32(b, parent); b16(b, (unsigned)nl); b16(b, 0);
    b32(b, first); b32(b, 0); b16(b, 0); b16(b, 0); b16(b, count);
    wbytes(b, name, nl);
    if (first != 0xFFFFFFFFu) for (int i = 0; i < 36; ++i) b8(b, i == 4 ? 0x80 : 0);
    return at;
}

static size_t sit5_file(ptest_buf *b, const char *name, uint32_t prev, uint32_t parent, unsigned dm, size_t dl, coded dc,
                        int has_r, unsigned rm, size_t rl, coded rc)
{
    size_t at = b->n, nl = strlen(name);
    b32(b, 0xA5A5A5A5u); b8(b, 1); b8(b, 0); b16(b, (unsigned)(48 + nl)); b8(b, 0); b8(b, 0);
    b32(b, 0xB9599F1Du); b32(b, 0xB9599F1Du); b32(b, prev); b32(b, 0); b32(b, parent); b16(b, (unsigned)nl); b16(b, 0);
    b32(b, (uint32_t)dl); b32(b, (uint32_t)dc.n); b16(b, 0); b16(b, 0); b8(b, dm); b8(b, 0);
    wbytes(b, name, nl);
    b16(b, has_r ? 1 : 0); b16(b, 0); wbytes(b, "APPLBNu2", 8); b16(b, 0x0100);
    for (int i = 0; i < 22; ++i) b8(b, 0);
    if (has_r) { b32(b, (uint32_t)rl); b32(b, (uint32_t)rc.n); b16(b, 0); b16(b, 0); b8(b, rm); b8(b, 0); }
    if (has_r && rc.n) wbytes(b, rc.p, rc.n);
    if (dc.n) wbytes(b, dc.p, dc.n);
    return at;
}

static void set_next(ptest_buf *b, size_t entry, size_t next) { put32be(b->p + entry + 22, (uint32_t)next); }

static void sit5_cases(void)
{
    size_t n1 = 700000, n2 = 40000, n3 = 3000;
    uint8_t *d1 = malloc(n1), *d2 = malloc(n2), *d3 = malloc(n3);
    fill(d1, n1, 21); fill(d2, n2, 22); fill(d3, n3, 23);
    coded a1 = ars_code(d1, n1, 17, 1), a2 = ars_code(d2, n2, 12, 0), s3 = { d3, n3 }, none = { NULL, 0 };
    ptest_buf b = { 0 };
    char head[100];
    memset(head, 0, sizeof head);
    memcpy(head, "StuffIt (c)1997-2001 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n", 80);
    head[80] = 0x1A; head[82] = 5; head[83] = 0x10;
    wbytes(&b, head, 100);
    wbytes(&b, "\x0d\xa5\xa5Reserved\xa5\xa5\x00\xa5\xa5\xa5\xa5", 14);   /* (to 114, as StuffIt writes) */
    size_t f0 = sit5_folder(&b, "Warcraft III", 0, 0, 0, 2);
    size_t e1 = sit5_file(&b, "BNUpdate", 0, (uint32_t)f0, 15, n2, a2, 1, 15, n1, a1);
    size_t e2 = sit5_file(&b, "Patch.txt", (uint32_t)e1, (uint32_t)f0, 0, n3, s3, 0, 0, 0, none);
    size_t e3 = sit5_folder(&b, "", (uint32_t)e2, (uint32_t)f0, 0xFFFFFFFFu, 0);   /* the folder chain's end */
    set_next(&b, e1, e2);
    set_next(&b, e2, e3);
    put32be(b.p + f0 + 34, (uint32_t)e1);
    put32be(b.p + 84, (uint32_t)b.n);
    put32be(b.p + 88, 114);
    b.p[92] = 0; b.p[93] = 1;
    put32be(b.p + 94, (uint32_t)f0);
    CHECK(recog(b.p, b.n));
    ptest_buf c, r;
    char stats[256] = "";
    CHECK(round_trip("stuffit 5", b.p, b.n, &c, &r, 80, stats));
    CHECK(strstr(stats, ", 0 kept") != NULL);
    listing l;
    char err[256] = "";
    CHECK(do_list(b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    check_member(&l, &c, "Warcraft III/BNUpdate", d2, n2);
    check_member(&l, &c, "Warcraft III/BNUpdate.rsrc", d1, n1);
    check_member(&l, &c, "Warcraft III/Patch.txt", d3, n3);
    CHECK(l.n == 4);
    CHECK(r.n < 112 * 4 + 1500);
    fprintf(stderr, "  stuffit 5: %zu bytes, record %zu, content %zu\n", b.n, r.n, c.n);
    free_listing(&l);
    free(c.p); free(r.p);
    fuzz_archive("stuffit 5", b.p, b.n, 40);
    fuzz_record("stuffit 5", b.p, b.n, 200);
    /* another version byte, a loop of entries: refused */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n); x[82] = 6;
    CHECK(!recog(x, b.n));
    memcpy(x, b.p, b.n); put32be(x + e2 + 22, (uint32_t)e1);   /* Patch.txt's next is BNUpdate again */
    put32be(x + f0 + 46 - 0, 0);
    x[f0 + 46] = 0; x[f0 + 47] = 200;                            /* and the folder says 200 entries */
    CHECK(do_list(x, b.n, &l, err) != VG_OK);
    free_listing(&l);
    free(x);
    free(a1.p); free(a2.p); free(b.p);
    free(d1); free(d2); free(d3);
}

int main(int argc, char **argv)
{
    P = &vg_plugin_stuffit;
    lzw_cases();
    huff_cases();
    classic_cases();
    sit5_cases();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    return PTEST_DONE();
}
