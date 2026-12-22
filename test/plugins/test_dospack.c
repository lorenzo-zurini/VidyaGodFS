/* test_dospack.c - the LZEXE codec (src/plugins/lzexe.c) and the LZEXE plugin (src/plugins/dospack.c). The codec: a
 * known answer made by an independent reference (a Python model of LZEXE's encoder, checked against 25 real programs),
 * round trips (runs past 253, matches at every distance class, segment changes, the end), and what decode refuses. The
 * plugin: programs packed here in 0.91 and 0.90 layouts (relocations, an overlay, segment changes), a stream LZEXE does
 * not make (kept: the per-member fallback), hostile files and records (ppc.h), and what is not this format. Then real
 * files given on the command line. PKLITE (arc-small3-c): the codec's round trips in both models (corrections, a
 * segment change), programs packed here in the small and the large model (relocations, an overlay), and corrections.
 */
#include <zlib.h>

#include "lzexe.h"
#include "pklite.h"
#include "ppc.h"

static const unsigned char KAT[] = {
    0xBF, 0xFF, 0x4C, 0x5A, 0x45, 0x58, 0x45, 0x20, 0xFA, 0xF8, 0x0B, 0x00, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0xFF, 0xFF, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12,
    0x13, 0x14, 0x15, 0x16, 0xFF, 0xFF, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0xF5, 0xFC, 0x27, 0x00, 0xFF, 0xF8, 0xFC, 0xFF, 0xF8, 0x2D,
    0x61, 0x62, 0x63, 0xFD, 0x64, 0xFF, 0xFE, 0xFF, 0xFF, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9, 0xF8, 0xF7,
    0xF6, 0xF5, 0xF4, 0xF3, 0xF2, 0xF1, 0xF0, 0xEF, 0xEE, 0xFF, 0xFF, 0xED, 0xEC, 0xEB, 0xEA, 0xE9,
    0xE8, 0xE7, 0xE6, 0xE5, 0xE4, 0xE3, 0xE2, 0xE1, 0xE0, 0xDF, 0xDE, 0xFF, 0xFF, 0xDD, 0xDC, 0xDB,
    0xDA, 0xD9, 0xD8, 0xD7, 0xD6, 0xD5, 0xD4, 0xD3, 0xD2, 0xD1, 0xD0, 0xCF, 0xCE, 0xFF, 0xFF, 0xCD,
    0xCC, 0xCB, 0xCA, 0xC9, 0xC8, 0xC7, 0xC6, 0xC5, 0xC4, 0xC3, 0xC2, 0xC1, 0xC0, 0xBF, 0xBE, 0xFF,
    0xFF, 0xBD, 0xBC, 0xBB, 0xBA, 0xB9, 0xB8, 0xB7, 0xB6, 0xB5, 0xB4, 0xB3, 0xB2, 0xB1, 0xB0, 0xAF,
    0xAE, 0xFF, 0xFF, 0xAD, 0xAC, 0xAB, 0xAA, 0xA9, 0xA8, 0xA7, 0xA6, 0xA5, 0xA4, 0xA3, 0xA2, 0xA1,
    0xA0, 0x9F, 0x9E, 0xFF, 0xFF, 0x9D, 0x9C, 0x9B, 0x9A, 0x99, 0x98, 0x97, 0x96, 0x95, 0x94, 0x93,
    0x92, 0x91, 0x90, 0x8F, 0x8E, 0xFF, 0xFF, 0x8D, 0x8C, 0x8B, 0x8A, 0x89, 0x88, 0x87, 0x86, 0x85,
    0x84, 0x83, 0x82, 0x81, 0x80, 0x7F, 0x7E, 0xFF, 0xFF, 0x7D, 0x7C, 0x7B, 0x7A, 0x79, 0x78, 0x77,
    0x76, 0x75, 0x74, 0x73, 0x72, 0x71, 0x70, 0x6F, 0x6E, 0xFF, 0xFF, 0x6D, 0x6C, 0x6B, 0x6A, 0x69,
    0x68, 0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61, 0x60, 0x5F, 0x5E, 0xFF, 0xFF, 0x5D, 0x5C, 0x5B,
    0x5A, 0x59, 0x58, 0x57, 0x56, 0x55, 0x54, 0x53, 0x52, 0x51, 0x50, 0x4F, 0x4E, 0xFF, 0xFF, 0x4D,
    0x4C, 0x4B, 0x4A, 0x49, 0x48, 0x47, 0x46, 0x45, 0x44, 0x43, 0x42, 0x41, 0x40, 0x3F, 0x3E, 0xFF,
    0xFF, 0x3D, 0x3C, 0x3B, 0x3A, 0x39, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0x30, 0x2F,
    0x2E, 0xFF, 0xFF, 0x2D, 0x2C, 0x2B, 0x2A, 0x29, 0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21,
    0x20, 0x1F, 0x1E, 0xFF, 0xFF, 0x1D, 0x1C, 0x1B, 0x1A, 0x19, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13,
    0x12, 0x11, 0x10, 0x0F, 0x0E, 0xFF, 0x5F, 0x0D, 0x0C, 0x0B, 0x0A, 0x09, 0x08, 0x07, 0x06, 0x05,
    0x04, 0x03, 0x02, 0x01, 0x00, 0x00, 0xF8, 0xFC, 0x2F, 0x00, 0x00, 0xF9, 0x78, 0x79, 0x7A, 0x00,
    0xF0, 0x00
};

static size_t kat_input(unsigned char *x)
{
    size_t n = 0;
    for (int r = 0; r < 3; ++r) { memcpy(x + n, "LZEXE ", 6); n += 6; }
    for (int i = 0; i < 40; ++i) x[n++] = (unsigned char)i;
    memset(x + n, 0, 300); n += 300;
    memcpy(x + n, "abcabcabd", 9); n += 9;
    for (int r = 0; r < 2; ++r) for (int i = 255; i >= 0; --i) x[n++] = (unsigned char)i;
    memcpy(x + n, "xyz", 3); n += 3;
    return n;
}

static unsigned char D[400000];

static void round_codec(const char *label, const unsigned char *d, size_t n, const uint32_t *segs, size_t ns)
{
    size_t cap = 2 * n + 64, made = 0, used = 0, ns2 = 0;
    unsigned char *s = malloc(cap), *o = malloc(n + 1);
    uint32_t g[LZEXE_MAX_SEGS];
    size_t len = lzexe_encode(d, n, segs, ns, s, cap);
    int ok = len != SIZE_MAX && lzexe_decode(s, len, o, n + 1, &made, &used, g, &ns2) == 0 && made == n && used == len &&
             memcmp(o, d, n) == 0 && ns2 == ns && (ns == 0 || memcmp(g, segs, ns * sizeof *g) == 0);
    CHECK(ok);
    if (!ok) fprintf(stderr, "  %s: does not round trip\n", label);
    if (len != SIZE_MAX && len > 1) CHECK(lzexe_encode(d, n, segs, ns, s, len - 1) == SIZE_MAX);
    free(s); free(o);
}

static void case_codec(void)
{
    unsigned char x[1000], o[1000], s[1200];
    size_t n = kat_input(x), made, used, ns;
    CHECK(n == 882);
    CHECK(lzexe_encode(x, n, NULL, 0, s, sizeof s) == sizeof KAT && memcmp(s, KAT, sizeof KAT) == 0);
    CHECK(lzexe_decode(KAT, sizeof KAT, o, sizeof o, &made, &used, NULL, &ns) == 0 && made == n && used == sizeof KAT && ns == 0 && memcmp(o, x, n) == 0);
    /* refusals: the stream cut, too little room, a match before the start */
    CHECK(lzexe_decode(KAT, sizeof KAT - 1, o, sizeof o, &made, &used, NULL, &ns) == -1);
    CHECK(lzexe_decode(KAT, sizeof KAT, o, n - 1, &made, &used, NULL, &ns) == -1);
    const unsigned char before[6] = { 0x00, 0x00, 0xFF, 0, 0, 0 };   /* a short match first: nothing to copy from */
    CHECK(lzexe_decode(before, sizeof before, o, sizeof o, &made, &used, NULL, &ns) == -1);
    /* a second known answer (its length and CRC-32): 9000 bytes where a 12-byte pattern repeats 8000 bytes back (past
     * LZEXE's 7939: literals) and the last two bytes match both 50 and 1000 bytes back, the far one going on into what
     * the ring holds past the end (the bytes 8192 before): LZEXE takes the far one, cut to 2 bytes more than 255 back,
     * so two literals */
    {
        unsigned char *y = malloc(9000), *z = malloc(12000);
        uint32_t st = 1;
        for (int i = 0; i < 9000; ++i) { st = st * 1103515245u + 12345u; y[i] = (unsigned char)((st >> 16) % 64); }
        for (int i = 0; i < 12; ++i) y[300 + i] = y[8300 + i] = (unsigned char)(200 + i);
        y[8998] = 250; y[8999] = 251;
        y[8948] = 250; y[8949] = 251; y[8950] = (unsigned char)((y[808] + 1) % 64 ? (y[808] + 1) % 64 : 1);
        y[7998] = 250; y[7999] = 251; memcpy(y + 8000, y + 808, 10);
        const size_t zl = lzexe_encode(y, 9000, NULL, 0, z, 12000);
        CHECK(zl == 9611 && crc32(0, z, 9611) == 0xd349abdau);
        free(y); free(z);
    }
    /* round trips */
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(i % 9000 < 3000 ? (i / 7) & 3 : rnd() % 50);
    memset(D + 1000, 0x5A, 2000);   /* (a run past 253) */
    round_codec("mixed", D, 120000, NULL, 0);
    /* segment changes stand between items: each moved on to the first place that is one (two at one place too) */
    uint32_t segs[3] = { 40961, 81977, 81977 };
    unsigned char *tmp = malloc(300000);
    for (int k = 0; k < 2; ++k)
        while (lzexe_encode(D, 100000, segs, (size_t)k + 1, tmp, 300000) == SIZE_MAX) { segs[k]++; if (k == 1) segs[2] = segs[1]; }
    free(tmp);
    round_codec("segments", D, 100000, segs, 3);
    round_codec("noise", D + 200000, 30000, NULL, 0);
    round_codec("tiny", D, 1, NULL, 0);
    round_codec("empty", D, 0, NULL, 0);
}

/* ---- the plugin ---- */

/* an LZEXE program: header (2 paragraphs), the stream of img, padding, the decompressor's segment (16 info bytes, code
 * bytes up to the relocation table, the table), an overlay; v91 or 0.90; foreign: the stream as literals only (decodes
 * the same, not what LZEXE makes) */
static ptest_buf make_lzexe(const unsigned char *img, size_t n, int v91, const uint32_t *rel, size_t nrel, size_t overlay, int foreign,
                            const uint32_t *segs, size_t ns)
{
    ptest_buf a = { 0 };
    unsigned char *s = malloc(3 * n + 64);
    size_t sl;
    if (!foreign) sl = lzexe_encode(img, n, segs, ns, s, 3 * n + 64);
    else {   /* every byte a literal: 16 flag bits of 1 then 16 bytes, ... then the end */
        sl = 0;
        size_t wp = 0; unsigned c = 0;
        s[0] = s[1] = 0; sl = 2;
        for (size_t i = 0; i <= n; ++i) {
            if (i == n) { /* the end: 0 1, 00 F0 00 */
                for (int b = 0; b < 2; ++b) { if (b == 1) s[wp + (c >> 3)] |= (unsigned char)(1u << (c & 7)); if (++c == 16) { c = 0; wp = sl; s[sl++] = 0; s[sl++] = 0; } }
                s[sl++] = 0; s[sl++] = 0xF0; s[sl++] = 0;
                break;
            }
            s[wp + (c >> 3)] |= (unsigned char)(1u << (c & 7));
            if (++c == 16) { c = 0; wp = sl; s[sl++] = 0; s[sl++] = 0; }
            s[sl++] = img[i];
        }
    }
    const size_t cs_para = (sl + 15) / 16, code = v91 ? 0x158 : 0x19D;
    ptest_buf t = { 0 };
    if (v91) {
        uint32_t seg = 0, off = 0;
        for (size_t i = 0; i < nrel; ++i) {
            uint32_t ro = rel[i] & 0xFFFF, rs = rel[i] >> 16;
            uint32_t lin = rs * 16 + ro, cur = seg * 16 + off, d = lin - cur;
            while (d > 0xFFFF) { w8(&t, 0); w16(&t, 0); seg += 0x0FFF; cur = seg * 16 + off; d = lin - cur; }
            if (d >= 1 && d < 256) w8(&t, d); else { w8(&t, 0); w16(&t, d); }
            off += d; seg += (off & ~0x0Fu) >> 4; off &= 0x0F;
        }
        w8(&t, 0); w16(&t, 1);
    } else {
        for (uint32_t g = 0; g < 16; ++g) {
            size_t c = 0;
            for (size_t i = 0; i < nrel; ++i) if ((rel[i] >> 16) == g * 0x1000) ++c;
            w16(&t, (unsigned)c);
            for (size_t i = 0; i < nrel; ++i) if ((rel[i] >> 16) == g * 0x1000) w16(&t, rel[i] & 0xFFFF);
        }
    }
    const size_t load = 32 + cs_para * 16 + code + t.n;
    w8(&a, 'M'); w8(&a, 'Z'); w16(&a, (unsigned)(load % 512)); w16(&a, (unsigned)((load + 511) / 512)); w16(&a, 0); w16(&a, 2);
    w16(&a, 100); w16(&a, 0xFFFF); w16(&a, 0x500); w16(&a, 0x80); w16(&a, 0); w16(&a, 0x0E); w16(&a, (unsigned)cs_para); w16(&a, 0x1C); w16(&a, 0);
    wbytes(&a, v91 ? "LZ91" : "LZ09", 4);
    wbytes(&a, s, sl);
    while (a.n % 16) w8(&a, 0);
    w16(&a, 0x100); w16(&a, 0); w16(&a, 0x200); w16(&a, 0x700); w16(&a, (unsigned)cs_para); w16(&a, 0x150); w16(&a, (unsigned)(code + t.n)); w16(&a, 0xE06);
    for (size_t i = 16; i < code; ++i) w8(&a, (unsigned)(i * 13));
    wbytes(&a, t.p, t.n);
    for (size_t i = 0; i < overlay; ++i) w8(&a, (unsigned)i);
    free(t.p); free(s);
    return a;
}

static void check_unpacked(const listing *l, const ptest_buf *c, const unsigned char *img, size_t n, const uint32_t *rel, size_t nrel)
{
    const lmember *m = find_member(l, "unpacked.exe");
    CHECK(m != NULL);
    if (!m) return;
    const unsigned char *e = c->p + m->at;
    const size_t hb = (0x1C + 4 * nrel + 15) / 16 * 16;
    CHECK(m->size == hb + n && e[0] == 'M' && e[1] == 'Z' && g32(e + 6) % 65536 == nrel && (size_t)(e[8] | e[9] << 8) * 16 == hb);
    CHECK(memcmp(e + hb, img, n) == 0);
    /* (0.91 keeps a relocation's place, not its segment and offset: compared as linear addresses) */
    for (size_t i = 0; i < nrel; ++i) {
        const uint32_t off = (uint32_t)(e[0x1C + 4 * i] | e[0x1D + 4 * i] << 8), seg = (uint32_t)(e[0x1E + 4 * i] | e[0x1F + 4 * i] << 8);
        CHECK(seg * 16 + off == (rel[i] >> 16) * 16 + (rel[i] & 0xFFFF));
    }
    CHECK((e[0x14] | e[0x15] << 8) == 0x100 && (e[0x0E] | e[0x0F] << 8) == 0x700 && (e[0x10] | e[0x11] << 8) == 0x200);
}

static void case_lzexe(void)
{
    P = vg_plugin_find("LZEXE", 1);
    CHECK(P && !P->nsides && P->decode);
    const uint32_t rel[5] = { 0x0003u, 0x00010012u, 0x00010013u | 0, 0x2000FFF0u, 0x30000004u };
    const uint32_t segs[1] = { 50000 };
    char err[256], stats[256] = "";
    for (int v91 = 1; v91 >= 0; --v91) {
        uint32_t r[5];
        memcpy(r, rel, sizeof r);
        if (!v91) { r[1] = 0x00000012u; r[2] = 0x10000013u; r[3] = 0x2000FFF0u; r[4] = 0x30000004u; }
        ptest_buf a = make_lzexe(D, 90000, v91, r, 5, v91 ? 333 : 0, 0, segs, 1);
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        CHECK(P->recognise(&rd));
        listing l;
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == (v91 ? 2u : 1u));
        ptest_buf c, rec;
        CHECK(round_trip(v91 ? "lz91" : "lz09", a.p, a.n, &c, &rec, 60, stats));
        if (!strstr(stats, "5 relocations, 1 segment changes, the stream made again")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        check_unpacked(&l, &c, D, 90000, r, 5);
        if (v91) {
            const lmember *o = find_member(&l, "overlay.bin");
            CHECK(o && o->size == 333 && o->where == VG_IN_CONTENT && c.p[o->at + 7] == 7);
        }
        free_listing(&l);
        free(c.p); free(rec.p);
        a.p[0x1F] = v91 ? '2' : '8';                  /* ("LZ92", "LZ08": not LZEXE's) */
        rd = ptest_reader(&m, a.p, a.n);
        CHECK(!P->recognise(&rd));
        a.p[0x1F] = v91 ? '1' : '9';
        fuzz_archive(v91 ? "lz91" : "lz09", a.p, a.n, 60);
        fuzz_record(v91 ? "lz91" : "lz09", a.p, a.n, 150);
        free(a.p);
    }
    /* a stream LZEXE does not make: kept, the program still unpacked */
    ptest_buf f = make_lzexe(D, 5000, 1, rel, 2, 0, 1, NULL, 0);
    listing l;
    ptest_buf c, rec;
    CHECK(do_list(f.p, f.n, &l, err) == VG_OK);
    CHECK(round_trip("foreign", f.p, f.n, &c, &rec, 40, stats));
    if (!strstr(stats, "the stream kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_unpacked(&l, &c, D, 5000, rel, 2);
    free_listing(&l);
    free(c.p); free(rec.p);
    /* not this format: another signature, a decompressor segment past the load image, a relocation table that does not end */
    ptest_mem m;
    f.p[0x1F] = '2';
    vg_reader rd = ptest_reader(&m, f.p, f.n);
    CHECK(!P->recognise(&rd));
    f.p[0x1E] = '0'; f.p[0x1F] = '8';                 /* ("LZ08") */
    rd = ptest_reader(&m, f.p, f.n);
    CHECK(!P->recognise(&rd));
    f.p[0x1E] = '9'; f.p[0x1F] = '1';
    f.p[0x16] ^= 0x40;
    rd = ptest_reader(&m, f.p, f.n);
    CHECK(!P->recognise(&rd));
    f.p[0x16] ^= 0x40;
    rd = ptest_reader(&m, f.p, f.n - 3);
    CHECK(!P->recognise(&rd));
    rd = ptest_reader(&m, f.p, f.n);
    CHECK(P->recognise(&rd));
    free(f.p);
}

/* ---- PKLITE (arc-small3-c) ---- */

/* a PKLITE program: version ver (0x010F small, 0x310C large extra), the header (2 paragraphs; 0x1E the signature), a
 * decompressor of the version's length (filler bytes), the stream of img (with fixes), the trailer (relocations, SS, SP,
 * CS, IP), an overlay */
static ptest_buf make_pk(unsigned ver, const unsigned char *img, size_t n, const pkl_fix *fx, size_t nfx, const uint32_t *segs, size_t ns,
                         const uint32_t *rel, size_t nrel, size_t overlay)
{
    const unsigned flags = ver == 0x010F ? 0 : PKL_LARGE | PKL_EXTRA, data = ver == 0x010F ? 0x1CD : 0x290;
    unsigned char *s = malloc(3 * n + 64);
    size_t sl = pkl_encode(flags, img, n, fx, nfx, segs, ns, s, 3 * n + 64);
    ptest_buf t = { 0 };
    if (flags & PKL_LARGE) {
        uint32_t seg = 0;
        for (size_t i = 0; i < nrel;) {
            while ((rel[i] >> 16) != seg) { w16(&t, 0); seg += 0x0FFF; }
            size_t j = i;
            while (j < nrel && (rel[j] >> 16) == seg) ++j;
            w16(&t, (unsigned)(j - i));
            for (; i < j; ++i) w16(&t, rel[i] & 0xFFFF);
        }
        w16(&t, 0xFFFF);
    } else {
        for (size_t i = 0; i < nrel; ++i) { w8(&t, 1); w16(&t, rel[i] >> 16); w16(&t, rel[i] & 0xFFFF); }
        w8(&t, 0);
    }
    w16(&t, 0x700); w16(&t, 0x200); w16(&t, 0); w16(&t, 0x100);
    const size_t load = 32 + data + sl + t.n;
    ptest_buf a = { 0 };
    w8(&a, 'M'); w8(&a, 'Z'); w16(&a, (unsigned)(load % 512)); w16(&a, (unsigned)((load + 511) / 512)); w16(&a, 1); w16(&a, 2);
    w16(&a, 100); w16(&a, 0xFFFF); w16(&a, 0x500); w16(&a, 0x80); w16(&a, 0); w16(&a, 0x100); w16(&a, 0xFFF0); w16(&a, 0x1C); w16(&a, 0);
    w16(&a, ver); wbytes(&a, "PKLITE Copr.", 12);
    while (a.n < 32 + data) w8(&a, (unsigned)(a.n * 7));
    wbytes(&a, s, sl); wbytes(&a, t.p, t.n);
    for (size_t i = 0; i < overlay; ++i) w8(&a, (unsigned)i);
    free(s); free(t.p);
    return a;
}

static void case_pklite(void)
{
    /* known answers of PKLITE's parse: "bcdabXXabcd": at 7 a 2-byte match ("ab"), at 8 a 3-byte one ("bcd"): a literal,
     * then the 3-byte match (flag word 0xDF00: 8 literals, a match, length code 11, high byte 0); and a 3-byte pattern
     * repeated 8192 bytes on (one more than PKLITE's window): literals (the stream's length and CRC-32) */
    {
        static const unsigned char want[14] = { 0x00, 0xDF, 0x6D, 0x6D, 0x69, 0x6D, 0x69, 0x52, 0x51, 0x69, 0x08, 0x01, 0x00, 0xFF };
        unsigned char s[20000];
        CHECK(pkl_encode(PKL_LARGE | PKL_EXTRA, (const unsigned char *)"bcdabXXabcd", 11, NULL, 0, NULL, 0, s, sizeof s) == 14 && memcmp(s, want, 14) == 0);
        unsigned char *w = calloc(8200, 1);
        for (int i = 0; i < 8200; ++i) w[i] = (unsigned char)(i * 7 % 251 + (i / 251) % 3);
        memcpy(w, "QZJ", 3); memcpy(w + 8192, "QZJ", 3);
        const size_t l = pkl_encode(PKL_LARGE | PKL_EXTRA, w, 8195, NULL, 0, NULL, 0, s, sizeof s);
        CHECK(l == 402 && crc32(0, s, 402) == 0x25f42200u);
        free(w);
        /* a 9-byte and a 10-byte match: the large model's 5-bit length codes (01011: 9; 01100: 10), checked bit by bit
         * against the decompressor's tables (the first flag word 0xEA00: nine literals, then 1 01 0 1 1) */
        static const unsigned char want9[31] = { 0x00, 0xEA, 0x4E, 0x4C, 0x4E, 0x48, 0x4E, 0x4C, 0x4E, 0x40, 0x4E, 0x00, 0xD0, 0x09, 0x2C, 0x3E,
                                                 0x3C, 0x3E, 0x38, 0x3E, 0x3C, 0x3E, 0x30, 0x3E, 0x3C, 0x20, 0xD4, 0x01, 0x0B, 0x29, 0xFF };
        CHECK(pkl_encode(PKL_LARGE | PKL_EXTRA, (const unsigned char *)"ABCDEFGHIABCDEFGHI#0123456789$0123456789%", 41, NULL, 0, NULL, 0, s, sizeof s) == 31 &&
              memcmp(s, want9, 31) == 0);
    }
    /* the codec: round trips in both models, with corrections that force other items, and segment changes */
    for (int large = 0; large <= 1; ++large) {
        const unsigned flags = large ? PKL_LARGE | PKL_EXTRA : 0;
        const size_t n = 60000;
        unsigned char *s = malloc(3 * n), *o = malloc(n + 10);
        pkl_fix fx[3] = { { 5, 0, 0 }, { 100, 0, 0 }, { 0, 0, 0 } };   /* (literals where the predictor takes matches: always valid) */
        uint32_t segs[1] = { 0 };
        /* (a segment change between items: the first place the encoder puts one) */
        while (pkl_encode(flags, D, n, fx, 3, segs, large ? 1u : 0u, s, 3 * n) == SIZE_MAX && segs[0] < n) segs[0] += 1;
        size_t sl = pkl_encode(flags, D, n, fx, 3, segs, large ? 1u : 0u, s, 3 * n), made, used, ns, nf = 100;
        uint32_t g[PKL_MAX_SEGS];
        pkl_fix got[100];
        CHECK(sl != SIZE_MAX && pkl_decode(flags, s, sl, o, n + 10, &made, &used, g, &ns, got, &nf) == 0 && made == n && used == sl && memcmp(o, D, n) == 0);
        const size_t re = pkl_encode(flags, o, made, got, nf, g, ns, s, 3 * n);
        CHECK(ns == (large ? 1u : 0u) && re == sl);
        if (ns != (large ? 1u : 0u) || re != sl) fprintf(stderr, "  codec %d: ns %zu nf %zu re %zu sl %zu\n", large, ns, nf, re, sl);
        free(s); free(o);
    }
    P = vg_plugin_find("PKLITE", 1);
    CHECK(P && !P->nsides && P->decode);
    const uint32_t rel[4] = { 0x0003u, 0x00000012u, 0x0FFF0004u, 0x0FFF0100u };
    char err[256], stats[256] = "";
    for (int k = 0; k < 2; ++k) {
        const unsigned ver = k ? 0x310C : 0x010F;
        ptest_buf a = make_pk(ver, D, 70000, NULL, 0, NULL, 0, rel, 4, k ? 300 : 0);
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        CHECK(P->recognise(&rd));
        listing l;
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == (k ? 2u : 1u));
        ptest_buf c, rec;
        CHECK(round_trip(k ? "pk large" : "pk small", a.p, a.n, &c, &rec, 60, stats));
        if (!strstr(stats, "4 relocations, 0 corrections") || !strstr(stats, "made again")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        const lmember *u = find_member(&l, "unpacked.exe");
        CHECK(u && u->size == 48 + 70000 && memcmp(c.p + u->at + 48, D, 70000) == 0);   /* (a header of 28 bytes and 4 relocations: 3 paragraphs) */
        CHECK(u && (c.p[u->at + 0x14] | c.p[u->at + 0x15] << 8) == 0x100 && (c.p[u->at + 0x0E] | c.p[u->at + 0x0F] << 8) == 0x700);
        CHECK(u && (c.p[u->at + 0x1C + 8] | c.p[u->at + 0x1D + 8] << 8) == 4 && (c.p[u->at + 0x1E + 8] | c.p[u->at + 0x1F + 8] << 8) == 0x0FFF);
        free_listing(&l);
        free(c.p); free(rec.p);
        fuzz_archive(k ? "pk large" : "pk small", a.p, a.n, 40);
        fuzz_record(k ? "pk large" : "pk small", a.p, a.n, 100);
        /* another version word, the signature gone, a byte after the trailer inside the load image: not this format */
        a.p[0x1C] ^= 1;
        rd = ptest_reader(&m, a.p, a.n);
        CHECK(!P->recognise(&rd));
        a.p[0x1C] ^= 1;
        a.p[0x1E] = 'Q';
        rd = ptest_reader(&m, a.p, a.n);
        CHECK(!P->recognise(&rd));
        a.p[0x1E] = 'P';
        rd = ptest_reader(&m, a.p, a.n);
        CHECK(P->recognise(&rd));
        if (!k) {   /* (a byte after the trailer inside the load image: the header's size one more) */
            ptest_buf x = { 0 };
            wbytes(&x, a.p, a.n); w8(&x, 0);
            const unsigned load = (unsigned)x.n;
            x.p[2] = (unsigned char)(load % 512); x.p[3] = (unsigned char)((load % 512) >> 8);
            x.p[4] = (unsigned char)((load + 511) / 512); x.p[5] = (unsigned char)(((load + 511) / 512) >> 8);
            rd = ptest_reader(&m, x.p, x.n);
            CHECK(!P->recognise(&rd));
            free(x.p);
        }
        free(a.p);
    }
    /* a program whose stream PKLITE's predictor does not give (corrections forced): still made again, its record holding them */
    pkl_fix fx[2] = { { 10, 0, 0 }, { 3, 0, 0 } };
    ptest_buf b = make_pk(0x310C, D + 5, 20000, fx, 2, NULL, 0, rel, 1, 0);
    ptest_buf c, rec;
    CHECK(round_trip("pk fixes", b.p, b.n, &c, &rec, 30, stats));
    if (!strstr(stats, "made again")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    free(c.p); free(rec.p); free(b.p);
}

int main(int argc, char **argv)
{
    fprintf(stderr, "LZEXE codec\n");
    case_codec();
    fprintf(stderr, "LZEXE\n");
    case_lzexe();
    fprintf(stderr, "PKLITE\n");
    case_pklite();
    for (int i = 1; i < argc; ++i) {   /* (real files: each to the plugin that recognises it) */
        size_t n;
        unsigned char *d = ptest_slurp(argv[i], &n);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, d, n);
        P = vg_plugin_find("LZEXE", 1);
        if (!P->recognise(&r)) P = vg_plugin_find("PKLITE", 1);
        free(d);
        real_file(argv[i], NULL);
    }
    return PTEST_DONE();
}
