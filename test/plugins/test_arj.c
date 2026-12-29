/* test_arj.c - the ARJ plugin, versions 1 and 2: ARJ archives and self-extractors built here (a stored file, method 1 files of
 * one and of several Huffman blocks with every kind of match, a file of no bytes, a folder entry, extended headers, a
 * program before the archive) list every file and are made again bit for bit; method 4, garbled files, multi-volume
 * archives, damaged headers and data that does not decode to its CRC-32 are refused; damaged archives never crash.
 * Version 2 over a stream parsed as ARJ parses (the longest match, nearest on ties): a much smaller record.
 * Version 3 (ARJ's own encoder, arjenc.h): known answers from ARJ 2.41a and 2.50a in six modes (each stream's size and
 * CRC-32 as ARJ made it from arjkat.h's inputs); archives of ARJ-made streams made again with records of parameters
 * only (record_kept 0), with version 2's exact paths (stored files, a program before the archive, headers, bytes after
 * the end); another encoder's stream refused; a damaged stream kept as shipped ("<name>.arjlz"); an archive cut short
 * refused with cutshort.h's message.
 *
 * Arguments (read only): [-v version] real archives or self-extractors, coded while streaming (prar.h).
 */
#include "prar.h"
#include "arjenc.h"
#include "arjkat.h"
#include "arjlz.h"
#include "cutshort.h"
#include "segrec.h"

static const vg_plugin *P;

/* ---- method 1 streams written here: complete fixed codes -----------------------------------------------------------
 * literal and length symbols: 0 and 1 eight bits, the other 508 nine bits; positions: 0-14 four bits, 15 and 16 five */
typedef struct aw { ptest_buf b; uint64_t acc; unsigned na; unsigned char *out; size_t on, cap; } aw;
static void a_bits(aw *w, uint32_t v, unsigned n)
{
    for (unsigned i = n; i-- > 0;) {
        w->acc = w->acc << 1 | ((v >> i) & 1);
        if (++w->na == 8) { b_u8(&w->b, (unsigned)w->acc & 255); w->na = 0; w->acc = 0; }
    }
}
static void a_out(aw *w, unsigned char c) { if (w->on == w->cap) { w->cap = w->cap ? 2 * w->cap : 4096; w->out = realloc(w->out, w->cap); } w->out[w->on++] = c; }
static void a_block(aw *w, unsigned nsyms)
{
    a_bits(w, nsyms, 16);
    /* the code-length code: symbols 10 and 11 one bit each (lengths 8 and 9) */
    a_bits(w, 12, 5);
    a_bits(w, 0, 3); a_bits(w, 0, 3); a_bits(w, 0, 3);
    a_bits(w, 3, 2);                                    /* (after the third: three more zeros) */
    for (int i = 6; i < 10; ++i) a_bits(w, 0, 3);
    a_bits(w, 1, 3); a_bits(w, 1, 3);
    /* the literal and length code */
    a_bits(w, 510, 9);
    for (int i = 0; i < 510; ++i) a_bits(w, i < 2 ? 0 : 1, 1);
    /* the position code */
    a_bits(w, 17, 5);
    for (int i = 0; i < 17; ++i) a_bits(w, i < 15 ? 4 : 5, 3);
}
static void a_sym(aw *w, unsigned s) { if (s < 2) a_bits(w, s, 8); else a_bits(w, 4 + (s - 2), 9); }
static void a_lit(aw *w, unsigned char c) { a_sym(w, c); a_out(w, c); }
static void a_match(aw *w, unsigned len, unsigned dist)
{
    a_sym(w, len + 253);
    unsigned d = dist - 1, j = 0;
    while ((d >> j) > 0) ++j;                           /* d = 0: symbol 0; else 1 + floor(log2 d) */
    if (j < 15) a_bits(w, j, 4); else a_bits(w, 30 + (j - 15), 5);
    if (j > 1) a_bits(w, d - (1u << (j - 1)), j - 1);
    for (unsigned i = 0; i < len; ++i) a_out(w, w->out[w->on - dist]);
}
static void a_end(aw *w) { while (w->na) a_bits(w, 0, 1); }

/* a stream of nb blocks of per symbols each: literals, near and far matches */
static void a_stream(aw *w, int nb, unsigned per, unsigned seed)
{
    uint32_t x = seed * 2654435761u + 3;
    for (int k = 0; k < nb; ++k) {
        a_block(w, per);
        for (unsigned s = 0; s < per; ++s) {
            x = x * 1103515245u + 12345u;
            unsigned r = (x >> 16) % 10;
            if (w->on < 50 || r < 5) a_lit(w, (unsigned char)("ARJ packed this file: "[(x >> 8) % 22] ^ (r == 0 ? 0x80 : 0)));
            else {
                unsigned maxd = w->on < 26000 ? (unsigned)w->on : 26000;
                a_match(w, 3 + (x >> 4) % 254, 1 + (x >> 9) % maxd);
            }
        }
    }
    a_end(w);
}

/* ---- archives ---------------------------------------------------------------------------------------------------- */

static void a_header(ptest_buf *b, unsigned flags, unsigned method, unsigned type, uint32_t csize, uint32_t osize, uint32_t crc,
                     const char *name, int ext)
{
    ptest_buf h = { 0 };
    b_u8(&h, 30); b_u8(&h, 7); b_u8(&h, 1); b_u8(&h, 0); b_u8(&h, flags); b_u8(&h, method); b_u8(&h, type); b_u8(&h, 0);
    b_u32(&h, 0x2A5B1234u); b_u32(&h, csize); b_u32(&h, osize); b_u32(&h, crc); b_u16(&h, 0); b_u16(&h, 0x20); b_u16(&h, 0);
    b_put(&h, name, strlen(name) + 1);
    b_put(&h, "", 1);   /* the comment */
    b_u8(b, 0x60); b_u8(b, 0xEA); b_u16(b, (unsigned)h.n);
    b_put(b, h.p, h.n);
    b_u32(b, (uint32_t)crc32(0, h.p, (uInt)h.n));
    if (ext) { b_u16(b, 5); b_put(b, "extra", 5); b_u32(b, (uint32_t)crc32(0, (const unsigned char *)"extra", 5)); }
    b_u16(b, 0);
    free(h.p);
}
static void a_endhdr(ptest_buf *b) { b_u8(b, 0x60); b_u8(b, 0xEA); b_u16(b, 0); }

static void check_listing(const char *label, const unsigned char *a, size_t n, int nfiles, const char **paths, const unsigned char **want, const size_t *wn)
{
    ptest_buf c, r;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    if (!ps_round_trip(P, label, a, n, &c, &r, 60)) return;
    listing L;
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    int files = 0;
    for (size_t i = 0; i < L.n; ++i) if (L.m[i].kind == VG_FILE) ++files;
    CHECK(files == nfiles);
    for (int i = 0; i < nfiles; ++i) { int ok = ps_member_is(&L, paths[i], c.p, want[i], wn[i]); CHECK(ok); if (!ok) fprintf(stderr, "  %s: %s\n", label, paths[i]); }
    fprintf(stderr, "  %s: %zu bytes, %d files, record %zu\n", label, n, files, r.n);
    /* every method 1 stream is made again, none kept: the record's table lists no SR_KEEP segment */
    {
        const unsigned char *t = r.p + r.n - 64;
        uint64_t ns = 0, at = 0, tn = 0;
        for (int k = 0; k < 8; ++k) { ns |= (uint64_t)t[24 + k] << (8 * k); at |= (uint64_t)t[32 + k] << (8 * k); tn |= (uint64_t)t[40 + k] << (8 * k); }
        size_t i = (size_t)at;
        long kept = 0;
        for (uint64_t q = 0; q < ns && i < at + tn; ++q) {
            uint64_t v[5] = { 0 };
            int nv = 3;
            for (int j = 0; j < nv; ++j) {
                unsigned sh = 0;
                for (;;) { unsigned ch = r.p[i++]; v[j] |= (uint64_t)(ch & 0x7f) << sh; sh += 7; if (!(ch & 0x80)) break; }
                if (j == 0) nv = v[0] == SR_KEEP ? 4 : v[0] >= SR_CODED ? 5 : 3;
            }
            kept += v[0] == SR_KEEP;
        }
        CHECK(kept == 0);
    }
    ps_free_listing(&L);
    ps_hostile_record(P, &c, &r, n, r.n, 100);
    free(c.p); free(r.p);
}

static void refused(const char *label, const unsigned char *a, size_t n)
{
    ptest_buf c, r;
    char err[256] = "";
    int rec = ps_recognise(P, a, n);
    CHECK(rec != 1 || ps_decode(P, a, n, &c, &r, err) == VG_ERR);
    if (rec == 1) { free(c.p); free(r.p); }
    fprintf(stderr, "  %s: refused (%s)\n", label, err[0] ? err : "not recognised");
}

static void case_archives(void)
{
    aw w1 = { 0 }, w2 = { 0 };
    a_stream(&w1, 1, 4000, 1);
    a_stream(&w2, 5, 1500, 2);
    unsigned char *st = ps_bytes(3000, 0);
    for (int sfx = 0; sfx < 2; ++sfx) {
        ptest_buf b = { 0 };
        if (sfx) { b_put(&b, "MZ", 2); for (int i = 0; i < 3000; ++i) b_u8(&b, (unsigned)(i * 37 + (i >> 3)) & 0xff); b_put(&b, "\x60\xEA\x10\x00", 4); }
        a_header(&b, 0x10, 0, 2, 0, 0, 0, "PATCH.EXE", 0);
        a_header(&b, 0x10, 0, 0, 3000, 3000, (uint32_t)crc32(0, st, 3000), "README.TXT", 1);
        b_put(&b, st, 3000);
        a_header(&b, 0x10, 1, 0, (uint32_t)w1.b.n, (uint32_t)w1.on, (uint32_t)crc32(0, w1.out, (uInt)w1.on), "DLL/ONE.DLL", 0);
        b_put(&b, w1.b.p, w1.b.n);
        a_header(&b, 0x10, 0, 3, 0, 0, 0, "GIDDI", 0);
        a_header(&b, 0x10, 1, 0, (uint32_t)w2.b.n, (uint32_t)w2.on, (uint32_t)crc32(0, w2.out, (uInt)w2.on), "GIDDI/TWO.DLL", 0);
        b_put(&b, w2.b.p, w2.b.n);
        a_header(&b, 0x10, 0, 0, 0, 0, 0, "EMPTY", 0);
        a_endhdr(&b);
        if (sfx) b_put(&b, "after", 5);
        const char *paths[] = { "README.TXT", "DLL/ONE.DLL", "GIDDI/TWO.DLL", "EMPTY" };
        const unsigned char *want[] = { st, w1.out, w2.out, (const unsigned char *)"" };
        size_t wn[] = { 3000, w1.on, w2.on, 0 };
        check_listing(sfx ? "ARJ self-extractor" : "ARJ archive", b.p, b.n, 4, paths, want, wn);
        ps_hostile_container(P, b.p, b.n, b.n, 300);
        free(b.p);
    }
    /* refusals */
    ptest_buf b = { 0 };
    a_header(&b, 0, 0, 2, 0, 0, 0, "X", 0);
    a_header(&b, 0, 4, 0, (uint32_t)w1.b.n, (uint32_t)w1.on, 0, "FAST.BIN", 0);
    b_put(&b, w1.b.p, w1.b.n);
    a_endhdr(&b);
    refused("method 4", b.p, b.n);
    free(b.p); b = (ptest_buf){ 0 };
    a_header(&b, 0, 0, 2, 0, 0, 0, "X", 0);
    a_header(&b, 0x01, 1, 0, (uint32_t)w1.b.n, (uint32_t)w1.on, 0, "SECRET.BIN", 0);
    b_put(&b, w1.b.p, w1.b.n);
    a_endhdr(&b);
    refused("a garbled file", b.p, b.n);
    free(b.p); b = (ptest_buf){ 0 };
    a_header(&b, 0x04, 0, 2, 0, 0, 0, "X", 0);
    a_endhdr(&b);
    refused("a multi-volume archive", b.p, b.n);
    free(b.p); b = (ptest_buf){ 0 };
    a_header(&b, 0, 0, 2, 0, 0, 0, "X", 0);
    a_header(&b, 0, 1, 0, (uint32_t)w1.b.n, (uint32_t)w1.on, (uint32_t)crc32(0, w1.out, (uInt)w1.on) ^ 1, "BAD.CRC", 0);
    b_put(&b, w1.b.p, w1.b.n);
    a_endhdr(&b);
    refused("data whose CRC-32 does not hold", b.p, b.n);
    free(b.p); b = (ptest_buf){ 0 };
    a_header(&b, 0, 0, 2, 0, 0, 0, "X", 0);
    a_header(&b, 0, 1, 0, (uint32_t)w1.b.n, (uint32_t)w1.on, (uint32_t)crc32(0, w1.out, (uInt)w1.on), "GOOD.BIN", 0);
    size_t fat = b.n;
    b_put(&b, w1.b.p, w1.b.n);
    a_endhdr(&b);
    {
        ptest_buf c, r;
        char err[256];
        CHECK(ps_decode(P, b.p, b.n, &c, &r, err) == VG_OK);   /* (sound: it reads) */
        free(c.p); free(r.p);
    }
    b.p[4 + 30 + 2] ^= 1;   /* the main header's first name byte: its CRC no longer holds */
    refused("a main header whose CRC does not hold", b.p, b.n);
    b.p[4 + 30 + 2] ^= 1;
    b.p[fat - 6 - 4 - 3] ^= 1;   /* the file header's comment terminator region: its CRC no longer holds */
    refused("a file header whose CRC does not hold", b.p, b.n);
    free(b.p);
    CHECK(ps_recognise(P, (const unsigned char *)"MZ not an archive at all, really", 32) == 0);
    free(st); free(w1.b.p); free(w1.out); free(w2.b.p); free(w2.out);
}

/* the codec alone: a stream made again from its record; a damaged record is refused, never crashes */
static void case_codec(int v)
{
    aw w = { 0 };
    a_stream(&w, 3, 3000, 9);
    unsigned char *d = malloc(w.on), *o = malloc(w.b.n), *rec = NULL;
    size_t rn = 0;
    char err[256];
    int dec = (v == 2 ? arjlz_decode2 : arjlz_decode)(w.b.p, w.b.n, d, w.on, &rec, &rn, err, sizeof err) == 0;
    CHECK(dec);
    if (!dec || !rn) { free(rec); free(d); free(o); free(w.b.p); free(w.out); return; }
    CHECK(rec[2] == v);
    CHECK(memcmp(d, w.out, w.on) == 0);
    CHECK(arjlz_build(rec, rn, d, w.on, o, w.b.n, err, sizeof err) == 0 && memcmp(o, w.b.p, w.b.n) == 0);
    fprintf(stderr, "  codec (ARJLZ/%d): %zu bytes to %zu, record %zu\n", v, w.b.n, w.on, rn);
    unsigned char *x = malloc(rn);
    for (int k = 0; k < 2000; ++k) {
        memcpy(x, rec, rn);
        x[ps_rnd() % rn] ^= (unsigned char)(1u << (ps_rnd() % 8));
        (void)arjlz_build(x, rn, d, w.on, o, w.b.n, err, sizeof err);
    }
    free(x); free(rec); free(d); free(o); free(w.b.p); free(w.out);
}

/* version 2 over a text parsed as ARJ parses it: at each place the longest match (3 to 256 bytes, at most 26,624 back),
 * nearest on ties. The text is words of a 300-word vocabulary, so no 3-byte prefix is in the window 64 times (the chain
 * the prediction walks) and every match is predicted: version 2 keeps one bit per match where version 1 keeps 13 or
 * more; each refuses the other's record */
static void case_predicted(void)
{
    char words[300][10];
    uint32_t x = 7;
    for (int i = 0; i < 300; ++i) {
        int l = 4 + i % 5;
        for (int j = 0; j < l; ++j) { x = x * 1103515245u + 12345u; words[i][j] = (char)('a' + (x >> 16) % 26); }
        words[i][l] = ' '; words[i][l + 1] = 0;
    }
    size_t tn = 40000;
    unsigned char *t = malloc(tn);
    size_t k = 0;
    while (k < tn) {
        x = x * 1103515245u + 12345u;
        for (const char *q = words[(x >> 16) % 300]; *q && k < tn; ++q) t[k++] = (unsigned char)*q;
    }
    /* the parse: tokens (0: a literal; else length << 16 | distance - 1) */
    uint32_t *tok = malloc(tn * sizeof *tok);
    size_t nt = 0, pos = 0, nm = 0;
    while (pos < tn) {
        uint32_t best = 0, bd = 0;
        unsigned seen = 0;
        for (size_t q = pos; q-- > 0 && pos - q <= 26624 && pos + 3 <= tn;) {
            if (memcmp(t + q, t + pos, 3)) continue;
            ++seen;
            uint32_t m = 0;
            while (m < 256 && pos + m < tn && t[q + m] == t[pos + m]) ++m;
            if (m > best) { best = m; bd = (uint32_t)(pos - q); }
        }
        CHECK(seen < 48);   /* (the text as meant: the chain is never cut short) */
        if (best >= 3) { tok[nt++] = best << 16 | (bd - 1); pos += best; ++nm; }
        else { tok[nt++] = 0; ++pos; }
    }
    aw w = { 0 };
    for (size_t i = 0; i < nt;) {
        size_t per = nt - i < 60000 ? nt - i : 60000;
        a_block(&w, (unsigned)per);
        for (size_t e = i + per; i < e; ++i) {
            if (tok[i]) a_match(&w, tok[i] >> 16, (tok[i] & 0xffff) + 1);
            else a_lit(&w, t[w.on]);
        }
    }
    a_end(&w);
    CHECK(w.on == tn && memcmp(w.out, t, tn) == 0);
    ptest_buf b = { 0 };
    a_header(&b, 0x10, 0, 2, 0, 0, 0, "PARSED.ARJ", 0);
    a_header(&b, 0x10, 1, 0, (uint32_t)w.b.n, (uint32_t)w.on, (uint32_t)crc32(0, w.out, (uInt)w.on), "WORDS.TXT", 0);
    b_put(&b, w.b.p, w.b.n);
    a_endhdr(&b);
    fprintf(stderr, "  %zu matches at the longest nearest place, stream %zu bytes\n", nm, w.b.n);
    {
        /* the codec alone: one bit per match (and the runs, the tables) */
        unsigned char *d = malloc(w.on), *r1 = NULL, *r2 = NULL;
        size_t n1 = 0, n2 = 0;
        char err[256];
        CHECK(arjlz_decode(w.b.p, w.b.n, d, w.on, &r1, &n1, err, sizeof err) == 0);
        memset(d, 0, w.on);   /* (version 2 decodes into a buffer of nothing yet) */
        CHECK(arjlz_decode2(w.b.p, w.b.n, d, w.on, &r2, &n2, err, sizeof err) == 0 && memcmp(d, w.out, w.on) == 0);
        fprintf(stderr, "  codec records: ARJLZ/1 %zu, ARJLZ/2 %zu bytes (CRC-32 %08x, %08x)\n", n1, n2, (unsigned)crc32(0, r1, (uInt)n1), (unsigned)crc32(0, r2, (uInt)n2));
        CHECK(n2 < n1 && (n1 - n2) * 8 >= nm * 12);
        /* the layouts pinned (decision 33: a version's records never change): these exact records */
        CHECK(crc32(0, r1, (uInt)n1) == 0xd664b3f2u && crc32(0, r2, (uInt)n2) == 0x273c4f31u);   /* (each match: 13 bits or more kept in ARJLZ/1, one bit in ARJLZ/2) */
        free(d); free(r1); free(r2);
    }
    ps_later_version(vg_plugin_find("ARJ", 1), vg_plugin_find("ARJ", 2), "ARJ 2 against ARJ 1", b.p, b.n, 5.0);
    free(b.p); free(tok); free(t); free(w.b.p); free(w.out);
}


/* ==== version 3 ===================================================================================================== */

static const struct kat { int kind; uint32_t seed; size_t n; unsigned group, depth, hist; size_t size; uint32_t crc; } KATS[] = {
    { 0, 1u,   5000, 4,  256, 26624,   2369, 0x74a6a158u },   /* ARJ 2.41a -m1, W5K */
    { 0, 2u,  60000, 4,  256, 26624,  20394, 0x52f0553bu },   /* ARJ 2.41a -m1, W60K */
    { 1, 3u,   9000, 4,  256, 26624,   3003, 0x5bb91e13u },   /* ARJ 2.41a -m1, R9K */
    { 1, 4u,  80000, 4,  256, 26624,  25820, 0x9febc7eau },   /* ARJ 2.41a -m1, R80K */
    { 2, 5u, 120000, 4,  256, 26624,  80808, 0x9026d83au },   /* ARJ 2.41a -m1, M120K */
    { 2, 6u,  16383, 4,  256, 26624,   6702, 0xd8164b09u },   /* ARJ 2.41a -m1, M16383 */
    { 1, 8u,  31744, 4,  256, 26624,  10355, 0x849f6fd4u },   /* ARJ 2.41a -m1, R31744 */
    { 0, 9u,  37000, 4,  256, 26624,  13126, 0x495af538u },   /* ARJ 2.41a -m1, W37K */
    { 1, 3u,   9000, 6,  260, 26624,   3001, 0x08e3afa2u },   /* ARJ 2.50a -m1, R9K */
    { 1, 4u,  80000, 6,  260, 26624,  25820, 0x7d8c89c6u },   /* ARJ 2.50a -m1, R80K */
    { 2, 5u, 120000, 6,  260, 26624,  80803, 0x6fe2f3b4u },   /* ARJ 2.50a -m1, M120K */
    { 2, 6u,  16383, 6,  260, 26624,   6701, 0x6c5a3cd5u },   /* ARJ 2.50a -m1, M16383 */
    { 1, 8u,  31744, 6,  260, 26624,  10359, 0x5cf130ccu },   /* ARJ 2.50a -m1, R31744 */
    { 0, 2u,  60000, 4, 3000, 27136,  20395, 0x7a8898f1u },   /* ARJ 2.41a -m1 -jm, W60K */
    { 1, 3u,   9000, 4, 3000, 27136,   2942, 0x8cdb13d6u },   /* ARJ 2.41a -m1 -jm, R9K */
    { 1, 4u,  80000, 4, 3000, 27136,  25404, 0x71c61f82u },   /* ARJ 2.41a -m1 -jm, R80K */
    { 2, 5u, 120000, 4, 3000, 27136,  80461, 0x24de87f0u },   /* ARJ 2.41a -m1 -jm, M120K */
    { 2, 6u,  16383, 4, 3000, 27136,   6677, 0x5d05c65bu },   /* ARJ 2.41a -m1 -jm, M16383 */
    { 1, 8u,  31744, 4, 3000, 27136,  10196, 0xb7fa6da3u },   /* ARJ 2.41a -m1 -jm, R31744 */
    { 0, 9u,  37000, 4, 3000, 27136,  13126, 0x7bddb184u },   /* ARJ 2.41a -m1 -jm, W37K */
    { 1, 8u,  31744, 6, 3000, 27136,  10197, 0xb7860c80u },   /* ARJ 2.50a -m1 -jm, R31744 */
    { 1, 3u,   9000, 4,  512, 27136,   2980, 0xf42f231au },   /* ARJ 2.41a -m1 -jm1, R9K */
    { 1, 4u,  80000, 4,  512, 27136,  25699, 0xc0a33005u },   /* ARJ 2.41a -m1 -jm1, R80K */
    { 2, 5u, 120000, 4,  512, 27136,  80664, 0xc980ce01u },   /* ARJ 2.41a -m1 -jm1, M120K */
    { 2, 6u,  16383, 4,  512, 27136,   6688, 0xb23f6cc2u },   /* ARJ 2.41a -m1 -jm1, M16383 */
    { 1, 8u,  31744, 4,  512, 27136,  10319, 0x8fd088f1u },   /* ARJ 2.41a -m1 -jm1, R31744 */
    { 1, 4u,  80000, 6,  512, 27136,  25698, 0x9520af74u },   /* ARJ 2.50a -m1 -jm1, R80K */
    { 2, 5u, 120000, 6,  512, 27136,  80664, 0x0f10aae6u },   /* ARJ 2.50a -m1 -jm1, M120K */
    { 2, 6u,  16383, 6,  512, 27136,   6688, 0x38b59742u },   /* ARJ 2.50a -m1 -jm1, M16383 */
    { 1, 8u,  31744, 6,  512, 27136,  10318, 0x197d0622u },   /* ARJ 2.50a -m1 -jm1, R31744 */
    /* planted matches at the boundaries (kinds 3 and 4): the end-of-file cap, the far length-3 limit */
    { 3, 26107u, 100000, 4,  256, 26624,  64250, 0x87a15a1au },   /* ARJ 2.41a -m1: 26,107 back taken */
    { 3, 26108u, 100000, 4,  256, 26624,  64258, 0x9b35b6e7u },   /* ARJ 2.41a -m1: 26,108 back not */
    { 4, 16385u, 100000, 4,  256, 26624,  64256, 0xa9f72f4du },   /* ARJ 2.41a -m1: a 3 at 16,385 taken */
    { 4, 16386u, 100000, 4,  256, 26624,  64260, 0x632609f5u },   /* ARJ 2.41a -m1: a 3 at 16,386 not */
    { 3, 26619u, 100000, 4, 3000, 27136,  64250, 0xbb151d91u },   /* ARJ 2.41a -m1 -jm: 26,619 back taken */
    { 3, 26620u, 100000, 4, 3000, 27136,  64258, 0x5d867938u },   /* ARJ 2.41a -m1 -jm: 26,620 back not */
    { 3, 26108u, 100000, 6,  260, 26624,  64258, 0x9b35b6e7u },   /* ARJ 2.50a -m1: 26,108 back not */
    /* walks with no match (kind 5): the budget, then one entry more */
    { 5, 256u, 40000, 4,  256, 26624,  25695, 0x1ef5a123u },   /* ARJ 2.41a -m1: 256 colliders, the string found */
    { 5, 257u, 40000, 4,  256, 26624,  25689, 0x990eac44u },   /* ARJ 2.41a -m1: 257 colliders, not */
    { 5, 264u, 40000, 6,  260, 26624,  25686, 0x2500fd64u },   /* ARJ 2.50a -m1: 264 colliders, the string found */
    { 5, 265u, 40000, 6,  260, 26624,  25686, 0x47f54100u },   /* ARJ 2.50a -m1: 265 colliders, not */
};

/* the stream ARJ made of a known answer's input (made here by arjenc, checked against ARJ's size and CRC-32) */
static int kat_stream(const struct kat *k, unsigned char **in, unsigned char **out, size_t *outn)
{
    *in = malloc(k->n);
    kat_input(k->kind, k->seed, *in, k->n);
    arjenc_mode m = { (uint8_t)k->group, (uint16_t)k->depth, (uint16_t)k->hist };
    char err[256];
    if (arjenc_encode(*in, k->n, &m, NULL, 0, out, outn, err, sizeof err) != 0) { *out = NULL; return 0; }
    return *outn == k->size && (uint32_t)crc32(0, *out, (uInt)*outn) == k->crc;
}

static void case_kat(void)
{
    int ok = 0, n = (int)(sizeof KATS / sizeof *KATS);
    for (int i = 0; i < n; ++i) {
        unsigned char *in, *out;
        size_t on = 0;
        int e = kat_stream(&KATS[i], &in, &out, &on);
        CHECK(e);
        if (!e) fprintf(stderr, "  known answer %d (kind %d, %zu bytes, group %u depth %u): made %zu bytes, ARJ made %zu\n", i, KATS[i].kind, KATS[i].n, KATS[i].group, KATS[i].depth, on, KATS[i].size);
        ok += e;
        free(in); free(out);
    }
    fprintf(stderr, "  ARJ's own encoder: %d of %d known answers (ARJ 2.41a and 2.50a, -m1, -jm, -jm1) made byte for byte\n", ok, n);
    /* a mode measured for one version does not make the other's streams where they differ */
    {
        unsigned char *in, *out;
        size_t on;
        struct kat k = KATS[2];   /* 2.41a's R9K made with 2.50a's mode */
        k.group = 6; k.depth = 260;
        CHECK(!kat_stream(&k, &in, &out, &on));
        free(in); free(out);
    }
}

static uint64_t kept3(const vg_plugin *Q, const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return Q->record_kept(&rr);
}

static void case_v3(void)
{
    const vg_plugin *P3 = vg_plugin_find("ARJ", 3), *keep = P;
    CHECK(P3 != NULL && P3->record_kept != NULL);
    if (!P3) return;
    P = P3;
    unsigned char *i1, *o1, *i2, *o2, *i3, *o3;
    size_t n1, n2, n3;
    /* streams each made by one mode only (the versions' streams of these inputs differ) */
    const struct kat *K1 = &KATS[3], *K2 = &KATS[11], *K3 = &KATS[18];
    CHECK(kat_stream(K1, &i1, &o1, &n1));   /* 2.41a -m1, 80,000 bytes of records */
    CHECK(kat_stream(K2, &i2, &o2, &n2));   /* 2.50a -m1, 16,383 bytes: the small hash */
    CHECK(kat_stream(K3, &i3, &o3, &n3));   /* 2.41a -jm, 31,744 bytes of records */
    unsigned char *st = ps_bytes(3000, 0);
    for (int sfx = 0; sfx < 2; ++sfx) {
        ptest_buf b = { 0 };
        if (sfx) { b_put(&b, "MZ", 2); for (int i = 0; i < 3000; ++i) b_u8(&b, (unsigned)(i * 37 + (i >> 3)) & 0xff); b_put(&b, "\x60\xEA\x10\x00", 4); }
        a_header(&b, 0x10, 0, 2, 0, 0, 0, "PATCH.EXE", 0);
        a_header(&b, 0x10, 0, 0, 3000, 3000, (uint32_t)crc32(0, st, 3000), "README.TXT", 1);
        b_put(&b, st, 3000);
        a_header(&b, 0x10, 1, 0, (uint32_t)n1, (uint32_t)K1->n, (uint32_t)crc32(0, i1, (uInt)K1->n), "WORDS.TXT", 0);
        b_put(&b, o1, n1);
        a_header(&b, 0x10, 0, 3, 0, 0, 0, "GIDDI", 0);
        a_header(&b, 0x10, 1, 0, (uint32_t)n2, (uint32_t)K2->n, (uint32_t)crc32(0, i2, (uInt)K2->n), "GIDDI/MIXED.BIN", 1);
        b_put(&b, o2, n2);
        a_header(&b, 0x10, 1, 0, (uint32_t)n3, (uint32_t)K3->n, (uint32_t)crc32(0, i3, (uInt)K3->n), "RECORDS.DAT", 0);
        b_put(&b, o3, n3);
        a_header(&b, 0x10, 0, 0, 0, 0, 0, "EMPTY", 0);
        a_endhdr(&b);
        if (sfx) b_put(&b, "after", 5);
        const char *paths[] = { "README.TXT", "WORDS.TXT", "GIDDI/MIXED.BIN", "RECORDS.DAT", "EMPTY" };
        const unsigned char *want[] = { st, i1, i2, i3, (const unsigned char *)"" };
        size_t wn[] = { 3000, K1->n, K2->n, K3->n, 0 };
        check_listing(sfx ? "ARJ 3 self-extractor" : "ARJ 3 archive", b.p, b.n, 5, paths, want, wn);
        {
            ptest_buf c, r;
            char err[256];
            CHECK(ps_decode(P3, b.p, b.n, &c, &r, err) == VG_OK);
            CHECK(kept3(P3, &r) == 0);
            /* the record names the modes: 2.41a -m1, 2.50a -m1, -jm (8 bytes each) */
            int found = 0;
            for (size_t k = 0; k + 8 <= r.n; ++k)
                if (r.p[k] == 'A' && r.p[k + 1] == 'J' && r.p[k + 2] == 3 && r.p[k + 7] == 0) {
                    unsigned g = r.p[k + 3], d = r.p[k + 4] | r.p[k + 5] << 8, h = r.p[k + 6];
                    found += (g == 4 && d == 256 && h == 52) || (g == 6 && d == 260 && h == 52) || (g == 4 && d == 3000 && h == 53);
                }
            CHECK(found == 3);
            if (vg_plugin_find("ARJ", 2)) CHECK(kept3(P3, &(ptest_buf){ 0 }) == UINT64_MAX);
            free(c.p); free(r.p);
        }
        ps_hostile_container(P3, b.p, b.n, b.n, 200);
        free(b.p);
    }
    /* another encoder's stream (complete fixed codes, not ARJ's): version 3 refuses it, version 2 keeps its parse */
    {
        aw w = { 0 };
        a_stream(&w, 1, 3000, 4);
        ptest_buf b = { 0 };
        a_header(&b, 0x10, 0, 2, 0, 0, 0, "X", 0);
        a_header(&b, 0x10, 1, 0, (uint32_t)w.b.n, (uint32_t)w.on, (uint32_t)crc32(0, w.out, (uInt)w.on), "OTHER.BIN", 0);
        b_put(&b, w.b.p, w.b.n);
        a_endhdr(&b);
        ptest_buf c, r;
        char err[256] = "";
        CHECK(ps_decode(P3, b.p, b.n, &c, &r, err) == VG_ERR && strstr(err, "no mode of ARJ's encoder") != NULL);
        fprintf(stderr, "  another encoder's stream: refused (%s)\n", err);
        CHECK(ps_decode(vg_plugin_find("ARJ", 2), b.p, b.n, &c, &r, err) == VG_OK);
        free(c.p); free(r.p);
        free(b.p); free(w.b.p); free(w.out);
    }
    /* a damaged stream (its CRC-32 does not hold): kept as shipped, a member of its own; versions 1 and 2 refuse it */
    {
        ptest_buf b = { 0 };
        a_header(&b, 0x10, 0, 2, 0, 0, 0, "X", 0);
        a_header(&b, 0x10, 1, 0, (uint32_t)n2, (uint32_t)K2->n, (uint32_t)crc32(0, i2, (uInt)K2->n) ^ 0x10, "BROKEN.BIN", 0);
        b_put(&b, o2, n2);
        a_header(&b, 0x10, 1, 0, (uint32_t)n1, (uint32_t)K1->n, (uint32_t)crc32(0, i1, (uInt)K1->n), "WORDS.TXT", 0);
        b_put(&b, o1, n1);
        a_endhdr(&b);
        const char *paths[] = { "BROKEN.BIN.arjlz", "WORDS.TXT" };
        const unsigned char *want[] = { o2, i1 };
        size_t wn[] = { n2, K1->n };
        check_listing("ARJ 3, a damaged stream kept as shipped", b.p, b.n, 2, paths, want, wn);
        ptest_buf c, r;
        char err[256] = "";
        CHECK(ps_decode(vg_plugin_find("ARJ", 2), b.p, b.n, &c, &r, err) == VG_ERR);
        free(b.p);
    }
    /* cut short: refused with the fixed message, in list and in decode */
    {
        ptest_buf b = { 0 };
        a_header(&b, 0x10, 0, 2, 0, 0, 0, "X", 0);
        a_header(&b, 0x10, 1, 0, (uint32_t)n1, (uint32_t)K1->n, (uint32_t)crc32(0, i1, (uInt)K1->n), "WORDS.TXT", 0);
        size_t data_at = b.n;
        b_put(&b, o1, n1);
        a_endhdr(&b);
        size_t cut = data_at + n1 / 2;
        ptest_buf c, r;
        char err[256] = "", want[128];
        CHECK(ps_decode(P3, b.p, cut, &c, &r, err) == VG_ERR);
        vg_cut_short(want, sizeof want, data_at + n1, cut);
        CHECK(strcmp(err, want) == 0);
        listing L;
        err[0] = 0;
        CHECK(ps_list(P3, b.p, cut, &L, err) == VG_ERR && strcmp(err, want) == 0);
        fprintf(stderr, "  cut short: %s\n", err);
        /* the end header missing */
        err[0] = 0;
        CHECK(ps_decode(P3, b.p, b.n - 4, &c, &r, err) == VG_ERR && strncmp(err, VG_CUT_SHORT, strlen(VG_CUT_SHORT)) == 0);
        free(b.p);
    }
    free(st); free(i1); free(o1); free(i2); free(o2); free(i3); free(o3);
    P = keep;
}

int main(int argc, char **argv)
{
    int v = 1, ai = 1;
    if (argc > 2 && !strcmp(argv[1], "-v")) { v = atoi(argv[2]); ai = 3; }
    P = vg_plugin_find("ARJ", (uint32_t)v);
    CHECK(P != NULL && vg_plugin_find("ARJ", 1) != NULL && vg_plugin_find("ARJ", 2) != NULL);
    if (!P) return PTEST_DONE();
    if (argc > ai) { for (int i = ai; i < argc; ++i) rr_real(P, argv[i]); return PTEST_DONE(); }
    for (v = 1; v <= 2; ++v) {
        P = vg_plugin_find("ARJ", (uint32_t)v);
        fprintf(stderr, "version %d\n", v);
        case_codec(v);
        case_archives();
    }
    case_predicted();
    fprintf(stderr, "version 3\n");
    case_kat();
    case_v3();
    return PTEST_DONE();
}
