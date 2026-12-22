/* test_rnc.c - the RNC plugin (src/plugins/rncpk.c) and RNC1 streams as their words (src/plugins/rnc.c); version 2:
 * files whose streams ProPack's packers made (propack.c, here making them too), steered by corrections or not, and a
 * file no packer made (kept as its words). Streams are
 * made here by a small RNC1 writer (greedy matches, tables of fixed code lengths, words placed where a reader first
 * needs them, raw runs between them): one chunk and several, runs that start while a word is half read and right
 * after one is used up, a stream with bytes after its end, a file with bytes after the stream; each decodes, splits
 * into words and is made again bit for bit; streams cut short and with a code no table has are refused; damaged files
 * and records; then real files given on the command line. */
#include "propack.h"
#include "rnc.h"

#include "ppc.h"

/* ---- a small RNC1 writer ---- */

typedef struct wr { ptest_buf b; size_t word; unsigned used; int have; } wr;

static void put1(wr *w, unsigned bit)
{
    if (!w->have || w->used == 16) { w->word = w->b.n; w8(&w->b, 0); w8(&w->b, 0); w->used = 0; w->have = 1; }
    if (bit) w->b.p[w->word + (w->used >> 3)] |= (unsigned char)(1u << (w->used & 7));
    w->used++;
}
static void putn(wr *w, uint32_t v, unsigned n) { for (unsigned i = 0; i < n; ++i) put1(w, v >> i & 1); }

/* a table of 16 symbols, every code 4 bits: canonical code j is symbol j, its 4 bits mirrored (sent lowest first) */
static void put_table(wr *w, unsigned nsym)
{
    putn(w, nsym, 5);
    for (unsigned j = 0; j < nsym; ++j) putn(w, 4, 4);
}
static void put_value(wr *w, uint32_t x)
{
    unsigned v = 0;
    if (x < 2) v = x; else { v = 1; while ((x >> v) > 1) ++v; ++v; }
    /* symbol v's code: v in 4 bits, high bit first (as the reader mirrors) */
    for (int i = 3; i >= 0; --i) put1(w, v >> i & 1);
    if (v >= 2) putn(w, x - (1u << (v - 1)), v - 1);
}

typedef struct item { uint32_t lit, dist, len; } item;

/* d[0, n) as RNC1 chunks of at most `per` items; `minm` the shortest match taken (0: none) */
static ptest_buf rnc1(const unsigned char *d, size_t n, unsigned per, unsigned minm)
{
    item *it = malloc((n + 2) * sizeof *it);
    size_t ni = 0, i = 0, lit = 0;
    while (i < n) {
        size_t best = 0, bd = 0;
        if (minm)
            for (size_t back = 1; back <= 4000 && back <= i; ++back) {
                size_t L = 0;
                while (i + L < n && L < 200 && d[i + L] == d[i - back + L]) ++L;
                if (L > best) { best = L; bd = back; }
            }
        if (best >= minm && best >= 2) { item x = { (uint32_t)lit, (uint32_t)bd, (uint32_t)best }; it[ni++] = x; lit = 0; i += best; }
        else { ++lit; ++i; }
    }
    item last = { (uint32_t)lit, 0, 0 };
    it[ni++] = last;
    /* chunks: up to per - 1 items with a match, then one with none (the stream's last run, else a run of 0) */
    wr w;
    memset(&w, 0, sizeof w);
    putn(&w, 0, 2);
    size_t at = 0, k = 0;
    const size_t nm = ni - 1;   /* items with a match */
    do {
        size_t m = nm - k < (size_t)per - 1 ? nm - k : (size_t)per - 1;
        put_table(&w, 16); put_table(&w, 16); put_table(&w, 16);
        putn(&w, (uint32_t)(m + 1), 16);
        for (size_t j = 0; j < m; ++j) {
            item x = it[k + j];
            put_value(&w, x.lit);
            wbytes(&w.b, d + at, x.lit);
            at += x.lit;
            put_value(&w, x.dist - 1);
            put_value(&w, x.len - 2);
            at += x.len;
        }
        k += m;
        uint32_t L = k == nm ? it[nm].lit : 0;
        put_value(&w, L);
        wbytes(&w.b, d + at, L);
        at += L;
    } while (k < nm);
    /* ProPack writes only the bytes its last bits need: the last word cut to its low byte when it ends the stream */
    if (w.have && w.used <= 8 && w.word + 2 == w.b.n) w.b.n--;
    free(it);
    return w.b;
}

static ptest_buf file(const ptest_buf *s, size_t dn, const unsigned char *after, size_t an)
{
    ptest_buf f = { 0 };
    wbytes(&f, "RNC\x01", 4);
    w8(&f, (unsigned)(dn >> 24)); w8(&f, (unsigned)(dn >> 16) & 255); w8(&f, (unsigned)(dn >> 8) & 255); w8(&f, (unsigned)dn & 255);
    size_t pn = s->n;
    w8(&f, (unsigned)(pn >> 24)); w8(&f, (unsigned)(pn >> 16) & 255); w8(&f, (unsigned)(pn >> 8) & 255); w8(&f, (unsigned)pn & 255);
    w16(&f, 0x1234); w16(&f, 0x5678); w8(&f, 0); w8(&f, 1);
    wbytes(&f, s->p, s->n);
    if (an) wbytes(&f, after, an);
    return f;
}

static unsigned char D[60000];

static void case_codec(void)
{
    static const unsigned per[] = { 65535, 7, 2, 3, 65535 };
    static const unsigned minm[] = { 3, 2, 0, 5, 3 };
    int cut = 0;
    unsigned char *o = malloc(sizeof D + 1), *wd = malloc(200000), *s2 = malloc(200000);
    for (int c = 0; c < 5; ++c) {
        size_t n = c == 2 ? 3000 : c == 4 ? 20001 : 20000;
        ptest_buf s = rnc1(D, n, per[c], minm[c]);
        cut += (int)(s.n & 1);
        size_t wn = 0, used = 0;
        o[n] = 0xA5;
        int ok = rnc1_split(s.p, s.n, o, n, wd, &wn, &used) == 0 && used == s.n && memcmp(o, D, n) == 0 && o[n] == 0xA5;
        CHECK(ok);
        if (!ok) fprintf(stderr, "  case %d: split\n", c);
        CHECK(wn < s.n || minm[c] == 0);
        memset(s2, 0, s.n);
        CHECK(rnc1_build(wd, wn, D, n, s2, s.n) == 0 && memcmp(s2, s.p, s.n) == 0);
        /* bytes after the stream: kept after the words */
        memcpy(wd + wn, "\x01\x02\x03", 3);
        CHECK(rnc1_build(wd, wn + 3, D, n, s2, s.n + 3) == 0 && memcmp(s2, s.p, s.n) == 0 && memcmp(s2 + s.n, "\x01\x02\x03", 3) == 0);
        CHECK(rnc1_build(wd, wn, D, n, s2, s.n + 1) == -1);
        /* cut short: refused */
        CHECK(rnc1_split(s.p, s.n / 2, o, n, wd, &wn, &used) == -1);
        free(s.p);
    }
    CHECK(cut > 0);   /* (a stream whose last word is cut to one byte was made) */
    /* a table whose codes do not cover what is sent: refused */
    {
        wr w;
        memset(&w, 0, sizeof w);
        putn(&w, 0, 2);
        putn(&w, 1, 5); putn(&w, 1, 4);   /* one symbol, code "0" */
        putn(&w, 0, 5); putn(&w, 0, 5); putn(&w, 1, 16);
        put1(&w, 1);                      /* a code no symbol has */
        size_t wn, used;
        CHECK(rnc1_split(w.b.p, w.b.n, o, 10, wd, &wn, &used) == -1);
        free(w.b.p);
    }
    free(o); free(wd); free(s2);
}

static void case_plugin(void)
{
    ptest_buf s = rnc1(D, 30000, 9, 3);
    ptest_buf f = file(&s, 30000, (const unsigned char *)"\0\0", 2);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, f.p, f.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(f.p, f.n, &l, err) == VG_OK && l.n == 1);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("rnc", f.p, f.n, &c, &rec, 60, stats) && strstr(stats, "made again"));
    check_member(&l, &c, "data", D, 30000);
    CHECK(rec.n < s.n);
    fprintf(stderr, "  rnc: %zu bytes, record %zu: %s\n", f.n, rec.n, stats);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("rnc", f.p, f.n, 150);
    fuzz_record("rnc", f.p, f.n, 200);
    /* a decoded size the stream does not reach: refused; method 2: not recognised */
    f.p[7]++;
    CHECK(do_decode(f.p, f.n, &c, &rec, err) == VG_ERR && strstr(err, "does not decode"));
    free(c.p); free(rec.p);
    f.p[3] = 2;
    CHECK(!P->recognise(&r));
    free(f.p); free(s.p);
}

static const vg_plugin *P2;

/* a file of D[0, dn) as packer `model` makes it with lead bits `lead`, steered by corrections corr[0, cn) */
static ptest_buf packed(int model, unsigned lead, size_t dn, const unsigned char *corr, size_t cn)
{
    propack *w = propack_new();
    ptest_buf s = { 0 };
    s.p = malloc(dn + 1000); s.cap = dn + 1000;
    s.n = propack_build(w, model, lead == 1 ? lead | PROPACK_WHOLE : lead, NULL, 0, D, dn, corr, cn, s.p, s.cap);   /* (lead 1: the last word whole) */
    CHECK(s.n + 1 <= s.cap);
    if (lead == 2) s.p[s.n++] = 0x5A;   /* (a byte after the stream's end, inside its packed size) */
    propack_free(w);
    ptest_buf f = file(&s, dn, NULL, 0);
    free(s.p);
    return f;
}

static void case_v2(void)
{
    static const unsigned char corr[] = { 10, 0, 172, 2, 0 };   /* a literal at decision 10, another at 311 (the gap a 2-byte varint) */
    ptest_buf f1 = packed(PROPACK_FIRST, 0, 30000, NULL, 0), f2 = packed(PROPACK_SECOND, 2, 20000, NULL, 0);
    ptest_buf f3 = packed(PROPACK_FIRST, 1, 25000, corr, sizeof corr);
    later_version("rnc v2, the first packer", P2, f1.p, f1.n, "ProPack's first packer", 20.0);
    later_version("rnc v2, the second packer", P2, f2.p, f2.n, "ProPack's second packer", 20.0);
    later_version("rnc v2, corrected", P2, f3.p, f3.n, "ProPack's first packer", 20.0);
    /* a stream no packer made (this file's writer: fixed tables): its words, as version 1 */
    ptest_buf s = rnc1(D, 30000, 9, 3);
    ptest_buf f4 = file(&s, 30000, (const unsigned char *)"\0\0", 2);
    const vg_plugin *P1 = P;
    P = P2;
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("rnc v2, words", f4.p, f4.n, &c, &rec, 40, stats) && strstr(stats, "bytes of words"));
    fprintf(stderr, "  rnc v2, words: %s\n", stats);
    free(c.p); free(rec.p);
    P = P1;
    free(f1.p); free(f2.p); free(f3.p); free(f4.p); free(s.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RNC", 1);
    P2 = vg_plugin_find("RNC", 2);
    CHECK(P2 != NULL);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(i % 5 == 0 ? rnd() : i > 64 && rnd() % 3 ? D[i - 1 - rnd() % 60] : 'a' + rnd() % 4);
    if (argc > 1) { if (getenv("RNC_VERSION") && atoi(getenv("RNC_VERSION")) == 2) P = P2; for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "RNC ProPack\n");
    case_codec();
    case_plugin();
    case_v2();
    return PTEST_DONE();
}
