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

#include <zlib.h>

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


/* ---- version 3 (arc-smallclosed2): ProPack's packers pinned, no corrections ---- */

static const vg_plugin *P3, *P4;

/* real files, the known answers (the packers' own output): from Dungeon Keeper's Steam depot DATA/SWPE15.DAT,
 * ldata/HISCORES.DAT (their streams need the look one position on to miss the current position: version 2's second
 * packer needed corrections) and levels/MAP00050.WIB (six chunks of the second packer); from KeeperFX's copy,
 * ldata/NETFLAG.DAT (the first packer: version 2's needed two corrections) */
static const char KA_SWPE15[] =
    "524e43010000056c0000003f9e5381f000018c1059430040202393060060442402e0070081573f7f01fa177b0006d29e8feb"
    "16cec7f54178121286c5c06b471b861f06f6b741013dac1782442da446007f";
static const char KA_HISCORES[] =
    "524e430100000110000000453a9519270001940981310200124504202400ced34006000042756c6c66726f673a40dc050106"
    "78143840b004010e4ce803508084010e20bc025080580314f4019060802c0314c80064e001";
static const char KA_MAP00050[] =
    "524e4301000100000000008a347ce4990006888814000000100d0000004040200a008aff0100ff7ef03ffc2f448806000000"
    "0000100400f03ffc0fff13112c0000004000a401000800c0c8480200f99ffccff10a02e82f3cf189fef3377fce1322440300"
    "00000000080200f81ffe87ff8508d1000000000000820000fe87ffe17f22220500800048030000191800880300f81f8a2d00"
    "d0a68c98ff13";
static const char KA_NETFLAG[] =
    "524e4301000016f600000105892b46f900009490216a035534440032c34044a8a0a0a88e000e0b00090155a38b1e578bfa5e"
    "938bfafa00086e5107b2a88b95398bfaa3680a9bccaac503cc54ff066ee172e202fafafd05168e01fafb03259c00f901fa00"
    "80973fb6df000000f101fd00f203fdfd2f9afce9d4fcfc00fd19fd315ed231fc97e0a7d5fb15fb20353adf5e19defa1374b4"
    "fc190cf9038518ff0993b2fc695cff033e5e02fbfbfec6e5ff05e112fe02a815c81728d87e775bf6f101fc128100777bb60a"
    "3178c8b7570637fa135debfcd2323028c466ff09b660eb629081f3cac0b6b6fe02b6210e0b81ff157ae090849da40b071ef2"
    "ad133d70295e14fc6e5a0f9c4ccafc263df04838460fac21f00b0b0700";

static ptest_buf unhex(const char *h)
{
    ptest_buf b = { 0 };
    size_t n = strlen(h) / 2;
    b.p = malloc(n); b.n = b.cap = n;
    for (size_t i = 0; i < n; ++i) { unsigned v; sscanf(h + 2 * i, "%2x", &v); b.p[i] = (unsigned char)v; }
    return b;
}

static uint64_t kept3(const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return P3->record_kept(&rr);
}

/* the chunk sizes of a file's stream, from its items */
static size_t chunk_sizes(const ptest_buf *f, size_t *sz, size_t max)
{
    size_t dn = (size_t)f->p[4] << 24 | (size_t)f->p[5] << 16 | (size_t)f->p[6] << 8 | f->p[7], pn = (size_t)f->p[8] << 24 | (size_t)f->p[9] << 16 | (size_t)f->p[10] << 8 | f->p[11];
    unsigned char *o = malloc(dn ? dn : 1);
    unsigned lead; rnc1_item *it = NULL; size_t ni = 0, used = 0; int whole = 0, k = 0;
    if (rnc1_items(f->p + 18, pn, o, dn, &lead, &it, &ni, &used, &whole)) { free(o); return 0; }
    size_t r = 0, cs = 0;
    for (size_t i = 0; i < ni; ++i) {
        if (it[i].first && i && (size_t)k < max) { sz[k++] = r - cs; cs = r; }
        r += it[i].run + it[i].len;
    }
    if ((size_t)k < max) sz[k++] = r - cs;
    free(o); free(it);
    return (size_t)k;
}

static ptest_buf packed3(int model, size_t dn)
{
    propack *w = propack_new();
    ptest_buf s = { 0 };
    s.p = malloc(dn + 1000); s.cap = dn + 1000;
    s.n = model == 3 ? propack_build3(w, 0, D, dn, s.p, s.cap) : propack_build(w, model, 0, NULL, 0, D, dn, NULL, 0, s.p, s.cap);
    CHECK(s.n + 1 <= s.cap);
    propack_free(w);
    ptest_buf f = file(&s, dn, NULL, 0);
    free(s.p);
    return f;
}

static void case_v3(void)
{
    const vg_plugin *P1 = P;
    P = P3;
    ptest_buf c, rec;
    char stats[256] = "", err[256];
    /* the known answers */
    struct { const char *label, *hex, *want; } K[] = {
        { "rnc v3, SWPE15.DAT", KA_SWPE15, "second packer (pinned)" }, { "rnc v3, HISCORES.DAT", KA_HISCORES, "second packer (pinned)" },
        { "rnc v3, MAP00050.WIB", KA_MAP00050, "second packer (pinned)" }, { "rnc v3, NETFLAG.DAT", KA_NETFLAG, "first packer (pinned)" },
    };
    for (size_t k = 0; k < sizeof K / sizeof *K; ++k) {
        ptest_buf f = unhex(K[k].hex);
        CHECK(round_trip(K[k].label, f.p, f.n, &c, &rec, 30, stats) && strstr(stats, K[k].want) && kept3(&rec) == 0);
        fprintf(stderr, "  %s: %zu bytes, record %zu: %s\n", K[k].label, f.n, rec.n, stats);
        free(c.p); free(rec.p); free(f.p);
    }
    /* the second packer pinned: chunks of 12,282 to 12,288 bytes (a literal never makes one 12,288; a match that would pass
     * it closes it first), the last what is left */
    {
        ptest_buf f = packed3(3, 60000);
        size_t sz[16], nc = chunk_sizes(&f, sz, 16);
        int ok = nc == 5;
        for (size_t i = 0; i + 1 < nc; ++i) ok &= sz[i] >= 12282 && sz[i] <= 12288;
        CHECK(ok);
        CHECK(round_trip("rnc v3, the second packer pinned", f.p, f.n, &c, &rec, 40, stats) && strstr(stats, "second packer (pinned)") && kept3(&rec) == 0);
        free(c.p); free(rec.p); free(f.p);
    }
    /* the look one position on does not see the current one: a run of z (8 long) whose first two bytes match "zz" 100
     * back: taken (a lazy matcher seeing the current position would take a literal, then the run at distance 1) */
    {
        unsigned char *keep = malloc(3000);
        memcpy(keep, D, 3000);
        for (size_t i = 0; i < 3000; ++i) D[i] = (unsigned char)('a' + (i * 7 + i / 13) % 11);
        D[1000] = 'z'; D[1001] = 'z'; D[1002] = 'q';
        memset(D + 1100, 'z', 8);
        ptest_buf f = packed3(3, 3000);
        size_t dn = 3000, pn = f.n - 18;
        unsigned char *o = malloc(dn);
        unsigned lead; rnc1_item *it = NULL; size_t ni = 0, used = 0; int whole = 0;
        CHECK(rnc1_items(f.p + 18, pn, o, dn, &lead, &it, &ni, &used, &whole) == 0);
        size_t r = 0; int seen = 0;
        for (size_t i = 0; i < ni; ++i) { r += it[i].run; if (r == 1100 && it[i].len == 2 && it[i].dist == 100) seen = 1; r += it[i].len; }
        CHECK(seen);
        CHECK(round_trip("rnc v3, the look", f.p, f.n, &c, &rec, 20, stats) && kept3(&rec) == 0);
        free(c.p); free(rec.p); free(o); free(it); free(f.p);
        memcpy(D, keep, 3000);
        free(keep);
    }
    /* the first packer pinned */
    {
        ptest_buf f = packed3(PROPACK_FIRST4, 30000);
        CHECK(round_trip("rnc v3, the first packer pinned", f.p, f.n, &c, &rec, 40, stats) && strstr(stats, "first packer (pinned)") && kept3(&rec) == 0);
        free(c.p); free(rec.p); free(f.p);
    }
    /* version 2's exact paths carried: its first and second packers with no corrections (the second with its chunk sizes) */
    {
        /* (the first packer of version 2 on NETFLAG.DAT's bytes, which the pinned one makes otherwise: the real file) */
        ptest_buf nf = unhex(KA_NETFLAG);
        size_t ndn = (size_t)nf.p[4] << 24 | (size_t)nf.p[5] << 16 | (size_t)nf.p[6] << 8 | nf.p[7];
        unsigned char *nd = malloc(ndn), *wd = malloc(nf.n);
        size_t wn = 0, used = 0;
        CHECK(rnc1_split(nf.p + 18, nf.n - 18, nd, ndn, wd, &wn, &used) == 0);
        unsigned char *keep = malloc(ndn);
        memcpy(keep, D, ndn); memcpy(D, nd, ndn);
        ptest_buf f1 = packed(PROPACK_FIRST, 0, ndn, NULL, 0);
        memcpy(D, keep, ndn);
        CHECK(f1.n != nf.n || memcmp(f1.p, nf.p, nf.n) != 0);
        free(keep); free(nd); free(wd); free(nf.p);
        ptest_buf f2 = packed(PROPACK_SECOND, 2, 20000, NULL, 0);
        CHECK(round_trip("rnc v3, version 2's first packer", f1.p, f1.n, &c, &rec, 30, stats) && kept3(&rec) == 0);
        CHECK(strstr(stats, "ProPack's first packer") && !strstr(stats, "pinned"));
        free(c.p); free(rec.p);
        CHECK(round_trip("rnc v3, version 2's second packer", f2.p, f2.n, &c, &rec, 30, stats) && kept3(&rec) == 0);
        CHECK(strstr(stats, "chunk sizes") != NULL);
        free(c.p); free(rec.p);
        /* version 2's record is refused by version 3 */
        CHECK(do_decode(f2.p, f2.n, &c, &rec, err) == VG_OK);
        ptest_buf c2, r2;
        P = P2;
        CHECK(do_decode(f2.p, f2.n, &c2, &r2, err) == VG_OK);
        P = P3;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr2 = ptest_reader(&rm, r2.p, r2.n);
        CHECK(P3->encoded_size(&cr, &rr2, err, sizeof err) == UINT64_MAX && kept3(&r2) == UINT64_MAX);
        free(c.p); free(rec.p); free(c2.p); free(r2.p); free(f1.p); free(f2.p);
    }
    /* refused: a stream that needs corrections, and one no packer made (fixed tables) */
    {
        static const unsigned char corr[] = { 100, 0, 99, 0, 99, 0, 99, 0, 99, 0 };   /* literals at decisions 100, 200 .. 500 */
        ptest_buf f3 = packed(PROPACK_FIRST, 1, 25000, corr, sizeof corr);
        int r3 = do_decode(f3.p, f3.n, &c, &rec, err);
        if (r3 == VG_OK) fprintf(stderr, "  corrected stream decoded: %s\n", err);
        CHECK(r3 == VG_ERR && strstr(err, "plugin gap"));
        free(c.p); free(rec.p); free(f3.p);
        ptest_buf s = rnc1(D, 30000, 9, 3);
        ptest_buf f4 = file(&s, 30000, NULL, 0);
        CHECK(do_decode(f4.p, f4.n, &c, &rec, err) == VG_ERR);
        free(c.p); free(rec.p); free(f4.p); free(s.p);
    }
    P = P1;
}

/* the pinned packers' streams of inputs made to reach each rule, as CRC-32s and sizes: answers this code gave when it
 * was checked against Dungeon Keeper's 769 real files (a change of rule changes them) */
static void make_rule_input(int which, unsigned char *d, size_t n)
{
    uint64_t x = 0x9E3779B97F4A7C15ull * (uint64_t)(which + 1);
    for (size_t i = 0; i < n; ++i) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; d[i] = (unsigned char)(x >> 56); }
    if (which == 0) {   /* text-like with repeats near every chunk end of both packers */
        for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)("abcab cabbage, a cab "[(i * 3 + i / 97) % 21]);
    } else if (which == 1) {   /* runs of zeros, the data ending in one (the compare past the end decides there) */
        for (size_t i = 0; i < n; ++i) if ((i / 300) % 3 == 0 || i > n - 700) d[i] = 0;
    } else if (which == 2) {   /* a string at 0 met again 24,586 bytes on, where the first packer's tree starts at 1 */
        memcpy(d, "UNIQUE", 6); memcpy(d + 24586, "UNIQUE", 6);
    } else if (which == 3) {   /* 3-byte strings ending every 8,192 bytes and 2-byte ones ending every 12,288 */
        for (size_t c = 8192; c <= n; c += 8192) { memcpy(d + c - 3, "QRS", 3); memcpy(d + c - 3000, "QRS", 3); }
        for (size_t c = 12288; c <= n; c += 12288) { d[c - 2] = 'X'; d[c - 1] = 'Y'; d[c - 52] = 'X'; d[c - 51] = 'Y'; memcpy(d + c - 900, "YQRSTU", 6); memcpy(d + c - 1, "YQRSTU", 6); }
    }
}

static void case_v3_rules(void)
{
    static const struct { int model, which; size_t n; uint32_t crc; size_t len; } R[] = {
        { 3, 0, 50000, 0x62DEBE48U, 208 }, { 3, 1, 50000, 0xD9603ED8U, 33162 }, { 3, 3, 50000, 0x24760EBCU, 50161 },
        { 3, 4, 20000, 0x944D37B7U, 20067 }, { 4, 0, 50000, 0xFCD69397U, 247 }, { 4, 1, 50000, 0x222CF43EU, 33190 },
        { 4, 2, 50000, 0x9446BF04U, 50156 }, { 4, 3, 50000, 0x9B44E807U, 50143 },
    };
    unsigned char *d = malloc(60000), *o = malloc(80000);
    propack *w = propack_new();
    for (size_t k = 0; k < sizeof R / sizeof *R; ++k) {
        make_rule_input(R[k].which, d, R[k].n);
        size_t m = R[k].model == 3 ? propack_build3(w, 0, d, R[k].n, o, 80000) : propack_build(w, PROPACK_FIRST4, 0, NULL, 0, d, R[k].n, NULL, 0, o, 80000);
        uint32_t crc = (uint32_t)crc32(0, o, (uInt)m);
        if (getenv("RNC_PRINT_RULES")) printf("        { %d, %d, %zu, 0x%08XU, %zu },\n", R[k].model, R[k].which, R[k].n, crc, m);
        else CHECK(m == R[k].len && crc == R[k].crc);
    }
    /* incompressible bytes: the second packer's first chunk stops at 12,287 bytes (a literal never makes it 12,288) */
    {
        make_rule_input(4, d, 20000);
        size_t m = propack_build3(w, 0, d, 20000, o, 80000);
        ptest_buf s = { o, m, 80000 }, f = file(&s, 20000, NULL, 0);
        size_t sz[8], nc = chunk_sizes(&f, sz, 8);
        CHECK(nc == 2 && sz[0] == 12287);
        free(f.p);
    }
    propack_free(w);
    free(d); free(o);
}

/* RNC 4 (arc-misc5): version 3's packers, every one, and the second packer at its window's edge (propack_build5). Inputs
 * made to reach each of its three rules (the position 32,768 back: 1. not a candidate when its run began outside the
 * window; 2. when the decision begins a run, positions of a run that began outside it, up to as far inside as it began
 * outside, are not either; 3. the look sees the current position when the position 32,768 back begins a run of its key):
 * packer 5's streams as CRC-32s and sizes (the answers of the code that made the 13 depot files and 490 of the 491), each
 * other than model 3's; their files made again by version 4 (packer 5), refused by version 3. Version 3's known answers
 * and paths through version 4; the two versions' records refused by each other. */
static void make_edge_input(int which, unsigned char *d, size_t n)
{
    uint64_t x = 0x9E3779B97F4A7C15ull * (uint64_t)(which + 7);
    for (size_t i = 0; i < n; ++i) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; d[i] = (unsigned char)(x >> 56); }
    if (which == 0) {   /* rule 1: runs of 05 ending 32,768 apart with the same 21 bytes after both */
        memset(d + 1000, 5, 3000); memset(d + 35268, 5, 1500);
        memcpy(d + 4000, "TAILSTRING-0123456789", 21); memcpy(d + 36768, "TAILSTRING-0123456789", 21);
        d[35267] = 5;
    } else if (which == 1) {   /* rule 2: zeros from 0, then runs of 225 and 226 zeros (FRAC07.DAT's shape) */
        memset(d, 0, 8243); memset(d + 37004, 0, 225); memset(d + 37260, 0, 226); d[37259] = 0x49; d[37260 + 226] = 0x47;
    } else if (which == 2) {   /* rule 3: 14 02s at r, 02 02 exactly 32,768 back after a 01, 11 02s 253 back */
        const size_t r = 40000;
        d[r - 1] = 1; memset(d + r, 2, 14); d[r + 14] = 9;
        d[r - 32768 - 1] = 1; d[r - 32768] = 2; d[r - 32768 + 1] = 2; d[r - 32768 + 2] = 1;
        d[r - 253 - 1] = 0x44; memset(d + r - 253, 2, 11); d[r - 253 + 11] = 0x33;
        /* and the same shape where the look does not see the current position (nothing of its key 32,768 back): version
         * 2's second packer, whose look always sees it, makes the stream otherwise */
        const size_t r2 = 45000;
        d[r2 - 1] = 0x11; memset(d + r2, 7, 14); d[r2 + 14] = 0x55;
        d[r2 - 300 - 1] = 0x66; memset(d + r2 - 300, 7, 11); d[r2 - 300 + 11] = 0x77;
        /* and once more where 0B 0B lies 32,768 back but its run began a byte earlier: the look does not see r3 */
        const size_t r3 = 47000;
        d[r3 - 1] = 0x12; memset(d + r3, 0x0B, 14); d[r3 + 14] = 0x56;
        d[r3 - 32768 - 2] = 0x13; memset(d + r3 - 32768 - 1, 0x0B, 3); d[r3 - 32768 + 2] = 0x14;
        d[r3 - 400 - 1] = 0x67; memset(d + r3 - 400, 0x0B, 11); d[r3 - 400 + 11] = 0x78;
    }
}

static uint64_t kept4(const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return P4->record_kept(&rr);
}

static void case_v4(void)
{
    const vg_plugin *P1 = P;
    ptest_buf c, rec;
    char stats[256] = "", err[256];
    static const struct { size_t len; uint32_t crc, crc3; } E[3] = {
        { 45668, 0xAEFB5010U, 0xB80BDD69U }, { 41486, 0x5511748FU, 0x9D5D4C3FU }, { 50124, 0x2E39914FU, 0x8DA43FD6U } };
    const size_t n = 50000;
    unsigned char *d = malloc(n), *o = malloc(n + 4096);
    propack *w = propack_new();
    for (int k = 0; k < 3; ++k) {
        make_edge_input(k, d, n);
        size_t m = propack_build5(w, 0, d, n, o, n + 4096), m3;
        uint32_t crc = (uint32_t)crc32(0, o, (uInt)m);
        unsigned char *o3 = malloc(n + 4096);
        m3 = propack_build3(w, 0, d, n, o3, n + 4096);
        uint32_t crc3 = (uint32_t)crc32(0, o3, (uInt)m3);
        free(o3);
        if (getenv("RNC_PRINT_RULES")) printf("        { %zu, 0x%08XU, 0x%08XU },\n", m, crc, crc3);
        CHECK(m == E[k].len && crc == E[k].crc && crc3 == E[k].crc3 && crc != crc3);
        ptest_buf s = { o, m, n + 4096 }, f = file(&s, n, NULL, 0);
        char label[64];
        snprintf(label, sizeof label, "rnc v4, the edge's rule %d", k + 1);
        P = P4;
        CHECK(round_trip(label, f.p, f.n, &c, &rec, 30, stats) && strstr(stats, "window's edge") && kept4(&rec) == 0);
        fprintf(stderr, "  %s: %zu bytes, record %zu: %s\n", label, f.n, rec.n, stats);
        free(c.p); free(rec.p);
        P = P3;
        CHECK(do_decode(f.p, f.n, &c, &rec, err) == VG_ERR && strstr(err, "plugin gap"));
        free(c.p); free(rec.p);
        free(f.p);
    }
    propack_free(w);
    free(d); free(o);
    P = P4;
    /* version 3's known answers and paths, made again by version 4 the same way */
    struct { const char *label, *hex, *want; } K[] = {
        { "rnc v4, SWPE15.DAT", KA_SWPE15, "second packer (pinned)" }, { "rnc v4, HISCORES.DAT", KA_HISCORES, "second packer (pinned)" },
        { "rnc v4, MAP00050.WIB", KA_MAP00050, "second packer (pinned)" }, { "rnc v4, NETFLAG.DAT", KA_NETFLAG, "first packer (pinned)" },
    };
    for (size_t k = 0; k < sizeof K / sizeof *K; ++k) {
        ptest_buf f = unhex(K[k].hex);
        CHECK(round_trip(K[k].label, f.p, f.n, &c, &rec, 30, stats) && strstr(stats, K[k].want) && kept4(&rec) == 0);
        free(c.p); free(rec.p); free(f.p);
    }
    {
        ptest_buf f3 = packed3(3, 60000), f4 = packed3(PROPACK_FIRST4, 30000), f2 = packed(PROPACK_SECOND, 2, 20000, NULL, 0);
        CHECK(round_trip("rnc v4, the second packer pinned", f3.p, f3.n, &c, &rec, 40, stats) && strstr(stats, "second packer (pinned)") && kept4(&rec) == 0);
        free(c.p); free(rec.p);
        CHECK(round_trip("rnc v4, the first packer pinned", f4.p, f4.n, &c, &rec, 40, stats) && strstr(stats, "first packer (pinned)") && kept4(&rec) == 0);
        free(c.p); free(rec.p);
        CHECK(round_trip("rnc v4, version 2's second packer", f2.p, f2.n, &c, &rec, 30, stats) && strstr(stats, "chunk sizes") && kept4(&rec) == 0);
        /* the records of versions 3 and 4 refused by each other */
        ptest_buf c3, r3;
        P = P3;
        CHECK(do_decode(f2.p, f2.n, &c3, &r3, err) == VG_OK);
        P = P4;
        ptest_mem cm, rm, rm4;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr3 = ptest_reader(&rm, r3.p, r3.n), rr4 = ptest_reader(&rm4, rec.p, rec.n);
        CHECK(P4->encoded_size(&cr, &rr3, err, sizeof err) == UINT64_MAX && kept4(&r3) == UINT64_MAX);
        CHECK(P3->encoded_size(&cr, &rr4, err, sizeof err) == UINT64_MAX && kept3(&rec) == UINT64_MAX);
        free(c.p); free(rec.p); free(c3.p); free(r3.p);
        free(f2.p); free(f3.p); free(f4.p);
    }
    /* refused: a stream that needs corrections */
    {
        static const unsigned char corr[] = { 100, 0, 99, 0, 99, 0, 99, 0, 99, 0 };
        ptest_buf f = packed(PROPACK_FIRST, 1, 25000, corr, sizeof corr);
        CHECK(do_decode(f.p, f.n, &c, &rec, err) == VG_ERR && strstr(err, "plugin gap"));
        free(c.p); free(rec.p); free(f.p);
    }
    P = P1;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RNC", 1);
    P2 = vg_plugin_find("RNC", 2);
    P3 = vg_plugin_find("RNC", 3);
    P4 = vg_plugin_find("RNC", 4);
    CHECK(P2 != NULL && P3 != NULL && P4 != NULL);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(i % 5 == 0 ? rnd() : i > 64 && rnd() % 3 ? D[i - 1 - rnd() % 60] : 'a' + rnd() % 4);
    if (argc > 1) { if (getenv("RNC_VERSION") && atoi(getenv("RNC_VERSION")) == 2) P = P2; if (getenv("RNC_VERSION") && atoi(getenv("RNC_VERSION")) == 3) P = P3; if (getenv("RNC_VERSION") && atoi(getenv("RNC_VERSION")) == 4) P = P4; for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "RNC ProPack\n");
    case_codec();
    case_plugin();
    case_v2();
    case_v3();
    case_v3_rules();
    case_v4();
    return PTEST_DONE();
}
