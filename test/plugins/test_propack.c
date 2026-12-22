/* test_propack.c - RNC1 streams as ProPack's two packers make them (src/plugins/propack.c). A second, plain writing of
 * each packer here (a tree searched by comparing every node from its second byte, a nearest-longest search over every
 * distance, Huffman lengths over a list with dead entries, its own bit writer) makes streams of several kinds of data:
 * propack_build must make the same bytes with no corrections, and propack_corrections must find none for them; streams
 * whose parse was forced away from the packer's here and there need corrections, and those make them again; the lead
 * bits, empty and tiny data, long runs (nodes replaced, matches cut at the chunk's end); a stream of the second packer's
 * shape is refused by the first; damaged corrections are refused or make something, never more. */
#include "propack.h"
#include "rnc.h"

#include "ppc.h"

/* ---- the plain packers ---- */

typedef struct rit { uint32_t run, dist, len; } rit;

static int32_t TL[40000], TR[40000], TU[40000], TROOT[256];

static void t_ins(const unsigned char *d, size_t dn, size_t base, size_t q, uint32_t *len, uint32_t *dist)
{
    int32_t x = (int32_t)(q - base);
    size_t lim = dn - q < 1024 ? dn - q : 1024;
    TL[x] = TR[x] = -1;
    *len = 0; *dist = 0;
    if (TROOT[d[q]] < 0) { TROOT[d[q]] = x; TU[x] = -1 - d[q]; return; }
    int32_t p = TROOT[d[q]];
    for (;;) {
        size_t i = 1;
        while (i < lim && d[q + i] == d[base + (size_t)p + i]) ++i;
        if (i > *len) { *len = (uint32_t)i; *dist = (uint32_t)(q - base - (size_t)p); }
        if (i >= lim) {
            TL[x] = TL[p]; TR[x] = TR[p]; TU[x] = TU[p];
            if (TL[x] >= 0) TU[TL[x]] = x;
            if (TR[x] >= 0) TU[TR[x]] = x;
            if (TU[p] < 0) TROOT[-1 - TU[p]] = x; else if (TL[TU[p]] == p) TL[TU[p]] = x; else TR[TU[p]] = x;
            return;
        }
        int32_t *next = d[q + i] > d[base + (size_t)p + i] ? &TR[p] : &TL[p];
        if (*next < 0) { *next = x; TU[x] = p; return; }
        p = *next;
    }
}

static void near_longest(const unsigned char *d, size_t dn, size_t r, uint32_t *len, uint32_t *dist)
{
    *len = 0; *dist = 0;
    if (r + 1 >= dn) return;
    size_t lim = dn - r < 4096 ? dn - r : 4096;
    unsigned seen = 0;
    size_t budget = 1 << 18;   /* (bytes compared at one place, at most; a place's compare is skipped when its byte at the best length differs) */
    for (size_t D = 1; D <= r && D <= 32768 && seen < 4096; ++D) {
        if (d[r - D] != d[r] || d[r - D + 1] != d[r + 1]) continue;
        seen++;
        if (*len && d[r - D + *len] != d[r + *len]) continue;
        size_t l = 2;
        while (l < lim && d[r - D + l] == d[r + l]) ++l;
        if (l > budget) break;
        budget -= l;
        if (l > *len) { *len = (uint32_t)l; *dist = (uint32_t)D; if (l == lim) break; }
    }
}

/* the list Huffman: entries never moved, dead ones skipped; a join goes to the end (packer 1) or into the lighter's
 * entry (packer 2) */
static int t_huff(int model, const uint64_t *f, unsigned *len)
{
    uint64_t wt[64];
    int alive[64], up[64], leaf[64], n = 0, nl;
    for (int s = 0; s < 32; ++s) { len[s] = 0; if (f[s]) { wt[n] = f[s]; alive[n] = 1; up[n] = -1; leaf[n] = s; n++; } }
    nl = n;
    if (n == 1) { len[leaf[0]] = 1; return 0; }
    int slot[64];   /* entry -> the node it holds */
    for (int i = 0; i < n; ++i) slot[i] = i;
    int nodes = n, live = n;
    while (live > 1) {
        int a = -1, b = -1;
        for (int i = 0; i < n; ++i) {
            if (!alive[i]) continue;
            if (a < 0 || wt[i] < wt[a]) { b = a; a = i; } else if (b < 0 || wt[i] < wt[b]) b = i;
        }
        int z = nodes++;
        up[slot[a]] = z; up[slot[b]] = z; up[z] = -1;
        if (model == 1) { wt[n] = wt[a] + wt[b]; alive[n] = 1; slot[n] = z; n++; alive[a] = alive[b] = 0; }
        else { wt[a] += wt[b]; slot[a] = z; alive[b] = 0; }
        live--;
    }
    for (int i = 0; i < nl; ++i) { unsigned dp = 0; for (int p = i; up[p] >= 0; p = up[p]) dp++; len[leaf[i]] = dp; if (dp > 15) return -1; }
    return 0;
}

typedef struct wr { ptest_buf b; size_t word; unsigned used; int have; } wr;
static void put1(wr *w, unsigned bit)
{
    if (!w->have || w->used == 16) { w->word = w->b.n; w8(&w->b, 0); w8(&w->b, 0); w->used = 0; w->have = 1; }
    if (bit) w->b.p[w->word + (w->used >> 3)] |= (unsigned char)(1u << (w->used & 7));
    w->used++;
}
static void putn(wr *w, uint32_t v, unsigned n) { for (unsigned i = 0; i < n; ++i) put1(w, v >> i & 1); }
static unsigned vcls(uint32_t x) { unsigned v = 0; while (x >> v) ++v; return x < 2 ? x : v; }

typedef struct tb { unsigned len[32], code[32], num; } tb;
static void t_table(int model, const uint64_t *f, tb *t, wr *w)
{
    CHECK(t_huff(model, f, t->len) == 0);
    t->num = 0;
    for (unsigned s = 0; s < 32; ++s) if (t->len[s]) t->num = s + 1;
    unsigned code = 0;
    for (unsigned l = 1; l <= 15; ++l, code <<= 1)
        for (unsigned s = 0; s < t->num; ++s) if (t->len[s] == l) { t->code[s] = code++; }
    putn(w, t->num, 5);
    for (unsigned s = 0; s < t->num; ++s) putn(w, t->len[s], 4);
}
static void t_value(wr *w, const tb *t, uint32_t x)
{
    unsigned c = vcls(x);
    for (int i = (int)t->len[c] - 1; i >= 0; --i) put1(w, t->code[c] >> i & 1);   /* the code, high bit first */
    if (c >= 2) putn(w, x - (1u << (c - 1)), c - 1);
}

static void t_chunk(int model, wr *w, const unsigned char *d, size_t cs, const rit *it, size_t ni)
{
    uint64_t fr[32] = { 0 }, fd[32] = { 0 }, fl[32] = { 0 };
    for (size_t k = 0; k < ni; ++k) { fr[vcls(it[k].run)]++; if (k + 1 < ni) { fd[vcls(it[k].dist - 1)]++; fl[vcls(it[k].len - 2)]++; } }
    tb tr, td, tl;
    t_table(model, fr, &tr, w); t_table(model, fd, &td, w); t_table(model, fl, &tl, w);
    putn(w, (uint32_t)ni, 16);
    for (size_t k = 0; k < ni; ++k) {
        t_value(w, &tr, it[k].run);
        wbytes(&w->b, d + cs, it[k].run);
        cs += it[k].run;
        if (k + 1 < ni) { t_value(w, &td, it[k].dist - 1); t_value(w, &tl, it[k].len - 2); cs += it[k].len; }
    }
}

static int ok2(uint32_t l, uint32_t d) { return l >= 3 || (l == 2 && d <= 256); }

/* d[0, dn) as packer `model` packs it, every `every`-th decision (from `from`) forced: a match made a literal, or a
 * literal made the longest match there of 2 or more when one fits; chunk sizes (packer 2) into ch */
static ptest_buf t_pack(int model, unsigned lead, const unsigned char *d, size_t dn, unsigned every, unsigned from, uint32_t *ch, size_t *nch)
{
    wr w;
    memset(&w, 0, sizeof w);
    putn(&w, lead, 2);
    rit *it = malloc((dn + 2) * sizeof *it);
    static uint32_t bl[8194], bd[8194];
    size_t r = 0, k = 0;
    *nch = 0;
    while (r < dn) {
        size_t cs = r, ce = dn, ni = 0;
        uint32_t run = 0;
        if (model == 1) {
            ce = dn - cs < 8192 ? dn : cs + 8192;
            size_t base = cs > 24576 ? cs - 24576 : 0;
            uint32_t l, dd;
            for (int i = 0; i < 256; ++i) TROOT[i] = -1;
            for (size_t q = base; q < ce; ++q) {
                t_ins(d, dn, base, q, &l, &dd);
                if (q >= cs) { if (l > ce - q) l = (uint32_t)(ce - q); bl[q - cs] = l; bd[q - cs] = l ? dd : 0; }
            }
            bl[ce - cs] = bl[ce - cs + 1] = 0;
        }
        while (r < ce) {
            uint32_t len = 0, dist = 0, l, dd, l1, d1;
            if (model == 1) {
                l = bl[r - cs]; dd = bd[r - cs]; l1 = bl[r - cs + 1];
                if (l >= 3 && l1 < l + 2) { len = l; dist = dd; }
            } else {
                near_longest(d, dn, r, &l, &dd);
                if (ok2(l, dd) && r + l > cs + 12288) break;   /* (a chunk rule of this test's own) */
                near_longest(d, dn, r + 1, &l1, &d1);
                if (ok2(l, dd) && !(ok2(l1, d1) && l1 > l)) { len = l; dist = dd; }
            }
            if (every && k >= from && (k - from) % every == 0) {
                if (len) len = 0;
                else if (model == 1 && l >= 2) { len = l; dist = dd; }
                else if (model == 2 && l >= 2 && r + l <= dn) { len = l; dist = dd; }
            }
            k++;
            if (len) { rit x = { run, dist, len }; it[ni++] = x; run = 0; r += len; }
            else { run++; r++; }
        }
        rit x = { run, 0, 0 };
        it[ni++] = x;
        t_chunk(model, &w, d, cs, it, ni);
        if (model == 2 && r < dn) ch[(*nch)++] = (uint32_t)(r - cs);
    }
    if (w.have && w.used <= 8 && w.word + 2 == w.b.n) w.b.n--;
    free(it);
    return w.b;
}

/* ---- the checks ---- */

static unsigned char D1[70000], D2[40000], D3[30000];
static propack *W;
static int whole_seen;

static void one(const char *what, int model, unsigned lead, const unsigned char *d, size_t dn, unsigned every, unsigned from)
{
    uint32_t ch[64];
    size_t nch = 0;
    ptest_buf s = t_pack(model, lead, d, dn, every, from, ch, &nch);
    unsigned lead2 = 9;
    uint32_t *ch2 = NULL;
    size_t nch2 = 0, cn = 0;
    unsigned char *corr = NULL;
    int rc = propack_corrections(W, model, s.p, s.n, d, dn, &lead2, &ch2, &nch2, &corr, &cn);
    CHECK(rc == 0);
    if (rc) { fprintf(stderr, "  %s: no corrections\n", what); free(s.p); return; }
    CHECK(lead2 == lead && nch2 == nch && (nch == 0 || memcmp(ch2, ch, nch * sizeof *ch) == 0));
    if (every) CHECK(cn > 0); else CHECK(cn == 0);
    unsigned char *o = malloc(s.n + 16);
    size_t m = propack_build(W, model, lead, ch2, nch2, d, dn, corr, cn, o, s.n + 16);
    int same = m == s.n && memcmp(o, s.p, s.n) == 0;
    CHECK(same);
    if (!same) { size_t k = 0; while (k < m && k < s.n && o[k] == s.p[k]) ++k; fprintf(stderr, "  %s: built %zu, wanted %zu, first difference at %zu\n", what, m, s.n, k); }
    /* too little room: the length still */
    if (s.n > 4) CHECK(propack_build(W, model, lead, ch2, nch2, d, dn, corr, cn, o, s.n / 2) == s.n);
    /* the same stream with its cut last word written whole: the flag found, the stream made again */
    if (s.n && propack_build(W, model, lead | PROPACK_WHOLE, ch2, nch2, d, dn, corr, cn, o, s.n + 16) == s.n + 1) {
        ptest_buf s2 = { 0 };
        wbytes(&s2, s.p, s.n);
        w8(&s2, 0);
        unsigned l3 = 0;
        uint32_t *c3 = NULL;
        size_t n3 = 0, k3 = 0;
        unsigned char *r3 = NULL;
        CHECK(propack_corrections(W, model, s2.p, s2.n, d, dn, &l3, &c3, &n3, &r3, &k3) == 0 && l3 == (lead | PROPACK_WHOLE));
        CHECK(propack_build(W, model, l3, c3, n3, d, dn, r3, k3, o, s.n + 16) == s2.n && memcmp(o, s2.p, s2.n) == 0);
        whole_seen++;
        free(c3); free(r3); free(s2.p);
    }
    /* the stream decodes to d */
    unsigned char *dec = malloc(dn + 1), *words = malloc(s.n + 1);
    size_t wn, used;
    CHECK(rnc1_split(s.p, s.n, dec, dn, words, &wn, &used) == 0 && memcmp(dec, d, dn) == 0 && used == s.n);
    fprintf(stderr, "  %s: %zu bytes, stream %zu, corrections %zu, chunks %zu\n", what, dn, s.n, cn, nch);
    /* damaged corrections: refused, or some stream, never past the room */
    for (int t = 0; t < 60 && cn; ++t) {
        unsigned char *c2 = malloc(cn + 8);
        memcpy(c2, corr, cn);
        size_t n2 = cn;
        switch (t % 4) {
        case 0: c2[rnd() % cn] ^= (unsigned char)(1u << (rnd() % 8)); break;
        case 1: n2 = rnd() % cn; break;
        case 2: c2[n2++] = (unsigned char)rnd(); break;
        default: c2[rnd() % cn] = (unsigned char)rnd(); break;
        }
        memset(o, 0xA5, s.n + 16);
        size_t m2 = propack_build(W, model, lead, ch2, nch2, d, dn, c2, n2, o, s.n);
        if (m2 != SIZE_MAX && m2 > s.n) CHECK(o[s.n] == 0xA5 && o[s.n + 15] == 0xA5);
        free(c2);
    }
    free(dec); free(words); free(o); free(corr); free(ch2); free(s.p);
}

int main(void)
{
    W = propack_new();
    CHECK(W != NULL);
    for (size_t i = 0; i < sizeof D1; ++i) D1[i] = (unsigned char)(i % 7 == 0 ? rnd() : i > 64 && rnd() % 4 ? D1[i - 1 - rnd() % (i < 30000 ? 200 : 30000)] : 'a' + rnd() % 6);
    for (size_t i = 0; i < sizeof D2; ++i) D2[i] = (unsigned char)(i < 9000 ? 0 : i < 20000 ? (i / 3) % 5 : i % 11 == 0 ? rnd() % 3 : 0);
    for (size_t i = 0; i < sizeof D3; ++i) D3[i] = (unsigned char)(i % 2 ? (i >> 4) & 3 : i % 9 ? 7 : rnd() % 4);
    fprintf(stderr, "ProPack's packers\n");
    one("first, varied", 1, 0, D1, sizeof D1, 0, 0);
    one("first, runs", 1, 0, D2, sizeof D2, 0, 0);
    one("first, words", 1, 2, D3, sizeof D3, 0, 0);
    one("first, forced", 1, 1, D1, sizeof D1, 97, 5);
    one("first, forced from the start", 1, 0, D3, sizeof D3, 31, 0);
    one("first, tiny", 1, 3, D1 + 100, 37, 0, 0);
    one("first, empty", 1, 0, D1, 0, 0, 0);
    one("second, varied", 2, 0, D1, 40000, 0, 0);
    one("second, runs", 2, 0, D2, sizeof D2, 0, 0);
    one("second, words", 2, 1, D3, sizeof D3, 0, 0);
    one("second, forced", 2, 0, D1, 40000, 89, 3);
    one("second, tiny", 2, 0, D3 + 5, 50, 0, 0);
    CHECK(whole_seen >= 3);   /* (streams whose last word was cut, then written whole) */
    /* the second packer's stream of more than one chunk is not the first's */
    {
        uint32_t ch[64];
        size_t nch;
        ptest_buf s = t_pack(2, 0, D1, 40000, 0, 0, ch, &nch);
        unsigned lead;
        uint32_t *c2;
        size_t n2, cn;
        unsigned char *corr;
        CHECK(nch > 0 && propack_corrections(W, 1, s.p, s.n, D1, 40000, &lead, &c2, &n2, &corr, &cn) == -1);
        /* nor another's decoded bytes */
        CHECK(propack_corrections(W, 2, s.p, s.n, D2, 40000, &lead, &c2, &n2, &corr, &cn) == -1);
        /* corrections naming a match before the start, or past the end, or chunks that do not fit: refused */
        unsigned char o[64], bad1[] = { 0, 3, 5 }, bad2[] = { 0, 0 };
        uint32_t big = 50000;
        CHECK(propack_build(W, 1, 0, NULL, 0, D1, 100, bad1, sizeof bad1, o, sizeof o) == SIZE_MAX);
        CHECK(propack_build(W, 1, 0, NULL, 0, D1, 100, bad2, sizeof bad2 - 1, o, sizeof o) == SIZE_MAX);
        unsigned char late[] = { 120, 0 };
        CHECK(propack_build(W, 1, 0, NULL, 0, D1, 100, late, sizeof late, o, sizeof o) == SIZE_MAX);
        CHECK(propack_build(W, 2, 0, &big, 1, D1, 40000, NULL, 0, o, sizeof o) == SIZE_MAX);
        CHECK(propack_build(W, 3, 0, NULL, 0, D1, 100, NULL, 0, o, sizeof o) == SIZE_MAX);
        free(s.p);
    }
    propack_free(W);
    return PTEST_DONE();
}
