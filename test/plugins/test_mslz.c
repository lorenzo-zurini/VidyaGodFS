/* test_mslz.c - Microsoft's LZSS streams (src/plugins/mslz.c). Both layouts: round trips of six kinds of data at many
 * sizes (the predictor's own streams need no fix), the predictor pinned by known answers (recorded once its SZDD streams
 * made RollerCoaster Tycoon's setup.boot files bit for bit), streams another encoder wrote (a brute-force greedy parse
 * with other tie rules, a lazy one, literals only, matches cut at the end, stray bits after the last item) made again
 * from their fixes, and damaged streams and fixes refused. */
#include "mslz.h"

#include "pcodec.h"
#include "ptest.h"

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

/* ---- another encoder: brute force over the 4096 places, by rule ---------------------------------------------------- */
/* rule 0: the longest, the nearest of equal ones; 1: the farthest; 2: literals only; 3: lazy (a literal when the next
 * position has a longer match) */
static size_t other(int fmt, int rule, const unsigned char *d, size_t dn, unsigned char *out, unsigned stray)
{
    const int F = fmt == MSLZ_SZDD ? 16 : 18;
    unsigned char ring[4096];
    memset(ring, ' ', sizeof ring);
    size_t o = 0, k = 0, fl = 0;
    int bit = 8;
    unsigned r = 4096 - 16;   /* SZDD: the place of position k is (4080 + k) mod 4096 */
    while (k < dn) {
        if (bit == 8) { fl = o++; out[fl] = 0; bit = 0; }
        /* the best match at k */
        size_t best = 0, bd = 0;
        for (size_t dist = 1; dist <= 4096 && rule != 2; ++dist) {
            if (fmt == MSLZ_HELP && dist > k) break;
            if (fmt == MSLZ_SZDD && dist > 4096 - (size_t)F) break;   /* (the ring holds 4080 earlier places) */
            size_t l = 0;
            while (l < (size_t)F && k + l < dn) {
                unsigned char c = (k + l >= dist) ? d[k + l - dist] : ring[(r - dist + l) & 4095];
                if (c != d[k + l]) break;
                ++l;
            }
            if (l > best || (l == best && rule == 1 && l >= 3)) { best = l; bd = dist; }
        }
        if (rule == 3 && best >= 3 && best < (size_t)F && k + 1 < dn) {
            size_t b2 = 0;
            for (size_t dist = 1; dist <= 4000 && dist <= k + 1; ++dist) {
                size_t l = 0;
                while (l < (size_t)F && k + 1 + l < dn && d[k + 1 + l - dist] == d[k + 1 + l]) ++l;
                if (l > b2) b2 = l;
            }
            if (b2 > best) best = 0;
        }
        if (best >= 3) {
            unsigned code;
            if (fmt == MSLZ_SZDD) {
                unsigned place = (unsigned)(r - bd) & 4095;
                code = (place & 0xFF) | ((place >> 4 & 0xF0) | (unsigned)(best - 3)) << 8;
            } else {
                code = (unsigned)(bd - 1) | (unsigned)(best - 3) << 12;
                out[fl] |= (unsigned char)(1u << bit);
            }
            out[o++] = (unsigned char)code;
            out[o++] = (unsigned char)(code >> 8);
            for (size_t j = 0; j < best; ++j) { ring[r] = d[k + j]; r = (r + 1) & 4095; }
            k += best;
        } else {
            if (fmt == MSLZ_SZDD) out[fl] |= (unsigned char)(1u << bit);
            out[o++] = d[k];
            ring[r] = d[k];
            r = (r + 1) & 4095;
            ++k;
        }
        ++bit;
    }
    if (bit < 8 && bit > 0) out[fl] |= (unsigned char)(stray << bit);
    return o;
}

static int roundtrip_fixes(mslz *w, int fmt, const unsigned char *s, size_t n, const unsigned char *d, size_t dn, size_t *nfix_out)
{
    unsigned char *fix = NULL, *o = malloc(n + 64);
    size_t nfix = 0, used = 0;
    int ok = mslz_fixes(w, fmt, s, n, d, dn, &fix, &nfix, &used) == 0 && used == n;
    if (ok) ok = mslz_encode(w, fmt, d, dn, fix, nfix, o, n + 64) == n && memcmp(o, s, n) == 0;
    if (ok && nfix_out) *nfix_out = nfix;
    free(fix); free(o);
    return ok;
}

static void case_roundtrips(void)
{
    static const size_t sizes[] = { 0, 1, 2, 3, 15, 16, 17, 18, 19, 4079, 4080, 4096, 4097, 9000, 70000 };
    mslz *w = mslz_new();
    unsigned char *d = malloc(70000), *s = malloc(90000), *o = malloc(70001);
    int bad = 0;
    for (int fmt = MSLZ_SZDD; fmt <= MSLZ_HELP; ++fmt)
        for (int kind = 0; kind < 6; ++kind)
            for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; ++i) {
                size_t n = sizes[i];
                pc_data(kind, d, n);
                size_t m = mslz_encode(w, fmt, d, n, NULL, 0, s, 90000);
                o[n] = 0xA5;
                size_t nfix = 0;
                if (m > 90000 || mslz_decode(fmt, s, m, o, n) != m || (n && memcmp(o, d, n)) || o[n] != 0xA5 ||
                    !roundtrip_fixes(w, fmt, s, m, d, n, &nfix) || nfix != 2) {
                    ++bad;
                    fprintf(stderr, "  fmt %d kind %d size %zu\n", fmt, kind, n);
                }
            }
    CHECK(bad == 0);
    /* SZDD: a file of spaces is matched into the ring's fill from its first byte */
    memset(d, ' ', 3000);
    size_t m = mslz_encode(w, MSLZ_SZDD, d, 3000, NULL, 0, s, 90000);
    CHECK(m < 3000 / 16 * 2 + 3000 / 16 / 8 + 8 && s[0] == 0x00 && mslz_decode(MSLZ_SZDD, s, m, o, 3000) == m && memcmp(o, d, 3000) == 0);
    /* HELP: nothing before the start: the first byte is a literal, then a match of the run at distance 1 */
    m = mslz_encode(w, MSLZ_HELP, d, 3000, NULL, 0, s, 90000);
    CHECK(m > 3 && (s[0] & 1) == 0 && s[1] == ' ' && (s[0] & 2) && s[2] == 0 && (s[3] >> 4) == 15);
    /* the longest matches: SZDD 16 bytes (length code 13), HELP 18 (15) */
    pc_data(1, d, 70000);
    m = mslz_encode(w, MSLZ_SZDD, d, 70000, NULL, 0, s, 90000);
    unsigned maxl = 0;
    { size_t p = 0, k = 0; int bit = 8; unsigned fl = 0;
      while (k < 70000) { if (bit == 8) { fl = s[p++]; bit = 0; } if (fl >> bit++ & 1) { ++p; ++k; } else { unsigned l = (s[p + 1] & 15) + 3; if (l > maxl) maxl = l; p += 2; k += l; } } }
    CHECK(maxl == 16);
    free(d); free(s); free(o);
    mslz_free(w);
}

/* known answers: the predictor's streams of fixed data, recorded once SZDD's were checked against COMPRESS.EXE's */
#define KA_SZ_N 46887
#define KA_SZ_H 0x256c0f59da0c1bceull
#define KA_HL_N 9559
#define KA_HL_H 0xa3c8847bf8f834cbull

static void case_known(void)
{
    mslz *w = mslz_new();
    unsigned char *d = malloc(60000), *s = malloc(80000), *o3 = malloc(80000);
    pc_data(4, d, 60000);
    size_t m1 = mslz_encode(w, MSLZ_SZDD, d, 60000, NULL, 0, s, 80000);
    uint64_t h1 = fnv(s, m1);
    pc_data(1, d, 50000);
    size_t m2 = mslz_encode(w, MSLZ_HELP, d, 50000, NULL, 0, s, 80000);
    uint64_t h2 = fnv(s, m2);
    CHECK(m1 == KA_SZ_N && h1 == KA_SZ_H && m2 == KA_HL_N && h2 == KA_HL_H);
    /* MSLZ_HELP2: the Help compiler's tree (other matches than MSLZ_HELP's on data with long repeats and far twins) */
    pc_data(4, d, 50000);
    size_t m3 = mslz_encode(w, MSLZ_HELP2, d, 50000, NULL, 0, s, 80000), m4 = mslz_encode(w, MSLZ_HELP, d, 50000, NULL, 0, o3, 80000);
    uint64_t h3 = fnv(s, m3);
#define KA_H2_N 34396
#define KA_H2_H 0x5fbcd9f083551427ull
    CHECK(m3 == KA_H2_N && h3 == KA_H2_H && (m3 != m4 || memcmp(s, o3, m3)));
    if (m3 != KA_H2_N || h3 != KA_H2_H) fprintf(stderr, "  HELP2 known answer: %zu 0x%016llxull\n", m3, (unsigned long long)h3);
    { size_t dn3 = 0; unsigned char *chk = malloc(50000); CHECK(mslz_decode(MSLZ_HELP2, s, m3, chk, 50000) == m3 && !memcmp(chk, d, 50000)); (void)dn3; free(chk); }
    if (m1 != KA_SZ_N || h1 != KA_SZ_H || m2 != KA_HL_N || h2 != KA_HL_H)
        fprintf(stderr, "  known answers: %zu 0x%016llxull %zu 0x%016llxull\n", m1, (unsigned long long)h1, m2, (unsigned long long)h2);
    free(d); free(s); free(o3);
    mslz_free(w);
}

static void case_other_encoders(void)
{
    mslz *w = mslz_new();
    unsigned char *d = malloc(20000), *s = malloc(30000), *o = malloc(30000);
    int bad = 0, fixed = 0;
    for (int fmt = MSLZ_SZDD; fmt <= MSLZ_HELP; ++fmt)
        for (int rule = 0; rule < 4; ++rule)
            for (int kind = 1; kind < 6; ++kind) {
                size_t n = 3000 + (size_t)kind * 1777;
                pc_data(kind, d, n);
                for (unsigned stray = 0; stray < 2; ++stray) {
                    size_t m = other(fmt, rule, d, n, s, stray);
                    size_t nfix = 0;
                    if (mslz_decode(fmt, s, m, o, n) != m || memcmp(o, d, n) || !roundtrip_fixes(w, fmt, s, m, d, n, &nfix)) {
                        ++bad;
                        fprintf(stderr, "  other: fmt %d rule %d kind %d stray %u\n", fmt, rule, kind, stray);
                    }
                    if (nfix > 2) ++fixed;
                }
            }
    CHECK(bad == 0);
    CHECK(fixed >= 70);   /* (other parses really differ from the predictor's) */
    if (fixed < 80) fprintf(stderr, "  %d of 80 other streams needed fixes\n", fixed);
    /* a match running past the decoded end (cut there): the decoders cut it, the fixes keep its length */
    {
        unsigned char h[8] = { 0x04, 'a', 'b', 0x01, 0xF0 };   /* HELP: lit a, lit b, match dist 2 len 18 */
        unsigned char want[10] = { 'a', 'b', 'a', 'b', 'a', 'b', 'a', 'b', 'a', 'b' };
        CHECK(mslz_decode(MSLZ_HELP, h, 5, o, 10) == 5 && memcmp(o, want, 10) == 0);
        CHECK(roundtrip_fixes(w, MSLZ_HELP, h, 5, want, 10, NULL));
    }
    free(d); free(s); free(o);
    mslz_free(w);
}

static void case_damage(void)
{
    mslz *w = mslz_new();
    unsigned char *d = malloc(20000), *s = malloc(30000), *o = malloc(30000), *fix = NULL;
    pc_data(3, d, 20000);
    size_t m = mslz_encode(w, MSLZ_HELP, d, 20000, NULL, 0, s, 30000), nfix, used;
    /* cut short */
    CHECK(mslz_decode(MSLZ_HELP, s, m / 2, o, 20000) == SIZE_MAX);
    CHECK(mslz_decode(MSLZ_SZDD, s, 0, o, 1) == SIZE_MAX);
    /* a match reaching before the start (HELP) */
    unsigned char bad[3] = { 0x01, 0x05, 0x00 };
    CHECK(mslz_decode(MSLZ_HELP, bad, 3, o, 3) == SIZE_MAX);
    /* fixes of other bytes */
    d[100] ^= 1;
    CHECK(mslz_fixes(w, MSLZ_HELP, s, m, d, 20000, &fix, &nfix, &used) == -1);
    d[100] ^= 1;
    /* damaged fixes: refused or another stream, never a crash */
    size_t m2 = other(MSLZ_HELP, 1, d, 20000, s, 0);
    CHECK(mslz_fixes(w, MSLZ_HELP, s, m2, d, 20000, &fix, &nfix, &used) == 0 && nfix > 4);
    int refused = 0;
    for (int i = 0; i < 400; ++i) {
        unsigned char *f2 = malloc(nfix + 8);
        memcpy(f2, fix, nfix);
        size_t n2 = nfix;
        switch (i % 4) {
        case 0: f2[(size_t)i * 7919 % nfix] ^= (unsigned char)(1 + i % 255); break;
        case 1: n2 = (size_t)i % nfix; break;
        case 2: f2[n2++] = 0; break;
        case 3: f2[0] = (unsigned char)(i & 0x7F); break;
        }
        size_t r = mslz_encode(w, MSLZ_HELP, d, 20000, f2, n2, o, 30000);
        if (r == SIZE_MAX || r > 30000) ++refused;
        else if (r == m2 && memcmp(o, s, m2) == 0 && !(n2 == nfix && memcmp(f2, fix, nfix) == 0)) ++refused;   /* (a no-op change) */
        free(f2);
    }
    CHECK(refused > 200);
    free(fix);
    /* too little room */
    CHECK(mslz_encode(w, MSLZ_SZDD, d, 20000, NULL, 0, o, 100) > 100);
    free(d); free(s); free(o);
    mslz_free(w);
}


/* held-out bytes (mslz_encode_lit): each is a literal, no match starts at, runs through or copies from one; the fixes of
 * such a stream against the same mask are none, against no mask some */
static void case_held_out(void)
{
    mslz *w = mslz_new();
    enum { N = 20000 };
    unsigned char *d = malloc(N), *lit = calloc(N, 1), *s = malloc(N * 2), *fix = NULL;
    pc_data(1, d, N);
    for (size_t r = 100; r + 48 < N; r += 300 + r % 97) for (size_t i = 0; i < (r % 3 ? 20u : 48u); ++i) lit[r + i] = 1;
    memcpy(d + 5000, d + 4000, 600);   /* (long matches across held-out bytes would be there to take) */
    size_t m = mslz_encode_lit(w, MSLZ_HELP, d, lit, N, NULL, 0, s, N * 2), nfix = 0, used = 0;
    int ok = 1;
    size_t p = 0, k = 0;
    while (k < N && ok) {
        unsigned fl = s[p++];
        for (int bit = 0; bit < 8 && k < N; ++bit) {
            if (!(fl >> bit & 1)) { ++p; ++k; continue; }
            unsigned code = s[p] | (unsigned)s[p + 1] << 8, L = (code >> 12) + 3, D = (code & 0xFFF) + 1;
            p += 2;
            for (unsigned j = 0; j < L && k + j < N; ++j) if (lit[k + j] || lit[k + j - D]) ok = 0;
            k += L;
        }
    }
    CHECK(ok);
    CHECK(mslz_fixes_lit(w, MSLZ_HELP, s, m, d, lit, N, &fix, &nfix, &used) == 0 && used == m && nfix == 2);
    free(fix);
    CHECK(mslz_fixes(w, MSLZ_HELP, s, m, d, N, &fix, &nfix, &used) == 0 && nfix > 20);
    free(fix);
    free(d); free(lit); free(s);
    mslz_free(w);
}

int main(void)
{
    fprintf(stderr, "mslz\n");
    case_roundtrips();
    case_known();
    case_other_encoders();
    case_damage();
    case_held_out();
    return PTEST_DONE();
}
