/* test_d64m.c - the Deflate64 model codec (d64m.h). Streams are written here (pd64.h): a fixed block, a dynamic block, a
 * stored block, matches past 258 bytes, a short length sent with code 285, matches 16 KiB and more back, distances near
 * 64 KiB; tokens the model predicts (literals of noise, the longest nearest match) and tokens it does not (a literal where
 * a match is, a shorter match, a farther one). Each decodes to its bytes and is made again bit for bit; a stream of the
 * model's own tokens needs no correction (a small record). Damaged records and streams are refused, never a crash. */
#include "pd64.h"
#include "d64m.h"

static unsigned char D[150000];

static void round_trip(const char *label, const ptest_buf *s, size_t dn, size_t max_rec)
{
    unsigned char *out = malloc(dn + 16), *rec = NULL, *back = malloc(s->n);
    size_t used = 0, on = 0, rn = 0;
    int ok = d64m_decode(s->p, s->n, &used, out, dn + 16, &on, &rec, &rn) == 0 && used == s->n && on == dn && memcmp(out, D, dn) == 0;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: does not decode\n", label); free(out); free(back); return; }
    CHECK(d64m_encode(D, dn, rec, rn, back, s->n) == 0 && memcmp(back, s->p, s->n) == 0);
    if (max_rec) CHECK(rn <= max_rec);
    if (max_rec && rec[rn - 1] == 0) {   /* (no corrections: one past the last token must be refused) */
        unsigned char *r4 = malloc(rn + 4);
        memcpy(r4, rec, rn);
        r4[rn - 1] = 1; r4[rn] = 0xff; r4[rn + 1] = 0xff; r4[rn + 2] = 0x7f; r4[rn + 3] = 0;
        CHECK(d64m_encode(D, dn, r4, rn + 4, back, s->n) != 0);
        free(r4);
    }
    fprintf(stderr, "  %s: stream %zu, record %zu\n", label, s->n, rn);
    /* refusals: a stream one byte longer or shorter, other bytes under a match, damaged records */
    CHECK(d64m_encode(D, dn, rec, rn, back, s->n + 1) != 0);
    CHECK(d64m_encode(D, dn, rec, rn - 1, back, s->n) != 0 || rn == 0);
    CHECK(d64m_encode(D, dn - 1, rec, rn, back, s->n) != 0 || memcmp(back, s->p, s->n) != 0);
    for (int k = 0; k < 300; ++k) {
        unsigned char *r2 = malloc(rn);
        memcpy(r2, rec, rn);
        r2[ps_rnd() % rn] ^= (unsigned char)(1u << (ps_rnd() % 8));
        (void)d64m_encode(D, dn, r2, rn, back, s->n);   /* (another record may make another stream: never a crash) */
        free(r2);
    }
    for (int k = 0; k < 100; ++k) {
        unsigned char *s2 = malloc(s->n), *r3 = NULL;
        memcpy(s2, s->p, s->n);
        s2[ps_rnd() % s->n] ^= (unsigned char)(1u << (ps_rnd() % 8));
        size_t u2, o2, n2;
        if (d64m_decode(s2, s->n, &u2, out, dn + 16, &o2, &r3, &n2) == 0) free(r3);
        free(s2);
    }
    free(rec); free(out); free(back);
}

/* the model's own tokens for D[0, n): the longest nearest match (full search), a literal when the next position has a
 * longer one or the match is 3 bytes 16 KiB or more back */
static size_t model_tokens(ptok *t, size_t n)
{
    size_t nt = 0;
    for (size_t p = 0; p < n;) {
        size_t bl = 0, bd = 0, b2 = 0;
        for (int pass = 0; pass < 2; ++pass) {
            size_t q0 = p + (size_t)pass, best = 0, bdist = 0;
            if (q0 + 3 <= n)
                for (size_t dist = 1; dist <= q0 && dist <= 65536; ++dist) {
                    size_t l = 0;
                    while (q0 + l < n && l < 65538 && D[q0 + l - dist] == D[q0 + l]) l++;
                    if (l >= 3 && l > best) { best = l; bdist = dist; }
                }
            if (best == 3 && bdist >= 16384) best = 0;
            if (!pass) { bl = best; bd = bdist; } else b2 = best;
            if (!bl) break;
        }
        if (bl && p + 1 < n && b2 > bl) bl = 0;
        if (!bl) { t[nt].lit = D[p]; nt++; p++; }
        else { t[nt].lit = -1; t[nt].len = (int)bl; t[nt].dist = (int)bd; nt++; p += bl; }
    }
    return nt;
}

int main(void)
{
    /* noise, then text with repeats, a long run, a copy from 20000 back (3-byte matches far away), a copy ~64 KiB back */
    for (size_t i = 0; i < sizeof D; ++i) {
        if (i < 3000) D[i] = (unsigned char)ps_rnd();
        else if (i < 9000) D[i] = (unsigned char)"setup data, setup files "[i % 24];
        else if (i < 12000) D[i] = 0;
        else if (i < 40000) D[i] = (unsigned char)ps_rnd();
        else if (i < 41000) D[i] = D[i - 20000];
        else if (i < 80000) D[i] = (unsigned char)ps_rnd();
        else if (i < 81000) D[i] = D[i - 65000];
        else D[i] = (unsigned char)ps_rnd();
    }
    /* decisions planted in the noise: equal matches at p and p + 1 ("abc" and "bcd" seen before "abcd": the match is
     * taken); 3-byte matches exactly 16384 back (a literal) and 16383 back (taken) */
    for (size_t k = 0; k < 20; ++k) {
        size_t at = 13000 + 600 * k;
        memcpy(D + at, "\x01\x02\x03", 3); memcpy(D + at + 100, "\x02\x03\x04", 3); memcpy(D + at + 200, "\x01\x02\x03\x04", 4);
        D[at + 3] ^= 0x55; D[at + 103] ^= 0x55; D[at + 204] = (unsigned char)(D[at + 3] ^ 0xaa);
    }
    for (size_t k = 0; k < 10; ++k) {
        size_t at = 30000 + 900 * k, back = k % 2 ? 16383 : 16384;
        memcpy(D + at, D + at - back, 3);
        D[at + 3] = (unsigned char)(D[at - back + 3] ^ 0x77);
        D[at - 1] = (unsigned char)(D[at - back - 1] ^ 0x33);
    }
    pcodes LF, DF;
    p_fixed(&LF, &DF);
    /* 1. the model's own tokens in one fixed block: no corrections */
    {
        size_t n = 40000;
        ptok *t = malloc(sizeof *t * n);
        size_t nt = model_tokens(t, n);
        ptest_buf s = { 0 };
        pbw w = { &s, 0, 0 }; pbw_put(&w, 1, 1); pbw_put(&w, 1, 2); p_tokens(&w, &LF, &DF, t, nt); pbw_align(&w, 0);
        round_trip("the model's tokens, fixed", &s, n, 16);
        free(t); free(s.p);
    }
    /* 2. other tokens: literals for every byte (the model would match), then a dynamic block with a short match by 285,
     * a match shorter than the longest, a farther equal one; then a stored block, then far and long matches */
    {
        ptest_buf s = { 0 };
        pbw w = { &s, 0, 0 };
        ptok *t = malloc(sizeof *t * 150000);
        size_t nt = 0;
        for (size_t p = 0; p < 6000; ++p) { t[nt].lit = D[p]; nt++; }
        pbw_put(&w, 0, 1); pbw_put(&w, 1, 2); p_tokens(&w, &LF, &DF, t, nt);
        /* dynamic: every literal/length symbol 9 bits (all 286 is complete only with some 8s): lengths 8 x 30, 9 x 256 */
        int ll[286], dl[32];
        for (int i = 0; i < 286; ++i) ll[i] = i < 30 ? 8 : 9;
        for (int i = 0; i < 32; ++i) dl[i] = 5;
        pcodes LD, DD; pcanon(&LD, ll, 286); pcanon(&DD, dl, 32);
        pbw_put(&w, 0, 1); pbw_put(&w, 2, 2); p_dynamic_header(&w, ll, 286, dl, 32);
        nt = 0;
        size_t p = 6000;
        t[nt].lit = -2; t[nt].len = 24; t[nt].dist = 24; nt++; p += 24;       /* a short match by 285 */
        t[nt].lit = -1; t[nt].len = 10; t[nt].dist = 24; nt++; p += 10;       /* shorter than the longest */
        t[nt].lit = -1; t[nt].len = 24; t[nt].dist = 48; nt++; p += 24;       /* farther than the nearest */
        t[nt].lit = -1; t[nt].len = 258; t[nt].dist = 24; nt++; p += 258;     /* 258: code 284, not 285 */
        while (p < 9000) { t[nt].lit = D[p]; nt++; p++; }
        p_tokens(&w, &LD, &DD, t, nt);
        /* stored: 3000 bytes */
        pbw_put(&w, 0, 1); pbw_put(&w, 0, 2); pbw_align(&w, 0);
        pbw_put(&w, 3000, 16); pbw_put(&w, 3000 ^ 0xffff, 16);
        for (size_t k = 9000; k < 12000; ++k) pbw_put(&w, D[k], 8);
        /* the rest in a final fixed block by the model's own choices (a long run's match past 258, far copies) */
        size_t n = 82000;
        ptok *all = malloc(sizeof *all * n);
        size_t na = model_tokens(all, n), q = 0, at = 0;
        while (at < 12000) { at += all[q].lit >= 0 ? 1 : (size_t)all[q].len; q++; }
        CHECK(at == 12000);
        pbw_put(&w, 1, 1); pbw_put(&w, 1, 2); p_tokens(&w, &LF, &DF, all + q, na - q); pbw_align(&w, 5);
        round_trip("other tokens, fixed, dynamic, stored", &s, n, 0);
        free(t); free(all); free(s.p);
    }
    return PTEST_DONE();
}
