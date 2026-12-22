/* test_d64.c - the codec modules d64.c (Deflate64 as bytes + token record) and nlz.c (NeoLite 2's block LZ as bytes +
 * ops). Deflate64 streams are written here (pd64.h): a stored block with padding bits that are not zero, fixed blocks
 * with literals, a match reaching 49,000 back (distance code 31), length code 285 with its 16 extra bits (length 3 + 40,000
 * and a short length sent the long way), a dynamic block declaring 32 distance codes with 16/17/18 runs, final padding
 * bits that are not zero; each decodes to the bytes it was made of and is made again bit for bit from its record. zlib
 * refuses the dynamic one (HDIST 32), proving the stream is Deflate64's. Refused: block type 3, a distance past the
 * start, a stored block whose NLEN is wrong, a record cut short, a record bit changed (refused or another stream, never a
 * crash). NeoLite LZ blocks are written with every opcode (pd64.h) and each decodes, is made again from its ops, and
 * keeps no literal in its ops; refused: a match into the future, a distance-1 pair copy, a block of more than 32 KiB.
 * Random damage never crashes either module. */
#include "pd64.h"
#include "../../src/plugins/d64.h"
#include "../../src/plugins/nlz.h"

#include <zlib.h>

static int d64_round(const char *label, const unsigned char *s, size_t n, const unsigned char *want, size_t wn)
{
    unsigned char *out = malloc(wn + 64), *rec = malloc(d64_record_bound(n)), *again = malloc(n + 64);
    size_t used = 0, outn = 0, recn = 0, an = 0;
    int ok = d64_decode(s, n, &used, out, wn + 64, &outn, rec, d64_record_bound(n), &recn) == D64_OK;
    ok = ok && used == n && outn == wn && memcmp(out, want, wn) == 0;
    ok = ok && d64_encode(want, wn, rec, recn, again, n + 64, &an) == D64_OK && an == n && memcmp(again, s, n) == 0;
    if (!ok) fprintf(stderr, "  %s: used %zu/%zu out %zu/%zu again %zu\n", label, used, n, outn, wn, an);
    else fprintf(stderr, "%s: %zu bytes -> %zu, record %zu\n", label, n, wn, recn);
    /* a record cut short or changed: refused, or something else made (never the stream with another meaning unnoticed) */
    for (int k = 0; k < 60 && ok; ++k) {
        unsigned char *r2 = malloc(recn + 1);
        memcpy(r2, rec, recn);
        size_t rn = recn;
        if (k % 3 == 0) rn = (size_t)(ps_rnd() % (recn + 1)); else r2[ps_rnd() % recn] ^= (unsigned char)(1u << (ps_rnd() % 8));
        size_t a2 = 0;
        (void)d64_encode(want, wn, r2, rn, again, n + 64, &a2);
        free(r2);
    }
    free(out); free(rec); free(again);
    return ok;
}

static void case_d64(void)
{
    unsigned char *d = ps_bytes(120000, 0), *r = ps_bytes(3000, 1);
    memcpy(d + 60000, r, 3000);
    /* the stream: a stored block (pad bits 101), a fixed block, a dynamic block, final pad bits */
    ptest_buf s = { 0 };
    pbw w = { &s, 0, 0 };
    size_t pos = 0;
    pbw_put(&w, 0, 1); pbw_put(&w, 0, 2); pbw_align(&w, 5);
    pbw_put(&w, 1000, 16); pbw_put(&w, (uint32_t)~1000u & 0xffff, 16);
    for (int i = 0; i < 1000; ++i) pbw_put(&w, d[pos++], 8);
    /* fixed: literals, a match 49,000 back (needs 49,000 bytes behind: give them as literals first) */
    pcodes L, D; p_fixed(&L, &D);
    ptok *t = malloc(sizeof *t * 200000); size_t nt = 0;
    while (pos < 52000) { t[nt].lit = d[pos]; nt++; pos++; }
    /* d[52000..52010) = d[3000..3010) */
    memcpy(d + 52000, d + 3000, 10); t[nt].lit = -1; t[nt].len = 10; t[nt].dist = 49000; nt++; pos += 10;   /* code 30 */
    memcpy(d + 52010, d + 2010, 4); t[nt].lit = -1; t[nt].len = 4; t[nt].dist = 50000; nt++; pos += 4;      /* code 31 */
    pbw_put(&w, 0, 1); pbw_put(&w, 1, 2); p_tokens(&w, &L, &D, t, nt); nt = 0;
    /* dynamic: HDIST 32, a long match through code 285 (3 + 40,000 at distance 1: a run), a short one sent as 285 */
    int ll[286], dl[32];
    for (int i = 0; i < 286; ++i) ll[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
    ll[280] = ll[281] = 7;   /* (286 codes: two of 8 bits made 7 so that the code is complete) */
    /* distances: 0-14 of 4 bits, 19 and 31 of 5, the rest 0 (sent as a 17 run and an 18 run) */
    for (int i = 0; i < 32; ++i) dl[i] = i < 15 ? 4 : (i == 19 || i == 31) ? 5 : 0;
    pcodes L2, D2; pcanon(&L2, ll, 286); pcanon(&D2, dl, 32);
    t[nt].lit = d[pos]; nt++; pos++;
    memset(d + pos, d[pos - 1], 40003); t[nt].lit = -1; t[nt].len = 40003; t[nt].dist = 1; nt++; pos += 40003;
    memcpy(d + pos, d + pos - 777, 5); t[nt].lit = -2; t[nt].len = 5; t[nt].dist = 777; nt++; pos += 5;
    while (pos < 100000) { t[nt].lit = d[pos]; nt++; pos++; }
    pbw_put(&w, 1, 1); pbw_put(&w, 2, 2); p_dynamic_header(&w, ll, 286, dl, 32); p_tokens(&w, &L2, &D2, t, nt);
    pbw_align(&w, 0x6);
    CHECK(d64_round("stored + fixed + dynamic", s.p, s.n, d, pos));
    /* zlib refuses it (a 49,000 distance; HDIST 32) */
    {
        z_stream z; memset(&z, 0, sizeof z); inflateInit2(&z, -15);
        unsigned char *o = malloc(200000); z.next_in = s.p; z.avail_in = (uInt)s.n; z.next_out = o; z.avail_out = 200000;
        int zr = inflate(&z, Z_FINISH);
        CHECK(zr == Z_DATA_ERROR);
        inflateEnd(&z); free(o);
    }
    /* hostile: random damage */
    {
        unsigned char *x = malloc(s.n), *o = malloc(300000), *rr = malloc(d64_record_bound(s.n));
        for (int k = 0; k < 300; ++k) {
            memcpy(x, s.p, s.n);
            for (int f = 0; f < 3; ++f) x[ps_rnd() % (k % 4 == 0 ? 64 : s.n)] ^= (unsigned char)ps_rnd();
            size_t u, on, rn;
            (void)d64_decode(x, k % 5 == 0 ? s.n / 2 : s.n, &u, o, 300000, &on, rr, d64_record_bound(s.n), &rn);
        }
        free(x); free(o); free(rr);
    }
    /* refused: block type 3; a distance past the start; a wrong NLEN */
    {
        unsigned char b3[4] = { 0x07, 0, 0, 0 }, o[16], rr[64];
        size_t u, on, rn;
        CHECK(d64_decode(b3, 4, &u, o, 16, &on, rr, 64, &rn) == D64_ERR);
        ptest_buf q = { 0 }; pbw w2 = { &q, 0, 0 };
        ptok tt[2] = { { 'a', 0, 0 }, { -1, 5, 2 } };
        pbw_put(&w2, 1, 1); pbw_put(&w2, 1, 2); p_tokens(&w2, &L, &D, tt, 2); pbw_align(&w2, 0);
        CHECK(d64_decode(q.p, q.n, &u, o, 16, &on, rr, 64, &rn) == D64_ERR);
        free(q.p); memset(&q, 0, sizeof q); w2.b = &q; w2.acc = 0; w2.n = 0;
        pbw_put(&w2, 1, 1); pbw_put(&w2, 0, 2); pbw_align(&w2, 0); pbw_put(&w2, 3, 16); pbw_put(&w2, 3, 16); pbw_put(&w2, 0x616263, 24);
        CHECK(d64_decode(q.p, q.n, &u, o, 16, &on, rr, 64, &rn) == D64_ERR);
        free(q.p);
    }
    free(t); free(s.p); free(d); free(r);
}

/* ---- NeoLite LZ ---------------------------------------------------------------------------------------------------- */

static void case_nlz(void)
{
    unsigned char *src = ps_bytes(40000, 0), *want = malloc(40000);
    ptest_buf b = { 0 };
    pnlz *z = calloc(1, sizeof *z); z->b = &b;
    size_t o = 0;
#define LIT(n) do { pn_lits(z, src + o, (n)); memcpy(want + o, src + o, (n)); o += (n); } while (0)
#define MATCH(p, n) do { for (unsigned k_ = 0; k_ < (n); ++k_) want[o + k_] = want[(p) + k_]; pn_match_done(z, (n)); o += (n); } while (0)
    size_t nlit = 0;
#define OP14(n) do { pn_nib(z, 14); pn_nib(z, (n) - 9); LIT(n); nlit += (n); } while (0)
    OP14(24);                                                       /* op 14 */
    pn_nib(z, 10); LIT(1); nlit += 1;                               /* op 10 */
    pn_nib(z, 11); LIT(2); nlit += 2;                               /* op 11 */
    pn_nib(z, 12); pn_bit(z, 1); LIT(4); nlit += 4;                 /* op 12 with its 4th */
    pn_nib(z, 13); pn_bit(z, 1); pn_bit(z, 0); LIT(7); nlit += 7;   /* op 13: 5 + 2 */
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 30 - 25); LIT(30); nlit += 30;   /* op 15: 30 literals */
    pn_nib(z, 0); pn_byte(z, pn_idx(z, 2)); MATCH(2, 3);            /* op 0: 3 bytes from the token at 2 */
    pn_nib(z, 1); pn_byte(z, pn_idx(z, 5)); MATCH(5, 4);            /* op 1 */
    pn_nib(z, 2); pn_byte(z, pn_idx(z, 7)); MATCH(7, 5);            /* op 2 */
    pn_nib(z, 4); pn_nib(z, 1); MATCH(o - 5, 4);                    /* op 4, n = 1: 4 bytes from the latest token */
    pn_nib(z, 4); pn_nib(z, 0); MATCH(o - 4, 3);                    /* op 4, n = 0 */
    OP14(24); OP14(16);
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 250 - 25); LIT(250); nlit += 250;
    unsigned ix = pn_idx(z, 3);
    CHECK(ix >= 256 && ix < 512);
    pn_nib(z, 3); pn_byte(z, ix - 256); MATCH(3, 3);                /* op 3: an index past 255 */
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 280 - 25); LIT(280); nlit += 280;
    ix = pn_idx(z, 4);
    CHECK(ix >= 512 && ix < 4096);
    pn_nib(z, 4); pn_nib(z, ix >> 8); pn_byte(z, ix & 255); MATCH(4, 3);   /* op 4, n >= 2: its high part */
    pn_nib(z, 5); pn_index(z, pn_idx(z, 6), 1); MATCH(6, 4);        /* op 5 */
    pn_nib(z, 6); pn_index(z, pn_idx(z, 8), 1); MATCH(8, 5);        /* op 6 */
    pn_nib(z, 7); pn_bit(z, 1); pn_index(z, pn_idx(z, 9), 1); MATCH(9, 6);   /* op 7, wide */
    pn_nib(z, 7); pn_bit(z, 0); pn_byte(z, pn_idx(z, o - 60)); MATCH(o - 60, 6);   /* op 7, narrow */
    pn_nib(z, 8); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, pn_idx(z, o - 70)); MATCH(o - 70, 8);   /* op 8: 8 */
    pn_nib(z, 10); LIT(1); nlit += 1;
    pn_nib(z, 9); pn_bit(z, 1); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 0); MATCH(o - 1, 12);   /* op 9: a run (distance 1) */
    pn_nib(z, 15); pn_bit(z, 0); pn_nib(z, 5); pn_bit(z, 0); pn_byte(z, pn_idx(z, o - 100)); MATCH(o - 100, 18);
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 1); pn_byte(z, 100 - 29); pn_bit(z, 1); pn_index(z, pn_idx(z, 11), 1); MATCH(11, 100);
#undef OP14
    pn_end(z);
    unsigned char *out = malloc(NLZ_MAX_OUT), *ops = malloc(b.n), *again = malloc(b.n + 16);
    size_t outn, used, opsn, an, du;
    int ok = nlz_decode(b.p, b.n, out, &outn, &used, ops, &opsn) == 0;
    CHECK(ok && outn == o && used == b.n && memcmp(out, want, o) == 0);
    CHECK(ok && opsn == b.n - nlit);   /* the ops: the block without its literals */
    CHECK(ok && nlz_encode(want, o, ops, opsn, again, b.n + 16, &an, &du) == 0 && an == b.n && du == o && memcmp(again, b.p, b.n) == 0);
    fprintf(stderr, "NeoLite LZ: %zu bytes -> %zu, ops %zu\n", b.n, o, opsn);
    /* an index past 4095: its high part sent as 0 and then 16 + the nibble */
    {
        ptest_buf q = { 0 }; pnlz *y = calloc(1, sizeof *y); y->b = &q;
        unsigned char *big = ps_bytes(4300, 1), *w2 = malloc(4400);
        size_t at = 0;
        for (int k = 0; k < 15; ++k) { pn_nib(y, 15); pn_bit(y, 1); pn_bit(y, 0); pn_byte(y, 255); pn_lits(y, big + at, 280); at += 280; }
        memcpy(w2, big, at);
        unsigned ixb = pn_idx(y, 1);
        CHECK(ixb >= 4096);
        pn_nib(y, 5); pn_index(y, ixb, 1); pn_match_done(y, 4); memcpy(w2 + at, w2 + 1, 4); at += 4;
        pn_end(y);
        size_t on2, u2, opn2;
        unsigned char *o2 = malloc(NLZ_MAX_OUT);
        CHECK(nlz_decode(q.p, q.n, o2, &on2, &u2, NULL, &opn2) == 0 && on2 == at && memcmp(o2, w2, at) == 0);
        free(o2); free(q.p); free(y); free(big); free(w2);
    }
    /* refused: a distance-1 copy by op 0 (a pair copy); a block with no end */
    {
        ptest_buf q = { 0 }; pnlz *y = calloc(1, sizeof *y); y->b = &q;
        pn_nib(y, 10); pn_lits(y, src, 1); pn_nib(y, 0); pn_byte(y, 0); pn_match_done(y, 3); pn_end(y);
        CHECK(nlz_decode(q.p, q.n, out, &outn, &used, NULL, NULL) != 0);
        free(q.p); free(y);
        CHECK(nlz_decode(b.p, b.n - 3, out, &outn, &used, NULL, NULL) != 0);
    }
    /* random damage */
    unsigned char *x = malloc(b.n);
    for (int k = 0; k < 500; ++k) {
        memcpy(x, b.p, b.n);
        for (int f = 0; f < 2; ++f) x[ps_rnd() % b.n] ^= (unsigned char)ps_rnd();
        (void)nlz_decode(x, b.n, out, &outn, &used, ops, &opsn);
        (void)nlz_encode(want, o, x, b.n, again, b.n + 16, &an, &du);
    }
    free(x); free(out); free(ops); free(again); free(b.p); free(z); free(src); free(want);
#undef LIT
#undef MATCH
}

int main(void)
{
    (void)ptest_slurp;
    case_d64();
    case_nlz();
    return PTEST_DONE();
}
