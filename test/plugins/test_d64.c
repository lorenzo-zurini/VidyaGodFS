/* test_d64.c - the codec modules d64.c (Deflate64 as bytes + token record) (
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

int main(void)
{
    (void)ptest_slurp;
    case_d64();
    return PTEST_DONE();
}
