/* test_nelzss.c - the Nelson LZSS codec (src/plugins/nelzss.c), 12- and 13-bit windows: streams written bit by bit here
 * decode to their bytes (a literal, a match into the window, the end code, BREAK_EVEN 1 and 2); the encoder's stream of
 * those bytes is that very stream; its 12-bit streams are segs.h's NLZSS encoder's (Homeworld's), byte for byte, over
 * text, noise, zeros and odd lengths; every stream decodes back; a stream cut short reports no end; widths other than
 * 12 and 13 are refused.
 *
 *   vgfs_ptest_nelzss            the tests
 */
#include "psimple.h"

#include "nelzss.h"
#include "segs.h"

typedef struct bw { unsigned char p[64]; size_t n; unsigned acc, mask; } bw;
static void bw_bits(bw *b, unsigned v, unsigned k)
{
    for (unsigned i = k; i-- > 0;) {
        if ((v >> i) & 1) b->acc |= b->mask;
        b->mask >>= 1;
        if (!b->mask) { b->p[b->n++] = (unsigned char)b->acc; b->acc = 0; b->mask = 0x80; }
    }
}
static void bw_end(bw *b) { if (b->mask != 0x80) { b->p[b->n++] = (unsigned char)b->acc; b->acc = 0; b->mask = 0x80; } }

/* "abcabcabcabcX": literals a b c, a match at window position 1 of 9 bytes, a literal X, the end code */
static void case_known(unsigned ib)
{
    const unsigned be = (1 + ib + 4) / 9;
    bw b = { { 0 }, 0, 0, 0x80 };
    bw_bits(&b, 1, 1); bw_bits(&b, 'a', 8);
    bw_bits(&b, 1, 1); bw_bits(&b, 'b', 8);
    bw_bits(&b, 1, 1); bw_bits(&b, 'c', 8);
    bw_bits(&b, 0, 1); bw_bits(&b, 1, ib); bw_bits(&b, 9 - (be + 1), 4);
    bw_bits(&b, 1, 1); bw_bits(&b, 'X', 8);
    bw_bits(&b, 0, 1); bw_bits(&b, 0, ib);
    bw_end(&b);
    const char *want = "abcabcabcabcX";
    unsigned char out[64];
    size_t used;
    CHECK(nelz_decode(ib, b.p, b.n, out, sizeof out, &used) == 13 && used == b.n && memcmp(out, want, 13) == 0);
    nelz *z = nelz_new(ib);
    CHECK(z != NULL);
    unsigned char enc[64];
    CHECK(nelz_encode(z, (const unsigned char *)want, 13, enc, sizeof enc) == b.n && memcmp(enc, b.p, b.n) == 0);
    /* a stream cut before its end code: no end reported */
    CHECK(nelz_decode(ib, b.p, b.n - 2, out, sizeof out, &used) <= 13 && used == b.n - 1);
    /* the output full first: no end reported either */
    CHECK(nelz_decode(ib, b.p, b.n, out, 5, &used) == 5 && used == b.n + 1);
    /* the encoder out of room */
    CHECK(nelz_encode(z, (const unsigned char *)want, 13, enc, 3) > 3);
    nelz_free(z);
}

static void case_against_segs(void)
{
    nelz *z = nelz_new(12), *z13 = nelz_new(13);
    const size_t lens[] = { 0, 1, 17, 18, 19, 300, 4095, 4097, 9000, 70000 };
    for (int kind = 0; kind < 3; ++kind)
        for (size_t li = 0; li < sizeof lens / sizeof lens[0]; ++li) {
            const size_t n = lens[li];
            unsigned char *d = ps_bytes(n, kind);
            const size_t cap = n + n / 7 + 64;
            unsigned char *a = malloc(cap), *b = malloc(cap), *back = malloc(n + 1);
            const size_t an = nelz_encode(z, d, n, a, cap), bn = vgsc_nlzss_encode(d, n, NULL, b, cap);
            CHECK(an <= cap && an == bn && memcmp(a, b, an) == 0);
            size_t used;
            CHECK(nelz_decode(12, a, an, back, n, &used) == n && used == an && memcmp(back, d, n) == 0);
            const size_t cn = nelz_encode(z13, d, n, a, cap);
            CHECK(cn <= cap && nelz_decode(13, a, cn, back, n, &used) == n && used == cn && memcmp(back, d, n) == 0);
            if (kind == 0 && n > 9000) CHECK(cn < n / 4);   /* (text compresses) */
            free(a); free(b); free(back); free(d);
        }
    nelz_free(z);
    nelz_free(z13);
}

int main(void)
{
    CHECK(nelz_new(11) == NULL && nelz_new(14) == NULL);
    unsigned char o[4];
    size_t used;
    CHECK(nelz_decode(14, (const unsigned char *)"\x80", 1, o, 4, &used) == 0 && used == 2);
    case_known(12);
    case_known(13);
    case_against_segs();
    return PTEST_DONE();
}
