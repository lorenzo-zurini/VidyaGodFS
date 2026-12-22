/* test_bcj2.c - 7-Zip's BCJ2 converter (bcj2.h): its encoder and decoder.
 *
 * Machine-code-like bytes full of calls (E8), jumps (E9) and conditional jumps (0F 8x), cut into files, are encoded
 * under each rule and decoded back; which branches are converted is checked against a reference written here from the
 * rule's words (the call and jump streams it predicts, address by address); the range coder's bytes are checked against
 * ones worked out by hand for small inputs (including the 0 coded for an opcode that is the last byte); exceptions flip
 * exactly the decisions they name and bcj2_exceptions finds them again; exceptions that cannot be made are refused;
 * damaged or short streams are refused, never read past.
 */
#include "psimple.h"
#include "bcj2.h"

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint32_t)(rs >> 16); }

static unsigned char *code(size_t n)
{
    unsigned char *p = malloc(n);
    for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)(rnd() % 3 ? rnd() : rnd() % 4);
    for (size_t i = 0; i + 8 <= n; i += 1 + rnd() % 17) {
        unsigned k = rnd() % 5;
        size_t at = i;
        if (k == 0) p[at] = 0xE9;
        else if (k == 1) { p[at] = 0x0F; p[++at] = (unsigned char)(0x80 | (rnd() & 15)); }
        else p[at] = 0xE8;
        /* a relative address mostly near (inside the file or not), its high byte 0 or FF mostly */
        int32_t rel = (int32_t)(rnd() % 40000) - 20000;
        if (rnd() % 7 == 0) rel = (int32_t)rnd();
        for (int b = 0; b < 4; ++b) p[at + 1 + b] = (unsigned char)((uint32_t)rel >> (8 * b));
        if (rnd() % 9 == 0) p[at + 2] = 0xE8;   /* an opcode inside an operand */
    }
    return p;
}

/* the reference: the rule's decisions read from its words; calls/jumps get the addresses (big-endian) of the
 * converted ones, in order; flip: ordinals to turn the other way (ascending) */
static void reference(const unsigned char *in, size_t n, const bcj2_rule *r, const uint64_t *flip, size_t nflip, ptest_buf *calls,
                      ptest_buf *jumps, ptest_buf *mainb, uint64_t *ndec)
{
    unsigned char prev = 0;
    uint64_t ord = 0;
    size_t fi = 0;
    for (size_t i = 0; i < n;) {
        unsigned char b = in[i++];
        b_u8(mainb, b);
        int op = b == 0xE8 || b == 0xE9 || (prev == 0x0F && (b & 0xF0) == 0x80);
        prev = b;
        if (!op || i == n) continue;
        int conv = 0;
        if (i + 4 <= n) {
            uint32_t u = (uint32_t)in[i] | (uint32_t)in[i + 1] << 8 | (uint32_t)in[i + 2] << 16 | (uint32_t)in[i + 3] << 24;
            int64_t to = (int64_t)(i + 4) + (int32_t)u;
            if (u >> 24 == 0 || u >> 24 == 0xFF) {
                if (r->kind == BCJ2_RULE_LIMIT) conv = to >= 0 && (uint64_t)to < r->limit;
                else {
                    while (fi < r->nends && r->ends[fi] <= i) ++fi;
                    if (r->kind == BCJ2_RULE_FIRST && fi == 0) conv = 1;   /* (the first file: anywhere) */
                    else conv = fi < r->nends && to >= 0 && (uint64_t)to >= (fi ? r->ends[fi - 1] : 0) && (uint64_t)to < r->ends[fi];
                }
            }
        }
        for (size_t k = 0; k < nflip; ++k) if (flip[k] == ord) conv = !conv;
        ord++;
        if (!conv) continue;
        uint32_t to = ((uint32_t)in[i] | (uint32_t)in[i + 1] << 8 | (uint32_t)in[i + 2] << 16 | (uint32_t)in[i + 3] << 24) + (uint32_t)(i + 4);
        ptest_buf *d = b == 0xE8 ? calls : jumps;
        b_u8(d, to >> 24); b_u8(d, (to >> 16) & 255); b_u8(d, (to >> 8) & 255); b_u8(d, to & 255);
        prev = in[i + 3];
        i += 4;
    }
    *ndec = ord;
}

static void outs(bcj2_out *o, size_t n)
{
    o->main_ = malloc(n + 1); o->call = malloc(n + 1); o->jump = malloc(n + 1); o->rc = malloc(n + 16);
}
static void outs_free(bcj2_out *o) { free(o->main_); free(o->call); free(o->jump); free(o->rc); }

static int same(const unsigned char *a, size_t an, const ptest_buf *b) { return an == b->n && (an == 0 || memcmp(a, b->p, an) == 0); }

static void case_rule(const char *what, const unsigned char *in, size_t n, const bcj2_rule *r, const uint64_t *flip, size_t nflip)
{
    fprintf(stderr, "%s\n", what);
    bcj2_out o;
    outs(&o, n);
    CHECK(bcj2_encode(in, n, r, flip, nflip, &o) == 0);
    ptest_buf c = { 0 }, j = { 0 }, m = { 0 };
    uint64_t nd = 0;
    reference(in, n, r, flip, nflip, &c, &j, &m, &nd);
    CHECK(same(o.call, o.calln, &c));
    CHECK(same(o.jump, o.jumpn, &j));
    CHECK(o.mainn + o.calln + o.jumpn == n);
    unsigned char *back = malloc(n + 1);
    CHECK(bcj2_decode(o.main_, o.mainn, o.call, o.calln, o.jump, o.jumpn, o.rc, o.rcn, back, n) == 0 && memcmp(back, in, n) == 0);
    uint64_t got[600];
    size_t ne = bcj2_exceptions(in, n, r, o.rc, o.rcn, got, 600);
    CHECK(ne == nflip);
    if (ne == nflip) for (size_t k = 0; k < ne; ++k) CHECK(got[k] == flip[k]);
    /* short or damaged streams: refused, or a different output, never past the buffers */
    CHECK(bcj2_decode(o.main_, o.mainn ? o.mainn - 1 : 0, o.call, o.calln, o.jump, o.jumpn, o.rc, o.rcn, back, n) != 0);
    if (o.calln) CHECK(bcj2_decode(o.main_, o.mainn, o.call, o.calln - 1, o.jump, o.jumpn, o.rc, o.rcn, back, n) != 0);
    CHECK(bcj2_decode(o.main_, o.mainn, o.call, o.calln, o.jump, o.jumpn, o.rc, 4, back, n) != 0);
    o.rc[o.rcn / 2] ^= 0x10;
    if (bcj2_decode(o.main_, o.mainn, o.call, o.calln, o.jump, o.jumpn, o.rc, o.rcn, back, n) == 0) CHECK(memcmp(back, in, n) != 0);
    CHECK(bcj2_exceptions(in, n, r, o.rc, o.rcn, got, 600) != 0);
    free(back); free(c.p); free(j.p); free(m.p);
    outs_free(&o);
}

/* the range coder by hand: bits b[0..nb) at probability 1024 each (they stay over 2^24 for so few), flushed */
static void rc_by_hand(const int *b, int nb, unsigned char rc[5])
{
    uint64_t low = 0;
    uint32_t range = 0xFFFFFFFFu;
    for (int k = 0; k < nb; ++k) {
        uint32_t bound = (range >> 11) * 1024;   /* (each probability its own: E8 after 'a' vs E9 vs Jcc) */
        if (b[k]) { low += bound; range -= bound; } else range = bound;
    }
    rc[0] = (unsigned char)(low >> 32);
    for (int i = 0; i < 4; ++i) rc[1 + i] = (unsigned char)(low >> (24 - 8 * i));
}

static void case_small(void)
{
    fprintf(stderr, "small inputs: the range coder's bytes by hand\n");
    uint64_t end1[] = { 16 };
    bcj2_rule R = { BCJ2_RULE_FILES, 0, end1, 1 };
    /* 'a' E8 <to 12> 'b' E9 <to 40: out of the file> 'c' ... 'z' E8 (the last byte) */
    unsigned char in[16] = { 'a', 0xE8, 0, 0, 0, 0, 'b', 0xE9, 0, 0, 0, 0, 'c', 'x', 'y', 0xE8 };
    in[2] = 12 - 6;
    in[8] = 40 - 12;
    bcj2_out o;
    outs(&o, sizeof in);
    CHECK(bcj2_encode(in, sizeof in, &R, NULL, 0, &o) == 0);
    int bits[3] = { 1, 0, 0 };   /* converted; not converted; the last byte's 0 */
    unsigned char want[5];
    rc_by_hand(bits, 3, want);
    CHECK(o.rcn == 5 && memcmp(o.rc, want, 5) == 0);
    CHECK(o.calln == 4 && o.call[3] == 12 && o.call[0] == 0 && o.jumpn == 0 && o.mainn == 12);
    /* with the jump flipped (ordinal 1) */
    uint64_t f1 = 1;
    CHECK(bcj2_encode(in, sizeof in, &R, &f1, 1, &o) == 0);
    int bits2[3] = { 1, 1, 0 };
    rc_by_hand(bits2, 3, want);
    CHECK(o.rcn == 5 && memcmp(o.rc, want, 5) == 0 && o.jumpn == 4 && o.jump[3] == 40);
    /* refused: an exception past the decisions, two out of order, a conversion with fewer than 4 bytes after it */
    uint64_t past = 2, unordered[2] = { 1, 0 };
    CHECK(bcj2_encode(in, sizeof in, &R, &past, 1, &o) != 0);
    CHECK(bcj2_encode(in, sizeof in, &R, unordered, 2, &o) != 0);
    unsigned char tail[6] = { 'a', 'b', 'c', 0xE8, 0, 0 };
    uint64_t end2[] = { 6 }, f0 = 0;
    bcj2_rule R2 = { BCJ2_RULE_FILES, 0, end2, 1 };
    CHECK(bcj2_encode(tail, sizeof tail, &R2, &f0, 1, &o) != 0);
    CHECK(bcj2_encode(tail, sizeof tail, &R2, NULL, 0, &o) == 0 && o.mainn == 6 && o.calln == 0);
    /* the limit rule: an address at the limit is not converted, one below it is */
    unsigned char lim[11] = { 0xE8, 6, 0, 0, 0, 0xE8, 1, 0, 0, 0, 'q' };   /* both reach 11 */
    bcj2_rule L = { BCJ2_RULE_LIMIT, 11, NULL, 0 };
    CHECK(bcj2_encode(lim, sizeof lim, &L, NULL, 0, &o) == 0 && o.calln == 0 && o.mainn == 11);
    lim[1] = 5;
    CHECK(bcj2_encode(lim, sizeof lim, &L, NULL, 0, &o) == 0 && o.calln == 4 && o.call[3] == 10);
    /* the files rule: an address at the file's end is out of it, one before it in */
    unsigned char fe[12] = { 'a', 0xE8, 0, 0, 0, 0, 'b', 'c', 'd', 'e', 'f', 'g' };
    uint64_t fend[2] = { 12, 20 };
    bcj2_rule RF = { BCJ2_RULE_FILES, 0, fend, 2 };
    fe[2] = 12 - 6;
    CHECK(bcj2_encode(fe, sizeof fe, &RF, NULL, 0, &o) == 0 && o.calln == 0);
    fe[2] = 11 - 6;
    CHECK(bcj2_encode(fe, sizeof fe, &RF, NULL, 0, &o) == 0 && o.calln == 4 && o.call[3] == 11);
    /* the first-file rule: in the first file an address past it (and before 0) converts; in the second, not */
    bcj2_rule RF1 = { BCJ2_RULE_FIRST, 0, fend, 2 };
    fe[2] = 40 - 6;
    CHECK(bcj2_encode(fe, sizeof fe, &RF1, NULL, 0, &o) == 0 && o.calln == 4 && o.call[3] == 40);
    CHECK(bcj2_encode(fe, sizeof fe, &RF, NULL, 0, &o) == 0 && o.calln == 0);
    fe[2] = 0xF0; fe[3] = 0xFF; fe[4] = 0xFF; fe[5] = 0xFF;   /* (to 6 - 16: before the input) */
    CHECK(bcj2_encode(fe, sizeof fe, &RF1, NULL, 0, &o) == 0 && o.calln == 4 && o.call[0] == 0xFF);
    CHECK(bcj2_encode(fe, sizeof fe, &RF, NULL, 0, &o) == 0 && o.calln == 0);
    fe[3] = fe[4] = fe[5] = 0;
    /* an empty input: the coder's 5 bytes */
    CHECK(bcj2_encode(in, 0, &R, NULL, 0, &o) == 0 && o.rcn == 5 && o.mainn == 0);
    outs_free(&o);
}

/* the range coder written again: the bits of the reference's decisions (and, trail, a 0 for an opcode that is the last
 * byte), probabilities as bcj2.h says; its bytes into out, their count returned */
static size_t ref_rc(const unsigned char *in, size_t n, const bcj2_rule *r, int trail, unsigned char *out)
{
    uint16_t p[258];
    for (int k = 0; k < 258; ++k) p[k] = 1024;
    uint64_t low = 0;
    uint32_t range = 0xFFFFFFFFu;
    unsigned char cache = 0;
    size_t csize = 1, on = 0;
    ptest_buf c = { 0 }, j = { 0 }, m = { 0 };
    uint64_t nd;
    reference(in, n, r, NULL, 0, &c, &j, &m, &nd);
    /* walk the input again for the bits in order: an opcode is converted iff its address is the next in its stream */
    size_t ci = 0, ji = 0;
    unsigned char prev = 0;
#define SHIFT() do { if ((uint32_t)low < 0xFF000000u || (low >> 32)) { unsigned char t = cache; do { out[on++] = (unsigned char)(t + (low >> 32)); t = 0xFF; } while (--csize); cache = (unsigned char)(low >> 24); } csize++; low = (low & 0xFFFFFF) << 8; } while (0)
    for (size_t i = 0; i < n;) {
        unsigned char b = in[i++];
        int op = b == 0xE8 || b == 0xE9 || (prev == 0x0F && (b & 0xF0) == 0x80);
        uint16_t *pr = b == 0xE8 ? &p[2 + (i >= 2 ? in[i - 2] : 0)] : b == 0xE9 ? &p[0] : &p[1];
        prev = b;
        if (!op) continue;
        int bit = 0;
        if (i < n && i + 4 <= n) {
            uint32_t to = ((uint32_t)in[i] | (uint32_t)in[i + 1] << 8 | (uint32_t)in[i + 2] << 16 | (uint32_t)in[i + 3] << 24) + (uint32_t)(i + 4);
            ptest_buf *d = b == 0xE8 ? &c : &j;
            size_t *di = b == 0xE8 ? &ci : &ji;
            if (*di + 4 <= d->n && d->p[*di] == (to >> 24) && d->p[*di + 1] == ((to >> 16) & 255) && d->p[*di + 2] == ((to >> 8) & 255) && d->p[*di + 3] == (to & 255)) bit = 1;
            if (bit) *di += 4;
        }
        if (i == n && !trail) break;
        uint32_t bound = (range >> 11) * *pr;
        if (!bit) { range = bound; *pr = (uint16_t)(*pr + ((2048 - *pr) >> 5)); }
        else { low += bound; range -= bound; *pr = (uint16_t)(*pr - (*pr >> 5)); }
        while (range < (1u << 24)) { range <<= 8; SHIFT(); }
        if (i == n) break;
        if (bit) { prev = in[i + 3]; i += 4; }
    }
    for (int k = 0; k < 5; ++k) SHIFT();
#undef SHIFT
    free(c.p); free(j.p); free(m.p);
    return on;
}

static void case_trailing(void)
{
    fprintf(stderr, "the range coder against one written here, inputs that end with an opcode\n");
    int differs = 0;
    for (size_t n = 3000; n < 3100; ++n) {
        unsigned char *in = code(n);
        in[n - 1] = 0xE8;
        uint64_t ends[1] = { n };
        bcj2_rule R = { BCJ2_RULE_FILES, 0, ends, 1 };
        bcj2_out o;
        outs(&o, n);
        unsigned char *w = malloc(n + 16), *w0 = malloc(n + 16);
        CHECK(bcj2_encode(in, n, &R, NULL, 0, &o) == 0);
        size_t wn = ref_rc(in, n, &R, 1, w), w0n = ref_rc(in, n, &R, 0, w0);
        CHECK(o.rcn == wn && memcmp(o.rc, w, wn) == 0);
        if (w0n != wn || memcmp(w0, w, wn)) differs++;
        free(w); free(w0); free(in);
        outs_free(&o);
    }
    CHECK(differs > 0);   /* (the trailing 0 changes some of them: the case has teeth) */
}

int main(void)
{
    case_trailing();
    case_small();
    size_t n = 300000;
    unsigned char *in = code(n);
    uint64_t ends[3] = { 70001, 70001, n };   /* (an empty file between) */
    bcj2_rule F = { BCJ2_RULE_FILES, 0, ends, 3 };
    case_rule("files rule, no exceptions", in, n, &F, NULL, 0);
    bcj2_rule L = { BCJ2_RULE_LIMIT, 1u << 17, NULL, 0 };
    case_rule("limit rule, no exceptions", in, n, &L, NULL, 0);
    bcj2_rule F1 = { BCJ2_RULE_FIRST, 0, ends, 3 };
    case_rule("first-file rule, no exceptions", in, n, &F1, NULL, 0);
    /* exceptions: decisions turned both ways (the reference counts the decisions; flips only where 4 bytes follow) */
    ptest_buf c = { 0 }, j = { 0 }, m = { 0 };
    uint64_t nd = 0, flip[500];
    reference(in, n, &F, NULL, 0, &c, &j, &m, &nd);
    size_t nf = 0;
    for (uint64_t o = 3; o + 10 < nd && nf < 500; o += 1 + rnd() % (nd / 400 + 1)) flip[nf++] = o;
    case_rule("files rule, exceptions", in, n, &F, flip, nf);
    free(c.p); free(j.p); free(m.p);
    free(in);
    return PTEST_DONE();
}
