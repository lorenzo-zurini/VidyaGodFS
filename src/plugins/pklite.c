/* pklite.c - PKLITE 1.12 / 1.15's compression (pklite.h). Our own code. */
#include "pklite.h"

#include <stdlib.h>
#include <string.h>

/* the format's tables (both versions' decompressors carry them) */
static const unsigned char T1[16] = { 4, 0, 5, 6, 7, 0, 0, 0, 0, 0, 8, 9, 10, 11, 12, 0x19 };
static const unsigned char T2[16] = { 9, 10, 11, 12, 0x19, 0, 0, 0, 0, 0, 13, 14, 15, 16, 17, 18 };
static const unsigned char T4[16] = { 14, 15, 16, 17, 18, 0, 0, 0, 0, 0, 19, 20, 21, 22, 23, 24 };
static const unsigned char S1[16] = { 3, 0, 2, 10, 4, 5, 0, 0, 0, 0, 0, 0, 6, 7, 8, 9 };
static const unsigned char T3[24] = { 1, 2, 0, 0, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 7, 8, 9, 10, 11, 12, 13, 0 };
#define WIN 8191u
#define LEN_X 1000u

/* ---- bits in --------------------------------------------------------------------------------------------------- */

typedef struct bin { const unsigned char *s; size_t n, p; unsigned bp, dx; int bad; const unsigned char *pat; size_t pn, pi; } bin;

static unsigned b_word(bin *b) { if (b->p + 2 > b->n) { b->bad = 1; return 0; } unsigned w = b->s[b->p] | (unsigned)b->s[b->p + 1] << 8; b->p += 2; return w; }
static unsigned b_bit(bin *b)
{
    if (b->pat) { if (b->pi >= b->pn) { b->bad = 1; return 0; } return b->pat[b->pi++]; }   /* (a code's bits, to enumerate it) */
    unsigned x = b->bp & 1;
    b->bp >>= 1;
    if (--b->dx == 0) { b->bp = b_word(b); b->dx = 16; }
    return x;
}
static unsigned b_byte(bin *b) { if (b->p >= b->n) { b->bad = 1; return 0; } return b->s[b->p++]; }

/* a length code: 2.., or LEN_X (the escape) */
static unsigned len_code(unsigned large, bin *b)
{
    unsigned x = b_bit(b);
    x = x << 1 | b_bit(b);
    if (!large) {
        if (x) { x = x << 1 | b_bit(b); if (x >= 6) x = x << 1 | b_bit(b); }
        return S1[x] == 10 ? LEN_X : S1[x];
    }
    if (x >= 2) return x;
    x = x << 1 | b_bit(b);
    if (x == 0) return T1[0];
    x = x << 1 | b_bit(b);
    if (x < 5) return T1[x];
    x = x << 1 | b_bit(b);
    if (x <= 0xC) return T1[x] == 0x19 ? LEN_X : T1[x];
    x &= 3;
    x = x << 1 | b_bit(b);
    if (x < 5) return T2[x] == 0x19 ? LEN_X : T2[x];
    x = x << 1 | b_bit(b);
    if (x <= 0xC) return T2[x] == 0x19 ? LEN_X : T2[x];
    x &= 3;
    x = x << 1 | b_bit(b);
    if (x >= 5) x = x << 1 | b_bit(b);
    return T4[x];
}

/* the high byte of a distance (after the 0 bit) */
static unsigned hi_code(bin *b)
{
    unsigned x = b_bit(b);
    x = x << 1 | b_bit(b);
    x = x << 1 | b_bit(b);
    if (x >= 2) {
        x = x << 1 | b_bit(b);
        if (x >= 8) {
            x = x << 1 | b_bit(b);
            if (x >= 0x17) { x = x << 1 | b_bit(b); return x & 0xDF; }
        }
    }
    return x < sizeof T3 ? T3[x] : 0;
}

/* the codes, enumerated once: per length (and LEN_X at [0]) and per high byte, the bits and their count */
typedef struct codes { unsigned char len_bits[300][10], len_n[300]; unsigned char hi_bits[256][8], hi_n[256]; } codes;

static void make_codes(unsigned large, codes *c)
{
    memset(c, 0, sizeof *c);
    for (unsigned n = 1; n <= 10; ++n)
        for (unsigned v = 0; v < (1u << n); ++v) {
            unsigned char pat[10];
            for (unsigned k = 0; k < n; ++k) pat[k] = (unsigned char)(v >> (n - 1 - k) & 1);
            bin b = { 0 };
            b.pat = pat; b.pn = n;
            unsigned l = len_code(large, &b);
            if (!b.bad && b.pi == n) {
                unsigned slot = l == LEN_X ? 0 : l;
                if (l && slot < 300 && !c->len_n[slot]) { memcpy(c->len_bits[slot], pat, n); c->len_n[slot] = (unsigned char)n; }
            }
            if (n <= 7) {
                bin h = { 0 };
                h.pat = pat; h.pn = n;
                unsigned hi = hi_code(&h);
                if (!h.bad && h.pi == n && hi && !c->hi_n[hi]) { memcpy(c->hi_bits[hi], pat, n); c->hi_n[hi] = (unsigned char)n; }
            }
        }
}

/* ---- the predictor ------------------------------------------------------------------------------------------------ */

typedef struct finder { const unsigned char *d; size_t n, ins; unsigned maxlen; int32_t *head, *prev; } finder;

static int f_init(finder *f, const unsigned char *d, size_t n, unsigned maxlen)
{
    memset(f, 0, sizeof *f);
    f->d = d; f->n = n; f->maxlen = maxlen;
    f->head = malloc(65536 * sizeof *f->head);
    f->prev = malloc(8192 * sizeof *f->prev);
    if (!f->head || !f->prev) return -1;
    for (unsigned i = 0; i < 65536; ++i) f->head[i] = -1;
    return 0;
}
static void f_free(finder *f) { free(f->head); free(f->prev); }

/* the longest match at pos (places below pos), the nearest of equals; a 2-byte match only within 255 */
static unsigned f_best(finder *f, size_t pos, uint32_t *dist)
{
    while (f->ins < pos) {
        if (f->ins + 1 < f->n) {
            unsigned h = f->d[f->ins] | (unsigned)f->d[f->ins + 1] << 8;
            f->prev[f->ins & 8191] = f->head[h];
            f->head[h] = (int32_t)f->ins;
        }
        f->ins++;
    }
    if (pos + 1 >= f->n) return 0;
    const size_t lim = f->n - pos < f->maxlen ? f->n - pos : f->maxlen;
    unsigned h = f->d[pos] | (unsigned)f->d[pos + 1] << 8, best = 0;
    uint32_t bd = 0;
    for (int32_t s = f->head[h]; s >= 0 && pos - (size_t)s <= WIN; s = f->prev[s & 8191]) {
        size_t l = 2;
        while (l < lim && f->d[s + l] == f->d[pos + l]) ++l;
        if (l > best) { best = (unsigned)l; bd = (uint32_t)(pos - (size_t)s); if (l == lim) break; }
        if (f->prev[s & 8191] >= s) break;
    }
    if (best == 2 && bd > 255) best = 0;
    *dist = bd;
    return best;
}

/* the predicted item at pos: *len 0 a literal */
static void predict(finder *f, size_t pos, uint32_t *len, uint32_t *dist)
{
    uint32_t d1, d2;
    unsigned b = f_best(f, pos, &d1);
    *len = 0; *dist = 0;
    if (b < 2) return;
    unsigned b2 = pos + 1 < f->n ? f_best(f, pos + 1, &d2) : 0;
    if (b2 > b) return;
    *len = b; *dist = d1;
}

/* ---- decode ------------------------------------------------------------------------------------------------------- */

int pkl_decode(unsigned flags, const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *made, size_t *used,
               uint32_t *segs, size_t *nsegs, pkl_fix *fixes, size_t *nfix)
{
    const unsigned large = flags & PKL_LARGE, extra = flags & PKL_EXTRA;
    bin b = { src, n, 0, 0, 16, 0, NULL, 0, 0 };
    b.bp = b_word(&b);
    size_t o = 0, ns = 0, nf = 0, room = nfix ? *nfix : 0, gap = 0;
    finder f;
    int rc = -1, have_f = 0;
    for (;;) {
        if (b.bad) goto done;
        uint32_t len, dist = 0;
        if (!b_bit(&b)) {
            unsigned c = b_byte(&b);
            if (extra) c ^= b.dx & 0xFF;
            if (b.bad || o >= cap) goto done;
            out[o] = (unsigned char)c;
            len = 0;
        } else {
            len = len_code(large, &b);
            if (len == LEN_X) {
                unsigned x = b_byte(&b);
                if (b.bad) goto done;
                if (x == 0xFF) break;
                if (large && x == 0xFE) {
                    if (ns >= PKL_MAX_SEGS) goto done;
                    segs[ns++] = (uint32_t)o;
                    continue;
                }
                len = (large ? 25 : 10) + x;
            }
            if (len < 2) goto done;
            unsigned hi = 0;
            if (len != 2 && !b_bit(&b)) hi = hi_code(&b);
            dist = hi << 8 | b_byte(&b);
            if (b.bad || dist == 0 || dist > o || len > cap - o) goto done;
            for (uint32_t k = 0; k < len; ++k) out[o + k] = out[o + k - dist];
        }
        o += len ? len : 1;
    }
    *made = o; *used = b.p; *nsegs = ns;
    rc = 0;
    if (fixes) {
        /* replay: decode again item by item comparing with the prediction over the whole decoded bytes */
        rc = -1;
        have_f = 1;
        if (f_init(&f, out, o, large ? 277 : 264) != 0) goto done;
        bin r = { src, n, 0, 0, 16, 0, NULL, 0, 0 };
        r.bp = b_word(&r);
        size_t pos = 0;
        nf = 0; gap = 0;
        for (;;) {
            uint32_t len = 0, dist = 0;
            if (!b_bit(&r)) { b_byte(&r); }
            else {
                len = len_code(large, &r);
                if (len == LEN_X) {
                    unsigned x = b_byte(&r);
                    if (x == 0xFF) break;
                    if (large && x == 0xFE) continue;
                    len = (large ? 25 : 10) + x;
                }
                unsigned hi = 0;
                if (len != 2 && !b_bit(&r)) hi = hi_code(&r);
                dist = hi << 8 | b_byte(&r);
            }
            uint32_t pl, pd;
            predict(&f, pos, &pl, &pd);
            if (pl != len || (len && pd != dist)) {
                if (nf >= room) { *nfix = (size_t)-1; rc = 0; goto done; }
                fixes[nf++] = (pkl_fix){ (uint32_t)gap, len, dist };
                gap = 0;
            } else ++gap;
            pos += len ? len : 1;
        }
        *nfix = nf;
        rc = 0;
    }
done:
    if (have_f) f_free(&f);
    return rc;
}

/* ---- encode ------------------------------------------------------------------------------------------------------- */

typedef struct bout { unsigned char *o; size_t cap, n, wp; unsigned c; int over; } bout;

static void o_reserve(bout *w) { w->wp = w->n; if (w->n + 2 > w->cap) { w->over = 1; return; } w->o[w->n] = w->o[w->n + 1] = 0; w->n += 2; }
static void o_bit(bout *w, unsigned x)
{
    if (w->over) return;
    if (x) w->o[w->wp + (w->c >> 3)] |= (unsigned char)(1u << (w->c & 7));
    if (++w->c == 16) { w->c = 0; o_reserve(w); }
}
static void o_byte(bout *w, unsigned x) { if (w->over) return; if (w->n >= w->cap) { w->over = 1; return; } w->o[w->n++] = (unsigned char)x; }
static void o_bits(bout *w, const unsigned char *p, unsigned n) { for (unsigned k = 0; k < n; ++k) o_bit(w, p[k]); }

size_t pkl_encode(unsigned flags, const unsigned char *dec, size_t dn, const pkl_fix *fixes, size_t nfix, const uint32_t *segs,
                  size_t nsegs, unsigned char *out, size_t cap)
{
    const unsigned large = flags & PKL_LARGE, extra = flags & PKL_EXTRA;
    codes *c = malloc(sizeof *c);
    finder f;
    size_t res = SIZE_MAX, fi = 0, si = 0, gap = 0;
    if (!c || f_init(&f, dec, dn, large ? 277 : 264) != 0) goto done;
    make_codes(large, c);
    bout w = { out, cap, 0, 0, 0, 0 };
    o_reserve(&w);
    const unsigned xbase = large ? 25 : 10;
    for (size_t pos = 0;;) {
        while (si < nsegs && segs[si] == pos) { o_bit(&w, 1); o_bits(&w, c->len_bits[0], c->len_n[0]); o_byte(&w, 0xFE); ++si; }
        if (pos >= dn) break;
        uint32_t len, dist;
        if (fi < nfix && fixes[fi].gap == gap) { len = fixes[fi].len; dist = fixes[fi].dist; ++fi; gap = 0; }
        else { predict(&f, pos, &len, &dist); ++gap; }
        if (len == 0) {
            o_bit(&w, 0);
            unsigned x = dec[pos];
            if (extra) x ^= w.c ? 16 - w.c : 16;
            o_byte(&w, x);
            ++pos;
            continue;
        }
        if (len < 2 || len > dn - pos || dist == 0 || dist > pos || dist > 0x1FFF || (len == 2 && dist > 255)) goto done;
        o_bit(&w, 1);
        if (len < xbase && c->len_n[len]) o_bits(&w, c->len_bits[len], c->len_n[len]);
        else { if (len - xbase > (large ? 0xFDu : 0xFEu)) goto done; o_bits(&w, c->len_bits[0], c->len_n[0]); o_byte(&w, len - xbase); }
        if (len != 2) {
            const unsigned hi = dist >> 8;
            if (!hi) o_bit(&w, 1);
            else { if (!c->hi_n[hi]) goto done; o_bit(&w, 0); o_bits(&w, c->hi_bits[hi], c->hi_n[hi]); }
        }
        o_byte(&w, dist & 0xFF);
        pos += len;
    }
    if (fi != nfix || si != nsegs) goto done;
    o_bit(&w, 1); o_bits(&w, c->len_bits[0], c->len_n[0]); o_byte(&w, 0xFF);
    if (!w.over) res = w.n;
done:
    f_free(&f);
    free(c);
    return res;
}
