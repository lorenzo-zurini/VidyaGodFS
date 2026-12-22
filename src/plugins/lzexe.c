/* lzexe.c - LZEXE 0.90 / 0.91's compression (lzexe.h): decoder and exact encoder. Our own code. */
#include "lzexe.h"

#include <stdlib.h>
#include <string.h>

#define WIN 7939u
#define MAXLEN 253u

typedef struct rd { const unsigned char *s; size_t n, p; unsigned buf, cnt; int bad; } rd;

static unsigned rd_word(rd *r)
{
    if (r->p + 2 > r->n) { r->bad = 1; return 0; }
    unsigned w = (unsigned)r->s[r->p] | (unsigned)r->s[r->p + 1] << 8;
    r->p += 2;
    return w;
}
static unsigned rd_bit(rd *r)
{
    unsigned b = r->buf & 1;
    if (--r->cnt == 0) { r->buf = rd_word(r); r->cnt = 16; }
    else r->buf >>= 1;
    return b;
}
static unsigned rd_byte(rd *r)
{
    if (r->p >= r->n) { r->bad = 1; return 0; }
    return r->s[r->p++];
}

int lzexe_decode(const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *made, size_t *used,
                 uint32_t *segs, size_t *nsegs)
{
    rd r = { src, n, 0, 0, 16, 0 };
    size_t o = 0, ns = 0;
    r.buf = rd_word(&r);
    for (;;) {
        if (r.bad) return -1;
        if (rd_bit(&r)) {
            unsigned c = rd_byte(&r);
            if (r.bad || o >= cap) return -1;
            out[o++] = (unsigned char)c;
            continue;
        }
        size_t len, dist;
        if (!rd_bit(&r)) {
            len = rd_bit(&r) << 1;
            len |= rd_bit(&r);
            len += 2;
            dist = 256 - rd_byte(&r);
        } else {
            unsigned lo = rd_byte(&r), hi = rd_byte(&r);
            dist = 8192 - (lo | (hi & 0xF8u) << 5);
            len = (hi & 7) + 2;
            if (len == 2) {
                unsigned b = rd_byte(&r);
                if (r.bad) return -1;
                if (b == 0) break;
                if (b == 1) {
                    if (ns >= LZEXE_MAX_SEGS) return -1;
                    if (segs) segs[ns] = (uint32_t)o;
                    ++ns;
                    continue;
                }
                len = b + 1;
            }
        }
        if (r.bad || dist > o || len > cap - o) return -1;
        for (size_t k = 0; k < len; ++k, ++o) out[o] = out[o - dist];
    }
    if (r.bad) return -1;
    *made = o;
    *used = r.p;
    *nsegs = ns;
    return 0;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

typedef struct wr { unsigned char *o; size_t cap, n, wp; unsigned c; int over; } wr;

static void w_reserve(wr *w)
{
    w->wp = w->n;
    if (w->n + 2 > w->cap) { w->over = 1; return; }
    w->o[w->n] = w->o[w->n + 1] = 0;
    w->n += 2;
}
static void w_bit(wr *w, unsigned b)
{
    if (w->over) return;
    if (b) w->o[w->wp + (w->c >> 3)] |= (unsigned char)(1u << (w->c & 7));
    if (++w->c == 16) { w->c = 0; w_reserve(w); }
}
static void w_byte(wr *w, unsigned b)
{
    if (w->over) return;
    if (w->n >= w->cap) { w->over = 1; return; }
    w->o[w->n++] = (unsigned char)b;
}
static void w_special(wr *w, unsigned b) { w_bit(w, 0); w_bit(w, 1); w_byte(w, 0); w_byte(w, 0xF0); w_byte(w, b); }

#define HBITS 16u

size_t lzexe_encode(const unsigned char *dec, size_t dn, const uint32_t *segs, size_t nsegs, unsigned char *out, size_t cap)
{
    /* hash chains over 2-byte prefixes: head[h] the last place, prev[p & 8191] the place before with the same prefix */
    /* the bytes past the end are what LZEXE's 8192-byte ring holds there: the bytes 8192 before (zeros before the start) */
    int32_t *head = malloc((1u << HBITS) * sizeof *head), *prev = malloc(8192 * sizeof *prev);
    unsigned char *ext = dn <= SIZE_MAX - MAXLEN - 2 ? malloc(dn + MAXLEN + 2) : NULL;
    size_t res = SIZE_MAX, si = 0;
    if (!head || !prev || !ext) goto done;
    memcpy(ext, dec, dn);
    for (size_t i = dn; i < dn + MAXLEN + 2; ++i) ext[i] = i >= 8192 ? ext[i - 8192] : 0;
    for (size_t i = 0; i < (1u << HBITS); ++i) head[i] = -1;
    wr w = { out, cap, 0, 0, 0, 0 };
    w_reserve(&w);
    size_t ins = 0;   /* places below ins are in the chains */
    for (size_t pos = 0; pos < dn;) {
        while (si < nsegs && segs[si] == pos) { w_special(&w, 1); ++si; }
        if (si < nsegs && segs[si] < pos) goto done;   /* (a segment change inside an item: not this encoder's) */
        while (ins < pos) {
            unsigned h = (unsigned)ext[ins] | (unsigned)ext[ins + 1] << 8;
            prev[ins & 8191] = head[h];
            head[h] = (int32_t)ins;
            ++ins;
        }
        /* the longest match as LZEXE compares it (on past the end, into the ring's old bytes), the nearest of equals;
         * then cut to the bytes left */
        size_t best = 0, bd = 0;
        {
            unsigned h = (unsigned)ext[pos] | (unsigned)ext[pos + 1] << 8;
            for (int32_t s = head[h]; s >= 0 && pos - (size_t)s <= WIN; s = prev[s & 8191]) {
                size_t l = 2;
                while (l < MAXLEN && ext[s + l] == ext[pos + l]) ++l;
                if (l > best) { best = l; bd = pos - (size_t)s; if (l == MAXLEN) break; }
                if (prev[s & 8191] >= s) break;   /* (a slot reused by a newer place: the chain ends) */
            }
            if (best > dn - pos) best = dn - pos;
        }
        if (best >= 2 && (best > 2 || bd <= 255)) {
            if (best <= 5 && bd <= 255) {
                const unsigned k = (unsigned)(best - 2);
                w_bit(&w, 0); w_bit(&w, 0); w_bit(&w, k >> 1); w_bit(&w, k & 1); w_byte(&w, (unsigned)(256 - bd));
            } else {
                const unsigned sp = (unsigned)(8192 - bd);
                w_bit(&w, 0); w_bit(&w, 1); w_byte(&w, sp & 0xFF);
                if (best <= 9) w_byte(&w, ((sp >> 5) & 0xF8) | (unsigned)(best - 2));
                else { w_byte(&w, (sp >> 5) & 0xF8); w_byte(&w, (unsigned)(best - 1)); }
            }
            pos += best;
        } else {
            w_bit(&w, 1); w_byte(&w, dec[pos]); ++pos;
        }
    }
    while (si < nsegs && segs[si] == dn) { w_special(&w, 1); ++si; }
    if (si != nsegs) goto done;
    w_special(&w, 0);
    if (!w.over) res = w.n;
done:
    free(head); free(prev); free(ext);
    return res;
}
