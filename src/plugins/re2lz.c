/* re2lz.c - Capcom's LZ + Huffman streams of Resident Evil 2 PC (re2lz.h). Our own code, written from the layout the
 * game's decoder reads (bio2.exe's .adt loader) and LHA's public lazy-match rule. */
#include "re2lz.h"

#include <stdlib.h>
#include <string.h>

#define MAXLEN 16
#define NMAIN 512
#define NSMALL 16
#define MAXMATCH 258
#define CHAIN_MAX 256u      /* the candidates a search looks at: LHA's limit (every real stream met needs no or few fixes with it) */
#define HBITS 15

/* ---- bits ------------------------------------------------------------------------------------------------------------ */

/* (arc-recmem, 12-23: r set) the stream read through a window of RDWIN bytes at r's at0 + base, not from p */
#define RDWIN (64u << 10)
typedef struct brd {
    const unsigned char *p; size_t n, i; unsigned cur, left; int bad;
    const vg_reader *r; uint64_t at0; size_t base, wn; unsigned char *win;
} brd;

static int refill(brd *b)
{
    b->base = b->i;
    b->wn = b->n - b->i < RDWIN ? b->n - b->i : RDWIN;
    return b->r->read(b->r->ctx, b->at0 + b->base, b->win, b->wn);
}

static unsigned rbit(brd *b)
{
    if (!b->left) {
        if (b->i >= b->n) { b->bad = 1; return 0; }
        if (b->r) {
            if (b->i - b->base >= b->wn && refill(b) != VG_OK) { b->bad = 1; b->wn = 0; return 0; }
            b->cur = b->win[b->i++ - b->base];
        } else b->cur = b->p[b->i++];
        b->left = 8;
    }
    b->left--;
    return (b->cur >> b->left) & 1;
}

static unsigned rbits(brd *b, unsigned k)
{
    unsigned v = 0;
    while (k--) v = v << 1 | rbit(b);
    return v;
}

static unsigned rgamma(brd *b)
{
    unsigned z = 0;
    while (!rbit(b)) { if (b->bad || ++z > 24) { b->bad = 1; return 0; } }
    unsigned v = 1;
    while (z--) v = v << 1 | rbit(b);
    return v;
}

static size_t rpos(const brd *b) { return b->i * 8 - b->left; }   /* bits read so far */

typedef struct bwr { unsigned char *p; size_t cap, n; unsigned cur, fill; int over; } bwr;

static void wbit(bwr *w, unsigned v)
{
    w->cur = w->cur << 1 | (v & 1);
    if (++w->fill == 8) {
        if (w->n < w->cap) w->p[w->n] = (unsigned char)w->cur;
        else w->over = 1;
        w->n++;
        w->cur = 0;
        w->fill = 0;
    }
}

static void wbits(bwr *w, unsigned v, unsigned k) { while (k--) wbit(w, v >> k); }

/* ---- canonical codes --------------------------------------------------------------------------------------------- */

typedef struct hcode {
    unsigned n;
    uint8_t len[NMAIN];
    uint16_t code[NMAIN];
    uint16_t count[MAXLEN + 1], sym[NMAIN];   /* (decoding: symbols by length, then by symbol) */
} hcode;

/* 0; -1 when the lengths are no prefix code (oversubscribed) or one is too long */
static int hc_make(hcode *h, unsigned n)
{
    h->n = n;
    memset(h->count, 0, sizeof h->count);
    for (unsigned i = 0; i < n; ++i) { if (h->len[i] > MAXLEN) return -1; h->count[h->len[i]]++; }
    unsigned next[MAXLEN + 2];
    next[1] = 0;
    long left = 1;
    for (unsigned l = 1; l <= MAXLEN; ++l) {
        left = left * 2 - h->count[l];
        if (left < 0) return -1;
        next[l + 1] = (next[l] + h->count[l]) << 1;
    }
    unsigned k = 0;
    for (unsigned l = 1; l <= MAXLEN; ++l)
        for (unsigned i = 0; i < n; ++i)
            if (h->len[i] == l) { h->code[i] = (uint16_t)next[l]++; h->sym[k++] = (uint16_t)i; }
    return 0;
}

static int hc_get(brd *b, const hcode *h)
{
    unsigned code = 0, first = 0, index = 0;
    for (unsigned l = 1; l <= MAXLEN; ++l) {
        code |= rbit(b);
        unsigned c = h->count[l];
        if (code - first < c) return h->sym[index + code - first];
        index += c;
        first = (first + c) << 1;
        code <<= 1;
        if (b->bad) return -1;
    }
    return -1;
}

static void hc_put(bwr *w, const hcode *h, unsigned s) { wbits(w, h->code[s], h->len[s]); }

/* a block's three codes from its code-length bits */
typedef struct tables { hcode pre, main, dist; } tables;

static int small_lens(brd *b, uint8_t *len)
{
    unsigned prev = 0;
    for (unsigned i = 0; i < NSMALL; ++i) {
        unsigned v = rbit(b) ? rgamma(b) ^ prev : prev;
        if (b->bad || v > MAXLEN) return -1;
        len[i] = (uint8_t)v;
        prev = v;
    }
    return 0;
}

static int read_tables(brd *b, tables *t)
{
    if (small_lens(b, t->pre.len) || hc_make(&t->pre, NSMALL)) return -1;
    unsigned raw[NMAIN];
    memset(raw, 0, sizeof raw);
    unsigned i = 0, coded = rbit(b);
    while (i < NMAIN) {
        unsigned r = rgamma(b);
        if (b->bad || r > NMAIN - i) return -1;
        if (coded)
            for (unsigned k = 0; k < r; ++k) {
                int s = hc_get(b, &t->pre);
                if (s < 0) return -1;
                raw[i + k] = (unsigned)s;
            }
        coded = !coded;
        i += r;
    }
    unsigned prev = 0;
    for (i = 0; i < NMAIN; ++i) {
        unsigned v = raw[i] ^ prev;
        if (v > MAXLEN) return -1;
        t->main.len[i] = (uint8_t)v;
        prev = v;
    }
    if (hc_make(&t->main, NMAIN)) return -1;
    if (small_lens(b, t->dist.len) || hc_make(&t->dist, NSMALL)) return -1;
    return b->bad ? -1 : 0;
}

/* ---- decoding ---------------------------------------------------------------------------------------------------- */

/* the items' callback while decoding (NULL: none): a literal (len 0) or a match, at decoded position pos */
typedef struct dec_cb {
    int (*block)(void *u, unsigned count, size_t head_from, size_t head_to);   /* bit positions of its code lengths */
    int (*item)(void *u, size_t pos, unsigned len, unsigned dist);
    void *u;
} dec_cb;

/* (out NULL: the sizes only, nothing written; arc-recmem, 12-23) */
static size_t decode_brd(brd *bp, unsigned char *out, size_t cap, size_t *dn, const dec_cb *cb, size_t *endbit)
{
    brd b = *bp;
    tables *t = malloc(sizeof *t);
    if (!t) return SIZE_MAX;
    size_t o = 0, rc = SIZE_MAX;
    for (;;) {
        unsigned cnt = rbits(&b, 8);
        cnt |= rbits(&b, 8) << 8;
        if (b.bad) goto done;
        if (!cnt) break;
        size_t h0 = rpos(&b);
        if (read_tables(&b, t)) goto done;
        if (cb && cb->block && cb->block(cb->u, cnt, h0, rpos(&b))) goto done;
        for (unsigned k = 0; k < cnt; ++k) {
            int s = hc_get(&b, &t->main);
            if (s < 0) goto done;
            if (s < 256) {
                if (o >= cap) goto done;
                if (cb && cb->item && cb->item(cb->u, o, 0, 0)) goto done;
                if (out) out[o] = (unsigned char)s;
                o++;
                continue;
            }
            unsigned L = (unsigned)s - 253;
            int c = hc_get(&b, &t->dist);
            if (c < 0) goto done;
            unsigned v = c ? rbits(&b, (unsigned)c - 1) + (1u << (c - 1)) : 0;
            size_t D = (size_t)v + 1;
            if (b.bad || D > o || D > RE2LZ_WINDOW || L > cap - o) goto done;   /* (the game's window holds zeros before the start: no stream of its reaches there) */
            if (cb && cb->item && cb->item(cb->u, o, L, (unsigned)D)) goto done;
            if (!out) o += L;
            else for (unsigned j = 0; j < L; ++j, ++o) out[o] = out[o - D];
        }
    }
    *dn = o;
    if (endbit) *endbit = rpos(&b);
    rc = b.i;
done:
    free(t);
    return rc;
}

static size_t decode_cb(const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn, const dec_cb *cb, size_t *endbit)
{
    if (n < 4) return SIZE_MAX;
    brd b = { src, n, 4, 0, 0, 0, NULL, 0, 0, 0, NULL };
    return decode_brd(&b, out, cap, dn, cb, endbit);
}

size_t re2lz_measure(const vg_reader *c, uint64_t at, uint64_t n, size_t cap, size_t *dn)
{
    if (n < 4 || n > SIZE_MAX / 2 || at > c->size || n > c->size - at) return SIZE_MAX;
    brd b = { NULL, (size_t)n, 4, 0, 0, 0, c, at, 0, 0, malloc(RDWIN) };
    if (!b.win) return SIZE_MAX;
    b.base = 4;   /* (the window is filled at the first bit: from byte 4, the 4 skipped bytes never read) */
    const size_t r = decode_brd(&b, NULL, cap, dn, NULL, NULL);
    free(b.win);
    return r;
}

size_t re2lz_decode(const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn)
{
    return decode_cb(src, n, out, cap, dn, NULL, NULL);
}

int re2lz_whole(const unsigned char *src, size_t n, size_t cap)
{
    if (n < 8 || cap == 0) return 0;
    unsigned char *out = malloc(cap);
    size_t dn = 0;
    const int ok = out && re2lz_decode(src, n, out, cap, &dn) == n && dn > 0;
    free(out);
    return ok;
}

/* ---- the predictor ----------------------------------------------------------------------------------------------- */

typedef struct pred { uint32_t *len, *dist; } pred;   /* the longest match at each position (0: none) */

static int predict(const unsigned char *d, size_t dn, pred *P)
{
    P->len = calloc(dn ? dn : 1, sizeof *P->len);
    P->dist = calloc(dn ? dn : 1, sizeof *P->dist);
    int32_t *head = malloc(sizeof(int32_t) << HBITS), *prev = malloc((dn ? dn : 1) * sizeof(int32_t));
    if (!P->len || !P->dist || !head || !prev) { free(head); free(prev); return -1; }
    for (size_t i = 0; i < (1u << HBITS); ++i) head[i] = -1;
    for (size_t k = 0; k + 3 <= dn; ++k) {
        unsigned h = ((unsigned)d[k] << 10 ^ (unsigned)d[k + 1] << 5 ^ d[k + 2]) & ((1u << HBITS) - 1);
        size_t maxl = dn - k < MAXMATCH ? dn - k : MAXMATCH;
        uint32_t bl = 0, bd = 0;
        unsigned steps = 0;
        for (int32_t c = head[h]; c >= 0 && k - (size_t)c <= RE2LZ_WINDOW && steps < CHAIN_MAX; c = prev[c], ++steps) {
            if (d[c] != d[k] || d[c + 1] != d[k + 1] || d[c + 2] != d[k + 2] || (bl && d[c + bl] != d[k + bl])) continue;
            uint32_t l = 3;
            while (l < maxl && d[c + l] == d[k + l]) ++l;
            if (l > bl) { bl = l; bd = (uint32_t)(k - (size_t)c); if (l == maxl) break; }
        }
        P->len[k] = bl;
        P->dist[k] = bd;
        prev[k] = head[h];
        head[h] = (int32_t)k;
    }
    free(head); free(prev);
    return 0;
}

static void pred_free(pred *P) { free(P->len); free(P->dist); }

/* the predictor's item at k: 0 a literal, else 1 + ((len - 3) << 14 | (dist - 1)) */
static uint32_t pitem(const pred *P, size_t k, size_t dn)
{
    uint32_t L = P->len[k];
    if (L < 3 || (k + 1 < dn && P->len[k + 1] > L)) return 0;
    return 1 + ((L - 3) << 14 | (P->dist[k] - 1));
}

/* ---- the record -------------------------------------------------------------------------------------------------- */

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;

static void vgrow(vbuf *b, size_t more)
{
    if (b->oom || b->n + more <= b->cap) return;
    size_t c = b->cap ? b->cap * 2 : 256;
    while (c < b->n + more) c *= 2;
    unsigned char *q = realloc(b->p, c);
    if (!q) { b->oom = 1; return; }
    b->p = q;
    b->cap = c;
}

static void vput(vbuf *b, uint64_t v)
{
    vgrow(b, 10);
    if (b->oom) return;
    do { unsigned char x = v & 0x7F; v >>= 7; b->p[b->n++] = x | (v ? 0x80 : 0); } while (v);
}

static void vbytes(vbuf *b, const void *p, size_t n)
{
    vgrow(b, n);
    if (b->oom) return;
    memcpy(b->p + b->n, p, n);
    b->n += n;
}

static int vget(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int sh = 0; sh < 64; sh += 7) {
        if (*i >= n) return -1;
        unsigned char x = p[(*i)++];
        *v |= (uint64_t)(x & 0x7F) << sh;
        if (!(x & 0x80)) return 0;
    }
    return -1;
}

typedef struct rctx {
    const unsigned char *src;
    vbuf blocks;                 /* count, head bit count, head bits */
    uint64_t nblocks;
    uint32_t *it;                /* the items as they are */
    size_t nit, capit;
    int oom;
} rctx;

static int cb_block(void *u, unsigned count, size_t h0, size_t h1)
{
    rctx *r = u;
    r->nblocks++;
    vput(&r->blocks, count);
    vput(&r->blocks, h1 - h0);
    /* the bits [h0, h1) of the stream, highest first */
    unsigned cur = 0, fill = 0;
    for (size_t i = h0; i < h1; ++i) {
        cur = cur << 1 | ((r->src[i >> 3] >> (7 - (i & 7))) & 1);
        if (++fill == 8) { unsigned char x = (unsigned char)cur; vbytes(&r->blocks, &x, 1); cur = fill = 0; }
    }
    if (fill) { unsigned char x = (unsigned char)(cur << (8 - fill)); vbytes(&r->blocks, &x, 1); }
    return r->blocks.oom ? -1 : 0;
}

static int cb_item(void *u, size_t pos, unsigned len, unsigned dist)
{
    (void)pos;
    rctx *r = u;
    if (r->nit == r->capit) {
        size_t c = r->capit ? r->capit * 2 : 4096;
        uint32_t *q = realloc(r->it, c * sizeof *q);
        if (!q) { r->oom = 1; return -1; }
        r->it = q;
        r->capit = c;
    }
    r->it[r->nit++] = len ? 1 + ((uint32_t)(len - 3) << 14 | (dist - 1)) : 0;
    return 0;
}

int re2lz_record(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *nrec)
{
    *rec = NULL;
    *nrec = 0;
    rctx r;
    memset(&r, 0, sizeof r);
    r.src = src;
    dec_cb cb = { cb_block, cb_item, &r };
    unsigned char *chk = malloc(dn ? dn : 1);
    if (!chk) return -2;
    size_t got = 0, endbit = 0;
    size_t used = decode_cb(src, n, chk, dn, &got, &cb, &endbit);
    int same = used == n && got == dn && (dn == 0 || memcmp(chk, dec, dn) == 0);
    free(chk);
    int rc = -1;
    vbuf out = { 0 };
    pred P = { 0 };
    if (r.oom || r.blocks.oom) { rc = -2; goto done; }
    if (!same) goto done;
    if (predict(dec, dn, &P)) { rc = -2; goto done; }
    vbytes(&out, src, 4);
    vput(&out, r.nblocks);
    vbytes(&out, r.blocks.p, r.blocks.n);
    /* the fixes */
    vbuf fx = { 0 };
    uint64_t nfix = 0, gap = 0;
    size_t k = 0;
    for (size_t i = 0; i < r.nit;) {
        uint32_t it = r.it[i];
        if (it == pitem(&P, k, dn)) { ++gap; k += it ? ((it - 1) >> 14) + 3 : 1; ++i; continue; }
        size_t R = 1;
        if (!it)   /* literals in a row, each one a fix */
            while (i + R < r.nit && R < (1u << 20) && r.it[i + R] == 0 && pitem(&P, k + R, dn) != 0) ++R;
        vput(&fx, gap);
        vput(&fx, R > 1 ? RE2LZ_RUN0 + R - 1 : it);
        ++nfix;
        gap = 0;
        k += it ? ((it - 1) >> 14) + 3 : R;
        i += R;
    }
    vput(&out, nfix);
    vbytes(&out, fx.p, fx.n);
    if (fx.oom) out.oom = 1;
    free(fx.p);
    /* the last byte's unused bits */
    unsigned nb = (unsigned)(n * 8 - endbit);
    vput(&out, nb ? src[n - 1] & ((1u << nb) - 1) : 0);
    if (out.oom) { rc = -2; goto done; }
    *rec = out.p;
    *nrec = out.n;
    out.p = NULL;
    rc = 0;
done:
    free(out.p);
    free(r.blocks.p);
    free(r.it);
    pred_free(&P);
    return rc;
}

size_t re2lz_encode(const unsigned char *dec, size_t dn, const unsigned char *rec, size_t nrec, unsigned char *out, size_t cap)
{
    if (nrec < 4) return SIZE_MAX;
    size_t ri = 4, rv = SIZE_MAX;
    uint64_t nblocks, v;
    if (vget(rec, nrec, &ri, &nblocks) || nblocks > dn + 1) return SIZE_MAX;
    /* the fixes lie after the blocks: find them first */
    size_t bi = ri;
    for (uint64_t b = 0; b < nblocks; ++b) {
        uint64_t cnt, hb;
        if (vget(rec, nrec, &bi, &cnt) || vget(rec, nrec, &bi, &hb) || !cnt || cnt > 0xFFFF || (hb + 7) / 8 > nrec - bi) return SIZE_MAX;
        bi += (size_t)((hb + 7) / 8);
    }
    size_t fi = bi;
    uint64_t nfix, gap = UINT64_MAX, fitem = 0, run = 0;
    if (vget(rec, nrec, &fi, &nfix) || nfix > nrec) return SIZE_MAX;
    if (nfix) { if (vget(rec, nrec, &fi, &gap) || vget(rec, nrec, &fi, &fitem)) return SIZE_MAX; --nfix; }
    pred P = { 0 };
    tables *t = malloc(sizeof *t);
    if (!t || predict(dec, dn, &P)) { free(t); pred_free(&P); return SIZE_MAX; }
    bwr w = { out, cap, 0, 0, 0, 0 };
    for (int i = 0; i < 4; ++i) wbits(&w, rec[i], 8);
    size_t k = 0;
    for (uint64_t b = 0; b < nblocks; ++b) {
        uint64_t cnt, hb;
        vget(rec, nrec, &ri, &cnt);
        vget(rec, nrec, &ri, &hb);
        brd hr = { rec + ri, (size_t)((hb + 7) / 8), 0, 0, 0, 0, NULL, 0, 0, 0, NULL };
        if (read_tables(&hr, t) || rpos(&hr) != hb) goto done;
        wbits(&w, (unsigned)(cnt & 255), 8);
        wbits(&w, (unsigned)(cnt >> 8), 8);
        for (uint64_t j = 0; j < hb; ++j) wbit(&w, (rec[ri + (j >> 3)] >> (7 - (j & 7))) & 1);
        ri += (size_t)((hb + 7) / 8);
        for (uint64_t j = 0; j < cnt; ++j) {
            if (k >= dn) goto done;
            uint64_t it;
            if (gap == 0) {
                if (fitem > RE2LZ_RUN0 && !run) run = fitem - RE2LZ_RUN0 + 1;
                it = run ? 0 : fitem;
                if (run && --run) {
                    /* (more of the run) */
                } else if (nfix) {
                    if (vget(rec, nrec, &fi, &gap) || vget(rec, nrec, &fi, &fitem)) goto done;
                    --nfix;
                } else gap = UINT64_MAX;
            } else {
                it = pitem(&P, k, dn);
                if (gap != UINT64_MAX) --gap;
            }
            if (!it) {
                if (!t->main.len[dec[k]]) goto done;
                hc_put(&w, &t->main, dec[k]);
                ++k;
                continue;
            }
            uint64_t L = ((it - 1) >> 14) + 3, D = ((it - 1) & 0x3FFF) + 1;
            if (L > MAXMATCH || L > dn - k || D > k || !t->main.len[253 + L]) goto done;
            for (uint64_t q = 0; q < L; ++q) if (dec[k + q] != dec[k + q - D]) goto done;
            hc_put(&w, &t->main, (unsigned)(253 + L));
            unsigned vv = (unsigned)(D - 1), c = 0;
            while ((vv >> c) > 0) ++c;   /* 0 for 0, else its bit count */
            if (!t->dist.len[c]) goto done;
            hc_put(&w, &t->dist, c);
            if (c > 1) wbits(&w, vv - (1u << (c - 1)), c - 1);
            k += L;
        }
    }
    if (k != dn || gap != UINT64_MAX || ri != bi) goto done;
    wbits(&w, 0, 16);
    if (vget(rec, nrec, &fi, &v) || fi != nrec || v > 255) goto done;
    if (w.fill) {
        unsigned nb = 8 - w.fill;
        if (v >> nb) goto done;
        wbits(&w, (unsigned)v, nb);
    } else if (v) goto done;
    rv = w.over ? cap + 1 : w.n;
done:
    free(t);
    pred_free(&P);
    return rv;
}

/* ---- arc-capcom (12-30): the exact encoder, nothing but the decoded bytes (re2lz_make) ------------------------------- */

/* Capcom's code lengths of f[0, n): every used symbol's count divided by (the largest count / 256 + 1), at least 1;
 * then Huffman's tree with a heap ordered by weight, then by age (leaves first in symbol order, then each joined node in
 * the order it was made). A lone symbol gets length 1. 0, or -1 when a length passes MAXLEN. (Found from the streams by
 * arc-smallclosed: every main, distance and pre code of 1,228 real blocks.) */
static int capcom_lens(const uint32_t *f, unsigned n, uint8_t *len)
{
    uint32_t mx = 0;
    for (unsigned i = 0; i < n; ++i) if (f[i] > mx) mx = f[i];
    memset(len, 0, n);
    if (!mx) return 0;
    const uint32_t div = mx / 256 + 1;
    uint32_t w[2 * NMAIN];
    int par[2 * NMAIN], alive[2 * NMAIN];
    unsigned used = 0, last = 0, nodes = n;
    for (unsigned i = 0; i < n; ++i) {
        alive[i] = 0;
        par[i] = -1;
        if (f[i]) { w[i] = f[i] / div ? f[i] / div : 1; alive[i] = 1; ++used; last = i; }
    }
    if (used == 1) { len[last] = 1; return 0; }
    for (unsigned left = used; left > 1; --left) {
        int a = -1, b = -1;   /* the two smallest (weight, id): id order is age order */
        for (unsigned i = 0; i < nodes; ++i) {
            if (!alive[i]) continue;
            if (a < 0 || w[i] < w[a]) { b = a; a = (int)i; }
            else if (b < 0 || w[i] < w[b]) b = (int)i;
        }
        alive[a] = alive[b] = 0;
        w[nodes] = w[a] + w[b];
        par[nodes] = -1;
        alive[nodes] = 1;
        par[a] = par[b] = (int)nodes;
        ++nodes;
    }
    for (unsigned i = 0; i < n; ++i) {
        if (!f[i]) continue;
        unsigned d = 0;
        for (int x = (int)i; par[x] >= 0; x = par[x]) ++d;
        if (d > MAXLEN) return -1;
        len[i] = (uint8_t)d;
    }
    return 0;
}

static void wgamma(bwr *w, unsigned v)   /* v >= 1 */
{
    unsigned z = 0;
    while ((v >> z) > 1) ++z;
    wbits(w, 0, z);
    wbits(w, v, z + 1);
}

static void w_small(bwr *w, const uint8_t *len)
{
    unsigned prev = 0;
    for (unsigned i = 0; i < NSMALL; ++i) {
        if (len[i] == prev) wbit(w, 0);
        else { wbit(w, 1); wgamma(w, len[i] ^ prev); }
        prev = len[i];
    }
}

/* one block: items it[from, to) (0 a literal, else 1 + ((len - 3) << 14 | (dist - 1))) over dec from position k */
static int w_block(bwr *w, const unsigned char *dec, size_t *k, const uint32_t *it, size_t from, size_t to)
{
    tables *t = malloc(sizeof *t);
    if (!t) return -1;
    uint32_t mf[NMAIN], df[NSMALL], pf[NSMALL];
    memset(mf, 0, sizeof mf); memset(df, 0, sizeof df); memset(pf, 0, sizeof pf);
    size_t p = *k;
    for (size_t j = from; j < to; ++j) {
        if (!it[j]) { mf[dec[p]]++; p++; continue; }
        unsigned L = ((it[j] - 1) >> 14) + 3, v = (it[j] - 1) & 0x3FFF, c = 0;
        while ((v >> c) > 0) ++c;
        mf[253 + L]++;
        df[c]++;
        p += L;
    }
    int rc = -1;
    if (capcom_lens(mf, NMAIN, t->main.len) || capcom_lens(df, NSMALL, t->dist.len)) goto done;
    unsigned raw[NMAIN];
    for (unsigned i = 0; i < NMAIN; ++i) raw[i] = t->main.len[i] ^ (i ? t->main.len[i - 1] : 0);
    for (unsigned i = 0; i < NMAIN; ++i) if (raw[i]) pf[raw[i]]++;
    if (capcom_lens(pf, NSMALL, t->pre.len) || hc_make(&t->pre, NSMALL) || hc_make(&t->main, NMAIN) || hc_make(&t->dist, NSMALL)) goto done;
    const unsigned cnt = (unsigned)(to - from);
    wbits(w, cnt & 255, 8);
    wbits(w, cnt >> 8, 8);
    w_small(w, t->pre.len);
    /* the main lengths: maximal runs, coded (nonzero XORs) and zeros alternating */
    wbit(w, raw[0] != 0);
    for (unsigned i = 0; i < NMAIN;) {
        unsigned j = i;
        const int coded = raw[i] != 0;
        while (j < NMAIN && (raw[j] != 0) == coded) ++j;
        wgamma(w, j - i);
        if (coded) for (unsigned q = i; q < j; ++q) hc_put(w, &t->pre, raw[q]);
        i = j;
    }
    w_small(w, t->dist.len);
    for (size_t j = from; j < to; ++j) {
        if (!it[j]) { hc_put(w, &t->main, dec[*k]); ++*k; continue; }
        unsigned L = ((it[j] - 1) >> 14) + 3, v = (it[j] - 1) & 0x3FFF, c = 0;
        while ((v >> c) > 0) ++c;
        hc_put(w, &t->main, 253 + L);
        hc_put(w, &t->dist, c);
        if (c > 1) wbits(w, v - (1u << (c - 1)), c - 1);
        *k += L;
    }
    rc = 0;
done:
    free(t);
    return rc;
}

size_t re2lz_make(const unsigned char *dec, size_t dn, const unsigned char head[4], unsigned pad, unsigned char *out, size_t cap)
{
    if (!dn) return SIZE_MAX;
    pred P = { 0 };
    uint32_t *it = malloc((dn + 1) * sizeof *it);
    if (!it || predict(dec, dn, &P)) { free(it); pred_free(&P); return SIZE_MAX; }
    size_t ni = 0;
    for (size_t k = 0; k < dn;) {
        uint32_t x = pitem(&P, k, dn);
        it[ni++] = x;
        k += x ? ((x - 1) >> 14) + 3 : 1;
    }
    pred_free(&P);
    bwr w = { out, cap, 0, 0, 0, 0 };
    size_t rv = SIZE_MAX;
    for (int i = 0; i < 4; ++i) wbits(&w, head[i], 8);
    /* blocks as LHA's output() closes them: at the start of a group of 8 items, once the buffer (a flag byte per group, a
     * literal 1 byte, a match 3) holds 16,384 - 24 bytes or more */
    size_t k = 0, from = 0, bufpos = 0;
    for (size_t j = 0; j < ni; ++j) {
        if ((j - from) % 8 == 0) {
            if (bufpos >= 16384 - 24) {
                if (w_block(&w, dec, &k, it, from, j)) goto done;
                from = j;
                bufpos = 0;
            }
            bufpos++;
        }
        bufpos += it[j] ? 3 : 1;
    }
    if (from < ni && w_block(&w, dec, &k, it, from, ni)) goto done;
    if (k != dn) goto done;
    wbits(&w, 0, 16);
    if (w.fill) {
        unsigned nb = 8 - w.fill;
        if (pad >> nb) goto done;
        wbits(&w, pad, nb);
    } else if (pad) goto done;
    rv = w.over ? cap + 1 : w.n;
done:
    free(it);
    return rv;
}

int re2lz_pad(const unsigned char *src, size_t n, unsigned *pad)
{
    size_t dn, eb = 0;
    if (decode_cb(src, n, NULL, SIZE_MAX, &dn, NULL, &eb) == SIZE_MAX) return -1;
    *pad = eb % 8 ? src[eb / 8] & ((1u << (8 - eb % 8)) - 1) : 0;
    return 0;
}
