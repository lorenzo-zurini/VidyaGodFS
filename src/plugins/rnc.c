/* rnc.c - RNC1 streams split into their words and made again from them (rnc.h). Our own code. */
#include "rnc.h"

#include <stdlib.h>
#include <string.h>

typedef struct hent { uint32_t code; unsigned len, value; } hent;
typedef struct htab { hent e[32]; unsigned n; } htab;

/* the replay: one decoder for both ways (split: reading the stream; build: writing it) */
typedef struct rp {
    int build;
    /* split */
    const unsigned char *src; size_t n, q;
    unsigned char *words; size_t wn;
    /* build */
    const unsigned char *w; size_t wq, wcount;
    const unsigned char *dec;
    unsigned char *dst; size_t cs, dq;
    /* both */
    unsigned char *out;          /* split: the decoded bytes */
    size_t dn, o;
    uint32_t acc; unsigned cnt;
    /* items (rnc1_items) */
    rnc1_item *it; size_t ni, icap; unsigned lead; int keep_items;
    size_t last_end; unsigned last_k;   /* the last word fetched: where it ends, its bytes */
} rp;

static int item(rp *r, uint32_t run, uint32_t dist, uint32_t len, uint32_t first)
{
    if (!r->keep_items) return 0;
    if (r->ni == r->icap) {
        size_t c = r->icap ? r->icap * 2 : 1024;
        rnc1_item *t = realloc(r->it, c * sizeof *t);
        if (!t) return -1;
        r->it = t; r->icap = c;
    }
    rnc1_item x = { run, dist, len, first };
    r->it[r->ni++] = x;
    return 0;
}

static int fetch(rp *r)
{
    unsigned b0, b1;
    /* the stream's last word may be cut to its low byte (ProPack writes only the bytes its last bits need) */
    if (!r->build) {
        size_t k = r->n - r->q < 2 ? r->n - r->q : 2;
        if (k == 0) return -1;
        b0 = r->src[r->q]; b1 = k == 2 ? r->src[r->q + 1] : 0;
        if (r->words) {
            r->words[r->wn++] = (unsigned char)b0;
            if (k == 2) r->words[r->wn++] = (unsigned char)b1;
        }
        r->q += k;
        r->last_end = r->q; r->last_k = (unsigned)k;
    } else {
        size_t k = r->wcount - r->wq < 2 ? r->wcount - r->wq : 2;
        if (k == 0 || r->cs - r->dq < k) return -1;
        b0 = r->w[r->wq]; b1 = k == 2 ? r->w[r->wq + 1] : 0;
        r->wq += k;
        r->dst[r->dq++] = (unsigned char)b0;
        if (k == 2) r->dst[r->dq++] = (unsigned char)b1;
    }
    r->acc |= (uint32_t)(b0 | b1 << 8) << r->cnt;
    r->cnt += 16;
    return 0;
}

static int need(rp *r, unsigned k)
{
    while (r->cnt < k) if (fetch(r)) return -1;
    return 0;
}

static int take(rp *r, unsigned k, uint32_t *v)   /* k <= 16 */
{
    if (need(r, k)) return -1;
    *v = k ? r->acc & ((1u << k) - 1) : 0;
    r->acc = k == 32 ? 0 : r->acc >> k;
    r->cnt -= k;
    return 0;
}

static int bits(rp *r, unsigned k, uint32_t *v)   /* k <= 31 */
{
    uint32_t lo, hi = 0;
    if (k <= 16) return take(r, k, v);
    if (take(r, 16, &lo) || take(r, k - 16, &hi)) return -1;
    *v = lo | hi << 16;
    return 0;
}

static uint32_t mirror(uint32_t x, unsigned n)
{
    uint32_t y = 0;
    for (unsigned i = 0; i < n; ++i) if (x & (1u << i)) y |= 1u << (n - 1 - i);
    return y;
}

static int read_table(rp *r, htab *h)
{
    uint32_t num, len[32];
    h->n = 0;
    if (take(r, 5, &num)) return -1;
    if (!num) return 0;
    unsigned mx = 1;
    for (uint32_t i = 0; i < num; ++i) {
        if (take(r, 4, &len[i])) return -1;
        if (len[i] > mx) mx = len[i];
    }
    uint32_t code = 0;
    for (unsigned l = 1; l <= mx; ++l) {
        for (uint32_t j = 0; j < num; ++j)
            if (len[j] == l) {
                h->e[h->n].code = mirror(code, l);
                h->e[h->n].len = l;
                h->e[h->n].value = j;
                h->n++;
                code++;
            }
        code <<= 1;
    }
    return 0;
}

static int read_value(rp *r, const htab *h, uint32_t *v)
{
    unsigned i;
    for (i = 0; i < h->n; ++i) {
        if (need(r, h->e[i].len)) return -1;
        if ((r->acc & ((1u << h->e[i].len) - 1)) == h->e[i].code) break;
    }
    if (i == h->n) return -1;
    uint32_t x;
    if (take(r, h->e[i].len, &x)) return -1;
    unsigned val = h->e[i].value;
    if (val < 2) { *v = val; return 0; }
    if (bits(r, val - 1, &x)) return -1;
    *v = (1u << (val - 1)) | x;
    return 0;
}

static int raw(rp *r, size_t k)
{
    if (k > r->dn - r->o) return -1;
    if (!r->build) {
        if (k > r->n - r->q) return -1;
        memcpy(r->out + r->o, r->src + r->q, k);
        r->q += k;
    } else {
        if (k > r->cs - r->dq) return -1;
        memcpy(r->dst + r->dq, r->dec + r->o, k);
        r->dq += k;
    }
    r->o += k;
    return 0;
}

static int run(rp *r)
{
    uint32_t x;
    if (take(r, 2, &x)) return -1;
    r->lead = x;
    while (r->o < r->dn) {
        htab tr, td, tl;
        uint32_t items;
        if (read_table(r, &tr) || read_table(r, &td) || read_table(r, &tl) || take(r, 16, &items) || items == 0) return -1;
        for (uint32_t first = 1;; first = 0) {
            uint32_t L;
            if (read_value(r, &tr, &L) || raw(r, L)) return -1;
            if (--items == 0) { if (item(r, L, 0, 0, first)) return -1; break; }
            uint32_t d, m;
            if (read_value(r, &td, &d) || read_value(r, &tl, &m)) return -1;
            d += 1;
            m += 2;
            if (d > r->o || m > r->dn - r->o) return -1;
            if (item(r, L, d, m, first)) return -1;
            if (!r->build) for (uint32_t k = 0; k < m; ++k, ++r->o) r->out[r->o] = r->out[r->o - d];
            else r->o += m;
        }
    }
    return 0;
}

int rnc1_split(const unsigned char *src, size_t n, unsigned char *out, size_t dn, unsigned char *words, size_t *wn, size_t *used)
{
    rp r;
    memset(&r, 0, sizeof r);
    r.src = src; r.n = n; r.words = words; r.out = out; r.dn = dn;
    if (run(&r)) return -1;
    *wn = r.wn;
    *used = r.q;
    return 0;
}

int rnc1_build(const unsigned char *words, size_t wn, const unsigned char *dec, size_t dn, unsigned char *dst, size_t cs)
{
    rp r;
    memset(&r, 0, sizeof r);
    r.build = 1;
    r.w = words; r.wcount = wn; r.dec = dec; r.dn = dn; r.dst = dst; r.cs = cs;
    if (run(&r)) return -1;
    /* the bytes after the stream's end: what is left of the words */
    size_t rest = wn - r.wq;
    if (rest != cs - r.dq) return -1;
    memcpy(dst + r.dq, words + r.wq, rest);
    return 0;
}

int rnc1_items(const unsigned char *src, size_t n, unsigned char *out, size_t dn, unsigned *lead, rnc1_item **items, size_t *ni,
               size_t *used, int *whole)
{
    rp r;
    memset(&r, 0, sizeof r);
    r.src = src; r.n = n; r.out = out; r.dn = dn; r.keep_items = 1;
    if (run(&r)) { free(r.it); return -1; }
    *lead = r.lead;
    *whole = r.last_k == 2 && r.cnt >= 8 && r.last_end == r.q;
    *items = r.it;
    *ni = r.ni;
    *used = r.q;
    return 0;
}
