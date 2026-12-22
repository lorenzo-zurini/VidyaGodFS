/* rar5lz.c - RAR 5.0's own compression (rar5lz.h). Our own code, written from the published description of the format
 * (libarchive's BSD-2-licensed RAR5 reader documents the same stream); no code of RARLAB's unrar is used or adapted. */
#include "rar5lz.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NC5 306
#define DC5 64
#define LDC5 16
#define RC5 44
#define HTS (NC5 + DC5 + LDC5 + RC5)
#define BC5 20
#define FSIZE 0x1000000u
#define MAXLEN 4097u
#define R5_PSTEPS 16   /* (part of layout R5LZ/2: never changed) */
#define RICE_ESC 24
#define MAXFILT (1u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

/* ---- bits (high first) --------------------------------------------------------------------------------------------- */

typedef struct bw { uint8_t *p; size_t n, cap; uint64_t acc; unsigned na; int fail; } bw;
static void bw_spill(bw *w)
{
    while (w->na >= 8) {
        if (w->n == w->cap) {
            size_t c = w->cap ? w->cap * 2 : 4096;
            uint8_t *q = realloc(w->p, c);
            if (!q) { w->fail = 1; w->na = 0; return; }
            w->p = q; w->cap = c;
        }
        w->p[w->n++] = (uint8_t)(w->acc >> (w->na - 8));
        w->na -= 8;
    }
}
static inline void bw_put(bw *w, uint32_t v, unsigned n)   /* n <= 24 */
{
    if (!n) return;
    w->acc = (w->acc << n) | (v & ((1u << n) - 1));
    w->na += n;
    if (w->na >= 32) bw_spill(w);
}
static inline void bw_putl(bw *w, uint32_t v, unsigned n) { if (n > 16) { bw_put(w, v >> 16, n - 16); n = 16; } bw_put(w, v, n); }
static uint64_t bw_bits(const bw *w) { return (uint64_t)w->n * 8 + w->na; }
static void bw_pad(bw *w) { bw_spill(w); if (w->na) bw_put(w, 0, 8 - w->na); bw_spill(w); }

typedef struct br { const uint8_t *p; size_t n; uint64_t bit, end; bw *copy; int over; } br;
static inline uint32_t peek16(const br *r)
{
    size_t at = (size_t)(r->bit >> 3);
    uint32_t v;
    if (at + 3 <= r->n) v = (uint32_t)r->p[at] << 16 | (uint32_t)r->p[at + 1] << 8 | r->p[at + 2];
    else { v = 0; for (int i = 0; i < 3; ++i) v = v << 8 | (at + (size_t)i < r->n ? r->p[at + (size_t)i] : 0); }
    return (v >> (8 - (r->bit & 7))) & 0xffff;
}
static inline void skip(br *r, unsigned n)   /* n <= 16 */
{
    if (!n) return;
    if (r->copy) bw_put(r->copy, peek16(r) >> (16 - n), n);
    r->bit += n;
    if (r->bit > r->end) r->over = 1;
}
static inline uint32_t getb(br *r, unsigned n)   /* n <= 32 */
{
    uint32_t v = 0;
    while (n > 16) { v = v << 16 | (peek16(r)); skip(r, 16); n -= 16; }
    if (n) { v = v << n | (peek16(r) >> (16 - n)); skip(r, n); }
    return v;
}
/* the bits [from, to) of r's input into w */
static void copy_bits(const br *r, uint64_t from, uint64_t to, bw *w)
{
    br T = *r;
    T.bit = from; T.copy = w; T.end = UINT64_MAX;
    while (T.bit < to) { uint64_t k = to - T.bit; skip(&T, k > 16 ? 16 : (unsigned)k); }
}

/* ---- Huffman (canonical: shorter codes first, by symbol within a length) ------------------------------------------- */

typedef struct hf {
    uint32_t lim[17];
    uint16_t pos[17], sym[NC5], code[NC5];
    uint8_t len[NC5];
    int n, cnt;
} hf;

static int hf_make(hf *h, const uint8_t *lens, int n)
{
    unsigned cnt[16] = { 0 }, tmp[16];
    h->n = n; h->cnt = 0;
    for (int i = 0; i < n; ++i) { h->len[i] = lens[i]; if (lens[i] > 15) return -1; cnt[lens[i]]++; }
    cnt[0] = 0;
    uint32_t c = 0;
    h->lim[0] = 0; h->pos[0] = 0;
    for (unsigned l = 1; l <= 15; ++l) {
        h->pos[l] = (uint16_t)(h->pos[l - 1] + cnt[l - 1]);
        tmp[l] = h->pos[l];
        c += cnt[l] << (16 - l);
        h->lim[l] = c;
    }
    h->lim[16] = c;
    if (c > 0x10000) return -1;   /* (incomplete codes are allowed: the gap reads as an error) */
    for (int i = 0; i < n; ++i) if (lens[i]) { h->sym[tmp[lens[i]]++] = (uint16_t)i; h->cnt++; }
    uint32_t next[16], k = 0;
    for (unsigned l = 1; l <= 15; ++l) { next[l] = k; k = (k + cnt[l]) << 1; }
    for (int i = 0; i < n; ++i) h->code[i] = lens[i] ? (uint16_t)next[lens[i]]++ : 0;
    return 0;
}
static inline int hf_get(const hf *h, br *r)
{
    uint32_t bf = peek16(r);
    unsigned l = 1;
    while (l <= 15 && bf >= h->lim[l]) ++l;
    if (l > 15) return -1;
    uint32_t idx = h->pos[l] + ((bf - h->lim[l - 1]) >> (16 - l));
    if (idx >= (uint32_t)h->cnt) return -1;
    skip(r, l);
    return h->sym[idx];
}
static inline int hf_put(bw *w, const hf *h, unsigned s) { if (s >= (unsigned)h->n || !h->len[s]) return -1; bw_put(w, h->code[s], h->len[s]); return 0; }

typedef struct tabs { hf hm, hd, hl, hr; int have; } tabs;

static int read_tables(br *r, tabs *t)
{
    uint8_t bl[BC5], l[HTS];
    for (int i = 0; i < BC5;) {
        unsigned v = getb(r, 4);
        if (v == 15) {
            unsigned z = getb(r, 4);
            if (z == 0) bl[i++] = 15;
            else { z += 2; while (z-- && i < BC5) bl[i++] = 0; }
        } else bl[i++] = (uint8_t)v;
    }
    hf hb;
    if (hf_make(&hb, bl, BC5)) return -1;
    for (int i = 0; i < HTS;) {
        int s = hf_get(&hb, r);
        if (s < 0 || r->over) return -1;
        if (s < 16) l[i++] = (uint8_t)s;
        else if (s < 18) {
            unsigned k = s == 16 ? 3 + getb(r, 3) : 11 + getb(r, 7);
            if (i == 0) return -1;
            while (k-- && i < HTS) { l[i] = l[i - 1]; ++i; }
        } else {
            unsigned k = s == 18 ? 3 + getb(r, 3) : 11 + getb(r, 7);
            while (k-- && i < HTS) l[i++] = 0;
        }
    }
    if (hf_make(&t->hm, l, NC5) || hf_make(&t->hd, l + NC5, DC5) || hf_make(&t->hl, l + NC5 + DC5, LDC5) ||
        hf_make(&t->hr, l + NC5 + DC5 + LDC5, RC5)) return -1;
    t->have = 1;
    return r->over ? -1 : 0;
}

/* a block header at the next byte boundary: its data's end in bits; -1 if it does not read */
static int read_block(br *r, tabs *t, uint64_t *end, int *last)
{
    if (r->bit & 7) skip(r, (unsigned)(8 - (r->bit & 7)));
    unsigned fl = getb(r, 8), ck = getb(r, 8), nb = ((fl >> 3) & 3) + 1;
    if (nb == 4) return -1;
    uint32_t sz = 0;
    unsigned x = 0x5a ^ fl;
    for (unsigned i = 0; i < nb; ++i) { unsigned b = getb(r, 8); sz |= (uint32_t)b << (8 * i); x ^= b; }
    if ((x & 0xff) != ck || sz == 0 || r->over) return -1;
    uint64_t start = r->bit;
    *end = start + (uint64_t)(sz - 1) * 8 + (fl & 7) + 1;
    *last = (fl >> 6) & 1;
    if (*end > r->end) return -1;
    if (fl & 0x80) { if (read_tables(r, t)) return -1; }
    else if (!t->have) return -1;
    return r->bit > *end ? -1 : 0;
}

/* ---- lengths and distances ----------------------------------------------------------------------------------------- */

static inline uint32_t slot_len(br *r, unsigned s)
{
    if (s < 8) return 2 + s;
    unsigned lb = s / 4 - 1;
    return 2 + ((4u | (s & 3)) << lb) + getb(r, lb);
}
static void len_slot(uint32_t len, unsigned *s, uint32_t *extra, unsigned *lb)
{
    if (len < 10) { *s = len - 2; *extra = 0; *lb = 0; return; }
    unsigned b = 0;
    while (((len - 2) >> (b + 3)) != 0) ++b;   /* len - 2 in [4 << b, 8 << b) */
    *lb = b;
    *s = (b + 1) * 4 + (((len - 2) >> b) & 3);
    *extra = (len - 2) & ((1u << b) - 1);
}
static inline unsigned adj(uint64_t d) { return (d > 0x100) + (d > 0x2000) + (d > 0x40000); }

/* a match's distance after its distance slot is read: -1 on a code past the table */
static int read_dist(br *r, const tabs *t, uint64_t *dist)
{
    int ds = hf_get(&t->hd, r);
    if (ds < 0) return -1;
    uint64_t d = 1;
    unsigned db;
    if (ds < 4) { db = 0; d += (unsigned)ds; }
    else { db = (unsigned)ds / 2 - 1; d += (uint64_t)(2 | (ds & 1)) << db; }
    if (db >= 4) {
        if (db > 4) d += (uint64_t)getb(r, db - 4) << 4;
        int lo = hf_get(&t->hl, r);
        if (lo < 0) return -1;
        d += (unsigned)lo;
    } else if (db) d += getb(r, db);
    *dist = d;
    return 0;
}
static int put_dist(bw *w, const tabs *t, uint64_t dist)
{
    uint64_t d = dist - 1;
    unsigned ds, db = 0;
    if (d < 4) ds = (unsigned)d;
    else { unsigned b = 0; while ((d >> (b + 2)) != 0) ++b; db = b; ds = 2 * (b + 1) + (unsigned)((d >> b) & 1); }
    if (ds >= DC5 || hf_put(w, &t->hd, ds)) return -1;
    if (!db) return 0;
    uint64_t low = d - ((uint64_t)(2 | (ds & 1)) << db);
    if (db >= 4) {
        if (db > 4) bw_putl(w, (uint32_t)(low >> 4), db - 4);
        return hf_put(w, &t->hl, (unsigned)(low & 15));
    }
    bw_put(w, (uint32_t)low, db);
    return 0;
}

/* ---- filters ------------------------------------------------------------------------------------------------------- */

typedef struct filt { uint64_t start, len; unsigned type, ch; } filt;

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

/* the window's bytes w of a filter into the file's o (inverse) or the file's into the window's (forward) */
static void run_filter(const filt *f, const uint8_t *src, uint8_t *dst, int forward)
{
    size_t n = (size_t)f->len;
    if (f->type == 0) {
        size_t k = 0;
        for (unsigned c = 0; c < f->ch; ++c) {
            uint8_t prev = 0;
            for (size_t i = c; i < n; i += f->ch) {
                if (forward) { dst[k++] = (uint8_t)(prev - src[i]); prev = src[i]; }
                else { prev = (uint8_t)(prev - src[k++]); dst[i] = prev; }
            }
        }
        return;
    }
    memcpy(dst, src, n);
    if (f->type == 1 || f->type == 2) {
        for (size_t i = 0; i + 4 < n;) {
            uint8_t b = src[i++];
            if (b != 0xe8 && !(f->type == 2 && b == 0xe9)) continue;
            uint32_t off = (uint32_t)((i + f->start) % FSIZE), a = rd32(src + i);
            if (!forward) {
                if (a & 0x80000000u) { if (((a + off) & 0x80000000u) == 0) wr32(dst + i, a + FSIZE); }
                else if ((a - FSIZE) & 0x80000000u) wr32(dst + i, a - off);
            } else {
                int64_t c = (int32_t)a;
                if (c >= -(int64_t)off && c < (int64_t)FSIZE - off) wr32(dst + i, (uint32_t)(c + off));
                else if (c >= (int64_t)FSIZE - off && c < (int64_t)FSIZE) wr32(dst + i, (uint32_t)(c - FSIZE));
            }
            i += 4;
        }
        return;
    }
    /* ARM: BL instructions' 24-bit word offsets */
    for (size_t i = 0; i + 3 < n; i += 4) {
        if (src[i + 3] != 0xeb) continue;
        uint32_t v = src[i] | (uint32_t)src[i + 1] << 8 | (uint32_t)src[i + 2] << 16, q = (uint32_t)((i + f->start) / 4);
        v = forward ? v + q : v - q;
        dst[i] = (uint8_t)v; dst[i + 1] = (uint8_t)(v >> 8); dst[i + 2] = (uint8_t)(v >> 16);
    }
}

static uint32_t filt_num(br *r)
{
    unsigned k = getb(r, 2) + 1;
    uint32_t v = 0;
    for (unsigned i = 0; i < k; ++i) v |= getb(r, 8) << (8 * i);
    return v;
}

/* ---- the predictor (layout 2) -------------------------------------------------------------------------------------- */

#define PHASH 24   /* (the 3 bytes themselves: a chain holds only places of equal prefixes) */
typedef struct pred { const uint8_t *w; size_t n, ins; uint32_t *head, *prev; } pred;
static inline uint32_t ph(const uint8_t *p) { return (uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2]; }
static int pred_init(pred *P, const uint8_t *w, size_t n)
{
    P->w = w; P->n = n; P->ins = 0;
    P->head = calloc(1u << PHASH, sizeof *P->head);
    P->prev = calloc(n ? n : 1, sizeof *P->prev);   /* (one file, not solid: every place keeps its link) */
    return P->head && P->prev ? 0 : -1;
}
static void pred_free(pred *P) { free(P->head); free(P->prev); }
/* every place before pos on the chain of its 3-byte prefix */
static void pred_to(pred *P, size_t pos)
{
    for (; P->ins < pos && P->ins + 3 <= P->n; ++P->ins) {
        uint32_t h = ph(P->w + P->ins);
        P->prev[P->ins] = P->head[h];
        P->head[h] = (uint32_t)P->ins + 1;
    }
}

/* the longest match at pos as its symbol counts it (2 or more: the bytes less the one, two or three far distances add),
 * nearest on ties: among R5_PSTEPS places of the chain of equal 3-byte prefixes, and, when that finds nothing longer
 * than 2, the nearest place within 256 bytes whose first 2 bytes are equal. Its distance in *dist; 0 if none */
static uint32_t pred_best(pred *P, size_t pos, uint64_t *dist)
{
    *dist = 0;
    if (pos + 2 > P->n) return 0;
    uint32_t best = 0;
    pred_to(P, pos);
    if (pos + 3 <= P->n) {
        uint32_t q1 = P->head[ph(P->w + pos)];
        for (unsigned steps = 0; q1 && steps < R5_PSTEPS; ++steps) {
            size_t q = q1 - 1, d = pos - q;
            if (q >= pos) break;
            unsigned a = adj(d);
            size_t lim = P->n - pos < MAXLEN + a ? P->n - pos : MAXLEN + a;
            uint32_t m = 0;
            while (m < lim && P->w[q + m] == P->w[pos + m]) ++m;
            if (m >= 2 + a && m - a > best) { best = m - a; *dist = d; }
            if (m == lim) break;   /* (no place farther can count more: its addition is no smaller) */
            uint32_t nx = P->prev[q];
            if (nx && nx - 1 >= q) break;
            q1 = nx;
        }
    }
    if (best <= 2) {
        for (size_t d = 1; d <= 256 && d <= pos; ++d)
            if (P->w[pos - d] == P->w[pos] && P->w[pos - d + 1] == P->w[pos + 1]) {
                if (best < 2 || d < *dist) { best = 2; *dist = d; }
                break;
            }
    }
    return best;
}

#define R5_NSTEPS 64   /* (part of layout R5LZ/2: never changed) */
/* the nearest place where a match counted as l is (its bytes at least l + the far distances' addition): within 256
 * bytes by looking, then along the chain within R5_NSTEPS places; 0 if none */
static uint64_t pred_near(pred *P, size_t pos, uint32_t l)
{
    if (l < 2 || pos + l > P->n) return 0;
    pred_to(P, pos);
    for (size_t d = 1; d <= 256 && d <= pos; ++d) {
        uint32_t m = 0;
        while (m < l && P->w[pos - d + m] == P->w[pos + m]) ++m;
        if (m == l) return d;
    }
    if (pos + 3 > P->n) return 0;
    uint32_t q1 = P->head[ph(P->w + pos)];
    for (unsigned steps = 0; q1 && steps < R5_NSTEPS; ++steps) {
        size_t q = q1 - 1, d = pos - q;
        if (q >= pos) break;
        if (d > 256) {
            uint32_t need = l + adj(d);
            if (pos + need <= P->n) {
                uint32_t m = 0;
                while (m < need && P->w[q + m] == P->w[pos + m]) ++m;
                if (m == need) return d;
            }
        }
        uint32_t nx = P->prev[q];
        if (nx && nx - 1 >= q) break;
        q1 = nx;
    }
    return 0;
}

/* ---- Rice runs ----------------------------------------------------------------------------------------------------- */

static inline unsigned rice_k(uint32_t mean8) { uint32_t m = mean8 >> 3; unsigned k = 0; while ((m >> k) > 1) ++k; return k; }
static void rice_put(bw *w, uint64_t run, uint32_t mean8)
{
    unsigned k = rice_k(mean8);
    uint64_t q = run >> k;
    if (q < RICE_ESC) {
        for (uint64_t z = 0; z < q; ++z) bw_put(w, 1, 1);
        bw_put(w, 0, 1);
        for (unsigned z = k; z-- > 0;) bw_put(w, (uint32_t)(run >> z) & 1, 1);
    } else {
        for (unsigned z = 0; z < RICE_ESC; ++z) bw_put(w, 1, 1);
        uint64_t v = run + 1;
        unsigned nb = 0;
        while ((v >> nb) > 1) ++nb;
        for (unsigned z = 0; z < nb; ++z) bw_put(w, 0, 1);
        for (unsigned z = nb + 1; z-- > 0;) bw_put(w, (uint32_t)(v >> z) & 1, 1);
    }
}
static int rice_get(br *r, uint64_t *run, uint32_t mean8)
{
    unsigned k = rice_k(mean8), q = 0;
    bw *keep = r->copy;
    r->copy = NULL;
    for (;;) { uint32_t b = getb(r, 1); if (r->over) return -1; if (!b) break; if (++q == RICE_ESC) break; }
    uint64_t v;
    if (q < RICE_ESC) { v = (uint64_t)q << k; for (unsigned z = k; z-- > 0;) v |= (uint64_t)getb(r, 1) << z; }
    else {
        unsigned z = 0;
        for (;;) { if (getb(r, 1)) break; if (++z > 62 || r->over) return -1; }
        v = 1;
        for (unsigned zz = 0; zz < z; ++zz) v = v << 1 | getb(r, 1);
        v -= 1;
    }
    r->copy = keep;
    *run = v;
    return r->over ? -1 : 0;
}
static inline uint32_t rice_next(uint32_t m, uint64_t run) { return m - (m >> 3) + (run > (1u << 24) ? (1u << 24) : (uint32_t)run); }

static size_t put_v(uint8_t *o, uint64_t v) { size_t k = 0; while (v >= 0x80) { o[k++] = (uint8_t)(v | 0x80); v >>= 7; } o[k++] = (uint8_t)v; return k; }
static int get_v(const uint8_t *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t r = 0;
    for (unsigned s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned c = p[(*i)++];
        r |= (uint64_t)(c & 0x7f) << s;
        if (!(c & 0x80)) { *v = r; return 0; }
    }
    return -1;
}

/* ---- decode -------------------------------------------------------------------------------------------------------- */

/* one walk of the stream: the window's bytes into win[0, unp), the filters into *fl; with kept non-NULL, the kept bits
 * (layout 2: predicted over win, which a first walk has filled) */
static int walk(const uint8_t *in, size_t n, uint8_t *win, size_t unp, filt **fl, size_t *nfl, bw *kept, int layout, char *err, size_t errlen)
{
    tabs *t = calloc(1, sizeof *t);
    pred P;
    memset(&P, 0, sizeof P);
    int rc = -1;
    if (!t || (kept && layout == 2 && pred_init(&P, win, unp))) { seterr(err, errlen, "rar5: out of memory"); goto done; }
    br R = { in, n, 0, (uint64_t)n * 8, NULL, 0 };
    uint64_t end = 0, old[4] = { 0, 0, 0, 0 }, run = 0;
    uint32_t mean = 8, lastlen = 0;
    int last = 0;
    size_t pos = 0, cap = 0;
    *nfl = 0;
    for (;;) {
        if (R.bit == end) {
            if (last) break;
            uint64_t b0 = R.bit;
            if (read_block(&R, t, &end, &last)) { seterr(err, errlen, "rar5: a block header or its tables do not read"); goto done; }
            if (kept) { rice_put(kept, run, mean); mean = rice_next(mean, run); run = 0; copy_bits(&R, b0, R.bit, kept); }
            continue;
        }
        if (R.bit > end) { seterr(err, errlen, "rar5: a symbol runs past its block's end"); goto done; }
        uint64_t b0 = R.bit;
        int s = hf_get(&t->hm, &R);
        if (s < 0) { seterr(err, errlen, "rar5: a code past the main table"); goto done; }
        if (s < 256) {
            if (pos >= unp) { seterr(err, errlen, "rar5: the stream makes more bytes than the file's size"); goto done; }
            win[pos++] = (uint8_t)s;
            run++;
            continue;
        }
        uint64_t len = 0, dist = 0, b1 = 0;
        int pr = kept && layout == 2 ? 0 : -1, pn = -1;   /* (layout 2: a bit before every non-literal symbol) */
        if (s == 256) {
            filt f;
            f.start = pos + (uint64_t)filt_num(&R);
            f.len = filt_num(&R);
            f.type = getb(&R, 3);
            f.ch = f.type == 0 ? getb(&R, 5) + 1 : 0;
            if (f.type > 3 || f.len == 0 || f.start + f.len > unp) { seterr(err, errlen, "rar5: a filter of type %u or out of the file", f.type); goto done; }
            if (*nfl && f.start < (*fl)[*nfl - 1].start + (*fl)[*nfl - 1].len) { seterr(err, errlen, "rar5: filters that overlap"); goto done; }
            if (*nfl == cap) {
                if (cap >= MAXFILT) { seterr(err, errlen, "rar5: too many filters"); goto done; }
                size_t c = cap ? cap * 2 : 64;
                filt *q = realloc(*fl, c * sizeof *q);
                if (!q) { seterr(err, errlen, "rar5: out of memory"); goto done; }
                *fl = q; cap = c;
            }
            (*fl)[(*nfl)++] = f;
        } else if (s == 257) {
            len = lastlen; dist = old[0];
        } else if (s < 262) {
            unsigned k = (unsigned)s - 258;
            dist = old[k];
            for (; k > 0; --k) old[k] = old[k - 1];
            old[0] = dist;
            int ls = hf_get(&t->hr, &R);
            if (ls < 0) { seterr(err, errlen, "rar5: a code past the length table"); goto done; }
            len = slot_len(&R, (unsigned)ls);
            lastlen = (uint32_t)len;
        } else {
            len = slot_len(&R, (unsigned)s - 262);
            b1 = R.bit;
            if (read_dist(&R, t, &dist)) { seterr(err, errlen, "rar5: a code past a distance table"); goto done; }
            len += adj(dist);
            old[3] = old[2]; old[2] = old[1]; old[1] = old[0]; old[0] = dist;
            lastlen = (uint32_t)len;
            if (kept && layout == 2) {
                uint64_t bd;
                uint32_t bl = pred_best(&P, pos, &bd);
                pr = bl >= 2 && bl == len - adj(dist) && bd == dist;
                if (!pr) pn = pred_near(&P, pos, (uint32_t)(len - adj(dist))) == dist;
            }
        }
        if (R.over || R.bit > end) { seterr(err, errlen, "rar5: a symbol runs past its block's end"); goto done; }
        if (len) {
            if (!dist || dist > pos) { seterr(err, errlen, "rar5: a match before the file's start"); goto done; }
            if (len > unp - pos) { seterr(err, errlen, "rar5: the stream makes more bytes than the file's size"); goto done; }
            for (uint64_t k = 0; k < len; ++k, ++pos) win[pos] = win[pos - dist];
        }
        if (kept) {
            rice_put(kept, run, mean); mean = rice_next(mean, run); run = 0;
            if (pr >= 0) bw_put(kept, (uint32_t)pr, 1);
            if (pn < 0) { if (pr != 1) copy_bits(&R, b0, R.bit, kept); }
            else {   /* the symbol and length bits, the bit, the distance's bits unless the bit says nearest */
                copy_bits(&R, b0, b1, kept);
                bw_put(kept, (uint32_t)pn, 1);
                if (!pn) copy_bits(&R, b1, R.bit, kept);
            }
        }
    }
    if (pos != unp) { seterr(err, errlen, "rar5: the stream makes %zu bytes, not the file's %zu", pos, unp); goto done; }
    if (kept) { rice_put(kept, run, mean); copy_bits(&R, R.bit, (uint64_t)n * 8, kept); }
    rc = 0;
done:
    free(t);
    pred_free(&P);
    return rc;
}

int r5lz_decode(const uint8_t *in, size_t n, uint8_t *out, size_t unp, int layout, uint8_t **rec, size_t *recn, char *err, size_t errlen)
{
    uint8_t *win = malloc(unp ? unp : 1), *chk = NULL;
    filt *fl = NULL;
    size_t nfl = 0;
    bw kept;
    memset(&kept, 0, sizeof kept);
    int rc = -1;
    if (!win) { seterr(err, errlen, "rar5: out of memory"); return -1; }
    if (walk(in, n, win, unp, &fl, &nfl, NULL, layout, err, errlen)) goto done;
    memcpy(out, win, unp);
    for (size_t i = 0; i < nfl; ++i) run_filter(&fl[i], win + fl[i].start, out + fl[i].start, 0);
    if (rec) {
        if (layout != 1 && layout != 2) { seterr(err, errlen, "rar5: no layout %d", layout); goto done; }
        /* the rebuild's window: the file's bytes, each filter's region turned back (it must give the window again) */
        size_t mx = 0;
        for (size_t i = 0; i < nfl; ++i) if (fl[i].len > mx) mx = (size_t)fl[i].len;
        chk = malloc(mx ? mx : 1);
        if (!chk) { seterr(err, errlen, "rar5: out of memory"); goto done; }
        for (size_t i = 0; i < nfl; ++i) {
            run_filter(&fl[i], out + fl[i].start, chk, 1);
            if (memcmp(chk, win + fl[i].start, (size_t)fl[i].len)) { seterr(err, errlen, "rar5: a filter's bytes do not turn back into the window"); goto done; }
        }
        filt *f2 = NULL;
        size_t n2 = 0;
        if (walk(in, n, win, unp, &f2, &n2, &kept, layout, err, errlen)) { free(f2); goto done; }
        free(f2);
        uint64_t kb = bw_bits(&kept);
        bw_pad(&kept);
        if (kept.fail) { seterr(err, errlen, "rar5: out of memory"); goto done; }
        uint8_t *o = malloc(kept.n + 64 + nfl * 24);
        if (!o) { seterr(err, errlen, "rar5: out of memory"); goto done; }
        size_t k = 0;
        o[k++] = 'R'; o[k++] = '5'; o[k++] = (uint8_t)layout;
        k += put_v(o + k, n); k += put_v(o + k, unp); k += put_v(o + k, nfl);
        uint64_t prev = 0;
        for (size_t i = 0; i < nfl; ++i) {
            k += put_v(o + k, fl[i].start - prev); prev = fl[i].start;
            k += put_v(o + k, fl[i].len); o[k++] = (uint8_t)fl[i].type;
            if (fl[i].type == 0) o[k++] = (uint8_t)fl[i].ch;
        }
        k += put_v(o + k, kb);
        if (kept.n) memcpy(o + k, kept.p, kept.n);
        *rec = o;
        *recn = k + kept.n;
    }
    rc = 0;
done:
    free(win); free(chk); free(fl); free(kept.p);
    return rc;
}

/* ---- build --------------------------------------------------------------------------------------------------------- */

int r5lz_build(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen)
{
    size_t i = 3;
    uint64_t pn, unp, nfl, kb;
    if (rn < 3 || rec[0] != 'R' || rec[1] != '5' || (rec[2] != 1 && rec[2] != 2) || get_v(rec, rn, &i, &pn) || get_v(rec, rn, &i, &unp) ||
        get_v(rec, rn, &i, &nfl) || pn != n || unp != cn || nfl > MAXFILT) { seterr(err, errlen, "rar5: not an R5LZ record of this stream"); return -1; }
    int layout = rec[2];
    uint8_t *win = malloc(cn ? cn : 1);
    tabs *t = calloc(1, sizeof *t);
    pred P;
    memset(&P, 0, sizeof P);
    bw o;
    memset(&o, 0, sizeof o);
    int rc = -1;
    if (!win || !t || (layout == 2 && pred_init(&P, win, cn))) { seterr(err, errlen, "rar5: out of memory"); goto done; }
    memcpy(win, content, cn);
    uint64_t at = 0, fend = 0;   /* the last filter's start, and its end */
    for (uint64_t f = 0; f < nfl; ++f) {
        uint64_t d, len;
        filt F;
        if (get_v(rec, rn, &i, &d) || get_v(rec, rn, &i, &len) || i >= rn) goto bad;
        F.start = at + d; F.len = len; F.type = rec[i++]; F.ch = 0;
        if (F.type == 0) { if (i >= rn) goto bad; F.ch = rec[i++]; if (!F.ch || F.ch > 32) goto bad; }
        if (F.type > 3 || !len || F.start < fend || F.start > cn || len > cn - F.start) goto bad;
        run_filter(&F, content + F.start, win + F.start, 1);
        at = F.start; fend = F.start + len;
    }
    if (get_v(rec, rn, &i, &kb) || (kb + 7) / 8 != rn - i) goto bad;
    br K = { rec + i, rn - i, 0, kb, &o, 0 };
    uint64_t end = 0, pos = 0, run;
    uint32_t mean = 8, lastlen = 0;
    int last = 0;
    for (;;) {
        if (rice_get(&K, &run, mean)) goto bad;
        mean = rice_next(mean, run);
        for (uint64_t k = 0; k < run; ++k, ++pos) {
            if (pos >= cn || hf_put(&o, &t->hm, win[pos])) goto bad;
        }
        uint64_t ob = bw_bits(&o);
        if (ob > end) goto bad;
        if (ob == end) {
            if (last) break;
            /* the block header (and its tables) as kept: read again for the block's end and tables */
            uint64_t k0 = K.bit;
            unsigned pad = (unsigned)((8 - (ob & 7)) & 7);
            skip(&K, pad);
            unsigned fl = getb(&K, 8);
            (void)getb(&K, 8);
            unsigned nb = ((fl >> 3) & 3) + 1;
            if (nb == 4) goto bad;
            uint32_t sz = 0;
            for (unsigned q = 0; q < nb; ++q) sz |= getb(&K, 8) << (8 * q);
            if (!sz) goto bad;
            end = bw_bits(&o) + (uint64_t)(sz - 1) * 8 + (fl & 7) + 1;
            last = (fl >> 6) & 1;
            if (fl & 0x80) { if (read_tables(&K, t)) goto bad; }
            else if (!t->have) goto bad;
            if (K.over || K.bit == k0) goto bad;
            continue;
        }
        if (!t->have) goto bad;
        if (layout == 2) {
            K.copy = NULL;
            uint32_t f = getb(&K, 1);
            K.copy = &o;
            if (f) {   /* the predicted match: its symbol, length bits, distance slot and bits made again */
                uint64_t bd;
                uint32_t bl = pred_best(&P, (size_t)pos, &bd);
                if (!bl) goto bad;
                unsigned s, lb;
                uint32_t ex;
                len_slot(bl, &s, &ex, &lb);
                if (262 + s >= NC5 || hf_put(&o, &t->hm, 262 + s)) goto bad;
                bw_put(&o, ex, lb);
                if (put_dist(&o, t, bd)) goto bad;
                lastlen = bl + adj(bd);
                pos += lastlen;
                continue;
            }
        }
        int s = hf_get(&t->hm, &K);
        if (s < 256) goto bad;
        if (s == 256) {
            (void)filt_num(&K); (void)filt_num(&K);
            if (getb(&K, 3) == 0) (void)getb(&K, 5);
        } else if (s == 257) {
            pos += lastlen;
        } else if (s < 262) {
            int ls = hf_get(&t->hr, &K);
            if (ls < 0) goto bad;
            lastlen = slot_len(&K, (unsigned)ls);
            pos += lastlen;
        } else {
            uint64_t len = slot_len(&K, (unsigned)s - 262), dist;
            if (layout == 2) {
                K.copy = NULL;
                uint32_t f2 = getb(&K, 1);
                K.copy = &o;
                if (f2) {   /* the distance: the nearest place a match of this length is */
                    if (!(dist = pred_near(&P, (size_t)pos, (uint32_t)len)) || put_dist(&o, t, dist)) goto bad;
                    lastlen = (uint32_t)(len + adj(dist));
                    pos += lastlen;
                    if (pos > cn) goto bad;
                    continue;
                }
            }
            if (read_dist(&K, t, &dist)) goto bad;
            lastlen = (uint32_t)(len + adj(dist));
            pos += lastlen;
        }
        if (K.over || pos > cn) goto bad;
    }
    if (pos != cn) goto bad;
    while (K.bit < K.end) { uint64_t l = K.end - K.bit; skip(&K, l > 16 ? 16 : (unsigned)l); }
    if (K.over) goto bad;
    bw_pad(&o);
    if (o.fail) { seterr(err, errlen, "rar5: out of memory"); goto done; }
    if (o.n != n) { seterr(err, errlen, "rar5: the stream is made in %zu bytes, not %zu", o.n, n); goto done; }
    memcpy(out, o.p, n);
    rc = 0;
    goto done;
bad:
    seterr(err, errlen, "rar5: the record does not read");
done:
    free(win); free(t); free(o.p);
    pred_free(&P);
    return rc;
}
