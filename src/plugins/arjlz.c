/* arjlz.c - ARJ's compression methods 1 to 3 (arjlz.h). Our own code, written from the public description of the scheme
 * (Haruhiko Okumura's ar002, 1990, put in the public domain, whose block and table coding ARJ uses with a 26,624-byte
 * window and 17 position symbols) and checked against real ARJ archives (every file's CRC-32). No code of ARJ or of
 * UNARJ is used or adapted.
 */
#include "arjlz.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DICSIZ 26624u
#define THRESHOLD 3
#define MAXMATCH 256
#define NC (255 + MAXMATCH + 2 - THRESHOLD)   /* 510 */
#define NP 17
#define NT 19
#define CBIT 9
#define PBIT 5
#define TBIT 5
#define RICE_ESC 24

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
static inline void bw_put(bw *w, uint32_t v, unsigned n)
{
    if (!n) return;
    w->acc = (w->acc << n) | (v & ((1u << n) - 1));
    w->na += n;
    if (w->na >= 40) bw_spill(w);
}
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
static inline uint32_t getb(br *r, unsigned n) { if (!n) return 0; uint32_t v = peek16(r) >> (16 - n); skip(r, n); return v; }

/* ---- Huffman (canonical, as ar002's make_table assigns) ------------------------------------------------------------ */

typedef struct hf {
    uint32_t lim[18];
    uint16_t pos[18], sym[NC], code[NC];
    uint8_t len[NC];
    int n, single;
} hf;

/* -1: the lengths do not make a complete code */
static int hf_make(hf *h, const uint8_t *lens, int n)
{
    unsigned cnt[17] = { 0 }, tmp[17];
    h->n = n; h->single = -1;
    for (int i = 0; i < n; ++i) { h->len[i] = lens[i]; if (lens[i] > 16) return -1; cnt[lens[i]]++; }
    cnt[0] = 0;
    uint32_t c = 0;
    h->lim[0] = 0; h->pos[0] = 0;
    for (unsigned l = 1; l <= 16; ++l) {
        h->pos[l] = (uint16_t)(h->pos[l - 1] + cnt[l - 1]);
        tmp[l] = h->pos[l];
        c += cnt[l] << (16 - l);
        h->lim[l] = c;
    }
    if (c != 0x10000) return -1;
    for (int i = 0; i < n; ++i) if (lens[i]) h->sym[tmp[lens[i]]++] = (uint16_t)i;
    uint32_t next[17], k = 0;
    for (unsigned l = 1; l <= 16; ++l) { next[l] = k; k = (k + cnt[l]) << 1; }
    for (int i = 0; i < n; ++i) h->code[i] = lens[i] ? (uint16_t)next[lens[i]]++ : 0;
    return 0;
}
static void hf_single(hf *h, int n, int s) { memset(h->len, 0, sizeof h->len); h->n = n; h->single = s; }
static inline int hf_get(const hf *h, br *r)
{
    if (h->single >= 0) return h->single;
    uint32_t bf = peek16(r);
    unsigned l = 1;
    while (l < 16 && bf >= h->lim[l]) ++l;
    uint32_t idx = h->pos[l] + ((bf - h->lim[l - 1]) >> (16 - l));
    if (idx >= (uint32_t)h->n) return -1;
    skip(r, l);
    return h->sym[idx];
}

/* ---- tables -------------------------------------------------------------------------------------------------------- */

static int read_pt(br *r, hf *h, int nn, unsigned nbit, int special)
{
    uint8_t len[NT];
    int n = (int)getb(r, nbit);
    if (n == 0) { int c = (int)getb(r, nbit); if (c >= nn) return -1; hf_single(h, nn, c); return 0; }
    if (n > nn) return -1;
    int i = 0;
    while (i < n) {
        int c = (int)(peek16(r) >> 13);
        if (c == 7) { uint32_t mask = 1u << 12, bf = peek16(r); while (mask & bf) { mask >>= 1; c++; } if (c > 16) return -1; }
        skip(r, c < 7 ? 3 : (unsigned)(c - 3));
        len[i++] = (uint8_t)c;
        if (i == special) { int z = (int)getb(r, 2); while (--z >= 0 && i < nn) len[i++] = 0; }
    }
    while (i < nn) len[i++] = 0;
    return hf_make(h, len, nn);
}

static int read_c(br *r, hf *hc, const hf *ht)
{
    uint8_t len[NC];
    int n = (int)getb(r, CBIT);
    if (n == 0) { int c = (int)getb(r, CBIT); if (c >= NC) return -1; hf_single(hc, NC, c); return 0; }
    if (n > NC) return -1;
    int i = 0;
    while (i < n) {
        int c = hf_get(ht, r);
        if (c < 0) return -1;
        if (c <= 2) {
            int z = c == 0 ? 1 : c == 1 ? (int)getb(r, 4) + 3 : (int)getb(r, CBIT) + 20;
            while (--z >= 0 && i < NC) len[i++] = 0;
        } else len[i++] = (uint8_t)(c - 2);
    }
    while (i < NC) len[i++] = 0;
    return hf_make(hc, len, NC);
}

/* ---- the walk: decode (recording), or build ------------------------------------------------------------------------ */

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

typedef struct tabs { hf ht, hc, hp; } tabs;

static int block_head(br *r, tabs *t, uint32_t *blocksize)
{
    *blocksize = getb(r, 16);
    if (read_pt(r, &t->ht, NT, TBIT, 3) || read_c(r, &t->hc, &t->ht) || read_pt(r, &t->hp, NP, PBIT, -1)) return -1;
    return r->over ? -1 : 0;
}

/* a match's position code and bits (copied as they are); its distance less one in *d */
static int pos_bits(br *r, const hf *hp, uint32_t *d)
{
    int j = hf_get(hp, r);
    if (j < 0) return -1;
    if (j != 0) { j--; *d = (1u << j) + getb(r, (unsigned)j); }
    else *d = 0;
    return 0;
}

/* ---- the parse predictor (layout 2): the longest match at a place, nearest on ties ------------------------------------ */

#define ASTEPS 64
#define AHASH 16
typedef struct apred { const uint8_t *w; size_t n, ins; uint32_t head[1u << AHASH], prev[32768]; } apred;
static inline uint32_t ah(const uint8_t *p) { return ((uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2]) * 2654435761u >> (32 - AHASH); }
/* the longest match at pos (3 to MAXMATCH bytes, at most DICSIZ back, within ASTEPS places of the chain of 3-byte
 * prefixes, nearest on ties); 0 if none, its distance in *dist */
static uint32_t ap_best(apred *P, size_t pos, uint32_t *dist)
{
    *dist = 0;
    if (pos + 3 > P->n) return 0;
    for (; P->ins < pos && P->ins + 3 <= P->n; ++P->ins) {
        uint32_t h = ah(P->w + P->ins);
        P->prev[P->ins & 32767] = P->head[h];
        P->head[h] = (uint32_t)P->ins + 1;
    }
    size_t lim = P->n - pos < MAXMATCH ? P->n - pos : MAXMATCH;
    uint32_t q1 = P->head[ah(P->w + pos)], best = 0;
    for (unsigned steps = 0; q1 && steps < ASTEPS; ++steps) {
        size_t q = q1 - 1;
        if (q >= pos || pos - q > DICSIZ) break;
        if (P->w[q + best] == P->w[pos + best] || best == 0) {
            uint32_t m = 0;
            while (m < lim && P->w[q + m] == P->w[pos + m]) ++m;
            if (m >= THRESHOLD && m > best) { best = m; *dist = (uint32_t)(pos - q); if (m == lim) break; }
        }
        uint32_t nx = P->prev[q & 32767];
        if (nx && nx - 1 >= q) break;
        q1 = nx;
    }
    return best;
}

/* a match's position code and bits for distance less one d */
static int put_pos(bw *o, const hf *hp, uint32_t d)
{
    unsigned j = 0;
    while (j < 16 && (d >> j) > 1) ++j;   /* d in [2^j, 2^(j+1)): symbol j + 1, j bits */
    unsigned sym = d ? j + 1 : 0;
    if (sym >= NP) return -1;
    if (hp->single >= 0) { if ((unsigned)hp->single != sym) return -1; }
    else { if (!hp->len[sym]) return -1; bw_put(o, hp->code[sym], hp->len[sym]); }
    if (sym > 1) bw_put(o, d - (1u << j), j);
    return 0;
}

static int decode_l(const uint8_t *in, size_t n, uint8_t *out, size_t osize, uint8_t **rec, size_t *recn, int layout, char *err, size_t errlen);

int arjlz_decode(const uint8_t *in, size_t n, uint8_t *out, size_t osize, uint8_t **rec, size_t *recn, char *err, size_t errlen)
{
    return decode_l(in, n, out, osize, rec, recn, 1, err, errlen);
}

int arjlz_decode2(const uint8_t *in, size_t n, uint8_t *out, size_t osize, uint8_t **rec, size_t *recn, char *err, size_t errlen)
{
    /* the prediction looks past each match, so the bytes are decoded first, then again with the record made */
    if (decode_l(in, n, out, osize, NULL, NULL, 1, err, errlen)) return -1;
    return rec ? decode_l(in, n, out, osize, rec, recn, 2, err, errlen) : 0;
}

static int decode_l(const uint8_t *in, size_t n, uint8_t *out, size_t osize, uint8_t **rec, size_t *recn, int layout, char *err, size_t errlen)
{
    tabs *t = malloc(sizeof *t);
    uint8_t *win = calloc(DICSIZ, 1);
    apred *P = layout == 2 ? calloc(1, sizeof *P) : NULL;
    bw kept;
    memset(&kept, 0, sizeof kept);
    int rc = -1;
    if (!t || !win || (layout == 2 && !P)) { seterr(err, errlen, "arjlz: out of memory"); goto done; }
    if (P) { P->w = out; P->n = osize; }
    br R = { in, n, 0, (uint64_t)n * 8, rec ? &kept : NULL, 0 };
    uint32_t blocksize = 0, mean = 8, r = 0;
    uint64_t count = 0, run = 0, syms = 0;
    while (count < osize) {
        if (blocksize == 0) {
            if (rec) { rice_put(&kept, run, mean); mean = rice_next(mean, run); run = 0; }
            if (block_head(&R, t, &blocksize)) { seterr(err, errlen, "arjlz: a block's tables do not read"); goto done; }
            if (!blocksize) { seterr(err, errlen, "arjlz: a block of no symbols"); goto done; }
        }
        blocksize--;
        syms++;
        /* a literal's code is not kept: decode it with the copy off */
        R.copy = NULL;
        int c = hf_get(&t->hc, &R);
        if (c < 0) { seterr(err, errlen, "arjlz: a code past the table"); goto done; }
        if (c <= 255) {
            out[count++] = (uint8_t)c;
            win[r] = (uint8_t)c;
            if (++r >= DICSIZ) r = 0;
            run++;
            R.copy = rec ? &kept : NULL;
            continue;
        }
        uint32_t len = (uint32_t)c - (256 - THRESHOLD), d;
        uint64_t b0 = R.bit;
        if (pos_bits(&R, &t->hp, &d)) { seterr(err, errlen, "arjlz: a position code past the table"); goto done; }
        if (d >= DICSIZ) { seterr(err, errlen, "arjlz: a position past the window"); goto done; }
        if (rec) {
            /* after the run: (layout 2) a bit, 1 for the predicted match (nothing more kept); then the symbol's own bits
             * and the position's (both read uncopied) */
            rice_put(&kept, run, mean); mean = rice_next(mean, run); run = 0;
            int pred = 0;
            if (P) {
                uint32_t bd, bl = ap_best(P, (size_t)count, &bd);
                pred = bl == len && bd == d + 1;
                bw_put(&kept, (uint32_t)pred, 1);
            }
            if (!pred) {
                unsigned l = t->hc.single >= 0 ? 0 : t->hc.len[c];
                bw_put(&kept, t->hc.code[c], l);
                br T = R;
                T.bit = b0; T.copy = &kept;
                while (T.bit < R.bit) { uint64_t k = R.bit - T.bit; skip(&T, k > 16 ? 16 : (unsigned)k); }
            }
            R.copy = &kept;
        }
        uint32_t i = r >= d + 1 ? r - d - 1 : r + DICSIZ - d - 1;
        for (uint32_t k = 0; k < len; ++k) {
            uint8_t b = win[i];
            if (count < osize) out[count] = b;
            count++;
            win[r] = b;
            if (++r >= DICSIZ) r = 0;
            if (++i >= DICSIZ) i = 0;
        }
    }
    R.copy = rec ? &kept : NULL;
    if (R.bit > (uint64_t)n * 8) { seterr(err, errlen, "arjlz: the stream ends before its bytes are decoded"); goto done; }
    if (rec) {
        rice_put(&kept, run, mean);
        /* the tail: the bits after the last symbol */
        while (R.bit < (uint64_t)n * 8) { uint64_t left = (uint64_t)n * 8 - R.bit; skip(&R, left > 16 ? 16 : (unsigned)left); }
        uint64_t kb = bw_bits(&kept);
        bw_pad(&kept);
        if (kept.fail) { seterr(err, errlen, "arjlz: out of memory"); goto done; }
        uint8_t *o = malloc(kept.n + 40);
        if (!o) { seterr(err, errlen, "arjlz: out of memory"); goto done; }
        size_t k = 0;
        o[k++] = 'A'; o[k++] = 'J'; o[k++] = (uint8_t)layout;
#define V(x) do { uint64_t v_ = (uint64_t)(x); while (v_ >= 0x80) { o[k++] = (uint8_t)(v_ | 0x80); v_ >>= 7; } o[k++] = (uint8_t)v_; } while (0)
        V(n); V(syms); V(kb);
#undef V
        if (kept.n) memcpy(o + k, kept.p, kept.n);
        k += kept.n;
        *rec = o;
        *recn = k;
    }
    rc = 0;
done:
    free(t); free(win); free(P); free(kept.p);
    return rc;
}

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

int arjlz_build(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen)
{
    size_t i = 3;
    uint64_t pn, syms, kb;
    if (rn < 3 || rec[0] != 'A' || rec[1] != 'J' || (rec[2] != 1 && rec[2] != 2) || get_v(rec, rn, &i, &pn) || get_v(rec, rn, &i, &syms) || get_v(rec, rn, &i, &kb) ||
        pn != n || (kb + 7) / 8 != rn - i) { seterr(err, errlen, "arjlz: not an ARJLZ/1 or /2 record of this stream"); return -1; }
    int layout = rec[2];
    tabs *t = malloc(sizeof *t);
    apred *P = layout == 2 ? calloc(1, sizeof *P) : NULL;
    bw o;
    memset(&o, 0, sizeof o);
    int rc = -1;
    if (!t || (layout == 2 && !P)) { free(t); seterr(err, errlen, "arjlz: out of memory"); return -1; }
    if (P) { P->w = content; P->n = cn; }
    br K = { rec + i, rn - i, 0, kb, &o, 0 };
    uint32_t blocksize = 0, mean = 8;
    uint64_t pos = 0, run, left = syms;
    for (;;) {
        if (rice_get(&K, &run, mean)) goto bad;
        mean = rice_next(mean, run);
        for (uint64_t k = 0; k < run; ++k, ++pos) {
            if (!blocksize || !left || pos >= cn) goto bad;
            blocksize--; left--;
            uint8_t c = content[pos];
            if (t->hc.single >= 0) { if (t->hc.single != c) goto bad; }
            else { if (!t->hc.len[c]) goto bad; bw_put(&o, t->hc.code[c], t->hc.len[c]); }
        }
        if (pos >= cn) break;   /* the end: the tail follows */
        if (!blocksize) { if (block_head(&K, t, &blocksize)) goto bad; continue; }
        if (!left) goto bad;
        blocksize--; left--;
        if (P) {
            K.copy = NULL;
            uint32_t f = getb(&K, 1);
            K.copy = &o;
            if (f) {   /* the predicted match: its symbol, position code and bits made again */
                uint32_t bd, bl = ap_best(P, (size_t)pos, &bd);
                if (!bl) goto bad;
                unsigned c = bl + (256 - THRESHOLD);
                if (t->hc.single >= 0) { if ((unsigned)t->hc.single != c) goto bad; }
                else { if (!t->hc.len[c]) goto bad; bw_put(&o, t->hc.code[c], t->hc.len[c]); }
                if (put_pos(&o, &t->hp, bd - 1)) goto bad;
                pos += bl;
                continue;
            }
        }
        int c = hf_get(&t->hc, &K);
        if (c < 256) goto bad;
        uint32_t d;
        if (pos_bits(&K, &t->hp, &d)) goto bad;
        pos += (uint32_t)c - (256 - THRESHOLD);
    }
    while (K.bit < K.end) { uint64_t l = K.end - K.bit; skip(&K, l > 16 ? 16 : (unsigned)l); }
    if (K.over) goto bad;
    bw_pad(&o);
    if (o.fail) { seterr(err, errlen, "arjlz: out of memory"); goto done; }
    if (o.n != n) { seterr(err, errlen, "arjlz: the stream is made in %zu bytes, not %zu", o.n, n); goto done; }
    memcpy(out, o.p, n);
    rc = 0;
    goto done;
bad:
    seterr(err, errlen, "arjlz: the record does not read");
done:
    free(t); free(P); free(o.p);
    return rc;
}
