/* rar20.c - RAR 2.0 compression (rar20.h): files with UNP_VER 20 and 26 (WinRAR 2.0 to 2.6). A decoder of our own and the
 * exact rebuild of a file's stream from a record of the encoder's decisions. Written from the public descriptions of the
 * format (the LZ symbol layout it shares with RAR 2.9's first 48 distance slots, its table coding, its multimedia "audio"
 * blocks with their per-channel adaptive predictor) and checked against real files (every file's CRC-32). No code of
 * RARLAB's unrar is used or adapted.
 *
 * THE FORMAT. A packed stream is blocks, each starting with its tables: two bits (0x8000: an audio block; 0x4000: the old
 * table is kept, else it starts from zeros), for an audio block two bits of channels less one; then 19 code lengths of 4
 * bits (the table of the table), then the tables as symbols of it: 0-15 a length (plus the old one, modulo 16), 16 the
 * last length again 3-6 times (2 bits), 17 zeros 3-10 times (3 bits), 18 zeros 11-138 times (7 bits). An LZ block's tables
 * are a main table of 298 symbols, 48 distances and 28 lengths; an audio block's one table of 257 symbols per channel.
 * LZ symbols: 0-255 a literal; 256 the last match again; 257-260 the 1st-4th last distance with a length symbol (one more
 * byte past distance 0x100, 0x2000, 0x40000); 261-268 two bytes at a short distance; 269 new tables; 270-297 a match: a
 * length then a distance symbol (one more byte past 0x2000 and 0x40000). Audio: per channel in turn, a symbol 0-255 is the
 * difference from the channel's prediction, 256 new tables. A file's stream ends when its bytes are decoded; a solid
 * file goes on with the tables, window, old distances and audio state of the file before.
 *
 * THE RECORD (layout R20/1): "R2", 1; the state the file starts from (varints, signed ones zigzag: tables pending, audio,
 * channels, the current channel, the channel delta, the old distances' pointer, the last distance and length, the four
 * old distances, per channel k1-k5, d1-d4, the last delta, the 11 differences, the byte count and the last byte); the old
 * table (1,028 lengths, two to a byte, the low nibble first); varints: the stream's packed size, the kept bits' count;
 * then the KEPT bits: every bit of the stream but the literals' and audio bytes' codes (tables, match symbols and their
 * bits, the bits after the last), with before each other event (and before the end) the number of literals or audio
 * bytes since the one before as an adaptive Rice code (as rar3.h's R3LZ/2). Literal codes are made again from the
 * content with the tables in force; an audio byte's code from the difference the channel's predictor gives for it.
 */
#include "rar20.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NC20 298
#define DC20 48
#define RC20 28
#define BC20 19
#define MC20 257
#define T20 (MC20 * 4)
#define RICE_ESC 24

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static const uint8_t LBITS[28] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5 };
static const uint16_t LBASE[28] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224 };
static const uint32_t DBASE[DC20] = {
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192,
    12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680, 393216, 458752, 524288, 589824, 655360,
    720896, 786432, 851968, 917504, 983040 };
static const uint8_t DBITS[DC20] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16 };
static const uint8_t SBITS[8] = { 2, 2, 3, 4, 5, 6, 6, 6 };
static const uint16_t SBASE[8] = { 0, 4, 8, 16, 32, 64, 128, 192 };

/* ---- bits ---------------------------------------------------------------------------------------------------------- */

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
static inline void bw_put(bw *w, uint32_t v, unsigned n) { if (!n) return; w->acc = (w->acc << n) | (v & ((1u << n) - 1)); w->na += n; if (w->na >= 40) bw_spill(w); }
static uint64_t bw_bits(const bw *w) { return (uint64_t)w->n * 8 + w->na; }
static void bw_pad(bw *w) { bw_spill(w); if (w->na) bw_put(w, 0, 8 - w->na); bw_spill(w); }

typedef struct br20 { const uint8_t *p; size_t n; uint64_t bit, end; bw *copy; int over; } br20;
static inline uint32_t peek16(const br20 *b)
{
    size_t at = (size_t)(b->bit >> 3);
    uint32_t v = 0;
    for (int i = 0; i < 3; ++i) v = v << 8 | (at + (size_t)i < b->n ? b->p[at + (size_t)i] : 0);
    return (v >> (8 - (b->bit & 7))) & 0xffff;
}
static inline void skipb(br20 *b, unsigned n)
{
    if (!n) return;
    if (b->copy) bw_put(b->copy, peek16(b) >> (16 - n), n);
    b->bit += n;
    if (b->bit > b->end) b->over = 1;
}
static inline uint32_t getb(br20 *b, unsigned n) { uint32_t v = peek16(b) >> (16 - n); skipb(b, n); return v; }

/* ---- Huffman (RAR's decoder semantics; canonical codes for the rebuild) -------------------------------------------- */

typedef struct h20 { uint32_t lim[16]; uint16_t pos[16], sym[MC20 + NC20], code[MC20 + NC20]; uint8_t len[MC20 + NC20]; uint16_t n; } h20;

static void h_make(h20 *h, const uint8_t *lens, unsigned n)
{
    unsigned cnt[16] = { 0 }, tmp[16], next[16];
    h->n = (uint16_t)n;
    memset(h->sym, 0, sizeof h->sym);
    for (unsigned i = 0; i < n; ++i) { h->len[i] = lens[i] & 15; cnt[h->len[i]]++; }
    cnt[0] = 0;
    uint32_t up = 0;
    h->lim[0] = 0; h->pos[0] = 0; tmp[0] = 0;
    for (unsigned i = 1; i < 16; ++i) {
        up += cnt[i];
        h->lim[i] = up << (16 - i);
        up *= 2;
        h->pos[i] = (uint16_t)(h->pos[i - 1] + cnt[i - 1]);
        tmp[i] = h->pos[i];
    }
    for (unsigned i = 0; i < n; ++i) if (h->len[i]) h->sym[tmp[h->len[i]]++] = (uint16_t)i;
    uint32_t c = 0;
    for (unsigned l = 1; l < 16; ++l) { next[l] = c; c = (c + cnt[l]) << 1; }
    for (unsigned i = 0; i < n; ++i) h->code[i] = h->len[i] ? (uint16_t)next[h->len[i]]++ : 0;
}

static inline unsigned h_get(const h20 *h, br20 *b)
{
    uint32_t bf = peek16(b) & 0xfffe;
    unsigned l = 1;
    while (l < 15 && bf >= h->lim[l]) ++l;
    skipb(b, l);
    uint32_t idx = h->pos[l] + ((bf - h->lim[l - 1]) >> (16 - l));
    return h->sym[idx < h->n ? idx : 0];
}

/* ---- the decoder's state ------------------------------------------------------------------------------------------- */

typedef struct audv { int k1, k2, k3, k4, k5, d1, d2, d3, d4, lastdelta; unsigned dif[11], bytecount; int lastchar; } audv;

struct r20 {
    uint8_t *win;
    size_t wmask;
    uint64_t pos;
    uint8_t old[T20];
    h20 hm, hd, hr, hb, ha[4];
    int audio, channels, curch, started;
    audv av[4];
    int channeldelta;
    uint32_t olddist[4], lastdist, lastlen;
    unsigned oldptr;
};

r20 *r20_new(void)
{
    r20 *d = calloc(1, sizeof *d);
    if (!d) return NULL;
    d->win = calloc(1u << 22, 1);
    d->wmask = (1u << 22) - 1;
    if (!d->win) { free(d); return NULL; }
    return d;
}

void r20_free(r20 *d) { if (d) { free(d->win); free(d); } }

static void make_from_old(r20 *d)
{
    if (d->audio) for (int c = 0; c < d->channels; ++c) h_make(&d->ha[c], d->old + MC20 * c, MC20);
    else {
        h_make(&d->hm, d->old, NC20);
        h_make(&d->hd, d->old + NC20, DC20);
        h_make(&d->hr, d->old + NC20 + DC20, RC20);
    }
}

static int tables(r20 *d, br20 *b)
{
    uint32_t bf = peek16(b);
    d->audio = (bf & 0x8000) != 0;
    if (!(bf & 0x4000)) memset(d->old, 0, sizeof d->old);
    skipb(b, 2);
    unsigned size;
    if (d->audio) {
        d->channels = (int)((bf >> 12) & 3) + 1;
        if (d->curch >= d->channels) d->curch = 0;
        skipb(b, 2);
        size = MC20 * (unsigned)d->channels;
    } else size = NC20 + DC20 + RC20;
    uint8_t bl[BC20], t[T20];
    for (unsigned i = 0; i < BC20; ++i) bl[i] = (uint8_t)getb(b, 4);
    h_make(&d->hb, bl, BC20);
    for (unsigned i = 0; i < size;) {
        if (b->over) return -1;
        unsigned s = h_get(&d->hb, b);
        if (s < 16) { t[i] = (uint8_t)((s + d->old[i]) & 15); ++i; }
        else if (s == 16) {
            unsigned n = getb(b, 2) + 3;
            if (!i) return -1;
            while (n-- > 0 && i < size) { t[i] = t[i - 1]; ++i; }
        } else {
            unsigned n = s == 17 ? getb(b, 3) + 3 : getb(b, 7) + 11;
            while (n-- > 0 && i < size) t[i++] = 0;
        }
    }
    memcpy(d->old, t, size);
    make_from_old(d);
    return b->over ? -1 : 0;
}

/* an audio byte: the channel's prediction, then the byte from the difference (or the difference from the byte) */
static int audio_pred(r20 *d)
{
    audv *v = &d->av[d->curch];
    int d4 = v->d3, d3 = v->d2, d2 = v->lastdelta - v->d1, d1 = v->lastdelta;
    int pch = 8 * v->lastchar + v->k1 * d1 + v->k2 * d2 + v->k3 * d3 + v->k4 * d4 + v->k5 * d->channeldelta;
    return (pch >> 3) & 0xff;
}
static uint8_t audio_put(r20 *d, int delta)
{
    audv *v = &d->av[d->curch];
    v->bytecount++;
    v->d4 = v->d3; v->d3 = v->d2; v->d2 = v->lastdelta - v->d1; v->d1 = v->lastdelta;
    int pch = 8 * v->lastchar + v->k1 * v->d1 + v->k2 * v->d2 + v->k3 * v->d3 + v->k4 * v->d4 + v->k5 * d->channeldelta;
    pch = (pch >> 3) & 0xff;
    unsigned ch = (unsigned)(pch - delta) & 0xff;
    int dd = ((signed char)delta) << 3;
    v->dif[0] += (unsigned)abs(dd);
    v->dif[1] += (unsigned)abs(dd - v->d1); v->dif[2] += (unsigned)abs(dd + v->d1);
    v->dif[3] += (unsigned)abs(dd - v->d2); v->dif[4] += (unsigned)abs(dd + v->d2);
    v->dif[5] += (unsigned)abs(dd - v->d3); v->dif[6] += (unsigned)abs(dd + v->d3);
    v->dif[7] += (unsigned)abs(dd - v->d4); v->dif[8] += (unsigned)abs(dd + v->d4);
    v->dif[9] += (unsigned)abs(dd - d->channeldelta); v->dif[10] += (unsigned)abs(dd + d->channeldelta);
    d->channeldelta = v->lastdelta = (signed char)(ch - (unsigned)v->lastchar);
    v->lastchar = (int)ch;
    if (!(v->bytecount & 0x1f)) {
        unsigned mind = v->dif[0], num = 0;
        v->dif[0] = 0;
        for (unsigned i = 1; i < 11; ++i) { if (v->dif[i] < mind) { mind = v->dif[i]; num = i; } v->dif[i] = 0; }
        switch (num) {
        case 1: if (v->k1 >= -16) v->k1--; break;
        case 2: if (v->k1 < 16) v->k1++; break;
        case 3: if (v->k2 >= -16) v->k2--; break;
        case 4: if (v->k2 < 16) v->k2++; break;
        case 5: if (v->k3 >= -16) v->k3--; break;
        case 6: if (v->k3 < 16) v->k3++; break;
        case 7: if (v->k4 >= -16) v->k4--; break;
        case 8: if (v->k4 < 16) v->k4++; break;
        case 9: if (v->k5 >= -16) v->k5--; break;
        case 10: if (v->k5 < 16) v->k5++; break;
        }
    }
    if (++d->curch == d->channels) d->curch = 0;
    return (uint8_t)ch;
}

/* ---- Rice runs (as rar3.h's R3LZ/2) -------------------------------------------------------------------------------- */

static inline unsigned rice_k(uint32_t m8) { uint32_t m = m8 >> 3; unsigned k = 0; while ((m >> k) > 1) ++k; return k; }
static inline uint32_t rice_next(uint32_t m, uint64_t run) { return m - (m >> 3) + (run > (1u << 24) ? (1u << 24) : (uint32_t)run); }
static void rice_put(bw *w, uint64_t run, uint32_t m8)
{
    unsigned k = rice_k(m8);
    uint64_t q = run >> k;
    if (q < RICE_ESC) { for (uint64_t z = 0; z < q; ++z) bw_put(w, 1, 1); bw_put(w, 0, 1); for (unsigned z = k; z-- > 0;) bw_put(w, (uint32_t)(run >> z) & 1, 1); }
    else {
        for (unsigned z = 0; z < RICE_ESC; ++z) bw_put(w, 1, 1);
        uint64_t v = run + 1;
        unsigned nb = 0;
        while ((v >> nb) > 1) ++nb;
        for (unsigned z = 0; z < nb; ++z) bw_put(w, 0, 1);
        for (unsigned z = nb + 1; z-- > 0;) bw_put(w, (uint32_t)(v >> z) & 1, 1);
    }
}
static int rice_get(br20 *b, uint64_t *run, uint32_t m8)
{
    unsigned k = rice_k(m8), q = 0;
    bw *keep = b->copy;
    b->copy = NULL;
    for (;;) { uint32_t x = getb(b, 1); if (b->over) return -1; if (!x) break; if (++q == RICE_ESC) break; }
    uint64_t v;
    if (q < RICE_ESC) { v = (uint64_t)q << k; for (unsigned z = k; z-- > 0;) v |= (uint64_t)getb(b, 1) << z; }
    else {
        unsigned z = 0;
        for (;;) { if (getb(b, 1)) break; if (++z > 62 || b->over) return -1; }
        v = 1;
        for (unsigned zz = 0; zz < z; ++zz) v = v << 1 | getb(b, 1);
        v -= 1;
    }
    b->copy = keep;
    *run = v;
    return b->over ? -1 : 0;
}

/* ---- the state a file starts from ---------------------------------------------------------------------------------- */

static void put_v(bw *w, uint64_t v) { while (v >= 0x80) { bw_put(w, (uint32_t)(v & 0x7f) | 0x80, 8); v >>= 7; } bw_put(w, (uint32_t)v, 8); }
static void put_s(bw *w, int64_t v) { put_v(w, v < 0 ? ((uint64_t)(-(v + 1)) << 1) | 1 : (uint64_t)v << 1); }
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
static int get_s(const uint8_t *p, size_t n, size_t *i, int64_t *v)
{
    uint64_t u;
    if (get_v(p, n, i, &u)) return -1;
    *v = (u & 1) ? -(int64_t)(u >> 1) - 1 : (int64_t)(u >> 1);
    return 0;
}

static void snap(const r20 *d, int pending, bw *w)
{
    put_v(w, (uint64_t)pending); put_v(w, (uint64_t)d->audio); put_v(w, (uint64_t)d->channels); put_v(w, (uint64_t)d->curch);
    put_s(w, d->channeldelta); put_v(w, d->oldptr & 3); put_v(w, d->lastdist); put_v(w, d->lastlen);
    for (int i = 0; i < 4; ++i) put_v(w, d->olddist[i]);
    for (int c = 0; c < 4; ++c) {
        const audv *v = &d->av[c];
        put_s(w, v->k1); put_s(w, v->k2); put_s(w, v->k3); put_s(w, v->k4); put_s(w, v->k5);
        put_s(w, v->d1); put_s(w, v->d2); put_s(w, v->d3); put_s(w, v->d4); put_s(w, v->lastdelta);
        for (int k = 0; k < 11; ++k) put_v(w, v->dif[k]);
        put_v(w, v->bytecount); put_s(w, v->lastchar);
    }
    for (int i = 0; i < T20; i += 2) bw_put(w, (uint32_t)(d->old[i] | d->old[i + 1] << 4), 8);
}

static int unsnap(r20 *d, const uint8_t *p, size_t n, size_t *i, int *pending)
{
    uint64_t u[8];
    int64_t s;
    for (int k = 0; k < 4; ++k) if (get_v(p, n, i, &u[k])) return -1;
    if (u[0] > 1 || u[1] > 1 || u[2] > 4 || u[3] > 3) return -1;
    *pending = (int)u[0]; d->audio = (int)u[1]; d->channels = (int)u[2]; d->curch = (int)u[3];
    if (d->audio && (d->channels < 1 || d->curch >= d->channels)) return -1;
    if (get_s(p, n, i, &s)) return -1;
    d->channeldelta = (int)s;
    if (get_v(p, n, i, &u[4]) || get_v(p, n, i, &u[5]) || get_v(p, n, i, &u[6])) return -1;
    d->oldptr = (unsigned)(u[4] & 3); d->lastdist = (uint32_t)u[5]; d->lastlen = (uint32_t)u[6];
    if (u[6] > 0x10000) return -1;
    for (int k = 0; k < 4; ++k) { if (get_v(p, n, i, &u[7])) return -1; d->olddist[k] = (uint32_t)u[7]; }
    for (int c = 0; c < 4; ++c) {
        audv *v = &d->av[c];
        int64_t x[10];
        for (int k = 0; k < 10; ++k) if (get_s(p, n, i, &x[k]) || x[k] < -0x10000000 || x[k] > 0x10000000) return -1;
        v->k1 = (int)x[0]; v->k2 = (int)x[1]; v->k3 = (int)x[2]; v->k4 = (int)x[3]; v->k5 = (int)x[4];
        v->d1 = (int)x[5]; v->d2 = (int)x[6]; v->d3 = (int)x[7]; v->d4 = (int)x[8]; v->lastdelta = (int)x[9];
        for (int k = 0; k < 11; ++k) { if (get_v(p, n, i, &u[7])) return -1; v->dif[k] = (unsigned)u[7]; }
        if (get_v(p, n, i, &u[7])) return -1;
        v->bytecount = (unsigned)u[7];
        if (get_s(p, n, i, &s)) return -1;
        v->lastchar = (int)s;
    }
    if (n - *i < T20 / 2) return -1;
    for (int k = 0; k < T20; k += 2) { d->old[k] = p[*i] & 15; d->old[k + 1] = p[*i] >> 4; ++*i; }
    return 0;
}

/* ---- the walk ------------------------------------------------------------------------------------------------------ */

/* one token after its code (copied through b), its length into *len (with the state's distances moved on) */
static int lz_token(r20 *d, br20 *b, unsigned s, uint32_t *len)
{
    if (s > 269) {
        s -= 270;
        uint32_t l = LBASE[s] + 3;
        if (LBITS[s]) l += getb(b, LBITS[s]);
        unsigned ds = h_get(&d->hd, b);
        if (ds >= DC20) return -1;
        uint32_t dist = DBASE[ds] + 1;
        if (DBITS[ds]) dist += getb(b, DBITS[ds]);
        if (dist >= 0x2000) { l++; if (dist >= 0x40000) l++; }
        d->lastdist = d->olddist[d->oldptr++ & 3] = dist; d->lastlen = l;
        *len = l;
        return (int)dist;
    }
    if (s == 256) {   /* the last match again (it is pushed as a new one) */
        uint32_t dist = d->lastdist;
        d->olddist[d->oldptr++ & 3] = dist;
        *len = d->lastlen;
        return (int)dist;
    }
    if (s < 261) {
        uint32_t dist = d->olddist[(d->oldptr - (s - 256)) & 3];
        unsigned ls = h_get(&d->hr, b);
        if (ls >= RC20) return -1;
        uint32_t l = LBASE[ls] + 2;
        if (LBITS[ls]) l += getb(b, LBITS[ls]);
        if (dist >= 0x101) { l++; if (dist >= 0x2000) { l++; if (dist >= 0x40000) l++; } }
        d->lastdist = d->olddist[d->oldptr++ & 3] = dist; d->lastlen = l;
        *len = l;
        return (int)dist;
    }
    s -= 261;
    uint32_t dist = SBASE[s] + 1 + getb(b, SBITS[s]);
    d->lastdist = d->olddist[d->oldptr++ & 3] = dist; d->lastlen = 2;
    *len = 2;
    return (int)dist;
}

static inline void put(r20 *d, uint8_t c, uint8_t *out, uint64_t start, uint64_t unp)
{
    if (out && d->pos - start < unp) out[d->pos - start] = c;
    d->win[d->pos & d->wmask] = c;
    d->pos++;
}

int r20_file(r20 *d, const uint8_t *in, size_t n, uint64_t unp, int solid, uint8_t *out, uint8_t **rec, size_t *recn)
{
    br20 B = { in, n, 0, (uint64_t)n * 8, NULL, 0 }, *b = &B;
    bw kept, head;
    memset(&kept, 0, sizeof kept);
    memset(&head, 0, sizeof head);
    int rc = -1, pending = !solid || !d->started;
    if (pending) {
        memset(d->old, 0, sizeof d->old);
        memset(d->av, 0, sizeof d->av);
        memset(d->olddist, 0, sizeof d->olddist);
        d->oldptr = 0; d->lastdist = d->lastlen = 0; d->channeldelta = 0; d->curch = 0; d->audio = 0; d->channels = 1;
    }
    if (rec) snap(d, pending, &head);
    uint32_t mean = 8;
    uint64_t run = 0, start = d->pos;
    if (pending) {
        if (rec) { rice_put(&kept, 0, mean); mean = rice_next(mean, 0); }
        b->copy = rec ? &kept : NULL;
        if (tables(d, b)) goto done;
    }
    d->started = 1;
    while (d->pos - start < unp) {
        if (b->over) goto done;
        b->copy = NULL;
        h20 *h = d->audio ? &d->ha[d->curch] : &d->hm;
        unsigned s = h_get(h, b);
        if (d->audio ? s != 256 : s < 256) {
            put(d, d->audio ? audio_put(d, (int)s) : (uint8_t)s, out, start, unp);
            run++;
            continue;
        }
        if (rec) {
            rice_put(&kept, run, mean); mean = rice_next(mean, run); run = 0;
            bw_put(&kept, h->code[s], h->len[s]);
            b->copy = &kept;
        }
        if (d->audio || s == 269) { if (tables(d, b)) goto done; continue; }
        uint32_t len;
        int dist = lz_token(d, b, s, &len);
        if (dist < 0) goto done;
        for (uint32_t i = 0; i < len; ++i) put(d, (uint32_t)dist <= d->pos ? d->win[(d->pos - (uint32_t)dist) & d->wmask] : 0, out, start, unp);
    }
    if (b->bit > (uint64_t)n * 8) goto done;
    if (rec) {
        rice_put(&kept, run, mean);
        b->copy = &kept;
        while (b->bit < (uint64_t)n * 8) { uint64_t l = (uint64_t)n * 8 - b->bit; skipb(b, l > 16 ? 16 : (unsigned)l); }
        uint64_t kb = bw_bits(&kept);
        bw_pad(&kept);
        put_v(&head, n); put_v(&head, kb);
        bw_pad(&head);
        if (kept.fail || head.fail) goto done;
        uint8_t *o = malloc(3 + head.n + kept.n);
        if (!o) goto done;
        o[0] = 'R'; o[1] = '2'; o[2] = 1;
        memcpy(o + 3, head.p, head.n);
        if (kept.n) memcpy(o + 3 + head.n, kept.p, kept.n);
        *rec = o;
        *recn = 3 + head.n + kept.n;
    }
    rc = 0;
done:
    free(kept.p); free(head.p);
    return rc;
}

int r20_build(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen)
{
    r20 *d = calloc(1, sizeof *d);
    bw o;
    memset(&o, 0, sizeof o);
    int rc = -1, pending;
    size_t i = 3;
    uint64_t pn, kb;
    if (!d) { seterr(err, errlen, "rar20: out of memory"); return -1; }
    if (rn < 3 || rec[0] != 'R' || rec[1] != '2' || rec[2] != 1 || unsnap(d, rec, rn, &i, &pending) || get_v(rec, rn, &i, &pn) || get_v(rec, rn, &i, &kb) ||
        pn != n || (kb + 7) / 8 != rn - i) goto bad;
    br20 K = { rec + i, rn - i, 0, kb, &o, 0 }, *b = &K;
    if (!pending) make_from_old(d);
    uint32_t mean = 8;
    uint64_t pos = 0, run;
    for (;;) {
        if (rice_get(b, &run, mean)) goto bad;
        mean = rice_next(mean, run);
        for (uint64_t k = 0; k < run; ++k, ++pos) {
            if (pos >= cn || pending) goto bad;
            uint8_t c = content[pos];
            if (d->audio) {
                int pch = audio_pred(d);
                int delta = (pch - c) & 0xff;
                h20 *h = &d->ha[d->curch];
                if (!h->len[delta]) goto bad;
                bw_put(&o, h->code[delta], h->len[delta]);
                if (audio_put(d, delta) != c) goto bad;
            } else {
                if (!d->hm.len[c]) goto bad;
                bw_put(&o, d->hm.code[c], d->hm.len[c]);
            }
        }
        if (pos >= cn && !pending) break;
        if (pending) { pending = 0; if (tables(d, b)) goto bad; continue; }
        h20 *h = d->audio ? &d->ha[d->curch] : &d->hm;
        unsigned s = h_get(h, b);
        if (d->audio) { if (s != 256) goto bad; if (tables(d, b)) goto bad; continue; }
        if (s < 256) goto bad;
        if (s == 269) { if (tables(d, b)) goto bad; continue; }
        uint32_t len;
        if (lz_token(d, b, s, &len) < 0) goto bad;
        pos += len;
    }
    while (b->bit < b->end) { uint64_t l = b->end - b->bit; skipb(b, l > 16 ? 16 : (unsigned)l); }
    if (b->over) goto bad;
    bw_pad(&o);
    if (o.fail) { seterr(err, errlen, "rar20: out of memory"); goto done; }
    if (o.n != n) { seterr(err, errlen, "rar20: the stream is made in %zu bytes, not %zu", o.n, n); goto done; }
    memcpy(out, o.p, n);
    rc = 0;
    goto done;
bad:
    seterr(err, errlen, "rar20: the record does not read");
done:
    free(d); free(o.p);
    return rc;
}
