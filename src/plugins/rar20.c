/* rar20.c - the RAR 2.0 compression decoder (rar20.h): files with UNP_VER 20 and 26 (WinRAR 2.0 to 2.6). Our own code,
 * written from the public descriptions of the format (the LZ symbol layout it shares with RAR 2.9's first 48 distance
 * slots, its table coding, its multimedia "audio" blocks with their per-channel adaptive predictor). No code of RARLAB's
 * unrar is used or adapted.
 *
 * THE FORMAT. A packed stream is blocks, each starting with its tables: two bits (0x8000: an audio block; 0x4000: the old
 * table is kept, else it starts from zeros), for an audio block two bits of channels less one; then 19 code lengths of 4
 * bits (the table of the table), then the tables as symbols of it: 0-15 a length (plus the old one, modulo 16), 16 the
 * last length again 3-6 times (2 bits), 17 zeros 3-10 times (3 bits), 18 zeros 11-138 times (7 bits). An LZ block's tables
 * are a main table of 298 symbols, 48 distances and 28 lengths; an audio block's one table of 257 symbols per channel.
 * LZ symbols: 0-255 a literal; 256 the last match again; 257-260 the 1st-4th last distance with a length symbol (one more
 * byte past distance 0x100, 0x2000, 0x40000); 261-268 two bytes at a short distance; 269 new tables; 270-297 a match: a
 * length then a distance symbol (one more byte past 0x2000 and 0x40000). Audio: per channel, a symbol 0-255 is the
 * difference from the channel's prediction, 256 new tables. A file's stream ends when its bytes are decoded; a solid
 * file goes on with the tables and window of the file before.
 */
#include "rar20.h"

#include <stdlib.h>
#include <string.h>

#define NC20 298
#define DC20 48
#define RC20 28
#define BC20 19
#define MC20 257
#define T20 (MC20 * 4)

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

typedef struct h20 {
    uint32_t lim[16];
    uint16_t pos[16];
    uint16_t sym[MC20 + NC20];
    uint16_t n;
} h20;

static void h_make(h20 *h, const uint8_t *lens, unsigned n)
{
    unsigned cnt[16] = { 0 }, tmp[16];
    h->n = (uint16_t)n;
    memset(h->sym, 0, sizeof h->sym);
    for (unsigned i = 0; i < n; ++i) cnt[lens[i] & 15]++;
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
    for (unsigned i = 0; i < n; ++i) if (lens[i] & 15) h->sym[tmp[lens[i] & 15]++] = (uint16_t)i;
}

typedef struct br20 { const uint8_t *p; size_t n; uint64_t bit; } br20;
static inline uint32_t peek16(const br20 *b)
{
    size_t at = (size_t)(b->bit >> 3);
    uint32_t v = 0;
    for (int i = 0; i < 3; ++i) v = v << 8 | (at + (size_t)i < b->n ? b->p[at + (size_t)i] : 0);
    return (v >> (8 - (b->bit & 7))) & 0xffff;
}
static inline uint32_t getb(br20 *b, unsigned n) { uint32_t v = peek16(b) >> (16 - n); b->bit += n; return v; }
static inline unsigned h_get(const h20 *h, br20 *b)
{
    uint32_t bf = peek16(b) & 0xfffe;
    unsigned l = 1;
    while (l < 15 && bf >= h->lim[l]) ++l;
    b->bit += l;
    uint32_t idx = h->pos[l] + ((bf - h->lim[l - 1]) >> (16 - l));
    return h->sym[idx < h->n ? idx : 0];
}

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

static int tables(r20 *d, br20 *b)
{
    uint32_t bf = peek16(b);
    d->audio = (bf & 0x8000) != 0;
    if (!(bf & 0x4000)) memset(d->old, 0, sizeof d->old);
    b->bit += 2;
    unsigned size;
    if (d->audio) {
        d->channels = (int)((bf >> 12) & 3) + 1;
        if (d->curch >= d->channels) d->curch = 0;
        b->bit += 2;
        size = MC20 * (unsigned)d->channels;
    } else size = NC20 + DC20 + RC20;
    uint8_t bl[BC20], t[T20];
    for (unsigned i = 0; i < BC20; ++i) bl[i] = (uint8_t)getb(b, 4);
    h_make(&d->hb, bl, BC20);
    for (unsigned i = 0; i < size;) {
        if ((b->bit >> 3) > b->n + 8) return -1;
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
    if (d->audio) for (int c = 0; c < d->channels; ++c) h_make(&d->ha[c], t + MC20 * c, MC20);
    else {
        h_make(&d->hm, t, NC20);
        h_make(&d->hd, t + NC20, DC20);
        h_make(&d->hr, t + NC20 + DC20, RC20);
    }
    memcpy(d->old, t, size);
    return 0;
}

static uint8_t audio(r20 *d, int delta)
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
    return (uint8_t)ch;
}

static inline void put(r20 *d, uint8_t c, uint8_t *out, uint64_t start, uint64_t unp)
{
    if (d->pos - start < unp) out[d->pos - start] = c;
    d->win[d->pos & d->wmask] = c;
    d->pos++;
}

static void copy(r20 *d, uint32_t len, uint32_t dist, uint8_t *out, uint64_t start, uint64_t unp)
{
    d->lastdist = d->olddist[d->oldptr++ & 3] = dist;
    d->lastlen = len;
    for (uint32_t i = 0; i < len; ++i) put(d, dist <= d->pos ? d->win[(d->pos - dist) & d->wmask] : 0, out, start, unp);
}

int r20_file(r20 *d, const uint8_t *in, size_t n, uint64_t unp, int solid, uint8_t *out)
{
    br20 B = { in, n, 0 }, *b = &B;
    if (!solid || !d->started) {
        memset(d->old, 0, sizeof d->old);
        memset(d->av, 0, sizeof d->av);
        memset(d->olddist, 0, sizeof d->olddist);
        d->oldptr = 0; d->lastdist = d->lastlen = 0; d->channeldelta = 0; d->curch = 0;
        if (tables(d, b)) return -1;
    } else if (!d->started) return -1;
    d->started = 1;
    uint64_t start = d->pos;
    while (d->pos - start < unp) {
        if ((b->bit >> 3) > n + 4) return -1;
        if (d->audio) {
            unsigned s = h_get(&d->ha[d->curch], b);
            if (s == 256) { if (tables(d, b)) return -1; continue; }
            put(d, audio(d, (int)s), out, start, unp);
            if (++d->curch == d->channels) d->curch = 0;
            continue;
        }
        unsigned s = h_get(&d->hm, b);
        if (s < 256) { put(d, (uint8_t)s, out, start, unp); continue; }
        if (s > 269) {
            s -= 270;
            uint32_t len = LBASE[s] + 3;
            if (LBITS[s]) len += getb(b, LBITS[s]);
            unsigned ds = h_get(&d->hd, b);
            if (ds >= DC20) return -1;
            uint32_t dist = DBASE[ds] + 1;
            if (DBITS[ds]) dist += DBITS[ds] > 16 ? 0 : getb(b, DBITS[ds]);
            if (dist >= 0x2000) { len++; if (dist >= 0x40000) len++; }
            copy(d, len, dist, out, start, unp);
            continue;
        }
        if (s == 269) { if (tables(d, b)) return -1; continue; }
        if (s == 256) { copy(d, d->lastlen, d->lastdist, out, start, unp); continue; }
        if (s < 261) {
            uint32_t dist = d->olddist[(d->oldptr - (s - 256)) & 3];
            unsigned ls = h_get(&d->hr, b);
            if (ls >= RC20) return -1;
            uint32_t len = LBASE[ls] + 2;
            if (LBITS[ls]) len += getb(b, LBITS[ls]);
            if (dist >= 0x101) { len++; if (dist >= 0x2000) { len++; if (dist >= 0x40000) len++; } }
            copy(d, len, dist, out, start, unp);
            continue;
        }
        s -= 261;
        uint32_t dist = SBASE[s] + 1 + getb(b, SBITS[s]);
        copy(d, 2, dist, out, start, unp);
    }
    /* (a match past the file's end is not the next file's: the window keeps its bytes, as RAR 2.0's does) */
    return 0;
}
