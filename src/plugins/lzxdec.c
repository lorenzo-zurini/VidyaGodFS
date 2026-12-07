/* lzxdec.c - an LZX decoder (lzxdec.h): the CAB plugin's decoder (cab.c) as a module of its own. */
#include "lzxdec.h"

#include <stdlib.h>
#include <string.h>

#define LZX_MAX_SLOTS 50
#define LZX_MAX_MAIN (256 + 8 * LZX_MAX_SLOTS)
#define LZX_NLEN 249
#define HB 10

static uint32_t rd32le(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32le(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

/* bits most significant first, in 16-bit little-endian words from at0; past the data, words read as zero (lbr_ok
 * tells whether more bits were used than the whole words there are) */
typedef struct lbr { const uint8_t *p; size_t n, pos, at0; uint64_t buf; int bits; } lbr;
static void lbr_init(lbr *b, const uint8_t *p, size_t n, size_t at) { b->p = p; b->n = n; b->pos = at; b->at0 = at; b->buf = 0; b->bits = 0; }
static inline void lbr_fill(lbr *b)
{
    while (b->bits <= 48) {
        uint32_t w = 0;
        if (b->pos + 1 < b->n) w = (uint32_t)b->p[b->pos] | (uint32_t)b->p[b->pos + 1] << 8;
        b->pos += 2;
        b->buf |= (uint64_t)w << (48 - b->bits);
        b->bits += 16;
    }
}
static inline uint64_t lbr_used(const lbr *b) { return (uint64_t)b->pos * 8 - (uint64_t)b->bits; }
static inline int lbr_ok(const lbr *b) { return b->at0 <= b->n && lbr_used(b) <= (uint64_t)b->at0 * 8 + (uint64_t)((b->n - b->at0) / 2) * 16; }
static inline int lbr_pad(const lbr *b, int whole) { int r = (int)((lbr_used(b) - (uint64_t)b->at0 * 8) % 16); return r ? 16 - r : whole ? 16 : 0; }
static inline uint32_t lbr_get(lbr *b, int n)
{
    if (!n) return 0;
    lbr_fill(b);
    uint32_t v = (uint32_t)(b->buf >> (64 - n));
    b->buf <<= n; b->bits -= n;
    return v;
}

typedef struct huff { uint16_t count[17]; uint16_t sym[LZX_MAX_MAIN]; uint16_t tab[1 << HB]; } huff;

static int huff_build(huff *h, const uint8_t *len, int n)
{
    uint16_t offs[17];
    int left = 1;
    memset(h->count, 0, sizeof h->count);
    for (int i = 0; i < n; i++) { if (len[i] > 16) return -1; h->count[len[i]]++; }
    h->count[0] = 0;
    for (int l = 1; l <= 16; l++) { left <<= 1; left -= h->count[l]; if (left < 0) return -1; }
    offs[1] = 0;
    for (int l = 1; l < 16; l++) offs[l + 1] = (uint16_t)(offs[l] + h->count[l]);
    for (int i = 0; i < n; i++) if (len[i]) h->sym[offs[len[i]]++] = (uint16_t)i;
    memset(h->tab, 0, sizeof h->tab);
    uint32_t code = 0;
    int k = 0;
    for (int l = 1; l <= 16; l++, code <<= 1)
        for (int j = 0; j < h->count[l]; j++, k++, code++) {
            if (l > HB) continue;
            uint16_t e = (uint16_t)(h->sym[k] << 5 | l);
            uint32_t base = code << (HB - l);
            for (uint32_t f = 0; f < (1u << (HB - l)); f++) h->tab[base + f] = e;
        }
    return 0;
}
static int huff_walk(const huff *h, uint64_t bits, int *used)
{
    int code = 0, first = 0, index = 0;
    for (int l = 1; l <= 16; l++) {
        code |= (int)(bits >> 63); bits <<= 1;
        int cnt = h->count[l];
        if (code - first < cnt) { *used = l; return h->sym[index + code - first]; }
        index += cnt; first += cnt; first <<= 1; code <<= 1;
    }
    return -1;
}
static int huff_get(const huff *h, lbr *b)
{
    lbr_fill(b);
    uint16_t e = h->tab[b->buf >> (64 - HB)];
    int used;
    if (e) { b->buf <<= (e & 31); b->bits -= (e & 31); return e >> 5; }
    int s = huff_walk(h, b->buf, &used);
    if (s >= 0) { b->buf <<= used; b->bits -= used; }
    return s;
}

static const uint8_t lzx_extra[51] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
    15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17 };

static uint32_t lzx_slots(uint32_t wbits)
{
    uint32_t pos = 4, n = 4;
    do { n++; pos += 1u << lzx_extra[n - 1]; } while (pos < (1u << wbits));
    return n;
}

struct lzxdec {
    uint32_t wbits, wsize, nps, nmain, mask, base[51];
    uint8_t *win;                 /* the window ring, 2 x the window */
    uint64_t pos;                 /* bytes of the stream made */
    uint64_t frames;
    uint32_t R[3];
    uint8_t mainl[LZX_MAX_MAIN], lenl[LZX_NLEN], all[8];
    huff hmain, hlen, hal, hpre;
    int btype, odd, started, e8flag;
    uint32_t bsize, e8size;
    uint64_t bremain;
};

lzxdec *lzxdec_new(uint32_t wbits)
{
    if (wbits < 15 || wbits > 21) return NULL;
    lzxdec *d = calloc(1, sizeof *d);
    if (!d) return NULL;
    d->wbits = wbits; d->wsize = 1u << wbits; d->nps = lzx_slots(wbits); d->nmain = 256 + 8 * d->nps;
    d->mask = 2 * d->wsize - 1;
    for (int i = 0; i < 50; i++) d->base[i + 1] = d->base[i] + (1u << lzx_extra[i]);
    d->win = malloc((size_t)d->mask + 1);
    if (!d->win) { free(d); return NULL; }
    lzxdec_reset(d);
    return d;
}

void lzxdec_free(lzxdec *d)
{
    if (!d) return;
    free(d->win);
    free(d);
}

void lzxdec_reset(lzxdec *d)
{
    d->pos = 0; d->frames = 0;
    d->R[0] = d->R[1] = d->R[2] = 1;
    memset(d->mainl, 0, sizeof d->mainl); memset(d->lenl, 0, sizeof d->lenl); memset(d->all, 0, sizeof d->all);
    d->btype = 0; d->odd = 0; d->started = 0; d->e8flag = 0; d->bsize = 0; d->e8size = 0; d->bremain = 0;
}

int lzxdec_e8(const lzxdec *d, uint32_t *size)
{
    if (size) *size = d->e8size;
    return d->e8flag;
}

static const char *read_tree(lzxdec *d, lbr *b, uint8_t *lens, uint32_t n)
{
    uint8_t pl[20];
    for (int i = 0; i < 20; i++) pl[i] = (uint8_t)lbr_get(b, 4);
    if (huff_build(&d->hpre, pl, 20)) return "an over-subscribed LZX pretree";
    for (uint32_t x = 0; x < n;) {
        int s = huff_get(&d->hpre, b);
        unsigned e, run;
        if (s < 0) return "an LZX pretree code no symbol has";
        if (s <= 16) { lens[x] = (uint8_t)((lens[x] + 17 - s) % 17); x++; }
        else if (s == 17) { e = lbr_get(b, 4); run = 4 + e; if (run > n - x) return "an LZX zero run past its tree"; memset(lens + x, 0, run); x += run; }
        else if (s == 18) { e = lbr_get(b, 5); run = 20 + e; if (run > n - x) return "an LZX zero run past its tree"; memset(lens + x, 0, run); x += run; }
        else {
            e = lbr_get(b, 1); run = 4 + e;
            int s2 = huff_get(&d->hpre, b);
            if (s2 < 0 || s2 > 16) return "an LZX same-length run without a length";
            if (run > n - x) return "an LZX run past its tree";
            memset(lens + x, (lens[x] + 17 - s2) % 17, run); x += run;
        }
        if (!lbr_ok(b)) return "an LZX tree past the frame's end";
    }
    return NULL;
}

/* the decoder's E8 direction (as libmspack and cabextract): every 0xE8 before the frame's last 10 bytes */
static void e8_inverse(uint8_t *b, uint32_t n, uint64_t at, uint32_t fs)
{
    if (n <= 10) return;
    for (uint32_t i = 0; i < n - 10; i++) {
        if (b[i] != 0xE8) continue;
        const int64_t pos = (int64_t)at + i, F = fs, a = (int32_t)rd32le(b + i + 1);
        if (a >= -pos && a < F) wr32le(b + i + 1, (uint32_t)(a >= 0 ? a - pos : a + F));
        i += 4;
    }
}

const char *lzxdec_frame(lzxdec *d, const uint8_t *pl, size_t pn, uint32_t fsize, uint8_t *out, size_t *used)
{
    const uint64_t fstart = d->pos, fend = fstart + fsize;
    lbr b;
    size_t bpos = 0;
    int bytemode = d->btype == 3 && d->bremain > 0;
    if (fsize == 0 || fsize > LZX_FRAME) return "an LZX frame of no bytes or more than 32 KiB";
    lbr_init(&b, pl, pn, 0);
    if (!d->started) {
        d->e8flag = (int)lbr_get(&b, 1);
        if (d->e8flag) { uint32_t hi = lbr_get(&b, 16); d->e8size = hi << 16 | lbr_get(&b, 16); }
        d->started = 1;
    }
    while (d->pos < fend) {
        if (d->bremain == 0) {
            if (d->odd) {
                if (!bytemode) {
                    if (lbr_pad(&b, 0)) return "an LZX pad byte off its word";
                    bpos = (size_t)(lbr_used(&b) / 8);
                }
                if (bpos >= pn) return "an LZX pad byte past the frame's end";
                bpos++;
                lbr_init(&b, pl, pn, bpos); bytemode = 0;
            } else if (bytemode) { lbr_init(&b, pl, pn, bpos); bytemode = 0; }
            int type = (int)lbr_get(&b, 3);
            uint32_t size = lbr_get(&b, 24);
            if (!lbr_ok(&b)) return "an LZX block header past the frame's end";
            if (type < 1 || type > 3) return "an LZX block of an unknown type";
            if (size == 0) return "an LZX block of no bytes";
            const char *why;
            if (type == 2) {
                for (int i = 0; i < 8; i++) d->all[i] = (uint8_t)lbr_get(&b, 3);
                if (huff_build(&d->hal, d->all, 8)) return "an over-subscribed LZX aligned offset tree";
            }
            if (type != 3) {
                if ((why = read_tree(d, &b, d->mainl, 256)) || (why = read_tree(d, &b, d->mainl + 256, 8 * d->nps))
                    || (why = read_tree(d, &b, d->lenl, LZX_NLEN))) return why;
                if (huff_build(&d->hmain, d->mainl, (int)d->nmain) || huff_build(&d->hlen, d->lenl, LZX_NLEN)) return "an over-subscribed LZX tree";
            } else {
                uint64_t u = lbr_used(&b);
                int pad = lbr_pad(&b, 1);
                (void)lbr_get(&b, pad);
                if (!lbr_ok(&b)) return "an LZX uncompressed block header past the frame's end";
                bpos = (size_t)((u + (uint64_t)pad) / 8);
                if (bpos > pn || pn - bpos < 12) return "an LZX uncompressed block header past the frame's end";
                for (int i = 0; i < 3; i++) d->R[i] = rd32le(pl + bpos + 4 * i);
                bpos += 12;
                bytemode = 1;
            }
            d->btype = type; d->bsize = size; d->bremain = size; d->odd = 0;
        }
        if (d->btype == 3) {
            uint64_t n = d->bremain < fend - d->pos ? d->bremain : fend - d->pos;
            if (n > pn - bpos) return "an LZX uncompressed block past the frame's end";
            for (uint64_t i = 0; i < n; i++) d->win[(d->pos + i) & d->mask] = pl[bpos + i];
            bpos += (size_t)n; d->pos += n; d->bremain -= n;
            if (!d->bremain && (d->bsize & 1)) d->odd = 1;
            continue;
        }
        int s = huff_get(&d->hmain, &b);
        if (s < 0) return "an LZX main tree code no symbol has";
        if (s < 256) {
            d->win[d->pos & d->mask] = (uint8_t)s; d->pos++; d->bremain--;
        } else {
            uint32_t m = (uint32_t)s - 256, lh = m & 7, slot = m >> 3, len = lh + 2, off;
            if (lh == 7) { int t = huff_get(&d->hlen, &b); if (t < 0) return "an LZX length tree code no symbol has"; len += (uint32_t)t; }
            if (slot >= 3) {
                uint32_t eb = lzx_extra[slot], foot;
                if (d->btype == 2 && eb >= 3) {
                    uint32_t hi = eb > 3 ? lbr_get(&b, (int)eb - 3) : 0;
                    int a = huff_get(&d->hal, &b);
                    if (a < 0) return "an LZX aligned offset code no symbol has";
                    foot = hi << 3 | (uint32_t)a;
                } else foot = lbr_get(&b, (int)eb);
                off = d->base[slot] + foot - 2;
                d->R[2] = d->R[1]; d->R[1] = d->R[0]; d->R[0] = off;
            } else if (slot == 0) off = d->R[0];
            else if (slot == 1) { off = d->R[1]; d->R[1] = d->R[0]; d->R[0] = off; }
            else { off = d->R[2]; d->R[2] = d->R[0]; d->R[0] = off; }
            if (len > d->bremain || len > fend - d->pos) return "an LZX match past its block or its frame";
            if (off == 0 || off > d->pos || off > d->wsize) return "an LZX match before the stream's start or past the window";
            for (uint32_t i = 0; i < len; i++) d->win[(d->pos + i) & d->mask] = d->win[(d->pos + i - off) & d->mask];
            d->pos += len; d->bremain -= len;
        }
        if (!lbr_ok(&b)) return "LZX data past the frame's end";
    }
    size_t usedb;
    if (bytemode) usedb = bpos;
    else {
        uint64_t u = lbr_used(&b);
        int pad = lbr_pad(&b, 0);
        (void)lbr_get(&b, pad);
        if (!lbr_ok(&b)) return "LZX data past the frame's end";
        usedb = (size_t)((u + (uint64_t)pad) / 8);
    }
    if (usedb > pn) return "LZX data past the frame's end";
    for (uint32_t i = 0; i < fsize; i++) out[i] = d->win[(fstart + i) & d->mask];
    if (d->e8flag && d->e8size && d->frames < 32768 && fsize > 10) e8_inverse(out, fsize, fstart, d->e8size);
    d->frames++;
    if (used) *used = usedb;
    return NULL;
}
