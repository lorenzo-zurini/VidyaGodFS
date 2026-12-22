/* rar3.c - the RAR 2.9 codec (rar3.h): decoder, recorder and exact rebuild of LZ units. Our own code, written from the
 * format as libarchive's RAR reader (archive_read_support_format_rar.c, BSD 2-clause, Copyright (c) 2003-2007 Tim Kientzle,
 * 2011 Andres Mejia) and the public descriptions of RAR 2.9 read it: the symbol layout, the length and distance tables, the
 * table coding, the filter program header and the standard filters. No code of RARLAB's unrar is used or adapted (its
 * licence forbids using it to make a RAR compressor again, which is what the rebuild does).
 *
 * libarchive's licence (its notice, as the files this follows carry it):
 *   Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
 *   following conditions are met: 1. Redistributions of source code must retain the above copyright notice, this list of
 *   conditions and the following disclaimer. 2. Redistributions in binary form must reproduce the above copyright notice,
 *   this list of conditions and the following disclaimer in the documentation and/or other materials provided with the
 *   distribution. THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING,
 *   BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN
 *   NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 *   DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 *   BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 *   (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *   POSSIBILITY OF SUCH DAMAGE.
 */
#include "rar3.h"
#include "rar3ppm.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NC 299
#define DC 60
#define LDC 17
#define RC 28
#define BC 20
#define HT (NC + DC + LDC + RC)
#define LOW_DIST_REP 16
#define MAX_FILTERS 1024
#define VM_MEMSIZE 0x40000u
#define VM_GLOBALSIZE 0x2000u
#define VM_FIXEDGLOBALSIZE 0x40u
#define NEAR_CUT_BITS (1u << 22)   /* token boundaries this close before a forced cut are remembered */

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
static const uint8_t SBITS[8] = { 2, 2, 3, 4, 5, 6, 6, 6 };
static const uint16_t SBASE[8] = { 0, 4, 8, 16, 32, 64, 128, 192 };
/* 4 slots of 0 bits, then 2 of each of 1..15 bits, 14 of 16 bits and 12 of 18 bits: distances up to 4 MiB */
static const uint32_t DBASE[DC] = {
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192,
    12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680, 393216, 458752, 524288, 589824, 655360,
    720896, 786432, 851968, 917504, 983040, 1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728,
    3407872, 3670016, 3932160 };
static const uint8_t DBITS[DC] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18 };

/* ---- Huffman ------------------------------------------------------------------------------------------------------- */

#define QBITS 10
typedef struct huff {
    uint32_t lim[16];        /* lim[L]: left-aligned (16-bit) upper limit of the codes of length <= L */
    uint16_t pos[16];        /* the first index in sym[] of the codes of length L */
    uint16_t sym[NC];
    uint16_t n;
    uint16_t quick[1 << QBITS];   /* length << 12 | symbol; 0: longer than QBITS */
    uint16_t code[NC];       /* each symbol's code (the encoder's) */
    uint8_t len[NC];
} huff;

static void huff_make(huff *h, const uint8_t *lens, unsigned n)
{
    unsigned cnt[16] = { 0 }, tmp[16], next[16];
    h->n = (uint16_t)n;
    memset(h->sym, 0, sizeof h->sym);
    for (unsigned i = 0; i < n; ++i) { h->len[i] = lens[i] & 15; cnt[h->len[i]]++; }
    cnt[0] = 0;
    uint32_t upper = 0;
    h->lim[0] = 0; h->pos[0] = 0; tmp[0] = 0;
    for (unsigned i = 1; i < 16; ++i) {
        upper += cnt[i];
        uint32_t la = upper << (16 - i);
        upper *= 2;
        h->lim[i] = la;
        h->pos[i] = (uint16_t)(h->pos[i - 1] + cnt[i - 1]);
        tmp[i] = h->pos[i];
    }
    for (unsigned i = 0; i < n; ++i) if (h->len[i]) h->sym[tmp[h->len[i]]++] = (uint16_t)i;
    uint32_t c = 0;
    for (unsigned l = 1; l < 16; ++l) { next[l] = c; c = (c + cnt[l]) << 1; }
    for (unsigned i = 0; i < n; ++i) h->code[i] = h->len[i] ? (uint16_t)next[h->len[i]]++ : 0;
    for (unsigned q = 0; q < (1u << QBITS); ++q) {
        uint32_t bf = (uint32_t)q << (16 - QBITS);
        unsigned l = 1;
        while (l < 15 && bf >= h->lim[l]) ++l;
        if (l > QBITS) { h->quick[q] = 0; continue; }
        uint32_t idx = h->pos[l] + ((bf - h->lim[l - 1]) >> (16 - l));
        h->quick[q] = (uint16_t)(l << 12 | (idx < n ? h->sym[idx] : h->sym[0]));
    }
}

/* the symbol the 16 bits bf (high first) begin with; its code's length in *l (as RAR's decoder reads: a code past the
 * table's end reads as the table's first symbol) */
static inline unsigned huff_get(const huff *h, uint32_t bf, unsigned *l)
{
    bf &= 0xfffe;
    uint16_t q = h->quick[bf >> (16 - QBITS)];
    if (q) { *l = q >> 12; return q & 0xfff; }
    unsigned b = QBITS + 1;
    while (b < 15 && bf >= h->lim[b]) ++b;
    *l = b;
    uint32_t idx = h->pos[b] + ((bf - h->lim[b - 1]) >> (16 - b));
    return h->sym[idx < h->n ? idx : 0];
}

/* ---- bits ---------------------------------------------------------------------------------------------------------- */

typedef struct bitw { uint8_t *p; size_t n, cap; uint64_t acc; unsigned na; int fail; } bitw;

static void bw_spill(bitw *w)
{
    while (w->na >= 8) {
        if (w->n == w->cap) {
            size_t c = w->cap ? w->cap * 2 : 4096;
            uint8_t *q = realloc(w->p, c);
            if (!q) { w->fail = 1; w->na = 0; w->n = 0; return; }
            w->p = q; w->cap = c;
        }
        w->p[w->n++] = (uint8_t)(w->acc >> (w->na - 8));
        w->na -= 8;
    }
}
static inline void bw_put(bitw *w, uint32_t v, unsigned n)
{
    if (!n) return;
    w->acc = (w->acc << n) | (v & (n >= 32 ? 0xffffffffu : ((1u << n) - 1)));
    w->na += n;
    if (w->na >= 40) bw_spill(w);
}
static uint64_t bw_bits(const bitw *w) { return (uint64_t)w->n * 8 + w->na; }
static void bw_pad(bitw *w) { bw_spill(w); if (w->na) bw_put(w, 0, 8 - w->na); bw_spill(w); }
static void bw_reset(bitw *w) { w->n = 0; w->na = 0; w->acc = 0; w->fail = 0; }

/* the decoder's bit reader over a file's packed bytes */
typedef struct bitr {
    r3_input *in;
    uint64_t left;           /* packed bytes not yet in buf */
    uint8_t *buf;
    size_t cap, len, at;     /* buf[0, len) holds bytes; past len: zeros; at: the next bit's byte */
    unsigned bit;
    uint64_t base;           /* buf[0]'s offset in the file's packed bytes */
    int fail;
    bitw *keep;              /* when set, every consumed bit is copied here */
} bitr;

static void br_fill(bitr *b)
{
    if (b->len - b->at >= 64 || !b->left) return;
    /* (the 8 bytes before the reader stay: a PPM block's record takes its last four) */
    size_t back = b->at < 8 ? b->at : 8, keep = b->len - b->at + back;
    memmove(b->buf, b->buf + b->at - back, keep);
    b->base += b->at - back;
    b->len = keep;
    b->at = back;
    size_t want = b->cap - 16 - keep;
    if (want > b->left) want = (size_t)b->left;
    if (want && b->in->read(b->in->ctx, b->buf + keep, want) != 0) { b->fail = 1; want = 0; b->left = 0; }
    b->len += want;
    b->left -= want;
    memset(b->buf + b->len, 0, 16);
}

static inline uint32_t br_peek16(bitr *b)
{
    if (b->len - b->at < 4) br_fill(b);
    const uint8_t *p = b->buf + b->at;
    uint32_t v = (uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2];
    return (v >> (8 - b->bit)) & 0xffff;
}

static inline void br_skip(bitr *b, unsigned n)   /* n <= 16 */
{
    if (b->keep && n) bw_put(b->keep, br_peek16(b) >> (16 - n), n);
    b->bit += n;
    b->at += b->bit >> 3;
    b->bit &= 7;
}
static inline uint32_t br_get(bitr *b, unsigned n) { uint32_t v = br_peek16(b) >> (16 - n); br_skip(b, n); return v; }
static inline uint64_t br_pos(const bitr *b) { return (b->base + b->at) * 8 + b->bit; }
static inline int br_byte(bitr *b)   /* PPM's byte reader: the next whole byte (the reader is byte aligned) */
{
    if (b->len - b->at < 4) br_fill(b);
    if (b->keep) bw_put(b->keep, b->buf[b->at], 8);
    return b->buf[b->at++];
}

/* the rebuild's reader over kept bits */
typedef struct kbr { const uint8_t *p; size_t n; uint64_t bit, end; } kbr;
static inline uint32_t kb_peek16(const kbr *r)
{
    size_t at = (size_t)(r->bit >> 3);
    uint32_t v = 0;
    if (at + 3 <= r->n) v = (uint32_t)r->p[at] << 16 | (uint32_t)r->p[at + 1] << 8 | r->p[at + 2];
    else for (int i = 0; i < 3; ++i) v = v << 8 | (at + (size_t)i < r->n ? r->p[at + i] : 0);
    return (v >> (8 - (r->bit & 7))) & 0xffff;
}

/* ---- filters ------------------------------------------------------------------------------------------------------- */

static int filter_e8(uint8_t *d, size_t n, uint32_t off, int e9, int inverse)
{
    if (n < 4 || n > VM_MEMSIZE) return -1;
    const uint32_t fsize = 0x1000000;
    const uint8_t cmp2 = e9 ? 0xe9 : 0xe8;
    for (uint32_t cur = 0; cur < n - 4;) {
        uint8_t c = d[cur++];
        if (c != 0xe8 && c != cmp2) continue;
        uint32_t o = cur + off;
        uint8_t *a = d + cur;
        uint32_t addr = (uint32_t)a[0] | (uint32_t)a[1] << 8 | (uint32_t)a[2] << 16 | (uint32_t)a[3] << 24, na = addr;
        if (!inverse) {
            if (addr & 0x80000000u) { if (!((addr + o) & 0x80000000u)) na = addr + fsize; }
            else if ((addr - fsize) & 0x80000000u) na = addr - o;
        } else {
            /* the decoder's map is one to one: the value it maps to addr */
            uint32_t c1 = addr + o, c2 = addr - fsize;
            if (!(c1 & 0x80000000u) && ((c1 - fsize) & 0x80000000u)) na = c1;
            else if ((c2 & 0x80000000u) && !((c2 + o) & 0x80000000u)) na = c2;
            uint32_t f = na;
            if (na & 0x80000000u) { if (!((na + o) & 0x80000000u)) f = na + fsize; }
            else if ((na - fsize) & 0x80000000u) f = na - o;
            if (f != addr) return -1;
        }
        a[0] = (uint8_t)na; a[1] = (uint8_t)(na >> 8); a[2] = (uint8_t)(na >> 16); a[3] = (uint8_t)(na >> 24);
        cur += 4;
    }
    return 0;
}

static uint32_t it_get(const uint8_t *d, unsigned pos, unsigned n)
{
    unsigned in = pos >> 3, sh = pos & 7;
    uint32_t v = (uint32_t)d[in] | (uint32_t)d[in + 1] << 8 | (uint32_t)d[in + 2] << 16 | (uint32_t)d[in + 3] << 24;
    return (v >> sh) & (0xffffffffu >> (32 - n));
}
static void it_set(uint8_t *d, uint32_t bits, unsigned pos, unsigned n)
{
    unsigned in = pos >> 3, sh = pos & 7;
    uint32_t keep = ~((0xffffffffu >> (32 - n)) << sh);
    bits <<= sh;
    for (unsigned i = 0; i < 4; ++i) { d[in + i] = (uint8_t)((d[in + i] & keep) | bits); keep = keep >> 8 | 0xff000000u; bits >>= 8; }
}

static int filter_itanium(uint8_t *d, size_t n, uint32_t off, int inverse)
{
    static const uint8_t masks[16] = { 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0 };
    if (n < 21 || n > VM_MEMSIZE) return -1;
    off >>= 4;
    for (size_t cur = 0; cur < n - 21; cur += 16, d += 16, ++off) {
        int b = (d[0] & 0x1f) - 0x10;
        if (b < 0) continue;
        uint8_t m = masks[b];
        for (unsigned i = 0; i <= 2; ++i)
            if (m & (1u << i)) {
                unsigned sp = i * 41 + 5;
                if (it_get(d, sp + 37, 4) == 5) {
                    uint32_t o = it_get(d, sp + 13, 20);
                    it_set(d, (inverse ? o + off : o - off) & 0xfffff, sp + 13, 20);
                }
            }
    }
    return 0;
}

static int filter_delta(uint8_t *d, size_t n, uint32_t ch, int inverse)
{
    if (!ch || n > VM_MEMSIZE / 2) return -1;
    uint8_t *t = malloc(n ? n : 1);
    if (!t) return -1;
    size_t src = 0;
    for (uint32_t c = 0; c < ch; ++c) {
        uint8_t prev = 0;
        for (size_t i = c; i < n; i += ch) {
            if (!inverse) { prev = (uint8_t)(prev - d[src++]); t[i] = prev; }
            else { t[src++] = (uint8_t)(prev - d[i]); prev = d[i]; }
        }
    }
    memcpy(d, t, n);
    free(t);
    return 0;
}

static int filter_rgb(uint8_t *d, size_t n, uint32_t w0, uint32_t posr, int inverse)
{
    if (n > VM_MEMSIZE / 2 || n < 3 || w0 < 3 || w0 - 3 > n || posr > 2) return -1;
    uint32_t width = w0 - 3;
    uint8_t *dst = malloc(n);
    if (!dst) return -1;
    if (inverse) {
        memcpy(dst, d, n);
        for (size_t i = posr; i + 2 < n; i += 3) { uint8_t g = dst[i + 1]; dst[i] = (uint8_t)(dst[i] - g); dst[i + 2] = (uint8_t)(dst[i + 2] - g); }
    }
    size_t src = 0;
    uint8_t *srcd = inverse ? d : NULL;
    uint8_t *tmp = NULL;
    if (!inverse) { tmp = malloc(n); if (!tmp) { free(dst); return -1; } memcpy(tmp, d, n); srcd = tmp; }
    for (unsigned c = 0; c < 3; ++c) {
        unsigned prev = 0;
        for (size_t i = c; i < n; i += 3) {
            unsigned pred;
            if (i >= width + 3) {
                unsigned up = dst[i - width], ul = dst[i - width - 3];
                pred = prev + up - ul;
                int pa = abs((int)(pred - prev)), pb = abs((int)(pred - up)), pc = abs((int)(pred - ul));
                if (pa <= pb && pa <= pc) pred = prev;
                else if (pb <= pc) pred = up;
                else pred = ul;
            } else pred = prev;
            if (!inverse) { dst[i] = (uint8_t)(pred - srcd[src++]); prev = dst[i]; }
            else { srcd[src++] = (uint8_t)(pred - dst[i]); prev = dst[i]; }
        }
    }
    if (!inverse) {
        for (size_t i = posr; i + 2 < n; i += 3) { uint8_t g = dst[i + 1]; dst[i] = (uint8_t)(dst[i] + g); dst[i + 2] = (uint8_t)(dst[i + 2] + g); }
        memcpy(d, dst, n);
    }
    free(tmp);
    free(dst);
    return 0;
}

static int filter_audio(uint8_t *d, size_t n, uint32_t ch, int inverse)
{
    if (!ch || ch > 128 || n > VM_MEMSIZE / 2) return -1;
    uint8_t *t = malloc(n ? n : 1);
    if (!t) return -1;
    size_t src = 0;
    for (uint32_t c = 0; c < ch; ++c) {
        unsigned prevb = 0, dif[7] = { 0 };
        int prevd = 0, d1 = 0, d2 = 0, d3, k1 = 0, k2 = 0, k3 = 0;
        for (size_t i = c, cnt = 0; i < n; i += ch, ++cnt) {
            d3 = d2; d2 = prevd - d1; d1 = prevd;
            unsigned pred = 8 * prevb + (unsigned)(k1 * d1 + k2 * d2 + k3 * d3);
            pred = (pred >> 3) & 0xff;
            unsigned cur, out;
            if (!inverse) { cur = d[src++]; out = (pred - cur) & 0xff; t[i] = (uint8_t)out; }
            else { out = d[i]; cur = (pred - out) & 0xff; t[src++] = (uint8_t)cur; }
            prevd = (signed char)(out - prevb);
            prevb = out;
            int dd = ((signed char)cur) * 8;
            dif[0] += (unsigned)abs(dd); dif[1] += (unsigned)abs(dd - d1); dif[2] += (unsigned)abs(dd + d1); dif[3] += (unsigned)abs(dd - d2);
            dif[4] += (unsigned)abs(dd + d2); dif[5] += (unsigned)abs(dd - d3); dif[6] += (unsigned)abs(dd + d3);
            if (!(cnt & 0x1f)) {
                unsigned mind = dif[0], num = 0;
                dif[0] = 0;
                for (unsigned j = 1; j < 7; ++j) { if (dif[j] < mind) { mind = dif[j]; num = j; } dif[j] = 0; }
                switch (num) {
                case 1: if (k1 >= -16) k1--; break;
                case 2: if (k1 < 16) k1++; break;
                case 3: if (k2 >= -16) k2--; break;
                case 4: if (k2 < 16) k2++; break;
                case 5: if (k3 >= -16) k3--; break;
                case 6: if (k3 < 16) k3++; break;
                }
            }
        }
    }
    memcpy(d, t, n);
    free(t);
    return 0;
}

static int run_filter(int kind, uint8_t *d, size_t n, uint32_t p0, uint32_t p1, int inverse)
{
    switch (kind) {
    case R3F_E8: return filter_e8(d, n, p0, 0, inverse);
    case R3F_E8E9: return filter_e8(d, n, p0, 1, inverse);
    case R3F_ITANIUM: return filter_itanium(d, n, p0, inverse);
    case R3F_DELTA: return filter_delta(d, n, p0, inverse);
    case R3F_RGB: return filter_rgb(d, n, p0, p1, inverse);
    case R3F_AUDIO: return filter_audio(d, n, p0, inverse);
    }
    return -1;
}

int r3_filter(int kind, uint8_t *data, size_t n, uint32_t p0, uint32_t p1) { return run_filter(kind, data, n, p0, p1, 0); }
int r3_unfilter(int kind, uint8_t *data, size_t n, uint32_t p0, uint32_t p1) { return run_filter(kind, data, n, p0, p1, 1); }

/* the standard programs, by their code's length and CRC-32 */
static int std_filter(const uint8_t *code, size_t n)
{
    static const struct { uint32_t len, crc; int kind; } L[] = {
        { 53, 0xad576887u, R3F_E8 }, { 57, 0x3cd7e57eu, R3F_E8E9 }, { 120, 0x3769893fu, R3F_ITANIUM },
        { 29, 0x0e06077du, R3F_DELTA }, { 149, 0x1c2c5dc8u, R3F_RGB }, { 216, 0xbc85e701u, R3F_AUDIO },
    };
    uint32_t crc = (uint32_t)crc32(0, code, (uInt)n);
    for (size_t i = 0; i < sizeof L / sizeof L[0]; ++i) if (L[i].len == n && L[i].crc == crc) return L[i].kind;
    return 0;
}

/* a filter definition's reader (high bits first; past its end: zeros) */
typedef struct vmr { const uint8_t *p; size_t n; size_t bit; } vmr;
static uint32_t vm_peek16(const vmr *r)
{
    size_t at = r->bit >> 3;
    uint32_t v = 0;
    for (int i = 0; i < 3; ++i) v = v << 8 | (at + (size_t)i < r->n ? r->p[at + i] : 0);
    return (v >> (8 - (r->bit & 7))) & 0xffff;
}
static uint32_t vm_data(vmr *r)
{
    uint32_t d = vm_peek16(r);
    switch (d & 0xc000) {
    case 0: r->bit += 6; return (d >> 10) & 0xf;
    case 0x4000:
        if (!(d & 0x3c00)) { r->bit += 14; return 0xffffff00u | ((d >> 2) & 0xff); }
        r->bit += 10; return (d >> 6) & 0xff;
    case 0x8000: r->bit += 2; d = vm_peek16(r); r->bit += 16; return d;
    default: {
        r->bit += 2;
        uint32_t hi = vm_peek16(r);
        r->bit += 16;
        uint32_t lo = vm_peek16(r);
        r->bit += 16;
        return hi << 16 | lo;
    }
    }
}

/* ---- the decoder --------------------------------------------------------------------------------------------------- */

typedef struct fdef { int kind; uint32_t lastlen, execs; } fdef;
typedef struct finst {         /* a filter over a block of the window */
    uint64_t start, len;       /* in the group's output */
    int kind;
    uint32_t p0, p1;           /* parameters (E8, E8E9, Itanium: the file offset) */
    int invertible, transform;
} finst;

typedef struct snap {          /* the state a unit begins from */
    uint64_t bit;              /* its first bit in the file's packed stream */
    uint64_t out;              /* its output position in the file */
    uint32_t lastlen, prevlow, lowrep;
    int tables_pending;
    uint32_t tgen;             /* the tables' generation */
    uint8_t carry;             /* the packed byte's bits before `bit` (bit & 7 of them, low) */
} snap;

typedef struct xlit { uint64_t ord, out; uint32_t inst; uint8_t v; } xlit;

struct r3_dec {
    uint32_t dict;
    uint8_t *win;
    size_t wsize, wmask;
    uint64_t pos, flushed, file_start, file_unp;
    r3_sink *sink;
    uint8_t tables[HT], prev_tables[HT];
    uint32_t tgen;
    int tables_read, started, ppm_mode;
    huff hmain, hdist, hlow, hlen, hbc;
    uint32_t olddist[4], lastdist, lastlen, prevlow, lowrep;
    fdef fd[MAX_FILTERS + 1]; size_t nfd;
    uint32_t lastfilter;
    finst *fi; size_t nfi, cfi;          /* instances not yet run, by start */
    uint8_t *fbuf, *ftmp;
    r3ppm *ppm;
    int esc;
    bitr *br;
    /* recording */
    int record;
    uint64_t target;
    r3_stats st;
    snap us, last_ok;
    uint8_t us_tables[HT];
    uint64_t u_in_at;
    uint32_t u_skip;
    bitw kept;
    uint8_t *runs; size_t nruns, cruns;
    uint64_t run, ntok, lits;
    xlit *xl; size_t nxl, cxl;
    finst *uf; size_t nuf, cuf;
    size_t ucur;                       /* the instance the last literal in a block was in */
    int have_ok;
    uint64_t tok_kept_at;              /* the kept bits' length when the last item began */
    int last_item_lit;
    uint8_t last_lit;
    uint8_t *rec; size_t nrec, crec;
    uint8_t *rec2; size_t nrec2, crec2;
};

const r3_stats *r3_stats_of(const r3_dec *d) { return &d->st; }

r3_dec *r3_new(uint32_t dict, int record, uint64_t unit_target)
{
    if (dict < (64u << 10)) dict = 64u << 10;
    if (dict > (4u << 20)) return NULL;
    r3_dec *d = calloc(1, sizeof *d);
    if (!d) return NULL;
    d->dict = dict;
    size_t w = 1;
    while (w < (size_t)dict + 4 * VM_MEMSIZE) w <<= 1;
    d->wsize = w;
    d->wmask = w - 1;
    d->win = calloc(w, 1);
    d->fbuf = malloc(VM_MEMSIZE + 64);
    d->ftmp = malloc(VM_MEMSIZE + 64);
    d->record = record;
    d->target = unit_target ? unit_target : (8u << 20);
    if (d->target > R3_MAX_UNIT / 2) d->target = R3_MAX_UNIT / 2;
    if (!d->win || !d->fbuf || !d->ftmp) { r3_free(d); return NULL; }
    return d;
}

void r3_free(r3_dec *d)
{
    if (!d) return;
    free(d->win); free(d->fbuf); free(d->ftmp); free(d->fi);
    free(d->kept.p); free(d->runs); free(d->xl); free(d->uf); free(d->rec); free(d->rec2);
    if (d->ppm) r3ppm_free(d->ppm);
    free(d);
}

static void make_tables(r3_dec *d)
{
    huff_make(&d->hmain, d->tables, NC);
    huff_make(&d->hdist, d->tables + NC, DC);
    huff_make(&d->hlow, d->tables + NC + DC, LDC);
    huff_make(&d->hlen, d->tables + NC + DC + LDC, RC);
}

/* RAR's table coding, over any bit source: align, then (unless a PPM block begins: return 1) the tables. 0: read, -1: not */
#define READ_TABLES(PEEK, SKIP, ALIGN, FAILED, STOP, tables, hbc, ret)                                                           \
    do {                                                                                                                     \
        ALIGN;                                                                                                               \
        if (STOP) { ret = 1; break; }                                                                                        \
        uint32_t bf_ = PEEK;                                                                                                 \
        if (bf_ & 0x8000) { ret = 1; break; }                                                                                \
        if (!(bf_ & 0x4000)) memset(tables, 0, HT);                                                                          \
        SKIP(2);                                                                                                             \
        uint8_t bl_[BC];                                                                                                     \
        for (unsigned i_ = 0; i_ < BC;) {                                                                                    \
            unsigned l_ = PEEK >> 12; SKIP(4);                                                                               \
            if (l_ == 15) {                                                                                                  \
                unsigned z_ = PEEK >> 12; SKIP(4);                                                                           \
                if (!z_) bl_[i_++] = 15;                                                                                     \
                else { z_ += 2; while (z_-- > 0 && i_ < BC) bl_[i_++] = 0; }                                                 \
            } else bl_[i_++] = (uint8_t)l_;                                                                                  \
        }                                                                                                                    \
        huff_make(hbc, bl_, BC);                                                                                             \
        uint8_t t_[HT];                                                                                                      \
        ret = 0;                                                                                                             \
        for (unsigned i_ = 0; i_ < HT;) {                                                                                    \
            unsigned l_, s_ = huff_get(hbc, PEEK, &l_);                                                                      \
            SKIP(l_);                                                                                                        \
            if (s_ < 16) { t_[i_] = (uint8_t)((s_ + tables[i_]) & 0xf); ++i_; }                                              \
            else if (s_ < 18) {                                                                                              \
                unsigned n_;                                                                                                 \
                if (s_ == 16) { n_ = (PEEK >> 13) + 3; SKIP(3); } else { n_ = (PEEK >> 9) + 11; SKIP(7); }                   \
                if (!i_) { ret = -1; break; }                                                                                \
                while (n_-- > 0 && i_ < HT) { t_[i_] = t_[i_ - 1]; ++i_; }                                                   \
            } else {                                                                                                         \
                unsigned n_;                                                                                                 \
                if (s_ == 18) { n_ = (PEEK >> 13) + 3; SKIP(3); } else { n_ = (PEEK >> 9) + 11; SKIP(7); }                   \
                while (n_-- > 0 && i_ < HT) t_[i_++] = 0;                                                                    \
            }                                                                                                                \
            if (FAILED) { ret = -1; break; }                                                                                 \
        }                                                                                                                    \
        if (!ret) memcpy(tables, t_, HT);                                                                                    \
    } while (0)

static int dec_tables(r3_dec *d, bitr *b)
{
    int ret;
    memcpy(d->prev_tables, d->tables, HT);
#define DPEEK br_peek16(b)
#define DSKIP(n) br_skip(b, (n))
#define DALIGN br_skip(b, (8 - b->bit) & 7)
    READ_TABLES(DPEEK, DSKIP, DALIGN, b->fail, 0, d->tables, &d->hbc, ret);
#undef DPEEK
#undef DSKIP
#undef DALIGN
    if (ret == 0) {
        d->tgen++; d->tables_read = 1; d->st.tables++; make_tables(d);
        d->prevlow = 0; d->lowrep = 0;   /* a table read starts the low distances again */
    }
    return ret;
}

static int out_file(r3_dec *d, const uint8_t *p, size_t n, uint64_t at)
{
    uint64_t fs = d->file_start, fe = d->file_start + d->file_unp;
    if (at + n <= fs || at >= fe) return 0;
    if (at < fs) { p += fs - at; n -= (size_t)(fs - at); at = fs; }
    if (at + n > fe) n = (size_t)(fe - at);
    return n ? d->sink->out(d->sink->ctx, p, n) : 0;
}

/* writes the output up to the first filter block not run yet, and runs every block that is whole (all: the file ends) */
static int flush(r3_dec *d, int all, char *err, size_t errlen)
{
    for (;;) {
        uint64_t upto = d->pos;
        if (d->nfi && d->fi[0].start < upto) upto = d->fi[0].start;
        while (d->flushed < upto) {
            size_t o = (size_t)(d->flushed & d->wmask), n = d->wsize - o;
            if (n > upto - d->flushed) n = (size_t)(upto - d->flushed);
            if (out_file(d, d->win + o, n, d->flushed)) { seterr(err, errlen, "rar3: the output does not write"); return -1; }
            d->flushed += n;
        }
        if (!d->nfi) return 0;
        finst *f = &d->fi[0];
        if (f->start + f->len > d->pos) {
            if (!all) return 0;
            /* the file ends inside a block: it is not run (its bytes go out as they are) */
            if (d->nfi > 1) memmove(d->fi, d->fi + 1, (d->nfi - 1) * sizeof *d->fi);
            d->nfi--;
            continue;
        }
        if (f->start < d->flushed) { seterr(err, errlen, "rar3: a filter's block begins before what is written"); return -1; }
        size_t n = (size_t)f->len, k = 0;
        for (size_t i = 0; i < n; ++i) d->fbuf[i] = d->win[(f->start + i) & d->wmask];
        while (k < d->nfi && d->fi[k].start == f->start && d->fi[k].len == f->len) {
            if (run_filter(d->fi[k].kind, d->fbuf, n, d->fi[k].p0, d->fi[k].p1, 0)) { seterr(err, errlen, "rar3: a filter's parameters do not fit"); return -1; }
            ++k;
        }
        if (d->record) {   /* invertible: the inverses (last first) give the window's bytes back */
            memcpy(d->ftmp, d->fbuf, n);
            int ok = 1;
            for (size_t j = k; j-- > 0 && ok;) ok = run_filter(d->fi[j].kind, d->ftmp, n, d->fi[j].p0, d->fi[j].p1, 1) == 0;
            for (size_t i = 0; ok && i < n; ++i) ok = d->ftmp[i] == d->win[(f->start + i) & d->wmask];
            for (size_t j = 0; j < d->nuf; ++j)
                if (d->uf[j].start == f->start && d->uf[j].len == f->len) d->uf[j].invertible = ok;
        }
        if (out_file(d, d->fbuf, n, f->start)) { seterr(err, errlen, "rar3: the output does not write"); return -1; }
        d->flushed = f->start + n;
        if (d->nfi > k) memmove(d->fi, d->fi + k, (d->nfi - k) * sizeof *d->fi);
        d->nfi -= k;
        d->st.filters += k;
    }
}

static inline void put_byte(r3_dec *d, uint8_t c) { d->win[d->pos & d->wmask] = c; d->pos++; }

static inline void copy_match(r3_dec *d, uint32_t len, uint32_t dist)
{
    uint64_t src = d->pos - dist;
    if (dist > d->pos) {   /* before the group's start: the window's zeros */
        for (uint32_t i = 0; i < len; ++i) { d->win[d->pos & d->wmask] = (src + i) >= ((uint64_t)1 << 63) ? 0 : d->win[(src + i) & d->wmask]; d->pos++; }
        return;
    }
    size_t s = (size_t)(src & d->wmask), t = (size_t)(d->pos & d->wmask);
    if (dist >= len && s + len <= d->wsize && t + len <= d->wsize) memcpy(d->win + t, d->win + s, len);
    else for (uint32_t i = 0; i < len; ++i) d->win[(t + i) & d->wmask] = d->win[(s + i) & d->wmask];
    d->pos += len;
}

/* a filter definition: its first byte and code; at: the output position where it is read */
static int add_filter(r3_dec *d, unsigned first, const uint8_t *code, size_t n, char *err, size_t errlen)
{
    vmr r = { code, n, 0 };
    uint32_t fpos;
    if (first & 0x80) {
        fpos = vm_data(&r);
        if (fpos == 0) { d->nfd = 0; d->nfi = 0; } else fpos--;
    } else fpos = d->lastfilter;
    if (fpos > d->nfd || fpos >= MAX_FILTERS) { seterr(err, errlen, "rar3: a filter number past the defined ones"); return -1; }
    d->lastfilter = fpos;
    int isnew = fpos == d->nfd;
    if (isnew) { d->fd[fpos].kind = 0; d->fd[fpos].lastlen = 0; d->fd[fpos].execs = 0; d->nfd++; }
    else d->fd[fpos].execs++;
    uint32_t bstart = vm_data(&r);
    if (first & 0x40) bstart += 258;
    uint32_t blen;
    if (first & 0x20) { blen = vm_data(&r); d->fd[fpos].lastlen = blen; }
    else blen = d->fd[fpos].lastlen;
    uint32_t R[7] = { 0, 0, 0, 0, 0, 0, 0 };
    R[4] = blen; R[5] = d->fd[fpos].execs;
    if (first & 0x10) {
        uint32_t mask = vm_peek16(&r) >> 9;
        r.bit += 7;
        for (int i = 0; i < 7; ++i) if (mask & (1u << i)) R[i] = vm_data(&r);
    }
    if (isnew) {
        uint32_t csize = vm_data(&r);
        if (csize == 0 || csize >= 0x10000 || r.bit / 8 + csize > n + 3) { seterr(err, errlen, "rar3: a filter's program does not read"); return -1; }
        uint8_t *c = malloc(csize);
        if (!c) { seterr(err, errlen, "rar3: out of memory"); return -1; }
        for (uint32_t i = 0; i < csize; ++i) { c[i] = (uint8_t)(vm_peek16(&r) >> 8); r.bit += 8; }
        uint8_t x = 0;
        for (uint32_t i = 1; i < csize; ++i) x ^= c[i];
        d->fd[fpos].kind = x == c[0] ? std_filter(c, csize) : 0;
        free(c);
    }
    if (first & 0x08) {   /* data for the program: the standard ones read none */
        uint32_t dsize = vm_data(&r);
        if (dsize > VM_GLOBALSIZE - VM_FIXEDGLOBALSIZE) { seterr(err, errlen, "rar3: a filter's data does not fit"); return -1; }
    }
    int kind = d->fd[fpos].kind;
    if (!kind) { seterr(err, errlen, "rar3: a filter program that is not one of the standard ones"); return -1; }
    if (blen > VM_MEMSIZE || (kind >= R3F_DELTA && blen > VM_MEMSIZE / 2)) { seterr(err, errlen, "rar3: a filter's block is too long"); return -1; }
    finst f;
    memset(&f, 0, sizeof f);
    f.start = d->pos + bstart;
    f.len = blen;
    f.kind = kind;
    f.invertible = 1;
    f.p0 = (kind == R3F_E8 || kind == R3F_E8E9 || kind == R3F_ITANIUM) ? (uint32_t)(f.start - d->file_start) : R[0];
    f.p1 = R[1];
    if (d->nfi == d->cfi) {
        size_t c = d->cfi ? d->cfi * 2 : 16;
        finst *q = realloc(d->fi, c * sizeof *q);
        if (!q) { seterr(err, errlen, "rar3: out of memory"); return -1; }
        d->fi = q; d->cfi = c;
    }
    if (d->nfi >= 8192) { seterr(err, errlen, "rar3: too many filters waiting"); return -1; }
    /* in order of start (a later instance with the same block runs after) */
    size_t i = d->nfi;
    while (i > 0 && d->fi[i - 1].start > f.start) { d->fi[i] = d->fi[i - 1]; --i; }
    d->fi[i] = f;
    d->nfi++;
    if (f.start < d->flushed) { seterr(err, errlen, "rar3: a filter's block begins before what is written"); return -1; }
    if (d->record) {
        if (d->nuf == d->cuf) {
            size_t c = d->cuf ? d->cuf * 2 : 16;
            finst *q = realloc(d->uf, c * sizeof *q);
            if (!q) { seterr(err, errlen, "rar3: out of memory"); return -1; }
            d->uf = q; d->cuf = c;
        }
        d->uf[d->nuf++] = f;
    }
    return 0;
}

/* ---- recording ----------------------------------------------------------------------------------------------------- */

static int grow(uint8_t **p, size_t *cap, size_t need)
{
    if (need <= *cap) return 0;
    size_t c = *cap ? *cap : 4096;
    while (c < need) c *= 2;
    uint8_t *q = realloc(*p, c);
    if (!q) return -1;
    *p = q; *cap = c;
    return 0;
}

static inline int put_v(uint8_t **p, size_t *n, size_t *cap, uint64_t v)
{
    if (*cap - *n < 10 && grow(p, cap, *n + 10)) return -1;
    while (v >= 0x80) { (*p)[(*n)++] = (uint8_t)(v | 0x80); v >>= 7; }
    (*p)[(*n)++] = (uint8_t)v;
    return 0;
}

static void snap_now(r3_dec *d, snap *s, bitr *b)
{
    s->bit = br_pos(b);
    s->out = d->pos - d->file_start;
    s->lastlen = d->lastlen; s->prevlow = d->prevlow; s->lowrep = d->lowrep;
    s->tables_pending = !d->tables_read;
    s->tgen = d->tgen;
    if (b->len - b->at < 4) br_fill(b);
    s->carry = b->bit ? (uint8_t)(b->buf[b->at] >> (8 - b->bit)) : 0;
}

static void unit_begin(r3_dec *d, const snap *s, const uint8_t *tables, uint64_t in_at)
{
    d->us = *s;
    memcpy(d->us_tables, tables, HT);
    d->u_in_at = in_at;
    d->u_skip = (uint32_t)(in_at - s->bit / 8);
    bw_reset(&d->kept);
    d->nruns = 0; d->run = 0; d->ntok = 0; d->lits = 0; d->nxl = 0;
    /* the instances not run yet touch this unit too */
    d->nuf = 0;
    if (d->nfi > d->cuf) {
        finst *q = realloc(d->uf, d->nfi * sizeof *q);
        if (!q) { d->kept.fail = 1; return; }
        d->uf = q; d->cuf = d->nfi;
    }
    if (d->nfi) memcpy(d->uf, d->fi, d->nfi * sizeof *d->fi);
    d->nuf = d->nfi;
    d->ucur = 0;
    d->have_ok = 0;
}

static inline void rec_literal(r3_dec *d, uint8_t c)
{
    d->run++;
    d->lits++;
    if (!d->nuf) return;
    /* (instances come mostly in order: the last one hit first) */
    size_t i0 = d->ucur < d->nuf ? d->ucur : 0;
    for (size_t k = 0; k < d->nuf; ++k) {
        size_t i = i0 + k < d->nuf ? i0 + k : i0 + k - d->nuf;
        if (d->pos >= d->uf[i].start && d->pos < d->uf[i].start + d->uf[i].len) {
            d->ucur = i;
            if (d->nxl == d->cxl) {
                size_t c2 = d->cxl ? d->cxl * 2 : 1024;
                xlit *q = realloc(d->xl, c2 * sizeof *q);
                if (!q) { d->kept.fail = 1; return; }
                d->xl = q; d->cxl = c2;
            }
            d->xl[d->nxl++] = (xlit){ d->lits - 1, d->pos, (uint32_t)i, c };
            break;
        }
    }
}

static inline void rec_token(r3_dec *d, bitr *b)
{
    if (put_v(&d->runs, &d->nruns, &d->cruns, d->run)) d->kept.fail = 1;
    d->run = 0;
    d->ntok++;
    b->keep = &d->kept;
}

/* the unit ends: in_end its packed end (exclusive), out_end its content's end (file offsets); flags bit 2: it ends in
 * the alignment before a PPM block. The record is given to the sink with the unit. */
static int unit_end(r3_dec *d, uint64_t in_end, uint64_t out_end, int ppm_next, char *err, size_t errlen)
{
    if (d->kept.fail) { seterr(err, errlen, "rar3: out of memory"); return -1; }
    if (out_end - d->us.out > R3_MAX_UNIT || in_end - d->u_in_at > R3_MAX_UNIT) { seterr(err, errlen, "rar3: a unit larger than %u bytes", R3_MAX_UNIT); return -1; }
    uint64_t c0 = d->us.out + d->file_start, c1 = out_end + d->file_start;
    size_t nt = 0;
    for (size_t i = 0; i < d->nuf; ++i) {
        finst *f = &d->uf[i];
        /* a transform: inside the content, run (so checked) and invertible, alone on its block or with the same block */
        f->transform = f->start >= c0 && f->start + f->len <= c1 && f->invertible && f->start + f->len <= d->flushed;
        for (size_t j = 0; j < d->nuf && f->transform; ++j)
            if (j != i && d->uf[j].start < f->start + f->len && f->start < d->uf[j].start + d->uf[j].len &&
                (d->uf[j].start != f->start || d->uf[j].len != f->len)) f->transform = 0;
        nt += f->transform;
    }
    for (size_t i = 0; i < d->nuf; ++i)   /* an instance on the same block as one that is not a transform is not one */
        for (size_t j = 0; j < d->nuf; ++j)
            if (d->uf[i].transform && !d->uf[j].transform && d->uf[j].start == d->uf[i].start && d->uf[j].len == d->uf[i].len) { d->uf[i].transform = 0; nt--; }
    /* explicit literals: in a block that is not a transform */
    size_t nx = 0;
    for (size_t i = 0; i < d->nxl; ++i) {
        int keep = 1;
        uint32_t j0 = d->xl[i].inst;
        if (j0 < d->nuf && d->uf[j0].transform && d->xl[i].out >= d->uf[j0].start && d->xl[i].out < d->uf[j0].start + d->uf[j0].len) keep = 0;
        else
            for (size_t j = 0; j < d->nuf && keep; ++j)
                if (d->uf[j].transform && d->xl[i].out >= d->uf[j].start && d->xl[i].out < d->uf[j].start + d->uf[j].len) keep = 0;
        /* a literal past the content (it begins the next unit) is explicit whatever block it is in */
        if (d->xl[i].out >= c1) keep = 1;
        if (keep) d->xl[nx++] = d->xl[i];
    }
    d->nxl = nx;
    uint64_t kbits = bw_bits(&d->kept);
    bw_pad(&d->kept);
    if (d->kept.fail) { seterr(err, errlen, "rar3: out of memory"); return -1; }
    d->nrec = 0;
    int fail = grow(&d->rec, &d->crec, 64 + HT + d->nruns + d->kept.n + 24 * (nt + d->nxl));
    if (fail) { seterr(err, errlen, "rar3: out of memory"); return -1; }
    uint8_t *R = d->rec;
    size_t k = 0;
#define V(x) do { uint64_t v_ = (uint64_t)(x); while (v_ >= 0x80) { R[k++] = (uint8_t)(v_ | 0x80); v_ >>= 7; } R[k++] = (uint8_t)v_; } while (0)
    R[k++] = 'R'; R[k++] = '3'; R[k++] = 1;
    V((d->us.tables_pending ? 1 : 0) | 2 | (ppm_next ? 4 : 0));
    V(d->us.bit & 7);
    R[k++] = d->us.carry;
    V(d->u_skip);
    V(d->us.lastlen); V(d->us.prevlow); V(d->us.lowrep);
    for (unsigned i = 0; i < HT; i += 2) R[k++] = (uint8_t)(d->us_tables[i] | (i + 1 < HT ? d->us_tables[i + 1] << 4 : 0));
    V(nt);
    for (size_t i = 0; i < d->nuf; ++i) {
        const finst *f = &d->uf[i];
        if (!f->transform) continue;
        V(f->kind); V(f->start - c0); V(f->len); V(f->p0); V(f->p1);
    }
    V(d->nxl);
    uint64_t prev = 0;
    for (size_t i = 0; i < d->nxl; ++i) { V(d->xl[i].ord - prev); R[k++] = d->xl[i].v; prev = d->xl[i].ord; }
    V(d->ntok); V(d->run); V(kbits);
    if (d->nruns) memcpy(R + k, d->runs, d->nruns);
    k += d->nruns;
    if (d->kept.n) memcpy(R + k, d->kept.p, d->kept.n);
    k += d->kept.n;
#undef V
    d->nrec = k;
    d->st.units++;
    d->st.tok_bits += kbits;
    d->st.run_bytes += d->nruns;
    d->st.rec_bytes += k;
    d->st.xlits += d->nxl;
    r3_unit u = { R3_UNIT_LZ, d->u_in_at, in_end - d->u_in_at, d->us.out, out_end - d->us.out, d->rec, d->nrec, NULL, 0 };
    if (d->sink->unit && d->sink->unit(d->sink->ctx, &u)) { seterr(err, errlen, "rar3: the unit does not write"); return -1; }
    return 0;
}

/* ---- the decode loop ----------------------------------------------------------------------------------------------- */

static int ppm_getc(void *ctx) { return br_byte((bitr *)ctx); }

static int r3_ppm_unit(r3_dec *d, bitr *b, int *eof, char *err, size_t errlen);

int r3_file(r3_dec *d, r3_input *in, uint64_t packed_n, uint64_t unp, int solid, const uint64_t *cuts, size_t ncuts,
            r3_sink *sink, char *err, size_t errlen)
{
    bitr B;
    memset(&B, 0, sizeof B);
    B.in = in; B.left = packed_n; B.cap = 1u << 20;
    B.buf = malloc(B.cap + 16);
    if (!B.buf) { seterr(err, errlen, "rar3: out of memory"); return -1; }
    memset(B.buf, 0, 16);
    bitr *b = &B;
    d->br = b;
    d->sink = sink;
    int rc = -1;
    if (!solid || !d->started) {
        /* a new group: everything starts again (the window keeps its bytes, as unrar's does) */
        d->tables_read = 0;
        memset(d->tables, 0, HT);
        d->tgen++;
        memset(d->olddist, 0, sizeof d->olddist);
        d->lastdist = d->lastlen = 0;
        d->prevlow = d->lowrep = 0;
        d->nfd = 0; d->lastfilter = 0; d->nfi = 0;
        d->ppm_mode = 0;
        d->esc = 2;
        d->flushed = d->pos;
        make_tables(d);
    }
    if (d->ppm_mode) { seterr(err, errlen, "rar3: a solid file that continues a PPM block"); goto done; }
    d->started = 1;
    d->file_start = d->pos;
    d->file_unp = unp;
    d->flushed = d->pos;
    if (d->nfi) { seterr(err, errlen, "rar3: filters of the previous file still waiting"); goto done; }
    size_t ci = 0;
    if (d->record) {
        snap s;
        snap_now(d, &s, b);
        unit_begin(d, &s, d->tables, 0);
    }
    uint64_t end_bits = packed_n * 8;
    int eof = 0;
    for (;;) {
        /* ---- a token boundary ---- */
        uint64_t bp = br_pos(b);
        if (d->record) {
            while (ci < ncuts && cuts[ci] * 8 <= bp) {
                /* a forced cut at byte C: the unit ends there; the next begins at the last boundary at or before it */
                uint64_t C = cuts[ci++];
                if (C <= d->u_in_at) continue;   /* (inside a PPM block before this unit: the plugin cuts those) */
                if (C * 8 == bp || (!d->ntok && !d->lits)) {
                    snap s;
                    snap_now(d, &s, b);
                    if (unit_end(d, C, d->pos - d->file_start, 0, err, errlen)) goto done;
                    unit_begin(d, &s, d->tables, C);
                    continue;
                }
                if (!d->have_ok) { seterr(err, errlen, "rar3: a token longer than %u bits over a volume boundary", NEAR_CUT_BITS); goto done; }
                /* the item before this boundary runs over C: it is in this unit, and again in the next */
                snap s = d->last_ok;
                if (d->last_item_lit) {   /* its byte is the next unit's: explicit here */
                    if (d->nxl == d->cxl) {
                        size_t c2 = d->cxl ? d->cxl * 2 : 1024;
                        xlit *q = realloc(d->xl, c2 * sizeof *q);
                        if (!q) { seterr(err, errlen, "rar3: out of memory"); goto done; }
                        d->xl = q; d->cxl = c2;
                    }
                    if (!d->nxl || d->xl[d->nxl - 1].ord != d->lits - 1) d->xl[d->nxl++] = (xlit){ d->lits - 1, d->pos - 1, UINT32_MAX, d->last_lit };
                }
                /* the straddling token's kept bits */
                uint64_t tk0 = d->tok_kept_at, tk1 = bw_bits(&d->kept);
                uint8_t *tb = NULL;
                size_t tbits = (size_t)(tk1 - tk0);
                if (!d->last_item_lit) {
                    bw_spill(&d->kept);
                    tb = malloc(tbits / 8 + 8);
                    if (!tb) { seterr(err, errlen, "rar3: out of memory"); goto done; }
                    /* copy bits [tk0, tk1) of the kept stream (bytes so far, then the accumulator) */
                    memset(tb, 0, tbits / 8 + 8);
                    for (size_t i = 0; i < tbits; ++i) {
                        uint64_t at = tk0 + i, byte = at >> 3;
                        unsigned bit;
                        if (byte < d->kept.n) bit = d->kept.p[byte] >> (7 - (at & 7)) & 1;
                        else { uint64_t rel = at - (uint64_t)d->kept.n * 8; bit = (unsigned)(d->kept.acc >> (d->kept.na - 1 - rel)) & 1; }
                        tb[i >> 3] |= (uint8_t)(bit << (7 - (i & 7)));
                    }
                }
                const uint8_t *ok_tables = s.tgen == d->tgen ? d->tables : d->prev_tables;
                uint64_t out_before = s.out;
                if (unit_end(d, C, out_before, 0, err, errlen)) { free(tb); goto done; }
                unit_begin(d, &s, ok_tables, C);
                if (d->last_item_lit) {
                    d->run = 1; d->lits = 1;
                    uint64_t at = s.out + d->file_start;
                    for (size_t i = 0; i < d->nuf; ++i)
                        if (at >= d->uf[i].start && at < d->uf[i].start + d->uf[i].len) {
                            if (d->nxl == d->cxl) {
                                size_t c2 = d->cxl ? d->cxl * 2 : 1024;
                                xlit *q = realloc(d->xl, c2 * sizeof *q);
                                if (!q) { seterr(err, errlen, "rar3: out of memory"); goto done; }
                                d->xl = q; d->cxl = c2;
                            }
                            d->xl[d->nxl++] = (xlit){ 0, at, UINT32_MAX, d->last_lit };
                            break;
                        }
                } else {
                    if (put_v(&d->runs, &d->nruns, &d->cruns, 0)) { free(tb); seterr(err, errlen, "rar3: out of memory"); goto done; }
                    d->ntok = 1;
                    for (size_t i = 0; i < tbits; ++i) bw_put(&d->kept, tb[i >> 3] >> (7 - (i & 7)) & 1, 1);
                    free(tb);
                    d->tok_kept_at = 0;
                    /* a filter that token defined is already among the unit's instances (unit_begin took d->fi) */
                }
                /* the same token may run over the next cut too: the same boundary stays the one before it */
                d->last_ok = s;
                d->have_ok = 1;
            }
            /* a cut of our own: far enough, no filter waiting */
            if (!d->nfi && d->pos - d->file_start - d->us.out >= d->target && (bp >> 3) > d->u_in_at && !d->ppm_mode) {
                snap s;
                snap_now(d, &s, b);
                if (unit_end(d, bp >> 3, d->pos - d->file_start, 0, err, errlen)) goto done;
                unit_begin(d, &s, d->tables, bp >> 3);
            }
            if (ci < ncuts && cuts[ci] * 8 > bp && cuts[ci] * 8 - bp <= NEAR_CUT_BITS) {
                snap_now(d, &d->last_ok, b);
                d->have_ok = 1;
            }
            d->tok_kept_at = bw_bits(&d->kept);
        }
        if (eof || bp >= end_bits || b->fail) break;
        if (d->pos - d->flushed >= (1u << 16) || (d->nfi && d->pos >= d->fi[0].start + d->fi[0].len)) {
            if (flush(d, 0, err, errlen)) goto done;
        }
        if (d->pos - d->flushed > d->wsize - d->dict - 0x1000) { seterr(err, errlen, "rar3: a filter's block waits too long"); goto done; }
        if (d->ppm_mode) {
            if (r3_ppm_unit(d, b, &eof, err, errlen)) goto done;
            continue;
        }
        if (!d->tables_read) {
            if (d->record) rec_token(d, b);
            d->last_item_lit = 0;
            int r = dec_tables(d, b);
            b->keep = NULL;
            if (r < 0) { seterr(err, errlen, "rar3: the tables do not read"); goto done; }
            if (r == 1) {
                if (d->record) {
                    snap s;
                    snap_now(d, &s, b);
                    if (unit_end(d, br_pos(b) >> 3, d->pos - d->file_start, 1, err, errlen)) goto done;
                    unit_begin(d, &s, d->tables, br_pos(b) >> 3);
                }
                d->ppm_mode = 1;
            }
            continue;
        }
        unsigned l, sym = huff_get(&d->hmain, br_peek16(b), &l);
        if (d->pos - d->file_start >= unp && (sym != 256 || ((br_peek16(b) << l) & 0x8000))) break;   /* whole: the rest is the tail */
        if (sym < 256) {
            if (d->record) { rec_literal(d, (uint8_t)sym); d->last_item_lit = 1; d->last_lit = (uint8_t)sym; }
            br_skip(b, l);
            put_byte(d, (uint8_t)sym);
            d->st.literals++;
            d->st.lit_bits += l;
            continue;
        }
        if (d->record) { rec_token(d, b); d->last_item_lit = 0; }
        br_skip(b, l);
        if (sym == 256) {
            if (br_get(b, 1)) {   /* new tables */
                int r = dec_tables(d, b);
                b->keep = NULL;
                if (r < 0) { seterr(err, errlen, "rar3: the tables do not read"); goto done; }
                if (r == 1) {
                    if (d->record) {
                        snap s;
                        snap_now(d, &s, b);
                        if (unit_end(d, br_pos(b) >> 3, d->pos - d->file_start, 1, err, errlen)) goto done;
                        unit_begin(d, &s, d->tables, br_pos(b) >> 3);
                    }
                    d->ppm_mode = 1;
                }
                continue;
            }
            d->tables_read = !br_get(b, 1) ? 1 : 0;   /* the end of the file; the next reads tables when this is set */
            b->keep = NULL;
            eof = 1;
            continue;
        }
        if (sym == 257) {
            unsigned first = br_get(b, 8), len = (first & 7) + 1;
            if (len == 7) len = br_get(b, 8) + 7;
            else if (len == 8) len = br_get(b, 16);
            uint8_t code[0x10000 + 8];
            for (unsigned i = 0; i < len; ++i) code[i] = (uint8_t)br_get(b, 8);
            b->keep = NULL;
            if (add_filter(d, first, code, len, err, errlen)) goto done;
            continue;
        }
        uint32_t len, dist;
        if (sym == 258) {
            b->keep = NULL;
            if (!d->lastlen) continue;
            len = d->lastlen; dist = d->lastdist;
        } else if (sym < 263) {
            unsigned k = sym - 259;
            dist = d->olddist[k];
            for (; k > 0; --k) d->olddist[k] = d->olddist[k - 1];
            d->olddist[0] = dist;
            unsigned ls = huff_get(&d->hlen, br_peek16(b), &l);
            br_skip(b, l);
            if (ls >= RC) { seterr(err, errlen, "rar3: a bad length"); goto done; }
            len = LBASE[ls] + 2;
            if (LBITS[ls]) len += br_get(b, LBITS[ls]);
            b->keep = NULL;
            d->lastlen = len; d->lastdist = dist;
        } else if (sym < 271) {
            unsigned k = sym - 263;
            dist = SBASE[k] + 1 + br_get(b, SBITS[k]);
            b->keep = NULL;
            len = 2;
            d->olddist[3] = d->olddist[2]; d->olddist[2] = d->olddist[1]; d->olddist[1] = d->olddist[0]; d->olddist[0] = dist;
            d->lastlen = 2; d->lastdist = dist;
        } else {
            unsigned k = sym - 271;
            if (k >= 28) { seterr(err, errlen, "rar3: a bad symbol"); goto done; }
            len = LBASE[k] + 3;
            if (LBITS[k]) len += br_get(b, LBITS[k]);
            unsigned ds = huff_get(&d->hdist, br_peek16(b), &l);
            br_skip(b, l);
            if (ds >= DC) { seterr(err, errlen, "rar3: a bad distance"); goto done; }
            dist = DBASE[ds] + 1;
            unsigned bits = DBITS[ds];
            if (bits) {
                if (ds > 9) {
                    if (bits > 4) dist += br_get(b, bits - 4) << 4;
                    if (d->lowrep > 0) { d->lowrep--; dist += d->prevlow; }
                    else {
                        unsigned lo = huff_get(&d->hlow, br_peek16(b), &l);
                        br_skip(b, l);
                        if (lo == 16) { d->lowrep = LOW_DIST_REP - 1; dist += d->prevlow; }
                        else { dist += lo; d->prevlow = lo; }
                    }
                } else dist += br_get(b, bits);
            }
            b->keep = NULL;
            if (dist >= 0x2000) { len++; if (dist >= 0x40000) len++; }
            d->olddist[3] = d->olddist[2]; d->olddist[2] = d->olddist[1]; d->olddist[1] = d->olddist[0]; d->olddist[0] = dist;
            d->lastlen = len; d->lastdist = dist;
        }
        if (dist > d->dict + 0u && dist > d->pos) { seterr(err, errlen, "rar3: a distance past the window"); goto done; }
        copy_match(d, len, dist);
        d->st.matches++;
    }
    if (b->fail) { seterr(err, errlen, "rar3: the packed data does not read"); goto done; }
    if (flush(d, 1, err, errlen)) goto done;
    if (d->pos - d->file_start < unp) { seterr(err, errlen, "rar3: the file decodes to %llu of its %llu bytes", (unsigned long long)(d->pos - d->file_start), (unsigned long long)unp); goto done; }
    if (d->record) {
        /* the tail: the bits after the last token, up to the packed end */
        uint64_t bp = br_pos(b);
        if (bp < end_bits) {
            b->keep = &d->kept;
            while (br_pos(b) < end_bits) { uint64_t r = end_bits - br_pos(b); br_skip(b, r > 16 ? 16 : (unsigned)r); }
            b->keep = NULL;
        }
        if (bp <= end_bits) {
            if (unit_end(d, packed_n, d->pos - d->file_start, 0, err, errlen)) goto done;
        } else {
            /* the decoder read past the packed end (zeros): the last unit's bits go past it; the generator cuts them */
            if (unit_end(d, packed_n, d->pos - d->file_start, 0, err, errlen)) goto done;
        }
    }
    /* the output past unp is not the file's (unrar drops it too); the next file of the group starts after it */
    rc = 0;
done:
    free(B.buf);
    d->br = NULL;
    return rc;
}

/* a PPM block, as a unit kept whole (its packed bytes and its output) */
/* a PPM block's record (layout R3PPM/1): "P3", 1, its first byte (flags), its memory byte (with flags 0x20), the escape
 * character in force; varint: the number of EVENTS, each the number of plain bytes before it (output bytes coded as
 * themselves: the escape character among them coded as escape, 1), a kind byte and its data: 1 the escape character coded
 * as escape and another code (the code byte), 3 a filter (varint count, then the bytes the escape's 3 is followed by),
 * 4 a match (its 4 bytes: distance, high first, and length), 5 a run (its length byte); then the plain bytes after the
 * last event, the end (0: escape 0, the block ends; 2: escape 2, the file ends), and the block's last four bytes. Made
 * again by rar3ppm.c's encoder from a new model (only a block whose header starts a model gets a record). */
static int ppm_ev(r3_dec *d, int rec, uint64_t *plain, unsigned kind, const uint8_t *data, size_t n)
{
    if (!rec) return 0;
    if (grow(&d->rec, &d->crec, d->nrec + 32 + n)) return -1;
    if (put_v(&d->rec, &d->nrec, &d->crec, *plain)) return -1;
    d->rec[d->nrec++] = (uint8_t)kind;
    if (kind == 3 && put_v(&d->rec, &d->nrec, &d->crec, n)) return -1;
    if (n) memcpy(d->rec + d->nrec, data, n);
    d->nrec += n;
    *plain = 0;
    d->st.xlits += 0;
    return 0;
}

static int r3_ppm_unit(r3_dec *d, bitr *b, int *eof, char *err, size_t errlen)
{
    uint64_t in0 = br_pos(b) >> 3, out0 = d->pos - d->file_start;
    if (!d->ppm) d->ppm = r3ppm_new();
    if (!d->ppm) { seterr(err, errlen, "rar3: out of memory"); return -1; }
    int flags = br_byte(b), maxmb = 0;
    if (r3ppm_start(d->ppm, flags, ppm_getc, b, &d->esc, &maxmb)) { seterr(err, errlen, "rar3: a PPM block's header does not read"); return -1; }
    d->st.ppm_blocks++;
    /* the record (a block that starts a model) */
    int rec = d->record;   /* (a block that goes on with the model too: its record needs the blocks before it) */
    uint64_t plain = 0, nev = 0;
    uint8_t *evs = NULL;
    if (rec) {
        d->nrec = 0;
        if (grow(&d->rec, &d->crec, 64)) { seterr(err, errlen, "rar3: out of memory"); return -1; }
    }
    int endk = -1;
    for (;;) {
        int c = r3ppm_char(d->ppm);
        if (c < 0) { seterr(err, errlen, "rar3: a PPM block does not decode"); return -1; }
        if (c == d->esc) {
            int nc = r3ppm_char(d->ppm);
            if (nc < 0) { seterr(err, errlen, "rar3: a PPM block does not decode"); return -1; }
            if (nc == 0) { d->ppm_mode = 0; d->tables_read = 0; endk = 0; break; }
            if (nc == 2) { *eof = 1; d->ppm_mode = 0; d->tables_read = 0; endk = 2; break; }   /* the next solid file reads its tables (or a PPM header) */
            if (nc == 3) {
                int first = r3ppm_char(d->ppm);
                if (first < 0) return -1;
                uint8_t code[0x10000 + 8];
                size_t hn = 0;
                code[hn++] = (uint8_t)first;
                int len = (first & 7) + 1;
                if (len == 7) { int b1 = r3ppm_char(d->ppm); if (b1 < 0) return -1; code[hn++] = (uint8_t)b1; len = b1 + 7; }
                else if (len == 8) { int b1 = r3ppm_char(d->ppm), b2 = r3ppm_char(d->ppm); if (b1 < 0 || b2 < 0) return -1; code[hn++] = (uint8_t)b1; code[hn++] = (uint8_t)b2; len = b1 * 256 + b2; }
                for (int i = 0; i < len; ++i) { int ch = r3ppm_char(d->ppm); if (ch < 0) return -1; code[hn + (size_t)i] = (uint8_t)ch; }
                if (add_filter(d, (unsigned)first, code + hn, (size_t)len, err, errlen)) return -1;
                if (ppm_ev(d, rec, &plain, 3, code, hn + (size_t)len)) goto oom;
                nev++;
                continue;
            }
            if (nc == 4) {
                uint8_t m[4];
                uint32_t dist = 0, len = 0;
                for (int i = 0; i < 4; ++i) {
                    int ch = r3ppm_char(d->ppm);
                    if (ch < 0) return -1;
                    m[i] = (uint8_t)ch;
                    if (i == 3) len = (uint32_t)ch; else dist = (dist << 8) + (uint32_t)ch;
                }
                copy_match(d, len + 32, dist + 2);
                if (ppm_ev(d, rec, &plain, 4, m, 4)) goto oom;
                nev++;
                continue;
            }
            if (nc == 5) {
                int len = r3ppm_char(d->ppm);
                if (len < 0) return -1;
                copy_match(d, (uint32_t)len + 4, 1);
                uint8_t m = (uint8_t)len;
                if (ppm_ev(d, rec, &plain, 5, &m, 1)) goto oom;
                nev++;
                continue;
            }
            if (nc != 1) { uint8_t m = (uint8_t)nc; if (ppm_ev(d, rec, &plain, 1, &m, 1)) goto oom; nev++; put_byte(d, (uint8_t)c); continue; }
        }
        put_byte(d, (uint8_t)c);
        plain++;
        if (d->pos - d->flushed >= (1u << 16)) { if (flush(d, 0, err, errlen)) return -1; }
    }
    uint64_t in1 = br_pos(b) >> 3;
    d->st.ppm_bytes += in1 - in0;
    if (d->record) {
        const uint8_t *R = NULL, *R2 = NULL;
        size_t rn = 0, rn2 = 0;
        if (rec && in1 - in0 >= 4 + 1) {
            /* the head before the events, the tail after them */
            size_t evn = d->nrec;
            evs = malloc(evn ? evn : 1);
            if (!evs) goto oom;
            if (evn) memcpy(evs, d->rec, evn);
            d->nrec = 0;
            if (grow(&d->rec, &d->crec, evn + 64)) goto oom;
            d->rec[0] = 'P'; d->rec[1] = '3'; d->rec[2] = 1; d->rec[3] = (uint8_t)flags; d->nrec = 4;
            d->rec[d->nrec++] = (uint8_t)maxmb;
            d->rec[d->nrec++] = (uint8_t)d->esc;
            if (put_v(&d->rec, &d->nrec, &d->crec, nev)) goto oom;
            if (evn) memcpy(d->rec + d->nrec, evs, evn);
            d->nrec += evn;
            if (put_v(&d->rec, &d->nrec, &d->crec, plain)) goto oom;
            d->rec[d->nrec++] = (uint8_t)endk;
            /* the last four bytes: still in the reader's buffer */
            if (b->at < 4) goto skip;
            memcpy(d->rec + d->nrec, b->buf + b->at - 4, 4);
            d->nrec += 4;
            R = d->rec; rn = d->nrec;
            /* layout 2: the same with the filter TRANSFORMS inside the block's output (the window's bytes made from the
             * content's) and PATCHES (the window's bytes as they are, where another filter's block overlaps the output) */
            if (flush(d, 0, err, errlen)) goto oom;
            uint64_t c0 = out0 + d->file_start, c1 = d->pos;
            size_t nt = 0, np = 0;
            int ok2 = c1 - c0 + 0x1000 < d->wsize;
            uint8_t *isx = calloc(d->nuf ? d->nuf : 1, 1);   /* 1: a transform, 2: a patch */
            if (!isx) goto oom;
            for (size_t k = 0; k < d->nuf; ++k) {
                const finst *f = &d->uf[k];
                if (f->start + f->len <= c0 || f->start >= c1) continue;
                int tr = f->start >= c0 && f->start + f->len <= c1 && f->invertible && f->start + f->len <= d->flushed;
                for (size_t j = 0; j < d->nuf && tr; ++j)
                    if (j != k && d->uf[j].start < f->start + f->len && f->start < d->uf[j].start + d->uf[j].len &&
                        (d->uf[j].start != f->start || d->uf[j].len != f->len)) tr = 0;
                isx[k] = tr ? 1 : 2;
            }
            for (size_t k = 0; k < d->nuf; ++k)   /* an instance on the block of one that is a patch is one too */
                for (size_t j = 0; j < d->nuf; ++j)
                    if (isx[k] == 1 && isx[j] == 2 && d->uf[j].start == d->uf[k].start && d->uf[j].len == d->uf[k].len) isx[k] = 2;
            for (size_t k = 0; k < d->nuf; ++k) { nt += isx[k] == 1; np += isx[k] == 2; }
            d->nrec2 = 0;
            if (ok2 && !grow(&d->rec2, &d->crec2, rn + 32 + 50 * nt + 20 * np + (size_t)(np ? c1 - c0 : 0))) {
                memcpy(d->rec2, d->rec, 6);
                d->rec2[2] = 2;
                d->nrec2 = 6;
                put_v(&d->rec2, &d->nrec2, &d->crec2, nt);
                for (size_t k = 0; k < d->nuf; ++k) {
                    const finst *f = &d->uf[k];
                    if (isx[k] != 1) continue;
                    put_v(&d->rec2, &d->nrec2, &d->crec2, (uint64_t)f->kind); put_v(&d->rec2, &d->nrec2, &d->crec2, f->start - c0);
                    put_v(&d->rec2, &d->nrec2, &d->crec2, f->len); put_v(&d->rec2, &d->nrec2, &d->crec2, f->p0); put_v(&d->rec2, &d->nrec2, &d->crec2, f->p1);
                }
                put_v(&d->rec2, &d->nrec2, &d->crec2, np);
                for (size_t k = 0; k < d->nuf; ++k) {
                    const finst *f = &d->uf[k];
                    if (isx[k] != 2) continue;
                    uint64_t a0 = f->start > c0 ? f->start : c0, a1 = f->start + f->len < c1 ? f->start + f->len : c1;
                    put_v(&d->rec2, &d->nrec2, &d->crec2, a0 - c0); put_v(&d->rec2, &d->nrec2, &d->crec2, a1 - a0);
                    for (uint64_t x = a0; x < a1; ++x) d->rec2[d->nrec2++] = d->win[x & d->wmask];
                }
                memcpy(d->rec2 + d->nrec2, d->rec + 6, rn - 6);
                d->nrec2 += rn - 6;
                R2 = d->rec2; rn2 = d->nrec2;
            }
            free(isx);
        }
skip:
        free(evs);
        evs = NULL;
        r3_unit u = { R3_UNIT_PPM, in0, in1 - in0, out0, d->pos - d->file_start - out0, R, rn, R2, rn2 };
        if (d->sink->unit && d->sink->unit(d->sink->ctx, &u)) { seterr(err, errlen, "rar3: the unit does not write"); return -1; }
        snap s;
        snap_now(d, &s, b);
        unit_begin(d, &s, d->tables, in1);
    }
    return 0;
oom:
    free(evs);
    seterr(err, errlen, "rar3: out of memory");
    return -1;
}

/* ---- the rebuild of a PPM unit ------------------------------------------------------------------------------------ */

typedef struct pbuf { uint8_t *p; size_t n, cap; int fail; } pbuf;
static void pb_putc(void *ctx, uint8_t c)
{
    pbuf *b = ctx;
    if (b->n == b->cap) { size_t c2 = b->cap ? b->cap * 2 : 4096; uint8_t *q = realloc(b->p, c2); if (!q) { b->fail = 1; return; } b->p = q; b->cap = c2; }
    b->p[b->n++] = c;
}

static int get_v(const uint8_t *p, size_t n, size_t *i, uint64_t *v);
typedef struct gtr { uint8_t kind; uint64_t off, len; uint32_t p0, p1; } gtr;

int r3_build_ppm(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen)
{
    if (rn < 7 || rec[0] != 'P' || rec[1] != '3' || rec[2] != 1) { seterr(err, errlen, "rar3: not an R3PPM/1 record"); return -1; }
    if (!(rec[3] & 0x80) || !(rec[3] & 0x20)) { seterr(err, errlen, "rar3: a PPM record of a block that starts no model"); return -1; }
    r3ppm *m = r3ppm_new();
    if (!m) { seterr(err, errlen, "rar3: out of memory"); return -1; }
    int rc = r3_build_ppm_with(m, rec, rn, content, cn, out, n, err, errlen);
    r3ppm_free(m);
    return rc;
}

int r3_build_ppm_with(r3ppm *m, const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen)
{
    if (rn < 7 || rec[0] != 'P' || rec[1] != '3' || (rec[2] != 1 && rec[2] != 2)) { seterr(err, errlen, "rar3: not an R3PPM record"); return -1; }
    int flags = rec[3], maxmb = rec[4], esc = rec[5];
    if (!(flags & 0x80)) { seterr(err, errlen, "rar3: not a PPM block's record"); return -1; }
    pbuf o = { 0 };
    int rc = -1;
    size_t i = 6;
    uint8_t *wbuf = NULL;
    if (rec[2] == 2) {   /* the transforms: the window's bytes from the content's */
        uint64_t nt;
        if (get_v(rec, rn, &i, &nt) || nt > 4096) goto bad;
        if (nt) {
            if (!(wbuf = malloc(cn ? cn : 1))) goto oom;
            memcpy(wbuf, content, cn);
            gtr *tr = malloc(nt * sizeof *tr);
            if (!tr) goto oom;
            int okt = 1;
            for (uint64_t t = 0; t < nt && okt; ++t) {
                uint64_t k, off, len, p0, p1;
                if (get_v(rec, rn, &i, &k) || get_v(rec, rn, &i, &off) || get_v(rec, rn, &i, &len) || get_v(rec, rn, &i, &p0) || get_v(rec, rn, &i, &p1) ||
                    k < R3F_E8 || k > R3F_AUDIO || off > cn || len > cn - off || len > VM_MEMSIZE || p0 > 0xffffffffu || p1 > 0xffffffffu) okt = 0;
                else tr[t] = (gtr){ (uint8_t)k, off, len, (uint32_t)p0, (uint32_t)p1 };
            }
            for (uint64_t t = nt; okt && t-- > 0;) okt = run_filter(tr[t].kind, wbuf + tr[t].off, (size_t)tr[t].len, tr[t].p0, tr[t].p1, 1) == 0;
            free(tr);
            if (!okt) goto bad;
            content = wbuf;
        }
        uint64_t np;
        if (get_v(rec, rn, &i, &np) || np > 4096) goto bad;
        if (np && !wbuf) { if (!(wbuf = malloc(cn ? cn : 1))) goto oom; memcpy(wbuf, content, cn); content = wbuf; }
        for (uint64_t t = 0; t < np; ++t) {   /* the patches: the window's bytes as they are */
            uint64_t off, len;
            if (get_v(rec, rn, &i, &off) || get_v(rec, rn, &i, &len) || off > cn || len > cn - off || len > rn - i) goto bad;
            memcpy(wbuf + off, rec + i, (size_t)len);
            i += (size_t)len;
        }
    }
    pb_putc(&o, (uint8_t)flags);
    if (flags & 0x20) pb_putc(&o, (uint8_t)maxmb);
    if (flags & 0x40) pb_putc(&o, (uint8_t)esc);
    if (r3ppm_enc_start(m, flags, maxmb, pb_putc, &o)) goto oom;
    size_t pos = 0;
    uint64_t nev;
    if (get_v(rec, rn, &i, &nev)) goto bad;
#define ENC(ch) do { if (r3ppm_enc_char(m, (ch))) goto bad; } while (0)
    for (uint64_t e = 0; e <= nev; ++e) {
        uint64_t plain;
        if (get_v(rec, rn, &i, &plain) || plain > cn - pos) goto bad;
        for (uint64_t k = 0; k < plain; ++k, ++pos) {
            int c = content[pos];
            ENC(c);
            if (c == esc) ENC(1);
        }
        if (i >= rn) goto bad;
        unsigned kind = rec[i++];
        if (e == nev) {   /* the end */
            if (kind != 0 && kind != 2) goto bad;
            ENC(esc); ENC((int)kind);
            break;
        }
        switch (kind) {
        case 1:
            if (i >= rn || pos >= cn || content[pos] != esc) goto bad;
            ENC(esc); ENC(rec[i]); ++i; ++pos;
            break;
        case 3: {
            uint64_t k;
            if (get_v(rec, rn, &i, &k) || k > rn - i) goto bad;
            ENC(esc); ENC(3);
            for (uint64_t q = 0; q < k; ++q) ENC(rec[i + q]);
            i += (size_t)k;
            break;
        }
        case 4:
            if (rn - i < 4) goto bad;
            ENC(esc); ENC(4);
            for (int q = 0; q < 4; ++q) ENC(rec[i + (size_t)q]);
            pos += (size_t)rec[i + 3] + 32;
            i += 4;
            break;
        case 5:
            if (i >= rn) goto bad;
            ENC(esc); ENC(5); ENC(rec[i]);
            pos += (size_t)rec[i] + 4;
            ++i;
            break;
        default: goto bad;
        }
        if (pos > cn) goto bad;
    }
#undef ENC
    if (pos != cn || rn - i != 4) goto bad;
    r3ppm_enc_flush(m);
    if (o.fail) goto oom;
    if (o.n != n) { seterr(err, errlen, "rar3: the PPM block is made in %zu bytes, not %zu", o.n, n); goto done; }
    if (out) { memcpy(out, o.p, n - 4); memcpy(out + n - 4, rec + i, 4); }
    rc = 0;
    goto done;
oom:
    seterr(err, errlen, "rar3: out of memory");
    goto done;
bad:
    seterr(err, errlen, "rar3: the PPM record does not read");
done:
    free(o.p);
    free(wbuf);
    return rc;
}

/* ---- the rebuild of an LZ unit ------------------------------------------------------------------------------------- */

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


/* a unit record's head (both layouts) */
typedef struct rhead {
    int layout;                /* 1 or 2 */
    uint64_t flags, cbits, skip, lastlen, prevlow, lowrep, nt, nx, ntok, frun, kbits, dict;
    uint8_t carry;
    uint8_t tables[HT];
    gtr *tr;
    size_t xat, runs_at, kept_at;
} rhead;

static int parse_head(const uint8_t *rec, size_t rn, size_t cn, rhead *h, char *err, size_t errlen)
{
    size_t i = 3;
    memset(h, 0, sizeof *h);
    if (rn < 3 || rec[0] != 'R' || rec[1] != '3' || rec[2] < 1 || rec[2] > 3) { seterr(err, errlen, "rar3: not an R3LZ record"); return -1; }
    h->layout = rec[2];
    if (get_v(rec, rn, &i, &h->flags) || get_v(rec, rn, &i, &h->cbits) || h->cbits > 7 || i >= rn) goto bad;
    h->carry = rec[i++];
    if (get_v(rec, rn, &i, &h->skip) || get_v(rec, rn, &i, &h->lastlen) || get_v(rec, rn, &i, &h->prevlow) || get_v(rec, rn, &i, &h->lowrep)) goto bad;
    if (h->prevlow > 15 || h->lowrep > 15 || h->skip > 64 || h->lastlen > 0x10000) goto bad;
    if (!(h->flags & 2) || rn - i < (HT + 1) / 2) goto bad;
    for (unsigned t = 0; t < HT; t += 2) { h->tables[t] = rec[i] & 15; if (t + 1 < HT) h->tables[t + 1] = rec[i] >> 4; ++i; }
    if (get_v(rec, rn, &i, &h->nt) || h->nt > 4096) goto bad;
    h->tr = malloc((h->nt ? h->nt : 1) * sizeof *h->tr);
    if (!h->tr) { seterr(err, errlen, "rar3: out of memory"); return -1; }
    for (uint64_t t = 0; t < h->nt; ++t) {
        uint64_t k, off, len, p0, p1;
        if (get_v(rec, rn, &i, &k) || get_v(rec, rn, &i, &off) || get_v(rec, rn, &i, &len) || get_v(rec, rn, &i, &p0) || get_v(rec, rn, &i, &p1)) goto bad;
        if (k < R3F_E8 || k > R3F_AUDIO || off > cn || len > cn - off || len > VM_MEMSIZE || p0 > 0xffffffffu || p1 > 0xffffffffu) goto bad;
        h->tr[t] = (gtr){ (uint8_t)k, off, len, (uint32_t)p0, (uint32_t)p1 };
    }
    if (get_v(rec, rn, &i, &h->nx)) goto bad;
    h->xat = i;
    for (uint64_t t = 0; t < h->nx; ++t) { uint64_t g; if (get_v(rec, rn, &i, &g) || i >= rn) goto bad; ++i; }
    if (h->layout == 1) {
        if (get_v(rec, rn, &i, &h->ntok) || get_v(rec, rn, &i, &h->frun) || get_v(rec, rn, &i, &h->kbits)) goto bad;
        h->runs_at = i;
        for (uint64_t t = 0; t < h->ntok; ++t) { uint64_t r; if (get_v(rec, rn, &i, &r)) goto bad; }
    } else {
        if (get_v(rec, rn, &i, &h->dict) || get_v(rec, rn, &i, &h->ntok) || get_v(rec, rn, &i, &h->kbits)) goto bad;
        if (h->dict < 1 || h->dict > (4u << 20)) goto bad;
    }
    if ((h->kbits + 7) / 8 != rn - i) goto bad;
    h->kept_at = i;
    return 0;
bad:
    free(h->tr);
    h->tr = NULL;
    seterr(err, errlen, "rar3: the record does not read");
    return -1;
}

/* the window's bytes of a unit: its content, each transform's block made back into the window's (last first) */
static int unit_window(const rhead *h, const uint8_t *content, size_t cn, uint8_t *out)
{
    if (cn) memcpy(out, content, cn);
    for (uint64_t t = h->nt; t-- > 0;)
        if (run_filter(h->tr[t].kind, out + h->tr[t].off, (size_t)h->tr[t].len, h->tr[t].p0, h->tr[t].p1, 1)) return -1;
    return 0;
}

int r3_window(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, char *err, size_t errlen)
{
    rhead h;
    if (parse_head(rec, rn, cn, &h, err, errlen)) return -1;
    int r = unit_window(&h, content, cn, out);
    free(h.tr);
    if (r) seterr(err, errlen, "rar3: a transform does not undo");
    return r;
}

/* ---- the predictor: the nearest place that matches ----------------------------------------------------------------- */

#define PH_BITS 17
#define PRED_STEPS 64
typedef struct pred {
    const uint8_t *w;          /* the window before the unit, then the unit's own window bytes */
    size_t n, upto;            /* bytes; positions hashed so far */
    uint32_t dict;
    uint32_t *head, *prev;     /* chains of 3-byte prefixes (positions + 1), prev a ring */
    size_t pmask;
} pred;

static int pred_init(pred *P, const uint8_t *w, size_t n, uint32_t dict)
{
    memset(P, 0, sizeof *P);
    P->w = w; P->n = n; P->dict = dict;
    size_t r = 1;
    while (r < (size_t)dict + 1) r <<= 1;
    P->pmask = r - 1;
    P->head = calloc((size_t)1 << PH_BITS, 4);
    P->prev = malloc(r * 4);
    return P->head && P->prev ? 0 : -1;
}
static void pred_free(pred *P) { free(P->head); free(P->prev); }
static inline uint32_t ph(const uint8_t *p) { return (((uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2]) * 2654435761u) >> (32 - PH_BITS); }
static inline void pred_to(pred *P, size_t pos)
{
    while (P->upto < pos && P->upto + 3 <= P->n) {
        uint32_t k = ph(P->w + P->upto);
        P->prev[P->upto & P->pmask] = P->head[k];
        P->head[k] = (uint32_t)(P->upto + 1);
        P->upto++;
    }
}
/* the nearest distance d (up to the dictionary) where at least l0 + adj(d) bytes match; 0: none found */
static uint32_t pred_long(pred *P, size_t pos, uint32_t l0)
{
    if (pos + 3 > P->n) return 0;
    pred_to(P, pos);
    uint32_t q1 = P->head[ph(P->w + pos)];
    for (unsigned steps = 0; q1 && steps < PRED_STEPS; ++steps) {
        size_t q = q1 - 1;
        size_t d = pos - q;
        if (q >= pos || d > P->dict) return 0;
        uint32_t need = l0 + (d >= 0x2000) + (d >= 0x40000);
        if (pos + need <= P->n && P->w[q + need - 1] == P->w[pos + need - 1]) {
            uint32_t m = 0;
            while (m < need && P->w[q + m] == P->w[pos + m]) ++m;
            if (m == need) return (uint32_t)d;
        }
        uint32_t nx = P->prev[q & P->pmask];
        if (nx && nx - 1 >= q) return 0;   /* (a ring slot written again) */
        q1 = nx;
    }
    return 0;
}
/* (layout 3) the longest match within PBEST_STEPS of the chain, nearest on ties, its length counted as a long match's
 * symbol counts it (less the one or two bytes far distances add); its distance in *dist; 0: none of 3 bytes or more */
#define PBEST_STEPS 16
static uint32_t pred_best(pred *P, size_t pos, uint32_t *dist)
{
    *dist = 0;
    if (pos + 3 > P->n) return 0;
    pred_to(P, pos);
    uint32_t q1 = P->head[ph(P->w + pos)], best = 0;
    for (unsigned steps = 0; q1 && steps < PBEST_STEPS; ++steps) {
        size_t q = q1 - 1, d = pos - q;
        if (q >= pos || d > P->dict) break;
        uint32_t m = 0;
        while (m < 260 && pos + m < P->n && P->w[q + m] == P->w[pos + m]) ++m;
        uint32_t adj = (d >= 0x2000) + (d >= 0x40000);
        if (m >= 3 + adj && m - adj > best) { best = m - adj; *dist = (uint32_t)d; }
        uint32_t nx = P->prev[q & P->pmask];
        if (nx && nx - 1 >= q) break;
        q1 = nx;
    }
    return best;
}

static void bw_append(bitw *d, bitw *s)
{
    bw_spill(s);
    for (size_t i = 0; i < s->n; ++i) bw_put(d, s->p[i], 8);
    if (s->na) bw_put(d, (uint32_t)(s->acc & ((1u << s->na) - 1)), s->na);
}

static uint32_t pred_short(const pred *P, size_t pos)
{
    if (pos + 2 > P->n) return 0;
    for (uint32_t d = 1; d <= 256 && d <= pos; ++d)
        if (P->w[pos - d] == P->w[pos] && P->w[pos - d + 1] == P->w[pos + 1]) return d;
    return 0;
}

/* the distance bits of a long match (its slot's code, the high bits, the low distance), as the encoder wrote them;
 * use16: send symbol 16 for a low part equal to the last one. -1: the tables have no code for it */
static int put_dist(bitw *w, const huff *hd, const huff *hl, uint32_t dist, uint64_t *prevlow, uint64_t *lowrep, int use16)
{
    uint32_t d = dist - 1;
    unsigned ds = DC - 1;
    while (DBASE[ds] > d) --ds;
    if (!hd->len[ds]) return -1;
    bw_put(w, hd->code[ds], hd->len[ds]);
    uint32_t extra = d - DBASE[ds];
    unsigned bits = DBITS[ds];
    if (!bits) return 0;
    if (ds <= 9) { bw_put(w, extra, bits); return 0; }
    if (bits > 4) bw_put(w, extra >> 4, bits - 4);
    if (*lowrep > 0) { if ((extra & 15) != *prevlow) return -1; (*lowrep)--; return 0; }
    unsigned lo = use16 ? 16 : (extra & 15);
    if (!hl->len[lo]) return -1;
    bw_put(w, hl->code[lo], hl->len[lo]);
    if (use16) *lowrep = LOW_DIST_REP - 1;
    else *prevlow = extra & 15;
    return 0;
}

/* ---- the walk over a unit's tokens: make its bytes (layout 1 or 2), or turn a layout 1 record into layout 2 -------- */

enum { WALK_BUILD = 0, WALK_CONVERT = 1 };

#define RICE_ESC 24
static inline unsigned rice_k(uint32_t mean8) { uint32_t m = mean8 >> 3; unsigned k = 0; while ((m >> k) > 1) ++k; return k; }

typedef struct gamma_r { const uint8_t *p; size_t n; uint64_t bit, end; } gamma_r;

static int walk(int mode, int target, const uint8_t *rec, size_t rn, const rhead *h, const uint8_t *W, size_t cn, pred *P, size_t pbase,
                bitw *o, bitw *k2, char *err, size_t errlen)
{
    bitw tk;                                    /* (convert) the token's kept bits, put after its flag (layout 3) */
    memset(&tk, 0, sizeof tk);
    bitw *kw = mode == WALK_CONVERT ? &tk : NULL;
    int tok_open = 0, tok_flag = 0;
    huff *H = malloc(5 * sizeof *H);
    if (!H) { seterr(err, errlen, "rar3: out of memory"); return -1; }
    huff *hm = &H[0], *hd = &H[1], *hl = &H[2], *hr = &H[3], *hb = &H[4];
    uint8_t tables[HT];
    memcpy(tables, h->tables, HT);
    huff_make(hm, tables, NC); huff_make(hd, tables + NC, DC); huff_make(hl, tables + NC + DC, LDC); huff_make(hr, tables + NC + DC + LDC, RC);
    uint64_t lastlen = h->lastlen, prevlow = h->prevlow, lowrep = h->lowrep, ntok = h->ntok;
    kbr K = { rec + h->kept_at, rn - h->kept_at, 0, h->kbits };
    uint64_t obits = h->cbits;                  /* (convert) the bits the unit's stream has made so far */
    int in2 = h->layout >= 2, in3 = h->layout == 3;
    int rc = -1;
    if (mode == WALK_BUILD) bw_put(o, h->carry, (unsigned)h->cbits);
    uint64_t pos = 0, lit = 0;
    size_t xi = h->xat, ri = h->runs_at;
    uint64_t xnext = UINT64_MAX, xleft = h->nx;
    uint8_t xval = 0;
    if (xleft) { uint64_t g = 0; if (get_v(rec, rn, &xi, &g) || xi >= rn) goto bad; xnext = g; xval = rec[xi++]; xleft--; }
    int pending = (h->flags & 1) != 0;
    uint32_t rmean = 8;                         /* (layout 2) the runs' running mean, times 8 */
    /* OUT: bits that go to the stream (build: written; convert: counted, and copied to k2 unless dropped) */
#define OUTB(v, nb) do { unsigned nb2_ = (nb); if (mode == WALK_BUILD) bw_put(o, (v), nb2_); obits += nb2_; } while (0)
#define KPEEK kb_peek16(&K)
#define KSKIP(nb) do { unsigned nb_ = (nb); if (K.bit + nb_ > K.end) goto bad; uint32_t v_ = kb_peek16(&K) >> (16 - nb_); OUTB(v_, nb_); if (mode == WALK_CONVERT) bw_put(kw, v_, nb_); K.bit += nb_; } while (0)
#define KREAD(nb, var) do { unsigned nb_ = (nb); if (K.bit + nb_ > K.end) goto bad; var = kb_peek16(&K) >> (16 - nb_); K.bit += nb_; } while (0)
#define KALIGN do { unsigned pad_ = (unsigned)((8 - (obits & 7)) & 7); KSKIP(pad_); } while (0)
#define REMAKE do { huff_make(hm, tables, NC); huff_make(hd, tables + NC, DC); huff_make(hl, tables + NC + DC, LDC); huff_make(hr, tables + NC + DC + LDC, RC); prevlow = lowrep = 0; } while (0)
#define TOKFLUSH do { if (mode == WALK_CONVERT && tok_open) { if (target == 3) bw_put(k2, (uint32_t)tok_flag, 1); bw_append(k2, &tk); tk.n = 0; tk.na = 0; tk.acc = 0; tok_open = 0; tok_flag = 0; } } while (0)
    for (uint64_t t = 0; t <= ntok; ++t) {
        uint64_t run;
        TOKFLUSH;
        if (!in2) {
            if (t < ntok) { if (get_v(rec, rn, &ri, &run)) goto bad; }
            else run = h->frun;
        } else {
            /* an adaptive Rice code: q = run >> k ones and a zero, then k low bits; 24 ones: a gamma code of run + 1 */
            unsigned rk = rice_k(rmean), q = 0;
            uint32_t b1;
            for (;;) { KREAD(1, b1); if (!b1) break; if (++q == RICE_ESC) break; }
            if (q < RICE_ESC) {
                run = (uint64_t)q << rk;
                for (unsigned z = rk; z-- > 0;) { KREAD(1, b1); run |= (uint64_t)b1 << z; }
            } else {
                unsigned z = 0;
                for (;;) { KREAD(1, b1); if (b1) break; if (++z > 62) goto bad; }
                run = 1;
                for (unsigned zz = 0; zz < z; ++zz) { KREAD(1, b1); run = run << 1 | b1; }
                run -= 1;
            }
        }
        if (mode == WALK_CONVERT) {
            unsigned rk = rice_k(rmean);
            uint64_t q = run >> rk;
            if (q < RICE_ESC) {
                for (uint64_t z = 0; z < q; ++z) bw_put(k2, 1, 1);
                bw_put(k2, 0, 1);
                for (unsigned z = rk; z-- > 0;) bw_put(k2, (uint32_t)(run >> z) & 1, 1);
            } else {
                for (unsigned z = 0; z < RICE_ESC; ++z) bw_put(k2, 1, 1);
                uint64_t v = run + 1;
                unsigned nb = 0;
                while ((v >> nb) > 1) ++nb;
                for (unsigned z = 0; z < nb; ++z) bw_put(k2, 0, 1);
                for (unsigned z = nb + 1; z-- > 0;) bw_put(k2, (uint32_t)(v >> z) & 1, 1);
            }
        }
        rmean = rmean - (rmean >> 3) + (run > (1u << 24) ? (1u << 24) : (uint32_t)run);
        for (uint64_t r = 0; r < run; ++r, ++lit, ++pos) {
            uint8_t c;
            if (lit == xnext) {
                c = xval;
                if (xleft) { uint64_t g = 0; if (get_v(rec, rn, &xi, &g) || xi >= rn) goto bad; xnext += g; xval = rec[xi++]; xleft--; } else xnext = UINT64_MAX;
            } else {
                if (pos >= cn) { seterr(err, errlen, "rar3: a literal past the unit's content"); goto fail; }
                c = W[pos];
            }
            if (!hm->len[c]) { seterr(err, errlen, "rar3: a literal the tables have no code for"); goto fail; }
            OUTB(hm->code[c], hm->len[c]);
        }
        if (t == ntok) break;
        tok_open = 1;
        if (in3 && mode == WALK_BUILD) {
            uint32_t f3;
            KREAD(1, f3);
            if (f3) {   /* a long match at the longest nearest place: its symbol, length bits and distance made again */
                uint32_t bd, bl = pred_best(P, pbase + pos, &bd);
                if (bl < 3 || bl > 258) { seterr(err, errlen, "rar3: a predicted match that is not found"); goto fail; }
                int k = 27;
                while (LBASE[k] + 3u > bl) --k;
                uint32_t ex = bl - 3 - LBASE[k];
                if (ex >= (1u << LBITS[k]) || !hm->len[271 + k]) { seterr(err, errlen, "rar3: a predicted match the tables do not code"); goto fail; }
                OUTB(hm->code[271 + k], hm->len[271 + k]);
                OUTB(ex, LBITS[k]);
                unsigned ds = DC - 1;
                while (DBASE[ds] > bd - 1) --ds;
                int use16 = 0;
                if (ds > 9 && DBITS[ds] && lowrep == 0 && ((bd - 1 - DBASE[ds]) & 15) == prevlow) KREAD(1, use16);
                uint64_t before = bw_bits(o);
                if (put_dist(o, hd, hl, bd, &prevlow, &lowrep, use16)) { seterr(err, errlen, "rar3: a predicted distance the tables do not code"); goto fail; }
                obits += bw_bits(o) - before;
                uint32_t len = bl + (bd >= 0x2000) + (bd >= 0x40000);
                lastlen = len;
                pos += len;
                continue;
            }
        }
        if (pending) {
            pending = 0;
            int ret;
            READ_TABLES(KPEEK, KSKIP, KALIGN, 0, (t + 1 == ntok && (h->flags & 4)), tables, hb, ret);
            if (ret == 1) { if (t + 1 == ntok && (h->flags & 4)) continue; goto bad; }
            if (ret < 0) goto bad;
            REMAKE;
            continue;
        }
        unsigned l, sym = huff_get(hm, KPEEK, &l);
        KSKIP(l);
        if (sym < 256) goto bad;
        if (sym == 256) {
            unsigned f = KPEEK >> 15;
            KSKIP(1);
            if (f) {
                int ret;
                READ_TABLES(KPEEK, KSKIP, KALIGN, 0, (t + 1 == ntok && (h->flags & 4)), tables, hb, ret);
                if (ret == 1) { if (t + 1 == ntok && (h->flags & 4)) continue; goto bad; }
                if (ret < 0) goto bad;
                REMAKE;
                continue;
            }
            KSKIP(1);
            continue;
        }
        if (sym == 257) {
            unsigned first = KPEEK >> 8, len;
            KSKIP(8);
            len = (first & 7) + 1;
            if (len == 7) { len = (KPEEK >> 8) + 7; KSKIP(8); }
            else if (len == 8) { len = KPEEK; KSKIP(16); }
            for (unsigned q = 0; q < len; ++q) KSKIP(8);
            continue;
        }
        uint32_t len;
        if (sym == 258) { len = (uint32_t)lastlen; if (!len) continue; }
        else if (sym < 263) {
            unsigned ls = huff_get(hr, KPEEK, &l);
            KSKIP(l);
            if (ls >= RC) goto bad;
            len = LBASE[ls] + 2;
            if (LBITS[ls]) { len += KPEEK >> (16 - LBITS[ls]); KSKIP(LBITS[ls]); }
            lastlen = len;
        } else if (sym < 271) {
            unsigned bits = SBITS[sym - 263];
            len = 2;
            lastlen = 2;
            if (mode == WALK_CONVERT || in2) {
                uint32_t flag;
                if (mode == WALK_CONVERT) {
                    uint32_t ex;
                    KREAD(bits, ex);
                    uint32_t dist = SBASE[sym - 263] + 1 + ex;
                    uint32_t pd = pred_short(P, pbase + pos);
                    flag = pd == dist;
                    bw_put(kw, flag, 1);
                    if (!flag) bw_put(kw, ex, bits);
                    obits += bits;
                } else {
                    KREAD(1, flag);
                    if (flag) {
                        uint32_t pd = pred_short(P, pbase + pos);
                        if (!pd || pd < SBASE[sym - 263] + 1u || pd - SBASE[sym - 263] - 1 >= (1u << bits)) { seterr(err, errlen, "rar3: a predicted distance that does not fit"); goto fail; }
                        OUTB(pd - SBASE[sym - 263] - 1, bits);
                    } else KSKIP(bits);
                }
            } else KSKIP(bits);
        } else {
            unsigned kk = sym - 271;
            if (kk >= 28) goto bad;
            uint32_t l0 = LBASE[kk] + 3;
            if (LBITS[kk]) { l0 += KPEEK >> (16 - LBITS[kk]); KSKIP(LBITS[kk]); }
            uint32_t dist = 0;
            if (mode == WALK_CONVERT) {
                /* the distance bits as kept */
                uint64_t b0 = K.bit;
                unsigned ds = huff_get(hd, KPEEK, &l);
                uint32_t x_;
                KREAD(l, x_);
                if (ds >= DC) goto bad;
                dist = DBASE[ds] + 1;
                unsigned bits = DBITS[ds];
                int used16 = 0, lowfree = 0;
                if (bits) {
                    if (ds > 9) {
                        if (bits > 4) { KREAD(bits - 4, x_); dist += x_ << 4; }
                        if (lowrep > 0) dist += (uint32_t)prevlow;
                        else {
                            unsigned lo = huff_get(hl, KPEEK, &l);
                            KREAD(l, x_);
                            if (lo == 16) { used16 = 1; dist += (uint32_t)prevlow; } else dist += lo;
                            lowfree = 1;
                        }
                    } else { KREAD(bits, x_); dist += x_; }
                }
                uint64_t b1 = K.bit;
                uint32_t pd = pred_long(P, pbase + pos, l0);
                /* predicted: the bits made again from it must be these (the low distance's two codings: a choice bit) */
                int flag = pd == dist;
                if (flag) {
                    bitw tw;
                    memset(&tw, 0, sizeof tw);
                    uint64_t pl = prevlow, lr = lowrep;
                    int ok = put_dist(&tw, hd, hl, dist, &pl, &lr, used16) == 0;
                    bw_pad(&tw);
                    uint64_t nb = b1 - b0;
                    /* compare t's bits with the kept bits [b0, b1) */
                    kbr K2 = K;
                    K2.bit = b0;
                    for (uint64_t q = 0; ok && q < nb; q += 16) {
                        unsigned m = nb - q > 16 ? 16 : (unsigned)(nb - q);
                        uint32_t a = kb_peek16(&K2) >> (16 - m);
                        kbr T = { tw.p, tw.n, q, (uint64_t)tw.n * 8 };
                        uint32_t bb = kb_peek16(&T) >> (16 - m);
                        ok = a == bb;
                        K2.bit += m;
                    }
                    if (tw.fail || bw_bits(&tw) < nb) ok = 0;
                    free(tw.p);
                    flag = ok;
                }
                bw_put(kw, (uint32_t)flag, 1);
                if (!flag) {
                    /* the bits as they were */
                    kbr K2 = K;
                    K2.bit = b0;
                    for (uint64_t q = b0; q < b1;) { unsigned m = b1 - q > 16 ? 16 : (unsigned)(b1 - q); bw_put(kw, kb_peek16(&K2) >> (16 - m), m); K2.bit += m; q += m; }
                }
                if (flag && lowfree) {
                    /* the choice bit, only where both codings were open: a low part equal to the last one, no repeat running */
                    unsigned ds2 = DC - 1;
                    while (DBASE[ds2] > dist - 1) --ds2;
                    if (((dist - 1 - DBASE[ds2]) & 15) == prevlow) bw_put(kw, (uint32_t)used16, 1);
                }
                obits += b1 - b0;
                if (target == 3) {
                    /* the longest nearest match: the token is its flag (and the low distance's choice bit) alone */
                    uint32_t bd, bl = pred_best(P, pbase + pos, &bd);
                    if (flag && bl == l0 && bd == dist) {
                        tk.n = 0; tk.na = 0; tk.acc = 0;
                        if (lowfree) {
                            unsigned ds2 = DC - 1;
                            while (DBASE[ds2] > dist - 1) --ds2;
                            if (((dist - 1 - DBASE[ds2]) & 15) == prevlow) bw_put(kw, (uint32_t)used16, 1);
                        }
                        tok_flag = 1;
                    }
                }
                /* the state after the distance */
                if (bits && ds > 9) {
                    if (lowrep > 0) lowrep--;
                    else if (used16) lowrep = LOW_DIST_REP - 1;
                    else { unsigned ds2 = ds; prevlow = (dist - 1 - DBASE[ds2]) & 15; }
                }
            } else if (in2) {
                uint32_t flag;
                KREAD(1, flag);
                if (flag) {
                    dist = pred_long(P, pbase + pos, l0);
                    if (!dist) { seterr(err, errlen, "rar3: a predicted distance that is not found"); goto fail; }
                    unsigned ds = DC - 1;
                    while (DBASE[ds] > dist - 1) --ds;
                    int use16 = 0;
                    if (ds > 9 && DBITS[ds] && lowrep == 0 && ((dist - 1 - DBASE[ds]) & 15) == prevlow) KREAD(1, use16);
                    bitw *dst = o;
                    uint64_t before = bw_bits(dst);
                    if (put_dist(dst, hd, hl, dist, &prevlow, &lowrep, use16)) { seterr(err, errlen, "rar3: a predicted distance the tables do not code"); goto fail; }
                    obits += bw_bits(dst) - before;
                } else {
                    unsigned ds = huff_get(hd, KPEEK, &l);
                    KSKIP(l);
                    if (ds >= DC) goto bad;
                    dist = DBASE[ds] + 1;
                    unsigned bits = DBITS[ds];
                    if (bits) {
                        if (ds > 9) {
                            if (bits > 4) { dist += (KPEEK >> (20 - bits)) << 4; KSKIP(bits - 4); }
                            if (lowrep > 0) { lowrep--; dist += (uint32_t)prevlow; }
                            else {
                                unsigned lo = huff_get(hl, KPEEK, &l);
                                KSKIP(l);
                                if (lo == 16) { lowrep = LOW_DIST_REP - 1; dist += (uint32_t)prevlow; }
                                else { dist += lo; prevlow = lo; }
                            }
                        } else { dist += KPEEK >> (16 - bits); KSKIP(bits); }
                    }
                }
            } else {
                unsigned ds = huff_get(hd, KPEEK, &l);
                KSKIP(l);
                if (ds >= DC) goto bad;
                dist = DBASE[ds] + 1;
                unsigned bits = DBITS[ds];
                if (bits) {
                    if (ds > 9) {
                        if (bits > 4) { dist += (KPEEK >> (20 - bits)) << 4; KSKIP(bits - 4); }
                        if (lowrep > 0) { lowrep--; dist += (uint32_t)prevlow; }
                        else {
                            unsigned lo = huff_get(hl, KPEEK, &l);
                            KSKIP(l);
                            if (lo == 16) { lowrep = LOW_DIST_REP - 1; dist += (uint32_t)prevlow; }
                            else { dist += lo; prevlow = lo; }
                        }
                    } else { dist += KPEEK >> (16 - bits); KSKIP(bits); }
                }
            }
            len = l0 + (dist >= 0x2000) + (dist >= 0x40000);
            lastlen = len;
        }
        pos += len;
    }
    /* the tail */
    TOKFLUSH;
    if (mode == WALK_CONVERT) kw = k2;
    while (K.bit < K.end) { uint64_t r = K.end - K.bit; KSKIP(r > 16 ? 16 : (unsigned)r); }
    if (pos < cn) { seterr(err, errlen, "rar3: the unit's tokens make %llu of its %zu bytes", (unsigned long long)pos, cn); goto fail; }
    rc = 0;
    goto fail;
bad:
    seterr(err, errlen, "rar3: the record does not read");
fail:
#undef OUTB
#undef KPEEK
#undef KSKIP
#undef KREAD
#undef KALIGN
#undef REMAKE
#undef TOKFLUSH
    free(H);
    free(tk.p);
    return rc;
}

static int build_any(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, const uint8_t *pw, size_t pwn,
                     uint8_t *out, size_t n, char *err, size_t errlen)
{
    rhead h;
    if (parse_head(rec, rn, cn, &h, err, errlen)) return -1;
    int rc = -1;
    uint8_t *W = NULL;
    bitw w;
    memset(&w, 0, sizeof w);
    pred P;
    memset(&P, 0, sizeof P);
    size_t base = h.layout >= 2 ? pwn : 0;
    W = malloc(base + cn + 1);
    if (!W) { seterr(err, errlen, "rar3: out of memory"); goto done; }
    if (base) memcpy(W, pw, pwn);
    if (unit_window(&h, content, cn, W + base)) { seterr(err, errlen, "rar3: a transform does not undo"); goto done; }
    if (h.layout >= 2 && pred_init(&P, W, base + cn, (uint32_t)h.dict)) { seterr(err, errlen, "rar3: out of memory"); goto done; }
    if (walk(WALK_BUILD, 0, rec, rn, &h, W + base, cn, &P, base, &w, NULL, err, errlen)) goto done;
    bw_spill(&w);
    if ((uint64_t)w.n * 8 + w.na < (h.skip + n) * 8) bw_pad(&w);
    if (w.fail) { seterr(err, errlen, "rar3: out of memory"); goto done; }
    if (w.n < h.skip + n) { seterr(err, errlen, "rar3: the unit makes %zu of its %zu bytes", w.n > h.skip ? w.n - (size_t)h.skip : 0, n); goto done; }
    memcpy(out, w.p + h.skip, n);
    rc = 0;
done:
    pred_free(&P);
    free(W);
    free(w.p);
    free(h.tr);
    return rc;
}

int r3_build(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen)
{
    if (rn >= 3 && rec[2] != 1) { seterr(err, errlen, "rar3: not an R3LZ/1 record"); return -1; }
    return build_any(rec, rn, content, cn, NULL, 0, out, n, err, errlen);
}

int r3_build2(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, const uint8_t *pw, size_t pwn, uint8_t *out, size_t n,
              char *err, size_t errlen)
{
    if (rn >= 3 && rec[2] != 2 && rec[2] != 3) { seterr(err, errlen, "rar3: not an R3LZ/2 or /3 record"); return -1; }
    return build_any(rec, rn, content, cn, pw, pwn, out, n, err, errlen);
}

static int convert_to(int target, const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, const uint8_t *pw, size_t pwn, uint32_t dict,
                      uint8_t **out, size_t *outn, char *err, size_t errlen);
int r3_convert2(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, const uint8_t *pw, size_t pwn, uint32_t dict,
                uint8_t **out, size_t *outn, char *err, size_t errlen)
{
    return convert_to(2, rec, rn, content, cn, pw, pwn, dict, out, outn, err, errlen);
}
int r3_convert3(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, const uint8_t *pw, size_t pwn, uint32_t dict,
                uint8_t **out, size_t *outn, char *err, size_t errlen)
{
    return convert_to(3, rec, rn, content, cn, pw, pwn, dict, out, outn, err, errlen);
}
static int convert_to(int target, const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, const uint8_t *pw, size_t pwn, uint32_t dict,
                      uint8_t **out, size_t *outn, char *err, size_t errlen)
{
    rhead h;
    *out = NULL;
    if (rn >= 3 && rec[2] != 1) { seterr(err, errlen, "rar3: not an R3LZ/1 record"); return -1; }
    if (parse_head(rec, rn, cn, &h, err, errlen)) return -1;
    int rc = -1;
    uint8_t *W = malloc(pwn + cn + 1);
    bitw k2;
    memset(&k2, 0, sizeof k2);
    pred P;
    memset(&P, 0, sizeof P);
    if (!W || pred_init(&P, W, pwn + cn, dict)) { seterr(err, errlen, "rar3: out of memory"); goto done; }
    if (pwn) memcpy(W, pw, pwn);
    if (unit_window(&h, content, cn, W + pwn)) { seterr(err, errlen, "rar3: a transform does not undo"); goto done; }
    if (walk(WALK_CONVERT, target, rec, rn, &h, W + pwn, cn, &P, pwn, NULL, &k2, err, errlen)) goto done;
    uint64_t kbits = bw_bits(&k2);
    bw_pad(&k2);
    if (k2.fail) { seterr(err, errlen, "rar3: out of memory"); goto done; }
    /* the head up to the explicit literals as it is, then the dictionary, tokens and kept bits */
    size_t headn = h.runs_at;
    /* (layout 1: ntok, frun, kbits precede runs_at; find the explicit literals' end) */
    size_t i = h.xat;
    for (uint64_t t = 0; t < h.nx; ++t) { uint64_t g; get_v(rec, rn, &i, &g); ++i; }
    headn = i;
    uint8_t *R = malloc(headn + 40 + k2.n);
    if (!R) { seterr(err, errlen, "rar3: out of memory"); goto done; }
    memcpy(R, rec, headn);
    R[2] = (uint8_t)target;
    size_t k = headn;
#define V(x) do { uint64_t v_ = (uint64_t)(x); while (v_ >= 0x80) { R[k++] = (uint8_t)(v_ | 0x80); v_ >>= 7; } R[k++] = (uint8_t)v_; } while (0)
    V(dict); V(h.ntok); V(kbits);
#undef V
    if (k2.n) memcpy(R + k, k2.p, k2.n);
    k += k2.n;
    *out = R;
    *outn = k;
    rc = 0;
done:
    pred_free(&P);
    free(W);
    free(k2.p);
    free(h.tr);
    return rc;
}
