/* lglzw.c - Looking Glass Technologies' LZW (lglzw.h). */
#include "lglzw.h"

#include <stdlib.h>
#include <string.h>

#define CODE_CLEAR 16382u
#define CODE_END 16383u
#define FIRST 256u
#define LAST 16381u                 /* the last string code */
#define NSTR (LAST + 1)

int lglzw_decode(const uint8_t *src, size_t n, uint8_t *out, size_t outcap, size_t *outlen, size_t *used, uint64_t *clears,
                 size_t *nclears)
{
    uint16_t *prefix = malloc(NSTR * sizeof *prefix);
    uint8_t *last = malloc(NSTR), *first = malloc(NSTR);
    uint32_t *len = malloc(NSTR * sizeof *len);
    int rc = -1;
    if (!prefix || !last || !first || !len) goto done;
    for (unsigned c = 0; c < FIRST; ++c) { last[c] = first[c] = (uint8_t)c; len[c] = 1; }
    uint64_t bits = 0;
    int nb = 0;
    size_t i = 0, o = 0, nc = 0;
    unsigned next = FIRST;
    int prev = -1;
    for (;;) {
        while (nb < 14) {
            if (i >= n) goto done;              /* no end code */
            bits = bits << 8 | src[i++];
            nb += 8;
        }
        unsigned c = (unsigned)(bits >> (nb - 14)) & 0x3FFF;
        nb -= 14;
        if (c == CODE_END) break;
        if (c == CODE_CLEAR) {
            if (nc >= LGLZW_MAX_CLEARS) goto done;
            clears[nc++] = o;
            next = FIRST; prev = -1;
            continue;
        }
        uint32_t L;
        uint8_t f;
        if (c < next) { L = len[c]; f = first[c]; }
        else if (c == next && prev >= 0 && next <= LAST) { L = len[prev] + 1; f = first[prev]; }
        else goto done;                          /* a code no string has */
        if (L > outcap - o) goto done;
        /* the string, written from its end */
        if (c < next) {
            unsigned k = c;
            for (uint32_t p = L; p-- > 0;) { out[o + p] = last[k]; k = prefix[k]; }
        } else {
            unsigned k = (unsigned)prev;
            for (uint32_t p = L - 1; p-- > 0;) { out[o + p] = last[k]; k = prefix[k]; }
            out[o + L - 1] = f;
        }
        if (prev >= 0 && next <= LAST) {
            prefix[next] = (uint16_t)prev; last[next] = f; first[next] = first[prev]; len[next] = len[prev] + 1;
            next++;
        }
        o += L;
        prev = (int)c;
    }
    *outlen = o;
    *used = i;
    *nclears = nc;
    rc = 0;
done:
    free(prefix); free(last); free(first); free(len);
    return rc;
}

/* the dictionary for encoding: (prefix code, byte) -> code, open addressing */
#define HBITS 15
#define HSIZE (1u << HBITS)

typedef struct bw { uint8_t *o; size_t cap, n; uint64_t acc; int nb; int over; } bw;
static void put(bw *w, unsigned code)
{
    w->acc = w->acc << 14 | code;
    w->nb += 14;
    while (w->nb >= 8) {
        if (w->n >= w->cap) { w->over = 1; w->nb -= 8; continue; }
        w->o[w->n++] = (uint8_t)(w->acc >> (w->nb - 8));
        w->nb -= 8;
    }
}

size_t lglzw_encode(const uint8_t *d, size_t dn, const uint64_t *clears, size_t nclears, uint8_t *out, size_t cap)
{
    for (size_t k = 1; k < nclears; ++k) if (clears[k] < clears[k - 1]) return (size_t)-1;
    uint32_t *key = malloc(HSIZE * sizeof *key);
    uint16_t *val = malloc(HSIZE * sizeof *val);
    if (!key || !val) { free(key); free(val); return (size_t)-1; }
    memset(key, 0xFF, HSIZE * sizeof *key);
    bw w = { out, cap, 0, 0, 0, 0 };
    unsigned next = FIRST;
    size_t ci = 0, i = 0;
    while (i < dn) {
        while (ci < nclears && clears[ci] < i) ci++;
        if (ci < nclears && clears[ci] == i) {
            put(&w, CODE_CLEAR);
            memset(key, 0xFF, HSIZE * sizeof *key);
            next = FIRST;
            ci++;
        }
        uint64_t stop = ci < nclears ? clears[ci] : dn;   /* a string never runs over a clear */
        unsigned code = d[i];
        size_t j = i + 1;
        for (; j < stop; ++j) {
            uint32_t k = (uint32_t)code << 8 | d[j];
            uint32_t h = (k * 2654435761u) >> (32 - HBITS);
            while (key[h] != 0xFFFFFFFFu && key[h] != k) h = (h + 1) & (HSIZE - 1);
            if (key[h] != k) {
                /* not held: the string ends here, and the dictionary takes it with this byte */
                if (next <= LAST) { key[h] = k; val[h] = (uint16_t)next++; }
                break;
            }
            code = val[h];
        }
        put(&w, code);
        i = j;
    }
    put(&w, CODE_END);
    if (w.nb) {
        if (w.n < cap) w.o[w.n++] = (uint8_t)(w.acc << (8 - w.nb));
        else w.over = 1;
    }
    free(key); free(val);
    return w.over ? (size_t)-1 : w.n;
}
