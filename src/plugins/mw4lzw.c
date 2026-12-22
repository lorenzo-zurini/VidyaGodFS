/* mw4lzw.c - MechWarrior 4's LZW codec (mw4lzw.h). Our own code. */
#include "mw4lzw.h"

#include <stdlib.h>
#include <string.h>

#define LZ_CLEAR 256u
#define LZ_END 257u
#define LZ_FIRST 258u
#define LZ_MAXBITS 12u
#define LZ_SIZE (1u << LZ_MAXBITS)

int mw4lzw_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, size_t *used)
{
    /* the dictionary as (prefix code, last byte, length) */
    uint16_t pre[LZ_SIZE];
    unsigned char last[LZ_SIZE], first[LZ_SIZE];
    uint32_t len[LZ_SIZE];
    const uint64_t bits = (uint64_t)n * 8;
    uint64_t bp = 0;
    unsigned nbits = 9, nxt = LZ_FIRST;
    int have_prev = 0, widened = 0;
    unsigned prev = 0;
    size_t out = 0;
    for (;;) {
        /* the code size just grew with the entry the last code added: the encoder, which adds no entry after its last
         * code, wrote an end code there one bit narrower (nothing else can read as 257 in those bits) */
        if (widened && bp + nbits - 1 <= bits) {
            unsigned c = 0;
            for (unsigned i = 0; i < nbits - 1; ++i) c |= (unsigned)((src[(bp + i) >> 3] >> ((bp + i) & 7)) & 1) << i;
            if (c == LZ_END) { bp += nbits - 1; break; }
        }
        widened = 0;
        if (bp + nbits > bits) return -1;
        unsigned c = 0;
        for (unsigned i = 0; i < nbits; ++i, ++bp) c |= (unsigned)((src[bp >> 3] >> (bp & 7)) & 1) << i;
        if (c == LZ_CLEAR) { nbits = 9; nxt = LZ_FIRST; have_prev = 0; continue; }
        if (c == LZ_END) break;
        size_t elen;
        unsigned char efirst;
        if (c < 256) { elen = 1; efirst = (unsigned char)c; if (out >= dn) return -1; dst[out] = (unsigned char)c; }
        else if (c < nxt) {
            elen = len[c];
            if (elen > dn - out) return -1;
            unsigned k = c;
            for (size_t i = elen; i-- > 0;) {
                if (k < 256) { dst[out + i] = (unsigned char)k; if (i) return -1; break; }
                dst[out + i] = last[k];
                k = pre[k];
            }
            efirst = first[c];
        } else if (c == nxt && have_prev && nxt < LZ_SIZE) {
            /* the previous string (just written before out) and its own first byte */
            const size_t plen = prev < 256 ? 1 : len[prev];
            elen = plen + 1;
            if (elen > dn - out || plen > out) return -1;
            memcpy(dst + out, dst + out - plen, plen);
            dst[out + plen] = dst[out - plen];
            efirst = dst[out];
        } else
            return -1;
        if (have_prev && nxt < LZ_SIZE) {
            pre[nxt] = (uint16_t)prev;
            last[nxt] = efirst;
            first[nxt] = prev < 256 ? (unsigned char)prev : first[prev];
            len[nxt] = (prev < 256 ? 1 : len[prev]) + 1;
            ++nxt;
            if (nxt >= (1u << nbits) && nbits < LZ_MAXBITS) { ++nbits; widened = 1; }
        }
        out += elen;
        prev = c;
        have_prev = 1;
    }
    if (out != dn) return -1;
    *used = (size_t)((bp + 7) >> 3);
    return 0;
}

typedef struct wr { unsigned char *out; size_t cap, n; uint32_t acc; unsigned na; } wr;
static void put(wr *w, unsigned c, unsigned nb)
{
    w->acc |= (uint32_t)c << w->na;
    w->na += nb;
    while (w->na >= 8) {
        if (w->n < w->cap) w->out[w->n] = (unsigned char)w->acc;
        ++w->n;
        w->acc >>= 8;
        w->na -= 8;
    }
}

#define HBITS 14u
#define HSIZE (1u << HBITS)

size_t mw4lzw_encode(const unsigned char *dec, size_t dn, unsigned char *out, size_t cap)
{
    /* the dictionary: an open-addressed hash of (prefix code << 8 | byte) -> code */
    uint32_t *hk = malloc(HSIZE * sizeof *hk);
    uint16_t *hv = malloc(HSIZE * sizeof *hv);
    if (!hk || !hv) { free(hk); free(hv); return (size_t)-1; }
    memset(hk, 0xFF, HSIZE * sizeof *hk);
    wr w = { out, cap, 0, 0, 0 };
    unsigned nbits = 9, nxt = LZ_FIRST;
    put(&w, LZ_CLEAR, 9);
    if (dn) {
        unsigned code = dec[0];
        for (size_t i = 1; i < dn; ++i) {
            const unsigned c = dec[i];
            const uint32_t key = (uint32_t)code << 8 | c;
            uint32_t h = (key * 2654435761u) >> (32 - HBITS);
            while (hk[h] != 0xFFFFFFFFu && hk[h] != key) h = (h + 1) & (HSIZE - 1);
            if (hk[h] == key) { code = hv[h]; continue; }
            put(&w, code, nbits);
            if (nxt < LZ_SIZE) {
                hk[h] = key;
                hv[h] = (uint16_t)nxt;
                ++nxt;
                if (nxt > (1u << nbits) && nbits < LZ_MAXBITS) ++nbits;
            } else {
                put(&w, LZ_CLEAR, nbits);
                memset(hk, 0xFF, HSIZE * sizeof *hk);
                nxt = LZ_FIRST;
                nbits = 9;
            }
            code = c;
        }
        put(&w, code, nbits);
    }
    put(&w, LZ_END, nbits);
    if (w.na) {
        if (w.n < w.cap) w.out[w.n] = (unsigned char)w.acc;
        ++w.n;
    }
    free(hk);
    free(hv);
    return w.n;
}
