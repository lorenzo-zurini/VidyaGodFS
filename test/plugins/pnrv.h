/* pnrv.h - what test_nrv.c and test_upx.c share: a small NRV2B / NRV2D / NRV2E encoder written here from the format
 * (nrv.h), greedy (the longest match within a window, the last offset when it is as long), for streams to test with. Not
 * UCL's encoder (its streams differ): the codec must make ANY encoder's streams again from their ops. */
#ifndef PNRV_H
#define PNRV_H

#include "psimple.h"
#include "nrv.h"

typedef struct pnrv { ptest_buf o; int word; size_t wat; uint32_t w; int wn; } pnrv;

static inline void pn_bit(pnrv *e, unsigned b)
{
    if (e->wn == 0) { e->wat = e->o.n; for (int i = 0; i < e->word / 8; ++i) b_u8(&e->o, 0); e->w = 0; }
    e->w = e->w << 1 | (b & 1u);
    if (++e->wn == e->word) {
        for (int i = 0; i < e->word / 8; ++i) e->o.p[e->wat + (size_t)i] = (unsigned char)(e->w >> (8 * i));
        e->wn = 0;
    }
}
static inline void pn_flush(pnrv *e)
{
    if (!e->wn) return;
    uint32_t w = e->w << (e->word - e->wn);
    for (int i = 0; i < e->word / 8; ++i) e->o.p[e->wat + (size_t)i] = (unsigned char)(w >> (8 * i));
    e->wn = 0;
}
/* g >= 2: g = 1, then g = 2g + bit until a stop bit 1 */
static inline void pn_gamma1(pnrv *e, uint32_t g)
{
    int k = 31;
    while (!(g >> k)) k--;
    for (int i = k - 1; i >= 0; --i) { pn_bit(e, g >> i); pn_bit(e, i == 0); }
}
/* g >= 2, NRV2D/2E's offset gamma: g = 1; repeat { g = 2g + bit; stop bit; g = 2(g - 1) + bit } */
static inline void pn_gamma2(pnrv *e, uint32_t g)
{
    uint32_t x = g >> 1, d = g & 1, t[40];
    int n = 0;
    while (x != 1) { t[n++] = (x + 2) & 3; x = (x + 2) >> 2; }
    while (n--) { pn_bit(e, t[n] >> 1); pn_bit(e, 0); pn_bit(e, t[n] & 1); }
    pn_bit(e, d); pn_bit(e, 1);
}

/* the stream of d[0, n) */
static inline void pnrv_encode(ptest_buf *out, int kind, int word, const unsigned char *d, size_t n, size_t window)
{
    pnrv e;
    memset(&e, 0, sizeof e);
    e.word = word;
    uint32_t last = 1;
    size_t p = 0;
    uint32_t far = kind == NRV_2B ? 0xD00 : 0x500;
    while (p < n) {
        size_t best = 0, boff = 0;
        for (size_t off = 1; off <= p && off <= window; ++off) {
            size_t l = 0;
            while (p + l < n && d[p + l - off] == d[p + l] && l < 600) l++;
            if (l > best || (l == best && l && off == last)) { best = l; boff = off; }
        }
        size_t minl = 2 + (boff > far);
        if (best < minl || (kind != NRV_2B && boff != last && best < 3 && boff > 0x500)) {
            pn_bit(&e, 1);
            b_u8(&e.o, d[p]);
            p++;
            continue;
        }
        pn_bit(&e, 0);
        uint32_t off = (uint32_t)boff, len = (uint32_t)best;
        int rep = off == last;
        if (kind == NRV_2B) {
            if (rep) pn_gamma1(&e, 2);
            else { uint32_t v = off - 1; pn_gamma1(&e, (v >> 8) + 3); b_u8(&e.o, v & 255); }
            uint32_t m = len - 1 - (off > 0xD00);
            if (m <= 3) { pn_bit(&e, m >> 1); pn_bit(&e, m & 1); }
            else { pn_bit(&e, 0); pn_bit(&e, 0); pn_gamma1(&e, m - 2); }
        } else {
            uint32_t b1;
            uint32_t c = len - (off > 0x500);
            if (kind == NRV_2D) b1 = (c - 1) <= 3 ? (c - 1) >> 1 : 0;
            else b1 = c <= 3;
            if (rep) { pn_gamma2(&e, 2); pn_bit(&e, b1); }
            else { uint32_t v = (off - 1) << 1 | (1u - b1); pn_gamma2(&e, (v >> 8) + 3); b_u8(&e.o, v & 255); }
            if (kind == NRV_2D) {
                uint32_t m = c - 1;
                if (m <= 3) pn_bit(&e, m & 1);
                else { pn_bit(&e, 0); pn_gamma1(&e, m - 2); }
            } else {
                if (c <= 3) pn_bit(&e, c - 2);
                else if (c <= 5) { pn_bit(&e, 1); pn_bit(&e, c - 4); }
                else { pn_bit(&e, 0); pn_gamma1(&e, c - 4); }
            }
        }
        last = off;
        p += len;
    }
    /* the END: an offset code 0x1000002 and the byte 0xff */
    pn_bit(&e, 0);
    if (kind == NRV_2B) pn_gamma1(&e, 0x1000002u); else pn_gamma2(&e, 0x1000002u);
    b_u8(&e.o, 0xff);
    pn_flush(&e);
    *out = e.o;
}

#endif
