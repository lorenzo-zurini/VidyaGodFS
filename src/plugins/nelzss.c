/* nelzss.c - Mark Nelson's LZSS with a 12- or 13-bit window index (nelzss.h). The same algorithm as segs.c's fixed
 * 12-bit copy (Homeworld's NLZSS), its window and tree sized by the index width. */
#include "nelzss.h"

#include <stdlib.h>
#include <string.h>

#define NZ_LB 4
#define NZ_WMAX (1 << NELZ_MAX_BITS)

struct nelz {
    unsigned ib, ws, be, la;   /* index bits, window size, break-even, look-ahead */
    int par[NZ_WMAX + 1], lc[NZ_WMAX + 1], sc[NZ_WMAX + 1];
    unsigned char win[NZ_WMAX];
};

nelz *nelz_new(unsigned index_bits)
{
    if (index_bits < NELZ_MIN_BITS || index_bits > NELZ_MAX_BITS) return NULL;
    nelz *z = malloc(sizeof *z);
    if (!z) return NULL;
    z->ib = index_bits;
    z->ws = 1u << index_bits;
    z->be = (1 + index_bits + NZ_LB) / 9;
    z->la = (1u << NZ_LB) + z->be;
    return z;
}

void nelz_free(nelz *z) { free(z); }

uint64_t nelz_decode(unsigned index_bits, const unsigned char *src, size_t n, unsigned char *out, uint64_t cap, size_t *used)
{
    *used = n + 1;
    if (index_bits < NELZ_MIN_BITS || index_bits > NELZ_MAX_BITS) return 0;
    const unsigned ws = 1u << index_bits, mask = ws - 1, be = (1 + index_bits + NZ_LB) / 9;
    unsigned char win[NZ_WMAX];
    memset(win, 0, ws);
    uint64_t bit = 0, nb = (uint64_t)n * 8, o = 0;
    unsigned pos = 1;
#define NZBITS(k, v) do { v = 0; for (unsigned q_ = 0; q_ < (k); ++q_) { if (bit >= nb) return o; v = v << 1 | ((src[bit >> 3] >> (7 - (bit & 7))) & 1); ++bit; } } while (0)
    for (;;) {
        unsigned f, v;
        NZBITS(1u, f);
        if (f) {
            NZBITS(8u, v);
            if (o >= cap) return o;
            out[o++] = (unsigned char)v;
            win[pos] = (unsigned char)v;
            pos = (pos + 1) & mask;
        } else {
            unsigned mp, ml;
            NZBITS(index_bits, mp);
            if (mp == 0) { *used = (size_t)((bit + 7) >> 3); return o; }
            NZBITS((unsigned)NZ_LB, ml);
            ml += be + 1;
            for (unsigned k = 0; k < ml; ++k) {
                if (o >= cap) return o;
                unsigned char c = win[(mp + k) & mask];
                out[o++] = c;
                win[pos] = c;
                pos = (pos + 1) & mask;
            }
        }
    }
#undef NZBITS
}

#define MW(z, a) ((int)((unsigned)(a) & ((z)->ws - 1)))

static void nz_contract(nelz *z, int old, int nw)
{
    z->par[nw] = z->par[old];
    if (z->lc[z->par[old]] == old) z->lc[z->par[old]] = nw;
    else z->sc[z->par[old]] = nw;
    z->par[old] = 0;
}

static void nz_replace(nelz *z, int old, int nw)
{
    int p = z->par[old];
    if (z->sc[p] == old) z->sc[p] = nw;
    else z->lc[p] = nw;
    z->par[nw] = z->par[old];
    z->lc[nw] = z->lc[old];
    z->sc[nw] = z->sc[old];
    z->par[z->sc[nw]] = nw;
    z->par[z->lc[nw]] = nw;
    z->par[old] = 0;
}

static void nz_delete(nelz *z, int p)
{
    if (z->par[p] == 0) return;
    if (z->lc[p] == 0) nz_contract(z, p, z->sc[p]);
    else if (z->sc[p] == 0) nz_contract(z, p, z->lc[p]);
    else {
        int r = z->sc[p];
        while (z->lc[r] != 0) r = z->lc[r];
        nz_delete(z, r);   /* r has no larger child: one contraction, no deeper recursion */
        nz_replace(z, p, r);
    }
}

static int nz_add(nelz *z, int nw, int *mpos)
{
    if (nw == 0) return 0;
    const int root = (int)z->ws;
    int test = z->lc[root], ml = 0;
    for (;;) {
        int i, delta = 0;
        for (i = 0; i < (int)z->la; ++i) {
            delta = (int)z->win[MW(z, nw + i)] - (int)z->win[MW(z, test + i)];
            if (delta != 0) break;
        }
        if (i >= ml) {
            ml = i;
            *mpos = test;
            if (ml >= (int)z->la) { nz_replace(z, test, nw); return ml; }
        }
        int *child = delta >= 0 ? &z->lc[test] : &z->sc[test];
        if (*child == 0) {
            *child = nw;
            z->par[nw] = test;
            z->lc[nw] = 0;
            z->sc[nw] = 0;
            return ml;
        }
        test = *child;
    }
}

typedef struct nzout { unsigned char *p; size_t n, cap; unsigned acc, mask; int over; } nzout;
static void nz_bit(nzout *b, unsigned v)
{
    if (v) b->acc |= b->mask;
    b->mask >>= 1;
    if (!b->mask) {
        if (b->n < b->cap) b->p[b->n] = (unsigned char)b->acc;
        else b->over = 1;
        b->n++;
        b->acc = 0;
        b->mask = 0x80;
    }
}
static void nz_bits(nzout *b, unsigned v, unsigned k) { for (unsigned i = k; i-- > 0;) nz_bit(b, (v >> i) & 1); }

size_t nelz_encode(nelz *z, const unsigned char *dec, uint64_t dn, unsigned char *out, size_t cap)
{
    const int root = (int)z->ws, la_max = (int)z->la, be = (int)z->be;
    memset(z->win, 0, z->ws);
    memset(z->par, 0, sizeof(int) * (z->ws + 1));
    memset(z->lc, 0, sizeof(int) * (z->ws + 1));
    memset(z->sc, 0, sizeof(int) * (z->ws + 1));
    nzout b = { out, 0, cap, 0, 0x80, 0 };
    uint64_t src = 0;
    int cur = 1, la = 0;
    for (int i = 0; i < la_max && src < dn; ++i) { z->win[cur + i] = dec[src++]; la++; }
    z->lc[root] = cur;
    z->par[cur] = root;
    z->lc[cur] = 0;
    z->sc[cur] = 0;
    int ml = 0, mp = 0;
    while (la > 0) {
        int rc;
        if (ml > la) ml = la;
        if (ml <= be) {
            rc = 1;
            nz_bit(&b, 1);
            nz_bits(&b, z->win[cur], 8);
        } else {
            nz_bit(&b, 0);
            nz_bits(&b, (unsigned)mp, z->ib);
            nz_bits(&b, (unsigned)(ml - (be + 1)), NZ_LB);
            rc = ml;
        }
        for (int i = 0; i < rc; ++i) {
            nz_delete(z, MW(z, cur + la_max));
            if (src >= dn) la--;
            else z->win[MW(z, cur + la_max)] = dec[src++];
            cur = MW(z, cur + 1);
            if (la) ml = nz_add(z, cur, &mp);
        }
        if (b.over) return cap + 1;
    }
    nz_bit(&b, 0);
    nz_bits(&b, 0, z->ib);
    if (b.mask != 0x80) { if (b.n < b.cap) b.p[b.n] = (unsigned char)b.acc; else b.over = 1; b.n++; }
    return b.over ? cap + 1 : b.n;
}
