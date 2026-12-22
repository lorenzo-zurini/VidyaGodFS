/* lzsst.c - LZSS with a binary-tree match finder, as Haruhiko Okumura's LZSS.C (1989, public domain) and Mark Nelson's
 * LZSS.C (The Data Compression Book, 1991) find matches, in the variants two games packed their files with (lzsst.h).
 * Our own code: both trees written anew from the algorithms' descriptions, fitted to the streams' layouts. */
#include "lzsst.h"

#include <stdlib.h>
#include <string.h>

#define N LZSST_N
#define OKF LZSST_OK_F
#define NLF LZSST_NEL_F
#define OK_NIL N                 /* Okumura: no node */
#define NL_ROOT N                /* Nelson: the tree's root slot; 0 is no node */

struct lzsst {
    /* Okumura: the ring with F - 1 bytes mirrored past its end, and the trees (roots N + 1 + byte) */
    unsigned char tb[N + OKF - 1];
    int lson[N + 1], rson[N + 257], dad[N + 1];
    int mpos, mlen;
    /* Nelson: the window and the tree */
    unsigned char win[N];
    int par[N + 1], sm[N + 1], lg[N + 1];
};

lzsst *lzsst_new(void) { return calloc(1, sizeof(lzsst)); }
void lzsst_free(lzsst *w) { free(w); }

/* ---- Okumura ------------------------------------------------------------------------------------------------------- */

static void ok_insert(lzsst *t, int r)
{
    int i, p, cmp = 1;
    const unsigned char *key = &t->tb[r];
    p = N + 1 + key[0];
    t->rson[r] = t->lson[r] = OK_NIL;
    t->mlen = 0;
    for (;;) {
        if (cmp >= 0) {
            if (t->rson[p] != OK_NIL) p = t->rson[p];
            else { t->rson[p] = r; t->dad[r] = p; return; }
        } else {
            if (t->lson[p] != OK_NIL) p = t->lson[p];
            else { t->lson[p] = r; t->dad[r] = p; return; }
        }
        for (i = 1; i < (int)OKF; i++)
            if ((cmp = key[i] - t->tb[p + i]) != 0) break;
        if (i > t->mlen) {
            t->mpos = p;
            if ((t->mlen = i) >= (int)OKF) break;
        }
    }
    t->dad[r] = t->dad[p];
    t->lson[r] = t->lson[p];
    t->rson[r] = t->rson[p];
    t->dad[t->lson[p]] = r;
    t->dad[t->rson[p]] = r;
    if (t->rson[t->dad[p]] == p) t->rson[t->dad[p]] = r;
    else t->lson[t->dad[p]] = r;
    t->dad[p] = OK_NIL;
}

static void ok_delete(lzsst *t, int p)
{
    int q;
    if (t->dad[p] == OK_NIL) return;
    if (t->rson[p] == OK_NIL) q = t->lson[p];
    else if (t->lson[p] == OK_NIL) q = t->rson[p];
    else {
        q = t->lson[p];
        if (t->rson[q] != OK_NIL) {
            do { q = t->rson[q]; } while (t->rson[q] != OK_NIL);
            t->rson[t->dad[q]] = t->lson[q];
            t->dad[t->lson[q]] = t->dad[q];
            t->lson[q] = t->lson[p];
            t->dad[t->lson[p]] = q;
        }
        t->rson[q] = t->rson[p];
        t->dad[t->rson[p]] = q;
    }
    t->dad[q] = t->dad[p];
    if (t->rson[t->dad[p]] == p) t->rson[t->dad[p]] = q;
    else t->lson[t->dad[p]] = q;
    t->dad[p] = OK_NIL;
}

/* the ring's place p (and its mirror past the end) */
static void ok_put(lzsst *t, unsigned p, unsigned char c)
{
    p &= N - 1;
    t->tb[p] = c;
    if (p < OKF - 1) t->tb[p + N] = c;
}

size_t lzsst_ok_rel(lzsst *t, const unsigned char *dec, size_t dn, const unsigned char *tail, unsigned char *out, size_t cap)
{
    for (int i = N + 1; i <= (int)N + 256; i++) t->rson[i] = OK_NIL;
    for (int i = 0; i < (int)N; i++) t->dad[i] = OK_NIL;
    memset(t->tb, 0, sizeof t->tb);
    if (tail)   /* what lies past the stream's end: the F - 1 places after its last byte (r starts at N - F) */
        for (unsigned j = 0; j < OKF - 1; ++j) ok_put(t, (unsigned)(N - OKF + dn + j), tail[j]);
    unsigned char cb[17];
    size_t w = 0, cbp = 1;
    unsigned mask = 1;
    cb[0] = 0;
    int s = 0, r = N - OKF, len;
    size_t src = 0;
    for (len = 0; len < (int)OKF && src < dn; len++) t->tb[r + len] = dec[src++];
    if (len == 0) return 0;
    ok_insert(t, r);    /* (no strings of spaces before the start: a match never reaches before it) */
    do {
        if (t->mlen > len) t->mlen = len;
        if (t->mlen <= 2) {
            t->mlen = 1;
            cb[0] |= (unsigned char)mask;
            cb[cbp++] = t->tb[r];
        } else {
            unsigned f = (unsigned)(t->mpos - r) & (N - 1);
            cb[cbp++] = (unsigned char)f;
            cb[cbp++] = (unsigned char)((unsigned)(t->mlen - 3) << 4 | f >> 8);
        }
        if ((mask = (mask << 1) & 0xFF) == 0) {
            if (w > cap || cbp > cap - w) return cap + 1;
            memcpy(out + w, cb, cbp);
            w += cbp;
            cb[0] = 0;
            cbp = mask = 1;
        }
        int last = t->mlen, i;
        for (i = 0; i < last && src < dn; i++) {
            unsigned char c = dec[src++];
            ok_delete(t, s);
            t->tb[s] = c;
            if (s < (int)OKF - 1) t->tb[s + N] = c;
            s = (s + 1) & (N - 1);
            r = (r + 1) & (N - 1);
            ok_insert(t, r);
        }
        while (i++ < last) {
            ok_delete(t, s);
            s = (s + 1) & (N - 1);
            r = (r + 1) & (N - 1);
            if (--len) ok_insert(t, r);
        }
    } while (len > 0);
    if (cbp > 1) {
        if (w > cap || cbp > cap - w) return cap + 1;
        memcpy(out + w, cb, cbp);
        w += cbp;
    }
    return w;
}

size_t lzsst_ok_rel_decode(const unsigned char *src, size_t n, unsigned char *out, size_t dn)
{
    size_t p = 0, o = 0;
    unsigned flags = 0;
    while (o < dn) {
        flags >>= 1;
        if (!(flags & 0x100)) {
            if (p >= n) return SIZE_MAX;
            flags = src[p++] | 0xFF00u;
        }
        if (flags & 1) {
            if (p >= n) return SIZE_MAX;
            out[o++] = src[p++];
        } else {
            if (n - p < 2) return SIZE_MAX;
            unsigned f = src[p] | (unsigned)(src[p + 1] & 0x0F) << 8, l = (unsigned)(src[p + 1] >> 4) + 3;
            p += 2;
            size_t d = N - f;               /* f 0: 4096 back */
            if (d > o || l > dn - o) return SIZE_MAX;
            for (unsigned k = 0; k < l; ++k, ++o) out[o] = out[o - d];
        }
    }
    return p;
}

/* ---- Okumura, as LZSS.C writes its streams ------------------------------------------------------------------------ */

size_t lzsst_ok_abs(lzsst *t, const unsigned char *dec, size_t dn, unsigned char fill, unsigned char *out, size_t cap)
{
    for (int i = N + 1; i <= (int)N + 256; i++) t->rson[i] = OK_NIL;
    for (int i = 0; i < (int)N; i++) t->dad[i] = OK_NIL;
    memset(t->tb, 0, sizeof t->tb);
    unsigned char cb[17];
    size_t w = 0, cbp = 1;
    unsigned mask = 1;
    cb[0] = 0;
    int s = 0, r = N - OKF, len;
    for (int i = s; i < r; i++) t->tb[i] = fill;
    size_t src = 0;
    for (len = 0; len < (int)OKF && src < dn; len++) t->tb[r + len] = dec[src++];
    if (len == 0) return 0;
    for (int i = 1; i <= (int)OKF; i++) ok_insert(t, r - i);
    ok_insert(t, r);
    do {
        if (t->mlen > len) t->mlen = len;
        if (t->mlen <= 2) {
            t->mlen = 1;
            cb[0] |= (unsigned char)mask;
            cb[cbp++] = t->tb[r];
        } else {
            cb[cbp++] = (unsigned char)t->mpos;
            cb[cbp++] = (unsigned char)(((unsigned)t->mpos >> 4 & 0xF0) | (unsigned)(t->mlen - 3));
        }
        if ((mask = (mask << 1) & 0xFF) == 0) {
            if (w > cap || cbp > cap - w) return cap + 1;
            memcpy(out + w, cb, cbp);
            w += cbp;
            cb[0] = 0;
            cbp = mask = 1;
        }
        int last = t->mlen, i;
        for (i = 0; i < last && src < dn; i++) {
            unsigned char c = dec[src++];
            ok_delete(t, s);
            t->tb[s] = c;
            if (s < (int)OKF - 1) t->tb[s + N] = c;
            s = (s + 1) & (N - 1);
            r = (r + 1) & (N - 1);
            ok_insert(t, r);
        }
        while (i++ < last) {
            ok_delete(t, s);
            s = (s + 1) & (N - 1);
            r = (r + 1) & (N - 1);
            if (--len) ok_insert(t, r);
        }
    } while (len > 0);
    if (cbp > 1) {
        if (w > cap || cbp > cap - w) return cap + 1;
        memcpy(out + w, cb, cbp);
        w += cbp;
    }
    return w;
}

void lzsst_ok_abs_predict(lzsst *t, const unsigned char *dec, size_t dn, unsigned char fill, uint16_t *mpos, uint8_t *mlen)
{
    for (int i = N + 1; i <= (int)N + 256; i++) t->rson[i] = OK_NIL;
    for (int i = 0; i < (int)N; i++) t->dad[i] = OK_NIL;
    memset(t->tb, 0, sizeof t->tb);
    int s = 0, r = N - OKF, len;
    for (int i = s; i < r; i++) t->tb[i] = fill;
    size_t src = 0;
    for (len = 0; len < (int)OKF && src < dn; len++) t->tb[r + len] = dec[src++];
    if (len == 0) return;
    for (int i = 1; i <= (int)OKF; i++) ok_insert(t, r - i);
    ok_insert(t, r);
    /* (as lzsst_ok_abs, one byte at a time: the tree holds every place whatever items a stream took) */
    for (size_t p = 0; p < dn; ++p) {
        mpos[p] = (uint16_t)t->mpos;
        mlen[p] = (uint8_t)(t->mlen > len ? len : t->mlen);
        if (src < dn) {
            unsigned char c = dec[src++];
            ok_delete(t, s);
            t->tb[s] = c;
            if (s < (int)OKF - 1) t->tb[s + N] = c;
            s = (s + 1) & (N - 1);
            r = (r + 1) & (N - 1);
            ok_insert(t, r);
        } else {
            ok_delete(t, s);
            s = (s + 1) & (N - 1);
            r = (r + 1) & (N - 1);
            if (--len) ok_insert(t, r);
        }
    }
}

size_t lzsst_ok_abs_decode(const unsigned char *src, size_t n, unsigned char fill, unsigned char *out, size_t dn)
{
    unsigned char ring[N];
    memset(ring, fill, N - OKF);
    memset(ring + N - OKF, 0, OKF);
    size_t p = 0, o = 0;
    unsigned r = N - OKF, flags = 0;
    while (o < dn) {
        flags >>= 1;
        if (!(flags & 0x100)) {
            if (p >= n) return SIZE_MAX;
            flags = src[p++] | 0xFF00u;
        }
        if (flags & 1) {
            if (p >= n) return SIZE_MAX;
            out[o++] = ring[r] = src[p++];
            r = (r + 1) & (N - 1);
        } else {
            if (n - p < 2) return SIZE_MAX;
            unsigned at = src[p] | (unsigned)(src[p + 1] & 0xF0) << 4, l = (unsigned)(src[p + 1] & 0x0F) + 3;
            p += 2;
            for (unsigned k = 0; k < l && o < dn; ++k) {
                unsigned char c = ring[(at + k) & (N - 1)];
                out[o++] = ring[r] = c;
                r = (r + 1) & (N - 1);
            }
        }
    }
    return p;
}

/* ---- Nelson (Total Annihilation) ----------------------------------------------------------------------------------- */

#define MODW(a) ((a) & (N - 1))

static void nl_contract(lzsst *t, int old, int nw)
{
    t->par[nw] = t->par[old];
    if (t->lg[t->par[old]] == old) t->lg[t->par[old]] = nw;
    else t->sm[t->par[old]] = nw;
    t->par[old] = 0;
}

static void nl_replace(lzsst *t, int old, int nw)
{
    int parent = t->par[old];
    if (t->sm[parent] == old) t->sm[parent] = nw;
    else t->lg[parent] = nw;
    t->par[nw] = t->par[old];
    t->lg[nw] = t->lg[old];
    t->sm[nw] = t->sm[old];
    t->par[t->sm[nw]] = nw;
    t->par[t->lg[nw]] = nw;
    t->par[old] = 0;
}

static void nl_delete(lzsst *t, int p)
{
    if (t->par[p] == 0) return;
    if (t->lg[p] == 0) nl_contract(t, p, t->sm[p]);
    else if (t->sm[p] == 0) nl_contract(t, p, t->lg[p]);
    else {
        int rep = t->sm[p];
        while (t->lg[rep] != 0) rep = t->lg[rep];
        nl_delete(t, rep);
        nl_replace(t, p, rep);
    }
}

/* the longest match for the string at nw (signed bytes, the last of equal ones), nw then put in the tree */
static int nl_add(lzsst *t, int nw, int *mpos)
{
    if (nw == 0) return 0;
    int test = t->lg[NL_ROOT], ml = 0, delta = 0;
    for (;;) {
        int i;
        for (i = 0; i < (int)NLF; i++) {
            delta = (int)(signed char)t->win[MODW(nw + i)] - (int)(signed char)t->win[MODW(test + i)];
            if (delta != 0) break;
        }
        if (i >= ml) {
            ml = i;
            *mpos = test;
            if (ml >= (int)NLF) { nl_replace(t, test, nw); return ml; }
        }
        int *child = delta >= 0 ? &t->lg[test] : &t->sm[test];
        if (*child == 0) {
            *child = nw;
            t->par[nw] = test;
            t->lg[nw] = t->sm[nw] = 0;
            return ml;
        }
        test = *child;
    }
}

size_t lzsst_nel_ta(lzsst *t, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap)
{
    memset(t->win, 0, sizeof t->win);
    memset(t->par, 0, sizeof t->par);
    memset(t->sm, 0, sizeof t->sm);
    memset(t->lg, 0, sizeof t->lg);
    unsigned char cb[1 + 16];
    size_t w = 0, cbp = 1;
    unsigned mask = 1;
    cb[0] = 0;
    int cp = 1, la, ml = 0, mp = 0;
    size_t src = 0;
    for (la = 0; la < (int)NLF && src < dn; la++) t->win[cp + la] = dec[src++];
    t->lg[NL_ROOT] = cp;
    t->par[cp] = NL_ROOT;
    t->lg[cp] = t->sm[cp] = 0;
    for (int end = 0;;) {
        int rc = 1;
        if (la > 0) {
            if (ml > la) ml = la;
            if (ml <= 1) {
                cb[cbp++] = t->win[cp];
            } else {
                unsigned v = (unsigned)mp << 4 | (unsigned)(ml - 2);
                cb[0] |= (unsigned char)mask;
                cb[cbp++] = (unsigned char)v;
                cb[cbp++] = (unsigned char)(v >> 8);
                rc = ml;
            }
        } else {   /* the end: a match of place 0 */
            cb[0] |= (unsigned char)mask;
            cb[cbp++] = 0;
            cb[cbp++] = 0;
            end = 1;
        }
        if ((mask = (mask << 1) & 0xFF) == 0 || end) {
            if (w > cap || cbp > cap - w) return cap + 1;
            memcpy(out + w, cb, cbp);
            w += cbp;
            cb[0] = 0;
            cbp = mask = 1;
        }
        if (end) return w;
        for (int i = 0; i < rc; i++) {
            nl_delete(t, MODW(cp + (int)NLF));
            if (src >= dn) la--;
            else t->win[MODW(cp + (int)NLF)] = dec[src++];
            cp = MODW(cp + 1);
            if (la) ml = nl_add(t, cp, &mp);
        }
    }
}

size_t lzsst_nel_ta_decode(const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn)
{
    unsigned char ring[N];
    memset(ring, 0, sizeof ring);
    size_t p = 0, o = 0;
    unsigned w1 = 1, w2 = 1, w3;
    if (n < 1) return SIZE_MAX;
    w3 = src[p++];
    for (;;) {
        if ((w2 & w3) == 0) {
            if (p >= n || o >= cap) return SIZE_MAX;
            unsigned char c = src[p++];
            out[o++] = c;
            ring[w1] = c;
            w1 = (w1 + 1) & (N - 1);
        } else {
            if (n - p < 2) return SIZE_MAX;
            unsigned v = src[p] | (unsigned)src[p + 1] << 8, d = v >> 4, l = (v & 15) + 2;
            p += 2;
            if (d == 0) { *dn = o; return p; }
            if (l > cap - o) return SIZE_MAX;
            for (unsigned k = 0; k < l; ++k) {
                unsigned char c = ring[d];
                out[o++] = c;
                ring[w1] = c;
                d = (d + 1) & (N - 1);
                w1 = (w1 + 1) & (N - 1);
            }
        }
        w2 <<= 1;
        if (w2 & 0x100) {
            w2 = 1;
            if (p >= n) return SIZE_MAX;
            w3 = src[p++];
        }
    }
}
