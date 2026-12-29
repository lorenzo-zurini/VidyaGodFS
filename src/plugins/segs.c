/* segs.c - a coded container as segments (segs.h). */
#include "segs.h"

#include "deflate.h"
#include "lzmodel.h"
#include "refpackx.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KIND(f) ((f) & 15u)
#define F_WIN 32u                    /* (table) this segment's content is part of the NLZSS window */
#define IOBUF (1u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static size_t put_varint(unsigned char *p, uint64_t v)
{
    size_t i = 0;
    while (v >= 128) { p[i++] = (unsigned char)(v | 128); v >>= 7; }
    p[i++] = (unsigned char)v;
    return i;
}

static int get_varint(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        *v |= (uint64_t)(b & 127) << s;
        if (!(b & 128)) return 0;
    }
    return -1;
}

/* ---- RefPack ------------------------------------------------------------------------------------------------------ */

int vgsc_refpack_head(const unsigned char *p, size_t n, size_t *len, uint64_t *size)
{
    if (n < 2 || (p[0] & 0x3E) != 0x10 || p[1] != 0xFB) return -1;
    size_t w = (p[0] & 0x80) ? 4 : 3, k = 2 + ((p[0] & 1) ? w : 0);
    if (n < k + w) return -1;
    uint64_t s = 0;
    for (size_t i = 0; i < w; ++i) s = s << 8 | p[k + i];
    *len = k + w;
    *size = s;
    return 0;
}

int vgsc_refpack_walk(const vg_reader *c, uint64_t at, uint64_t n, uint64_t *used, uint64_t *dec)
{
    unsigned char h[16], w[65536];
    size_t hn = n < 16 ? (size_t)n : 16, len;
    uint64_t stated;
    if (at > c->size || n > c->size - at || hn < 5 || c->read(c->ctx, at, h, hn) != VG_OK || vgsc_refpack_head(h, hn, &len, &stated) != 0) return 0;
    if (h[0] != 0x10 && h[0] != 0x11 && h[0] != 0x90 && h[0] != 0x91) return 0;
    uint64_t i = len, o = 0, wat = 0, wn = 0;
    for (;;) {
        if (i + 4 > wat + wn) {   /* the next opcode (at most 4 bytes) within the window */
            if (i >= n) return 0;
            wat = i;
            wn = n - i < sizeof w ? n - i : sizeof w;
            if (c->read(c->ctx, at + wat, w, (size_t)wn) != VG_OK) return 0;
        }
        const unsigned char *p = w + (i - wat);
        const uint64_t avail = wat + wn - i;
        unsigned b0 = p[0];
        uint64_t lit, ml = 0, d = 0, ol;
        int end = 0;
        if (b0 < 0x80) { ol = 2; if (avail < ol) return 0; lit = b0 & 3; ml = ((b0 & 0x1C) >> 2) + 3; d = ((uint64_t)(b0 & 0x60) << 3) + p[1] + 1; }
        else if (b0 < 0xC0) { ol = 3; if (avail < ol) return 0; lit = p[1] >> 6; ml = (b0 & 0x3F) + 4; d = ((uint64_t)(p[1] & 0x3F) << 8) + p[2] + 1; }
        else if (b0 < 0xE0) { ol = 4; if (avail < ol) return 0; lit = b0 & 3; ml = ((uint64_t)(b0 & 0x0C) << 6) + p[3] + 5; d = ((uint64_t)(b0 & 0x10) << 12) + ((uint64_t)p[1] << 8) + p[2] + 1; }
        else if (b0 < 0xFC) { ol = 1; lit = ((uint64_t)(b0 & 0x1F) << 2) + 4; }
        else { ol = 1; lit = b0 & 3; end = 1; }
        i += ol;
        if (lit > n - i || lit > stated - o) return 0;
        i += lit;
        o += lit;
        if (end) { if (o != stated) return 0; *used = i; *dec = stated; return 1; }
        if (d > o || ml > stated - o) return 0;
        o += ml;
    }
}

/* one opcode from p[*i, n): its literals (first), its match. 0: read; 1: the end (literals follow); -1: does not read */
static int rp_next(const unsigned char *p, size_t n, size_t *i, uint64_t *lit, uint64_t *mlen, uint64_t *dist)
{
    if (*i >= n) return -1;
    unsigned b0 = p[(*i)++];
    *mlen = 0;
    *dist = 0;
    if (b0 < 0x80) {
        if (n - *i < 1) return -1;
        unsigned b1 = p[(*i)++];
        *lit = b0 & 3;
        *mlen = ((b0 & 0x1C) >> 2) + 3;
        *dist = ((uint64_t)(b0 & 0x60) << 3) + b1 + 1;
    } else if (b0 < 0xC0) {
        if (n - *i < 2) return -1;
        unsigned b1 = p[*i], b2 = p[*i + 1];
        *i += 2;
        *lit = (b1 >> 6) & 3;
        *mlen = (b0 & 0x3F) + 4;
        *dist = ((uint64_t)(b1 & 0x3F) << 8) + b2 + 1;
    } else if (b0 < 0xE0) {
        if (n - *i < 3) return -1;
        unsigned b1 = p[*i], b2 = p[*i + 1], b3 = p[*i + 2];
        *i += 3;
        *lit = b0 & 3;
        *mlen = ((uint64_t)(b0 & 0x0C) << 6) + b3 + 5;
        *dist = ((uint64_t)(b0 & 0x10) << 12) + ((uint64_t)b1 << 8) + b2 + 1;
    } else if (b0 < 0xFC) {
        *lit = ((uint64_t)(b0 & 0x1F) << 2) + 4;
    } else {
        *lit = b0 & 3;
        return 1;
    }
    return 0;
}

/* src[0, n) into out (at most cap bytes: *made) and its ops (room n); *used: its bytes up to its end. 0: it reads;
 * -1: it does not */
static int rp_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t cap, uint64_t *made,
                    unsigned char *ops, size_t *ops_n, size_t *used)
{
    size_t h;
    uint64_t want;
    if (vgsc_refpack_head(src, n, &h, &want) != 0) return -1;
    memcpy(ops, src, h);
    *ops_n = h;
    size_t i = h;
    uint64_t o = 0;
    for (;;) {
        size_t start = i;
        uint64_t lit, mlen, dist;
        int r = rp_next(src, n, &i, &lit, &mlen, &dist);
        if (r < 0) return -1;
        memcpy(ops + *ops_n, src + start, i - start);
        *ops_n += i - start;
        if (lit > n - i || lit > cap - o) return -1;
        memcpy(out + o, src + i, (size_t)lit);
        i += (size_t)lit;
        o += lit;
        if (r == 1) break;
        if (dist > o || mlen > cap - o) return -1;
        for (uint64_t k = 0; k < mlen; ++k) out[o + k] = out[o - dist + k];
        o += mlen;
    }
    *made = o;
    *used = i;
    return 0;
}

/* a stream made again from its ops and decoded bytes dec[0, dn) into dst (exactly cs bytes). 0, or -1 */
static int rp_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, uint64_t cs)
{
    size_t h;
    uint64_t want;
    if (vgsc_refpack_head(ops, ops_n, &h, &want) != 0 || h > cs) return -1;
    memcpy(dst, ops, h);
    size_t i = h;
    uint64_t o = 0, w = h;
    for (;;) {
        size_t start = i;
        uint64_t lit, mlen, dist;
        int r = rp_next(ops, ops_n, &i, &lit, &mlen, &dist);
        if (r < 0 || i - start > cs - w) return -1;
        memcpy(dst + w, ops + start, i - start);
        w += i - start;
        if (lit > dn - o || lit > cs - w) return -1;
        memcpy(dst + w, dec + o, (size_t)lit);
        w += lit;
        o += lit;
        if (r == 1) break;
        if (mlen > dn - o || dist > o) return -1;
        o += mlen;
    }
    return i == ops_n && o == dn && w == cs ? 0 : -1;
}

/* ---- Nelson's LZSS (Relic's Homeworld) ---------------------------------------------------------------------------- */

#define NL_IB 12
#define NL_LB 4
#define NL_WS (1 << NL_IB)
#define NL_BE ((1 + NL_IB + NL_LB) / 9)
#define NL_LA ((1 << NL_LB) + NL_BE)
#define NL_ROOT NL_WS
#define NL_MW(a) ((a) & (NL_WS - 1))

/* decodes src[0, n) into out (at most cap bytes); the bytes made; *used: the stream's bytes through its end code (n+1
 * when it has none) */
static uint64_t nl_decode(const unsigned char *src, size_t n, unsigned char *out, uint64_t cap, size_t *used)
{
    unsigned char win[NL_WS];
    memset(win, 0, sizeof win);
    uint64_t bit = 0, nb = (uint64_t)n * 8, o = 0;
    unsigned pos = 1;
#define NLBITS(k, v) do { v = 0; for (int q_ = 0; q_ < (k); ++q_) { if (bit >= nb) goto end; v = v << 1 | ((src[bit >> 3] >> (7 - (bit & 7))) & 1); ++bit; } } while (0)
    for (;;) {
        unsigned f, v;
        NLBITS(1, f);
        if (f) {
            NLBITS(8, v);
            if (o >= cap) goto end;
            out[o++] = (unsigned char)v;
            win[pos] = (unsigned char)v;
            pos = NL_MW(pos + 1);
        } else {
            unsigned mp, ml;
            NLBITS(NL_IB, mp);
            if (mp == 0) { *used = (size_t)((bit + 7) >> 3); return o; }
            NLBITS(NL_LB, ml);
            ml += NL_BE + 1;
            for (unsigned k = 0; k < ml; ++k) {
                if (o >= cap) goto end;
                unsigned char c = win[NL_MW(mp + k)];
                out[o++] = c;
                win[pos] = c;
                pos = NL_MW(pos + 1);
            }
        }
    }
#undef NLBITS
end:
    *used = n + 1;
    return o;
}

typedef struct nltree { int par[NL_WS + 1], lc[NL_WS + 1], sc[NL_WS + 1]; } nltree;

static void nl_contract(nltree *t, int old, int nw)
{
    t->par[nw] = t->par[old];
    if (t->lc[t->par[old]] == old) t->lc[t->par[old]] = nw;
    else t->sc[t->par[old]] = nw;
    t->par[old] = 0;
}

static void nl_replace(nltree *t, int old, int nw)
{
    int p = t->par[old];
    if (t->sc[p] == old) t->sc[p] = nw;
    else t->lc[p] = nw;
    t->par[nw] = t->par[old];
    t->lc[nw] = t->lc[old];
    t->sc[nw] = t->sc[old];
    t->par[t->sc[nw]] = nw;
    t->par[t->lc[nw]] = nw;
    t->par[old] = 0;
}

static void nl_delete(nltree *t, int p)
{
    if (t->par[p] == 0) return;
    if (t->lc[p] == 0) nl_contract(t, p, t->sc[p]);
    else if (t->sc[p] == 0) nl_contract(t, p, t->lc[p]);
    else {
        int r = t->sc[p];
        while (t->lc[r] != 0) r = t->lc[r];
        nl_delete(t, r);   /* r has no larger child: one contraction, no deeper recursion */
        nl_replace(t, p, r);
    }
}

static int nl_add(nltree *t, const unsigned char *win, int nw, int *mpos)
{
    if (nw == 0) return 0;
    int test = t->lc[NL_ROOT], ml = 0;
    for (;;) {
        int i, delta = 0;
        for (i = 0; i < NL_LA; ++i) {
            delta = (int)win[NL_MW(nw + i)] - (int)win[NL_MW(test + i)];
            if (delta != 0) break;
        }
        if (i >= ml) {
            ml = i;
            *mpos = test;
            if (ml >= NL_LA) { nl_replace(t, test, nw); return ml; }
        }
        int *child = delta >= 0 ? &t->lc[test] : &t->sc[test];
        if (*child == 0) {
            *child = nw;
            t->par[nw] = test;
            t->lc[nw] = 0;
            t->sc[nw] = 0;
            return ml;
        }
        test = *child;
    }
}

typedef struct bitout { unsigned char *p; size_t n, cap; unsigned acc, mask; int over; } bitout;
static void bo_bit(bitout *b, unsigned v)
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
static void bo_bits(bitout *b, unsigned v, int k) { for (int i = k - 1; i >= 0; --i) bo_bit(b, (v >> i) & 1); }

/* Compresses dec[0, dn) as Nelson's lzss.c does, its window starting as win0 (4096 bytes), into out (at most cap
 * bytes); the stream's length (more than cap when it does not fit). `tree` is scratch. */
static size_t nl_encode(const unsigned char *dec, uint64_t dn, const unsigned char *win0, unsigned char *out, size_t cap, nltree *t)
{
    unsigned char win[NL_WS];
    memcpy(win, win0, NL_WS);
    memset(t, 0, sizeof *t);
    bitout b = { out, 0, cap, 0, 0x80, 0 };
    uint64_t src = 0;
    int cur = 1, la = 0;
    for (int i = 0; i < NL_LA && src < dn; ++i) { win[cur + i] = dec[src++]; la++; }
    t->lc[NL_ROOT] = cur;
    t->par[cur] = NL_ROOT;
    t->lc[cur] = 0;
    t->sc[cur] = 0;
    int ml = 0, mp = 0;
    while (la > 0) {
        int rc;
        if (ml > la) ml = la;
        if (ml <= NL_BE) {
            rc = 1;
            bo_bit(&b, 1);
            bo_bits(&b, win[cur], 8);
        } else {
            bo_bit(&b, 0);
            bo_bits(&b, (unsigned)mp, NL_IB);
            bo_bits(&b, (unsigned)(ml - (NL_BE + 1)), NL_LB);
            rc = ml;
        }
        for (int i = 0; i < rc; ++i) {
            nl_delete(t, NL_MW(cur + NL_LA));
            if (src >= dn) la--;
            else win[NL_MW(cur + NL_LA)] = dec[src++];
            cur = NL_MW(cur + 1);
            if (la) ml = nl_add(t, win, cur, &mp);
        }
        if (b.over) return cap + 1;
    }
    bo_bit(&b, 0);
    bo_bits(&b, 0, NL_IB);
    if (b.mask != 0x80) { if (b.n < b.cap) b.p[b.n] = (unsigned char)b.acc; else b.over = 1; b.n++; }
    return b.over ? cap + 1 : b.n;
}

/* the window a stream of dec[0, dn) leaves behind, over the one it started with (byte j at 1 + j) */
static void nl_advance(unsigned char *win, const unsigned char *dec, uint64_t dn)
{
    uint64_t from = dn > NL_WS ? dn - NL_WS : 0;
    for (uint64_t j = from; j < dn; ++j) win[NL_MW(1 + j)] = dec[j];
}

/* ---- Okumura's LZSS.C (Codemasters' BIGC) ------------------------------------------------------------------------- */

#define OK_N 4096
#define OK_F 18
#define OK_TH 2
#define OK_NIL OK_N

uint64_t vgsc_olzss_decode(const unsigned char *src, size_t n, unsigned char *out, uint64_t out_n, size_t *used)
{
    unsigned char buf[OK_N];
    memset(buf, ' ', OK_N - OK_F);
    memset(buf + OK_N - OK_F, 0, OK_F);
    unsigned r = OK_N - OK_F, flags = 0;
    size_t p = 0;
    uint64_t o = 0;
    while (o < out_n) {
        flags >>= 1;
        if (!(flags & 0x100)) {
            if (p >= n) break;
            flags = src[p++] | 0xFF00u;
        }
        if (flags & 1) {
            if (p >= n) break;
            unsigned char c = src[p++];
            out[o++] = c;
            buf[r] = c;
            r = (r + 1) & (OK_N - 1);
        } else {
            if (n - p < 2) { p = n; break; }
            unsigned i = src[p], j = src[p + 1];
            p += 2;
            i |= (j & 0xF0) << 4;
            j = (j & 0x0F) + OK_TH;
            for (unsigned k = 0; k <= j && o < out_n; ++k) {
                unsigned char c = buf[(i + k) & (OK_N - 1)];
                out[o++] = c;
                buf[r] = c;
                r = (r + 1) & (OK_N - 1);
            }
        }
    }
    *used = p;
    return o;
}

typedef struct oktree {
    unsigned char tb[OK_N + OK_F - 1];
    int lson[OK_N + 1], rson[OK_N + 257], dad[OK_N + 1];
    int mpos, mlen;
} oktree;

static void ok_insert(oktree *t, int r)
{
    int i, p, cmp = 1;
    const unsigned char *key = &t->tb[r];
    p = OK_N + 1 + key[0];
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
        for (i = 1; i < OK_F; i++)
            if ((cmp = key[i] - t->tb[p + i]) != 0) break;
        if (i > t->mlen) {
            t->mpos = p;
            if ((t->mlen = i) >= OK_F) break;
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

static void ok_delete(oktree *t, int p)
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

/* compresses dec[0, dn) as LZSS.C's Encode does into out (at most cap bytes); the length (more than cap: no fit) */
static size_t ok_encode(const unsigned char *dec, uint64_t dn, unsigned char *out, size_t cap, oktree *t)
{
    memset(t, 0, sizeof *t);
    for (int i = OK_N + 1; i <= OK_N + 256; i++) t->rson[i] = OK_NIL;
    for (int i = 0; i < OK_N; i++) t->dad[i] = OK_NIL;
    unsigned char cb[17];
    size_t w = 0, cbp = 1;
    unsigned mask = 1;
    cb[0] = 0;
    int s = 0, r = OK_N - OK_F, len;
    uint64_t src = 0;
    for (int i = s; i < r; i++) t->tb[i] = ' ';
    for (len = 0; len < OK_F && src < dn; len++) t->tb[r + len] = dec[src++];
    if (len == 0) return 0;
    for (int i = 1; i <= OK_F; i++) ok_insert(t, r - i);
    ok_insert(t, r);
    do {
        if (t->mlen > len) t->mlen = len;
        if (t->mlen <= OK_TH) {
            t->mlen = 1;
            cb[0] |= (unsigned char)mask;
            cb[cbp++] = t->tb[r];
        } else {
            cb[cbp++] = (unsigned char)t->mpos;
            cb[cbp++] = (unsigned char)(((t->mpos >> 4) & 0xF0) | (t->mlen - (OK_TH + 1)));
        }
        if ((mask = (mask << 1) & 0xFF) == 0) {
            if (cbp > cap - w && w <= cap) return cap + 1;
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
            if (s < OK_F - 1) t->tb[s + OK_N] = c;
            s = (s + 1) & (OK_N - 1);
            r = (r + 1) & (OK_N - 1);
            ok_insert(t, r);
        }
        while (i++ < last) {
            ok_delete(t, s);
            s = (s + 1) & (OK_N - 1);
            r = (r + 1) & (OK_N - 1);
            if (--len) ok_insert(t, r);
        }
    } while (len > 0);
    if (cbp > 1) {
        if (cbp > cap - w) return cap + 1;
        memcpy(out + w, cb, cbp);
        w += cbp;
    }
    return w;
}

size_t vgsc_nlzss_encode(const unsigned char *dec, uint64_t dn, const unsigned char *win0, unsigned char *out, size_t cap)
{
    unsigned char zero[NL_WS];
    nltree *t = malloc(sizeof *t);
    if (!t) return cap + 1;
    memset(zero, 0, sizeof zero);
    size_t r = nl_encode(dec, dn, win0 ? win0 : zero, out, cap, t);
    free(t);
    return r;
}

size_t vgsc_olzss_encode(const unsigned char *dec, uint64_t dn, unsigned char *out, size_t cap)
{
    oktree *t = malloc(sizeof *t);
    if (!t) return cap + 1;
    size_t r = ok_encode(dec, dn, out, cap, t);
    free(t);
    return r;
}

/* ---- the builder -------------------------------------------------------------------------------------------------- */

typedef struct seg { uint32_t flags; uint64_t n, cn, rn, used; } seg;

typedef struct cwr { vg_writer *inner; uint64_t *count; } cwr;
static int cw_write(void *ctx, const void *p, size_t n)
{
    cwr *w = ctx;
    if (n && w->inner->write(w->inner->ctx, p, n) != VG_OK) return VG_ERR;
    *w->count += n;
    return VG_OK;
}

struct vgsc_build {
    const vg_reader *c;
    const char *who;
    uint64_t cn, rn, at;
    cwr ccw, rcw;
    vg_writer cw, rw;
    seg *s;
    size_t ns, cap;
    vgz_search *zs;
    vgsc_stats st;
    unsigned char *io;
    /* the NLZSS window: its bytes, and per byte the window segment (by count) that last wrote it */
    unsigned char win[NL_WS];
    uint64_t lastw[NL_WS];
    uint64_t nwin;
    int nl_broken;                 /* a stream's window could not be followed: chained streams are kept RAW */
    nltree *nt;
    oktree *ot;
    lzm_ctx *lzx;                  /* REFPACKM: the model's buffers (NULL: RefPack streams kept as REFPACK) */
    lzm_memory lzmem;
    int exact;                     /* vgsc_exact: RefPack as REFPACKX, deflate the zlib family's, nothing kept */
    int rpx_last;                  /* the last refpackx.h variant a REFPACKX segment may name (vgsc_exact_variants) */
};

int vgsc_exact(vgsc_build *b)
{
    b->exact = 1;
    b->rpx_last = RPX_EAC_NO0;
    return VG_OK;
}

int vgsc_exact_variants(vgsc_build *b, int last)
{
    b->exact = 1;
    b->rpx_last = last;
    return VG_OK;
}

int vgsc_model(vgsc_build *b)
{
    if (!b->lzx) b->lzx = lzm_ctx_new();
    b->lzmem.trust = 1;   /* each body makes its stream again and is compared (vgsc_refpack) */
    return b->lzx ? VG_OK : VG_ERR;
}

vgsc_build *vgsc_begin(const vg_reader *container, vg_writer *content, vg_writer *record, const char *who)
{
    vgsc_build *b = calloc(1, sizeof *b);
    if (!b) return NULL;
    b->c = container;
    b->who = who;
    b->ccw.inner = content;
    b->ccw.count = &b->cn;
    b->rcw.inner = record;
    b->rcw.count = &b->rn;
    b->cw.ctx = &b->ccw;
    b->cw.write = cw_write;
    b->rw.ctx = &b->rcw;
    b->rw.write = cw_write;
    b->io = malloc(IOBUF);
    b->zs = vgz_search_new();
    if (!b->io || !b->zs) { vgsc_free(b); return NULL; }
    return b;
}

void vgsc_free(vgsc_build *b)
{
    if (!b) return;
    free(b->s);
    free(b->io);
    free(b->nt);
    free(b->ot);
    lzm_ctx_free(b->lzx);
    if (b->zs) vgz_search_free(b->zs);
    free(b);
}

uint64_t vgsc_content_at(const vgsc_build *b) { return b->cn; }

static int push(vgsc_build *b, uint32_t flags, uint64_t n, uint64_t cn, uint64_t rn, uint64_t used, char *err, size_t errlen)
{
    unsigned k = KIND(flags);
    if (b->ns && !(flags & ~15u)) {
        seg *l = &b->s[b->ns - 1];
        if (l->flags == flags && ((k == VGSC_RAW && !l->cn && !cn) || k == VGSC_COPY)) {
            l->n += n;
            l->cn += cn;
            l->rn += rn;
            b->at += n;
            return VG_OK;
        }
    }
    if (b->ns == b->cap) {
        if (b->cap >= VGSC_MAX_SEGS) { seterr(err, errlen, "%s: more than %u segments", b->who, VGSC_MAX_SEGS); return VG_ERR; }
        size_t c = b->cap ? b->cap * 2 : 256;
        seg *s = realloc(b->s, c * sizeof *s);
        if (!s) { seterr(err, errlen, "%s: out of memory", b->who); return VG_ERR; }
        b->s = s;
        b->cap = c;
    }
    seg x = { flags, n, cn, rn, used };
    b->s[b->ns++] = x;
    b->at += n;
    b->st.seg[k]++;
    return VG_OK;
}

static int check_at(vgsc_build *b, uint64_t at, uint64_t n, char *err, size_t errlen)
{
    if (at != b->at) { seterr(err, errlen, "%s: a segment at %llu where %llu was next", b->who, (unsigned long long)at, (unsigned long long)b->at); return VG_ERR; }
    if (at > b->c->size || n > b->c->size - at) { seterr(err, errlen, "%s: a segment runs past the container's end", b->who); return VG_ERR; }
    return VG_OK;
}

/* container bytes [at, at + n) to a writer */
static int copy_out(vgsc_build *b, uint64_t at, uint64_t n, vg_writer *w, char *err, size_t errlen)
{
    while (n) {
        size_t k = n < IOBUF ? (size_t)n : IOBUF;
        if (rd(b->c, at, b->io, k) != VG_OK) { seterr(err, errlen, "%s: the container does not read at %llu", b->who, (unsigned long long)at); return VG_ERR; }
        if (w->write(w->ctx, b->io, k) != VG_OK) { seterr(err, errlen, "%s: a writer failed", b->who); return VG_ERR; }
        at += k;
        n -= k;
    }
    return VG_OK;
}

static int zeros(vgsc_build *b, vg_writer *w, uint64_t n, char *err, size_t errlen)
{
    memset(b->io, 0, n < IOBUF ? (size_t)n : IOBUF);
    while (n) {
        size_t k = n < IOBUF ? (size_t)n : IOBUF;
        if (w->write(w->ctx, b->io, k) != VG_OK) { seterr(err, errlen, "%s: a writer failed", b->who); return VG_ERR; }
        n -= k;
    }
    return VG_OK;
}

int vgsc_raw(vgsc_build *b, uint64_t at, uint64_t n, char *err, size_t errlen)
{
    if (check_at(b, at, n, err, errlen) != VG_OK) return VG_ERR;
    if (!n) return VG_OK;
    if (copy_out(b, at, n, &b->rw, err, errlen) != VG_OK) return VG_ERR;
    return push(b, VGSC_RAW, n, 0, n, 0, err, errlen);
}

int vgsc_copy(vgsc_build *b, uint64_t at, uint64_t n, char *err, size_t errlen)
{
    if (check_at(b, at, n, err, errlen) != VG_OK) return VG_ERR;
    if (!n) return VG_OK;
    if (copy_out(b, at, n, &b->cw, err, errlen) != VG_OK) return VG_ERR;
    return push(b, VGSC_COPY, n, n, 0, 0, err, errlen);
}

/* a stream kept as it is: its bytes in the record, dec[0, made) then zeros up to dec_n in the content */
static int raw_stream(vgsc_build *b, uint64_t at, uint64_t n, const unsigned char *dec, uint64_t made, uint64_t dec_n, uint32_t extra, char *err, size_t errlen)
{
    if (b->exact) {
        seterr(err, errlen, "%s: the stream at %llu (%llu bytes) is not made again exactly", b->who, (unsigned long long)at, (unsigned long long)n);
        return VG_ERR;
    }
    if (copy_out(b, at, n, &b->rw, err, errlen) != VG_OK) return VG_ERR;
    uint64_t k = made < dec_n ? made : dec_n;
    if (k && b->cw.write(b->cw.ctx, dec, (size_t)k) != VG_OK) { seterr(err, errlen, "%s: a writer failed", b->who); return VG_ERR; }
    if (zeros(b, &b->cw, dec_n - k, err, errlen) != VG_OK) return VG_ERR;
    b->st.fallback++;
    return push(b, VGSC_RAW | extra, n, dec_n, n, 0, err, errlen);
}

int vgsc_rest(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen)
{
    if (check_at(b, at, n, err, errlen) != VG_OK) return VG_ERR;
    if (!dec_n) return vgsc_raw(b, at, n, err, errlen);
    return raw_stream(b, at, n, NULL, 0, dec_n, 0, err, errlen);
}

/* ---- zlib --------------------------------------------------------------------------------------------------------- */

/* Inflates the raw deflate stream at [at, at + n): *used (its bytes, 0 when it does not end within them), *made (its
 * decoded bytes, counted up to cap + 1), *ad (their Adler-32). When `to` is given, the first dec_n decoded bytes are
 * written to it, then zeros up to dec_n. 0: it ends; 1: it does not decode or end; -1: a writer failed. */
static int inflate_range(vgsc_build *b, uint64_t at, uint64_t n, uint64_t cap, uint64_t *used, uint64_t *made, uint32_t *ad,
                         vg_writer *to, uint64_t dec_n)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return 1;
    unsigned char *in = b->io, out[65536];
    uint64_t pos = 0, o = 0, wrote = 0;
    uint32_t a = (uint32_t)adler32(0, NULL, 0);
    int r = Z_OK, rc = 1;
    *used = 0;
    while (r != Z_STREAM_END) {
        if (z.avail_in == 0) {
            if (pos >= n) break;
            size_t k = n - pos < IOBUF / 2 ? (size_t)(n - pos) : IOBUF / 2;
            if (rd(b->c, at + pos, in, k) != VG_OK) break;
            z.next_in = in;
            z.avail_in = (uInt)k;
            pos += k;
        }
        z.next_out = out;
        z.avail_out = sizeof out;
        r = inflate(&z, Z_NO_FLUSH);
        if (r != Z_OK && r != Z_STREAM_END && r != Z_BUF_ERROR) break;
        size_t got = sizeof out - z.avail_out;
        if (r == Z_BUF_ERROR && got == 0 && z.avail_in) break;
        a = (uint32_t)adler32(a, out, (uInt)got);
        if (to && wrote < dec_n) {
            size_t k = dec_n - wrote < got ? (size_t)(dec_n - wrote) : got;
            if (to->write(to->ctx, out, k) != VG_OK) { inflateEnd(&z); return -1; }
            wrote += k;
        }
        o += got;
        if (o > cap) break;
    }
    if (r == Z_STREAM_END) { *used = z.total_in; rc = 0; }
    inflateEnd(&z);
    *made = o;
    *ad = a;
    if (to && wrote < dec_n) {
        char e2[8];
        if (zeros(b, to, dec_n - wrote, e2, sizeof e2) != VG_OK) return -1;
    }
    return rc;
}

/* the deflate stream at [at, at + n) (with its tail) as a unit; its decoded bytes are dec_n */
static int unit(vgsc_build *b, uint64_t at, uint64_t n, uint64_t used, uint64_t dec_n, uint64_t *unit_n, char *err, size_t errlen)
{
    uint64_t rec_at = b->rn, c0 = b->cn;
    vgu_decode_args ua = { b->c, at, n, dec_n, NULL, 0, &b->cw, &b->rw, rec_at, NULL, NULL, b->zs, NULL, NULL };
    vgu_decode_result res;
    char why[512];
    if ((b->exact ? vgu_decode_exact(&ua, &res, why, sizeof why) : vgu_decode(&ua, &res, why, sizeof why)) != VG_OK) {
        seterr(err, errlen, "%s: the deflate stream at %llu: %s", b->who, (unsigned long long)at, why);
        return VG_ERR;
    }
    if (res.used != used || res.produced != dec_n || res.record_end != b->rn || b->cn - c0 != dec_n) {
        seterr(err, errlen, "%s: the deflate stream at %llu does not read the same twice", b->who, (unsigned long long)at);
        return VG_ERR;
    }
    if (res.kind == VGU_FAMILY) b->st.zfamily++; else b->st.ztokens++;
    *unit_n = b->rn - rec_at;
    return VG_OK;
}

static int fallback_inflate(vgsc_build *b, uint64_t at, uint64_t n, uint64_t skip, uint64_t dec_n, char *err, size_t errlen)
{
    if (b->exact) {
        seterr(err, errlen, "%s: the deflate stream at %llu does not decode to its %llu bytes", b->who, (unsigned long long)at, (unsigned long long)dec_n);
        return VG_ERR;
    }
    if (copy_out(b, at, n, &b->rw, err, errlen) != VG_OK) return VG_ERR;
    uint64_t used, made;
    uint32_t ad;
    if (n >= skip) {
        if (inflate_range(b, at + skip, n - skip, dec_n, &used, &made, &ad, &b->cw, dec_n) < 0) { seterr(err, errlen, "%s: a writer failed", b->who); return VG_ERR; }
    } else if (zeros(b, &b->cw, dec_n, err, errlen) != VG_OK) return VG_ERR;
    b->st.fallback++;
    return push(b, VGSC_RAW, n, dec_n, n, 0, err, errlen);
}

int vgsc_zlib(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen)
{
    if (check_at(b, at, n, err, errlen) != VG_OK) return VG_ERR;
    if (n == 0) return dec_n ? raw_stream(b, at, 0, NULL, 0, dec_n, 0, err, errlen) : VG_OK;
    unsigned char h[2];
    int hok = n >= 6 && rd(b->c, at, h, 2) == VG_OK && (h[0] & 0x0F) == 8 && (h[0] >> 4) <= 7 && !(h[1] & 0x20) &&
              ((unsigned)h[0] << 8 | h[1]) % 31 == 0;
    uint64_t used = 0, made = 0;
    uint32_t ad = 0;
    int r = hok ? inflate_range(b, at + 2, n - 2, dec_n, &used, &made, &ad, NULL, 0) : 1;
    if (r < 0) { seterr(err, errlen, "%s: a writer failed", b->who); return VG_ERR; }
    if (r != 0 || made != dec_n) return fallback_inflate(b, at, n, 2, dec_n, err, errlen);
    unsigned char t[4];
    int implied = 2 + used + 4 == n && rd(b->c, at + 2 + used, t, 4) == VG_OK &&
                  ((uint32_t)t[0] << 24 | (uint32_t)t[1] << 16 | (uint32_t)t[2] << 8 | t[3]) == ad;
    if (b->rw.write(b->rw.ctx, h, 2) != VG_OK) { seterr(err, errlen, "%s: a writer failed", b->who); return VG_ERR; }
    uint64_t un;
    if (implied) {
        if (unit(b, at + 2, used, used, dec_n, &un, err, errlen) != VG_OK) return VG_ERR;
        return push(b, VGSC_ZLIB, n, dec_n, 2 + un, used, err, errlen);
    }
    /* the header kept, then the stream and whatever follows it as a unit */
    if (push(b, VGSC_RAW, 2, 0, 2, 0, err, errlen) != VG_OK) return VG_ERR;
    if (unit(b, at + 2, n - 2, used, dec_n, &un, err, errlen) != VG_OK) return VG_ERR;
    return push(b, VGSC_UNIT, n - 2, dec_n, un, used, err, errlen);
}

int vgsc_deflate(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen)
{
    if (check_at(b, at, n, err, errlen) != VG_OK) return VG_ERR;
    if (n == 0) return dec_n ? raw_stream(b, at, 0, NULL, 0, dec_n, 0, err, errlen) : VG_OK;
    uint64_t used = 0, made = 0;
    uint32_t ad;
    int r = n ? inflate_range(b, at, n, dec_n, &used, &made, &ad, NULL, 0) : 1;
    if (r < 0) { seterr(err, errlen, "%s: a writer failed", b->who); return VG_ERR; }
    if (r != 0 || made != dec_n) return fallback_inflate(b, at, n, 0, dec_n, err, errlen);
    uint64_t un;
    if (unit(b, at, n, used, dec_n, &un, err, errlen) != VG_OK) return VG_ERR;
    return push(b, VGSC_UNIT, n, dec_n, un, used, err, errlen);
}

/* ---- streams decoded in memory ------------------------------------------------------------------------------------ */

/* reads [at, at + n) and allocates room for dec_n decoded bytes; 0, or -1 (too big: the caller keeps it RAW) */
static int load(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, unsigned char **src, unsigned char **dec, char *err, size_t errlen, int *fatal)
{
    *src = *dec = NULL;
    *fatal = 0;
    if (n > VGSC_STREAM_MAX || dec_n > VGSC_STREAM_MAX) return -1;
    *src = malloc(n ? (size_t)n : 1);
    *dec = malloc(dec_n ? (size_t)dec_n : 1);
    if (!*src || !*dec) { free(*src); free(*dec); *src = *dec = NULL; seterr(err, errlen, "%s: out of memory", b->who); *fatal = 1; return -1; }
    if (rd(b->c, at, *src, (size_t)n) != VG_OK) { free(*src); free(*dec); *src = *dec = NULL; seterr(err, errlen, "%s: the container does not read", b->who); *fatal = 1; return -1; }
    return 0;
}

int vgsc_refpack(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen)
{
    if (check_at(b, at, n, err, errlen) != VG_OK) return VG_ERR;
    if (n == 0) return dec_n ? raw_stream(b, at, 0, NULL, 0, dec_n, 0, err, errlen) : VG_OK;
    unsigned char *src, *dec, *ops = NULL, *re = NULL;
    int fatal, rc = VG_ERR;
    if (load(b, at, n, dec_n, &src, &dec, err, errlen, &fatal) != 0) {
        if (fatal) return VG_ERR;
        return raw_stream(b, at, n, NULL, 0, dec_n, 0, err, errlen);
    }
    ops = malloc(n ? (size_t)n : 1);
    re = malloc(n ? (size_t)n : 1);
    if (!ops || !re) { seterr(err, errlen, "%s: out of memory", b->who); goto done; }
    uint64_t made = 0;
    size_t ops_n = 0, used = 0, h;
    uint64_t stated;
    int ok = rp_split(src, (size_t)n, dec, dec_n, &made, ops, &ops_n, &used) == 0 && made == dec_n &&
             vgsc_refpack_head(src, (size_t)n, &h, &stated) == 0 && stated == dec_n &&
             rp_build(ops, ops_n, dec, dec_n, re, used) == 0 && memcmp(re, src, used) == 0;
    if (!ok) {
        if (rp_split(src, (size_t)n, dec, dec_n, &made, ops, &ops_n, &used) != 0) made = 0;   /* what decodes */
        rc = raw_stream(b, at, n, dec, made, dec_n, 0, err, errlen);
        goto done;
    }
    uint32_t kind = VGSC_REFPACK;
    unsigned char *body = NULL;
    if (b->exact) {
        /* REFPACKX: the variant that makes the opcodes again (refpackx.h), its byte and the head in the record */
        int v = rpx_find_upto(dec, (size_t)dec_n, src + h, used - h, b->rpx_last);
        if (v < 0) { seterr(err, errlen, "%s: out of memory", b->who); goto done; }
        if (v == 0) {
            seterr(err, errlen, "%s: the RefPack stream at %llu (%zu bytes) is not made again by any RefPack encoder known", b->who, (unsigned long long)at, used);
            goto done;
        }
        ops[0] = (unsigned char)v;
        memcpy(ops + 1, src, h);
        ops_n = h + 1;
        kind = VGSC_REFPACKX;
    } else if (b->lzx) {
        /* the model's body when it makes the stream again in fewer bytes than its opcodes */
        size_t nb = 0;
        char why[160];
        int m = lzm_make(b->lzx, LZM_REFPACK, ops, ops_n, dec, 0, dec_n, &b->lzmem, &body, &nb, why, sizeof why);
        if (m < 0) { seterr(err, errlen, "%s: out of memory", b->who); goto done; }
        if (m && nb < ops_n && lzm_build(b->lzx, LZM_REFPACK, body, nb, dec, 0, dec_n, re, used, why, sizeof why) == 0 &&
            memcmp(re, src, used) == 0) {
            memcpy(ops, body, nb);
            ops_n = nb;
            kind = VGSC_REFPACKM;
        }
        free(body);
    }
    if (b->rw.write(b->rw.ctx, ops, ops_n) != VG_OK || (dec_n && b->cw.write(b->cw.ctx, dec, (size_t)dec_n) != VG_OK)) {
        seterr(err, errlen, "%s: a writer failed", b->who);
        goto done;
    }
    if (push(b, kind, used, dec_n, ops_n, 0, err, errlen) != VG_OK) goto done;
    rc = used < n ? vgsc_raw(b, at + used, n - used, err, errlen) : VG_OK;
done:
    free(src);
    free(dec);
    free(ops);
    free(re);
    return rc;
}

int vgsc_nlzss(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, int chain, char *err, size_t errlen)
{
    if (check_at(b, at, n, err, errlen) != VG_OK) return VG_ERR;
    if (n == 0) return dec_n ? raw_stream(b, at, 0, NULL, 0, dec_n, 0, err, errlen) : VG_OK;
    uint64_t ord = b->nwin++;
    if (!chain || ord == 0) {
        memset(b->win, 0, sizeof b->win);
        for (int p = 0; p < NL_WS; ++p) b->lastw[p] = ord;
        chain = 0;
        b->nl_broken = 0;
    }
    uint64_t oldest = ord;
    for (int p = 0; p < NL_WS; ++p) if (b->lastw[p] < oldest) oldest = b->lastw[p];
    unsigned char *src, *dec, *re = NULL;
    int fatal, rc = VG_ERR;
    uint32_t cf = (chain ? VGSC_CHAIN : 0) | F_WIN;
    if (load(b, at, n, dec_n, &src, &dec, err, errlen, &fatal) != 0) {
        if (fatal) return VG_ERR;
        /* too big to hold: its window is not known any more; the chain after it is kept as it is too */
        b->nl_broken = 1;
        return raw_stream(b, at, n, NULL, 0, dec_n, cf, err, errlen);
    }
    size_t used;
    uint64_t made = nl_decode(src, (size_t)n, dec, dec_n, &used);
    if (made != dec_n) b->nl_broken = 1;
    int ok = made == dec_n && used == n && ord - oldest < VGSC_CHAIN_MAX && !b->nl_broken;
    if (ok) {
        if (!b->nt) b->nt = malloc(sizeof *b->nt);
        re = malloc((size_t)n + 1);
        if (!b->nt || !re) { seterr(err, errlen, "%s: out of memory", b->who); goto done; }
        size_t m = nl_encode(dec, dec_n, b->win, re, (size_t)n, b->nt);
        ok = m == n && memcmp(re, src, (size_t)n) == 0;
    }
    if (made == dec_n) {
        nl_advance(b->win, dec, dec_n);
        uint64_t from = dec_n > NL_WS ? dec_n - NL_WS : 0;
        for (uint64_t j = from; j < dec_n; ++j) b->lastw[NL_MW(1 + j)] = ord;
    }
    if (!ok) { rc = raw_stream(b, at, n, dec, made, dec_n, cf, err, errlen); goto done; }
    if (dec_n && b->cw.write(b->cw.ctx, dec, (size_t)dec_n) != VG_OK) { seterr(err, errlen, "%s: a writer failed", b->who); goto done; }
    rc = push(b, VGSC_NLZSS | cf, n, dec_n, 0, 0, err, errlen);
done:
    free(src);
    free(dec);
    free(re);
    return rc;
}

int vgsc_copy_win(vgsc_build *b, uint64_t at, uint64_t n, int chain, char *err, size_t errlen)
{
    if (check_at(b, at, n, err, errlen) != VG_OK) return VG_ERR;
    if (!n) return VG_OK;
    uint64_t ord = b->nwin++;
    if (!chain || ord == 0) {
        memset(b->win, 0, sizeof b->win);
        for (int p = 0; p < NL_WS; ++p) b->lastw[p] = ord;
        chain = 0;
        b->nl_broken = 0;
    }
    if (copy_out(b, at, n, &b->cw, err, errlen) != VG_OK) return VG_ERR;
    uint64_t from = n > NL_WS ? n - NL_WS : 0;
    unsigned char tail[NL_WS];
    if (rd(b->c, at + from, tail, (size_t)(n - from)) != VG_OK) { seterr(err, errlen, "%s: the container does not read", b->who); return VG_ERR; }
    for (uint64_t j = from; j < n; ++j) { b->win[NL_MW(1 + j)] = tail[j - from]; b->lastw[NL_MW(1 + j)] = ord; }
    return push(b, VGSC_COPY | (chain ? VGSC_CHAIN : 0) | F_WIN, n, n, 0, 0, err, errlen);
}

int vgsc_olzss(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen)
{
    if (check_at(b, at, n, err, errlen) != VG_OK) return VG_ERR;
    if (n == 0) return dec_n ? raw_stream(b, at, 0, NULL, 0, dec_n, 0, err, errlen) : VG_OK;
    unsigned char *src, *dec, *re = NULL;
    int fatal, rc = VG_ERR;
    if (load(b, at, n, dec_n, &src, &dec, err, errlen, &fatal) != 0) {
        if (fatal) return VG_ERR;
        return raw_stream(b, at, n, NULL, 0, dec_n, 0, err, errlen);
    }
    size_t used;
    uint64_t made = vgsc_olzss_decode(src, (size_t)n, dec, dec_n, &used);
    int ok = made == dec_n && used == n;
    if (ok) {
        if (!b->ot) b->ot = malloc(sizeof *b->ot);
        re = malloc((size_t)n + 1);
        if (!b->ot || !re) { seterr(err, errlen, "%s: out of memory", b->who); goto done; }
        size_t m = ok_encode(dec, dec_n, re, (size_t)n, b->ot);
        ok = m == n && memcmp(re, src, (size_t)n) == 0;
    }
    if (!ok) { rc = raw_stream(b, at, n, dec, made, dec_n, 0, err, errlen); goto done; }
    if (dec_n && b->cw.write(b->cw.ctx, dec, (size_t)dec_n) != VG_OK) { seterr(err, errlen, "%s: a writer failed", b->who); goto done; }
    rc = push(b, VGSC_OLZSS, n, dec_n, 0, 0, err, errlen);
done:
    free(src);
    free(dec);
    free(re);
    return rc;
}

/* ---- the table ---------------------------------------------------------------------------------------------------- */

typedef struct layout {
    seg *s;
    uint64_t ns;
    uint64_t *at, *cat, *rat;      /* per segment: where it begins in the container, the content and the record */
    uint64_t size, csize, table_at;
} layout;

static void layout_free(layout *L) { free(L->s); free(L->at); free(L->cat); free(L->rat); memset(L, 0, sizeof *L); }

/* the table t[0, tn) of ns segments into L; the sums checked against the sizes */
static int parse_table(const unsigned char *t, size_t tn, uint64_t ns, uint64_t size, uint64_t csize, uint64_t table_at,
                       layout *L, const char *who, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    if (ns > VGSC_MAX_SEGS || ns > tn) { seterr(err, errlen, "%s: the record's table does not read", who); return VG_ERR; }
    L->s = malloc((size_t)(ns ? ns : 1) * sizeof *L->s);
    L->at = malloc((size_t)(ns + 1) * sizeof *L->at);
    L->cat = malloc((size_t)(ns + 1) * sizeof *L->cat);
    L->rat = malloc((size_t)(ns + 1) * sizeof *L->rat);
    if (!L->s || !L->at || !L->cat || !L->rat) { layout_free(L); seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    size_t i = 0;
    uint64_t a = 0, ca = 0, ra = 0;
    for (uint64_t k = 0; k < ns; ++k) {
        uint64_t f, n, cn, rn, used = 0;
        if (get_varint(t, tn, &i, &f) || get_varint(t, tn, &i, &n) || get_varint(t, tn, &i, &cn) || get_varint(t, tn, &i, &rn)) goto bad;
        unsigned kind = KIND(f);
        if (f >= 64 || kind > VGSC_REFPACKX) goto bad;
        if (kind == VGSC_ZLIB || kind == VGSC_UNIT) { if (get_varint(t, tn, &i, &used)) goto bad; }
        if ((f & (VGSC_CHAIN | F_WIN)) && kind != VGSC_NLZSS && kind != VGSC_RAW && kind != VGSC_COPY) goto bad;
        if ((f & VGSC_CHAIN) && !(f & F_WIN)) goto bad;
        /* what each kind keeps where */
        switch (kind) {
        case VGSC_RAW: if (rn != n) goto bad; break;
        case VGSC_COPY: if (cn != n || rn) goto bad; break;
        case VGSC_ZLIB: if (n < 6 || used != n - 6 || rn < 2) goto bad; break;
        case VGSC_UNIT: if (used > n || !rn) goto bad; break;
        case VGSC_REFPACK: if (rn > n || rn < 5 || n > VGSC_STREAM_MAX || cn > VGSC_STREAM_MAX) goto bad; break;
        case VGSC_REFPACKM: if (rn > n || rn < 8 || n > VGSC_STREAM_MAX || cn > VGSC_STREAM_MAX) goto bad; break;
        case VGSC_REFPACKX: if (rn < 6 || rn > 11 || rn > n || n > VGSC_STREAM_MAX || cn > VGSC_STREAM_MAX) goto bad; break;
        case VGSC_NLZSS: case VGSC_OLZSS: if (rn || !n || n > VGSC_STREAM_MAX || cn > VGSC_STREAM_MAX) goto bad; break;
        }
        if ((n == 0 && !(kind == VGSC_RAW && cn)) || n > size - a || cn > csize - ca || rn > table_at - ra) goto bad;
        seg x = { (uint32_t)f, n, cn, rn, used };
        L->s[k] = x;
        L->at[k] = a;
        L->cat[k] = ca;
        L->rat[k] = ra;
        a += n;
        ca += cn;
        ra += rn;
    }
    if (i != tn || a != size || ca != csize || ra != table_at) goto bad;
    L->at[ns] = a;
    L->cat[ns] = ca;
    L->rat[ns] = ra;
    L->ns = ns;
    L->size = size;
    L->csize = csize;
    L->table_at = table_at;
    return VG_OK;
bad:
    layout_free(L);
    seterr(err, errlen, "%s: the record's table does not read", who);
    return VG_ERR;
}

int vgsc_end(vgsc_build *b, const unsigned char magic[8], vgsc_stats *stats, char *err, size_t errlen)
{
    if (b->at != b->c->size) { seterr(err, errlen, "%s: the segments end at %llu of %llu", b->who, (unsigned long long)b->at, (unsigned long long)b->c->size); return VG_ERR; }
    size_t cap = b->ns * 50 + 16;
    unsigned char *t = malloc(cap);
    if (!t) { seterr(err, errlen, "%s: out of memory", b->who); return VG_ERR; }
    size_t tn = 0;
    for (size_t k = 0; k < b->ns; ++k) {
        const seg *s = &b->s[k];
        tn += put_varint(t + tn, s->flags);
        tn += put_varint(t + tn, s->n);
        tn += put_varint(t + tn, s->cn);
        tn += put_varint(t + tn, s->rn);
        if (KIND(s->flags) == VGSC_ZLIB || KIND(s->flags) == VGSC_UNIT) tn += put_varint(t + tn, s->used);
    }
    uint64_t table_at = b->rn;
    unsigned char tr[VGSC_TRAILER];
    memcpy(tr, magic, 8);
    wr64(tr + 8, b->c->size);
    wr64(tr + 16, b->cn);
    wr64(tr + 24, b->ns);
    wr64(tr + 32, table_at);
    wr64(tr + 40, tn);
    wr64(tr + 48, 0);
    /* read back as the encoder reads it: the very same segments */
    layout L;
    int rc = parse_table(t, tn, b->ns, b->c->size, b->cn, table_at, &L, b->who, err, errlen);
    if (rc == VG_OK) {
        for (size_t k = 0; k < b->ns && rc == VG_OK; ++k)
            if (L.s[k].flags != b->s[k].flags || L.s[k].n != b->s[k].n || L.s[k].cn != b->s[k].cn || L.s[k].rn != b->s[k].rn || L.s[k].used != b->s[k].used) { seterr(err, errlen, "%s: the record's table reads back otherwise", b->who); rc = VG_ERR; }
        layout_free(&L);
    }
    if (rc == VG_OK && (b->rw.write(b->rw.ctx, t, tn) != VG_OK || b->rw.write(b->rw.ctx, tr, VGSC_TRAILER) != VG_OK)) {
        seterr(err, errlen, "%s: a writer failed", b->who);
        rc = VG_ERR;
    }
    free(t);
    if (stats) *stats = b->st;
    return rc;
}

/* ---- the encoder -------------------------------------------------------------------------------------------------- */

typedef struct venc {
    const vg_reader *content, *record;
    const char *who;
    layout L;
    vgu_cursor *cur;
    uint64_t cur_seg;
    unsigned char *sbuf;           /* one stream made again whole (REFPACK, NLZSS, OLZSS) */
    size_t sbuf_cap;
    uint64_t sbuf_seg;
    uint64_t ad_seg;               /* the ZLIB segment whose Adler-32 ad is */
    unsigned char ad[4];
    unsigned char *io;
    nltree *nt;
    oktree *ot;
    lzm_ctx *lzx;
} venc;

static int load_trailer(const vg_reader *content, const vg_reader *record, const unsigned char magic[8], const char *who,
                        uint64_t *size, uint64_t *ns, uint64_t *table_at, uint64_t *tn, char *err, size_t errlen)
{
    unsigned char tr[VGSC_TRAILER];
    if (record->size < VGSC_TRAILER || rd(record, record->size - VGSC_TRAILER, tr, VGSC_TRAILER) != VG_OK || memcmp(tr, magic, 8) != 0) {
        seterr(err, errlen, "%s: the record is not one of this plugin's", who);
        return VG_ERR;
    }
    *size = rd64(tr + 8);
    *ns = rd64(tr + 24);
    *table_at = rd64(tr + 32);
    *tn = rd64(tr + 40);
    if (rd64(tr + 16) != content->size) { seterr(err, errlen, "%s: the content is not the size its record says", who); return VG_ERR; }
    if (*table_at > record->size - VGSC_TRAILER || *tn != record->size - VGSC_TRAILER - *table_at || *tn > (1u << 30) || rd64(tr + 48) != 0) {
        seterr(err, errlen, "%s: the record's trailer does not read", who);
        return VG_ERR;
    }
    return VG_OK;
}

uint64_t vgsc_size(const vg_reader *content, const vg_reader *record, const unsigned char magic[8], const char *who, char *err, size_t errlen)
{
    uint64_t size, ns, ta, tn;
    if (load_trailer(content, record, magic, who, &size, &ns, &ta, &tn, err, errlen) != VG_OK) return UINT64_MAX;
    return size;
}

void vgsc_close(void *h)
{
    venc *e = h;
    if (!e) return;
    layout_free(&e->L);
    if (e->cur) vgu_cursor_free(e->cur);
    free(e->sbuf);
    free(e->io);
    free(e->nt);
    free(e->ot);
    lzm_ctx_free(e->lzx);
    free(e);
}

void *vgsc_open(const vg_reader *content, const vg_reader *record, const unsigned char magic[8], const char *who, char *err, size_t errlen)
{
    uint64_t size, ns, ta, tn;
    if (load_trailer(content, record, magic, who, &size, &ns, &ta, &tn, err, errlen) != VG_OK) return NULL;
    venc *e = calloc(1, sizeof *e);
    unsigned char *t = malloc(tn ? (size_t)tn : 1);
    if (!e || !t) { free(e); free(t); seterr(err, errlen, "%s: out of memory", who); return NULL; }
    e->content = content;
    e->record = record;
    e->who = who;
    e->cur_seg = e->sbuf_seg = e->ad_seg = UINT64_MAX;
    if (rd(record, ta, t, (size_t)tn) != VG_OK) { free(t); vgsc_close(e); seterr(err, errlen, "%s: the record's table does not read", who); return NULL; }
    int r = parse_table(t, (size_t)tn, ns, size, content->size, ta, &e->L, who, err, errlen);
    free(t);
    if (r != VG_OK) { vgsc_close(e); return NULL; }
    e->cur = vgu_cursor_new();
    e->io = malloc(IOBUF);
    if (!e->cur || !e->io) { vgsc_close(e); seterr(err, errlen, "%s: out of memory", who); return NULL; }
    for (uint64_t k = 0; k < e->L.ns; ++k) {
        const seg *s = &e->L.s[k];
        unsigned kind = KIND(s->flags);
        if (kind != VGSC_ZLIB && kind != VGSC_UNIT) continue;
        uint64_t u = e->L.rat[k] + (kind == VGSC_ZLIB ? 2 : 0);
        char why[512];
        if (vgu_check(e->cur, record, u, e->L.rat[k] + s->rn, why, sizeof why) != VG_OK) {
            seterr(err, errlen, "%s: the stream at %llu: %s", who, (unsigned long long)e->L.at[k], why);
            vgsc_close(e);
            return NULL;
        }
    }
    return e;
}

/* the window NLZSS segment k starts with: walked back over the window segments before it */
static int window_before(venc *e, uint64_t k, unsigned char *win, char *err, size_t errlen)
{
    memset(win, 0, NL_WS);
    if (!(e->L.s[k].flags & VGSC_CHAIN)) return VG_OK;
    unsigned char filled[NL_WS];
    memset(filled, 0, sizeof filled);
    unsigned left = NL_WS, walked = 0;
    for (uint64_t j = k; j-- > 0 && left;) {
        const seg *s = &e->L.s[j];
        if (!(s->flags & F_WIN)) continue;
        if (++walked > VGSC_CHAIN_MAX) { seterr(err, errlen, "%s: an LZSS window reaches too far back", e->who); return VG_ERR; }
        uint64_t cn = s->cn, from = cn > NL_WS ? cn - NL_WS : 0;
        unsigned char tail[NL_WS];
        if (rd(e->content, e->L.cat[j] + from, tail, (size_t)(cn - from)) != VG_OK) { seterr(err, errlen, "%s: the content does not read", e->who); return VG_ERR; }
        for (uint64_t t = cn; t-- > from;) {
            unsigned p = NL_MW(1 + t);
            if (!filled[p]) { filled[p] = 1; win[p] = tail[t - from]; left--; }
        }
        if (!(s->flags & VGSC_CHAIN)) break;
    }
    return VG_OK;
}

/* segment k's stream made again whole into sbuf */
static int make_stream(venc *e, uint64_t k, char *err, size_t errlen)
{
    if (e->sbuf_seg == k) return VG_OK;
    const seg *s = &e->L.s[k];
    unsigned kind = KIND(s->flags);
    if (e->sbuf_cap < s->n + 1) {
        free(e->sbuf);
        e->sbuf = malloc((size_t)s->n + 1);
        e->sbuf_cap = e->sbuf ? (size_t)s->n + 1 : 0;
        e->sbuf_seg = UINT64_MAX;
        if (!e->sbuf) { seterr(err, errlen, "%s: out of memory", e->who); return VG_ERR; }
    }
    unsigned char *dec = malloc(s->cn ? (size_t)s->cn : 1), *ops = NULL;
    int rc = VG_ERR;
    if (!dec) { seterr(err, errlen, "%s: out of memory", e->who); return VG_ERR; }
    if (rd(e->content, e->L.cat[k], dec, (size_t)s->cn) != VG_OK) { seterr(err, errlen, "%s: the content does not read", e->who); goto done; }
    if (kind == VGSC_REFPACK) {
        ops = malloc((size_t)s->rn);
        if (!ops) { seterr(err, errlen, "%s: out of memory", e->who); goto done; }
        if (rd(e->record, e->L.rat[k], ops, (size_t)s->rn) != VG_OK) { seterr(err, errlen, "%s: the record does not read", e->who); goto done; }
        if (rp_build(ops, (size_t)s->rn, dec, s->cn, e->sbuf, s->n) != 0) { seterr(err, errlen, "%s: the RefPack stream at %llu is not made again", e->who, (unsigned long long)e->L.at[k]); goto done; }
    } else if (kind == VGSC_REFPACKM) {
        char why[160];
        ops = malloc((size_t)s->rn);
        if (!ops || (!e->lzx && !(e->lzx = lzm_ctx_new()))) { seterr(err, errlen, "%s: out of memory", e->who); goto done; }
        if (rd(e->record, e->L.rat[k], ops, (size_t)s->rn) != VG_OK) { seterr(err, errlen, "%s: the record does not read", e->who); goto done; }
        if (lzm_build(e->lzx, LZM_REFPACK, ops, (size_t)s->rn, dec, 0, s->cn, e->sbuf, (size_t)s->n, why, sizeof why) != 0) {
            seterr(err, errlen, "%s: the RefPack stream at %llu is not made again by its model (%s)", e->who, (unsigned long long)e->L.at[k], why);
            goto done;
        }
    } else if (kind == VGSC_REFPACKX) {
        unsigned char r[11];
        size_t h;
        uint64_t stated;
        if (rd(e->record, e->L.rat[k], r, (size_t)s->rn) != VG_OK) { seterr(err, errlen, "%s: the record does not read", e->who); goto done; }
        if (r[0] == 0 || r[0] >= RPX_VARIANTS || vgsc_refpack_head(r + 1, (size_t)s->rn - 1, &h, &stated) != 0 || h != s->rn - 1 || stated != s->cn) {
            seterr(err, errlen, "%s: the RefPack stream at %llu has no head or variant of its own", e->who, (unsigned long long)e->L.at[k]);
            goto done;
        }
        memcpy(e->sbuf, r + 1, h);
        if (rpx_encode(dec, (size_t)s->cn, r[0], e->sbuf + h, (size_t)s->n - h) != s->n - h) {
            seterr(err, errlen, "%s: the RefPack stream at %llu is not made again at its size", e->who, (unsigned long long)e->L.at[k]);
            goto done;
        }
    } else if (kind == VGSC_NLZSS) {
        unsigned char win[NL_WS];
        if (window_before(e, k, win, err, errlen) != VG_OK) goto done;
        if (!e->nt && !(e->nt = malloc(sizeof *e->nt))) { seterr(err, errlen, "%s: out of memory", e->who); goto done; }
        if (nl_encode(dec, s->cn, win, e->sbuf, (size_t)s->n, e->nt) != s->n) { seterr(err, errlen, "%s: the LZSS stream at %llu is not made again at its size", e->who, (unsigned long long)e->L.at[k]); goto done; }
    } else {
        if (!e->ot && !(e->ot = malloc(sizeof *e->ot))) { seterr(err, errlen, "%s: out of memory", e->who); goto done; }
        if (ok_encode(dec, s->cn, e->sbuf, (size_t)s->n, e->ot) != s->n) { seterr(err, errlen, "%s: the LZSS stream at %llu is not made again at its size", e->who, (unsigned long long)e->L.at[k]); goto done; }
    }
    e->sbuf_seg = k;
    rc = VG_OK;
done:
    free(dec);
    free(ops);
    return rc;
}

static int adler_of(venc *e, uint64_t k, char *err, size_t errlen)
{
    if (e->ad_seg == k) return VG_OK;
    uint32_t a = (uint32_t)adler32(0, NULL, 0);
    for (uint64_t p = 0; p < e->L.s[k].cn;) {
        size_t m = e->L.s[k].cn - p < IOBUF ? (size_t)(e->L.s[k].cn - p) : IOBUF;
        if (rd(e->content, e->L.cat[k] + p, e->io, m) != VG_OK) { seterr(err, errlen, "%s: the content does not read", e->who); return VG_ERR; }
        a = (uint32_t)adler32(a, e->io, (uInt)m);
        p += m;
    }
    e->ad[0] = (unsigned char)(a >> 24);
    e->ad[1] = (unsigned char)(a >> 16);
    e->ad[2] = (unsigned char)(a >> 8);
    e->ad[3] = (unsigned char)a;
    e->ad_seg = k;
    return VG_OK;
}

static int open_unit(venc *e, uint64_t k, char *err, size_t errlen)
{
    if (e->cur_seg == k) return VG_OK;
    const seg *s = &e->L.s[k];
    unsigned kind = KIND(s->flags);
    uint64_t ra = e->L.rat[k] + (kind == VGSC_ZLIB ? 2 : 0);
    uint64_t un = kind == VGSC_ZLIB ? s->used : s->n;
    vgu_unit u = { ra, e->L.rat[k] + s->rn, e->L.cat[k], s->cn, 0, un, s->used, NULL, 0 };
    e->cur_seg = UINT64_MAX;
    if (vgu_cursor_open(e->cur, e->content, e->record, &u, err, errlen) != VG_OK) return VG_ERR;
    e->cur_seg = k;
    return VG_OK;
}

int vgsc_read(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    venc *e = h;
    unsigned char *o = buf;
    if (at > e->L.size || n > e->L.size - at) { seterr(err, errlen, "%s: a read past the container's end", e->who); return VG_ERR; }
    while (n) {
        uint64_t lo = 0, hi = e->L.ns;
        while (hi - lo > 1) { uint64_t m = lo + (hi - lo) / 2; if (e->L.at[m] <= at) lo = m; else hi = m; }
        uint64_t k = lo;
        const seg *s = &e->L.s[k];
        uint64_t off = at - e->L.at[k];
        size_t m = s->n - off < n ? (size_t)(s->n - off) : n;
        switch (KIND(s->flags)) {
        case VGSC_RAW:
            if (rd(e->record, e->L.rat[k] + off, o, m) != VG_OK) { seterr(err, errlen, "%s: the record does not read", e->who); return VG_ERR; }
            break;
        case VGSC_COPY:
            if (rd(e->content, e->L.cat[k] + off, o, m) != VG_OK) { seterr(err, errlen, "%s: the content does not read", e->who); return VG_ERR; }
            break;
        case VGSC_ZLIB:
            if (off < 2) {
                m = 2 - off < m ? (size_t)(2 - off) : m;
                if (rd(e->record, e->L.rat[k] + off, o, m) != VG_OK) { seterr(err, errlen, "%s: the record does not read", e->who); return VG_ERR; }
            } else if (off < 2 + s->used) {
                m = 2 + s->used - off < m ? (size_t)(2 + s->used - off) : m;
                if (open_unit(e, k, err, errlen) != VG_OK) return VG_ERR;
                if (vgu_cursor_read(e->cur, off - 2, o, m, err, errlen) != VG_OK) { e->cur_seg = UINT64_MAX; return VG_ERR; }
            } else {
                if (adler_of(e, k, err, errlen) != VG_OK) return VG_ERR;
                memcpy(o, e->ad + (off - 2 - s->used), m);
            }
            break;
        case VGSC_UNIT:
            if (open_unit(e, k, err, errlen) != VG_OK) return VG_ERR;
            if (vgu_cursor_read(e->cur, off, o, m, err, errlen) != VG_OK) { e->cur_seg = UINT64_MAX; return VG_ERR; }
            break;
        default:
            if (make_stream(e, k, err, errlen) != VG_OK) return VG_ERR;
            memcpy(o, e->sbuf + off, m);
            break;
        }
        o += m;
        at += m;
        n -= m;
    }
    return VG_OK;
}

/* ---- record_kept (vgplugin.h) -------------------------------------------------------------------------------------- */

static int no_read(void *ctx, uint64_t at, void *buf, size_t n) { (void)ctx; (void)at; (void)buf; (void)n; return VG_ERR; }

uint64_t vgsc_record_kept(const vg_reader *record, const unsigned char magic[8])
{
    char err[256];
    unsigned char tr[VGSC_TRAILER];
    if (record->size < VGSC_TRAILER || rd(record, record->size - VGSC_TRAILER, tr, VGSC_TRAILER) != VG_OK) return UINT64_MAX;
    uint64_t csize = rd64(tr + 16), size, ns, ta, tn;
    vg_reader none = { NULL, csize, no_read };   /* the content's size as the trailer states it: never read */
    if (load_trailer(&none, record, magic, "record_kept", &size, &ns, &ta, &tn, err, sizeof err) != VG_OK) return UINT64_MAX;
    unsigned char *t = malloc(tn ? (size_t)tn : 1);
    if (!t) return UINT64_MAX;
    layout L;
    int rc = rd(record, ta, t, (size_t)tn) == VG_OK ? parse_table(t, (size_t)tn, ns, size, csize, ta, &L, "record_kept", err, sizeof err) : VG_ERR;
    free(t);
    if (rc != VG_OK) return UINT64_MAX;
    uint64_t sum = 0;
    for (uint64_t k = 0; k < L.ns; ++k) {
        const seg *s = &L.s[k];
        uint64_t x = 0;
        switch (KIND(s->flags)) {
        case VGSC_RAW: x = s->cn ? s->rn : 0; break;
        case VGSC_ZLIB: x = vgu_record_kept(record, L.rat[k] + 2, s->rn - 2); break;
        case VGSC_UNIT: x = vgu_record_kept(record, L.rat[k], s->rn); break;
        case VGSC_REFPACK: case VGSC_REFPACKM: x = s->rn; break;
        default: x = 0; break;
        }
        if (x == UINT64_MAX) { sum = UINT64_MAX; break; }
        sum += x;
    }
    layout_free(&L);
    return sum;
}
