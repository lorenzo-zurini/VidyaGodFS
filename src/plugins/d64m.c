/* d64m.c - Deflate64 streams as their decoded bytes plus a MODEL record (d64m.h). Our own code (written from the
 * Deflate64 format, as d64.c; the decoding loop in the way of zlib's puff.c, zlib licence: Copyright (C) 2002-2013 Mark
 * Adler). */
#include "d64m.h"

#include <stdlib.h>
#include <string.h>

static const uint16_t LB[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3 };
static const uint8_t LE[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16 };
static const uint32_t DB[32] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073,
                                 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153 };
static const uint8_t DE[32] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14 };
static const uint8_t ORD[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

/* ---- growable bytes ---------------------------------------------------------------------------------------------- */
typedef struct gb { uint8_t *p; size_t n, cap; int oom; } gb;
static void gb_put(gb *b, const void *p, size_t n)
{
    if (b->oom) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 1024;
        while (c < b->n + n) c *= 2;
        uint8_t *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q; b->cap = c;
    }
    memcpy(b->p + b->n, p, n);
    b->n += n;
}
static void gb_v(gb *b, uint64_t v)
{
    uint8_t t[10];
    size_t k = 0;
    do { t[k++] = (uint8_t)((v & 127) | (v > 127 ? 128 : 0)); v >>= 7; } while (v);
    gb_put(b, t, k);
}
static int rd_v(const uint8_t *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t x = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        uint8_t c = p[(*i)++];
        x |= (uint64_t)(c & 127) << s;
        if (!(c & 128)) { *v = x; return 0; }
    }
    return -1;
}

/* ---- bits, least significant first ------------------------------------------------------------------------------- */
typedef struct bin { const uint8_t *p; size_t n; uint64_t bit; int err; } bin;
static uint32_t gbits(bin *b, unsigned k)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < k; ++i) {
        uint64_t at = b->bit >> 3;
        if (at >= b->n) { b->err = 1; return 0; }
        v |= (uint32_t)((b->p[at] >> (b->bit & 7)) & 1u) << i;
        b->bit++;
    }
    return v;
}
typedef struct bout { uint8_t *p; size_t cap; uint64_t bit; int err; } bout;
static void pbits(bout *o, uint32_t v, unsigned k)
{
    for (unsigned i = 0; i < k; ++i) {
        uint64_t at = o->bit >> 3;
        if (at >= o->cap) { o->err = 1; return; }
        if (!(o->bit & 7)) o->p[at] = 0;
        o->p[at] |= (uint8_t)(((v >> i) & 1u) << (o->bit & 7));
        o->bit++;
    }
}

/* ---- Huffman tables ---------------------------------------------------------------------------------------------- */
typedef struct htab { uint16_t code[320]; uint8_t len[320]; int n; uint16_t count[16], sym[320]; } htab;
static int h_build(htab *h, const uint8_t *len, int n)
{
    memset(h, 0, sizeof *h);
    h->n = n;
    for (int i = 0; i < n; ++i) { if (len[i] > 15) return -1; h->len[i] = len[i]; if (len[i]) h->count[len[i]]++; }
    int left = 1;
    for (int l = 1; l < 16; ++l) { left <<= 1; left -= h->count[l]; if (left < 0) return -1; }
    uint16_t next[16], offs[16];
    uint32_t c = 0;
    next[0] = 0;
    for (int l = 1; l < 16; ++l) { c = (c + (l > 1 ? h->count[l - 1] : 0)) << 1; next[l] = (uint16_t)c; }
    offs[1] = 0;
    for (int l = 1; l < 15; ++l) offs[l + 1] = (uint16_t)(offs[l] + h->count[l]);
    for (int i = 0; i < n; ++i)
        if (len[i]) { h->code[i] = next[len[i]]++; h->sym[offs[len[i]]++] = (uint16_t)i; }
    return 0;
}
static int h_dec(bin *b, const htab *h)
{
    int code = 0, first = 0, index = 0;
    for (int l = 1; l < 16; ++l) {
        code |= (int)gbits(b, 1);
        int count = h->count[l];
        if (code - count < first) return h->sym[index + (code - first)];
        index += count; first += count; first <<= 1; code <<= 1;
        if (b->err) return -1;
    }
    return -1;
}
static void h_put(bout *o, const htab *h, int s)
{
    /* the code most significant bit first */
    uint32_t c = h->code[s];
    for (int i = h->len[s] - 1; i >= 0; --i) pbits(o, (c >> i) & 1u, 1);
}

/* ---- a block's header ---------------------------------------------------------------------------------------------- */
/* reads a dynamic header at b (after the 3 block bits): the tables; -1 when damaged */
static int read_header(bin *b, htab *lt, htab *dt)
{
    unsigned hlit = gbits(b, 5) + 257, hdist = gbits(b, 5) + 1, hclen = gbits(b, 4) + 4;
    if (b->err || hlit > 286 || hdist > 32) return -1;
    uint8_t cl[19] = { 0 }, lens[320];
    for (unsigned i = 0; i < hclen; ++i) cl[ORD[i]] = (uint8_t)gbits(b, 3);
    htab ct;
    if (h_build(&ct, cl, 19)) return -1;
    unsigned k = 0;
    while (k < hlit + hdist) {
        int s = h_dec(b, &ct);
        if (s < 0) return -1;
        if (s < 16) lens[k++] = (uint8_t)s;
        else {
            unsigned r = s == 16 ? 3 + gbits(b, 2) : s == 17 ? 3 + gbits(b, 3) : 11 + gbits(b, 7);
            if (s == 16 && k == 0) return -1;
            uint8_t v = s == 16 ? lens[k - 1] : 0;
            if (k + r > hlit + hdist) return -1;
            while (r--) lens[k++] = v;
        }
    }
    if (b->err || h_build(lt, lens, (int)hlit) || h_build(dt, lens + hlit, (int)hdist)) return -1;
    return 0;
}
static void fixed_tables(htab *lt, htab *dt)
{
    uint8_t l[288], d[32];
    for (int i = 0; i < 144; ++i) l[i] = 8;
    for (int i = 144; i < 256; ++i) l[i] = 9;
    for (int i = 256; i < 280; ++i) l[i] = 7;
    for (int i = 280; i < 288; ++i) l[i] = 8;
    for (int i = 0; i < 32; ++i) d[i] = 5;
    h_build(lt, l, 288);
    h_build(dt, d, 32);
}

/* ---- the predictor --------------------------------------------------------------------------------------------------- */
#define HBITS 16
typedef struct pred { const uint8_t *d; size_t n, ins; int32_t *head, *prv; } pred;
static uint32_t hsh(const uint8_t *p) { return ((uint32_t)p[0] << 10 ^ (uint32_t)p[1] << 5 ^ p[2]) & ((1u << HBITS) - 1); }
static int pred_new(pred *P, const uint8_t *d, size_t n)
{
    P->d = d; P->n = n; P->ins = 0;
    P->head = malloc(sizeof(int32_t) << HBITS);
    P->prv = malloc((n ? n : 1) * sizeof(int32_t));
    if (!P->head || !P->prv) { free(P->head); free(P->prv); return -1; }
    memset(P->head, 0xff, sizeof(int32_t) << HBITS);
    return 0;
}
static void pred_free(pred *P) { free(P->head); free(P->prv); }
static void ins_to(pred *P, size_t p)
{
    while (P->ins < p && P->ins + 2 < P->n) {
        uint32_t h = hsh(P->d + P->ins);
        P->prv[P->ins] = P->head[h];
        P->head[h] = (int32_t)P->ins;
        P->ins++;
    }
}
#define CHAIN_MAX 8192u
static void longest(pred *P, size_t p, uint32_t *bl, uint32_t *bd)
{
    *bl = 0; *bd = 0;
    if (p + 3 > P->n) return;
    const uint8_t *d = P->d;
    size_t lim = P->n - p < 65538 ? P->n - p : 65538;
    int32_t q = P->head[hsh(d + p)];
    for (uint32_t k = 0; q >= 0 && p - (size_t)q <= 65536 && k < CHAIN_MAX; ++k, q = P->prv[q]) {
        if (d[q] != d[p] || d[q + 1] != d[p + 1] || d[q + 2] != d[p + 2]) continue;
        size_t l = 3;
        while (l < lim && d[q + l] == d[p + l]) l++;
        if (l > *bl) { *bl = (uint32_t)l; *bd = (uint32_t)(p - (size_t)q); if (l == lim) break; }
    }
    if (*bl < 3) *bl = 0;
}
/* the token predicted at p: *len 0 a literal, else a match */
static void predict(pred *P, size_t p, uint32_t *len, uint32_t *dist)
{
    ins_to(P, p);
    uint32_t bl, bd;
    longest(P, p, &bl, &bd);
    if (bl == 3 && bd >= 16384) bl = 0;
    if (bl && p + 1 < P->n) {
        ins_to(P, p + 1);
        uint32_t b2, d2;
        longest(P, p + 1, &b2, &d2);
        if (b2 == 3 && d2 >= 16384) b2 = 0;
        if (b2 > bl) bl = 0;
    }
    *len = bl; *dist = bl ? bd : 0;
}

/* ---- decode ---------------------------------------------------------------------------------------------------------- */
/* length code of a match: 257 + i, 285 for lengths past 258 (or when the stream chose it: flag) */
static int lcode(uint32_t len) { int i = 27; if (len > 258) return 28; while (i > 0 && LB[i] > len) i--; return i; }
static int dcode(uint32_t dist) { int i = 31; while (i > 0 && DB[i] > dist) i--; return i; }

typedef struct tk { uint32_t len, dist; uint8_t l285; } tk;

int d64m_decode(const uint8_t *in, size_t inn, size_t *used, uint8_t *out, size_t outcap, size_t *outn, uint8_t **rec, size_t *recn)
{
    bin b = { in, inn, 0, 0 };
    gb R = { 0 }, C = { 0 }, B = { 0 };
    tk *T = NULL;
    size_t o = 0, nt = 0, capt = 0;
    uint64_t nblocks = 0;
    int rc = -1, final = 0;
    pred P;
    int have_p = 0;
    /* pass 1: decode, keep every token and each block's own bits */
    while (!final) {
        final = (int)gbits(&b, 1);
        unsigned bt = gbits(&b, 2);
        if (b.err || bt == 3) goto out;
        nblocks++;
        uint8_t f = (uint8_t)(final | bt << 1);
        gb_put(&B, &f, 1);
        if (bt == 0) {
            unsigned pad = (unsigned)((8 - (b.bit & 7)) & 7), pv = gbits(&b, pad);
            uint32_t len = gbits(&b, 16), nlen = gbits(&b, 16);
            if (b.err || (len ^ 0xffff) != nlen || len > outcap - o || (b.bit >> 3) + len > inn) goto out;
            gb_v(&B, pad); gb_v(&B, pv); gb_v(&B, len);
            memcpy(out + o, in + (b.bit >> 3), len);
            b.bit += 8ull * len; o += len;
            continue;
        }
        htab lt, dt;
        uint64_t h0 = b.bit;
        if (bt == 2) {
            if (read_header(&b, &lt, &dt)) goto out;
            uint64_t hb = b.bit - h0;
            gb_v(&B, hb);
            bin c = { in, inn, h0, 0 };
            for (uint64_t k = 0; k < hb; k += 8) { uint8_t v = (uint8_t)gbits(&c, hb - k < 8 ? (unsigned)(hb - k) : 8); gb_put(&B, &v, 1); }
        } else fixed_tables(&lt, &dt);
        uint64_t ntok = 0;
        for (;;) {
            int s = h_dec(&b, &lt);
            if (s < 0 || b.err) goto out;
            if (s == 256) break;
            tk t = { 0, 0, 0 };
            if (s < 256) {
                if (o >= outcap) goto out;
                out[o++] = (uint8_t)s;
            } else {
                s -= 257;
                if (s > 28) goto out;
                t.len = LB[s] + gbits(&b, LE[s]);
                int ds = h_dec(&b, &dt);
                if (ds < 0 || ds > 31) goto out;
                t.dist = DB[ds] + gbits(&b, DE[ds]);
                if (b.err || t.dist > o || t.len > outcap - o) goto out;
                for (uint32_t k = 0; k < t.len; ++k) out[o + k] = out[o + k - t.dist];
                o += t.len;
                t.l285 = s == 28 && t.len <= 258;
            }
            if (nt == capt) {
                capt = capt ? capt * 2 : 4096;
                tk *q = realloc(T, capt * sizeof *q);
                if (!q) goto out;
                T = q;
            }
            T[nt++] = t;
            ntok++;
        }
        gb_v(&B, ntok);
    }
    /* pass 2: the predictor over the whole output; the tokens it gets wrong are the corrections */
    if (pred_new(&P, out, o)) goto out;
    have_p = 1;
    size_t pos, last, nfix;
    {
        /* walk the blocks again to know each token's position */
        size_t bi = 0, tk_i = 0;
        pos = 0; last = 0; nfix = 0;
        for (uint64_t k = 0; k < nblocks; ++k) {
            uint8_t f = B.p[bi++];
            uint64_t v = 0, ntok = 0;
            if ((f >> 1) == 0) { uint64_t a1 = 0, a2 = 0, a3 = 0; rd_v(B.p, B.n, &bi, &a1); rd_v(B.p, B.n, &bi, &a2); rd_v(B.p, B.n, &bi, &a3); pos += (size_t)a3; continue; }
            if ((f >> 1) == 2) { rd_v(B.p, B.n, &bi, &v); bi += (size_t)((v + 7) / 8); }
            rd_v(B.p, B.n, &bi, &ntok);
            for (uint64_t t = 0; t < ntok; ++t, ++tk_i) {
                uint32_t pl, pd;
                predict(&P, pos, &pl, &pd);
                const tk *x = &T[tk_i];
                if (pl != x->len || pd != x->dist || x->l285) {
                    gb_v(&C, tk_i - last);
                    gb_v(&C, x->len ? (uint64_t)x->len << 1 | x->l285 : 0);
                    if (x->len) gb_v(&C, x->dist);
                    last = tk_i; nfix++;
                }
                pos += x->len ? x->len : 1;
            }
        }
        unsigned pad = (unsigned)((8 - (b.bit & 7)) & 7), pv = gbits(&b, pad);
        gb_v(&R, nblocks);
        gb_put(&R, B.p, B.n);
        gb_v(&R, pad); gb_v(&R, pv);
        gb_v(&R, nfix);
        gb_put(&R, C.p, C.n);
    }
    if (R.oom || B.oom || C.oom) goto out;
    *used = (size_t)(b.bit >> 3);
    *outn = o;
    *rec = R.p; *recn = R.n; R.p = NULL;
    rc = 0;
out:
    if (have_p) pred_free(&P);
    free(R.p); free(B.p); free(C.p); free(T);
    return rc;
}

/* ---- encode ---------------------------------------------------------------------------------------------------------- */
int d64m_encode(const uint8_t *dec, size_t dn, const uint8_t *rec, size_t recn, uint8_t *out, size_t outn)
{
    size_t i = 0;
    uint64_t nblocks, v;
    if (rd_v(rec, recn, &i, &nblocks) || nblocks == 0 || nblocks > (1u << 24)) return -1;
    /* the corrections come after the blocks: find them first */
    size_t bi = i;
    for (uint64_t k = 0; k < nblocks; ++k) {
        if (i >= recn) return -1;
        uint8_t f = rec[i++];
        if ((f >> 1) == 0) { uint64_t a, b2, c; if (rd_v(rec, recn, &i, &a) || rd_v(rec, recn, &i, &b2) || rd_v(rec, recn, &i, &c)) return -1; continue; }
        if ((f >> 1) == 2) { if (rd_v(rec, recn, &i, &v) || v > (1u << 16) || (v + 7) / 8 > recn - i) return -1; i += (size_t)((v + 7) / 8); }
        if ((f >> 1) > 2) return -1;
        if (rd_v(rec, recn, &i, &v)) return -1;
    }
    uint64_t pad, pv, nfix;
    if (rd_v(rec, recn, &i, &pad) || rd_v(rec, recn, &i, &pv) || rd_v(rec, recn, &i, &nfix)) return -1;
    size_t ci = i;
    uint64_t next_fix = UINT64_MAX, fixes_left = nfix, tokn = 0;
    if (fixes_left) { if (rd_v(rec, recn, &ci, &v)) return -1; next_fix = v; }
    bout o = { out, outn, 0, 0 };
    pred P;
    if (pred_new(&P, dec, dn)) return -1;
    int rc = -1;
    size_t pos = 0;
    i = bi;
    for (uint64_t k = 0; k < nblocks; ++k) {
        if (i >= recn) goto out;
        uint8_t f = rec[i++];
        unsigned bt = f >> 1;
        if (bt > 2 || f > 5) goto out;
        pbits(&o, f & 1u, 1); pbits(&o, bt, 2);
        if (bt == 0) {
            uint64_t sp = 0, spv = 0, len = 0;
            if (rd_v(rec, recn, &i, &sp) || rd_v(rec, recn, &i, &spv) || rd_v(rec, recn, &i, &len)) goto out;
            if (sp > 7 || len > 0xffff || len > dn - pos) goto out;
            pbits(&o, (uint32_t)spv, (unsigned)sp);
            pbits(&o, (uint32_t)len, 16); pbits(&o, (uint32_t)len ^ 0xffff, 16);
            for (uint64_t q = 0; q < len; ++q) pbits(&o, dec[pos + q], 8);
            pos += (size_t)len;
            continue;
        }
        htab lt, dt;
        if (bt == 2) {
            uint64_t hb = 0;
            if (rd_v(rec, recn, &i, &hb) || hb > (1u << 16) || (hb + 7) / 8 > recn - i) goto out;
            bin hbits = { rec + i, (size_t)((hb + 7) / 8), 0, 0 };
            if (read_header(&hbits, &lt, &dt) || hbits.bit != hb) goto out;
            bin c = { rec + i, (size_t)((hb + 7) / 8), 0, 0 };
            for (uint64_t q = 0; q < hb; ++q) pbits(&o, gbits(&c, 1), 1);
            i += (size_t)((hb + 7) / 8);
        } else fixed_tables(&lt, &dt);
        uint64_t ntok = 0;
        if (rd_v(rec, recn, &i, &ntok)) goto out;
        for (uint64_t t = 0; t < ntok; ++t, ++tokn) {
            uint32_t len, dist;
            int long285 = 0;
            if (pos >= dn) goto out;
            if (tokn == next_fix) {
                uint64_t lv, dv = 0;
                if (rd_v(rec, recn, &ci, &lv)) goto out;
                len = (uint32_t)(lv >> 1); long285 = (int)(lv & 1);
                if (len && rd_v(rec, recn, &ci, &dv)) goto out;
                dist = (uint32_t)dv;
                if (--fixes_left) { if (rd_v(rec, recn, &ci, &v)) goto out; next_fix = tokn + v; } else next_fix = UINT64_MAX;
            } else predict(&P, pos, &len, &dist);
            if (len == 0) {
                if (!lt.len[dec[pos]]) goto out;
                h_put(&o, &lt, dec[pos]);
                pos++;
            } else {
                if (len < 3 || len > 65538 || dist == 0 || dist > pos || dist > 65536 || len > dn - pos) goto out;
                int lc = long285 ? 28 : lcode(len), dc = dcode(dist);
                if (!lt.len[257 + lc] || !dt.len[dc]) goto out;
                h_put(&o, &lt, 257 + lc);
                pbits(&o, len - LB[lc], LE[lc]);
                h_put(&o, &dt, dc);
                pbits(&o, dist - DB[dc], DE[dc]);
                pos += len;
            }
        }
        if (!lt.len[256]) goto out;
        h_put(&o, &lt, 256);
    }
    if (pad > 7) goto out;
    pbits(&o, (uint32_t)pv, (unsigned)pad);
    rc = !o.err && pos == dn && o.bit == 8ull * outn && fixes_left == 0 ? 0 : -1;
out:
    pred_free(&P);
    return rc;
}
