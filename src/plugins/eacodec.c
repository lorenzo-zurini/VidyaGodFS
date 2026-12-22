/* eacodec.c - EA's HUFF and JDLZ codecs (eacodec.h). Our own code, written from the format as the games read it. */
#include "eacodec.h"

#include <stdlib.h>
#include <string.h>

/* ---- bits, from each byte's top bit ------------------------------------------------------------------------------- */

typedef struct brd { const unsigned char *p; size_t n; uint64_t pos; int over; } brd;
static unsigned rbit(brd *r)
{
    if ((r->pos >> 3) >= r->n) { r->over = 1; ++r->pos; return 0; }
    const unsigned b = (r->p[r->pos >> 3] >> (7 - (r->pos & 7))) & 1;
    ++r->pos;
    return b;
}
static uint32_t rbits(brd *r, unsigned k)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < k; ++i) v = v << 1 | rbit(r);
    return v;
}
/* a NUMBER: 1 and 2 bits, or z zeros, 1 and z + 2 bits (z up to 28) */
static uint32_t rnum(brd *r)
{
    if (rbit(r)) return rbits(r, 2);
    unsigned z = 1;
    while (!rbit(r)) { if (++z > 28 || r->over) { r->over = 1; return 0; } }
    const unsigned nb = z + 2;
    return rbits(r, nb) + (1u << nb) - 4;
}

typedef struct bwr { unsigned char *p; size_t cap; uint64_t pos; int over; } bwr;
static void wbit(bwr *w, unsigned b)
{
    const size_t i = (size_t)(w->pos >> 3);
    if (i >= w->cap) { w->over = 1; ++w->pos; return; }
    if (!(w->pos & 7)) w->p[i] = 0;
    if (b) w->p[i] |= (unsigned char)(0x80u >> (w->pos & 7));
    ++w->pos;
}
static void wbits(bwr *w, uint32_t v, unsigned k)
{
    for (unsigned i = k; i-- > 0;) wbit(w, (v >> i) & 1);
}
static unsigned numbits(uint32_t v)
{
    if (v < 4) return 3;
    for (unsigned z = 1; z <= 28; ++z) {
        const unsigned nb = z + 2;
        if ((uint64_t)v < ((uint64_t)1 << nb) - 4 + ((uint64_t)1 << nb)) return z + 1 + nb;
    }
    return 64;
}
static void wnum(bwr *w, uint32_t v)
{
    if (v < 4) { wbit(w, 1); wbits(w, v, 2); return; }
    for (unsigned z = 1; z <= 28; ++z) {
        const unsigned nb = z + 2;
        const uint64_t lo = ((uint64_t)1 << nb) - 4;
        if ((uint64_t)v < lo + ((uint64_t)1 << nb)) {
            for (unsigned i = 0; i < z; ++i) wbit(w, 0);
            wbit(w, 1);
            wbits(w, (uint32_t)(v - lo), nb);
            return;
        }
    }
    w->over = 1;
}

/* ---- varints for the description ---------------------------------------------------------------------------------- */

typedef struct vb { unsigned char *p; size_t n, cap; int oom; } vb;
static void vput(vb *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 256;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vvar(vb *b, uint64_t v)
{
    unsigned char t[10];
    size_t k = 0;
    do { t[k] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[k] |= 0x80; ++k; } while (v);
    vput(b, t, k);
}
static int gvar(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (unsigned sh = 0; sh < 64; sh += 7) {
        if (*i >= n) return 0;
        const unsigned c = p[(*i)++];
        *v |= (uint64_t)(c & 0x7f) << sh;
        if (!(c & 0x80)) return 1;
    }
    return 0;
}

/* ---- HUFF ----------------------------------------------------------------------------------------------------------- */

#define HUFF_MAXLEN 16
#define HUFF_RUNMAX 30000u

typedef struct htab {
    unsigned char len[256];             /* a byte's code length (0: not in the table) */
    uint32_t code[256];
    unsigned counts[HUFF_MAXLEN + 1], maxlen;
    uint32_t first[HUFF_MAXLEN + 2];
    unsigned base[HUFF_MAXLEN + 2];     /* index of a length's first symbol in syms */
    unsigned char syms[256];
    unsigned nsyms;
} htab;

/* canonical codes from the lengths (each length's symbols in ascending order). 0, or -1 (lengths that do not form a
 * complete code the reader stops on) */
static int htab_build(htab *t)
{
    memset(t->counts, 0, sizeof t->counts);
    t->maxlen = 0;
    t->nsyms = 0;
    for (unsigned s = 0; s < 256; ++s) if (t->len[s]) { if (t->len[s] > HUFF_MAXLEN) return -1; ++t->counts[t->len[s]]; if (t->len[s] > t->maxlen) t->maxlen = t->len[s]; }
    uint32_t code = 0;
    unsigned k = 0;
    for (unsigned L = 1; L <= t->maxlen; ++L) {
        code <<= 1;
        t->first[L] = code;
        t->base[L] = k;
        for (unsigned s = 0; s < 256; ++s) if (t->len[s] == L) { t->code[s] = code++; t->syms[k++] = (unsigned char)s; }
        if (L < t->maxlen && t->counts[L] && ((code << (16 - L)) & 0xFFFF) == 0) return -1;   /* (the reader would stop here) */
    }
    t->nsyms = k;
    if (!t->maxlen || ((code << (16 - t->maxlen)) & 0xFFFF) != 0) return -1;
    return 0;
}

typedef struct tok { uint64_t pos; uint32_t val; } tok;   /* val: 0 symbol, 1 literal, 2 + n a run of n */

/* the rule's token at p (prev: the byte the last symbol token gave, or -1) */
static uint32_t rule_tok(const htab *t, unsigned clue, const unsigned char *o, size_t dn, size_t p, int prev)
{
    const unsigned b = o[p];
    if (prev >= 0 && b == (unsigned)prev) {
        size_t R = 1;
        while (p + R < dn - 1 && o[p + R] == b && R < HUFF_RUNMAX) ++R;
        if (p + R > dn - 1) R = 0;
        if (p < dn - 1 && R && (uint64_t)t->len[clue] + numbits((uint32_t)R) < (uint64_t)R * t->len[b]) return 2 + (uint32_t)R;
    }
    return t->len[b] && b != clue ? 0 : 1;
}

int eahuff_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, unsigned char **desc, size_t *descn)
{
    *desc = NULL;
    *descn = 0;
    brd r = { src, n, 0, 0 };
    const unsigned typ = rbits(&r, 16);
    if ((typ & 0x7EFF) != 0x30FB) return -1;   /* (0x30FB, with 0x8000 and 0x100; no delta types) */
    const unsigned sz = (typ & 0x8000) ? 32 : 24;
    if (typ & 0x100) rbits(&r, sz);
    if (rbits(&r, sz) != dn || r.over) return -1;
    const size_t hlen = (size_t)(r.pos >> 3);
    const unsigned clue = rbits(&r, 8);
    htab *t = calloc(1, sizeof *t);
    tok *tk = NULL;
    size_t ntk = 0, ctk = 0;
    vb d = { 0 };
    int rc = -1;
    if (!t) return -1;
    /* the counts, until a nonzero count fills the code space */
    unsigned counts[HUFF_MAXLEN + 1] = { 0 }, L = 0, total = 0;
    uint32_t code = 0;
    for (;;) {
        if (++L > HUFF_MAXLEN) goto done;
        code <<= 1;
        const uint32_t c = rnum(&r);
        if (r.over || c > 256) goto done;
        counts[L] = c;
        code += c;
        total += c;
        if (total > 256) goto done;
        if (c && ((code << (16 - L)) & 0xFFFF) == 0) break;
    }
    /* the symbols */
    unsigned char used[256] = { 0 }, order[256];
    int last = -1;
    for (unsigned i = 0; i < total; ++i) {
        uint64_t k = (uint64_t)rnum(&r) + 1;
        const unsigned unused = 256 - i;
        k = (k - 1) % unused + 1;
        unsigned a = (unsigned)last & 255u;
        for (;;) { a = (a + 1) & 255u; if (!used[a] && !--k) break; }
        used[a] = 1;
        order[i] = (unsigned char)a;
        last = (int)a;
    }
    if (r.over) goto done;
    /* the lengths; the table is canonical with ascending symbols when the stream's order is: decode by the stream's own
     * order (its codes), and let make's check catch an order it does not follow */
    {
        unsigned k = 0;
        for (unsigned l = 1; l <= L; ++l) for (unsigned j = 0; j < counts[l]; ++j) t->len[order[k++]] = (unsigned char)l;
    }
    uint32_t first[HUFF_MAXLEN + 2];
    unsigned base[HUFF_MAXLEN + 2];
    {
        uint32_t c2 = 0;
        unsigned k = 0;
        for (unsigned l = 1; l <= L; ++l) { c2 <<= 1; first[l] = c2; base[l] = k; c2 += counts[l]; k += counts[l]; }
    }
    /* the data */
    size_t out = 0;
    for (;;) {
        uint32_t c = 0;
        unsigned l = 0, sym = 0;
        for (;;) {
            c = c << 1 | rbit(&r);
            if (++l > L || r.over) goto done;
            if (counts[l] && c - first[l] < counts[l]) { sym = order[base[l] + (c - first[l])]; break; }
        }
        uint32_t val;
        uint64_t at = out;
        if (sym != clue) {
            if (out >= dn) goto done;
            dst[out++] = (unsigned char)sym;
            val = 0;
        } else {
            const uint32_t k = rnum(&r);
            if (r.over) goto done;
            if (k) {
                if (!out || k > dn - out) goto done;
                memset(dst + out, dst[out - 1], k);
                out += k;
                val = 2 + k;
            } else if (!rbit(&r)) {
                if (out >= dn) goto done;
                dst[out++] = (unsigned char)rbits(&r, 8);
                val = 1;
            } else
                break;
        }
        if (r.over) goto done;
        if (ntk == ctk) {
            size_t c3 = ctk ? ctk * 2 : 4096;
            tok *q = realloc(tk, c3 * sizeof *q);
            if (!q) goto done;
            tk = q;
            ctk = c3;
        }
        tk[ntk].pos = at;
        tk[ntk++].val = val;
    }
    if (out != dn) goto done;
    /* the description: header, clue, lengths, overrides, tail */
    {
        unsigned char h = (unsigned char)hlen;
        vput(&d, &h, 1);
        vput(&d, src, hlen);
        h = (unsigned char)clue;
        vput(&d, &h, 1);
        unsigned char map[32] = { 0 }, nib[128] = { 0 };
        unsigned np = 0;
        for (unsigned s = 0; s < 256; ++s) if (t->len[s]) { map[s >> 3] |= (unsigned char)(1u << (s & 7)); nib[np >> 1] |= (unsigned char)((t->len[s] - 1) << ((np & 1) * 4)); ++np; }
        vput(&d, map, 32);
        vput(&d, nib, (np + 1) / 2);
        if (htab_build(t) != 0) goto done;
        /* overrides: walk the stream's tokens against the rule */
        size_t nov = 0;
        vb ov = { 0 };
        int pv = -1;
        uint64_t lastp = 0;
        for (size_t i = 0; i < ntk; ++i) {
            const uint32_t want = rule_tok(t, clue, dst, dn, (size_t)tk[i].pos, pv);
            if (want != tk[i].val) { vvar(&ov, tk[i].pos - lastp); vvar(&ov, tk[i].val); lastp = tk[i].pos; ++nov; }
            pv = tk[i].val == 0 ? dst[tk[i].pos] : -1;
        }
        vvar(&d, nov);
        vput(&d, ov.p, ov.n);
        free(ov.p);
        if (ov.oom) goto done;
        const size_t endb = (size_t)(r.pos >> 3);
        if (endb > n) goto done;
        vvar(&d, n - endb);
        vput(&d, src + endb, n - endb);
        vvar(&d, (uint64_t)(r.pos & 7));
    }
    if (d.oom) goto done;
    *desc = d.p;
    *descn = d.n;
    d.p = NULL;
    rc = 0;
done:
    free(d.p);
    free(t);
    free(tk);
    return rc;
}

int eahuff_make(const unsigned char *dec, size_t dn, const unsigned char *desc, size_t descn, unsigned char *out, size_t n)
{
    size_t i = 0;
    if (descn < 1 || descn < 1u + desc[0] + 1 + 32) return -1;
    const size_t hlen = desc[0];
    const unsigned char *hdr = desc + 1;
    i = 1 + hlen;
    const unsigned clue = desc[i++];
    const unsigned char *map = desc + i;
    i += 32;
    htab *t = calloc(1, sizeof *t);
    if (!t) return -1;
    int rc = -1;
    unsigned np = 0;
    for (unsigned s = 0; s < 256; ++s) if (map[s >> 3] & (1u << (s & 7))) ++np;
    if (descn - i < (np + 1) / 2) goto done;
    {
        unsigned k = 0;
        for (unsigned s = 0; s < 256; ++s) if (map[s >> 3] & (1u << (s & 7))) { t->len[s] = (unsigned char)(((desc[i + (k >> 1)] >> ((k & 1) * 4)) & 15) + 1); ++k; }
    }
    i += (np + 1) / 2;
    if (htab_build(t) != 0) goto done;
    uint64_t nov, tailn, endbits;
    if (!gvar(desc, descn, &i, &nov) || nov > dn + 1) goto done;
    const size_t ovat = i;
    for (uint64_t k = 0; k < nov; ++k) { uint64_t a, b; if (!gvar(desc, descn, &i, &a) || !gvar(desc, descn, &i, &b)) goto done; }
    if (!gvar(desc, descn, &i, &tailn) || tailn > descn - i || tailn > n) goto done;
    const unsigned char *tail = desc + i;
    i += (size_t)tailn;
    if (!gvar(desc, descn, &i, &endbits) || endbits > 7 || i != descn) goto done;
    if (hlen > n) goto done;
    bwr w = { out, n, 0, 0 };
    for (size_t k = 0; k < hlen; ++k) wbits(&w, hdr[k], 8);
    wbits(&w, clue, 8);
    for (unsigned L = 1; L <= t->maxlen; ++L) wnum(&w, t->counts[L]);
    {
        unsigned char used[256] = { 0 };
        unsigned last = 255;
        for (unsigned k = 0; k < t->nsyms; ++k) {
            const unsigned s = t->syms[k];
            unsigned a = last, cnt = 0;
            do { a = (a + 1) & 255u; if (!used[a]) ++cnt; } while (a != s);
            wnum(&w, cnt - 1);
            used[s] = 1;
            last = s;
        }
    }
    /* the data: the rule, and the overrides */
    {
        size_t oi = ovat;
        uint64_t nextov = UINT64_MAX, ovval = 0, ovleft = nov, opos = 0;
        if (ovleft) { uint64_t a; gvar(desc, descn, &oi, &a); gvar(desc, descn, &oi, &ovval); opos = a; nextov = opos; --ovleft; }
        int prev = -1;
        size_t p = 0;
        while (p < dn) {
            uint32_t v;
            if (p == nextov) {
                v = (uint32_t)ovval;
                if (ovleft) { uint64_t a; gvar(desc, descn, &oi, &a); gvar(desc, descn, &oi, &ovval); opos += a; nextov = opos; --ovleft; }
                else nextov = UINT64_MAX;
            } else
                v = rule_tok(t, clue, dec, dn, p, prev);
            const unsigned b = dec[p];
            if (v == 0) {
                if (!t->len[b] || b == clue) goto done;
                wbits(&w, t->code[b], t->len[b]);
                prev = (int)b;
                ++p;
            } else if (v == 1) {
                wbits(&w, t->code[clue], t->len[clue]);
                wnum(&w, 0);
                wbit(&w, 0);
                wbits(&w, b, 8);
                prev = -1;
                ++p;
            } else {
                const uint64_t R = v - 2;
                if (!p || R > dn - p) goto done;
                for (uint64_t k = 0; k < R; ++k) if (dec[p + k] != dec[p - 1]) goto done;
                wbits(&w, t->code[clue], t->len[clue]);
                wnum(&w, (uint32_t)R);
                prev = -1;
                p += (size_t)R;
            }
            if (w.over) goto done;
        }
        wbits(&w, t->code[clue], t->len[clue]);
        wnum(&w, 0);
        wbit(&w, 1);
    }
    if (w.over || (w.pos & 7) != endbits || (w.pos >> 3) + tailn != n) goto done;
    memcpy(out + (w.pos >> 3), tail, (size_t)tailn);
    rc = 0;
done:
    free(t);
    return rc;
}

/* ---- JDLZ ----------------------------------------------------------------------------------------------------------- */

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

int eajdlz_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, unsigned char **ops, size_t *opsn)
{
    *ops = NULL;
    *opsn = 0;
    if (n < 16 || memcmp(src, "JDLZ", 4) != 0 || le32(src + 8) != dn) return -1;
    vb o = { 0 };
    vput(&o, src, 16);
    size_t ip = 16, out = 0;
    unsigned f1 = 1, f2 = 1;
    while (ip < n && out < dn) {
        if (f1 == 1) { f1 = src[ip] | 0x100u; vput(&o, src + ip, 1); ++ip; }
        if (f2 == 1) { if (ip >= n) goto bad; f2 = src[ip] | 0x100u; vput(&o, src + ip, 1); ++ip; }
        if (f1 & 1) {
            if (n - ip < 2) goto bad;
            size_t len, t;
            if (f2 & 1) { len = (size_t)(src[ip + 1] | (src[ip] & 0xF0u) << 4) + 3; t = (size_t)(src[ip] & 0x0Fu) + 1; }
            else { t = (size_t)(src[ip + 1] | (src[ip] & 0xE0u) << 3) + 17; len = (size_t)(src[ip] & 0x1Fu) + 3; }
            vput(&o, src + ip, 2);
            ip += 2;
            if (t > out || len > dn - out) goto bad;
            for (size_t k = 0; k < len; ++k) dst[out + k] = dst[out + k - t];
            out += len;
            f2 >>= 1;
        } else {
            if (ip >= n) goto bad;
            dst[out++] = src[ip++];
        }
        f1 >>= 1;
    }
    if (out != dn) goto bad;
    vput(&o, src + ip, n - ip);
    if (o.oom) goto bad;
    *ops = o.p;
    *opsn = o.n;
    return 0;
bad:
    free(o.p);
    return -1;
}

int eajdlz_make(const unsigned char *dec, size_t dn, const unsigned char *ops, size_t opsn, unsigned char *out, size_t n)
{
    if (opsn < 16 || n < 16 || le32(ops + 8) != dn) return -1;
    memcpy(out, ops, 16);
    size_t oi = 16, w = 16, pos = 0;
    unsigned f1 = 1, f2 = 1;
    /* the reader's loop: it runs while the stream has bytes left, which the ops and the literals give back */
    while (pos < dn) {
        if (f1 == 1) { if (oi >= opsn || w >= n) return -1; f1 = ops[oi] | 0x100u; out[w++] = ops[oi++]; }
        if (f2 == 1) { if (oi >= opsn || w >= n) return -1; f2 = ops[oi] | 0x100u; out[w++] = ops[oi++]; }
        if (f1 & 1) {
            if (opsn - oi < 2 || n - w < 2) return -1;
            size_t len;
            if (f2 & 1) len = (size_t)(ops[oi + 1] | (ops[oi] & 0xF0u) << 4) + 3;
            else len = (size_t)(ops[oi] & 0x1Fu) + 3;
            out[w++] = ops[oi++];
            out[w++] = ops[oi++];
            if (len > dn - pos) return -1;
            pos += len;
            f2 >>= 1;
        } else {
            if (w >= n) return -1;
            out[w++] = dec[pos++];
        }
        f1 >>= 1;
    }
    if (n - w != opsn - oi) return -1;
    memcpy(out + w, ops + oi, opsn - oi);
    return 0;
}
