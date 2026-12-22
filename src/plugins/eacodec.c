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

/* ---- EA's own encoders (Most Wanted's speed.exe: the HUFF compressor at 0x64EFD0 / 0x64FA00, JDLZ's at 0x65AFF0) -------
 * Our own code, written from what those routines do; every choice below is theirs, quirks kept. */

/* the bits a run count of k costs, as EA's encoder reckons it before writing (20 for any count of 252 or more) */
static unsigned ea_nz(size_t k) { return k < 4 ? 0 : k < 12 ? 1 : k < 28 ? 2 : k < 60 ? 3 : k < 124 ? 4 : 5; }

/* EA's Huffman tree over the used bytes' counts (ascending byte order), each step merging the two least by its own scan
 * (from the array's end down, a tie keeping the lower slot), the merged node taking the second's slot and the last item
 * the first's; lengths are the depths. len 99: not used. */
static int ea_tree(const uint32_t *freq, unsigned *len)
{
    uint32_t W[258];
    unsigned id[258];
    unsigned A[512], B[512];
    unsigned m = 0;
    W[0] = 0;
    id[0] = 0;
    for (unsigned s = 0; s < 256; ++s) { len[s] = 99; if (freq[s]) { ++m; W[m] = freq[s]; id[m] = s; } }
    if (m == 0) return 0;
    if (m == 1) { len[id[1]] = 1; return 0; }
    unsigned node = 0x100, n = m;
    for (;;) {
        uint32_t s, t;
        unsigned si, ti;
        if (W[n] < W[n - 1]) { s = W[n]; si = n; t = W[n - 1]; ti = n - 1; }
        else { s = W[n - 1]; si = n - 1; t = W[n]; ti = n; }
        for (unsigned i = n - 1; i-- > 0;) {
            const uint32_t v = W[i];
            if (v > t) continue;
            if (i == 0) break;
            if (v > s) { t = v; ti = i; }
            else { t = s; ti = si; s = v; si = i; }
        }
        A[node - 0x100] = id[ti];
        W[ti] = s + t;
        id[ti] = node;
        B[node - 0x100] = id[si];
        W[si] = W[n];
        id[si] = id[n];
        --n;
        ++node;
        if (n < 2) break;
    }
    /* depths, by an explicit stack (the left children; the right spine walked) */
    unsigned st[512], sd[512], sp = 0;
    st[sp] = node - 1;
    sd[sp++] = 0;
    while (sp) {
        unsigned x = st[--sp], d = sd[sp];
        while (x >= 0x100) {
            ++d;
            if (sp >= 512) return -1;
            st[sp] = A[x - 0x100];
            sd[sp++] = d;
            x = B[x - 0x100];
        }
        len[x] = d;
    }
    return 0;
}

/* run scan as EA's encoder does it: from p (just past a byte equal to prev), at most 30000 more bytes, stopping after the
 * first that differs. *k: bytes read; *cur: the last byte read (the one after the run, or prev when it ran out) */
static size_t ea_run(const unsigned char *d, size_t n, size_t p, unsigned prev, size_t *k, unsigned *cur)
{
    const size_t lim = n - p > 30000 ? p + 30000 : n;
    *k = 0;
    while (p < lim) {
        const unsigned x = d[p++];
        ++*k;
        *cur = x;
        if (x != prev) break;
    }
    return p;
}

long eahuff_ea(const unsigned char *d, size_t n, unsigned char *out, size_t cap)
{
    if (n > 0xFFFFFFu * 64u) return -1;
    uint32_t freq[257], run[256], F0[256];
    unsigned L1[256], L[256];
    memset(freq, 0, sizeof freq);
    memset(run, 0, sizeof run);
    uint32_t delta0 = 0;
    unsigned prev = 0x100;
    size_t p = 0, stale = 0;
    /* pass 1: byte counts, runs counted apart */
    while (p < n) {
        unsigned c = d[p++];
        if (c == prev) {
            size_t k;
            p = ea_run(d, n, p, prev, &k, &c);
            if (k < 255) ++run[k]; else ++run[0];
        }
        ++freq[c];
        if (((c - prev) & 255u) == 0) ++delta0;
        prev = c;
    }
    if (!run[0]) run[0] = 1;
    freq[256] = delta0;   /* (its scan for unused bytes reads one past the counts: the next table's first entry) */
    /* the clue: the start of the longest stretch of unused byte values (a later one on a tie); none: the rarest byte */
    unsigned l1 = 0, l2 = 0, s1 = 0, ebx = 0;
    for (unsigned e = 0; e < 256; ++e) {
        const unsigned start = e;
        unsigned k = 0;
        if (freq[e] < freq[ebx]) ebx = e;
        if (!freq[e]) {
            while (e < 256) { const uint32_t nx = freq[e + 1]; ++k; ++e; if (nx) break; }
        }
        stale = k;
        if (k >= l2) {
            l2 = k;
            if (k >= l1) { l2 = l1; l1 = k; s1 = start; }
        }
    }
    if (l1 == 0) { l1 = 1; s1 = ebx; }
    const unsigned clue = s1;
    freq[clue] = run[0];
    if (ea_tree(freq, L1) != 0) return -1;
    /* pass 2: the tokens the first lengths choose, counted */
    for (unsigned s = 0; s < 256; ++s) F0[s] = freq[s];
    memset(freq, 0, sizeof freq);
    prev = 0x100;
    p = 0;
    while (p < n) {
        unsigned c = d[p++], cur = c;
        if (c == prev) {
            size_t k;
            p = ea_run(d, n, p, prev, &k, &cur);
            stale = k;
            const uint64_t csym = (uint64_t)L1[prev] * k;
            uint64_t ccl = 0x7d00;
            if (F0[clue]) ccl = k >= 0xfc ? 20 : L1[clue] + 2 * ea_nz(k) + 3;
            if (csym <= ccl && csym <= 0x7d00) freq[prev] += (uint32_t)k;
            else if (ccl < 0x7d00) ++freq[clue];
        }
        ++freq[cur];
        prev = cur;
    }
    ++freq[clue];   /* (the end) */
    if (ea_tree(freq, L) != 0) return -1;
    /* no code longer than 15: the two last deepest codes moved, one up, one beside the deepest shorter code */
    {
        unsigned ebp = (unsigned)(stale & 0xFFFFFFFFu), eb = 0;
        for (;;) {
            unsigned mx = 0;
            for (unsigned s = 0; s < 256; ++s) if (freq[s] && L[s] >= mx) { eb = ebp; ebp = s; mx = L[s]; }
            if (mx <= 15) break;
            int best = -1;
            for (unsigned s = 0; s < 256; ++s) if (freq[s] && L[s] < 15 && (best < 0 || L[s] > L[best])) best = (int)s;
            if (best < 0 || ebp > 255 || eb > 255) return -1;
            ++L[best];
            L[ebp] = L[best];
            --L[eb];
        }
    }
    /* canonical codes, length by length, ascending bytes */
    uint32_t code[256];
    unsigned order[256], no = 0, cnt[17] = { 0 }, maxl = 0;
    for (unsigned l = 1; l <= 16; ++l)
        for (unsigned s = 0; s < 256; ++s) if (L[s] == l) { order[no++] = s; ++cnt[l]; maxl = l; }
    {
        uint32_t c = 0;
        unsigned cl = 0;
        for (unsigned i = 0; i < no; ++i) { const unsigned s = order[i]; if (cl < L[s]) { c <<= (L[s] - cl); cl = L[s]; } code[s] = c++; }
    }
    if (L[clue] > 16) return -1;
    bwr w = { out, cap, 0, 0 };
    if (n > 0xFFFFFFu) { wbits(&w, 0xB0FB, 16); wbits(&w, (uint32_t)n, 32); }
    else { wbits(&w, 0x30FB, 16); wbits(&w, (uint32_t)n, 24); }
    wbits(&w, clue, 8);
    for (unsigned l = 1; l <= maxl; ++l) wnum(&w, cnt[l]);
    {
        unsigned char used[256] = { 0 };
        unsigned a = 255;
        for (unsigned i = 0; i < no; ++i) {
            uint32_t k = UINT32_MAX;
            do { a = (a + 1) & 255u; if (!used[a]) ++k; } while (a != order[i]);
            used[a] = 1;
            wnum(&w, k);
        }
    }
#define EA_SYM(b) do { if ((b) == clue) { wbits(&w, code[clue], L[clue]); wbits(&w, 1, 1); wbits(&w, 0, 2); wbits(&w, (b), 9); } \
                       else { if (L[b] > 16) return -1; wbits(&w, code[b], L[b]); } } while (0)
    prev = 0x100;
    p = 0;
    while (p < n) {
        unsigned c = d[p++], cur = c;
        if (c == prev) {
            size_t k;
            p = ea_run(d, n, p, prev, &k, &cur);
            const uint64_t csym = (uint64_t)L[prev] * k;
            uint64_t ccl = 0x7d00;
            if (freq[clue]) ccl = k >= 0xfc ? 20 : L[clue] + 2 * ea_nz(k) + 3;
            if (csym <= ccl && csym <= 0x7d00) { for (size_t i = 0; i < k; ++i) EA_SYM(prev); }
            else if (ccl < 0x7d00) { wbits(&w, code[clue], L[clue]); wnum(&w, (uint32_t)k); }
        }
        EA_SYM(cur);
        prev = cur;
        if (w.over) return -1;
    }
#undef EA_SYM
    wbits(&w, code[clue], L[clue]);
    wbits(&w, 1, 1);
    wbits(&w, 0, 2);
    wbits(&w, 2, 2);
    while (w.pos & 7) wbit(&w, 0);
    return w.over ? -1 : (long)(w.pos >> 3);
}

#define JD_W 0x810u
#define JD_H 0x2000u
static unsigned jd_hash(const unsigned char *b, size_t p)
{
    const uint32_t x = ((uint32_t)b[p + 2] << 4 ^ b[p + 1]) << 4 ^ b[p];
    return (unsigned)(x * 0xFFFFFE5Fu) & (JD_H - 1);
}

long eajdlz_ea(const unsigned char *dec, size_t dn, unsigned extra, unsigned char *out, size_t cap)
{
    if (cap < 18 || dn > 0x7FFFFFFFu) return -1;
    unsigned char *b = malloc(dn + 4);
    int32_t *npos = malloc(JD_W * sizeof *npos), *nptr = malloc(JD_W * sizeof *nptr), *nprev = malloc(JD_W * sizeof *nprev),
            *nnext = malloc(JD_W * sizeof *nnext), *heads = malloc(JD_H * sizeof *heads);
    long rc = -1;
    if (!b || !npos || !nptr || !nprev || !nnext || !heads) goto done;
    memcpy(b, dec, dn);
    b[dn] = (unsigned char)extra;   /* (the byte after the source: its last literal reads it) */
    b[dn + 1] = b[dn + 2] = b[dn + 3] = 0;
    for (unsigned i = 0; i < JD_W; ++i) { npos[i] = 0; nptr[i] = -1; nprev[i] = nnext[i] = -1; }
    for (unsigned i = 0; i < JD_H; ++i) heads[i] = -1;
    memcpy(out, "JDLZ\x02\x10\0\0", 8);
    out[8] = (unsigned char)dn; out[9] = (unsigned char)(dn >> 8); out[10] = (unsigned char)(dn >> 16); out[11] = (unsigned char)(dn >> 24);
    size_t w = 18, f1at = 16, f2at = 17;
    out[16] = out[17] = 0;
    unsigned f1 = 0xff00, f2 = 0xff00;
    size_t p = 0;
    long rem = (long)dn;
#define JD_INS(q) do { const unsigned sl = (unsigned)((q) % JD_W); \
        if (nptr[sl] >= 0) { if (nnext[sl] >= 0) nprev[nnext[sl]] = nprev[sl]; if (nprev[sl] >= 0) nnext[nprev[sl]] = nnext[sl]; \
                             const unsigned hh0 = jd_hash(b, (size_t)nptr[sl]); if (heads[hh0] == (int32_t)sl) heads[hh0] = nnext[sl]; } \
        nptr[sl] = (int32_t)(q); npos[sl] = (int32_t)(q); nprev[sl] = -1; \
        const unsigned hh1 = jd_hash(b, (q)); nnext[sl] = heads[hh1]; heads[hh1] = (int32_t)sl; \
        if (nnext[sl] >= 0) nprev[nnext[sl]] = (int32_t)sl; } while (0)
    for (;;) {
        const long mx = rem < 0x1002 ? rem : 0x1002;
        int32_t s = heads[jd_hash(b, p)], bn = -1;
        long best = 2;
        while (s >= 0 && best < 0x1002) {
            const size_t q = (size_t)nptr[s];
            /* (a candidate whose byte at the best length differs is not longer than the best: EA's walk takes only a
             * longer one, so it is passed over without measuring) */
            if (best >= mx || b[q + (size_t)best] != b[p + (size_t)best]) { s = nnext[s]; continue; }
            long l = 0;
            while (l < mx && b[q + (size_t)l] == b[p + (size_t)l]) ++l;
            if (l > best && (l <= 0x22 || (long)p - npos[s] < 0x10 || best <= 0x22)) { best = l; bn = s; }
            s = nnext[s];
        }
        if (w + (best > 2 ? 2u : 1u) > cap) goto done;
        if (best > 2) {
            const long dd = (long)p - npos[bn] - 1;
            f1 >>= 1;
            if (dd >= 16) {
                if (best > 0x22) best = 0x22;
                f2 = (f2 >> 1) & 0x7f7f;
                out[w++] = (unsigned char)((((dd - 16) >> 3) & 0xe0) | (best - 3));
                out[w++] = (unsigned char)((dd - 16) & 0xff);
            } else {
                f2 >>= 1;
                out[w++] = (unsigned char)((((best - 3) >> 4) & 0xf0) | dd);
                out[w++] = (unsigned char)((best - 3) & 0xff);
            }
            rem -= best;
            for (long k = 0; k < best; ++k) { JD_INS(p); ++p; }
        } else {
            JD_INS(p);
            out[w++] = b[p];
            f1 = (f1 >> 1) & 0x7f7f;
            ++p;
            --rem;
        }
        if (f1 < 0x100) { if (w + 1 > cap) goto done; out[f1at] = (unsigned char)f1; f1at = w; out[w++] = 0; f1 = 0xff00; }
        if (f2 < 0x100) { if (w + 1 > cap) goto done; out[f2at] = (unsigned char)f2; f2at = w; out[w++] = 0; f2 = 0xff00; }
        if (rem < 0) break;
    }
#undef JD_INS
    while (f1 & 0xff00) f1 >>= 1;
    out[f1at] = (unsigned char)f1;
    while (f2 & 0xff00) f2 >>= 1;
    out[f2at] = (unsigned char)f2;
    out[12] = (unsigned char)w; out[13] = (unsigned char)(w >> 8); out[14] = (unsigned char)(w >> 16); out[15] = (unsigned char)(w >> 24);
    rc = (long)w;
done:
    free(b); free(npos); free(nptr); free(nprev); free(nnext); free(heads);
    return rc;
}
