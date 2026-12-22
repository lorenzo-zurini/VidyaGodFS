/* zsdec.c - a zstd decoder of our own (zsdec.h), from RFC 8878. */
#include "zsdec.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le24(const unsigned char *p) { return le16(p) | (uint32_t)p[2] << 16; }
static uint32_t le32(const unsigned char *p) { return le24(p) | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static unsigned hibit(uint32_t v) { unsigned n = 0; while (v >>= 1) n++; return n; }

/* ---- XXH64 ------------------------------------------------------------------------------------------------------- */

#define P1 0x9E3779B185EBCA87ull
#define P2 0xC2B2AE3D27D4EB4Full
#define P3 0x165667B19E3779F9ull
#define P4 0x85EBCA77C2B2AE63ull
#define P5 0x27D4EB2F165667C5ull
static uint64_t rotl(uint64_t x, int r) { return (x << r) | (x >> (64 - r)); }
static uint64_t xround(uint64_t acc, uint64_t in) { acc += in * P2; acc = rotl(acc, 31); return acc * P1; }
static uint64_t xmerge(uint64_t acc, uint64_t v) { acc ^= xround(0, v); return acc * P1 + P4; }

void zsd_xxh64_init(zsd_xxh64 *h, uint64_t seed)
{
    memset(h, 0, sizeof *h);
    h->seed = seed;
    h->v[0] = seed + P1 + P2; h->v[1] = seed + P2; h->v[2] = seed; h->v[3] = seed - P1;
}

void zsd_xxh64_update(zsd_xxh64 *h, const void *src, size_t n)
{
    const unsigned char *p = src;
    h->total += n;
    if (h->nbuf + n < 32) { memcpy(h->buf + h->nbuf, p, n); h->nbuf += (unsigned)n; return; }
    if (h->nbuf) {
        size_t k = 32 - h->nbuf;
        memcpy(h->buf + h->nbuf, p, k);
        for (int i = 0; i < 4; ++i) h->v[i] = xround(h->v[i], le64(h->buf + 8 * i));
        p += k; n -= k; h->nbuf = 0;
    }
    while (n >= 32) {
        for (int i = 0; i < 4; ++i) h->v[i] = xround(h->v[i], le64(p + 8 * i));
        p += 32; n -= 32;
    }
    memcpy(h->buf, p, n);
    h->nbuf = (unsigned)n;
}

uint64_t zsd_xxh64_digest(const zsd_xxh64 *h)
{
    uint64_t acc;
    if (h->total >= 32) {
        acc = rotl(h->v[0], 1) + rotl(h->v[1], 7) + rotl(h->v[2], 12) + rotl(h->v[3], 18);
        for (int i = 0; i < 4; ++i) acc = xmerge(acc, h->v[i]);
    } else acc = h->seed + P5;
    acc += h->total;
    const unsigned char *p = h->buf;
    unsigned n = h->nbuf;
    while (n >= 8) { acc ^= xround(0, le64(p)); acc = rotl(acc, 27) * P1 + P4; p += 8; n -= 8; }
    if (n >= 4) { acc ^= (uint64_t)le32(p) * P1; acc = rotl(acc, 23) * P2 + P3; p += 4; n -= 4; }
    while (n) { acc ^= (uint64_t)*p * P5; acc = rotl(acc, 11) * P1; p++; n--; }
    acc ^= acc >> 33; acc *= P2; acc ^= acc >> 29; acc *= P3; acc ^= acc >> 32;
    return acc;
}

uint64_t zsd_xxh64_of(const void *p, size_t n, uint64_t seed)
{
    zsd_xxh64 h;
    zsd_xxh64_init(&h, seed);
    zsd_xxh64_update(&h, p, n);
    return zsd_xxh64_digest(&h);
}

/* ---- bit readers ------------------------------------------------------------------------------------------------- */

/* forward, least significant bit first (FSE table descriptions) */
typedef struct fbits { const unsigned char *p; size_t n; uint64_t pos; } fbits;
static uint32_t fb_peek(const fbits *b, unsigned k)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < k; ++i) {
        uint64_t q = b->pos + i;
        unsigned bit = q / 8 < b->n ? (b->p[q / 8] >> (q % 8)) & 1 : 0;
        v |= (uint32_t)bit << i;
    }
    return v;
}

/* backward (Huffman and FSE streams): read from the end, the last byte's highest 1 bit the padding's end */
typedef struct rbits { const unsigned char *p; int64_t left; } rbits;   /* left: bits not yet read */
static int rb_init(rbits *b, const unsigned char *p, size_t n)
{
    if (n == 0 || p[n - 1] == 0) return -1;
    b->p = p;
    b->left = (int64_t)n * 8 - 8 + hibit(p[n - 1]);
    return 0;
}
/* k bits (k <= 32), highest first; past the start they read as zeros and left goes negative */
static inline uint32_t rb_read(rbits *b, unsigned k)
{
    uint32_t v = 0;
    while (k) {
        int64_t at = b->left - 1;
        unsigned bit = at >= 0 ? (b->p[at >> 3] >> (at & 7)) & 1 : 0;
        v = v << 1 | bit;
        b->left--;
        k--;
    }
    return v;
}
static inline uint32_t rb_peek(const rbits *b, unsigned k) { rbits c = *b; return rb_read(&c, k); }

/* ---- FSE ----------------------------------------------------------------------------------------------------------- */

size_t zsd_read_ncount(const unsigned char *src, size_t n, short *norm, unsigned *max_sym, unsigned *log, unsigned max_log, unsigned max_sym_in)
{
    if (n < 1) return 0;
    fbits b = { src, n, 0 };
    unsigned al = fb_peek(&b, 4) + 5;
    b.pos = 4;
    if (al > max_log) return 0;
    int32_t remaining = (1 << al) + 1, threshold = 1 << al;
    unsigned nbits = al + 1, sym = 0;
    int prev0 = 0;
    for (unsigned i = 0; i <= max_sym_in; ++i) norm[i] = 0;
    while (remaining > 1) {
        if (sym > max_sym_in) return 0;
        if (prev0) {
            for (;;) {
                unsigned r = fb_peek(&b, 2);
                b.pos += 2;
                sym += r;
                if (sym > max_sym_in + 1) return 0;
                if (r != 3) break;
            }
            if (sym > max_sym_in) return 0;
        }
        int32_t max = (2 * threshold - 1) - remaining;
        int32_t v = (int32_t)fb_peek(&b, nbits - 1);
        if (v < max) b.pos += nbits - 1;
        else {
            v = (int32_t)fb_peek(&b, nbits);
            if (v >= threshold) v -= max;
            b.pos += nbits;
        }
        int32_t count = v - 1;
        remaining -= count < 0 ? -count : count;
        norm[sym++] = (short)count;
        prev0 = count == 0;
        if (remaining < 1) return 0;
        while (remaining < threshold) { nbits--; threshold >>= 1; }
        if (b.pos > (uint64_t)n * 8) return 0;
    }
    if (remaining != 1 || sym == 0) return 0;
    *max_sym = sym - 1;
    *log = al;
    return (size_t)((b.pos + 7) / 8);
}

int zsd_fse_build(zsd_fse *t, const short *norm, unsigned max_sym, unsigned log)
{
    if (log > 9) return -1;   /* (before the shift: a damaged table's log can be anything) */
    unsigned size = 1u << log, mask = size - 1, high = size - 1;
    uint16_t next[256];
    int32_t sum = 0;
    t->ok = 0;
    for (unsigned s = 0; s <= max_sym; ++s) {
        if (norm[s] == -1) { if (sum >= (int32_t)size) return -1; t->sym[high--] = (uint16_t)s; next[s] = 1; sum += 1; }
        else { next[s] = (uint16_t)(norm[s] > 0 ? norm[s] : 0); if (norm[s] < -1) return -1; sum += norm[s]; }
    }
    if (sum != (int32_t)size) return -1;
    unsigned step = (size >> 1) + (size >> 3) + 3, pos = 0;
    for (unsigned s = 0; s <= max_sym; ++s)
        for (int i = 0; i < norm[s]; ++i) {
            t->sym[pos] = (uint16_t)s;
            do pos = (pos + step) & mask; while (pos > high);
        }
    if (pos != 0) return -1;
    for (unsigned u = 0; u < size; ++u) {
        unsigned s = t->sym[u], x = next[s]++;
        unsigned nb = log - hibit(x);
        t->nb[u] = (uint8_t)nb;
        t->base[u] = (uint16_t)((x << nb) - size);
    }
    t->log = log;
    t->ok = 1;
    return 0;
}

/* an FSE table of one symbol (RLE) */
static void fse_rle(zsd_fse *t, unsigned sym) { t->sym[0] = (uint16_t)sym; t->nb[0] = 0; t->base[0] = 0; t->log = 0; t->ok = 1; }

/* ---- Huffman ------------------------------------------------------------------------------------------------------- */

/* a table from weights w[0, nw) (the last weight implied) */
static int huf_from_weights(zsd_huf *h, const uint8_t *w, unsigned nw)
{
    uint32_t total = 0;
    h->ok = 0;
    if (nw == 0 || nw > 255) return -1;
    for (unsigned i = 0; i < nw; ++i) { if (w[i] > 11) return -1; if (w[i]) total += 1u << (w[i] - 1); }
    if (total == 0) return -1;
    unsigned maxbits = hibit(total) + 1;
    if (maxbits > 11) return -1;
    uint32_t rest = (1u << maxbits) - total;
    if (rest & (rest - 1)) return -1;
    memset(h->w, 0, sizeof h->w);
    memcpy(h->w, w, nw);
    h->w[nw] = (uint8_t)(hibit(rest) + 1);
    h->nsym = nw + 1;
    h->maxbits = maxbits;
    unsigned at = 0;
    for (unsigned wt = 1; wt <= maxbits; ++wt)
        for (unsigned s = 0; s < h->nsym; ++s)
            if (h->w[s] == wt) {
                unsigned k = 1u << (wt - 1);
                if (at + k > (1u << maxbits)) return -1;
                memset(h->sym + at, (int)s, k);
                memset(h->nb + at, (int)(maxbits + 1 - wt), k);
                at += k;
            }
    if (at != (1u << maxbits)) return -1;
    h->ok = 1;
    return 0;
}

size_t zsd_read_huf(zsd_huf *h, const unsigned char *src, size_t n)
{
    uint8_t w[256];
    unsigned nw = 0;
    if (n < 1) return 0;
    unsigned hb = src[0];
    size_t used;
    if (hb >= 128) {
        nw = hb - 127;
        used = 1 + (nw + 1) / 2;
        if (used > n) return 0;
        for (unsigned i = 0; i < nw; ++i) w[i] = (uint8_t)(i & 1 ? src[1 + i / 2] & 15 : src[1 + i / 2] >> 4);
    } else {
        used = 1 + (size_t)hb;
        if (hb == 0 || used > n) return 0;
        short norm[16];
        unsigned max, log;
        size_t k = zsd_read_ncount(src + 1, hb, norm, &max, &log, 6, 15);
        if (!k || k >= hb) return 0;
        zsd_fse t;
        if (zsd_fse_build(&t, norm, max, log)) return 0;
        rbits b;
        if (rb_init(&b, src + 1 + k, hb - k)) return 0;
        uint32_t s1 = rb_read(&b, log), s2 = rb_read(&b, log);
        if (b.left < 0) return 0;
        for (;;) {
            if (nw >= 255) return 0;
            w[nw++] = (uint8_t)t.sym[s1];
            s1 = t.base[s1] + rb_read(&b, t.nb[s1]);
            if (b.left < 0) { if (nw >= 255) return 0; w[nw++] = (uint8_t)t.sym[s2]; break; }
            if (nw >= 255) return 0;
            w[nw++] = (uint8_t)t.sym[s2];
            s2 = t.base[s2] + rb_read(&b, t.nb[s2]);
            if (b.left < 0) { if (nw >= 255) return 0; w[nw++] = (uint8_t)t.sym[s1]; break; }
        }
    }
    return huf_from_weights(h, w, nw) ? 0 : used;
}

/* a stream of n symbols at src[0, sn) into out */
static int huf_stream(const zsd_huf *h, const unsigned char *src, size_t sn, unsigned char *out, size_t n)
{
    rbits b;
    if (rb_init(&b, src, sn)) return -1;
    for (size_t i = 0; i < n; ++i) {
        uint32_t v = rb_peek(&b, h->maxbits);
        out[i] = h->sym[v];
        b.left -= h->nb[v];
        if (b.left < 0) return -1;
    }
    return b.left == 0 ? 0 : -1;
}

/* ---- the codes of the sequences (RFC 8878 3.1.1.3.2.1.1) --------------------------------------------------------- */

static const uint32_t LL_BASE[36] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
                                      128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536 };
static const uint8_t LL_BITS[36] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12,
                                     13, 14, 15, 16 };
static const uint32_t ML_BASE[53] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
                                      29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
                                      4099, 8195, 16387, 32771, 65539 };
static const uint8_t ML_BITS[53] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                     1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
static const short LL_DEF[36] = { 4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
                                  -1, -1, -1, -1 };
static const short ML_DEF[53] = { 1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                                  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1 };
static const short OF_DEF[29] = { 1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1 };

/* ---- a dictionary -------------------------------------------------------------------------------------------------- */

static void ent_init(zsd_ent *e)
{
    memset(e, 0, sizeof *e);
    e->rep[0] = 1; e->rep[1] = 4; e->rep[2] = 8;
}

int zsd_dict_load(zsd_dict *d, const unsigned char *p, size_t n)
{
    memset(d, 0, sizeof *d);
    ent_init(&d->ent);
    if (n < 8 || le32(p) != 0xEC30A437u) { d->content = p; d->ncontent = n; return 0; }
    d->id = le32(p + 4);
    size_t at = 8, k;
    if (!(k = zsd_read_huf(&d->ent.huf, p + at, n - at))) return -1;
    at += k;
    /* its tables in the order OF, ML, LL */
    static const int K[3] = { 1, 2, 0 };
    static const unsigned MAXLOG[3] = { 9, 8, 9 }, MAXSYM[3] = { 35, 31, 52 };
    zsd_fse *T[3] = { &d->ent.ll, &d->ent.of, &d->ent.ml };
    for (int q = 0; q < 3; ++q) {
        int j = K[q];
        if (!(k = zsd_read_ncount(p + at, n - at, d->norm[j], &d->nmax[j], &d->nlog[j], MAXLOG[j], MAXSYM[j])) ||
            zsd_fse_build(T[j], d->norm[j], d->nmax[j], d->nlog[j])) return -1;
        at += k;
    }
    if (n - at < 12) return -1;
    for (int i = 0; i < 3; ++i) d->ent.rep[i] = le32(p + at + 4 * i);
    at += 12;
    for (int i = 0; i < 3; ++i) if (d->ent.rep[i] == 0) return -1;
    d->content = p + at;
    d->ncontent = n - at;
    d->tables_n = at;
    d->has_tables = 1;
    return 0;
}

/* ---- a compressed block's parts --------------------------------------------------------------------------------- */

int zsd_block_parts(zsd_ent *e, const unsigned char *b, size_t n, zsd_parts *p, unsigned char *lits, zsd_seq *seq, size_t cap,
                    char *err, size_t errlen)
{
    memset(p, 0, sizeof *p);
    if (n < 2) { seterr(err, errlen, "a compressed block too short"); return -1; }
    /* the literals section */
    unsigned type = b[0] & 3, sf = (b[0] >> 2) & 3;
    size_t regen = 0, comp = 0, hs;
    p->lit_type = type;
    if (type <= 1) {
        hs = (sf & 1) == 0 ? 1 : sf == 1 ? 2 : 3;
        if (n < hs) goto bad;
        regen = hs == 1 ? (size_t)b[0] >> 3 : hs == 2 ? (b[0] >> 4) + ((size_t)b[1] << 4) : (b[0] >> 4) + ((size_t)b[1] << 4) + ((size_t)b[2] << 12);
        comp = type == 0 ? regen : 1;
        p->lit_streams = 1;
    } else {
        hs = sf <= 1 ? 3 : sf == 2 ? 4 : 5;
        if (n < hs) goto bad;
        if (hs == 3) { uint32_t h = le24(b); regen = (h >> 4) & 0x3FF; comp = (h >> 14) & 0x3FF; }
        else if (hs == 4) { uint32_t h = le32(b); regen = (h >> 4) & 0x3FFF; comp = h >> 18; }
        else { uint32_t h = le32(b); regen = (h >> 4) & 0x3FFFF; comp = (h >> 22) + ((size_t)b[4] << 10); }
        p->lit_streams = sf == 0 ? 1 : 4;
    }
    p->lit_hsize = (unsigned)hs;
    if (regen > ZSD_BLOCK_MAX || comp > n - hs) goto bad;
    p->lit_n = regen;
    p->lit_section = hs + comp;
    const unsigned char *L = b + hs;
    if (type == 0) memcpy(lits, L, regen);
    else if (type == 1) { if (comp != 1) goto bad; memset(lits, L[0], regen); }
    else {
        size_t at = 0;
        if (type == 2) {
            size_t k = zsd_read_huf(&e->huf, L, comp);
            if (!k) { seterr(err, errlen, "a Huffman tree that does not read"); return -1; }
            p->desc_at = hs;
            p->desc_n = k;
            at = k;
        } else if (!e->huf.ok) { seterr(err, errlen, "literals repeat a tree there is none of"); return -1; }
        size_t sn = comp - at;
        const unsigned char *S = L + at;
        if (p->lit_streams == 1) { if (huf_stream(&e->huf, S, sn, lits, regen)) goto huf; }
        else {
            if (sn < 6 || regen < 4) goto huf;
            size_t s1 = le16(S), s2 = le16(S + 2), s3 = le16(S + 4), seg = (regen + 3) / 4;
            if (6 + s1 + s2 + s3 > sn || regen < 3 * seg) goto huf;
            size_t s4 = sn - 6 - s1 - s2 - s3;
            const unsigned char *q = S + 6;
            if (huf_stream(&e->huf, q, s1, lits, seg) || huf_stream(&e->huf, q + s1, s2, lits + seg, seg) ||
                huf_stream(&e->huf, q + s1 + s2, s3, lits + 2 * seg, seg) || huf_stream(&e->huf, q + s1 + s2 + s3, s4, lits + 3 * seg, regen - 3 * seg)) goto huf;
        }
    }
    /* the sequences section */
    {
        const unsigned char *q = b + p->lit_section;
        size_t m = n - p->lit_section;
        if (m < 1) goto bad;
        size_t ns, at;
        if (q[0] < 128) { ns = q[0]; at = 1; }
        else if (q[0] < 255) { if (m < 2) goto bad; ns = ((size_t)(q[0] - 128) << 8) + q[1]; at = 2; }
        else { if (m < 3) goto bad; ns = le16(q + 1) + 0x7F00; at = 3; }
        p->nseq = ns;
        p->nseq_bytes = (unsigned)at;
        if (ns == 0) { p->seq_at = p->lit_section + at; if (at != m) goto bad; return 0; }
        if (ns > cap) goto bad;
        if (m < at + 1) goto bad;
        unsigned modes = q[at++];
        if (modes & 3) { seterr(err, errlen, "a sequences section's reserved bits set"); return -1; }
        p->modes[0] = modes >> 6; p->modes[1] = (modes >> 4) & 3; p->modes[2] = (modes >> 2) & 3;
        zsd_fse *T[3] = { &e->ll, &e->of, &e->ml };
        static const unsigned MAXLOG[3] = { 9, 8, 9 }, MAXSYM[3] = { 35, 31, 52 }, DLOG[3] = { 6, 5, 6 }, DMAX[3] = { 35, 28, 52 };
        const short *DEF[3] = { LL_DEF, OF_DEF, ML_DEF };
        for (int k = 0; k < 3; ++k) {
            p->tab_at[k] = p->lit_section + at;
            switch (p->modes[k]) {
            case 0: zsd_fse_build(T[k], DEF[k], DMAX[k], DLOG[k]); break;
            case 1:
                if (at >= m || q[at] > MAXSYM[k]) goto bad;
                fse_rle(T[k], q[at]);
                p->tab_n[k] = 1;
                at++;
                break;
            case 2: {
                short norm[64];
                unsigned max, log;
                size_t r = zsd_read_ncount(q + at, m - at, norm, &max, &log, MAXLOG[k], MAXSYM[k]);
                if (!r || zsd_fse_build(T[k], norm, max, log)) { seterr(err, errlen, "a sequences table that does not read"); return -1; }
                p->tab_n[k] = r;
                at += r;
                break; }
            default:
                if (!T[k]->ok) { seterr(err, errlen, "a sequences table repeated that there is none of"); return -1; }
            }
        }
        p->seq_at = p->lit_section + at;
        rbits r;
        if (at >= m || rb_init(&r, q + at, m - at)) goto bad;
        uint32_t sl = rb_read(&r, e->ll.log), so = rb_read(&r, e->of.log), sm = rb_read(&r, e->ml.log);
        p->state0[0] = sl; p->state0[1] = so; p->state0[2] = sm;
        for (size_t i = 0; i < ns; ++i) {
            unsigned lc = e->ll.sym[sl], oc = e->of.sym[so], mc = e->ml.sym[sm];
            if (lc > 35 || mc > 52 || oc > 31) goto bad;
            uint32_t ov = (1u << oc) + rb_read(&r, oc);
            uint32_t ml = ML_BASE[mc] + rb_read(&r, ML_BITS[mc]);
            uint32_t ll = LL_BASE[lc] + rb_read(&r, LL_BITS[lc]);
            seq[i].ll = ll; seq[i].ml = ml; seq[i].ov = ov;
            if (i + 1 < ns) {
                sl = e->ll.base[sl] + rb_read(&r, e->ll.nb[sl]);
                sm = e->ml.base[sm] + rb_read(&r, e->ml.nb[sm]);
                so = e->of.base[so] + rb_read(&r, e->of.nb[so]);
            }
            if (r.left < 0) goto bad;
        }
        if (r.left != 0) { seterr(err, errlen, "a sequences bitstream with bits left"); return -1; }
        p->statez[0] = sl; p->statez[1] = so; p->statez[2] = sm;
    }
    return 0;
huf:
    seterr(err, errlen, "a Huffman stream that does not read");
    return -1;
bad:
    seterr(err, errlen, "a compressed block that does not read");
    return -1;
}

/* ---- frames -------------------------------------------------------------------------------------------------------- */

int zsd_head_read(const unsigned char *f, size_t n, zsd_head *h)
{
    memset(h, 0, sizeof *h);
    if (n < 5 || le32(f) != 0xFD2FB528u) return -1;
    unsigned fhd = f[4], fcs_flag = fhd >> 6, ss = (fhd >> 5) & 1, did_flag = fhd & 3;
    if (fhd & 8) return -1;
    unsigned did_n = did_flag == 3 ? 4 : did_flag, fcs_n = fcs_flag ? 1u << fcs_flag : ss;
    size_t hn = 5 + !ss + did_n + fcs_n, p = 5;
    if (n < hn) return -1;
    if (!ss) {
        unsigned wd = f[p++], e = (wd >> 3) + 10;
        uint64_t base = 1ull << e;
        h->window = base + (base / 8) * (wd & 7);
    }
    for (unsigned i = 0; i < did_n; ++i) h->dict_id |= (uint32_t)f[p + i] << (8 * i);
    p += did_n;
    for (unsigned i = 0; i < fcs_n; ++i) h->size |= (uint64_t)f[p + i] << (8 * i);
    if (fcs_n == 2) h->size += 256;
    if (ss) h->window = h->size;
    h->hn = hn; h->fhd = fhd; h->single = (int)ss; h->checksum = (fhd >> 2) & 1; h->has_size = fcs_n > 0;
    return 0;
}

/* the history: the content's last bytes (a window and two blocks), then what the dictionary gives before them */
typedef struct hist { unsigned char *p; size_t cap, n; uint64_t total; const unsigned char *dict; size_t ndict; uint64_t window; } hist;

static int hist_byte_from(const hist *H, uint64_t back, unsigned char *out)
{
    /* the byte `back` bytes before the end of what has been made (1: the last) */
    if (back <= H->n) { *out = H->p[H->n - back]; return 0; }
    if (back > H->total) {
        uint64_t into = back - H->total;
        if (into > H->ndict) return -1;
        *out = H->dict[H->ndict - into];
        return 0;
    }
    return -1;
}

int zsd_frame(zsd_read_fn rd, void *rctx, uint64_t at, uint64_t avail, const zsd_dict *dict, zsd_sink_fn sink, void *sctx,
              uint64_t *used, uint64_t *produced, char *err, size_t errlen)
{
    unsigned char hb[18];
    size_t hk = avail < 18 ? (size_t)avail : 18;
    zsd_head h;
    if (hk < 6 || rd(rctx, at, hb, hk) || zsd_head_read(hb, hk, &h)) { seterr(err, errlen, "not a zstd frame"); return -1; }
    if (h.dict_id && (!dict || dict->id != h.dict_id)) { seterr(err, errlen, "the frame needs dictionary %u", h.dict_id); return -1; }
    if (h.window > ZSD_WINDOW_MAX) { seterr(err, errlen, "a window over %u bytes", ZSD_WINDOW_MAX); return -1; }
    uint64_t bmax = h.window < ZSD_BLOCK_MAX ? h.window : ZSD_BLOCK_MAX;
    zsd_ent *e = malloc(sizeof *e);
    hist H;
    memset(&H, 0, sizeof H);
    H.window = h.window;
    H.cap = (size_t)h.window + 3 * ZSD_BLOCK_MAX;
    if (h.has_size && h.size + ZSD_BLOCK_MAX < H.cap) H.cap = (size_t)h.size + ZSD_BLOCK_MAX;
    H.p = malloc(H.cap);
    unsigned char *blk = malloc(ZSD_BLOCK_MAX + 8), *lits = malloc(ZSD_BLOCK_MAX + 8);
    zsd_seq *seq = malloc((ZSD_BLOCK_MAX / 3 + 2) * sizeof *seq);
    int rc = -1;
    zsd_xxh64 xh;
    zsd_xxh64_init(&xh, 0);
    if (!e || !H.p || !blk || !lits || !seq) { seterr(err, errlen, "out of memory"); goto done; }
    ent_init(e);
    if (dict) {
        if (dict->has_tables) *e = dict->ent;
        else memcpy(e->rep, dict->ent.rep, sizeof e->rep);
        H.dict = dict->content;
        H.ndict = dict->ncontent;
    }
    uint64_t pos = h.hn;
    for (;;) {
        unsigned char bh[3];
        if (avail - pos < 3 || rd(rctx, at + pos, bh, 3)) { seterr(err, errlen, "the frame ends early"); goto done; }
        uint32_t v = le24(bh);
        unsigned last = v & 1, type = (v >> 1) & 3;
        size_t bs = v >> 3;
        pos += 3;
        if (type == 3) { seterr(err, errlen, "a reserved block type"); goto done; }
        size_t cn = type == 1 ? 1 : bs;
        if (bs > bmax || avail - pos < cn) { seterr(err, errlen, "a block too large or past the frame"); goto done; }
        if (cn && rd(rctx, at + pos, blk, cn)) { seterr(err, errlen, "the frame does not read"); goto done; }
        pos += cn;
        /* room: slide the history back to its window */
        if (H.n + ZSD_BLOCK_MAX > H.cap) {
            size_t keep = (size_t)(H.window < H.n ? H.window : H.n);
            memmove(H.p, H.p + H.n - keep, keep);
            H.n = keep;
        }
        unsigned char *o = H.p + H.n;
        size_t made = 0;
        if (type == 0) { memcpy(o, blk, bs); made = bs; }
        else if (type == 1) { memset(o, blk[0], bs); made = bs; }
        else {
            zsd_parts P;
            if (zsd_block_parts(e, blk, bs, &P, lits, seq, ZSD_BLOCK_MAX / 3 + 1, err, errlen)) goto done;
            size_t li = 0;
            for (size_t i = 0; i < P.nseq; ++i) {
                uint32_t ll = seq[i].ll, ml = seq[i].ml, ov = seq[i].ov, off;
                if (ll > P.lit_n - li || made + ll + ml > ZSD_BLOCK_MAX || made + ll + ml > bmax) { seterr(err, errlen, "sequences past the block"); goto done; }
                memcpy(o + made, lits + li, ll);
                li += ll;
                made += ll;
                if (ov > 3) { off = ov - 3; e->rep[2] = e->rep[1]; e->rep[1] = e->rep[0]; e->rep[0] = off; }
                else {
                    unsigned idx = ov - 1 + (ll == 0);
                    if (idx == 0) off = e->rep[0];
                    else {
                        off = idx == 3 ? e->rep[0] - 1 : e->rep[idx];
                        if (idx != 1) e->rep[2] = e->rep[1];
                        e->rep[1] = e->rep[0];
                        e->rep[0] = off;
                    }
                }
                uint64_t have = H.total + made;   /* bytes of this frame made before the match */
                if (off == 0 || off > have + H.ndict) { seterr(err, errlen, "an offset before the content's start"); goto done; }
                if (off <= H.n + made) {
                    unsigned char *s = o + made - off;
                    for (uint32_t k = 0; k < ml; ++k) o[made + k] = s[k];
                } else {
                    for (uint32_t k = 0; k < ml; ++k) {
                        hist Hb = H;
                        Hb.n = H.n + made + k;
                        Hb.total = H.total + made + k;
                        if (hist_byte_from(&Hb, off, &o[made + k])) { seterr(err, errlen, "an offset past the window"); goto done; }
                    }
                }
                made += ml;
            }
            size_t rest = P.lit_n - li;
            if (made + rest > bmax) { seterr(err, errlen, "a block past its size"); goto done; }
            memcpy(o + made, lits + li, rest);
            made += rest;
        }
        H.n += made;
        H.total += made;
        if (h.has_size && H.total > h.size) { seterr(err, errlen, "more content than the header says"); goto done; }
        if (h.checksum) zsd_xxh64_update(&xh, o, made);
        if (made && sink && sink(sctx, o, made)) { rc = 1; goto done; }
        if (last) break;
    }
    if (h.has_size && H.total != h.size) { seterr(err, errlen, "less content than the header says"); goto done; }
    if (h.checksum) {
        unsigned char ck[4];
        if (avail - pos < 4 || rd(rctx, at + pos, ck, 4)) { seterr(err, errlen, "the checksum is missing"); goto done; }
        if (le32(ck) != (uint32_t)zsd_xxh64_digest(&xh)) { seterr(err, errlen, "the checksum is not the content's"); goto done; }
        pos += 4;
    }
    *used = pos;
    *produced = H.total;
    rc = 0;
done:
    free(e);
    free(H.p);
    free(blk);
    free(lits);
    free(seq);
    return rc;
}

/* ---- for the writer ---------------------------------------------------------------------------------------------- */

void zsd_code_tables(const uint32_t **llb, const uint8_t **llbits, const uint32_t **mlb, const uint8_t **mlbits)
{
    *llb = LL_BASE; *llbits = LL_BITS; *mlb = ML_BASE; *mlbits = ML_BITS;
}

const short *zsd_default_norm(int k, unsigned *max, unsigned *log)
{
    if (k == 0) { *max = 35; *log = 6; return LL_DEF; }
    if (k == 1) { *max = 28; *log = 5; return OF_DEF; }
    *max = 52; *log = 6; return ML_DEF;
}

int zsd_huf_from_weights(zsd_huf *h, const uint8_t *w, unsigned nw) { return huf_from_weights(h, w, nw); }
