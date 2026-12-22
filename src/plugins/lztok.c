/* lztok.c - LZ streams as their ops (lztok.h): LZ4 blocks, LZO1X and LZO1Y streams and QuickLZ level 3 chunks. */
#include "lztok.h"
#include "segrec.h"

#include <string.h>

/* ---- LZ4 blocks ------------------------------------------------------------------------------------------------------ */

/* a length's extension bytes from p[*i, n): added to base while each is 255. -1 when they run out. */
static int ext255(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t x = *v;
    for (;;) {
        if (*i >= n) return -1;
        unsigned c = p[(*i)++];
        x += c;
        if (x > (1u << 30)) return -1;
        if (c != 255) break;
    }
    *v = x;
    return 0;
}

int lzt_lz4_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t at, uint64_t cap, unsigned char *ops,
                  size_t *ops_n, uint64_t *made, size_t *used, char *err, size_t errlen)
{
    size_t i = 0, on = *ops_n;
    uint64_t o = at;
    for (;;) {
        if (i >= n) { sr_seterr(err, errlen, "an LZ4 block ends without its last literals"); return -1; }
        size_t s = i;
        unsigned t = src[i++];
        uint64_t ll = t >> 4;
        if (ll == 15 && ext255(src, n, &i, &ll)) { sr_seterr(err, errlen, "an LZ4 block's literal length runs past its end"); return -1; }
        memcpy(ops + on, src + s, i - s);
        on += i - s;
        if (ll > n - i || ll > cap - o) { sr_seterr(err, errlen, "an LZ4 block's literals run past its end"); return -1; }
        memcpy(out + o, src + i, (size_t)ll);
        i += (size_t)ll;
        o += ll;
        if (i == n) break;
        if (n - i < 2) { sr_seterr(err, errlen, "an LZ4 block's offset runs past its end"); return -1; }
        s = i;
        uint64_t off = (uint64_t)src[i] | (uint64_t)src[i + 1] << 8, ml = t & 15;
        i += 2;
        if (ml == 15 && ext255(src, n, &i, &ml)) { sr_seterr(err, errlen, "an LZ4 block's match length runs past its end"); return -1; }
        ml += 4;
        memcpy(ops + on, src + s, i - s);
        on += i - s;
        if (off == 0 || off > o) { sr_seterr(err, errlen, "an LZ4 match reaches before its stream's first byte"); return -1; }
        if (ml > cap - o) { sr_seterr(err, errlen, "an LZ4 block decodes to more than it may"); return -1; }
        for (uint64_t k = 0; k < ml; ++k) out[o + k] = out[o - off + k];
        o += ml;
    }
    *ops_n = on;
    *made = o - at;
    *used = i;
    return 0;
}

int lzt_lz4_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs)
{
    size_t i = 0, w = 0;
    uint64_t o = 0;
    for (;;) {
        if (i >= ops_n) return -1;
        size_t s = i;
        unsigned t = ops[i++];
        uint64_t ll = t >> 4;
        if (ll == 15 && ext255(ops, ops_n, &i, &ll)) return -1;
        if (i - s > cs - w) return -1;
        memcpy(dst + w, ops + s, i - s);
        w += i - s;
        if (ll > dn - o || ll > cs - w) return -1;
        memcpy(dst + w, dec + o, (size_t)ll);
        w += (size_t)ll;
        o += ll;
        if (i == ops_n) break;
        if (ops_n - i < 2) return -1;
        s = i;
        uint64_t ml = t & 15;
        i += 2;
        if (ml == 15 && ext255(ops, ops_n, &i, &ml)) return -1;
        ml += 4;
        if (i - s > cs - w || ml > dn - o) return -1;
        memcpy(dst + w, ops + s, i - s);
        w += i - s;
        o += ml;
    }
    return o == dn && w == cs ? 0 : -1;
}

/* ---- LZO1X ----------------------------------------------------------------------------------------------------------- */

typedef struct lzcur { const unsigned char *p; size_t n, i; int y; } lzcur;   /* y: LZO1Y's codes */

/* a length's extension: zero bytes of 255 each, then a byte, added to base. -1 when it runs out. */
static int lz_ext(lzcur *c, uint64_t base, uint64_t *v)
{
    uint64_t z = 0;
    while (c->i < c->n && c->p[c->i] == 0) { z += 255; ++c->i; if (z > (1u << 30)) return -1; }
    if (c->i >= c->n) return -1;
    *v = base + z + c->p[c->i++];
    return 0;
}

/* One instruction's bytes from c (never its literals). *state: the literals the last instruction gave (4: a literal run;
 * -1: none yet, the stream's start). Gives mlen (0: a literal run) and dist of its match, lit: the literals that follow.
 * 0: read; 1: the end of the stream; -1: it does not read. */
static int lz_next(lzcur *c, int *state, uint64_t *mlen, uint64_t *dist, uint64_t *lit)
{
    if (c->i >= c->n) return -1;
    unsigned t = c->p[c->i++];
    *mlen = 0;
    *dist = 0;
    if (*state < 0) {
        if (t > 17) { *lit = t - 17u; *state = *lit >= 4 ? 4 : (int)*lit; return 0; }
        *state = 0;
    }
    if (t < 16) {
        if (*state == 0) {
            uint64_t L = t;
            if (t == 0 && lz_ext(c, 15, &L)) return -1;
            *lit = L + 3;
            *state = 4;
            return 0;
        }
        if (c->i >= c->n) return -1;
        unsigned h = c->p[c->i++];
        if (*state < 4) { *dist = ((uint64_t)h << 2) + (t >> 2) + 1; *mlen = 2; }
        else { *dist = ((uint64_t)h << 2) + (t >> 2) + (c->y ? 1025 : 2049); *mlen = 3; }
        *lit = t & 3;
    } else if (t < 32) {
        uint64_t L = t & 7;
        if (L == 0 && lz_ext(c, 7, &L)) return -1;
        if (c->n - c->i < 2) return -1;
        unsigned d = (unsigned)c->p[c->i] | (unsigned)c->p[c->i + 1] << 8;
        c->i += 2;
        *dist = ((uint64_t)(t & 8) << 11) + (d >> 2);
        if (*dist == 0) return 1;
        *dist += 0x4000;
        *mlen = L + 2;
        *lit = d & 3;
    } else if (t < 64) {
        uint64_t L = t & 31;
        if (L == 0 && lz_ext(c, 31, &L)) return -1;
        if (c->n - c->i < 2) return -1;
        unsigned d = (unsigned)c->p[c->i] | (unsigned)c->p[c->i + 1] << 8;
        c->i += 2;
        *dist = (d >> 2) + 1;
        *mlen = L + 2;
        *lit = d & 3;
    } else {
        if (c->i >= c->n) return -1;
        unsigned h = c->p[c->i++];
        if (c->y) {
            *dist = ((uint64_t)h << 2) + ((t >> 2) & 3) + 1;
            *mlen = (t >> 4) - 1;
        } else {
            *dist = ((uint64_t)h << 3) + ((t >> 2) & 7) + 1;
            *mlen = t < 128 ? 3 + ((t >> 5) & 1) : 5 + ((t >> 5) & 3);
        }
        *lit = t & 3;
    }
    *state = (int)*lit;
    return 0;
}

static int lzo1_split(int y, const unsigned char *src, size_t n, unsigned char *out, uint64_t at, uint64_t cap, unsigned char *ops,
                      size_t *ops_n, uint64_t *made, size_t *used, char *err, size_t errlen)
{
    lzcur c = { src, n, 0, y };
    int state = -1;
    uint64_t o = at;
    size_t on = *ops_n;
    for (;;) {
        size_t start = c.i;
        uint64_t mlen, dist, lit;
        int r = lz_next(&c, &state, &mlen, &dist, &lit);
        if (r < 0) { sr_seterr(err, errlen, "an LZO1%c stream does not read at its byte %zu", y ? 'Y' : 'X', start); return -1; }
        memcpy(ops + on, src + start, c.i - start);
        on += c.i - start;
        if (r == 1) break;
        if (mlen) {
            if (dist > o) { sr_seterr(err, errlen, "an LZO1%c match reaches before its stream's first byte", y ? 'Y' : 'X'); return -1; }
            if (mlen > cap - o) { sr_seterr(err, errlen, "an LZO1%c stream decodes to more than it may", y ? 'Y' : 'X'); return -1; }
            for (uint64_t k = 0; k < mlen; ++k) out[o + k] = out[o - dist + k];
            o += mlen;
        }
        if (lit > n - c.i) { sr_seterr(err, errlen, "an LZO1%c stream's literals run past its end", y ? 'Y' : 'X'); return -1; }
        if (lit > cap - o) { sr_seterr(err, errlen, "an LZO1%c stream decodes to more than it may", y ? 'Y' : 'X'); return -1; }
        memcpy(out + o, src + c.i, (size_t)lit);
        c.i += (size_t)lit;
        o += lit;
    }
    *ops_n = on;
    *made = o - at;
    *used = c.i;
    return 0;
}

static int lzo1_build(int y, const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs)
{
    lzcur c = { ops, ops_n, 0, y };
    int state = -1;
    uint64_t o = 0;
    size_t w = 0;
    for (;;) {
        size_t start = c.i;
        uint64_t mlen, dist, lit;
        int r = lz_next(&c, &state, &mlen, &dist, &lit);
        if (r < 0 || c.i - start > cs - w) return -1;
        memcpy(dst + w, ops + start, c.i - start);
        w += c.i - start;
        if (r == 1) break;
        if (mlen > dn - o) return -1;
        o += mlen;
        if (lit > dn - o || lit > cs - w) return -1;
        memcpy(dst + w, dec + o, (size_t)lit);
        w += (size_t)lit;
        o += lit;
    }
    return c.i == ops_n && o == dn && w == cs ? 0 : -1;
}

int lzt_lzo1x_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t at, uint64_t cap, unsigned char *ops,
                    size_t *ops_n, uint64_t *made, size_t *used, char *err, size_t errlen)
{
    return lzo1_split(0, src, n, out, at, cap, ops, ops_n, made, used, err, errlen);
}

int lzt_lzo1x_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs)
{
    return lzo1_build(0, ops, ops_n, dec, dn, dst, cs);
}

int lzt_lzo1y_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t at, uint64_t cap, unsigned char *ops,
                    size_t *ops_n, uint64_t *made, size_t *used, char *err, size_t errlen)
{
    return lzo1_split(1, src, n, out, at, cap, ops, ops_n, made, used, err, errlen);
}

int lzt_lzo1y_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs)
{
    return lzo1_build(1, ops, ops_n, dec, dn, dst, cs);
}

/* ---- QuickLZ level 3 ------------------------------------------------------------------------------------------------- */

static const unsigned char BITLUT[16] = { 4, 0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0 };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a match code's length from its first byte (1 to 4) */
static unsigned qlz_codelen(unsigned b)
{
    if ((b & 3) == 0) return 1;
    if ((b & 2) == 0) return 2;
    if ((b & 1) == 0) return 2;
    if ((b & 127) != 3) return 3;
    return 4;
}

/* a match code's offset and length */
static void qlz_code(const unsigned char *p, unsigned k, uint32_t *off, uint32_t *ml)
{
    uint32_t f = 0;
    for (unsigned j = 0; j < k; ++j) f |= (uint32_t)p[j] << (8 * j);
    if ((f & 3) == 0) { *off = (f & 0xff) >> 2; *ml = 3; }
    else if ((f & 2) == 0) { *off = (f & 0xffff) >> 2; *ml = 3; }
    else if ((f & 1) == 0) { *off = (f & 0xffff) >> 6; *ml = ((f >> 2) & 15) + 3; }
    else if ((f & 127) != 3) { *off = (f >> 7) & 0x1ffff; *ml = ((f >> 2) & 0x1f) + 2; }
    else { *off = f >> 15; *ml = ((f >> 7) & 255) + 3; }
}

int lzt_qlz3_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t at, uint64_t dn, unsigned char *ops,
                   size_t *ops_n, size_t *used, char *err, size_t errlen)
{
    if (dn == 0) { sr_seterr(err, errlen, "a QuickLZ chunk decodes to no bytes"); return -1; }
    size_t i = 0, on = *ops_n;
    uint64_t o = at, end = at + dn;
    int64_t last_matchstart = (int64_t)end - 1 - 10;
    uint32_t cw = 1;
    for (;;) {
        if (cw == 1) {
            if (n - i < 4) { sr_seterr(err, errlen, "a QuickLZ chunk's control word runs past its end"); return -1; }
            memcpy(ops + on, src + i, 4);
            on += 4;
            cw = rd32(src + i);
            i += 4;
        }
        if (cw & 1) {
            cw >>= 1;
            if (i >= n) { sr_seterr(err, errlen, "a QuickLZ chunk's match runs past its end"); return -1; }
            unsigned k = qlz_codelen(src[i]);
            if (n - i < k) { sr_seterr(err, errlen, "a QuickLZ chunk's match runs past its end"); return -1; }
            uint32_t off, ml;
            qlz_code(src + i, k, &off, &ml);
            memcpy(ops + on, src + i, k);
            on += k;
            i += k;
            if (off == 0 || off > o) { sr_seterr(err, errlen, "a QuickLZ match reaches before its stream's first byte"); return -1; }
            if (end - o < 4 || ml > end - o - 4) { sr_seterr(err, errlen, "a QuickLZ match runs into the chunk's last bytes"); return -1; }
            for (uint32_t j = 0; j < ml; ++j) out[o + j] = out[o - off + j];
            o += ml;
        } else if ((int64_t)o < last_matchstart) {
            unsigned k = BITLUT[cw & 15];
            if (n - i < k || end - o < k) { sr_seterr(err, errlen, "a QuickLZ chunk's literals run past its end"); return -1; }
            memcpy(out + o, src + i, k);
            cw >>= k;
            o += k;
            i += k;
        } else {
            while (o < end) {
                if (cw == 1) {
                    if (n - i < 4) { sr_seterr(err, errlen, "a QuickLZ chunk's control word runs past its end"); return -1; }
                    memcpy(ops + on, src + i, 4);
                    on += 4;
                    i += 4;
                    cw = 1u << 31;
                }
                if (i >= n) { sr_seterr(err, errlen, "a QuickLZ chunk's last literals run past its end"); return -1; }
                out[o++] = src[i++];
                cw >>= 1;
            }
            break;
        }
    }
    *ops_n = on;
    *used = i;
    return 0;
}

int lzt_qlz3_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs)
{
    if (dn == 0) return -1;
    size_t i = 0, w = 0;
    uint64_t o = 0;
    int64_t last_matchstart = (int64_t)dn - 1 - 10;
    uint32_t cw = 1;
    for (;;) {
        if (cw == 1) {
            if (ops_n - i < 4 || cs - w < 4) return -1;
            memcpy(dst + w, ops + i, 4);
            cw = rd32(ops + i);
            i += 4;
            w += 4;
        }
        if (cw & 1) {
            cw >>= 1;
            if (i >= ops_n) return -1;
            unsigned k = qlz_codelen(ops[i]);
            if (ops_n - i < k || cs - w < k) return -1;
            uint32_t off, ml;
            qlz_code(ops + i, k, &off, &ml);
            memcpy(dst + w, ops + i, k);
            i += k;
            w += k;
            if (dn - o < 4 || ml > dn - o - 4) return -1;
            o += ml;
        } else if ((int64_t)o < last_matchstart) {
            unsigned k = BITLUT[cw & 15];
            if (dn - o < k || cs - w < k) return -1;
            memcpy(dst + w, dec + o, k);
            cw >>= k;
            o += k;
            w += k;
        } else {
            while (o < dn) {
                if (cw == 1) {
                    if (ops_n - i < 4 || cs - w < 4) return -1;
                    memcpy(dst + w, ops + i, 4);
                    i += 4;
                    w += 4;
                    cw = 1u << 31;
                }
                if (cs - w < 1) return -1;
                dst[w++] = dec[o++];
                cw >>= 1;
            }
            break;
        }
    }
    return i == ops_n && w == cs ? 0 : -1;
}
