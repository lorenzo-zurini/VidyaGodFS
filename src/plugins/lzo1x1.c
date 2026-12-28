/* lzo1x1.c - LZO 1.08's lzo1x_1 reproduced exactly (lzo1x1.h says how it was found). Our own code, written clean room
 * from the LZO1X format and black-box differential tests; no LZO source was used. */
#include "lzo1x1.h"

#include <stdlib.h>
#include <string.h>

#define D_BITS 14u
#define D_MASK ((1u << D_BITS) - 1u)
#define MAX_OFF 0xbfffu
#define M2_OFF 0x800u

typedef struct ob { unsigned char *p, *e; int bad; } ob;

static void lits(ob *o, unsigned char *start, const unsigned char *in, size_t from, size_t t, int fin)
{
    if (!t) return;
    if ((size_t)(o->e - o->p) < t + t / 255 + 3) { o->bad = 1; return; }
    if (fin && o->p == start && t <= 238) *o->p++ = (unsigned char)(17 + t);
    else if (t <= 3) o->p[-2] = (unsigned char)(o->p[-2] | t);
    else if (t <= 18) *o->p++ = (unsigned char)(t - 3);
    else {
        size_t r = t - 18;
        *o->p++ = 0;
        while (r > 255) { r -= 255; *o->p++ = 0; }
        *o->p++ = (unsigned char)r;
    }
    memcpy(o->p, in + from, t);
    o->p += t;
}

static uint32_t slot(const unsigned char *p)
{
    uint32_t x = ((((uint32_t)p[3] << 6 ^ p[2]) << 5 ^ p[1]) << 5) ^ p[0];
    return (((x << 5) + x) >> 5) & D_MASK;
}

size_t lzo1x1_compress(const unsigned char *in, size_t n, unsigned char *out, size_t cap)
{
    uint32_t *dic = calloc(D_MASK + 1u, sizeof *dic);   /* a place + 1; 0: empty */
    if (!dic) return 0;
    size_t r = lzo1x1_compress_dict(in, n, out, cap, dic);
    free(dic);
    return r;
}

size_t lzo1x1_compress_dict(const unsigned char *in, size_t n, unsigned char *out, size_t cap, uint32_t *dic)
{
    ob o = { out, out + cap, 0 };
    size_t ip = 4, ii = 0;
    const size_t ip_end = n > 13 ? n - 13 : 0;
    while (n > 13 && ip < ip_end && !o.bad) {
        uint32_t h = slot(in + ip), c = dic[h];
        size_t off = c ? ip - (c - 1) : 0;
        int ok = c && off && off <= MAX_OFF && !(off > M2_OFF && in[ip - off + 3] != in[ip + 3]);
        if (c && off && off <= MAX_OFF && !ok) {   /* far, its 4th byte differs: the second slot */
            h = (h & 0x7ffu) ^ 0x201fu;
            c = dic[h];
            off = c ? ip - (c - 1) : 0;
            ok = c && off && off <= MAX_OFF && !(off > M2_OFF && in[ip - off + 3] != in[ip + 3]);
        }
        dic[h] = (uint32_t)ip + 1;   /* (the last slot probed) */
        if (!ok || in[ip - off] != in[ip] || in[ip - off + 1] != in[ip + 1] || in[ip - off + 2] != in[ip + 2]) { ++ip; continue; }
        const size_t m = ip - off;
        size_t L = 3;
        while (ip + L < n && in[m + L] == in[ip + L]) ++L;
        lits(&o, out, in, ii, ip - ii, 0);
        if (o.bad || (size_t)(o.e - o.p) < L / 255 + 8) { o.bad = 1; break; }
        if (L <= 8 && off <= M2_OFF) {
            uint32_t q = (uint32_t)off - 1;
            *o.p++ = (unsigned char)((L - 1) << 5 | (q & 7) << 2);
            *o.p++ = (unsigned char)(q >> 3);
        } else {
            uint32_t q;
            size_t lim, t;
            if (off <= 0x4000) { q = (uint32_t)off - 1; lim = 33; t = 0x20; }
            else { q = (uint32_t)off - 0x4000; lim = 9; t = 0x10 | ((q >> 11) & 8); }
            if (L <= lim) *o.p++ = (unsigned char)(t | (L - 2));
            else {
                size_t r = L - lim;
                *o.p++ = (unsigned char)t;
                while (r > 255) { r -= 255; *o.p++ = 0; }
                *o.p++ = (unsigned char)r;
            }
            *o.p++ = (unsigned char)(q << 2);
            *o.p++ = (unsigned char)(q >> 6);
        }
        ip += L;
        ii = ip;
    }
    if (!o.bad) lits(&o, out, in, ii, n - ii, 1);
    if (o.bad || o.e - o.p < 3) return 0;
    *o.p++ = 0x11; *o.p++ = 0; *o.p++ = 0;
    return (size_t)(o.p - out);
}

int lzo1x1_is(const unsigned char *in, size_t n, const unsigned char *blk, size_t bn)
{
    size_t cap = LZO1X1_BOUND(n);
    if (bn > cap) return 0;
    unsigned char *t = malloc(cap);
    if (!t) return -1;
    size_t k = lzo1x1_compress(in, n, t, cap);
    int r = k && k == bn && memcmp(t, blk, bn) == 0;
    free(t);
    return r;
}
