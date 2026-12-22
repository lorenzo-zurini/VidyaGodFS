/* lzopro.c - LZO Professional's LZO1X compressor reproduced exactly (lzopro.h). Our own code: the algorithm as read from
 * a game's machine code and checked against real blocks (see lzopro.h); no LZO source was used. */
#include "lzopro.h"

#include <stdlib.h>
#include <string.h>

#define D_MASK 0x7fffu
#define LP_MAXA 1024u   /* the buffer offsets lzopro_find tries: 0 and the multiples of 16 below this */

/* a literal run of t bytes from in + from (fin: the block's last, possibly its only one) */
static int put_lits(unsigned char *out, unsigned char **opp, unsigned char *oe, const unsigned char *in, size_t from, size_t t, int fin)
{
    unsigned char *op = *opp;
    if (!t) return 0;
    if (oe - op < (ptrdiff_t)(t + t / 255 + 3)) return -1;
    if (fin && op == out && t <= 238) *op++ = (unsigned char)(17 + t);
    else if (t <= 3) op[-2] = (unsigned char)(op[-2] | t);
    else if (t <= 18) *op++ = (unsigned char)(t - 3);
    else {
        size_t tt = t - 18;
        *op++ = 0;
        while (tt > 255) { tt -= 255; *op++ = 0; }
        *op++ = (unsigned char)tt;
    }
    memcpy(op, in + from, t);
    *opp = op + t;
    return 0;
}

size_t lzopro_compress(const unsigned char *in, size_t n, uint32_t A, unsigned char *out, size_t cap)
{
    uint16_t *dic = calloc(D_MASK + 1, sizeof *dic);
    if (!dic) return 0;
    unsigned char *op = out, *oe = out + cap;
    size_t ip = 3, ii = 0, ip_end = n > 13 ? n - 13 : 0;
    int after_match = 0, bad = 0;
    if (n > 13) for (;;) {
        if (!after_match) { size_t d = ip - ii; ip += 1 + (d >= 18) + (d >= 31); }
        after_match = 0;
        if (ip >= ip_end) break;
        uint32_t x = ((((uint32_t)in[ip + 3] << 6 ^ in[ip + 2]) << 5 ^ in[ip + 1]) << 5) ^ in[ip];
        uint32_t h = ((x << 5) + x) >> 5 & D_MASK;
        uint32_t lo = (A + (uint32_t)ip) & 0xffffu, off = (lo - dic[h]) & 0xffffu;
        dic[h] = (uint16_t)lo;
        if (off == 0 || off > 0xbfff || off > ip) continue;
        if (off > 0x800 && in[ip - off + 3] != in[ip + 3]) {
            h = (h & 0x7ffu) ^ 0x401fu;
            off = (lo - dic[h]) & 0xffffu;
            dic[h] = (uint16_t)lo;
            if (off - 1 > 0xbffe || off > ip) continue;
            if (off > 0x800 && in[ip - off + 3] != in[ip + 3]) continue;
        }
        size_t m = ip - off;
        if (in[m] != in[ip] || in[m + 1] != in[ip + 1] || in[m + 2] != in[ip + 2]) continue;
        size_t L = 3;
        while (ip + L < n && in[m + L] == in[ip + L]) L++;
        if (put_lits(out, &op, oe, in, ii, ip - ii, 0)) { bad = 1; break; }
        if (oe - op < (ptrdiff_t)(L / 255 + 8)) { bad = 1; break; }
        if (L <= 8 && off <= 0x800) {
            uint32_t o = off - 1;
            *op++ = (unsigned char)((L - 1) << 5 | (o & 7) << 2);
            *op++ = (unsigned char)(o >> 3);
        } else {
            uint32_t o;
            size_t lim, t;
            if (off <= 0x4000) { o = off - 1; lim = 33; t = 0x20; }
            else { o = off - 0x4000; lim = 9; t = 0x10 | ((o >> 11) & 8); }
            if (L <= lim) *op++ = (unsigned char)(t | (L - 2));
            else {
                size_t r = L - lim;
                *op++ = (unsigned char)t;
                while (r > 255) { r -= 255; *op++ = 0; }
                *op++ = (unsigned char)r;
            }
            *op++ = (unsigned char)(o << 2);
            *op++ = (unsigned char)(o >> 6);
        }
        ip += L;
        ii = ip;
        after_match = 1;
    }
    free(dic);
    if (bad || put_lits(out, &op, oe, in, ii, n - ii, 1) || oe - op < 3) return 0;
    *op++ = 0x11; *op++ = 0; *op++ = 0;
    return (size_t)(op - out);
}

int lzopro_find(const unsigned char *in, size_t n, const unsigned char *blk, size_t bn, uint32_t *A)
{
    size_t cap = LZOPRO_BOUND(n) > bn + 64 ? LZOPRO_BOUND(n) : bn + 64;
    unsigned char *t = malloc(cap);
    if (!t) return -1;
    int found = 0;
    for (uint32_t a = 0; a < LP_MAXA && !found; a += 16) {
        size_t k = lzopro_compress(in, n, a, t, cap);
        if (k == bn && memcmp(t, blk, bn) == 0) { *A = a; found = 1; }
    }
    free(t);
    return found;
}
