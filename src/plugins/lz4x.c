/* lz4x.c - LZ4 blocks and frames decoded, and made again as lz4 r117, r131 and 1.9.4 made them (lz4x.h). The encoders'
 * decisions are adapted from those releases' lz4.c and lz4hc.c (r117: LZ4_compress_continue; r131: LZ4HC and
 * LZ4F_compressFrame; 1.9.4: LZ4_compress_fast and LZ4HC's optimal parser), under their licence:
 *
 * LZ4 Library
 * Copyright (c) 2011-2020, Yann Collet
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
 * following conditions are met:
 *
 * * Redistributions of source code must retain the above copyright notice, this list of conditions and the following
 *   disclaimer.
 *
 * * Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
 *   disclaimer in the documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#include "lz4x.h"

#include <stdlib.h>
#include <string.h>

typedef unsigned char u8;

/* little-endian reads (one load each on a little-endian host) */
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
static inline uint32_t rd32(const u8 *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t rd64(const u8 *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static inline uint16_t rd16(const u8 *p) { uint16_t v; memcpy(&v, p, 2); return v; }
#else
static inline uint32_t rd32(const u8 *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static inline uint64_t rd64(const u8 *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static inline uint16_t rd16(const u8 *p) { return (uint16_t)(p[0] | p[1] << 8); }
#endif
static inline void wr32(u8 *p, uint32_t v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24); }
static inline uint32_t rotl(uint32_t x, int r) { return x << r | x >> (32 - r); }

/* how many bytes from a equal those from b, a stopping at lim */
static inline size_t count_eq(const u8 *a, const u8 *b, const u8 *lim)
{
    const u8 *s = a;
    while (lim - a >= 8) {
        uint64_t d = rd64(a) ^ rd64(b);
        if (d) return (size_t)(a - s) + (size_t)(__builtin_ctzll(d) >> 3);
        a += 8;
        b += 8;
    }
    while (a < lim && *a == *b) { ++a; ++b; }
    return (size_t)(a - s);
}

/* ---- XXH32 (its specification: four lanes over 16-byte stripes, then the tail and the avalanche) ---------------- */

#define XP1 2654435761u
#define XP2 2246822519u
#define XP3 3266489917u
#define XP4 668265263u
#define XP5 374761393u

uint32_t lz4x_xxh32(const void *data, size_t n, uint32_t seed)
{
    const u8 *p = data, *e = p + n;
    uint32_t h;
    if (n >= 16) {
        uint32_t v[4] = { seed + XP1 + XP2, seed + XP2, seed, seed - XP1 };
        while (e - p >= 16) {
            for (int k = 0; k < 4; ++k, p += 4) v[k] = rotl(v[k] + rd32(p) * XP2, 13) * XP1;
        }
        h = rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12) + rotl(v[3], 18);
    } else {
        h = seed + XP5;
    }
    h += (uint32_t)n;
    for (; e - p >= 4; p += 4) h = rotl(h + rd32(p) * XP3, 17) * XP4;
    for (; p < e; ++p) h = rotl(h + *p * XP5, 11) * XP1;
    h ^= h >> 15;
    h *= XP2;
    h ^= h >> 13;
    h *= XP3;
    h ^= h >> 16;
    return h;
}

/* ---- decoding ---------------------------------------------------------------------------------------------------- */

long lz4x_block_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t cap, size_t hist)
{
    const u8 *ip = src, *const iend = src + n;
    u8 *op = dst, *const oend = dst + cap;
    if (n == 0) return -1;
    for (;;) {
        unsigned tok = *ip++;
        size_t lit = tok >> 4;
        if (lit == 15) {
            unsigned b;
            do {
                if (ip >= iend) return -1;
                b = *ip++;
                lit += b;
            } while (b == 255);
        }
        if (lit > (size_t)(iend - ip) || lit > (size_t)(oend - op)) return -1;
        if (lit <= 16 && iend - ip >= 16 && oend - op >= 16) memcpy(op, ip, 16);
        else memcpy(op, ip, lit);
        op += lit;
        ip += lit;
        if (ip == iend) break;
        if (iend - ip < 2) return -1;
        size_t off = rd16(ip);
        ip += 2;
        if (off == 0 || off > (size_t)(op - dst) + hist) return -1;
        size_t ml = tok & 15;
        if (ml == 15) {
            unsigned b;
            do {
                if (ip >= iend) return -1;
                b = *ip++;
                ml += b;
            } while (b == 255);
        }
        ml += 4;
        if (ml > (size_t)(oend - op)) return -1;
        const u8 *m = op - off;
        if (off >= 16 && (size_t)(oend - op) >= ml + 16) {
            /* 16 bytes at a time: each read ends before the bytes it writes */
            for (size_t k = 0; k < ml; k += 16) memcpy(op + k, m + k, 16);
        } else if (off >= ml) {
            memcpy(op, m, ml);
        } else {
            /* an overlapping copy: the repeated bytes grow each round, so each copy can double */
            for (size_t k = 0; k < ml;) {
                size_t c = (size_t)(op + k - m);
                if (c > ml - k) c = ml - k;
                memcpy(op + k, m, c);
                k += c;
            }
        }
        op += ml;
        if (ip >= iend) return -1;   /* a match never ends a block */
    }
    return (long)(op - dst);
}

size_t lz4x_frame_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t cap)
{
    if (n < 4) return SIZE_MAX;
    uint32_t magic = rd32(src);
    if ((magic & 0xFFFFFFF0u) == 0x184D2A50u) return n >= 8 && n - 8 == rd32(src + 4) ? 0 : SIZE_MAX;
    if (magic != 0x184D2204u || n < 7) return SIZE_MAX;
    unsigned flg = src[4], bd = src[5], bsid = (bd >> 4) & 7;
    size_t hn = flg & 8 ? 15 : 7;
    if (n < hn || (flg >> 6) != 1 || (flg & 0x13) || (bd & 0x8F) || bsid < 4) return SIZE_MAX;
    if (((lz4x_xxh32(src + 4, hn - 5, 0) >> 8) & 0xFF) != src[hn - 1]) return SIZE_MAX;
    uint64_t csize = flg & 8 ? rd64(src + 6) : 0;
    size_t maxb = (size_t)1 << (8 + 2 * bsid), p = hn, out = 0;
    for (;;) {
        if (n - p < 4) return SIZE_MAX;
        uint32_t bs = rd32(src + p);
        p += 4;
        if (bs == 0) break;
        size_t sz = bs & 0x7FFFFFFFu;
        if (sz > maxb || sz > n - p) return SIZE_MAX;
        if (bs & 0x80000000u) {
            if (sz > cap - out) return SIZE_MAX;
            memcpy(dst + out, src + p, sz);
            out += sz;
        } else {
            size_t room = cap - out < maxb ? cap - out : maxb;
            long r = lz4x_block_decode(src + p, sz, dst + out, room, flg & 0x20 ? 0 : out);
            if (r < 0) return SIZE_MAX;
            out += (size_t)r;
        }
        p += sz;
    }
    if (flg & 4) {
        if (n - p < 4 || rd32(src + p) != lz4x_xxh32(dst, out, 0)) return SIZE_MAX;
        p += 4;
    }
    if (csize && csize != out) return SIZE_MAX;
    return p == n ? out : SIZE_MAX;
}

/* ---- the encoders' shared parts ------------------------------------------------------------------------------------ */

#define MINM 4
#define WIN 65536u
#define MAXOFF 65535u

struct lz4x {
    /* r117 */
    uint32_t *t117;          /* 4096 positions (counted from the stream's first byte) */
    u8 *win;                 /* the stream's window */
    size_t wcap, used, maxblock;
    uint64_t wstart;         /* the stream position of win[0] */
    /* the hash-chain finders (r131, 1.9.4): positions are indexes, the data's first byte at WIN */
    uint32_t *ht;            /* 32768 */
    uint16_t *ct;            /* 65536 */
    const u8 *hb;            /* the byte at index WIN */
    uint32_t next;           /* the chains are made up to this index */
    /* 1.9.4's fast compressor */
    void *ft;
    /* 1.9.4's optimal parser */
    struct oent *opt;
};

lz4x *lz4x_new(void) { return calloc(1, sizeof(lz4x)); }

void lz4x_free(lz4x *x)
{
    if (!x) return;
    free(x->t117);
    free(x->win);
    free(x->ht);
    free(x->ct);
    free(x->ft);
    free(x->opt);
    free(x);
}

static u8 *put_more(u8 *op, size_t v)
{
    for (; v >= 255; v -= 255) *op++ = 255;
    *op++ = (u8)v;
    return op;
}

/* a sequence's token, literals lit[0, litn) and offset; its match length follows (put_ml) */
static inline u8 *put_head(u8 *op, u8 **tok, const u8 *lit, size_t litn, size_t off)
{
    *tok = op++;
    if (litn >= 15) {
        **tok = 15 << 4;
        op = put_more(op, litn - 15);
    } else {
        **tok = (u8)(litn << 4);
    }
    /* 8 bytes at a time: a sequence's literals are followed by at least 8 more bytes on both sides (its offset and
     * the block's last 5 literals out, its match and those literals in), so what is copied past them is rewritten */
    for (size_t k = 0; k < litn; k += 8) memcpy(op + k, lit + k, 8);
    op += litn;
    op[0] = (u8)off;
    op[1] = (u8)(off >> 8);
    return op + 2;
}

static inline u8 *put_ml(u8 *op, u8 *tok, size_t ml)
{
    ml -= MINM;
    if (ml >= 15) {
        *tok |= 15;
        return put_more(op, ml - 15);
    }
    *tok |= (u8)ml;
    return op;
}

static inline u8 *put_seq(u8 *op, const u8 *lit, size_t litn, size_t off, size_t ml)
{
    u8 *tok;
    op = put_head(op, &tok, lit, litn, off);
    return put_ml(op, tok, ml);
}

static inline u8 *put_last(u8 *op, const u8 *lit, size_t litn)
{
    if (litn >= 15) {
        *op++ = 15 << 4;
        op = put_more(op, litn - 15);
    } else {
        *op++ = (u8)(litn << 4);
    }
    memcpy(op, lit, litn);
    return op + litn;
}

/* ---- lz4 r117: the fast parser over a linked stream ------------------------------------------------------------ */

static inline uint32_t h117(const u8 *p) { return (rd32(p) * 2654435761u) >> 20; }

int lz4x_r117_reset(lz4x *x, size_t maxblock)
{
    if (maxblock > (1u << 30)) return -1;
    if (!x->t117 && !(x->t117 = malloc(4096 * sizeof *x->t117))) return -1;
    if (x->wcap < WIN + maxblock) {
        u8 *w = realloc(x->win, WIN + maxblock);
        if (!w) return -1;
        x->win = w;
        x->wcap = WIN + maxblock;
    }
    memset(x->t117, 0, 4096 * sizeof *x->t117);
    x->maxblock = maxblock;
    x->used = 0;
    x->wstart = 0;
    return 0;
}

long lz4x_r117_block(lz4x *x, const unsigned char *p, size_t n, unsigned char *out)
{
    if (!x->t117 || n > x->maxblock) return -1;
    if (x->used + n > WIN + x->maxblock) {
        /* the window moves down: its last 64 KiB are kept, the stream goes on after them */
        memmove(x->win, x->win + x->used - WIN, WIN);
        x->wstart += x->used - WIN;
        x->used = WIN;
    }
    if (x->wstart + x->used + n > 0xC0000000u) return -1;   /* positions stay 32-bit, far below where r117 rebased */
    u8 *const w = x->win;
    memcpy(w + x->used, p, n);
    uint32_t *const t = x->t117;
    const uint32_t ws = (uint32_t)x->wstart;   /* positions stay below 3 GiB (checked above) */
    const u8 *ip = w + x->used, *anchor = ip;
    const u8 *const iend = ip + n;
    u8 *op = out;
    x->used += n;
    /* the address stream position 0 would have (r117's `base`): positions and addresses differ by it */
    const uintptr_t base = (uintptr_t)w - ws;
#define POS(q) ((uint32_t)((uintptr_t)(q) - base))
#define AT(i) ((const u8 *)(base + (uint32_t)(i)))
    if (n >= 13) {
        const u8 *const mflimit = iend - 12, *const mlimit = iend - 5;
        t[h117(ip)] = POS(ip);
        ++ip;
        uint32_t fh = h117(ip);
        for (;;) {
            unsigned att = 67;
            const u8 *fip = ip, *ref;
            uint32_t rp;
            for (;;) {
                uint32_t h = fh;
                ip = fip;
                fip = ip + (att++ >> 6);
                if (fip > mflimit) goto last;
                fh = h117(fip);
                rp = t[h];
                t[h] = POS(ip);
                if (POS(ip) - rp <= MAXOFF && rd32(AT(rp)) == rd32(ip)) break;
            }
            ref = AT(rp);
            /* back while the bytes before agree: never to the window's first byte */
            while (ip > anchor && rp > ws && ip[-1] == ref[-1]) { --ip; --ref; --rp; }
            u8 *tok;
            op = put_head(op, &tok, anchor, (size_t)(ip - anchor), (size_t)(ip - ref));
            for (;;) {
                size_t ml = MINM + count_eq(ip + MINM, ref + MINM, mlimit);
                op = put_ml(op, tok, ml);
                ip += ml;
                if (ip > mflimit) { anchor = ip; goto last; }
                t[h117(ip - 2)] = POS(ip - 2);
                uint32_t h = h117(ip);
                rp = t[h];
                t[h] = POS(ip);
                if (POS(ip) - rp <= MAXOFF && rd32(AT(rp)) == rd32(ip)) {
                    ref = AT(rp);
                    op = put_head(op, &tok, ip, 0, (size_t)(ip - ref));
                    continue;
                }
                break;
            }
            anchor = ip++;
            fh = h117(ip);
        }
    }
last:
    op = put_last(op, anchor, (size_t)(iend - anchor));
#undef POS
#undef AT
    return (long)(op - out);
}

/* ---- the hash chains (r131 and 1.9.4 alike) ------------------------------------------------------------------------- */

static inline uint32_t hhc(const u8 *p) { return (rd32(p) * 2654435761u) >> 17; }
#define HIDX(x, p) ((uint32_t)((p) - (x)->hb) + WIN)
#define HAT(x, i) ((x)->hb + ((i) - WIN))

static int hc_tables(lz4x *x)
{
    if (!x->ht && !(x->ht = malloc(32768 * sizeof *x->ht))) return -1;
    if (!x->ct && !(x->ct = malloc(65536 * sizeof *x->ct))) return -1;
    return 0;
}

static void hc_init(lz4x *x, const u8 *start)
{
    memset(x->ht, 0, 32768 * sizeof *x->ht);
    memset(x->ct, 0xFF, 65536 * sizeof *x->ct);
    x->hb = start;
    x->next = WIN;
}

/* every index up to ip's (excluded) on its chain */
static inline void hc_insert(lz4x *x, const u8 *ip)
{
    uint32_t *const ht = x->ht;
    uint16_t *const ct = x->ct;
    const uint32_t target = HIDX(x, ip);
    for (uint32_t i = x->next; i < target; ++i) {
        uint32_t h = hhc(HAT(x, i)), d = i - ht[h];
        ct[(uint16_t)i] = (uint16_t)(d > MAXOFF ? MAXOFF : d);
        ht[h] = i;
    }
    if (target > x->next) x->next = target;
}

static inline uint32_t hc_low(uint32_t i) { return i < 2 * WIN ? WIN : i - MAXOFF; }

/* ---- lz4 r131: LZ4HC and LZ4F_compressFrame ------------------------------------------------------------------------ */

static size_t r131_best(lz4x *x, const u8 *ip, const u8 *ilimit, const u8 **mp, unsigned att)
{
    const uint32_t lo = hc_low(HIDX(x, ip));
    hc_insert(x, ip);
    uint32_t mi = x->ht[hhc(ip)];
    size_t ml = 0;
    while (mi >= lo && att) {
        --att;
        const u8 *m = HAT(x, mi);
        if (m[ml] == ip[ml] && rd32(m) == rd32(ip)) {
            size_t t = MINM + count_eq(ip + MINM, m + MINM, ilimit);
            if (t > ml) { ml = t; *mp = m; }
        }
        mi -= x->ct[(uint16_t)mi];
    }
    return ml;
}

static int r131_wider(lz4x *x, const u8 *ip, const u8 *ilow, const u8 *ihigh, int longest, const u8 **mp, const u8 **sp, unsigned att)
{
    const uint32_t lo = hc_low(HIDX(x, ip));
    const u8 *const first = x->hb;
    const int delta = (int)(ip - ilow);
    hc_insert(x, ip);
    uint32_t mi = x->ht[hhc(ip)];
    while (mi >= lo && att) {
        --att;
        const u8 *m = HAT(x, mi);
        if (ilow[longest] == (m - delta)[longest] && rd32(m) == rd32(ip)) {
            int t = MINM + (int)count_eq(ip + MINM, m + MINM, ihigh), back = 0;
            while (ip + back > ilow && m + back > first && ip[back - 1] == m[back - 1]) --back;
            t -= back;
            if (t > longest) { longest = t; *mp = m + back; *sp = ip + back; }
        }
        mi -= x->ct[(uint16_t)mi];
    }
    return longest;
}

typedef struct r131out { u8 *op, *start, *end; int limited; } r131out;

/* a sequence with r131's room checks; 1 when it does not fit */
static int r131_seq(r131out *o, const u8 **ip, const u8 **anchor, int ml, const u8 *ref)
{
    size_t lit = (size_t)(*ip - *anchor);
    if (o->limited && (size_t)(o->end - o->op) < 1 + (lit >> 8) + lit + 8) return 1;
    size_t lens = lit >= 15 ? 1 + (lit - 15) / 255 : 0;
    if (o->limited && (size_t)(o->end - o->op) < 1 + lens + lit + 2 + (((size_t)ml - MINM) >> 8) + 6) return 1;
    o->op = put_seq(o->op, *anchor, lit, (size_t)(*ip - ref), (size_t)ml);
    *ip += ml;
    *anchor = *ip;
    return 0;
}

/* one block src[0, n) whose bytes are at indexes from the chains' current base; its size, or 0 when it does not fit */
static size_t r131_block(lz4x *x, const u8 *src, size_t n, u8 *out, size_t cap, unsigned att)
{
    r131out o = { out, out, out + cap, cap < LZ4X_BOUND(n) };
    const u8 *ip = src, *anchor = src;
    const u8 *const iend = src + n;
    if (n >= 14) {
        const u8 *const mflimit = iend - 12, *const mlimit = iend - 5;
        const u8 *ref = NULL, *start2 = NULL, *ref2 = NULL, *start3 = NULL, *ref3 = NULL, *start0, *ref0;
        int ml, ml2, ml3, ml0;
        ++ip;
        while (ip < mflimit) {
            ml = (int)r131_best(x, ip, mlimit, &ref, att);
            if (!ml) { ++ip; continue; }
            start0 = ip;
            ref0 = ref;
            ml0 = ml;
search2:
            ml2 = ip + ml < mflimit ? r131_wider(x, ip + ml - 2, ip + 1, mlimit, ml, &ref2, &start2, att) : ml;
            if (ml2 == ml) {
                if (r131_seq(&o, &ip, &anchor, ml, ref)) return 0;
                continue;
            }
            if (start0 < ip && start2 < ip + ml0) { ip = start0; ref = ref0; ml = ml0; }
            if (start2 - ip < 3) {
                ml = ml2;
                ip = start2;
                ref = ref2;
                goto search2;
            }
search3:
            if (start2 - ip < 18) {
                int nm = ml > 18 ? 18 : ml;
                if (ip + nm > start2 + ml2 - MINM) nm = (int)(start2 - ip) + ml2 - MINM;
                int c = nm - (int)(start2 - ip);
                if (c > 0) { start2 += c; ref2 += c; ml2 -= c; }
            }
            ml3 = start2 + ml2 < mflimit ? r131_wider(x, start2 + ml2 - 3, start2, mlimit, ml2, &ref3, &start3, att) : ml2;
            if (ml3 == ml2) {
                if (start2 < ip + ml) ml = (int)(start2 - ip);
                if (r131_seq(&o, &ip, &anchor, ml, ref)) return 0;
                ip = start2;
                if (r131_seq(&o, &ip, &anchor, ml2, ref2)) return 0;
                continue;
            }
            if (start3 < ip + ml + 3) {
                if (start3 >= ip + ml) {
                    if (start2 < ip + ml) {
                        int c = (int)(ip + ml - start2);
                        start2 += c;
                        ref2 += c;
                        ml2 -= c;
                        if (ml2 < MINM) { start2 = start3; ref2 = ref3; ml2 = ml3; }
                    }
                    if (r131_seq(&o, &ip, &anchor, ml, ref)) return 0;
                    ip = start3;
                    ref = ref3;
                    ml = ml3;
                    start0 = start2;
                    ref0 = ref2;
                    ml0 = ml2;
                    goto search2;
                }
                start2 = start3;
                ref2 = ref3;
                ml2 = ml3;
                goto search3;
            }
            if (start2 < ip + ml) {
                if (start2 - ip < 15) {
                    if (ml > 18) ml = 18;
                    if (ip + ml > start2 + ml2 - MINM) ml = (int)(start2 - ip) + ml2 - MINM;
                    int c = ml - (int)(start2 - ip);
                    if (c > 0) { start2 += c; ref2 += c; ml2 -= c; }
                } else {
                    ml = (int)(start2 - ip);
                }
            }
            if (r131_seq(&o, &ip, &anchor, ml, ref)) return 0;
            ip = start2;
            ref = ref2;
            ml = ml2;
            start2 = start3;
            ref2 = ref3;
            ml2 = ml3;
            goto search3;
        }
    }
    size_t last = (size_t)(iend - anchor);
    if (o.limited && (size_t)(o.op - o.start) + last + 1 + (last + 240) / 255 > cap) return 0;
    o.op = put_last(o.op, anchor, last);
    return (size_t)(o.op - o.start);
}

static unsigned r131_attempts(int level)
{
    if (level > 16) level = 16;
    if (level < 1) level = 9;
    return 1u << (level - 1);
}

size_t lz4x_r131_hc(lz4x *x, const unsigned char *src, size_t n, int level, unsigned char *out, size_t cap)
{
    if (n > 0x7E000000u || hc_tables(x)) return 0;
    hc_init(x, src);
    return r131_block(x, src, n, out, cap, r131_attempts(level));
}

static size_t bsize(unsigned bsid) { return (size_t)1 << (8 + 2 * bsid); }

size_t lz4x_r131_frame_bound(size_t n)
{
    /* the header (15), per 64 KiB block or part of one its size word, the blocks stored, the end mark and checksum */
    return 15 + 4 * (n / 65536 + 1) + n + 8;
}

size_t lz4x_r131_frame(lz4x *x, const unsigned char *src, size_t n, const lz4x_fprefs *p, unsigned char *out, size_t cap)
{
    if (p->level < 3 || cap < lz4x_r131_frame_bound(n) || n > 0x7E000000u || hc_tables(x)) return SIZE_MAX;
    /* the block size: the smallest of those up to the one asked for that holds n bytes */
    unsigned req = p->bsid ? p->bsid : 4, bsid = 4;
    if (req > 7) return SIZE_MAX;
    while (bsid < req && n > bsize(bsid)) ++bsid;
    const size_t bs = bsize(bsid);
    const int indep = p->independent || n <= bs;
    const unsigned att = r131_attempts(p->level);
    size_t o = 0;
    wr32(out, 0x184D2204u);
    o = 4;
    out[o++] = (u8)(0x40 | (indep ? 0x20 : 0) | (p->checksum ? 0x04 : 0) | (p->content_size && n ? 0x08 : 0));
    out[o++] = (u8)(bsid << 4);
    if (p->content_size && n) {
        wr32(out + o, (uint32_t)n);
        wr32(out + o + 4, (uint32_t)((uint64_t)n >> 32));
        o += 8;
    }
    out[o] = (u8)(lz4x_xxh32(out + 4, o - 4, 0) >> 8);
    ++o;
    if (!indep) hc_init(x, src);
    for (size_t at = 0; at < n; at += bs) {
        size_t k = n - at < bs ? n - at : bs;
        if (indep) hc_init(x, src + at);
        size_t c = r131_block(x, src + at, k, out + o + 4, k - 1, att);
        if (c == 0) {
            wr32(out + o, (uint32_t)k | 0x80000000u);
            memcpy(out + o + 4, src + at, k);
            c = k;
        } else {
            wr32(out + o, (uint32_t)c);
        }
        o += 4 + c;
    }
    wr32(out + o, 0);
    o += 4;
    if (p->checksum) {
        wr32(out + o, lz4x_xxh32(src, n, 0));
        o += 4;
    }
    return o;
}

/* ---- lz4 1.9.4: the fast compressor ------------------------------------------------------------------------------ */

/* small: below 65547 bytes, the 16-bit table (a constant in each of the two copies the compiler makes) */
static inline __attribute__((always_inline)) long v194_fast_t(lz4x *x, const u8 *src, size_t n, u8 *out, const int small)
{
    uint16_t *const t16 = x->ft;
    uint32_t *const t32 = x->ft;
#define FH(p) (small ? (rd32(p) * 2654435761u) >> 19 : (uint32_t)(((rd64(p) << 24) * 889523592379ull) >> 52))
#define FGET(h) (small ? (uint32_t)t16[h] : t32[h])
#define FPUT(h, i) do { if (small) t16[h] = (uint16_t)(i); else t32[h] = (uint32_t)(i); } while (0)
    const u8 *ip = src, *anchor = src;
    const u8 *const iend = src + n;
    u8 *op = out;
    if (n >= 13) {
        const u8 *const mflimit1 = iend - 11, *const mlimit = iend - 5;
        FPUT(FH(ip), 0);
        ++ip;
        uint32_t fh = FH(ip);
        for (;;) {
            const u8 *fip = ip, *m;
            unsigned step = 1, nb = 64;
            for (;;) {
                uint32_t h = fh, cur = (uint32_t)(fip - src), mi = FGET(h);
                ip = fip;
                fip += step;
                step = nb++ >> 6;
                if (fip > mflimit1) goto last;
                m = src + mi;
                fh = FH(fip);
                FPUT(h, cur);
                if (!small && mi + MAXOFF < cur) continue;
                if (rd32(m) == rd32(ip)) break;
            }
            while (ip > anchor && m > src && ip[-1] == m[-1]) { --ip; --m; }
            u8 *tok;
            op = put_head(op, &tok, anchor, (size_t)(ip - anchor), (size_t)(ip - m));
            for (;;) {
                size_t mc = count_eq(ip + MINM, m + MINM, mlimit);
                ip += mc + MINM;
                op = put_ml(op, tok, mc + MINM);
                anchor = ip;
                if (ip >= mflimit1) goto last;
                FPUT(FH(ip - 2), ip - 2 - src);
                uint32_t h = FH(ip), cur = (uint32_t)(ip - src), mi = FGET(h);
                m = src + mi;
                FPUT(h, cur);
                if ((small || mi + MAXOFF >= cur) && rd32(m) == rd32(ip)) {
                    op = put_head(op, &tok, ip, 0, (size_t)(ip - m));
                    continue;
                }
                break;
            }
            fh = FH(++ip);
        }
    }
last:
    op = put_last(op, anchor, (size_t)(iend - anchor));
#undef FH
#undef FGET
#undef FPUT
    return (long)(op - out);
}

static long v194_fast(lz4x *x, const u8 *src, size_t n, u8 *out)
{
    if (!x->ft && !(x->ft = malloc(16384))) return -1;
    memset(x->ft, 0, 16384);
    return n < 65547 ? v194_fast_t(x, src, n, out, 1) : v194_fast_t(x, src, n, out, 0);
}

/* ---- lz4 r131: the fast compressor (LZ4_compress_default on a 64-bit build; arc-smallclosed2) ----------------------
 * As r131's LZ4_compress_generic with no dictionary: below 65547 bytes a 16-bit table of 8192 entries by a 5-BYTE hash
 * (r131 hashes 5 bytes for both tables on 64-bit; 1.9.4 hashes 4 for the small one), else a 32-bit table of 4096 by the
 * same 5-byte hash (as 1.9.4); 64 steps of 1, then 1 more per 64 misses; the search ends once the next place to look
 * passes the input's end less 12 bytes (1.9.4: less 11). Nintendo's Switch system modules (rtld, the SDK's) were packed
 * so. */
static inline __attribute__((always_inline)) long r131_fast_t(lz4x *x, const u8 *src, size_t n, u8 *out, const int small)
{
    uint16_t *const t16 = x->ft;
    uint32_t *const t32 = x->ft;
#define FH(p) (small ? (uint32_t)(((rd64(p) * 889523592379ull) >> 27) & 0x1FFF) : (uint32_t)(((rd64(p) << 24) * 889523592379ull) >> 52))
#define FGET(h) (small ? (uint32_t)t16[h] : t32[h])
#define FPUT(h, i) do { if (small) t16[h] = (uint16_t)(i); else t32[h] = (uint32_t)(i); } while (0)
    const u8 *ip = src, *anchor = src;
    const u8 *const iend = src + n;
    u8 *op = out;
    if (n >= 13) {
        const u8 *const mflimit = iend - 12, *const mlimit = iend - 5;
        FPUT(FH(ip), 0);
        ++ip;
        uint32_t fh = FH(ip);
        for (;;) {
            const u8 *fip = ip, *m;
            unsigned step = 1, nb = 64;
            for (;;) {
                uint32_t h = fh, cur = (uint32_t)(fip - src), mi = FGET(h);
                ip = fip;
                fip += step;
                step = nb++ >> 6;
                if (fip > mflimit) goto last;
                m = src + mi;
                fh = FH(fip);
                FPUT(h, cur);
                if (!small && mi + MAXOFF < cur) continue;
                if (rd32(m) == rd32(ip)) break;
            }
            while (ip > anchor && m > src && ip[-1] == m[-1]) { --ip; --m; }
            u8 *tok;
            op = put_head(op, &tok, anchor, (size_t)(ip - anchor), (size_t)(ip - m));
            for (;;) {
                size_t mc = count_eq(ip + MINM, m + MINM, mlimit);
                ip += mc + MINM;
                op = put_ml(op, tok, mc + MINM);
                anchor = ip;
                if (ip > mflimit) goto last;
                FPUT(FH(ip - 2), ip - 2 - src);
                uint32_t h = FH(ip), cur = (uint32_t)(ip - src), mi = FGET(h);
                m = src + mi;
                FPUT(h, cur);
                if ((small || mi + MAXOFF >= cur) && rd32(m) == rd32(ip)) {
                    op = put_head(op, &tok, ip, 0, (size_t)(ip - m));
                    continue;
                }
                break;
            }
            fh = FH(++ip);
        }
    }
last:
    op = put_last(op, anchor, (size_t)(iend - anchor));
#undef FH
#undef FGET
#undef FPUT
    return (long)(op - out);
}

long lz4x_r131_fast(lz4x *x, const unsigned char *src, size_t n, unsigned char *out, size_t cap)
{
    if (cap < LZ4X_BOUND(n) || n > 0x7E000000u) return -1;
    if (!x->ft && !(x->ft = malloc(16384))) return -1;
    memset(x->ft, 0, 16384);
    return n < 65547 ? r131_fast_t(x, src, n, out, 1) : r131_fast_t(x, src, n, out, 0);
}

/* ---- lz4 1.9.4: the optimal parser (LZ4HC levels 10-12) --------------------------------------------------------- */

#define OPT_NUM 4096
#define TRAIL 3

struct oent { int price, off, mlen, litlen; };

/* how many bytes from p on (before e) are b */
static size_t run_fwd(const u8 *p, const u8 *e, u8 b)
{
    const u8 *s = p;
    const uint64_t w = 0x0101010101010101ull * b;
    while (e - p >= 8) {
        uint64_t d = rd64(p) ^ w;
        if (d) return (size_t)(p - s) + (size_t)(__builtin_ctzll(d) >> 3);
        p += 8;
    }
    while (p < e && *p == b) ++p;
    return (size_t)(p - s);
}

/* how many bytes just before p (not before lo) are b */
static size_t run_back(const u8 *p, const u8 *lo, u8 b)
{
    const u8 *s = p;
    while (p > lo && p[-1] == b) --p;
    return (size_t)(s - p);
}

/* LZ4HC_InsertAndGetWiderMatch of 1.9.4 for a search that does not look back (the optimal parser's): with its chain
 * swap and its analysis of runs of one byte. The longest match found longer than `longest`, its start in *mp. */
static int v194_find(lz4x *x, const u8 *ip, const u8 *ihigh, int longest, const u8 **mp, int att)
{
    uint16_t *const ct = x->ct;
    const uint32_t ipi = HIDX(x, ip), lo = hc_low(ipi);
    const u8 *const first = x->hb;
    const uint32_t pat = rd32(ip);
    enum { UNTESTED, NOT, CONFIRMED } rep = UNTESTED;
    size_t srclen = 0;
    uint32_t chainpos = 0;
    hc_insert(x, ip);
    uint32_t mi = x->ht[hhc(ip)];
    while (mi >= lo && att > 0) {
        int ml = 0;
        --att;
        const u8 *m = HAT(x, mi);
        if (rd16(ip + longest - 1) == rd16(m + longest - 1) && rd32(m) == pat) {
            ml = MINM + (int)count_eq(ip + MINM, m + MINM, ihigh);
            if (ml > longest) { longest = ml; *mp = m; }
        }
        if (ml == longest && mi + (uint32_t)longest <= ipi) {
            /* the chain of the position inside this match whose next occurrence is farthest */
            uint32_t dist = 1;
            int end = longest - MINM + 1, step = 1, accel = 16;
            for (int pos = 0; pos < end; pos += step) {
                uint32_t cd = ct[(uint16_t)(mi + (uint32_t)pos)];
                step = accel++ >> 4;
                if (cd > dist) { dist = cd; chainpos = (uint32_t)pos; accel = 16; }
            }
            if (dist > 1) {
                if (dist > mi) break;
                mi -= dist;
                continue;
            }
        }
        if (ct[(uint16_t)mi] == 1 && chainpos == 0) {
            const uint32_t cand = mi - 1;
            if (rep == UNTESTED) {
                if ((pat & 0xFFFF) == (pat >> 16) && (pat & 0xFF) == (pat >> 24)) {
                    rep = CONFIRMED;
                    srclen = run_fwd(ip + 4, ihigh, (u8)pat) + 4;
                } else {
                    rep = NOT;
                }
            }
            if (rep == CONFIRMED && cand >= lo) {
                const u8 *cm = HAT(x, cand);
                if (rd32(cm) == pat) {
                    size_t fwd = run_fwd(cm + 4, ihigh, (u8)pat) + 4;
                    size_t back = run_back(cm, first, (u8)pat);
                    if (cand - back < lo || back > cand) back = cand - lo;
                    size_t seg = back + fwd;
                    if (seg >= srclen && fwd <= srclen) {
                        mi = cand + (uint32_t)fwd - (uint32_t)srclen;
                    } else {
                        mi = cand - (uint32_t)back;
                        size_t maxml = seg < srclen ? seg : srclen;
                        if ((size_t)longest < maxml) {
                            if (ipi - mi > MAXOFF) break;
                            longest = (int)maxml;
                            *mp = HAT(x, mi);
                        }
                        uint32_t dn = ct[(uint16_t)mi];
                        if (dn > mi) break;
                        mi -= dn;
                    }
                    continue;
                }
            }
        }
        mi -= ct[(uint16_t)(mi + chainpos)];
    }
    return longest;
}

static inline int lit_price(int l) { return l + (l >= 15 ? 1 + (l - 15) / 255 : 0); }
static inline int seq_price(int ll, int ml) { return 3 + lit_price(ll) + (ml >= 19 ? 1 + (ml - 19) / 255 : 0); }

static long v194_opt(lz4x *x, const u8 *src, size_t n, u8 *out, int nbsearch, int suff, int full)
{
    if (hc_tables(x)) return -1;
    if (!x->opt && !(x->opt = malloc((OPT_NUM + TRAIL) * sizeof *x->opt))) return -1;
    struct oent *const opt = x->opt;
    hc_init(x, src);
    const u8 *ip = src, *anchor = src;
    const u8 *const iend = src + n;
    u8 *op = out;
    if (suff >= OPT_NUM) suff = OPT_NUM - 1;
    if (n >= 13) {
        const u8 *const mflimit = iend - 12, *const mlimit = iend - 5;
        while (ip <= mflimit) {
            const int llen = (int)(ip - anchor);
            int best_ml, best_off, cur, last;
            const u8 *mp = NULL;
            int fl = v194_find(x, ip, mlimit, MINM - 1, &mp, nbsearch);
            if (fl <= MINM - 1) { ++ip; continue; }
            int foff = (int)(ip - mp);
            if (fl > suff) {
                op = put_seq(op, anchor, (size_t)llen, (size_t)foff, (size_t)fl);
                ip += fl;
                anchor = ip;
                continue;
            }
            for (int r = 0; r < MINM; ++r) opt[r] = (struct oent){ lit_price(llen + r), 0, 1, llen + r };
            for (int m = MINM; m <= fl; ++m) opt[m] = (struct oent){ seq_price(llen, m), foff, m, llen };
            last = fl;
            for (int a = 1; a <= TRAIL; ++a) opt[last + a] = (struct oent){ opt[last].price + lit_price(a), 0, 1, a };
            int now = 0;   /* 1: a match long enough is coded at once */
            for (cur = 1; cur < last; ++cur) {
                const u8 *cp = ip + cur;
                if (cp > mflimit) break;
                if (full) {
                    if (opt[cur + 1].price <= opt[cur].price && opt[cur + MINM].price < opt[cur].price + 3) continue;
                } else {
                    if (opt[cur + 1].price <= opt[cur].price) continue;
                }
                int minlen = full ? MINM - 1 : last - cur;
                const u8 *np = NULL;
                int nl = v194_find(x, cp, mlimit, minlen, &np, nbsearch);
                if (nl <= minlen) continue;
                int noff = (int)(cp - np);
                if (nl > suff || nl + cur >= OPT_NUM) {
                    best_ml = nl;
                    best_off = noff;
                    last = cur + 1;
                    now = 1;
                    break;
                }
                {
                    const int bl = opt[cur].litlen;
                    for (int l = 1; l < MINM; ++l) {
                        int price = opt[cur].price - lit_price(bl) + lit_price(bl + l);
                        if (price < opt[cur + l].price) opt[cur + l] = (struct oent){ price, 0, 1, bl + l };
                    }
                }
                for (int m = MINM; m <= nl; ++m) {
                    const int pos = cur + m;
                    int price, ll;
                    if (opt[cur].mlen == 1) {
                        ll = opt[cur].litlen;
                        price = (cur > ll ? opt[cur - ll].price : 0) + seq_price(ll, m);
                    } else {
                        ll = 0;
                        price = opt[cur].price + seq_price(0, m);
                    }
                    if (pos > last + TRAIL || price <= opt[pos].price) {
                        if (m == nl && last < pos) last = pos;
                        opt[pos] = (struct oent){ price, noff, m, ll };
                    }
                }
                for (int a = 1; a <= TRAIL; ++a) opt[last + a] = (struct oent){ opt[last].price + lit_price(a), 0, 1, a };
            }
            if (!now) {
                best_ml = opt[last].mlen;
                best_off = opt[last].off;
                cur = last - best_ml;
            }
            /* back from the end: each position's step is the one that reached it */
            {
                int cand = cur, sel_ml = best_ml, sel_off = best_off;
                for (;;) {
                    int nml = opt[cand].mlen, noff = opt[cand].off;
                    opt[cand].mlen = sel_ml;
                    opt[cand].off = sel_off;
                    sel_ml = nml;
                    sel_off = noff;
                    if (nml > cand) break;
                    cand -= nml;
                }
            }
            for (int r = 0; r < last;) {
                int ml = opt[r].mlen, off = opt[r].off;
                if (ml == 1) { ++ip; ++r; continue; }
                r += ml;
                op = put_seq(op, anchor, (size_t)(ip - anchor), (size_t)off, (size_t)ml);
                ip += ml;
                anchor = ip;
            }
        }
    }
    op = put_last(op, anchor, (size_t)(iend - anchor));
    return (long)(op - out);
}

long lz4x_v194(lz4x *x, const unsigned char *src, size_t n, int level, unsigned char *out, size_t cap)
{
    if (n > 0x7E000000u || cap < LZ4X_BOUND(n)) return -1;
    switch (level) {
    case 0: return v194_fast(x, src, n, out);
    case 10: return v194_opt(x, src, n, out, 96, 64, 0);
    case 11: return v194_opt(x, src, n, out, 512, 128, 0);
    case 12: return v194_opt(x, src, n, out, 16384, OPT_NUM, 1);
    default: return -1;
    }
}
