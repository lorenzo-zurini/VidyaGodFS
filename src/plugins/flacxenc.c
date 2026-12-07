/* flacxenc.c - FLAC frames made again exactly as libFLAC 1.5.0 made them (flacx.h: the FLAC family).
 *
 * Adapted from libFLAC 1.5.0 (stream_encoder.c, stream_encoder_framing.c, lpc.c, fixed.c, window.c, bitwriter.c,
 * format.c, and the decisions of its x86 intrinsic routines fixed_intrin_ssse3.c, fixed_intrin_avx2.c,
 * stream_encoder_intrin_avx2.c and lpc_intrin_fma.c): one frame of one block, as a fresh encoder makes it, fitted to
 * our structure. What the reference build (Arch's flac 1.5.0: gcc -O2 with libFLAC's -fassociative-math
 * -freciprocal-math, AVX2 and FMA dispatched) computed is computed here in the same order, in plain C:
 *   - the autocorrelation sums each lag over the block in order (products of two floats are exact in double, so its
 *     fused multiply-adds round as a multiply and an add do);
 *   - Levinson-Durbin as compiled: the odd middle coefficient becomes lpc[j] * (r + 1);
 *   - the bit estimates as compiled: log(x) * (1/ln 2) and log(e * s) * (0.5/ln 2), with flacx_log (glibc's FMA log);
 *   - the tukey windows: (1 - cosf(n * pi / Np)) * 0.5 with flacx_cosf (glibc's FMA cosf);
 *   - the fixed predictor's guess as the SSSE3 (32-bit lanes) and AVX2 (64-bit lanes, the block cut in four, its tail
 *     left out) routines make it, the partition sums as the AVX2 routine adds them.
 * No other float operation decides anything. This file is compiled with -ffp-contract=off.
 *
 * libFLAC: Copyright (C) 2000-2009 Josh Coalson, Copyright (C) 2011-2025 Xiph.Org Foundation
 *
 * Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
 * following conditions are met:
 *
 * - Redistributions of source code must retain the above copyright notice, this list of conditions and the following
 *   disclaimer.
 *
 * - Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
 *   disclaimer in the documentation and/or other materials provided with the distribution.
 *
 * - Neither the name of the Xiph.org Foundation nor the names of its contributors may be used to endorse or promote
 *   products derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#include "flacx.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#if defined(__FAST_MATH__)
#error "flacxenc.c must not be built with -ffast-math: its float sums are the reference's"
#endif

#define MAX_CH 8
#define MAX_LPC 32
#define MAX_FIXED 4
#define MAX_PO 15                      /* the most partitions' order the format codes */
#define RICE_ESC 15                    /* the Rice parameter that escapes, 4-bit parameters */
#define RICE2_ESC 31                   /* the same, 5-bit parameters (streams of more than 16 bits) */

/* the hot loops, built for the machine at hand where the compiler can (integer arithmetic, and float sums whose order a
 * wider vector does not change: the same bits from every clone) */
#if defined(__GNUC__) && defined(__x86_64__) && defined(__linux__) && !defined(VG_FLACX_NO_CLONES)
#define VG_FLACX_HOT __attribute__((target_clones("avx2", "default")))
#else
#define VG_FLACX_HOT
#endif

static inline uint32_t ilog2_32(uint32_t v) { return 31u - (uint32_t)__builtin_clz(v); }
static inline uint32_t ilog2_64(uint64_t v) { return 63u - (uint32_t)__builtin_clzll(v); }
static inline uint32_t umin(uint32_t a, uint32_t b) { return a < b ? a : b; }
static inline uint32_t umax(uint32_t a, uint32_t b) { return a > b ? a : b; }
/* bits a signed value needs (two's complement) */
static uint32_t silog2(int64_t v) {
    if (v == 0) return 0;
    if (v == -1) return 2;
    v = v < 0 ? -(v + 1) : v;
    return ilog2_64((uint64_t)v) + 2;
}

/* ================================================================================================ the bit writer */

typedef struct { uint8_t *b; size_t n, cap; uint64_t acc; unsigned bits; int bad; } BitW;

static int bw_room(BitW *w, size_t more) {
    if (w->n + more <= w->cap) return 1;
    size_t cap = w->cap ? w->cap : 4096;
    while (cap < w->n + more) cap *= 2;
    uint8_t *b = (uint8_t *)realloc(w->b, cap);
    if (!b) { w->bad = 1; return 0; }
    w->b = b; w->cap = cap;
    return 1;
}
/* the low nb bits of v (nb <= 32) */
static inline void bw_put(BitW *w, uint32_t v, unsigned nb) {
    if (!nb) return;
    w->acc = (w->acc << nb) | (nb == 32 ? v : (v & ((1u << nb) - 1)));
    w->bits += nb;
    if (w->bits >= 32) {
        if (w->n + 4 > w->cap && !bw_room(w, 4)) { w->bits -= 32; return; }
        const uint32_t o = (uint32_t)(w->acc >> (w->bits - 32));
        w->b[w->n] = (uint8_t)(o >> 24); w->b[w->n + 1] = (uint8_t)(o >> 16); w->b[w->n + 2] = (uint8_t)(o >> 8); w->b[w->n + 3] = (uint8_t)o;
        w->n += 4; w->bits -= 32;
    }
}
static inline void bw_put64(BitW *w, uint64_t v, unsigned nb) {             /* nb <= 64 */
    if (nb > 32) { bw_put(w, (uint32_t)(v >> 32), nb - 32); bw_put(w, (uint32_t)v, 32); }
    else bw_put(w, (uint32_t)v, nb);
}
static inline void bw_unary(BitW *w, uint32_t q) {                          /* q zeros, then a one */
    while (q >= 32) { bw_put(w, 0, 32); q -= 32; }
    bw_put(w, 1, q + 1);
}
static void bw_flush(BitW *w) {                                             /* zero bits to a byte, all bytes out */
    if (w->bits & 7) bw_put(w, 0, 8 - (w->bits & 7));
    if (!bw_room(w, 4)) return;
    while (w->bits) { w->b[w->n++] = (uint8_t)(w->acc >> (w->bits - 8)); w->bits -= 8; }
}
static void bw_utf8(BitW *w, uint32_t v) {                                  /* v < 2^31 */
    if (v < 0x80) { bw_put(w, v, 8); return; }
    int k = v < 0x800 ? 1 : v < 0x10000 ? 2 : v < 0x200000 ? 3 : v < 0x4000000 ? 4 : 5;
    static const uint32_t lead[6] = { 0, 0xC0, 0xE0, 0xF0, 0xF8, 0xFC };
    bw_put(w, lead[k] | (v >> (6 * k)), 8);
    for (int i = k - 1; i >= 0; --i) bw_put(w, 0x80 | ((v >> (6 * i)) & 0x3F), 8);
}
/* residuals folded to unsigned (2r, or -2r-1) and Rice-coded with parameter k */
static void bw_rice_block(BitW *w, const int32_t *r, uint32_t n, unsigned k) {
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t u = ((uint32_t)r[i] << 1) ^ (uint32_t)(r[i] >> 31);
        const uint32_t q = u >> k;
        if (q < 32 - k) bw_put(w, (1u << k) | (u & ((1u << k) - 1)), q + k + 1);
        else { bw_unary(w, q); bw_put(w, u, k); }
    }
}

/* ================================================================================================ windows */

/* libFLAC's tukey(p) of L points, 0 < p < 1 (the levels' 0.5, 0.25 and 1/6): a rectangle whose ends are halves of a Hann
 * window, as compiled: Np = (int)(L * 0.5 * p) - 1, each end point (1 - cosf(n * pi / Np)) * 0.5 */
static void window_tukey(float *win, int32_t L, float p) {
    const int32_t Np = (int32_t)((float)L * 0.5f * p) - 1;
    for (int32_t n = 0; n < L; ++n) win[n] = 1.0f;
    if (Np > 0)
        for (int32_t n = 0; n <= Np; ++n) {
            win[n] = (1.0f - flacx_cosf((float)((double)n * 3.14159265358979323846 / (double)Np))) * 0.5f;
            win[L - Np - 1 + n] = (1.0f - flacx_cosf((float)((double)(n + Np) * 3.14159265358979323846 / (double)Np))) * 0.5f;
        }
}

/* Windows depend only on L and p: the first 16 asked for are kept for the process (published once, never changed or
 * freed); any other is made into the frame's own buffer. */
typedef struct { int state; int32_t L; float p; float *w; } WinSlot;     /* state: 0 free, 1 being made, 2 ready */
static WinSlot g_win[16];
static const float *window_get(int32_t L, float p, float *own) {
    for (unsigned i = 0; i < 16; ++i) {
        const int st = __atomic_load_n(&g_win[i].state, __ATOMIC_ACQUIRE);
        if (st == 2 && g_win[i].L == L && g_win[i].p == p) return g_win[i].w;
        if (st == 0) {
            int expect = 0;
            if (!__atomic_compare_exchange_n(&g_win[i].state, &expect, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) continue;
            float *w = (float *)malloc(sizeof(float) * (size_t)L);
            if (!w) { __atomic_store_n(&g_win[i].state, 0, __ATOMIC_RELEASE); break; }
            window_tukey(w, L, p);
            g_win[i].L = L; g_win[i].p = p; g_win[i].w = w;
            __atomic_store_n(&g_win[i].state, 2, __ATOMIC_RELEASE);
            return w;
        }
    }
    window_tukey(own, L, p);
    return own;
}

/* ================================================================================================ the fixed predictors */

#define LN2 0x1.62e42fefa39efp-1               /* M_LN2 */
#define INV_LN2 0x1.71547652b82fep0            /* (1/M_LN2: the reference multiplies by it) */
#define HALF_INV_LN2 0x1.71547652b82fep-1      /* (0.5/M_LN2) */

static inline float fixed_rbps(uint64_t te, uint32_t len) {
    return te > 0 ? (float)(flacx_log((double)te * LN2 / (double)len) * INV_LN2) : 0.0f;
}
static uint32_t pick_lowest(uint64_t e0, uint64_t e1, uint64_t e2, uint64_t e3, uint64_t e4) {   /* lower order on a tie */
    uint64_t m = e4;
    if (e3 < m) m = e3;
    if (e2 < m) m = e2;
    if (e1 < m) m = e1;
    if (e0 <= m) return 0;
    m = e4; if (e3 < m) m = e3; if (e2 < m) m = e2;
    if (e1 <= m) return 1;
    m = e4 < e3 ? e4 : e3;
    if (e2 <= m) return 2;
    return e3 <= e4 ? 3 : 4;
}

/* libFLAC's SSSE3 guess (blocks whose errors fit 32 bits): four lanes of len/4 samples in 32-bit arithmetic, the last
 * few samples after them; sums wrap at 2^32 */
VG_FLACX_HOT static uint32_t fixed_guess_ssse3(const int32_t *d, uint32_t len, float rbps[5]) {
    const int32_t q = (int32_t)len / 4;
    uint32_t te[5][4] = { { 0 } };
    uint32_t p0[4], p1[4], p2[4], p3[4];
    for (int k = 0; k < 4; ++k) {
        const int32_t b = k * q;
        const uint32_t a1 = (uint32_t)d[b - 1], a2 = (uint32_t)d[b - 2], a3 = (uint32_t)d[b - 3], a4 = (uint32_t)d[b - 4];
        p0[k] = a1; p1[k] = a1 - a2; p2[k] = p1[k] - (a2 - a3); p3[k] = p2[k] - (a2 - 2u * a3 + a4);
    }
    for (int32_t i = 0; i < q; ++i)
        for (int k = 0; k < 4; ++k) {
            const uint32_t a = (uint32_t)d[i + k * q];
            uint32_t e = a, t;
            te[0][k] += (int32_t)e < 0 ? 0u - e : e;
            t = e - p0[k]; p0[k] = e; e = t; te[1][k] += (int32_t)e < 0 ? 0u - e : e;
            t = e - p1[k]; p1[k] = e; e = t; te[2][k] += (int32_t)e < 0 ? 0u - e : e;
            t = e - p2[k]; p2[k] = e; e = t; te[3][k] += (int32_t)e < 0 ? 0u - e : e;
            t = e - p3[k]; p3[k] = e; e = t; te[4][k] += (int32_t)e < 0 ? 0u - e : e;
        }
    uint32_t tot[5];
    for (int o = 0; o < 5; ++o) tot[o] = te[o][0] + te[o][1] + te[o][2] + te[o][3];
    int32_t i = q * 4;
    if (len % 4 > 0) {
        uint32_t l0 = (uint32_t)d[i - 1], l1 = (uint32_t)d[i - 1] - (uint32_t)d[i - 2];
        uint32_t l2 = l1 - ((uint32_t)d[i - 2] - (uint32_t)d[i - 3]);
        uint32_t l3 = l2 - ((uint32_t)d[i - 2] - 2u * (uint32_t)d[i - 3] + (uint32_t)d[i - 4]);
        for (; i < (int32_t)len; ++i) {
            uint32_t e = (uint32_t)d[i], s;
            tot[0] += (int32_t)e < 0 ? 0u - e : e; s = e;
            e -= l0; tot[1] += (int32_t)e < 0 ? 0u - e : e; l0 = s; s = e;
            e -= l1; tot[2] += (int32_t)e < 0 ? 0u - e : e; l1 = s; s = e;
            e -= l2; tot[3] += (int32_t)e < 0 ? 0u - e : e; l2 = s; s = e;
            e -= l3; tot[4] += (int32_t)e < 0 ? 0u - e : e; l3 = s;
        }
    }
    const uint32_t order = pick_lowest(tot[0], tot[1], tot[2], tot[3], tot[4]);
    for (int o = 0; o < 5; ++o) rbps[o] = fixed_rbps(tot[o], len);
    return order;
}

/* libFLAC's AVX2 guess for blocks whose errors need 64 bits: lane k holds d[i + k*len/4] (k*len/4 rounded as the
 * routine rounds it), each lane primed from the four samples before k*(len/4); the samples after the lanes are left out */
VG_FLACX_HOT static uint32_t fixed_guess_wide_avx2(const int32_t *d, uint32_t len, float rbps[5]) {
    const int32_t q = (int32_t)len / 4;
    int64_t p0[4], p1[4], p2[4], p3[4], t0[4] = { 0 }, t1[4] = { 0 }, t2[4] = { 0 }, t3[4] = { 0 }, t4[4] = { 0 };
    for (int k = 0; k < 4; ++k) {
        const int32_t b = k * q;
        p0[k] = d[b - 1];
        p1[k] = (int32_t)((uint32_t)d[b - 1] - (uint32_t)d[b - 2]);
        p2[k] = p1[k] - (int32_t)((uint32_t)d[b - 2] - (uint32_t)d[b - 3]);
        p3[k] = p2[k] - (int32_t)((uint32_t)d[b - 2] - 2u * (uint32_t)d[b - 3] + (uint32_t)d[b - 4]);
    }
    const int32_t *l0 = d, *l1 = d + len / 4, *l2 = d + 2 * len / 4, *l3 = d + 3 * len / 4;
#if defined(__GNUC__)
    {   typedef int64_t vl4 __attribute__((vector_size(32)));
        vl4 P0 = { p0[0], p0[1], p0[2], p0[3] }, P1 = { p1[0], p1[1], p1[2], p1[3] }, P2 = { p2[0], p2[1], p2[2], p2[3] }, P3 = { p3[0], p3[1], p3[2], p3[3] };
        vl4 T0 = { 0 }, T1 = { 0 }, T2 = { 0 }, T3 = { 0 }, T4 = { 0 };
#define VABS(x) (((x) ^ ((x) < 0)) - ((x) < 0))                    /* (a lane's compare is 0 or -1) */
        for (int32_t i = 0; i < q; ++i) {
            const vl4 e0 = { l0[i], l1[i], l2[i], l3[i] }, e1 = e0 - P0, e2 = e1 - P1, e3 = e2 - P2, e4 = e3 - P3;
            P0 = e0; P1 = e1; P2 = e2; P3 = e3;
            T0 += VABS(e0); T1 += VABS(e1); T2 += VABS(e2); T3 += VABS(e3); T4 += VABS(e4);
        }
#undef VABS
        for (int k = 0; k < 4; ++k) { t0[k] = T0[k]; t1[k] = T1[k]; t2[k] = T2[k]; t3[k] = T3[k]; t4[k] = T4[k]; }
    }
#else
    for (int32_t i = 0; i < q; ++i) {
        const int64_t a[4] = { l0[i], l1[i], l2[i], l3[i] };
        for (int k = 0; k < 4; ++k) {                                    /* (wrapping 64-bit sums, as the routine's) */
            const int64_t e0 = a[k], e1 = e0 - p0[k], e2 = e1 - p1[k], e3 = e2 - p2[k], e4 = e3 - p3[k];
            p0[k] = e0; p1[k] = e1; p2[k] = e2; p3[k] = e3;
            t0[k] = (int64_t)((uint64_t)t0[k] + (uint64_t)(e0 < 0 ? -e0 : e0));
            t1[k] = (int64_t)((uint64_t)t1[k] + (uint64_t)(e1 < 0 ? -e1 : e1));
            t2[k] = (int64_t)((uint64_t)t2[k] + (uint64_t)(e2 < 0 ? -e2 : e2));
            t3[k] = (int64_t)((uint64_t)t3[k] + (uint64_t)(e3 < 0 ? -e3 : e3));
            t4[k] = (int64_t)((uint64_t)t4[k] + (uint64_t)(e4 < 0 ? -e4 : e4));
        }
    }
#endif
    uint64_t tot[5] = { 0 };
    for (int k = 0; k < 4; ++k) { tot[0] += (uint64_t)t0[k]; tot[1] += (uint64_t)t1[k]; tot[2] += (uint64_t)t2[k]; tot[3] += (uint64_t)t3[k]; tot[4] += (uint64_t)t4[k]; }
    const uint32_t order = pick_lowest(tot[0], tot[1], tot[2], tot[3], tot[4]);
    for (int o = 0; o < 5; ++o) rbps[o] = fixed_rbps(tot[o], len);
    return order;
}

/* libFLAC's AVX2 guess for 28- to 32-bit subframes: the four samples before, the four lanes, then the tail; an order
 * any of whose residuals needs more than 31 bits is out (its estimate 34 bits) */
VG_FLACX_HOT static uint32_t fixed_guess_limit_avx2(const int32_t *d, uint32_t len, float rbps[5]) {
    uint64_t tot[5] = { 0 }, sh[5] = { 0 };
    for (int32_t i = -4; i < 0; ++i) {
        const int64_t x0 = d[i];
        const uint64_t e0 = (uint64_t)(x0 < 0 ? -x0 : x0);
        uint64_t e1 = 0, e2 = 0, e3 = 0;
        if (i > -4) { const int64_t v = (int64_t)d[i] - d[i - 1]; e1 = (uint64_t)(v < 0 ? -v : v); }
        if (i > -3) { const int64_t v = (int64_t)d[i] - 2 * (int64_t)d[i - 1] + d[i - 2]; e2 = (uint64_t)(v < 0 ? -v : v); }
        if (i > -2) { const int64_t v = (int64_t)d[i] - 3 * (int64_t)d[i - 1] + 3 * (int64_t)d[i - 2] - d[i - 3]; e3 = (uint64_t)(v < 0 ? -v : v); }
        tot[0] += e0; tot[1] += e1; tot[2] += e2; tot[3] += e3;
        sh[0] |= e0; sh[1] |= e1; sh[2] |= e2; sh[3] |= e3;
    }
    const int32_t q = (int32_t)len / 4;
    int64_t p0[4], p1[4], p2[4], p3[4];
    for (int k = 0; k < 4; ++k) {
        const int32_t b = k * q;
        p0[k] = d[b - 1];
        p1[k] = (int64_t)d[b - 1] - d[b - 2];
        p2[k] = p1[k] - ((int64_t)d[b - 2] - d[b - 3]);
        p3[k] = p2[k] - ((int64_t)d[b - 2] - 2 * (int64_t)d[b - 3] + d[b - 4]);
    }
    const uint32_t off[4] = { 0, len / 4, 2 * len / 4, 3 * len / 4 };
    uint64_t te[5][4] = { { 0 } }, ts[5][4] = { { 0 } };
    for (int32_t i = 0; i < q; ++i)
        for (int k = 0; k < 4; ++k) {
            int64_t e = d[(uint32_t)i + off[k]], t;
            uint64_t a = (uint64_t)(e < 0 ? -e : e); te[0][k] += a; ts[0][k] |= a;
            t = e - p0[k]; p0[k] = e; e = t; a = (uint64_t)(e < 0 ? -e : e); te[1][k] += a; ts[1][k] |= a;
            t = e - p1[k]; p1[k] = e; e = t; a = (uint64_t)(e < 0 ? -e : e); te[2][k] += a; ts[2][k] |= a;
            t = e - p2[k]; p2[k] = e; e = t; a = (uint64_t)(e < 0 ? -e : e); te[3][k] += a; ts[3][k] |= a;
            t = e - p3[k]; p3[k] = e; e = t; a = (uint64_t)(e < 0 ? -e : e); te[4][k] += a; ts[4][k] |= a;
        }
    for (int o = 0; o < 5; ++o) { tot[o] += te[o][0] + te[o][1] + te[o][2] + te[o][3]; sh[o] |= ts[o][0] | ts[o][1] | ts[o][2] | ts[o][3]; }
    for (int32_t i = q * 4; i < (int32_t)len; ++i) {
        const int64_t v0 = d[i], v1 = (int64_t)d[i] - d[i - 1], v2 = (int64_t)d[i] - 2 * (int64_t)d[i - 1] + d[i - 2];
        const int64_t v3 = (int64_t)d[i] - 3 * (int64_t)d[i - 1] + 3 * (int64_t)d[i - 2] - d[i - 3];
        const int64_t v4 = (int64_t)d[i] - 4 * (int64_t)d[i - 1] + 6 * (int64_t)d[i - 2] - 4 * (int64_t)d[i - 3] + d[i - 4];
        const uint64_t e[5] = { (uint64_t)(v0 < 0 ? -v0 : v0), (uint64_t)(v1 < 0 ? -v1 : v1), (uint64_t)(v2 < 0 ? -v2 : v2),
                                (uint64_t)(v3 < 0 ? -v3 : v3), (uint64_t)(v4 < 0 ? -v4 : v4) };
        for (int o = 0; o < 5; ++o) { tot[o] += e[o]; sh[o] |= e[o]; }
    }
    uint64_t smallest = UINT64_MAX; uint32_t order = 0;
    for (uint32_t o = 0; o < 5; ++o) {
        if (sh[o] <= INT32_MAX) {
            if (tot[o] < smallest) { order = o; smallest = tot[o]; }
            rbps[o] = fixed_rbps(tot[o], len);
        } else rbps[o] = 34.0f;
    }
    return order;
}

/* libFLAC's C guess for 33-bit subframes (a 32-bit stream's side): an estimate only for each order that improves on the
 * ones before it, 34 bits for the others */
static uint32_t fixed_guess_limit_33bit(const int64_t *d, uint32_t len, float rbps[5]) {
    uint64_t tot[5] = { 0 }; int valid[5] = { 1, 1, 1, 1, 1 };
    for (int32_t i = -4; i < (int32_t)len; ++i) {
        int64_t v[5] = { d[i], 0, 0, 0, 0 };
        uint64_t e[5];
        if (i > -4) v[1] = d[i] - d[i - 1];
        if (i > -3) v[2] = d[i] - 2 * d[i - 1] + d[i - 2];
        if (i > -2) v[3] = d[i] - 3 * d[i - 1] + 3 * d[i - 2] - d[i - 3];
        if (i > -1) v[4] = d[i] - 4 * d[i - 1] + 6 * d[i - 2] - 4 * d[i - 3] + d[i - 4];
        for (int o = 0; o < 5; ++o) {
            e[o] = (uint64_t)(v[o] < 0 ? -v[o] : v[o]);
            tot[o] += e[o];
            if (e[o] > INT32_MAX) valid[o] = 0;
        }
    }
    uint64_t smallest = UINT64_MAX; uint32_t order = 0;
    for (uint32_t o = 0; o < 5; ++o) {
        if (valid[o] && tot[o] < smallest) { order = o; smallest = tot[o]; rbps[o] = fixed_rbps(tot[o], len); }
        else rbps[o] = 34.0f;
    }
    return order;
}

VG_FLACX_HOT static void fixed_residual(const int32_t *restrict d, uint32_t len, uint32_t order, int32_t *restrict res) {   /* bps + order <= 32 */
    const int32_t n = (int32_t)len;
    switch (order) {
        case 0: memcpy(res, d, sizeof(int32_t) * len); break;
        case 1: for (int32_t i = 0; i < n; ++i) res[i] = d[i] - d[i - 1]; break;
        case 2: for (int32_t i = 0; i < n; ++i) res[i] = d[i] - 2 * d[i - 1] + d[i - 2]; break;
        case 3: for (int32_t i = 0; i < n; ++i) res[i] = d[i] - 3 * d[i - 1] + 3 * d[i - 2] - d[i - 3]; break;
        default: for (int32_t i = 0; i < n; ++i) res[i] = d[i] - 4 * d[i - 1] + 6 * d[i - 2] - 4 * d[i - 3] + d[i - 4]; break;
    }
}
static void fixed_residual_wide(const int32_t *d, uint32_t len, uint32_t order, int32_t *res) {
    const int32_t n = (int32_t)len;
    for (int32_t i = 0; i < n; ++i) {
        int64_t v;
        switch (order) {
            case 0: v = d[i]; break;
            case 1: v = (int64_t)d[i] - d[i - 1]; break;
            case 2: v = (int64_t)d[i] - 2 * (int64_t)d[i - 1] + d[i - 2]; break;
            case 3: v = (int64_t)d[i] - 3 * (int64_t)d[i - 1] + 3 * (int64_t)d[i - 2] - d[i - 3]; break;
            default: v = (int64_t)d[i] - 4 * (int64_t)d[i - 1] + 6 * (int64_t)d[i - 2] - 4 * (int64_t)d[i - 3] + d[i - 4]; break;
        }
        res[i] = (int32_t)(uint32_t)(uint64_t)v;
    }
}
static void fixed_residual_33bit(const int64_t *d, uint32_t len, uint32_t order, int32_t *res) {
    const int32_t n = (int32_t)len;
    for (int32_t i = 0; i < n; ++i) {
        int64_t v;
        switch (order) {
            case 0: v = d[i]; break;
            case 1: v = d[i] - d[i - 1]; break;
            case 2: v = d[i] - 2 * d[i - 1] + d[i - 2]; break;
            case 3: v = d[i] - 3 * d[i - 1] + 3 * d[i - 2] - d[i - 3]; break;
            default: v = d[i] - 4 * d[i - 1] + 6 * d[i - 2] - 4 * d[i - 3] + d[i - 4]; break;
        }
        res[i] = (int32_t)(uint32_t)(uint64_t)v;
    }
}

/* ================================================================================================ linear prediction */

/* autoc[j] = sum over i of d[i] * d[i-j], i in order, for j < lag (each product exact in double, so a fused multiply-add
 * and a multiply then an add give the same sums). As libFLAC's routines: MAXLAG lags at once, side by side in registers
 * (vectors of 4 lags: rv[m] is lag MAXLAG-1-m, so the samples load forwards); each lag's sum keeps its order */
#if defined(__GNUC__)
typedef float vf4 __attribute__((vector_size(16)));
typedef double vd4 __attribute__((vector_size(32)));
typedef int32_t vi8 __attribute__((vector_size(32)));
#define VD4(x) ((vd4){ (x), (x), (x), (x) })
#define UNROLL _Pragma("GCC unroll 16")
#define AUTOC_BODY(V) do { \
    enum { M = 4 * (V) }; \
    double ac[M]; \
    for (int j = 0; j < M; ++j) ac[j] = 0.0; \
    const uint32_t warm = len < M ? len : M; \
    for (uint32_t i = 0; i < warm; ++i) { const double di = d[i]; for (uint32_t j = 0; j <= i; ++j) ac[j] += di * (double)d[i - j]; } \
    vd4 r[V]; \
    UNROLL for (int v = 0; v < (V); ++v) r[v] = (vd4){ ac[M - 1 - 4 * v], ac[M - 2 - 4 * v], ac[M - 3 - 4 * v], ac[M - 4 - 4 * v] }; \
    for (uint32_t i = M; i < len; ++i) { \
        const vd4 di = VD4((double)d[i]); const float *p = d + i - (M - 1); \
        UNROLL for (int v = 0; v < (V); ++v) { vf4 f_; memcpy(&f_, p + 4 * v, sizeof f_); r[v] += di * __builtin_convertvector(f_, vd4); } \
    } \
    for (uint32_t j = 0; j < lag; ++j) { const uint32_t m = M - 1 - j; autoc[j] = r[m / 4][m % 4]; } } while (0)
#else
#define AUTOC_BODY(V) do { \
    enum { M = 4 * (V) }; \
    double ac[M]; \
    for (int j = 0; j < M; ++j) ac[j] = 0.0; \
    for (uint32_t i = 0; i < len; ++i) { const double di = d[i]; for (uint32_t j = 0; j < M && j <= i; ++j) ac[j] += di * (double)d[i - j]; } \
    for (uint32_t j = 0; j < lag; ++j) autoc[j] = ac[j]; } while (0)
#endif
VG_FLACX_HOT static void lpc_autocorrelation(const float *restrict d, uint32_t len, uint32_t lag, double *restrict autoc) {
    if (lag <= 8) AUTOC_BODY(2);
    else if (lag <= 12) AUTOC_BODY(3);
    else if (lag <= 16) AUTOC_BODY(4);
    else AUTOC_BODY(9);
}
#undef AUTOC_BODY

/* Levinson-Durbin to *max_order (reduced where the error reaches 0): lp[i] the order i+1 predictor, err[i] its error */
static void lpc_coefficients(const double *autoc, uint32_t *max_order, float lp[][MAX_LPC], double *err_out) {
    double lpc[MAX_LPC], err = autoc[0];
    for (uint32_t i = 0; i < *max_order; ++i) {
        double r = -autoc[i + 1];
        for (uint32_t j = 0; j < i; ++j) r -= lpc[j] * autoc[i - j];
        r /= err;
        lpc[i] = r;
        uint32_t j;
        for (j = 0; j < (i >> 1); ++j) {
            const double tmp = lpc[j];
            lpc[j] += r * lpc[i - 1 - j];
            lpc[i - 1 - j] += r * tmp;
        }
        if (i & 1) lpc[j] = (r + 1.0) * lpc[j];                         /* (lpc[j] += lpc[j] * r, as compiled) */
        err *= (1.0 - r * r);
        for (j = 0; j <= i; ++j) lp[i][j] = (float)(-lpc[j]);
        err_out[i] = err;
        if (err == 0.0) { *max_order = i + 1; return; }
    }
}

/* the coefficients to `precision` bits and a shift: 0 done, 1 a shift below what the format codes, 2 all zero */
static int lpc_quantize(const float *lp, uint32_t order, uint32_t precision, int32_t *qlp, int *shift) {
    precision--;
    int32_t qmax = 1 << precision;
    const int32_t qmin = -qmax;
    qmax--;
    double cmax = 0.0;
    for (uint32_t i = 0; i < order; ++i) { const double d = fabs(lp[i]); if (d > cmax) cmax = d; }
    if (cmax <= 0.0) return 2;
    {
        int log2cmax;
        (void)frexp(cmax, &log2cmax);
        log2cmax--;
        *shift = (int)precision - log2cmax - 1;
        if (*shift > 15) *shift = 15;
        else if (*shift < -16) return 1;
    }
    if (*shift >= 0) {
        double error = 0.0;
        for (uint32_t i = 0; i < order; ++i) {
            error += (double)(lp[i] * (float)(1 << *shift));
            int32_t q = (int32_t)lround(error);
            if (q > qmax) q = qmax; else if (q < qmin) q = qmin;
            error -= q;
            qlp[i] = q;
        }
    } else {                                                             /* (rare: the coefficients scaled down) */
        const int nshift = -(*shift);
        double error = 0.0;
        for (uint32_t i = 0; i < order; ++i) {
            error += (double)(lp[i] / (float)(1 << nshift));
            int32_t q = (int32_t)lround(error);
            if (q > qmax) q = qmax; else if (q < qmin) q = qmin;
            error -= q;
            qlp[i] = q;
        }
        *shift = 0;
    }
    return 0;
}

static double lpc_expected_bits_scaled(double lpc_error, double error_scale) {
    if (lpc_error > 0.0) {
        const double bps = flacx_log(lpc_error * error_scale) * HALF_INV_LN2;
        return bps >= 0.0 ? bps : 0.0;
    }
    return lpc_error < 0.0 ? 1e32 : 0.0;
}
static double lpc_expected_bits(double lpc_error, uint32_t total_samples) {
    return lpc_expected_bits_scaled(lpc_error, 0.5 / (double)total_samples);
}
static uint32_t lpc_best_order(const double *lpc_error, uint32_t max_order, uint32_t total_samples, uint32_t overhead) {
    const double error_scale = 0.5 / (double)total_samples;
    uint32_t best = 0;
    double best_bits = 4294967295.0;
    for (uint32_t i = 0, order = 1; i < max_order; ++i, ++order) {
        const double bits = lpc_expected_bits_scaled(lpc_error[i], error_scale) * (double)(total_samples - order) + (double)(order * overhead);
        if (bits < best_bits) { best = i; best_bits = bits; }
    }
    return best + 1;
}

static uint64_t lpc_max_prediction_value(uint32_t bps, const int32_t *qlp, uint32_t order) {
    uint32_t abs_sum = 0;
    for (uint32_t i = 0; i < order; ++i) abs_sum += (uint32_t)(qlp[i] < 0 ? -(int64_t)qlp[i] : qlp[i]);
    return ((uint64_t)1 << (bps - 1)) * abs_sum;
}
static uint32_t lpc_max_prediction_bps(uint32_t bps, const int32_t *qlp, uint32_t order) {
    return silog2((int64_t)lpc_max_prediction_value(bps, qlp, order));
}
static uint32_t lpc_max_residual_bps(uint32_t bps, const int32_t *qlp, uint32_t order, int shift) {
    const uint64_t max_abs = (uint64_t)1 << (bps - 1);
    const uint64_t after = (uint64_t)(-1 * ((-1 * (int64_t)lpc_max_prediction_value(bps, qlp, order)) >> shift));
    return silog2((int64_t)(max_abs + after));
}

/* residual = d[i] - (sum of qlp[j] * d[i-1-j] >> shift), the sum fitting 32 bits (so any order of the integer sum): 8
 * residuals at once, then one at a time */
#define LPC_RES32(ORDER) do { \
    for (; i < n; ++i) { \
        int32_t sum = 0; \
        for (int j = 0; j < (ORDER); ++j) sum += q[j] * d[i - 1 - j]; \
        res[i] = d[i] - (sum >> shift); \
    } } while (0)
#if defined(__GNUC__)
#define LPC_RES32V(ORDER) do { \
    for (; i + 8 <= n; i += 8) { \
        vi8 sum = { 0 }, x_; \
        UNROLL for (int j = 0; j < (ORDER); ++j) { memcpy(&x_, d + i - 1 - j, sizeof x_); sum += q[j] * x_; } \
        memcpy(&x_, d + i, sizeof x_); \
        x_ -= sum >> shift; \
        memcpy(res + i, &x_, sizeof x_); \
    } \
    LPC_RES32(ORDER); } while (0)
#else
#define LPC_RES32V(ORDER) LPC_RES32(ORDER)
#endif
VG_FLACX_HOT static void lpc_residual32(const int32_t *restrict d, uint32_t len, const int32_t *restrict qlp, uint32_t order, int shift, int32_t *restrict res) {
    const int32_t n = (int32_t)len;
    int32_t q[MAX_LPC], i = 0;
    for (uint32_t j = 0; j < order; ++j) q[j] = qlp[j];
    switch (order) {
        case 1: LPC_RES32V(1); break;   case 2: LPC_RES32V(2); break;   case 3: LPC_RES32V(3); break;   case 4: LPC_RES32V(4); break;
        case 5: LPC_RES32V(5); break;   case 6: LPC_RES32V(6); break;   case 7: LPC_RES32V(7); break;   case 8: LPC_RES32V(8); break;
        case 9: LPC_RES32V(9); break;   case 10: LPC_RES32V(10); break; case 11: LPC_RES32V(11); break; case 12: LPC_RES32V(12); break;
        default: LPC_RES32V((int)order); break;
    }
}
#undef LPC_RES32
#undef LPC_RES32V
static void lpc_residual64(const int32_t *d, uint32_t len, const int32_t *qlp, uint32_t order, int shift, int32_t *res) {
    for (int32_t i = 0; i < (int32_t)len; ++i) {
        int64_t sum = 0;
        for (uint32_t j = 0; j < order; ++j) sum += qlp[j] * (int64_t)d[i - 1 - (int32_t)j];
        res[i] = (int32_t)(uint32_t)(uint64_t)((int64_t)d[i] - (sum >> shift));
    }
}
/* 0: a residual would not fit 32 bits (or would be -2^31) */
static int lpc_residual_limit(const int32_t *d, uint32_t len, const int32_t *qlp, uint32_t order, int shift, int32_t *res) {
    for (int32_t i = 0; i < (int32_t)len; ++i) {
        int64_t sum = 0;
        for (uint32_t j = 0; j < order; ++j) sum += qlp[j] * (int64_t)d[i - 1 - (int32_t)j];
        const int64_t r = d[i] - (sum >> shift);
        if (r <= INT32_MIN || r > INT32_MAX) return 0;
        res[i] = (int32_t)r;
    }
    return 1;
}
static int lpc_residual_limit33(const int64_t *d, uint32_t len, const int32_t *qlp, uint32_t order, int shift, int32_t *res) {
    for (int32_t i = 0; i < (int32_t)len; ++i) {
        int64_t sum = 0;
        for (uint32_t j = 0; j < order; ++j) sum += qlp[j] * d[i - 1 - (int32_t)j];
        const int64_t r = d[i] - (sum >> shift);
        if (r <= INT32_MIN || r > INT32_MAX) return 0;
        res[i] = (int32_t)r;
    }
    return 1;
}

/* ================================================================================================ the residual's coding */

/* partition sums of |residual| at max_po, then merged down to min_po; 32-bit sums (wrapping) when they surely fit */
VG_FLACX_HOT static void partition_sums(const int32_t *restrict res, uint64_t *sums, uint32_t n_res, uint32_t order, uint32_t min_po, uint32_t max_po, uint32_t bps) {
    const uint32_t dps = (n_res + order) >> max_po;
    uint32_t parts = 1u << max_po;
    const uint32_t threshold = 32 - ilog2_32(dps);
    uint32_t end = (uint32_t)(-(int32_t)order), s = 0;
    if (bps + 4 < threshold) {
        for (uint32_t p = 0; p < parts; ++p) {
            uint32_t sum = 0;
            end += dps;
            for (; s < end; ++s) sum += res[s] < 0 ? 0u - (uint32_t)res[s] : (uint32_t)res[s];
            sums[p] = sum;
        }
    } else {
        for (uint32_t p = 0; p < parts; ++p) {
            uint64_t sum = 0;
            end += dps;
            for (; s < end; ++s) sum += res[s] < 0 ? 0u - (uint32_t)res[s] : (uint32_t)res[s];
            sums[p] = sum;
        }
    }
    uint32_t from = 0, to = parts;
    for (int po = (int)max_po - 1; po >= (int)min_po; --po) {
        parts >>= 1;
        for (uint32_t i = 0; i < parts; ++i) { sums[to++] = sums[from] + sums[from + 1]; from += 2; }
    }
}

/* Rice parameters of one partition order from the sums: 0 when partition 0 holds no residual */
static int rice_params(const uint64_t *sums, uint32_t n_res, uint32_t order, uint32_t limit, uint32_t po, uint32_t *params, uint32_t *bits) {
    uint32_t total = 2 + 4;                                              /* coding method, partition order */
    const uint32_t parts = 1u << po, base = (n_res + order) >> po;
    const uint32_t div_base = 0x40000 / base;
    uint32_t best_k = 0;                                                 /* (not reset between partitions: as libFLAC) */
    for (uint32_t p = 0; p < parts; ++p) {
        uint32_t ps = base, div;
        if (p > 0) div = div_base;
        else {
            if (ps <= order) return 0;
            ps -= order;
            div = 0x40000 / ps;
        }
        const uint64_t mean = sums[p];
        uint32_t k;
        if (mean < 2 || (((mean - 1) * div) >> 18) == 0) k = 0;
        else k = ilog2_64(((mean - 1) * div) >> 18) + 1;
        if (k >= limit) k = limit - 1;
        const uint64_t est = 4 + (uint64_t)(1 + k) * ps + (k ? (mean >> (k - 1)) : (mean << 1)) - (ps >> 1);
        uint32_t best_bits = UINT32_MAX;
        const uint32_t pbits = (uint32_t)(est < UINT32_MAX ? est : UINT32_MAX);
        if (pbits < best_bits) { best_k = k; best_bits = pbits; }
        params[p] = best_k;
        if (best_bits < UINT32_MAX - total) total += best_bits; else total = UINT32_MAX;
    }
    *bits = total;
    return 1;
}

typedef struct { uint32_t order; int rice2; uint32_t *params; } Rice;

/* the best partition order (from max down; a later one only when smaller) and its parameters into *out */
static uint32_t best_partition(const int32_t *res, uint64_t *sums, uint32_t n_res, uint32_t order, uint32_t limit,
                               uint32_t min_po, uint32_t max_po, uint32_t bps, Rice *out, uint32_t *scratch) {
    const uint32_t blocksize = n_res + order;
    while (max_po > 0 && (blocksize >> max_po) <= order) max_po--;
    min_po = umin(min_po, max_po);
    partition_sums(res, sums, n_res, order, min_po, max_po, bps);
    uint32_t best_bits = 0, best_po = 0, sum = 0;
    uint32_t *cand = scratch, *best = scratch + (1u << max_po);
    for (int po = (int)max_po; po >= (int)min_po; --po) {
        uint32_t bits;
        if (!rice_params(sums + sum, n_res, order, limit, (uint32_t)po, cand, &bits)) break;
        sum += 1u << po;
        if (best_bits == 0 || bits < best_bits) {
            best_bits = bits; best_po = (uint32_t)po;
            uint32_t *t = best; best = cand; cand = t;
        }
    }
    out->order = best_po;
    memcpy(out->params, best, sizeof(uint32_t) << best_po);
    out->rice2 = 0;
    for (uint32_t p = 0; p < (1u << best_po); ++p) if (out->params[p] >= RICE_ESC) { out->rice2 = 1; break; }
    return best_bits;
}

/* ================================================================================================ subframes */

enum { SUB_CONSTANT, SUB_VERBATIM, SUB_FIXED, SUB_LPC };
typedef struct {
    int type;
    uint32_t wasted;
    int64_t constant;
    uint32_t order, precision;                                           /* fixed and LPC order; LPC coefficient bits */
    int shift;
    int32_t qlp[MAX_LPC];
    int64_t warmup[MAX_LPC];
    const int32_t *residual;
    Rice *rice;
    const void *signal;                                                  /* VERBATIM: int32, or int64 at 33 bits */
} Sub;

typedef struct {
    /* settings */
    uint32_t channels, bps, rate, n, max_lpc, qlp_prec, min_po, max_po;
    int do_ms;
    float apod_p; int apod_parts;                                        /* tukey(p) when parts < 2, else subdivide_tukey */
    /* signals: 4 zero samples before each */
    int32_t *sig[MAX_CH], *ms[2];
    int64_t *side33;
    float *windowed, *own_window;
    int32_t *res[MAX_CH][2], *res_ms[2][2];
    Sub sub[MAX_CH][2], sub_ms[2][2];
    Rice rice_store[MAX_CH + 2][2];
    Rice *rice[MAX_CH][2], *rice_ms[2][2];
    uint32_t sub_bps[MAX_CH], sub_bps_ms[2], best[MAX_CH], best_ms[2], best_bits[MAX_CH], best_bits_ms[2];
    uint64_t *sums;
    uint32_t *scratch;
    float lp[MAX_LPC][MAX_LPC];
    void *block;                                                         /* (one allocation holds every array) */
} Enc;

static uint32_t wasted_bits32(int32_t *s, uint32_t n) {
    int32_t x = 0;
    for (uint32_t i = 0; i < n && !(x & 1); ++i) x |= s[i];
    uint32_t shift = 0;
    if (x != 0) for (; !(x & 1); ++shift) x >>= 1;
    if (shift > 0) for (uint32_t i = 0; i < n; ++i) s[i] >>= shift;
    return shift;
}
static uint32_t wasted_bits33(const int64_t *wide, int32_t *s, uint32_t n) {
    int64_t x = 0;
    for (uint32_t i = 0; i < n && !(x & 1); ++i) x |= wide[i];
    uint32_t shift = 0;
    if (x == 0) shift = 1;                                               /* (as libFLAC: a silent 33-bit side is shifted) */
    else for (; !(x & 1); ++shift) x >>= 1;
    if (shift > 0) for (uint32_t i = 0; i < n; ++i) s[i] = (int32_t)(wide[i] >> shift);
    return shift;
}

static uint32_t eval_verbatim(const void *signal, uint32_t n, uint32_t bps, Sub *s) {
    s->type = SUB_VERBATIM; s->signal = signal;
    return 1 + 6 + 1 + s->wasted + n * bps;
}
static uint32_t eval_constant(int64_t v, uint32_t bps, Sub *s) {
    s->type = SUB_CONSTANT; s->constant = v;
    return 1 + 6 + 1 + s->wasted + bps;
}
static uint32_t eval_fixed(Enc *e, const void *signal, int32_t *res, uint32_t bps, uint32_t order, uint32_t limit, Sub *s, Rice *rice) {
    const uint32_t n_res = e->n - order;
    if (bps + order <= 32) fixed_residual((const int32_t *)signal + order, n_res, order, res);
    else if (bps <= 32) fixed_residual_wide((const int32_t *)signal + order, n_res, order, res);
    else fixed_residual_33bit((const int64_t *)signal + order, n_res, order, res);
    s->type = SUB_FIXED; s->residual = res; s->rice = rice;
    const uint32_t rbits = best_partition(res, e->sums, n_res, order, limit, e->min_po, e->max_po, bps, rice, e->scratch);
    s->order = order;
    for (uint32_t i = 0; i < order; ++i) s->warmup[i] = bps <= 32 ? ((const int32_t *)signal)[i] : ((const int64_t *)signal)[i];
    uint32_t est = 1 + 6 + 1 + s->wasted + order * bps;
    return rbits < UINT32_MAX - est ? est + rbits : UINT32_MAX;
}
static uint32_t eval_lpc(Enc *e, const void *signal, int32_t *res, const float *lp, uint32_t bps, uint32_t order, uint32_t prec,
                         uint32_t limit, Sub *s, Rice *rice) {
    int32_t qlp[MAX_LPC] = { 0 };
    int shift;
    const uint32_t n_res = e->n - order;
    if (bps <= 17) prec = umin(prec, 32 - bps - ilog2_32(order));
    if (lpc_quantize(lp, order, prec, qlp, &shift) != 0) return 0;
    if (lpc_max_residual_bps(bps, qlp, order, shift) > 32) {
        if (bps <= 32) { if (!lpc_residual_limit((const int32_t *)signal + order, n_res, qlp, order, shift, res)) return 0; }
        else if (!lpc_residual_limit33((const int64_t *)signal + order, n_res, qlp, order, shift, res)) return 0;
    } else if (lpc_max_prediction_bps(bps, qlp, order) <= 32)
        lpc_residual32((const int32_t *)signal + order, n_res, qlp, order, shift, res);
    else
        lpc_residual64((const int32_t *)signal + order, n_res, qlp, order, shift, res);
    s->type = SUB_LPC; s->residual = res; s->rice = rice;
    const uint32_t rbits = best_partition(res, e->sums, n_res, order, limit, e->min_po, e->max_po, bps, rice, e->scratch);
    s->order = order; s->precision = prec; s->shift = shift;
    memcpy(s->qlp, qlp, sizeof qlp);
    for (uint32_t i = 0; i < order; ++i) s->warmup[i] = bps <= 32 ? ((const int32_t *)signal)[i] : ((const int64_t *)signal)[i];
    uint32_t est = 1 + 6 + 1 + s->wasted + 4 + 5 + order * (prec + bps);
    return rbits < UINT32_MAX - est ? est + rbits : UINT32_MAX;
}

/* libFLAC's walk through a subdivide_tukey(parts): the whole block, then at depth b its b partial windows (even c) and,
 * from depth 3, the punch-outs between them (odd c) */
typedef struct { uint32_t a, b, c; double autoc_root[MAX_LPC + 1], autoc[MAX_LPC + 1]; } Apod;
static void next_subdivide(int32_t parts, uint32_t *a, uint32_t *depth, uint32_t *part) {
    if (*depth == 2) {
        if (*part == 0) *part = 2;
        else { *part = 0; (*depth)++; }
    } else if (*part < 2 * *depth - 1) (*part)++;
    else { *part = 0; (*depth)++; }
    if (*depth > (uint32_t)parts) { (*a)++; *depth = 1; *part = 0; }
}
VG_FLACX_HOT static void window_full(float *restrict out, const int32_t *restrict in, const float *restrict win, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) out[i] = (float)in[i] * win[i];
}
static void window_partial(const int32_t *in, const float *win, float *out, uint32_t len, uint32_t part, uint32_t shift) {
    if (part + shift < len) {
        uint32_t i, j;
        for (i = 0; i < part; ++i) out[i] = (float)in[shift + i] * win[i];
        i = umin(i, len - part - shift);
        for (j = len - part; j < len; ++i, ++j) out[i] = (float)in[shift + i] * win[j];
        if (i < len) out[i] = 0.0f;
    }
}
/* 0: this window gives no predictor (a part too short, a silent window): the walk has moved on */
static int apply_apodization(Enc *e, Apod *st, const float *win, double *lpc_error, uint32_t *max_order, uint32_t bps,
                             const void *signal, uint32_t *guess) {
    const uint32_t n = e->n;
    if (st->b == 1) {
        if (bps <= 32) window_full(e->windowed, (const int32_t *)signal, win, n);
        else { const int64_t *s = (const int64_t *)signal; for (uint32_t i = 0; i < n; ++i) e->windowed[i] = (float)s[i] * win[i]; }
        lpc_autocorrelation(e->windowed, n, *max_order + 1, st->autoc);
        if (e->apod_parts >= 2) {
            memcpy(st->autoc_root, st->autoc, *max_order * sizeof(double));   /* (the last lag is not kept: as libFLAC) */
            st->b++;
        } else st->a++;
    } else {
        if (n / st->b <= MAX_LPC) { next_subdivide(e->apod_parts, &st->a, &st->b, &st->c); return 0; }
        if (!(st->c % 2)) {
            const uint32_t part = n / st->b / 2, shift = (st->c / 2 * n) / st->b;
            if (bps <= 32) window_partial((const int32_t *)signal, win, e->windowed, n, part, shift);
            else {                                                       /* (33-bit side: the same, from 64-bit samples) */
                const int64_t *in = (const int64_t *)signal; float *out = e->windowed;
                if (part + shift < n) {
                    uint32_t i, j;
                    for (i = 0; i < part; ++i) out[i] = (float)in[shift + i] * win[i];
                    i = umin(i, n - part - shift);
                    for (j = n - part; j < n; ++i, ++j) out[i] = (float)in[shift + i] * win[j];
                    if (i < n) out[i] = 0.0f;
                }
            }
            lpc_autocorrelation(e->windowed, n / st->b, *max_order + 1, st->autoc);
        } else
            for (uint32_t i = 0; i < *max_order; ++i) st->autoc[i] = st->autoc_root[i] - st->autoc[i];
        next_subdivide(e->apod_parts, &st->a, &st->b, &st->c);
    }
    if (st->autoc[0] == 0.0) return 0;
    lpc_coefficients(st->autoc, max_order, e->lp, lpc_error);
    *guess = lpc_best_order(lpc_error, *max_order, n, bps + e->qlp_prec);
    return 1;
}

static void process_subframe(Enc *e, uint32_t bps, const void *signal, Sub *sub[2], Rice *rice[2], int32_t *res[2],
                             uint32_t *best_out, uint32_t *bits_out) {
    const uint32_t n = e->n;
    const uint32_t limit = e->bps > 16 ? RICE2_ESC : RICE_ESC;
    float rbps[MAX_FIXED + 1];
    uint32_t best = 0, best_bits = eval_verbatim(signal, n, bps, sub[0]);
    if (n > MAX_FIXED) {
        uint32_t guess;
        int constant = 0;
        const int32_t *s32 = (const int32_t *)signal + MAX_FIXED;
        if (bps < 28) {
            if (bps + ilog2_32((n - MAX_FIXED) * 17) < 32) guess = fixed_guess_ssse3(s32, n - MAX_FIXED, rbps);
            else guess = fixed_guess_wide_avx2(s32, n - MAX_FIXED, rbps);
        } else if (bps <= 32) guess = fixed_guess_limit_avx2(s32, n - MAX_FIXED, rbps);
        else guess = fixed_guess_limit_33bit((const int64_t *)signal + MAX_FIXED, n - MAX_FIXED, rbps);
        if (rbps[1] == 0.0f) {                                           /* maybe all one value: check */
            constant = 1;
            if (bps <= 32) { const int32_t *s = (const int32_t *)signal; for (uint32_t i = 1; i < n; ++i) if (s[0] != s[i]) { constant = 0; break; } }
            else { const int64_t *s = (const int64_t *)signal; for (uint32_t i = 1; i < n; ++i) if (s[0] != s[i]) { constant = 0; break; } }
        }
        if (constant) {
            const int64_t v = bps <= 32 ? ((const int32_t *)signal)[0] : ((const int64_t *)signal)[0];
            const uint32_t c = eval_constant(v, bps, sub[!best]);
            if (c < best_bits) { best = !best; best_bits = c; }
        } else {
            const uint32_t order = guess;                                /* (<= 4 < n) */
            if (!(rbps[order] >= (float)bps)) {                          /* (a fixed predictor worth trying) */
                const uint32_t c = eval_fixed(e, signal, res[!best], bps, order, limit, sub[!best], rice[!best]);
                if (c < best_bits) { best = !best; best_bits = c; }
            }
            if (e->max_lpc > 0) {
                uint32_t max_lpc = e->max_lpc >= n ? n - 1 : e->max_lpc;
                if (max_lpc > 0) {
                    const float *win = window_get((int32_t)n, e->apod_p, e->own_window);
                    Apod st; st.a = 0; st.b = 1; st.c = 0;
                    double lpc_error[MAX_LPC];
                    while (win && st.a < 1) {
                        uint32_t max_this = max_lpc, g = 0;
                        if (!apply_apodization(e, &st, win, lpc_error, &max_this, bps, signal, &g)) continue;
                        const uint32_t lo = g;
                        const double expect = lpc_expected_bits(lpc_error[lo - 1], n - lo);
                        if (expect >= (double)bps) continue;
                        const uint32_t c = eval_lpc(e, signal, res[!best], e->lp[lo - 1], bps, lo, e->qlp_prec, limit, sub[!best], rice[!best]);
                        if (c > 0 && c < best_bits) { best = !best; best_bits = c; }
                    }
                }
            }
        }
    }
    *best_out = best; *bits_out = best_bits;
}

/* ================================================================================================ the frame's bytes */

static void put_residual(BitW *w, const Sub *s, uint32_t n_res) {
    const Rice *r = s->rice;
    bw_put(w, r->rice2 ? 1 : 0, 2);
    bw_put(w, r->order, 4);
    const unsigned plen = r->rice2 ? 5 : 4;
    if (r->order == 0) { bw_put(w, r->params[0], plen); bw_rice_block(w, s->residual, n_res, r->params[0]); return; }
    const uint32_t dps = (n_res + s->order) >> r->order;
    uint32_t k = 0, k_last = 0;
    for (uint32_t p = 0; p < (1u << r->order); ++p) {
        k += p == 0 ? dps - s->order : dps;
        bw_put(w, r->params[p], plen);
        bw_rice_block(w, s->residual + k_last, k - k_last, r->params[p]);
        k_last = k;
    }
}
static void put_subframe(BitW *w, uint32_t n, uint32_t bps, const Sub *s) {
    const uint32_t wb = s->wasted ? 1 : 0;
    switch (s->type) {
        case SUB_CONSTANT: bw_put(w, 0x00 | wb, 8); break;
        case SUB_VERBATIM: bw_put(w, 0x02 | wb, 8); break;
        case SUB_FIXED: bw_put(w, 0x10 | (s->order << 1) | wb, 8); break;
        default: bw_put(w, 0x40 | ((s->order - 1) << 1) | wb, 8); break;
    }
    if (s->wasted) bw_unary(w, s->wasted - 1);
    switch (s->type) {
        case SUB_CONSTANT: bw_put64(w, (uint64_t)s->constant, bps); break;
        case SUB_VERBATIM:
            if (bps < 33) { const int32_t *v = (const int32_t *)s->signal; for (uint32_t i = 0; i < n; ++i) bw_put(w, (uint32_t)v[i], bps); }
            else { const int64_t *v = (const int64_t *)s->signal; for (uint32_t i = 0; i < n; ++i) bw_put64(w, (uint64_t)v[i], bps); }
            break;
        case SUB_FIXED:
            for (uint32_t i = 0; i < s->order; ++i) bw_put64(w, (uint64_t)s->warmup[i], bps);
            put_residual(w, s, n - s->order);
            break;
        default:
            for (uint32_t i = 0; i < s->order; ++i) bw_put64(w, (uint64_t)s->warmup[i], bps);
            bw_put(w, s->precision - 1, 4);
            bw_put(w, (uint32_t)s->shift, 5);
            for (uint32_t i = 0; i < s->order; ++i) bw_put(w, (uint32_t)s->qlp[i], s->precision);
            put_residual(w, s, n - s->order);
            break;
    }
}
static void put_header(BitW *w, const Enc *e, uint32_t assignment, uint32_t k) {
    uint32_t u, bs_hint = 0, sr_hint = 0;
    bw_put(w, 0x3FFE, 14); bw_put(w, 0, 1); bw_put(w, 0, 1);            /* sync, reserved, fixed block size */
    switch (e->n) {
        case 192: u = 1; break; case 576: u = 2; break; case 1152: u = 3; break; case 2304: u = 4; break; case 4608: u = 5; break;
        case 256: u = 8; break; case 512: u = 9; break; case 1024: u = 10; break; case 2048: u = 11; break; case 4096: u = 12; break;
        case 8192: u = 13; break; case 16384: u = 14; break; case 32768: u = 15; break;
        default: bs_hint = u = e->n <= 0x100 ? 6 : 7; break;
    }
    bw_put(w, u, 4);
    switch (e->rate) {
        case 88200: u = 1; break; case 176400: u = 2; break; case 192000: u = 3; break; case 8000: u = 4; break;
        case 16000: u = 5; break; case 22050: u = 6; break; case 24000: u = 7; break; case 32000: u = 8; break;
        case 44100: u = 9; break; case 48000: u = 10; break; case 96000: u = 11; break;
        default:
            if (e->rate <= 255000 && e->rate % 1000 == 0) sr_hint = u = 12;
            else if (e->rate <= 655350 && e->rate % 10 == 0) sr_hint = u = 14;
            else if (e->rate <= 0xffff) sr_hint = u = 13;
            else u = 0;
            break;
    }
    bw_put(w, u, 4);
    bw_put(w, assignment == 0 ? e->channels - 1 : 7 + assignment, 4);
    switch (e->bps) { case 8: u = 1; break; case 12: u = 2; break; case 16: u = 4; break; case 20: u = 5; break; case 24: u = 6; break; case 32: u = 7; break; default: u = 0; break; }
    bw_put(w, u, 3);
    bw_put(w, 0, 1);
    bw_utf8(w, k);
    if (bs_hint) bw_put(w, e->n - 1, bs_hint == 6 ? 8 : 16);
    if (sr_hint == 12) bw_put(w, e->rate / 1000, 8);
    else if (sr_hint == 13) bw_put(w, e->rate, 16);
    else if (sr_hint == 14) bw_put(w, e->rate / 10, 16);
    bw_flush(w);
    bw_put(w, flacx_crc8(w->b, w->n), 8);
}

/* ================================================================================================ one frame */

static const struct { int ms; uint32_t max_lpc, max_po; float p; int parts; } kLevels[9] = {
    { 0, 0, 3, 0.5f, 0 }, { 1, 0, 3, 0.5f, 0 }, { 1, 0, 3, 0.5f, 0 }, { 0, 6, 4, 0.5f, 0 }, { 1, 8, 4, 0.5f, 0 },
    { 1, 8, 5, 0.5f, 0 }, { 1, 8, 6, 0.5f, 2 }, { 1, 12, 6, 0.5f, 2 }, { 1, 12, 6, 0.5f, 3 } };

int FlacStepValid(const FlacStepCfg *c) {
    if (!c || c->level > 8 || c->level == 1 || c->level == 4) return 0;
    if (c->blocksize < 16 || c->blocksize > 65535 || c->channels < 1 || c->channels > 8 || c->bps < 4 || c->bps > 32) return 0;
    if (c->rate < 1 || c->rate > 655350) return 0;
    if (c->min_po < -1 || c->max_po < -1 || c->min_po > 15 || c->max_po > 15 || (c->min_po >= 0 && c->max_po >= 0 && c->min_po > c->max_po)) return 0;
    if ((c->min_po < 0) != (c->max_po < 0)) return 0;
    return 1;
}

static uint32_t qlp_precision(uint32_t bps, uint32_t bs) {                /* libFLAC's choice from the stream's settings */
    if (bps < 16) return umax(5, 2 + bps / 2);
    if (bps == 16) return bs <= 192 ? 7 : bs <= 384 ? 8 : bs <= 576 ? 9 : bs <= 1152 ? 10 : bs <= 2304 ? 11 : bs <= 4608 ? 12 : 13;
    return bs <= 384 ? 13 : bs <= 1152 ? 14 : 15;
}

/* every array of a frame in one allocation (nothing is read before it is written; the 4 samples before each signal are 0) */
static int enc_alloc(Enc *e) {
    const size_t n = e->n, pad = 5, ch = e->channels, parts = (size_t)1 << e->max_po;
    const size_t want = sizeof(int64_t) * (n + pad) + sizeof(uint64_t) * 2 * parts
                      + sizeof(int32_t) * ((ch + 2) * (n + pad) + (ch + 2) * 2 * n) + sizeof(float) * 2 * n
                      + sizeof(uint32_t) * (2 * parts + (ch + 2) * 2 * parts) + 64;
    uint8_t *m = (uint8_t *)malloc(want);
    if (!m) return 0;
    e->block = m;
    size_t at = 0;
#define TAKE(T, cnt) ((T *)(void *)(m + (at += sizeof(T) * (cnt)) - sizeof(T) * (cnt)))
    e->side33 = TAKE(int64_t, n + pad) + 4;
    e->sums = TAKE(uint64_t, 2 * parts);
    for (size_t c = 0; c < ch; ++c) { e->sig[c] = TAKE(int32_t, n + pad) + 4; e->res[c][0] = TAKE(int32_t, n); e->res[c][1] = TAKE(int32_t, n); }
    for (int c = 0; c < 2; ++c) { e->ms[c] = TAKE(int32_t, n + pad) + 4; e->res_ms[c][0] = TAKE(int32_t, n); e->res_ms[c][1] = TAKE(int32_t, n); }
    e->windowed = TAKE(float, n);
    e->own_window = TAKE(float, n);
    e->scratch = TAKE(uint32_t, 2 * parts);
    for (size_t c = 0; c < ch + 2; ++c) for (int s = 0; s < 2; ++s) e->rice_store[c][s].params = TAKE(uint32_t, parts);
#undef TAKE
    for (size_t c = 0; c < ch; ++c) { memset(e->sig[c] - 4, 0, 4 * sizeof(int32_t)); e->rice[c][0] = &e->rice_store[c][0]; e->rice[c][1] = &e->rice_store[c][1]; }
    for (int c = 0; c < 2; ++c) { memset(e->ms[c] - 4, 0, 4 * sizeof(int32_t)); e->rice_ms[c][0] = &e->rice_store[ch + (size_t)c][0]; e->rice_ms[c][1] = &e->rice_store[ch + (size_t)c][1]; }
    memset(e->side33 - 4, 0, 4 * sizeof(int64_t));
    return 1;
}

static int encode_frame(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint32_t k, BitW *w) {
    if (!FlacStepValid(c) || !pcm || n < 1 || n > c->blocksize || k > 0x7FFFFFFFu) return -1;
    Enc E; memset(&E, 0, sizeof E);
    Enc *e = &E;
    e->channels = c->channels; e->bps = c->bps; e->rate = c->rate; e->n = n;
    e->do_ms = kLevels[c->level].ms && c->channels == 2;
    e->max_lpc = kLevels[c->level].max_lpc;
    e->qlp_prec = qlp_precision(c->bps, c->blocksize);
    uint32_t min_po = 0, max_po = kLevels[c->level].max_po;
    if (c->min_po >= 0) { min_po = (uint32_t)c->min_po; max_po = (uint32_t)c->max_po; }
    if (min_po >= max_po) min_po = max_po;
    e->apod_parts = kLevels[c->level].parts;
    e->apod_p = e->apod_parts >= 2 ? 0.5f / (float)e->apod_parts : kLevels[c->level].p;
    {   uint32_t m = 0, b = n;                                           /* the block size's own limit on partitions */
        while (!(b & 1)) { m++; b >>= 1; }
        e->max_po = umin(umin(m, MAX_PO), max_po);
        e->min_po = umin(min_po, e->max_po);
    }
    /* the samples, each within the stream's bits */
    const int32_t smax = INT32_MAX >> (32 - c->bps), smin = INT32_MIN >> (32 - c->bps);
    for (size_t i = 0; i < (size_t)n * c->channels; ++i) if (pcm[i] < smin || pcm[i] > smax) return -1;
    if (!enc_alloc(e)) return -1;
    for (uint32_t ch = 0; ch < c->channels; ++ch) for (uint32_t i = 0; i < n; ++i) e->sig[ch][i] = pcm[(size_t)i * c->channels + ch];

    if (e->do_ms) {
        if (c->bps < 32)
            for (uint32_t i = 0; i < n; ++i) {
                e->ms[1][i] = e->sig[0][i] - e->sig[1][i];
                e->ms[0][i] = (e->sig[0][i] + e->sig[1][i]) >> 1;
            }
        else
            for (uint32_t i = 0; i < n; ++i) {
                e->side33[i] = (int64_t)e->sig[0][i] - (int64_t)e->sig[1][i];
                e->ms[0][i] = (int32_t)(((int64_t)e->sig[0][i] + (int64_t)e->sig[1][i]) >> 1);
            }
    }
    for (uint32_t ch = 0; ch < c->channels; ++ch) {
        uint32_t wb = wasted_bits32(e->sig[ch], n);
        if (wb > c->bps) wb = c->bps;
        e->sub[ch][0].wasted = e->sub[ch][1].wasted = wb;
        e->sub_bps[ch] = c->bps - wb;
    }
    if (e->do_ms)
        for (int ch = 0; ch < 2; ++ch) {
            uint32_t wb = (c->bps < 32 || ch == 0) ? wasted_bits32(e->ms[ch], n) : wasted_bits33(e->side33, e->ms[ch], n);
            if (wb > c->bps) wb = c->bps;
            e->sub_ms[ch][0].wasted = e->sub_ms[ch][1].wasted = wb;
            e->sub_bps_ms[ch] = c->bps - wb + (ch == 0 ? 0 : 1);
        }
    for (uint32_t ch = 0; ch < c->channels; ++ch) {
        Sub *sub[2] = { &e->sub[ch][0], &e->sub[ch][1] };
        process_subframe(e, e->sub_bps[ch], e->sig[ch], sub, e->rice[ch], e->res[ch], &e->best[ch], &e->best_bits[ch]);
    }
    if (e->do_ms)
        for (int ch = 0; ch < 2; ++ch) {
            Sub *sub[2] = { &e->sub_ms[ch][0], &e->sub_ms[ch][1] };
            const void *sig = e->sub_bps_ms[ch] <= 32 ? (const void *)e->ms[ch] : (const void *)e->side33;
            process_subframe(e, e->sub_bps_ms[ch], sig, sub, e->rice_ms[ch], e->res_ms[ch], &e->best_ms[ch], &e->best_bits_ms[ch]);
        }

    uint32_t assignment = 0;
    if (e->do_ms) {
        uint32_t bits[4];
        bits[0] = e->best_bits[0] + e->best_bits[1];
        bits[1] = e->best_bits[0] + e->best_bits_ms[1];
        bits[2] = e->best_bits[1] + e->best_bits_ms[1];
        bits[3] = e->best_bits_ms[0] + e->best_bits_ms[1];
        uint32_t min_bits = bits[0];
        for (uint32_t a = 1; a <= 3; ++a) if (bits[a] < min_bits) { min_bits = bits[a]; assignment = a; }
    }
    put_header(w, e, assignment, k);
    if (!e->do_ms || assignment == 0)
        for (uint32_t ch = 0; ch < c->channels; ++ch) put_subframe(w, n, e->sub_bps[ch], &e->sub[ch][e->best[ch]]);
    else {
        const Sub *L = assignment == 3 ? &e->sub_ms[0][e->best_ms[0]] : assignment == 1 ? &e->sub[0][e->best[0]] : &e->sub_ms[1][e->best_ms[1]];
        const Sub *R = assignment == 2 ? &e->sub[1][e->best[1]] : &e->sub_ms[1][e->best_ms[1]];
        const uint32_t lb = assignment == 3 ? e->sub_bps_ms[0] : assignment == 1 ? e->sub_bps[0] : e->sub_bps_ms[1];
        const uint32_t rb = assignment == 2 ? e->sub_bps[1] : e->sub_bps_ms[1];
        put_subframe(w, n, lb, L);
        put_subframe(w, n, rb, R);
    }
    bw_flush(w);
    const uint16_t crc = flacx_crc16(w->b, w->n);
    bw_put(w, crc, 16);
    bw_flush(w);
    free(e->block);
    return w->bad ? -1 : 0;
}

static int frame_(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint32_t k, uint8_t **out, size_t *outn) {
    *out = NULL; *outn = 0;
    BitW w; memset(&w, 0, sizeof w);
    if (encode_frame(c, pcm, n, k, &w) != 0) { free(w.b); return -1; }
    *out = w.b; *outn = w.n;
    return 0;
}

/* Does this build make the reference frames? A pinned stream (100,000 stereo samples of a tone and noise, integers only)
 * is made at level 8, frame by frame, and compared with what the reference encoder made of it (`flac -8
 * --blocksize=4096`, libFLAC 1.5.0 on glibc 2.44: 25 frames, 224,077 bytes, FNV-1a 64 below), once a process. A build
 * whose compiler or C library changed a single bit makes no frame at all, never a different one. */
static int selftest_(void) {
    enum { NS = 100000 };
    int32_t *p = (int32_t *)malloc(sizeof(int32_t) * NS * 2);
    if (!p) return 0;
    uint32_t X = 7;
    for (unsigned i = 0; i < NS; ++i) for (int c = 0; c < 2; ++c) {
        X = X * 1664525u + 1013904223u;
        const int per = c ? 203 : 370, ph = (int)(i % (unsigned)per), tri = (ph < per / 2 ? ph : per - ph) * 36000 / per - 9000;
        p[i * 2 + c] = tri + (int)((X >> 20) & 255) - 128;
    }
    const FlacStepCfg C = { 8, 4096, -1, -1, 2, 16, 44100 };
    uint64_t h = 1469598103934665603ull, total = 0; int ok = 1;
    for (uint32_t k = 0; ok && k * 4096u < NS; ++k) {
        const unsigned cnt = NS - k * 4096u < 4096u ? NS - k * 4096u : 4096u;
        uint8_t *o = NULL; size_t n = 0;
        if (frame_(&C, p + (size_t)k * 4096u * 2, cnt, k, &o, &n) != 0) { ok = 0; break; }
        for (size_t i = 0; i < n; ++i) { h ^= o[i]; h *= 1099511628211ull; }
        total += n; free(o);
    }
    free(p);
    return ok && total == 224077 && h == 4537299673526506200ull;
}

int FlacStepMachine(void) {
    static int known = -1;                                               /* (-1 not yet; a race only tests twice) */
    int k = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (k < 0) { k = selftest_(); __atomic_store_n(&known, k, __ATOMIC_RELEASE); }
    return k;
}

int FlacStepFrame(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint32_t k, uint8_t **out, size_t *outn) {
    *out = NULL; *outn = 0;
    if (!FlacStepMachine()) return -1;
    return frame_(c, pcm, n, k, out, outn);
}

int FlacStepStream(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint8_t **out, size_t *outn) {
    *out = NULL; *outn = 0;
    if (!FlacStepMachine() || !FlacStepValid(c) || !pcm || n < 1) return -1;
    uint8_t *all = NULL; size_t len = 0;
    for (uint32_t k = 0; (uint64_t)k * c->blocksize < n; ++k) {
        const unsigned cnt = n - k * c->blocksize < c->blocksize ? n - k * c->blocksize : c->blocksize;
        uint8_t *f = NULL; size_t fn = 0;
        if (frame_(c, pcm + (size_t)k * c->blocksize * c->channels, cnt, k, &f, &fn) != 0) { free(all); return -1; }
        uint8_t *t = (uint8_t *)realloc(all, len + fn);
        if (!t) { free(f); free(all); return -1; }
        all = t; memcpy(all + len, f, fn); len += fn; free(f);
    }
    *out = all; *outn = len;
    return 0;
}

/* ================================================================================================ (tests) the decisions */

void flacx_t_window(float *win, int32_t L, float p) { window_tukey(win, L, p); }
void flacx_t_autocorrelation(const float *d, uint32_t len, uint32_t lag, double *autoc) { lpc_autocorrelation(d, len, lag, autoc); }
void flacx_t_lp_coefficients(const double *autoc, uint32_t *max_order, float lp[][32], double *err) { lpc_coefficients(autoc, max_order, lp, err); }
int flacx_t_quantize(const float *lp, uint32_t order, uint32_t precision, int32_t *qlp, int *shift) { return lpc_quantize(lp, order, precision, qlp, shift); }
double flacx_t_expected_bits(double lpc_error, uint32_t total_samples) { return lpc_expected_bits(lpc_error, total_samples); }
uint32_t flacx_t_best_order(const double *lpc_error, uint32_t max_order, uint32_t total_samples, uint32_t overhead) {
    return lpc_best_order(lpc_error, max_order, total_samples, overhead);
}
uint32_t flacx_t_fixed_guess(int which, const void *d, uint32_t len, float rbps[5]) {
    switch (which) {
        case 0: return fixed_guess_ssse3((const int32_t *)d, len, rbps);
        case 1: return fixed_guess_wide_avx2((const int32_t *)d, len, rbps);
        case 2: return fixed_guess_limit_avx2((const int32_t *)d, len, rbps);
        default: return fixed_guess_limit_33bit((const int64_t *)d, len, rbps);
    }
}
