/* bz2xsort.c - bzip2 for the plugins (bz2x.h): the block sort of bzip2 1.0.x (the order of a block's rotations, and so
 * its BWT and original pointer, as its compressor makes them: a block whose rotations repeat is sorted with bzip2's own
 * tie order).
 *
 * Adapted from bzip2/libbzip2 1.0.8 (blocksort.c), whose notice follows. Altered from the original: the arrays passed
 * in, the work factor fixed at bzip2's default of 30, no verbosity or internal assertions; the algorithm (the main sort:
 * a 2-byte radix sort, Bentley-Sedgewick three-way quicksort and shell sort under a budget of comparisons, with the
 * quadrant cache; the fallback sort: Manber-Myers style exponential radix sort, used below 10000 bytes and when the
 * budget runs out) is bzip2's, step for step.
 *
 * ----------------------------------------------------------------------------------------------------------------------
 * This program, "bzip2", the associated library "libbzip2", and all documentation, are copyright (C) 1996-2019 Julian R
 * Seward.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
 * following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
 *    disclaimer.
 * 2. The origin of this software must not be misrepresented; you must not claim that you wrote the original software.
 *    If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is
 *    not required.
 * 3. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original
 *    software.
 * 4. The name of the author may not be used to endorse or promote products derived from this software without specific
 *    prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
 * THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Julian Seward, jseward@acm.org
 * bzip2/libbzip2 version 1.0.8 of 13 July 2019
 * ----------------------------------------------------------------------------------------------------------------------
 */
#include "bz2x.h"

#define N_RADIX 2
#define N_QSORT 12
#define N_SHELL 18
#define OVERSHOOT (N_RADIX + N_QSORT + N_SHELL + 2)
#define WORK_FACTOR 30

#if OVERSHOOT != BZ2X_OVERSHOOT
#error "the overshoot must be bzip2's"
#endif

/* ---- the fallback sort: O(N log(N)^2), for repetitive blocks -------------------------------------------------------- */

static void fallback_simple_sort(uint32_t *fmap, const uint32_t *eclass, int32_t lo, int32_t hi)
{
    if (lo == hi) return;
    if (hi - lo > 3) {
        for (int32_t i = hi - 4; i >= lo; i--) {
            uint32_t tmp = fmap[i], ec = eclass[tmp];
            int32_t j;
            for (j = i + 4; j <= hi && ec > eclass[fmap[j]]; j += 4) fmap[j - 4] = fmap[j];
            fmap[j - 4] = tmp;
        }
    }
    for (int32_t i = hi - 1; i >= lo; i--) {
        uint32_t tmp = fmap[i], ec = eclass[tmp];
        int32_t j;
        for (j = i + 1; j <= hi && ec > eclass[fmap[j]]; j++) fmap[j - 1] = fmap[j];
        fmap[j - 1] = tmp;
    }
}

#define FSWAP(a, b) do { uint32_t t_ = (a); (a) = (b); (b) = t_; } while (0)
#define FVSWAP(p1, p2, n)                                                                                                   \
    do {                                                                                                                    \
        int32_t a_ = (p1), b_ = (p2), n_ = (n);                                                                             \
        while (n_ > 0) { FSWAP(fmap[a_], fmap[b_]); a_++; b_++; n_--; }                                                     \
    } while (0)
#define FMIN(a, b) ((a) < (b) ? (a) : (b))
#define FALLBACK_SMALL 10
#define FALLBACK_STACK 100

static void fallback_qsort3(uint32_t *fmap, const uint32_t *eclass, int32_t lo_st, int32_t hi_st)
{
    int32_t stack_lo[FALLBACK_STACK], stack_hi[FALLBACK_STACK], sp = 0;
    uint32_t r = 0;
    stack_lo[sp] = lo_st;
    stack_hi[sp] = hi_st;
    sp++;
    while (sp > 0) {
        sp--;
        int32_t lo = stack_lo[sp], hi = stack_hi[sp];
        if (hi - lo < FALLBACK_SMALL) {
            fallback_simple_sort(fmap, eclass, lo, hi);
            continue;
        }
        /* random partitioning (Sedgewick's constants) */
        r = ((r * 7621) + 1) % 32768;
        uint32_t r3 = r % 3, med;
        if (r3 == 0) med = eclass[fmap[lo]];
        else if (r3 == 1) med = eclass[fmap[(lo + hi) >> 1]];
        else med = eclass[fmap[hi]];
        int32_t un_lo = lo, lt_lo = lo, un_hi = hi, gt_hi = hi, n, m;
        for (;;) {
            for (;;) {
                if (un_lo > un_hi) break;
                n = (int32_t)eclass[fmap[un_lo]] - (int32_t)med;
                if (n == 0) { FSWAP(fmap[un_lo], fmap[lt_lo]); lt_lo++; un_lo++; continue; }
                if (n > 0) break;
                un_lo++;
            }
            for (;;) {
                if (un_lo > un_hi) break;
                n = (int32_t)eclass[fmap[un_hi]] - (int32_t)med;
                if (n == 0) { FSWAP(fmap[un_hi], fmap[gt_hi]); gt_hi--; un_hi--; continue; }
                if (n < 0) break;
                un_hi--;
            }
            if (un_lo > un_hi) break;
            FSWAP(fmap[un_lo], fmap[un_hi]);
            un_lo++;
            un_hi--;
        }
        if (gt_hi < lt_lo) continue;
        n = FMIN(lt_lo - lo, un_lo - lt_lo);
        FVSWAP(lo, un_lo - n, n);
        m = FMIN(hi - gt_hi, gt_hi - un_hi);
        FVSWAP(un_lo, hi - m + 1, m);
        n = lo + un_lo - lt_lo - 1;
        m = hi - (gt_hi - un_hi) + 1;
        if (n - lo > hi - m) {
            stack_lo[sp] = lo; stack_hi[sp] = n; sp++;
            stack_lo[sp] = m; stack_hi[sp] = hi; sp++;
        } else {
            stack_lo[sp] = m; stack_hi[sp] = hi; sp++;
            stack_lo[sp] = lo; stack_hi[sp] = n; sp++;
        }
    }
}

#define SET_BH(z) (bhtab[(z) >> 5] |= ((uint32_t)1 << ((z) & 31)))
#define CLEAR_BH(z) (bhtab[(z) >> 5] &= ~((uint32_t)1 << ((z) & 31)))
#define ISSET_BH(z) (bhtab[(z) >> 5] & ((uint32_t)1 << ((z) & 31)))
#define WORD_BH(z) bhtab[(z) >> 5]
#define UNALIGNED_BH(z) ((z) & 0x01f)

/* fmap[0, nblock) the sorted order; the block's bytes at (uint8_t *)eclass are kept, the rest of eclass and bhtab
 * (2 + nblock / 32 + 2 words) overwritten */
static void fallback_sort(uint32_t *fmap, uint32_t *eclass, uint32_t *bhtab, int32_t nblock)
{
    int32_t ftab[257], ftab_copy[256];
    uint8_t *eclass8 = (uint8_t *)eclass;
    /* the first byte's radix sort, and the bucket heads */
    for (int32_t i = 0; i < 257; i++) ftab[i] = 0;
    for (int32_t i = 0; i < nblock; i++) ftab[eclass8[i]]++;
    for (int32_t i = 0; i < 256; i++) ftab_copy[i] = ftab[i];
    for (int32_t i = 1; i < 257; i++) ftab[i] += ftab[i - 1];
    for (int32_t i = 0; i < nblock; i++) {
        int32_t j = eclass8[i], k = ftab[j] - 1;
        ftab[j] = k;
        fmap[k] = (uint32_t)i;
    }
    int32_t nbhtab = 2 + (nblock / 32);
    for (int32_t i = 0; i < nbhtab; i++) bhtab[i] = 0;
    for (int32_t i = 0; i < 256; i++) SET_BH(ftab[i]);
    /* sentinel bits for the block's end */
    for (int32_t i = 0; i < 32; i++) {
        SET_BH(nblock + 2 * i);
        CLEAR_BH(nblock + 2 * i + 1);
    }
    /* the buckets refined, H doubling (Manber-Myers) */
    int32_t H = 1;
    for (;;) {
        int32_t j = 0, k, l, r, nnot_done = 0;
        for (int32_t i = 0; i < nblock; i++) {
            if (ISSET_BH(i)) j = i;
            k = (int32_t)fmap[i] - H;
            if (k < 0) k += nblock;
            eclass[k] = (uint32_t)j;
        }
        r = -1;
        for (;;) {
            /* the next bucket of more than one */
            k = r + 1;
            while (ISSET_BH(k) && UNALIGNED_BH(k)) k++;
            if (ISSET_BH(k)) {
                while (WORD_BH(k) == 0xffffffff) k += 32;
                while (ISSET_BH(k)) k++;
            }
            l = k - 1;
            if (l >= nblock) break;
            while (!ISSET_BH(k) && UNALIGNED_BH(k)) k++;
            if (!ISSET_BH(k)) {
                while (WORD_BH(k) == 0x00000000) k += 32;
                while (!ISSET_BH(k)) k++;
            }
            r = k - 1;
            if (r >= nblock) break;
            if (r > l) {
                nnot_done += (r - l + 1);
                fallback_qsort3(fmap, eclass, l, r);
                uint32_t cc = 0xffffffffu;
                for (int32_t i = l; i <= r; i++) {
                    uint32_t cc1 = eclass[fmap[i]];
                    if (cc != cc1) { SET_BH(i); cc = cc1; }
                }
            }
        }
        H *= 2;
        if (H > nblock || nnot_done == 0) break;
    }
    /* the block's bytes again (the passes above overwrote them) */
    int32_t j = 0;
    for (int32_t i = 0; i < nblock; i++) {
        while (ftab_copy[j] == 0) j++;
        ftab_copy[j]--;
        eclass8[fmap[i]] = (uint8_t)j;
    }
}

/* ---- the main sort: O(N^2 log(N)), faster for usual blocks ---------------------------------------------------------- */

/* rotation i1 after rotation i2 (bytes, then the quadrants' cached order), one budget unit per 8 places */
static inline int main_gtu(uint32_t i1, uint32_t i2, const uint8_t *block, const uint16_t *quadrant, uint32_t nblock,
                           int32_t *budget)
{
    uint8_t c1, c2;
    uint16_t s1, s2;
#define STEP_C                                                                                                              \
    c1 = block[i1]; c2 = block[i2];                                                                                         \
    if (c1 != c2) return c1 > c2;                                                                                           \
    i1++; i2++;
#define STEP_CQ                                                                                                             \
    c1 = block[i1]; c2 = block[i2];                                                                                         \
    if (c1 != c2) return c1 > c2;                                                                                           \
    s1 = quadrant[i1]; s2 = quadrant[i2];                                                                                   \
    if (s1 != s2) return s1 > s2;                                                                                           \
    i1++; i2++;
    STEP_C STEP_C STEP_C STEP_C STEP_C STEP_C STEP_C STEP_C STEP_C STEP_C STEP_C STEP_C
    int32_t k = (int32_t)nblock + 8;
    do {
        STEP_CQ STEP_CQ STEP_CQ STEP_CQ STEP_CQ STEP_CQ STEP_CQ STEP_CQ
        if (i1 >= nblock) i1 -= nblock;
        if (i2 >= nblock) i2 -= nblock;
        k -= 8;
        (*budget)--;
    } while (k >= 0);
#undef STEP_C
#undef STEP_CQ
    return 0;
}

/* Knuth's increments */
static const int32_t incs[14] = { 1, 4, 13, 40, 121, 364, 1093, 3280, 9841, 29524, 88573, 265720, 797161, 2391484 };

static void main_simple_sort(uint32_t *ptr, const uint8_t *block, const uint16_t *quadrant, int32_t nblock, int32_t lo,
                             int32_t hi, int32_t d, int32_t *budget)
{
    int32_t bign = hi - lo + 1;
    if (bign < 2) return;
    int32_t hp = 0;
    while (incs[hp] < bign) hp++;
    hp--;
    for (; hp >= 0; hp--) {
        int32_t h = incs[hp], i = lo + h;
        for (;;) {
            /* three insertions, then the budget looked at */
            for (int c = 0; c < 3; c++) {
                if (i > hi) goto next_h;
                uint32_t v = ptr[i];
                int32_t j = i;
                while (main_gtu(ptr[j - h] + (uint32_t)d, v + (uint32_t)d, block, quadrant, (uint32_t)nblock, budget)) {
                    ptr[j] = ptr[j - h];
                    j = j - h;
                    if (j <= (lo + h - 1)) break;
                }
                ptr[j] = v;
                i++;
            }
            if (*budget < 0) return;
        }
    next_h:;
    }
}

static inline uint8_t mmed3(uint8_t a, uint8_t b, uint8_t c)
{
    uint8_t t;
    if (a > b) { t = a; a = b; b = t; }
    if (b > c) {
        b = c;
        if (a > b) b = a;
    }
    return b;
}

#define MSWAP(a, b) do { uint32_t t_ = (a); (a) = (b); (b) = t_; } while (0)
#define MVSWAP(p1, p2, n)                                                                                                   \
    do {                                                                                                                    \
        int32_t a_ = (p1), b_ = (p2), n_ = (n);                                                                             \
        while (n_ > 0) { MSWAP(ptr[a_], ptr[b_]); a_++; b_++; n_--; }                                                       \
    } while (0)
#define MAIN_SMALL 20
#define MAIN_DEPTH (N_RADIX + N_QSORT)
#define MAIN_STACK 100

/* Bentley and Sedgewick's three-way radix quicksort of ptr[lo_st, hi_st] from byte d_st */
static void main_qsort3(uint32_t *ptr, const uint8_t *block, const uint16_t *quadrant, int32_t nblock, int32_t lo_st,
                        int32_t hi_st, int32_t d_st, int32_t *budget)
{
    int32_t stack_lo[MAIN_STACK], stack_hi[MAIN_STACK], stack_d[MAIN_STACK], sp = 0;
    int32_t next_lo[3], next_hi[3], next_d[3];
#define MPUSH(l, h, dd) do { stack_lo[sp] = (l); stack_hi[sp] = (h); stack_d[sp] = (dd); sp++; } while (0)
#define NEXT_SIZE(a) (next_hi[a] - next_lo[a])
#define NEXT_SWAP(a, b)                                                                                                     \
    do {                                                                                                                    \
        int32_t t_;                                                                                                         \
        t_ = next_lo[a]; next_lo[a] = next_lo[b]; next_lo[b] = t_;                                                          \
        t_ = next_hi[a]; next_hi[a] = next_hi[b]; next_hi[b] = t_;                                                          \
        t_ = next_d[a]; next_d[a] = next_d[b]; next_d[b] = t_;                                                              \
    } while (0)
    MPUSH(lo_st, hi_st, d_st);
    while (sp > 0) {
        sp--;
        int32_t lo = stack_lo[sp], hi = stack_hi[sp], d = stack_d[sp];
        if (hi - lo < MAIN_SMALL || d > MAIN_DEPTH) {
            main_simple_sort(ptr, block, quadrant, nblock, lo, hi, d, budget);
            if (*budget < 0) return;
            continue;
        }
        int32_t med = (int32_t)mmed3(block[ptr[lo] + d], block[ptr[hi] + d], block[ptr[(lo + hi) >> 1] + d]);
        int32_t un_lo = lo, lt_lo = lo, un_hi = hi, gt_hi = hi, n, m;
        for (;;) {
            for (;;) {
                if (un_lo > un_hi) break;
                n = (int32_t)block[ptr[un_lo] + d] - med;
                if (n == 0) { MSWAP(ptr[un_lo], ptr[lt_lo]); lt_lo++; un_lo++; continue; }
                if (n > 0) break;
                un_lo++;
            }
            for (;;) {
                if (un_lo > un_hi) break;
                n = (int32_t)block[ptr[un_hi] + d] - med;
                if (n == 0) { MSWAP(ptr[un_hi], ptr[gt_hi]); gt_hi--; un_hi--; continue; }
                if (n < 0) break;
                un_hi--;
            }
            if (un_lo > un_hi) break;
            MSWAP(ptr[un_lo], ptr[un_hi]);
            un_lo++;
            un_hi--;
        }
        if (gt_hi < lt_lo) {
            MPUSH(lo, hi, d + 1);
            continue;
        }
        n = FMIN(lt_lo - lo, un_lo - lt_lo);
        MVSWAP(lo, un_lo - n, n);
        m = FMIN(hi - gt_hi, gt_hi - un_hi);
        MVSWAP(un_lo, hi - m + 1, m);
        n = lo + un_lo - lt_lo - 1;
        m = hi - (gt_hi - un_hi) + 1;
        next_lo[0] = lo; next_hi[0] = n; next_d[0] = d;
        next_lo[1] = m; next_hi[1] = hi; next_d[1] = d;
        next_lo[2] = n + 1; next_hi[2] = m - 1; next_d[2] = d + 1;
        if (NEXT_SIZE(0) < NEXT_SIZE(1)) NEXT_SWAP(0, 1);
        if (NEXT_SIZE(1) < NEXT_SIZE(2)) NEXT_SWAP(1, 2);
        if (NEXT_SIZE(0) < NEXT_SIZE(1)) NEXT_SWAP(0, 1);
        MPUSH(next_lo[0], next_hi[0], next_d[0]);
        MPUSH(next_lo[1], next_hi[1], next_d[1]);
        MPUSH(next_lo[2], next_hi[2], next_d[2]);
    }
#undef MPUSH
#undef NEXT_SIZE
#undef NEXT_SWAP
}

#define BIGFREQ(b) (ftab[((b) + 1) << 8] - ftab[(b) << 8])
#define SETMASK (1u << 21)
#define CLEARMASK (~SETMASK)

/* ptr[0, nblock) the sorted order (abandoned when *budget goes below 0); block[0, nblock) kept, block's overshoot,
 * quadrant and ftab overwritten */
static void main_sort(uint32_t *ptr, uint8_t *block, uint16_t *quadrant, uint32_t *ftab, int32_t nblock, int32_t *budget)
{
    int32_t running_order[256], copy_start[256], copy_end[256];
    uint8_t big_done[256];
    /* the 2-byte counts */
    for (int32_t i = 65536; i >= 0; i--) ftab[i] = 0;
    int32_t i, j = block[0] << 8;
    for (i = nblock - 1; i >= 0; i--) {
        quadrant[i] = 0;
        j = (j >> 8) | ((uint16_t)block[i] << 8);
        ftab[j]++;
    }
    for (i = 0; i < OVERSHOOT; i++) {
        block[nblock + i] = block[i];
        quadrant[nblock + i] = 0;
    }
    /* the 2-byte radix sort */
    for (i = 1; i <= 65536; i++) ftab[i] += ftab[i - 1];
    uint16_t s = (uint16_t)(block[0] << 8);
    for (i = nblock - 1; i >= 0; i--) {
        s = (uint16_t)((s >> 8) | (block[i] << 8));
        j = (int32_t)ftab[s] - 1;
        ftab[s] = (uint32_t)j;
        ptr[j] = (uint32_t)i;
    }
    /* the big buckets' running order, smallest first (a shell sort) */
    for (i = 0; i <= 255; i++) {
        big_done[i] = 0;
        running_order[i] = i;
    }
    {
        int32_t h = 1;
        do h = 3 * h + 1; while (h <= 256);
        do {
            h = h / 3;
            for (i = h; i <= 255; i++) {
                int32_t vv = running_order[i];
                j = i;
                while (BIGFREQ(running_order[j - h]) > BIGFREQ(vv)) {
                    running_order[j] = running_order[j - h];
                    j = j - h;
                    if (j <= (h - 1)) break;
                }
                running_order[j] = vv;
            }
        } while (h != 1);
    }
    for (i = 0; i <= 255; i++) {
        int32_t ss = running_order[i];
        /* step 1: quicksort the small buckets [ss, j] not yet sorted */
        for (j = 0; j <= 255; j++) {
            if (j != ss) {
                int32_t sb = (ss << 8) + j;
                if (!(ftab[sb] & SETMASK)) {
                    int32_t lo = (int32_t)(ftab[sb] & CLEARMASK), hi = (int32_t)(ftab[sb + 1] & CLEARMASK) - 1;
                    if (hi > lo) {
                        main_qsort3(ptr, block, quadrant, nblock, lo, hi, N_RADIX, budget);
                        if (*budget < 0) return;
                    }
                }
                ftab[sb] |= SETMASK;
            }
        }
        /* step 2: the small buckets [t, ss] from the big bucket [ss]'s order (and [ss, ss] with them) */
        {
            for (j = 0; j <= 255; j++) {
                copy_start[j] = (int32_t)(ftab[(j << 8) + ss] & CLEARMASK);
                copy_end[j] = (int32_t)(ftab[(j << 8) + ss + 1] & CLEARMASK) - 1;
            }
            for (j = (int32_t)(ftab[ss << 8] & CLEARMASK); j < copy_start[ss]; j++) {
                int32_t k = (int32_t)ptr[j] - 1;
                if (k < 0) k += nblock;
                uint8_t c1 = block[k];
                if (!big_done[c1]) ptr[copy_start[c1]++] = (uint32_t)k;
            }
            for (j = (int32_t)(ftab[(ss + 1) << 8] & CLEARMASK) - 1; j > copy_end[ss]; j--) {
                int32_t k = (int32_t)ptr[j] - 1;
                if (k < 0) k += nblock;
                uint8_t c1 = block[k];
                if (!big_done[c1]) ptr[copy_end[c1]--] = (uint32_t)k;
            }
        }
        for (j = 0; j <= 255; j++) ftab[(j << 8) + ss] |= SETMASK;
        /* step 3: the big bucket done; its order cached in the quadrants (and in the overshoot's) */
        big_done[ss] = 1;
        if (i < 255) {
            int32_t bb_start = (int32_t)(ftab[ss << 8] & CLEARMASK);
            int32_t bb_size = (int32_t)(ftab[(ss + 1) << 8] & CLEARMASK) - bb_start;
            int32_t shifts = 0;
            while ((bb_size >> shifts) > 65534) shifts++;
            for (j = bb_size - 1; j >= 0; j--) {
                int32_t a2update = (int32_t)ptr[bb_start + j];
                uint16_t qval = (uint16_t)(j >> shifts);
                quadrant[a2update] = qval;
                if (a2update < OVERSHOOT) quadrant[a2update + nblock] = qval;
            }
        }
    }
}

int32_t bz2x_sort(uint32_t *ptr, uint32_t *arr2, uint32_t *ftab, int32_t nblock)
{
    uint8_t *block = (uint8_t *)arr2;
    if (nblock < 10000) fallback_sort(ptr, arr2, ftab, nblock);
    else {
        /* the quadrants after the block and its overshoot, 2-byte aligned */
        int32_t i = nblock + OVERSHOOT;
        if (i & 1) i++;
        uint16_t *quadrant = (uint16_t *)(void *)(block + i);
        int32_t budget = nblock * ((WORK_FACTOR - 1) / 3);
        main_sort(ptr, block, quadrant, ftab, nblock, &budget);
        if (budget < 0) fallback_sort(ptr, arr2, ftab, nblock);
    }
    for (int32_t i = 0; i < nblock; i++)
        if (ptr[i] == 0) return i;
    return -1;
}
