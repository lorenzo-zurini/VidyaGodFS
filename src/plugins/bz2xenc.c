/* bz2xenc.c - bzip2 for the plugins (bz2x.h): the encoder, bzip2 1.0.x's compressor at work factor 30 bit for bit.
 *
 * Adapted from bzip2/libbzip2 1.0.8 (compress.c; huffman.c's BZ2_hbAssignCodes; bzlib.c's run-length front end:
 * ADD_CHAR_TO_BLOCK, add_pair_to_block, flush_RL, and where handle_compress ends a block), whose notice follows. Altered
 * from the original: one block or one whole stream from bytes all given at once (BZ_FINISH), the move-to-front values in
 * an array of their own, no verbosity.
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

#include <stdlib.h>
#include <string.h>

#define NGROUPS 6
#define N_ITERS 4
#define LESSER_ICOST 0
#define GREATER_ICOST 15
#define MAX_LEN 17                    /* the longest code bzip2 1.0.3 and later make (20 before) */
#define BLOCK_BYTES(nb) ((size_t)(nb) * 20u / 8u + 32768u)   /* the most a block of nb RLE1 bytes writes (20-bit codes:
                                                                  NSIS's, bz2x_compress_nsis) */

struct bz2x_enc {
    unsigned level_cap;               /* the arrays hold a block of this size */
    uint32_t *arr1, *arr2, *ftab;     /* the sort's (bz2x_sort): the order, the block's bytes and its scratch */
    uint16_t *mtfv;                   /* the symbols */
    unsigned char *zb;                /* the bits written */
    size_t zcap, numz;
    uint32_t bsbuff;
    int32_t bslive;
    /* the block being filled */
    int32_t nblock, nblockmax;
    uint32_t blockcrc, in_ch;         /* in_ch, in_len: the open run (in_ch 256: none) */
    int32_t in_len;
    uint8_t inuse[256];
    /* the symbols and the tables */
    int32_t ninuse, nmtf;
    uint8_t unseq_to_seq[256];
    int32_t mtffreq[BZ2X_MAX_ALPHA];
    uint8_t selector[BZ2X_MAX_SELECTORS], selmtf[BZ2X_MAX_SELECTORS];
    uint8_t len[NGROUPS][BZ2X_MAX_ALPHA];
    int32_t code[NGROUPS][BZ2X_MAX_ALPHA];
    int32_t rfreq[NGROUPS][BZ2X_MAX_ALPHA];
    uint32_t len_pack[BZ2X_MAX_ALPHA][4];
    int nsis;                         /* NSIS's bzip2 (bz2x_compress_nsis): codes up to 20 bits, its block framing */
};

bz2x_enc *bz2x_enc_new(void) { return calloc(1, sizeof(bz2x_enc)); }

void bz2x_enc_free(bz2x_enc *e)
{
    if (!e) return;
    free(e->arr1);
    free(e->arr2);
    free(e->ftab);
    free(e->mtfv);
    free(e->zb);
    free(e);
}

static int ensure_level(bz2x_enc *e, unsigned level)
{
    if (level <= e->level_cap) return 0;
    size_t n = 100000u * level;
    uint32_t *a1 = malloc(n * sizeof *a1), *a2 = malloc((n + BZ2X_OVERSHOOT) * sizeof *a2);
    uint32_t *ft = e->ftab ? e->ftab : malloc(65537 * sizeof *ft);
    uint16_t *mv = malloc((n + 1) * sizeof *mv);
    if (!a1 || !a2 || !ft || !mv) {
        free(a1); free(a2); free(mv);
        if (ft != e->ftab) free(ft);
        return -1;
    }
    free(e->arr1); free(e->arr2); free(e->mtfv);
    e->arr1 = a1; e->arr2 = a2; e->ftab = ft; e->mtfv = mv;
    e->level_cap = level;
    return 0;
}

/* room for `more` bytes of bits (and 8 of slack) */
static int zroom(bz2x_enc *e, size_t more)
{
    if (e->numz + more + 8 <= e->zcap) return 0;
    size_t cap = e->zcap ? e->zcap : (1u << 16);
    while (cap < e->numz + more + 8) cap *= 2;
    unsigned char *q = realloc(e->zb, cap);
    if (!q) return -1;
    e->zb = q;
    e->zcap = cap;
    return 0;
}

/* ---- bits (most significant first) ---------------------------------------------------------------------------------- */

static void bs_init(bz2x_enc *e) { e->bsbuff = 0; e->bslive = 0; e->numz = 0; }

static inline void bsw(bz2x_enc *e, int32_t n, uint32_t v)
{
    while (e->bslive >= 8) {
        e->zb[e->numz++] = (uint8_t)(e->bsbuff >> 24);
        e->bsbuff <<= 8;
        e->bslive -= 8;
    }
    e->bsbuff |= v << (32 - e->bslive - n);
    e->bslive += n;
}

static void bs_u32(bz2x_enc *e, uint32_t u)
{
    bsw(e, 8, (u >> 24) & 0xff);
    bsw(e, 8, (u >> 16) & 0xff);
    bsw(e, 8, (u >> 8) & 0xff);
    bsw(e, 8, u & 0xff);
}

static void bs_finish(bz2x_enc *e)
{
    while (e->bslive > 0) {
        e->zb[e->numz++] = (uint8_t)(e->bsbuff >> 24);
        e->bsbuff <<= 8;
        e->bslive -= 8;
    }
    e->bslive = 0;
}

/* ---- the run-length front end (bzlib.c) ----------------------------------------------------------------------------- */

static void block_begin(bz2x_enc *e)
{
    e->nblock = 0;
    e->blockcrc = 0xffffffffu;
    memset(e->inuse, 0, sizeof e->inuse);
}

static void add_pair(bz2x_enc *e)
{
    uint8_t *block = (uint8_t *)e->arr2;
    uint8_t ch = (uint8_t)e->in_ch;
    for (int32_t i = 0; i < e->in_len; i++) e->blockcrc = BZ2X_CRC(e->blockcrc, ch);
    e->inuse[ch] = 1;
    switch (e->in_len) {
    case 1: block[e->nblock++] = ch; break;
    case 2: block[e->nblock++] = ch; block[e->nblock++] = ch; break;
    case 3: block[e->nblock++] = ch; block[e->nblock++] = ch; block[e->nblock++] = ch; break;
    default:
        e->inuse[e->in_len - 4] = 1;
        block[e->nblock++] = ch; block[e->nblock++] = ch; block[e->nblock++] = ch; block[e->nblock++] = ch;
        block[e->nblock++] = (uint8_t)(e->in_len - 4);
        break;
    }
}

static inline void add_char(bz2x_enc *e, uint32_t c)
{
    if (c != e->in_ch && e->in_len == 1) {
        uint8_t ch = (uint8_t)e->in_ch;
        e->blockcrc = BZ2X_CRC(e->blockcrc, ch);
        e->inuse[ch] = 1;
        ((uint8_t *)e->arr2)[e->nblock++] = ch;
        e->in_ch = c;
    } else if (c != e->in_ch || e->in_len == 255) {
        if (e->in_ch < 256) add_pair(e);
        e->in_ch = c;
        e->in_len = 1;
    } else e->in_len++;
}

static void flush_rl(bz2x_enc *e)
{
    if (e->in_ch < 256) add_pair(e);
    e->in_ch = 256;
    e->in_len = 0;
}

/* ---- the back end (compress.c) -------------------------------------------------------------------------------------- */

/* the move-to-front values of the sorted block, zero runs as RUNA/RUNB (bijective base 2), the end-of-block symbol */
static void make_mtf_values(bz2x_enc *e)
{
    const uint32_t *ptr = e->arr1;
    const uint8_t *block = (const uint8_t *)e->arr2;
    uint16_t *mtfv = e->mtfv;
    e->ninuse = 0;
    for (int i = 0; i < 256; i++)
        if (e->inuse[i]) e->unseq_to_seq[i] = (uint8_t)e->ninuse++;
    int32_t eob = e->ninuse + 1, wr = 0, zpend = 0;
    for (int32_t i = 0; i <= eob; i++) e->mtffreq[i] = 0;
    uint8_t yy[256];
    for (int32_t i = 0; i < e->ninuse; i++) yy[i] = (uint8_t)i;
    for (int32_t i = 0; i < e->nblock; i++) {
        int32_t j = (int32_t)ptr[i] - 1;
        if (j < 0) j += e->nblock;
        uint8_t ll = e->unseq_to_seq[block[j]];
        if (yy[0] == ll) { zpend++; continue; }
        if (zpend > 0) {
            zpend--;
            for (;;) {
                uint16_t s = (uint16_t)(zpend & 1);   /* RUNB when odd, else RUNA */
                mtfv[wr++] = s;
                e->mtffreq[s]++;
                if (zpend < 2) break;
                zpend = (zpend - 2) / 2;
            }
            zpend = 0;
        }
        /* ll to the front, the bytes before it one place on, in one pass (it is not at 0) */
        uint8_t tmp = yy[1], *q = yy + 1;
        yy[1] = yy[0];
        while (ll != tmp) {
            uint8_t t2 = tmp;
            tmp = *++q;
            *q = t2;
        }
        yy[0] = tmp;
        int32_t p = (int32_t)(q - yy);
        mtfv[wr++] = (uint16_t)(p + 1);
        e->mtffreq[p + 1]++;
    }
    if (zpend > 0) {
        zpend--;
        for (;;) {
            uint16_t s = (uint16_t)(zpend & 1);
            mtfv[wr++] = s;
            e->mtffreq[s]++;
            if (zpend < 2) break;
            zpend = (zpend - 2) / 2;
        }
    }
    mtfv[wr++] = (uint16_t)eob;
    e->mtffreq[eob]++;
    e->nmtf = wr;
}

static void assign_codes(int32_t *code, const uint8_t *len, int32_t minlen, int32_t maxlen, int32_t alpha)
{
    int32_t vec = 0;
    for (int32_t n = minlen; n <= maxlen; n++) {
        for (int32_t i = 0; i < alpha; i++)
            if (len[i] == n) code[i] = vec++;
        vec <<= 1;
    }
}

/* the tables (2-6 by the number of symbols; the initial partition; four rounds of each group of 50 to its cheapest
 * table, the lowest on a tie, and the tables made again from their groups' counts), then the used-byte map, the
 * selectors, the code lengths and the symbols written */
static void send_mtf_values(bz2x_enc *e)
{
    const uint16_t *mtfv = e->mtfv;
    int32_t alpha = e->ninuse + 2, ngroups, nsel = 0;
    for (int t = 0; t < NGROUPS; t++)
        for (int32_t v = 0; v < alpha; v++) e->len[t][v] = GREATER_ICOST;
    if (e->nmtf < 200) ngroups = 2;
    else if (e->nmtf < 600) ngroups = 3;
    else if (e->nmtf < 1200) ngroups = 4;
    else if (e->nmtf < 2400) ngroups = 5;
    else ngroups = 6;
    /* the initial tables: the symbols cut into ngroups ranges of about equal counts */
    {
        int32_t npart = ngroups, remf = e->nmtf, gs = 0;
        while (npart > 0) {
            int32_t tfreq = remf / npart, ge = gs - 1, afreq = 0;
            while (afreq < tfreq && ge < alpha - 1) afreq += e->mtffreq[++ge];
            if (ge > gs && npart != ngroups && npart != 1 && ((ngroups - npart) % 2 == 1)) afreq -= e->mtffreq[ge--];
            for (int32_t v = 0; v < alpha; v++) e->len[npart - 1][v] = (uint8_t)(v >= gs && v <= ge ? LESSER_ICOST : GREATER_ICOST);
            npart--;
            gs = ge + 1;
            remf -= afreq;
        }
    }
    for (int iter = 0; iter < N_ITERS; iter++) {
        for (int t = 0; t < ngroups; t++)
            for (int32_t v = 0; v < alpha; v++) e->rfreq[t][v] = 0;
        /* six tables' lengths packed two to a word: a group's 50 costs of at most 17 never carry into the next */
        if (ngroups == 6)
            for (int32_t v = 0; v < alpha; v++) {
                e->len_pack[v][0] = (uint32_t)e->len[1][v] << 16 | e->len[0][v];
                e->len_pack[v][1] = (uint32_t)e->len[3][v] << 16 | e->len[2][v];
                e->len_pack[v][2] = (uint32_t)e->len[5][v] << 16 | e->len[4][v];
            }
        nsel = 0;
        for (int32_t gs = 0; gs < e->nmtf;) {
            int32_t ge = gs + BZ2X_GROUP - 1;
            if (ge >= e->nmtf) ge = e->nmtf - 1;
            uint16_t cost[NGROUPS] = { 0, 0, 0, 0, 0, 0 };
            if (ngroups == 6 && ge - gs + 1 == 50) {
                uint32_t c01 = 0, c23 = 0, c45 = 0;
                for (int32_t i = gs; i <= ge; i++) {
                    const uint32_t *lp = e->len_pack[mtfv[i]];
                    c01 += lp[0];
                    c23 += lp[1];
                    c45 += lp[2];
                }
                cost[0] = (uint16_t)(c01 & 0xffff); cost[1] = (uint16_t)(c01 >> 16);
                cost[2] = (uint16_t)(c23 & 0xffff); cost[3] = (uint16_t)(c23 >> 16);
                cost[4] = (uint16_t)(c45 & 0xffff); cost[5] = (uint16_t)(c45 >> 16);
            } else {
                for (int32_t i = gs; i <= ge; i++)
                    for (int t = 0; t < ngroups; t++) cost[t] = (uint16_t)(cost[t] + e->len[t][mtfv[i]]);
            }
            int32_t bc = 999999999, bt = -1;
            for (int t = 0; t < ngroups; t++)
                if (cost[t] < bc) { bc = cost[t]; bt = t; }
            e->selector[nsel++] = (uint8_t)bt;
            for (int32_t i = gs; i <= ge; i++) e->rfreq[bt][mtfv[i]]++;
            gs = ge + 1;
        }
        for (int t = 0; t < ngroups; t++) (void)bz2x_code_lengths(e->len[t], e->rfreq[t], alpha, e->nsis ? 20 : MAX_LEN);   /* always 0 */
    }
    /* the selectors' move-to-front values */
    {
        uint8_t pos[NGROUPS];
        for (int i = 0; i < ngroups; i++) pos[i] = (uint8_t)i;
        for (int32_t i = 0; i < nsel; i++) {
            uint8_t ll = e->selector[i];
            int j = 0;
            while (pos[j] != ll) j++;
            memmove(pos + 1, pos, (size_t)j);
            pos[0] = ll;
            e->selmtf[i] = (uint8_t)j;
        }
    }
    for (int t = 0; t < ngroups; t++) {
        int32_t mn = 32, mx = 0;
        for (int32_t i = 0; i < alpha; i++) {
            if (e->len[t][i] > mx) mx = e->len[t][i];
            if (e->len[t][i] < mn) mn = e->len[t][i];
        }
        assign_codes(e->code[t], e->len[t], mn, mx, alpha);
    }
    /* the used-byte map */
    {
        uint8_t inuse16[16];
        for (int i = 0; i < 16; i++) {
            inuse16[i] = 0;
            for (int j = 0; j < 16; j++) if (e->inuse[i * 16 + j]) inuse16[i] = 1;
        }
        for (int i = 0; i < 16; i++) bsw(e, 1, inuse16[i]);
        for (int i = 0; i < 16; i++)
            if (inuse16[i])
                for (int j = 0; j < 16; j++) bsw(e, 1, e->inuse[i * 16 + j]);
    }
    bsw(e, 3, (uint32_t)ngroups);
    bsw(e, 15, (uint32_t)nsel);
    for (int32_t i = 0; i < nsel; i++) {
        for (int j = 0; j < e->selmtf[i]; j++) bsw(e, 1, 1);
        bsw(e, 1, 0);
    }
    for (int t = 0; t < ngroups; t++) {
        int32_t cur = e->len[t][0];
        bsw(e, 5, (uint32_t)cur);
        for (int32_t i = 0; i < alpha; i++) {
            while (cur < e->len[t][i]) { bsw(e, 2, 2); cur++; }
            while (cur > e->len[t][i]) { bsw(e, 2, 3); cur--; }
            bsw(e, 1, 0);
        }
    }
    int32_t sc = 0;
    for (int32_t gs = 0; gs < e->nmtf; sc++) {
        int32_t ge = gs + BZ2X_GROUP - 1;
        if (ge >= e->nmtf) ge = e->nmtf - 1;
        const uint8_t *l = e->len[e->selector[sc]];
        const int32_t *c = e->code[e->selector[sc]];
        for (int32_t i = gs; i <= ge; i++) bsw(e, l[mtfv[i]], (uint32_t)c[mtfv[i]]);
        gs = ge + 1;
    }
}

/* the filled block (nblock > 0) sorted and written; its CRC finished into *crc */
static void write_block(bz2x_enc *e, uint32_t *crc)
{
    *crc = ~e->blockcrc;
    int32_t optr = bz2x_sort(e->arr1, e->arr2, e->ftab, e->nblock);
    if (e->nsis) {
        /* NSIS: the block's first magic byte alone, no CRC, no randomised bit */
        bsw(e, 8, 0x31);
        if (e->nsis == 2) bsw(e, 1, 0);   /* (NSIS 2.0's betas: a randomised bit, never set) */
        bsw(e, 24, (uint32_t)optr);
        make_mtf_values(e);
        send_mtf_values(e);
        return;
    }
    static const uint8_t bm[6] = { 0x31, 0x41, 0x59, 0x26, 0x53, 0x59 };
    for (int i = 0; i < 6; i++) bsw(e, 8, bm[i]);
    bs_u32(e, *crc);
    bsw(e, 1, 0);   /* not randomised */
    bsw(e, 24, (uint32_t)optr);
    make_mtf_values(e);
    send_mtf_values(e);
}

int bz2x_block(bz2x_enc *e, const unsigned char *d, size_t n, unsigned level, const unsigned char **bits, uint64_t *nbits,
               uint32_t *crc)
{
    e->nsis = 0;
    if (n == 0 || level < 1 || level > 9) return -1;
    if (ensure_level(e, level) != 0) return -2;
    e->nblockmax = 100000 * (int32_t)level - 19;
    block_begin(e);
    e->in_ch = 256;
    e->in_len = 0;
    for (size_t i = 0; i < n; i++) {
        if (e->nblock >= e->nblockmax) return -1;   /* bzip2 ends a block before this byte */
        add_char(e, d[i]);
    }
    flush_rl(e);
    bs_init(e);
    if (zroom(e, BLOCK_BYTES(e->nblock)) != 0) return -2;
    write_block(e, crc);
    uint64_t nb = (uint64_t)e->numz * 8 + (uint64_t)e->bslive;
    bs_finish(e);
    memset(e->zb + e->numz, 0, 8);
    *bits = e->zb;
    *nbits = nb;
    return 0;
}

static size_t compress_any(bz2x_enc *e, unsigned char *dst, size_t cap, const unsigned char *src, size_t n, unsigned level, int nsis)
{
    if (level < 1 || level > 9 || ensure_level(e, level) != 0) return SIZE_MAX;
    e->nsis = nsis;
    e->nblockmax = 100000 * (int32_t)level - 19;
    bs_init(e);
    if (zroom(e, 64) != 0) return SIZE_MAX;
    if (!nsis) { bsw(e, 8, 'B'); bsw(e, 8, 'Z'); bsw(e, 8, 'h'); bsw(e, 8, '0' + level); }
    uint32_t comb = 0, crc;
    e->in_ch = 256;
    e->in_len = 0;
    block_begin(e);
    size_t i = 0;
    for (;;) {
        while (i < n && e->nblock < e->nblockmax) add_char(e, src[i++]);
        int last = i == n;
        if (last) flush_rl(e);   /* the run still open goes into the next block, unless this is the last */
        if (e->nblock > 0) {
            if (zroom(e, BLOCK_BYTES(e->nblock) + 64) != 0) return SIZE_MAX;
            write_block(e, &crc);
            comb = (comb << 1 | comb >> 31) ^ crc;
        }
        if (last) break;
        block_begin(e);
    }
    static const uint8_t em[6] = { 0x17, 0x72, 0x45, 0x38, 0x50, 0x90 };
    if (nsis) bsw(e, 8, em[0]);   /* NSIS: the end magic's first byte alone, no combined CRC */
    else {
        for (int k = 0; k < 6; k++) bsw(e, 8, em[k]);
        bs_u32(e, comb);
    }
    bs_finish(e);
    if (e->numz > cap) return SIZE_MAX;
    memcpy(dst, e->zb, e->numz);
    return e->numz;
}

size_t bz2x_compress(bz2x_enc *e, unsigned char *dst, size_t cap, const unsigned char *src, size_t n, unsigned level)
{
    return compress_any(e, dst, cap, src, n, level, 0);
}

size_t bz2x_compress_nsis(bz2x_enc *e, unsigned char *dst, size_t cap, const unsigned char *src, size_t n, unsigned level,
                          int randbit)
{
    return compress_any(e, dst, cap, src, n, level, randbit ? 2 : 1);
}
