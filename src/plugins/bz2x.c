/* bz2x.c - bzip2 for the plugins (bz2x.h): the tables, the Huffman procedures and the decoder.
 *
 * Adapted from bzip2/libbzip2 1.0.8 (huffman.c, decompress.c, bzlib.c's BZ2_bzDecompress and unRLE_obuf_to_output_FAST,
 * crctable.c, randtable.c), whose notice follows. Altered from the original: one stream decoder that pulls its input,
 * decodes a whole block at a time (the same checks, in the same places: what 1.0.8 refuses is refused), looks most codes
 * up in a table built from bzip2's own decoding procedure, and undoes the BWT and the runs as 1.0.8's FAST path does.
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

/* ---- the tables ----------------------------------------------------------------------------------------------------- */

const uint32_t bz2x_crc_table[256] = {
    0x00000000u, 0x04c11db7u, 0x09823b6eu, 0x0d4326d9u, 0x130476dcu, 0x17c56b6bu, 0x1a864db2u, 0x1e475005u,
    0x2608edb8u, 0x22c9f00fu, 0x2f8ad6d6u, 0x2b4bcb61u, 0x350c9b64u, 0x31cd86d3u, 0x3c8ea00au, 0x384fbdbdu,
    0x4c11db70u, 0x48d0c6c7u, 0x4593e01eu, 0x4152fda9u, 0x5f15adacu, 0x5bd4b01bu, 0x569796c2u, 0x52568b75u,
    0x6a1936c8u, 0x6ed82b7fu, 0x639b0da6u, 0x675a1011u, 0x791d4014u, 0x7ddc5da3u, 0x709f7b7au, 0x745e66cdu,
    0x9823b6e0u, 0x9ce2ab57u, 0x91a18d8eu, 0x95609039u, 0x8b27c03cu, 0x8fe6dd8bu, 0x82a5fb52u, 0x8664e6e5u,
    0xbe2b5b58u, 0xbaea46efu, 0xb7a96036u, 0xb3687d81u, 0xad2f2d84u, 0xa9ee3033u, 0xa4ad16eau, 0xa06c0b5du,
    0xd4326d90u, 0xd0f37027u, 0xddb056feu, 0xd9714b49u, 0xc7361b4cu, 0xc3f706fbu, 0xceb42022u, 0xca753d95u,
    0xf23a8028u, 0xf6fb9d9fu, 0xfbb8bb46u, 0xff79a6f1u, 0xe13ef6f4u, 0xe5ffeb43u, 0xe8bccd9au, 0xec7dd02du,
    0x34867077u, 0x30476dc0u, 0x3d044b19u, 0x39c556aeu, 0x278206abu, 0x23431b1cu, 0x2e003dc5u, 0x2ac12072u,
    0x128e9dcfu, 0x164f8078u, 0x1b0ca6a1u, 0x1fcdbb16u, 0x018aeb13u, 0x054bf6a4u, 0x0808d07du, 0x0cc9cdcau,
    0x7897ab07u, 0x7c56b6b0u, 0x71159069u, 0x75d48ddeu, 0x6b93dddbu, 0x6f52c06cu, 0x6211e6b5u, 0x66d0fb02u,
    0x5e9f46bfu, 0x5a5e5b08u, 0x571d7dd1u, 0x53dc6066u, 0x4d9b3063u, 0x495a2dd4u, 0x44190b0du, 0x40d816bau,
    0xaca5c697u, 0xa864db20u, 0xa527fdf9u, 0xa1e6e04eu, 0xbfa1b04bu, 0xbb60adfcu, 0xb6238b25u, 0xb2e29692u,
    0x8aad2b2fu, 0x8e6c3698u, 0x832f1041u, 0x87ee0df6u, 0x99a95df3u, 0x9d684044u, 0x902b669du, 0x94ea7b2au,
    0xe0b41de7u, 0xe4750050u, 0xe9362689u, 0xedf73b3eu, 0xf3b06b3bu, 0xf771768cu, 0xfa325055u, 0xfef34de2u,
    0xc6bcf05fu, 0xc27dede8u, 0xcf3ecb31u, 0xcbffd686u, 0xd5b88683u, 0xd1799b34u, 0xdc3abdedu, 0xd8fba05au,
    0x690ce0eeu, 0x6dcdfd59u, 0x608edb80u, 0x644fc637u, 0x7a089632u, 0x7ec98b85u, 0x738aad5cu, 0x774bb0ebu,
    0x4f040d56u, 0x4bc510e1u, 0x46863638u, 0x42472b8fu, 0x5c007b8au, 0x58c1663du, 0x558240e4u, 0x51435d53u,
    0x251d3b9eu, 0x21dc2629u, 0x2c9f00f0u, 0x285e1d47u, 0x36194d42u, 0x32d850f5u, 0x3f9b762cu, 0x3b5a6b9bu,
    0x0315d626u, 0x07d4cb91u, 0x0a97ed48u, 0x0e56f0ffu, 0x1011a0fau, 0x14d0bd4du, 0x19939b94u, 0x1d528623u,
    0xf12f560eu, 0xf5ee4bb9u, 0xf8ad6d60u, 0xfc6c70d7u, 0xe22b20d2u, 0xe6ea3d65u, 0xeba91bbcu, 0xef68060bu,
    0xd727bbb6u, 0xd3e6a601u, 0xdea580d8u, 0xda649d6fu, 0xc423cd6au, 0xc0e2d0ddu, 0xcda1f604u, 0xc960ebb3u,
    0xbd3e8d7eu, 0xb9ff90c9u, 0xb4bcb610u, 0xb07daba7u, 0xae3afba2u, 0xaafbe615u, 0xa7b8c0ccu, 0xa379dd7bu,
    0x9b3660c6u, 0x9ff77d71u, 0x92b45ba8u, 0x9675461fu, 0x8832161au, 0x8cf30badu, 0x81b02d74u, 0x857130c3u,
    0x5d8a9099u, 0x594b8d2eu, 0x5408abf7u, 0x50c9b640u, 0x4e8ee645u, 0x4a4ffbf2u, 0x470cdd2bu, 0x43cdc09cu,
    0x7b827d21u, 0x7f436096u, 0x7200464fu, 0x76c15bf8u, 0x68860bfdu, 0x6c47164au, 0x61043093u, 0x65c52d24u,
    0x119b4be9u, 0x155a565eu, 0x18197087u, 0x1cd86d30u, 0x029f3d35u, 0x065e2082u, 0x0b1d065bu, 0x0fdc1becu,
    0x3793a651u, 0x3352bbe6u, 0x3e119d3fu, 0x3ad08088u, 0x2497d08du, 0x2056cd3au, 0x2d15ebe3u, 0x29d4f654u,
    0xc5a92679u, 0xc1683bceu, 0xcc2b1d17u, 0xc8ea00a0u, 0xd6ad50a5u, 0xd26c4d12u, 0xdf2f6bcbu, 0xdbee767cu,
    0xe3a1cbc1u, 0xe760d676u, 0xea23f0afu, 0xeee2ed18u, 0xf0a5bd1du, 0xf464a0aau, 0xf9278673u, 0xfde69bc4u,
    0x89b8fd09u, 0x8d79e0beu, 0x803ac667u, 0x84fbdbd0u, 0x9abc8bd5u, 0x9e7d9662u, 0x933eb0bbu, 0x97ffad0cu,
    0xafb010b1u, 0xab710d06u, 0xa6322bdfu, 0xa2f33668u, 0xbcb4666du, 0xb8757bdau, 0xb5365d03u, 0xb1f740b4u,
};
const int32_t bz2x_rnums[512] = {
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949, 214,
    733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436, 278, 496, 867, 210, 399, 680, 480, 51,
    878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623,
    150, 238, 59, 379, 684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647,
    73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874, 474, 882, 500, 594, 612,
    641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533, 221, 400, 386, 867, 600, 782,
    382, 596, 414, 171, 516, 375, 682, 485, 911, 276, 98, 553, 163, 354, 666, 933, 424, 341, 533, 870,
    227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68, 770, 919, 190, 373, 294, 822, 808, 206,
    184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67, 618, 276, 204, 918, 873, 777, 604, 560,
    951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934, 970, 447, 318, 353, 859, 672, 112, 785,
    645, 863, 803, 350, 139, 93, 354, 99, 820, 908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742,
    653, 282, 762, 623, 680, 81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250,
    170, 774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580, 124, 737, 594, 701, 612,
    669, 112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81,
    344, 805, 988, 739, 511, 655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228,
    433, 837, 553, 268, 926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700,
    946, 670, 656, 610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440,
    680, 879, 194, 572, 640, 724, 926, 56, 204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679,
    297, 59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329,
    343, 97, 430, 751, 497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430, 305,
    170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827, 150, 790, 288, 923,
    804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293, 465, 502, 56,
    661, 821, 976, 991, 658, 869, 905, 758, 745, 193, 768, 550, 608, 933, 378, 286, 215, 979, 792, 961,
    61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
    780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265, 203, 50, 668, 108,
    645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
};

uint32_t bz2x_crc(const unsigned char *p, size_t n)
{
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; ++i) c = BZ2X_CRC(c, p[i]);
    return ~c;
}

/* ---- Huffman (huffman.c) -------------------------------------------------------------------------------------------- */

/* a node's weight: its count << 8 | its depth (the tree's height below it), so that of two equal counts the shallower
 * comes first */
static uint32_t add_weights(uint32_t a, uint32_t b)
{
    uint32_t da = a & 0xff, db = b & 0xff;
    return ((a & 0xffffff00u) + (b & 0xffffff00u)) | (1 + (da > db ? da : db));
}

static void up_heap(int32_t *heap, const uint32_t *weight, int32_t z)
{
    int32_t tmp = heap[z];
    while (weight[tmp] < weight[heap[z >> 1]]) { heap[z] = heap[z >> 1]; z >>= 1; }
    heap[z] = tmp;
}

static void down_heap(int32_t *heap, const uint32_t *weight, int32_t nheap, int32_t z)
{
    int32_t tmp = heap[z];
    for (;;) {
        int32_t y = z << 1;
        if (y > nheap) break;
        if (y < nheap && weight[heap[y + 1]] < weight[heap[y]]) y++;
        if (weight[tmp] < weight[heap[y]]) break;
        heap[z] = heap[y];
        z = y;
    }
    heap[z] = tmp;
}

int bz2x_code_lengths(uint8_t *len, const int32_t *freq, int alpha, int maxlen)
{
    /* nodes and heap entries run from 1; entry 0 of both is a sentinel */
    int32_t heap[BZ2X_MAX_ALPHA + 2], parent[BZ2X_MAX_ALPHA * 2];
    uint32_t weight[BZ2X_MAX_ALPHA * 2];
    for (int i = 0; i < alpha; i++) weight[i + 1] = (uint32_t)(freq[i] == 0 ? 1 : freq[i]) << 8;
    for (;;) {
        int32_t nnodes = alpha, nheap = 0;
        heap[0] = 0;
        weight[0] = 0;
        parent[0] = -2;
        for (int32_t i = 1; i <= alpha; i++) {
            parent[i] = -1;
            heap[++nheap] = i;
            up_heap(heap, weight, nheap);
        }
        while (nheap > 1) {
            int32_t n1 = heap[1];
            heap[1] = heap[nheap--];
            down_heap(heap, weight, nheap, 1);
            int32_t n2 = heap[1];
            heap[1] = heap[nheap--];
            down_heap(heap, weight, nheap, 1);
            nnodes++;
            parent[n1] = parent[n2] = nnodes;
            weight[nnodes] = add_weights(weight[n1], weight[n2]);
            parent[nnodes] = -1;
            heap[++nheap] = nnodes;
            up_heap(heap, weight, nheap);
        }
        int too_long = 0;
        for (int32_t i = 1; i <= alpha; i++) {
            int32_t j = 0, k = i;
            while (parent[k] >= 0) { k = parent[k]; j++; }
            len[i - 1] = (uint8_t)j;
            if (j > maxlen) too_long = 1;
        }
        if (!too_long) return 0;
        /* every count c to 1 + c / 2, and again; when no count changes (all are 1 or 2: a complete tree) the tree would
         * be the same again: maxlen is too short for alpha symbols, and bzip2's loop would never end */
        int changed = 0;
        for (int32_t i = 1; i <= alpha; i++) {
            uint32_t w = (1 + (weight[i] >> 8) / 2) << 8;
            changed |= w != weight[i];
            weight[i] = w;
        }
        if (!changed) return -1;
    }
}

void bz2x_decode_tables(int32_t *limit, int32_t *base, int32_t *perm, const uint8_t *len, int minlen, int maxlen, int alpha)
{
    int32_t pp = 0, vec = 0;
    for (int i = minlen; i <= maxlen; i++)
        for (int j = 0; j < alpha; j++)
            if (len[j] == i) perm[pp++] = j;
    for (int i = 0; i < BZ2X_MAX_CODE_LEN; i++) base[i] = 0;
    for (int i = 0; i < alpha; i++) base[len[i] + 1]++;
    for (int i = 1; i < BZ2X_MAX_CODE_LEN; i++) base[i] += base[i - 1];
    for (int i = 0; i < BZ2X_MAX_CODE_LEN; i++) limit[i] = 0;
    for (int i = minlen; i <= maxlen; i++) {
        vec += base[i + 1] - base[i];
        limit[i] = vec - 1;
        vec <<= 1;
    }
    for (int i = minlen + 1; i <= maxlen; i++) base[i] = ((limit[i - 1] + 1) << 1) - base[i];
}

/* ---- the decoder (decompress.c, bzlib.c) ---------------------------------------------------------------------------- */

#define FAST_BITS 10                 /* codes of up to this many bits are looked up */
#define IBUF (1u << 16)

enum { S_HEAD, S_BLOCK, S_OUT, S_END, S_BAD };

struct bz2x_dec {
    bz2x_in_fn in;
    void *user;
    unsigned char ib[IBUF];
    size_t ipos, ilen;
    int ieof, trunc;                 /* trunc: a read past the input's end (the stream is refused) */
    uint64_t fetched;                /* input bytes taken into acc */
    uint64_t acc;                    /* the next bits, from bit 63 */
    unsigned nacc;
    int state;
    int nsis;                        /* NSIS's bzip2 (bz2x_dec_start_nsis) */
    unsigned level;
    uint32_t comb;                   /* the combined CRC so far */
    /* the block being output */
    uint32_t *tt;
    size_t ttcap;
    uint32_t nblock, taken, tpos;    /* taken: the BWT's bytes taken so far (of nblock) */
    int rand, have_k0;
    int32_t rtogo, rtpos;
    uint8_t k0, out_ch;
    uint32_t out_len, crc, stored_crc;
    /* the block's tables */
    uint8_t sel[BZ2X_MAX_SELECTORS];
    uint8_t len[6][BZ2X_MAX_ALPHA];
    int32_t limit[6][BZ2X_MAX_CODE_LEN], base[6][BZ2X_MAX_CODE_LEN], perm[6][BZ2X_MAX_ALPHA];
    int32_t minlen[6];
    uint16_t fast[6][1u << FAST_BITS];   /* (length << 9 | symbol), 0: decode it bit by bit */
};

bz2x_dec *bz2x_dec_new(void) { return calloc(1, sizeof(bz2x_dec)); }

void bz2x_dec_free(bz2x_dec *d)
{
    if (!d) return;
    free(d->tt);
    free(d);
}

void bz2x_dec_start(bz2x_dec *d, bz2x_in_fn in, void *user)
{
    d->in = in;
    d->user = user;
    d->ipos = d->ilen = 0;
    d->ieof = d->trunc = 0;
    d->fetched = 0;
    d->acc = 0;
    d->nacc = 0;
    d->state = S_HEAD;
    d->comb = 0;
    d->nsis = 0;
}

void bz2x_dec_start_nsis(bz2x_dec *d, bz2x_in_fn in, void *user, unsigned level, int randbit)
{
    bz2x_dec_start(d, in, user);
    d->nsis = randbit ? 2 : 1;
    d->level = level >= 1 && level <= 9 ? level : 9;
    d->state = S_BLOCK;
}

uint64_t bz2x_dec_used(const bz2x_dec *d) { return d->fetched - d->nacc / 8; }

/* more bits into acc (up to 57 or more), as far as the input goes */
static void fill(bz2x_dec *d)
{
    while (d->nacc <= 56) {
        if (d->ipos == d->ilen) {
            if (d->ieof) return;
            size_t n = d->in(d->user, d->ib, IBUF);
            if (n == 0 || n > IBUF) { d->ieof = 1; return; }
            d->ipos = 0;
            d->ilen = n;
        }
        d->acc |= (uint64_t)d->ib[d->ipos++] << (56 - d->nacc);
        d->nacc += 8;
        d->fetched++;
    }
}

/* the next n bits (1 to 32); past the input's end: zeros, and the stream refused */
static uint32_t get(bz2x_dec *d, unsigned n)
{
    if (d->nacc < n) {
        fill(d);
        if (d->nacc < n) { d->trunc = 1; d->nacc = n; }
    }
    uint32_t v = (uint32_t)(d->acc >> (64 - n));
    d->acc <<= n;
    d->nacc -= n;
    return v;
}

/* the fast table of table t: each FAST_BITS-bit prefix decoded by bzip2's procedure when it ends within the prefix */
static void make_fast(bz2x_dec *d, int t)
{
    const int32_t *limit = d->limit[t], *base = d->base[t], *perm = d->perm[t];
    for (uint32_t p = 0; p < (1u << FAST_BITS); ++p) {
        uint16_t e = 0;
        for (int zn = d->minlen[t]; zn <= FAST_BITS; ++zn) {
            int32_t zvec = (int32_t)(p >> (FAST_BITS - zn));
            if (zvec <= limit[zn]) {
                int32_t k = zvec - base[zn];
                if (k >= 0 && k < BZ2X_MAX_ALPHA) e = (uint16_t)(zn << 9 | perm[k]);
                break;
            }
        }
        d->fast[t][p] = e;
    }
}

/* one symbol of table t (GET_MTF_VAL), or -1 */
static int symbol(bz2x_dec *d, int t)
{
    if (d->nacc < FAST_BITS) fill(d);
    if (d->nacc >= FAST_BITS) {
        uint16_t e = d->fast[t][d->acc >> (64 - FAST_BITS)];
        if (e) {
            unsigned zn = e >> 9;
            d->acc <<= zn;
            d->nacc -= zn;
            return e & 511;
        }
    }
    int32_t zn = d->minlen[t];
    int32_t zvec = (int32_t)get(d, (unsigned)zn);
    for (;;) {
        if (zn > 20) return -1;   /* the longest code */
        if (zvec <= d->limit[t][zn]) break;
        zn++;
        zvec = zvec << 1 | (int32_t)get(d, 1);
    }
    int32_t k = zvec - d->base[t][zn];
    if (k < 0 || k >= BZ2X_MAX_ALPHA) return -1;
    return d->perm[t][k];
}

/* the next block's header and symbols, its BWT undone into tt (the stream's magic and size already read): 0 (S_OUT),
 * 1 (the end marker and the combined CRC read: S_END), -1 refused, -2 out of memory */
static int read_block(bz2x_dec *d)
{
    unsigned m0 = get(d, 8);
    if (d->nsis && (m0 == 0x17 || m0 == 0x31)) {
        if (d->trunc) return -1;
        if (m0 == 0x17) return 1;
        d->stored_crc = 0;
        d->rand = d->nsis == 2 ? (int)get(d, 1) : 0;
    } else if (d->nsis) return -1;
    else if (m0 == 0x17) {
        static const uint8_t em[5] = { 0x72, 0x45, 0x38, 0x50, 0x90 };
        for (int i = 0; i < 5; ++i) if (get(d, 8) != em[i] || d->trunc) return -1;
        uint32_t stored = get(d, 32);
        if (d->trunc || stored != d->comb) return -1;
        return 1;
    }
    if (!d->nsis) {
        if (m0 != 0x31) return -1;
        static const uint8_t bm[5] = { 0x41, 0x59, 0x26, 0x53, 0x59 };
        for (int i = 0; i < 5; ++i) if (get(d, 8) != bm[i] || d->trunc) return -1;
        d->stored_crc = get(d, 32);
        d->rand = (int)get(d, 1);
    }
    int32_t optr = (int32_t)get(d, 24);
    if (optr > 10 + 100000 * (int32_t)d->level) return -1;
    /* the used-byte map */
    uint8_t unseq[256];
    int nuse = 0;
    {
        uint32_t u16 = get(d, 16);
        for (int i = 0; i < 16; ++i)
            if (u16 & (0x8000u >> i)) {
                uint32_t w = get(d, 16);
                for (int j = 0; j < 16; ++j) if (w & (0x8000u >> j)) unseq[nuse++] = (uint8_t)(i * 16 + j);
            }
    }
    if (d->trunc || nuse == 0) return -1;
    int alpha = nuse + 2;
    /* the selectors (more than BZ2X_MAX_SELECTORS read, the rest never used) */
    int ngroups = (int)get(d, 3);
    if (ngroups < 2 || ngroups > 6) return -1;
    int32_t nsel = (int32_t)get(d, 15);
    if (d->trunc || nsel < 1) return -1;
    {
        uint8_t pos[6];
        for (int v = 0; v < ngroups; ++v) pos[v] = (uint8_t)v;
        for (int32_t i = 0; i < nsel; ++i) {
            int j = 0;
            while (get(d, 1)) {
                if (++j >= ngroups || d->trunc) return -1;
            }
            if (d->trunc) return -1;
            if (i < BZ2X_MAX_SELECTORS) {
                uint8_t v = pos[j];
                for (; j > 0; --j) pos[j] = pos[j - 1];
                pos[0] = v;
                d->sel[i] = v;
            }
        }
        if (nsel > BZ2X_MAX_SELECTORS) nsel = BZ2X_MAX_SELECTORS;
    }
    /* the code lengths, and the decoding tables */
    for (int t = 0; t < ngroups; ++t) {
        int32_t cur = (int32_t)get(d, 5);
        for (int i = 0; i < alpha; ++i) {
            for (;;) {
                if (cur < 1 || cur > 20 || d->trunc) return -1;
                if (!get(d, 1)) break;
                if (!get(d, 1)) cur++; else cur--;
            }
            d->len[t][i] = (uint8_t)cur;
        }
    }
    memset(d->perm, 0, sizeof d->perm);
    for (int t = 0; t < ngroups; ++t) {
        int mn = 32, mx = 0;
        for (int i = 0; i < alpha; ++i) {
            if (d->len[t][i] > mx) mx = d->len[t][i];
            if (d->len[t][i] < mn) mn = d->len[t][i];
        }
        bz2x_decode_tables(d->limit[t], d->base[t], d->perm[t], d->len[t], mn, mx, alpha);
        d->minlen[t] = mn;
        make_fast(d, t);
    }
    /* the symbols: move-to-front indexes and zero runs into tt */
    size_t nmax = 100000u * d->level;
    if (d->ttcap < nmax) {
        uint32_t *q = realloc(d->tt, nmax * sizeof *q);
        if (!q) return -2;
        d->tt = q;
        d->ttcap = nmax;
    }
    uint32_t *tt = d->tt;
    int32_t unz[256];
    memset(unz, 0, sizeof unz);
    uint8_t yy[256];
    for (int i = 0; i < 256; ++i) yy[i] = (uint8_t)i;
    const int eob = nuse + 1;
    uint32_t nblock = 0;
    int32_t gno = -1, gpos = 0, t = 0;
#define NEXT_SYM(s)                                                                                                         \
    do {                                                                                                                    \
        if (gpos == 0) {                                                                                                    \
            if (++gno >= nsel) return -1;                                                                                   \
            gpos = BZ2X_GROUP;                                                                                              \
            t = d->sel[gno];                                                                                                \
        }                                                                                                                   \
        gpos--;                                                                                                             \
        (s) = symbol(d, t);                                                                                                 \
        if ((s) < 0) return -1;                                                                                             \
    } while (0)
    int sym;
    NEXT_SYM(sym);
    for (;;) {
        if (sym == eob) break;
        if (sym <= 1) {
            int32_t es = -1, N = 1;
            do {
                /* N bounded so that es stays positive (bzip2 1.0.6 and later) */
                if (N >= 2 * 1024 * 1024) return -1;
                es += (sym + 1) * N;
                N *= 2;
                NEXT_SYM(sym);
            } while (sym <= 1);
            es++;
            uint8_t uc = unseq[yy[0]];
            unz[uc] += es;
            if ((uint32_t)es > nmax - nblock) return -1;
            for (int32_t k = 0; k < es; ++k) tt[nblock + (uint32_t)k] = uc;
            nblock += (uint32_t)es;
            continue;
        }
        if (nblock >= nmax) return -1;
        /* uc = MTF(sym - 1) */
        unsigned nn = (unsigned)sym - 1;
        uint8_t v = yy[nn];
        if (nn < 16) {
            uint8_t *z = yy + nn;
            for (; nn > 3; nn -= 4, z -= 4) { z[0] = z[-1]; z[-1] = z[-2]; z[-2] = z[-3]; z[-3] = z[-4]; }
            for (; nn > 0; --nn, --z) z[0] = z[-1];
        } else memmove(yy + 1, yy, nn);
        yy[0] = v;
        uint8_t uc = unseq[v];
        unz[uc]++;
        tt[nblock++] = uc;
        NEXT_SYM(sym);
    }
#undef NEXT_SYM
    if (d->trunc || optr < 0 || (uint32_t)optr >= nblock) return -1;
    /* the counts are each in [0, nblock] and add up to nblock: bzip2's checks of them always pass here */
    int32_t cftab[257];
    cftab[0] = 0;
    for (int i = 1; i <= 256; ++i) cftab[i] = cftab[i - 1] + unz[i - 1];
    for (uint32_t i = 0; i < nblock; ++i) {
        uint8_t uc = (uint8_t)(tt[i] & 0xff);
        tt[cftab[uc]++] |= i << 8;
    }
    d->nblock = nblock;
    d->tpos = tt[optr] >> 8;
    d->taken = 0;
    d->have_k0 = 0;
    d->rtogo = d->rtpos = 0;
    d->out_len = 0;
    d->crc = 0xffffffffu;
    return 0;
}

/* the BWT's next byte (BZ_GET_FAST, and the randomised blocks' mask) */
static inline uint8_t bwt_next(bz2x_dec *d)
{
    uint32_t p = d->tt[d->tpos];
    uint8_t c = (uint8_t)(p & 0xff);
    d->tpos = p >> 8;
    d->taken++;
    if (d->rand) {
        if (d->rtogo == 0) {
            d->rtogo = bz2x_rnums[d->rtpos];
            if (++d->rtpos == 512) d->rtpos = 0;
        }
        d->rtogo--;
        c ^= (uint8_t)(d->rtogo == 1);
    }
    return c;
}

/* the block's bytes (its runs undone) into out: 1 when the block is done, 0 when out is full first, -1 refused (a
 * run of four without its count byte: 1.0.8 reads one past the block there and refuses it) */
static int output(bz2x_dec *d, unsigned char *out, size_t cap, size_t *o)
{
    uint32_t crc = d->crc;
    size_t at = *o;
    int rc;
    for (;;) {
        if (d->out_len) {
            size_t k = d->out_len < cap - at ? d->out_len : cap - at;
            unsigned char c = d->out_ch;
            memset(out + at, c, k);
            for (size_t i = 0; i < k; ++i) crc = BZ2X_CRC(crc, c);
            at += k;
            d->out_len -= (uint32_t)k;
            if (d->out_len) { rc = 0; break; }
        }
        if (!d->have_k0 && d->taken == d->nblock) { rc = 1; break; }
        if (at == cap) { rc = 0; break; }
        uint8_t c = d->have_k0 ? d->k0 : bwt_next(d);
        d->have_k0 = 0;
        uint32_t r = 1;
        while (r < 4 && d->taken < d->nblock) {
            uint8_t x = bwt_next(d);
            if (x != c) { d->k0 = x; d->have_k0 = 1; break; }
            r++;
        }
        if (r == 4) {
            if (d->taken == d->nblock) { rc = -1; break; }
            r += bwt_next(d);
        }
        d->out_ch = c;
        d->out_len = r;
    }
    d->crc = crc;
    *o = at;
    return rc;
}

int bz2x_dec_read(bz2x_dec *d, unsigned char *out, size_t cap, size_t *made)
{
    size_t o = 0;
    *made = 0;
    for (;;) {
        switch (d->state) {
        case S_HEAD: {
            unsigned b = get(d, 8), z = get(d, 8), h = get(d, 8), s = get(d, 8);
            if (d->trunc || b != 'B' || z != 'Z' || h != 'h' || s < '1' || s > '9') { d->state = S_BAD; break; }
            d->level = s - '0';
            d->state = S_BLOCK;
            break;
        }
        case S_BLOCK: {
            int r = read_block(d);
            if (r == -2) { d->state = S_BAD; return BZ2X_NOMEM; }
            d->state = r < 0 ? S_BAD : r == 1 ? S_END : S_OUT;
            break;
        }
        case S_OUT: {
            int r = output(d, out, cap, &o);
            if (r < 0) { d->state = S_BAD; break; }
            if (r == 0) { *made = o; return BZ2X_MORE; }
            if (!d->nsis && ~d->crc != d->stored_crc) { d->state = S_BAD; break; }
            d->comb = (d->comb << 1 | d->comb >> 31) ^ ~d->crc;
            d->state = S_BLOCK;
            break;
        }
        case S_END:
            *made = o;
            return BZ2X_END;
        default:
            *made = 0;
            return BZ2X_BAD;
        }
    }
}

/* ---- one stream in memory ------------------------------------------------------------------------------------------- */

typedef struct memin { const unsigned char *p; size_t n, at; } memin;
static size_t memin_fn(void *user, unsigned char *buf, size_t cap)
{
    memin *m = user;
    size_t k = m->n - m->at < cap ? m->n - m->at : cap;
    memcpy(buf, m->p + m->at, k);
    m->at += k;
    return k;
}

int bz2x_decompress(unsigned char *dst, size_t cap, size_t *dn, const unsigned char *src, size_t sn, size_t *used)
{
    bz2x_dec *d = bz2x_dec_new();
    if (!d) return -2;
    memin m = { src, sn, 0 };
    bz2x_dec_start(d, memin_fn, &m);
    size_t o = 0;
    int rc;
    for (;;) {
        size_t k;
        int r = bz2x_dec_read(d, dst + o, cap - o, &k);
        o += k;
        if (r == BZ2X_END) { rc = 0; break; }
        if (r != BZ2X_MORE || o == cap) { rc = r == BZ2X_NOMEM ? -2 : -1; break; }
    }
    if (rc == 0) {
        *dn = o;
        if (used) *used = (size_t)bz2x_dec_used(d);
    }
    bz2x_dec_free(d);
    return rc;
}
