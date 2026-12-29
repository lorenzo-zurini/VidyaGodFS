/* dgofl.c - Go's compress/flate encoder, exact (dgofl.h): deflate.h's unit kind 6.
 *
 * Adapted from Go's standard library, compress/flate (deflate.go, deflatefast.go, huffman_bit_writer.go,
 * huffman_code.go, token.go) of Go 1.26.0, under this licence:
 *
 *   Copyright 2009 The Go Authors.
 *
 *   Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
 *   following conditions are met:
 *
 *      * Redistributions of source code must retain the above copyright notice, this list of conditions and the
 *        following disclaimer.
 *      * Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
 *        following disclaimer in the documentation and/or other materials provided with the distribution.
 *      * Neither the name of Google LLC nor the names of its contributors may be used to endorse or promote products
 *        derived from this software without specific prior written permission.
 *
 *   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 *   INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 *   DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 *   SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 *   SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 *   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 *   OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * What was kept: every decision of the encoder (the levels table, the hash, the chain walk and its 4096-byte rule for
 * 4-byte matches, the lazy step, the 16384-token blocks, the window shift, BestSpeed's table and skipping, the block
 * type choices and their size formulas, the length-limited Huffman builder and its ties, the code-length run coding,
 * the stored block's padding, Close's empty final stored block). What changed: the writer's 240-byte buffer is gone (the
 * bytes are the same), the Write loop pulls from a callback (Go's output does not depend on how Write is called: its
 * step stops with at least 262 bytes of lookahead, so the same positions see the same window), and the state is one
 * struct so it can be copied.
 *
 * The one known difference between the releases this makes (1.8 to 1.26): BestSpeed past 2^30 bytes (dgofl.h).
 */
#include "dgofl.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define WSIZE 32768
#define WMASK (WSIZE - 1)
#define MINM 4                 /* minMatchLength */
#define MAXM 258               /* maxMatchLength */
#define MAXOFF 32768           /* maxMatchOffset */
#define MAXBT 16384            /* maxFlateBlockTokens */
#define MAXSTORE 65535         /* maxStoreBlockSize */
#define HBITS 17
#define HSIZE (1 << HBITS)
#define HMASK (HSIZE - 1)
#define MAXHOFF (1 << 24)
#define SKIPNEVER INT_MAX
#define NLIT 286               /* maxNumLit */
#define NOFF 30
#define NCG 19
#define BADCODE 255
#define ENDBLOCK 256
#define LCSTART 257
#define MATCHTYPE (1u << 30)
#define LSHIFT 22
#define OMASK ((1u << LSHIFT) - 1)
#define FTBITS 14              /* deflatefast's tableBits */
#define FTSIZE (1 << FTBITS)
#define FTMASK (FTSIZE - 1)
#define BUFRESET (INT32_MAX - MAXSTORE * 2)
#define HASHMUL 0x1e35a7bdu

static const struct { int good, lazy, nice, chain, skip; } LEVELS[10] = {
    { 0, 0, 0, 0, 0 }, { 0, 0, 0, 0, 0 },
    { 4, 0, 16, 8, 5 }, { 4, 0, 32, 32, 6 },
    { 4, 4, 16, 16, SKIPNEVER }, { 8, 16, 32, 32, SKIPNEVER }, { 8, 16, 128, 128, SKIPNEVER },
    { 8, 32, 128, 256, SKIPNEVER }, { 32, 128, 258, 1024, SKIPNEVER }, { 32, 258, 258, 4096, SKIPNEVER },
};

static const int8_t LEXTRA[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint32_t LBASE[29] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 255 };
static const int8_t OEXTRA[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
static const uint32_t OBASE[30] = { 0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0006, 0x0008, 0x000c, 0x0010, 0x0018,
    0x0020, 0x0030, 0x0040, 0x0060, 0x0080, 0x00c0, 0x0100, 0x0180, 0x0200, 0x0300, 0x0400, 0x0600, 0x0800, 0x0c00,
    0x1000, 0x1800, 0x2000, 0x3000, 0x4000, 0x6000 };
static const uint32_t CGORDER[NCG] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

typedef struct hcode { uint16_t code, len; } hcode;
typedef struct lnode { uint16_t lit; int32_t freq; } lnode;

/* tables made once: lengthCodes, offsetCodes, the fixed encodings and huffOffset */
static uint8_t LCODES[256];
static uint8_t OCODES[256];
static hcode FIXLIT[NLIT], FIXOFF[NOFF], HUFFOFF[NOFF];
static volatile int tables_ready;

static uint16_t rev16(uint16_t v, int n)
{
    uint16_t r = 0;
    for (int i = 0; i < n; i++) { r = (uint16_t)(r << 1 | (v & 1)); v >>= 1; }
    return r;
}

static void tables(void)
{
    if (tables_ready) return;
    for (int code = 0; code < 29; code++) {
        uint32_t lo = LBASE[code], hi = code < 28 ? LBASE[code + 1] : 256;
        if (code == 27) hi = 255;          /* 255 alone is code 28 */
        for (uint32_t l = lo; l < hi && l < 256; l++) LCODES[l] = (uint8_t)code;
    }
    LCODES[255] = 28;
    for (int code = 0; code < 16; code++)
        for (uint32_t o = OBASE[code]; o < (code < 15 ? OBASE[code + 1] : 256); o++) OCODES[o] = (uint8_t)code;
    for (int ch = 0; ch < NLIT; ch++) {
        uint16_t bits, size;
        if (ch < 144) { bits = (uint16_t)(ch + 48); size = 8; }
        else if (ch < 256) { bits = (uint16_t)(ch + 400 - 144); size = 9; }
        else if (ch < 280) { bits = (uint16_t)(ch - 256); size = 7; }
        else { bits = (uint16_t)(ch + 192 - 280); size = 8; }
        FIXLIT[ch].code = rev16(bits, size); FIXLIT[ch].len = size;
    }
    for (int ch = 0; ch < NOFF; ch++) { FIXOFF[ch].code = rev16((uint16_t)ch, 5); FIXOFF[ch].len = 5; }
    memset(HUFFOFF, 0, sizeof HUFFOFF);
    HUFFOFF[0].code = 0; HUFFOFF[0].len = 1;   /* generate() with offsetFreq[0] = 1 alone */
    tables_ready = 1;
}

static uint32_t lcode(uint32_t len) { return LCODES[len]; }
static uint32_t ocode(uint32_t off)
{
    if (off < 256) return OCODES[off];
    if (off >> 7 < 256) return OCODES[off >> 7] + 14u;
    return OCODES[off >> 14] + 28u;
}

/* ---- the state ---------------------------------------------------------------------------------------------------- */

typedef struct fentry { uint32_t val; int32_t offset; } fentry;

struct dgofl {
    /* the stream */
    int level;
    uint64_t content_n, pulled, out_given;
    dgofl_pull_fn pull;
    void *ctx;
    int closed, done, failed;
    /* compressor */
    int good, lazy, nice, chain, skip;
    int wlen;                           /* the window's length: 2 * WSIZE (levels 2..9) or MAXSTORE */
    int index, windowEnd, blockStart, byteAvailable, sync;
    int length, offset, maxInsertIndex, chainHead, hashOffset;
    int ntok;
    /* deflatefast */
    int32_t cur;
    int prevLen;
    /* bit writer */
    uint64_t bits;
    unsigned nbits;
    /* the Huffman writer's tables (only their lengths and codes of the symbols a block uses are read) */
    int32_t litFreq[NLIT], offFreq[NOFF], cgFreq[NCG];
    uint8_t codegen[NLIT + NOFF + 1];
    hcode litEnc[NLIT], offEnc[NOFF], cgEnc[NCG];
    uint8_t window[2 * WSIZE];
    uint32_t tokens[MAXSTORE + 2];
    uint32_t hashHead[HSIZE];
    uint32_t hashPrev[WSIZE];
    fentry table[FTSIZE];
    uint8_t prev[MAXSTORE];
    /* the output not yet given (not part of a snapshot: a snapshot is taken with none pending) */
    uint8_t *out;
    size_t on, ocap;
};

static int out_room(dgofl *e, size_t add)
{
    if (e->on + add <= e->ocap) return 0;
    size_t c = e->ocap ? e->ocap : 65536;
    while (c < e->on + add) c *= 2;
    uint8_t *p = realloc(e->out, c);
    if (!p) { e->failed = 1; return -1; }
    e->out = p; e->ocap = c;
    return 0;
}

/* ---- huffmanBitWriter --------------------------------------------------------------------------------------------- */

static void put6(dgofl *e)
{
    if (out_room(e, 6)) return;
    uint64_t b = e->bits;
    for (int i = 0; i < 6; i++) e->out[e->on++] = (uint8_t)(b >> (8 * i));
    e->bits >>= 48;
    e->nbits -= 48;
}
static void write_bits(dgofl *e, uint32_t b, unsigned nb)
{
    e->bits |= (uint64_t)b << e->nbits;
    e->nbits += nb;
    if (e->nbits >= 48) put6(e);
}
static void write_code(dgofl *e, hcode c) { write_bits(e, c.code, c.len); }
static void bw_flush(dgofl *e)
{
    while (e->nbits) {
        if (out_room(e, 1)) return;
        e->out[e->on++] = (uint8_t)e->bits;
        e->bits >>= 8;
        e->nbits = e->nbits > 8 ? e->nbits - 8 : 0;
    }
    e->bits = 0;
}
static void write_bytes(dgofl *e, const uint8_t *p, size_t n)
{
    bw_flush(e);                        /* (nbits is a whole number of bytes here) */
    if (out_room(e, n)) return;
    memcpy(e->out + e->on, p, n);
    e->on += n;
}

static int cmp_freq(const void *a, const void *b)
{
    const lnode *x = a, *y = b;
    if (x->freq != y->freq) return x->freq < y->freq ? -1 : 1;
    return x->lit < y->lit ? -1 : x->lit > y->lit;
}
static int cmp_lit(const void *a, const void *b)
{
    const lnode *x = a, *y = b;
    return x->lit < y->lit ? -1 : x->lit > y->lit;
}

typedef struct linfo { int32_t level, lastFreq, nextCharFreq, nextPairFreq, needed; } linfo;

/* huffmanEncoder.bitCounts: list holds n nodes by increasing frequency and room for a sentinel at list[n] */
static int bit_counts(lnode *list, int32_t n, int32_t maxBits, int32_t *bitCount)
{
    list[n].lit = 0xFFFF; list[n].freq = INT32_MAX;
    if (maxBits > n - 1) maxBits = n - 1;
    linfo levels[17];
    int32_t leaf[17][17];
    memset(levels, 0, sizeof levels);
    memset(leaf, 0, sizeof leaf);
    for (int32_t lv = 1; lv <= maxBits; lv++) {
        levels[lv].level = lv;
        levels[lv].lastFreq = list[1].freq;
        levels[lv].nextCharFreq = list[2].freq;
        levels[lv].nextPairFreq = list[0].freq + list[1].freq;
        leaf[lv][lv] = 2;
        if (lv == 1) levels[lv].nextPairFreq = INT32_MAX;
    }
    levels[maxBits].needed = 2 * n - 4;
    int32_t lv = maxBits;
    for (;;) {
        linfo *l = &levels[lv];
        if (l->nextPairFreq == INT32_MAX && l->nextCharFreq == INT32_MAX) {
            l->needed = 0;
            levels[lv + 1].nextPairFreq = INT32_MAX;
            lv++;
            continue;
        }
        int32_t prevFreq = l->lastFreq;
        if (l->nextCharFreq < l->nextPairFreq) {
            int32_t k = leaf[lv][lv] + 1;
            l->lastFreq = l->nextCharFreq;
            leaf[lv][lv] = k;
            l->nextCharFreq = list[k].freq;
        } else {
            l->lastFreq = l->nextPairFreq;
            memcpy(leaf[lv], leaf[lv - 1], (size_t)lv * sizeof leaf[0][0]);
            levels[l->level - 1].needed = 2;
        }
        if (--l->needed == 0) {
            if (l->level == maxBits) break;
            levels[l->level + 1].nextPairFreq = prevFreq + l->lastFreq;
            lv++;
        } else {
            while (levels[lv - 1].needed > 0) lv--;
        }
    }
    int bits = 1;
    for (int32_t k = maxBits; k > 0; k--) { bitCount[bits] = leaf[maxBits][k] - leaf[maxBits][k - 1]; bits++; }
    bitCount[0] = 0;
    return maxBits;
}

/* huffmanEncoder.generate over n frequencies, codes of at most maxBits bits */
static void generate(hcode *codes, const int32_t *freq, int n, int32_t maxBits)
{
    lnode list[NLIT + 1];
    int count = 0;
    for (int i = 0; i < n; i++) {
        if (freq[i] != 0) { list[count].lit = (uint16_t)i; list[count].freq = freq[i]; count++; }
        else codes[i].len = 0;
    }
    if (count <= 2) {
        for (int i = 0; i < count; i++) { codes[list[i].lit].code = (uint16_t)i; codes[list[i].lit].len = 1; }
        return;
    }
    qsort(list, (size_t)count, sizeof list[0], cmp_freq);
    int32_t bitCount[17];
    int32_t mb = bit_counts(list, count, maxBits, bitCount);
    /* assignEncodingAndSize */
    uint16_t code = 0;
    int len = count;
    for (int32_t nb = 0; nb <= mb; nb++) {
        code = (uint16_t)(code << 1);
        int32_t bits = bitCount[nb];
        if (nb == 0 || bits == 0) continue;
        lnode *chunk = list + len - bits;
        qsort(chunk, (size_t)bits, sizeof chunk[0], cmp_lit);
        for (int32_t i = 0; i < bits; i++) {
            codes[chunk[i].lit].code = rev16(code, nb);
            codes[chunk[i].lit].len = (uint16_t)nb;
            code++;
        }
        len -= bits;
    }
}

static int bit_length(const hcode *codes, const int32_t *freq, int n)
{
    int total = 0;
    for (int i = 0; i < n; i++) if (freq[i] != 0) total += freq[i] * codes[i].len;
    return total;
}

static void generate_codegen(dgofl *e, int numLiterals, int numOffsets, const hcode *lit, const hcode *off)
{
    memset(e->cgFreq, 0, sizeof e->cgFreq);
    uint8_t *cg = e->codegen;
    for (int i = 0; i < numLiterals; i++) cg[i] = (uint8_t)lit[i].len;
    for (int i = 0; i < numOffsets; i++) cg[numLiterals + i] = (uint8_t)off[i].len;
    cg[numLiterals + numOffsets] = BADCODE;
    uint8_t size = cg[0];
    int count = 1, outIndex = 0;
    for (int inIndex = 1; size != BADCODE; inIndex++) {
        uint8_t nextSize = cg[inIndex];
        if (nextSize == size) { count++; continue; }
        if (size != 0) {
            cg[outIndex++] = size;
            e->cgFreq[size]++;
            count--;
            while (count >= 3) {
                int n = count < 6 ? count : 6;
                cg[outIndex++] = 16;
                cg[outIndex++] = (uint8_t)(n - 3);
                e->cgFreq[16]++;
                count -= n;
            }
        } else {
            while (count >= 11) {
                int n = count < 138 ? count : 138;
                cg[outIndex++] = 18;
                cg[outIndex++] = (uint8_t)(n - 11);
                e->cgFreq[18]++;
                count -= n;
            }
            if (count >= 3) {
                cg[outIndex++] = 17;
                cg[outIndex++] = (uint8_t)(count - 3);
                e->cgFreq[17]++;
                count = 0;
            }
        }
        count--;
        for (; count >= 0; count--) { cg[outIndex++] = size; e->cgFreq[size]++; }
        size = nextSize;
        count = 1;
    }
    cg[outIndex] = BADCODE;
}

static int dynamic_size(dgofl *e, const hcode *lit, const hcode *off, int extraBits, int *numCodegens)
{
    int nc = NCG;
    while (nc > 4 && e->cgFreq[CGORDER[nc - 1]] == 0) nc--;
    int header = 3 + 5 + 5 + 4 + 3 * nc + bit_length(e->cgEnc, e->cgFreq, NCG) + e->cgFreq[16] * 2 + e->cgFreq[17] * 3 + e->cgFreq[18] * 7;
    *numCodegens = nc;
    return header + bit_length(lit, e->litFreq, NLIT) + bit_length(off, e->offFreq, NOFF) + extraBits;
}

static void write_stored_header(dgofl *e, int length, int eof)
{
    write_bits(e, eof ? 1u : 0u, 3);
    bw_flush(e);
    write_bits(e, (uint32_t)length, 16);
    write_bits(e, (uint32_t)(uint16_t)~(uint16_t)length, 16);
}

static void write_dynamic_header(dgofl *e, int numLiterals, int numOffsets, int numCodegens, int eof)
{
    write_bits(e, eof ? 5u : 4u, 3);
    write_bits(e, (uint32_t)(numLiterals - 257), 5);
    write_bits(e, (uint32_t)(numOffsets - 1), 5);
    write_bits(e, (uint32_t)(numCodegens - 4), 4);
    for (int i = 0; i < numCodegens; i++) write_bits(e, e->cgEnc[CGORDER[i]].len, 3);
    for (int i = 0;;) {
        int cw = e->codegen[i++];
        if (cw == BADCODE) break;
        write_code(e, e->cgEnc[cw]);
        if (cw == 16) write_bits(e, e->codegen[i++], 2);
        else if (cw == 17) write_bits(e, e->codegen[i++], 3);
        else if (cw == 18) write_bits(e, e->codegen[i++], 7);
    }
}

/* indexTokens: tokens[0..n) with the end marker last */
static void index_tokens(dgofl *e, const uint32_t *tokens, int n, int *numLiterals, int *numOffsets)
{
    memset(e->litFreq, 0, sizeof e->litFreq);
    memset(e->offFreq, 0, sizeof e->offFreq);
    for (int i = 0; i < n; i++) {
        uint32_t t = tokens[i];
        if (t < MATCHTYPE) { e->litFreq[t]++; continue; }
        uint32_t length = (t - MATCHTYPE) >> LSHIFT, offset = t & OMASK;
        e->litFreq[LCSTART + lcode(length)]++;
        e->offFreq[ocode(offset)]++;
    }
    int nl = NLIT;
    while (e->litFreq[nl - 1] == 0) nl--;
    int no = NOFF;
    while (no > 0 && e->offFreq[no - 1] == 0) no--;
    if (no == 0) { e->offFreq[0] = 1; no = 1; }
    generate(e->litEnc, e->litFreq, NLIT, 15);
    generate(e->offEnc, e->offFreq, NOFF, 15);
    *numLiterals = nl;
    *numOffsets = no;
}

static void write_tokens(dgofl *e, const uint32_t *tokens, int n, const hcode *le, const hcode *oe)
{
    for (int i = 0; i < n; i++) {
        uint32_t t = tokens[i];
        if (t < MATCHTYPE) { write_code(e, le[t]); continue; }
        uint32_t length = (t - MATCHTYPE) >> LSHIFT;
        uint32_t lc = lcode(length);
        write_code(e, le[lc + LCSTART]);
        if (LEXTRA[lc] > 0) write_bits(e, length - LBASE[lc], (unsigned)LEXTRA[lc]);
        uint32_t offset = t & OMASK;
        uint32_t oc = ocode(offset);
        write_code(e, oe[oc]);
        if (OEXTRA[oc] > 0) write_bits(e, offset - OBASE[oc], (unsigned)OEXTRA[oc]);
    }
}

/* writeBlock: input may be NULL (not storable). tokens has room for one more. */
static void hw_write_block(dgofl *e, uint32_t *tokens, int n, int eof, const uint8_t *input, int ninput)
{
    tokens[n++] = ENDBLOCK;
    int numLiterals, numOffsets;
    index_tokens(e, tokens, n, &numLiterals, &numOffsets);
    int extraBits = 0;
    int storable = input != NULL && ninput <= MAXSTORE;
    int storedSize = storable ? (ninput + 5) * 8 : 0;
    if (storable) {
        for (int lc = LCSTART + 8; lc < numLiterals; lc++) extraBits += e->litFreq[lc] * LEXTRA[lc - LCSTART];
        for (int oc = 4; oc < numOffsets; oc++) extraBits += e->offFreq[oc] * OEXTRA[oc];
    }
    const hcode *le = FIXLIT, *oe = FIXOFF;
    int size = 3 + bit_length(FIXLIT, e->litFreq, NLIT) + bit_length(FIXOFF, e->offFreq, NOFF) + extraBits;
    generate_codegen(e, numLiterals, numOffsets, e->litEnc, e->offEnc);
    generate(e->cgEnc, e->cgFreq, NCG, 7);
    int numCodegens;
    int dsize = dynamic_size(e, e->litEnc, e->offEnc, extraBits, &numCodegens);
    if (dsize < size) { size = dsize; le = e->litEnc; oe = e->offEnc; }
    if (storable && storedSize < size) {
        write_stored_header(e, ninput, eof);
        write_bytes(e, input, (size_t)ninput);
        return;
    }
    if (le == FIXLIT) write_bits(e, eof ? 3u : 2u, 3);
    else write_dynamic_header(e, numLiterals, numOffsets, numCodegens, eof);
    write_tokens(e, tokens, n, le, oe);
}

static void hw_write_block_dynamic(dgofl *e, uint32_t *tokens, int n, int eof, const uint8_t *input, int ninput)
{
    tokens[n++] = ENDBLOCK;
    int numLiterals, numOffsets;
    index_tokens(e, tokens, n, &numLiterals, &numOffsets);
    generate_codegen(e, numLiterals, numOffsets, e->litEnc, e->offEnc);
    generate(e->cgEnc, e->cgFreq, NCG, 7);
    int numCodegens;
    int size = dynamic_size(e, e->litEnc, e->offEnc, 0, &numCodegens);
    if (input && ninput <= MAXSTORE && (ninput + 5) * 8 < size + (size >> 4)) {
        write_stored_header(e, ninput, eof);
        write_bytes(e, input, (size_t)ninput);
        return;
    }
    write_dynamic_header(e, numLiterals, numOffsets, numCodegens, eof);
    write_tokens(e, tokens, n, e->litEnc, e->offEnc);
}

static void hw_write_block_huff(dgofl *e, int eof, const uint8_t *input, int ninput)
{
    memset(e->litFreq, 0, sizeof e->litFreq);
    for (int i = 0; i < ninput; i++) e->litFreq[input[i]]++;
    e->litFreq[ENDBLOCK] = 1;
    e->offFreq[0] = 1;
    generate(e->litEnc, e->litFreq, NLIT, 15);
    generate_codegen(e, ENDBLOCK + 1, 1, e->litEnc, HUFFOFF);
    generate(e->cgEnc, e->cgFreq, NCG, 7);
    int numCodegens;
    int size = dynamic_size(e, e->litEnc, HUFFOFF, 0, &numCodegens);
    if (ninput <= MAXSTORE && (ninput + 5) * 8 < size + (size >> 4)) {
        write_stored_header(e, ninput, eof);
        write_bytes(e, input, (size_t)ninput);
        return;
    }
    write_dynamic_header(e, ENDBLOCK + 1, 1, numCodegens, eof);
    for (int i = 0; i < ninput; i++) write_code(e, e->litEnc[input[i]]);
    write_code(e, e->litEnc[ENDBLOCK]);
}

static void write_stored_block(dgofl *e, const uint8_t *p, int n)
{
    write_stored_header(e, n, 0);
    write_bytes(e, p, (size_t)n);
}

/* ---- compressor (levels 2..9) ------------------------------------------------------------------------------------- */

static uint32_t hash4(const uint8_t *b)
{
    return (((uint32_t)b[3] | (uint32_t)b[2] << 8 | (uint32_t)b[1] << 16 | (uint32_t)b[0] << 24) * HASHMUL) >> (32 - HBITS);
}

static int fill_deflate(dgofl *e)
{
    if (e->index >= 2 * WSIZE - (MINM + MAXM)) {
        memmove(e->window, e->window + WSIZE, WSIZE);
        e->index -= WSIZE;
        e->windowEnd -= WSIZE;
        if (e->blockStart >= WSIZE) e->blockStart -= WSIZE;
        else e->blockStart = INT_MAX;
        e->hashOffset += WSIZE;
        if (e->hashOffset > MAXHOFF) {
            int delta = e->hashOffset - 1;
            e->hashOffset -= delta;
            e->chainHead -= delta;
            for (int i = 0; i < WSIZE; i++) e->hashPrev[i] = (int)e->hashPrev[i] > delta ? (uint32_t)((int)e->hashPrev[i] - delta) : 0;
            for (int i = 0; i < HSIZE; i++) e->hashHead[i] = (int)e->hashHead[i] > delta ? (uint32_t)((int)e->hashHead[i] - delta) : 0;
        }
    }
    uint64_t left = e->content_n - e->pulled;
    int n = 2 * WSIZE - e->windowEnd;
    if ((uint64_t)n > left) n = (int)left;
    if (n && e->pull(e->ctx, e->window + e->windowEnd, (size_t)n)) { e->failed = 1; return -1; }
    e->windowEnd += n;
    e->pulled += (uint64_t)n;
    return 0;
}

static void c_write_block(dgofl *e, int index)
{
    if (index > 0) {
        const uint8_t *w = NULL;
        int nw = 0;
        if (e->blockStart <= index) { w = e->window + e->blockStart; nw = index - e->blockStart; }
        e->blockStart = index;
        hw_write_block(e, e->tokens, e->ntok, 0, w, nw);
    }
}

static int match_len(const uint8_t *a, const uint8_t *b, int max)
{
    for (int i = 0; i < max; i++) if (a[i] != b[i]) return i;
    return max;
}

static int find_match(dgofl *e, int pos, int prevHead, int prevLength, int lookahead, int *olen, int *ooff)
{
    int minMatchLook = lookahead < MAXM ? lookahead : MAXM;
    const uint8_t *win = e->window;            /* win[0 : pos + minMatchLook] */
    int nice = minMatchLook;
    if (e->nice < nice) nice = e->nice;
    int tries = e->chain;
    int length = prevLength, offset = 0, ok = 0;
    if (length >= e->good) tries >>= 2;
    uint8_t wEnd = win[pos + length];
    const uint8_t *wPos = win + pos;
    int minIndex = pos - WSIZE;
    for (int i = prevHead; tries > 0; tries--) {
        if (wEnd == win[i + length]) {
            int n = match_len(win + i, wPos, minMatchLook);
            if (n > length && (n > MINM || pos - i <= 4096)) {
                length = n;
                offset = pos - i;
                ok = 1;
                if (n >= nice) break;
                wEnd = win[pos + n];
            }
        }
        if (i == minIndex) break;
        i = (int)e->hashPrev[i & WMASK] - e->hashOffset;
        if (i < minIndex || i < 0) break;
    }
    *olen = length;
    *ooff = offset;
    return ok;
}

static uint32_t lit_token(uint32_t l) { return l; }
static uint32_t match_token(uint32_t xlength, uint32_t xoffset) { return MATCHTYPE + (xlength << LSHIFT) + xoffset; }

static void c_deflate(dgofl *e)
{
    if (e->windowEnd - e->index < MINM + MAXM && !e->sync) return;
    e->maxInsertIndex = e->windowEnd - (MINM - 1);
    for (;;) {
        int lookahead = e->windowEnd - e->index;
        if (lookahead < MINM + MAXM) {
            if (!e->sync) break;
            if (lookahead == 0) {
                if (e->byteAvailable) {
                    e->tokens[e->ntok++] = lit_token(e->window[e->index - 1]);
                    e->byteAvailable = 0;
                }
                if (e->ntok > 0) { c_write_block(e, e->index); e->ntok = 0; }
                break;
            }
        }
        if (e->index < e->maxInsertIndex) {
            uint32_t h = hash4(e->window + e->index);
            uint32_t *hh = &e->hashHead[h & HMASK];
            e->chainHead = (int)*hh;
            e->hashPrev[e->index & WMASK] = (uint32_t)e->chainHead;
            *hh = (uint32_t)(e->index + e->hashOffset);
        }
        int prevLength = e->length, prevOffset = e->offset;
        e->length = MINM - 1;
        e->offset = 0;
        int minIndex = e->index - WSIZE;
        if (minIndex < 0) minIndex = 0;
        if (e->chainHead - e->hashOffset >= minIndex &&
            ((e->skip != SKIPNEVER && lookahead > MINM - 1) ||
             (e->skip == SKIPNEVER && lookahead > prevLength && prevLength < e->lazy))) {
            int nl, no;
            if (find_match(e, e->index, e->chainHead - e->hashOffset, MINM - 1, lookahead, &nl, &no)) { e->length = nl; e->offset = no; }
        }
        if ((e->skip != SKIPNEVER && e->length >= MINM) ||
            (e->skip == SKIPNEVER && prevLength >= MINM && e->length <= prevLength)) {
            if (e->skip != SKIPNEVER) e->tokens[e->ntok++] = match_token((uint32_t)(e->length - 3), (uint32_t)(e->offset - 1));
            else e->tokens[e->ntok++] = match_token((uint32_t)(prevLength - 3), (uint32_t)(prevOffset - 1));
            if (e->length <= e->skip) {
                int newIndex = e->skip != SKIPNEVER ? e->index + e->length : e->index + prevLength - 1;
                int index = e->index;
                for (index++; index < newIndex; index++) {
                    if (index < e->maxInsertIndex) {
                        uint32_t h = hash4(e->window + index);
                        uint32_t *hh = &e->hashHead[h & HMASK];
                        e->hashPrev[index & WMASK] = *hh;
                        *hh = (uint32_t)(index + e->hashOffset);
                    }
                }
                e->index = index;
                if (e->skip == SKIPNEVER) { e->byteAvailable = 0; e->length = MINM - 1; }
            } else {
                e->index += e->length;
            }
            if (e->ntok == MAXBT) { c_write_block(e, e->index); e->ntok = 0; }
        } else {
            if (e->skip != SKIPNEVER || e->byteAvailable) {
                int i = e->skip != SKIPNEVER ? e->index : e->index - 1;
                e->tokens[e->ntok++] = lit_token(e->window[i]);
                if (e->ntok == MAXBT) { c_write_block(e, i + 1); e->ntok = 0; }
            }
            e->index++;
            if (e->skip == SKIPNEVER) e->byteAvailable = 1;
        }
    }
}

/* ---- deflatefast (level 1) ---------------------------------------------------------------------------------------- */

static uint32_t load32(const uint8_t *b, int i) { return (uint32_t)b[i] | (uint32_t)b[i + 1] << 8 | (uint32_t)b[i + 2] << 16 | (uint32_t)b[i + 3] << 24; }
static uint64_t load64(const uint8_t *b, int i) { return (uint64_t)load32(b, i) | (uint64_t)load32(b, i + 4) << 32; }
static uint32_t fhash(uint32_t u) { return (u * HASHMUL) >> (32 - FTBITS); }

static void f_shift_offsets(dgofl *e)
{
    if (e->prevLen == 0) {
        memset(e->table, 0, sizeof e->table);
        e->cur = MAXOFF + 1;
        return;
    }
    for (int i = 0; i < FTSIZE; i++) {
        int64_t v = (int64_t)e->table[i].offset - e->cur + MAXOFF + 1;
        e->table[i].offset = v < 0 ? 0 : (int32_t)v;
    }
    e->cur = MAXOFF + 1;
}

static void f_reset(dgofl *e)
{
    e->prevLen = 0;
    e->cur += MAXOFF;
    if (e->cur >= BUFRESET) f_shift_offsets(e);
}

static int32_t f_match_len(dgofl *e, int32_t s, int32_t t, const uint8_t *src, int n)
{
    int s1 = s + MAXM - 4;
    if (s1 > n) s1 = n;
    if (t >= 0) {
        int len = s1 - s;
        for (int i = 0; i < len; i++) if (src[s + i] != src[t + i]) return i;
        return len;
    }
    int32_t tp = e->prevLen + t;
    if (tp < 0) return 0;
    int alen = s1 - s, blen = e->prevLen - tp;
    if (blen > alen) blen = alen;
    for (int i = 0; i < blen; i++) if (src[s + i] != e->prev[tp + i]) return i;
    int32_t m = blen;
    if (s + m == s1) return m;
    int len = s1 - (s + m);
    for (int i = 0; i < len; i++) if (src[s + m + i] != src[i]) return i + m;
    return len + m;
}

/* deflateFast.encode of src[0..n) into e->tokens; returns the count */
static int f_encode(dgofl *e, const uint8_t *src, int n)
{
    int nt = 0;
    if (e->cur >= BUFRESET) f_shift_offsets(e);
    if (n < 1 + 1 + 15) {
        e->cur += MAXSTORE;
        e->prevLen = 0;
        for (int i = 0; i < n; i++) e->tokens[nt++] = lit_token(src[i]);
        return nt;
    }
    int32_t sLimit = n - 15;
    int32_t nextEmit = 0, s = 0;
    uint32_t cv = load32(src, s);
    uint32_t nextHash = fhash(cv);
    for (;;) {
        int32_t skip = 32, nextS = s;
        fentry candidate;
        for (;;) {
            s = nextS;
            int32_t between = skip >> 5;
            nextS = s + between;
            skip += between;
            if (nextS > sLimit) goto remainder;
            candidate = e->table[nextHash & FTMASK];
            uint32_t now = load32(src, nextS);
            e->table[nextHash & FTMASK].offset = s + e->cur;
            e->table[nextHash & FTMASK].val = cv;
            nextHash = fhash(now);
            int32_t offset = s - (candidate.offset - e->cur);
            if (offset > MAXOFF || cv != candidate.val) { cv = now; continue; }
            break;
        }
        for (int32_t i = nextEmit; i < s; i++) e->tokens[nt++] = lit_token(src[i]);
        for (;;) {
            s += 4;
            int32_t t = candidate.offset - e->cur + 4;
            int32_t l = f_match_len(e, s, t, src, n);
            e->tokens[nt++] = match_token((uint32_t)(l + 4 - 3), (uint32_t)(s - t - 1));
            s += l;
            nextEmit = s;
            if (s >= sLimit) goto remainder;
            uint64_t x = load64(src, s - 1);
            uint32_t prevHash = fhash((uint32_t)x);
            e->table[prevHash & FTMASK].offset = e->cur + s - 1;
            e->table[prevHash & FTMASK].val = (uint32_t)x;
            x >>= 8;
            uint32_t currHash = fhash((uint32_t)x);
            candidate = e->table[currHash & FTMASK];
            e->table[currHash & FTMASK].offset = e->cur + s;
            e->table[currHash & FTMASK].val = (uint32_t)x;
            int32_t offset = s - (candidate.offset - e->cur);
            if (offset > MAXOFF || (uint32_t)x != candidate.val) {
                cv = (uint32_t)(x >> 8);
                nextHash = fhash(cv);
                s++;
                break;
            }
        }
    }
remainder:
    for (int32_t i = nextEmit; i < n; i++) e->tokens[nt++] = lit_token(src[i]);
    e->cur += n;
    memcpy(e->prev, src, (size_t)n);
    e->prevLen = n;
    return nt;
}

static void enc_speed(dgofl *e)
{
    if (e->windowEnd < MAXSTORE) {
        if (!e->sync) return;
        if (e->windowEnd < 128) {
            if (e->windowEnd == 0) return;
            if (e->windowEnd <= 16) write_stored_block(e, e->window, e->windowEnd);
            else hw_write_block_huff(e, 0, e->window, e->windowEnd);
            e->windowEnd = 0;
            f_reset(e);
            return;
        }
    }
    int nt = f_encode(e, e->window, e->windowEnd);
    if (nt > e->windowEnd - (e->windowEnd >> 4)) hw_write_block_huff(e, 0, e->window, e->windowEnd);
    else hw_write_block_dynamic(e, e->tokens, nt, 0, e->window, e->windowEnd);
    e->windowEnd = 0;
}

/* ---- levels 0 and -2 ---------------------------------------------------------------------------------------------- */

static int fill_store(dgofl *e)
{
    uint64_t left = e->content_n - e->pulled;
    int n = MAXSTORE - e->windowEnd;
    if ((uint64_t)n > left) n = (int)left;
    if (n && e->pull(e->ctx, e->window + e->windowEnd, (size_t)n)) { e->failed = 1; return -1; }
    e->windowEnd += n;
    e->pulled += (uint64_t)n;
    return 0;
}

static void store(dgofl *e)
{
    if (e->windowEnd > 0 && (e->windowEnd == MAXSTORE || e->sync)) {
        write_stored_block(e, e->window, e->windowEnd);
        e->windowEnd = 0;
    }
}

static void store_huff(dgofl *e)
{
    if ((e->windowEnd < MAXSTORE && !e->sync) || e->windowEnd == 0) return;
    hw_write_block_huff(e, 0, e->window, e->windowEnd);
    e->windowEnd = 0;
}

static void step(dgofl *e)
{
    if (e->level == 0) store(e);
    else if (e->level == -2) store_huff(e);
    else if (e->level == 1) enc_speed(e);
    else c_deflate(e);
}
static int fill(dgofl *e) { return e->level >= 2 ? fill_deflate(e) : fill_store(e); }

/* ---- the interface ------------------------------------------------------------------------------------------------ */

int dgofl_makes(int level) { return level >= -2 && level <= 9; }

dgofl *dgofl_new(int level, uint64_t content_n, dgofl_pull_fn pull, void *ctx)
{
    if (!dgofl_makes(level)) return NULL;
    if (level == -1) level = 6;
    tables();
    dgofl *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->level = level;
    e->content_n = content_n;
    e->pull = pull;
    e->ctx = ctx;
    if (level >= 2) {
        e->good = LEVELS[level].good; e->lazy = LEVELS[level].lazy; e->nice = LEVELS[level].nice;
        e->chain = LEVELS[level].chain; e->skip = LEVELS[level].skip;
        e->wlen = 2 * WSIZE;
        e->hashOffset = 1;
        e->length = MINM - 1;
        e->chainHead = -1;
    } else {
        e->wlen = MAXSTORE;
        e->cur = MAXSTORE;            /* newDeflateFast */
    }
    return e;
}

void dgofl_free(dgofl *e)
{
    if (!e) return;
    free(e->out);
    free(e);
}

int dgofl_more(dgofl *e, const uint8_t **out, size_t *n)
{
    *out = NULL;
    *n = 0;
    if (e->failed) return -1;
    if (e->done) return 0;
    e->out_given += e->on;
    e->on = 0;
    if (e->pulled < e->content_n) {
        /* Write: step, then fill */
        step(e);
        if (!e->failed) fill(e);
    } else {
        /* Close: sync, step, the empty final stored block */
        e->sync = 1;
        step(e);
        write_stored_header(e, 0, 1);
        bw_flush(e);
        e->done = 1;
    }
    if (e->failed) return -1;
    *out = e->out;
    *n = e->on;
    if (e->done) { e->out_given += e->on; e->on = 0; }
    return 1;
}

uint64_t dgofl_out_pos(const dgofl *e) { return e->out_given + e->on; }

struct dgofl_snap { dgofl e; };

dgofl_snap *dgofl_save(const dgofl *e)
{
    if (e->failed) return NULL;
    dgofl_snap *s = malloc(sizeof *s);
    if (!s) return NULL;
    s->e = *e;
    /* the piece last given is the caller's: the copy starts after it */
    s->e.out_given = e->out_given + e->on;
    s->e.on = 0;
    s->e.out = NULL;
    s->e.ocap = 0;
    return s;
}

void dgofl_snap_free(dgofl_snap *s) { free(s); }
uint64_t dgofl_snap_out_pos(const dgofl_snap *s) { return s->e.out_given; }
uint64_t dgofl_snap_pull_from(const dgofl_snap *s) { return s->e.pulled; }

dgofl *dgofl_restore(const dgofl_snap *s, dgofl_pull_fn pull, void *ctx)
{
    dgofl *e = malloc(sizeof *e);
    if (!e) return NULL;
    *e = s->e;
    e->pull = pull;
    e->ctx = ctx;
    return e;
}
