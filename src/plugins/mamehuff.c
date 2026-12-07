/* mamehuff.c - MAME's Huffman coder (mamehuff.h). Adapted from MAME's src/lib/util/huffman.cpp, huffman.h and
 * bitstream.h: the same tree building, canonical codes and tree formats, in C over plain arrays.
 *
 * license:BSD-3-Clause
 * copyright-holders:Aaron Giles
 *
 * Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
 * following conditions are met: 1. Redistributions of source code must retain the above copyright notice, this list of
 * conditions and the following disclaimer. 2. Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation and/or other materials provided with the
 * distribution. 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or
 * promote products derived from this software without specific prior written permission.
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#include "mamehuff.h"

#include <stdlib.h>
#include <string.h>

/* ---- bits ---------------------------------------------------------------------------------------------------------- */

void mh_in_init(mh_bitin *b, const void *p, size_t len) { b->p = p; b->len = len; b->pos = 0; b->over = 0; }

uint32_t mh_read(mh_bitin *b, int n)
{
    uint32_t v = 0;
    for (int i = 0; i < n; ++i) {
        const uint64_t byte = b->pos >> 3;
        unsigned bit = 0;
        if (byte < b->len) bit = (b->p[byte] >> (7 - (b->pos & 7))) & 1u;
        else b->over = 1;
        v = (v << 1) | bit;
        b->pos++;
    }
    return v;
}

size_t mh_in_bytes(const mh_bitin *b) { return (size_t)((b->pos + 7) >> 3); }

void mh_out_init(mh_bitout *b, void *p, size_t cap) { b->p = p; b->cap = cap; b->pos = 0; b->over = 0; }

void mh_write(mh_bitout *b, uint32_t v, int n)
{
    for (int i = n - 1; i >= 0; --i) {
        const uint64_t byte = b->pos >> 3;
        if (byte >= b->cap) { b->over = 1; b->pos++; continue; }
        const unsigned sh = 7 - (unsigned)(b->pos & 7);
        if (sh == 7) b->p[byte] = 0;
        b->p[byte] |= (uint8_t)(((v >> i) & 1u) << sh);
        b->pos++;
    }
}

size_t mh_out_bytes(const mh_bitout *b) { return (size_t)((b->pos + 7) >> 3); }

/* ---- trees --------------------------------------------------------------------------------------------------------- */

int mh_assign(mh_tree *t)
{
    uint32_t histo[33] = { 0 };
    for (int c = 0; c < t->numcodes; ++c) {
        if (t->len[c] > t->maxbits) return -1;
        histo[t->len[c]]++;
    }
    uint32_t cur = 0;
    for (int l = 32; l > 0; --l) {
        const uint32_t next = (cur + histo[l]) >> 1;
        if (l != 1 && next * 2 != cur + histo[l]) return -1;
        histo[l] = cur;
        cur = next;
    }
    for (int c = 0; c < t->numcodes; ++c) {
        t->code[c] = 0;
        if (t->len[c]) t->code[c] = histo[t->len[c]]++;
    }
    /* (MAME accepts lengths whose codes overrun their width at length 1; a decoder must not) */
    for (int c = 0; c < t->numcodes; ++c)
        if (t->len[c] && (t->code[c] >> t->len[c]) != 0) return -1;
    /* the decoding tables: a length's codes are consecutive, in symbol order */
    uint32_t at = 0;
    for (int l = 0; l <= 32; ++l) {
        t->count[l] = 0;
        t->first[l] = UINT32_MAX;
        t->base[l] = at;
        for (int c = 0; c < t->numcodes; ++c)
            if (t->len[c] == l && l) {
                if (!t->count[l]) t->first[l] = t->code[c];
                t->count[l]++;
                t->sym[at++] = (uint16_t)c;
            }
    }
    return 0;
}

typedef struct hnode { int parent; uint32_t weight, bits; uint8_t numbits; } hnode;

/* MAME's tree_node_compare: larger weight first, then lower symbol first */
static int before(const hnode *a, const hnode *b)
{
    if (a->weight != b->weight) return (int)(b->weight - a->weight) < 0;
    return a->bits < b->bits;
}

/* MAME's build_tree at one weighting; returns the longest code */
static int build_tree(mh_tree *t, const uint32_t *histo, uint32_t total, uint32_t weight, hnode *node)
{
    int list[2 * MH_MAXCODES];
    int items = 0;
    memset(node, 0, sizeof(hnode) * 2 * MH_MAXCODES);
    for (int c = 0; c < 2 * t->numcodes; ++c) node[c].parent = -1;
    for (int c = 0; c < t->numcodes; ++c)
        if (histo[c]) {
            list[items++] = c;
            node[c].bits = (uint32_t)c;
            node[c].weight = (uint32_t)((uint64_t)histo[c] * weight / total);
            if (!node[c].weight) node[c].weight = 1;
        }
    /* sort: every key (weight, symbol) differs, so any sort gives qsort's order */
    for (int i = 1; i < items; ++i) {
        const int x = list[i];
        int j = i;
        while (j > 0 && before(&node[x], &node[list[j - 1]])) { list[j] = list[j - 1]; --j; }
        list[j] = x;
    }
    int next = t->numcodes;
    while (items > 1) {
        const int n1 = list[--items], n0 = list[--items];
        const int nn = next++;
        node[nn].parent = -1;
        node[n0].parent = node[n1].parent = nn;
        node[nn].weight = node[n0].weight + node[n1].weight;
        int at;
        for (at = 0; at < items; ++at)
            if (node[nn].weight > node[list[at]].weight) {
                memmove(&list[at + 1], &list[at], (size_t)(items - at) * sizeof list[0]);
                break;
            }
        list[at] = nn;
        items++;
    }
    int maxbits = 0;
    for (int c = 0; c < t->numcodes; ++c) {
        uint8_t nb = 0;
        if (node[c].weight > 0) {
            for (int p = c; node[p].parent >= 0; p = node[p].parent) nb++;
            if (!nb) nb = 1;
            if (nb > maxbits) maxbits = nb;
        }
        t->len[c] = nb;
    }
    return maxbits;
}

int mh_from_histo(mh_tree *t, const uint32_t *histo)
{
    hnode *node = malloc(sizeof(hnode) * 2 * MH_MAXCODES);
    if (!node) return -1;
    uint32_t count = 0;
    for (int c = 0; c < t->numcodes; ++c) count += histo[c];
    uint32_t lower = 0, upper = count * 2;
    for (;;) {
        const uint32_t w = (upper + lower) / 2;
        const int mb = build_tree(t, histo, count ? count : 1, w, node);
        if (mb <= t->maxbits) {
            lower = w;
            if (w == count || upper - lower <= 1) break;
        } else upper = w;
    }
    free(node);
    return mh_assign(t);
}

static int rle_bits(int maxbits) { return maxbits >= 16 ? 5 : maxbits >= 8 ? 4 : 3; }

int mh_import_rle(mh_tree *t, mh_bitin *b)
{
    const int nb = rle_bits(t->maxbits);
    int cur = 0;
    while (cur < t->numcodes) {
        int v = (int)mh_read(b, nb);
        if (v != 1) t->len[cur++] = (uint8_t)v;
        else {
            v = (int)mh_read(b, nb);
            if (v == 1) t->len[cur++] = 1;
            else {
                int rep = (int)mh_read(b, nb) + 3;
                if (cur + rep > t->numcodes) return -1;          /* MAME writes past its array here */
                while (rep--) t->len[cur++] = (uint8_t)v;
            }
        }
        if (b->over) return -1;
    }
    return mh_assign(t);
}

static void rle_bits_out(mh_bitout *b, int value, int rep, int nb)
{
    while (rep > 0) {
        if (value == 1) { mh_write(b, 1, nb); mh_write(b, 1, nb); rep--; }
        else if (rep <= 2) { mh_write(b, (uint32_t)value, nb); rep--; }
        else {
            int cur = rep - 3;
            if (cur > (1 << nb) - 1) cur = (1 << nb) - 1;
            mh_write(b, 1, nb); mh_write(b, (uint32_t)value, nb); mh_write(b, (uint32_t)cur, nb);
            rep -= cur + 3;
        }
    }
}

void mh_export_rle(const mh_tree *t, mh_bitout *b)
{
    const int nb = rle_bits(t->maxbits);
    int last = ~0, rep = 0;
    for (int c = 0; c < t->numcodes; ++c) {
        const int v = t->len[c];
        if (v == last) rep++;
        else {
            if (rep) rle_bits_out(b, last, rep, nb);
            last = v;
            rep = 1;
        }
    }
    rle_bits_out(b, last, rep, nb);
}

int mh_decode_one(const mh_tree *t, mh_bitin *b)
{
    /* canonical: the codes of one length are consecutive */
    uint32_t v = 0;
    for (int l = 1; l <= t->maxbits; ++l) {
        v = (v << 1) | mh_read(b, 1);
        if (t->count[l] && v >= t->first[l] && v - t->first[l] < t->count[l])
            return b->over ? -1 : t->sym[t->base[l] + (v - t->first[l])];
    }
    return -1;
}

static int rle_full_bits(int numcodes)
{
    uint32_t temp = (uint32_t)numcodes - 9;
    int n = 0;
    while (temp) temp >>= 1, n++;
    return n;
}

int mh_import_huffman(mh_tree *t, mh_bitin *b)
{
    mh_tree small = { .numcodes = 24, .maxbits = 6 };
    small.len[0] = (uint8_t)mh_read(b, 3);
    const int start = (int)mh_read(b, 3) + 1;
    int count = 0;
    for (int i = 1; i < 24; ++i) {
        if (i < start || count == 7) small.len[i] = 0;
        else {
            count = (int)mh_read(b, 3);
            small.len[i] = (uint8_t)(count == 7 ? 0 : count);
        }
    }
    if (mh_assign(&small)) return -1;
    const int full = rle_full_bits(t->numcodes);
    int last = 0, cur = 0;
    while (cur < t->numcodes) {
        const int v = mh_decode_one(&small, b);
        if (v < 0) return -1;
        if (v != 0) {
            if (v - 1 > 32) return -1;
            t->len[cur++] = (uint8_t)(last = v - 1);
        } else {
            int n = (int)mh_read(b, 3) + 2;
            if (n == 7 + 2) n += (int)mh_read(b, full);
            for (; n != 0 && cur < t->numcodes; n--) t->len[cur++] = (uint8_t)last;
        }
        if (b->over) return -1;
    }
    return mh_assign(t);
}

void mh_export_huffman(const mh_tree *t, mh_bitout *b)
{
    uint8_t rle[MH_MAXCODES + 1];
    uint16_t lens[MH_MAXCODES / 3 + 1];
    int nr = 0, nl = 0;
    uint32_t histo[24] = { 0 };
    int last = ~0, rep = 0;
#define PUT(x) (histo[rle[nr] = (uint8_t)(x)]++, nr++)
    for (int c = 0; c < t->numcodes; ++c) {
        const int v = t->len[c];
        if (v != last && rep > 0) {
            if (rep == 1) PUT(last + 1);
            else { PUT(0); lens[nl++] = (uint16_t)(rep - 2); }
        }
        if (v == last) rep++;
        else { PUT(v + 1); last = v; rep = 0; }
    }
    if (rep > 0) {
        if (rep == 1) PUT(last + 1);
        else { PUT(0); lens[nl++] = (uint16_t)(rep - 2); }
    }
#undef PUT
    mh_tree small = { .numcodes = 24, .maxbits = 6 };
    mh_from_histo(&small, histo);
    int first = 31, lastnz = 0;
    for (int i = 1; i < 24; ++i)
        if (small.len[i]) {
            if (first == 31) first = i;
            lastnz = i;
        }
    if (first > 8) first = 8;
    mh_write(b, small.len[0], 3);
    mh_write(b, (uint32_t)(first - 1), 3);
    for (int i = first; i <= lastnz; ++i) mh_write(b, small.len[i], 3);
    mh_write(b, 7, 3);
    const int full = rle_full_bits(t->numcodes);
    int li = 0;
    for (int i = 0; i < nr; ++i) {
        mh_encode_one(&small, b, rle[i]);
        if (rle[i] == 0) {
            const int n = lens[li++];
            if (n < 7) mh_write(b, (uint32_t)n, 3);
            else { mh_write(b, 7, 3); mh_write(b, (uint32_t)(n - 7), full); }
        }
    }
}

size_t mh8_encode(const uint8_t *src, size_t n, uint8_t *dst, size_t cap)
{
    uint32_t histo[256] = { 0 };
    for (size_t i = 0; i < n; ++i) histo[src[i]]++;
    mh_tree t = { .numcodes = 256, .maxbits = 16 };
    if (mh_from_histo(&t, histo)) return 0;
    mh_bitout b;
    mh_out_init(&b, dst, cap);
    mh_export_huffman(&t, &b);
    for (size_t i = 0; i < n; ++i) mh_encode_one(&t, &b, src[i]);
    return b.over ? 0 : mh_out_bytes(&b);
}

int mh8_decode(const uint8_t *src, size_t len, uint8_t *dst, size_t n)
{
    mh_tree t = { .numcodes = 256, .maxbits = 16 };
    mh_bitin b;
    mh_in_init(&b, src, len);
    if (mh_import_huffman(&t, &b)) return -1;
    for (size_t i = 0; i < n; ++i) {
        const int v = mh_decode_one(&t, &b);
        if (v < 0) return -1;
        dst[i] = (uint8_t)v;
    }
    return b.over ? -1 : 0;
}
