/* dizip.c - Info-ZIP's deflate encoder, exact (dizip.h): deflate.h's unit kind 7.
 *
 * ALTERED VERSION of Info-ZIP's zip 3.0 deflate.c and trees.c (adapted into one streaming encoder module of VidyaGod,
 * not an Info-ZIP release), under this licence:
 *
 *   This is version 2007-Mar-4 of the Info-ZIP license.
 *   Copyright (c) 1990-2007 Info-ZIP.  All rights reserved.
 *
 *   For the purposes of this copyright and license, "Info-ZIP" is defined as the following set of individuals:
 *     Mark Adler, John Bush, Karl Davis, Harald Denker, Jean-Michel Dubois, Jean-loup Gailly, Hunter Goatley, Ed Gordon,
 *     Ian Gorman, Chris Herborth, Dirk Haase, Greg Hartwig, Robert Heath, Jonathan Hudson, Paul Kienitz, David
 *     Kirschbaum, Johnny Lee, Onno van der Linden, Igor Mandrichenko, Steve P. Miller, Sergio Monesi, Keith Owens, George
 *     Petrov, Greg Roelofs, Kai Uwe Rommel, Steve Salisbury, Dave Smith, Steven M. Schweda, Christian Spieler, Cosmin
 *     Truta, Antoine Verheijen, Paul von Behren, Rich Wales, Mike White.
 *
 *   This software is provided "as is," without warranty of any kind, express or implied.  In no event shall Info-ZIP
 *   or its contributors be held liable for any direct, indirect, incidental, special or consequential damages arising
 *   out of the use of or inability to use this software.
 *
 *   Permission is granted to anyone to use this software for any purpose, including commercial applications, and to
 *   alter it and redistribute it freely, subject to the above disclaimer and the following restrictions:
 *     1. Redistributions of source code (in whole or in part) must retain the above copyright notice, definition,
 *        disclaimer, and this list of conditions.
 *     2. Redistributions in binary form (compiled executables and libraries) must reproduce the above copyright notice,
 *        definition, disclaimer, and this list of conditions in documentation and/or other materials provided with the
 *        distribution.  The sole exception to this condition is redistribution of a standard UnZipSFX binary
 *        (including SFXWiz) as part of a self-extracting archive; that is permitted without inclusion of this license,
 *        as long as the normal SFX banner has not been removed from the binary or disabled.
 *     3. Altered versions--including, but not limited to, ports to new operating systems, existing ports with new
 *        graphical interfaces, versions with modified or added functionality, and dynamic, shared, or static library
 *        versions not from Info-ZIP--must be plainly marked as such and must not be misrepresented as being the
 *        original source or, if binaries, compiled from the original source.  Such altered versions also must not be
 *        misrepresented as being Info-ZIP releases--including, but not limited to, labeling of the altered versions
 *        with the names "Info-ZIP" (or any variation thereof, including, but not limited to, different
 *        capitalizations), "Pocket UnZip," "WiZ" or "MacZip" without the explicit permission of Info-ZIP.  Such altered
 *        versions are further prohibited from misrepresentative use of the Zip-Bugs or Info-ZIP e-mail addresses or the
 *        Info-ZIP URL(s), such as to imply Info-ZIP will provide support for the altered versions.
 *     4. Info-ZIP retains the right to use the names "Info-ZIP," "Zip," "UnZip," "UnZipSFX," "WiZ," "Pocket UnZip,"
 *        "Pocket Zip," and "MacZip" for its own source and binary releases.
 *
 * What was kept: deflate.c's lm_init, fill_window, longest_match (the portable C version: the UNALIGNED_OK and assembly
 * versions find the same matches), deflate_fast and deflate, with the compile options as parameters (HASH_BITS,
 * LIT_BUFSIZE, DEFL_UNDETERM, the 16-bit first read); trees.c's ct_init tables, ct_tally (with its early block cut),
 * flush_block, build_tree, gen_bitlen, gen_codes, scan_tree, send_tree, build_bl_tree, send_all_trees,
 * compress_block and copy_block, decision for decision. What changed: globals became one struct (the encoder's state,
 * copyable); the input is pulled from a callback; the output goes to a buffer; zip's "store the whole file" branch of
 * flush_block is left out (a member it takes is a stored member, never a deflate stream); FORCE_METHOD, PGP, MMAP,
 * BIG_MEM and the debugging code are left out.
 */
#include "dizip.h"

#include <stdlib.h>
#include <string.h>

#define WSIZE 0x8000u
#define WMASK (WSIZE - 1)
#define MIN_MATCH 3
#define MAX_MATCH 258
#define MIN_LOOKAHEAD (MAX_MATCH + MIN_MATCH + 1)
#define MAX_DIST (WSIZE - MIN_LOOKAHEAD)
#define TOO_FAR 4096
#define MS_CHUNK 32768u
#define GUARD 512

#define MAX_BITS 15
#define MAX_BL_BITS 7
#define LENGTH_CODES 29
#define LITERALS 256
#define END_BLOCK 256
#define L_CODES (LITERALS + 1 + LENGTH_CODES)
#define D_CODES 30
#define BL_CODES 19
#define STORED_BLOCK 0
#define STATIC_TREES 1
#define DYN_TREES 2
#define HEAP_SIZE (2 * L_CODES + 1)
#define REP_3_6 16
#define REPZ_3_10 17
#define REPZ_11_138 18
#define LIT_MAX 0x8000u

static const int extra_lbits[LENGTH_CODES] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const int extra_dbits[D_CODES] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
static const int extra_blbits[BL_CODES] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7 };
static const uint8_t bl_order[BL_CODES] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

static const struct { uint16_t good, lazy, nice, chain; } CONFIG[10] = {
    { 0, 0, 0, 0 }, { 4, 4, 8, 4 }, { 4, 5, 16, 8 }, { 4, 6, 32, 32 },
    { 4, 4, 16, 16 }, { 8, 16, 32, 32 }, { 8, 16, 128, 128 }, { 8, 32, 128, 256 }, { 32, 128, 258, 1024 }, { 32, 258, 258, 4096 } };

/* ct_data: Freq and Code share a field, as Dad and Len do (trees.c's unions) */
typedef struct ct_data { uint16_t fc, dl; } ct_data;
#define Freq fc
#define Code fc
#define Dad dl
#define Len dl

typedef struct tree_desc {
    int which;                         /* 0 dyn_ltree, 1 dyn_dtree, 2 bl_tree */
    const int *extra_bits;
    int extra_base, elems, max_length, max_code;
} tree_desc;

/* trees.c's constant tables, made once */
static uint8_t length_code[MAX_MATCH - MIN_MATCH + 1];
static uint8_t dist_code[512];
static int base_length[LENGTH_CODES];
static int base_dist[D_CODES];
static ct_data static_ltree[L_CODES + 2];
static ct_data static_dtree[D_CODES];
static volatile int tables_ready;

static unsigned bi_reverse(unsigned code, int len)
{
    unsigned res = 0;
    do { res |= code & 1; code >>= 1; res <<= 1; } while (--len > 0);
    return res >> 1;
}

static void gen_codes_with(ct_data *tree, int max_code, const uint16_t *bl_count)
{
    uint16_t next_code[MAX_BITS + 1];
    uint16_t code = 0;
    for (int bits = 1; bits <= MAX_BITS; bits++) next_code[bits] = code = (uint16_t)((code + bl_count[bits - 1]) << 1);
    for (int n = 0; n <= max_code; n++) {
        int len = tree[n].Len;
        if (len == 0) continue;
        tree[n].Code = (uint16_t)bi_reverse(next_code[len]++, len);
    }
}

static void tables(void)
{
    if (tables_ready) return;
    int n, code, length = 0, dist = 0;
    for (code = 0; code < LENGTH_CODES - 1; code++) {
        base_length[code] = length;
        for (n = 0; n < (1 << extra_lbits[code]); n++) length_code[length++] = (uint8_t)code;
    }
    length_code[length - 1] = (uint8_t)code;
    for (code = 0; code < 16; code++) {
        base_dist[code] = dist;
        for (n = 0; n < (1 << extra_dbits[code]); n++) dist_code[dist++] = (uint8_t)code;
    }
    dist >>= 7;
    for (; code < D_CODES; code++) {
        base_dist[code] = dist << 7;
        for (n = 0; n < (1 << (extra_dbits[code] - 7)); n++) dist_code[256 + dist++] = (uint8_t)code;
    }
    uint16_t bl_count[MAX_BITS + 1] = { 0 };
    n = 0;
    while (n <= 143) static_ltree[n++].Len = 8, bl_count[8]++;
    while (n <= 255) static_ltree[n++].Len = 9, bl_count[9]++;
    while (n <= 279) static_ltree[n++].Len = 7, bl_count[7]++;
    while (n <= 287) static_ltree[n++].Len = 8, bl_count[8]++;
    gen_codes_with(static_ltree, L_CODES + 1, bl_count);
    for (n = 0; n < D_CODES; n++) { static_dtree[n].Len = 5; static_dtree[n].Code = (uint16_t)bi_reverse((unsigned)n, 5); }
    tables_ready = 1;
}

static unsigned d_code(unsigned dist) { return dist < 256 ? dist_code[dist] : dist_code[256 + (dist >> 7)]; }

struct dizip {
    dizip_params p;
    uint64_t content_n, pulled, out_given;
    dizip_pull_fn pull;
    void *ctx;
    int phase, failed;                 /* phase 0 running, 1 done */
    /* deflate.c */
    unsigned hash_size, hash_mask, h_shift, lit_bufsize;
    unsigned ins_h, prev_length, strstart, match_start, lookahead, max_lazy_match, good_match, max_chain_length;
    int nice_match, eofile, level;
    long block_start;
    /* deflate()'s loop variables */
    int hash_head, nil;
    unsigned maxd;                     /* (arc-zipgame) the match distance limit: MAX_DIST or p.max_dist */
    unsigned prev_match, match_length, fast_length;
    uint64_t limit;                    /* (MSZIP) the content end of the current block; else content_n */
    int discard;                       /* (MSZIP) the history block's output is not given */
    int match_available;
    /* trees.c */
    ct_data dyn_ltree[HEAP_SIZE], dyn_dtree[2 * D_CODES + 1], bl_tree[2 * BL_CODES + 1];
    tree_desc l_desc, d_desc, bl_desc;
    uint16_t bl_count[MAX_BITS + 1];
    int heap[2 * L_CODES + 1], heap_len, heap_max;
    uint8_t depth[2 * L_CODES + 1];
    unsigned last_lit, last_dist, last_flags;
    uint8_t flags, flag_bit;
    unsigned long opt_len, static_len;
    uint8_t l_buf[LIT_MAX];
    uint16_t d_buf[LIT_MAX];
    uint8_t flag_buf[LIT_MAX / 8];
    /* bits */
    uint32_t bi_buf;
    int bi_valid;
    uint8_t window[2 * WSIZE + GUARD];
    int32_t prev[WSIZE];
    int32_t head[1u << 15];
    /* output not yet given (not part of a snapshot: taken with none pending) */
    uint8_t *out;
    size_t on, ocap;
};

/* ---- output ------------------------------------------------------------------------------------------------------- */

static int out_room(dizip *e, size_t add)
{
    if (e->on + add <= e->ocap) return 0;
    size_t c = e->ocap ? e->ocap : 65536;
    while (c < e->on + add) c *= 2;
    uint8_t *q = realloc(e->out, c);
    if (!q) { e->failed = 1; return -1; }
    e->out = q; e->ocap = c;
    return 0;
}
static void put_byte(dizip *e, unsigned c) { if (!out_room(e, 1)) e->out[e->on++] = (uint8_t)c; }
static void send_bits(dizip *e, unsigned value, int length)
{
    e->bi_buf |= (uint32_t)value << e->bi_valid;
    e->bi_valid += length;
    while (e->bi_valid >= 8) { put_byte(e, e->bi_buf & 0xff); e->bi_buf >>= 8; e->bi_valid -= 8; }
}
static void bi_windup(dizip *e)
{
    if (e->bi_valid > 0) put_byte(e, e->bi_buf & 0xff);
    e->bi_buf = 0;
    e->bi_valid = 0;
}
#define send_code(e, c, tree) send_bits(e, (tree)[c].Code, (tree)[c].Len)

static ct_data *tree_of(dizip *e, int which) { return which == 0 ? e->dyn_ltree : which == 1 ? e->dyn_dtree : e->bl_tree; }
static const ct_data *stree_of(int which) { return which == 0 ? static_ltree : which == 1 ? static_dtree : NULL; }

/* ---- trees.c ------------------------------------------------------------------------------------------------------ */

static void init_block(dizip *e)
{
    for (int n = 0; n < L_CODES; n++) e->dyn_ltree[n].Freq = 0;
    for (int n = 0; n < D_CODES; n++) e->dyn_dtree[n].Freq = 0;
    for (int n = 0; n < BL_CODES; n++) e->bl_tree[n].Freq = 0;
    e->dyn_ltree[END_BLOCK].Freq = 1;
    e->opt_len = e->static_len = 0;
    e->last_lit = e->last_dist = e->last_flags = 0;
    e->flags = 0;
    e->flag_bit = 1;
}

#define SMALLEST 1
#define smaller(tree, n, m) ((tree)[n].Freq < (tree)[m].Freq || ((tree)[n].Freq == (tree)[m].Freq && e->depth[n] <= e->depth[m]))

static void pqdownheap(dizip *e, ct_data *tree, int k)
{
    int v = e->heap[k];
    int j = k << 1;
    while (j <= e->heap_len) {
        if (j < e->heap_len && smaller(tree, e->heap[j + 1], e->heap[j])) j++;
        int htemp = e->heap[j];
        if (smaller(tree, v, htemp)) break;
        e->heap[k] = htemp;
        k = j;
        j <<= 1;
    }
    e->heap[k] = v;
}

static void gen_bitlen(dizip *e, tree_desc *desc)
{
    ct_data *tree = tree_of(e, desc->which);
    const int *extra = desc->extra_bits;
    int base = desc->extra_base, max_code = desc->max_code, max_length = desc->max_length;
    const ct_data *stree = stree_of(desc->which);
    int h, n, m, bits, xbits, overflow = 0;
    uint16_t f;
    for (bits = 0; bits <= MAX_BITS; bits++) e->bl_count[bits] = 0;
    tree[e->heap[e->heap_max]].Len = 0;
    for (h = e->heap_max + 1; h < HEAP_SIZE; h++) {
        n = e->heap[h];
        bits = tree[tree[n].Dad].Len + 1;
        if (bits > max_length) bits = max_length, overflow++;
        tree[n].Len = (uint16_t)bits;
        if (n > max_code) continue;
        e->bl_count[bits]++;
        xbits = 0;
        if (n >= base) xbits = extra[n - base];
        f = tree[n].Freq;
        e->opt_len += (unsigned long)f * (unsigned long)(bits + xbits);
        if (stree) e->static_len += (unsigned long)f * (unsigned long)(stree[n].Len + xbits);
    }
    if (overflow == 0) return;
    do {
        bits = max_length - 1;
        while (e->bl_count[bits] == 0) bits--;
        e->bl_count[bits]--;
        e->bl_count[bits + 1] += 2;
        e->bl_count[max_length]--;
        overflow -= 2;
    } while (overflow > 0);
    for (bits = max_length; bits != 0; bits--) {
        n = e->bl_count[bits];
        while (n != 0) {
            m = e->heap[--h];
            if (m > max_code) continue;
            if (tree[m].Len != (uint16_t)bits) {
                e->opt_len += (unsigned long)(((long)bits - (long)tree[m].Len) * (long)tree[m].Freq);
                tree[m].Len = (uint16_t)bits;
            }
            n--;
        }
    }
}

static void build_tree(dizip *e, tree_desc *desc)
{
    ct_data *tree = tree_of(e, desc->which);
    const ct_data *stree = stree_of(desc->which);
    int elems = desc->elems, n, m, max_code = -1, node = elems;
    e->heap_len = 0;
    e->heap_max = HEAP_SIZE;
    for (n = 0; n < elems; n++) {
        if (tree[n].Freq != 0) { e->heap[++e->heap_len] = max_code = n; e->depth[n] = 0; }
        else tree[n].Len = 0;
    }
    while (e->heap_len < 2) {
        int nw = e->heap[++e->heap_len] = (max_code < 2 ? ++max_code : 0);
        tree[nw].Freq = 1;
        e->depth[nw] = 0;
        e->opt_len--;
        if (stree) e->static_len -= stree[nw].Len;
    }
    desc->max_code = max_code;
    for (n = e->heap_len / 2; n >= 1; n--) pqdownheap(e, tree, n);
    do {
        n = e->heap[SMALLEST];
        e->heap[SMALLEST] = e->heap[e->heap_len--];
        pqdownheap(e, tree, SMALLEST);
        m = e->heap[SMALLEST];
        e->heap[--e->heap_max] = n;
        e->heap[--e->heap_max] = m;
        tree[node].Freq = (uint16_t)(tree[n].Freq + tree[m].Freq);
        e->depth[node] = (uint8_t)((e->depth[n] > e->depth[m] ? e->depth[n] : e->depth[m]) + 1);
        tree[n].Dad = tree[m].Dad = (uint16_t)node;
        e->heap[SMALLEST] = node++;
        pqdownheap(e, tree, SMALLEST);
    } while (e->heap_len >= 2);
    e->heap[--e->heap_max] = e->heap[SMALLEST];
    gen_bitlen(e, desc);
    gen_codes_with(tree, max_code, e->bl_count);
}

static void scan_tree(dizip *e, ct_data *tree, int max_code)
{
    int prevlen = -1, curlen, nextlen = tree[0].Len, count = 0, max_count = 7, min_count = 4;
    if (nextlen == 0) max_count = 138, min_count = 3;
    tree[max_code + 1].Len = (uint16_t)-1;
    for (int n = 0; n <= max_code; n++) {
        curlen = nextlen; nextlen = tree[n + 1].Len;
        if (++count < max_count && curlen == nextlen) continue;
        else if (count < min_count) e->bl_tree[curlen].Freq += (uint16_t)count;
        else if (curlen != 0) {
            if (curlen != prevlen) e->bl_tree[curlen].Freq++;
            e->bl_tree[REP_3_6].Freq++;
        } else if (count <= 10) e->bl_tree[REPZ_3_10].Freq++;
        else e->bl_tree[REPZ_11_138].Freq++;
        count = 0; prevlen = curlen;
        if (nextlen == 0) max_count = 138, min_count = 3;
        else if (curlen == nextlen) max_count = 6, min_count = 3;
        else max_count = 7, min_count = 4;
    }
}

static void send_tree(dizip *e, ct_data *tree, int max_code)
{
    int prevlen = -1, curlen, nextlen = tree[0].Len, count = 0, max_count = 7, min_count = 4;
    if (nextlen == 0) max_count = 138, min_count = 3;
    for (int n = 0; n <= max_code; n++) {
        curlen = nextlen; nextlen = tree[n + 1].Len;
        if (++count < max_count && curlen == nextlen) continue;
        else if (count < min_count) { do { send_code(e, curlen, e->bl_tree); } while (--count != 0); }
        else if (curlen != 0) {
            if (curlen != prevlen) { send_code(e, curlen, e->bl_tree); count--; }
            send_code(e, REP_3_6, e->bl_tree); send_bits(e, (unsigned)(count - 3), 2);
        } else if (count <= 10) { send_code(e, REPZ_3_10, e->bl_tree); send_bits(e, (unsigned)(count - 3), 3); }
        else { send_code(e, REPZ_11_138, e->bl_tree); send_bits(e, (unsigned)(count - 11), 7); }
        count = 0; prevlen = curlen;
        if (nextlen == 0) max_count = 138, min_count = 3;
        else if (curlen == nextlen) max_count = 6, min_count = 3;
        else max_count = 7, min_count = 4;
    }
}

static int build_bl_tree(dizip *e)
{
    int max_blindex;
    scan_tree(e, e->dyn_ltree, e->l_desc.max_code);
    scan_tree(e, e->dyn_dtree, e->d_desc.max_code);
    build_tree(e, &e->bl_desc);
    for (max_blindex = BL_CODES - 1; max_blindex >= 3; max_blindex--)
        if (e->bl_tree[bl_order[max_blindex]].Len != 0) break;
    e->opt_len += 3 * ((unsigned long)max_blindex + 1) + 5 + 5 + 4;
    return max_blindex;
}

static void send_all_trees(dizip *e, int lcodes, int dcodes, int blcodes)
{
    send_bits(e, (unsigned)(lcodes - 257), 5);
    send_bits(e, (unsigned)(dcodes - 1), 5);
    send_bits(e, (unsigned)(blcodes - 4), 4);
    for (int rank = 0; rank < blcodes; rank++) send_bits(e, e->bl_tree[bl_order[rank]].Len, 3);
    send_tree(e, e->dyn_ltree, lcodes - 1);
    send_tree(e, e->dyn_dtree, dcodes - 1);
}

static void compress_block(dizip *e, const ct_data *ltree, const ct_data *dtree)
{
    unsigned lx = 0, dx = 0, fx = 0;
    uint8_t flag = 0;
    if (e->last_lit != 0) do {
        if ((lx & 7) == 0) flag = e->flag_buf[fx++];
        int lc = e->l_buf[lx++];
        if ((flag & 1) == 0) {
            send_code(e, lc, ltree);
        } else {
            unsigned code = length_code[lc];
            send_code(e, code + LITERALS + 1, ltree);
            int extra = extra_lbits[code];
            if (extra != 0) { lc -= base_length[code]; send_bits(e, (unsigned)lc, extra); }
            unsigned dist = e->d_buf[dx++];
            code = d_code(dist);
            send_code(e, code, dtree);
            extra = extra_dbits[code];
            if (extra != 0) { dist -= (unsigned)base_dist[code]; send_bits(e, dist, extra); }
        }
        flag >>= 1;
    } while (lx < e->last_lit);
    send_code(e, END_BLOCK, ltree);
}

static void copy_block(dizip *e, const uint8_t *buf, unsigned len)
{
    bi_windup(e);
    put_byte(e, len & 0xff); put_byte(e, (len >> 8) & 0xff);
    put_byte(e, ~len & 0xff); put_byte(e, (~len >> 8) & 0xff);
    if (out_room(e, len)) return;
    memcpy(e->out + e->on, buf, len);
    e->on += len;
}

/* buf: the block's input, or NULL when it is no longer in the window */
static void flush_block(dizip *e, const uint8_t *buf, unsigned long stored_len, int eof)
{
    unsigned long opt_lenb, static_lenb;
    e->flag_buf[e->last_flags] = e->flags;
    build_tree(e, &e->l_desc);
    build_tree(e, &e->d_desc);
    int max_blindex = build_bl_tree(e);
    opt_lenb = (e->opt_len + 3 + 7) >> 3;
    static_lenb = (e->static_len + 3 + 7) >> 3;
    if (static_lenb <= opt_lenb) opt_lenb = static_lenb;
    if (stored_len + 4 <= opt_lenb && buf != NULL) {
        send_bits(e, (STORED_BLOCK << 1) + (unsigned)eof, 3);
        copy_block(e, buf, (unsigned)stored_len);
    } else if (static_lenb == opt_lenb) {
        send_bits(e, (STATIC_TREES << 1) + (unsigned)eof, 3);
        compress_block(e, static_ltree, static_dtree);
    } else {
        send_bits(e, (DYN_TREES << 1) + (unsigned)eof, 3);
        send_all_trees(e, e->l_desc.max_code + 1, e->d_desc.max_code + 1, max_blindex + 1);
        compress_block(e, e->dyn_ltree, e->dyn_dtree);
    }
    init_block(e);
    if (eof) bi_windup(e);
}

static int ct_tally(dizip *e, int dist, int lc)
{
    e->l_buf[e->last_lit++] = (uint8_t)lc;
    if (dist == 0) {
        e->dyn_ltree[lc].Freq++;
    } else {
        dist--;
        e->dyn_ltree[length_code[lc] + LITERALS + 1].Freq++;
        e->dyn_dtree[d_code((unsigned)dist)].Freq++;
        e->d_buf[e->last_dist++] = (uint16_t)dist;
        e->flags |= e->flag_bit;
    }
    e->flag_bit <<= 1;
    if ((e->last_lit & 7) == 0) {
        e->flag_buf[e->last_flags++] = e->flags;
        e->flags = 0;
        e->flag_bit = 1;
    }
    if (e->level > 2 && (e->last_lit & 0xfff) == 0) {
        unsigned long out_length = (unsigned long)e->last_lit * 8UL;
        unsigned long in_length = (unsigned long)e->strstart - (unsigned long)e->block_start;
        for (int dcode = 0; dcode < D_CODES; dcode++) out_length += (unsigned long)e->dyn_dtree[dcode].Freq * (5UL + (unsigned long)extra_dbits[dcode]);
        out_length >>= 3;
        if (e->last_dist < e->last_lit / 2 && out_length < in_length / 2) return 1;
    }
    return e->last_lit == e->lit_bufsize - 1 || e->last_dist == e->lit_bufsize;
}

/* ---- deflate.c ---------------------------------------------------------------------------------------------------- */

#define UPDATE_HASH(e, h, c) (h = (((h) << (e)->h_shift) ^ (c)) & (e)->hash_mask)
#define INSERT_STRING(e, s, match_head) \
    (UPDATE_HASH(e, (e)->ins_h, (e)->window[(s) + (MIN_MATCH - 1)]), \
     (e)->prev[(s) & WMASK] = ((match_head) = (e)->head[(e)->ins_h]), \
     (e)->head[(e)->ins_h] = (int32_t)(s))

static unsigned read_buf(dizip *e, uint8_t *buf, unsigned size)
{
    uint64_t left = e->limit - e->pulled;
    unsigned n = left < size ? (unsigned)left : size;
    if (n && e->pull(e->ctx, buf, n)) { e->failed = 1; return 0; }
    e->pulled += n;
    return n;
}

static void fill_window(dizip *e)
{
    unsigned n, more;
    do {
        more = (unsigned)(2UL * WSIZE - (unsigned long)e->lookahead - (unsigned long)e->strstart);
        if (e->strstart >= WSIZE + MAX_DIST) {
            memcpy(e->window, e->window + WSIZE, WSIZE);
            e->match_start -= WSIZE;
            e->strstart -= WSIZE;
            e->block_start -= (long)WSIZE;
            for (n = 0; n < e->hash_size; n++) { int v = e->head[n]; e->head[n] = v >= (int)WSIZE ? v - (int)WSIZE : e->nil; }
            for (n = 0; n < WSIZE; n++) { int v = e->prev[n]; e->prev[n] = v >= (int)WSIZE ? v - (int)WSIZE : e->nil; }
            more += WSIZE;
        }
        if (e->eofile) return;
        n = read_buf(e, e->window + e->strstart + e->lookahead, more);
        if (n == 0) e->eofile = 1;
        else e->lookahead += n;
    } while (e->lookahead < MIN_LOOKAHEAD && !e->eofile);
}

/* (MSZIP, ms_past) the bytes past a block's end, as the compressor's memory holds them there: one byte value */
static void ms_past_fill(dizip *e)
{
    unsigned from = e->strstart + e->lookahead, to = e->strstart + MAX_MATCH + 1;
    if (to > 2 * WSIZE + GUARD) to = 2 * WSIZE + GUARD;
    if (from >= to) return;
    if (e->p.ms_past == DIZIP_PAST_BUFFER) {
        /* the compressor's 32 KiB input buffer: the block before's bytes at the same offset (zeros where there was none) */
        for (unsigned i = from; i < to; i++) e->window[i] = i >= MS_CHUNK ? e->window[i - MS_CHUNK] : 0;
    } else if (e->p.ms_past == DIZIP_PAST_HEAP) {
        /* (arc-misc5) the next heap entry's header, 03 10 03 10 ... from the block's end (dizip.h) */
        for (unsigned i = from; i < to; i++) e->window[i] = (i - from) & 1 ? 0x10 : 0x03;
    } else memset(e->window + from, (int)(e->p.ms_past - 1), to - from);
}

static int longest_match(dizip *e, int cur_match)
{
    unsigned chain_length = e->max_chain_length;
    if (e->p.ms_past && e->lookahead <= MAX_MATCH) ms_past_fill(e);
    const uint8_t *scan = e->window + e->strstart;
    const uint8_t *match;
    int len, best_len = (int)e->prev_length;
    int limit = e->strstart > e->maxd ? (int)(e->strstart - e->maxd) : e->nil;   /* (arc-zipgame: maxd) */
    const uint8_t *strend = e->window + e->strstart + MAX_MATCH;
    uint8_t scan_end1 = scan[best_len - 1], scan_end = scan[best_len];
    if (e->prev_length >= e->good_match) chain_length >>= 2;
    do {
        match = e->window + cur_match;
        if (match[best_len] != scan_end || match[best_len - 1] != scan_end1 || *match != *scan || *++match != scan[1]) continue;
        scan += 2, match++;
        do {
        } while (*++scan == *++match && *++scan == *++match && *++scan == *++match && *++scan == *++match &&
                 *++scan == *++match && *++scan == *++match && *++scan == *++match && *++scan == *++match && scan < strend);
        len = MAX_MATCH - (int)(strend - scan);
        scan = strend - MAX_MATCH;
        if (len > best_len) {
            e->match_start = (unsigned)cur_match;
            best_len = len;
            if (len >= e->nice_match) break;
            scan_end1 = scan[best_len - 1];
            scan_end = scan[best_len];
        }
    } while ((cur_match = e->prev[cur_match & WMASK]) > limit && --chain_length != 0);
    return best_len;
}

#define FLUSH_BLOCK(e, eof) \
    flush_block(e, (e)->block_start >= 0L ? (e)->window + (unsigned)(e)->block_start : NULL, \
                (unsigned long)(e)->strstart - (unsigned long)(e)->block_start, (eof))

/* one turn of deflate_fast's loop */
/* (hash_head and match_length live across turns, as deflate_fast's locals do: a turn that inserts no string keeps
 * the head before it, and one that searches nothing keeps a length under MIN_MATCH) */
static void fast_step(dizip *e)
{
    int flush;
    unsigned match_length = e->fast_length;
    if (e->p.undeterm || e->lookahead >= MIN_MATCH) INSERT_STRING(e, e->strstart, e->hash_head);
    int hash_head = e->hash_head;
    if (hash_head != e->nil && e->strstart - (unsigned)hash_head <= e->maxd) {   /* (arc-zipgame: maxd) */
        if (!e->p.undeterm && (unsigned)e->nice_match > e->lookahead) e->nice_match = (int)e->lookahead;
        match_length = (unsigned)longest_match(e, hash_head);
        if (match_length > e->lookahead) match_length = e->lookahead;
    }
    if (match_length >= MIN_MATCH) {
        flush = ct_tally(e, (int)(e->strstart - e->match_start), (int)(match_length - MIN_MATCH));
        e->lookahead -= match_length;
        if (match_length <= e->max_lazy_match && (e->p.undeterm || e->lookahead >= MIN_MATCH)) {
            match_length--;
            do {
                e->strstart++;
                INSERT_STRING(e, e->strstart, e->hash_head);
            } while (--match_length != 0);
            e->strstart++;
        } else {
            e->strstart += match_length;
            match_length = 0;
            e->ins_h = e->window[e->strstart];
            UPDATE_HASH(e, e->ins_h, e->window[e->strstart + 1]);
        }
    } else {
        flush = ct_tally(e, 0, e->window[e->strstart]);
        e->lookahead--;
        e->strstart++;
    }
    e->fast_length = match_length;
    if (flush) { FLUSH_BLOCK(e, 0); e->block_start = (long)e->strstart; }
    if (e->lookahead < MIN_LOOKAHEAD) fill_window(e);
}

/* one turn of deflate's loop */
static void lazy_step(dizip *e)
{
    int flush;
    if (e->p.undeterm || e->lookahead >= MIN_MATCH) INSERT_STRING(e, e->strstart, e->hash_head);
    e->prev_length = e->match_length; e->prev_match = e->match_start;
    e->match_length = MIN_MATCH - 1;
    if (e->hash_head != e->nil && e->prev_length < e->max_lazy_match && e->strstart - (unsigned)e->hash_head <= e->maxd &&   /* (arc-zipgame: maxd) */
        (!e->p.ms || e->lookahead > MIN_MATCH || (e->p.ms_search3 && e->lookahead == MIN_MATCH))) {
        if (!e->p.undeterm && !e->p.ms && (unsigned)e->nice_match > e->lookahead) e->nice_match = (int)e->lookahead;
        e->match_length = (unsigned)longest_match(e, e->hash_head);
        if (e->match_length > e->lookahead) e->match_length = e->lookahead;
        if (e->match_length == MIN_MATCH && e->strstart - e->match_start > TOO_FAR) e->match_length = MIN_MATCH - 1;
    }
    /* (arc-winrarzip) the far lazy rule (dizip.h): the next position's match counts one byte shorter */
    unsigned cmp_len = e->match_length;
    if (e->p.lazy_far && e->prev_length >= MIN_MATCH && e->match_length >= MIN_MATCH) {
        const unsigned db = e->strstart - e->match_start, da = e->strstart - 1 - e->prev_match;
        if (db > e->p.lazy_far && db > da + e->p.lazy_gap) cmp_len--;
    }
    if (e->prev_length >= MIN_MATCH && cmp_len <= e->prev_length) {
        unsigned max_insert = e->strstart + e->lookahead - MIN_MATCH;
        flush = ct_tally(e, (int)(e->strstart - 1 - e->prev_match), (int)(e->prev_length - MIN_MATCH));
        e->lookahead -= e->prev_length - 1;
        e->prev_length -= 2;
        if (e->p.ms) max_insert = e->lookahead >= MIN_MATCH ? 0xFFFFFFFFu : 0;   /* (MSZIP: all of the match, or none) */
        if (!e->p.undeterm) {
            do {
                if (++e->strstart <= max_insert) INSERT_STRING(e, e->strstart, e->hash_head);
            } while (--e->prev_length != 0);
        } else {
            do {
                e->strstart++;
                INSERT_STRING(e, e->strstart, e->hash_head);
            } while (--e->prev_length != 0);
        }
        e->strstart++;
        e->match_available = 0;
        e->match_length = MIN_MATCH - 1;
        if (flush) { FLUSH_BLOCK(e, 0); e->block_start = (long)e->strstart; }
    } else if (e->match_available) {
        if (ct_tally(e, 0, e->window[e->strstart - 1])) { FLUSH_BLOCK(e, 0); e->block_start = (long)e->strstart; }
        e->strstart++;
        e->lookahead--;
    } else {
        e->match_available = 1;
        e->strstart++;
        e->lookahead--;
    }
    if (e->lookahead < MIN_LOOKAHEAD) fill_window(e);
}

/* ---- the interface ------------------------------------------------------------------------------------------------ */

int dizip_makes(const dizip_params *p)
{
    if (p->ms > 1 || (p->ms && (p->level != 9 || p->undeterm || p->read16))) return 0;
    if (p->ms_past > DIZIP_PAST_HEAP || (p->ms_past && !p->ms) || p->ms_search3 > 1 || (p->ms_search3 && !p->ms)) return 0;
    if (p->lazy > 1) return 0;
    /* (arc-winrarzip) the far lazy rule: both given (each at most the window) or both 0; not with MSZIP */
    if ((p->lazy_far == 0) != (p->lazy_gap == 0) || p->lazy_far > 32768 || p->lazy_gap > 32768 || (p->lazy_far && p->ms)) return 0;
    if (p->max_dist && (p->ms || p->max_dist <= MAX_DIST || p->max_dist > WSIZE)) return 0;   /* (arc-zipgame) */
    if (p->cfg_good || p->cfg_lazy || p->cfg_nice || p->cfg_chain) {
        /* (arc-oldzip) a configuration of its own: all four given, each in the range Info-ZIP's code works with */
        if (p->ms || p->cfg_good < 1 || p->cfg_good > 258 || p->cfg_lazy < 1 || p->cfg_lazy > 258 || p->cfg_nice < 3 ||
            p->cfg_nice > 258 || p->cfg_chain < 1 || p->cfg_chain > 65536)
            return 0;
    }
    return p->level >= 1 && p->level <= 9 && p->hash_bits >= 13 && p->hash_bits <= 15 && p->lit_bits >= 13 && p->lit_bits <= 15 &&
           p->undeterm <= 1 && p->read16 <= 1;
}

dizip *dizip_new(const dizip_params *p, uint64_t content_n, const uint8_t *window, dizip_pull_fn pull, void *ctx)
{
    return dizip_new_hist(p, 0, content_n, window, pull, ctx);
}

/* (MSZIP) the next block: the window and the chains go on, the rest starts again (found by the oracle: the hash is
 * taken afresh from the block's first two bytes, nothing is pending from the block before) */
static void ms_next_block(dizip *e)
{
    e->limit = e->limit + MS_CHUNK < e->content_n ? e->limit + MS_CHUNK : e->content_n;
    e->block_start = (long)e->strstart;
    e->eofile = 0;
    fill_window(e);
    e->ins_h = 0;
    for (int k = 0; k < MIN_MATCH - 1; k++) UPDATE_HASH(e, e->ins_h, e->window[e->strstart + (unsigned)k]);
    e->match_available = 0;
    e->match_length = MIN_MATCH - 1;
    e->prev_length = MIN_MATCH - 1;
}

dizip *dizip_new_hist(const dizip_params *p, uint64_t hist_n, uint64_t content_n, const uint8_t *window, dizip_pull_fn pull, void *ctx)
{
    if (!dizip_makes(p) || (hist_n && (!p->ms || hist_n % MS_CHUNK))) return NULL;
    content_n += hist_n;
    tables();
    dizip *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->p = *p;
    e->content_n = content_n;
    e->pull = pull;
    e->ctx = ctx;
    e->level = (int)p->level;
    e->hash_size = 1u << p->hash_bits;
    e->hash_mask = e->hash_size - 1;
    e->h_shift = (p->hash_bits + MIN_MATCH - 1) / MIN_MATCH;
    e->lit_bufsize = 1u << p->lit_bits;
    e->l_desc = (tree_desc){ 0, extra_lbits, LITERALS + 1, L_CODES, MAX_BITS, 0 };
    e->d_desc = (tree_desc){ 1, extra_dbits, 0, D_CODES, MAX_BITS, 0 };
    e->bl_desc = (tree_desc){ 2, extra_blbits, 0, BL_CODES, MAX_BL_BITS, 0 };
    if (window) memcpy(e->window, window, DIZIP_WINDOW);
    e->nil = p->ms ? -1 : 0;
    e->maxd = p->max_dist ? p->max_dist : MAX_DIST;   /* (arc-zipgame) */
    for (unsigned k = 0; k < (1u << 15); k++) e->head[k] = e->nil;
    for (unsigned k = 0; k < WSIZE; k++) e->prev[k] = e->nil;
    e->limit = p->ms && content_n > MS_CHUNK ? MS_CHUNK : content_n;
    e->discard = (int)(hist_n / MS_CHUNK);   /* (the history blocks: made, not given) */
    init_block(e);
    /* lm_init */
    e->max_lazy_match = CONFIG[p->level].lazy;
    e->good_match = CONFIG[p->level].good;
    e->nice_match = CONFIG[p->level].nice;
    e->max_chain_length = CONFIG[p->level].chain;
    if (p->cfg_good) {
        /* (arc-oldzip) the configuration of its own (WinZip's "normal": 8, 16, 258, 32) */
        e->good_match = p->cfg_good; e->max_lazy_match = p->cfg_lazy; e->nice_match = (int)p->cfg_nice; e->max_chain_length = p->cfg_chain;
    }
    if (p->ms) e->max_lazy_match = 32;   /* (MSZIP: good 32, lazy 32, nice 258, chain 4096, found by the oracle's probes) */
    e->strstart = 0;
    e->block_start = 0;
    unsigned j = p->read16 ? WSIZE : 2 * WSIZE;
    e->lookahead = read_buf(e, e->window, j);
    if (e->failed) { dizip_free(e); return NULL; }
    if (e->lookahead == 0) { e->eofile = 1; e->lookahead = 0; }
    else {
        e->eofile = 0;
        if (e->lookahead < MIN_LOOKAHEAD) fill_window(e);
        e->ins_h = 0;
        for (int k = 0; k < MIN_MATCH - 1; k++) UPDATE_HASH(e, e->ins_h, e->window[k]);
    }
    e->hash_head = e->nil;
    e->match_available = 0;
    e->match_length = MIN_MATCH - 1;
    e->prev_length = MIN_MATCH - 1;
    return e;
}

void dizip_free(dizip *e)
{
    if (!e) return;
    free(e->out);
    free(e);
}

int dizip_more(dizip *e, const uint8_t **out, size_t *n)
{
    *out = NULL;
    *n = 0;
    if (e->failed) return -1;
    if (e->phase == 1) return 0;
    e->out_given += e->on;
    e->on = 0;
    while (e->lookahead != 0 && e->on < 65536 && !e->failed) {
        if (e->level <= 3 && !e->p.lazy) fast_step(e);
        else lazy_step(e);
    }
    if (e->failed) return -1;
    if (e->lookahead == 0) {
        if ((e->level > 3 || e->p.lazy) && e->match_available) { ct_tally(e, 0, e->window[e->strstart - 1]); e->match_available = 0; }
        FLUSH_BLOCK(e, 1);
        if (e->failed) return -1;
        if (e->p.ms && e->pulled < e->content_n) {
            if (e->discard) { e->on = 0; e->discard--; }   /* (the history blocks: made, not given) */
            ms_next_block(e);
        } else e->phase = 1;
    }
    if (e->discard) e->on = 0;
    *out = e->out;
    *n = e->on;
    if (e->phase == 1) { e->out_given += e->on; e->on = 0; }
    return 1;
}

uint64_t dizip_out_pos(const dizip *e) { return e->out_given + e->on; }
const uint8_t *dizip_window(const dizip *e) { return e->window; }

/* (arc-oldzip) dizip_new's first read, then fill_window's reads and slides as the encoder makes them, with the position
 * where each fill happens: a fill happens when the lookahead falls under MIN_LOOKAHEAD, so with data to its end at d the
 * position is above d - MIN_LOOKAHEAD; while the content lasts every read fills the window to its end (d = 2 * WSIZE, or
 * WSIZE after a 16-bit first read, which the next read fills on to 2 * WSIZE with no slide), so the position then
 * passes WSIZE + MAX_DIST = 2 * WSIZE - MIN_LOOKAHEAD exactly when d is 2 * WSIZE: the window slides before the next
 * read. Once the content is read, a fill follows every step to the stream's end (the position reaching d), so the window
 * slides once more when d >= WSIZE + MAX_DIST. Checked against dizip_window in test_dizip. */
void dizip_wpush(uint8_t *img, dizip_wstate *s, const uint8_t *b, size_t n)
{
    while (n) {
        if (s->d == 2 * WSIZE) { memcpy(img, img + WSIZE, WSIZE); s->d = WSIZE; }
        size_t k = 2 * WSIZE - s->d < n ? 2 * WSIZE - s->d : n;
        memcpy(img + s->d, b, k);
        s->d += (uint32_t)k; b += k; n -= k;
    }
}
void dizip_wend(uint8_t *img, dizip_wstate *s)
{
    if (s->d >= WSIZE + MAX_DIST) memcpy(img, img + WSIZE, WSIZE);
    s->d = 0;
}
int dizip_window_after(const dizip_params *p, const uint8_t *window_in, uint64_t content_n, dizip_pull_fn pull, void *ctx,
                       uint8_t *window_out)
{
    if (!dizip_makes(p) || p->ms) return -1;
    if (window_in && window_in != window_out) memcpy(window_out, window_in, DIZIP_WINDOW);
    else if (!window_in) memset(window_out, 0, DIZIP_WINDOW);
    uint8_t buf[8192];
    dizip_wstate s = { 0 };
    while (content_n) {
        size_t k = content_n < sizeof buf ? (size_t)content_n : sizeof buf;
        if (pull(ctx, buf, k)) return -1;
        dizip_wpush(window_out, &s, buf, k);
        content_n -= k;
    }
    dizip_wend(window_out, &s);
    return 0;
}

struct dizip_snap { dizip e; };

dizip_snap *dizip_save(const dizip *e)
{
    if (e->failed) return NULL;
    dizip_snap *s = malloc(sizeof *s);
    if (!s) return NULL;
    s->e = *e;
    s->e.out_given = e->out_given + e->on;
    s->e.on = 0;
    s->e.out = NULL;
    s->e.ocap = 0;
    return s;
}
void dizip_snap_free(dizip_snap *s) { free(s); }
uint64_t dizip_snap_out_pos(const dizip_snap *s) { return s->e.out_given; }
uint64_t dizip_snap_pull_from(const dizip_snap *s) { return s->e.pulled; }
dizip *dizip_restore(const dizip_snap *s, dizip_pull_fn pull, void *ctx)
{
    dizip *e = malloc(sizeof *e);
    if (!e) return NULL;
    *e = s->e;
    e->pull = pull;
    e->ctx = ctx;
    return e;
}
