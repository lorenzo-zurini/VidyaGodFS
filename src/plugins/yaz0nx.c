/* yaz0nx.c - Nintendo's Wii U / Switch Yaz0 encoder (yaz0nx.h): zlib's deflate_slow sending Yaz0.
 *
 * Adapted from zlib's deflate.c (fill_window, longest_match, deflate_slow), with Yaz0's limits and Nintendo's
 * parameters; only what the encoder needs, fitted to this file:
 *
 *   zlib 1.3.1, Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler
 *
 *   This software is provided 'as-is', without any express or implied warranty. In no event will the authors be held
 *   liable for any damages arising from the use of this software.
 *
 *   Permission is granted to anyone to use this software for any purpose, including commercial applications, and to
 *   alter it and redistribute it freely, subject to the following restrictions:
 *
 *   1. The origin of this software must not be misrepresented; you must not claim that you wrote the original
 *      software. If you use this software in a product, an acknowledgment in the product documentation would be
 *      appreciated but is not required.
 *   2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original
 *      software.
 *   3. This notice may not be removed or altered from any source distribution.
 *
 * Altered: Yaz0's output instead of deflate's, MAX_MATCH 273, the match distance limit 4096 (MAX_DIST 3819 kept only
 * for when the window slides), Nintendo's level parameters, the input given whole (fill_window reads it as zlib reads a
 * whole input given at once), no flush, no Huffman coding.
 */
#include "yaz0nx.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MIN_MATCH 3
#define MAX_MATCH 273                         /* Yaz0's longest match */
#define W_BITS 12
#define W_SIZE (1u << W_BITS)
#define W_MASK (W_SIZE - 1)
#define WINDOW_SIZE (2u * W_SIZE)
#define MIN_LOOKAHEAD (MAX_MATCH + MIN_MATCH + 1)
#define SLIDE_DIST (W_SIZE - MIN_LOOKAHEAD)    /* zlib's MAX_DIST (3819): when the window slides */
#define MATCH_DIST 4096u                      /* Yaz0's farthest match */
#define H_BITS 15
#define H_SIZE (1u << H_BITS)
#define H_MASK (H_SIZE - 1)
#define H_SHIFT ((H_BITS + MIN_MATCH - 1) / MIN_MATCH)
#define GOOD_MATCH 32
#define MAX_LAZY 32
#define NICE_MATCH 273
#define MAX_CHAIN 4096
#define NIL 0

typedef struct nxs {
    const unsigned char *in;
    size_t n, read;                           /* the input; how much of it is in the window */
    unsigned char win[WINDOW_SIZE + MAX_MATCH + 8];
    uint16_t head[H_SIZE], prev[W_SIZE];
    unsigned ins_h;
    unsigned strstart, lookahead, match_start, insert;
    uint64_t base;                            /* the input's offset of win[0] */
} nxs;

#define UPDATE_HASH(h, c) (h = ((h << H_SHIFT) ^ (c)) & H_MASK)

static unsigned insert_string(nxs *s, unsigned str)
{
    UPDATE_HASH(s->ins_h, s->win[str + MIN_MATCH - 1]);
    unsigned hh = s->prev[str & W_MASK] = s->head[s->ins_h];
    s->head[s->ins_h] = (uint16_t)str;
    return hh;
}

static void fill_window(nxs *s)
{
    do {
        unsigned more = WINDOW_SIZE - s->lookahead - s->strstart;
        if (s->strstart >= W_SIZE + SLIDE_DIST) {
            memmove(s->win, s->win + W_SIZE, W_SIZE - more);
            s->match_start -= W_SIZE;
            s->strstart -= W_SIZE;
            s->base += W_SIZE;
            for (unsigned i = 0; i < H_SIZE; ++i) s->head[i] = (uint16_t)(s->head[i] >= W_SIZE ? s->head[i] - W_SIZE : NIL);
            for (unsigned i = 0; i < W_SIZE; ++i) s->prev[i] = (uint16_t)(s->prev[i] >= W_SIZE ? s->prev[i] - W_SIZE : NIL);
            more += W_SIZE;
        }
        if (s->read >= s->n || more == 0) break;
        size_t k = s->n - s->read;
        if (k > more) k = more;
        memcpy(s->win + s->strstart + s->lookahead, s->in + s->read, k);
        s->read += k;
        s->lookahead += (unsigned)k;
        if (s->lookahead + s->insert >= MIN_MATCH) {
            unsigned str = s->strstart - s->insert;
            s->ins_h = s->win[str];
            UPDATE_HASH(s->ins_h, s->win[str + 1]);
            while (s->insert) {
                UPDATE_HASH(s->ins_h, s->win[str + MIN_MATCH - 1]);
                s->prev[str & W_MASK] = s->head[s->ins_h];
                s->head[s->ins_h] = (uint16_t)str;
                str++;
                s->insert--;
                if (s->lookahead + s->insert < MIN_MATCH) break;
            }
        }
    } while (s->lookahead < MIN_LOOKAHEAD && s->read < s->n);
    /* what a search compares past the input's end is zeros */
    unsigned end = s->strstart + s->lookahead;
    memset(s->win + end, 0, sizeof s->win - end);
}

static unsigned longest_match(nxs *s, unsigned cur_match, unsigned prev_length)
{
    unsigned chain_length = MAX_CHAIN;
    unsigned char *scan = s->win + s->strstart, *strend = scan + MAX_MATCH;
    unsigned best_len = prev_length, nice_match = NICE_MATCH;
    unsigned limit = s->strstart > MATCH_DIST ? s->strstart - MATCH_DIST : NIL;
    unsigned char scan_end1 = scan[best_len - 1], scan_end = scan[best_len];
    if (prev_length >= GOOD_MATCH) chain_length >>= 2;
    if (nice_match > s->lookahead) nice_match = s->lookahead;
    do {
        unsigned char *match = s->win + cur_match, *sc = scan;
        if (match[best_len] != scan_end || match[best_len - 1] != scan_end1 || match[0] != sc[0] || match[1] != sc[1]) continue;
        sc += 2, match += 2;                  /* (zlib's: the third byte is the hash's) */
        do {} while (*++sc == *++match && sc < strend);
        unsigned len = MAX_MATCH - (unsigned)(strend - sc);
        if (len > best_len) {
            s->match_start = cur_match;
            best_len = len;
            if (len >= nice_match) break;
            scan_end1 = scan[best_len - 1];
            scan_end = scan[best_len];
        }
    } while ((cur_match = s->prev[cur_match & W_MASK]) > limit && --chain_length != 0);
    return best_len <= s->lookahead ? best_len : s->lookahead;
}

typedef struct yout {
    unsigned char *out;
    size_t o, cap, code_at;
    const unsigned char *expect;
    int nb, bad;
} yout;

static void group_end(yout *y)
{
    if (y->nb && y->expect && memcmp(y->out + y->code_at, y->expect + y->code_at, y->o - y->code_at) != 0) y->bad = 1;
    y->nb = 0;
}

static void put(yout *y, int literal, unsigned char lit, unsigned len, unsigned dist)
{
    if (y->bad) return;
    if (y->nb == 0) {
        if (y->o >= y->cap) { y->bad = 1; return; }
        y->code_at = y->o++;
        y->out[y->code_at] = 0;
    }
    if (literal) {
        if (y->o >= y->cap) { y->bad = 1; return; }
        y->out[y->code_at] |= (unsigned char)(0x80u >> y->nb);
        y->out[y->o++] = lit;
    } else {
        unsigned d = dist - 1;
        if (y->o + (len >= 0x12 ? 3 : 2) > y->cap) { y->bad = 1; return; }
        if (len >= 0x12) { y->out[y->o++] = (unsigned char)(d >> 8); y->out[y->o++] = (unsigned char)d; y->out[y->o++] = (unsigned char)(len - 0x12); }
        else { y->out[y->o++] = (unsigned char)(((len - 2) << 4) | (d >> 8)); y->out[y->o++] = (unsigned char)d; }
    }
    if (++y->nb == 8) group_end(y);
}

size_t yaz0nx_encode(const unsigned char *hdr, const unsigned char *d, size_t n, unsigned char *out, size_t cap,
                     const unsigned char *expect)
{
    if (cap < 16) return SIZE_MAX;
    memcpy(out, hdr, 16);
    if (expect && memcmp(out, expect, 16) != 0) return SIZE_MAX;
    nxs *s = calloc(1, sizeof *s);
    if (!s) return SIZE_MAX;
    s->in = d;
    s->n = n;
    yout y = { out, 16, cap, 0, expect, 0, 0 };
    unsigned match_length = MIN_MATCH - 1, prev_length, prev_match;
    int match_available = 0;
    for (;;) {
        if (s->lookahead < MIN_LOOKAHEAD) {
            fill_window(s);
            if (s->lookahead == 0) break;
        }
        unsigned hash_head = NIL;
        if (s->lookahead >= MIN_MATCH) hash_head = insert_string(s, s->strstart);
        prev_length = match_length;
        prev_match = s->match_start;
        match_length = MIN_MATCH - 1;
        if (hash_head != NIL && prev_length < MAX_LAZY && s->strstart - hash_head <= MATCH_DIST)
            match_length = longest_match(s, hash_head, prev_length);
        if (prev_length >= MIN_MATCH && match_length <= prev_length) {
            unsigned max_insert = s->strstart + s->lookahead - MIN_MATCH;
            put(&y, 0, 0, prev_length, s->strstart - 1 - prev_match);
            s->lookahead -= prev_length - 1;
            prev_length -= 2;
            do {
                if (++s->strstart <= max_insert) insert_string(s, s->strstart);
            } while (--prev_length != 0);
            match_available = 0;
            match_length = MIN_MATCH - 1;
            s->strstart++;
        } else if (match_available) {
            put(&y, 1, s->win[s->strstart - 1], 0, 0);
            s->strstart++;
            s->lookahead--;
        } else {
            match_available = 1;
            s->strstart++;
            s->lookahead--;
        }
        if (y.bad) break;
    }
    if (match_available) put(&y, 1, s->win[s->strstart - 1], 0, 0);
    if (!y.bad) group_end(&y);
    free(s);
    return y.bad ? SIZE_MAX : y.o;
}
