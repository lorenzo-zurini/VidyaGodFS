/* yaz0mk8.c - Mario Kart 8 Deluxe's run-time Yaz0 encoder (yaz0mk8.h): zlib's deflate_slow with the game's frame slide.
 *
 * Adapted from yaz0nx.c, itself adapted from zlib's deflate.c (longest_match, deflate_slow):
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
 * Altered: Yaz0's output; 16-bit positions with 0xFFFF empty; a 4,096-entry prev table indexed by the frame position;
 * the frame's refill at 275 bytes ahead and its slide that keeps 4,096 bytes behind the place (yaz0mk8.h); the held
 * match's wait and drop at the slide; no good_match cut; the input given whole and read in place (the frame is a window
 * onto it, zeros past its end).
 */
#include "yaz0mk8.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define W 4096u
#define MIN_MATCH 3u
#define MAX_MATCH 273u
#define MIN_LOOKAHEAD (MAX_MATCH + 2u)        /* 275: the refill point */
#define SLIDE_AT (2u * W - MIN_LOOKAHEAD)     /* 7,917: the frame slides from here */
#define H_BITS 15u
#define H_SIZE (1u << H_BITS)
#define H_MASK (H_SIZE - 1u)
#define H_SHIFT 5u
#define MAX_LAZY 273u
#define NICE_MATCH 273u
#define MAX_CHAIN 4096u
#define NIL 0xFFFFu

typedef struct mk8s {
    const unsigned char *in;   /* the input with MAX_MATCH + 8 zero bytes after it */
    size_t n, base;            /* the input's size; the input's offset of the frame's place 0 */
    uint16_t head[H_SIZE], prev[W];
    unsigned ins_h, strstart, lookahead, match_start;
} mk8s;

static inline unsigned char at(const mk8s *s, unsigned f) { return s->in[s->base + f]; }

static unsigned insert_string(mk8s *s, unsigned str)
{
    s->ins_h = ((s->ins_h << H_SHIFT) ^ at(s, str + 2)) & H_MASK;
    unsigned hh = s->head[s->ins_h];
    s->prev[str & (W - 1)] = (uint16_t)hh;
    s->head[s->ins_h] = (uint16_t)str;
    return hh;
}

static inline unsigned dist(const mk8s *s, unsigned cur) { return s->strstart - cur; }

static unsigned longest_match(mk8s *s, unsigned cur, unsigned prev_length)
{
    unsigned chain = MAX_CHAIN, best = prev_length, nice = NICE_MATCH;
    if (nice > s->lookahead) nice = s->lookahead;
    const unsigned char *scan = s->in + s->base + s->strstart;
    for (int first = 1;; first = 0) {
        const unsigned dd = dist(s, cur);
        if (dd > 0 && (first ? dd <= W : dd < W)) {
            const unsigned char *m = s->in + s->base + cur;
            if (m[best] == scan[best] && m[best - 1] == scan[best - 1] && m[0] == scan[0] && m[1] == scan[1]) {
                unsigned l = 2;
                while (l < MAX_MATCH && m[l] == scan[l]) l++;
                if (l > best) {
                    s->match_start = cur;
                    best = l;
                    if (l >= nice) break;
                }
            }
        }
        cur = s->prev[cur & (W - 1)];
        if (cur == NIL) break;
        const unsigned d2 = dist(s, cur);
        if (!(d2 > 0 && d2 < W)) break;
        if (--chain == 0) break;
    }
    return best <= s->lookahead ? best : s->lookahead;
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

static void put(yout *y, int literal, unsigned char lit, unsigned len, unsigned d)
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
        const unsigned q = d - 1;
        if (y->o + (len >= 0x12 ? 3 : 2) > y->cap) { y->bad = 1; return; }
        if (len >= 0x12) { y->out[y->o++] = (unsigned char)(q >> 8); y->out[y->o++] = (unsigned char)q; y->out[y->o++] = (unsigned char)(len - 0x12); }
        else { y->out[y->o++] = (unsigned char)(((len - 2) << 4) | (q >> 8)); y->out[y->o++] = (unsigned char)q; }
    }
    if (++y->nb == 8) group_end(y);
}

static void refill(mk8s *s)
{
    const size_t end = s->base + 2 * W < s->n ? s->base + 2 * W : s->n;
    s->lookahead = (unsigned)(end - (s->base + s->strstart));
}

size_t yaz0mk8_encode(const unsigned char *hdr, const unsigned char *d, size_t n, unsigned char *out, size_t cap,
                      const unsigned char *expect)
{
    if (cap < 16) return SIZE_MAX;
    memcpy(out, hdr, 16);
    if (expect && memcmp(out, expect, 16) != 0) return SIZE_MAX;
    mk8s *s = calloc(1, sizeof *s);
    unsigned char *buf = malloc(n + MAX_MATCH + 8);
    if (!s || !buf) { free(s); free(buf); return SIZE_MAX; }
    memcpy(buf, d, n);
    memset(buf + n, 0, MAX_MATCH + 8);
    s->in = buf;
    s->n = n;
    for (unsigned i = 0; i < H_SIZE; ++i) s->head[i] = (uint16_t)NIL;
    for (unsigned i = 0; i < W; ++i) s->prev[i] = (uint16_t)NIL;
    yout y = { out, 16, cap, 0, expect, 0, 0 };
    unsigned match_length = MIN_MATCH - 1, prev_length, prev_match;
    int match_available = 0, inited = 0;
    for (;;) {
        if (s->lookahead < MIN_LOOKAHEAD) {
            /* a held match waits one place (when the refill is first due) */
            const int wait = match_length >= MIN_MATCH && s->lookahead > 0 && s->base + s->strstart < n && s->lookahead >= MIN_LOOKAHEAD - 1;
            if (!wait) {
                if (s->strstart >= SLIDE_AT) {
                    /* the held item goes out as a literal (a held match is dropped), then 4,096 bytes stay behind */
                    if (match_available) { put(&y, 1, at(s, s->strstart - 1), 0, 0); match_available = 0; }
                    match_length = MIN_MATCH - 1;
                    const unsigned sh = s->strstart - W;
                    s->base += sh;
                    s->strstart -= sh;
                    s->match_start -= sh;
                    for (unsigned i = 0; i < H_SIZE; ++i) { const unsigned m = s->head[i]; s->head[i] = (uint16_t)(m != NIL && m >= sh ? m - sh : NIL); }
                    for (unsigned i = 0; i < W; ++i) { const unsigned m = s->prev[i]; s->prev[i] = (uint16_t)(m != NIL && m >= sh ? m - sh : NIL); }
                }
                refill(s);
                if (!inited && s->lookahead >= MIN_MATCH) { s->ins_h = ((unsigned)at(s, 0) << H_SHIFT ^ at(s, 1)) & H_MASK; inited = 1; }
                if (s->lookahead == 0) break;
            }
        }
        unsigned hash_head = NIL;
        if (s->lookahead >= MIN_MATCH) hash_head = insert_string(s, s->strstart);
        prev_length = match_length;
        prev_match = s->match_start;
        match_length = MIN_MATCH - 1;
        if (hash_head != NIL && prev_length < MAX_LAZY && dist(s, hash_head) > 0 && dist(s, hash_head) <= W)
            match_length = longest_match(s, hash_head, prev_length);
        if (prev_length >= MIN_MATCH && match_length <= prev_length) {
            const unsigned max_insert = s->strstart + s->lookahead - MIN_MATCH;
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
            put(&y, 1, at(s, s->strstart - 1), 0, 0);
            s->strstart++;
            s->lookahead--;
        } else {
            match_available = 1;
            s->strstart++;
            s->lookahead--;
        }
        if (y.bad) break;
    }
    if (match_available) put(&y, 1, at(s, s->strstart - 1), 0, 0);
    if (!y.bad) group_end(&y);
    free(buf);
    free(s);
    return y.bad ? SIZE_MAX : y.o;
}
