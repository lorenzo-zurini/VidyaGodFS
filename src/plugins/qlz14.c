/* qlz14.c - our own QuickLZ 1.4 level 3 compressor, streaming with a 131,072-byte buffer (qlz14.h). Clean room.
 *
 * HOW IT WAS MADE. QuickLZ is GPL or commercial, so no QuickLZ source was opened, read or grepped. Its releases 1.4.0,
 * 1.4.1 (quicklz140.zip, quicklz141.zip), 1.5.0 and the 1.5.1 beta were downloaded (the Wayback Machine's copies of
 * quicklz.com), built in scratch with the settings their manual documents (QLZ_COMPRESSION_LEVEL, QLZ_STREAMING_BUFFER)
 * and driven through their public functions only (qlz_compress, qlz_decompress, qlz_size_*, qlz_get_setting) by a driver
 * of our own. Every behaviour below was found from their OUTPUT on inputs made to tell hypotheses apart (all of them in
 * the 12-28 lzmazoo report), then checked on every input at once:
 *   - Metro 2033's chunks (55 files of content.vfs0 and textures.vfs0, 136 chunks) are made exactly by 1.4.0 and 1.4.1
 *     built with level 3 and a streaming buffer of 131,072 bytes; no other buffer (0, 100,000, 1,000,000, 262,144 and up)
 *     gives their header's bits 4 and 5 (3: a buffer of another size) and their bytes; 1.5.0 stores one of their chunks
 *     whole that 1.4 compresses; 1.5.1 makes other matches.
 *   - qlz_get_setting(1), the compressor's scratch size, is 659,472 bytes on x64 and 397,328 on x86: 131,072 of buffer,
 *     16 of counters, then 65,536 pointers and 4,096 bytes: 4,096 buckets of 16 places, a one-byte count per bucket.
 *   - Then this file's choices one by one, each from the first chunk where a simpler guess and the release disagreed:
 *     the longest match among the bucket's places wins, a nearer one on a tie; no match nearer than 3 bytes; a match at
 *     most 255 bytes long and ending at least 4 bytes before the chunk's end; no match starting in the chunk's last 10
 *     bytes (the format's literals); every place a match covers enters the buckets; the one-byte count limits the places
 *     looked at (it wraps); a chunk under 216 bytes has the 3-byte header; a chunk of under 5 bytes is padded to 12
 *     bytes, header included, with bytes the release leaves as they were in its output buffer (its caller's: the driver's
 *     reused buffer showed the previous chunk's bytes there); an empty chunk is no bytes; the rule for storing a chunk whole (below, found by
 *     bisecting the stored/compressed boundary of random-then-zero inputs over many sizes and fitting it exactly on
 *     2,328 inputs); and the stream's buffer (below, from chunks of 100 to 131,072 bytes).
 *   Checked at the end on 2,336 single inputs and 60 streams of 5 KB to 800 KB at eleven chunk sizes (100 to 131,072
 *   bytes): every byte as QuickLZ 1.4.1 makes it.
 *
 * THE FORMAT (lztok.h, our decoder). A chunk: a header, then 32-bit control words whose bits (from bit 0) say literal (0)
 * or match (1) for what follows, bit 31 set past the word's last item (31 items a word); the matches' codes:
 *   length 3, offset 0 to 63:       1 byte   offset << 2
 *   length 3, offset up to 16,383:  2 bytes  offset << 2 | 1
 *   length 3 to 18, offset < 1024:  2 bytes  offset << 6 | (length - 3) << 2 | 2
 *   length 3 to 33:                 3 bytes  offset << 7 | (length - 2) << 2 | 3
 *   longer (to 255 here):           4 bytes  offset << 15 | (length - 3) << 7 | 3
 * (the first that fits); offsets up to 131,071. The header: flags (0x40, level 3 << 2, buffer kind 3 << 4, 2 for the
 * 9-byte header, 1 when compressed), then the chunk's size and its decoded size, as bytes (3-byte header) or 32-bit words.
 *
 * THE COMPRESSOR. The hash of the 3 bytes at a place p (f = p[0] | p[1] << 8 | p[2] << 16) is ((f >> 12) ^ f) & 4095.
 * At each place up to the chunk's 11th byte from its end: when the control word is full (31 items), first the rule for
 * storing (below), then a new word; then the bucket's places (as many as its count says, at most 16) are tried: a place
 * before p, 3 to 131,071 bytes back, whose 3 bytes are p's; the longest match wins (a nearer one on a tie); p enters its
 * bucket (at its count modulo 16; the count goes up by one, modulo 256). A match of 3 bytes or more is written, and each
 * place it covers after p enters its bucket; else a literal. The last places are literals; the last control word's bits
 * are shifted down to its last item, bit 31 set.
 * STORING: at a full control word, when the bytes read are more than 3 * (n >> 2) and the bytes written (since the
 * header) are more than read - read / 32, the chunk is stored: its header's bit 0 clear, then its n bytes.
 * THE STREAM: its buffer holds 131,072 bytes. A chunk of n bytes at buffer position c: when c + n - 1 >= 131,072 it is
 * compressed where it is, every bucket's count set to 0 first, and the buffer starts over (c = 0); else (when c is 0
 * every count is set to 0 first) it is copied into the buffer at c, compressed there (its matches may reach the buffer's
 * earlier chunks), and c moves past it. After a chunk stored whole every count is set to 0. So a chunk's matches reach
 * only the chunks of its EPOCH: those since the last count set to 0, all in the buffer.
 */
#include "qlz14.h"

#include <stdlib.h>
#include <string.h>

#define HV 4096u
#define NP 16u
#define MAXOFF 131071u
#define MAXLEN 255u

struct qlz14 {
    unsigned char buf[QLZ14_BUF];
    uint32_t counter;
    int after_stored;
    uint32_t pos[HV][NP];
    uint8_t cnt[HV];
};

qlz14 *qlz14_new(void)
{
    qlz14 *q = malloc(sizeof *q);
    if (q) qlz14_reset(q);
    return q;
}

void qlz14_free(qlz14 *q) { free(q); }

void qlz14_reset(qlz14 *q)
{
    q->counter = 0;
    q->after_stored = 0;
    memset(q->cnt, 0, sizeof q->cnt);
}

uint32_t qlz14_counter(const qlz14 *q) { return q->counter; }

int qlz14_fresh(uint32_t counter, uint64_t n, int after_stored)
{
    return n == 0 || (uint64_t)counter + n - 1 >= QLZ14_BUF || counter == 0 || after_stored;
}

void qlz14_resume(qlz14 *q, uint32_t counter)
{
    q->counter = counter;
    q->after_stored = 0;
    memset(q->cnt, 0, sizeof q->cnt);
}

static uint32_t f24(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16; }
static unsigned hsh(uint32_t f) { return ((f >> 12) ^ f) & (HV - 1); }
static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

static void enter(qlz14 *q, const unsigned char *b, uint32_t p)
{
    unsigned h = hsh(f24(b + p));
    unsigned c = q->cnt[h];
    q->pos[h][c & (NP - 1)] = p;
    q->cnt[h] = (uint8_t)(c + 1);
}

/* the chunk b[start, start + n) (its history b[0, start)) after a header of hdr bytes, into d: its length, or 0 when the
 * chunk is to be stored whole */
static size_t core(qlz14 *q, const unsigned char *b, uint32_t start, uint32_t n, unsigned char *dst)
{
    unsigned char *d = dst, *cwp = d;
    d += 4;
    uint32_t cw = 1u << 31;
    uint32_t src = start, last = start + n - 1;
    int64_t lms = (int64_t)last - 10;
    while ((int64_t)src <= lms) {
        if ((cw & 1) == 1) {
            uint32_t rd = src - start;
            if (rd > 3 * (n >> 2) && (uint32_t)(d - dst) > rd - (rd >> 5)) return 0;
            w32(cwp, (cw >> 1) | (1u << 31));
            cwp = d;
            d += 4;
            cw = 1u << 31;
        }
        uint32_t f = f24(b + src);
        unsigned h = hsh(f), c = q->cnt[h], lim = c < NP ? c : NP;
        uint32_t ml = 0, off = 0, maxm = last + 1 - 4 - src;
        if (maxm > MAXLEN) maxm = MAXLEN;
        for (unsigned k = 0; k < lim; ++k) {
            uint32_t o = q->pos[h][k];
            if (o >= src || src - o < 3 || src - o > MAXOFF || f24(b + o) != f) continue;
            uint32_t m = 3;
            while (m < maxm && b[o + m] == b[src + m]) ++m;
            if (m > ml || (m == ml && src - o < off)) { ml = m; off = src - o; }
        }
        q->pos[h][c & (NP - 1)] = src;
        q->cnt[h] = (uint8_t)(c + 1);
        if (ml >= 3) {
            for (uint32_t u = 1; u < ml; ++u) enter(q, b, src + u);
            cw = (cw >> 1) | (1u << 31);
            src += ml;
            uint32_t v;
            if (ml == 3 && off <= 63) *d++ = (unsigned char)(off << 2);
            else if (ml == 3 && off <= 16383) { v = off << 2 | 1; *d++ = (unsigned char)v; *d++ = (unsigned char)(v >> 8); }
            else if (ml <= 18 && off <= 1023) { v = (ml - 3) << 2 | off << 6 | 2; *d++ = (unsigned char)v; *d++ = (unsigned char)(v >> 8); }
            else if (ml <= 33) { v = (ml - 2) << 2 | off << 7 | 3; *d++ = (unsigned char)v; *d++ = (unsigned char)(v >> 8); *d++ = (unsigned char)(v >> 16); }
            else { v = (ml - 3) << 7 | off << 15 | 3; w32(d, v); d += 4; }
        } else {
            *d++ = b[src++];
            cw >>= 1;
        }
    }
    while (src <= last) {
        if ((cw & 1) == 1) {
            w32(cwp, (cw >> 1) | (1u << 31));
            cwp = d;
            d += 4;
            cw = 1u << 31;
        }
        *d++ = b[src++];
        cw >>= 1;
    }
    while ((cw & 1) != 1) cw >>= 1;
    w32(cwp, (cw >> 1) | (1u << 31));
    return (size_t)(d - dst);
}

size_t qlz14_chunk(qlz14 *q, const unsigned char *src, uint32_t n, unsigned char *dst, int *stored, unsigned *pad)
{
    *stored = 0;
    *pad = 0;
    if (n == 0) return 0;
    size_t h = n < 216 ? 3 : 9, c;
    if ((uint64_t)q->counter + n - 1 >= QLZ14_BUF) {
        memset(q->cnt, 0, sizeof q->cnt);
        c = core(q, src, 0, n, dst + h);
        q->counter = 0;
    } else {
        if (q->counter == 0 || q->after_stored) memset(q->cnt, 0, sizeof q->cnt);
        memcpy(q->buf + q->counter, src, n);
        c = core(q, q->buf, q->counter, n, dst + h);
        q->counter += n;
    }
    q->after_stored = c == 0;
    if (c == 0) {
        memcpy(dst + h, src, n);
        c = n;
        *stored = 1;
    } else if (c + h < 12) {
        *pad = (unsigned)(12 - h - c);
        memset(dst + h + c, 0, 12 - h - c);
        c = 12 - h;
    }
    dst[0] = (unsigned char)(0x40 | 3 << 2 | 3 << 4 | (h == 9 ? 2 : 0) | !*stored);
    if (h == 9) { w32(dst + 1, (uint32_t)(c + 9)); w32(dst + 5, n); }
    else { dst[1] = (unsigned char)(c + 3); dst[2] = (unsigned char)n; }
    return c + h;
}
