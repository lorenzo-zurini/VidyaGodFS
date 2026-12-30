/* qtmenc.c - the Quantum compressor as Microsoft's tools ran it (qtmenc.h), our own code.
 *
 * HOW IT WAS FOUND. COMPRESS.EXE 2.50 (Microsoft File Compression Utility, the Windows 98 Resource Kit's, from Microsoft's
 * public FTP: ftp.microsoft.com/Services/TechNet/samples/PS/Win98/Reskit/FILE/COMPRESS.EXE, 107,792 bytes, SHA-256
 * bdb9c41b...; the Hardware Compatibility Test kit's copy of 1996 makes the same bytes) was run under Wine as a black box
 * (`COMPRESS -zqN in out`: a one-file cabinet, Quantum, window 2^15, level N), on probe files made for each question, and
 * its frames were decoded (qtm.h) into their parse, which was compared with the parse of models of the compressor. Nothing
 * of the program was opened or read. The models that matched every probe and test corpus were then checked against the
 * real cabinets (windows 2^18, 2^19 and 2^21): the same compressor made them. What each probe showed:
 *
 * THE MATCH FINDER (every level). A hash of three bytes, h = (b0 << 12 ^ b1 << 6 ^ b2) & 0xFFFF (probes: decoys whose
 * first byte differs only in its top four bits collide, no other single-byte change does; the shift of b1 from a search
 * over every shape against a text and a binary corpus), heads of 65536 chains, every position inserted (a match's inner
 * positions too: a target found only at an inner position is found). A search walks its chain from the newest position
 * and looks at DEPTH candidates, but each LONGER match found sets the count left back to DEPTH-1 (decoy probes: k equal
 * decoys before the target hide it from k = DEPTH on; a ladder of ever longer matches is followed deep). DEPTH is 5 at
 * level 1, 50 at level 2, 250 at level 3 (decoy probes, k from 1 to 2000). A match of 3 farther than the 3-byte position
 * model reaches (24 slots: 4096 bytes) or of 4 farther than the 4-byte one's (36 slots: 262144 bytes) is not a longer
 * match. The longest match wins, the nearest of its length (the first found). A match stops at the frame's end (32 KiB of
 * the folder: a frame is coded alone) and at 259 bytes.
 *   Its frame edges (found on probes that repeat or change the bytes at a frame's start, and on the real cabinets): the
 * hash of a position reads its three bytes as the compressor's input holds them, which at a frame's end has nothing past
 * the frame (zeros there: the last two positions of a frame hash with zeros), and at a frame's start the hash register is
 * primed for the first three positions from the window as it was before the frame was read in: the bytes a window ago
 * (2^wbits back) once the folder is that long, before that the folder's first three bytes (positions s, s+1, s+2 of a
 * frame hash (st0, st1, st2), (st1, st2, b3), (st2, b3, b4), with st0..st2 those stale bytes). Their searches and their
 * insertions use those hashes.
 * THE PARSE. Level 1: greedy (the match found, or a literal). Levels 2 and 3: lazy by one position: with a match at p,
 * the position after is searched (p itself not yet in the chains); when its match is longer, a literal is sent for p and
 * the search starts afresh at p+1 (with p inserted, so it can find p itself); otherwise the match at p is sent (lazy probes:
 * L2 > L1 sends a literal, L2 <= L1 does not, whatever the distances; levels 4 to 7 weigh distances and are a different,
 * price-driven parse, not made here).
 * THE CODER is qtm.h's (its frame ends are those of the real frames: the bits that name the coder's interval, then zeros
 * to the decoder's look-ahead and two bits more: every real payload is ceil((the look-ahead's bits + 2) / 8) bytes, where
 * the shortest that decodes is one byte less whenever the look-ahead ends 0 or 1 bits before a byte's end). */
#include "qtmenc.h"
#include "qtm.h"

#include <stdlib.h>
#include <string.h>

#define FRAME 32768u
#define MAXLEN 259u

static const uint32_t PB[42] = {
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144,
    8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 393216, 524288, 786432, 1048576, 1572864 };

struct qtmenc {
    uint32_t wbits, wsize, wmask, depth, maxd3, maxd4;
    int level;
    qtm *q;                 /* the coder and its models */
    uint64_t pos;           /* folder bytes so far */
    uint8_t first[3];       /* the folder's first three bytes */
    /* the bytes: buf[i] is folder position base + i, for [pos - wsize, pos + frame) */
    uint8_t *buf; uint64_t base; size_t cap;
    int32_t *head;          /* 65536 chain heads (positions, -1 none) */
    uint32_t *prv;          /* the chains: prv[p & wmask] */
    uint8_t *ops; size_t opsn, opscap;
    uint64_t fs, fe;        /* the frame being made: its start and end */
};

int qtmenc_level_known(int level) { return level >= 1 && level <= 3; }

qtmenc *qtmenc_new(uint32_t wbits, int level)
{
    if (wbits < 10 || wbits > 21 || !qtmenc_level_known(level)) return NULL;
    qtmenc *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->wbits = wbits; e->wsize = 1u << wbits; e->wmask = e->wsize - 1; e->level = level;
    e->depth = level == 1 ? 5 : level == 2 ? 50 : 250;
    e->maxd3 = PB[2 * wbits < 24 ? 2 * wbits : 24];
    e->maxd4 = PB[2 * wbits < 36 ? 2 * wbits : 36];
    e->q = qtm_new(wbits);
    e->cap = (size_t)e->wsize * 2 + FRAME * 2 + 64;
    e->buf = calloc(e->cap, 1);
    e->head = malloc(sizeof *e->head * 65536);
    e->prv = calloc(e->wsize, sizeof *e->prv);
    e->opscap = (size_t)FRAME * 30 + 16;
    e->ops = malloc(e->opscap);
    if (!e->q || !e->buf || !e->head || !e->prv || !e->ops) { qtmenc_free(e); return NULL; }
    memset(e->head, 0xff, sizeof *e->head * 65536);
    return e;
}

void qtmenc_free(qtmenc *e)
{
    if (!e) return;
    qtm_free(e->q);
    free(e->buf); free(e->head); free(e->prv); free(e->ops);
    free(e);
}

/* the byte of folder position x as position p's hash reads it (p in the frame [fs, fe)) */
static uint8_t hbyte(const qtmenc *e, uint64_t p, uint64_t x)
{
    if (x >= e->fs + FRAME || x >= e->fe) return 0;                       /* past the frame: nothing read there */
    if (e->fs > 0 && x < e->fs + 3 && p < e->fs + 3) {                    /* primed from the window before the frame */
        if (x >= e->wsize) return e->buf[x - e->wsize - e->base];
        return e->first[x - e->fs];
    }
    return e->buf[x - e->base];
}

static uint32_t hkey(const qtmenc *e, uint64_t p)
{
    return (((uint32_t)hbyte(e, p, p) << 12) ^ ((uint32_t)hbyte(e, p, p + 1) << 6) ^ hbyte(e, p, p + 2)) & 0xFFFF;
}

static void insert(qtmenc *e, uint64_t p)
{
    uint32_t h = hkey(e, p);
    e->prv[p & e->wmask] = (uint32_t)e->head[h];
    e->head[h] = (int32_t)p;
}

static int valid(const qtmenc *e, uint32_t l, uint32_t d)
{
    return l > 4 || (l == 4 && d <= e->maxd4) || (l == 3 && d <= e->maxd3);
}

/* the longest match at p (0 when none of 3 or more), its distance in *bd */
static uint32_t find(const qtmenc *e, uint64_t p, uint32_t *bd)
{
    *bd = 0;
    if (p >= e->fe) return 0;
    uint32_t lim = (uint32_t)(e->fe - p < MAXLEN ? e->fe - p : MAXLEN);
    uint32_t best = 0, rem = e->depth;
    int64_t c = e->head[hkey(e, p)];
    const uint8_t *cur = e->buf + (p - e->base);
    while (c >= 0 && p - (uint64_t)c <= e->wsize && rem > 0) {
        rem--;
        const uint8_t *src = e->buf + ((uint64_t)c - e->base);
        uint32_t l = 0;
        while (l < lim && src[l] == cur[l]) l++;
        uint32_t d = (uint32_t)(p - (uint64_t)c);
        if (l > best && l >= 3 && valid(e, l, d)) { best = l; *bd = d; rem = e->depth - 1; }
        if (l >= lim) break;
        uint32_t nx = e->prv[(uint64_t)c & e->wmask];
        if (nx == 0xFFFFFFFFu || (uint64_t)nx >= (uint64_t)c) break;   /* the chain's end (or a slot reused: older only) */
        c = nx;
    }
    return best >= 3 ? best : 0;
}

static int put_v(qtmenc *e, uint64_t v)
{
    if (e->opsn + 10 > e->opscap) return -1;
    while (v >= 128) { e->ops[e->opsn++] = (uint8_t)(v | 128); v >>= 7; }
    e->ops[e->opsn++] = (uint8_t)v;
    return 0;
}

size_t qtmenc_frame(qtmenc *e, const uint8_t *d, uint32_t n, uint8_t *out, size_t cap)
{
    if (!e || n == 0 || n > FRAME || cap == 0) return (size_t)-1;
    /* room for the frame after the window's bytes */
    if (e->pos + n + 8 - e->base > e->cap) {
        uint64_t nb = e->pos > e->wsize ? e->pos - e->wsize : 0;
        memmove(e->buf, e->buf + (nb - e->base), (size_t)(e->pos - nb));
        e->base = nb;
    }
    if (e->pos == 0) { e->first[0] = d[0]; e->first[1] = n > 1 ? d[1] : 0; e->first[2] = n > 2 ? d[2] : 0; }
    e->fs = e->pos; e->fe = e->pos + n;
    /* (the frame's first three hashes read the window a window back, which stays in buf: the frame goes after it) */
    memcpy(e->buf + (e->fs - e->base), d, n);
    memset(e->buf + (e->fe - e->base), 0, 4);
    e->opsn = 0;
    uint32_t run = 0;
    uint64_t p = e->fs;
    while (p < e->fe) {
        uint32_t d1, l1 = find(e, p, &d1), l2 = 0, d2;
        if (e->level == 1) {
            insert(e, p);
        } else {
            if (l1) l2 = find(e, p + 1, &d2);
            insert(e, p);
            if (l1 && l2 > l1) l1 = 0;   /* a literal at p; the search starts afresh at p+1 */
        }
        if (!l1) { run++; p++; continue; }
        if (put_v(e, run) || put_v(e, l1) || put_v(e, d1)) return (size_t)-1;
        run = 0;
        for (uint32_t k = 1; k < l1; k++) insert(e, p + k);
        p += l1;
    }
    if (put_v(e, run)) return (size_t)-1;
    size_t r = qtm_compress_x(e->q, d, n, e->ops, e->opsn, 2, out, cap);
    if (r == (size_t)-1) return r;
    e->pos += n;
    return r;
}
