/* deflate.c - deflate streams as content + record and back (deflate.h says what the record holds and why).
 *
 * The decoder is a hand-written inflate in the manner of Mark Adler's puff: canonical Huffman codes, every length,
 * count and distance checked before it is used, no zlib. Its tables add a 10-bit lookup in front of puff's bit-by-bit
 * search, so common codes cost one step and a table costs at most 1024 writes to build however hostile the stream.
 *
 * The encoder (the cursor) runs the same block grammar the other way: it reads the record's bits, copies the ones the
 * record keeps as sent, and sends each literal's code from the content's byte. Because both sides parse a dynamic
 * header with the same function, a header is checked the same way when it is read from a stream and from a record.
 */
#include "deflate.h"
#include "zfamily.h"
#include "dmodel.h"
#include "d7z.h"
#include "d7zx.h"
#include "dgofl.h"
#include "dizip.h"
#include "dmz.h"
#include "zcf.h"
#include "dsegz.h"
#include "zfar.h"
#include "dpk25.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

/* ---- bits in ------------------------------------------------------------------------------------------------------ */

#define BI_BUF 65536

/* Bits from bytes [at, hi) of a reader, through a buffer. Errors are sticky: a read past the end gives zero bits and
 * sets err, and every loop that reads checks err, so no loop runs on after one. */
typedef struct bitin {
    const vg_reader *r;
    uint64_t at, hi;          /* the next byte to take, and the end of the bytes it may take */
    unsigned char *buf;
    uint64_t bat;             /* buf holds bytes [bat, bat + bn) */
    size_t bn;
    uint64_t acc;             /* bits taken from bytes but not yet used, the next one lowest */
    int nacc;
    int err;                  /* BI_END, BI_IO or BI_CODE */
} bitin;

enum { BI_END = 1, BI_IO = 2, BI_CODE = 3 };

/* (re)starts b over r; its buffer is kept, but never what it held: a reader may be a new one at the same address */
static int bi_open(bitin *b, const vg_reader *r, uint64_t lo, uint64_t hi)
{
    unsigned char *buf = b->buf ? b->buf : malloc(BI_BUF);
    memset(b, 0, sizeof *b);
    b->buf = buf;
    if (!b->buf) return -1;
    b->r = r;
    b->at = lo;
    b->hi = hi < r->size ? hi : r->size;
    return 0;
}

static void bi_close(bitin *b) { free(b->buf); b->buf = NULL; }

static int bi_byte(bitin *b)
{
    if (b->at >= b->hi) return -1;
    if (b->at < b->bat || b->at >= b->bat + b->bn) {
        uint64_t n = b->hi - b->at;
        if (n > BI_BUF) n = BI_BUF;
        if (b->r->read(b->r->ctx, b->at, b->buf, (size_t)n) != VG_OK) { b->bn = 0; b->err = BI_IO; return -1; }
        b->bat = b->at;
        b->bn = (size_t)n;
    }
    return b->buf[b->at++ - b->bat];
}

static void bi_fill(bitin *b)
{
    while (b->nacc <= 56) {
        int c = bi_byte(b);
        if (c < 0) break;
        b->acc |= (uint64_t)c << b->nacc;
        b->nacc += 8;
    }
}

/* the bit position of the next bit, counted from the reader's byte 0 */
static uint64_t bi_pos(const bitin *b) { return b->at * 8 - (uint64_t)b->nacc; }

static void bi_seek(bitin *b, uint64_t bit)
{
    b->at = bit >> 3;
    b->acc = 0;
    b->nacc = 0;
    int skip = (int)(bit & 7);
    if (skip) {
        bi_fill(b);
        if (b->nacc < skip) { if (!b->err) b->err = BI_END; return; }
        b->acc >>= skip;
        b->nacc -= skip;
    }
}

typedef struct bitout bitout;
static void bo_put(bitout *o, uint32_t v, int n);

/* n (0..32) bits; when tee is set they are also sent there, as they were read */
static uint32_t bi_get(bitin *b, int n, bitout *tee)
{
    if (n == 0) return 0;
    if (b->nacc < n) {
        bi_fill(b);
        if (b->nacc < n) { if (!b->err) b->err = BI_END; return 0; }
    }
    uint32_t v = (uint32_t)(b->acc & ((1ull << n) - 1));
    b->acc >>= n;
    b->nacc -= n;
    if (tee) bo_put(tee, v, n);
    return v;
}

/* ---- bits out ----------------------------------------------------------------------------------------------------- */

/* Bits into a byte buffer that grows up to max. */
struct bitout {
    uint64_t acc;
    int nacc;                 /* always below 8 between calls */
    uint64_t bits;            /* bits put so far, counted from wherever the owner started it */
    unsigned char *p;
    size_t n, cap, max;
    int err;
};

static void bo_byte(bitout *o, unsigned c)
{
    if (o->n == o->cap) {
        size_t cap = o->cap ? o->cap * 2 : 4096;
        if (cap > o->max) cap = o->max;
        unsigned char *q = cap > o->n ? realloc(o->p, cap) : NULL;
        if (!q) { o->err = 1; return; }
        o->p = q;
        o->cap = cap;
    }
    o->p[o->n++] = (unsigned char)c;
}

static void bo_put(bitout *o, uint32_t v, int n)
{
    o->acc |= (uint64_t)v << o->nacc;
    o->nacc += n;
    o->bits += (uint64_t)n;
    while (o->nacc >= 8) {
        bo_byte(o, (unsigned)(o->acc & 255));
        o->acc >>= 8;
        o->nacc -= 8;
    }
}

static void bo_align(bitout *o) { if (o->nacc) bo_put(o, 0, 8 - o->nacc); }

/* ---- Huffman codes ------------------------------------------------------------------------------------------------ */

#define FASTBITS 10
#define MAXSYM 288

typedef struct huff {
    uint16_t fast[1 << FASTBITS];   /* the next FASTBITS bits -> symbol << 4 | length, or 0: a longer code (or none) */
    uint16_t count[16];             /* codes of each length */
    uint16_t sym[MAXSYM];           /* the symbols in canonical order (by length, then value) */
    uint16_t code[MAXSYM];          /* each symbol's code, bit-reversed so it goes out lowest bit first */
    uint8_t len[MAXSYM];            /* each symbol's code length, 0: it has none */
} huff;

static uint32_t reverse(uint32_t c, int n)
{
    uint32_t r = 0;
    for (int i = 0; i < n; ++i) { r = (r << 1) | (c & 1); c >>= 1; }
    return r;
}

/* A canonical code from code lengths (0..15). Over-subscribed lengths are refused. Incomplete ones are allowed: they
 * are what a stream sent, and a code that is not in the set fails when it is read. */
static int huff_build(huff *h, const uint8_t *lens, int n)
{
    memset(h->count, 0, sizeof h->count);
    memset(h->fast, 0, sizeof h->fast);
    memset(h->len, 0, sizeof h->len);
    for (int i = 0; i < n; ++i) h->count[lens[i]]++;
    h->count[0] = 0;
    int left = 1;
    for (int l = 1; l <= 15; ++l) {
        left <<= 1;
        left -= h->count[l];
        if (left < 0) return -1;
    }
    uint16_t offs[16];
    offs[1] = 0;
    for (int l = 1; l < 15; ++l) offs[l + 1] = (uint16_t)(offs[l] + h->count[l]);
    for (int i = 0; i < n; ++i)
        if (lens[i]) h->sym[offs[lens[i]]++] = (uint16_t)i;
    uint32_t next[16], code = 0;
    next[0] = 0;
    for (int l = 1; l <= 15; ++l) { code = (code + h->count[l - 1]) << 1; next[l] = code; }
    for (int i = 0; i < n; ++i) {
        int L = lens[i];
        if (!L) continue;
        uint32_t r = reverse(next[L]++, L);
        h->code[i] = (uint16_t)r;
        h->len[i] = (uint8_t)L;
        if (L <= FASTBITS)
            for (uint32_t j = r; j < (1u << FASTBITS); j += 1u << L) h->fast[j] = (uint16_t)(i << 4 | L);
    }
    return 0;
}

/* The symbol at the front of `bits` (the next bit lowest) and its code length, or -1 when no code matches. */
static int huff_decode(const huff *h, uint64_t bits, int *len)
{
    uint16_t e = h->fast[bits & ((1u << FASTBITS) - 1)];
    if (e) { *len = e & 15; return e >> 4; }
    int code = 0, first = 0, index = 0;
    for (int l = 1; l <= 15; ++l) {
        code |= (int)((bits >> (l - 1)) & 1);
        int count = h->count[l];
        if (code < first + count) { *len = l; return h->sym[index + (code - first)]; }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

/* one symbol read with h, its bits sent to tee as they were read */
static int bi_sym(bitin *b, const huff *h, bitout *tee)
{
    if (b->nacc < 15) bi_fill(b);
    int len = 0, s = huff_decode(h, b->acc, &len);
    if (s < 0) { if (!b->err) b->err = BI_CODE; return -1; }
    if (len > b->nacc) { if (!b->err) b->err = BI_END; return -1; }
    uint32_t v = (uint32_t)(b->acc & ((1u << len) - 1));
    b->acc >>= len;
    b->nacc -= len;
    if (tee) bo_put(tee, v, len);
    return s;
}

static const uint16_t LBASE[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t LEXT[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t DBASE[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
                                    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t DEXT[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11,
                                  12, 12, 13, 13 };

/* The fixed codes of a type 1 block. Distance codes 30 and 31 are left out, so reading one fails. */
static void huff_fixed(huff *lit, huff *dist)
{
    uint8_t l[MAXSYM];
    for (int i = 0; i < 144; ++i) l[i] = 8;
    for (int i = 144; i < 256; ++i) l[i] = 9;
    for (int i = 256; i < 280; ++i) l[i] = 7;
    for (int i = 280; i < 288; ++i) l[i] = 8;
    huff_build(lit, l, 288);
    for (int i = 0; i < 30; ++i) l[i] = 5;
    huff_build(dist, l, 30);
}

/* A dynamic block's header (after its 3 block bits), every bit it reads sent to tee: from a stream, tee is the record
 * (the header is kept as sent); from a record, tee is the output (it is sent as kept), or NULL to rebuild the tables
 * only. */
static int read_dynamic(bitin *in, bitout *tee, huff *lit, huff *dist, huff *cl, const char **why)
{
    static const uint8_t order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    uint8_t lens[320];
    int nlen = (int)bi_get(in, 5, tee) + 257;
    int ndist = (int)bi_get(in, 5, tee) + 1;
    int ncode = (int)bi_get(in, 4, tee) + 4;
    if (in->err) return -1;
    if (nlen > 286 || ndist > 30) { *why = "a dynamic block counts more codes than deflate has"; return -1; }
    memset(lens, 0, sizeof lens);
    for (int i = 0; i < ncode; ++i) lens[order[i]] = (uint8_t)bi_get(in, 3, tee);
    if (in->err) return -1;
    if (huff_build(cl, lens, 19)) { *why = "a dynamic block's code-length code is over-subscribed"; return -1; }
    int i = 0;
    memset(lens, 0, sizeof lens);
    while (i < nlen + ndist) {
        int s = bi_sym(in, cl, tee);
        if (s < 0) return -1;
        if (s < 16) { lens[i++] = (uint8_t)s; continue; }
        int len = 0, rep;
        if (s == 16) {
            if (i == 0) { *why = "a dynamic block repeats a code length before the first one"; return -1; }
            len = lens[i - 1];
            rep = 3 + (int)bi_get(in, 2, tee);
        } else if (s == 17) {
            rep = 3 + (int)bi_get(in, 3, tee);
        } else {
            rep = 11 + (int)bi_get(in, 7, tee);
        }
        if (in->err) return -1;
        if (i + rep > nlen + ndist) { *why = "a dynamic block's code lengths run past its codes"; return -1; }
        while (rep--) lens[i++] = (uint8_t)len;
    }
    if (lens[256] == 0) { *why = "a dynamic block has no end-of-block code"; return -1; }
    if (huff_build(lit, lens, nlen)) { *why = "a dynamic block's literal/length code is over-subscribed"; return -1; }
    if (huff_build(dist, lens + nlen, ndist)) { *why = "a dynamic block's distance code is over-subscribed"; return -1; }
    return 0;
}

/* why a read of bits stopped, said of what was read ("the stream ...", "a checkpoint's block header ...") */
static const char *bi_why(const bitin *b)
{
    switch (b->err) {
    case BI_END: return "ends early";
    case BI_IO: return "does not read";
    case BI_CODE: return "has a code its block's tables do not have";
    default: return "is not deflate";
    }
}

/* ---- the encoder: a cursor over content + record ------------------------------------------------------------------ */

/* the output buffer, and the room a step needs in it: a step sends at most one dynamic block header (under 600 bytes:
 * 14 bits, 19 lengths of 3 bits, 316 code lengths of at most 7 + 7 bits) */
#define CUR_PEND (64u * 1024u + 1024u)
#define CUR_ROOM 1024u
#define CUR_CBUF 65536

enum { CUR_STORED = 3, CUR_DONE = 4 };

struct vgd_cursor {
    int seeked;
    bitin rec;                       /* the record's bits */
    const vg_reader *content;
    uint64_t cbase, cn, cpos;        /* content bytes [cbase, cbase + cn); cpos: the next one, counted from cbase */
    unsigned char *cbuf;             /* content bytes [cbat, cbat + cbn) */
    uint64_t cbat;
    size_t cbn;
    bitout out;                      /* output: out.bits is the stream's output bit position */
    size_t pi;                       /* out.p[pi .. out.n) are bytes not yet given; out.p[pi] is stream byte pfirst */
    uint64_t pfirst;
    uint64_t out_max;                /* bytes */
    int mode, final;
    uint32_t stored_left;
    huff lit, dist, cl, flit, fdist;
    const huff *L, *D;
    const char *why;
};

vgd_cursor *vgd_cursor_new(void)
{
    vgd_cursor *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->cbuf = malloc(CUR_CBUF);
    c->out.p = malloc(CUR_PEND);
    if (!c->cbuf || !c->out.p) { vgd_cursor_free(c); return NULL; }
    c->out.cap = c->out.max = CUR_PEND;
    huff_fixed(&c->flit, &c->fdist);
    return c;
}

void vgd_cursor_free(vgd_cursor *c)
{
    if (!c) return;
    bi_close(&c->rec);
    free(c->cbuf);
    free(c->out.p);
    free(c);
}

uint64_t vgd_cursor_from(const vgd_cursor *c) { return c->seeked ? c->pfirst : UINT64_MAX; }

int vgd_cursor_seek(vgd_cursor *c, const vg_reader *content, uint64_t content_at, uint64_t content_n,
                    const vg_reader *record, uint64_t record_end, uint64_t out_max, const vgd_checkpoint *cp,
                    char *err, size_t errlen)
{
    c->seeked = 0;
    if (content_at > content->size || content_n > content->size - content_at) {
        seterr(err, errlen, "deflate: the stream's content is not all there"); return VG_ERR;
    }
    if (cp->mode > VGD_IN_DYNAMIC || cp->cpos > content_n || cp->obit / 8 >= out_max ||
        (cp->partial >> (cp->obit & 7)) != 0) {
        seterr(err, errlen, "deflate: a checkpoint that does not fit its stream"); return VG_ERR;
    }
    if (bi_open(&c->rec, record, 0, record_end)) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
    c->content = content;
    c->cbase = content_at;
    c->cn = content_n;
    c->cpos = cp->cpos;
    c->cbn = 0;
    c->cbat = 0;
    c->out.acc = cp->partial;
    c->out.nacc = (int)(cp->obit & 7);
    c->out.bits = cp->obit;
    c->out.n = 0;
    c->out.err = 0;
    c->pi = 0;
    c->pfirst = cp->obit >> 3;
    c->out_max = out_max;
    c->mode = cp->mode;
    c->final = cp->final ? 1 : 0;
    c->why = NULL;
    if (cp->mode == VGD_IN_DYNAMIC) {
        const char *why = "its record ends early";
        if (cp->hbit >= cp->rbit) { seterr(err, errlen, "deflate: a checkpoint names a header after it"); return VG_ERR; }
        bi_seek(&c->rec, cp->hbit);
        if (c->rec.err || read_dynamic(&c->rec, NULL, &c->lit, &c->dist, &c->cl, &why)) {
            seterr(err, errlen, "deflate: a checkpoint's block header %s", c->rec.err ? bi_why(&c->rec) : why);
            return VG_ERR;
        }
        c->L = &c->lit;
        c->D = &c->dist;
    } else {
        c->L = &c->flit;
        c->D = &c->fdist;
    }
    bi_seek(&c->rec, cp->rbit);
    if (c->rec.err) { seterr(err, errlen, "deflate: a checkpoint lies past the record's end"); return VG_ERR; }
    c->seeked = 1;
    return VG_OK;
}

/* the content byte at cpos, through a buffer */
static int cur_cbyte(vgd_cursor *c)
{
    if (c->cpos >= c->cn) { c->why = "its content ends early"; return -1; }
    uint64_t at = c->cbase + c->cpos;
    if (at < c->cbat || at >= c->cbat + c->cbn) {
        uint64_t n = c->cbase + c->cn - at;
        if (n > CUR_CBUF) n = CUR_CBUF;
        if (c->content->read(c->content->ctx, at, c->cbuf, (size_t)n) != VG_OK) {
            c->cbn = 0; c->why = "its content does not read"; return -1;
        }
        c->cbat = at;
        c->cbn = (size_t)n;
    }
    c->cpos++;
    return c->cbuf[at - c->cbat];
}

/* A block has ended: the next one, or after the last one the padding to its byte, as the record keeps it. */
static void cur_block_end(vgd_cursor *c)
{
    if (!c->final) { c->mode = VGD_AT_BLOCK; return; }
    bi_get(&c->rec, (int)((8 - (c->out.bits & 7)) & 7), &c->out);
    c->mode = CUR_DONE;
}

/* One step: a block's header, a token, or a run of a stored block's bytes. Every step uses a record bit or a content
 * byte, so a cursor always ends, whatever its record says. */
static int cur_step(vgd_cursor *c)
{
    bitin *r = &c->rec;
    switch (c->mode) {
    case VGD_AT_BLOCK: {
        c->final = (int)bi_get(r, 1, &c->out);
        int type = (int)bi_get(r, 2, &c->out);
        if (r->err) break;
        if (type == 0) {
            bi_get(r, (int)((8 - (c->out.bits & 7)) & 7), &c->out);
            uint32_t len = bi_get(r, 16, &c->out);
            if (r->err) break;
            bo_put(&c->out, ~len & 0xffff, 16);
            c->stored_left = len;
            c->mode = CUR_STORED;
            if (!len) cur_block_end(c);
        } else if (type == 1) {
            c->L = &c->flit;
            c->D = &c->fdist;
            c->mode = VGD_IN_FIXED;
        } else if (type == 2) {
            const char *why = NULL;
            if (read_dynamic(r, &c->out, &c->lit, &c->dist, &c->cl, &why)) { if (why) c->why = why; break; }
            c->L = &c->lit;
            c->D = &c->dist;
            c->mode = VGD_IN_DYNAMIC;
        } else {
            c->why = "its record names block type 3";
            return -1;
        }
        break;
    }
    case CUR_STORED: {
        size_t room = c->out.cap - c->out.n;
        uint32_t k = c->stored_left < room ? c->stored_left : (uint32_t)room;
        for (uint32_t i = 0; i < k; ++i) {
            int b = cur_cbyte(c);
            if (b < 0) return -1;
            c->out.p[c->out.n++] = (unsigned char)b;
        }
        c->out.bits += 8ull * k;
        c->stored_left -= k;
        if (!c->stored_left) cur_block_end(c);
        break;
    }
    case VGD_IN_FIXED:
    case VGD_IN_DYNAMIC: {
        if (bi_get(r, 1, NULL) == 0) {
            if (r->err) break;
            int b = cur_cbyte(c);
            if (b < 0) return -1;
            if (!c->L->len[b]) { c->why = "its content has a literal its block's code cannot send"; return -1; }
            bo_put(&c->out, c->L->code[b], c->L->len[b]);
            break;
        }
        int s = bi_sym(r, c->L, &c->out);
        if (s < 0) break;
        if (s < 256) { c->why = "its record marks a literal as a match"; return -1; }
        if (s == 256) { cur_block_end(c); break; }
        if (s > 285) { c->why = "its record has length code 286 or 287"; return -1; }
        uint32_t len = LBASE[s - 257] + bi_get(r, LEXT[s - 257], &c->out);
        int d = bi_sym(r, c->D, &c->out);
        if (d < 0) break;
        if (d > 29) { c->why = "its record has distance code 30 or 31"; return -1; }
        bi_get(r, DEXT[d], &c->out);
        if (len > c->cn - c->cpos) { c->why = "a match runs past its content"; return -1; }
        c->cpos += len;
        break;
    }
    default:
        c->why = "it is read past its end";
        return -1;
    }
    if (r->err) { if (!c->why) c->why = r->err == BI_IO ? "its record does not read" : "its record ends early"; return -1; }
    if (c->out.err) { c->why = "out of memory"; return -1; }
    if (c->out.bits > c->out_max * 8) { c->why = "it runs past the stream's size"; return -1; }
    return 0;
}

/* makes room in the output buffer by dropping the bytes already given */
static void cur_compact(vgd_cursor *c)
{
    if (!c->pi) return;
    memmove(c->out.p, c->out.p + c->pi, c->out.n - c->pi);
    c->out.n -= c->pi;
    c->pi = 0;
}

int vgd_cursor_read(vgd_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen)
{
    unsigned char *o = buf;
    if (!c->seeked || off < c->pfirst) { seterr(err, errlen, "deflate: the cursor is not before that byte"); return VG_ERR; }
    while (n) {
        uint64_t have_end = c->pfirst + (c->out.n - c->pi);
        if (off < have_end) {
            /* drop what comes before off, then give what there is */
            size_t skip = (size_t)(off - c->pfirst);
            c->pi += skip;
            c->pfirst += skip;
            size_t k = c->out.n - c->pi;
            if (k > n) k = n;
            memcpy(o, c->out.p + c->pi, k);
            c->pi += k;
            c->pfirst += k;
            o += k;
            off += k;
            n -= k;
            continue;
        }
        /* everything held comes before off: drop it and make more */
        c->pfirst += c->out.n - c->pi;
        c->pi = c->out.n;
        cur_compact(c);
        if (c->mode == CUR_DONE) { seterr(err, errlen, "deflate: read past the stream's end"); return VG_ERR; }
        while (c->out.n + CUR_ROOM <= c->out.cap && c->mode != CUR_DONE)
            if (cur_step(c)) {
                seterr(err, errlen, "deflate: the stream does not encode: %s", c->why ? c->why : "its record is not one");
                c->seeked = 0;
                return VG_ERR;
            }
    }
    return VG_OK;
}

/* ---- the decoder -------------------------------------------------------------------------------------------------- */

/* the most inflated bytes one run between checkpoints holds: a mid-block checkpoint comes once 4 MiB have passed (plus
 * the token just before), a block-start one once 1 MiB has (plus a stored block's 65535) */
#define SEG_MAX ((4u << 20) + (64u << 10) + 1024u)
#define WIN 32768u
#define HDR_MAX 1024u

typedef struct dec {
    const vgd_decode_args *a;
    bitin in;
    bitout rec;               /* the current run's record bytes; rec.bits counts from the stream's start, and the bits
                                 of a byte not yet full stay in rec.acc from one run to the next */
    bitout *R;                /* &rec, or NULL when there is no record */
    uint64_t rbit0;           /* the record bit where the stream's record begins */
    uint64_t rec_at;          /* the record byte where rec's first byte goes */
    uint64_t hbit, hend;      /* the current dynamic block's header: record bits [hbit, hend) */
    unsigned char hdr[HDR_MAX]; /* its bytes once its run is written out, for checking the runs after it */
    uint64_t hdr_at;
    size_t hdr_n;
    unsigned char *seg;       /* the current run's inflated bytes */
    size_t segn;
    unsigned char win[WIN];   /* the history ring */
    uint64_t wpos, produced, nhist;
    vgd_checkpoint A;         /* where the current run began */
    vgd_survey *sv;           /* (vgd_decode_args.survey) */
    uint64_t bsyms;           /* the current block's literals and matches so far, for the survey */
    int mode, final;
    huff lit, dist, cl, flit, fdist;
    vgd_cursor *cur;
    unsigned char *cmp;       /* the container's bytes, for comparing */
    char *err;
    size_t errlen;
} dec;

static uint64_t dec_obit(const dec *d) { return bi_pos(&d->in) - d->a->at * 8; }

static int dec_flush_content(dec *d)
{
    if (d->segn && d->a->content->write(d->a->content->ctx, d->seg, d->segn) != VG_OK) {
        seterr(d->err, d->errlen, "deflate: the content cannot be written"); return -1;
    }
    d->segn = 0;
    return 0;
}

static int dec_out(dec *d, unsigned char b)
{
    if (d->produced >= d->a->max_out) { seterr(d->err, d->errlen, "deflate: the stream inflates past its declared size"); return -1; }
    d->win[d->wpos++ & (WIN - 1)] = b;
    d->produced++;
    if (d->segn == SEG_MAX) {
        if (d->R) { seterr(d->err, d->errlen, "deflate: a run between checkpoints is too long"); return -1; }
        if (dec_flush_content(d)) return -1;
    }
    d->seg[d->segn++] = b;
    return 0;
}

/* a reader over at most two pieces of memory; every other byte reads as zero (the check never needs one: a run reads
 * only its own bytes, and if it read others its output would not match) */
typedef struct vread {
    const unsigned char *p1, *p2;
    uint64_t at1, at2;
    size_t n1, n2;
} vread;

static void vread_piece(const unsigned char *p, uint64_t pat, size_t pn, uint64_t at, unsigned char *buf, size_t n)
{
    if (!p || at >= pat + pn || at + n <= pat) return;
    uint64_t lo = at > pat ? at : pat, hi = at + n < pat + pn ? at + n : pat + pn;
    memcpy(buf + (lo - at), p + (lo - pat), (size_t)(hi - lo));
}

static int vread_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const vread *v = ctx;
    memset(buf, 0, n);
    vread_piece(v->p2, v->at2, v->n2, at, buf, n);
    vread_piece(v->p1, v->at1, v->n1, at, buf, n);
    return VG_OK;
}

/* compares the bytes the cursor has made with the stream's own, and drops them */
static int dec_compare(dec *d)
{
    vgd_cursor *c = d->cur;
    size_t k = c->out.n - c->pi;
    if (k) {
        if (d->a->container->read(d->a->container->ctx, d->a->at + c->pfirst, d->cmp, k) != VG_OK ||
            memcmp(d->cmp, c->out.p + c->pi, k) != 0)
            return -1;
        c->pfirst += k;
        c->pi += k;
    }
    cur_compact(c);
    return 0;
}

/* Encodes the run from A to B (NULL: to the stream's end) from this run's content and record bytes alone, and checks
 * that it gives the stream's bits and arrives in B's state. */
static int dec_check(dec *d, const vgd_checkpoint *B, uint64_t used)
{
    vread cv = { d->seg, NULL, d->A.cpos, 0, d->segn, 0 };
    vg_reader cr = { &cv, UINT64_MAX, vread_read };
    /* the run's record bytes, its last byte (not full yet) included */
    size_t rn = d->rec.n + (d->rec.nacc ? 1 : 0);
    vread rv = { d->rec.p, d->hdr_n ? d->hdr : NULL, d->rec_at, d->hdr_at, rn, d->hdr_n };
    vg_reader rr = { &rv, d->rec_at + rn, vread_read };
    vgd_cursor *c = d->cur;
    char why[200];
    if (vgd_cursor_seek(c, &cr, 0, B ? B->cpos : d->produced, &rr, d->rec_at + rn, d->a->n, &d->A, why, sizeof why)) {
        seterr(d->err, d->errlen, "deflate: the record does not rebuild the stream (%s)", why); return -1;
    }
    for (;;) {
        if (B ? c->out.bits >= B->obit : c->mode == CUR_DONE) break;
        if (c->out.n + CUR_ROOM > c->out.cap && dec_compare(d)) goto differs;
        if (cur_step(c)) {
            seterr(d->err, d->errlen, "deflate: the record does not rebuild the stream (%s)", c->why ? c->why : "?");
            return -1;
        }
    }
    if (dec_compare(d)) goto differs;
    if (B) {
        if (c->out.bits != B->obit || c->cpos != B->cpos || c->mode != B->mode ||
            (B->mode != VGD_AT_BLOCK && c->final != B->final) || c->out.acc != B->partial ||
            bi_pos(&c->rec) != B->rbit)
            goto differs;
    } else {
        if (c->out.bits != used * 8 || c->cpos != d->produced || (bi_pos(&c->rec) + 7) / 8 != d->rec_at + d->rec.n)
            goto differs;
    }
    return 0;
differs:
    seterr(d->err, d->errlen, "deflate: the record does not rebuild the stream bit for bit");
    return -1;
}

/* ends the current run at a checkpoint in `mode` (-1: the stream's end, where the record is padded to a byte), checks
 * it, and writes it out */
static int dec_run_end(dec *d, int mode, uint64_t used)
{
    vgd_checkpoint B, *pb = NULL;
    if (mode < 0) bo_align(&d->rec);
    /* the byte not yet full goes after the run's bytes for the check, and is taken back after it */
    size_t full = d->rec.n;
    if (d->rec.nacc) { bo_byte(&d->rec, (unsigned)(d->rec.acc & 255)); d->rec.n = full; }
    if (d->rec.err) { seterr(d->err, d->errlen, "deflate: out of memory"); return -1; }
    if (mode >= 0) {
        memset(&B, 0, sizeof B);
        B.obit = dec_obit(d);
        B.cpos = d->produced;
        B.rbit = d->rbit0 + d->rec.bits;
        B.hbit = mode == VGD_IN_DYNAMIC ? d->hbit : 0;
        B.mode = (uint8_t)mode;
        B.final = mode == VGD_AT_BLOCK ? 0 : (uint8_t)d->final;
        if (B.obit & 7) {
            unsigned char byte;
            if (d->a->container->read(d->a->container->ctx, d->a->at + B.obit / 8, &byte, 1) != VG_OK) {
                seterr(d->err, d->errlen, "deflate: the container does not read"); return -1;
            }
            B.partial = (uint8_t)(byte & ((1u << (B.obit & 7)) - 1));
        }
        pb = &B;
    }
    if (dec_check(d, pb, used)) return -1;
    if (full && d->a->record->write(d->a->record->ctx, d->rec.p, full) != VG_OK) {
        seterr(d->err, d->errlen, "deflate: the record cannot be written"); return -1;
    }
    if (dec_flush_content(d)) return -1;
    /* a dynamic block that goes on past this run keeps its header's bytes, for checking the runs after it */
    if (mode == VGD_IN_DYNAMIC && d->hbit / 8 >= d->rec_at) {
        uint64_t h0 = d->hbit / 8, h1 = (d->hend + 7) / 8;
        if (h1 - h0 > HDR_MAX || h1 > d->rec_at + full + (d->rec.nacc ? 1 : 0)) {
            seterr(d->err, d->errlen, "deflate: a block header too long"); return -1;
        }
        memcpy(d->hdr, d->rec.p + (h0 - d->rec_at), (size_t)(h1 - h0));
        d->hdr_at = h0;
        d->hdr_n = (size_t)(h1 - h0);
    }
    d->rec_at += full;
    d->rec.n = 0;
    if (pb) {
        d->A = B;
        if (d->a->checkpoint && d->a->checkpoint(d->a->user, &B) != VG_OK) {
            seterr(d->err, d->errlen, "deflate: a checkpoint cannot be kept"); return -1;
        }
    }
    return 0;
}

static int dec_maybe_cp(dec *d, int mode, uint64_t bits, uint64_t bytes)
{
    if (!d->R) return 0;
    if (dec_obit(d) - d->A.obit < bits && d->produced - d->A.cpos < bytes) return 0;
    return dec_run_end(d, mode, 0);
}

static int dec_fail_in(dec *d, const char *why)
{
    if (d->in.err) seterr(d->err, d->errlen, "deflate: the stream %s", bi_why(&d->in));
    else seterr(d->err, d->errlen, "deflate: %s", why);
    return -1;
}

static int dec_stream(dec *d)
{
    bitin *in = &d->in;
    bitout *R = d->R;
    do {
        if (dec_maybe_cp(d, VGD_AT_BLOCK, VGD_CP_BITS, VGD_CP_BYTES)) return -1;
        d->final = (int)bi_get(in, 1, R);
        int type = (int)bi_get(in, 2, R);
        if (in->err) return dec_fail_in(d, "");
        vgd_survey *sv = d->sv;
        if (sv) {
            sv->blocks++;
            if (type == 0) sv->any_stored = 1; else if (type == 1) sv->any_fixed = 1; else if (type == 2) sv->any_dynamic = 1;
            if (sv->blocks == 1) { sv->first_type = type; sv->first_final = d->final; }
            d->bsyms = 0;
        }
        if (type == 0) {
            if (sv && sv->first_stored == UINT64_MAX) sv->first_stored = d->produced;
            uint32_t pad = bi_get(in, (int)((8 - (bi_pos(in) & 7)) & 7), R);
            uint32_t len = bi_get(in, 16, R), nlen = bi_get(in, 16, NULL);
            if (in->err) return dec_fail_in(d, "");
            if (nlen != (~len & 0xffff)) return dec_fail_in(d, "a stored block's NLEN is not its LEN's complement");
            for (uint32_t i = 0; i < len; ++i) {
                uint32_t b = bi_get(in, 8, NULL);
                if (in->err) return dec_fail_in(d, "");
                if (dec_out(d, (unsigned char)b)) return -1;
            }
            if (sv) {
                if (pad) sv->bad_pad = 1;
                if (sv->blocks == 1) { sv->first_syms = len; sv->first_end = d->produced; }
                if (len == 0 && !d->final) {
                    if (sv->nsync < 2) sv->sync[sv->nsync] = d->produced;
                    sv->nsync++;
                    sv->last_sync = d->produced;
                }
            }
            continue;
        }
        if (type == 3) return dec_fail_in(d, "block type 3 is not deflate");
        const huff *L = &d->flit, *D = &d->fdist;
        if (type == 2) {
            const char *why = NULL;
            d->hbit = d->rbit0 + d->rec.bits;
            if (read_dynamic(in, R, &d->lit, &d->dist, &d->cl, &why)) return dec_fail_in(d, why ? why : "");
            d->hend = d->rbit0 + d->rec.bits;
            L = &d->lit;
            D = &d->dist;
        }
        int mode = type == 2 ? VGD_IN_DYNAMIC : VGD_IN_FIXED;
        for (;;) {
            if (dec_maybe_cp(d, mode, 4ull * VGD_CP_BITS, 4ull * VGD_CP_BYTES)) return -1;
            if (in->nacc < 15) bi_fill(in);
            int clen = 0, s = huff_decode(L, in->acc, &clen);
            if (s < 0 || clen > in->nacc) {
                if (!in->err) in->err = s < 0 ? BI_CODE : BI_END;
                return dec_fail_in(d, "");
            }
            uint32_t code = (uint32_t)(in->acc & ((1u << clen) - 1));
            in->acc >>= clen;
            in->nacc -= clen;
            if (s < 256) {
                if (R) bo_put(R, 0, 1);
                if (sv) d->bsyms++;
                if (dec_out(d, (unsigned char)s)) return -1;
                continue;
            }
            if (R) { bo_put(R, 1, 1); bo_put(R, code, clen); }
            if (s == 256) {
                if (sv) {
                    if (sv->blocks == 1) { sv->first_syms = d->bsyms; sv->first_end = d->produced; }
                    if (d->bsyms > sv->max_syms) sv->max_syms = d->bsyms;
                }
                break;
            }
            if (s > 285) return dec_fail_in(d, "length code 286 or 287 is not deflate");
            uint32_t len = LBASE[s - 257] + bi_get(in, LEXT[s - 257], R);
            int ds = bi_sym(in, D, R);
            if (ds < 0) return dec_fail_in(d, "");
            if (ds > 29) return dec_fail_in(d, "distance code 30 or 31 is not deflate");
            uint32_t dist = DBASE[ds] + bi_get(in, DEXT[ds], R);
            if (in->err) return dec_fail_in(d, "");
            uint64_t reach = d->nhist + d->produced;
            if (dist > reach || dist > WIN) return dec_fail_in(d, "a distance reaches before the stream's start");
            if (sv) {
                d->bsyms++;
                sv->nmatch++;
                if (dist > sv->maxdist) sv->maxdist = dist;
                if (dist != 1) sv->dist1_only = 0;
                if (len == 3 && dist > 4096) sv->far3 = 1;
                if (len <= 5) sv->short_match = 1;
                if (dist > d->produced) sv->reaches_back = 1;
                if (d->produced < sv->upto) {
                    if (sv->nm < VGD_SURVEY_MATCHES) { vgd_match *m = &sv->m[sv->nm++]; m->pos = (uint32_t)d->produced; m->len = len; m->dist = dist; }
                    else sv->overflow = 1;
                }
            }
            for (uint32_t i = 0; i < len; ++i)
                if (dec_out(d, d->win[(d->wpos - dist) & (WIN - 1)])) return -1;
        }
    } while (!d->final);
    uint32_t pad = bi_get(in, (int)((8 - (bi_pos(in) & 7)) & 7), R);
    if (in->err) return dec_fail_in(d, "");
    if (d->sv && pad) d->sv->bad_pad = 1;
    return 0;
}

int vgd_decode(const vgd_decode_args *a, vgd_decode_result *res, char *err, size_t errlen)
{
    int rc = VG_ERR;
    dec *d = calloc(1, sizeof *d);
    if (!d) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
    d->a = a;
    d->sv = a->survey;
    d->err = err;
    d->errlen = errlen;
    d->seg = malloc(SEG_MAX);
    d->rec.max = SIZE_MAX;
    huff_fixed(&d->flit, &d->fdist);
    if (!d->seg || a->at > a->container->size || a->n > a->container->size - a->at || bi_open(&d->in, a->container, a->at, a->at + a->n)) {
        seterr(err, errlen, "deflate: out of memory, or a stream outside its container"); goto out;
    }
    if (a->record) {
        d->R = &d->rec;
        d->cur = vgd_cursor_new();
        d->cmp = malloc(CUR_PEND);
        if (!d->cur || !d->cmp) { seterr(err, errlen, "deflate: out of memory"); goto out; }
    }
    if (a->history && a->nhistory) {
        size_t k = a->nhistory < WIN ? a->nhistory : WIN;
        for (size_t i = 0; i < k; ++i) d->win[d->wpos++ & (WIN - 1)] = a->history[a->nhistory - k + i];
        d->nhist = k;
    }
    d->rec_at = a->record_at;
    d->rbit0 = a->record_at * 8;
    d->A.rbit = d->rbit0;
    if (d->R && a->checkpoint && a->checkpoint(a->user, &d->A) != VG_OK) {
        seterr(err, errlen, "deflate: a checkpoint cannot be kept"); goto out;
    }
    if (dec_stream(d)) goto out;
    if (a->window) {
        /* the history and the output together: their last 32 KiB */
        uint64_t k = d->nhist + d->produced < WIN ? d->nhist + d->produced : WIN;
        for (uint64_t i = 0; i < k; ++i) a->window[i] = d->win[(d->wpos - k + i) & (WIN - 1)];
        if (a->nwindow) *a->nwindow = (size_t)k;
    }
    uint64_t used = dec_obit(d) / 8;
    if (d->R) {
        if (dec_run_end(d, -1, used)) goto out;
    } else if (dec_flush_content(d)) {
        goto out;
    }
    res->used = used;
    res->produced = d->produced;
    res->record_end = d->rec_at;
    rc = VG_OK;
out:
    bi_close(&d->in);
    free(d->rec.p);
    free(d->seg);
    free(d->cmp);
    vgd_cursor_free(d->cur);
    free(d);
    return rc;
}

/* ---- units -------------------------------------------------------------------------------------------------------- */

static int discard_write(void *ctx, const void *b, size_t n) { (void)b; *(uint64_t *)ctx += n; return VG_OK; }

static int urd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* the range's bytes after its stream, to the record as they are */
static int put_tail(const vgu_decode_args *a, uint64_t used, char *err, size_t errlen)
{
    unsigned char b[4096];
    for (uint64_t at = a->at + used, end = a->at + a->n; at < end;) {
        size_t k = end - at < sizeof b ? (size_t)(end - at) : sizeof b;
        if (urd(a->container, at, b, k) != VG_OK) { seterr(err, errlen, "deflate: the container does not read"); return VG_ERR; }
        if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return VG_ERR; }
        at += k;
    }
    return VG_OK;
}

/* the family unit vgz_decode found: its kind, its setting and sizes, its CRCs, its tail (frees f->crc) */
static int put_family(const vgu_decode_args *a, vgz_found *f, vgu_decode_result *res, char *err, size_t errlen)
{
    unsigned char head[1 + VGZ_BODY_HEAD_MAX];
    head[0] = VGU_FAMILY;
    size_t hn = 1 + vgz_put_head(head + 1, f);
    unsigned char *c = malloc(f->ncrc * 4 + 1);
    int ok = c && f->used <= a->n && a->record->write(a->record->ctx, head, hn) == VG_OK;
    for (size_t i = 0; ok && i < f->ncrc; i++) {
        c[4 * i] = (unsigned char)f->crc[i]; c[4 * i + 1] = (unsigned char)(f->crc[i] >> 8);
        c[4 * i + 2] = (unsigned char)(f->crc[i] >> 16); c[4 * i + 3] = (unsigned char)(f->crc[i] >> 24);
    }
    if (ok && f->ncrc) ok = a->record->write(a->record->ctx, c, f->ncrc * 4) == VG_OK;
    free(c);
    free(f->crc);
    f->crc = NULL;
    if (!ok) { seterr(err, errlen, "deflate: the record cannot be written"); return VG_ERR; }
    if (put_tail(a, f->used, err, errlen) != VG_OK) return VG_ERR;
    res->used = f->used;
    res->produced = f->produced;
    res->record_end = a->record_at + hn + f->ncrc * 4 + (a->n - f->used);
    res->kind = VGU_FAMILY;
    return VG_OK;
}

/* the family alone: a stream no setting of it makes is refused, never kept another way */
int vgu_decode_exact(const vgu_decode_args *a, vgu_decode_result *res, char *err, size_t errlen)
{
    memset(res, 0, sizeof *res);
    if (!a->content || !a->record || !a->search || a->at > a->container->size || a->n > a->container->size - a->at) {
        seterr(err, errlen, "deflate: a stream outside its container, or no search"); return VG_ERR;
    }
    vgz_found f;
    memset(&f, 0, sizeof f);
    int r = vgz_decode(a->search, a, &f, err, errlen);
    if (r == 1) return put_family(a, &f, res, err, errlen);
    free(f.crc);
    if (r == 0) seterr(err, errlen, "deflate: no setting of the zlib family makes this stream again, and no other exact encoder is known for it");
    return VG_ERR;
}


/* ---- unit kind 5: 7-Zip's Deflate, exact (d7zx.h) ------------------------------------------------------------------ */

/* a stream inflated in order (zlib), the pull of a d7zx encoder that is checked against it */
typedef struct x7infl {
    z_stream z;
    int live;
    const vg_reader *c;
    uint64_t at, end;                  /* the container bytes the stream may use */
    uint64_t produced;
    unsigned char in[65536];
} x7infl;

static int x7infl_open(x7infl *f, const vg_reader *c, uint64_t at, uint64_t n)
{
    memset(&f->z, 0, sizeof f->z);
    f->live = inflateInit2(&f->z, -15) == Z_OK;
    f->c = c; f->at = at; f->end = at + n; f->produced = 0;
    return f->live ? 0 : -1;
}
static void x7infl_close(x7infl *f) { if (f->live) inflateEnd(&f->z); f->live = 0; }

/* the next n inflated bytes (all of them, or -1) */
static int x7infl_pull(void *ctx, uint8_t *buf, size_t n)
{
    x7infl *f = ctx;
    f->z.next_out = buf;
    f->z.avail_out = (uInt)n;
    while (f->z.avail_out) {
        if (f->z.avail_in == 0 && f->at < f->end) {
            size_t k = f->end - f->at < sizeof f->in ? (size_t)(f->end - f->at) : sizeof f->in;
            if (urd(f->c, f->at, f->in, k) != VG_OK) return -1;
            f->at += k;
            f->z.next_in = f->in;
            f->z.avail_in = (uInt)k;
        }
        /* (arc-oldzip) with its input all read, inflate may still hold output (the rest of a match the last pull had no
         * room for): it is called again, and only a call that makes no progress (Z_BUF_ERROR) ends the pull. Before, a
         * pull that found the input used up failed there, so a stream whose last match ran past a pull's end was refused
         * by every encoder tried through this pull (Alice's pak1_large.pk3, keep_brick1_4ash.ftx: its last 12 bytes) */
        int r = inflate(&f->z, Z_NO_FLUSH);
        if (r == Z_STREAM_END && f->z.avail_out) return -1;
        if (r != Z_OK && r != Z_STREAM_END && r != Z_BUF_ERROR) return -1;
        if (r == Z_BUF_ERROR && (f->z.avail_in || f->at >= f->end)) return -1;
    }
    f->produced += n;
    return 0;
}

/* The stream at a->at once through zlib: its sizes; its content written when `write` (and the window kept). 0: it
 * inflates whole within the range; -1: it does not (err); -2: a writer failed or out of memory (err). */
static int x7_scan(const vgu_decode_args *a, int write, uint64_t *used, uint64_t *produced, char *err, size_t errlen)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) { seterr(err, errlen, "deflate: out of memory"); return -2; }
    unsigned char *in = malloc(65536), *out = malloc(65536), *win = NULL;
    size_t nwin = 0;
    if (a->window && a->nwindow) win = a->window;
    int rc = -1;
    uint64_t at = a->at, end = a->at + a->n, tout = 0;
    if (!in || !out) { seterr(err, errlen, "deflate: out of memory"); rc = -2; goto done; }
    for (;;) {
        if (z.avail_in == 0 && at < end) {
            size_t k = end - at < 65536 ? (size_t)(end - at) : 65536;
            if (urd(a->container, at, in, k) != VG_OK) { seterr(err, errlen, "deflate: the container does not read"); goto done; }
            at += k;
            z.next_in = in;
            z.avail_in = (uInt)k;
        }
        z.next_out = out;
        z.avail_out = 65536;
        int r = inflate(&z, Z_NO_FLUSH);
        size_t got = 65536 - z.avail_out;
        tout += got;
        if (tout > a->max_out) { seterr(err, errlen, "deflate: the stream inflates past its limit"); goto done; }
        if (got && write && a->content->write(a->content->ctx, out, got) != VG_OK) { seterr(err, errlen, "deflate: the content cannot be written"); rc = -2; goto done; }
        if (got && win) {
            if (got >= 32768) { memcpy(win, out + got - 32768, 32768); nwin = 32768; }
            else {
                size_t keep = nwin + got > 32768 ? 32768 - got : nwin;
                memmove(win, win + nwin - keep, keep);
                memcpy(win + keep, out, got);
                nwin = keep + got;
            }
        }
        if (r == Z_STREAM_END) break;
        if (r != Z_OK && !(r == Z_BUF_ERROR && z.avail_in == 0 && at < end)) { seterr(err, errlen, "deflate: the stream does not inflate"); goto done; }
    }
    *used = z.total_in;
    *produced = tout;
    if (win) *a->nwindow = nwin;
    rc = 0;
done:
    inflateEnd(&z);
    free(in);
    free(out);
    return rc;
}

/* 1: the setting makes the stream [a->at, a->at + used) of `produced` content bytes bit for bit; 0: it does not;
 * -1: out of memory */
static int x7_try(const vgu_decode_args *a, const d7zx_params *p, uint64_t used, uint64_t produced)
{
    x7infl *f = malloc(sizeof *f);
    unsigned char *cmp = malloc(65536);
    if (!f || !cmp || x7infl_open(f, a->container, a->at, used)) { if (f) x7infl_close(f); free(f); free(cmp); return -1; }
    d7zx *e = d7zx_new(p, produced, x7infl_pull, f);
    int rc = 0;
    uint64_t pos = 0;
    if (!e) goto done;   /* (a setting this build does not make) */
    for (;;) {
        const uint8_t *q;
        size_t n;
        int r = d7zx_more(e, &q, &n);
        if (r < 0) goto done;
        if (r == 0) break;
        if (n > used - pos) goto done;
        for (size_t i = 0; i < n;) {
            size_t k = n - i < 65536 ? n - i : 65536;
            if (urd(a->container, a->at + pos + i, cmp, k) != VG_OK || memcmp(cmp, q + i, k) != 0) goto done;
            i += k;
        }
        pos += n;
    }
    rc = pos == used && f->produced == produced;
done:
    d7zx_free(e);
    x7infl_close(f);
    free(f);
    free(cmp);
    return rc;
}

static size_t x7_put_v(unsigned char *o, uint64_t v)
{
    size_t k = 0;
    do { o[k] = (unsigned char)(v & 127); v >>= 7; if (v) o[k] |= 128; k++; } while (v);
    return k;
}

/* 7-Zip's levels, tried in order until one makes the stream [a->at, a->at + used): its unit written, 1; none, 0; -1 */
static int x7_candidates(const vgu_decode_args *a, uint64_t used, uint64_t produced, vgu_decode_result *res, char *err, size_t errlen)
{
    /* 7-Zip's levels: today's -mx5, -mx7, -mx9 and -mx1 (d7zx_level), then 7-Zip 9.20's -mx7 and -mx9, whose cycles
     * were 32 at every level (its -mx5 and -mx1 are today's); found by running 9.20's 7za.exe: it makes 36 of Horn of
     * the Abyss's maps at -mx9, and its -mx7 and -mx9 equal today's with -mmc=32 */
    static const d7zx_params cand[] = { { 1, 32, 1, 32 }, { 1, 64, 3, 48 }, { 1, 128, 10, 80 }, { 0, 32, 1, 32 },
                                        { 1, 64, 3, 32 }, { 1, 128, 10, 32 } };
    for (size_t i = 0; i < sizeof cand / sizeof cand[0]; i++) {
        d7zx_params p = cand[i];
        int t = x7_try(a, &p, used, produced);
        if (t < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
        if (!t) continue;
        unsigned char b[1 + 7 * 10];
        size_t k = 0;
        b[k++] = VGU_7ZX;
        k += x7_put_v(b + k, D7ZX_VERSION);
        k += x7_put_v(b + k, p.algo); k += x7_put_v(b + k, p.fb); k += x7_put_v(b + k, p.passes); k += x7_put_v(b + k, p.mc);
        k += x7_put_v(b + k, produced);
        k += x7_put_v(b + k, used);
        if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
        if (put_tail(a, used, err, errlen) != VG_OK) return -1;
        res->used = used;
        res->produced = produced;
        res->record_end = a->record_at + k + (a->n - used);
        res->kind = VGU_7ZX;
        return 1;
    }
    return 0;
}

#define X7_SNAPS_GO 16
#define GO_SPACING (1u << 20)

/* ---- unit kind 6: Go's compress/flate, exact (dgofl.h) -------------------------------------------------------------- */

/* 1: Go's encoder at `level` makes the stream [a->at, a->at + used) of `produced` content bytes bit for bit; 0: it does
 * not; -1: out of memory */
static int go_try(const vgu_decode_args *a, int level, uint64_t used, uint64_t produced)
{
    x7infl *f = malloc(sizeof *f);
    unsigned char *cmp = malloc(65536);
    if (!f || !cmp || x7infl_open(f, a->container, a->at, used)) { if (f) x7infl_close(f); free(f); free(cmp); return -1; }
    dgofl *e = dgofl_new(level, produced, x7infl_pull, f);
    int rc = e ? 0 : -1;
    uint64_t pos = 0;
    if (!e) goto done;
    for (;;) {
        const uint8_t *q;
        size_t n;
        int r = dgofl_more(e, &q, &n);
        if (r < 0) goto done;   /* (the content's inflate failed: not this stream's encoder) */
        if (r == 0) break;
        if (n > used - pos) goto done;
        for (size_t i = 0; i < n;) {
            size_t k = n - i < 65536 ? n - i : 65536;
            if (urd(a->container, a->at + pos + i, cmp, k) != VG_OK || memcmp(cmp, q + i, k) != 0) goto done;
            i += k;
        }
        pos += n;
    }
    rc = pos == used && f->produced == produced;
done:
    dgofl_free(e);
    x7infl_close(f);
    free(f);
    free(cmp);
    return rc;
}

/* Go's levels, the default first: its unit written, 1; none, 0; -1 */
static int go_candidates(const vgu_decode_args *a, uint64_t used, uint64_t produced, vgu_decode_result *res, char *err, size_t errlen)
{
    static const int cand[] = { 6, 9, 1, 5, 4, 7, 8, 3, 2, -2, 0 };
    for (size_t i = 0; i < sizeof cand / sizeof cand[0]; i++) {
        int t = go_try(a, cand[i], used, produced);
        if (t < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
        if (!t) continue;
        unsigned char b[1 + 4 * 10];
        size_t k = 0;
        b[k++] = VGU_GOFL;
        k += x7_put_v(b + k, DGOFL_VERSION);
        k += x7_put_v(b + k, (uint64_t)(cand[i] + 2));
        k += x7_put_v(b + k, produced);
        k += x7_put_v(b + k, used);
        if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
        if (put_tail(a, used, err, errlen) != VG_OK) return -1;
        res->used = used;
        res->produced = produced;
        res->record_end = a->record_at + k + (a->n - used);
        res->kind = VGU_GOFL;
        return 1;
    }
    return 0;
}

/* ---- unit kind 9: miniz's tdefl, exact (dmz.h; arc-zipmakers) ------------------------------------------------------- */

/* 1: miniz's tdefl with `flags` makes the stream [a->at, a->at + used) of `produced` content bytes bit for bit; 0: it
 * does not; -1: out of memory */
static int mz_try(const vgu_decode_args *a, uint32_t flags, uint64_t used, uint64_t produced)
{
    x7infl *f = malloc(sizeof *f);
    unsigned char *cmp = malloc(65536);
    if (!f || !cmp || x7infl_open(f, a->container, a->at, used)) { if (f) x7infl_close(f); free(f); free(cmp); return -1; }
    dmz *e = dmz_new(flags, produced, x7infl_pull, f);
    int rc = e ? 0 : -1;
    uint64_t pos = 0;
    if (!e) goto done;
    for (;;) {
        const uint8_t *q;
        size_t n;
        int r = dmz_more(e, &q, &n);
        if (r < 0) { rc = 0; goto done; }   /* (the content's inflate failed: not this stream's encoder) */
        if (r == 0) break;
        if (n > used - pos) goto done;
        for (size_t i = 0; i < n;) {
            size_t k = n - i < 65536 ? n - i : 65536;
            if (urd(a->container, a->at + pos + i, cmp, k) != VG_OK || memcmp(cmp, q + i, k) != 0) goto done;
            i += k;
        }
        pos += n;
    }
    rc = pos == used && f->produced == produced;
done:
    dmz_free(e);
    x7infl_close(f);
    free(f);
    free(cmp);
    return rc;
}

/* miniz's settings, the ones real files have first: level 9 (MZ_BEST_COMPRESSION: Torch's .o2r archives, zipdir's
 * "maximum" members), the default 6, then every other level (level 1 both ways: tdefl_compress_normal, miniz 3.x's x86
 * default, and tdefl_compress_fast, miniz 1.x's), each with the default strategy: its unit written, 1; none, 0; -1 */
static int mz_candidates(const vgu_decode_args *a, uint64_t used, uint64_t produced, vgu_decode_result *res, char *err, size_t errlen)
{
    static const int LV[11] = { 9, 6, 10, 8, 7, 5, 4, 3, 2, 1, 0 };
    uint32_t cand[12];
    size_t nc = 0;
    for (int i = 0; i < 11; i++) {
        cand[nc++] = dmz_level_flags(LV[i], DMZ_DEFAULT);
        if (LV[i] == 1) cand[nc++] = dmz_level_flags(1, DMZ_DEFAULT) | DMZ_FAST;
    }
    for (size_t i = 0; i < nc; i++) {
        int t = mz_try(a, cand[i], used, produced);
        if (t < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
        if (!t) continue;
        unsigned char b[1 + 4 * 10];
        size_t k = 0;
        b[k++] = VGU_MINIZ;
        k += x7_put_v(b + k, DMZ_VERSION);
        k += x7_put_v(b + k, cand[i]);
        k += x7_put_v(b + k, produced);
        k += x7_put_v(b + k, used);
        if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
        if (put_tail(a, used, err, errlen) != VG_OK) return -1;
        res->used = used;
        res->produced = produced;
        res->record_end = a->record_at + k + (a->n - used);
        res->kind = VGU_MINIZ;
        return 1;
    }
    return 0;
}

/* ---- unit kind 11: a stream of independent segments (dsegz.h; arc-winrarzip) ----------------------------------------- */

/* the settings tried, in this order: DotNetZip's parallel deflate (Ionic.Zlib = engine 5) at its levels, 9 first */
static const uint8_t SZ_LEVELS[9] = { 9, 6, 1, 2, 3, 4, 5, 7, 8 };
#define SZ_SEG 65536u

/* 1: segments of p make the stream [a->at, a->at + used) of `produced` content bytes bit for bit, their compressed sizes
 * in *sizes (malloc'd, *nseg of them); 0: they do not; -1: out of memory */
static int sz_try(const vgu_decode_args *a, const dsegz_params *p, uint64_t used, uint64_t produced, uint64_t **sizes, uint64_t *nseg)
{
    *sizes = NULL; *nseg = 0;
    if (produced == 0 || used < DSEGZ_END_N) return 0;
    uint64_t ns = (produced + p->seg - 1) / p->seg;
    if (ns > used) return 0;
    x7infl *f = malloc(sizeof *f);
    unsigned char *in = malloc(p->seg), *out = malloc(dsegz_bound(p->seg)), *cmp = malloc(65536);
    uint64_t *sz = malloc((size_t)ns * sizeof *sz);
    int rc = -1;
    if (!f || !in || !out || !cmp || !sz || x7infl_open(f, a->container, a->at, used)) { if (f && f->live) x7infl_close(f); goto done; }
    rc = 0;
    uint64_t pos = 0, cpos = 0;
    for (uint64_t i = 0; i < ns; i++) {
        size_t n = produced - cpos < p->seg ? (size_t)(produced - cpos) : p->seg;
        if (x7infl_pull(f, in, n) != 0) goto closed;
        size_t k = dsegz_segment(p, in, n, out, dsegz_bound(p->seg));
        if (k == (size_t)-1) { rc = -1; goto closed; }
        if (k > used - pos) goto closed;
        for (size_t j = 0; j < k;) {
            size_t m = k - j < 65536 ? k - j : 65536;
            if (urd(a->container, a->at + pos + j, cmp, m) != VG_OK || memcmp(cmp, out + j, m) != 0) goto closed;
            j += m;
        }
        sz[i] = k;
        pos += k;
        cpos += n;
    }
    if (used - pos != DSEGZ_END_N || urd(a->container, a->at + pos, cmp, DSEGZ_END_N) != VG_OK || memcmp(cmp, DSEGZ_END, DSEGZ_END_N) != 0) goto closed;
    if (f->produced != produced) goto closed;
    *sizes = sz; sz = NULL; *nseg = ns;
    rc = 1;
closed:
    x7infl_close(f);
done:
    free(f); free(in); free(out); free(cmp); free(sz);
    return rc;
}

/* 1 when the stream [a->at, a->at + used) has a block end at exactly SZ_SEG content bytes followed by an empty block (a
 * sync marker ends its first segment); 0 otherwise (or when it does not read) */
static int sz_precheck(const vgu_decode_args *a, uint64_t used)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return 0;
    unsigned char in[4096], *out = malloc(SZ_SEG + 1);
    int ok = 0, seen = 0;
    uint64_t pos = 0;
    if (!out) { inflateEnd(&z); return 0; }
    z.next_out = out; z.avail_out = SZ_SEG + 1;
    for (;;) {
        if (z.avail_in == 0) {
            size_t k = used - pos < sizeof in ? (size_t)(used - pos) : sizeof in;
            if (!k || urd(a->container, a->at + pos, in, k) != VG_OK) break;
            pos += k; z.next_in = in; z.avail_in = (uInt)k;
        }
        int r = inflate(&z, Z_BLOCK);
        if (r != Z_OK && r != Z_BUF_ERROR) break;
        if (z.total_out > SZ_SEG) break;
        if ((z.data_type & 128) && !(z.data_type & 64)) {
            /* at a block's end: the first one at SZ_SEG, then the next block's end with nothing more */
            if (seen && z.total_out == SZ_SEG) { ok = 1; break; }
            if (z.total_out == SZ_SEG) seen = 1;
        }
        if (r == Z_BUF_ERROR && z.avail_in) break;
    }
    inflateEnd(&z);
    free(out);
    return ok;
}

/* the segmented settings, for a stream whose first sync marker ends its first SZ_SEG content bytes: its unit written, 1;
 * none, 0; -1 */
static int sz_candidates(const vgu_decode_args *a, uint64_t used, uint64_t produced, vgu_decode_result *res, char *err, size_t errlen)
{
    if (produced <= SZ_SEG) return 0;   /* (one segment: then the family's own settings make it, or nothing here) */
    for (int e = 5; e >= 4; e--)
        for (int li = 0; li < 9; li++) {
            dsegz_params p = { (uint32_t)e, SZ_LEVELS[li], 8, 0, SZ_SEG };
            uint64_t *sizes, ns;
            int t = sz_try(a, &p, used, produced, &sizes, &ns);
            if (t < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
            if (!t) continue;
            size_t cap = 1 + 10 * 8 + (size_t)ns * 10;
            unsigned char *b = malloc(cap);
            if (!b) { free(sizes); seterr(err, errlen, "deflate: out of memory"); return -1; }
            size_t k = 0;
            b[k++] = VGU_SEGZ;
            k += x7_put_v(b + k, DSEGZ_VERSION);
            k += x7_put_v(b + k, p.engine);
            k += x7_put_v(b + k, p.level);
            k += x7_put_v(b + k, p.memlevel);
            k += x7_put_v(b + k, p.strategy);
            k += x7_put_v(b + k, p.seg);
            k += x7_put_v(b + k, produced);
            k += x7_put_v(b + k, used);
            for (uint64_t i = 0; i < ns; i++) k += x7_put_v(b + k, sizes[i]);
            free(sizes);
            int w = a->record->write(a->record->ctx, b, k);
            free(b);
            if (w != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
            if (put_tail(a, used, err, errlen) != VG_OK) return -1;
            res->used = used;
            res->produced = produced;
            res->record_end = a->record_at + k + (a->n - used);
            res->kind = VGU_SEGZ;
            return 1;
        }
    return 0;
}

/* ---- unit kind 10: Cloudflare's zlib fork, exact (zcf.h; arc-zipmakers2) ------------------------------------------- */

/* 1: the fork with p (its window win, or zeros) makes the stream [a->at, a->at + used) of `produced` content bytes bit for
 * bit; 0: it does not; -1: out of memory */
static int cf_try(const vgu_decode_args *a, const vgzcf_params *p, const unsigned char *win, uint64_t used, uint64_t produced)
{
    x7infl *f = malloc(sizeof *f);
    unsigned char *cmp = malloc(65536);
    if (!f || !cmp || x7infl_open(f, a->container, a->at, used)) { if (f) x7infl_close(f); free(f); free(cmp); return -1; }
    vgzcf_enc *e = vgzcf_enc_new(p, produced, win, x7infl_pull, f);
    int rc = e ? 0 : -1;
    uint64_t pos = 0;
    if (!e) goto done;
    for (;;) {
        const uint8_t *q;
        size_t n;
        int r = vgzcf_enc_more(e, &q, &n);
        if (r < 0) { rc = 0; goto done; }   /* (the content's inflate failed: not this stream's encoder) */
        if (r == 0) break;
        if (n > used - pos) goto done;
        for (size_t i = 0; i < n;) {
            size_t k = n - i < 65536 ? n - i : 65536;
            if (urd(a->container, a->at + pos + i, cmp, k) != VG_OK || memcmp(cmp, q + i, k) != 0) goto done;
            i += k;
        }
        pos += n;
    }
    rc = pos == used && f->produced == produced;
done:
    vgzcf_enc_free(e);
    x7infl_close(f);
    free(f);
    free(cmp);
    return rc;
}

/* the fork's settings, java.util.zip's first: level 6 (Deflater.DEFAULT_COMPRESSION), then 9, 1 to 5, 7, 8; memLevel 8,
 * windowBits 15, the default strategy; the nice length uncut (fastutil's build) and then cut (the fork as it ships); the
 * carried window (a reused deflater: a->izwindow) and then zeros: its unit written, 1; none, 0; -1 */
static int cf_candidates(const vgu_decode_args *a, uint64_t used, uint64_t produced, vgu_decode_result *res, char *err, size_t errlen)
{
    static const uint32_t LV[9] = { 6, 9, 1, 2, 3, 4, 5, 7, 8 };
    for (int li = 0; li < 9; li++)
        for (uint32_t cut = 0; cut < 2; cut++)
            for (int ci = 0; ci < 2; ci++) {
                const int carried = ci == 0;
                if (carried && !a->izwindow) continue;
                vgzcf_params p = { LV[li], 15, 8, 0, cut ? 0u : 1u };
                int t = cf_try(a, &p, carried ? a->izwindow : NULL, used, produced);
                if (t < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
                if (!t) continue;
                unsigned char b[1 + 9 * 10];
                size_t k = 0;
                b[k++] = VGU_CFZ;
                k += x7_put_v(b + k, VGZCF_VERSION);
                k += x7_put_v(b + k, p.level); k += x7_put_v(b + k, p.wbits); k += x7_put_v(b + k, p.memlevel);
                k += x7_put_v(b + k, p.strategy); k += x7_put_v(b + k, p.nocap); k += x7_put_v(b + k, (unsigned)carried);
                k += x7_put_v(b + k, produced);
                k += x7_put_v(b + k, used);
                if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
                if (put_tail(a, used, err, errlen) != VG_OK) return -1;
                res->used = used;
                res->produced = produced;
                res->record_end = a->record_at + k + (a->n - used);
                res->kind = VGU_CFZ;
                return 1;
            }
    return 0;
}

/* ---- unit kind 12: Far Cry's level1.pak packer, exact (zfar.h; arc-zipgame) ----------------------------------------- */

/* 1: Far Cry's packer with p makes the stream [a->at, a->at + used) of `produced` content bytes bit for bit; 0: it does
 * not; -1: out of memory */
static int fz_try(const vgu_decode_args *a, const vgzfar_params *p, uint64_t used, uint64_t produced)
{
    x7infl *f = malloc(sizeof *f);
    unsigned char *cmp = malloc(65536);
    if (!f || !cmp || x7infl_open(f, a->container, a->at, used)) { if (f) x7infl_close(f); free(f); free(cmp); return -1; }
    vgzfar_enc *e = vgzfar_enc_new(p, produced, x7infl_pull, f);
    int rc = e ? 0 : -1;
    uint64_t pos = 0;
    if (!e) goto done;
    for (;;) {
        const uint8_t *q;
        size_t n;
        int r = vgzfar_enc_more(e, &q, &n);
        if (r < 0) { rc = 0; goto done; }   /* (the content's inflate failed: not this stream's encoder) */
        if (r == 0) break;
        if (n > used - pos) goto done;
        for (size_t i = 0; i < n;) {
            size_t k = n - i < 65536 ? n - i : 65536;
            if (urd(a->container, a->at + pos + i, cmp, k) != VG_OK || memcmp(cmp, q + i, k) != 0) goto done;
            i += k;
        }
        pos += n;
    }
    rc = pos == used && f->produced == produced;
done:
    vgzfar_enc_free(e);
    x7infl_close(f);
    free(f);
    free(cmp);
    return rc;
}

/* Far Cry's packer: level 9, windowBits 15, memLevel 9, the truncation every 4096 symbols, the far rule at 1500; zlib 1.0's
 * uncut nice length first, then the cut one (no stream of Far Cry's tells them apart: the first that makes it is the unit):
 * its unit written, 1; none, 0; -1 */
static int fz_candidates(const vgu_decode_args *a, uint64_t used, uint64_t produced, vgu_decode_result *res, char *err, size_t errlen)
{
    for (uint32_t cap = 0; cap < 2; cap++) {
        vgzfar_params p = { 9, 15, 9, cap, 0, 1500 };
        int t = fz_try(a, &p, used, produced);
        if (t < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
        if (!t) continue;
        unsigned char b[1 + 9 * 10];
        size_t k = 0;
        b[k++] = VGU_ZFAR;
        k += x7_put_v(b + k, VGZFAR_VERSION);
        k += x7_put_v(b + k, p.level); k += x7_put_v(b + k, p.wbits); k += x7_put_v(b + k, p.memlevel);
        k += x7_put_v(b + k, p.cap); k += x7_put_v(b + k, p.notrunc); k += x7_put_v(b + k, p.farlazy);
        k += x7_put_v(b + k, produced);
        k += x7_put_v(b + k, used);
        if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
        if (put_tail(a, used, err, errlen) != VG_OK) return -1;
        res->used = used;
        res->produced = produced;
        res->record_end = a->record_at + k + (a->n - used);
        res->kind = VGU_ZFAR;
        return 1;
    }
    return 0;
}

/* ---- unit kind 15: PKZIP 2.50 for Win32, normal setting, one block, exact (dpk25.h; arc-zipgame, ZIP 14) ----------- */

/* the content of the stream [a->at, a->at + used): `produced` bytes in a malloc'd buffer, NULL when it does not inflate to
 * that (or out of memory, *oom set) */
static uint8_t *pk_content(const vgu_decode_args *a, uint64_t used, uint64_t produced, int *oom)
{
    *oom = 0;
    if (produced > ((uint64_t)1 << 31)) return NULL;
    x7infl *f = malloc(sizeof *f);
    uint8_t *b = malloc(produced ? (size_t)produced : 1);
    if (!f || !b || x7infl_open(f, a->container, a->at, used)) { if (f) x7infl_close(f); free(f); free(b); *oom = 1; return NULL; }
    int ok = x7infl_pull(f, b, (size_t)produced) == 0 && f->produced == produced;
    x7infl_close(f);
    free(f);
    if (!ok) { free(b); return NULL; }
    return b;
}

/* PKZIP 2.50's normal setting: its unit written, 1; not its stream, 0; -1 */
static int pk_candidates(const vgu_decode_args *a, uint64_t used, uint64_t produced, vgu_decode_result *res, char *err, size_t errlen)
{
    int oom;
    uint8_t *in = pk_content(a, used, produced, &oom);
    if (!in) { if (oom) { seterr(err, errlen, "deflate: out of memory"); return -1; } return 0; }
    vgpk25_params p = { 0 };
    uint8_t *o = NULL;
    size_t on = 0;
    char why[160];
    int r = vgpk25_encode(&p, in, (size_t)produced, &o, &on, why, sizeof why);
    free(in);
    if (r < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
    int same = r == 1 && on == used;
    unsigned char cmp[4096];
    for (uint64_t i = 0; same && i < used;) {
        size_t k = used - i < sizeof cmp ? (size_t)(used - i) : sizeof cmp;
        if (urd(a->container, a->at + i, cmp, k) != VG_OK || memcmp(cmp, o + i, k) != 0) same = 0;
        i += k;
    }
    free(o);
    if (!same) return 0;
    unsigned char b[1 + 4 * 10];
    size_t k = 0;
    b[k++] = VGU_PK25;
    k += x7_put_v(b + k, VGPK25_VERSION);
    k += x7_put_v(b + k, p.setting);
    k += x7_put_v(b + k, produced);
    k += x7_put_v(b + k, used);
    if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
    if (put_tail(a, used, err, errlen) != VG_OK) return -1;
    res->used = used;
    res->produced = produced;
    res->record_end = a->record_at + k + (a->n - used);
    res->kind = VGU_PK25;
    return 1;
}

/* ---- unit kinds 7 and 8: Info-ZIP's deflate and Microsoft's MSZIP, exact (dizip.h) -------------------------------- */

/* a pull of history bytes (MSZIP: the block before) and then the stream's inflated bytes, inflated with that history */
typedef struct izpull {
    x7infl f;
    const unsigned char *hist;
    size_t nhist, hgiven;
} izpull;

static int izpull_fn(void *ctx, uint8_t *buf, size_t n)
{
    izpull *p = ctx;
    while (n && p->hgiven < p->nhist) {
        size_t k = p->nhist - p->hgiven < n ? p->nhist - p->hgiven : n;
        memcpy(buf, p->hist + p->hgiven, k);
        p->hgiven += k; buf += k; n -= k;
    }
    return n ? x7infl_pull(&p->f, buf, n) : 0;
}

static int izpull_open(izpull *p, const vgu_decode_args *a, uint64_t used, const unsigned char *hist, size_t nhist)
{
    memset(p, 0, sizeof *p);
    if (x7infl_open(&p->f, a->container, a->at, used)) return -1;
    if (nhist && inflateSetDictionary(&p->f.z, hist, (uInt)nhist) != Z_OK) { x7infl_close(&p->f); return -1; }
    p->hist = hist; p->nhist = nhist;
    return 0;
}

/* 1: dizip with p makes the stream [a->at, a->at + used) of `produced` bytes bit for bit (with the history when p->ms);
 * 0: it does not; -1: out of memory */
static int iz_try(const vgu_decode_args *a, const dizip_params *p, unsigned warm, uint64_t used, uint64_t produced, const unsigned char *win)
{
    izpull *f = malloc(sizeof *f);
    unsigned char *cmp = malloc(65536);
    /* (MSZIP: the last `warm` blocks of the history, or all of it when it is shorter) */
    const size_t nh = !p->ms ? 0 : a->nhistory < (size_t)warm * 32768u ? a->nhistory : (size_t)warm * 32768u;
    const unsigned char *hp = nh ? a->history + a->nhistory - nh : NULL;
    if (!f || !cmp || izpull_open(f, a, used, hp, nh)) { free(f); free(cmp); return -1; }
    dizip *e = dizip_new_hist(p, nh, produced, win, izpull_fn, f);
    int rc = 0;
    uint64_t pos = 0;
    if (!e) goto done;
    for (;;) {
        const uint8_t *q;
        size_t n;
        int r = dizip_more(e, &q, &n);
        if (r < 0) goto done;
        if (r == 0) break;
        if (n > used - pos) goto done;
        for (size_t i = 0; i < n;) {
            size_t k = n - i < 65536 ? n - i : 65536;
            if (urd(a->container, a->at + pos + i, cmp, k) != VG_OK || memcmp(cmp, q + i, k) != 0) goto done;
            i += k;
        }
        pos += n;
    }
    rc = pos == used && f->f.produced == produced;
done:
    dizip_free(e);
    x7infl_close(&f->f);
    free(f);
    free(cmp);
    return rc;
}

/* Info-ZIP's settings, the ones real files have first: Paradox's (level 5, MEDIUM_MEM, DEFL_UNDETERM), then every level
 * of the default build and of DEFL_UNDETERM, then MEDIUM_MEM and SMALL_MEM; MSZIP alone when ms */
static int iz_candidates(const vgu_decode_args *a, int ms, size_t from, size_t to, uint64_t used, uint64_t produced, vgu_decode_result *res, char *err, size_t errlen)
{
    /* (arc-misc5) ms 8: as 2 (VGU_X_MS2) with DirectX 8.1's reading after the others (VGU_X_MS3) */
    const int ms3 = ms == 8;
    if (ms3) ms = 2;
    /* (arc-zipmakers2, VGU_X_WISEB) ms 100 + k: Wise's configurations with the window a->izback[k], carried mode 3 + k */
    const int wiseb = ms >= 100;
    const size_t kback = wiseb ? (size_t)(ms - 100) : 0;
    if (wiseb && (!a->izback || kback >= a->nizback)) return 0;
    static const uint8_t LV[9] = { 6, 9, 5, 1, 2, 3, 4, 7, 8 };
    dizip_params cand[64];
    unsigned warm[64];
    size_t nc = 0;
    const int ms2 = ms == 2;   /* (VGU_X_MS2: body version 2, the byte past a block's end and the warm-up) */
    const int far = ms == 9;   /* (arc-winrarzip, VGU_X_IZFAR: the far lazy rule's settings, carried in mode 1, body version 3) */
    const int wz = ms == 3 || ms == 4 || ms == 5 || ms == 6 || far || wiseb;   /* (arc-oldzip, VGU_X_WZ: WinZip's configurations, body version 2;
                                                     VGU_X_WISEC: Wise's, carried in mode 1 (4) or 2 (5); arc-zipmakers,
                                                     VGU_X_IZ13C: level 6 with an 8 KiB literal buffer, carried (6)) */
    const int carried = wiseb ? 3 + (int)kback : ms == 5 ? 2 : 1;
    const unsigned char *wzwin = wiseb ? a->izback[kback] : ms == 5 ? a->izwindow2 : a->izwindow;
    if (far) {
        ms = 0;
        cand[nc] = (dizip_params){ 9, 15, 15, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16384, 1500 }; warm[nc++] = 0;   /* (SWAT 4's SDK: zip 2.x for Win32, -9) */
        cand[nc] = (dizip_params){ 6, 15, 13, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16384, 1500 }; warm[nc++] = 0;   /* (Tribes' 2008 members, Savage) */
        cand[nc] = (dizip_params){ 6, 15, 15, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16384, 1500 }; warm[nc++] = 0;   /* (Savage's maps, 2castles_q.s2z) */
    } else if (ms == 7) {
        ms = 0;
        cand[nc] = (dizip_params){ 6, 15, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; warm[nc++] = 0;   /* (arc-misc4: Kingdoms' Iron Plague HPIs) */
    } else if (ms == 10) {   /* (arc-zipgame; it was 9 on its branch, where arc-winrarzip's far rule took 9 too: renumbered at the ZIP 13 merge) */
        ms = 0;
        cand[nc] = (dizip_params){ 6, 15, 14, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; warm[nc++] = 0;   /* (arc-zipgame, VGU_X_IZ6U: Far Cry's Treehouse level1.pak) */
    } else if (ms == 6) {
        ms = 0;
        cand[nc] = (dizip_params){ 6, 15, 13, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; warm[nc++] = 0;   /* (Starsiege: Tribes' 2008 zips) */
    } else if (ms == 4 || ms == 5 || wiseb) {
        ms = 0;
        cand[nc] = (dizip_params){ 3, 15, 15, 1, 0, 0, 1, 0, 0, 4, 6, 32, 32 }; warm[nc++] = 0;         /* Wise 8 and later */
        cand[nc] = (dizip_params){ 8, 15, 15, 1, 0, 0, 1, 0, 0, 32, 128, 258, 4096 }; warm[nc++] = 0;   /* Wise 7 */
    } else if (wz) {
        ms = 0;
        cand[nc] = (dizip_params){ 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 258, 32 }; warm[nc++] = 0;      /* "normal" */
        cand[nc] = (dizip_params){ 9, 15, 15, 1, 0, 0, 1, 0, 0, 32, 258, 258, 4096 }; warm[nc++] = 0;  /* "maximum" */
    } else if (ms) {
        cand[nc] = (dizip_params){ 9, 15, 15, 0, 0, 1, 0, 0, 0 }; warm[nc++] = 1;
        if (ms2) {
            /* the readings of a block's end (the stale window, 0x03, 0x00, the block before's bytes), each warmed up from
             * 1, 2 and 4 blocks, without and then with a search at exactly 3 bytes left (DirectX 7's) */
            static const uint32_t PAST[4] = { 0, 0x03 + 1, 0x00 + 1, DIZIP_PAST_BUFFER };
            static const unsigned WARM[3] = { 1, 2, 4 };
            for (uint32_t s3 = 0; s3 < 2; s3++)
                for (int pi = 0; pi < 4; pi++)
                    for (int wi = 0; wi < 3; wi++) {
                        if (!s3 && pi == 0 && wi == 0) continue;   /* (version 10's reading: tried first, above) */
                        /* (a warm-up longer than the history there is would repeat the try before it) */
                        if (wi && (size_t)WARM[wi - 1] * 32768u >= a->nhistory) continue;
                        cand[nc] = (dizip_params){ 9, 15, 15, 0, 0, 1, 0, PAST[pi], s3 }; warm[nc++] = WARM[wi];
                    }
            /* (arc-misc5, VGU_X_MS3) DirectX 8.1's reading, 03 10 again and again, after all of the above (so a block they
             * make keeps its unit) */
            if (ms3)
                for (uint32_t s3 = 0; s3 < 2; s3++)
                    for (int wi = 0; wi < 3; wi++) {
                        if (wi && (size_t)WARM[wi - 1] * 32768u >= a->nhistory) continue;
                        cand[nc] = (dizip_params){ 9, 15, 15, 0, 0, 1, 0, DIZIP_PAST_HEAP, s3 }; warm[nc++] = WARM[wi];
                    }
        }
    } else {
        cand[nc++] = (dizip_params){ 5, 14, 14, 1, 0, 0, 0, 0, 0 };
        cand[nc++] = (dizip_params){ 3, 15, 15, 1, 0, 0, 1, 0, 0 };   /* (the Wise Installation System's) */
        for (uint32_t u = 0; u < 2; u++)
            for (uint32_t hb = 15; hb >= 13; hb--)
                for (int l = 0; l < 9; l++) {
                    dizip_params q = { LV[l], hb, hb, u, 0, 0, 0, 0, 0 };
                    if (q.level == 5 && hb == 14 && u == 1) continue;
                    warm[nc] = 0;
                    cand[nc++] = q;
                }
    }
    if (to > nc) to = nc;
    if (far) {
        /* (arc-winrarzip) each setting with the window the streams before left (carried 1), then zeros (0), then the windows
         * without the last 1, 2, ... streams, the nearest first (3 + k: Tribes' fonts, compressed before they were stored) */
        for (size_t wi = 0; wi < 2 + a->nizback && wi < 2 + VGU_IZ_BACK_MAX; wi++) {
            const unsigned char *win = wi == 0 ? a->izwindow : wi == 1 ? NULL : a->izback[wi - 2];
            if (wi == 0 && !win) continue;
            const unsigned car = wi == 0 ? 1u : wi == 1 ? 0u : (unsigned)(3 + wi - 2);
            for (size_t i = from; i < to; i++) {
                int t = iz_try(a, &cand[i], 0, used, produced, win);
                if (t < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
                if (!t) continue;
                unsigned char b[1 + 16 * 10];
                size_t k = 0;
                b[k++] = VGU_IZIP;
                k += x7_put_v(b + k, 3);
                k += x7_put_v(b + k, cand[i].level); k += x7_put_v(b + k, cand[i].hash_bits); k += x7_put_v(b + k, cand[i].lit_bits);
                k += x7_put_v(b + k, cand[i].undeterm); k += x7_put_v(b + k, cand[i].read16); k += x7_put_v(b + k, cand[i].lazy);
                k += x7_put_v(b + k, cand[i].cfg_good); k += x7_put_v(b + k, cand[i].cfg_lazy); k += x7_put_v(b + k, cand[i].cfg_nice);
                k += x7_put_v(b + k, cand[i].cfg_chain); k += x7_put_v(b + k, car);
                k += x7_put_v(b + k, cand[i].lazy_far); k += x7_put_v(b + k, cand[i].lazy_gap);
                k += x7_put_v(b + k, produced);
                k += x7_put_v(b + k, used);
                if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
                if (put_tail(a, used, err, errlen) != VG_OK) return -1;
                res->used = used;
                res->produced = produced;
                res->record_end = a->record_at + k + (a->n - used);
                res->kind = VGU_IZIP;
                return 1;
            }
        }
        return 0;
    }
    for (size_t i = from; i < to; i++) {
        if (wz && !wzwin) break;   /* (a carried mode the container gives no window for) */
        int t = iz_try(a, &cand[i], warm[i], used, produced, wz ? wzwin : NULL);
        if (t < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
        if (!t) continue;
        unsigned char b[1 + 16 * 10];
        size_t k = 0;
        b[k++] = ms ? VGU_MSZIP : VGU_IZIP;
        k += x7_put_v(b + k, far ? 3 : ms2 || wz ? 2 : DIZIP_VERSION);
        if (ms2) { k += x7_put_v(b + k, cand[i].ms_past); k += x7_put_v(b + k, warm[i] + 16u * cand[i].ms_search3); }
        if (!ms) {
            k += x7_put_v(b + k, cand[i].level); k += x7_put_v(b + k, cand[i].hash_bits); k += x7_put_v(b + k, cand[i].lit_bits);
            k += x7_put_v(b + k, cand[i].undeterm); k += x7_put_v(b + k, cand[i].read16); k += x7_put_v(b + k, cand[i].lazy);
            if (wz) {
                k += x7_put_v(b + k, cand[i].cfg_good); k += x7_put_v(b + k, cand[i].cfg_lazy); k += x7_put_v(b + k, cand[i].cfg_nice);
                k += x7_put_v(b + k, cand[i].cfg_chain); k += x7_put_v(b + k, (unsigned)carried);
                if (far) { k += x7_put_v(b + k, cand[i].lazy_far); k += x7_put_v(b + k, cand[i].lazy_gap); }
            }
        }
        k += x7_put_v(b + k, produced);
        k += x7_put_v(b + k, used);
        if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
        if (put_tail(a, used, err, errlen) != VG_OK) return -1;
        res->used = used;
        res->produced = produced;
        res->record_end = a->record_at + k + (a->n - used);
        res->kind = ms ? VGU_MSZIP : VGU_IZIP;
        return 1;
    }
    return 0;
}

/* (arc-zipgame) unit kind 13: Info-ZIP's deflate with a match distance limit of its own, the window starting as zeros. Far
 * Cry's Rebellion level1.pak: WinZip's "normal" configuration, hash and literal bits 15, DEFL_UNDETERM, matches up to 32768
 * back, then up to 32767 (no stream of it tells the two apart: the first that makes it is the unit): its unit written, 1;
 * none, 0; -1 */
static int izfw_candidates(const vgu_decode_args *a, uint64_t used, uint64_t produced, vgu_decode_result *res, char *err, size_t errlen)
{
    static const uint32_t FWMAX[2] = { 32768, 32767 };
    for (int fi = 0; fi < 2; fi++) {
        dizip_params p = { 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 258, 32 };
        p.max_dist = FWMAX[fi];   /* (by name: the struct has lazy_far and lazy_gap before it since the ZIP 13 merge) */
        int t = iz_try(a, &p, 0, used, produced, NULL);
        if (t < 0) { seterr(err, errlen, "deflate: out of memory"); return -1; }
        if (!t) continue;
        unsigned char b[1 + 14 * 10];
        size_t k = 0;
        b[k++] = VGU_IZFW;
        k += x7_put_v(b + k, 1);
        k += x7_put_v(b + k, p.level); k += x7_put_v(b + k, p.hash_bits); k += x7_put_v(b + k, p.lit_bits);
        k += x7_put_v(b + k, p.undeterm); k += x7_put_v(b + k, p.read16); k += x7_put_v(b + k, p.lazy);
        k += x7_put_v(b + k, p.cfg_good); k += x7_put_v(b + k, p.cfg_lazy); k += x7_put_v(b + k, p.cfg_nice);
        k += x7_put_v(b + k, p.cfg_chain); k += x7_put_v(b + k, p.max_dist);
        k += x7_put_v(b + k, produced);
        k += x7_put_v(b + k, used);
        if (a->record->write(a->record->ctx, b, k) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return -1; }
        if (put_tail(a, used, err, errlen) != VG_OK) return -1;
        res->used = used;
        res->produced = produced;
        res->record_end = a->record_at + k + (a->n - used);
        res->kind = VGU_IZFW;
        return 1;
    }
    return 0;
}

/* the stream at a->at inflated with its history: its sizes (content written when `write`, the window kept) */
static int scan_hist(const vgu_decode_args *a, int write, uint64_t *used, uint64_t *produced, char *err, size_t errlen)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) { seterr(err, errlen, "deflate: out of memory"); return -2; }
    if (a->nhistory && inflateSetDictionary(&z, a->history, (uInt)a->nhistory) != Z_OK) { inflateEnd(&z); seterr(err, errlen, "deflate: the history does not set"); return -1; }
    unsigned char *in = malloc(65536), *out = malloc(65536);
    unsigned char *win = a->window && a->nwindow ? a->window : NULL;
    size_t nwin = 0;
    int rc = -1;
    uint64_t at = a->at, end = a->at + a->n, tout = 0;
    if (win && a->nhistory) { size_t h = a->nhistory < 32768 ? a->nhistory : 32768; memcpy(win, a->history + a->nhistory - h, h); nwin = h; }
    if (!in || !out) { seterr(err, errlen, "deflate: out of memory"); rc = -2; goto done; }
    for (;;) {
        if (z.avail_in == 0 && at < end) {
            size_t k = end - at < 65536 ? (size_t)(end - at) : 65536;
            if (urd(a->container, at, in, k) != VG_OK) { seterr(err, errlen, "deflate: the container does not read"); goto done; }
            at += k; z.next_in = in; z.avail_in = (uInt)k;
        }
        z.next_out = out; z.avail_out = 65536;
        int r = inflate(&z, Z_NO_FLUSH);
        size_t got = 65536 - z.avail_out;
        tout += got;
        if (tout > a->max_out) { seterr(err, errlen, "deflate: the stream inflates past its limit"); goto done; }
        if (got && write && a->content->write(a->content->ctx, out, got) != VG_OK) { seterr(err, errlen, "deflate: the content cannot be written"); rc = -2; goto done; }
        if (got && win) {
            if (got >= 32768) { memcpy(win, out + got - 32768, 32768); nwin = 32768; }
            else { size_t keep = nwin + got > 32768 ? 32768 - got : nwin; memmove(win, win + nwin - keep, keep); memcpy(win + keep, out, got); nwin = keep + got; }
        }
        if (r == Z_STREAM_END) break;
        if (r != Z_OK && !(r == Z_BUF_ERROR && z.avail_in == 0 && at < end)) { seterr(err, errlen, "deflate: the stream does not inflate"); goto done; }
    }
    *used = z.total_in; *produced = tout;
    if (win) *a->nwindow = nwin;
    rc = 0;
done:
    inflateEnd(&z); free(in); free(out);
    return rc;
}

int vgu_decode_exact_with(const vgu_decode_args *a, unsigned encoders, vgu_decode_result *res, char *err, size_t errlen)
{
    memset(res, 0, sizeof *res);
    if (!a->content || !a->record || !a->search || a->at > a->container->size || a->n > a->container->size - a->at) {
        seterr(err, errlen, "deflate: a stream outside its container, or no search"); return VG_ERR;
    }
    const int ms2 = (encoders & VGU_X_MS2) != 0;
    const int ms3 = ms2 && (encoders & VGU_X_MS3) != 0;   /* (arc-misc5, CAB 13) */
    const int ms_hist_ok = ms2 ? a->nhistory % 32768 == 0 && a->nhistory <= (size_t)VGU_MS_WARM_MAX * 32768u
                               : a->nhistory == 0 || a->nhistory == 32768;
    /* (VGU_X_MS2) the family and every other encoder see the last 32 KiB of the history, as without it */
    vgu_decode_args fa = *a;
    if (ms2 && fa.nhistory > 32768) { fa.history += fa.nhistory - 32768; fa.nhistory = 32768; }
    if ((encoders & VGU_X_MS_FIRST) && (encoders & VGU_X_MS) && ms_hist_ok) {
        /* MSZIP first (the block before was Microsoft's): the content once, then the family with its writes discarded */
        uint64_t used = 0, produced = 0;
        if (scan_hist(a, 1, &used, &produced, err, errlen) != 0) return VG_ERR;
        int m = iz_candidates(a, ms2 ? 2 : 1, 0, 1, used, produced, res, err, errlen);
        if (m) return m > 0 ? VG_OK : VG_ERR;
        uint64_t discarded = 0;
        vg_writer dw = { &discarded, discard_write };
        vgu_decode_args b = fa;
        b.content = &dw;
        b.window = NULL; b.nwindow = NULL;
        vgz_found g;
        memset(&g, 0, sizeof g);
        int r2 = vgz_decode(a->search, &b, &g, err, errlen);
        if (r2 == 1) return put_family(&fa, &g, res, err, errlen);
        free(g.crc);
        if (r2 == 0 && ms2) {
            /* (VGU_X_MS2) Microsoft's other readings of a block's end and longer warm-ups */
            m = iz_candidates(a, ms3 ? 8 : 2, 1, (size_t)-1, used, produced, res, err, errlen);
            if (m) return m > 0 ? VG_OK : VG_ERR;
        }
        if (r2 == 0) seterr(err, errlen, "deflate: neither Microsoft's MSZIP compressor nor any setting of the zlib family makes this stream again");
        return VG_ERR;
    }
    vgz_found f;
    memset(&f, 0, sizeof f);
    int r = vgz_decode(a->search, &fa, &f, err, errlen);
    if (r == 1) return put_family(&fa, &f, res, err, errlen);
    free(f.crc);
    if (r < 0) return VG_ERR;
    const int only7z = encoders == VGU_X_7Z;
    if (!(encoders & (VGU_X_7Z | VGU_X_GO | VGU_X_IZIP | VGU_X_MS | VGU_X_WZ | VGU_X_WISEC | VGU_X_MZ | VGU_X_IZ13C | VGU_X_IZ6H | VGU_X_CFZ | VGU_X_SEGZ | VGU_X_IZFAR |
                      VGU_X_ZFAR | VGU_X_IZFW | VGU_X_IZ6U | VGU_X_PK25))) {
        seterr(err, errlen, "deflate: no setting of the zlib family makes this stream again, and no other exact encoder is known for it");
        return VG_ERR;
    }
    int content_done = f.content_written;
    if ((encoders & VGU_X_MS) && ms_hist_ok) {
        /* Microsoft's MSZIP: a block of a folder, its history the block before (or none; VGU_X_MS2: up to
         * VGU_MS_WARM_MAX blocks) */
        uint64_t used = 0, produced = 0;
        if (scan_hist(a, !content_done, &used, &produced, err, errlen) != 0) return VG_ERR;
        if (content_done && produced != f.produced) { seterr(err, errlen, "deflate: the stream inflated to two different sizes"); return VG_ERR; }
        int m = iz_candidates(a, ms3 ? 8 : ms2 ? 2 : 1, 0, ms2 ? (size_t)-1 : 1, used, produced, res, err, errlen);
        if (m) return m > 0 ? VG_OK : VG_ERR;
        seterr(err, errlen, "deflate: no setting of the zlib family makes this stream again, nor Microsoft's MSZIP compressor");
        return VG_ERR;
    }
    if (a->nhistory) {
        seterr(err, errlen, only7z ? "deflate: no setting of the zlib family makes this stream again, and 7-Zip's Deflate makes no stream with history"
                                   : "deflate: no setting of the zlib family makes this stream again, and no other exact encoder makes a stream with history");
        return VG_ERR;
    }
    uint64_t used = 0, produced = 0;
    int s = x7_scan(a, !content_done, &used, &produced, err, errlen);
    if (s != 0) return VG_ERR;
    if (content_done && produced != f.produced) { seterr(err, errlen, "deflate: the stream inflated to two different sizes"); return VG_ERR; }
    /* Go's Close ends every stream with an empty stored block: 00 00 FF FF are its last bytes */
    int go = 0;
    if ((encoders & VGU_X_GO) && used >= 5) {
        unsigned char t[4];
        if (urd(a->container, a->at + used - 4, t, 4) != VG_OK) { seterr(err, errlen, "deflate: the container does not read"); return VG_ERR; }
        go = t[0] == 0 && t[1] == 0 && t[2] == 0xFF && t[3] == 0xFF;
    }
    if (go) {
        int g = go_candidates(a, used, produced, res, err, errlen);
        if (g) return g > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-winrarzip, ZIP 13) segments compressed apart (DotNetZip's parallel deflate), when the first sync marker ends the
     * first segment */
    if ((encoders & VGU_X_SEGZ) && sz_precheck(a, used)) {
        int m = sz_candidates(a, used, produced, res, err, errlen);
        if (m) return m > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-zipmakers2, ZIP 12) Cloudflare's zlib first when the container's stream before was its (VGU_X_CFZ_FIRST) */
    if ((encoders & VGU_X_CFZ) && (encoders & VGU_X_CFZ_FIRST)) {
        int m = cf_candidates(a, used, produced, res, err, errlen);
        if (m) return m > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-zipmakers, ZIP 11) miniz's tdefl, level 9 first (VGU_X_MZ_LAST: after every other encoder instead) */
    if ((encoders & VGU_X_MZ) && !(encoders & VGU_X_MZ_LAST)) {
        int m = mz_candidates(a, used, produced, res, err, errlen);
        if (m) return m > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-misc4, HPI 2) Info-ZIP's level 6 with hash bits 15 and a 16 KiB literal buffer (Kingdoms' Iron Plague), first of
     * Info-ZIP's: the one setting its archives' streams have */
    if (encoders & VGU_X_IZ6H) {
        int x = iz_candidates(a, 7, 0, (size_t)-1, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    /* (Info-ZIP's most common setting, Paradox's, before 7-Zip's six: a try that is not the stream's costs one block) */
    if (encoders & VGU_X_IZIP) {
        int x = iz_candidates(a, 0, 0, 1, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-oldzip, ZIP 10) WinZip's two configurations, with the window the streams before left */
    if (encoders & VGU_X_WZ) {
        int x = iz_candidates(a, 3, 0, (size_t)-1, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    if (encoders & VGU_X_7Z) {
        int x = x7_candidates(a, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    if (encoders & VGU_X_IZIP) {
        int x = iz_candidates(a, 0, 1, (size_t)-1, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-zipmakers, ZIP 11) Info-ZIP's level 6 with an 8 KiB literal buffer, the window carried */
    if (encoders & VGU_X_IZ13C) {
        int x = iz_candidates(a, 6, 0, (size_t)-1, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-winrarzip, ZIP 13) the far lazy rule's settings, the window carried */
    if (encoders & VGU_X_IZFAR) {
        int x = iz_candidates(a, 9, 0, (size_t)-1, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-oldzip, WISE 4) Wise's configurations with the window carried, in mode 1 and then mode 2 */
    if (encoders & VGU_X_WISEC) {
        int x = iz_candidates(a, 4, 0, (size_t)-1, used, produced, res, err, errlen);
        if (!x) x = iz_candidates(a, 5, 0, (size_t)-1, used, produced, res, err, errlen);
        /* (arc-zipmakers2, WISE 5) then the windows without the last 1, 2, ... streams, the nearest first */
        if (encoders & VGU_X_WISEB)
            for (size_t k = 0; !x && k < a->nizback && k < VGU_IZ_BACK_MAX; k++)
                x = iz_candidates(a, 100 + (int)k, 0, (size_t)-1, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-zipmakers2, ZIP 12) Cloudflare's zlib, after the others */
    if ((encoders & VGU_X_CFZ) && !(encoders & VGU_X_CFZ_FIRST)) {
        int m = cf_candidates(a, used, produced, res, err, errlen);
        if (m) return m > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-zipgame, ZIP 13) Info-ZIP's level 6 with a 16 KiB literal buffer and DEFL_UNDETERM, then Far Cry's level1.pak
     * packer, then Info-ZIP's with the full window */
    if (encoders & VGU_X_IZ6U) {
        int x = iz_candidates(a, 10, 0, (size_t)-1, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    if (encoders & VGU_X_ZFAR) {
        int x = fz_candidates(a, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    if (encoders & VGU_X_IZFW) {
        int x = izfw_candidates(a, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    /* (arc-zipgame, ZIP 14) PKZIP 2.50 for Win32's normal setting, one block */
    if (encoders & VGU_X_PK25) {
        int x = pk_candidates(a, used, produced, res, err, errlen);
        if (x) return x > 0 ? VG_OK : VG_ERR;
    }
    if ((encoders & VGU_X_MZ) && (encoders & VGU_X_MZ_LAST)) {
        int m = mz_candidates(a, used, produced, res, err, errlen);
        if (m) return m > 0 ? VG_OK : VG_ERR;
    }
    if (only7z) seterr(err, errlen, "deflate: no setting of the zlib family makes this stream again, nor 7-Zip's Deflate at -mx5, -mx7, -mx9 or -mx1 (today's or 9.20's)");
    else {
        /* (each encoder tried, named once) */
        const char *tried[9] = { (encoders & VGU_X_7Z) ? "7-Zip's Deflate at -mx5, -mx7, -mx9 or -mx1 (today's or 9.20's)" : NULL,
                                 !(encoders & VGU_X_GO) ? NULL : go ? "Go's compress/flate at any level"
                                                                    : "Go's compress/flate (the stream does not end as Go's do)",
                                 (encoders & (VGU_X_IZIP | VGU_X_IZ6H | VGU_X_IZFAR | VGU_X_IZ6U | VGU_X_IZFW)) ? "Info-ZIP's deflate" : NULL,
                                 (encoders & VGU_X_WZ) ? "WinZip's deflate" : NULL,
                                 (encoders & VGU_X_WISEC) ? "Wise's deflate with the window carried" : NULL,
                                 (encoders & VGU_X_MZ) ? "miniz's deflate at any level" : NULL,
                                 (encoders & VGU_X_CFZ) ? "Cloudflare's zlib" : NULL,
                                 (encoders & VGU_X_ZFAR) ? "Far Cry's level1.pak packer" : NULL,
                                 (encoders & VGU_X_PK25) ? "PKZIP 2.50's normal setting in one block" : NULL };
        seterr(err, errlen, "deflate: no setting of the zlib family makes this stream again");
        for (int i = 0; i < 9; i++) {
            size_t L = strlen(err);
            if (tried[i] && L + strlen(tried[i]) + 8 < errlen) snprintf(err + L, errlen - L, ", nor %s", tried[i]);
        }
    }
    return VG_ERR;
}

int vgu_decode_exact_7z(const vgu_decode_args *a, vgu_decode_result *res, char *err, size_t errlen)
{
    return vgu_decode_exact_with(a, VGU_X_7Z, res, err, errlen);
}

/* a kind 6 body at record [at, end): its level and sizes; VG_OK when this build makes streams of that level */
static int go_body(const vg_reader *record, uint64_t at, uint64_t end, int *level, uint64_t *produced, uint64_t *used,
                   char *err, size_t errlen)
{
    unsigned char b[4 * 10];
    size_t n = end - at < sizeof b ? (size_t)(end - at) : sizeof b, i = 0;
    if (at > end || end > record->size || (n && urd(record, at, b, n) != VG_OK)) { seterr(err, errlen, "deflate: a Go flate unit outside its record"); return VG_ERR; }
    uint64_t v[4];
    for (int k = 0; k < 4; k++) {
        v[k] = 0;
        int ok = 0;
        for (int sh = 0; sh < 64 && i < n; sh += 7) {
            unsigned c = b[i++];
            v[k] |= (uint64_t)(c & 127) << sh;
            if (!(c & 128)) { ok = 1; break; }
        }
        if (!ok) { seterr(err, errlen, "deflate: a Go flate unit that does not read"); return VG_ERR; }
    }
    if (i != end - at) { seterr(err, errlen, "deflate: a Go flate unit longer than its fields"); return VG_ERR; }
    if (v[0] != DGOFL_VERSION) { seterr(err, errlen, "deflate: a Go flate unit of version %llu, which this build does not make", (unsigned long long)v[0]); return VG_ERR; }
    if (v[1] > 11 || !dgofl_makes((int)v[1] - 2) || v[1] == 1) { seterr(err, errlen, "deflate: a Go flate unit of a level this build does not make"); return VG_ERR; }
    *level = (int)v[1] - 2;
    *produced = v[2];
    *used = v[3];
    return VG_OK;
}

/* (arc-zipmakers) a kind 9 body at record [at, end): its flags and sizes; VG_OK when this build makes streams with them */
static int mz_body(const vg_reader *record, uint64_t at, uint64_t end, uint32_t *flags, uint64_t *produced, uint64_t *used,
                   char *err, size_t errlen)
{
    unsigned char b[4 * 10];
    size_t n = end - at < sizeof b ? (size_t)(end - at) : sizeof b, i = 0;
    if (at > end || end > record->size || (n && urd(record, at, b, n) != VG_OK)) { seterr(err, errlen, "deflate: a miniz unit outside its record"); return VG_ERR; }
    uint64_t v[4];
    for (int k = 0; k < 4; k++) {
        v[k] = 0;
        int ok = 0;
        for (int sh = 0; sh < 64 && i < n; sh += 7) {
            unsigned c = b[i++];
            v[k] |= (uint64_t)(c & 127) << sh;
            if (!(c & 128)) { ok = 1; break; }
        }
        if (!ok) { seterr(err, errlen, "deflate: a miniz unit that does not read"); return VG_ERR; }
    }
    if (i != end - at) { seterr(err, errlen, "deflate: a miniz unit longer than its fields"); return VG_ERR; }
    if (v[0] != DMZ_VERSION) { seterr(err, errlen, "deflate: a miniz unit of version %llu, which this build does not make", (unsigned long long)v[0]); return VG_ERR; }
    if (v[1] > UINT32_MAX || !dmz_makes((uint32_t)v[1])) { seterr(err, errlen, "deflate: a miniz unit with flags this build does not make"); return VG_ERR; }
    *flags = (uint32_t)v[1];
    *produced = v[2];
    *used = v[3];
    return VG_OK;
}

/* (arc-zipmakers2) a kind 10 body at record [at, end) */
static int cf_body(const vg_reader *record, uint64_t at, uint64_t end, vgzcf_params *p, int *carried, uint64_t *produced,
                   uint64_t *used, char *err, size_t errlen)
{
    unsigned char b[9 * 10];
    size_t n = end - at < sizeof b ? (size_t)(end - at) : sizeof b, i = 0;
    if (at > end || end > record->size || (n && urd(record, at, b, n) != VG_OK)) { seterr(err, errlen, "deflate: a Cloudflare zlib unit outside its record"); return VG_ERR; }
    uint64_t v[9];
    for (int k = 0; k < 9; k++) {
        v[k] = 0;
        int ok = 0;
        for (int sh = 0; sh < 64 && i < n; sh += 7) {
            unsigned c = b[i++];
            v[k] |= (uint64_t)(c & 127) << sh;
            if (!(c & 128)) { ok = 1; break; }
        }
        if (!ok) { seterr(err, errlen, "deflate: a Cloudflare zlib unit that does not read"); return VG_ERR; }
    }
    if (i != end - at) { seterr(err, errlen, "deflate: a Cloudflare zlib unit longer than its fields"); return VG_ERR; }
    if (v[0] != VGZCF_VERSION) { seterr(err, errlen, "deflate: a Cloudflare zlib unit of version %llu, which this build does not make", (unsigned long long)v[0]); return VG_ERR; }
    if (v[1] < 1 || v[1] > 9 || v[2] < 9 || v[2] > 15 || v[3] < 1 || v[3] > 9 || v[4] > 4 || v[5] > 1 || v[6] > 1) {
        seterr(err, errlen, "deflate: a Cloudflare zlib unit whose setting this build does not make"); return VG_ERR;
    }
    *p = (vgzcf_params){ (uint32_t)v[1], (uint32_t)v[2], (uint32_t)v[3], (uint32_t)v[4], (uint32_t)v[5] };
    *carried = (int)v[6];
    *produced = v[7];
    *used = v[8];
    return VG_OK;
}

/* (arc-zipgame) varints of a unit body at record [at, end): nf fields into v, all of the body; VG_OK */
static int zg_fields(const vg_reader *record, uint64_t at, uint64_t end, int nf, uint64_t *v, const char *what, char *err, size_t errlen)
{
    unsigned char b[14 * 10];
    size_t n = end - at < sizeof b ? (size_t)(end - at) : sizeof b, i = 0;
    if (at > end || end > record->size || (n && urd(record, at, b, n) != VG_OK)) { seterr(err, errlen, "deflate: a %s unit outside its record", what); return VG_ERR; }
    for (int k = 0; k < nf; k++) {
        v[k] = 0;
        int ok = 0;
        for (int sh = 0; sh < 64 && i < n; sh += 7) {
            unsigned c = b[i++];
            v[k] |= (uint64_t)(c & 127) << sh;
            if (!(c & 128)) { ok = 1; break; }
        }
        if (!ok) { seterr(err, errlen, "deflate: a %s unit that does not read", what); return VG_ERR; }
    }
    if (i != end - at) { seterr(err, errlen, "deflate: a %s unit longer than its fields", what); return VG_ERR; }
    return VG_OK;
}

/* a kind 12 body at record [at, end) */
static int fz_body(const vg_reader *record, uint64_t at, uint64_t end, vgzfar_params *p, uint64_t *produced, uint64_t *used,
                   char *err, size_t errlen)
{
    uint64_t v[9];
    if (zg_fields(record, at, end, 9, v, "Far Cry packer", err, errlen) != VG_OK) return VG_ERR;
    if (v[0] != VGZFAR_VERSION) { seterr(err, errlen, "deflate: a Far Cry packer unit of version %llu, which this build does not make", (unsigned long long)v[0]); return VG_ERR; }
    for (int k = 1; k <= 6; k++) if (v[k] > 65536) { seterr(err, errlen, "deflate: a Far Cry packer unit whose setting this build does not make"); return VG_ERR; }
    *p = (vgzfar_params){ (uint32_t)v[1], (uint32_t)v[2], (uint32_t)v[3], (uint32_t)v[4], (uint32_t)v[5], (uint32_t)v[6] };
    if (!vgzfar_valid(p)) { seterr(err, errlen, "deflate: a Far Cry packer unit whose setting this build does not make"); return VG_ERR; }
    *produced = v[7];
    *used = v[8];
    return VG_OK;
}

/* (arc-zipgame) a kind 15 body at record [at, end) */
static int pk_body(const vg_reader *record, uint64_t at, uint64_t end, vgpk25_params *p, uint64_t *produced, uint64_t *used,
                   char *err, size_t errlen)
{
    uint64_t v[4];
    if (zg_fields(record, at, end, 4, v, "PKZIP 2.50", err, errlen) != VG_OK) return VG_ERR;
    if (v[0] != VGPK25_VERSION) { seterr(err, errlen, "deflate: a PKZIP 2.50 unit of version %llu, which this build does not make", (unsigned long long)v[0]); return VG_ERR; }
    if (v[1] > 255) { seterr(err, errlen, "deflate: a PKZIP 2.50 unit whose setting this build does not make"); return VG_ERR; }
    p->setting = (uint32_t)v[1];
    if (!vgpk25_valid(p)) { seterr(err, errlen, "deflate: a PKZIP 2.50 unit whose setting this build does not make"); return VG_ERR; }
    if (v[2] > ((uint64_t)1 << 31)) { seterr(err, errlen, "deflate: a PKZIP 2.50 unit larger than this build makes"); return VG_ERR; }
    *produced = v[2];
    *used = v[3];
    return VG_OK;
}

/* a kind 13 body at record [at, end) */
static int izfw_body(const vg_reader *record, uint64_t at, uint64_t end, dizip_params *p, uint64_t *produced, uint64_t *used,
                     char *err, size_t errlen)
{
    uint64_t v[14];
    if (zg_fields(record, at, end, 14, v, "full-window Info-ZIP", err, errlen) != VG_OK) return VG_ERR;
    if (v[0] != 1) { seterr(err, errlen, "deflate: a full-window Info-ZIP unit of version %llu, which this build does not make", (unsigned long long)v[0]); return VG_ERR; }
    for (int k = 1; k <= 11; k++) if (v[k] > 65536) { seterr(err, errlen, "deflate: a full-window Info-ZIP unit whose setting this build does not make"); return VG_ERR; }
    *p = (dizip_params){ (uint32_t)v[1], (uint32_t)v[2], (uint32_t)v[3], (uint32_t)v[4], (uint32_t)v[5], 0, (uint32_t)v[6], 0, 0,
                         (uint32_t)v[7], (uint32_t)v[8], (uint32_t)v[9], (uint32_t)v[10] };
    p->max_dist = (uint32_t)v[11];   /* (by name: lazy_far and lazy_gap come before it since the ZIP 13 merge) */
    if (!p->max_dist || !dizip_makes(p)) { seterr(err, errlen, "deflate: a full-window Info-ZIP unit whose setting this build does not make"); return VG_ERR; }
    *produced = v[12];
    *used = v[13];
    return VG_OK;
}

/* a kind 7 or 8 body at record [at, end) */
static int iz_body(const vg_reader *record, uint64_t at, uint64_t end, int ms, dizip_params *p, uint64_t *produced, uint64_t *used,
                   unsigned *warm, int *carried, char *err, size_t errlen)
{
    unsigned char b[16 * 10];
    /* (MSZIP body version 2: the byte past a block's end and the warm-up before the sizes; arc-oldzip, Info-ZIP body
     * version 2: the configuration and the carried flag before the sizes) */
    unsigned char b0 = 0;
    const int v2 = at < end && end <= record->size && urd(record, at, &b0, 1) == VG_OK && (b0 == 2 || (b0 == 3 && !ms));
    const int v3 = v2 && b0 == 3;   /* (arc-winrarzip) Info-ZIP body version 3: version 2's fields and the far lazy rule's two */
    const int nf = ms ? (v2 ? 5 : 3) : v3 ? 16 : v2 ? 14 : 9;
    *carried = 0;
    size_t n = end - at < sizeof b ? (size_t)(end - at) : sizeof b, i = 0;
    if (at > end || end > record->size || (n && urd(record, at, b, n) != VG_OK)) { seterr(err, errlen, "deflate: an Info-ZIP unit outside its record"); return VG_ERR; }
    uint64_t v[16];
    for (int k = 0; k < nf; k++) {
        v[k] = 0;
        int ok = 0;
        for (int sh = 0; sh < 64 && i < n; sh += 7) {
            unsigned c = b[i++];
            v[k] |= (uint64_t)(c & 127) << sh;
            if (!(c & 128)) { ok = 1; break; }
        }
        if (!ok) { seterr(err, errlen, "deflate: an Info-ZIP unit that does not read"); return VG_ERR; }
    }
    if (i != end - at) { seterr(err, errlen, "deflate: an Info-ZIP unit longer than its fields"); return VG_ERR; }
    if (v[0] != DIZIP_VERSION && v[0] != 2 && !(v3 && v[0] == 3)) { seterr(err, errlen, "deflate: an Info-ZIP unit of version %llu, which this build does not make", (unsigned long long)v[0]); return VG_ERR; }
    *warm = 0;   /* (body version 1: the history is the block before or none) */
    if (ms && v[0] == 2) {
        /* (the warm-up field: blocks of warm-up, plus 16 when a match is searched with exactly 3 bytes left) */
        const uint64_t w = v[2] & 15, s3 = v[2] >> 4;
        if (v[1] > DIZIP_PAST_HEAP || w < 1 || w > VGU_MS_WARM_MAX || s3 > 1) { seterr(err, errlen, "deflate: an MSZIP unit whose end byte or warm-up does not read"); return VG_ERR; }
        *p = (dizip_params){ 9, 15, 15, 0, 0, 1, 0, (uint32_t)v[1], (uint32_t)s3 }; *warm = (unsigned)w; *produced = v[3]; *used = v[4];
    } else if (ms) { *p = (dizip_params){ 9, 15, 15, 0, 0, 1, 0, 0, 0 }; *produced = v[1]; *used = v[2]; }
    else if (v2) {
        /* (arc-oldzip) body version 2: the configuration and the carried flag */
        for (int k = 1; k <= 6; k++) if (v[k] > 255) { seterr(err, errlen, "deflate: an Info-ZIP unit whose parameters do not read"); return VG_ERR; }
        for (int k = 7; k <= 10; k++) if (v[k] > 65536) { seterr(err, errlen, "deflate: an Info-ZIP unit whose configuration does not read"); return VG_ERR; }
        if (v[11] > 2 + VGU_IZ_BACK_MAX) { seterr(err, errlen, "deflate: an Info-ZIP unit whose window does not read"); return VG_ERR; }
        *p = (dizip_params){ (uint32_t)v[1], (uint32_t)v[2], (uint32_t)v[3], (uint32_t)v[4], (uint32_t)v[5], 0, (uint32_t)v[6], 0, 0,
                             (uint32_t)v[7], (uint32_t)v[8], (uint32_t)v[9], (uint32_t)v[10] };
        *carried = (int)v[11];
        if (v3) {
            if (v[12] > 32768 || v[13] > 32768 || !v[12]) { seterr(err, errlen, "deflate: an Info-ZIP unit whose far lazy rule does not read"); return VG_ERR; }
            p->lazy_far = (uint32_t)v[12]; p->lazy_gap = (uint32_t)v[13];
            *produced = v[14]; *used = v[15];
        } else { *produced = v[12]; *used = v[13]; }
    } else {
        for (int k = 1; k <= 6; k++) if (v[k] > 255) { seterr(err, errlen, "deflate: an Info-ZIP unit whose parameters do not read"); return VG_ERR; }
        *p = (dizip_params){ (uint32_t)v[1], (uint32_t)v[2], (uint32_t)v[3], (uint32_t)v[4], (uint32_t)v[5], 0, (uint32_t)v[6], 0, 0 };
        *produced = v[7]; *used = v[8];
    }
    if (!dizip_makes(p)) { seterr(err, errlen, "deflate: an Info-ZIP unit whose setting this build does not make"); return VG_ERR; }
    return VG_OK;
}

/* the cursor over a kind 7 or 8 unit (as gocur; MSZIP pulls its history from the content before the block first) */
typedef struct dzcur {
    const vg_reader *content;
    uint64_t content_at, content_n, hist_n, used;
    dizip_params p;
    dizip *e;
    uint64_t next;                     /* the offset from content_at - hist_n its next pull reads */
    const uint8_t *piece;
    size_t npiece;
    uint64_t piece_at;
    dizip_snap *snap[X7_SNAPS_GO];
    int nsnap;
    uint64_t spacing, snap_next;
    int bad;
    int carried;                       /* (arc-oldzip) the window starts as win (a body version 2 unit's carried window) */
    uint8_t *win;
} dzcur;

static int dzcur_pull(void *ctx, uint8_t *buf, size_t n)
{
    dzcur *c = ctx;
    if (n > c->hist_n + c->content_n - c->next || urd(c->content, c->content_at - c->hist_n + c->next, buf, n) != VG_OK) return -1;
    c->next += n;
    return 0;
}
static void dzcur_reset(dzcur *c)
{
    dizip_free(c->e);
    c->e = NULL;
    for (int i = 0; i < c->nsnap; i++) dizip_snap_free(c->snap[i]);
    c->nsnap = 0;
    c->piece = NULL; c->npiece = 0; c->piece_at = 0;
}
static void dzcur_free(dzcur *c) { if (c) { dzcur_reset(c); free(c->win); free(c); } }

static int dzcur_start(dzcur *c, uint64_t off)
{
    dizip_free(c->e);
    c->e = NULL;
    int k = c->nsnap - 1;
    while (k >= 0 && dizip_snap_out_pos(c->snap[k]) > off) k--;
    if (k >= 0) {
        c->next = dizip_snap_pull_from(c->snap[k]);
        c->e = dizip_restore(c->snap[k], dzcur_pull, c);
        c->piece_at = dizip_snap_out_pos(c->snap[k]);
    } else {
        c->next = 0;
        c->e = dizip_new_hist(&c->p, c->hist_n, c->content_n, c->carried ? c->win : NULL, dzcur_pull, c);
        c->piece_at = 0;
    }
    c->piece = NULL;
    c->npiece = 0;
    return c->e ? 0 : -1;
}

static int dzcur_read(dzcur *c, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    while (n) {
        if (c->piece && off >= c->piece_at && off < c->piece_at + c->npiece) {
            size_t k = (size_t)(c->piece_at + c->npiece - off);
            if (k > n) k = n;
            memcpy(o, c->piece + (off - c->piece_at), k);
            o += k; off += k; n -= k;
            continue;
        }
        if (!c->e || off < c->piece_at) {
            if (dzcur_start(c, off)) { seterr(err, errlen, "deflate: out of memory, or the content does not read"); return VG_ERR; }
        }
        uint64_t at = c->piece_at + c->npiece;
        if (at >= c->snap_next && (c->nsnap == 0 || dizip_snap_out_pos(c->snap[c->nsnap - 1]) < at)) {
            if (c->nsnap == X7_SNAPS_GO) {
                int j = 0;
                for (int i = 0; i < X7_SNAPS_GO; i++) { if (i & 1) c->snap[j++] = c->snap[i]; else dizip_snap_free(c->snap[i]); }
                c->nsnap = j;
                c->spacing *= 2;
            }
            dizip_snap *sn = dizip_save(c->e);
            if (sn) c->snap[c->nsnap++] = sn;
            c->snap_next = at + c->spacing;
        }
        const uint8_t *q;
        size_t k;
        int r = dizip_more(c->e, &q, &k);
        if (r <= 0) { seterr(err, errlen, r < 0 ? "deflate: Info-ZIP's deflate failed (out of memory, or the content does not read)" : "deflate: the Info-ZIP stream ended before its size"); return VG_ERR; }
        c->piece_at = at;
        c->piece = q;
        c->npiece = k;
        if (c->piece_at + k > c->used) { seterr(err, errlen, "deflate: the Info-ZIP stream is longer than its record says"); return VG_ERR; }
    }
    return VG_OK;
}

/* the cursor over a kind 6 unit: the encoder run forward, copies of its state every so many output bytes (as x7cur) */
typedef struct gocur {
    const vg_reader *content;
    uint64_t content_at, content_n, used;
    int level;
    dgofl *e;
    uint64_t next;
    const uint8_t *piece;
    size_t npiece;
    uint64_t piece_at;
    dgofl_snap *snap[X7_SNAPS_GO];
    int nsnap;
    uint64_t spacing, snap_next;
    int bad;
} gocur;

static int gocur_pull(void *ctx, uint8_t *buf, size_t n)
{
    gocur *c = ctx;
    if (n > c->content_n - c->next || urd(c->content, c->content_at + c->next, buf, n) != VG_OK) return -1;
    c->next += n;
    return 0;
}
static void gocur_reset(gocur *c)
{
    dgofl_free(c->e);
    c->e = NULL;
    for (int i = 0; i < c->nsnap; i++) dgofl_snap_free(c->snap[i]);
    c->nsnap = 0;
    c->piece = NULL; c->npiece = 0; c->piece_at = 0;
}
static void gocur_free(gocur *c) { if (c) { gocur_reset(c); free(c); } }

static int gocur_start(gocur *c, uint64_t off)
{
    dgofl_free(c->e);
    c->e = NULL;
    int k = c->nsnap - 1;
    while (k >= 0 && dgofl_snap_out_pos(c->snap[k]) > off) k--;
    if (k >= 0) {
        c->next = dgofl_snap_pull_from(c->snap[k]);
        c->e = dgofl_restore(c->snap[k], gocur_pull, c);
        c->piece_at = dgofl_snap_out_pos(c->snap[k]);
    } else {
        c->next = 0;
        c->e = dgofl_new(c->level, c->content_n, gocur_pull, c);
        c->piece_at = 0;
    }
    c->piece = NULL;
    c->npiece = 0;
    return c->e ? 0 : -1;
}

static int gocur_read(gocur *c, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    while (n) {
        if (c->piece && off >= c->piece_at && off < c->piece_at + c->npiece) {
            size_t k = (size_t)(c->piece_at + c->npiece - off);
            if (k > n) k = n;
            memcpy(o, c->piece + (off - c->piece_at), k);
            o += k; off += k; n -= k;
            continue;
        }
        if (!c->e || off < c->piece_at) {
            if (gocur_start(c, off)) { seterr(err, errlen, "deflate: out of memory, or the content does not read"); return VG_ERR; }
        }
        uint64_t at = c->piece_at + c->npiece;
        if (at >= c->snap_next && (c->nsnap == 0 || dgofl_snap_out_pos(c->snap[c->nsnap - 1]) < at)) {
            if (c->nsnap == X7_SNAPS_GO) {
                int j = 0;
                for (int i = 0; i < X7_SNAPS_GO; i++) { if (i & 1) c->snap[j++] = c->snap[i]; else dgofl_snap_free(c->snap[i]); }
                c->nsnap = j;
                c->spacing *= 2;
            }
            dgofl_snap *s = dgofl_save(c->e);
            if (s) c->snap[c->nsnap++] = s;
            c->snap_next = at + c->spacing;
        }
        const uint8_t *q;
        size_t k;
        int r = dgofl_more(c->e, &q, &k);
        if (r <= 0) { seterr(err, errlen, r < 0 ? "deflate: Go's flate failed (out of memory, or the content does not read)" : "deflate: the Go flate stream ended before its size"); return VG_ERR; }
        c->piece_at = at;
        c->piece = q;
        c->npiece = k;
        if (c->piece_at + k > c->used) { seterr(err, errlen, "deflate: the Go flate stream is longer than its record says"); return VG_ERR; }
    }
    return VG_OK;
}

/* (arc-zipmakers) the cursor over a kind 9 unit: the encoder run forward, copies of its state every so many output bytes (as x7cur) */
typedef struct mzcur {
    const vg_reader *content;
    uint64_t content_at, content_n, used;
    uint32_t flags;
    dmz *e;
    uint64_t next;
    const uint8_t *piece;
    size_t npiece;
    uint64_t piece_at;
    dmz_snap *snap[X7_SNAPS_GO];
    int nsnap;
    uint64_t spacing, snap_next;
    int bad;
} mzcur;

static int mzcur_pull(void *ctx, uint8_t *buf, size_t n)
{
    mzcur *c = ctx;
    if (n > c->content_n - c->next || urd(c->content, c->content_at + c->next, buf, n) != VG_OK) return -1;
    c->next += n;
    return 0;
}
static void mzcur_reset(mzcur *c)
{
    dmz_free(c->e);
    c->e = NULL;
    for (int i = 0; i < c->nsnap; i++) dmz_snap_free(c->snap[i]);
    c->nsnap = 0;
    c->piece = NULL; c->npiece = 0; c->piece_at = 0;
}
static void mzcur_free(mzcur *c) { if (c) { mzcur_reset(c); free(c); } }

static int mzcur_start(mzcur *c, uint64_t off)
{
    dmz_free(c->e);
    c->e = NULL;
    int k = c->nsnap - 1;
    while (k >= 0 && dmz_snap_out_pos(c->snap[k]) > off) k--;
    if (k >= 0) {
        c->next = dmz_snap_pull_from(c->snap[k]);
        c->e = dmz_restore(c->snap[k], mzcur_pull, c);
        c->piece_at = dmz_snap_out_pos(c->snap[k]);
    } else {
        c->next = 0;
        c->e = dmz_new(c->flags, c->content_n, mzcur_pull, c);
        c->piece_at = 0;
    }
    c->piece = NULL;
    c->npiece = 0;
    return c->e ? 0 : -1;
}

static int mzcur_read(mzcur *c, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    while (n) {
        if (c->piece && off >= c->piece_at && off < c->piece_at + c->npiece) {
            size_t k = (size_t)(c->piece_at + c->npiece - off);
            if (k > n) k = n;
            memcpy(o, c->piece + (off - c->piece_at), k);
            o += k; off += k; n -= k;
            continue;
        }
        if (!c->e || off < c->piece_at) {
            if (mzcur_start(c, off)) { seterr(err, errlen, "deflate: out of memory, or the content does not read"); return VG_ERR; }
        }
        uint64_t at = c->piece_at + c->npiece;
        if (at >= c->snap_next && (c->nsnap == 0 || dmz_snap_out_pos(c->snap[c->nsnap - 1]) < at)) {
            if (c->nsnap == X7_SNAPS_GO) {
                int j = 0;
                for (int i = 0; i < X7_SNAPS_GO; i++) { if (i & 1) c->snap[j++] = c->snap[i]; else dmz_snap_free(c->snap[i]); }
                c->nsnap = j;
                c->spacing *= 2;
            }
            dmz_snap *s = dmz_save(c->e);
            if (s) c->snap[c->nsnap++] = s;
            c->snap_next = at + c->spacing;
        }
        const uint8_t *q;
        size_t k;
        int r = dmz_more(c->e, &q, &k);
        if (r <= 0) { seterr(err, errlen, r < 0 ? "deflate: miniz's deflate failed (out of memory, or the content does not read)" : "deflate: the miniz stream ended before its size"); return VG_ERR; }
        c->piece_at = at;
        c->piece = q;
        c->npiece = k;
        if (c->piece_at + k > c->used) { seterr(err, errlen, "deflate: the miniz stream is longer than its record says"); return VG_ERR; }
    }
    return VG_OK;
}

/* (arc-winrarzip) a kind 11 body from record byte `at` (after the kind byte), read up to `lim`: its parameters, sizes and
 * segment sizes (*sizes malloc'd when sizes is given); *end: where the body ends. VG_OK when this build makes it. */
static int sz_body(const vg_reader *record, uint64_t at, uint64_t lim, dsegz_params *p, uint64_t *produced, uint64_t *used,
                   uint64_t **sizes, uint64_t *nseg, uint64_t *end, char *err, size_t errlen)
{
    unsigned char b[4096];
    size_t bn = 0, bi = 0;
    uint64_t bat = at;
    uint64_t v[8];
    if (sizes) *sizes = NULL;
#define SZ_GETV(dst) do { \
        uint64_t x_ = 0; int ok_ = 0; \
        for (int sh_ = 0; sh_ < 64; sh_ += 7) { \
            if (bi == bn) { \
                size_t want_ = lim - bat < sizeof b ? (size_t)(lim - bat) : sizeof b; \
                if (!want_ || urd(record, bat, b, want_) != VG_OK) break; \
                bn = want_; bi = 0; bat += want_; \
            } \
            unsigned c_ = b[bi++]; \
            x_ |= (uint64_t)(c_ & 127) << sh_; \
            if (!(c_ & 128)) { ok_ = 1; break; } \
        } \
        if (!ok_) { seterr(err, errlen, "deflate: a segments unit that does not read"); goto bad; } \
        (dst) = x_; \
    } while (0)
    if (at > lim || lim > record->size) { seterr(err, errlen, "deflate: a segments unit outside its record"); return VG_ERR; }
    for (int k = 0; k < 8; k++) SZ_GETV(v[k]);
    if (v[0] != DSEGZ_VERSION) { seterr(err, errlen, "deflate: a segments unit of version %llu, which this build does not make", (unsigned long long)v[0]); return VG_ERR; }
    for (int k = 1; k <= 5; k++) if (v[k] > UINT32_MAX) { seterr(err, errlen, "deflate: a segments unit whose parameters do not read"); return VG_ERR; }
    p->engine = (uint32_t)v[1]; p->level = (uint32_t)v[2]; p->memlevel = (uint32_t)v[3]; p->strategy = (uint32_t)v[4]; p->seg = (uint32_t)v[5];
    if (!dsegz_makes(p)) { seterr(err, errlen, "deflate: a segments unit whose setting this build does not make"); return VG_ERR; }
    *produced = v[6]; *used = v[7];
    if (*produced == 0 || *used < DSEGZ_END_N) { seterr(err, errlen, "deflate: a segments unit whose sizes do not read"); return VG_ERR; }
    uint64_t ns = (*produced + p->seg - 1) / p->seg;
    if (ns > *used) { seterr(err, errlen, "deflate: a segments unit with more segments than bytes"); return VG_ERR; }
    uint64_t *sz = NULL;
    if (sizes && !(sz = malloc((size_t)ns * sizeof *sz))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
    uint64_t total = 0;
    for (uint64_t i = 0; i < ns; i++) {
        uint64_t x;
        SZ_GETV(x);
        if (x == 0 || x > dsegz_bound(p->seg) || x > *used - total) { free(sz); seterr(err, errlen, "deflate: a segments unit whose segment sizes do not add up"); return VG_ERR; }
        total += x;
        if (sz) sz[i] = x;
    }
    if (*used - total != DSEGZ_END_N) { free(sz); seterr(err, errlen, "deflate: a segments unit whose segment sizes do not add up"); return VG_ERR; }
    if (sizes) *sizes = sz;
    *nseg = ns;
    *end = bat - (bn - bi);
    return VG_OK;
bad:
    free(sz);
    return VG_ERR;
#undef SZ_GETV
}

/* (arc-winrarzip) the cursor over a kind 11 unit: one segment made at a time, from its restart point */
typedef struct szcur {
    const vg_reader *content;
    uint64_t content_at, content_n, used;
    dsegz_params p;
    uint64_t *off;                     /* each segment's first stream byte; nseg + 1 of them */
    uint64_t nseg;
    int64_t have;                      /* the segment in buf, -1: none */
    unsigned char *in, *buf;
    size_t nbuf;
    int bad;
} szcur;
static void szcur_reset(szcur *c) { free(c->off); c->off = NULL; c->nseg = 0; c->have = -1; }
static void szcur_free(szcur *c) { if (c) { szcur_reset(c); free(c->in); free(c->buf); free(c); } }
static int szcur_read(szcur *c, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    while (n) {
        if (off >= c->off[c->nseg]) {
            /* the closing bytes */
            uint64_t e = off - c->off[c->nseg];
            size_t k = DSEGZ_END_N - (size_t)e < n ? DSEGZ_END_N - (size_t)e : n;
            memcpy(o, DSEGZ_END + e, k);
            o += k; off += k; n -= k;
            continue;
        }
        size_t lo = 0, hi = (size_t)c->nseg;
        while (hi - lo > 1) { size_t m = (lo + hi) / 2; if (c->off[m] <= off) lo = m; else hi = m; }
        if (c->have != (int64_t)lo) {
            uint64_t cat = (uint64_t)lo * c->p.seg;
            size_t sn = c->content_n - cat < c->p.seg ? (size_t)(c->content_n - cat) : c->p.seg;
            if (urd(c->content, c->content_at + cat, c->in, sn) != VG_OK) { seterr(err, errlen, "deflate: the content does not read"); return VG_ERR; }
            size_t k = dsegz_segment(&c->p, c->in, sn, c->buf, dsegz_bound(c->p.seg));
            if (k == (size_t)-1) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
            if (k != c->off[lo + 1] - c->off[lo]) { seterr(err, errlen, "deflate: a segment is not the size its record says"); return VG_ERR; }
            c->nbuf = k; c->have = (int64_t)lo;
        }
        uint64_t e = off - c->off[lo];
        size_t k = c->nbuf - (size_t)e < n ? c->nbuf - (size_t)e : n;
        memcpy(o, c->buf + e, k);
        o += k; off += k; n -= k;
    }
    return VG_OK;
}

/* a kind 5 body at record [at, end): its parameters and sizes; VG_OK when this build makes streams with them */
static int x7_body(const vg_reader *record, uint64_t at, uint64_t end, d7zx_params *p, uint64_t *produced, uint64_t *used,
                   char *err, size_t errlen)
{
    unsigned char b[7 * 10];
    size_t n = end - at < sizeof b ? (size_t)(end - at) : sizeof b, i = 0;
    if (at > end || end > record->size || (n && urd(record, at, b, n) != VG_OK)) { seterr(err, errlen, "deflate: a 7-Zip unit outside its record"); return VG_ERR; }
    uint64_t v[7];
    for (int k = 0; k < 7; k++) {
        v[k] = 0;
        int ok = 0;
        for (int sh = 0; sh < 64 && i < n; sh += 7) {
            unsigned c = b[i++];
            v[k] |= (uint64_t)(c & 127) << sh;
            if (!(c & 128)) { ok = 1; break; }
        }
        if (!ok) { seterr(err, errlen, "deflate: a 7-Zip unit that does not read"); return VG_ERR; }
    }
    if (i != end - at) { seterr(err, errlen, "deflate: a 7-Zip unit longer than its fields"); return VG_ERR; }
    if (v[0] != D7ZX_VERSION) { seterr(err, errlen, "deflate: a 7-Zip unit of version %llu, which this build does not make", (unsigned long long)v[0]); return VG_ERR; }
    if (v[1] > 1 || v[2] > 258 || v[3] > 15 || v[4] > 65535) { seterr(err, errlen, "deflate: a 7-Zip unit whose parameters do not read"); return VG_ERR; }
    p->algo = (uint32_t)v[1]; p->fb = (uint32_t)v[2]; p->passes = (uint32_t)v[3]; p->mc = (uint32_t)v[4];
    if (!d7zx_makes(p)) { seterr(err, errlen, "deflate: a 7-Zip unit whose setting this build does not make"); return VG_ERR; }
    *produced = v[5];
    *used = v[6];
    return VG_OK;
}

/* the cursor over a kind 5 unit: the encoder run forward, copies of its state every so many output bytes */
#define X7_SNAPS 16
#define X7_SPACING (1u << 20)
typedef struct x7cur {
    const vg_reader *content;
    uint64_t content_at, content_n, used;
    d7zx_params p;
    d7zx *e;
    uint64_t next;                     /* the content offset (from content_at) its next pull reads */
    const uint8_t *piece;              /* the last piece it gave: stream bytes [piece_at, piece_at + npiece) */
    size_t npiece;
    uint64_t piece_at;
    d7zx_snap *snap[X7_SNAPS];
    int nsnap;
    uint64_t spacing, snap_next;
    int bad;
} x7cur;

static int x7cur_pull(void *ctx, uint8_t *buf, size_t n)
{
    x7cur *c = ctx;
    if (n > c->content_n - c->next || urd(c->content, c->content_at + c->next, buf, n) != VG_OK) return -1;
    c->next += n;
    return 0;
}
static void x7cur_reset(x7cur *c)
{
    d7zx_free(c->e);
    c->e = NULL;
    for (int i = 0; i < c->nsnap; i++) d7zx_snap_free(c->snap[i]);
    c->nsnap = 0;
    c->piece = NULL; c->npiece = 0; c->piece_at = 0;
}
static void x7cur_free(x7cur *c) { if (c) { x7cur_reset(c); free(c); } }

/* an encoder positioned at or before stream byte off */
static int x7cur_start(x7cur *c, uint64_t off)
{
    d7zx_free(c->e);
    c->e = NULL;
    int k = c->nsnap - 1;
    while (k >= 0 && d7zx_snap_out_pos(c->snap[k]) > off) k--;
    if (k >= 0) {
        c->next = d7zx_snap_pull_from(c->snap[k]);
        c->e = d7zx_restore(c->snap[k], x7cur_pull, c);
        c->piece_at = d7zx_snap_out_pos(c->snap[k]);
    } else {
        c->next = 0;
        c->e = d7zx_new(&c->p, c->content_n, x7cur_pull, c);
        c->piece_at = 0;
    }
    c->piece = NULL;
    c->npiece = 0;
    return c->e ? 0 : -1;
}

static int x7cur_read(x7cur *c, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    while (n) {
        if (c->piece && off >= c->piece_at && off < c->piece_at + c->npiece) {
            size_t k = (size_t)(c->piece_at + c->npiece - off);
            if (k > n) k = n;
            memcpy(o, c->piece + (off - c->piece_at), k);
            o += k; off += k; n -= k;
            continue;
        }
        if (!c->e || off < c->piece_at) {
            if (x7cur_start(c, off)) { seterr(err, errlen, "deflate: out of memory, or the content does not read"); return VG_ERR; }
        }
        /* a copy of the state between two pieces, every so often */
        uint64_t at = c->piece_at + c->npiece;
        if (at >= c->snap_next && (c->nsnap == 0 || d7zx_snap_out_pos(c->snap[c->nsnap - 1]) < at)) {
            if (c->nsnap == X7_SNAPS) {
                /* full: keep every other one, twice as far apart */
                int j = 0;
                for (int i = 0; i < X7_SNAPS; i++) { if (i & 1) c->snap[j++] = c->snap[i]; else d7zx_snap_free(c->snap[i]); }
                c->nsnap = j;
                c->spacing *= 2;
            }
            d7zx_snap *s = d7zx_save(c->e);
            if (s) c->snap[c->nsnap++] = s;
            c->snap_next = at + c->spacing;
        }
        const uint8_t *q;
        size_t k;
        int r = d7zx_more(c->e, &q, &k);
        if (r <= 0) { seterr(err, errlen, r < 0 ? "deflate: 7-Zip's Deflate failed (out of memory, or the content does not read)" : "deflate: the 7-Zip stream ended before its size"); return VG_ERR; }
        c->piece_at = at;
        c->piece = q;
        c->npiece = k;
        if (c->piece_at + k > c->used) { seterr(err, errlen, "deflate: the 7-Zip stream is longer than its record says"); return VG_ERR; }
    }
    return VG_OK;
}

int vgu_decode(const vgu_decode_args *a, vgu_decode_result *res, char *err, size_t errlen)
{
    memset(res, 0, sizeof *res);
    if (!a->content || !a->record || a->at > a->container->size || a->n > a->container->size - a->at) {
        seterr(err, errlen, "deflate: a stream outside its container"); return VG_ERR;
    }
    int content_done = 0;
    uint64_t want = 0;
    if (a->search) {
        vgz_found f;
        int r = vgz_decode(a->search, a, &f, err, errlen);
        if (r < 0) { free(f.crc); return VG_ERR; }
        if (r == 1) return put_family(a, &f, res, err, errlen);
        content_done = f.content_written;
        want = f.produced;
        free(f.crc);
        /* 7-Zip's Deflate encoder, emulated: its streams from their content and a few corrections */
        if (!a->nhistory) {
            d7z_made z;
            char why[160] = "";
            int zr = d7z_make(a, &z, why, sizeof why);
            if (zr < 0) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
            if (zr == 1) {
                unsigned char k = VGU_7Z;
                int ok = (!content_done || z.produced == want) && z.used <= a->n;
                if (!ok) seterr(err, errlen, "deflate: the stream inflated to two different sizes");
                else if (a->record->write(a->record->ctx, &k, 1) != VG_OK || a->record->write(a->record->ctx, z.body, z.nbody) != VG_OK) {
                    ok = 0; seterr(err, errlen, "deflate: the record cannot be written");
                } else if (!content_done && z.produced && a->content->write(a->content->ctx, z.content, (size_t)z.produced) != VG_OK) {
                    ok = 0; seterr(err, errlen, "deflate: the content cannot be written");
                }
                uint64_t nb = z.nbody;
                free(z.body);
                free(z.content);
                if (!ok) return VG_ERR;
                if (put_tail(a, z.used, err, errlen) != VG_OK) return VG_ERR;
                res->used = z.used;
                res->produced = z.produced;
                res->record_end = a->record_at + 1 + nb + (a->n - z.used);
                res->kind = VGU_7Z;
                return VG_OK;
            }
        }
        /* the model: any stream, from its content and the corrections to its predictions */
        vgm_made m;
        r = vgm_make(a, vgz_search_memory(a->search), &m, err, errlen);   /* (out of memory: tokens, which need little) */
        if (r == 1) {
            unsigned char k = VGU_MODEL;
            int ok = (!content_done || m.produced == want) && m.used <= a->n;
            if (!ok) seterr(err, errlen, "deflate: the stream inflated to two different sizes");
            else if (a->record->write(a->record->ctx, &k, 1) != VG_OK || a->record->write(a->record->ctx, m.body, m.nbody) != VG_OK) {
                ok = 0; seterr(err, errlen, "deflate: the record cannot be written");
            } else if (!content_done && m.produced && a->content->write(a->content->ctx, m.content, (size_t)m.produced) != VG_OK) {
                ok = 0; seterr(err, errlen, "deflate: the content cannot be written");
            }
            uint64_t nb = m.nbody;
            free(m.body);
            free(m.content);
            if (!ok) return VG_ERR;
            if (put_tail(a, m.used, err, errlen) != VG_OK) return VG_ERR;
            res->used = m.used;
            res->produced = m.produced;
            res->record_end = a->record_at + 1 + nb + (a->n - m.used);
            res->kind = VGU_MODEL;
            return VG_OK;
        }
    }
    /* the token unit (its content already written when the family's check wrote it) */
    unsigned char k = VGU_TOKENS;
    if (a->record->write(a->record->ctx, &k, 1) != VG_OK) { seterr(err, errlen, "deflate: the record cannot be written"); return VG_ERR; }
    uint64_t sink = 0;
    vg_writer dw = { &sink, discard_write };
    vgd_decode_args d = { a->container, a->at, a->n, a->max_out, a->history, a->nhistory, content_done ? &dw : a->content,
                          a->record, a->record_at + 1, a->checkpoint, a->user, NULL, a->window, a->nwindow };
    vgd_decode_result r;
    if (vgd_decode(&d, &r, err, errlen) != VG_OK) return VG_ERR;
    if (content_done && r.produced != want) { seterr(err, errlen, "deflate: the stream inflated to two different sizes"); return VG_ERR; }
    if (put_tail(a, r.used, err, errlen) != VG_OK) return VG_ERR;
    res->used = r.used;
    res->produced = r.produced;
    res->record_end = r.record_end + (a->n - r.used);
    res->kind = VGU_TOKENS;
    return VG_OK;
}

/* (arc-zipmakers2) the cursor over a kind 10 unit: the fork run forward, copies of its state every so many output bytes */
typedef struct cfcur {
    const vg_reader *content;
    uint64_t content_at, content_n, used;
    vgzcf_params p;
    int carried;
    unsigned char *win;
    vgzcf_enc *e;
    uint64_t next;
    const uint8_t *piece;
    size_t npiece;
    uint64_t piece_at;
    vgzcf_snap *snap[X7_SNAPS_GO];
    int nsnap;
    uint64_t spacing, snap_next;
    int bad;
} cfcur;

static int cfcur_pull(void *ctx, uint8_t *buf, size_t n)
{
    cfcur *c = ctx;
    if (n > c->content_n - c->next || urd(c->content, c->content_at + c->next, buf, n) != VG_OK) return -1;
    c->next += n;
    return 0;
}
static void cfcur_reset(cfcur *c)
{
    vgzcf_enc_free(c->e);
    c->e = NULL;
    for (int i = 0; i < c->nsnap; i++) vgzcf_snap_free(c->snap[i]);
    c->nsnap = 0;
    c->piece = NULL; c->npiece = 0; c->piece_at = 0;
}
static void cfcur_free(cfcur *c) { if (c) { cfcur_reset(c); free(c->win); free(c); } }

static int cfcur_start(cfcur *c, uint64_t off)
{
    vgzcf_enc_free(c->e);
    c->e = NULL;
    int k = c->nsnap - 1;
    while (k >= 0 && vgzcf_snap_out_pos(c->snap[k]) > off) k--;
    if (k >= 0) {
        c->next = vgzcf_snap_pull_from(c->snap[k]);
        c->e = vgzcf_restore(c->snap[k], cfcur_pull, c);
        c->piece_at = vgzcf_snap_out_pos(c->snap[k]);
    } else {
        c->next = 0;
        c->e = vgzcf_enc_new(&c->p, c->content_n, c->carried ? c->win : NULL, cfcur_pull, c);
        c->piece_at = 0;
    }
    c->piece = NULL;
    c->npiece = 0;
    return c->e ? 0 : -1;
}

static int cfcur_read(cfcur *c, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    while (n) {
        if (c->piece && off >= c->piece_at && off < c->piece_at + c->npiece) {
            size_t k = (size_t)(c->piece_at + c->npiece - off);
            if (k > n) k = n;
            memcpy(o, c->piece + (off - c->piece_at), k);
            o += k; off += k; n -= k;
            continue;
        }
        if (!c->e || off < c->piece_at) {
            if (cfcur_start(c, off)) { seterr(err, errlen, "deflate: out of memory, or the content does not read"); return VG_ERR; }
        }
        uint64_t at = c->piece_at + c->npiece;
        if (at >= c->snap_next && (c->nsnap == 0 || vgzcf_snap_out_pos(c->snap[c->nsnap - 1]) < at)) {
            vgzcf_snap *s = vgzcf_save(c->e);
            if (s) {
                if (c->nsnap == X7_SNAPS_GO) {
                    int j = 0;
                    for (int i = 0; i < X7_SNAPS_GO; i++) { if (i & 1) c->snap[j++] = c->snap[i]; else vgzcf_snap_free(c->snap[i]); }
                    c->nsnap = j;
                    c->spacing *= 2;
                }
                c->snap[c->nsnap++] = s;
                c->snap_next = at + c->spacing;
            }
        }
        const uint8_t *q;
        size_t k;
        int r = vgzcf_enc_more(c->e, &q, &k);
        if (r <= 0) { seterr(err, errlen, r < 0 ? "deflate: Cloudflare's zlib failed (out of memory, or the content does not read)" : "deflate: the Cloudflare zlib stream ended before its size"); return VG_ERR; }
        c->piece_at = at;
        c->piece = q;
        c->npiece = k;
        if (c->piece_at + k > c->used) { seterr(err, errlen, "deflate: the Cloudflare zlib stream is longer than its record says"); return VG_ERR; }
    }
    return VG_OK;
}

/* (arc-zipgame) the cursor over a kind 12 unit: Far Cry's packer run forward, copies of its state every so many output bytes */
typedef struct fzcur {
    const vg_reader *content;
    uint64_t content_at, content_n, used;
    vgzfar_params p;
    vgzfar_enc *e;
    uint64_t next;
    const uint8_t *piece;
    size_t npiece;
    uint64_t piece_at;
    vgzfar_snap *snap[X7_SNAPS_GO];
    int nsnap;
    uint64_t spacing, snap_next;
    int bad;
} fzcur;

static int fzcur_pull(void *ctx, uint8_t *buf, size_t n)
{
    fzcur *c = ctx;
    if (n > c->content_n - c->next || urd(c->content, c->content_at + c->next, buf, n) != VG_OK) return -1;
    c->next += n;
    return 0;
}
static void fzcur_reset(fzcur *c)
{
    vgzfar_enc_free(c->e);
    c->e = NULL;
    for (int i = 0; i < c->nsnap; i++) vgzfar_snap_free(c->snap[i]);
    c->nsnap = 0;
    c->piece = NULL; c->npiece = 0; c->piece_at = 0;
}
static void fzcur_free(fzcur *c) { if (c) { fzcur_reset(c); free(c); } }

static int fzcur_start(fzcur *c, uint64_t off)
{
    vgzfar_enc_free(c->e);
    c->e = NULL;
    int k = c->nsnap - 1;
    while (k >= 0 && vgzfar_snap_out_pos(c->snap[k]) > off) k--;
    if (k >= 0) {
        c->next = vgzfar_snap_pull_from(c->snap[k]);
        c->e = vgzfar_restore(c->snap[k], fzcur_pull, c);
        c->piece_at = vgzfar_snap_out_pos(c->snap[k]);
    } else {
        c->next = 0;
        c->e = vgzfar_enc_new(&c->p, c->content_n, fzcur_pull, c);
        c->piece_at = 0;
    }
    c->piece = NULL;
    c->npiece = 0;
    return c->e ? 0 : -1;
}

static int fzcur_read(fzcur *c, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    while (n) {
        if (c->piece && off >= c->piece_at && off < c->piece_at + c->npiece) {
            size_t k = (size_t)(c->piece_at + c->npiece - off);
            if (k > n) k = n;
            memcpy(o, c->piece + (off - c->piece_at), k);
            o += k; off += k; n -= k;
            continue;
        }
        if (!c->e || off < c->piece_at) {
            if (fzcur_start(c, off)) { seterr(err, errlen, "deflate: out of memory, or the content does not read"); return VG_ERR; }
        }
        uint64_t at = c->piece_at + c->npiece;
        if (at >= c->snap_next && (c->nsnap == 0 || vgzfar_snap_out_pos(c->snap[c->nsnap - 1]) < at)) {
            vgzfar_snap *s = vgzfar_save(c->e);
            if (s) {
                if (c->nsnap == X7_SNAPS_GO) {
                    int j = 0;
                    for (int i = 0; i < X7_SNAPS_GO; i++) { if (i & 1) c->snap[j++] = c->snap[i]; else vgzfar_snap_free(c->snap[i]); }
                    c->nsnap = j;
                    c->spacing *= 2;
                }
                c->snap[c->nsnap++] = s;
                c->snap_next = at + c->spacing;
            }
        }
        const uint8_t *q;
        size_t k;
        int r = vgzfar_enc_more(c->e, &q, &k);
        if (r <= 0) { seterr(err, errlen, r < 0 ? "deflate: Far Cry's packer failed (out of memory, or the content does not read)" : "deflate: the Far Cry packer stream ended before its size"); return VG_ERR; }
        c->piece_at = at;
        c->piece = q;
        c->npiece = k;
        if (c->piece_at + k > c->used) { seterr(err, errlen, "deflate: the Far Cry packer stream is longer than its record says"); return VG_ERR; }
    }
    return VG_OK;
}

/* (arc-zipgame, ZIP 14) the cursor over a kind 15 unit: the whole stream made once from the content (one block, so its
 * content is at most a few MiB), then read from memory */
typedef struct pkcur {
    const vg_reader *content;
    uint64_t content_at, content_n, used;
    vgpk25_params p;
    uint8_t *out;
    size_t outn;
    int bad;
} pkcur;
static void pkcur_reset(pkcur *c) { free(c->out); c->out = NULL; c->outn = 0; }
static void pkcur_free(pkcur *c) { if (c) { pkcur_reset(c); free(c); } }
static int pkcur_read(pkcur *c, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    if (!c->out) {
        uint8_t *in = malloc(c->content_n ? (size_t)c->content_n : 1);
        if (!in) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (c->content_n && urd(c->content, c->content_at, in, (size_t)c->content_n) != VG_OK) { free(in); seterr(err, errlen, "deflate: the content does not read"); return VG_ERR; }
        char why[160];
        int r = vgpk25_encode(&c->p, in, (size_t)c->content_n, &c->out, &c->outn, why, sizeof why);
        free(in);
        if (r != 1) { c->out = NULL; seterr(err, errlen, r < 0 ? "deflate: out of memory" : "deflate: PKZIP 2.50's encoder does not make this content's stream"); return VG_ERR; }
        if (c->outn != c->used) { pkcur_reset(c); seterr(err, errlen, "deflate: the PKZIP 2.50 stream is not as long as its record says"); return VG_ERR; }
    }
    if (off > c->outn || n > c->outn - off) { seterr(err, errlen, "deflate: a read past the PKZIP 2.50 stream"); return VG_ERR; }
    memcpy(o, c->out + off, n);
    return VG_OK;
}

struct vgu_cursor {
    vgd_cursor *tok;
    vgz_cursor *fam;
    vgm_cursor *mod;                /* made at the first model unit */
    d7z_cursor *z7;                 /* made at the first 7-Zip unit */
    x7cur *x7;                      /* made at the first exact 7-Zip unit */
    gocur *go;                      /* made at the first Go flate unit */
    mzcur *mz;                      /* (arc-zipmakers) made at the first miniz unit */
    cfcur *cf;                      /* (arc-zipmakers2) made at the first Cloudflare zlib unit */
    szcur *sz;                      /* (arc-winrarzip) made at the first segments unit */
    fzcur *fz;                      /* (arc-zipgame) made at the first Far Cry packer unit */
    pkcur *pk;                      /* (arc-zipgame, ZIP 14) made at the first PKZIP 2.50 unit */
    dzcur *dz;                      /* made at the first Info-ZIP or MSZIP unit */
    const vg_reader *content, *record;
    vgu_unit u;
    int kind;                       /* the open unit's, 0: none */
    uint64_t body_end;              /* where its tail begins in the record */
    vgd_checkpoint start;
    const vgd_checkpoint *cp;
    size_t ncp;
    int tok_seeked;
};

vgu_cursor *vgu_cursor_new(void)
{
    vgu_cursor *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->tok = vgd_cursor_new();
    c->fam = vgz_cursor_new();
    if (!c->tok || !c->fam) { vgu_cursor_free(c); return NULL; }
    return c;
}

void vgu_cursor_free(vgu_cursor *c)
{
    if (!c) return;
    vgd_cursor_free(c->tok);
    vgz_cursor_free(c->fam);
    vgm_cursor_free(c->mod);
    d7z_cursor_free(c->z7);
    x7cur_free(c->x7);
    gocur_free(c->go);
    mzcur_free(c->mz);
    cfcur_free(c->cf);
    szcur_free(c->sz);
    fzcur_free(c->fz);
    pkcur_free(c->pk);
    dzcur_free(c->dz);
    free(c);
}

int vgu_check(vgu_cursor *c, const vg_reader *record, uint64_t rec_at, uint64_t rec_end, char *err, size_t errlen)
{
    unsigned char k;
    if (rec_at >= rec_end || rec_end > record->size || urd(record, rec_at, &k, 1) != VG_OK) {
        seterr(err, errlen, "deflate: a unit outside its record"); return VG_ERR;
    }
    if (k == VGU_TOKENS) return VG_OK;
    if (k == VGU_MODEL) return vgm_check(record, rec_at + 1, rec_end, err, errlen);
    if (k == VGU_7Z) return d7z_check(record, rec_at + 1, rec_end, err, errlen);
    if (k == VGU_7ZX) {
        /* (rec_end is the unit's end with its tail: the body is read up to its own last field) */
        d7zx_params p;
        uint64_t produced, used;
        unsigned char b[7 * 10];
        size_t n = rec_end - (rec_at + 1) < sizeof b ? (size_t)(rec_end - (rec_at + 1)) : sizeof b, i = 0;
        if (urd(record, rec_at + 1, b, n) != VG_OK) { seterr(err, errlen, "deflate: a unit outside its record"); return VG_ERR; }
        for (int f = 0; f < 7 && i < n; f++) { while (i < n && (b[i] & 128)) i++; i++; }
        if (i > n) { seterr(err, errlen, "deflate: a 7-Zip unit that does not read"); return VG_ERR; }
        return x7_body(record, rec_at + 1, rec_at + 1 + i, &p, &produced, &used, err, errlen);
    }
    if (k == VGU_GOFL) {
        int level;
        uint64_t produced, used;
        unsigned char b[4 * 10];
        size_t n = rec_end - (rec_at + 1) < sizeof b ? (size_t)(rec_end - (rec_at + 1)) : sizeof b, i = 0;
        if (urd(record, rec_at + 1, b, n) != VG_OK) { seterr(err, errlen, "deflate: a unit outside its record"); return VG_ERR; }
        for (int f = 0; f < 4 && i < n; f++) { while (i < n && (b[i] & 128)) i++; i++; }
        if (i > n) { seterr(err, errlen, "deflate: a Go flate unit that does not read"); return VG_ERR; }
        return go_body(record, rec_at + 1, rec_at + 1 + i, &level, &produced, &used, err, errlen);
    }
    if (k == VGU_MINIZ) {
        uint32_t flags;
        uint64_t produced, used;
        unsigned char b[4 * 10];
        size_t n = rec_end - (rec_at + 1) < sizeof b ? (size_t)(rec_end - (rec_at + 1)) : sizeof b, i = 0;
        if (urd(record, rec_at + 1, b, n) != VG_OK) { seterr(err, errlen, "deflate: a unit outside its record"); return VG_ERR; }
        for (int f = 0; f < 4 && i < n; f++) { while (i < n && (b[i] & 128)) i++; i++; }
        if (i > n) { seterr(err, errlen, "deflate: a miniz unit that does not read"); return VG_ERR; }
        return mz_body(record, rec_at + 1, rec_at + 1 + i, &flags, &produced, &used, err, errlen);
    }
    if (k == VGU_CFZ) {
        vgzcf_params p;
        int carried;
        uint64_t produced, used;
        unsigned char b[9 * 10];
        size_t n = rec_end - (rec_at + 1) < sizeof b ? (size_t)(rec_end - (rec_at + 1)) : sizeof b, i = 0;
        if (urd(record, rec_at + 1, b, n) != VG_OK) { seterr(err, errlen, "deflate: a unit outside its record"); return VG_ERR; }
        for (int f = 0; f < 9 && i < n; f++) { while (i < n && (b[i] & 128)) i++; i++; }
        if (i > n) { seterr(err, errlen, "deflate: a Cloudflare zlib unit that does not read"); return VG_ERR; }
        return cf_body(record, rec_at + 1, rec_at + 1 + i, &p, &carried, &produced, &used, err, errlen);
    }
    if (k == VGU_SEGZ) {
        dsegz_params p;
        uint64_t produced, used, ns, end;
        return sz_body(record, rec_at + 1, rec_end, &p, &produced, &used, NULL, &ns, &end, err, errlen);
    }
    if (k == VGU_PK25) {
        /* (arc-zipgame, ZIP 14) the body is read up to its own last field: 4 varints */
        unsigned char b[4 * 10];
        size_t n = rec_end - (rec_at + 1) < sizeof b ? (size_t)(rec_end - (rec_at + 1)) : sizeof b, i = 0;
        if (urd(record, rec_at + 1, b, n) != VG_OK) { seterr(err, errlen, "deflate: a unit outside its record"); return VG_ERR; }
        for (int f = 0; f < 4 && i < n; f++) { while (i < n && (b[i] & 128)) i++; i++; }
        if (i > n) { seterr(err, errlen, "deflate: a unit of kind %u that does not read", k); return VG_ERR; }
        uint64_t produced, used;
        vgpk25_params p;
        return pk_body(record, rec_at + 1, rec_at + 1 + i, &p, &produced, &used, err, errlen);
    }
    if (k == VGU_ZFAR || k == VGU_IZFW) {
        /* (arc-zipgame) the body is read up to its own last field: 9 varints (kind 12) or 14 (kind 13) */
        const int nf = k == VGU_ZFAR ? 9 : 14;
        unsigned char b[14 * 10];
        size_t n = rec_end - (rec_at + 1) < sizeof b ? (size_t)(rec_end - (rec_at + 1)) : sizeof b, i = 0;
        if (urd(record, rec_at + 1, b, n) != VG_OK) { seterr(err, errlen, "deflate: a unit outside its record"); return VG_ERR; }
        for (int f = 0; f < nf && i < n; f++) { while (i < n && (b[i] & 128)) i++; i++; }
        if (i > n) { seterr(err, errlen, "deflate: a unit of kind %u that does not read", k); return VG_ERR; }
        uint64_t produced, used;
        if (k == VGU_ZFAR) { vgzfar_params p; return fz_body(record, rec_at + 1, rec_at + 1 + i, &p, &produced, &used, err, errlen); }
        dizip_params p;
        return izfw_body(record, rec_at + 1, rec_at + 1 + i, &p, &produced, &used, err, errlen);
    }
    if (k == VGU_IZIP || k == VGU_MSZIP) {
        dizip_params p;
        uint64_t produced, used;
        unsigned warm;
        int carried;
        unsigned char b[16 * 10];
        size_t n = rec_end - (rec_at + 1) < sizeof b ? (size_t)(rec_end - (rec_at + 1)) : sizeof b, i = 0;
        if (urd(record, rec_at + 1, b, n) != VG_OK) { seterr(err, errlen, "deflate: a unit outside its record"); return VG_ERR; }
        /* (MSZIP body version 2: two fields more; arc-oldzip, Info-ZIP body version 2: five more; arc-winrarzip, 3: seven) */
        const int nf = k == VGU_MSZIP ? (n && b[0] == 2 ? 5 : 3) : (n && b[0] == 3 ? 16 : n && b[0] == 2 ? 14 : 9);
        for (int f = 0; f < nf && i < n; f++) { while (i < n && (b[i] & 128)) i++; i++; }
        if (i > n) { seterr(err, errlen, "deflate: an Info-ZIP unit that does not read"); return VG_ERR; }
        return iz_body(record, rec_at + 1, rec_at + 1 + i, k == VGU_MSZIP, &p, &produced, &used, &warm, &carried, err, errlen);
    }
    if (k != VGU_FAMILY) { seterr(err, errlen, "deflate: a unit of kind %u, which this build does not know", k); return VG_ERR; }
    vgz_setting s;
    uint32_t kat;
    uint64_t produced, used, crc_at, body_end;
    if (vgz_get_body(record, rec_at + 1, rec_end, &s, &kat, &produced, &used, &crc_at, &body_end, err, errlen) != VG_OK) return VG_ERR;
    return vgz_cursor_check(c->fam, &s, kat, err, errlen);
}

int vgu_iz_carried(const vg_reader *record, uint64_t rec_at, uint64_t rec_end)
{
    unsigned char k;
    if (rec_at >= rec_end || rec_end > record->size || urd(record, rec_at, &k, 1) != VG_OK) return -1;
    if (k == VGU_CFZ) {
        /* (arc-zipmakers2) a Cloudflare zlib unit's carried window is the same image (zcf.h): 1 or 0 */
        vgzcf_params cp;
        int cc;
        uint64_t cpr, cu;
        unsigned char cb[9 * 10];
        size_t cn = rec_end - (rec_at + 1) < sizeof cb ? (size_t)(rec_end - (rec_at + 1)) : sizeof cb, ci = 0;
        if (urd(record, rec_at + 1, cb, cn) != VG_OK) return -1;
        for (int f = 0; f < 9 && ci < cn; f++) { while (ci < cn && (cb[ci] & 128)) ci++; ci++; }
        if (ci > cn || cf_body(record, rec_at + 1, rec_at + 1 + ci, &cp, &cc, &cpr, &cu, NULL, 0) != VG_OK) return -1;
        return cc;
    }
    if (k != VGU_IZIP) return 0;
    dizip_params p;
    uint64_t produced, used;
    unsigned warm;
    int carried = 0;
    unsigned char b[16 * 10];
    size_t n = rec_end - (rec_at + 1) < sizeof b ? (size_t)(rec_end - (rec_at + 1)) : sizeof b, i = 0;
    if (urd(record, rec_at + 1, b, n) != VG_OK) return -1;
    const int nf = n && b[0] == 3 ? 16 : n && b[0] == 2 ? 14 : 9;
    for (int f = 0; f < nf && i < n; f++) { while (i < n && (b[i] & 128)) i++; i++; }
    if (i > n) return -1;
    if (iz_body(record, rec_at + 1, rec_at + 1 + i, 0, &p, &produced, &used, &warm, &carried, NULL, 0) != VG_OK) return -1;
    return carried;
}

int vgu_cursor_open(vgu_cursor *c, const vg_reader *content, const vg_reader *record, const vgu_unit *u,
                    char *err, size_t errlen)
{
    unsigned char k;
    c->kind = 0;
    c->tok_seeked = 0;
    if (u->rec_at >= u->rec_end || u->rec_end > record->size || u->used > u->n || u->rec_end - u->rec_at < 1 + (u->n - u->used) ||
        u->content_at > content->size || u->content_n > content->size - u->content_at || u->hist_n > u->content_at ||
        urd(record, u->rec_at, &k, 1) != VG_OK) {
        seterr(err, errlen, "deflate: a unit that does not fit its record or content"); return VG_ERR;
    }
    c->content = content;
    c->record = record;
    c->u = *u;
    c->body_end = u->rec_end - (u->n - u->used);
    if (k == VGU_TOKENS) {
        if (u->cp && u->ncp) {
            if (u->cp[0].obit || u->cp[0].cpos || u->cp[0].mode != VGD_AT_BLOCK) {
                seterr(err, errlen, "deflate: a token unit whose first checkpoint is not its start"); return VG_ERR;
            }
            c->cp = u->cp;
            c->ncp = u->ncp;
        } else {
            memset(&c->start, 0, sizeof c->start);
            c->start.rbit = (u->rec_at + 1) * 8;
            c->cp = &c->start;
            c->ncp = 1;
        }
    } else if (k == VGU_FAMILY) {
        vgz_setting s;
        uint32_t kat;
        uint64_t produced, used, crc_at, body_end;
        if (vgz_get_body(record, u->rec_at + 1, c->body_end, &s, &kat, &produced, &used, &crc_at, &body_end, err, errlen) != VG_OK)
            return VG_ERR;
        if (body_end != c->body_end || produced != u->content_n || used != u->used) {
            seterr(err, errlen, "deflate: a family unit whose sizes are not its container's"); return VG_ERR;
        }
        if (vgz_cursor_open(c->fam, content, u->content_at, u->content_n, u->hist_n, &s, kat, used, record, crc_at, err, errlen) != VG_OK)
            return VG_ERR;
    } else if (k == VGU_MODEL) {
        if (!c->mod && !(c->mod = vgm_cursor_new())) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (vgm_cursor_open(c->mod, content, u->content_at, u->content_n, u->hist_n, record, u->rec_at + 1, c->body_end, u->used,
                            err, errlen) != VG_OK)
            return VG_ERR;
    } else if (k == VGU_7Z) {
        if (u->hist_n) { seterr(err, errlen, "deflate: a 7-Zip unit with history"); return VG_ERR; }
        if (!c->z7 && !(c->z7 = d7z_cursor_new())) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (d7z_cursor_open(c->z7, content, u->content_at, u->content_n, record, u->rec_at + 1, c->body_end, u->used, err, errlen) != VG_OK)
            return VG_ERR;
    } else if (k == VGU_7ZX) {
        d7zx_params p;
        uint64_t produced, used;
        if (u->hist_n) { seterr(err, errlen, "deflate: a 7-Zip unit with history"); return VG_ERR; }
        if (x7_body(record, u->rec_at + 1, c->body_end, &p, &produced, &used, err, errlen) != VG_OK) return VG_ERR;
        if (produced != u->content_n || used != u->used) { seterr(err, errlen, "deflate: a 7-Zip unit whose sizes are not its container's"); return VG_ERR; }
        if (!c->x7 && !(c->x7 = calloc(1, sizeof *c->x7))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (c->x7->content != content || c->x7->content_at != u->content_at || c->x7->content_n != u->content_n || c->x7->used != used ||
            memcmp(&c->x7->p, &p, sizeof p) != 0 || c->x7->bad) {
            x7cur_reset(c->x7);
            c->x7->content = content; c->x7->content_at = u->content_at; c->x7->content_n = u->content_n; c->x7->used = used;
            c->x7->p = p;
            c->x7->spacing = X7_SPACING;
            c->x7->snap_next = X7_SPACING;
            c->x7->bad = 0;
        }
    } else if (k == VGU_GOFL) {
        int level;
        uint64_t produced, used;
        if (u->hist_n) { seterr(err, errlen, "deflate: a Go flate unit with history"); return VG_ERR; }
        if (go_body(record, u->rec_at + 1, c->body_end, &level, &produced, &used, err, errlen) != VG_OK) return VG_ERR;
        if (produced != u->content_n || used != u->used) { seterr(err, errlen, "deflate: a Go flate unit whose sizes are not its container's"); return VG_ERR; }
        if (!c->go && !(c->go = calloc(1, sizeof *c->go))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (c->go->content != content || c->go->content_at != u->content_at || c->go->content_n != u->content_n || c->go->used != used ||
            c->go->level != level || c->go->bad) {
            gocur_reset(c->go);
            c->go->content = content; c->go->content_at = u->content_at; c->go->content_n = u->content_n; c->go->used = used;
            c->go->level = level;
            c->go->spacing = GO_SPACING;
            c->go->snap_next = GO_SPACING;
            c->go->bad = 0;
        }
    } else if (k == VGU_MINIZ) {
        uint32_t flags;
        uint64_t produced, used;
        if (u->hist_n) { seterr(err, errlen, "deflate: a miniz unit with history"); return VG_ERR; }
        if (mz_body(record, u->rec_at + 1, c->body_end, &flags, &produced, &used, err, errlen) != VG_OK) return VG_ERR;
        if (produced != u->content_n || used != u->used) { seterr(err, errlen, "deflate: a miniz unit whose sizes are not its container's"); return VG_ERR; }
        if (!c->mz && !(c->mz = calloc(1, sizeof *c->mz))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (c->mz->content != content || c->mz->content_at != u->content_at || c->mz->content_n != u->content_n || c->mz->used != used ||
            c->mz->flags != flags || c->mz->bad) {
            mzcur_reset(c->mz);
            c->mz->content = content; c->mz->content_at = u->content_at; c->mz->content_n = u->content_n; c->mz->used = used;
            c->mz->flags = flags;
            c->mz->spacing = GO_SPACING;
            c->mz->snap_next = GO_SPACING;
            c->mz->bad = 0;
        }
    } else if (k == VGU_CFZ) {
        vgzcf_params p;
        int carried;
        uint64_t produced, used;
        if (u->hist_n) { seterr(err, errlen, "deflate: a Cloudflare zlib unit with history"); return VG_ERR; }
        if (cf_body(record, u->rec_at + 1, c->body_end, &p, &carried, &produced, &used, err, errlen) != VG_OK) return VG_ERR;
        if (produced != u->content_n || used != u->used) { seterr(err, errlen, "deflate: a Cloudflare zlib unit whose sizes are not its container's"); return VG_ERR; }
        /* a carried unit needs the window its container's streams before it left; no other takes one */
        if ((carried != 0) != (u->izwindow != NULL)) {
            seterr(err, errlen, carried ? "deflate: a Cloudflare zlib unit whose window is carried from the streams before it, given none"
                                        : "deflate: a Cloudflare zlib unit whose window starts as zeros, given another");
            return VG_ERR;
        }
        if (!c->cf && !(c->cf = calloc(1, sizeof *c->cf))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (c->cf->content != content || c->cf->content_at != u->content_at || c->cf->content_n != u->content_n || c->cf->used != used ||
            memcmp(&c->cf->p, &p, sizeof p) != 0 || c->cf->carried != carried || c->cf->bad ||
            (carried && memcmp(c->cf->win, u->izwindow, VGZCF_WINDOW) != 0)) {
            cfcur_reset(c->cf);
            c->cf->content = content; c->cf->content_at = u->content_at; c->cf->content_n = u->content_n; c->cf->used = used;
            c->cf->p = p;
            c->cf->carried = carried;
            if (carried) {
                if (!c->cf->win && !(c->cf->win = malloc(VGZCF_WINDOW))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
                memcpy(c->cf->win, u->izwindow, VGZCF_WINDOW);
            }
            c->cf->spacing = GO_SPACING;
            c->cf->snap_next = GO_SPACING;
            c->cf->bad = 0;
        }
    } else if (k == VGU_SEGZ) {
        dsegz_params p;
        uint64_t produced, used, ns, end, *sizes = NULL;
        if (u->hist_n) { seterr(err, errlen, "deflate: a segments unit with history"); return VG_ERR; }
        if (sz_body(record, u->rec_at + 1, u->rec_end, &p, &produced, &used, &sizes, &ns, &end, err, errlen) != VG_OK) return VG_ERR;
        if (end != c->body_end) { free(sizes); seterr(err, errlen, "deflate: a segments unit whose body is not its record's"); return VG_ERR; }
        if (produced != u->content_n || used != u->used) { free(sizes); seterr(err, errlen, "deflate: a segments unit whose sizes are not its container's"); return VG_ERR; }
        if (!c->sz && !(c->sz = calloc(1, sizeof *c->sz))) { free(sizes); seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        szcur_reset(c->sz);
        free(c->sz->in); free(c->sz->buf);
        c->sz->in = malloc(p.seg); c->sz->buf = malloc(dsegz_bound(p.seg)); c->sz->off = malloc((size_t)(ns + 1) * sizeof *c->sz->off);
        if (!c->sz->in || !c->sz->buf || !c->sz->off) { free(sizes); seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        c->sz->off[0] = 0;
        for (uint64_t i = 0; i < ns; i++) c->sz->off[i + 1] = c->sz->off[i] + sizes[i];
        free(sizes);
        c->sz->content = content; c->sz->content_at = u->content_at; c->sz->content_n = u->content_n; c->sz->used = used;
        c->sz->p = p; c->sz->nseg = ns; c->sz->have = -1; c->sz->bad = 0;
    } else if (k == VGU_ZFAR) {
        vgzfar_params p;
        uint64_t produced, used;
        if (u->hist_n) { seterr(err, errlen, "deflate: a Far Cry packer unit with history"); return VG_ERR; }
        if (u->izwindow) { seterr(err, errlen, "deflate: a Far Cry packer unit given a carried window"); return VG_ERR; }
        if (fz_body(record, u->rec_at + 1, c->body_end, &p, &produced, &used, err, errlen) != VG_OK) return VG_ERR;
        if (produced != u->content_n || used != u->used) { seterr(err, errlen, "deflate: a Far Cry packer unit whose sizes are not its container's"); return VG_ERR; }
        if (!c->fz && !(c->fz = calloc(1, sizeof *c->fz))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (c->fz->content != content || c->fz->content_at != u->content_at || c->fz->content_n != u->content_n || c->fz->used != used ||
            memcmp(&c->fz->p, &p, sizeof p) != 0 || c->fz->bad) {
            fzcur_reset(c->fz);
            c->fz->content = content; c->fz->content_at = u->content_at; c->fz->content_n = u->content_n; c->fz->used = used;
            c->fz->p = p;
            c->fz->spacing = GO_SPACING;
            c->fz->snap_next = GO_SPACING;
            c->fz->bad = 0;
        }
    } else if (k == VGU_PK25) {
        vgpk25_params p;
        uint64_t produced, used;
        if (u->hist_n) { seterr(err, errlen, "deflate: a PKZIP 2.50 unit with history"); return VG_ERR; }
        if (u->izwindow) { seterr(err, errlen, "deflate: a PKZIP 2.50 unit given a carried window"); return VG_ERR; }
        if (pk_body(record, u->rec_at + 1, c->body_end, &p, &produced, &used, err, errlen) != VG_OK) return VG_ERR;
        if (produced != u->content_n || used != u->used) { seterr(err, errlen, "deflate: a PKZIP 2.50 unit whose sizes are not its container's"); return VG_ERR; }
        if (!c->pk && !(c->pk = calloc(1, sizeof *c->pk))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (c->pk->content != content || c->pk->content_at != u->content_at || c->pk->content_n != u->content_n || c->pk->used != used ||
            memcmp(&c->pk->p, &p, sizeof p) != 0 || c->pk->bad) {
            pkcur_reset(c->pk);
            c->pk->content = content; c->pk->content_at = u->content_at; c->pk->content_n = u->content_n; c->pk->used = used;
            c->pk->p = p;
            c->pk->bad = 0;
        }
    } else if (k == VGU_IZFW) {
        /* (arc-zipgame) Info-ZIP's deflate with a distance limit of its own, the window starting as zeros: the Info-ZIP cursor */
        dizip_params p;
        uint64_t produced, used;
        if (u->hist_n) { seterr(err, errlen, "deflate: a full-window Info-ZIP unit with history"); return VG_ERR; }
        if (u->izwindow) { seterr(err, errlen, "deflate: a full-window Info-ZIP unit given a carried window"); return VG_ERR; }
        if (izfw_body(record, u->rec_at + 1, c->body_end, &p, &produced, &used, err, errlen) != VG_OK) return VG_ERR;
        if (produced != u->content_n || used != u->used) { seterr(err, errlen, "deflate: a full-window Info-ZIP unit whose sizes are not its container's"); return VG_ERR; }
        if (!c->dz && !(c->dz = calloc(1, sizeof *c->dz))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (c->dz->content != content || c->dz->content_at != u->content_at || c->dz->content_n != u->content_n || c->dz->used != used ||
            c->dz->hist_n != 0 || memcmp(&c->dz->p, &p, sizeof p) != 0 || c->dz->bad || c->dz->carried != 0) {
            dzcur_reset(c->dz);
            c->dz->content = content; c->dz->content_at = u->content_at; c->dz->content_n = u->content_n; c->dz->used = used;
            c->dz->hist_n = 0; c->dz->p = p;
            c->dz->carried = 0;
            c->dz->spacing = GO_SPACING;
            c->dz->snap_next = GO_SPACING;
            c->dz->bad = 0;
        }
    } else if (k == VGU_IZIP || k == VGU_MSZIP) {
        dizip_params p;
        uint64_t produced, used;
        unsigned warm = 0;
        int carried = 0;
        uint64_t hn = k == VGU_MSZIP ? u->hist_n : 0;
        if (k == VGU_IZIP && u->hist_n) { seterr(err, errlen, "deflate: an Info-ZIP unit with history"); return VG_ERR; }
        if (iz_body(record, u->rec_at + 1, c->body_end, k == VGU_MSZIP, &p, &produced, &used, &warm, &carried, err, errlen) != VG_OK) return VG_ERR;
        /* (arc-oldzip) a carried unit needs the window its container's streams before it left; no other takes one */
        if ((carried != 0) != (u->izwindow != NULL)) {
            seterr(err, errlen, carried ? "deflate: an Info-ZIP unit whose window is carried from the streams before it, given none"
                                        : "deflate: an Info-ZIP unit whose window starts as zeros, given another");
            return VG_ERR;
        }
        if (k == VGU_MSZIP && warm) {
            /* (body version 2) the history: whole blocks of the folder (at most VGU_MS_WARM_MAX), the last `warm` used */
            if (hn % 32768 || hn > (uint64_t)VGU_MS_WARM_MAX * 32768u) { seterr(err, errlen, "deflate: an MSZIP unit whose history is not whole blocks of its folder"); return VG_ERR; }
            if (hn > (uint64_t)warm * 32768u) hn = (uint64_t)warm * 32768u;
        } else if (k == VGU_MSZIP && hn != 0 && hn != 32768) { seterr(err, errlen, "deflate: an MSZIP unit whose history is not the 32768 bytes of the block before"); return VG_ERR; }
        if (produced != u->content_n || used != u->used) { seterr(err, errlen, "deflate: an Info-ZIP unit whose sizes are not its container's"); return VG_ERR; }
        if (!c->dz && !(c->dz = calloc(1, sizeof *c->dz))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
        if (c->dz->content != content || c->dz->content_at != u->content_at || c->dz->content_n != u->content_n || c->dz->used != used ||
            c->dz->hist_n != hn || memcmp(&c->dz->p, &p, sizeof p) != 0 || c->dz->bad || c->dz->carried != carried ||
            (carried && memcmp(c->dz->win, u->izwindow, DIZIP_WINDOW) != 0)) {
            dzcur_reset(c->dz);
            c->dz->content = content; c->dz->content_at = u->content_at; c->dz->content_n = u->content_n; c->dz->used = used;
            c->dz->hist_n = hn; c->dz->p = p;
            c->dz->carried = carried;
            if (carried) {
                if (!c->dz->win && !(c->dz->win = malloc(DIZIP_WINDOW))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
                memcpy(c->dz->win, u->izwindow, DIZIP_WINDOW);
            }
            c->dz->spacing = GO_SPACING;
            c->dz->snap_next = GO_SPACING;
            c->dz->bad = 0;
        }
    } else {
        seterr(err, errlen, "deflate: a unit of kind %u, which this build does not know", k); return VG_ERR;
    }
    c->kind = k;
    return VG_OK;
}

int vgu_cursor_read(vgu_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen)
{
    unsigned char *o = buf;
    if (!c->kind || off > c->u.n || n > c->u.n - off) { seterr(err, errlen, "deflate: read past a unit's range"); return VG_ERR; }
    while (n) {
        size_t k;
        if (off >= c->u.used) {
            /* the tail, as it is in the record */
            k = n;
            if (urd(c->record, c->body_end + (off - c->u.used), o, k) != VG_OK) { seterr(err, errlen, "deflate: the record does not read"); return VG_ERR; }
        } else {
            k = c->u.used - off < n ? (size_t)(c->u.used - off) : n;
            if (c->kind == VGU_FAMILY) {
                if (vgz_cursor_read(c->fam, off, o, k, err, errlen) != VG_OK) return VG_ERR;
            } else if (c->kind == VGU_MODEL) {
                if (vgm_cursor_read(c->mod, off, o, k, err, errlen) != VG_OK) return VG_ERR;
            } else if (c->kind == VGU_7Z) {
                if (d7z_cursor_read(c->z7, off, o, k, err, errlen) != VG_OK) return VG_ERR;
            } else if (c->kind == VGU_7ZX) {
                if (x7cur_read(c->x7, off, o, k, err, errlen) != VG_OK) { c->x7->bad = 1; return VG_ERR; }
            } else if (c->kind == VGU_GOFL) {
                if (gocur_read(c->go, off, o, k, err, errlen) != VG_OK) { c->go->bad = 1; return VG_ERR; }
            } else if (c->kind == VGU_MINIZ) {
                if (mzcur_read(c->mz, off, o, k, err, errlen) != VG_OK) { c->mz->bad = 1; return VG_ERR; }
            } else if (c->kind == VGU_CFZ) {
                if (cfcur_read(c->cf, off, o, k, err, errlen) != VG_OK) { c->cf->bad = 1; return VG_ERR; }
            } else if (c->kind == VGU_SEGZ) {
                if (szcur_read(c->sz, off, o, k, err, errlen) != VG_OK) { c->sz->bad = 1; return VG_ERR; }
            } else if (c->kind == VGU_ZFAR) {
                if (fzcur_read(c->fz, off, o, k, err, errlen) != VG_OK) { c->fz->bad = 1; return VG_ERR; }
            } else if (c->kind == VGU_PK25) {
                if (pkcur_read(c->pk, off, o, k, err, errlen) != VG_OK) { c->pk->bad = 1; return VG_ERR; }
            } else if (c->kind == VGU_IZIP || c->kind == VGU_MSZIP || c->kind == VGU_IZFW) {
                if (dzcur_read(c->dz, off, o, k, err, errlen) != VG_OK) { c->dz->bad = 1; return VG_ERR; }
            } else {
                /* the last checkpoint whose first byte is at or before off */
                size_t lo = 0, hi = c->ncp;
                while (hi - lo > 1) {
                    size_t m = (lo + hi) / 2;
                    if (c->cp[m].obit / 8 <= off) lo = m; else hi = m;
                }
                uint64_t from = vgd_cursor_from(c->tok);
                if (!c->tok_seeked || from > off || from < c->cp[lo].obit / 8) {
                    c->tok_seeked = 0;
                    if (vgd_cursor_seek(c->tok, c->content, c->u.content_at, c->u.content_n, c->record, c->body_end, c->u.used,
                                        &c->cp[lo], err, errlen) != VG_OK)
                        return VG_ERR;
                    c->tok_seeked = 1;
                }
                if (vgd_cursor_read(c->tok, off, o, k, err, errlen) != VG_OK) { c->tok_seeked = 0; return VG_ERR; }
            }
        }
        o += k;
        off += k;
        n -= k;
    }
    return VG_OK;
}
