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

struct vgu_cursor {
    vgd_cursor *tok;
    vgz_cursor *fam;
    vgm_cursor *mod;                /* made at the first model unit */
    d7z_cursor *z7;                 /* made at the first 7-Zip unit */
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
    if (k != VGU_FAMILY) { seterr(err, errlen, "deflate: a unit of kind %u, which this build does not know", k); return VG_ERR; }
    vgz_setting s;
    uint32_t kat;
    uint64_t produced, used, crc_at, body_end;
    if (vgz_get_body(record, rec_at + 1, rec_end, &s, &kat, &produced, &used, &crc_at, &body_end, err, errlen) != VG_OK) return VG_ERR;
    return vgz_cursor_check(c->fam, &s, kat, err, errlen);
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
