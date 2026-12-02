/* bzip2.c - the BZIP2 format plugin, versions 1 and 2 (vgplugin.h): bzip2 files, one stream or several back to back
 * (pbzip2's), their content the decoded bytes of all of them as one file ("data"). It reads no side inputs.
 *
 * THE FORMAT. A stream is "BZh" and its block size (a digit, 1 to 9: hundreds of kB), then BLOCKS, each a bit string that
 * begins with the 48-bit magic 0x314159265359 and the block's CRC, then 0x177245385090 and the stream's combined CRC, then
 * zero bits to a byte. Blocks are not byte-aligned, but each one's bits depend on its own decoded bytes alone: so a
 * stream bzip2 made is described by its block size and where its blocks end in its content.
 *
 * Where bzip2's compressor ends a block (bzlib.c, handle_compress and ADD_CHAR_TO_BLOCK): it turns the input into RUNS (a
 * byte repeated 1 to 255 times, written to the block as 1 to 3 bytes, or 4 and a count); a run goes into the block when
 * the next run begins. Before each input byte, when the block holds nblockMAX = 100000 * size - 19 bytes or more, the
 * block is compressed, and the run still open goes into the next block. So the block ends before the open run's first
 * byte; the last block ends with the input. This plugin finds those places in the decoded bytes the same way.
 *
 * DECODE, per stream: bzip2 1.0.8's decompressor (third_party/bzip2108, vendored, symbols renamed) inflates it; each
 * block's bytes are compressed again ALONE (a stream of their own, at the stream's block size: its block's bits are the
 * same) and its bits compared with the stream's where they must be; then the end marker, the combined CRC and the zero
 * padding. A stream whose every bit is made so is MADE: its record is its block size and per block its decoded bytes,
 * its bits and its CRC.
 *
 * VERSION 1 keeps any other stream (another compressor's: 7-Zip's, lbzip2's, a randomised block of bzip2 0.9's, padding
 * that is not zeros) RAW: its bytes in the record (it still decodes: its content is its decoded bytes). VERSION 2 tries
 * the bzip2 MODEL first (bzmodel.h): the stream is parsed block by block (its content checked against bzip2 1.0.8's as it
 * goes), and each block kept as the model's BODY when the model makes it again bit for bit from its content and that
 * body and the body is smaller than the block, else as its BITS; with the end marker, the combined CRC and zero padding a
 * stream so kept is MODELLED. A stream the parser does not read whole, or whose end is not so, stays raw.
 *
 * After the last stream, bytes that do not begin a stream that decodes are the TAIL (kept as zeros, or their bytes).
 *
 * RECORD: per stream in order its raw bytes (raw) or its blocks' bodies and bits (modelled: a block's bits from bit 0 of
 * its first byte, zeros after its last); the tail's bytes (unless all zeros); then the INDEX, all varints: the number of
 * streams, per stream its kind (0 raw, 1 made, 2 modelled: version 2 only), its block size, its bytes, its decoded bytes
 * and (made) its number of blocks, then per block its decoded bytes, its bits and its CRC; (modelled) the model's
 * version (VGBM_VERSION), its number of blocks, then per block its kind (0 body, 1 bits), its decoded bytes, its bits, its
 * CRC and (body) the body's length; then the tail's length and mode (0 zeros, 1 its bytes); then a 40-byte trailer:
 * "VGBZIP21" ("VGBZIP22": version 2), the file's size, the content's size, where the index begins and how long it is.
 *
 * LIST and DECODE both first walk the file: every stream inflated once to find its end and its decoded size (no header
 * gives them). The ENCODER makes a stream's bytes from the bits of the blocks a read reaches (each made again from the
 * content, compressed again or through the model, or read from the record, when reached; the latest one kept).
 *
 * Bounds: a block's decoded bytes at most 64 MiB (bzip2's runs give at most about 46 MB), a stream's decoded bytes at
 * most 2^46, at most 2^24 streams. Recognised: "BZh", a digit 1-9 and a block's or the end's magic, in 14 bytes or more.
 */
#include "bzip2108/bz108_names.h"
#include "bzip2108/bzlib.h"
#include "bzmodel.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRAILER 40
#define BUFN (1u << 20)
#define BLOCK_MAX (64u << 20)
#define MAX_STREAMS (1u << 24)
static const unsigned char MAGIC[8] = { 'V', 'G', 'B', 'Z', 'I', 'P', '2', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'B', 'Z', 'I', 'P', '2', '2' };
#define WIN (VGBM_BLOCK_BYTES_MAX + (1u << 20))   /* the stream bytes a model pass holds: a block's at most, and some */
enum { K_RAW = 0, K_MADE = 1, K_MODEL = 2 };      /* a stream's kind */
enum { B_ALONE = 0, B_BODY = 1, B_BITS = 2 };      /* a block's (in memory: the index writes 0 body, 1 bits) */
static const unsigned char BLOCK_MAGIC[6] = { 0x31, 0x41, 0x59, 0x26, 0x53, 0x59 };
static const unsigned char END_MAGIC[6] = { 0x17, 0x72, 0x45, 0x38, 0x50, 0x90 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- bits (most significant first, as bzip2 writes them) ------------------------------------------------------------ */

/* 8 bits of src from bit position p (src has a byte of slack after its last) */
static unsigned get8(const unsigned char *src, uint64_t p)
{
    size_t i = (size_t)(p >> 3);
    unsigned s = (unsigned)(p & 7);
    return s ? (unsigned)(((src[i] << 8 | src[i + 1]) >> (8 - s)) & 0xff) : src[i];
}

static uint64_t getbits(const unsigned char *src, uint64_t p, unsigned n)
{
    uint64_t v = 0;
    for (unsigned k = 0; k < n; ++k) v = v << 1 | ((src[(p + k) >> 3] >> (7 - ((p + k) & 7))) & 1);
    return v;
}

/* ORs n bits of src (from bit sp) into dst at bit dp (dst has a byte of slack, its bits there zero before) */
static void or_bits(unsigned char *dst, uint64_t dp, const unsigned char *src, uint64_t sp, uint64_t n)
{
    while (n >= 8) {
        unsigned v = get8(src, sp);
        size_t i = (size_t)(dp >> 3);
        unsigned s = (unsigned)(dp & 7);
        dst[i] |= (unsigned char)(v >> s);
        if (s) dst[i + 1] |= (unsigned char)(v << (8 - s));
        sp += 8;
        dp += 8;
        n -= 8;
    }
    for (; n; --n, ++sp, ++dp)
        if ((src[sp >> 3] >> (7 - (sp & 7))) & 1) dst[dp >> 3] |= (unsigned char)(0x80 >> (dp & 7));
}

/* ---- where bzip2's blocks end --------------------------------------------------------------------------------------- */

typedef struct blocker {
    uint64_t max;            /* nblockMAX */
    unsigned in_ch, in_len;  /* the open run (in_ch 256: none) */
    uint64_t nblock;
    uint64_t pos;            /* content bytes seen */
    uint64_t start;          /* where the current block begins */
    uint64_t run_at;         /* where the open run begins */
} blocker;

static void blocker_init(blocker *b, unsigned level)
{
    memset(b, 0, sizeof *b);
    b->max = 100000ull * level - 19;
    b->in_ch = 256;
}

/* the next byte; returns 1 when a block ended just before it (it is [b->start before, the returned *end)) */
static int blocker_byte(blocker *b, unsigned c, uint64_t *bstart, uint64_t *bend)
{
    int ended = 0;
    if (b->nblock >= b->max) {
        *bstart = b->start;
        *bend = b->run_at;
        b->start = b->run_at;
        b->nblock = 0;
        ended = 1;
    }
    if (c != b->in_ch && b->in_len == 1) {
        b->nblock += 1;
        b->in_ch = c;
        b->run_at = b->pos;
    } else if (c != b->in_ch || b->in_len == 255) {
        if (b->in_ch < 256) b->nblock += b->in_len < 4 ? b->in_len : 5;
        b->in_ch = c;
        b->in_len = 1;
        b->run_at = b->pos;
    } else b->in_len++;
    b->pos++;
    return ended;
}

/* ---- one block compressed alone ------------------------------------------------------------------------------------- */

typedef struct alone {
    unsigned char *out;      /* the stream bzip2 made of the block's bytes alone (a byte of slack after it) */
    size_t cap;
    uint64_t blen;           /* its block's bits: [32, 32 + blen) of out */
    uint32_t crc;
} alone;

/* the block d[0, n) at block size `level`; 0, or -1 (out of memory, or bzip2 did not make one block) */
static int alone_make(alone *a, const unsigned char *d, size_t n, unsigned level)
{
    size_t need = n + n / 100 + 1200;
    if (need > a->cap) {
        unsigned char *q = realloc(a->out, need + 8);
        if (!q) return -1;
        a->out = q;
        a->cap = need;
    }
    bz_stream z;
    memset(&z, 0, sizeof z);
    if (BZ2_bzCompressInit(&z, (int)level, 0, 30) != BZ_OK) return -1;
    z.next_in = (char *)(uintptr_t)d;
    z.avail_in = (unsigned)n;
    z.next_out = (char *)a->out;
    z.avail_out = (unsigned)a->cap;
    int r;
    do r = BZ2_bzCompress(&z, BZ_FINISH); while (r == BZ_FINISH_OK && z.avail_out);
    size_t m = a->cap - z.avail_out;
    BZ2_bzCompressEnd(&z);
    if (r != BZ_STREAM_END || m < 4 + 10 + 10) return -1;
    memset(a->out + m, 0, 8);
    if (getbits(a->out, 32, 48) != 0x314159265359ull) return -1;
    a->crc = (uint32_t)getbits(a->out, 80, 32);
    for (unsigned pad = 0; pad < 8; ++pad) {
        uint64_t total = 8ull * m - pad;
        if (total < 32 + 80 + 80) break;
        uint64_t blen = total - 32 - 80;
        if (getbits(a->out, 32 + blen, 48) == 0x177245385090ull && getbits(a->out, 32 + blen + 48, 32) == a->crc &&
            getbits(a->out, total, pad) == 0) {
            a->blen = blen;
            return 0;
        }
    }
    return -1;
}

/* ---- the streams ---------------------------------------------------------------------------------------------------- */

typedef struct bstream { uint64_t at, used, usize; unsigned level; } bstream;
typedef struct bwalk { bstream *s; uint64_t n, cap, tail_at, content_size; } bwalk;

static void bwalk_free(bwalk *w) { free(w->s); memset(w, 0, sizeof *w); }

static int stream_head(const vg_reader *c, uint64_t at, unsigned *level)
{
    unsigned char h[10];
    if (rd(c, at, h, 10) != VG_OK || h[0] != 'B' || h[1] != 'Z' || h[2] != 'h' || h[3] < '1' || h[3] > '9') return 0;
    if (memcmp(h + 4, BLOCK_MAGIC, 6) != 0 && memcmp(h + 4, END_MAGIC, 6) != 0) return 0;
    *level = h[3] - '0';
    return 1;
}

/* the stream at `at` inflated (its bytes to out when out is given): its length and decoded size. 0, or -1. */
typedef int (*sink_fn)(void *user, const unsigned char *p, size_t n);
static int inflate_stream(const vg_reader *c, uint64_t at, unsigned char *in, unsigned char *outb, sink_fn sink, void *user,
                          uint64_t *used, uint64_t *usize)
{
    bz_stream z;
    memset(&z, 0, sizeof z);
    if (BZ2_bzDecompressInit(&z, 0, 0) != BZ_OK) return -1;
    uint64_t pos = at, tin = 0, tout = 0;
    int rc = -1;
    for (;;) {
        if (z.avail_in == 0) {
            if (pos >= c->size) break;
            size_t k = c->size - pos < BUFN ? (size_t)(c->size - pos) : BUFN;
            if (rd(c, pos, in, k) != VG_OK) break;
            z.next_in = (char *)in;
            z.avail_in = (unsigned)k;
            pos += k;
        }
        unsigned before = z.avail_in;
        z.next_out = (char *)outb;
        z.avail_out = BUFN;
        int r = BZ2_bzDecompress(&z);
        tin += before - z.avail_in;
        size_t made = BUFN - z.avail_out;
        tout += made;
        if (made && sink && sink(user, outb, made) != 0) break;
        if (r == BZ_STREAM_END) { *used = tin; *usize = tout; rc = 0; break; }
        if (r != BZ_OK) break;
        if (tout > (1ull << 46)) break;
    }
    BZ2_bzDecompressEnd(&z);
    return rc;
}

static int walk(const vg_reader *c, bwalk *w, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    unsigned char *in = malloc(BUFN), *out = malloc(BUFN);
    if (!in || !out) { free(in); free(out); seterr(err, errlen, "bzip2: out of memory"); return VG_ERR; }
    uint64_t pos = 0, total = 0;
    int rc = VG_OK;
    while (pos < c->size) {
        unsigned level;
        uint64_t used = 0, usize = 0;
        if (!stream_head(c, pos, &level) || inflate_stream(c, pos, in, out, NULL, NULL, &used, &usize) != 0) {
            if (w->n == 0) { seterr(err, errlen, "bzip2: its first stream does not read"); rc = VG_ERR; }
            break;
        }
        if (w->n == MAX_STREAMS) { seterr(err, errlen, "bzip2: more than %u streams", MAX_STREAMS); rc = VG_ERR; break; }
        if (w->n == w->cap) {
            uint64_t cap = w->cap ? w->cap * 2 : 16;
            bstream *q = realloc(w->s, (size_t)cap * sizeof *q);
            if (!q) { seterr(err, errlen, "bzip2: out of memory"); rc = VG_ERR; break; }
            w->s = q;
            w->cap = cap;
        }
        bstream *s = &w->s[w->n++];
        s->at = pos;
        s->used = used;
        s->usize = usize;
        s->level = level;
        total += usize;
        pos += used;
    }
    free(in);
    free(out);
    if (rc != VG_OK) { bwalk_free(w); return VG_ERR; }
    w->tail_at = pos;
    w->content_size = total;
    return VG_OK;
}

static int bz_recognise(const vg_reader *c)
{
    unsigned level;
    return c->size >= 14 && stream_head(c, 0, &level);
}

static int bz_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!bz_recognise(c)) { seterr(err, errlen, "bzip2: not a bzip2 file"); return VG_ERR; }
    bwalk w;
    if (walk(c, &w, err, errlen) != VG_OK) return VG_ERR;
    vg_extent x = { 0, w.content_size };
    vg_member m = { "data", w.content_size, VG_FILE, VG_IN_CONTENT, NULL, w.content_size ? 1 : 0, &x };
    bwalk_free(&w);
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "bzip2: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

/* ---- the index ------------------------------------------------------------------------------------------------------ */

typedef struct bblock {
    uint64_t cn, blen, content_at, bit_at;   /* bit_at: in its stream */
    uint64_t rec_at, nbody;                   /* B_BODY and B_BITS: its bytes in the record */
    uint32_t crc;
    unsigned kind;                            /* B_ALONE, B_BODY, B_BITS */
} bblock;
typedef struct bx {
    uint64_t at, used, usize, content_at, raw_rec;
    unsigned level, kind;
    uint64_t b_first, nb;
    uint32_t combined;
    uint64_t end_bit;         /* where the end marker begins */
} bx;
typedef struct bindex {
    unsigned ver;
    uint64_t container_size, content_size, index_at, index_n, n, nb;
    bx *s;
    bblock *b;
    uint64_t tail_at, tail_n, tail_rec;
    unsigned tail_mode;
} bindex;

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    vb_put(b, t, n);
}

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        if (s == 63 && (b & 0x7e)) return -1;
        *v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

static int addto(uint64_t *v, uint64_t d, uint64_t lim) { if (*v > lim || d > lim - *v) return -1; *v += d; return 0; }

static void put_index(vbuf *b, unsigned ver, const bx *s, uint64_t n, const bblock *bl, uint64_t tail_n, unsigned tail_mode,
                      uint64_t container_size, uint64_t content_size, uint64_t index_at)
{
    size_t start = b->n;
    vb_v(b, n);
    for (uint64_t i = 0; i < n; ++i) {
        vb_v(b, s[i].kind); vb_v(b, s[i].level); vb_v(b, s[i].used); vb_v(b, s[i].usize);
        if (s[i].kind == K_MADE) {
            vb_v(b, s[i].nb);
            for (uint64_t k = 0; k < s[i].nb; ++k) { const bblock *q = &bl[s[i].b_first + k]; vb_v(b, q->cn); vb_v(b, q->blen); vb_v(b, q->crc); }
        } else if (s[i].kind == K_MODEL) {
            vb_v(b, VGBM_VERSION);
            vb_v(b, s[i].nb);
            for (uint64_t k = 0; k < s[i].nb; ++k) {
                const bblock *q = &bl[s[i].b_first + k];
                vb_v(b, q->kind == B_BITS); vb_v(b, q->cn); vb_v(b, q->blen); vb_v(b, q->crc);
                if (q->kind == B_BODY) vb_v(b, q->nbody);
            }
        }
    }
    vb_v(b, tail_n);
    vb_v(b, tail_mode);
    unsigned char t[TRAILER];
    memcpy(t, ver >= 2 ? MAGIC2 : MAGIC, 8);
    wr64(t + 8, container_size); wr64(t + 16, content_size); wr64(t + 24, index_at); wr64(t + 32, b->n - start);
    vb_put(b, t, TRAILER);
}

static int read_trailer(const vg_reader *record, unsigned ver, bindex *x, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    memset(x, 0, sizeof *x);
    x->ver = ver;
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, ver >= 2 ? MAGIC2 : MAGIC, 8) != 0) {
        seterr(err, errlen, "bzip2: the record is not a BZIP2 %u record", ver); return VG_ERR;
    }
    x->container_size = rd64(t + 8); x->content_size = rd64(t + 16); x->index_at = rd64(t + 24); x->index_n = rd64(t + 32);
    if (x->index_at > record->size - TRAILER || x->index_n != record->size - TRAILER - x->index_at) {
        seterr(err, errlen, "bzip2: the record's index does not fit it"); return VG_ERR;
    }
    return VG_OK;
}

static void free_index(bindex *x) { free(x->s); free(x->b); x->s = NULL; x->b = NULL; }

static int load_index(const vg_reader *record, unsigned ver, uint64_t content_size, bindex *x, char *err, size_t errlen)
{
    if (read_trailer(record, ver, x, err, errlen) != VG_OK) return VG_ERR;
    if (x->content_size != content_size) { seterr(err, errlen, "bzip2: the content is not the size its record says"); return VG_ERR; }
    unsigned char *p = malloc(x->index_n ? (size_t)x->index_n : 1);
    if (!p || rd(record, x->index_at, p, (size_t)x->index_n) != VG_OK) { free(p); seterr(err, errlen, "bzip2: the record's index does not read"); return VG_ERR; }
    size_t i = 0, n = (size_t)x->index_n;
    uint64_t ns;
    /* a stream takes at least 4 index bytes and 14 of the file, a block 3 index bytes */
    int bad = iv(p, n, &i, &ns) || ns > n / 4 || ns > x->container_size / 14 + 1 || ns > MAX_STREAMS;
    if (!bad) {
        x->s = calloc(ns ? (size_t)ns : 1, sizeof *x->s);
        x->b = calloc(n / 3 + 1, sizeof *x->b);
        if (!x->s || !x->b) { free(p); seterr(err, errlen, "bzip2: out of memory"); return VG_ERR; }
        x->n = ns;
    }
    uint64_t at = 0, cat = 0, rat = 0, nb = 0;
    for (uint64_t k = 0; !bad && k < ns; ++k) {
        bx *s = &x->s[k];
        uint64_t kind, level;
        if (iv(p, n, &i, &kind) || iv(p, n, &i, &level) || iv(p, n, &i, &s->used) || iv(p, n, &i, &s->usize) ||
            kind > (ver >= 2 ? K_MODEL : K_MADE) || level < 1 || level > 9 || s->used < 14) { bad = 1; break; }
        s->kind = (unsigned)kind;
        s->level = (unsigned)level;
        s->at = at;
        s->content_at = cat;
        if (addto(&at, s->used, x->container_size) || addto(&cat, s->usize, x->content_size)) { bad = 1; break; }
        if (kind == K_RAW) { s->raw_rec = rat; if (addto(&rat, s->used, x->index_at)) { bad = 1; break; } continue; }
        uint64_t cnt, mv = VGBM_VERSION;
        if ((kind == K_MODEL && (iv(p, n, &i, &mv) || mv != VGBM_VERSION)) || iv(p, n, &i, &cnt) || cnt > n / 3 + 1 - nb ||
            (cnt == 0) != (s->usize == 0)) { bad = 1; break; }
        s->b_first = nb;
        s->nb = cnt;
        uint64_t bit = 32, c_in = 0;
        uint32_t comb = 0;
        for (uint64_t j = 0; j < cnt; ++j) {
            bblock *q = &x->b[nb + j];
            uint64_t crc, bk = 0;
            if ((kind == K_MODEL && (iv(p, n, &i, &bk) || bk > 1)) || iv(p, n, &i, &q->cn) || iv(p, n, &i, &q->blen) ||
                iv(p, n, &i, &crc) || crc > 0xffffffffu || q->cn == 0 || q->cn > BLOCK_MAX || q->blen < 80) { bad = 1; break; }
            q->kind = kind == K_MADE ? B_ALONE : bk ? B_BITS : B_BODY;
            if (kind == K_MODEL) {
                if (q->blen > 8ull * VGBM_BLOCK_BYTES_MAX) { bad = 1; break; }
                if (q->kind == B_BODY) { if (iv(p, n, &i, &q->nbody) || q->nbody == 0 || q->nbody > VGBM_BLOCK_BYTES_MAX) { bad = 1; break; } }
                else q->nbody = (q->blen + 7) / 8;
                q->rec_at = rat;
                if (addto(&rat, q->nbody, x->index_at)) { bad = 1; break; }
            }
            q->crc = (uint32_t)crc;
            q->content_at = s->content_at + c_in;
            q->bit_at = bit;
            if (addto(&c_in, q->cn, s->usize) || addto(&bit, q->blen, s->used * 8)) { bad = 1; break; }
            comb = (comb << 1 | comb >> 31) ^ q->crc;
        }
        nb += cnt;
        s->combined = comb;
        s->end_bit = bit;
        if (!bad && (c_in != s->usize || bit + 80 > s->used * 8 || s->used * 8 - (bit + 80) >= 8)) bad = 1;
    }
    uint64_t tn = 0, tm = 0;
    if (!bad && (iv(p, n, &i, &tn) || iv(p, n, &i, &tm) || tm > 1)) bad = 1;
    free(p);
    if (!bad) {
        x->nb = nb;
        x->tail_at = at;
        x->tail_n = tn;
        x->tail_mode = (unsigned)tm;
        x->tail_rec = rat;
        if (ns == 0 || i != n || tn != x->container_size - at || cat != x->content_size || (tm == 1 && addto(&rat, tn, x->index_at)) ||
            rat != x->index_at) bad = 1;
    }
    if (bad) { seterr(err, errlen, "bzip2: the record's index is not consistent"); return VG_ERR; }
    return VG_OK;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

typedef struct benc {
    bindex x;
    const vg_reader *content, *record;
    alone a;
    vgbm *m;                  /* the model (made when a modelled block is first reached) */
    uint64_t cached;          /* the block whose bits are at cbits (UINT64_MAX: none) */
    const unsigned char *cbits;
    uint64_t coff;            /* its first bit in cbits */
    unsigned char *blk, *tmp, *rb;
    size_t blk_cap, rb_cap;
} benc;

static void benc_free(benc *e)
{
    if (!e) return;
    free_index(&e->x);
    free(e->a.out);
    vgbm_free(e->m);
    free(e->blk);
    free(e->tmp);
    free(e->rb);
    free(e);
}

static benc *benc_open(const vg_reader *content, const vg_reader *record, unsigned ver, char *err, size_t errlen)
{
    benc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "bzip2: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->cached = UINT64_MAX;
    if (load_index(record, ver, content->size, &e->x, err, errlen) != VG_OK) { benc_free(e); return NULL; }
    e->tmp = malloc(BUFN + 16);
    if (!e->tmp) { benc_free(e); seterr(err, errlen, "bzip2: out of memory"); return NULL; }
    return e;
}

/* n record bytes at `at` into e->rb, 8 zero bytes after them */
static int rec_bytes(benc *e, uint64_t at, uint64_t n, char *err, size_t errlen)
{
    if (n + 8 > e->rb_cap) {
        unsigned char *q = realloc(e->rb, (size_t)n + 8);
        if (!q) { seterr(err, errlen, "bzip2: out of memory"); return VG_ERR; }
        e->rb = q;
        e->rb_cap = (size_t)n + 8;
    }
    if (rd(e->record, at, e->rb, (size_t)n) != VG_OK) { seterr(err, errlen, "bzip2: the record does not read"); return VG_ERR; }
    memset(e->rb + n, 0, 8);
    return VG_OK;
}

static int block_bits(benc *e, const bx *s, uint64_t k, char *err, size_t errlen)
{
    if (e->cached == k) return VG_OK;
    const bblock *q = &e->x.b[k];
    e->cached = UINT64_MAX;
    if (q->kind == B_BITS) {
        if (rec_bytes(e, q->rec_at, q->nbody, err, errlen) != VG_OK) return VG_ERR;
        e->cbits = e->rb;
        e->coff = 0;
        e->cached = k;
        return VG_OK;
    }
    if (q->cn > e->blk_cap) {
        unsigned char *p = realloc(e->blk, (size_t)q->cn);
        if (!p) { seterr(err, errlen, "bzip2: out of memory"); return VG_ERR; }
        e->blk = p;
        e->blk_cap = (size_t)q->cn;
    }
    if (rd(e->content, q->content_at, e->blk, (size_t)q->cn) != VG_OK) { seterr(err, errlen, "bzip2: the content does not read"); return VG_ERR; }
    if (q->kind == B_ALONE) {
        if (alone_make(&e->a, e->blk, (size_t)q->cn, s->level) != 0) { seterr(err, errlen, "bzip2: a block is not made again (out of memory?)"); return VG_ERR; }
        if (e->a.blen != q->blen || e->a.crc != q->crc) { seterr(err, errlen, "bzip2: block %llu is not made again as its record says", (unsigned long long)k); return VG_ERR; }
        e->cbits = e->a.out;
        e->coff = 32;
    } else {
        if (!e->m && !(e->m = vgbm_new())) { seterr(err, errlen, "bzip2: out of memory"); return VG_ERR; }
        if (rec_bytes(e, q->rec_at, q->nbody, err, errlen) != VG_OK) return VG_ERR;
        const unsigned char *bits;
        uint64_t blen;
        uint32_t crc;
        if (vgbm_emit(e->m, e->blk, (size_t)q->cn, s->level, e->rb, (size_t)q->nbody, &bits, &blen, &crc, err, errlen) != 0) return VG_ERR;
        if (blen != q->blen || crc != q->crc) { seterr(err, errlen, "bzip2: block %llu is not made again as its record says", (unsigned long long)k); return VG_ERR; }
        e->cbits = bits;
        e->coff = 0;
    }
    e->cached = k;
    return VG_OK;
}

/* bytes [off, off + n) of a made or modelled stream into o (n <= BUFN) */
static int made_read(benc *e, const bx *s, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    unsigned char *d = e->tmp;
    memset(d, 0, n + 2);
    uint64_t lo = off * 8, hi = (off + n) * 8;
    /* the header */
    if (lo < 32) {
        unsigned char h[5] = { 'B', 'Z', 'h', (unsigned char)('0' + s->level), 0 };
        uint64_t k = (32 < hi ? 32 : hi) - lo;
        or_bits(d, 0, h, lo, k);
    }
    /* the blocks */
    if (s->nb && lo < s->end_bit && hi > 32) {
        uint64_t a = s->b_first, b = s->b_first + s->nb;
        while (b - a > 1) { uint64_t m = (a + b) / 2; if (e->x.b[m].bit_at <= lo) a = m; else b = m; }
        for (uint64_t k = a; k < s->b_first + s->nb && e->x.b[k].bit_at < hi; ++k) {
            const bblock *q = &e->x.b[k];
            uint64_t from = q->bit_at > lo ? q->bit_at : lo, to = q->bit_at + q->blen < hi ? q->bit_at + q->blen : hi;
            if (from >= to) continue;
            if (block_bits(e, s, k, err, errlen) != VG_OK) return VG_ERR;
            or_bits(d, from - lo, e->cbits, e->coff + (from - q->bit_at), to - from);
        }
    }
    /* the end: its magic, the combined CRC (zeros after it) */
    if (hi > s->end_bit && lo < s->end_bit + 80) {
        unsigned char t[11];
        memcpy(t, END_MAGIC, 6);
        t[6] = (unsigned char)(s->combined >> 24); t[7] = (unsigned char)(s->combined >> 16); t[8] = (unsigned char)(s->combined >> 8); t[9] = (unsigned char)s->combined;
        t[10] = 0;
        uint64_t from = s->end_bit > lo ? s->end_bit : lo, to = s->end_bit + 80 < hi ? s->end_bit + 80 : hi;
        or_bits(d, from - lo, t, from - s->end_bit, to - from);
    }
    memcpy(o, d, n);
    return VG_OK;
}

static int benc_read(benc *e, uint64_t at, unsigned char *o, size_t n, char *err, size_t errlen)
{
    bindex *x = &e->x;
    if (at > x->container_size || n > x->container_size - at) { seterr(err, errlen, "bzip2: a read past the file's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at >= x->tail_at) {
            k = n;
            if (x->tail_mode) { if (rd(e->record, x->tail_rec + (at - x->tail_at), o, k) != VG_OK) { seterr(err, errlen, "bzip2: the record does not read"); return VG_ERR; } }
            else memset(o, 0, k);
        } else {
            uint64_t a = 0, b = x->n;
            while (b - a > 1) { uint64_t m = (a + b) / 2; if (x->s[m].at <= at) a = m; else b = m; }
            const bx *s = &x->s[a];
            uint64_t off = at - s->at;
            k = s->used - off < n ? (size_t)(s->used - off) : n;
            if (k > BUFN) k = BUFN;
            if (s->kind == K_RAW) { if (rd(e->record, s->raw_rec + off, o, k) != VG_OK) { seterr(err, errlen, "bzip2: the record does not read"); return VG_ERR; } }
            else if (made_read(e, s, off, o, k, err, errlen) != VG_OK) return VG_ERR;
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* ---- decode --------------------------------------------------------------------------------------------------------- */

typedef struct memspan { const unsigned char *p; uint64_t at; size_t n; } memspan;
static int memspan_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const memspan *m = ctx;
    memset(buf, 0, n);
    if (at + n <= m->at || at >= m->at + m->n) return VG_OK;
    uint64_t lo = at > m->at ? at : m->at, hi = at + n < m->at + m->n ? at + n : m->at + m->n;
    memcpy((unsigned char *)buf + (lo - at), m->p + (lo - m->at), (size_t)(hi - lo));
    return VG_OK;
}

/* one stream's check as it is inflated: blocks found, compressed alone, compared with the stream's bits */
typedef struct checker {
    const vg_reader *c;
    vg_writer *content;
    int werr;
    uint64_t at, used;        /* the stream in the file */
    unsigned level;
    int ok;                   /* every block so far made again */
    blocker bk;
    unsigned char *blk;       /* the current block's bytes from bk.start */
    size_t bn, bcap;
    uint64_t bit;             /* where the next block's bits begin */
    alone a;
    unsigned char *orig;      /* the stream's bits for a comparison */
    size_t ocap;
    vbuf *blocks;             /* bblock entries */
    uint32_t comb;
} checker;

static int block_done(checker *k, size_t n)
{
    if (!k->ok) return 0;
    if (alone_make(&k->a, k->blk, n, k->level) != 0) { k->ok = 0; return 0; }
    /* the stream's bits [bit, bit + blen) against the block's */
    uint64_t first = k->bit >> 3, last = (k->bit + k->a.blen + 7) >> 3;
    if (last > k->used) { k->ok = 0; return 0; }
    size_t m = (size_t)(last - first);
    if (m + 8 > k->ocap) {
        unsigned char *q = realloc(k->orig, m + 8);
        if (!q) { k->ok = 0; return -1; }
        k->orig = q;
        k->ocap = m + 8;
    }
    if (rd(k->c, k->at + first, k->orig, m) != VG_OK) { k->ok = 0; return 0; }
    memset(k->orig + m, 0, 8);
    uint64_t s0 = k->bit & 7, nb = k->a.blen;
    for (uint64_t p = 0; p < nb && k->ok;) {
        if (nb - p >= 8) { if (get8(k->orig, s0 + p) != get8(k->a.out, 32 + p)) k->ok = 0; p += 8; }
        else { if (getbits(k->orig, s0 + p, (unsigned)(nb - p)) != getbits(k->a.out, 32 + p, (unsigned)(nb - p))) k->ok = 0; p = nb; }
    }
    if (!k->ok) return 0;
    bblock q;
    memset(&q, 0, sizeof q);
    q.cn = n; q.blen = k->a.blen; q.crc = k->a.crc; q.kind = B_ALONE;
    vb_put(k->blocks, &q, sizeof q);
    if (k->blocks->oom) { k->ok = 0; return -1; }
    k->comb = (k->comb << 1 | k->comb >> 31) ^ k->a.crc;
    k->bit += k->a.blen;
    return 0;
}

static int check_sink(void *user, const unsigned char *p, size_t n)
{
    checker *k = user;
    if (k->content->write(k->content->ctx, p, n) != VG_OK) { k->werr = 1; return -1; }
    if (!k->ok) return 0;
    for (size_t i = 0; i < n && k->ok; ++i) {
        uint64_t bs, be;
        if (blocker_byte(&k->bk, p[i], &bs, &be)) {
            size_t len = (size_t)(be - bs);
            if (block_done(k, len) != 0) return -1;
            memmove(k->blk, k->blk + len, k->bn - len);
            k->bn -= len;
        }
        if (k->bn == k->bcap) {
            size_t cap = k->bcap ? k->bcap * 2 : (1u << 20);
            if (cap > BLOCK_MAX + 1024) { k->ok = 0; break; }
            unsigned char *q = realloc(k->blk, cap);
            if (!q) { k->ok = 0; return -1; }
            k->blk = q;
            k->bcap = cap;
        }
        k->blk[k->bn++] = p[i];
    }
    return 0;
}

/* ---- the model pass (version 2) ------------------------------------------------------------------------------------ */

/* bzip2 1.0.8 inflating a stream again, its output compared with the bytes the model's parser gives */
typedef struct follower {
    bz_stream z;
    int live, end_seen;
    const vg_reader *c;
    uint64_t pos, end;
    unsigned char *in, *out;
    size_t oat, on;
} follower;

static int fol_open(follower *f, const vg_reader *c, uint64_t at, uint64_t used, unsigned char *in, unsigned char *out)
{
    memset(f, 0, sizeof *f);
    if (BZ2_bzDecompressInit(&f->z, 0, 0) != BZ_OK) return -1;
    f->live = 1;
    f->c = c;
    f->pos = at;
    f->end = at + used;
    f->in = in;
    f->out = out;
    return 0;
}

static void fol_close(follower *f) { if (f->live) BZ2_bzDecompressEnd(&f->z); f->live = 0; }

/* more output (0), or none (-1: the stream's end, or it does not inflate) */
static int fol_more(follower *f)
{
    while (!f->end_seen) {
        if (f->z.avail_in == 0 && f->pos < f->end) {
            size_t k = f->end - f->pos < BUFN ? (size_t)(f->end - f->pos) : BUFN;
            if (rd(f->c, f->pos, f->in, k) != VG_OK) return -1;
            f->z.next_in = (char *)f->in;
            f->z.avail_in = (unsigned)k;
            f->pos += k;
        }
        unsigned before = f->z.avail_in;
        f->z.next_out = (char *)f->out;
        f->z.avail_out = BUFN;
        int r = BZ2_bzDecompress(&f->z);
        f->oat = 0;
        f->on = BUFN - f->z.avail_out;
        if (r == BZ_STREAM_END) f->end_seen = 1;
        else if (r != BZ_OK) return -1;
        if (f->on) return 0;
        if (!f->end_seen && f->z.avail_in == before && f->pos >= f->end) return -1;
    }
    return -1;
}

static int fol_cmp(follower *f, const unsigned char *p, size_t n)
{
    while (n) {
        if (f->oat == f->on && fol_more(f) != 0) return -1;
        size_t k = f->on - f->oat < n ? f->on - f->oat : n;
        if (memcmp(f->out + f->oat, p, k) != 0) return -1;
        f->oat += k;
        p += k;
        n -= k;
    }
    return 0;
}

/* 1 when bzip2 1.0.8 gives nothing more and has reached the stream's end */
static int fol_done(follower *f)
{
    if (f->oat != f->on) return 0;
    if (!f->end_seen && fol_more(f) == 0) return 0;
    return f->end_seen && f->oat == f->on;
}

typedef struct mpass {
    vgbm *m;
    unsigned char *win;       /* the stream's bytes [wb, wb + wn), 8 zero bytes after them */
    uint64_t wb, wn;
    vbuf bodies;              /* the stream's bodies, back to back */
    uint64_t nbody_blocks, nbits_blocks;
} mpass;

/* the stream through the model: 1 modelled (its blocks appended to `blocks`, bodies in P->bodies), 0 not, -1 out of
 * memory or a read error */
static int model_stream(const vg_reader *c, const bstream *s, mpass *P, follower *f, vbuf *blocks, uint32_t *comb_out,
                        uint64_t *end_bit, char *err, size_t errlen)
{
    char why[256];
    if (!P->m && !(P->m = vgbm_new())) { seterr(err, errlen, "bzip2: out of memory"); return -1; }
    if (!P->win && !(P->win = malloc(WIN + 8))) { seterr(err, errlen, "bzip2: out of memory"); return -1; }
    P->wb = P->wn = 0;
    P->bodies.n = 0;
    uint64_t bit = 32, total = s->used * 8, nblk = 0, c_in = 0;
    uint32_t comb = 0;
    vgbm_params hint = { 1, 16, 4, 0 };
    for (;;) {
        /* the window holds the block, whatever its length */
        uint64_t byte = bit >> 3;
        if (byte < P->wb || byte + VGBM_BLOCK_BYTES_MAX > P->wb + P->wn) {
            if (P->wb + P->wn < s->used || byte < P->wb || P->wn == 0) {
                P->wb = byte;
                P->wn = s->used - byte < WIN ? s->used - byte : WIN;
                if (rd(c, s->at + P->wb, P->win, (size_t)P->wn) != VG_OK) { seterr(err, errlen, "bzip2: it does not read"); return -1; }
                memset(P->win + P->wn, 0, 8);
            }
        }
        uint64_t wbit = bit - P->wb * 8, wbits = P->wn * 8;
        if (wbit + 48 > wbits) return 0;
        uint64_t magic = getbits(P->win, wbit, 48);
        if (magic == 0x177245385090ull) break;
        if (magic != 0x314159265359ull) return 0;
        uint64_t blen;
        uint32_t crc;
        const unsigned char *content;
        size_t cn;
        if (vgbm_parse(P->m, P->win, wbits, wbit, s->level, &blen, &crc, &content, &cn, why, sizeof why) != 0) return 0;
        if (cn == 0 || cn > BLOCK_MAX || fol_cmp(f, content, cn) != 0) return 0;
        const unsigned char *body;
        size_t nbody;
        int search = nblk == 0 || (nblk & (nblk - 1)) == 0;
        int r = vgbm_model(P->m, &hint, search, &body, &nbody, why, sizeof why);
        if (r < 0) { seterr(err, errlen, "bzip2: out of memory"); return -1; }
        bblock q;
        memset(&q, 0, sizeof q);
        q.cn = cn; q.blen = blen; q.crc = crc; q.bit_at = bit;
        if (r == 1 && nbody < (blen + 7) / 8) {
            q.kind = B_BODY;
            q.nbody = nbody;
            vb_put(&P->bodies, body, nbody);
            P->nbody_blocks++;
        } else {
            q.kind = B_BITS;
            q.nbody = (blen + 7) / 8;
            P->nbits_blocks++;
        }
        vb_put(blocks, &q, sizeof q);
        if (blocks->oom || P->bodies.oom) { seterr(err, errlen, "bzip2: out of memory"); return -1; }
        comb = (comb << 1 | comb >> 31) ^ crc;
        bit += blen;
        c_in += cn;
        nblk++;
    }
    /* the end: magic, the combined CRC, zero padding to the stream's last byte */
    uint64_t wbit = bit - P->wb * 8;
    if (bit + 80 > total || total - (bit + 80) >= 8 || getbits(P->win, wbit + 48, 32) != comb ||
        getbits(P->win, wbit + 80, (unsigned)(total - (bit + 80))) != 0)
        return 0;
    if (c_in != s->usize || !fol_done(f)) return 0;
    *comb_out = comb;
    *end_bit = bit;
    return 1;
}

/* a block's bits [bit, bit + blen) of the stream at `at`, from bit 0 of their first byte, into the record */
static int copy_bits(const vg_reader *c, uint64_t at, uint64_t bit, uint64_t blen, vg_writer *record)
{
    uint64_t first = bit >> 3, last = (bit + blen + 7) >> 3, nout = (blen + 7) / 8;
    size_t m = (size_t)(last - first);
    unsigned char *src = malloc(m + 8), *o = malloc((size_t)nout + 1);
    int rc = VG_ERR;
    if (src && o && rd(c, at + first, src, m) == VG_OK) {
        memset(src + m, 0, 8);
        unsigned s0 = (unsigned)(bit & 7);
        for (uint64_t i = 0; i < nout; ++i) o[i] = (unsigned char)get8(src, s0 + 8 * i);
        if (blen & 7) o[nout - 1] &= (unsigned char)(0xff << (8 - (blen & 7)));
        rc = record->write(record->ctx, o, (size_t)nout);
    }
    free(src);
    free(o);
    return rc;
}

static int bz_decode_v(const vg_reader *c, unsigned ver, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (!bz_recognise(c)) { seterr(err, errlen, "bzip2: not a bzip2 file"); return VG_ERR; }
    bwalk w;
    if (walk(c, &w, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    unsigned char *in = malloc(BUFN), *out = malloc(BUFN), *buf = malloc(BUFN);
    bx *S = calloc(w.n ? (size_t)w.n : 1, sizeof *S);
    vbuf blocks = { 0 }, ix = { 0 };
    bindex back = { 0 };
    checker k;
    mpass P;
    follower f;
    memset(&k, 0, sizeof k);
    memset(&P, 0, sizeof P);
    memset(&f, 0, sizeof f);
    uint64_t rec_at = 0, cat = 0;
    if (!in || !out || !buf || !S) { seterr(err, errlen, "bzip2: out of memory"); goto done; }
    for (uint64_t i = 0; i < w.n; ++i) {
        const bstream *s = &w.s[i];
        bx *q = &S[i];
        q->at = s->at; q->used = s->used; q->usize = s->usize; q->level = s->level; q->content_at = cat;
        k.c = c; k.content = content; k.werr = 0; k.at = s->at; k.used = s->used; k.level = s->level; k.ok = 1;
        blocker_init(&k.bk, s->level);
        k.bn = 0; k.bit = 32; k.blocks = &blocks; k.comb = 0;
        size_t bfirst = blocks.n / sizeof(bblock);
        uint64_t used, usize;
        if (inflate_stream(c, s->at, in, out, check_sink, &k, &used, &usize) != 0 || k.werr || used != s->used || usize != s->usize) {
            seterr(err, errlen, k.werr ? "bzip2: the content cannot be written" : "bzip2: stream %llu does not inflate again as it did", (unsigned long long)i);
            goto done;
        }
        if (k.ok && k.bn && block_done(&k, k.bn) != 0) { seterr(err, errlen, "bzip2: out of memory"); goto done; }
        /* the end: magic, combined CRC, zero padding */
        if (k.ok) {
            unsigned char t[16];
            uint64_t first = k.bit >> 3;
            size_t m = (size_t)(s->used - first);
            if (k.bit + 80 > s->used * 8 || m > 11 || rd(c, s->at + first, t, m) != VG_OK) k.ok = 0;
            else {
                memset(t + m, 0, 16 - m);
                uint64_t b0 = k.bit & 7;
                k.ok = getbits(t, b0, 48) == 0x177245385090ull && getbits(t, b0 + 48, 32) == k.comb &&
                       s->used * 8 - (k.bit + 80) < 8 && getbits(t, b0 + 80, (unsigned)(s->used * 8 - (k.bit + 80))) == 0;
            }
        }
        q->kind = k.ok ? K_MADE : K_RAW;
        q->b_first = bfirst;
        q->nb = k.ok ? blocks.n / sizeof(bblock) - bfirst : 0;
        if (!k.ok) blocks.n = bfirst * sizeof(bblock);
        if (!k.ok && ver >= 2) {
            /* the model, its content checked against bzip2 1.0.8's again */
            uint32_t comb = 0;
            uint64_t end_bit = 0;
            if (fol_open(&f, c, s->at, s->used, in, out) != 0) { seterr(err, errlen, "bzip2: out of memory"); goto done; }
            int r = model_stream(c, s, &P, &f, &blocks, &comb, &end_bit, err, errlen);
            fol_close(&f);
            if (r < 0) goto done;
            if (r == 1) {
                q->kind = K_MODEL;
                q->nb = blocks.n / sizeof(bblock) - bfirst;
                q->combined = comb;
                q->end_bit = end_bit;
                bblock *B = (bblock *)blocks.p + bfirst;
                size_t bo = 0;
                for (uint64_t j = 0; j < q->nb; ++j) {
                    B[j].rec_at = rec_at;
                    int wr = B[j].kind == B_BODY ? record->write(record->ctx, P.bodies.p + bo, (size_t)B[j].nbody)
                                                 : copy_bits(c, s->at, B[j].bit_at, B[j].blen, record);
                    if (wr != VG_OK) { seterr(err, errlen, "bzip2: the record cannot be written"); goto done; }
                    if (B[j].kind == B_BODY) bo += (size_t)B[j].nbody;
                    rec_at += B[j].nbody;
                }
            } else blocks.n = bfirst * sizeof(bblock);
        }
        if (q->kind == K_RAW) {
            q->raw_rec = rec_at;
            for (uint64_t p = 0; p < s->used;) {
                size_t m = s->used - p < BUFN ? (size_t)(s->used - p) : BUFN;
                if (rd(c, s->at + p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "bzip2: the record cannot be written"); goto done; }
                p += m;
            }
            rec_at += s->used;
        }
        cat += s->usize;
    }
    uint64_t tail_n = c->size - w.tail_at, tail_rec = rec_at;
    unsigned tail_mode = 0;
    for (uint64_t p = w.tail_at; p < c->size && !tail_mode;) {
        size_t m = c->size - p < BUFN ? (size_t)(c->size - p) : BUFN;
        if (rd(c, p, buf, m) != VG_OK) { seterr(err, errlen, "bzip2: it does not read"); goto done; }
        for (size_t j = 0; j < m; ++j) if (buf[j]) { tail_mode = 1; break; }
        p += m;
    }
    if (tail_mode)
        for (uint64_t p = w.tail_at; p < c->size;) {
            size_t m = c->size - p < BUFN ? (size_t)(c->size - p) : BUFN;
            if (rd(c, p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "bzip2: the record cannot be written"); goto done; }
            p += m;
            rec_at += m;
        }
    if (blocks.oom) { seterr(err, errlen, "bzip2: out of memory"); goto done; }
    put_index(&ix, ver, S, w.n, (const bblock *)blocks.p, tail_n, tail_mode, c->size, w.content_size, rec_at);
    if (ix.oom) { seterr(err, errlen, "bzip2: out of memory"); goto done; }
    if (record->write(record->ctx, ix.p, ix.n) != VG_OK) { seterr(err, errlen, "bzip2: the record cannot be written"); goto done; }
    /* the index read back as an encoder reads it must give every place decode used */
    {
        memspan ms = { ix.p, rec_at, ix.n };
        vg_reader back_r = { &ms, rec_at + ix.n, memspan_read };
        if (load_index(&back_r, ver, w.content_size, &back, err, errlen) != VG_OK) goto done;
        int same = back.n == w.n && back.tail_at == w.tail_at && (!tail_mode || back.tail_rec == tail_rec);
        const bblock *B = (const bblock *)blocks.p;
        for (uint64_t i = 0; same && i < w.n; ++i) {
            const bx *b = &back.s[i];
            same = b->at == S[i].at && b->content_at == S[i].content_at && b->kind == S[i].kind && (S[i].kind != K_RAW || b->raw_rec == S[i].raw_rec);
            if (same && b->kind != K_RAW) same = b->end_bit + 80 <= b->used * 8 && b->nb == S[i].nb;
            if (same && b->kind == K_MODEL) {
                same = b->end_bit == S[i].end_bit && b->combined == S[i].combined;
                for (uint64_t j = 0; same && j < b->nb; ++j) {
                    const bblock *x = &back.b[b->b_first + j], *y = &B[S[i].b_first + j];
                    same = x->kind == y->kind && x->rec_at == y->rec_at && x->nbody == y->nbody && x->bit_at == y->bit_at && x->cn == y->cn;
                }
            }
        }
        if (!same) { seterr(err, errlen, "bzip2: the record's index does not read back as written"); goto done; }
    }
    rc = VG_OK;
done:
    fol_close(&f);
    free(in);
    free(out);
    free(buf);
    free(S);
    free(blocks.p);
    free(ix.p);
    free(k.blk);
    free(k.orig);
    free(k.a.out);
    vgbm_free(P.m);
    free(P.win);
    free(P.bodies.p);
    free_index(&back);
    bwalk_free(&w);
    return rc;
}

static uint64_t bz_encoded_size_v(const vg_reader *content, const vg_reader *record, unsigned ver, char *err, size_t errlen)
{
    bindex x;
    if (read_trailer(record, ver, &x, err, errlen) != VG_OK) return UINT64_MAX;
    if (x.content_size != content->size) { seterr(err, errlen, "bzip2: the content is not the size its record says"); return UINT64_MAX; }
    return x.container_size;
}

static int bz_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return bz_decode_v(c, 1, content, record, err, errlen); }
static int bz2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return bz_decode_v(c, 2, content, record, err, errlen); }
static uint64_t bz_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return bz_encoded_size_v(content, record, 1, err, errlen); }
static uint64_t bz2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return bz_encoded_size_v(content, record, 2, err, errlen); }
static void *bz_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return benc_open(content, record, 1, err, errlen); }
static void *bz2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return benc_open(content, record, 2, err, errlen); }

static int bz_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return benc_read(h, at, buf, n, err, errlen);
}

static void bz_encoder_close(void *h) { benc_free(h); }

const vg_plugin vg_plugin_bzip2 = {
    VG_PLUGIN_ABI, "BZIP2", 1,
    "bzip2 file, one stream or several: their decoded bytes as one file; made again block by block by bzip2 1.0.8, "
    "else kept as they are",
    bz_recognise, bz_list, bz_decode, bz_encoded_size, bz_encoder_open, bz_encode, bz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};

const vg_plugin vg_plugin_bzip22 = {
    VG_PLUGIN_ABI, "BZIP2", 2,
    "bzip2 file, one stream or several: their decoded bytes as one file; made again block by block by bzip2 1.0.8, "
    "else through the bzip2 model (any encoder's blocks: 7-Zip's, lbzip2's), else kept as they are",
    bz_recognise, bz_list, bz2_decode, bz2_encoded_size, bz2_encoder_open, bz_encode, bz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
