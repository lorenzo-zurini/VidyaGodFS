/* ozlb.c - the OZLB format plugin, versions 1, 2 and 3 (vgplugin.h): the "oZlB" compression of Naughty Dog's Jak II and Jak 3,
 * which wraps their DGO and CGO files (and is read back by OpenGOAL's decompress_dgo). Its content is the plain file,
 * which the DGO plugin lists. It reads no side inputs.
 *
 * THE FORMAT. "oZlB", the decoded size (32-bit little-endian), then CHUNKS until that many bytes are decoded. A chunk
 * is its size (32-bit, not zero: zero words before it are skipped) and its body: when the size is 0x8000 or more, the
 * next 0x8000 bytes are stored as they are (Naughty Dog's tool wrote a few such chunks with the size its compressor
 * gave, above 0x8000); otherwise the body is that many bytes of LZO1X, which decodes to at most 0x8000 bytes (a match
 * may reach back into earlier chunks' bytes). After a chunk that is not the last, zero bytes up to a multiple of 4 (from
 * the file's start). Whatever follows the last chunk is the TAIL (zeros: the files are padded to 256 KiB on the disc).
 *
 * LZO1X, as its decoder reads it: a stream of instructions, each of a few bytes, each followed by literal bytes; a
 * literal run (0-15 after a match that ended with no literals, or a first byte above 17), and matches of five kinds by
 * the first byte (0-15 after literals, 16-31, 32-63, 64-127, 128-255), the low 2 bits of the match's last-but-one
 * byte (or of its first, for the two-byte kinds) giving how many literals (0-3) follow; 16-31 with a distance of
 * 0x4000 ends the stream. The plugin reads a chunk's stream into its decoded bytes and its OPS: the stream with every
 * literal byte taken out (the instructions alone, in order). The ops and the decoded bytes give the stream back
 * exactly: each instruction's bytes are copied, and the literals it says follow are taken from the decoded bytes where
 * the decoder had put them. So no LZO compressor is needed (none is vendored: LZO is GPL), and a chunk costs the record
 * about a third of its compressed bytes. A chunk whose stream ends before its stated size (bytes after the end) is kept
 * RAW: its compressed bytes in the record (it still decodes). A stream that does not decode refuses the whole file.
 *
 * CONTENT: the decoded bytes (the plain DGO). One member, "data", the whole content, VG_IN_CONTENT.
 *
 * RECORD: "VGOZLB1\0", then 64-bit little-endian: the container's size, the content's size, the number of chunks, the
 * length of the INDEX, of the OPS and of the RAW bytes; then the INDEX (varints, per chunk: the zero words before it,
 * its size, its kind (0 LZO1X, 1 stored, 2 RAW), its decoded bytes, the length of its ops, and 1 when its padding is
 * kept RAW (not zeros); then 1 when the tail is kept RAW), the OPS of every LZO1X chunk in order, then the RAW bytes (in
 * container order: a RAW chunk's body, padding that is not zeros, a tail that is not zeros). The encoder lays the
 * container out from the index; an LZO1X chunk is made again whole when a read reaches it (one chunk cached).
 * Decode checks itself: the whole container is made again from the record and the decoded bytes and compared.
 *
 * VERSION 2 ("VGOZLB2\0") keeps an LZO1X chunk as kind 3, LZM, instead when the LZ model makes it (lzmodel.h: what a
 * predictor run over the chunk's decoded bytes, and the 48 KiB before them its matches reach, does not guess, a few
 * percent of the ops) in fewer bytes than its ops: the OPS region then holds the model's body in the chunk's place, the
 * index states its length. The rest is version 1's, which is unchanged.
 *
 * VERSION 3 (arc-lzo8, 12-28; the no fallback ruling; "VGOZLB3\0", the same head and index): an LZO1X chunk is kind 4,
 * L1C, with no ops: its stream is LZO 1.08's lzo1x_1 of its decoded bytes with the dictionary the chunks before it left
 * (lzo1x1.h, lzo1x1_compress_dict: Naughty Dog's tool reused LZO's work memory uncleared over every chunk of a file,
 * each read into the same buffer, its stored chunks compressed too; found with LZO 1.08 run as a black box, every chunk
 * of the files tried made byte for byte). Versions 1 and 2's exact paths are carried: stored chunks, zero words before
 * a chunk, padding and the tail (zeros, or kept as they are: layout). Their ops, model and RAW chunks are gone: an LZO1X
 * chunk lzo1x_1 does not make so, or one with bytes after its stream's end, REFUSES the file (a gap: the decode counts
 * them all and names the count). The OPS region is empty. Versions 1 and 2 are unchanged and read only their own records.
 * Seeking: chunk k is made after the dictionary is brought to it by compressing chunks 0 to k - 1 (lzo1x_1 is fast; a
 * read going forward carries the dictionary on, a read going back starts it again from the file's first chunk).
 *
 * Bounds: a decoded size of at most 1 GiB (OZLB_MAX) and of at most 300 times the file's size plus a chunk (OZLB_RATIO:
 * LZO1X makes at most about 255 bytes of one), a chunk's decoded bytes within it, matches within the bytes decoded so
 * far, at most 2^24 zero words before a chunk. Recognised: "oZlB" and a decoded size of 1 to OZLB_MAX bytes,
 * in a file of at least 12 bytes.
 */
#include "lzmodel.h"
#include "lzo1x1.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OZLB_MAX (1u << 30)
#define CHUNK_MAX 0x8000u
#define ZW_MAX (1u << 24)
#define OZLB_RATIO 300u   /* LZO1X makes at most about 255 bytes of one (an extended length's zero byte) */
#define REC_HDR 56u
static const unsigned char MAGIC[8] = { 'V', 'G', 'O', 'Z', 'L', 'B', '1', 0 };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'O', 'Z', 'L', 'B', '2', 0 };
static const unsigned char MAGIC3[8] = { 'V', 'G', 'O', 'Z', 'L', 'B', '3', 0 };
#define HIST 49151u   /* the farthest an LZO1X match reaches: a chunk's history for the model */

enum { K_LZO = 0, K_STORED = 1, K_RAW = 2, K_LZM = 3, K_L1C = 4 };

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
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- LZO1X instructions ---------------------------------------------------------------------------------------------- */

typedef struct lzcur { const unsigned char *p; size_t n, i; } lzcur;

/* a length's extension: zero bytes of 255 each, then a byte, added to base. -1 when it runs out. */
static int lz_ext(lzcur *c, uint64_t base, uint64_t *v)
{
    uint64_t z = 0;
    while (c->i < c->n && c->p[c->i] == 0) { z += 255; ++c->i; if (z > (1u << 30)) return -1; }
    if (c->i >= c->n) return -1;
    *v = base + z + c->p[c->i++];
    return 0;
}

/* One instruction's bytes from c (never its literals). *state: the literals the last instruction gave (4: a literal
 * run; -1: none yet, the stream's start). Gives: mlen (0: a literal run) and dist of its match, lit: the literals that
 * follow it. 0: read; 1: the end of the stream; -1: it does not read. */
static int lz_next(lzcur *c, int *state, uint64_t *mlen, uint64_t *dist, uint64_t *lit)
{
    if (c->i >= c->n) return -1;
    unsigned t = c->p[c->i++];
    *mlen = 0;
    *dist = 0;
    if (*state < 0) {
        if (t > 17) { *lit = t - 17u; *state = *lit >= 4 ? 4 : (int)*lit; return 0; }
        *state = 0;
    }
    if (t < 16) {
        if (*state == 0) {
            uint64_t L = t;
            if (t == 0 && lz_ext(c, 15, &L)) return -1;
            *lit = L + 3;
            *state = 4;
            return 0;
        }
        if (c->i >= c->n) return -1;
        unsigned h = c->p[c->i++];
        if (*state < 4) { *dist = ((uint64_t)h << 2) + (t >> 2) + 1; *mlen = 2; }
        else { *dist = ((uint64_t)h << 2) + (t >> 2) + 2049; *mlen = 3; }
        *lit = t & 3;
    } else if (t < 32) {
        uint64_t L = t & 7;
        if (L == 0 && lz_ext(c, 7, &L)) return -1;
        if (c->n - c->i < 2) return -1;
        unsigned d = (unsigned)c->p[c->i] | (unsigned)c->p[c->i + 1] << 8;
        c->i += 2;
        *dist = ((uint64_t)(t & 8) << 11) + (d >> 2);
        if (*dist == 0) return 1;
        *dist += 0x4000;
        *mlen = L + 2;
        *lit = d & 3;
    } else if (t < 64) {
        uint64_t L = t & 31;
        if (L == 0 && lz_ext(c, 31, &L)) return -1;
        if (c->n - c->i < 2) return -1;
        unsigned d = (unsigned)c->p[c->i] | (unsigned)c->p[c->i + 1] << 8;
        c->i += 2;
        *dist = (d >> 2) + 1;
        *mlen = L + 2;
        *lit = d & 3;
    } else {
        if (c->i >= c->n) return -1;
        unsigned h = c->p[c->i++];
        *dist = ((uint64_t)h << 3) + ((t >> 2) & 7) + 1;
        *mlen = t < 128 ? 3 + ((t >> 5) & 1) : 5 + ((t >> 5) & 3);
        *lit = t & 3;
    }
    *state = (int)*lit;
    return 0;
}

/* A chunk's stream src[0, n) decoded into out (out_at: where its bytes begin, cap: how far they may go; matches reach
 * back to out[0]) and its ops appended to ops. *made: decoded bytes; *used: the stream's bytes up to its end.
 * 0: read; -1: it does not decode (err set). */
static int lz_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t out_at, uint64_t cap,
                    unsigned char *ops, size_t *ops_n, uint64_t *made, size_t *used, char *err, size_t errlen)
{
    lzcur c = { src, n, 0 };
    int state = -1;
    uint64_t o = out_at;
    for (;;) {
        size_t start = c.i;
        uint64_t mlen, dist, lit;
        int r = lz_next(&c, &state, &mlen, &dist, &lit);
        if (r < 0) { seterr(err, errlen, "ozlb: an LZO1X stream does not read at its byte %zu", start); return -1; }
        memcpy(ops + *ops_n, src + start, c.i - start);
        *ops_n += c.i - start;
        if (r == 1) break;
        if (mlen) {
            if (dist > o) { seterr(err, errlen, "ozlb: an LZO1X match reaches before the file's first byte"); return -1; }
            if (mlen > cap - o) { seterr(err, errlen, "ozlb: an LZO1X stream decodes to more than its chunk may hold"); return -1; }
            for (uint64_t k = 0; k < mlen; ++k) out[o + k] = out[o - dist + k];
            o += mlen;
        }
        if (lit > n - c.i) { seterr(err, errlen, "ozlb: an LZO1X stream's literals run past its end"); return -1; }
        if (lit > cap - o) { seterr(err, errlen, "ozlb: an LZO1X stream decodes to more than its chunk may hold"); return -1; }
        memcpy(out + o, src + c.i, (size_t)lit);
        c.i += (size_t)lit;
        o += lit;
    }
    *made = o - out_at;
    *used = c.i;
    return 0;
}

/* A chunk's stream made again from its ops and its decoded bytes dec[0, dn) into dst (exactly cs bytes). 0, or -1. */
static int lz_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs)
{
    lzcur c = { ops, ops_n, 0 };
    int state = -1;
    uint64_t o = 0;
    size_t w = 0;
    for (;;) {
        size_t start = c.i;
        uint64_t mlen, dist, lit;
        int r = lz_next(&c, &state, &mlen, &dist, &lit);
        if (r < 0 || c.i - start > cs - w) return -1;
        memcpy(dst + w, ops + start, c.i - start);
        w += c.i - start;
        if (r == 1) break;
        if (mlen > dn - o) return -1;
        o += mlen;
        if (lit > dn - o || lit > cs - w) return -1;
        memcpy(dst + w, dec + o, (size_t)lit);
        w += (size_t)lit;
        o += lit;
    }
    return c.i == ops_n && o == dn && w == cs ? 0 : -1;
}

/* ---- the layout ----------------------------------------------------------------------------------------------------- */

typedef struct ochunk {
    uint64_t zw, cs, out_n, ops_n;
    uint8_t kind, padraw;
    uint64_t span_at, body_at, body_n, pad_n;   /* in the container */
    uint64_t content_at, ops_at, raw_at;        /* raw_at: its body (RAW), then its padding (padraw) */
} ochunk;

typedef struct olay {
    int v2, v3;
    uint64_t size, content_size, nchunks;
    ochunk *ch;
    uint64_t tail_at, tail_raw_at;
    uint8_t tailraw;
} olay;

static void olay_free(olay *L) { free(L->ch); memset(L, 0, sizeof *L); }

/* positions from the index fields (the same for decode and the encoder); 0, or -1 when they do not add up */
static int place(olay *L, uint64_t ops_base, uint64_t ops_len, uint64_t raw_base, uint64_t raw_len)
{
    uint64_t pos = 8, cat = 0, oat = 0, rat = 0;
    for (uint64_t k = 0; k < L->nchunks; ++k) {
        ochunk *q = &L->ch[k];
        int last = k + 1 == L->nchunks;
        if ((L->v3 ? (q->kind != K_STORED && q->kind != K_L1C) : q->kind > (L->v2 ? K_LZM : K_RAW)) || q->zw > ZW_MAX || q->cs == 0 || q->cs > UINT32_MAX) return -1;
        if (q->kind == K_STORED ? (q->cs < CHUNK_MAX || q->out_n != CHUNK_MAX || q->ops_n) : (q->cs >= CHUNK_MAX || q->out_n > CHUNK_MAX)) return -1;
        if (q->kind != K_LZO && q->kind != K_LZM && q->ops_n) return -1;
        if ((q->kind == K_LZO || q->kind == K_LZM) && q->ops_n > q->cs) return -1;
        if (q->kind == K_LZM && !q->ops_n) return -1;
        q->span_at = pos;
        q->body_at = pos + 4 * q->zw + 4;
        q->body_n = q->kind == K_STORED ? CHUNK_MAX : q->cs;
        uint64_t end = q->body_at + q->body_n;
        q->pad_n = last ? 0 : (4 - (end & 3)) & 3;
        if (last && q->padraw) return -1;
        q->content_at = cat;
        q->ops_at = ops_base + oat;
        q->raw_at = raw_base + rat;
        if (q->out_n > L->content_size - cat) return -1;
        cat += q->out_n;
        if (last ? cat != L->content_size : cat >= L->content_size) return -1;
        oat += q->ops_n;
        rat += (q->kind == K_RAW ? q->body_n : 0) + (q->padraw ? q->pad_n : 0);
        pos = end + q->pad_n;
        if (pos > L->size) return -1;
    }
    if (!L->nchunks && L->content_size) return -1;
    L->tail_at = pos;
    L->tail_raw_at = raw_base + rat;
    if (L->tailraw) rat += L->size - pos;
    return oat == ops_len && rat == raw_len ? 0 : -1;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

typedef struct oenc {
    const vg_reader *content, *record;
    olay L;
    int64_t cached;                 /* the chunk whose body is in body[] (-1: none) */
    unsigned char *body, *dec, *ops;
    lzm_ctx *lzx;                   /* version 2: the model's buffers (dec then holds a chunk's history too) */
    uint32_t *dic;                  /* version 3: the carried dictionary, as chunks 0 .. dic_at - 1 left it */
    uint64_t dic_at;
    unsigned char *scratch;         /* version 3: a chunk's stream (LZO1X1_BOUND of a chunk) */
} oenc;

static void oenc_free(oenc *e)
{
    if (!e) return;
    olay_free(&e->L);
    free(e->body);
    free(e->dec);
    free(e->ops);
    lzm_ctx_free(e->lzx);
    free(e->dic);
    free(e->scratch);
    free(e);
}

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return VG_ERR;
        unsigned b = p[(*i)++];
        *v |= (uint64_t)(b & 127) << s;
        if (!(b & 128)) return VG_OK;
    }
    return VG_ERR;
}

static oenc *load(const vg_reader *content, const vg_reader *record, const unsigned char *want_magic, char *err, size_t errlen)
{
    unsigned char h[REC_HDR];
    if (rd(record, 0, h, REC_HDR) != VG_OK || (memcmp(h, want_magic, 8) != 0)) { seterr(err, errlen, "ozlb: not an OZLB record of this version"); return NULL; }
    int v2 = want_magic[6] == '2', v3 = want_magic[6] == '3';
    uint64_t size = rd64(h + 8), csize = rd64(h + 16), nch = rd64(h + 24), ilen = rd64(h + 32), olen = rd64(h + 40), rlen = rd64(h + 48);
    uint64_t avail = record->size - REC_HDR;
    if (csize > OZLB_MAX || nch > csize || nch > (1u << 26) || ilen > avail || olen > avail - ilen || rlen != avail - ilen - olen
        || ilen > 60ull * nch + 10) { seterr(err, errlen, "ozlb: its record's head does not add up"); return NULL; }
    if (content->size != csize) { seterr(err, errlen, "ozlb: the content is %llu bytes, its record wants %llu", (unsigned long long)content->size, (unsigned long long)csize); return NULL; }
    oenc *e = calloc(1, sizeof *e);
    unsigned char *ix = malloc((size_t)ilen + 1);
    if (e) {
        e->L.ch = calloc((size_t)nch + 1, sizeof *e->L.ch);
        e->body = malloc(CHUNK_MAX);
        e->dec = malloc(CHUNK_MAX + HIST);
        e->ops = malloc(CHUNK_MAX);
        if (v2) e->lzx = lzm_ctx_new();
        if (v3) { e->dic = calloc(LZO1X1_SLOTS, sizeof *e->dic); e->scratch = malloc(LZO1X1_BOUND(CHUNK_MAX)); }
    }
    if (!e || !ix || !e->L.ch || !e->body || !e->dec || !e->ops || (v2 && !e->lzx) || (v3 && (!e->dic || !e->scratch))) { seterr(err, errlen, "ozlb: out of memory"); free(ix); oenc_free(e); return NULL; }
    e->L.v2 = v2;
    e->L.v3 = v3;
    e->content = content;
    e->record = record;
    e->cached = -1;
    e->L.size = size;
    e->L.content_size = csize;
    e->L.nchunks = nch;
    int ok = rd(record, REC_HDR, ix, (size_t)ilen) == VG_OK;
    size_t i = 0;
    for (uint64_t k = 0; ok && k < nch; ++k) {
        ochunk *q = &e->L.ch[k];
        uint64_t kind = 0, pr = 0;
        ok = iv(ix, (size_t)ilen, &i, &q->zw) == VG_OK && iv(ix, (size_t)ilen, &i, &q->cs) == VG_OK && iv(ix, (size_t)ilen, &i, &kind) == VG_OK
             && iv(ix, (size_t)ilen, &i, &q->out_n) == VG_OK && iv(ix, (size_t)ilen, &i, &q->ops_n) == VG_OK && iv(ix, (size_t)ilen, &i, &pr) == VG_OK
             && (v3 ? (kind == K_STORED || kind == K_L1C) : kind <= (uint64_t)(v2 ? K_LZM : K_RAW)) && pr <= 1;
        q->kind = (uint8_t)kind;
        q->padraw = (uint8_t)pr;
    }
    uint64_t tr = 0;
    ok = ok && iv(ix, (size_t)ilen, &i, &tr) == VG_OK && tr <= 1 && i == ilen;
    e->L.tailraw = (uint8_t)tr;
    free(ix);
    if (!ok || place(&e->L, REC_HDR + ilen, olen, REC_HDR + ilen + olen, rlen) != 0) { seterr(err, errlen, "ozlb: its record's index does not add up"); oenc_free(e); return NULL; }
    return e;
}

/* version 3: chunk k's stream into e->scratch with the carried dictionary (brought to chunk k first); its length, or 0 */
static size_t carry(oenc *e, uint64_t k, char *err, size_t errlen)
{
    if (e->dic_at > k) { memset(e->dic, 0, LZO1X1_SLOTS * sizeof *e->dic); e->dic_at = 0; }
    size_t m = 0;
    while (e->dic_at <= k) {
        const ochunk *q = &e->L.ch[e->dic_at];
        if (rd(e->content, q->content_at, e->dec, (size_t)q->out_n) != VG_OK) { seterr(err, errlen, "ozlb: its content does not read"); return 0; }
        m = lzo1x1_compress_dict(e->dec, (size_t)q->out_n, e->scratch, LZO1X1_BOUND(CHUNK_MAX), e->dic);
        if (!m) { seterr(err, errlen, "ozlb: out of memory"); return 0; }
        ++e->dic_at;
    }
    return m;
}

/* chunk k's LZO1X body into e->body */
static int make_body(oenc *e, uint64_t k, char *err, size_t errlen)
{
    if (e->cached == (int64_t)k) return VG_OK;
    const ochunk *q = &e->L.ch[k];
    if (q->kind == K_L1C) {
        e->cached = -1;
        size_t m = carry(e, k, err, errlen);
        if (!m) return VG_ERR;
        if (m != q->cs) { seterr(err, errlen, "ozlb: chunk %llu is not made again by lzo1x_1 with its dictionary", (unsigned long long)k); return VG_ERR; }
        memcpy(e->body, e->scratch, m);
        e->cached = (int64_t)k;
        return VG_OK;
    }
    uint64_t hist = q->kind == K_LZM ? (q->content_at < HIST ? q->content_at : HIST) : 0;
    if (rd(e->content, q->content_at - hist, e->dec, (size_t)(hist + q->out_n)) != VG_OK) { seterr(err, errlen, "ozlb: its content does not read"); return VG_ERR; }
    if (rd(e->record, q->ops_at, e->ops, (size_t)q->ops_n) != VG_OK) { seterr(err, errlen, "ozlb: its record does not read"); return VG_ERR; }
    e->cached = -1;
    if (q->kind == K_LZM) {
        char why[160];
        if (lzm_build(e->lzx, LZM_LZO1X, e->ops, (size_t)q->ops_n, e->dec, hist, q->out_n, e->body, (size_t)q->cs, why, sizeof why)) {
            seterr(err, errlen, "ozlb: chunk %llu's model does not make its stream (%s)", (unsigned long long)k, why); return VG_ERR;
        }
    } else if (lz_build(e->ops, (size_t)q->ops_n, e->dec, q->out_n, e->body, (size_t)q->cs) != 0) { seterr(err, errlen, "ozlb: chunk %llu's ops do not make its stream", (unsigned long long)k); return VG_ERR; }
    e->cached = (int64_t)k;
    return VG_OK;
}

/* bytes [at, at+m) of one region: zeros, from the record, or from the content */
static int oenc_read(oenc *e, uint64_t at, unsigned char *buf, size_t n, char *err, size_t errlen)
{
    const olay *L = &e->L;
    if (at > L->size || n > L->size - at) { seterr(err, errlen, "ozlb: a read past the container's end"); return VG_ERR; }
    while (n) {
        size_t m;
        if (at < 8) {
            unsigned char h[8] = { 'o', 'Z', 'l', 'B' };
            wr32(h + 4, (uint32_t)L->content_size);
            m = (size_t)(8 - at) < n ? (size_t)(8 - at) : n;
            memcpy(buf, h + at, m);
        } else if (at >= L->tail_at) {
            m = n;
            if (L->tailraw) { if (rd(e->record, L->tail_raw_at + (at - L->tail_at), buf, m) != VG_OK) { seterr(err, errlen, "ozlb: its record does not read"); return VG_ERR; } }
            else memset(buf, 0, m);
        } else {
            size_t lo = 0, hi = (size_t)L->nchunks;
            while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (L->ch[mid].span_at <= at) lo = mid; else hi = mid; }
            const ochunk *q = &L->ch[lo];
            uint64_t z_end = q->body_at - 4, b_end = q->body_at + q->body_n, p_end = b_end + q->pad_n;
            if (at < z_end) { m = (size_t)(z_end - at) < n ? (size_t)(z_end - at) : n; memset(buf, 0, m); }
            else if (at < q->body_at) {
                unsigned char w[4];
                wr32(w, (uint32_t)q->cs);
                m = (size_t)(q->body_at - at) < n ? (size_t)(q->body_at - at) : n;
                memcpy(buf, w + (at - z_end), m);
            } else if (at < b_end) {
                uint64_t off = at - q->body_at;
                m = (size_t)(b_end - at) < n ? (size_t)(b_end - at) : n;
                if (q->kind == K_STORED) { if (rd(e->content, q->content_at + off, buf, m) != VG_OK) { seterr(err, errlen, "ozlb: its content does not read"); return VG_ERR; } }
                else if (q->kind == K_RAW) { if (rd(e->record, q->raw_at + off, buf, m) != VG_OK) { seterr(err, errlen, "ozlb: its record does not read"); return VG_ERR; } }
                else { if (make_body(e, lo, err, errlen) != VG_OK) return VG_ERR; memcpy(buf, e->body + off, m); }
            } else {
                m = (size_t)(p_end - at) < n ? (size_t)(p_end - at) : n;
                if (q->padraw) { if (rd(e->record, q->raw_at + (q->kind == K_RAW ? q->body_n : 0) + (at - b_end), buf, m) != VG_OK) { seterr(err, errlen, "ozlb: its record does not read"); return VG_ERR; } }
                else memset(buf, 0, m);
            }
        }
        buf += m;
        at += m;
        n -= m;
    }
    return VG_OK;
}

/* ---- the plugin ----------------------------------------------------------------------------------------------------- */

static int ozlb_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 12 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "oZlB", 4) != 0) return 0;
    uint32_t total = rd32(h + 4);
    return total >= 1 && total <= OZLB_MAX;
}

static int ozlb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char h[8];
    if (!ozlb_recognise(c) || c->read(c->ctx, 0, h, 8) != VG_OK) { seterr(err, errlen, "ozlb: not an oZlB file"); return VG_ERR; }
    vg_extent x = { 0, rd32(h + 4) };
    vg_member m = { "data", x.n, VG_FILE, VG_IN_CONTENT, NULL, 1, &x };
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "ozlb: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

typedef struct vbuf { unsigned char *p; size_t n, cap; int bad; } vbuf;

static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->bad || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->bad = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}

/* room for n more bytes; 0, or -1 when out of memory */
static int vb_reserve(vbuf *b, size_t n)
{
    if (b->bad) return -1;
    if (b->n + n <= b->cap) return 0;
    size_t c = b->cap ? b->cap * 2 : 4096;
    while (c < b->n + n) c *= 2;
    unsigned char *q = realloc(b->p, c);
    if (!q) { b->bad = 1; return -1; }
    b->p = q;
    b->cap = c;
    return 0;
}

static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    int k = 0;
    do { t[k] = (unsigned char)(v & 127); v >>= 7; if (v) t[k] |= 128; ++k; } while (v);
    vb_put(b, t, (size_t)k);
}

static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, (const unsigned char *)ctx + at, n); return VG_OK; }

static int all_zero(const unsigned char *p, size_t n) { for (size_t i = 0; i < n; ++i) if (p[i]) return 0; return 1; }

static int ozlb_decode_v(const vg_reader *c, int ver, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    const int v2 = ver == 2, v3 = ver == 3;
    const unsigned char *magic = v3 ? MAGIC3 : v2 ? MAGIC2 : MAGIC;
    uint32_t *dic = NULL;
    unsigned char *stream = NULL;
    uint64_t ngap = 0, gapbytes = 0, nl1 = 0, nsto = 0, nsto_cs = 0;
    unsigned char h[8];
    if (!ozlb_recognise(c) || c->read(c->ctx, 0, h, 8) != VG_OK) { seterr(err, errlen, "ozlb: not an oZlB file"); return VG_ERR; }
    const uint64_t total = rd32(h + 4), size = c->size;
    if (total > OZLB_RATIO * size + CHUNK_MAX) { seterr(err, errlen, "ozlb: it states %llu decoded bytes, more than its %llu bytes can hold", (unsigned long long)total, (unsigned long long)size); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *out = malloc((size_t)total), *body = malloc(CHUNK_MAX + 4), *chk = malloc(1u << 20), *want = malloc(1u << 20);
    vbuf ix = { 0 }, ops = { 0 }, raw = { 0 };
    oenc *e = NULL;
    lzm_ctx *lzx = v2 ? lzm_ctx_new() : NULL;
    lzm_memory mem;
    memset(&mem, 0, sizeof mem);
    if (v2 && !lzx) { seterr(err, errlen, "ozlb: out of memory"); goto done; }
    if (v3) {
        dic = calloc(LZO1X1_SLOTS, sizeof *dic);
        stream = malloc(LZO1X1_BOUND(CHUNK_MAX));
        if (!dic || !stream) { seterr(err, errlen, "ozlb: out of memory"); goto done; }
    }
    if (!out || !body || !chk || !want) { seterr(err, errlen, "ozlb: out of memory"); goto done; }
    uint64_t pos = 8, o = 0, nch = 0;
    while (o < total) {
        uint64_t zw = 0;
        uint32_t cs;
        for (;;) {
            unsigned char w[4];
            if (rd(c, pos, w, 4) != VG_OK) { seterr(err, errlen, "ozlb: it ends before its %llu bytes are decoded", (unsigned long long)total); goto done; }
            pos += 4;
            cs = rd32(w);
            if (cs) break;
            if (++zw > ZW_MAX) { seterr(err, errlen, "ozlb: more than %u zero words before a chunk", ZW_MAX); goto done; }
        }
        ochunk q;
        memset(&q, 0, sizeof q);
        q.zw = zw;
        q.cs = cs;
        if (cs >= CHUNK_MAX) {
            if (total - o < CHUNK_MAX) { seterr(err, errlen, "ozlb: a stored chunk runs past the decoded size"); goto done; }
            if (rd(c, pos, out + o, CHUNK_MAX) != VG_OK) { seterr(err, errlen, "ozlb: a stored chunk runs past the file's end"); goto done; }
            q.kind = K_STORED;
            q.out_n = CHUNK_MAX;
            pos += CHUNK_MAX;
            if (v3) {
                /* (the tool compressed it too: the dictionary goes on; its size word is that stream's length) */
                size_t m = lzo1x1_compress_dict(out + o, CHUNK_MAX, stream, LZO1X1_BOUND(CHUNK_MAX), dic);
                ++nsto;
                if (m == cs) ++nsto_cs;
            }
        } else {
            if (rd(c, pos, body, cs) != VG_OK) { seterr(err, errlen, "ozlb: a chunk runs past the file's end"); goto done; }
            uint64_t lim = total - o < CHUNK_MAX ? total - o : CHUNK_MAX, made = 0;
            size_t used = 0, before = ops.n;
            if (vb_reserve(&ops, cs)) { seterr(err, errlen, "ozlb: out of memory"); goto done; }
            size_t on = 0;
            if (lz_split(body, cs, out, o, o + lim, ops.p + before, &on, &made, &used, err, errlen) != 0) goto done;
            q.out_n = made;
            if (v3) {
                /* lzo1x_1 with the carried dictionary must make the chunk exactly, else a gap (counted, then refused) */
                size_t m = lzo1x1_compress_dict(out + o, (size_t)made, stream, LZO1X1_BOUND(CHUNK_MAX), dic);
                if (used == cs && m == cs && !memcmp(stream, body, cs)) { q.kind = K_L1C; ++nl1; }
                else { ++ngap; gapbytes += cs; }
                ops.n = before;
            } else if (used == cs) {
                q.kind = K_LZO;
                q.ops_n = on;
                if (v2) {
                    /* the model's body in the ops' place, when it makes them in fewer bytes (the history: the 48 KiB before) */
                    uint64_t hist = o < HIST ? o : HIST;
                    unsigned char *mb = NULL;
                    size_t nb = 0;
                    char why[160];
                    int m = lzm_make(lzx, LZM_LZO1X, ops.p + before, on, out + o - hist, hist, made, &mem, &mb, &nb, why, sizeof why);
                    if (m < 0) { seterr(err, errlen, "ozlb: out of memory"); goto done; }
                    if (m && nb < on) { memcpy(ops.p + before, mb, nb); q.kind = K_LZM; q.ops_n = nb; }
                    free(mb);
                }
                ops.n = before + q.ops_n;
            }
            else { q.kind = K_RAW; vb_put(&raw, body, cs); }
            pos += cs;
        }
        o += q.out_n;
        if (q.out_n == 0) { seterr(err, errlen, "ozlb: a chunk decodes to nothing"); goto done; }
        if (o < total) {
            uint64_t pn = (4 - (pos & 3)) & 3;
            unsigned char p[4] = { 0 };
            if (rd(c, pos, p, (size_t)pn) != VG_OK) { seterr(err, errlen, "ozlb: it ends inside a chunk's padding"); goto done; }
            if (!all_zero(p, (size_t)pn)) { q.padraw = 1; vb_put(&raw, p, (size_t)pn); }
            pos += pn;
        }
        ++nch;
        vb_v(&ix, q.zw); vb_v(&ix, q.cs); vb_v(&ix, q.kind); vb_v(&ix, q.out_n); vb_v(&ix, q.ops_n); vb_v(&ix, q.padraw);
    }
    if (o != total) { seterr(err, errlen, "ozlb: its chunks decode to %llu bytes, it states %llu", (unsigned long long)o, (unsigned long long)total); goto done; }
    if (ngap) {
        seterr(err, errlen, "ozlb: %llu of %llu LZO1X chunks (%llu bytes) are made exactly by no encoder of version 3 (gaps: not lzo1x_1 with the carried "
               "dictionary, or bytes after the stream's end); %llu by lzo1x_1", (unsigned long long)ngap, (unsigned long long)(ngap + nl1),
               (unsigned long long)gapbytes, (unsigned long long)nl1);
        goto done;
    }
    /* the tail */
    {
        int zero = 1;
        for (uint64_t p = pos; p < size && zero;) {
            size_t m = size - p < (1u << 20) ? (size_t)(size - p) : (1u << 20);
            if (rd(c, p, chk, m) != VG_OK) { seterr(err, errlen, "ozlb: it does not read"); goto done; }
            zero = all_zero(chk, m);
            p += m;
        }
        if (!zero)
            for (uint64_t p = pos; p < size;) {
                size_t m = size - p < (1u << 20) ? (size_t)(size - p) : (1u << 20);
                if (rd(c, p, chk, m) != VG_OK) { seterr(err, errlen, "ozlb: it does not read"); goto done; }
                vb_put(&raw, chk, m);
                p += m;
            }
        vb_v(&ix, zero ? 0 : 1);
    }
    if (ix.bad || ops.bad || raw.bad) { seterr(err, errlen, "ozlb: out of memory"); goto done; }
    vbuf rec = { 0 };
    unsigned char hd[REC_HDR];
    memcpy(hd, magic, 8);
    wr64(hd + 8, size);
    wr64(hd + 16, total);
    wr64(hd + 24, nch);
    wr64(hd + 32, ix.n);
    wr64(hd + 40, ops.n);
    wr64(hd + 48, raw.n);
    vb_put(&rec, hd, REC_HDR);
    vb_put(&rec, ix.p, ix.n);
    vb_put(&rec, ops.p, ops.n);
    vb_put(&rec, raw.p, raw.n);
    if (rec.bad) { free(rec.p); seterr(err, errlen, "ozlb: out of memory"); goto done; }
    /* the check: the whole container made again by the encoder from this record and the decoded bytes */
    vg_reader cr = { out, total, mem_read }, rr = { rec.p, rec.n, mem_read };
    e = load(&cr, &rr, magic, err, errlen);
    int same = e != NULL;
    for (uint64_t p = 0; same && p < size;) {
        size_t m = size - p < (1u << 20) ? (size_t)(size - p) : (1u << 20);
        if (rd(c, p, want, m) != VG_OK || oenc_read(e, p, chk, m, err, errlen) != VG_OK) { same = 0; break; }
        if (memcmp(want, chk, m) != 0) { seterr(err, errlen, "ozlb: its bytes at %llu are not made again", (unsigned long long)p); same = 0; }
        p += m;
    }
    if (same && content->write(content->ctx, out, (size_t)total) != VG_OK) { seterr(err, errlen, "ozlb: the content does not write"); same = 0; }
    if (same && record->write(record->ctx, rec.p, rec.n) != VG_OK) { seterr(err, errlen, "ozlb: the record does not write"); same = 0; }
    free(rec.p);
    if (same) rc = VG_OK;
    if (same && v3)
        seterr(err, errlen, "ozlb: %llu chunks: %llu LZO1X by lzo1x_1 with the carried dictionary, %llu stored (%llu of them stating that stream's length)",
               (unsigned long long)nch, (unsigned long long)nl1, (unsigned long long)nsto, (unsigned long long)nsto_cs);
done:
    free(dic);
    free(stream);
    oenc_free(e);
    lzm_ctx_free(lzx);
    free(out);
    free(body);
    free(chk);
    free(want);
    free(ix.p);
    free(ops.p);
    free(raw.p);
    return rc;
}

static int ozlb_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return ozlb_decode_v(c, 1, content, record, err, errlen); }
static int ozlb2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return ozlb_decode_v(c, 2, content, record, err, errlen); }
static int ozlb3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return ozlb_decode_v(c, 3, content, record, err, errlen); }

static uint64_t encoded_size(const vg_reader *content, const vg_reader *record, const unsigned char *magic, char *err, size_t errlen)
{
    oenc *e = load(content, record, magic, err, errlen);
    if (!e) return UINT64_MAX;
    uint64_t n = e->L.size;
    oenc_free(e);
    return n;
}

static uint64_t ozlb_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return encoded_size(content, record, MAGIC, err, errlen); }
static uint64_t ozlb2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return encoded_size(content, record, MAGIC2, err, errlen); }
static void *ozlb_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return load(content, record, MAGIC, err, errlen); }
static void *ozlb2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return load(content, record, MAGIC2, err, errlen); }
static uint64_t ozlb3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return encoded_size(content, record, MAGIC3, err, errlen); }
static void *ozlb3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return load(content, record, MAGIC3, err, errlen); }

static int ozlb_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return oenc_read(h, at, buf, n, err, errlen);
}

static void ozlb_encoder_close(void *h) { oenc_free(h); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t ozlb_record_kept(const vg_reader *record);
static uint64_t ozlb2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_ozlb = {
    VG_PLUGIN_ABI,
    "OZLB",
    1,
    "Naughty Dog's oZlB compression (Jak II, Jak 3 DGO/CGO): the plain file as \"data\"; LZO1X kept as its instructions",
    ozlb_recognise,
    ozlb_list,
    ozlb_decode,
    ozlb_encoded_size,
    ozlb_encoder_open,
    ozlb_encode,
    ozlb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ozlb_record_kept
};

const vg_plugin vg_plugin_ozlb2 = {
    VG_PLUGIN_ABI,
    "OZLB",
    2,
    "Naughty Dog's oZlB compression (Jak II, Jak 3 DGO/CGO): the plain file as \"data\"; LZO1X by the LZ model, else its instructions",
    ozlb_recognise,
    ozlb_list,
    ozlb2_decode,
    ozlb2_encoded_size,
    ozlb2_encoder_open,
    ozlb_encode,
    ozlb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ozlb2_record_kept
};

/* ---- record_kept (vgplugin.h): an LZO1X chunk's ops (K_LZO) and an LZM chunk's model body (version 2) are kept, and so
 * is a RAW chunk's body (its compressed bytes); stored chunks, padding and the tail are layout ---- */
static uint64_t ozlb_kept(const vg_reader *record, const unsigned char *magic)
{
    char err[160];
    unsigned char h[REC_HDR];
    if (rd(record, 0, h, REC_HDR) != VG_OK) return UINT64_MAX;
    vg_reader none = { NULL, rd64(h + 16), NULL };   /* the content's size as the record states it: never read */
    oenc *e = load(&none, record, magic, err, sizeof err);
    if (!e) return UINT64_MAX;
    uint64_t kept = 0;
    for (uint64_t k = 0; k < e->L.nchunks; ++k) {
        const ochunk *q = &e->L.ch[k];
        if (q->kind == K_LZO || q->kind == K_LZM) kept += q->ops_n;
        else if (q->kind == K_RAW) kept += q->body_n;
    }
    oenc_free(e);
    return kept;
}
static uint64_t ozlb_record_kept(const vg_reader *record) { return ozlb_kept(record, MAGIC); }
static uint64_t ozlb2_record_kept(const vg_reader *record) { return ozlb_kept(record, MAGIC2); }

/* ---- arc-lzo8 (12-28): exact encoders only, no fallback; record_kept: an L1C chunk keeps nothing (no ops), stored chunks,
 * padding and the tail are layout ---- */
static uint64_t ozlb3_record_kept(const vg_reader *record) { return ozlb_kept(record, MAGIC3); }

const vg_plugin vg_plugin_ozlb3 = {
    VG_PLUGIN_ABI,
    "OZLB",
    3,
    "Naughty Dog's oZlB compression (Jak II, Jak 3 DGO/CGO): the plain file as \"data\"; LZO1X chunks made exactly as LZO 1.08's lzo1x_1 "
    "with its dictionary carried from chunk to chunk (lzo1x1.h, clean room); no fallback",
    ozlb_recognise,
    ozlb_list,
    ozlb3_decode,
    ozlb3_encoded_size,
    ozlb3_encoder_open,
    ozlb_encode,
    ozlb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ozlb3_record_kept
};
