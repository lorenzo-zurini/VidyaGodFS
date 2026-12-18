/* png.c - the PNG format plugin, version 1 (vgplugin.h): a PNG image's pixels as they lie before compression, the file
 * made again bit for bit from them. It reads no side inputs.
 *
 * THE FORMAT. A PNG is an 8-byte signature, then CHUNKS: a 4-byte length (big-endian), a 4-byte type, that many bytes of
 * data, and a CRC-32 of the type and the data. IHDR comes first; the image is the IDAT chunks, one run of them, whose
 * data joined is ONE zlib stream (a 2-byte header, a raw deflate stream, the Adler-32 of what it inflates to); IEND ends
 * the file. Whatever else a file holds (text, colour profiles, an APNG's other frames, bytes after IEND) stays as it is.
 *
 * Why decode it: a texture's bytes change entirely when one pixel does, and two textures with the same pixels written by
 * two tools share nothing; their inflated rows (filter byte + scanline, as PNG defines them) are what deltas and dedup
 * can work on. Minecraft's thousands of textures, every game's UI, every launcher's icons.
 *
 * CONTENT: the bytes before the first IDAT chunk, then the stream's inflated bytes, then the bytes after the last IDAT
 * chunk. One member, "pixels": the inflated bytes (VG_IN_CONTENT).
 *
 * The deflate stream is a UNIT (deflate.h): the zlib family's setting when zlib makes it again (zfamily.h, every window
 * size libpng picks for a small image), else 7-Zip's emulation, the model or its tokens. The unit's range is the joined
 * IDAT data after the zlib header, so the Adler-32 (and anything after the stream) is the unit's tail, kept as it is.
 *
 * RECORD: the zlib header's 2 bytes; the unit; every IDAT chunk's CRC as the file holds it (4 bytes each: a wrong one is
 * kept wrong); then the INDEX, all varints: the first IDAT chunk's place, the bytes after the last one, the joined data's
 * bytes, the stream's own bytes, its inflated bytes, the unit's bytes, the number of IDAT chunks and each one's length,
 * the unit's checkpoints (as GZIP writes them); then a 40-byte trailer: "VGPNGR1\0", the file's size, the content's size,
 * where the index begins and how long it is.
 *
 * Decode checks itself: the unit is made again bit for bit by vgu_decode, and the index is read back as an encoder reads
 * it. Refused: IDAT chunks that are not one run, a zlib header with a preset dictionary or another method, a chunk past
 * the file's end. Bounds: at most 2^24 IDAT chunks; the stream inflates to at most 1032 times its bytes plus 258.
 */
#include "deflate.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define TRAILER 40
#define BUFN (1u << 20)
#define PNG_MAX_CHUNKS (1u << 24)
static const unsigned char SIG[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
static const unsigned char MAGIC[8] = { 'V', 'G', 'P', 'N', 'G', 'R', '1', 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3]; }
static void wbe32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }
static uint64_t rd64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- the file: where the IDAT run is ------------------------------------------------------------------------------- */

typedef struct pwalk {
    uint64_t first, last_end;   /* the first IDAT chunk's start (its length field); the end of the last one (after its CRC) */
    uint64_t n;                 /* IDAT chunks */
    uint32_t *len;              /* each one's data bytes */
    uint64_t *pos;              /* each one's data in the file */
    uint64_t *off;              /* each one's data in the joined stream */
    uint32_t *crc;              /* each one's CRC as the file holds it */
    uint64_t S;                 /* the joined data's bytes */
} pwalk;

static void pwalk_free(pwalk *w) { free(w->len); free(w->pos); free(w->off); free(w->crc); memset(w, 0, sizeof *w); }

static int png_recognise(const vg_reader *c)
{
    unsigned char h[16];
    if (c->size < 8 + 25 + 12 || rd(c, 0, h, 16) != VG_OK) return 0;
    return memcmp(h, SIG, 8) == 0 && be32(h + 8) == 13 && memcmp(h + 12, "IHDR", 4) == 0;
}

static int walk(const vg_reader *c, pwalk *w, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    if (!png_recognise(c)) { seterr(err, errlen, "png: not a PNG file"); return VG_ERR; }
    uint64_t at = 8, cap = 0;
    int in_run = 0, run_done = 0;
    while (at + 12 <= c->size) {
        unsigned char h[8];
        if (rd(c, at, h, 8) != VG_OK) { seterr(err, errlen, "png: it does not read"); goto bad; }
        uint64_t len = be32(h);
        if (len > c->size - at - 12) { seterr(err, errlen, "png: the chunk at byte %llu runs past the file's end", (unsigned long long)at); goto bad; }
        int idat = memcmp(h + 4, "IDAT", 4) == 0;
        if (idat) {
            if (run_done) { seterr(err, errlen, "png: its IDAT chunks are not one run"); goto bad; }
            if (!in_run) { w->first = at; in_run = 1; }
            if (w->n == cap) {
                cap = cap ? cap * 2 : 64;
                if (cap > PNG_MAX_CHUNKS) { seterr(err, errlen, "png: more IDAT chunks than %u", PNG_MAX_CHUNKS); goto bad; }
                uint32_t *l = realloc(w->len, cap * sizeof *l); if (l) w->len = l;
                uint64_t *p = realloc(w->pos, cap * sizeof *p); if (p) w->pos = p;
                uint64_t *o = realloc(w->off, cap * sizeof *o); if (o) w->off = o;
                uint32_t *k = realloc(w->crc, cap * sizeof *k); if (k) w->crc = k;
                if (!l || !p || !o || !k) { seterr(err, errlen, "png: out of memory"); goto bad; }
            }
            unsigned char cr[4];
            if (rd(c, at + 8 + len, cr, 4) != VG_OK) { seterr(err, errlen, "png: it does not read"); goto bad; }
            w->len[w->n] = (uint32_t)len; w->pos[w->n] = at + 8; w->off[w->n] = w->S; w->crc[w->n] = be32(cr);
            w->S += len;
            w->n++;
        } else if (in_run) { in_run = 0; run_done = 1; w->last_end = at; }
        at += 12 + len;
        if (memcmp(h + 4, "IEND", 4) == 0) break;
    }
    if (in_run) w->last_end = at;
    if (!w->n) { seterr(err, errlen, "png: no IDAT chunk"); goto bad; }
    if (w->S < 2 + 2 + 4) { seterr(err, errlen, "png: its image data is too short to be a zlib stream"); goto bad; }
    return VG_OK;
bad:
    pwalk_free(w);
    return VG_ERR;
}

/* the joined IDAT data as one reader */
typedef struct idatrd { const vg_reader *c; const pwalk *w; } idatrd;
static int idat_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const idatrd *s = ctx;
    const pwalk *w = s->w;
    unsigned char *o = buf;
    if (at > w->S || n > w->S - at) return VG_ERR;
    uint64_t lo = 0, hi = w->n;
    while (hi - lo > 1) { uint64_t mid = (lo + hi) / 2; if (w->off[mid] <= at) lo = mid; else hi = mid; }
    while (n) {
        if (lo >= w->n) return VG_ERR;
        uint64_t in = at - w->off[lo];
        size_t k = w->len[lo] - in < n ? (size_t)(w->len[lo] - in) : n;
        if (k && rd(s->c, w->pos[lo] + in, o, k) != VG_OK) return VG_ERR;
        o += k; at += k; n -= k;
        ++lo;
    }
    return VG_OK;
}

static int zhead_ok(const unsigned char z[2])
{
    return (z[0] & 0x0f) == 8 && (z[0] >> 4) <= 7 && ((unsigned)z[0] * 256u + z[1]) % 31u == 0 && !(z[1] & 0x20);
}

/* the stream's inflated bytes, counted (list needs them: no header says) */
static int inflated_size(const vg_reader *joined, uint64_t S, uint64_t *usize, char *err, size_t errlen)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) { seterr(err, errlen, "png: out of memory"); return VG_ERR; }
    unsigned char *in = malloc(65536), *out = malloc(65536);
    int rc = VG_ERR, r = Z_OK;
    uint64_t at = 2;
    *usize = 0;
    if (!in || !out) { seterr(err, errlen, "png: out of memory"); goto done; }
    while (r != Z_STREAM_END) {
        if (z.avail_in == 0) {
            if (at >= S) { seterr(err, errlen, "png: its zlib stream ends early"); goto done; }
            size_t k = S - at < 65536 ? (size_t)(S - at) : 65536;
            if (rd(joined, at, in, k) != VG_OK) { seterr(err, errlen, "png: it does not read"); goto done; }
            z.next_in = in; z.avail_in = (uInt)k; at += k;
        }
        z.next_out = out; z.avail_out = 65536;
        r = inflate(&z, Z_NO_FLUSH);
        if (r != Z_OK && r != Z_STREAM_END) { seterr(err, errlen, "png: its zlib stream does not inflate"); goto done; }
        *usize += 65536 - z.avail_out;
        if (*usize > S * 1032 + 258) { seterr(err, errlen, "png: its stream inflates past deflate's most"); goto done; }
    }
    rc = VG_OK;
done:
    inflateEnd(&z);
    free(in);
    free(out);
    return rc;
}

static int png_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pwalk w;
    if (walk(c, &w, err, errlen) != VG_OK) return VG_ERR;
    idatrd s = { c, &w };
    vg_reader joined = { &s, w.S, idat_read };
    unsigned char z[2];
    uint64_t usize = 0;
    int rc = VG_ERR;
    if (rd(&joined, 0, z, 2) != VG_OK || !zhead_ok(z)) { seterr(err, errlen, "png: its image data is no zlib stream PNG allows"); goto done; }
    if (inflated_size(&joined, w.S, &usize, err, errlen) != VG_OK) goto done;
    {
        vg_extent x = { w.first, usize };
        vg_member m = { "pixels", usize, VG_FILE, VG_IN_CONTENT, NULL, usize ? 1 : 0, &x };
        rc = fn(user, &m) == VG_ERR ? VG_ERR : VG_OK;
        if (rc != VG_OK) seterr(err, errlen, "png: the listing was refused");
    }
done:
    pwalk_free(&w);
    return rc;
}

/* ---- the record's index -------------------------------------------------------------------------------------------- */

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
static void vb_u8(vbuf *b, unsigned v) { unsigned char c = (unsigned char)v; vb_put(b, &c, 1); }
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

typedef struct pindex {
    uint64_t container_size, content_size, index_at, index_n;
    uint64_t first, suffix_n, S, used, usize, unit_n, n, ncp;
    uint32_t *len;
    vgd_checkpoint *cp;
    /* derived */
    uint64_t unit_at, crc_rec, last_end;
    uint64_t *off;
} pindex;

static void free_index(pindex *x) { free(x->len); free(x->cp); free(x->off); x->len = NULL; x->cp = NULL; x->off = NULL; }

#define UNIT_AT 2ull                   /* the unit follows the zlib header in the record */

static void put_index(vbuf *b, const pindex *x)
{
    size_t start = b->n;
    vb_v(b, x->first); vb_v(b, x->suffix_n); vb_v(b, x->S); vb_v(b, x->used); vb_v(b, x->usize); vb_v(b, x->unit_n); vb_v(b, x->n);
    for (uint64_t k = 0; k < x->n; ++k) vb_v(b, x->len[k]);
    vb_v(b, x->ncp);
    vgd_checkpoint prev = { 0, 0, (UNIT_AT + 1) * 8, 0, 0, 0, 0 };
    for (uint64_t k = 0; k < x->ncp; ++k) {
        const vgd_checkpoint *c = &x->cp[k];
        vb_v(b, c->obit - prev.obit); vb_v(b, c->cpos - prev.cpos); vb_v(b, c->rbit - prev.rbit);
        vb_v(b, c->mode == VGD_IN_DYNAMIC ? c->rbit - c->hbit : 0);
        vb_u8(b, (unsigned)(c->mode | c->final << 2)); vb_u8(b, c->partial);
        prev = *c;
    }
    unsigned char t[TRAILER];
    memcpy(t, MAGIC, 8);
    wr64(t + 8, x->container_size); wr64(t + 16, x->content_size); wr64(t + 24, x->index_at); wr64(t + 32, b->n - start);
    vb_put(b, t, TRAILER);
}

static int read_trailer(const vg_reader *record, pindex *x, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    memset(x, 0, sizeof *x);
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "png: the record is not a PNG 1 record"); return VG_ERR;
    }
    x->container_size = rd64(t + 8); x->content_size = rd64(t + 16); x->index_at = rd64(t + 24); x->index_n = rd64(t + 32);
    if (x->index_at > record->size - TRAILER || x->index_n != record->size - TRAILER - x->index_at) {
        seterr(err, errlen, "png: the record's index does not fit it"); return VG_ERR;
    }
    return VG_OK;
}

/* the index, every number checked against the others and the sizes before an encoder uses it */
static int load_index(const vg_reader *record, uint64_t content_size, pindex *x, char *err, size_t errlen)
{
    if (read_trailer(record, x, err, errlen) != VG_OK) return VG_ERR;
    if (x->content_size != content_size) { seterr(err, errlen, "png: the content is not the size its record says"); return VG_ERR; }
    unsigned char *b = malloc(x->index_n ? (size_t)x->index_n : 1);
    if (!b || rd(record, x->index_at, b, (size_t)x->index_n) != VG_OK) { free(b); seterr(err, errlen, "png: the record's index does not read"); return VG_ERR; }
    size_t i = 0, n = (size_t)x->index_n;
    int bad = iv(b, n, &i, &x->first) || iv(b, n, &i, &x->suffix_n) || iv(b, n, &i, &x->S) || iv(b, n, &i, &x->used) ||
              iv(b, n, &i, &x->usize) || iv(b, n, &i, &x->unit_n) || iv(b, n, &i, &x->n);
    if (!bad) bad = x->n == 0 || x->n > PNG_MAX_CHUNKS || x->n > n || x->S < 8 || x->used == 0 || x->used > x->S - 2 ||
                    x->unit_n < 1 || x->usize > x->S * 1032 + 258 || x->first < 8 + 25;
    if (!bad) {
        x->len = calloc((size_t)x->n, sizeof *x->len);
        x->off = calloc((size_t)x->n, sizeof *x->off);
        if (!x->len || !x->off) { free(b); seterr(err, errlen, "png: out of memory"); return VG_ERR; }
    }
    uint64_t sum = 0, span = 0;
    for (uint64_t k = 0; !bad && k < x->n; ++k) {
        uint64_t l;
        if (iv(b, n, &i, &l) || l > 0xffffffffu) { bad = 1; break; }
        x->len[k] = (uint32_t)l; x->off[k] = sum; sum += l; span += 12 + l;
    }
    if (!bad && (sum != x->S || iv(b, n, &i, &x->ncp) || x->ncp > n / 6 + 1)) bad = 1;
    if (!bad) { x->cp = calloc(x->ncp ? (size_t)x->ncp : 1, sizeof *x->cp); if (!x->cp) { free(b); seterr(err, errlen, "png: out of memory"); return VG_ERR; } }
    x->unit_at = UNIT_AT;
    uint64_t body_end = UNIT_AT + x->unit_n;
    vgd_checkpoint prev = { 0, 0, (UNIT_AT + 1) * 8, 0, 0, 0, 0 };
    for (uint64_t j = 0; !bad && j < x->ncp; ++j) {
        vgd_checkpoint *c = &x->cp[j];
        uint64_t dob, dcp, drb, hback;
        if (iv(b, n, &i, &dob) || iv(b, n, &i, &dcp) || iv(b, n, &i, &drb) || iv(b, n, &i, &hback) || i + 2 > n) { bad = 1; break; }
        c->obit = prev.obit + dob; c->cpos = prev.cpos + dcp; c->rbit = prev.rbit + drb;
        if (c->obit < prev.obit || c->cpos < prev.cpos || c->rbit < prev.rbit || c->obit / 8 >= x->used || c->cpos > x->usize || c->rbit / 8 >= body_end) { bad = 1; break; }
        c->mode = b[i] & 3; c->final = (b[i] >> 2) & 1; c->partial = b[i + 1];
        int extra = b[i] >> 3;
        i += 2;
        c->hbit = c->mode == VGD_IN_DYNAMIC ? c->rbit - hback : 0;
        if (extra || c->mode > VGD_IN_DYNAMIC || (c->partial >> (c->obit & 7)) != 0 ||
            (c->mode == VGD_IN_DYNAMIC && (hback == 0 || hback > c->rbit - (UNIT_AT + 1) * 8)) || (c->mode != VGD_IN_DYNAMIC && hback) ||
            (j == 0 && (dob || dcp || drb || c->mode != VGD_AT_BLOCK)) || (j > 0 && (dob == 0 || drb == 0))) { bad = 1; break; }
        prev = *c;
    }
    free(b);
    if (!bad) {
        x->crc_rec = body_end;
        x->last_end = x->first + span;
        if (i != n || x->crc_rec + 4 * x->n != x->index_at || x->last_end > x->container_size ||
            x->suffix_n != x->container_size - x->last_end || x->content_size != x->first + x->usize + x->suffix_n) bad = 1;
    }
    if (bad) { seterr(err, errlen, "png: the record's index is not consistent"); return VG_ERR; }
    return VG_OK;
}

/* ---- the encoder --------------------------------------------------------------------------------------------------- */

typedef struct penc {
    pindex x;
    const vg_reader *content, *record;
    vgu_cursor *cur;
    int open;
    unsigned char zh[2];
} penc;

static void penc_free(penc *e)
{
    if (!e) return;
    free_index(&e->x);
    vgu_cursor_free(e->cur);
    free(e);
}

static penc *penc_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    penc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "png: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    if (load_index(record, content->size, &e->x, err, errlen) != VG_OK) { penc_free(e); return NULL; }
    if (rd(record, 0, e->zh, 2) != VG_OK || !zhead_ok(e->zh)) { penc_free(e); seterr(err, errlen, "png: the record's zlib header is not one"); return NULL; }
    e->cur = vgu_cursor_new();
    if (!e->cur) { penc_free(e); seterr(err, errlen, "png: out of memory"); return NULL; }
    char why[512];
    if (vgu_check(e->cur, record, e->x.unit_at, e->x.unit_at + e->x.unit_n, why, sizeof why) != VG_OK) {
        seterr(err, errlen, "png: %s", why);
        penc_free(e);
        return NULL;
    }
    return e;
}

/* bytes [off, off + n) of the joined IDAT data: the zlib header from the record, the rest from the unit */
static int stream_read(penc *e, uint64_t off, unsigned char *o, size_t n, char *err, size_t errlen)
{
    while (n && off < 2) { *o++ = e->zh[off++]; --n; }
    if (!n) return VG_OK;
    if (!e->open) {
        vgu_unit u = { e->x.unit_at, e->x.unit_at + e->x.unit_n, e->x.first, e->x.usize, 0, e->x.S - 2, e->x.used, e->x.cp, (size_t)e->x.ncp };
        if (vgu_cursor_open(e->cur, e->content, e->record, &u, err, errlen) != VG_OK) return VG_ERR;
        e->open = 1;
    }
    return vgu_cursor_read(e->cur, off - 2, o, n, err, errlen);
}

static int penc_read(penc *e, uint64_t at, unsigned char *o, size_t n, char *err, size_t errlen)
{
    pindex *x = &e->x;
    if (at > x->container_size || n > x->container_size - at) { seterr(err, errlen, "png: a read past the file's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at < x->first) {                                     /* before the image data: the content's own bytes */
            k = x->first - at < n ? (size_t)(x->first - at) : n;
            if (rd(e->content, at, o, k) != VG_OK) { seterr(err, errlen, "png: the content does not read"); return VG_ERR; }
        } else if (at >= x->last_end) {                          /* after it */
            k = n;
            if (rd(e->content, x->first + x->usize + (at - x->last_end), o, k) != VG_OK) { seterr(err, errlen, "png: the content does not read"); return VG_ERR; }
        } else {                                                 /* an IDAT chunk: length, type, data, CRC */
            uint64_t lo = 0, hi = x->n, rel = at - x->first;
            while (hi - lo > 1) { uint64_t mid = (lo + hi) / 2; if (x->off[mid] + 12 * mid <= rel) lo = mid; else hi = mid; }
            uint64_t c_at = x->first + x->off[lo] + 12 * lo, in = at - c_at, len = x->len[lo];
            if (in < 8) {
                unsigned char h[8];
                wbe32(h, x->len[lo]);
                memcpy(h + 4, "IDAT", 4);
                k = 8 - in < n ? (size_t)(8 - in) : n;
                memcpy(o, h + in, k);
            } else if (in < 8 + len) {
                k = 8 + len - in < n ? (size_t)(8 + len - in) : n;
                if (stream_read(e, x->off[lo] + (in - 8), o, k, err, errlen) != VG_OK) return VG_ERR;
            } else {
                k = 12 + len - in < n ? (size_t)(12 + len - in) : n;
                if (rd(e->record, x->crc_rec + 4 * lo + (in - 8 - len), o, k) != VG_OK) { seterr(err, errlen, "png: the record does not read"); return VG_ERR; }
            }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* ---- decode -------------------------------------------------------------------------------------------------------- */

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

typedef struct cplist { vgd_checkpoint *p; uint64_t n, cap; } cplist;
static int cp_push(void *user, const vgd_checkpoint *cp)
{
    cplist *l = user;
    if (l->n == l->cap) {
        uint64_t cap = l->cap ? l->cap * 2 : 256;
        vgd_checkpoint *q = realloc(l->p, (size_t)cap * sizeof *q);
        if (!q) return VG_ERR;
        l->p = q;
        l->cap = cap;
    }
    l->p[l->n++] = *cp;
    return VG_OK;
}

typedef struct counted { vg_writer *w; uint64_t n; } counted;
static int counted_write(void *ctx, const void *b, size_t n)
{
    counted *c = ctx;
    if (c->w->write(c->w->ctx, b, n) != VG_OK) return VG_ERR;
    c->n += n;
    return VG_OK;
}

static int copy_out(const vg_reader *r, uint64_t at, uint64_t n, vg_writer *w, unsigned char *buf)
{
    while (n) {
        size_t k = n < BUFN ? (size_t)n : BUFN;
        if (rd(r, at, buf, k) != VG_OK || w->write(w->ctx, buf, k) != VG_OK) return VG_ERR;
        at += k;
        n -= k;
    }
    return VG_OK;
}

static int png_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    pwalk w;
    if (walk(c, &w, err, errlen) != VG_OK) return VG_ERR;
    counted cc = { content_out, 0 }, rc_ = { record_out, 0 };
    vg_writer content_w = { &cc, counted_write }, record_w = { &rc_, counted_write };
    idatrd s = { c, &w };
    vg_reader joined = { &s, w.S, idat_read };
    int rc = VG_ERR;
    cplist cps = { 0 };
    unsigned char *buf = malloc(BUFN);
    vgz_search *zs = vgz_search_new_flags(VGZ_END_FLUSH | VGZ_OLD_ZLIB);
    vbuf ix = { 0 };
    pindex x = { 0 }, back = { 0 };
    unsigned char z[2];
    if (!buf || !zs) { seterr(err, errlen, "png: out of memory"); goto done; }
    if (rd(&joined, 0, z, 2) != VG_OK || !zhead_ok(z)) { seterr(err, errlen, "png: its image data is no zlib stream PNG allows"); goto done; }
    /* content: the bytes before the image data, its inflated bytes, the bytes after it */
    if (copy_out(c, 0, w.first, &content_w, buf) != VG_OK) { seterr(err, errlen, "png: the content cannot be written"); goto done; }
    if (record_w.write(record_w.ctx, z, 2) != VG_OK) { seterr(err, errlen, "png: the record cannot be written"); goto done; }
    {
        vgu_decode_args a = { &joined, 2, w.S - 2, w.S * 1032 + 258, NULL, 0, &content_w, &record_w, rc_.n, cp_push, &cps, zs, NULL, NULL };
        vgu_decode_result res;
        char why[512];
        if (vgu_decode(&a, &res, why, sizeof why) != VG_OK) { seterr(err, errlen, "png: its image data: %s", why); goto done; }
        if (res.used == 0 || res.used > w.S - 2 || res.record_end != rc_.n || cc.n != w.first + res.produced) {
            seterr(err, errlen, "png: its image data does not read again as it did"); goto done;
        }
        x.used = res.used; x.usize = res.produced; x.unit_n = rc_.n - UNIT_AT;
    }
    if (copy_out(c, w.last_end, c->size - w.last_end, &content_w, buf) != VG_OK) { seterr(err, errlen, "png: the content cannot be written"); goto done; }
    for (uint64_t k = 0; k < w.n; ++k) {
        unsigned char q[4];
        wbe32(q, w.crc[k]);
        if (record_w.write(record_w.ctx, q, 4) != VG_OK) { seterr(err, errlen, "png: the record cannot be written"); goto done; }
    }
    x.container_size = c->size; x.content_size = cc.n; x.index_at = rc_.n;
    x.first = w.first; x.suffix_n = c->size - w.last_end; x.S = w.S; x.n = w.n; x.len = w.len; x.ncp = cps.n; x.cp = cps.p;
    put_index(&ix, &x);
    x.len = NULL; x.cp = NULL;                                 /* (the walk's and the list's: freed below) */
    if (ix.oom) { seterr(err, errlen, "png: out of memory"); goto done; }
    if (record_w.write(record_w.ctx, ix.p, ix.n) != VG_OK) { seterr(err, errlen, "png: the record cannot be written"); goto done; }
    /* the index read back as an encoder reads it must say exactly what was written */
    {
        memspan ms = { ix.p, x.index_at, ix.n };
        vg_reader back_r = { &ms, x.index_at + ix.n, memspan_read };
        if (load_index(&back_r, cc.n, &back, err, errlen) != VG_OK) goto done;
        int same = back.first == w.first && back.last_end == w.last_end && back.S == w.S && back.n == w.n && back.ncp == cps.n &&
                   back.used == x.used && back.usize == x.usize && back.unit_n == x.unit_n && back.crc_rec == x.index_at - 4 * w.n;
        for (uint64_t k = 0; same && k < w.n; ++k) same = back.len[k] == w.len[k] && back.off[k] == w.off[k];
        if (!same) { seterr(err, errlen, "png: the record's index does not read back as written"); goto done; }
    }
    rc = VG_OK;
done:
    free(buf);
    free(ix.p);
    free(cps.p);
    free_index(&back);
    vgz_search_free(zs);
    pwalk_free(&w);
    return rc;
}

static uint64_t png_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    pindex x;
    if (read_trailer(record, &x, err, errlen) != VG_OK) return UINT64_MAX;
    if (x.content_size != content->size) { seterr(err, errlen, "png: the content is not the size its record says"); return UINT64_MAX; }
    return x.container_size;
}

static void *png_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return penc_open(content, record, err, errlen);
}

static int png_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return penc_read(h, at, buf, n, err, errlen);
}

static void png_encoder_close(void *h) { penc_free(h); }

const vg_plugin vg_plugin_png = {
    VG_PLUGIN_ABI, "PNG", 1,
    "PNG image: its pixels as they lie before compression (the IDAT run's zlib stream inflated), every other chunk as it "
    "is; deflate made again by zlib where it can be (the zlib family), else 7-Zip's emulation, the model or its tokens",
    png_recognise, png_list, png_decode, png_encoded_size, png_encoder_open, png_encode, png_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
