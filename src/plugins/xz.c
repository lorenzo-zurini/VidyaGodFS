/* xz.c - the XZ format plugin, version 1 (vgplugin.h): .xz files (one stream or several, with stream padding), their
 * content the decoded bytes of all their blocks as one file ("data"). It reads no side inputs.
 *
 * THE FORMAT. A stream is a 12-byte header (magic FD 37 7A 58 5A 00, two flag bytes naming the check, their CRC-32),
 * BLOCKS, an index and a 12-byte footer; streams may follow each other with zero padding between. A block is a header (its
 * size, flags, optional compressed and uncompressed sizes, the filter chain, padding, a CRC-32), its compressed data,
 * zero padding to 4 bytes and its check. This plugin reads blocks whose filter chain is LZMA2 alone (what xz writes
 * unless told otherwise); a file with any other block is refused (its blocks would need BCJ or delta, not built in).
 *
 * Every byte that is not a block's LZMA2 data (stream headers and footers, block headers, padding, checks, indexes,
 * whatever follows the last stream) is LAYOUT, kept as it is in the record: a few dozen bytes per block. Each block's
 * LZMA2 data is a UNIT: MADE when liblzma 5.4.5 (third_party/xz545, vendored, symbols renamed) makes it again from the
 * block's decoded bytes at one of xz's presets whose dictionary is the block's (0-9, normal or extreme: 6 first, xz's
 * default, single-threaded or not: a block's data is the same), else RAW (its bytes in the record).
 *
 * The record keeps a CRC-32 of every 1 MiB of a made unit's data; the encoder gives no byte of a segment until it has made
 * the whole segment and its CRC is the record's, so a liblzma that made other bytes is refused there, never wrong bytes.
 *
 * RECORD: the layout and the raw units' bytes, in file order; then the INDEX, all varints: the number of units, per unit
 * the layout bytes before it, its data's bytes, its decoded bytes, its kind (0 raw, 1 made), its preset (made: 0-9, +16
 * when extreme) and dictionary properties byte, and (made) its segment CRCs; then the layout bytes after the last unit;
 * then a 40-byte trailer: "VGXZREC1", the file's size, the content's size, where the index begins and how long it is.
 *
 * LIST and DECODE both walk the file first, inflating every block once to find where its data ends (its header need not
 * say) and its decoded size. DECODE then tries the presets per block: each try makes the block's data again from its
 * decoded bytes (inflated again) and compares as it goes, stopping at the first difference. The ENCODER makes a made
 * unit's data from its start, forward (a read before what it has made starts it again).
 *
 * Bounds: at most 2^24 blocks; a block's decoded bytes at most 2^46. Recognised: the stream magic and its header's CRC.
 */
#include "xz545/xz545_names.h"
#include "xz545/api/lzma.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define TRAILER 40
#define BUFN (1u << 20)
#define SEG (1u << 20)
#define MAX_UNITS (1u << 24)
static const unsigned char MAGIC[8] = { 'V', 'G', 'X', 'Z', 'R', 'E', 'C', '1' };
static const unsigned char XZ_MAGIC[6] = { 0xFD, '7', 'z', 'X', 'Z', 0 };
static const unsigned CHECK_SIZE[16] = { 0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64 };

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

/* an xz VLI from p[0, n) at *i */
static int xvli(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int k = 0; k < 9; ++k) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        *v |= (uint64_t)(b & 0x7f) << (7 * k);
        if (!(b & 0x80)) return (b == 0 && k > 0) ? -1 : 0;
    }
    return -1;
}

static uint32_t dict_of(unsigned props) { return props == 40 ? 0xFFFFFFFFu : (uint32_t)(2 | (props & 1)) << (props / 2 + 11); }

/* ---- the walk ------------------------------------------------------------------------------------------------------- */

typedef struct xunit { uint64_t at, n, usize; unsigned props; } xunit;
typedef struct xwalk { xunit *u; uint64_t n, cap, content_size; } xwalk;

static void xwalk_free(xwalk *w) { free(w->u); memset(w, 0, sizeof *w); }

/* LZMA2 data at `at` with dictionary props: its length and decoded size (out: its bytes as they come, or NULL) */
typedef int (*sink_fn)(void *user, const unsigned char *p, size_t n);
static int lzma2_inflate(const vg_reader *c, uint64_t at, uint64_t limit, unsigned props, unsigned char *in, unsigned char *out,
                         sink_fn sink, void *user, uint64_t *used, uint64_t *usize)
{
    lzma_options_lzma o;
    memset(&o, 0, sizeof o);
    o.dict_size = dict_of(props) < LZMA_DICT_SIZE_MIN ? LZMA_DICT_SIZE_MIN : dict_of(props);
    lzma_filter f[2] = { { LZMA_FILTER_LZMA2, &o }, { LZMA_VLI_UNKNOWN, NULL } };
    lzma_stream z = LZMA_STREAM_INIT;
    if (lzma_raw_decoder(&z, f) != LZMA_OK) return -1;
    uint64_t pos = at, end = limit;
    int rc = -1;
    for (;;) {
        if (z.avail_in == 0 && pos < end) {
            size_t k = end - pos < BUFN ? (size_t)(end - pos) : BUFN;
            if (rd(c, pos, in, k) != VG_OK) break;
            z.next_in = in;
            z.avail_in = k;
            pos += k;
        }
        z.next_out = out;
        z.avail_out = BUFN;
        lzma_ret r = lzma_code(&z, LZMA_RUN);
        size_t made = BUFN - z.avail_out;
        if (made && sink && sink(user, out, made) != 0) break;
        if (r == LZMA_STREAM_END) { *used = z.total_in; *usize = z.total_out; rc = 0; break; }
        if (r != LZMA_OK) break;
        if (z.avail_in == 0 && pos >= end && made == 0) break;
        if (z.total_out > (1ull << 46)) break;
    }
    lzma_end(&z);
    return rc;
}

static int stream_head_ok(const unsigned char *h) { return memcmp(h, XZ_MAGIC, 6) == 0 && h[6] == 0 && !(h[7] & 0xf0) && crc32(0, h + 6, 2) == rd32(h + 8); }

/* the file's blocks; *end_at: where the last stream (and its padding) ends. -1 with err set: refused. */
static int walk(const vg_reader *c, xwalk *w, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    unsigned char *in = malloc(BUFN), *out = malloc(BUFN), h[1024];
    if (!in || !out) { free(in); free(out); seterr(err, errlen, "xz: out of memory"); return VG_ERR; }
    uint64_t pos = 0, total = 0;
    int rc = VG_OK, streams = 0;
    while (pos < c->size && rc == VG_OK) {
        if (c->size - pos < 24 || rd(c, pos, h, 12) != VG_OK || !stream_head_ok(h)) {
            if (!streams) { seterr(err, errlen, "xz: not an xz stream"); rc = VG_ERR; }
            break;
        }
        unsigned csize = CHECK_SIZE[h[7] & 15];
        unsigned char h0[12];
        memcpy(h0, h, 12);
        uint64_t p = pos + 12, first_unit = w->n;
        int ok = 1;
        for (;;) {
            unsigned char b;
            if (rd(c, p, &b, 1) != VG_OK) { ok = 0; break; }
            if (b == 0) break;   /* the index */
            size_t hs = ((size_t)b + 1) * 4;
            if (rd(c, p, h, hs) != VG_OK || crc32(0, h, (uInt)(hs - 4)) != rd32(h + hs - 4)) { ok = 0; break; }
            unsigned fl = h[1];
            size_t i = 2;
            uint64_t hc = 0, hu = 0, id, ps;
            if ((fl & 0x3c) || (fl & 3) != 0) { ok = -1; break; }   /* reserved bits, or more than one filter */
            if ((fl & 0x40) && xvli(h, hs - 4, &i, &hc)) { ok = 0; break; }
            if ((fl & 0x80) && xvli(h, hs - 4, &i, &hu)) { ok = 0; break; }
            if (xvli(h, hs - 4, &i, &id) || xvli(h, hs - 4, &i, &ps)) { ok = 0; break; }
            if (id != 0x21 || ps != 1 || i >= hs - 4 || h[i] > 40) { ok = -1; break; }
            unsigned props = h[i++];
            for (; i < hs - 4; ++i) if (h[i]) { ok = 0; break; }
            if (!ok) break;
            uint64_t dat = p + hs, used, usize;
            if (lzma2_inflate(c, dat, c->size, props, in, out, NULL, NULL, &used, &usize) != 0 ||
                ((fl & 0x40) && hc != used) || ((fl & 0x80) && hu != usize)) { ok = 0; break; }
            if (w->n == MAX_UNITS) { ok = 0; break; }
            if (w->n == w->cap) {
                uint64_t cap = w->cap ? w->cap * 2 : 64;
                xunit *q = realloc(w->u, (size_t)cap * sizeof *q);
                if (!q) { ok = 0; break; }
                w->u = q;
                w->cap = cap;
            }
            xunit *u = &w->u[w->n++];
            u->at = dat; u->n = used; u->usize = usize; u->props = props;
            total += usize;
            p = dat + used;
            p += (4 - (used & 3)) & 3;
            p += csize;
            if (p > c->size) { ok = 0; break; }
        }
        if (ok == -1) { seterr(err, errlen, "xz: a block whose filters are not LZMA2 alone"); rc = VG_ERR; break; }
        if (ok == 1) {
            /* the index (its indicator byte is at p), then the footer: the footer's backward size is the index's */
            ok = 0;
            uint64_t bound = (w->n - first_unit) * 18 + 24;
            for (uint64_t is = 8; is <= bound && p + is + 12 <= c->size; is += 4) {
                unsigned char ft[12];
                if (rd(c, p + is, ft, 12) != VG_OK) break;
                if (ft[10] == 'Y' && ft[11] == 'Z' && crc32(0, ft + 4, 6) == rd32(ft) && ((uint64_t)rd32(ft + 4) + 1) * 4 == is &&
                    ft[8] == h0[6] && ft[9] == h0[7]) {
                    p += is + 12;
                    ok = 1;
                    break;
                }
            }
        }
        if (!ok) {
            if (!streams) { seterr(err, errlen, "xz: its first stream does not read"); rc = VG_ERR; }
            break;
        }
        ++streams;
        /* stream padding before another stream */
        uint64_t z = p;
        unsigned char zb[4];
        while (z + 4 <= c->size && rd(c, z, zb, 4) == VG_OK && rd32(zb) == 0) z += 4;
        if (z < c->size && z + 12 <= c->size && rd(c, z, h, 12) == VG_OK && stream_head_ok(h)) pos = z; else pos = c->size;
    }
    free(in);
    free(out);
    if (rc != VG_OK) { xwalk_free(w); return VG_ERR; }
    w->content_size = total;
    return VG_OK;
}

static int xz_recognise(const vg_reader *c)
{
    unsigned char h[12];
    return c->size >= 32 && c->read(c->ctx, 0, h, 12) == VG_OK && stream_head_ok(h);
}

static int xz_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!xz_recognise(c)) { seterr(err, errlen, "xz: not an xz file"); return VG_ERR; }
    xwalk w;
    if (walk(c, &w, err, errlen) != VG_OK) return VG_ERR;
    vg_extent x = { 0, w.content_size };
    vg_member m = { "data", w.content_size, VG_FILE, VG_IN_CONTENT, NULL, w.content_size ? 1 : 0, &x };
    xwalk_free(&w);
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "xz: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

/* ---- the encoder of one unit ---------------------------------------------------------------------------------------- */

static int preset_encoder(lzma_stream *z, unsigned preset, unsigned props)
{
    lzma_options_lzma o;
    if (lzma_lzma_preset(&o, (preset & 15) | (preset & 16 ? LZMA_PRESET_EXTREME : 0))) return -1;
    (void)props;
    lzma_filter f[2] = { { LZMA_FILTER_LZMA2, &o }, { LZMA_VLI_UNKNOWN, NULL } };
    *z = (lzma_stream)LZMA_STREAM_INIT;
    return lzma_raw_encoder(z, f) == LZMA_OK ? 0 : -1;
}

/* the presets whose dictionary is props's, xz's default first */
static int presets_for(unsigned props, unsigned *out)
{
    static const unsigned ORDER[10] = { 6, 9, 5, 7, 8, 4, 3, 2, 1, 0 };
    int n = 0;
    for (int i = 0; i < 10; ++i) {
        lzma_options_lzma o;
        if (lzma_lzma_preset(&o, ORDER[i])) continue;
        if (o.dict_size != dict_of(props)) continue;
        out[n++] = ORDER[i];
        out[n++] = ORDER[i] | 16;
    }
    return n;
}

/* ---- the index ------------------------------------------------------------------------------------------------------ */

typedef struct ux {
    uint64_t gap, at, n, usize, content_at, gap_rec, raw_rec, crc_first;
    unsigned made, preset, props;
} ux;
typedef struct xindex {
    uint64_t container_size, content_size, index_at, index_n, n, last_gap, last_gap_at, last_gap_rec;
    ux *u;
    uint32_t *crc;
    uint64_t ncrc;
} xindex;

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

static void put_index(vbuf *b, const ux *u, uint64_t n, const uint32_t *crc, uint64_t last_gap, uint64_t container_size,
                      uint64_t content_size, uint64_t index_at)
{
    size_t start = b->n;
    vb_v(b, n);
    for (uint64_t i = 0; i < n; ++i) {
        vb_v(b, u[i].gap); vb_v(b, u[i].n); vb_v(b, u[i].usize); vb_v(b, u[i].made); vb_v(b, u[i].preset); vb_v(b, u[i].props);
        if (u[i].made) for (uint64_t k = 0; k < (u[i].n + SEG - 1) / SEG; ++k) vb_v(b, crc[u[i].crc_first + k]);
    }
    vb_v(b, last_gap);
    unsigned char t[TRAILER];
    memcpy(t, MAGIC, 8);
    wr64(t + 8, container_size); wr64(t + 16, content_size); wr64(t + 24, index_at); wr64(t + 32, b->n - start);
    vb_put(b, t, TRAILER);
}

static int read_trailer(const vg_reader *record, xindex *x, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    memset(x, 0, sizeof *x);
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "xz: the record is not an XZ 1 record"); return VG_ERR;
    }
    x->container_size = rd64(t + 8); x->content_size = rd64(t + 16); x->index_at = rd64(t + 24); x->index_n = rd64(t + 32);
    if (x->index_at > record->size - TRAILER || x->index_n != record->size - TRAILER - x->index_at) {
        seterr(err, errlen, "xz: the record's index does not fit it"); return VG_ERR;
    }
    return VG_OK;
}

static void free_index(xindex *x) { free(x->u); free(x->crc); x->u = NULL; x->crc = NULL; }

static int load_index(const vg_reader *record, uint64_t content_size, xindex *x, char *err, size_t errlen)
{
    if (read_trailer(record, x, err, errlen) != VG_OK) return VG_ERR;
    if (x->content_size != content_size) { seterr(err, errlen, "xz: the content is not the size its record says"); return VG_ERR; }
    unsigned char *p = malloc(x->index_n ? (size_t)x->index_n : 1);
    if (!p || rd(record, x->index_at, p, (size_t)x->index_n) != VG_OK) { free(p); seterr(err, errlen, "xz: the record's index does not read"); return VG_ERR; }
    size_t i = 0, n = (size_t)x->index_n;
    uint64_t nu;
    int bad = iv(p, n, &i, &nu) || nu > n / 6 || nu > MAX_UNITS;
    if (!bad) {
        x->u = calloc(nu ? (size_t)nu : 1, sizeof *x->u);
        x->crc = calloc(n + 1, sizeof *x->crc);
        if (!x->u || !x->crc) { free(p); seterr(err, errlen, "xz: out of memory"); return VG_ERR; }
        x->n = nu;
    }
    uint64_t at = 0, cat = 0, rat = 0, nc = 0;
    for (uint64_t k = 0; !bad && k < nu; ++k) {
        ux *u = &x->u[k];
        uint64_t made, preset, props;
        if (iv(p, n, &i, &u->gap) || iv(p, n, &i, &u->n) || iv(p, n, &i, &u->usize) || iv(p, n, &i, &made) || iv(p, n, &i, &preset) ||
            iv(p, n, &i, &props) || made > 1 || preset > 31 || (preset & 15) > 9 || props > 40 || u->n == 0) { bad = 1; break; }
        u->made = (unsigned)made; u->preset = (unsigned)preset; u->props = (unsigned)props;
        u->gap_rec = rat;
        if (addto(&rat, u->gap, x->index_at) || addto(&at, u->gap, x->container_size)) { bad = 1; break; }
        u->at = at;
        u->content_at = cat;
        if (addto(&at, u->n, x->container_size) || addto(&cat, u->usize, x->content_size)) { bad = 1; break; }
        if (!made) { u->raw_rec = rat; if (addto(&rat, u->n, x->index_at)) bad = 1; continue; }
        uint64_t segs = (u->n + SEG - 1) / SEG;
        if (segs > n - nc) { bad = 1; break; }
        u->crc_first = nc;
        for (uint64_t s = 0; s < segs; ++s) {
            uint64_t v;
            if (iv(p, n, &i, &v) || v > 0xffffffffu) { bad = 1; break; }
            x->crc[nc++] = (uint32_t)v;
        }
    }
    if (!bad && iv(p, n, &i, &x->last_gap)) bad = 1;
    free(p);
    if (!bad) {
        x->ncrc = nc;
        x->last_gap_at = at;
        x->last_gap_rec = rat;
        if (i != n || cat != x->content_size || addto(&rat, x->last_gap, x->index_at) || rat != x->index_at ||
            addto(&at, x->last_gap, x->container_size) || at != x->container_size) bad = 1;
    }
    if (bad) { seterr(err, errlen, "xz: the record's index is not consistent"); return VG_ERR; }
    return VG_OK;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

typedef struct xenc {
    xindex x;
    const vg_reader *content, *record;
    lzma_stream z;
    int zon;
    uint64_t unit;            /* the unit z makes (UINT64_MAX: none) */
    uint64_t cpos, opos;      /* content given to it, data it has made */
    unsigned char *in, *seg;  /* seg: the verified segment [seg_at, seg_at + seg_n) of the unit's data */
    uint64_t seg_at, seg_n;
    int seg_ok;
} xenc;

static void xenc_free(xenc *e)
{
    if (!e) return;
    if (e->zon) lzma_end(&e->z);
    free_index(&e->x);
    free(e->in);
    free(e->seg);
    free(e);
}

static xenc *xenc_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    xenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "xz: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->unit = UINT64_MAX;
    if (load_index(record, content->size, &e->x, err, errlen) != VG_OK) { xenc_free(e); return NULL; }
    e->in = malloc(BUFN);
    e->seg = malloc(SEG);
    if (!e->in || !e->seg) { xenc_free(e); seterr(err, errlen, "xz: out of memory"); return NULL; }
    return e;
}

/* the next segment of unit k's data into e->seg (from its start when needed) */
static int next_seg(xenc *e, uint64_t k, uint64_t want_at, char *err, size_t errlen)
{
    const ux *u = &e->x.u[k];
    if (e->unit != k || want_at < e->seg_at) {
        if (e->zon) lzma_end(&e->z);
        e->zon = 0;
        e->unit = UINT64_MAX;
        if (preset_encoder(&e->z, u->preset, u->props) != 0) { seterr(err, errlen, "xz: liblzma does not start (out of memory)"); return VG_ERR; }
        e->zon = 1;
        e->unit = k;
        e->cpos = e->opos = 0;
        e->seg_at = 0;
        e->seg_n = 0;
        e->seg_ok = 0;
    }
    while (!(e->seg_ok && want_at >= e->seg_at && want_at < e->seg_at + e->seg_n)) {
        /* make the segment after the current one */
        uint64_t s_at = e->seg_ok ? e->seg_at + e->seg_n : 0;
        if (e->seg_ok == 0 && e->opos != 0) { seterr(err, errlen, "xz: encoder state lost"); return VG_ERR; }
        uint64_t s_n = u->n - s_at < SEG ? u->n - s_at : SEG;
        size_t got = 0;
        while (got < s_n) {
            if (e->z.avail_in == 0 && e->cpos < u->usize) {
                size_t m = u->usize - e->cpos < BUFN ? (size_t)(u->usize - e->cpos) : BUFN;
                if (rd(e->content, u->content_at + e->cpos, e->in, m) != VG_OK) { seterr(err, errlen, "xz: the content does not read"); return VG_ERR; }
                e->z.next_in = e->in;
                e->z.avail_in = m;
                e->cpos += m;
            }
            e->z.next_out = e->seg + got;
            e->z.avail_out = (size_t)(s_n - got);
            lzma_ret r = lzma_code(&e->z, e->cpos == u->usize && e->z.avail_in == 0 ? LZMA_FINISH : LZMA_RUN);
            got = (size_t)(s_n - e->z.avail_out);
            if (r == LZMA_STREAM_END) break;
            if (r != LZMA_OK) { seterr(err, errlen, "xz: liblzma failed making unit %llu", (unsigned long long)k); e->unit = UINT64_MAX; return VG_ERR; }
        }
        uint64_t idx = s_at / SEG;
        if (got != s_n || (uint32_t)crc32(0, e->seg, (uInt)got) != e->x.crc[u->crc_first + idx]) {
            seterr(err, errlen, "xz: unit %llu's data is not made again (another liblzma?)", (unsigned long long)k);
            e->unit = UINT64_MAX;
            return VG_ERR;
        }
        e->opos += got;
        e->seg_at = s_at;
        e->seg_n = got;
        e->seg_ok = 1;
    }
    return VG_OK;
}

static int xenc_read(xenc *e, uint64_t at, unsigned char *o, size_t n, char *err, size_t errlen)
{
    xindex *x = &e->x;
    if (at > x->container_size || n > x->container_size - at) { seterr(err, errlen, "xz: a read past the file's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at >= x->last_gap_at) {
            k = n;
            if (rd(e->record, x->last_gap_rec + (at - x->last_gap_at), o, k) != VG_OK) { seterr(err, errlen, "xz: the record does not read"); return VG_ERR; }
        } else {
            uint64_t a = 0, b = x->n;
            while (b - a > 1) { uint64_t m = (a + b) / 2; if (x->u[m].at - x->u[m].gap <= at) a = m; else b = m; }
            const ux *u = &x->u[a];
            uint64_t g_at = u->at - u->gap;
            if (at < u->at) {
                k = u->at - at < n ? (size_t)(u->at - at) : n;
                if (rd(e->record, u->gap_rec + (at - g_at), o, k) != VG_OK) { seterr(err, errlen, "xz: the record does not read"); return VG_ERR; }
            } else {
                uint64_t off = at - u->at;
                k = u->n - off < n ? (size_t)(u->n - off) : n;
                if (!u->made) { if (rd(e->record, u->raw_rec + off, o, k) != VG_OK) { seterr(err, errlen, "xz: the record does not read"); return VG_ERR; } }
                else {
                    if (next_seg(e, a, off, err, errlen) != VG_OK) return VG_ERR;
                    uint64_t s_off = off - e->seg_at;
                    if (k > e->seg_n - s_off) k = (size_t)(e->seg_n - s_off);
                    memcpy(o, e->seg + s_off, k);
                }
            }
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

/* one try: an encoder fed the unit's decoded bytes as they come, its output compared with the unit's data */
typedef struct trier {
    const vg_reader *c;
    vg_writer *content;       /* the first pass writes the content too */
    int werr;
    lzma_stream z;
    int zon, ok;
    uint64_t at, n, opos;     /* the unit's data in the file; what the encoder has made */
    unsigned char *obuf, *cmp;
    vbuf *crcs;               /* the segment CRCs, as made */
    uLong scrc;
    uint64_t sfill;
} trier;

static int trier_out(trier *t, size_t made)
{
    /* compare t->obuf[0, made) with the file at t->at + t->opos, and take the segment CRCs */
    if (t->opos + made > t->n) { t->ok = 0; return 0; }
    if (rd(t->c, t->at + t->opos, t->cmp, made) != VG_OK || memcmp(t->cmp, t->obuf, made) != 0) { t->ok = 0; return 0; }
    for (size_t i = 0; i < made;) {
        size_t m = SEG - t->sfill < made - i ? (size_t)(SEG - t->sfill) : made - i;
        t->scrc = crc32(t->scrc, t->obuf + i, (uInt)m);
        t->sfill += m;
        i += m;
        if (t->sfill == SEG) {
            uint32_t v = (uint32_t)t->scrc;
            vb_put(t->crcs, &v, sizeof v);
            t->scrc = crc32(0, NULL, 0);
            t->sfill = 0;
        }
    }
    t->opos += made;
    return 0;
}

static int trier_feed(trier *t, const unsigned char *p, size_t n, int finish)
{
    t->z.next_in = p;
    t->z.avail_in = n;
    for (;;) {
        t->z.next_out = t->obuf;
        t->z.avail_out = BUFN;
        lzma_ret r = lzma_code(&t->z, finish ? LZMA_FINISH : LZMA_RUN);
        size_t made = BUFN - t->z.avail_out;
        if (made) trier_out(t, made);
        if (!t->ok) return 0;
        if (r == LZMA_STREAM_END) return 0;
        if (r != LZMA_OK) { t->ok = 0; return 0; }
        if (!finish && t->z.avail_in == 0 && t->z.avail_out) return 0;
    }
}

static int trier_sink(void *user, const unsigned char *p, size_t n)
{
    trier *t = user;
    if (t->content && t->content->write(t->content->ctx, p, n) != VG_OK) { t->werr = 1; return -1; }
    if (t->ok) trier_feed(t, p, n, 0);
    /* with no content to write, a try that failed need not inflate on */
    return !t->ok && !t->content ? -1 : 0;
}

static int xz_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (!xz_recognise(c)) { seterr(err, errlen, "xz: not an xz file"); return VG_ERR; }
    xwalk w;
    if (walk(c, &w, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    unsigned char *in = malloc(BUFN), *out = malloc(BUFN), *buf = malloc(BUFN);
    trier t;
    memset(&t, 0, sizeof t);
    t.obuf = malloc(BUFN);
    t.cmp = malloc(BUFN);
    ux *U = calloc(w.n ? (size_t)w.n : 1, sizeof *U);
    vbuf crcs = { 0 }, ix = { 0 };
    xindex back = { 0 };
    uint64_t rec_at = 0, cat = 0, pos = 0;
    if (!in || !out || !buf || !t.obuf || !t.cmp || !U) { seterr(err, errlen, "xz: out of memory"); goto done; }
    for (uint64_t i = 0; i < w.n; ++i) {
        const xunit *wu = &w.u[i];
        ux *u = &U[i];
        u->gap = wu->at - pos;
        u->at = wu->at; u->n = wu->n; u->usize = wu->usize; u->props = wu->props; u->content_at = cat;
        u->gap_rec = rec_at;
        for (uint64_t p = pos; p < wu->at;) {
            size_t m = wu->at - p < BUFN ? (size_t)(wu->at - p) : BUFN;
            if (rd(c, p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "xz: the record cannot be written"); goto done; }
            p += m;
        }
        rec_at += u->gap;
        unsigned cand[20];
        int nc = presets_for(wu->props, cand), found = 0;
        size_t crc_start = crcs.n;
        for (int ci = -1; ci < nc && !found; ++ci) {
            /* ci -1: the pass that writes the content, with the first preset's try riding along */
            int pc = ci < 0 ? 0 : ci;
            if (ci == 0) continue;   /* (it rode along the first pass) */
            t.c = c; t.content = ci < 0 ? content : NULL; t.werr = 0; t.at = wu->at; t.n = wu->n; t.opos = 0; t.crcs = &crcs;
            t.scrc = crc32(0, NULL, 0); t.sfill = 0;
            crcs.n = crc_start;
            t.ok = nc > 0 && preset_encoder(&t.z, cand[pc], wu->props) == 0;
            t.zon = t.ok;
            uint64_t used, usize;
            int r = lzma2_inflate(c, wu->at, wu->at + wu->n, wu->props, in, out, trier_sink, &t, &used, &usize);
            if (t.werr) { if (t.zon) lzma_end(&t.z); seterr(err, errlen, "xz: the content cannot be written"); goto done; }
            if (ci < 0 && (r != 0 || used != wu->n || usize != wu->usize)) { if (t.zon) lzma_end(&t.z); seterr(err, errlen, "xz: block %llu does not inflate again as it did", (unsigned long long)i); goto done; }
            if (t.ok && r == 0) trier_feed(&t, NULL, 0, 1);
            if (t.zon) lzma_end(&t.z);
            t.zon = 0;
            if (t.ok && r == 0 && t.opos == wu->n) {
                if (t.sfill) { uint32_t v = (uint32_t)t.scrc; vb_put(&crcs, &v, sizeof v); }
                found = 1;
                u->made = 1;
                u->preset = cand[pc];
            }
        }
        if (!found) {
            crcs.n = crc_start;
            u->raw_rec = rec_at;
            for (uint64_t p = 0; p < wu->n;) {
                size_t m = wu->n - p < BUFN ? (size_t)(wu->n - p) : BUFN;
                if (rd(c, wu->at + p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "xz: the record cannot be written"); goto done; }
                p += m;
            }
            rec_at += wu->n;
        }
        u->crc_first = crc_start / sizeof(uint32_t);
        cat += wu->usize;
        pos = wu->at + wu->n;
    }
    uint64_t last_gap = c->size - pos, last_rec = rec_at;
    for (uint64_t p = pos; p < c->size;) {
        size_t m = c->size - p < BUFN ? (size_t)(c->size - p) : BUFN;
        if (rd(c, p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "xz: the record cannot be written"); goto done; }
        p += m;
    }
    rec_at += last_gap;
    if (crcs.oom) { seterr(err, errlen, "xz: out of memory"); goto done; }
    put_index(&ix, U, w.n, (const uint32_t *)crcs.p, last_gap, c->size, w.content_size, rec_at);
    if (ix.oom) { seterr(err, errlen, "xz: out of memory"); goto done; }
    if (record->write(record->ctx, ix.p, ix.n) != VG_OK) { seterr(err, errlen, "xz: the record cannot be written"); goto done; }
    {
        memspan ms = { ix.p, rec_at, ix.n };
        vg_reader back_r = { &ms, rec_at + ix.n, memspan_read };
        if (load_index(&back_r, w.content_size, &back, err, errlen) != VG_OK) goto done;
        int same = back.n == w.n && back.last_gap_at == pos && back.last_gap_rec == last_rec;
        for (uint64_t i = 0; same && i < w.n; ++i)
            same = back.u[i].at == U[i].at && back.u[i].content_at == U[i].content_at && back.u[i].gap_rec == U[i].gap_rec &&
                   back.u[i].made == U[i].made && (U[i].made || back.u[i].raw_rec == U[i].raw_rec);
        if (!same) { seterr(err, errlen, "xz: the record's index does not read back as written"); goto done; }
    }
    rc = VG_OK;
done:
    free(in);
    free(out);
    free(buf);
    free(t.obuf);
    free(t.cmp);
    free(U);
    free(crcs.p);
    free(ix.p);
    free_index(&back);
    xwalk_free(&w);
    return rc;
}

static uint64_t xz_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    xindex x;
    if (read_trailer(record, &x, err, errlen) != VG_OK) return UINT64_MAX;
    if (x.content_size != content->size) { seterr(err, errlen, "xz: the content is not the size its record says"); return UINT64_MAX; }
    return x.container_size;
}

static void *xz_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return xenc_open(content, record, err, errlen);
}

static int xz_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return xenc_read(h, at, buf, n, err, errlen);
}

static void xz_encoder_close(void *h) { xenc_free(h); }

const vg_plugin vg_plugin_xz = {
    VG_PLUGIN_ABI, "XZ", 1,
    "xz file (LZMA2 blocks): its decoded bytes as one file; each block made again by liblzma 5.4.5 at an xz preset, "
    "else kept as it is",
    xz_recognise, xz_list, xz_decode, xz_encoded_size, xz_encoder_open, xz_encode, xz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
