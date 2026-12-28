/* lz4f.c - the LZ4F format plugin, version 1 (vgplugin.h): LZ4 frame files (.lz4: the lz4 command's output; frames back
 * to back, skippable frames among them; shared-mime-info's test.lz4 and test.tar.lz4 in TimeSplitters' system sources).
 * It reads no side inputs.
 *
 * THE FORMAT (lz4_Frame_format.md; lz4x.h reads it too). A frame: the magic 04 22 4D 18, FLG (version 01, independent
 * blocks, block checksums, a content size, a content checksum, a dictionary ID), BD (the block size), the content size
 * (8 bytes) and the dictionary ID (4 bytes) when flagged, a header check byte; then BLOCKS, each a 4-byte size (bit 31:
 * the block's bytes are stored as they are), its bytes and, when flagged, its XXH32; a zero end mark; the content's XXH32
 * when flagged. A skippable frame is a magic 50..5F 2A 4D 18, a 4-byte size and that many bytes. Bytes after the last
 * frame that are not one are kept.
 *
 * The member is the decoded bytes of every frame, one file ("data"). A COMPRESSED block is kept as its OPS: the block
 * with every literal byte taken out (each sequence's token, its literal length's extra bytes, its offset and its match
 * length's extra bytes); the literals come back from the content, so any block is made again exactly, whatever encoder
 * (and level, and release) made it. A stored block's bytes are the content's. Everything else (headers, sizes, checksums,
 * end marks, skippable frames, what follows) is LAYOUT, kept as it is. A block that does not decode is kept RAW (its bytes
 * in the record, nothing in the content); linked blocks decode against the frame's earlier output.
 *
 * RECORD LAYOUT LZ4F/1: the SEGMENTS in container order, each one's bytes in the record when it has any (layout and raw:
 * the bytes; ops: the ops); then the INDEX: per segment its kind (0 layout, 1 stored, 2 ops, 3 raw), its bytes in the
 * container, in the content and in the record (64-bit little-endian each, 32 bytes a segment); then a 40-byte trailer:
 * "VGLZ4FR1", the container's size, the content's size, the number of segments and the index's place in the record.
 *
 * Bounds: blocks of at most 4 MiB; at most LZ4F_SEGS segments; linked blocks keep a 64 KiB window. Recognised: a frame
 * or skippable frame magic at byte 0 (a skippable frame then followed by a frame).
 */
#include "lz4x.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "lz4f"
#define BLOCK_MAX (4u << 20)
#define LZ4F_SEGS (1u << 24)
#define TRAILER 40u
#define SEG 32u
static const unsigned char MAGIC[8] = { 'V', 'G', 'L', 'Z', '4', 'F', 'R', '1' };
enum { K_LAYOUT = 0, K_STORED = 1, K_OPS = 2, K_RAW = 3 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- ops ---------------------------------------------------------------------------------------------------------- */

/* Decodes block src[0, n) into dst (cap bytes, `hist` bytes before dst readable) and writes its ops (room n) into ops:
 * the decoded size (and *opsn), or -1. */
static long block_ops(const unsigned char *src, size_t n, unsigned char *dst, size_t cap, size_t hist, unsigned char *ops, size_t *opsn)
{
    size_t i = 0, o = 0, k = 0;
    for (;;) {
        if (i >= n) return -1;
        const unsigned tok = src[i];
        ops[k++] = src[i++];
        size_t ll = tok >> 4;
        if (ll == 15) for (;;) { if (i >= n) return -1; const unsigned b = src[i]; ops[k++] = src[i++]; ll += b; if (b != 255) break; }
        if (ll > n - i || ll > cap - o) return -1;
        memcpy(dst + o, src + i, ll);
        i += ll;
        o += ll;
        if (i == n) break;   /* the last sequence: literals only */
        if (n - i < 2) return -1;
        const size_t off = (size_t)src[i] | (size_t)src[i + 1] << 8;
        ops[k++] = src[i++];
        ops[k++] = src[i++];
        size_t ml = tok & 15;
        if (ml == 15) for (;;) { if (i >= n) return -1; const unsigned b = src[i]; ops[k++] = src[i++]; ml += b; if (b != 255) break; }
        ml += 4;
        if (!off || off > o + hist || ml > cap - o) return -1;
        for (size_t j = 0; j < ml; ++j, ++o) dst[o] = dst[o - off];   /* (hist bytes before dst, as the window keeps them) */
    }
    *opsn = k;
    return (long)o;
}

/* The block from its ops and its decoded bytes dec[0, dn) into out (room: cap): its size, or -1. */
static long block_make(const unsigned char *ops, size_t opsn, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap)
{
    size_t i = 0, o = 0, d = 0;
    for (;;) {
        if (i >= opsn || o >= cap) return -1;
        const unsigned tok = ops[i];
        out[o++] = ops[i++];
        size_t ll = tok >> 4;
        if (ll == 15) for (;;) { if (i >= opsn || o >= cap) return -1; const unsigned b = ops[i]; out[o++] = ops[i++]; ll += b; if (b != 255) break; }
        if (ll > dn - d || ll > cap - o) return -1;
        memcpy(out + o, dec + d, ll);
        o += ll;
        d += ll;
        if (i == opsn) break;
        if (opsn - i < 2 || cap - o < 2) return -1;
        out[o++] = ops[i++];
        out[o++] = ops[i++];
        size_t ml = tok & 15;
        if (ml == 15) for (;;) { if (i >= opsn || o >= cap) return -1; const unsigned b = ops[i]; out[o++] = ops[i++]; ml += b; if (b != 255) break; }
        ml += 4;
        if (ml > dn - d) return -1;
        d += ml;
    }
    return d == dn ? (long)o : -1;
}

/* ---- the walk: segments -------------------------------------------------------------------------------------------- */

typedef struct seg { uint32_t kind; uint64_t cn, dn, rn; } seg;
typedef struct walk {
    seg *s;
    size_t ns, cap;
    uint64_t content;
    int oom;
} walk;

static void add(walk *W, uint32_t kind, uint64_t cn, uint64_t dn, uint64_t rn)
{
    if (!cn) return;
    if (kind == K_LAYOUT && W->ns && W->s[W->ns - 1].kind == K_LAYOUT) { W->s[W->ns - 1].cn += cn; W->s[W->ns - 1].rn += rn; return; }
    if (W->ns == W->cap) {
        const size_t c = W->cap ? W->cap * 2 : 64;
        seg *n = W->ns >= LZ4F_SEGS ? NULL : realloc(W->s, c * sizeof *n);
        if (!n) { W->oom = 1; return; }
        W->s = n;
        W->cap = c;
    }
    W->s[W->ns++] = (seg){ kind, cn, dn, rn };
    W->content += dn;
}

/* The file walked: its segments, and (when content/record are given) its content and the record's segment bytes.
 * mode 0: list (decoded sizes only need the blocks decoded: done here too, bounded by BLOCK_MAX). */
static int walk_file(const vg_reader *c, walk *W, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    memset(W, 0, sizeof *W);
    unsigned char *win = malloc(65536 + BLOCK_MAX), *src = malloc(BLOCK_MAX), *ops = malloc(BLOCK_MAX), *again = malloc(BLOCK_MAX), h[19];
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!win || !src || !ops || !again) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    while (at < c->size) {
        if (c->size - at < 8 || rd(c, at, h, 8) != VG_OK) break;
        const uint32_t m = le32(h);
        if ((m & 0xFFFFFFF0u) == 0x184D2A50u) {
            const uint64_t n = le32(h + 4);
            if (n > c->size - at - 8) break;
            if (record) { unsigned char *b = src; uint64_t left = 8 + n, o = at; while (left) { size_t k = left < BLOCK_MAX ? (size_t)left : BLOCK_MAX; if (rd(c, o, b, k) != VG_OK || record->write(record->ctx, b, k) != VG_OK) goto wfail; o += k; left -= k; } }
            add(W, K_LAYOUT, 8 + n, 0, 8 + n);
            at += 8 + n;
            continue;
        }
        if (m != 0x184D2204u) break;
        const unsigned flg = h[4], bd = h[5];
        if ((flg >> 6) != 1 || (flg & 2) || (bd & 0x8F) || ((bd >> 4) & 7) < 4) break;
        const size_t hn = 7 + ((flg & 8) ? 8 : 0) + ((flg & 1) ? 4 : 0);
        if (c->size - at < hn || rd(c, at, h, hn) != VG_OK || ((lz4x_xxh32(h + 4, hn - 5, 0) >> 8) & 0xFF) != h[hn - 1]) break;
        const size_t bmax = (size_t)1 << (8 + 2 * ((bd >> 4) & 7));
        const int linked = !(flg & 0x20), bsum = (flg & 0x10) != 0, csum = (flg & 4) != 0;
        /* the header is layout; then the blocks */
        uint64_t p = at + hn, hist = 0;
        int ok = 1;
        if (record) { if (rd(c, at, src, hn) != VG_OK || record->write(record->ctx, src, hn) != VG_OK) goto wfail; }
        add(W, K_LAYOUT, hn, 0, hn);
        for (;;) {
            unsigned char sb[4];
            if (c->size - p < 4 || rd(c, p, sb, 4) != VG_OK) { ok = 0; break; }
            const uint32_t bs = le32(sb);
            if (record && record->write(record->ctx, sb, 4) != VG_OK) goto wfail;
            add(W, K_LAYOUT, 4, 0, 4);
            p += 4;
            if (!bs) break;   /* the end mark */
            const size_t n = bs & 0x7FFFFFFFu;
            if (n > bmax || n > c->size - p || rd(c, p, src, n) != VG_OK) { ok = 0; break; }
            unsigned char *dst = win + 65536;
            if (bs & 0x80000000u) {
                if (content && content->write(content->ctx, src, n) != VG_OK) goto wfail;
                memcpy(dst, src, n);
                add(W, K_STORED, n, n, 0);
                if (linked) { /* the window: the last 64 KiB */ }
                hist = linked ? (hist + n < 65536 ? hist + n : 65536) : 0;
                if (linked) memmove(win + 65536 - hist, dst + n - hist, hist);
            } else {
                size_t opsn = 0;
                long dn = block_ops(src, n, dst, bmax, linked ? hist : 0, ops, &opsn);
                /* the check: the block made again from its ops and its decoded bytes */
                if (dn >= 0 && (block_make(ops, opsn, dst, (size_t)dn, again, BLOCK_MAX) != (long)n || memcmp(again, src, n) != 0)) dn = -1;
                if (dn < 0) {
                    if (record && record->write(record->ctx, src, n) != VG_OK) goto wfail;
                    add(W, K_RAW, n, 0, n);
                    hist = 0;   /* (a raw block's output is unknown: a later linked block that reaches into it fails too) */
                } else {
                    if (content && content->write(content->ctx, dst, (size_t)dn) != VG_OK) goto wfail;
                    if (record && record->write(record->ctx, ops, opsn) != VG_OK) goto wfail;
                    add(W, K_OPS, n, (uint64_t)dn, opsn);
                    if (linked) {
                        hist = hist + (uint64_t)dn < 65536 ? hist + (uint64_t)dn : 65536;
                        memmove(win + 65536 - hist, dst + dn - hist, hist);
                    }
                }
            }
            p += n;
            if (bsum) {
                if (c->size - p < 4 || rd(c, p, sb, 4) != VG_OK) { ok = 0; break; }
                if (record && record->write(record->ctx, sb, 4) != VG_OK) goto wfail;
                add(W, K_LAYOUT, 4, 0, 4);
                p += 4;
            }
        }
        if (ok && csum) {
            unsigned char sb[4];
            if (c->size - p < 4 || rd(c, p, sb, 4) != VG_OK) ok = 0;
            else {
                if (record && record->write(record->ctx, sb, 4) != VG_OK) goto wfail;
                add(W, K_LAYOUT, 4, 0, 4);
                p += 4;
            }
        }
        if (!ok) { seterr(err, errlen, WHO ": a frame is cut short or damaged at byte %llu", (unsigned long long)p); goto out; }
        at = p;
        if (W->oom) break;
    }
    if (!W->ns || W->s[0].kind != K_LAYOUT) { seterr(err, errlen, WHO ": not an LZ4 frame file"); goto out; }
    /* what follows the last frame */
    if (at < c->size) {
        uint64_t left = c->size - at;
        while (left) {
            const size_t k = left < BLOCK_MAX ? (size_t)left : BLOCK_MAX;
            if (rd(c, at, src, k) != VG_OK || (record && record->write(record->ctx, src, k) != VG_OK)) goto wfail;
            add(W, K_LAYOUT, k, 0, k);
            at += k; left -= k;
        }
    }
    if (W->oom) { seterr(err, errlen, WHO ": out of memory or too many blocks"); goto out; }
    rc = VG_OK;
    goto out;
wfail:
    seterr(err, errlen, WHO ": a reader or writer failed");
out:
    free(win); free(src); free(ops); free(again);
    if (rc != VG_OK) { free(W->s); memset(W, 0, sizeof *W); }
    return rc;
}

static int lz4f_recognise(const vg_reader *c)
{
    unsigned char h[16];
    if (c->size < 11 || rd(c, 0, h, c->size < 16 ? (size_t)c->size : 16) != VG_OK) return 0;
    uint32_t m = le32(h);
    if ((m & 0xFFFFFFF0u) == 0x184D2A50u) {
        const uint64_t n = le32(h + 4);
        if (n > c->size - 8 - 7 || rd(c, 8 + n, h, 4) != VG_OK) return 0;
        m = le32(h);
    }
    return m == 0x184D2204u;
}

static int lz4f_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    walk W;
    if (walk_file(c, &W, NULL, NULL, err, errlen) != VG_OK) return VG_ERR;
    vg_extent x = { 0, W.content };
    vg_member m = { "data", W.content, VG_FILE, VG_IN_CONTENT, NULL, W.content ? 1 : 0, &x };
    free(W.s);
    const int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

/* ---- the record read back, and the encoder ------------------------------------------------------------------------ */

typedef struct enc {
    const vg_reader *content, *record;
    seg *s;
    size_t ns;
    uint64_t *cat, *dat, *rat;  /* each segment's place in the container, content and record */
    uint64_t size;
    size_t cached;              /* the block made last (SIZE_MAX: none) */
    unsigned char *blk, *ops, *dec;
    size_t blkn;
} enc;

static void enc_free(enc *e)
{
    if (!e) return;
    free(e->s); free(e->cat); free(e->dat); free(e->rat); free(e->blk); free(e->ops); free(e->dec);
    free(e);
}

static enc *enc_read(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, WHO ": not an LZ4F/1 record");
        return NULL;
    }
    const uint64_t size = le64(t + 8), csize = le64(t + 16), ns = le64(t + 24), where = le64(t + 32);
    if (csize != content->size || !ns || ns > LZ4F_SEGS || where > record->size - TRAILER || record->size - TRAILER - where != ns * SEG) {
        seterr(err, errlen, WHO ": the record's trailer does not fit its content");
        return NULL;
    }
    enc *e = calloc(1, sizeof *e);
    unsigned char *ix = malloc((size_t)ns * SEG);
    if (e) {
        e->s = malloc((size_t)ns * sizeof *e->s);
        e->cat = malloc(((size_t)ns + 1) * sizeof *e->cat);
        e->dat = malloc(((size_t)ns + 1) * sizeof *e->dat);
        e->rat = malloc(((size_t)ns + 1) * sizeof *e->rat);
    }
    if (!e || !ix || !e->s || !e->cat || !e->dat || !e->rat) { seterr(err, errlen, WHO ": out of memory"); goto fail; }
    e->content = content;
    e->record = record;
    e->ns = (size_t)ns;
    e->size = size;
    e->cached = SIZE_MAX;
    if (rd(record, where, ix, (size_t)ns * SEG) != VG_OK) { seterr(err, errlen, WHO ": the record does not read"); goto fail; }
    uint64_t ca = 0, da = 0, ra = 0;
    for (size_t i = 0; i < e->ns; ++i) {
        seg *s = &e->s[i];
        s->kind = (uint32_t)le64(ix + i * SEG);
        s->cn = le64(ix + i * SEG + 8);
        s->dn = le64(ix + i * SEG + 16);
        s->rn = le64(ix + i * SEG + 24);
        const int okk = (s->kind == K_LAYOUT && s->dn == 0 && s->rn == s->cn) || (s->kind == K_STORED && s->dn == s->cn && s->rn == 0 && s->cn <= BLOCK_MAX)
                        || (s->kind == K_OPS && s->cn <= BLOCK_MAX && s->dn <= BLOCK_MAX && s->rn <= s->cn) || (s->kind == K_RAW && s->dn == 0 && s->rn == s->cn);
        if (!okk || s->cn > size - ca || s->dn > csize - da || s->rn > where - ra) { seterr(err, errlen, WHO ": the record's segments do not fit"); goto fail; }
        e->cat[i] = ca; e->dat[i] = da; e->rat[i] = ra;
        ca += s->cn; da += s->dn; ra += s->rn;
    }
    e->cat[e->ns] = ca;
    if (ca != size || da != csize || ra != where) { seterr(err, errlen, WHO ": the record's segments do not fit"); goto fail; }
    free(ix);
    return e;
fail:
    free(ix);
    enc_free(e);
    return NULL;
}

/* an ops block made into e->blk */
static int make_block(enc *e, size_t i, char *err, size_t errlen)
{
    if (e->cached == i) return VG_OK;
    const seg *s = &e->s[i];
    if (!e->blk) { e->blk = malloc(BLOCK_MAX); e->ops = malloc(BLOCK_MAX); e->dec = malloc(BLOCK_MAX); }
    if (!e->blk || !e->ops || !e->dec) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (rd(e->record, e->rat[i], e->ops, (size_t)s->rn) != VG_OK || rd(e->content, e->dat[i], e->dec, (size_t)s->dn) != VG_OK) {
        seterr(err, errlen, WHO ": the record or content does not read");
        return VG_ERR;
    }
    const long n = block_make(e->ops, (size_t)s->rn, e->dec, (size_t)s->dn, e->blk, BLOCK_MAX);
    if (n < 0 || (uint64_t)n != s->cn) { e->cached = SIZE_MAX; seterr(err, errlen, WHO ": a block's ops do not make it"); return VG_ERR; }
    e->cached = i;
    return VG_OK;
}

static uint64_t lz4f_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = enc_read(content, record, err, errlen);
    if (!e) return UINT64_MAX;
    const uint64_t n = e->size;
    enc_free(e);
    return n;
}

static void *lz4f_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return enc_read(content, record, err, errlen);
}

static int lz4f_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = encoder;
    unsigned char *b = buf;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, WHO ": a read past the file's end"); return VG_ERR; }
    while (n) {
        size_t lo = 0, hi = e->ns;
        while (hi - lo > 1) { const size_t mid = (lo + hi) / 2; if (e->cat[mid] <= at) lo = mid; else hi = mid; }
        const seg *s = &e->s[lo];
        const uint64_t o = at - e->cat[lo];
        const size_t k = (size_t)(s->cn - o) < n ? (size_t)(s->cn - o) : n;
        if (s->kind == K_LAYOUT || s->kind == K_RAW) { if (rd(e->record, e->rat[lo] + o, b, k) != VG_OK) goto bad; }
        else if (s->kind == K_STORED) { if (rd(e->content, e->dat[lo] + o, b, k) != VG_OK) goto bad; }
        else {
            if (make_block(e, lo, err, errlen) != VG_OK) return VG_ERR;
            memcpy(b, e->blk + o, k);
        }
        b += k; at += k; n -= k;
    }
    return VG_OK;
bad:
    seterr(err, errlen, WHO ": the record or content does not read");
    return VG_ERR;
}

static void lz4f_encoder_close(void *encoder) { enc_free(encoder); }

/* a writer that counts */
typedef struct counting { vg_writer *w; uint64_t n; } counting;
static int counting_write(void *ctx, const void *buf, size_t n) { counting *c = ctx; c->n += n; return c->w->write(c->w->ctx, buf, n); }

static int lz4f_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    walk W;
    counting rc = { record, 0 };
    vg_writer rw = { &rc, counting_write };
    if (walk_file(c, &W, content, &rw, err, errlen) != VG_OK) return VG_ERR;
    unsigned char *ix = malloc(W.ns * SEG + TRAILER);
    if (!ix) { free(W.s); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    for (size_t i = 0; i < W.ns; ++i) {
        wr64(ix + i * SEG, W.s[i].kind);
        wr64(ix + i * SEG + 8, W.s[i].cn);
        wr64(ix + i * SEG + 16, W.s[i].dn);
        wr64(ix + i * SEG + 24, W.s[i].rn);
    }
    unsigned char *t = ix + W.ns * SEG;
    memcpy(t, MAGIC, 8);
    wr64(t + 8, c->size);
    wr64(t + 16, W.content);
    wr64(t + 24, W.ns);
    wr64(t + 32, rc.n);
    const int ok = record->write(record->ctx, ix, W.ns * SEG + TRAILER) == VG_OK;
    free(ix);
    free(W.s);
    if (!ok) { seterr(err, errlen, WHO ": a writer failed"); return VG_ERR; }
    /* (every ops block was made again from its ops and checked as it was walked; layout and raw bytes are the
     * container's, stored blocks the content's: the file is made again bit for bit) */
    return VG_OK;
}

const vg_plugin vg_plugin_lz4f = {
    VG_PLUGIN_ABI, "LZ4F", 1,
    "LZ4 frame file (.lz4): its decoded bytes as one file; each compressed block kept as its ops (no literal), so any "
    "encoder's blocks are made again exactly",
    lz4f_recognise, lz4f_list, lz4f_decode, lz4f_encoded_size, lz4f_encoder_open, lz4f_encode, lz4f_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
