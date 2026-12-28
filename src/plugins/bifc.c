/* bifc.c - the BIFC format plugin, version 1 (vgplugin.h): BioWare's compressed BIF files, whose content is a plain BIF
 * ("BIFFV1  ", which the BIFF plugin lists). It reads no side inputs. Two forms:
 *
 *   BIFC V1.0  (Icewind Dale II, Baldur's Gate II's .bif on some editions): "BIFCV1.0", the decoded size (32-bit
 *              little-endian), then BLOCKS to the file's end: each its decoded size and its compressed size (32-bit),
 *              then that many bytes of a zlib stream.
 *   BIF V1.0   (Icewind Dale's and Baldur's Gate's .cbf): "BIF V1.0", the length of a name (32-bit), the name (with
 *              its NUL), the decoded size and the compressed size (32-bit), then one zlib stream of that many bytes.
 *
 * CONTENT: the decoded bytes (every block's, in order). One member, "data.bif", the whole content, VG_IN_CONTENT.
 * RECORD (segs.h, magic "VGBIFC1\0"): the heads RAW, every stream ZLIB (or RAW when zlib does not make it again or it
 * does not decode to its stated size), and whatever follows the last block or stream RAW.
 *
 * Bounds: a block or stream of at most 1 GiB stated decoded size and at most 1032 times its compressed bytes plus 1024
 * (deflate makes at most 1032 bytes of one); at most VG_MAX_EXTENTS blocks. Recognised: either magic, and (BIF V1.0) a
 * name and stream within the file.
 */
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BLOCK_MAX (1u << 30)
static const unsigned char MAGIC[8] = { 'V', 'G', 'B', 'I', 'F', 'C', '1', 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int plausible(uint64_t dec, uint64_t comp) { return dec <= BLOCK_MAX && dec <= comp * 1032 + 1024; }

/* The streams of a BIFC (or the one of a BIF V1.0): calls fn per stream (its head's offset and length, the stream's
 * offset and length, its decoded size); *tail: where the bytes after the last stream begin. 1: read; 0: not one. */
typedef int (*stream_fn)(void *u, uint64_t head_at, uint64_t head_n, uint64_t at, uint64_t n, uint64_t dec);

static int walk(const vg_reader *c, stream_fn fn, void *u, uint64_t *tail, uint64_t *total)
{
    unsigned char h[20];
    if (c->size < 12 || c->read(c->ctx, 0, h, 12) != VG_OK) return 0;
    *total = 0;
    if (memcmp(h, "BIFCV1.0", 8) == 0) {
        uint64_t at = 12, nb = 0;
        while (c->size - at >= 8) {
            if (c->read(c->ctx, at, h, 8) != VG_OK) return 0;
            uint64_t dec = rd32(h), comp = rd32(h + 4);
            if (comp > c->size - at - 8 || !plausible(dec, comp)) break;
            if (++nb > VG_MAX_EXTENTS) return 0;
            if (fn && fn(u, at, 8, at + 8, comp, dec) != VG_OK) return 0;
            *total += dec;
            at += 8 + comp;
        }
        *tail = at;
        return 1;
    }
    if (memcmp(h, "BIF V1.0", 8) == 0) {
        uint64_t nl = rd32(h + 8);
        if (nl > 4096 || 20 + nl > c->size || c->read(c->ctx, 12 + nl, h, 8) != VG_OK) return 0;
        uint64_t dec = rd32(h), comp = rd32(h + 4), at = 20 + nl;
        if (comp > c->size - at || !plausible(dec, comp)) return 0;
        if (fn && fn(u, 0, at, at, comp, dec) != VG_OK) return 0;
        *total = dec;
        *tail = at + comp;
        return 1;
    }
    return 0;
}

static int bifc_recognise(const vg_reader *c)
{
    uint64_t t, n;
    return walk(c, NULL, NULL, &t, &n);
}

static int bifc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t tail, total;
    if (!walk(c, NULL, NULL, &tail, &total)) { seterr(err, errlen, "bifc: not a compressed BIF (\"BIFCV1.0\" or \"BIF V1.0\")"); return VG_ERR; }
    vg_extent x = { 0, total };
    vg_member m = { "data.bif", total, VG_FILE, VG_IN_CONTENT, NULL, total ? 1 : 0, total ? &x : NULL };
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "bifc: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

typedef struct dctx { vgsc_build *b; uint64_t pos; char *err; size_t errlen; } dctx;

static int on_stream(void *u, uint64_t head_at, uint64_t head_n, uint64_t at, uint64_t n, uint64_t dec)
{
    dctx *d = u;
    if (vgsc_raw(d->b, d->pos, head_at + head_n - d->pos, d->err, d->errlen) != VG_OK) return VG_ERR;
    d->pos = at + n;
    return vgsc_zlib(d->b, at, n, dec, d->err, d->errlen);
}

static int bifc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgsc_build *b = vgsc_begin(c, content, record, "bifc");
    if (!b) { seterr(err, errlen, "bifc: out of memory"); return VG_ERR; }
    dctx d = { b, 0, err, errlen };
    uint64_t tail, total;
    int rc = VG_ERR;
    err[0] = 0;
    if (!walk(c, on_stream, &d, &tail, &total)) {
        if (!err[0]) seterr(err, errlen, "bifc: not a compressed BIF (\"BIFCV1.0\" or \"BIF V1.0\")");
        goto done;
    }
    if (vgsc_raw(b, d.pos, c->size - d.pos, err, errlen) != VG_OK) goto done;
    if (vgsc_content_at(b) != total) { seterr(err, errlen, "bifc: the content is not the size its blocks state"); goto done; }
    rc = vgsc_end(b, MAGIC, NULL, err, errlen);
done:
    vgsc_free(b);
    return rc;
}

static uint64_t bifc_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC, "bifc", err, errlen);
}

static void *bifc_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC, "bifc", err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t bifc_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_bifc = {
    VG_PLUGIN_ABI,
    "BIFC",
    1,
    "BioWare compressed BIF (\"BIFCV1.0\" zlib blocks: Icewind Dale II; \"BIF V1.0\": the .cbf of Icewind Dale, Baldur's Gate)",
    bifc_recognise,
    bifc_list,
    bifc_decode,
    bifc_encoded_size,
    bifc_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bifc_record_kept
};

/* ---- record_kept (vgplugin.h): segs.h's count (vgsc_record_kept) ---- */
static uint64_t bifc_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC); }
