/* refpack.c - the REFPACK format plugin, versions 1 and 2 (vgplugin.h): a file that is one EA RefPack stream (FIFA 2005's
 * compressed .big files, and EA's other RefPack-wrapped files). Its content is the decoded file. It reads no side
 * inputs.
 *
 * THE FORMAT (segs.h): a 2-byte head (0x10FB, 0x11FB, 0x90FB or 0x91FB: bit 0 of its first byte, a compressed size
 * follows; bit 7, sizes are 4 bytes, not 3), the decoded size (big-endian), then opcodes and their literals to an end
 * opcode (0xFC-0xFF). Whatever follows the end is kept as it is.
 *
 * CONTENT: the decoded bytes (exactly the stated size). One member, "data", the whole content, VG_IN_CONTENT.
 * RECORD (segs.h, magic "VGRFPK1\0"): the stream REFPACK (its head and opcodes; the literals are the content's) and
 * the bytes after its end RAW; a stream that does not decode to exactly its stated size is RAW, its decoded bytes cut
 * or filled with zeros.
 *
 * VERSION 2 (magic "VGRFPK2\0") keeps the stream as REFPACKM instead: the LZ model's body (lzmodel.h), a few percent of
 * the opcodes, when it is smaller than them; version 1 is unchanged.
 *
 * Recognised: a RefPack head that states a decoded size from the file's size minus 1/64 (RefPack makes at most 113
 * bytes of 112) to 260 times it, of at most 256 MiB, whose first opcode gives literals first.
 */
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static const unsigned char MAGIC[8] = { 'V', 'G', 'R', 'F', 'P', 'K', '1', 0 };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'R', 'F', 'P', 'K', '2', 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int head(const vg_reader *c, uint64_t *dec)
{
    unsigned char h[16];
    size_t hn = c->size < 16 ? (size_t)c->size : 16, len;
    if (hn < 6 || c->read(c->ctx, 0, h, hn) != VG_OK || vgsc_refpack_head(h, hn, &len, dec) != 0) return 0;
    uint64_t n = c->size;
    if (*dec > VGSC_STREAM_MAX || *dec + *dec / 64 + 16 < n || *dec > 260 * n || len >= hn) return 0;
    /* the first opcode gives literals before its match (nothing is decoded yet to match), or is a literal run */
    unsigned b0 = h[len], lit = b0 < 0x80 ? (b0 & 3) : b0 < 0xC0 ? (len + 1 < hn ? (h[len + 1] >> 6) & 3 : 0) : b0 < 0xE0 ? (b0 & 3) : 1;
    return lit > 0;
}

static int refpack_recognise(const vg_reader *c)
{
    uint64_t d;
    return head(c, &d);
}

static int refpack_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t dec;
    if (!head(c, &dec)) { seterr(err, errlen, "refpack: not a RefPack stream"); return VG_ERR; }
    vg_extent x = { 0, dec };
    vg_member m = { "data", dec, VG_FILE, VG_IN_CONTENT, NULL, dec ? 1 : 0, dec ? &x : NULL };
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "refpack: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

static int decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t dec;
    if (!head(c, &dec)) { seterr(err, errlen, "refpack: not a RefPack stream"); return VG_ERR; }
    vgsc_build *b = vgsc_begin(c, content, record, "refpack");
    if (!b || (v2 && vgsc_model(b) != VG_OK)) { vgsc_free(b); seterr(err, errlen, "refpack: out of memory"); return VG_ERR; }
    int rc = vgsc_refpack(b, 0, c->size, dec, err, errlen);
    if (rc == VG_OK) rc = vgsc_end(b, v2 ? MAGIC2 : MAGIC, NULL, err, errlen);
    vgsc_free(b);
    return rc;
}

static int refpack_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 0, content, record, err, errlen); }
static int refpack2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 1, content, record, err, errlen); }
static uint64_t refpack2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC2, "refpack", err, errlen);
}
static void *refpack2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC2, "refpack", err, errlen);
}

static uint64_t refpack_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC, "refpack", err, errlen);
}

static void *refpack_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC, "refpack", err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t refpack_record_kept(const vg_reader *record);
static uint64_t refpack2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_refpack = {
    VG_PLUGIN_ABI,
    "REFPACK",
    1,
    "EA RefPack-compressed file (0x10FB: FIFA 2005's compressed .big), its opcodes kept, its literals the content's",
    refpack_recognise,
    refpack_list,
    refpack_decode,
    refpack_encoded_size,
    refpack_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = refpack_record_kept
};

const vg_plugin vg_plugin_refpack2 = {
    VG_PLUGIN_ABI,
    "REFPACK",
    2,
    "EA RefPack-compressed file (0x10FB: FIFA 2005's compressed .big), its opcodes by the LZ model, its literals the content's",
    refpack_recognise,
    refpack_list,
    refpack2_decode,
    refpack2_encoded_size,
    refpack2_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = refpack2_record_kept
};

/* ---- record_kept (vgplugin.h): segs.h's count (vgsc_record_kept) of each version's records ---- */
static uint64_t refpack_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC); }
static uint64_t refpack2_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC2); }
