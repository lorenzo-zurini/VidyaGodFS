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
 *
 * VERSION 3 (arc-refpack, 12-28; magic "VGRFPK3\0", record layout REFPACK/3): NO FALLBACK. The stream is made again
 * EXACTLY by one of EA's RefPack encoders (refpackx.h: segs.h's REFPACKX segment, the variant's byte and the head the
 * only record bytes) or the file is refused. Versions 1 and 2 had no exact path to carry (their opcodes and model bodies
 * are what version 3 drops). Version 1's and 2's recognise took files that are not RefPack at all and kept them whole in
 * the record: RollerCoaster Tycoon 2's ObjData/BULLET.DAT (an object file whose flags happen to read 0x10 0xFB),
 * four Bloodborne textures (heads 0x50FB, 0x10FB, 0xD0FB) and Outer Wilds' Unity resource members (mesh floats that
 * begin 0x10 0xFB). Version 3 is recognised only when the head byte is 0x10, 0x11, 0x90 or 0x91, the head's sizes are as
 * version 1 asks, and the whole stream walks as RefPack, streamed in bounded memory: every match within the bytes
 * decoded so far, nothing past the stated size, an end code that leaves exactly the stated size and is the file's last
 * byte with its literals (no bytes after it: none of FIFA 2005's 16,983 nor Porsche Unleashed's 78 files has any).
 */
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static const unsigned char MAGIC[8] = { 'V', 'G', 'R', 'F', 'P', 'K', '1', 0 };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'R', 'F', 'P', 'K', '2', 0 };
static const unsigned char MAGIC3[8] = { 'V', 'G', 'R', 'F', 'P', 'K', '3', 0 };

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

/* version 3: the whole stream walks as RefPack to the file's last byte (its opcodes read in windows of 64 KiB; literal
 * bytes skipped, never read), decoding to exactly the stated size */
static int walks(const vg_reader *c, uint64_t dec)
{
    unsigned char h[16], w[65536];
    size_t hn = c->size < 16 ? (size_t)c->size : 16, len;
    uint64_t stated;
    if (c->read(c->ctx, 0, h, hn) != VG_OK || vgsc_refpack_head(h, hn, &len, &stated) != 0 || stated != dec) return 0;
    if (h[0] != 0x10 && h[0] != 0x11 && h[0] != 0x90 && h[0] != 0x91) return 0;
    uint64_t i = len, o = 0, wat = 0, wn = 0;
    for (;;) {
        if (i + 4 > wat + wn) {   /* the next opcode (at most 4 bytes) within the window */
            if (i >= c->size) return 0;
            wat = i;
            wn = c->size - i < sizeof w ? c->size - i : sizeof w;
            if (c->read(c->ctx, wat, w, (size_t)wn) != VG_OK) return 0;
        }
        const unsigned char *p = w + (i - wat);
        const uint64_t avail = wat + wn - i;
        unsigned b0 = p[0];
        uint64_t lit, ml = 0, d = 0, ol;
        int end = 0;
        if (b0 < 0x80) { ol = 2; if (avail < ol) return 0; lit = b0 & 3; ml = ((b0 & 0x1C) >> 2) + 3; d = ((uint64_t)(b0 & 0x60) << 3) + p[1] + 1; }
        else if (b0 < 0xC0) { ol = 3; if (avail < ol) return 0; lit = p[1] >> 6; ml = (b0 & 0x3F) + 4; d = ((uint64_t)(p[1] & 0x3F) << 8) + p[2] + 1; }
        else if (b0 < 0xE0) { ol = 4; if (avail < ol) return 0; lit = b0 & 3; ml = ((uint64_t)(b0 & 0x0C) << 6) + p[3] + 5; d = ((uint64_t)(b0 & 0x10) << 12) + ((uint64_t)p[1] << 8) + p[2] + 1; }
        else if (b0 < 0xFC) { ol = 1; lit = ((uint64_t)(b0 & 0x1F) << 2) + 4; }
        else { ol = 1; lit = b0 & 3; end = 1; }
        i += ol;
        if (lit > c->size - i || lit > dec - o) return 0;
        i += lit;
        o += lit;
        if (end) return o == dec && i == c->size;
        if (d > o || ml > dec - o) return 0;
        o += ml;
    }
}

static int refpack3_recognise(const vg_reader *c)
{
    uint64_t d;
    return head(c, &d) && walks(c, d);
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
    if (!head(c, &dec) || (v2 == 3 && !walks(c, dec))) { seterr(err, errlen, "refpack: not a RefPack stream"); return VG_ERR; }
    vgsc_build *b = vgsc_begin(c, content, record, "refpack");
    if (!b || (v2 == 1 && vgsc_model(b) != VG_OK) || (v2 == 3 && vgsc_exact(b) != VG_OK)) { vgsc_free(b); seterr(err, errlen, "refpack: out of memory"); return VG_ERR; }
    int rc = vgsc_refpack(b, 0, c->size, dec, err, errlen);
    if (rc == VG_OK) rc = vgsc_end(b, v2 == 3 ? MAGIC3 : v2 ? MAGIC2 : MAGIC, NULL, err, errlen);
    vgsc_free(b);
    return rc;
}

static int refpack_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 0, content, record, err, errlen); }
static int refpack2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 1, content, record, err, errlen); }
static int refpack3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 3, content, record, err, errlen); }
static uint64_t refpack3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC3, "refpack", err, errlen);
}
static void *refpack3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC3, "refpack", err, errlen);
}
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
static uint64_t refpack3_record_kept(const vg_reader *record);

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

const vg_plugin vg_plugin_refpack3 = {
    VG_PLUGIN_ABI,
    "REFPACK",
    3,
    "EA RefPack-compressed file (0x10FB, 0x11FB, 0x90FB, 0x91FB: FIFA 2005's compressed .big, Porsche Unleashed's files), the whole stream walked; made again exactly by EA's RefPack encoders (refpackx.h) or refused; record REFPACK/3",
    refpack3_recognise,
    refpack_list,
    refpack3_decode,
    refpack3_encoded_size,
    refpack3_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = refpack3_record_kept
};

/* ---- record_kept (vgplugin.h): segs.h's count (vgsc_record_kept) of each version's records ---- */
static uint64_t refpack_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC); }
static uint64_t refpack2_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC2); }
static uint64_t refpack3_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC3); }
