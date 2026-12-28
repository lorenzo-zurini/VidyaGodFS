/* dcx.c - the DCX format plugin, version 1 (vgplugin.h): FromSoftware's compressed file wrapper (Demon's Souls,
 * Dark Souls, Bloodborne: "*.dcx" around a binder, a texture pack, a script). Over the shared engine (vgseg.h). It
 * reads no side inputs.
 *
 * THE FORMAT (big-endian). "DCX\0", a version (0x10000, 0x11000), the offsets of the DCS and DCP blocks and two more
 * words; "DCS\0" with the decoded and the compressed size; "DCP\0" with the method ("DFLT", "EDGE", "KRAK", "ZSTD"),
 * its block's length and its settings; "DCA\0" with its block's length; the compressed data from the DCA block's end.
 *   DFLT  one zlib stream (the decoded file) of the stated compressed size.
 *   EDGE  (Demon's Souls) the DCA block holds an "EgdT" table: a chunk size (64 KiB), the last chunk's decoded size, the number
 *         of chunks and per chunk 16 bytes (0, its offset from the data's start, its size, 1 when it is raw deflate (the
 *         PS3's Edge zlib) and 0 when stored). Chunk k decodes to the chunk size, the last one to what is left.
 *   The older "DCP\0" form (Demon's Souls) has no DCX header: "DCP\0", "DFLT", the block length (0x20) and settings,
 *   then "DCS\0" with the decoded and compressed sizes, then the zlib stream.
 * KRAK (Oodle Kraken: Sekiro, Elden Ring) and ZSTD are not recognised: Oodle is closed (never vendored), ZSTD a later
 * plugin's.
 *
 * MEMBER: one file, "data", the decoded bytes (VG_IN_CONTENT). PIECES: the zlib stream (DFLT) or each chunk (EDGE: raw
 * deflate, or stored). Everything else (headers, the table, padding, bytes after the stream) is the record's.
 * Recognised: the magics above and sizes that fit the file.
 */
#include "arcnames.h"
#include "vgseg.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC[8] = { 'V', 'G', 'D', 'C', 'X', '1', 0, 0 };
#define WHO "dcx"
#define DCX_MAX_CHUNKS (1u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* the pieces of a DCX; VG_OK, or VG_ERR with err set (why = 1 also for "not a DCX at all") */
static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[0x80];
    uint64_t sz = c->size;
    if (sz < 0x2C || rd(c, 0, h, sz < sizeof h ? (size_t)sz : sizeof h) != VG_OK) { seterr(err, errlen, "dcx: too short"); return VG_ERR; }
    if (memcmp(h, "DCP\0DFLT", 8) == 0) {
        /* the older form */
        uint32_t bl = be32(h + 8);
        if (bl != 0x20 || memcmp(h + 0x20, "DCS\0", 4) != 0) { seterr(err, errlen, "dcx: not a DCP block this plugin reads"); return VG_ERR; }
        uint64_t un = be32(h + 0x24), cn = be32(h + 0x28);
        if (cn > sz - 0x2C) { seterr(err, errlen, "dcx: the stream runs past the end"); return VG_ERR; }
        vgs_add_file(P, "data", 4);
        vgs_add_piece(P, 0x2C, cn, un, VGS_ZLIB);
        return VG_OK;
    }
    if (memcmp(h, "DCX\0", 4) != 0) { seterr(err, errlen, "dcx: not a DCX"); return VG_ERR; }
    uint32_t ver = be32(h + 4), dcs = be32(h + 8), dcp = be32(h + 12);
    if ((ver != 0x10000 && ver != 0x11000) || dcs != 0x18 || dcp != 0x24 || sz < 0x4C) { seterr(err, errlen, "dcx: a version or layout this plugin does not read"); return VG_ERR; }
    if (memcmp(h + dcs, "DCS\0", 4) != 0 || memcmp(h + dcp, "DCP\0", 4) != 0) { seterr(err, errlen, "dcx: no DCS or DCP block"); return VG_ERR; }
    uint64_t un = be32(h + dcs + 4), cn = be32(h + dcs + 8);
    uint32_t dcpn = be32(h + dcp + 8);
    uint64_t dca = (uint64_t)dcp + dcpn;
    unsigned char a[8];
    if (dcpn < 0x10 || dcpn > 0x100 || rd(c, dca, a, 8) != VG_OK || memcmp(a, "DCA\0", 4) != 0) { seterr(err, errlen, "dcx: no DCA block"); return VG_ERR; }
    uint64_t dcan = be32(a + 4), data = dca + dcan;
    if (dcan < 8 || data > sz) { seterr(err, errlen, "dcx: the DCA block runs past the end"); return VG_ERR; }
    const unsigned char *m = h + dcp + 4;
    if (memcmp(m, "DFLT", 4) == 0) {
        if (cn > sz - data) { seterr(err, errlen, "dcx: the stream runs past the end"); return VG_ERR; }
        vgs_add_file(P, "data", 4);
        vgs_add_piece(P, data, cn, un, VGS_ZLIB);
        return VG_OK;
    }
    if (memcmp(m, "EDGE", 4) == 0) {
        unsigned char t[0x24];
        if (dcan < 8 + 0x24 || rd(c, dca + 8, t, 0x24) != VG_OK || memcmp(t, "EgdT", 4) != 0) { seterr(err, errlen, "dcx: no EgdT table"); return VG_ERR; }
        uint32_t th = be32(t + 8), es = be32(t + 12), chunk = be32(t + 16), last = be32(t + 20), cnt = be32(t + 28);
        if (th != 0x24 || es != 0x10 || chunk == 0 || chunk > (1u << 24) || cnt > DCX_MAX_CHUNKS || cnt == 0 ||
            (uint64_t)cnt * 16 > dcan - 8 - 0x24 || (uint64_t)cnt * chunk < un || (uint64_t)(cnt - 1) * chunk >= un ||
            last != un - (uint64_t)(cnt - 1) * chunk) {
            seterr(err, errlen, "dcx: an EgdT table this plugin does not read"); return VG_ERR;
        }
        unsigned char *e = malloc((size_t)cnt * 16 + 1);
        if (!e || rd(c, dca + 8 + 0x24, e, (size_t)cnt * 16) != VG_OK) { free(e); seterr(err, errlen, "dcx: the EgdT table does not read"); return VG_ERR; }
        vgs_add_file(P, "data", 4);
        for (uint32_t k = 0; k < cnt; ++k) {
            const unsigned char *r = e + 16 * (size_t)k;
            uint64_t off = be32(r + 4), n = be32(r + 8), dn = k + 1 < cnt ? chunk : un - (uint64_t)k * chunk;
            uint32_t comp = be32(r + 12);
            if (be32(r) != 0 || comp > 1 || off > sz - data || n > sz - data - off || (!comp && n != dn)) {
                free(e); vgs_parse_free(P); seterr(err, errlen, "dcx: EgdT chunk %u does not fit", k); return VG_ERR;
            }
            vgs_add_piece(P, data + off, n, dn, comp ? VGS_DEFLATE : VGS_STORED);
        }
        free(e);
        return VG_OK;
    }
    seterr(err, errlen, "dcx: method \"%.4s\" is not one this plugin reads (KRAK is Oodle's: closed)", (const char *)m);
    return VG_ERR;
}

static int dcx_recognise(const vg_reader *c)
{
    vgs_parse P;
    int ok = parse(c, &P, NULL, 0) == VG_OK && !P.oom;
    vgs_parse_free(&P);
    return ok;
}

static int dcx_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_list_parsed(&P, c->size, VGARC_FLAT, WHO, fn, user, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static int dcx_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed(c, &P, MAGIC, WHO, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

VGS_ENCODERS(dcx, MAGIC, WHO)

const vg_plugin vg_plugin_dcx = {
    VG_PLUGIN_ABI, "DCX", 1,
    "FromSoftware DCX: DFLT (zlib, the zlib family), EDGE (Demon's Souls: 64 KiB raw deflate chunks) and the older DCP form",
    dcx_recognise, dcx_list, dcx_decode, dcx_encoded_size, dcx_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dcx_record_kept
};
