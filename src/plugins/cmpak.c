/* cmpak.c - the CMPAK format plugin, version 1 (vgplugin.h): the small .pak files inside Colin McRae Rally 2005's
 * BIGF archives (data/FrontEnd/FECarP.big, FECarPW.big, podium.big: BIGC, then CMBIG, then "nn_nn.pak", "cu00_1.pak",
 * …: bigc.c). It reads no side inputs.
 *
 * THE FORMAT, as read from all 506 of them: the decoded size and the compressed size (32-bit little-endian; the
 * compressed size is the file's size less these 8 bytes), then one LZSS stream as Haruhiko Okumura's LZSS.C (1989,
 * public domain) makes it: the same coder as BIGC's (segs.h, OLZSS), without BIGC's magic. Every one seen decodes to a
 * DDS texture.
 *
 * CONTENT: the decoded bytes. MEMBERS: one, "data.dds" when the decoded bytes begin with "DDS " (the stream's first
 * bytes are decoded to see it), else "data", VG_IN_CONTENT. RECORD (segs.h, magic "VGCMPAK1"): the 8-byte head RAW, the
 * stream OLZSS (RAW when LZSS.C does not make it again: its decoded bytes still in the content, cut or filled with
 * zeros to the stated size).
 * Recognised, since there is no magic: a compressed size of exactly the file's size less 8 (at least 1), and a decoded
 * size an LZSS.C stream of that size can have (at most 9 times it, at least 8/9 of it less 2) and of at most 256 MiB.
 * A weak signature: the converter keeps it to .pak files.
 */
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char MAGIC[8] = { 'V', 'G', 'C', 'M', 'P', 'A', 'K', '1' };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int cm_head(const vg_reader *c, uint64_t *dec, uint64_t *comp)
{
    unsigned char h[8];
    if (c->size < 9 || c->read(c->ctx, 0, h, 8) != VG_OK) return 0;
    *dec = rd32(h);
    *comp = rd32(h + 4);
    /* (LZSS.C: a flag byte per 8 tokens, a literal 1 byte, a match 2 bytes for 3 to 18) */
    return *comp == c->size - 8 && *dec <= VGSC_STREAM_MAX && *dec <= 9 * *comp && 9 * *dec + 16 >= 8 * *comp;
}

static int cm_recognise(const vg_reader *c)
{
    uint64_t d, n;
    if (!cm_head(c, &d, &n)) return 0;
    /* (arc-classic-b, 12-22) two sizes are a weak signature (a 12-byte NWN2 packet passed them): the file must also hold
     * at least 32 bytes and its stream must open with a literal and decode its first bytes in full */
    if (c->size < 32) return 0;
    unsigned char s[64], o[64];
    const size_t k = n < sizeof s ? (size_t)n : sizeof s;
    size_t used = 0;
    if (c->read(c->ctx, 8, s, k) != VG_OK || !(s[0] & 1)) return 0;
    const uint64_t want = d < 32 ? d : 32;
    return vgsc_olzss_decode(s, k, o, want, &used) == want;
}

static int cm_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t dec, comp;
    if (!cm_head(c, &dec, &comp)) { seterr(err, errlen, "cmpak: not a Colin McRae Rally 2005 .pak (two sizes, an LZSS stream of the file's rest)"); return VG_ERR; }
    unsigned char s[64], d[4] = { 0 };
    size_t k = comp < sizeof s ? (size_t)comp : sizeof s, used = 0;
    if (c->read(c->ctx, 8, s, k) != VG_OK) { seterr(err, errlen, "cmpak: the stream does not read"); return VG_ERR; }
    const uint64_t got = vgsc_olzss_decode(s, k, d, dec < 4 ? dec : 4, &used);
    const char *name = got == 4 && memcmp(d, "DDS ", 4) == 0 ? "data.dds" : "data";
    vg_extent x = { 0, dec };
    vg_member m = { name, dec, VG_FILE, VG_IN_CONTENT, NULL, dec ? 1 : 0, dec ? &x : NULL };
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "cmpak: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

static int cm_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t dec, comp;
    if (!cm_head(c, &dec, &comp)) { seterr(err, errlen, "cmpak: not a Colin McRae Rally 2005 .pak (two sizes, an LZSS stream of the file's rest)"); return VG_ERR; }
    vgsc_build *b = vgsc_begin(c, content, record, "cmpak");
    if (!b) { seterr(err, errlen, "cmpak: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    vgsc_stats st;
    if (vgsc_raw(b, 0, 8, err, errlen) == VG_OK && vgsc_olzss(b, 8, comp, dec, err, errlen) == VG_OK) {
        rc = vgsc_end(b, MAGIC, &st, err, errlen);
        if (rc == VG_OK) seterr(err, errlen, "cmpak: %s", st.fallback ? "the stream kept RAW (LZSS.C does not make it again)" : "the stream made again by LZSS.C");
    }
    vgsc_free(b);
    return rc;
}

static uint64_t cm_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC, "cmpak", err, errlen);
}

static void *cm_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC, "cmpak", err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t cmpak_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_cmpak = {
    VG_PLUGIN_ABI, "CMPAK", 1,
    "Colin McRae Rally 2005's inner .pak (two sizes and an LZSS.C stream, a DDS texture): the stream made again by LZSS.C",
    cm_recognise, cm_list, cm_decode, cm_encoded_size, cm_encoder_open, vgsc_read, vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cmpak_record_kept
};

/* ---- record_kept (vgplugin.h): segs.h's count (vgsc_record_kept) ---- */
static uint64_t cmpak_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC); }
