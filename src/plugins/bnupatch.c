/* bnupatch.c - the BNUPATCH format plugin, version 1 (vgplugin.h): a whole file as Blizzard's BNUpdate patcher stores it
 * in a patch archive (Warcraft III's Patch_War3.mpq and Patch_War3x.mpq, inside every War3ROC_/War3TFT_ patch program of
 * patches 1.14 to 1.27b). A coded format over segrec.h. It reads no side inputs.
 *
 * THE FORMAT (read from the real files; every member of the patch archives begins so). A 24-byte header, little-endian:
 *   u16 its size (24), u8 4 (the format's version), u8 the entry's kind, u32 a checksum of the file the patch applies to,
 *   u32 that file's size, u32 the size of the file the patch makes, u64 a Windows FILETIME;
 * then the entry's data. Kind 1 is A WHOLE FILE: the checksum and old size are 0 and the data is the new file itself, as
 * it is (a map, a sound, a picture, a program: 97% of the entries, most of the bytes). Kinds 0, 2 and 4 are BINARY DIFFS
 * against the installed file (kind 2: a BSDIFF40 patch with 32-bit fields; kind 4: the same behind a 32-bit size and
 * Blizzard's byte coding; kind 0, patches 1.14 and before: an older diff of copy commands): delta data, not a container of
 * files, so they are not this plugin's (plain under the 12-18 line).
 *
 * CONTENT: the file (the data after the header). MEMBERS: "data", the file. RECORD LAYOUT BNUPATCH/1 (segrec.h, trailer
 * magic "VGBNUP01", no head, no coded kinds): SR_RAW (the 24-byte header), SR_STORED (the file). Seeking is free: the
 * file is stored as it is.
 *
 * Recognised: 18 00 04 01, a zero checksum and old size, and a new size equal to the bytes after the header.
 */
#include "segrec.h"
#include "vgplugin.h"

#include <string.h>

#define WHO "bnupatch"
#define HDR 24u

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static const sr_plugin SP = { WHO, { 'V', 'G', 'B', 'N', 'U', 'P', '0', '1' }, 0, NULL, NULL, NULL, NULL };

static int is_whole(const vg_reader *c)
{
    unsigned char h[HDR];
    if (c->size < HDR || c->size - HDR > UINT32_MAX || sr_rd(c, 0, h, HDR) != VG_OK) return 0;
    return h[0] == HDR && h[1] == 0 && h[2] == 4 && h[3] == 1 && le32(h + 4) == 0 && le32(h + 8) == 0 && le32(h + 12) == c->size - HDR;
}

static int bnu_recognise(const vg_reader *c) { return is_whole(c); }

static int bnu_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    if (!is_whole(c)) { sr_seterr(err, errlen, WHO ": not a BNUpdate whole-file entry (18 00 04 01, its size after the header)"); return VG_ERR; }
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) return VG_ERR;
    int rc = sr_raw(b, c, 0, HDR, err, errlen);
    if (rc == VG_OK && c->size > HDR) rc = sr_stored(b, c, HDR, c->size - HDR, err, errlen);
    if (rc == VG_OK) rc = sr_finish(b, c->size, err, errlen);
    sr_build_free(b);
    return rc;
}

static int bnu_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!is_whole(c)) { sr_seterr(err, errlen, WHO ": not a BNUpdate whole-file entry (18 00 04 01, its size after the header)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, c->size - HDR, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static uint64_t bnu_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *bnu_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int bnu_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void bnu_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t bnupatch_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_bnupatch = {
    VG_PLUGIN_ABI, "BNUPATCH", 1,
    "Blizzard BNUpdate patch archives' whole-file entries (Warcraft III patches 1.14 to 1.27b): the 24-byte header kept, "
    "the file itself as the member",
    bnu_recognise, bnu_list, bnu_decode, bnu_encoded_size, bnu_encoder_open, bnu_encode, bnu_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bnupatch_record_kept
};

/* ---- record_kept (vgplugin.h): RAW and STORED segments only (no coded kind): layout ---- */
static uint64_t bnupatch_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, NULL); }
