/* yaz0.c - the YAZ0 format plugin, versions 1 and 2 (vgplugin.h): Nintendo's Yaz0 compressed files (".szs", ".sbfres",
 * ".sarc" as "s…" files, ".pack" content: GameCube, Wii, Wii U, Switch). Over the shared engine (vgseg.h). It reads no
 * side inputs.
 *
 * THE FORMAT. "Yaz0", the decoded size (big-endian), 4 bytes (0, or the data's alignment on Wii U and Switch), 4 zero
 * bytes; then groups: a flag byte, then eight chunks, high bit first: a literal byte (bit set) or a match (bit clear:
 * two bytes NR RR, the distance RRR + 1 back, the length N + 2, or with N 0 a third byte, its length + 0x12), until the
 * decoded size is reached. Bytes after the stream's end (padding) are the record's.
 *
 * Nintendo's encoder is closed, and Yaz0's encoders are not unique (each decides its matches its own way), so the
 * stream is kept as its OPS (vgseg.h's VGS_YAZ0): the stream with every literal byte taken out, the literals coming back
 * from the content; any stream is made again exactly from its ops, whatever made it.
 *
 * VERSION 2 (magic "VGYAZ02\0") keeps the ops as the LZ model's body instead (lzmodel.h: what a predictor run over the
 * decoded bytes does not guess; Nintendo's Switch encoder's streams cost a few percent of the file) when it is clearly
 * smaller than them. Version 1 is unchanged.
 *
 * VERSION 3 (magic "VGYAZ03\0") keeps no ops at all for a stream Nintendo's Wii U / Switch encoder makes again
 * (yaz0nx.h: zlib's lazy matcher sending Yaz0; Breath of the Wild's and Mario Kart 8 Deluxe's), else as version 2.
 * Versions 1 and 2 are unchanged.
 *
 * MEMBER: one file, "data", the decoded bytes. Recognised: "Yaz0", a decoded size of at most VGS_PIECE_MAX, a file of
 * at least 16 bytes. A stream that does not decode is kept RAW (zeros as its content).
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'Y', 'A', 'Z', '0', '1', 0 };
static const char MAGIC2[8] = { 'V', 'G', 'Y', 'A', 'Z', '0', '2', 0 };
static const char MAGIC3[8] = { 'V', 'G', 'Y', 'A', 'Z', '0', '3', 0 };
#define WHO "yaz0"

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[16];
    if (c->size < 16 || rd(c, 0, h, 16) != VG_OK || memcmp(h, "Yaz0", 4) != 0) { seterr(err, errlen, "yaz0: not a Yaz0 file"); return VG_ERR; }
    uint64_t dn = be32(h + 4);
    if (dn > VGS_PIECE_MAX || c->size > VGS_PIECE_MAX) { seterr(err, errlen, "yaz0: larger than %llu bytes", (unsigned long long)VGS_PIECE_MAX); return VG_ERR; }
    vgs_add_file(P, "data", 4);
    vgs_add_piece(P, 0, c->size, dn, VGS_YAZ0);
    if (P->oom) { vgs_parse_free(P); seterr(err, errlen, "yaz0: out of memory"); return VG_ERR; }
    return VG_OK;
}

static int yaz0_recognise(const vg_reader *c)
{
    unsigned char h[16];
    return c->size >= 16 && c->size <= VGS_PIECE_MAX && rd(c, 0, h, 16) == VG_OK && memcmp(h, "Yaz0", 4) == 0 && be32(h + 4) <= VGS_PIECE_MAX;
}

VGS_PLUGIN_CALLS(yaz0, parse, MAGIC, WHO, VGARC_FLAT)
VGS_ENCODERS(yaz02, MAGIC2, WHO)
VGS_ENCODERS(yaz03, MAGIC3, WHO)

static int yaz02_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed_m(c, &P, MAGIC2, WHO, 1, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static int yaz03_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed_m(c, &P, MAGIC3, WHO, 3, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

const vg_plugin vg_plugin_yaz0 = {
    VG_PLUGIN_ABI, "YAZ0", 1,
    "Nintendo Yaz0 (.szs, .sbfres, …): the decoded file, the stream kept as its matches (literals from the content)",
    yaz0_recognise, yaz0_list, yaz0_decode, yaz0_encoded_size, yaz0_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = yaz0_record_kept
};

const vg_plugin vg_plugin_yaz02 = {
    VG_PLUGIN_ABI, "YAZ0", 2,
    "Nintendo Yaz0 (.szs, .sbfres, …): the decoded file, the stream kept by the LZ model (else its matches)",
    yaz0_recognise, yaz0_list, yaz02_decode, yaz02_encoded_size, yaz02_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = yaz02_record_kept
};

const vg_plugin vg_plugin_yaz03 = {
    VG_PLUGIN_ABI, "YAZ0", 3,
    "Nintendo Yaz0 (.szs, .sbfres, …): the decoded file; a stream Nintendo's Wii U / Switch encoder makes again costs "
    "nothing, any other is kept by the LZ model (else its matches)",
    yaz0_recognise, yaz0_list, yaz03_decode, yaz03_encoded_size, yaz03_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = yaz03_record_kept
};
