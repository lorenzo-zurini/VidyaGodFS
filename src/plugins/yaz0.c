/* yaz0.c - the YAZ0 format plugin, version 1 (vgplugin.h): Nintendo's Yaz0 compressed files (".szs", ".sbfres",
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
 * MEMBER: one file, "data", the decoded bytes. Recognised: "Yaz0", a decoded size of at most VGS_PIECE_MAX, a file of
 * at least 16 bytes. A stream that does not decode is kept RAW (zeros as its content).
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'Y', 'A', 'Z', '0', '1', 0 };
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

const vg_plugin vg_plugin_yaz0 = {
    VG_PLUGIN_ABI, "YAZ0", 1,
    "Nintendo Yaz0 (.szs, .sbfres, …): the decoded file, the stream kept as its matches (literals from the content)",
    yaz0_recognise, yaz0_list, yaz0_decode, yaz0_encoded_size, yaz0_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
