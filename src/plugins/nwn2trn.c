/* nwn2trn.c - the NWN2TRN format plugin, version 1 (vgplugin.h): Neverwinter Nights 2's area terrain files (.trn, .trx,
 * the "NWN2" packet files of version 2.3 inside the modules' ERFs). Over the shared engine (vgseg.h): a packet is
 * stored, or (a "COMP" packet: the baked walkmesh, ASWM) a zlib stream made again by the zlib family. It reads no side
 * inputs.
 *
 * THE FORMAT (little-endian), as the game reads it: "NWN2", the version 2.3 (16-bit each), the number of packets
 * (32-bit), then per packet its type (4 characters: TRWH, TRRN, WATR, ASWM) and its offset (32-bit); at its offset a
 * packet repeats its type, then its length (32-bit) and its data. A packet whose data begins "COMP" is the stored length
 * and the decoded length (32-bit each) and then a zlib stream of that stored length.
 * MEMBERS: every packet as "NNN.TYPE" (its number, three digits), its data (a COMP packet: its decoded bytes). The
 * header, the packets' type and length and a COMP packet's 12 bytes are kept in the record.
 * RECORD LAYOUT NWN2TRN/1 = vgseg.h's record with magic "VGNWN2T1".
 * Recognised: "NWN2" 2.3, packets that repeat their type and lie inside the file without overlapping. (The models,
 * .mdb, "NWN2" 1.12, are model data and not this plugin's.)
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'N', 'W', 'N', '2', 'T', '1' };
#define WHO "nwn2trn"
#define NWN2_PACKETS_MAX 65536u

static uint32_t le16v(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[12];
    if (c->size < 12 || rd(c, 0, h, 12) != VG_OK || memcmp(h, "NWN2", 4) != 0 || le16v(h + 4) != 2 || le16v(h + 6) != 3) {
        seterr(err, errlen, WHO ": not an NWN2 terrain file (\"NWN2\" 2.3)");
        return VG_ERR;
    }
    const uint32_t n = le32(h + 8);
    if (n > NWN2_PACKETS_MAX || 12ull + 8ull * n > c->size) { seterr(err, errlen, WHO ": %u packets do not fit", n); return VG_ERR; }
    unsigned char *t = malloc(8u * n + 1);
    int rc = VG_ERR;
    if (!t || rd(c, 12, t, 8u * n) != VG_OK) { seterr(err, errlen, WHO ": the packet table does not read"); goto done; }
    for (uint32_t k = 0; k < n; ++k) {
        const uint64_t at = le32(t + 8 * k + 4);
        unsigned char ph[20];
        if (at < 12ull + 8ull * n || at > c->size || c->size - at < 8 || rd(c, at, ph, 8) != VG_OK || memcmp(ph, t + 8 * k, 4) != 0) {
            seterr(err, errlen, WHO ": packet %u does not repeat its type inside the file", k);
            goto done;
        }
        const uint64_t len = le32(ph + 4);
        if (len > c->size - at - 8) { seterr(err, errlen, WHO ": packet %u runs past the end", k); goto done; }
        char name[16];
        snprintf(name, sizeof name, "%03u.", k);
        for (int q = 0; q < 4; ++q) name[4 + q] = (ph[q] >= 0x21 && ph[q] < 0x7F && ph[q] != '/' && ph[q] != '\\') ? (char)ph[q] : '_';
        name[8] = 0;
        vgs_add_file(P, name, 8);
        if (len >= 12 && rd(c, at + 8, ph + 8, 12) == VG_OK && memcmp(ph + 8, "COMP", 4) == 0 && 12ull + le32(ph + 12) == len &&
            le32(ph + 16) <= VGS_PIECE_MAX)
            vgs_add_piece(P, at + 20, le32(ph + 12), le32(ph + 16), VGS_ZLIB);
        else
            vgs_add_piece(P, at + 8, len, len, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
done:
    free(t);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int nw_recognise(const vg_reader *c)
{
    vgs_parse P;
    if (parse(c, &P, NULL, 0) != VG_OK) return 0;
    vgs_parse_free(&P);
    return 1;
}

VGS_PLUGIN_CALLS(nw, parse, MAGIC, WHO, VGARC_FLAT)

const vg_plugin vg_plugin_nwn2trn = {
    VG_PLUGIN_ABI, "NWN2TRN", 1,
    "Neverwinter Nights 2 terrain (.trn, .trx: \"NWN2\" 2.3 packets): every packet a member, COMP packets' zlib made again",
    nw_recognise, nw_list, nw_decode, nw_encoded_size, nw_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = nw_record_kept
};
