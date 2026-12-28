/* pdbembed.c - the PDBEMBED format plugin, version 1 (vgplugin.h): Windows programs that carry their own program database
 * (PDB) zlib-compressed after their sections, as ThirteenAG's widescreen fixes and Ultimate ASI Loader do
 * ("PDB_EMBED_V1"). Over the shared engine (vgseg.h). It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the real files). Where the sections end (E): a zlib stream (RFC 1950, its
 * Adler-32 included) of the PDB (an MSF 7.00 file); right after it a 28-byte trailer: u64 the PDB's size, u64 the
 * stream's size, "PDB_EMBED_V1"; then 0 to 16 zero bytes up to the Authenticode signature (the real files have 4 to 11)
 * or to the file's end.
 *
 * MEMBERS: "program" (bytes 0 to E) and "program.pdb" (the inflated stream). The stream is a VGS_ZLIB piece: the zlib
 * family (zfamily.h) when zlib makes it again, else its tokens. The trailer, the padding and the signature are the
 * record's (gaps).
 *
 * RECORD: layout PDBEMBED/1, the shared engine's (vgseg.h) with the magic "VGPDBE1\0". It never changes within this
 * version.
 *
 * Recognised: a PE whose overlay is a zlib stream whose size the trailer states, the trailer right after it, and only
 * zero bytes from there to the signature or the end (at most 16 of them).
 */
#include "vgsegplug.h"
#include "pehdr.h"

static const char MAGIC[8] = { 'V', 'G', 'P', 'D', 'B', 'E', '1', 0 };
#define WHO "pdbembed"

typedef struct pdbe { uint64_t e, zn, dn; } pdbe;

static int read_pdbe(const vg_reader *c, pdbe *p)
{
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int ok = peh_read(c, pi) == VG_OK;
    uint64_t e = pi->end, end = pi->cert_n && pi->cert_at >= pi->end ? pi->cert_at : c->size;
    free(pi);
    if (!ok || e >= end || end - e < 2 + 28) return VG_ERR;
    /* the trailer: "PDB_EMBED_V1" ending at most 16 bytes before `end` (zero padding after it) */
    unsigned char t[28 + 16];
    uint64_t span = end - e - 28 < 16 ? end - e - 28 : 16;
    if (rd(c, end - 28 - span, t, (size_t)(28 + span)) != VG_OK) return VG_ERR;
    for (uint64_t pad = 0; pad <= span; ++pad) {
        const unsigned char *x = t + span - pad;
        if (memcmp(x + 16, "PDB_EMBED_V1", 12) != 0) continue;
        for (uint64_t k = 0; k < pad; ++k) if (x[28 + k] != 0) return VG_ERR;
        uint64_t dn = le64(x), zn = le64(x + 8);
        if (zn != end - pad - 28 - e || zn < 2 || dn > VGS_PIECE_MAX || e > VGS_PIECE_MAX) return VG_ERR;
        unsigned char z[2];
        if (rd(c, e, z, 2) != VG_OK || (z[0] & 0x0f) != 8 || ((unsigned)z[0] << 8 | z[1]) % 31 != 0) return VG_ERR;
        p->e = e; p->zn = zn; p->dn = dn;
        return VG_OK;
    }
    return VG_ERR;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    pdbe p;
    if (read_pdbe(c, &p) != VG_OK) { seterr(err, errlen, "pdbembed: not a program with a PDB_EMBED_V1 trailer"); return VG_ERR; }
    vgs_add_file(P, "program", 7);
    vgs_add_piece(P, 0, p.e, p.e, VGS_STORED);
    vgs_add_file(P, "program.pdb", 11);
    vgs_add_piece(P, p.e, p.zn, p.dn, VGS_ZLIB);
    if (P->oom) { vgs_parse_free(P); seterr(err, errlen, "pdbembed: out of memory"); return VG_ERR; }
    return VG_OK;
}

static int pdbembed_recognise(const vg_reader *c)
{
    pdbe p;
    return read_pdbe(c, &p) == VG_OK;
}

VGS_PLUGIN_CALLS(pdbembed, parse, MAGIC, WHO, VGARC_FLAT)

const vg_plugin vg_plugin_pdbembed = {
    VG_PLUGIN_ABI, "PDBEMBED", 1,
    "Windows program with its PDB zlib-compressed after its sections (PDB_EMBED_V1: ThirteenAG's fixes): the program and "
    "the PDB",
    pdbembed_recognise, pdbembed_list, pdbembed_decode, pdbembed_encoded_size, pdbembed_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = pdbembed_record_kept
};
