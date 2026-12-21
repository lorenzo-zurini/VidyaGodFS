/* fodat.c - the FODAT2 format plugin, version 1 (vgplugin.h): Fallout 2's data files (master.dat, critter.dat,
 * patch000.dat, f2_res.dat, sfall.dat and the mods' .dat files, which Fallout 1in2 and the Restoration Project ship
 * too). Over the shared engine (vgseg.h): a file is stored, or one zlib stream, made again by the zlib family (or kept
 * as its tokens). It reads no side inputs.
 *
 * THE FORMAT (little-endian), as Fallout 2 reads it: the files' data first; then the DIRECTORY: the number of files
 * (32-bit), and per file its name's length (32-bit), its name ('\' between folders), a byte (1: zlib-compressed, 0:
 * stored), its size, its size in the data file and its offset (32-bit each); then the directory's length with that
 * count (32-bit) and the data file's whole length (32-bit). The directory ends exactly where those 8 bytes begin.
 * MEMBERS: every file under its path, its decoded bytes. Everything else (the directory, the two lengths, anything
 * between files) is kept in the record.
 * RECORD LAYOUT FODAT2/1 = vgseg.h's record with magic "VGFODAT2".
 * Recognised: the last 32-bit word is the file's length, and the directory it points to reads to its end exactly.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'F', 'O', 'D', 'A', 'T', '2' };
#define WHO "fodat2"
#define DAT_DIR_MAX (256u << 20)

static int dir_at(const vg_reader *c, uint64_t *at, uint32_t *len)
{
    unsigned char t[8];
    if (c->size < 12 || c->size > UINT32_MAX || rd(c, c->size - 8, t, 8) != VG_OK) return 0;
    *len = le32(t);
    if (le32(t + 4) != c->size || *len < 4 || *len > c->size - 8 || *len > DAT_DIR_MAX) return 0;
    *at = c->size - 8 - *len;
    return 1;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    uint64_t at;
    uint32_t dl;
    if (!dir_at(c, &at, &dl)) { seterr(err, errlen, WHO ": not a Fallout 2 data file (its last word is not its length)"); return VG_ERR; }
    unsigned char *d = malloc(dl);
    int rc = VG_ERR;
    if (!d || rd(c, at, d, dl) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    const uint32_t n = le32(d);
    if (n > VG_MAX_MEMBERS || (uint64_t)n * 17 > dl - 4) { seterr(err, errlen, WHO ": %u files do not fit the directory", n); goto done; }
    size_t i = 4;
    for (uint32_t k = 0; k < n; ++k) {
        if (dl - i < 4) goto cut;
        const uint32_t l = le32(d + i);
        if (l > dl - i - 4 || dl - i - 4 - l < 13) goto cut;
        const unsigned char *nm = d + i + 4, *e = nm + l;
        const unsigned type = e[0];
        const uint32_t real = le32(e + 1), packed = le32(e + 5), off = le32(e + 9);
        if (type > 1) { seterr(err, errlen, WHO ": file %u's type %u (0 stored, 1 zlib)", k, type); goto done; }
        if ((uint64_t)off + packed > at) { seterr(err, errlen, WHO ": file %u lies outside the data", k); goto done; }
        if (!type && real != packed) { seterr(err, errlen, WHO ": stored file %u's sizes differ", k); goto done; }
        if (real > VGS_PIECE_MAX) { seterr(err, errlen, WHO ": file %u of %u bytes", k, real); goto done; }
        vgs_add_file(P, nm, l);
        vgs_add_piece(P, off, packed, real, type ? VGS_ZLIB : VGS_STORED);
        i += 17 + (size_t)l;
    }
    if (i != dl) { seterr(err, errlen, WHO ": %zu bytes after the directory's last file", dl - i); goto done; }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
    goto done;
cut:
    seterr(err, errlen, WHO ": the directory ends inside a file's entry");
done:
    free(d);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int fo_recognise(const vg_reader *c)
{
    vgs_parse P;
    if (parse(c, &P, NULL, 0) != VG_OK) return 0;
    vgs_parse_free(&P);
    return 1;
}

VGS_PLUGIN_CALLS(fo, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_fodat2 = {
    VG_PLUGIN_ABI, "FODAT2", 1,
    "Fallout 2 data file (.dat: master.dat, critter.dat, patch000.dat, mods): files stored or zlib, made again by the zlib family",
    fo_recognise, fo_list, fo_decode, fo_encoded_size, fo_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
