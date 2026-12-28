/* jz2pak.c - the JZ2PAK format plugin, version 1 (vgplugin.h): Jazz² Resurrection's packs (.pak: Cache/Source.pak, the
 * game's own conversion of Jazz Jackrabbit 2's sprites). Over the shared engine (vgseg.h): each file is one raw deflate
 * stream (the zlib family, as the system zlib makes them; or their tokens). It reads no side inputs.
 *
 * THE FORMAT, as read from the packs themselves (little-endian; a VARINT is LEB128). The pack starts with a UTF-8 BOM
 * and U+1F32A (EF BB BF F0 9F 8C AA) and one more byte; then the files' data back to back; then the DIRECTORY; then a
 * 16-byte FOOTER: U+1F32A (F0 9F 8C AA), 4 bytes (01 00 04 00 in every pack seen), and the directory's offset (64-bit).
 * The directory: a varint 0 (the packs seen have no folders: any other value is refused), the number of files
 * (varint), and per file its flags (varint: 256, a deflate stream, in every pack seen; any other is refused), its 8-byte
 * HASH (the packs keep no names: the files are found by a hash of their paths, sorted by it), and its offset, decoded
 * size and stored size (varints). The directory must end where the footer begins.
 *
 * MEMBERS: every file named by its hash, 16 hexadecimal digits in the order its bytes are stored; its bytes the
 * inflated stream (the sprites Jazz² writes, ".aura" files: their own magic, U+2604 U+FE0F). Everything else (the
 * header, the directory, the footer) is kept in the record. Recognised: the header's 7 bytes, the footer's U+1F32A and
 * a directory offset inside the pack.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'J', 'Z', '2', 'P', 'K', '1' };
#define WHO "jz2pak"
#define JZ_DIR_MAX (64u << 20)
#define JZ_FLAG_DEFLATE 256u

static const unsigned char HEAD[7] = { 0xEF, 0xBB, 0xBF, 0xF0, 0x9F, 0x8C, 0xAA };
static const unsigned char FOOT[4] = { 0xF0, 0x9F, 0x8C, 0xAA };

static int dir_at(const vg_reader *c, uint64_t *at)
{
    unsigned char h[8], f[16];
    if (c->size < 8 + 16 || rd(c, 0, h, 8) != VG_OK || memcmp(h, HEAD, 7) != 0) return 0;
    if (rd(c, c->size - 16, f, 16) != VG_OK || memcmp(f, FOOT, 4) != 0) return 0;
    *at = le64(f + 8);
    return *at >= 8 && *at <= c->size - 16;
}

static int varint(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (unsigned sh = 0; sh < 64; sh += 7) {
        if (*i >= n) return 0;
        const unsigned b = p[(*i)++];
        *v |= (uint64_t)(b & 0x7f) << sh;
        if (!(b & 0x80)) return sh < 63 || (b & 0x7f) <= 1;
    }
    return 0;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    uint64_t at;
    if (!dir_at(c, &at)) { seterr(err, errlen, WHO ": not a Jazz² pack"); return VG_ERR; }
    const uint64_t dn64 = c->size - 16 - at;
    if (dn64 > JZ_DIR_MAX) { seterr(err, errlen, WHO ": a directory of %llu bytes", (unsigned long long)dn64); return VG_ERR; }
    const size_t dn = (size_t)dn64;
    unsigned char *d = malloc(dn ? dn : 1);
    int rc = VG_ERR;
    if (!d || rd(c, at, d, dn) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    size_t i = 0;
    uint64_t folders, n;
    if (!varint(d, dn, &i, &folders) || !varint(d, dn, &i, &n)) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    if (folders) { seterr(err, errlen, WHO ": a directory with folders (%llu): a layout not seen", (unsigned long long)folders); goto done; }
    if (n > VG_MAX_MEMBERS || n > dn) { seterr(err, errlen, WHO ": %llu files do not fit the directory", (unsigned long long)n); goto done; }
    for (uint64_t k = 0; k < n; k++) {
        uint64_t flags, off, size, csize;
        if (!varint(d, dn, &i, &flags) || dn - i < 8) goto cut;
        const unsigned char *h = d + i;
        i += 8;
        if (!varint(d, dn, &i, &off) || !varint(d, dn, &i, &size) || !varint(d, dn, &i, &csize)) goto cut;
        if (flags != JZ_FLAG_DEFLATE) { seterr(err, errlen, WHO ": file %llu's flags %llu: a layout not seen", (unsigned long long)k, (unsigned long long)flags); goto done; }
        if (off < 8 || off > at || csize > at - off || size > VGS_PIECE_MAX) { seterr(err, errlen, WHO ": file %llu is outside the data", (unsigned long long)k); goto done; }
        char name[17];
        for (int b = 0; b < 8; b++) snprintf(name + 2 * b, 3, "%02x", h[b]);
        vgs_add_file(P, name, 16);
        vgs_add_piece(P, off, csize, size, VGS_DEFLATE);
    }
    if (i != dn) { seterr(err, errlen, WHO ": %zu bytes after the directory's last file", dn - i); goto done; }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
    goto done;
cut:
    seterr(err, errlen, WHO ": the directory ends inside its files");
done:
    free(d);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int jz_recognise(const vg_reader *c)
{
    uint64_t at;
    return dir_at(c, &at);
}

VGS_PLUGIN_CALLS(jz, parse, MAGIC, WHO, VGARC_FLAT)

const vg_plugin vg_plugin_jz2pak = {
    VG_PLUGIN_ABI, "JZ2PAK", 1,
    "Jazz² Resurrection pack (.pak: Cache/Source.pak): raw deflate files named by their hashes, made again by the zlib family",
    jz_recognise, jz_list, jz_decode, jz_encoded_size, jz_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = jz_record_kept
};
