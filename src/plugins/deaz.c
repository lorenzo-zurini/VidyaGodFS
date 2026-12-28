/* deaz.c - the DEAZ format plugin, version 1 (vgplugin.h): Jazz² Resurrection's packs ("DeaZ": Content/Main.dz and the
 * converted tilesets, the .set files of Content/Tilesets, of version 0.7). Over the shared engine (vgseg.h): a file is stored, or a
 * raw deflate stream made again by the zlib family (or kept as its tokens). It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from all 42 real packs: "DeaZ", a version (1), the directory's length (32-bit);
 * the DIRECTORY from byte 9, one entry and, for a folder, its children after it (depth first): a flags byte (1: a folder;
 * 2: a file; 4 with 2: the file is raw deflate), the name (NUL-ended; the root's is empty), then a folder's number of
 * children (16-bit) or a file's offset from the data's start and its length in the pack (32-bit each). The data starts
 * where the directory ends; the files lie back to back to the pack's end.
 * MEMBERS: every file under its folders' names, its bytes (a deflated file's decoded bytes: the directory does not state
 * their size, so list inflates each to count them). RECORD LAYOUT DEAZ/1 = vgseg.h's record with magic "VGDEAZ1\0".
 * Recognised: "DeaZ", version 1, a directory that ends exactly at its stated length and files inside the data.
 */
#include "vgsegplug.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'D', 'E', 'A', 'Z', '1', 0 };
#define WHO "deaz"
#define DEAZ_DIR_MAX (64u << 20)
#define DEAZ_DEPTH 64

static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }

typedef struct dz { const unsigned char *d; size_t dn, i; uint64_t base, size; const vg_reader *c; vgs_parse *P; char *path; char *err; size_t errlen; } dz;

/* the decoded size of the raw deflate stream at [at, at + n); UINT64_MAX when it does not inflate whole */
static uint64_t inflated_size(const vg_reader *c, uint64_t at, uint64_t n)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return UINT64_MAX;
    unsigned char in[65536], out[65536];
    uint64_t made = 0, pos = 0;
    int r = Z_OK;
    while (r == Z_OK) {
        if (!z.avail_in) {
            const size_t k = n - pos < sizeof in ? (size_t)(n - pos) : sizeof in;
            if (!k || rd(c, at + pos, in, k) != VG_OK) break;
            pos += k;
            z.next_in = in;
            z.avail_in = (uInt)k;
        }
        z.next_out = out;
        z.avail_out = sizeof out;
        r = inflate(&z, Z_NO_FLUSH);
        made += sizeof out - z.avail_out;
        if (made > VGS_PIECE_MAX) { r = Z_DATA_ERROR; break; }
    }
    inflateEnd(&z);
    return r == Z_STREAM_END ? made : UINT64_MAX;
}

static int entry(dz *Z, size_t pl, int depth)
{
    if (depth > DEAZ_DEPTH) { seterr(Z->err, Z->errlen, WHO ": folders nested past %d", DEAZ_DEPTH); return VG_ERR; }
    if (Z->i >= Z->dn) goto cut;
    const unsigned fl = Z->d[Z->i++];
    const unsigned char *nm = Z->d + Z->i;
    const unsigned char *e = memchr(nm, 0, Z->dn - Z->i);
    if (!e) goto cut;
    const size_t l = (size_t)(e - nm);
    Z->i += l + 1;
    size_t q = pl;
    if (l) {
        if (q + l + 2 > VG_MAX_PATH) { seterr(Z->err, Z->errlen, WHO ": a path too long"); return VG_ERR; }
        if (q) Z->path[q++] = '/';
        memcpy(Z->path + q, nm, l);
        q += l;
    }
    if (fl == 1) {
        if (Z->dn - Z->i < 2) goto cut;
        const unsigned cnt = le16(Z->d + Z->i);
        Z->i += 2;
        for (unsigned k = 0; k < cnt; ++k) if (entry(Z, q, depth + 1) != VG_OK) return VG_ERR;
        return VG_OK;
    }
    if (fl != 2 && fl != 6) { seterr(Z->err, Z->errlen, WHO ": an entry's flags %u (1, 2 or 6)", fl); return VG_ERR; }
    if (Z->dn - Z->i < 8) goto cut;
    const uint64_t off = le32(Z->d + Z->i), n = le32(Z->d + Z->i + 4);
    Z->i += 8;
    if (off > Z->size - Z->base || n > Z->size - Z->base - off) { seterr(Z->err, Z->errlen, WHO ": a file lies outside the data"); return VG_ERR; }
    uint64_t dn = n;
    uint32_t kind = VGS_STORED;
    if (fl == 6) {
        kind = VGS_DEFLATE;
        dn = n ? inflated_size(Z->c, Z->base + off, n) : 0;
        if (dn == UINT64_MAX) { kind = VGS_STORED; dn = n; }   /* (a stream that does not inflate: its bytes as they are) */
    }
    vgs_add_file(Z->P, Z->path, q);
    vgs_add_piece(Z->P, Z->base + off, n, dn, kind);
    return VG_OK;
cut:
    seterr(Z->err, Z->errlen, WHO ": the directory ends inside an entry");
    return VG_ERR;
}

static int head(const vg_reader *c, uint32_t *dl)
{
    unsigned char h[9];
    if (c->size < 9 || rd(c, 0, h, 9) != VG_OK || memcmp(h, "DeaZ", 4) != 0 || h[4] != 1) return 0;
    *dl = le32(h + 5);
    return *dl >= 4 && *dl <= DEAZ_DIR_MAX && *dl <= c->size - 9;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    uint32_t dl;
    if (!head(c, &dl)) { seterr(err, errlen, WHO ": not a Jazz² Resurrection pack (\"DeaZ\", version 1)"); return VG_ERR; }
    unsigned char *d = malloc(dl);
    char *path = malloc(VG_MAX_PATH);
    int rc = VG_ERR;
    if (!d || !path || rd(c, 9, d, dl) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    dz Z = { d, dl, 0, 9ull + dl, c->size, c, P, path, err, errlen };
    if (entry(&Z, 0, 0) != VG_OK) goto done;
    if (Z.i != dl) { seterr(err, errlen, WHO ": %zu bytes after the directory's last entry", dl - Z.i); goto done; }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
done:
    free(d);
    free(path);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int dz_recognise(const vg_reader *c)
{
    uint32_t dl;
    return head(c, &dl);
}

VGS_PLUGIN_CALLS(dz, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_deaz = {
    VG_PLUGIN_ABI, "DEAZ", 1,
    "Jazz² Resurrection pack (\"DeaZ\": Main.dz, the tilesets' .set): files stored or raw deflate, made again by the zlib family",
    dz_recognise, dz_list, dz_decode, dz_encoded_size, dz_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dz_record_kept
};
