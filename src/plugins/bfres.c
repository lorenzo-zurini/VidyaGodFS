/* bfres.c - the BFRES and BNTX format plugins, version 1 (vgplugin.h): NintendoWare's Switch binary resources, a model
 * file (".bfres", in a Yaz0 ".sbfres": Mario Kart 8 Deluxe, Breath of the Wild) and the texture archive it embeds
 * (".bntx", also a file of its own). Over the shared engine (vgseg.h): every member is a stored range, the rest (the
 * structures, their pointers, the string pool, the relocation table, the padding) the record's gaps. They read no side
 * inputs.
 *
 * THE COMMON HEADER (32 bytes, little-endian, "NX" binary files): the 8-byte magic ("FRES    ", "BNTX\0\0\0\0"), the
 * version (4 bytes), the byte order mark (FF FE), the alignment's log2 and the target's address size (1 byte each), the
 * file name's offset (4), flags (2), the first block's offset (2), the relocation table's offset (4) and the file's size
 * (4). Every pointer in the file is a 64-bit offset from the file's start (the relocation table turns them into
 * addresses when the file is loaded).
 *
 * BFRES (versions 0.2 and 0.5 seen: the same layout up to what is read here). After the common header: the name, then
 * per resource kind (models, skeletal, material, bone visibility, shape and scene animations) the array's and the
 * dictionary's offsets (8 each, 0x28 to 0x87); the memory pool (0x88), the BUFFER INFO (0x90: 4 bytes, the buffer's size
 * (4), its offset (8): every model's vertex and index buffers, back to back), the EXTERNAL FILES' array (0x98: per file
 * its offset (8), size (4) and 4 bytes) and dictionary (0xA0); 8 bytes; the string pool's offset (0xB0) and size (4);
 * the counts (2 bytes each: models, the five animation kinds, external files at 0xC8).
 * A dictionary ("_DIC" or 0, then a count c (4), then c + 1 16-byte nodes: the first the root, each one's name's offset
 * at its byte 8) names its array's entries in order. A string is a 2-byte length then its bytes (and a NUL).
 *
 * BNTX. After the common header: "NX  ", the texture count (4), the textures' pointer array (8), the data block (8:
 * "BRTD", 4 bytes, its size (8), then the image data), the dictionary (8), the string dictionary's size (4). Each
 * texture's "BRTI" block: its mipmap count (2, at 0x16), the image's size (4, at 0x50, every mip level and array layer
 * together), its name (8, at 0x60) and its mipmap offsets' array (8, at 0x70): the image is [the first mip level's
 * offset, + the image's size).
 *
 * MEMBERS. A BFRES: each external file by its dictionary name (an embedded "textures.bntx", a shader archive, a
 * "TexInfo.txt"), and "buffers" (the vertex and index buffers) when it has them. A BNTX: each texture's image by its
 * name. Names are flat (VGARC_FLAT); duplicates get "~2", … Two members over the very same bytes are one piece; members
 * that overlap otherwise are refused (no file seen does).
 * Recognised: the magic, the byte order mark FF FE, a header and stated file size that fit the container.
 */
#include "vgsegplug.h"

static const char MAGIC_BFRES[8] = { 'V', 'G', 'B', 'F', 'R', 'S', '1', 0 };
static const char MAGIC_BNTX[8] = { 'V', 'G', 'B', 'N', 'T', 'X', '1', 0 };

#define NX_MAX_ENTRIES 65536u          /* textures or external files, at most */

typedef struct nxfile {
    const vg_reader *c;
    uint64_t size;                     /* the file's own size (its header's; at most the container's) */
} nxfile;

static int nx_u64(const nxfile *f, uint64_t at, uint64_t *v)
{
    unsigned char b[8];
    if (at > f->size || 8 > f->size - at || rd(f->c, at, b, 8) != VG_OK) return VG_ERR;
    *v = le64(b);
    return VG_OK;
}

static int nx_u32(const nxfile *f, uint64_t at, uint32_t *v)
{
    unsigned char b[4];
    if (at > f->size || 4 > f->size - at || rd(f->c, at, b, 4) != VG_OK) return VG_ERR;
    *v = le32(b);
    return VG_OK;
}

static int nx_u16(const nxfile *f, uint64_t at, uint32_t *v)
{
    unsigned char b[2];
    if (at > f->size || 2 > f->size - at || rd(f->c, at, b, 2) != VG_OK) return VG_ERR;
    *v = (uint32_t)b[0] | (uint32_t)b[1] << 8;
    return VG_OK;
}

/* the string at `at` (a 2-byte length, then its bytes) into buf (room VG_MAX_PATH): its length, or -1 */
static long nx_string(const nxfile *f, uint64_t at, char *buf)
{
    uint32_t n;
    if (nx_u16(f, at, &n) != VG_OK || n == 0 || n >= VG_MAX_PATH || at + 2 > f->size || n > f->size - at - 2) return -1;
    if (rd(f->c, at + 2, buf, n) != VG_OK) return -1;
    if (memchr(buf, 0, n)) return -1;
    buf[n] = 0;
    return (long)n;
}

/* the common header: its magic, the byte order mark, the stated size (at most the container's) */
static int nx_head(const vg_reader *c, const char *magic, nxfile *f)
{
    unsigned char h[32];
    if (c->size < 32 || rd(c, 0, h, 32) != VG_OK || memcmp(h, magic, 8) != 0) return 0;
    if (h[12] != 0xFF || h[13] != 0xFE) return 0;
    uint64_t sz = le32(h + 28);
    if (sz < 32 || sz > c->size) return 0;
    f->c = c;
    f->size = sz;
    return 1;
}

/* the i-th name of a dictionary at `dic` (count entries at least) */
static long nx_dict_name(const nxfile *f, uint64_t dic, uint32_t i, char *buf)
{
    uint64_t at;
    if (nx_u64(f, dic + 8 + 16 * (uint64_t)(i + 1) + 8, &at) != VG_OK) return -1;
    return nx_string(f, at, buf);
}

/* ---- BFRES ---------------------------------------------------------------------------------------------------- */

static int bfres_parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    nxfile f;
    if (!nx_head(c, "FRES    ", &f) || f.size < 0xD0) { seterr(err, errlen, "bfres: not a BFRES this plugin reads"); return VG_ERR; }
    uint64_t binfo, ext, extdic;
    uint32_t next;
    if (nx_u64(&f, 0x90, &binfo) != VG_OK || nx_u64(&f, 0x98, &ext) != VG_OK || nx_u64(&f, 0xA0, &extdic) != VG_OK ||
        nx_u16(&f, 0xC8, &next) != VG_OK) {
        seterr(err, errlen, "bfres: the header does not read"); return VG_ERR;
    }
    char *name = malloc(VG_MAX_PATH);
    if (!name) { seterr(err, errlen, "bfres: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    if (next) {
        uint32_t dn;
        if (!ext || !extdic || nx_u32(&f, extdic + 4, &dn) != VG_OK || dn < next || next > NX_MAX_ENTRIES) {
            seterr(err, errlen, "bfres: the external files' table does not read"); goto done;
        }
        for (uint32_t i = 0; i < next; ++i) {
            uint64_t at;
            uint32_t n;
            if (nx_u64(&f, ext + 16 * (uint64_t)i, &at) != VG_OK || nx_u32(&f, ext + 16 * (uint64_t)i + 8, &n) != VG_OK) {
                seterr(err, errlen, "bfres: external file %u does not read", i); goto done;
            }
            if (at > f.size || n > f.size - at) { seterr(err, errlen, "bfres: external file %u runs past the end", i); goto done; }
            long nl = nx_dict_name(&f, extdic, i, name);
            if (nl < 0) { seterr(err, errlen, "bfres: external file %u's name does not read", i); goto done; }
            vgs_add_file(P, name, (size_t)nl);
            if (n) vgs_add_piece(P, at, n, n, VGS_STORED);
        }
    }
    if (binfo) {
        uint32_t bn;
        uint64_t bat;
        if (nx_u32(&f, binfo + 4, &bn) != VG_OK || nx_u64(&f, binfo + 8, &bat) != VG_OK || bat > f.size || bn > f.size - bat) {
            seterr(err, errlen, "bfres: the buffer info does not read"); goto done;
        }
        vgs_add_file(P, "buffers", 7);
        if (bn) vgs_add_piece(P, bat, bn, bn, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, "bfres: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(name);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int bfres_recognise(const vg_reader *c)
{
    nxfile f;
    return nx_head(c, "FRES    ", &f) && f.size >= 0xD0;
}

VGS_PLUGIN_CALLS(bfres, bfres_parse, MAGIC_BFRES, "bfres", VGARC_FLAT)

const vg_plugin vg_plugin_bfres = {
    VG_PLUGIN_ABI, "BFRES", 1,
    "NintendoWare Switch model resource (.bfres; Mario Kart 8 Deluxe, Breath of the Wild): its external files (the "
    "embedded BNTX, shader archive) and its vertex and index buffers stored",
    bfres_recognise, bfres_list, bfres_decode, bfres_encoded_size, bfres_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};

/* ---- BNTX ----------------------------------------------------------------------------------------------------- */

static int bntx_parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    static const char mag[8] = { 'B', 'N', 'T', 'X', 0, 0, 0, 0 };
    nxfile f;
    unsigned char nx[4];
    if (!nx_head(c, mag, &f) || f.size < 0x40 || rd(c, 0x20, nx, 4) != VG_OK || memcmp(nx, "NX  ", 4) != 0) {
        seterr(err, errlen, "bntx: not a BNTX this plugin reads"); return VG_ERR;
    }
    uint32_t count;
    uint64_t arr;
    if (nx_u32(&f, 0x24, &count) != VG_OK || nx_u64(&f, 0x28, &arr) != VG_OK || count > NX_MAX_ENTRIES) {
        seterr(err, errlen, "bntx: the texture table does not read"); return VG_ERR;
    }
    char *name = malloc(VG_MAX_PATH);
    if (!name) { seterr(err, errlen, "bntx: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t ti, nat, ptrs, mip0;
        uint32_t mips, isz;
        unsigned char m[4];
        if (nx_u64(&f, arr + 8 * (uint64_t)i, &ti) != VG_OK || ti > f.size || 0xA0 > f.size - ti || rd(c, ti, m, 4) != VG_OK ||
            memcmp(m, "BRTI", 4) != 0) {
            seterr(err, errlen, "bntx: texture %u's BRTI does not read", i); goto done;
        }
        if (nx_u16(&f, ti + 0x16, &mips) != VG_OK || nx_u32(&f, ti + 0x50, &isz) != VG_OK || nx_u64(&f, ti + 0x60, &nat) != VG_OK ||
            nx_u64(&f, ti + 0x70, &ptrs) != VG_OK) {
            seterr(err, errlen, "bntx: texture %u's BRTI does not read", i); goto done;
        }
        long nl = nx_string(&f, nat, name);
        if (nl < 0) { seterr(err, errlen, "bntx: texture %u's name does not read", i); goto done; }
        vgs_add_file(P, name, (size_t)nl);
        if (!isz) continue;
        if (!mips || nx_u64(&f, ptrs, &mip0) != VG_OK || mip0 > f.size || isz > f.size - mip0) {
            seterr(err, errlen, "bntx: texture %u's image runs past the end", i); goto done;
        }
        vgs_add_piece(P, mip0, isz, isz, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, "bntx: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(name);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int bntx_recognise(const vg_reader *c)
{
    static const char mag[8] = { 'B', 'N', 'T', 'X', 0, 0, 0, 0 };
    nxfile f;
    unsigned char nx[4];
    return nx_head(c, mag, &f) && f.size >= 0x40 && rd(c, 0x20, nx, 4) == VG_OK && memcmp(nx, "NX  ", 4) == 0;
}

VGS_PLUGIN_CALLS(bntx, bntx_parse, MAGIC_BNTX, "bntx", VGARC_FLAT)

const vg_plugin vg_plugin_bntx = {
    VG_PLUGIN_ABI, "BNTX", 1,
    "NintendoWare Switch texture archive (.bntx, and a BFRES's textures.bntx): each texture's image (every mip level) "
    "stored",
    bntx_recognise, bntx_list, bntx_decode, bntx_encoded_size, bntx_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
