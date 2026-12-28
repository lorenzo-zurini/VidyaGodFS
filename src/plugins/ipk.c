/* ipk.c - the IPK format plugin, version 1 (vgplugin.h): Ubisoft's UbiArt Framework bundles, version 3 (Rayman Origins:
 * GameData/bundle_PC.ipk), over the shared engine (vgseg.h: every file a piece, stored or a zlib stream).
 *
 * THE FORMAT (big-endian). A 48-byte header: 0x50EC12BA, the version (3), 0, where the files' data begins (BASE), the
 * number of files, 0, 1, 1, 0, the engine's signature, 0, the number of files again. Then per file: the number of places
 * its data is kept (1), its size, its compressed size (0: stored), its time stamp (64-bit), where its data is (64-bit,
 * from BASE), its path's length in characters and its path (UTF-16 big-endian). A compressed file is one zlib stream.
 *
 * MEMBERS: every file by its path (UTF-8). CONTENT and RECORD: vgseg.h's (magic "VGIPK01"): stored files are their bytes,
 * a zlib stream is a deflate unit (the zlib family's setting when zlib makes it again, else the deflate model's
 * corrections, else its tokens). Refused: another version, a file kept in more than one place, a path that does not fit.
 */
#include "vgsegplug.h"

#define WHO "ipk"
#define IPK_MAGIC 0x50EC12BAu
#define IPK_MAX_NAME 4096u

static const char MAGIC[8] = { 'V', 'G', 'I', 'P', 'K', '0', '1', 0 };

static uint64_t be64(const unsigned char *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

static int head(const unsigned char *h, uint64_t size, uint64_t *base, uint32_t *nf)
{
    if (be32(h) != IPK_MAGIC || be32(h + 4) != 3) return 0;
    *base = be32(h + 12);
    *nf = be32(h + 16);
    return *base >= 48 && *base <= size && *nf <= VG_MAX_MEMBERS && be32(h + 44) == *nf && (uint64_t)*nf * 32 <= *base - 48;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[48];
    uint64_t base;
    uint32_t nf;
    if (c->size < 48 || rd(c, 0, h, 48) != VG_OK || !head(h, c->size, &base, &nf)) {
        seterr(err, errlen, "ipk: not a UbiArt bundle of version 3");
        return VG_ERR;
    }
    size_t dn = (size_t)(base - 48);
    unsigned char *d = malloc(dn ? dn : 1);
    char *name = malloc(3 * IPK_MAX_NAME + 1);
    if (!d || !name) { free(d); free(name); seterr(err, errlen, "ipk: out of memory"); return VG_ERR; }
    if (rd(c, 48, d, dn) != VG_OK) { seterr(err, errlen, "ipk: its directory does not read"); goto bad; }
    size_t q = 0;
    for (uint32_t i = 0; i < nf; ++i) {
        if (dn - q < 32) goto short_dir;
        uint32_t places = be32(d + q), size = be32(d + q + 4), cs = be32(d + q + 8);
        if (places != 1) { seterr(err, errlen, "ipk: file %u is kept in %u places (one is read)", i, places); goto bad; }
        uint64_t off = be64(d + q + 20);
        uint32_t nl = be32(d + q + 28);
        q += 32;
        if (nl > IPK_MAX_NAME || dn - q < 2ull * nl) goto short_dir;
        size_t un = vgs_utf16_to_utf8(d + q, nl, 1, name);
        q += 2ull * nl;
        uint64_t n = cs ? cs : size;
        if (off > c->size - base || n > c->size - base - off) { seterr(err, errlen, "ipk: file %u runs past the bundle", i); goto bad; }
        vgs_add_file(P, name, un);
        if (n) vgs_add_piece(P, base + off, n, size, cs ? VGS_ZLIB : VGS_STORED);
        if (P->oom) { seterr(err, errlen, "ipk: out of memory"); goto bad; }
    }
    free(d);
    free(name);
    return VG_OK;
short_dir:
    seterr(err, errlen, "ipk: its directory ends before its files do");
bad:
    free(d);
    free(name);
    vgs_parse_free(P);
    return VG_ERR;
}

static int ipk_recognise(const vg_reader *c)
{
    unsigned char h[48];
    uint64_t base;
    uint32_t nf;
    return c->size >= 48 && rd(c, 0, h, 48) == VG_OK && head(h, c->size, &base, &nf);
}

VGS_PLUGIN_CALLS(ipk, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_ipk = {
    VG_PLUGIN_ABI, "IPK", 1,
    "Ubisoft UbiArt bundle, version 3 (Rayman Origins' .ipk): files stored or zlib-compressed",
    ipk_recognise, ipk_list, ipk_decode, ipk_encoded_size, ipk_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ipk_record_kept
};
