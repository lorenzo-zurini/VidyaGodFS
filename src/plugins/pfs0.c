/* pfs0.c - the PFS0 format plugin, version 1 (vgplugin.h): the Switch's partition file systems, PFS0 (an eShop ".nsp":
 * its NCAs, ticket, certificate, CNMT XML) and HFS0 (an ".xci"'s partitions). Over the shared engine (vgseg.h): every
 * file is a stored range. It reads no side inputs. The NCAs inside are AES-encrypted with the console's keys: they are
 * members as they are (this plugin never decrypts).
 *
 * THE FORMAT (little-endian). "PFS0" or "HFS0", the file count, the string table's size, 4 bytes; per file its data's
 * offset and size (8 bytes each), its name's offset in the string table, 4 bytes (PFS0: 24 bytes in all; HFS0 adds its
 * hashed size, 8 bytes and a SHA-256: 64); the string table; the data from there, at each file's offset.
 *
 * MEMBERS: every file, by its name as one path part (arcnames.h, flat). Duplicates get "~2", … Recognised: the magic
 * and a table that fits.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'P', 'F', 'S', '0', '1', 0 };
#define WHO "pfs0"

static int head(const unsigned char *h, uint64_t size, uint64_t *count, uint64_t *esz, uint64_t *strn)
{
    if (size < 16) return 0;
    if (memcmp(h, "PFS0", 4) == 0) *esz = 24;
    else if (memcmp(h, "HFS0", 4) == 0) *esz = 64;
    else return 0;
    *count = le32(h + 4);
    *strn = le32(h + 8);
    return *count <= VG_MAX_MEMBERS && 16 + *count * *esz + *strn <= size;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[16];
    uint64_t count, esz, strn;
    if (c->size < 16 || rd(c, 0, h, 16) != VG_OK || !head(h, c->size, &count, &esz, &strn)) { seterr(err, errlen, "pfs0: not a PFS0 or HFS0"); return VG_ERR; }
    uint64_t tn = count * esz + strn, base = 16 + tn;
    unsigned char *t = malloc((size_t)tn + 1);
    int rc = VG_ERR;
    if (!t || rd(c, 16, t, (size_t)tn) != VG_OK) { seterr(err, errlen, "pfs0: the file table does not read"); goto done; }
    const unsigned char *str = t + count * esz;
    for (uint64_t i = 0; i < count; ++i) {
        const unsigned char *r = t + i * esz;
        uint64_t off = le64(r), size = le64(r + 8), no = le32(r + 16);
        const unsigned char *z = no < strn ? memchr(str + no, 0, (size_t)(strn - no)) : NULL;
        if (!z) { seterr(err, errlen, "pfs0: file %llu's name is outside the string table", (unsigned long long)i); goto done; }
        if (off > c->size - base || size > c->size - base - off) { seterr(err, errlen, "pfs0: file %llu's data runs past the end", (unsigned long long)i); goto done; }
        vgs_add_file(P, str + no, (size_t)(z - (str + no)));
        if (size) vgs_add_piece(P, base + off, size, size, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, "pfs0: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(t);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int pfs0_recognise(const vg_reader *c)
{
    unsigned char h[16];
    uint64_t count, esz, strn;
    return c->size >= 16 && rd(c, 0, h, 16) == VG_OK && head(h, c->size, &count, &esz, &strn);
}

VGS_PLUGIN_CALLS(pfs0, parse, MAGIC, WHO, VGARC_FLAT)

const vg_plugin vg_plugin_pfs0 = {
    VG_PLUGIN_ABI, "PFS0", 1,
    "Nintendo Switch partition file system: PFS0 (.nsp: NCAs kept encrypted, as they are) and HFS0 (.xci partitions)",
    pfs0_recognise, pfs0_list, pfs0_decode, pfs0_encoded_size, pfs0_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = pfs0_record_kept
};
