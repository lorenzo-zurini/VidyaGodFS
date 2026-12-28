/* sarc.c - the SARC format plugin, version 1 (vgplugin.h): Nintendo's SARC archives (Wii U and Switch: ".sarc", ".pack",
 * ".bars"-adjacent packs, a Yaz0 ".szs"'s content, …). Over the shared engine (vgseg.h): every file is a stored range.
 * It reads no side inputs.
 *
 * THE FORMAT. "SARC", its header's length (0x14, 2 bytes), the byte order mark (FE FF big-endian, FF FE little), the
 * file's size, the data's offset, the version (0x0100) and 2 bytes; "SFAT", its header's length (0xC), the node count
 * (2 bytes), the name hash key; per node 16 bytes: the name's hash, its attributes (high byte 1: it has a name, whose
 * offset in the name table is the low 16 bits times 4), its data's start and end from the data's offset; "SFNT", 8,
 * 2 bytes; the names (NUL-terminated, 4-aligned). The data, often aligned, follows.
 *
 * MEMBERS: every node, by its name as a path ('/' separates folders); a node without a name is its hash
 * ("0x" and 8 hex digits). Duplicates get "~2", … Recognised: "SARC", a byte order mark and a node table that fits.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'S', 'A', 'R', 'C', '1', 0 };
#define WHO "sarc"

static uint32_t g32(const unsigned char *p, int be) { return be ? be32(p) : le32(p); }
static uint32_t g16(const unsigned char *p, int be) { return be ? (uint32_t)p[0] << 8 | p[1] : (uint32_t)p[1] << 8 | p[0]; }

static int head(const unsigned char *h, uint64_t size, int *be, uint32_t *count, uint64_t *data)
{
    if (size < 0x20 || memcmp(h, "SARC", 4) != 0 || memcmp(h + 0x14, "SFAT", 4) != 0) return 0;
    if (h[6] == 0xFE && h[7] == 0xFF) *be = 1;
    else if (h[6] == 0xFF && h[7] == 0xFE) *be = 0;
    else return 0;
    if (g16(h + 4, *be) != 0x14 || g16(h + 0x18, *be) != 0xC) return 0;
    *count = g16(h + 0x1A, *be);
    *data = g32(h + 0x0C, *be);
    return 0x20 + 16ull * *count + 8 <= size && *data <= size;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[0x20];
    int be;
    uint32_t count;
    uint64_t data;
    if (c->size < 0x20 || rd(c, 0, h, 0x20) != VG_OK || !head(h, c->size, &be, &count, &data)) { seterr(err, errlen, "sarc: not a SARC this plugin reads"); return VG_ERR; }
    uint64_t nt = 0x20 + 16ull * count;
    unsigned char *t = malloc(16 * (size_t)count + 8), *names = NULL;
    unsigned char sf[8];
    int rc = VG_ERR;
    if (!t || rd(c, 0x20, t, 16 * (size_t)count) != VG_OK || rd(c, nt, sf, 8) != VG_OK || memcmp(sf, "SFNT", 4) != 0) {
        seterr(err, errlen, "sarc: the node table or SFNT does not read"); goto done;
    }
    uint64_t nb = nt + 8, nn = data > nb ? data - nb : 0;
    names = malloc((size_t)nn + 1);
    if (!names || rd(c, nb, names, (size_t)nn) != VG_OK) { seterr(err, errlen, "sarc: the name table does not read"); goto done; }
    for (uint32_t i = 0; i < count; ++i) {
        const unsigned char *r = t + 16 * (size_t)i;
        uint32_t hash = g32(r, be), attr = g32(r + 4, be);
        uint64_t s = g32(r + 8, be), e = g32(r + 12, be);
        char buf[16];
        const char *nm = buf;
        size_t nl;
        if ((attr >> 24) == 1) {
            uint64_t o = 4ull * (attr & 0xFFFF);
            const unsigned char *z = o < nn ? memchr(names + o, 0, (size_t)(nn - o)) : NULL;
            if (!z) { seterr(err, errlen, "sarc: node %u's name is outside the name table", i); goto done; }
            nm = (const char *)names + o;
            nl = (size_t)(z - (names + o));
        } else nl = (size_t)snprintf(buf, sizeof buf, "0x%08x", hash);
        if (e < s || data + e > c->size) { seterr(err, errlen, "sarc: node %u's data runs past the end", i); goto done; }
        vgs_add_file(P, nm, nl);
        if (e > s) vgs_add_piece(P, data + s, e - s, e - s, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, "sarc: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(t);
    free(names);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int sarc_recognise(const vg_reader *c)
{
    unsigned char h[0x20];
    int be;
    uint32_t count;
    uint64_t data;
    return c->size >= 0x20 && rd(c, 0, h, 0x20) == VG_OK && head(h, c->size, &be, &count, &data);
}

VGS_PLUGIN_CALLS(sarc, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_sarc = {
    VG_PLUGIN_ABI, "SARC", 1,
    "Nintendo SARC archive (Wii U, Switch; either byte order): its files stored",
    sarc_recognise, sarc_list, sarc_decode, sarc_encoded_size, sarc_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sarc_record_kept
};
