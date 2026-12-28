/* macbin.c - the MACBIN format plugin, version 1 (vgplugin.h): MacBinary II and III, a classic Mac OS file (its data
 * fork and its resource fork) carried as one file (Blizzard's Mac patches for Warcraft III, war3roc_*.bin and
 * war3tft_*.bin: the data fork a PowerPC program with the patch MPQ appended; a Heroes III tutorial PDF). A listed-only
 * format: both forks are ranges of the container (VG_IN_CONTAINER), so there is no decode, no encoder and no record. It
 * reads no side inputs.
 *
 * THE FORMAT (big-endian; the MacBinary II standard, 1987, and MacBinary III, 1996). A 128-byte header: byte 0 zero, byte
 * 1 the name's length (1 to 63), the name (Mac OS Roman) at 2, the type and creator at 65 and 69, byte 74 zero, byte 82
 * zero, u32 the data fork's length at 83, u32 the resource fork's length at 87, u16 the secondary header's length at 120,
 * the version that wrote it (129 or 130) at 122 and the version needed to read it (129) at 123, and the CRC-16 (CCITT,
 * XMODEM: polynomial 0x1021, start 0) of bytes 0 to 123 at 124. Then the secondary header (rounded up to 128 bytes), the
 * data fork (rounded up to 128), the resource fork (rounded up to 128; the padding after the last fork may be missing).
 *
 * MEMBERS: the data fork under the file's name, the resource fork under the name and ".rsrc" (a fork of no bytes is no
 * member). The name is read as Mac OS Roman and written as UTF-8 (a '/' in it as %2F, arcnames.h). RECORD: none (listed
 * only; layout MACBIN/1 names this listing). The header and the padding are in no member.
 *
 * Recognised: the header's CRC holds, bytes 0, 74 and 82 are zero, the name's length is 1 to 63, the version needed is
 * 129, and both forks lie inside the file. MacBinary I (no CRC) is not taken: too little to tell it from other bytes.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdio.h>
#include <string.h>

#define WHO "macbin"

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static unsigned crc16x(const unsigned char *p, size_t n)
{
    unsigned c = 0;
    for (size_t i = 0; i < n; ++i) {
        c ^= (unsigned)p[i] << 8;
        for (int k = 0; k < 8; ++k) c = (c & 0x8000) ? ((c << 1) ^ 0x1021) & 0xFFFF : (c << 1) & 0xFFFF;
    }
    return c;
}

/* Mac OS Roman's upper half as Unicode */
static const uint16_t ROMAN[128] = {
    0x00C4, 0x00C5, 0x00C7, 0x00C9, 0x00D1, 0x00D6, 0x00DC, 0x00E1, 0x00E0, 0x00E2, 0x00E4, 0x00E3, 0x00E5, 0x00E7, 0x00E9, 0x00E8,
    0x00EA, 0x00EB, 0x00ED, 0x00EC, 0x00EE, 0x00EF, 0x00F1, 0x00F3, 0x00F2, 0x00F4, 0x00F6, 0x00F5, 0x00FA, 0x00F9, 0x00FB, 0x00FC,
    0x2020, 0x00B0, 0x00A2, 0x00A3, 0x00A7, 0x2022, 0x00B6, 0x00DF, 0x00AE, 0x00A9, 0x2122, 0x00B4, 0x00A8, 0x2260, 0x00C6, 0x00D8,
    0x221E, 0x00B1, 0x2264, 0x2265, 0x00A5, 0x00B5, 0x2202, 0x2211, 0x220F, 0x03C0, 0x222B, 0x00AA, 0x00BA, 0x03A9, 0x00E6, 0x00F8,
    0x00BF, 0x00A1, 0x00AC, 0x221A, 0x0192, 0x2248, 0x2206, 0x00AB, 0x00BB, 0x2026, 0x00A0, 0x00C0, 0x00C3, 0x00D5, 0x0152, 0x0153,
    0x2013, 0x2014, 0x201C, 0x201D, 0x2018, 0x2019, 0x00F7, 0x25CA, 0x00FF, 0x0178, 0x2044, 0x20AC, 0x2039, 0x203A, 0xFB01, 0xFB02,
    0x2021, 0x00B7, 0x201A, 0x201E, 0x2030, 0x00C2, 0x00CA, 0x00C1, 0x00CB, 0x00C8, 0x00CD, 0x00CE, 0x00CF, 0x00CC, 0x00D3, 0x00D4,
    0xF8FF, 0x00D2, 0x00DA, 0x00DB, 0x00D9, 0x0131, 0x02C6, 0x02DC, 0x00AF, 0x02D8, 0x02D9, 0x02DA, 0x00B8, 0x02DD, 0x02DB, 0x02C7
};

typedef struct mbin { unsigned char name[63 * 3 + 8]; size_t name_n; uint64_t data_at, data_n, rsrc_at, rsrc_n; } mbin;

static int mopen(const vg_reader *c, mbin *M)
{
    unsigned char h[128];
    if (c->size < 128 || c->read(c->ctx, 0, h, 128) != VG_OK) return VG_ERR;
    if (h[0] != 0 || h[74] != 0 || h[82] != 0 || h[1] < 1 || h[1] > 63 || h[123] != 129) return VG_ERR;
    if (crc16x(h, 124) != ((unsigned)h[124] << 8 | h[125])) return VG_ERR;
    uint64_t sec = ((uint64_t)h[120] << 8 | h[121]), dl = be32(h + 83), rl = be32(h + 87);
    M->data_at = 128 + ((sec + 127) & ~(uint64_t)127);
    M->data_n = dl;
    M->rsrc_at = M->data_at + ((dl + 127) & ~(uint64_t)127);
    M->rsrc_n = rl;
    if (M->data_at > c->size || dl > c->size - M->data_at) return VG_ERR;
    if (rl && (M->rsrc_at > c->size || rl > c->size - M->rsrc_at)) return VG_ERR;
    size_t o = 0;
    for (unsigned i = 0; i < h[1]; ++i) {
        unsigned ch = h[2 + i], u = ch < 0x80 ? ch : ROMAN[ch - 0x80];
        if (u < 0x80) M->name[o++] = (unsigned char)u;
        else if (u < 0x800) { M->name[o++] = (unsigned char)(0xC0 | u >> 6); M->name[o++] = (unsigned char)(0x80 | (u & 63)); }
        else { M->name[o++] = (unsigned char)(0xE0 | u >> 12); M->name[o++] = (unsigned char)(0x80 | ((u >> 6) & 63)); M->name[o++] = (unsigned char)(0x80 | (u & 63)); }
    }
    M->name_n = o;
    return VG_OK;
}

static int mb_recognise(const vg_reader *c)
{
    mbin M;
    return mopen(c, &M) == VG_OK;
}

static int mb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    mbin M;
    if (mopen(c, &M) != VG_OK) { snprintf(err, errlen, WHO ": not a MacBinary II or III file (its header's CRC, fields or forks)"); return VG_ERR; }
    unsigned char rn[sizeof M.name + 5];
    memcpy(rn, M.name, M.name_n);
    memcpy(rn + M.name_n, ".rsrc", 5);
    vgarc_entry e[2];
    size_t ne = 0;
    memset(e, 0, sizeof e);
    if (M.data_n) { e[ne].name = M.name; e[ne].name_n = M.name_n; e[ne].at = M.data_at; e[ne].n = M.data_n; ++ne; }
    if (M.rsrc_n) { e[ne].name = rn; e[ne].name_n = M.name_n + 5; e[ne].at = M.rsrc_at; e[ne].n = M.rsrc_n; ++ne; }
    return vgarc_emit(e, ne, VGARC_FLAT, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
}

const vg_plugin vg_plugin_macbin = {
    VG_PLUGIN_ABI, "MACBIN", 1,
    "MacBinary II and III (a classic Mac OS file as one file: Blizzard's Mac patches): its data fork and resource fork, "
    "each a range of the file",
    mb_recognise, mb_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
