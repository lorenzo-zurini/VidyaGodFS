/* wad2.c - the WAD2 format plugin, version 1 (vgplugin.h): Quake's texture and graphics WADs ("WAD2": gfx.wad, the
 * map makers' texture WADs) and Half-Life's ("WAD3"), which id's IWAD/PWAD plugin (wad.c) does not read. A listed-only
 * format: every lump is one range of the WAD (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side
 * inputs.
 *
 * THE FORMAT (little-endian). A 12-byte header: "WAD2" or "WAD3", the number of lumps, where the directory is. The
 * directory: 32 bytes a lump: where its data is, its size on disk, its size, its type, its compression (0: none; id
 * defined 1 for LZSS and never used it), 2 bytes of padding, its name in 16 bytes (up to the first NUL; tools leave
 * whatever was in memory after it). The lumps lie anywhere before or after the directory.
 *
 * MEMBERS: every lump, in directory order, named by its name as one path part (arcnames.h, VGARC_FLAT: a Quake texture
 * called "*lava1" or "+0button" is a file); a later lump of the same name gets "~2". A lump is its bytes on disk (a
 * compressed one: its compressed bytes, as stored; none of the library's is). Refused: a lump past the WAD's end.
 * Recognised: "WAD2" or "WAD3" and a directory that fits the WAD.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int header(const vg_reader *c, uint32_t *n, uint64_t *dir)
{
    unsigned char h[12];
    if (c->size < 12 || c->read(c->ctx, 0, h, 12) != VG_OK) return 0;
    if (memcmp(h, "WAD2", 4) != 0 && memcmp(h, "WAD3", 4) != 0) return 0;
    *n = rd32(h + 4);
    *dir = rd32(h + 8);
    return *n <= VG_MAX_MEMBERS && *dir >= 12 && *dir <= c->size && 32ull * *n <= c->size - *dir;
}

static int wad2_recognise(const vg_reader *c)
{
    uint32_t n;
    uint64_t dir;
    return header(c, &n, &dir);
}

static int wad2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    uint64_t dir;
    if (!header(c, &n, &dir)) { seterr(err, errlen, "wad2: not a WAD2 or WAD3 (\"WAD2\"/\"WAD3\" and a directory that fits)"); return VG_ERR; }
    unsigned char *d = malloc(32u * (size_t)n + 1);
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!d || !e) { seterr(err, errlen, "wad2: out of memory"); goto done; }
    if (n && c->read(c->ctx, dir, d, 32u * (size_t)n) != VG_OK) { seterr(err, errlen, "wad2: its directory does not read"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *r = d + 32u * (size_t)i;
        uint64_t at = rd32(r), len = rd32(r + 4);
        if (at > c->size || len > c->size - at) { seterr(err, errlen, "wad2: lump %u runs past the WAD", i); goto done; }
        size_t k = 0;
        while (k < 16 && r[16 + k]) ++k;
        e[i].name = r + 16;
        e[i].name_n = k;
        e[i].at = len ? at : 0;
        e[i].n = len;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "wad2", fn, user, err, errlen);
done:
    free(d);
    free(e);
    return rc;
}

const vg_plugin vg_plugin_wad2 = {
    VG_PLUGIN_ABI,
    "WAD2",
    1,
    "Quake's WAD2 and Half-Life's WAD3 (texture and graphics lumps)",
    wad2_recognise,
    wad2_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
