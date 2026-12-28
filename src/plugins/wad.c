/* wad.c - the WAD format plugin, version 1 (vgplugin.h): id Software's IWAD and PWAD, the archives of DOOM, DOOM II,
 * Final DOOM, Heretic, Hexen, Strife and the games and mods built on their engine (and the DOOM re-release's doom.wad
 * and extras.wad). It is a listed-only format: every lump is one range of the WAD, so list gives VG_IN_CONTAINER
 * extents and there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT. A 12-byte header: "IWAD" or "PWAD", the number of lumps and the offset of the directory (both 32-bit
 * little-endian, read unsigned). The directory is 16 bytes per lump: the offset of its data, its size, and its name in
 * 8 bytes (NUL-padded; a name of 8 characters has no NUL). Lumps are uncompressed and may lie anywhere, in any order;
 * two lumps may share bytes, and a marker (a map's name, F_START, S_END, …) has no bytes at all.
 *
 * MEMBERS: every lump, in directory order, named by its bytes up to the first NUL (at most 8) as one path part
 * (arcnames.h, VGARC_FLAT: DOOM II's sprite "VILE\1" is the file "VILE%5C1"). A WAD holds many lumps of one name (each
 * map's THINGS, LINEDEFS, …; markers): in directory order the first keeps the name and each later one gets "~2", "~3",
 * … after it, so a map's lumps are told apart by their place. A lump of no bytes is an empty member whatever offset it
 * names; a lump that runs past the WAD's end is cut at the end (only the bytes that are there can be served), one that
 * begins past it is empty.
 *
 * Recognised: "IWAD" or "PWAD", and a directory that lies within the WAD after the header (at most VG_MAX_MEMBERS
 * lumps). Not read by version 1: Quake's WAD2 and Half-Life's WAD3 (texture archives of another layout), and the
 * compressed WADs of DOOM 64 and the console ports.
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

/* the header's lump count and directory offset; 0 when it is not a WAD this plugin reads */
static int header(const vg_reader *c, uint32_t *n, uint32_t *dir)
{
    unsigned char h[12];
    if (c->size < 12 || c->read(c->ctx, 0, h, 12) != VG_OK) return 0;
    if (memcmp(h, "IWAD", 4) != 0 && memcmp(h, "PWAD", 4) != 0) return 0;
    *n = rd32(h + 4);
    *dir = rd32(h + 8);
    if (*n > VG_MAX_MEMBERS || *dir < 12) return 0;
    return (uint64_t)*dir + 16ull * *n <= c->size;
}

static int wad_recognise(const vg_reader *c)
{
    uint32_t n, dir;
    return header(c, &n, &dir);
}

static int wad_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n, dir;
    if (!header(c, &n, &dir)) { seterr(err, errlen, "wad: not an IWAD or PWAD (or its directory lies outside it)"); return VG_ERR; }
    unsigned char *d = malloc(16u * (size_t)n + 1);
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!d || !e) { seterr(err, errlen, "wad: out of memory"); goto done; }
    if (n && c->read(c->ctx, dir, d, 16u * (size_t)n) != VG_OK) { seterr(err, errlen, "wad: its directory does not read"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *r = d + 16u * (size_t)i;
        uint64_t at = rd32(r), len = rd32(r + 4);
        size_t k = 0;
        while (k < 8 && r[8 + k]) ++k;
        e[i].name = r + 8;
        e[i].name_n = k;
        if (at >= c->size) len = 0;
        else if (len > c->size - at) len = c->size - at;
        e[i].at = len ? at : 0;
        e[i].n = len;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "wad", fn, user, err, errlen);
done:
    free(d);
    free(e);
    return rc;
}

const vg_plugin vg_plugin_wad = {
    VG_PLUGIN_ABI,
    "WAD",
    1,
    "id Software's IWAD and PWAD (DOOM, Heretic, Hexen, Strife): lumps by name, duplicates as NAME~2, NAME~3, ...",
    wad_recognise,
    wad_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
