/* gtaimg.c - the GTAIMG2 and GTAIMG1 format plugins, version 1 (vgplugin.h): Rockstar's .img archives of the
 * RenderWare-era Grand Theft Autos (models, textures, collisions, animations, scripts, car recordings). Both are
 * listed-only: every file is one range of its .img, so list gives VG_IN_CONTAINER extents and there is no decode and no
 * encoder.
 *
 * GTAIMG2 (GTA San Andreas, and SA-MP's SAMP.img, SAMPCOL.img, script.img): the directory is inside the .img. "VER2", the
 * number of entries (32-bit), then 32 bytes an entry: the file's first 2048-byte sector (32-bit), its size in sectors
 * (16-bit, the "streaming size"), a second size (16-bit, always 0 in the game's own archives; used when the first is 0),
 * and its name in 24 bytes (NUL-padded; 24 characters have no NUL). The files' sectors follow the directory.
 * Recognised: "VER2", and the directory fits in the file.
 *
 * GTAIMG1 (GTA III and Vice City: models/gta3.img, anim/cuts.img): SIDE INPUT 1 is the .dir beside the .img (gta3.dir,
 * cuts.dir): 32 bytes an entry: the first sector (32-bit), the size in sectors (32-bit), the name in 24 bytes. The .img
 * holds only the files' sectors. Recognised: never by its bytes alone (arc-recognise, 12-22: "a whole number of
 * sectors" took every such file a probe saw, disc images, God of War's PAKs, TotK's files among them); the converter
 * offers it the *.img files with a .dir of the same name beside them (GOWPAK's way). A listing needs the .dir and a whole
 * number of sectors, at least one: refused unless the .dir's size is a whole number of entries and every entry lies
 * inside the .img. What it lists is unchanged, so the version stays.
 *
 * MEMBERS: every entry, named by its name as one path part (arcnames.h, VGARC_FLAT; a second file of one name gets "~2");
 * a member is all of its entry's sectors (the archive keeps no byte size: what the last sector holds past the file is
 * the tool's padding, zeros in every archive seen). An entry of no sectors is an empty member. What no entry covers
 * (the directory, unused sectors) is no member's.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECTOR 2048u
#define ENTRY 32u
#define DIR_MAX (64u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static unsigned rd16(const unsigned char *p) { return (unsigned)p[0] | (unsigned)p[1] << 8; }

/* the entries of a directory (n of them at d) as members of a container of `size` bytes; v2: the VER2 layout */
static int emit(const unsigned char *d, size_t n, int v2, uint64_t size, uint64_t first, const char *who, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    if (!e) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    int rc = VG_ERR;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char *r = d + i * ENTRY;
        uint64_t at = (uint64_t)rd32(r) * SECTOR, sectors;
        if (v2) {
            sectors = rd16(r + 4);
            if (!sectors) sectors = rd16(r + 6);
        } else
            sectors = rd32(r + 4);
        uint64_t len = sectors * SECTOR;
        size_t k = 0;
        while (k < 24 && r[8 + k]) ++k;
        if (len && (at < first || at > size || len > size - at)) { seterr(err, errlen, "%s: entry %zu (%.*s) lies outside the archive", who, i, (int)k, (const char *)r + 8); goto done; }
        e[i].name = r + 8;
        e[i].name_n = k;
        e[i].at = len ? at : 0;
        e[i].n = len;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, who, fn, user, err, errlen);
done:
    free(e);
    return rc;
}

/* ---- VER2 ---- */
static int v2_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 8 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "VER2", 4) != 0) return 0;
    return 8 + (uint64_t)rd32(h + 4) * ENTRY <= c->size;
}

static int v2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char h[8];
    if (!v2_recognise(c) || c->read(c->ctx, 0, h, 8) != VG_OK) { seterr(err, errlen, "gtaimg2: not a VER2 archive (or its directory passes its end)"); return VG_ERR; }
    uint32_t n = rd32(h + 4);
    if ((uint64_t)n * ENTRY > DIR_MAX || n > VG_MAX_MEMBERS) { seterr(err, errlen, "gtaimg2: %u entries: too many", n); return VG_ERR; }
    unsigned char *d = malloc(n ? (size_t)n * ENTRY : 1);
    if (!d) { seterr(err, errlen, "gtaimg2: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    if (n && c->read(c->ctx, 8, d, (size_t)n * ENTRY) != VG_OK) seterr(err, errlen, "gtaimg2: the directory does not read");
    else rc = emit(d, n, 1, c->size, 8 + (uint64_t)n * ENTRY, "gtaimg2", fn, user, err, errlen);
    free(d);
    return rc;
}

/* ---- VER1: the directory is the side input ---- */
static int v1_sectors(const vg_reader *c) { return c->size >= SECTOR && c->size % SECTOR == 0; }
static int v1_recognise(const vg_reader *c) { (void)c; return 0; }   /* (never by its bytes alone: see the top) */

static int v1_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const vg_reader *t = &sides[0];
    if (!v1_sectors(c)) { seterr(err, errlen, "gtaimg1: not an .img (a whole number of 2048-byte sectors)"); return VG_ERR; }
    if (!t->size || t->size % ENTRY || t->size > DIR_MAX || t->size / ENTRY > VG_MAX_MEMBERS) {
        seterr(err, errlen, "gtaimg1: the side input is not an .img's .dir (%llu bytes, not whole 32-byte entries)", (unsigned long long)t->size);
        return VG_ERR;
    }
    unsigned char *d = malloc((size_t)t->size);
    if (!d) { seterr(err, errlen, "gtaimg1: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    if (t->read(t->ctx, 0, d, (size_t)t->size) != VG_OK) seterr(err, errlen, "gtaimg1: the .dir does not read");
    else rc = emit(d, (size_t)(t->size / ENTRY), 0, c->size, 0, "gtaimg1", fn, user, err, errlen);
    free(d);
    return rc;
}

const vg_plugin vg_plugin_gtaimg2 = {
    VG_PLUGIN_ABI, "GTAIMG2", 1,
    "GTA San Andreas .img archives (VER2: the directory inside), SA-MP's SAMP.img and script.img among them: every file a range of the .img",
    v2_recognise, v2_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_gtaimg1 = {
    VG_PLUGIN_ABI, "GTAIMG1", 1,
    "GTA III and Vice City .img archives (side 1: the .dir of the same name beside it): every file a range of the .img",
    v1_recognise, NULL, NULL, NULL, NULL, NULL, NULL,
    1, v1_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
