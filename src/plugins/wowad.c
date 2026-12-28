/* wowad.c - the WOWAD format plugin, version 1 (vgplugin.h): Psygnosis' Wipeout .WAD (Wipeout XL / 2097's
 * TRACKnn/track.wad on PC: a track's geometry, textures and scenery in one file). A listed-only format: every file is one
 * range of the WAD (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from the eight track.wad files: the number of files (16-bit), then per file a
 * 25-byte record: its name in 16 bytes (NUL-terminated; the bytes after the NUL are whatever memory held when the WAD
 * was written, kept as they are), its size and its stored size (32-bit each) and one byte (0 in every WAD seen); then the
 * files' data back to back in the records' order, each its stored size, the WAD ending where the last one does. In
 * every WAD seen each file is stored (its stored size its size): the files are the game's own formats (.trv, .trf,
 * .trs, .vew, .cmp, .ttf, .prm), and a .cmp is an LZ-compressed set of images of its own. A record whose stored size is
 * not its size (a packed file, a layout not seen) is refused rather than listed at the wrong size.
 *
 * MEMBERS: every file by its name (up to its NUL; one path part: arcnames.h's flat rule; a repeated name gets "~2").
 * Recognised, since the WAD has no signature, by its whole structure: at least one file, every name a non-empty run of
 * printable ASCII without '/' or '\' ending in a NUL within its 16 bytes, and the records' stored sizes adding up with
 * them to the WAD's size exactly.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WO_REC 25u
#define WO_NAME 16u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a name field: its length (up to its NUL, which it must have), or 0 when it is not one */
static size_t name_len(const unsigned char *p)
{
    size_t k = 0;
    while (k < WO_NAME && p[k]) {
        if (p[k] < 0x21 || p[k] > 0x7e || p[k] == '/' || p[k] == '\\') return 0;
        k++;
    }
    return k < WO_NAME ? k : 0;
}

/* the records read and checked: VG_OK with *rec (malloc'd) and *n, else VG_ERR (why in err) */
static int read_dir(const vg_reader *c, unsigned char **rec, uint32_t *n, char *err, size_t errlen)
{
    unsigned char h[2];
    *rec = NULL;
    if (c->size < 2 + WO_REC || c->read(c->ctx, 0, h, 2) != VG_OK) { seterr(err, errlen, "wowad: too small"); return VG_ERR; }
    *n = (uint32_t)h[0] | (uint32_t)h[1] << 8;
    if (*n == 0 || 2 + (uint64_t)*n * WO_REC > c->size) { seterr(err, errlen, "wowad: %u files do not fit", *n); return VG_ERR; }
    const size_t dn = (size_t)*n * WO_REC;
    unsigned char *d = malloc(dn);
    if (!d) { seterr(err, errlen, "wowad: out of memory"); return VG_ERR; }
    if (c->read(c->ctx, 2, d, dn) != VG_OK) { free(d); seterr(err, errlen, "wowad: the records do not read"); return VG_ERR; }
    uint64_t sum = 2 + dn;
    for (uint32_t i = 0; i < *n; i++) {
        if (!name_len(d + (size_t)i * WO_REC)) { free(d); seterr(err, errlen, "wowad: file %u's name is not one", i); return VG_ERR; }
        sum += rd32(d + (size_t)i * WO_REC + WO_NAME + 4);
    }
    if (sum != c->size) { free(d); seterr(err, errlen, "wowad: the files' stored sizes add up to %llu, not the WAD's %llu bytes", (unsigned long long)sum, (unsigned long long)c->size); return VG_ERR; }
    *rec = d;
    return VG_OK;
}

static int wo_recognise(const vg_reader *c)
{
    unsigned char *d;
    uint32_t n;
    if (read_dir(c, &d, &n, NULL, 0) != VG_OK) return 0;
    free(d);
    return 1;
}

static int wo_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *d;
    uint32_t n;
    if (read_dir(c, &d, &n, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    if (!e) { free(d); seterr(err, errlen, "wowad: out of memory"); return VG_ERR; }
    uint64_t at = 2 + (uint64_t)n * WO_REC;
    int rc = VG_ERR;
    for (uint32_t i = 0; i < n; i++) {
        const unsigned char *r = d + (size_t)i * WO_REC;
        const uint32_t size = rd32(r + WO_NAME), stored = rd32(r + WO_NAME + 4);
        if (size != stored) { seterr(err, errlen, "wowad: file %u is packed (%u bytes stored for %u): a layout not seen", i, stored, size); goto done; }
        e[i].name = r; e[i].name_n = name_len(r);
        e[i].at = stored ? at : 0; e[i].n = stored;
        at += stored;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "wowad", fn, user, err, errlen);
done:
    free(e);
    free(d);
    return rc;
}

const vg_plugin vg_plugin_wowad = {
    VG_PLUGIN_ABI, "WOWAD", 1,
    "Psygnosis' Wipeout .WAD (track.wad: a count, 25-byte records of names and sizes, the files' data back to back)",
    wo_recognise, wo_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
