/* godotpck.c - the GODOTPCK format plugin, version 1 (vgplugin.h): Godot Engine resource packs (.pck, "GDPC"), as I26
 * (Interstate '76's Godot reimplementation) ships its game data. A listed-only format: every file is one range of the
 * pack (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian). "GDPC", the pack format version, the engine's major, minor and patch version, then:
 *   version 1 (Godot 3): 16 reserved words, then the DIRECTORY;
 *   version 2 (Godot 4.0-4.3): the pack's flags, the files' base (64-bit), 16 reserved words, then the directory;
 *   versions 3 and 4 (Godot 4.4 and later): the flags, the files' base, where the directory is (64-bit), 16 reserved
 *   words; the directory at its place (after the files).
 * The directory: the number of files, then per file the length of its path (a multiple of 4: the path is padded with
 * NULs), the path, its offset and size (64-bit), its MD5, and (version 2 and later) its flags. An offset is from the
 * files' base when the pack's flag 2 is set, else from the pack's start. The files' data lies between, padded with zeros.
 *
 * MEMBERS: every file by its path ("res://" taken off, '/' separates folders: arcnames.h); a later file of the same path
 * gets "~2". Refused: a pack whose directory is encrypted (flag 1: its key is the game's; never attempted), a file past
 * the pack's end, a directory that does not fit. An encrypted file (its flag 1) is listed as its stored bytes.
 * Recognised: "GDPC", a pack format version 1-4 and a directory place inside the pack.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GD_PATH_MAX 4096u
#define GD_DIR_MAX (256u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }

typedef struct gdhead { uint32_t version, flags; uint64_t base, dir; } gdhead;

static int head(const vg_reader *c, gdhead *h)
{
    unsigned char b[40];
    if (c->size < 40 || c->read(c->ctx, 0, b, 40) != VG_OK || memcmp(b, "GDPC", 4) != 0) return 0;
    h->version = rd32(b + 4);
    h->flags = 0; h->base = 0;
    if (h->version == 1) h->dir = 20 + 64;
    else if (h->version == 2) { h->flags = rd32(b + 20); h->base = rd64(b + 24); h->dir = 32 + 64; }
    else if (h->version == 3 || h->version == 4) { h->flags = rd32(b + 20); h->base = rd64(b + 24); h->dir = rd64(b + 32); }
    else return 0;
    if (!(h->flags & 2)) h->base = 0;
    return h->dir <= c->size - 4 && h->base <= c->size;
}

static int gd_recognise(const vg_reader *c)
{
    gdhead h;
    return head(c, &h);
}

static int gd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    gdhead h;
    if (!head(c, &h)) { seterr(err, errlen, "godotpck: not a Godot resource pack (\"GDPC\", pack format 1-4)"); return VG_ERR; }
    if (h.flags & 1) { seterr(err, errlen, "godotpck: its directory is encrypted (the game's key: not attempted)"); return VG_ERR; }
    uint64_t dn64 = c->size - h.dir;
    size_t dn = (size_t)(dn64 < GD_DIR_MAX ? dn64 : GD_DIR_MAX);
    unsigned char *d = malloc(dn);
    vgarc_entry *e = NULL;
    int rc = VG_ERR;
    if (!d) { seterr(err, errlen, "godotpck: out of memory"); return VG_ERR; }
    if (c->read(c->ctx, h.dir, d, dn) != VG_OK) { seterr(err, errlen, "godotpck: its directory does not read"); goto done; }
    uint32_t n = rd32(d);
    size_t each = h.version >= 2 ? 40 : 36;   /* (a path of no bytes, the offset, size, MD5 and flags) */
    if (n > VG_MAX_MEMBERS || (uint64_t)n * each > dn - 4) { seterr(err, errlen, "godotpck: %u files do not fit its directory", n); goto done; }
    e = calloc(n ? n : 1, sizeof *e);
    if (!e) { seterr(err, errlen, "godotpck: out of memory"); goto done; }
    size_t q = 4;
    for (uint32_t i = 0; i < n; ++i) {
        if (dn - q < 4) goto short_dir;
        uint32_t pl = rd32(d + q);
        q += 4;
        if (pl > GD_PATH_MAX || dn - q < (size_t)pl + each - 4) goto short_dir;
        const unsigned char *p = d + q;
        size_t k = pl;
        while (k && !p[k - 1]) --k;
        if (k >= 6 && !memcmp(p, "res://", 6)) { p += 6; k -= 6; }
        q += pl;
        uint64_t off = rd64(d + q), size = rd64(d + q + 8);
        q += 32 + (h.version >= 2 ? 4 : 0);
        uint64_t at = h.base + off;
        if (at < h.base || at > c->size || size > c->size - at) { seterr(err, errlen, "godotpck: file %u runs past the pack", i); goto done; }
        e[i].name = p;
        e[i].name_n = k;
        e[i].at = size ? at : 0;
        e[i].n = size;
    }
    rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, "godotpck", fn, user, err, errlen);
    goto done;
short_dir:
    seterr(err, errlen, "godotpck: its directory ends before its files do");
done:
    free(e);
    free(d);
    return rc;
}

const vg_plugin vg_plugin_godotpck = {
    VG_PLUGIN_ABI,
    "GODOTPCK",
    1,
    "Godot Engine resource pack (.pck, \"GDPC\", pack formats 1-4: I26, Interstate '76's Godot reimplementation)",
    gd_recognise,
    gd_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
