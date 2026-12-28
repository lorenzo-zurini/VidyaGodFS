/* grp.c - the GRP format plugin, version 1 (vgplugin.h): Ken Silverman's group files, the archives of the Build engine's
 * games (Duke Nukem 3D and its add-ons, Shadow Warrior, Redneck Rampage, NAM, WWII GI, …). It is a listed-only format:
 * every file is one range of the group file, so list gives VG_IN_CONTAINER extents and there is no decode and no
 * encoder. It reads no side inputs.
 *
 * THE FORMAT. "KenSilverman" (12 bytes), the number of files (32-bit little-endian), then 16 bytes per file: its name
 * in 12 bytes (NUL-padded; a name of 12 characters has no NUL) and its size (32-bit little-endian). The files' data
 * follows the directory, back to back in directory order, uncompressed; anything after the last file is not a file's.
 *
 * MEMBERS: every file, in directory order, named by its bytes up to the first NUL (at most 12) as one path part
 * (arcnames.h, VGARC_FLAT). Two files of one name: the later gets "~2", "~3", … A file of no bytes is an empty member;
 * a file that runs past the group file's end is cut at the end, and the files after it are empty.
 *
 * Recognised: "KenSilverman" and a directory that fits in the file (at most VG_MAX_MEMBERS files).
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

static int header(const vg_reader *c, uint32_t *n)
{
    unsigned char h[16];
    if (c->size < 16 || c->read(c->ctx, 0, h, 16) != VG_OK) return 0;
    if (memcmp(h, "KenSilverman", 12) != 0) return 0;
    *n = rd32(h + 12);
    return *n <= VG_MAX_MEMBERS && 16ull + 16ull * *n <= c->size;
}

static int grp_recognise(const vg_reader *c)
{
    uint32_t n;
    return header(c, &n);
}

static int grp_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    if (!header(c, &n)) { seterr(err, errlen, "grp: not a group file (\"KenSilverman\" and a directory that fits)"); return VG_ERR; }
    unsigned char *d = malloc(16u * (size_t)n + 1);
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!d || !e) { seterr(err, errlen, "grp: out of memory"); goto done; }
    if (n && c->read(c->ctx, 16, d, 16u * (size_t)n) != VG_OK) { seterr(err, errlen, "grp: its directory does not read"); goto done; }
    uint64_t at = 16ull + 16ull * n;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *r = d + 16u * (size_t)i;
        uint64_t len = rd32(r + 12);
        size_t k = 0;
        while (k < 12 && r[k]) ++k;
        e[i].name = r;
        e[i].name_n = k;
        if (len > c->size - at) len = c->size - at;
        e[i].at = len ? at : 0;
        e[i].n = len;
        at += len;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "grp", fn, user, err, errlen);
done:
    free(d);
    free(e);
    return rc;
}

const vg_plugin vg_plugin_grp = {
    VG_PLUGIN_ABI,
    "GRP",
    1,
    "Ken Silverman's Build engine group file (\"KenSilverman\": Duke Nukem 3D, Shadow Warrior, Redneck Rampage, NAM)",
    grp_recognise,
    grp_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
