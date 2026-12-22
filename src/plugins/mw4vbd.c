/* mw4vbd.c - the MW4VBD format plugin, version 1 (vgplugin.h): MechWarrior 4's resource files (.mw4: maps, missions,
 * mechs; Vengeance, Black Knight, Mercenaries and their MekTek builds). Listed only: every file is one range of the
 * resource file. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from the games' files: "#VBD", a version (4), a 32-bit field (0x3F in every file
 * seen), where the data begins (32-bit: the header and the directory end there), and the number of files twice (16-bit
 * each). The DIRECTORY from byte 20: per file a FILETIME (64-bit), its size, its stored size and its offset from the
 * data's start (32-bit each), its number (16-bit), its name's length (a byte) and its name ('\' between folders). The
 * directory ends exactly where the data begins. A file whose stored size equals its size is stored as it is (WAVs,
 * textures); a smaller one is compressed by a codec not identified yet (its first byte 0, then a byte that grows with
 * the data's size; not zlib, deflate or PKWARE DCL): such a file is kept as ITS OWN UNIT, the member
 * "<path>.vbdz" holding its stored bytes, so a later version that decodes the codec lists its decoded bytes instead.
 * MEMBERS: every file under its path (".vbdz" added when compressed), one range of the resource file.
 * Recognised: "#VBD", version 4, both counts equal, and a directory that ends exactly where the data begins.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "mw4vbd"
#define VBD_DIR_MAX (64u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const unsigned char *p) { return le16(p) | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int parse(const vg_reader *c, vgarc_entry **out, size_t *nout, char **names, char *err, size_t errlen)
{
    unsigned char h[20];
    if (c->size < 20 || rd(c, 0, h, 20) != VG_OK || memcmp(h, "#VBD", 4) != 0 || le32(h + 4) != 4) {
        seterr(err, errlen, WHO ": not a MechWarrior 4 resource file (\"#VBD\", version 4)");
        return VG_ERR;
    }
    const uint32_t base = le32(h + 12), n = le16(h + 16);
    if (le16(h + 18) != n || base < 20 || base > c->size || base > VBD_DIR_MAX || (uint64_t)n * 23 > base - 20) {
        seterr(err, errlen, WHO ": its header does not add up");
        return VG_ERR;
    }
    unsigned char *d = malloc(base - 20 + 1);
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    char *nm = malloc((size_t)n * 6 + (base - 20) + 1);
    int rc = VG_ERR;
    if (!d || !e || !nm) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (rd(c, 20, d, base - 20) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    size_t i = 0, nn = 0;
    const size_t dl = base - 20;
    for (uint32_t k = 0; k < n; ++k) {
        if (dl - i < 23 || dl - i - 23 < d[i + 22]) { seterr(err, errlen, WHO ": the directory ends inside an entry"); goto done; }
        const uint32_t us = le32(d + i + 8), cs = le32(d + i + 12), off = le32(d + i + 16), l = d[i + 22];
        if ((uint64_t)off + cs > c->size - base) { seterr(err, errlen, WHO ": file %u lies outside the data", k); goto done; }
        if (cs > us) { seterr(err, errlen, WHO ": file %u is stored larger than it is", k); goto done; }
        memcpy(nm + nn, d + i + 23, l);
        size_t len = l;
        if (cs != us) { memcpy(nm + nn + len, ".vbdz", 5); len += 5; }
        e[k].name = (const unsigned char *)(uintptr_t)nn;
        e[k].name_n = len;
        e[k].at = cs ? base + (uint64_t)off : 0;
        e[k].n = cs;
        nn += len;
        i += 23 + (size_t)l;
    }
    if (i != dl) { seterr(err, errlen, WHO ": %zu bytes between the directory and the data", dl - i); goto done; }
    for (uint32_t k = 0; k < n; ++k) e[k].name = (const unsigned char *)nm + (uintptr_t)e[k].name;
    *out = e;
    *nout = n;
    *names = nm;
    e = NULL;
    nm = NULL;
    rc = VG_OK;
done:
    free(d);
    free(e);
    free(nm);
    return rc;
}

static int vbd_recognise(const vg_reader *c)
{
    vgarc_entry *e;
    size_t n;
    char *nm;
    if (parse(c, &e, &n, &nm, NULL, 0) != VG_OK) return 0;
    free(e);
    free(nm);
    return 1;
}
static int vbd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e;
    size_t n;
    char *nm;
    if (parse(c, &e, &n, &nm, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(e);
    free(nm);
    return rc;
}

const vg_plugin vg_plugin_mw4vbd = {
    VG_PLUGIN_ABI, "MW4VBD", 1,
    "MechWarrior 4 resource file (.mw4, \"#VBD\"): files as ranges; compressed ones kept whole as \"<path>.vbdz\" (codec not identified)",
    vbd_recognise, vbd_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
