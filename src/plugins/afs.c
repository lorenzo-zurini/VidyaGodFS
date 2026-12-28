/* afs.c - the AFS format plugin, version 1 (vgplugin.h): the AFS archive of CRI's middleware, as Sega's and many other
 * Dreamcast, PlayStation 2, GameCube and PC games keep their ADX audio, voices and data (Silent Hill 2 and 3, …). It is a
 * listed-only format: every file is one range of the archive, so list gives VG_IN_CONTAINER extents and there is no
 * decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT. "AFS\0", the number of files (32-bit little-endian), then per file its offset and size (32-bit each). The
 * files' data lies at those offsets (usually 2048-byte aligned, in table order). An optional NAME TABLE gives each file a
 * 48-byte record: its name in 32 bytes (NUL-padded), then a date and time and a copy of its size. Where the table is
 * is given by an offset and a size (32-bit each), found either right after the file table or in the 8 bytes before the
 * first file's data (both are in use); the first of the two that is not zero and holds a table that lies after the file
 * table and within the archive (48 bytes per file) is read, and without one the files have no names.
 *
 * MEMBERS: every file, in table order, named by its name up to the first NUL (at most 32 bytes) as one path part
 * (arcnames.h, VGARC_FLAT), or, without a name table, by its index in decimal, zero-padded to the width of the last
 * index ("07" of 12 files). Two files of one name: the later gets "~2", "~3", … A file of no bytes (an empty slot) is
 * an empty member whatever offset it names; a file that runs past the archive's end is cut at the end, one that begins
 * past it is empty.
 *
 * Recognised: "AFS\0" and a file table that fits in the archive (at most VG_MAX_MEMBERS files).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAMEREC 48u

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
    unsigned char h[8];
    if (c->size < 8 || c->read(c->ctx, 0, h, 8) != VG_OK) return 0;
    if (memcmp(h, "AFS\0", 4) != 0) return 0;
    *n = rd32(h + 4);
    return *n <= VG_MAX_MEMBERS && 8ull + 8ull * *n <= c->size;
}

static int afs_recognise(const vg_reader *c)
{
    uint32_t n;
    return header(c, &n);
}

/* whether the 8 bytes at `at` point at a name table for n files; *tab: where it is */
static int names_at(const vg_reader *c, uint64_t at, uint32_t n, uint64_t *tab)
{
    unsigned char p[8];
    if (at < 8 || at + 8 > c->size || c->read(c->ctx, at, p, 8) != VG_OK) return 0;
    uint64_t off = rd32(p);
    if (!off || off < 8ull + 8ull * n || off + (uint64_t)NAMEREC * n > c->size) return 0;
    *tab = off;
    return 1;
}

static int afs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    if (!header(c, &n)) { seterr(err, errlen, "afs: not an AFS archive (\"AFS\\0\" and a file table that fits)"); return VG_ERR; }
    unsigned char *t = malloc(8u * (size_t)n + 1), *names = NULL;
    char *idx = NULL;
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!t || !e) { seterr(err, errlen, "afs: out of memory"); goto done; }
    if (n && c->read(c->ctx, 8, t, 8u * (size_t)n) != VG_OK) { seterr(err, errlen, "afs: its file table does not read"); goto done; }
    uint64_t first = UINT64_MAX, tab = 0;
    for (uint32_t i = 0; i < n; ++i) {
        uint64_t at = rd32(t + 8u * (size_t)i);
        if (at && rd32(t + 8u * (size_t)i + 4) && at < first) first = at;
    }
    int named = n && (names_at(c, 8ull + 8ull * n, n, &tab) || (first != UINT64_MAX && names_at(c, first - 8, n, &tab)));
    if (named) {
        names = malloc((size_t)NAMEREC * n);
        if (!names) { seterr(err, errlen, "afs: out of memory"); goto done; }
        if (c->read(c->ctx, tab, names, (size_t)NAMEREC * n) != VG_OK) { seterr(err, errlen, "afs: its name table does not read"); goto done; }
    } else {
        int width = 1;
        for (uint32_t m = n ? n - 1 : 0; m >= 10; m /= 10) ++width;
        idx = malloc((size_t)(width + 1) * (n ? n : 1));
        if (!idx) { seterr(err, errlen, "afs: out of memory"); goto done; }
        for (uint32_t i = 0; i < n; ++i) snprintf(idx + (size_t)(width + 1) * i, (size_t)width + 1, "%0*u", width, (unsigned)i);
        for (uint32_t i = 0; i < n; ++i) { e[i].name = (const unsigned char *)idx + (size_t)(width + 1) * i; e[i].name_n = (size_t)width; }
    }
    for (uint32_t i = 0; i < n; ++i) {
        uint64_t at = rd32(t + 8u * (size_t)i), len = rd32(t + 8u * (size_t)i + 4);
        if (named) {
            const unsigned char *r = names + (size_t)NAMEREC * i;
            size_t k = 0;
            while (k < 32 && r[k]) ++k;
            e[i].name = r;
            e[i].name_n = k;
        }
        if (at >= c->size) len = 0;
        else if (len > c->size - at) len = c->size - at;
        e[i].at = len ? at : 0;
        e[i].n = len;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "afs", fn, user, err, errlen);
done:
    free(t);
    free(names);
    free(idx);
    free(e);
    return rc;
}

const vg_plugin vg_plugin_afs = {
    VG_PLUGIN_ABI,
    "AFS",
    1,
    "CRI's AFS archive (\"AFS\\0\": Silent Hill 2 and 3, Sega's games): files by their name table's names, else by index",
    afs_recognise,
    afs_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
