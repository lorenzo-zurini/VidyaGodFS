/* arenabsa.c - the ARENABSA format plugin, version 1 (vgplugin.h): The Elder Scrolls: Arena's GLOBAL.BSA (1994; not
 * the later games' "BSA\0" archives, bsa.c). A listed-only format: every file is one range of the archive
 * (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from GLOBAL.BSA itself: the number of files (16-bit), the files' data back to
 * back, then the DIRECTORY at the archive's end: per file, in the order of their data, an 18-byte record: its name in 14
 * bytes (an 8.3 DOS name, NUL-padded) and its size (32-bit). A file's offset is 2 plus the sizes of the files before it,
 * and the archive ends where the directory does. The files are Arena's own formats (.IMG, .MIF, .CFA, .VOC, …: each
 * compressed or not in its own way), kept as they are.
 *
 * MEMBERS: every file by its name (one path part: arcnames.h's flat rule; a repeated name gets "~2").
 * Recognised, since the archive has no signature, by its whole structure: at least one file, the directory's sizes
 * adding up to the archive's size exactly, and every name a non-empty run of printable ASCII without '/' or '\', NUL up
 * to its 14 bytes.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AB_ENTRY 18u
#define AB_NAME 14u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a name field: its length (up to its first NUL), or 0 when it is not one */
static size_t name_len(const unsigned char *p)
{
    size_t k = 0;
    while (k < AB_NAME && p[k]) {
        if (p[k] < 0x21 || p[k] > 0x7e || p[k] == '/' || p[k] == '\\') return 0;
        k++;
    }
    for (size_t j = k; j < AB_NAME; j++) if (p[j]) return 0;
    return k;
}

/* the directory read and checked: VG_OK with *dir (malloc'd) and *n, else VG_ERR (why in err) */
static int read_dir(const vg_reader *c, unsigned char **dir, uint32_t *n, char *err, size_t errlen)
{
    unsigned char h[2];
    *dir = NULL;
    if (c->size < 2 + AB_ENTRY || c->read(c->ctx, 0, h, 2) != VG_OK) { seterr(err, errlen, "arenabsa: too small"); return VG_ERR; }
    *n = (uint32_t)h[0] | (uint32_t)h[1] << 8;
    if (*n == 0 || (uint64_t)*n * AB_ENTRY > c->size - 2) { seterr(err, errlen, "arenabsa: %u files do not fit", *n); return VG_ERR; }
    const size_t dn = (size_t)*n * AB_ENTRY;
    const uint64_t dat = c->size - dn;
    unsigned char *d = malloc(dn);
    if (!d) { seterr(err, errlen, "arenabsa: out of memory"); return VG_ERR; }
    if (c->read(c->ctx, dat, d, dn) != VG_OK) { free(d); seterr(err, errlen, "arenabsa: the directory does not read"); return VG_ERR; }
    uint64_t sum = 2;
    for (uint32_t i = 0; i < *n; i++) {
        if (!name_len(d + (size_t)i * AB_ENTRY)) { free(d); seterr(err, errlen, "arenabsa: file %u's name is not one", i); return VG_ERR; }
        sum += rd32(d + (size_t)i * AB_ENTRY + AB_NAME);
    }
    if (sum != dat) { free(d); seterr(err, errlen, "arenabsa: the files' sizes add up to %llu, not the directory's place %llu", (unsigned long long)sum, (unsigned long long)dat); return VG_ERR; }
    *dir = d;
    return VG_OK;
}

static int ab_recognise(const vg_reader *c)
{
    unsigned char *d;
    uint32_t n;
    if (read_dir(c, &d, &n, NULL, 0) != VG_OK) return 0;
    free(d);
    return 1;
}

static int ab_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *d;
    uint32_t n;
    if (read_dir(c, &d, &n, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    if (!e) { free(d); seterr(err, errlen, "arenabsa: out of memory"); return VG_ERR; }
    uint64_t at = 2;
    for (uint32_t i = 0; i < n; i++) {
        const unsigned char *r = d + (size_t)i * AB_ENTRY;
        const uint32_t size = rd32(r + AB_NAME);
        e[i].name = r; e[i].name_n = name_len(r);
        e[i].at = size ? at : 0; e[i].n = size;
        at += size;
    }
    int rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "arenabsa", fn, user, err, errlen);
    free(e);
    free(d);
    return rc;
}

const vg_plugin vg_plugin_arenabsa = {
    VG_PLUGIN_ABI, "ARENABSA", 1,
    "The Elder Scrolls: Arena's GLOBAL.BSA (a count, the files' data, a directory of 8.3 names and sizes at the end)",
    ab_recognise, ab_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
