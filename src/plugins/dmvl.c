/* dmvl.c - the DMVL format plugin, version 1 (vgplugin.h): Descent II's movie libraries (INTRO-H.MVL, OTHER-H.MVL,
 * ROBOTS-H.MVL and their -L versions: the Interplay MVE movies of the intro, the endings and the robot briefings; 14 files
 * in the GOG release, 0.66 GB). A listed-only format: every movie is one range of the library, so list gives
 * VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side inputs.
 *
 * THE FORMAT (little-endian; Parallax's, as Descent II's source reads it): "DMVL", the number of files N (32-bit), then N
 * entries of 17 bytes: a NUL-padded 13-byte name ("INTRO.MVE") and the file's size (32-bit); the files follow the table
 * back to back, in table order, the last ending at the library's end.
 *
 * MEMBERS: every file by its name. The magic, the count and the table stay in the container.
 *
 * Recognised: "DMVL", 1 to 65,536 files whose table fits, every name NUL-terminated within its 13 bytes and not empty,
 * the files' sizes adding up to exactly the library's size after the table.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "dmvl"
#define MV_MAX 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, WHO ": ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int table(const vg_reader *c, unsigned char **t, uint32_t *n, char *err, size_t errlen)
{
    unsigned char h[8];
    *t = NULL;
    if (c->size < 8 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "DMVL", 4) != 0) { seterr(err, errlen, "not a Descent movie library (\"DMVL\")"); return 0; }
    *n = le32(h + 4);
    if (*n == 0 || *n > MV_MAX || 8 + 17ull * *n > c->size) { seterr(err, errlen, "%u files whose table does not fit", *n); return 0; }
    *t = malloc(17 * (size_t)*n);
    if (!*t || c->read(c->ctx, 8, *t, 17 * (size_t)*n) != VG_OK) { seterr(err, errlen, "the table does not read"); goto bad; }
    uint64_t at = 8 + 17ull * *n;
    for (uint32_t i = 0; i < *n; ++i) {
        const unsigned char *e = *t + 17 * (size_t)i;
        if (!e[0] || !memchr(e, 0, 13)) { seterr(err, errlen, "file %u's name is empty or not terminated", i); goto bad; }
        at += le32(e + 13);
    }
    if (at != c->size) { seterr(err, errlen, "the files' sizes add up to %llu, not the library's %llu bytes", (unsigned long long)at, (unsigned long long)c->size); goto bad; }
    return 1;
bad:
    free(*t);
    *t = NULL;
    return 0;
}

static int mv_recognise(const vg_reader *c)
{
    unsigned char *t;
    uint32_t n;
    if (!table(c, &t, &n, NULL, 0)) return 0;
    free(t);
    return 1;
}

static int mv_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *t;
    uint32_t n;
    if (!table(c, &t, &n, err, errlen)) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    int rc = VG_ERR;
    if (!e) { seterr(err, errlen, "out of memory"); goto done; }
    uint64_t at = 8 + 17ull * n;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *x = t + 17 * (size_t)i;
        e[i].name = x;
        e[i].name_n = strnlen((const char *)x, 13);
        e[i].n = le32(x + 13);
        e[i].at = e[i].n ? at : 0;
        at += e[i].n;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
done:
    free(e);
    free(t);
    return rc;
}

const vg_plugin vg_plugin_dmvl = {
    VG_PLUGIN_ABI,
    "DMVL",
    1,
    "Descent II movie library (.MVL: \"DMVL\", a count, 13-byte names and sizes, the MVE movies back to back), listed",
    mv_recognise,
    mv_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
