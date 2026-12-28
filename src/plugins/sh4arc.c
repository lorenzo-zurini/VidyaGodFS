/* sh4arc.c - the SH4ARC format plugin, version 1 (vgplugin.h): Silent Hill 4: The Room's .sh4 archives (data/<name>.sh4,
 * demo/<name>.sh4: 12 files, 1.76 GB in the PC release). A listed-only format: every file is one range of the archive, so
 * list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side inputs. (The
 * preflight had taken them for plain data; the plain audit of 12-22 found the table.)
 *
 * THE FORMAT (little-endian; read from the real files, no published description): "SH4" 0, the number of files N
 * (32-bit), then N pairs of 32-bit words, each file's offset and size. The files lie at 2,048-byte boundaries in table
 * order (an entry of no bytes points at the next boundary), the space between them and after the last zero padding.
 *
 * MEMBERS: every entry by its place, "0000.bin", "0001.bin", ... (more digits past 9999), a file of no bytes an empty
 * member. The header, the table and the padding stay in the container.
 *
 * Recognised: "SH4\0", 1 to 65536 files whose table fits and whose files lie inside the archive, after the table.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SH4_MAX 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "sh4arc: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the table (n pairs), checked: 1 when good (why in err when not) */
static int table(const vg_reader *c, unsigned char **t, uint32_t *n, char *err, size_t errlen)
{
    unsigned char h[8];
    *t = NULL;
    if (c->size < 16 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "SH4\0", 4) != 0) { seterr(err, errlen, "not a Silent Hill 4 archive (\"SH4\")"); return 0; }
    *n = rd32(h + 4);
    if (*n == 0 || *n > SH4_MAX || 8 + 8ull * *n > c->size) { seterr(err, errlen, "%u files whose table does not fit", *n); return 0; }
    *t = malloc(8 * (size_t)*n);
    if (!*t || c->read(c->ctx, 8, *t, 8 * (size_t)*n) != VG_OK) { seterr(err, errlen, "the table does not read"); free(*t); *t = NULL; return 0; }
    const uint64_t first = 8 + 8ull * *n;
    for (uint32_t i = 0; i < *n; ++i) {
        const uint64_t at = rd32(*t + 8 * i), len = rd32(*t + 8 * i + 4);
        if (len && (at < first || at > c->size || len > c->size - at)) {
            seterr(err, errlen, "file %u (%llu bytes at %llu) lies outside the archive's files", i, (unsigned long long)len, (unsigned long long)at);
            free(*t); *t = NULL;
            return 0;
        }
    }
    return 1;
}

static int sh4_recognise(const vg_reader *c)
{
    unsigned char *t;
    uint32_t n;
    if (!table(c, &t, &n, NULL, 0)) return 0;
    free(t);
    return 1;
}

static int sh4_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *t;
    uint32_t n;
    if (!table(c, &t, &n, err, errlen)) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    char *names = malloc((size_t)n * 16);
    int rc = VG_ERR;
    if (!e || !names) { seterr(err, errlen, "out of memory"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        char *nm = names + 16 * (size_t)i;
        int w = snprintf(nm, 16, "%04u.bin", i);
        e[i].name = (const unsigned char *)nm;
        e[i].name_n = (size_t)w;
        e[i].n = rd32(t + 8 * i + 4);
        e[i].at = e[i].n ? rd32(t + 8 * i) : 0;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "sh4arc", fn, user, err, errlen);
done:
    free(names);
    free(e);
    free(t);
    return rc;
}

const vg_plugin vg_plugin_sh4arc = {
    VG_PLUGIN_ABI,
    "SH4ARC",
    1,
    "Silent Hill 4: The Room archive (.sh4: \"SH4\", a count, offset and size pairs; files at 2,048-byte boundaries), listed",
    sh4_recognise,
    sh4_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
