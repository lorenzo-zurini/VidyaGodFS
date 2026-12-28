/* sh3arc.c - the SH3ARC format plugin, version 1 (vgplugin.h): the data archives of Konami's Silent Hill 3 for Windows
 * (every data .arc file but arc.arc, which is the gzip-compressed index of their file names). A listed-only format: every file is
 * one range of the archive (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side inputs: the files'
 * names live in arc.arc only, so members are named by their place in the archive.
 *
 * THE FORMAT (little-endian). A 16-byte header: 0x20030507, the number of files, a size the game reads, 0. Then 16
 * bytes per file: where its data begins, where its 4-byte slot (after the table) is, its size, its size again. Then the
 * slots (zeros) and padding; the files' data back to back, in table order, to the archive's end.
 *
 * MEMBERS: file i (from 0) is "NNNN" (its number, at least 4 decimal digits). Recognised: the magic, a table that fits,
 * and every file inside the archive with its two sizes equal (another variant, perhaps compressed, would not be this).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SH3_MAGIC 0x20030507u
#define SH3_MAX_FILES (1u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the table (malloc'd, 16 bytes a file) when the archive is one; NULL otherwise */
static unsigned char *table(const vg_reader *c, uint32_t *n)
{
    unsigned char h[16];
    if (c->size < 16 || c->read(c->ctx, 0, h, 16) != VG_OK || rd32(h) != SH3_MAGIC) return NULL;
    *n = rd32(h + 4);
    if (*n > SH3_MAX_FILES || 16ull + 16ull * *n > c->size || rd32(h + 12) != 0) return NULL;
    unsigned char *t = malloc(16u * (size_t)*n + 1);
    if (!t) return NULL;
    if (*n && c->read(c->ctx, 16, t, 16u * (size_t)*n) != VG_OK) { free(t); return NULL; }
    const uint64_t tend = 16ull + 16ull * *n;
    for (uint32_t i = 0; i < *n; ++i) {
        const unsigned char *r = t + 16u * (size_t)i;
        uint64_t at = rd32(r), sz = rd32(r + 8);
        if (rd32(r + 12) != sz || at < tend || at > c->size || sz > c->size - at) { free(t); return NULL; }
    }
    return t;
}

static int sh3_recognise(const vg_reader *c)
{
    uint32_t n;
    unsigned char *t = table(c, &n);
    free(t);
    return t != NULL;
}

static int sh3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    unsigned char *t = table(c, &n);
    if (!t) { seterr(err, errlen, "sh3arc: not a Silent Hill 3 archive (0x20030507, and a table whose files fit it)"); return VG_ERR; }
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    char *names = malloc(12u * (size_t)(n ? n : 1));
    int rc = VG_ERR;
    if (!e || !names) { seterr(err, errlen, "sh3arc: out of memory"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *r = t + 16u * (size_t)i;
        char *nm = names + 12u * (size_t)i;
        int k = snprintf(nm, 12, "%04u", (unsigned)i);
        e[i].name = (const unsigned char *)nm;
        e[i].name_n = (size_t)k;
        e[i].n = rd32(r + 8);
        e[i].at = e[i].n ? rd32(r) : 0;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "sh3arc", fn, user, err, errlen);
done:
    free(e);
    free(names);
    free(t);
    return rc;
}

const vg_plugin vg_plugin_sh3arc = {
    VG_PLUGIN_ABI,
    "SH3ARC",
    1,
    "Konami's Silent Hill 3 (Windows) data archive (0x20030507, data/*.arc; names only in arc.arc)",
    sh3_recognise,
    sh3_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
