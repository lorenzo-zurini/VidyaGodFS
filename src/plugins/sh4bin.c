/* sh4bin.c - the SH4BIN format plugin, version 1 (vgplugin.h): Silent Hill 4: The Room's packed data files (data/<name>.bin
 * in the PC release: 689 files, 1.19 GB; the character, map, demo, font and message packs). A listed-only format: every
 * file is one range of the pack, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record.
 * It reads no side inputs. (The census had them as "a count and offsets, files back to back".)
 *
 * THE FORMAT (little-endian; read from the real files, no published description): the number of files N (32-bit), then
 * N 32-bit offsets, ascending (two equal: a file of no bytes), each a multiple of 16; the first is the end of the table
 * rounded up (to 16, 128, 256 or 1,024 bytes in the real files), the space before it zeros. A file runs from its offset
 * to the next one, the last to the end of the pack (each file's own padding to the next boundary included: the pack
 * keeps no sizes).
 *
 * MEMBERS: every file by its place, "0000.bin", "0001.bin", ... (more digits past 9999). The count, the table and the
 * zeros after it stay in the container.
 *
 * Recognised: N of 1 to 65,536, the table inside the pack, the offsets as above (the first at most 4,096 bytes past the
 * table's end, the last at most the pack's size), the bytes between the table and the first file all zero. A loose
 * test on its own (a small count and a few aligned offsets): the converter gives it Silent Hill 4's data/*.bin only.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SB_MAX 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "sh4bin: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the table (n offsets), checked: 1 when good (why in err when not) */
static int table(const vg_reader *c, unsigned char **t, uint32_t *n, char *err, size_t errlen)
{
    unsigned char h[4];
    *t = NULL;
    if (c->size < 16 || c->read(c->ctx, 0, h, 4) != VG_OK) { seterr(err, errlen, "too small for a pack"); return 0; }
    *n = rd32(h);
    if (*n == 0 || *n > SB_MAX || 4 + 4ull * *n > c->size) { seterr(err, errlen, "%u files whose table does not fit", *n); return 0; }
    const uint64_t tend = 4 + 4ull * *n;
    *t = malloc(4 * (size_t)*n);
    if (!*t || c->read(c->ctx, 4, *t, 4 * (size_t)*n) != VG_OK) { seterr(err, errlen, "the table does not read"); goto bad; }
    const uint64_t first = rd32(*t);
    if (first < tend || first - tend > 4096 || first % 16) { seterr(err, errlen, "the first file is at %llu, not just after the table (%llu)", (unsigned long long)first, (unsigned long long)tend); goto bad; }
    for (uint32_t i = 0; i < *n; ++i) {
        const uint64_t at = rd32(*t + 4 * i), next = i + 1 < *n ? rd32(*t + 4 * (i + 1)) : c->size;
        if (at % 16 || at > next || next > c->size) {
            seterr(err, errlen, "file %u's offset %llu is not in order, aligned and inside the pack", i, (unsigned long long)at);
            goto bad;
        }
    }
    unsigned char z[4096];
    if (first > tend) {
        if (c->read(c->ctx, tend, z, (size_t)(first - tend)) != VG_OK) { seterr(err, errlen, "the table's padding does not read"); goto bad; }
        for (size_t k = 0; k < first - tend; ++k)
            if (z[k]) { seterr(err, errlen, "the bytes between the table and the first file are not zeros"); goto bad; }
    }
    return 1;
bad:
    free(*t);
    *t = NULL;
    return 0;
}

static int sb_recognise(const vg_reader *c)
{
    unsigned char *t;
    uint32_t n;
    if (!table(c, &t, &n, NULL, 0)) return 0;
    free(t);
    return 1;
}

static int sb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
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
        e[i].name = (const unsigned char *)nm;
        e[i].name_n = (size_t)snprintf(nm, 16, "%04u.bin", i);
        const uint64_t at = rd32(t + 4 * i), next = i + 1 < n ? rd32(t + 4 * (i + 1)) : c->size;
        e[i].n = next - at;
        e[i].at = e[i].n ? at : 0;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "sh4bin", fn, user, err, errlen);
done:
    free(names);
    free(e);
    free(t);
    return rc;
}

const vg_plugin vg_plugin_sh4bin = {
    VG_PLUGIN_ABI,
    "SH4BIN",
    1,
    "Silent Hill 4: The Room data pack (data/*.bin: a count, ascending 16-aligned offsets, files back to back), listed",
    sb_recognise,
    sb_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
