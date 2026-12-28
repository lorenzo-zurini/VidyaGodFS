/* p5ck.c - the P5CK format plugin, version 1 (vgplugin.h): Free Radical Design's packs ("P5CK": TimeSplitters: Future
 * Perfect's pak/<folder>/<name>.pak on the Xbox disc, 403 files, 3.9 GB). A listed-only format: every file is one range
 * of the pack, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side
 * inputs.
 *
 * THE FORMAT (little-endian; read from the 403 real packs, no published description): "P5CK", the directory's offset D
 * and its size (32-bit each; the directory ends the pack: D + size is the pack's size), 4 zero bytes; the files from 16,
 * each at a 16-byte boundary; the directory: 16-byte entries, a 32-bit hash of the file's
 * name (the names are not in the pack), its offset, its size and a zero word. The entries are in file order.
 *
 * MEMBERS: every file by its hash in hex, "<8 hex digits>.bin" (a hash the pack names twice, as 12 of the packs do, gets
 * "~2" after the second: arcnames.h). The header, the padding and the directory stay in the container.
 *
 * Recognised: "P5CK", the directory a whole number of entries (1 to 1,048,576) ending exactly at the pack's end, every
 * file at or after 16, inside the space before the directory, in offset order without overlap, and the fourth word of
 * every entry zero.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PK_MAX (1u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "p5ck: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the directory (n entries), checked: 1 when good (why in err when not) */
static int directory(const vg_reader *c, unsigned char **d, uint32_t *n, char *err, size_t errlen)
{
    unsigned char h[16];
    *d = NULL;
    if (c->size < 32 || c->read(c->ctx, 0, h, 16) != VG_OK || memcmp(h, "P5CK", 4) != 0) { seterr(err, errlen, "not a P5CK pack"); return 0; }
    const uint64_t at = rd32(h + 4), ds = rd32(h + 8);
    if (at < 16 || at + ds != c->size || ds == 0 || ds % 16 || ds / 16 > PK_MAX) {
        seterr(err, errlen, "the directory (%llu bytes at %llu) does not end the pack", (unsigned long long)ds, (unsigned long long)at);
        return 0;
    }
    *n = (uint32_t)(ds / 16);
    *d = malloc((size_t)ds);
    if (!*d || c->read(c->ctx, at, *d, (size_t)ds) != VG_OK) { seterr(err, errlen, "the directory does not read"); goto bad; }
    uint64_t end = 16;
    for (uint32_t i = 0; i < *n; ++i) {
        const unsigned char *e = *d + 16 * (size_t)i;
        const uint64_t o = rd32(e + 4), len = rd32(e + 8);
        if (rd32(e + 12) != 0) { seterr(err, errlen, "entry %u's fourth word is not zero", i); goto bad; }
        if (o < end || len > at - o) {
            seterr(err, errlen, "file %u (%llu bytes at %llu) is out of order or outside the files", i, (unsigned long long)len, (unsigned long long)o);
            goto bad;
        }
        end = o + len;
    }
    return 1;
bad:
    free(*d);
    *d = NULL;
    return 0;
}

static int pk_recognise(const vg_reader *c)
{
    unsigned char *d;
    uint32_t n;
    if (!directory(c, &d, &n, NULL, 0)) return 0;
    free(d);
    return 1;
}

static int pk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *d;
    uint32_t n;
    if (!directory(c, &d, &n, err, errlen)) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    char *names = malloc((size_t)n * 16);
    int rc = VG_ERR;
    if (!e || !names) { seterr(err, errlen, "out of memory"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *x = d + 16 * (size_t)i;
        char *nm = names + 16 * (size_t)i;
        e[i].name = (const unsigned char *)nm;
        e[i].name_n = (size_t)snprintf(nm, 16, "%08x.bin", rd32(x));
        e[i].n = rd32(x + 8);
        e[i].at = e[i].n ? rd32(x + 4) : 0;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "p5ck", fn, user, err, errlen);
done:
    free(names);
    free(e);
    free(d);
    return rc;
}

const vg_plugin vg_plugin_p5ck = {
    VG_PLUGIN_ABI,
    "P5CK",
    1,
    "TimeSplitters: Future Perfect pack (\"P5CK\": files at 16-byte boundaries, a directory of name hashes, offsets and sizes at the end), listed",
    pk_recognise,
    pk_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
