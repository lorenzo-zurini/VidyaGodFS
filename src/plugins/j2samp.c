/* j2samp.c - the J2SAMP format plugin, version 1 (vgplugin.h): the sound samples of Jazz Jackrabbit 2's animation
 * libraries (the fourth stream of every set in an .j2a, which JJ2 lists as "setNNN/stream4"). Listed only: every sample
 * is one range of the stream. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from the 4 real .j2a files: records back to back to the stream's end, each its
 * length (32-bit, itself counted) and a RIFF chunk of form "AS  " (its size the record's length less 12) holding a "SAMP"
 * chunk (the sample's header and its PCM data).
 * MEMBERS: every sample as "NNNN.as" (its number, four digits), the RIFF chunk's bytes. Recognised: at least one record,
 * every record a RIFF "AS  " chunk of the length its record states, reaching the stream's end exactly.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "j2samp"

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
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* walks the records; with e, fills up to *n entries (names in nm, 8 bytes each). The number of records, or -1 */
static long walk(const vg_reader *c, vgarc_entry *e, char *nm, size_t cap)
{
    uint64_t at = 0;
    long k = 0;
    while (at < c->size) {
        unsigned char h[16];
        if (c->size - at < 16 || rd(c, at, h, 16) != VG_OK) return -1;
        const uint64_t L = le32(h);
        if (L < 16 || L > c->size - at || memcmp(h + 4, "RIFF", 4) != 0 || le32(h + 8) != L - 12 || memcmp(h + 12, "AS  ", 4) != 0) return -1;
        if (e) {
            if ((size_t)k >= cap) return -1;
            e[k].name = (const unsigned char *)nm + 8 * (size_t)k;
            e[k].name_n = (size_t)snprintf(nm + 8 * (size_t)k, 8, "%04ld.as", k);
            e[k].at = at + 4;
            e[k].n = L - 4;
        }
        if (++k > (long)VG_MAX_MEMBERS) return -1;
        at += L;
    }
    return k ? k : -1;
}

static int js_recognise(const vg_reader *c) { return walk(c, NULL, NULL, 0) > 0; }

static int js_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const long n = walk(c, NULL, NULL, 0);
    if (n <= 0) { seterr(err, errlen, WHO ": not a JJ2 sample list (records of a length and a RIFF \"AS  \" chunk to the end)"); return VG_ERR; }
    vgarc_entry *e = calloc((size_t)n, sizeof *e);
    char *nm = malloc(8 * (size_t)n);
    int rc = VG_ERR;
    if (!e || !nm) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (walk(c, e, nm, (size_t)n) != n) { seterr(err, errlen, WHO ": the records changed"); goto done; }
    rc = vgarc_emit(e, (size_t)n, VGARC_FLAT, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
done:
    free(e);
    free(nm);
    return rc;
}

const vg_plugin vg_plugin_j2samp = {
    VG_PLUGIN_ABI, "J2SAMP", 1,
    "Jazz Jackrabbit 2 sample list (the fourth stream of an .j2a set): RIFF \"AS  \" samples, each a range",
    js_recognise, js_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
