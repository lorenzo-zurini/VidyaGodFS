/* arcl.c - the ARCL format plugin, version 1 (vgplugin.h): the archives of Sonic CD's 2011 PC port (fonts.arc,
 * images.arc, sounds.arc). It is a listed-only format: every file is one range of the archive, so list gives
 * VG_IN_CONTAINER extents and there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian). "ARCL", the number of files n (16 bits), then the DIRECTORY: n entries of 0x28 bytes, a
 * name of 32 bytes (NUL-terminated, '/' separating folders), where the file begins in the archive and its size (32
 * bits each). The directory is scrambled: each of its bytes XORed with rand() % 255 of a Park-Miller generator
 * (a = 48271, m = 2^31 - 1, Schrage's q = 44488 and r = 3399) seeded with n, one draw per byte, as soniccd.exe reads it.
 * No key: the seed is in the header. The files' data follows, as it is.
 *
 * MEMBERS: every file, its name read up to its NUL (arcnames.h: '/' and '\' separate), VG_IN_CONTAINER at its bytes.
 *
 * Recognised: "ARCL", a directory that fits in the archive, and every unscrambled entry a name ending inside its 32
 * bytes whose bytes lie after the directory and inside the archive.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENTRY 0x28u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* d[0, len) XORed with the generator's draws from seed n (its own inverse) */
static void unscramble(unsigned char *d, size_t len, uint32_t n)
{
    int32_t s = (int32_t)n;
    for (size_t i = 0; i < len; ++i) {
        const int32_t t = (s % 44488) * 48271 - (s / 44488) * 3399;
        s = t > 0 ? t : t + 0x7FFFFFFF;
        d[i] ^= (unsigned char)(s % 255);
    }
}

/* the unscrambled directory (n entries), or NULL when the archive is not one */
static unsigned char *directory(const vg_reader *c, uint32_t *n)
{
    unsigned char h[6];
    if (c->size < 6 || c->read(c->ctx, 0, h, 6) != VG_OK || memcmp(h, "ARCL", 4) != 0) return NULL;
    *n = (uint32_t)(h[4] | h[5] << 8);
    const uint64_t dend = 6ull + (uint64_t)ENTRY * *n;
    if (dend > c->size) return NULL;
    unsigned char *d = malloc((size_t)ENTRY * *n + 1);
    if (!d) return NULL;
    if (*n && c->read(c->ctx, 6, d, (size_t)ENTRY * *n) != VG_OK) { free(d); return NULL; }
    unscramble(d, (size_t)ENTRY * *n, *n);
    for (uint32_t i = 0; i < *n; ++i) {
        const unsigned char *e = d + (size_t)ENTRY * i;
        const uint64_t at = rd32(e + 32), sz = rd32(e + 36);
        if (!memchr(e, 0, 32) || at < dend || at > c->size || sz > c->size - at) { free(d); return NULL; }
    }
    return d;
}

static int arcl_recognise(const vg_reader *c)
{
    uint32_t n;
    unsigned char *d = directory(c, &n);
    free(d);
    return d != NULL;
}

static int arcl_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    unsigned char *d = directory(c, &n);
    if (!d) { seterr(err, errlen, "arcl: not a Sonic CD archive (\"ARCL\" and a directory whose files lie inside it)"); return VG_ERR; }
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!e) { seterr(err, errlen, "arcl: out of memory"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *r = d + (size_t)ENTRY * i;
        const uint32_t sz = rd32(r + 36);
        e[i].name = r;
        e[i].name_n = (size_t)((const unsigned char *)memchr(r, 0, 32) - r);
        e[i].at = sz ? rd32(r + 32) : 0;
        e[i].n = sz;
    }
    rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, "arcl", fn, user, err, errlen);
done:
    free(e);
    free(d);
    return rc;
}

const vg_plugin vg_plugin_arcl = {
    VG_PLUGIN_ABI,
    "ARCL",
    1,
    "Sonic CD (2011 PC) archive (\"ARCL\": fonts.arc, images.arc, sounds.arc), its directory unscrambled from the count it holds",
    arcl_recognise,
    arcl_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
