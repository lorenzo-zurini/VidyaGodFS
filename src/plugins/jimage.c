/* jimage.c - the JIMAGE format plugin, version 1 (vgplugin.h): the Java runtime's module image (lib/modules of a jlink'd
 * runtime: the library's Java Runtime 17, 21 and 25, 85 to 101 MB, 22,618 to 23,864 classes and resources each). A
 * listed-only format: every resource is one range of the image, so list gives VG_IN_CONTAINER extents and there is no
 * decode, no encoder and no record. It reads no side inputs.
 *
 * THE FORMAT (the OpenJDK's jimage, as its ImageFileReader reads it; the byte order is the platform's: these are x86-64,
 * little-endian): a 28-byte header (the magic 0xCAFEDADA, the version as two 16-bit halves, flags, the resource count,
 * the table length T, the locations' size L and the strings' size S), then T 32-bit redirect entries, T 32-bit offsets
 * of each resource's location in the locations, the locations (L bytes) and the strings (S bytes, NUL-terminated); the
 * index ends there, at 28 + 8 T + L + S, and the resources follow. A location is a stream of attributes: a byte (its kind
 * in the top 5 bits, its length less one in the low 3), then that many bytes of a big-endian value, until kind 0. Kinds:
 * 1 the module's name, 2 the parent folder's, 3 the base name's, 4 the extension's (string offsets), 5 the resource's
 * offset from the index's end, 6 its compressed size (0: stored), 7 its size.
 *
 * MEMBERS: every resource by its path, "<module>/<parent>/<base>.<extension>" ("java.base/java/lang/Object.class"), its
 * range in the image (a compressed resource, none in the real images, is listed as its compressed bytes: a jlink
 * --compress image would need a coded version). The index stays in the container.
 *
 * Recognised: the magic, version 1.0, a table of 1 to 4,194,304 entries, the index inside the image, every location
 * inside the locations and ending with kind 0, every string offset inside the strings and terminated, every resource
 * inside the image after the index.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "jimage"
#define JI_MAX VG_MAX_MEMBERS
#define JI_INDEX (512u << 20)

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

typedef struct ji { vgarc_entry *e; uint32_t n; unsigned char *idx; char *names; } ji;
static void ji_free(ji *J) { free(J->e); free(J->idx); free(J->names); memset(J, 0, sizeof *J); }

/* the string at offset o: its length, or -1 when it is not inside the strings and terminated */
static long str_at(const unsigned char *s, uint64_t S, uint64_t o)
{
    if (o >= S) return -1;
    const unsigned char *z = memchr(s + o, 0, (size_t)(S - o));
    return z ? (long)(z - (s + o)) : -1;
}

static int parse(const vg_reader *c, ji *J, int want_names, char *err, size_t errlen)
{
    memset(J, 0, sizeof *J);
    unsigned char h[28];
    if (c->size < 28 || c->read(c->ctx, 0, h, 28) != VG_OK || le32(h) != 0xCAFEDADAu) { seterr(err, errlen, "not a jimage (0xCAFEDADA)"); return VG_ERR; }
    if (le32(h + 4) != 0x00010000u) { seterr(err, errlen, "a jimage of version %u.%u (1.0 is read)", le32(h + 4) >> 16, le32(h + 4) & 0xFFFF); return VG_ERR; }
    const uint64_t T = le32(h + 16), L = le32(h + 20), S = le32(h + 24);
    const uint64_t I = 28 + 8 * T + L + S;
    if (T == 0 || T > JI_MAX || I > c->size || I > JI_INDEX) { seterr(err, errlen, "an index of %llu entries that does not fit", (unsigned long long)T); return VG_ERR; }
    J->idx = malloc((size_t)I);
    J->e = calloc((size_t)T, sizeof *J->e);
    if (!J->idx || !J->e) { seterr(err, errlen, "out of memory"); goto bad; }
    if (c->read(c->ctx, 0, J->idx, (size_t)I) != VG_OK) { seterr(err, errlen, "the index does not read"); goto bad; }
    const unsigned char *off = J->idx + 28 + 4 * T, *loc = J->idx + 28 + 8 * T, *str = loc + L;
    size_t names_n = 0, names_cap = want_names ? (size_t)T * 64 : 0;
    if (want_names && !(J->names = malloc(names_cap))) { seterr(err, errlen, "out of memory"); goto bad; }
    for (uint64_t k = 0; k < T; ++k) {
        uint64_t p = le32(off + 4 * k), a[8] = { 0 };
        for (unsigned guard = 0;; ++guard) {
            if (p >= L || guard > 16) { seterr(err, errlen, "resource %llu's location runs past the locations", (unsigned long long)k); goto bad; }
            const unsigned b = loc[p], kind = b >> 3, ln = (b & 7) + 1;
            if (kind == 0) break;
            if (kind > 7 || p + 1 + ln > L) { seterr(err, errlen, "resource %llu's location has an attribute of kind %u", (unsigned long long)k, kind); goto bad; }
            uint64_t v = 0;
            for (unsigned q = 0; q < ln; ++q) v = v << 8 | loc[p + 1 + q];
            a[kind] = v;
            p += 1 + ln;
        }
        const uint64_t n = a[6] ? a[6] : a[7];
        if (a[5] > c->size - I || n > c->size - I - a[5]) { seterr(err, errlen, "resource %llu (%llu bytes at %llu) lies outside the image", (unsigned long long)k, (unsigned long long)n, (unsigned long long)(I + a[5])); goto bad; }
        long l[5];
        for (int q = 1; q <= 4; ++q)
            if ((l[q] = str_at(str, S, a[q])) < 0) { seterr(err, errlen, "resource %llu's name is outside the strings", (unsigned long long)k); goto bad; }
        J->e[k].n = n;
        J->e[k].at = n ? I + a[5] : 0;
        if (!want_names) continue;
        const size_t need = (size_t)(l[1] + l[2] + l[3] + l[4]) + 4;
        if (names_n + need > names_cap) {
            while (names_n + need > names_cap) names_cap *= 2;
            char *q = realloc(J->names, names_cap);
            if (!q) { seterr(err, errlen, "out of memory"); goto bad; }
            J->names = q;
        }
        char *d = J->names + names_n;
        size_t w = 0;
        memcpy(d + w, str + a[1], (size_t)l[1]); w += (size_t)l[1]; d[w++] = '/';
        if (l[2]) { memcpy(d + w, str + a[2], (size_t)l[2]); w += (size_t)l[2]; d[w++] = '/'; }
        memcpy(d + w, str + a[3], (size_t)l[3]); w += (size_t)l[3];
        if (l[4]) { d[w++] = '.'; memcpy(d + w, str + a[4], (size_t)l[4]); w += (size_t)l[4]; }
        J->e[k].name = (const unsigned char *)(uintptr_t)names_n;   /* (an offset until the names stop moving) */
        J->e[k].name_n = w;
        names_n += w;
    }
    if (want_names) for (uint64_t k = 0; k < T; ++k) J->e[k].name = (const unsigned char *)J->names + (uintptr_t)J->e[k].name;
    J->n = (uint32_t)T;
    return VG_OK;
bad:
    ji_free(J);
    return VG_ERR;
}

static int ji_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 28 || c->read(c->ctx, 0, h, 8) != VG_OK || le32(h) != 0xCAFEDADAu) return 0;
    ji J;
    if (parse(c, &J, 0, NULL, 0) != VG_OK) return 0;
    ji_free(&J);
    return 1;
}

static int ji_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ji J;
    if (parse(c, &J, 1, err, errlen) != VG_OK) return VG_ERR;
    const int rc = vgarc_emit(J.e, J.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    ji_free(&J);
    return rc;
}

const vg_plugin vg_plugin_jimage = {
    VG_PLUGIN_ABI,
    "JIMAGE",
    1,
    "Java runtime module image (lib/modules, 0xCAFEDADA: an index of locations and strings, the resources after it), listed",
    ji_recognise,
    ji_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
