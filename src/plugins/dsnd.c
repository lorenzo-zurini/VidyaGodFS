/* dsnd.c - the DSND format plugin, version 1 (vgplugin.h): Descent II's sound packs (DESCENT2.S11 and DESCENT2.S22: the
 * game's sounds at 11 and 22 kHz). A listed-only format: every sound is one range of the pack, so list gives
 * VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side inputs. (The preflight had
 * taken them for plain data; the plain audit of 12-22 found the table.)
 *
 * THE FORMAT (little-endian; as Descent II's code reads it): "DSND", the version (1), the number of sounds N (32-bit),
 * then N entries of 20 bytes: the name in 8 bytes (NUL-padded; a name of 8 characters has no NUL), the length and the
 * data length (32-bit each, equal in both real packs) and the offset of its data from the end of the table; then the
 * sounds' data (8-bit unsigned PCM, no header), back to back.
 *
 * MEMBERS: every sound by its name and ".raw" (one path part, arcnames.h VGARC_FLAT; a name twice gets "~2"), its bytes
 * its data length from its offset. The header and the table stay in the container.
 *
 * Recognised: "DSND", version 1, 1 to 65536 sounds whose table fits and whose data lie inside the pack after the table.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DSND_MAX 65536u
#define DSND_ENTRY 20u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "dsnd: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the table (n entries), checked: NULL when not this format (why in err) */
static unsigned char *table(const vg_reader *c, uint32_t *n, char *err, size_t errlen)
{
    unsigned char h[12];
    if (c->size < 12 || c->read(c->ctx, 0, h, 12) != VG_OK || memcmp(h, "DSND", 4) != 0 || rd32(h + 4) != 1) { seterr(err, errlen, "not a Descent II sound pack (\"DSND\", version 1)"); return NULL; }
    *n = rd32(h + 8);
    if (*n == 0 || *n > DSND_MAX || 12 + (uint64_t)*n * DSND_ENTRY > c->size) { seterr(err, errlen, "%u sounds whose table does not fit", *n); return NULL; }
    unsigned char *t = malloc((size_t)*n * DSND_ENTRY);
    if (!t || c->read(c->ctx, 12, t, (size_t)*n * DSND_ENTRY) != VG_OK) { free(t); seterr(err, errlen, "the table does not read"); return NULL; }
    const uint64_t base = 12 + (uint64_t)*n * DSND_ENTRY;
    for (uint32_t i = 0; i < *n; ++i) {
        const unsigned char *e = t + (size_t)i * DSND_ENTRY;
        const uint64_t len = rd32(e + 12), at = base + rd32(e + 16);
        if (at > c->size || len > c->size - at) {
            seterr(err, errlen, "sound %u (%llu bytes at %llu) runs past the pack's end", i, (unsigned long long)len, (unsigned long long)at);
            free(t);
            return NULL;
        }
    }
    return t;
}

static int dsnd_recognise(const vg_reader *c)
{
    uint32_t n;
    unsigned char *t = table(c, &n, NULL, 0);
    free(t);
    return t != NULL;
}

static int dsnd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    unsigned char *t = table(c, &n, err, errlen);
    if (!t) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    char *names = malloc((size_t)n * 16);
    int rc = VG_ERR;
    if (!e || !names) { seterr(err, errlen, "out of memory"); goto done; }
    const uint64_t base = 12 + (uint64_t)n * DSND_ENTRY;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *r = t + (size_t)i * DSND_ENTRY;
        size_t k = 0;
        while (k < 8 && r[k]) ++k;
        char *nm = names + 16 * (size_t)i;
        memcpy(nm, r, k);
        memcpy(nm + k, ".raw", 4);
        e[i].name = (const unsigned char *)nm;
        e[i].name_n = k + 4;
        e[i].n = rd32(r + 12);
        e[i].at = e[i].n ? base + rd32(r + 16) : 0;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "dsnd", fn, user, err, errlen);
done:
    free(names);
    free(e);
    free(t);
    return rc;
}

const vg_plugin vg_plugin_dsnd = {
    VG_PLUGIN_ABI,
    "DSND",
    1,
    "Descent II sound pack (.S11, .S22: \"DSND\", named entries, 8-bit sounds), listed",
    dsnd_recognise,
    dsnd_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
