/* zbdsnd.c - the ZBDSND format plugin, version 1 (vgplugin.h): Zipper Interactive's sound archives (.zbd), as
 * MechWarrior 3 (zbd/soundsH.zbd: 999 sounds, 92.8 MB) and Crimson Skies (ZBD/soundsh.zbd: 2,521 sounds, 128 MB) ship
 * them. A listed-only format: every sound is one range of the archive, so list gives VG_IN_CONTAINER extents and there
 * is no decode, no encoder and no record. It reads no side inputs. (The preflight had taken them for plain RIFF files:
 * they begin with their first sound. The plain audit of 12-22 found the directory.)
 *
 * THE FORMAT (little-endian; read from the two real files, no published description): the sounds, whole RIFF WAVE files
 * back to back from byte 0; then the DIRECTORY, N entries of 148 bytes: the sound's offset and size (32-bit each), its
 * name in 64 bytes (NUL-terminated: "demointr.wav"), then 76 bytes the tool left from memory (kept as they are); then
 * the TRAILER, 1 and N (32-bit each), the archive's last 8 bytes.
 *
 * MEMBERS: every sound by its name (one path part, arcnames.h VGARC_FLAT; a name twice gets "~2"), its bytes the whole
 * RIFF file. The directory and the trailer stay in the container.
 *
 * Recognised: the trailer's 1 and N (1 to 1,000,000 entries), the directory right before it beginning exactly where the
 * RIFF files that walk from byte 0 end, and every entry the offset and size of the sound at its place in that walk.
 */
#include "arcnames.h"
#include "recwin.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZS_ENTRY 148u
#define ZS_NAME 64u
#define ZS_MAX 1000000u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "zbdsnd: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the directory (n entries), checked against the RIFF walk; NULL when not this format (why in err) */
static unsigned char *directory(const vg_reader *c, uint32_t *n, char *err, size_t errlen)
{
    unsigned char t[12];
    if (c->size < 12 + 8 + ZS_ENTRY || c->read(c->ctx, 0, t, 4) != VG_OK || memcmp(t, "RIFF", 4) != 0
        || c->read(c->ctx, c->size - 8, t, 8) != VG_OK || rd32(t) != 1) { seterr(err, errlen, "no sounds from byte 0 and no trailer (1, N)"); return NULL; }
    *n = rd32(t + 4);
    if (*n == 0 || *n > ZS_MAX || (uint64_t)*n * ZS_ENTRY > c->size - 8) { seterr(err, errlen, "a directory of %u entries that does not fit", *n); return NULL; }
    const uint64_t dir = c->size - 8 - (uint64_t)*n * ZS_ENTRY;
    unsigned char *d = malloc((size_t)*n * ZS_ENTRY);
    if (!d || c->read(c->ctx, dir, d, (size_t)*n * ZS_ENTRY) != VG_OK) { free(d); seterr(err, errlen, "the directory does not read"); return NULL; }
    uint64_t at = 0;
    for (uint32_t i = 0; i < *n; ++i) {
        const unsigned char *e = d + (size_t)i * ZS_ENTRY;
        if (at + 12 > dir || c->read(c->ctx, at, t, 12) != VG_OK || memcmp(t, "RIFF", 4) != 0 || memcmp(t + 8, "WAVE", 4) != 0) {
            seterr(err, errlen, "no RIFF WAVE file at %llu for entry %u", (unsigned long long)at, i); free(d); return NULL;
        }
        const uint64_t len = 8ull + rd32(t + 4);
        if (len > dir - at || rd32(e) != at || rd32(e + 4) != len) {
            seterr(err, errlen, "entry %u (%u bytes at %u) is not the sound at %llu (%llu bytes)", i, rd32(e + 4), rd32(e), (unsigned long long)at, (unsigned long long)len);
            free(d); return NULL;
        }
        at += len;
    }
    if (at != dir) { seterr(err, errlen, "the sounds end at %llu, the directory begins at %llu", (unsigned long long)at, (unsigned long long)dir); free(d); return NULL; }
    return d;
}

/* (arc-recmem, 12-23) directory's answer with the directory read through a window (recwin.h): it read the directory
 * whole, as long as the trailer's count says (148 bytes an entry: 9.25 MB of a RollerCoaster Tycoon 2 file) */
static int zs_recognise(const vg_reader *c)
{
    unsigned char t[12];
    if (c->size < 12 + 8 + ZS_ENTRY || c->read(c->ctx, 0, t, 4) != VG_OK || memcmp(t, "RIFF", 4) != 0
        || c->read(c->ctx, c->size - 8, t, 8) != VG_OK || rd32(t) != 1) return 0;
    const uint32_t n = rd32(t + 4);
    if (n == 0 || n > ZS_MAX || (uint64_t)n * ZS_ENTRY > c->size - 8) return 0;
    const uint64_t dir = c->size - 8 - (uint64_t)n * ZS_ENTRY;
    recwin w;
    if (recwin_open(&w, c, RECWIN_DEFAULT)) return 0;
    uint64_t at = 0;
    int ok = 1;
    for (uint32_t i = 0; i < n && ok; ++i) {
        const unsigned char *e;
        if (at + 12 > dir || c->read(c->ctx, at, t, 12) != VG_OK || memcmp(t, "RIFF", 4) != 0 || memcmp(t + 8, "WAVE", 4) != 0) { ok = 0; break; }
        const uint64_t len = 8ull + rd32(t + 4);
        if (!(e = recwin_at(&w, dir + (uint64_t)i * ZS_ENTRY, 8)) || len > dir - at || rd32(e) != at || rd32(e + 4) != len) { ok = 0; break; }
        at += len;
    }
    recwin_close(&w);
    return ok && at == dir;
}

static int zs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    unsigned char *d = directory(c, &n, err, errlen);
    if (!d) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    int rc = VG_ERR;
    if (!e) { seterr(err, errlen, "out of memory"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *r = d + (size_t)i * ZS_ENTRY;
        size_t k = 0;
        while (k < ZS_NAME && r[8 + k]) ++k;
        e[i].name = r + 8;
        e[i].name_n = k;
        e[i].at = rd32(r);
        e[i].n = rd32(r + 4);
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "zbdsnd", fn, user, err, errlen);
done:
    free(e);
    free(d);
    return rc;
}

const vg_plugin vg_plugin_zbdsnd = {
    VG_PLUGIN_ABI,
    "ZBDSND",
    1,
    "Zipper Interactive sound archive (.zbd: RIFF WAVE files, a directory of 148-byte named entries, 1 and the count): "
    "MechWarrior 3, Crimson Skies; listed",
    zs_recognise,
    zs_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
