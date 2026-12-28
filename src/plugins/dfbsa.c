/* dfbsa.c - the DFBSA format plugin, version 1 (vgplugin.h): The Elder Scrolls II: Daggerfall's .BSA archives
 * (ARENA2/ARCH3D.BSA, BLOCKS.BSA, MAPS.BSA, MIDI.BSA, MONSTER.BSA; 1996). Not Arena's GLOBAL.BSA (arenabsa.c: no
 * directory type, its data from byte 2) and not the later games' "BSA\0" (bsa.c). A listed-only format: every file is
 * one range of the archive (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from the archives themselves and as Daggerfall Unity reads them: the number of
 * files (16-bit), the DIRECTORY TYPE (16-bit: 0x0100 names, 0x0200 numbers), the files' data back to back from byte 4,
 * then the DIRECTORY at the archive's end, one record per file in the order of their data:
 *   names    18 bytes: the name in 14 bytes (an 8.3 DOS name, NUL-padded; Daggerfall's own 12 and 2 more, always
 *            NUL in the archives seen), then its size (32-bit);
 *   numbers  8 bytes: the file's number (32-bit: ARCH3D.BSA's 3D objects are found by it), then its size (32-bit).
 * A file's offset is 4 plus the sizes of the files before it, and the archive ends where the directory does. The files
 * are Daggerfall's own formats (.RMB/.RDB blocks, .HMI songs, .ANC, 3D objects), kept as they are.
 *
 * MEMBERS: a named file by its name, a numbered one by its number in decimal (one path part: arcnames.h's flat rule; a
 * repeated name or number gets "~2": ARCH3D.BSA repeats 14 numbers).
 * Recognised, since the archive has no signature, by its whole structure: a directory type of the two, at least one file,
 * the directory's sizes adding up to the archive's size exactly, and (names) every name a non-empty run of printable
 * ASCII without '/' or '\', NUL up to its 14 bytes.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DF_NAMES 0x0100u
#define DF_NUMBERS 0x0200u
#define DF_NAME 14u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a name field: its length (up to its first NUL), or 0 when it is not one */
static size_t name_len(const unsigned char *p)
{
    size_t k = 0;
    while (k < DF_NAME && p[k]) {
        if (p[k] < 0x21 || p[k] > 0x7e || p[k] == '/' || p[k] == '\\') return 0;
        k++;
    }
    for (size_t j = k; j < DF_NAME; j++) if (p[j]) return 0;
    return k;
}

typedef struct dfdir {
    unsigned char *d;   /* the directory (malloc'd) */
    uint32_t n;         /* files */
    unsigned es;        /* a record's bytes: 18 or 8 */
} dfdir;

/* the directory read and checked: VG_OK with *x filled, else VG_ERR (why in err) */
static int read_dir(const vg_reader *c, dfdir *x, char *err, size_t errlen)
{
    unsigned char h[4];
    x->d = NULL;
    if (c->size < 4 + 8 || c->read(c->ctx, 0, h, 4) != VG_OK) { seterr(err, errlen, "dfbsa: too small"); return VG_ERR; }
    x->n = (uint32_t)h[0] | (uint32_t)h[1] << 8;
    const unsigned type = (unsigned)h[2] | (unsigned)h[3] << 8;
    if (type != DF_NAMES && type != DF_NUMBERS) { seterr(err, errlen, "dfbsa: directory type 0x%04x is not 0x0100 or 0x0200", type); return VG_ERR; }
    x->es = type == DF_NAMES ? 18u : 8u;
    if (x->n == 0 || (uint64_t)x->n * x->es > c->size - 4) { seterr(err, errlen, "dfbsa: %u files do not fit", x->n); return VG_ERR; }
    const size_t dn = (size_t)x->n * x->es;
    const uint64_t dat = c->size - dn;
    unsigned char *d = malloc(dn);
    if (!d) { seterr(err, errlen, "dfbsa: out of memory"); return VG_ERR; }
    if (c->read(c->ctx, dat, d, dn) != VG_OK) { free(d); seterr(err, errlen, "dfbsa: the directory does not read"); return VG_ERR; }
    uint64_t sum = 4;
    for (uint32_t i = 0; i < x->n; i++) {
        const unsigned char *r = d + (size_t)i * x->es;
        if (x->es == 18 && !name_len(r)) { free(d); seterr(err, errlen, "dfbsa: file %u's name is not one", i); return VG_ERR; }
        sum += rd32(r + x->es - 4);
    }
    if (sum != dat) { free(d); seterr(err, errlen, "dfbsa: the files' sizes add up to %llu, not the directory's place %llu", (unsigned long long)sum, (unsigned long long)dat); return VG_ERR; }
    x->d = d;
    return VG_OK;
}

static int df_recognise(const vg_reader *c)
{
    dfdir x;
    if (read_dir(c, &x, NULL, 0) != VG_OK) return 0;
    free(x.d);
    return 1;
}

static int df_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dfdir x;
    if (read_dir(c, &x, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(x.n, sizeof *e);
    char *nums = x.es == 8 ? malloc((size_t)x.n * 11) : NULL;
    if (!e || (x.es == 8 && !nums)) { free(e); free(nums); free(x.d); seterr(err, errlen, "dfbsa: out of memory"); return VG_ERR; }
    uint64_t at = 4;
    for (uint32_t i = 0; i < x.n; i++) {
        const unsigned char *r = x.d + (size_t)i * x.es;
        const uint32_t size = rd32(r + x.es - 4);
        if (x.es == 18) { e[i].name = r; e[i].name_n = name_len(r); }
        else {
            char *s = nums + (size_t)i * 11;
            e[i].name_n = (size_t)snprintf(s, 11, "%u", rd32(r));
            e[i].name = (const unsigned char *)s;
        }
        e[i].at = size ? at : 0; e[i].n = size;
        at += size;
    }
    int rc = vgarc_emit(e, x.n, VGARC_FLAT, VG_IN_CONTAINER, "dfbsa", fn, user, err, errlen);
    free(e);
    free(nums);
    free(x.d);
    return rc;
}

const vg_plugin vg_plugin_dfbsa = {
    VG_PLUGIN_ABI, "DFBSA", 1,
    "The Elder Scrolls II: Daggerfall's .BSA (a count, a directory type, the files' data, a directory of names or numbers and sizes at the end)",
    df_recognise, df_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
