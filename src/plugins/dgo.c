/* dgo.c - the DGO format plugin, version 1 (vgplugin.h): Naughty Dog's DGO and CGO files, the level and code archives of
 * Jak and Daxter: The Precursor Legacy, Jak II and Jak 3 (GOAL object files: code, art groups, texture pages). Jak II and
 * Jak 3 keep theirs compressed ("oZlB", the OZLB plugin): their content is a DGO of this form. It is a listed-only
 * format: every object is one range of the file, so list gives VG_IN_CONTAINER extents and there is no decode and no
 * encoder. It reads no side inputs.
 *
 * THE FORMAT. A 64-byte header: the number of objects (32-bit little-endian) and the file's own name in 60 bytes
 * ("ENGINE.CGO", NUL-padded). Then each object: a 64-byte header, its size (32-bit little-endian) and its name in 60
 * bytes (NUL-terminated), then its data, size bytes; the next object begins at the next multiple of 16 bytes (the
 * sizes Naughty Dog's tools wrote are multiples of 16 already, so nothing lies between). The last object ends at the
 * file's end; zero bytes after it (less than 64 KiB) are allowed.
 *
 * MEMBERS: every object, in file order, named by its name as one path part (arcnames.h, VGARC_FLAT). A DGO often holds
 * two objects of one name (a level's code and its art group: "evilbro" twice): the later gets "~2", "~3", … An object of
 * no bytes is an empty member.
 *
 * Recognised (the format has no magic number, so the whole chain is checked before a file is taken for a DGO): 1 to
 * 65,536 objects; the file's name is 1 to 59 printable ASCII characters, then zeros to the 64th byte; every object's
 * name is printable ASCII ending in a NUL within its 60 bytes; every object lies within the file, and the chain ends at
 * the file's end (or before a short run of zeros).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DGO_MAX_OBJECTS 65536u
#define DGO_MAX_TAIL 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a name in 60 bytes: printable ASCII ending in a NUL; its length, or -1 */
static int name_len(const unsigned char *p)
{
    for (int i = 0; i < 60; ++i) {
        if (!p[i]) return i;
        if (p[i] < 0x20 || p[i] > 0x7E) return -1;
    }
    return -1;
}

typedef struct dobj { unsigned char name[60]; uint64_t at, n; } dobj;

/* the chain of objects (objs may be NULL: only checked). 1: a DGO, 0: not. */
static int walk(const vg_reader *c, dobj *objs, uint32_t *count)
{
    unsigned char h[64];
    if (c->size < 64 || c->read(c->ctx, 0, h, 64) != VG_OK) return 0;
    uint32_t n = rd32(h);
    if (n < 1 || n > DGO_MAX_OBJECTS) return 0;
    int k = name_len(h + 4);
    if (k < 1 || h[4] == ' ') return 0;
    for (int i = k; i < 60; ++i) if (h[4 + i]) return 0;
    uint64_t at = 64;
    for (uint32_t i = 0; i < n; ++i) {
        if (at > c->size || c->size - at < 64 || c->read(c->ctx, at, h, 64) != VG_OK) return 0;
        uint64_t len = rd32(h);
        if (name_len(h + 4) < 0) return 0;
        if (len > c->size - at - 64) return 0;
        if (objs) { memcpy(objs[i].name, h + 4, 60); objs[i].at = at + 64; objs[i].n = len; }
        at += 64 + len;
        if (i + 1 < n) at = (at + 15) & ~(uint64_t)15;
    }
    if (at > c->size || c->size - at >= DGO_MAX_TAIL) return 0;
    unsigned char z[4096];
    for (uint64_t p = at; p < c->size;) {
        size_t m = c->size - p < sizeof z ? (size_t)(c->size - p) : sizeof z;
        if (c->read(c->ctx, p, z, m) != VG_OK) return 0;
        for (size_t j = 0; j < m; ++j) if (z[j]) return 0;
        p += m;
    }
    *count = n;
    return 1;
}

static int dgo_recognise(const vg_reader *c)
{
    uint32_t n;
    return walk(c, NULL, &n);
}

static int dgo_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    if (!walk(c, NULL, &n)) { seterr(err, errlen, "dgo: not a DGO (its chain of objects does not end at its end)"); return VG_ERR; }
    dobj *o = calloc(n, sizeof *o);
    vgarc_entry *e = calloc(n, sizeof *e);
    int rc = VG_ERR;
    if (!o || !e) { seterr(err, errlen, "dgo: out of memory"); goto done; }
    if (!walk(c, o, &n)) { seterr(err, errlen, "dgo: it does not read"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        e[i].name = o[i].name;
        e[i].name_n = strlen((const char *)o[i].name);
        e[i].at = o[i].n ? o[i].at : 0;
        e[i].n = o[i].n;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "dgo", fn, user, err, errlen);
done:
    free(o);
    free(e);
    return rc;
}

const vg_plugin vg_plugin_dgo = {
    VG_PLUGIN_ABI,
    "DGO",
    1,
    "Naughty Dog's DGO/CGO object archive (Jak and Daxter; Jak II and 3 after OZLB): GOAL objects by name",
    dgo_recognise,
    dgo_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
