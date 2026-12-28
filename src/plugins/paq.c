/* paq.c - the CLPAQ format plugin, version 1 (vgplugin.h): the .paq archives of Crimsonland (10tons, the 2003 classic:
 * crimson.paq, sfx.paq, music.paq). It is a listed-only format: every file is one range of the archive, so list gives
 * VG_IN_CONTAINER extents and there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT. "paq\0", then the files back to back to the archive's end, each its name (bytes up to a NUL), its size
 * (32-bit little-endian) and its data, uncompressed (Ogg Vorbis sounds, JAZ/TGA images, text).
 *
 * MEMBERS: every file, in archive order, its name split into folders at '/' and '\' (arcnames.h). Two files of one
 * name: the later gets "~2", … A file of no bytes is an empty member.
 *
 * Recognised: "paq\0" and entries that end exactly at the archive's end (each name at most 1024 bytes, at most
 * VG_MAX_MEMBERS files).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXNAME 1024u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct ent { unsigned char *name; size_t name_n; uint64_t at, n; } ent;

/* the entries (malloc'd, *n of them) when this is a paq archive; 0 when not */
static int walk(const vg_reader *c, ent **out, size_t *n)
{
    unsigned char h[MAXNAME + 5];
    *out = NULL;
    *n = 0;
    if (c->size < 4 || c->read(c->ctx, 0, h, 4) != VG_OK || memcmp(h, "paq\0", 4) != 0) return 0;
    size_t cap = 64, k = 0;
    ent *e = malloc(cap * sizeof *e);
    if (!e) return 0;
    uint64_t pos = 4;
    while (pos < c->size) {
        size_t want = c->size - pos < sizeof h ? (size_t)(c->size - pos) : sizeof h;
        if (k >= VG_MAX_MEMBERS || c->read(c->ctx, pos, h, want) != VG_OK) goto bad;
        unsigned char *z = memchr(h, 0, want < MAXNAME + 1 ? want : MAXNAME + 1);
        if (!z || (size_t)(z - h) + 5 > want) goto bad;
        size_t nl = (size_t)(z - h);
        uint64_t sz = rd32(z + 1), at = pos + nl + 5;
        if (sz > c->size - at) goto bad;
        if (k == cap) {
            ent *x = realloc(e, (cap *= 2) * sizeof *e);
            if (!x) goto bad;
            e = x;
        }
        e[k].name = malloc(nl ? nl : 1);
        if (!e[k].name) goto bad;
        memcpy(e[k].name, h, nl);
        e[k].name_n = nl;
        e[k].at = at;
        e[k].n = sz;
        ++k;
        pos = at + sz;
    }
    *out = e;
    *n = k;
    return 1;
bad:
    for (size_t i = 0; i < k; ++i) free(e[i].name);
    free(e);
    return 0;
}

static void free_ents(ent *e, size_t n)
{
    for (size_t i = 0; i < n; ++i) free(e[i].name);
    free(e);
}

static int paq_recognise(const vg_reader *c)
{
    ent *e;
    size_t n;
    int ok = walk(c, &e, &n);
    if (ok) free_ents(e, n);
    return ok;
}

static int paq_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ent *el;
    size_t n;
    if (!walk(c, &el, &n)) { seterr(err, errlen, "paq: not a Crimsonland paq archive (\"paq\\0\", then names, sizes and data to the end)"); return VG_ERR; }
    int rc = VG_ERR;
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    if (!e) { seterr(err, errlen, "paq: out of memory"); goto done; }
    for (size_t i = 0; i < n; ++i) {
        e[i].name = el[i].name;
        e[i].name_n = el[i].name_n;
        e[i].at = el[i].n ? el[i].at : 0;
        e[i].n = el[i].n;
    }
    rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, "paq", fn, user, err, errlen);
done:
    free(e);
    free_ents(el, n);
    return rc;
}

const vg_plugin vg_plugin_clpaq = {
    VG_PLUGIN_ABI,
    "CLPAQ",
    1,
    "Crimsonland's .paq archive (\"paq\\0\": names, sizes and data back to back)",
    paq_recognise,
    paq_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
