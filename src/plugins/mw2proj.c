/* mw2proj.c - the MW2PROJ format plugin, version 1 (vgplugin.h): MechWarrior 2's resource projects (Activision, 1995-96:
 * MW2.PRJ of 31st Century Combat, NET.PRJ of NetMech, MW2.PRJ of Ghost Bear's Legacy and of Mercenaries; 14 to 41 MB
 * each, 4,174 to 14,580 resources). A listed-only format: every resource is one range of the project, so list gives
 * VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the four real projects, no published description). The header: "PROJ", the
 * project's size less 8 (32-bit), two 16-bit words, "DDIT" with two 32-bit words, the number of resource TYPES T
 * (16-bit), then T type entries of 24 bytes: the type's four-character name ("POLY", "SNDS", "HUD\0", ... and "FREE",
 * the free-space list), its INDX chunk's offset and size, its SYMB chunk's offset and size (32-bit each), then 62 and 58
 * (16-bit). Zeros follow to the first chunk. An INDX chunk: "INDX", its size less 8, a 32-bit word, the type's name, its
 * capacity C (16-bit), its count and its next free slot (16-bit each), then C slots of 8 bytes (slot 0 unused): a
 * resource's offset and size (32-bit; size 0: an empty slot). A resource is a DATA chunk: "DATA", its size less 8, then
 * its bytes. A SYMB chunk: "SYMB", its size less 8, a 32-bit word, the type's name, its capacity C, its count and a
 * 16-bit word, then C entries of 18 bytes: a NUL-padded 16-byte name and the slot it names (16-bit). The FREE type's
 * slots are free blocks. The header, the chunks, the resources and the free blocks tile the project (Ghost Bear's
 * Legacy's also has one stretch nothing names).
 *
 * MEMBERS: every resource of every type but FREE, its DATA chunk's bytes after the 8-byte head, named "<type>/<name>"
 * ("SNDS/ATLASTAK", "HUD/HUDTABLE"): the type's name without its NULs, the resource's name from the SYMB chunk (a
 * resource no name points to: "<type>/#<slot>"). The header, the INDX and SYMB chunks, the DATA heads and the free
 * blocks stay in the container.
 *
 * Recognised: "PROJ" with the project's size, "DDIT" at 12, 1 to 256 types whose table fits, every type's INDX chunk
 * inside the project with "INDX" and the type's name, its slots inside the chunk, every used slot inside the project
 * and a DATA chunk of exactly the slot's size, every SYMB chunk (when there is one) inside the project with "SYMB", the
 * type's name and its entries inside the chunk, every named slot below the INDX capacity.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "mw2proj"
#define PJ_TYPES 256u
#define PJ_CHUNK (16u << 20)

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
static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }

/* a chunk at `at` of `n` bytes read into memory, checked: magic, its size word, the type's name */
static unsigned char *chunk(const vg_reader *c, uint64_t at, uint64_t n, const char *magic, const unsigned char *type, size_t head, char *err, size_t errlen)
{
    if (n < head || n > PJ_CHUNK || at > c->size || n > c->size - at) {
        seterr(err, errlen, "a %s chunk (%llu bytes at %llu) lies outside the project", magic, (unsigned long long)n, (unsigned long long)at);
        return NULL;
    }
    unsigned char *x = malloc((size_t)n);
    if (!x) { seterr(err, errlen, "out of memory"); return NULL; }
    if (c->read(c->ctx, at, x, (size_t)n) != VG_OK || memcmp(x, magic, 4) != 0 || le32(x + 4) != n - 8 || memcmp(x + 12, type, 4) != 0) {
        seterr(err, errlen, "the %s chunk at %llu is not the type's", magic, (unsigned long long)at);
        free(x);
        return NULL;
    }
    return x;
}

typedef struct pj { vgarc_entry *e; size_t n, cap; char *names; size_t names_n, names_cap; } pj;

static int add(pj *P, const char *name, size_t nl, uint64_t at, uint64_t n)
{
    if (P->n == P->cap) {
        size_t c = P->cap ? 2 * P->cap : 1024;
        vgarc_entry *q = realloc(P->e, c * sizeof *q);
        if (!q) return 0;
        P->e = q; P->cap = c;
    }
    if (P->names_n + nl > P->names_cap) {
        size_t c = P->names_cap ? 2 * P->names_cap : 65536;
        while (c < P->names_n + nl) c *= 2;
        char *q = realloc(P->names, c);
        if (!q) return 0;
        P->names = q; P->names_cap = c;
    }
    memcpy(P->names + P->names_n, name, nl);
    vgarc_entry *x = &P->e[P->n++];
    memset(x, 0, sizeof *x);
    x->name = (const unsigned char *)(uintptr_t)P->names_n;   /* (an offset until the names stop moving) */
    x->name_n = nl;
    x->at = n ? at : 0;
    x->n = n;
    P->names_n += nl;
    return 1;
}

/* P NULL: only check */
static int parse(const vg_reader *c, pj *P, char *err, size_t errlen)
{
    unsigned char h[26];
    if (c->size < 26 || c->read(c->ctx, 0, h, 26) != VG_OK || memcmp(h, "PROJ", 4) != 0 || (uint64_t)le32(h + 4) + 8 != c->size || memcmp(h + 12, "DDIT", 4) != 0) {
        seterr(err, errlen, "not a MechWarrior 2 project (\"PROJ\" with its size, \"DDIT\")");
        return VG_ERR;
    }
    const uint32_t T = le16(h + 24);
    if (T == 0 || T > PJ_TYPES || 26 + 24ull * T > c->size) { seterr(err, errlen, "%u types whose table does not fit", T); return VG_ERR; }
    unsigned char tt[24 * PJ_TYPES];
    if (c->read(c->ctx, 26, tt, 24 * (size_t)T) != VG_OK) { seterr(err, errlen, "the type table does not read"); return VG_ERR; }
    for (uint32_t t = 0; t < T; ++t) {
        const unsigned char *te = tt + 24 * t;
        const int is_free = !memcmp(te, "FREE", 4);
        unsigned char *ix = chunk(c, le32(te + 4), le32(te + 8), "INDX", te, 22, err, errlen);
        if (!ix) return VG_ERR;
        const uint32_t cap = le16(ix + 16), ixn = le32(te + 8);
        unsigned char *sy = NULL;
        const unsigned char **byslot = NULL;
        uint32_t scap = 0;
        int rc = VG_ERR;
        if (22 + 8ull * cap > ixn) { seterr(err, errlen, "type %.4s's %u slots run past its INDX chunk", te, cap); goto next; }
        if (!is_free && le32(te + 16)) {
            sy = chunk(c, le32(te + 12), le32(te + 16), "SYMB", te, 22, err, errlen);
            if (!sy) goto next;
            scap = le16(sy + 16);
            if (22 + 18ull * scap > le32(te + 16)) { seterr(err, errlen, "type %.4s's %u names run past its SYMB chunk", te, scap); goto next; }
            byslot = calloc(cap ? cap : 1, sizeof *byslot);
            if (!byslot) { seterr(err, errlen, "out of memory"); goto next; }
            for (uint32_t k = 0; k < scap; ++k) {
                const unsigned char *s = sy + 22 + 18 * (size_t)k;
                if (!s[0]) continue;
                if (le16(s + 16) >= cap) { seterr(err, errlen, "type %.4s's name %u names slot %u past its %u slots", te, k, le16(s + 16), cap); goto next; }
                if (!byslot[le16(s + 16)]) byslot[le16(s + 16)] = s;
            }
        }
        for (uint32_t k = 1; k < cap; ++k) {
            const uint64_t o = le32(ix + 22 + 8 * (size_t)k), n = le32(ix + 22 + 8 * (size_t)k + 4);
            if (!n) continue;
            if (o > c->size || n > c->size - o) { seterr(err, errlen, "type %.4s's slot %u (%llu bytes at %llu) lies outside the project", te, k, (unsigned long long)n, (unsigned long long)o); goto next; }
            if (is_free) continue;
            unsigned char dh[8];
            if (n < 8 || c->read(c->ctx, o, dh, 8) != VG_OK || memcmp(dh, "DATA", 4) != 0 || le32(dh + 4) != n - 8) {
                seterr(err, errlen, "type %.4s's slot %u at %llu is not a DATA chunk of its size", te, k, (unsigned long long)o);
                goto next;
            }
            if (!P) continue;
            char nm[64];
            size_t tl = 0, nl;
            for (; tl < 4 && te[tl]; ++tl) nm[tl] = (char)te[tl];
            if (!tl) nm[tl++] = '_';
            nm[tl++] = '/';
            const unsigned char *s = byslot ? byslot[k] : NULL;
            if (s) {
                size_t l = 0;
                while (l < 16 && s[l]) ++l;
                memcpy(nm + tl, s, l);
                nl = tl + l;
            } else {
                nl = tl + (size_t)snprintf(nm + tl, sizeof nm - tl, "#%u", k);
            }
            if (!add(P, nm, nl, o + 8, n - 8)) { seterr(err, errlen, "out of memory"); goto next; }
        }
        rc = VG_OK;
    next:
        free(ix);
        free(sy);
        free(byslot);
        if (rc != VG_OK) return VG_ERR;
    }
    return VG_OK;
}

static int pj_recognise(const vg_reader *c)
{
    unsigned char h[16];
    if (c->size < 26 || c->read(c->ctx, 0, h, 16) != VG_OK || memcmp(h, "PROJ", 4) != 0 || memcmp(h + 12, "DDIT", 4) != 0) return 0;
    return parse(c, NULL, NULL, 0) == VG_OK;
}

static int pj_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pj P;
    memset(&P, 0, sizeof P);
    int rc = parse(c, &P, err, errlen);
    if (rc == VG_OK) {
        for (size_t i = 0; i < P.n; ++i) P.e[i].name = (const unsigned char *)P.names + (uintptr_t)P.e[i].name;
        rc = vgarc_emit(P.e, P.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    }
    free(P.e);
    free(P.names);
    return rc;
}

const vg_plugin vg_plugin_mw2proj = {
    VG_PLUGIN_ABI,
    "MW2PROJ",
    1,
    "MechWarrior 2 resource project (.PRJ: \"PROJ\", typed INDX tables of DATA chunks, SYMB name tables), listed",
    pj_recognise,
    pj_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
