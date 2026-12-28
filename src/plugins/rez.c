/* rez.c - the REZ format plugin, version 1 (vgplugin.h): the resource files of Monolith's LithTech engine (Shogo, No One
 * Lives Forever 1 and 2, Tron 2.0, Contract J.A.C.K., Medal of Honor: Pacific Assault, …), as Monolith's RezMgr and
 * the WinRez tool write them. It is a listed-only format: every resource is one range of the file, so list gives
 * VG_IN_CONTAINER extents and there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT. A 127-byte text head (CR LF, 60 bytes of the file's type: "RezMgr Version 1 Copyright (C) 1995 MONOLITH
 * INC." or "WinRez LT 3.0 …", CR LF, a 60-byte user title, CR LF, 0x1A), then (32-bit little-endian) the file format's
 * version (1), the ROOT directory's offset and size, its time, the next write position, a time, the largest key array,
 * directory name, resource name and comment, then a byte (sorted). A DIRECTORY is a run of entries, `size` bytes: each
 * is a type (32-bit: 0 a resource, 1 a directory), the offset and size of its data, its time; a directory then has its
 * name (NUL-terminated), and its data is its own run of entries; a resource has its id, its type (four characters, the
 * last one first in the 32-bit word: "DTX" is 0x00445458), its number of keys, its name and its description
 * (NUL-terminated each), then its keys (32-bit each). Resources' data and directories' entries lie anywhere after the
 * head; whatever no resource covers is not a resource's (RezMgr leaves older copies of directories behind).
 *
 * MEMBERS: every resource, its path its directories' names, '/', its name, and "." and its type when it has one (the
 * type's characters from the word's top byte down, zero bytes skipped). Names go through arcnames.h ('\' and '/'
 * separate folders). Two of one path: the later (in directory order, depth first) gets "~2", "~3", … A resource of no
 * bytes is an empty member.
 *
 * Bounds: directories at most 64 deep, entries read in all at most the file's size in bytes (no directory is read twice
 * that way: a loop of directories runs out), at most VG_MAX_MEMBERS resources, every resource within the file (a file
 * that has one outside it is refused). Recognised: CR LF at 0, CR LF at 62 and 124, 0x1A at 126, version 1, and a root
 * directory within the file.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REZ_HEAD 0xA8u
#define REZ_DEPTH 64

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int head(const vg_reader *c, uint64_t *root, uint64_t *rsize)
{
    unsigned char h[REZ_HEAD];
    if (c->size < REZ_HEAD || c->read(c->ctx, 0, h, REZ_HEAD) != VG_OK) return 0;
    if (h[0] != '\r' || h[1] != '\n' || h[62] != '\r' || h[63] != '\n' || h[124] != '\r' || h[125] != '\n' || h[126] != 0x1A) return 0;
    if (rd32(h + 127) != 1) return 0;
    *root = rd32(h + 131);
    *rsize = rd32(h + 135);
    return *root >= REZ_HEAD && *root <= c->size && *rsize <= c->size - *root;
}

static int rez_recognise(const vg_reader *c)
{
    uint64_t r, n;
    return head(c, &r, &n);
}

typedef struct walk {
    const vg_reader *c;
    uint64_t budget;            /* entry bytes still to read */
    vgarc_entry *e;
    size_t n, cap;
    char *names;                /* every path, back to back */
    size_t nn, ncap;
    char *err;
    size_t errlen;
} walk;

static int grow(void **p, size_t *cap, size_t need, size_t unit)
{
    if (need <= *cap) return 0;
    size_t c = *cap ? *cap : 256;
    while (c < need) c *= 2;
    void *q = realloc(*p, c * unit);
    if (!q) return -1;
    *p = q;
    *cap = c;
    return 0;
}

/* the directory at [at, at + size); its path prefix is names[pre, pre + pn) */
static int dir(walk *w, uint64_t at, uint64_t size, size_t pre, size_t pn, int depth)
{
    if (depth > REZ_DEPTH) { seterr(w->err, w->errlen, "rez: directories deeper than %d", REZ_DEPTH); return VG_ERR; }
    if (size > w->budget) { seterr(w->err, w->errlen, "rez: its directories hold more bytes than the file"); return VG_ERR; }
    w->budget -= size;
    if (at > w->c->size || size > w->c->size - at) { seterr(w->err, w->errlen, "rez: a directory lies outside the file"); return VG_ERR; }
    unsigned char *d = malloc(size ? (size_t)size : 1);
    if (!d) { seterr(w->err, w->errlen, "rez: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    if (size && w->c->read(w->c->ctx, at, d, (size_t)size) != VG_OK) { seterr(w->err, w->errlen, "rez: a directory does not read"); goto done; }
    size_t p = 0;
    while (p < size) {
        if (size - p < 16) { seterr(w->err, w->errlen, "rez: a directory entry is cut short at %llu", (unsigned long long)(at + p)); goto done; }
        uint32_t type = rd32(d + p);
        uint64_t pos = rd32(d + p + 4), len = rd32(d + p + 8);
        p += 16;
        if (type == 1) {
            const unsigned char *z = memchr(d + p, 0, (size_t)size - p);
            if (!z) { seterr(w->err, w->errlen, "rez: a directory's name runs past its directory"); goto done; }
            size_t L = (size_t)(z - (d + p));
            /* this directory's prefix: the parent's, its name, '/' */
            if (grow((void **)&w->names, &w->ncap, w->nn + pn + L + 1, 1)) { seterr(w->err, w->errlen, "rez: out of memory"); goto done; }
            size_t np = w->nn;
            memmove(w->names + np, w->names + pre, pn);
            memcpy(w->names + np + pn, d + p, L);
            w->names[np + pn + L] = '/';
            w->nn += pn + L + 1;
            p += L + 1;
            if (dir(w, pos, len, np, pn + L + 1, depth + 1) != VG_OK) goto done;
        } else if (type == 0) {
            if (size - p < 12) { seterr(w->err, w->errlen, "rez: a resource entry is cut short"); goto done; }
            uint32_t rt = rd32(d + p + 4), nkeys = rd32(d + p + 8);
            p += 12;
            const unsigned char *z = memchr(d + p, 0, (size_t)size - p);
            if (!z) { seterr(w->err, w->errlen, "rez: a resource's name runs past its directory"); goto done; }
            size_t L = (size_t)(z - (d + p));
            const unsigned char *z2 = memchr(z + 1, 0, (size_t)(size - p - L - 1));
            if (!z2) { seterr(w->err, w->errlen, "rez: a resource's description runs past its directory"); goto done; }
            size_t q = (size_t)(z2 + 1 - d);
            if ((size - q) / 4 < nkeys) { seterr(w->err, w->errlen, "rez: a resource's keys run past its directory"); goto done; }
            if (len && (pos > w->c->size || len > w->c->size - pos)) {
                seterr(w->err, w->errlen, "rez: a resource (%llu bytes at %llu) lies outside the file", (unsigned long long)len, (unsigned long long)pos);
                goto done;
            }
            if (w->n >= VG_MAX_MEMBERS) { seterr(w->err, w->errlen, "rez: more than %u resources", VG_MAX_MEMBERS); goto done; }
            char ext[5];
            size_t el = 0;
            for (int s = 24; s >= 0; s -= 8) if ((rt >> s) & 0xFF) ext[el++] = (char)((rt >> s) & 0xFF);
            size_t need = pn + L + (el ? el + 1 : 0);
            if (grow((void **)&w->names, &w->ncap, w->nn + need, 1) || grow((void **)&w->e, &w->cap, w->n + 1, sizeof *w->e)) {
                seterr(w->err, w->errlen, "rez: out of memory");
                goto done;
            }
            size_t np = w->nn;
            memmove(w->names + np, w->names + pre, pn);
            memcpy(w->names + np + pn, d + p, L);
            if (el) { w->names[np + pn + L] = '.'; memcpy(w->names + np + pn + L + 1, ext, el); }
            w->nn += need;
            /* a grown array's new entries are not zero: every field set (12-18: kind and link left as the allocator
               left them listed resources as links to garbage, Shogo's SOUND.REZ crashed the host) */
            memset(&w->e[w->n], 0, sizeof w->e[w->n]);
            /* names move when the pool grows: keep offsets now, pointers at the end */
            w->e[w->n].name = (const unsigned char *)(uintptr_t)np;
            w->e[w->n].name_n = need;
            w->e[w->n].at = len ? pos : 0;
            w->e[w->n].n = len;
            w->n++;
            p = q + 4 * (size_t)nkeys;
        } else {
            seterr(w->err, w->errlen, "rez: an entry of type %u at %llu", type, (unsigned long long)(at + p - 16));
            goto done;
        }
    }
    rc = VG_OK;
done:
    free(d);
    return rc;
}

static int rez_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t root, rsize;
    if (!head(c, &root, &rsize)) { seterr(err, errlen, "rez: not a LithTech REZ file (its head, version 1, a root directory within it)"); return VG_ERR; }
    walk w = { c, c->size, NULL, 0, 0, NULL, 0, 0, err, errlen };
    int rc = dir(&w, root, rsize, 0, 0, 0);
    if (rc == VG_OK) {
        for (size_t i = 0; i < w.n; ++i) w.e[i].name = (const unsigned char *)w.names + (uintptr_t)w.e[i].name;
        rc = vgarc_emit(w.e, w.n, 0, VG_IN_CONTAINER, "rez", fn, user, err, errlen);
    }
    free(w.e);
    free(w.names);
    return rc;
}

const vg_plugin vg_plugin_rez = {
    VG_PLUGIN_ABI,
    "REZ",
    1,
    "Monolith LithTech REZ resource file (RezMgr version 1, WinRez: Shogo, No One Lives Forever 1 and 2, Tron 2.0, Contract J.A.C.K.)",
    rez_recognise,
    rez_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
