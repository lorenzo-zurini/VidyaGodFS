/* lgres.c - the LGRES format plugin, version 1 (vgplugin.h): Looking Glass Technologies' resource files ("LG Res File
 * v2": System Shock's DATA .RES files). A listed-only format: every resource, and every item of a compound one, is one range
 * of the file (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian). A 128-byte header: "LG Res File v2\r\n", a 96-byte comment, 12 reserved bytes and where
 * the directory is. The directory: the number of resources (16-bit), where the first one's data begins, then 10 bytes a
 * resource: its id (16-bit), its size (24-bit), its flags (1: LZW-compressed, 2: compound), its stored size (24-bit),
 * its type. The resources' data lies in directory order from that place, each one starting on a multiple of 4.
 * A compound resource begins with its item table: the number of items (16-bit) and one more 32-bit offset than items
 * (from the resource's start; the first is the table's end, the last its size); its items follow.
 *
 * MEMBERS: a resource is "NNNNN" (its id, 5 digits); a compound one is the folder "NNNNN" holding "NNN" (each item by
 * its number); an LZW-compressed one (System Shock's only in MFDART/MFDFRN/MFDGER.RES: 39 resources) is "NNNNN.lzw", its
 * stored bytes as they are. Two resources of one id: the later gets "~2". Recognised: the signature and a directory
 * whose resources fit the file.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t rd24(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16; }
static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }

/* the directory (10 bytes a resource, malloc'd) and where the first resource begins; NULL when not a resource file */
static unsigned char *directory(const vg_reader *c, uint32_t *n, uint64_t *data)
{
    unsigned char h[128], d[6];
    if (c->size < 134 || c->read(c->ctx, 0, h, 128) != VG_OK || memcmp(h, "LG Res File v2\r\n", 16) != 0) return NULL;
    uint64_t dof = rd32(h + 124);
    if (dof > c->size - 6 || c->read(c->ctx, dof, d, 6) != VG_OK) return NULL;
    *n = rd16(d);
    *data = rd32(d + 2);
    if (10ull * *n > c->size - dof - 6) return NULL;
    unsigned char *t = malloc(10u * (size_t)*n + 1);
    if (!t) return NULL;
    if (*n && c->read(c->ctx, dof + 6, t, 10u * (size_t)*n) != VG_OK) { free(t); return NULL; }
    uint64_t at = *data;
    for (uint32_t i = 0; i < *n; ++i) {
        uint64_t cs = rd24(t + 10u * i + 6);
        if (at > c->size || cs > c->size - at) { free(t); return NULL; }
        at = (at + cs + 3) & ~(uint64_t)3;
    }
    return t;
}

static int lg_recognise(const vg_reader *c)
{
    uint32_t n;
    uint64_t data;
    unsigned char *t = directory(c, &n, &data);
    free(t);
    return t != NULL;
}

typedef struct lst { vgarc_entry *e; size_t n, cap; char *names; size_t nn, ncap; size_t *name_at; } lst;

static int add(lst *L, const char *name, uint64_t at, uint64_t n)
{
    size_t k = strlen(name);
    if (L->n >= VG_MAX_MEMBERS) return -1;
    if (L->n == L->cap) {
        L->cap = L->cap ? L->cap * 2 : 256;
        vgarc_entry *q = realloc(L->e, L->cap * sizeof *q);
        size_t *qa = realloc(L->name_at, L->cap * sizeof *qa);
        if (q) L->e = q;
        if (qa) L->name_at = qa;
        if (!q || !qa) return -1;
    }
    if (L->ncap - L->nn < k) {
        L->ncap = (L->ncap + k) * 2;
        char *q = realloc(L->names, L->ncap);
        if (!q) return -1;
        L->names = q;
    }
    memcpy(L->names + L->nn, name, k);
    memset(&L->e[L->n], 0, sizeof L->e[L->n]);
    L->name_at[L->n] = L->nn;
    L->e[L->n].name_n = k;
    L->e[L->n].at = n ? at : 0;
    L->e[L->n].n = n;
    L->nn += k;
    L->n++;
    return 0;
}

static int lg_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    uint64_t at;
    unsigned char *t = directory(c, &n, &at);
    if (!t) { seterr(err, errlen, "lgres: not an LG resource file (\"LG Res File v2\" and a directory that fits)"); return VG_ERR; }
    lst L = { 0 };
    unsigned char *tab = NULL;
    int rc = VG_ERR;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *r = t + 10u * i;
        uint32_t id = rd16(r), size = rd24(r + 2), fl = r[5], cs = rd24(r + 6);
        char nm[32];
        int compound = 0;
        if ((fl & 3) == 2 && cs == size && cs >= 6) {
            /* a compound resource whose table reads and fits: its items */
            unsigned char h[2];
            if (c->read(c->ctx, at, h, 2) != VG_OK) goto io;
            uint32_t items = rd16(h);
            uint64_t tn = 2 + 4ull * (items + 1);
            if (tn <= cs) {
                unsigned char *q = realloc(tab, (size_t)tn);
                if (!q) goto oom;
                tab = q;
                if (c->read(c->ctx, at, tab, (size_t)tn) != VG_OK) goto io;
                int ok = rd32(tab + 2) == tn && rd32(tab + 2 + 4ull * items) == cs;
                for (uint32_t k = 0; ok && k < items; ++k) if (rd32(tab + 2 + 4ull * k) > rd32(tab + 6 + 4ull * k)) ok = 0;
                if (ok) {
                    compound = 1;
                    for (uint32_t k = 0; k < items; ++k) {
                        uint32_t a = rd32(tab + 2 + 4ull * k), b = rd32(tab + 6 + 4ull * k);
                        snprintf(nm, sizeof nm, "%05u/%03u", id, k);
                        if (add(&L, nm, at + a, b - a)) goto oom;
                    }
                }
            }
        }
        if (!compound) {
            snprintf(nm, sizeof nm, (fl & 1) ? "%05u.lzw" : "%05u", id);
            if (add(&L, nm, at, cs)) goto oom;
        }
        at = (at + cs + 3) & ~(uint64_t)3;
    }
    for (size_t i = 0; i < L.n; ++i) L.e[i].name = (const unsigned char *)L.names + L.name_at[i];
    rc = vgarc_emit(L.e, L.n, 0, VG_IN_CONTAINER, "lgres", fn, user, err, errlen);
    goto done;
oom:
    seterr(err, errlen, "lgres: out of memory (or more than %u members)", VG_MAX_MEMBERS);
    goto done;
io:
    seterr(err, errlen, "lgres: a resource does not read");
done:
    free(L.e); free(L.names); free(L.name_at); free(tab); free(t);
    return rc;
}

const vg_plugin vg_plugin_lgres = {
    VG_PLUGIN_ABI,
    "LGRES",
    1,
    "Looking Glass resource file (\"LG Res File v2\": System Shock's .RES), compound resources by item",
    lg_recognise,
    lg_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
