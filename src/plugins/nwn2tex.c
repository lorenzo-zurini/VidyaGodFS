/* nwn2tex.c - the NWN2TEX format plugin, version 1 (vgplugin.h): the textures inside Neverwinter Nights 2's terrain tile
 * and water packets (the TRRN and WATR members NWN2TRN lists from the .trn and .trx files). Listed only: each embedded
 * DDS image is one range of the packet. It reads no side inputs.
 *
 * TRRN (a terrain tile), as the toolset writes it (little-endian): a 128-byte name, 6 texture names of 32 bytes, 6
 * colours of 3 floats, the number of vertices and of triangles (32-bit each), the vertices (44 bytes each), the
 * triangles (three 16-bit indexes), then two textures, each its length (32-bit) and a DDS file of that length (the
 * colour map, then the texture map), then the grass (a 32-bit count, and its blades). MEMBERS "colormap.dds" and
 * "texmap.dds". Recognised: a printable name, counts that put both "DDS " magics where the layout says.
 * WATR (a water tile): its fields, then its texture, its length (32-bit) and a DDS file, then the tile's x and y (32-bit
 * each): the DDS is the one whose length, read before its "DDS " magic, ends it exactly 8 bytes before the packet's end. MEMBER
 * "water.dds". Recognised: exactly one such DDS.
 * Everything else (the meshes, the grass) is level data and stays plain. (Found from the 83 real .trn and .trx files of
 * the NWN2 package: 1,727 TRRN packets with two 65,664-byte DDS each, 2,193 WATR packets with one of 16,512 bytes.)
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "nwn2tex"
#define WATR_SCAN_MAX (16u << 20)
#define WATR_WIN (64u << 10)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a DDS at `at` (its length in the 4 bytes before it): 1 when "DDS " and a 124-byte header lie there */
static int dds_at(const vg_reader *c, uint64_t at, uint64_t *len)
{
    unsigned char h[12];
    if (at < 4 || at > c->size || c->size - at < 128 || rd(c, at - 4, h, 12) != VG_OK) return 0;
    *len = le32(h);
    return !memcmp(h + 4, "DDS ", 4) && le32(h + 8) == 124 && *len >= 128 && *len <= c->size - at;
}

typedef struct tex { uint64_t at[2], n[2]; int k; const char *name[2]; } tex;

static int trrn(const vg_reader *c, tex *t)
{
    unsigned char h[400];
    if (c->size < 400 + 8 || rd(c, 0, h, 400) != VG_OK) return 0;
    size_t k = 0;
    while (k < 128 && h[k]) { if (h[k] < 0x20 || h[k] >= 0x7F) return 0; ++k; }
    if (!k || k == 128) return 0;
    const uint64_t v = le32(h + 392), tr = le32(h + 396);
    if (v > c->size / 44 || tr > c->size / 6) return 0;
    const uint64_t a = 400 + 44 * v + 6 * tr + 4;
    uint64_t n1, n2;
    if (!dds_at(c, a, &n1) || !dds_at(c, a + n1 + 4, &n2)) return 0;
    t->k = 2;
    t->at[0] = a; t->n[0] = n1; t->name[0] = "colormap.dds";
    t->at[1] = a + n1 + 4; t->n[1] = n2; t->name[1] = "texmap.dds";
    return 1;
}

static int watr(const vg_reader *c, tex *t)
{
    if (c->size < 136 || c->size > WATR_SCAN_MAX) return 0;
    /* (arc-recmem, 12-23) the packet scanned through a window of WATR_WIN places (each place's 4 bytes before and 8
     * from it), not read whole: the same places looked at, in memory independent of the packet's size */
    unsigned char *d = malloc(WATR_WIN + 12);
    if (!d) return 0;
    int found = 0;
    uint64_t at = 0, n = 0;
    for (uint64_t P = 4; P + 128 + 4 <= c->size; P += WATR_WIN) {
        const uint64_t pend = c->size - 132 + 1 - P < WATR_WIN ? c->size - 132 + 1 : P + WATR_WIN;   /* places [P, pend) */
        if (rd(c, P - 4, d, (size_t)(pend - P + 12)) != VG_OK) { free(d); return 0; }
        for (uint64_t p = P; p < pend; ++p) {
            const unsigned char *q = d + (p - P) + 4;   /* (the packet's byte p) */
            if (memcmp(q, "DDS ", 4) != 0 || le32(q + 4) != 124) continue;
            const uint64_t L = le32(q - 4);
            if (L >= 128 && p + L + 8 == c->size) { ++found; at = p; n = L; }
        }
    }
    free(d);
    if (found != 1) return 0;
    t->k = 1;
    t->at[0] = at; t->n[0] = n; t->name[0] = "water.dds";
    return 1;
}

static int find(const vg_reader *c, tex *t) { return trrn(c, t) || watr(c, t); }

static int tex_recognise(const vg_reader *c)
{
    tex t;
    return find(c, &t);
}

static int tex_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    tex t;
    if (!find(c, &t)) { seterr(err, errlen, WHO ": not an NWN2 terrain or water packet with its DDS textures"); return VG_ERR; }
    vgarc_entry e[2];
    memset(e, 0, sizeof e);
    for (int i = 0; i < t.k; ++i) {
        e[i].name = (const unsigned char *)t.name[i];
        e[i].name_n = strlen(t.name[i]);
        e[i].at = t.at[i];
        e[i].n = t.n[i];
    }
    return vgarc_emit(e, (size_t)t.k, VGARC_FLAT, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
}

const vg_plugin vg_plugin_nwn2tex = {
    VG_PLUGIN_ABI, "NWN2TEX", 1,
    "Neverwinter Nights 2 terrain and water packets (TRRN, WATR): their embedded DDS textures, each a range",
    tex_recognise, tex_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
