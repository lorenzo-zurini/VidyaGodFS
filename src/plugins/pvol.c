/* pvol.c - the PVOL format plugin, version 1 (vgplugin.h): Dynamix's Darkstar volumes ("PVOL": Starsiege: Tribes'
 * base/*.vol and the demo's, 60 files on the retail disc image). A listed-only format: every file is one range of the
 * volume, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side
 * inputs.
 *
 * THE FORMAT (little-endian; read from the 60 real volumes): "PVOL", the offset I of the index; the files from 8, each a
 * "VBLK" block: "VBLK", a 32-bit word (the block's size in its low 24 bits, 0x80 in its top byte), then the block's
 * bytes; at I, the "vols" chunk ("vols", its size, the names, NUL-terminated, back to back), padded to an even offset,
 * then the "voli" chunk ("voli", its size, 17-byte entries: a zero word, the name's offset in the names, the VBLK block's
 * offset, the file's size, and its compression: 0 stored, 3 LZH). The voli chunk ends the volume (its padding byte,
 * when its size is odd, may be left out).
 *
 * MEMBERS: every file by its name, its range the VBLK block's bytes after the 8-byte head. A stored file is its bytes;
 * an LZH file (all 73 of the demo's scripts.vol, the only such volume) is listed as its compressed bytes: no LZH
 * encoder that makes them again exists here yet (named in the report). The headers, the VBLK heads and the index stay
 * in the container.
 *
 * Recognised: "PVOL", I inside the volume, "vols" at I and "voli" after it, both inside the volume, the voli chunk a
 * whole number of entries (1 to 1,048,576) and ending the volume, every name's offset inside the names and the name
 * terminated there, every block a "VBLK" whose size is the entry's, before I.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "pvol"
#define PV_MAX (1u << 20)
#define PV_IDX (64u << 20)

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

typedef struct pv { vgarc_entry *e; uint32_t n; unsigned char *idx; } pv;

static int parse(const vg_reader *c, pv *V, char *err, size_t errlen)
{
    memset(V, 0, sizeof *V);
    unsigned char h[8];
    if (c->size < 32 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "PVOL", 4) != 0) { seterr(err, errlen, "not a Darkstar volume (\"PVOL\")"); return VG_ERR; }
    const uint64_t I = le32(h + 4);
    if (I < 8 || I >= c->size || c->size - I > PV_IDX || c->size - I < 16) { seterr(err, errlen, "the index at %llu is not inside the volume", (unsigned long long)I); return VG_ERR; }
    const size_t xn = (size_t)(c->size - I);
    V->idx = malloc(xn + 1);
    if (!V->idx) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    if (c->read(c->ctx, I, V->idx, xn) != VG_OK) { seterr(err, errlen, "the index does not read"); goto bad; }
    const unsigned char *x = V->idx;
    if (memcmp(x, "vols", 4) != 0) { seterr(err, errlen, "no \"vols\" chunk at the index"); goto bad; }
    const uint64_t ns = le32(x + 4);
    uint64_t p = 8 + ns;
    p += p & 1;
    if (ns > xn || p + 8 > xn || memcmp(x + p, "voli", 4) != 0) { seterr(err, errlen, "no \"voli\" chunk after the names"); goto bad; }
    const uint64_t vs = le32(x + p + 4), vo = p + 8;
    if (vs == 0 || vs % 17 || vs / 17 > PV_MAX || vo + vs > xn || xn - (vo + vs) > 1) { seterr(err, errlen, "the voli chunk (%llu bytes) does not end the volume in whole entries", (unsigned long long)vs); goto bad; }
    const uint32_t n = (uint32_t)(vs / 17);
    V->e = calloc(n, sizeof *V->e);
    if (!V->e) { seterr(err, errlen, "out of memory"); goto bad; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *e = x + vo + 17 * (size_t)i;
        const uint64_t no = le32(e + 4), bo = le32(e + 8), sz = le32(e + 12);
        if (no >= ns || !memchr(x + 8 + no, 0, (size_t)(ns - no))) { seterr(err, errlen, "file %u's name is outside the names or not terminated", i); goto bad; }
        unsigned char b[8];
        if (bo < 8 || bo > I || I - bo < 8 + sz || c->read(c->ctx, bo, b, 8) != VG_OK || memcmp(b, "VBLK", 4) != 0 || (le32(b + 4) & 0xFFFFFFu) != sz) {
            seterr(err, errlen, "file %u's block at %llu is not a VBLK of its %llu bytes before the index", i, (unsigned long long)bo, (unsigned long long)sz);
            goto bad;
        }
        V->e[i].name = x + 8 + no;
        V->e[i].name_n = strlen((const char *)x + 8 + no);
        V->e[i].n = sz;
        V->e[i].at = sz ? bo + 8 : 0;
    }
    V->n = n;
    return VG_OK;
bad:
    free(V->e);
    free(V->idx);
    memset(V, 0, sizeof *V);
    return VG_ERR;
}

static int pv_recognise(const vg_reader *c)
{
    unsigned char h[4];
    if (c->size < 32 || c->read(c->ctx, 0, h, 4) != VG_OK || memcmp(h, "PVOL", 4) != 0) return 0;
    pv V;
    if (parse(c, &V, NULL, 0) != VG_OK) return 0;
    free(V.e);
    free(V.idx);
    return 1;
}

static int pv_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pv V;
    if (parse(c, &V, err, errlen) != VG_OK) return VG_ERR;
    const int rc = vgarc_emit(V.e, V.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(V.e);
    free(V.idx);
    return rc;
}

const vg_plugin vg_plugin_pvol = {
    VG_PLUGIN_ABI,
    "PVOL",
    1,
    "Starsiege: Tribes Darkstar volume (\"PVOL\": VBLK blocks, a vols name chunk and a voli index), listed",
    pv_recognise,
    pv_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
