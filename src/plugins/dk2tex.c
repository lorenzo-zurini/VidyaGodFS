/* dk2tex.c - the DK2TEX format plugin, version 1 (vgplugin.h): Dungeon Keeper 2's engine texture cache,
 * DK2TextureCache/EngineTextures.dat, with SIDE INPUT 1 its index EngineTextures.dir beside it. Listed-only: every
 * texture is one range of the .dat, so list gives VG_IN_CONTAINER extents and there is no decode and no encoder.
 *
 * THE .DAT is the textures back to back with no header of its own. Each is a 12-byte frame (width, height, the size of
 * what follows: 32-bit little-endian each), then the texture as the game's texture reader takes it: its width and
 * height again (16-bit each), a 32-bit flags word (0x75, or 0xF5 with an alpha channel, in the Steam release), then
 * the compressed picture. The picture's coding is Bullfrog's own transform image codec (blocks of coefficients; about
 * 5 bits a pixel at the median over the 5,767 textures of the real cache): the inside of one image, as a JPEG's is, so
 * it stays plain under the 12-18 line (members are the pictures a modder replaces, never their pixels).
 *
 * THE .DIR: "TCHC", its own size (32-bit, equal to the file's), a version (4), the number of entries (32-bit), then
 * each entry: its name (NUL-terminated, '\' between folders, the mip level last: "GUI\C-Spells\c-windMM2"), then the
 * offset of its frame in the .dat (32-bit). The game writes them in descending offset order; nothing here depends on it.
 *
 * MEMBERS: every entry of the .dir, named by its name ('\' and '/' separate folders: arcnames.h, a second of one path
 * gets "~2"); a member is its texture: the frame's size bytes after its 12-byte frame (the 16-bit width and height and
 * the flags first). The frames, and any byte no entry names, are no member's.
 *
 * Refused (list): a .dir that is not "TCHC" version 4 or whose stated size is not its own, a name that runs past the
 * .dir or an entry count that differs from the entries it holds, an offset whose frame does not fit in the .dat, a
 * frame whose stated width and height are not its texture's, or two entries whose textures overlap (two names for one
 * offset included). Recognised (the .dat alone; the converter offers it only files named EngineTextures.dat with an
 * EngineTextures.dir beside them): the first frame's width and height are 1 to 4096 and equal its texture's, and its
 * size fits in the file.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FRAME 12u
#define TEXHEAD 8u
#define DIR_MAX (64u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static unsigned rd16(const unsigned char *p) { return (unsigned)p[0] | (unsigned)p[1] << 8; }

/* a frame at `at` (its 12 bytes and its texture's first 8): VG_OK and its texture's size, else VG_ERR */
static int frame_at(const vg_reader *c, uint64_t at, uint64_t *size)
{
    unsigned char h[FRAME + TEXHEAD];
    if (at > c->size || c->size - at < sizeof h || c->read(c->ctx, at, h, sizeof h) != VG_OK) return VG_ERR;
    uint32_t w = rd32(h), ht = rd32(h + 4), n = rd32(h + 8);
    if (!w || !ht || w > 4096 || ht > 4096 || rd16(h + 12) != w || rd16(h + 14) != ht) return VG_ERR;
    if (n < TEXHEAD || n > c->size - at - FRAME) return VG_ERR;
    *size = n;
    return VG_OK;
}

static int dk2tex_recognise(const vg_reader *c)
{
    uint64_t n;
    return frame_at(c, 0, &n) == VG_OK;
}

typedef struct span { uint64_t at, n; size_t i; } span;

static int by_at(const void *a, const void *b)
{
    const span *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

static int dk2tex_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const vg_reader *t = &sides[0];
    unsigned char h[16];
    if (t->size < 16 || t->size > DIR_MAX || t->read(t->ctx, 0, h, 16) != VG_OK || memcmp(h, "TCHC", 4) != 0) {
        seterr(err, errlen, "dk2tex: the side input is not an EngineTextures.dir (\"TCHC\")");
        return VG_ERR;
    }
    if (rd32(h + 4) != t->size || rd32(h + 8) != 4) {
        seterr(err, errlen, "dk2tex: a .dir of version %u stating %u bytes in %llu: not read", rd32(h + 8), rd32(h + 4), (unsigned long long)t->size);
        return VG_ERR;
    }
    uint32_t count = rd32(h + 12);
    /* every entry takes at least 6 bytes (a name of one byte, its NUL, the offset) */
    if (count > VG_MAX_MEMBERS || (uint64_t)count * 6 > t->size - 16) { seterr(err, errlen, "dk2tex: %u entries cannot fit in the .dir", count); return VG_ERR; }
    unsigned char *d = malloc((size_t)t->size);
    vgarc_entry *e = calloc(count ? count : 1, sizeof *e);
    span *s = calloc(count ? count : 1, sizeof *s);
    int rc = VG_ERR;
    if (!d || !e || !s) { seterr(err, errlen, "dk2tex: out of memory"); goto done; }
    if (t->read(t->ctx, 0, d, (size_t)t->size) != VG_OK) { seterr(err, errlen, "dk2tex: the .dir does not read"); goto done; }
    size_t p = 16;
    for (uint32_t i = 0; i < count; ++i) {
        const unsigned char *z = memchr(d + p, 0, (size_t)t->size - p);
        if (!z || (size_t)(z - d) + 5 > t->size) { seterr(err, errlen, "dk2tex: entry %u runs past the .dir", i); goto done; }
        size_t nl = (size_t)(z - (d + p));
        uint64_t at = rd32(z + 1), n;
        if (frame_at(c, at, &n) != VG_OK) { seterr(err, errlen, "dk2tex: entry %u (%.*s): no texture frame at %llu", i, (int)(nl < 200 ? nl : 200), (const char *)d + p, (unsigned long long)at); goto done; }
        e[i].name = d + p;
        e[i].name_n = nl;
        e[i].at = at + FRAME;
        e[i].n = n;
        s[i] = (span){ at, FRAME + n, i };
        p = (size_t)(z - d) + 5;
    }
    if (p != t->size) { seterr(err, errlen, "dk2tex: %llu bytes of the .dir after its %u entries", (unsigned long long)(t->size - p), count); goto done; }
    qsort(s, count, sizeof *s, by_at);
    for (uint32_t i = 1; i < count; ++i)
        if (s[i - 1].at + s[i - 1].n > s[i].at) { seterr(err, errlen, "dk2tex: two entries' textures overlap at %llu", (unsigned long long)s[i].at); goto done; }
    rc = vgarc_emit(e, count, 0, VG_IN_CONTAINER, "dk2tex", fn, user, err, errlen);
done:
    free(d);
    free(e);
    free(s);
    return rc;
}

const vg_plugin vg_plugin_dk2tex = {
    VG_PLUGIN_ABI, "DK2TEX", 1,
    "Dungeon Keeper 2's texture cache EngineTextures.dat (side 1: its EngineTextures.dir): every texture a range of the .dat, named by the .dir",
    dk2tex_recognise, NULL, NULL, NULL, NULL, NULL, NULL,
    1, dk2tex_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
