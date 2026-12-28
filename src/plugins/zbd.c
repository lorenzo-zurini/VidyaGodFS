/* zbd.c - the ZBDARC, ZBDTEX and ZBDGW format plugins, version 1 (vgplugin.h): Zipper Interactive's .zbd archives as
 * MechWarrior 3 (1999, and Pirate's Moon) and Crimson Skies (2000) ship them. All three are LISTED-ONLY: every file is
 * one range of the archive, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record.
 * They read no side inputs. (Read from the real files; the MechWarrior 3 Rebuild and mech3ax projects describe the
 * same layouts.) The other .zbd kinds hold one thing each and stay plain: gamez.zbd (a world's nodes, meshes and
 * materials), anim.zbd, cam_anim.zbd and mis_anim.zbd (animation definitions), planes.zbd (Crimson Skies' model
 * library: one structure of nodes); the sound archives are ZBDSND's and these plugins' too.
 *
 * ZBDARC: the ARCHIVE (reader.zbd, readerm1.zbd, zrdr.zbd: the "reader" data files; motion.zbd: the mechs' motions;
 *   mechlib.zbd: the mech models; soundsH.zbd and soundsL.zbd: the sounds). The files back to back from byte 0, then a
 *   DIRECTORY of N entries of 148 bytes (the file's offset and size, 32-bit each; its name in 64 bytes, NUL-terminated;
 *   76 bytes the tool left from memory: kept in the container), then the TRAILER: 1 and N (MechWarrior 3, Crimson
 *   Skies), or 2, N and a 32-bit sum (Pirate's Moon; kept, not checked). Pirate's Moon's motion.zbd gives every entry
 *   the size 1: when every size field is 1, a file's length is the distance to the next one's offset (the last to the
 *   directory). Recognised: a trailer (1 to 1,000,000 entries), every entry's file beginning where the one before it ended (the first at 0)
 *   and the last ending where the directory begins. MEMBERS: every file by its name (one path part; "~2" for a name
 *   twice).
 *
 * ZBDTEX: the TEXTURE and IMAGE sets (rimage.zbd: the interface's pictures; rmechtex.zbd, rmechtex16.zbd,
 *   rmechtexs.zbd: the mechs' skins; rtexture*.zbd, texture*.zbd: a world's textures). A head of six 32-bit words
 *   (0, 1, P, N, 0, 0), N entries of 40 bytes (the texture's name in 32 bytes, NUL-terminated; its offset; a palette
 *   index, -1 or one of the P), P global palettes of 512 bytes (Pirate's Moon's; none before), then the textures back to
 *   back from there to the file's end, each its own
 *   head (flags, width and height, a palette count), pixels and palette, as the engine reads it. Recognised: that head,
 *   the first offset the palettes' end, offsets rising, every one inside the file. The palettes stay in the container. MEMBERS: "<name>.tex" (the texture's
 *   bytes up to the next one's offset, the last to the file's end).
 *
 * ZBDGW: the INTERPRETER scripts (interp.zbd): 19 11 97 08, the version 7, N, then N entries of 128 bytes (the script's
 *   path in 120 bytes, "Support\c1.gw", NUL-terminated; a 32-bit time; its offset), the scripts back to back from the
 *   table's end to the file's end. Recognised: that head, the first offset the table's end, offsets rising. MEMBERS:
 *   every script by its path ('\' and '/' separate folders).
 */
#include "arcnames.h"
#include "recwin.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZA_ENTRY 148u
#define ZA_MAX 1000000u
#define ZT_ENTRY 40u
#define ZG_ENTRY 128u
#define ZX_MAX 1000000u

static void seterr(char *err, size_t errlen, const char *who, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "%s: ", who);
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static size_t cstr(const unsigned char *p, size_t max) { size_t k = 0; while (k < max && p[k]) ++k; return k; }

/* ---- ZBDARC -------------------------------------------------------------------------------------------------------- */

/* the directory and its place; *tn: the trailer's length (8: 1 and N; 12: 2, N and a 32-bit sum, Pirate's Moon's) */
static unsigned char *za_dir_t(const vg_reader *c, uint64_t tn, uint32_t *n, uint64_t *dirp, char *err, size_t errlen);
static unsigned char *za_dir(const vg_reader *c, uint32_t *n, uint64_t *dirp, char *err, size_t errlen)
{
    unsigned char t[12];
    if (c->size < 12 + ZA_ENTRY || rd(c, c->size - 12, t, 12) != VG_OK) { seterr(err, errlen, "zbdarc", "too short"); return NULL; }
    unsigned char *d = NULL;
    if (rd32(t + 4) == 1) { *n = rd32(t + 8); d = za_dir_t(c, 8, n, dirp, err, errlen); }
    if (!d && rd32(t) == 2) { *n = rd32(t + 4); d = za_dir_t(c, 12, n, dirp, err, errlen); }
    else if (!d && rd32(t + 4) != 1) seterr(err, errlen, "zbdarc", "no trailer (1, N) or (2, N, sum)");
    return d;
}
static unsigned char *za_dir_t(const vg_reader *c, uint64_t tn, uint32_t *n, uint64_t *dirp, char *err, size_t errlen)
{
    if (*n == 0 || *n > ZA_MAX || (uint64_t)*n * ZA_ENTRY > c->size - tn) { seterr(err, errlen, "zbdarc", "a directory of %u entries that does not fit", *n); return NULL; }
    const uint64_t dir = c->size - tn - (uint64_t)*n * ZA_ENTRY;
    unsigned char *d = malloc((size_t)*n * ZA_ENTRY);
    if (!d || rd(c, dir, d, (size_t)*n * ZA_ENTRY) != VG_OK) { free(d); seterr(err, errlen, "zbdarc", "the directory does not read"); return NULL; }
    uint64_t at = 0;
    int ones = 1;   /* every size field 1 (Pirate's Moon's motion.zbd): the lengths are the offsets' differences */
    for (uint32_t i = 0; i < *n && ones; ++i) ones = rd32(d + (size_t)i * ZA_ENTRY + 4) == 1;
    for (uint32_t i = 0; i < *n; ++i) {
        const unsigned char *e = d + (size_t)i * ZA_ENTRY;
        const uint64_t next = i + 1 < *n ? rd32(e + ZA_ENTRY) : dir;
        const uint64_t len = ones ? (next >= at ? next - at : UINT64_MAX) : rd32(e + 4);
        if (rd32(e) != at || len > dir - at) {
            seterr(err, errlen, "zbdarc", "entry %u (%u bytes at %u) does not follow the one before it (at %llu)", i, rd32(e + 4), rd32(e), (unsigned long long)at);
            free(d); return NULL;
        }
        if (ones) wr32(d + (size_t)i * ZA_ENTRY + 4, (uint32_t)len);   /* (the copy the listing reads; the file keeps its 1) */
        at += len;
    }
    if (at != dir) { seterr(err, errlen, "zbdarc", "the files end at %llu, the directory begins at %llu", (unsigned long long)at, (unsigned long long)dir); free(d); return NULL; }
    if (dirp) *dirp = dir;
    return d;
}

/* (arc-recmem, 12-23) za_dir_t's answer with the directory read through a window (recwin.h), nothing kept: it read the
 * directory whole, as long as the trailer's count says (148 bytes an entry: 9.25 MB of a RollerCoaster Tycoon 2 file) */
static int za_walk(const vg_reader *c, uint64_t tn, uint32_t n)
{
    if (n == 0 || n > ZA_MAX || (uint64_t)n * ZA_ENTRY > c->size - tn) return 0;
    const uint64_t dir = c->size - tn - (uint64_t)n * ZA_ENTRY;
    recwin w;
    if (recwin_open(&w, c, RECWIN_DEFAULT)) return 0;
    int ok = 1, ones = 1;
    const unsigned char *e;
    for (uint32_t i = 0; i < n && ones; ++i) {
        if (!(e = recwin_at(&w, dir + (uint64_t)i * ZA_ENTRY + 4, 4))) { ok = 0; break; }
        ones = rd32(e) == 1;
    }
    uint64_t at = 0;
    for (uint32_t i = 0; i < n && ok; ++i) {
        if (!(e = recwin_at(&w, dir + (uint64_t)i * ZA_ENTRY, i + 1 < n ? ZA_ENTRY + 4 : 8))) { ok = 0; break; }
        const uint64_t next = i + 1 < n ? rd32(e + ZA_ENTRY) : dir;
        const uint64_t len = ones ? (next >= at ? next - at : UINT64_MAX) : rd32(e + 4);
        if (rd32(e) != at || len > dir - at) { ok = 0; break; }
        at += len;
    }
    recwin_close(&w);
    return ok && at == dir;
}

static int za_recognise(const vg_reader *c)
{
    unsigned char t[12];
    if (c->size < 12 + ZA_ENTRY || rd(c, c->size - 12, t, 12) != VG_OK) return 0;
    int ok = 0;
    if (rd32(t + 4) == 1) ok = za_walk(c, 8, rd32(t + 8));
    if (!ok && rd32(t) == 2) ok = za_walk(c, 12, rd32(t + 4));
    return ok;
}

static int za_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    unsigned char *d = za_dir(c, &n, NULL, err, errlen);
    if (!d) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    int rc = VG_ERR;
    if (!e) { seterr(err, errlen, "zbdarc", "out of memory"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *r = d + (size_t)i * ZA_ENTRY;
        e[i].name = r + 8; e[i].name_n = cstr(r + 8, 64);
        e[i].at = rd32(r); e[i].n = rd32(r + 4);
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "zbdarc", fn, user, err, errlen);
done:
    free(e);
    free(d);
    return rc;
}

const vg_plugin vg_plugin_zbdarc = {
    VG_PLUGIN_ABI, "ZBDARC", 1,
    "Zipper Interactive archive (.zbd: files back to back, a directory of 148-byte named entries, 1 and the count): "
    "MechWarrior 3's and Crimson Skies' reader, motion, mechlib and sound archives; listed",
    za_recognise, za_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- ZBDTEX and ZBDGW: a table of (name, offset), the members back to back from its end to the file's end ---------- */

typedef struct ztab { unsigned char *t; uint32_t n; uint64_t end; } ztab;

/* head: the bytes of the head; hn its length; count_at: where N is in it; entry size, name length, offset field */
static int zt_read(const vg_reader *c, const char *who, const unsigned char *want, size_t hn, size_t count_at, uint32_t es,
                   uint32_t name_n, uint32_t off_at, int pal_at, ztab *z, char *err, size_t errlen)
{
    memset(z, 0, sizeof *z);
    unsigned char h[32];
    if (c->size < hn || rd(c, 0, h, hn) != VG_OK) { seterr(err, errlen, who, "too short"); return VG_ERR; }
    for (size_t i = 0; i < hn; ++i)
        if ((i < count_at || i >= count_at + 4) && (pal_at < 0 || i < (size_t)pal_at || i >= (size_t)pal_at + 4)) { if (h[i] != want[i]) { seterr(err, errlen, who, "not this format's head"); return VG_ERR; } }
    z->n = rd32(h + count_at);
    if (z->n == 0 || z->n > ZX_MAX || (uint64_t)z->n * es > c->size - hn) { seterr(err, errlen, who, "a table of %u entries that does not fit", z->n); return VG_ERR; }
    z->end = hn + (uint64_t)z->n * es;
    if (pal_at >= 0) {   /* the global palettes, 512 bytes each, after the table */
        const uint32_t np = rd32(h + pal_at);
        if (np > 65536 || (uint64_t)np * 512 > c->size - z->end) { seterr(err, errlen, who, "%u palettes that do not fit", np); return VG_ERR; }
        z->end += (uint64_t)np * 512;
    }
    z->t = malloc((size_t)z->n * es);
    if (!z->t || rd(c, hn, z->t, (size_t)z->n * es) != VG_OK) { free(z->t); z->t = NULL; seterr(err, errlen, who, "the table does not read"); return VG_ERR; }
    uint64_t prev = z->end;
    for (uint32_t i = 0; i < z->n; ++i) {
        const uint64_t o = rd32(z->t + (size_t)i * es + off_at);
        if ((i == 0 && o != z->end) || o < prev || o > c->size) {
            seterr(err, errlen, who, "entry %u's offset %llu is not after the one before it inside the file", i, (unsigned long long)o);
            free(z->t); z->t = NULL; return VG_ERR;
        }
        prev = o;
        if (cstr(z->t + (size_t)i * es, name_n) == 0) { seterr(err, errlen, who, "entry %u has no name", i); free(z->t); z->t = NULL; return VG_ERR; }
    }
    return VG_OK;
}

static int zt_emit(const vg_reader *c, const char *who, const ztab *z, uint32_t es, uint32_t name_n, uint32_t off_at, const char *ext,
                   unsigned flags, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e = calloc(z->n, sizeof *e);
    char *names = malloc((size_t)z->n * (name_n + 8));
    int rc = VG_ERR;
    if (!e || !names) { seterr(err, errlen, who, "out of memory"); goto done; }
    for (uint32_t i = 0; i < z->n; ++i) {
        const unsigned char *r = z->t + (size_t)i * es;
        char *nm = names + (size_t)i * (name_n + 8);
        const size_t k = cstr(r, name_n);
        memcpy(nm, r, k);
        const size_t x = ext ? strlen(ext) : 0;
        if (ext) memcpy(nm + k, ext, x);
        e[i].name = (const unsigned char *)nm; e[i].name_n = k + x;
        e[i].at = rd32(r + off_at);
        e[i].n = (i + 1 < z->n ? rd32(r + es + off_at) : c->size) - e[i].at;
    }
    rc = vgarc_emit(e, z->n, flags, VG_IN_CONTAINER, who, fn, user, err, errlen);
done:
    free(e);
    free(names);
    return rc;
}

static const unsigned char TEX_HEAD[24] = { 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
static const unsigned char GW_HEAD[12] = { 0x19, 0x11, 0x97, 0x08, 7, 0, 0, 0, 0, 0, 0, 0 };

static int zx_recognise(const vg_reader *c)
{
    ztab z;
    if (zt_read(c, "zbdtex", TEX_HEAD, 24, 12, ZT_ENTRY, 32, 32, 8, &z, NULL, 0) != VG_OK) return 0;
    free(z.t);
    return 1;
}
static int zx_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ztab z;
    if (zt_read(c, "zbdtex", TEX_HEAD, 24, 12, ZT_ENTRY, 32, 32, 8, &z, err, errlen) != VG_OK) return VG_ERR;
    int rc = zt_emit(c, "zbdtex", &z, ZT_ENTRY, 32, 32, ".tex", VGARC_FLAT, fn, user, err, errlen);
    free(z.t);
    return rc;
}

const vg_plugin vg_plugin_zbdtex = {
    VG_PLUGIN_ABI, "ZBDTEX", 1,
    "Zipper Interactive texture and image set (.zbd: rimage, rmechtex, rtexture, texture: a head, a table of 40-byte "
    "named entries, the textures back to back): MechWarrior 3, Crimson Skies; listed",
    zx_recognise, zx_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

static int zg_recognise(const vg_reader *c)
{
    ztab z;
    if (zt_read(c, "zbdgw", GW_HEAD, 12, 8, ZG_ENTRY, 120, 124, -1, &z, NULL, 0) != VG_OK) return 0;
    free(z.t);
    return 1;
}
static int zg_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ztab z;
    if (zt_read(c, "zbdgw", GW_HEAD, 12, 8, ZG_ENTRY, 120, 124, -1, &z, err, errlen) != VG_OK) return VG_ERR;
    int rc = zt_emit(c, "zbdgw", &z, ZG_ENTRY, 120, 124, NULL, 0, fn, user, err, errlen);
    free(z.t);
    return rc;
}

const vg_plugin vg_plugin_zbdgw = {
    VG_PLUGIN_ABI, "ZBDGW", 1,
    "Zipper Interactive interpreter scripts (interp.zbd: 19 11 97 08, 7, a table of 128-byte entries naming .gw and .gs "
    "scripts, the scripts back to back): MechWarrior 3, Crimson Skies; listed",
    zg_recognise, zg_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
