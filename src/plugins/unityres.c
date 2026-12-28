/* unityres.c - the UNITYRES format plugin, version 1 (vgplugin.h): a Unity streamed-resource file (.resource) of video
 * clips. From Unity 5.6 a VideoClip's movie is kept outside its serialized file, in the .resource beside it (the clip
 * names its offset and size there), as the movie file the clip was imported from: an MP4 (ISO base media file). A
 * .resource of N clips is N movie files back to back (BallisticNG's sharedassets*.resource: 1 to 17 MP4s each, as
 * Windows Media Foundation or Apple's encoder wrote them). Audio clips go to a .resource too, as FMOD FSB5 banks; a file
 * that begins with a bank is the FSB plugin's (fsb.c), and banks met after a movie are members here. It is a listed-only
 * format: every resource is one range of the file, so list gives VG_IN_CONTAINER extents and there is no decode and no
 * encoder (the movies and banks are kept as they are: a clip that is the same in two builds is the same member). It
 * reads no side inputs.
 *
 * THE FORMAT, as this plugin reads it. From byte 0, resources back to back, zero bytes allowed between them and after
 * the last (alignment): a MOVIE is a run of top-level boxes (a 32-bit big-endian size, counting its 8-byte header, and
 * a type of 4 printable ASCII bytes; size 1: a 64-bit size follows the type; size 0: the box runs to the file's end)
 * whose first box is "ftyp", up to the next "ftyp" box (the next movie), an "FSB5" bank, a zero byte or the file's end;
 * a BANK is an FSB5 header ("FSB5", its version (0 or 1), the sample count, the sample headers', name table's and data's
 * sizes, 32-bit little-endian each) and the bytes those sizes say follow its header (0x40 bytes in version 0, 0x3C in
 * version 1).
 *
 * MEMBERS: every resource in file order, named by its index in decimal, zero-padded to the width of the last index,
 * with ".mp4" for a movie and ".fsb" for a bank ("03.mp4" of 11). The zeros between resources are in no member.
 *
 * Recognised: a movie at byte 0, at least two resources, and the whole file read so (resources and zeros, nothing
 * else). A file of one movie (and zeros) is that movie, not a container: a .resource of one clip (BallisticNG's
 * sharedassets1.resource), or any .mp4, is not this format's (its one member would be the file again). A file the rule
 * does not read to its end (any other byte between resources, a box that runs past the file's end or has a type that is not 4
 * printable bytes) is not this format's.
 *
 * Bounds: at most VG_MAX_MEMBERS resources and RES_MAX_BOXES top-level boxes in all.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RES_MAX_BOXES (1u << 20)
#define ZBUF 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

typedef struct res { uint64_t at, n; int bank; } res;

/* the box at `at`: its size (*n) and type (t); 0, or -1 when no box reads there */
static int box(const vg_reader *c, uint64_t at, uint64_t *n, unsigned char t[4])
{
    unsigned char h[16];
    if (c->size - at < 8 || rd(c, at, h, 8) != VG_OK) return -1;
    for (int i = 0; i < 4; ++i) if (h[4 + i] < 0x20 || h[4 + i] > 0x7E) return -1;
    memcpy(t, h + 4, 4);
    uint64_t s = be32(h);
    if (s == 1) {
        if (c->size - at < 16 || rd(c, at + 8, h + 8, 8) != VG_OK) return -1;
        s = (uint64_t)be32(h + 8) << 32 | be32(h + 12);
        if (s < 16) return -1;
    } else if (s == 0) s = c->size - at;
    else if (s < 8) return -1;
    if (s > c->size - at) return -1;
    *n = s;
    return 0;
}

/* an FSB5 bank at `at`: its size, or 0 when none is there */
static uint64_t bank(const vg_reader *c, uint64_t at)
{
    unsigned char h[24];
    if (c->size - at < 0x3C || rd(c, at, h, sizeof h) != VG_OK || memcmp(h, "FSB5", 4) != 0) return 0;
    const uint32_t ver = le32(h + 4);
    if (ver > 1) return 0;
    const uint64_t n = (ver == 0 ? 0x40u : 0x3Cu) + (uint64_t)le32(h + 12) + le32(h + 16) + le32(h + 20);
    return n <= c->size - at ? n : 0;
}

/* the resources of the file (*out, *nout: malloc'd), or -1 with err set */
static int walk(const vg_reader *c, res **out, size_t *nout, char *err, size_t errlen)
{
    *out = NULL;
    *nout = 0;
    size_t n = 0, cap = 0;
    res *r = NULL;
    uint64_t at = 0, boxes = 0;
    unsigned char t[4], *zb = malloc(ZBUF);
    if (!zb) { seterr(err, errlen, "unityres: out of memory"); return -1; }
    while (at < c->size) {
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 16;
            res *q = realloc(r, nc * sizeof *r);
            if (!q) { seterr(err, errlen, "unityres: out of memory"); goto fail; }
            r = q;
            cap = nc;
        }
        uint64_t s, bn = bank(c, at);
        int mv = !bn && box(c, at, &s, t) == 0 && memcmp(t, "ftyp", 4) == 0;
        if (!bn && !mv) {
            /* zeros between resources: up to the next nonzero byte z, the next resource beginning at most 3 bytes before
             * it (a box's size is big-endian: its first bytes are zeros) */
            unsigned char b;
            if (rd(c, at, &b, 1) != VG_OK) goto bad_read;
            if (b != 0) {
                seterr(err, errlen, "unityres: byte %llu begins no movie (an \"ftyp\" box) and no FSB5 bank", (unsigned long long)at);
                goto fail;
            }
            uint64_t z = at;
            while (z < c->size) {
                size_t k = c->size - z < ZBUF ? (size_t)(c->size - z) : ZBUF, q = 0;
                if (rd(c, z, zb, k) != VG_OK) goto bad_read;
                while (q < k && !zb[q]) ++q;
                z += q;
                if (q < k) break;
            }
            if (z == c->size) { at = z; break; }
            uint64_t from = z - at > 3 ? z - 3 : at + 1;
            for (; from <= z; ++from) {
                if (bank(c, from) || (box(c, from, &s, t) == 0 && memcmp(t, "ftyp", 4) == 0)) break;
            }
            if (from > z) {
                seterr(err, errlen, "unityres: byte %llu begins no movie (an \"ftyp\" box) and no FSB5 bank", (unsigned long long)z);
                goto fail;
            }
            at = from;
            continue;
        }
        if (n >= VG_MAX_MEMBERS) { seterr(err, errlen, "unityres: more than %u resources", VG_MAX_MEMBERS); goto fail; }
        if (bn) {
            r[n].at = at; r[n].n = bn; r[n].bank = 1;
            at += bn;
            ++n;
            continue;
        }
        const uint64_t from = at;
        for (;;) {
            if (++boxes > RES_MAX_BOXES) { seterr(err, errlen, "unityres: more than %u boxes", RES_MAX_BOXES); goto fail; }
            at += s;
            if (at == c->size || bank(c, at)) break;
            if (box(c, at, &s, t) != 0) {
                unsigned char b;
                if (rd(c, at, &b, 1) != VG_OK) goto bad_read;
                if (b == 0) break;                                  /* (zeros after the movie) */
                seterr(err, errlen, "unityres: the movie at %llu has no box that reads at %llu", (unsigned long long)from, (unsigned long long)at);
                goto fail;
            }
            if (memcmp(t, "ftyp", 4) == 0) break;
        }
        r[n].at = from; r[n].n = at - from; r[n].bank = 0;
        ++n;
    }
    free(zb);
    *out = r;
    *nout = n;
    return 0;
bad_read:
    seterr(err, errlen, "unityres: the file does not read");
fail:
    free(zb);
    free(r);
    return -1;
}

static int res_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 16 || rd(c, 0, h, 8) != VG_OK || memcmp(h + 4, "ftyp", 4) != 0) return 0;
    res *r;
    size_t n;
    if (walk(c, &r, &n, NULL, 0) != 0) return 0;
    free(r);
    return n >= 2;
}

static int res_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char h[8];
    if (c->size < 16 || rd(c, 0, h, 8) != VG_OK || memcmp(h + 4, "ftyp", 4) != 0) {
        seterr(err, errlen, "unityres: not a Unity .resource of movies (no \"ftyp\" box at its start)");
        return VG_ERR;
    }
    res *r;
    size_t n;
    if (walk(c, &r, &n, err, errlen) != 0) return VG_ERR;
    if (n < 2) {
        free(r);
        seterr(err, errlen, "unityres: one movie and nothing else: a movie file, no container");
        return VG_ERR;
    }
    size_t width = 1;
    for (size_t m = n ? n - 1 : 0; m >= 10; m /= 10) ++width;
    const size_t each = width + 5;
    char *names = malloc(each * (n ? n : 1));
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!names || !e) { seterr(err, errlen, "unityres: out of memory"); goto done; }
    for (size_t i = 0; i < n; ++i) {
        char *q = names + each * i;
        size_t v = i;
        for (size_t d = width; d-- > 0; v /= 10) q[d] = (char)('0' + v % 10);
        memcpy(q + width, r[i].bank ? ".fsb" : ".mp4", 5);
        e[i].name = (const unsigned char *)q;
        e[i].name_n = strlen(q);
        e[i].at = r[i].at;
        e[i].n = r[i].n;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "unityres", fn, user, err, errlen);
done:
    free(names);
    free(e);
    free(r);
    return rc;
}

const vg_plugin vg_plugin_unityres = {
    VG_PLUGIN_ABI,
    "UNITYRES",
    1,
    "Unity streamed-resource file (.resource) of video clips: its MP4 movies (and FSB5 banks among them) back to back, each a member",
    res_recognise,
    res_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
