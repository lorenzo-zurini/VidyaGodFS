/* pure3d.c - P3DPNG version 1 (arc-rulings, 12-22): the whole PNG files inside Radical's Pure3D files (Scarface: The
 * World Is Yours's .p3d, the cement.rcf members: models, levels, textures), listed. Listed-only: each PNG is a range of
 * the container (VG_IN_CONTAINER); no decode, no encoder, no record, no side inputs.
 *
 * The coordinator's ruling 3 (ROUND2.md, 12-22): levels, models and textures stay plain under the 12-18 line, but WHOLE
 * files embedded in them are listed (as NWN2TEX and COCXBD do). The rest of the chunk tree stays in the container.
 *
 * The layout (little-endian): a Pure3D file is a chunk: its id ("P3D" FF, 0xFF443350), its header's size (12) and its
 * total size (the file's). A chunk is its id, the size of its header (12 bytes and its own data), its total size (its
 * header and its children), its own data, then its children (chunks) to its total size. An IMAGE chunk (0x19001: a
 * name as a length byte and that many bytes, then the image's version, width, height, depth and format words) holds an
 * IMAGE DATA chunk (0x19002) whose own data is a 32-bit size and that many bytes: a whole PNG file in every one of the
 * library's (865 in 448 of the 500 files read; the rest hold no image). Members "<image, 4 digits>_<image name>.png"
 * (the name's printable bytes, '/' and '\' made '_'; no name: "<image, 4 digits>.png"), in file order.
 *
 * Recognised: the magic, a 12-byte header, the total size the file's, the chunk tree walking every level exactly to
 * its end (at most 64 deep, at most 2^22 chunks), and at least one image data chunk holding a PNG ("\x89PNG\r\n\x1a\n")
 * of the size its word gives, filling the chunk's own data.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define P3D_MAGIC 0xFF443350u
#define P3D_IMAGE 0x19001u
#define P3D_IMAGEDATA 0x19002u
#define P3D_DEPTH 64
#define P3D_CHUNKS (1u << 22)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    return at <= c->size && n <= c->size - at && c->read(c->ctx, at, buf, n) == VG_OK;
}

typedef struct walk {
    vgarc_entry *e;
    char (*names)[80];
    size_t n, cap;
    uint64_t chunks;
    int oom;
} walk;

static int push(walk *w, const char *name, uint64_t at, uint64_t n)
{
    if (w->n >= VG_MAX_MEMBERS) return -1;
    if (w->n == w->cap) {
        size_t cap = w->cap ? w->cap * 2 : 64;
        vgarc_entry *e = realloc(w->e, cap * sizeof *e);
        if (!e) return -1;
        w->e = e;
        char (*nm)[80] = realloc(w->names, cap * sizeof *nm);
        if (!nm) return -1;
        w->names = nm;
        w->cap = cap;
    }
    snprintf(w->names[w->n], sizeof w->names[w->n], "%s", name);
    memset(&w->e[w->n], 0, sizeof w->e[w->n]);
    w->e[w->n].at = at;
    w->e[w->n].n = n;
    w->e[w->n].kind = VG_FILE;
    w->n++;
    return 0;
}

/* the chunks in [p, end), children of a chunk of id `parent` whose own data begins at `pdata` */
static int chunks(const vg_reader *c, uint64_t p, uint64_t end, int depth, uint32_t parent, uint64_t pdata, walk *w)
{
    unsigned char h[16];
    while (p < end) {
        if (end - p < 12 || !rd(c, p, h, 12) || ++w->chunks > P3D_CHUNKS) return 0;
        const uint32_t id = le32(h);
        const uint64_t hs = le32(h + 4), ts = le32(h + 8);
        if (hs < 12 || ts < hs || ts > end - p) return 0;
        if (id == P3D_IMAGEDATA && hs >= 16 + 8) {
            unsigned char m[8];
            if (!rd(c, p + 12, h, 4) || !rd(c, p + 16, m, 8)) return 0;
            if (le32(h) == hs - 16 && !memcmp(m, "\x89PNG\r\n\x1a\n", 8)) {
                char name[80];
                int o = snprintf(name, sizeof name, "%04u", (unsigned)w->n);
                unsigned char nl = 0, nm[64];
                if (parent == P3D_IMAGE && rd(c, pdata, &nl, 1) && nl > 0 && nl <= sizeof nm && rd(c, pdata + 1, nm, nl)) {
                    name[o++] = '_';
                    for (unsigned k = 0; k < nl && nm[k] && o < (int)sizeof name - 5; ++k)
                        name[o++] = (nm[k] < 0x20 || nm[k] >= 0x7F || nm[k] == '/' || nm[k] == '\\') ? '_' : (char)nm[k];
                }
                memcpy(name + o, ".png", 5);
                if (push(w, name, p + 16, hs - 16)) { w->oom = 1; return 0; }
            }
        }
        if (ts > hs) {
            if (depth >= P3D_DEPTH || !chunks(c, p + hs, p + ts, depth + 1, id, p + 12, w)) return 0;
        }
        p += ts;
    }
    return 1;
}

/* 1: listed (w filled), 0: not this format's */
static int p3d_walk(const vg_reader *c, walk *w)
{
    unsigned char h[12];
    if (c->size < 12 || !rd(c, 0, h, 12) || le32(h) != P3D_MAGIC || le32(h + 4) != 12 || le32(h + 8) != c->size) return 0;
    return chunks(c, 12, c->size, 0, P3D_MAGIC, 12, w) && w->n > 0;
}

static void walk_free(walk *w) { free(w->e); free(w->names); memset(w, 0, sizeof *w); }

static int p3d_recognise(const vg_reader *c)
{
    walk w;
    memset(&w, 0, sizeof w);
    int ok = p3d_walk(c, &w);
    walk_free(&w);
    return ok;
}

static int p3d_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    walk w;
    memset(&w, 0, sizeof w);
    int rc = VG_ERR;
    if (!p3d_walk(c, &w)) seterr(err, errlen, w.oom ? "p3dpng: out of memory" : "p3dpng: not a Pure3D file holding PNG images (a chunk tree walking to its end)");
    else {
        for (size_t i = 0; i < w.n; ++i) { w.e[i].name = (const unsigned char *)w.names[i]; w.e[i].name_n = strlen(w.names[i]); }
        rc = vgarc_emit(w.e, w.n, 0, VG_IN_CONTAINER, "p3dpng", fn, user, err, errlen);
    }
    walk_free(&w);
    return rc;
}

const vg_plugin vg_plugin_p3dpng = { VG_PLUGIN_ABI, "P3DPNG", 1,
                                     "Radical Pure3D file (.p3d, \"P3D\" FF): the whole PNG files of its image chunks",
                                     p3d_recognise, p3d_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
