/* xcompck.c - the XCOMPCK format plugin, version 1 (vgplugin.h): X-COM's sprite packs (UFO: Enemy Unknown / X-COM: UFO
 * Defense 1994 and Terror from the Deep 1995: the .PCK files of TERRAIN, UNITS and UFOGRAPH). It is a listed-only format:
 * every sprite is one range of the pack, so list gives VG_IN_CONTAINER extents and there is no decode and no encoder.
 *
 * SIDE INPUT 1: the pack's index, the .TAB file of the same name beside it: where each sprite begins, 16 bits each
 * (UFO) or 32 bits each (Terror from the Deep), little-endian, the first 0. A pack without a .TAB (UFOGRAPH's single
 * pictures, BIGOB_xx.PCK) is one sprite or another picture format, not a pack.
 *
 * THE FORMAT. Sprites back to back, each run-length coded: a byte of rows left empty at its top, then its pixels left to
 * right, top to bottom, a byte each, where 0xFE n is n empty pixels, up to 0xFF, its end.
 *
 * MEMBERS: every sprite, "<n>" (its index in decimal, 4 digits, or as many as the last index takes, zeros first),
 * VG_IN_CONTAINER at its bytes (from its place to the next sprite's, the last to the pack's end).
 *
 * Recognised (the pack alone): sprites back to back, each one ending in its 0xFF and the last at the pack's end, and
 * each one an X-COM sprite's size: fewer than 64 empty rows at its top and at most 64 rows of 32 pixels in all (its
 * empty rows, pixels and empty runs; X-COM's are 32 x 40, BIGOBS 32 x 48). Without the size any file whose every 0xFF
 * is followed by neither 0xFF nor 0xFE and that ends in one was taken for a pack (12-14: 17 of Bloodborne's BC1
 * textures inside its TPFs). And (arc-recognise, 12-22) every sprite drawn down past its 32nd row: X-COM's frames are
 * anchored at their bottom (a unit's feet, a tile's floor), so the 1,734 sprites of the 76 packs it took before (the
 * X-COM demo: TERRAIN, UNITS, UFOGRAPH) all end between pixel 1,025 and 1,534; Far Cry's 64 KiB layer images (RGBA,
 * alpha 0xFF: a "sprite" every 4 bytes) and hundreds of small files of other games passed the rest. What it lists is
 * unchanged, so the version stays. (arc-recmem, 12-23: recognise reads through a 64 KiB window, refusing a sprite as soon
 * as its pixels pass 64 rows; the same answer, memory independent of the file's size.) A listing needs the index: 16-bit places when they read as the pack's (the first 0,
 * rising, every sprite ending in its 0xFF exactly where the next begins), else 32-bit ones read so; else refused.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PACK_MAX (256u << 20)     /* a pack (and its index) of at most this many bytes */
#define SPRITE_W 32u              /* every X-COM sprite is 32 pixels wide */
#define SPRITE_ROWS 64u           /* and fewer rows than this (48 at most) */
#define SPRITE_LOW 32u            /* and every sprite drawn down past this row (bottom-anchored 32 x 40 or 48 frames) */

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

/* the sprite at p[s, e): its row byte, its pixels and 0xFE runs, and its 0xFF at e - 1 (nothing after it) */
static int sprite_ok(const unsigned char *p, size_t s, size_t e)
{
    if (e - s < 2 || p[e - 1] != 0xFF || p[s] == 0xFF) return 0;
    size_t i = s + 1;
    while (i < e - 1) {
        if (p[i] == 0xFF) return 0;
        i += p[i] == 0xFE ? 2 : 1;
    }
    return i == e - 1;
}

static unsigned char *slurp(const vg_reader *r)
{
    if (r->size == 0 || r->size > PACK_MAX) return NULL;
    unsigned char *p = malloc((size_t)r->size);
    if (p && r->read(r->ctx, 0, p, (size_t)r->size) != VG_OK) { free(p); p = NULL; }
    return p;
}

/* (arc-recmem, 12-23) recognise reads the pack through a window of RECOG_WIN bytes, never whole: it took 121 MB in one
 * allocation for one Tribes 2 file. Its answer is the same: a sprite whose pixels pass 64 rows is refused as soon as they
 * do (the count only grows), so a file that is not a pack is refused within its first few KiB. */
#define RECOG_WIN (64u << 10)
typedef struct rwin { const vg_reader *r; uint64_t at; size_t n; unsigned char b[RECOG_WIN]; } rwin;

/* the pack's byte at i (i below its size), or -1 when it does not read */
static int win_byte(rwin *w, uint64_t i)
{
    if (i < w->at || i - w->at >= w->n) {
        const uint64_t k = w->r->size - i < RECOG_WIN ? w->r->size - i : RECOG_WIN;
        if (w->r->read(w->r->ctx, i, w->b, (size_t)k) != VG_OK) { w->n = 0; return -1; }
        w->at = i;
        w->n = (size_t)k;
    }
    return w->b[i - w->at];
}

static int xcompck_recognise(const vg_reader *c)
{
    if (c->size == 0 || c->size > PACK_MAX) return 0;
    rwin *w = malloc(sizeof *w);
    if (!w) return 0;
    w->r = c; w->at = 0; w->n = 0;
    const uint64_t n = c->size;
    int ok = 1;
    uint64_t s = 0;
    while (ok && s < n) {
        const int rows = win_byte(w, s);
        if (rows < 0 || rows >= (int)SPRITE_ROWS) { ok = 0; break; }   /* (0xFF and 0xFE too) */
        uint64_t i = s + 1, px = (uint64_t)rows * SPRITE_W;
        int b;
        while (i < n && (b = win_byte(w, i)) != 0xFF) {
            if (b < 0) { ok = 0; break; }
            if (b == 0xFE) {
                int k = i + 1 < n ? win_byte(w, i + 1) : 0;
                if (k < 0) { ok = 0; break; }
                px += (uint64_t)k; i += 2;
            } else { ++px; ++i; }
            if (px > (uint64_t)SPRITE_W * SPRITE_ROWS) { ok = 0; break; }   /* (refused below as well) */
        }
        if (!ok || i >= n || px > (uint64_t)SPRITE_W * SPRITE_ROWS || px <= (uint64_t)SPRITE_W * SPRITE_LOW) { ok = 0; break; }
        s = i + 1;
    }
    free(w);
    return ok;
}

/* the places of the index t[0, tn) at w bytes each, read as the pack's p[0, n): their number, or 0 */
static size_t places(const unsigned char *p, size_t n, const unsigned char *t, size_t tn, unsigned w, uint64_t *at)
{
    if (tn == 0 || tn % w) return 0;
    const size_t k = tn / w;
    for (size_t i = 0; i < k; ++i) {
        uint64_t v = 0;
        for (unsigned b = w; b-- > 0;) v = v << 8 | t[i * w + b];
        at[i] = v;
        if (i == 0 ? v != 0 : v <= at[i - 1]) return 0;
        if (v >= n) return 0;
    }
    for (size_t i = 0; i < k; ++i)
        if (!sprite_ok(p, (size_t)at[i], i + 1 < k ? (size_t)at[i + 1] : n)) return 0;
    return k;
}

static int xcompck_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *p = slurp(c), *t = slurp(&sides[0]);
    uint64_t *at = NULL;
    int rc = VG_ERR;
    if (!p || !t) { seterr(err, errlen, "xcompck: the pack or its index does not read"); goto done; }
    const size_t n = (size_t)c->size, tn = (size_t)sides[0].size;
    at = malloc((tn / 2 + 1) * sizeof *at);
    if (!at) { seterr(err, errlen, "xcompck: out of memory"); goto done; }
    size_t k = places(p, n, t, tn, 2, at);
    if (!k) k = places(p, n, t, tn, 4, at);
    if (!k || k > VG_MAX_MEMBERS) { seterr(err, errlen, "xcompck: the index's places are not the pack's sprites"); goto done; }
    int w = 4;
    for (size_t q = k - 1; q >= 10000; q /= 10) ++w;     /* every name the same width: path order is index order */
    for (size_t i = 0; i < k; ++i) {
        char name[24];
        size_t v = i;
        for (int d = w; d-- > 0; v /= 10) name[d] = (char)('0' + v % 10);
        name[w] = 0;
        const uint64_t e = i + 1 < k ? at[i + 1] : n;
        vg_extent x = { at[i], e - at[i] };
        vg_member m = { name, x.n, VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "xcompck: listing stopped by its caller"); goto done; }
    }
    rc = VG_OK;
done:
    free(at);
    free(p);
    free(t);
    return rc;
}

const vg_plugin vg_plugin_xcompck = {
    VG_PLUGIN_ABI, "XCOMPCK", 1,
    "X-COM sprite pack (.PCK; side 1: its .TAB index): every run-length coded sprite a member",
    xcompck_recognise, NULL, NULL, NULL, NULL, NULL, NULL,
    1, xcompck_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
