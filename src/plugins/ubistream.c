/* ubistream.c - the UBISTREAM and UBILAYERS format plugins, version 1 each (vgplugin.h): the stream files beside
 * Splinter Cell's sound maps (the .SS0 files in Sounds and the .LS0 files in Sounds/<language>, and the Enhanced SC mod's copies). Both are
 * listed-only: every sound is one range of the file, so list gives VG_IN_CONTAINER extents and there is no decode, no
 * encoder and no record.
 *
 * UBISTREAM 1: a STREAM BANK of raw sounds (Music_Common.SS0, 1_3_3.SS0, 3_1_1.LS0, ...): the sounds back to back
 * (PCM; Ubi ADPCM, each with its codec's own head; IMA ADPCM), each padded to 4 bytes with bytes that are not zeros,
 * and no index of their own. ONE SIDE INPUT: the sound map (UBIMAP's format, ubimap.c) that names the stream file: the
 * MAPS.LM0 beside a .LS0, the MAPS.SM0 beside a .SS0 (or, for the Common/Music_*.SS0 that only the Enhanced SC levels
 * use, one of those levels' MAPS.SM0). The map's EXTERNAL sound headers (type 1 at +4, external flag 1 at +0x28) are the
 * index: the sound's size at +0x0C, its offset in the stream file at +0x14, its stream type at +0x4C, the stream file's
 * name at +0x50 ("Music_Common.SS0"). A host gives a plugin no file names, so the stream file is found by its bytes'
 * layout: the map's sounds of ONE stream-file name (names compared without case) must tile the container: no overlap,
 * the first at 0, 0 to 3 bytes between one and the next, 0 to 3 bytes after the last to the file's end. A name whose
 * sounds tile it is the container's; when two names do, their sounds must be the same ranges, else the container is
 * refused (ambiguous). The same sound named by many maps and headers is listed once.
 *
 * MEMBERS (UBISTREAM): every distinct sound, "<offset, 8 hexadecimal digits>.<kind>": "pcm" for stream type 1, "adp"
 * for 2 (Ubi ADPCM), "ima" for 4 (IMA ADPCM), "snd" otherwise (the game's own names for its sound files: MENU.adp,
 * *.ima). The pads stay in the file. Bounds: as UBIMAP's for the map; 2^22 sounds.
 * RECOGNISED: never by its bytes alone (recognise is always 0, as DUNIA's, GTAIMG1's and GOWPAK's): raw sounds carry no
 * mark, so any file of a 4-byte-padded size could be one, and saying yes there made plugprobe report almost every file
 * as "needs-sides:UBISTREAM" and skip the plugin that does take it (arc-last1, 12-24). The plugin is offered by name, with
 * its map, on the .SS0 and .LS0 files the converter's side rule pairs with a map; list then decides from the map alone.
 *
 * UBILAYERS 1: a file of LAYERED STREAMS (STREAM.SS0: the ambient streams of several layers that the maps' type-13
 * headers name by offset): streams back to back, each a head (2, the layer count, the stream's size from its start,
 * 20, the block size, ...) and its blocks, padded to 4. No side input. MEMBERS: every stream, "<offset, 8 hex>.lyr".
 * Recognised: a head at 0 (version 2, 1 to 16 layers, a size of 44 bytes or more) and every stream's head at the end of
 * the one before (padded to 4) with the same layer count and block head size, the last ending at the file's end (its pad
 * at most 3 bytes), at least two streams (one alone is an audio file: Enhanced SC's 1_7_1_1VselkaInfiltration/STREAM.SS0).
 * Bounds: 2^22 streams.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define US_MAX_MAPS 4096u
#define US_MAX_HDRS 65536u
#define US_MAP_ENTRY 0x30u
#define US_HDR 0x80u

static void seterr(char *err, size_t errlen, const char *who, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "%s: ", who);
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    if (at > c->size || n > c->size - at) return VG_ERR;
    return n ? c->read(c->ctx, at, buf, n) : VG_OK;
}

/* ---- UBISTREAM ---- */

typedef struct ext { uint64_t at, n; uint32_t type; char name[41]; } ext;
typedef struct extv { ext *v; size_t n, cap; } extv;

static int push(extv *E, const ext *e)
{
    if (E->n == E->cap) {
        if (E->n >= VG_MAX_MEMBERS * 4ull) return VG_ERR;
        size_t cap = E->cap ? E->cap * 2 : 256;
        ext *v = realloc(E->v, cap * sizeof *v);
        if (!v) return VG_ERR;
        E->v = v;
        E->cap = cap;
    }
    E->v[E->n++] = *e;
    return VG_OK;
}

/* every external sound of the map m into E (name lower-cased). VG_OK, or VG_ERR with err set */
static int map_externals(const vg_reader *m, extv *E, char *err, size_t errlen)
{
    memset(E, 0, sizeof *E);
    unsigned char h[12];
    if (rd(m, 0, h, 12) != VG_OK || le32(h) != 7) { seterr(err, errlen, "ubistream", "the side input is not a version 7 sound map"); return VG_ERR; }
    const uint32_t M = le32(h + 8);
    if (M == 0 || M > US_MAX_MAPS || 12ull + (uint64_t)M * US_MAP_ENTRY > m->size) { seterr(err, errlen, "ubistream", "the side input's %u maps do not fit", M); return VG_ERR; }
    unsigned char *tab = malloc((size_t)M * US_MAP_ENTRY), *hdrs = NULL;
    int rc = VG_ERR;
    if (!tab || rd(m, 12, tab, (size_t)M * US_MAP_ENTRY) != VG_OK) { seterr(err, errlen, "ubistream", "the side input's map table does not read"); goto done; }
    for (uint32_t k = 0; k < M; ++k) {
        const unsigned char *e = tab + (size_t)k * US_MAP_ENTRY;
        const uint64_t mo = le32(e + 8), ms = le32(e + 12);
        unsigned char mh[36];
        if (ms < 36 || mo > m->size || ms > m->size - mo || rd(m, mo, mh, 36) != VG_OK) { seterr(err, errlen, "ubistream", "the side input's map %u is not inside it", k); goto done; }
        const uint64_t s2o = le32(mh + 12), s2n = le32(mh + 16);
        if (s2n > US_MAX_HDRS || s2o > ms || s2n * US_HDR > ms - s2o) { seterr(err, errlen, "ubistream", "the side input's map %u has sound headers outside it", k); goto done; }
        free(hdrs);
        hdrs = malloc(s2n ? (size_t)(s2n * US_HDR) : 1);
        if (!hdrs || rd(m, mo + s2o, hdrs, (size_t)(s2n * US_HDR)) != VG_OK) { seterr(err, errlen, "ubistream", "the side input's map %u does not read", k); goto done; }
        for (uint64_t i = 0; i < s2n; ++i) {
            const unsigned char *r = hdrs + i * US_HDR;
            if (le32(r + 4) != 1 || le32(r + 0x28) != 1) continue;
            ext x;
            x.at = le32(r + 0x14);
            x.n = le32(r + 0x0C);
            x.type = le32(r + 0x4C);
            size_t j = 0;
            for (; j < 40 && r[0x50 + j]; ++j) x.name[j] = (char)(r[0x50 + j] >= 'A' && r[0x50 + j] <= 'Z' ? r[0x50 + j] + 32 : r[0x50 + j]);
            x.name[j] = 0;
            if (push(E, &x) != VG_OK) { seterr(err, errlen, "ubistream", "too many sounds, or out of memory"); goto done; }
        }
    }
    rc = VG_OK;
done:
    free(tab);
    free(hdrs);
    if (rc != VG_OK) { free(E->v); memset(E, 0, sizeof *E); }
    return rc;
}

static int by_name_at(const void *a, const void *b)
{
    const ext *x = a, *y = b;
    int c = strcmp(x->name, y->name);
    if (c) return c;
    if (x->at != y->at) return x->at < y->at ? -1 : 1;
    if (x->n != y->n) return x->n < y->n ? -1 : 1;
    return x->type < y->type ? -1 : x->type > y->type;
}

/* whether the sounds v[0, n) (one name, sorted, duplicates included) tile a file of `size` bytes */
static int tiles(const ext *v, size_t n, uint64_t size)
{
    uint64_t end = 0;
    for (size_t i = 0; i < n; ++i) {
        if (i && v[i].at == v[i - 1].at && v[i].n == v[i - 1].n) continue;   /* (one sound, named again) */
        if (v[i].at < end || v[i].at - end > 3 || v[i].n == 0 || v[i].n > size || v[i].at > size - v[i].n) return 0;
        end = v[i].at + v[i].n;
    }
    return n > 0 && size - end <= 3;
}

/* the container's sounds (distinct, sorted by offset) into *out; their count, or -1 with err set */
static long stream_sounds(const vg_reader *c, const vg_reader *map, ext **out, char *err, size_t errlen)
{
    *out = NULL;
    extv E;
    if (map_externals(map, &E, err, errlen) != VG_OK) return -1;
    qsort(E.v, E.n, sizeof *E.v, by_name_at);
    size_t pick = SIZE_MAX, pickn = 0;
    long rc = -1;
    for (size_t i = 0; i < E.n;) {
        size_t j = i;
        while (j < E.n && !strcmp(E.v[j].name, E.v[i].name)) ++j;
        if (tiles(E.v + i, j - i, c->size)) {
            if (pick == SIZE_MAX) { pick = i; pickn = j - i; }
            else {
                /* another name tiles it too: the same ranges, or the container is ambiguous */
                size_t a = pick, b = i;
                int same = 1;
                while (same && (a < pick + pickn || b < j)) {
                    if (a >= pick + pickn || b >= j || E.v[a].at != E.v[b].at || E.v[a].n != E.v[b].n) { same = 0; break; }
                    uint64_t at = E.v[a].at, n = E.v[a].n;
                    while (a < pick + pickn && E.v[a].at == at && E.v[a].n == n) ++a;
                    while (b < j && E.v[b].at == at && E.v[b].n == n) ++b;
                }
                if (!same) { seterr(err, errlen, "ubistream", "the map's sounds of \"%s\" and of \"%s\" both fit this file", E.v[pick].name, E.v[i].name); goto done; }
            }
        }
        i = j;
    }
    if (pick == SIZE_MAX) { seterr(err, errlen, "ubistream", "no stream file the map names has sounds that fill this file of %llu bytes", (unsigned long long)c->size); goto done; }
    ext *o = malloc(pickn * sizeof *o);
    if (!o) { seterr(err, errlen, "ubistream", "out of memory"); goto done; }
    size_t k = 0;
    for (size_t i = pick; i < pick + pickn; ++i)
        if (!k || E.v[i].at != o[k - 1].at || E.v[i].n != o[k - 1].n) o[k++] = E.v[i];
    if (k > VG_MAX_MEMBERS) { free(o); seterr(err, errlen, "ubistream", "too many sounds"); goto done; }
    *out = o;
    rc = (long)k;
done:
    free(E.v);
    return rc;
}

static int ubistream_recognise(const vg_reader *c) { (void)c; return 0; }   /* (never by its bytes alone: see the top) */

static int ubistream_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ext *s;
    const long n = stream_sounds(c, &sides[0], &s, err, errlen);
    if (n < 0) return VG_ERR;
    int r = VG_OK;
    for (long i = 0; i < n && r == VG_OK; ++i) {
        char nm[32];
        const char *k = s[i].type == 1 ? "pcm" : s[i].type == 2 ? "adp" : s[i].type == 4 ? "ima" : "snd";
        snprintf(nm, sizeof nm, "%08llx.%s", (unsigned long long)s[i].at, k);
        vg_extent x = { s[i].at, s[i].n };
        vg_member m = { nm, s[i].n, VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
        r = fn(user, &m);
    }
    free(s);
    return r == VG_STOP ? VG_OK : r;
}

const vg_plugin vg_plugin_ubistream = {
    VG_PLUGIN_ABI,
    "UBISTREAM",
    1,
    "Ubisoft stream banks of raw sounds (Splinter Cell's .SS0 and .LS0) with one side input, the sound map (.SM0 or .LM0) "
    "that names them: every sound by its offset, listed",
    ubistream_recognise,
    NULL, NULL, NULL, NULL, NULL, NULL,
    1, ubistream_list, NULL, NULL, NULL
};

/* ---- UBILAYERS ---- */

#define UL_HEAD 44u
#define UL_MAX_LAYERS 16u

/* every stream's offset and size into *out; their count, or -1 with err set */
static long layers_walk(const vg_reader *c, uint64_t **out, char *err, size_t errlen)
{
    *out = NULL;
    uint64_t *v = NULL;
    size_t n = 0, cap = 0;
    uint32_t layers = 0, bh = 0;
    for (uint64_t p = 0; p < c->size;) {
        unsigned char h[16];
        if (c->size - p < UL_HEAD || rd(c, p, h, 16) != VG_OK) { seterr(err, errlen, "ubilayers", "%llu bytes after the stream ending at %llu", (unsigned long long)(c->size - p), (unsigned long long)p); goto fail; }
        const uint64_t L = le32(h + 8);
        if (le32(h) != 2 || le32(h + 4) == 0 || le32(h + 4) > UL_MAX_LAYERS || L < UL_HEAD || L > c->size - p) { seterr(err, errlen, "ubilayers", "no layered stream's head at %llu", (unsigned long long)p); goto fail; }
        if (n == 0) { layers = le32(h + 4); bh = le32(h + 12); }
        else if (le32(h + 4) != layers || le32(h + 12) != bh) { seterr(err, errlen, "ubilayers", "the stream at %llu is not of the first one's layers", (unsigned long long)p); goto fail; }
        if (n == cap) {
            if (n >= VG_MAX_MEMBERS) { seterr(err, errlen, "ubilayers", "too many streams"); goto fail; }
            cap = cap ? cap * 2 : 64;
            uint64_t *w = realloc(v, cap * 2 * sizeof *w);
            if (!w) { seterr(err, errlen, "ubilayers", "out of memory"); goto fail; }
            v = w;
        }
        v[2 * n] = p;
        v[2 * n + 1] = L;
        ++n;
        const uint64_t pad = (4 - L % 4) % 4;
        if (pad > c->size - p - L) break;   /* (the last stream, its pad cut short) */
        p += L + pad;
    }
    *out = v;
    return (long)n;
fail:
    free(v);
    return -1;
}

static int ubilayers_recognise(const vg_reader *c)
{
    unsigned char h[16];
    if (c->size < UL_HEAD || rd(c, 0, h, 16) != VG_OK || le32(h) != 2 || le32(h + 4) == 0 || le32(h + 4) > UL_MAX_LAYERS) return 0;
    uint64_t *v;
    const long n = layers_walk(c, &v, NULL, 0);
    free(v);
    return n >= 2;
}

static int ubilayers_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t *v;
    const long n = layers_walk(c, &v, err, errlen);
    if (n < 0) return VG_ERR;
    if (n < 2) { free(v); seterr(err, errlen, "ubilayers", "one stream alone (an audio file, not a bank of them)"); return VG_ERR; }
    int r = VG_OK;
    for (long i = 0; i < n && r == VG_OK; ++i) {
        char nm[32];
        snprintf(nm, sizeof nm, "%08llx.lyr", (unsigned long long)v[2 * i]);
        vg_extent x = { v[2 * i], v[2 * i + 1] };
        vg_member m = { nm, v[2 * i + 1], VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
        r = fn(user, &m);
    }
    free(v);
    return r == VG_STOP ? VG_OK : r;
}

const vg_plugin vg_plugin_ubilayers = {
    VG_PLUGIN_ABI,
    "UBILAYERS",
    1,
    "Ubisoft layered streams back to back (Splinter Cell's STREAM.SS0): every stream by its offset, listed",
    ubilayers_recognise,
    ubilayers_list,
    NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
