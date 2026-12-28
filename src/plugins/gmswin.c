/* gmswin.c - the GMSWIN format plugin, version 1 (vgplugin.h): GameMaker Studio's game data (data.win, and the audio
 * groups audiogroupN.dat beside it), as Cursed Castilla ships it (GameMaker Studio 1.4 in 2016, GameMaker Studio 2 in
 * 2023). A listed-only format: every texture page is a whole PNG file and every embedded sound a whole WAVE or Ogg file,
 * each one range of the file, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record.
 * Everything else (the game's code, rooms, objects, sprites' frames as places on the texture pages, strings) is the
 * game's own data and stays in the file as it is. It reads no side inputs. (The preflight took "FORM" for one IFF file.)
 *
 * THE FORMAT (little-endian; read from the two real files and the community's descriptions, UndertaleModTool's among
 * them): "FORM", the size of the rest, then CHUNKS back to back to the file's end, each a 4-letter name, its size and
 * its bytes: GEN8 (the game's head, first), OPTN, LANG, EXTN, SOND, AGRP, SPRT, ... STRG, TXTR, AUDO. Pointers are
 * offsets in the file.
 *   TXTR: a count, then that many pointers to the texture ENTRIES, each a few 32-bit fields of one size for all (8 bytes
 *         in 1.4: scaled, the PNG's place; 12 in GameMaker Studio 2: scaled, mipmaps, the place), one of them the place
 *         of a PNG file (the same field in every entry; the plugin finds it). The PNG runs to its IEND chunk's end;
 *         padding to the next one is the file's.
 *   AUDO: a count, then that many pointers to the sounds, each a 32-bit length and that many bytes (a WAVE or Ogg file).
 *   SOND: a count, then pointers to the sound entries, 36 bytes each (1.4 and 2: name, flags, type, file name, effects,
 *         volume, pitch, audio group, then the index of its embedded data in AUDO, or -1); a name is a pointer to a
 *         string's bytes, its 32-bit length right before them.
 *
 * MEMBERS: "TXTR/<i>.png" for texture page i (from 0); "AUDO/<name>.<wav|ogg|bin>" for embedded sound i, its name the
 * first SOND entry that names index i (by its bytes and the sound's own magic: RIFF wav, OggS ogg, else bin; the SOND
 * entry's file name says ".wav" for Ogg music too), else "AUDO/<i>.<ext>" (arcnames.h; a name twice gets "~2").
 *
 * Recognised: "FORM" with the size of the rest, chunks of 4 capital letters or digits that end exactly at the file's
 * end, the first GEN8 (a data.win) or the only one AUDO (an audio group), and a TXTR or AUDO chunk that reads: every
 * pointer inside its chunk, every PNG walking from its signature to IEND inside the chunk, every sound inside the chunk,
 * no two overlapping.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GW_MAXCHUNK 256u
#define GW_MAXFIELD 16u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "gmswin: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t be32(const unsigned char *p) { return (uint32_t)p[3] | (uint32_t)p[2] << 8 | (uint32_t)p[1] << 16 | (uint32_t)p[0] << 24; }
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static int u32at(const vg_reader *r, uint64_t at, uint32_t *v)
{
    unsigned char b[4];
    if (rd(r, at, b, 4) != VG_OK) return VG_ERR;
    *v = rd32(b);
    return VG_OK;
}

typedef struct gwchunk { char id[5]; uint64_t at, n; } gwchunk;   /* at: its bytes (after the 8-byte head) */

typedef struct gwmem { uint64_t at, n; char name[96]; } gwmem;

typedef struct gwin {
    gwchunk ch[GW_MAXCHUNK];
    unsigned nch;
    gwmem *m;
    size_t n;
} gwin;

static const gwchunk *chunk(const gwin *w, const char *id)
{
    for (unsigned i = 0; i < w->nch; ++i) if (!memcmp(w->ch[i].id, id, 4)) return &w->ch[i];
    return NULL;
}

static int chunks(const vg_reader *c, gwin *w, char *err, size_t errlen)
{
    unsigned char h[8];
    if (c->size < 16 || rd(c, 0, h, 8) != VG_OK || memcmp(h, "FORM", 4) != 0 || (uint64_t)rd32(h + 4) + 8 != c->size) { seterr(err, errlen, "not FORM and the size of the rest"); return VG_ERR; }
    uint64_t at = 8;
    w->nch = 0;
    while (at < c->size) {
        if (w->nch == GW_MAXCHUNK || c->size - at < 8 || rd(c, at, h, 8) != VG_OK) { seterr(err, errlen, "the chunks do not end at the file's end"); return VG_ERR; }
        for (int k = 0; k < 4; ++k) if (!((h[k] >= 'A' && h[k] <= 'Z') || (h[k] >= '0' && h[k] <= '9'))) { seterr(err, errlen, "a chunk at %llu has no name", (unsigned long long)at); return VG_ERR; }
        const uint64_t n = rd32(h + 4);
        if (n > c->size - at - 8) { seterr(err, errlen, "chunk %.4s runs past the file's end", (const char *)h); return VG_ERR; }
        gwchunk *x = &w->ch[w->nch++];
        memcpy(x->id, h, 4); x->id[4] = 0; x->at = at + 8; x->n = n;
        at += 8 + n;
    }
    if (strcmp(w->ch[0].id, "GEN8") != 0 && !(w->nch == 1 && !strcmp(w->ch[0].id, "AUDO"))) { seterr(err, errlen, "neither a GEN8 chunk first nor an AUDO chunk alone"); return VG_ERR; }
    return VG_OK;
}

/* a chunk's table: its count and pointers, every pointer inside the chunk (NULL with err set when it does not read) */
static uint32_t *table(const vg_reader *c, const gwchunk *x, uint32_t *n, char *err, size_t errlen)
{
    if (x->n < 4 || u32at(c, x->at, n) != VG_OK || *n > (x->n - 4) / 4) { seterr(err, errlen, "%s: a count that does not fit", x->id); return NULL; }
    uint32_t *p = malloc((*n ? *n : 1) * sizeof *p);
    unsigned char *b = malloc((size_t)*n * 4 + 1);
    if (!p || !b || rd(c, x->at + 4, b, (size_t)*n * 4) != VG_OK) { free(p); free(b); seterr(err, errlen, "%s: its table does not read", x->id); return NULL; }
    for (uint32_t i = 0; i < *n; ++i) {
        p[i] = rd32(b + 4 * i);
        if (p[i] < x->at + 4 + 4ull * *n || p[i] >= x->at + x->n) { free(p); free(b); seterr(err, errlen, "%s: entry %u points outside its chunk", x->id, i); return NULL; }
    }
    free(b);
    return p;
}

static int add(gwin *w, size_t *cap, uint64_t at, uint64_t n, const char *name)
{
    if (w->n == *cap) {
        size_t nc = *cap ? *cap * 2 : 64;
        gwmem *q = realloc(w->m, nc * sizeof *q);
        if (!q) return VG_ERR;
        w->m = q; *cap = nc;
    }
    gwmem *m = &w->m[w->n++];
    m->at = at; m->n = n;
    snprintf(m->name, sizeof m->name, "%s", name);
    return VG_OK;
}

/* the PNG at `at` ends inside [at, end): its length, 0 when it does not */
static uint64_t png_len(const vg_reader *c, uint64_t at, uint64_t end)
{
    static const unsigned char SIG[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
    unsigned char h[8];
    if (end - at < 8 || rd(c, at, h, 8) != VG_OK || memcmp(h, SIG, 8) != 0) return 0;
    uint64_t p = at + 8;
    for (;;) {
        if (end - p < 12 || rd(c, p, h, 8) != VG_OK) return 0;
        const uint64_t n = be32(h);
        if (n > end - p - 12) return 0;
        p += 12 + n;
        if (!memcmp(h + 4, "IEND", 4)) return p - at;
    }
}

static int textures(const vg_reader *c, gwin *w, size_t *cap, char *err, size_t errlen)
{
    const gwchunk *x = chunk(w, "TXTR");
    if (!x) return VG_OK;
    uint32_t n;
    uint32_t *p = table(c, x, &n, err, errlen);
    if (!p) return VG_ERR;
    int rc = VG_ERR;
    if (n == 0) { free(p); return VG_OK; }
    /* the entries' size: the distance between two (all the same), else (one entry) up to the first PNG */
    uint32_t stride = GW_MAXFIELD * 4;
    if (n > 1) {
        stride = p[1] - p[0];
        for (uint32_t i = 1; i + 1 < n; ++i) if (p[i + 1] - p[i] != stride) { seterr(err, errlen, "TXTR: entries of different sizes"); goto done; }
        if (p[1] <= p[0] || stride % 4 || stride > GW_MAXFIELD * 4) { seterr(err, errlen, "TXTR: entries of %u bytes", stride); goto done; }
    }
    /* the field that points at a PNG in every entry */
    int field = -1;
    for (uint32_t f = 0; f < stride / 4 && field < 0; ++f) {
        int all = 1;
        for (uint32_t i = 0; i < n && all; ++i) {
            uint32_t v;
            unsigned char s[4];
            all = u32at(c, (uint64_t)p[i] + 4 * f, &v) == VG_OK && v >= x->at && v < x->at + x->n && rd(c, v, s, 4) == VG_OK && !memcmp(s, "\x89PNG", 4);
        }
        if (all) field = (int)f;
    }
    if (field < 0) { seterr(err, errlen, "TXTR: no field of its entries points at a PNG file in every one"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t v;
        u32at(c, (uint64_t)p[i] + 4 * (uint32_t)field, &v);
        const uint64_t len = png_len(c, v, x->at + x->n);
        if (!len) { seterr(err, errlen, "TXTR: texture %u's PNG does not end inside the chunk", i); goto done; }
        char nm[32];
        snprintf(nm, sizeof nm, "TXTR/%u.png", i);
        if (add(w, cap, v, len, nm) != VG_OK) { seterr(err, errlen, "out of memory"); goto done; }
    }
    rc = VG_OK;
done:
    free(p);
    return rc;
}

/* SOND's name for embedded sound `id` (NULL: none), into buf */
static const char *sound_name(const vg_reader *c, const gwin *w, const uint32_t *sp, uint32_t sn, uint32_t idfield, uint32_t id, char *buf, size_t bn)
{
    for (uint32_t i = 0; i < sn; ++i) {
        uint32_t v, s, l;
        if (u32at(c, (uint64_t)sp[i] + idfield, &v) != VG_OK || v != id) continue;
        if (u32at(c, sp[i], &s) != VG_OK || s < 4 || u32at(c, (uint64_t)s - 4, &l) != VG_OK || l == 0 || l >= bn || rd(c, s, buf, l) != VG_OK) return NULL;
        buf[l] = 0;
        if (strlen(buf) != l) return NULL;
        (void)w;
        return buf;
    }
    return NULL;
}

static int sounds(const vg_reader *c, gwin *w, size_t *cap, char *err, size_t errlen)
{
    const gwchunk *x = chunk(w, "AUDO");
    if (!x) return VG_OK;
    uint32_t n;
    uint32_t *p = table(c, x, &n, err, errlen);
    if (!p) return VG_ERR;
    /* SOND's entries, when they read as 36 bytes each (else the sounds go by their numbers) */
    uint32_t sn = 0, *sp = NULL;
    const gwchunk *s = chunk(w, "SOND");
    if (s) {
        char e2[8];
        sp = table(c, s, &sn, e2, sizeof e2);
        for (uint32_t i = 0; sp && i + 1 < sn; ++i) if (sp[i + 1] - sp[i] != 36) { free(sp); sp = NULL; }
        if (sp && sn && (uint64_t)sp[sn - 1] + 36 > s->at + s->n) { free(sp); sp = NULL; }
        if (!sp) sn = 0;
    }
    int rc = VG_ERR;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t len;
        if (u32at(c, p[i], &len) != VG_OK || len > x->at + x->n - p[i] - 4) { seterr(err, errlen, "AUDO: sound %u runs past its chunk", i); goto done; }
        unsigned char m[4] = { 0 };
        if (len >= 4) rd(c, (uint64_t)p[i] + 4, m, 4);
        const char *ext = !memcmp(m, "RIFF", 4) ? "wav" : !memcmp(m, "OggS", 4) ? "ogg" : "bin";
        char nb[64], nm[96];
        const char *sname = sn ? sound_name(c, w, sp, sn, 32, i, nb, sizeof nb) : NULL;
        if (sname) snprintf(nm, sizeof nm, "AUDO/%s.%s", sname, ext);
        else snprintf(nm, sizeof nm, "AUDO/%u.%s", i, ext);
        if (add(w, cap, (uint64_t)p[i] + 4, len, nm) != VG_OK) { seterr(err, errlen, "out of memory"); goto done; }
    }
    rc = VG_OK;
done:
    free(p);
    free(sp);
    return rc;
}

static int by_at(const void *a, const void *b)
{
    const gwmem *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

static int open_win(const vg_reader *c, gwin *w, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    size_t cap = 0;
    if (chunks(c, w, err, errlen) != VG_OK) return VG_ERR;
    if (!chunk(w, "TXTR") && !chunk(w, "AUDO")) { seterr(err, errlen, "no TXTR and no AUDO chunk"); return VG_ERR; }
    if (textures(c, w, &cap, err, errlen) != VG_OK || sounds(c, w, &cap, err, errlen) != VG_OK) { free(w->m); w->m = NULL; return VG_ERR; }
    gwmem *s = malloc((w->n ? w->n : 1) * sizeof *s);
    if (!s) { free(w->m); w->m = NULL; seterr(err, errlen, "out of memory"); return VG_ERR; }
    memcpy(s, w->m, w->n * sizeof *s);
    qsort(s, w->n, sizeof *s, by_at);
    for (size_t i = 1; i < w->n; ++i)
        if (s[i].at < s[i - 1].at + s[i - 1].n) { seterr(err, errlen, "%s and %s overlap", s[i - 1].name, s[i].name); free(s); free(w->m); w->m = NULL; return VG_ERR; }
    free(s);
    return VG_OK;
}

static int gw_recognise(const vg_reader *c)
{
    gwin w;
    if (open_win(c, &w, NULL, 0) != VG_OK) return 0;
    free(w.m);
    return 1;
}

static int gw_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    gwin w;
    if (open_win(c, &w, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(w.n ? w.n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!e) { seterr(err, errlen, "out of memory"); goto done; }
    for (size_t i = 0; i < w.n; ++i) {
        e[i].name = (const unsigned char *)w.m[i].name;
        e[i].name_n = strlen(w.m[i].name);
        e[i].at = w.m[i].at;
        e[i].n = w.m[i].n;
    }
    rc = vgarc_emit(e, w.n, 0, VG_IN_CONTAINER, "gmswin", fn, user, err, errlen);
done:
    free(e);
    free(w.m);
    return rc;
}

const vg_plugin vg_plugin_gmswin = {
    VG_PLUGIN_ABI,
    "GMSWIN",
    1,
    "GameMaker Studio game data (data.win, audiogroupN.dat: IFF FORM with GEN8; the TXTR chunk's PNG texture pages and "
    "the AUDO chunk's WAVE and Ogg sounds, named by SOND); listed",
    gw_recognise,
    gw_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
