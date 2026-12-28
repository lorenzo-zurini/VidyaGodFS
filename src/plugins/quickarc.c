/* quickarc.c - small listed-only plugins of arc-quick6 (12-22): RCTCSS 1, IL2CPPRES 1 and LHSAD 2. Every file is one
 * range of the container, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record (the
 * container is kept as it is). None reads side inputs. Names go through arcnames.h's rules (vgarc_emit).
 *
 * RCTCSS: RollerCoaster Tycoon's sound bank Data/Css1.dat (the game's 48 sound effects; the other Css*.dat files are
 *   plain RIFF WAVE music, and Css10/12/16.dat six-byte placeholders). Little-endian: the sound count N, N 32-bit
 *   offsets (the first one the table's end, 4 + 4N), and at each offset a sound: the PCM data's size S (32-bit), an
 *   18-byte WAVEFORMATEX (format 1, PCM: channels, rate, bytes a second, block align, bits, and an extra size of 0),
 *   then S bytes of PCM samples; the next sound starts 4 to 7 bytes after (the game's writer pads each sound to a
 *   multiple of 4 and leaves 4 bytes more), the last one ending that close to the file's end. Members "<index, 2
 *   digits>.pcm": the samples (raw PCM, as OpenRCT2 reads them); each sound's size and format and the bytes between
 *   sounds stay in the container. Recognised: 1 to 4096 sounds, the first offset the table's end, every sound a PCM
 *   format whose sizes agree (block align = channels x bits / 8, bytes a second = rate x block align, S a whole number
 *   of blocks) lying after the one before and at most 7 bytes after its end, the last one at most 7 bytes from the end.
 *
 * IL2CPPRES: Unity IL2CPP's managed resources files (<game>_Data/il2cpp_data/Resources/<assembly>.dll-resources.dat:
 *   Disco Elysium's System.Windows.Forms, System.Drawing, mscorlib, I18N.CJK, Ionic.Zip, ...): the embedded resources
 *   of one .NET assembly, as IL2CPP's build writes them. Little-endian: the header's size H (from byte 4), the count N,
 *   then N entries, each the resource's size, its name's length L and the name's L bytes (UTF-8, no NUL); the
 *   resources' bytes follow back to back from 4 + H in entry order to exactly the file's end (PNG and ICO images,
 *   cursors, .NET ".resources" files, a zip). Members: the names, flat (a resource name is one name: '/' would be %2F).
 *   Recognised: the entries filling the header exactly (8 + the entries = 4 + H), 1 to 65536 names of 1 to 1024
 *   bytes, the resources reaching exactly the end.
 *
 * LHSAD version 2: Lionhead's sound banks, version 1's Black & White .sad layout (listed exactly as version 1 lists it)
 *   and Black & White 2's .lug layout (Audio/Dialogue/*.lug, Audio/SFX/**.lug). The same "LiOnHeAd" file of named
 *   segments (32-byte name, 32-bit size, the bytes; B&W 2 adds LHAudioBankMetaData, LHAudioBankCriteiaInfo,
 *   LHAudioBankGlobalProps and LHAudioBankRandomModulator, kept), but the sample table is a 16-bit count N and a 16-bit
 *   word (kept), then N entries of 652 bytes: a 256-byte path, then 32-bit words, the fourth the sound's size and the
 *   fifth its offset in LHAudioWaveData (as in version 1's 640-byte entries), the rest the sound's format and playback
 *   settings. An entry with no path and a size of 0 is an empty slot (no member); an entry with the path, offset and size
 *   of an earlier one is that sound again (the game repeats an entry per playback setting: no second member); entries
 *   of other paths at one range are members at the same range. Members: the sounds (RIFF WAVE files) by their paths, the drive ("V:\", "K:\")
 *   dropped, "\" separating folders; an entry with no path but a size, "<index, 4 digits>.wav". Recognised: the table's
 *   size 4 + 640 N (N the 32-bit count, at least 1: version 1's layout) or else 4 + 652 N (N the 16-bit count), every
 *   sound inside the wave data.
 *
 * Hostile input: every count, offset and size is checked against the file before anything is read past it; tables of
 * at most 64 MiB.
 */
#include "arcnames.h"
#include "recwin.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TABLE_MAX (64u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static unsigned le16(const unsigned char *p) { return (unsigned)(p[0] | p[1] << 8); }

/* ---- a listing being built: entries and their names in one arena ---------------------------------------------------- */

typedef struct ents {
    vgarc_entry *e;
    size_t n, cap;
    unsigned char *names;
    size_t names_n, names_cap;
    size_t *name_at;            /* (the arena moves: names are placed when the listing is done) */
    int oom;
} ents;

static void ents_free(ents *l) { free(l->e); free(l->names); free(l->name_at); memset(l, 0, sizeof *l); }

static int ents_add(ents *l, const void *name, size_t name_n, uint64_t at, uint64_t n)
{
    if (l->oom || l->n >= VG_MAX_MEMBERS) return -1;
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 64;
        vgarc_entry *e = realloc(l->e, cap * sizeof *e);
        size_t *na = e ? realloc(l->name_at, cap * sizeof *na) : NULL;
        if (!e || !na) { if (e) l->e = e; l->oom = 1; return -1; }
        l->e = e;
        l->name_at = na;
        l->cap = cap;
    }
    if (l->names_n + name_n > l->names_cap) {
        size_t cap = l->names_cap ? l->names_cap * 2 : 4096;
        while (cap < l->names_n + name_n) cap *= 2;
        unsigned char *q = realloc(l->names, cap);
        if (!q) { l->oom = 1; return -1; }
        l->names = q;
        l->names_cap = cap;
    }
    memcpy(l->names + l->names_n, name, name_n);
    memset(&l->e[l->n], 0, sizeof l->e[l->n]);
    l->name_at[l->n] = l->names_n;
    l->e[l->n].name_n = name_n;
    l->e[l->n].at = n ? at : 0;
    l->e[l->n].n = n;
    l->e[l->n].kind = VG_FILE;
    l->names_n += name_n;
    l->n++;
    return 0;
}

typedef int (*walk_fn)(const vg_reader *c, ents *l);   /* 1: this format's (l filled), 0: not */

static int recognise_with(walk_fn w, const vg_reader *c)
{
    ents l;
    memset(&l, 0, sizeof l);
    int ok = w(c, &l);
    ents_free(&l);
    return ok;
}

static int list_flags(walk_fn w, unsigned flags, const char *who, const char *what, const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ents l;
    memset(&l, 0, sizeof l);
    int rc = VG_ERR;
    if (!w(c, &l)) seterr(err, errlen, "%s: not %s", who, what);
    else {
        for (size_t i = 0; i < l.n; ++i) l.e[i].name = l.names + l.name_at[i];
        rc = vgarc_emit(l.e, l.n, flags, VG_IN_CONTAINER, who, fn, user, err, errlen);
    }
    ents_free(&l);
    return rc;
}

static int list_with(walk_fn w, const char *who, const char *what, const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_flags(w, 0, who, what, c, fn, user, err, errlen);
}

/* reads [at, at + n) into a malloc'd buffer, or NULL */
static unsigned char *grab(const vg_reader *c, uint64_t at, uint64_t n)
{
    if (at > c->size || n > c->size - at || n > TABLE_MAX) return NULL;
    unsigned char *p = malloc(n ? (size_t)n : 1);
    if (p && n && c->read(c->ctx, at, p, (size_t)n) != VG_OK) { free(p); return NULL; }
    return p;
}

#define LISTED(sym, NAME, who, what, walk, summary)                                                                     \
    static int sym##_recognise(const vg_reader *c) { return recognise_with(walk, c); }                                  \
    static int sym##_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)                     \
    { return list_with(walk, who, what, c, fn, user, err, errlen); }                                                     \
    const vg_plugin vg_plugin_##sym = { VG_PLUGIN_ABI, NAME, 1, summary, sym##_recognise, sym##_list,                     \
                                        NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL };

/* ---- RCTCSS ------------------------------------------------------------------------------------------------------- */

#define RCTCSS_MAX 4096u
#define RCTCSS_SLACK 7u

static int rctcss_walk(const vg_reader *c, ents *l)
{
    unsigned char h[22];
    if (c->size < 4 + 4 + 22 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    const uint64_t n = le32(h);
    if (n < 1 || n > RCTCSS_MAX || 4 + 4 * n > c->size) return 0;
    unsigned char *t = grab(c, 4, 4 * n);
    if (!t) return 0;
    uint64_t pos = 4 + 4 * n;
    int ok = le32(t) == pos;
    for (uint64_t i = 0; i < n && ok; ++i) {
        const uint64_t o = le32(t + 4 * i);
        if (o < pos || o - pos > RCTCSS_SLACK || o > c->size || c->size - o < 22 || c->read(c->ctx, o, h, 22) != VG_OK) { ok = 0; break; }
        const uint64_t s = le32(h);
        const unsigned ch = le16(h + 6), align = le16(h + 16), bits = le16(h + 18);
        const uint64_t rate = le32(h + 8), bps = le32(h + 12);
        if (le16(h + 4) != 1 || ch < 1 || ch > 8 || (bits != 8 && bits != 16 && bits != 24 && bits != 32) ||
            align != ch * bits / 8 || rate < 1000 || rate > 384000 || bps != rate * align || le16(h + 20) != 0 ||
            s % align || s > c->size - o - 22) { ok = 0; break; }
        char nm[16];
        int k = snprintf(nm, sizeof nm, "%02u.pcm", (unsigned)i);
        if (ents_add(l, nm, (size_t)k, o + 22, s)) { ok = 0; break; }
        pos = o + 22 + s;
    }
    free(t);
    return ok && c->size - pos <= RCTCSS_SLACK;
}

/* ---- IL2CPPRES ---------------------------------------------------------------------------------------------------- */

#define IL2CPPRES_MAX 65536u
#define IL2CPPRES_NAME 1024u

static int il2cppres_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (c->size < 8 + 8 + 1 || c->read(c->ctx, 0, h, 8) != VG_OK) return 0;
    const uint64_t hs = le32(h), n = le32(h + 4);
    if (hs < 4 + 8 + 1 || hs > c->size - 4 || n < 1 || n > IL2CPPRES_MAX) return 0;
    unsigned char *t = grab(c, 4, hs);
    if (!t) return 0;
    uint64_t pos = 4, data = 4 + hs;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        if (hs - pos < 8) { ok = 0; break; }
        const uint64_t sz = le32(t + pos), nl = le32(t + pos + 4);
        pos += 8;
        if (nl < 1 || nl > IL2CPPRES_NAME || nl > hs - pos || sz > c->size - data) { ok = 0; break; }
        if (ents_add(l, t + pos, (size_t)nl, data, sz)) { ok = 0; break; }
        pos += nl;
        data += sz;
    }
    free(t);
    return ok && pos == hs && data == c->size;
}

/* (arc-recmem, 12-23) il2cppres_walk's answer with the header walked through a window (recwin.h): it read the header
 * whole, as long as its first word says (9 MB of a file that was not one), and copied every name */
static int il2cppres_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 8 + 8 + 1 || c->read(c->ctx, 0, h, 8) != VG_OK) return 0;
    const uint64_t hs = le32(h), n = le32(h + 4);
    if (hs < 4 + 8 + 1 || hs > c->size - 4 || n < 1 || n > IL2CPPRES_MAX || hs > TABLE_MAX) return 0;
    recwin w;
    if (recwin_open(&w, c, RECWIN_DEFAULT)) return 0;
    uint64_t pos = 4, data = 4 + hs;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        const unsigned char *x;
        if (hs - pos < 8 || !(x = recwin_at(&w, 4 + pos, 8))) { ok = 0; break; }   /* (the header's byte pos is the file's 4 + pos) */
        const uint64_t sz = le32(x), nl = le32(x + 4);
        pos += 8;
        if (nl < 1 || nl > IL2CPPRES_NAME || nl > hs - pos || sz > c->size - data) { ok = 0; break; }
        pos += nl;
        data += sz;
    }
    recwin_close(&w);
    return ok && pos == hs && data == c->size;
}
static int il2cppres_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_flags(il2cppres_walk, VGARC_FLAT, "il2cppres", "an IL2CPP .dll-resources.dat (a header of sizes and names, the resources back to back to the end)", c, fn, user, err, errlen);
}

/* ---- LHSAD 2 ------------------------------------------------------------------------------------------------------ */

typedef struct lhe { uint64_t off, sz; const unsigned char *path; size_t k; uint64_t i; } lhe;

/* by offset, size, path, then table order (so an equal run's first is the earliest entry) */
static int lhe_cmp(const void *x, const void *y)
{
    const lhe *a = x, *b = y;
    if (a->off != b->off) return a->off < b->off ? -1 : 1;
    if (a->sz != b->sz) return a->sz < b->sz ? -1 : 1;
    if (a->k != b->k) return a->k < b->k ? -1 : 1;
    int d = memcmp(a->path, b->path, a->k);
    if (d) return d;
    return a->i < b->i ? -1 : a->i > b->i;
}

static int lhe_same(const lhe *a, const lhe *b) { return a->off == b->off && a->sz == b->sz && a->k == b->k && memcmp(a->path, b->path, a->k) == 0; }

static int lhsad2_walk(const vg_reader *c, ents *l)
{
    unsigned char h[36];
    if (c->size < 8 + 36 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "LiOnHeAd", 8) != 0) return 0;
    uint64_t wd = 0, wn = 0, t = 0, tn = 0, pos = 8;
    int nseg = 0;
    while (pos < c->size) {
        if (c->size - pos < 36 || c->read(c->ctx, pos, h, 36) != VG_OK || ++nseg > 64) return 0;
        size_t k = 0;
        while (k < 32 && h[k]) { if (h[k] < 0x20 || h[k] > 0x7E) return 0; ++k; }
        const uint64_t sz = le32(h + 32);
        if (k == 0 || k == 32 || sz > c->size - pos - 36) return 0;
        if (k == 15 && memcmp(h, "LHAudioWaveData", 15) == 0) { wd = pos + 36; wn = sz; }
        if (k == 22 && memcmp(h, "LHAudioBankSampleTable", 22) == 0) { t = pos + 36; tn = sz; }
        pos += 36 + sz;
    }
    if (!wd || !t || tn < 4) return 0;
    unsigned char *tab = grab(c, t, tn);
    if (!tab) return 0;
    uint64_t n = le32(tab), esz = 640;
    if (n < 1 || tn != 4 + 640 * n) { n = le16(tab); esz = 652; }   /* (Black & White 2) */
    int ok = tn == 4 + esz * n;
    /* (Black & White 2: an entry repeating an earlier one's path, offset and size is that sound again) */
    unsigned char *again = ok && esz == 652 && n ? calloc((size_t)n, 1) : NULL;
    lhe *by = again ? malloc((size_t)n * sizeof *by) : NULL;
    if (again && by) {
        for (uint64_t i = 0; i < n; ++i) {
            const unsigned char *e = tab + 4 + esz * i;
            size_t k = 0;
            while (k < 256 && e[k]) ++k;
            by[i] = (lhe){ le32(e + 256 + 16), le32(e + 256 + 12), e, k, i };
        }
        qsort(by, (size_t)n, sizeof *by, lhe_cmp);
        for (uint64_t i = 1; i < n; ++i) if (lhe_same(&by[i - 1], &by[i])) again[by[i].i] = 1;
    } else if (esz == 652 && n) ok = 0;
    free(by);
    for (uint64_t i = 0; i < n && ok; ++i) {
        const unsigned char *e = tab + 4 + esz * i;
        size_t k = 0;
        while (k < 256 && e[k]) ++k;
        const uint64_t sz = le32(e + 256 + 12), off = le32(e + 256 + 16);
        if (k == 256 || off > wn || sz > wn - off) { ok = 0; break; }
        if (esz == 652 && ((k == 0 && sz == 0) || again[i])) continue;   /* (an empty slot, a sound again) */
        /* the name: the sound's path as the tools wrote it ("V:\English\22\..."), its drive dropped */
        size_t from = k >= 3 && e[1] == ':' && e[2] == '\\' ? 3 : 0;
        char nm[24];
        if (k > from) { if (ents_add(l, e + from, k - from, wd + off, sz)) ok = 0; }
        else { int m = snprintf(nm, sizeof nm, "%04u.wav", (unsigned)i); if (ents_add(l, nm, (size_t)m, wd + off, sz)) ok = 0; }
    }
    free(again);
    free(tab);
    return ok;
}

/* ---- the plugins -------------------------------------------------------------------------------------------------- */

LISTED(rctcss, "RCTCSS", "rctcss", "a RollerCoaster Tycoon Css1.dat (a count, offsets, then per sound its size, a PCM WAVEFORMATEX and the samples)", rctcss_walk,
       "RollerCoaster Tycoon sound bank (Css1.dat: offsets, then per sound a size, a PCM format and the samples)")

static int lhsad2_recognise(const vg_reader *c) { return recognise_with(lhsad2_walk, c); }
static int lhsad2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_with(lhsad2_walk, "lhsad", "a Lionhead sound bank (\"LiOnHeAd\" segments: LHAudioWaveData and a sample table of 640- or 652-byte entries)", c, fn, user, err, errlen);
}
const vg_plugin vg_plugin_lhsad2 = { VG_PLUGIN_ABI, "LHSAD", 2,
    "Lionhead sound bank (Black & White .sad, Black & White 2 .lug: \"LiOnHeAd\", named segments): its sounds by their paths",
    lhsad2_recognise, lhsad2_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_il2cppres = { VG_PLUGIN_ABI, "IL2CPPRES", 1,
    "Unity IL2CPP managed resources (.dll-resources.dat: a header of sizes and names, the resources back to back)",
    il2cppres_recognise, il2cppres_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
