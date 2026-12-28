/* ubistream.c - the UBISTREAM (versions 1 and 2), UBILAYERS 1 and UBIDATSTREAM 1 format plugins (vgplugin.h): the stream files beside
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
 *
 * UBISTREAM 2 (arc-ubixbox, 12-24): every file version 1 lists, listed as version 1 lists it (a version 7 map as the
 * side input), and the stream files of Splinter Cell: Double Agent (Xbox), whose side input is a map file of version
 * 0x00160002 (ubimap.c, UBIMAP 2): Sounds/MAPS.SM2 for the .SS2 files in Sounds (126: amb*, mus_*, Fol_Common, Menu,
 * STREAM.SS2), Sounds/<language>/MAPS.LM2 for the .LS2 files beside it (SCX_Barks_Usa.LS2, STREAM.LS2). Its external
 * sounds are its audio headers with flag bit 3 (+0x20): the size at +0x08, the offset in the stream file at +0x10, the
 * stream type at +0x48, the stream file's name in section X at +0x4C; and its LAYER headers (type 6 at +4: a layered
 * music stream, its layer count at +0x20, its size at +0x2C, its offset at +0x34, the stream file's name at +0x3C). In
 * these files every sound starts on a 2,048-byte boundary: the sounds of one name fill the container when the first is
 * at 0, each next one at the end of the one before rounded up to 2,048, and the file's size is the last one's end
 * rounded up to 2,048, and every pad (0 to 2,047 bytes) is zeros; the pads stay in the file. Stream files of one size
 * can be filled by the sounds of several names (the ambient files: four loops each of nearly one length): the name
 * whose sounds leave the most pad bytes is the container's (any other takes zeros after a sound for part of it), and two
 * names with other ranges and as many pad bytes are refused as ambiguous. MEMBERS: "<offset, 8 hex>.<kind>": "ima" (stream
 * type 0, Xbox IMA ADPCM), "pcm" (1), "adp" (3, Ubi ADPCM), "snd" (any other), "lyr" (a layered stream).
 *
 * UBIDATSTREAM 1 (arc-ubixbox): the stream files of Far Cry Instincts (Xbox): sounds_xb/GameCommon.SS2, SingleMaps.SS2,
 * MultiplayerMaps.SS2, M_MenuMusic.SS2 and sounds_xb/<language>/GameCommon.LS2 and SingleMaps.LS2. Their index is the
 * game's 696 sound banks (UBIMAP 2's version 0x00150000), which are the members of DVDsound.dat, a DAT2 archive whose
 * index is DVDsound.fat (DUNIA 2). TWO SIDE INPUTS: 1 the .dat, 2 its .fat ("DAT2", the count N, N entries of 12 bytes:
 * the member's offset in the .dat, its size, its name's hash). Every member that is a whole bank of version 0x00150000
 * (its sections and groups reach its end exactly) is read for its external sounds and layers, as UBISTREAM 2 reads a
 * map's. The banks of the four languages (and one more the disc does not ship) are separate banks with the same header
 * ids, in the .dat in language order: a bank's IDENTITY is its first header's id shifted right by 16, and among the
 * banks of one identity that name a stream file, the k-th in the .dat's order is the k-th language's. For every k, the
 * sounds of the k-th banks of every identity (by the stream file's name, compared without case) must fill the container
 * as UBISTREAM 2's do (2,048-byte boundaries, zero pads, the most pad bytes; a tie with other ranges is refused). The .SS2 files have one bank an identity, so k = 0. MEMBERS as UBISTREAM 2's.
 *
 * UBILAYERS 2 (arc-ubixbox): every file version 1 lists, listed as version 1 lists it, and files of layered streams of
 * the head version 7 (Far Cry Instincts' HDsound.dat members ME_Beach_S.SS2, ME_Jungle_S.SS2, ME_Swamp_S.SS2: two
 * streams each): a head 7, a word, the layer count (1 to 16), the stream's size from its start; each next stream at the
 * end of the one before rounded up to 2,048, with the same layer count; the last one's end rounded up to 2,048 is the
 * file's end. At least two streams (the other 27 HDsound members are one stream each: audio files, plain).
 * Recognise (UBISTREAM 2, UBIDATSTREAM): never by the bytes alone, as UBISTREAM 1's (arc-last1, 12-24): they are offered
 * by name with their side inputs, which decide (list refuses a file that is not a whole number of 2,048-byte sounds).
 * Bounds: 2^22 sounds, banks of 64 MiB, a .fat of 2^22 entries.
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
    1, ubistream_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- UBISTREAM 2 and UBIDATSTREAM 1 ---- */

#define U2_MAP_ENTRY 52u
#define U2_HDR 0x58u
#define U2_EV 0x48u
#define U2_ALIGN 2048u
#define U2_MAX_BANK (64u << 20)

static uint64_t al2(uint64_t x) { return (x + U2_ALIGN - 1) / U2_ALIGN * U2_ALIGN; }

/* external sounds of version 0x00160002 headers hd[0, n) (88 bytes each), names in section X sx[0, sxs), into E, each
 * with the identity `ident` and the bank sequence `seq` (UBIDATSTREAM's language grouping; 0 for a map) */
typedef struct ext2 { uint64_t at, n; uint32_t kind, ident, seq, k; char name[41]; } ext2;
typedef struct ext2v { ext2 *v; size_t n, cap; } ext2v;

static int push2(ext2v *E, const ext2 *e)
{
    if (E->n == E->cap) {
        if (E->n >= VG_MAX_MEMBERS * 4ull) return VG_ERR;
        size_t cap = E->cap ? E->cap * 2 : 256;
        ext2 *v = realloc(E->v, cap * sizeof *v);
        if (!v) return VG_ERR;
        E->v = v;
        E->cap = cap;
    }
    E->v[E->n++] = *e;
    return VG_OK;
}

enum { K_IMA = 0, K_PCM = 1, K_ADP = 3, K_LYR = 0x100, K_SND = 0x101 };
static const char *kname2(uint32_t k) { return k == K_IMA ? "ima" : k == K_PCM ? "pcm" : k == K_ADP ? "adp" : k == K_LYR ? "lyr" : "snd"; }

static int externals2(const unsigned char *hd, uint64_t n, const unsigned char *sx, uint64_t sxs, uint32_t ident, uint32_t seq, ext2v *E)
{
    for (uint64_t i = 0; i < n; ++i) {
        const unsigned char *r = hd + i * U2_HDR;
        const uint32_t type = le32(r + 4);
        uint32_t xn;
        ext2 x;
        memset(&x, 0, sizeof x);
        if (type == 1 && (le32(r + 0x20) & 8)) {
            x.at = le32(r + 0x10); x.n = le32(r + 0x08); xn = le32(r + 0x4C);
            const uint32_t st = le32(r + 0x48);
            x.kind = st == 0 || st == 1 || st == 3 ? st : K_SND;
        } else if (type == 6) {
            x.at = le32(r + 0x34); x.n = le32(r + 0x2C); xn = le32(r + 0x3C);
            x.kind = K_LYR;
        } else continue;
        if (xn >= sxs) continue;   /* (no stream file named: not an external sound) */
        size_t j = 0;
        for (; j < 40 && xn + j < sxs && sx[xn + j]; ++j) x.name[j] = (char)(sx[xn + j] >= 'A' && sx[xn + j] <= 'Z' ? sx[xn + j] + 32 : sx[xn + j]);
        x.name[j] = 0;
        if (!j) continue;
        x.ident = ident; x.seq = seq;
        if (push2(E, &x) != VG_OK) return VG_ERR;
    }
    return VG_OK;
}

/* every external sound of a version 0x00160002 map file into E */
static int map16_externals(const vg_reader *m, ext2v *E, char *err, size_t errlen)
{
    unsigned char h[12];
    if (rd(m, 0, h, 12) != VG_OK || le32(h) != 0x00160002u) { seterr(err, errlen, "ubistream", "the side input is not a version 0x00160002 sound map"); return VG_ERR; }
    const uint64_t T = le32(h + 4);
    const uint32_t M = le32(h + 8);
    if (M == 0 || M > US_MAX_MAPS || T < 12 || T > m->size || 8 + (uint64_t)M * U2_MAP_ENTRY > m->size - T) { seterr(err, errlen, "ubistream", "the side input's %u maps do not fit", M); return VG_ERR; }
    unsigned char *tab = malloc(8 + (size_t)M * U2_MAP_ENTRY), *hd = NULL, *sx = NULL;
    int rc = VG_ERR;
    if (!tab || rd(m, T, tab, 8 + (size_t)M * U2_MAP_ENTRY) != VG_OK) { seterr(err, errlen, "ubistream", "the side input's map table does not read"); goto done; }
    for (uint32_t k = 0; k < M; ++k) {
        const unsigned char *e = tab + 8 + (size_t)k * U2_MAP_ENTRY;
        const uint64_t mo = le32(e), ms = le32(e + 4);
        unsigned char mh[44];
        if (ms < 44 || mo < T + 8 + (uint64_t)M * U2_MAP_ENTRY || mo > m->size || ms > m->size - mo || rd(m, mo, mh, 44) != VG_OK) { seterr(err, errlen, "ubistream", "the side input's map %u is not inside it", k); goto done; }
        const uint64_t s2o = le32(mh + 12), s2n = le32(mh + 16), xb = le32(mh + 20), sxo = le32(mh + 36), sxs = le32(mh + 40);
        if (s2n > US_MAX_HDRS || s2o > ms || s2n * U2_HDR > ms - s2o) { seterr(err, errlen, "ubistream", "the side input's map %u has sound headers outside it", k); goto done; }
        if (xb > ms || sxo > ms - xb || sxs > ms - xb - sxo) { seterr(err, errlen, "ubistream", "the side input's map %u has its section X outside it", k); goto done; }
        free(hd); free(sx);
        hd = malloc(s2n ? (size_t)(s2n * U2_HDR) : 1);
        sx = malloc(sxs ? (size_t)sxs : 1);
        if (!hd || !sx || rd(m, mo + s2o, hd, (size_t)(s2n * U2_HDR)) != VG_OK || rd(m, mo + xb + sxo, sx, (size_t)sxs) != VG_OK) { seterr(err, errlen, "ubistream", "the side input's map %u does not read", k); goto done; }
        if (externals2(hd, s2n, sx, sxs, 0, 0, E) != VG_OK) { seterr(err, errlen, "ubistream", "too many sounds, or out of memory"); goto done; }
    }
    rc = VG_OK;
done:
    free(tab); free(hd); free(sx);
    return rc;
}

static int by_name_k_at(const void *a, const void *b)
{
    const ext2 *x = a, *y = b;
    int c = strcmp(x->name, y->name);
    if (c) return c;
    if (x->k != y->k) return x->k < y->k ? -1 : 1;
    if (x->at != y->at) return x->at < y->at ? -1 : 1;
    if (x->n != y->n) return x->n < y->n ? -1 : 1;
    return x->kind < y->kind ? -1 : x->kind > y->kind;
}

/* whether the sounds v[0, n) (sorted, duplicates included) fill a file of `size` bytes on 2,048-byte boundaries */
static int tiles2(const ext2 *v, size_t n, uint64_t size)
{
    uint64_t end = 0;
    for (size_t i = 0; i < n; ++i) {
        if (i && v[i].at == v[i - 1].at && v[i].n == v[i - 1].n) continue;   /* (one sound, named again) */
        if (v[i].at != al2(end) || v[i].n == 0 || v[i].n > size || v[i].at > size - v[i].n) return 0;
        end = v[i].at + v[i].n;
    }
    return n > 0 && al2(end) == size;
}

/* the pad bytes after the sounds v[0, n) (sorted; they fill c): their count, or -1 when one is not zero (or does not read) */
static int64_t zero_pads(const vg_reader *c, const ext2 *v, size_t n)
{
    unsigned char buf[U2_ALIGN];
    int64_t tot = 0;
    for (size_t i = 0; i < n; ++i) {
        if (i && v[i].at == v[i - 1].at && v[i].n == v[i - 1].n) continue;
        const uint64_t end = v[i].at + v[i].n, to = al2(end) < c->size ? al2(end) : c->size;
        if (to <= end) continue;
        if (rd(c, end, buf, (size_t)(to - end)) != VG_OK) return -1;
        for (uint64_t k = 0; k < to - end; ++k) if (buf[k]) return -1;
        tot += (int64_t)(to - end);
    }
    return tot;
}

static int same_ranges(const ext2 *E, size_t a, size_t an, size_t b, size_t bn)
{
    const size_t ae = a + an, be = b + bn;
    while (a < ae || b < be) {
        if (a >= ae || b >= be || E[a].at != E[b].at || E[a].n != E[b].n) return 0;
        uint64_t at = E[a].at, n = E[a].n;
        while (a < ae && E[a].at == at && E[a].n == n) ++a;
        while (b < be && E[b].at == at && E[b].n == n) ++b;
    }
    return 1;
}

/* the container's sounds out of E: the (name, k) group whose sounds fill it on 2,048-byte boundaries with pads of zeros.
 * Several stream files of one size can have sounds that fill it (Double Agent's ambient files: four loops of nearly one
 * length); with zero pads, the group with the most pad bytes is the container's (another group would take the zeros
 * after a sound for part of it), and two groups with other ranges and as many pad bytes are refused as ambiguous.
 * Their count (distinct), or -1 with err set */
static long pick2(const vg_reader *c, ext2v *E, const char *who, ext2 **out, char *err, size_t errlen)
{
    *out = NULL;
    qsort(E->v, E->n, sizeof *E->v, by_name_k_at);
    size_t pick = SIZE_MAX, pickn = 0, fills = 0;
    int64_t best = -1;
    int tie = 0;
    char tiename[41] = "";
    for (size_t i = 0; i < E->n;) {
        size_t j = i;
        while (j < E->n && E->v[j].k == E->v[i].k && !strcmp(E->v[j].name, E->v[i].name)) ++j;
        if (tiles2(E->v + i, j - i, c->size)) {
            ++fills;
            const int64_t z = zero_pads(c, E->v + i, j - i);
            if (z >= 0) {
                if (z > best) { best = z; pick = i; pickn = j - i; tie = 0; }
                else if (z == best && !same_ranges(E->v, pick, pickn, i, j - i)) { tie = 1; memcpy(tiename, E->v[i].name, sizeof tiename); }
            }
        }
        i = j;
    }
    if (pick == SIZE_MAX) {
        if (fills) seterr(err, errlen, who, "the sounds that fill this file of %llu bytes leave pads that are not zeros", (unsigned long long)c->size);
        else seterr(err, errlen, who, "no stream file the %s has sounds that fill this file of %llu bytes", strcmp(who, "ubistream") ? "banks name" : "map names", (unsigned long long)c->size);
        return -1;
    }
    if (tie) { seterr(err, errlen, who, "the sounds of \"%s\" (%u) and of \"%s\" both fill this file, with as many pad bytes", E->v[pick].name, E->v[pick].k, tiename); return -1; }
    ext2 *o = malloc(pickn * sizeof *o);
    if (!o) { seterr(err, errlen, who, "out of memory"); return -1; }
    size_t k = 0;
    for (size_t i = pick; i < pick + pickn; ++i)
        if (!k || E->v[i].at != o[k - 1].at || E->v[i].n != o[k - 1].n) o[k++] = E->v[i];
    if (k > VG_MAX_MEMBERS) { free(o); seterr(err, errlen, who, "too many sounds"); return -1; }
    *out = o;
    return (long)k;
}

static int emit2(const ext2 *s, long n, vg_member_fn fn, void *user)
{
    int r = VG_OK;
    for (long i = 0; i < n && r == VG_OK; ++i) {
        char nm[32];
        snprintf(nm, sizeof nm, "%08llx.%s", (unsigned long long)s[i].at, kname2(s[i].kind));
        vg_extent x = { s[i].at, s[i].n };
        vg_member m = { nm, s[i].n, VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
        r = fn(user, &m);
    }
    return r == VG_STOP ? VG_OK : r;
}

static int ubistream2_recognise(const vg_reader *c) { return ubistream_recognise(c); }

static int ubistream2_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char h[4];
    if (rd(&sides[0], 0, h, 4) != VG_OK) { seterr(err, errlen, "ubistream", "the side input is too short"); return VG_ERR; }
    if (le32(h) == 7) return ubistream_list(c, sides, fn, user, err, errlen);
    if (le32(h) != 0x00160002u) { seterr(err, errlen, "ubistream", "the side input is neither a version 7 nor a version 0x00160002 sound map"); return VG_ERR; }
    if (c->size < U2_ALIGN || c->size % U2_ALIGN) { seterr(err, errlen, "ubistream", "a file of %llu bytes is not one of 2,048-byte sounds", (unsigned long long)c->size); return VG_ERR; }
    ext2v E;
    memset(&E, 0, sizeof E);
    if (map16_externals(&sides[0], &E, err, errlen) != VG_OK) { free(E.v); return VG_ERR; }
    ext2 *s;
    const long n = pick2(c, &E, "ubistream", &s, err, errlen);
    free(E.v);
    if (n < 0) return VG_ERR;
    int r = emit2(s, n, fn, user);
    free(s);
    return r;
}

const vg_plugin vg_plugin_ubistream2 = {
    VG_PLUGIN_ABI,
    "UBISTREAM",
    2,
    "Ubisoft stream banks of raw sounds with one side input, the sound map that names them: Splinter Cell's .SS0 and "
    ".LS0 (a version 7 map, as version 1) and Splinter Cell: Double Agent's Xbox .SS2 and .LS2 (MAPS.SM2, MAPS.LM2): "
    "every sound by its offset, listed",
    ubistream2_recognise,
    NULL, NULL, NULL, NULL, NULL, NULL,
    1, ubistream2_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

typedef struct fent { uint64_t off, n; uint32_t idx; } fent;
static int by_foff(const void *a, const void *b)
{
    const fent *x = a, *y = b;
    if (x->off != y->off) return x->off < y->off ? -1 : 1;
    return x->idx < y->idx ? -1 : x->idx > y->idx;
}
static int by_name_ident_seq(const void *a, const void *b)
{
    const ext2 *x = a, *y = b;
    int c = strcmp(x->name, y->name);
    if (c) return c;
    if (x->ident != y->ident) return x->ident < y->ident ? -1 : 1;
    if (x->seq != y->seq) return x->seq < y->seq ? -1 : 1;
    if (x->at != y->at) return x->at < y->at ? -1 : 1;
    return x->n < y->n ? -1 : x->n > y->n;
}

/* every external sound of every whole version 0x00150000 bank of the DAT2 archive (dat, fat) into E, with k set */
static int dat_externals(const vg_reader *dat, const vg_reader *fat, ext2v *E, char *err, size_t errlen)
{
    unsigned char h[28];
    if (fat->size < 8 || rd(fat, 0, h, 8) != VG_OK || memcmp(h, "DAT2", 4)) { seterr(err, errlen, "ubidatstream", "side input 2 is not a DAT2 index"); return VG_ERR; }
    const uint64_t N = le32(h + 4);
    if (N > VG_MAX_MEMBERS || fat->size != 8 + N * 12) { seterr(err, errlen, "ubidatstream", "side input 2's %llu entries do not fill it", (unsigned long long)N); return VG_ERR; }
    unsigned char *t = malloc(N ? (size_t)N * 12 : 1), *b = NULL;
    fent *f = malloc(N ? (size_t)N * sizeof *f : 1);
    int rc = VG_ERR;
    if (!t || !f || rd(fat, 8, t, (size_t)N * 12) != VG_OK) { seterr(err, errlen, "ubidatstream", "side input 2 does not read"); goto done; }
    for (uint64_t i = 0; i < N; ++i) {
        f[i].off = le32(t + i * 12); f[i].n = le32(t + i * 12 + 4); f[i].idx = (uint32_t)i;
        if (f[i].off > dat->size || f[i].n > dat->size - f[i].off) { seterr(err, errlen, "ubidatstream", "side input 2's entry %llu lies past side input 1", (unsigned long long)i); goto done; }
    }
    qsort(f, (size_t)N, sizeof *f, by_foff);
    uint32_t seq = 0;
    for (uint64_t i = 0; i < N; ++i) {
        if (f[i].n < 28 || f[i].n > U2_MAX_BANK) continue;
        if (rd(dat, f[i].off, h, 28) != VG_OK) { seterr(err, errlen, "ubidatstream", "side input 1 does not read"); goto done; }
        if (le32(h) != 0x00150000u) continue;
        const uint64_t s1n = le32(h + 4), s2n = le32(h + 8), s3n = le32(h + 12), sxs = le32(h + 16);
        if (s1n > US_MAX_HDRS || s2n > US_MAX_HDRS || s3n > 16 || sxs > U2_MAX_BANK) continue;
        const uint64_t s2o = 28 + s1n * U2_EV, sxo = s2o + s2n * U2_HDR, s3o = sxo + sxs, data = s3o + s3n * 8;
        if (data > f[i].n || s2n == 0) continue;
        free(b);
        b = malloc((size_t)(data - s2o));
        if (!b) { seterr(err, errlen, "ubidatstream", "out of memory"); goto done; }
        if (rd(dat, f[i].off + s2o, b, (size_t)(data - s2o)) != VG_OK) { seterr(err, errlen, "ubidatstream", "side input 1 does not read"); goto done; }
        uint64_t end = data;
        for (uint64_t g = 0; g < s3n; ++g) end += le32(b + (s3o - s2o) + g * 8 + 4);
        if (end != f[i].n) continue;   /* (not a whole bank: another kind of member) */
        if (externals2(b, s2n, b + (sxo - s2o), sxs, le32(b) >> 16, seq++, E) != VG_OK) { seterr(err, errlen, "ubidatstream", "too many sounds, or out of memory"); goto done; }
    }
    /* k: among the banks of one identity naming one stream file, the place of this sound's bank in the .dat's order */
    qsort(E->v, E->n, sizeof *E->v, by_name_ident_seq);
    for (size_t i = 0; i < E->n;) {
        size_t j = i;
        uint32_t k = 0;
        while (j < E->n && E->v[j].ident == E->v[i].ident && !strcmp(E->v[j].name, E->v[i].name)) {
            if (j > i && E->v[j].seq != E->v[j - 1].seq) ++k;
            E->v[j++].k = k;
        }
        i = j;
    }
    rc = VG_OK;
done:
    free(t); free(f); free(b);
    return rc;
}

static int ubidatstream_recognise(const vg_reader *c) { (void)c; return 0; }   /* (never by its bytes alone: see the top) */

static int ubidatstream_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (c->size < U2_ALIGN || c->size % U2_ALIGN) { seterr(err, errlen, "ubidatstream", "a file of %llu bytes is not one of 2,048-byte sounds", (unsigned long long)c->size); return VG_ERR; }
    ext2v E;
    memset(&E, 0, sizeof E);
    if (dat_externals(&sides[0], &sides[1], &E, err, errlen) != VG_OK) { free(E.v); return VG_ERR; }
    ext2 *s;
    const long n = pick2(c, &E, "ubidatstream", &s, err, errlen);
    free(E.v);
    if (n < 0) return VG_ERR;
    int r = emit2(s, n, fn, user);
    free(s);
    return r;
}

const vg_plugin vg_plugin_ubidatstream = {
    VG_PLUGIN_ABI,
    "UBIDATSTREAM",
    1,
    "Ubisoft stream banks of raw sounds indexed by the sound banks of a DAT2 archive (Far Cry Instincts' Xbox .SS2 and "
    ".LS2; side inputs: DVDsound.dat and DVDsound.fat): every sound by its offset, listed",
    ubidatstream_recognise,
    NULL, NULL, NULL, NULL, NULL, NULL,
    2, ubidatstream_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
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
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- UBILAYERS 2: version 7 heads ---- */

/* every stream of a file of version 7 layered streams into *out (offset, size pairs); their count, or -1 with err set */
static long layers7_walk(const vg_reader *c, uint64_t **out, char *err, size_t errlen)
{
    *out = NULL;
    uint64_t *v = NULL;
    size_t n = 0, cap = 0;
    uint32_t layers = 0;
    for (uint64_t p = 0; p < c->size;) {
        unsigned char h[16];
        if (c->size - p < 16 || rd(c, p, h, 16) != VG_OK) { seterr(err, errlen, "ubilayers", "%llu bytes after the stream ending at %llu", (unsigned long long)(c->size - p), (unsigned long long)p); goto fail; }
        const uint64_t L = le32(h + 12);
        if (le32(h) != 7 || le32(h + 8) == 0 || le32(h + 8) > UL_MAX_LAYERS || L < 16 || L > c->size - p) { seterr(err, errlen, "ubilayers", "no version 7 layered stream's head at %llu", (unsigned long long)p); goto fail; }
        if (n == 0) layers = le32(h + 8);
        else if (le32(h + 8) != layers) { seterr(err, errlen, "ubilayers", "the stream at %llu is not of the first one's layers", (unsigned long long)p); goto fail; }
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
        const uint64_t next = al2(p + L);
        if (next >= c->size) {
            if (next != c->size) { seterr(err, errlen, "ubilayers", "the last stream ends at %llu, not on the file's 2,048-byte end", (unsigned long long)(p + L)); goto fail; }
            break;
        }
        p = next;
    }
    *out = v;
    return (long)n;
fail:
    free(v);
    return -1;
}

static int ubilayers2_recognise(const vg_reader *c)
{
    unsigned char h[4];
    if (c->size < 16 || rd(c, 0, h, 4) != VG_OK) return 0;
    if (le32(h) == 2) return ubilayers_recognise(c);
    if (le32(h) != 7 || c->size % U2_ALIGN) return 0;
    uint64_t *v;
    const long n = layers7_walk(c, &v, NULL, 0);
    free(v);
    return n >= 2;
}

static int ubilayers2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char h[4];
    if (c->size < 16 || rd(c, 0, h, 4) != VG_OK) { seterr(err, errlen, "ubilayers", "too short"); return VG_ERR; }
    if (le32(h) == 2) return ubilayers_list(c, fn, user, err, errlen);
    uint64_t *v;
    const long n = layers7_walk(c, &v, err, errlen);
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

const vg_plugin vg_plugin_ubilayers2 = {
    VG_PLUGIN_ABI,
    "UBILAYERS",
    2,
    "Ubisoft layered streams back to back (Splinter Cell's STREAM.SS0, as version 1; Far Cry Instincts' two-stream "
    "ME_*_S.SS2, head version 7): every stream by its offset, listed",
    ubilayers2_recognise,
    ubilayers2_list,
    NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
