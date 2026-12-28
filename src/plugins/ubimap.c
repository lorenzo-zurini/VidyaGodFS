/* ubimap.c - the UBIMAP format plugin, versions 1 and 2 (vgplugin.h): Ubisoft's sound MAPS of the Splinter Cell era (the
 * "DARE" sound engine's version 7: Splinter Cell's Sounds/MAPS.SM0 and Sounds/<language>/MAPS.LM0, and the Enhanced SC
 * mod's per-level copies). A listed-only format: every sound's data is one range of the file, so list gives
 * VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the real files, with vgmstream's ubi_sb.c as the map of the fields). The file is
 * 7 (the version), a flag word (12 in every file seen), the number of maps M, then M map entries of 48 bytes: a kind (0;
 * 1 for the "fix" map), 0, the map's offset and size, and its name (32 bytes, NUL-terminated, garbage after the NUL).
 * Each map is a bank header at its offset: 0, then five pairs (offset from the map, count) and (offset, size): section 1
 * (88-byte events), section 2 (128-byte sound headers), section 3 (the stream tables) and section X (extra data). After
 * the map's header (offset + size) come its sounds' data GROUPS, back to back: the codec groups of vgmstream, group 0
 * for PCM (stream type 1) and group 1 for every other stream type (Splinter Cell's IMA ADPCM, type 4, and the menu's
 * Ubi ADPCM, type 2). A section-3 entry is 20 bytes: a word (FFFFFFFF), the offset (from section 3) and count of a table
 * of 8-byte PAIRS (a header's index in its low 14 bits, flags above; the sound's offset in its group), and the offset
 * and count of a table of 16-byte GROUPS (the group's id, its size twice, its offset in the file). A sound header
 * (type 1 at +4, "audio") gives the data's size at +0x0C, the external flag at +0x28 (1: the data is in a stream file
 * beside the map, .SS0/.LS0: no pair names it), the stream type at +0x4C and the sound's name at +0x50 (40 bytes,
 * "GENWHI_4.wav"). The data is the sound as the game plays it, with no RIFF header; between sounds, 0 to 3 bytes pad
 * to 4 (not zeros: they stay in the container).
 *
 * MEMBERS: every pair's sound, "<map name>/<sound name>" (arcnames.h: '\' and '/' in a name separate folders, a repeated
 * path gets "~2"), its range the sound's size at the group's offset plus the pair's offset. A pair whose offset is
 * FFFFFFFF names no data and is skipped. Everything else (the map table, the map headers, the pads) stays in the
 * container. The sounds are raw PCM or ADPCM stretches named as the game names them (".wav", ".ima", ".adp").
 *
 * Recognised: version 7, 1 to 4096 maps whose entries fit, every map's header and sections inside the map and the file,
 * every pair naming a sound header of type 1 and a group of its section-3 entry, every sound inside its group, at least
 * one sound. Bounds: 4096 maps, 65536 sound headers and pairs a map, 16 groups a section-3 entry, 16 MiB of
 * stream tables a map, 2^22 members.
 *
 * VERSION 2 (arc-ubixbox, 12-24) lists every file version 1 lists exactly as version 1 does, and two newer layouts of the
 * Xbox games of the same engine, which keep no sound names (members are named by the sound header's id):
 *
 * - THE MAP FILE OF VERSION 0x00160002 (Splinter Cell: Double Agent's Xbox Sounds/MAPS.SM2; its <language>/MAPS.LM2
 *   holds only external sounds, so it lists nothing and stays plain: an index of the .LS2 files, which UBISTREAM 2
 *   reads as its side input). The file is 0x00160002, the map table's offset T (0x800), the map count M; at T the words
 *   1 and 0, then M entries of 52 bytes: the map's offset and header size, its name (44 bytes, NUL-terminated). A map's
 *   header is 11 words: 0, then section 1 (offset from the map, count; 72-byte entries), section 2 (offset, count;
 *   88-byte headers), the base B of section X (from the map), a 0 (no section 4 in any real file), section 3 (offset,
 *   count; 20-byte entries as version 1's), section X (offset from B, size). A section-3 entry's pair table (8 bytes: a
 *   header index in the low 30 bits, flags above; the sound's offset in its group) and group table (16 bytes: the
 *   group's id, its size padded to 2,048, its size used, its offset in the file) are read as version 1 reads them. An
 *   audio header (type 1 at +4) gives the sound's size at +0x08, its offset in a stream file at +0x10, flags at +0x20
 *   (bit 3: the data is in a stream file, an external sound, never named by a pair), the stream type at +0x48 (0 Xbox
 *   IMA ADPCM, 1 PCM, 3 Ubi ADPCM) and the offset in section X of its stream file's name at +0x4C. A pair's sound is in
 *   group 0 when its stream type is 0, else in group 1. The groups follow the map's header (padded to 2,048), and the
 *   next map follows the last group. MEMBERS: "<map name>/<header id, 8 hex>.<ima|pcm|adp|snd>", one per distinct range
 *   of a map; the pads and headers stay in the file.
 * - THE BANK FILE OF VERSION 0x00150000 (Far Cry Instincts' Xbox banks, the members of its DVDsound.dat, DUNIA 2): 
 *   0x00150000, the counts of sections 1, 2 and 3, the size of section X, two words FFFFFFFF; then section 1 (72-byte
 *   entries), section 2 (88-byte headers as the map file's), section X, section 3 (8 bytes an entry: a group's id and
 *   size), and the groups' data back to back to the file's end exactly. An internal audio header's sound is its size
 *   (+0x08) at its offset (+0x10) in the group its stream type selects (as above). MEMBERS: "<header id, 8 hex>.<kind>".
 *   A bank with no internal sound (most of them: they index the stream files) is refused: an index stays plain.
 *
 * Recognised (version 2): version 7 as version 1; 0x00160002 with 1 to 4096 maps, every map, section and table inside
 * its map and the file, every pair naming an internal audio header and a group of its entry, every group after its
 * map's header inside the file, every sound inside its group, at least one sound; 0x00150000 with the sections and the
 * groups reaching the file's end exactly, every internal sound inside its group, at least one.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UM_MAX_MAPS 4096u
#define UM_MAX_HDRS 65536u
#define UM_MAX_GROUPS 16u
#define UM_MAP_ENTRY 0x30u
#define UM_HDR 0x80u
#define UM_MAX_S3 (16u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "ubimap: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    if (at > c->size || n > c->size - at) return VG_ERR;
    return n ? c->read(c->ctx, at, buf, n) : VG_OK;
}

typedef struct snd { uint64_t at, n; char name[32 + 1 + 40 + 1]; } snd;
typedef struct sndv { snd *v; size_t n, cap; } sndv;

static int push(sndv *S, const snd *s)
{
    if (S->n == S->cap) {
        if (S->n >= VG_MAX_MEMBERS) return VG_ERR;
        size_t cap = S->cap ? S->cap * 2 : 256;
        snd *v = realloc(S->v, cap * sizeof *v);
        if (!v) return VG_ERR;
        S->v = v;
        S->cap = cap;
    }
    S->v[S->n++] = *s;
    return VG_OK;
}

/* the NUL-terminated name in p[0, cap) (its bytes before the NUL; the whole field when there is none) */
static size_t cname(const unsigned char *p, size_t cap)
{
    size_t k = 0;
    while (k < cap && p[k]) ++k;
    return k;
}

/* every sound of a version 7 map into S. VG_OK, or VG_ERR with err set */
static int walk7(const vg_reader *c, sndv *S, char *err, size_t errlen)
{
    unsigned char h[12];
    memset(S, 0, sizeof *S);
    if (rd(c, 0, h, 12) != VG_OK || le32(h) != 7) { seterr(err, errlen, "not a version 7 sound map"); return VG_ERR; }
    const uint32_t M = le32(h + 8);
    if (M == 0 || M > UM_MAX_MAPS || 12ull + (uint64_t)M * UM_MAP_ENTRY > c->size) { seterr(err, errlen, "%u maps that do not fit", M); return VG_ERR; }
    unsigned char *tab = malloc((size_t)M * UM_MAP_ENTRY);
    unsigned char *hdrs = NULL, *s3 = NULL;
    int rc = VG_ERR;
    if (!tab) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    if (rd(c, 12, tab, (size_t)M * UM_MAP_ENTRY) != VG_OK) { seterr(err, errlen, "the map table does not read"); goto done; }
    for (uint32_t m = 0; m < M; ++m) {
        const unsigned char *e = tab + (size_t)m * UM_MAP_ENTRY;
        const uint64_t mo = le32(e + 8), ms = le32(e + 12);
        if (ms < 36 || mo < 12ull + (uint64_t)M * UM_MAP_ENTRY || mo > c->size || ms > c->size - mo) { seterr(err, errlen, "map %u (%llu bytes at %llu) is not inside the file", m, (unsigned long long)ms, (unsigned long long)mo); goto done; }
        unsigned char mh[36];
        if (rd(c, mo, mh, 36) != VG_OK) { seterr(err, errlen, "map %u's header does not read", m); goto done; }
        const uint64_t s2o = le32(mh + 12), s2n = le32(mh + 16), s3o = le32(mh + 20), s3n = le32(mh + 24);
        if (s2n > UM_MAX_HDRS || s2o > ms || s2n * UM_HDR > ms - s2o) { seterr(err, errlen, "map %u's %llu sound headers are not inside it", m, (unsigned long long)s2n); goto done; }
        if (s3n == 0 || s3n > UM_MAX_GROUPS || s3o > ms || s3n * 20 > ms - s3o) { seterr(err, errlen, "map %u's %llu stream tables are not inside it", m, (unsigned long long)s3n); goto done; }
        const uint64_t s3len = ms - s3o;   /* (section 3 to the map's end: its tables lie there) */
        if (s3len > UM_MAX_S3) { seterr(err, errlen, "map %u's stream tables span %llu bytes", m, (unsigned long long)s3len); goto done; }
        free(hdrs); free(s3);
        hdrs = malloc(s2n ? (size_t)(s2n * UM_HDR) : 1);
        s3 = malloc((size_t)s3len);
        if (!hdrs || !s3) { seterr(err, errlen, "out of memory"); goto done; }
        if (rd(c, mo + s2o, hdrs, (size_t)(s2n * UM_HDR)) != VG_OK || rd(c, mo + s3o, s3, (size_t)s3len) != VG_OK) { seterr(err, errlen, "map %u's sections do not read", m); goto done; }
        char mname[33];
        const size_t mn = cname(e + 16, 32);
        memcpy(mname, e + 16, mn);
        mname[mn] = 0;
        if (mn == 0 || memchr(mname, '/', mn) || memchr(mname, '\\', mn)) snprintf(mname, sizeof mname, "map%u", m);
        for (uint64_t k = 0; k < s3n; ++k) {
            const unsigned char *q = s3 + k * 20;
            const uint64_t to = le32(q + 4), tn = le32(q + 8), go = le32(q + 12), gn = le32(q + 16);
            if (tn > UM_MAX_HDRS || to > s3len || tn * 8 > s3len - to) { seterr(err, errlen, "map %u's pair table is not inside it", m); goto done; }
            if (gn > UM_MAX_GROUPS || go > s3len || gn * 16 > s3len - go) { seterr(err, errlen, "map %u's group table is not inside it", m); goto done; }
            uint64_t gat[2] = { 0, 0 }, gsz[2] = { 0, 0 };
            int have[2] = { 0, 0 };
            for (uint64_t g = 0; g < gn; ++g) {
                const unsigned char *gp = s3 + go + g * 16;
                const uint32_t id = le32(gp);
                const uint64_t sz = le32(gp + 4), at = le32(gp + 12);
                if (id > 1 || have[id]) { seterr(err, errlen, "map %u names group %u twice or a group past 1", m, id); goto done; }
                if (at < mo + ms || at > c->size || sz > c->size - at) { seterr(err, errlen, "map %u's group %u (%llu bytes at %llu) is not after its header inside the file", m, id, (unsigned long long)sz, (unsigned long long)at); goto done; }
                have[id] = 1; gat[id] = at; gsz[id] = sz;
            }
            for (uint64_t j = 0; j < tn; ++j) {
                const unsigned char *pp = s3 + to + j * 8;
                const uint32_t idx = le32(pp) & 0x3FFFu, off = le32(pp + 4);
                if (off == 0xFFFFFFFFu) continue;
                if (idx >= s2n) { seterr(err, errlen, "map %u's pair %llu names header %u of %llu", m, (unsigned long long)j, idx, (unsigned long long)s2n); goto done; }
                const unsigned char *r = hdrs + (size_t)idx * UM_HDR;
                if (le32(r + 4) != 1) { seterr(err, errlen, "map %u's pair %llu names header %u, which is not a sound's", m, (unsigned long long)j, idx); goto done; }
                const uint64_t n = le32(r + 12);
                const int g = le32(r + 0x4C) != 1;
                if (!have[g]) { seterr(err, errlen, "map %u's sound %u is in group %d, which the map does not have", m, idx, g); goto done; }
                if (off > gsz[g] || n > gsz[g] - off) { seterr(err, errlen, "map %u's sound %u (%llu bytes at %u) runs past its group", m, idx, (unsigned long long)n, off); goto done; }
                snd s;
                s.at = gat[g] + off;
                s.n = n;
                const size_t sn = cname(r + 0x50, 40);
                if (sn == 0) snprintf(s.name, sizeof s.name, "%s/%u.snd", mname, idx);
                else { memcpy(s.name, mname, strlen(mname)); s.name[strlen(mname)] = '/'; memcpy(s.name + strlen(mname) + 1, r + 0x50, sn); s.name[strlen(mname) + 1 + sn] = 0; }
                if (push(S, &s) != VG_OK) { seterr(err, errlen, "too many sounds, or out of memory"); goto done; }
            }
        }
    }
    if (S->n == 0) { seterr(err, errlen, "no sound"); goto done; }
    rc = VG_OK;
done:
    free(tab); free(hdrs); free(s3);
    if (rc != VG_OK) { free(S->v); memset(S, 0, sizeof *S); }
    return rc;
}

/* ---- version 2's layouts ---- */

#define U2_MAP_ENTRY 52u
#define U2_HDR 0x58u
#define U2_EV 0x48u

static const char *kind2(uint32_t stype) { return stype == 0 ? "ima" : stype == 1 ? "pcm" : stype == 3 ? "adp" : "snd"; }

static int by_at(const void *a, const void *b)
{
    const snd *x = a, *y = b;
    if (x->at != y->at) return x->at < y->at ? -1 : 1;
    if (x->n != y->n) return x->n < y->n ? -1 : 1;
    return strcmp(x->name, y->name);
}

/* S[from, S->n): one map's sounds, sorted by offset; a range named again is listed once (under its smallest name) */
static void dedupe(sndv *S, size_t from)
{
    size_t n = S->n - from;
    if (n < 2) return;
    qsort(S->v + from, n, sizeof *S->v, by_at);
    size_t k = from + 1;
    for (size_t i = from + 1; i < S->n; ++i)
        if (S->v[i].at != S->v[k - 1].at || S->v[i].n != S->v[k - 1].n) S->v[k++] = S->v[i];
    S->n = k;
}

/* every internal sound of a version 0x00160002 map file into S */
static int walk16(const vg_reader *c, sndv *S, char *err, size_t errlen)
{
    unsigned char h[12];
    memset(S, 0, sizeof *S);
    if (rd(c, 0, h, 12) != VG_OK || le32(h) != 0x00160002u) { seterr(err, errlen, "not a version 0x00160002 sound map"); return VG_ERR; }
    const uint64_t T = le32(h + 4);
    const uint32_t M = le32(h + 8);
    if (M == 0 || M > UM_MAX_MAPS || T < 12 || T > c->size || 8 + (uint64_t)M * U2_MAP_ENTRY > c->size - T) { seterr(err, errlen, "%u maps at %llu that do not fit", M, (unsigned long long)T); return VG_ERR; }
    unsigned char *tab = malloc(8 + (size_t)M * U2_MAP_ENTRY), *hdrs = NULL, *s3 = NULL;
    int rc = VG_ERR;
    if (!tab) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    if (rd(c, T, tab, 8 + (size_t)M * U2_MAP_ENTRY) != VG_OK) { seterr(err, errlen, "the map table does not read"); goto done; }
    if (le32(tab) != 1 || le32(tab + 4) != 0) { seterr(err, errlen, "the map table's head is not 1, 0"); goto done; }
    const uint64_t tab_end = T + 8 + (uint64_t)M * U2_MAP_ENTRY;
    for (uint32_t m = 0; m < M; ++m) {
        const unsigned char *e = tab + 8 + (size_t)m * U2_MAP_ENTRY;
        const uint64_t mo = le32(e), ms = le32(e + 4);
        if (ms < 44 || mo < tab_end || mo > c->size || ms > c->size - mo) { seterr(err, errlen, "map %u (%llu bytes at %llu) is not inside the file", m, (unsigned long long)ms, (unsigned long long)mo); goto done; }
        unsigned char mh[44];
        if (rd(c, mo, mh, 44) != VG_OK) { seterr(err, errlen, "map %u's header does not read", m); goto done; }
        const uint64_t s1o = le32(mh + 4), s1n = le32(mh + 8), s2o = le32(mh + 12), s2n = le32(mh + 16), xb = le32(mh + 20);
        const uint64_t s3o = le32(mh + 28), s3n = le32(mh + 32), sxo = le32(mh + 36), sxs = le32(mh + 40);
        if (le32(mh) != 0 || s1o > ms || s1n > UM_MAX_HDRS || s1n * U2_EV > ms - s1o) { seterr(err, errlen, "map %u's events are not inside it", m); goto done; }
        if (s2n > UM_MAX_HDRS || s2o > ms || s2n * U2_HDR > ms - s2o) { seterr(err, errlen, "map %u's %llu sound headers are not inside it", m, (unsigned long long)s2n); goto done; }
        if (xb > ms || sxo > ms - xb || sxs > ms - xb - sxo) { seterr(err, errlen, "map %u's section X is not inside it", m); goto done; }
        if (s3n == 0 || s3n > UM_MAX_GROUPS || s3o > ms || s3n * 20 > ms - s3o) { seterr(err, errlen, "map %u's %llu stream tables are not inside it", m, (unsigned long long)s3n); goto done; }
        const uint64_t s3len = ms - s3o;
        if (s3len > UM_MAX_S3) { seterr(err, errlen, "map %u's stream tables span %llu bytes", m, (unsigned long long)s3len); goto done; }
        free(hdrs); free(s3);
        hdrs = malloc(s2n ? (size_t)(s2n * U2_HDR) : 1);
        s3 = malloc((size_t)s3len);
        if (!hdrs || !s3) { seterr(err, errlen, "out of memory"); goto done; }
        if (rd(c, mo + s2o, hdrs, (size_t)(s2n * U2_HDR)) != VG_OK || rd(c, mo + s3o, s3, (size_t)s3len) != VG_OK) { seterr(err, errlen, "map %u's sections do not read", m); goto done; }
        char mname[45];
        const size_t mn = cname(e + 8, 44);
        memcpy(mname, e + 8, mn);
        mname[mn] = 0;
        if (mn == 0 || memchr(mname, '/', mn) || memchr(mname, '\\', mn)) snprintf(mname, sizeof mname, "map%u", m);
        const size_t from = S->n;
        for (uint64_t k = 0; k < s3n; ++k) {
            const unsigned char *q = s3 + k * 20;
            const uint64_t to = le32(q + 4), tn = le32(q + 8), go = le32(q + 12), gn = le32(q + 16);
            if (tn > UM_MAX_HDRS || to > s3len || tn * 8 > s3len - to) { seterr(err, errlen, "map %u's pair table is not inside it", m); goto done; }
            if (gn > UM_MAX_GROUPS || go > s3len || gn * 16 > s3len - go) { seterr(err, errlen, "map %u's group table is not inside it", m); goto done; }
            uint64_t gat[2] = { 0, 0 }, gsz[2] = { 0, 0 };
            int have[2] = { 0, 0 };
            for (uint64_t g = 0; g < gn; ++g) {
                const unsigned char *gp = s3 + go + g * 16;
                const uint32_t id = le32(gp);
                const uint64_t sz = le32(gp + 4), used = le32(gp + 8), at = le32(gp + 12);
                if (id > 1 || have[id]) { seterr(err, errlen, "map %u names group %u twice or a group past 1", m, id); goto done; }
                if (used > sz || at < mo + ms || at > c->size || sz > c->size - at) { seterr(err, errlen, "map %u's group %u (%llu bytes at %llu) is not after its header inside the file", m, id, (unsigned long long)sz, (unsigned long long)at); goto done; }
                have[id] = 1; gat[id] = at; gsz[id] = used;
            }
            for (uint64_t j = 0; j < tn; ++j) {
                const unsigned char *pp = s3 + to + j * 8;
                const uint32_t idx = le32(pp) & 0x3FFFFFFFu, off = le32(pp + 4);
                if (idx >= s2n) { seterr(err, errlen, "map %u's pair %llu names header %u of %llu", m, (unsigned long long)j, idx, (unsigned long long)s2n); goto done; }
                const unsigned char *r = hdrs + (size_t)idx * U2_HDR;
                if (le32(r + 4) != 1 || (le32(r + 0x20) & 8)) { seterr(err, errlen, "map %u's pair %llu names header %u, which is not an internal sound's", m, (unsigned long long)j, idx); goto done; }
                const uint64_t n = le32(r + 8);
                const uint32_t st = le32(r + 0x48);
                const int g = st != 0;
                if (!have[g]) { seterr(err, errlen, "map %u's sound %u is in group %d, which the map does not have", m, idx, g); goto done; }
                if (off > gsz[g] || n > gsz[g] - off) { seterr(err, errlen, "map %u's sound %u (%llu bytes at %u) runs past its group", m, idx, (unsigned long long)n, off); goto done; }
                snd s;
                s.at = gat[g] + off;
                s.n = n;
                snprintf(s.name, sizeof s.name, "%s/%08x.%s", mname, le32(r), kind2(st));
                if (push(S, &s) != VG_OK) { seterr(err, errlen, "too many sounds, or out of memory"); goto done; }
            }
        }
        dedupe(S, from);
    }
    if (S->n == 0) { seterr(err, errlen, "no sound inside the file (every sound is in a stream file)"); goto done; }
    rc = VG_OK;
done:
    free(tab); free(hdrs); free(s3);
    if (rc != VG_OK) { free(S->v); memset(S, 0, sizeof *S); }
    return rc;
}

/* every internal sound of a version 0x00150000 bank file into S */
static int walk15(const vg_reader *c, sndv *S, char *err, size_t errlen)
{
    unsigned char h[28];
    memset(S, 0, sizeof *S);
    if (rd(c, 0, h, 28) != VG_OK || le32(h) != 0x00150000u) { seterr(err, errlen, "not a version 0x00150000 sound bank"); return VG_ERR; }
    const uint64_t s1n = le32(h + 4), s2n = le32(h + 8), s3n = le32(h + 12), sxs = le32(h + 16);
    if (s1n > UM_MAX_HDRS || s2n > UM_MAX_HDRS || s3n > UM_MAX_GROUPS || sxs > UM_MAX_S3) { seterr(err, errlen, "a bank of %llu, %llu and %llu entries", (unsigned long long)s1n, (unsigned long long)s2n, (unsigned long long)s3n); return VG_ERR; }
    const uint64_t s2o = 28 + s1n * U2_EV, s3o = s2o + s2n * U2_HDR + sxs, data = s3o + s3n * 8;
    if (data > c->size) { seterr(err, errlen, "the bank's sections run past it"); return VG_ERR; }
    unsigned char *hdrs = malloc(s2n ? (size_t)(s2n * U2_HDR) : 1), g8[UM_MAX_GROUPS * 8];
    int rc = VG_ERR;
    if (!hdrs) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    if (rd(c, s2o, hdrs, (size_t)(s2n * U2_HDR)) != VG_OK || rd(c, s3o, g8, (size_t)(s3n * 8)) != VG_OK) { seterr(err, errlen, "the bank's sections do not read"); goto done; }
    uint64_t gat[2] = { 0, 0 }, gsz[2] = { 0, 0 }, at = data;
    int have[2] = { 0, 0 };
    for (uint64_t g = 0; g < s3n; ++g) {
        const uint32_t id = le32(g8 + g * 8);
        const uint64_t sz = le32(g8 + g * 8 + 4);
        if (id > 1 || have[id]) { seterr(err, errlen, "the bank names group %u twice or a group past 1", id); goto done; }
        if (sz > c->size - at) { seterr(err, errlen, "the bank's group %u runs past it", id); goto done; }
        have[id] = 1; gat[id] = at; gsz[id] = sz;
        at += sz;
    }
    if (at != c->size) { seterr(err, errlen, "the bank's groups end at %llu, not at its end (%llu)", (unsigned long long)at, (unsigned long long)c->size); goto done; }
    for (uint64_t i = 0; i < s2n; ++i) {
        const unsigned char *r = hdrs + i * U2_HDR;
        if (le32(r + 4) != 1 || (le32(r + 0x20) & 8)) continue;
        const uint64_t n = le32(r + 8), off = le32(r + 0x10);
        const uint32_t st = le32(r + 0x48);
        const int g = st != 0;
        if (!have[g]) { seterr(err, errlen, "the bank's sound %llu is in group %d, which the bank does not have", (unsigned long long)i, g); goto done; }
        if (off > gsz[g] || n > gsz[g] - off) { seterr(err, errlen, "the bank's sound %llu (%llu bytes at %llu) runs past its group", (unsigned long long)i, (unsigned long long)n, (unsigned long long)off); goto done; }
        snd s;
        s.at = gat[g] + off;
        s.n = n;
        snprintf(s.name, sizeof s.name, "%08x.%s", le32(r), kind2(st));
        if (push(S, &s) != VG_OK) { seterr(err, errlen, "too many sounds, or out of memory"); goto done; }
    }
    dedupe(S, 0);
    if (S->n == 0) { seterr(err, errlen, "no sound inside the bank (an index of stream files)"); goto done; }
    rc = VG_OK;
done:
    free(hdrs);
    if (rc != VG_OK) { free(S->v); memset(S, 0, sizeof *S); }
    return rc;
}

static int walk(const vg_reader *c, int version, sndv *S, char *err, size_t errlen)
{
    unsigned char h[4];
    memset(S, 0, sizeof *S);
    if (rd(c, 0, h, 4) != VG_OK) { seterr(err, errlen, "too short"); return VG_ERR; }
    if (le32(h) == 7) return walk7(c, S, err, errlen);
    if (version >= 2 && le32(h) == 0x00160002u) return walk16(c, S, err, errlen);
    if (version >= 2 && le32(h) == 0x00150000u) return walk15(c, S, err, errlen);
    seterr(err, errlen, version >= 2 ? "not a sound map of version 7 or 0x00160002, nor a 0x00150000 bank" : "not a version 7 sound map");
    return VG_ERR;
}

static int recog(const vg_reader *c, int version)
{
    unsigned char h[12];
    if (c->size < 28 || rd(c, 0, h, 12) != VG_OK) return 0;
    const uint32_t v = le32(h);
    if (v == 7) { if (c->size < 12 + UM_MAP_ENTRY || le32(h + 8) == 0 || le32(h + 8) > UM_MAX_MAPS) return 0; }
    else if (version < 2 || (v != 0x00160002u && v != 0x00150000u)) return 0;
    else if (v == 0x00160002u && (le32(h + 8) == 0 || le32(h + 8) > UM_MAX_MAPS)) return 0;
    sndv S;
    if (walk(c, version, &S, NULL, 0) != VG_OK) return 0;
    free(S.v);
    return 1;
}

static int list(const vg_reader *c, int version, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sndv S;
    if (walk(c, version, &S, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(S.n, sizeof *e);
    if (!e) { free(S.v); seterr(err, errlen, "out of memory"); return VG_ERR; }
    for (size_t i = 0; i < S.n; ++i) {
        e[i].name = (const unsigned char *)S.v[i].name;
        e[i].name_n = strlen(S.v[i].name);
        e[i].at = S.v[i].at;
        e[i].n = S.v[i].n;
    }
    int rc = vgarc_emit(e, S.n, 0, VG_IN_CONTAINER, "ubimap", fn, user, err, errlen);
    free(e);
    free(S.v);
    return rc;
}

static int ubimap_recognise(const vg_reader *c) { return recog(c, 1); }
static int ubimap_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list(c, 1, fn, user, err, errlen); }
static int ubimap2_recognise(const vg_reader *c) { return recog(c, 2); }
static int ubimap2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list(c, 2, fn, user, err, errlen); }

const vg_plugin vg_plugin_ubimap = {
    VG_PLUGIN_ABI,
    "UBIMAP",
    1,
    "Ubisoft sound maps, version 7 (Splinter Cell's MAPS.SM0 and MAPS.LM0): every sound's data by its map and name, listed",
    ubimap_recognise,
    ubimap_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_ubimap2 = {
    VG_PLUGIN_ABI,
    "UBIMAP",
    2,
    "Ubisoft sound maps of version 7 (Splinter Cell's MAPS.SM0 and MAPS.LM0, as version 1) and 0x00160002 (Splinter Cell: "
    "Double Agent's Xbox MAPS.SM2), and banks of version 0x00150000 (Far Cry Instincts' Xbox banks): every sound inside "
    "the file, listed",
    ubimap2_recognise,
    ubimap2_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
