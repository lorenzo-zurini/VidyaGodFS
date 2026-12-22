/* ubimap.c - the UBIMAP format plugin, version 1 (vgplugin.h): Ubisoft's sound MAPS of the Splinter Cell era (the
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

/* every sound of the file into S. VG_OK, or VG_ERR with err set */
static int walk(const vg_reader *c, sndv *S, char *err, size_t errlen)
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

static int ubimap_recognise(const vg_reader *c)
{
    unsigned char h[12];
    if (c->size < 12 + UM_MAP_ENTRY || rd(c, 0, h, 12) != VG_OK || le32(h) != 7 || le32(h + 8) == 0 || le32(h + 8) > UM_MAX_MAPS) return 0;
    sndv S;
    if (walk(c, &S, NULL, 0) != VG_OK) return 0;
    free(S.v);
    return 1;
}

static int ubimap_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sndv S;
    if (walk(c, &S, err, errlen) != VG_OK) return VG_ERR;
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
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
