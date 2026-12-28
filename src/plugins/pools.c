/* pools.c - sample and data pools indexed by another file (arc-rulings, 12-22), each version 1 and listed-only: the
 * pool is the container, its index is a SIDE INPUT (nsides = 1, read only, never copied), and every range the index
 * names is a member, a range of the container (VG_IN_CONTAINER): no decode, no encoder, no record. The coordinator's
 * ruling 2 (ROUND2.md, 12-22): a pool whose index is another file is decoded with the index as a side input, as FSB's
 * samples are. A pool has no header, so recognise is always 0: the converter pairs a pool with its index by their names
 * (each plugin says how) and calls list_sides.
 *
 * UNITYRESS: a Unity resource stream (<serialized file>.resS: textures', meshes' and other objects' streamed data back
 *   to back, Unity's padding between them), indexed by its serialized file (side 1: "sharedassets3.assets" for
 *   "sharedassets3.assets.resS"; in a bundle, "CAB-<hash>" for "CAB-<hash>.resS"). Every object that streams its data
 *   ends a StreamingInfo with its stream's path (a 32-bit length, the bytes, zeros to 4): the path names the .resS
 *   ("sharedassets3.assets.resS", "archive:/CAB-<hash>/CAB-<hash>.resS"), and before the length come the data's offset
 *   in the .resS (64-bit from Unity 2020.1, 32-bit before) and its size (32-bit). The side is searched for such paths
 *   (every string of 1 to 255 printable bytes ending ".resS" right after its own length word; a serialized file's
 *   objects are not walked); the Unity version (the string after the header: at 20, or at 48 from format 22) says the
 *   offset's width. Every (offset, size) inside the .resS is listed once (two objects may name the same data), in
 *   offset order, none overlapping another. Members "<offset, 12 digits>.bin". Refused: a side that is no serialized
 *   file (format 9 to 30), more than one .resS path among the side's streaming infos, a range past the .resS's end, two
 *   ranges overlapping, no range at all.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    return at <= c->size && n <= c->size - at && c->read(c->ctx, at, buf, n) == VG_OK;
}

static int never(const vg_reader *c) { (void)c; return 0; }

/* ---- ranges -------------------------------------------------------------------------------------------------------- */

typedef struct span { uint64_t at, n; char name[48]; } span;
typedef struct spans { span *s; size_t n, cap; } spans;

static int spans_add(spans *v, uint64_t at, uint64_t n, const char *name)
{
    if (v->n >= VG_MAX_MEMBERS) return -1;
    if (v->n == v->cap) {
        size_t cap = v->cap ? v->cap * 2 : 256;
        span *s = realloc(v->s, cap * sizeof *s);
        if (!s) return -1;
        v->s = s;
        v->cap = cap;
    }
    v->s[v->n].at = at;
    v->s[v->n].n = n;
    snprintf(v->s[v->n].name, sizeof v->s[v->n].name, "%s", name);
    v->n++;
    return 0;
}

static int by_at(const void *a, const void *b)
{
    const span *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at ? 1 : x->n < y->n ? -1 : x->n > y->n;
}

/* sorts, drops exact repeats, refuses overlaps; then emits every span as a member of the container */
static int spans_emit(spans *v, const char *who, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    qsort(v->s, v->n, sizeof *v->s, by_at);
    size_t k = 0;
    for (size_t i = 0; i < v->n; ++i) {
        if (k && v->s[k - 1].at == v->s[i].at && v->s[k - 1].n == v->s[i].n) continue;
        if (k && v->s[k - 1].at + v->s[k - 1].n > v->s[i].at) {
            seterr(err, errlen, "%s: two ranges overlap (at %llu and %llu)", who, (unsigned long long)v->s[k - 1].at, (unsigned long long)v->s[i].at);
            return VG_ERR;
        }
        v->s[k++] = v->s[i];
    }
    v->n = k;
    vgarc_entry *e = calloc(k ? k : 1, sizeof *e);
    if (!e) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    for (size_t i = 0; i < k; ++i) {
        e[i].name = (const unsigned char *)v->s[i].name;
        e[i].name_n = strlen(v->s[i].name);
        e[i].at = v->s[i].n ? v->s[i].at : 0;
        e[i].n = v->s[i].n;
        e[i].kind = VG_FILE;
    }
    int rc = vgarc_emit(e, k, 0, VG_IN_CONTAINER, who, fn, user, err, errlen);
    free(e);
    return rc;
}

/* ---- UNITYRESS ----------------------------------------------------------------------------------------------------- */

#define RESS_CHUNK 65536u
#define RESS_PATH 255u

/* (version 2) a Unity 3.5-4 serialized file (format 9 to 13, type trees stripped) whose AudioClips stream from the
 * .resS with no path: every class 83 object whose m_Stream is 2, its size and offset; 1 when the walk read the table */
#define U4_OBJECTS (1u << 22)
static uint32_t le32y(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static int u4_clips(const vg_reader *c, const vg_reader *a, uint32_t format, spans *v, char *err, size_t errlen)
{
    unsigned char h[32];
    if (format < 9 || format > 13 || !rd(a, 0, h, 20) || h[16] != 0) { seterr(err, errlen, "unityress: no path names a .resS, and the serialized file is not a little-endian Unity 3.5-4 one (format 9 to 13)"); return 0; }
    const uint64_t msize = be32(h), data = be32(h + 12);
    uint64_t p = 20;
    unsigned char ch;
    for (unsigned k = 0; k < 64; ++k, ++p) { if (!rd(a, p, &ch, 1)) return 0; if (!ch) break; }
    p++;
    if (!rd(a, p, h, 8) || le32y(h + 4) != 0) { seterr(err, errlen, "unityress: the serialized file keeps its type trees (not read here)"); return 0; }
    p += 8;
    if (format >= 7 && format <= 13) p += 4;       /* (the "big ids" word) */
    if (!rd(a, p, h, 4)) return 0;
    const uint32_t n = le32y(h);
    p += 4;
    if (n > U4_OBJECTS || 20ull * n > msize || p + 20ull * n > 20 + msize) { seterr(err, errlen, "unityress: an object table past the metadata"); return 0; }
    for (uint32_t i = 0; i < n; ++i, p += 20) {
        unsigned char e[20], o[64 + 8];
        if (!rd(a, p, e, 20)) return 0;
        if ((e[16] | e[17] << 8) != 83) continue;
        const uint64_t at = data + le32y(e + 4), sz = le32y(e + 8);
        if (sz < 4 + 16 + 8 || sz > 4 + 1028 + 16 + 8 || !rd(a, at, o, 4)) continue;
        const uint64_t nl = le32y(o), q = 4 + ((nl + 3) & ~3ull);
        if (nl > 1024 || q + 24 != sz || !rd(a, at + q, o, 24) || le32y(o + 12) != 2) continue;   /* (m_Stream 2: streamed) */
        const uint64_t ssz = le32y(o + 16), soff = le32y(o + 20);
        if (soff > c->size || ssz > c->size - soff) { seterr(err, errlen, "unityress: a clip's %llu bytes at %llu past the .resS's end", (unsigned long long)ssz, (unsigned long long)soff); return -1; }
        char nm[48];
        unsigned char m[12] = { 0 };
        if (ssz >= 12) rd(c, soff, m, 12);
        snprintf(nm, sizeof nm, "%012llu.%s", (unsigned long long)soff, !memcmp(m, "RIFF", 4) ? "wav" : !memcmp(m, "OggS", 4) ? "ogg" : !memcmp(m, "FSB", 3) ? "fsb" : !memcmp(m, "FORM", 4) ? "aif" : (m[0] == 0xFF && (m[1] & 0xE0) == 0xE0) || !memcmp(m, "ID3", 3) ? "mp3" : "bin");
        if (ssz && spans_add(v, soff, ssz, nm)) return -1;
    }
    return 1;
}

static int ress_list_v(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen, int v2)
{
    const vg_reader *a = &sides[0];
    unsigned char h[64];
    if (!rd(a, 0, h, 20)) { seterr(err, errlen, "unityress: the serialized file is too short"); return VG_ERR; }
    uint32_t format = be32(h + 8);
    if (format < 9 || format > 30) { seterr(err, errlen, "unityress: side 1 is no Unity serialized file (format %u)", (unsigned)format); return VG_ERR; }
    uint64_t vat = format >= 22 ? 48 : 20;
    if (!rd(a, vat, h, 8)) { seterr(err, errlen, "unityress: no Unity version"); return VG_ERR; }
    int major = 0;
    for (int i = 0; i < 4 && h[i] >= '0' && h[i] <= '9'; ++i) major = major * 10 + (h[i] - '0');
    if (major < 3) { seterr(err, errlen, "unityress: no Unity version at %llu", (unsigned long long)vat); return VG_ERR; }
    const int wide = major >= 2020;       /* (StreamingInfo.offset: 64-bit from 2020.1; 2020.0 never shipped) */
    unsigned char *buf = malloc(RESS_CHUNK + RESS_PATH + 16);
    spans v = { 0 };
    char path[RESS_PATH + 1] = "";
    int rc = VG_ERR;
    if (!buf) { seterr(err, errlen, "unityress: out of memory"); goto done; }
    /* every ".resS" ending a string whose length word is right before it */
    const uint64_t lead = 4 + RESS_PATH + 16;    /* (bytes before a ".resS" the check reads) */
    for (uint64_t from = 0; from < a->size;) {
        uint64_t base = from > lead ? from - lead : 0;
        size_t n = a->size - base < RESS_CHUNK + lead ? (size_t)(a->size - base) : (size_t)(RESS_CHUNK + lead);
        if (!rd(a, base, buf, n)) { seterr(err, errlen, "unityress: the serialized file does not read"); goto done; }
        for (size_t i = (size_t)(from - base); i + 5 <= n; ++i) {
            const unsigned char *f = memchr(buf + i, '.', n - 4 - i);
            if (!f) break;
            i = (size_t)(f - buf);
            if (memcmp(f, ".resS", 5)) continue;
            size_t end = i + 5;               /* the string's end in buf */
            for (size_t len = 5; len <= RESS_PATH && len + 4 <= end; ++len) {
                size_t s = end - len;
                if (buf[s] < 0x20 || buf[s] >= 0x7F) break;
                if (le32(buf + s - 4) != len) continue;
                /* a StreamingInfo: offset, size, then this path */
                size_t lw = s - 4, need = wide ? 12 : 8;
                if (lw < need) break;
                uint64_t off = wide ? le64(buf + lw - 12) : le32(buf + lw - 8);
                uint64_t sz = le32(buf + lw - 4);
                if (!path[0]) { memcpy(path, buf + s, len); path[len] = 0; }
                else if (strlen(path) != len || memcmp(path, buf + s, len)) {
                    seterr(err, errlen, "unityress: two .resS paths in the serialized file (%s and %.*s)", path, (int)len, (const char *)buf + s);
                    goto done;
                }
                if (off > c->size || sz > c->size - off) {
                    seterr(err, errlen, "unityress: %llu bytes at %llu past the .resS's end (%llu)", (unsigned long long)sz, (unsigned long long)off, (unsigned long long)c->size);
                    goto done;
                }
                if (sz) {
                    char nm[32];
                    snprintf(nm, sizeof nm, "%012llu.bin", (unsigned long long)off);
                    if (spans_add(&v, off, sz, nm)) { seterr(err, errlen, "unityress: out of memory"); goto done; }
                }
                break;
            }
        }
        from = base + n;
        if (from >= a->size) break;
        from -= 4;                           /* (".resS" across the chunk's end is found in the next) */
    }
    if (!v.n && v2 && u4_clips(c, a, format, &v, err, errlen) <= 0) goto done;
    if (!v.n) { seterr(err, errlen, "unityress: the serialized file names no data in a .resS"); goto done; }
    rc = spans_emit(&v, "unityress", fn, user, err, errlen);
done:
    free(buf);
    free(v.s);
    return rc;
}

static int ress_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{ return ress_list_v(c, sides, fn, user, err, errlen, 0); }
static int ress_list2(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{ return ress_list_v(c, sides, fn, user, err, errlen, 1); }

const vg_plugin vg_plugin_unityress2 = {
    VG_PLUGIN_ABI, "UNITYRESS", 2,
    "Unity resource stream (.resS; side 1: its serialized file), as version 1, and Unity 3.5-4's streamed AudioClips (no path): every object's streamed data",
    never, NULL, NULL, NULL, NULL, NULL, NULL,
    1, ress_list2, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_unityress = {
    VG_PLUGIN_ABI, "UNITYRESS", 1,
    "Unity resource stream (.resS; side 1: its serialized file, the .resS name without \".resS\"): every object's streamed data",
    never, NULL, NULL, NULL, NULL, NULL, NULL,
    1, ress_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- JAWAVE --------------------------------------------------------------------------------------------------------- */

#define JA_GROUPS 4096u
#define JA_WAVES 65536u

/* the wave groups of the WSYS chunk at w in the side: the first whose waves fit the container, as spans; 1 found */
static int ja_try(const vg_reader *a, uint64_t w, uint64_t csize, spans *v, int *ambiguous, char *err, size_t errlen)
{
    unsigned char h[24];
    if (!rd(a, w, h, 24)) return 0;
    const uint64_t wsize = be32(h + 4), winf = w + be32(h + 16);
    if (wsize < 24 || wsize > a->size - w || be32(h + 16) >= wsize || !rd(a, winf, h, 8) || memcmp(h, "WINF", 4)) return 0;
    const uint32_t ng = be32(h + 4);
    if (ng > JA_GROUPS) return 0;
    int found = 0;
    for (uint32_t g = 0; g < ng; ++g) {
        unsigned char o[4], gh[4];
        if (!rd(a, winf + 8 + 4ull * g, o, 4)) return 0;
        const uint64_t go = w + be32(o);
        if (!rd(a, go + 0x70, gh, 4)) return 0;
        const uint32_t nw = be32(gh);
        if (nw == 0 || nw > JA_WAVES) continue;
        spans t = { 0 };
        uint64_t end = 0;
        int ok = 1;
        for (uint32_t i = 0; i < nw && ok; ++i) {
            unsigned char wo[4], we[16];
            if (!rd(a, go + 0x74 + 4ull * i, wo, 4) || !rd(a, w + be32(wo), we, 16)) { ok = 0; break; }
            const uint64_t at = be32(we + 8), n = be32(we + 12);
            if (at > csize || n > csize - at) { ok = 0; break; }
            static const char *fmt[4] = { "adpcm4", "adpcm2", "pcm8", "pcm16" };
            char nm[32];
            snprintf(nm, sizeof nm, "%04u.%s", (unsigned)i, we[1] < 4 ? fmt[we[1]] : "raw");
            if (n && spans_add(&t, at, n, nm)) { ok = 0; break; }
            if (at + n > end) end = at + n;
        }
        if (ok && t.n && csize - end < 32) {
            if (!found) { *v = t; found = 1; continue; }
            /* a second group that fits: the same waves, or the archive is ambiguous */
            int same = t.n == v->n;
            for (size_t i = 0; same && i < t.n; ++i) same = t.s[i].at == v->s[i].at && t.s[i].n == v->s[i].n;
            if (!same) *ambiguous = 1;
        }
        free(t.s);
    }
    (void)err; (void)errlen;
    return found;
}

/* (version 2) the NWBK group at k (Super Mario Galaxy's Nebula port, AudioRes/SMR.szs, "NSND"): each archive of it whose
 * waves fit the container, as spans; 1 found */
#define NW_ARCH 64u
static uint32_t le32x(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static int nw_try(const vg_reader *a, uint64_t k, uint64_t csize, spans *v, int *found, int *ambiguous)
{
    unsigned char h[24], t[12 * NW_ARCH];
    if (!rd(a, k, h, 24)) return 0;
    const uint32_t narch = le32x(h + 12), total = le32x(h + 16);
    if (le32x(h + 4) != 1 || narch < 1 || narch > NW_ARCH || total > JA_WAVES) return 0;
    /* the archives' table from k + 40: (count, a word, the next archive's first wave) for each but the last, (count, a
     * word) for the last; then the waves, 36 bytes each: a word, the rate, the offset, the size, five words */
    const size_t tn = 12 * (narch - 1) + 8;
    if (!rd(a, k + 40, t, tn)) return 0;
    uint64_t rec = k + 40 + tn, first = 0;
    for (uint32_t ai = 0; ai < narch; ++ai) {
        const uint32_t cnt = le32x(t + 12 * ai);
        if (cnt > total - first) return 0;
        spans x = { 0 };
        uint64_t end = 0;
        int ok = cnt > 0;
        for (uint32_t i = 0; i < cnt && ok; ++i) {
            unsigned char r[16];
            if (!rd(a, rec + 36ull * (first + i), r, 16)) { ok = 0; break; }
            const uint64_t at = le32x(r + 8), n = le32x(r + 12);
            if (at > csize || n > csize - at) { ok = 0; break; }
            char nm[32];
            snprintf(nm, sizeof nm, "%04u.pcm16", (unsigned)i);
            if (n && spans_add(&x, at, n, nm)) { ok = 0; break; }
            if (at + n > end) end = at + n;
        }
        first += cnt;
        if (ok && x.n && csize - end < 32) {
            if (!*found) { *v = x; *found = 1; continue; }
            int same = x.n == v->n;
            for (size_t i = 0; same && i < x.n; ++i) same = x.s[i].at == v->s[i].at && x.s[i].n == v->s[i].n;
            if (!same) *ambiguous = 1;
        }
        free(x.s);
    }
    return 1;
}

static int ja_list_v(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen, int v2)
{
    const vg_reader *a = &sides[0];
    unsigned char *buf = malloc(RESS_CHUNK);
    spans v = { 0 };
    int rc = VG_ERR, found = 0, ambiguous = 0, systems = 0;
    if (!buf) { seterr(err, errlen, "jawave: out of memory"); return VG_ERR; }
    for (uint64_t from = 0; from + 4 <= a->size && (v2 || !found);) {
        size_t n = a->size - from < RESS_CHUNK ? (size_t)(a->size - from) : RESS_CHUNK;
        if (!rd(a, from, buf, n)) break;
        for (size_t i = 0; i + 4 <= n && (v2 || !found); ++i) {
            const unsigned char *f = v2 ? NULL : memchr(buf + i, 'W', n - 3 - i);
            if (v2) {
                /* (version 2: a WSYS or an NWBK, and every NWBK group is looked at: a second fit must be the same) */
                const unsigned char *w = memchr(buf + i, 'W', n - 3 - i), *nb = memchr(buf + i, 'N', n - 3 - i);
                f = !w ? nb : !nb ? w : w < nb ? w : nb;
                if (found && f && !memcmp(f, "WSYS", 4)) { i = (size_t)(f - buf); continue; }
            }
            if (!f) break;
            i = (size_t)(f - buf);
            if (v2 && !memcmp(f, "NWBK", 4)) {
                if (nw_try(a, from + i, c->size, &v, &found, &ambiguous)) systems++;
                continue;
            }
            if (memcmp(f, "WSYS", 4)) continue;
            systems++;
            spans t = { 0 };
            if (ja_try(a, from + i, c->size, &t, &ambiguous, err, errlen)) { v = t; found = 1; }
            else free(t.s);
        }
        if (n < RESS_CHUNK) break;
        from += n - 3;
    }
    free(buf);
    if (!systems) seterr(err, errlen, "jawave: side 1 holds no wave system (\"WSYS\"%s)", v2 ? " or \"NWBK\" group" : "");
    else if (!found) seterr(err, errlen, "jawave: no wave group of the side's wave systems fits this archive (%llu bytes)", (unsigned long long)c->size);
    else if (ambiguous) seterr(err, errlen, "jawave: two wave groups with different waves fit this archive");
    else rc = spans_emit(&v, "jawave", fn, user, err, errlen);
    free(v.s);
    return rc;
}

static int ja_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{ return ja_list_v(c, sides, fn, user, err, errlen, 0); }
static int ja_list2(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{ return ja_list_v(c, sides, fn, user, err, errlen, 1); }

const vg_plugin vg_plugin_jawave = {
    VG_PLUGIN_ABI, "JAWAVE", 1,
    "Nintendo JAudio wave archive (.aw; side 1: the file holding its wave system, a .baa, .aaf or .wsys): every wave's sample data",
    never, NULL, NULL, NULL, NULL, NULL, NULL,
    1, ja_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_jawave2 = {
    VG_PLUGIN_ABI, "JAWAVE", 2,
    "Nintendo JAudio wave archive (.aw), as version 1, or the Nebula port's (side 1: AudioRes/SMR.szs, \"NSND\" with NWBK groups): every wave's data",
    never, NULL, NULL, NULL, NULL, NULL, NULL,
    1, ja_list2, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- MUSYXSAMP ------------------------------------------------------------------------------------------------------ */

#define MX_ENTRIES 65536u

/* (version 2) a Skies of Arcadia .info: big-endian 16-bit section offsets (times 4) from byte 0, the first 256; the
 * sample directory is the third section. Its start and end, 1; else 0 (the side is a plain .sdir) */
static int mx_info(const vg_reader *d, uint64_t *a, uint64_t *b)
{
    unsigned char h[8];
    if (!rd(d, 0, h, 8)) return 0;
    const uint64_t s0 = (uint64_t)(h[0] << 8 | h[1]) * 4, s1 = (uint64_t)(h[2] << 8 | h[3]) * 4, s2 = (uint64_t)(h[4] << 8 | h[5]) * 4,
                   s3 = h[6] || h[7] ? (uint64_t)(h[6] << 8 | h[7]) * 4 : d->size;   /* (three sections: to the end) */
    if (s0 != 256 || s1 < s0 || s2 < s1 || s3 < s2 || s3 > d->size) return 0;
    *a = s2;
    *b = s3;
    return 1;
}

static int mx_list_v(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen, int v2)
{
    const vg_reader *d = &sides[0];
    spans v = { 0 };
    uint64_t end = 0, dir = 0, dend = d->size;
    int rc = VG_ERR;
    if (v2) mx_info(d, &dir, &dend);
    for (uint64_t q = dir;; q += 32) {
        unsigned char e[32];
        if ((q - dir) / 32 >= MX_ENTRIES || q + 2 > dend || !rd(d, q, e, 2)) { seterr(err, errlen, "musyxsamp: the sample directory has no end (an id of 0xFFFF)"); goto done; }
        if (e[0] == 0xFF && e[1] == 0xFF) break;
        if (q + 32 > dend || !rd(d, q, e, 32)) { seterr(err, errlen, "musyxsamp: a sample directory entry cut short"); goto done; }
        const uint64_t at = be32(e + 4), ns = be32(e + 16);
        if (ns >> 24) { seterr(err, errlen, "musyxsamp: sound %u has format %u (only DSP ADPCM, 0, is read)", (unsigned)(e[0] << 8 | e[1]), (unsigned)(ns >> 24)); goto done; }
        const uint64_t n = ((ns & 0xFFFFFFu) + 13) / 14 * 8;
        if (at > c->size || n > c->size - at) { seterr(err, errlen, "musyxsamp: sound %u past the pool's end", (unsigned)(e[0] << 8 | e[1])); goto done; }
        char nm[24];
        snprintf(nm, sizeof nm, "%05u.dspadpcm", (unsigned)(e[0] << 8 | e[1]));
        if (n && spans_add(&v, at, n, nm)) { seterr(err, errlen, "musyxsamp: out of memory"); goto done; }
        if (at + n > end) end = at + n;
    }
    if (!v.n) { seterr(err, errlen, "musyxsamp: the sample directory names no sound"); goto done; }
    if (c->size - end >= 32) { seterr(err, errlen, "musyxsamp: %llu bytes after the last sound", (unsigned long long)(c->size - end)); goto done; }
    rc = spans_emit(&v, "musyxsamp", fn, user, err, errlen);
done:
    free(v.s);
    return rc;
}

static int mx_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{ return mx_list_v(c, sides, fn, user, err, errlen, 0); }
static int mx_list2(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{ return mx_list_v(c, sides, fn, user, err, errlen, 1); }

const vg_plugin vg_plugin_musyxsamp2 = {
    VG_PLUGIN_ABI, "MUSYXSAMP", 2,
    "MusyX sample pool (.samp; side 1: its .sdir, or Skies of Arcadia's .info holding one): every sound's DSP ADPCM data",
    never, NULL, NULL, NULL, NULL, NULL, NULL,
    1, mx_list2, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_musyxsamp = {
    VG_PLUGIN_ABI, "MUSYXSAMP", 1,
    "MusyX sample pool (.samp; side 1: its sample directory, the .sdir of the same name): every sound's DSP ADPCM data",
    never, NULL, NULL, NULL, NULL, NULL, NULL,
    1, mx_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
