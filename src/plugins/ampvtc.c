/* ampvtc.c - AMPVTC version 1 (arc-rulings, 12-22): Amplify Texture's virtual texture caches (Disco Elysium's
 * disco_Data/AmplifyTexture/<32 hex digits>.vtc), listed: every page's parts (whole JPEG files and zlib streams) are
 * members, ranges of the container; the rest stays in the container. No decode, no encoder, no side inputs, no record (a listed format:
 * the container is kept as it is and its members are ranges of it).
 *
 * The coordinator's ruling 4 (ROUND2.md, 12-22): a cache of whole image files is listed, so that a tile shared by two
 * caches or two builds is one CID.
 *
 * The layout, as the 39 caches of the 2019-10-15 build show it (little-endian unless said):
 *   - a 16-byte GUID;
 *   - the page index (2^15 to 2^21 bytes: a mip pyramid of 32-bit page numbers, 0xFFFFFFFF for none, and lookup data
 *     the listing does not need), up to the first page record;
 *   - page records, back to back: the page's number (32-bit), then EIGHT BIG-ENDIAN 32-bit sizes, then the eight parts
 *     of those sizes, the page's layers, each a whole JPEG file (JFIF) or a zlib stream (a plane of 136 x 136 or
 *     136 x 136 x 3 bytes): four of each in 27 of the caches, five JPEG files and three planes in 12;
 *   - between some records, dead bytes: the baker wrote some pages over the tails of others (a page number appears
 *     twice, a record's head is gone and its last JPEG files and planes remain). 4,016 such stretches, 55.5 MB, in the
 *     199 MB cache 0738adaf...; the game reaches its pages through the index, never through the dead bytes.
 *
 * Listing walks the records from byte 16: a record is where its 36-byte head's eight sizes lead to eight parts, each
 * a JPEG file (starting FF D8 FF and ending FF D9) or a zlib stream (a zlib header: CM 8, no dictionary, its check
 * right), all inside the file. Where no record starts, the walk goes to the next byte from which one does (or the end): that
 * stretch (the index before the first record, dead bytes after) is searched for whole JPEG files left there by the
 * baker, each read marker by marker (SOI, APP0 "JFIF", segments, scans, EOI, never past the stretch).
 *
 * Members: "<record, 6 digits>_<layer 0-7>.jpg" or ".zlib" for the records' parts, in file order (a plane is listed
 * as it is, compressed: the zlib stream a ZLIBWRAP-like reader can open, so that equal planes share a CID);
 * "stale/<offset, 12 digits>.jpg" for a whole JPEG file found in dead bytes. The page numbers and sizes (the records'
 * heads), the index and the dead bytes stay in the container.
 *
 * Recognised: a record whose first part is a JPEG file and whose 36-byte head begins within 64 bytes either side of
 * 16 + 2^k (k from 10 to 24: where the index ends; every real cache's first record lies there; the bytes after it may
 * be dead).
 * Listing then walks the whole file.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VTC_GUID 16u
#define VTC_HEAD 36u
#define VTC_CHUNK 65536u
#define VTC_NEAR 64u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    return at <= c->size && n <= c->size - at && c->read(c->ctx, at, buf, n) == VG_OK;
}

/* a page record at p: its parts' sizes, which of them are JPEG files (bit k), and its end, 1; else 0 */
static int rec_at(const vg_reader *c, uint64_t p, uint32_t sz[8], unsigned *jpegs, uint64_t *end)
{
    unsigned char h[VTC_HEAD], m[3];
    if (!rd(c, p, h, VTC_HEAD)) return 0;
    uint64_t q = p + VTC_HEAD;
    *jpegs = 0;
    for (int k = 0; k < 8; ++k) {
        sz[k] = be32(h + 4 + 4 * k);
        if (sz[k] < 6 || sz[k] > c->size - q || !rd(c, q, m, 3)) return 0;
        if (m[0] == 0xFF && m[1] == 0xD8 && m[2] == 0xFF) {
            if (!rd(c, q + sz[k] - 2, m, 2) || m[0] != 0xFF || m[1] != 0xD9) return 0;
            *jpegs |= 1u << k;
        } else if ((m[0] & 0x0F) != 8 || (m[0] >> 4) > 7 || (m[1] & 0x20) || ((unsigned)m[0] << 8 | m[1]) % 31) {
            return 0;
        }
        q += sz[k];
    }
    *end = q;
    return 1;
}

/* the first FF D8 FF at or after `from` that starts before `lim` (and fits before it), or UINT64_MAX */
static uint64_t find_soi(const vg_reader *c, uint64_t from, uint64_t lim, unsigned char *buf)
{
    if (lim > c->size) lim = c->size;
    while (from + 3 <= lim) {
        size_t n = lim - from < VTC_CHUNK ? (size_t)(lim - from) : VTC_CHUNK;
        if (!rd(c, from, buf, n)) return UINT64_MAX;
        for (size_t i = 0; i + 3 <= n; ++i) {
            const unsigned char *f = memchr(buf + i, 0xFF, n - 2 - i);
            if (!f) break;
            i = (size_t)(f - buf);
            if (f[1] == 0xD8 && f[2] == 0xFF) return from + i;
        }
        if (n < 3) break;
        from += n - 2;
    }
    return UINT64_MAX;
}

/* a whole JFIF file at `at` ending at or before `lim`, read marker by marker: its end, else 0 */
static uint64_t jpeg_end(const vg_reader *c, uint64_t at, uint64_t lim, unsigned char *buf)
{
    static const unsigned char jfif[11] = { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00 };
    unsigned char h[11];
    if (lim > c->size || lim - at < 11 + 2 || !rd(c, at, h, 11) || memcmp(h, jfif, 11)) return 0;
    uint64_t q = at + 2;
    int scans = 0;
    for (unsigned segs = 0; segs < 4096; ++segs) {
        if (lim - q < 2 || !rd(c, q, h, 2) || h[0] != 0xFF) return 0;
        if (h[1] == 0xD9) return scans ? q + 2 : 0;
        if (h[1] == 0xFF) { q += 1; continue; }                     /* (a fill byte) */
        const unsigned char mk = h[1];
        if (mk == 0x00 || mk == 0xD8 || (mk >= 0xD0 && mk <= 0xD7) || mk == 0x01) return 0;
        if (lim - q < 4 || !rd(c, q + 2, h, 2)) return 0;
        uint64_t len = (uint64_t)h[0] << 8 | h[1];
        if (len < 2 || lim - q - 2 < len) return 0;
        q += 2 + len;
        if (mk != 0xDA) continue;
        /* a scan: entropy-coded bytes to the first FF that is not FF 00 or a restart marker */
        ++scans;
        for (;;) {
            if (q >= lim) return 0;
            size_t n = lim - q < VTC_CHUNK ? (size_t)(lim - q) : VTC_CHUNK;
            if (!rd(c, q, buf, n)) return 0;
            size_t i = 0;
            int found = 0;
            while (i < n) {
                const unsigned char *f = memchr(buf + i, 0xFF, n - i);
                if (!f) { i = n; break; }
                i = (size_t)(f - buf);
                if (i + 1 >= n) break;                                  /* (FF at the chunk's end: read again from it) */
                unsigned char b = buf[i + 1];
                if (b == 0x00 || (b >= 0xD0 && b <= 0xD7)) { i += 2; continue; }
                found = 1;
                break;
            }
            q += i;
            if (found) break;
            if (n == 1 && i == 0) return 0;                             /* (a lone FF at the stretch's end) */
        }
    }
    return 0;
}

/* ---- the walk -------------------------------------------------------------------------------------------------------- */

typedef struct ents {
    vgarc_entry *e;
    size_t n, cap;
    char *names;
    size_t names_n, names_cap;
    size_t *name_at;
    int oom;
} ents;

static void ents_free(ents *l) { free(l->e); free(l->names); free(l->name_at); memset(l, 0, sizeof *l); }

static int ents_add(ents *l, const char *name, uint64_t at, uint64_t n)
{
    size_t name_n = strlen(name);
    if (l->oom || l->n >= VG_MAX_MEMBERS) return -1;
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 1024;
        vgarc_entry *e = realloc(l->e, cap * sizeof *e);
        if (!e) { l->oom = 1; return -1; }
        l->e = e;
        size_t *na = realloc(l->name_at, cap * sizeof *na);
        if (!na) { l->oom = 1; return -1; }
        l->name_at = na;
        l->cap = cap;
    }
    if (l->names_n + name_n > l->names_cap) {
        size_t cap = l->names_cap ? l->names_cap * 2 : 65536;
        while (cap < l->names_n + name_n) cap *= 2;
        char *q = realloc(l->names, cap);
        if (!q) { l->oom = 1; return -1; }
        l->names = q;
        l->names_cap = cap;
    }
    memcpy(l->names + l->names_n, name, name_n);
    memset(&l->e[l->n], 0, sizeof l->e[l->n]);
    l->name_at[l->n] = l->names_n;
    l->e[l->n].name_n = name_n;
    l->e[l->n].at = at;
    l->e[l->n].n = n;
    l->e[l->n].kind = VG_FILE;
    l->names_n += name_n;
    l->n++;
    return 0;
}

/* the next record's start at or after `from` (its head; the record's first JPEG at least 36 bytes on), or c->size */
static uint64_t next_rec(const vg_reader *c, uint64_t from, uint64_t lim, unsigned char *buf, int *err)
{
    uint32_t sz[8];
    unsigned jp;
    uint64_t end, s = from + VTC_HEAD;
    for (;;) {
        uint64_t k = find_soi(c, s, lim, buf);
        if (k == UINT64_MAX) return c->size;
        if (rec_at(c, k - VTC_HEAD, sz, &jp, &end)) return k - VTC_HEAD;
        s = k + 1;
        (void)err;
    }
}

/* whole JPEG files in the dead stretch [a, b) */
static int stale_in(const vg_reader *c, uint64_t a, uint64_t b, ents *l, unsigned char *buf)
{
    uint64_t s = a;
    for (;;) {
        uint64_t k = find_soi(c, s, b, buf);
        if (k == UINT64_MAX) return 0;
        uint64_t e = jpeg_end(c, k, b, buf);
        if (e) {
            char nm[40];
            snprintf(nm, sizeof nm, "stale/%012llu.jpg", (unsigned long long)k);
            if (ents_add(l, nm, k, e - k)) return -1;
            s = e;
        } else {
            s = k + 1;
        }
    }
}

/* 1: listed (l filled), 0: not this format's, -1: out of memory or too many members */
static int vtc_walk(const vg_reader *c, ents *l)
{
    unsigned char *buf = malloc(VTC_CHUNK);
    if (!buf) return -1;
    uint32_t sz[8];
    unsigned jp;
    uint64_t pos = VTC_GUID, end, recs = 0;
    int rc = 1;
    while (pos < c->size) {
        if (rec_at(c, pos, sz, &jp, &end)) {
            uint64_t q = pos + VTC_HEAD;
            for (int k = 0; k < 8; ++k) {
                char nm[40];
                snprintf(nm, sizeof nm, "%06llu_%d.%s", (unsigned long long)recs, k, (jp >> k & 1) ? "jpg" : "zlib");
                if (ents_add(l, nm, q, sz[k])) { rc = -1; goto out; }
                q += sz[k];
            }
            ++recs;
            pos = end;
            continue;
        }
        int e = 0;
        uint64_t nx = next_rec(c, pos, c->size, buf, &e);
        if (recs == 0 && nx == c->size) { rc = 0; goto out; }      /* (no record at all) */
        if (stale_in(c, pos, nx, l, buf)) { rc = -1; goto out; }
        pos = nx;
    }
out:
    free(buf);
    return rc;
}

static int vtc_recognise(const vg_reader *c)
{
    unsigned char *buf = malloc(VTC_CHUNK);
    if (!buf) return 0;
    int ok = 0;
    uint32_t sz[8];
    unsigned jp;
    uint64_t end;
    for (int k = 10; k <= 24 && !ok; ++k) {
        uint64_t mid = VTC_GUID + ((uint64_t)1 << k);
        if (mid + VTC_HEAD > c->size) break;
        uint64_t a = mid - VTC_NEAR, b = mid + VTC_NEAR + VTC_HEAD + 3;
        for (uint64_t s = a + VTC_HEAD;;) {
            uint64_t j = find_soi(c, s, b, buf);
            if (j == UINT64_MAX) break;
            if (rec_at(c, j - VTC_HEAD, sz, &jp, &end) && (jp & 1)) { ok = 1; break; }
            s = j + 1;
        }
    }
    free(buf);
    return ok;
}

static int vtc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ents l;
    memset(&l, 0, sizeof l);
    int w = vtc_walk(c, &l), rc = VG_ERR;
    if (w == 0) seterr(err, errlen, "ampvtc: not an Amplify Texture cache (no page record)");
    else if (w < 0) seterr(err, errlen, "ampvtc: out of memory or more than %u members", (unsigned)VG_MAX_MEMBERS);
    else {
        for (size_t i = 0; i < l.n; ++i) l.e[i].name = (const unsigned char *)l.names + l.name_at[i];
        rc = vgarc_emit(l.e, l.n, 0, VG_IN_CONTAINER, "ampvtc", fn, user, err, errlen);
    }
    ents_free(&l);
    return rc;
}

const vg_plugin vg_plugin_ampvtc = { VG_PLUGIN_ABI, "AMPVTC", 1,
                                     "Amplify Texture virtual texture cache (Disco Elysium's .vtc): every page's JPEG files and zlib planes",
                                     vtc_recognise, vtc_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
