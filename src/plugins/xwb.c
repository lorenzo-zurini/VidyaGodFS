/* xwb.c - the XWB format plugin, version 1 (vgplugin.h): Microsoft XACT wave banks of the original Xbox ("WBND", header
 * versions 1 and 3: Project Gotham Racing 2's data/audio/*.xwb, 253 files of version 1; Burnout 3: Takedown's
 * Tracks/<track>/<route>/*.xwb and the demos on Project Gotham Racing 2's disc, 47 of version 3, seven of them in the
 * compact layout). A listed-only format: every wave is one range of the bank, so list gives VG_IN_CONTAINER extents and
 * there is no decode, no encoder and no record. It reads no side inputs.
 *
 * VERSION 1 (little-endian; read from the real banks): "WBND", 1, a flags word, the number of waves N, a 64-byte name; at
 * 0x50, N entries of 20 bytes (the wave's format, its offset and length from the end of the entries, a loop start and a
 * loop length); the waves' data from 0x50 + 20 N.
 * VERSION 3 (the XACT layout of the Xbox SDK): "WBND", 3, four segments (offset, length: the bank data, the entries, the
 * names, the wave data), then the bank data: flags, N, a 16-byte name, the entry size, the name size, the alignment and a
 * compact format. Entries of 24 bytes: flags and duration, the format, the wave's offset and length (from the wave data
 * segment), a loop region. Compact entries of 4 bytes (the bank data's flags with 0x20000): bits 0-20 the wave's offset in
 * alignment units, bits 21-31 how many bytes short of the next wave's offset (or the wave data's end) it ends. Names, when
 * the names segment is there: NUL-padded, the name size each.
 *
 * MEMBERS: every wave, named by its name in the bank when it has one, else by its place ("0000.snd"; more digits past
 * 9999), its range in the bank (the wave's data as the console reads it: Xbox ADPCM or PCM, no RIFF header). The headers,
 * the entries, the names and the padding between waves stay in the container.
 *
 * Recognised: "WBND" and version 1 or 3; version 1: 1 to 65,536 waves whose entries fit and whose waves lie in the data;
 * version 3: the segments inside the bank, the bank data 40 bytes or more, 1 to 65,536 waves, the entries segment N
 * entries of 24 bytes (or 4 bytes, compact), every wave inside the wave data segment, compact offsets ascending, every
 * compact wave's length not negative.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "xwb"
#define XW_MAX 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, WHO ": ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct xb { vgarc_entry *e; uint32_t n; unsigned char *names; char *gen; } xb;
static void xb_free(xb *X) { free(X->e); free(X->names); free(X->gen); memset(X, 0, sizeof *X); }

static int parse(const vg_reader *c, xb *X, char *err, size_t errlen)
{
    memset(X, 0, sizeof *X);
    unsigned char h[0x50];
    unsigned char *t = NULL;
    if (c->size < 0x50 || c->read(c->ctx, 0, h, 0x50) != VG_OK || memcmp(h, "WBND", 4) != 0) { seterr(err, errlen, "not an XACT wave bank (\"WBND\")"); return VG_ERR; }
    const uint32_t v = le32(h + 4);
    uint32_t n;
    if (v == 1) {
        n = le32(h + 12);
        if (n == 0 || n > XW_MAX || 0x50 + 20ull * n > c->size) { seterr(err, errlen, "%u waves whose entries do not fit", n); return VG_ERR; }
        const uint64_t base = 0x50 + 20ull * n, dl = c->size - base;
        t = malloc(20 * (size_t)n);
        X->e = calloc(n, sizeof *X->e);
        if (!t || !X->e) { seterr(err, errlen, "out of memory"); goto bad; }
        if (c->read(c->ctx, 0x50, t, 20 * (size_t)n) != VG_OK) { seterr(err, errlen, "the entries do not read"); goto bad; }
        for (uint32_t i = 0; i < n; ++i) {
            const uint64_t o = le32(t + 20 * (size_t)i + 4), l = le32(t + 20 * (size_t)i + 8);
            if (o > dl || l > dl - o) { seterr(err, errlen, "wave %u (%llu bytes at %llu) lies outside the wave data", i, (unsigned long long)l, (unsigned long long)o); goto bad; }
            X->e[i].at = l ? base + o : 0;
            X->e[i].n = l;
        }
    } else if (v == 3) {
        uint64_t so[4], sl[4];
        for (int k = 0; k < 4; ++k) {
            so[k] = le32(h + 8 + 8 * k); sl[k] = le32(h + 12 + 8 * k);
            if (so[k] > c->size || sl[k] > c->size - so[k]) { seterr(err, errlen, "segment %d lies outside the bank", k); return VG_ERR; }
        }
        unsigned char b[40];
        if (sl[0] < 40 || c->read(c->ctx, so[0], b, 40) != VG_OK) { seterr(err, errlen, "the bank data does not read"); return VG_ERR; }
        const uint32_t flags = le32(b);
        n = le32(b + 4);
        const uint32_t esz = le32(b + 24), nsz = le32(b + 28), al = le32(b + 32);
        const int compact = (flags & 0x20000) != 0;
        if (n == 0 || n > XW_MAX || esz != (compact ? 4u : 24u) || sl[1] != (uint64_t)esz * n || (compact && (al == 0 || al > (1u << 20)))) {
            seterr(err, errlen, "%u waves whose entries (%u bytes each) do not fill the entries segment", n, esz);
            return VG_ERR;
        }
        t = malloc(esz * (size_t)n);
        X->e = calloc(n, sizeof *X->e);
        if (!t || !X->e) { seterr(err, errlen, "out of memory"); goto bad; }
        if (c->read(c->ctx, so[1], t, esz * (size_t)n) != VG_OK) { seterr(err, errlen, "the entries do not read"); goto bad; }
        const uint64_t wo = so[3], wl = sl[3];
        for (uint32_t i = 0; i < n; ++i) {
            uint64_t o, l;
            if (compact) {
                const uint32_t e = le32(t + 4 * (size_t)i);
                o = (uint64_t)(e & 0x1FFFFF) * al;
                const uint64_t next = i + 1 < n ? (uint64_t)(le32(t + 4 * (size_t)(i + 1)) & 0x1FFFFF) * al : wl;
                if (next < o || next - o < (e >> 21) || next > wl) { seterr(err, errlen, "compact wave %u does not end after its start", i); goto bad; }
                l = next - o - (e >> 21);
            } else {
                o = le32(t + 24 * (size_t)i + 8); l = le32(t + 24 * (size_t)i + 12);
            }
            if (o > wl || l > wl - o) { seterr(err, errlen, "wave %u (%llu bytes at %llu) lies outside the wave data", i, (unsigned long long)l, (unsigned long long)o); goto bad; }
            X->e[i].at = l ? wo + o : 0;
            X->e[i].n = l;
        }
        if (sl[2] && nsz && nsz <= 256 && sl[2] >= (uint64_t)nsz * n) {
            X->names = malloc((size_t)nsz * n);
            if (!X->names || c->read(c->ctx, so[2], X->names, (size_t)nsz * n) != VG_OK) { seterr(err, errlen, "the names do not read"); goto bad; }
            for (uint32_t i = 0; i < n; ++i) {
                const unsigned char *s = X->names + (size_t)nsz * i;
                const size_t l = strnlen((const char *)s, nsz);
                if (l) { X->e[i].name = s; X->e[i].name_n = l; }
            }
        }
    } else {
        seterr(err, errlen, "an XACT wave bank of version %u (1 and 3 are read)", v);
        return VG_ERR;
    }
    free(t);
    t = NULL;
    X->n = n;
    unsigned w = 4;
    for (uint32_t k = n - 1; k >= 10000; k /= 10) ++w;
    X->gen = malloc((size_t)n * 16);
    if (!X->gen) { seterr(err, errlen, "out of memory"); goto bad; }
    for (uint32_t i = 0; i < n; ++i)
        if (!X->e[i].name) {
            char *g = X->gen + 16 * (size_t)i;
            X->e[i].name = (const unsigned char *)g;
            X->e[i].name_n = (size_t)snprintf(g, 16, "%0*u.snd", (int)w, i);
        }
    return VG_OK;
bad:
    free(t);
    xb_free(X);
    return VG_ERR;
}

static int xw_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 0x50 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "WBND", 4) != 0) return 0;
    xb X;
    if (parse(c, &X, NULL, 0) != VG_OK) return 0;
    xb_free(&X);
    return 1;
}

static int xw_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xb X;
    if (parse(c, &X, err, errlen) != VG_OK) return VG_ERR;
    const int rc = vgarc_emit(X.e, X.n, VGARC_FLAT, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    xb_free(&X);
    return rc;
}

const vg_plugin vg_plugin_xwb = {
    VG_PLUGIN_ABI,
    "XWB",
    1,
    "Xbox XACT wave bank (\"WBND\" versions 1 and 3, compact entries too): every wave's data, listed",
    xw_recognise,
    xw_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
