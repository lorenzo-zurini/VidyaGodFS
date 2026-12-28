/* sc3bld.c - the SC3BLD format plugin, version 1 (vgplugin.h): SimCity 3000's building packages (Buildings/<name>.bld, the
 * landmarks the Building Architect Tool made: "Den Burg Bruges.bld", 17 in SimCity 3000 Unlimited). A listed-only
 * format: every resource is one range of the package, so list gives VG_IN_CONTAINER extents and there is no decode, no
 * encoder and no record. It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the 17 real files): D7 81 C3 80, then an INDEX of slots of 20 bytes (1,024 in
 * every file): a resource's type, group and instance (32 bits each), where it begins and its size; a slot of size 0 is
 * unused. The resources back to back from the index's end (the first resource's place) to the file's end.
 *
 * MEMBERS: every used slot's resource, "<type>/<group>-<instance>" in 8 hex digits each ("c3f8d4a9/a3f8d615-e3f87b0c").
 *
 * Recognised: the magic, the index's end (the smallest place a used slot names) 4 + 20 x N for N of 1 to 65,536, every
 * used slot inside the file after the index, no two resources overlapping.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SB_SLOT 20u
#define SB_MAX 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "sc3bld: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct sbe { uint64_t at, n; uint32_t t, g, i; } sbe;
static int by_at(const void *a, const void *b) { const sbe *x = a, *y = b; return x->at < y->at ? -1 : x->at > y->at; }

/* the used slots, sorted by place; their count (0: not this format, why in err) */
static size_t slots(const vg_reader *c, sbe **out, char *err, size_t errlen)
{
    *out = NULL;
    unsigned char h[4 + SB_SLOT];
    static const unsigned char M[4] = { 0xD7, 0x81, 0xC3, 0x80 };
    if (c->size < 4 + SB_SLOT || c->read(c->ctx, 0, h, 4 + SB_SLOT) != VG_OK || memcmp(h, M, 4) != 0) { seterr(err, errlen, "no D7 81 C3 80"); return 0; }
    /* the index ends where the first slot's resource begins (slot 0 is used in every file; else the walk finds it) */
    const uint64_t first = rd32(h + 4 + 12);
    if (first < 4 + SB_SLOT || (first - 4) % SB_SLOT || (first - 4) / SB_SLOT > SB_MAX || first > c->size || rd32(h + 4 + 16) == 0) { seterr(err, errlen, "slot 0 does not end the index"); return 0; }
    const size_t ns = (size_t)((first - 4) / SB_SLOT);
    unsigned char *t = malloc(ns * SB_SLOT);
    sbe *e = malloc(ns * sizeof *e);
    size_t n = 0;
    if (!t || !e || c->read(c->ctx, 4, t, ns * SB_SLOT) != VG_OK) { seterr(err, errlen, "the index does not read"); goto bad; }
    for (size_t k = 0; k < ns; ++k) {
        const unsigned char *s = t + k * SB_SLOT;
        const uint64_t at = rd32(s + 12), sz = rd32(s + 16);
        if (!sz) continue;
        if (at < first || at > c->size || sz > c->size - at) { seterr(err, errlen, "slot %zu (%llu bytes at %llu) is not inside the resources", k, (unsigned long long)sz, (unsigned long long)at); goto bad; }
        e[n++] = (sbe){ at, sz, rd32(s), rd32(s + 4), rd32(s + 8) };
    }
    qsort(e, n, sizeof *e, by_at);
    for (size_t k = 1; k < n; ++k) if (e[k].at < e[k - 1].at + e[k - 1].n) { seterr(err, errlen, "two resources overlap at %llu", (unsigned long long)e[k].at); goto bad; }
    if (!n) { seterr(err, errlen, "no resources"); goto bad; }   /* (never: slot 0 is used; its resource ends the index) */
    free(t);
    *out = e;
    return n;
bad:
    free(t);
    free(e);
    return 0;
}

static int sb_recognise(const vg_reader *c)
{
    sbe *e;
    size_t n = slots(c, &e, NULL, 0);
    free(e);
    return n > 0;
}

static int sb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sbe *s;
    const size_t n = slots(c, &s, err, errlen);
    if (!n) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    char *nm = malloc(n * 32);
    int rc = VG_ERR;
    if (!e || !nm) { seterr(err, errlen, "out of memory"); goto done; }
    for (size_t k = 0; k < n; ++k) {
        snprintf(nm + 32 * k, 32, "%08x/%08x-%08x", s[k].t, s[k].g, s[k].i);
        e[k].name = (const unsigned char *)(nm + 32 * k); e[k].name_n = strlen(nm + 32 * k);
        e[k].at = s[k].at; e[k].n = s[k].n;
    }
    rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, "sc3bld", fn, user, err, errlen);
done:
    free(e);
    free(nm);
    free(s);
    return rc;
}

const vg_plugin vg_plugin_sc3bld = {
    VG_PLUGIN_ABI, "SC3BLD", 1,
    "SimCity 3000 building package (Buildings/*.bld: D7 81 C3 80, an index of 20-byte type, group and instance slots, "
    "the resources back to back); listed",
    sb_recognise, sb_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
