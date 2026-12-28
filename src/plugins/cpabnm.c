/* cpabnm.c - the CPABNM format plugin, version 1 (vgplugin.h): the .bnm sound banks of Ubisoft's CPA engine (Rayman 2,
 * Tonic Trouble: Data/World/Sound/Bnk_<n>.bnm). It is a listed-only format: every sound is one range of the bank, so
 * list gives VG_IN_CONTAINER extents and there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian). A 44-byte header: a version (0), the events' offset (44) and count, the resources' offset
 * and count, then three data starts (equal in every bank met: S) and three data ends E0 <= E1 <= E2 (E2: the file's
 * size). The events, 32 bytes each, then the resources, 92 bytes each: an id, its kind, ..., its data's size (+0x0C)
 * and offset (+0x10), its rate, bits and channels, and its file name (20 bytes at +0x48). Three data regions, one per
 * kind of sound, told apart by the name: a PCM sound ("x.WAV") lies in [S, E0) at S + offset; a sound named "x.apm"
 * lies in [E0, E1) at E0 + offset (or, when it does not fit there, in an external .apm stream file: not here); a sound
 * named after the bank itself ("Bnk_22.bnm", ADPCM) lies in [E1, E2) at its offset from the file's start. Across all
 * 498 banks of Rayman 2 and Tonic Trouble the sounds so placed cover the three regions exactly. A sound's data is plain
 * audio, as the engine plays it.
 *
 * MEMBERS: every sound whose data lies inside its region, named by its file name ("Pal.WAV"; the bank-named ones
 * "Bnk_22.bnm" too, so they get "~2", "~3", ... in resource order), at its data. Recognised: the version, the events
 * right after the header, the resources right after the events and before the data, the regions in order inside the
 * file.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EV 32u
#define RES 92u

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

typedef struct bhead { uint32_t nev, roff, nres, ds, e0, e1, e2; } bhead;

static int head(const vg_reader *c, bhead *h)
{
    unsigned char b[44];
    if (c->size < 44 || c->read(c->ctx, 0, b, 44) != VG_OK) return 0;
    if (rd32(b) != 0 || rd32(b + 4) != 44) return 0;
    h->nev = rd32(b + 8); h->roff = rd32(b + 12); h->nres = rd32(b + 16);
    h->ds = rd32(b + 20); h->e0 = rd32(b + 32); h->e1 = rd32(b + 36); h->e2 = rd32(b + 40);
    if (h->nev > 65536 || h->nres > 65536) return 0;
    if ((uint64_t)44 + (uint64_t)EV * h->nev != h->roff) return 0;
    if ((uint64_t)h->roff + (uint64_t)RES * h->nres > h->ds || h->ds > h->e0 || h->e0 > h->e1 || h->e1 > h->e2 || h->e2 > c->size) return 0;
    if (rd32(b + 24) != h->ds || rd32(b + 28) != h->ds) return 0;
    return 1;
}

static int cpabnm_recognise(const vg_reader *c)
{
    bhead h;
    return head(c, &h);
}

static int cpabnm_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    bhead h;
    if (!head(c, &h)) { seterr(err, errlen, "cpabnm: not a CPA sound bank (its header)"); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *r = malloc((size_t)RES * h.nres);
    vgarc_entry *e = calloc(h.nres, sizeof *e);
    char *names = malloc((size_t)h.nres * 32);
    if (!r || !e || !names) { seterr(err, errlen, "cpabnm: out of memory"); goto done; }
    if (c->read(c->ctx, h.roff, r, (size_t)RES * h.nres) != VG_OK) { seterr(err, errlen, "cpabnm: the bank does not read"); goto done; }
    size_t ne = 0;
    for (uint32_t i = 0; i < h.nres; ++i) {
        const unsigned char *x = r + (size_t)RES * i;
        uint64_t n = rd32(x + 0x0C), off = rd32(x + 0x10);
        char *nm = names + (size_t)i * 32;
        size_t k = 0;
        while (k < 20 && x[0x48 + k]) { nm[k] = (char)x[0x48 + k]; ++k; }
        if (!k || !n) continue;
        /* the region by the name: "*.apm" the second, the bank's own name the third, else the first */
        uint64_t lo = h.ds, hi = h.e0, base = h.ds;
        if (k >= 4 && (!memcmp(nm + k - 4, ".apm", 4) || !memcmp(nm + k - 4, ".APM", 4))) { lo = h.e0; hi = h.e1; base = h.e0; }
        else if (k >= 4 && (!memcmp(nm + k - 4, ".bnm", 4) || !memcmp(nm + k - 4, ".BNM", 4))) { lo = h.e1; hi = h.e2; base = 0; }
        if (base + off < lo || base + off > hi || n > hi - (base + off)) continue;   /* (not here: an external stream) */
        e[ne].name = (const unsigned char *)nm;
        e[ne].name_n = k;
        e[ne].at = base + off;
        e[ne].n = n;
        ++ne;
    }
    rc = vgarc_emit(e, ne, VGARC_FLAT, VG_IN_CONTAINER, "cpabnm", fn, user, err, errlen);
done:
    free(r); free(e); free(names);
    return rc;
}

/* ---- arc-codecs (12-21): Ubisoft CPA's sound banks ---- */
const vg_plugin vg_plugin_cpabnm = {
    VG_PLUGIN_ABI, "CPABNM", 1,
    "Ubisoft CPA sound bank (Rayman 2, Tonic Trouble .bnm): every sound a range of the bank",
    cpabnm_recognise, cpabnm_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
