/* hhar.c - the HHAR format plugin, version 1 (vgplugin.h): Sonic Team's Hedgehog Engine archives (.ar, .ar.NN, and the
 * .pfd packs of Sonic Unleashed and Sonic Generations, which are the same layout). A listed-only format: every file is
 * one range of the archive (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side inputs. (A file
 * that is itself coded, as every member of Sonic Unleashed's Xbox 360 .pfd packs is an XMemCompress stream, is decoded
 * by its own plugin: XCOMPRESS.)
 *
 * THE FORMAT (little-endian). A 16-byte header: 0, the header's size (16), an entry's fixed size (20), the alignment the
 * files' data keeps (0x800 in a .pfd, 0x40 or none elsewhere). Then ENTRIES back to back to the archive's end: the
 * entry's size (it ends where the next begins), the file's size, where its data begins (from the entry's start), 8
 * bytes (the file's time stamp), its NUL-terminated name, padding up to its data, its data, padding up to the entry's
 * end.
 *
 * MEMBERS: every file, in archive order, named by its name ('/' and '\' separate folders: arcnames.h); a later file of
 * the same name gets "~2". Recognised: the header as above and a first entry that fits the archive (or no entries).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HH_NAME_MAX 1024u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* an entry at `at`: 1 when it fits the archive, its fields set */
static int entry(const vg_reader *c, uint64_t at, uint32_t *tot, uint32_t *dsz, uint32_t *doff)
{
    unsigned char e[20];
    if (c->size - at < 21 || c->read(c->ctx, at, e, 20) != VG_OK) return 0;
    *tot = rd32(e); *dsz = rd32(e + 4); *doff = rd32(e + 8);
    return *doff > 20 && *doff <= *tot && *dsz <= *tot - *doff && *tot <= c->size - at;
}

static int header(const vg_reader *c)
{
    unsigned char h[16];
    if (c->size < 16 || c->read(c->ctx, 0, h, 16) != VG_OK) return 0;
    if (rd32(h) != 0 || rd32(h + 4) != 16 || rd32(h + 8) != 20) return 0;
    uint32_t a = rd32(h + 12);
    if (a & (a - 1)) return 0;                       /* the alignment: 0 or a power of two */
    uint32_t t, d, o;
    return c->size == 16 || entry(c, 16, &t, &d, &o);
}

static int hhar_recognise(const vg_reader *c) { return header(c); }

static int hhar_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!header(c)) { seterr(err, errlen, "hhar: not a Hedgehog Engine archive (0, 16, 20, an alignment, an entry that fits)"); return VG_ERR; }
    vgarc_entry *e = NULL;
    unsigned char *names = NULL;
    size_t n = 0, cap = 0, nn = 0, ncap = 0;
    size_t *name_at = NULL;
    int rc = VG_ERR;
    uint64_t at = 16;
    while (at < c->size) {
        uint32_t tot, dsz, doff;
        if (!entry(c, at, &tot, &dsz, &doff)) { seterr(err, errlen, "hhar: the entry at %llu does not fit the archive", (unsigned long long)at); goto done; }
        uint32_t room = doff - 20 < HH_NAME_MAX ? doff - 20 : HH_NAME_MAX;
        if (n >= VG_MAX_MEMBERS) { seterr(err, errlen, "hhar: more than %u files", VG_MAX_MEMBERS); goto done; }
        if (n == cap) {
            cap = cap ? cap * 2 : 256;
            vgarc_entry *q = realloc(e, cap * sizeof *q);
            size_t *qa = realloc(name_at, cap * sizeof *qa);
            if (q) e = q;
            if (qa) name_at = qa;
            if (!q || !qa) { seterr(err, errlen, "hhar: out of memory"); goto done; }
        }
        if (ncap - nn < room) {
            ncap = (ncap + room) * 2;
            unsigned char *q = realloc(names, ncap);
            if (!q) { seterr(err, errlen, "hhar: out of memory"); goto done; }
            names = q;
        }
        if (c->read(c->ctx, at + 20, names + nn, room) != VG_OK) { seterr(err, errlen, "hhar: a name does not read"); goto done; }
        const unsigned char *z = memchr(names + nn, 0, room);
        if (!z) { seterr(err, errlen, "hhar: the name at %llu has no end", (unsigned long long)(at + 20)); goto done; }
        memset(&e[n], 0, sizeof e[n]);
        name_at[n] = nn;
        e[n].name_n = (size_t)(z - (names + nn));
        e[n].at = dsz ? at + doff : 0;
        e[n].n = dsz;
        nn += e[n].name_n;
        n++;
        at += tot;
    }
    for (size_t i = 0; i < n; ++i) e[i].name = names + name_at[i];
    rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, "hhar", fn, user, err, errlen);
done:
    free(e);
    free(names);
    free(name_at);
    return rc;
}

const vg_plugin vg_plugin_hhar = {
    VG_PLUGIN_ABI,
    "HHAR",
    1,
    "Sonic Team's Hedgehog Engine archive (.ar, .ar.NN, .pfd: Sonic Unleashed, Sonic Generations)",
    hhar_recognise,
    hhar_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
