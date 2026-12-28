/* gowpak.c - the GOWPAK format plugin, version 1 (vgplugin.h): God of War's (PlayStation 2, 2005) PART1.PAK and
 * PART2.PAK, the two data files of its dual-layer disc (one per layer), whose index is GODOFWAR.TOC beside them. It is a
 * listed-only format: every file is one range of its PAK, so list gives VG_IN_CONTAINER extents and there is no decode
 * and no encoder.
 *
 * SIDE INPUT 1: GODOFWAR.TOC, the index of both PAKs.
 *
 * THE INDEX. Entries of 24 bytes, little-endian: the file's name in 12 bytes (NUL-padded; a name of 12 characters has no
 * NUL), the PAK it lies in (0: PART1.PAK, 1: PART2.PAK), its size in bytes and the 2048-byte sector it begins at in that
 * PAK. The entries end at the index's end or at an entry whose name begins with a NUL (the US disc's index ends in 12
 * bytes of zeros). The game keeps several copies of a file at different sectors of one PAK (a movie or a level close to
 * where it is read): each copy is an entry of its own.
 *
 * THE PAK. The files' bytes at their sectors, each file's sectors back to back; what lies between files (the rest of a
 * file's last sector, the space the mastering left) is no file's. The PAK ends at the end of its last file's last
 * sector: that is how a PAK is told from the other (its size is the one its entries give, rounded up to a sector).
 *
 * MEMBERS: every entry of this PAK, named by its name as one path part (arcnames.h, VGARC_FLAT); the copies of one name,
 * in index order, get "~2", "~3", … A file of no bytes is an empty member.
 *
 * Recognised: never by its bytes alone (arc-classic-b, 12-22: a whole number of sectors took other files); the converter
 * offers it only files named PART<n>.PAK, with the index. A listing wants a whole number of sectors, at least one, and the
 * index: refused unless exactly one PAK number's entries end at the container's size (rounded
 * up to a sector) and every one of them lies inside it.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECTOR 2048u
#define TOC_MAX (16u << 20)        /* an index of at most this many bytes (the US disc's: 40,068) */
#define ENTRY 24u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int whole_sectors(const vg_reader *c)
{
    return c->size >= SECTOR && c->size % SECTOR == 0;
}

/* (arc-classic-b, 12-22) never by its bytes alone: a whole number of sectors is no signature (the members census found
 * it taking NWN2 packets and other sector-sized files); the converter names PART<n>.PAK with its GODOFWAR.TOC */
static int gowpak_recognise(const vg_reader *c)
{
    (void)c;
    return 0;
}

/* the number of entries before the end (an entry whose name begins with a NUL, or the index's end) */
static size_t entries(const unsigned char *t, size_t tn)
{
    size_t n = 0;
    while ((n + 1) * ENTRY <= tn && t[n * ENTRY] != 0) ++n;
    return n;
}

static int gowpak_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const vg_reader *t = &sides[0];
    if (!whole_sectors(c)) { seterr(err, errlen, "gowpak: not a PAK (a whole number of 2048-byte sectors)"); return VG_ERR; }
    if (t->size < ENTRY || t->size > TOC_MAX) { seterr(err, errlen, "gowpak: the index is not GODOFWAR.TOC (%llu bytes)", (unsigned long long)t->size); return VG_ERR; }
    unsigned char *toc = malloc((size_t)t->size);
    vgarc_entry *e = NULL;
    int rc = VG_ERR;
    if (!toc) { seterr(err, errlen, "gowpak: out of memory"); goto done; }
    if (t->read(t->ctx, 0, toc, (size_t)t->size) != VG_OK) { seterr(err, errlen, "gowpak: the index does not read"); goto done; }
    const size_t n = entries(toc, (size_t)t->size);
    if (!n || n > VG_MAX_MEMBERS) { seterr(err, errlen, "gowpak: the index holds no entries"); goto done; }
    /* which PAK this is: the one whose entries end at its size */
    int part = -1, found = 0;
    for (uint32_t p = 0; p < 2; ++p) {
        uint64_t end = 0;
        size_t k = 0;
        for (size_t i = 0; i < n; ++i) {
            const unsigned char *r = toc + i * ENTRY;
            if (rd32(r + 12) != p) continue;
            const uint64_t x = (uint64_t)rd32(r + 20) * SECTOR + rd32(r + 16);
            if (x > end) end = x;
            ++k;
        }
        if (k && (end + SECTOR - 1) / SECTOR * SECTOR == c->size) { part = (int)p; ++found; }
    }
    if (found != 1) {
        seterr(err, errlen, found ? "gowpak: both PAKs' entries end at this size" : "gowpak: no PAK of the index ends at this one's size (%llu bytes)",
               (unsigned long long)c->size);
        goto done;
    }
    for (size_t i = 0; i < n; ++i) {
        const uint32_t p = rd32(toc + i * ENTRY + 12);
        if (p > 1) { seterr(err, errlen, "gowpak: entry %zu names PAK %u (0 or 1)", i, p); goto done; }
    }
    e = calloc(n, sizeof *e);
    if (!e) { seterr(err, errlen, "gowpak: out of memory"); goto done; }
    size_t m = 0;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char *r = toc + i * ENTRY;
        if (rd32(r + 12) != (uint32_t)part) continue;
        size_t k = 0;
        while (k < 12 && r[k]) ++k;
        const uint64_t at = (uint64_t)rd32(r + 20) * SECTOR, len = rd32(r + 16);
        if (at > c->size || len > c->size - at) { seterr(err, errlen, "gowpak: entry %zu lies past the PAK's end", i); goto done; }
        e[m].name = r;
        e[m].name_n = k;
        e[m].at = len ? at : 0;
        e[m].n = len;
        ++m;
    }
    rc = vgarc_emit(e, m, VGARC_FLAT, VG_IN_CONTAINER, "gowpak", fn, user, err, errlen);
done:
    free(e);
    free(toc);
    return rc;
}

/* ---- stage2-archives (12-16): God of War's PAKs ---- */
const vg_plugin vg_plugin_gowpak = {
    VG_PLUGIN_ABI, "GOWPAK", 1,
    "God of War (PS2) PART1.PAK / PART2.PAK (side 1: GODOFWAR.TOC, the index of both): every file a range of its PAK",
    gowpak_recognise, NULL, NULL, NULL, NULL, NULL, NULL,
    1, gowpak_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
