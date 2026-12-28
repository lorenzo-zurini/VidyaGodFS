/* drs.c - the DRS format plugin, version 1 (vgplugin.h): the resource archives of Ensemble Studios' Genie engine (Age of
 * Empires II: The Age of Kings and The Conquerors, their patches and mods: Data/graphics.drs, interfac.drs, sounds.drs,
 * terrain.drs, gamedata*.drs). It is a listed-only format: every file is one range of the archive, uncompressed, so list
 * gives VG_IN_CONTAINER extents and there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian). A 64-byte header: a 40-byte copyright text ("Copyright (c) 1997 Ensemble Studios." then
 * 0x1A and NULs), the version "1.00" (4 bytes), the archive's kind ("tribe", NUL-padded to 12 bytes), the number of
 * TABLES (32-bit) and where the first file's data starts (32-bit). Then a 12-byte entry per table: its file type as 4
 * bytes stored reversed ("anib" for bina, " pls" for slp, " vaw" for wav), where its entries are, and how many. A
 * table's entries are 12 bytes each: the file's id, where its data is, and its size (32-bit each). The files' data
 * follows, uncompressed.
 *
 * MEMBERS: every file, table by table and in each table's order, named "<id>.<type>": the id in decimal, the type its 4
 * bytes put back in order without the spaces they are padded with ("50500.slp", "53201.wav", "50001.bina"), one path
 * part (arcnames.h, VGARC_FLAT: a type's odd bytes escaped as %XX). Two files of one name (an id twice in one table):
 * the later gets "~2", "~3", ... A file of no bytes is an empty member. Files may share bytes; the header, the tables and
 * any gap are not a file's (they stay in the archive, which a listed format keeps whole).
 *
 * Recognised: "Copyright (c) " at 0, "1.00" at 40, 1 to DRS_MAX_TABLES tables whose 12-byte entries fit after the header.
 * Refused: a table whose entries do not fit in the archive, a file whose data runs past the archive's end or starts
 * before the first file's data, more than VG_MAX_MEMBERS files.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DRS_HEAD 64u
#define DRS_MAX_TABLES 256u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "drs: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the header and the table entries (tab: ntables x 12 bytes), checked to fit */
static int header(const vg_reader *c, uint32_t *ntab, uint32_t *first, unsigned char *tab)
{
    unsigned char h[DRS_HEAD];
    if (c->size < DRS_HEAD || c->read(c->ctx, 0, h, DRS_HEAD) != VG_OK) return 0;
    if (memcmp(h, "Copyright (c) ", 14) != 0 || memcmp(h + 40, "1.00", 4) != 0) return 0;
    *ntab = rd32(h + 56); *first = rd32(h + 60);
    if (*ntab < 1 || *ntab > DRS_MAX_TABLES || DRS_HEAD + 12ull * *ntab > c->size) return 0;
    if (tab && c->read(c->ctx, DRS_HEAD, tab, 12u * (size_t)*ntab) != VG_OK) return 0;
    return 1;
}

static int drs_recognise(const vg_reader *c)
{
    uint32_t n, f;
    return header(c, &n, &f, NULL);
}

static int drs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char tab[12 * DRS_MAX_TABLES];
    uint32_t nt, first;
    if (!header(c, &nt, &first, tab)) { seterr(err, errlen, "not a Genie DRS archive (\"Copyright (c) \", \"1.00\" and tables that fit)"); return VG_ERR; }
    uint64_t total = 0;
    for (uint32_t t = 0; t < nt; ++t) {
        const uint64_t at = rd32(tab + 12 * t + 4), n = rd32(tab + 12 * t + 8);
        if (at > c->size || n > (c->size - at) / 12) { seterr(err, errlen, "table %u's %llu entries do not fit in the archive", t, (unsigned long long)n); return VG_ERR; }
        total += n;
    }
    if (total > VG_MAX_MEMBERS) { seterr(err, errlen, "%llu files (at most %u)", (unsigned long long)total, VG_MAX_MEMBERS); return VG_ERR; }
    vgarc_entry *e = calloc(total ? (size_t)total : 1, sizeof *e);
    char *names = malloc((total ? (size_t)total : 1) * 16);
    unsigned char *ent = NULL;
    int rc = VG_ERR;
    if (!e || !names) { seterr(err, errlen, "out of memory"); goto done; }
    size_t k = 0;
    for (uint32_t t = 0; t < nt; ++t) {
        const uint64_t at = rd32(tab + 12 * t + 4), n = rd32(tab + 12 * t + 8);
        char type[5];
        size_t tn = 0;
        for (int b = 3; b >= 0; --b) if (tab[12 * t + b] != ' ') type[tn++] = (char)tab[12 * t + b];   /* (stored reversed) */
        type[tn] = 0;
        free(ent);
        ent = malloc(n ? 12 * (size_t)n : 1);
        if (!ent) { seterr(err, errlen, "out of memory"); goto done; }
        if (n && c->read(c->ctx, at, ent, 12 * (size_t)n) != VG_OK) { seterr(err, errlen, "table %u's entries do not read", t); goto done; }
        for (uint64_t i = 0; i < n; ++i, ++k) {
            const unsigned char *r = ent + 12 * i;
            const uint64_t fat = rd32(r + 4), len = rd32(r + 8);
            if (len && (fat < first || fat > c->size || len > c->size - fat)) {
                seterr(err, errlen, "table %u's file %llu (id %u) lies outside the files' data", t, (unsigned long long)i, rd32(r));
                goto done;
            }
            char *nm = names + 16 * k;
            int w = snprintf(nm, 16, "%u.%s", rd32(r), type);
            e[k].name = (const unsigned char *)nm;
            e[k].name_n = (size_t)w;
            e[k].at = len ? fat : 0;
            e[k].n = len;
        }
    }
    rc = vgarc_emit(e, k, VGARC_FLAT, VG_IN_CONTAINER, "drs", fn, user, err, errlen);
done:
    free(ent);
    free(names);
    free(e);
    return rc;
}

const vg_plugin vg_plugin_drs = {
    VG_PLUGIN_ABI,
    "DRS",
    1,
    "Ensemble Studios' Genie engine resource archive (Age of Empires II's .drs: slp, wav and bina files by id), listed",
    drs_recognise,
    drs_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
