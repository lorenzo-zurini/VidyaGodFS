/* sh1arc.c - the SH1ARC format plugin, version 1 (vgplugin.h): Silent Hill's (PlayStation, 1999) two data blobs, SILENT
 * (80 MB: every model, texture, sound bank and script) and HILL (456 MB: the XA voice and music streams and the rest), in
 * the root of the disc. A listed-only format with ONE SIDE INPUT: the game's boot executable (SLUS_007.07 on the US disc,
 * the program SYSTEM.CNF boots), which holds the only table of the blobs' files. Every file is one range of the blob, so
 * list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record.
 *
 * THE TABLE (little-endian; read from SLUS_007.07; the layout as the game's decompilation names it). 2,074 entries of 12
 * bytes, by ascending start: word 0 the file's first DISC sector (bits 0-18) and its size in 256-byte blocks (bits
 * 19-31: not used here, see below); word 1 the folder's index (bits 0-3) and the name's first four characters (bits 4-27,
 * 6 bits each, a character's code minus 0x20); word 2 the name's last four characters (bits 0-23) and the extension's
 * index (bits 24-27; 15: none, the XA streams). Right after the table, a NULL-ended array of pointers (the executable's
 * load address from its PS-X EXE header) to the folder names ("\1ST\", "\ANIM\", ... "\XA\"), then to the extensions
 * (".TIM", ".VAB", ... ".CMP"). The plugin finds the table by that array: the first run of 2 to 16 pointers to strings
 * that begin and end with '\', followed directly by 1 to 16 pointers to strings that begin with '.', then a zero word;
 * the table is the run of valid entries (start sectors ascending, names of A-Z 0-9 _ and space, folder and extension
 * indexes inside the arrays) that ends where the array begins.
 *
 * THE BLOB. SILENT begins at disc sector 64 and HILL right after it (39,359 on the US disc). A blob is a whole number N of
 * sectors, of 2,048 bytes (its user data, as a cooked image holds it) or of 2,336 bytes (as the ISO9660 plugin lists a
 * file on a raw track that lies on any Form 2 sector, as HILL does: each sector from its subheader on). Which blob the
 * container is, is found from the table: the one entry start B and the sector size such that N sectors from B end at
 * another entry's start or exactly at the last file's end (its size in sectors: its 256-byte blocks rounded up, or for an
 * XA stream the number its name ends with, "ZZ_14239"); when more than one place fits (SILENT's size fits twice on the
 * US disc), the one at the table's first entry, else the one ending at the last file's end. A file runs from its start to the next file's start (or to the
 * blob's end): the sizes are not used otherwise, so every sector of the blob is in a file (the files' own padding to
 * their last sector included). Two entries with the same start (7 on the US disc) name the same range.
 *
 * MEMBERS: every file in the blob, named "<folder>/<name>.<ext>" from the arrays ("1ST/2ZANKO80.TIM", "XA/05_02152"),
 * its range [start - B, next - B) sectors of the blob.
 *
 * Recognised: never by the blob's bytes alone (it has no header): the converter gives SH1ARC a disc's files named SILENT
 * and HILL with the boot executable of the same disc as the side input. Refused: an executable that is not a PS-X EXE or
 * is over 4 MiB, no table found, a blob that matches no entry and sector size (or more than one).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "sh1arc"
#define EXE_MAX (4u << 20)
#define FT_MAX 65536u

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

typedef struct ft_entry { uint32_t start, sectors; char name[24]; size_t name_n; } ft_entry;

/* the string a pointer names in the executable (NUL-terminated within 16 bytes), or NULL */
static const char *str_at(const unsigned char *x, size_t n, uint32_t base, uint32_t p, size_t *len)
{
    if (p < base) return NULL;
    const uint64_t o = (uint64_t)(p - base) + 0x800;
    if (o >= n) return NULL;
    for (size_t k = 0; k < 16 && o + k < n; ++k)
        if (!x[o + k]) { *len = k; return k ? (const char *)x + o : NULL; }
    return NULL;
}

/* the table: entries (malloc'd), sorted by start. VG_OK or VG_ERR (err) */
static int read_table(const vg_reader *exe, ft_entry **out, uint32_t *nout, char *err, size_t errlen)
{
    *out = NULL;
    if (exe->size < 0x800 + 16 || exe->size > EXE_MAX) { seterr(err, errlen, "the executable is not a PS-X EXE of at most 4 MiB"); return VG_ERR; }
    const size_t n = (size_t)exe->size;
    unsigned char *x = malloc(n);
    ft_entry *E = NULL;
    int rc = VG_ERR;
    if (!x) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    if (exe->read(exe->ctx, 0, x, n) != VG_OK || memcmp(x, "PS-X EXE", 8) != 0) { seterr(err, errlen, "the executable is not a PS-X EXE"); goto done; }
    const uint32_t base = le32(x + 0x18);
    /* the folder and extension pointer arrays */
    const char *dirs[16], *exts[16];
    size_t dirn[16], extn[16];
    unsigned nd = 0, ne = 0;
    size_t arr = 0;
    for (size_t o = 0x800; o + 4 <= n && !arr; o += 4) {
        unsigned d = 0, e = 0;
        size_t q = o, l;
        const char *s;
        while (d < 16 && q + 4 <= n && (s = str_at(x, n, base, le32(x + q), &l)) && l >= 2 && s[0] == '\\' && s[l - 1] == '\\') { dirs[d] = s; dirn[d] = l; ++d; q += 4; }
        if (d < 2) continue;
        while (e < 16 && q + 4 <= n && (s = str_at(x, n, base, le32(x + q), &l)) && l >= 2 && s[0] == '.') { exts[e] = s; extn[e] = l; ++e; q += 4; }
        if (e < 1 || q + 4 > n || le32(x + q) != 0) continue;
        arr = o; nd = d; ne = e;
    }
    if (!arr) { seterr(err, errlen, "no file table in the executable (no folder and extension name arrays)"); goto done; }
    /* the entries, backwards from the array */
    size_t first = arr;
    uint32_t next_start = 0xFFFFFFFFu;
    while (first >= 0x800 + 12 && (arr - first) / 12 < FT_MAX) {
        const unsigned char *p = x + first - 12;
        const uint32_t a = le32(p), b = le32(p + 4), c = le32(p + 8);
        const uint32_t start = a & 0x7FFFF, dir = b & 15, ext = (c >> 24) & 0xFF;
        if (start < 16 || start > next_start || dir >= nd || (ext >= ne && ext != 15)) break;
        int ok = 1;
        for (int k = 0; k < 8 && ok; ++k) {
            const unsigned ch = 0x20 + ((k < 4 ? b >> (4 + 6 * k) : c >> (6 * (k - 4))) & 63);
            if (!(ch == ' ' || ch == '_' || (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z'))) ok = 0;
        }
        if (!ok || ((b >> 4) & 63) == 0) break;   /* (a name begins with a character) */
        next_start = start;
        first -= 12;
    }
    const uint32_t ne2 = (uint32_t)((arr - first) / 12);
    if (ne2 < 2) { seterr(err, errlen, "the file table before the name arrays has fewer than 2 entries"); goto done; }
    E = calloc(ne2, sizeof *E);
    if (!E) { seterr(err, errlen, "out of memory"); goto done; }
    for (uint32_t i = 0; i < ne2; ++i) {
        const unsigned char *p = x + first + 12 * (size_t)i;
        const uint32_t a = le32(p), b = le32(p + 4), c = le32(p + 8), dir = b & 15, ext = (c >> 24) & 0xFF;
        ft_entry *f = &E[i];
        f->start = a & 0x7FFFF;
        size_t k = 0;
        for (size_t j = 1; j + 1 < dirn[dir]; ++j) f->name[k++] = dirs[dir][j];   /* "\1ST\" -> "1ST" */
        f->name[k++] = '/';
        size_t nl = 0;
        char nm[8];
        for (int j = 0; j < 8; ++j) nm[j] = (char)(0x20 + ((j < 4 ? b >> (4 + 6 * j) : c >> (6 * (j - 4))) & 63));
        for (nl = 8; nl && nm[nl - 1] == ' '; --nl) {}
        memcpy(f->name + k, nm, nl); k += nl;
        if (ext != 15) { memcpy(f->name + k, exts[ext], extn[ext]); k += extn[ext]; }
        f->name_n = k;
        /* its size in sectors: 256-byte blocks, or for an XA stream (no extension) the number its name ends with */
        f->sectors = (uint32_t)(((uint64_t)(a >> 19) * 256 + 2047) / 2048);
        if (ext == 15) {
            const char *u = memchr(nm, '_', nl);
            if (u && u + 1 < nm + nl) {
                uint32_t v = 0;
                const char *q;
                for (q = u + 1; q < nm + nl && *q >= '0' && *q <= '9'; ++q) v = v * 10 + (uint32_t)(*q - '0');
                if (q == nm + nl) f->sectors = v;
            }
        }
    }
    *out = E; *nout = ne2; E = NULL;
    rc = VG_OK;
done:
    free(E);
    free(x);
    return rc;
}

static int sh_recognise(const vg_reader *c) { (void)c; return 0; }   /* (never by its bytes alone: see the top) */

static int sh_list_sides(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ft_entry *E;
    uint32_t n;
    if (read_table(&sides[0], &E, &n, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    vgarc_entry *e = NULL;
    /* which blob: the entry start B and sector size whose N sectors end at another start or at the last file's end.
     * More than one: the one at the table's first start (SILENT), else the one ending at the last file's end (HILL). */
    uint32_t B = 0, ss = 0, N = 0, matches = 0, ib = 0, pick = 0;
    static const uint32_t SS[2] = { 2048, 2336 };
    const uint64_t last_end = (uint64_t)E[n - 1].start + E[n - 1].sectors;
    for (int s = 0; s < 2; ++s) {
        if (!c->size || c->size % SS[s] || c->size / SS[s] > 0x7FFFF) continue;
        const uint32_t nn = (uint32_t)(c->size / SS[s]);
        for (uint32_t i = 0, j = 0; i < n; ++i) {
            if (i && E[i].start == E[i - 1].start) continue;
            const uint64_t end = (uint64_t)E[i].start + nn;
            while (j < n && E[j].start < end) ++j;
            const int at_start = j < n && E[j].start == end, at_last = j == n && end == last_end;
            if (!at_start && !at_last) continue;
            const uint32_t rank = i == 0 ? 2 : at_last ? 1 : 0;
            ++matches;
            if (matches == 1 || rank > pick) { B = E[i].start; ss = SS[s]; N = nn; ib = i; pick = rank; }
            else if (rank == pick) pick = 3;   /* (two of the same rank: ambiguous) */
        }
    }
    if (!matches || (matches > 1 && (pick == 0 || pick == 3))) {
        seterr(err, errlen, matches ? "the blob matches %u places in the file table" : "the blob (%llu bytes) matches no place in the file table", matches, (unsigned long long)c->size);
        goto done;
    }
    uint32_t ie = ib;
    while (ie < n && E[ie].start < (uint64_t)B + N) ++ie;
    e = calloc(ie - ib, sizeof *e);
    if (!e) { seterr(err, errlen, "out of memory"); goto done; }
    for (uint32_t i = ib; i < ie; ++i) {
        uint32_t k = i + 1;
        while (k < ie && E[k].start == E[i].start) ++k;
        const uint64_t next = k < ie ? E[k].start : (uint64_t)B + N;
        vgarc_entry *x = &e[i - ib];
        x->name = (const unsigned char *)E[i].name;
        x->name_n = E[i].name_n;
        x->at = (uint64_t)(E[i].start - B) * ss;
        x->n = (next - E[i].start) * ss;
    }
    rc = vgarc_emit(e, ie - ib, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
done:
    free(e);
    free(E);
    return rc;
}

const vg_plugin vg_plugin_sh1arc = {
    VG_PLUGIN_ABI, "SH1ARC", 1,
    "Silent Hill (PlayStation) SILENT and HILL blobs (side 1: the disc's boot executable, SLUS_007.07, whose file table names them): every file a range of sectors",
    sh_recognise, NULL, NULL, NULL, NULL, NULL, NULL,
    1, sh_list_sides, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
