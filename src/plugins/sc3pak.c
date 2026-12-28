/* sc3pak.c - the SC3PAK format plugin, version 1 (vgplugin.h): SimCity 3000's settings pack (Apps/Sys/SYS.PAK of
 * SimCity 3000 Unlimited: the game's .ini files, each kept as its lines). A listed-only format: every file is one range
 * of the pack (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from SYS.PAK itself: the number of files (32-bit), then per file its name's
 * length (32-bit), its name (no NUL) and its data's offset (32-bit); the files' data back to back from where that
 * directory ends, in the directory's order, each running to the next one's offset (the last to the pack's end). A
 * file's data is its .ini's lines: their number (32-bit), then per line its length (32-bit) and its bytes (no line
 * end), so a file is exactly that walk long.
 *
 * MEMBERS: every file by its name, as the pack keeps it (its lines with their lengths: the game reads them so), one
 * path part (arcnames.h's flat rule; a repeated name gets "~2").
 * Recognised by its whole structure: a count of 1 to 65536 files, every name 1 to 255 printable bytes, the first offset
 * where the directory ends, the offsets in order within the pack, and every file's lines filling its range exactly.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SC_MAX_FILES 65536u
#define SC_MAX_NAME 255u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    if (at > c->size || n > c->size - at) return VG_ERR;
    return n ? c->read(c->ctx, at, buf, n) : VG_OK;
}

typedef struct scfile { uint64_t name_at; uint32_t name_n; uint64_t at, n; } scfile;
typedef struct scpak { scfile *f; uint32_t n; unsigned char *names; size_t names_n; } scpak;

static void scfree(scpak *p) { free(p->f); free(p->names); memset(p, 0, sizeof *p); }

/* whether the lines of the file at [at, at + n) fill it exactly */
static int lines_fill(const vg_reader *c, uint64_t at, uint64_t n)
{
    unsigned char b[4];
    if (n < 4 || rd(c, at, b, 4) != VG_OK) return 0;
    const uint64_t end = at + n;
    uint64_t lines = rd32(b), q = at + 4;
    if (lines > (n - 4) / 4) return 0;
    for (uint64_t i = 0; i < lines; i++) {
        if (end - q < 4 || rd(c, q, b, 4) != VG_OK) return 0;
        q += 4;
        const uint64_t len = rd32(b);
        if (len > end - q) return 0;
        q += len;
    }
    return q == end;
}

/* the directory read and checked; every file's lines walked when `all`, else the first's (recognise) */
static int scopen(const vg_reader *c, scpak *p, int all, char *err, size_t errlen)
{
    memset(p, 0, sizeof *p);
    unsigned char b[4];
    if (rd(c, 0, b, 4) != VG_OK) { seterr(err, errlen, "sc3pak: too small"); return VG_ERR; }
    const uint32_t n = rd32(b);
    if (n == 0 || n > SC_MAX_FILES || (uint64_t)n * 9 > c->size - 4) { seterr(err, errlen, "sc3pak: %u files do not fit", n); return VG_ERR; }
    p->f = calloc(n, sizeof *p->f);
    p->names = malloc((size_t)n * SC_MAX_NAME);
    if (!p->f || !p->names) { scfree(p); seterr(err, errlen, "sc3pak: out of memory"); return VG_ERR; }
    uint64_t q = 4;
    for (uint32_t i = 0; i < n; i++) {
        if (rd(c, q, b, 4) != VG_OK) goto cut;
        const uint32_t len = rd32(b);
        if (len == 0 || len > SC_MAX_NAME) { seterr(err, errlen, "sc3pak: file %u's name of %u bytes", i, len); goto bad; }
        unsigned char *nm = p->names + p->names_n;
        if (rd(c, q + 4, nm, len) != VG_OK || rd(c, q + 4 + len, b, 4) != VG_OK) goto cut;
        for (uint32_t k = 0; k < len; k++)
            if (nm[k] < 0x20 || nm[k] == 0x7f) { seterr(err, errlen, "sc3pak: file %u's name is not one", i); goto bad; }
        p->f[i].name_at = p->names_n;
        p->f[i].name_n = len;
        p->f[i].at = rd32(b);
        p->names_n += len;
        q += 8 + (uint64_t)len;
    }
    p->n = n;
    for (uint32_t i = 0; i < n; i++) {
        const uint64_t at = p->f[i].at, end = i + 1 < n ? p->f[i + 1].at : c->size;
        if ((i == 0 && at != q) || at > end || end > c->size) { seterr(err, errlen, "sc3pak: file %u's offset %llu is out of order", i, (unsigned long long)at); goto bad; }
        p->f[i].n = end - at;
        if ((all || i == 0) && !lines_fill(c, at, p->f[i].n)) { seterr(err, errlen, "sc3pak: file %u's lines do not fill its %llu bytes", i, (unsigned long long)p->f[i].n); goto bad; }
    }
    return VG_OK;
cut:
    seterr(err, errlen, "sc3pak: the directory runs past the pack's end");
bad:
    scfree(p);
    return VG_ERR;
}

/* (arc-recmem, 12-23) scopen(c, all 0)'s answer with no tables: it allocated room for the files the first word says
 * (up to 65,536 names of 255 bytes) before reading a single entry. The directory is walked entry by entry, keeping the
 * first file's place and the one before each. */
static int sc_recognise(const vg_reader *c)
{
    unsigned char b[4], nm[SC_MAX_NAME];
    if (rd(c, 0, b, 4) != VG_OK) return 0;
    const uint32_t n = rd32(b);
    if (n == 0 || n > SC_MAX_FILES || (uint64_t)n * 9 > c->size - 4) return 0;
    uint64_t q = 4, at0 = 0, at1 = c->size, prev = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (rd(c, q, b, 4) != VG_OK) return 0;
        const uint32_t len = rd32(b);
        if (len == 0 || len > SC_MAX_NAME) return 0;
        if (rd(c, q + 4, nm, len) != VG_OK || rd(c, q + 4 + len, b, 4) != VG_OK) return 0;
        for (uint32_t k = 0; k < len; k++) if (nm[k] < 0x20 || nm[k] == 0x7f) return 0;
        const uint64_t at = rd32(b);
        if (at > c->size || (i > 0 && prev > at)) return 0;   /* (each file's place at most the next's, and in the pack) */
        if (i == 0) at0 = at;
        if (i == 1) at1 = at;
        prev = at;
        q += 8 + (uint64_t)len;
    }
    return at0 == q && lines_fill(c, at0, at1 - at0);
}

static int sc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    scpak p;
    if (scopen(c, &p, 1, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(p.n, sizeof *e);
    if (!e) { scfree(&p); seterr(err, errlen, "sc3pak: out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < p.n; i++) {
        e[i].name = p.names + p.f[i].name_at;
        e[i].name_n = p.f[i].name_n;
        e[i].at = p.f[i].n ? p.f[i].at : 0;
        e[i].n = p.f[i].n;
    }
    int rc = vgarc_emit(e, p.n, VGARC_FLAT, VG_IN_CONTAINER, "sc3pak", fn, user, err, errlen);
    free(e);
    scfree(&p);
    return rc;
}

const vg_plugin vg_plugin_sc3pak = {
    VG_PLUGIN_ABI, "SC3PAK", 1,
    "SimCity 3000's settings pack (SYS.PAK: a directory of names and offsets, each .ini kept as its counted lines)",
    sc_recognise, sc_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
