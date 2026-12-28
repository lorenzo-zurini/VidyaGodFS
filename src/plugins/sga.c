/* sga.c - the SGA format plugin, version 1 (vgplugin.h): Relic's "_ARCHIVE" files, version 2 (Homeworld 2's .big). It
 * reads no side inputs.
 *
 * THE FORMAT. "_ARCHIVE", the version (32-bit little-endian: 2), a 16-byte MD5, the archive's name (64 UTF-16
 * characters), a 16-byte MD5 of the header, the size of the DATA HEADER and where the files' data begins (32-bit each);
 * the data header (at 180) begins with four tables' offsets (32-bit, from the data header's start) and counts (16-bit):
 * the ToCs (138 bytes each: an alias and a name of 64 bytes, then the first and last folder, the first and last file
 * and the start folder, 16-bit), the FOLDERS (12 bytes: its name's offset in the string table, 32-bit, its first and
 * last subfolder and its first and last file, 16-bit; a folder's files are [first, last)), the FILES (17 bytes: its
 * name's offset (32-bit), its flags (8-bit: 0 stored, 16 and 32 zlib), the offset of its data from where the data
 * begins, its stored and its decoded size (32-bit)), and the strings (NUL-terminated). Before each file's data Relic's
 * tool wrote 264 bytes (its name, a time and a CRC); they are bytes of the archive like any other.
 *
 * PIECES. Every file of one or more stored bytes is a range of the archive, a PIECE: two files with the very same range
 * share one; pieces must not overlap and lie within the archive (refused otherwise). The bytes outside every piece are
 * kept as they are.
 * CONTENT: each piece's decoded bytes (stored: its bytes), in the order of the pieces in the archive.
 * MEMBERS: every file, its path its ToC's alias, '/', its folder's name ('\' separating its parts), '/', its name
 * (arcnames.h); a file in no folder's range is named under its ToC's alias alone. Two of one path: the later gets
 * "~2", "~3", … A file of no bytes is an empty member. Every member is VG_IN_CONTENT.
 * RECORD (segs.h, magic "VGSGA1\0\0"): the bytes outside the pieces RAW, a stored piece COPY, a zlib piece ZLIB (or
 * RAW when zlib does not make it again or it does not decode to its stated size: its decoded bytes then follow it in
 * the content as they decode, cut or filled with zeros to the stated size).
 *
 * Bounds: at most 65535 files, folders and ToCs (16-bit counts), the data header within the file and at most 64 MiB,
 * every name within the data header. Recognised: "_ARCHIVE", version 2, a data header that fits.
 */
#include "arcnames.h"
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SGA_HEAD 180u
#define SGA_DH_MAX (64u << 20)
static const unsigned char MAGIC[8] = { 'V', 'G', 'S', 'G', 'A', '1', 0, 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }

typedef struct sfile { uint64_t at, n, dec; uint32_t name, piece; uint8_t flags; } sfile;
typedef struct spiece { uint64_t at, n, dec, content_at; uint32_t file; } spiece;
typedef struct sarc {
    unsigned char *dh;            /* the data header */
    uint64_t dhn, data;
    uint32_t ntoc, nfo, nfi;
    uint64_t toc, fo, fi, str;
    sfile *f;
    spiece *p;
    uint32_t np;
    uint64_t content;
} sarc;

static void sfree(sarc *a) { free(a->dh); free(a->f); free(a->p); memset(a, 0, sizeof *a); }

static int by_range(const void *x, const void *y)
{
    const spiece *a = x, *b = y;
    if (a->at != b->at) return a->at < b->at ? -1 : 1;
    if (a->n != b->n) return a->n < b->n ? -1 : 1;
    return a->file < b->file ? -1 : a->file > b->file;
}

/* the archive's tables and pieces; 1: read; 0: not one this plugin reads (err set); -1: out of memory */
static int sread(const vg_reader *c, sarc *a, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char h[SGA_HEAD + 24];
    if (c->size < SGA_HEAD + 24 || c->read(c->ctx, 0, h, sizeof h) != VG_OK || memcmp(h, "_ARCHIVE", 8) != 0 || rd32(h + 8) != 2) {
        seterr(err, errlen, "sga: not a Relic SGA archive (\"_ARCHIVE\", version 2)");
        return 0;
    }
    a->dhn = rd32(h + 172);
    a->data = rd32(h + 176);
    if (a->dhn < 24 || a->dhn > SGA_DH_MAX || a->dhn > c->size - SGA_HEAD || a->data > c->size) { seterr(err, errlen, "sga: its data header does not fit"); return 0; }
    const unsigned char *t = h + SGA_HEAD;
    a->toc = rd32(t); a->ntoc = rd16(t + 4);
    a->fo = rd32(t + 6); a->nfo = rd16(t + 10);
    a->fi = rd32(t + 12); a->nfi = rd16(t + 16);
    a->str = rd32(t + 18);
    if (a->toc > a->dhn || 138ull * a->ntoc > a->dhn - a->toc || a->fo > a->dhn || 12ull * a->nfo > a->dhn - a->fo ||
        a->fi > a->dhn || 17ull * a->nfi > a->dhn - a->fi || a->str > a->dhn) {
        seterr(err, errlen, "sga: its tables do not fit in its data header");
        return 0;
    }
    a->dh = malloc((size_t)a->dhn);
    a->f = calloc(a->nfi ? a->nfi : 1, sizeof *a->f);
    a->p = calloc(a->nfi ? a->nfi : 1, sizeof *a->p);
    if (!a->dh || !a->f || !a->p) { sfree(a); seterr(err, errlen, "sga: out of memory"); return -1; }
    if (c->read(c->ctx, SGA_HEAD, a->dh, (size_t)a->dhn) != VG_OK) { sfree(a); seterr(err, errlen, "sga: its data header does not read"); return 0; }
    for (uint32_t i = 0; i < a->nfi; ++i) {
        const unsigned char *e = a->dh + a->fi + 17ull * i;
        sfile *f = &a->f[i];
        f->name = rd32(e);
        f->flags = e[4];
        f->at = a->data + (uint64_t)rd32(e + 5);
        f->n = rd32(e + 9);
        f->dec = rd32(e + 13);
        f->piece = UINT32_MAX;
        if (f->flags == 0 && f->n != f->dec) { seterr(err, errlen, "sga: stored file %u states %llu decoded bytes of %llu", i, (unsigned long long)f->dec, (unsigned long long)f->n); sfree(a); return 0; }
        if (f->flags != 0 && f->flags != 16 && f->flags != 32) { seterr(err, errlen, "sga: file %u has flags %u", i, f->flags); sfree(a); return 0; }
        if (f->n && (f->at > c->size || f->n > c->size - f->at)) { sfree(a); seterr(err, errlen, "sga: file %u lies outside the archive", i); return 0; }
        if (f->n) {
            spiece q = { f->at, f->n, f->dec, 0, i };
            a->p[a->np++] = q;
        } else if (f->dec) { seterr(err, errlen, "sga: file %u has no bytes but states %llu", i, (unsigned long long)f->dec); sfree(a); return 0; }
    }
    qsort(a->p, a->np, sizeof *a->p, by_range);
    uint32_t k = 0;
    uint64_t end = 0, ca = 0;
    for (uint32_t i = 0; i < a->np; ++i) {
        spiece q = a->p[i];
        if (k && q.at == a->p[k - 1].at && q.n == a->p[k - 1].n) {
            if (a->f[q.file].flags != a->f[a->p[k - 1].file].flags || q.dec != a->p[k - 1].dec) { sfree(a); seterr(err, errlen, "sga: two files share bytes but not how they are stored"); return 0; }
            a->f[q.file].piece = k - 1;
            continue;
        }
        if (q.at < end) { sfree(a); seterr(err, errlen, "sga: two files' bytes overlap at %llu", (unsigned long long)q.at); return 0; }
        q.content_at = ca;
        ca += q.dec;
        end = q.at + q.n;
        a->f[q.file].piece = k;
        a->p[k++] = q;
    }
    a->np = k;
    a->content = ca;
    return 1;
}

static int sga_recognise(const vg_reader *c)
{
    sarc a;
    int r = sread(c, &a, NULL, 0);
    sfree(&a);
    return r == 1;
}

/* the NUL-terminated string at offset o of the string table: its length, or -1 */
static long sstr(const sarc *a, uint64_t o)
{
    uint64_t s = a->str + o;
    if (o > a->dhn || s >= a->dhn) return -1;
    const unsigned char *z = memchr(a->dh + s, 0, (size_t)(a->dhn - s));
    return z ? (long)(z - (a->dh + s)) : -1;
}

static int sga_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sarc a;
    if (sread(c, &a, err, errlen) != 1) return VG_ERR;
    int rc = VG_ERR;
    vgarc_entry *e = calloc(a.nfi ? a.nfi : 1, sizeof *e);
    uint32_t *folder = malloc((a.nfi ? a.nfi : 1) * sizeof *folder), *toc = malloc((a.nfi ? a.nfi : 1) * sizeof *toc);
    char *pool = NULL;
    if (!e || !folder || !toc) { seterr(err, errlen, "sga: out of memory"); goto done; }
    for (uint32_t i = 0; i < a.nfi; ++i) folder[i] = toc[i] = UINT32_MAX;
    for (uint32_t d = 0; d < a.nfo; ++d) {
        const unsigned char *x = a.dh + a.fo + 12ull * d;
        for (uint32_t i = rd16(x + 8); i < rd16(x + 10) && i < a.nfi; ++i) if (folder[i] == UINT32_MAX) folder[i] = d;
    }
    for (uint32_t t = 0; t < a.ntoc; ++t) {
        const unsigned char *x = a.dh + a.toc + 138ull * t;
        for (uint32_t i = rd16(x + 132); i < rd16(x + 134) && i < a.nfi; ++i) if (toc[i] == UINT32_MAX) toc[i] = t;
    }
    size_t room = 0;
    for (uint32_t i = 0; i < a.nfi; ++i) {
        long fl = sstr(&a, a.f[i].name), dl = folder[i] == UINT32_MAX ? 0 : sstr(&a, rd32(a.dh + a.fo + 12ull * folder[i]));
        if (fl < 0 || dl < 0) { seterr(err, errlen, "sga: file %u's name lies outside the data header", i); goto done; }
        room += 64 + 1 + (size_t)dl + 1 + (size_t)fl;
    }
    pool = malloc(room ? room : 1);
    if (!pool) { seterr(err, errlen, "sga: out of memory"); goto done; }
    size_t o = 0;
    for (uint32_t i = 0; i < a.nfi; ++i) {
        char *p = pool + o;
        size_t L = 0;
        if (toc[i] != UINT32_MAX) {
            const unsigned char *al = a.dh + a.toc + 138ull * toc[i];
            size_t k = 0;
            while (k < 64 && al[k]) ++k;
            memcpy(p, al, k);
            L = k;
            p[L++] = '/';
        }
        if (folder[i] != UINT32_MAX) {
            const char *dn = (const char *)a.dh + a.str + rd32(a.dh + a.fo + 12ull * folder[i]);
            size_t dl = strlen(dn);
            memcpy(p + L, dn, dl);
            L += dl;
            p[L++] = '/';
        }
        const char *fnm = (const char *)a.dh + a.str + a.f[i].name;
        size_t fl = strlen(fnm);
        memcpy(p + L, fnm, fl);
        L += fl;
        e[i].name = (const unsigned char *)p;
        e[i].name_n = L;
        o += L;
        if (a.f[i].piece != UINT32_MAX) { e[i].at = a.p[a.f[i].piece].content_at; e[i].n = a.p[a.f[i].piece].dec; }
        if (!e[i].n) e[i].at = 0;
    }
    rc = vgarc_emit(e, a.nfi, 0, VG_IN_CONTENT, "sga", fn, user, err, errlen);
done:
    free(e);
    free(folder);
    free(toc);
    free(pool);
    sfree(&a);
    return rc;
}

static int sga_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    sarc a;
    if (sread(c, &a, err, errlen) != 1) return VG_ERR;
    vgsc_build *b = vgsc_begin(c, content, record, "sga");
    int rc = VG_ERR;
    if (!b) { seterr(err, errlen, "sga: out of memory"); goto done; }
    uint64_t pos = 0;
    for (uint32_t i = 0; i < a.np; ++i) {
        const spiece *q = &a.p[i];
        if (vgsc_raw(b, pos, q->at - pos, err, errlen) != VG_OK) goto done;
        int r = a.f[q->file].flags == 0 ? vgsc_copy(b, q->at, q->n, err, errlen) : vgsc_zlib(b, q->at, q->n, q->dec, err, errlen);
        if (r != VG_OK) goto done;
        pos = q->at + q->n;
    }
    if (vgsc_raw(b, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    if (vgsc_content_at(b) != a.content) { seterr(err, errlen, "sga: the content is not the size its files state"); goto done; }
    rc = vgsc_end(b, MAGIC, NULL, err, errlen);
done:
    vgsc_free(b);
    sfree(&a);
    return rc;
}

static uint64_t sga_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC, "sga", err, errlen);
}

static void *sga_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC, "sga", err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t sga_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_sga = {
    VG_PLUGIN_ABI,
    "SGA",
    1,
    "Relic SGA archive (\"_ARCHIVE\" version 2: Homeworld 2's .big), zlib files made again",
    sga_recognise,
    sga_list,
    sga_decode,
    sga_encoded_size,
    sga_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sga_record_kept
};

/* ---- record_kept (vgplugin.h): segs.h's count (vgsc_record_kept) ---- */
static uint64_t sga_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC); }
