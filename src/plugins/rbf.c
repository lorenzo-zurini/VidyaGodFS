/* rbf.c - the RBF format plugin, version 1 (vgplugin.h): the .big files of Relic's Homeworld and Homeworld:
 * Cataclysm ("RBF1.23"), whose files are stored or LZSS-compressed. It reads no side inputs.
 *
 * THE FORMAT. "RBF1.23" (7 bytes), the number of files and a flags word (32-bit little-endian), then 32 bytes per
 * file: two CRCs of its name, its name's length, its stored size, its decoded size, its OFFSET, a time (32-bit each),
 * its compression (8-bit: 0 stored, 1 LZSS) and 3 bytes. At its offset lie its name (the length's bytes and a NUL,
 * each byte XORed with the plain byte before it, the first with 0xD5) and then its data.
 *
 * LZSS: Mark Nelson's (segs.h, NLZSS). Relic's tool never cleared its window between files, so a file's window starts
 * as the one the file before it in the archive left (the first: zeros): it decides only how a file's last match is
 * chosen, so the encoder needs the window, which segs.h walks back to from the content. The tool compressed every file
 * and stored the ones that did not shrink, so a stored file's bytes pass through the window too (COPY, WIN).
 *
 * PIECES: every file's data of one or more bytes, a range of the archive; two files of the very same range share one;
 * pieces must not overlap and lie within the archive (refused otherwise). CONTENT: each piece's decoded bytes (stored:
 * its bytes) in archive order. MEMBERS: every file, its name read as a path (arcnames.h: '\' separates folders), two
 * of one path "~2", "~3", …; every member VG_IN_CONTENT. RECORD (segs.h, magic "VGRBF1\0\0"): the bytes outside the
 * pieces RAW (the head, the table, the names), a stored piece COPY, an LZSS piece NLZSS (RAW when the encoder does not
 * make it again: its decoded bytes still in the content, cut or filled with zeros to its stated size).
 *
 * Bounds: at most VG_MAX_MEMBERS files, a name of at most 4096 bytes. Recognised: "RBF1.23" and a table that fits.
 */
#include "arcnames.h"
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char MAGIC[8] = { 'V', 'G', 'R', 'B', 'F', '1', 0, 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct rfile { uint64_t name_at, name_n, at, n, dec; uint32_t piece; uint8_t comp; } rfile;
typedef struct rpiece { uint64_t at, n, dec, content_at; uint32_t file; } rpiece;
typedef struct rarc { rfile *f; rpiece *p; uint32_t nf, np; uint64_t content; } rarc;

static void rfree(rarc *a) { free(a->f); free(a->p); memset(a, 0, sizeof *a); }

static int by_range(const void *x, const void *y)
{
    const rpiece *a = x, *b = y;
    if (a->at != b->at) return a->at < b->at ? -1 : 1;
    if (a->n != b->n) return a->n < b->n ? -1 : 1;
    return a->file < b->file ? -1 : a->file > b->file;
}

static int rread(const vg_reader *c, rarc *a, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char h[15];
    if (c->size < 15 || c->read(c->ctx, 0, h, 15) != VG_OK || memcmp(h, "RBF1.23", 7) != 0) { seterr(err, errlen, "rbf: not a Homeworld .big (\"RBF1.23\")"); return 0; }
    uint64_t nf = rd32(h + 7);
    if (nf > VG_MAX_MEMBERS || 32 * nf > c->size - 15) { seterr(err, errlen, "rbf: its table does not fit"); return 0; }
    unsigned char *t = malloc(nf ? (size_t)(32 * nf) : 1);
    a->f = calloc(nf ? (size_t)nf : 1, sizeof *a->f);
    a->p = calloc(nf ? (size_t)nf : 1, sizeof *a->p);
    if (!t || !a->f || !a->p) { free(t); rfree(a); seterr(err, errlen, "rbf: out of memory"); return -1; }
    if (nf && c->read(c->ctx, 15, t, (size_t)(32 * nf)) != VG_OK) { free(t); rfree(a); seterr(err, errlen, "rbf: its table does not read"); return 0; }
    a->nf = (uint32_t)nf;
    for (uint32_t i = 0; i < a->nf; ++i) {
        const unsigned char *e = t + 32ull * i;
        rfile *f = &a->f[i];
        f->name_n = rd32(e + 8);
        f->n = rd32(e + 12);
        f->dec = rd32(e + 16);
        f->name_at = rd32(e + 20);
        f->comp = e[28];
        f->at = f->name_at + f->name_n + 1;
        f->piece = UINT32_MAX;
        if (f->name_n > 4096 || f->name_at > c->size || f->name_n + 1 + f->n > c->size - f->name_at) {
            free(t); rfree(a); seterr(err, errlen, "rbf: file %u lies outside the archive", i); return 0;
        }
        if (f->comp > 1 || (f->comp == 0 && f->n != f->dec)) { seterr(err, errlen, "rbf: file %u has compression %u (%llu bytes of %llu)", i, f->comp, (unsigned long long)f->n, (unsigned long long)f->dec); free(t); rfree(a); return 0; }
        if (f->n) { rpiece q = { f->at, f->n, f->dec, 0, i }; a->p[a->np++] = q; }
        else if (f->dec) { seterr(err, errlen, "rbf: file %u has no bytes but states %llu", i, (unsigned long long)f->dec); free(t); rfree(a); return 0; }
    }
    free(t);
    qsort(a->p, a->np, sizeof *a->p, by_range);
    uint32_t k = 0;
    uint64_t end = 0, ca = 0;
    for (uint32_t i = 0; i < a->np; ++i) {
        rpiece q = a->p[i];
        if (k && q.at == a->p[k - 1].at && q.n == a->p[k - 1].n) {
            if (a->f[q.file].comp != a->f[a->p[k - 1].file].comp || q.dec != a->p[k - 1].dec) { rfree(a); seterr(err, errlen, "rbf: two files share bytes but not how they are stored"); return 0; }
            a->f[q.file].piece = k - 1;
            continue;
        }
        if (q.at < end) { rfree(a); seterr(err, errlen, "rbf: two files' bytes overlap at %llu", (unsigned long long)q.at); return 0; }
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

static int rbf_recognise(const vg_reader *c)
{
    rarc a;
    int r = rread(c, &a, NULL, 0);
    rfree(&a);
    return r == 1;
}

static int rbf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rarc a;
    if (rread(c, &a, err, errlen) != 1) return VG_ERR;
    int rc = VG_ERR;
    uint64_t room = 0;
    for (uint32_t i = 0; i < a.nf; ++i) room += a.f[i].name_n;
    vgarc_entry *e = calloc(a.nf ? a.nf : 1, sizeof *e);
    unsigned char *pool = malloc(room ? (size_t)room : 1);
    if (!e || !pool) { seterr(err, errlen, "rbf: out of memory"); goto done; }
    uint64_t o = 0;
    for (uint32_t i = 0; i < a.nf; ++i) {
        const rfile *f = &a.f[i];
        unsigned char *p = pool + o;
        if (f->name_n && c->read(c->ctx, f->name_at, p, (size_t)f->name_n) != VG_OK) { seterr(err, errlen, "rbf: a name does not read"); goto done; }
        unsigned mask = 0xD5;
        for (uint64_t k = 0; k < f->name_n; ++k) { p[k] ^= (unsigned char)mask; mask = p[k]; }
        e[i].name = p;
        e[i].name_n = (size_t)f->name_n;
        o += f->name_n;
        if (f->piece != UINT32_MAX && a.p[f->piece].dec) { e[i].at = a.p[f->piece].content_at; e[i].n = a.p[f->piece].dec; }
    }
    rc = vgarc_emit(e, a.nf, 0, VG_IN_CONTENT, "rbf", fn, user, err, errlen);
done:
    free(e);
    free(pool);
    rfree(&a);
    return rc;
}

static int rbf_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    rarc a;
    if (rread(c, &a, err, errlen) != 1) return VG_ERR;
    vgsc_build *b = vgsc_begin(c, content, record, "rbf");
    int rc = VG_ERR, first = 1;
    if (!b) { seterr(err, errlen, "rbf: out of memory"); goto done; }
    uint64_t pos = 0;
    for (uint32_t i = 0; i < a.np; ++i) {
        const rpiece *q = &a.p[i];
        if (vgsc_raw(b, pos, q->at - pos, err, errlen) != VG_OK) goto done;
        int r;
        if (a.f[q->file].comp == 0) r = vgsc_copy_win(b, q->at, q->n, !first, err, errlen);
        else r = vgsc_nlzss(b, q->at, q->n, q->dec, !first, err, errlen);
        first = 0;
        if (r != VG_OK) goto done;
        pos = q->at + q->n;
    }
    if (vgsc_raw(b, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    if (vgsc_content_at(b) != a.content) { seterr(err, errlen, "rbf: the content is not the size its files state"); goto done; }
    rc = vgsc_end(b, MAGIC, NULL, err, errlen);
done:
    vgsc_free(b);
    rfree(&a);
    return rc;
}

static uint64_t rbf_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC, "rbf", err, errlen);
}

static void *rbf_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC, "rbf", err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t rbf_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_rbf = {
    VG_PLUGIN_ABI,
    "RBF",
    1,
    "Relic's Homeworld .big (\"RBF1.23\": Homeworld, Cataclysm), LZSS files made again",
    rbf_recognise,
    rbf_list,
    rbf_decode,
    rbf_encoded_size,
    rbf_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rbf_record_kept
};

/* ---- record_kept (vgplugin.h): segs.h's count (vgsc_record_kept) ---- */
static uint64_t rbf_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC); }
