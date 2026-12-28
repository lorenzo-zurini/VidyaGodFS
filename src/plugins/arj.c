/* arj.c - the ARJ format plugin, versions 1 and 2 (vgplugin.h): ARJ archives (Robert Jung's ARJ, 1990s DOS) and ARJ
 * SELF-EXTRACTORS (a DOS program with the archive after it). Coded, no side inputs.
 *
 * THE FORMAT. Headers begin 0x60 0xEA, then a 16-bit size (0: the end of the archive), the header (FIRST_HDR_SIZE, the
 * archiver's version, the version needed, the host OS, flags (0x01 garbled: encrypted; 0x04 a volume, the main header;
 * 0x04 continued in the next volume, a file's; 0x10 '/' separates the path), the method (main: the security version),
 * the file type (0 binary, 1 text, 2 the MAIN header, 3 a folder, 4 a volume label), a reserved byte, the time, the
 * compressed and original sizes, the CRC-32, the name's offset, the access mode, host data, [extra data to
 * FIRST_HDR_SIZE], the name and the comment, each NUL-terminated), its CRC-32, then extended headers (a 16-bit size, the
 * bytes, a CRC-32) up to one of size 0, then a file's compressed data. The archive is the main header, a header and data
 * per file, the end header. A self-extractor's program comes before the main header; the main header is the first
 * 0x60 0xEA whose header's CRC-32 holds and whose file type is 2, within the first MiB.
 *
 * MEMBERS: every file (type 0 or 1), named as segrec.h's listing names them (bytes as they are, '/' and '\' separate),
 * at its data in the content; folders implied. CONTENT: each file's decoded bytes in archive order. Methods: 0 stored, 1
 * to 3 arjlz.h's LZ (made again from its ARJLZ/1 record; a stream the rebuild does not make is kept whole: SR_KEEP); each
 * decoded file is checked against its header's CRC-32.
 *
 * RECORD (layout ARJ/1): segrec.h, trailer magic "VGARJ001". SR_RAW: everything that is not file data (the program
 * before the archive, the headers, bytes after the end); SR_STORED: a stored file's data; coded kind 3: a method 1-3
 * file's data, its record bytes an ARJLZ/1 record; SR_KEEP the fallback.
 * VERSION 2 (layout ARJ/2, trailer magic "VGARJ002"): the same with ARJLZ/2 records (arjlz.h: the matches ARJ's encoder
 * takes at the longest nearest place cost one bit each). Smaller records; decoding reads each stream twice.
 *
 * Refused: method 4 ("fastest", in no archive of the library), garbled (encrypted) files, multi-volume archives, a header
 * whose CRC does not hold, a file larger than SR_MAX_SEG, a file that does not decode to its CRC-32.
 */
#include "arjlz.h"
#include "segrec.h"
#include "vgplugin.h"

#include <zlib.h>

#include <stdlib.h>
#include <string.h>

#define SCAN (1u << 20)
#define HMAX 2600u

static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a header at `at`: its size and bytes into h (HMAX+), the offset after its extended headers in *next; 0: one, 1: the
 * end header, -1: none */
static int header_at(const vg_reader *c, uint64_t at, unsigned char *h, unsigned *hs, uint64_t *next)
{
    unsigned char b[4];
    if (at > c->size || c->size - at < 4 || sr_rd(c, at, b, 4) != VG_OK || b[0] != 0x60 || b[1] != 0xEA) return -1;
    unsigned n = rd16(b + 2);
    if (!n) { *hs = 0; *next = at + 4; return 1; }
    if (n > HMAX || n < 30 || c->size - at - 4 < n + 4u) return -1;
    if (sr_rd(c, at + 4, h, n + 4) != VG_OK || (uint32_t)crc32(0, h, n) != rd32(h + n)) return -1;
    uint64_t p = at + 4 + n + 4;
    for (int k = 0; k < 64; ++k) {   /* extended headers */
        if (c->size - p < 2 || sr_rd(c, p, b, 2) != VG_OK) return -1;
        unsigned e = rd16(b);
        p += 2;
        if (!e) break;
        if (c->size - p < e + 4u) return -1;
        p += e + 4u;
    }
    *hs = n;
    *next = p;
    return 0;
}

/* the main header's offset, or UINT64_MAX */
static uint64_t find_main(const vg_reader *c)
{
    size_t n = c->size < SCAN ? (size_t)c->size : SCAN;
    unsigned char *b = malloc(n + 1), *h = malloc(HMAX + 8);
    uint64_t r = UINT64_MAX;
    if (!b || !h || n < 4 || sr_rd(c, 0, b, n) != VG_OK) goto done;
    if (!(b[0] == 0x60 && b[1] == 0xEA) && !(b[0] == 'M' && b[1] == 'Z')) goto done;
    for (size_t i = 0; i + 4 <= n; ++i) {
        if (b[i] != 0x60 || b[i + 1] != 0xEA) continue;
        unsigned hs;
        uint64_t nx;
        if (header_at(c, i, h, &hs, &nx) == 0 && h[6] == 2) { r = i; break; }
    }
done:
    free(b); free(h);
    return r;
}

typedef struct afile { uint64_t hat, hend, data, csize, osize; uint32_t crc; unsigned method, type, flags; char *name; size_t namen; } afile;
typedef struct aarc { uint64_t mainat, end, endhdr; afile *f; size_t nf, cf; } aarc;

static void aarc_free(aarc *a) { for (size_t i = 0; i < a->nf; ++i) free(a->f[i].name); free(a->f); memset(a, 0, sizeof *a); }

static int parse(const vg_reader *c, aarc *a, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char *h = malloc(HMAX + 8);
    if (!h) { sr_seterr(err, errlen, "arj: out of memory"); return VG_ERR; }
    a->mainat = find_main(c);
    unsigned hs;
    uint64_t p;
    if (a->mainat == UINT64_MAX || header_at(c, a->mainat, h, &hs, &p) != 0) { sr_seterr(err, errlen, "arj: no ARJ main header"); goto fail; }
    if (h[4] & 0x04) { sr_seterr(err, errlen, "arj: a multi-volume archive"); goto fail; }
    for (;;) {
        uint64_t at = p, nx;
        int r = header_at(c, at, h, &hs, &nx);
        if (r < 0) { sr_seterr(err, errlen, "arj: a header does not read at %llu", (unsigned long long)at); goto fail; }
        if (r == 1) { a->endhdr = at; a->end = nx; break; }
        afile f;
        memset(&f, 0, sizeof f);
        f.hat = at; f.hend = nx; f.data = nx;
        f.flags = h[4]; f.method = h[5]; f.type = h[6];
        f.csize = rd32(h + 12); f.osize = rd32(h + 16); f.crc = rd32(h + 20);
        if (f.csize > c->size - nx) { sr_seterr(err, errlen, "arj: a file's data runs past the archive"); goto fail; }
        unsigned fhs = h[0];
        if (fhs > hs) { sr_seterr(err, errlen, "arj: a header does not read"); goto fail; }
        size_t k = fhs;
        while (k < hs && h[k]) ++k;
        if (f.type == 0 || f.type == 1) {
            if (f.flags & 0x01) { sr_seterr(err, errlen, "arj: a garbled (encrypted) file"); goto fail; }
            if (f.flags & 0x04) { sr_seterr(err, errlen, "arj: a file continued in another volume"); goto fail; }
            if (f.method > 3) { sr_seterr(err, errlen, "arj: a file of method %u (version 1 reads 0 to 3)", f.method); goto fail; }
            if (f.method == 0 && f.csize != f.osize) { sr_seterr(err, errlen, "arj: a stored file's sizes differ"); goto fail; }
            if (f.osize > SR_MAX_SEG || f.csize > SR_MAX_SEG) { sr_seterr(err, errlen, "arj: a file larger than %u bytes", SR_MAX_SEG); goto fail; }
            f.namen = k - fhs;
            f.name = malloc(f.namen + 1);
            if (!f.name) { sr_seterr(err, errlen, "arj: out of memory"); goto fail; }
            memcpy(f.name, h + fhs, f.namen);
            f.name[f.namen] = 0;
            if (a->nf == a->cf) {
                size_t cc = a->cf ? a->cf * 2 : 32;
                afile *q = realloc(a->f, cc * sizeof *q);
                if (!q || a->nf >= VG_MAX_MEMBERS) { free(f.name); sr_seterr(err, errlen, "arj: out of memory"); goto fail; }
                a->f = q; a->cf = cc;
            }
            a->f[a->nf++] = f;
        }
        p = nx + f.csize;
    }
    free(h);
    return VG_OK;
fail:
    free(h);
    aarc_free(a);
    return VG_ERR;
}

static int arj_recognise(const vg_reader *c) { return find_main(c) != UINT64_MAX; }

static int arj_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    aarc a;
    if (parse(c, &a, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "arj: out of memory"); goto done; }
    uint64_t at = 0;
    for (size_t i = 0; i < a.nf; ++i) {
        if (sr_list_add(l, (const unsigned char *)a.f[i].name, a.f[i].namen, at, a.f[i].osize, err, errlen) != VG_OK) goto done;
        at += a.f[i].osize;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    aarc_free(&a);
    return rc;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    return arjlz_build(rec, (size_t)s->r_n, content, (size_t)s->c_n, out, (size_t)s->n, err, errlen) == 0 ? VG_OK : VG_ERR;
}
static int check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != SR_CODED || s->arg || s->r_n < 4 || s->c_n > SR_MAX_SEG) { sr_seterr(err, errlen, "arj: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static const sr_plugin SP = { "arj", { 'V', 'G', 'A', 'R', 'J', '0', '0', '1' }, 1, gen, NULL, NULL, check };
static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (rec[2] != 2) { sr_seterr(err, errlen, "arj: version 2 reads ARJLZ/2 records"); return VG_ERR; }
    return arjlz_build(rec, (size_t)s->r_n, content, (size_t)s->c_n, out, (size_t)s->n, err, errlen) == 0 ? VG_OK : VG_ERR;
}
static const sr_plugin SP2 = { "arj", { 'V', 'G', 'A', 'R', 'J', '0', '0', '2' }, 1, gen2, NULL, NULL, check };

static int decode_v(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen, int v)
{
    aarc a;
    if (parse(c, &a, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    unsigned char *pk = NULL, *dec = NULL, *rec = NULL;
    sr_build *b = sr_build_new(v == 2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    uint64_t at = 0;
    for (size_t i = 0; i < a.nf; ++i) {
        const afile *f = &a.f[i];
        if (sr_raw(b, c, at, f->data - at, err, errlen) != VG_OK) goto done;
        at = f->data + f->csize;
        if (f->method == 0) {
            if (sr_stored(b, c, f->data, f->csize, err, errlen) != VG_OK) goto done;
            continue;
        }
        free(pk); free(dec); free(rec); rec = NULL;
        pk = malloc(f->csize + 1); dec = malloc(f->osize + 1);
        if (!pk || !dec) { sr_seterr(err, errlen, "arj: out of memory"); goto done; }
        size_t rn = 0;
        char e2[256];
        if (sr_rd(c, f->data, pk, (size_t)f->csize) != VG_OK || (v == 2 ? arjlz_decode2 : arjlz_decode)(pk, (size_t)f->csize, dec, (size_t)f->osize, &rec, &rn, e2, sizeof e2) != 0) {
            sr_seterr(err, errlen, "arj: %s does not decode (%s)", f->name, e2); goto done;
        }
        if ((uint32_t)crc32(0, dec, (uInt)f->osize) != f->crc) { sr_seterr(err, errlen, "arj: %s does not decode to its CRC-32", f->name); goto done; }
        int r = sr_check(b, sr_build_count(b), SR_CODED, 0, pk, f->csize, dec, f->osize, rec, rn, err, errlen);
        if (r < 0) goto done;
        if (r ? sr_put(b, SR_CODED, 0, f->csize, dec, f->osize, rec, rn, err, errlen) != VG_OK
              : sr_keep(b, pk, f->csize, dec, f->osize, err, errlen) != VG_OK) goto done;
    }
    if (at < c->size && sr_raw(b, c, at, c->size - at, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
done:
    free(pk); free(dec); free(rec);
    sr_build_free(b);
    aarc_free(&a);
    return rc;
}

static int arj_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, content, record, err, errlen, 1); }
static int arj_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, content, record, err, errlen, 2); }
static uint64_t arj_encoded_size(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP, ct, r, e, el); }
static void *arj_encoder_open(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP, ct, r, e, el); }
static uint64_t arj_encoded_size2(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP2, ct, r, e, el); }
static void *arj_encoder_open2(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP2, ct, r, e, el); }
static int arj_encode(void *enc, uint64_t at, void *buf, size_t n, char *e, size_t el) { return sr_enc_read(enc, at, buf, n, e, el); }
static void arj_encoder_close(void *enc) { sr_enc_close(enc); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t arj_record_kept(const vg_reader *record);
static uint64_t arj2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_arj = {
    VG_PLUGIN_ABI,
    "ARJ",
    1,
    "ARJ archive or self-extractor (methods 0-3: stored, and LZ made again from its kept parse): headers kept",
    arj_recognise,
    arj_list,
    arj_decode,
    arj_encoded_size,
    arj_encoder_open,
    arj_encode,
    arj_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = arj_record_kept
};

const vg_plugin vg_plugin_arj2 = {
    VG_PLUGIN_ABI,
    "ARJ",
    2,
    "ARJ archive or self-extractor (methods 0-3: stored, and LZ made again from its kept parse, matches at the longest nearest place predicted): headers kept",
    arj_recognise,
    arj_list,
    arj_decode2,
    arj_encoded_size2,
    arj_encoder_open2,
    arj_encode,
    arj_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = arj2_record_kept
};

/* ---- record_kept (vgplugin.h): the coded kind keeps an ARJLZ record (the stream's parse); SR_KEEP its bytes ---- */
static uint64_t arj_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, NULL); }
static uint64_t arj2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, NULL); }
