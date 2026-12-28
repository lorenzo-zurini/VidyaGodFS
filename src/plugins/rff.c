/* rff.c - the RFF format plugin, version 1 (vgplugin.h): Monolith's resource file of Blood (BLOOD.RFF, SOUNDS.RFF,
 * GUI.RFF; Blood: One Unit Whole Blood, Plasma Pak, Cryptic Passage), versions 2.x (plain) and 3.x (its directory and
 * some files enciphered by the format's own fixed XOR scheme: no key is involved, the scheme is part of the format).
 *
 * THE FORMAT. A 32-byte header: "RFF\x1A", the version (16-bit: 0x0200 or 0x0300 and up, the low byte a revision),
 * 2 bytes, the directory's offset and its number of entries (32-bit little-endian each), 16 bytes. The directory is 48
 * bytes per entry: 16 bytes, the offset of the file's data and its size (32-bit each), 8 bytes, a flags byte, the type
 * (3 bytes, NUL-padded: "SFX", "RAW", "QBM", …), the name (8 bytes, NUL-padded) and a 32-bit id. In version 3 the
 * whole directory is enciphered: byte i XOR the low byte of (key + i) >> 1 over 16 bits, where key is offset + revision *
 * offset (16 bits; offset is the directory's offset). A file whose flags have 0x10 has its first 256 bytes (fewer when
 * it is smaller) enciphered the same way with key 0: byte i XOR i >> 1. Its data is otherwise stored as it is.
 *
 * PIECES. Every file of one or more bytes is a range of the container, a PIECE: two files with the very same range share
 * one (they must agree on 0x10); pieces must not overlap and must lie within the container. The bytes outside every
 * piece (the header, the directory, any gap) are kept by the record as they are.
 *
 * CONTENT: each piece's plain bytes (deciphered when its files have 0x10), in the order of the pieces in the container.
 * MEMBERS: every directory entry, in directory order, named NAME.TYPE (each up to its first NUL; NAME alone when the
 * type is empty) as one path part (arcnames.h, VGARC_FLAT); two of one name: the later gets "~2", "~3", … A file of no
 * bytes is an empty member. Every member is VG_IN_CONTENT, at its piece's bytes.
 *
 * RECORD: "VGRFF1\0\0", the container's size, the content's size, the number of pieces and the length of the INDEX
 * (64-bit little-endian each), the INDEX (per piece in container order, varints: the gap before it, its size, its flags:
 * 1 = enciphered), then the GAPS (every byte outside the pieces, in container order: the gap before each piece, then the
 * bytes after the last). The encoder lays the container out from the index alone; decode checks itself by making the
 * whole container again from its own record and a content it reads back from the container, and comparing.
 *
 * Recognised: "RFF\x1A", a version whose high byte is 2 or 3, and a directory that lies within the file (at most
 * VG_MAX_MEMBERS entries).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RFF_HDR 32u
#define RFF_ENT 48u
#define RFF_CRYPT 0x10u
#define RFF_CRYPT_N 256u
#define REC_HDR 40u
#define CHUNK (1u << 20)
static const unsigned char MAGIC[8] = { 'V', 'G', 'R', 'F', 'F', '1', 0, 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* the file data's cipher: byte j of a piece (j < 256) XOR j >> 1; an involution */
static void crypt_data(unsigned char *b, size_t n, uint64_t j)
{
    for (size_t i = 0; i < n && j + i < RFF_CRYPT_N; ++i) b[i] ^= (unsigned char)((j + i) >> 1);
}

/* ---- the archive ----------------------------------------------------------------------------------------------- */

typedef struct rpiece { uint64_t at, n, content_at; uint8_t crypt; } rpiece;
typedef struct rarc {
    uint64_t size, content_size;
    uint32_t n;                 /* directory entries */
    unsigned char *dir;         /* deciphered */
    uint32_t *piece;            /* per entry: its piece, UINT32_MAX when it has no bytes */
    rpiece *p;
    uint32_t np;
} rarc;

static void rfree(rarc *a)
{
    free(a->dir);
    free(a->piece);
    free(a->p);
    memset(a, 0, sizeof *a);
}

static int header(const vg_reader *c, uint32_t *ver, uint32_t *dir, uint32_t *n)
{
    unsigned char h[RFF_HDR];
    if (c->size < RFF_HDR || c->read(c->ctx, 0, h, RFF_HDR) != VG_OK) return 0;
    if (memcmp(h, "RFF\x1A", 4) != 0) return 0;
    *ver = (uint32_t)h[4] | (uint32_t)h[5] << 8;
    *dir = rd32(h + 8);
    *n = rd32(h + 12);
    if ((*ver >> 8) != 2 && (*ver >> 8) != 3) return 0;
    return *n <= VG_MAX_MEMBERS && (uint64_t)*dir + (uint64_t)RFF_ENT * *n <= c->size;
}

static int rff_recognise(const vg_reader *c)
{
    uint32_t v, d, n;
    return header(c, &v, &d, &n);
}

/* sorts entry indexes by range (a merge sort: stable, no global state) */
static void sort_ix(uint32_t *ix, uint32_t *tmp, size_t n, const uint64_t *at, const uint64_t *len)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_ix(ix, tmp, h, at, len);
    sort_ix(ix + h, tmp, n - h, at, len);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) {
        uint32_t a = ix[i], b = ix[j];
        int le = at[a] != at[b] ? at[a] < at[b] : len[a] <= len[b];
        tmp[k++] = le ? ix[i++] : ix[j++];
    }
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

static int ropen(rarc *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    uint32_t ver, dir, n;
    if (!header(c, &ver, &dir, &n)) { seterr(err, errlen, "rff: not an RFF (\"RFF\\x1A\", version 2 or 3, a directory that fits)"); return VG_ERR; }
    a->size = c->size;
    a->n = n;
    a->dir = malloc((size_t)RFF_ENT * n + 1);
    a->piece = malloc(sizeof *a->piece * (n ? n : 1));
    a->p = malloc(sizeof *a->p * (n ? n : 1));
    uint64_t *at = malloc(sizeof *at * (n ? n : 1)), *len = malloc(sizeof *len * (n ? n : 1));
    uint32_t *ix = malloc(sizeof *ix * (n ? n : 1)), *tmp = malloc(sizeof *tmp * (n ? n : 1));
    int rc = VG_ERR;
    if (!a->dir || !a->piece || !a->p || !at || !len || !ix || !tmp) { seterr(err, errlen, "rff: out of memory"); goto done; }
    if (n && c->read(c->ctx, dir, a->dir, (size_t)RFF_ENT * n) != VG_OK) { seterr(err, errlen, "rff: its directory does not read"); goto done; }
    if ((ver >> 8) == 3) {
        uint16_t key = (uint16_t)(dir + (ver & 0xFF) * dir);
        for (size_t i = 0; i < (size_t)RFF_ENT * n; ++i) a->dir[i] ^= (unsigned char)((uint16_t)(key + i) >> 1);
    }
    size_t m = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *e = a->dir + (size_t)RFF_ENT * i;
        at[i] = rd32(e + 16);
        len[i] = rd32(e + 20);
        a->piece[i] = UINT32_MAX;
        if (!len[i]) continue;
        if (at[i] > a->size || len[i] > a->size - at[i]) { seterr(err, errlen, "rff: entry %u's data runs past the file's end", i); goto done; }
        ix[m++] = i;
    }
    sort_ix(ix, tmp, m, at, len);
    uint64_t cat = 0;
    for (size_t k = 0; k < m; ++k) {
        uint32_t i = ix[k];
        uint8_t cr = (a->dir[(size_t)RFF_ENT * i + 32] & RFF_CRYPT) != 0;
        if (a->np && a->p[a->np - 1].at == at[i] && a->p[a->np - 1].n == len[i]) {
            if (a->p[a->np - 1].crypt != cr) { seterr(err, errlen, "rff: two entries share bytes, one enciphered and one not"); goto done; }
            a->piece[i] = a->np - 1;
            continue;
        }
        if (a->np && a->p[a->np - 1].at + a->p[a->np - 1].n > at[i]) { seterr(err, errlen, "rff: entry %u's data overlaps another's", i); goto done; }
        rpiece q = { at[i], len[i], cat, cr };
        a->p[a->np] = q;
        a->piece[i] = a->np++;
        cat += len[i];
    }
    a->content_size = cat;
    rc = VG_OK;
done:
    free(at);
    free(len);
    free(ix);
    free(tmp);
    if (rc != VG_OK) rfree(a);
    return rc;
}

static int rff_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rarc a;
    if (ropen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(a.n ? a.n : 1, sizeof *e);
    unsigned char *names = malloc(12u * (a.n ? a.n : 1));
    int rc = VG_ERR;
    if (!e || !names) { seterr(err, errlen, "rff: out of memory"); goto done; }
    for (uint32_t i = 0; i < a.n; ++i) {
        const unsigned char *d = a.dir + (size_t)RFF_ENT * i;
        unsigned char *nm = names + 12u * (size_t)i;
        size_t k = 0, t = 0;
        while (k < 8 && d[36 + k]) { nm[k] = d[36 + k]; ++k; }
        while (t < 3 && d[33 + t]) ++t;
        if (t) { nm[k++] = '.'; memcpy(nm + k, d + 33, t); k += t; }
        e[i].name = nm;
        e[i].name_n = k;
        if (a.piece[i] != UINT32_MAX) { e[i].at = a.p[a.piece[i]].content_at; e[i].n = a.p[a.piece[i]].n; }
    }
    rc = vgarc_emit(e, a.n, VGARC_FLAT, VG_IN_CONTENT, "rff", fn, user, err, errlen);
done:
    free(e);
    free(names);
    rfree(&a);
    return rc;
}

/* ---- the record ---------------------------------------------------------------------------------------------------- */

typedef struct vbuf { unsigned char *p; size_t n, cap; int bad; } vbuf;

static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->bad || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->bad = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}

static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    int k = 0;
    do { t[k] = (unsigned char)(v & 127); v >>= 7; if (v) t[k] |= 128; ++k; } while (v);
    vb_put(b, t, (size_t)k);
}

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return VG_ERR;
        unsigned b = p[(*i)++];
        *v |= (uint64_t)(b & 127) << s;
        if (!(b & 128)) return VG_OK;
    }
    return VG_ERR;
}

/* a run of the container: from the record (gap bytes) or the content (a piece) */
typedef struct seg { uint64_t at, n, src, piece_at; uint8_t content, crypt; } seg;

typedef struct renc {
    const vg_reader *content, *record;
    uint64_t size, content_size;
    seg *s;
    size_t ns;
} renc;

static void renc_free(renc *e) { if (e) { free(e->s); free(e); } }

static renc *load(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[REC_HDR];
    if (rd(record, 0, h, REC_HDR) != VG_OK || memcmp(h, MAGIC, 8) != 0) { seterr(err, errlen, "rff: not an RFF record"); return NULL; }
    uint64_t size = rd64(h + 8), csize = rd64(h + 16), np = rd64(h + 24), ilen = rd64(h + 32);
    if (np > VG_MAX_MEMBERS || ilen > 30ull * (np + 1) || ilen > record->size - REC_HDR) { seterr(err, errlen, "rff: its record's index does not read"); return NULL; }
    if (content && content->size != csize) { seterr(err, errlen, "rff: the content is %llu bytes, its record wants %llu", (unsigned long long)content->size, (unsigned long long)csize); return NULL; }
    unsigned char *ix = malloc((size_t)ilen + 1);
    renc *e = calloc(1, sizeof *e);
    if (e) e->s = malloc(sizeof *e->s * (size_t)(2 * np + 1));
    if (!ix || !e || !e->s) { seterr(err, errlen, "rff: out of memory"); free(ix); renc_free(e); return NULL; }
    e->content = content;
    e->record = record;
    e->size = size;
    e->content_size = csize;
    int ok = rd(record, REC_HDR, ix, (size_t)ilen) == VG_OK;
    size_t i = 0;
    uint64_t pos = 0, cat = 0, gat = REC_HDR + ilen, glen = record->size - gat;
    for (uint64_t k = 0; ok && k < np; ++k) {
        uint64_t gap, n, fl;
        ok = iv(ix, (size_t)ilen, &i, &gap) == VG_OK && iv(ix, (size_t)ilen, &i, &n) == VG_OK && iv(ix, (size_t)ilen, &i, &fl) == VG_OK
             && fl <= 1 && n && gap <= glen - (gat - REC_HDR - ilen) && gap <= size - pos;
        if (!ok) break;
        if (gap) { seg g = { pos, gap, gat, 0, 0, 0 }; e->s[e->ns++] = g; pos += gap; gat += gap; }
        ok = n <= size - pos && n <= csize - cat;
        if (!ok) break;
        seg q = { pos, n, cat, pos, 1, (uint8_t)fl };
        e->s[e->ns++] = q;
        pos += n;
        cat += n;
    }
    ok = ok && i == ilen && cat == csize && record->size - gat == size - pos;
    if (ok && size > pos) { seg g = { pos, size - pos, gat, 0, 0, 0 }; e->s[e->ns++] = g; }
    free(ix);
    if (!ok) { seterr(err, errlen, "rff: its record's index does not add up"); renc_free(e); return NULL; }
    return e;
}

static int renc_read(renc *e, uint64_t at, unsigned char *buf, size_t n, char *err, size_t errlen)
{
    if (at > e->size || n > e->size - at) { seterr(err, errlen, "rff: a read past the container's end"); return VG_ERR; }
    size_t lo = 0, hi = e->ns;
    while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (e->s[mid].at <= at) lo = mid; else hi = mid; }
    for (size_t k = lo; n; ++k) {
        if (k >= e->ns) { seterr(err, errlen, "rff: its record does not cover the container"); return VG_ERR; }
        const seg *s = &e->s[k];
        uint64_t off = at - s->at;
        size_t m = s->n - off < n ? (size_t)(s->n - off) : n;
        if (rd(s->content ? e->content : e->record, s->src + off, buf, m) != VG_OK) { seterr(err, errlen, "rff: its %s does not read", s->content ? "content" : "record"); return VG_ERR; }
        if (s->crypt) crypt_data(buf, m, off);
        buf += m;
        at += m;
        n -= m;
    }
    return VG_OK;
}

/* the content as decode makes it, read back from the container (for decode's own check) */
typedef struct vcontent { const vg_reader *c; const rarc *a; } vcontent;

static int vcontent_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const vcontent *v = ctx;
    const rarc *a = v->a;
    unsigned char *o = buf;
    size_t lo = 0, hi = a->np;
    while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (a->p[mid].content_at <= at) lo = mid; else hi = mid; }
    for (size_t k = lo; n; ++k) {
        if (k >= a->np) return VG_ERR;
        const rpiece *q = &a->p[k];
        uint64_t off = at - q->content_at;
        size_t m = q->n - off < n ? (size_t)(q->n - off) : n;
        if (rd(v->c, q->at + off, o, m) != VG_OK) return VG_ERR;
        if (q->crypt) crypt_data(o, m, off);
        o += m;
        at += m;
        n -= m;
    }
    return VG_OK;
}

static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, (const unsigned char *)ctx + at, n); return VG_OK; }

static int rff_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    rarc a;
    if (ropen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    vbuf ix = { 0 }, rec = { 0 };
    unsigned char *buf = malloc(CHUNK), *chk = malloc(CHUNK);
    renc *e = NULL;
    if (!buf || !chk) { seterr(err, errlen, "rff: out of memory"); goto done; }
    /* the record: index, then gaps */
    uint64_t pos = 0;
    for (uint32_t k = 0; k < a.np; ++k) { vb_v(&ix, a.p[k].at - pos); vb_v(&ix, a.p[k].n); vb_v(&ix, a.p[k].crypt); pos = a.p[k].at + a.p[k].n; }
    unsigned char h[REC_HDR];
    memcpy(h, MAGIC, 8);
    wr64(h + 8, a.size);
    wr64(h + 16, a.content_size);
    wr64(h + 24, a.np);
    wr64(h + 32, ix.n);
    vb_put(&rec, h, REC_HDR);
    vb_put(&rec, ix.p, ix.n);
    pos = 0;
    for (uint32_t k = 0; k <= a.np; ++k) {
        uint64_t end = k < a.np ? a.p[k].at : a.size;
        while (pos < end) {
            size_t m = end - pos < CHUNK ? (size_t)(end - pos) : CHUNK;
            if (rd(c, pos, buf, m) != VG_OK) { seterr(err, errlen, "rff: it does not read"); goto done; }
            vb_put(&rec, buf, m);
            pos += m;
        }
        if (k < a.np) pos = a.p[k].at + a.p[k].n;
    }
    if (ix.bad || rec.bad) { seterr(err, errlen, "rff: out of memory"); goto done; }
    /* the check: the whole container made again, as the encoder makes it, from this record and the content read back
     * from the container through the pieces as list states them; then the content is written, piece by piece */
    vcontent vc = { c, &a };
    vg_reader cr = { &vc, a.content_size, vcontent_read }, rr = { rec.p, rec.n, mem_read };
    e = load(&cr, &rr, err, errlen);
    if (!e) goto done;
    for (pos = 0; pos < a.size;) {
        size_t m = a.size - pos < CHUNK ? (size_t)(a.size - pos) : CHUNK;
        if (rd(c, pos, buf, m) != VG_OK) { seterr(err, errlen, "rff: it does not read"); goto done; }
        if (renc_read(e, pos, chk, m, err, errlen) != VG_OK) goto done;
        if (memcmp(buf, chk, m) != 0) { seterr(err, errlen, "rff: its bytes at %llu are not made again", (unsigned long long)pos); goto done; }
        pos += m;
    }
    for (pos = 0; pos < a.content_size;) {
        size_t m = a.content_size - pos < CHUNK ? (size_t)(a.content_size - pos) : CHUNK;
        if (vcontent_read(&vc, pos, buf, m) != VG_OK) { seterr(err, errlen, "rff: it does not read"); goto done; }
        if (content->write(content->ctx, buf, m) != VG_OK) { seterr(err, errlen, "rff: the content does not write"); goto done; }
        pos += m;
    }
    if (record->write(record->ctx, rec.p, rec.n) != VG_OK) { seterr(err, errlen, "rff: the record does not write"); goto done; }
    rc = VG_OK;
done:
    renc_free(e);
    free(buf);
    free(chk);
    free(ix.p);
    free(rec.p);
    rfree(&a);
    return rc;
}

/* ---- the encoder ------------------------------------------------------------------------------------------------- */

static uint64_t rff_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    renc *e = load(content, record, err, errlen);
    if (!e) return UINT64_MAX;
    uint64_t n = e->size;
    renc_free(e);
    return n;
}

static void *rff_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return load(content, record, err, errlen);
}

static int rff_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return renc_read(h, at, buf, n, err, errlen);
}

static void rff_encoder_close(void *h) { renc_free(h); }

const vg_plugin vg_plugin_rff = {
    VG_PLUGIN_ABI,
    "RFF",
    1,
    "Blood's resource file (\"RFF\\x1A\", versions 2 and 3): files deciphered (the format's fixed XOR), by NAME.TYPE",
    rff_recognise,
    rff_list,
    rff_decode,
    rff_encoded_size,
    rff_encoder_open,
    rff_encode,
    rff_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
