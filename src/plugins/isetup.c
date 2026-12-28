/* isetup.c - the ISSETUP format plugin, version 1 (vgplugin.h): InstallShield 12 and later Setup.exe launchers that
 * carry their setup's files after their sections (GameSpy Comrade's setups, Creative's EAX 4 redistributable), each
 * file's bytes obfuscated by a key made from its name. A coded format: the content is the stub and every file as it
 * really is; the record keeps the headers. It reads no side inputs.
 *
 * THE FORMAT (little-endian; as ISx documents it, checked on the real files). Where the stub's sections end (E): a
 * 46-byte header ("InstallShield\0", u16 the file count, 30 more bytes), then per file a 312-byte block (its name, 260
 * bytes NUL-terminated; u32 flags; u32; u32 its size; 42 more bytes) and its size in bytes of data; files back to back,
 * then what follows the last one (up to 8 bytes of padding and the Authenticode signature, or nothing). A data byte b
 * stands for the plain byte p = NOT(k XOR swap(b)), swap exchanging the byte's two halves, k the key's byte at the
 * file offset (from 0 at the file's start) modulo the key's length, or with flag 4 the offset modulo 1024 first (the
 * data obfuscated in blocks of 1024 bytes); the key is the name's bytes, byte j XOR-ed with 13h 35h 86h 07h at j mod 4.
 * (Flag 2: obfuscated. A file without it is kept as it is.)
 *
 * CONTENT: the stub (bytes 0 to E), then every file's plain bytes in order. MEMBERS: "stub.exe" and every file by its
 * name (one path part, arcnames.h).
 *
 * RECORD: layout ISSETUP/1 (never changes within this version): 8 bytes "VGISSU1\0", u64 the container's size, u64 E,
 * u32 the file count n, u32 0; per file u32 flags, u32 0, u64 its size; then the 46-byte header, the n 312-byte blocks,
 * u64 the length of the tail and the tail (what follows the last file).
 *
 * Recognised: a PE, the header right at E, at most 65535 files, each block's name NUL-terminated and non-empty, every
 * size inside the file, and what follows the last file at most 64 KiB.
 */
#include "vgplugin.h"
#include "arcnames.h"
#include "pehdr.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC[8] = { 'V', 'G', 'I', 'S', 'S', 'U', '1', 0 };
#define WHO "issetup"
#define HDR 46u
#define BLK 312u
#define TAIL_MAX 65536u
#define CHUNK (1u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint64_t le64(const unsigned char *p) { return (uint64_t)peh_le32(p) | (uint64_t)peh_le32(p + 4) << 32; }
static void put32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void put64(unsigned char *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

static unsigned char swapn(unsigned char b) { return (unsigned char)(b << 4 | b >> 4); }

typedef struct isf {
    uint32_t flags;
    uint64_t at, n;                 /* the data's place in the container */
    uint64_t cat;                   /* its place in the content */
    unsigned char key[260];
    size_t keyn;
} isf;

typedef struct iss {
    uint64_t size, stub, tail_at, tail_n;
    uint32_t n;
    isf *f;
    unsigned char *blocks;          /* the header and the n blocks, back to back (HDR + n * BLK) */
} iss;

static void iss_free(iss *s) { free(s->f); free(s->blocks); memset(s, 0, sizeof *s); }

static void make_key(isf *f, const unsigned char *name)
{
    static const unsigned char M[4] = { 0x13, 0x35, 0x86, 0x07 };
    size_t n = 0;
    while (n < 260 && name[n]) ++n;
    for (size_t j = 0; j < n; ++j) f->key[j] = name[j] ^ M[j & 3];
    f->keyn = n;
}

/* plain <-> stored, n bytes of file f from its offset `off` */
static void unobf(const isf *f, uint64_t off, const unsigned char *in, unsigned char *out, size_t n)
{
    if (!(f->flags & 2)) { if (out != in) memmove(out, in, n); return; }
    for (size_t i = 0; i < n; ++i) {
        uint64_t o = (f->flags & 4) ? (off + i) % 1024 : off + i;
        out[i] = (unsigned char)~(f->key[o % f->keyn] ^ swapn(in[i]));
    }
}
static void obf(const isf *f, uint64_t off, const unsigned char *in, unsigned char *out, size_t n)
{
    if (!(f->flags & 2)) { if (out != in) memmove(out, in, n); return; }
    for (size_t i = 0; i < n; ++i) {
        uint64_t o = (f->flags & 4) ? (off + i) % 1024 : off + i;
        out[i] = swapn((unsigned char)(~in[i] ^ f->key[o % f->keyn]));
    }
}

/* the layout from the container (blocks read into s->blocks) */
static int read_iss(const vg_reader *c, iss *s)
{
    memset(s, 0, sizeof *s);
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int okpe = peh_read(c, pi) == VG_OK;
    uint64_t E = pi->end;
    free(pi);
    unsigned char h[HDR];
    if (!okpe || E > c->size - HDR || peh_rd(c, E, h, HDR) != VG_OK || memcmp(h, "InstallShield\0", 14) != 0) return VG_ERR;
    uint32_t n = peh_le16(h + 14);
    if (n == 0) return VG_ERR;
    s->size = c->size; s->stub = E; s->n = n;
    s->f = calloc(n, sizeof *s->f);
    s->blocks = malloc(HDR + (size_t)n * BLK);
    if (!s->f || !s->blocks) { iss_free(s); return VG_ERR; }
    memcpy(s->blocks, h, HDR);
    uint64_t at = E + HDR, cat = E;
    for (uint32_t i = 0; i < n; ++i) {
        unsigned char *b = s->blocks + HDR + (size_t)i * BLK;
        if (at > c->size || c->size - at < BLK || peh_rd(c, at, b, BLK) != VG_OK) { iss_free(s); return VG_ERR; }
        if (b[0] == 0 || !memchr(b, 0, 260)) { iss_free(s); return VG_ERR; }
        isf *f = &s->f[i];
        f->flags = peh_le32(b + 260);
        f->n = peh_le32(b + 268);
        f->at = at + BLK;
        f->cat = cat;
        make_key(f, b);
        if (f->n > c->size - f->at) { iss_free(s); return VG_ERR; }
        at = f->at + f->n;
        cat += f->n;
    }
    s->tail_at = at;
    s->tail_n = c->size - at;
    if (s->tail_n > TAIL_MAX) { iss_free(s); return VG_ERR; }
    return VG_OK;
}

static int issetup_recognise(const vg_reader *c)
{
    iss s;
    if (read_iss(c, &s) != VG_OK) return 0;
    iss_free(&s);
    return 1;
}

static int issetup_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    iss s;
    if (read_iss(c, &s) != VG_OK) { seterr(err, errlen, WHO ": not an InstallShield Setup.exe with its files"); return VG_ERR; }
    vgarc_entry *e = calloc((size_t)s.n + 1, sizeof *e);
    if (!e) { iss_free(&s); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    e[0].name = (const unsigned char *)"stub.exe"; e[0].name_n = 8; e[0].at = 0; e[0].n = s.stub;
    for (uint32_t i = 0; i < s.n; ++i) {
        const unsigned char *b = s.blocks + HDR + (size_t)i * BLK;
        e[i + 1].name = b; e[i + 1].name_n = strlen((const char *)b); e[i + 1].at = s.f[i].cat; e[i + 1].n = s.f[i].n;
    }
    int rc = vgarc_emit(e, (size_t)s.n + 1, VGARC_FLAT, VG_IN_CONTENT, WHO, fn, user, err, errlen);
    free(e);
    iss_free(&s);
    return rc;
}

static int copy(const vg_reader *c, uint64_t at, uint64_t n, vg_writer *w, unsigned char *buf)
{
    for (uint64_t q = 0; q < n; q += CHUNK) {
        size_t k = n - q < CHUNK ? (size_t)(n - q) : CHUNK;
        if (peh_rd(c, at + q, buf, k) != VG_OK || w->write(w->ctx, buf, k) != VG_OK) return VG_ERR;
    }
    return VG_OK;
}

static int issetup_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    iss s;
    if (read_iss(c, &s) != VG_OK) { seterr(err, errlen, WHO ": not an InstallShield Setup.exe with its files"); return VG_ERR; }
    unsigned char *buf = malloc(CHUNK), *out = malloc(CHUNK), *back = malloc(CHUNK), h[32];
    int rc = VG_ERR;
    if (!buf || !out || !back) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (copy(c, 0, s.stub, content, buf) != VG_OK) { seterr(err, errlen, WHO ": the stub does not copy"); goto done; }
    for (uint32_t i = 0; i < s.n; ++i) {
        const isf *f = &s.f[i];
        for (uint64_t q = 0; q < f->n; q += CHUNK) {
            size_t k = f->n - q < CHUNK ? (size_t)(f->n - q) : CHUNK;
            if (peh_rd(c, f->at + q, buf, k) != VG_OK) { seterr(err, errlen, WHO ": a file does not read"); goto done; }
            unobf(f, q, buf, out, k);
            obf(f, q, out, back, k);
            if (memcmp(back, buf, k) != 0) { seterr(err, errlen, WHO ": a file is not made again"); goto done; }
            if (content->write(content->ctx, out, k) != VG_OK) { seterr(err, errlen, WHO ": the content does not write"); goto done; }
        }
    }
    memcpy(h, MAGIC, 8);
    put64(h + 8, s.size); put64(h + 16, s.stub); put32(h + 24, s.n); put32(h + 28, 0);
    if (record->write(record->ctx, h, 32) != VG_OK) goto werr;
    for (uint32_t i = 0; i < s.n; ++i) {
        unsigned char x[16];
        put32(x, s.f[i].flags); put32(x + 4, 0); put64(x + 8, s.f[i].n);
        if (record->write(record->ctx, x, 16) != VG_OK) goto werr;
    }
    if (record->write(record->ctx, s.blocks, HDR + (size_t)s.n * BLK) != VG_OK) goto werr;
    put64(h, s.tail_n);
    if (record->write(record->ctx, h, 8) != VG_OK || copy(c, s.tail_at, s.tail_n, record, buf) != VG_OK) goto werr;
    rc = VG_OK;
    goto done;
werr:
    seterr(err, errlen, WHO ": the record does not write");
done:
    free(buf); free(out); free(back);
    iss_free(&s);
    return rc;
}

/* ---- encoding ---- */

typedef struct enc {
    iss s;
    const vg_reader *content, *record;
    uint64_t blocks_at, tail_rec_at;      /* where the blocks and the tail are in the record */
    uint64_t *pos;                        /* each file's block's place in the container */
} enc;

static int read_record(const vg_reader *content, const vg_reader *record, enc *e, char *err, size_t errlen)
{
    unsigned char h[32];
    memset(e, 0, sizeof *e);
    if (peh_rd(record, 0, h, 32) != VG_OK || memcmp(h, MAGIC, 8) != 0) { seterr(err, errlen, WHO ": not an ISSETUP/1 record"); return VG_ERR; }
    iss *s = &e->s;
    s->size = le64(h + 8); s->stub = le64(h + 16); s->n = peh_le32(h + 24);
    if (s->n == 0 || s->n > 65535 || peh_le32(h + 28) || s->stub > s->size) goto bad;
    uint64_t blocks = HDR + (uint64_t)s->n * BLK;
    e->blocks_at = 32 + 16ull * s->n;
    e->tail_rec_at = e->blocks_at + blocks;
    if (record->size < e->tail_rec_at + 8) goto bad;
    s->f = calloc(s->n, sizeof *s->f);
    s->blocks = malloc((size_t)blocks);
    e->pos = calloc(s->n, sizeof *e->pos);
    if (!s->f || !s->blocks || !e->pos) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (peh_rd(record, e->blocks_at, s->blocks, (size_t)blocks) != VG_OK) goto bad;
    uint64_t at = s->stub + HDR, cat = s->stub;
    for (uint32_t i = 0; i < s->n; ++i) {
        unsigned char x[16];
        if (peh_rd(record, 32 + 16ull * i, x, 16) != VG_OK || peh_le32(x + 4)) goto bad;
        isf *f = &s->f[i];
        f->flags = peh_le32(x);
        f->n = le64(x + 8);
        const unsigned char *b = s->blocks + HDR + (size_t)i * BLK;
        if (!memchr(b, 0, 260) || b[0] == 0 || f->n > s->size) goto bad;
        make_key(f, b);
        e->pos[i] = at;
        f->at = at + BLK;
        f->cat = cat;
        at = f->at + f->n;
        cat += f->n;
        if (at > s->size) goto bad;
    }
    unsigned char t[8];
    if (peh_rd(record, e->tail_rec_at, t, 8) != VG_OK) goto bad;
    s->tail_at = at;
    s->tail_n = le64(t);
    if (s->tail_n != s->size - at || record->size != e->tail_rec_at + 8 + s->tail_n || content->size != cat) goto bad;
    e->content = content;
    e->record = record;
    return VG_OK;
bad:
    seterr(err, errlen, WHO ": the record does not fit its content");
    return VG_ERR;
}

static void enc_free(enc *e) { iss_free(&e->s); free(e->pos); }

static uint64_t issetup_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc e;
    int ok = read_record(content, record, &e, err, errlen) == VG_OK;
    uint64_t n = e.s.size;
    enc_free(&e);
    return ok ? n : UINT64_MAX;
}

static void *issetup_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = malloc(sizeof *e);
    if (!e) { seterr(err, errlen, WHO ": out of memory"); return NULL; }
    if (read_record(content, record, e, err, errlen) != VG_OK) { enc_free(e); free(e); return NULL; }
    return e;
}

/* bytes [at, at+n) of the region [ra, ra+rn) of the container, from src at src_at (a reader), into o */
static int piece(uint64_t at, size_t n, uint64_t ra, uint64_t rn, const vg_reader *src, uint64_t src_at, unsigned char *o,
                 const isf *f)
{
    if (at + n <= ra || at >= ra + rn) return VG_OK;
    uint64_t lo = at > ra ? at : ra, hi = at + n < ra + rn ? at + n : ra + rn;
    unsigned char *dst = o + (lo - at);
    if (peh_rd(src, src_at + (lo - ra), dst, (size_t)(hi - lo)) != VG_OK) return VG_ERR;
    if (f) obf(f, lo - ra, dst, dst, (size_t)(hi - lo));
    return VG_OK;
}

static int issetup_encode(void *ep, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = ep;
    const iss *s = &e->s;
    unsigned char *o = buf;
    if (at > s->size || n > s->size - at) { seterr(err, errlen, WHO ": past the end"); return VG_ERR; }
    int r = piece(at, n, 0, s->stub, e->content, 0, o, NULL);
    r |= piece(at, n, s->stub, HDR, e->record, e->blocks_at, o, NULL);
    /* the files: the first whose data ends after `at` (a binary search), then on while they begin before at + n */
    uint32_t lo = 0, hi = s->n;
    while (lo < hi) { uint32_t m = (lo + hi) / 2; if (s->f[m].at + s->f[m].n <= at) lo = m + 1; else hi = m; }
    for (uint32_t i = lo > 0 ? lo - 1 : 0; i < s->n && e->pos[i] < at + n && r == VG_OK; ++i) {
        r |= piece(at, n, e->pos[i], BLK, e->record, e->blocks_at + HDR + (uint64_t)i * BLK, o, NULL);
        r |= piece(at, n, s->f[i].at, s->f[i].n, e->content, s->f[i].cat, o, &s->f[i]);
    }
    r |= piece(at, n, s->tail_at, s->tail_n, e->record, e->tail_rec_at + 8, o, NULL);
    if (r != VG_OK) { seterr(err, errlen, WHO ": a read failed"); return VG_ERR; }
    return VG_OK;
}

static void issetup_encoder_close(void *ep)
{
    enc *e = ep;
    if (e) enc_free(e);
    free(e);
}

const vg_plugin vg_plugin_issetup = {
    VG_PLUGIN_ABI, "ISSETUP", 1,
    "InstallShield 12+ Setup.exe with its files appended (each obfuscated by its name): the stub and the files as they are",
    issetup_recognise, issetup_list, issetup_decode, issetup_encoded_size, issetup_encoder_open, issetup_encode, issetup_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
