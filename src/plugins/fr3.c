/* fr3.c - the FR3 format plugin, versions 1 and 2 (vgplugin.h): OpenGOAL's .fr3 files (opengoal-data/out/jak1/fr3/ (each *.fr3) and the
 * jak2 and jak3 ones: each level's background and foreground render data as the OpenGOAL decompiler extracts it, which
 * the PC port's renderer reads). It reads no side inputs.
 *
 * THE FORMAT. OpenGOAL's compression::compress_zstd (common/util/compress.cpp): the decoded size as a size_t (8 bytes,
 * little-endian, on the 64-bit builds that make them), then ONE zstd frame of the data (ZSTD_compress, level 1, the
 * zstd 1.5.0 OpenGOAL vendors). Nothing follows the frame. The data inside is a level's render data: one file, plain.
 *
 * Read as an 8-byte head before a zstd file, the zstd file by the ZSTD plugin, version 1 (zstd.c: its member, content,
 * frame units and fallbacks; a frame its level-19 encoders do not make again is kept as its model, else raw).
 *
 * MEMBER and CONTENT: ZSTD 1's ("data", the decoded bytes).
 *
 * RECORD LAYOUT FR3/1: ZSTD/1's record of the zstd file (the container from byte 8 on); then the 8 head bytes as they
 * are; then a 24-byte trailer: "VGFR3RC1", the inner record's size and the container's size (64-bit little-endian).
 *
 * Recognised: at least 8 + 8 bytes, the zstd frame magic at byte 8, a head of at most 2^46 and ZSTD 1 recognising the
 * rest. Decode checks the head is the content's size (else refused: it would not be an OpenGOAL file).
 *
 * VERSION 2 makes the frame again as OpenGOAL made it: zstd 1.5.0's ZSTD_compress at level 1 (zstd150/zs150.c, the two
 * parts 1.5.1 changed restored), so its record is the head and a trailer only, and the frame is made at level-1 speed;
 * a frame it does not make (or one over FR3_ONCE_MAX decoded bytes: made in memory) is kept as version 1 keeps it.
 *
 * RECORD LAYOUT FR3/2: (kind 0) ZSTD/1's record of the zstd file, or (kind 1) nothing; then the 8 head bytes; then a
 * 32-byte trailer: "VGFR3RC2", the inner record's size, the container's size and the kind (64-bit little-endian).
 * Version 1 is unchanged.
 */
#include "vgplugin.h"
#include "zsdec.h"
#include "zsengine.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const vg_plugin vg_plugin_zstd;

#define HEAD 8u
#define TRAILER 24u
static const unsigned char MAGIC[8] = { 'V', 'G', 'F', 'R', '3', 'R', 'C', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'F', 'R', '3', 'R', 'C', '2' };
#define TRAILER2 32u
#define FR3_ONCE_MAX (512u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint64_t rd64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* a reader of [off, off + size) of another */
typedef struct sub { const vg_reader *base; uint64_t off; } sub;
static int sub_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const sub *s = ctx;
    return s->base->read(s->base->ctx, s->off + at, buf, n);
}
static vg_reader sub_of(sub *s, const vg_reader *base, uint64_t off, uint64_t size)
{
    s->base = base;
    s->off = off;
    vg_reader r = { s, size, sub_read };
    return r;
}

/* a writer that counts what it passes on */
typedef struct counting { vg_writer *w; uint64_t n; } counting;
static int counting_write(void *ctx, const void *buf, size_t n)
{
    counting *c = ctx;
    c->n += n;
    return c->w->write(c->w->ctx, buf, n);
}

static int head_of(const vg_reader *c, unsigned char head[HEAD])
{
    unsigned char h[HEAD + 4];
    if (c->size < HEAD + 8 || c->read(c->ctx, 0, h, sizeof h) != VG_OK) return -1;
    if (h[8] != 0x28 || h[9] != 0xB5 || h[10] != 0x2F || h[11] != 0xFD) return -1;
    if (rd64(h) > (1ull << 46)) return -1;
    memcpy(head, h, HEAD);
    return 0;
}

static int fr3_recognise(const vg_reader *c)
{
    unsigned char head[HEAD];
    if (head_of(c, head) != 0) return 0;
    sub s;
    vg_reader in = sub_of(&s, c, HEAD, c->size - HEAD);
    return vg_plugin_zstd.recognise(&in) == 1;
}

static int fr3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char head[HEAD];
    if (head_of(c, head) != 0) { seterr(err, errlen, "fr3: not an OpenGOAL .fr3 file (an 8-byte size, then a zstd frame)"); return VG_ERR; }
    sub s;
    vg_reader in = sub_of(&s, c, HEAD, c->size - HEAD);
    return vg_plugin_zstd.list(&in, fn, user, err, errlen);
}

static int fr3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char head[HEAD];
    if (head_of(c, head) != 0) { seterr(err, errlen, "fr3: not an OpenGOAL .fr3 file (an 8-byte size, then a zstd frame)"); return VG_ERR; }
    sub s;
    vg_reader in = sub_of(&s, c, HEAD, c->size - HEAD);
    counting cc = { content, 0 }, rc = { record, 0 };
    vg_writer cw = { &cc, counting_write }, rw = { &rc, counting_write };
    if (vg_plugin_zstd.decode(&in, &cw, &rw, err, errlen) != VG_OK) return VG_ERR;
    if (cc.n != rd64(head)) {
        seterr(err, errlen, "fr3: the head says %llu decoded bytes, the frame holds %llu", (unsigned long long)rd64(head), (unsigned long long)cc.n);
        return VG_ERR;
    }
    unsigned char t[HEAD + TRAILER];
    memcpy(t, head, HEAD);
    memcpy(t + HEAD, MAGIC, 8);
    wr64(t + HEAD + 8, rc.n);
    wr64(t + HEAD + 16, c->size);
    if (record->write(record->ctx, t, sizeof t) != VG_OK) { seterr(err, errlen, "fr3: a writer failed"); return VG_ERR; }
    return VG_OK;
}

/* the record's tail: the head, the inner record's size and the container's size */
static int tail_of(const vg_reader *record, unsigned char head[HEAD], uint64_t *inner, uint64_t *size, char *err, size_t errlen)
{
    unsigned char t[HEAD + TRAILER];
    if (record->size < sizeof t || record->read(record->ctx, record->size - sizeof t, t, sizeof t) != VG_OK || memcmp(t + HEAD, MAGIC, 8) != 0) {
        seterr(err, errlen, "fr3: not an FR3/1 record");
        return VG_ERR;
    }
    memcpy(head, t, HEAD);
    *inner = rd64(t + HEAD + 8);
    *size = rd64(t + HEAD + 16);
    if (*inner != record->size - sizeof t || *size < HEAD) { seterr(err, errlen, "fr3: the record's sizes disagree"); return VG_ERR; }
    return VG_OK;
}

static uint64_t fr3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char head[HEAD];
    uint64_t inner, size;
    if (tail_of(record, head, &inner, &size, err, errlen) != VG_OK) return UINT64_MAX;
    sub s;
    vg_reader ir = sub_of(&s, record, 0, inner);
    const uint64_t n = vg_plugin_zstd.encoded_size(content, &ir, err, errlen);
    if (n == UINT64_MAX) return UINT64_MAX;
    if (n != size - HEAD) { seterr(err, errlen, "fr3: the zstd file is %llu bytes, the record says %llu", (unsigned long long)n, (unsigned long long)(size - HEAD)); return UINT64_MAX; }
    return size;
}

typedef struct fr3enc {
    sub s;
    vg_reader ir;              /* the inner record (outlives nothing but this encoder: it reads the host's record) */
    void *inner;
    unsigned char head[HEAD];
    uint64_t size;
} fr3enc;

static void *fr3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    fr3enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "fr3: out of memory"); return NULL; }
    uint64_t inner;
    if (tail_of(record, e->head, &inner, &e->size, err, errlen) != VG_OK) { free(e); return NULL; }
    e->ir = sub_of(&e->s, record, 0, inner);
    const uint64_t n = vg_plugin_zstd.encoded_size(content, &e->ir, err, errlen);
    if (n == UINT64_MAX || n != e->size - HEAD) {
        if (n != UINT64_MAX) seterr(err, errlen, "fr3: the zstd file's size is not the record's");
        free(e);
        return NULL;
    }
    e->inner = vg_plugin_zstd.encoder_open(content, &e->ir, err, errlen);
    if (!e->inner) { free(e); return NULL; }
    return e;
}

static int fr3_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    fr3enc *e = encoder;
    unsigned char *b = buf;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, "fr3: a read past the file's end"); return VG_ERR; }
    if (at < HEAD && n) {
        const size_t k = (size_t)(HEAD - at) < n ? (size_t)(HEAD - at) : n;
        memcpy(b, e->head + at, k);
        b += k; at += k; n -= k;
    }
    if (!n) return VG_OK;
    return vg_plugin_zstd.encode(e->inner, at - HEAD, b, n, err, errlen);
}

static void fr3_encoder_close(void *encoder)
{
    fr3enc *e = encoder;
    if (!e) return;
    vg_plugin_zstd.encoder_close(e->inner);
    free(e);
}

/* ---- version 2: the frame made again by zstd 1.5.0 at level 1 ------------------------------------------------- */

typedef struct mem { unsigned char *p; size_t n, cap; } mem;
static int mem_sink(void *ctx, const unsigned char *p, size_t n)
{
    mem *m = ctx;
    if (n > m->cap - m->n) return 1;
    memcpy(m->p + m->n, p, n);
    m->n += n;
    return 0;
}
static int reader_fn(void *ctx, uint64_t at, void *buf, size_t n) { const vg_reader *r = ctx; return r->read(r->ctx, at, buf, n) == VG_OK ? 0 : -1; }

/* the frame [8, size) made by zs150 from dec[0, dn) into a malloc'd buffer: its bytes, or NULL (zn: its size) */
static unsigned char *make150(const unsigned char *dec, size_t dn, size_t *zn)
{
    const vgzs_cfg cfg = { 1, VGZS_LOAD, 0, 0, 1, dn };
    const size_t cap = dn + dn / 128 + 1024;
    unsigned char *z = malloc(cap);
    if (!z) return NULL;
    *zn = zs150_enc_once(&cfg, NULL, 0, dec, dn, z, cap);
    if (!*zn) { free(z); return NULL; }
    return z;
}

/* 1 when zs150 makes the container's frame from its content (dec, the content, made here when not NULL) */
static int made150(const vg_reader *c, uint64_t dn, unsigned char **decp, char *err, size_t errlen)
{
    *decp = NULL;
    if (dn > FR3_ONCE_MAX) return 0;
    const uint64_t zn = c->size - HEAD;
    unsigned char *frame = malloc(zn ? (size_t)zn : 1);
    mem m = { malloc(dn ? (size_t)dn : 1), 0, (size_t)dn };
    int ok = 0;
    if (!frame || !m.p) goto out;
    if (c->read(c->ctx, HEAD, frame, (size_t)zn) != VG_OK) goto out;
    zsd_head h;
    if (zsd_head_read(frame, (size_t)(zn < 18 ? zn : 18), &h) != 0 || !h.has_size || h.checksum || h.dict_id || h.size != dn) goto out;
    uint64_t used = 0, made = 0;
    char e[128];
    if (zsd_frame(reader_fn, (void *)c, HEAD, zn, NULL, mem_sink, &m, &used, &made, e, sizeof e) != 0 || used != zn || made != dn) goto out;
    size_t mzn = 0;
    unsigned char *z = make150(m.p, m.n, &mzn);
    ok = z && mzn == zn && !memcmp(z, frame, (size_t)zn);
    free(z);
out:
    (void)err; (void)errlen;
    free(frame);
    if (ok) *decp = m.p;
    else free(m.p);
    return ok;
}

static int fr32_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char head[HEAD];
    if (head_of(c, head) != 0) { seterr(err, errlen, "fr3: not an OpenGOAL .fr3 file (an 8-byte size, then a zstd frame)"); return VG_ERR; }
    unsigned char *dec = NULL;
    unsigned char t[HEAD + TRAILER2];
    memcpy(t, head, HEAD);
    memcpy(t + HEAD, MAGIC2, 8);
    wr64(t + HEAD + 16, c->size);
    if (made150(c, rd64(head), &dec, err, errlen)) {
        const int ok = content->write(content->ctx, dec, (size_t)rd64(head)) == VG_OK;
        free(dec);
        wr64(t + HEAD + 8, 0);
        wr64(t + HEAD + 24, 1);
        if (!ok || record->write(record->ctx, t, sizeof t) != VG_OK) { seterr(err, errlen, "fr3: a writer failed"); return VG_ERR; }
        return VG_OK;
    }
    /* kind 0: ZSTD 1's record, as version 1 */
    sub s;
    vg_reader in = sub_of(&s, c, HEAD, c->size - HEAD);
    counting cc = { content, 0 }, rc = { record, 0 };
    vg_writer cw = { &cc, counting_write }, rw = { &rc, counting_write };
    if (vg_plugin_zstd.decode(&in, &cw, &rw, err, errlen) != VG_OK) return VG_ERR;
    if (cc.n != rd64(head)) {
        seterr(err, errlen, "fr3: the head says %llu decoded bytes, the frame holds %llu", (unsigned long long)rd64(head), (unsigned long long)cc.n);
        return VG_ERR;
    }
    wr64(t + HEAD + 8, rc.n);
    wr64(t + HEAD + 24, 0);
    if (record->write(record->ctx, t, sizeof t) != VG_OK) { seterr(err, errlen, "fr3: a writer failed"); return VG_ERR; }
    return VG_OK;
}

static int tail2_of(const vg_reader *record, unsigned char head[HEAD], uint64_t *inner, uint64_t *size, uint64_t *kind, char *err, size_t errlen)
{
    unsigned char t[HEAD + TRAILER2];
    if (record->size < sizeof t || record->read(record->ctx, record->size - sizeof t, t, sizeof t) != VG_OK || memcmp(t + HEAD, MAGIC2, 8) != 0) {
        seterr(err, errlen, "fr3: not an FR3/2 record");
        return VG_ERR;
    }
    memcpy(head, t, HEAD);
    *inner = rd64(t + HEAD + 8);
    *size = rd64(t + HEAD + 16);
    *kind = rd64(t + HEAD + 24);
    if (*inner != record->size - sizeof t || *size < HEAD || *kind > 1 || (*kind == 1 && *inner)) { seterr(err, errlen, "fr3: the record's sizes disagree"); return VG_ERR; }
    return VG_OK;
}

typedef struct fr3enc2 { fr3enc v1; uint64_t kind; unsigned char *frame; size_t zn; } fr3enc2;

static uint64_t fr32_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char head[HEAD];
    uint64_t inner, size, kind;
    if (tail2_of(record, head, &inner, &size, &kind, err, errlen) != VG_OK) return UINT64_MAX;
    if (kind == 1) {
        if (content->size != rd64(head) || content->size > FR3_ONCE_MAX) { seterr(err, errlen, "fr3: the content is not the head's size"); return UINT64_MAX; }
        return size;
    }
    sub s;
    vg_reader ir = sub_of(&s, record, 0, inner);
    const uint64_t n = vg_plugin_zstd.encoded_size(content, &ir, err, errlen);
    if (n == UINT64_MAX) return UINT64_MAX;
    if (n != size - HEAD) { seterr(err, errlen, "fr3: the zstd file's size is not the record's"); return UINT64_MAX; }
    return size;
}

static void *fr32_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    fr3enc2 *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "fr3: out of memory"); return NULL; }
    uint64_t inner;
    if (tail2_of(record, e->v1.head, &inner, &e->v1.size, &e->kind, err, errlen) != VG_OK) { free(e); return NULL; }
    if (e->kind == 1) {
        const uint64_t dn = rd64(e->v1.head);
        if (content->size != dn || dn > FR3_ONCE_MAX) { free(e); seterr(err, errlen, "fr3: the content is not the head's size"); return NULL; }
        unsigned char *dec = malloc(dn ? (size_t)dn : 1);
        int ok = dec != NULL;
        for (uint64_t at = 0; ok && at < dn;) {
            const size_t k = dn - at < (1u << 20) ? (size_t)(dn - at) : (1u << 20);
            ok = content->read(content->ctx, at, dec + at, k) == VG_OK;
            at += k;
        }
        if (ok) e->frame = make150(dec, (size_t)dn, &e->zn);
        free(dec);
        if (!e->frame || e->zn != e->v1.size - HEAD) { free(e->frame); free(e); seterr(err, errlen, "fr3: the frame is not made again"); return NULL; }
        return e;
    }
    e->v1.ir = sub_of(&e->v1.s, record, 0, inner);
    const uint64_t n = vg_plugin_zstd.encoded_size(content, &e->v1.ir, err, errlen);
    if (n == UINT64_MAX || n != e->v1.size - HEAD) { if (n != UINT64_MAX) seterr(err, errlen, "fr3: the zstd file's size is not the record's"); free(e); return NULL; }
    e->v1.inner = vg_plugin_zstd.encoder_open(content, &e->v1.ir, err, errlen);
    if (!e->v1.inner) { free(e); return NULL; }
    return e;
}

static int fr32_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    fr3enc2 *e = encoder;
    if (e->kind == 0) return fr3_encode(&e->v1, at, buf, n, err, errlen);
    unsigned char *b = buf;
    if (at > e->v1.size || n > e->v1.size - at) { seterr(err, errlen, "fr3: a read past the file's end"); return VG_ERR; }
    if (at < HEAD && n) {
        const size_t k = (size_t)(HEAD - at) < n ? (size_t)(HEAD - at) : n;
        memcpy(b, e->v1.head + at, k);
        b += k; at += k; n -= k;
    }
    if (n) memcpy(b, e->frame + (at - HEAD), n);
    return VG_OK;
}

static void fr32_encoder_close(void *encoder)
{
    fr3enc2 *e = encoder;
    if (!e) return;
    if (e->v1.inner) vg_plugin_zstd.encoder_close(e->v1.inner);
    free(e->frame);
    free(e);
}

const vg_plugin vg_plugin_fr3 = {
    VG_PLUGIN_ABI, "FR3", 1,
    "OpenGOAL .fr3 (an 8-byte decoded size, then a zstd frame): its decoded bytes as one file, the frame as ZSTD 1 keeps it",
    fr3_recognise, fr3_list, fr3_decode, fr3_encoded_size, fr3_encoder_open, fr3_encode, fr3_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_fr32 = {
    VG_PLUGIN_ABI, "FR3", 2,
    "OpenGOAL .fr3 (an 8-byte decoded size, then a zstd frame): its decoded bytes as one file, the frame made again by zstd "
    "1.5.0 at level 1 as OpenGOAL made it (else kept as ZSTD 1 keeps it)",
    fr3_recognise, fr3_list, fr32_decode, fr32_encoded_size, fr32_encoder_open, fr32_encode, fr32_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
