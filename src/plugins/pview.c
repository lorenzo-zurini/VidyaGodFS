/* pview.c - a container seen with a few bytes changed (pview.h). */
#include "pview.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENTRY (8u + 1u + 2u * VGPV_BYTES)   /* a patch in the trailer: place, length, was, now (unused bytes zero) */
#define TAIL 12u                            /* the number of patches, the magic */

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint64_t rd64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the patches are in the container, of 1..VGPV_BYTES bytes, in order of place and apart */
static int patches_ok(const vgpv_patch *p, size_t np, uint64_t size)
{
    if (np > VGPV_MAX) return 0;
    for (size_t i = 0; i < np; ++i) {
        if (p[i].n == 0 || p[i].n > VGPV_BYTES || p[i].at > size || p[i].n > size - p[i].at) return 0;
        if (i && p[i].at < p[i - 1].at + p[i - 1].n) return 0;
    }
    return 1;
}

/* buf holds bytes [at, at + n) of one side; each patch's bytes there become `to`'s */
static void overlay(const vgpv_patch *p, size_t np, uint64_t at, unsigned char *buf, size_t n, int to_now)
{
    for (size_t i = 0; i < np; ++i) {
        const uint64_t a = p[i].at, b = p[i].at + p[i].n;
        if (b <= at || a >= at + n) continue;
        const uint64_t s = a > at ? a : at, e = b < at + n ? b : at + n;
        memcpy(buf + (s - at), (to_now ? p[i].now : p[i].was) + (s - a), (size_t)(e - s));
    }
}

static int view_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const vgpv_view *v = (const vgpv_view *)ctx;
    if (at > v->base->size || n > v->base->size - at) return VG_ERR;
    if (n && v->base->read(v->base->ctx, at, buf, n) != VG_OK) return VG_ERR;
    overlay(v->p, v->np, at, (unsigned char *)buf, n, 1);
    return VG_OK;
}

int vgpv_init(vgpv_view *v, const vg_reader *base, const vgpv_patch *p, size_t np)
{
    memset(v, 0, sizeof *v);
    if (!patches_ok(p, np, base->size)) return -1;
    for (size_t i = 0; i < np; ++i) {
        unsigned char b[VGPV_BYTES];
        if (base->read(base->ctx, p[i].at, b, p[i].n) != VG_OK || memcmp(b, p[i].was, p[i].n) != 0) return -1;
    }
    memcpy(v->p, p, np * sizeof *p);
    v->np = np;
    v->base = base;
    v->r.ctx = v;
    v->r.size = base->size;
    v->r.read = view_read;
    return 0;
}

int vgpv_put(vg_writer *record, const unsigned char magic[8], const vgpv_patch *p, size_t np)
{
    unsigned char t[VGPV_MAX * ENTRY + TAIL];
    size_t k = 0;
    if (np > VGPV_MAX) return VG_ERR;
    memset(t, 0, sizeof t);
    for (size_t i = 0; i < np; ++i, k += ENTRY) {
        for (int j = 0; j < 8; ++j) t[k + j] = (unsigned char)(p[i].at >> (8 * j));
        t[k + 8] = (unsigned char)p[i].n;
        memcpy(t + k + 9, p[i].was, p[i].n);
        memcpy(t + k + 9 + VGPV_BYTES, p[i].now, p[i].n);
    }
    for (int j = 0; j < 4; ++j) t[k + j] = (unsigned char)((uint32_t)np >> (8 * j));
    memcpy(t + k + 4, magic, 8);
    return record->write(record->ctx, t, k + TAIL);
}

/* ---- the encoder ----------------------------------------------------------------------------------------------------- */

typedef struct pvenc {
    const vgpv_inner *in;
    void *e;                      /* the inner encoder */
    const vg_reader *rec;         /* the whole record */
    vg_reader inner;              /* the record without the trailer */
    uint64_t size;                /* the container's */
    vgpv_patch p[VGPV_MAX];
    size_t np;
} pvenc;

static int inner_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const pvenc *h = (const pvenc *)ctx;
    if (at > h->inner.size || n > h->inner.size - at) return VG_ERR;
    return n ? h->rec->read(h->rec->ctx, at, buf, n) : VG_OK;
}

/* the trailer read: the patches, the inner record's size. 0, or -1 with err set */
static int trailer(const vg_reader *record, const unsigned char magic[8], const char *who, vgpv_patch *p, size_t *np,
                   uint64_t *inner_n, char *err, size_t errlen)
{
    unsigned char t[VGPV_MAX * ENTRY + TAIL];
    if (record->size < TAIL || record->read(record->ctx, record->size - TAIL, t, TAIL) != VG_OK || memcmp(t + 4, magic, 8) != 0) {
        seterr(err, errlen, "%s: not a record of this plugin (its trailer)", who);
        return -1;
    }
    const uint32_t n = rd32(t);
    if (n > VGPV_MAX || record->size - TAIL < (uint64_t)n * ENTRY) { seterr(err, errlen, "%s: the record's patches do not read", who); return -1; }
    const uint64_t at = record->size - TAIL - (uint64_t)n * ENTRY;
    if (n && record->read(record->ctx, at, t, (size_t)n * ENTRY) != VG_OK) { seterr(err, errlen, "%s: the record does not read", who); return -1; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *q = t + (size_t)i * ENTRY;
        p[i].at = rd64(q);
        p[i].n = q[8];
        if (p[i].n == 0 || p[i].n > VGPV_BYTES) { seterr(err, errlen, "%s: a patch of the record is damaged", who); return -1; }
        memcpy(p[i].was, q + 9, VGPV_BYTES);
        memcpy(p[i].now, q + 9 + VGPV_BYTES, VGPV_BYTES);
        for (uint32_t j = p[i].n; j < VGPV_BYTES; ++j)
            if (p[i].was[j] || p[i].now[j]) { seterr(err, errlen, "%s: a patch of the record is damaged", who); return -1; }
    }
    *np = n;
    *inner_n = at;
    return 0;
}

uint64_t vgpv_encoded_size(const vgpv_inner *in, const unsigned char magic[8], const char *who, const vg_reader *content,
                           const vg_reader *record, char *err, size_t errlen)
{
    void *h = vgpv_encoder_open(in, magic, who, content, record, err, errlen);
    if (!h) return UINT64_MAX;
    const uint64_t s = ((pvenc *)h)->size;
    vgpv_encoder_close(h);
    return s;
}

void *vgpv_encoder_open(const vgpv_inner *in, const unsigned char magic[8], const char *who, const vg_reader *content,
                        const vg_reader *record, char *err, size_t errlen)
{
    pvenc *h = (pvenc *)calloc(1, sizeof *h);
    if (!h) { seterr(err, errlen, "%s: out of memory", who); return NULL; }
    uint64_t inner_n;
    if (trailer(record, magic, who, h->p, &h->np, &inner_n, err, errlen) != 0) { free(h); return NULL; }
    h->in = in;
    h->rec = record;
    h->inner.ctx = h;
    h->inner.size = inner_n;
    h->inner.read = inner_read;
    h->size = in->encoded_size(content, &h->inner, err, errlen);
    if (h->size == UINT64_MAX) { free(h); return NULL; }
    if (!patches_ok(h->p, h->np, h->size)) { seterr(err, errlen, "%s: the record's patches are not in the container", who); free(h); return NULL; }
    h->e = in->encoder_open(content, &h->inner, err, errlen);
    if (!h->e) { free(h); return NULL; }
    /* the inner bytes under each patch must be what the patch made them (else the record is not this container's) */
    for (size_t i = 0; i < h->np; ++i) {
        unsigned char b[VGPV_BYTES];
        if (in->encode(h->e, h->p[i].at, b, h->p[i].n, err, errlen) != VG_OK) { vgpv_encoder_close(h); return NULL; }
        if (memcmp(b, h->p[i].now, h->p[i].n) != 0) { seterr(err, errlen, "%s: the record's patches do not match its bytes", who); vgpv_encoder_close(h); return NULL; }
    }
    return h;
}

int vgpv_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    pvenc *h = (pvenc *)encoder;
    if (at > h->size || n > h->size - at) { seterr(err, errlen, "pview: a read past the container's end"); return VG_ERR; }
    if (h->in->encode(h->e, at, buf, n, err, errlen) != VG_OK) return VG_ERR;
    overlay(h->p, h->np, at, (unsigned char *)buf, n, 0);
    return VG_OK;
}

void vgpv_encoder_close(void *encoder)
{
    pvenc *h = (pvenc *)encoder;
    if (!h) return;
    if (h->e) h->in->encoder_close(h->e);
    free(h);
}

/* ---- record_kept (vgplugin.h) -------------------------------------------------------------------------------------- */

typedef struct pvinner { const vg_reader *rec; uint64_t n; } pvinner;
static int pvinner_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const pvinner *h = (const pvinner *)ctx;
    if (at > h->n || n > h->n - at) return VG_ERR;
    return n ? h->rec->read(h->rec->ctx, at, buf, n) : VG_OK;
}

uint64_t vgpv_record_kept(const unsigned char magic[8], const vg_reader *record, uint64_t (*inner_kept)(const vg_reader *inner))
{
    char err[160];
    vgpv_patch p[VGPV_MAX];
    size_t np;
    uint64_t inner_n;
    if (!inner_kept || trailer(record, magic, "record_kept", p, &np, &inner_n, err, sizeof err) != 0) return UINT64_MAX;
    pvinner h = { record, inner_n };
    vg_reader inner = { &h, inner_n, pvinner_read };
    return inner_kept(&inner);
}
