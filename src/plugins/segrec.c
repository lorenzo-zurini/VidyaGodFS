/* segrec.c - a container as segments (segrec.h): the record, its encoder and the member listing of the PC archive
 * plugins. */
#include "segrec.h"
#include "deflate.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void sr_seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

int sr_rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

size_t sr_put_v(unsigned char *p, uint64_t v)
{
    size_t i = 0;
    while (v >= 0x80) { p[i++] = (unsigned char)(v | 0x80); v >>= 7; }
    p[i++] = (unsigned char)v;
    return i;
}

int sr_get_v(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t x = 0;
    for (unsigned sh = 0; sh < 64; sh += 7) {
        if (*i >= n) return -1;
        unsigned char c = p[(*i)++];
        if (sh == 63 && c > 1) return -1;
        x |= (uint64_t)(c & 0x7F) << sh;
        if (!(c & 0x80)) { *v = x; return 0; }
    }
    return -1;
}

static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static uint64_t rd64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }

/* a growing buffer */
typedef struct gbuf { unsigned char *p; size_t n, cap; } gbuf;

static int gb_reserve(gbuf *b, size_t n)
{
    if (n <= b->cap) return 0;
    size_t c = b->cap ? b->cap : 4096;
    while (c < n) c *= 2;
    unsigned char *q = realloc(b->p, c);
    if (!q) return -1;
    b->p = q;
    b->cap = c;
    return 0;
}

static int gb_put(gbuf *b, const void *d, size_t n)
{
    if (gb_reserve(b, b->n + n)) return -1;
    if (n) memcpy(b->p + b->n, d, n);
    b->n += n;
    return 0;
}

static int gb_v(gbuf *b, uint64_t v)
{
    unsigned char t[10];
    return gb_put(b, t, sr_put_v(t, v));
}

static int has_c(uint32_t kind) { return kind >= SR_KEEP; }
static int has_r(uint32_t kind) { return kind >= SR_CODED; }

/* ---- the table: parsed into segments (decode's read-back and the encoder share it) ---------------------------------- */

typedef struct layout {
    sr_seg *s;
    uint64_t ns, container, content, blobs;
    uint64_t max_n, max_c, max_r;      /* of coded and kept segments */
} layout;

static int parse_table(const sr_plugin *P, const unsigned char *t, size_t tn, uint64_t ns, layout *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    if (ns > SR_MAX_SEGS) { sr_seterr(err, errlen, "%s: more than %u segments", P->tag, SR_MAX_SEGS); return VG_ERR; }
    if (ns > tn / 3 + 1) { sr_seterr(err, errlen, "%s: the record's table is shorter than its segments", P->tag); return VG_ERR; }
    L->s = malloc((size_t)(ns ? ns : 1) * sizeof *L->s);
    if (!L->s) { sr_seterr(err, errlen, "%s: out of memory", P->tag); return VG_ERR; }
    L->ns = ns;
    size_t i = 0;
    uint64_t at = 0, cat = 0, rat = 0;
    for (uint64_t k = 0; k < ns; ++k) {
        sr_seg *s = &L->s[k];
        uint64_t kind, arg, n, cn = 0, rn = 0;
        if (sr_get_v(t, tn, &i, &kind) || sr_get_v(t, tn, &i, &arg) || sr_get_v(t, tn, &i, &n)) goto bad;
        if (kind >= SR_CODED + (uint64_t)P->kinds || arg > UINT32_MAX) goto bad;
        if (has_c((uint32_t)kind) && sr_get_v(t, tn, &i, &cn)) goto bad;
        if (has_r((uint32_t)kind) && sr_get_v(t, tn, &i, &rn)) goto bad;
        if (kind == SR_RAW) rn = n;
        else if (kind == SR_STORED) cn = n;
        else if (kind == SR_KEEP) rn = n;
        if (kind >= SR_KEEP) {
            if (n > SR_MAX_SEG || cn > SR_MAX_SEG || rn > SR_MAX_SEG) {
                sr_seterr(err, errlen, "%s: segment %llu is larger than %u bytes", P->tag, (unsigned long long)k, SR_MAX_SEG);
                free(L->s); L->s = NULL; return VG_ERR;
            }
            if (n > L->max_n) L->max_n = n;
            if (cn > L->max_c) L->max_c = cn;
            if (rn > L->max_r) L->max_r = rn;
        }
        if (n > UINT64_MAX / 2 - at || cn > UINT64_MAX / 2 - cat || rn > UINT64_MAX / 2 - rat) goto bad;
        s->kind = (uint32_t)kind;
        s->arg = (uint32_t)arg;
        s->at = at; s->n = n; s->c_at = cat; s->c_n = cn; s->r_at = rat; s->r_n = rn;
        if (kind >= SR_CODED && P->check_seg && P->check_seg(s, err, errlen) != VG_OK) { free(L->s); L->s = NULL; return VG_ERR; }
        at += n; cat += cn; rat += rn;
    }
    if (i != tn) goto bad;
    L->container = at;
    L->content = cat;
    L->blobs = rat;
    return VG_OK;
bad:
    free(L->s);
    L->s = NULL;
    sr_seterr(err, errlen, "%s: the record's segment table does not read", P->tag);
    return VG_ERR;
}

/* ---- decode -------------------------------------------------------------------------------------------------------- */

struct sr_src {
    int encoder;
    sr_build *b;
    sr_enc *e;
};

struct sr_build {
    const sr_plugin *P;
    vg_writer *content, *record;
    unsigned char *head;
    size_t head_n;
    gbuf table;
    uint64_t ns, at, c_at, r_at;
    void *state;
    unsigned char *chk;     /* sr_check's output */
    size_t chk_cap;
    sr_src src;
    const vg_reader *cont;  /* (sr_container) the container being decoded */
};

sr_build *sr_build_new(const sr_plugin *P, vg_writer *content, vg_writer *record, const unsigned char *head,
                       size_t head_n, char *err, size_t errlen)
{
    if (head_n > SR_MAX_HEAD) { sr_seterr(err, errlen, "%s: the head is too large", P->tag); return NULL; }
    sr_build *b = calloc(1, sizeof *b);
    if (!b) { sr_seterr(err, errlen, "%s: out of memory", P->tag); return NULL; }
    b->P = P;
    b->content = content;
    b->record = record;
    b->head = malloc(head_n ? head_n : 1);
    if (!b->head) { free(b); sr_seterr(err, errlen, "%s: out of memory", P->tag); return NULL; }
    if (head_n) memcpy(b->head, head, head_n);
    b->head_n = head_n;
    b->src.b = b;
    if (P->new_state) {
        b->state = P->new_state(b->head, b->head_n, err, errlen);
        if (!b->state) { free(b->head); free(b); return NULL; }
    }
    return b;
}

void sr_build_free(sr_build *b)
{
    if (!b) return;
    if (b->state && b->P->free_state) b->P->free_state(b->state);
    free(b->head);
    free(b->table.p);
    free(b->chk);
    free(b);
}

sr_src *sr_build_src(sr_build *b) { return &b->src; }
uint64_t sr_build_count(const sr_build *b) { return b->ns; }
uint64_t sr_build_at(const sr_build *b) { return b->at; }
void *sr_build_state(sr_build *b) { return b->state; }

static int entry(sr_build *b, uint32_t kind, uint32_t arg, uint64_t n, uint64_t cn, uint64_t rn, char *err, size_t errlen)
{
    if (b->ns >= SR_MAX_SEGS) { sr_seterr(err, errlen, "%s: more than %u segments", b->P->tag, SR_MAX_SEGS); return VG_ERR; }
    if (kind >= SR_KEEP && (n > SR_MAX_SEG || cn > SR_MAX_SEG || rn > SR_MAX_SEG)) {
        sr_seterr(err, errlen, "%s: a segment is larger than %u bytes", b->P->tag, SR_MAX_SEG); return VG_ERR;
    }
    if (gb_v(&b->table, kind) || gb_v(&b->table, arg) || gb_v(&b->table, n) || (has_c(kind) && gb_v(&b->table, cn)) ||
        (has_r(kind) && gb_v(&b->table, rn))) {
        sr_seterr(err, errlen, "%s: out of memory", b->P->tag); return VG_ERR;
    }
    b->ns++;
    b->at += n;
    b->c_at += cn;
    b->r_at += rn;
    return VG_OK;
}

static int copy_out(const vg_reader *c, uint64_t at, uint64_t n, vg_writer *w, const char *tag, char *err, size_t errlen)
{
    unsigned char buf[65536];
    while (n) {
        size_t k = n < sizeof buf ? (size_t)n : sizeof buf;
        if (sr_rd(c, at, buf, k) != VG_OK) { sr_seterr(err, errlen, "%s: the container does not read at byte %llu", tag, (unsigned long long)at); return VG_ERR; }
        if (w->write(w->ctx, buf, k) != VG_OK) { sr_seterr(err, errlen, "%s: a writer is out of room", tag); return VG_ERR; }
        at += k;
        n -= k;
    }
    return VG_OK;
}

int sr_raw(sr_build *b, const vg_reader *c, uint64_t at, uint64_t n, char *err, size_t errlen)
{
    if (!n) return VG_OK;
    if (copy_out(c, at, n, b->record, b->P->tag, err, errlen) != VG_OK) return VG_ERR;
    return entry(b, SR_RAW, 0, n, 0, n, err, errlen);
}

int sr_raw_mem(sr_build *b, const void *p, uint64_t n, char *err, size_t errlen)
{
    if (!n) return VG_OK;
    if (b->record->write(b->record->ctx, p, (size_t)n) != VG_OK) { sr_seterr(err, errlen, "%s: the record writer is out of room", b->P->tag); return VG_ERR; }
    return entry(b, SR_RAW, 0, n, 0, n, err, errlen);
}

int sr_stored(sr_build *b, const vg_reader *c, uint64_t at, uint64_t n, char *err, size_t errlen)
{
    if (!n) return VG_OK;
    if (copy_out(c, at, n, b->content, b->P->tag, err, errlen) != VG_OK) return VG_ERR;
    return entry(b, SR_STORED, 0, n, n, 0, err, errlen);
}

static int wr(vg_writer *w, const void *p, uint64_t n, const char *tag, char *err, size_t errlen)
{
    if (n && w->write(w->ctx, p, (size_t)n) != VG_OK) { sr_seterr(err, errlen, "%s: a writer is out of room", tag); return VG_ERR; }
    return VG_OK;
}

int sr_keep(sr_build *b, const void *orig, uint64_t n, const void *content, uint64_t c_n, char *err, size_t errlen)
{
    if (n > SR_MAX_SEG || c_n > SR_MAX_SEG) { sr_seterr(err, errlen, "%s: a kept segment is larger than %u bytes", b->P->tag, SR_MAX_SEG); return VG_ERR; }
    if (wr(b->content, content, c_n, b->P->tag, err, errlen) || wr(b->record, orig, n, b->P->tag, err, errlen)) return VG_ERR;
    return entry(b, SR_KEEP, 0, n, c_n, n, err, errlen);
}

int sr_check(sr_build *b, uint64_t index, uint32_t kind, uint32_t arg, const void *orig, uint64_t n, const void *content,
             uint64_t c_n, const void *rec, uint64_t r_n, char *err, size_t errlen)
{
    if (kind < SR_CODED || kind >= SR_CODED + b->P->kinds) { sr_seterr(err, errlen, "%s: no such kind %u", b->P->tag, kind); return -1; }
    if (n > SR_MAX_SEG || c_n > SR_MAX_SEG || r_n > SR_MAX_SEG) return 0;
    sr_seg s = { b->at, n, b->c_at, c_n, b->r_at, r_n, kind, arg };
    char e2[256];
    if (b->P->check_seg && b->P->check_seg(&s, e2, sizeof e2) != VG_OK) return 0;
    if (n > b->chk_cap) {
        unsigned char *q = realloc(b->chk, (size_t)n);
        if (!q) { sr_seterr(err, errlen, "%s: out of memory", b->P->tag); return -1; }
        b->chk = q;
        b->chk_cap = (size_t)n;
    }
    if (b->P->gen(b->state, &b->src, index, &s, content, rec, b->chk, e2, sizeof e2) != VG_OK) return 0;
    return memcmp(b->chk, orig, (size_t)n) == 0;
}

int sr_put(sr_build *b, uint32_t kind, uint32_t arg, uint64_t n, const void *content, uint64_t c_n, const void *rec,
           uint64_t r_n, char *err, size_t errlen)
{
    if (kind < SR_CODED || kind >= SR_CODED + b->P->kinds) { sr_seterr(err, errlen, "%s: no such kind %u", b->P->tag, kind); return VG_ERR; }
    if (wr(b->content, content, c_n, b->P->tag, err, errlen) || wr(b->record, rec, r_n, b->P->tag, err, errlen)) return VG_ERR;
    return entry(b, kind, arg, n, c_n, r_n, err, errlen);
}

int sr_finish(sr_build *b, uint64_t container_size, char *err, size_t errlen)
{
    if (b->at != container_size) {
        sr_seterr(err, errlen, "%s: the segments cover %llu bytes of a %llu-byte container", b->P->tag,
                  (unsigned long long)b->at, (unsigned long long)container_size);
        return VG_ERR;
    }
    layout L;
    if (parse_table(b->P, b->table.p, b->table.n, b->ns, &L, err, errlen) != VG_OK) return VG_ERR;
    int same = L.container == b->at && L.content == b->c_at && L.blobs == b->r_at;
    free(L.s);
    if (!same) { sr_seterr(err, errlen, "%s: the table does not read back as it was written", b->P->tag); return VG_ERR; }
    unsigned char t[SR_TRAILER];
    memcpy(t, b->P->magic, 8);
    wr64(t + 8, b->at);
    wr64(t + 16, b->c_at);
    wr64(t + 24, b->ns);
    wr64(t + 32, b->r_at);
    wr64(t + 40, b->table.n);
    wr64(t + 48, b->r_at + b->table.n);
    wr64(t + 56, b->head_n);
    if (wr(b->record, b->table.p, b->table.n, b->P->tag, err, errlen) || wr(b->record, b->head, b->head_n, b->P->tag, err, errlen) ||
        wr(b->record, t, sizeof t, b->P->tag, err, errlen))
        return VG_ERR;
    return VG_OK;
}

/* ---- encode -------------------------------------------------------------------------------------------------------- */

struct sr_enc {
    const sr_plugin *P;
    const vg_reader *content, *record;
    layout L;
    unsigned char *head;
    size_t head_n;
    void *state;
    sr_src src;
    uint64_t cache_i;              /* the segment in out (UINT64_MAX: none) */
    unsigned char *out, *cbuf, *rbuf, *fc, *fr;
    /* (sr_container) segments made again for a generator that reads the container before it: their own buffers */
    uint64_t ncache_i;
    unsigned char *nout, *ncbuf, *nrbuf;
    int depth;
};

typedef struct trailer { uint64_t container, content, ns, table_at, table_n, head_at, head_n; } trailer;

static int read_trailer(const sr_plugin *P, const vg_reader *content, const vg_reader *record, trailer *T, char *err, size_t errlen)
{
    unsigned char t[SR_TRAILER];
    if (record->size < SR_TRAILER || sr_rd(record, record->size - SR_TRAILER, t, SR_TRAILER) != VG_OK || memcmp(t, P->magic, 8) != 0) {
        sr_seterr(err, errlen, "%s: not a record of this plugin (no trailer)", P->tag); return VG_ERR;
    }
    T->container = rd64(t + 8);
    T->content = rd64(t + 16);
    T->ns = rd64(t + 24);
    T->table_at = rd64(t + 32);
    T->table_n = rd64(t + 40);
    T->head_at = rd64(t + 48);
    T->head_n = rd64(t + 56);
    uint64_t body = record->size - SR_TRAILER;
    if (T->table_at > body || T->table_n > body - T->table_at || T->head_at != T->table_at + T->table_n || T->head_n > SR_MAX_HEAD ||
        T->head_n != body - T->head_at || T->table_n > (uint64_t)SR_MAX_SEGS * 40) {
        sr_seterr(err, errlen, "%s: the record's trailer does not fit the record", P->tag); return VG_ERR;
    }
    if (T->content != content->size) { sr_seterr(err, errlen, "%s: the content is %llu bytes, the record expects %llu", P->tag, (unsigned long long)content->size, (unsigned long long)T->content); return VG_ERR; }
    return VG_OK;
}

uint64_t sr_encoded_size(const sr_plugin *P, const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    trailer T;
    if (read_trailer(P, content, record, &T, err, errlen) != VG_OK) return UINT64_MAX;
    return T.container;
}

void sr_enc_close(sr_enc *e)
{
    if (!e) return;
    if (e->state && e->P->free_state) e->P->free_state(e->state);
    free(e->L.s);
    free(e->head);
    free(e->out);
    free(e->cbuf);
    free(e->rbuf);
    free(e->fc);
    free(e->fr);
    free(e->nout);
    free(e->ncbuf);
    free(e->nrbuf);
    free(e);
}

sr_enc *sr_enc_open(const sr_plugin *P, const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    trailer T;
    if (read_trailer(P, content, record, &T, err, errlen) != VG_OK) return NULL;
    sr_enc *e = calloc(1, sizeof *e);
    unsigned char *tab = malloc(T.table_n ? (size_t)T.table_n : 1);
    if (!e || !tab) { free(e); free(tab); sr_seterr(err, errlen, "%s: out of memory", P->tag); return NULL; }
    e->P = P;
    e->content = content;
    e->record = record;
    e->cache_i = UINT64_MAX;
    e->ncache_i = UINT64_MAX;
    e->src.encoder = 1;
    e->src.e = e;
    if (sr_rd(record, T.table_at, tab, (size_t)T.table_n) != VG_OK) { free(tab); sr_enc_close(e); sr_seterr(err, errlen, "%s: the record does not read", P->tag); return NULL; }
    int rc = parse_table(P, tab, (size_t)T.table_n, T.ns, &e->L, err, errlen);
    free(tab);
    if (rc != VG_OK) { sr_enc_close(e); return NULL; }
    if (e->L.container != T.container || e->L.content != T.content || e->L.blobs != T.table_at) {
        sr_enc_close(e); sr_seterr(err, errlen, "%s: the record's segments do not add up to its trailer", P->tag); return NULL;
    }
    e->head = malloc(T.head_n ? (size_t)T.head_n : 1);
    if (!e->head || sr_rd(record, T.head_at, e->head, (size_t)T.head_n) != VG_OK) { sr_enc_close(e); sr_seterr(err, errlen, "%s: the record's head does not read", P->tag); return NULL; }
    e->head_n = (size_t)T.head_n;
    if (P->new_state) {
        e->state = P->new_state(e->head, e->head_n, err, errlen);
        if (!e->state) { sr_enc_close(e); return NULL; }
    }
    return e;
}

const unsigned char *sr_enc_head(const sr_enc *e, size_t *n) { *n = e->head_n; return e->head; }

/* arc-lzoexact (12-28): the SR_KEEP segments of an open encoder's record (a layout that keeps no bytes refuses any) */
uint64_t sr_enc_kept(const sr_enc *e)
{
    uint64_t k = 0;
    for (uint64_t i = 0; i < e->L.ns; ++i) k += e->L.s[i].kind == SR_KEEP;
    return k;
}

uint64_t sr_count(const sr_src *src) { return src->encoder ? src->e->L.ns : src->b->ns; }

static int grow(unsigned char **p, uint64_t n)
{
    /* buffers are sized once to the largest segment of the record (at most SR_MAX_SEG) */
    if (*p) return 0;
    *p = malloc(n ? (size_t)n : 1);
    return *p ? 0 : -1;
}

int sr_fetch(sr_src *src, uint64_t i, const sr_seg **s, const unsigned char **content, const unsigned char **rec,
             char *err, size_t errlen)
{
    if (!src->encoder) { sr_seterr(err, errlen, "%s: a decode fetches no segment", src->b->P->tag); return VG_ERR; }
    sr_enc *e = src->e;
    if (i >= e->L.ns) { sr_seterr(err, errlen, "%s: no segment %llu", e->P->tag, (unsigned long long)i); return VG_ERR; }
    const sr_seg *g = &e->L.s[i];
    if (g->kind < SR_KEEP) { sr_seterr(err, errlen, "%s: segment %llu is not coded", e->P->tag, (unsigned long long)i); return VG_ERR; }
    if (grow(&e->fc, e->L.max_c) || grow(&e->fr, e->L.max_r)) { sr_seterr(err, errlen, "%s: out of memory", e->P->tag); return VG_ERR; }
    if (sr_rd(e->content, g->c_at, e->fc, (size_t)g->c_n) != VG_OK || sr_rd(e->record, g->r_at, e->fr, (size_t)g->r_n) != VG_OK) {
        sr_seterr(err, errlen, "%s: segment %llu's bytes do not read", e->P->tag, (unsigned long long)i); return VG_ERR;
    }
    *s = g;
    *content = e->fc;
    *rec = e->fr;
    return VG_OK;
}

static int make(sr_enc *e, uint64_t i, char *err, size_t errlen)
{
    const sr_seg *g = &e->L.s[i];
    if (grow(&e->out, e->L.max_n) || grow(&e->cbuf, e->L.max_c) || grow(&e->rbuf, e->L.max_r)) { sr_seterr(err, errlen, "%s: out of memory", e->P->tag); return VG_ERR; }
    e->cache_i = UINT64_MAX;
    if (sr_rd(e->content, g->c_at, e->cbuf, (size_t)g->c_n) != VG_OK || sr_rd(e->record, g->r_at, e->rbuf, (size_t)g->r_n) != VG_OK) {
        sr_seterr(err, errlen, "%s: segment %llu's bytes do not read", e->P->tag, (unsigned long long)i); return VG_ERR;
    }
    if (e->P->gen(e->state, &e->src, i, g, e->cbuf, e->rbuf, e->out, err, errlen) != VG_OK) return VG_ERR;
    e->cache_i = i;
    return VG_OK;
}

void sr_build_container(sr_build *b, const vg_reader *c) { b->cont = c; }

int sr_container(sr_src *src, uint64_t i, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    if (!src->encoder) {
        sr_build *b = src->b;
        if (!b->cont) { sr_seterr(err, errlen, "%s: the container is not at hand", b->P->tag); return VG_ERR; }
        if (i != b->ns || at > b->at || n > b->at - at) { sr_seterr(err, errlen, "%s: a read of the container past what is before the segment", b->P->tag); return VG_ERR; }
        return sr_rd(b->cont, at, buf, n);
    }
    sr_enc *e = src->e;
    if (i >= e->L.ns || at > e->L.s[i].at || n > e->L.s[i].at - at) { sr_seterr(err, errlen, "%s: a read of the container past what is before the segment", e->P->tag); return VG_ERR; }
    if (e->depth) { sr_seterr(err, errlen, "%s: a segment made for another reads the container", e->P->tag); return VG_ERR; }
    if (grow(&e->nout, e->L.max_n) || grow(&e->ncbuf, e->L.max_c) || grow(&e->nrbuf, e->L.max_r)) { sr_seterr(err, errlen, "%s: out of memory", e->P->tag); return VG_ERR; }
    unsigned char *o = buf;
    while (n) {
        uint64_t lo = 0, hi = i;
        while (lo < hi) {
            uint64_t mid = lo + (hi - lo) / 2;
            if (e->L.s[mid].at + e->L.s[mid].n <= at) lo = mid + 1; else hi = mid;
        }
        if (lo >= i) { sr_seterr(err, errlen, "%s: no segment at byte %llu", e->P->tag, (unsigned long long)at); return VG_ERR; }
        const sr_seg *g = &e->L.s[lo];
        if (at < g->at || at - g->at >= g->n) { sr_seterr(err, errlen, "%s: no segment holds byte %llu", e->P->tag, (unsigned long long)at); return VG_ERR; }
        uint64_t off = at - g->at;
        size_t k = g->n - off < n ? (size_t)(g->n - off) : n;
        int rc = VG_OK;
        if (g->kind == SR_RAW || g->kind == SR_KEEP) rc = sr_rd(e->record, g->r_at + off, o, k);
        else if (g->kind == SR_STORED) rc = sr_rd(e->content, g->c_at + off, o, k);
        else if (e->cache_i == lo) memcpy(o, e->out + off, k);
        else {
            if (e->ncache_i != lo) {
                e->ncache_i = UINT64_MAX;
                if (sr_rd(e->content, g->c_at, e->ncbuf, (size_t)g->c_n) != VG_OK || sr_rd(e->record, g->r_at, e->nrbuf, (size_t)g->r_n) != VG_OK) {
                    sr_seterr(err, errlen, "%s: segment %llu's bytes do not read", e->P->tag, (unsigned long long)lo); return VG_ERR;
                }
                e->depth++;
                rc = e->P->gen(e->state, &e->src, lo, g, e->ncbuf, e->nrbuf, e->nout, err, errlen);
                e->depth--;
                if (rc != VG_OK) return VG_ERR;
                e->ncache_i = lo;
            }
            memcpy(o, e->nout + off, k);
        }
        if (rc != VG_OK) { sr_seterr(err, errlen, "%s: segment %llu does not read", e->P->tag, (unsigned long long)lo); return VG_ERR; }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

int sr_enc_read(sr_enc *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    unsigned char *o = buf;
    if (at > e->L.container || n > e->L.container - at) { sr_seterr(err, errlen, "%s: read past the container's end", e->P->tag); return VG_ERR; }
    while (n) {
        uint64_t lo = 0, hi = e->L.ns;
        while (lo < hi) {
            uint64_t mid = lo + (hi - lo) / 2;
            if (e->L.s[mid].at + e->L.s[mid].n <= at) lo = mid + 1; else hi = mid;
        }
        if (lo >= e->L.ns) { sr_seterr(err, errlen, "%s: no segment at byte %llu", e->P->tag, (unsigned long long)at); return VG_ERR; }
        const sr_seg *g = &e->L.s[lo];
        if (at < g->at || at - g->at >= g->n) { sr_seterr(err, errlen, "%s: no segment holds byte %llu", e->P->tag, (unsigned long long)at); return VG_ERR; }
        uint64_t off = at - g->at;
        size_t k = g->n - off < n ? (size_t)(g->n - off) : n;
        int rc = VG_OK;
        if (g->kind == SR_RAW || g->kind == SR_KEEP) rc = sr_rd(e->record, g->r_at + off, o, k);
        else if (g->kind == SR_STORED) rc = sr_rd(e->content, g->c_at + off, o, k);
        else {
            if (e->cache_i != lo && make(e, lo, err, errlen) != VG_OK) return VG_ERR;
            memcpy(o, e->out + off, k);
        }
        if (rc != VG_OK) { sr_seterr(err, errlen, "%s: segment %llu does not read", e->P->tag, (unsigned long long)lo); return VG_ERR; }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* ---- members ------------------------------------------------------------------------------------------------------- */

static const uint16_t CP1252[32] = {
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
    0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178
};

static size_t utf8_seq(const unsigned char *s, size_t n)
{
    unsigned c = s[0];
    if (c < 0x80) return 1;
    size_t L = c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
    if (!L || L > n) return 0;
    for (size_t i = 1; i < L; ++i) if ((s[i] & 0xC0) != 0x80) return 0;
    if (c == 0xE0 && s[1] < 0xA0) return 0;
    if (c == 0xED && s[1] >= 0xA0) return 0;
    if (c == 0xF0 && s[1] < 0x90) return 0;
    if (c == 0xF4 && s[1] >= 0x90) return 0;
    return L;
}

static size_t put_hex(char *o, unsigned c)
{
    static const char H[] = "0123456789ABCDEF";
    o[0] = '%'; o[1] = H[c >> 4]; o[2] = H[c & 15];
    return 3;
}

/* raw bytes as UTF-8 into tmp (room for 3n bytes); its length */
static size_t to_utf8(const unsigned char *raw, size_t n, char *tmp)
{
    int valid = 1;
    for (size_t i = 0; i < n && valid;) { size_t L = utf8_seq(raw + i, n - i); if (!L) valid = 0; else i += L; }
    if (valid) { memcpy(tmp, raw, n); return n; }
    size_t t = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned c = raw[i];
        if (c < 0x80) { tmp[t++] = (char)c; continue; }
        unsigned u = c < 0xA0 ? CP1252[c - 0x80] : c;
        if (!u) { t += put_hex(tmp + t, c); continue; }
        if (u < 0x800) { tmp[t++] = (char)(0xC0 | u >> 6); tmp[t++] = (char)(0x80 | (u & 63)); }
        else { tmp[t++] = (char)(0xE0 | u >> 12); tmp[t++] = (char)(0x80 | ((u >> 6) & 63)); tmp[t++] = (char)(0x80 | (u & 63)); }
    }
    return t;
}

/* a UTF-8 name as a path into out (room for 3t + 6 bytes): '\' and '/' separate, empty and "." parts go, ".." and
 * control bytes escaped */
static size_t clean_path(const char *tmp, size_t t, char *out)
{
    size_t o = 0;
    for (size_t i = 0; i < t;) {
        size_t j = i;
        while (j < t && tmp[j] != '/' && tmp[j] != '\\') ++j;
        size_t len = j - i;
        if (len == 0 || (len == 1 && tmp[i] == '.')) { i = j + 1; continue; }
        if (o) out[o++] = '/';
        if (len == 2 && tmp[i] == '.' && tmp[i + 1] == '.') { memcpy(out + o, "%2E%2E", 6); o += 6; }
        else
            for (size_t k = i; k < j; ++k) {
                unsigned c = (unsigned char)tmp[k];
                if (c < 0x20 || c == 0x7F) o += put_hex(out + o, c);
                else out[o++] = (char)c;
            }
        i = j + 1;
    }
    return o;
}

typedef struct litem { char *p; uint32_t n, dir; uint64_t at, size; } litem;

struct sr_list {
    litem *it;
    size_t n, cap;
    char **slot;          /* a hash set of the paths taken (files and folders): pointers into items' paths */
    uint32_t *slen;
    size_t scap, scount;
};

static uint64_t fnv(const char *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; ++i) h = (h ^ (unsigned char)p[i]) * 0x100000001b3ull;
    h ^= h >> 31; h *= 0x9e3779b97f4a7c15ull; h ^= h >> 29;
    return h;
}

static size_t set_find(const sr_list *l, const char *p, size_t n)
{
    size_t i = (size_t)fnv(p, n) & (l->scap - 1);
    while (l->slot[i] && !(l->slen[i] == n && memcmp(l->slot[i], p, n) == 0)) i = (i + 1) & (l->scap - 1);
    return i;
}

static int set_has(const sr_list *l, const char *p, size_t n) { return l->scap && l->slot[set_find(l, p, n)] != NULL; }

static int set_add(sr_list *l, char *p, size_t n)
{
    if ((l->scount + 1) * 2 > l->scap) {
        size_t nc = l->scap ? l->scap * 2 : 1024;
        char **ns = calloc(nc, sizeof *ns);
        uint32_t *nl = calloc(nc, sizeof *nl);
        if (!ns || !nl) { free(ns); free(nl); return -1; }
        sr_list g = { NULL, 0, 0, ns, nl, nc, 0 };
        for (size_t i = 0; i < l->scap; ++i)
            if (l->slot[i]) { size_t j = set_find(&g, l->slot[i], l->slen[i]); ns[j] = l->slot[i]; nl[j] = l->slen[i]; }
        free(l->slot); free(l->slen);
        l->slot = ns; l->slen = nl; l->scap = nc;
    }
    size_t i = set_find(l, p, n);
    if (!l->slot[i]) { l->slot[i] = p; l->slen[i] = (uint32_t)n; l->scount++; }
    return 0;
}

sr_list *sr_list_new(void) { return calloc(1, sizeof(sr_list)); }

void sr_list_free(sr_list *l)
{
    if (!l) return;
    for (size_t i = 0; i < l->n; ++i) free(l->it[i].p);
    free(l->it);
    free(l->slot);
    free(l->slen);
    free(l);
}

static int push(sr_list *l, char *p, size_t n, uint32_t dir, uint64_t at, uint64_t size)
{
    if (l->n >= VG_MAX_MEMBERS) return -2;
    if (l->n == l->cap) {
        size_t c = l->cap ? l->cap * 2 : 256;
        litem *q = realloc(l->it, c * sizeof *q);
        if (!q) return -1;
        l->it = q;
        l->cap = c;
    }
    litem x = { p, (uint32_t)n, dir, at, size };
    l->it[l->n++] = x;
    return 0;
}

int sr_list_add(sr_list *l, const unsigned char *name, size_t n, uint64_t at, uint64_t size, char *err, size_t errlen)
{
    if (n > VG_MAX_PATH) { sr_seterr(err, errlen, "a name is longer than %u bytes", VG_MAX_PATH); return VG_ERR; }
    char *tmp = malloc(3 * n + 1), *out = malloc(9 * n + 32);
    if (!tmp || !out) { free(tmp); free(out); sr_seterr(err, errlen, "out of memory"); return VG_ERR; }
    size_t t = to_utf8(name, n, tmp);
    size_t o = clean_path(tmp, t, out);
    free(tmp);
    if (o == 0) { memcpy(out, "%2E", 3); o = 3; }
    if (set_has(l, out, o)) {
        size_t base = o;
        for (unsigned k = 2;; ++k) {
            o = base + (size_t)snprintf(out + base, 16, "~%u", k);
            if (!set_has(l, out, o)) break;
        }
    }
    if (o > VG_MAX_PATH) { free(out); sr_seterr(err, errlen, "a path is longer than %u bytes", VG_MAX_PATH); return VG_ERR; }
    out[o] = 0;
    int r = push(l, out, o, 0, at, size);
    if (r) { free(out); sr_seterr(err, errlen, r == -2 ? "more than %u members" : "out of memory", VG_MAX_MEMBERS); return VG_ERR; }
    if (set_add(l, out, o)) { sr_seterr(err, errlen, "out of memory"); return VG_ERR; }
    return VG_OK;
}

static int cmp_item(const void *x, const void *y)
{
    const litem *a = x, *b = y;
    uint32_t n = a->n < b->n ? a->n : b->n;
    int c = memcmp(a->p, b->p, n);
    if (c) return c;
    return a->n < b->n ? -1 : a->n > b->n;
}

int sr_list_emit(sr_list *l, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    size_t files = l->n;
    /* a file whose path is also a folder of another's gets the first free "~k" (a path with a suffix makes no folder) */
    sr_list dirs = { 0 };
    for (size_t i = 0; i < files; ++i)
        for (uint32_t k = 0; k < l->it[i].n; ++k)
            if (l->it[i].p[k] == '/' && !set_has(&dirs, l->it[i].p, k)) {
                if (set_add(&dirs, l->it[i].p, k)) { free(dirs.slot); free(dirs.slen); sr_seterr(err, errlen, "out of memory"); return VG_ERR; }
            }
    /* the paths a rename replaces are freed only once nothing points at them any more (the sets do) */
    char **old = NULL;
    size_t nold = 0;
    int rc = VG_ERR;
    for (size_t i = 0; i < files; ++i) {
        litem *f = &l->it[i];
        if (!set_has(&dirs, f->p, f->n)) continue;
        char *q = malloc(f->n + 16);
        char **og = realloc(old, (nold + 1) * sizeof *old);
        if (og) old = og;
        if (!q || !og) { free(q); sr_seterr(err, errlen, "out of memory"); goto out; }
        memcpy(q, f->p, f->n);
        size_t o;
        for (unsigned k = 2;; ++k) {
            o = f->n + (size_t)snprintf(q + f->n, 16, "~%u", k);
            if (!set_has(l, q, o) && !set_has(&dirs, q, o)) break;
        }
        q[o] = 0;
        if (o > VG_MAX_PATH || set_add(l, q, o)) { free(q); sr_seterr(err, errlen, "a path is longer than %u bytes", VG_MAX_PATH); goto out; }
        old[nold++] = f->p;
        f->p = q;
        f->n = (uint32_t)o;
    }
    /* the folders, each once */
    for (size_t i = 0; i < dirs.scap; ++i) {
        if (!dirs.slot[i]) continue;
        char *q = malloc(dirs.slen[i] + 1);
        if (!q) { sr_seterr(err, errlen, "out of memory"); goto out; }
        memcpy(q, dirs.slot[i], dirs.slen[i]);
        q[dirs.slen[i]] = 0;
        int r = push(l, q, dirs.slen[i], 1, 0, 0);
        if (r) { free(q); sr_seterr(err, errlen, r == -2 ? "more than %u members" : "out of memory", VG_MAX_MEMBERS); goto out; }
    }
    rc = VG_OK;
out:
    free(dirs.slot);
    free(dirs.slen);
    /* the listing's set points at replaced paths: drop it, then free them */
    free(l->slot); free(l->slen); l->slot = NULL; l->slen = NULL; l->scap = l->scount = 0;
    for (size_t i = 0; i < nold; ++i) free(old[i]);
    free(old);
    if (rc != VG_OK) return VG_ERR;
    if (l->n) qsort(l->it, l->n, sizeof *l->it, cmp_item);   /* (no members: qsort is never given a null array) */
    for (size_t i = 0; i < l->n; ++i) {
        const litem *x = &l->it[i];
        vg_extent ex = { x->at, x->size };
        vg_member m = { x->p, x->dir ? 0 : x->size, x->dir ? VG_DIR : VG_FILE, VG_IN_CONTENT, NULL, x->dir || !x->size ? 0 : 1, &ex };
        int r = fn(user, &m);
        if (r == VG_STOP) return VG_OK;
        if (r != VG_OK) { sr_seterr(err, errlen, "the member callback refused a member"); return VG_ERR; }
    }
    return VG_OK;
}

/* ---- record_kept (vgplugin.h) -------------------------------------------------------------------------------------- */

static int no_read(void *ctx, uint64_t at, void *buf, size_t n) { (void)ctx; (void)at; (void)buf; (void)n; return VG_ERR; }

uint64_t sr_record_kept(const sr_plugin *P, const vg_reader *record, uint64_t exact, sr_kept_fn fn)
{
    char err[256];
    unsigned char t[SR_TRAILER];
    if (record->size < SR_TRAILER || sr_rd(record, record->size - SR_TRAILER, t, SR_TRAILER) != VG_OK) return UINT64_MAX;
    vg_reader none = { NULL, rd64(t + 16), no_read };   /* the content's size as the trailer states it: never read */
    trailer T;
    if (read_trailer(P, &none, record, &T, err, sizeof err) != VG_OK) return UINT64_MAX;
    unsigned char *tab = malloc(T.table_n ? (size_t)T.table_n : 1), *head = NULL;
    if (!tab) return UINT64_MAX;
    layout L;
    int rc = sr_rd(record, T.table_at, tab, (size_t)T.table_n) == VG_OK ? parse_table(P, tab, (size_t)T.table_n, T.ns, &L, err, sizeof err) : VG_ERR;
    free(tab);
    if (rc != VG_OK) return UINT64_MAX;
    uint64_t kept = UINT64_MAX;
    if (L.container != T.container || L.content != T.content || L.blobs != T.table_at) goto out;
    if (fn) {
        head = malloc(T.head_n ? (size_t)T.head_n : 1);
        if (!head || sr_rd(record, T.head_at, head, (size_t)T.head_n) != VG_OK) goto out;
    }
    uint64_t sum = 0;
    for (uint64_t k = 0; k < L.ns; ++k) {
        const sr_seg *s = &L.s[k];
        uint64_t x = 0;
        if (s->kind == SR_KEEP) x = s->r_n;
        else if (s->kind >= SR_CODED) {
            uint32_t c = s->kind - SR_CODED;
            if (c < 64 && (exact >> c & 1)) x = 0;
            else if (fn) { x = fn(s, record, head, (size_t)T.head_n); if (x > s->r_n) goto out; }
            else x = s->r_n;
        }
        sum += x;
    }
    kept = sum;
out:
    free(L.s);
    free(head);
    return kept;
}

uint64_t sr_unit_kept(const sr_seg *s, const vg_reader *record, uint64_t skip, unsigned nv)
{
    unsigned char b[64];
    size_t want = (size_t)(s->r_n < sizeof b ? s->r_n : sizeof b), i = (size_t)skip;
    if (skip >= s->r_n || skip + 10u * nv > sizeof b || sr_rd(record, s->r_at, b, want) != VG_OK) return UINT64_MAX;
    for (unsigned k = 0; k < nv; ++k) { uint64_t v; if (sr_get_v(b, want, &i, &v)) return UINT64_MAX; }
    if (i >= s->r_n) return UINT64_MAX;
    return vgu_record_kept(record, s->r_at + i, s->r_n - i);
}

unsigned char *sr_seg_bytes(const sr_seg *s, const vg_reader *record)
{
    if (s->r_n > SR_MAX_SEG) return NULL;
    unsigned char *b = malloc(s->r_n ? (size_t)s->r_n : 1);
    if (b && sr_rd(record, s->r_at, b, (size_t)s->r_n) != VG_OK) { free(b); b = NULL; }
    return b;
}

int sr_record_segs(const sr_plugin *P, const vg_reader *record, sr_seg **segs, uint64_t *ns)
{
    char err[256];
    unsigned char t[SR_TRAILER];
    *segs = NULL;
    *ns = 0;
    if (record->size < SR_TRAILER || sr_rd(record, record->size - SR_TRAILER, t, SR_TRAILER) != VG_OK) return VG_ERR;
    vg_reader none = { NULL, rd64(t + 16), no_read };
    trailer T;
    if (read_trailer(P, &none, record, &T, err, sizeof err) != VG_OK) return VG_ERR;
    unsigned char *tab = malloc(T.table_n ? (size_t)T.table_n : 1);
    if (!tab) return VG_ERR;
    layout L;
    int rc = sr_rd(record, T.table_at, tab, (size_t)T.table_n) == VG_OK ? parse_table(P, tab, (size_t)T.table_n, T.ns, &L, err, sizeof err) : VG_ERR;
    free(tab);
    if (rc != VG_OK) return VG_ERR;
    if (L.container != T.container || L.content != T.content || L.blobs != T.table_at) { free(L.s); return VG_ERR; }
    *segs = L.s;
    *ns = L.ns;
    return VG_OK;
}
