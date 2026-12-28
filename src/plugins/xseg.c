/* xseg.c - a container as gaps and pieces with the plugin's own codecs (xseg.h). */
#include "xseg.h"

#include "arcnames.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define F_KIND 127u
#define F_RAW 128u
#define F_RAWDEC 256u
#define F_ALL 511u
#define CHUNK (1u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static uint64_t rd64(const unsigned char *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = v << 8 | p[i];
    return v;
}
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vb_var(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t k = 0;
    do { t[k] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[k] |= 0x80; ++k; } while (v);
    vb_put(b, t, k);
}
static int get_var(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (unsigned sh = 0; sh < 64; sh += 7) {
        if (*i >= n) return 0;
        const unsigned b = p[(*i)++];
        *v |= (uint64_t)(b & 0x7f) << sh;
        if (!(b & 0x80)) return sh < 63 || (b & 0x7f) <= 1;
    }
    return 0;
}

/* ---- parsed archives --------------------------------------------------------------------------------------------- */

void xs_add(xs_parse *P, const void *name, size_t name_n, uint64_t at, uint64_t n, uint64_t dn, uint32_t kind)
{
    if (P->oom) return;
    if (P->ne == P->cape) {
        size_t c = P->cape ? P->cape * 2 : 64;
        xs_entry *q = realloc(P->e, c * sizeof *q);
        if (!q) { P->oom = 1; return; }
        P->e = q;
        P->cape = c;
    }
    if (P->names_n + name_n + 1 > P->names_cap) {
        size_t c = P->names_cap ? P->names_cap : 4096;
        while (c < P->names_n + name_n + 1) c *= 2;
        char *q = realloc(P->names, c);
        if (!q) { P->oom = 1; return; }
        P->names = q;
        P->names_cap = c;
    }
    memcpy(P->names + P->names_n, name, name_n);
    xs_entry *e = &P->e[P->ne++];
    e->name_at = P->names_n;
    e->name_n = name_n;
    P->names_n += name_n;
    P->names[P->names_n++] = 0;
    e->p.at = at;
    e->p.n = n;
    e->p.dn = n ? dn : 0;
    e->p.kind = kind;
}

void xs_parse_free(xs_parse *P)
{
    free(P->e);
    free(P->names);
    memset(P, 0, sizeof *P);
}

/* the plan: distinct pieces in container order, and each entry's place in the content */
typedef struct plan { xs_piece *p; size_t np; uint64_t *eat; uint64_t content; } plan;

static int sort_entries(const xs_parse *P, size_t *ix)
{
    /* (qsort with a file-scope pointer would not be thread-safe: an insertion-merge sort over indexes instead) */
    size_t n = P->ne;
    for (size_t i = 0; i < n; ++i) ix[i] = i;
    size_t *tmp = malloc((n ? n : 1) * sizeof *tmp);
    if (!tmp) return VG_ERR;
    for (size_t w = 1; w < n; w *= 2)
        for (size_t lo = 0; lo < n; lo += 2 * w) {
            size_t mid = lo + w < n ? lo + w : n, hi = lo + 2 * w < n ? lo + 2 * w : n, a = lo, b = mid, k = lo;
            while (a < mid || b < hi) {
                int take_a;
                if (a >= mid) take_a = 0;
                else if (b >= hi) take_a = 1;
                else {
                    const xs_piece *x = &P->e[ix[a]].p, *y = &P->e[ix[b]].p;
                    take_a = x->at < y->at || (x->at == y->at && (x->n < y->n || (x->n == y->n && ix[a] < ix[b])));
                }
                tmp[k++] = take_a ? ix[a++] : ix[b++];
            }
            memcpy(ix + lo, tmp + lo, (hi - lo) * sizeof *ix);
        }
    free(tmp);
    return VG_OK;
}

static int plan_make(const xs_parse *P, uint64_t csize, plan *pl, const char *who, char *err, size_t errlen)
{
    memset(pl, 0, sizeof *pl);
    if (P->oom) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    if (P->ne > VG_MAX_MEMBERS) { seterr(err, errlen, "%s: %zu members", who, P->ne); return VG_ERR; }
    size_t n = P->ne;
    size_t *ix = malloc((n ? n : 1) * sizeof *ix);
    pl->p = malloc((n ? n : 1) * sizeof *pl->p);
    pl->eat = malloc((n ? n : 1) * sizeof *pl->eat);
    if (!ix || !pl->p || !pl->eat || sort_entries(P, ix) != VG_OK) { seterr(err, errlen, "%s: out of memory", who); goto bad; }
    uint64_t end = 0, cat = 0;
    for (size_t k = 0; k < n; ++k) {
        const xs_entry *e = &P->e[ix[k]];
        if (!e->p.n) { pl->eat[ix[k]] = 0; continue; }
        if (e->p.at > csize || e->p.n > csize - e->p.at) { seterr(err, errlen, "%s: a file runs past the container's end", who); goto bad; }
        if (e->p.kind > XS_MAX_KINDS) { seterr(err, errlen, "%s: a piece of kind %u", who, e->p.kind); goto bad; }
        if (e->p.kind && e->p.dn > XS_PIECE_MAX) { seterr(err, errlen, "%s: a file said to decode to %llu bytes", who, (unsigned long long)e->p.dn); goto bad; }
        if (pl->np && e->p.at == pl->p[pl->np - 1].at && e->p.n == pl->p[pl->np - 1].n) {
            const xs_piece *q = &pl->p[pl->np - 1];
            if (q->kind != e->p.kind || q->dn != e->p.dn) { seterr(err, errlen, "%s: two files of one range decode apart", who); goto bad; }
            pl->eat[ix[k]] = cat - q->dn;
            continue;
        }
        if (e->p.at < end) { seterr(err, errlen, "%s: two files overlap", who); goto bad; }
        pl->p[pl->np++] = e->p;
        pl->eat[ix[k]] = cat;
        if (e->p.dn > UINT64_MAX - cat) { seterr(err, errlen, "%s: decoded sizes overflow", who); goto bad; }
        cat += e->p.dn;
        end = e->p.at + e->p.n;
    }
    pl->content = cat;
    free(ix);
    return VG_OK;
bad:
    free(ix);
    free(pl->p);
    free(pl->eat);
    memset(pl, 0, sizeof *pl);
    return VG_ERR;
}

static void plan_free(plan *pl)
{
    free(pl->p);
    free(pl->eat);
    memset(pl, 0, sizeof *pl);
}

int xs_list(const xs_parse *P, uint64_t container_size, unsigned arcflags, const char *who, vg_member_fn fn, void *user,
            char *err, size_t errlen)
{
    plan pl;
    if (plan_make(P, container_size, &pl, who, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *v = calloc(P->ne ? P->ne : 1, sizeof *v);
    if (!v) { plan_free(&pl); seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    for (size_t i = 0; i < P->ne; ++i) {
        v[i].name = (const unsigned char *)P->names + P->e[i].name_at;
        v[i].name_n = P->e[i].name_n;
        v[i].n = P->e[i].p.n ? P->e[i].p.dn : 0;
        v[i].at = v[i].n ? pl.eat[i] : 0;
    }
    int rc = vgarc_emit(v, P->ne, arcflags, VG_IN_CONTENT, who, fn, user, err, errlen);
    free(v);
    plan_free(&pl);
    return rc;
}

/* ---- decode -------------------------------------------------------------------------------------------------------- */

static int copy_out(const vg_reader *c, uint64_t at, uint64_t n, vg_writer *w, unsigned char *buf)
{
    while (n) {
        size_t k = n < CHUNK ? (size_t)n : CHUNK;
        if (rd(c, at, buf, k) != VG_OK || w->write(w->ctx, buf, k) != VG_OK) return VG_ERR;
        at += k;
        n -= k;
    }
    return VG_OK;
}
static int zeros_out(uint64_t n, vg_writer *w, unsigned char *buf)
{
    memset(buf, 0, CHUNK);
    while (n) {
        size_t k = n < CHUNK ? (size_t)n : CHUNK;
        if (w->write(w->ctx, buf, k) != VG_OK) return VG_ERR;
        n -= k;
    }
    return VG_OK;
}

/* ---- the record read back: segments of the container ------------------------------------------------------------- */

enum { S_GAP = 0, S_COPY = 1, S_CODED = 2 };
/* cat: where it begins in the container, n its bytes; GAP (and a RAW piece): its bytes at record `rat`; COPY: at
 * content `coat`; CODED: its dn decoded bytes at content `coat`, its plen parameter bytes at record `rat` */
typedef struct seg { uint64_t cat, n, rat, coat, dn, plen; uint32_t type, kind; } seg;
typedef struct layout { seg *s; size_t ns; xs_stats st; } layout;

static int read_index(const unsigned char *ix, size_t ixn, uint64_t npieces, uint64_t csize, uint64_t cosize,
                      uint64_t index_at, uint32_t nkinds, layout *L, const char *who, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    if (npieces > VG_MAX_MEMBERS || npieces > ixn) {
        seterr(err, errlen, "%s: a record of %llu pieces", who, (unsigned long long)npieces);
        return VG_ERR;
    }
    L->s = malloc((size_t)(2 * npieces + 1) * sizeof *L->s);
    if (!L->s) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    size_t i = 0;
    uint64_t cpos = 0, copos = 0, rpos = 0;
    for (uint64_t k = 0; k <= npieces; ++k) {
        uint64_t fl = 0, gap, n = 0, dn = 0, rb = 0;
        if (k < npieces) {
            if (!get_var(ix, ixn, &i, &fl) || !get_var(ix, ixn, &i, &gap) || !get_var(ix, ixn, &i, &n) ||
                !get_var(ix, ixn, &i, &dn) || !get_var(ix, ixn, &i, &rb))
                goto cut;
        } else if (!get_var(ix, ixn, &i, &gap))
            goto cut;
        if (gap > csize - cpos || gap > index_at - rpos) goto bad;
        if (gap) L->s[L->ns++] = (seg){ cpos, gap, rpos, 0, 0, 0, S_GAP, 0 };
        cpos += gap;
        rpos += gap;
        if (k == npieces) break;
        const uint32_t kind = (uint32_t)(fl & F_KIND);
        if ((fl & ~(uint64_t)F_ALL) || ((fl & F_RAWDEC) && !(fl & F_RAW)) || !n || n > csize - cpos ||
            dn > cosize - copos || rb > index_at - rpos)
            goto bad;
        if (fl & F_RAW) {
            if (rb != n || !kind) goto bad;
            L->s[L->ns++] = (seg){ cpos, n, rpos, copos, dn, 0, S_GAP, kind };
            ++L->st.raw;
            if (fl & F_RAWDEC) ++L->st.raw_decoded;
        } else if (!kind) {
            if (rb || dn != n) goto bad;
            L->s[L->ns++] = (seg){ cpos, n, 0, copos, n, 0, S_COPY, 0 };
            ++L->st.stored;
        } else {
            if (kind >= nkinds || n > XS_PIECE_MAX || dn > XS_PIECE_MAX) goto bad;
            L->s[L->ns++] = (seg){ cpos, n, rpos, copos, dn, rb, S_CODED, kind };
            ++L->st.coded;
        }
        ++L->st.pieces;
        cpos += n;
        copos += dn;
        rpos += rb;
    }
    if (i != ixn || cpos != csize || copos != cosize || rpos != index_at) goto bad;
    return VG_OK;
cut:
    seterr(err, errlen, "%s: the record's index ends early", who);
    free(L->s);
    L->s = NULL;
    return VG_ERR;
bad:
    seterr(err, errlen, "%s: the record's index does not add up", who);
    free(L->s);
    L->s = NULL;
    return VG_ERR;
}

/* the trailer and the index of a record (ix malloc'd) */
static int read_record(const char magic[8], const vg_reader *r, uint32_t nkinds, layout *L, uint64_t *csize,
                       uint64_t *cosize, const char *who, char *err, size_t errlen)
{
    unsigned char t[XS_TRAILER];
    if (r->size < XS_TRAILER || rd(r, r->size - XS_TRAILER, t, XS_TRAILER) != VG_OK || memcmp(t, magic, 8) != 0) {
        seterr(err, errlen, "%s: not a record of this format", who);
        return VG_ERR;
    }
    *csize = rd64(t + 8);
    *cosize = rd64(t + 16);
    const uint64_t at = rd64(t + 24), n = rd64(t + 32), np = rd64(t + 40);
    const uint64_t body = r->size - XS_TRAILER;
    if (at > body || n != body - at || n > XS_INDEX_MAX) { seterr(err, errlen, "%s: the record's index is not where its trailer says", who); return VG_ERR; }
    unsigned char *ix = malloc(n ? (size_t)n : 1);
    if (!ix) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    int rc = rd(r, at, ix, (size_t)n) == VG_OK ? read_index(ix, (size_t)n, np, *csize, *cosize, at, nkinds, L, who, err, errlen)
                                               : (seterr(err, errlen, "%s: the record does not read", who), VG_ERR);
    free(ix);
    return rc;
}

int xs_decode(const vg_reader *c, const xs_parse *P, const char magic[8], const char *who, const xs_codec *codecs,
              uint32_t nkinds, void *ctx, vg_writer *content, vg_writer *record, xs_stats *st, char *err, size_t errlen)
{
    plan pl;
    if (plan_make(P, c->size, &pl, who, err, errlen) != VG_OK) return VG_ERR;
    vbuf ix = { 0 };
    unsigned char *buf = malloc(CHUNK);
    xs_stats S = { 0 };
    int rc = VG_ERR;
    if (!buf) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    uint64_t pos = 0, rpos = 0;
    for (size_t k = 0; k < pl.np; ++k) {
        const xs_piece *p = &pl.p[k];
        const uint64_t gap = p->at - pos;
        if (copy_out(c, pos, gap, record, buf) != VG_OK) goto io;
        rpos += gap;
        uint64_t fl = p->kind, rb = 0;
        if (p->kind == 0) {
            if (p->dn != p->n) { seterr(err, errlen, "%s: a stored file whose sizes differ", who); goto done; }
            if (copy_out(c, p->at, p->n, content, buf) != VG_OK) goto io;
            ++S.stored;
        } else {
            int coded = 0, decoded = 0;
            unsigned char *src = NULL, *dec = NULL, *out = NULL, *par = NULL;
            size_t pn = 0;
            if (p->kind < nkinds && codecs[p->kind].decode && codecs[p->kind].make && p->n <= XS_PIECE_MAX && p->dn <= XS_PIECE_MAX) {
                src = malloc((size_t)p->n);
                dec = malloc(p->dn ? (size_t)p->dn : 1);
                out = malloc((size_t)p->n);
                if (!src || !dec || !out) { free(src); free(dec); free(out); seterr(err, errlen, "%s: out of memory", who); goto done; }
                if (rd(c, p->at, src, (size_t)p->n) != VG_OK) { free(src); free(dec); free(out); goto io; }
                if (codecs[p->kind].decode(ctx, src, p->n, dec, p->dn, &par, &pn) == VG_OK) {
                    decoded = 1;
                    coded = codecs[p->kind].make(ctx, dec, p->dn, par, pn, out, p->n) == VG_OK && memcmp(out, src, (size_t)p->n) == 0;
                }
            }
            int wrc = VG_OK;
            if (coded) {
                wrc = (p->dn ? content->write(content->ctx, dec, (size_t)p->dn) : VG_OK) == VG_OK &&
                              (pn ? record->write(record->ctx, par, pn) : VG_OK) == VG_OK ? VG_OK : VG_ERR;
                rb = pn;
                ++S.coded;
            } else {
                fl |= F_RAW;
                if (decoded) {
                    fl |= F_RAWDEC;
                    ++S.raw_decoded;
                    wrc = p->dn ? content->write(content->ctx, dec, (size_t)p->dn) : VG_OK;
                } else
                    wrc = zeros_out(p->dn, content, buf);
                if (wrc == VG_OK) wrc = src ? record->write(record->ctx, src, (size_t)p->n) : copy_out(c, p->at, p->n, record, buf);
                rb = p->n;
                ++S.raw;
            }
            free(src);
            free(dec);
            free(out);
            free(par);
            if (wrc != VG_OK) goto io;
        }
        ++S.pieces;
        vb_var(&ix, fl);
        vb_var(&ix, gap);
        vb_var(&ix, p->n);
        vb_var(&ix, p->dn);
        vb_var(&ix, rb);
        rpos += rb;
        pos = p->at + p->n;
    }
    const uint64_t last = c->size - pos;
    if (copy_out(c, pos, last, record, buf) != VG_OK) goto io;
    rpos += last;
    vb_var(&ix, last);
    if (ix.oom || ix.n > XS_INDEX_MAX) { seterr(err, errlen, "%s: out of memory (the index)", who); goto done; }
    /* the index read back as an encoder reads it: the very same segments */
    layout L;
    if (read_index(ix.p, ix.n, pl.np, c->size, pl.content, rpos, nkinds, &L, who, err, errlen) != VG_OK) goto done;
    const int same = L.st.pieces == S.pieces && L.st.coded == S.coded && L.st.raw == S.raw && L.st.stored == S.stored;
    free(L.s);
    if (!same) { seterr(err, errlen, "%s: the index does not read back", who); goto done; }
    unsigned char t[XS_TRAILER];
    memcpy(t, magic, 8);
    wr64(t + 8, c->size);
    wr64(t + 16, pl.content);
    wr64(t + 24, rpos);
    wr64(t + 32, ix.n);
    wr64(t + 40, pl.np);
    if ((ix.n && record->write(record->ctx, ix.p, ix.n) != VG_OK) || record->write(record->ctx, t, XS_TRAILER) != VG_OK) goto io;
    if (st) *st = S;
    rc = VG_OK;
    goto done;
io:
    seterr(err, errlen, "%s: a read or a write failed", who);
done:
    free(buf);
    free(ix.p);
    plan_free(&pl);
    return rc;
}

int xs_record_stats(const char magic[8], const vg_reader *record, xs_stats *st, char *err, size_t errlen)
{
    layout L;
    uint64_t cs, cos;
    if (read_record(magic, record, XS_MAX_KINDS + 1, &L, &cs, &cos, "xseg", err, errlen) != VG_OK) return VG_ERR;
    *st = L.st;
    free(L.s);
    return VG_OK;
}

/* ---- encode -------------------------------------------------------------------------------------------------------- */

uint64_t xs_encoded_size(const char magic[8], const char *who, const vg_reader *content, const vg_reader *record, char *err,
                         size_t errlen)
{
    layout L;
    uint64_t cs, cos;
    if (read_record(magic, record, XS_MAX_KINDS + 1, &L, &cs, &cos, who, err, errlen) != VG_OK) return UINT64_MAX;
    free(L.s);
    if (content->size != cos) { seterr(err, errlen, "%s: a content of %llu bytes, the record says %llu", who, (unsigned long long)content->size, (unsigned long long)cos); return UINT64_MAX; }
    return cs;
}

typedef struct xenc {
    layout L;
    const vg_reader *content, *record;
    const xs_codec *codecs;
    uint32_t nkinds;
    void *ctx;
    void (*ctx_free)(void *);
    uint64_t csize;
    const char *who;
    size_t cached;              /* the segment whose bytes `cache` holds (SIZE_MAX: none) */
    unsigned char *cache;
    uint64_t cache_cap;
} xenc;

void *xs_encoder_open(const char magic[8], const char *who, const xs_codec *codecs, uint32_t nkinds, void *ctx,
                      void (*ctx_free)(void *), const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    xenc *e = calloc(1, sizeof *e);
    uint64_t cos;
    if (!e) {
        seterr(err, errlen, "%s: out of memory", who);
        if (ctx_free) ctx_free(ctx);
        return NULL;
    }
    if (read_record(magic, record, nkinds, &e->L, &e->csize, &cos, who, err, errlen) != VG_OK) {
        free(e);
        if (ctx_free) ctx_free(ctx);
        return NULL;
    }
    if (content->size != cos) {
        seterr(err, errlen, "%s: a content of %llu bytes, the record says %llu", who, (unsigned long long)content->size, (unsigned long long)cos);
        free(e->L.s);
        free(e);
        if (ctx_free) ctx_free(ctx);
        return NULL;
    }
    e->content = content;
    e->record = record;
    e->codecs = codecs;
    e->nkinds = nkinds;
    e->ctx = ctx;
    e->ctx_free = ctx_free;
    e->who = who;
    e->cached = SIZE_MAX;
    return e;
}

static int make_seg(xenc *e, size_t k, char *err, size_t errlen)
{
    const seg *s = &e->L.s[k];
    if (e->cached == k) return VG_OK;
    e->cached = SIZE_MAX;
    if (s->n > e->cache_cap) {
        unsigned char *q = realloc(e->cache, (size_t)s->n);
        if (!q) { seterr(err, errlen, "%s: out of memory", e->who); return VG_ERR; }
        e->cache = q;
        e->cache_cap = s->n;
    }
    unsigned char *dec = malloc(s->dn ? (size_t)s->dn : 1), *par = malloc(s->plen ? (size_t)s->plen : 1);
    int rc = VG_ERR;
    if (!dec || !par) { seterr(err, errlen, "%s: out of memory", e->who); goto done; }
    if (rd(e->content, s->coat, dec, (size_t)s->dn) != VG_OK || rd(e->record, s->rat, par, (size_t)s->plen) != VG_OK) {
        seterr(err, errlen, "%s: the content or the record does not read", e->who);
        goto done;
    }
    if (e->codecs[s->kind].make(e->ctx, dec, s->dn, par, (size_t)s->plen, e->cache, s->n) != VG_OK) {
        seterr(err, errlen, "%s: a piece is not made again", e->who);
        goto done;
    }
    e->cached = k;
    rc = VG_OK;
done:
    free(dec);
    free(par);
    return rc;
}

int xs_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    xenc *e = encoder;
    unsigned char *out = buf;
    if (at > e->csize || n > e->csize - at) { seterr(err, errlen, "%s: a read past the container's end", e->who); return VG_ERR; }
    size_t lo = 0, hi = e->L.ns;
    while (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2;
        if (e->L.s[mid].cat <= at) lo = mid; else hi = mid;
    }
    for (size_t k = lo; n; ++k) {
        if (k >= e->L.ns) { seterr(err, errlen, "%s: the record's segments end early", e->who); return VG_ERR; }
        const seg *s = &e->L.s[k];
        const uint64_t off = at - s->cat;
        const size_t take = (size_t)(s->n - off < n ? s->n - off : n);
        int rc;
        if (s->type == S_GAP) rc = rd(e->record, s->rat + off, out, take);
        else if (s->type == S_COPY) rc = rd(e->content, s->coat + off, out, take);
        else {
            if (make_seg(e, k, err, errlen) != VG_OK) return VG_ERR;
            memcpy(out, e->cache + off, take);
            rc = VG_OK;
        }
        if (rc != VG_OK) { seterr(err, errlen, "%s: the content or the record does not read", e->who); return VG_ERR; }
        out += take;
        at += take;
        n -= take;
    }
    return VG_OK;
}

void xs_encoder_close(void *encoder)
{
    xenc *e = encoder;
    if (!e) return;
    if (e->ctx_free) e->ctx_free(e->ctx);
    free(e->L.s);
    free(e->cache);
    free(e);
}

/* ---- record_kept (vgplugin.h) -------------------------------------------------------------------------------------- */

uint64_t xs_record_kept(const char magic[8], const vg_reader *record, uint64_t exact, xs_kept_fn fn)
{
    char err[256];
    layout L;
    uint64_t cs, cos;
    if (read_record(magic, record, XS_MAX_KINDS + 1, &L, &cs, &cos, "record_kept", err, sizeof err) != VG_OK) return UINT64_MAX;
    uint64_t sum = 0;
    for (size_t k = 0; k < L.ns; ++k) {
        const seg *s = &L.s[k];
        if (s->type == S_GAP && s->kind) sum += s->n;                                      /* a RAW piece */
        else if (s->type == S_CODED && !(s->kind < 64 && (exact >> s->kind & 1))) {
            uint64_t x = fn ? fn(s->kind, record, s->rat, s->plen) : s->plen;
            if (x > s->plen) { sum = UINT64_MAX; break; }
            sum += x;
        }
    }
    free(L.s);
    return sum;
}
