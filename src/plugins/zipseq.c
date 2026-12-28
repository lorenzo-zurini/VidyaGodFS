/* zipseq.c - the ZIPSEQ format plugin, version 1 (vgplugin.h): ZIP ARCHIVES BACK TO BACK after a stub: self-extractors
 * that append one complete zip per file (Netscape Communicator's CD installers, CD16404.EXE and CD32404.EXE: an
 * InstallShield stub, then cd.ini, setup.bmp, setup.exe, ... each in a zip of its own). The ZIP plugin reads only the
 * last of them (its end record ends the file); this one reads them all, each through ZIP 2 (zip.c), so each is decoded
 * and made again exactly as ZIP 2 does it.
 *
 * THE LAYOUT. Walking back from the file's end: the last zip ends the file; it begins where its central directory's
 * offsets say (the end record's place less the directory's size and offset); the zip before it ends (its end record and
 * comment) at most ZS_GAP bytes before that, and so on. The bytes before the first zip (the STUB) and between two zips
 * (Netscape's: a length, a scrambled file header and the next zip's size) are GAPS, kept as they are.
 *
 * MEMBERS: every zip's members, in path order (a later path already taken gets "~2"), their extents as ZIP 2 gives them
 * (a stored member a range of the container, a deflated one a range of the content), moved to their zip's place.
 * CONTENT: per zip in file order, the gap before it, then its ZIP 2 content. RECORD: every zip's ZIP 2 record in file
 * order, a TABLE (varints: the number of zips, then per zip the gap before it, its size in the file, its content's and
 * its record's), and a 32-byte trailer: "VGZSEQ01", where the table is, its size, the file's size (64-bit little-endian).
 *
 * Recognised: at least two zips back to back that way (one zip is ZIP's). Bounds: at most ZS_MAX zips.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZS_MAX 4096u
#define ZS_TRAILER 32u
#define ZS_GAP 4096u            /* bytes between two zips, at most */
static const unsigned char MAGIC[8] = { 'V', 'G', 'Z', 'S', 'E', 'Q', '0', '1' };

extern const vg_plugin vg_plugin_zip2;
#define ZIP (&vg_plugin_zip2)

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

/* a window of a reader */
typedef struct win { const vg_reader *r; uint64_t at; } win;
static int win_read(void *ctx, uint64_t at, void *buf, size_t n) { win *w = ctx; return w->r->read(w->r->ctx, w->at + at, buf, n); }
static vg_reader window(win *w, const vg_reader *r, uint64_t at, uint64_t n) { w->r = r; w->at = at; vg_reader v = { w, n, win_read }; return v; }

/* the zip whose end record ends at most ZS_GAP bytes before `end` (exactly at `end` when exact): its start and end, or
 * 0 when there is none */
static int zip_before(const vg_reader *c, uint64_t end, int exact, uint64_t *start, uint64_t *zend)
{
    if (end < 22) return 0;
    uint64_t tail = end < 22 + 65535 + ZS_GAP ? end : 22 + 65535 + ZS_GAP;
    unsigned char *b = malloc((size_t)tail);
    int found = 0;
    if (b && c->read(c->ctx, end - tail, b, (size_t)tail) == VG_OK)
        for (uint64_t i = tail - 22 + 1; i-- > 0 && !found;) {
            const unsigned char *e = b + i;
            if (e[0] != 'P' || e[1] != 'K' || e[2] != 5 || e[3] != 6) continue;
            uint64_t eocd = end - tail + i, ze = eocd + 22 + (uint64_t)(e[20] | e[21] << 8);
            if (ze > end || (exact && ze != end) || end - ze > ZS_GAP) continue;
            uint64_t cds = rd32(e + 12), cdo = rd32(e + 16);
            if ((e[4] | e[5] << 8) != 0 || (e[6] | e[7] << 8) != 0 || cds > eocd || cdo > eocd - cds) continue;
            unsigned char s4[4];
            if (cds && (c->read(c->ctx, eocd - cds, s4, 4) != VG_OK || rd32(s4) != 0x02014b50)) continue;
            *start = eocd - cds - cdo;
            *zend = ze;
            found = 1;
        }
    free(b);
    return found;
}

/* the zips' places: [s[i], e[i]) ascending, the last ending at the file's end; their count, 0 when fewer than 2 */
static size_t chain(const vg_reader *c, uint64_t *s, uint64_t *e)
{
    uint64_t end = c->size;
    size_t n = 0;
    while (n < ZS_MAX) {
        uint64_t st, ze;
        if (!zip_before(c, end, n == 0, &st, &ze) || st >= ze) break;
        s[n] = st; e[n] = ze; n++;
        end = st;
    }
    for (size_t i = 0; i < n / 2; ++i) {
        uint64_t t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t;
        t = e[i]; e[i] = e[n - 1 - i]; e[n - 1 - i] = t;
    }
    return n >= 2 ? n : 0;
}

static int zs_recognise(const vg_reader *c)
{
    uint64_t *s = malloc(2 * ZS_MAX * sizeof *s);
    if (!s) return 0;
    uint64_t *e = s + ZS_MAX;
    size_t n = chain(c, s, e);
    int ok = n >= 2;
    for (size_t i = 0; ok && i < n; ++i) {
        win w;
        vg_reader z = window(&w, c, s[i], e[i] - s[i]);
        ok = ZIP->recognise(&z) == 1;
    }
    free(s);
    return ok;
}

/* ---- members ------------------------------------------------------------------------------------------------------ */

typedef struct mem { char *path, *orig; uint64_t size; uint32_t kind, where; char *link; size_t nx; vg_extent *x; } mem;
typedef struct coll { mem *m; size_t n, cap; uint64_t cshift, kshift; int oom; } coll;

static int collect(void *user, const vg_member *m)
{
    coll *c = user;
    if (c->n == c->cap) {
        size_t nc = c->cap ? c->cap * 2 : 64;
        mem *q = realloc(c->m, nc * sizeof *q);
        if (!q) { c->oom = 1; return VG_STOP; }
        c->m = q; c->cap = nc;
    }
    mem *d = &c->m[c->n];
    memset(d, 0, sizeof *d);
    d->path = malloc(strlen(m->path) + 8);
    d->x = malloc((m->nextents ? m->nextents : 1) * sizeof *d->x);
    if (m->link) d->link = strdup(m->link);
    if (!d->path || !d->x || (m->link && !d->link)) { free(d->path); free(d->x); free(d->link); c->oom = 1; return VG_STOP; }
    strcpy(d->path, m->path);
    d->orig = strdup(m->path);
    if (!d->orig) { free(d->path); free(d->x); free(d->link); c->oom = 1; return VG_STOP; }
    d->size = m->size; d->kind = m->kind; d->where = m->where; d->nx = m->nextents;
    for (size_t i = 0; i < m->nextents; ++i) {
        d->x[i] = m->extents[i];
        d->x[i].at += m->where == VG_IN_CONTENT ? c->kshift : c->cshift;
    }
    c->n++;
    return VG_OK;
}

static int cmp_path(const void *a, const void *b) { return strcmp(((const mem *)a)->path, ((const mem *)b)->path); }

/* the members of every zip, joined: one folder per path, a later file or link of a taken path "~2", "~3", ... */
static int join_emit(coll *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    /* rename later duplicates (in zip order) before sorting */
    for (size_t i = 0; i < c->n; ++i) {
        if (c->m[i].kind == VG_DIR) continue;
        for (unsigned k = 2;; ++k) {
            int taken = 0;
            for (size_t j = 0; j < i && !taken; ++j) taken = !strcmp(c->m[j].path, c->m[i].path);
            for (size_t j = i + 1; j < c->n && !taken; ++j) taken = c->m[j].kind == VG_DIR && !strcmp(c->m[j].path, c->m[i].path);
            if (!taken) break;
            if (k > 9999) { seterr(err, errlen, "zipseq: too many members of one path"); return VG_ERR; }
            const char *o = c->m[i].orig;
            char *q = malloc(strlen(o) + 8);
            if (!q) { seterr(err, errlen, "zipseq: out of memory"); return VG_ERR; }
            snprintf(q, strlen(o) + 8, "%s~%u", o, k);
            free(c->m[i].path);
            c->m[i].path = q;
        }
    }
    qsort(c->m, c->n, sizeof *c->m, cmp_path);
    for (size_t i = 0; i < c->n; ++i) {
        if (i && c->m[i].kind == VG_DIR && !strcmp(c->m[i].path, c->m[i - 1].path)) continue;   /* a folder of two zips */
        vg_member m = { c->m[i].path, c->m[i].size, c->m[i].kind, c->m[i].where, c->m[i].link, c->m[i].nx, c->m[i].x };
        int r = fn(user, &m);
        if (r == VG_STOP) return VG_OK;
        if (r != VG_OK) { seterr(err, errlen, "zipseq: the listing was stopped"); return VG_ERR; }
    }
    return VG_OK;
}

static void coll_free(coll *c)
{
    for (size_t i = 0; i < c->n; ++i) { free(c->m[i].path); free(c->m[i].orig); free(c->m[i].x); free(c->m[i].link); }
    free(c->m);
    memset(c, 0, sizeof *c);
}

/* ---- the record's table --------------------------------------------------------------------------------------------- */

typedef struct ztab { size_t n; uint64_t *gn, *zn, *cn, *rn; } ztab;
static void ztab_free(ztab *t) { free(t->gn); free(t->zn); free(t->cn); free(t->rn); memset(t, 0, sizeof *t); }

static size_t put_v(unsigned char *p, uint64_t v) { size_t i = 0; while (v >= 128) { p[i++] = (unsigned char)(v | 128); v >>= 7; } p[i++] = (unsigned char)v; return i; }
static int get_v(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned char b = p[(*i)++];
        *v |= (uint64_t)(b & 127) << s;
        if (!(b & 128)) return 0;
    }
    return -1;
}

/* the table of a record; checks that it adds up to the content's and the record's sizes */
static int read_table(const vg_reader *content, const vg_reader *record, ztab *t, uint64_t *size, char *err, size_t errlen)
{
    memset(t, 0, sizeof *t);
    unsigned char tr[ZS_TRAILER];
    if (record->size < ZS_TRAILER || record->read(record->ctx, record->size - ZS_TRAILER, tr, ZS_TRAILER) != VG_OK || memcmp(tr, MAGIC, 8)) {
        seterr(err, errlen, "zipseq: not a ZIPSEQ 1 record"); return VG_ERR;
    }
    uint64_t at = rd64(tr + 8), tn = rd64(tr + 16);
    *size = rd64(tr + 24);
    if (at > record->size - ZS_TRAILER || tn != record->size - ZS_TRAILER - at || tn > 42u * ZS_MAX + 16) { seterr(err, errlen, "zipseq: the record's table does not read"); return VG_ERR; }
    unsigned char *b = malloc((size_t)tn + 1);
    if (!b || record->read(record->ctx, at, b, (size_t)tn) != VG_OK) { free(b); seterr(err, errlen, "zipseq: the record's table does not read"); return VG_ERR; }
    size_t i = 0;
    uint64_t n;
    int bad = get_v(b, (size_t)tn, &i, &n) || n < 2 || n > ZS_MAX;
    if (!bad) {
        t->n = (size_t)n;
        t->gn = calloc(t->n, sizeof *t->gn); t->zn = calloc(t->n, sizeof *t->zn); t->cn = calloc(t->n, sizeof *t->cn); t->rn = calloc(t->n, sizeof *t->rn);
        bad = !t->gn || !t->zn || !t->cn || !t->rn;
    }
    uint64_t zs = 0, cs = 0, rs = 0;
    for (size_t k = 0; !bad && k < t->n; ++k) {
        bad = get_v(b, (size_t)tn, &i, &t->gn[k]) || get_v(b, (size_t)tn, &i, &t->zn[k]) || get_v(b, (size_t)tn, &i, &t->cn[k])
              || get_v(b, (size_t)tn, &i, &t->rn[k]);
        if (!bad) {
            zs += t->gn[k] + t->zn[k]; cs += t->gn[k] + t->cn[k]; rs += t->rn[k];
            bad = zs > *size || cs > content->size || rs > at || t->gn[k] > *size || t->zn[k] > *size;
        }
    }
    free(b);
    if (bad || i != tn || zs != *size || cs != content->size || rs != at) {
        ztab_free(t); seterr(err, errlen, "zipseq: the record's table does not add up"); return VG_ERR;
    }
    return VG_OK;
}

/* ---- the calls ------------------------------------------------------------------------------------------------------ */

/* A zip's ZIP 2 content size from its central directory: its size, and for every deflated member (method 8) its
 * size less its compressed size (ZIP 2's content is the zip with each deflate stream inflated in place). Members that
 * share one range count once. UINT64_MAX when the directory does not read. Decode checks it against what ZIP 2 made. */
static uint64_t content_size(const vg_reader *z)
{
    unsigned char e[22], b[46];
    uint64_t tail = z->size < 22 + 65535 ? z->size : 22 + 65535, eocd = UINT64_MAX;
    unsigned char *t = malloc((size_t)tail);
    if (!t) return UINT64_MAX;
    if (z->read(z->ctx, z->size - tail, t, (size_t)tail) == VG_OK)
        for (uint64_t i = tail - 22 + 1; i-- > 0;)
            if (t[i] == 'P' && t[i + 1] == 'K' && t[i + 2] == 5 && t[i + 3] == 6 && (uint64_t)(t[i + 20] | t[i + 21] << 8) == tail - i - 22) {
                eocd = z->size - tail + i; memcpy(e, t + i, 22); break;
            }
    free(t);
    if (eocd == UINT64_MAX) return UINT64_MAX;
    uint64_t count = (uint64_t)(e[10] | e[11] << 8), cds = rd32(e + 12), pos = eocd - cds, size = z->size;
    if (cds > eocd || count > cds / 46) return UINT64_MAX;
    uint64_t *seen = malloc((count ? count : 1) * 2 * sizeof *seen);
    size_t ns = 0;
    if (!seen) return UINT64_MAX;
    unsigned char *x = malloc(65536);
    if (!x) { free(seen); return UINT64_MAX; }
    for (uint64_t k = 0; k < count; ++k) {
        if (pos + 46 > eocd || z->read(z->ctx, pos, b, 46) != VG_OK || rd32(b) != 0x02014b50) { size = UINT64_MAX; break; }
        unsigned nl = b[28] | b[29] << 8, xl = b[30] | b[31] << 8, cl = b[32] | b[33] << 8;
        uint64_t cs = rd32(b + 20), us = rd32(b + 24), loc = rd32(b + 42);
        if (pos + 46 + nl + xl + cl > eocd || (xl && z->read(z->ctx, pos + 46 + nl, x, xl) != VG_OK)) { size = UINT64_MAX; break; }
        if (us == 0xFFFFFFFFu || cs == 0xFFFFFFFFu || loc == 0xFFFFFFFFu) {
            const unsigned char *q = NULL;
            for (unsigned j = 0; j + 4 <= xl;) { unsigned id = x[j] | x[j + 1] << 8, sz = x[j + 2] | x[j + 3] << 8; if (j + 4 + sz > xl) break; if (id == 1) { q = x + j + 4; break; } j += 4 + sz; }
            if (!q) { size = UINT64_MAX; break; }
            if (us == 0xFFFFFFFFu) { us = rd64(q); q += 8; }
            if (cs == 0xFFFFFFFFu) { cs = rd64(q); q += 8; }
            if (loc == 0xFFFFFFFFu) loc = rd64(q);
        }
        if ((b[10] | b[11] << 8) == 8) {
            int dup = 0;
            for (size_t j = 0; j < ns && !dup; ++j) dup = seen[2 * j] == loc && seen[2 * j + 1] == cs;
            if (!dup) { seen[2 * ns] = loc; seen[2 * ns + 1] = cs; ns++; size = size - cs + us; }
        }
        pos += 46 + nl + xl + cl;
    }
    free(x); free(seen);
    return size;
}

static int zs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    /* the members' places in the content: each zip's content size from its central directory (content_size) */
    uint64_t *s = malloc(2 * ZS_MAX * sizeof *s);
    coll col = { 0 };
    int rc = VG_ERR;
    if (!s) { seterr(err, errlen, "zipseq: out of memory"); return VG_ERR; }
    uint64_t *e = s + ZS_MAX;
    size_t n = chain(c, s, e);
    if (n < 2) { seterr(err, errlen, "zipseq: not zip archives back to back"); goto done; }
    uint64_t kat = 0, prev = 0;   /* the content: per zip, the gap before it, then its content */
    for (size_t i = 0; i < n; ++i) {
        win w;
        vg_reader z = window(&w, c, s[i], e[i] - s[i]);
        kat += s[i] - prev;
        col.cshift = s[i];
        col.kshift = kat;
        if (ZIP->list(&z, collect, &col, err, errlen) != VG_OK) goto done;
        if (col.oom) { seterr(err, errlen, "zipseq: out of memory"); goto done; }
        uint64_t kn = content_size(&z);
        if (kn == UINT64_MAX) { seterr(err, errlen, "zipseq: zip %zu's directory does not read", i); goto done; }
        kat += kn;
        prev = e[i];
    }
    rc = join_emit(&col, fn, user, err, errlen);
done:
    coll_free(&col);
    free(s);
    return rc;
}

/* a writer that counts what it passes on */
typedef struct pass { vg_writer *to; uint64_t n; } pass;
static int pass_write(void *ctx, const void *b, size_t n) { pass *p = ctx; p->n += n; return p->to->write(p->to->ctx, b, n); }

static int zs_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t *s = malloc(2 * ZS_MAX * sizeof *s);
    unsigned char *tab = malloc(42u * ZS_MAX + 16), *buf = malloc(1u << 16);
    int rc = VG_ERR;
    if (!s || !tab || !buf) { seterr(err, errlen, "zipseq: out of memory"); goto done; }
    uint64_t *e = s + ZS_MAX;
    size_t n = chain(c, s, e);
    if (n < 2) { seterr(err, errlen, "zipseq: not zip archives back to back"); goto done; }
    size_t tn = put_v(tab, n);
    uint64_t rtot = 0, prev = 0;
    for (size_t i = 0; i < n; ++i) {
        /* the gap before it, into the content */
        for (uint64_t at = prev; at < s[i];) {
            size_t k = s[i] - at < (1u << 16) ? (size_t)(s[i] - at) : (1u << 16);
            if (c->read(c->ctx, at, buf, k) != VG_OK || content->write(content->ctx, buf, k) != VG_OK) { seterr(err, errlen, "zipseq: a gap does not read or write"); goto done; }
            at += k;
        }
        win w;
        vg_reader z = window(&w, c, s[i], e[i] - s[i]);
        pass pc = { content, 0 }, pr = { record, 0 };
        vg_writer cw = { &pc, pass_write }, rw = { &pr, pass_write };
        if (ZIP->decode(&z, &cw, &rw, err, errlen) != VG_OK) goto done;   /* (checked by ZIP 2 itself, bit for bit) */
        if (pc.n != content_size(&z)) { seterr(err, errlen, "zipseq: zip %zu's content is not the size its directory gives", i); goto done; }
        tn += put_v(tab + tn, s[i] - prev);
        tn += put_v(tab + tn, e[i] - s[i]);
        tn += put_v(tab + tn, pc.n);
        tn += put_v(tab + tn, pr.n);
        rtot += pr.n;
        prev = e[i];
    }
    unsigned char tr[ZS_TRAILER];
    memcpy(tr, MAGIC, 8); wr64(tr + 8, rtot); wr64(tr + 16, tn); wr64(tr + 24, c->size);
    if (record->write(record->ctx, tab, tn) != VG_OK || record->write(record->ctx, tr, ZS_TRAILER) != VG_OK) { seterr(err, errlen, "zipseq: the record does not write"); goto done; }
    rc = VG_OK;
done:
    free(s); free(tab); free(buf);
    return rc;
}

static uint64_t zs_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    ztab t;
    uint64_t size;
    if (read_table(content, record, &t, &size, err, errlen) != VG_OK) return UINT64_MAX;
    ztab_free(&t);
    return size;
}

typedef struct zenc {
    const vg_reader *content, *record;
    ztab t;
    uint64_t size;
    uint64_t *zat, *cat, *rat;     /* each zip's place in the file, the content and the record */
    win *cw, *rw;
    vg_reader *cr, *rr;
    void **enc;                    /* each zip's ZIP 2 encoder, opened when first read */
} zenc;

static void zs_encoder_close(void *e)
{
    zenc *z = e;
    if (!z) return;
    for (size_t i = 0; z->enc && i < z->t.n; ++i) if (z->enc[i]) ZIP->encoder_close(z->enc[i]);
    free(z->zat); free(z->cat); free(z->rat); free(z->cw); free(z->rw); free(z->cr); free(z->rr); free(z->enc);
    ztab_free(&z->t);
    free(z);
}

static void *zs_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    zenc *z = calloc(1, sizeof *z);
    if (!z) { seterr(err, errlen, "zipseq: out of memory"); return NULL; }
    if (read_table(content, record, &z->t, &z->size, err, errlen) != VG_OK) { free(z); return NULL; }
    size_t n = z->t.n;
    z->content = content; z->record = record;
    z->zat = calloc(n, sizeof *z->zat); z->cat = calloc(n, sizeof *z->cat); z->rat = calloc(n, sizeof *z->rat);
    z->cw = calloc(n, sizeof *z->cw); z->rw = calloc(n, sizeof *z->rw); z->cr = calloc(n, sizeof *z->cr); z->rr = calloc(n, sizeof *z->rr);
    z->enc = calloc(n, sizeof *z->enc);
    if (!z->zat || !z->cat || !z->rat || !z->cw || !z->rw || !z->cr || !z->rr || !z->enc) { zs_encoder_close(z); seterr(err, errlen, "zipseq: out of memory"); return NULL; }
    uint64_t za = 0, ca = 0, ra = 0;
    for (size_t i = 0; i < n; ++i) {
        za += z->t.gn[i]; ca += z->t.gn[i];
        z->zat[i] = za; z->cat[i] = ca; z->rat[i] = ra;
        z->cr[i] = window(&z->cw[i], content, ca, z->t.cn[i]);
        z->rr[i] = window(&z->rw[i], record, ra, z->t.rn[i]);
        uint64_t es = ZIP->encoded_size(&z->cr[i], &z->rr[i], err, errlen);
        if (es != z->t.zn[i]) { zs_encoder_close(z); if (es != UINT64_MAX) seterr(err, errlen, "zipseq: zip %zu's record does not give its size", i); return NULL; }
        za += z->t.zn[i]; ca += z->t.cn[i]; ra += z->t.rn[i];
    }
    return z;
}

static int zs_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    zenc *z = e;
    unsigned char *o = buf;
    if (at > z->size || n > z->size - at) { seterr(err, errlen, "zipseq: a read past the end"); return VG_ERR; }
    while (n) {
        /* the zip it is in or the gap before it: the last zip beginning (with its gap) at or before it */
        size_t i = 0;
        while (i + 1 < z->t.n && at >= z->zat[i + 1] - z->t.gn[i + 1]) i++;
        if (at < z->zat[i]) {
            uint64_t g = z->zat[i] - at;   /* in its gap: the content holds the gap just before the zip's content */
            size_t k = g < n ? (size_t)g : n;
            if (z->content->read(z->content->ctx, z->cat[i] - g, o, k) != VG_OK) { seterr(err, errlen, "zipseq: a gap does not read"); return VG_ERR; }
            o += k; at += k; n -= k;
            continue;
        }
        if (!z->enc[i]) {
            z->enc[i] = ZIP->encoder_open(&z->cr[i], &z->rr[i], err, errlen);
            if (!z->enc[i]) return VG_ERR;
        }
        uint64_t off = at - z->zat[i];
        size_t k = z->t.zn[i] - off < n ? (size_t)(z->t.zn[i] - off) : n;
        if (k == 0) { seterr(err, errlen, "zipseq: a read past a zip"); return VG_ERR; }
        if (ZIP->encode(z->enc[i], off, o, k, err, errlen) != VG_OK) return VG_ERR;
        o += k; at += k; n -= k;
    }
    return VG_OK;
}

const vg_plugin vg_plugin_zipseq = {
    VG_PLUGIN_ABI,
    "ZIPSEQ",
    1,
    "zip archives back to back after a stub (Netscape's CD installers: one zip per file), each through ZIP 2",
    zs_recognise,
    zs_list,
    zs_decode,
    zs_encoded_size,
    zs_encoder_open,
    zs_encode,
    zs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
