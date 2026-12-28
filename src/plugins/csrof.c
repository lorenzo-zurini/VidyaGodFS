/* csrof.c - the CSROF format plugin, version 1 (vgplugin.h): Crimson Skies' resource files (GOSDATA/ASSETS/crimson.rof,
 * 57 MB, 846 files; crimptch.rof, the 1.02 patch's, one script). A coded format over segrec.h: the content is every
 * file as it really is; the record keeps the rest. It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the two real files, no published description). A tree of FOLDER NODES. A node
 * is: N and L (32 bits each; an empty folder's node has N 0 and L 0), then N entries of 24 bytes (where the entry's bytes are: a folder's node, or a file's
 * data; the file's size; its stored size; then the kind: 0 a stored file (its bytes as they are, the stored size its
 * size), 1 a folder, 2 a zlib file (78 01: a 2-byte head, a deflate stream, the Adler-32 of the file); its name's
 * length, NUL included; where its name begins in the node's names), then the NAMES, L bytes of NUL-terminated names.
 * The root node is at 0. The nodes and the files lie back to back in the order the
 * tool wrote them.
 *
 * Each zlib file's deflate stream with the Adler-32 after it is a deflate UNIT (deflate.h: the zlib family's setting
 * when zlib makes it again, else the model or its tokens; the Adler-32 its tail, kept). Each stream decodes from its
 * own start: a read restarts at the file (the largest is under 2 MB decoded).
 *
 * CONTENT: every file's bytes, in the order they lie in the .rof. MEMBERS: every file by its path in the tree
 * ("ASSETS/GRAPHICS/ARIAL8.TGA"). RECORD LAYOUT CSROF/1 (segrec.h, trailer magic "VGCSROF1", no head): over the .rof
 * in order, SR_RAW (a node, the head of a zlib file, any bytes nothing names), SR_STORED (a stored file), K_DEFLATE (3:
 * arg = the stream's bytes; the record the unit's bytes; every stream is one, the unit falling back to the model or its
 * tokens when no zlib setting makes it). A kind 2 file with no zlib head is SR_STORED as it is
 * (listed at its stored size; none in the real files); a zlib file whose stream does not inflate to
 * its size refuses the .rof (a damaged file).
 *
 * Recognised: the root node reads (N of 1 to 65,536, 0 below the root, names inside, every name NUL-terminated within its length), and
 * so does every node under it (at most 65,536 nodes, 64 deep, no node met twice); every file inside the .rof; no two
 * files or nodes overlapping.
 */
#include "deflate.h"
#include "recwin.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "csrof"
#define K_DEFLATE SR_CODED
#define MAXN 65536u
#define MAXNODES 65536u
#define MAXDEPTH 64

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct rfile { char *path; uint64_t at, size, csize; int zlib; } rfile;
typedef struct rpiece { uint64_t at, n; int64_t file; } rpiece;   /* file -1: a node */
typedef struct rof {
    rfile *f; size_t nf, capf;
    rpiece *p; size_t np, capp;
} rof;

static void rof_free(rof *R)
{
    for (size_t i = 0; i < R->nf; ++i) free(R->f[i].path);
    free(R->f); free(R->p);
    memset(R, 0, sizeof *R);
}

static int piece(rof *R, uint64_t at, uint64_t n, int64_t file)
{
    if (R->np == R->capp) {
        size_t c = R->capp ? R->capp * 2 : 64;
        rpiece *q = realloc(R->p, c * sizeof *q);
        if (!q) return VG_ERR;
        R->p = q; R->capp = c;
    }
    R->p[R->np++] = (rpiece){ at, n, file };
    return VG_OK;
}

static int node(const vg_reader *c, rof *R, uint64_t at, const char *prefix, int depth)
{
    unsigned char h[8];
    if (depth > MAXDEPTH || R->np >= MAXNODES + R->nf || sr_rd(c, at, h, 8) != VG_OK) return VG_ERR;
    for (size_t i = 0; i < R->np; ++i) if (R->p[i].file < 0 && R->p[i].at == at) return VG_ERR;   /* (a node met twice) */
    const uint32_t n = le32(h), L = le32(h + 4);
    if ((n == 0 && depth == 0) || n > MAXN || L > c->size || 8 + 24ull * n + L > c->size - at) return VG_ERR;
    const size_t tn = 24u * n;
    unsigned char *t = malloc(tn + L + 1);   /* (+1: an empty node) */
    if (!t || sr_rd(c, at + 8, t, tn + L) != VG_OK) { free(t); return VG_ERR; }
    if (piece(R, at, 8 + tn + L, -1) != VG_OK) { free(t); return VG_ERR; }
    const unsigned char *names = t + tn;
    const size_t pl = strlen(prefix);
    int rc = VG_OK;
    for (uint32_t i = 0; i < n && rc == VG_OK; ++i) {
        const unsigned char *e = t + 24u * i;
        const uint64_t off = le32(e), us = le32(e + 4), cs = le32(e + 8);
        const uint32_t kind = le32(e + 12), ln = le32(e + 16), no = le32(e + 20);
        if (ln == 0 || no > L || ln > L - no || names[no + ln - 1] != 0 || memchr(names + no, 0, ln - 1)) { rc = VG_ERR; break; }
        char *path = malloc(pl + ln + 1);
        if (!path) { rc = VG_ERR; break; }
        memcpy(path, prefix, pl);
        memcpy(path + pl, names + no, ln - 1);
        path[pl + ln - 1] = 0;
        if (kind == 1) {
            path[pl + ln - 1] = '/'; path[pl + ln] = 0;
            rc = node(c, R, off, path, depth + 1);
            free(path);
        } else if (kind == 0 || kind == 2) {
            if (off > c->size || cs > c->size - off || (kind == 0 && cs != us) || (kind == 2 && cs < 6)) { free(path); rc = VG_ERR; break; }
            if (R->nf == R->capf) {
                size_t cc = R->capf ? R->capf * 2 : 64;
                rfile *q = realloc(R->f, cc * sizeof *q);
                if (!q) { free(path); rc = VG_ERR; break; }
                R->f = q; R->capf = cc;
            }
            R->f[R->nf] = (rfile){ path, off, us, cs, kind == 2 };
            if (piece(R, off, cs, (int64_t)R->nf) != VG_OK) { rc = VG_ERR; break; }
            R->nf++;
        } else { free(path); rc = VG_ERR; }
    }
    free(t);
    return rc;
}

static int by_at(const void *a, const void *b)
{
    const rpiece *x = a, *y = b;
    if (x->at != y->at) return x->at < y->at ? -1 : 1;
    return x->n < y->n ? -1 : x->n > y->n;
}

static int read_rof(const vg_reader *c, rof *R)
{
    memset(R, 0, sizeof *R);
    if (c->size < 32 || node(c, R, 0, "", 0) != VG_OK || R->nf == 0) { rof_free(R); return VG_ERR; }
    qsort(R->p, R->np, sizeof *R->p, by_at);
    for (size_t i = 1; i < R->np; ++i)
        if (R->p[i].at < R->p[i - 1].at + R->p[i - 1].n && R->p[i - 1].n) { rof_free(R); return VG_ERR; }
    return VG_OK;
}

/* ---- buffers --------------------------------------------------------------------------------------------------- */

typedef struct mb { unsigned char *p; size_t n, cap; int oom; } mb;
static int mb_write(void *ctx, const void *b, size_t n)
{
    mb *m = ctx;
    if (m->n + n > m->cap) {
        size_t c = m->cap ? m->cap * 2 : 65536;
        while (c < m->n + n) c *= 2;
        unsigned char *q = realloc(m->p, c);
        if (!q) { m->oom = 1; return VG_ERR; }
        m->p = q; m->cap = c;
    }
    memcpy(m->p + m->n, b, n); m->n += n;
    return VG_OK;
}
typedef struct mr { const unsigned char *p; size_t n; } mr;
static int mr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    mr *m = ctx;
    if (at > m->n || n > m->n - at) return VG_ERR;
    memcpy(buf, m->p + at, n);
    return VG_OK;
}

/* ---- the generator ----------------------------------------------------------------------------------------------- */

typedef struct gst { vgu_cursor *cur; } gst;
static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, WHO ": the record's head does not read"); return NULL; }
    gst *g = calloc(1, sizeof *g);
    if (g && !(g->cur = vgu_cursor_new())) { free(g); g = NULL; }
    if (!g) sr_seterr(err, errlen, WHO ": out of memory");
    return g;
}
static void g_free(void *s) { gst *g = s; if (g) { vgu_cursor_free(g->cur); free(g); } }
static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_DEFLATE || s->arg == 0 || s->arg > s->n || s->r_n == 0) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gst *g = state;
    mr mc = { content, (size_t)s->c_n }, mrr = { rec, (size_t)s->r_n };
    vg_reader rc = { &mc, s->c_n, mr_read }, rr = { &mrr, s->r_n, mr_read };
    vgu_unit u;
    memset(&u, 0, sizeof u);
    u.rec_at = 0; u.rec_end = s->r_n; u.content_at = 0; u.content_n = s->c_n; u.n = s->n; u.used = s->arg;
    char why[256];
    if (vgu_check(g->cur, &rr, 0, s->r_n, why, sizeof why) != VG_OK || vgu_cursor_open(g->cur, &rc, &rr, &u, why, sizeof why) != VG_OK ||
        vgu_cursor_read(g->cur, 0, out, (size_t)s->n, why, sizeof why) != VG_OK) {
        sr_seterr(err, errlen, WHO ": a file's stream is not made again: %s", why);
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'C', 'S', 'R', 'O', 'F', '1' }, 1, gen, g_new, g_free, g_check };

/* a zlib file's stream (after its 2-byte head) as a unit: VG_OK with its content, record and stream length when it
 * decodes to exactly the file's size */
static int unit(const vg_reader *c, const rfile *f, vgz_search *zs, mb *cont, mb *rec, uint64_t *used)
{
    vg_writer wc = { cont, mb_write }, wr = { rec, mb_write };
    vgu_decode_args ua = { c, f->at + 2, f->csize - 2, f->size, NULL, 0, &wc, &wr, 0, NULL, NULL, zs, NULL, NULL };
    vgu_decode_result res;
    char why[256];
    cont->n = rec->n = 0;
    if (vgu_decode(&ua, &res, why, sizeof why) != VG_OK || cont->oom || rec->oom || res.produced != f->size) return VG_ERR;
    *used = res.used;
    return VG_OK;
}

static int is_zlib(const vg_reader *c, const rfile *f)
{
    unsigned char h[2];
    return f->zlib && f->csize >= 6 && sr_rd(c, f->at, h, 2) == VG_OK && (h[0] & 0x0F) == 8 && (h[0] >> 4) <= 7 && !(h[1] & 0x20) && ((h[0] << 8 | h[1]) % 31) == 0;
}

static int rof_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rof R;
    if (read_rof(c, &R) != VG_OK) { sr_seterr(err, errlen, WHO ": not a Crimson Skies resource file (a tree of nodes from 0)"); return VG_ERR; }
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    uint64_t at = 0;
    for (size_t i = 0; i < R.np; ++i) {
        if (R.p[i].file < 0) continue;
        const rfile *f = &R.f[R.p[i].file];
        /* (a stored file's content is its bytes; a zlib file's, its size: decode keeps one that does not inflate to it
         * as its stored bytes, and so lists it so) */
        const uint64_t n = !f->zlib || is_zlib(c, f) ? f->size : f->csize;
        if (sr_list_add(l, (const unsigned char *)f->path, strlen(f->path), at, n, err, errlen) != VG_OK) goto out;
        at += n;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
out:
    sr_list_free(l);
    rof_free(&R);
    return rc;
}

static int rof_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    rof R;
    if (read_rof(c, &R) != VG_OK) { sr_seterr(err, errlen, WHO ": not a Crimson Skies resource file (a tree of nodes from 0)"); return VG_ERR; }
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    vgz_search *zs = vgz_search_new();
    mb cont = { 0 }, rec = { 0 };
    unsigned char *orig = NULL;
    uint64_t at = 0, nz = 0, nkeep = 0;
    if (!b || !zs) { if (b) sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    for (size_t i = 0; i < R.np; ++i) {
        const rpiece *p = &R.p[i];
        if (p->at > at && sr_raw(b, c, at, p->at - at, err, errlen) != VG_OK) goto out;   /* bytes nothing names */
        if (p->file < 0) { if (sr_raw(b, c, p->at, p->n, err, errlen) != VG_OK) goto out; at = p->at + p->n; continue; }
        const rfile *f = &R.f[p->file];
        at = f->at + f->csize;
        if (!f->zlib) { if (f->size && sr_stored(b, c, f->at, f->size, err, errlen) != VG_OK) goto out; continue; }
        if (!is_zlib(c, f)) {   /* a stored size smaller than the size without a zlib head: its bytes as they are (as list says) */
            if (sr_stored(b, c, f->at, f->csize, err, errlen) != VG_OK) goto out;
            ++nkeep;
            continue;
        }
        uint64_t used;
        if (f->csize - 2 > SR_MAX_SEG || f->size > SR_MAX_SEG || unit(c, f, zs, &cont, &rec, &used) != VG_OK || used > UINT32_MAX) {
            sr_seterr(err, errlen, WHO ": %s does not inflate to its %llu bytes", f->path, (unsigned long long)f->size);
            goto out;
        }
        free(orig);
        if (!(orig = malloc((size_t)f->csize - 2)) || sr_rd(c, f->at + 2, orig, (size_t)f->csize - 2) != VG_OK) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
        const int r = sr_check(b, sr_build_count(b) + 1, K_DEFLATE, (uint32_t)used, orig, f->csize - 2, cont.p, cont.n, rec.p, rec.n, err, errlen);
        if (r <= 0) { if (!r) sr_seterr(err, errlen, WHO ": %s's stream is not made again", f->path); goto out; }
        if (sr_raw(b, c, f->at, 2, err, errlen) != VG_OK || sr_put(b, K_DEFLATE, (uint32_t)used, f->csize - 2, cont.p, cont.n, rec.p, rec.n, err, errlen) != VG_OK) goto out;
        ++nz;
    }
    if (at < c->size && sr_raw(b, c, at, c->size - at, err, errlen) != VG_OK) goto out;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, WHO ": %zu files, %llu zlib streams, %llu marked zlib without a zlib head (kept as they are)", R.nf, (unsigned long long)nz, (unsigned long long)nkeep);
out:
    sr_build_free(b);
    vgz_search_free(zs);
    free(cont.p); free(rec.p); free(orig);
    rof_free(&R);
    return rc;
}

/* (arc-recmem, 12-23) node's answer with the node's entries and names read through a window (recwin.h), no paths made:
 * node reads its names table whole, as long as the node's L says (118 MB of a 200 MiB file that was not one), and makes
 * every path. The same checks, in the same order; files kept without their paths for read_rof's overlap test. */
static int rnode(recwin *w, rof *R, uint64_t at, int depth)
{
    const vg_reader *c = w->r;
    const unsigned char *x;
    if (depth > MAXDEPTH || R->np >= MAXNODES + R->nf || !(x = recwin_at(w, at, 8))) return VG_ERR;
    for (size_t i = 0; i < R->np; ++i) if (R->p[i].file < 0 && R->p[i].at == at) return VG_ERR;   /* (a node met twice) */
    const uint32_t n = le32(x), L = le32(x + 4);
    if ((n == 0 && depth == 0) || n > MAXN || L > c->size || 8 + 24ull * n + L > c->size - at) return VG_ERR;
    const uint64_t tn = 24ull * n, names = at + 8 + tn;
    if (piece(R, at, 8 + tn + L, -1) != VG_OK) return VG_ERR;
    for (uint32_t i = 0; i < n; ++i) {
        if (!(x = recwin_at(w, at + 8 + 24ull * i, 24))) return VG_ERR;
        const uint64_t off = le32(x), us = le32(x + 4), cs = le32(x + 8);
        const uint32_t kind = le32(x + 12), ln = le32(x + 16), no = le32(x + 20);
        if (ln == 0 || no > L || ln > L - no) return VG_ERR;
        for (uint64_t q = 0; q < ln;) {   /* (NUL-terminated within its length: its last byte 0, none before it) */
            const size_t k = ln - q < RECWIN_DEFAULT ? (size_t)(ln - q) : RECWIN_DEFAULT;
            if (!(x = recwin_at(w, names + no + q, k))) return VG_ERR;
            for (size_t j = 0; j < k; ++j) if ((x[j] == 0) != (q + j == (uint64_t)ln - 1)) return VG_ERR;
            q += k;
        }
        if (kind == 1) {
            if (rnode(w, R, off, depth + 1) != VG_OK) return VG_ERR;
        } else if (kind == 0 || kind == 2) {
            if (off > c->size || cs > c->size - off || (kind == 0 && cs != us) || (kind == 2 && cs < 6)) return VG_ERR;
            if (R->nf == R->capf) {
                size_t cc = R->capf ? R->capf * 2 : 64;
                rfile *q = realloc(R->f, cc * sizeof *q);
                if (!q) return VG_ERR;
                R->f = q; R->capf = cc;
            }
            R->f[R->nf] = (rfile){ NULL, off, us, cs, kind == 2 };
            if (piece(R, off, cs, (int64_t)R->nf) != VG_OK) return VG_ERR;
            R->nf++;
        } else return VG_ERR;
    }
    return VG_OK;
}

static int rof_recognise(const vg_reader *c)
{
    rof R;
    recwin w;
    memset(&R, 0, sizeof R);
    if (c->size < 32 || recwin_open(&w, c, RECWIN_DEFAULT)) return 0;
    int ok = rnode(&w, &R, 0, 0) == VG_OK && R.nf > 0;
    recwin_close(&w);
    if (ok) {
        qsort(R.p, R.np, sizeof *R.p, by_at);
        for (size_t i = 1; i < R.np; ++i)
            if (R.p[i].at < R.p[i - 1].at + R.p[i - 1].n && R.p[i - 1].n) { ok = 0; break; }
    }
    rof_free(&R);
    return ok;
}

static uint64_t rof_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *rof_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int rof_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void rof_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t csrof_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_csrof = {
    VG_PLUGIN_ABI, "CSROF", 1,
    "Crimson Skies resource file (.rof: a tree of folder nodes, files stored or zlib): every file, zlib made again by "
    "the zlib family or its tokens",
    rof_recognise, rof_list, rof_decode, rof_encoded_size, rof_encoder_open, rof_encode, rof_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = csrof_record_kept
};

/* ---- record_kept (vgplugin.h): a K_DEFLATE segment's record is a deflate unit, kept unless a family unit ---- */
static uint64_t csrof_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{ (void)head; (void)head_n; return sr_unit_kept(s, record, 0, 0); }
static uint64_t csrof_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, csrof_kept_seg); }
