/* qcow2.c - the QCOW2 format plugin, version 1 (vgplugin.h): QEMU copy-on-write disk images, version 2 and 3 (the Xbox
 * hard disk images xemu writes). A coded format over segrec.h: the content is the guest's data clusters; the one member
 * is the guest disk, "disk.img", whose file system a plugin of its own reads. It reads no side inputs.
 *
 * THE FORMAT (QEMU's docs/interop/qcow2.txt; big-endian). A header: "QFI\xfb", the version (2 or 3), where a backing
 * file's name is and its length (0: none), the cluster bits (9 to 21), the guest disk's size, the encryption method (0:
 * none), the L1 table's entries and offset, the refcount table's offset and clusters, the snapshots' number and offset;
 * version 3 adds feature bits, the refcount order and the header's length (104, or 112 with a compression type byte at
 * 104: 0 zlib). The guest disk is cut into clusters; the L1 table names an L2 table per 2^(cluster bits - 3) clusters,
 * and each L2 entry (64 bits) one cluster: 0 not allocated (zeros), bit 0 (version 3) all zeros, else bits 9-55 its host
 * offset (bit 63: its refcount is one), or with bit 62 set a COMPRESSED cluster: its host offset in the low 62 - (cluster
 * bits - 8) bits, then the number of 512-byte sectors it takes after the first, less one; the cluster is a raw deflate
 * stream (QEMU: deflateInit2 at the default level, a 4 KiB window, memLevel 9) of the cluster's bytes, then whatever
 * fills its last sector.
 *
 * CONTENT: every allocated data cluster's bytes, in the order they lie in the image (a compressed one inflated), then
 * ZERO_RUN zero bytes. MEMBER: "disk.img", the guest disk (its size the header's), as extents of the content: each
 * cluster where its L2 entry points, zeros (unallocated, or flagged all zeros) as extents of the zero run. A cluster two
 * L2 entries name is in the content once.
 *
 * RECORD LAYOUT QCOW2/1 (segrec.h, trailer magic "VGQCOW01", no head): in the image's order, SR_STORED (a run of data
 * clusters), K_DEFLATE (3: a compressed cluster's range; arg = its stream's bytes, record = the deflate unit), K_ZRAW (4:
 * anything else - the header, the L1, L2 and refcount tables, snapshots, padding - as a zlib stream of its bytes in the
 * record), SR_RAW (the same when it is larger than SR_MAX_SEG or zlib does not shrink it); then K_ZERO (5: no bytes of the
 * image, ZERO_RUN zero bytes of content).
 *
 * Refused: a backing file (the guest's other clusters live in another image), encryption, an external data file,
 * a compression type other than zlib, snapshots (their own L1 tables), more than 2^24 clusters, tables or clusters past
 * the image's end, data clusters that overlap each other or the tables.
 */
#include "deflate.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define WHO "qcow2"
#define K_DEFLATE SR_CODED
#define K_ZRAW (SR_CODED + 1)
#define K_ZERO (SR_CODED + 2)
#define ZERO_RUN (1u << 20)
#define MAX_CLUSTERS (1u << 24)

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t be64(const unsigned char *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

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

/* ---- the image's layout ------------------------------------------------------------------------------------------ */

/* a data cluster: where it is in the image and how many bytes it takes there; compressed or not */
typedef struct dcl { uint64_t at, n; int comp; } dcl;
typedef struct qimg {
    uint64_t size, csize, vsize;      /* the image's size, the cluster size, the guest disk's */
    uint32_t cbits;
    uint64_t nclusters;               /* guest clusters */
    int64_t *map;                     /* per guest cluster: its data cluster's index in d, or -1 (zeros) */
    dcl *d;                           /* the data clusters, sorted by place, distinct */
    size_t nd;
} qimg;

static void qimg_free(qimg *Q) { free(Q->map); free(Q->d); memset(Q, 0, sizeof *Q); }

static int dcl_cmp(const void *a, const void *b)
{
    const dcl *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

static int read_qcow2(const vg_reader *c, qimg *Q, char *err, size_t errlen)
{
    memset(Q, 0, sizeof *Q);
    unsigned char h[112];
    if (c->size < 72 || sr_rd(c, 0, h, 72) != VG_OK || memcmp(h, "QFI\xfb", 4) != 0) { sr_seterr(err, errlen, WHO ": not a QCOW2 image"); return VG_ERR; }
    uint32_t ver = be32(h + 4);
    if (ver != 2 && ver != 3) { sr_seterr(err, errlen, WHO ": version %u", ver); return VG_ERR; }
    if (be64(h + 8) != 0 || be32(h + 16) != 0) { sr_seterr(err, errlen, WHO ": an image over a backing file"); return VG_ERR; }
    Q->cbits = be32(h + 20);
    if (Q->cbits < 9 || Q->cbits > 21) { sr_seterr(err, errlen, WHO ": cluster bits %u", Q->cbits); return VG_ERR; }
    Q->csize = 1ull << Q->cbits;
    Q->vsize = be64(h + 24);
    if (be32(h + 32) != 0) { sr_seterr(err, errlen, WHO ": an encrypted image"); return VG_ERR; }
    uint32_t l1n = be32(h + 36);
    uint64_t l1at = be64(h + 40);
    if (be32(h + 60) != 0) { sr_seterr(err, errlen, WHO ": an image with snapshots"); return VG_ERR; }
    if (ver == 3) {
        if (c->size < 104 || sr_rd(c, 72, h + 72, 32) != VG_OK) { sr_seterr(err, errlen, WHO ": a short header"); return VG_ERR; }
        uint64_t incompat = be64(h + 72);
        uint32_t hlen = be32(h + 100);
        if (incompat & ~(uint64_t)3) { sr_seterr(err, errlen, WHO ": incompatible features %llx", (unsigned long long)incompat); return VG_ERR; }
        if (hlen < 104 || hlen > c->size) { sr_seterr(err, errlen, WHO ": a header of %u bytes", hlen); return VG_ERR; }
        if (hlen > 104) {
            unsigned char ct;
            if (sr_rd(c, 104, &ct, 1) != VG_OK || ct != 0) { sr_seterr(err, errlen, WHO ": a compression type other than zlib"); return VG_ERR; }
        }
    }
    Q->size = c->size;
    Q->nclusters = (Q->vsize + Q->csize - 1) >> Q->cbits;
    if (Q->nclusters > MAX_CLUSTERS) { sr_seterr(err, errlen, WHO ": more than %u clusters", MAX_CLUSTERS); return VG_ERR; }
    uint64_t per_l2 = Q->csize / 8;
    if ((uint64_t)l1n < (Q->nclusters + per_l2 - 1) / per_l2 || l1n > MAX_CLUSTERS || l1at > c->size || 8ull * l1n > c->size - l1at) {
        sr_seterr(err, errlen, WHO ": an L1 table that does not fit"); return VG_ERR;
    }
    Q->map = malloc((Q->nclusters ? Q->nclusters : 1) * sizeof *Q->map);
    size_t cap = 0;
    unsigned char *l2 = malloc((size_t)Q->csize);
    if (!Q->map || !l2) { free(l2); qimg_free(Q); sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    for (uint64_t g = 0; g < Q->nclusters; ++g) Q->map[g] = -1;
    uint64_t x = 62 - (Q->cbits - 8);
    for (uint64_t i = 0; i * per_l2 < Q->nclusters; ++i) {
        unsigned char e[8];
        if (sr_rd(c, l1at + 8 * i, e, 8) != VG_OK) goto bad;
        uint64_t l2at = be64(e) & 0x00fffffffffffe00ull;
        if (!l2at) continue;
        if (l2at & (Q->csize - 1) || l2at > c->size || Q->csize > c->size - l2at || sr_rd(c, l2at, l2, (size_t)Q->csize) != VG_OK) goto bad;
        for (uint64_t k = 0; k < per_l2 && i * per_l2 + k < Q->nclusters; ++k) {
            uint64_t v = be64(l2 + 8 * k);
            dcl dd;
            if (v & (1ull << 62)) {
                uint64_t off = v & ((1ull << x) - 1), ns = (v & 0x3fffffffffffffffull) >> x;
                uint64_t end = (off & ~511ull) + (ns + 1) * 512;
                if (end > c->size) end = c->size;               /* (QEMU's last compressed cluster may end with the file) */
                if (off >= end) goto bad;
                dd.at = off; dd.n = end - off; dd.comp = 1;
            } else {
                uint64_t off = v & 0x00fffffffffffe00ull;
                if (!off || (v & 1)) continue;                  /* zeros */
                if (off & (Q->csize - 1) || off > c->size || Q->csize > c->size - off) goto bad;
                dd.at = off; dd.n = Q->csize; dd.comp = 0;
            }
            if (Q->nd == cap) {
                cap = cap ? cap * 2 : 1024;
                dcl *q = realloc(Q->d, cap * sizeof *q);
                if (!q) goto bad;
                Q->d = q;
            }
            Q->map[i * per_l2 + k] = (int64_t)Q->nd;
            Q->d[Q->nd++] = dd;
        }
    }
    free(l2);
    /* sorted, one per place (map rewritten to the sorted order); a compressed cluster's range ends where the next one
     * begins (QEMU packs compressed clusters byte by byte, so the last sector its entry counts may hold the next one's
     * start); no other overlaps */
    {
        dcl *s2 = malloc((Q->nd ? Q->nd : 1) * sizeof *s2);
        size_t *where = malloc((Q->nd ? Q->nd : 1) * sizeof *where);
        if (!s2 || !where) { free(s2); free(where); qimg_free(Q); sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
        memcpy(s2, Q->d, Q->nd * sizeof *s2);
        qsort(s2, Q->nd, sizeof *s2, dcl_cmp);
        size_t nu = 0;
        int ok = 1;
        for (size_t i = 0; i < Q->nd; ++i) {
            if (nu && s2[nu - 1].at == s2[i].at) { if (s2[nu - 1].comp != s2[i].comp || (!s2[i].comp && s2[nu - 1].n != s2[i].n)) ok = 0; continue; }
            if (nu && s2[nu - 1].at + s2[nu - 1].n > s2[i].at) {
                if (s2[nu - 1].comp) s2[nu - 1].n = s2[i].at - s2[nu - 1].at;
                else ok = 0;
            }
            s2[nu++] = s2[i];
        }
        for (size_t i = 0; ok && i < Q->nd; ++i) {
            size_t lo = 0, hi = nu;
            while (lo < hi) { size_t m = (lo + hi) / 2; if (s2[m].at < Q->d[i].at) lo = m + 1; else hi = m; }
            where[i] = lo;
        }
        if (ok) for (uint64_t g = 0; g < Q->nclusters; ++g) if (Q->map[g] >= 0) Q->map[g] = (int64_t)where[Q->map[g]];
        free(where); free(Q->d);
        Q->d = s2; Q->nd = nu;
        if (!ok) { qimg_free(Q); sr_seterr(err, errlen, WHO ": data clusters that overlap"); return VG_ERR; }
    }
    return VG_OK;
bad:
    free(l2);
    qimg_free(Q);
    sr_seterr(err, errlen, WHO ": a table or cluster that does not fit the image");
    return VG_ERR;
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
    int ok = 0;
    if (s->kind == K_DEFLATE) ok = s->arg != 0 && s->arg <= s->n && s->r_n != 0;
    else if (s->kind == K_ZRAW) ok = s->c_n == 0 && s->n != 0 && s->r_n != 0;
    else if (s->kind == K_ZERO) ok = s->n == 0 && s->r_n == 0 && s->c_n == ZERO_RUN;
    if (!ok) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gst *g = state;
    if (s->kind == K_DEFLATE) {
        mr mc = { content, (size_t)s->c_n }, mrr = { rec, (size_t)s->r_n };
        vg_reader rc = { &mc, s->c_n, mr_read }, rr = { &mrr, s->r_n, mr_read };
        vgu_unit u;
        memset(&u, 0, sizeof u);
        u.rec_at = 0; u.rec_end = s->r_n; u.content_at = 0; u.content_n = s->c_n; u.n = s->n; u.used = s->arg;
        char why[256];
        if (vgu_check(g->cur, &rr, 0, s->r_n, why, sizeof why) != VG_OK || vgu_cursor_open(g->cur, &rc, &rr, &u, why, sizeof why) != VG_OK ||
            vgu_cursor_read(g->cur, 0, out, (size_t)s->n, why, sizeof why) != VG_OK) {
            sr_seterr(err, errlen, WHO ": a compressed cluster is not made again: %s", why);
            return VG_ERR;
        }
        return VG_OK;
    }
    if (s->kind == K_ZRAW) {
        uLongf dn = (uLongf)s->n;
        if (uncompress(out, &dn, rec, (uLong)s->r_n) != Z_OK || dn != s->n) { sr_seterr(err, errlen, WHO ": a table's bytes do not inflate"); return VG_ERR; }
        return VG_OK;
    }
    if (s->kind == K_ZERO) return VG_OK;
    sr_seterr(err, errlen, WHO ": a segment of an unknown kind");
    return VG_ERR;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'Q', 'C', 'O', 'W', '0', '1' }, 3, gen, g_new, g_free, g_check };

/* ---- decode ------------------------------------------------------------------------------------------------------- */

/* bytes [at, at + n) of the image outside the data clusters: K_ZRAW pieces (SR_RAW when zlib does not shrink one) */
static int put_meta(sr_build *b, const vg_reader *c, uint64_t at, uint64_t n, char *err, size_t errlen)
{
    while (n) {
        uint64_t k = n < SR_MAX_SEG / 2 ? n : SR_MAX_SEG / 2;
        unsigned char *p = malloc((size_t)k), *z = NULL;
        uLongf zn = compressBound((uLong)k);
        if (!p || !(z = malloc(zn)) || sr_rd(c, at, p, (size_t)k) != VG_OK) { free(p); free(z); sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
        int r;
        if (compress2(z, &zn, p, (uLong)k, 9) == Z_OK && zn < k) {
            r = sr_check(b, sr_build_count(b), K_ZRAW, 0, p, k, NULL, 0, z, zn, err, errlen);
            if (r > 0) r = sr_put(b, K_ZRAW, 0, k, NULL, 0, z, zn, err, errlen) == VG_OK ? 1 : -1;
        } else r = 0;
        if (r == 0) r = sr_raw(b, c, at, k, err, errlen) == VG_OK ? 1 : -1;
        free(p); free(z);
        if (r < 0) return VG_ERR;
        at += k; n -= k;
    }
    return VG_OK;
}

static int qcow2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    qimg Q;
    if (read_qcow2(c, &Q, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    vgz_search *zs = vgz_search_new();
    unsigned char *s = NULL, *zeros = calloc(1, ZERO_RUN);
    if (!b || !zs || !zeros) { if (b) sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    uint64_t pos = 0;
    for (size_t i = 0; i < Q.nd;) {
        const dcl *d = &Q.d[i];
        if (d->at > pos && put_meta(b, c, pos, d->at - pos, err, errlen) != VG_OK) goto out;
        if (!d->comp) {
            /* a run of data clusters back to back */
            size_t j = i + 1;
            uint64_t end = d->at + d->n;
            while (j < Q.nd && !Q.d[j].comp && Q.d[j].at == end && end - d->at < SR_MAX_SEG) { end += Q.d[j].n; j++; }
            if (sr_stored(b, c, d->at, end - d->at, err, errlen) != VG_OK) goto out;
            pos = end; i = j;
            continue;
        }
        /* a compressed cluster: a deflate unit over its range, or kept */
        free(s);
        if (!(s = malloc((size_t)d->n)) || sr_rd(c, d->at, s, (size_t)d->n) != VG_OK) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
        mr m = { s, (size_t)d->n };
        vg_reader sr = { &m, d->n, mr_read };
        mb cont = { 0 }, rec = { 0 };
        vg_writer wc = { &cont, mb_write }, wr = { &rec, mb_write };
        vgu_decode_args ua = { &sr, 0, d->n, Q.csize, NULL, 0, &wc, &wr, 0, NULL, NULL, zs, NULL, NULL };
        vgu_decode_result res;
        char why[256];
        int r = 0;
        if (vgu_decode(&ua, &res, why, sizeof why) == VG_OK && !cont.oom && !rec.oom) {
            /* the cluster inflated to its whole size (QEMU's are; a shorter one is kept: its guest bytes would be zeros
             * after the stream's end, which this layout does not say) */
            if (cont.n == Q.csize) {
                r = sr_check(b, sr_build_count(b), K_DEFLATE, (uint32_t)res.used, s, d->n, cont.p, cont.n, rec.p, rec.n, err, errlen);
                if (r > 0) r = sr_put(b, K_DEFLATE, (uint32_t)res.used, d->n, cont.p, cont.n, rec.p, rec.n, err, errlen) == VG_OK ? 1 : -1;
            }
        }
        if (r == 0) {
            /* kept: the guest bytes as zlib gives them, padded with zeros to the cluster */
            unsigned char *g = calloc(1, (size_t)Q.csize);
            z_stream z;
            memset(&z, 0, sizeof z);
            if (g && inflateInit2(&z, -12) == Z_OK) {
                z.next_in = s; z.avail_in = (uInt)d->n; z.next_out = g; z.avail_out = (uInt)Q.csize;
                inflate(&z, Z_FINISH);
                inflateEnd(&z);
            }
            r = g && sr_keep(b, s, d->n, g, Q.csize, err, errlen) == VG_OK ? 1 : -1;
            free(g);
        }
        free(cont.p); free(rec.p);
        if (r < 0) goto out;
        pos = d->at + d->n; i++;
    }
    if (pos < c->size && put_meta(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto out;
    if (sr_check(b, sr_build_count(b), K_ZERO, 0, zeros, 0, zeros, ZERO_RUN, NULL, 0, err, errlen) != 1 ||
        sr_put(b, K_ZERO, 0, 0, zeros, ZERO_RUN, NULL, 0, err, errlen) != VG_OK) {
        if (!*err) sr_seterr(err, errlen, WHO ": the zero run");
        goto out;
    }
    rc = sr_finish(b, c->size, err, errlen);
out:
    sr_build_free(b);
    vgz_search_free(zs);
    free(s); free(zeros);
    qimg_free(&Q);
    return rc;
}

/* ---- list ---------------------------------------------------------------------------------------------------------- */

static int qcow2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    qimg Q;
    if (read_qcow2(c, &Q, err, errlen) != VG_OK) return VG_ERR;
    /* each data cluster's place in the content: the content is the clusters in place order */
    uint64_t *cat = malloc((Q.nd ? Q.nd : 1) * sizeof *cat), cpos = 0;
    vg_extent *x = NULL;
    size_t nx = 0, capx = 0;
    int rc = VG_ERR;
    if (!cat) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    for (size_t i = 0; i < Q.nd; ++i) { cat[i] = cpos; cpos += Q.d[i].comp ? Q.csize : Q.d[i].n; }
    const uint64_t zat = cpos;
    for (uint64_t g = 0; g < Q.nclusters; ++g) {
        uint64_t want = Q.vsize - (g << Q.cbits) < Q.csize ? Q.vsize - (g << Q.cbits) : Q.csize;
        int64_t m = Q.map[g];
        uint64_t at = m >= 0 ? cat[m] : zat;
        if (nx) {
            uint64_t pe = x[nx - 1].at + x[nx - 1].n;
            /* a run of the content goes on: the next cluster's bytes, or zeros while the zero run lasts */
            if ((m >= 0 && pe == at) || (m < 0 && pe >= zat && pe + want <= zat + ZERO_RUN)) { x[nx - 1].n += want; continue; }
        }
        if (nx == capx) {
            capx = capx ? capx * 2 : 1024;
            vg_extent *q = realloc(x, capx * sizeof *q);
            if (!q) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
            x = q;
        }
        x[nx].at = at; x[nx].n = want; nx++;
    }
    if (nx > VG_MAX_EXTENTS) { sr_seterr(err, errlen, WHO ": more than %u extents", VG_MAX_EXTENTS); goto out; }
    vg_member M = { "disk.img", Q.vsize, VG_FILE, VG_IN_CONTENT, NULL, nx, x };
    rc = fn(user, &M) == VG_ERR ? VG_ERR : VG_OK;
out:
    free(cat); free(x);
    qimg_free(&Q);
    return rc;
}

static int qcow2_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 104 || sr_rd(c, 0, h, 8) != VG_OK || memcmp(h, "QFI\xfb", 4) != 0) return 0;
    uint32_t v = be32(h + 4);
    return v == 2 || v == 3;
}

static uint64_t qcow2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *qcow2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int qcow2_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void qcow2_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t qcow2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_qcow2 = {
    VG_PLUGIN_ABI, "QCOW2", 1,
    "QEMU copy-on-write disk images (QCOW2 versions 2 and 3, zlib-compressed clusters too): the guest disk as one "
    "member, disk.img, its data clusters the content",
    qcow2_recognise, qcow2_list, qcow2_decode, qcow2_encoded_size, qcow2_encoder_open, qcow2_encode, qcow2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = qcow2_record_kept
};

/* ---- record_kept (vgplugin.h): a K_DEFLATE cluster's deflate unit is kept unless a family unit; K_ZRAW (the image's
 * own tables and header, zlib-compressed by us: layout) and K_ZERO are exact ---- */
static uint64_t qcow2_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{ (void)head; (void)head_n; return s->kind == K_DEFLATE ? sr_unit_kept(s, record, 0, 0) : 0; }
static uint64_t qcow2_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, qcow2_kept_seg); }
