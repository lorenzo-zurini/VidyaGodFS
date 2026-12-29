/* rfa.c - the RFA format plugin, versions 1, 2 and 3 (vgplugin.h): the .rfa archives of DICE's Refractor engine (Battlefield
 * 1942 and its expansions, Battlefield Vietnam). Segments, record and listing: segrec.h. It reads no side inputs.
 *
 * THE FORMAT. The directory's offset (32-bit), a flag word (1: the files are compressed, 0: stored), then the files' data
 * (in the archives met, after 148 more bytes of the archive's own), then at that offset the directory: a file count
 * (32-bit) and per file its name's length, its name ('/'-separated), its stored size, its decoded size, its offset, and
 * three words of its own (32-bit each); then 4 more bytes. A compressed file's data is a SEGMENT TABLE (a count, then
 * per segment its stored size, its decoded size and its offset after the table, 32-bit each) then the segments back to
 * back, each an LZO1X stream of at most 32 KiB decoded, on its own (no match reaches into the segment before it).
 *
 * PIECES: the files' ranges (two files naming the same range share it), not overlapping, after the first 8 bytes and
 * before the directory. Everything else is kept RAW: the header, gaps, each segment table, the directory.
 * CONTENT: each piece's decoded bytes, in container order. MEMBERS: every file, at its piece's decoded bytes.
 * SEGMENTS: a stored file is SR_STORED; a compressed file's table is RAW and each LZO1X segment is of kind LZO: its ops
 * (lztok.h: no LZO compressor is needed, none is vendored: LZO is GPL). A segment that is not an LZO1X stream decoding to
 * its stated size is SR_STORED when its sizes are equal (stored as it is), else the archive is refused.
 * VERSION 2 keeps an LZO1X segment as kind LZM instead: the LZ model's body (lzmodel.h: what a predictor run over the
 * segment's decoded bytes does not guess, a few percent of the ops), its ops when the model does not make it or they
 * are smaller (kind LZO). Its trailer's magic is VGRFARC2; each version refuses the other's records, and version 1 is unchanged.
 *
 * VERSION 3 (arc-lzo8, 12-28; the no fallback ruling). RECORD LAYOUT RFA/3 (trailer magic "VGRFARC3"): SR_RAW,
 * SR_STORED and two coded kinds with NO record bytes: K3_L8N (3): an LZO1X segment as lzo1x_999 at level 8 makes it with
 * no optimize pass (lzo999's exact V8N: DICE's tools called LZO's default lzo1x_999_compress; found with LZO's releases
 * run as black boxes, lzo999.h); K3_L8 (4): level 8 + lzo1x_optimize (lzo999 V8; none met, kept for a file packed so).
 * Versions 1 and 2's exact paths are carried: raw parts (header, gaps, segment tables, directory), stored files of a
 * stored archive, and a segment kept as it is when its two sizes are equal and it is not an LZO1X stream of them. Their
 * ops and model are gone: an LZO1X segment neither level 8 encoder makes exactly REFUSES the archive (a gap: the decode
 * counts them all and names the count). Its encoder refuses a record holding an SR_KEEP segment. Versions 1 and 2 are
 * unchanged and read only their own layouts; version 3 reads only RFA/3.
 *
 * Seeking: a segment is made again whole from its decoded bytes (at most 32 KiB in the archives met).
 *
 * Bounds: a directory of at most 256 MiB, a segment of at most 1 MiB stored and decoded.
 */
#include "lzmodel.h"
#include "lzo999.h"
#include "lztok.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define DIR_MAX (256u << 20)
#define SEG_MAX (1u << 20)
enum { K_LZO = SR_CODED, K_LZM = SR_CODED + 1 };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct rfile { uint32_t name_at, name_n; uint64_t cs, us, off; uint32_t piece; } rfile;
typedef struct rpiece { uint64_t off, cs, us, content_at; } rpiece;

typedef struct rarc {
    uint64_t dir_at;
    uint32_t flag;
    unsigned char *dir;
    size_t dir_n;
    rfile *f;
    size_t nf;
    rpiece *p;
    size_t np;
} rarc;

static void rfree(rarc *a) { free(a->dir); free(a->f); free(a->p); memset(a, 0, sizeof *a); }

static int head_ok(const vg_reader *c, uint64_t *dir_at, uint32_t *flag, uint32_t *count)
{
    unsigned char h[8];
    if (c->size < 12 || sr_rd(c, 0, h, 8) != VG_OK) return 0;
    uint64_t d = rd32(h);
    uint32_t f = rd32(h + 4);
    if (d < 8 || d > c->size - 4 || f > 1 || sr_rd(c, d, h, 4) != VG_OK) return 0;
    uint32_t n = rd32(h);
    if (n > (c->size - d - 4) / 28 || c->size - d > DIR_MAX) return 0;
    *dir_at = d; *flag = f; *count = n;
    return 1;
}

static void sort_ix(uint32_t *ix, uint32_t *tmp, size_t n, const rfile *e)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_ix(ix, tmp, h, e);
    sort_ix(ix + h, tmp, n - h, e);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) {
        const rfile *a = &e[ix[i]], *b = &e[ix[j]];
        int le = a->off != b->off ? a->off < b->off : a->cs != b->cs ? a->cs < b->cs : ix[i] < ix[j];
        tmp[k++] = le ? ix[i++] : ix[j++];
    }
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

static int ropen(rarc *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    uint32_t n;
    if (!head_ok(c, &a->dir_at, &a->flag, &n)) { sr_seterr(err, errlen, "rfa: not a Refractor archive (its directory does not fit it)"); return VG_ERR; }
    a->dir_n = (size_t)(c->size - a->dir_at);
    a->dir = malloc(a->dir_n);
    a->f = calloc(n ? n : 1, sizeof *a->f);
    a->p = calloc(n ? n : 1, sizeof *a->p);
    if (!a->dir || !a->f || !a->p) { rfree(a); sr_seterr(err, errlen, "rfa: out of memory"); return VG_ERR; }
    if (sr_rd(c, a->dir_at, a->dir, a->dir_n) != VG_OK) { rfree(a); sr_seterr(err, errlen, "rfa: the directory does not read"); return VG_ERR; }
    size_t p = 4;
    for (uint32_t i = 0; i < n; ++i) {
        if (a->dir_n - p < 4) goto bad;
        uint32_t L = rd32(a->dir + p);
        if (L > VG_MAX_PATH || L > a->dir_n - p - 4 || a->dir_n - p - 4 - L < 24) goto bad;
        rfile *f = &a->f[i];
        f->name_at = (uint32_t)(p + 4);
        f->name_n = L;
        p += 4 + L;
        f->cs = rd32(a->dir + p); f->us = rd32(a->dir + p + 4); f->off = rd32(a->dir + p + 8);
        p += 24;
        if (a->flag == 0 && f->cs != f->us) { rfree(a); sr_seterr(err, errlen, "rfa: a stored file states another decoded size"); return VG_ERR; }
    }
    a->nf = n;
    uint32_t *ix = malloc((n ? n : 1) * sizeof *ix), *tmp = malloc((n ? n : 1) * sizeof *tmp);
    if (!ix || !tmp) { free(ix); free(tmp); rfree(a); sr_seterr(err, errlen, "rfa: out of memory"); return VG_ERR; }
    size_t m = 0;
    for (uint32_t i = 0; i < n; ++i) {
        a->f[i].piece = UINT32_MAX;
        if (a->f[i].cs) ix[m++] = i;
        else if (a->f[i].us) { free(ix); free(tmp); rfree(a); sr_seterr(err, errlen, "rfa: a file of no stored bytes states decoded ones"); return VG_ERR; }
    }
    sort_ix(ix, tmp, m, a->f);
    free(tmp);
    uint64_t end = 8, cat = 0;
    for (size_t k = 0; k < m; ++k) {
        rfile *f = &a->f[ix[k]];
        if (a->np && f->off == a->p[a->np - 1].off && f->cs == a->p[a->np - 1].cs) {
            if (f->us != a->p[a->np - 1].us) { free(ix); rfree(a); sr_seterr(err, errlen, "rfa: two files share bytes but not their decoded size"); return VG_ERR; }
            f->piece = (uint32_t)(a->np - 1);
            continue;
        }
        if (f->off < end || f->off > a->dir_at || f->cs > a->dir_at - f->off) {
            sr_seterr(err, errlen, "rfa: a file's data at %llu overlaps another's, the header or the directory", (unsigned long long)f->off); free(ix); rfree(a); return VG_ERR;
        }
        rpiece *q = &a->p[a->np];
        q->off = f->off; q->cs = f->cs; q->us = f->us; q->content_at = cat;
        f->piece = (uint32_t)a->np++;
        cat += f->us;
        end = f->off + f->cs;
    }
    free(ix);
    return VG_OK;
bad:
    sr_seterr(err, errlen, "rfa: the directory does not read at its byte %zu", p);
    rfree(a);
    return VG_ERR;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if ((s->kind != K_LZO && s->kind != K_LZM) || s->arg != 0 || s->r_n > s->n || s->n > SEG_MAX || s->c_n > SEG_MAX) {
        sr_seterr(err, errlen, "rfa: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    if (s->kind == K_LZM) {
        char e2[160];
        if (lzm_build(state, LZM_LZO1X, rec, (size_t)s->r_n, content, 0, s->c_n, out, (size_t)s->n, e2, sizeof e2)) {
            sr_seterr(err, errlen, "rfa: an LZO1X segment's model does not make it (%s)", e2);
            return VG_ERR;
        }
        return VG_OK;
    }
    if (lzt_lzo1x_build(rec, (size_t)s->r_n, content, s->c_n, out, (size_t)s->n)) { sr_seterr(err, errlen, "rfa: an LZO1X segment's ops do not make it"); return VG_ERR; }
    return VG_OK;
}

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head; (void)head_n;
    lzm_ctx *x = lzm_ctx_new();
    if (!x) sr_seterr(err, errlen, "rfa: out of memory");
    return x;
}

static void g_free(void *state) { lzm_ctx_free(state); }

static const sr_plugin SP = { "rfa", { 'V', 'G', 'R', 'F', 'A', 'R', 'C', '1' }, 1, gen, NULL, NULL, g_check };
static const sr_plugin SP2 = { "rfa", { 'V', 'G', 'R', 'F', 'A', 'R', 'C', '2' }, 2, gen, g_new, g_free, g_check };

/* version 3 (arc-lzo8): lzo999 level 8, without (K3_L8N) or with (K3_L8) the optimize pass; no record bytes */
enum { K3_L8N = SR_CODED, K3_L8 = SR_CODED + 1 };
typedef struct g3 { lzo999 *l8n, *l8; } g3;

static int g3_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = (s->kind == K3_L8N || s->kind == K3_L8) && s->arg == 0 && s->r_n == 0 && s->n <= SR_MAX_SEG && s->c_n <= SEG_MAX && s->n <= SEG_MAX;
    if (!ok) sr_seterr(err, errlen, "rfa: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i; (void)rec;
    g3 *g = state;
    if (lzo999_build(s->kind == K3_L8 ? g->l8 : g->l8n, content, (size_t)s->c_n, NULL, 0, out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "rfa: an LZO1X segment is not made again by lzo999 (%s)", s->kind == K3_L8 ? "level 8" : "level 8, no optimize");
        return VG_ERR;
    }
    return VG_OK;
}

static void g3_free(void *state)
{
    g3 *g = state;
    if (g) { lzo999_free(g->l8n); lzo999_free(g->l8); free(g); }
}

static void *g3_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "rfa: the record's head does not read"); return NULL; }
    g3 *g = calloc(1, sizeof *g);
    if (g) { g->l8n = lzo999_new(); g->l8 = lzo999_new(); }
    if (!g || !g->l8n || !g->l8 || lzo999_variant(g->l8n, LZO999_1X, LZO999_V8N) || lzo999_variant(g->l8, LZO999_1X, LZO999_V8)) {
        g3_free(g); sr_seterr(err, errlen, "rfa: out of memory"); return NULL;
    }
    return g;
}

static const sr_plugin SP3 = { "rfa", { 'V', 'G', 'R', 'F', 'A', 'R', 'C', '3' }, 3, gen3, g3_new, g3_free, g3_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

/* The header, and the directory's first file as list reads it: its name (no control byte) and its sizes and offset as
 * list checks every file's (a stored file's two sizes equal, no decoded bytes without stored ones, its data after the
 * header and before the directory). A file whose first entry list would refuse is not recognised: data that only
 * looks like a header (12-14: UE4 NavCollision exports of Little Nightmares, a directory offset of 36 and one file
 * named "#" whose sizes are past the file) is no archive, never reported refused. A directory of no files is not
 * recognised either (12-22: a 98-byte image read as one). What list and decode do is unchanged. */
static int rfa_recognise(const vg_reader *c)
{
    uint64_t d;
    uint32_t f, n;
    if (!head_ok(c, &d, &f, &n)) return 0;
    if (n == 0) return 0;   /* (arc-classic-b, 12-22: no files is no signature; a 98-byte image passed as one) */
    unsigned char h[4 + VG_MAX_PATH + 24];
    size_t k = c->size - d - 4 < sizeof h ? (size_t)(c->size - d - 4) : sizeof h;
    if (k < 8 || sr_rd(c, d + 4, h, k) != VG_OK) return 0;
    uint32_t L = rd32(h);
    if (L == 0 || L > VG_MAX_PATH || L > c->size - d - 8) return 0;
    for (size_t i = 4; i < k && i < 4 + L; ++i) if (h[i] < 0x20) return 0;
    if (k < 4 + (size_t)L + 24) return 0;                /* (list: an entry is its name and 24 bytes) */
    uint64_t cs = rd32(h + 4 + L), us = rd32(h + 8 + L), off = rd32(h + 12 + L);
    if (f == 0 && cs != us) return 0;
    if (cs == 0) return us == 0;
    return off >= 8 && off <= d && cs <= d - off;
}

static int rfa_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rarc a;
    if (ropen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "rfa: out of memory"); goto done; }
    for (size_t i = 0; i < a.nf; ++i) {
        const rfile *f = &a.f[i];
        uint64_t at = f->piece == UINT32_MAX ? 0 : a.p[f->piece].content_at;
        if (sr_list_add(l, a.dir + f->name_at, f->name_n, at, f->us, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    rfree(&a);
    return rc;
}

static int rfa_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    rarc a;
    if (ropen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nlzo = 0, nlzm = 0, nraw = 0, nstored = 0, mbytes = 0;
    unsigned char *src = NULL, *dec = NULL, *ops = NULL;
    size_t cap = 0;
    lzm_memory mem;
    memset(&mem, 0, sizeof mem);
    mem.trust = 1;   /* each body is checked as its segment (sr_check) */
    sr_build *b = sr_build_new(v2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    dec = malloc(SEG_MAX);
    ops = malloc(SEG_MAX);
    if (!dec || !ops) { sr_seterr(err, errlen, "rfa: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < a.np; ++i) {
        const rpiece *q = &a.p[i];
        if (sr_raw(b, c, pos, q->off - pos, err, errlen) != VG_OK) goto done;
        pos = q->off + q->cs;
        if (a.flag == 0) {
            if (sr_stored(b, c, q->off, q->cs, err, errlen) != VG_OK) goto done;
            ++nstored;
            continue;
        }
        if (q->cs > cap) {
            free(src);
            cap = (size_t)q->cs;
            src = malloc(cap);
            if (!src) { cap = 0; sr_seterr(err, errlen, "rfa: out of memory"); goto done; }
        }
        if (sr_rd(c, q->off, src, (size_t)q->cs) != VG_OK) { sr_seterr(err, errlen, "rfa: the archive does not read"); goto done; }
        if (q->cs < 4) { sr_seterr(err, errlen, "rfa: the file at %llu has no room for its segment table", (unsigned long long)q->off); goto done; }
        uint64_t ns = rd32(src), table = 4 + 12 * ns;
        if (table > q->cs) { sr_seterr(err, errlen, "rfa: the file at %llu has no room for its segment table", (unsigned long long)q->off); goto done; }
        if (sr_raw(b, c, q->off, table, err, errlen) != VG_OK) goto done;
        uint64_t at = table, made = 0;
        for (uint64_t k = 0; k < ns; ++k) {
            const unsigned char *t = src + 4 + 12 * k;
            uint64_t scs = rd32(t), sus = rd32(t + 4), so = rd32(t + 8);
            if (so != at - table || scs > q->cs - at || sus > q->us - made || scs > SEG_MAX || sus > SEG_MAX) {
                sr_seterr(err, errlen, "rfa: the file at %llu's segments do not fit it", (unsigned long long)q->off); goto done;
            }
            size_t on = 0, used = 0;
            uint64_t got = 0;
            char e2[256];
            int lzo = lzt_lzo1x_split(src + at, (size_t)scs, dec, 0, sus, ops, &on, &got, &used, e2, sizeof e2) == 0 && got == sus && used == scs;
            int r = 0;
            if (lzo && v2) {
                /* the model's body, when it makes the ops (checked again as the segment) */
                unsigned char *body = NULL;
                size_t nb = 0;
                int m = lzm_make(sr_build_state(b), LZM_LZO1X, ops, on, dec, 0, sus, &mem, &body, &nb, e2, sizeof e2);
                if (m < 0) { sr_seterr(err, errlen, "rfa: out of memory"); goto done; }
                if (m && nb < on) {
                    r = sr_check(b, sr_build_count(b), K_LZM, 0, src + at, scs, dec, sus, body, nb, err, errlen);
                    if (r > 0 && sr_put(b, K_LZM, 0, scs, dec, sus, body, nb, err, errlen) != VG_OK) r = -1;
                    if (r > 0) { ++nlzm; mbytes += nb; }
                }
                free(body);
                if (r < 0) goto done;
            }
            if (lzo && !r) {
                r = sr_check(b, sr_build_count(b), K_LZO, 0, src + at, scs, dec, sus, ops, on, err, errlen);
                if (r < 0) goto done;
                if (r && sr_put(b, K_LZO, 0, scs, dec, sus, ops, on, err, errlen) != VG_OK) goto done;
                if (r) ++nlzo;
            }
            if (r) {
            } else if (scs == sus) {
                if (sr_stored(b, c, q->off + at, scs, err, errlen) != VG_OK) goto done;
                ++nraw;
            } else {
                sr_seterr(err, errlen, "rfa: a segment of the file at %llu does not decode: %s", (unsigned long long)q->off, e2); goto done;
            }
            at += scs;
            made += sus;
        }
        if (at != q->cs || made != q->us) { sr_seterr(err, errlen, "rfa: the file at %llu's segments do not add up to its sizes", (unsigned long long)q->off); goto done; }
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK && v2)
        sr_seterr(err, errlen, "rfa: %llu LZO1X segments by the model (%llu bytes), %llu by ops, %llu segments stored, %llu files stored",
                  (unsigned long long)nlzm, (unsigned long long)mbytes, (unsigned long long)nlzo, (unsigned long long)nraw,
                  (unsigned long long)nstored);
    else if (rc == VG_OK)
        sr_seterr(err, errlen, "rfa: %llu LZO1X segments by ops, %llu segments stored, %llu files stored", (unsigned long long)nlzo,
                  (unsigned long long)nraw, (unsigned long long)nstored);
done:
    sr_build_free(b);
    free(src); free(dec); free(ops);
    rfree(&a);
    return rc;
}

/* version 3: every LZO1X segment by lzo999 level 8 (no optimize, then with it), or the archive is refused; the gaps are
 * all counted first (nothing is written once one is found) */
static int rfa3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    rarc a;
    if (ropen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t n8n = 0, n8 = 0, nraw = 0, nstored = 0, nlzo = 0, ngap = 0, gapbytes = 0;
    unsigned char *src = NULL, *dec = NULL, *ops = NULL;
    size_t cap = 0;
    sr_build *b = sr_build_new(&SP3, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    dec = malloc(SEG_MAX);
    ops = malloc(SEG_MAX);
    if (!dec || !ops) { sr_seterr(err, errlen, "rfa: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < a.np; ++i) {
        const rpiece *q = &a.p[i];
        if (!ngap && sr_raw(b, c, pos, q->off - pos, err, errlen) != VG_OK) goto done;
        pos = q->off + q->cs;
        if (a.flag == 0) {
            if (!ngap && sr_stored(b, c, q->off, q->cs, err, errlen) != VG_OK) goto done;
            ++nstored;
            continue;
        }
        if (q->cs > cap) {
            free(src);
            cap = (size_t)q->cs;
            src = malloc(cap);
            if (!src) { cap = 0; sr_seterr(err, errlen, "rfa: out of memory"); goto done; }
        }
        if (sr_rd(c, q->off, src, (size_t)q->cs) != VG_OK) { sr_seterr(err, errlen, "rfa: the archive does not read"); goto done; }
        if (q->cs < 4) { sr_seterr(err, errlen, "rfa: the file at %llu has no room for its segment table", (unsigned long long)q->off); goto done; }
        uint64_t ns = rd32(src), table = 4 + 12 * ns;
        if (table > q->cs) { sr_seterr(err, errlen, "rfa: the file at %llu has no room for its segment table", (unsigned long long)q->off); goto done; }
        if (!ngap && sr_raw(b, c, q->off, table, err, errlen) != VG_OK) goto done;
        uint64_t at = table, made = 0;
        for (uint64_t k = 0; k < ns; ++k) {
            const unsigned char *t = src + 4 + 12 * k;
            uint64_t scs = rd32(t), sus = rd32(t + 4), so = rd32(t + 8);
            if (so != at - table || scs > q->cs - at || sus > q->us - made || scs > SEG_MAX || sus > SEG_MAX) {
                sr_seterr(err, errlen, "rfa: the file at %llu's segments do not fit it", (unsigned long long)q->off); goto done;
            }
            size_t on = 0, used = 0;
            uint64_t got = 0;
            char e2[256];
            int lzo = lzt_lzo1x_split(src + at, (size_t)scs, dec, 0, sus, ops, &on, &got, &used, e2, sizeof e2) == 0 && got == sus && used == scs;
            if (lzo) {
                ++nlzo;
                uint32_t kind = K3_L8N;
                int r = sr_check(b, sr_build_count(b), K3_L8N, 0, src + at, scs, dec, sus, NULL, 0, err, errlen);
                if (r == 0) { kind = K3_L8; r = sr_check(b, sr_build_count(b), K3_L8, 0, src + at, scs, dec, sus, NULL, 0, err, errlen); }
                if (r < 0) goto done;
                if (!r) { ++ngap; gapbytes += scs; }   /* (counted, then refused: no stream is kept) */
                else {
                    if (!ngap && sr_put(b, kind, 0, scs, dec, sus, NULL, 0, err, errlen) != VG_OK) goto done;
                    if (kind == K3_L8N) ++n8n; else ++n8;
                }
            } else if (scs == sus) {
                if (!ngap && sr_stored(b, c, q->off + at, scs, err, errlen) != VG_OK) goto done;
                ++nraw;
            } else {
                sr_seterr(err, errlen, "rfa: a segment of the file at %llu does not decode: %s", (unsigned long long)q->off, e2); goto done;
            }
            at += scs;
            made += sus;
        }
        if (at != q->cs || made != q->us) { sr_seterr(err, errlen, "rfa: the file at %llu's segments do not add up to its sizes", (unsigned long long)q->off); goto done; }
    }
    if (ngap) {
        sr_seterr(err, errlen, "rfa: %llu of %llu LZO1X segments (%llu bytes) are made exactly by no encoder of version 3 (gaps: neither lzo999 level 8 "
                  "without nor with optimize); %llu by level 8 without optimize, %llu with it", (unsigned long long)ngap, (unsigned long long)nlzo,
                  (unsigned long long)gapbytes, (unsigned long long)n8n, (unsigned long long)n8);
        goto done;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "rfa: %llu LZO1X segments by lzo999 level 8 without optimize, %llu with it, %llu segments stored, %llu files stored",
                  (unsigned long long)n8n, (unsigned long long)n8, (unsigned long long)nraw, (unsigned long long)nstored);
done:
    sr_build_free(b);
    free(src); free(dec); free(ops);
    rfree(&a);
    return rc;
}

static uint64_t rfa3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP3, content, record, err, errlen); }
static void *rfa3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP3, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "rfa: an RFA/3 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}

static int rfa_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rfa_decode_v(c, 0, content, record, err, errlen); }
static int rfa2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rfa_decode_v(c, 1, content, record, err, errlen); }
static uint64_t rfa_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *rfa_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static uint64_t rfa2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *rfa2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP2, content, record, err, errlen); }
static int rfa_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void rfa_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t rfa_record_kept(const vg_reader *record);
static uint64_t rfa2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_rfa = {
    VG_PLUGIN_ABI, "RFA", 1,
    "Refractor archive (Battlefield 1942, Vietnam): LZO1X segments kept as their ops (no LZO compressor: GPL)",
    rfa_recognise, rfa_list, rfa_decode, rfa_encoded_size, rfa_encoder_open, rfa_encode, rfa_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rfa_record_kept
};

const vg_plugin vg_plugin_rfa2 = {
    VG_PLUGIN_ABI, "RFA", 2,
    "Refractor archive (Battlefield 1942, Vietnam): LZO1X segments by the LZ model (lzmodel.h), else their ops",
    rfa_recognise, rfa_list, rfa2_decode, rfa2_encoded_size, rfa2_encoder_open, rfa_encode, rfa_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rfa2_record_kept
};

/* ---- record_kept (vgplugin.h): LZO keeps a segment's ops, LZM the model's body; SR_KEEP its bytes ---- */
static uint64_t rfa_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, NULL); }
static uint64_t rfa2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, NULL); }

/* ---- arc-lzo8 (12-28): exact encoders only, no fallback ---- */
static uint64_t rfa3_record_kept(const vg_reader *record)
{
    return sr_record_kept(&SP3, record, 1u << (K3_L8N - SR_CODED) | 1u << (K3_L8 - SR_CODED), NULL);   /* (both kinds exact, no record bytes) */
}

const vg_plugin vg_plugin_rfa3 = {
    VG_PLUGIN_ABI, "RFA", 3,
    "Refractor archive (Battlefield 1942, Vietnam): LZO1X segments made exactly as lzo1x_999 level 8 makes them (lzo999 V8N, clean room); "
    "no fallback; record RFA/3",
    rfa_recognise, rfa_list, rfa3_decode, rfa3_encoded_size, rfa3_encoder_open, rfa_encode, rfa_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rfa3_record_kept
};
