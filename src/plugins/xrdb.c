/* xrdb.c - the XRDB format plugin, versions 1 and 2 (vgplugin.h): the archives of GSC Game World's X-Ray engine
 * (S.T.A.L.K.E.R.: Shadow of Chernobyl's gamedata.db0 ... .dbp, Clear Sky's and Call of Pripyat's resources.db0 ... and
 * localization .db files, and the mods built with their tools, Anomaly's db/<kind>/<name>.db0 ...). Segments, record
 * and listing: segrec.h. It reads no side inputs.
 *
 * THE FORMAT (little-endian). A chunked file: chunks back to back to its end, each a 32-bit id, a 32-bit size and that
 * many bytes. The id's top bit (0x80000000) marks a compressed chunk. Chunk 0x29A (Clear Sky on: absent in Shadow of
 * Chernobyl) is the header, an ini text ([header], entry_point, ...). Chunk 0 holds the files' data. Chunk 1, compressed
 * (0x80000001), is the file list: a 32-bit decoded size, then X-Ray's LZHUF (lzhuf.h: lzhuf_xray, a lookahead of 60, the
 * counts halved at 0x4000); in Shadow of Chernobyl the compressed bytes are first masked by X-Ray's trivial encryptor
 * (a byte alphabet shuffled by a linear congruential generator from a table seed, each byte then XORed with the same
 * generator's next value from an encrypt seed; the keys the game ships: "worldwide" 1024 iterations, 6011979, 24031979;
 * "russian" 2048, 20091958, 20031955). The decoded list is one entry per file or folder: a 16-bit length L, then L
 * bytes: the decoded size, the stored size and a CRC-32 of the decoded bytes (32-bit each), the name (L - 16 bytes,
 * '\' between folders, a folder's ending with '\'), and the data's offset in the archive. A file is compressed when its
 * two sizes differ: then its data is one LZO1X stream (xrCompress: LZO's lzo1x_999 at level 9, then lzo1x_optimize;
 * proven against liblzo2 used as a scratch oracle). Files may share one range.
 *
 * PIECES: the files' data ranges (two files naming the very same range share one), not overlapping, inside chunk 0.
 * Everything else (the chunk heads, the header, the file list as the archive keeps it, any gap) is kept RAW: the list
 * holds the names, which only it has, and LZHUF has already made it about a third of its size.
 * CONTENT: each piece's decoded bytes, in container order. MEMBERS: every file at its piece's decoded bytes, named by
 * its path ('\' read as '/'); a file of no bytes has none; folders come from the paths.
 *
 * RECORD LAYOUT XRDB/1 (segrec.h: blobs, table, head, trailer magic "VGXRDB01"; no head). Segment kinds:
 *   SR_RAW, SR_STORED (a stored file), SR_KEEP (a compressed file whose stream neither coding below makes again);
 *   K_LZM (3): an LZO1X file by the LZ model: its record is the model's body (lzmodel.h, LZM_LZO1X);
 *   K_LZO (4): an LZO1X file by its ops: its record is the stream's ops (lztok.h).
 * arg is 0 for every kind.
 *
 * RECORD LAYOUT XRDB/2 (version 2; trailer magic "VGXRDB02"): XRDB/1's kinds and K_L9 (5): an LZO1X file made by
 * lzo999.h (lzo1x_999 + optimize, clean room): its record is lzo999's corrections; arg the predictor's version (1).
 * Decode takes K_L9 where lzo999 makes the stream again, else what version 1 takes. Version 1 is unchanged.
 *
 * VERSION 3 (arc-lzoexact, 12-28; the no fallback ruling). RECORD LAYOUT XRDB/3 (trailer magic "VGXRDB03"): SR_RAW,
 * SR_STORED and two coded kinds with NO record bytes: K3_L8 (3): an LZO1X file as lzo1x_999 at level 8 + optimize makes
 * it (lzo999's exact V8 variant: Anomaly's xrCompress used LZO's default level 8, found with LZO's releases run as
 * black boxes, lzo999.h); K3_L9Z (4): one lzo999's version 2 predictor (V9) makes with no correction (version 2's
 * exact path, inherited); K3_L8N (5): level 8 with no optimize pass (lzo999 V8N: files packed without lzo1x_optimize). Version 2's stored files and raw parts are kept as they were; its corrections, model, ops and
 * kept streams are gone: an LZO1X file neither encoder makes exactly REFUSES the archive (a gap: the decode counts them
 * all and names the count). Its encoder refuses a record holding an SR_KEEP segment. Versions 1 and 2 are unchanged and
 * read only their own layouts; version 3 reads only XRDB/3.
 *
 * Recognised: the chunks adding up with one chunk 0 and one file list chunk, and the file list read as the listing reads
 * it (arc-recognise, 12-22: the chunk walk alone took X-Ray's level files, chunk files with a chunk 1 of their own).
 *
 * Bounds: a file list of at most 256 MiB decoded and 64 MiB stored; a compressed file of at most SR_MAX_SEG bytes stored
 * and decoded (a larger one refuses the archive).
 */
#include "lzhuf.h"
#include "lzmodel.h"
#include "lzo999.h"
#include "lztok.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define LIST_MAX (256u << 20)
#define LISTC_MAX (64u << 20)
#define MAX_CHUNKS 64u
enum { K_LZM = SR_CODED, K_LZO = SR_CODED + 1, K_L9 = SR_CODED + 2 };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- X-Ray's trivial encryptor (the keys the game ships) ------------------------------------------------------------- */

typedef struct xkey { uint32_t iterations, table_seed, encrypt_seed; } xkey;
static const xkey KEYS[2] = { { 1024, 6011979u, 24031979u }, { 2048, 20091958u, 20031955u } };

static uint32_t xr_random(uint32_t *seed, uint32_t range)
{
    *seed = 0x08088405u * *seed + 1u;
    return (uint32_t)(((uint64_t)*seed * range) >> 32);
}

static void xr_unmask(const xkey *k, const unsigned char *src, size_t n, unsigned char *dst)
{
    unsigned char a[256], back[256];
    for (unsigned i = 0; i < 256; ++i) a[i] = (unsigned char)i;
    uint32_t s = k->table_seed;
    for (uint32_t i = 0; i < k->iterations; ++i) {
        uint32_t j = xr_random(&s, 256), m = xr_random(&s, 256);
        while (j == m) m = xr_random(&s, 256);
        unsigned char t = a[j]; a[j] = a[m]; a[m] = t;
    }
    for (unsigned i = 0; i < 256; ++i) back[a[i]] = (unsigned char)i;
    s = k->encrypt_seed;
    for (size_t i = 0; i < n; ++i) dst[i] = back[src[i] ^ (unsigned char)(xr_random(&s, 256) & 0xFF)];
}

/* ---- the archive --------------------------------------------------------------------------------------------------- */

typedef struct xfile { uint32_t ent, name_n; uint64_t off, us, cs; uint32_t piece; } xfile;   /* ent: its name's place in list */
typedef struct xpiece { uint64_t off, cs, us, content_at; } xpiece;

typedef struct xarc {
    uint64_t data_at, data_n;      /* chunk 0's bytes */
    unsigned char *list;           /* the decoded file list */
    size_t list_n;
    xfile *f;
    size_t nf;
    xpiece *p;
    size_t np;
} xarc;

static void xfree(xarc *a) { free(a->list); free(a->f); free(a->p); memset(a, 0, sizeof *a); }

/* the chunk walk: chunk 0 and the file list chunk found once each, the chunks adding up to the file exactly */
static int walk(const vg_reader *c, uint64_t *d_at, uint64_t *d_n, uint64_t *l_at, uint64_t *l_n, uint32_t *l_id)
{
    uint64_t at = 0;
    int nd = 0, nl = 0;
    unsigned k = 0;
    while (at < c->size) {
        unsigned char h[8];
        if (c->size - at < 8 || ++k > MAX_CHUNKS || sr_rd(c, at, h, 8) != VG_OK) return 0;
        uint32_t id = rd32(h);
        uint64_t n = rd32(h + 4);
        if (n > c->size - at - 8) return 0;
        if (k == 1 && id != 0 && id != 0x29A) return 0;
        if (id == 0) { ++nd; *d_at = at + 8; *d_n = n; }
        else if ((id & 0x7FFFFFFFu) == 1) { ++nl; *l_at = at + 8; *l_n = n; *l_id = id; }
        at += 8 + n;
    }
    return nd == 1 && nl == 1;
}

/* the list's entries read: every one inside the list, a file's range inside chunk 0 (or of no bytes) */
static int parse_list(xarc *a, int count_only)
{
    size_t p = 0, nf = 0;
    while (p < a->list_n) {
        if (a->list_n - p < 2) return -1;
        size_t L = (size_t)a->list[p] | (size_t)a->list[p + 1] << 8;
        if (L < 16 || L > a->list_n - p - 2 || L - 16 > VG_MAX_PATH) return -1;
        const unsigned char *e = a->list + p + 2;
        uint64_t us = rd32(e), cs = rd32(e + 4), off = rd32(e + L - 4);
        size_t nn = L - 16;
        int folder = nn > 0 && e[12 + nn - 1] == '\\' && us == 0 && cs == 0;
        if (!folder) {
            if (cs && (off < a->data_at || off > a->data_at + a->data_n || cs > a->data_at + a->data_n - off)) return -1;
            if (!cs && us) return -1;
            if (!count_only) {
                xfile *f = &a->f[nf];
                f->ent = (uint32_t)(p + 2 + 12);
                f->name_n = (uint32_t)nn;
                f->us = us; f->cs = cs; f->off = off;
            }
            ++nf;
        }
        p += 2 + L;
    }
    if (count_only) a->nf = nf;
    return 0;
}

/* the decoded list from the list chunk: as it is (chunk 1), or LZHUF (0x80000001), unmasked first when it must be.
 * 1: a list read; 0: this way does not read */
static int try_list(xarc *a, const unsigned char *raw, size_t n, int compressed, const xkey *key, lzhuf *w)
{
    free(a->list);
    a->list = NULL;
    a->list_n = 0;
    if (!compressed) {
        a->list = malloc(n ? n : 1);
        if (!a->list) return -1;
        memcpy(a->list, raw, n);
        a->list_n = n;
    } else {
        if (n < 4) return 0;
        unsigned char *s = (unsigned char *)raw;
        unsigned char *un = NULL;
        if (key) {
            un = malloc(n);
            if (!un) return -1;
            xr_unmask(key, raw, n, un);
            s = un;
        }
        uint64_t dn = rd32(s);
        /* (LZHUF makes at most about 30 bytes of a bit: a size far beyond that is not this way's) */
        if (dn > LIST_MAX || dn > (uint64_t)(n - 4) * 8 * 30 + 64) { free(un); return 0; }
        a->list = malloc(dn ? (size_t)dn : 1);
        if (!a->list) { free(un); return -1; }
        size_t used = lzhuf_decode(w, &lzhuf_xray, s + 4, n - 4, a->list, (size_t)dn);
        free(un);
        if (used != n - 4) return 0;
        a->list_n = (size_t)dn;
    }
    return parse_list(a, 1) == 0 && a->nf ? 1 : 0;
}

static void sort_ix(uint32_t *ix, uint32_t *tmp, size_t n, const xfile *e)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_ix(ix, tmp, h, e);
    sort_ix(ix + h, tmp, n - h, e);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) {
        const xfile *x = &e[ix[i]], *y = &e[ix[j]];
        int le = x->off != y->off ? x->off < y->off : x->cs != y->cs ? x->cs < y->cs : ix[i] < ix[j];
        tmp[k++] = le ? ix[i++] : ix[j++];
    }
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

static int xopen(xarc *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    uint64_t l_at = 0, l_n = 0;
    uint32_t l_id = 0;
    if (!walk(c, &a->data_at, &a->data_n, &l_at, &l_n, &l_id)) { sr_seterr(err, errlen, "xrdb: not an X-Ray archive (its chunks do not add up, or no data and file list chunks)"); return VG_ERR; }
    if (l_n > LISTC_MAX) { sr_seterr(err, errlen, "xrdb: a file list of more than %u bytes", LISTC_MAX); return VG_ERR; }
    if (l_id != 1 && l_id != 0x80000001u) { sr_seterr(err, errlen, "xrdb: a file list chunk of flags %08x", l_id); return VG_ERR; }
    unsigned char *raw = malloc(l_n ? (size_t)l_n : 1);
    lzhuf *w = lzhuf_new();
    if (!raw || !w) { free(raw); lzhuf_free(w); sr_seterr(err, errlen, "xrdb: out of memory"); return VG_ERR; }
    int ok = 0;
    if (sr_rd(c, l_at, raw, (size_t)l_n) != VG_OK) { sr_seterr(err, errlen, "xrdb: the file list does not read"); goto fail; }
    const int comp = l_id == 0x80000001u;
    ok = try_list(a, raw, (size_t)l_n, comp, NULL, w);
    for (unsigned k = 0; comp && ok == 0 && k < 2; ++k) ok = try_list(a, raw, (size_t)l_n, comp, &KEYS[k], w);
    if (ok < 0) { sr_seterr(err, errlen, "xrdb: out of memory"); goto fail; }
    if (!ok) { sr_seterr(err, errlen, "xrdb: the file list does not read (LZHUF, plain or masked by a known key)"); goto fail; }
    free(raw); raw = NULL;
    lzhuf_free(w); w = NULL;
    if (a->nf > VG_MAX_MEMBERS) { sr_seterr(err, errlen, "xrdb: more than %u files", VG_MAX_MEMBERS); goto fail; }
    a->f = calloc(a->nf, sizeof *a->f);
    a->p = calloc(a->nf, sizeof *a->p);
    if (!a->f || !a->p) { sr_seterr(err, errlen, "xrdb: out of memory"); goto fail; }
    parse_list(a, 0);
    uint32_t *ix = malloc(a->nf * sizeof *ix), *tmp = malloc(a->nf * sizeof *tmp);
    if (!ix || !tmp) { free(ix); free(tmp); sr_seterr(err, errlen, "xrdb: out of memory"); goto fail; }
    size_t m = 0;
    for (size_t i = 0; i < a->nf; ++i) {
        a->f[i].piece = UINT32_MAX;
        if (a->f[i].cs) ix[m++] = (uint32_t)i;
    }
    sort_ix(ix, tmp, m, a->f);
    free(tmp);
    uint64_t end = a->data_at, cat = 0;
    for (size_t k = 0; k < m; ++k) {
        xfile *f = &a->f[ix[k]];
        if (a->np && f->off == a->p[a->np - 1].off && f->cs == a->p[a->np - 1].cs) {
            if (f->us != a->p[a->np - 1].us) { free(ix); sr_seterr(err, errlen, "xrdb: two files share bytes but not their decoded size"); goto fail; }
            f->piece = (uint32_t)(a->np - 1);
            continue;
        }
        if (f->off < end) { free(ix); sr_seterr(err, errlen, "xrdb: a file's data at %llu overlaps another's", (unsigned long long)f->off); goto fail; }
        if (f->cs != f->us && (f->cs > SR_MAX_SEG || f->us > SR_MAX_SEG)) { free(ix); sr_seterr(err, errlen, "xrdb: a compressed file of more than %u bytes", SR_MAX_SEG); goto fail; }
        xpiece *q = &a->p[a->np];
        q->off = f->off; q->cs = f->cs; q->us = f->us; q->content_at = cat;
        f->piece = (uint32_t)a->np++;
        cat += f->us;
        end = f->off + f->cs;
    }
    free(ix);
    return VG_OK;
fail:
    free(raw);
    lzhuf_free(w);
    xfree(a);
    return VG_ERR;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if ((s->kind != K_LZO && s->kind != K_LZM) || s->arg != 0 || s->r_n > s->n || s->n > SR_MAX_SEG || s->c_n > SR_MAX_SEG) {
        sr_seterr(err, errlen, "xrdb: a segment's sizes do not fit its kind");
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
            sr_seterr(err, errlen, "xrdb: an LZO1X file's model does not make it (%s)", e2);
            return VG_ERR;
        }
        return VG_OK;
    }
    if (lzt_lzo1x_build(rec, (size_t)s->r_n, content, s->c_n, out, (size_t)s->n)) { sr_seterr(err, errlen, "xrdb: an LZO1X file's ops do not make it"); return VG_ERR; }
    return VG_OK;
}

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "xrdb: the record's head does not read"); return NULL; }
    lzm_ctx *x = lzm_ctx_new();
    if (!x) sr_seterr(err, errlen, "xrdb: out of memory");
    return x;
}

static void g_free(void *state) { lzm_ctx_free(state); }

static const sr_plugin SP = { "xrdb", { 'V', 'G', 'X', 'R', 'D', 'B', '0', '1' }, 2, gen, g_new, g_free, g_check };

/* version 2: both work areas */
typedef struct g2 { lzm_ctx *m; lzo999 *l9; } g2;

static int g2_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_L9) {
        if (s->arg != 1 || s->n > SR_MAX_SEG || s->c_n > SR_MAX_SEG || s->r_n > SR_MAX_SEG) { sr_seterr(err, errlen, "xrdb: a segment's sizes do not fit its kind"); return VG_ERR; }
        return VG_OK;
    }
    return g_check(s, err, errlen);
}

static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    g2 *g = state;
    if (s->kind == K_L9) {
        if (lzo999_build(g->l9, content, (size_t)s->c_n, rec, (size_t)s->r_n, out, (size_t)s->n) != s->n) {
            sr_seterr(err, errlen, "xrdb: an LZO1X file is not made again by lzo999");
            return VG_ERR;
        }
        return VG_OK;
    }
    return gen(g->m, src, i, s, content, rec, out, err, errlen);
}

static void *g2_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "xrdb: the record's head does not read"); return NULL; }
    g2 *g = calloc(1, sizeof *g);
    if (g) { g->m = lzm_ctx_new(); g->l9 = lzo999_new(); }
    if (!g || !g->m || !g->l9) { if (g) { lzm_ctx_free(g->m); lzo999_free(g->l9); free(g); } sr_seterr(err, errlen, "xrdb: out of memory"); return NULL; }
    return g;
}

static void g2_free(void *state)
{
    g2 *g = state;
    if (g) { lzm_ctx_free(g->m); lzo999_free(g->l9); free(g); }
}

static const sr_plugin SP2 = { "xrdb", { 'V', 'G', 'X', 'R', 'D', 'B', '0', '2' }, 3, gen2, g2_new, g2_free, g2_check };

/* version 3: lzo999 V8 (exact) and V9 with no correction, no record bytes */
enum { K3_L8 = SR_CODED, K3_L9Z = SR_CODED + 1, K3_L8N = SR_CODED + 2 };
typedef struct g3 { lzo999 *l8, *l9, *l8n; } g3;

static int g3_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = (s->kind == K3_L8 || s->kind == K3_L9Z || s->kind == K3_L8N) && s->arg == 0 && s->r_n == 0 && s->n <= SR_MAX_SEG && s->c_n <= SR_MAX_SEG;
    if (!ok) sr_seterr(err, errlen, "xrdb: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i; (void)rec;
    g3 *g = state;
    lzo999 *w = s->kind == K3_L8 ? g->l8 : s->kind == K3_L8N ? g->l8n : g->l9;
    if (lzo999_build(w, content, (size_t)s->c_n, NULL, 0, out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "xrdb: an LZO1X file is not made again by lzo999 (%s)", s->kind == K3_L8 ? "level 8" : s->kind == K3_L8N ? "level 8, no optimize" : "version 2's predictor");
        return VG_ERR;
    }
    return VG_OK;
}

static void g3_free(void *state)
{
    g3 *g = state;
    if (g) { lzo999_free(g->l8); lzo999_free(g->l9); lzo999_free(g->l8n); free(g); }
}

static void *g3_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "xrdb: the record's head does not read"); return NULL; }
    g3 *g = calloc(1, sizeof *g);
    if (g) { g->l8 = lzo999_new(); g->l9 = lzo999_new(); g->l8n = lzo999_new(); }
    if (!g || !g->l8 || !g->l9 || !g->l8n || lzo999_variant(g->l8, LZO999_1X, LZO999_V8) || lzo999_variant(g->l8n, LZO999_1X, LZO999_V8N)) { g3_free(g); sr_seterr(err, errlen, "xrdb: out of memory"); return NULL; }
    return g;
}

static const sr_plugin SP3 = { "xrdb", { 'V', 'G', 'X', 'R', 'D', 'B', '0', '3' }, 3, gen3, g3_new, g3_free, g3_check };

static int xrdb3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xarc a;
    if (xopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nst = 0, n8 = 0, n9 = 0, n8n = 0, ngap = 0, nlzo = 0, gapbytes = 0;
    unsigned char *src = NULL, *dec = NULL, *ops = NULL;
    size_t scap = 0, dcap = 0;
    sr_build *b = sr_build_new(&SP3, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    uint64_t pos = 0;
    for (size_t i = 0; i < a.np; ++i) {
        const xpiece *q = &a.p[i];
        if (!ngap && sr_raw(b, c, pos, q->off - pos, err, errlen) != VG_OK) goto done;
        pos = q->off + q->cs;
        if (q->cs == q->us) {
            if (!ngap && sr_stored(b, c, q->off, q->cs, err, errlen) != VG_OK) goto done;
            ++nst;
            continue;
        }
        if (q->cs > scap || q->us > dcap) {
            free(src); free(dec); free(ops);
            scap = q->cs > scap ? (size_t)q->cs : scap;
            dcap = q->us > dcap ? (size_t)q->us : dcap;
            src = malloc(scap); dec = malloc(dcap ? dcap : 1); ops = malloc(scap);
            if (!src || !dec || !ops) { sr_seterr(err, errlen, "xrdb: out of memory"); goto done; }
        }
        if (sr_rd(c, q->off, src, (size_t)q->cs) != VG_OK) { sr_seterr(err, errlen, "xrdb: the archive does not read"); goto done; }
        size_t on = 0, used = 0;
        uint64_t got = 0;
        char e2[256];
        if (lzt_lzo1x_split(src, (size_t)q->cs, dec, 0, q->us, ops, &on, &got, &used, e2, sizeof e2) != 0 || got != q->us || used != q->cs) {
            sr_seterr(err, errlen, "xrdb: the file at %llu is not an LZO1X stream of its %llu bytes", (unsigned long long)q->off, (unsigned long long)q->us);
            goto done;
        }
        ++nlzo;
        int r = sr_check(b, sr_build_count(b), K3_L8, 0, src, q->cs, dec, q->us, NULL, 0, err, errlen);
        uint32_t kind = K3_L8;
        if (r == 0) { r = sr_check(b, sr_build_count(b), K3_L8N, 0, src, q->cs, dec, q->us, NULL, 0, err, errlen); kind = K3_L8N; }
        if (r == 0) { r = sr_check(b, sr_build_count(b), K3_L9Z, 0, src, q->cs, dec, q->us, NULL, 0, err, errlen); kind = K3_L9Z; }
        if (r < 0) goto done;
        if (!r) { ++ngap; gapbytes += q->cs; continue; }   /* (counted, then refused: no stream is kept) */
        if (!ngap && sr_put(b, kind, 0, q->cs, dec, q->us, NULL, 0, err, errlen) != VG_OK) goto done;
        if (kind == K3_L8) ++n8; else if (kind == K3_L8N) ++n8n; else ++n9;
    }
    if (ngap) {
        sr_seterr(err, errlen, "xrdb: %llu of %llu LZO1X files (%llu bytes) are made exactly by no encoder of version 3 (gaps: neither lzo999 level 8 "
                  "with or without optimize, nor version 2's predictor without corrections); %llu by level 8, %llu by level 8 without optimize, %llu by "
                  "version 2's predictor", (unsigned long long)ngap, (unsigned long long)nlzo, (unsigned long long)gapbytes, (unsigned long long)n8,
                  (unsigned long long)n8n, (unsigned long long)n9);
        goto done;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "xrdb: %llu stored, %llu LZO1X by lzo999 level 8, %llu by level 8 without optimize, %llu by version 2's predictor",
                  (unsigned long long)nst, (unsigned long long)n8, (unsigned long long)n8n, (unsigned long long)n9);
done:
    sr_build_free(b);
    free(src); free(dec); free(ops);
    xfree(&a);
    return rc;
}

static uint64_t xrdb3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP3, content, record, err, errlen); }
static void *xrdb3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP3, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "xrdb: an XRDB/3 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

/* (arc-recognise, 12-22) recognised only when the file list reads as the listing reads it (xopen: LZHUF, plain or masked
 * by a known key, every entry inside the list and every file inside chunk 0): X-Ray's level files (build.lights,
 * level.hom, level.ps_static inside the .db archives) are chunk files with a chunk 1 too, which the chunk walk alone took
 * and the listing then refused (a "refused container" for a plain file). What it lists is unchanged: the versions stay. */
static int xrdb_recognise(const vg_reader *c)
{
    uint64_t a, b, d, e;
    uint32_t id;
    if (c->size < 16 || !walk(c, &a, &b, &d, &e, &id) || (id != 1 && id != 0x80000001u)) return 0;
    xarc x;
    const int ok = xopen(&x, c, NULL, 0) == VG_OK;
    xfree(&x);
    return ok;
}

static int xrdb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xarc a;
    if (xopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "xrdb: out of memory"); goto done; }
    for (size_t i = 0; i < a.nf; ++i) {
        const xfile *f = &a.f[i];
        uint64_t at = f->piece == UINT32_MAX ? 0 : a.p[f->piece].content_at;
        if (sr_list_add(l, a.list + f->ent, f->name_n, at, f->us, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    xfree(&a);
    return rc;
}

static int xrdb_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xarc a;
    if (xopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nst = 0, nlzm = 0, nlzo = 0, nkeep = 0, mbytes = 0, obytes = 0, mops = 0, nl9 = 0, l9bytes = 0;
    unsigned char *src = NULL, *dec = NULL, *ops = NULL;
    size_t scap = 0, dcap = 0;
    lzm_memory mem;
    memset(&mem, 0, sizeof mem);
    mem.trust = 1;   /* each body is checked as its segment (sr_check) */
    sr_build *b = sr_build_new(v2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    lzm_ctx *mctx = v2 ? ((g2 *)sr_build_state(b))->m : sr_build_state(b);
    uint64_t pos = 0;
    for (size_t i = 0; i < a.np; ++i) {
        const xpiece *q = &a.p[i];
        if (sr_raw(b, c, pos, q->off - pos, err, errlen) != VG_OK) goto done;
        pos = q->off + q->cs;
        if (q->cs == q->us) {
            if (sr_stored(b, c, q->off, q->cs, err, errlen) != VG_OK) goto done;
            ++nst;
            continue;
        }
        if (q->cs > scap || q->us > dcap) {
            free(src); free(dec); free(ops);
            scap = q->cs > scap ? (size_t)q->cs : scap;
            dcap = q->us > dcap ? (size_t)q->us : dcap;
            src = malloc(scap);
            dec = malloc(dcap ? dcap : 1);
            ops = malloc(scap);
            if (!src || !dec || !ops) { sr_seterr(err, errlen, "xrdb: out of memory"); goto done; }
        }
        if (sr_rd(c, q->off, src, (size_t)q->cs) != VG_OK) { sr_seterr(err, errlen, "xrdb: the archive does not read"); goto done; }
        size_t on = 0, used = 0;
        uint64_t got = 0;
        char e2[256];
        if (lzt_lzo1x_split(src, (size_t)q->cs, dec, 0, q->us, ops, &on, &got, &used, e2, sizeof e2) != 0 || got != q->us || used != q->cs) {
            sr_seterr(err, errlen, "xrdb: the file at %llu is not an LZO1X stream of its %llu bytes", (unsigned long long)q->off, (unsigned long long)q->us);
            goto done;
        }
        int r = 0;
        if (v2) {
            /* lzo999's corrections, when it makes the stream again */
            unsigned char *corr = NULL;
            size_t cn = 0;
            if (lzo999_corrections(((g2 *)sr_build_state(b))->l9, src, (size_t)q->cs, dec, (size_t)q->us, &corr, &cn) == 0) {
                r = sr_check(b, sr_build_count(b), K_L9, 1, src, q->cs, dec, q->us, corr, cn, err, errlen);
                if (r > 0 && sr_put(b, K_L9, 1, q->cs, dec, q->us, corr, cn, err, errlen) != VG_OK) r = -1;
                if (r > 0) { ++nl9; l9bytes += cn; }
            }
            free(corr);
            if (r < 0) goto done;
            if (r) continue;
        }
        unsigned char *body = NULL;
        size_t nb = 0;
        int m = lzm_make(mctx, LZM_LZO1X, ops, on, dec, 0, q->us, &mem, &body, &nb, e2, sizeof e2);
        if (m < 0) { sr_seterr(err, errlen, "xrdb: out of memory"); goto done; }
        if (m && nb < on) {
            r = sr_check(b, sr_build_count(b), K_LZM, 0, src, q->cs, dec, q->us, body, nb, err, errlen);
            if (r > 0 && sr_put(b, K_LZM, 0, q->cs, dec, q->us, body, nb, err, errlen) != VG_OK) r = -1;
            if (r > 0) { ++nlzm; mbytes += nb; mops += on; }
        }
        free(body);
        if (r < 0) goto done;
        if (!r) {
            r = sr_check(b, sr_build_count(b), K_LZO, 0, src, q->cs, dec, q->us, ops, on, err, errlen);
            if (r < 0) goto done;
            if (r && sr_put(b, K_LZO, 0, q->cs, dec, q->us, ops, on, err, errlen) != VG_OK) goto done;
            if (r) { ++nlzo; obytes += on; }
        }
        if (!r) {
            if (sr_keep(b, src, q->cs, dec, q->us, err, errlen) != VG_OK) goto done;
            ++nkeep;
        }
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK && v2)
        sr_seterr(err, errlen, "xrdb: %llu stored, %llu LZO1X by lzo999 (%llu bytes of corrections), %llu by the model (%llu bytes), %llu by ops (%llu bytes), %llu kept",
                  (unsigned long long)nst, (unsigned long long)nl9, (unsigned long long)l9bytes, (unsigned long long)nlzm, (unsigned long long)mbytes,
                  (unsigned long long)nlzo, (unsigned long long)obytes, (unsigned long long)nkeep);
    else if (rc == VG_OK)
        sr_seterr(err, errlen, "xrdb: %llu stored, %llu LZO1X by the model (%llu bytes for %llu of ops), %llu by ops (%llu bytes), %llu kept",
                  (unsigned long long)nst, (unsigned long long)nlzm, (unsigned long long)mbytes, (unsigned long long)mops, (unsigned long long)nlzo,
                  (unsigned long long)obytes, (unsigned long long)nkeep);
done:
    sr_build_free(b);
    free(src); free(dec); free(ops);
    xfree(&a);
    return rc;
}

static int xrdb_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return xrdb_decode_v(c, 0, content, record, err, errlen); }
static int xrdb2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return xrdb_decode_v(c, 1, content, record, err, errlen); }
static uint64_t xrdb2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *xrdb2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP2, content, record, err, errlen); }
static uint64_t xrdb_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *xrdb_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int xrdb_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void xrdb_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs (12-21): S.T.A.L.K.E.R.'s .db archives ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t xrdb_record_kept(const vg_reader *record);
static uint64_t xrdb2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_xrdb = {
    VG_PLUGIN_ABI, "XRDB", 1,
    "X-Ray engine archive (S.T.A.L.K.E.R. .db, .db0-.dbp): its LZO1X files made again by the LZ model, else their ops; record XRDB/1",
    xrdb_recognise, xrdb_list, xrdb_decode, xrdb_encoded_size, xrdb_encoder_open, xrdb_encode, xrdb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = xrdb_record_kept
};

/* ---- arc-codecs-b (12-22): Anomaly's LZO1X files by the clean-room lzo1x_999 + optimize ---- */
const vg_plugin vg_plugin_xrdb2 = {
    VG_PLUGIN_ABI, "XRDB", 2,
    "X-Ray engine archive (S.T.A.L.K.E.R. .db): its LZO1X files made again as lzo1x_999 + optimize make them (lzo999, clean room), else as version 1; record XRDB/2",
    xrdb_recognise, xrdb_list, xrdb2_decode, xrdb2_encoded_size, xrdb2_encoder_open, xrdb_encode, xrdb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = xrdb2_record_kept
};

/* ---- record_kept (vgplugin.h): every coded kind keeps a stream's ops, a model's body (K_LZM, K_LZO) or lzo999's
 * corrections (K_L9); SR_KEEP its bytes ---- */
static uint64_t xrdb_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, NULL); }
static uint64_t xrdb2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, NULL); }
/* ---- arc-lzoexact (12-28): exact encoders only, no fallback ---- */
static uint64_t xrdb3_record_kept(const vg_reader *record);
const vg_plugin vg_plugin_xrdb3 = {
    VG_PLUGIN_ABI, "XRDB", 3,
    "X-Ray engine archive (S.T.A.L.K.E.R. .db): its LZO1X files made exactly as lzo1x_999 level 8 + optimize makes them (lzo999 V8, clean room) "
    "or by version 2's predictor with no correction; no fallback; record XRDB/3",
    xrdb_recognise, xrdb_list, xrdb3_decode, xrdb3_encoded_size, xrdb3_encoder_open, xrdb_encode, xrdb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = xrdb3_record_kept
};

/* ---- record_kept (arc-lzo8, 12-28): XRDB/3's coded kinds (L8, L9Z, L8N) are all exact, no record bytes ---- */
static uint64_t xrdb3_record_kept(const vg_reader *record)
{
    return sr_record_kept(&SP3, record, 1u << (K3_L8 - SR_CODED) | 1u << (K3_L9Z - SR_CODED) | 1u << (K3_L8N - SR_CODED), NULL);
}
