/* retropak.c - the RETROPAK format plugin, versions 1 and 2 (vgplugin.h): Retro Studios' .pak archives of version 3.5, the
 * GameCube Metroid Prime (2002) and Metroid Prime 2: Echoes (2004). Segments, record and listing: segrec.h. It reads no
 * side inputs.
 *
 * THE FORMAT (big-endian). 3 and 5 (16-bit), 0 (32-bit); the named resources' count, then per named resource its type
 * (4 characters), its ID, its name's length and its name; the resources' count, then per resource a flag (1:
 * compressed), its type, its ID, its stored size and its offset (32-bit each). The resources' data follows, each at a
 * multiple of 32 bytes, padded up to one.
 *   A compressed resource is its decoded size (32-bit), then: Metroid Prime 2, BLOCKS, each a 16-bit signed size and an
 *   LZO1X stream of that many bytes (of at most 0x4000 decoded bytes), or, a negative size, that many bytes as they are;
 *   Metroid Prime, a zlib stream. The bytes after the last block (or stream) up to the stored size are padding.
 * Retro's LZO compressor is not one this build has (LZO is GPL), so a block is kept as its OPS (lztok.h: its instructions,
 * the literals coming back from the content) or, when it codes them in less, the LZ model's body (lzmodel.h).
 *
 * PIECES: every resource's stored range (two resources naming the very same range share one). Everything else (the
 * directory, gaps) is kept RAW. CONTENT: each piece's decoded bytes, in container order. MEMBERS: every resource,
 * "<ID>.<type>" (its ID 8 hexadecimal digits), at its piece's decoded bytes; a resource that is named also as
 * "<name>.<type>"? no: one name per member, the ID (a name is the directory's, kept in the record).
 * SEGMENTS: an uncompressed resource is SR_STORED. A compressed one is K_RES when every block (or the zlib stream) is made
 * again; its record: per block a byte (0 as it is, 1 ops, 2 the model's body, 3 a zlib unit), the block's 2 header
 * bytes, then varints: its decoded bytes, its stream bytes and its record bytes, then those bytes; then the padding's
 * length and its bytes. Else SR_KEEP. A compressed resource that does not decode to its stated size refuses the archive.
 *
 * VERSION 2 (arc-lzo8, 12-28; the no fallback ruling). RECORD LAYOUT RETROPAK/2 (trailer magic "VGRPAKR2"): K_RES as
 * version 1's, its blocks of kinds B_RAW (as it is), B_ZLIB (a zlib family unit only: exact) and two kinds with no record
 * bytes: B_L8N (4): an LZO1X block as lzo1x_999 at level 8 makes it with no optimize pass (lzo999 V8N: Retro's tools
 * called LZO's default lzo1x_999_compress; found with LZO's releases run as black boxes: 1,046 of 1,046 sampled blocks of
 * Metroid Prime 2's paks), B_L8 (5): level 8 + lzo1x_optimize (V8). Version 1's exact paths are carried (stored resources,
 * blocks as they are, zlib family units, block headers, padding, the directory); its ops, model, other zlib units and kept
 * resources are gone: a resource any block of which no exact encoder makes REFUSES the archive (a gap: the decode counts
 * them all and names the count). Version 1 is unchanged and reads only its own layout.
 * Seeking: a resource is made again whole (its blocks are at most 16 KiB each).
 *
 * Bounds: a directory of at most 64 MiB, a compressed resource of at most SR_MAX_SEG bytes stored and decoded.
 */
#include "deflate.h"
#include "lzmodel.h"
#include "lzo999.h"
#include "lztok.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DIR_MAX (64u << 20)
#define BLOCK_MAX 0x4000u
enum { K_RES = SR_CODED };
enum { B_RAW = 0, B_OPS = 1, B_MODEL = 2, B_ZLIB = 3, B_L8N = 4, B_L8 = 5 };

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

typedef struct rres { uint32_t comp, id; unsigned char type[4]; uint64_t at, n, dn, content_at; uint32_t piece; } rres;

typedef struct rpak {
    uint64_t dir_end;
    rres *r;
    size_t nr;
    uint32_t *ord;              /* the resources by place */
} rpak;

static void rfree(rpak *a) { free(a->r); free(a->ord); memset(a, 0, sizeof *a); }

static int head_ok(const vg_reader *c)
{
    unsigned char h[12];
    if (c->size < 16 || sr_rd(c, 0, h, 12) != VG_OK) return 0;
    return h[0] == 0 && h[1] == 3 && h[2] == 0 && h[3] == 5 && be32(h + 4) == 0 && be32(h + 8) <= (c->size - 12) / 12;
}

static int ropen(rpak *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    if (!head_ok(c)) { sr_seterr(err, errlen, "retropak: not a Retro .pak (version 3.5)"); return VG_ERR; }
    uint64_t dn = c->size < DIR_MAX ? c->size : DIR_MAX;
    unsigned char *d = malloc((size_t)dn);
    if (!d) { sr_seterr(err, errlen, "retropak: out of memory"); return VG_ERR; }
    if (sr_rd(c, 0, d, (size_t)dn) != VG_OK) { free(d); sr_seterr(err, errlen, "retropak: the directory does not read"); return VG_ERR; }
    uint64_t p = 8, nn = be32(d + 8);
    p += 4;
    for (uint64_t i = 0; i < nn; ++i) {
        if (dn - p < 12) goto bad;
        uint64_t ln = be32(d + p + 8);
        p += 12;
        if (ln > dn - p) goto bad;
        p += ln;
    }
    if (dn - p < 4) goto bad;
    a->nr = be32(d + p);
    p += 4;
    if (a->nr > VG_MAX_MEMBERS || a->nr > (dn - p) / 20) goto bad;
    a->r = calloc(a->nr ? a->nr : 1, sizeof *a->r);
    a->ord = malloc((a->nr ? a->nr : 1) * sizeof *a->ord);
    if (!a->r || !a->ord) { free(d); rfree(a); sr_seterr(err, errlen, "retropak: out of memory"); return VG_ERR; }
    for (size_t i = 0; i < a->nr; ++i, p += 20) {
        rres *r = &a->r[i];
        r->comp = be32(d + p);
        memcpy(r->type, d + p + 4, 4);
        r->id = be32(d + p + 8);
        r->n = be32(d + p + 12);
        r->at = be32(d + p + 16);
        if (r->comp > 1) { sr_seterr(err, errlen, "retropak: resource %zu's compression flag is %u", i, r->comp); free(d); rfree(a); return VG_ERR; }
        if (r->at > c->size || r->n > c->size - r->at) { free(d); rfree(a); sr_seterr(err, errlen, "retropak: resource %zu lies past the end", i); return VG_ERR; }
        if (r->comp && (r->n > SR_MAX_SEG || r->n < 4)) { sr_seterr(err, errlen, "retropak: compressed resource %zu is %llu bytes", i, (unsigned long long)r->n); free(d); rfree(a); return VG_ERR; }
        r->dn = r->n;
        if (r->comp) {
            unsigned char s[4];
            if (sr_rd(c, r->at, s, 4) != VG_OK) goto bad;
            r->dn = be32(s);
            if (r->dn > SR_MAX_SEG) { free(d); rfree(a); sr_seterr(err, errlen, "retropak: resource %zu decodes to more than %u bytes", i, SR_MAX_SEG); return VG_ERR; }
        }
    }
    a->dir_end = p;
    free(d);
    /* by place */
    for (size_t i = 0; i < a->nr; ++i) a->ord[i] = (uint32_t)i;
    for (size_t k = 1; k < a->nr; ++k) {
        uint32_t v = a->ord[k];
        size_t j = k;
        while (j > 0 && (a->r[a->ord[j - 1]].at > a->r[v].at || (a->r[a->ord[j - 1]].at == a->r[v].at && a->r[a->ord[j - 1]].n > a->r[v].n))) { a->ord[j] = a->ord[j - 1]; --j; }
        a->ord[j] = v;
    }
    uint64_t end = a->dir_end, cat = 0;
    const rres *prev = NULL;
    for (size_t k = 0; k < a->nr; ++k) {
        rres *r = &a->r[a->ord[k]];
        r->piece = UINT32_MAX;
        if (!r->n) continue;
        if (prev && r->at == prev->at && r->n == prev->n) {
            if (r->comp != prev->comp || r->dn != prev->dn) { rfree(a); sr_seterr(err, errlen, "retropak: two resources share bytes but not their coding"); return VG_ERR; }
            r->content_at = prev->content_at;
            continue;
        }
        if (r->at < end) { sr_seterr(err, errlen, "retropak: a resource at %llu overlaps another or the directory", (unsigned long long)r->at); rfree(a); return VG_ERR; }
        r->piece = (uint32_t)k;
        r->content_at = cat;
        cat += r->dn;
        end = r->at + r->n;
        prev = r;
    }
    return VG_OK;
bad:
    free(d);
    rfree(a);
    sr_seterr(err, errlen, "retropak: the directory does not read");
    return VG_ERR;
}

/* ---- a growing buffer ---------------------------------------------------------------------------------------------- */

typedef struct rbuf { unsigned char *p; size_t n, cap; int oom; } rbuf;
static void rb_put(rbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 4096;
        while (cap < b->n + n) cap *= 2;
        unsigned char *q = realloc(b->p, cap);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = cap;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void rb_v(rbuf *b, uint64_t v) { unsigned char t[10]; rb_put(b, t, sr_put_v(t, v)); }
static int rb_w(void *ctx, const void *d, size_t n) { rb_put(ctx, d, n); return ((rbuf *)ctx)->oom ? VG_ERR : VG_OK; }

typedef struct mem { const unsigned char *p; } mem;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((mem *)ctx)->p + at, n); return VG_OK; }

/* ---- the generator ------------------------------------------------------------------------------------------------- */

typedef struct gstate { lzm_ctx *lx; vgu_cursor *uc; unsigned char *tmp; size_t cap; int v2; lzo999 *l8n, *l8; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "retropak: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (g) { g->lx = lzm_ctx_new(); g->uc = vgu_cursor_new(); }
    if (!g || !g->lx || !g->uc) {
        if (g) { if (g->lx) lzm_ctx_free(g->lx); if (g->uc) vgu_cursor_free(g->uc); }
        free(g);
        sr_seterr(err, errlen, "retropak: out of memory");
        return NULL;
    }
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    lzm_ctx_free(g->lx);
    vgu_cursor_free(g->uc);
    lzo999_free(g->l8n);
    lzo999_free(g->l8);
    free(g->tmp);
    free(g);
}

/* version 2's state: version 1's and lzo999's level 8 work areas (without and with the optimize pass) */
static void *g_new2(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    gstate *g = g_new(head, head_n, err, errlen);
    if (!g) return NULL;
    g->v2 = 1;
    g->l8n = lzo999_new();
    g->l8 = lzo999_new();
    if (!g->l8n || !g->l8 || lzo999_variant(g->l8n, LZO999_1X, LZO999_V8N) || lzo999_variant(g->l8, LZO999_1X, LZO999_V8)) {
        g_free(g); sr_seterr(err, errlen, "retropak: out of memory"); return NULL;
    }
    return g;
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_RES || s->arg || s->n < 4 || s->r_n < 1) { sr_seterr(err, errlen, "retropak: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *g = state;
    const size_t n = (size_t)s->n, rn = (size_t)s->r_n;
    const uint64_t dn = s->c_n;
    size_t p = 0, o = 4;
    uint64_t done = 0, nb;
    out[0] = (unsigned char)(dn >> 24); out[1] = (unsigned char)(dn >> 16); out[2] = (unsigned char)(dn >> 8); out[3] = (unsigned char)dn;
    if (sr_get_v(rec, rn, &p, &nb)) goto bad;
    for (uint64_t b = 0; b < nb; ++b) {
        uint64_t bd, bs, br;
        if (rn - p < 1) goto bad;
        const unsigned kind = rec[p++];
        if (rn - p < 2) goto bad;
        const unsigned char *hdr = rec + p;   /* the block's size, or the zlib stream's header */
        p += 2;
        if (sr_get_v(rec, rn, &p, &bd) || sr_get_v(rec, rn, &p, &bs) || sr_get_v(rec, rn, &p, &br) || br > rn - p || bd > dn - done ||
            bs + 2 > n - o) goto bad;
        if (kind != B_ZLIB) { memcpy(out + o, hdr, 2); o += 2; }
        unsigned char *dst = out + o;
        if (kind == B_RAW) {
            if (bs != bd) goto bad;
            memcpy(dst, content + done, (size_t)bd);
        } else if (g->v2 && (kind == B_L8N || kind == B_L8)) {
            if (br || lzo999_build(kind == B_L8 ? g->l8 : g->l8n, content + done, (size_t)bd, NULL, 0, dst, (size_t)bs) != bs) {
                sr_seterr(err, errlen, "retropak: an LZO block is not made again by lzo999 (%s)", kind == B_L8 ? "level 8" : "level 8, no optimize");
                return VG_ERR;
            }
        } else if (g->v2 && (kind == B_OPS || kind == B_MODEL)) goto bad;   /* (version 2 keeps no ops or model) */
        else if (kind == B_OPS) {
            if (lzt_lzo1x_build(rec + p, (size_t)br, content + done, bd, dst, (size_t)bs) != 0) { sr_seterr(err, errlen, "retropak: an LZO block is not made again from its ops"); return VG_ERR; }
        } else if (kind == B_MODEL) {
            char why[160];
            if (lzm_build(g->lx, LZM_LZO1X, rec + p, (size_t)br, content + done, 0, bd, dst, (size_t)bs, why, sizeof why) != 0) {
                sr_seterr(err, errlen, "retropak: an LZO block is not made again: %s", why);
                return VG_ERR;
            }
        } else if (kind == B_ZLIB) {
            uint64_t used;
            size_t q = 0;
            if (sr_get_v(rec + p, (size_t)br, &q, &used) || used > bs) goto bad;
            memcpy(dst, hdr, 2);
            mem cm = { content + done }, rm = { rec + p };
            vg_reader cr = { &cm, bd, mem_read }, rr = { &rm, br, mem_read };
            vgu_unit u = { q, br, 0, bd, 0, bs, used, NULL, 0 };
            if (vgu_check(g->uc, &rr, q, br, err, errlen) != VG_OK) return VG_ERR;
            if (g->v2 && vgu_record_kept(&rr, q, br - q) != 0) { sr_seterr(err, errlen, "retropak: a zlib block's unit is not an exact one"); return VG_ERR; }
            if (vgu_cursor_open(g->uc, &cr, &rr, &u, err, errlen) != VG_OK || vgu_cursor_read(g->uc, 0, dst + 2, (size_t)bs, err, errlen) != VG_OK) return VG_ERR;
            bs += 2;
        } else goto bad;
        o += (size_t)bs;
        done += bd;
        p += (size_t)br;
    }
    uint64_t pad;
    if (done != dn || sr_get_v(rec, rn, &p, &pad) || pad != n - o || pad != rn - p) goto bad;
    memcpy(out + o, rec + p, (size_t)pad);
    return VG_OK;
bad:
    sr_seterr(err, errlen, "retropak: a resource's record does not read");
    return VG_ERR;
}

static const sr_plugin SP = { "retropak", { 'V', 'G', 'R', 'P', 'A', 'K', 'R', '1' }, 1, gen, g_new, g_free, g_check };
static const sr_plugin SP2 = { "retropak", { 'V', 'G', 'R', 'P', 'A', 'K', 'R', '2' }, 1, gen, g_new2, g_free, g_check };

/* ---- decode: one compressed resource ------------------------------------------------------------------------------- */

typedef struct dctx {
    lzm_ctx *lx;
    lzm_memory lm;
    vgz_search *zs;
    unsigned char *ops, *chk;
    size_t cap;
    uint64_t blocks, raw_blocks, ops_blocks, model_blocks, zlib;
    int v2;                       /* version 2: level 8 blocks, exact zlib units, or a gap */
    lzo999 *l8n, *l8;
    uint64_t l8n_blocks, l8_blocks, gap_blocks, gap_units;
} dctx;

/* Metroid Prime 2's LZO1X blocks */
static int res_lzo(dctx *x, const unsigned char *src, size_t n, unsigned char *dec, uint64_t dn, rbuf *rec, char *err, size_t errlen)
{
    rbuf blocks = { 0 };
    uint64_t nb = 0, done = 0;
    size_t o = 4;
    while (done < dn) {
        if (n - o < 2) { sr_seterr(err, errlen, "a block header past the resource's end"); free(blocks.p); return -1; }
        int16_t sz = (int16_t)((unsigned)src[o] << 8 | src[o + 1]);
        const unsigned char *hdr = src + o;
        o += 2;
        if (sz < 0) {   /* as it is */
            size_t k = (size_t)(-(int32_t)sz);
            if (k > n - o || k > dn - done) { sr_seterr(err, errlen, "a stored block past the resource's end"); free(blocks.p); return -1; }
            memcpy(dec + done, src + o, k);
            unsigned char kind = B_RAW;
            rb_put(&blocks, &kind, 1); rb_put(&blocks, hdr, 2); rb_v(&blocks, k); rb_v(&blocks, k); rb_v(&blocks, 0);
            o += k;
            done += k;
            x->raw_blocks++;
        } else {
            size_t k = (size_t)sz, on = 0, used = 0;
            uint64_t made = 0;
            char why[160];
            if (k == 0 || k > n - o) { sr_seterr(err, errlen, "a block past the resource's end"); free(blocks.p); return -1; }
            uint64_t room = dn - done < BLOCK_MAX ? dn - done : BLOCK_MAX;
            if (lzt_lzo1x_split(src + o, k, dec + done, 0, room, x->ops, &on, &made, &used, why, sizeof why) != 0 || used != k || !made) {
                sr_seterr(err, errlen, "an LZO block does not decode: %s", why); free(blocks.p); return -1;
            }
            if (lzt_lzo1x_build(x->ops, on, dec + done, made, x->chk, k) != 0 || memcmp(x->chk, src + o, k)) {
                sr_seterr(err, errlen, "an LZO block is not made again from its ops"); free(blocks.p); return -1;
            }
            if (x->v2) {
                /* level 8 without optimize, then with it; else a gap (counted; the archive is refused) */
                unsigned char kind = B_L8N;
                size_t m8 = lzo999_build(x->l8n, dec + done, (size_t)made, NULL, 0, x->chk, k);
                if (m8 != k || memcmp(x->chk, src + o, k)) { kind = B_L8; m8 = lzo999_build(x->l8, dec + done, (size_t)made, NULL, 0, x->chk, k); }
                if (m8 != k || memcmp(x->chk, src + o, k)) { x->gap_blocks++; kind = B_OPS; }
                else if (kind == B_L8N) x->l8n_blocks++; else x->l8_blocks++;
                rb_put(&blocks, &kind, 1); rb_put(&blocks, hdr, 2); rb_v(&blocks, made); rb_v(&blocks, k); rb_v(&blocks, 0);
                o += k;
                done += made;
                ++nb;
                x->blocks++;
                continue;
            }
            unsigned char *body = NULL;
            size_t nbody = 0;
            int m = lzm_make(x->lx, LZM_LZO1X, x->ops, on, dec + done, 0, made, &x->lm, &body, &nbody, why, sizeof why);
            if (m < 0) { free(blocks.p); return -2; }
            unsigned char kind = B_OPS;
            if (m && nbody < on && lzm_build(x->lx, LZM_LZO1X, body, nbody, dec + done, 0, made, x->chk, k, why, sizeof why) == 0 &&
                !memcmp(x->chk, src + o, k)) kind = B_MODEL;
            rb_put(&blocks, &kind, 1); rb_put(&blocks, hdr, 2); rb_v(&blocks, made); rb_v(&blocks, k);
            if (kind == B_MODEL) { rb_v(&blocks, nbody); rb_put(&blocks, body, nbody); x->model_blocks++; }
            else { rb_v(&blocks, on); rb_put(&blocks, x->ops, on); x->ops_blocks++; }
            free(body);
            o += k;
            done += made;
        }
        ++nb;
        x->blocks++;
    }
    rb_v(rec, nb);
    rb_put(rec, blocks.p, blocks.n);
    rb_v(rec, n - o);
    rb_put(rec, src + o, n - o);
    free(blocks.p);
    return rec->oom || blocks.oom ? -2 : 0;
}

/* Metroid Prime's: a zlib stream after the size (and what follows it up to the stored size, the unit's tail) */
static int res_zlib(dctx *x, const unsigned char *src, size_t n, unsigned char *dec, uint64_t dn, rbuf *rec, char *err, size_t errlen)
{
    if (n >= 6 && (src[4] & 0x0F) == 8 && ((unsigned)src[4] << 8 | src[5]) % 31 == 0) {
        mem mm = { src };
        vg_reader sr = { &mm, n, mem_read };
        rbuf cw = { 0 }, unit = { 0 };
        vg_writer W = { &cw, rb_w }, U = { &unit, rb_w };
        vgu_decode_args ua = { &sr, 6, n - 6, dn, NULL, 0, &W, &U, 0, NULL, NULL, x->zs, NULL, NULL };
        vgu_decode_result res;
        char why[256];
        if (vgu_decode(&ua, &res, why, sizeof why) == VG_OK && cw.n == dn) {
            memcpy(dec, cw.p, (size_t)dn);
            unsigned char t[10];
            rbuf ur = { 0 };
            rb_put(&ur, t, sr_put_v(t, res.used));
            rb_put(&ur, unit.p, unit.n);
            if (x->v2) { mem um = { unit.p }; vg_reader urd = { &um, unit.n, mem_read }; if (vgu_record_kept(&urd, 0, unit.n) != 0) x->gap_units++; }
            rb_v(rec, 1);
            unsigned char k = B_ZLIB;
            rb_put(rec, &k, 1);
            rb_put(rec, src + 4, 2);
            rb_v(rec, dn); rb_v(rec, n - 6); rb_v(rec, ur.n);   /* (the unit's range: the stream and what follows it) */
            rb_put(rec, ur.p, ur.n);
            rb_v(rec, 0);
            free(cw.p); free(unit.p); free(ur.p);
            x->zlib++;
            return rec->oom ? -2 : 0;
        }
        free(cw.p); free(unit.p);
        sr_seterr(err, errlen, "a zlib resource does not decode: %s", why);
        return -1;
    }
    return -1;
}

/* the resource src[0, n) decoded into dec (dn bytes) and its record into rec: LZO1X blocks (Metroid Prime 2), else a zlib
 * stream (Metroid Prime); 0, -1 when it is neither (why in err), -2 out of memory */
static int res_decode(dctx *x, const unsigned char *src, size_t n, unsigned char *dec, uint64_t dn, rbuf *rec, char *err, size_t errlen)
{
    if (x->cap < n + 64) {
        free(x->ops); free(x->chk);
        x->cap = n + 64;
        x->ops = malloc(x->cap);
        x->chk = malloc(x->cap);
        if (!x->ops || !x->chk) { x->cap = 0; return -2; }
    }
    char why[256] = "";
    size_t keep = rec->n;
    int r = res_lzo(x, src, n, dec, dn, rec, why, sizeof why);
    if (r != -1) return r;
    rec->n = keep;
    r = res_zlib(x, src, n, dec, dn, rec, err, errlen);
    if (r == -1) sr_seterr(err, errlen, "%s", why);
    return r;
}

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int rpak_recognise(const vg_reader *c) { return head_ok(c); }

static int rpak_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rpak a;
    if (ropen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "retropak: out of memory"); goto done; }
    for (size_t i = 0; i < a.nr; ++i) {
        const rres *r = &a.r[i];
        char nm[32];
        unsigned char t[4];
        for (int k = 0; k < 4; ++k) t[k] = r->type[k] >= 0x20 && r->type[k] < 0x7F && r->type[k] != '/' && r->type[k] != '\\' ? r->type[k] : '_';
        int len = snprintf(nm, sizeof nm, "%08X.%c%c%c%c", r->id, t[0], t[1], t[2], t[3]);
        if (sr_list_add(l, (const unsigned char *)nm, (size_t)len, r->content_at, r->dn, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    rfree(&a);
    return rc;
}

static int rpak_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    rpak a;
    if (ropen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nst = 0, nres = 0, nkeep = 0;
    unsigned char *src = NULL, *dec = NULL;
    rbuf rec = { 0 };
    dctx x;
    memset(&x, 0, sizeof x);
    x.lx = lzm_ctx_new();
    x.zs = vgz_search_new();
    x.v2 = v2;
    uint64_t ngap = 0, gapbytes = 0;
    if (v2) {
        x.l8n = lzo999_new(); x.l8 = lzo999_new();
        if (!x.l8n || !x.l8 || lzo999_variant(x.l8n, LZO999_1X, LZO999_V8N) || lzo999_variant(x.l8, LZO999_1X, LZO999_V8)) { sr_seterr(err, errlen, "retropak: out of memory"); goto done_nob; }
    }
    sr_build *b = sr_build_new(v2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b || !x.lx || !x.zs) { if (b) sr_seterr(err, errlen, "retropak: out of memory"); goto done; }
    x.lm.trust = 1;   /* (every resource is made again by sr_check) */
    size_t srccap = 0, deccap = 0;
    uint64_t pos = 0;
    for (size_t k = 0; k < a.nr; ++k) {
        const rres *q = &a.r[a.ord[k]];
        if (q->piece != (uint32_t)k) continue;
        if (!ngap && sr_raw(b, c, pos, q->at - pos, err, errlen) != VG_OK) goto done;
        pos = q->at + q->n;
        if (!q->comp) {
            if (!ngap && sr_stored(b, c, q->at, q->n, err, errlen) != VG_OK) goto done;
            ++nst;
            continue;
        }
        if (q->n > srccap || q->dn + 1 > deccap) {
            free(src); free(dec);
            srccap = q->n > srccap ? (size_t)q->n : srccap;
            deccap = q->dn + 1 > deccap ? (size_t)q->dn + 1 : deccap;
            src = malloc(srccap);
            dec = malloc(deccap);
            if (!src || !dec) { sr_seterr(err, errlen, "retropak: out of memory"); goto done; }
        }
        if (sr_rd(c, q->at, src, (size_t)q->n) != VG_OK) { sr_seterr(err, errlen, "retropak: the archive does not read"); goto done; }
        rec.n = 0;
        char why[256] = "";
        int r = res_decode(&x, src, (size_t)q->n, dec, q->dn, &rec, why, sizeof why);
        if (r == -2) { sr_seterr(err, errlen, "retropak: out of memory"); goto done; }
        if (r == -1) { sr_seterr(err, errlen, "retropak: resource %08X at %llu: %s", q->id, (unsigned long long)q->at, why); goto done; }
        if (v2 && (x.gap_blocks || x.gap_units)) {   /* (a block no exact encoder makes: counted, then refused) */
            ++ngap; gapbytes += q->n; x.gap_blocks = x.gap_units = 0;
            continue;
        }
        if (v2 && ngap) { ++nres; continue; }   /* (exact, counted; nothing is written after a gap) */
        int ok = sr_check(b, sr_build_count(b), K_RES, 0, src, q->n, dec, q->dn, rec.p, rec.n, err, errlen);
        if (ok < 0) goto done;
        if (ok) {
            if (sr_put(b, K_RES, 0, q->n, dec, q->dn, rec.p, rec.n, err, errlen) != VG_OK) goto done;
            ++nres;
        } else if (v2) {
            ++ngap; gapbytes += q->n;
        } else {
            if (sr_keep(b, src, q->n, dec, q->dn, err, errlen) != VG_OK) goto done;
            ++nkeep;
        }
    }
    if (ngap) {
        sr_seterr(err, errlen, "retropak: %llu of %llu compressed resources (%llu bytes) are made exactly by no encoder of version 2 (gaps: a block neither "
                  "lzo999 level 8 without nor with optimize makes, or a zlib stream no family unit makes); %llu LZO blocks by level 8 without optimize, "
                  "%llu with it", (unsigned long long)ngap, (unsigned long long)(ngap + nres), (unsigned long long)gapbytes,
                  (unsigned long long)x.l8n_blocks, (unsigned long long)x.l8_blocks);
        goto done;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK && v2)
        sr_seterr(err, errlen, "retropak: %llu stored, %llu compressed made again (%llu LZO blocks: %llu by lzo999 level 8 without optimize, %llu with it, "
                  "%llu as they are; %llu zlib)", (unsigned long long)nst, (unsigned long long)nres, (unsigned long long)x.blocks,
                  (unsigned long long)x.l8n_blocks, (unsigned long long)x.l8_blocks, (unsigned long long)x.raw_blocks, (unsigned long long)x.zlib);
    else if (rc == VG_OK)
        sr_seterr(err, errlen, "retropak: %llu stored, %llu compressed made again (%llu LZO blocks: %llu by the LZ model, %llu as ops, %llu as they are; %llu zlib), %llu kept",
                  (unsigned long long)nst, (unsigned long long)nres, (unsigned long long)x.blocks, (unsigned long long)x.model_blocks,
                  (unsigned long long)x.ops_blocks, (unsigned long long)x.raw_blocks, (unsigned long long)x.zlib, (unsigned long long)nkeep);
done:
    sr_build_free(b);
done_nob:
    lzo999_free(x.l8n);
    lzo999_free(x.l8);
    if (x.lx) lzm_ctx_free(x.lx);
    if (x.zs) vgz_search_free(x.zs);
    free(x.ops); free(x.chk);
    free(rec.p);
    free(src);
    free(dec);
    rfree(&a);
    return rc;
}

static int rpak_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rpak_decode_v(c, 0, content, record, err, errlen); }
static int rpak2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rpak_decode_v(c, 1, content, record, err, errlen); }
static uint64_t rpak2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *rpak2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP2, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "retropak: a RETROPAK/2 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}
static uint64_t rpak_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *rpak_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int rpak_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void rpak_encoder_close(void *e) { sr_enc_close(e); }

/* ---- stage2-archives (12-16): Metroid Prime 2's paks ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t retropak_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_retropak = {
    VG_PLUGIN_ABI, "RETROPAK", 1,
    "Retro Studios .pak 3.5 (Metroid Prime, Metroid Prime 2: Echoes): resources by ID, LZO1X blocks as their ops or the LZ model's body, zlib by its unit",
    rpak_recognise, rpak_list, rpak_decode, rpak_encoded_size, rpak_encoder_open, rpak_encode, rpak_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = retropak_record_kept
};

/* ---- record_kept (vgplugin.h): a K_RES segment's blocks: a block as it is (B_RAW) is layout, one by its ops (B_OPS) or
 * the model's body (B_MODEL) kept, a zlib block's unit (B_ZLIB) kept unless a family unit; the block headers, sizes and
 * the padding are layout. SR_KEEP keeps its bytes. ---- */
static uint64_t retropak_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    unsigned char *rec = sr_seg_bytes(s, record);
    if (!rec) return UINT64_MAX;
    size_t rn = (size_t)s->r_n, p = 0;
    uint64_t nb, kept = 0, pad;
    if (sr_get_v(rec, rn, &p, &nb)) goto bad;
    for (uint64_t b = 0; b < nb; ++b) {
        uint64_t bd, bs, br;
        if (rn - p < 3) goto bad;
        unsigned kind = rec[p];
        p += 3;
        if (sr_get_v(rec, rn, &p, &bd) || sr_get_v(rec, rn, &p, &bs) || sr_get_v(rec, rn, &p, &br) || br > rn - p) goto bad;
        if (kind == B_OPS || kind == B_MODEL) kept += br;
        else if (kind == B_L8N || kind == B_L8) { if (br) goto bad; }   /* (version 2: exact, no bytes) */
        else if (kind == B_ZLIB) {
            size_t q = 0;
            uint64_t used, u;
            if (sr_get_v(rec + p, (size_t)br, &q, &used) || q >= br || (u = vgu_record_kept(record, s->r_at + p + q, br - q)) == UINT64_MAX) goto bad;
            kept += u;
        } else if (kind != B_RAW) goto bad;
        p += (size_t)br;
    }
    if (sr_get_v(rec, rn, &p, &pad) || pad != rn - p) goto bad;
    free(rec);
    return kept;
bad:
    free(rec);
    return UINT64_MAX;
}
static uint64_t retropak_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, retropak_kept_seg); }

/* ---- arc-lzo8 (12-28): exact encoders only, no fallback ---- */
static uint64_t retropak2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, retropak_kept_seg); }

const vg_plugin vg_plugin_retropak2 = {
    VG_PLUGIN_ABI, "RETROPAK", 2,
    "Retro Studios .pak 3.5 (Metroid Prime, Metroid Prime 2: Echoes): resources by ID, LZO1X blocks made exactly as lzo1x_999 level 8 makes "
    "them (lzo999 V8N, clean room), zlib by its family unit; no fallback; record RETROPAK/2",
    rpak_recognise, rpak_list, rpak2_decode, rpak2_encoded_size, rpak2_encoder_open, rpak_encode, rpak_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = retropak2_record_kept
};
