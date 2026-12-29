/* jadebin.c - the JADEBIN format plugin, version 1 (vgplugin.h): the Jade engine's compressed .bin files (Beyond Good &
 * Evil's .bin files in ROOT/Bin inside sally_clean.bf: 2,331 of its 2,430 .bin, the worlds and objects as the loader reads
 * them). A compression wrapper around one file. Segments and record: segrec.h; the LZO1X streams: lztok.h (ops) and
 * lzmodel.h (the model that makes them again from the decoded bytes and a small body). It reads no side inputs.
 *
 * THE FORMAT, as BGE.exe's loader reads it (the Steamless-unwrapped executable the package holds: the chunk loop at
 * 0x4047A0 calls an LZO1X decompressor at 0x405250): CHUNKS, each a 32-bit decoded size D (0 ends the file) and a 32-bit
 * stored size S, then S bytes: when S < D an LZO1X stream decoding to exactly D bytes (the loader checks it), else the
 * bytes as they are (S of them copied). After the 0 word, zeros to the file's end (BigFile files are padded so that the
 * file and its size word fill whole 2,048-byte sectors). Every chunk is its own stream (no history across chunks); D is
 * at most 512,000 in every real file (here: at most JB_CHUNK).
 *
 * CONTENT: the chunks' decoded bytes back to back. MEMBERS: one, "data".
 *
 * RECORD LAYOUT JADEBIN/1 (segrec, trailer magic "VGJADEB1"; no head). Per chunk one segment of its 8 + S bytes:
 *   K_LZM (3): an LZO1X chunk made again by lzm_build from the record's lzmodel body (format LZM_LZO1X, no history);
 *   K_OPS (4): an LZO1X chunk made again by lzt_lzo1x_build from the record's ops (when no body is smaller);
 *   K_STORED (5): a stored chunk, its content the S bytes, its record D (a varint);
 * then K_END (6): the 0 word and the zeros after it (no content, no record). A chunk whose stream is not made again is
 * SR_KEEP (its bytes kept, its decoded bytes still the content).
 *
 * Recognised: at least one chunk, every LZO1X chunk decoding to exactly D bytes with exactly S bytes, every stored chunk
 * of S = D bytes, the 0 word and zeros to the end, the file and the BigFile's size word before it whole 2,048-byte
 * sectors. (arc-recognise, 12-22: the loader copies S bytes of a stored chunk whatever S is, and list and decode still
 * take S > D and any size, but every stored chunk of the 2,341 real files has S = D and every one is padded so; without
 * the two rules a "chunk" of 16 decoded bytes stored in any number followed by zeros took 97 Breath of Fire IV .DAT
 * files and entries, Resident Evil 3 .SLD files and a GTA model, and a 16-byte stored chunk then zeros Battlefield
 * Vietnam's pathfinding maps. Nothing listed or decoded changes: the version stays.) (arc-recmem, 12-23: recognise reads
 * one chunk at a time, never the file whole.) Bounds: chunks of at most JB_CHUNK decoded bytes; at most SR_MAX_SEG bytes in all (the file is read
 * whole: Jade's .bin are at most a few MB).
 *
 * VERSION 2 (arc-lzoexact, 12-28; the no fallback ruling). The streams were made by LZO 1.08's lzo1x_1 (found with LZO's
 * releases run as black boxes, lzo1x1.h; their first literal run in the long-run code is that compressor's own), which
 * lzo1x1.c makes again exactly. RECORD LAYOUT JADEBIN/2 (segrec, trailer magic "VGJADEB2"; no head). Per chunk:
 *   K2_L1 (3): an LZO1X chunk, its 8-byte head and its stream lzo1x1_compress of its decoded bytes: no record bytes;
 *   K2_STORED (4): a stored chunk as version 1's K_STORED (its record D, a varint: a size, layout);
 * then K2_END (5): the 0 word and the zeros (as version 1's K_END). Version 1's exact paths (stored chunks, the end) are
 * all kept; its model, ops and kept chunks are gone: a chunk lzo1x_1 does not make exactly REFUSES the file (a gap). Its
 * encoder refuses a record holding an SR_KEEP segment. Version 1 is unchanged and reads only JADEBIN/1; version 2 reads
 * only JADEBIN/2. Recognised and listed as version 1.
 */
#include "lzmodel.h"
#include "lzo1x1.h"
#include "lztok.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define TAG "jadebin"
#define JB_CHUNK (4u << 20)
enum { K_LZM = SR_CODED, K_OPS = SR_CODED + 1, K_STORED = SR_CODED + 2, K_END = SR_CODED + 3 };

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* the file whole (NULL: not readable or too big) */
static unsigned char *slurp(const vg_reader *c)
{
    if (c->size < 12 || c->size > SR_MAX_SEG) return NULL;
    unsigned char *f = malloc((size_t)c->size);
    if (f && sr_rd(c, 0, f, (size_t)c->size) != VG_OK) { free(f); return NULL; }
    return f;
}

/* the walk: for each chunk fn(user, at, D, S, decoded bytes) (out: JB_CHUNK bytes of room, ops: the stream's ops or NULL);
 * returns the total decoded size, or UINT64_MAX when it is not a JADEBIN file; *end: where the 0 word is */
typedef int (*chunk_fn)(void *user, uint64_t at, uint32_t D, uint32_t S, const unsigned char *dec, const unsigned char *ops, size_t ops_n);

static uint64_t walk(const unsigned char *f, uint64_t n, unsigned char *out, unsigned char *ops, chunk_fn fn, void *user, uint64_t *end, int strict)
{
    uint64_t pos = 0, total = 0, chunks = 0;
    for (;;) {
        if (n - pos < 4) return UINT64_MAX;
        uint32_t D = le32(f + pos);
        if (D == 0) break;
        if (n - pos < 8) return UINT64_MAX;
        uint32_t S = le32(f + pos + 4);
        if (D > JB_CHUNK || S > n - pos - 8) return UINT64_MAX;
        const unsigned char *s = f + pos + 8;
        if (S < D) {
            size_t opn = 0, used = 0;
            uint64_t made = 0;
            char err[64];
            if (lzt_lzo1x_split(s, S, out, 0, D, ops, &opn, &made, &used, err, sizeof err) != 0 || made != D || used != S)
                return UINT64_MAX;
            if (fn && fn(user, pos, D, S, out, ops, opn)) return UINT64_MAX;
            total += D;
        } else {
            if (strict && S != D) return UINT64_MAX;   /* (recognise: a stored chunk is its D bytes; arc-recognise, 12-22) */
            if (fn && fn(user, pos, D, S, s, NULL, 0)) return UINT64_MAX;
            total += S;
        }
        pos += 8 + (uint64_t)S;
        chunks++;
    }
    for (uint64_t i = pos + 4; i < n; ++i) if (f[i]) return UINT64_MAX;
    if (!chunks) return UINT64_MAX;
    *end = pos;
    return total;
}

static uint64_t total_of(const vg_reader *c, int strict)
{
    unsigned char *f = slurp(c), *out = malloc(JB_CHUNK), *ops = malloc(c->size < SR_MAX_SEG ? (size_t)c->size : 1);
    uint64_t t = UINT64_MAX, end;
    /* a quick look first: the first chunk's sizes */
    if (f && out && ops && le32(f) && le32(f) <= JB_CHUNK && le32(f + 4) <= c->size - 8)
        t = walk(f, c->size, out, ops, NULL, NULL, &end, strict);
    free(f); free(out); free(ops);
    return t;
}

/* ---- segments ----------------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = 0;
    if (s->kind == K_LZM || s->kind == K_OPS) ok = s->n > 8 && s->n - 8 < s->c_n && s->c_n <= JB_CHUNK && s->r_n > 0;
    if (s->kind == K_STORED) ok = s->n >= 8 && s->c_n == s->n - 8 && s->r_n > 0 && s->r_n <= 10;
    if (s->kind == K_END) ok = s->n >= 4 && s->c_n == 0 && s->r_n == 0;
    if (!ok) sr_seterr(err, errlen, TAG ": a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    if (s->kind == K_END) { memset(out, 0, (size_t)s->n); return VG_OK; }
    uint64_t S = s->n - 8;
    if (s->kind == K_STORED) {
        size_t at = 0;
        uint64_t D;
        if (sr_get_v(rec, (size_t)s->r_n, &at, &D) != VG_OK || at != s->r_n || D == 0 || D > S || D > JB_CHUNK) {
            sr_seterr(err, errlen, TAG ": a stored chunk's record does not read");
            return VG_ERR;
        }
        wr32(out, (uint32_t)D);
        wr32(out + 4, (uint32_t)S);
        memcpy(out + 8, content, (size_t)S);
        return VG_OK;
    }
    wr32(out, (uint32_t)s->c_n);
    wr32(out + 4, (uint32_t)S);
    int r = s->kind == K_LZM ? lzm_build(state, LZM_LZO1X, rec, (size_t)s->r_n, content, 0, s->c_n, out + 8, (size_t)S, err, errlen)
                             : lzt_lzo1x_build(rec, (size_t)s->r_n, content, s->c_n, out + 8, (size_t)S);
    if (r != 0) { sr_seterr(err, errlen, TAG ": a chunk is not made again"); return VG_ERR; }
    return VG_OK;
}

static void *g_new(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, TAG ": the record's head does not read"); return NULL; }
    lzm_ctx *x = lzm_ctx_new();
    if (!x) sr_seterr(err, errlen, TAG ": out of memory");
    return x;
}

static void g_free(void *s) { lzm_ctx_free(s); }

static const sr_plugin SP = { TAG, { 'V', 'G', 'J', 'A', 'D', 'E', 'B', '1' }, 4, gen, g_new, g_free, g_check };

/* ---- decode ------------------------------------------------------------------------------------------------------- */

typedef struct {
    sr_build *b;
    const unsigned char *f;
    lzm_memory mem;
    uint64_t lzm, ops, stored, kept;
    char *err;
    size_t errlen;
    int fail;
} dstate;

static int put_chunk(void *user, uint64_t at, uint32_t D, uint32_t S, const unsigned char *dec, const unsigned char *ops, size_t ops_n)
{
    dstate *s = user;
    const unsigned char *orig = s->f + at;
    if (!ops) {                                    /* stored */
        unsigned char v[10];
        size_t vn = sr_put_v(v, D);
        if (sr_put(s->b, K_STORED, 0, 8 + (uint64_t)S, dec, S, v, vn, s->err, s->errlen) != VG_OK) { s->fail = 1; return 1; }
        s->stored++;
        return 0;
    }
    unsigned char *body = NULL;
    size_t nb = 0;
    char why[128];
    int m = lzm_make(sr_build_state(s->b), LZM_LZO1X, ops, ops_n, dec, 0, D, &s->mem, &body, &nb, why, sizeof why);
    if (m < 0) { sr_seterr(s->err, s->errlen, TAG ": out of memory"); s->fail = 1; return 1; }
    uint32_t kind = m == 1 && nb < ops_n ? K_LZM : K_OPS;
    const unsigned char *rec = kind == K_LZM ? body : ops;
    size_t rn = kind == K_LZM ? nb : ops_n;
    int r = sr_check(s->b, sr_build_count(s->b), kind, 0, orig, 8 + (uint64_t)S, dec, D, rec, rn, s->err, s->errlen);
    if (r < 0) { free(body); s->fail = 1; return 1; }
    int rc = r ? sr_put(s->b, kind, 0, 8 + (uint64_t)S, dec, D, rec, rn, s->err, s->errlen)
               : sr_keep(s->b, orig, 8 + (uint64_t)S, dec, D, s->err, s->errlen);
    free(body);
    if (rc != VG_OK) { s->fail = 1; return 1; }
    if (!r) s->kept++;
    else if (kind == K_LZM) s->lzm++;
    else s->ops++;
    return 0;
}

static int jb_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char *f = slurp(c), *out = malloc(JB_CHUNK), *ops = malloc(c->size < SR_MAX_SEG ? (size_t)c->size : 1);
    int rc = VG_ERR;
    dstate s;
    memset(&s, 0, sizeof s);
    s.f = f; s.err = err; s.errlen = errlen;
    s.b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!s.b) goto done;
    if (!f || !out || !ops) { sr_seterr(err, errlen, TAG ": out of memory or too big"); goto done; }
    uint64_t end;
    if (walk(f, c->size, out, ops, put_chunk, &s, &end, 0) == UINT64_MAX) {
        if (!s.fail) sr_seterr(err, errlen, TAG ": not a Jade compressed .bin (chunks, a 0 word, zeros)");
        goto done;
    }
    if (sr_put(s.b, K_END, 0, c->size - end, NULL, 0, NULL, 0, err, errlen) != VG_OK) goto done;
    rc = sr_finish(s.b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, TAG ": %llu chunks by the model, %llu by their ops, %llu stored, %llu kept",
                  (unsigned long long)s.lzm, (unsigned long long)s.ops, (unsigned long long)s.stored, (unsigned long long)s.kept);
done:
    sr_build_free(s.b);
    free(f); free(out); free(ops);
    return rc;
}

/* (arc-recognise, 12-22) and the file with its BigFile size word a whole number of 2,048-byte sectors, as all 2,341 real
 * files are: a 16-byte "stored chunk" then zeros took Battlefield Vietnam's 4,104-byte pathfinding maps */
/* (arc-recmem, 12-23) total_of(c, 1)'s answer without the file whole (it held the file, up to 64 MiB, and as much again
 * for the ops): the chunks read one at a time, buffers of the largest chunk's decoded size (at most 512,000 bytes in the
 * real files, JB_CHUNK by the bounds), the zeros after the 0 word read through a window. */
static int jb_recognise(const vg_reader *c)
{
    if ((c->size + 4) % 2048 != 0 || c->size < 12 || c->size > SR_MAX_SEG) return 0;
    const uint64_t n = c->size;
    unsigned char hd[8], *s = NULL, *out = NULL, *ops = NULL, *z = NULL;
    if (sr_rd(c, 0, hd, 8) != VG_OK || !le32(hd) || le32(hd) > JB_CHUNK || le32(hd + 4) > n - 8) return 0;   /* (the quick look) */
    uint64_t pos = 0, chunks = 0;
    size_t cap = 0;
    int ok = 0;
    for (;;) {
        if (n - pos < 4 || sr_rd(c, pos, hd, 4) != VG_OK) goto done;
        const uint32_t D = le32(hd);
        if (D == 0) break;
        if (n - pos < 8 || sr_rd(c, pos + 4, hd + 4, 4) != VG_OK) goto done;
        const uint32_t S = le32(hd + 4);
        if (D > JB_CHUNK || S > n - pos - 8) goto done;
        if (S < D) {
            if (D > cap) {
                free(s); free(out); free(ops);
                s = malloc(D); out = malloc(D); ops = malloc(D);
                cap = D;
                if (!s || !out || !ops) goto done;
            }
            size_t opn = 0, used = 0;
            uint64_t made = 0;
            char err[64];
            if (sr_rd(c, pos + 8, s, S) != VG_OK || lzt_lzo1x_split(s, S, out, 0, D, ops, &opn, &made, &used, err, sizeof err) != 0
                || made != D || used != S)
                goto done;
        } else if (S != D) goto done;   /* (a stored chunk is its D bytes; arc-recognise, 12-22) */
        pos += 8 + (uint64_t)S;
        chunks++;
    }
    if (!(z = malloc(1u << 16))) goto done;
    for (uint64_t i = pos + 4; i < n;) {
        const size_t k = n - i < (1u << 16) ? (size_t)(n - i) : (1u << 16);
        if (sr_rd(c, i, z, k) != VG_OK) goto done;
        for (size_t j = 0; j < k; ++j) if (z[j]) goto done;
        i += k;
    }
    ok = chunks > 0;
done:
    free(s); free(out); free(ops); free(z);
    return ok;
}

static int jb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t t = total_of(c, 0);
    if (t == UINT64_MAX) { sr_seterr(err, errlen, TAG ": not a Jade compressed .bin (chunks, a 0 word, zeros)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, TAG ": out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, t, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static uint64_t jb_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *jb_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int jb_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void jb_encoder_close(void *e) { sr_enc_close(e); }

/* ---- version 2 (arc-lzoexact, 12-28): lzo1x_1 exactly, no fallback ---- */

enum { K2_L1 = SR_CODED, K2_STORED = SR_CODED + 1, K2_END = SR_CODED + 2 };

static int g2_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = 0;
    if (s->kind == K2_L1) ok = s->n > 8 && s->n - 8 < s->c_n && s->c_n <= JB_CHUNK && s->r_n == 0;
    if (s->kind == K2_STORED) ok = s->n >= 8 && s->c_n == s->n - 8 && s->r_n > 0 && s->r_n <= 10;
    if (s->kind == K2_END) ok = s->n >= 4 && s->c_n == 0 && s->r_n == 0;
    if (!ok) sr_seterr(err, errlen, TAG ": a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (s->kind == K2_END) { memset(out, 0, (size_t)s->n); return VG_OK; }
    uint64_t S = s->n - 8;
    if (s->kind == K2_STORED) {
        size_t at = 0;
        uint64_t D;
        if (sr_get_v(rec, (size_t)s->r_n, &at, &D) != VG_OK || at != s->r_n || D == 0 || D > S || D > JB_CHUNK) {
            sr_seterr(err, errlen, TAG ": a stored chunk's record does not read");
            return VG_ERR;
        }
        wr32(out, (uint32_t)D);
        wr32(out + 4, (uint32_t)S);
        memcpy(out + 8, content, (size_t)S);
        return VG_OK;
    }
    size_t cap = LZO1X1_BOUND(s->c_n);
    unsigned char *t = malloc(cap);
    if (!t) { sr_seterr(err, errlen, TAG ": out of memory"); return VG_ERR; }
    size_t k = lzo1x1_compress(content, (size_t)s->c_n, t, cap);
    if (k != S) { free(t); sr_seterr(err, errlen, TAG ": a chunk's lzo1x_1 stream is not its stored size"); return VG_ERR; }
    wr32(out, (uint32_t)s->c_n);
    wr32(out + 4, (uint32_t)S);
    memcpy(out + 8, t, k);
    free(t);
    return VG_OK;
}

static void *g2_new(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, TAG ": the record's head does not read"); return NULL; }
    return (void *)1;   /* (no state) */
}
static void g2_free(void *s) { (void)s; }

static const sr_plugin SP2 = { TAG, { 'V', 'G', 'J', 'A', 'D', 'E', 'B', '2' }, 3, gen2, g2_new, g2_free, g2_check };

typedef struct { sr_build *b; const unsigned char *f; uint64_t l1, stored; char *err; size_t errlen; int fail, gap; } d2state;

static int put_chunk2(void *user, uint64_t at, uint32_t D, uint32_t S, const unsigned char *dec, const unsigned char *ops, size_t ops_n)
{
    (void)ops_n;
    d2state *s = user;
    if (!ops) {
        unsigned char v[10];
        size_t vn = sr_put_v(v, D);
        if (sr_put(s->b, K2_STORED, 0, 8 + (uint64_t)S, dec, S, v, vn, s->err, s->errlen) != VG_OK) { s->fail = 1; return 1; }
        s->stored++;
        return 0;
    }
    int r = sr_check(s->b, sr_build_count(s->b), K2_L1, 0, s->f + at, 8 + (uint64_t)S, dec, D, NULL, 0, s->err, s->errlen);
    if (r < 0) { s->fail = 1; return 1; }
    if (!r) {
        sr_seterr(s->err, s->errlen, TAG ": the chunk at %llu is an LZO1X stream lzo1x_1 (LZO 1.08) does not make exactly (a gap: version 2 keeps no stream)",
                  (unsigned long long)at);
        s->fail = s->gap = 1;
        return 1;
    }
    if (sr_put(s->b, K2_L1, 0, 8 + (uint64_t)S, dec, D, NULL, 0, s->err, s->errlen) != VG_OK) { s->fail = 1; return 1; }
    s->l1++;
    return 0;
}

static int jb2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char *f = slurp(c), *out = malloc(JB_CHUNK), *ops = malloc(c->size < SR_MAX_SEG ? (size_t)c->size : 1);
    int rc = VG_ERR;
    d2state s;
    memset(&s, 0, sizeof s);
    s.f = f; s.err = err; s.errlen = errlen;
    s.b = sr_build_new(&SP2, content, record, NULL, 0, err, errlen);
    if (!s.b) goto done;
    if (!f || !out || !ops) { sr_seterr(err, errlen, TAG ": out of memory or too big"); goto done; }
    uint64_t end;
    if (walk(f, c->size, out, ops, put_chunk2, &s, &end, 0) == UINT64_MAX) {
        if (!s.fail) sr_seterr(err, errlen, TAG ": not a Jade compressed .bin (chunks, a 0 word, zeros)");
        goto done;
    }
    if (sr_put(s.b, K2_END, 0, c->size - end, NULL, 0, NULL, 0, err, errlen) != VG_OK) goto done;
    rc = sr_finish(s.b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, TAG ": %llu chunks by lzo1x_1, %llu stored", (unsigned long long)s.l1, (unsigned long long)s.stored);
done:
    sr_build_free(s.b);
    free(f); free(out); free(ops);
    return rc;
}

static uint64_t jb2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *jb2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP2, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, TAG ": a JADEBIN/2 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}

static uint64_t jb2_record_kept(const vg_reader *record);
const vg_plugin vg_plugin_jadebin2 = {
    VG_PLUGIN_ABI, "JADEBIN", 2,
    "Jade engine compressed .bin (Beyond Good & Evil: LZO1X chunks): decoded, each chunk made exactly by lzo1x_1 (LZO 1.08, clean room); "
    "record JADEBIN/2, no fallback",
    jb_recognise, jb_list, jb2_decode, jb2_encoded_size, jb2_encoder_open, jb_encode, jb_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = jb2_record_kept
};

/* ---- record_kept (arc-lzo8, 12-28): JADEBIN/2's kinds are all exact (L1 no record bytes, STORED a size, END none) ---- */
static uint64_t jb2_record_kept(const vg_reader *record)
{
    return sr_record_kept(&SP2, record, 1u << (K2_L1 - SR_CODED) | 1u << (K2_STORED - SR_CODED) | 1u << (K2_END - SR_CODED), NULL);
}

/* ---- arc-small5-b (12-22): Beyond Good & Evil's compressed .bin ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t jadebin_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_jadebin = {
    VG_PLUGIN_ABI, "JADEBIN", 1,
    "Jade engine compressed .bin (Beyond Good & Evil: LZO1X chunks): decoded, each chunk made again by the LZ model; record JADEBIN/1",
    jb_recognise, jb_list, jb_decode, jb_encoded_size, jb_encoder_open, jb_encode, jb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = jadebin_record_kept
};

/* ---- record_kept (vgplugin.h): K_LZM keeps the model's body, K_OPS the ops; K_STORED (its decoded size) and K_END are
 * layout ---- */
static uint64_t jadebin_record_kept(const vg_reader *record)
{
    return sr_record_kept(&SP, record, 1u << (K_STORED - SR_CODED) | 1u << (K_END - SR_CODED), NULL);
}
