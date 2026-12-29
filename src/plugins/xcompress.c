/* xcompress.c - the XCOMPRESS format plugin, version 1 (vgplugin.h): the Xbox 360's XMemCompress "native" streams
 * (XCompress, magic 0x0FF512EE), LZX inside. Sonic Unleashed (Xbox 360) keeps every .ar.NN archive and every member of
 * its .pfd packs so; Xbox 360 tools call them .xcompress, XNB files hold their payload the same way.
 *
 * THE FORMAT (all big-endian). A 48-byte header: the magic, the version (0x01030000), two zero words, the LZX window
 * (2^15..2^21), the partition size (what the compressor was fed at once, 512 KiB), the decoded size and the compressed
 * size (64-bit each), the largest block's decoded and compressed sizes. Then BLOCKS: each a 32-bit size and that many
 * bytes: LZX FRAMES, each a 2-byte compressed size (a 32 KiB frame) or 0xFF, a 2-byte decoded size and a 2-byte
 * compressed size (a shorter one), then its LZX payload (lzxdec.h); a frame size of 0 ends the block (the bytes after it
 * up to the block's end are kept as they are). Each block is one LZX stream (its own E8 header, window and trees).
 *
 * THE ENCODER. Microsoft's XMemCompress is the LZX compressor of Microsoft's cabinet and HTML Help tools: the LZX family
 * (lzxmakecab.h) in its ITSS variant, with a second partition of 512 KiB, makes Sonic Unleashed's streams again bit for
 * bit, but for one thing: where a stream ends in an uncompressed block of odd size, XMemCompress leaves out the pad byte
 * the LZX family writes after it (the generator leaves it out too: the block's last frame states its size). Decode tries
 * that SETTING first and MAKECAB's own (0x10000) next.
 *
 * CONTENT: the decoded bytes, one member ("data"). RECORD (segrec.h, magic "VGXCMP01"): the header (raw); per block one
 * coded segment K_BLOCK (its 4-byte size and its frames: the block's SKELETON in the record, its bytes with every frame
 * payload taken out; arg: the window bits | the setting << 8) or, when no setting makes it again, the block kept
 * (SR_KEEP: its bytes in the record, its decoded bytes in the content: the per-block fallback); any bytes after the last
 * block (raw). A block larger than a segment (SR_MAX_SEG, decoded or coded) is PARTS (K_PART): each part 32 MiB of its
 * input (the last shorter) and the frames the compressor gives while it is fed that input (its output lags its input),
 * their skeleton in the record; arg as K_BLOCK's | PART_FIRST | PART_LAST. A part is made by the compressor the part
 * before it left: an encoder asked for a later part first feeds the parts before it again (up to a block's size of
 * work, so random reads across a large block cost much more than reading it in order). A large block no setting makes
 * is refused (a kept segment holds at most SR_MAX_SEG bytes).
 *
 * Refused: a stream that does not decode, a block of more than XC_BLOCK_MAX decoded bytes, a decoded size other than
 * the header's. Bounds: every size is checked against the stream and the frame; the LZX family's work is bounded per
 * block (XC_STEPS a byte).
 */
#include "lzxdec.h"
#include "lzxmakecab.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XC_MAGIC 0x0FF512EEu
#define XC_HEAD 48u
enum { K_BLOCK = SR_CODED, K_PART = SR_CODED + 1 };
#define PART_FIRST (1u << 16)
#define PART_LAST (1u << 17)
#define PART_FRAMES 1024u            /* a part of a large block: its input is 32 MiB (1024 frames) */
#define XC_BLOCK_MAX (1ull << 30)    /* a block's decoded bytes, at most */
/* the LZX family's match finder work a decoded byte may cost (its trees have no depth limit: a bound on hostile input);
 * Sonic Unleashed's streams take up to ~150 */
#define XC_STEPS 1024u

/* the encoder settings decode tries, in order: (variant, second partition) */
static const struct { int variant; uint32_t sp; } SETTINGS[] = {
    { LZXMK_VARIANT_ITSS, 0x80000 },
    { LZXMK_VARIANT_MAKECAB, 0x10000 },
};
#define NSETTINGS (sizeof SETTINGS / sizeof SETTINGS[0])

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

typedef struct xhead { uint32_t wbits; uint64_t usz; } xhead;

static int head_read(const vg_reader *c, xhead *h)
{
    unsigned char b[XC_HEAD];
    if (c->size < XC_HEAD + 4 || sr_rd(c, 0, b, XC_HEAD) != VG_OK || be32(b) != XC_MAGIC) return 0;
    uint32_t win = be32(b + 16);
    h->wbits = 0;
    for (uint32_t w = 15; w <= 21; ++w) if (win == 1u << w) h->wbits = w;
    if (!h->wbits) return 0;
    h->usz = (uint64_t)be32(b + 24) << 32 | be32(b + 28);
    return h->usz <= (uint64_t)1 << 40;
}

/* ---- a block's frames ------------------------------------------------------------------------------------------------ */

/* Walks a block's frames: blk[0, n) after its 4-byte size. For each frame (fs decoded, cs compressed bytes at blk + at)
 * calls f; returns the bytes the frames took (up to and with the 0 that ends them, when there is one), or -1 when a frame
 * runs past the block. */
typedef int (*frame_fn)(void *u, size_t at, uint32_t fs, uint32_t cs);
static long long walk(const unsigned char *blk, size_t n, frame_fn f, void *u)
{
    size_t p = 0;
    while (p < n) {
        uint32_t fs = LZX_FRAME, cs;
        if (blk[p] == 0xFF) {
            if (n - p < 5) return -1;
            fs = (uint32_t)blk[p + 1] << 8 | blk[p + 2]; cs = (uint32_t)blk[p + 3] << 8 | blk[p + 4]; p += 5;
        } else {
            if (n - p < 2) return -1;
            cs = (uint32_t)blk[p] << 8 | blk[p + 1]; p += 2;
        }
        if (cs == 0) return (long long)p;
        if (fs == 0 || cs > n - p) return -1;
        if (f && f(u, p, fs, cs)) return -1;
        p += cs;
    }
    return (long long)p;
}

/* ---- the generator: a block from its skeleton and its decoded bytes ------------------------------------------------- */

typedef struct gstate { LzxMakecab *mk; uint64_t next_i; uint32_t chain_arg; } gstate;

typedef struct gsink {
    const unsigned char *skel; size_t skn, sp;   /* the skeleton and where its next frame header is */
    unsigned char *out; size_t on, op;           /* the block being made */
    int bad;
} gsink;

/* copies the skeleton's next frame header and takes the frame's payload from the encoder */
static int g_frame(void *a, const uint8_t *pl, uint32_t n, uint32_t unc)
{
    gsink *g = a;
    if (g->bad) return 1;
    if (g->sp >= g->skn) { g->bad = 1; return 1; }
    uint32_t fs = LZX_FRAME, cs;
    size_t h;
    if (g->skel[g->sp] == 0xFF) {
        if (g->skn - g->sp < 5) { g->bad = 1; return 1; }
        fs = (uint32_t)g->skel[g->sp + 1] << 8 | g->skel[g->sp + 2]; cs = (uint32_t)g->skel[g->sp + 3] << 8 | g->skel[g->sp + 4]; h = 5;
    } else {
        if (g->skn - g->sp < 2) { g->bad = 1; return 1; }
        cs = (uint32_t)g->skel[g->sp] << 8 | g->skel[g->sp + 1]; h = 2;
    }
    /* XMemCompress leaves out the pad byte after an uncompressed block of odd size that ends the stream (the LZX
     * family writes it): the block's last frame one byte shorter, when that byte is the pad */
    if (n == cs + 1 && pl[n - 1] == 0 && g->sp + h < g->skn && g->skel[g->sp + h] == 0 && g->skn - (g->sp + h) >= 2 && g->skel[g->sp + h + 1] == 0) n = cs;
    if (cs != n || fs != unc || cs == 0 || g->on - g->op < h + n) { g->bad = 1; return 1; }
    memcpy(g->out + g->op, g->skel + g->sp, h); g->op += h; g->sp += h;
    memcpy(g->out + g->op, pl, n); g->op += n;
    return 0;
}

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n != 0) { sr_seterr(err, errlen, "xcompress: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (!g) sr_seterr(err, errlen, "xcompress: out of memory");
    else g->next_i = UINT64_MAX;
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    LzxMakecabFree(g->mk);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    uint32_t wb = s->arg & 0xFF, st = s->arg >> 8 & 0xFF;
    int ok = s->kind == K_BLOCK ? (s->arg >> 16) == 0 && s->r_n >= 4
                                : s->kind == K_PART && (s->arg >> 18) == 0 && s->r_n >= ((s->arg & PART_FIRST) ? 4u : 0u)
                                  && ((s->arg & PART_LAST) || s->c_n % LZX_FRAME == 0);
    if (!ok || wb < 15 || wb > 21 || st >= NSETTINGS || s->r_n > s->n) {
        sr_seterr(err, errlen, "xcompress: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static int drop_frame(void *a, const uint8_t *pl, uint32_t n, uint32_t unc) { (void)a; (void)pl; (void)n; (void)unc; return 0; }

static int new_mk(gstate *G, uint32_t arg, uint64_t bytes)
{
    uint32_t wb = arg & 0xFF, st = arg >> 8 & 0xFF;
    LzxMakecabFree(G->mk);
    G->mk = LzxMakecabNew(wb, SETTINGS[st].sp);
    if (!G->mk || LzxMakecabVariant(G->mk, SETTINGS[st].variant) != LZXMK_OK) return -1;
    LzxMakecabLimit(G->mk, XC_STEPS * bytes + 1000000);
    G->chain_arg = arg & 0xFFFF;
    return 0;
}

/* feeds content[0, n) to the compressor in frames of 32 KiB (the last one shorter) */
static int feed(gstate *G, const unsigned char *content, uint64_t n, LzxFrameSink sink, void *arg)
{
    int r = LZXMK_OK;
    for (uint64_t q = 0; q < n && r == LZXMK_OK; q += LZX_FRAME)
        r = LzxMakecabCompress(G->mk, content + q, (uint32_t)(n - q < LZX_FRAME ? n - q : LZX_FRAME), 0, 0, sink, arg);
    return r;
}

/* A part of a large block: the frames the compressor gives while it is fed the part's input (its first part from a fresh
 * compressor; a later one from the compressor the part before left, made again from the parts before it when an encoder
 * asks for this part first). */
static int gen_part(gstate *G, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                    unsigned char *out, char *err, size_t errlen)
{
    uint32_t arg = s->arg;
    if (arg & PART_FIRST) {
        if (new_mk(G, arg, s->c_n)) { sr_seterr(err, errlen, "xcompress: out of memory"); return VG_ERR; }
    } else if (!G->mk || G->next_i != i || G->chain_arg != (arg & 0xFFFF)) {
        /* the parts before this one, back to the block's first: their input again */
        uint64_t j = i, total = 0;
        for (;;) {
            const sr_seg *q;
            const unsigned char *qc, *qr;
            if (j == 0 || i - j >= 64) { sr_seterr(err, errlen, "xcompress: a part's block has no first part"); return VG_ERR; }
            if (sr_fetch(src, --j, &q, &qc, &qr, err, errlen) != VG_OK) return VG_ERR;
            if (q->kind != K_PART || (q->arg & 0xFFFF) != (arg & 0xFFFF) || (q->arg & PART_LAST)) { sr_seterr(err, errlen, "xcompress: a part's block does not read"); return VG_ERR; }
            total += q->c_n;
            if (q->arg & PART_FIRST) break;
        }
        if (new_mk(G, arg, total + s->c_n)) { sr_seterr(err, errlen, "xcompress: out of memory"); return VG_ERR; }
        for (uint64_t k = j; k < i; ++k) {
            const sr_seg *q;
            const unsigned char *qc, *qr;
            if (sr_fetch(src, k, &q, &qc, &qr, err, errlen) != VG_OK) return VG_ERR;
            if (feed(G, qc, q->c_n, drop_frame, NULL) != LZXMK_OK) { sr_seterr(err, errlen, "xcompress: the LZX family does not make a part again"); return VG_ERR; }
        }
    }
    size_t lead = (arg & PART_FIRST) ? 4 : 0;
    gsink g = { rec, (size_t)s->r_n, lead, out, (size_t)s->n, lead, 0 };
    memcpy(out, rec, lead);
    int r = feed(G, content, s->c_n, g_frame, &g);
    if (r == LZXMK_OK && !g.bad && (arg & PART_LAST)) r = LzxMakecabFlush(G->mk, g_frame, &g);
    G->next_i = (arg & PART_LAST) ? UINT64_MAX : i + 1;
    if (r != LZXMK_OK || g.bad || g.skn - g.sp != g.on - g.op || (!(arg & PART_LAST) && g.sp != g.skn)) {
        G->next_i = UINT64_MAX;
        sr_seterr(err, errlen, "xcompress: the LZX family does not make a part again");
        return VG_ERR;
    }
    memcpy(out + g.op, rec + g.sp, g.skn - g.sp);
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    gstate *G = state;
    if (s->kind == K_PART) return gen_part(G, src, i, s, content, rec, out, err, errlen);
    uint32_t wb = s->arg & 0xFF, st = s->arg >> 8;
    /* a fresh compressor per block (a block is a stream of its own) */
    G->next_i = UINT64_MAX;
    LzxMakecabFree(G->mk);
    G->mk = LzxMakecabNew(wb, SETTINGS[st].sp);
    if (!G->mk || LzxMakecabVariant(G->mk, SETTINGS[st].variant) != LZXMK_OK) { sr_seterr(err, errlen, "xcompress: out of memory"); return VG_ERR; }
    LzxMakecabLimit(G->mk, XC_STEPS * s->c_n + 1000000);
    gsink g = { rec, (size_t)s->r_n, 4, out, (size_t)s->n, 4, 0 };
    memcpy(out, rec, 4);
    int r = LZXMK_OK;
    /* fed frame by frame, as the skeleton's frame headers (back to back in it) state their decoded sizes */
    size_t hp = 4;
    for (uint64_t q = 0; q < s->c_n && r == LZXMK_OK;) {
        uint32_t fs = LZX_FRAME;
        if (hp >= g.skn) { g.bad = 1; break; }
        if (rec[hp] == 0xFF) { if (g.skn - hp < 5) { g.bad = 1; break; } fs = (uint32_t)rec[hp + 1] << 8 | rec[hp + 2]; hp += 5; }
        else hp += 2;
        if (fs == 0 || fs > s->c_n - q) { g.bad = 1; break; }
        r = LzxMakecabCompress(G->mk, content + q, fs, 0, 0, g_frame, &g);
        q += fs;
    }
    if (r == LZXMK_OK && !g.bad) r = LzxMakecabFlush(G->mk, g_frame, &g);
    if (r != LZXMK_OK || g.bad || g.skn - g.sp != g.on - g.op) { sr_seterr(err, errlen, "xcompress: the LZX family does not make a block again"); return VG_ERR; }
    memcpy(out + g.op, rec + g.sp, g.skn - g.sp);
    return VG_OK;
}

static const sr_plugin SP = { "xcompress", { 'V', 'G', 'X', 'C', 'M', 'P', '0', '1' }, 2, gen, g_new, g_free, g_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int xc_recognise(const vg_reader *c)
{
    xhead h;
    return head_read(c, &h);
}

static int xc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xhead h;
    if (!head_read(c, &h)) { sr_seterr(err, errlen, "xcompress: not an XMemCompress stream (0x0FF512EE and a window of 2^15..2^21)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "xcompress: out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, h.usz, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

typedef struct dctx { lzxdec *d; const unsigned char *blk; unsigned char *dec; size_t dn, dcap; unsigned char *skel; size_t skn; size_t last; const char *why; } dctx;

static int d_frame(void *u, size_t at, uint32_t fs, uint32_t cs)
{
    dctx *x = u;
    if (fs > x->dcap - x->dn) { x->why = "a block decodes to more than its limit"; return 1; }
    size_t used;
    const char *why = lzxdec_frame(x->d, x->blk + at, cs, fs, x->dec + x->dn, &used);
    if (why) { x->why = why; return 1; }
    x->dn += fs;
    /* the skeleton: the block's bytes from the last payload's end to this payload's start */
    memcpy(x->skel + x->skn, x->blk + x->last, at - x->last);
    x->skn += at - x->last;
    x->last = at + cs;
    return 0;
}

/* ---- a block larger than a segment: its parts ------------------------------------------------------------------- */

typedef struct flist { size_t *hdr, *pay; uint32_t *cs; size_t n, cap; size_t end; } flist;
static int f_collect(void *u, size_t at, uint32_t fs, uint32_t cs)
{
    (void)fs;
    flist *f = u;
    if (f->n == f->cap) {
        size_t nc = f->cap ? f->cap * 2 : 1024;
        size_t *a = realloc(f->hdr, nc * sizeof *a);
        if (a) f->hdr = a;
        size_t *b = realloc(f->pay, nc * sizeof *b);
        if (b) f->pay = b;
        uint32_t *c = realloc(f->cs, nc * sizeof *c);
        if (c) f->cs = c;
        if (!a || !b || !c) return 1;
        f->cap = nc;
    }
    f->pay[f->n] = at; f->cs[f->n] = cs;
    f->hdr[f->n] = f->n ? f->end : 0;   /* frames lie back to back: a header begins where the frame before ends */
    f->end = at + cs;
    f->n++;
    return 0;
}

/* the compressor's frames compared with the block's, one by one */
typedef struct psink { const unsigned char *blk; const flist *f; size_t fi; int bad; } psink;
static int p_frame(void *a, const uint8_t *pl, uint32_t n, uint32_t unc)
{
    (void)unc;
    psink *p = a;
    if (p->bad || p->fi >= p->f->n) { p->bad = 1; return 1; }
    uint32_t cs = p->f->cs[p->fi];
    if (n == cs + 1 && pl[n - 1] == 0 && p->fi + 1 == p->f->n) n = cs;   /* the pad XMemCompress leaves out */
    if (n != cs || memcmp(p->blk + p->f->pay[p->fi], pl, n)) { p->bad = 1; return 1; }
    p->fi++;
    return 0;
}

/* the block blk[0, n) (its 4-byte size, frames, the bytes after them) decoded to dec[0, dn), as parts of PART_FRAMES
 * frames of input. VG_OK, or VG_ERR (err set) when no setting makes it again or a part does not fit a segment. */
static int put_parts(sr_build *b, uint32_t wbits, int *pref, const unsigned char *blk, size_t n, const unsigned char *dec,
                     size_t dn, char *err, size_t errlen)
{
    flist f = { 0 };
    size_t nch = (dn + LZX_FRAME - 1) / LZX_FRAME;
    size_t *emitted = malloc((nch ? nch : 1) * sizeof *emitted);
    unsigned char *skel = NULL;
    int rc = VG_ERR, st = -1;
    gstate G = { NULL, UINT64_MAX, 0 };
    if (!emitted || walk(blk + 4, n - 4, f_collect, &f) < 0) { sr_seterr(err, errlen, "xcompress: out of memory"); goto done; }
    for (size_t k = 0; k < f.n; ++k) { f.pay[k] += 4; f.hdr[k] += 4; }   /* (offsets of blk, after its size) */
    for (size_t k = 0; k < NSETTINGS && st < 0; ++k) {
        int s2 = (int)((*pref + k) % NSETTINGS);
        if (new_mk(&G, wbits | (uint32_t)s2 << 8, dn)) { sr_seterr(err, errlen, "xcompress: out of memory"); goto done; }
        psink p = { blk, &f, 0, 0 };
        int r = LZXMK_OK;
        for (size_t c = 0; c < nch && r == LZXMK_OK && !p.bad; ++c) {
            size_t q = c * LZX_FRAME;
            r = LzxMakecabCompress(G.mk, dec + q, (uint32_t)(dn - q < LZX_FRAME ? dn - q : LZX_FRAME), 0, 0, p_frame, &p);
            emitted[c] = p.fi;
        }
        if (r == LZXMK_OK && !p.bad) r = LzxMakecabFlush(G.mk, p_frame, &p);
        if (r == LZXMK_OK && !p.bad && p.fi == f.n) st = s2;
    }
    LzxMakecabFree(G.mk);
    if (st < 0) { sr_seterr(err, errlen, "xcompress: a block of more than %u bytes that no setting makes again", SR_MAX_SEG); goto done; }
    *pref = st;
    skel = malloc(n);
    if (!skel) { sr_seterr(err, errlen, "xcompress: out of memory"); goto done; }
    for (size_t c0 = 0; c0 < nch; c0 += PART_FRAMES) {
        size_t c1 = c0 + PART_FRAMES < nch ? c0 + PART_FRAMES : nch;
        int first = c0 == 0, last = c1 == nch;
        size_t f0 = first ? 0 : emitted[c0 - 1], f1 = last ? f.n : emitted[c1 - 1];
        size_t start = first ? 0 : (f0 < f.n ? f.hdr[f0] : f.end + 4);
        size_t end = last ? n : (f1 < f.n ? f.hdr[f1] : f.end + 4);
        size_t sk = 0, at = start;
        for (size_t k = f0; k < f1; ++k) { memcpy(skel + sk, blk + at, f.pay[k] - at); sk += f.pay[k] - at; at = f.pay[k] + f.cs[k]; }
        if (at < end) { memcpy(skel + sk, blk + at, end - at); sk += end - at; }
        size_t q0 = c0 * LZX_FRAME, q1 = c1 * LZX_FRAME < dn ? c1 * LZX_FRAME : dn;
        uint32_t arg = wbits | (uint32_t)st << 8 | (first ? PART_FIRST : 0) | (last ? PART_LAST : 0);
        if (end - start > SR_MAX_SEG) { sr_seterr(err, errlen, "xcompress: a part of a block does not fit a segment"); goto done; }
        int r = sr_check(b, sr_build_count(b), K_PART, arg, blk + start, end - start, dec + q0, q1 - q0, skel, sk, err, errlen);
        if (r <= 0) { if (!r) sr_seterr(err, errlen, "xcompress: a part of a block is not made again"); goto done; }
        if (sr_put(b, K_PART, arg, end - start, dec + q0, q1 - q0, skel, sk, err, errlen) != VG_OK) goto done;
    }
    rc = VG_OK;
done:
    free(f.hdr); free(f.pay); free(f.cs); free(emitted); free(skel);
    return rc;
}

static int xc_decode_x(const vg_reader *c, vg_writer *content, vg_writer *record, int nofb, char *err, size_t errlen)
{
    xhead h;
    if (!head_read(c, &h)) { sr_seterr(err, errlen, "xcompress: not an XMemCompress stream"); return VG_ERR; }
    int rc = VG_ERR, pref = 0;
    unsigned char *blk = NULL, *dec = NULL, *skel = NULL;
    lzxdec *d = lzxdec_new(h.wbits);
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b || !d) { if (b) sr_seterr(err, errlen, "xcompress: out of memory"); goto done; }
    if (sr_raw(b, c, 0, XC_HEAD, err, errlen) != VG_OK) goto done;
    uint64_t pos = XC_HEAD, total = 0;
    while (total < h.usz) {
        unsigned char sz[4];
        if (c->size - pos < 4 || sr_rd(c, pos, sz, 4) != VG_OK) { sr_seterr(err, errlen, "xcompress: a block at %llu runs past the stream", (unsigned long long)pos); goto done; }
        uint32_t bn = be32(sz);
        if (bn > c->size - pos - 4 || bn > XC_BLOCK_MAX) { sr_seterr(err, errlen, "xcompress: a block at %llu runs past the stream or its limit", (unsigned long long)pos); goto done; }
        size_t n = (size_t)bn + 4;
        free(blk); free(skel);
        blk = malloc(n); skel = malloc(n);
        if (!blk || !skel) { sr_seterr(err, errlen, "xcompress: out of memory"); goto done; }
        if (sr_rd(c, pos, blk, n) != VG_OK) { sr_seterr(err, errlen, "xcompress: a block does not read"); goto done; }
        /* decode it: one LZX stream */
        uint64_t left = h.usz - total;
        size_t dcap = left < XC_BLOCK_MAX ? (size_t)left : (size_t)XC_BLOCK_MAX;
        free(dec);
        dec = malloc(dcap ? dcap : 1);
        if (!dec) { sr_seterr(err, errlen, "xcompress: out of memory"); goto done; }
        lzxdec_reset(d);
        memcpy(skel, blk, 4);
        dctx x = { d, blk + 4, dec, 0, dcap, skel + 4, 0, 0, NULL };
        long long used = walk(blk + 4, n - 4, d_frame, &x);
        if (used < 0 || x.why) { sr_seterr(err, errlen, "xcompress: the block at %llu does not decode (%s)", (unsigned long long)pos, x.why ? x.why : "a frame runs past it"); goto done; }
        if (x.dn == 0) { sr_seterr(err, errlen, "xcompress: a block of no frames before the stream's end"); goto done; }
        memcpy(skel + 4 + x.skn, blk + 4 + x.last, n - 4 - x.last);
        size_t skn = 4 + x.skn + (n - 4 - x.last);
        if (x.dn > SR_MAX_SEG || n > SR_MAX_SEG) {
            /* larger than a segment: in parts, each made by the compressor the part before left */
            if (put_parts(b, h.wbits, &pref, blk, n, dec, x.dn, err, errlen) != VG_OK) goto done;
            total += x.dn;
            pos += n;
            continue;
        }
        /* made again by a setting of the LZX family, the one that made the last block first */
        int made = 0;
        for (size_t k = 0; k < NSETTINGS && !made; ++k) {
            int st = (int)((pref + k) % NSETTINGS);
            uint32_t arg = h.wbits | (uint32_t)st << 8;
            int r = sr_check(b, sr_build_count(b), K_BLOCK, arg, blk, n, dec, x.dn, skel, skn, err, errlen);
            if (r < 0) goto done;
            if (r) {
                if (sr_put(b, K_BLOCK, arg, n, dec, x.dn, skel, skn, err, errlen) != VG_OK) goto done;
                made = 1; pref = st;
            }
        }
        if (!made && nofb) {
            /* (version 2) no block kept: a block no setting makes is a gap, the stream refused */
            sr_seterr(err, errlen, "xcompress: the block at %llu is made by no setting of the LZX family (version 2 keeps no block)", (unsigned long long)pos);
            goto done;
        }
        if (!made && sr_keep(b, blk, n, dec, x.dn, err, errlen) != VG_OK) goto done;
        total += x.dn;
        pos += n;
    }
    if (pos < c->size && sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
done:
    free(blk); free(skel); free(dec);
    lzxdec_free(d);
    sr_build_free(b);
    return rc;
}

static int xc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return xc_decode_x(c, content, record, 0, err, errlen);
}

static uint64_t xc_encoded_size(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP, ct, r, e, el); }
static void *xc_encoder_open(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP, ct, r, e, el); }
static int xc_encode(void *enc, uint64_t at, void *buf, size_t n, char *e, size_t el) { return sr_enc_read(enc, at, buf, n, e, el); }
static void xc_encoder_close(void *enc) { sr_enc_close(enc); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t xcompress_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_xcompress = {
    VG_PLUGIN_ABI,
    "XCOMPRESS",
    1,
    "Xbox 360 XMemCompress native stream (0x0FF512EE, LZX; Sonic Unleashed's .ar.NN and .pfd members): made again by the LZX family",
    xc_recognise,
    xc_list,
    xc_decode,
    xc_encoded_size,
    xc_encoder_open,
    xc_encode,
    xc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = xcompress_record_kept
};

/* ---- record_kept (vgplugin.h): K_BLOCK and K_PART keep a block's skeleton (its sizes and frame headers, the setting in
 * arg): exact; SR_KEEP keeps its bytes ---- */
static uint64_t xcompress_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 3u, NULL); }

/* VERSION 2 (arc-lzx, 29 December): version 1's exact path, every block made again by a setting of the LZX family (the
 * ITSS variant with a 512 KiB second partition, the setting XMemCompress is, then MAKECAB's own), a block larger than a
 * segment in parts, with no fallback: a block no setting makes is refused (version 1 kept its bytes, SR_KEEP) and the
 * encoder closes no record that keeps one. The same record (VGXCMP01) as version 1's, byte for byte, wherever version 1
 * kept nothing; record_kept 0 for it. Every XMemCompress stream of Sonic Unleashed (1,188 bare streams and 9,102 .pfd
 * members) is made by version 1's coded segments alone, so version 2 changes none of them. XMemCompress is not a newer
 * compressor than Microsoft's cabinet tools': it is cabinet.dll's own LZX (the ITSS variant, which Windows Server 2022's
 * cabinet.dll still makes: CAB 12), fed in 512 KiB partitions. */
static int xc_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return xc_decode_x(c, content, record, 1, err, errlen);
}

static void *xc_encoder_open2(const vg_reader *ct, const vg_reader *r, char *e, size_t el)
{
    const uint64_t k = xcompress_record_kept(r);
    if (k != 0) {
        if (e && el) snprintf(e, el, k == UINT64_MAX ? "xcompress: the record does not read" : "xcompress: the record keeps %llu bytes (a block no setting makes): version 2 closes no fallback", (unsigned long long)k);
        return NULL;
    }
    return sr_enc_open(&SP, ct, r, e, el);
}

const vg_plugin vg_plugin_xcompress2 = {
    VG_PLUGIN_ABI,
    "XCOMPRESS",
    2,
    "Xbox 360 XMemCompress native stream (0x0FF512EE, LZX; Sonic Unleashed's .ar.NN and .pfd members): made again by the LZX family, "
    "a block no setting makes refused (no fallback)",
    xc_recognise,
    xc_list,
    xc_decode2,
    xc_encoded_size,
    xc_encoder_open2,
    xc_encode,
    xc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = xcompress_record_kept
};
