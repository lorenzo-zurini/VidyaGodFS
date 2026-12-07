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
 * coded segment (its 4-byte size and its frames: the block's SKELETON in the record, its bytes with every frame payload
 * taken out; arg: the window bits | the setting << 8) or, when no setting makes it again, the block kept (SR_KEEP: its
 * bytes in the record, its decoded bytes in the content: the per-block fallback); any bytes after the last block (raw).
 *
 * Refused: a stream that does not decode, a block decoding to more than SR_MAX_SEG bytes, a decoded size other than the
 * header's. Bounds: every size is checked against the stream and the frame; the LZX family's work is bounded per block.
 */
#include "lzxdec.h"
#include "lzxmakecab.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define XC_MAGIC 0x0FF512EEu
#define XC_HEAD 48u
enum { K_BLOCK = SR_CODED };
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

typedef struct gstate { LzxMakecab *mk; uint32_t mk_wbits; int mk_setting; } gstate;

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
    uint32_t wb = s->arg & 0xFF, st = s->arg >> 8;
    if (s->kind != K_BLOCK || wb < 15 || wb > 21 || st >= NSETTINGS || s->r_n < 4 || s->r_n > s->n) {
        sr_seterr(err, errlen, "xcompress: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *G = state;
    uint32_t wb = s->arg & 0xFF, st = s->arg >> 8;
    /* a fresh compressor per block (a block is a stream of its own) */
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

static const sr_plugin SP = { "xcompress", { 'V', 'G', 'X', 'C', 'M', 'P', '0', '1' }, 1, gen, g_new, g_free, g_check };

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

static int xc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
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
        if (bn > c->size - pos - 4 || bn > SR_MAX_SEG - 4) { sr_seterr(err, errlen, "xcompress: a block at %llu runs past the stream or its limit", (unsigned long long)pos); goto done; }
        size_t n = (size_t)bn + 4;
        free(blk); free(skel);
        blk = malloc(n); skel = malloc(n);
        if (!blk || !skel) { sr_seterr(err, errlen, "xcompress: out of memory"); goto done; }
        if (sr_rd(c, pos, blk, n) != VG_OK) { sr_seterr(err, errlen, "xcompress: a block does not read"); goto done; }
        /* decode it: one LZX stream */
        uint64_t left = h.usz - total;
        size_t dcap = left < SR_MAX_SEG ? (size_t)left : SR_MAX_SEG;
        if (!dec) { dec = malloc(SR_MAX_SEG); if (!dec) { sr_seterr(err, errlen, "xcompress: out of memory"); goto done; } }
        lzxdec_reset(d);
        memcpy(skel, blk, 4);
        dctx x = { d, blk + 4, dec, 0, dcap, skel + 4, 0, 0, NULL };
        long long used = walk(blk + 4, n - 4, d_frame, &x);
        if (used < 0 || x.why) { sr_seterr(err, errlen, "xcompress: the block at %llu does not decode (%s)", (unsigned long long)pos, x.why ? x.why : "a frame runs past it"); goto done; }
        if (x.dn == 0) { sr_seterr(err, errlen, "xcompress: a block of no frames before the stream's end"); goto done; }
        memcpy(skel + 4 + x.skn, blk + 4 + x.last, n - 4 - x.last);
        size_t skn = 4 + x.skn + (n - 4 - x.last);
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

static uint64_t xc_encoded_size(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP, ct, r, e, el); }
static void *xc_encoder_open(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP, ct, r, e, el); }
static int xc_encode(void *enc, uint64_t at, void *buf, size_t n, char *e, size_t el) { return sr_enc_read(enc, at, buf, n, e, el); }
static void xc_encoder_close(void *enc) { sr_enc_close(enc); }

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
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
