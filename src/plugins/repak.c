/* repak.c - the REPAK format plugin, version 1 (vgplugin.h): the .pak files of Resident Evil's PC port (1997: JPN/objspr
 * and JPN/stage1 to 5 of the MediaKite edition), each one TIM picture compressed with relzw.h's LZW. Segments and record:
 * segrec.h. It reads no side inputs.
 *
 * MEMBER: one file, "data", the decoded bytes. SEGMENTS: the stream (up to the byte holding its end code) is K_LZW when
 * relzw_encode makes it again (no record), else SR_KEEP; bytes after it are RAW.
 *
 * Recognised (the file has no magic; the converter offers it only .pak files): at most 64 MiB, and its codes walked
 * without decoding them (every one a byte, a control code or an entry the dictionary has) end in the end code within
 * its last byte, the bits after it zero; and (arc-recognise, 12-22) the decoded bytes one whole PlayStation TIM, its
 * CLUT and image blocks ending exactly at the decoded size (8-byte records of SimCity 4, Splinter Cell and Myst passed
 * the walk; all 1,112 real .pak files are such TIMs, 596 of them 320 x 240 backgrounds whose block length counts only
 * the pixels, not the block's 12-byte head). What it lists and decodes is unchanged, so the version stays. (arc-recmem,
 * 12-23: recognise walks the stream through a 64 KiB window and keeps only the TIM's heads of the decoded bytes, and
 * stops once they say the stream is no TIM or it has made more than the TIM's size; the same answer in fixed memory.)
 */
#include "relzw.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

enum { K_LZW = SR_CODED };
#define MAXIN SR_MAX_SEG

/* the stream's length when its codes walk to an end code (no output made): 0 when they do not */
static size_t walk(const unsigned char *s, size_t n, uint64_t *out_n)
{
    uint64_t pos = 0, nbits = (uint64_t)n * 8, made = 0;
    unsigned bits = 9, nxt = 259;
    int prev = 0;
    uint32_t *len = malloc(32768 * sizeof *len);
    if (!len) return 0;
    for (unsigned i = 0; i < 256; ++i) len[i] = 1;
    unsigned last = 0;
    for (;;) {
        if (nbits - pos < bits) break;
        unsigned c = 0;
        for (unsigned k = 0; k < bits; ++k, ++pos) c = c << 1 | ((s[pos >> 3] >> (7 - (pos & 7))) & 1);
        if (c == 256) {
            free(len);
            for (uint64_t p = pos; p < ((pos + 7) & ~(uint64_t)7); ++p) if ((s[p >> 3] >> (7 - (p & 7))) & 1) return 0;
            *out_n = made;
            return (size_t)((pos + 7) >> 3);
        }
        if (c == 257) { if (bits >= 15) break; ++bits; continue; }
        if (c == 258) { bits = 9; nxt = 259; prev = 0; continue; }
        uint32_t L;
        if (c < 256 || (c >= 259 && c < nxt)) L = len[c];
        else if (c == nxt && prev && nxt < 32768) L = len[last] + 1;
        else break;
        if (prev && nxt < 32768) { len[nxt] = len[last] + 1; ++nxt; }
        made += L;
        last = c;
        prev = 1;
    }
    free(len);
    return 0;
}

static uint32_t rd32le(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* (arc-recognise, 12-22) the size of the PlayStation TIM at d[0, n) from its blocks (0: not a TIM): 10 00 00 00, flags
 * 0-3 (4, 8, 16, 24 bits a pixel) or 8-9 (4 or 8 with a CLUT), the CLUT block when there is one and the image block,
 * each its length (its 12-byte head counted), x, y, width (16-bit units) and height, and at least width x height words */
/* (the TIM's size is read by rw_tim_size below, from the bytes the walk keeps) */

/* (arc-recmem, 12-23) recognise without holding the file or its decoded bytes (it held both, up to 64 MiB each): the walk
 * runs over a window of the stream, and of the decoded bytes it keeps only the ones tim_size looks at (the TIM's head
 * and, with a CLUT, the image block's head after it), taken from each string as it is made. The answer is the same:
 * relzw_decode makes, from a stream that walks to its end code, exactly the bytes the walk counted. */
#define RWIN (64u << 10)
#define TIMHEAD 20u
typedef struct rwalk {
    const vg_reader *r;
    uint64_t base; size_t wn;
    unsigned char win[RWIN];
    uint16_t pre[32768];
    unsigned char ch[32768], fch[32768];
    uint32_t len[32768];
    unsigned char tmp[32768 + 1];
    unsigned char head[TIMHEAD], blk[12];
    uint64_t r2;          /* where the image block's head is (UINT64_MAX: not known yet, or no CLUT) */
    int r2set, bad;
} rwalk;

static unsigned rw_byte(rwalk *w, uint64_t q)
{
    if (q < w->base || q - w->base >= w->wn) {
        w->base = q;
        w->wn = w->r->size - q < RWIN ? (size_t)(w->r->size - q) : RWIN;
        if (w->r->read(w->r->ctx, q, w->win, w->wn) != VG_OK) { w->wn = 0; w->bad = 1; return 0; }
    }
    return w->win[q - w->base];
}

/* the string of code c (length L; with extra >= 0 the KwKwK string: c's and its first byte again) put at decoded
 * offset o: the bytes of it tim_size will look at kept */
static void rw_emit(rwalk *w, unsigned c, uint32_t L, int extra, uint64_t o)
{
    const uint64_t n = (uint64_t)L + (extra >= 0);
    const int in_head = o < TIMHEAD, in_blk = w->r2set && w->r2 != UINT64_MAX && o < w->r2 + 12 && o + n > w->r2;
    if (!in_head && !in_blk) return;
    unsigned x = c;
    for (uint32_t k = L; k-- > 0;) { w->tmp[k] = w->ch[x]; x = w->pre[x]; }
    if (extra >= 0) w->tmp[L] = w->tmp[0];
    for (uint64_t k = 0; k < n; ++k) if (o + k < TIMHEAD) w->head[o + k] = w->tmp[k];
    if (!w->r2set && o + n >= TIMHEAD) {
        /* the head is whole: with a CLUT, where tim_size reads the image block's head (8 + the CLUT block's step) */
        const uint32_t fl = rd32le(w->head + 4);
        w->r2 = UINT64_MAX;
        if (fl & 8) {
            const uint64_t b = rd32le(w->head + 8), bw = (uint64_t)w->head[16] | (uint64_t)w->head[17] << 8;
            const uint64_t bh = (uint64_t)w->head[18] | (uint64_t)w->head[19] << 8;
            w->r2 = 8 + (b == 2 * bw * bh ? b + 12 : b);
        }
        w->r2set = 1;
    }
    if (w->r2set && w->r2 != UINT64_MAX)
        for (uint64_t k = 0; k < n; ++k) if (o + k >= w->r2 && o + k < w->r2 + 12) w->blk[o + k - w->r2] = w->tmp[k];
}

/* the TIM's size (as above) over the kept bytes: the head at 0 and the image block's head at r2 */
static uint64_t rw_tim_size(const rwalk *w, uint64_t n)
{
    const uint32_t fl = n < 20 ? 0xFF : rd32le(w->head + 4);
    if (n < 20 || rd32le(w->head) != 0x10 || !(fl <= 3 || fl == 8 || fl == 9)) return 0;
    uint64_t at = 8;
    for (int blk = (fl & 8) ? 0 : 1; blk < 2; ++blk) {
        if (n - at < 12) return 0;
        const unsigned char *d = at == 8 ? w->head + 8 : at == w->r2 ? w->blk : NULL;
        if (!d) return 0;
        const uint64_t b = rd32le(d), bw = (uint64_t)d[8] | (uint64_t)d[9] << 8;
        const uint64_t bh = (uint64_t)d[10] | (uint64_t)d[11] << 8;
        const uint64_t step = b == 2 * bw * bh ? b + 12 : b;
        if (step < 12 + 2 * bw * bh || step > n - at) return 0;
        at += step;
    }
    return at;
}

/* what the walk's decoded size must come to once the kept heads say (rw_tim_size(made) == made holds exactly when made is
 * this): 0 while the image block's head is not all made yet, UINT64_MAX when no size can do (not a TIM) */
static uint64_t rw_expect(const rwalk *w, uint64_t made)
{
    const uint32_t fl = rd32le(w->head + 4);
    if (rd32le(w->head) != 0x10 || !(fl <= 3 || fl == 8 || fl == 9)) return UINT64_MAX;
    uint64_t at = 8;
    for (int blk = (fl & 8) ? 0 : 1; blk < 2; ++blk) {
        if (at != 8 && at != w->r2) return UINT64_MAX;
        if (at != 8 && made < w->r2 + 12) return 0;
        const unsigned char *d = at == 8 ? w->head + 8 : w->blk;
        const uint64_t b = rd32le(d), bw = (uint64_t)d[8] | (uint64_t)d[9] << 8;
        const uint64_t bh = (uint64_t)d[10] | (uint64_t)d[11] << 8;
        const uint64_t step = b == 2 * bw * bh ? b + 12 : b;
        if (step < 12 + 2 * bw * bh) return UINT64_MAX;
        at += step;
    }
    return at;
}

static int repak_recognise(const vg_reader *c)
{
    if (c->size < 3 || c->size > MAXIN) return 0;
    unsigned char h[2];
    if (sr_rd(c, 0, h, 2) != VG_OK || ((unsigned)h[0] << 1 | h[1] >> 7) >= 256) return 0;   /* (the first code: a byte) */
    rwalk *w = malloc(sizeof *w);
    if (!w) return 0;
    w->r = c; w->base = 0; w->wn = 0; w->r2 = UINT64_MAX; w->r2set = 0; w->bad = 0;
    for (unsigned i = 0; i < 256; ++i) { w->len[i] = 1; w->ch[i] = w->fch[i] = (unsigned char)i; w->pre[i] = 0; }
    /* walk's loop, a byte at a time through the window */
    uint64_t pos = 0, nbits = c->size * 8, made = 0, end = 0;
    unsigned bits = 9, nxt = 259, last = 0;
    int prev = 0, ok = 0;
    for (;;) {
        if (nbits - pos < bits) break;
        unsigned code = 0;
        for (unsigned k = 0; k < bits; ++k, ++pos) code = code << 1 | ((rw_byte(w, pos >> 3) >> (7 - (pos & 7))) & 1);
        if (w->bad) break;
        if (code == 256) {
            ok = 1;
            for (uint64_t p = pos; p < ((pos + 7) & ~(uint64_t)7); ++p) if ((rw_byte(w, p >> 3) >> (7 - (p & 7))) & 1) ok = 0;
            end = (pos + 7) >> 3;
            break;
        }
        if (code == 257) { if (bits >= 15) break; ++bits; continue; }
        if (code == 258) { bits = 9; nxt = 259; prev = 0; continue; }
        uint32_t L;
        unsigned first;
        if (code < 256 || (code >= 259 && code < nxt)) { L = w->len[code]; first = w->fch[code]; rw_emit(w, code, L, -1, made); }
        else if (code == nxt && prev && nxt < 32768) { L = w->len[last] + 1; first = w->fch[last]; rw_emit(w, last, L - 1, (int)first, made); }
        else break;
        if (prev && nxt < 32768) {
            w->len[nxt] = w->len[last] + 1;
            w->pre[nxt] = (uint16_t)last;
            w->ch[nxt] = (unsigned char)first;
            w->fch[nxt] = w->fch[last];
            ++nxt;
        }
        made += L;
        last = code;
        prev = 1;
        if (w->r2set) {   /* (the walk stops once the heads say no size can do, or it has made more than the TIM's) */
            const uint64_t e = rw_expect(w, made);
            if (e == UINT64_MAX || (e && made > e)) break;
        }
    }
    ok = ok && !w->bad && end == c->size && made > 0 && made <= SR_MAX_SEG && rw_tim_size(w, made) == made;
    free(w);
    return ok;
}

typedef struct gstate { relzw *w; unsigned char *tmp; size_t cap; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "repak: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (g) g->w = relzw_new();
    if (!g || !g->w) { free(g); sr_seterr(err, errlen, "repak: out of memory"); return NULL; }
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    relzw_free(g->w);
    free(g->tmp);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_LZW || s->arg || s->r_n) { sr_seterr(err, errlen, "repak: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i; (void)rec;
    gstate *g = state;
    if (relzw_encode(g->w, content, (size_t)s->c_n, out, (size_t)s->n) != s->n) { sr_seterr(err, errlen, "repak: LZW does not make the file again"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP = { "repak", { 'V', 'G', 'R', 'E', 'P', 'A', 'K', '1' }, 1, gen, g_new, g_free, g_check };

/* the stream: its length and decoded length */
static int scan(const vg_reader *c, unsigned char **s, size_t *used, uint64_t *dn, char *err, size_t errlen)
{
    if (c->size < 3 || c->size > MAXIN) { sr_seterr(err, errlen, "repak: not a Resident Evil .pak (3 bytes to 64 MiB)"); return VG_ERR; }
    *s = malloc((size_t)c->size);
    if (!*s) { sr_seterr(err, errlen, "repak: out of memory"); return VG_ERR; }
    if (sr_rd(c, 0, *s, (size_t)c->size) != VG_OK) { free(*s); *s = NULL; sr_seterr(err, errlen, "repak: the file does not read"); return VG_ERR; }
    *used = walk(*s, (size_t)c->size, dn);
    if (!*used || *dn > SR_MAX_SEG) { free(*s); *s = NULL; sr_seterr(err, errlen, "repak: its codes do not end in an end code"); return VG_ERR; }
    return VG_OK;
}

static int repak_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *s;
    size_t used;
    uint64_t dn;
    if (scan(c, &s, &used, &dn, err, errlen) != VG_OK) return VG_ERR;
    free(s);
    vg_extent x = { 0, dn };
    vg_member m = { "data", dn, VG_FILE, VG_IN_CONTENT, NULL, dn ? 1 : 0, &x };
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { sr_seterr(err, errlen, "repak: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

static int repak_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char *s, *d = NULL;
    size_t used, got = 0;
    uint64_t dn;
    if (scan(c, &s, &used, &dn, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    relzw *w = relzw_new();
    d = malloc((size_t)dn + 1);
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!w || !d || !b) { if (b) sr_seterr(err, errlen, "repak: out of memory"); goto done; }
    if (relzw_decode(w, s, used, d, (size_t)dn, &got) != used || got != dn) { sr_seterr(err, errlen, "repak: the stream does not decode"); goto done; }
    int r = sr_check(b, 0, K_LZW, 0, s, used, d, dn, NULL, 0, err, errlen);
    if (r < 0) goto done;
    if (r) { if (sr_put(b, K_LZW, 0, used, d, dn, NULL, 0, err, errlen) != VG_OK) goto done; }
    else if (sr_keep(b, s, used, d, dn, err, errlen) != VG_OK) goto done;
    if (sr_raw(b, c, used, c->size - used, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "repak: %s", r ? "made again by LZW" : "kept");
done:
    sr_build_free(b);
    relzw_free(w);
    free(s);
    free(d);
    return rc;
}

static uint64_t repak_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *repak_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int repak_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void repak_encoder_close(void *e) { sr_enc_close(e); }

/* ---- stage2-archives (12-16): Resident Evil PC's .pak pictures ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t repak_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_repak = {
    VG_PLUGIN_ABI, "REPAK", 1,
    "Resident Evil (PC, 1997) .pak picture: one TIM in Capcom's LZW (9 to 15 bits, codes 256 end, 257 wider, 258 clear), made again",
    repak_recognise, repak_list, repak_decode, repak_encoded_size, repak_encoder_open, repak_encode, repak_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = repak_record_kept
};

/* ---- record_kept (vgplugin.h): K_LZW is relzw_encode's stream (no record bytes): exact; SR_KEEP keeps its bytes ---- */
static uint64_t repak_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
