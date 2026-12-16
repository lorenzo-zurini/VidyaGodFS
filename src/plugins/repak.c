/* repak.c - the REPAK format plugin, version 1 (vgplugin.h): the .pak files of Resident Evil's PC port (1997: JPN/objspr
 * and JPN/stage1 to 5 of the MediaKite edition), each one TIM picture compressed with relzw.h's LZW. Segments and record:
 * segrec.h. It reads no side inputs.
 *
 * MEMBER: one file, "data", the decoded bytes. SEGMENTS: the stream (up to the byte holding its end code) is K_LZW when
 * relzw_encode makes it again (no record), else SR_KEEP; bytes after it are RAW.
 *
 * Recognised (the file has no magic; the converter offers it only .pak files): at most 64 MiB, and its codes walked
 * without decoding them (every one a byte, a control code or an entry the dictionary has) end in the end code within
 * its last byte, the bits after it zero.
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

static int repak_recognise(const vg_reader *c)
{
    if (c->size < 3 || c->size > MAXIN) return 0;
    unsigned char h[2];
    if (sr_rd(c, 0, h, 2) != VG_OK || ((unsigned)h[0] << 1 | h[1] >> 7) >= 256) return 0;   /* (the first code: a byte) */
    unsigned char *s = malloc((size_t)c->size);
    if (!s) return 0;
    uint64_t dn = 0;
    int ok = sr_rd(c, 0, s, (size_t)c->size) == VG_OK && walk(s, (size_t)c->size, &dn) == c->size && dn > 0 && dn <= SR_MAX_SEG;
    free(s);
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
const vg_plugin vg_plugin_repak = {
    VG_PLUGIN_ABI, "REPAK", 1,
    "Resident Evil (PC, 1997) .pak picture: one TIM in Capcom's LZW (9 to 15 bits, codes 256 end, 257 wider, 258 clear), made again",
    repak_recognise, repak_list, repak_decode, repak_encoded_size, repak_encoder_open, repak_encode, repak_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
