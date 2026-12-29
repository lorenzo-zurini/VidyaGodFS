/* ufospk.c - the UFOSPK format plugin, version 1 (vgplugin.h): X-COM's run-length coded full-screen pictures (UFO: Enemy
 * Unknown 1994: the .SPK files, and UFOGRAPH's ICONS.PCK, SCANBORD.PCK, UNIBORD.PCK, which have no .TAB beside them).
 * It reads no side inputs.
 *
 * THE FORMAT. A 320 x 200 picture of 8-bit pixels as 16-bit little-endian codes: 0xFFFF n, 2n pixels left as they are
 * (0, the background); 0xFFFE n, 2n pixels whose bytes follow; 0xFFFD, the end. The codes cover the picture exactly.
 *
 * CONTENT: the picture's 64000 bytes (the skipped pixels 0). MEMBER: "image", the whole content, VG_IN_CONTENT. RECORD:
 * the codes (varints: per code its kind, 0 skip or 1 pixels, then its n), then a 24-byte trailer: "VGUFOSP1", the
 * number of codes and the file's size (32 bits each), and the content's size (64 bits). Every pixel byte is the
 * content's; any split of the picture into codes is kept, so every file is made again bit for bit.
 *
 * Recognised: the file is nothing but such codes: every code 0xFFFF or 0xFFFE with its count and bytes, ending in one
 * 0xFFFD exactly at the file's end, covering exactly 64000 pixels, at least one code of pixels.
 *
 * VERSION 2 (arc-smallclosed, 12-29): the same picture and member, and NO codes in the record. X-COM's packer writes the
 * picture as its MAXIMAL RUNS of pixel pairs: every run of pairs that are both 0 one skip (0xFFFF n), every run of pairs
 * that are not one code of pixels (0xFFFE n and its bytes), the two kinds alternating, then 0xFFFD. Found from the files
 * (no packer was run): the 13 real pictures of the X-COM demo (UFOGRAPH's MAN_*.SPK, ICONS, SCANBORD and UNIBORD.PCK)
 * are all exactly that, with runs across rows (a run never stops at a row's end) and no run longer than the picture. A
 * picture is at most 32,000 pairs, so no count passes 16 bits. RECORD LAYOUT UFOSPK/2: 16 bytes, "VGUFOSP2" and the
 * content's size (64-bit, 64000); the file is made from the picture alone. A file whose codes are split otherwise is
 * refused (version 1 keeps any split). record_kept: 0 for a record of this layout.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PIXELS 64000u
#define FILE_MAX (1u << 20)
#define TRAILER 24u
static const unsigned char MAGIC[8] = { 'V', 'G', 'U', 'F', 'O', 'S', 'P', '1' };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static unsigned rd16(const unsigned char *p) { return (unsigned)p[0] | (unsigned)p[1] << 8; }
static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static unsigned char *slurp(const vg_reader *r)
{
    if (r->size < 6 || r->size > FILE_MAX) return NULL;
    unsigned char *p = malloc((size_t)r->size);
    if (p && r->read(r->ctx, 0, p, (size_t)r->size) != VG_OK) { free(p); p = NULL; }
    return p;
}

/* walks the codes of f[0, n): their number, or 0 when the file is not one; with pic, the picture into pic (PIXELS bytes,
 * zeroed by the caller) and the codes as varints into rec (room 6 per code) */
static uint32_t walk(const unsigned char *f, size_t n, unsigned char *pic, unsigned char *rec, size_t *recn)
{
    size_t p = 0, px = 0, r = 0;
    uint32_t codes = 0, lit = 0;
    for (;;) {
        if (n - p < 2) return 0;
        const unsigned c = rd16(f + p);
        p += 2;
        if (c == 0xFFFD) break;
        if ((c != 0xFFFF && c != 0xFFFE) || n - p < 2) return 0;
        const size_t k = 2u * rd16(f + p);
        p += 2;
        if (k > PIXELS - px) return 0;
        if (c == 0xFFFE) {
            if (k > n - p) return 0;
            if (pic) memcpy(pic + px, f + p, k);
            p += k;
            ++lit;
        }
        if (rec) {
            unsigned v = k / 2;
            rec[r++] = c == 0xFFFE;
            do { rec[r++] = (unsigned char)((v & 127) | (v > 127 ? 128 : 0)); v >>= 7; } while (v);
        }
        px += k;
        ++codes;
    }
    if (p != n || px != PIXELS || !lit) return 0;
    if (recn) *recn = r;
    return codes + 1;
}

static int spk_recognise(const vg_reader *c)
{
    unsigned char *f = slurp(c);
    const int ok = f && walk(f, (size_t)c->size, NULL, NULL, NULL) != 0;
    free(f);
    return ok;
}

static int spk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!spk_recognise(c)) { seterr(err, errlen, "ufospk: not an X-COM picture (its codes do not cover 320 x 200 pixels to 0xFFFD at its end)"); return VG_ERR; }
    vg_extent x = { 0, PIXELS };
    vg_member m = { "image", PIXELS, VG_FILE, VG_IN_CONTENT, NULL, 1, &x };
    const int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "ufospk: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

/* the file from content + record into *out (*on bytes): 0, or -1 with err set */
static int build(const vg_reader *content, const vg_reader *record, unsigned char **out, uint64_t *on, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    *out = NULL;
    if (record->size < TRAILER || record->size > FILE_MAX || record->read(record->ctx, record->size - TRAILER, t, TRAILER) != VG_OK ||
        memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "ufospk: not a record of this plugin");
        return -1;
    }
    const uint32_t codes = rd32(t + 8), size = rd32(t + 12);
    const uint64_t csize = (uint64_t)rd32(t + 16) | (uint64_t)rd32(t + 20) << 32;
    if (csize != PIXELS || content->size != PIXELS || size > FILE_MAX || codes == 0 || codes > size / 2) {
        seterr(err, errlen, "ufospk: the record's trailer does not fit it");
        return -1;
    }
    const size_t rn = (size_t)record->size - TRAILER;
    unsigned char *r = malloc(rn ? rn : 1), *pic = malloc(PIXELS), *f = malloc(size ? size : 1);
    int rc = -1;
    if (!r || !pic || !f) { seterr(err, errlen, "ufospk: out of memory"); goto done; }
    if ((rn && record->read(record->ctx, 0, r, rn) != VG_OK) || content->read(content->ctx, 0, pic, PIXELS) != VG_OK) {
        seterr(err, errlen, "ufospk: content or record does not read");
        goto done;
    }
    size_t i = 0, p = 0, px = 0;
    for (uint32_t k = 0; k + 1 < codes; ++k) {
        if (i >= rn || r[i] > 1) goto bad;
        const unsigned lit = r[i++];
        unsigned v = 0;
        for (int s = 0;; s += 7) {
            if (i >= rn || s > 14) goto bad;
            const unsigned char b = r[i++];
            v |= (unsigned)(b & 127) << s;
            if (!(b & 128)) break;
        }
        if (v > 0xFFFF || 2u * v > PIXELS - px || size - p < 4 + (lit ? 2u * v : 0)) goto bad;
        f[p++] = lit ? 0xFE : 0xFF; f[p++] = 0xFF; f[p++] = (unsigned char)v; f[p++] = (unsigned char)(v >> 8);   /* (0xFFFE, 0xFFFF little-endian) */
        if (lit) { memcpy(f + p, pic + px, 2u * v); p += 2u * v; }
        else for (size_t j = 0; j < 2u * v; ++j) if (pic[px + j]) { seterr(err, errlen, "ufospk: a skipped pixel of the content is not 0"); goto done; }
        px += 2u * v;
    }
    if (i != rn || px != PIXELS || size - p != 2) goto bad;
    f[p++] = 0xFD; f[p++] = 0xFF;
    *out = f;
    f = NULL;
    *on = size;
    rc = 0;
    goto done;
bad:
    seterr(err, errlen, "ufospk: the record's codes do not make the file");
done:
    free(r);
    free(pic);
    free(f);
    return rc;
}

typedef struct memr { const unsigned char *p; } memr;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { if (n) memcpy(buf, ((const memr *)ctx)->p + at, n); return VG_OK; }

static int spk_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char *f = slurp(c), *pic = calloc(1, PIXELS), *rec = NULL;
    int rc = VG_ERR;
    if (!f || !pic) { seterr(err, errlen, f ? "ufospk: out of memory" : "ufospk: not an X-COM picture"); goto done; }
    const size_t n = (size_t)c->size;
    rec = malloc(n * 2 + TRAILER);
    size_t rn = 0;
    const uint32_t codes = rec ? walk(f, n, pic, rec, &rn) : 0;
    if (!codes) { seterr(err, errlen, "ufospk: not an X-COM picture"); goto done; }
    unsigned char *t = rec + rn;
    memcpy(t, MAGIC, 8);
    for (int k = 0; k < 4; ++k) { t[8 + k] = (unsigned char)(codes >> (8 * k)); t[12 + k] = (unsigned char)((uint32_t)n >> (8 * k)); t[16 + k] = (unsigned char)(PIXELS >> (8 * k)); t[20 + k] = 0; }
    rn += TRAILER;
    {   /* made again as the encoder makes it, and compared */
        memr cm = { pic }, rm = { rec };
        vg_reader cr = { &cm, PIXELS, mem_read }, rr = { &rm, rn, mem_read };
        unsigned char *g;
        uint64_t gn;
        if (build(&cr, &rr, &g, &gn, err, errlen) != 0) goto done;
        const int same = gn == n && memcmp(g, f, n) == 0;
        free(g);
        if (!same) { seterr(err, errlen, "ufospk: the file is not made again bit for bit"); goto done; }
    }
    if (content->write(content->ctx, pic, PIXELS) != VG_OK || record->write(record->ctx, rec, rn) != VG_OK) { seterr(err, errlen, "ufospk: a writer failed"); goto done; }
    rc = VG_OK;
done:
    free(f);
    free(pic);
    free(rec);
    return rc;
}

typedef struct spkenc { unsigned char *f; uint64_t n; } spkenc;

static uint64_t spk_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char *f;
    uint64_t n;
    if (build(content, record, &f, &n, err, errlen) != 0) return UINT64_MAX;
    free(f);
    return n;
}

static void *spk_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    spkenc *h = calloc(1, sizeof *h);
    if (!h) { seterr(err, errlen, "ufospk: out of memory"); return NULL; }
    if (build(content, record, &h->f, &h->n, err, errlen) != 0) { free(h); return NULL; }
    return h;
}

static int spk_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    spkenc *h = (spkenc *)e;
    if (at > h->n || n > h->n - at) { seterr(err, errlen, "ufospk: a read past the file's end"); return VG_ERR; }
    memcpy(buf, h->f + at, n);
    return VG_OK;
}

static void spk_encoder_close(void *e)
{
    spkenc *h = (spkenc *)e;
    if (h) free(h->f);
    free(h);
}

const vg_plugin vg_plugin_ufospk = {
    VG_PLUGIN_ABI, "UFOSPK", 1,
    "X-COM run-length coded 320 x 200 picture (UFO's .SPK, UFOGRAPH's .PCK without a .TAB): the picture decoded, its codes kept",
    spk_recognise, spk_list, spk_decode, spk_encoded_size, spk_encoder_open, spk_encode, spk_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

/* ---- version 2 (arc-smallclosed): the codes made from the picture (its maximal runs), none kept ------------------ */

static const unsigned char MAGIC2[8] = { 'V', 'G', 'U', 'F', 'O', 'S', 'P', '2' };
#define REC2 16u

/* the file X-COM's packer makes of pic (PIXELS bytes): malloc'd into *out, its size in *on; 0, or -1 (out of memory) */
static int make2(const unsigned char *pic, unsigned char **out, uint64_t *on)
{
    unsigned char *f = malloc(2u * PIXELS + 4u * (PIXELS / 2) + 2);   /* (the most a picture of pixel runs of 1 pair can take) */
    if (!f) return -1;
    size_t p = 0, px = 0;
    while (px < PIXELS) {
        const int zero = !pic[px] && !pic[px + 1];
        size_t k = 0;
        while (px + 2 * k < PIXELS && (!pic[px + 2 * k] && !pic[px + 2 * k + 1]) == zero) ++k;
        f[p++] = zero ? 0xFF : 0xFE; f[p++] = 0xFF; f[p++] = (unsigned char)k; f[p++] = (unsigned char)(k >> 8);
        if (!zero) { memcpy(f + p, pic + px, 2 * k); p += 2 * k; }
        px += 2 * k;
    }
    f[p++] = 0xFD; f[p++] = 0xFF;
    *out = f;
    *on = p;
    return 0;
}

static int read_rec2(const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[REC2];
    if (record->size != REC2 || record->read(record->ctx, 0, t, REC2) != VG_OK || memcmp(t, MAGIC2, 8) != 0 ||
        rd32(t + 8) != PIXELS || rd32(t + 12) != 0) {
        seterr(err, errlen, "ufospk: not a record of this plugin (layout UFOSPK/2)");
        return -1;
    }
    return 0;
}

static int build2(const vg_reader *content, const vg_reader *record, unsigned char **out, uint64_t *on, char *err, size_t errlen)
{
    *out = NULL;
    if (read_rec2(record, err, errlen)) return -1;
    if (content->size != PIXELS) { seterr(err, errlen, "ufospk: the content is not a 320 x 200 picture"); return -1; }
    unsigned char *pic = malloc(PIXELS);
    int rc = -1;
    if (!pic) { seterr(err, errlen, "ufospk: out of memory"); return -1; }
    if (content->read(content->ctx, 0, pic, PIXELS) != VG_OK) seterr(err, errlen, "ufospk: the content does not read");
    else if (make2(pic, out, on)) seterr(err, errlen, "ufospk: out of memory");
    else rc = 0;
    free(pic);
    return rc;
}

static int spk2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char *f = slurp(c), *pic = calloc(1, PIXELS), *g = NULL;
    uint64_t gn = 0;
    int rc = VG_ERR;
    if (!f || !pic) { seterr(err, errlen, f ? "ufospk: out of memory" : "ufospk: not an X-COM picture"); goto done; }
    const size_t n = (size_t)c->size;
    if (!walk(f, n, pic, NULL, NULL)) { seterr(err, errlen, "ufospk: not an X-COM picture"); goto done; }
    if (make2(pic, &g, &gn)) { seterr(err, errlen, "ufospk: out of memory"); goto done; }
    if (gn != n || memcmp(g, f, n) != 0) { seterr(err, errlen, "ufospk: the picture's codes are not its maximal runs (the X-COM packer's): refused"); goto done; }
    unsigned char t[REC2];
    memcpy(t, MAGIC2, 8);
    for (int k = 0; k < 4; ++k) { t[8 + k] = (unsigned char)(PIXELS >> (8 * k)); t[12 + k] = 0; }
    if (content->write(content->ctx, pic, PIXELS) != VG_OK || record->write(record->ctx, t, REC2) != VG_OK) { seterr(err, errlen, "ufospk: a writer failed"); goto done; }
    rc = VG_OK;
done:
    free(f);
    free(pic);
    free(g);
    return rc;
}

static uint64_t spk2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char *f;
    uint64_t n;
    if (build2(content, record, &f, &n, err, errlen) != 0) return UINT64_MAX;
    free(f);
    return n;
}

static void *spk2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    spkenc *h = calloc(1, sizeof *h);
    if (!h) { seterr(err, errlen, "ufospk: out of memory"); return NULL; }
    if (build2(content, record, &h->f, &h->n, err, errlen) != 0) { free(h); return NULL; }
    return h;
}

static uint64_t spk2_record_kept(const vg_reader *record)
{
    char err[8];
    return read_rec2(record, err, sizeof err) ? UINT64_MAX : 0;
}

const vg_plugin vg_plugin_ufospk2 = {
    VG_PLUGIN_ABI, "UFOSPK", 2,
    "X-COM run-length coded 320 x 200 picture (UFO's .SPK, UFOGRAPH's .PCK without a .TAB): the picture decoded, its codes "
    "made again as X-COM's packer makes them (maximal runs; layout UFOSPK/2, no codes kept)",
    spk_recognise, spk_list, spk2_decode, spk2_encoded_size, spk2_encoder_open, spk_encode, spk_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = spk2_record_kept
};
