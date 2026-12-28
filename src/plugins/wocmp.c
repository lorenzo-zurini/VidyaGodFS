/* wocmp.c - the WOCMP format plugin, version 1 (vgplugin.h): Psygnosis' Wipeout .cmp image sets (library.cmp,
 * scene.cmp, sky.cmp inside each TRACKnn/track.wad of Wipeout XL: WOWAD lists them). Segments, record and listing:
 * segrec.h. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from all 24 of them and as phoboslab's wipeout-rewrite reads them: the number of
 * images (32-bit), each image's size (32-bit), then one stream of Mark Nelson's LZSS with a 13-bit window index
 * (nelzss.h) whose decoded bytes are the images back to back (PlayStation TIM images in every set seen), then whatever
 * follows the stream's end code (nothing in the sets seen).
 *
 * CONTENT: the decoded images. MEMBERS: every image, "<its index, 4 or more digits>.tim". SEGMENTS: the head (count and
 * sizes) RAW; the stream of kind NLZ when Nelson's encoder (nelzss.c) makes it again from the images (nothing of it in
 * the record), else SR_KEEP (its bytes kept, the images still decoded in the content: a stream that ends early is
 * followed by zeros up to the sizes' sum); what follows it RAW.
 * Recognised, since there is no magic: a count of 1 to 65536, every size at least 1, their sum at most 64 MiB, the head
 * within the file, a sum the stream can decode to (at most 8 times the stream's bytes), and a literal as the stream's
 * first token (a TIM's first byte: a match there could only copy the window's zeros). A weak signature (one of 20,000
 * system files passed it before the last rule): the converter keeps it to .cmp files. Recognise also wants the first
 * image to begin as a TIM (10 00 00 00, a type of 0-3 or 8-9; arc-classic-b, 12-22: SimCity 4 records and UE5 shader
 * chunks passed the rest), and (arc-recognise, 12-22) the first image to be one whole TIM of at most 4 MiB: flags
 * of 0-3 or 8-9, its CLUT block (when bit 3 is set) and image block each at least its 12-byte head and its width x
 * height words, the two ending exactly at the image's size (every one of the 2,686 images of the 44 real sets does;
 * a TIM's first 8 bytes alone passed 16 Breath of Fire IV entries, Resident Evil 3 .SLD files and WinHelp's |PhrIndex).
 * List and decode are unchanged, so the version stays.
 */
#include "nelzss.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WC_MAX_IMAGES 65536u
#define WC_BITS 13u
enum { K_NLZ = SR_CODED };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the head: the count and the sizes (*sizes malloc'd when sizes is given), their sum. 1, or 0 when not one */
static int wc_head(const vg_reader *c, uint32_t *n, uint32_t **sizes, uint64_t *sum)
{
    unsigned char h[4];
    if (sizes) *sizes = NULL;
    if (c->size < 8 || sr_rd(c, 0, h, 4) != VG_OK) return 0;
    *n = rd32(h);
    if (*n == 0 || *n > WC_MAX_IMAGES || 4 + 4 * (uint64_t)*n >= c->size) return 0;
    unsigned char *t = malloc(4 * (size_t)*n);
    if (!t || sr_rd(c, 4, t, 4 * (size_t)*n) != VG_OK) { free(t); return 0; }
    uint64_t s = 0;
    for (uint32_t i = 0; i < *n; i++) {
        const uint32_t v = rd32(t + 4 * (size_t)i);
        if (v == 0) { free(t); return 0; }
        s += v;
    }
    const uint64_t stream = c->size - 4 - 4 * (uint64_t)*n;
    if (s > SR_MAX_SEG || s > 8 * stream || sr_rd(c, 4 + 4 * (uint64_t)*n, h, 1) != VG_OK || !(h[0] & 0x80)) { free(t); return 0; }
    if (sizes) {
        *sizes = malloc(sizeof **sizes * *n);
        if (!*sizes) { free(t); return 0; }
        for (uint32_t i = 0; i < *n; i++) (*sizes)[i] = rd32(t + 4 * (size_t)i);
    }
    free(t);
    *sum = s;
    return 1;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n != 0) { sr_seterr(err, errlen, "wocmp: the record's head does not read"); return NULL; }
    nelz *z = nelz_new(WC_BITS);
    if (!z) sr_seterr(err, errlen, "wocmp: out of memory");
    return z;
}

static void g_free(void *s) { nelz_free(s); }

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_NLZ || s->arg != WC_BITS || s->r_n != 0 || s->n < 3 || s->c_n == 0) {
        sr_seterr(err, errlen, "wocmp: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i; (void)rec;
    if (nelz_encode(state, content, s->c_n, out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "wocmp: Nelson's LZSS does not make the stream again");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP = { "wocmp", { 'V', 'G', 'W', 'O', 'C', 'M', 'P', '1' }, 1, gen, g_new, g_free, g_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

/* the size of the PlayStation TIM at d[0, n) from its blocks (0: not a TIM): 10 00 00 00, flags (4, 8, 16 or 24 bits a
 * pixel: 0-3, or 8-9 for 4 and 8 bits with a CLUT), then the CLUT block when there is one and the image block, each its
 * length (counting its 12-byte head), x, y, width (16-bit units) and height, then at least width x height 16-bit words */
static uint64_t tim_size(const unsigned char *d, uint64_t n)
{
    const uint32_t fl = n < 20 ? 0xFF : rd32(d + 4);
    if (n < 20 || rd32(d) != 0x10 || !(fl <= 3 || fl == 8 || fl == 9)) return 0;
    uint64_t at = 8;
    for (int blk = (rd32(d + 4) & 8) ? 0 : 1; blk < 2; ++blk) {
        if (n - at < 12) return 0;
        const uint64_t b = rd32(d + at), w = (uint64_t)d[at + 8] | (uint64_t)d[at + 9] << 8;
        const uint64_t h = (uint64_t)d[at + 10] | (uint64_t)d[at + 11] << 8;
        if (b < 12 + 2 * w * h || b > n - at) return 0;
        at += b;
    }
    return at;
}

#define WC_TIM_MAX (4u << 20)   /* a first image of at most this many bytes is looked at (PlayStation VRAM is 1 MiB) */

static int wc_recognise(const vg_reader *c)
{
    uint32_t n, *sizes;
    uint64_t sum;
    if (!wc_head(c, &n, &sizes, &sum)) return 0;
    /* (arc-classic-b) the first image must begin as a PlayStation TIM; (arc-recognise, 12-22) and be one whole TIM: its
     * CLUT and image blocks end exactly at its size, as all 2,686 images of the 44 real sets do (a TIM's head alone
     * passed Breath of Fire IV data, Resident Evil 3 .SLD files and WinHelp's |PhrIndex) */
    const uint64_t at = 4 + 4 * (uint64_t)n, first = sizes[0];
    free(sizes);
    if (first < 20 || first > WC_TIM_MAX) return 0;
    const uint64_t want = first + first / 8 + 64, k = c->size - at < want ? c->size - at : want;
    unsigned char *s = malloc((size_t)k), *d = malloc((size_t)first);
    size_t used;
    int ok = s && d && sr_rd(c, at, s, (size_t)k) == VG_OK && nelz_decode(WC_BITS, s, (size_t)k, d, first, &used) == first
             && tim_size(d, first) == first;
    free(s);
    free(d);
    return ok;
}

static int wc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n, *sizes;
    uint64_t sum;
    if (!wc_head(c, &n, &sizes, &sum)) { sr_seterr(err, errlen, "wocmp: not a Wipeout .cmp (a count, sizes, an LZSS stream)"); return VG_ERR; }
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "wocmp: out of memory"); goto done; }
    uint64_t at = 0;
    for (uint32_t i = 0; i < n; i++) {
        char name[24];
        const int k = snprintf(name, sizeof name, "%04u.tim", i);
        if (sr_list_add(l, (const unsigned char *)name, (size_t)k, at, sizes[i], err, errlen) != VG_OK) goto done;
        at += sizes[i];
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    free(sizes);
    return rc;
}

static int wc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint32_t n, *sizes;
    uint64_t sum;
    if (!wc_head(c, &n, &sizes, &sum)) { sr_seterr(err, errlen, "wocmp: not a Wipeout .cmp (a count, sizes, an LZSS stream)"); return VG_ERR; }
    free(sizes);
    const uint64_t head = 4 + 4 * (uint64_t)n, sn = c->size - head;
    int rc = VG_ERR;
    unsigned char *src = NULL, *dec = NULL;
    sr_build *b = NULL;
    if (sn > SR_MAX_SEG) { sr_seterr(err, errlen, "wocmp: a stream of %llu bytes", (unsigned long long)sn); return VG_ERR; }
    src = malloc((size_t)sn);
    dec = calloc((size_t)sum, 1);
    if (!src || !dec) { sr_seterr(err, errlen, "wocmp: out of memory"); goto done; }
    if (sr_rd(c, head, src, (size_t)sn) != VG_OK) { sr_seterr(err, errlen, "wocmp: the stream does not read"); goto done; }
    size_t used;
    const uint64_t got = nelz_decode(WC_BITS, src, (size_t)sn, dec, sum, &used);
    b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b || sr_raw(b, c, 0, head, err, errlen) != VG_OK) goto done;
    int made = 0;
    if (got == sum && used <= sn) {
        const int r = sr_check(b, sr_build_count(b), K_NLZ, WC_BITS, src, used, dec, sum, NULL, 0, err, errlen);
        if (r < 0) goto done;
        if (r) {
            if (sr_put(b, K_NLZ, WC_BITS, used, dec, sum, NULL, 0, err, errlen) != VG_OK) goto done;
            if (sr_raw(b, c, head + used, sn - used, err, errlen) != VG_OK) goto done;
            made = 1;
        }
    }
    if (!made && sr_keep(b, src, sn, dec, sum, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "wocmp: %u images, the stream %s", n, made ? "made again by Nelson's LZSS" : "kept (not made again)");
done:
    sr_build_free(b);
    free(src);
    free(dec);
    return rc;
}

static uint64_t wc_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *wc_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int wc_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void wc_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t wocmp_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_wocmp = {
    VG_PLUGIN_ABI, "WOCMP", 1,
    "Psygnosis' Wipeout .cmp image set (a count, sizes, one 13-bit Nelson LZSS stream of TIM images): the stream made again by Nelson's LZSS",
    wc_recognise, wc_list, wc_decode, wc_encoded_size, wc_encoder_open, wc_encode, wc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = wocmp_record_kept
};

/* ---- record_kept (vgplugin.h): K_NLZ is Nelson's encoder's stream (no record bytes): exact; SR_KEEP keeps its
 * bytes ---- */
static uint64_t wocmp_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
