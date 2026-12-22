/* dospack.c - DOS executable packers as format plugins (vgplugin.h), over segrec.h. None reads side inputs.
 *
 * LZEXE 1: DOS programs packed by Fabrice Bellard's LZEXE 0.90 or 0.91 ("LZ09" / "LZ91" at 0x1C of the MZ header).
 *   THE FILE: the MZ header (its own size in paragraphs at 8), then the packed program: the compressed load image
 *   (lzexe.h's stream) from the header's end, zero bytes up to a paragraph, then the decompressor's segment (the
 *   header's CS): 8 words (the program's IP, CS, SP, SS, the compressed image's size in paragraphs, two more and a
 *   check word), the decompressor's code, then the program's RELOCATIONS: in 0.91 at 0x158 of that segment, a byte per
 *   relocation, its distance from the one before (0: a 16-bit distance follows; that word 0: the segment moves on by
 *   0x0FFF paragraphs; 1: the end); in 0.90 at 0x19D, 16 groups of a 16-bit count and that many 16-bit offsets, group i
 *   in segment i * 0x1000. What follows the load image (the header's page count) is an OVERLAY.
 *   CONTENT: the UNPACKED PROGRAM, an MZ file as the program was before LZEXE packed it: a 28-byte header (the size,
 *   the relocation count, the header's paragraphs, the minimum memory (the packed program's need less the unpacked
 *   image), the packed program's maximum, SS, SP, a zero checksum, IP, CS, the relocations at 0x1C, overlay 0), the
 *   relocations (offset, segment), zeros up to a paragraph, then the decompressed load image. Then the overlay's bytes.
 *   MEMBERS: "unpacked.exe", and "overlay.bin" when there is one.
 *   RECORD (layout LZEXE/1): segrec's, trailer magic "VGLZEXE1": the MZ header RAW; the compressed stream one coded
 *   segment (kind SR_CODED: its content the unpacked program; its record the varint count of segment changes and each
 *   one's place in the image, as a varint step from the one before): made again by lzexe_encode from the image after
 *   the unpacked program's header, or KEPT when it is not (the per-member fallback; none of the 25 real ones); the
 *   padding, the decompressor and the relocations RAW; the overlay STORED. Recognised: the signature, a header of at
 *   least 2 paragraphs, the decompressor's segment inside the load image, the stream decoding before it, the relocation
 *   table reading inside the load image. Bounds: an image of at most 16 MiB, at most 65535 relocations.
 *
 * PKLITE 1 (arc-small3-c): DOS programs packed by PKWARE's PKLITE 1.12 or 1.15 ("PKLITE Copr." at 0x1E, the version
 *   word at 0x1C: 0x010F, 1.15's small model; 0x310C and 0x310F, 1.12's and 1.15's large model with extra
 *   compression). THE FILE: the MZ header, the decompressor (1.15's large one masks itself: XOR-chained words, kept as
 *   they are), the compressed load image (pklite.h's stream) from a place each version fixes, then the RELOCATIONS (the
 *   large model: 16-bit counts, each followed by that many offsets, 0 moving the segment on by 0x0FFF paragraphs,
 *   0xFFFF the end; the small model: a byte count, the segment, that many offsets; 0 the end), then SS, SP, CS and IP,
 *   ending exactly at the load image's end; then any OVERLAY. CONTENT, MEMBERS: as LZEXE's ("unpacked.exe", its header
 *   from the trailer's registers and relocations; "overlay.bin"). RECORD (layout PKLITE/1): segrec's, trailer magic
 *   "VGPKLIT1": the header and decompressor RAW; the stream one coded segment (arg: the model; its record the varint
 *   count of corrections, each one's gap, length and distance (a literal: length 0, no distance), then the segment
 *   changes as LZEXE's), made again by pkl_encode from the image after the unpacked program's header, else KEPT; the
 *   trailer RAW; the overlay STORED. Recognised: the signature, a version above, the stream decoding and the trailer
 *   ending exactly at the load image's end.
 */
#include "lzexe.h"
#include "pklite.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define LZX_IMAGE_MAX (16u << 20)
#define LZX_RELOCS_MAX 65535u

static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static void st16(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }

typedef struct lzx {
    uint64_t hdr, load_end, cs0, used;       /* the MZ header's size, the load image's end, the decompressor, the stream */
    int v91;
    unsigned char *img; size_t img_n;        /* the decoded image */
    uint32_t segs[LZEXE_MAX_SEGS]; size_t nsegs;
    uint32_t *rel; size_t nrel;              /* (offset | segment << 16) */
    unsigned char *exe; size_t exe_n;        /* the unpacked program */
} lzx;

static void lzx_free(lzx *z) { free(z->img); free(z->rel); free(z->exe); memset(z, 0, sizeof *z); }

static int add_rel(lzx *z, size_t *cap, uint32_t off, uint32_t seg)
{
    if (z->nrel >= LZX_RELOCS_MAX) return -1;
    if (z->nrel == *cap) {
        uint32_t *q = realloc(z->rel, (*cap = *cap ? *cap * 2 : 256) * sizeof *q);
        if (!q) return -1;
        z->rel = q;
    }
    z->rel[z->nrel++] = (off & 0xFFFF) | (seg & 0xFFFF) << 16;
    return 0;
}

/* the relocation table at t[0, n) */
static int read_rels(lzx *z, const unsigned char *t, size_t n)
{
    size_t cap = 0, p = 0;
    if (z->v91) {
        uint32_t seg = 0, off = 0;
        for (;;) {
            if (p >= n) return -1;
            uint32_t span = t[p++];
            if (span == 0) {
                if (p + 2 > n) return -1;
                span = le16(t + p);
                p += 2;
                if (span == 0) { seg += 0x0FFF; continue; }
                if (span == 1) break;
            }
            off += span;
            seg += (off & ~0x0Fu) >> 4;
            off &= 0x0F;
            if (add_rel(z, &cap, off, seg)) return -1;
        }
    } else {
        for (uint32_t i = 0; i < 16; ++i) {
            if (p + 2 > n) return -1;
            uint32_t c = le16(t + p);
            p += 2;
            for (uint32_t k = 0; k < c; ++k) {
                if (p + 2 > n) return -1;
                if (add_rel(z, &cap, le16(t + p), i * 0x1000)) return -1;
                p += 2;
            }
        }
    }
    return 0;
}

static int lzx_open(const vg_reader *c, lzx *z)
{
    memset(z, 0, sizeof *z);
    unsigned char h[0x20], inf[16];
    if (c->size < 0x40 || c->read(c->ctx, 0, h, 0x20) != VG_OK || h[0] != 'M' || h[1] != 'Z') return 0;
    if (memcmp(h + 0x1C, "LZ91", 4) == 0) z->v91 = 1;
    else if (memcmp(h + 0x1C, "LZ09", 4) != 0) return 0;
    const uint32_t cblp = le16(h + 2), cp = le16(h + 4);
    z->hdr = (uint64_t)le16(h + 8) * 16;
    z->load_end = cp ? (uint64_t)cp * 512 - (cblp ? 512 - (cblp & 511) : 0) : 0;
    if (z->hdr < 0x20 || cblp > 511 || z->load_end > c->size || z->load_end <= z->hdr) return 0;
    z->cs0 = z->hdr + (uint64_t)le16(h + 0x16) * 16;
    const uint64_t rt = z->cs0 + (z->v91 ? 0x158 : 0x19D);
    if (z->cs0 + 16 > z->load_end || rt >= z->load_end || c->read(c->ctx, z->cs0, inf, 16) != VG_OK) return 0;
    const uint64_t sn = z->cs0 - z->hdr;
    unsigned char *s = malloc(sn ? (size_t)sn : 1), *t = malloc((size_t)(z->load_end - rt));
    z->img = malloc(LZX_IMAGE_MAX);
    size_t made = 0, used = 0;
    int ok = s && t && z->img && sr_rd(c, z->hdr, s, (size_t)sn) == VG_OK && sr_rd(c, rt, t, (size_t)(z->load_end - rt)) == VG_OK &&
             lzexe_decode(s, (size_t)sn, z->img, LZX_IMAGE_MAX, &made, &used, z->segs, &z->nsegs) == 0 &&
             read_rels(z, t, (size_t)(z->load_end - rt)) == 0;
    free(s);
    free(t);
    if (!ok) { lzx_free(z); return 0; }
    z->img_n = made;
    z->used = used;
    /* the unpacked program */
    const size_t hb = (0x1C + 4 * z->nrel + 15) / 16 * 16, total = hb + made;
    z->exe = calloc(total ? total : 1, 1);
    if (!z->exe) { lzx_free(z); return 0; }
    unsigned char *e = z->exe;
    e[0] = 'M'; e[1] = 'Z';
    st16(e + 2, (uint32_t)(total % 512));
    st16(e + 4, (uint32_t)((total + 511) / 512));
    st16(e + 6, (uint32_t)z->nrel);
    st16(e + 8, (uint32_t)(hb / 16));
    const uint64_t need = (z->load_end - z->hdr + 15) / 16 + le16(h + 0x0A), have = (made + 15) / 16;
    st16(e + 0x0A, (uint32_t)(need > have ? (need - have > 0xFFFF ? 0xFFFF : need - have) : 0));
    st16(e + 0x0C, le16(h + 0x0C));
    st16(e + 0x0E, le16(inf + 6));
    st16(e + 0x10, le16(inf + 4));
    st16(e + 0x14, le16(inf + 0));
    st16(e + 0x16, le16(inf + 2));
    st16(e + 0x18, 0x1C);
    for (size_t i = 0; i < z->nrel; ++i) { st16(e + 0x1C + 4 * i, z->rel[i] & 0xFFFF); st16(e + 0x1E + 4 * i, z->rel[i] >> 16); }
    memcpy(e + hb, z->img, made);
    z->exe_n = total;
    free(z->img);
    z->img = NULL;
    return 1;
}

static int lzx_recognise(const vg_reader *c) { lzx z; int ok = lzx_open(c, &z); lzx_free(&z); return ok; }

static int lzx_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    lzx z;
    if (!lzx_open(c, &z)) { sr_seterr(err, errlen, "lzexe: not a DOS program packed by LZEXE 0.90 or 0.91"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) sr_seterr(err, errlen, "lzexe: out of memory");
    else if (sr_list_add(l, (const unsigned char *)"unpacked.exe", 12, 0, z.exe_n, err, errlen) == VG_OK &&
             (z.load_end == c->size || sr_list_add(l, (const unsigned char *)"overlay.bin", 11, z.exe_n, c->size - z.load_end, err, errlen) == VG_OK))
        rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    lzx_free(&z);
    return rc;
}

/* the generator: the stream from the unpacked program's image and the segment changes in the record */
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    uint32_t segs[LZEXE_MAX_SEGS];
    size_t q = 0;
    uint64_t ns, at = 0;
    if (sr_get_v(rec, (size_t)s->r_n, &q, &ns) || ns > LZEXE_MAX_SEGS) goto bad;
    for (uint64_t k = 0; k < ns; ++k) {
        uint64_t d;
        if (sr_get_v(rec, (size_t)s->r_n, &q, &d) || d > LZX_IMAGE_MAX - at) goto bad;
        at += d;
        segs[k] = (uint32_t)at;
    }
    if (q != s->r_n || s->c_n < 0x20) goto bad;
    const uint64_t hb = (uint64_t)le16(content + 8) * 16;
    if (hb < 0x20 || hb > s->c_n) goto bad;
    if (lzexe_encode(content + hb, (size_t)(s->c_n - hb), segs, (size_t)ns, out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "lzexe: the stream is not made again at its size");
        return VG_ERR;
    }
    return VG_OK;
bad:
    sr_seterr(err, errlen, "lzexe: a stream's record does not read");
    return VG_ERR;
}

static int seg_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != SR_CODED || s->arg || s->r_n < 1 || s->n < 2 || s->c_n < 0x20) {
        sr_seterr(err, errlen, "lzexe: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP_LZX = { "lzexe", { 'V', 'G', 'L', 'Z', 'E', 'X', 'E', '1' }, 1, gen, NULL, NULL, seg_check };

static int lzx_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    lzx z;
    if (!lzx_open(c, &z)) { sr_seterr(err, errlen, "lzexe: not a DOS program packed by LZEXE 0.90 or 0.91"); return VG_ERR; }
    int rc = VG_ERR, made = 0;
    unsigned char *src = malloc((size_t)z.used), *rec = malloc(10 * (z.nsegs + 1));
    sr_build *b = sr_build_new(&SP_LZX, content, record, NULL, 0, err, errlen);
    if (!b || !src || !rec) { if (b) sr_seterr(err, errlen, "lzexe: out of memory"); goto done; }
    size_t rn = sr_put_v(rec, z.nsegs);
    for (size_t k = 0; k < z.nsegs; ++k) rn += sr_put_v(rec + rn, z.segs[k] - (k ? z.segs[k - 1] : 0));
    if (sr_raw(b, c, 0, z.hdr, err, errlen) != VG_OK || sr_rd(c, z.hdr, src, (size_t)z.used) != VG_OK) goto done;
    int ok = sr_check(b, sr_build_count(b), SR_CODED, 0, src, z.used, z.exe, z.exe_n, rec, rn, err, errlen);
    if (ok < 0) goto done;
    if (ok) { if (sr_put(b, SR_CODED, 0, z.used, z.exe, z.exe_n, rec, rn, err, errlen) != VG_OK) goto done; made = 1; }
    else if (sr_keep(b, src, z.used, z.exe, z.exe_n, err, errlen) != VG_OK) goto done;
    if (sr_raw(b, c, z.hdr + z.used, z.load_end - z.hdr - z.used, err, errlen) != VG_OK) goto done;
    if (z.load_end < c->size && sr_stored(b, c, z.load_end, c->size - z.load_end, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "lzexe: LZEXE %s, an image of %zu bytes, %zu relocations, %zu segment changes, the stream %s", z.v91 ? "0.91" : "0.90",
                  z.img_n, z.nrel, z.nsegs, made ? "made again" : "kept");
done:
    sr_build_free(b);
    free(src);
    free(rec);
    lzx_free(&z);
    return rc;
}

static uint64_t lzx_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_LZX, ct, rc, err, errlen); }
static void *lzx_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP_LZX, ct, rc, err, errlen); }
static int lzx_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void lzx_encoder_close(void *e) { sr_enc_close(e); }

const vg_plugin vg_plugin_lzexe = {
    VG_PLUGIN_ABI, "LZEXE", 1,
    "a DOS program packed by LZEXE 0.90 or 0.91 (\"LZ09\", \"LZ91\"): the unpacked program, made packed again exactly",
    lzx_recognise, lzx_list, lzx_decode, lzx_encoded_size, lzx_encoder_open, lzx_encode, lzx_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};

/* ---- PKLITE (arc-small3-c) ----------------------------------------------------------------------------------------- */

#define PK_FIX_MAX (1u << 20)

/* the versions read: the version word (0x1C), the model, and where the compressed data begins after the header (each
 * version's decompressor is that long) */
static const struct { uint32_t ver, flags, data; } PK_VER[] = {
    { 0x010F, 0, 0x1CD },                         /* 1.15, small model */
    { 0x310C, PKL_LARGE | PKL_EXTRA, 0x290 },     /* 1.12, large model, extra compression */
    { 0x310F, PKL_LARGE | PKL_EXTRA, 0x2BA },     /* 1.15, large model, extra compression (its decompressor self-masked) */
};

typedef struct pkx {
    uint64_t hdr, load_end, st, used;
    unsigned flags;
    uint32_t segs[PKL_MAX_SEGS]; size_t nsegs;
    pkl_fix *fix; size_t nfix;
    uint32_t *rel; size_t nrel;
    unsigned char *exe; size_t exe_n;
} pkx;

static void pkx_free(pkx *z) { free(z->fix); free(z->rel); free(z->exe); memset(z, 0, sizeof *z); }

static int pkx_rel(pkx *z, size_t *cap, uint32_t off, uint32_t seg)
{
    if (z->nrel >= LZX_RELOCS_MAX) return -1;
    if (z->nrel == *cap) { uint32_t *q = realloc(z->rel, (*cap = *cap ? *cap * 2 : 256) * sizeof *q); if (!q) return -1; z->rel = q; }
    z->rel[z->nrel++] = (off & 0xFFFF) | (seg & 0xFFFF) << 16;
    return 0;
}

static int pkx_open(const vg_reader *c, pkx *z, int want_fixes)
{
    memset(z, 0, sizeof *z);
    unsigned char h[0x30];
    if (c->size < 0x200 || c->read(c->ctx, 0, h, 0x30) != VG_OK || h[0] != 'M' || h[1] != 'Z' || memcmp(h + 0x1E, "PKLITE Copr.", 12) != 0) return 0;
    const uint32_t ver = le16(h + 0x1C);
    size_t vi = 0;
    while (vi < sizeof PK_VER / sizeof PK_VER[0] && PK_VER[vi].ver != ver) ++vi;
    if (vi == sizeof PK_VER / sizeof PK_VER[0]) return 0;
    z->flags = PK_VER[vi].flags;
    const uint32_t cblp = le16(h + 2), cp = le16(h + 4);
    z->hdr = (uint64_t)le16(h + 8) * 16;
    z->load_end = cp ? (uint64_t)cp * 512 - (cblp ? 512 - (cblp & 511) : 0) : 0;
    z->st = z->hdr + PK_VER[vi].data;
    if (cblp > 511 || z->load_end > c->size || z->st + 4 > z->load_end) return 0;
    const size_t sn = (size_t)(z->load_end - z->st);
    unsigned char *s = malloc(sn), *img = malloc(LZX_IMAGE_MAX);
    size_t made = 0, used = 0, nfix = PK_FIX_MAX, cap = 0;
    if (want_fixes) z->fix = malloc(PK_FIX_MAX * sizeof *z->fix);
    int ok = s && img && (!want_fixes || z->fix) && sr_rd(c, z->st, s, sn) == VG_OK &&
             pkl_decode(z->flags, s, sn, img, LZX_IMAGE_MAX, &made, &used, z->segs, &z->nsegs, z->fix, want_fixes ? &nfix : NULL) == 0 &&
             (!want_fixes || nfix != (size_t)-1);
    /* the trailer: the relocations, then SS, SP, CS, IP; ending exactly at the load image's end */
    uint32_t regs[4] = { 0, 0, 0, 0 };
    if (ok) {
        size_t p = used;
        if (z->flags & PKL_LARGE) {
            uint32_t seg = 0;
            for (;;) {
                if (p + 2 > sn) { ok = 0; break; }
                const uint32_t w = le16(s + p);
                p += 2;
                if (w == 0xFFFF) break;
                if (w == 0) { seg += 0x0FFF; continue; }
                if (sn - p < 2 * (size_t)w) { ok = 0; break; }
                for (uint32_t k = 0; k < w && ok; ++k) if (pkx_rel(z, &cap, le16(s + p + 2 * k), seg)) ok = 0;
                p += 2 * (size_t)w;
            }
        } else {
            for (;;) {
                if (p >= sn) { ok = 0; break; }
                const uint32_t n = s[p++];
                if (n == 0) break;
                if (sn - p < 2 + 2 * (size_t)n) { ok = 0; break; }
                const uint32_t seg = le16(s + p);
                for (uint32_t k = 0; k < n && ok; ++k) if (pkx_rel(z, &cap, le16(s + p + 2 + 2 * k), seg)) ok = 0;
                p += 2 + 2 * (size_t)n;
            }
        }
        if (ok && p + 8 == sn) for (int k = 0; k < 4; ++k) regs[k] = le16(s + p + 2 * k);
        else ok = 0;
    }
    free(s);
    if (!ok) { free(img); pkx_free(z); return 0; }
    z->used = used;
    if (want_fixes) z->nfix = nfix;
    const size_t hb = (0x1C + 4 * z->nrel + 15) / 16 * 16, total = hb + made;
    z->exe = calloc(total, 1);
    if (!z->exe) { free(img); pkx_free(z); return 0; }
    unsigned char *e = z->exe;
    e[0] = 'M'; e[1] = 'Z';
    st16(e + 2, (uint32_t)(total % 512));
    st16(e + 4, (uint32_t)((total + 511) / 512));
    st16(e + 6, (uint32_t)z->nrel);
    st16(e + 8, (uint32_t)(hb / 16));
    const uint64_t need = (z->load_end - z->hdr + 15) / 16 + le16(h + 0x0A), have = (made + 15) / 16;
    st16(e + 0x0A, (uint32_t)(need > have ? (need - have > 0xFFFF ? 0xFFFF : need - have) : 0));
    st16(e + 0x0C, le16(h + 0x0C));
    st16(e + 0x0E, regs[0]); st16(e + 0x10, regs[1]); st16(e + 0x14, regs[3]); st16(e + 0x16, regs[2]);
    st16(e + 0x18, 0x1C);
    for (size_t i = 0; i < z->nrel; ++i) { st16(e + 0x1C + 4 * i, z->rel[i] & 0xFFFF); st16(e + 0x1E + 4 * i, z->rel[i] >> 16); }
    memcpy(e + hb, img, made);
    free(img);
    z->exe_n = total;
    return 1;
}

static int pkx_recognise(const vg_reader *c) { pkx z; int ok = pkx_open(c, &z, 0); pkx_free(&z); return ok; }

static int pkx_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pkx z;
    if (!pkx_open(c, &z, 0)) { sr_seterr(err, errlen, "pklite: not a DOS program packed by PKLITE 1.12 or 1.15"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) sr_seterr(err, errlen, "pklite: out of memory");
    else if (sr_list_add(l, (const unsigned char *)"unpacked.exe", 12, 0, z.exe_n, err, errlen) == VG_OK &&
             (z.load_end == c->size || sr_list_add(l, (const unsigned char *)"overlay.bin", 11, z.exe_n, c->size - z.load_end, err, errlen) == VG_OK))
        rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    pkx_free(&z);
    return rc;
}

/* the generator: the stream from the unpacked program's image, the corrections and the segment changes (the record:
 * varints: the number of corrections, each one's gap, length and (a match) distance; the number of segment changes and
 * each one's step from the one before); arg: the model's flags */
static int pk_gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                  unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    size_t q = 0;
    uint64_t nf, ns, at = 0, v;
    pkl_fix *fx = NULL;
    uint32_t *segs = NULL;
    int rc = VG_ERR;
    if (sr_get_v(rec, (size_t)s->r_n, &q, &nf) || nf > PK_FIX_MAX || nf > s->r_n) goto bad;
    fx = malloc((nf ? nf : 1) * sizeof *fx);
    if (!fx) goto bad;
    for (uint64_t k = 0; k < nf; ++k) {
        uint64_t g, l, d = 0;
        if (sr_get_v(rec, (size_t)s->r_n, &q, &g) || sr_get_v(rec, (size_t)s->r_n, &q, &l) || g > LZX_IMAGE_MAX || l > 300 ||
            (l && (sr_get_v(rec, (size_t)s->r_n, &q, &d) || d > 0x1FFF))) goto bad;
        fx[k] = (pkl_fix){ (uint32_t)g, (uint32_t)l, (uint32_t)d };
    }
    if (sr_get_v(rec, (size_t)s->r_n, &q, &ns) || ns > PKL_MAX_SEGS) goto bad;
    segs = malloc((ns ? ns : 1) * sizeof *segs);
    if (!segs) goto bad;
    for (uint64_t k = 0; k < ns; ++k) {
        if (sr_get_v(rec, (size_t)s->r_n, &q, &v) || v > LZX_IMAGE_MAX - at) goto bad;
        at += v;
        segs[k] = (uint32_t)at;
    }
    const uint64_t hb = (uint64_t)le16(content + 8) * 16;
    if (q != s->r_n || hb < 0x20 || hb > s->c_n) goto bad;
    if (pkl_encode(s->arg, content + hb, (size_t)(s->c_n - hb), fx, (size_t)nf, segs, (size_t)ns, out, (size_t)s->n) != s->n)
        sr_seterr(err, errlen, "pklite: the stream is not made again at its size");
    else rc = VG_OK;
    free(fx); free(segs);
    return rc;
bad:
    free(fx); free(segs);
    sr_seterr(err, errlen, "pklite: a stream's record does not read");
    return VG_ERR;
}

static int pk_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != SR_CODED || s->arg > 3 || s->r_n < 2 || s->n < 4 || s->c_n < 0x20) {
        sr_seterr(err, errlen, "pklite: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP_PK = { "pklite", { 'V', 'G', 'P', 'K', 'L', 'I', 'T', '1' }, 1, pk_gen, NULL, NULL, pk_check };

static int pkx_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    pkx z;
    if (!pkx_open(c, &z, 1)) { sr_seterr(err, errlen, "pklite: not a DOS program packed by PKLITE 1.12 or 1.15"); return VG_ERR; }
    int rc = VG_ERR, made = 0;
    unsigned char *src = malloc((size_t)z.used), *rec = malloc(32 * (z.nfix + z.nsegs + 2));
    sr_build *b = sr_build_new(&SP_PK, content, record, NULL, 0, err, errlen);
    if (!b || !src || !rec) { if (b) sr_seterr(err, errlen, "pklite: out of memory"); goto done; }
    size_t rn = sr_put_v(rec, z.nfix);
    for (size_t k = 0; k < z.nfix; ++k) {
        rn += sr_put_v(rec + rn, z.fix[k].gap);
        rn += sr_put_v(rec + rn, z.fix[k].len);
        if (z.fix[k].len) rn += sr_put_v(rec + rn, z.fix[k].dist);
    }
    rn += sr_put_v(rec + rn, z.nsegs);
    for (size_t k = 0; k < z.nsegs; ++k) rn += sr_put_v(rec + rn, z.segs[k] - (k ? z.segs[k - 1] : 0));
    if (sr_raw(b, c, 0, z.st, err, errlen) != VG_OK || sr_rd(c, z.st, src, (size_t)z.used) != VG_OK) goto done;
    int ok = sr_check(b, sr_build_count(b), SR_CODED, z.flags, src, z.used, z.exe, z.exe_n, rec, rn, err, errlen);
    if (ok < 0) goto done;
    if (ok) { if (sr_put(b, SR_CODED, z.flags, z.used, z.exe, z.exe_n, rec, rn, err, errlen) != VG_OK) goto done; made = 1; }
    else if (sr_keep(b, src, z.used, z.exe, z.exe_n, err, errlen) != VG_OK) goto done;
    if (sr_raw(b, c, z.st + z.used, z.load_end - z.st - z.used, err, errlen) != VG_OK) goto done;
    if (z.load_end < c->size && sr_stored(b, c, z.load_end, c->size - z.load_end, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "pklite: PKLITE %s, an image of %zu bytes, %zu relocations, %zu corrections, %zu segment changes, the stream %s",
                  z.flags & PKL_LARGE ? "large" : "small", z.exe_n - (0x1C + 4 * z.nrel + 15) / 16 * 16, z.nrel, z.nfix, z.nsegs,
                  made ? "made again" : "kept");
done:
    sr_build_free(b);
    free(src);
    free(rec);
    pkx_free(&z);
    return rc;
}

static uint64_t pkx_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_PK, ct, rc, err, errlen); }
static void *pkx_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP_PK, ct, rc, err, errlen); }
static int pkx_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void pkx_encoder_close(void *e) { sr_enc_close(e); }

const vg_plugin vg_plugin_pklite = {
    VG_PLUGIN_ABI, "PKLITE", 1,
    "a DOS program packed by PKLITE 1.12 or 1.15 (\"PKLITE Copr.\"): the unpacked program, made packed again exactly",
    pkx_recognise, pkx_list, pkx_decode, pkx_encoded_size, pkx_encoder_open, pkx_encode, pkx_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
