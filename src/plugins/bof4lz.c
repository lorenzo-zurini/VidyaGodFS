/* bof4lz.c - the BOF4LZ format plugin, version 1 (vgplugin.h, arc-quick6 12-22): Breath of Fire IV (PC)'s compressed
 * textures, the BOF4DAT entries of kind (decoded size << 8) | 1 ("<index>.00800001", "<index>.01000001", ...: 1,821 of
 * them, 81 MB, in 600 of the game's .DAT files). A compression wrapper around one file. Segments, record and listing:
 * segrec.h. It reads no side inputs.
 *
 * THE FORMAT. One Capcom PC LZHUF stream (caplzh.h) from the first byte to the last: it ends with its own end mark and
 * zero bits to the byte's end. No header: the decoded size (the texture's VRAM bytes, a whole number of 2048-byte tiles)
 * is the entry's kind in the .DAT, and the stream's end mark.
 *
 * CONTENT: the decoded texture. MEMBERS: one, "data".
 *
 * RECORD LAYOUT BOF4LZ/1 (segrec.h: blobs, table, head, trailer magic "VGBF4LZ1"; no head). One segment: K_LZ (3), the
 * stream as caplzh_encode makes it from the content and the segment's record bytes, the exceptions: LEB128 numbers, per
 * exception the items since the previous one (the first: since the stream's start), its length (1: a literal; 3..67) and,
 * for a match, its distance - 1; arg 0. Or SR_KEEP (a stream caplzh does not make again: kept, its decoded bytes still
 * the content).
 *
 * Recognised: a file of 1 byte to BOF4LZ_MAX that decodes strictly (caplzh_decode: the end mark in the last byte, zero
 * bits after it) to a whole number of 2048-byte tiles, at most 64 MiB.
 */
#include "caplzh.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define BOF4LZ_MAX (16u << 20)
#define TILE 2048u

enum { K_LZ = SR_CODED };

/* ---- the exceptions as bytes ------------------------------------------------------------------------------------- */

static size_t put_leb(unsigned char *p, uint64_t v)
{
    size_t k = 0;
    do { p[k++] = (unsigned char)((v & 0x7F) | (v > 0x7F ? 0x80 : 0)); v >>= 7; } while (v);
    return k;
}

static int get_leb(const unsigned char *p, size_t n, size_t *at, uint64_t *v)
{
    *v = 0;
    for (unsigned s = 0; s < 64; s += 7) {
        if (*at >= n) return -1;
        const unsigned char b = p[(*at)++];
        *v |= (uint64_t)(b & 0x7F) << s;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

/* exc[0, ne) as bytes (malloc'd) */
static unsigned char *exc_bytes(const caplzh_exc *e, size_t ne, size_t *n)
{
    unsigned char *p = malloc(ne * 24 + 1);
    if (!p) return NULL;
    size_t k = 0;
    uint64_t next = 0;
    for (size_t i = 0; i < ne; ++i) {
        k += put_leb(p + k, e[i].item - next);
        k += put_leb(p + k, e[i].len);
        if (e[i].len > 1) k += put_leb(p + k, e[i].pos);
        next = e[i].item + 1;
    }
    *n = k;
    return p;
}

/* the exceptions back from their bytes (malloc'd), or -1 when they do not read */
static int exc_read(const unsigned char *p, size_t n, caplzh_exc **out, size_t *ne)
{
    size_t at = 0, cap = 0;
    uint64_t next = 0, v;
    *out = NULL;
    *ne = 0;
    while (at < n) {
        caplzh_exc x;
        if (get_leb(p, n, &at, &v) || v > UINT64_MAX - next) goto bad;
        x.item = next + v;
        if (get_leb(p, n, &at, &v) || v < 1 || v > CAPLZH_F || v == 2) goto bad;
        x.len = (uint16_t)v;
        x.pos = 0;
        if (x.len > 1) {
            if (get_leb(p, n, &at, &v) || v >= 0xFFF) goto bad;
            x.pos = (uint16_t)v;
        }
        if (*ne == cap) {
            size_t nc = cap ? cap * 2 : 64;
            caplzh_exc *t = realloc(*out, nc * sizeof *t);
            if (!t) goto bad;
            *out = t;
            cap = nc;
        }
        (*out)[(*ne)++] = x;
        next = x.item + 1;
    }
    return 0;
bad:
    free(*out);
    *out = NULL;
    *ne = 0;
    return -1;
}

/* ---- segrec -------------------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_LZ || s->arg != 0 || s->c_n == 0 || s->c_n % TILE || s->c_n > CAPLZH_MAXOUT) {
        sr_seterr(err, errlen, "bof4lz: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    caplzh_exc *e;
    size_t ne;
    if (exc_read(rec, (size_t)s->r_n, &e, &ne)) { sr_seterr(err, errlen, "bof4lz: the exceptions do not read"); return VG_ERR; }
    caplzh_variant(state, (int)s->arg);   /* (BOF4LZ 1: always 0; BOF4LZ 2: 0 or 1) */
    const size_t n = caplzh_encode(state, content, (size_t)s->c_n, e, ne, out, (size_t)s->n);
    free(e);
    if (n != s->n) { sr_seterr(err, errlen, "bof4lz: the stream is not made again"); return VG_ERR; }
    return VG_OK;
}

static void *g_new(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, "bof4lz: the record's head does not read"); return NULL; }
    caplzh *w = caplzh_new();
    if (!w) sr_seterr(err, errlen, "bof4lz: out of memory");
    return w;
}

static void g_free(void *s) { caplzh_free(s); }

static const sr_plugin SP = { "bof4lz", { 'V', 'G', 'B', 'F', '4', 'L', 'Z', '1' }, 1, gen, g_new, g_free, g_check };

/* ---- the plugin ---------------------------------------------------------------------------------------------------- */

/* the stream decoded (malloc'd src and dec), or -1 when it is not one */
static int load(const vg_reader *c, unsigned char **src, unsigned char **dec, size_t *dn)
{
    *src = *dec = NULL;
    if (c->size < 1 || c->size > BOF4LZ_MAX) return -1;
    caplzh *w = caplzh_new();
    *src = malloc((size_t)c->size);
    int rc = -1;
    if (!w || !*src || sr_rd(c, 0, *src, (size_t)c->size) != VG_OK) goto done;
    /* a first pass into a small buffer: most files that are not ours fail within it */
    size_t cap = 1u << 20;
    for (;;) {
        unsigned char *d = realloc(*dec, cap);
        if (!d) goto done;
        *dec = d;
        size_t used, n = caplzh_decode(w, *src, (size_t)c->size, *dec, cap, &used, 1);
        if (n != SIZE_MAX) {
            if (n == 0 || n % TILE) goto done;
            *dn = n;
            rc = 0;
            goto done;
        }
        /* (refused for another reason than room: a second try with more room fails the same way, and is bounded) */
        if (cap >= CAPLZH_MAXOUT) goto done;
        cap *= 4;
        if (cap > CAPLZH_MAXOUT) cap = CAPLZH_MAXOUT;
    }
done:
    caplzh_free(w);
    if (rc) { free(*src); free(*dec); *src = *dec = NULL; }
    return rc;
}

/* (arc-recmem, 12-23) load's answer without loading: the stream measured through a window (caplzh_measure), nothing
 * decoded into memory (it held the file and up to 64 MiB of output) */
static int bof4lz_recognise(const vg_reader *c)
{
    if (c->size < 1 || c->size > BOF4LZ_MAX) return 0;
    caplzh *w = caplzh_new();
    if (!w) return 0;
    size_t used, n = caplzh_measure(w, c, CAPLZH_MAXOUT, &used, 1);
    caplzh_free(w);
    return n != SIZE_MAX && n != 0 && n % TILE == 0;
}

static int bof4lz_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *src, *dec;
    size_t dn;
    if (load(c, &src, &dec, &dn)) { sr_seterr(err, errlen, "bof4lz: not a Breath of Fire IV compressed texture (a Capcom LZHUF stream to its end mark)"); return VG_ERR; }
    free(src);
    free(dec);
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "bof4lz: out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, dn, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int bof4lz_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char *src, *dec, *rec = NULL;
    size_t dn, rn = 0, ne = 0;
    caplzh_exc *e = NULL;
    caplzh *w = NULL;
    if (load(c, &src, &dec, &dn)) { sr_seterr(err, errlen, "bof4lz: not a Breath of Fire IV compressed texture (a Capcom LZHUF stream to its end mark)"); return VG_ERR; }
    int rc = VG_ERR;
    const size_t n = (size_t)c->size;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    w = caplzh_new();
    if (!w || caplzh_exceptions(w, src, n, dec, dn, &e, &ne) || !(rec = exc_bytes(e, ne, &rn))) { sr_seterr(err, errlen, "bof4lz: out of memory"); goto done; }
    int r = sr_check(b, sr_build_count(b), K_LZ, 0, src, n, dec, dn, rec, rn, err, errlen);
    if (r < 0) goto done;
    if (r && sr_put(b, K_LZ, 0, n, dec, dn, rec, rn, err, errlen) != VG_OK) goto done;
    if (!r && sr_keep(b, src, n, dec, dn, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) {
        if (r) sr_seterr(err, errlen, "bof4lz: made again, %zu exceptions", ne);
        else sr_seterr(err, errlen, "bof4lz: kept");
    }
done:
    sr_build_free(b);
    caplzh_free(w);
    free(e); free(rec); free(src); free(dec);
    return rc;
}

static uint64_t bof4lz_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *bof4lz_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int bof4lz_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void bof4lz_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t bof4lz_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_bof4lz = {
    VG_PLUGIN_ABI, "BOF4LZ", 1,
    "Breath of Fire IV (PC) compressed texture (a BOF4DAT entry of kind size << 8 | 1): Capcom's LZHUF made again; record BOF4LZ/1",
    bof4lz_recognise, bof4lz_list, bof4lz_decode, bof4lz_encoded_size, bof4lz_encoder_open, bof4lz_encode, bof4lz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bof4lz_record_kept
};

/* ---- record_kept (vgplugin.h): K_LZ keeps caplzh's exceptions (corrections); SR_KEEP keeps its bytes ---- */
static uint64_t bof4lz_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, NULL); }

/* ---- arc-capcom (12-30): version 2, no exceptions (USER 12-28: no fallbacks). RECORD LAYOUT BOF4LZ/2: segrec with the
 * trailer magic "VGBF4LZ2", one K_LZ segment with NO record bytes, arg the TREE: 1 Capcom's (caplzh_variant: a deleted
 * node replaced by its in-order successor, the bytes past the end the data's start again; found 12-30), tried first, or
 * 0 LZHUF.C's with its tie rule (version 1's exact path). The stream is caplzh_encode's from the content alone. A stream
 * neither tree makes is refused (today: those whose last item compared bytes past the end that are not known), and no
 * SR_KEEP is written or read. record_kept: 0 for a record that reads. ---- */
static int g_check2(const sr_seg *s, char *err, size_t errlen)
{
    if (s->arg > 1) { sr_seterr(err, errlen, "bof4lz: a segment's tree is neither 0 nor 1"); return VG_ERR; }
    sr_seg t = *s;
    t.arg = 0;
    if (g_check(&t, err, errlen) != VG_OK) return VG_ERR;
    if (s->r_n != 0) { sr_seterr(err, errlen, "bof4lz: a segment keeps record bytes (version 2 keeps none)"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP2 = { "bof4lz", { 'V', 'G', 'B', 'F', '4', 'L', 'Z', '2' }, 1, gen, g_new, g_free, g_check2 };

static int bof4lz_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char *src, *dec;
    size_t dn, ne = 0;
    caplzh_exc *e = NULL;
    caplzh *w = NULL;
    if (load(c, &src, &dec, &dn)) { sr_seterr(err, errlen, "bof4lz: not a Breath of Fire IV compressed texture (a Capcom LZHUF stream to its end mark)"); return VG_ERR; }
    int rc = VG_ERR;
    const size_t n = (size_t)c->size;
    sr_build *b = NULL;
    w = caplzh_new();
    if (!w) { sr_seterr(err, errlen, "bof4lz: out of memory"); goto done; }
    /* Capcom's tree (1) first, then LZHUF.C's (0: version 1's exact path) */
    uint32_t tree = 2, ne1 = 0;
    for (int v = 1; v >= 0 && tree == 2; --v) {
        caplzh_variant(w, v);
        free(e); e = NULL;
        if (caplzh_exceptions(w, src, n, dec, dn, &e, &ne)) { sr_seterr(err, errlen, "bof4lz: out of memory"); goto done; }
        if (v == 1) ne1 = (uint32_t)ne;
        if (!ne) tree = (uint32_t)v;
    }
    if (tree == 2) { sr_seterr(err, errlen, "bof4lz: no encoder here makes this stream (%u choices differ from Capcom's tree, its last item most often; the bytes the tool compared past the end are not known)", (unsigned)ne1); goto done; }
    b = sr_build_new(&SP2, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    int r = sr_check(b, sr_build_count(b), K_LZ, tree, src, n, dec, dn, NULL, 0, err, errlen);
    if (r < 0) goto done;
    if (!r) { sr_seterr(err, errlen, "bof4lz: the stream is not made again"); goto done; }
    if (sr_put(b, K_LZ, tree, n, dec, dn, NULL, 0, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
done:
    sr_build_free(b);
    caplzh_free(w);
    free(e); free(src); free(dec);
    return rc;
}

static uint64_t bof4lz_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *bof4lz_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP2, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "bof4lz: the record keeps a stream (version 2 keeps none)"); return NULL; }
    return e;
}
static uint64_t bof4lz_record_kept2(const vg_reader *record)
{
    uint64_t k = sr_record_kept(&SP2, record, 1, NULL);   /* (bit 0: K_LZ is exact) */
    return k == 0 ? 0 : UINT64_MAX;
}

const vg_plugin vg_plugin_bof4lz2 = {
    VG_PLUGIN_ABI, "BOF4LZ", 2,
    "Breath of Fire IV (PC) compressed texture: Capcom's LZHUF made again from the texture alone by LZHUF.C's tree, or refused; record BOF4LZ/2",
    bof4lz_recognise, bof4lz_list, bof4lz_decode2, bof4lz_encoded_size2, bof4lz_encoder_open2, bof4lz_encode, bof4lz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bof4lz_record_kept2
};
