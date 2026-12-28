/* pvol.c - the PVOL format plugin, version 1 (vgplugin.h): Dynamix's Darkstar volumes ("PVOL": Starsiege: Tribes'
 * base/*.vol and the demo's, 60 files on the retail disc image). A listed-only format: every file is one range of the
 * volume, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side
 * inputs.
 *
 * THE FORMAT (little-endian; read from the 60 real volumes): "PVOL", the offset I of the index; the files from 8, each a
 * "VBLK" block: "VBLK", a 32-bit word (the block's size in its low 24 bits, 0x80 in its top byte), then the block's
 * bytes; at I, the "vols" chunk ("vols", its size, the names, NUL-terminated, back to back), padded to an even offset,
 * then the "voli" chunk ("voli", its size, 17-byte entries: a zero word, the name's offset in the names, the VBLK block's
 * offset, the file's size, and its compression: 0 stored, 3 LZH). The voli chunk ends the volume (its padding byte,
 * when its size is odd, may be left out).
 *
 * MEMBERS: every file by its name, its range the VBLK block's bytes after the 8-byte head. A stored file is its bytes;
 * an LZH file (all 73 of the demo's scripts.vol, the only such volume) is listed as its compressed bytes: no LZH
 * encoder that makes them again exists here yet (named in the report). The headers, the VBLK heads and the index stay
 * in the container.
 *
 * Recognised: "PVOL", I inside the volume, "vols" at I and "voli" after it, both inside the volume, the voli chunk a
 * whole number of entries (1 to 1,048,576) and ending the volume, every name's offset inside the names and the name
 * terminated there, every block a "VBLK" whose size is the entry's, before I.
 */
#include "arcnames.h"
#include "lzhuf.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "pvol"
#define PV_MAX (1u << 20)
#define PV_IDX (64u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, WHO ": ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct pv { vgarc_entry *e; uint32_t n; unsigned char *idx; unsigned char *cm; } pv;   /* cm: each file's compression (version 2) */

static int parse(const vg_reader *c, pv *V, char *err, size_t errlen)
{
    memset(V, 0, sizeof *V);
    unsigned char h[8];
    if (c->size < 32 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "PVOL", 4) != 0) { seterr(err, errlen, "not a Darkstar volume (\"PVOL\")"); return VG_ERR; }
    const uint64_t I = le32(h + 4);
    if (I < 8 || I >= c->size || c->size - I > PV_IDX || c->size - I < 16) { seterr(err, errlen, "the index at %llu is not inside the volume", (unsigned long long)I); return VG_ERR; }
    const size_t xn = (size_t)(c->size - I);
    V->idx = malloc(xn + 1);
    if (!V->idx) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    if (c->read(c->ctx, I, V->idx, xn) != VG_OK) { seterr(err, errlen, "the index does not read"); goto bad; }
    const unsigned char *x = V->idx;
    if (memcmp(x, "vols", 4) != 0) { seterr(err, errlen, "no \"vols\" chunk at the index"); goto bad; }
    const uint64_t ns = le32(x + 4);
    uint64_t p = 8 + ns;
    p += p & 1;
    if (ns > xn || p + 8 > xn || memcmp(x + p, "voli", 4) != 0) { seterr(err, errlen, "no \"voli\" chunk after the names"); goto bad; }
    const uint64_t vs = le32(x + p + 4), vo = p + 8;
    if (vs == 0 || vs % 17 || vs / 17 > PV_MAX || vo + vs > xn || xn - (vo + vs) > 1) { seterr(err, errlen, "the voli chunk (%llu bytes) does not end the volume in whole entries", (unsigned long long)vs); goto bad; }
    const uint32_t n = (uint32_t)(vs / 17);
    V->e = calloc(n, sizeof *V->e);
    V->cm = calloc(n, 1);
    if (!V->e || !V->cm) { seterr(err, errlen, "out of memory"); goto bad; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *e = x + vo + 17 * (size_t)i;
        const uint64_t no = le32(e + 4), bo = le32(e + 8), sz = le32(e + 12);
        if (no >= ns || !memchr(x + 8 + no, 0, (size_t)(ns - no))) { seterr(err, errlen, "file %u's name is outside the names or not terminated", i); goto bad; }
        unsigned char b[8];
        if (bo < 8 || bo > I || I - bo < 8 + sz || c->read(c->ctx, bo, b, 8) != VG_OK || memcmp(b, "VBLK", 4) != 0 || (le32(b + 4) & 0xFFFFFFu) != sz) {
            seterr(err, errlen, "file %u's block at %llu is not a VBLK of its %llu bytes before the index", i, (unsigned long long)bo, (unsigned long long)sz);
            goto bad;
        }
        V->e[i].name = x + 8 + no;
        V->e[i].name_n = strlen((const char *)x + 8 + no);
        V->e[i].n = sz;
        V->e[i].at = sz ? bo + 8 : 0;
        V->cm[i] = e[16];
    }
    V->n = n;
    return VG_OK;
bad:
    free(V->e);
    free(V->idx);
    free(V->cm);
    memset(V, 0, sizeof *V);
    return VG_ERR;
}

static int pv_recognise(const vg_reader *c)
{
    unsigned char h[4];
    if (c->size < 32 || c->read(c->ctx, 0, h, 4) != VG_OK || memcmp(h, "PVOL", 4) != 0) return 0;
    pv V;
    if (parse(c, &V, NULL, 0) != VG_OK) return 0;
    free(V.e);
    free(V.idx);
    free(V.cm);
    return 1;
}

static int pv_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pv V;
    if (parse(c, &V, err, errlen) != VG_OK) return VG_ERR;
    const int rc = vgarc_emit(V.e, V.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(V.e);
    free(V.idx);
    free(V.cm);
    return rc;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t pvol2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_pvol = {
    VG_PLUGIN_ABI,
    "PVOL",
    1,
    "Starsiege: Tribes Darkstar volume (\"PVOL\": VBLK blocks, a vols name chunk and a voli index), listed",
    pv_recognise,
    pv_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- PVOL 2 (arc-last1, 12-24): the LZH files decoded ------------------------------------------------------------------
 *
 * A coded format over segrec.h: the same volumes as version 1 (recognised by the same rule), every file in the content as
 * it really is. The LZH files (compression 3: all 73 of the demo's scripts.vol) are Yoshizaki's LZHUF streams as LZHUF.C
 * makes them (lzhuf.h's lzhuf_okumura: a lookahead of 60, matches over 2 bytes, the counts halved at 0x8000) with no size
 * before them: the entry's size is the DECODED size, and the VBLK block is that many bytes long too, the stream at its
 * start and, after it, bytes the tool left there (the rest of its buffer: 377,689 of scripts.vol's 506,923 bytes). Any
 * other compression byte (0, and the 1 and 2 no real volume has) is a stored file, as version 1 lists it.
 *
 * CONTENT: the files in block order (an LZH file decoded to its size). MEMBERS: the names, as version 1's (names the
 * volume repeats get "~2"), their content ranges. RECORD LAYOUT PVOL/1 (segrec's, trailer magic "VGPVOL01", no head),
 * over the volume in order: SR_RAW for "PVOL" and the index's offset, each VBLK head, the bytes after an LZH stream in its
 * block, any gap and the index; SR_STORED for a stored file; an LZH stream one coded segment (kind SR_CODED, arg 0, no
 * record bytes: lzhuf_encode makes it from the decoded bytes), or SR_KEEP when it is not made again (the per-member
 * fallback; none of the 73). A block whose stream does not decode to the entry's size is a stored file (its bytes as
 * they are), so a member's size is always its entry's. Seeking: an LZH stream decodes from its start only (no restart
 * point inside it); a read restarts at the file (the largest real one is 70 KB decoded). */

typedef struct pblk { uint64_t at, n; int lzh; } pblk;
static int by_blk(const void *a, const void *b) { const pblk *x = a, *y = b; return x->at < y->at ? -1 : x->at > y->at; }

/* the files in block order; VG_ERR when two blocks overlap */
static int blocks(const pv *V, pblk **out, char *err, size_t errlen)
{
    pblk *b = calloc(V->n ? V->n : 1, sizeof *b);
    if (!b) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < V->n; ++i) { b[i].at = V->e[i].at ? V->e[i].at - 8 : 0; b[i].n = V->e[i].n; b[i].lzh = V->cm[i] == 3; }
    /* (an empty file's block: its VBLK head is found again from the entry; at 0 means none was read, see below) */
    qsort(b, V->n, sizeof *b, by_blk);
    for (uint32_t i = 1; i < V->n; ++i)
        if (b[i - 1].at && b[i].at < b[i - 1].at + 8 + b[i - 1].n) { seterr(err, errlen, "two blocks overlap at %llu", (unsigned long long)b[i].at); free(b); return VG_ERR; }
    *out = b;
    return VG_OK;
}

static void *p2_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    lzhuf *w = head_n ? NULL : lzhuf_new();
    if (!w) seterr(err, errlen, head_n ? "the record's head does not read" : "out of memory");
    return w;
}
static void p2_free(void *s) { if (s) lzhuf_free(s); }
static int p2_gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                  unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i; (void)rec;
    if (lzhuf_encode(state, &lzhuf_okumura, content, (size_t)s->c_n, out, (size_t)s->n) != s->n) {
        seterr(err, errlen, "a file's LZH stream is not made again at its size");
        return VG_ERR;
    }
    return VG_OK;
}
static int p2_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != SR_CODED || s->arg || s->r_n || s->n < 1 || s->c_n < 1) { seterr(err, errlen, "a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static const sr_plugin SP2 = { WHO, { 'V', 'G', 'P', 'V', 'O', 'L', '0', '1' }, 1, p2_gen, p2_new, p2_free, p2_check };

typedef struct pord { uint64_t at; uint32_t i; } pord;
static int by_ord(const void *a, const void *b)
{
    const pord *x = a, *y = b;
    return x->at != y->at ? (x->at < y->at ? -1 : 1) : (x->i < y->i ? -1 : x->i > y->i);
}

static int p2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pv V;
    if (parse(c, &V, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    pblk *b = NULL;
    pord *o = malloc((V.n ? V.n : 1) * sizeof *o);
    uint64_t *off = malloc((V.n ? V.n : 1) * sizeof *off);
    sr_list *l = sr_list_new();
    if (!o || !off || !l) { seterr(err, errlen, "out of memory"); goto out; }
    if (blocks(&V, &b, err, errlen) != VG_OK) goto out;   /* (refuses overlapping blocks, as decode does) */
    /* content offsets follow block order; names are added in the voli's order (so "~2" goes as version 1 gives it) */
    for (uint32_t i = 0; i < V.n; ++i) { o[i].at = V.e[i].at; o[i].i = i; }
    qsort(o, V.n, sizeof *o, by_ord);
    uint64_t at = 0;
    for (uint32_t k = 0; k < V.n; ++k) { off[o[k].i] = at; at += V.e[o[k].i].n; }
    for (uint32_t i = 0; i < V.n; ++i)
        if (sr_list_add(l, V.e[i].name, V.e[i].name_n, off[i], V.e[i].n, err, errlen) != VG_OK) goto out;
    rc = sr_list_emit(l, fn, user, err, errlen);
out:
    sr_list_free(l);
    free(o); free(off); free(b);
    free(V.e); free(V.idx); free(V.cm);
    return rc;
}

static int p2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    pv V;
    if (parse(c, &V, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t made = 0, kept = 0, plain = 0;
    pblk *b = NULL;
    unsigned char *s = NULL, *d = NULL;
    lzhuf *w = lzhuf_new();
    sr_build *B = w ? sr_build_new(&SP2, content, record, NULL, 0, err, errlen) : NULL;
    if (!w || !B) { if (!w) seterr(err, errlen, "out of memory"); goto out; }
    if (blocks(&V, &b, err, errlen) != VG_OK) goto out;
    uint64_t at = 0;
    /* (the entries are sorted by order of their blocks; empty files with no block read (at 0) come first and take nothing) */
    for (uint32_t i = 0; i < V.n; ++i) {
        const pblk *k = &b[i];
        if (!k->n) continue;   /* (an empty file: its VBLK head stays in the raw bytes around it) */
        if (k->at > at && sr_raw(B, c, at, k->at - at, err, errlen) != VG_OK) goto out;
        if (sr_raw(B, c, k->at, 8, err, errlen) != VG_OK) goto out;
        at = k->at + 8 + k->n;
        if (!k->lzh) { if (sr_stored(B, c, k->at + 8, k->n, err, errlen) != VG_OK) goto out; ++plain; continue; }
        free(s); free(d);
        s = malloc((size_t)k->n); d = malloc((size_t)k->n);
        if (!s || !d || k->n > SR_MAX_SEG) { seterr(err, errlen, k->n > SR_MAX_SEG ? "a file of over 64 MiB" : "out of memory"); goto out; }
        if (c->read(c->ctx, k->at + 8, s, (size_t)k->n) != VG_OK) { seterr(err, errlen, "a block does not read"); goto out; }
        const size_t u = lzhuf_decode(w, &lzhuf_okumura, s, (size_t)k->n, d, (size_t)k->n);
        if (u == SIZE_MAX || u == 0 || u > k->n) {   /* (not an LZHUF stream of its size: the file as it is) */
            if (sr_stored(B, c, k->at + 8, k->n, err, errlen) != VG_OK) goto out;
            ++plain;
            continue;
        }
        const int chk = sr_check(B, sr_build_count(B), SR_CODED, 0, s, u, d, k->n, NULL, 0, err, errlen);
        if (chk < 0) goto out;
        if (chk) { if (sr_put(B, SR_CODED, 0, u, d, k->n, NULL, 0, err, errlen) != VG_OK) goto out; ++made; }
        else { if (sr_keep(B, s, u, d, k->n, err, errlen) != VG_OK) goto out; ++kept; }
        if (u < k->n && sr_raw(B, c, k->at + 8 + u, k->n - u, err, errlen) != VG_OK) goto out;
    }
    if (at < c->size && sr_raw(B, c, at, c->size - at, err, errlen) != VG_OK) goto out;
    rc = sr_finish(B, c->size, err, errlen);
    if (rc == VG_OK) seterr(err, errlen, "%u files: %llu LZH made again, %llu kept, %llu stored", V.n, (unsigned long long)made, (unsigned long long)kept, (unsigned long long)plain);
out:
    sr_build_free(B);
    if (w) lzhuf_free(w);
    free(s); free(d); free(b);
    free(V.e); free(V.idx); free(V.cm);
    return rc;
}

static uint64_t p2_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP2, ct, rc, err, errlen); }
static void *p2_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP2, ct, rc, err, errlen); }
static int p2_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void p2_encoder_close(void *e) { sr_enc_close(e); }

const vg_plugin vg_plugin_pvol2 = {
    VG_PLUGIN_ABI,
    "PVOL",
    2,
    "Starsiege: Tribes Darkstar volume (\"PVOL\": VBLK blocks, a vols name chunk and a voli index): every file, the LZH "
    "ones (LZHUF) decoded and made again exactly",
    pv_recognise,
    p2_list,
    p2_decode, p2_encoded_size, p2_encoder_open, p2_encode, p2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = pvol2_record_kept
};

/* ---- record_kept (vgplugin.h): an LZH stream (the coded kind, no record bytes) is exact; SR_KEEP keeps its bytes ---- */
static uint64_t pvol2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 1u, NULL); }
