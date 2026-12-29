/* ps3rlz.c - the PS3RLZ format plugin, version 1 (vgplugin.h): the PlayStation 3's "2RLZ" files, Sony's RLZ compression
 * around one file (the system software's dev_flash/bdplayer/SYS/CapFont_MARU.cbf.LZRC and CapSound.pcm.LZRC: the Blu-ray
 * player's caption font and a sound). A compression wrapper. Segments, record and listing: segrec.h. It reads no side
 * inputs.
 *
 * THE FORMAT. "2RLZ", then RLZ STREAMS back to back to exactly the file's end (rlz.h): each a type byte and a coded
 * stream to its end marker (or a stored one: a 32-bit big-endian length, the bytes, a pad byte), each with its own model
 * and window starting at its first byte. The file is their decoded bytes one after another. The sound is one stream;
 * the font 81 (9,360 to 129,600 decoded bytes each, types 5, 6 and 7).
 *
 * CONTENT: the decoded file. MEMBERS: one, "data".
 *
 * RECORD LAYOUT PS3RLZ/1 (segrec.h: blobs, table, head, trailer magic "VGPS3RZ1"; no head). Segments: SR_RAW (the
 * 4-byte magic); per stream
 *   K_RLZ (3), arg the type byte (0..127): the coded stream rlz_encode makes from the stream's decoded bytes (the
 *     segment's content) with the items Sony's encoder chooses (rlz_predict_at) except where the record says otherwise.
 *     Its record bytes: a varint count of CORRECTIONS, then per correction a varint of the predicted items taken before
 *     it, its item's length (1: a literal) and, for a match, its distance (varints). Every correction is used, in order.
 *   K_STORED (4), arg the type byte (128..255): the stored stream (the type, the content's length, the content) and its
 *     pad byte (the record's one byte).
 *   SR_KEEP: a stream not made again (none in the library): kept, its decoded bytes still the content.
 * The two real files: CapSound.pcm 2 corrections, CapFont_MARU.cbf 2,476 (most of them which of the distances 1 to 4 a
 * 2-byte match takes, a price decision of Sony's encoder that rlz_predict_at does not model).
 *
 * Recognised: "2RLZ" and streams that decode to exactly the file's end. Bounds: each stream of at most SR_MAX_SEG bytes
 * and SR_MAX_SEG decoded bytes (the file is read a window of SR_MAX_SEG bytes at a time).
 */
#include "rlz.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

enum { K_RLZ = SR_CODED, K_STORED = SR_CODED + 1 };
#define TAG "ps3rlz"

/* ---- the walk over the streams ---------------------------------------------------------------------------------- */

typedef struct {
    const vg_reader *c;
    unsigned char *buf, *out;   /* a window of the file, a stream's decoded bytes */
    uint64_t base, len;         /* the window: file bytes [base, base + len) */
} walk;

static int w_open(walk *w, const vg_reader *c)
{
    memset(w, 0, sizeof *w);
    w->c = c;
    uint64_t wn = c->size < SR_MAX_SEG ? c->size : SR_MAX_SEG;
    w->buf = malloc(wn ? (size_t)wn : 1);
    w->out = malloc(SR_MAX_SEG);
    return w->buf && w->out;
}

static void w_close(walk *w) { free(w->buf); free(w->out); }

/* the file's bytes from pos on (up to SR_MAX_SEG of them) in the window; *n: how many */
static const unsigned char *w_at(walk *w, uint64_t pos, size_t *n)
{
    uint64_t want = w->c->size - pos < SR_MAX_SEG ? w->c->size - pos : SR_MAX_SEG;
    if (pos < w->base || pos + want > w->base + w->len) {
        if (sr_rd(w->c, pos, w->buf, (size_t)want) != VG_OK) return NULL;
        w->base = pos;
        w->len = want;
    }
    *n = (size_t)want;
    return w->buf + (pos - w->base);
}

/* one stream at pos: its length *used, decoded into w->out (*dn bytes), its type; fn sees its items */
static int w_stream(walk *w, uint64_t pos, size_t *used, uint64_t *dn, int *type, rlz_item_fn fn, void *user)
{
    size_t n;
    const unsigned char *p = w_at(w, pos, &n);
    if (!p) return 0;
    *used = rlz_decode(p, n, w->out, SR_MAX_SEG, type, dn, fn, user);
    return *used != SIZE_MAX;
}

static int magic_ok(const vg_reader *c)
{
    unsigned char h[4];
    return c->size >= 10 && sr_rd(c, 0, h, 4) == VG_OK && !memcmp(h, "2RLZ", 4);
}

/* the decoded size (UINT64_MAX: not a 2RLZ file of whole streams) */
static uint64_t total(const vg_reader *c)
{
    if (!magic_ok(c)) return UINT64_MAX;
    walk w;
    uint64_t sum = 0, pos = 4;
    if (!w_open(&w, c)) { w_close(&w); return UINT64_MAX; }
    while (pos < c->size) {
        size_t used; uint64_t dn; int type;
        if (!w_stream(&w, pos, &used, &dn, &type, NULL, NULL)) { sum = UINT64_MAX; break; }
        sum += dn;
        pos += used;
    }
    w_close(&w);
    return sum;
}

/* ---- corrections -------------------------------------------------------------------------------------------------- */

typedef struct {
    unsigned char *p;
    size_t n, cap;
    uint64_t count, run;        /* corrections so far, predicted items since the last */
    rlz_pred *pred;
    int oom;
} corr;

static void c_put(corr *k, uint64_t v)
{
    if (k->cap - k->n < 10) {
        size_t nc = k->cap ? k->cap * 2 : 256;
        unsigned char *q = realloc(k->p, nc);
        if (!q) { k->oom = 1; return; }
        k->p = q;
        k->cap = nc;
    }
    k->n += sr_put_v(k->p + k->n, v);
}

static int c_item(void *user, uint64_t pos, rlz_item it)
{
    corr *k = user;
    rlz_item p = rlz_predict_at(k->pred, pos);
    if (p.len == it.len && p.dist == it.dist) { k->run++; return 0; }
    c_put(k, k->run);
    c_put(k, it.len);
    if (it.len > 1) c_put(k, it.dist);
    k->count++;
    k->run = 0;
    return k->oom;
}

/* the generator's item source: the record's corrections over the prediction */
typedef struct {
    const unsigned char *r;
    size_t rn, at;
    uint64_t left, gap;         /* corrections not yet used, predicted items before the next */
    rlz_pred *pred;
    int bad;
} feed;

static int f_gap(feed *f)
{
    if (!f->left) { f->gap = UINT64_MAX; return 1; }
    return sr_get_v(f->r, f->rn, &f->at, &f->gap) == VG_OK;
}

static int f_next(void *user, uint64_t pos, rlz_item *it)
{
    feed *f = user;
    if (f->gap) {
        *it = rlz_predict_at(f->pred, pos);
        if (f->gap != UINT64_MAX) f->gap--;
        return 0;
    }
    uint64_t len, dist = 0;
    if (sr_get_v(f->r, f->rn, &f->at, &len) != VG_OK || len < 1 || len > RLZ_MAX_LEN) { f->bad = 1; return 1; }
    if (len > 1 && (sr_get_v(f->r, f->rn, &f->at, &dist) != VG_OK || dist < 1 || dist > UINT32_MAX)) { f->bad = 1; return 1; }
    *it = (rlz_item){ (uint32_t)len, (uint32_t)dist };
    rlz_predict_at(f->pred, pos);   /* keeps the predictor's places in step (it inserts every place before pos) */
    f->left--;
    if (!f_gap(f)) { f->bad = 1; return 1; }
    return 0;
}

/* ---- segments ----------------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_RLZ && s->arg <= 127) return VG_OK;
    if (s->kind == K_STORED && s->arg >= 128 && s->arg <= 255 && s->r_n == 1 && s->c_n <= 0xFFFFFFFFu && s->n == s->c_n + 6)
        return VG_OK;
    sr_seterr(err, errlen, TAG ": a segment's sizes do not fit its kind");
    return VG_ERR;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (s->kind == K_STORED) {
        out[0] = (unsigned char)s->arg;
        for (int k = 0; k < 4; ++k) out[1 + k] = (unsigned char)(s->c_n >> (24 - 8 * k));
        if (s->c_n) memcpy(out + 5, content, (size_t)s->c_n);
        out[5 + s->c_n] = rec[0];
        return VG_OK;
    }
    feed f = { rec, (size_t)s->r_n, 0, 0, 0, NULL, 0 };
    if (sr_get_v(rec, f.rn, &f.at, &f.left) != VG_OK || f.left > s->c_n + 1 || !f_gap(&f)) {
        sr_seterr(err, errlen, TAG ": a stream's corrections do not read");
        return VG_ERR;
    }
    f.pred = rlz_pred_new(content, s->c_n);
    if (!f.pred) { sr_seterr(err, errlen, TAG ": out of memory"); return VG_ERR; }
    size_t m = rlz_encode(content, s->c_n, (int)s->arg, f_next, &f, out, (size_t)s->n);
    rlz_pred_free(f.pred);
    if (m != s->n || f.bad || f.left || f.at != f.rn) {
        sr_seterr(err, errlen, TAG ": the stream is not made again");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP = { TAG, { 'V', 'G', 'P', 'S', '3', 'R', 'Z', '1' }, 2, gen, NULL, NULL, g_check };

/* version 2 (arc-capcom): a K_RLZ segment has no record bytes: Sony's predicted items alone */
static int g_check2(const sr_seg *s, char *err, size_t errlen)
{
    if (g_check(s, err, errlen) != VG_OK) return VG_ERR;
    if (s->kind == K_RLZ && s->r_n != 0) { sr_seterr(err, errlen, TAG ": a stream keeps corrections (version 2 keeps none)"); return VG_ERR; }
    return VG_OK;
}

static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    if (s->kind == K_STORED) return gen(state, src, i, s, content, rec, out, err, errlen);
    static const unsigned char none[1] = { 0 };   /* (a correction count of 0) */
    sr_seg t = *s;
    t.r_n = 1;
    return gen(state, src, i, &t, content, none, out, err, errlen);
}

static const sr_plugin SP2 = { TAG, { 'V', 'G', 'P', 'S', '3', 'R', 'Z', '2' }, 2, gen2, NULL, NULL, g_check2 };

/* ---- the plugin --------------------------------------------------------------------------------------------------- */

static int ps3rlz_recognise(const vg_reader *c) { return total(c) != UINT64_MAX; }

static int ps3rlz_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t dn = total(c);
    if (dn == UINT64_MAX) { sr_seterr(err, errlen, TAG ": not \"2RLZ\" and RLZ streams to the file's end"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, TAG ": out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, dn, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int ps3rlz_decode_v(int ver, const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (!magic_ok(c)) { sr_seterr(err, errlen, TAG ": not a 2RLZ file"); return VG_ERR; }
    int rc = VG_ERR;
    walk w;
    corr k = { 0 };
    unsigned char *orig = NULL;
    uint64_t made = 0, kept = 0, ncorr = 0;
    sr_build *b = sr_build_new(ver == 2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!w_open(&w, c)) { sr_seterr(err, errlen, TAG ": out of memory"); goto close; }
    if (sr_raw(b, c, 0, 4, err, errlen) != VG_OK) goto close;
    for (uint64_t pos = 4; pos < c->size;) {
        size_t used; uint64_t dn; int type;
        if (!w_stream(&w, pos, &used, &dn, &type, NULL, NULL)) {
            sr_seterr(err, errlen, TAG ": the stream at %llu does not decode", (unsigned long long)pos);
            goto close;
        }
        size_t n;
        const unsigned char *src = w_at(&w, pos, &n);
        if (!src) { sr_seterr(err, errlen, TAG ": the file does not read"); goto close; }
        if (type < 0) {
            if (sr_put(b, K_STORED, (uint32_t)(type & 0xFF), used, src + 5, dn, src + used - 1, 1, err, errlen) != VG_OK) goto close;
            made++;
            pos += used;
            continue;
        }
        /* the corrections: decode again, comparing every item with the prediction */
        k.n = 0; k.count = 0; k.run = 0; k.oom = 0;
        k.pred = rlz_pred_new(w.out, dn);
        if (!k.pred) { sr_seterr(err, errlen, TAG ": out of memory"); goto close; }
        uint64_t dn2; int t2;
        size_t u2 = rlz_decode(src, n, w.out, SR_MAX_SEG, &t2, &dn2, c_item, &k);
        rlz_pred_free(k.pred);
        k.pred = NULL;
        if (u2 != used || k.oom) { sr_seterr(err, errlen, TAG ": out of memory"); goto close; }
        if (ver == 2) {
            /* version 2: a stream Sony's predicted items make exactly, or the file is refused (nothing kept) */
            if (k.count) {
                sr_seterr(err, errlen, TAG ": the stream at %llu needs %llu choices the predictor does not make (Sony's encoder's price decisions are not known)",
                          (unsigned long long)pos, (unsigned long long)k.count);
                goto close;
            }
            int r2 = sr_check(b, sr_build_count(b), K_RLZ, (uint32_t)type, src, used, w.out, dn, NULL, 0, err, errlen);
            if (r2 <= 0) { if (!r2) sr_seterr(err, errlen, TAG ": the stream at %llu is not made again", (unsigned long long)pos); goto close; }
            if (sr_put(b, K_RLZ, (uint32_t)type, used, w.out, dn, NULL, 0, err, errlen) != VG_OK) goto close;
            made++;
            pos += used;
            continue;
        }
        /* the record: the count first */
        unsigned char head[10];
        size_t hn = sr_put_v(head, k.count);
        free(orig);
        orig = malloc(hn + k.n);
        if (!orig) { sr_seterr(err, errlen, TAG ": out of memory"); goto close; }
        memcpy(orig, head, hn);
        if (k.n) memcpy(orig + hn, k.p, k.n);
        int r = sr_check(b, sr_build_count(b), K_RLZ, (uint32_t)type, src, used, w.out, dn, orig, hn + k.n, err, errlen);
        if (r < 0) goto close;
        if (r) {
            if (sr_put(b, K_RLZ, (uint32_t)type, used, w.out, dn, orig, hn + k.n, err, errlen) != VG_OK) goto close;
            made++;
            ncorr += k.count;
        } else {
            if (sr_keep(b, src, used, w.out, dn, err, errlen) != VG_OK) goto close;
            kept++;
        }
        pos += used;
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, TAG ": %llu streams made again (%llu corrections), %llu kept", (unsigned long long)made,
                  (unsigned long long)ncorr, (unsigned long long)kept);
close:
    w_close(&w);
done:
    sr_build_free(b);
    free(k.p);
    free(orig);
    return rc;
}

static int ps3rlz_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return ps3rlz_decode_v(1, c, content, record, err, errlen); }
static uint64_t ps3rlz_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *ps3rlz_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int ps3rlz_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void ps3rlz_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-small5 (12-22): the PS3's 2RLZ files ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t ps3rlz_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_ps3rlz = {
    VG_PLUGIN_ABI, "PS3RLZ", 1,
    "PS3 2RLZ file (Sony's RLZ range-coded LZ, the system software's .LZRC): its streams made again from Sony's encoder's choices and corrections; record PS3RLZ/1",
    ps3rlz_recognise, ps3rlz_list, ps3rlz_decode, ps3rlz_encoded_size, ps3rlz_encoder_open, ps3rlz_encode, ps3rlz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ps3rlz_record_kept
};

/* ---- record_kept (vgplugin.h): K_RLZ keeps its corrections to Sony's predicted items; K_STORED (a pad byte) is exact;
 * SR_KEEP keeps its bytes ---- */
static uint64_t ps3rlz_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u << (K_STORED - SR_CODED), NULL); }

/* ---- arc-capcom (12-30): version 2, no corrections (USER 12-28: no fallbacks). RECORD LAYOUT PS3RLZ/2: segrec with the
 * trailer magic "VGPS3RZ2": SR_RAW (the magic); per stream K_RLZ (arg the type byte) with NO record bytes, the stream
 * rlz_encode makes from its decoded bytes with Sony's predicted items alone (version 1's exact path), or K_STORED (its
 * pad byte, as version 1). A stream that needs a correction is refused, and no SR_KEEP is written or read. The two real
 * files both need corrections (CapSound 2, CapFont 2,476: arc-capcom's report), so version 2 refuses them today.
 * record_kept: 0 for a record that reads. ---- */
static int ps3rlz_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return ps3rlz_decode_v(2, c, content, record, err, errlen); }
static uint64_t ps3rlz_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *ps3rlz_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP2, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, TAG ": the record keeps a stream (version 2 keeps none)"); return NULL; }
    return e;
}
static uint64_t ps3rlz_record_kept2(const vg_reader *record)
{
    uint64_t k = sr_record_kept(&SP2, record, 3u, NULL);   /* (both coded kinds exact) */
    return k == 0 ? 0 : UINT64_MAX;
}

const vg_plugin vg_plugin_ps3rlz2 = {
    VG_PLUGIN_ABI, "PS3RLZ", 2,
    "PlayStation 3 2RLZ file (Sony's RLZ): every stream made again from its decoded bytes by Sony's predicted choices alone, or refused; record PS3RLZ/2",
    ps3rlz_recognise, ps3rlz_list, ps3rlz_decode2, ps3rlz_encoded_size2, ps3rlz_encoder_open2, ps3rlz_encode, ps3rlz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ps3rlz_record_kept2
};
