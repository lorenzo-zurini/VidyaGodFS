/* c3pak.c - the C3PAK format plugin, version 1 (vgplugin.h): Caesar III's mission pack (C3/mission1.pak: the campaign's
 * missions as saved games). Segments, record and listing: segrec.h; the chunks made again by PKWARE's implode (dcl.c,
 * pkimp.h). It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from mission1.pak itself: a table of 32-bit offsets (its length the first one:
 * 50 slots in mission1.pak), each a mission's place in the pack or 0 for an empty slot (the used ones first, in
 * ascending order); a mission runs to the next one or to the pack's end. A mission is Caesar III's saved game: two
 * 32-bit words (a number, and 0x66, the save format) and then its state in CHUNKS, each either a 32-bit length and a
 * PKWARE DCL stream of that length (type and dictionary size in its first two bytes), or raw bytes of a size only the
 * game knows (a 26244-byte map grid saved as it is, small runs of fields).
 *
 * SEGMENTS. The table and each mission's two words are kept RAW. A chunk is found where a length is followed by a
 * stream that explodes and that PKWARE's implode makes again (its record: the bytes after what implode keeps, at most
 * PKI_TAIL_MAX; exploding to at most C3_DEC_MAX bytes); its length word is RAW and the stream is coded (its exploded bytes in the content). The bytes between
 * such chunks are the raw chunks: STORED (in the content as they are). So whatever the split, the pack is made again
 * bit for bit; a stream implode does not make again is part of a stored run.
 * MEMBERS: every used slot as "mission_NN" (NN its slot, from 00): its chunks' bytes, exploded or raw, in order (the
 * mission's state as the game reads it).
 * Recognised: a table whose first offset is its own length (a multiple of 4, 8 to 4096 bytes), used offsets ascending
 * inside the pack then zeros, and every mission opening with its two words and a DCL header (type 0 or 1, dictionary
 * 4-6).
 */
#include "pkimp.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C3_TABLE_MAX 4096u
#define C3_SCAN_MIN 16u          /* a stream found by scanning: at least this long */
#define C3_DEC_MAX (16u << 20)   /* a chunk's exploded bytes, at most */
enum { K_IMP = SR_CODED };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct c3 { uint32_t nslots, nused; uint32_t *slot; uint64_t *at, *end; uint32_t head; const char *member; } c3;   /* used missions: slot, range; the raw bytes opening each; its member's name (NULL: "mission_NN") */

static void c3_free(c3 *t) { free(t->slot); free(t->at); free(t->end); memset(t, 0, sizeof *t); }

static int c3_open(const vg_reader *c, c3 *t, char *err, size_t errlen)
{
    memset(t, 0, sizeof *t);
    t->head = 8;
    unsigned char h[C3_TABLE_MAX];
    if (c->size < 16 || sr_rd(c, 0, h, 4) != VG_OK) { sr_seterr(err, errlen, "c3pak: too small"); return VG_ERR; }
    const uint32_t tl = rd32(h);
    if (tl < 8 || tl > C3_TABLE_MAX || tl % 4 || tl > c->size || sr_rd(c, 0, h, tl) != VG_OK) { sr_seterr(err, errlen, "c3pak: not a mission pack (its table)"); return VG_ERR; }
    t->nslots = tl / 4;
    t->slot = calloc(t->nslots, sizeof *t->slot); t->at = calloc(t->nslots, sizeof *t->at); t->end = calloc(t->nslots, sizeof *t->end);
    if (!t->slot || !t->at || !t->end) { c3_free(t); sr_seterr(err, errlen, "c3pak: out of memory"); return VG_ERR; }
    uint64_t prev = 0;
    int zeros = 0;
    for (uint32_t i = 0; i < t->nslots; i++) {
        const uint32_t o = rd32(h + 4 * i);
        if (!o) { zeros = 1; continue; }
        if (zeros || o < tl || o <= prev || o > c->size - 16) { c3_free(t); sr_seterr(err, errlen, "c3pak: slot %u's offset is not one", i); return VG_ERR; }
        t->slot[t->nused] = i; t->at[t->nused] = o; t->nused++;
        prev = o;
    }
    if (!t->nused) { c3_free(t); sr_seterr(err, errlen, "c3pak: no missions"); return VG_ERR; }   /* (the first is slot 0: right after the table) */
    for (uint32_t k = 0; k < t->nused; k++) {
        t->end[k] = k + 1 < t->nused ? t->at[k + 1] : c->size;
        unsigned char m[14];
        if (sr_rd(c, t->at[k], m, 14) != VG_OK || rd32(m + 4) > 0xFFFF || m[12] > 1 || m[13] < 4 || m[13] > 6) {
            const uint32_t slot = t->slot[k];
            c3_free(t); sr_seterr(err, errlen, "c3pak: mission %u does not open as a saved game", slot); return VG_ERR;
        }
    }
    return VG_OK;
}

/* ---- the generator (as arxpak.c's) ---------------------------------------------------------------------------------- */

typedef struct gstate { pki *w; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n != 0) { sr_seterr(err, errlen, "c3pak: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (g) g->w = pki_new();
    if (!g || !g->w) { free(g); sr_seterr(err, errlen, "c3pak: out of memory"); return NULL; }
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    pki_free(g->w);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    const unsigned db = s->arg >> 8;
    if (s->kind != K_IMP || (s->arg & ~0xFF01u) || db < 4 || db > 6 || s->r_n > PKI_TAIL_MAX || s->r_n > s->n || s->n < 2) {
        sr_seterr(err, errlen, "c3pak: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *g = state;
    size_t keep = (size_t)(s->n - s->r_n), len;
    if (pki_implode(g->w, content, (size_t)s->c_n, s->arg & 1, s->arg >> 8, out, keep, &len) || len < keep) {
        sr_seterr(err, errlen, "c3pak: implode does not make a chunk again");
        return VG_ERR;
    }
    memcpy(out + keep, rec, (size_t)s->r_n);
    return VG_OK;
}

static const sr_plugin SP = { "c3pak", { 'V', 'G', 'C', '3', 'P', 'K', '1', 0 }, 1, gen, g_new, g_free, g_check };

/* ---- the chunks of a mission ------------------------------------------------------------------------------------------ */

typedef struct chunk { uint64_t at, n, dn; size_t keep; } chunk;   /* a coded chunk: its stream [at, at + n) */

typedef struct work { pki *w; unsigned char *dec; size_t deccap; } work;

/* a coded chunk whose length word is at p in m[0, mn) (the mission's bytes): 1 (its exploded size in *dn, implode's
 * kept bytes in *keep, the exploded bytes in W->dec), else 0 */
static int chunk_at(const work *W, const unsigned char *m, size_t mn, size_t p, size_t min_len, size_t *dn, size_t *keep)
{
    if (mn - p < 4 + 4) return 0;
    const uint32_t L = rd32(m + p);
    if (L < min_len || L > mn - p - 4) return 0;
    const unsigned char *s = m + p + 4;
    if (s[0] > 1 || s[1] < 4 || s[1] > 6) return 0;
    size_t len;
    if (pki_explode_n(W->w, s, L, W->dec, W->deccap, &len) != 0) return 0;   /* (it does not explode, or to more than C3_DEC_MAX) */
    *dn = len;
    return pki_match(W->w, s, L, W->dec, len, keep) == 0;
}

/* ---- the calls -------------------------------------------------------------------------------------------------------- */

static int c3_recognise(const vg_reader *c)
{
    c3 t;
    if (c3_open(c, &t, NULL, 0) != VG_OK) return 0;
    c3_free(&t);
    return 1;
}

/* the missions' chunks, one mission at a time: each coded chunk to put(), and each stored run to stored(); list and
 * decode walk alike so the content's layout is the same */
typedef struct walker {
    int (*raw)(void *u, uint64_t at, uint64_t n);
    int (*stored)(void *u, uint64_t at, uint64_t n);
    int (*coded)(void *u, uint64_t at, uint64_t n, const unsigned char *src, const unsigned char *dec, size_t dn, size_t keep);
    int (*mission)(void *u, uint32_t slot, int start);
    void *u;
} walker;

static int walk(const vg_reader *c, const c3 *t, work *W, const walker *k, char *err, size_t errlen)
{
    unsigned char *m = NULL;
    int rc = VG_ERR;
    if (k->raw(k->u, 0, t->at[0])) goto fail;
    for (uint32_t i = 0; i < t->nused; i++) {
        const uint64_t a = t->at[i], e = t->end[i];
        if (e - a > SR_MAX_SEG) { sr_seterr(err, errlen, "c3pak: mission %u is larger than %u bytes", t->slot[i], SR_MAX_SEG); goto done; }
        const size_t mn = (size_t)(e - a);
        free(m);
        m = malloc(mn);
        if (!m) { sr_seterr(err, errlen, "c3pak: out of memory"); goto done; }
        if (sr_rd(c, a, m, mn) != VG_OK) { sr_seterr(err, errlen, "c3pak: the pack does not read"); goto done; }
        if (k->mission && k->mission(k->u, t->slot[i], 1)) goto fail;
        if (k->raw(k->u, a, t->head)) goto fail;
        size_t p = t->head, run = t->head;
        while (p < mn) {
            size_t dn, keep;
            if (!chunk_at(W, m, mn, p, p == run ? 2 : C3_SCAN_MIN, &dn, &keep)) { p++; continue; }
            if (p > run && k->stored(k->u, a + run, p - run)) goto fail;
            const uint32_t L = rd32(m + p);
            if (k->raw(k->u, a + p, 4)) goto fail;
            if (k->coded(k->u, a + p + 4, L, m + p + 4, W->dec, dn, keep)) goto fail;
            p += 4 + (size_t)L;
            run = p;
        }
        if (mn > run && k->stored(k->u, a + run, mn - run)) goto fail;
        if (k->mission && k->mission(k->u, t->slot[i], 0)) goto fail;
    }
    rc = VG_OK;
    goto done;
fail:
    if (err && !err[0]) sr_seterr(err, errlen, "c3pak: out of memory");
done:
    free(m);
    return rc;
}

/* list: the content's layout */
typedef struct lstate { sr_list *l; uint64_t cat, start; char *err; size_t errlen; const char *member; } lstate;
static int l_raw(void *u, uint64_t at, uint64_t n) { (void)u; (void)at; (void)n; return 0; }
static int l_stored(void *u, uint64_t at, uint64_t n) { (void)at; ((lstate *)u)->cat += n; return 0; }
static int l_coded(void *u, uint64_t at, uint64_t n, const unsigned char *s, const unsigned char *d, size_t dn, size_t keep)
{ (void)at; (void)n; (void)s; (void)d; (void)keep; ((lstate *)u)->cat += dn; return 0; }
static int l_mission(void *u, uint32_t slot, int start)
{
    lstate *L = u;
    if (start) { L->start = L->cat; return 0; }
    char name[32];
    const int nl = L->member ? snprintf(name, sizeof name, "%s", L->member) : snprintf(name, sizeof name, "mission_%02u", slot);
    return sr_list_add(L->l, (const unsigned char *)name, (size_t)nl, L->start, L->cat - L->start, L->err, L->errlen) != VG_OK;
}

typedef int (*opener)(const vg_reader *c, c3 *t, char *err, size_t errlen);

static int list_with(opener open, const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    c3 t;
    if (err && errlen) err[0] = 0;
    if (open(c, &t, err, errlen) != VG_OK) return VG_ERR;
    work W = { pki_new(), malloc(C3_DEC_MAX), C3_DEC_MAX };
    lstate L = { sr_list_new(), 0, 0, err, errlen, t.member };
    int rc = VG_ERR;
    if (!W.w || !W.dec || !L.l) { sr_seterr(err, errlen, "c3pak: out of memory"); goto done; }
    const walker k = { l_raw, l_stored, l_coded, l_mission, &L };
    if (walk(c, &t, &W, &k, err, errlen) != VG_OK) goto done;
    rc = sr_list_emit(L.l, fn, user, err, errlen);
done:
    sr_list_free(L.l);
    pki_free(W.w); free(W.dec);
    c3_free(&t);
    return rc;
}

/* decode: the segments */
typedef struct dstate { sr_build *b; const vg_reader *c; char *err; size_t errlen; uint64_t coded, tails, stored; } dstate;
static int d_raw(void *u, uint64_t at, uint64_t n) { dstate *D = u; return sr_raw(D->b, D->c, at, n, D->err, D->errlen) != VG_OK; }
static int d_stored(void *u, uint64_t at, uint64_t n) { dstate *D = u; D->stored += n; return sr_stored(D->b, D->c, at, n, D->err, D->errlen) != VG_OK; }
static int d_coded(void *u, uint64_t at, uint64_t n, const unsigned char *s, const unsigned char *d, size_t dn, size_t keep)
{
    dstate *D = u;
    (void)at;
    const uint32_t arg = (uint32_t)s[0] | (uint32_t)s[1] << 8;
    const int r = sr_check(D->b, sr_build_count(D->b), K_IMP, arg, s, n, d, dn, s + keep, n - keep, D->err, D->errlen);
    if (r < 0) return 1;
    if (!r) return sr_keep(D->b, s, n, d, dn, D->err, D->errlen) != VG_OK;   /* (pki_match said yes: never here) */
    D->coded++; D->tails += n - keep;
    return sr_put(D->b, K_IMP, arg, n, d, dn, s + keep, n - keep, D->err, D->errlen) != VG_OK;
}

static int decode_with(opener open, const sr_plugin *sp, const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    c3 t;
    if (err && errlen) err[0] = 0;
    if (open(c, &t, err, errlen) != VG_OK) return VG_ERR;
    work W = { pki_new(), malloc(C3_DEC_MAX), C3_DEC_MAX };
    dstate D = { sr_build_new(sp, content, record, NULL, 0, err, errlen), c, err, errlen, 0, 0, 0 };
    int rc = VG_ERR;
    if (!W.w || !W.dec || !D.b) { if (D.b) sr_seterr(err, errlen, "c3pak: out of memory"); goto done; }
    const walker k = { d_raw, d_stored, d_coded, NULL, &D };
    if (walk(c, &t, &W, &k, err, errlen) != VG_OK) goto done;
    rc = sr_finish(D.b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "%s: %u missions, %llu chunks made again by implode (%llu tail bytes kept), %llu raw bytes stored", sp->tag, t.nused,
                  (unsigned long long)D.coded, (unsigned long long)D.tails, (unsigned long long)D.stored);
done:
    sr_build_free(D.b);
    pki_free(W.w); free(W.dec);
    c3_free(&t);
    return rc;
}

static int c3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_with(c3_open, c, fn, user, err, errlen); }
static int c3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_with(c3_open, &SP, c, content, record, err, errlen); }

static uint64_t c3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *c3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int c3_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void c3_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t c3pak_record_kept(const vg_reader *record);
static uint64_t zeuspak_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_c3pak = {
    VG_PLUGIN_ABI, "C3PAK", 1,
    "Caesar III mission pack (mission1.pak: saved games of PKWARE DCL chunks and raw runs), the chunks made again by PKWARE's implode",
    c3_recognise, c3_list, c3_decode, c3_encoded_size, c3_encoder_open, c3_encode, c3_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = c3pak_record_kept
};

/* ==== ZEUSPAK, version 1 ============================================================================================== *
 *
 * Zeus: Master of Olympus's adventures (Adventures/<name>.pak: an adventure's episodes as the game saves its state):
 * the format's number 0x22A7 (32 bits), then the state in the same CHUNKS as a Caesar III mission (a 32-bit length and a
 * PKWARE DCL stream, or raw bytes of sizes only the game knows). The whole file is one "mission": its first 4 bytes
 * RAW, then the chunks found and coded exactly as C3PAK's (segrec.h, implode made again by pki), the raw runs between
 * them STORED. MEMBERS: "adventure", every chunk's bytes in order, exploded or raw. Record magic "VGZSPK1".
 * Recognised: 0x22A7 and at least 16 bytes. (Its saved games, .sav, and maps, .map, have other headers: not these.) */

static const sr_plugin SPZ = { "zeuspak", { 'V', 'G', 'Z', 'S', 'P', 'K', '1', 0 }, 1, gen, g_new, g_free, g_check };

static int zeus_open(const vg_reader *c, c3 *t, char *err, size_t errlen)
{
    memset(t, 0, sizeof *t);
    unsigned char h[4];
    if (c->size < 16 || sr_rd(c, 0, h, 4) != VG_OK || rd32(h) != 0x22A7u) { sr_seterr(err, errlen, "zeuspak: not a Zeus adventure (0x22A7)"); return VG_ERR; }
    if (c->size > SR_MAX_SEG) { sr_seterr(err, errlen, "zeuspak: larger than %u bytes", SR_MAX_SEG); return VG_ERR; }
    t->nslots = t->nused = 1;
    t->slot = calloc(1, sizeof *t->slot); t->at = calloc(1, sizeof *t->at); t->end = calloc(1, sizeof *t->end);
    if (!t->slot || !t->at || !t->end) { c3_free(t); sr_seterr(err, errlen, "zeuspak: out of memory"); return VG_ERR; }
    t->end[0] = c->size;
    t->head = 4;
    t->member = "adventure";
    return VG_OK;
}

static int zeus_recognise(const vg_reader *c)
{
    c3 t;
    if (zeus_open(c, &t, NULL, 0) != VG_OK) return 0;
    c3_free(&t);
    return 1;
}
static int zeus_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_with(zeus_open, c, fn, user, err, errlen); }
static int zeus_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_with(zeus_open, &SPZ, c, content, record, err, errlen); }
static uint64_t zeus_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SPZ, content, record, err, errlen); }
static void *zeus_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SPZ, content, record, err, errlen); }

const vg_plugin vg_plugin_zeuspak = {
    VG_PLUGIN_ABI, "ZEUSPAK", 1,
    "Zeus: Master of Olympus adventure (Adventures/*.pak: a saved state of PKWARE DCL chunks and raw runs), the chunks made again by PKWARE's implode",
    zeus_recognise, zeus_list, zeus_decode, zeus_encoded_size, zeus_encoder_open, c3_encode, c3_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zeuspak_record_kept
};

/* ---- record_kept (vgplugin.h): K_IMP is PKWARE's implode, its record the bytes after the end marker (layout): exact;
 * SR_KEEP keeps its bytes ---- */
static uint64_t c3pak_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
static uint64_t zeuspak_record_kept(const vg_reader *record) { return sr_record_kept(&SPZ, record, 1u, NULL); }
