/* lgres.c - the LGRES format plugin, version 1 (vgplugin.h): Looking Glass Technologies' resource files ("LG Res File
 * v2": System Shock's DATA .RES files). It reads no side inputs.
 *
 * THE FORMAT (little-endian). A 128-byte header: "LG Res File v2\r\n", a 96-byte comment, 12 reserved bytes and where
 * the directory is. The directory: the number of resources (16-bit), where the first one's data begins, then 10 bytes a
 * resource: its id (16-bit), its size (24-bit), its flags (1: LZW-compressed, 2: compound), its stored size (24-bit),
 * its type. The resources' data lies in directory order from that place, each one starting on a multiple of 4.
 * A compound resource begins with its item table: the number of items (16-bit) and one more 32-bit offset than items
 * (from the resource's start; the first is the table's end, the last its size); its items follow. A compressed one is
 * LG's LZW (lglzw.h); a compressed compound one keeps its table as it is and compresses its items.
 *
 * MEMBERS: a resource is "NNNNN" (its id, 5 digits); a compound one is the folder "NNNNN" holding "NNN" (each item by
 * its number). Two resources of one id: the later gets "~2".
 *
 * CONTENT: every resource's bytes in directory order (a compressed one decoded: its decoded bytes, after its table when
 * compound, which stays in the record). RECORD (segrec.h, magic "VGLGRS01"): the header, the directory, the padding and
 * a compressed compound resource's table raw; a stored resource's bytes are the content's; an LZW stream is coded (its
 * record: where LG's compressor cleared its dictionary, and the bytes after the stream), or, when it does not decode to
 * its stated size or is not made again, kept (its bytes in the record, its decoded bytes or zeros in the content).
 *
 * Recognised: the signature and a directory whose resources fit the file. Bounds: an LZW resource of at most SR_MAX_SEG
 * decoded bytes (16 MiB: the 24-bit size).
 */
#include "lglzw.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { K_LZW = SR_CODED };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t rd24(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16; }
static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }

typedef struct res {
    uint32_t id, size, fl, cs;
    uint64_t at;                 /* its stored bytes */
    uint64_t table;              /* a compound one's table bytes (0: not compound, or its table does not read) */
    uint32_t items;
} res;

typedef struct lgf { res *r; uint32_t n; unsigned char *tabs; size_t tabs_n; size_t *tab_at; } lgf;

static void lg_free(lgf *f) { free(f->r); free(f->tabs); free(f->tab_at); memset(f, 0, sizeof *f); }

/* the directory and each compound resource's table; VG_ERR when not a resource file */
static int lg_open(const vg_reader *c, lgf *f)
{
    memset(f, 0, sizeof *f);
    unsigned char h[128], d[6];
    if (c->size < 134 || sr_rd(c, 0, h, 128) != VG_OK || memcmp(h, "LG Res File v2\r\n", 16) != 0) return VG_ERR;
    uint64_t dof = rd32(h + 124);
    if (dof > c->size - 6 || sr_rd(c, dof, d, 6) != VG_OK) return VG_ERR;
    uint32_t n = rd16(d);
    uint64_t at = rd32(d + 2);
    if (10ull * n > c->size - dof - 6 || at < 128) return VG_ERR;
    unsigned char *t = malloc(10u * (size_t)n + 1);
    f->r = calloc(n ? n : 1, sizeof *f->r);
    f->tab_at = calloc(n ? n : 1, sizeof *f->tab_at);
    if (!t || !f->r || !f->tab_at || (n && sr_rd(c, dof + 6, t, 10u * (size_t)n) != VG_OK)) { free(t); lg_free(f); return VG_ERR; }
    f->n = n;
    for (uint32_t i = 0; i < n; ++i) {
        res *r = &f->r[i];
        const unsigned char *e = t + 10u * i;
        r->id = rd16(e); r->size = rd24(e + 2); r->fl = e[5]; r->cs = rd24(e + 6);
        if (at > c->size || r->cs > c->size - at) { free(t); lg_free(f); return VG_ERR; }
        r->at = at;
        at = (at + r->cs + 3) & ~(uint64_t)3;
    }
    free(t);
    /* the tables of compound resources (stored, or compressed with the table as it is) */
    size_t cap = 0;
    for (uint32_t i = 0; i < n; ++i) {
        res *r = &f->r[i];
        if (!(r->fl & 2) || r->cs < 6) continue;
        unsigned char hh[2];
        if (sr_rd(c, r->at, hh, 2) != VG_OK) continue;
        uint32_t items = rd16(hh);
        uint64_t tn = 2 + 4ull * (items + 1);
        if (tn > r->cs || tn > r->size) continue;
        if (f->tabs_n + tn > cap) {
            cap = (f->tabs_n + (size_t)tn) * 2;
            unsigned char *q = realloc(f->tabs, cap);
            if (!q) { lg_free(f); return VG_ERR; }
            f->tabs = q;
        }
        unsigned char *tb = f->tabs + f->tabs_n;
        if (sr_rd(c, r->at, tb, (size_t)tn) != VG_OK) continue;
        int ok = rd32(tb + 2) == tn && rd32(tb + 2 + 4ull * items) == r->size;
        for (uint32_t k = 0; ok && k < items; ++k) if (rd32(tb + 2 + 4ull * k) > rd32(tb + 6 + 4ull * k)) ok = 0;
        if (!ok) continue;
        if (!(r->fl & 1) && r->size != r->cs) continue;
        r->table = tn; r->items = items;
        f->tab_at[i] = f->tabs_n;
        f->tabs_n += (size_t)tn;
    }
    return VG_OK;
}

/* a resource's bytes in the content: stored ones their stored bytes; compressed ones their decoded size (after the
 * table, for a compound one whose table reads) */
static uint64_t content_n(const res *r) { return (r->fl & 1) ? (uint64_t)r->size - r->table : r->cs; }

static int lg_recognise(const vg_reader *c)
{
    lgf f;
    if (lg_open(c, &f) != VG_OK) return 0;
    lg_free(&f);
    return 1;
}

static int lg_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    lgf f;
    if (lg_open(c, &f) != VG_OK) { sr_seterr(err, errlen, "lgres: not an LG resource file (\"LG Res File v2\" and a directory that fits)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) { sr_seterr(err, errlen, "lgres: out of memory"); goto done; }
    uint64_t cat = 0;
    for (uint32_t i = 0; i < f.n; ++i) {
        const res *r = &f.r[i];
        char nm[32];
        if (r->table) {
            const unsigned char *tb = f.tabs + f.tab_at[i];
            /* the items: offsets from the resource's start; a compressed one's content begins after its table */
            uint64_t base = (r->fl & 1) ? cat - r->table : cat;
            for (uint32_t k = 0; k < r->items; ++k) {
                uint32_t a = rd32(tb + 2 + 4ull * k), b = rd32(tb + 6 + 4ull * k);
                int nn = snprintf(nm, sizeof nm, "%05u/%03u", r->id, k);
                if (sr_list_add(l, (const unsigned char *)nm, (size_t)nn, base + a, b - a, err, errlen) != VG_OK) goto done;
            }
        } else {
            int nn = snprintf(nm, sizeof nm, "%05u", r->id);
            if (sr_list_add(l, (const unsigned char *)nm, (size_t)nn, cat, content_n(r), err, errlen) != VG_OK) goto done;
        }
        cat += content_n(r);
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    lg_free(&f);
    return rc;
}

/* ---- the generator: an LZW stream from its decoded bytes, its clears and its tail ------------------------------------ */

/* record: varint clears, varint deltas of the clears, varint tail bytes, the tail */
static int g_parse(const unsigned char *rec, size_t rn, uint64_t *clears, size_t *nc, size_t *tail_at, size_t *tail_n)
{
    size_t i = 0;
    uint64_t n, v, at = 0, tn;
    if (sr_get_v(rec, rn, &i, &n) != VG_OK || n > LGLZW_MAX_CLEARS) return -1;
    for (uint64_t k = 0; k < n; ++k) { if (sr_get_v(rec, rn, &i, &v) != VG_OK) return -1; at += v; clears[k] = at; }
    if (sr_get_v(rec, rn, &i, &tn) != VG_OK || tn != rn - i) return -1;
    *nc = (size_t)n; *tail_at = i; *tail_n = (size_t)tn;
    return 0;
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_LZW || s->arg != 0 || s->r_n == 0 || s->r_n > s->n + 32 + 10ull * LGLZW_MAX_CLEARS) {
        sr_seterr(err, errlen, "lgres: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    uint64_t *clears = malloc(LGLZW_MAX_CLEARS * sizeof *clears);
    size_t nc, ta, tn;
    int rc = VG_ERR;
    if (!clears || g_parse(rec, (size_t)s->r_n, clears, &nc, &ta, &tn) != 0 || tn > s->n) {
        sr_seterr(err, errlen, "lgres: an LZW segment's record does not read");
        goto done;
    }
    size_t m = lglzw_encode(content, (size_t)s->c_n, clears, nc, out, (size_t)(s->n - tn));
    if (m != s->n - tn) { sr_seterr(err, errlen, "lgres: the LZW encoder does not make a resource again"); goto done; }
    memcpy(out + m, rec + ta, tn);
    rc = VG_OK;
done:
    free(clears);
    return rc;
}

static const sr_plugin SP = { "lgres", { 'V', 'G', 'L', 'G', 'R', 'S', '0', '1' }, 1, gen, NULL, NULL, g_check };

static int lg_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    lgf f;
    if (lg_open(c, &f) != VG_OK) { sr_seterr(err, errlen, "lgres: not an LG resource file"); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *pk = NULL, *dec = NULL, *rec = NULL;
    uint64_t *clears = malloc(LGLZW_MAX_CLEARS * sizeof *clears);
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b || !clears) { if (b) sr_seterr(err, errlen, "lgres: out of memory"); goto done; }
    uint64_t pos = 0;
    for (uint32_t i = 0; i < f.n; ++i) {
        const res *r = &f.r[i];
        if (sr_raw(b, c, pos, r->at - pos, err, errlen) != VG_OK) goto done;
        pos = r->at;
        if (!(r->fl & 1)) {
            if (sr_stored(b, c, pos, r->cs, err, errlen) != VG_OK) goto done;
            pos += r->cs;
            continue;
        }
        if (r->table) { if (sr_raw(b, c, pos, r->table, err, errlen) != VG_OK) goto done; pos += r->table; }
        size_t pn = (size_t)(r->at + r->cs - pos), dn = (size_t)content_n(r);
        free(pk); free(dec); free(rec);
        pk = malloc(pn + 1); dec = calloc(dn + 1, 1); rec = malloc(pn + 32 + 10u * LGLZW_MAX_CLEARS);
        if (!pk || !dec || !rec) { sr_seterr(err, errlen, "lgres: out of memory"); goto done; }
        if (sr_rd(c, pos, pk, pn) != VG_OK) { sr_seterr(err, errlen, "lgres: a resource does not read"); goto done; }
        size_t ol = 0, used = 0, nc = 0;
        int made = 0;
        if (lglzw_decode(pk, pn, dec, dn, &ol, &used, clears, &nc) == 0 && ol == dn) {
            size_t rn = sr_put_v(rec, nc);
            for (size_t k = 0; k < nc; ++k) rn += sr_put_v(rec + rn, clears[k] - (k ? clears[k - 1] : 0));
            rn += sr_put_v(rec + rn, pn - used);
            memcpy(rec + rn, pk + used, pn - used);
            rn += pn - used;
            int r2 = sr_check(b, sr_build_count(b), K_LZW, 0, pk, pn, dec, dn, rec, rn, err, errlen);
            if (r2 < 0) goto done;
            if (r2) { if (sr_put(b, K_LZW, 0, pn, dec, dn, rec, rn, err, errlen) != VG_OK) goto done; made = 1; }
        } else memset(dec, 0, dn);
        if (!made && sr_keep(b, pk, pn, dec, dn, err, errlen) != VG_OK) goto done;
        pos += pn;
    }
    if (pos < c->size && sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
done:
    free(pk); free(dec); free(rec); free(clears);
    sr_build_free(b);
    lg_free(&f);
    return rc;
}

static uint64_t lg_encoded_size(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP, ct, r, e, el); }
static void *lg_encoder_open(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP, ct, r, e, el); }
static int lg_encode(void *enc, uint64_t at, void *buf, size_t n, char *e, size_t el) { return sr_enc_read(enc, at, buf, n, e, el); }
static void lg_encoder_close(void *enc) { sr_enc_close(enc); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t lgres_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_lgres = {
    VG_PLUGIN_ABI,
    "LGRES",
    1,
    "Looking Glass resource file (\"LG Res File v2\": System Shock's .RES): compound resources by item, LG's LZW decoded",
    lg_recognise,
    lg_list,
    lg_decode,
    lg_encoded_size,
    lg_encoder_open,
    lg_encode,
    lg_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = lgres_record_kept
};

/* ---- record_kept (vgplugin.h): K_LZW is LG's LZW made again, its record where the dictionary was cleared and the bytes
 * after the stream (parameters): exact; SR_KEEP keeps its bytes ---- */
static uint64_t lgres_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
