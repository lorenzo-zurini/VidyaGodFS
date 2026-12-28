/* maxispak.c - the MAXISPAK format plugin, version 1 (vgplugin.h): the packs of SimCity 2000 Special Edition's DOS
 * installer (DOS/CITIES._, SCURKART._, SCENARIO._, SOUND._, REMOTE._, INSTALL._ on its disc). A coded format over
 * segrec.h; it reads no side inputs.
 *
 * THE FORMAT (found from the files): entries back to back to exactly the end, each a 32-bit size S, a 13-byte name (up to
 * its NUL; what follows the NUL is kept), the decoded size (32-bit) and S - 4 bytes of an LZHUF stream (Yoshizaki's
 * LZHUF.C as it is: a lookahead of 60, matches over 2 bytes, the counts halved at 0x8000: lzhuf.h's lzhuf_okumura).
 * Members: the names, their decoded bytes, in file order.
 *
 * RECORD (layout MAXISPAK/1): segrec's, trailer magic "VGMAXPK1": each entry's 21-byte head RAW, its stream one coded
 * segment (kind SR_CODED, no record bytes: made again by lzhuf_encode from the decoded bytes), or KEPT when it is not
 * made again (the per-member fallback; none of the 160 real entries). Recognised: every entry's name 1 to 12 printable
 * bytes with its NUL, the walk ending exactly at the end, at least one entry; list reads the heads only. A stream that
 * does not decode to its stated size refuses the file. Bounds: at most 65536 entries, an entry of at most 64 MiB.
 */
#include "lzhuf.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MP_MAX 65536u

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct mpent { uint64_t at, n, dn; char name[13]; } mpent;
typedef struct mpk { mpent *e; size_t ne; } mpk;

static void mpk_free(mpk *z) { free(z->e); memset(z, 0, sizeof *z); }

static int mpk_open(const vg_reader *c, mpk *z)
{
    memset(z, 0, sizeof *z);
    size_t cap = 0;
    uint64_t pos = 0;
    unsigned char h[21];
    while (pos < c->size) {
        if (c->size - pos < 21 || c->read(c->ctx, pos, h, 21) != VG_OK) goto bad;
        const uint64_t s = le32(h), dn = le32(h + 17);
        size_t k = 0;
        while (k < 13 && h[4 + k]) {
            if (h[4 + k] < 0x21 || h[4 + k] > 0x7E) goto bad;
            ++k;
        }
        if (k == 0 || k == 13 || s < 4 || (s == 4 && dn) || s > c->size - pos - 17 || dn > SR_MAX_SEG || s - 4 > SR_MAX_SEG) goto bad;
        if (z->ne == cap) {
            if (cap >= MP_MAX) goto bad;
            mpent *q = realloc(z->e, (cap = cap ? cap * 2 : 64) * sizeof *q);
            if (!q) goto bad;
            z->e = q;
        }
        mpent *e = &z->e[z->ne++];
        e->at = pos + 21;
        e->n = s - 4;
        e->dn = dn;
        memcpy(e->name, h + 4, k);
        e->name[k] = 0;
        pos += 17 + s;
    }
    if (z->ne == 0) goto bad;
    return 1;
bad:
    mpk_free(z);
    return 0;
}

static int mpk_recognise(const vg_reader *c) { mpk z; int ok = mpk_open(c, &z); mpk_free(&z); return ok; }

static int mpk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    mpk z;
    if (!mpk_open(c, &z)) { sr_seterr(err, errlen, "maxispak: not a Maxis installer pack (sized, named LZHUF entries to the end)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!l) { sr_seterr(err, errlen, "maxispak: out of memory"); goto done; }
    for (size_t i = 0; i < z.ne; ++i) {
        if (sr_list_add(l, (const unsigned char *)z.e[i].name, strlen(z.e[i].name), at, z.e[i].dn, err, errlen) != VG_OK) goto done;
        at += z.e[i].dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    mpk_free(&z);
    return rc;
}

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    lzhuf *w = head_n ? NULL : lzhuf_new();
    if (!w) sr_seterr(err, errlen, head_n ? "maxispak: the record's head does not read" : "maxispak: out of memory");
    return w;
}
static void g_free(void *s) { if (s) lzhuf_free(s); }

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i; (void)rec;
    if (lzhuf_encode(state, &lzhuf_okumura, content, (size_t)s->c_n, out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "maxispak: an entry's stream is not made again at its size");
        return VG_ERR;
    }
    return VG_OK;
}

static int seg_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != SR_CODED || s->arg || s->r_n || s->n < 2) {
        sr_seterr(err, errlen, "maxispak: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP_MP = { "maxispak", { 'V', 'G', 'M', 'A', 'X', 'P', 'K', '1' }, 1, gen, g_new, g_free, seg_check };

static int mpk_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    mpk z;
    if (!mpk_open(c, &z)) { sr_seterr(err, errlen, "maxispak: not a Maxis installer pack (sized, named LZHUF entries to the end)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t made = 0, kept = 0;
    lzhuf *w = lzhuf_new();
    sr_build *b = sr_build_new(&SP_MP, content, record, NULL, 0, err, errlen);
    if (!b || !w) { if (b) sr_seterr(err, errlen, "maxispak: out of memory"); goto done; }
    for (size_t i = 0; i < z.ne; ++i) {
        const mpent *e = &z.e[i];
        if (e->n == 0) {   /* (an empty file: its head alone) */
            if (sr_raw(b, c, e->at - 21, 21, err, errlen) != VG_OK) goto done;
            continue;
        }
        unsigned char *s = malloc((size_t)e->n), *d = malloc(e->dn ? (size_t)e->dn : 1);
        int ok = s && d && sr_raw(b, c, e->at - 21, 21, err, errlen) == VG_OK && sr_rd(c, e->at, s, (size_t)e->n) == VG_OK;
        if (ok && lzhuf_decode(w, &lzhuf_okumura, s, (size_t)e->n, d, (size_t)e->dn) == SIZE_MAX) {
            sr_seterr(err, errlen, "maxispak: entry %zu (%s) does not decode to its %llu bytes", i, e->name, (unsigned long long)e->dn);
            ok = 0;
        }
        if (ok) {
            int chk = sr_check(b, sr_build_count(b), SR_CODED, 0, s, e->n, d, e->dn, NULL, 0, err, errlen);
            if (chk < 0) ok = 0;
            else if (chk) { ok = sr_put(b, SR_CODED, 0, e->n, d, e->dn, NULL, 0, err, errlen) == VG_OK; ++made; }
            else { ok = sr_keep(b, s, e->n, d, e->dn, err, errlen) == VG_OK; ++kept; }
        }
        free(s); free(d);
        if (!ok) goto done;
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "maxispak: %zu entries, %llu made again, %llu kept", z.ne, (unsigned long long)made, (unsigned long long)kept);
done:
    sr_build_free(b);
    if (w) lzhuf_free(w);
    mpk_free(&z);
    return rc;
}

static uint64_t mpk_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_MP, ct, rc, err, errlen); }
static void *mpk_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP_MP, ct, rc, err, errlen); }
static int mpk_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void mpk_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t maxispak_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_maxispak = {
    VG_PLUGIN_ABI, "MAXISPAK", 1,
    "SimCity 2000 Special Edition's installer packs (._: sized, named LZHUF entries): their files, made again exactly",
    mpk_recognise, mpk_list, mpk_decode, mpk_encoded_size, mpk_encoder_open, mpk_encode, mpk_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = maxispak_record_kept
};

/* ---- record_kept (vgplugin.h): the coded kind is lzhuf_encode's stream (no record bytes): exact; SR_KEEP keeps its
 * bytes ---- */
static uint64_t maxispak_record_kept(const vg_reader *record) { return sr_record_kept(&SP_MP, record, 1u, NULL); }
