/* ninjadat.c - the NINJADAT format plugin, version 1 (vgplugin.h): NINJA.DAT, the resource file of Shadow Warrior's 1993
 * prerelease (gameroot/nn930916 in the Steam depots of Shadow Warrior Classic: NINJA.EXE, NC1.FLI and NINJA.DAT). It
 * reads no side inputs.
 *
 * THE FORMAT (found from the file: 92 entries, every one decoded and made again). Entries back to back from 0 to exactly
 * the file's end, each a 37-byte head and its data:
 *   a type byte (0x80 to 0x8B: walls, sprites, maps, the palette; 0x20 the font), a byte 0, the data's size C (16-bit
 *   little-endian, always even), a 13-byte name field (the name, a NUL, then whatever the tool's memory held: kept),
 *   18 bytes the tool did not set (the same in every entry: kept), the decoded size D (16-bit), then C bytes: the
 *   resource compressed by RLE90 and LZW (nnlzw.h), to D bytes.
 * Members: "<name>.<type, 2 hex digits>" (two entries share the name "Back1"), the decoded bytes, in file order.
 *
 * RECORD (layout NINJADAT/1): segrec.h's, its trailer's magic "VGNINJA1": each entry's 37-byte head RAW, its data one
 * coded segment (kind SR_CODED, no record bytes: made again from the content by nnlzw_encode), or KEPT when the encoder
 * does not make it (the per-member fallback; none in the real file). An entry whose data does not decode to D bytes
 * refuses the file. Recognised: the entries' walk ends exactly at the file's end, every name printable ASCII (1 to 12
 * bytes) with a NUL in its field, every type byte 0x20 or 0x80 to 0x8F, every C even and D at least 1, at least two
 * entries. Bounds: at most 65536 entries.
 */
#include "nnlzw.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NN_HEAD 37u
#define NN_MAX_ENTRIES 65536u

typedef struct nent { uint64_t at; uint32_t n, dn; unsigned char type; char name[13]; } nent;
typedef struct ndat { nent *e; size_t ne; } ndat;

static void ndat_free(ndat *a) { free(a->e); memset(a, 0, sizeof *a); }

static int ndat_open(const vg_reader *c, ndat *a)
{
    memset(a, 0, sizeof *a);
    size_t cap = 0;
    uint64_t pos = 0;
    unsigned char h[NN_HEAD];
    while (pos < c->size) {
        if (c->size - pos < NN_HEAD || c->read(c->ctx, pos, h, NN_HEAD) != VG_OK) goto bad;
        const unsigned t = h[0];
        const uint32_t n = (uint32_t)h[2] | (uint32_t)h[3] << 8, dn = (uint32_t)h[35] | (uint32_t)h[36] << 8;
        if ((t != 0x20 && (t & 0xF0) != 0x80) || h[1] != 0 || n % 2 || n < 2 || dn == 0 || n > c->size - pos - NN_HEAD) goto bad;
        size_t k = 0;
        while (k < 13 && h[4 + k]) {
            if (h[4 + k] < 0x21 || h[4 + k] > 0x7E) goto bad;
            ++k;
        }
        if (k == 0 || k == 13) goto bad;
        if (a->ne == cap) {
            if (cap >= NN_MAX_ENTRIES) goto bad;
            nent *q = realloc(a->e, (cap = cap ? cap * 2 : 64) * sizeof *q);
            if (!q) goto bad;
            a->e = q;
        }
        nent *e = &a->e[a->ne++];
        e->at = pos + NN_HEAD;
        e->n = n;
        e->dn = dn;
        e->type = (unsigned char)t;
        memcpy(e->name, h + 4, k);
        e->name[k] = 0;
        pos = e->at + n;
    }
    if (a->ne < 2) goto bad;
    return 1;
bad:
    ndat_free(a);
    return 0;
}

static int nn_recognise(const vg_reader *c) { ndat a; int ok = ndat_open(c, &a); ndat_free(&a); return ok; }

static int nn_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ndat a;
    if (!ndat_open(c, &a)) { sr_seterr(err, errlen, "ninjadat: not a Shadow Warrior prerelease NINJA.DAT (37-byte heads and their data to the end)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!l) { sr_seterr(err, errlen, "ninjadat: out of memory"); goto done; }
    for (size_t i = 0; i < a.ne; ++i) {
        char nm[24];
        int k = snprintf(nm, sizeof nm, "%s.%02X", a.e[i].name, a.e[i].type);
        if (sr_list_add(l, (const unsigned char *)nm, (size_t)k, at, a.e[i].dn, err, errlen) != VG_OK) goto done;
        at += a.e[i].dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    ndat_free(&a);
    return rc;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i; (void)rec;
    if (nnlzw_encode(content, (size_t)s->c_n, out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "ninjadat: an entry's data is not made again at its size");
        return VG_ERR;
    }
    return VG_OK;
}

static int seg_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != SR_CODED || s->arg || s->r_n || s->n < 2 || s->n > 65535 || s->c_n == 0 || s->c_n > 65535) {
        sr_seterr(err, errlen, "ninjadat: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP_NN = { "ninjadat", { 'V', 'G', 'N', 'I', 'N', 'J', 'A', '1' }, 1, gen, NULL, NULL, seg_check };

static int nn_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    ndat a;
    if (!ndat_open(c, &a)) { sr_seterr(err, errlen, "ninjadat: not a Shadow Warrior prerelease NINJA.DAT (37-byte heads and their data to the end)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t made = 0, kept = 0;
    unsigned char *src = malloc(65536), *dec = malloc(65536);
    sr_build *b = sr_build_new(&SP_NN, content, record, NULL, 0, err, errlen);
    if (!b || !src || !dec) { if (b) sr_seterr(err, errlen, "ninjadat: out of memory"); goto done; }
    for (size_t i = 0; i < a.ne; ++i) {
        const nent *e = &a.e[i];
        size_t used = 0;
        if (sr_raw(b, c, e->at - NN_HEAD, NN_HEAD, err, errlen) != VG_OK) goto done;
        if (sr_rd(c, e->at, src, e->n) != VG_OK || nnlzw_decode(src, e->n, dec, e->dn, &used) != 0) {
            sr_seterr(err, errlen, "ninjadat: entry %zu (%s) does not decode to its %u bytes", i, e->name, (unsigned)e->dn);
            goto done;
        }
        int ok = used == e->n ? sr_check(b, sr_build_count(b), SR_CODED, 0, src, e->n, dec, e->dn, NULL, 0, err, errlen) : 0;
        if (ok < 0) goto done;
        if (ok) { if (sr_put(b, SR_CODED, 0, e->n, dec, e->dn, NULL, 0, err, errlen) != VG_OK) goto done; ++made; }
        else { if (sr_keep(b, src, e->n, dec, e->dn, err, errlen) != VG_OK) goto done; ++kept; }
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "ninjadat: %zu entries, %llu made again, %llu kept", a.ne, (unsigned long long)made, (unsigned long long)kept);
done:
    sr_build_free(b);
    free(src);
    free(dec);
    ndat_free(&a);
    return rc;
}

static uint64_t nn_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_NN, ct, rc, err, errlen); }
static void *nn_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP_NN, ct, rc, err, errlen); }
static int nn_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void nn_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t ninjadat_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_ninjadat = {
    VG_PLUGIN_ABI, "NINJADAT", 1,
    "Shadow Warrior's 1993 prerelease NINJA.DAT: its resources (palette, walls, sprites, maps, font), RLE90 + LZW, made again",
    nn_recognise, nn_list, nn_decode, nn_encoded_size, nn_encoder_open, nn_encode, nn_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ninjadat_record_kept
};

/* ---- record_kept (vgplugin.h): the coded kind is nnlzw_encode's stream (no record bytes): exact; SR_KEEP keeps its
 * bytes ---- */
static uint64_t ninjadat_record_kept(const vg_reader *record) { return sr_record_kept(&SP_NN, record, 1u, NULL); }
