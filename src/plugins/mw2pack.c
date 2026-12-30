/* mw2pack.c - the MW2PACK format plugin, versions 1, 2 and 3 (vgplugin.h; version 3 at the end of this file): MechWarrior 2: Mercenaries' packed picture sets
 * (SHELLFIX.MW2: five 640 x 480 PCX pictures). A coded format over segrec.h; it reads no side inputs.
 *
 * THE FORMAT (found from the file; little-endian): the count N, N offsets of the entries (the first right after the
 * table, ascending, the last entry running to the end); an entry is its decoded size (32-bit) and an LZSS stream that
 * makes exactly that many bytes and ends exactly at the entry's end. The LZSS: a flag byte before each 8 items, read from
 * its lowest bit, 1 a literal (the next byte), 0 a match of two bytes: a 12-bit place in a 4096-byte ring (the first byte,
 * then the second byte's LOW nibble as the high bits) and the length - 3 in the second byte's top nibble (3 to 18); the
 * ring starts as zeros and the first byte goes at 0xFEE (Okumura's LZSS with the nibbles the other way round). A match
 * may reach any place of the ring (also the zeros not yet written, and the bytes 4096 back).
 *
 * THE ENCODER the game's tool used is not known: it is not greedy (its matches are sometimes shorter than the longest,
 * sometimes not taken), not an optimal parse, not Okumura's tree (85% of its items agree with that); see the round's
 * report. So the record keeps the stream's OPS: the stream without its literal bytes (the flag bytes and the matches),
 * which with the decoded bytes give the stream back exactly. MEMBERS: "<entry, 2 digits>.pcx" (the decoded bytes start
 * with the PCX signature 0A) or ".bin". RECORD (layout MW2PACK/1): segrec's, trailer magic "VGMW2PK1": the count and the
 * offset table RAW, each entry's 4-byte size RAW, each stream one coded segment (kind SR_CODED: its record the ops).
 * Recognised: N of 1 to 4096, the table within the file, offsets ascending from its end, every entry's stream making
 * exactly its stated size (at most 64 MiB) and ending exactly at the entry's end.
 *
 * VERSION 2 (arc-small3-d, 12-22): the same members; RECORD LAYOUT MW2PACK/2: segrec's, trailer magic "VGMW2PK2", each
 * stream one coded segment of kind SR_CODED (its ops, as layout 1) or SR_CODED + 1, a PREDICTED record, whichever is the
 * smaller (and makes the stream again). The prediction: the item Okumura's LZSS.C tree gives at each place of the
 * decoded bytes (lzsst_ok_abs_predict, the ring zeros; 2 bytes or less a literal). The record: a varint count of
 * CORRECTIONS, then per correction a varint of the items before it that agree with the prediction, and the item: a varint
 * 0 (a literal), or its length - 2 and a varint of its ring place; then one byte, the last flag byte's unused bits.
 * Version 2 reads layout 1's records too (its encoder tries layout 2, then 1). On SHELLFIX.MW2 85.1% of the 261,145
 * items agree; most corrections (24,483) are a match of the predicted length at another place (the tool's choice among
 * equal matches follows no rule found: nearest, farthest and LZSS.C's last-met all fail), then literals where the tree
 * matched (5,758), matches one byte shorter (2,093) and matches where the tree has a literal (2,265).
 */
#include "lzsst.h"
#include "recwin.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_MAX 4096u

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* decodes src[0, n) into dst (exactly dn bytes), writing the ops (the stream without its literal bytes) to ops (room n)
 * when given: 0 when the stream makes exactly dn bytes and ends exactly at n, else -1 */
static int mw_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, unsigned char *ops, size_t *ops_n)
{
    unsigned char ring[4096];
    memset(ring, 0, sizeof ring);
    unsigned r = 0xFEE, fl = 0;
    size_t i = 0, o = 0, k = 0;
    while (o < dn) {
        fl >>= 1;
        if (!(fl & 0x100)) {
            if (i >= n) return -1;
            if (ops) ops[k++] = src[i];
            fl = src[i++] | 0xFF00u;
        }
        if (fl & 1) {
            if (i >= n) return -1;
            dst[o++] = ring[r] = src[i++];
            r = (r + 1) & 4095;
        } else {
            if (i + 2 > n) return -1;
            const unsigned a = src[i], b = src[i + 1];
            if (ops) { ops[k++] = (unsigned char)a; ops[k++] = (unsigned char)b; }
            i += 2;
            const unsigned p = a | (b & 15u) << 8, l = (b >> 4) + 3;
            if (l > dn - o) return -1;
            for (unsigned j = 0; j < l; ++j) { const unsigned char c = ring[(p + j) & 4095]; dst[o++] = c; ring[r] = c; r = (r + 1) & 4095; }
        }
    }
    if (i != n) return -1;
    if (ops_n) *ops_n = k;
    return 0;
}

/* (arc-recmem, 12-23) mw_decode's answer for the stream at [at, at + n) of c, read through a window and nothing written
 * (the ring's bytes never decide it): 1 when it makes exactly dn bytes with exactly its n bytes, else 0 */
static int mw_check(recwin *w, uint64_t at, size_t n, size_t dn)
{
    unsigned fl = 0;
    size_t i = 0, o = 0;
    const unsigned char *x;
    while (o < dn) {
        fl >>= 1;
        if (!(fl & 0x100)) {
            if (i >= n || !(x = recwin_at(w, at + i, 1))) return 0;
            fl = x[0] | 0xFF00u;
            i++;
        }
        if (fl & 1) {
            if (i >= n) return 0;
            i++;
            o++;
        } else {
            if (i + 2 > n || !(x = recwin_at(w, at + i, 2))) return 0;
            const unsigned l = (x[1] >> 4) + 3;
            i += 2;
            if (l > dn - o) return 0;
            o += l;
        }
    }
    return i == n;
}

/* the stream from the ops and the decoded bytes: exactly n bytes, every op and decoded byte used; 0 or -1 */
static int mw_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, size_t dn, unsigned char *out, size_t n)
{
    size_t k = 0, o = 0, w = 0;
    unsigned fl = 0;
    while (o < dn) {
        fl >>= 1;
        if (!(fl & 0x100)) {
            if (k >= ops_n || w >= n) return -1;
            out[w++] = ops[k];
            fl = ops[k++] | 0xFF00u;
        }
        if (fl & 1) {
            if (w >= n) return -1;
            out[w++] = dec[o++];
        } else {
            if (k + 2 > ops_n || w + 2 > n) return -1;
            const unsigned l = (ops[k + 1] >> 4) + 3;
            if (l > dn - o) return -1;
            out[w++] = ops[k]; out[w++] = ops[k + 1];
            k += 2;
            o += l;
        }
    }
    return k == ops_n && w == n ? 0 : -1;
}

/* ---- version 2: the predicted record ------------------------------------------------------------------------------ */

typedef struct mwitem { uint16_t pos; uint8_t len; } mwitem;   /* len 0: a literal */

/* the stream's items, from its ops and the decoded bytes (as mw_build walks them); *pad the last flag byte's unused bits.
 * The count, or SIZE_MAX when the ops do not walk */
static size_t mw_items(const unsigned char *ops, size_t ops_n, size_t dn, mwitem *it, unsigned *pad)
{
    size_t k = 0, o = 0, ni = 0;
    unsigned fl = 0, used = 0, last = 0;
    while (o < dn) {
        fl >>= 1;
        if (!(fl & 0x100)) {
            if (k >= ops_n) return SIZE_MAX;
            last = ops[k];
            fl = ops[k++] | 0xFF00u;
            used = 0;
        }
        ++used;
        if (fl & 1) { it[ni++] = (mwitem){ 0, 0 }; ++o; }
        else {
            if (k + 2 > ops_n) return SIZE_MAX;
            const unsigned l = (ops[k + 1] >> 4) + 3;
            if (l > dn - o) return SIZE_MAX;
            it[ni++] = (mwitem){ (uint16_t)(ops[k] | (ops[k + 1] & 15u) << 8), (uint8_t)l };
            k += 2;
            o += l;
        }
    }
    if (k != ops_n) return SIZE_MAX;
    *pad = used ? last & (0xFFu << used) & 0xFFu : 0;
    return ni;
}

typedef struct mwpred { uint16_t *pos; uint8_t *len; } mwpred;

static int mw_predict(const unsigned char *dec, size_t dn, mwpred *P)
{
    P->pos = malloc(dn * sizeof *P->pos);
    P->len = malloc(dn);
    lzsst *w = lzsst_new();
    if (!P->pos || !P->len || !w) { lzsst_free(w); free(P->pos); free(P->len); P->pos = NULL; P->len = NULL; return -1; }
    lzsst_ok_abs_predict(w, dec, dn, 0, P->pos, P->len);
    lzsst_free(w);
    return 0;
}

/* the item LZSS.C's tree gives at o */
static mwitem mw_guess(const mwpred *P, size_t o)
{
    return P->len[o] <= 2 ? (mwitem){ 0, 0 } : (mwitem){ P->pos[o], P->len[o] };
}

/* the predicted record of items it[0, ni) over dec: the corrections (a varint count, then per correction the items
 * that agree before it, and the item: 0 a literal, else its length - 2 and its place), then the pad byte. malloc'd */
static unsigned char *mw_pred_record(const mwpred *P, const mwitem *it, size_t ni, unsigned pad, size_t *rn)
{
    size_t nc = 0, o = 0;
    for (size_t i = 0; i < ni; ++i) {
        const mwitem g = mw_guess(P, o);
        if (g.len != it[i].len || (g.len && g.pos != it[i].pos)) ++nc;
        o += it[i].len ? it[i].len : 1;
    }
    unsigned char *r = malloc(10 + nc * 30 + 1);
    if (!r) return NULL;
    size_t w = sr_put_v(r, nc), gap = 0;
    o = 0;
    for (size_t i = 0; i < ni; ++i) {
        const mwitem g = mw_guess(P, o);
        if (g.len != it[i].len || (g.len && g.pos != it[i].pos)) {
            w += sr_put_v(r + w, gap);
            w += sr_put_v(r + w, it[i].len ? it[i].len - 2u : 0u);
            if (it[i].len) w += sr_put_v(r + w, it[i].pos);
            gap = 0;
        } else ++gap;
        o += it[i].len ? it[i].len : 1;
    }
    r[w++] = (unsigned char)pad;
    *rn = w;
    return r;
}

/* the stream (exactly n bytes) from the decoded bytes and a predicted record: 0, or -1 */
static int mw_pred_build(const unsigned char *rec, size_t rn, const unsigned char *dec, size_t dn, unsigned char *out, size_t n)
{
    mwpred P;
    if (!rn || mw_predict(dec, dn, &P) != 0) return -1;
    size_t q = 0, o = 0, w = 0, fpos = 0, gap = 0;
    uint64_t nc, ci = 0, cgap = 0, cv = 0, cp = 0;
    unsigned bit = 8;
    int rc = -1;
    if (sr_get_v(rec, rn - 1, &q, &nc)) goto done;
    if (nc && (sr_get_v(rec, rn - 1, &q, &cgap) || sr_get_v(rec, rn - 1, &q, &cv) || cv > 16 || (cv && sr_get_v(rec, rn - 1, &q, &cp)) || cp > 4095)) goto done;
    while (o < dn) {
        mwitem it;
        if (ci < nc && cgap == gap) {
            it = cv ? (mwitem){ (uint16_t)cp, (uint8_t)(cv + 2) } : (mwitem){ 0, 0 };
            gap = 0;
            if (++ci < nc && (sr_get_v(rec, rn - 1, &q, &cgap) || sr_get_v(rec, rn - 1, &q, &cv) || cv > 16 || (cv && sr_get_v(rec, rn - 1, &q, &cp)) || cp > 4095)) goto done;
        } else { it = mw_guess(&P, o); ++gap; }
        if (it.len && (it.len < 3 || it.len > dn - o)) goto done;
        if (bit == 8) { if (w >= n) goto done; fpos = w; out[w++] = 0; bit = 0; }
        if (!it.len) {
            if (w >= n) goto done;
            out[fpos] |= (unsigned char)(1u << bit);
            out[w++] = dec[o++];
        } else {
            if (w + 2 > n) goto done;
            out[w++] = (unsigned char)it.pos;
            out[w++] = (unsigned char)((it.len - 3u) << 4 | it.pos >> 8);
            o += it.len;
        }
        ++bit;
    }
    if (ci != nc || q != rn - 1 || w != n || (rec[rn - 1] & ~(0xFFu << bit) & 0xFFu)) goto done;
    if (bit) out[fpos] |= rec[rn - 1];
    rc = 0;
done:
    free(P.pos);
    free(P.len);
    return rc;
}

typedef struct mwent { uint64_t at, n, dn; } mwent;
typedef struct mwp { mwent *e; size_t ne; uint64_t table_end; } mwp;

static void mwp_free(mwp *z) { free(z->e); memset(z, 0, sizeof *z); }

/* the table; decode: each stream decoded (and checked) too */
static int mwp_open(const vg_reader *c, mwp *z, int check)
{
    memset(z, 0, sizeof *z);
    unsigned char h[4];
    if (c->size < 16 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    const uint64_t n = le32(h);
    if (n == 0 || n > MW_MAX || 4 + 4 * n + 4 * n > c->size) return 0;
    unsigned char *t = malloc(4 * n);
    z->e = calloc(n, sizeof *z->e);
    if (!t || !z->e || c->read(c->ctx, 4, t, 4 * n) != VG_OK) goto bad;
    z->table_end = 4 + 4 * n;
    z->ne = n;
    for (uint64_t i = 0; i < n; ++i) {
        const uint64_t at = le32(t + 4 * i), next = i + 1 < n ? le32(t + 4 * i + 4) : c->size;
        if ((i == 0 && at != z->table_end) || next > c->size || next < at + 4 + 2) goto bad;
        unsigned char sz[4];
        if (c->read(c->ctx, at, sz, 4) != VG_OK) goto bad;
        z->e[i] = (mwent){ at + 4, next - at - 4, le32(sz) };
        if (z->e[i].dn == 0 || z->e[i].dn > SR_MAX_SEG || z->e[i].n > SR_MAX_SEG) goto bad;
    }
    if (check == 2) {   /* (recognise, arc-recmem 12-23: as below, through a window, nothing held whole) */
        recwin w;
        if (recwin_open(&w, c, RECWIN_DEFAULT)) goto bad;
        for (size_t i = 0; i < z->ne; ++i)
            if (!mw_check(&w, z->e[i].at, (size_t)z->e[i].n, (size_t)z->e[i].dn)) { recwin_close(&w); goto bad; }
        recwin_close(&w);
    } else if (check) {   /* (recognise and list: every stream makes its size and ends at its entry's end) */
        for (size_t i = 0; i < z->ne; ++i) {
            unsigned char *s = malloc((size_t)z->e[i].n), *d = malloc((size_t)z->e[i].dn);
            int ok = s && d && c->read(c->ctx, z->e[i].at, s, (size_t)z->e[i].n) == VG_OK &&
                     mw_decode(s, (size_t)z->e[i].n, d, (size_t)z->e[i].dn, NULL, NULL) == 0;
            free(s); free(d);
            if (!ok) goto bad;
        }
    }
    free(t);
    return 1;
bad:
    free(t);
    mwp_free(z);
    return 0;
}

static int mwp_recognise(const vg_reader *c) { mwp z; int ok = mwp_open(c, &z, 2); mwp_free(&z); return ok; }

static int mwp_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    mwp z;
    if (!mwp_open(c, &z, 1)) { sr_seterr(err, errlen, "mw2pack: not a MechWarrior 2 packed set (a table of entries, each a size and an LZSS stream)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!l) { sr_seterr(err, errlen, "mw2pack: out of memory"); goto done; }
    for (size_t i = 0; i < z.ne; ++i) {
        /* the kind by the decoded bytes' first byte: the stream's first item is a literal when it is not a ring zero */
        unsigned char b[2] = { 0, 0 };
        if (c->read(c->ctx, z.e[i].at, b, 2) != VG_OK) goto done;
        char nm[16];
        int k = snprintf(nm, sizeof nm, "%02zu.%s", i, (b[0] & 1) && b[1] == 0x0A ? "pcx" : "bin");
        if (sr_list_add(l, (const unsigned char *)nm, (size_t)k, at, z.e[i].dn, err, errlen) != VG_OK) goto done;
        at += z.e[i].dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    mwp_free(&z);
    return rc;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if ((s->kind == SR_CODED + 1 ? mw_pred_build(rec, (size_t)s->r_n, content, (size_t)s->c_n, out, (size_t)s->n)
                                 : mw_build(rec, (size_t)s->r_n, content, (size_t)s->c_n, out, (size_t)s->n)) != 0) {
        sr_seterr(err, errlen, "mw2pack: a stream's ops do not make it");
        return VG_ERR;
    }
    return VG_OK;
}

static int seg_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != SR_CODED || s->arg || s->r_n < 1 || s->r_n > s->n || s->c_n < 1) {
        sr_seterr(err, errlen, "mw2pack: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}
static int seg_check2(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == SR_CODED) return seg_check(s, err, errlen);
    if (s->kind != SR_CODED + 1 || s->arg || s->r_n < 2 || s->c_n < 1) {
        sr_seterr(err, errlen, "mw2pack: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP_MW = { "mw2pack", { 'V', 'G', 'M', 'W', '2', 'P', 'K', '1' }, 1, gen, NULL, NULL, seg_check };
static const sr_plugin SP_MW2 = { "mw2pack", { 'V', 'G', 'M', 'W', '2', 'P', 'K', '2' }, 2, gen, NULL, NULL, seg_check2 };

static int mwp_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    mwp z;
    if (!mwp_open(c, &z, 0)) { sr_seterr(err, errlen, "mw2pack: not a MechWarrior 2 packed set (a table of entries, each a size and an LZSS stream)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t opsum = 0, npred = 0, ncorr = 0;
    sr_build *b = sr_build_new(v2 ? &SP_MW2 : &SP_MW, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (sr_raw(b, c, 0, z.table_end, err, errlen) != VG_OK) goto done;
    for (size_t i = 0; i < z.ne; ++i) {
        const mwent *e = &z.e[i];
        unsigned char *s = malloc((size_t)e->n), *d = malloc((size_t)e->dn), *ops = malloc((size_t)e->n);
        size_t on = 0;
        int ok = s && d && ops && sr_raw(b, c, e->at - 4, 4, err, errlen) == VG_OK && sr_rd(c, e->at, s, (size_t)e->n) == VG_OK;
        if (ok && mw_decode(s, (size_t)e->n, d, (size_t)e->dn, ops, &on) != 0) { sr_seterr(err, errlen, "mw2pack: entry %zu does not decode to its %llu bytes", i, (unsigned long long)e->dn); ok = 0; }
        /* version 2: the predicted record when it is the smaller and makes the stream again */
        unsigned char *pr = NULL;
        size_t prn = 0;
        if (ok && v2) {
            mwitem *it = malloc((size_t)e->dn * sizeof *it);
            mwpred P = { NULL, NULL };
            unsigned pad = 0;
            size_t ni = it ? mw_items(ops, on, (size_t)e->dn, it, &pad) : SIZE_MAX;
            if (ni != SIZE_MAX && mw_predict(d, (size_t)e->dn, &P) == 0) pr = mw_pred_record(&P, it, ni, pad, &prn);
            free(it); free(P.pos); free(P.len);
            if (pr && prn < on) {
                const int chk = sr_check(b, sr_build_count(b), SR_CODED + 1, 0, s, e->n, d, e->dn, pr, prn, err, errlen);
                if (chk < 0) ok = 0;
                else if (chk > 0) {
                    ok = sr_put(b, SR_CODED + 1, 0, e->n, d, e->dn, pr, prn, err, errlen) == VG_OK;
                    opsum += prn;
                    ++npred;
                    size_t q0 = 0;
                    uint64_t nc0 = 0;
                    if (!sr_get_v(pr, prn, &q0, &nc0)) ncorr += nc0;
                    free(pr); free(s); free(d); free(ops);
                    if (!ok) goto done;
                    continue;
                }
            }
        }
        free(pr);
        if (ok) {
            int chk = sr_check(b, sr_build_count(b), SR_CODED, 0, s, e->n, d, e->dn, ops, on, err, errlen);
            ok = chk > 0 && sr_put(b, SR_CODED, 0, e->n, d, e->dn, ops, on, err, errlen) == VG_OK;
            opsum += on;
        }
        free(s); free(d); free(ops);
        if (!ok) goto done;
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "mw2pack: %zu entries, %llu predicted (%llu corrections), records %llu bytes", z.ne, (unsigned long long)npred,
                                (unsigned long long)ncorr, (unsigned long long)opsum);
done:
    sr_build_free(b);
    mwp_free(&z);
    return rc;
}

static int mwp_decode(const vg_reader *c, vg_writer *ct, vg_writer *rc, char *err, size_t errlen) { return mwp_decode_v(c, 0, ct, rc, err, errlen); }
static int mwp2_decode(const vg_reader *c, vg_writer *ct, vg_writer *rc, char *err, size_t errlen) { return mwp_decode_v(c, 1, ct, rc, err, errlen); }

static uint64_t mwp_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_MW, ct, rc, err, errlen); }
static void *mwp_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP_MW, ct, rc, err, errlen); }
static int mwp_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void mwp_encoder_close(void *e) { sr_enc_close(e); }
/* version 2 reads its own records (MW2PACK/2) and version 1's (MW2PACK/1) */
static uint64_t mwp2_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen)
{
    const uint64_t n = sr_encoded_size(&SP_MW2, ct, rc, err, errlen);
    return n != UINT64_MAX ? n : sr_encoded_size(&SP_MW, ct, rc, err, errlen);
}
static void *mwp2_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen)
{
    void *e = sr_enc_open(&SP_MW2, ct, rc, err, errlen);
    return e ? e : sr_enc_open(&SP_MW, ct, rc, err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t mw2pack_record_kept(const vg_reader *record);
static uint64_t mw2pack2_record_kept(const vg_reader *record);
static uint64_t mw2pack3_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_mw2pack = {
    VG_PLUGIN_ABI, "MW2PACK", 1,
    "MechWarrior 2: Mercenaries' packed picture set (SHELLFIX.MW2: a table, each entry a size and an LZSS stream): its pictures",
    mwp_recognise, mwp_list, mwp_decode, mwp_encoded_size, mwp_encoder_open, mwp_encode, mwp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mw2pack_record_kept
};

/* ---- arc-small3-d (12-22) ---- */
const vg_plugin vg_plugin_mw2pack2 = {
    VG_PLUGIN_ABI, "MW2PACK", 2,
    "MechWarrior 2: Mercenaries' packed picture set (SHELLFIX.MW2), as version 1, each stream's record LZSS.C's tree's "
    "prediction and its corrections (layout MW2PACK/2); reads version 1's records too",
    mwp_recognise, mwp_list, mwp2_decode, mwp2_encoded_size, mwp2_encoder_open, mwp_encode, mwp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mw2pack2_record_kept
};

/* ---- arc-screen1 (12-22): VERSION 3, the databases ----------------------------------------------------------------
 *
 * MechWarrior 2's, MechWarrior 2: Mercenaries' and Interstate '76's DATABASE.MW2 (3.9, 16.2 and 8.2 MB; the games' 3D
 * objects, pictures, sounds and settings) are the same table, but not every entry is packed: an entry is either PACKED
 * (its decoded size, then an LZSS stream that makes exactly that many bytes and ends exactly at the entry's end, as
 * above) or STORED (its bytes as they are: RIFF WAVE sounds, "1.10" records, an MZ program). Versions 1 and 2 refuse a
 * set with a stored entry. Version 3 takes both: a packed entry as version 2 does (its 4-byte size RAW, its stream one
 * coded segment, the ops or the prediction, whichever is smaller), a stored entry as one SR_STORED segment (its bytes
 * the content's). RECORD LAYOUT MW2PACK/3: segrec's, trailer magic "VGMW2PK3", the segment kinds of layout 2 and
 * SR_STORED. MEMBERS: "<entry>.<ext>", the entry's number in as many digits as the last one's (2 at least), the
 * extension from the member's first bytes: pcx (0A), wav (RIFF....WAVE), exe (MZ), pif (PIFF), else bin. Recognised: the
 * table as above (N of 1 to 4096, offsets ascending from the table's end), and at least one packed entry (a table of
 * stored entries only is any file that begins with a small number). Every packed stream decodes from its own start (an
 * entry is at most 64 MiB; the largest real one 2.6 MB): seeking restarts at the entry.
 */
typedef struct mw3e { uint64_t at, n, dn; int packed; } mw3e;
typedef struct mw3 { mw3e *e; size_t ne; uint64_t table_end; size_t npacked; } mw3;

static void mw3_free(mw3 *z) { free(z->e); memset(z, 0, sizeof *z); }

/* the table and every entry's kind (a packed entry's stream decoded to tell); dec: when given, each packed entry's
 * decoded first 4 bytes go to dec[i] (for the names) */
static int mw3_open(const vg_reader *c, mw3 *z, unsigned char (*head)[4])
{
    memset(z, 0, sizeof *z);
    unsigned char h[4];
    if (c->size < 16 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    const uint64_t n = le32(h);
    if (n == 0 || n > MW_MAX || 4 + 4 * n > c->size) return 0;
    unsigned char *t = malloc(4 * n);
    z->e = calloc(n, sizeof *z->e);
    if (!t || !z->e || c->read(c->ctx, 4, t, 4 * n) != VG_OK) goto bad;
    z->table_end = 4 + 4 * n;
    z->ne = n;
    for (uint64_t i = 0; i < n; ++i) {
        const uint64_t at = le32(t + 4 * i), next = i + 1 < n ? le32(t + 4 * i + 4) : c->size;
        if ((i == 0 && at != z->table_end) || next > c->size || next < at) goto bad;
        mw3e *e = &z->e[i];
        e->at = at; e->n = next - at; e->packed = 0;
        if (head) memset(head[i], 0, 4);
        if (e->n >= 6 && e->n - 4 <= SR_MAX_SEG) {
            unsigned char sz[4];
            if (c->read(c->ctx, at, sz, 4) != VG_OK) goto bad;
            const uint64_t dn = le32(sz);
            if (dn >= 1 && dn <= SR_MAX_SEG && dn <= (e->n - 4) * 9) {   /* (8 items a flag byte: at most 18 bytes per 2) */
                unsigned char *s = malloc((size_t)e->n - 4), *d = malloc((size_t)dn);
                if (!s || !d) { free(s); free(d); goto bad; }
                if (c->read(c->ctx, at + 4, s, (size_t)e->n - 4) == VG_OK && mw_decode(s, (size_t)e->n - 4, d, (size_t)dn, NULL, NULL) == 0) {
                    e->packed = 1; e->dn = dn; z->npacked++;
                    if (head) memcpy(head[i], d, dn < 4 ? (size_t)dn : 4);
                }
                free(s); free(d);
            }
        }
        if (!e->packed) {
            e->dn = e->n;
            if (head && e->n) { if (c->read(c->ctx, at, head[i], e->n < 4 ? (size_t)e->n : 4) != VG_OK) goto bad; }
        }
    }
    free(t);
    return 1;
bad:
    free(t);
    mw3_free(z);
    return 0;
}

static int mw3_recognise(const vg_reader *c)
{
    mw3 z;
    int ok = mw3_open(c, &z, NULL) && z.npacked > 0;
    mw3_free(&z);
    return ok;
}

static const char *mw3_ext(const unsigned char *h, uint64_t n)
{
    if (n >= 1 && h[0] == 0x0A) return "pcx";
    if (n >= 4 && !memcmp(h, "RIFF", 4)) return "wav";
    if (n >= 2 && h[0] == 'M' && h[1] == 'Z') return "exe";
    if (n >= 4 && !memcmp(h, "PIFF", 4)) return "pif";
    return "bin";
}

static int mw3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    mw3 z;
    unsigned char (*head)[4] = NULL;
    unsigned char h0[4];
    if (c->size < 16 || c->read(c->ctx, 0, h0, 4) != VG_OK || le32(h0) == 0 || le32(h0) > MW_MAX || !(head = malloc((size_t)le32(h0) * 4))) {
        sr_seterr(err, errlen, "mw2pack: not a MechWarrior 2 database (a table of entries, packed or stored)");
        return VG_ERR;
    }
    if (!mw3_open(c, &z, head) || !z.npacked) {
        free(head);
        mw3_free(&z);
        sr_seterr(err, errlen, "mw2pack: not a MechWarrior 2 database (a table of entries, packed or stored, one packed at least)");
        return VG_ERR;
    }
    int w = 2;
    for (size_t k = z.ne - 1; k >= 100; k /= 10) ++w;
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!l) { sr_seterr(err, errlen, "mw2pack: out of memory"); goto done; }
    for (size_t i = 0; i < z.ne; ++i) {
        char nm[32];
        int k = snprintf(nm, sizeof nm, "%0*zu.%s", w, i, mw3_ext(head[i], z.e[i].dn));
        if (sr_list_add(l, (const unsigned char *)nm, (size_t)k, at, z.e[i].dn, err, errlen) != VG_OK) goto done;
        at += z.e[i].dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    free(head);
    mw3_free(&z);
    return rc;
}

static int seg_check3(const sr_seg *s, char *err, size_t errlen) { return seg_check2(s, err, errlen); }
static const sr_plugin SP_MW3 = { "mw2pack", { 'V', 'G', 'M', 'W', '2', 'P', 'K', '3' }, 2, gen, NULL, NULL, seg_check3 };

static int mw3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    mw3 z;
    if (!mw3_open(c, &z, NULL) || !z.npacked) { mw3_free(&z); sr_seterr(err, errlen, "mw2pack: not a MechWarrior 2 database (a table of entries, packed or stored, one packed at least)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t npred = 0, nops = 0, nstored = 0;
    sr_build *b = sr_build_new(&SP_MW3, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (sr_raw(b, c, 0, z.table_end, err, errlen) != VG_OK) goto done;
    for (size_t i = 0; i < z.ne; ++i) {
        const mw3e *e = &z.e[i];
        if (!e->packed) {
            if (e->n && sr_stored(b, c, e->at, e->n, err, errlen) != VG_OK) goto done;
            ++nstored;
            continue;
        }
        const uint64_t sn = e->n - 4;
        unsigned char *s = malloc((size_t)sn), *d = malloc((size_t)e->dn), *ops = malloc((size_t)sn);
        size_t on = 0;
        int ok = s && d && ops && sr_raw(b, c, e->at, 4, err, errlen) == VG_OK && sr_rd(c, e->at + 4, s, (size_t)sn) == VG_OK;
        if (ok && mw_decode(s, (size_t)sn, d, (size_t)e->dn, ops, &on) != 0) { sr_seterr(err, errlen, "mw2pack: entry %zu does not decode to its %llu bytes", i, (unsigned long long)e->dn); ok = 0; }
        int put = 0;
        if (ok) {   /* the predicted record when it is the smaller and makes the stream again */
            mwitem *it = malloc((size_t)e->dn * sizeof *it);
            mwpred P = { NULL, NULL };
            unsigned pad = 0;
            unsigned char *pr = NULL;
            size_t prn = 0;
            size_t ni = it ? mw_items(ops, on, (size_t)e->dn, it, &pad) : SIZE_MAX;
            if (ni != SIZE_MAX && mw_predict(d, (size_t)e->dn, &P) == 0) pr = mw_pred_record(&P, it, ni, pad, &prn);
            free(it); free(P.pos); free(P.len);
            if (pr && prn < on) {
                const int chk = sr_check(b, sr_build_count(b), SR_CODED + 1, 0, s, sn, d, e->dn, pr, prn, err, errlen);
                if (chk < 0) ok = 0;
                else if (chk > 0) { ok = sr_put(b, SR_CODED + 1, 0, sn, d, e->dn, pr, prn, err, errlen) == VG_OK; put = 1; ++npred; }
            }
            free(pr);
        }
        if (ok && !put) {
            const int chk = sr_check(b, sr_build_count(b), SR_CODED, 0, s, sn, d, e->dn, ops, on, err, errlen);
            ok = chk > 0 && sr_put(b, SR_CODED, 0, sn, d, e->dn, ops, on, err, errlen) == VG_OK;
            ++nops;
        }
        free(s); free(d); free(ops);
        if (!ok) goto done;
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "mw2pack: %zu entries, %llu stored, %llu packed predicted, %llu packed as ops", z.ne, (unsigned long long)nstored,
                                (unsigned long long)npred, (unsigned long long)nops);
done:
    sr_build_free(b);
    mw3_free(&z);
    return rc;
}

static uint64_t mw3_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_MW3, ct, rc, err, errlen); }
static void *mw3_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP_MW3, ct, rc, err, errlen); }

const vg_plugin vg_plugin_mw2pack3 = {
    VG_PLUGIN_ABI, "MW2PACK", 3,
    "MechWarrior 2 and Interstate '76 packed sets and databases (DATABASE.MW2, SHELLFIX.MW2: a table, each entry a size "
    "and an LZSS stream, or stored): every entry (layout MW2PACK/3)",
    mw3_recognise, mw3_list, mw3_decode, mw3_encoded_size, mw3_encoder_open, mwp_encode, mwp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mw2pack3_record_kept
};

/* ---- record_kept (vgplugin.h): kind SR_CODED keeps a stream's ops, SR_CODED + 1 the predictor's corrections (and the
 * last flag byte's unused bits): both kept; SR_STORED (layout 3) is layout ---- */
static uint64_t mw2pack_record_kept(const vg_reader *record) { return sr_record_kept(&SP_MW, record, 0, NULL); }
static uint64_t mw2pack2_record_kept(const vg_reader *record)   /* version 2 reads layout 1's records too */
{
    const uint64_t k = sr_record_kept(&SP_MW2, record, 0, NULL);
    return k != UINT64_MAX ? k : sr_record_kept(&SP_MW, record, 0, NULL);
}
static uint64_t mw2pack3_record_kept(const vg_reader *record) { return sr_record_kept(&SP_MW3, record, 0, NULL); }

/* ---- arc-lzss3 (12-29): VERSION 4, exact only (the no fallback ruling, USER 12-28) ---------------------------------
 *
 * Version 3's tables (sets and databases alike), members and listing, with every fallback gone. A STORED entry stays
 * one SR_STORED segment (content, not record) and the count, the offset table and each packed entry's 4-byte size stay
 * SR_RAW (layout), as in version 3. A PACKED entry is kept only when Okumura's LZSS.C (lzsst_ok_abs_predict: the ring of
 * zeros, the first byte at 0xFEE, the nibbles the other way round) makes its stream exactly, every item as LZSS.C's
 * tree gives it: one coded segment of kind SR_CODED, its record ONE byte, the last flag byte's unused bits (layout).
 * A packed entry LZSS.C does not make so (no correction-free prediction) REFUSES the file: the decode counts every such
 * entry and names the count. The ops record (layouts 1 to 3) and the predicted record with corrections (layouts 2 and 3)
 * are what this version drops; versions 1 to 3 are unchanged and read their own records.
 *
 * Why the real files are refused (arc-lzss3's report, ~/Storage/tmp/gen10/archives_1221/lzss3.md): Activision's own
 * packer made every packed entry of MechWarrior 2's, Mercenaries' and Interstate '76's DATABASE.MW2 and SHELLFIX.MW2,
 * and it is not LZSS.C: its matches reach 1 to 4,060 and 4,080 to 4,096 bytes back but never 4,061 to 4,079, it takes
 * the longest match in about 97% of the items (a tree or chain that finds every match takes it in all), and among
 * equal matches its pick follows no tree, chain or hash rule found; the encoder was not reproduced, so those files are
 * a gap. RECORD LAYOUT MW2PACK/4: segrec's, trailer magic "VGMW2PK4", one coded kind. record_kept: 0 (layout only).
 * Seeking: as version 3 (each packed stream decodes from its own start).
 */
static int gen4(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    const unsigned char r2[2] = { 0, rec[0] };   /* LZSS.C's prediction with no correction, then the pad bits */
    if (mw_pred_build(r2, 2, content, (size_t)s->c_n, out, (size_t)s->n) != 0) {
        sr_seterr(err, errlen, "mw2pack: a stream LZSS.C does not make");
        return VG_ERR;
    }
    return VG_OK;
}

static int seg_check4(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != SR_CODED || s->arg || s->r_n != 1 || s->c_n < 1) {
        sr_seterr(err, errlen, "mw2pack: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP_MW4 = { "mw2pack", { 'V', 'G', 'M', 'W', '2', 'P', 'K', '4' }, 1, gen4, NULL, NULL, seg_check4 };

static int mw4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    mw3 z;
    if (!mw3_open(c, &z, NULL) || !z.npacked) { mw3_free(&z); sr_seterr(err, errlen, "mw2pack: not a MechWarrior 2 database (a table of entries, packed or stored, one packed at least)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t nexact = 0, nstored = 0, ngap = 0;
    size_t first_gap = SIZE_MAX;
    sr_build *b = sr_build_new(&SP_MW4, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (sr_raw(b, c, 0, z.table_end, err, errlen) != VG_OK) goto done;
    for (size_t i = 0; i < z.ne; ++i) {
        const mw3e *e = &z.e[i];
        if (!e->packed) {
            if (e->n && sr_stored(b, c, e->at, e->n, err, errlen) != VG_OK) goto done;
            ++nstored;
            continue;
        }
        const uint64_t sn = e->n - 4;
        unsigned char *s = malloc((size_t)sn), *d = malloc((size_t)e->dn), *ops = malloc((size_t)sn);
        mwitem *it = malloc((size_t)e->dn * sizeof *it);
        size_t on = 0, ni = SIZE_MAX;
        unsigned pad = 0;
        int ok = s && d && ops && it && sr_raw(b, c, e->at, 4, err, errlen) == VG_OK && sr_rd(c, e->at + 4, s, (size_t)sn) == VG_OK;
        if (!ok && (!s || !d || !ops || !it)) sr_seterr(err, errlen, "mw2pack: out of memory");
        if (ok && mw_decode(s, (size_t)sn, d, (size_t)e->dn, ops, &on) != 0) { sr_seterr(err, errlen, "mw2pack: entry %zu does not decode to its %llu bytes", i, (unsigned long long)e->dn); ok = 0; }
        if (ok) ni = mw_items(ops, on, (size_t)e->dn, it, &pad);
        int exact = 0;
        if (ok && ni != SIZE_MAX) {
            mwpred P = { NULL, NULL };
            size_t prn = 0;
            unsigned char *pr = mw_predict(d, (size_t)e->dn, &P) == 0 ? mw_pred_record(&P, it, ni, pad, &prn) : NULL;
            free(P.pos); free(P.len);
            if (!pr) { sr_seterr(err, errlen, "mw2pack: out of memory"); ok = 0; }
            else if (prn == 2 && pr[0] == 0) {   /* no correction: LZSS.C's own stream */
                const unsigned char r1 = pr[1];
                const int chk = sr_check(b, sr_build_count(b), SR_CODED, 0, s, sn, d, e->dn, &r1, 1, err, errlen);
                if (chk < 0) ok = 0;
                else if (chk > 0) { ok = sr_put(b, SR_CODED, 0, sn, d, e->dn, &r1, 1, err, errlen) == VG_OK; exact = 1; }
            }
            free(pr);
        }
        free(s); free(d); free(ops); free(it);
        if (!ok) goto done;
        if (exact) ++nexact;
        else { if (first_gap == SIZE_MAX) first_gap = i; ++ngap; }
    }
    if (ngap) {
        sr_seterr(err, errlen, "mw2pack: %llu of %llu packed entries are not LZSS.C's own streams (the first: entry %zu); no exact encoder makes them, so version 4 refuses the file",
                  (unsigned long long)ngap, (unsigned long long)(ngap + nexact), first_gap);
        goto done;
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "mw2pack: %zu entries, %llu stored, %llu packed by LZSS.C", z.ne, (unsigned long long)nstored, (unsigned long long)nexact);
done:
    sr_build_free(b);
    mw3_free(&z);
    return rc;
}

static uint64_t mw4_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_MW4, ct, rc, err, errlen); }
static void *mw4_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP_MW4, ct, rc, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "mw2pack: an MW2PACK/4 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}
/* record_kept: SR_RAW, SR_STORED and the coded kind's one pad byte are layout */
static uint64_t mw2pack4_record_kept(const vg_reader *record) { return sr_record_kept(&SP_MW4, record, 1, NULL); }

const vg_plugin vg_plugin_mw2pack4 = {
    VG_PLUGIN_ABI, "MW2PACK", 4,
    "MechWarrior 2 and Interstate '76 packed sets and databases (DATABASE.MW2, SHELLFIX.MW2): every entry, a packed one only "
    "when Okumura's LZSS.C makes it exactly (layout MW2PACK/4); refuses what no exact encoder makes",
    mw3_recognise, mw3_list, mw4_decode, mw4_encoded_size, mw4_encoder_open, mwp_encode, mwp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mw2pack4_record_kept
};
