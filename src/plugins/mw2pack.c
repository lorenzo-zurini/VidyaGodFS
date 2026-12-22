/* mw2pack.c - the MW2PACK format plugin, version 1 (vgplugin.h): MechWarrior 2: Mercenaries' packed picture sets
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
 */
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
    if (check) {   /* (recognise and list: every stream makes its size and ends at its entry's end) */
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

static int mwp_recognise(const vg_reader *c) { mwp z; int ok = mwp_open(c, &z, 1); mwp_free(&z); return ok; }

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
    if (mw_build(rec, (size_t)s->r_n, content, (size_t)s->c_n, out, (size_t)s->n) != 0) {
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

static const sr_plugin SP_MW = { "mw2pack", { 'V', 'G', 'M', 'W', '2', 'P', 'K', '1' }, 1, gen, NULL, NULL, seg_check };

static int mwp_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    mwp z;
    if (!mwp_open(c, &z, 0)) { sr_seterr(err, errlen, "mw2pack: not a MechWarrior 2 packed set (a table of entries, each a size and an LZSS stream)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t opsum = 0;
    sr_build *b = sr_build_new(&SP_MW, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (sr_raw(b, c, 0, z.table_end, err, errlen) != VG_OK) goto done;
    for (size_t i = 0; i < z.ne; ++i) {
        const mwent *e = &z.e[i];
        unsigned char *s = malloc((size_t)e->n), *d = malloc((size_t)e->dn), *ops = malloc((size_t)e->n);
        size_t on = 0;
        int ok = s && d && ops && sr_raw(b, c, e->at - 4, 4, err, errlen) == VG_OK && sr_rd(c, e->at, s, (size_t)e->n) == VG_OK;
        if (ok && mw_decode(s, (size_t)e->n, d, (size_t)e->dn, ops, &on) != 0) { sr_seterr(err, errlen, "mw2pack: entry %zu does not decode to its %llu bytes", i, (unsigned long long)e->dn); ok = 0; }
        if (ok) {
            int chk = sr_check(b, sr_build_count(b), SR_CODED, 0, s, e->n, d, e->dn, ops, on, err, errlen);
            ok = chk > 0 && sr_put(b, SR_CODED, 0, e->n, d, e->dn, ops, on, err, errlen) == VG_OK;
            opsum += on;
        }
        free(s); free(d); free(ops);
        if (!ok) goto done;
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "mw2pack: %zu entries, ops %llu bytes", z.ne, (unsigned long long)opsum);
done:
    sr_build_free(b);
    mwp_free(&z);
    return rc;
}

static uint64_t mwp_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_MW, ct, rc, err, errlen); }
static void *mwp_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP_MW, ct, rc, err, errlen); }
static int mwp_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void mwp_encoder_close(void *e) { sr_enc_close(e); }

const vg_plugin vg_plugin_mw2pack = {
    VG_PLUGIN_ABI, "MW2PACK", 1,
    "MechWarrior 2: Mercenaries' packed picture set (SHELLFIX.MW2: a table, each entry a size and an LZSS stream): its pictures",
    mwp_recognise, mwp_list, mwp_decode, mwp_encoded_size, mwp_encoder_open, mwp_encode, mwp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
