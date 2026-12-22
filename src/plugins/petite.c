/* petite.c - the PETITE format plugin, version 1 (vgplugin.h): Windows programs packed by Ian Luck's Petite 2.x (an
 * executable compressor, not a protector: BASS_FX's bass_fx.dll in the Elf Bowling games). A coded format over
 * segrec.h: the content is every block the packer's first stage unpacks (the program's sections and Petite's second
 * stage), as the stub writes them; the record keeps the rest. It reads no side inputs.
 *
 * THE FORMAT (read from the packed file's stub, disassembled, and checked against the image the stub itself makes under
 * wine, run as a black-box oracle in scratch). The entry point is "mov eax, <the stub's address>"; the first stage walks a
 * TABLE at the stub's address plus the displacement of its "lea edx, [eax + disp32]; mov ecx, [edx]; test ecx, ecx": per
 * block 20 bytes (the compressed bytes' RVA, the decoded size, the destination RVA, a check value, the compressed length
 * in dwords), ended by an RVA of 0; a block of decoded size 0 is skipped. Each block's bytes are copied aside and decoded
 * by Petite's LZ (petlz.h: the stub's constants 50000, 5/8 offset bits, 0x3A0/0x3FA0 and 0x500/0x7D00 are checked in the
 * stub's code before a block is read). Everything else (headers, the stub, its tables, resources, padding) is the
 * record's.
 *
 * CONTENT: every block's decoded bytes, in the order their streams lie in the file. MEMBERS: "rva_<destination RVA in
 * hex>.bin" each (the program's sections as the first stage writes them; the one in the ".petite" section is Petite's
 * second stage).
 * RECORD LAYOUT PETITE/1 (segrec.h, trailer magic "VGPETIT1", no head): SR_RAW (what lies between the streams), K_PET (3:
 * a block's stream; record = u32 the ops' count, then the ops (petlz.h) as a zlib stream), or SR_KEEP when the ops do not
 * make it again; SR_RAW (the rest).
 *
 * Refused: another stub (the constants or the decoder's code differ), more than 64 blocks, streams that overlap or lie
 * outside the file's sections, a block larger than SR_MAX_SEG.
 */
#include "petlz.h"
#include "pehdr.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define WHO "petite"
#define K_PET SR_CODED
#define MAXB 64u
#define STUB_MAX 4096u

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static const unsigned char CONSTS[] = { 0x81, 0xFB, 0x50, 0xC3, 0x00, 0x00, 0x73, 0x0E, 0x6A, 0x05, 0x68, 0x60, 0xC0, 0xFF, 0xFF, 0x68, 0x60,
                                        0xFC, 0xFF, 0xFF, 0xEB, 0x0C, 0x6A, 0x08, 0x68, 0x00, 0x83, 0xFF, 0xFF, 0x68, 0x00, 0xFB, 0xFF, 0xFF };
static const unsigned char LITLOOP[] = { 0x6A, 0xFF, 0x33, 0xD2, 0x33, 0xC9, 0xA4, 0x30, 0x5F, 0xFF, 0x4B, 0x7E };

typedef struct pblk { uint64_t at, maxn, used; uint32_t size, dst; } pblk;
typedef struct pet { pblk b[MAXB]; size_t nb; } pet;

static int find_bytes(const unsigned char *h, size_t n, const unsigned char *w, size_t wn)
{
    for (size_t i = 0; i + wn <= n; ++i) if (memcmp(h + i, w, wn) == 0) return (int)i;
    return -1;
}

/* an RVA's place in the file (inside a section's raw data), with how many bytes follow there */
static int rva_file(const peh_info *pi, uint32_t rva, uint64_t *at, uint64_t *left)
{
    for (uint32_t i = 0; i < pi->nsec; ++i) {
        const peh_section *s = &pi->sec[i];
        if (rva >= s->va && rva - s->va < s->raw_n) { *at = (uint64_t)s->raw_at + (rva - s->va); *left = s->raw_n - (rva - s->va); return VG_OK; }
    }
    return VG_ERR;
}

static int blk_cmp(const void *a, const void *b)
{
    const pblk *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

/* the blocks (sorted by place): VG_OK; with decode != 0 each block's stream is decoded to find its length */
static int read_pet(const vg_reader *c, pet *T, int decode)
{
    memset(T, 0, sizeof *T);
    peh_info *pi = malloc(sizeof *pi);
    unsigned char *stub = NULL, *s = NULL, *d = NULL;
    int rc = VG_ERR;
    if (!pi || peh_read(c, pi) != VG_OK) goto out;
    unsigned char h[64], ph[24 + 96];
    if (sr_rd(c, 0, h, 64) != VG_OK) goto out;
    uint64_t pe = le32(h + 60);
    if (sr_rd(c, pe, ph, sizeof ph) != VG_OK) goto out;
    uint32_t ep = le32(ph + 24 + 16), base = le32(ph + 24 + 28);
    int petite = 0;
    for (uint32_t i = 0; i < pi->nsec; ++i) if (strcmp(pi->sec[i].name, ".petite") == 0) petite = 1;
    if (!petite) goto out;
    uint64_t at, left;
    if (rva_file(pi, ep, &at, &left) != VG_OK) goto out;
    size_t sn = left < STUB_MAX ? (size_t)left : STUB_MAX;
    if (!(stub = malloc(sn)) || sr_rd(c, at, stub, sn) != VG_OK || sn < 5 || stub[0] != 0xB8) goto out;
    uint32_t stub_va = le32(stub + 1);
    static const unsigned char LEA_TAIL[] = { 0x8B, 0x0A, 0x85, 0xC9 };
    int k = -1;
    for (size_t i = 0; i + 10 <= sn; ++i)
        if (stub[i] == 0x8D && stub[i + 1] == 0x90 && memcmp(stub + i + 6, LEA_TAIL, 4) == 0) { k = (int)i; break; }
    if (k < 0 || find_bytes(stub, sn, CONSTS, sizeof CONSTS) < 0 || find_bytes(stub, sn, LITLOOP, sizeof LITLOOP) < 0) goto out;
    if (stub_va < base) goto out;
    uint32_t tab = stub_va - base + le32(stub + k + 2);
    for (uint32_t i = 0;; ++i) {
        unsigned char e[20];
        uint64_t ta, tl;
        if (i > MAXB || rva_file(pi, tab + 20 * i, &ta, &tl) != VG_OK || tl < 20 || sr_rd(c, ta, e, 20) != VG_OK) goto out;
        uint32_t src = le32(e);
        if (!src) break;
        uint32_t size = le32(e + 4), dst = le32(e + 8), cnt = le32(e + 16);
        if (!size) continue;
        if (T->nb == MAXB || size > SR_MAX_SEG) goto out;
        pblk *b = &T->b[T->nb];
        if (rva_file(pi, src, &b->at, &left) != VG_OK) goto out;
        b->maxn = (uint64_t)cnt * 4 < left ? (uint64_t)cnt * 4 : left;
        b->size = size; b->dst = dst;
        T->nb++;
    }
    if (!T->nb) goto out;
    qsort(T->b, T->nb, sizeof T->b[0], blk_cmp);
    if (decode) {
        for (size_t i = 0; i < T->nb; ++i) {
            pblk *b = &T->b[i];
            free(s); free(d);
            s = malloc(b->maxn ? (size_t)b->maxn : 1); d = malloc(b->size);
            size_t used;
            if (!s || !d || sr_rd(c, b->at, s, (size_t)b->maxn) != VG_OK || petlz_decode(s, (size_t)b->maxn, d, b->size, &used, NULL, NULL) != 0) goto out;
            b->used = used;
            if (i && T->b[i - 1].at + T->b[i - 1].used > b->at) goto out;
        }
    }
    rc = VG_OK;
out:
    free(pi); free(stub); free(s); free(d);
    return rc;
}

/* ---- the generator ----------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_PET || s->r_n < 4 || s->c_n == 0) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    uint32_t on = le32(rec);
    unsigned char *ops = malloc(on ? on : 1);
    uLongf got = on;
    int ok = ops && on <= s->n && (on == 0 || (uncompress(ops, &got, rec + 4, (uLong)(s->r_n - 4)) == Z_OK && got == on)) &&
             petlz_rebuild(ops, on, content, (size_t)s->c_n, out, (size_t)s->n) == 0;
    free(ops);
    if (!ok) { sr_seterr(err, errlen, WHO ": a block's stream is not made again"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'P', 'E', 'T', 'I', 'T', '1' }, 1, gen, NULL, NULL, g_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int petite_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    pet T;
    if (read_pet(c, &T, 1) != VG_OK) { sr_seterr(err, errlen, WHO ": not a Petite 2 program this version reads"); return VG_ERR; }
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    unsigned char *s = NULL, *d = NULL, *ops = NULL, *z = NULL;
    if (!b) goto out;
    uint64_t pos = 0;
    for (size_t i = 0; i < T.nb; ++i) {
        const pblk *k = &T.b[i];
        if (k->at > pos && sr_raw(b, c, pos, k->at - pos, err, errlen) != VG_OK) goto out;
        free(s); free(d); free(ops); free(z); z = NULL;
        s = malloc((size_t)k->maxn); d = malloc(k->size); ops = malloc((size_t)k->maxn);
        size_t used, on;
        if (!s || !d || !ops || sr_rd(c, k->at, s, (size_t)k->maxn) != VG_OK || petlz_decode(s, (size_t)k->maxn, d, k->size, &used, ops, &on) != 0 || used != k->used) {
            sr_seterr(err, errlen, WHO ": a block does not decode"); goto out;
        }
        uLongf zn = compressBound((uLong)on);
        if (!(z = malloc(4 + zn))) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
        z[0] = (unsigned char)on; z[1] = (unsigned char)(on >> 8); z[2] = (unsigned char)(on >> 16); z[3] = (unsigned char)(on >> 24);
        if (compress2(z + 4, &zn, ops, (uLong)on, 9) != Z_OK) { sr_seterr(err, errlen, WHO ": zlib"); goto out; }
        int r = sr_check(b, sr_build_count(b), K_PET, 0, s, used, d, k->size, z, 4 + zn, err, errlen);
        if (r < 0) goto out;
        if (r) { if (sr_put(b, K_PET, 0, used, d, k->size, z, 4 + zn, err, errlen) != VG_OK) goto out; }
        else if (sr_keep(b, s, used, d, k->size, err, errlen) != VG_OK) goto out;
        pos = k->at + used;
    }
    if (pos < c->size && sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto out;
    rc = sr_finish(b, c->size, err, errlen);
out:
    sr_build_free(b);
    free(s); free(d); free(ops); free(z);
    return rc;
}

static int petite_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pet T;
    if (read_pet(c, &T, 0) != VG_OK) { sr_seterr(err, errlen, WHO ": not a Petite 2 program this version reads"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    int rc = VG_OK;
    uint64_t cat = 0;
    for (size_t i = 0; i < T.nb && rc == VG_OK; ++i) {
        char nm[32];
        int k = snprintf(nm, sizeof nm, "rva_%08x.bin", (unsigned)T.b[i].dst);
        rc = sr_list_add(l, (const unsigned char *)nm, (size_t)k, cat, T.b[i].size, err, errlen);
        cat += T.b[i].size;
    }
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int petite_recognise(const vg_reader *c)
{
    pet T;
    return read_pet(c, &T, 0) == VG_OK;
}

static uint64_t petite_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *petite_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int petite_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void petite_encoder_close(void *e) { sr_enc_close(e); }

const vg_plugin vg_plugin_petite = {
    VG_PLUGIN_ABI, "PETITE", 1,
    "Windows programs packed by Petite 2.x (an executable compressor): every block its first stage unpacks, made again "
    "from Petite's LZ ops",
    petite_recognise, petite_list, petite_decode, petite_encoded_size, petite_encoder_open, petite_encode, petite_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
