/* eatpk.c - the EATPK format plugin, version 1 (vgplugin.h; versions 2 to 4 below): the compressed texture packs of EA Black Box's bChunk
 * files (Need for Speed Underground 2 and Most Wanted: CARS/<car>/TEXTURES.BIN and VINYLS.BIN). Listed only: every
 * texture's compressed block is one range of the file, kept as ITS OWN UNIT ("<hash>.huff" or "<hash>.jdlz") until a
 * later version decodes EA's HUFF and JDLZ codecs. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from the games' 47 files: bChunks, each a 32-bit id and a 32-bit size and that
 * many bytes; an id with its top bit set holds chunks. A TEXTURE PACK is chunk 0xB3300000, holding 0xB3310000 (the
 * pack's header: 0x33310001, its version (32-bit) then its name (NUL-ended, in 28 bytes); 0x33310002, a 64-bit entry per
 * texture; 0x33310003, the BLOCK TABLE: 24 bytes per texture, its hash, its block's offset from the pack chunk's
 * start, the block's size, the texture's decoded size and two more 32-bit fields) and 0xB3320000 (the data: 0x33320002
 * holds the blocks). A block begins "HUFF" (EA's Huffman codec, 10,631 blocks in the games' files) or "JDLZ" (EA's
 * JDLZ LZ codec, 532 blocks), with the decoded size after its 4-byte tag.
 * MEMBERS: per pack, "<pack name>/<hash, 8 hex digits>.huff" or ".jdlz" (".bin" for a block of another tag), its range
 * the block's (a later hash of the same pack gets "~2"). Everything else (headers, padding) stays the file's.
 * Recognised: chunks that walk to the file's end exactly, the first a texture pack whose block table reads and whose
 * blocks lie inside its data chunk.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "eatpk"
#define TPK_TABLE_MAX (16u << 20)
#define TPK_DEPTH 8

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct acc {
    vgarc_entry *e;
    size_t n, cap;
    char *nm;
    size_t nmn, nmcap;
    unsigned packs;
} acc;

static int add(acc *A, const char *path, size_t pl, uint64_t at, uint64_t n)
{
    if (A->n == A->cap) {
        size_t c = A->cap ? A->cap * 2 : 256;
        vgarc_entry *q = realloc(A->e, c * sizeof *q);
        if (!q) return VG_ERR;
        A->e = q;
        A->cap = c;
    }
    if (A->nmn + pl > A->nmcap) {
        size_t c = A->nmcap ? A->nmcap * 2 : 65536;
        while (c < A->nmn + pl) c *= 2;
        char *q = realloc(A->nm, c);
        if (!q) return VG_ERR;
        A->nm = q;
        A->nmcap = c;
    }
    memcpy(A->nm + A->nmn, path, pl);
    memset(&A->e[A->n], 0, sizeof A->e[A->n]);
    A->e[A->n].name = (const unsigned char *)(uintptr_t)A->nmn;
    A->e[A->n].name_n = pl;
    A->e[A->n].at = n ? at : 0;
    A->e[A->n].n = n;
    A->nmn += pl;
    return ++A->n > VG_MAX_MEMBERS ? VG_ERR : VG_OK;
}

/* the child chunk `id` of [a, b) (its data's start and size), searching one level */
static int child(const vg_reader *c, uint64_t a, uint64_t b, uint32_t id, uint64_t *at, uint64_t *n)
{
    unsigned char h[8];
    while (b - a >= 8) {
        if (rd(c, a, h, 8) != VG_OK) return 0;
        const uint64_t sz = le32(h + 4);
        if (sz > b - a - 8) return 0;
        if (le32(h) == id) { *at = a + 8; *n = sz; return 1; }
        a += 8 + sz;
    }
    return 0;
}

static int pack(const vg_reader *c, uint64_t start, uint64_t a, uint64_t b, acc *A, char *err, size_t errlen)
{
    uint64_t hat, hn, dat, dn, nat, nn, tat, tn, d2at, d2n;
    if (!child(c, a, b, 0xB3310000u, &hat, &hn) || !child(c, a, b, 0xB3320000u, &dat, &dn) ||
        !child(c, hat, hat + hn, 0x33310003u, &tat, &tn) || !child(c, dat, dat + dn, 0x33320002u, &d2at, &d2n)) {
        seterr(err, errlen, WHO ": a texture pack without its header, block table or data");
        return VG_ERR;
    }
    char name[29] = "pack";
    unsigned char nb[32];
    if (child(c, hat, hat + hn, 0x33310001u, &nat, &nn) && nn >= 32 && rd(c, nat, nb, 32) == VG_OK) {
        size_t k = 0;
        while (k < 28 && nb[4 + k] >= 0x20 && nb[4 + k] < 0x7F && nb[4 + k] != '/' && nb[4 + k] != '\\') { name[k] = (char)nb[4 + k]; ++k; }
        name[k] = 0;
        if (!k) strcpy(name, "pack");
    }
    if (A->packs++) { size_t l = strlen(name); snprintf(name + (l > 20 ? 20 : l), 9, "~%u", A->packs); }
    if (tn % 24 || tn > TPK_TABLE_MAX) { seterr(err, errlen, WHO ": a block table of %llu bytes (24 a texture)", (unsigned long long)tn); return VG_ERR; }
    unsigned char *t = malloc(tn ? (size_t)tn : 1);
    if (!t || rd(c, tat, t, (size_t)tn) != VG_OK) { free(t); seterr(err, errlen, WHO ": the block table does not read"); return VG_ERR; }
    int rc = VG_OK;
    for (size_t i = 0; i < tn / 24 && rc == VG_OK; ++i) {
        const unsigned char *e = t + 24 * i;
        const uint64_t at = start + le32(e + 4), n = le32(e + 8);
        if (at < d2at || n > d2at + d2n - at || at > d2at + d2n) { seterr(err, errlen, WHO ": texture %zu's block lies outside the pack's data", i); rc = VG_ERR; break; }
        unsigned char tag[4] = { 0, 0, 0, 0 };
        if (n >= 4 && rd(c, at, tag, 4) != VG_OK) { rc = VG_ERR; break; }
        const char *ext = !memcmp(tag, "HUFF", 4) ? "huff" : !memcmp(tag, "JDLZ", 4) ? "jdlz" : "bin";
        char path[64];
        const int pl = snprintf(path, sizeof path, "%s/%08x.%s", name, le32(e), ext);
        if (add(A, path, (size_t)pl, at, n) != VG_OK) { seterr(err, errlen, WHO ": out of memory, or too many blocks"); rc = VG_ERR; }
    }
    free(t);
    return rc;
}

static int walk(const vg_reader *c, uint64_t a, uint64_t b, int depth, acc *A, char *err, size_t errlen)
{
    unsigned char h[8];
    while (a < b) {
        if (b - a < 8 || rd(c, a, h, 8) != VG_OK) { seterr(err, errlen, WHO ": a chunk's header runs past its parent"); return VG_ERR; }
        const uint32_t id = le32(h);
        const uint64_t sz = le32(h + 4);
        if (sz > b - a - 8) { seterr(err, errlen, WHO ": a chunk runs past its parent"); return VG_ERR; }
        if (id == 0xB3300000u) {
            if (pack(c, a, a + 8, a + 8 + sz, A, err, errlen) != VG_OK) return VG_ERR;
        } else if ((id & 0x80000000u) && depth < TPK_DEPTH) {
            if (walk(c, a + 8, a + 8 + sz, depth + 1, A, err, errlen) != VG_OK) return VG_ERR;
        }
        a += 8 + sz;
    }
    return VG_OK;
}

static int parse(const vg_reader *c, acc *A, char *err, size_t errlen)
{
    memset(A, 0, sizeof *A);
    unsigned char h[4];
    if (c->size < 8 || rd(c, 0, h, 4) != VG_OK || le32(h) != 0xB3300000u) { seterr(err, errlen, WHO ": not a bChunk file starting with a texture pack"); return VG_ERR; }
    if (walk(c, 0, c->size, 0, A, err, errlen) != VG_OK) {
        free(A->e);
        free(A->nm);
        return VG_ERR;
    }
    for (size_t i = 0; i < A->n; ++i) A->e[i].name = (const unsigned char *)A->nm + (uintptr_t)A->e[i].name;
    return VG_OK;
}

static int tpk_recognise(const vg_reader *c)
{
    acc A;
    if (parse(c, &A, NULL, 0) != VG_OK) return 0;
    free(A.e);
    free(A.nm);
    return 1;
}
static int tpk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    acc A;
    if (parse(c, &A, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgarc_emit(A.e, A.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(A.e);
    free(A.nm);
    return rc;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t tpk2_record_kept(const vg_reader *record);
static uint64_t tpk3_record_kept(const vg_reader *record);
static uint64_t ealzc_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_eatpk = {
    VG_PLUGIN_ABI, "EATPK", 1,
    "EA bChunk texture pack (NFS Underground 2 / Most Wanted TEXTURES.BIN, VINYLS.BIN): each texture's HUFF or JDLZ block a unit",
    tpk_recognise, tpk_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- EATPK 2: the blocks decoded ------------------------------------------------------------------------------------
 *
 * Version 2 lists every texture as "<pack>/<hash>" (8 hex digits), its bytes its block decoded: a HUFF block ("HUFF",
 * 01 10 00 00, the decoded and the stream's sizes, then a 0x30FB stream) or a JDLZ block, both made again exactly by
 * eacodec.h (HUFF from the table's lengths and the few tokens its encoder chose otherwise; JDLZ from its ops). Over the
 * shared engine xseg.h; a block that does not decode, or does not come back, is kept RAW. A block of another tag is
 * stored as it is. RECORD LAYOUT EATPK/2 = XSEG/1 with magic "VGEATPK2": the gaps are everything outside the blocks; a
 * HUFF block's parameters are its 16-byte header and eacodec's description, a JDLZ block's its ops. Version 1 stays.
 */
#include "eacodec.h"
#include "xseg.h"

static const char MAGIC2[8] = { 'V', 'G', 'E', 'A', 'T', 'P', 'K', '2' };
#define TPK_BLOCK_MAX (64u << 20)

static int h_decode(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn)
{
    (void)ctx;
    if (n < 16 || memcmp(src, "HUFF", 4) != 0 || le32(src + 8) != dn) return VG_ERR;
    unsigned char *d = NULL;
    size_t dl = 0;
    if (eahuff_decode(src + 16, (size_t)n - 16, dec, (size_t)dn, &d, &dl) != 0) return VG_ERR;
    *par = malloc(16 + dl);
    if (!*par) { free(d); return VG_ERR; }
    memcpy(*par, src, 16);
    memcpy(*par + 16, d, dl);
    *pn = 16 + dl;
    free(d);
    return VG_OK;
}
static int h_make(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n)
{
    (void)ctx;
    if (pn < 16 || n < 16) return VG_ERR;
    memcpy(out, par, 16);
    return eahuff_make(dec, (size_t)dn, par + 16, pn - 16, out + 16, (size_t)n - 16) == 0 ? VG_OK : VG_ERR;
}
static int j_decode(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn)
{
    (void)ctx;
    return eajdlz_decode(src, (size_t)n, dec, (size_t)dn, par, pn) == 0 ? VG_OK : VG_ERR;
}
static int j_make(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n)
{
    (void)ctx;
    return eajdlz_make(dec, (size_t)dn, par, pn, out, (size_t)n) == 0 ? VG_OK : VG_ERR;
}
static const xs_codec CODECS2[3] = { { NULL, NULL }, { h_decode, h_make }, { j_decode, j_make } };

static int pack2(const vg_reader *c, uint64_t start, uint64_t a, uint64_t b, unsigned *packs, xs_parse *P, char *err, size_t errlen)
{
    uint64_t hat, hn, dat, dn, nat, nn, tat, tn, d2at, d2n;
    if (!child(c, a, b, 0xB3310000u, &hat, &hn) || !child(c, a, b, 0xB3320000u, &dat, &dn) ||
        !child(c, hat, hat + hn, 0x33310003u, &tat, &tn) || !child(c, dat, dat + dn, 0x33320002u, &d2at, &d2n)) {
        seterr(err, errlen, WHO ": a texture pack without its header, block table or data");
        return VG_ERR;
    }
    char name[29] = "pack";
    unsigned char nb[32];
    if (child(c, hat, hat + hn, 0x33310001u, &nat, &nn) && nn >= 32 && rd(c, nat, nb, 32) == VG_OK) {
        size_t k = 0;
        while (k < 28 && nb[4 + k] >= 0x20 && nb[4 + k] < 0x7F && nb[4 + k] != '/' && nb[4 + k] != '\\') { name[k] = (char)nb[4 + k]; ++k; }
        name[k] = 0;
        if (!k) strcpy(name, "pack");
    }
    if ((*packs)++) { size_t l = strlen(name); snprintf(name + (l > 20 ? 20 : l), 9, "~%u", *packs); }
    if (tn % 24 || tn > TPK_TABLE_MAX) { seterr(err, errlen, WHO ": a block table of %llu bytes (24 a texture)", (unsigned long long)tn); return VG_ERR; }
    unsigned char *t = malloc(tn ? (size_t)tn : 1);
    if (!t || rd(c, tat, t, (size_t)tn) != VG_OK) { free(t); seterr(err, errlen, WHO ": the block table does not read"); return VG_ERR; }
    int rc = VG_OK;
    for (size_t i = 0; i < tn / 24 && rc == VG_OK; ++i) {
        const unsigned char *e = t + 24 * i;
        const uint64_t at = start + le32(e + 4), n = le32(e + 8);
        if (at < d2at || n > d2at + d2n - at || at > d2at + d2n) { seterr(err, errlen, WHO ": texture %zu's block lies outside the pack's data", i); rc = VG_ERR; break; }
        unsigned char h[12] = { 0 };
        if (n >= 12 && rd(c, at, h, 12) != VG_OK) { rc = VG_ERR; break; }
        uint32_t kind = 0;
        uint64_t dec = n;
        if (n >= 16 && !memcmp(h, "HUFF", 4) && le32(h + 8) <= TPK_BLOCK_MAX) { kind = 1; dec = le32(h + 8); }
        else if (n >= 16 && !memcmp(h, "JDLZ", 4) && le32(h + 8) <= TPK_BLOCK_MAX) { kind = 2; dec = le32(h + 8); }
        char path[64];
        const int pl = snprintf(path, sizeof path, "%s/%08x", name, le32(e));
        xs_add(P, path, (size_t)pl, at, n, dec, kind);
    }
    free(t);
    return rc;
}

static int walk2(const vg_reader *c, uint64_t a, uint64_t b, int depth, unsigned *packs, xs_parse *P, char *err, size_t errlen)
{
    unsigned char h[8];
    while (a < b) {
        if (b - a < 8 || rd(c, a, h, 8) != VG_OK) { seterr(err, errlen, WHO ": a chunk's header runs past its parent"); return VG_ERR; }
        const uint32_t id = le32(h);
        const uint64_t sz = le32(h + 4);
        if (sz > b - a - 8) { seterr(err, errlen, WHO ": a chunk runs past its parent"); return VG_ERR; }
        if (id == 0xB3300000u) {
            if (pack2(c, a, a + 8, a + 8 + sz, packs, P, err, errlen) != VG_OK) return VG_ERR;
        } else if ((id & 0x80000000u) && depth < TPK_DEPTH) {
            if (walk2(c, a + 8, a + 8 + sz, depth + 1, packs, P, err, errlen) != VG_OK) return VG_ERR;
        }
        a += 8 + sz;
    }
    return VG_OK;
}

static int parse2(const vg_reader *c, xs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[4];
    unsigned packs = 0;
    if (c->size < 8 || rd(c, 0, h, 4) != VG_OK || le32(h) != 0xB3300000u) { seterr(err, errlen, WHO ": not a bChunk file starting with a texture pack"); return VG_ERR; }
    if (walk2(c, 0, c->size, 0, &packs, P, err, errlen) != VG_OK || P->oom) {
        if (P->oom) seterr(err, errlen, WHO ": out of memory");
        xs_parse_free(P);
        return VG_ERR;
    }
    return VG_OK;
}

static int tpk2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xs_parse P;
    if (parse2(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_list(&P, c->size, 0, WHO, fn, user, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static int tpk2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xs_parse P;
    if (parse2(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_decode(c, &P, MAGIC2, WHO, CODECS2, 3, NULL, content, record, NULL, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static uint64_t tpk2_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return xs_encoded_size(MAGIC2, WHO, c, r, e, el); }
static void *tpk2_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    return xs_encoder_open(MAGIC2, WHO, CODECS2, 3, NULL, NULL, c, r, e, el);
}

const vg_plugin vg_plugin_eatpk2 = {
    VG_PLUGIN_ABI, "EATPK", 2,
    "EA bChunk texture pack (NFS Underground 2 / Most Wanted): every texture's HUFF or JDLZ block decoded and made again exactly",
    tpk_recognise, tpk2_list, tpk2_decode, tpk2_encoded_size, tpk2_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = tpk2_record_kept
};

/* ---- EATPK 3: the blocks made again by EA's own encoders -----------------------------------------------------------
 *
 * Version 3 lists and decodes as version 2 does. A block that EA's own encoder makes again (eacodec.h's eahuff_ea and
 * eajdlz_ea, read from Most Wanted's compressor) needs nothing but a mode byte; any other falls back to version 2's
 * parameters. RECORD LAYOUT EATPK/3 = XSEG/1 with magic "VGEATPK3": a HUFF block's parameters are 0 (the block is
 * "HUFF", 01 10 00 00, the decoded size, the stream's size, then EA's stream for the decoded bytes) or 1 and version 2's
 * (the 16-byte header and the description); a JDLZ block's are 0 and the one byte EA's encoder wrote past the source
 * (its last literal, which the decoder never reaches), or 1 and version 2's ops. Versions 1 and 2 stay. */

static const char MAGIC3[8] = { 'V', 'G', 'E', 'A', 'T', 'P', 'K', '3' };

/* the fallback's parameters behind a 1 */
static int behind1(unsigned char **par, size_t *pn)
{
    unsigned char *q = malloc(*pn + 1);
    if (!q) { free(*par); *par = NULL; return VG_ERR; }
    q[0] = 1;
    memcpy(q + 1, *par, *pn);
    free(*par);
    *par = q;
    *pn += 1;
    return VG_OK;
}
static int h3_exact(const unsigned char *dec, uint64_t dn, unsigned char *out, uint64_t n)
{
    if (n < 16 || dn > TPK_BLOCK_MAX) return 0;
    const uint64_t sn = n - 16;
    memcpy(out, "HUFF\x01\x10\0\0", 8);
    for (int i = 0; i < 4; ++i) { out[8 + i] = (unsigned char)(dn >> (8 * i)); out[12 + i] = (unsigned char)(sn >> (8 * i)); }
    return eahuff_ea(dec, (size_t)dn, out + 16, (size_t)sn) == (long)sn;
}
static int h3_decode(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn)
{
    if (h_decode(ctx, src, n, dec, dn, par, pn) != VG_OK) return VG_ERR;
    unsigned char *t = malloc((size_t)n);
    const int ok = t && h3_exact(dec, dn, t, n) && !memcmp(t, src, (size_t)n);
    free(t);
    if (ok) { free(*par); *par = malloc(1); if (!*par) return VG_ERR; (*par)[0] = 0; *pn = 1; return VG_OK; }
    return behind1(par, pn);
}
static int h3_make(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n)
{
    if (pn < 1) return VG_ERR;
    if (par[0] == 0) return pn == 1 && h3_exact(dec, dn, out, n) ? VG_OK : VG_ERR;
    return par[0] == 1 ? h_make(ctx, dec, dn, par + 1, pn - 1, out, n) : VG_ERR;
}
static int j3_exact(const unsigned char *dec, uint64_t dn, unsigned extra, unsigned char *out, uint64_t n)
{
    return dn <= TPK_BLOCK_MAX && eajdlz_ea(dec, (size_t)dn, extra, out, (size_t)n) == (long)n;
}
static int j3_decode(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn)
{
    if (j_decode(ctx, src, n, dec, dn, par, pn) != VG_OK) return VG_ERR;
    unsigned char *t = malloc((size_t)n + 1);
    int extra = -1;
    if (t && j3_exact(dec, dn, 0, t, n)) {
        size_t nd = 0, at = 0;
        for (size_t i = 0; i < n; ++i) if (t[i] != src[i]) { ++nd; at = i; }
        if (nd == 0) extra = 0;
        else if (nd == 1 && j3_exact(dec, dn, src[at], t, n) && !memcmp(t, src, (size_t)n)) extra = src[at];
    }
    free(t);
    if (extra >= 0) { free(*par); *par = malloc(2); if (!*par) return VG_ERR; (*par)[0] = 0; (*par)[1] = (unsigned char)extra; *pn = 2; return VG_OK; }
    return behind1(par, pn);
}
static int j3_make(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n)
{
    if (pn < 1) return VG_ERR;
    if (par[0] == 0) return pn == 2 && j3_exact(dec, dn, par[1], out, n) ? VG_OK : VG_ERR;
    return par[0] == 1 ? j_make(ctx, dec, dn, par + 1, pn - 1, out, n) : VG_ERR;
}
static const xs_codec CODECS3[3] = { { NULL, NULL }, { h3_decode, h3_make }, { j3_decode, j3_make } };

static int tpk3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xs_parse P;
    if (parse2(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_decode(c, &P, MAGIC3, WHO, CODECS3, 3, NULL, content, record, NULL, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static uint64_t tpk3_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return xs_encoded_size(MAGIC3, WHO, c, r, e, el); }
static void *tpk3_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    return xs_encoder_open(MAGIC3, WHO, CODECS3, 3, NULL, NULL, c, r, e, el);
}

const vg_plugin vg_plugin_eatpk3 = {
    VG_PLUGIN_ABI, "EATPK", 3,
    "EA bChunk texture pack (NFS Underground 2 / Most Wanted): every texture's HUFF or JDLZ block decoded, made again by EA's own encoders",
    tpk_recognise, tpk2_list, tpk3_decode, tpk3_encoded_size, tpk3_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = tpk3_record_kept
};

/* ---- EATPK 4: uncompressed texture packs, and texture packs inside other bChunk files (arc-src3, 12-24) ---------------
 *
 * Version 4 takes every file version 3 takes, listed and decoded exactly as version 3 does, and three more kinds:
 *   - Underground's COMPRESSED packs (its cars' VINYLS.BIN and TEXTURES.BIN, FrontEnd's TSELECT.BIN and
 *     MAGAZINE_TEXTURES.BIN, Global/DYNTEX.BIN): the block table (0x33310003) has 20-byte entries (its hash, the block's
 *     offset from the pack's start, its size, two words) where Underground 2's have 24; told apart by the texture count
 *     (0x33310002 holds 8 bytes a texture): a table of exactly 20 bytes a texture is Underground's. Its blocks are JDLZ
 *     (or HUFF), decoded and made again as version 3 does a pack's blocks; names as version 2's.
 *   - UNCOMPRESSED texture packs (NFS Underground's Tracks/TEX*TRACK.BIN and the packs in its stream bundles,
 *     Underground 2's FRONTEND/ENVMAPS/Showroom.bin): the pack's header holds no block table (0x33310003) but texture
 *     entries (0x33310004), 124 bytes a texture: 12 bytes, its name (24 bytes, NUL-padded), its hash (+36), a class hash,
 *     a word, the offset of its pixels (+48) from the DATA BASE, a word, their size (+56), then its dimensions and
 *     format. The data base is the start of the pack's 0x33320002 data rounded up to a multiple of 128 in the file (the
 *     bytes before it are 0x11 padding). Every texture is one STORED piece, "<pack>/<hash, 8 hex digits>" as version 2
 *     names them, in table order, which must be offset order (no two overlapping, all inside the data).
 *   - BUNDLES: bChunk files that do not begin with a texture pack (the .BUN files of the three games' GLOBAL, NIS and
 *     TRACKS folders): chunks that walk to the file's end exactly, holding at least one texture pack at any depth (8
 *     levels). The packs' textures are the members; the bundle's models, scenery, animations and the rest stay in the
 *     record, as ruling 3 of 12-22 keeps level data plain. A bChunk file with no texture pack (a car's GEOMETRY.BIN) is
 *     not this format's.
 * RECORD LAYOUT: EATPK/3 unchanged (XSEG/1 with magic "VGEATPK3"; an uncompressed texture is a stored piece, which
 * XSEG/1 already writes), so the EATPK/3 capability closes version 4's records. Versions 1 to 3 stay. */

#define TPK_RAW_ENTRY 124u

static int pack4(const vg_reader *c, uint64_t start, uint64_t a, uint64_t b, unsigned *packs, xs_parse *P, char *err, size_t errlen)
{
    uint64_t hat, hn, dat, dn, nat, nn, tat, tn, d2at, d2n;
    if (!child(c, a, b, 0xB3310000u, &hat, &hn) || !child(c, a, b, 0xB3320000u, &dat, &dn) ||
        !child(c, dat, dat + dn, 0x33320002u, &d2at, &d2n)) {
        seterr(err, errlen, WHO ": a texture pack without its header or data");
        return VG_ERR;
    }
    unsigned es = TPK_RAW_ENTRY;   /* 124: uncompressed entries; 24 or 20: a block table */
    if (child(c, hat, hat + hn, 0x33310003u, &tat, &tn)) {
        uint64_t iat, in;   /* Underground's table has 20-byte entries: told apart by the texture count (0x33310002, 8 bytes each) */
        if (!(child(c, hat, hat + hn, 0x33310002u, &iat, &in) && in && in % 8 == 0 && tn == in / 8 * 20))
            return pack2(c, start, a, b, packs, P, err, errlen);
        es = 20;
    } else if (!child(c, hat, hat + hn, 0x33310004u, &tat, &tn)) {
        seterr(err, errlen, WHO ": a texture pack with neither a block table nor texture entries");
        return VG_ERR;
    }
    char name[29] = "pack";
    unsigned char nb[32];
    if (child(c, hat, hat + hn, 0x33310001u, &nat, &nn) && nn >= 32 && rd(c, nat, nb, 32) == VG_OK) {
        size_t k = 0;
        while (k < 28 && nb[4 + k] >= 0x20 && nb[4 + k] < 0x7F && nb[4 + k] != '/' && nb[4 + k] != '\\') { name[k] = (char)nb[4 + k]; ++k; }
        name[k] = 0;
        if (!k) strcpy(name, "pack");
    }
    if ((*packs)++) { size_t l = strlen(name); snprintf(name + (l > 20 ? 20 : l), 9, "~%u", *packs); }
    if (tn % es || tn > TPK_TABLE_MAX) { seterr(err, errlen, WHO ": texture entries of %llu bytes (%u a texture)", (unsigned long long)tn, es); return VG_ERR; }
    if (es == 20) {   /* Underground's block table: hash, block offset from the pack's start, block size, two words */
        unsigned char *t = malloc(tn ? (size_t)tn : 1);
        if (!t || rd(c, tat, t, (size_t)tn) != VG_OK) { free(t); seterr(err, errlen, WHO ": the block table does not read"); return VG_ERR; }
        int rc = VG_OK;
        for (size_t i = 0; i < tn / 20 && rc == VG_OK; ++i) {
            const unsigned char *e = t + 20 * i;
            const uint64_t at = start + le32(e + 4), n = le32(e + 8);
            if (at < d2at || n > d2at + d2n - at || at > d2at + d2n) { seterr(err, errlen, WHO ": texture %zu's block lies outside the pack's data", i); rc = VG_ERR; break; }
            unsigned char h[12] = { 0 };
            if (n >= 12 && rd(c, at, h, 12) != VG_OK) { rc = VG_ERR; break; }
            uint32_t kind = 0;
            uint64_t dec = n;
            if (n >= 16 && !memcmp(h, "HUFF", 4) && le32(h + 8) <= TPK_BLOCK_MAX) { kind = 1; dec = le32(h + 8); }
            else if (n >= 16 && !memcmp(h, "JDLZ", 4) && le32(h + 8) <= TPK_BLOCK_MAX) { kind = 2; dec = le32(h + 8); }
            char path[64];
            const int pl = snprintf(path, sizeof path, "%s/%08x", name, le32(e));
            xs_add(P, path, (size_t)pl, at, n, dec, kind);
        }
        free(t);
        return rc;
    }
    const uint64_t base = (d2at + 127) / 128 * 128, end = d2at + d2n;
    if (base > end) { seterr(err, errlen, WHO ": a texture pack's data ends before its base"); return VG_ERR; }
    unsigned char *t = malloc(tn ? (size_t)tn : 1);
    if (!t || rd(c, tat, t, (size_t)tn) != VG_OK) { free(t); seterr(err, errlen, WHO ": the texture entries do not read"); return VG_ERR; }
    int rc = VG_OK;
    uint64_t pos = base;
    for (size_t i = 0; i < tn / TPK_RAW_ENTRY && rc == VG_OK; ++i) {
        const unsigned char *e = t + TPK_RAW_ENTRY * i;
        const uint64_t at = base + le32(e + 48), n = le32(e + 56);
        if (at < pos || at > end || n > end - at) {
            seterr(err, errlen, WHO ": texture %zu's pixels lie outside the pack's data or before the texture before it", i);
            rc = VG_ERR;
            break;
        }
        char path[64];
        const int pl = snprintf(path, sizeof path, "%s/%08x", name, le32(e + 36));
        xs_add(P, path, (size_t)pl, at, n, n, 0);
        if (n) pos = at + n;
    }
    free(t);
    return rc;
}

/* RECOGNISE ONLY: a run of more than TPK_EMPTY_RUN empty chunks (8 bytes each: an id and a size of 0) is refused. No real
 * bundle has one, and without the bound a file of zeros walks as millions of empty chunks to its end (the memory guard's
 * containers of zeros, 12-24). Listing and decoding walk as before. */
#define TPK_EMPTY_RUN 64u

static int walk4(const vg_reader *c, uint64_t a, uint64_t b, int depth, unsigned *packs, unsigned *empty, xs_parse *P, char *err, size_t errlen)
{
    unsigned char h[8];
    while (a < b) {
        if (b - a < 8 || rd(c, a, h, 8) != VG_OK) { seterr(err, errlen, WHO ": a chunk's header runs past its parent"); return VG_ERR; }
        const uint32_t id = le32(h);
        const uint64_t sz = le32(h + 4);
        if (sz > b - a - 8) { seterr(err, errlen, WHO ": a chunk runs past its parent"); return VG_ERR; }
        if (empty) {
            if (sz) *empty = 0;
            else if (++*empty > TPK_EMPTY_RUN) { seterr(err, errlen, WHO ": a run of empty chunks"); return VG_ERR; }
        }
        if (id == 0xB3300000u) {
            if (pack4(c, a, a + 8, a + 8 + sz, packs, P, err, errlen) != VG_OK) return VG_ERR;
        } else if ((id & 0x80000000u) && depth < TPK_DEPTH) {
            if (walk4(c, a + 8, a + 8 + sz, depth + 1, packs, empty, P, err, errlen) != VG_OK) return VG_ERR;
        }
        a += 8 + sz;
    }
    return VG_OK;
}

static int parse4(const vg_reader *c, int recognising, xs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned packs = 0, empty = 0;
    if (c->size < 8) { seterr(err, errlen, WHO ": not a bChunk file"); return VG_ERR; }
    if (walk4(c, 0, c->size, 0, &packs, recognising ? &empty : NULL, P, err, errlen) != VG_OK || P->oom || packs == 0) {
        if (P->oom) seterr(err, errlen, WHO ": out of memory");
        else if (!packs && err && !err[0]) seterr(err, errlen, WHO ": a bChunk file without a texture pack");
        xs_parse_free(P);
        return VG_ERR;
    }
    return VG_OK;
}

static int tpk4_recognise(const vg_reader *c)
{
    xs_parse P;
    char e[8] = "";
    if (parse4(c, 1, &P, e, sizeof e) != VG_OK) return 0;
    xs_parse_free(&P);
    return 1;
}
static int tpk4_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xs_parse P;
    if (err && errlen) err[0] = 0;
    if (parse4(c, 0, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_list(&P, c->size, 0, WHO, fn, user, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static int tpk4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xs_parse P;
    if (err && errlen) err[0] = 0;
    if (parse4(c, 0, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_decode(c, &P, MAGIC3, WHO, CODECS3, 3, NULL, content, record, NULL, err, errlen);
    xs_parse_free(&P);
    return rc;
}

const vg_plugin vg_plugin_eatpk4 = {
    VG_PLUGIN_ABI, "EATPK", 4,
    "EA bChunk texture packs (NFS Underground, Underground 2, Most Wanted), compressed or not, alone or inside bundles: every "
    "texture listed, HUFF and JDLZ blocks decoded and made again by EA's own encoders",
    tpk4_recognise, tpk4_list, tpk4_decode, tpk3_encoded_size, tpk3_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = tpk3_record_kept
};

/* ---- EALZC 1: a whole file in one JDLZ block (arc-src3, 12-24) ---------------------------------------------------------
 *
 * Need for Speed Underground 2 and Most Wanted ship some bundles compressed whole (GLOBAL/GlobalB.lzc, InGameB.lzc,
 * InGameCommon.lzc, gameplay.lzc, FRONTEND/FrontB.lzc): the file is ONE JDLZ block, "JDLZ", 02 10 00 00, the decoded size,
 * the block's size (the file's), then the stream, decoding to a bChunk bundle (GlobalB.lzc decodes to GLOBALB.BUN's very
 * size). A compression wrapper around one file, so it is decoded: MEMBER "data", the decoded bytes (a bundle EATPK 4
 * then opens). The block is made again by EA's own JDLZ encoder (a mode byte and its last literal) or, when that does not
 * give it back, from its ops, as EATPK 3 does a pack's JDLZ block. RECORD LAYOUT EALZC/1 = XSEG/1 with magic
 * "VGEALZC1" (one piece, kind 2 = EATPK 3's JDLZ codec). Recognised: the head, the block's size the file's, a decoded
 * size of 1 byte to 64 MiB. The stream decodes from its start only (no restart point inside one block): a read of any
 * part of the member decodes the block whole, at most 64 MiB. */

static const char MAGICZ[8] = { 'V', 'G', 'E', 'A', 'L', 'Z', 'C', '1' };

static int lzc_parse(const vg_reader *c, xs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[16];
    if (rd(c, 0, h, 16) != VG_OK || memcmp(h, "JDLZ\x02\x10\0\0", 8) != 0) { seterr(err, errlen, "ealzc: not a JDLZ block"); return VG_ERR; }
    const uint64_t dn = le32(h + 8), n = le32(h + 12);
    if (n != c->size || dn == 0 || dn > TPK_BLOCK_MAX) {
        seterr(err, errlen, "ealzc: a JDLZ block of %llu bytes (the file %llu) decoding to %llu", (unsigned long long)n,
               (unsigned long long)c->size, (unsigned long long)dn);
        return VG_ERR;
    }
    xs_add(P, "data", 4, 0, n, dn, 2);
    if (P->oom) { xs_parse_free(P); seterr(err, errlen, "ealzc: out of memory"); return VG_ERR; }
    return VG_OK;
}
static int lzc_recognise(const vg_reader *c)
{
    xs_parse P;
    if (lzc_parse(c, &P, NULL, 0) != VG_OK) return 0;
    xs_parse_free(&P);
    return 1;
}
static int lzc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xs_parse P;
    if (lzc_parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_list(&P, c->size, 0, "ealzc", fn, user, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static int lzc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xs_parse P;
    if (lzc_parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_decode(c, &P, MAGICZ, "ealzc", CODECS3, 3, NULL, content, record, NULL, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static uint64_t lzc_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return xs_encoded_size(MAGICZ, "ealzc", c, r, e, el); }
static void *lzc_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    return xs_encoder_open(MAGICZ, "ealzc", CODECS3, 3, NULL, NULL, c, r, e, el);
}

const vg_plugin vg_plugin_ealzc = {
    VG_PLUGIN_ABI, "EALZC", 1,
    "EA .lzc (NFS Underground 2 / Most Wanted): a whole bundle in one JDLZ block, decoded and made again by EA's own encoder",
    lzc_recognise, lzc_list, lzc_decode, lzc_encoded_size, lzc_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ealzc_record_kept
};

/* ---- record_kept (vgplugin.h). EATPK/2: a HUFF block's parameters hold the tokens its encoder chose otherwise and a
 * JDLZ block's its ops: kept. EATPK/3 (versions 3 and 4) and EALZC/1: a block's parameters begin with a mode byte, 0
 * when EA's own encoder makes it (exact: the byte past the source at most), 1 when version 2's parameters follow (kept);
 * RAW blocks keep their bytes. ---- */
static uint64_t tpk3_kept_piece(uint32_t kind, const vg_reader *record, uint64_t at, uint64_t pn)
{
    (void)kind;
    unsigned char m;
    if (pn < 1 || rd(record, at, &m, 1) != VG_OK || m > 1) return UINT64_MAX;
    return m ? pn - 1 : 0;
}
static uint64_t tpk2_record_kept(const vg_reader *record) { return xs_record_kept(MAGIC2, record, 0, NULL); }
static uint64_t tpk3_record_kept(const vg_reader *record) { return xs_record_kept(MAGIC3, record, 0, tpk3_kept_piece); }
static uint64_t ealzc_record_kept(const vg_reader *record) { return xs_record_kept(MAGICZ, record, 0, tpk3_kept_piece); }
