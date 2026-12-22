/* eatpk.c - the EATPK format plugin, version 1 (vgplugin.h): the compressed texture packs of EA Black Box's bChunk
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

const vg_plugin vg_plugin_eatpk = {
    VG_PLUGIN_ABI, "EATPK", 1,
    "EA bChunk texture pack (NFS Underground 2 / Most Wanted TEXTURES.BIN, VINYLS.BIN): each texture's HUFF or JDLZ block a unit",
    tpk_recognise, tpk_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
