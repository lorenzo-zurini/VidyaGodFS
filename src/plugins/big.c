/* big.c - the BIG format plugin, versions 1 and 2 (vgplugin.h): Electronic Arts' BIG archives ("BIGF", "BIG4", "BIGH": FIFA,
 * Need for Speed, Command & Conquer, …), whose files are stored, RefPack-compressed, or EA's "chunkzip"/"chunkref"
 * files (FIFA 12: zlib or RefPack chunks). It reads no side inputs.
 *
 * THE FORMAT. The magic, the archive's size (32-bit little-endian), the number of files and the header's size (32-bit
 * BIG-endian), then per file its offset and size (32-bit big-endian) and its name (NUL-terminated, '\' or '/' between
 * folders). What follows the entries (EA's tools wrote "L231" or "L253" and 4 bytes, or nothing), the padding between
 * files and anything after the last are bytes like any other.
 *
 * A file is, by its first bytes:
 *   REFPACK    a RefPack stream (segs.h): 0x10FB, 0x11FB, 0x90FB or 0x91FB (bit 0: a compressed size follows, bit 7:
 *              sizes of 4 bytes), the decoded size (big-endian), that is not much smaller than the file (RefPack makes at
 *              most 113 bytes of 112) nor 260 times bigger;
 *   CHUNKED    "chunkzip" or "chunkref", then (32-bit big-endian) the version (2), the decoded size, the chunk size, the
 *              number of chunks (the decoded size over the chunk size, rounded up) and an alignment (a power of two up
 *              to 4096); the chunks follow, each a stored size and a kind (32-bit big-endian) placed so that its data
 *              begins at a multiple of the alignment (from the file's start), the gap before it zeros; a chunk decodes to
 *              the chunk size (the last one: the rest). Kind 1 is raw deflate, 2 RefPack, 0 and 4 stored (its size the
 *              decoded size; FIFA 12 wrote 4 for a file too small to compress). A chunk that does not read so keeps the
 *              rest of the file RAW.
 *   STORED     anything else.
 *
 * PIECES. Every file of one or more bytes is a range of the archive, a PIECE: two files of the very same range share
 * one; pieces must not overlap and lie within the archive (refused otherwise). CONTENT: each piece's decoded bytes
 * (stored: its bytes), in archive order: a REFPACK piece decodes to its stated size, a CHUNKED piece to its decoded size.
 * MEMBERS: every file, its name read as a path (arcnames.h), two of one path "~2", "~3", …; a file of no bytes is an
 * empty member; every member VG_IN_CONTENT.
 * VERSION 2 (magic "VGBIG2\0\0") keeps a RefPack stream (a piece's or a chunk's) as REFPACKM, the LZ model's body
 * (lzmodel.h, a few percent of its opcodes), when it is smaller than its opcodes; version 1 is unchanged.
 * RECORD (segs.h, magic "VGBIG1\0\0"): the bytes outside the pieces RAW; a stored piece COPY; a RefPack piece REFPACK
 * (its opcodes; RAW with its decoded bytes in the content when its stream does not read exactly); a chunked piece's
 * heads and gaps RAW and each chunk UNIT (deflate: the zlib family or tokens), REFPACK or COPY. A stream that decodes to
 * another size than it states is RAW, its decoded bytes cut or filled with zeros.
 *
 * VERSION 3 (arc-refpack, 12-28; magic "VGBIG3\0\0", record layout BIG/3): NO FALLBACK. A file is a REFPACK piece
 * only when its whole stream walks as RefPack (segs.h's vgsc_refpack_walk: head 0x10, 0x11, 0x90 or 0x91, every match
 * inside, an end code leaving exactly the stated size, within the file); a file that only begins like one is STORED.
 * Every RefPack stream (a piece's or a chunk's) is made again exactly by one of EA's RefPack encoders (refpackx.h:
 * segs.h's REFPACKX, the variant byte and the head), every deflate chunk by the zlib family (deflate.h's
 * vgu_decode_exact), or the archive is refused; a chunked file that does not read to its end is refused too. Versions
 * 1 and 2's exact paths are its own: stored files, the zlib family's units, layout RAW.
 *
 * VERSION 4 (arc-refpack-b, 12-29; magic "VGBIG4\0\0", record layout BIG/4: BIG/3's): BIG 3 and the refpackx.h variant
 * RPX_EAC_LONG besides, which made FIFA Soccer 2005's installed zdata_*.big and motion.big (EA Canada's 2004 build
 * tool). Every exact path of version 3 is version 4's (its variants, the zlib family, stored files, layout).
 *
 * Bounds: at most VG_MAX_MEMBERS files, entries within the archive, at most VG_MAX_EXTENTS chunks in a file, a stated
 * size of at most 4 GiB. Recognised: "BIGF", "BIG4" or "BIGH", and entries that fit in the archive and lie within it.
 */
#include "arcnames.h"
#include "refpackx.h"
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char MAGIC[8] = { 'V', 'G', 'B', 'I', 'G', '1', 0, 0 };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'B', 'I', 'G', '2', 0, 0 };
static const unsigned char MAGIC3[8] = { 'V', 'G', 'B', 'I', 'G', '3', 0, 0 };
static const unsigned char MAGIC4[8] = { 'V', 'G', 'B', 'I', 'G', '4', 0, 0 };
#define DIR_MAX (256u << 20)

enum { K_STORED = 0, K_REFPACK = 1, K_CHUNKED = 2 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

typedef struct bent { uint64_t at, n; uint32_t name_at, name_n, piece; } bent;
typedef struct bpiece { uint64_t at, n, dec, content_at; uint32_t ent; uint8_t kind; } bpiece;
typedef struct barc { unsigned char *dir; uint64_t dirn; bent *e; bpiece *p; uint32_t ne, np; uint64_t content; } barc;

static void bfree(barc *a) { free(a->dir); free(a->e); free(a->p); memset(a, 0, sizeof *a); }

static int by_range(const void *x, const void *y)
{
    const bpiece *a = x, *b = y;
    if (a->at != b->at) return a->at < b->at ? -1 : 1;
    if (a->n != b->n) return a->n < b->n ? -1 : 1;
    return a->ent < b->ent ? -1 : a->ent > b->ent;
}

/* a chunked file's head h[0, 28): its decoded size; 0 when it is not one */
static int chunk_head(const unsigned char *h, size_t n, uint64_t *dec, uint64_t *csz, uint64_t *nch, uint64_t *align)
{
    if (n < 28 || (memcmp(h, "chunkzip", 8) != 0 && memcmp(h, "chunkref", 8) != 0) || be32(h + 8) != 2) return 0;
    *dec = be32(h + 12);
    *csz = be32(h + 16);
    *nch = be32(h + 20);
    *align = be32(h + 24);
    if (!*csz || *nch != (*dec + *csz - 1) / *csz || *nch > VG_MAX_EXTENTS || !*align || *align > 4096 || (*align & (*align - 1))) return 0;
    return 1;
}

/* what a file is, by its first bytes h[0, hn) and its size n; its decoded size */
static int file_kind(const unsigned char *h, size_t hn, uint64_t n, uint64_t *dec)
{
    uint64_t csz, nch, al;
    if (chunk_head(h, hn, dec, &csz, &nch, &al)) return K_CHUNKED;
    size_t len;
    if (vgsc_refpack_head(h, hn, &len, dec) == 0 && n > len && *dec + *dec / 64 + 16 >= n && *dec <= 260 * n) return K_REFPACK;
    *dec = n;
    return K_STORED;
}

static int bread(const vg_reader *c, barc *a, int kinds, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char h[16];
    if (c->size < 16 || c->read(c->ctx, 0, h, 16) != VG_OK || (memcmp(h, "BIGF", 4) != 0 && memcmp(h, "BIG4", 4) != 0 && memcmp(h, "BIGH", 4) != 0)) {
        seterr(err, errlen, "big: not an EA BIG archive (\"BIGF\", \"BIG4\", \"BIGH\")");
        return 0;
    }
    uint64_t ne = be32(h + 8);
    if (ne > VG_MAX_MEMBERS || 9 * ne > c->size - 16) { seterr(err, errlen, "big: its entries do not fit"); return 0; }
    /* the entries: read up to where they end (names are short; at most DIR_MAX bytes) */
    uint64_t cap = 16 + 9 * ne + 256, have = 0;
    for (;;) {
        if (cap > c->size) cap = c->size;
        if (cap > DIR_MAX) cap = DIR_MAX;
        unsigned char *d = realloc(a->dir, (size_t)cap);
        if (!d) { bfree(a); seterr(err, errlen, "big: out of memory"); return -1; }
        a->dir = d;
        if (c->read(c->ctx, have, a->dir + have, (size_t)(cap - have)) != VG_OK) { bfree(a); seterr(err, errlen, "big: its entries do not read"); return 0; }
        have = cap;
        uint64_t p = 16, i = 0;
        for (; i < ne; ++i) {
            if (have - p < 9) break;
            const unsigned char *z = memchr(a->dir + p + 8, 0, (size_t)(have - p - 8));
            if (!z) break;
            p = (uint64_t)(z - a->dir) + 1;
        }
        if (i == ne) { a->dirn = p; break; }
        if (have >= c->size || have >= DIR_MAX) { bfree(a); seterr(err, errlen, "big: its entries do not fit"); return 0; }
        cap = have * 2;
    }
    a->e = calloc(ne ? (size_t)ne : 1, sizeof *a->e);
    a->p = calloc(ne ? (size_t)ne : 1, sizeof *a->p);
    if (!a->e || !a->p) { bfree(a); seterr(err, errlen, "big: out of memory"); return -1; }
    a->ne = (uint32_t)ne;
    uint64_t p = 16;
    for (uint32_t i = 0; i < a->ne; ++i) {
        bent *e = &a->e[i];
        e->at = be32(a->dir + p);
        e->n = be32(a->dir + p + 4);
        e->name_at = (uint32_t)(p + 8);
        e->name_n = (uint32_t)strlen((const char *)a->dir + p + 8);
        e->piece = UINT32_MAX;
        p += 8 + e->name_n + 1;
        if (e->n && (e->at > c->size || e->n > c->size - e->at)) { bfree(a); seterr(err, errlen, "big: file %u lies outside the archive", i); return 0; }
        if (e->n) { bpiece q = { e->at, e->n, e->n, 0, i, K_STORED }; a->p[a->np++] = q; }
    }
    qsort(a->p, a->np, sizeof *a->p, by_range);
    uint32_t k = 0;
    uint64_t end = 0, ca = 0;
    for (uint32_t i = 0; i < a->np; ++i) {
        bpiece q = a->p[i];
        if (k && q.at == a->p[k - 1].at && q.n == a->p[k - 1].n) { a->e[q.ent].piece = k - 1; continue; }
        if (q.at < end) { bfree(a); seterr(err, errlen, "big: two files' bytes overlap at %llu", (unsigned long long)q.at); return 0; }
        if (kinds) {
            unsigned char fh[28];
            size_t hn = q.n < 28 ? (size_t)q.n : 28;
            if (c->read(c->ctx, q.at, fh, hn) != VG_OK) { bfree(a); seterr(err, errlen, "big: a file does not read"); return 0; }
            q.kind = (uint8_t)file_kind(fh, hn, q.n, &q.dec);
            uint64_t used, wd;   /* version 3: a REFPACK piece walks whole, else it is stored */
            if (kinds == 3 && q.kind == K_REFPACK && !(vgsc_refpack_walk(c, q.at, q.n, &used, &wd) && wd == q.dec)) { q.kind = K_STORED; q.dec = q.n; }
        }
        q.content_at = ca;
        ca += q.dec;
        end = q.at + q.n;
        a->e[q.ent].piece = k;
        a->p[k++] = q;
    }
    a->np = k;
    a->content = ca;
    return 1;
}

static int big_recognise(const vg_reader *c)
{
    barc a;
    int r = bread(c, &a, 0, NULL, 0);
    bfree(&a);
    return r == 1;
}

static int big_list_v(const vg_reader *c, int kinds, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    barc a;
    if (bread(c, &a, kinds, err, errlen) != 1) return VG_ERR;
    vgarc_entry *v = calloc(a.ne ? a.ne : 1, sizeof *v);
    int rc = VG_ERR;
    if (!v) { seterr(err, errlen, "big: out of memory"); goto done; }
    for (uint32_t i = 0; i < a.ne; ++i) {
        v[i].name = a.dir + a.e[i].name_at;
        v[i].name_n = a.e[i].name_n;
        if (a.e[i].piece != UINT32_MAX && a.p[a.e[i].piece].dec) { v[i].at = a.p[a.e[i].piece].content_at; v[i].n = a.p[a.e[i].piece].dec; }
    }
    rc = vgarc_emit(v, a.ne, 0, VG_IN_CONTENT, "big", fn, user, err, errlen);
done:
    free(v);
    bfree(&a);
    return rc;
}

static int big_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return big_list_v(c, 1, fn, user, err, errlen); }
static int big3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return big_list_v(c, 3, fn, user, err, errlen); }

/* a chunked piece's segments: VG_OK, or VG_ERR (a writer, a bound) */
static int chunked(vgsc_build *b, const vg_reader *c, const bpiece *q, char *err, size_t errlen)
{
    unsigned char h[28];
    uint64_t dec, csz, nch, al;
    if (c->read(c->ctx, q->at, h, 28) != VG_OK || !chunk_head(h, 28, &dec, &csz, &nch, &al)) { seterr(err, errlen, "big: a chunked file does not read"); return VG_ERR; }
    uint64_t pos = 0, next = 28, left = dec;
    for (uint64_t k = 0; k < nch; ++k) {
        uint64_t data = (next + 8 + al - 1) / al * al;
        unsigned char ch[8];
        if (data > q->n || c->read(c->ctx, q->at + data - 8, ch, 8) != VG_OK) break;
        uint64_t sz = be32(ch), kind = be32(ch + 4), d = left < csz ? left : csz;
        if (sz > q->n - data || (kind != 0 && kind != 1 && kind != 2 && kind != 4) || ((kind == 0 || kind == 4) && sz != d)) break;
        if (vgsc_raw(b, q->at + pos, data - pos, err, errlen) != VG_OK) return VG_ERR;
        int r = kind == 1 ? vgsc_deflate(b, q->at + data, sz, d, err, errlen)
              : kind == 2 ? vgsc_refpack(b, q->at + data, sz, d, err, errlen)
                          : vgsc_copy(b, q->at + data, sz, err, errlen);
        if (r != VG_OK) return VG_ERR;
        pos = next = data + sz;
        left -= d;
    }
    /* the rest of the file kept as it is; what it did not decode to, zeros (counted a fallback) */
    return vgsc_rest(b, q->at + pos, q->n - pos, left, err, errlen);
}

static int big_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    barc a;
    if (bread(c, &a, v2 >= 3 ? 3 : 1, err, errlen) != 1) return VG_ERR;
    vgsc_build *b = vgsc_begin(c, content, record, "big");
    int rc = VG_ERR;
    if (!b || (v2 == 1 && vgsc_model(b) != VG_OK) || (v2 == 3 && vgsc_exact(b) != VG_OK) || (v2 == 4 && vgsc_exact_variants(b, RPX_EAC_LONG) != VG_OK)) { seterr(err, errlen, "big: out of memory"); goto done; }
    uint64_t pos = 0;
    for (uint32_t i = 0; i < a.np; ++i) {
        const bpiece *q = &a.p[i];
        if (vgsc_raw(b, pos, q->at - pos, err, errlen) != VG_OK) goto done;
        int r = q->kind == K_STORED ? vgsc_copy(b, q->at, q->n, err, errlen)
              : q->kind == K_REFPACK ? vgsc_refpack(b, q->at, q->n, q->dec, err, errlen)
                                     : chunked(b, c, q, err, errlen);
        if (r != VG_OK) goto done;
        pos = q->at + q->n;
    }
    if (vgsc_raw(b, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    if (vgsc_content_at(b) != a.content) { seterr(err, errlen, "big: the content is not the size its files state"); goto done; }
    rc = vgsc_end(b, v2 == 4 ? MAGIC4 : v2 == 3 ? MAGIC3 : v2 ? MAGIC2 : MAGIC, NULL, err, errlen);
done:
    vgsc_free(b);
    bfree(&a);
    return rc;
}

static int big_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return big_decode_v(c, 0, content, record, err, errlen); }
static int big2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return big_decode_v(c, 1, content, record, err, errlen); }
static int big3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return big_decode_v(c, 3, content, record, err, errlen); }
static int big4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return big_decode_v(c, 4, content, record, err, errlen); }
static uint64_t big4_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC4, "big", err, errlen);
}
static void *big4_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC4, "big", err, errlen);
}
static uint64_t big3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC3, "big", err, errlen);
}
static void *big3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC3, "big", err, errlen);
}
static uint64_t big2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC2, "big", err, errlen);
}
static void *big2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC2, "big", err, errlen);
}

static uint64_t big_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC, "big", err, errlen);
}

static void *big_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC, "big", err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t big_record_kept(const vg_reader *record);
static uint64_t big2_record_kept(const vg_reader *record);
static uint64_t big3_record_kept(const vg_reader *record);
static uint64_t big4_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_big = {
    VG_PLUGIN_ABI,
    "BIG",
    1,
    "EA BIG archive (\"BIGF\", \"BIG4\", \"BIGH\": FIFA, Need for Speed), RefPack and chunkzip/chunkref files decoded",
    big_recognise,
    big_list,
    big_decode,
    big_encoded_size,
    big_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = big_record_kept
};

const vg_plugin vg_plugin_big2 = {
    VG_PLUGIN_ABI,
    "BIG",
    2,
    "EA BIG archive (\"BIGF\", \"BIG4\", \"BIGH\": FIFA, Need for Speed), RefPack (by the LZ model) and chunkzip/chunkref files decoded",
    big_recognise,
    big_list,
    big2_decode,
    big2_encoded_size,
    big2_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = big2_record_kept
};

const vg_plugin vg_plugin_big3 = {
    VG_PLUGIN_ABI,
    "BIG",
    3,
    "EA BIG archive (\"BIGF\", \"BIG4\", \"BIGH\": FIFA, Need for Speed, SSX), RefPack files and chunks made again exactly by EA's RefPack encoders, deflate chunks by the zlib family (else refused); record BIG/3",
    big_recognise,
    big3_list,
    big3_decode,
    big3_encoded_size,
    big3_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = big3_record_kept
};

const vg_plugin vg_plugin_big4 = {
    VG_PLUGIN_ABI,
    "BIG",
    4,
    "EA BIG archive (\"BIGF\", \"BIG4\", \"BIGH\": FIFA, Need for Speed, SSX), RefPack files and chunks made again exactly by EA's RefPack encoders (FIFA 2005's build tool among them), deflate chunks by the zlib family (else refused); record BIG/4",
    big_recognise,
    big3_list,
    big4_decode,
    big4_encoded_size,
    big4_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = big4_record_kept
};

/* ---- record_kept (vgplugin.h): segs.h's count (vgsc_record_kept) of each version's records ---- */
static uint64_t big_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC); }
static uint64_t big2_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC2); }
static uint64_t big3_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC3); }
static uint64_t big4_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC4); }
