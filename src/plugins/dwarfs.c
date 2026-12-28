/* dwarfs.c - the DWARFS format plugin, versions 1 and 2 (vgplugin.h): DwarFS file system images (format 2.x), bare (".dwarfs")
 * or after an ELF program (an AppImage whose runtime mounts DwarFS: Eden's official Linux AppImage). It reads no side
 * inputs.
 *
 * THE FORMAT (little-endian). An image is SECTIONS back to back, each a 64-byte header ("DWARFS", the format's major (2)
 * and minor version, a SHA-512/256 and an XXH3-64 of the section, its number, its type (0 a data BLOCK, 7 the metadata's
 * SCHEMA, 8 the METADATA, 9 the section INDEX, 10 history), its compression (0 none, 1 LZMA, 2 zstd, 3 LZ4, 4 LZ4HC,
 * 5 Brotli, 6 FLAC, 7 RICEPP) and its payload's length), then the payload. The schema is a Thrift (compact protocol)
 * description of how the metadata is laid out (folly's "frozen" layouts: per layout its size in bytes or bits and its
 * fields' layouts and offsets, bytes when positive, else bits); the metadata, laid out so, holds the CHUNKS (a block,
 * an offset in its decoded bytes and a size), the inodes' modes, the directories (each its first entry), the directory
 * entries (a name and an inode), the chunk table (regular file k's chunks are chunk_table[k] .. chunk_table[k + 1]), the
 * shared files (the regular files after the unique ones: each names a group, whose chunks are the chunk table's entry
 * after the unique files' at the group's number), the symlink table and the names and
 * symlink targets (string tables: a buffer, an index or packed lengths, and when FSST-compressed, its symbol table).
 * Inodes are numbered folders first, then links, then regular files, then the rest.
 *
 * An APPIMAGE is the runtime (an ELF program), then the image where the ELF ends (after its section header table or
 * its last section, the later: the runtime's own rule, as squashfs.c reads it). The runtime's bytes are kept as they are.
 *
 * Every section's payload is decoded into the CONTENT, in section order: a zstd payload by the ZSTD plugin, version 1
 * (zstd.c: the frame made again at level 19 by an adapted encoder, else kept as a model of its sequences, else raw), an
 * uncompressed one as it is. A section of another compression is refused (named: LZMA, LZ4, Brotli, FLAC and RICEPP
 * blocks are not made here).
 *
 * MEMBERS: every folder, file and link reached from the root, by path (UTF-8 kept; a control byte, '\' or 0x7F as %XX,
 * a name that is not UTF-8 with every byte from 0x80 as %XX; "." and ".." as %2E). A file is its chunks, ranges of its
 * blocks' decoded bytes in the content (one extent per run of chunks that lie back to back); hard links each a member.
 * A link is listed when its target is relative, UTF-8 and holds no control byte or '\'. Devices, fifos, sockets: none.
 * Metadata written with packed chunk tables, packed directories or packed shared files is refused (not met yet).
 *
 * RECORD LAYOUT DWARFS/1: the bytes before the image (the runtime) as they are; per section its 64-byte header, then
 * (zstd) the ZSTD/1 record of its payload; the bytes after the last section as they are; then the INDEX: per section,
 * 64-bit little-endian, its place in the container, its payload's length, its decoded length and the length of its
 * ZSTD record (0: stored); then a 48-byte trailer: "VGDWRFS1", the container's size, the content's size, the image's
 * start, the number of sections and the index's place in the record.
 *
 * VERSION 2 makes a zstd section again as mkdwarfs made it when it can: zstd 1.5.7's one-shot compressor at level 22
 * (zstd157/zs157.c, its btultra2 strategy at level 22's parameters; the frame's flags as the header states them: the
 * content size, a checksum or not), so that such a section keeps nothing in the record (Eden's five blocks and its
 * metadata: all of them); any other is kept as version 1 keeps it. A made section is made whole in memory when it is
 * read (at most MADE_MAX bytes each way). RECORD LAYOUT DWARFS/2: as DWARFS/1, with an index entry of 40 bytes (a fifth
 * 64-bit field: 0 kept as version 1, 1 made at level 22, 2 made at level 22 with the frame's checksum; a made section has
 * no record bytes) and the magic "VGDWRFS2".
 * Version 1 is unchanged.
 *
 * Bounds: at most DW_SECTIONS sections; the schema and the metadata decoded at most DW_META_MAX bytes each; folders at
 * most DW_DEPTH deep; at most VG_MAX_MEMBERS members and VG_MAX_EXTENTS extents.
 */
#include "arcnames.h"
#include "vgplugin.h"
#include "zsdec.h"
#include "zsengine.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const vg_plugin vg_plugin_zstd;

#define WHO "dwarfs"
#define DW_SECTIONS (1u << 20)
#define DW_META_MAX (512u << 20)
#define DW_DEPTH 512
#define TRAILER 48u
#define IDX 32u
static const unsigned char MAGIC[8] = { 'V', 'G', 'D', 'W', 'R', 'F', 'S', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'D', 'W', 'R', 'F', 'S', '2' };
#define IDX2 40u
#define MADE_MAX (256u << 20)   /* a section made in memory (version 2), at most */
#define ZBOUND(n) ((size_t)(n) + (size_t)(n) / 128 + 4096)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint16_t le16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- where the image starts ------------------------------------------------------------------------------------- */

/* the end of an ELF (its section header table or its last section, the later) whose header is h[0, 64); 0: not one */
static uint64_t elf_end(const vg_reader *c, const unsigned char *h)
{
    if (memcmp(h, "\x7f" "ELF", 4) != 0 || h[5] != 1 || (h[4] != 1 && h[4] != 2)) return 0;
    const int b64 = h[4] == 2;
    const uint64_t shoff = b64 ? le64(h + 0x28) : le32(h + 0x20);
    const unsigned she = b64 ? le16(h + 0x3A) : le16(h + 0x2E), shn = b64 ? le16(h + 0x3C) : le16(h + 0x30);
    if (!shoff || !shn || she < (b64 ? 64u : 40u) || shoff > c->size || (uint64_t)she * shn > c->size - shoff) return 0;
    uint64_t end = shoff + (uint64_t)she * shn;
    unsigned char sh[64];
    for (unsigned i = 0; i < shn; ++i) {
        if (rd(c, shoff + (uint64_t)i * she, sh, b64 ? 64 : 40) != VG_OK) return 0;
        const uint32_t type = le32(sh + 4);
        const uint64_t off = b64 ? le64(sh + 0x18) : le32(sh + 0x10), sz = b64 ? le64(sh + 0x20) : le32(sh + 0x14);
        if (type == 8 || off > c->size || sz > c->size - off) continue;
        if (off + sz > end) end = off + sz;
    }
    return end;
}

typedef struct section { uint64_t at, len, dlen; uint16_t type, comp; } section;

typedef struct image {
    uint64_t start, end;       /* the image's first byte; the byte after its last section */
    section *s;
    size_t ns;
} image;

static int is_header(const unsigned char *h) { return memcmp(h, "DWARFS", 6) == 0 && h[6] == 2; }

/* the image's sections (decoded lengths from the frame headers; a zstd frame without its content size is refused) */
static int sections_of(const vg_reader *c, image *I, char *err, size_t errlen)
{
    memset(I, 0, sizeof *I);
    unsigned char h[64];
    if (c->size < 64 || rd(c, 0, h, 64) != VG_OK) { seterr(err, errlen, WHO ": not a DwarFS image"); return VG_ERR; }
    if (is_header(h)) I->start = 0;
    else {
        I->start = elf_end(c, h);
        if (!I->start || I->start > c->size - 64 || rd(c, I->start, h, 64) != VG_OK || !is_header(h)) {
            seterr(err, errlen, WHO ": not a DwarFS image (nor an ELF program followed by one)");
            return VG_ERR;
        }
    }
    size_t cap = 0;
    uint64_t at = I->start;
    while (at <= c->size - 64 && c->size >= 64) {
        if (rd(c, at, h, 64) != VG_OK || !is_header(h)) break;
        const uint64_t len = le64(h + 56);
        if (len > c->size - at - 64) { seterr(err, errlen, WHO ": section %zu runs past the file", I->ns); goto fail; }
        if (I->ns == DW_SECTIONS) { seterr(err, errlen, WHO ": more than %u sections", DW_SECTIONS); goto fail; }
        if (I->ns == cap) {
            cap = cap ? cap * 2 : 16;
            section *n = realloc(I->s, cap * sizeof *n);
            if (!n) { seterr(err, errlen, WHO ": out of memory"); goto fail; }
            I->s = n;
        }
        section *s = &I->s[I->ns++];
        s->at = at;
        s->len = len;
        s->type = le16(h + 52);
        s->comp = le16(h + 54);
        if (s->comp == 0) s->dlen = len;
        else if (s->comp == 2) {
            unsigned char f[18];
            const size_t k = len < sizeof f ? (size_t)len : sizeof f;
            zsd_head zh;
            if (rd(c, at + 64, f, k) != VG_OK || zsd_head_read(f, k, &zh) != 0 || !zh.has_size) {
                seterr(err, errlen, WHO ": section %zu's zstd frame does not state its size", I->ns - 1);
                goto fail;
            }
            s->dlen = zh.size;
        } else {
            static const char *const N[] = { "none", "LZMA", "zstd", "LZ4", "LZ4HC", "Brotli", "FLAC", "RICEPP" };
            seterr(err, errlen, WHO ": section %zu is compressed with %s, which this version does not make again", I->ns - 1,
                   s->comp < 8 ? N[s->comp] : "an unknown compression");
            goto fail;
        }
        at += 64 + len;
    }
    I->end = at;
    if (!I->ns) { seterr(err, errlen, WHO ": no sections"); goto fail; }
    return VG_OK;
fail:
    free(I->s);
    I->s = NULL;
    return VG_ERR;
}

/* ---- a section's payload decoded (list's metadata) ----------------------------------------------------------- */

typedef struct mbuf { unsigned char *p; size_t n, cap; } mbuf;
static int mbuf_sink(void *ctx, const unsigned char *p, size_t n)
{
    mbuf *b = ctx;
    if (n > DW_META_MAX - b->n) return 1;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 65536;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) return 1;
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, p, n);
    b->n += n;
    return 0;
}
static int reader_fn(void *ctx, uint64_t at, void *buf, size_t n) { const vg_reader *r = ctx; return rd(r, at, buf, n) == VG_OK ? 0 : -1; }

static int payload(const vg_reader *c, const section *s, mbuf *b, char *err, size_t errlen)
{
    memset(b, 0, sizeof *b);
    if (s->dlen > DW_META_MAX) { seterr(err, errlen, WHO ": a metadata section of over %u bytes", DW_META_MAX); return VG_ERR; }
    if (s->comp == 0) {
        b->p = malloc(s->len ? (size_t)s->len : 1);
        b->n = b->cap = (size_t)s->len;
        if (!b->p || rd(c, s->at + 64, b->p, (size_t)s->len) != VG_OK) { free(b->p); b->p = NULL; seterr(err, errlen, WHO ": a section does not read"); return VG_ERR; }
        return VG_OK;
    }
    uint64_t used = 0, made = 0;
    if (zsd_frame(reader_fn, (void *)c, s->at + 64, s->len, NULL, mbuf_sink, b, &used, &made, err, errlen) != 0 || used != s->len || made != s->dlen) {
        free(b->p);
        b->p = NULL;
        if (err && !*err) seterr(err, errlen, WHO ": a metadata section does not decode");
        return VG_ERR;
    }
    return VG_OK;
}

/* ---- the schema: Thrift compact protocol -------------------------------------------------------------------------- */

typedef struct tread { const unsigned char *p; size_t n, at; int bad, depth; } tread;

static uint64_t t_varint(tread *t)
{
    uint64_t v = 0;
    for (int sh = 0; sh < 64; sh += 7) {
        if (t->at >= t->n) { t->bad = 1; return 0; }
        const unsigned char b = t->p[t->at++];
        v |= (uint64_t)(b & 0x7F) << sh;
        if (!(b & 0x80)) return v;
    }
    t->bad = 1;
    return 0;
}
static int64_t t_zz(uint64_t v) { return (int64_t)(v >> 1) ^ -(int64_t)(v & 1); }

typedef struct field { int16_t id, layout, offset; } field;
typedef struct layout { int32_t size; int16_t bits; field *f; size_t nf; int seen; } layout;
typedef struct schema { layout *L; size_t nl; int root; } schema;

static void t_skip(tread *t, unsigned type);
static void t_skip_struct(tread *t)
{
    if (++t->depth > 32) { t->bad = 1; return; }
    for (;;) {
        if (t->bad || t->at >= t->n) { t->bad = 1; return; }
        const unsigned char b = t->p[t->at++];
        if (!b) break;
        if (!(b >> 4)) (void)t_varint(t);
        t_skip(t, b & 15);
    }
    --t->depth;
}
static void t_skip(tread *t, unsigned type)
{
    switch (type) {
    case 1: case 2: return;
    case 3: if (t->at >= t->n) t->bad = 1; else ++t->at; return;
    case 4: case 5: case 6: (void)t_varint(t); return;
    case 7: if (t->n - t->at < 8) t->bad = 1; else t->at += 8; return;
    case 8: { const uint64_t k = t_varint(t); if (k > t->n - t->at) t->bad = 1; else t->at += (size_t)k; return; }
    case 9: case 10: {
        if (t->at >= t->n) { t->bad = 1; return; }
        const unsigned char b = t->p[t->at++];
        uint64_t k = b >> 4;
        if (k == 15) k = t_varint(t);
        if (k > t->n) { t->bad = 1; return; }
        for (uint64_t i = 0; i < k && !t->bad; ++i) { if ((b & 15) == 1 || (b & 15) == 2) t_skip(t, 3); else t_skip(t, b & 15); }
        return;
    }
    case 11: {
        const uint64_t k = t_varint(t);
        if (!k) return;
        if (k > t->n || t->at >= t->n) { t->bad = 1; return; }
        const unsigned char b = t->p[t->at++];
        for (uint64_t i = 0; i < k && !t->bad; ++i) {
            if ((b >> 4) == 1 || (b >> 4) == 2) t_skip(t, 3); else t_skip(t, b >> 4);
            if ((b & 15) == 1 || (b & 15) == 2) t_skip(t, 3); else t_skip(t, b & 15);
        }
        return;
    }
    case 12: t_skip_struct(t); return;
    default: t->bad = 1;
    }
}

/* a struct's fields one by one: its id and type (0: the end) */
static unsigned t_field(tread *t, int *id)
{
    if (t->at >= t->n) { t->bad = 1; return 0; }
    const unsigned char b = t->p[t->at++];
    if (!b) return 0;
    if (b >> 4) *id += b >> 4;
    else *id = (int)t_zz(t_varint(t));
    return b & 15;
}

/* Field { 1: i16 layoutId, 2: i16 offset } */
static void t_fieldval(tread *t, field *f)
{
    int id = 0;
    unsigned ty;
    while ((ty = t_field(t, &id)) != 0 && !t->bad) {
        if (id == 1 && (ty == 4 || ty == 5)) f->layout = (int16_t)t_zz(t_varint(t));
        else if (id == 2 && (ty == 4 || ty == 5)) f->offset = (int16_t)t_zz(t_varint(t));
        else t_skip(t, ty);
    }
}

/* Layout { 1: i32 size, 2: i16 bits, 3: map<i16, Field> fields, 4: string typeName } */
static void t_layout(tread *t, layout *l)
{
    int id = 0;
    unsigned ty;
    while ((ty = t_field(t, &id)) != 0 && !t->bad) {
        if (id == 1 && (ty == 5 || ty == 4)) l->size = (int32_t)t_zz(t_varint(t));
        else if (id == 2 && (ty == 4 || ty == 5)) l->bits = (int16_t)t_zz(t_varint(t));
        else if (id == 3 && ty == 11) {
            const uint64_t k = t_varint(t);
            if (!k) continue;
            if (k > 65536 || t->at >= t->n) { t->bad = 1; return; }
            const unsigned char kv = t->p[t->at++];
            if ((kv >> 4) != 4 || (kv & 15) != 12) { t->bad = 1; return; }
            free(l->f);
            l->f = calloc((size_t)k, sizeof *l->f);
            if (!l->f) { t->bad = 1; return; }
            for (uint64_t i = 0; i < k && !t->bad; ++i) {
                l->f[i].id = (int16_t)t_zz(t_varint(t));
                t_fieldval(t, &l->f[i]);
            }
            l->nf = (size_t)k;
        } else t_skip(t, ty);
    }
}

/* Schema { 1: bool relaxTypeChecks, 2: map<i16, Layout> layouts, 3: i16 rootLayout, 4: i32 fileVersion } */
static int schema_read(const unsigned char *p, size_t n, schema *S)
{
    memset(S, 0, sizeof *S);
    S->root = -1;
    tread t = { p, n, 0, 0, 0 };
    int id = 0;
    unsigned ty;
    while ((ty = t_field(&t, &id)) != 0 && !t.bad) {
        if (id == 2 && ty == 11) {
            const uint64_t k = t_varint(&t);
            if (!k) continue;
            if (k > 32768 || t.at >= t.n) return -1;
            const unsigned char kv = t.p[t.at++];
            if ((kv >> 4) != 4 || (kv & 15) != 12) return -1;
            for (uint64_t i = 0; i < k && !t.bad; ++i) {
                const int64_t lid = t_zz(t_varint(&t));
                if (lid < 0 || lid >= 32768) return -1;
                if ((size_t)lid >= S->nl) {
                    layout *L = realloc(S->L, ((size_t)lid + 1) * sizeof *L);
                    if (!L) return -1;
                    memset(L + S->nl, 0, ((size_t)lid + 1 - S->nl) * sizeof *L);
                    S->L = L;
                    S->nl = (size_t)lid + 1;
                }
                t_layout(&t, &S->L[lid]);
                S->L[lid].seen = 1;
            }
        } else if (id == 3 && (ty == 4 || ty == 5)) S->root = (int)t_zz(t_varint(&t));
        else t_skip(&t, ty);
    }
    if (t.bad) return -1;
    if (S->root < 0) {   /* (no root named: the largest layout, the metadata's struct) */
        int32_t best = -1;
        for (size_t i = 0; i < S->nl; ++i) if (S->L[i].seen && S->L[i].size > best) { best = S->L[i].size; S->root = (int)i; }
    }
    if (S->root < 0 || (size_t)S->root >= S->nl || !S->L[S->root].seen) return -1;
    for (size_t i = 0; i < S->nl; ++i)
        for (size_t j = 0; j < S->L[i].nf; ++j)
            if (S->L[i].f[j].layout < 0 || (size_t)S->L[i].f[j].layout >= S->nl || !S->L[S->L[i].f[j].layout].seen) return -1;
    return 0;
}

static void schema_free(schema *S)
{
    for (size_t i = 0; i < S->nl; ++i) free(S->L[i].f);
    free(S->L);
    memset(S, 0, sizeof *S);
}

/* ---- the metadata: frozen layouts ------------------------------------------------------------------------------- */

typedef struct pos { uint64_t byte, bit; } pos;   /* a value's place: a byte, then bits after it */
typedef struct frozen { const unsigned char *m; size_t n; const schema *S; int bad; } frozen;

static uint64_t bits_at(frozen *F, pos p, unsigned nb)
{
    if (!nb) return 0;
    if (nb > 64) { F->bad = 1; return 0; }
    const uint64_t a = p.byte * 8 + p.bit;
    if (a / 8 >= F->n || (a + nb + 7) / 8 > F->n) { F->bad = 1; return 0; }
    uint64_t v = 0;
    const size_t b0 = (size_t)(a / 8);
    const unsigned sh = (unsigned)(a % 8);
    const size_t nbytes = (sh + nb + 7) / 8;
    /* up to 9 bytes: the low 64 bits after the shift */
    unsigned char tmp[16] = { 0 };
    memcpy(tmp, F->m + b0, nbytes);
    for (int i = 7; i >= 0; --i) v = v << 8 | tmp[i];
    v >>= sh;
    if (sh) v |= (uint64_t)tmp[8] << (64 - sh);
    return nb == 64 ? v : v & ((1ull << nb) - 1);
}

/* the field fid of a value of layout `lay` at p: its place and layout (-1: the layout has no such field: zero) */
static int fld(frozen *F, pos p, int lay, int fid, pos *q)
{
    const layout *L = &F->S->L[lay];
    for (size_t i = 0; i < L->nf; ++i)
        if (L->f[i].id == fid) {
            const int16_t o = L->f[i].offset;
            if (o > 0) { q->byte = p.byte + (uint64_t)o; q->bit = p.bit; }
            else { q->byte = p.byte; q->bit = p.bit + (uint64_t)(-(int)o); }
            /* (not normalised: a list's or string's distance counts from the byte part, as folly's frozen views do) */
            return L->f[i].layout;
        }
    return -1;
}

static uint64_t prim(frozen *F, pos p, int lay, int fid)
{
    pos q;
    const int l = fld(F, p, lay, fid, &q);
    if (l < 0) return 0;
    const int16_t b = F->S->L[l].bits;
    if (b < 0 || b > 64) { F->bad = 1; return 0; }
    return bits_at(F, q, (unsigned)b);
}

/* a list (or string): where its items begin, the item layout (-1: items of no bits, all zero; strings: -1) and count */
typedef struct arr { uint64_t start; int item; uint64_t count; int32_t isize; int16_t ibits; } arr;
static int list_of(frozen *F, pos p, int lay, int fid, arr *a)
{
    memset(a, 0, sizeof *a);
    a->item = -1;
    pos q;
    const int l = fld(F, p, lay, fid, &q);
    if (l < 0) return 0;   /* empty */
    const uint64_t dist = prim(F, q, l, 1);
    a->count = prim(F, q, l, 2);
    a->start = q.byte + dist;
    pos dummy;
    a->item = fld(F, q, l, 3, &dummy);
    if (a->item >= 0) { a->isize = F->S->L[a->item].size; a->ibits = F->S->L[a->item].bits; }
    if (a->count > F->n * 8 + 1 || a->start > F->n || a->isize < 0 || a->ibits < 0) F->bad = 1;
    return F->bad ? -1 : 0;
}
static pos item_at(const arr *a, uint64_t i)
{
    pos p;
    if (a->isize > 0) { p.byte = a->start + i * (uint64_t)a->isize; p.bit = 0; }
    else { p.byte = a->start + (i * (uint64_t)a->ibits) / 8; p.bit = (i * (uint64_t)a->ibits) % 8; }
    return p;
}
/* an unsigned item of a list of integers */
static uint64_t uitem(frozen *F, const arr *a, uint64_t i)
{
    if (i >= a->count) { F->bad = 1; return 0; }
    if (a->item < 0) return 0;
    return bits_at(F, item_at(a, i), (unsigned)a->ibits);
}
/* an optional's value: its place and layout (-1: not set) */
static int opt(frozen *F, pos p, int lay, int fid, pos *v)
{
    pos q;
    const int l = fld(F, p, lay, fid, &q);
    if (l < 0 || !prim(F, q, l, 1)) return -1;
    return fld(F, q, l, 2, v);
}

/* a string table: its strings by index (malloc'd: offsets into buf, which may be FSST-decoded into dec) */
typedef struct strtab { const unsigned char *buf; uint64_t nbuf; uint64_t *idx; uint64_t n; unsigned char *dec; } strtab;

static void strtab_free(strtab *T) { free(T->idx); free(T->dec); memset(T, 0, sizeof *T); }

/* FSST: a symbol table (the 8-byte header, 8 length counts, the symbols), codes 255 escaping a byte */
static int fsst_decode(const unsigned char *st, size_t stn, const unsigned char *in, uint64_t n, unsigned char **out, uint64_t *outn)
{
    if (stn < 17) return -1;
    const int zt = st[8] & 1;
    unsigned hist[8];
    for (int i = 0; i < 8; ++i) hist[i] = st[9 + i];
    unsigned char sym[256][8];
    unsigned slen[256];
    memset(slen, 0, sizeof slen);
    unsigned code = (unsigned)zt;
    size_t p = 17;
    if (zt) { if (!hist[0]) return -1; hist[0] -= 1; }
    for (unsigned l = 1; l <= 8; ++l)
        for (unsigned k = 0; k < hist[l & 7]; ++k) {
            const unsigned len = (l & 7) + 1;
            if (code >= 255 || p + len > stn) return -1;
            memcpy(sym[code], st + p, len);
            slen[code] = len;
            p += len;
            ++code;
        }
    if (zt) { sym[0][0] = 0; slen[0] = 1; }
    if (n > DW_META_MAX / 8) return -1;
    unsigned char *o = malloc(n * 8 + 1);
    if (!o) return -1;
    uint64_t on = 0;
    for (uint64_t i = 0; i < n;) {
        const unsigned c = in[i];
        if (c == 255) { if (i + 1 >= n) { free(o); return -1; } o[on++] = in[i + 1]; i += 2; }
        else { if (!slen[c]) { free(o); return -1; } memcpy(o + on, sym[c], slen[c]); on += slen[c]; ++i; }
    }
    *out = o;
    *outn = on;
    return 0;
}

/* string_table { 1: string buffer, 2: optional string symtab, 3: list<u32> index, 4: bool packed_index } */
static int strtab_read(frozen *F, pos root, int rl, int fid, strtab *T)
{
    memset(T, 0, sizeof *T);
    pos v;
    const int l = opt(F, root, rl, fid, &v);
    if (l < 0) return 0;   /* none */
    arr buf, idx;
    if (list_of(F, v, l, 1, &buf) != 0 || list_of(F, v, l, 3, &idx) != 0) return -1;
    if (buf.count > F->n - buf.start) return -1;
    const int packed = (int)prim(F, v, l, 4);
    const uint64_t n = packed ? idx.count : (idx.count ? idx.count - 1 : 0);
    if (n > VG_MAX_MEMBERS * 4ull) return -1;
    T->idx = malloc((size_t)(n + 1) * sizeof *T->idx);
    if (!T->idx) return -1;
    uint64_t acc = 0;
    for (uint64_t i = 0; i <= n; ++i) {
        if (packed) { T->idx[i] = acc; if (i < n) acc += uitem(F, &idx, i); }
        else T->idx[i] = uitem(F, &idx, i);
        if (F->bad) return -1;
    }
    T->n = n;
    T->buf = F->m + buf.start;
    T->nbuf = buf.count;
    for (uint64_t i = 0; i < n; ++i) if (T->idx[i] > T->idx[i + 1] || T->idx[i + 1] > T->nbuf) return -1;
    pos sv;
    const int sl = opt(F, v, l, 2, &sv);
    if (sl >= 0) {   /* FSST: every string decoded, the index rebuilt over the decoded bytes */
        arr st;
        pos sp = sv;
        /* the optional's value is a string: its distance and count fields */
        st.start = sp.byte + prim(F, sp, sl, 1);
        st.count = prim(F, sp, sl, 2);
        if (F->bad || st.start > F->n || st.count > F->n - st.start) return -1;
        unsigned char *dec = NULL;
        uint64_t dn = 0;
        if (fsst_decode(F->m + st.start, (size_t)st.count, T->buf, T->nbuf, &dec, &dn) != 0) return -1;
        /* each string's codes decode on their own (no code spans two strings): rebuild the index string by string */
        uint64_t at = 0;
        for (uint64_t i = 0; i < n; ++i) {
            unsigned char *one = NULL;
            uint64_t on = 0;
            if (fsst_decode(F->m + st.start, (size_t)st.count, T->buf + T->idx[i], T->idx[i + 1] - T->idx[i], &one, &on) != 0) { free(dec); return -1; }
            free(one);
            T->idx[i] = at;
            at += on;
        }
        T->idx[n] = at;
        if (at != dn) { free(dec); return -1; }
        T->dec = dec;
        T->buf = dec;
        T->nbuf = dn;
    }
    return 0;
}

/* ---- the tree --------------------------------------------------------------------------------------------------- */

/* metadata fields (dwarfs' metadata.thrift) */
enum { M_CHUNKS = 1, M_DIRS = 2, M_INODES = 3, M_CHUNK_TABLE = 4, M_SYMLINK_TABLE = 6, M_MODES = 9, M_OPTIONS = 18,
       M_DIR_ENTRIES = 19, M_SHARED = 20, M_NAMES = 24, M_SYMLINKS = 25 };

typedef struct tree {
    frozen F;
    int root;
    arr chunks, dirs, inodes, ctab, stab, modes, dents, shared;
    int dent_lay;
    strtab names, links;
    uint64_t ndir, nlink, nreg, unique;
    uint64_t *block_at;        /* each block section's place in the content (by block number) */
    uint64_t *block_len;
    size_t nblocks;
} tree;

static void tree_free(tree *T) { strtab_free(&T->names); strtab_free(&T->links); free(T->block_at); free(T->block_len); }

#define S_IFMT 0170000u
#define S_IFDIR 0040000u
#define S_IFLNK 0120000u
#define S_IFREG 0100000u

static uint32_t mode_of(tree *T, uint64_t ino)
{
    if (ino >= T->inodes.count || T->inodes.item < 0) { T->F.bad = 1; return 0; }
    const uint64_t mi = prim(&T->F, item_at(&T->inodes, ino), T->inodes.item, 2);
    return (uint32_t)uitem(&T->F, &T->modes, mi);
}

static int tree_read(tree *T, const unsigned char *meta, size_t mn, const schema *S, char *err, size_t errlen)
{
    T->F.m = meta;
    T->F.n = mn;
    T->F.S = S;
    T->root = S->root;
    frozen *F = &T->F;
    const pos r = { 0, 0 };
    pos ov;
    const int ol = opt(F, r, T->root, M_OPTIONS, &ov);
    if (ol >= 0) {
        /* options { 1 mtime_only, 2 time_resolution, 3 packed_chunk_table, 4 packed_directories, 5 packed_shared_files_table } */
        if (prim(F, ov, ol, 3) || prim(F, ov, ol, 4) || prim(F, ov, ol, 5)) {
            seterr(err, errlen, WHO ": packed chunk tables, directories or shared files are not read by this version");
            return VG_ERR;
        }
    }
    pos dv;
    T->dent_lay = -1;
    if (list_of(F, r, T->root, M_CHUNKS, &T->chunks) || list_of(F, r, T->root, M_DIRS, &T->dirs) || list_of(F, r, T->root, M_INODES, &T->inodes)
        || list_of(F, r, T->root, M_CHUNK_TABLE, &T->ctab) || list_of(F, r, T->root, M_SYMLINK_TABLE, &T->stab)
        || list_of(F, r, T->root, M_MODES, &T->modes)) goto bad;
    const int dl = opt(F, r, T->root, M_DIR_ENTRIES, &dv);
    if (dl >= 0) {   /* (the optional's value is the list itself: its distance, count and item fields) */
        memset(&T->dents, 0, sizeof T->dents);
        T->dents.start = dv.byte + prim(F, dv, dl, 1);
        T->dents.count = prim(F, dv, dl, 2);
        pos dummy;
        T->dents.item = fld(F, dv, dl, 3, &dummy);
        if (T->dents.item >= 0) { T->dents.isize = S->L[T->dents.item].size; T->dents.ibits = S->L[T->dents.item].bits; }
        T->dent_lay = T->dents.item;
    } else { seterr(err, errlen, WHO ": metadata without directory entries (an older layout) is not read by this version"); return VG_ERR; }
    pos sv;
    const int sl = opt(F, r, T->root, M_SHARED, &sv);
    memset(&T->shared, 0, sizeof T->shared);
    T->shared.item = -1;
    if (sl >= 0) {
        T->shared.start = sv.byte + prim(F, sv, sl, 1);
        T->shared.count = prim(F, sv, sl, 2);
        pos dummy;
        T->shared.item = fld(F, sv, sl, 3, &dummy);
        if (T->shared.item >= 0) { T->shared.isize = S->L[T->shared.item].size; T->shared.ibits = S->L[T->shared.item].bits; }
    }
    if (strtab_read(F, r, T->root, M_NAMES, &T->names) != 0 || strtab_read(F, r, T->root, M_SYMLINKS, &T->links) != 0) goto bad;
    if (F->bad || T->inodes.item < 0) goto bad;
    /* inode kinds: folders, links, regular files, the rest (in that order) */
    uint64_t i = 0;
    while (i < T->inodes.count && (mode_of(T, i) & S_IFMT) == S_IFDIR) ++i;
    T->ndir = i;
    while (i < T->inodes.count && (mode_of(T, i) & S_IFMT) == S_IFLNK) ++i;
    T->nlink = i - T->ndir;
    while (i < T->inodes.count && (mode_of(T, i) & S_IFMT) == S_IFREG) ++i;
    T->nreg = i - T->ndir - T->nlink;
    if (F->bad || T->shared.count > T->nreg) goto bad;
    T->unique = T->nreg - T->shared.count;
    if (T->ctab.count < T->unique + 1 || T->dirs.count < T->ndir + 1 || !T->ndir) goto bad;
    return VG_OK;
bad:
    seterr(err, errlen, WHO ": the metadata does not read");
    return VG_ERR;
}

/* members, collected then emitted in path order */
typedef struct ment { char *path; uint32_t kind; char *link; vg_extent *x; size_t nx; uint64_t size; } ment;
typedef struct mlist { ment *m; size_t n, cap; size_t nextents; int oom; } mlist;

static int ment_cmp(const void *a, const void *b) { return strcmp(((const ment *)a)->path, ((const ment *)b)->path); }

static ment *madd(mlist *L)
{
    if (L->n == L->cap) {
        const size_t c = L->cap ? L->cap * 2 : 256;
        ment *m = realloc(L->m, c * sizeof *m);
        if (!m) { L->oom = 1; return NULL; }
        L->m = m;
        L->cap = c;
    }
    ment *e = &L->m[L->n++];
    memset(e, 0, sizeof *e);
    return e;
}

static void mlist_free(mlist *L)
{
    for (size_t i = 0; i < L->n; ++i) { free(L->m[i].path); free(L->m[i].link); free(L->m[i].x); }
    free(L->m);
    memset(L, 0, sizeof *L);
}

/* one name part as the ABI takes it into out (room 3 bytes per byte + 1): its length */
static size_t part_of(const unsigned char *s, size_t n, char *out)
{
    static const char hx[] = "0123456789ABCDEF";
    /* valid UTF-8? */
    int utf8 = 1;
    for (size_t i = 0; i < n && utf8;) {
        const unsigned char c = s[i];
        size_t k = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
        if (!k || i + k > n) { utf8 = 0; break; }
        for (size_t j = 1; j < k; ++j) if ((s[i + j] & 0xC0) != 0x80) utf8 = 0;
        i += k;
    }
    size_t o = 0;
    if ((n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) {
        for (size_t i = 0; i < n; ++i) { out[o++] = '%'; out[o++] = '2'; out[o++] = 'E'; }
        return o;
    }
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = s[i];
        if (c < 0x20 || c == 0x7F || c == '\\' || c == '/' || c == '%' || (!utf8 && c >= 0x80)) { out[o++] = '%'; out[o++] = hx[c >> 4]; out[o++] = hx[c & 15]; }
        else out[o++] = (char)c;
    }
    if (!o) { out[o++] = '%'; out[o++] = '2'; out[o++] = 'E'; }
    return o;
}

static int link_ok(const unsigned char *s, size_t n)
{
    if (!n || s[0] == '/') return 0;
    for (size_t i = 0; i < n; ++i) if (s[i] < 0x20 || s[i] == 0x7F || s[i] == '\\') return 0;
    return 1;
}

/* a regular inode's extents in the content */
static int file_extents(tree *T, uint64_t ino, ment *e)
{
    frozen *F = &T->F;
    uint64_t k = ino - T->ndir - T->nlink;
    if (k >= T->unique) {   /* a shared file: its group's chunks follow the unique files' in the chunk table */
        const uint64_t s = uitem(F, &T->shared, k - T->unique);
        if (F->bad || s > T->ctab.count || T->unique + s + 1 >= T->ctab.count) return -1;
        k = T->unique + s;
    }
    const uint64_t a = uitem(F, &T->ctab, k), b = uitem(F, &T->ctab, k + 1);
    if (F->bad || a > b || b > T->chunks.count || (T->chunks.item < 0 && b > a)) return -1;
    if (b - a > VG_MAX_EXTENTS) return -1;
    e->x = malloc((size_t)(b - a ? b - a : 1) * sizeof *e->x);
    if (!e->x) return -1;
    for (uint64_t c = a; c < b; ++c) {
        const pos p = item_at(&T->chunks, c);
        const uint64_t blk = prim(F, p, T->chunks.item, 1), off = prim(F, p, T->chunks.item, 2), sz = prim(F, p, T->chunks.item, 3);
        if (F->bad || blk >= T->nblocks || off > T->block_len[blk] || sz > T->block_len[blk] - off) return -1;
        if (!sz) continue;
        const uint64_t at = T->block_at[blk] + off;
        if (e->nx && e->x[e->nx - 1].at + e->x[e->nx - 1].n == at) e->x[e->nx - 1].n += sz;
        else { e->x[e->nx].at = at; e->x[e->nx].n = sz; ++e->nx; }
        e->size += sz;
    }
    return 0;
}

static int walk(tree *T, uint64_t dir_ino, char *path, size_t pl, int depth, mlist *L, char *err, size_t errlen)
{
    frozen *F = &T->F;
    if (depth > DW_DEPTH) { seterr(err, errlen, WHO ": folders deeper than %d", DW_DEPTH); return VG_ERR; }
    if (dir_ino >= T->ndir) { seterr(err, errlen, WHO ": a folder entry names no folder"); return VG_ERR; }
    if (T->dirs.item < 0) { seterr(err, errlen, WHO ": the metadata does not read"); return VG_ERR; }
    const uint64_t first = prim(F, item_at(&T->dirs, dir_ino), T->dirs.item, 2), last = prim(F, item_at(&T->dirs, dir_ino + 1), T->dirs.item, 2);
    if (F->bad || first > last || last > T->dents.count || T->dent_lay < 0) { seterr(err, errlen, WHO ": a folder's entries do not read"); return VG_ERR; }
    for (uint64_t e = first; e < last; ++e) {
        const pos p = item_at(&T->dents, e);
        const uint64_t ni = prim(F, p, T->dent_lay, 1), ino = prim(F, p, T->dent_lay, 2);
        if (F->bad || ni >= T->names.n || ino >= T->inodes.count) { seterr(err, errlen, WHO ": a folder entry does not read"); return VG_ERR; }
        const unsigned char *nm = T->names.buf + T->names.idx[ni];
        const size_t nn = (size_t)(T->names.idx[ni + 1] - T->names.idx[ni]);
        if (pl + 1 + 3 * nn + 1 > VG_MAX_PATH) { seterr(err, errlen, WHO ": a path over %u bytes", VG_MAX_PATH); return VG_ERR; }
        size_t q = pl;
        if (pl) path[q++] = '/';
        q += part_of(nm, nn, path + q);
        path[q] = 0;
        const uint32_t mode = mode_of(T, ino);
        if (F->bad) { seterr(err, errlen, WHO ": an inode does not read"); return VG_ERR; }
        ment *m;
        if ((mode & S_IFMT) == S_IFDIR) {
            if (!(m = madd(L)) || !(m->path = strdup(path))) { L->oom = 1; return VG_ERR; }
            m->kind = VG_DIR;
            /* (a folder entry back to a folder above: refused by the depth bound) */
            if (walk(T, ino, path, q, depth + 1, L, err, errlen) != VG_OK) return VG_ERR;
        } else if ((mode & S_IFMT) == S_IFLNK) {
            const uint64_t li = uitem(F, &T->stab, ino - T->ndir);
            if (F->bad || li >= T->links.n) { seterr(err, errlen, WHO ": a link does not read"); return VG_ERR; }
            const unsigned char *t = T->links.buf + T->links.idx[li];
            const size_t tn = (size_t)(T->links.idx[li + 1] - T->links.idx[li]);
            if (!link_ok(t, tn) || tn >= VG_MAX_PATH) continue;
            if (!(m = madd(L)) || !(m->path = strdup(path)) || !(m->link = malloc(tn + 1))) { L->oom = 1; return VG_ERR; }
            memcpy(m->link, t, tn);
            m->link[tn] = 0;
            m->kind = VG_LINK;
        } else if ((mode & S_IFMT) == S_IFREG) {
            if (!(m = madd(L)) || !(m->path = strdup(path))) { L->oom = 1; return VG_ERR; }
            m->kind = VG_FILE;
            if (file_extents(T, ino, m) != 0) { seterr(err, errlen, WHO ": a file's chunks do not read"); return VG_ERR; }
            L->nextents += m->nx;
            if (L->nextents > VG_MAX_EXTENTS) { seterr(err, errlen, WHO ": more than %u extents", VG_MAX_EXTENTS); return VG_ERR; }
        }
        if (L->n > VG_MAX_MEMBERS) { seterr(err, errlen, WHO ": more than %u members", VG_MAX_MEMBERS); return VG_ERR; }
        path[pl] = 0;
    }
    return VG_OK;
}

/* the members of an image (its sections already read) */
static int members_of(const vg_reader *c, const image *I, mlist *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    const section *ss = NULL, *ms = NULL;
    for (size_t i = 0; i < I->ns; ++i) {
        if (I->s[i].type == 7 && !ss) ss = &I->s[i];
        if (I->s[i].type == 8 && !ms) ms = &I->s[i];
    }
    if (!ss || !ms) { seterr(err, errlen, WHO ": the image has no schema or no metadata"); return VG_ERR; }
    mbuf sb, mb;
    if (payload(c, ss, &sb, err, errlen) != VG_OK) return VG_ERR;
    if (payload(c, ms, &mb, err, errlen) != VG_OK) { free(sb.p); return VG_ERR; }
    schema S;
    tree T;
    memset(&T, 0, sizeof T);
    char *path = NULL;
    int rc = VG_ERR;
    if (schema_read(sb.p, sb.n, &S) != 0) { seterr(err, errlen, WHO ": the metadata's schema does not read"); goto out; }
    /* blocks by number, in section order, and their places in the content */
    T.block_at = malloc((I->ns + 1) * sizeof *T.block_at);
    T.block_len = malloc((I->ns + 1) * sizeof *T.block_len);
    if (!T.block_at || !T.block_len) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    uint64_t at = 0;
    for (size_t i = 0; i < I->ns; ++i) {
        if (I->s[i].type == 0) { T.block_at[T.nblocks] = at; T.block_len[T.nblocks++] = I->s[i].dlen; }
        at += I->s[i].dlen;
    }
    if (tree_read(&T, mb.p, mb.n, &S, err, errlen) != VG_OK) goto out;
    path = malloc(VG_MAX_PATH + 8);
    if (!path) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    path[0] = 0;
    if (walk(&T, 0, path, 0, 0, L, err, errlen) != VG_OK) { if (L->oom) seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (L->oom) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    qsort(L->m, L->n, sizeof *L->m, ment_cmp);
    for (size_t i = 1; i < L->n; ++i)
        if (!strcmp(L->m[i - 1].path, L->m[i].path)) { seterr(err, errlen, WHO ": two entries are named \"%s\"", L->m[i].path); goto out; }
    rc = VG_OK;
out:
    free(path);
    tree_free(&T);
    schema_free(&S);
    free(sb.p);
    free(mb.p);
    if (rc != VG_OK) mlist_free(L);
    return rc;
}

static int dwarfs_recognise(const vg_reader *c)
{
    unsigned char h[64];
    if (c->size < 64 || rd(c, 0, h, 64) != VG_OK) return 0;
    if (is_header(h)) return 1;
    const uint64_t at = elf_end(c, h);
    return at && at <= c->size - 64 && rd(c, at, h, 64) == VG_OK && is_header(h);
}

static int dwarfs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    image I;
    if (sections_of(c, &I, err, errlen) != VG_OK) return VG_ERR;
    mlist L;
    int rc = members_of(c, &I, &L, err, errlen);
    free(I.s);
    if (rc != VG_OK) return VG_ERR;
    for (size_t i = 0; i < L.n && rc == VG_OK; ++i) {
        const ment *e = &L.m[i];
        vg_member m = { e->path, e->kind == VG_FILE ? e->size : 0, e->kind, e->kind == VG_FILE ? VG_IN_CONTENT : VG_IN_CONTAINER,
                        e->link, e->nx, e->x };
        const int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, WHO ": the listing was stopped"); rc = VG_ERR; }
    }
    mlist_free(&L);
    return rc;
}

/* ---- decode and encode ------------------------------------------------------------------------------------------ */

typedef struct sub { const vg_reader *base; uint64_t off; } sub;
static int sub_read(void *ctx, uint64_t at, void *buf, size_t n) { const sub *s = ctx; return s->base->read(s->base->ctx, s->off + at, buf, n); }
static vg_reader sub_of(sub *s, const vg_reader *base, uint64_t off, uint64_t size)
{
    s->base = base;
    s->off = off;
    vg_reader r = { s, size, sub_read };
    return r;
}

typedef struct counting { vg_writer *w; uint64_t n; } counting;
static int counting_write(void *ctx, const void *buf, size_t n) { counting *c = ctx; c->n += n; return c->w->write(c->w->ctx, buf, n); }

static int copy_range(const vg_reader *c, uint64_t at, uint64_t n, vg_writer *w)
{
    unsigned char *b = malloc(1u << 20);
    if (!b) return VG_ERR;
    while (n) {
        const size_t k = n < (1u << 20) ? (size_t)n : (1u << 20);
        if (rd(c, at, b, k) != VG_OK || w->write(w->ctx, b, k) != VG_OK) { free(b); return VG_ERR; }
        at += k; n -= k;
    }
    free(b);
    return VG_OK;
}

/* (version 2) the zstd section at [at, at + len) of decoded size dlen made again by zs157 at level 22: its decoded bytes
 * (malloc'd) when it is, else NULL */
static unsigned char *made22(const vg_reader *c, uint64_t at, uint64_t len, uint64_t dlen, int *checksum)
{
    if (dlen > MADE_MAX || len > MADE_MAX) return NULL;
    unsigned char *src = malloc((size_t)len ? (size_t)len : 1);
    mbuf b = { 0 };
    unsigned char *z = NULL;
    if (!src || rd(c, at, src, (size_t)len) != VG_OK) goto no;
    zsd_head h;
    if (zsd_head_read(src, len < 18 ? (size_t)len : 18, &h) != 0 || !h.has_size || h.dict_id || h.size != dlen) goto no;
    uint64_t used = 0, made = 0;
    char e[128];
    b.p = malloc((size_t)dlen ? (size_t)dlen : 1);
    b.cap = (size_t)dlen;
    if (!b.p || zsd_frame(reader_fn, (void *)c, at, len, NULL, mbuf_sink, &b, &used, &made, e, sizeof e) != 0 || used != len || made != dlen) goto no;
    const vgzs_cfg cfg = { 22, VGZS_LOAD, h.checksum, 0, 1, dlen };
    const size_t zcap = ZBOUND(dlen);   /* (the compressor wants room for its worst case, whatever it then writes) */
    z = malloc(zcap);
    if (!z || zs157_enc_once(&cfg, NULL, 0, b.p, (size_t)dlen, z, zcap) != len || memcmp(z, src, (size_t)len) != 0) goto no;
    free(src); free(z);
    *checksum = h.checksum;
    return b.p;
no:
    free(src); free(z); free(b.p);
    return NULL;
}

static int decode_common(const vg_reader *c, vg_writer *content, vg_writer *record, int v2, char *err, size_t errlen)
{
    const size_t IX = v2 ? IDX2 : IDX;
    image I;
    if (sections_of(c, &I, err, errlen) != VG_OK) return VG_ERR;
    mlist L;
    if (members_of(c, &I, &L, err, errlen) != VG_OK) { free(I.s); return VG_ERR; }   /* (the metadata must read) */
    mlist_free(&L);
    unsigned char *idx = malloc(I.ns * IX + TRAILER);
    int rc = VG_ERR;
    counting cc = { content, 0 }, rc_ = { record, 0 };
    vg_writer cw = { &cc, counting_write }, rw = { &rc_, counting_write };
    if (!idx) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (copy_range(c, 0, I.start, &rw) != VG_OK) { seterr(err, errlen, WHO ": a writer failed"); goto out; }
    for (size_t i = 0; i < I.ns; ++i) {
        const section *s = &I.s[i];
        if (copy_range(c, s->at, 64, &rw) != VG_OK) { seterr(err, errlen, WHO ": a writer failed"); goto out; }
        const uint64_t c0 = cc.n, r0 = rc_.n;
        int kind = 0;
        int ck = 0;
        unsigned char *mk = v2 && s->comp == 2 ? made22(c, s->at + 64, s->len, s->dlen, &ck) : NULL;
        if (mk) {
            const int ok = cw.write(cw.ctx, mk, (size_t)s->dlen) == VG_OK;
            free(mk);
            if (!ok) { seterr(err, errlen, WHO ": a writer failed"); goto out; }
            kind = 1 + ck;
        } else if (s->comp == 0) {
            if (copy_range(c, s->at + 64, s->len, &cw) != VG_OK) { seterr(err, errlen, WHO ": a writer failed"); goto out; }
        } else {
            sub sb;
            vg_reader in = sub_of(&sb, c, s->at + 64, s->len);
            if (vg_plugin_zstd.decode(&in, &cw, &rw, err, errlen) != VG_OK) goto out;
        }
        if (cc.n - c0 != s->dlen) { seterr(err, errlen, WHO ": section %zu decodes to %llu bytes, its frame says %llu", i, (unsigned long long)(cc.n - c0), (unsigned long long)s->dlen); goto out; }
        unsigned char *e = idx + i * IX;
        wr64(e, s->at);
        wr64(e + 8, s->len);
        wr64(e + 16, s->dlen);
        wr64(e + 24, s->comp == 0 || kind ? 0 : rc_.n - r0);
        if (v2) wr64(e + 32, (uint64_t)kind);
        if (s->comp != 0 && !kind && rc_.n == r0) { seterr(err, errlen, WHO ": an empty zstd record"); goto out; }
    }
    if (copy_range(c, I.end, c->size - I.end, &rw) != VG_OK) { seterr(err, errlen, WHO ": a writer failed"); goto out; }
    {
        const uint64_t where = rc_.n;
        unsigned char *t = idx + I.ns * IX;
        memcpy(t, v2 ? MAGIC2 : MAGIC, 8);
        wr64(t + 8, c->size);
        wr64(t + 16, cc.n);
        wr64(t + 24, I.start);
        wr64(t + 32, I.ns);
        wr64(t + 40, where);
        if (rw.write(rw.ctx, idx, I.ns * IX + TRAILER) != VG_OK) { seterr(err, errlen, WHO ": a writer failed"); goto out; }
    }
    rc = VG_OK;
out:
    free(idx);
    free(I.s);
    return rc;
}

static int dwarfs_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_common(c, content, record, 0, err, errlen); }
static int dwarfs2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_common(c, content, record, 1, err, errlen); }

/* the record read back: per section its place in the container, the record and the content */
typedef struct rsec { uint64_t at, len, dlen, zrec, hdr_rec, zrec_at, content_at, kind; } rsec;
typedef struct dwenc {
    const vg_reader *content, *record;
    uint64_t size, start, end;
    rsec *s;
    size_t ns;
    uint64_t tail_rec;         /* where the bytes after the last section are in the record */
    /* the open zstd encoder (one section at a time) */
    size_t open;               /* its section, or SIZE_MAX */
    void *z;
    sub zs;
    vg_reader zr;
    /* (version 2) the made section kept whole */
    size_t made_open;
    unsigned char *made;
} dwenc;

static void enc_free(dwenc *e)
{
    if (!e) return;
    if (e->z) vg_plugin_zstd.encoder_close(e->z);
    free(e->made);
    free(e->s);
    free(e);
}

static dwenc *enc_read(const vg_reader *content, const vg_reader *record, int v2, char *err, size_t errlen)
{
    const size_t IX = v2 ? IDX2 : IDX;
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, v2 ? MAGIC2 : MAGIC, 8) != 0) {
        seterr(err, errlen, v2 ? WHO ": not a DWARFS/2 record" : WHO ": not a DWARFS/1 record");
        return NULL;
    }
    dwenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, WHO ": out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->open = SIZE_MAX;
    e->made_open = SIZE_MAX;
    e->size = le64(t + 8);
    const uint64_t csize = le64(t + 16), ns = le64(t + 32), where = le64(t + 40);
    e->start = le64(t + 24);
    if (csize != content->size || ns == 0 || ns > DW_SECTIONS || where > record->size - TRAILER || (record->size - TRAILER - where) != ns * IX
        || e->start > e->size) { seterr(err, errlen, WHO ": the record's trailer does not fit its content"); goto fail; }
    e->ns = (size_t)ns;
    e->s = calloc(e->ns, sizeof *e->s);
    unsigned char *ix = malloc(e->ns * IX);
    if (!e->s || !ix) { free(ix); seterr(err, errlen, WHO ": out of memory"); goto fail; }
    if (rd(record, where, ix, e->ns * IX) != VG_OK) { free(ix); seterr(err, errlen, WHO ": the record does not read"); goto fail; }
    uint64_t at = e->start, rat = e->start, cat = 0;
    for (size_t i = 0; i < e->ns; ++i) {
        rsec *s = &e->s[i];
        s->at = le64(ix + i * IX);
        s->len = le64(ix + i * IX + 8);
        s->dlen = le64(ix + i * IX + 16);
        s->zrec = le64(ix + i * IX + 24);
        s->kind = v2 ? le64(ix + i * IX + 32) : 0;
        if (s->kind > 2 || (s->kind && (s->zrec || s->dlen > MADE_MAX || s->len > MADE_MAX))) { free(ix); seterr(err, errlen, WHO ": the record's sections do not fit"); goto fail; }
        if (s->at != at || s->len > e->size - at || 64 > e->size - at - s->len) { free(ix); seterr(err, errlen, WHO ": the record's sections do not fit"); goto fail; }
        s->hdr_rec = rat;
        s->zrec_at = rat + 64;
        s->content_at = cat;
        if (s->zrec > where || rat + 64 > where - s->zrec || s->dlen > csize - cat || (!s->zrec && !s->kind && s->dlen != s->len)) { free(ix); seterr(err, errlen, WHO ": the record's sections do not fit"); goto fail; }
        rat += 64 + s->zrec;
        cat += s->dlen;
        at += 64 + s->len;
    }
    free(ix);
    e->end = at;
    e->tail_rec = rat;
    if (cat != csize || at > e->size || rat > where || where - rat != e->size - at) { seterr(err, errlen, WHO ": the record's sections do not fit"); goto fail; }
    return e;
fail:
    enc_free(e);
    return NULL;
}

typedef struct dwe { dwenc *e; sub cs; vg_reader cr; } dwe;   /* an encoder: the record read, the open section's content view */

static uint64_t size_common(const vg_reader *content, const vg_reader *record, int v2, char *err, size_t errlen)
{
    dwenc *e = enc_read(content, record, v2, err, errlen);
    if (!e) return UINT64_MAX;
    uint64_t n = e->size;
    /* every zstd section's record must give its length */
    for (size_t i = 0; i < e->ns && n != UINT64_MAX; ++i) {
        const rsec *s = &e->s[i];
        if (!s->zrec) continue;
        sub zs, cs;
        vg_reader zr = sub_of(&zs, record, s->zrec_at, s->zrec), cr = sub_of(&cs, content, s->content_at, s->dlen);
        if (vg_plugin_zstd.encoded_size(&cr, &zr, err, errlen) != s->len) {
            if (err && !*err) seterr(err, errlen, WHO ": a section's zstd record does not make its length");
            n = UINT64_MAX;
        }
    }
    enc_free(e);
    return n;
}

static void *open_common(const vg_reader *content, const vg_reader *record, int v2, char *err, size_t errlen)
{
    dwe *x = calloc(1, sizeof *x);
    if (!x) { seterr(err, errlen, WHO ": out of memory"); return NULL; }
    x->e = enc_read(content, record, v2, err, errlen);
    if (!x->e) { free(x); return NULL; }
    return x;
}

static uint64_t dwarfs_encoded_size(const vg_reader *c, const vg_reader *r, char *err, size_t errlen) { return size_common(c, r, 0, err, errlen); }
static uint64_t dwarfs2_encoded_size(const vg_reader *c, const vg_reader *r, char *err, size_t errlen) { return size_common(c, r, 1, err, errlen); }
static void *dwarfs_encoder_open(const vg_reader *c, const vg_reader *r, char *err, size_t errlen) { return open_common(c, r, 0, err, errlen); }
static void *dwarfs2_encoder_open(const vg_reader *c, const vg_reader *r, char *err, size_t errlen) { return open_common(c, r, 1, err, errlen); }

static int dwarfs_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    dwe *x = encoder;
    dwenc *e = x->e;
    unsigned char *b = buf;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, WHO ": a read past the image's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at < e->start) {   /* the runtime: the record's first bytes */
            k = (size_t)(e->start - at) < n ? (size_t)(e->start - at) : n;
            if (rd(e->record, at, b, k) != VG_OK) goto bad;
        } else if (at >= e->end) {
            k = n;
            if (rd(e->record, e->tail_rec + (at - e->end), b, k) != VG_OK) goto bad;
        } else {
            /* the section holding at (binary search) */
            size_t lo = 0, hi = e->ns;
            while (hi - lo > 1) { const size_t mid = (lo + hi) / 2; if (e->s[mid].at <= at) lo = mid; else hi = mid; }
            const rsec *s = &e->s[lo];
            const uint64_t o = at - s->at;
            if (o < 64) {
                k = (size_t)(64 - o) < n ? (size_t)(64 - o) : n;
                if (rd(e->record, s->hdr_rec + o, b, k) != VG_OK) goto bad;
            } else {
                const uint64_t po = o - 64;
                k = (size_t)(s->len - po) < n ? (size_t)(s->len - po) : n;
                if (s->kind) {
                    if (e->made_open != lo) {
                        free(e->made);
                        e->made = NULL;
                        e->made_open = SIZE_MAX;
                        unsigned char *dec = malloc(s->dlen ? (size_t)s->dlen : 1), *z = malloc(ZBOUND(s->dlen));
                        unsigned char fh[18];
                        zsd_head zh;
                        int ok = dec && z && rd(e->content, s->content_at, dec, (size_t)s->dlen) == VG_OK;
                        const vgzs_cfg cfg = { 22, VGZS_LOAD, s->kind == 2, 0, 1, s->dlen };
                        const size_t on = ok ? zs157_enc_once(&cfg, NULL, 0, dec, (size_t)s->dlen, z, ZBOUND(s->dlen)) : 0;
                        ok = ok && on == s->len && zsd_head_read(z, on < 18 ? on : 18, &zh) == 0;
                        (void)fh;
                        free(dec);
                        if (!ok) { free(z); seterr(err, errlen, WHO ": a section is not made again at level 22"); return VG_ERR; }
                        e->made = z;
                        e->made_open = lo;
                    }
                    memcpy(b, e->made + po, k);
                } else if (!s->zrec) {
                    if (rd(e->content, s->content_at + po, b, k) != VG_OK) goto bad;
                } else {
                    if (e->open != lo) {
                        if (e->z) { vg_plugin_zstd.encoder_close(e->z); e->z = NULL; e->open = SIZE_MAX; }
                        e->zr = sub_of(&e->zs, e->record, s->zrec_at, s->zrec);
                        x->cr = sub_of(&x->cs, e->content, s->content_at, s->dlen);
                        e->z = vg_plugin_zstd.encoder_open(&x->cr, &e->zr, err, errlen);
                        if (!e->z) return VG_ERR;
                        e->open = lo;
                    }
                    if (vg_plugin_zstd.encode(e->z, po, b, k, err, errlen) != VG_OK) return VG_ERR;
                }
            }
        }
        b += k; at += k; n -= k;
    }
    return VG_OK;
bad:
    seterr(err, errlen, WHO ": the record or content does not read");
    return VG_ERR;
}

static void dwarfs_encoder_close(void *encoder)
{
    dwe *x = encoder;
    if (!x) return;
    enc_free(x->e);
    free(x);
}

const vg_plugin vg_plugin_dwarfs = {
    VG_PLUGIN_ABI, "DWARFS", 1,
    "DwarFS image (bare, or an AppImage: an ELF runtime, then the image): its files by path, ranges of its blocks' decoded "
    "bytes; zstd sections as ZSTD 1 keeps them, uncompressed ones as they are",
    dwarfs_recognise, dwarfs_list, dwarfs_decode, dwarfs_encoded_size, dwarfs_encoder_open, dwarfs_encode, dwarfs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_dwarfs2 = {
    VG_PLUGIN_ABI, "DWARFS", 2,
    "DwarFS image (bare, or an AppImage): its files by path; zstd sections made again by zstd 1.5.7 at level 22 as mkdwarfs "
    "made them (else as ZSTD 1 keeps them), uncompressed ones as they are",
    dwarfs_recognise, dwarfs_list, dwarfs2_decode, dwarfs2_encoded_size, dwarfs2_encoder_open, dwarfs_encode, dwarfs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
