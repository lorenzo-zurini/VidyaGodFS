/* unity.c - the Unity plugins: UNITYSF (version 1), Unity's serialized files (.assets, levelN, globalgamemanagers,
 * mainData, the files inside bundles), and UNITYFS (versions 1 to 3), Unity's UnityFS asset bundles.
 *
 * UNITYSF. A serialized file of format 9 to 22 (Unity 3.5 to 2023) is a header, its METADATA, then its objects' data.
 * The header (big-endian) is the metadata's size, the file's size, the format, the data's offset, an endianness byte (0:
 * the metadata and objects are little-endian) and three reserved bytes; from format 22 those first four fields are 0
 * but the format, and the metadata's size (4 bytes), the file's size, the data's offset and a reserved field (8 bytes
 * each) follow, so that the metadata begins at byte 48 instead of 20. The metadata (in the file's endianness): the Unity
 * version (a NUL-terminated string), the target platform, from format 13 whether type trees are kept, the types (per
 * type: its class id; from 16 a stripped byte; from 17 a script type index; from 13 a script id when the type is a
 * script's, and a type hash; with type trees, the tree: from format 12 (and in 10) a blob of nodes (24 bytes each, 32
 * from 19) and a string buffer, before that nodes in pre-order (type, name, five numbers, a child count); from 21 the
 * type's dependencies), in formats 7 to 13 a "big ids" flag, the OBJECT TABLE (per object: its path id, 4 bytes before
 * 14 unless big ids are on, 8 bytes from 14 after an alignment to 4; its data's start relative to the data's offset, 4
 * bytes, 8 from 22; its size; its type id; before 16 its class id (2 bytes); before 11 a destroyed flag, from 11 to 16 a
 * script type index (2 bytes each); in 15 and 16 a stripped byte), from 11 the script types, the externals, from 20 the
 * reference types, and a user information string. The metadata must be read to its last byte exactly, or the file is not
 * one this plugin reads (a format it misreads never lists made-up objects).
 *
 * PIECES. Every object of at least one byte is a range of the data; ranges that overlap merge into one PIECE (an
 * object then sits inside its piece). Pieces are in file order. The bytes before the first piece (after the data's
 * offset), between pieces and after the last are the GAPS: Unity's alignment padding (each object begins on 8 bytes),
 * zeros in every file met.
 *
 * CONTENT: the pieces' bytes back to back. MEMBERS: every object as "obj/<path id>.<class id>" (the path id signed, in
 * decimal), VG_IN_CONTENT at its bytes; an object of no bytes is an empty member; a path id met twice gets "~2", "~3"
 * after it. RECORD: the gaps that are not all zeros (in file order), then the HEAD (the bytes before the data's offset:
 * header, metadata, padding) zlib-compressed, then the INDEX (varints: the number of pieces, of objects and of kept gaps,
 * then each kept gap's number, as the distance from the one before; gap i is the one before piece i, the last one the
 * one after the last piece), then a 64-byte trailer: "VGUNSF01", the file's size, the content's size, where the head
 * begins in the record, its compressed and its own size, where the index begins and its length. The encoder reads the
 * head with the same code decode did, so the layout is never stored twice.
 *
 * UNITYFS. A bundle is "UnityFS\0", a format (6, 7 or 8, big-endian, like every number of its header and blocks info),
 * the Unity version ("5.x.x") and revision strings, the file's size (8 bytes), the blocks info's compressed and own size,
 * flags (bits 0-5 the blocks info's compression: 0 none, 1 LZMA, 2 LZ4, 3 LZ4HC; 0x80 the blocks info at the file's end;
 * 0x200 the data aligned to 16), from format 7 padding to 16, the BLOCKS INFO (a 16-byte hash, the blocks: decoded size,
 * stored size, flags (bits 0-5 the block's compression, as above); the NODES: offset and size in the decoded data, flags,
 * a NUL-terminated path), then the blocks' stored bytes back to back. The decoded data is the blocks' decoded bytes back
 * to back; each node is a range of it (a serialized file, its .resS, …).
 *
 * CONTENT: the decoded data. MEMBERS: every node, its path cleaned like a file name (the BSA plugin's rules: '\' and '/'
 * separate, empty and "." parts dropped, ".." and control bytes escaped, a path taken twice gets "~2"), VG_IN_CONTENT at
 * its range. RECORD: the stored bytes of each RAW block (in block order), the HEAD (the bytes before the first block,
 * as they are), the TAIL (the bytes after the last block: the blocks info when it is at the end), the INDEX (varints:
 * the number of blocks, then per block its code: bits 0-1 the kind (0 stored, 1 LZ4, 2 LZMA, 3 RAW), bit 2 a setting
 * follows (else the one of the last block of its kind), then the setting: LZ4: 0 for LZ4_compress_default, 1-12 the
 * LZ4HC level; LZMA: the 5 property bytes (as a little-endian number) times 1024, plus fb times 2, plus 1 for an end
 * marker), then a 64-byte trailer: "VGUNFS01", the file's size, the content's size, where the head begins in the record,
 * its size, the tail's size, where the index begins and its length.
 *
 * A block is made again from its decoded bytes: LZ4 blocks as lz4 1.9.4 makes them (lz4x.h: its decisions), the version
 * whose level 12 makes Unity 2019-2022's LZ4HC blocks bit for bit (lz4 r131 and 1.7.3 make none, lz4 1.11 misses some),
 * so it is part of what version 1 is; LZMA blocks by our reimplementation of the LZMA SDK 9.20's encoder (lzmaenc.c) with the block's
 * properties, the normal mode (bt4) and fb 64 with an end marker: Unity's settings, which make its LZMA bundles bit for
 * bit. Settings tried per block: the last one that made a block of its kind, then Unity's (LZ4HC 12, LZ4 fast, LZMA fb 64
 * with and without an end marker); a block none makes is RAW (its stored bytes in the record), never a refusal; after
 * 16 blocks of a kind none of which was made, none of that kind is tried. A block that does not decode, or whose
 * compression is none of these, refuses the bundle. Decode checks itself: every block made again is compared, and the
 * record is read back as the encoder reads it and must give the same layout.
 *
 * UNITYFS VERSION 2 reads what version 1 reads, and bundles whose one LZMA block decodes to more than version 1's 512 MiB
 * or 64 MiB (Unity 2017-2019's streamed LZMA bundles: one block of the whole data, flags 0x41; KSP Breaking Ground's
 * serenity_assets, 608 MB in one block, which version 1 refuses as "block 0 runs past the data's end"): a block of up to
 * FS_BLOCK_MAX2 decoded bytes, and an LZMA block above FS_LZMA_REMAKE_MAX made again (and checked by decode) a piece at a
 * time by Lzma1Step (lzmaenc.h: the same SDK 9.20 encoder, its input read through the content, its bytes handed out as
 * they are made), with its properties (5 bytes) before the stream; the encoder keeps the last FS_HIST stream bytes and up
 * to FS_SNAPS copies of the block's encoder (FS_SNAP_MEM bytes in all), so reads in order make the block once and a read
 * behind (or far ahead) starts again from the last copy before it. Its record is version 1's layout with the trailer magic VGUNFS02;
 * each version refuses the other's records.
 *
 * UNITYFS VERSION 3 reads what version 2 reads, and LZMA blocks of the LZMA SDK 19.00's encoder (lzmaenc19.h: the
 * encoder of the SDK 18.05 to 19.00, which Unity 2019.3 and later link; KSP Breaking Ground's serenity_assets of
 * 2021-06-24, Unity 2019.4.18f1, whose one 684 MB block version 2 keeps RAW: the 9.20's encoder parts from it at the
 * stream's byte 61). Such a block's setting has bit 50 set (FS_ENC19); it is tried after the 9.20's (Unity's settings:
 * fb 64, an end mark when the stream has one), whole or a piece at a time as above, and its properties are the ones
 * 19.00 writes (from 4 MiB, the dictionary rounded up to a whole MiB). Its record is version 2's layout with the trailer
 * magic VGUNFS03; each version refuses the others' records.
 *
 * Not covered here: UnityWeb and UnityRaw (Unity 3-4 web bundles: unityweb.c's UNITYWEB plugin; their one LZMA stream
 * is the LZMA SDK 4.x's, not 9.20's), and the .resS / .resource files beside serialized files (raw texture data at
 * offsets objects name; .resource: FMOD FSB5 banks back to back).
 *
 * Bounds: at most VG_MAX_MEMBERS objects or nodes, a head of at most UNITY_HEAD_MAX bytes, a blocks info of at most
 * UNITY_HEAD_MAX decoded bytes, a block of at most FS_BLOCK_MAX decoded bytes (LZMA blocks above FS_LZMA_REMAKE_MAX are
 * kept RAW).
 */
#include "lz4x.h"

#include "lzmadec.h"
#include "lzmaenc.h"
#include "lzmaenc19.h"
#include "vgplugin.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NONE UINT32_MAX
#define UNITY_HEAD_MAX (256u << 20)
#define FS_BLOCK_MAX (512u << 20)
#define FS_LZMA_REMAKE_MAX (64u << 20)    /* an LZMA block is made again whole for a read: about 1 MB/s */
#define FS_BLOCK_MAX2 (2u << 30)          /* (version 2) a block decoded whole in memory by decode, beside its stored bytes */
#define FS_HIST (8u << 20)                /* (version 2) a streamed block's last stream bytes the encoder keeps */
#define FS_SNAPS 8                        /* (version 2) the encoder's copies of a streamed block's encoder, at most */
#define FS_SNAP_MEM (64u << 20)           /* (version 2) and the memory they hold together, at most */
#define FS_SNAP_MIN (1u << 20)            /* (version 2) stream bytes between two of them, at least */
#define POOL_MAX (256u << 20)
#define TRAILER 64
static const unsigned char SF_MAGIC[8] = { 'V', 'G', 'U', 'N', 'S', 'F', '0', '1' };
static const unsigned char FS_MAGIC[8] = { 'V', 'G', 'U', 'N', 'F', 'S', '0', '1' };
static const unsigned char FS_MAGIC2[8] = { 'V', 'G', 'U', 'N', 'F', 'S', '0', '2' };
static const unsigned char FS_MAGIC3[8] = { 'V', 'G', 'U', 'N', 'F', 'S', '0', '3' };
static const unsigned char *fs_magic(uint32_t ver) { return ver >= 3 ? FS_MAGIC3 : ver == 2 ? FS_MAGIC2 : FS_MAGIC; }

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t be64(const unsigned char *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- shared helpers ----------------------------------------------------------------------------------------------- */

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    vb_put(b, t, n);
}

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        if (s == 63 && (b & 0x7e)) return -1;
        *v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

typedef struct counted { vg_writer *w; uint64_t n; } counted;
static int counted_write(void *ctx, const void *b, size_t n)
{
    counted *c = ctx;
    if (c->w->write(c->w->ctx, b, n) != VG_OK) return VG_ERR;
    c->n += n;
    return VG_OK;
}

static int copy_range(const vg_reader *r, uint64_t at, uint64_t n, vg_writer *w, unsigned char *buf, size_t bufn)
{
    while (n) {
        size_t k = n < bufn ? (size_t)n : bufn;
        if (rd(r, at, buf, k) != VG_OK || w->write(w->ctx, buf, k) != VG_OK) return VG_ERR;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* 1: bytes [at, at+n) of r are all zeros; 0: not; -1: they do not read */
static int all_zero(const vg_reader *r, uint64_t at, uint64_t n, unsigned char *buf, size_t bufn)
{
    while (n) {
        size_t k = n < bufn ? (size_t)n : bufn;
        if (rd(r, at, buf, k) != VG_OK) return -1;
        for (size_t i = 0; i < k; ++i) if (buf[i]) return 0;
        at += k;
        n -= k;
    }
    return 1;
}

/* a reader over spans of memory at their places in a file of `size` bytes (reads outside them fail) */
typedef struct mspan { const unsigned char *p; uint64_t at, n; } mspan;
typedef struct mspans { mspan s[3]; int ns; } mspans;
static int mspans_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const mspans *m = ctx;
    for (int i = 0; i < m->ns; ++i)
        if (at >= m->s[i].at && at - m->s[i].at <= m->s[i].n && n <= m->s[i].n - (at - m->s[i].at)) {
            if (n) memcpy(buf, m->s[i].p + (at - m->s[i].at), n);
            return VG_OK;
        }
    return VG_ERR;
}

/* the record's trailer (64 bytes): magic, then seven little-endian numbers */
static int read_trailer(const vg_reader *record, const unsigned char *magic, uint64_t v[7])
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, magic, 8) != 0) return VG_ERR;
    for (int i = 0; i < 7; ++i) v[i] = le64(t + 8 + 8 * i);
    return VG_OK;
}
static void put_trailer(vbuf *b, const unsigned char *magic, const uint64_t v[7])
{
    unsigned char t[TRAILER];
    memcpy(t, magic, 8);
    for (int i = 0; i < 7; ++i) wr64(t + 8 + 8 * i, v[i]);
    vb_put(b, t, TRAILER);
}

/* ---- member paths ------------------------------------------------------------------------------------------------- */

static size_t utf8_seq(const unsigned char *s, size_t n)
{
    unsigned c = s[0];
    if (c < 0x80) return 1;
    size_t L = c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
    if (!L || L > n) return 0;
    for (size_t i = 1; i < L; ++i) if ((s[i] & 0xC0) != 0x80) return 0;
    if (c == 0xE0 && s[1] < 0xA0) return 0;
    if (c == 0xED && s[1] >= 0xA0) return 0;
    if (c == 0xF0 && s[1] < 0x90) return 0;
    if (c == 0xF4 && s[1] >= 0x90) return 0;
    return L;
}

static size_t put_hex(char *o, unsigned c)
{
    static const char H[] = "0123456789ABCDEF";
    o[0] = '%'; o[1] = H[c >> 4]; o[2] = H[c & 15];
    return 3;
}

/* a raw name as a path (out: 3n bytes at most): bytes that are not UTF-8 and control bytes as %XX, '\' and '/'
 * separate, empty and "." parts dropped, ".." as "%2E%2E" */
static size_t clean_path(const unsigned char *raw, size_t t, char *out)
{
    size_t o = 0;
    for (size_t i = 0; i < t;) {
        size_t j = i;
        while (j < t && raw[j] != '/' && raw[j] != '\\') ++j;
        size_t len = j - i;
        if (len == 0 || (len == 1 && raw[i] == '.')) { i = j + 1; continue; }
        if (o) out[o++] = '/';
        if (len == 2 && raw[i] == '.' && raw[i + 1] == '.') { memcpy(out + o, "%2E%2E", 6); o += 6; }
        else
            for (size_t k = i; k < j;) {
                unsigned c = raw[k];
                size_t L = utf8_seq(raw + k, j - k);
                if (c < 0x20 || c == 0x7F || !L) { o += put_hex(out + o, c); ++k; }
                else { memcpy(out + o, raw + k, L); o += L; k += L; }
            }
        i = j + 1;
    }
    return o;
}

typedef struct achunk { struct achunk *next; size_t n, cap; char data[]; } achunk;
typedef struct pool { achunk *c; size_t total; } pool;

static char *pool_alloc(pool *P, size_t n)
{
    if (!P->c || P->c->cap - P->c->n < n) {
        size_t cap = n > (1u << 20) ? n : (1u << 20);
        if (P->total + cap > POOL_MAX) return NULL;
        achunk *c = malloc(sizeof *c + cap);
        if (!c) return NULL;
        c->next = P->c;
        c->n = 0;
        c->cap = cap;
        P->c = c;
        P->total += cap;
    }
    char *p = P->c->data + P->c->n;
    P->c->n += n;
    return p;
}
static void pool_free(pool *P) { while (P->c) { achunk *n = P->c->next; free(P->c); P->c = n; } P->total = 0; }

/* a set of strings (open addressing) */
typedef struct hslot { const char *p; uint32_t n, v; uint64_t h; } hslot;
typedef struct htab { hslot *t; size_t cap, count; } htab;

static uint64_t fnv_step(uint64_t h, unsigned char c) { return (h ^ c) * 0x100000001b3ull; }
static uint64_t fnv(const char *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; ++i) h = fnv_step(h, (unsigned char)p[i]);
    return h;
}
static uint64_t mix(uint64_t h) { h ^= h >> 31; h *= 0x9e3779b97f4a7c15ull; h ^= h >> 29; return h; }

static hslot *ht_find(htab *ht, const char *p, uint32_t n, uint64_t h)
{
    size_t i = (size_t)mix(h) & (ht->cap - 1);
    while (ht->t[i].p && !(ht->t[i].h == h && ht->t[i].n == n && memcmp(ht->t[i].p, p, n) == 0)) i = (i + 1) & (ht->cap - 1);
    return &ht->t[i];
}
static int ht_init(htab *ht)
{
    ht->cap = 1024;
    ht->count = 0;
    ht->t = calloc(ht->cap, sizeof *ht->t);
    return ht->t ? 0 : -1;
}
static hslot *ht_add(htab *ht, const char *p, uint32_t n, uint64_t h, uint32_t v, int *added)
{
    if ((ht->count + 1) * 2 > ht->cap) {
        htab g = { calloc(ht->cap * 2, sizeof *ht->t), ht->cap * 2, ht->count };
        if (!g.t) return NULL;
        for (size_t i = 0; i < ht->cap; ++i)
            if (ht->t[i].p) *ht_find(&g, ht->t[i].p, ht->t[i].n, ht->t[i].h) = ht->t[i];
        free(ht->t);
        *ht = g;
    }
    hslot *s = ht_find(ht, p, n, h);
    *added = !s->p;
    if (!s->p) { s->p = p; s->n = n; s->v = v; s->h = h; ht->count++; }
    return s;
}

typedef struct item { const char *p; uint32_t n, idx; } item;   /* idx: NONE for a folder */
static int cmp_item(const void *x, const void *y)
{
    const item *a = x, *b = y;
    uint32_t n = a->n < b->n ? a->n : b->n;
    int c = memcmp(a->p, b->p, n);
    if (c) return c;
    return a->n < b->n ? -1 : a->n > b->n;
}

/* The listing of n members with the given paths (each at most VG_MAX_PATH bytes, in the pool) and content ranges
 * (size 0: no extent): folders implied by the paths, a path taken twice renamed "~2", "~3", …, in bytewise order. */
typedef struct mlist { pool P; char **path; uint32_t *plen; uint64_t *at, *size; uint32_t n; } mlist;

static void mlist_free(mlist *L)
{
    pool_free(&L->P);
    free(L->path);
    free(L->plen);
    free(L->at);
    free(L->size);
    memset(L, 0, sizeof *L);
}

static int mlist_init(mlist *L, uint32_t n)
{
    memset(L, 0, sizeof *L);
    size_t k = n ? n : 1;
    L->path = calloc(k, sizeof *L->path);
    L->plen = calloc(k, sizeof *L->plen);
    L->at = calloc(k, sizeof *L->at);
    L->size = calloc(k, sizeof *L->size);
    L->n = n;
    return L->path && L->plen && L->at && L->size ? 0 : -1;
}

static int mlist_set(mlist *L, uint32_t i, const char *p, size_t n)
{
    if (n == 0) { p = "%2E"; n = 3; }
    if (n > VG_MAX_PATH) return -1;
    L->path[i] = pool_alloc(&L->P, n + 1);
    if (!L->path[i]) return -1;
    memcpy(L->path[i], p, n);
    L->path[i][n] = 0;
    L->plen[i] = (uint32_t)n;
    return 0;
}

static int mlist_emit(mlist *L, const char *who, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    int rc = VG_ERR;
    htab taken = { 0 }, dups = { 0 };
    item *it = NULL;
    char *pbuf = malloc(VG_MAX_PATH + 1);
    uint64_t nfolders = 0, prefix_h[VG_MAX_PATH / 2 + 2];
    uint32_t prefix_n[VG_MAX_PATH / 2 + 2];
    if (!pbuf || ht_init(&taken) || ht_init(&dups)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    for (uint32_t i = 0; i < L->n; ++i) {
        int np = 0;
        uint64_t h = 0xcbf29ce484222325ull;
        for (uint32_t k = 0; k < L->plen[i]; ++k) {
            if (L->path[i][k] == '/') { prefix_h[np] = h; prefix_n[np++] = k; }
            h = fnv_step(h, (unsigned char)L->path[i][k]);
        }
        while (np-- > 0) {
            int added;
            if (!ht_add(&taken, L->path[i], prefix_n[np], prefix_h[np], 1, &added)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
            if (!added) break;
            if (++nfolders > VG_MAX_MEMBERS) { seterr(err, errlen, "%s: more than %u folders", who, VG_MAX_MEMBERS); goto done; }
        }
    }
    for (uint32_t i = 0; i < L->n; ++i) {
        int added;
        uint64_t h = fnv(L->path[i], L->plen[i]);
        if (!ht_add(&taken, L->path[i], L->plen[i], h, 2, &added)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
        if (added) continue;
        hslot *d = ht_add(&dups, L->path[i], L->plen[i], h, 2, &added);
        if (!d) { seterr(err, errlen, "%s: out of memory", who); goto done; }
        for (;;) {
            char suffix[16];
            int sl = snprintf(suffix, sizeof suffix, "~%u", d->v++);
            if (L->plen[i] + (size_t)sl > VG_MAX_PATH) { seterr(err, errlen, "%s: a renamed duplicate's path is too long", who); goto done; }
            char *p = pool_alloc(&L->P, L->plen[i] + (size_t)sl + 1);
            if (!p) { seterr(err, errlen, "%s: the paths take too much memory", who); goto done; }
            memcpy(p, L->path[i], L->plen[i]);
            memcpy(p + L->plen[i], suffix, (size_t)sl + 1);
            uint32_t pn = L->plen[i] + (uint32_t)sl;
            if (!ht_add(&taken, p, pn, fnv(p, pn), 2, &added)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
            if (added) { L->path[i] = p; L->plen[i] = pn; break; }
        }
    }
    if (nfolders + L->n > VG_MAX_MEMBERS) { seterr(err, errlen, "%s: more than %u members", who, VG_MAX_MEMBERS); goto done; }
    uint64_t ni = 0;
    it = calloc((size_t)(nfolders + L->n) + 1, sizeof *it);
    if (!it) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    for (size_t i = 0; i < taken.cap; ++i)
        if (taken.t[i].p && taken.t[i].v == 1) { it[ni].p = taken.t[i].p; it[ni].n = taken.t[i].n; it[ni++].idx = NONE; }
    for (uint32_t i = 0; i < L->n; ++i) { it[ni].p = L->path[i]; it[ni].n = L->plen[i]; it[ni++].idx = i; }
    qsort(it, (size_t)ni, sizeof *it, cmp_item);
    for (uint64_t i = 0; i < ni; ++i) {
        vg_member m;
        vg_extent x;
        memset(&m, 0, sizeof m);
        memcpy(pbuf, it[i].p, it[i].n);
        pbuf[it[i].n] = 0;
        m.path = pbuf;
        if (it[i].idx == NONE) m.kind = VG_DIR;
        else {
            m.kind = VG_FILE;
            m.where = VG_IN_CONTENT;
            if (L->size[it[i].idx]) {
                x.at = L->at[it[i].idx];
                x.n = L->size[it[i].idx];
                m.size = x.n;
                m.nextents = 1;
                m.extents = &x;
            }
        }
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "%s: listing stopped by its caller", who); goto done; }
    }
    rc = VG_OK;
done:
    free(pbuf);
    free(it);
    free(taken.t);
    free(dups.t);
    return rc;
}

/* ================================================================================================================== */
/* ---- UNITYSF: serialized files ------------------------------------------------------------------------------------ */
/* ================================================================================================================== */

typedef struct sfobj { int64_t pid; uint64_t at, n; int32_t cls; } sfobj;
typedef struct sfpiece { uint64_t at, n, content_at; } sfpiece;

typedef struct sfile {
    uint32_t version, big_endian;
    uint64_t size, meta_at, meta_n, data_off;
    unsigned char *head;          /* bytes [0, data_off) */
    sfobj *o;
    uint32_t no;
    sfpiece *p;
    uint32_t np;
    uint32_t *piece_of;           /* per object: its piece, NONE when it has no bytes */
    uint64_t content_size;
} sfile;

static void sf_free(sfile *f)
{
    free(f->head);
    free(f->o);
    free(f->p);
    free(f->piece_of);
    memset(f, 0, sizeof *f);
}

/* The header's fields from its first bytes (h: min(size, 48) of them); 0 when they are not a serialized file's this
 * plugin reads. */
static int sf_header(const unsigned char *h, size_t avail, uint64_t size, sfile *f)
{
    if (avail < 20) return 0;
    uint32_t v = be32(h + 8);
    if (v < 9 || v > 22) return 0;
    if (h[16] > 1 || h[17] || h[18] || h[19]) return 0;
    uint64_t ms, fs, doff, mat;
    if (v >= 22) {
        if (avail < 48 || be32(h) || be32(h + 4) || be32(h + 12)) return 0;
        ms = be32(h + 20);
        fs = be64(h + 24);
        doff = be64(h + 32);
        mat = 48;
    } else {
        ms = be32(h);
        fs = be32(h + 4);
        doff = be32(h + 12);
        mat = 20;
    }
    if (fs != size || ms < 8 || ms > UNITY_HEAD_MAX || mat + ms > doff || doff > size || doff > UNITY_HEAD_MAX) return 0;
    f->version = v;
    f->big_endian = h[16];
    f->size = size;
    f->meta_at = mat;
    f->meta_n = ms;
    f->data_off = doff;
    return 1;
}

/* a cursor over the metadata, in the file's endianness; `bad` once anything runs past its end */
typedef struct cur { const unsigned char *b; uint64_t p, end; int be, bad; } cur;
static int c_need(cur *c, uint64_t n) { if (c->bad || n > c->end - c->p) { c->bad = 1; return 0; } return 1; }
static uint32_t c_u32(cur *c)
{
    if (!c_need(c, 4)) return 0;
    const unsigned char *q = c->b + c->p;
    c->p += 4;
    return c->be ? be32(q) : le32(q);
}
static uint64_t c_u64(cur *c)
{
    if (!c_need(c, 8)) return 0;
    const unsigned char *q = c->b + c->p;
    c->p += 8;
    return c->be ? be64(q) : le64(q);
}
static uint32_t c_u16(cur *c)
{
    if (!c_need(c, 2)) return 0;
    const unsigned char *q = c->b + c->p;
    c->p += 2;
    return c->be ? (uint32_t)q[0] << 8 | q[1] : (uint32_t)q[1] << 8 | q[0];
}
static void c_skip(cur *c, uint64_t n) { if (c_need(c, n)) c->p += n; }
static void c_str(cur *c)
{
    if (c->bad) return;
    const unsigned char *z = c->p < c->end ? memchr(c->b + c->p, 0, (size_t)(c->end - c->p)) : NULL;
    if (!z) { c->bad = 1; return; }
    c->p = (uint64_t)(z - c->b) + 1;
}
static void c_align4(cur *c) { uint64_t a = (c->p + 3) & ~(uint64_t)3; c_skip(c, a - c->p); }

/* a count of things of at least `each` bytes still to read: refused when they cannot all be there */
static uint32_t c_count(cur *c, uint64_t each)
{
    uint32_t n = c_u32(c);
    if (!c->bad && (uint64_t)n * each > c->end - c->p) c->bad = 1;
    return c->bad ? 0 : n;
}

/* one type entry (ref: a reference type, format 20 on); its class id */
static int32_t sf_type(cur *c, uint32_t v, int trees, int ref)
{
    int32_t cid = (int32_t)c_u32(c);
    int32_t sti = -1;
    if (v >= 16) c_skip(c, 1);
    if (v >= 17) sti = (int16_t)c_u16(c);
    if (v >= 13) {
        if ((ref && sti >= 0) || (v < 16 && cid < 0) || (v >= 16 && cid == 114)) c_skip(c, 16);
        c_skip(c, 16);
    }
    if (trees) {
        if (v >= 12 || v == 10) {
            uint32_t nn = c_count(c, v >= 19 ? 32 : 24);
            uint32_t sb = c_u32(c);
            c_skip(c, (uint64_t)nn * (v >= 19 ? 32 : 24));
            c_skip(c, sb);
        } else {
            /* nodes in pre-order: type, name, size, index, flags, version, meta flags, child count */
            uint32_t rem[256];
            int lv = 0;
            rem[0] = 1;
            while (lv >= 0 && !c->bad) {
                if (rem[lv] == 0) { --lv; continue; }
                rem[lv]--;
                c_str(c);
                c_str(c);
                c_skip(c, 20);
                uint32_t k = c_u32(c);
                if (k) {
                    if (lv + 1 >= 256) { c->bad = 1; break; }
                    rem[++lv] = k;
                }
            }
        }
        if (v >= 21) {
            if (ref) { c_str(c); c_str(c); c_str(c); }
            else { uint32_t k = c_count(c, 4); c_skip(c, 4 * (uint64_t)k); }
        }
    }
    return cid;
}

/* sorts object indexes by range (a merge sort: stable, no global state) */
static void sort_objs(uint32_t *ix, uint32_t *tmp, size_t n, const sfobj *o)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_objs(ix, tmp, h, o);
    sort_objs(ix + h, tmp, n - h, o);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) {
        const sfobj *a = &o[ix[i]], *b = &o[ix[j]];
        int le = a->at != b->at ? a->at < b->at : a->n != b->n ? a->n < b->n : ix[i] < ix[j];
        tmp[k++] = le ? ix[i++] : ix[j++];
    }
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

/* Reads a serialized file's head from c (the container, or the record's head at its place) and parses it: objects and
 * pieces. f->size: the file's size. */
static int sf_open(sfile *f, const vg_reader *c, uint64_t size, char *err, size_t errlen)
{
    memset(f, 0, sizeof *f);
    unsigned char h[48];
    size_t avail = size < 48 ? (size_t)size : 48;
    if (avail > c->size) avail = (size_t)c->size;
    if (rd(c, 0, h, avail) != VG_OK) { seterr(err, errlen, "unitysf: the header does not read"); return VG_ERR; }
    if (!sf_header(h, avail, size, f)) { seterr(err, errlen, "unitysf: not a serialized file this plugin reads"); return VG_ERR; }
    f->head = malloc(f->data_off ? (size_t)f->data_off : 1);
    if (!f->head) { seterr(err, errlen, "unitysf: out of memory"); return VG_ERR; }
    if (rd(c, 0, f->head, (size_t)f->data_off) != VG_OK) { seterr(err, errlen, "unitysf: the metadata does not read"); sf_free(f); return VG_ERR; }
    uint32_t v = f->version;
    cur C = { f->head, f->meta_at, f->meta_at + f->meta_n, (int)f->big_endian, 0 };
    int32_t *types = NULL;
    uint32_t *ix = NULL, *tmp = NULL;
    c_str(&C);                         /* the Unity version */
    c_skip(&C, 4);                     /* the platform */
    int trees = 1;
    if (v >= 13) { trees = C.p < C.end ? C.b[C.p] != 0 : 0; c_skip(&C, 1); }
    uint32_t nt = c_count(&C, 4);
    types = malloc((nt ? nt : 1) * sizeof *types);
    if (!types) { seterr(err, errlen, "unitysf: out of memory"); sf_free(f); return VG_ERR; }
    for (uint32_t i = 0; i < nt && !C.bad; ++i) types[i] = sf_type(&C, v, trees, 0);
    int big = 0;
    if (v >= 7 && v < 14) big = c_u32(&C) != 0;
    uint32_t no = c_count(&C, 20);
    if (no > VG_MAX_MEMBERS) C.bad = 1;
    f->o = calloc(no ? no : 1, sizeof *f->o);
    if (!f->o) { free(types); seterr(err, errlen, "unitysf: out of memory"); sf_free(f); return VG_ERR; }
    for (uint32_t i = 0; i < no && !C.bad; ++i) {
        sfobj *o = &f->o[i];
        if (big) o->pid = (int64_t)c_u64(&C);
        else if (v < 14) o->pid = (int32_t)c_u32(&C);
        else { c_align4(&C); o->pid = (int64_t)c_u64(&C); }
        uint64_t start = v >= 22 ? c_u64(&C) : c_u32(&C);
        o->n = c_u32(&C);
        int32_t tid = (int32_t)c_u32(&C);
        if (v < 16) o->cls = (int32_t)c_u16(&C);
        else if (tid >= 0 && (uint32_t)tid < nt) o->cls = types[tid];
        else C.bad = 1;
        if (v < 17) c_skip(&C, 2);
        if (v == 15 || v == 16) c_skip(&C, 1);
        if (C.bad) break;
        if (start > size - f->data_off || o->n > size - f->data_off - start) {
            free(types);
            seterr(err, errlen, "unitysf: object %u's data runs past the file's end", i);
            sf_free(f);
            return VG_ERR;
        }
        o->at = f->data_off + start;
    }
    free(types);
    f->no = no;
    if (v >= 11) {
        uint32_t ns = c_count(&C, 8);
        for (uint32_t i = 0; i < ns && !C.bad; ++i) {
            c_skip(&C, 4);
            if (v < 14) c_skip(&C, 4);
            else { c_align4(&C); c_skip(&C, 8); }
        }
    }
    uint32_t ne = c_count(&C, 22);
    for (uint32_t i = 0; i < ne && !C.bad; ++i) { c_str(&C); c_skip(&C, 20); c_str(&C); }
    if (v >= 20) {
        uint32_t nr = c_count(&C, 4);
        for (uint32_t i = 0; i < nr && !C.bad; ++i) sf_type(&C, v, trees, 1);
    }
    c_str(&C);                         /* user information */
    if (C.bad || C.p != C.end) {
        seterr(err, errlen, "unitysf: the metadata does not read as format %u's to its last byte", v);
        sf_free(f);
        return VG_ERR;
    }
    /* the pieces */
    ix = malloc((no ? no : 1) * sizeof *ix);
    tmp = malloc((no ? no : 1) * sizeof *tmp);
    f->p = calloc(no ? no : 1, sizeof *f->p);
    f->piece_of = malloc((no ? no : 1) * sizeof *f->piece_of);
    if (!ix || !tmp || !f->p || !f->piece_of) { free(ix); free(tmp); seterr(err, errlen, "unitysf: out of memory"); sf_free(f); return VG_ERR; }
    size_t m = 0;
    for (uint32_t i = 0; i < no; ++i) {
        f->piece_of[i] = NONE;
        if (f->o[i].n) ix[m++] = i;
    }
    sort_objs(ix, tmp, m, f->o);
    free(tmp);
    uint32_t np = 0;
    uint64_t cat = 0;
    for (size_t i = 0; i < m; ++i) {
        const sfobj *o = &f->o[ix[i]];
        if (np && o->at < f->p[np - 1].at + f->p[np - 1].n) {
            sfpiece *q = &f->p[np - 1];
            uint64_t end = o->at + o->n;
            if (end > q->at + q->n) { cat += end - (q->at + q->n); q->n = end - q->at; }
        } else {
            sfpiece *q = &f->p[np++];
            q->at = o->at;
            q->n = o->n;
            q->content_at = cat;
            cat += o->n;
        }
        f->piece_of[ix[i]] = np - 1;
    }
    free(ix);
    f->np = np;
    f->content_size = cat;
    return VG_OK;
}

/* gap g's range: before piece g (from the end of the one before, or the data's offset), or after the last (g == np) */
static void sf_gap(const sfile *f, uint32_t g, uint64_t *at, uint64_t *n)
{
    uint64_t s = g ? f->p[g - 1].at + f->p[g - 1].n : f->data_off;
    uint64_t e = g < f->np ? f->p[g].at : f->size;
    *at = s;
    *n = e - s;
}

static int sf_recognise(const vg_reader *c)
{
    unsigned char h[48];
    size_t avail = c->size < 48 ? (size_t)c->size : 48;
    if (avail < 20 || rd(c, 0, h, avail) != VG_OK) return 0;
    sfile f;
    if (!sf_header(h, avail, c->size, &f)) return 0;
    /* the Unity version: printable, with a dot, before the metadata's end */
    unsigned char s[32];
    size_t k = f.meta_n < sizeof s ? (size_t)f.meta_n : sizeof s;
    if (rd(c, f.meta_at, s, k) != VG_OK) return 0;
    size_t i = 0;
    int dot = 0;
    while (i < k && s[i] >= 0x20 && s[i] < 0x7F) dot |= s[i++] == '.';
    return i > 0 && i < k && s[i] == 0 && dot;
}

static int sf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sfile f;
    if (sf_open(&f, c, c->size, err, errlen) != VG_OK) return VG_ERR;
    mlist L;
    int rc = VG_ERR;
    if (mlist_init(&L, f.no)) { seterr(err, errlen, "unitysf: out of memory"); goto done; }
    for (uint32_t i = 0; i < f.no; ++i) {
        const sfobj *o = &f.o[i];
        char nm[64];
        int k = snprintf(nm, sizeof nm, "obj/%lld.%ld", (long long)o->pid, (long)o->cls);
        if (mlist_set(&L, i, nm, (size_t)k)) { seterr(err, errlen, "unitysf: out of memory"); goto done; }
        if (o->n) {
            const sfpiece *q = &f.p[f.piece_of[i]];
            L.at[i] = q->content_at + (o->at - q->at);
            L.size[i] = o->n;
        }
    }
    rc = mlist_emit(&L, "unitysf", fn, user, err, errlen);
done:
    mlist_free(&L);
    sf_free(&f);
    return rc;
}

/* what the encoder needs: the parsed head, and where each kept gap is in the record */
typedef struct sflayout {
    sfile f;
    uint64_t container_size, content_size, head_at, head_zn, index_at, index_n;
    uint64_t *kept_at;            /* per gap (np + 1 of them): its bytes' place in the record, or UINT64_MAX (zeros) */
    uint64_t nkept;
} sflayout;

static void sf_free_layout(sflayout *L) { sf_free(&L->f); free(L->kept_at); memset(L, 0, sizeof *L); }

static int sf_load_layout(const vg_reader *record, uint64_t content_size, sflayout *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    uint64_t t[7];
    if (read_trailer(record, SF_MAGIC, t) != VG_OK) { seterr(err, errlen, "unitysf: the record is not a UNITYSF 1 record"); return VG_ERR; }
    L->container_size = t[0]; L->content_size = t[1]; L->head_at = t[2]; L->head_zn = t[3];
    uint64_t head_n = t[4];
    L->index_at = t[5]; L->index_n = t[6];
    uint64_t rend = record->size - TRAILER;
    if (L->content_size != content_size) { seterr(err, errlen, "unitysf: the content is not the size its record says"); return VG_ERR; }
    if (L->head_at > rend || L->head_zn > rend - L->head_at || L->index_at != L->head_at + L->head_zn || L->index_n != rend - L->index_at ||
        head_n < 20 || head_n > UNITY_HEAD_MAX || head_n > L->container_size || L->head_zn > head_n + head_n / 100 + 1024) {
        seterr(err, errlen, "unitysf: the record's trailer is not consistent"); return VG_ERR;
    }
    unsigned char *z = malloc((size_t)L->head_zn + 1), *head = malloc((size_t)head_n);
    if (!z || !head) { free(z); free(head); seterr(err, errlen, "unitysf: out of memory"); return VG_ERR; }
    if (rd(record, L->head_at, z, (size_t)L->head_zn) != VG_OK) { free(z); free(head); seterr(err, errlen, "unitysf: the record's head does not read"); return VG_ERR; }
    uLongf got = (uLongf)head_n;
    int zr = uncompress(head, &got, z, (uLong)L->head_zn);
    free(z);
    if (zr != Z_OK || got != head_n) { free(head); seterr(err, errlen, "unitysf: the record's head does not decompress"); return VG_ERR; }
    mspans ms = { { { head, 0, head_n } }, 1 };
    vg_reader hr = { &ms, head_n, mspans_read };
    int r = sf_open(&L->f, &hr, L->container_size, err, errlen);
    free(head);
    if (r != VG_OK) return VG_ERR;
    if (L->f.data_off != head_n) { seterr(err, errlen, "unitysf: the record's head is not the file's"); return VG_ERR; }
    unsigned char *b = malloc(L->index_n ? (size_t)L->index_n : 1);
    L->kept_at = malloc(((size_t)L->f.np + 1) * sizeof *L->kept_at);
    if (!b || !L->kept_at || rd(record, L->index_at, b, (size_t)L->index_n) != VG_OK) { free(b); seterr(err, errlen, "unitysf: the record's index does not read"); return VG_ERR; }
    for (uint32_t g = 0; g <= L->f.np; ++g) L->kept_at[g] = UINT64_MAX;
    size_t i = 0, n = (size_t)L->index_n;
    uint64_t np = 0, no = 0, nk = 0, d;
    int bad = iv(b, n, &i, &np) || iv(b, n, &i, &no) || iv(b, n, &i, &nk) || np != L->f.np || no != L->f.no || nk > (uint64_t)L->f.np + 1;
    uint64_t g = 0, rat = 0;
    for (uint64_t k = 0; k < nk && !bad; ++k) {
        if (iv(b, n, &i, &d) || d > (uint64_t)L->f.np) { bad = 1; break; }
        g = k ? g + 1 + d : d;
        if (g > L->f.np) { bad = 1; break; }
        uint64_t ga, gn;
        sf_gap(&L->f, (uint32_t)g, &ga, &gn);
        if (gn == 0 || gn > L->head_at - rat) { bad = 1; break; }
        L->kept_at[g] = rat;
        rat += gn;
    }
    free(b);
    if (bad || i != n || rat != L->head_at || L->f.content_size != L->content_size) { seterr(err, errlen, "unitysf: the record's index is not consistent"); return VG_ERR; }
    L->nkept = nk;
    return VG_OK;
}

static int sf_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    sfile f;
    if (sf_open(&f, c, c->size, err, errlen) != VG_OK) return VG_ERR;
    counted cc = { content_out, 0 }, rc_ = { record_out, 0 };
    vg_writer content = { &cc, counted_write }, record = { &rc_, counted_write };
    int rc = VG_ERR;
    size_t bufn = 1u << 20;
    unsigned char *buf = malloc(bufn), *z = NULL;
    uint32_t *kept = malloc(((size_t)f.np + 1) * sizeof *kept);
    uint32_t nk = 0;
    vbuf tail = { 0 }, ix = { 0 };
    sflayout back;
    memset(&back, 0, sizeof back);
    if (!buf || !kept) { seterr(err, errlen, "unitysf: out of memory"); goto done; }
    /* the gaps that are not zeros, then the pieces */
    for (uint32_t g = 0; g <= f.np; ++g) {
        uint64_t ga, gn;
        sf_gap(&f, g, &ga, &gn);
        int zr = gn ? all_zero(c, ga, gn, buf, bufn) : 1;
        if (zr < 0) { seterr(err, errlen, "unitysf: the bytes at %llu do not read", (unsigned long long)ga); goto done; }
        if (!zr) {
            kept[nk++] = g;
            if (copy_range(c, ga, gn, &record, buf, bufn) != VG_OK) { seterr(err, errlen, "unitysf: the record cannot be written"); goto done; }
        }
    }
    for (uint32_t i = 0; i < f.np; ++i)
        if (copy_range(c, f.p[i].at, f.p[i].n, &content, buf, bufn) != VG_OK) { seterr(err, errlen, "unitysf: the content cannot be written"); goto done; }
    if (cc.n != f.content_size) { seterr(err, errlen, "unitysf: internal error: the content's size"); goto done; }
    uint64_t head_at = rc_.n;
    uLongf zn = compressBound((uLong)f.data_off);
    z = malloc((size_t)zn);
    if (!z || compress2(z, &zn, f.head, (uLong)f.data_off, 9) != Z_OK) { seterr(err, errlen, "unitysf: the head does not compress"); goto done; }
    vb_v(&ix, f.np);
    vb_v(&ix, f.no);
    vb_v(&ix, nk);
    for (uint32_t k = 0; k < nk; ++k) vb_v(&ix, k ? kept[k] - kept[k - 1] - 1 : kept[k]);
    vb_put(&tail, z, (size_t)zn);
    vb_put(&tail, ix.p, ix.n);
    uint64_t t[7] = { f.size, f.content_size, head_at, zn, f.data_off, head_at + zn, ix.n };
    put_trailer(&tail, SF_MAGIC, t);
    if (tail.oom || ix.oom) { seterr(err, errlen, "unitysf: out of memory"); goto done; }
    /* the record read back as the encoder reads it must give this layout (the kept gaps' bytes are not needed for it) */
    {
        mspans ms = { { { tail.p, head_at, tail.n } }, 1 };
        vg_reader br = { &ms, head_at + tail.n, mspans_read };
        if (sf_load_layout(&br, f.content_size, &back, err, errlen) != VG_OK) goto done;
        int same = back.f.np == f.np && back.f.no == f.no && back.nkept == nk && back.f.data_off == f.data_off && memcmp(back.f.head, f.head, (size_t)f.data_off) == 0;
        for (uint32_t i = 0; same && i < f.np; ++i)
            same = back.f.p[i].at == f.p[i].at && back.f.p[i].n == f.p[i].n && back.f.p[i].content_at == f.p[i].content_at;
        for (uint32_t k = 0; same && k < nk; ++k) same = back.kept_at[kept[k]] != UINT64_MAX;
        if (!same) { seterr(err, errlen, "unitysf: the record's layout does not read back as written"); goto done; }
    }
    if (record.write(record.ctx, tail.p, tail.n) != VG_OK) { seterr(err, errlen, "unitysf: the record cannot be written"); goto done; }
    rc = VG_OK;
done:
    free(buf);
    free(z);
    free(kept);
    free(tail.p);
    free(ix.p);
    sf_free_layout(&back);
    sf_free(&f);
    return rc;
}

static uint64_t sf_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint64_t t[7];
    if (read_trailer(record, SF_MAGIC, t) != VG_OK) { seterr(err, errlen, "unitysf: the record is not a UNITYSF 1 record"); return UINT64_MAX; }
    if (t[1] != content->size) { seterr(err, errlen, "unitysf: the content is not the size its record says"); return UINT64_MAX; }
    return t[0];
}

typedef struct sfenc { sflayout L; const vg_reader *content, *record; } sfenc;

static void sf_encoder_close(void *h)
{
    sfenc *e = h;
    if (!e) return;
    sf_free_layout(&e->L);
    free(e);
}

static void *sf_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sfenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "unitysf: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    if (sf_load_layout(record, content->size, &e->L, err, errlen) != VG_OK) { sf_encoder_close(e); return NULL; }
    return e;
}

static int sf_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    sfenc *e = h;
    const sfile *f = &e->L.f;
    unsigned char *o = buf;
    if (at > e->L.container_size || n > e->L.container_size - at) { seterr(err, errlen, "unitysf: read past the file's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at < f->data_off) {
            k = f->data_off - at < n ? (size_t)(f->data_off - at) : n;
            memcpy(o, f->head + at, k);
        } else {
            /* the first piece that ends after `at` */
            uint32_t lo = 0, hi = f->np;
            while (lo < hi) {
                uint32_t mid = lo + (hi - lo) / 2;
                if (f->p[mid].at + f->p[mid].n <= at) lo = mid + 1; else hi = mid;
            }
            if (lo < f->np && at >= f->p[lo].at) {
                const sfpiece *q = &f->p[lo];
                k = q->at + q->n - at < n ? (size_t)(q->at + q->n - at) : n;
                if (rd(e->content, q->content_at + (at - q->at), o, k) != VG_OK) { seterr(err, errlen, "unitysf: the content does not read"); return VG_ERR; }
            } else {
                uint64_t ga, gn;
                sf_gap(f, lo, &ga, &gn);
                k = ga + gn - at < n ? (size_t)(ga + gn - at) : n;
                if (e->L.kept_at[lo] == UINT64_MAX) memset(o, 0, k);
                else if (rd(e->record, e->L.kept_at[lo] + (at - ga), o, k) != VG_OK) { seterr(err, errlen, "unitysf: the record does not read"); return VG_ERR; }
            }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t sf_record_kept(const vg_reader *record);
static uint64_t fs_record_kept(const vg_reader *record);
static uint64_t fs_record_kept2(const vg_reader *record);
static uint64_t fs_record_kept3(const vg_reader *record);

const vg_plugin vg_plugin_unitysf = {
    VG_PLUGIN_ABI, "UNITYSF", 1,
    "Unity serialized file (.assets, levelN, globalgamemanagers, a bundle's CAB file), formats 9 to 22: its objects",
    sf_recognise, sf_list, sf_decode, sf_encoded_size, sf_encoder_open, sf_encode, sf_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sf_record_kept
};

/* ================================================================================================================== */
/* ---- UNITYFS: UnityFS bundles ------------------------------------------------------------------------------------- */
/* ================================================================================================================== */

enum { K_STORED = 0, K_LZ4 = 1, K_LZMA = 2, K_RAW = 3 };
#define FS_SET 4u

typedef struct fsblock {
    uint32_t usz, csz;
    uint16_t flags;
    uint8_t kind;                 /* the record's kind (decode decides it; the encoder reads it) */
    uint64_t setting;
    uint64_t at, content_at;      /* its stored bytes in the file, its decoded bytes in the content */
    uint64_t rec_at;              /* RAW: its stored bytes in the record */
} fsblock;

typedef struct fsnode { uint64_t off, size; uint32_t name_at, name_n; } fsnode;

typedef struct fsbundle {
    uint32_t ver;                 /* the plugin version reading it */
    uint32_t format, flags;
    uint64_t size, hdr_end, bi_at, cbi, ubi, data_at, data_end, content_size;
    unsigned char *bi;            /* the blocks info, decoded */
    fsblock *b;
    uint32_t nb;
    fsnode *nd;
    uint32_t nn;
} fsbundle;

static void fs_free(fsbundle *B)
{
    free(B->bi);
    free(B->b);
    free(B->nd);
    memset(B, 0, sizeof *B);
}

/* decodes an LZMA block (5 property bytes, then the stream) of exactly un decoded bytes; *mark: it ends in an end
 * marker. VG_OK when the stream decodes to un bytes using all of its n bytes. */
static int lzma_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t un, int *mark)
{
    if (n < 5) return VG_ERR;
    size_t dl, sl;
    int st;
    if (lzma1_decode_mem(src, src + 5, n - 5, dst, un, LZ1_EXACT, &dl, &sl, &st) != 0 || dl != un || sl != n - 5) return VG_ERR;
    *mark = st == LZ1_STATUS_MARK;
    return VG_OK;
}

/* decodes a blocks info or a block of compression `comp` (0 none, 1 LZMA, 2-3 LZ4) */
static int fs_unpack(unsigned comp, const unsigned char *src, size_t n, unsigned char *dst, size_t un)
{
    int mark;
    switch (comp) {
    case 0: if (n != un) return VG_ERR; memcpy(dst, src, n); return VG_OK;
    case 1: return lzma_decode(src, n, dst, un, &mark);
    case 2: case 3:
        if (n > INT32_MAX || un > INT32_MAX) return VG_ERR;
        return lz4x_block_decode(src, n, dst, un, 0) == (long)un ? VG_OK : VG_ERR;
    default: return VG_ERR;
    }
}

/* Parses a bundle from c (the container, or the record's head and tail at their places; its first `prefix` bytes read):
 * header, blocks info, blocks and nodes. */
static int fs_open(fsbundle *B, const vg_reader *c, uint64_t size, uint64_t prefix, uint32_t ver, char *err, size_t errlen)
{
    memset(B, 0, sizeof *B);
    B->ver = ver;
    unsigned char h[256];
    size_t avail = size < sizeof h ? (size_t)size : sizeof h;
    if (avail > prefix) avail = (size_t)prefix;
    if (avail < 40 || rd(c, 0, h, avail) != VG_OK || memcmp(h, "UnityFS", 8) != 0) { seterr(err, errlen, "unityfs: not a UnityFS bundle"); return VG_ERR; }
    B->format = be32(h + 8);
    if (B->format < 6 || B->format > 8) { seterr(err, errlen, "unityfs: format %u is not one this plugin reads", B->format); return VG_ERR; }
    size_t p = 12;
    for (int s = 0; s < 2; ++s) {
        const unsigned char *z = memchr(h + p, 0, avail - p);
        if (!z || (size_t)(z - (h + p)) > 64) { seterr(err, errlen, "unityfs: the header's version strings do not end"); return VG_ERR; }
        p = (size_t)(z - h) + 1;
    }
    if (p + 20 > avail) { seterr(err, errlen, "unityfs: the header does not fit the file"); return VG_ERR; }
    B->size = be64(h + p);
    B->cbi = be32(h + p + 8);
    B->ubi = be32(h + p + 12);
    B->flags = be32(h + p + 16);
    p += 20;
    if (B->size != size) { seterr(err, errlen, "unityfs: the header's size is not the file's"); return VG_ERR; }
    B->hdr_end = B->format >= 7 ? (p + 15) & ~(uint64_t)15 : p;
    if (B->cbi > size || B->ubi > UNITY_HEAD_MAX || B->ubi < 24 || B->hdr_end > size) { seterr(err, errlen, "unityfs: the blocks info's sizes do not fit"); return VG_ERR; }
    if (B->flags & 0x80) {
        B->bi_at = size - B->cbi;
        B->data_at = B->hdr_end;
        if (B->bi_at < B->hdr_end) { seterr(err, errlen, "unityfs: the blocks info overlaps the header"); return VG_ERR; }
    } else {
        B->bi_at = B->hdr_end;
        if (B->cbi > size - B->hdr_end) { seterr(err, errlen, "unityfs: the blocks info runs past the file's end"); return VG_ERR; }
        B->data_at = B->hdr_end + B->cbi;
    }
    if (B->flags & 0x200) B->data_at = (B->data_at + 15) & ~(uint64_t)15;
    unsigned comp = B->flags & 0x3F;
    unsigned char *raw = malloc(B->cbi ? (size_t)B->cbi : 1);
    B->bi = malloc((size_t)B->ubi);
    if (!raw || !B->bi) { free(raw); fs_free(B); seterr(err, errlen, "unityfs: out of memory"); return VG_ERR; }
    if (rd(c, B->bi_at, raw, (size_t)B->cbi) != VG_OK) { free(raw); fs_free(B); seterr(err, errlen, "unityfs: the blocks info does not read"); return VG_ERR; }
    int ur = fs_unpack(comp, raw, (size_t)B->cbi, B->bi, (size_t)B->ubi);
    free(raw);
    if (ur != VG_OK) { fs_free(B); seterr(err, errlen, "unityfs: the blocks info (compression %u) does not decode", comp); return VG_ERR; }
    const unsigned char *bi = B->bi;
    uint64_t q = 16, n = B->ubi;
    uint32_t nb = be32(bi + q);
    q += 4;
    if (nb > (n - q) / 10 || nb > VG_MAX_MEMBERS) { fs_free(B); seterr(err, errlen, "unityfs: the blocks info's block count does not fit it"); return VG_ERR; }
    B->b = calloc(nb ? nb : 1, sizeof *B->b);
    if (!B->b) { fs_free(B); seterr(err, errlen, "unityfs: out of memory"); return VG_ERR; }
    uint64_t at = B->data_at, cat = 0, lim = (B->flags & 0x80) ? B->bi_at : size;
    if (at > lim) { fs_free(B); seterr(err, errlen, "unityfs: the data begins past the file's end"); return VG_ERR; }
    for (uint32_t i = 0; i < nb; ++i, q += 10) {
        fsblock *b = &B->b[i];
        b->usz = be32(bi + q);
        b->csz = be32(bi + q + 4);
        b->flags = (uint16_t)(bi[q + 8] << 8 | bi[q + 9]);
        if (ver >= 2 && b->usz > FS_BLOCK_MAX2) { fs_free(B); seterr(err, errlen, "unityfs: block %u decodes to more than %u bytes", i, FS_BLOCK_MAX2); return VG_ERR; }
        if ((ver < 2 && b->usz > FS_BLOCK_MAX) || b->csz > lim - at) { fs_free(B); seterr(err, errlen, "unityfs: block %u runs past the data's end", i); return VG_ERR; }
        b->at = at;
        b->content_at = cat;
        at += b->csz;
        cat += b->usz;
    }
    B->nb = nb;
    B->data_end = at;
    B->content_size = cat;
    if (q + 4 > n) { fs_free(B); seterr(err, errlen, "unityfs: the blocks info has no node count"); return VG_ERR; }
    uint32_t nn = be32(bi + q);
    q += 4;
    if (nn > (n - q) / 21 || nn > VG_MAX_MEMBERS) { fs_free(B); seterr(err, errlen, "unityfs: the blocks info's node count does not fit it"); return VG_ERR; }
    B->nd = calloc(nn ? nn : 1, sizeof *B->nd);
    if (!B->nd) { fs_free(B); seterr(err, errlen, "unityfs: out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < nn; ++i) {
        fsnode *d = &B->nd[i];
        if (q + 21 > n) { fs_free(B); seterr(err, errlen, "unityfs: node %u runs past the blocks info", i); return VG_ERR; }
        d->off = be64(bi + q);
        d->size = be64(bi + q + 8);
        q += 20;
        const unsigned char *z = memchr(bi + q, 0, (size_t)(n - q));
        if (!z) { fs_free(B); seterr(err, errlen, "unityfs: node %u's path does not end", i); return VG_ERR; }
        d->name_at = (uint32_t)q;
        d->name_n = (uint32_t)(z - (bi + q));
        q += d->name_n + 1;
        if (d->off > cat || d->size > cat - d->off) { fs_free(B); seterr(err, errlen, "unityfs: node %u lies outside the decoded data", i); return VG_ERR; }
        if (d->name_n > VG_MAX_PATH) { fs_free(B); seterr(err, errlen, "unityfs: node %u's path is longer than %u bytes", i, VG_MAX_PATH); return VG_ERR; }
    }
    B->nn = nn;
    return VG_OK;
}

static int fs_recognise(const vg_reader *c)
{
    unsigned char h[64];
    size_t avail = c->size < sizeof h ? (size_t)c->size : sizeof h;
    if (avail < 40 || rd(c, 0, h, avail) != VG_OK || memcmp(h, "UnityFS", 8) != 0) return 0;
    uint32_t f = be32(h + 8);
    return f >= 6 && f <= 8;
}

static int fs_list_v(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen, uint32_t ver)
{
    fsbundle B;
    if (fs_open(&B, c, c->size, c->size, ver, err, errlen) != VG_OK) return VG_ERR;
    mlist L;
    int rc = VG_ERR;
    char *out = malloc(3 * (size_t)VG_MAX_PATH + 16);
    if (!out || mlist_init(&L, B.nn)) { free(out); fs_free(&B); seterr(err, errlen, "unityfs: out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < B.nn; ++i) {
        const fsnode *d = &B.nd[i];
        size_t k = clean_path(B.bi + d->name_at, d->name_n, out);
        if (mlist_set(&L, i, out, k)) { seterr(err, errlen, "unityfs: node %u's path is too long", i); goto done; }
        L.at[i] = d->off;
        L.size[i] = d->size;
    }
    rc = mlist_emit(&L, "unityfs", fn, user, err, errlen);
done:
    free(out);
    mlist_free(&L);
    fs_free(&B);
    return rc;
}

static int fs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return fs_list_v(c, fn, user, err, errlen, 1); }
static int fs_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return fs_list_v(c, fn, user, err, errlen, 2); }
static int fs_list3(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return fs_list_v(c, fn, user, err, errlen, 3); }

/* ---- making blocks again ------------------------------------------------------------------------------------------ */

typedef struct maker {
    lz4x *lz4;
    unsigned char *out;
    size_t cap;
} maker;

static void maker_free(maker *m) { lz4x_free(m->lz4); free(m->out); memset(m, 0, sizeof *m); }

static int maker_room(maker *m, size_t n)
{
    if (n <= m->cap) return VG_OK;
    unsigned char *q = realloc(m->out, n);
    if (!q) return VG_ERR;
    m->out = q;
    m->cap = n;
    return VG_OK;
}

static int lzma_props_ok(uint64_t s) { uint64_t pr = s >> 10, fb = (s >> 1) & 511; return (pr & 0xFF) < 9 * 5 * 5 && fb >= 5 && fb <= 273 && (s >> 50) == 0; }
/* (version 3) an LZMA setting's bit 50: the block is the LZMA SDK 19.00's encoder's (lzmaenc19.h), not the 9.20's */
#define FS_ENC19 ((uint64_t)1 << 50)
static int lzma_setting_ok(uint64_t s, uint32_t ver) { return lzma_props_ok(ver >= 3 ? s & ~FS_ENC19 : s); }

/* the stored bytes of src[0, n) made with (kind, setting) into m->out; their count, or SIZE_MAX */
static size_t make_block(maker *m, int kind, uint64_t setting, const unsigned char *src, size_t n)
{
    if (kind == K_LZ4) {
        if (n > 0x7E000000u || setting > 12) return SIZE_MAX;
        size_t bound = LZ4X_BOUND(n);
        if (maker_room(m, bound + 1) != VG_OK) return SIZE_MAX;
        if (!m->lz4 && !(m->lz4 = lz4x_new())) return SIZE_MAX;
        /* 0: LZ4_compress_default; 10-12: LZ4HC at that level (lz4 1.9.4's decisions, lz4x.h; the other levels are
         * never tried, so never in a record) */
        long r = lz4x_v194(m->lz4, src, n, (int)setting, m->out, bound);
        return r > 0 || n == 0 ? (size_t)r : SIZE_MAX;
    }
    if (kind == K_LZMA) {
        const int e19 = (setting & FS_ENC19) != 0;   /* (only version 3 makes or reads such a setting) */
        if (e19) setting &= ~FS_ENC19;
        if (!lzma_props_ok(setting)) return SIZE_MAX;
        uint64_t pr = setting >> 10;
        unsigned d = (unsigned)(pr & 0xFF);
        const int fb = (int)((setting >> 1) & 511), em = (int)(setting & 1);
        size_t cap = n + n / 2 + 65536;
        if (maker_room(m, cap + 5) != VG_OK) return SIZE_MAX;
        size_t ol = cap;
        if (e19) {
            if (lzma19_encode(src, n, (uint32_t)(pr >> 8), (int)(d % 9), (int)(d / 9 % 5), (int)(d / 45), fb, 1, 1, 4, 0, em, m->out, m->out + 5, &ol) != 0)
                return SIZE_MAX;
            return (size_t)ol + 5;
        }
        if (lzma_sdk920_encode(src, n, (uint32_t)(pr >> 8), (int)(d % 9), (int)(d / 9 % 5), (int)(d / 45), fb, 1, 1, 4, em, m->out, m->out + 5, &ol) != 0)
            return SIZE_MAX;
        return (size_t)ol + 5;
    }
    return SIZE_MAX;
}

/* ---- (version 2) LZMA blocks made again a piece at a time ----------------------------------------------------------- */

/* An LZMA block above FS_LZMA_REMAKE_MAX (Unity's streamed bundles: one LZMA block of the whole data, KSP Breaking
 * Ground's 608 MB serenity_assets) is made by Lzma1Step: the same encoder's bytes, from its decoded bytes read a piece
 * at a time, so neither the block nor its stored bytes are ever whole in memory when it is read. Its first 5 bytes are
 * the properties the SDK writes (lc lp pb, the dictionary rounded up to 2^i or 3 * 2^i). */

/* the dictionary the LZMA SDK 9.20 writes in its properties for `d` (LzmaEnc_WriteProperties) */
static uint32_t sdk_dict_written(uint32_t d)
{
    if (d == 0) d = 1u << 24;
    for (int i = 11; i <= 30; ++i) {
        if (d <= (2u << i)) return 2u << i;
        if (d <= (3u << i)) return 3u << i;
    }
    return d;
}

/* (version 3) the dictionary the LZMA SDK 19.00 writes: from 4 MiB up, rounded up to a whole MiB */
static uint32_t sdk19_dict_written(uint32_t d)
{
    if (d >= (1u << 22)) return d < 0xFFFFFFFFu - 0xFFFFFu ? (d + 0xFFFFFu) & ~0xFFFFFu : d;
    return sdk_dict_written(d);
}

static void stream_props(uint64_t setting, unsigned char pr[5])
{
    const uint64_t p = (setting & ~FS_ENC19) >> 10;
    pr[0] = (unsigned char)(p & 0xFF);
    const uint32_t d = (setting & FS_ENC19) ? sdk19_dict_written((uint32_t)(p >> 8)) : sdk_dict_written((uint32_t)(p >> 8));
    for (int i = 0; i < 4; ++i) pr[1 + i] = (unsigned char)(d >> (8 * i));
}

/* a streamed block's encoder: the SDK 9.20's (Lzma1Step) or, for a version 3 setting of FS_ENC19, the 19.00's (lzma19) */
typedef struct lzst { Lzma1Step *a; lzma19 *b; } lzst;

static int lzst_new(lzst *z, uint64_t setting, Lzma2StepRead read, void *arg, uint64_t size)
{
    z->a = NULL; z->b = NULL;
    const int e19 = (setting & FS_ENC19) != 0;
    setting &= ~FS_ENC19;
    if (!lzma_props_ok(setting)) return VG_ERR;
    const uint64_t pr = setting >> 10;
    const unsigned d = (unsigned)(pr & 0xFF);
    const int fb = (int)((setting >> 1) & 511), em = (int)(setting & 1);
    if (e19) z->b = lzma19_new((uint32_t)(pr >> 8), (int)(d % 9), (int)(d / 9 % 5), (int)(d / 45), fb, 1, 1, 4, 0, em, read, arg, size);
    else z->a = Lzma1StepNew(0, (uint32_t)(pr >> 8), (int)(d % 9), (int)(d / 9 % 5), (int)(d / 45), fb, 1, 1, 4, em, read, arg, size);
    return z->a || z->b ? VG_OK : VG_ERR;
}
static int lzst_next(lzst *z, const uint8_t **out, size_t *n, int *end) { return z->b ? lzma19_next(z->b, out, n, end) : Lzma1StepNext(z->a, out, n, end); }
static uint64_t lzst_out(const lzst *z) { return z->b ? lzma19_out(z->b) : Lzma1StepOut(z->a); }
static size_t lzst_memory(const lzst *z) { return z->b ? lzma19_memory(z->b) : Lzma1StepMemory(z->a); }
static int lzst_clone(lzst *to, const lzst *from)
{
    to->a = from->a ? Lzma1StepClone(from->a) : NULL;
    to->b = from->b ? lzma19_clone(from->b) : NULL;
    return to->a || to->b ? VG_OK : VG_ERR;
}
static void lzst_free(lzst *z) { Lzma1StepFree(z->a); lzma19_free(z->b); z->a = NULL; z->b = NULL; }
static int lzst_live(const lzst *z) { return z->a || z->b; }

typedef struct memsrc { const unsigned char *p; uint64_t n; } memsrc;
static size_t memsrc_read(void *arg, uint64_t off, uint8_t *buf, size_t n)
{
    const memsrc *m = arg;
    if (off >= m->n) return 0;
    if (n > m->n - off) n = (size_t)(m->n - off);
    memcpy(buf, m->p + off, n);
    return n;
}

/* 1: the block of `setting` made from dec[0, un) is src[0, csz), compared as it is made (it stops at the first byte that
 * differs); 0: not */
static int stream_same(uint64_t setting, const unsigned char *dec, size_t un, const unsigned char *src, size_t csz)
{
    unsigned char pr[5];
    stream_props(setting, pr);
    if (csz < 5 || memcmp(pr, src, 5) != 0) return 0;
    memsrc m = { dec, un };
    lzst st;
    if (lzst_new(&st, setting, memsrc_read, &m, un) != VG_OK) return 0;
    size_t at = 5;
    int end = 0, same = 1;
    while (same && !end) {
        const uint8_t *b;
        size_t n;
        if (lzst_next(&st, &b, &n, &end) != 0 || n > csz - at || memcmp(b, src + at, n) != 0) { same = 0; break; }
        at += n;
    }
    lzst_free(&st);
    return same && at == csz;
}

/* ---- decode ------------------------------------------------------------------------------------------------------- */

/* the index: the number of blocks, then per block its code and, when it changes, its setting */
static void fs_put_index(vbuf *b, const fsbundle *B)
{
    uint64_t last[4] = { UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX };
    vb_v(b, B->nb);
    for (uint32_t i = 0; i < B->nb; ++i) {
        const fsblock *k = &B->b[i];
        int set = (k->kind == K_LZ4 || k->kind == K_LZMA) && k->setting != last[k->kind];
        vb_v(b, k->kind | (set ? FS_SET : 0));
        if (set) { vb_v(b, k->setting); last[k->kind] = k->setting; }
    }
}

typedef struct fslayout {
    fsbundle B;
    uint64_t container_size, content_size, head_at, head_n, tail_n, index_at, index_n;
    unsigned char *head, *tail;
} fslayout;

static void fs_free_layout(fslayout *L) { fs_free(&L->B); free(L->head); free(L->tail); memset(L, 0, sizeof *L); }

static int fs_load_layout(const vg_reader *record, uint64_t content_size, fslayout *L, uint32_t ver, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    uint64_t t[7];
    if (read_trailer(record, fs_magic(ver), t) != VG_OK) { seterr(err, errlen, "unityfs: the record is not a UNITYFS %u record", ver); return VG_ERR; }
    L->container_size = t[0]; L->content_size = t[1]; L->head_at = t[2]; L->head_n = t[3]; L->tail_n = t[4];
    L->index_at = t[5]; L->index_n = t[6];
    uint64_t rend = record->size - TRAILER;
    if (L->content_size != content_size) { seterr(err, errlen, "unityfs: the content is not the size its record says"); return VG_ERR; }
    if (L->head_at > rend || L->head_n > rend - L->head_at || L->tail_n > rend - L->head_at - L->head_n ||
        L->index_at != L->head_at + L->head_n + L->tail_n || L->index_n != rend - L->index_at ||
        L->head_n > UNITY_HEAD_MAX || L->tail_n > UNITY_HEAD_MAX || L->head_n > L->container_size || L->tail_n > L->container_size - L->head_n) {
        seterr(err, errlen, "unityfs: the record's trailer is not consistent"); return VG_ERR;
    }
    L->head = malloc(L->head_n ? (size_t)L->head_n : 1);
    L->tail = malloc(L->tail_n ? (size_t)L->tail_n : 1);
    if (!L->head || !L->tail) { seterr(err, errlen, "unityfs: out of memory"); return VG_ERR; }
    if (rd(record, L->head_at, L->head, (size_t)L->head_n) != VG_OK || rd(record, L->head_at + L->head_n, L->tail, (size_t)L->tail_n) != VG_OK) {
        seterr(err, errlen, "unityfs: the record's head does not read"); return VG_ERR;
    }
    mspans ms = { { { L->head, 0, L->head_n }, { L->tail, L->container_size - L->tail_n, L->tail_n } }, 2 };
    vg_reader hr = { &ms, L->container_size, mspans_read };
    if (fs_open(&L->B, &hr, L->container_size, L->head_n, ver, err, errlen) != VG_OK) return VG_ERR;
    fsbundle *B = &L->B;
    if (B->data_at != L->head_n || B->data_end != L->container_size - L->tail_n || B->content_size != L->content_size) {
        seterr(err, errlen, "unityfs: the record's head and tail are not the bundle's"); return VG_ERR;
    }
    unsigned char *b = malloc(L->index_n ? (size_t)L->index_n : 1);
    if (!b || rd(record, L->index_at, b, (size_t)L->index_n) != VG_OK) { free(b); seterr(err, errlen, "unityfs: the record's index does not read"); return VG_ERR; }
    size_t i = 0, n = (size_t)L->index_n;
    uint64_t nb, code, last[4] = { UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX }, rat = 0;
    int bad = iv(b, n, &i, &nb) || nb != B->nb;
    for (uint32_t k = 0; k < B->nb && !bad; ++k) {
        fsblock *x = &B->b[k];
        if (iv(b, n, &i, &code) || code > 7) { bad = 1; break; }
        x->kind = (uint8_t)(code & 3);
        unsigned comp = x->flags & 0x3F;
        if (x->kind == K_STORED && (comp != 0 || x->usz != x->csz)) { bad = 1; break; }
        if (x->kind == K_LZ4 && comp != 2 && comp != 3) { bad = 1; break; }
        if (x->kind == K_LZMA && (comp != 1 || (ver < 2 && x->usz > FS_LZMA_REMAKE_MAX))) { bad = 1; break; }
        if (x->kind == K_RAW && comp > 3) { bad = 1; break; }
        if (code & FS_SET) {
            if ((x->kind != K_LZ4 && x->kind != K_LZMA) || iv(b, n, &i, &last[x->kind])) { bad = 1; break; }
        }
        if (x->kind == K_LZ4 || x->kind == K_LZMA) {
            if (last[x->kind] == UINT64_MAX || (x->kind == K_LZ4 ? last[x->kind] > 12 : !lzma_setting_ok(last[x->kind], ver))) { bad = 1; break; }
            x->setting = last[x->kind];
        }
        if (x->kind == K_RAW) {
            if (x->csz > L->head_at - rat) { bad = 1; break; }
            x->rec_at = rat;
            rat += x->csz;
        }
    }
    free(b);
    if (bad || i != n || rat != L->head_at) { seterr(err, errlen, "unityfs: the record's index is not consistent"); return VG_ERR; }
    return VG_OK;
}

static int fs_decode_v(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen, uint32_t ver)
{
    fsbundle B;
    if (fs_open(&B, c, c->size, c->size, ver, err, errlen) != VG_OK) return VG_ERR;
    counted cc = { content_out, 0 }, rc_ = { record_out, 0 };
    vg_writer content = { &cc, counted_write }, record = { &rc_, counted_write };
    int rc = VG_ERR;
    size_t bufn = 1u << 20;
    unsigned char *buf = malloc(bufn), *src = NULL, *dec = NULL;
    size_t src_cap = 0, dec_cap = 0;
    maker mk = { 0 };
    vbuf tail = { 0 }, ix = { 0 };
    fslayout back;
    memset(&back, 0, sizeof back);
    uint64_t last[4] = { UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX };
    unsigned fails[4] = { 0 }, wins[4] = { 0 };
    if (!buf) { seterr(err, errlen, "unityfs: out of memory"); goto done; }
    for (uint32_t i = 0; i < B.nb; ++i) {
        fsblock *x = &B.b[i];
        unsigned comp = x->flags & 0x3F;
        if (comp == 0) {
            if (x->usz != x->csz) { seterr(err, errlen, "unityfs: stored block %u's sizes differ", i); goto done; }
            x->kind = K_STORED;
            if (copy_range(c, x->at, x->csz, &content, buf, bufn) != VG_OK) { seterr(err, errlen, "unityfs: the content cannot be written"); goto done; }
            continue;
        }
        if (comp > 3) { seterr(err, errlen, "unityfs: block %u's compression %u is not one this plugin reads", i, comp); goto done; }
        if (x->csz > src_cap) {
            unsigned char *s2 = realloc(src, x->csz);
            if (!s2) { seterr(err, errlen, "unityfs: out of memory (a block of %u bytes)", x->csz); goto done; }
            src = s2; src_cap = x->csz;
        }
        if ((size_t)x->usz + 1 > dec_cap) {
            unsigned char *d2 = realloc(dec, (size_t)x->usz + 1);
            if (!d2) { seterr(err, errlen, "unityfs: out of memory (a block of %u bytes)", x->usz); goto done; }
            dec = d2; dec_cap = (size_t)x->usz + 1;
        }
        if (rd(c, x->at, src, x->csz) != VG_OK) { seterr(err, errlen, "unityfs: block %u does not read", i); goto done; }
        int mark = 0;
        if (comp == 1 ? lzma_decode(src, x->csz, dec, x->usz, &mark) != VG_OK : fs_unpack(comp, src, x->csz, dec, x->usz) != VG_OK) {
            seterr(err, errlen, "unityfs: block %u (compression %u) does not decode to its %u bytes", i, comp, x->usz); goto done;
        }
        /* made again? */
        int kind = comp == 1 ? K_LZMA : K_LZ4;
        x->kind = K_RAW;
        const int streamed = kind == K_LZMA && x->usz > FS_LZMA_REMAKE_MAX;   /* (version 2: made again a piece at a time) */
        if (!(fails[kind] >= 16 && !wins[kind]) && !(streamed && ver < 2)) {
            uint64_t cand[4];
            int nc = 0;
            if (last[kind] != UINT64_MAX) cand[nc++] = last[kind];
            if (kind == K_LZ4) {
                cand[nc++] = 12;
                if (comp == 2) cand[nc++] = 0;
            } else {
                uint64_t pr = (uint64_t)src[0] | (uint64_t)src[1] << 8 | (uint64_t)src[2] << 16 | (uint64_t)src[3] << 24 | (uint64_t)src[4] << 32;
                cand[nc++] = pr << 10 | 64u << 1 | (unsigned)mark;
                if (ver >= 3) cand[nc++] = (pr << 10 | 64u << 1 | (unsigned)mark) | FS_ENC19;   /* (Unity 2019.3 on: the SDK 19.00's) */
            }
            for (int k = 0; k < nc; ++k) {
                int seen = 0;
                for (int j = 0; j < k; ++j) seen |= cand[j] == cand[k];
                if (seen) continue;
                if (streamed) {
                    if (stream_same(cand[k], dec, x->usz, src, x->csz)) { x->kind = (uint8_t)kind; x->setting = cand[k]; break; }
                    continue;
                }
                size_t r = make_block(&mk, kind, cand[k], dec, x->usz);
                if (r == x->csz && memcmp(mk.out, src, r) == 0) { x->kind = (uint8_t)kind; x->setting = cand[k]; break; }
            }
            if (x->kind == kind) { wins[kind]++; last[kind] = x->setting; } else fails[kind]++;
        }
        if (x->kind == K_RAW) {
            x->rec_at = rc_.n;
            if (record.write(record.ctx, src, x->csz) != VG_OK) { seterr(err, errlen, "unityfs: the record cannot be written"); goto done; }
        }
        if (x->usz && content.write(content.ctx, dec, x->usz) != VG_OK) { seterr(err, errlen, "unityfs: the content cannot be written"); goto done; }
    }
    if (cc.n != B.content_size) { seterr(err, errlen, "unityfs: internal error: the content's size"); goto done; }
    uint64_t head_at = rc_.n, head_n = B.data_at, tail_n = B.size - B.data_end;
    if (head_n > UNITY_HEAD_MAX || tail_n > UNITY_HEAD_MAX) { seterr(err, errlen, "unityfs: the bytes around the blocks are too many"); goto done; }
    unsigned char *ht = malloc((size_t)(head_n + tail_n) + 1);
    if (!ht) { seterr(err, errlen, "unityfs: out of memory"); goto done; }
    if (rd(c, 0, ht, (size_t)head_n) != VG_OK || rd(c, B.data_end, ht + head_n, (size_t)tail_n) != VG_OK) { free(ht); seterr(err, errlen, "unityfs: the header does not read"); goto done; }
    vb_put(&tail, ht, (size_t)(head_n + tail_n));
    free(ht);
    fs_put_index(&ix, &B);
    vb_put(&tail, ix.p, ix.n);
    uint64_t t[7] = { B.size, B.content_size, head_at, head_n, tail_n, head_at + head_n + tail_n, ix.n };
    put_trailer(&tail, fs_magic(ver), t);
    if (tail.oom || ix.oom) { seterr(err, errlen, "unityfs: out of memory"); goto done; }
    {
        mspans ms = { { { tail.p, head_at, tail.n } }, 1 };
        vg_reader br = { &ms, head_at + tail.n, mspans_read };
        if (fs_load_layout(&br, B.content_size, &back, ver, err, errlen) != VG_OK) goto done;
        int same = back.B.nb == B.nb && back.B.nn == B.nn && back.B.data_at == B.data_at && back.B.data_end == B.data_end;
        for (uint32_t i = 0; same && i < B.nb; ++i) {
            const fsblock *x = &B.b[i], *y = &back.B.b[i];
            same = x->at == y->at && x->csz == y->csz && x->usz == y->usz && x->content_at == y->content_at && x->kind == y->kind &&
                   (x->kind == K_RAW ? x->rec_at == y->rec_at : x->kind == K_STORED || x->setting == y->setting);
        }
        if (!same) { seterr(err, errlen, "unityfs: the record's layout does not read back as written"); goto done; }
    }
    if (record.write(record.ctx, tail.p, tail.n) != VG_OK) { seterr(err, errlen, "unityfs: the record cannot be written"); goto done; }
    rc = VG_OK;
done:
    free(buf);
    free(src);
    free(dec);
    maker_free(&mk);
    free(tail.p);
    free(ix.p);
    fs_free_layout(&back);
    fs_free(&B);
    return rc;
}

static int fs_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen) { return fs_decode_v(c, content_out, record_out, err, errlen, 1); }
static int fs_decode2(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen) { return fs_decode_v(c, content_out, record_out, err, errlen, 2); }
static int fs_decode3(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen) { return fs_decode_v(c, content_out, record_out, err, errlen, 3); }

/* ---- encode ------------------------------------------------------------------------------------------------------- */

static uint64_t fs_encoded_size_v(const vg_reader *content, const vg_reader *record, char *err, size_t errlen, uint32_t ver)
{
    uint64_t t[7];
    if (read_trailer(record, fs_magic(ver), t) != VG_OK) { seterr(err, errlen, "unityfs: the record is not a UNITYFS %u record", ver); return UINT64_MAX; }
    if (t[1] != content->size) { seterr(err, errlen, "unityfs: the content is not the size its record says"); return UINT64_MAX; }
    return t[0];
}
static uint64_t fs_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return fs_encoded_size_v(content, record, err, errlen, 1); }
static uint64_t fs_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return fs_encoded_size_v(content, record, err, errlen, 2); }
static uint64_t fs_encoded_size3(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return fs_encoded_size_v(content, record, err, errlen, 3); }

/* (version 2) a streamed LZMA block's encoder as a reader keeps it: the one running, the stream bytes it made last
 * (the last FS_HIST of them, so that a read a little behind is served without making them again), and copies of it
 * taken every so many stream bytes (a read further behind starts from the last copy before it) */
typedef struct fssnap { lzst st; uint64_t at; } fssnap;
typedef struct fsstream {
    uint32_t block;               /* the block it makes, or NONE */
    const vg_reader *content;
    uint64_t base, usz;           /* the block's decoded bytes in the content */
    lzst cur;
    int ended;
    unsigned char *w;             /* stream bytes [w_at, w_at + w_n) (the block's bytes from 5 on: after the properties) */
    size_t w_n, w_cap;
    uint64_t w_at;
    fssnap snap[FS_SNAPS];
    int nsnap, max_snaps;
    uint64_t every, next_snap;
} fsstream;

static size_t fsstream_read(void *arg, uint64_t off, uint8_t *buf, size_t n)
{
    const fsstream *z = arg;
    if (off >= z->usz) return 0;
    if (n > z->usz - off) n = (size_t)(z->usz - off);
    return rd(z->content, z->base + off, buf, n) == VG_OK ? n : 0;
}

static void fsstream_drop(fsstream *z)
{
    lzst_free(&z->cur);
    for (int i = 0; i < z->nsnap; ++i) lzst_free(&z->snap[i].st);
    z->nsnap = 0;
    z->block = NONE;
    z->w_n = 0;
}

/* stream bytes [at, at + n) of block `lo` into o */
static int fsstream_get(fsstream *z, const vg_reader *content, const fsblock *x, uint32_t lo, uint64_t at, unsigned char *o, size_t n, char *err, size_t errlen)
{
    if (z->block != lo) {
        fsstream_drop(z);
        z->block = lo;
        z->content = content;
        z->base = x->content_at;
        z->usz = x->usz;
        z->every = x->csz / FS_SNAPS > FS_SNAP_MIN ? x->csz / FS_SNAPS : FS_SNAP_MIN;
        z->max_snaps = -1;
    }
    while (n) {
        if (lzst_live(&z->cur) && at >= z->w_at && at < z->w_at + z->w_n) {
            size_t k = (size_t)(z->w_at + z->w_n - at) < n ? (size_t)(z->w_at + z->w_n - at) : n;
            memcpy(o, z->w + (at - z->w_at), k);
            o += k; at += k; n -= k;
            continue;
        }
        int best = -1;
        for (int i = 0; i < z->nsnap; ++i) if (z->snap[i].at <= at) best = i;
        if (!lzst_live(&z->cur) || at < z->w_at || (best >= 0 && z->snap[best].at > z->w_at + z->w_n)) {
            /* from the start, or from the last copy at or before `at` (behind, or ahead of where it is) */
            lzst_free(&z->cur);
            if ((best >= 0 ? lzst_clone(&z->cur, &z->snap[best].st) : lzst_new(&z->cur, x->setting, fsstream_read, z, x->usz)) != VG_OK) { seterr(err, errlen, "unityfs: out of memory (block %u's encoder)", lo); return VG_ERR; }
            z->w_at = best >= 0 ? z->snap[best].at : 0;
            z->w_n = 0;
            z->ended = 0;
            if (best < 0) z->next_snap = z->every;
        }
        if (z->ended) { seterr(err, errlen, "unityfs: block %u is not made again at its size", lo); return VG_ERR; }
        const uint8_t *b;
        size_t k;
        if (lzst_next(&z->cur, &b, &k, &z->ended) != 0) { seterr(err, errlen, "unityfs: block %u's encoder failed (the content does not read)", lo); return VG_ERR; }
        /* keep the last FS_HIST bytes and these */
        if (z->w_n + k > z->w_cap) {
            size_t drop = z->w_n + k > FS_HIST ? z->w_n + k - FS_HIST : 0;
            if (drop > z->w_n) drop = z->w_n;
            memmove(z->w, z->w + drop, z->w_n - drop);
            z->w_n -= drop;
            z->w_at += drop;
            if (z->w_n + k > z->w_cap) {
                unsigned char *q = realloc(z->w, z->w_n + k);
                if (!q) { seterr(err, errlen, "unityfs: out of memory"); return VG_ERR; }
                z->w = q;
                z->w_cap = z->w_n + k;
            }
        }
        if (k) memcpy(z->w + z->w_n, b, k);
        z->w_n += k;
        const uint64_t made = lzst_out(&z->cur);
        if (made >= z->next_snap && !z->ended) {
            if (z->max_snaps < 0) {
                size_t m = lzst_memory(&z->cur);
                z->max_snaps = (int)(FS_SNAP_MEM / (m ? m : 1));
                if (z->max_snaps > FS_SNAPS) z->max_snaps = FS_SNAPS;
            }
            if (z->nsnap < z->max_snaps && (z->nsnap == 0 || z->snap[z->nsnap - 1].at < made)) {
                if (lzst_clone(&z->snap[z->nsnap].st, &z->cur) == VG_OK) { z->snap[z->nsnap].at = made; z->nsnap++; }
            }
            while (z->next_snap <= made) z->next_snap += z->every;
        }
    }
    return VG_OK;
}

typedef struct fsenc {
    fslayout L;
    const vg_reader *content, *record;
    fsstream z;                   /* (version 2) a streamed LZMA block's encoder */
    maker mk;
    unsigned char *src;
    size_t src_cap;
    uint32_t made;                /* the block whose stored bytes mk.out holds, or NONE */
} fsenc;

static void fs_encoder_close(void *h)
{
    fsenc *e = h;
    if (!e) return;
    fs_free_layout(&e->L);
    fsstream_drop(&e->z);
    free(e->z.w);
    maker_free(&e->mk);
    free(e->src);
    free(e);
}

static void *fs_encoder_open_v(const vg_reader *content, const vg_reader *record, char *err, size_t errlen, uint32_t ver)
{
    fsenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "unityfs: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->made = NONE;
    e->z.block = NONE;
    if (fs_load_layout(record, content->size, &e->L, ver, err, errlen) != VG_OK) { fs_encoder_close(e); return NULL; }
    return e;
}
static void *fs_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return fs_encoder_open_v(content, record, err, errlen, 1); }
static void *fs_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return fs_encoder_open_v(content, record, err, errlen, 2); }
static void *fs_encoder_open3(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return fs_encoder_open_v(content, record, err, errlen, 3); }

static int fs_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    fsenc *e = h;
    const fslayout *L = &e->L;
    const fsbundle *B = &L->B;
    unsigned char *o = buf;
    if (at > L->container_size || n > L->container_size - at) { seterr(err, errlen, "unityfs: read past the bundle's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at < B->data_at) {
            k = B->data_at - at < n ? (size_t)(B->data_at - at) : n;
            memcpy(o, L->head + at, k);
        } else if (at >= B->data_end) {
            k = n;
            memcpy(o, L->tail + (at - B->data_end), k);
        } else {
            uint32_t lo = 0, hi = B->nb;
            while (lo < hi) {
                uint32_t mid = lo + (hi - lo) / 2;
                if (B->b[mid].at + B->b[mid].csz <= at) lo = mid + 1; else hi = mid;
            }
            const fsblock *x = &B->b[lo];
            uint64_t off = at - x->at;
            k = x->csz - off < n ? (size_t)(x->csz - off) : n;
            if (x->kind == K_STORED) {
                if (rd(e->content, x->content_at + off, o, k) != VG_OK) { seterr(err, errlen, "unityfs: the content does not read"); return VG_ERR; }
            } else if (x->kind == K_RAW) {
                if (rd(e->record, x->rec_at + off, o, k) != VG_OK) { seterr(err, errlen, "unityfs: the record does not read"); return VG_ERR; }
            } else if (x->kind == K_LZMA && x->usz > FS_LZMA_REMAKE_MAX) {
                /* (version 2 only: version 1's records keep no such block) the properties, then the stream */
                uint64_t o2 = off;
                size_t left = k;
                unsigned char *p = o;
                if (o2 < 5) {
                    unsigned char pr[5];
                    stream_props(x->setting, pr);
                    size_t hn = 5 - (size_t)o2 < left ? 5 - (size_t)o2 : left;
                    memcpy(p, pr + o2, hn);
                    p += hn; o2 += hn; left -= hn;
                }
                if (left && fsstream_get(&e->z, e->content, x, lo, o2 - 5, p, left, err, errlen) != VG_OK) return VG_ERR;
            } else {
                if (e->made != lo) {
                    e->made = NONE;
                    if (x->usz > e->src_cap) {
                        unsigned char *s2 = realloc(e->src, x->usz);
                        if (!s2) { seterr(err, errlen, "unityfs: out of memory"); return VG_ERR; }
                        e->src = s2;
                        e->src_cap = x->usz;
                    }
                    if (rd(e->content, x->content_at, e->src, x->usz) != VG_OK) { seterr(err, errlen, "unityfs: the content does not read"); return VG_ERR; }
                    size_t r = make_block(&e->mk, x->kind, x->setting, e->src, x->usz);
                    if (r != x->csz) { seterr(err, errlen, "unityfs: block %u is not made again at its size", lo); return VG_ERR; }
                    e->made = lo;
                }
                memcpy(o, e->mk.out + off, k);
            }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

const vg_plugin vg_plugin_unityfs = {
    VG_PLUGIN_ABI, "UNITYFS", 1,
    "UnityFS asset bundle, formats 6 to 8: its nodes (LZ4HC blocks made again by lz4 1.9.4 level 12, LZMA by the SDK 9.20)",
    fs_recognise, fs_list, fs_decode, fs_encoded_size, fs_encoder_open, fs_encode, fs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = fs_record_kept
};

const vg_plugin vg_plugin_unityfs2 = {
    VG_PLUGIN_ABI, "UNITYFS", 2,
    "UnityFS asset bundle, formats 6 to 8: its nodes (LZ4HC blocks made again by lz4 1.9.4 level 12, LZMA by the SDK 9.20, a streamed LZMA block of up to 2 GiB a piece at a time)",
    fs_recognise, fs_list2, fs_decode2, fs_encoded_size2, fs_encoder_open2, fs_encode, fs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = fs_record_kept2
};

const vg_plugin vg_plugin_unityfs3 = {
    VG_PLUGIN_ABI, "UNITYFS", 3,
    "UnityFS asset bundle, formats 6 to 8: its nodes (LZ4HC blocks by lz4 1.9.4 level 12, LZMA by the LZMA SDK 9.20 or 19.00 (Unity 2019.3 on), a streamed LZMA block of up to 2 GiB a piece at a time)",
    fs_recognise, fs_list3, fs_decode3, fs_encoded_size3, fs_encoder_open3, fs_encode, fs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = fs_record_kept3
};

/* ---- record_kept (vgplugin.h). UNITYSF: the head and the kept gaps are layout: 0 once the record reads. UNITYFS: a block
 * none of the encoders makes is RAW, its stored bytes kept; LZ4 and LZMA blocks are made from a setting (exact); the
 * head, the tail and the index are layout. ---- */
static uint64_t sf_record_kept(const vg_reader *record)
{
    char err[160];
    uint64_t t[7];
    sflayout L;
    if (read_trailer(record, SF_MAGIC, t) != VG_OK) return UINT64_MAX;
    int rc = sf_load_layout(record, t[1], &L, err, sizeof err);
    sf_free_layout(&L);
    return rc == VG_OK ? 0 : UINT64_MAX;
}
static uint64_t fs_record_kept_v(const vg_reader *record, uint32_t ver)
{
    char err[160];
    uint64_t t[7];
    fslayout L;
    if (read_trailer(record, fs_magic(ver), t) != VG_OK) return UINT64_MAX;
    if (fs_load_layout(record, t[1], &L, ver, err, sizeof err) != VG_OK) { fs_free_layout(&L); return UINT64_MAX; }
    uint64_t kept = 0;
    for (uint32_t k = 0; k < L.B.nb; ++k) if (L.B.b[k].kind == K_RAW) kept += L.B.b[k].csz;
    fs_free_layout(&L);
    return kept;
}
static uint64_t fs_record_kept(const vg_reader *record) { return fs_record_kept_v(record, 1); }
static uint64_t fs_record_kept2(const vg_reader *record) { return fs_record_kept_v(record, 2); }
static uint64_t fs_record_kept3(const vg_reader *record) { return fs_record_kept_v(record, 3); }
