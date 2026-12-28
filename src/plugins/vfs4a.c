/* vfs4a.c - the VFS4A format plugin, versions 1 to 4 (vgplugin.h): the .vfs0/.vfs1 archives of 4A Games' engine (Metro 2033
 * of 2010, Metro: Last Light Redux of 2014), whose directory is a separate index file, the plugin's SIDE INPUT 1: the
 * folder's content.vfx (Last Light Redux) or content.vfi (Metro 2033). Segments, record and listing: segrec.h.
 *
 * THE FORMAT. A .vfsN is 8 bytes (a zero word and a word of its own), its files' data back to back, then 24 bytes (3, 16
 * and the index's 16-byte GUID). The index names every archive of the folder (its file name and size) and every file:
 *   .vfx (version 1, compression 1): version, compression, the GUID, the archive, file and duplicate counts; per archive
 *     its name (NUL-terminated), its level names (a count, then each NUL-terminated) and its size; per entry a 16-bit
 *     flags word, then a folder's child count (16-bit) and first child (32-bit), or a file's archive (16-bit), offset,
 *     decoded and stored sizes (32-bit each); then its name: a length byte (the name and its NUL), a key byte, and the
 *     name's bytes each XORed with the key, then a NUL. Entry 0 is the root folder; a path is its folders' names and
 *     the file's, by '\'. Then per duplicate 20 bytes: flags, archive, offset, decoded and stored size, and the entry
 *     whose name it carries. Then 8 more bytes.
 *   .vfi: chunks (a 32-bit id, a 32-bit size, the body): 0xFFFFFFFF (a zero word and the GUID), then per archive a chunk
 *     whose id is its number, holding sub-chunks 0 (its name, NUL-terminated, and its size), 1 (its files: per file a
 *     32-bit hash, offset, decoded and stored size, a name length (with its NUL) and the name XORed with the hash's low
 *     byte, then a NUL) and 2 (a zero word).
 * The archive a container is: the one whose stated size is the container's (refused when none or two are, or when the
 * GUID at its end is not the index's). A file whose stored size equals its decoded size is stored as it is. Otherwise:
 *   Last Light Redux: LZ4 BLOCKS, each a 32-bit size (the block's, its 8 header bytes included), a 32-bit decoded size,
 *     and an LZ4 block whose matches may reach into the file's earlier blocks (a linked stream per file, 192 KiB blocks);
 *   Metro 2033: QuickLZ 1.5 level 3 CHUNKS of a streaming state (matches reach into the file's earlier chunks), each its
 *     3-byte header (flags, then the chunk's and its decoded size as bytes) or 9-byte one (flags bit 1: 32-bit sizes);
 *     flags bit 0 clear: the chunk's data is stored.
 *
 * PIECES: the ranges of the container the entries name (files and duplicates), each once (entries naming the very same
 * range share it), not overlapping, between the header and the trailer. Gaps (the header, the trailer, anything between
 * pieces) are kept RAW.
 * CONTENT: each piece's decoded bytes, in container order. MEMBERS: every entry of the archive (files, then duplicates by
 * their entry's name), at its piece's decoded bytes (sr_list's names and duplicates).
 * SEGMENTS: a stored piece is SR_STORED. A Redux file's blocks are each a segment of kind L117 when lz4 r117's streaming
 * compressor makes the file's every block again (arg bit 0: the file's first block, where the stream starts anew), else
 * each block is of kind LZ4T (its ops, lztok.h). A 2033 chunk is of kind QLZ: its header then its ops (a stored chunk:
 * its header). A block or chunk that its kind does not make again is SR_KEEP. A file that does not decode refuses the
 * archive (the index states its decoded size). HEAD: one byte, the index's kind (1 .vfx, 2 .vfi).
 *
 * VERSION 2 (magic VGVFS4A2) keeps a compressed 2033 chunk as kind QLZM when the LZ model makes it in fewer bytes than
 * its ops: its record its header then the model's body (lzmodel.h: what a predictor run over the chunk's decoded bytes,
 * and the 128 KiB of the file before them its matches reach, does not guess, a tenth of the ops), its arg the number of
 * the file's chunks before it whose decoded bytes are that history (the encoder fetches them). Version 1 is unchanged.
 *
 * VERSION 3 (arc-migfix2, 12-24) also reads Metro 2033's UPDATE PACKAGES, content.upk0 to content.upk3 (the 2021 Steam
 * build), which carry their own file table: the 8-byte head (a zero word, then the bytes of file data after the head),
 * the files' data, then the index's sub-chunk 1 for this archive alone (its files, as in the .vfi), sub-chunk 2 (a zero
 * word) and the trailer (3, 16, the GUID). Their archive is in no .vfi (content.vfi names the eleven .vfs0/.vfs1
 * archives only), but the GUID at their end is the folder's index's: so when no archive of a .vfi side input has the
 * container's size, version 3 reads the container's own table instead, and only when the head's word, sub-chunks 1 and 2
 * and the trailer tile the container's end exactly and the trailer carries the side index's GUID. Everything else, the
 * record included, is version 2's: version 3 writes version 2's record layout (VFS4A/2, magic VGVFS4A2; the table is in
 * the record's gaps as RAW bytes, like the trailer), so version 2's encoder closes it. Versions 1 and 2 are unchanged.
 *
 * VERSION 4 (arc-lzmazoo, 12-28: no fallbacks, record VFS4A/4, magic VGVFS4A4) makes every Metro 2033 chunk again
 * EXACTLY, with our own compressor of QuickLZ 1.4 level 3 streaming with a 131,072-byte buffer (qlz14.h: the one Metro
 * 2033's archives were made with, found by running QuickLZ's releases as black boxes), and keeps every exact path of
 * versions 1 to 3: stored files, gaps RAW, lz4 r117's LZ4 blocks (L117), both kinds of index, the update packages' own
 * table (version 3). It keeps no ops, no model and nothing SR_KEEP: an LZ4 file that lz4 r117 does not make, or a QuickLZ
 * chunk qlz14 does not make, refuses the archive. A file whose stream does not decode to the size its entry states, or
 * does not decode at all, is DAMAGED AS SHIPPED: it is kept exactly as shipped, a member of its own named "<its
 * path>.qlz" (QuickLZ) or "<its path>.lz4" (LZ4) whose bytes are the file's stored bytes (SR_STORED, in the content), so
 * listing decodes every compressed file once to find them. A QuickLZ chunk is a segment of kind Q14: no record bytes but
 * the padding of a chunk QuickLZ padded to 12 bytes (bytes it leaves as they were in its output buffer: layout), its arg
 * bit 0 the file's first chunk, bit 1 a chunk stored whole (its header's bit 0 clear), bits 2 to 19 the stream's buffer
 * position at its start and bit 20 a chunk after a stored one: the parameters that say where the compressor's state
 * starts (a chunk that begins afresh, qlz14_fresh, needs no other chunk; one that does not is made after the chunks of
 * its epoch before it, at most 128 KiB). Version 4's encoder refuses a record with SR_KEEP segments.
 *
 * Seeking: a stored file is read in place; a compressed 2033 file is a stream of QuickLZ chunks whose matches reach into
 * the file's earlier chunks (a QLZM chunk fetches the chunks it names; a version 4 chunk the chunks of its epoch, at most
 * 128 KiB, and Metro's 128 KiB chunks are each an epoch of their own), a Redux file a linked stream of LZ4 blocks run
 * again from the file's first block: the restart points are the files' starts.
 *
 * Bounds: an index of at most 256 MiB, a compressed file of at most 1 GiB decoded, an L117 block of at most 4 MiB
 * decoded (a larger one is LZ4T).
 */
#include "lz4x.h"
#include "lzmodel.h"
#include "lztok.h"
#include "qlz14.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define IDX_MAX (256u << 20)
#define FILE_MAX (1u << 30)
#define L117_MAX (4u << 20)
#define KB64 65536u

enum { K_L117 = SR_CODED, K_LZ4T = SR_CODED + 1, K_QLZ = SR_CODED + 2, K_QLZM = SR_CODED + 3, K_Q14 = SR_CODED + 4 };
/* a Q14 segment's arg (version 4) */
#define QA_FIRST 1u
#define QA_STORED 2u
#define QA_AFTER (1u << 20)
#define QA_COUNTER(a) (((a) >> 2) & 0x3FFFFu)
#define QHIST 131071u        /* the farthest a QuickLZ level 3 match reaches */
#define QARG_MAX 64u         /* chunks a QLZM chunk's history spans, at most */
enum { IX_VFX = 1, IX_VFI = 2 };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* ---- the index --------------------------------------------------------------------------------------------------- */

typedef struct ventry { uint64_t off, us, cs; uint32_t name_at, name_n; uint32_t parent; uint8_t xkey; uint8_t dup; } ventry;

typedef struct vindex {
    int kind;
    int nomatch;            /* .vfi: it was read whole and no archive of it has the container's size */
    unsigned char *d;
    size_t n;
    unsigned char guid[16];
    ventry *e;              /* the entries of the chosen archive (files, then duplicates) */
    size_t ne;
    /* .vfx: all entries (folders too), to build paths */
    uint32_t nall;
    uint32_t *parent;       /* per entry its folder (UINT32_MAX: the root) */
    uint32_t *nm_at; uint8_t *nm_n; uint8_t *nm_key;
} vindex;

static void vfree(vindex *x)
{
    free(x->d); free(x->e); free(x->parent); free(x->nm_at); free(x->nm_n); free(x->nm_key);
    memset(x, 0, sizeof *x);
}

static int push_e(vindex *x, size_t *cap, ventry v)
{
    if (x->ne >= VG_MAX_MEMBERS) return -1;
    if (x->ne == *cap) {
        size_t c = *cap ? *cap * 2 : 1024;
        ventry *q = realloc(x->e, c * sizeof *q);
        if (!q) return -1;
        x->e = q;
        *cap = c;
    }
    x->e[x->ne++] = v;
    return 0;
}

/* a NUL-terminated string at d[*p, n): its length, *p past its NUL; -1 when it does not end */
static long zstr(const unsigned char *d, size_t n, size_t *p)
{
    const unsigned char *z = *p < n ? memchr(d + *p, 0, n - *p) : NULL;
    if (!z) return -1;
    long L = (long)(z - (d + *p));
    *p += (size_t)L + 1;
    return L;
}

static int parse_vfx(vindex *x, uint64_t csize, char *err, size_t errlen)
{
    const unsigned char *d = x->d;
    size_t n = x->n, p = 36, cap = 0;
    if (n < 36 || rd32(d) != 1 || rd32(d + 4) != 1) { sr_seterr(err, errlen, "vfs4a: the .vfx is not version 1"); return VG_ERR; }
    memcpy(x->guid, d + 8, 16);
    uint32_t npak = rd32(d + 24), nfile = rd32(d + 28), ndup = rd32(d + 32);
    if (npak > 65536 || nfile > VG_MAX_MEMBERS || ndup > VG_MAX_MEMBERS) { sr_seterr(err, errlen, "vfs4a: the .vfx states too many entries"); return VG_ERR; }
    long pick = -1;
    for (uint32_t i = 0; i < npak; ++i) {
        if (zstr(d, n, &p) < 0 || n - p < 4) goto bad;
        uint32_t nl = rd32(d + p);
        p += 4;
        if (nl > 65536) goto bad;
        for (uint32_t j = 0; j < nl; ++j) if (zstr(d, n, &p) < 0) goto bad;
        if (n - p < 4) goto bad;
        if (rd32(d + p) == csize) {
            if (pick >= 0) { sr_seterr(err, errlen, "vfs4a: two archives of the index have this container's size"); return VG_ERR; }
            pick = i;
        }
        p += 4;
    }
    if (pick < 0) { sr_seterr(err, errlen, "vfs4a: no archive of the index has this container's size"); return VG_ERR; }
    x->nall = nfile;
    x->parent = malloc((nfile ? nfile : 1) * sizeof *x->parent);
    x->nm_at = malloc((nfile ? nfile : 1) * sizeof *x->nm_at);
    x->nm_n = malloc(nfile ? nfile : 1);
    x->nm_key = malloc(nfile ? nfile : 1);
    if (!x->parent || !x->nm_at || !x->nm_n || !x->nm_key) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < nfile; ++i) x->parent[i] = UINT32_MAX;
    for (uint32_t i = 0; i < nfile; ++i) {
        if (n - p < 2) goto bad;
        uint16_t fl = rd16(d + p);
        p += 2;
        ventry v = { 0 };
        int file = 0;
        if (fl & 8) {
            if (n - p < 6) goto bad;
            uint32_t cnt = rd16(d + p), first = rd32(d + p + 2);
            p += 6;
            if (first > nfile || cnt > nfile - first) goto bad;
            for (uint32_t k = first; k < first + cnt; ++k) {
                if (k <= i || x->parent[k] != UINT32_MAX) goto bad;   /* children come after their folder, once */
                x->parent[k] = i;
            }
        } else {
            if (n - p < 14) goto bad;
            uint32_t pak = rd16(d + p);
            v.off = rd32(d + p + 2); v.us = rd32(d + p + 6); v.cs = rd32(d + p + 10);
            p += 14;
            file = pak == (uint32_t)pick;
        }
        if (n - p < 2) goto bad;
        uint32_t L = d[p];
        uint8_t key = d[p + 1];
        if (L == 0 || n - p < 2 + (size_t)L || d[p + 1 + L] != 0) goto bad;
        x->nm_at[i] = (uint32_t)(p + 2);
        x->nm_n[i] = (uint8_t)(L - 1);
        x->nm_key[i] = key;
        p += 2 + L;
        if (file) {
            v.parent = i;   /* the entry whose path it has */
            if (push_e(x, &cap, v)) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
        }
    }
    for (uint32_t i = 0; i < ndup; ++i) {
        if (n - p < 20) goto bad;
        uint32_t pak = rd16(d + p + 2), idx = rd32(d + p + 16);
        if (idx >= nfile) goto bad;
        if (pak == (uint32_t)pick) {
            ventry v = { rd32(d + p + 4), rd32(d + p + 8), rd32(d + p + 12), 0, 0, idx, 0, 1 };
            if (push_e(x, &cap, v)) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
        }
        p += 20;
    }
    return VG_OK;
bad:
    sr_seterr(err, errlen, "vfs4a: the .vfx does not read at its byte %zu", p);
    return VG_ERR;
}

/* a .vfi archive's sub-chunk 1 at d[at, at + n): its files pushed; 0, 1 when it does not read, -1 out of memory */
static int vfi_files(vindex *x, size_t at, size_t n, size_t *cap)
{
    const unsigned char *d = x->d;
    size_t r = at, fend = at + n;
    while (r < fend) {
        if (fend - r < 20) return 1;
        uint32_t h = rd32(d + r), L = rd32(d + r + 16);
        if (L == 0 || L > fend - r - 20 || d[r + 20 + L - 1] != 0) return 1;
        ventry v = { rd32(d + r + 4), rd32(d + r + 8), rd32(d + r + 12), (uint32_t)(r + 20), L - 1, 0, (uint8_t)h, 0 };
        if (push_e(x, cap, v)) return -1;
        r += 20 + L;
    }
    return 0;
}

static int parse_vfi(vindex *x, uint64_t csize, char *err, size_t errlen)
{
    const unsigned char *d = x->d;
    size_t n = x->n, p = 0, cap = 0;
    int guid = 0, found = 0;
    while (p < n) {
        if (n - p < 8) goto bad;
        uint32_t id = rd32(d + p), sz = rd32(d + p + 4);
        p += 8;
        if (sz > n - p) goto bad;
        size_t end = p + sz;
        if (id == 0xFFFFFFFFu) {
            if (sz != 20 || guid) goto bad;
            memcpy(x->guid, d + p + 4, 16);
            guid = 1;
            p = end;
            continue;
        }
        size_t q = p, files_at = 0, files_n = 0;
        int named = 0;
        uint64_t psize = 0;
        while (q < end) {
            if (end - q < 8) goto bad;
            uint32_t sid = rd32(d + q), ss = rd32(d + q + 4);
            q += 8;
            if (ss > end - q) goto bad;
            if (sid == 0) {
                size_t r = q;
                if (zstr(d, q + ss, &r) < 0 || q + ss - r != 4) goto bad;
                psize = rd32(d + r);
                named = 1;
            } else if (sid == 1) { files_at = q; files_n = ss; }
            q += ss;
        }
        if (!named) goto bad;
        if (psize == csize) {
            if (found) { sr_seterr(err, errlen, "vfs4a: two archives of the index have this container's size"); return VG_ERR; }
            found = 1;
            int r = vfi_files(x, files_at, files_n, &cap);
            if (r < 0) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
            if (r > 0) goto bad;
        }
        p = end;
    }
    if (!guid) goto bad;
    if (!found) { x->nomatch = 1; sr_seterr(err, errlen, "vfs4a: no archive of the index has this container's size"); return VG_ERR; }
    return VG_OK;
bad:
    sr_seterr(err, errlen, "vfs4a: the .vfi does not read at its byte %zu", p);
    return VG_ERR;
}

/* version 3: an update package's own file table (content.upkN). The head's second word is the bytes of file data after
 * the head; sub-chunk 1 (the files) follows them, then sub-chunk 2 (a zero word), then the 24-byte trailer, to the
 * container's last byte. The table replaces the side index's bytes in x (its GUID stays: vopen checks the trailer's). */
static int vfi_inline(vindex *x, const vg_reader *c, char *err, size_t errlen)
{
    unsigned char h[8], t[12];
    if (c->size < 8 + 8 + 12 + 24 || sr_rd(c, 0, h, 8) != VG_OK || rd32(h) != 0) goto no;
    uint64_t at = 8 + (uint64_t)rd32(h + 4);
    if (at > c->size - (8 + 12 + 24) || sr_rd(c, at, h, 8) != VG_OK || rd32(h) != 1) goto no;
    uint64_t ss = rd32(h + 4);
    if (ss > IDX_MAX || at + 8 + ss != c->size - 36 || sr_rd(c, c->size - 36, t, 12) != VG_OK || rd32(t) != 2 || rd32(t + 4) != 4 || rd32(t + 8) != 0) goto no;
    unsigned char *d = malloc(ss ? (size_t)ss : 1);
    if (!d) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
    if (sr_rd(c, at + 8, d, (size_t)ss) != VG_OK) { free(d); sr_seterr(err, errlen, "vfs4a: the archive does not read"); return VG_ERR; }
    free(x->d);
    x->d = d;
    x->n = (size_t)ss;
    free(x->e);
    x->e = NULL;
    x->ne = 0;
    size_t cap = 0;
    int r = vfi_files(x, 0, x->n, &cap);
    if (r < 0) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
    if (r > 0) { sr_seterr(err, errlen, "vfs4a: the archive's own file table does not read"); return VG_ERR; }
    for (size_t i = 0; i < x->ne; ++i)   /* (every file's bytes before the table: the head's word says where they end) */
        if (x->e[i].cs && (x->e[i].off > at || x->e[i].cs > at - x->e[i].off)) { sr_seterr(err, errlen, "vfs4a: a file of the archive's own table runs into the table"); return VG_ERR; }
    x->nomatch = 0;
    return VG_OK;
no:
    sr_seterr(err, errlen, "vfs4a: no archive of the index has this container's size");
    return VG_ERR;
}

/* reads the index, finds the container's archive among its archives and checks the container's head and trailer */
static int vopen(vindex *x, const vg_reader *c, const vg_reader *side, int inl, char *err, size_t errlen)
{
    memset(x, 0, sizeof *x);
    if (side->size < 8 || side->size > IDX_MAX) { sr_seterr(err, errlen, "vfs4a: the side input is not an index this plugin reads"); return VG_ERR; }
    x->n = (size_t)side->size;
    x->d = malloc(x->n);
    if (!x->d) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
    if (sr_rd(side, 0, x->d, x->n) != VG_OK) { sr_seterr(err, errlen, "vfs4a: the index does not read"); vfree(x); return VG_ERR; }
    x->kind = rd32(x->d) == 0xFFFFFFFFu ? IX_VFI : IX_VFX;
    int rc = x->kind == IX_VFI ? parse_vfi(x, c->size, err, errlen) : parse_vfx(x, c->size, err, errlen);
    if (rc != VG_OK && inl && x->nomatch) rc = vfi_inline(x, c, err, errlen);   /* (version 3: an update package) */
    if (rc != VG_OK) { vfree(x); return VG_ERR; }
    unsigned char t[24];
    if (c->size < 32 || sr_rd(c, c->size - 24, t, 24) != VG_OK || rd32(t) != 3 || rd32(t + 4) != 16 || memcmp(t + 8, x->guid, 16) != 0) {
        sr_seterr(err, errlen, "vfs4a: the archive's trailer does not carry the index's GUID"); vfree(x); return VG_ERR;
    }
    return VG_OK;
}

/* ---- pieces -------------------------------------------------------------------------------------------------------- */

typedef struct vpiece { uint64_t off, cs, us, content_at; int damaged; } vpiece;

typedef struct vlayout { vpiece *p; size_t np; uint32_t *piece_of; uint64_t content; } vlayout;

static void lfree(vlayout *L) { free(L->p); free(L->piece_of); memset(L, 0, sizeof *L); }

static void sort_ix(uint32_t *ix, uint32_t *tmp, size_t n, const ventry *e)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_ix(ix, tmp, h, e);
    sort_ix(ix + h, tmp, n - h, e);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) {
        const ventry *a = &e[ix[i]], *b = &e[ix[j]];
        int le = a->off != b->off ? a->off < b->off : a->cs != b->cs ? a->cs < b->cs : ix[i] < ix[j];
        tmp[k++] = le ? ix[i++] : ix[j++];
    }
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

static int vlayout_make(const vindex *x, uint64_t csize, vlayout *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    size_t ne = x->ne;
    uint32_t *ix = malloc((ne ? ne : 1) * sizeof *ix), *tmp = malloc((ne ? ne : 1) * sizeof *tmp);
    L->p = calloc(ne ? ne : 1, sizeof *L->p);
    L->piece_of = malloc((ne ? ne : 1) * sizeof *L->piece_of);
    if (!ix || !tmp || !L->p || !L->piece_of) { free(ix); free(tmp); lfree(L); sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
    size_t m = 0;
    for (size_t i = 0; i < ne; ++i) {
        L->piece_of[i] = UINT32_MAX;
        if (x->e[i].cs) ix[m++] = (uint32_t)i;
        else if (x->e[i].us) { free(ix); free(tmp); lfree(L); sr_seterr(err, errlen, "vfs4a: an entry stores no bytes of a file that has some"); return VG_ERR; }
    }
    sort_ix(ix, tmp, m, x->e);
    free(tmp);
    uint64_t end = 8, cat = 0;
    for (size_t k = 0; k < m; ++k) {
        const ventry *v = &x->e[ix[k]];
        if (L->np && v->off == L->p[L->np - 1].off && v->cs == L->p[L->np - 1].cs) {
            if (v->us != L->p[L->np - 1].us) { free(ix); lfree(L); sr_seterr(err, errlen, "vfs4a: two entries share stored bytes but not their decoded size"); return VG_ERR; }
            L->piece_of[ix[k]] = (uint32_t)(L->np - 1);
            continue;
        }
        if (v->off < end || v->off > csize - 24 || v->cs > csize - 24 - v->off) {
            free(ix); lfree(L); sr_seterr(err, errlen, "vfs4a: an entry's bytes at %llu overlap another's or the archive's head or trailer", (unsigned long long)v->off); return VG_ERR;
        }
        if (v->us != v->cs && v->us > FILE_MAX) { free(ix); lfree(L); sr_seterr(err, errlen, "vfs4a: a compressed file decodes to more than %u bytes", FILE_MAX); return VG_ERR; }
        vpiece *q = &L->p[L->np];
        q->off = v->off; q->cs = v->cs; q->us = v->us; q->content_at = cat;
        L->piece_of[ix[k]] = (uint32_t)L->np++;
        cat += v->us;
        end = v->off + v->cs;
    }
    free(ix);
    L->content = cat;
    return VG_OK;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

typedef struct gstate {
    lz4x *lz;                 /* lz4 r117's stream (lz4x.h; NULL until the first L117 block) */
    unsigned char *tmp;       /* its output */
    uint64_t next;            /* the segment the stream is ready for (UINT64_MAX: none) */
    lzm_ctx *lzx;             /* QLZM: the model's buffers */
    unsigned char *w;         /* QLZM: the history then the chunk's decoded bytes (wcap bytes) */
    size_t wcap;
    const unsigned char *hint;   /* decode: the history's first byte, the chunk's decoded bytes after it (no fetch) */
    uint64_t hint_n;
    qlz14 *qz;                /* Q14: the QuickLZ 1.4 stream (NULL until the first Q14 chunk) */
    unsigned char *qout;      /* its output */
    size_t qoutcap;
    uint64_t qnext;           /* the segment the stream is ready for (UINT64_MAX: none) */
} gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    if (head_n != 1 || (head[0] != IX_VFX && head[0] != IX_VFI)) { sr_seterr(err, errlen, "vfs4a: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (!g) { sr_seterr(err, errlen, "vfs4a: out of memory"); return NULL; }
    g->next = UINT64_MAX;
    g->qnext = UINT64_MAX;
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    lz4x_free(g->lz);
    free(g->tmp);
    lzm_ctx_free(g->lzx);
    free(g->w);
    qlz14_free(g->qz);
    free(g->qout);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = 1;
    if (s->kind == K_L117) ok = s->r_n == 0 && s->n >= 8 && s->c_n <= L117_MAX && s->arg <= 1;
    else if (s->kind == K_LZ4T) ok = s->n >= 9 && s->arg == 0;
    else if (s->kind == K_QLZ) ok = s->r_n >= 3 && s->n >= 3 && s->arg == 0;
    else if (s->kind == K_QLZM) ok = s->r_n >= 11 && s->n >= 3 && s->arg <= QARG_MAX && s->c_n >= 1;
    if (!ok) sr_seterr(err, errlen, "vfs4a: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

/* version 4: L117 and Q14 only */
static int g_check4(const sr_seg *s, char *err, size_t errlen)
{
    int ok = 0;
    if (s->kind == K_L117) ok = s->r_n == 0 && s->n >= 8 && s->c_n <= L117_MAX && s->arg <= 1;
    else if (s->kind == K_Q14) {
        uint64_t h = s->c_n < 216 ? 3 : 9;
        ok = s->c_n >= 1 && s->c_n < (1u << 31) && s->r_n <= 4 && (s->arg & ~(QA_FIRST | QA_STORED | QA_AFTER | 0x3FFFFu << 2)) == 0
             && QA_COUNTER(s->arg) <= QLZ14_BUF && s->n >= h + 1;
        if (s->arg & QA_STORED) ok = ok && s->r_n == 0 && s->n == s->c_n + h;
        if (s->r_n) ok = ok && s->n == 12 && !(s->arg & QA_STORED);
        if ((s->arg & QA_FIRST) && QA_COUNTER(s->arg) != 0) ok = 0;
    }
    if (!ok) sr_seterr(err, errlen, "vfs4a: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

/* Q14: chunk i (s, content, rec) made by the QuickLZ 1.4 stream into out. Its state: afresh (qlz14_fresh), or run on from
 * the chunk before (decode, and an encoder reading forward), or rebuilt from the chunks of its epoch before it (fetched) */
static int q14_gen(gstate *g, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                   unsigned char *out, char *err, size_t errlen)
{
    uint32_t a = s->arg, counter = QA_COUNTER(a);
    size_t h = s->c_n < 216 ? 3 : 9;
    if (a & QA_STORED) {
        out[0] = (unsigned char)(0x40 | 3 << 2 | 3 << 4 | (h == 9 ? 2 : 0));
        if (h == 9) { wr32(out + 1, (uint32_t)s->n); wr32(out + 5, (uint32_t)s->c_n); }
        else { out[1] = (unsigned char)s->n; out[2] = (unsigned char)s->c_n; }
        memcpy(out + h, content, (size_t)s->c_n);
        g->qnext = UINT64_MAX;   /* the next chunk begins afresh (its QA_AFTER) */
        return VG_OK;
    }
    if (!g->qz && !(g->qz = qlz14_new())) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
    size_t need = QLZ14_BOUND(s->c_n);
    if (need > g->qoutcap) {
        unsigned char *q = realloc(g->qout, need);
        if (!q) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
        g->qout = q;
        g->qoutcap = need;
    }
    int st;
    unsigned pad;
    if (qlz14_fresh(counter, s->c_n, (a & QA_AFTER) != 0)) qlz14_resume(g->qz, counter);
    else if (g->qnext != i || qlz14_counter(g->qz) != counter) {
        /* the epoch's chunks before it: back to the one that began afresh (they fit the 128 KiB buffer together) */
        g->qnext = UINT64_MAX;
        uint64_t j = i;
        for (;;) {
            const sr_seg *t; const unsigned char *tc, *tr;
            if (j == 0 || i - j > QLZ14_BUF) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's epoch has no first chunk"); return VG_ERR; }
            --j;
            if (sr_fetch(src, j, &t, &tc, &tr, err, errlen) != VG_OK) return VG_ERR;
            if (t->kind != K_Q14 || (t->arg & QA_STORED)) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's epoch does not read"); return VG_ERR; }
            if (qlz14_fresh(QA_COUNTER(t->arg), t->c_n, (t->arg & QA_AFTER) != 0)) break;
        }
        for (uint64_t k = j; k < i; ++k) {
            const sr_seg *t; const unsigned char *tc, *tr;
            if (sr_fetch(src, k, &t, &tc, &tr, err, errlen) != VG_OK) return VG_ERR;
            if (k == j) qlz14_resume(g->qz, QA_COUNTER(t->arg));
            if (qlz14_counter(g->qz) != QA_COUNTER(t->arg) || QLZ14_BOUND(t->c_n) > g->qoutcap) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's epoch does not read"); return VG_ERR; }
            (void)qlz14_chunk(g->qz, tc, (uint32_t)t->c_n, g->qout, &st, &pad);
            if (st) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's epoch does not read"); return VG_ERR; }
        }
        if (qlz14_counter(g->qz) != counter) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's buffer position does not follow"); return VG_ERR; }
    }
    size_t k = qlz14_chunk(g->qz, content, (uint32_t)s->c_n, g->qout, &st, &pad);
    g->qnext = UINT64_MAX;
    if (st || k != s->n || pad != s->r_n) { sr_seterr(err, errlen, "vfs4a: QuickLZ 1.4 does not make chunk %llu again", (unsigned long long)i); return VG_ERR; }
    memcpy(out, g->qout, k);
    if (pad) memcpy(out + k - pad, rec, pad);
    g->qnext = i + 1;
    return VG_OK;
}

/* feeds one block to the stream: its compressed size, or -1 */
static int l117_feed(gstate *g, const unsigned char *p, size_t n)
{
    long k = lz4x_r117_block(g->lz, p, n, g->tmp);
    return k <= 0 ? -1 : (int)k;
}

/* a new stream, its window 64 KiB and a block of at most L117_MAX bytes */
static int l117_reset(gstate *g)
{
    if (!g->lz) {
        g->lz = lz4x_new();
        g->tmp = malloc(LZ4X_BOUND(L117_MAX));
        if (!g->lz || !g->tmp) return -1;
    }
    return lz4x_r117_reset(g->lz, L117_MAX);
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    gstate *g = state;
    if (s->kind == K_L117) {
        if (s->arg & 1) {
            if (l117_reset(g)) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
        } else if (g->next != i) {
            /* the stream again from the file's first block */
            uint64_t j = i;
            for (;;) {
                if (j == 0) { sr_seterr(err, errlen, "vfs4a: a linked block has no first block before it"); return VG_ERR; }
                --j;
                const sr_seg *t; const unsigned char *tc, *tr;
                if (sr_fetch(src, j, &t, &tc, &tr, err, errlen) != VG_OK) return VG_ERR;
                if (t->kind != K_L117) { sr_seterr(err, errlen, "vfs4a: a linked block follows another kind"); return VG_ERR; }
                if (t->arg & 1) break;
            }
            if (l117_reset(g)) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
            for (; j < i; ++j) {
                const sr_seg *t; const unsigned char *tc, *tr;
                if (sr_fetch(src, j, &t, &tc, &tr, err, errlen) != VG_OK) return VG_ERR;
                if (l117_feed(g, tc, (size_t)t->c_n) < 0) { g->next = UINT64_MAX; sr_seterr(err, errlen, "vfs4a: lz4 r117 refused a block"); return VG_ERR; }
            }
        }
        g->next = UINT64_MAX;
        int k = l117_feed(g, content, (size_t)s->c_n);
        if (k < 0 || (uint64_t)k + 8 != s->n) { sr_seterr(err, errlen, "vfs4a: lz4 r117 does not make block %llu again", (unsigned long long)i); return VG_ERR; }
        wr32(out, (uint32_t)s->n);
        wr32(out + 4, (uint32_t)s->c_n);
        memcpy(out + 8, g->tmp, (size_t)k);
        g->next = i + 1;
        return VG_OK;
    }
    if (s->kind == K_Q14) return q14_gen(g, src, i, s, content, rec, out, err, errlen);
    if (s->kind == K_LZ4T) {
        wr32(out, (uint32_t)s->n);
        wr32(out + 4, (uint32_t)s->c_n);
        if (lzt_lz4_build(rec, (size_t)s->r_n, content, s->c_n, out + 8, (size_t)s->n - 8)) { sr_seterr(err, errlen, "vfs4a: an LZ4 block's ops do not make it"); return VG_ERR; }
        return VG_OK;
    }
    if (s->kind == K_QLZ) {
        size_t h = (rec[0] & 2) ? 9 : 3;
        if (s->r_n < h || s->n < h) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's header does not fit"); return VG_ERR; }
        memcpy(out, rec, h);
        if (!(rec[0] & 1)) {
            if (s->n - h != s->c_n || s->r_n != h) { sr_seterr(err, errlen, "vfs4a: a stored QuickLZ chunk's sizes do not fit"); return VG_ERR; }
            memcpy(out + h, content, (size_t)s->c_n);
            return VG_OK;
        }
        if (lzt_qlz3_build(rec + h, (size_t)(s->r_n - h), content, s->c_n, out + h, (size_t)(s->n - h))) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's ops do not make it"); return VG_ERR; }
        return VG_OK;
    }
    if (s->kind == K_QLZM) {
        size_t h = (rec[0] & 2) ? 9 : 3;
        if (s->r_n < h + 8 || s->n < h || !(rec[0] & 1)) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's header does not fit"); return VG_ERR; }
        memcpy(out, rec, h);
        const unsigned char *W;
        uint64_t hist;
        char why[160];
        if (!g->lzx && !(g->lzx = lzm_ctx_new())) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
        if (g->hint) {
            W = g->hint;
            hist = g->hint_n;
        } else {
            /* the history: the decoded bytes of the file's `arg` chunks before this one, its last 128 KiB */
            uint64_t tot = 0;
            for (uint64_t j = 1; j <= s->arg; ++j) {
                const sr_seg *t; const unsigned char *tc, *tr;
                if (j > i || sr_fetch(src, i - j, &t, &tc, &tr, err, errlen) != VG_OK) { if (j > i) sr_seterr(err, errlen, "vfs4a: a chunk's history is not there"); return VG_ERR; }
                tot += t->c_n;
            }
            hist = tot < QHIST ? tot : QHIST;
            if (hist + s->c_n > g->wcap) {
                unsigned char *q = realloc(g->w, (size_t)(hist + s->c_n));
                if (!q) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
                g->w = q;
                g->wcap = (size_t)(hist + s->c_n);
            }
            uint64_t end = hist;   /* filled from its end: the nearest chunk first */
            for (uint64_t j = 1; j <= s->arg && end; ++j) {
                const sr_seg *t; const unsigned char *tc, *tr;
                if (sr_fetch(src, i - j, &t, &tc, &tr, err, errlen) != VG_OK) return VG_ERR;
                uint64_t k = t->c_n < end ? t->c_n : end;
                memcpy(g->w + end - k, tc + (t->c_n - k), (size_t)k);
                end -= k;
            }
            memcpy(g->w + hist, content, (size_t)s->c_n);
            W = g->w;
        }
        if (lzm_build(g->lzx, LZM_QLZ3, rec + h, (size_t)(s->r_n - h), W, hist, s->c_n, out + h, (size_t)(s->n - h), why, sizeof why)) {
            sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's model does not make it (%s)", why);
            return VG_ERR;
        }
        return VG_OK;
    }
    sr_seterr(err, errlen, "vfs4a: no such kind");
    return VG_ERR;
}

static const sr_plugin SP = { "vfs4a", { 'V', 'G', 'V', 'F', 'S', '4', 'A', '1' }, 3, gen, g_new, g_free, g_check };
static const sr_plugin SP2 = { "vfs4a", { 'V', 'G', 'V', 'F', 'S', '4', 'A', '2' }, 4, gen, g_new, g_free, g_check };
static const sr_plugin SP4 = { "vfs4a", { 'V', 'G', 'V', 'F', 'S', '4', 'A', '4' }, 5, gen, g_new, g_free, g_check4 };

/* ---- list ----------------------------------------------------------------------------------------------------------- */

/* an entry's path (raw bytes, '\' separated) into buf (room for VG_MAX_PATH + 1); its length, or -1 */
static long entry_path(const vindex *x, const ventry *v, unsigned char *buf)
{
    if (x->kind == IX_VFI) {
        if (v->name_n > VG_MAX_PATH) return -1;
        for (uint32_t k = 0; k < v->name_n; ++k) buf[k] = x->d[v->name_at + k] ^ v->xkey;
        return v->name_n;
    }
    /* .vfx: the entry's name, its folders' before it */
    uint32_t chain[256];
    int nc = 0;
    for (uint32_t j = v->parent; j != UINT32_MAX && j != 0; j = x->parent[j]) {
        if (nc == 256) return -1;
        chain[nc++] = j;
    }
    size_t o = 0;
    for (int k = nc - 1; k >= 0; --k) {
        uint32_t j = chain[k];
        if (o + x->nm_n[j] + 1 > VG_MAX_PATH) return -1;
        for (uint32_t b = 0; b < x->nm_n[j]; ++b) buf[o++] = x->d[x->nm_at[j] + b] ^ x->nm_key[j];
        if (k) buf[o++] = '\\';
    }
    return (long)o;
}

static int mark_damaged(vlayout *L, const vg_reader *c, int qlz, char *err, size_t errlen);

static int vfs_list_v(const vg_reader *c, int inl, int v4, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vindex x;
    vlayout L;
    if (vopen(&x, c, &sides[0], inl, err, errlen) != VG_OK) return VG_ERR;
    if (vlayout_make(&x, c->size, &L, err, errlen) != VG_OK) { vfree(&x); return VG_ERR; }
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    unsigned char *buf = malloc(VG_MAX_PATH + 1);
    if (!l || !buf) { sr_seterr(err, errlen, "vfs4a: out of memory"); goto done; }
    if (v4 && mark_damaged(&L, c, x.kind == IX_VFI, err, errlen) != VG_OK) goto done;   /* (version 4: kept as shipped) */
    for (size_t i = 0; i < x.ne; ++i) {
        long n = entry_path(&x, &x.e[i], buf);
        if (n < 0) { sr_seterr(err, errlen, "vfs4a: an entry's path is too long or too deep"); goto done; }
        uint32_t pi = L.piece_of[i];
        uint64_t at = pi == UINT32_MAX ? 0 : L.p[pi].content_at, size = x.e[i].us;
        if (pi != UINT32_MAX && L.p[pi].damaged) {
            if (n + 4 > VG_MAX_PATH) { sr_seterr(err, errlen, "vfs4a: an entry's path is too long or too deep"); goto done; }
            memcpy(buf + n, x.kind == IX_VFI ? ".qlz" : ".lz4", 4);
            n += 4;
            size = L.p[pi].cs;
        }
        if (sr_list_add(l, buf, (size_t)n, at, size, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    free(buf);
    sr_list_free(l);
    lfree(&L);
    vfree(&x);
    return rc;
}

static int vfs_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen) { return vfs_list_v(c, 0, 0, sides, fn, user, err, errlen); }
static int vfs3_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen) { return vfs_list_v(c, 1, 0, sides, fn, user, err, errlen); }
static int vfs4_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen) { return vfs_list_v(c, 1, 1, sides, fn, user, err, errlen); }

/* ---- decode --------------------------------------------------------------------------------------------------------- */

typedef struct dstat { uint64_t l117, lz4t, qlz, qlzm, keep, stored, q14, damaged; lzm_memory mem; } dstat;

static int decode_lz4(sr_build *b, int nofb, const unsigned char *src, const vpiece *q, unsigned char *dec, unsigned char *ops, dstat *st,
                      char *err, size_t errlen)
{
    /* the blocks */
    size_t nb = 0, cap = 0;
    struct blk { uint64_t at, n, c_at, c_n, ops_at, ops_n; } *bl = NULL;
    uint64_t p = 0, o = 0;
    size_t on = 0;
    while (p < q->cs) {
        if (q->cs - p < 8) { free(bl); sr_seterr(err, errlen, "vfs4a: a file's last LZ4 block has no room for its header"); return VG_ERR; }
        uint64_t bc = rd32(src + p), bu = rd32(src + p + 4);
        if (bc < 9 || bc > q->cs - p || bu > q->us - o) { free(bl); sr_seterr(err, errlen, "vfs4a: a file's LZ4 blocks do not fit it"); return VG_ERR; }
        size_t used, before = on;
        uint64_t made;
        if (lzt_lz4_split(src + p + 8, (size_t)(bc - 8), dec, o, o + bu, ops, &on, &made, &used, err, errlen)) { free(bl); return VG_ERR; }
        if (made != bu || used != bc - 8) { free(bl); sr_seterr(err, errlen, "vfs4a: an LZ4 block does not decode to its stated size"); return VG_ERR; }
        if (nb == cap) {
            cap = cap ? cap * 2 : 64;
            struct blk *nbl = realloc(bl, cap * sizeof *bl);
            if (!nbl) { free(bl); sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
            bl = nbl;
        }
        struct blk B = { p, bc, o, bu, before, on - before };
        bl[nb++] = B;
        p += bc;
        o += bu;
    }
    if (o != q->us) { free(bl); sr_seterr(err, errlen, "vfs4a: a file's LZ4 blocks decode to %llu bytes, its entry states %llu", (unsigned long long)o, (unsigned long long)q->us); return VG_ERR; }
    /* lz4 r117 for the whole file, or each block by its ops */
    int all = 1;
    uint64_t base = sr_build_count(b);
    for (size_t k = 0; k < nb && all; ++k) {
        if (bl[k].c_n > L117_MAX) { all = 0; break; }
        int r = sr_check(b, base + k, K_L117, k == 0, src + bl[k].at, bl[k].n, dec + bl[k].c_at, bl[k].c_n, NULL, 0, err, errlen);
        if (r < 0) { free(bl); return VG_ERR; }
        all = r;
    }
    if (!all && nofb) {
        free(bl);
        sr_seterr(err, errlen, "vfs4a: the LZ4 file at %llu is not lz4 r117's (version 4 keeps no ops)", (unsigned long long)q->off);
        return VG_ERR;
    }
    for (size_t k = 0; k < nb; ++k) {
        const struct blk *B = &bl[k];
        int rc;
        if (all) { rc = sr_put(b, K_L117, k == 0, B->n, dec + B->c_at, B->c_n, NULL, 0, err, errlen); st->l117++; }
        else {
            int r = sr_check(b, sr_build_count(b), K_LZ4T, 0, src + B->at, B->n, dec + B->c_at, B->c_n, ops + B->ops_at, B->ops_n, err, errlen);
            if (r < 0) { free(bl); return VG_ERR; }
            if (r) { rc = sr_put(b, K_LZ4T, 0, B->n, dec + B->c_at, B->c_n, ops + B->ops_at, B->ops_n, err, errlen); st->lz4t++; }
            else { rc = sr_keep(b, src + B->at, B->n, dec + B->c_at, B->c_n, err, errlen); st->keep++; }
        }
        if (rc != VG_OK) { free(bl); return VG_ERR; }
    }
    free(bl);
    return VG_OK;
}

static int decode_qlz(sr_build *b, int v2, const unsigned char *src, const vpiece *q, unsigned char *dec, unsigned char *ops, dstat *st,
                      char *err, size_t errlen)
{
    uint64_t p = 0, o = 0, nch = 0;
    uint64_t sizes[QARG_MAX];   /* the decoded sizes of the file's last chunks, the latest at (nch - 1) % QARG_MAX */
    while (p < q->cs) {
        unsigned fl = src[p];
        size_t h = (fl & 2) ? 9 : 3;
        if (q->cs - p < h) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk's header runs past its file"); return VG_ERR; }
        uint64_t cc = h == 9 ? rd32(src + p + 1) : src[p + 1], uu = h == 9 ? rd32(src + p + 5) : src[p + 2];
        if (cc < h || cc > q->cs - p || uu > q->us - o) { sr_seterr(err, errlen, "vfs4a: a file's QuickLZ chunks do not fit it"); return VG_ERR; }
        size_t on = 0, used = 0;
        memcpy(ops, src + p, h);
        on = h;
        if (fl & 1) {
            if (lzt_qlz3_split(src + p + h, (size_t)(cc - h), dec, o, uu, ops, &on, &used, err, errlen)) return VG_ERR;
            if (used != cc - h) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk ends before its stated size"); return VG_ERR; }
        } else {
            if (cc - h != uu) { sr_seterr(err, errlen, "vfs4a: a stored QuickLZ chunk's sizes differ"); return VG_ERR; }
            memcpy(dec + o, src + p + h, (size_t)uu);
        }
        int r = 0;
        if (v2 && (fl & 1)) {
            /* the model's body after the header, when it makes the ops in fewer bytes (its history: the file's chunks
             * before, at most QARG_MAX of them and 128 KiB) */
            uint64_t arg = 0, tot = 0;
            while (arg < nch && arg < QARG_MAX && tot < QHIST) { tot += sizes[(nch - 1 - arg) % QARG_MAX]; arg++; }
            uint64_t hist = tot < QHIST ? tot : QHIST;
            unsigned char *body = NULL;
            size_t nb = 0;
            char why[160];
            gstate *g = sr_build_state(b);
            if (!g->lzx && !(g->lzx = lzm_ctx_new())) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
            int m = lzm_make(g->lzx, LZM_QLZ3, ops + h, on - h, dec + o - hist, hist, uu, &st->mem, &body, &nb, why, sizeof why);
            if (m < 0) { sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
            if (m && nb < on - h) {
                unsigned char *rec = malloc(h + nb);
                if (!rec) { free(body); sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
                memcpy(rec, src + p, h);
                memcpy(rec + h, body, nb);
                g->hint = dec + o - hist;
                g->hint_n = hist;
                r = sr_check(b, sr_build_count(b), K_QLZM, (uint32_t)arg, src + p, cc, dec + o, uu, rec, h + nb, err, errlen);
                g->hint = NULL;
                if (r > 0 && sr_put(b, K_QLZM, (uint32_t)arg, cc, dec + o, uu, rec, h + nb, err, errlen) != VG_OK) r = -1;
                if (r > 0) st->qlzm++;
                free(rec);
            }
            free(body);
            if (r < 0) return VG_ERR;
        }
        if (!r) {
            r = sr_check(b, sr_build_count(b), K_QLZ, 0, src + p, cc, dec + o, uu, ops, on, err, errlen);
            if (r < 0) return VG_ERR;
            int rc = r ? sr_put(b, K_QLZ, 0, cc, dec + o, uu, ops, on, err, errlen) : sr_keep(b, src + p, cc, dec + o, uu, err, errlen);
            if (rc != VG_OK) return VG_ERR;
            if (r) st->qlz++; else st->keep++;
        }
        sizes[nch % QARG_MAX] = uu;
        nch++;
        p += cc;
        o += uu;
    }
    if (o != q->us) { sr_seterr(err, errlen, "vfs4a: a file's QuickLZ chunks decode to %llu bytes, its entry states %llu", (unsigned long long)o, (unsigned long long)q->us); return VG_ERR; }
    return VG_OK;
}

/* (version 4) whether a compressed file decodes to the size its entry states: 0 (its decoded bytes in dec), 1 when it is
 * damaged as shipped (a QuickLZ or LZ4 stream that does not decode, or decodes to another size). The same tests decode
 * makes (decode_qlz4, decode_lz4); a QuickLZ chunk padded to 12 bytes (bytes past its stream) reads. */
static int piece_damaged(int qlz, const unsigned char *src, const vpiece *q, unsigned char *dec, unsigned char *ops)
{
    char e[160];
    uint64_t p = 0, o = 0;
    while (p < q->cs) {
        size_t on = 0, used = 0;
        if (qlz) {
            unsigned fl = src[p];
            size_t h = (fl & 2) ? 9 : 3;
            if (q->cs - p < h) return 1;
            uint64_t cc = h == 9 ? rd32(src + p + 1) : src[p + 1], uu = h == 9 ? rd32(src + p + 5) : src[p + 2];
            if (cc < h || cc > q->cs - p || uu > q->us - o) return 1;
            if (fl & 1) {
                if (lzt_qlz3_split(src + p + h, (size_t)(cc - h), dec, o, uu, ops, &on, &used, e, sizeof e)) return 1;
                if (used != cc - h && !(cc == 12 && used < cc - h)) return 1;
            } else {
                if (cc - h != uu) return 1;
                memcpy(dec + o, src + p + h, (size_t)uu);
            }
            p += cc;
            o += uu;
        } else {
            if (q->cs - p < 8) return 1;
            uint64_t bc = rd32(src + p), bu = rd32(src + p + 4), made;
            if (bc < 9 || bc > q->cs - p || bu > q->us - o) return 1;
            if (lzt_lz4_split(src + p + 8, (size_t)(bc - 8), dec, o, o + bu, ops, &on, &made, &used, e, sizeof e)) return 1;
            if (made != bu || used != bc - 8) return 1;
            p += bc;
            o += bu;
        }
    }
    return o != q->us;
}

/* (version 4) marks the damaged pieces and sets every piece's place in the content again (a damaged one: its stored bytes) */
static int mark_damaged(vlayout *L, const vg_reader *c, int qlz, char *err, size_t errlen)
{
    unsigned char *src = NULL, *dec = NULL, *ops = NULL;
    size_t srccap = 0, deccap = 0;
    uint64_t cat = 0;
    for (size_t i = 0; i < L->np; ++i) {
        vpiece *q = &L->p[i];
        q->damaged = 0;
        if (q->cs != q->us) {
            if (q->cs > srccap) {
                free(src); free(ops);
                srccap = (size_t)q->cs;
                src = malloc(srccap);
                ops = malloc(srccap + 16);
                if (!src || !ops) { free(src); free(ops); free(dec); sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
            }
            if (q->us > deccap) {
                free(dec);
                deccap = (size_t)q->us;
                dec = malloc(deccap ? deccap : 1);
                if (!dec) { free(src); free(ops); sr_seterr(err, errlen, "vfs4a: out of memory"); return VG_ERR; }
            }
            if (sr_rd(c, q->off, src, (size_t)q->cs) != VG_OK) { free(src); free(ops); free(dec); sr_seterr(err, errlen, "vfs4a: the archive does not read"); return VG_ERR; }
            q->damaged = piece_damaged(qlz, src, q, dec, ops);
        }
        q->content_at = cat;
        cat += q->damaged ? q->cs : q->us;
    }
    L->content = cat;
    free(src); free(ops); free(dec);
    return VG_OK;
}

/* (version 4) a QuickLZ file's chunks as Q14 segments, each made again by QuickLZ 1.4 (qlz14.h), or the archive refused */
static int decode_qlz4(sr_build *b, const unsigned char *src, const vpiece *q, unsigned char *dec, unsigned char *ops, dstat *st,
                       char *err, size_t errlen)
{
    uint64_t p = 0, o = 0, k = 0;
    uint32_t counter = 0;
    int after = 0;
    while (p < q->cs) {
        unsigned fl = src[p];
        size_t h = (fl & 2) ? 9 : 3;
        uint64_t cc = h == 9 ? rd32(src + p + 1) : src[p + 1], uu = h == 9 ? rd32(src + p + 5) : src[p + 2];
        int stored = !(fl & 1);
        size_t pad = 0;
        if (!stored && cc == 12) {
            /* (a chunk QuickLZ padded to 12 bytes: the bytes past its stream) */
            size_t on = 0, used = 0;
            if (lzt_qlz3_split(src + p + h, (size_t)(cc - h), dec, o, uu, ops, &on, &used, err, errlen)) return VG_ERR;
            pad = (size_t)(cc - h - used);
        }
        if (uu == 0 || uu >= (1u << 31)) { sr_seterr(err, errlen, "vfs4a: a QuickLZ chunk of the file at %llu decodes to no bytes or too many", (unsigned long long)q->off); return VG_ERR; }
        uint32_t arg = (k == 0 ? QA_FIRST : 0) | (stored ? QA_STORED : 0) | counter << 2 | (after ? QA_AFTER : 0);
        int r = sr_check(b, sr_build_count(b), K_Q14, arg, src + p, cc, dec + o, uu, src + p + cc - pad, pad, err, errlen);
        if (r < 0) return VG_ERR;
        if (!r) {
            sr_seterr(err, errlen, "vfs4a: chunk %llu of the QuickLZ file at %llu is not QuickLZ 1.4 level 3's (version 4 keeps no ops)",
                      (unsigned long long)k, (unsigned long long)q->off);
            return VG_ERR;
        }
        if (sr_put(b, K_Q14, arg, cc, dec + o, uu, src + p + cc - pad, pad, err, errlen) != VG_OK) return VG_ERR;
        st->q14++;
        counter = (uint64_t)counter + uu - 1 >= QLZ14_BUF ? 0 : counter + (uint32_t)uu;
        after = stored;
        p += cc;
        o += uu;
        k++;
    }
    return VG_OK;
}

static int vfs_decode_v(const vg_reader *c, int v2, int inl, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    int v4 = v2 == 4;
    vindex x;
    vlayout L;
    if (vopen(&x, c, &sides[0], inl, err, errlen) != VG_OK) return VG_ERR;
    if (vlayout_make(&x, c->size, &L, err, errlen) != VG_OK) { vfree(&x); return VG_ERR; }
    unsigned char head = (unsigned char)x.kind;
    int qlz = x.kind == IX_VFI;
    vfree(&x);
    int rc = VG_ERR;
    unsigned char *src = NULL, *dec = NULL, *ops = NULL;
    size_t srccap = 0, deccap = 0;
    dstat st;
    memset(&st, 0, sizeof st);
    st.mem.trust = 1;   /* each body is checked as its segment (sr_check) */
    sr_build *b = sr_build_new(v4 ? &SP4 : v2 ? &SP2 : &SP, content, record, &head, 1, err, errlen);
    if (!b) { lfree(&L); return VG_ERR; }
    uint64_t pos = 0;
    for (size_t i = 0; i < L.np; ++i) {
        const vpiece *q = &L.p[i];
        if (sr_raw(b, c, pos, q->off - pos, err, errlen) != VG_OK) goto done;
        if (q->cs == q->us) {
            if (sr_stored(b, c, q->off, q->cs, err, errlen) != VG_OK) goto done;
            st.stored++;
        } else {
            if (q->cs > srccap) {
                free(src); free(ops);
                srccap = (size_t)q->cs;
                src = malloc(srccap);
                ops = malloc(srccap + 16);
                if (!src || !ops) { srccap = 0; sr_seterr(err, errlen, "vfs4a: out of memory"); goto done; }
            }
            if (q->us > deccap) {
                free(dec);
                deccap = (size_t)q->us;
                dec = malloc(deccap);
                if (!dec) { deccap = 0; sr_seterr(err, errlen, "vfs4a: out of memory"); goto done; }
            }
            if (sr_rd(c, q->off, src, (size_t)q->cs) != VG_OK) { sr_seterr(err, errlen, "vfs4a: the archive does not read"); goto done; }
            int r;
            if (v4 && piece_damaged(qlz, src, q, dec, ops)) {
                r = sr_stored(b, c, q->off, q->cs, err, errlen);   /* damaged as shipped: its bytes as they are */
                st.damaged++;
            } else if (v4) r = qlz ? decode_qlz4(b, src, q, dec, ops, &st, err, errlen) : decode_lz4(b, 1, src, q, dec, ops, &st, err, errlen);
            else r = qlz ? decode_qlz(b, v2, src, q, dec, ops, &st, err, errlen) : decode_lz4(b, 0, src, q, dec, ops, &st, err, errlen);
            if (r != VG_OK) goto done;
        }
        pos = q->off + q->cs;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK && v4)
        sr_seterr(err, errlen, "vfs4a: %llu stored, %llu lz4 r117 blocks, %llu QuickLZ 1.4 chunks, %llu damaged kept as shipped",
                  (unsigned long long)st.stored, (unsigned long long)st.l117, (unsigned long long)st.q14, (unsigned long long)st.damaged);
    else if (rc == VG_OK && v2)
        sr_seterr(err, errlen, "vfs4a: %llu stored, %llu lz4 r117 blocks, %llu LZ4 blocks by ops, %llu QuickLZ chunks by the model, %llu by ops, %llu kept",
                  (unsigned long long)st.stored, (unsigned long long)st.l117, (unsigned long long)st.lz4t, (unsigned long long)st.qlzm,
                  (unsigned long long)st.qlz, (unsigned long long)st.keep);
    else if (rc == VG_OK)
        sr_seterr(err, errlen, "vfs4a: %llu stored, %llu lz4 r117 blocks, %llu LZ4 blocks by ops, %llu QuickLZ chunks by ops, %llu kept",
                  (unsigned long long)st.stored, (unsigned long long)st.l117, (unsigned long long)st.lz4t, (unsigned long long)st.qlz,
                  (unsigned long long)st.keep);
done:
    sr_build_free(b);
    free(src);
    free(dec);
    free(ops);
    lfree(&L);
    return rc;
}

/* ---- the rest ------------------------------------------------------------------------------------------------------- */

static int vfs_recognise(const vg_reader *c)
{
    unsigned char h[4], t[8];
    if (c->size < 32 || sr_rd(c, 0, h, 4) != VG_OK || sr_rd(c, c->size - 24, t, 8) != VG_OK) return 0;
    return rd32(h) == 0 && rd32(t) == 3 && rd32(t + 4) == 16;
}

static int vfs_decode(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return vfs_decode_v(c, 0, 0, sides, content, record, err, errlen); }
static int vfs2_decode(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return vfs_decode_v(c, 1, 0, sides, content, record, err, errlen); }
static int vfs3_decode(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return vfs_decode_v(c, 1, 1, sides, content, record, err, errlen); }
static int vfs4_decode(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return vfs_decode_v(c, 4, 1, sides, content, record, err, errlen); }
static uint64_t vfs4_encoded_size(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return sr_encoded_size(&SP4, content, record, err, errlen);
}
static void *vfs4_encoder_open(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    sr_enc *e = sr_enc_open(&SP4, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "vfs4a: version 4 closes no fallback (the record keeps a segment)"); return NULL; }
    return e;
}
static uint64_t vfs2_encoded_size(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return sr_encoded_size(&SP2, content, record, err, errlen);
}
static void *vfs2_encoder_open(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return sr_enc_open(&SP2, content, record, err, errlen);
}

static uint64_t vfs_encoded_size(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return sr_encoded_size(&SP, content, record, err, errlen);
}

static void *vfs_encoder_open(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return sr_enc_open(&SP, content, record, err, errlen);
}

static int vfs_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void vfs_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t vfs4a_record_kept(const vg_reader *record);
static uint64_t vfs4a2_record_kept(const vg_reader *record);
static uint64_t vfs4a4_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_vfs4a = {
    VG_PLUGIN_ABI, "VFS4A", 1,
    "4A Games .vfs archive (Metro 2033, Metro: Last Light Redux; side 1: the folder's content.vfx or content.vfi): LZ4 blocks made again by lz4 r117, QuickLZ chunks kept as ops",
    vfs_recognise, NULL, NULL, NULL, NULL, vfs_encode, vfs_encoder_close,
    1, vfs_list, vfs_decode, vfs_encoded_size, vfs_encoder_open,
    .record_kept = vfs4a_record_kept
};

const vg_plugin vg_plugin_vfs4a2 = {
    VG_PLUGIN_ABI, "VFS4A", 2,
    "4A Games .vfs archive (Metro 2033, Metro: Last Light Redux; side 1: the folder's content.vfx or content.vfi): LZ4 blocks made again by lz4 r117, QuickLZ chunks by the LZ model, else as ops",
    vfs_recognise, NULL, NULL, NULL, NULL, vfs_encode, vfs_encoder_close,
    1, vfs_list, vfs2_decode, vfs2_encoded_size, vfs2_encoder_open,
    .record_kept = vfs4a2_record_kept
};

const vg_plugin vg_plugin_vfs4a3 = {
    VG_PLUGIN_ABI, "VFS4A", 3,
    "4A Games .vfs archive (Metro 2033, Metro: Last Light Redux; side 1: the folder's content.vfx or content.vfi), and Metro 2033's update packages (content.upkN: their own file table, the side index's GUID): as version 2 (its record layout)",
    vfs_recognise, NULL, NULL, NULL, NULL, vfs_encode, vfs_encoder_close,
    1, vfs3_list, vfs3_decode, vfs2_encoded_size, vfs2_encoder_open,
    .record_kept = vfs4a2_record_kept
};

const vg_plugin vg_plugin_vfs4a4 = {
    VG_PLUGIN_ABI, "VFS4A", 4,
    "4A Games .vfs archive (Metro 2033, Metro: Last Light Redux; side 1: the folder's content.vfx or content.vfi) and Metro 2033's update packages: LZ4 blocks made again by lz4 r117, QuickLZ chunks by QuickLZ 1.4 level 3 (ours), damaged files kept as shipped; no fallback",
    vfs_recognise, NULL, NULL, NULL, NULL, vfs_encode, vfs_encoder_close,
    1, vfs4_list, vfs4_decode, vfs4_encoded_size, vfs4_encoder_open,
    .record_kept = vfs4a4_record_kept
};

/* ---- record_kept (vgplugin.h): L117 is exact (lz4 r117 makes the blocks, no record bytes); LZ4T keeps a block's ops;
 * QLZ and QLZM keep the ops or the model's body after the chunk's 3- or 9-byte header (layout), a stored chunk only its
 * header ---- */
static uint64_t vfs4a_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    if (s->kind == K_LZ4T) return s->r_n;
    unsigned char fl;
    if (s->r_n < 3 || record->read(record->ctx, s->r_at, &fl, 1) != VG_OK) return UINT64_MAX;
    uint64_t h = (fl & 2) ? 9 : 3;
    if (s->r_n < h) return UINT64_MAX;
    return (fl & 1) ? s->r_n - h : 0;
}
static uint64_t vfs4a_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u << (K_L117 - SR_CODED), vfs4a_kept_seg); }
static uint64_t vfs4a2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 1u << (K_L117 - SR_CODED), vfs4a_kept_seg); }
/* version 4: L117 and Q14 are exact (a Q14 segment's record bytes are a chunk's padding: layout); an SR_KEEP segment (its
 * encoder refuses one) counts whole */
static uint64_t vfs4a4_record_kept(const vg_reader *record) { return sr_record_kept(&SP4, record, 1u << (K_L117 - SR_CODED) | 1u << (K_Q14 - SR_CODED), NULL); }
