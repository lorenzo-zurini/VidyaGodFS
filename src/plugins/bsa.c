/* bsa.c - the BSA format plugin, version 1: Bethesda's archives. TES4 BSA ("BSA\0") versions 103 (Oblivion), 104
 * (Fallout 3, New Vegas, Skyrim) and 105 (Skyrim Special Edition), and the TES3 BSA of Morrowind (version 0x100).
 *
 * THE FORMAT. A TES4 BSA is a 36-byte header (version, flags, folder and file counts, the lengths of the name blocks),
 * the folder records (16 bytes each, 24 in version 105), the file record blocks (per folder: its name as a length byte
 * and the name with its NUL when flag 0x1 is set, then 16 bytes per file: hash, size, offset), the file name block
 * (NUL-terminated names in file record order, when flag 0x2 is set), then the files' data at the offsets their records
 * give. A file's size field keeps its byte count in bits 0-29; bit 30 inverts the archive's "compressed" flag (0x4) for
 * that file. In versions 104 and 105 flag 0x100 puts the file's path before its data (a length byte, then
 * "folder\file" with no NUL). A compressed file's data is the decoded size (4 bytes, little-endian), then a zlib
 * stream (103, 104: header, raw deflate, Adler-32) or an LZ4 frame (105). A TES3 BSA is a 12-byte header (0x100, the
 * offset of its hash table after the header, the file count), then per file its size and offset (from the data's
 * start), per file its name's offset, the NUL-terminated names, the hashes (8 bytes each), then the data, uncompressed.
 * The DIRECTORY is everything before the data: the header up to the end of the name block (TES4) or the hash table
 * (TES3); its size follows from the header, and the records must fill it exactly as read in order.
 *
 * PIECES. A file of no bytes is an empty member. Every other file's data is a range of the container, a PIECE: pieces
 * do not overlap (two files with the very same range share one piece), start at or after the directory's end and end
 * at or before the container's. The bytes between pieces (and after the last) are GAPS.
 *
 * CONTENT: each piece's decoded bytes, in the order of the pieces in the container: a stored piece's data (after its
 * embedded name), a compressed piece's decoded bytes followed by zeros up to its stated decoded size when the stream
 * decodes to fewer bytes (gen 9 met such frames; a stated size may overstate a stream). A stream that decodes to more than
 * its stated size, or does not decode, is refused (the whole archive: list states each piece's size from its header).
 *
 * MEMBERS: every file, its path the folder's name, '/', the file's name (TES3: its name). Names are taken as UTF-8 when
 * they are valid UTF-8, else as Windows-1252 (an undefined byte, 81 8D 8F 90 9D, becomes %XX); then '\' separates like
 * '/', empty and "." parts are dropped, ".." becomes "%2E%2E" and a control byte %XX. Without folder names (flag 0x1
 * clear) a folder is its hash as 16 hex digits, without file names (0x2 clear) a file is its hash. A file whose path is
 * empty is "%2E". Folders are implied by the paths. Duplicates: in file record order, a file whose path is already
 * taken gets "~2" after it, or "~3", the first one free. Every file is VG_IN_CONTENT, at its piece's decoded bytes.
 *
 * RECORD: per piece in container order its BODY, then the final gap, then the directory (zlib-compressed: decompressed
 * as it is read, never made again), then the INDEX, then a 64-byte trailer. A piece's body is, in this order and each
 * only when the index says so: the gap before it; its embedded name, when it is not the one the directory gives
 * ("folder\file"); its zlib header, when it is not the archive's usual one; its deflate UNIT (deflate.h: the zlib
 * family's setting when zlib makes the stream again, its tokens otherwise); the bytes after its stream, when they are
 * not the Adler-32 of its decoded bytes; and, for a piece no encoder here makes again (RAW), its compressed bytes after
 * the decoded size. An LZ4 piece keeps no body: its frame is lz4 r131's LZ4F_compressFrame of the decoded bytes with
 * the preferences its index entry gives (Bethesda's: level 16, 4 MiB blocks requested, linked, no checksums).
 *
 * INDEX (varints): the number of pieces, the usual zlib header, the final gap's length, then how many pieces are stored,
 * zlib family units, zlib token units, LZ4 and RAW (checked against the pieces); then per piece its flags (bits 0-1 the
 * kind: 0 stored, 1 zlib, 2 LZ4, 3 RAW; 4 a gap before it; 8 an embedded name kept; 16 zeros after the decoded bytes;
 * 32 zlib: the header kept, LZ4: its preferences given (else those of the LZ4 piece before it); 64 zlib: the bytes after
 * the stream kept), then as the flags say: the gap's length, the kept name's length byte, the decoded size (with the
 * zeros: the size the piece states), the zeros' count, the unit's length in the record, the kept bytes' count, the LZ4
 * preferences (bits 0-4 the level, 5-6 the block size id minus 4, 7 independent blocks, 8 a content checksum, 9 the
 * content size in the header).
 * TRAILER: "VGBSARC1", the container's size, the content's size, where the directory begins in the record, its
 * compressed and its own size, where the index begins and its length.
 *
 * The encoder lays the container out again from the directory by the same code decode used. Decode checks itself:
 * every unit is checked by deflate.h as it is made, every LZ4 frame is made again and compared, every implied name and
 * Adler-32 is compared, the directory is decompressed again and compared, and the index is read back as the encoder
 * reads it and must give the same layout.
 *
 * Bounds: at most VG_MAX_MEMBERS files and folders, a directory of at most BSA_MAX_DIR bytes, a stated decoded size of
 * at most 1032 times its stream's bytes plus 1024, an LZ4 piece made again only up to BSA_LZ4_MAX decoded bytes (a
 * larger one is kept RAW). The LZ4 frames are lz4 r131's (lz4x.h reproduces its decisions), the lz4 Bethesda's tools
 * used: lz4 1.7.x already parses some blocks differently (its second match search starts a byte earlier), so r131's
 * decisions are part of what version 1 of this plugin is. Which LZ4 settings are tried, for each frame: those of
 * the frame before it that was made again, then level 16 and level 9 with the block size, block mode and checksums its
 * header implies; after 16 frames none of which was made again, none is tried (the rest are RAW).
 */
#include "deflate.h"
#include "lz4x.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NONE UINT32_MAX
#define BSA_MAX_DIR (1u << 30)
#define BSA_LZ4_MAX (512u << 20)
#define POOL_MAX (256u << 20)
#define TRAILER 64
static const unsigned char MAGIC[8] = { 'V', 'G', 'B', 'S', 'A', 'R', 'C', '1' };

enum { K_STORED = 0, K_ZLIB = 1, K_LZ4 = 2, K_RAW = 3 };
#define F_GAP 4u
#define F_EMBX 8u
#define F_PAD 16u
#define F_ZHDR 32u
#define F_LZSET 32u
#define F_TAIL 64u
#define F_ALL 127u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- the archive's structure -------------------------------------------------------------------------------------- */

typedef struct bfolder { uint64_t hash; uint32_t name_at, name_n, first, count; } bfolder;
typedef struct bfile {
    uint64_t hash, off;
    uint32_t len, folder, name_at, name_n, piece;    /* name_at NONE: no name; piece NONE: an empty file */
    uint8_t comp;
} bfile;

typedef struct bpiece {
    uint64_t at, n;            /* its range of the container */
    uint32_t file;             /* its first file */
    uint8_t comp, kind;
    uint32_t emb;              /* embedded name bytes (its length byte included), 0 when none */
    uint32_t flags;            /* the index's flags */
    uint64_t content_at, content_n, pad;
    uint64_t gap_n, unit_n, tail_n;
    uint32_t lzset;
    uint64_t body_at;          /* its body in the record (the gap's first byte) */
} bpiece;

typedef struct barc {
    int tes3;
    uint32_t version, flags, nfolders, nfiles;
    uint64_t size, dir_n, content_size;
    unsigned char *dir;
    bfolder *fo;
    bfile *f;
    bpiece *p;
    uint64_t np;
} barc;

static void bfree(barc *a)
{
    free(a->dir);
    free(a->fo);
    free(a->f);
    free(a->p);
    memset(a, 0, sizeof *a);
}

static int embedded(const barc *a) { return !a->tes3 && a->version >= 104 && (a->flags & 0x100); }

/* The directory's size from its first bytes (at least 36 of them, or the container's size when smaller); 0 when they
 * are not a BSA's this plugin reads. */
static uint64_t dir_size(const unsigned char *h, uint64_t avail, uint64_t size, int *tes3)
{
    if (avail >= 36 && memcmp(h, "BSA\0", 4) == 0) {
        uint32_t v = rd32(h + 4);
        if (v != 103 && v != 104 && v != 105) return 0;
        if (rd32(h + 8) != 36) return 0;
        uint64_t fl = rd32(h + 12), nfo = rd32(h + 16), nfi = rd32(h + 20), tfn = rd32(h + 24), tfl = rd32(h + 28);
        uint64_t n = 36 + nfo * (v == 105 ? 24 : 16) + ((fl & 1) ? nfo + tfn : 0) + 16 * nfi + ((fl & 2) ? tfl : 0);
        *tes3 = 0;
        return n <= size && n <= BSA_MAX_DIR ? n : 0;
    }
    if (avail >= 12 && rd32(h) == 0x100) {
        uint64_t hoff = rd32(h + 4), nfi = rd32(h + 8);
        if (12 * nfi > hoff) return 0;
        uint64_t n = 12 + hoff + 8 * nfi;
        *tes3 = 1;
        return n <= size && n <= BSA_MAX_DIR ? n : 0;
    }
    return 0;
}

/* a merge sort of file indexes by range (stable, no global state: plugins may run on any thread) */
static void sort_by_range(uint32_t *ix, uint32_t *tmp, size_t n, const bfile *f)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_by_range(ix, tmp, h, f);
    sort_by_range(ix + h, tmp, n - h, f);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) {
        const bfile *a = &f[ix[i]], *b = &f[ix[j]];
        int le = a->off != b->off ? a->off < b->off : a->len != b->len ? a->len < b->len : ix[i] < ix[j];
        tmp[k++] = le ? ix[i++] : ix[j++];
    }
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

/* Parses the directory a->dir (a->dir_n bytes) of a container of a->size bytes: folders, files and pieces (their
 * ranges; content sizes are filled in later). */
static int bparse(barc *a, char *err, size_t errlen)
{
    const unsigned char *d = a->dir;
    uint64_t n = a->dir_n;
    if (a->tes3) {
        uint64_t hoff = rd32(d + 4);
        a->version = 0x100;
        a->nfiles = rd32(d + 8);
        a->nfolders = 0;
        if (a->nfiles > VG_MAX_MEMBERS) { seterr(err, errlen, "bsa: more than %u files", VG_MAX_MEMBERS); return VG_ERR; }
        a->f = calloc(a->nfiles ? a->nfiles : 1, sizeof *a->f);
        if (!a->f) { seterr(err, errlen, "bsa: out of memory"); return VG_ERR; }
        uint64_t names_at = 12 + 12 * (uint64_t)a->nfiles, names_end = 12 + hoff;
        for (uint32_t i = 0; i < a->nfiles; ++i) {
            bfile *f = &a->f[i];
            f->len = rd32(d + 12 + 8 * (uint64_t)i);
            f->off = n + rd32(d + 16 + 8 * (uint64_t)i);
            f->comp = 0;
            f->folder = NONE;
            f->hash = rd64(d + names_end + 8 * (uint64_t)i);
            uint64_t no = names_at + rd32(d + 12 + 8 * (uint64_t)a->nfiles + 4 * (uint64_t)i);
            if (no >= names_end) { seterr(err, errlen, "bsa: file %u's name is outside the name table", i); return VG_ERR; }
            const unsigned char *z = memchr(d + no, 0, (size_t)(names_end - no));
            if (!z) { seterr(err, errlen, "bsa: file %u's name does not end in the name table", i); return VG_ERR; }
            f->name_at = (uint32_t)no;
            f->name_n = (uint32_t)(z - (d + no));
        }
    } else {
        a->version = rd32(d + 4);
        a->flags = rd32(d + 12);
        a->nfolders = rd32(d + 16);
        a->nfiles = rd32(d + 20);
        uint64_t tfn = rd32(d + 24), tfl = rd32(d + 28), frs = a->version == 105 ? 24 : 16;
        if (a->nfiles > VG_MAX_MEMBERS || a->nfolders > VG_MAX_MEMBERS) { seterr(err, errlen, "bsa: more than %u files or folders", VG_MAX_MEMBERS); return VG_ERR; }
        a->fo = calloc(a->nfolders ? a->nfolders : 1, sizeof *a->fo);
        a->f = calloc(a->nfiles ? a->nfiles : 1, sizeof *a->f);
        if (!a->fo || !a->f) { seterr(err, errlen, "bsa: out of memory"); return VG_ERR; }
        uint64_t p = 36 + (uint64_t)a->nfolders * frs, k = 0;
        uint64_t blocks_end = p + ((a->flags & 1) ? a->nfolders + tfn : 0) + 16 * (uint64_t)a->nfiles;
        for (uint32_t i = 0; i < a->nfolders; ++i) {
            bfolder *fo = &a->fo[i];
            const unsigned char *r = d + 36 + (uint64_t)i * frs;
            fo->hash = rd64(r);
            fo->count = rd32(r + 8);
            fo->name_at = NONE;
            if (a->flags & 1) {
                if (p >= blocks_end) { seterr(err, errlen, "bsa: folder %u's name is past its records' end", i); return VG_ERR; }
                uint32_t L = d[p];
                if (p + 1 + L > blocks_end) { seterr(err, errlen, "bsa: folder %u's name runs past its records' end", i); return VG_ERR; }
                fo->name_at = (uint32_t)(p + 1);
                fo->name_n = L && d[p + L] == 0 ? L - 1 : L;
                p += 1 + L;
            }
            if (fo->count > a->nfiles - k || 16 * (uint64_t)fo->count > blocks_end - p) {
                seterr(err, errlen, "bsa: folder %u holds more files than the archive's records", i); return VG_ERR;
            }
            fo->first = (uint32_t)k;
            for (uint32_t j = 0; j < fo->count; ++j, ++k, p += 16) {
                bfile *f = &a->f[k];
                f->hash = rd64(d + p);
                uint32_t sz = rd32(d + p + 8);
                f->len = sz & 0x3FFFFFFFu;
                f->off = rd32(d + p + 12);
                f->comp = (uint8_t)(((a->flags >> 2) & 1) ^ ((sz >> 30) & 1));
                f->folder = i;
                f->name_at = NONE;
            }
        }
        if (k != a->nfiles || p != blocks_end) { seterr(err, errlen, "bsa: the folder and file records do not fill their blocks"); return VG_ERR; }
        if (a->flags & 2) {
            uint64_t q = blocks_end, end = blocks_end + tfl;
            for (uint32_t i = 0; i < a->nfiles; ++i) {
                const unsigned char *z = q < end ? memchr(d + q, 0, (size_t)(end - q)) : NULL;
                if (!z) { seterr(err, errlen, "bsa: the file name block holds fewer names than files"); return VG_ERR; }
                a->f[i].name_at = (uint32_t)q;
                a->f[i].name_n = (uint32_t)(z - (d + q));
                q += a->f[i].name_n + 1;
            }
        }
    }
    /* the pieces */
    uint32_t *ix = malloc((a->nfiles ? a->nfiles : 1) * sizeof *ix), *tmp = malloc((a->nfiles ? a->nfiles : 1) * sizeof *tmp);
    a->p = calloc(a->nfiles ? a->nfiles : 1, sizeof *a->p);
    if (!ix || !tmp || !a->p) { free(ix); free(tmp); seterr(err, errlen, "bsa: out of memory"); return VG_ERR; }
    size_t m = 0;
    for (uint32_t i = 0; i < a->nfiles; ++i) {
        a->f[i].piece = NONE;
        if (a->f[i].len) ix[m++] = i;
    }
    sort_by_range(ix, tmp, m, a->f);
    free(tmp);
    a->np = 0;
    uint64_t end = n;
    for (size_t i = 0; i < m; ++i) {
        bfile *f = &a->f[ix[i]];
        if (a->np) {
            bpiece *q = &a->p[a->np - 1];
            if (f->off == q->at && f->len == q->n) {
                if (f->comp != q->comp) { free(ix); seterr(err, errlen, "bsa: two files share data, one compressed and one not"); return VG_ERR; }
                f->piece = (uint32_t)(a->np - 1);
                continue;
            }
        }
        uint32_t fi = ix[i];
        if (f->off < end) { free(ix); seterr(err, errlen, "bsa: file %u's data at byte %llu overlaps %s", fi, (unsigned long long)f->off, a->np ? "another file's" : "the directory"); return VG_ERR; }
        if (f->off > a->size || f->len > a->size - f->off) { free(ix); seterr(err, errlen, "bsa: file %u's data runs past the archive's end", fi); return VG_ERR; }
        bpiece *q = &a->p[a->np];
        q->at = f->off;
        q->n = f->len;
        q->file = fi;
        q->comp = f->comp;
        f->piece = (uint32_t)a->np++;
        end = f->off + f->len;
    }
    free(ix);
    return VG_OK;
}

/* the derived embedded name of a piece ("folder\file", as the directory gives them) into out (256 bytes); its length,
 * or -1 when the directory gives none or it is longer than a length byte allows */
static int derived_name(const barc *a, const bpiece *q, unsigned char *out)
{
    const bfile *f = &a->f[q->file];
    if (a->tes3 || f->folder == NONE || f->name_at == NONE) return -1;
    const bfolder *fo = &a->fo[f->folder];
    if (fo->name_at == NONE) return -1;
    size_t L = (size_t)fo->name_n + 1 + f->name_n;
    if (L > 255) return -1;
    memcpy(out, a->dir + fo->name_at, fo->name_n);
    out[fo->name_n] = '\\';
    memcpy(out + fo->name_n + 1, a->dir + f->name_at, f->name_n);
    return (int)L;
}

/* Reads a container's directory and parses it. */
static int bopen(barc *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    a->size = c->size;
    unsigned char h[36];
    uint64_t avail = c->size < 36 ? c->size : 36;
    if (rd(c, 0, h, (size_t)avail) != VG_OK) { seterr(err, errlen, "bsa: the header does not read"); return VG_ERR; }
    a->dir_n = dir_size(h, avail, c->size, &a->tes3);
    if (!a->dir_n) { seterr(err, errlen, "bsa: not a BSA this plugin reads (or its directory does not fit it)"); return VG_ERR; }
    a->dir = malloc((size_t)a->dir_n);
    if (!a->dir) { seterr(err, errlen, "bsa: out of memory"); return VG_ERR; }
    if (rd(c, 0, a->dir, (size_t)a->dir_n) != VG_OK) { seterr(err, errlen, "bsa: the directory does not read"); bfree(a); return VG_ERR; }
    if (bparse(a, err, errlen) != VG_OK) { bfree(a); return VG_ERR; }
    return VG_OK;
}

/* Each piece's embedded name and decoded size, from the container's bytes at each piece (list and decode). */
static int bheads(barc *a, const vg_reader *c, char *err, size_t errlen)
{
    int emb = embedded(a);
    uint64_t cat = 0;
    for (uint64_t i = 0; i < a->np; ++i) {
        bpiece *q = &a->p[i];
        unsigned char h[260] = { 0 };
        size_t k = q->n < sizeof h ? (size_t)q->n : sizeof h;
        q->emb = 0;
        if (emb || q->comp) {
            if (rd(c, q->at, h, k) != VG_OK) { seterr(err, errlen, "bsa: the data at byte %llu does not read", (unsigned long long)q->at); return VG_ERR; }
        }
        if (emb) {
            q->emb = 1u + h[0];
            if (q->emb > q->n) { seterr(err, errlen, "bsa: the embedded name at byte %llu runs past its data", (unsigned long long)q->at); return VG_ERR; }
        }
        if (q->comp) {
            if (q->n - q->emb < 4) { seterr(err, errlen, "bsa: the compressed data at byte %llu has no room for its size", (unsigned long long)q->at); return VG_ERR; }
            q->content_n = rd32(h + q->emb);
            if (q->content_n > (q->n - q->emb - 4) * 1032 + 1024) {
                seterr(err, errlen, "bsa: the compressed data at byte %llu states more bytes than it can hold", (unsigned long long)q->at); return VG_ERR;
            }
        } else {
            q->content_n = q->n - q->emb;
        }
        q->content_at = cat;
        cat += q->content_n;
    }
    a->content_size = cat;
    return VG_OK;
}

/* A TES3 header is a 32-bit 0x100 and two sizes, which other files begin with by chance (Quake's rerelease has a .lmp
 * that does): recognised only with at least one file, the first name at offset 0 of the name table, the name table
 * ending in a NUL, and the first file inside the archive. */
static int bsa_recognise(const vg_reader *c)
{
    unsigned char h[36];
    uint64_t avail = c->size < 36 ? c->size : 36;
    if (avail < 12 || rd(c, 0, h, (size_t)avail) != VG_OK) return 0;
    int t;
    uint64_t n = dir_size(h, avail, c->size, &t);
    if (!n) return 0;
    if (!t) return 1;
    uint64_t hoff = rd32(h + 4), nfi = rd32(h + 8);
    unsigned char r[8], z;
    if (nfi == 0 || hoff < 12 * nfi + 1) return 0;
    if (rd(c, 12, r, 8) != VG_OK || rd32(r + 4) > c->size - n || rd32(r) > c->size - n - rd32(r + 4)) return 0;
    if (rd(c, 12 + 8 * nfi, r, 4) != VG_OK || rd32(r) != 0) return 0;
    if (rd(c, 12 + hoff - 1, &z, 1) != VG_OK || z != 0) return 0;
    return 1;
}

/* ---- names -------------------------------------------------------------------------------------------------------- */

static const uint16_t CP1252[32] = {
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
    0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178
};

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

static int utf8_valid(const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n;) { size_t L = utf8_seq(s + i, n - i); if (!L) return 0; i += L; }
    return 1;
}

static size_t put_hex(char *o, unsigned c)
{
    static const char H[] = "0123456789ABCDEF";
    o[0] = '%'; o[1] = H[c >> 4]; o[2] = H[c & 15];
    return 3;
}

/* raw bytes as UTF-8 (as they are, or from Windows-1252), appended at tmp + t; returns the new t (tmp: 3n more) */
static size_t to_utf8(const unsigned char *raw, size_t n, char *tmp, size_t t)
{
    if (utf8_valid(raw, n)) { memcpy(tmp + t, raw, n); return t + n; }
    for (size_t i = 0; i < n; ++i) {
        unsigned c = raw[i];
        if (c < 0x80) { tmp[t++] = (char)c; continue; }
        unsigned u = c < 0xA0 ? CP1252[c - 0x80] : c;
        if (!u) { t += put_hex(tmp + t, c); continue; }   /* %XX stays as is: '%' is not a separator */
        if (u < 0x800) { tmp[t++] = (char)(0xC0 | u >> 6); tmp[t++] = (char)(0x80 | (u & 63)); }
        else { tmp[t++] = (char)(0xE0 | u >> 12); tmp[t++] = (char)(0x80 | ((u >> 6) & 63)); tmp[t++] = (char)(0x80 | (u & 63)); }
    }
    return t;
}

/* a UTF-8 name (tmp[0, t)) as a path: '\' and '/' separate, empty and "." parts go, ".." and control bytes escaped */
static size_t clean_path(const char *tmp, size_t t, char *out)
{
    size_t o = 0;
    for (size_t i = 0; i < t;) {
        size_t j = i;
        while (j < t && tmp[j] != '/' && tmp[j] != '\\') ++j;
        size_t len = j - i;
        if (len == 0 || (len == 1 && tmp[i] == '.')) { i = j + 1; continue; }
        if (o) out[o++] = '/';
        if (len == 2 && tmp[i] == '.' && tmp[i + 1] == '.') { memcpy(out + o, "%2E%2E", 6); o += 6; }
        else
            for (size_t k = i; k < j; ++k) {
                unsigned c = (unsigned char)tmp[k];
                if (c < 0x20 || c == 0x7F) o += put_hex(out + o, c);
                else out[o++] = (char)c;
            }
        i = j + 1;
    }
    return o;
}

static size_t put_hash(char *tmp, size_t t, uint64_t h)
{
    char s[17];
    snprintf(s, sizeof s, "%016llx", (unsigned long long)h);
    memcpy(tmp + t, s, 16);
    return t + 16;
}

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

typedef struct item { const char *p; uint32_t n, file; } item;   /* file: NONE for a folder */

static int cmp_item(const void *x, const void *y)
{
    const item *a = x, *b = y;
    uint32_t n = a->n < b->n ? a->n : b->n;
    int c = memcmp(a->p, b->p, n);
    if (c) return c;
    return a->n < b->n ? -1 : a->n > b->n;
}

static int bsa_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    barc a;
    if (bopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    pool P = { 0 };
    htab taken = { 0 }, dups = { 0 };
    /* a name as UTF-8 takes at most 3 bytes per byte (a folder's 255, a file's VG_MAX_PATH), and a path at most 3 per
     * byte of that (control bytes as %XX) */
    size_t tmpn = 3u * (256u + VG_MAX_PATH) + 64;
    char *tmp = malloc(tmpn), *out = malloc(3 * tmpn), *pbuf = malloc(VG_MAX_PATH + 1);
    char **path = calloc(a.nfiles ? a.nfiles : 1, sizeof *path);
    uint32_t *plen = calloc(a.nfiles ? a.nfiles : 1, sizeof *plen);
    item *it = NULL;
    uint64_t nfolders = 0, prefix_h[VG_MAX_PATH / 2 + 2];
    uint32_t prefix_n[VG_MAX_PATH / 2 + 2];
    if (!tmp || !out || !pbuf || !path || !plen || ht_init(&taken) || ht_init(&dups)) { seterr(err, errlen, "bsa: out of memory"); goto done; }
    if (bheads(&a, c, err, errlen) != VG_OK) goto done;
    for (uint32_t i = 0; i < a.nfiles; ++i) {
        const bfile *f = &a.f[i];
        size_t t = 0;
        if (!a.tes3) {
            const bfolder *fo = &a.fo[f->folder];
            if (fo->name_at != NONE) t = to_utf8(a.dir + fo->name_at, fo->name_n, tmp, t);
            else t = put_hash(tmp, t, fo->hash);
            tmp[t++] = '/';
        }
        if (f->name_at != NONE) {
            if (f->name_n > VG_MAX_PATH) { seterr(err, errlen, "bsa: file %u's name is longer than %u bytes", i, VG_MAX_PATH); goto done; }
            t = to_utf8(a.dir + f->name_at, f->name_n, tmp, t);
        } else t = put_hash(tmp, t, f->hash);
        size_t n = clean_path(tmp, t, out);
        if (n == 0) { memcpy(out, "%2E", 3); n = 3; }
        if (n > VG_MAX_PATH) { seterr(err, errlen, "bsa: file %u's path is longer than %u bytes", i, VG_MAX_PATH); goto done; }
        path[i] = pool_alloc(&P, n + 1);
        if (!path[i]) { seterr(err, errlen, "bsa: the paths take too much memory"); goto done; }
        memcpy(path[i], out, n);
        path[i][n] = 0;
        plen[i] = (uint32_t)n;
    }
    /* the folders: every path's parents (its longest first: once one is there, so are its own) */
    for (uint32_t i = 0; i < a.nfiles; ++i) {
        int np = 0;
        uint64_t h = 0xcbf29ce484222325ull;
        for (uint32_t k = 0; k < plen[i]; ++k) {
            if (path[i][k] == '/') { prefix_h[np] = h; prefix_n[np++] = k; }
            h = fnv_step(h, (unsigned char)path[i][k]);
        }
        while (np-- > 0) {
            int added;
            if (!ht_add(&taken, path[i], prefix_n[np], prefix_h[np], 1, &added)) { seterr(err, errlen, "bsa: out of memory"); goto done; }
            if (!added) break;
            if (++nfolders > VG_MAX_MEMBERS) { seterr(err, errlen, "bsa: more than %u folders", VG_MAX_MEMBERS); goto done; }
        }
    }
    /* the files, in record order: a taken path gets ~2, ~3, … */
    for (uint32_t i = 0; i < a.nfiles; ++i) {
        int added;
        uint64_t h = fnv(path[i], plen[i]);
        if (!ht_add(&taken, path[i], plen[i], h, 2, &added)) { seterr(err, errlen, "bsa: out of memory"); goto done; }
        if (added) continue;
        hslot *d = ht_add(&dups, path[i], plen[i], h, 2, &added);
        if (!d) { seterr(err, errlen, "bsa: out of memory"); goto done; }
        for (;;) {
            char suffix[16];
            int sl = snprintf(suffix, sizeof suffix, "~%u", d->v++);
            if (plen[i] + (size_t)sl > VG_MAX_PATH) { seterr(err, errlen, "bsa: a renamed duplicate's path is too long"); goto done; }
            char *p = pool_alloc(&P, plen[i] + (size_t)sl + 1);
            if (!p) { seterr(err, errlen, "bsa: the paths take too much memory"); goto done; }
            memcpy(p, path[i], plen[i]);
            memcpy(p + plen[i], suffix, (size_t)sl + 1);
            uint32_t pn = plen[i] + (uint32_t)sl;
            if (!ht_add(&taken, p, pn, fnv(p, pn), 2, &added)) { seterr(err, errlen, "bsa: out of memory"); goto done; }
            if (added) { path[i] = p; plen[i] = pn; break; }
        }
    }
    if (nfolders + a.nfiles > VG_MAX_MEMBERS) { seterr(err, errlen, "bsa: more than %u members", VG_MAX_MEMBERS); goto done; }
    uint64_t ni = 0;
    it = calloc((size_t)(nfolders + a.nfiles) + 1, sizeof *it);
    if (!it) { seterr(err, errlen, "bsa: out of memory"); goto done; }
    for (size_t i = 0; i < taken.cap; ++i)
        if (taken.t[i].p && taken.t[i].v == 1) { it[ni].p = taken.t[i].p; it[ni].n = taken.t[i].n; it[ni++].file = NONE; }
    for (uint32_t i = 0; i < a.nfiles; ++i) { it[ni].p = path[i]; it[ni].n = plen[i]; it[ni++].file = i; }
    qsort(it, (size_t)ni, sizeof *it, cmp_item);
    for (uint64_t i = 0; i < ni; ++i) {
        vg_member m;
        vg_extent x;
        memset(&m, 0, sizeof m);
        memcpy(pbuf, it[i].p, it[i].n);
        pbuf[it[i].n] = 0;
        m.path = pbuf;
        if (it[i].file == NONE) {
            m.kind = VG_DIR;
        } else {
            const bfile *f = &a.f[it[i].file];
            m.kind = VG_FILE;
            m.where = VG_IN_CONTENT;
            if (f->piece != NONE && a.p[f->piece].content_n) {
                x.at = a.p[f->piece].content_at;
                x.n = a.p[f->piece].content_n;
                m.size = x.n;
                m.nextents = 1;
                m.extents = &x;
            }
        }
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "bsa: listing stopped by its caller"); goto done; }
    }
    rc = VG_OK;
done:
    free(tmp);
    free(out);
    free(pbuf);
    free(path);
    free(plen);
    free(it);
    free(taken.t);
    free(dups.t);
    pool_free(&P);
    bfree(&a);
    return rc;
}

/* ---- LZ4 frames: lz4 r131's LZ4F_compressFrame (lz4x.h: its decisions) ------------------------------------------- */

static int lzset_valid(uint32_t s) { uint32_t lv = s & 31; return lv >= 1 && lv <= 16 && s < (1u << 10); }

static void lzset_prefs(uint32_t s, lz4x_fprefs *p)
{
    p->level = (int)(s & 31);
    p->bsid = 4 + ((s >> 5) & 3);
    p->independent = (s >> 7) & 1;
    p->checksum = (s >> 8) & 1;
    p->content_size = (s >> 9) & 1;   /* LZ4F_compressFrame puts the real size in (none for no bytes) */
}

/* makes the frame of src[0, n) with setting s into *out (grown as needed), with the tables *x (made when NULL); its size,
 * or SIZE_MAX (levels 1 and 2, r131's fast compressor, are never tried, so never in a record) */
static size_t lz_make(lz4x **x, uint32_t s, const unsigned char *src, size_t n, unsigned char **out, size_t *cap)
{
    lz4x_fprefs p;
    lzset_prefs(s, &p);
    size_t b = lz4x_r131_frame_bound(n);
    if (b > *cap) {
        unsigned char *q = realloc(*out, b);
        if (!q) return SIZE_MAX;
        *out = q;
        *cap = b;
    }
    if (!*x && !(*x = lz4x_new())) return SIZE_MAX;
    return lz4x_r131_frame(*x, src, n, &p, *out, *cap);
}

/* lz4 r131's LZ4F_optimalBSID */
static unsigned optimal_bsid(unsigned req, size_t n)
{
    unsigned b = 4;
    size_t mx = 64u << 10;
    while (req > b) {
        if (n <= mx) return b;
        ++b;
        mx <<= 2;
    }
    return req;
}

/* The setting LZ4F_compressFrame would need, at level lv, to make a frame with header h of n decoded bytes; 0 when no
 * setting can (a dictionary id, block checksums, a header it never writes). */
static uint32_t lz_guess(const unsigned char *h, size_t hn, size_t n, unsigned lv)
{
    if (hn < 7) return 0;
    unsigned flg = h[4], bd = h[5], bsid = (bd >> 4) & 7;
    if ((flg >> 6) != 1 || (flg & 0x13) || (bd & 0x8F) || bsid < 4) return 0;
    size_t maxb = (size_t)1 << (8 + 2 * bsid);
    uint32_t s = lv;
    if (n <= maxb) {
        if (!(flg & 0x20)) return 0;                      /* one block: always independent */
        unsigned req = optimal_bsid(7, n) == bsid ? 7 : bsid;
        if (optimal_bsid(req, n) != bsid) return 0;
        s |= (req - 4) << 5;
    } else {
        s |= (bsid - 4) << 5;
        if (flg & 0x20) s |= 1u << 7;
    }
    if (flg & 0x04) s |= 1u << 8;
    if (flg & 0x08) s |= 1u << 9;
    return s;
}

/* decodes the LZ4 frame at src[0, n) into dst (cap bytes); its decoded size, or SIZE_MAX when it does not decode or
 * does not end exactly at n */
static size_t lz_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t cap)
{
    return lz4x_frame_decode(src, n, dst, cap);
}

/* ---- decode ------------------------------------------------------------------------------------------------------- */

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom) return;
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

static int write_zeros(vg_writer *w, uint64_t n)
{
    static const unsigned char z[4096];
    while (n) {
        size_t k = n < sizeof z ? (size_t)n : sizeof z;
        if (w->write(w->ctx, z, k) != VG_OK) return VG_ERR;
        n -= k;
    }
    return VG_OK;
}

/* Inflates the raw deflate stream at [at, at + n) of the container without keeping its bytes: how many bytes it uses,
 * how many it makes, and their Adler-32. 1: a whole stream; 0: none (it does not inflate, does not end within n bytes,
 * or makes more than max). */
static int zpre(const vg_reader *c, uint64_t at, uint64_t n, uint64_t max, uint64_t *used, uint64_t *made, uint32_t *adler,
                unsigned char *ib, unsigned char *ob, size_t bufn)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return 0;
    uint64_t in = 0, out = 0;
    uint32_t ad = (uint32_t)adler32(0, NULL, 0);
    int r = Z_OK;
    while (r == Z_OK) {
        if (z.avail_in == 0) {
            if (in >= n) break;
            size_t k = n - in < bufn ? (size_t)(n - in) : bufn;
            if (rd(c, at + in, ib, k) != VG_OK) break;
            in += k;
            z.next_in = ib;
            z.avail_in = (uInt)k;
        }
        z.next_out = ob;
        z.avail_out = (uInt)bufn;
        r = inflate(&z, Z_NO_FLUSH);
        size_t got = bufn - z.avail_out;
        ad = (uint32_t)adler32(ad, ob, (uInt)got);
        out += got;
        if (out > max) { r = Z_DATA_ERROR; break; }
        if (r == Z_BUF_ERROR && z.avail_in == 0 && in < n) r = Z_OK;
    }
    int ok = r == Z_STREAM_END;
    *used = in - z.avail_in;
    *made = out;
    *adler = ad;
    inflateEnd(&z);
    return ok;
}

typedef struct stats { uint64_t stored, zfam, ztok, lz4, raw; } stats;

/* the index (layout below) of a decode's pieces */
static void put_index(vbuf *b, const barc *a, uint32_t zhdr, uint64_t final_gap, const stats *st)
{
    vb_v(b, a->np);
    vb_v(b, zhdr);
    vb_v(b, final_gap);
    vb_v(b, st->stored); vb_v(b, st->zfam); vb_v(b, st->ztok); vb_v(b, st->lz4); vb_v(b, st->raw);
    for (uint64_t i = 0; i < a->np; ++i) {
        const bpiece *q = &a->p[i];
        vb_v(b, q->flags | q->kind);
        if (q->flags & F_GAP) vb_v(b, q->gap_n);
        if (q->flags & F_EMBX) vb_v(b, q->emb - 1);
        if (q->comp) vb_v(b, q->content_n);
        if (q->flags & F_PAD) vb_v(b, q->pad);
        if (q->kind == K_ZLIB) {
            vb_v(b, q->unit_n);
            if (q->flags & F_TAIL) vb_v(b, q->tail_n);
        }
        if (q->kind == K_LZ4 && (q->flags & F_LZSET)) vb_v(b, q->lzset);
    }
}

typedef struct layout {
    barc a;
    uint64_t container_size, content_size, dir_at, dir_zn, index_at, index_n;
    uint32_t zhdr;
    uint64_t final_gap, final_gap_at;
    stats st;
} layout;

static void free_layout(layout *L) { bfree(&L->a); }

/* where a piece's body parts are in the record, and its embedded name's length; checked against its range */
static uint64_t body_size(const bpiece *q)
{
    uint64_t s = q->gap_n + ((q->flags & F_EMBX) ? q->emb : 0);
    if (q->kind == K_ZLIB) s += ((q->flags & F_ZHDR) ? 2 : 0) + q->unit_n + ((q->flags & F_TAIL) ? q->tail_n : 0);
    if (q->kind == K_RAW) s += q->n - q->emb - 4;
    return s;
}

/* The record's trailer, directory and index, read and checked as an encoder needs them: every piece's kind, sizes and
 * places in the container, the content and the record. */
static int load_layout(const vg_reader *record, uint64_t content_size, layout *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "bsa: the record is not a BSA 1 record"); return VG_ERR;
    }
    L->container_size = rd64(t + 8); L->content_size = rd64(t + 16); L->dir_at = rd64(t + 24); L->dir_zn = rd64(t + 32);
    uint64_t dir_n = rd64(t + 40);
    L->index_at = rd64(t + 48); L->index_n = rd64(t + 56);
    uint64_t rend = record->size - TRAILER;
    if (L->content_size != content_size) { seterr(err, errlen, "bsa: the content is not the size its record says"); return VG_ERR; }
    if (L->dir_at > rend || L->dir_zn > rend - L->dir_at || L->index_at != L->dir_at + L->dir_zn || L->index_n != rend - L->index_at ||
        dir_n < 12 || dir_n > BSA_MAX_DIR || dir_n > L->container_size || L->dir_zn > dir_n + dir_n / 100 + 1024) {
        seterr(err, errlen, "bsa: the record's trailer is not consistent"); return VG_ERR;
    }
    barc *a = &L->a;
    a->size = L->container_size;
    a->dir_n = dir_n;
    unsigned char *z = malloc((size_t)L->dir_zn + 1);
    a->dir = malloc((size_t)dir_n);
    if (!z || !a->dir) { free(z); seterr(err, errlen, "bsa: out of memory"); return VG_ERR; }
    if (rd(record, L->dir_at, z, (size_t)L->dir_zn) != VG_OK) { free(z); seterr(err, errlen, "bsa: the record's directory does not read"); return VG_ERR; }
    uLongf got = (uLongf)dir_n;
    int zr = uncompress(a->dir, &got, z, (uLong)L->dir_zn);
    free(z);
    if (zr != Z_OK || got != dir_n) { seterr(err, errlen, "bsa: the record's directory does not decompress"); return VG_ERR; }
    if (dir_size(a->dir, dir_n < 36 ? dir_n : 36, L->container_size, &a->tes3) != dir_n) { seterr(err, errlen, "bsa: the record's directory is not a BSA's"); return VG_ERR; }
    if (bparse(a, err, errlen) != VG_OK) return VG_ERR;
    unsigned char *b = malloc(L->index_n ? (size_t)L->index_n : 1);
    if (!b || rd(record, L->index_at, b, (size_t)L->index_n) != VG_OK) { free(b); seterr(err, errlen, "bsa: the record's index does not read"); return VG_ERR; }
    size_t i = 0, n = (size_t)L->index_n;
    uint64_t np, zh, st[5];
    int bad = iv(b, n, &i, &np) || iv(b, n, &i, &zh) || iv(b, n, &i, &L->final_gap) || np != a->np || zh > 0xFFFF;
    for (int k = 0; k < 5 && !bad; ++k) bad = iv(b, n, &i, &st[k]);
    if (!bad) { L->zhdr = (uint32_t)zh; L->st.stored = st[0]; L->st.zfam = st[1]; L->st.ztok = st[2]; L->st.lz4 = st[3]; L->st.raw = st[4]; }
    int emb = embedded(a);
    uint64_t pos = a->dir_n, cat = 0, rat = 0, nk[4] = { 0 };
    uint32_t lzset = 0;
    unsigned char nm[256];
    for (uint64_t k = 0; !bad && k < np; ++k) {
        bpiece *q = &a->p[k];
        uint64_t fl, v;
        if (iv(b, n, &i, &fl) || fl > F_ALL) { bad = 1; break; }
        q->kind = fl & 3;
        q->flags = (uint32_t)(fl & ~3u);
        nk[q->kind]++;
        if ((q->kind == K_STORED) != !q->comp) { bad = 1; break; }
        if (q->flags & F_GAP) { if (iv(b, n, &i, &q->gap_n) || q->gap_n == 0) { bad = 1; break; } }
        if (q->at < pos || q->at - pos != q->gap_n) { bad = 1; break; }
        q->emb = 0;
        if (q->flags & F_EMBX) {
            if (!emb || iv(b, n, &i, &v) || v > 255) { bad = 1; break; }
            q->emb = (uint32_t)v + 1;
        } else if (emb) {
            int dn = derived_name(a, q, nm);
            if (dn < 0) { bad = 1; break; }
            q->emb = (uint32_t)dn + 1;
        }
        if (q->emb > q->n) { bad = 1; break; }
        if (q->comp) {
            if (q->n - q->emb < 4 || iv(b, n, &i, &q->content_n) || q->content_n > 0xFFFFFFFFu) { bad = 1; break; }
        } else q->content_n = q->n - q->emb;
        q->pad = 0;
        if (q->flags & F_PAD) { if (!q->comp || iv(b, n, &i, &q->pad) || q->pad == 0 || q->pad > q->content_n) { bad = 1; break; } }
        q->unit_n = q->tail_n = 0;
        if (q->kind == K_ZLIB) {
            if (iv(b, n, &i, &q->unit_n) || q->unit_n == 0) { bad = 1; break; }
            if (q->flags & F_TAIL) { if (iv(b, n, &i, &q->tail_n)) { bad = 1; break; } }
            else q->tail_n = 4;
            /* the stream: at least one byte between the header and what follows it */
            if (q->n - q->emb - 4 < 2 + q->tail_n + 1) { bad = 1; break; }
        } else if (q->flags & (F_TAIL | (q->kind == K_LZ4 ? 0 : F_ZHDR))) { bad = 1; break; }
        if (q->kind == K_LZ4) {
            if (q->flags & F_LZSET) { if (iv(b, n, &i, &v) || !lzset_valid((uint32_t)v)) { bad = 1; break; } lzset = (uint32_t)v; }
            else if (!lzset) { bad = 1; break; }
            q->lzset = lzset;
            if (q->content_n - q->pad > BSA_LZ4_MAX) { bad = 1; break; }
        }
        q->content_at = cat;
        if (q->content_n > L->content_size - cat) { bad = 1; break; }
        cat += q->content_n;
        q->body_at = rat;
        uint64_t bs = body_size(q);
        if (bs > L->dir_at - rat) { bad = 1; break; }
        rat += bs;
        pos = q->at + q->n;
    }
    free(b);
    if (bad || i != n || cat != L->content_size || pos > L->container_size || L->container_size - pos != L->final_gap ||
        L->final_gap != L->dir_at - rat || nk[K_STORED] != L->st.stored || nk[K_ZLIB] != L->st.zfam + L->st.ztok ||
        nk[K_LZ4] != L->st.lz4 || nk[K_RAW] != L->st.raw || (nk[K_LZ4] && a->version != 105) || (nk[K_ZLIB] && (a->tes3 || a->version == 105))) {
        seterr(err, errlen, "bsa: the record's index is not consistent"); return VG_ERR;
    }
    L->final_gap_at = rat;
    a->content_size = cat;
    return VG_OK;
}

typedef struct memspan { const unsigned char *p; uint64_t at, n; } memspan;
static int memspan_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const memspan *m = ctx;
    if (at < m->at || at - m->at > m->n || n > m->n - (at - m->at)) return VG_ERR;
    memcpy(buf, m->p + (at - m->at), n);
    return VG_OK;
}

static int bsa_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    barc a;
    if (bopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    counted cc = { content_out, 0 }, rc_ = { record_out, 0 };
    vg_writer content_w = { &cc, counted_write }, record_w = { &rc_, counted_write };
    vg_writer *content = &content_w, *record = &record_w;
    int rc = VG_ERR, emb = 0;
    size_t bufn = 1u << 20;
    unsigned char *buf = malloc(bufn), *ob = malloc(bufn), *src = NULL, *dst = NULL, *mine = NULL;
    size_t src_cap = 0, dst_cap = 0, mine_cap = 0;
    lz4x *lzx = NULL;
    vgz_search *zs = vgz_search_new();
    vbuf ix = { 0 }, tail = { 0 };
    unsigned char *dz = NULL;
    layout back;
    memset(&back, 0, sizeof back);
    stats st = { 0 };
    uint32_t zhdr = 0x789C, lzset = 0, lz_last = 0;
    int have_zhdr = 0;
    unsigned lz_fails = 0, lz_wins = 0;
    if (!buf || !ob || !zs) { seterr(err, errlen, "bsa: out of memory"); goto done; }
    if (bheads(&a, c, err, errlen) != VG_OK) goto done;
    emb = embedded(&a);
    /* the usual zlib header: the first compressed piece's */
    if (!a.tes3 && a.version != 105)
        for (uint64_t i = 0; i < a.np && !have_zhdr; ++i) {
            bpiece *q = &a.p[i];
            unsigned char h2[2];
            if (q->comp && q->n - q->emb >= 6 && rd(c, q->at + q->emb + 4, h2, 2) == VG_OK) { zhdr = (uint32_t)h2[0] << 8 | h2[1]; have_zhdr = 1; }
        }
    uint64_t pos = a.dir_n;
    for (uint64_t i = 0; i < a.np; ++i) {
        bpiece *q = &a.p[i];
        q->flags = 0;
        q->body_at = rc_.n;
        q->gap_n = q->at - pos;
        if (q->gap_n) {
            q->flags |= F_GAP;
            if (copy_range(c, pos, q->gap_n, record, buf, bufn) != VG_OK) { seterr(err, errlen, "bsa: the record cannot be written"); goto done; }
        }
        if (emb) {
            unsigned char nm[256], dn[256];
            if (rd(c, q->at, nm, q->emb) != VG_OK) { seterr(err, errlen, "bsa: the data at byte %llu does not read", (unsigned long long)q->at); goto done; }
            int L = derived_name(&a, q, dn);
            if (L < 0 || (uint32_t)L + 1 != q->emb || memcmp(nm + 1, dn, (size_t)L) != 0) {
                q->flags |= F_EMBX;
                if (record->write(record->ctx, nm, q->emb) != VG_OK) { seterr(err, errlen, "bsa: the record cannot be written"); goto done; }
            }
        }
        uint64_t pat = q->at + q->emb, pn = q->n - q->emb;
        if (!q->comp) {
            q->kind = K_STORED;
            st.stored++;
            if (copy_range(c, pat, pn, content, buf, bufn) != VG_OK) { seterr(err, errlen, "bsa: the content cannot be written"); goto done; }
            pos = q->at + q->n;
            continue;
        }
        uint64_t dat = pat + 4, dn = pn - 4, made = 0;
        int done_piece = 0;
        if (a.version == 105) {
            /* LZ4: decode, then make the frame again */
            if (q->content_n > src_cap) {
                unsigned char *s2 = realloc(src, (size_t)q->content_n + 1);
                if (!s2) { seterr(err, errlen, "bsa: out of memory (a piece of %llu bytes)", (unsigned long long)q->content_n); goto done; }
                src = s2; src_cap = (size_t)q->content_n;
            }
            if (dn > mine_cap) {
                unsigned char *m2 = realloc(mine, (size_t)dn);
                if (!m2) { seterr(err, errlen, "bsa: out of memory (a piece of %llu bytes)", (unsigned long long)dn); goto done; }
                mine = m2; mine_cap = (size_t)dn;
            }
            if (rd(c, dat, mine, (size_t)dn) != VG_OK) { seterr(err, errlen, "bsa: the data at byte %llu does not read", (unsigned long long)dat); goto done; }
            size_t d = dn ? lz_decode(mine, (size_t)dn, src, (size_t)q->content_n) : 0;
            if (d == SIZE_MAX) {
                seterr(err, errlen, "bsa: the LZ4 frame at byte %llu does not decode to at most its stated %llu bytes", (unsigned long long)dat, (unsigned long long)q->content_n);
                goto done;
            }
            made = d;
            q->kind = K_RAW;
            if (dn && d <= BSA_LZ4_MAX && !(lz_fails >= 16 && !lz_wins)) {
                uint32_t cand[3];
                int nc = 0;
                if (lz_last) cand[nc++] = lz_guess(mine, (size_t)dn, d, lz_last & 31);
                cand[nc++] = lz_guess(mine, (size_t)dn, d, 16);
                cand[nc++] = lz_guess(mine, (size_t)dn, d, 9);
                for (int k = 0; k < nc; ++k) {
                    if (!cand[k]) continue;
                    int seen = 0;
                    for (int j = 0; j < k; ++j) seen |= cand[j] == cand[k];
                    if (seen) continue;
                    size_t r = lz_make(&lzx, cand[k], src, d, &dst, &dst_cap);
                    if (r == (size_t)dn && memcmp(dst, mine, r) == 0) { q->kind = K_LZ4; q->lzset = cand[k]; break; }
                }
                if (q->kind == K_LZ4) { lz_wins++; lz_last = q->lzset; } else lz_fails++;
            }
            if (q->kind == K_LZ4) {
                st.lz4++;
                if (q->lzset != lzset) { q->flags |= F_LZSET; lzset = q->lzset; }
            } else {
                st.raw++;
                if (record->write(record->ctx, mine, (size_t)dn) != VG_OK) { seterr(err, errlen, "bsa: the record cannot be written"); goto done; }
            }
            if (d && content->write(content->ctx, src, d) != VG_OK) { seterr(err, errlen, "bsa: the content cannot be written"); goto done; }
            done_piece = 1;
        } else {
            /* zlib: the header, the deflate stream as a unit, then what follows it */
            unsigned char h2[2];
            uint64_t used = 0;
            uint32_t ad = 0;
            int ok = dn >= 3 && rd(c, dat, h2, 2) == VG_OK && (h2[0] & 0x0F) == 8 && (h2[0] >> 4) <= 7 && !(h2[1] & 0x20) &&
                     ((unsigned)h2[0] << 8 | h2[1]) % 31 == 0 && zpre(c, dat + 2, dn - 2, q->content_n, &used, &made, &ad, buf, ob, bufn);
            if (ok) {
                uint32_t hv = (uint32_t)h2[0] << 8 | h2[1];
                if (hv != zhdr) {
                    q->flags |= F_ZHDR;
                    if (record->write(record->ctx, h2, 2) != VG_OK) { seterr(err, errlen, "bsa: the record cannot be written"); goto done; }
                }
                uint64_t rec_at = rc_.n;
                vgu_decode_args ua = { c, dat + 2, used, made, NULL, 0, content, record, rec_at, NULL, NULL, zs, NULL, NULL };
                vgu_decode_result res;
                char why[512];
                if (vgu_decode(&ua, &res, why, sizeof why) != VG_OK) {
                    seterr(err, errlen, "bsa: the stream at byte %llu: %s", (unsigned long long)(dat + 2), why); goto done;
                }
                if (res.used != used || res.produced != made || res.record_end != rc_.n) {
                    seterr(err, errlen, "bsa: the stream at byte %llu does not read the same twice", (unsigned long long)(dat + 2)); goto done;
                }
                q->kind = K_ZLIB;
                q->unit_n = res.record_end - rec_at;
                if (res.kind == VGU_FAMILY) st.zfam++; else st.ztok++;
                uint64_t tat = dat + 2 + used;
                q->tail_n = dn - 2 - used;
                unsigned char tb[4];
                int implied = q->tail_n == 4 && rd(c, tat, tb, 4) == VG_OK &&
                              ((uint32_t)tb[0] << 24 | (uint32_t)tb[1] << 16 | (uint32_t)tb[2] << 8 | tb[3]) == ad;
                if (!implied) {
                    q->flags |= F_TAIL;
                    if (copy_range(c, tat, q->tail_n, record, buf, bufn) != VG_OK) { seterr(err, errlen, "bsa: the record cannot be written"); goto done; }
                }
                done_piece = 1;
            } else if (q->content_n == 0) {
                /* no stream that decodes, and nothing stated: the bytes stay as they are */
                q->kind = K_RAW;
                st.raw++;
                made = 0;
                if (copy_range(c, dat, dn, record, buf, bufn) != VG_OK) { seterr(err, errlen, "bsa: the record cannot be written"); goto done; }
                done_piece = 1;
            } else {
                seterr(err, errlen, "bsa: the zlib stream at byte %llu does not decode to at most its stated %llu bytes", (unsigned long long)dat, (unsigned long long)q->content_n);
                goto done;
            }
        }
        if (!done_piece) { seterr(err, errlen, "bsa: internal error"); goto done; }
        q->pad = q->content_n - made;
        if (q->pad) {
            q->flags |= F_PAD;
            if (write_zeros(content, q->pad) != VG_OK) { seterr(err, errlen, "bsa: the content cannot be written"); goto done; }
        }
        if (rc_.n - q->body_at != body_size(q)) { seterr(err, errlen, "bsa: internal error: piece %llu's body", (unsigned long long)i); goto done; }
        pos = q->at + q->n;
    }
    if (cc.n != a.content_size) { seterr(err, errlen, "bsa: decode wrote %llu content bytes, the headers state %llu", (unsigned long long)cc.n, (unsigned long long)a.content_size); goto done; }
    uint64_t final_gap = a.size - pos;
    if (copy_range(c, pos, final_gap, record, buf, bufn) != VG_OK) { seterr(err, errlen, "bsa: the record cannot be written"); goto done; }
    /* the directory, compressed (and decompressed again here: it must give the same bytes) */
    uint64_t dir_at = rc_.n;
    uLongf zn = compressBound((uLong)a.dir_n);
    dz = malloc((size_t)zn);
    if (!dz || compress2(dz, &zn, a.dir, (uLong)a.dir_n, 9) != Z_OK) { seterr(err, errlen, "bsa: the directory does not compress"); goto done; }
    if (record->write(record->ctx, dz, (size_t)zn) != VG_OK) { seterr(err, errlen, "bsa: the record cannot be written"); goto done; }
    uint64_t index_at = rc_.n;
    put_index(&ix, &a, zhdr, final_gap, &st);
    if (ix.oom) { seterr(err, errlen, "bsa: out of memory"); goto done; }
    unsigned char t[TRAILER];
    memcpy(t, MAGIC, 8);
    wr64(t + 8, a.size); wr64(t + 16, a.content_size); wr64(t + 24, dir_at); wr64(t + 32, zn); wr64(t + 40, a.dir_n);
    wr64(t + 48, index_at); wr64(t + 56, ix.n);
    /* the trailer, directory and index read back as an encoder reads them must give this layout */
    vb_put(&tail, dz, (size_t)zn);
    vb_put(&tail, ix.p, ix.n);
    vb_put(&tail, t, TRAILER);
    if (tail.oom) { seterr(err, errlen, "bsa: out of memory"); goto done; }
    {
        memspan ms = { tail.p, dir_at, tail.n };
        vg_reader back_r = { &ms, dir_at + tail.n, memspan_read };
        if (load_layout(&back_r, a.content_size, &back, err, errlen) != VG_OK) goto done;
        if (back.a.np != a.np || back.a.dir_n != a.dir_n || memcmp(back.a.dir, a.dir, (size_t)a.dir_n) != 0) { seterr(err, errlen, "bsa: the record's layout does not read back as written"); goto done; }
        for (uint64_t i = 0; i < a.np; ++i) {
            const bpiece *x = &a.p[i], *y = &back.a.p[i];
            if (x->at != y->at || x->n != y->n || x->kind != y->kind || x->flags != y->flags || x->emb != y->emb ||
                x->content_at != y->content_at || x->content_n != y->content_n || x->pad != y->pad || x->body_at != y->body_at ||
                (x->kind == K_ZLIB && (x->unit_n != y->unit_n || x->tail_n != y->tail_n)) || (x->kind == K_LZ4 && x->lzset != y->lzset)) {
                seterr(err, errlen, "bsa: piece %llu does not read back as written", (unsigned long long)i); goto done;
            }
        }
    }
    if (record->write(record->ctx, tail.p + zn, tail.n - (size_t)zn) != VG_OK) { seterr(err, errlen, "bsa: the record cannot be written"); goto done; }
    rc = VG_OK;
done:
    free(buf);
    free(ob);
    free(src);
    free(dst);
    lz4x_free(lzx);
    free(mine);
    free(dz);
    free(ix.p);
    free(tail.p);
    free_layout(&back);
    vgz_search_free(zs);
    bfree(&a);
    return rc;
}

/* ---- encode ------------------------------------------------------------------------------------------------------- */

static uint64_t bsa_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "bsa: the record is not a BSA 1 record"); return UINT64_MAX;
    }
    if (rd64(t + 16) != content->size) { seterr(err, errlen, "bsa: the content is not the size its record says"); return UINT64_MAX; }
    return rd64(t + 8);
}

typedef struct benc {
    layout L;
    const vg_reader *content, *record;
    vgu_cursor *cur;
    uint64_t cur_piece;            /* the piece the unit cursor is open on, or UINT64_MAX */
    unsigned char *lz_src, *lz_out;
    size_t lz_src_cap, lz_out_cap, lz_n;
    lz4x *lzx;                     /* the LZ4 encoder's tables */
    uint64_t lz_piece;             /* the piece whose frame lz_out holds, or UINT64_MAX */
    uint64_t ad_piece;             /* the piece whose Adler-32 ad is, or UINT64_MAX */
    uint32_t ad;
    unsigned char name[256];
    uint64_t name_piece;           /* the piece whose derived name `name` holds, or UINT64_MAX */
} benc;

static void bsa_encoder_close(void *h)
{
    benc *e = h;
    if (!e) return;
    free_layout(&e->L);
    vgu_cursor_free(e->cur);
    free(e->lz_src);
    free(e->lz_out);
    lz4x_free(e->lzx);
    free(e);
}

static void *bsa_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    benc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "bsa: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->cur_piece = e->lz_piece = e->ad_piece = e->name_piece = UINT64_MAX;
    if (load_layout(record, content->size, &e->L, err, errlen) != VG_OK) { bsa_encoder_close(e); return NULL; }
    e->cur = vgu_cursor_new();
    if (!e->cur) { bsa_encoder_close(e); seterr(err, errlen, "bsa: out of memory"); return NULL; }
    /* every unit's checks now (a family unit's zlib among them): a record this build cannot make is refused here */
    for (uint64_t i = 0; i < e->L.a.np; ++i) {
        const bpiece *q = &e->L.a.p[i];
        if (q->kind != K_ZLIB) continue;
        uint64_t u = q->body_at + q->gap_n + ((q->flags & F_EMBX) ? q->emb : 0) + ((q->flags & F_ZHDR) ? 2 : 0);
        char why[512];
        if (vgu_check(e->cur, record, u, u + q->unit_n, why, sizeof why) != VG_OK) {
            seterr(err, errlen, "bsa: the stream at byte %llu: %s", (unsigned long long)q->at, why);
            bsa_encoder_close(e);
            return NULL;
        }
    }
    return e;
}

/* bytes of a record body part */
static int from_record(benc *e, uint64_t at, void *buf, size_t k, char *err, size_t errlen)
{
    if (rd(e->record, at, buf, k) != VG_OK) { seterr(err, errlen, "bsa: the record does not read"); return VG_ERR; }
    return VG_OK;
}

/* Up to k bytes of piece q (index i) from offset off of its range; how many in *got. */
static int piece_read(benc *e, uint64_t i, uint64_t off, unsigned char *o, size_t k, size_t *got, char *err, size_t errlen)
{
    const bpiece *q = &e->L.a.p[i];
    uint64_t b = q->body_at + q->gap_n;       /* the body's next part */
    /* the embedded name */
    if (off < q->emb) {
        size_t m = q->emb - off < k ? (size_t)(q->emb - off) : k;
        if (q->flags & F_EMBX) { if (from_record(e, b + off, o, m, err, errlen) != VG_OK) return VG_ERR; }
        else {
            if (e->name_piece != i) {
                int L = derived_name(&e->L.a, q, e->name + 1);
                if (L < 0 || (uint32_t)L + 1 != q->emb) { seterr(err, errlen, "bsa: piece %llu's name is not the directory's", (unsigned long long)i); return VG_ERR; }
                e->name[0] = (unsigned char)L;
                e->name_piece = i;
            }
            memcpy(o, e->name + off, m);
        }
        *got = m;
        return VG_OK;
    }
    if (q->flags & F_EMBX) b += q->emb;
    off -= q->emb;
    uint64_t pn = q->n - q->emb;
    if (q->kind == K_STORED) {
        size_t m = pn - off < k ? (size_t)(pn - off) : k;
        if (rd(e->content, q->content_at + off, o, m) != VG_OK) { seterr(err, errlen, "bsa: the content does not read"); return VG_ERR; }
        *got = m;
        return VG_OK;
    }
    if (off < 4) {
        unsigned char s[4];
        wr32(s, (uint32_t)q->content_n);
        size_t m = 4 - off < k ? (size_t)(4 - off) : k;
        memcpy(o, s + off, m);
        *got = m;
        return VG_OK;
    }
    off -= 4;
    uint64_t dn = pn - 4, dec = q->content_n - q->pad;
    size_t m = dn - off < k ? (size_t)(dn - off) : k;
    *got = m;
    if (q->kind == K_RAW) return from_record(e, b + off, o, m, err, errlen);
    if (q->kind == K_LZ4) {
        if (e->lz_piece != i) {
            e->lz_piece = UINT64_MAX;
            if (dec > e->lz_src_cap) {
                unsigned char *s2 = realloc(e->lz_src, (size_t)dec);
                if (!s2) { seterr(err, errlen, "bsa: out of memory"); return VG_ERR; }
                e->lz_src = s2;
                e->lz_src_cap = (size_t)dec;
            }
            if (rd(e->content, q->content_at, e->lz_src, (size_t)dec) != VG_OK) { seterr(err, errlen, "bsa: the content does not read"); return VG_ERR; }
            size_t r = lz_make(&e->lzx, q->lzset, e->lz_src, (size_t)dec, &e->lz_out, &e->lz_out_cap);
            if (r != dn) { seterr(err, errlen, "bsa: piece %llu's LZ4 frame is not made again at its size", (unsigned long long)i); return VG_ERR; }
            e->lz_n = r;
            e->lz_piece = i;
        }
        memcpy(o, e->lz_out + off, m);
        return VG_OK;
    }
    /* zlib: header, stream, tail */
    uint64_t used = dn - 2 - q->tail_n;
    if (off < 2) {
        unsigned char h2[2];
        if (q->flags & F_ZHDR) { if (from_record(e, b, h2, 2, err, errlen) != VG_OK) return VG_ERR; }
        else { h2[0] = (unsigned char)(e->L.zhdr >> 8); h2[1] = (unsigned char)e->L.zhdr; }
        m = 2 - off < k ? (size_t)(2 - off) : k;
        memcpy(o, h2 + off, m);
        *got = m;
        return VG_OK;
    }
    off -= 2;
    uint64_t ub = b + ((q->flags & F_ZHDR) ? 2 : 0);
    if (off < used) {
        m = used - off < k ? (size_t)(used - off) : k;
        *got = m;
        if (e->cur_piece != i) {
            vgu_unit u = { ub, ub + q->unit_n, q->content_at, dec, 0, used, used, NULL, 0 };
            e->cur_piece = UINT64_MAX;
            if (vgu_cursor_open(e->cur, e->content, e->record, &u, err, errlen) != VG_OK) return VG_ERR;
            e->cur_piece = i;
        }
        if (vgu_cursor_read(e->cur, off, o, m, err, errlen) != VG_OK) { e->cur_piece = UINT64_MAX; return VG_ERR; }
        return VG_OK;
    }
    off -= used;
    m = q->tail_n - off < k ? (size_t)(q->tail_n - off) : k;
    *got = m;
    if (q->flags & F_TAIL) return from_record(e, ub + q->unit_n + off, o, m, err, errlen);
    if (e->ad_piece != i) {
        uint32_t ad = (uint32_t)adler32(0, NULL, 0);
        unsigned char tmp[65536];
        for (uint64_t p = 0; p < dec;) {
            size_t c = dec - p < sizeof tmp ? (size_t)(dec - p) : sizeof tmp;
            if (rd(e->content, q->content_at + p, tmp, c) != VG_OK) { seterr(err, errlen, "bsa: the content does not read"); return VG_ERR; }
            ad = (uint32_t)adler32(ad, tmp, (uInt)c);
            p += c;
        }
        e->ad = ad;
        e->ad_piece = i;
    }
    unsigned char t4[4] = { (unsigned char)(e->ad >> 24), (unsigned char)(e->ad >> 16), (unsigned char)(e->ad >> 8), (unsigned char)e->ad };
    memcpy(o, t4 + off, m);
    return VG_OK;
}

static int bsa_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    benc *e = h;
    const layout *L = &e->L;
    const barc *a = &L->a;
    unsigned char *o = buf;
    if (at > L->container_size || n > L->container_size - at) { seterr(err, errlen, "bsa: read past the archive's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at < a->dir_n) {
            k = a->dir_n - at < n ? (size_t)(a->dir_n - at) : n;
            memcpy(o, a->dir + at, k);
        } else {
            /* the first piece that ends after `at` */
            uint64_t lo = 0, hi = a->np;
            while (lo < hi) {
                uint64_t mid = (lo + hi) / 2;
                if (a->p[mid].at + a->p[mid].n <= at) lo = mid + 1; else hi = mid;
            }
            const bpiece *q = lo < a->np ? &a->p[lo] : NULL;
            if (!q) {
                uint64_t gs = L->container_size - L->final_gap;
                k = L->container_size - at < n ? (size_t)(L->container_size - at) : n;
                if (from_record(e, L->final_gap_at + (at - gs), o, k, err, errlen) != VG_OK) return VG_ERR;
            } else if (at < q->at) {
                uint64_t gs = q->at - q->gap_n;
                k = q->at - at < n ? (size_t)(q->at - at) : n;
                if (from_record(e, q->body_at + (at - gs), o, k, err, errlen) != VG_OK) return VG_ERR;
            } else {
                if (piece_read(e, lo, at - q->at, o, n, &k, err, errlen) != VG_OK) return VG_ERR;
            }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t bsa_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_bsa = {
    VG_PLUGIN_ABI, "BSA", 1,
    "Bethesda archive: TES4 BSA 103/104/105 (zlib and LZ4 members made again: the zlib family, lz4 r131 frames) and TES3 BSA",
    bsa_recognise, bsa_list, bsa_decode, bsa_encoded_size, bsa_encoder_open, bsa_encode, bsa_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bsa_record_kept
};

/* ---- record_kept (vgplugin.h): a zlib piece's deflate unit is kept unless it is a family unit (deflate.h); a RAW piece's
 * compressed bytes are kept; LZ4 pieces (lz4 r131's frame from preferences) and stored pieces are exact; gaps, kept names,
 * zlib headers, the bytes after a stream, the directory and the index are layout ---- */
static uint64_t bsa_record_kept(const vg_reader *record)
{
    char err[160];
    unsigned char t[TRAILER];
    layout L;
    memset(&L, 0, sizeof L);
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK) return UINT64_MAX;
    if (load_layout(record, rd64(t + 16), &L, err, sizeof err) != VG_OK) { free_layout(&L); return UINT64_MAX; }
    uint64_t kept = 0;
    for (uint64_t i = 0; i < L.a.np && kept != UINT64_MAX; ++i) {
        const bpiece *q = &L.a.p[i];
        if (q->kind == K_RAW) kept += q->n - q->emb - 4;
        else if (q->kind == K_ZLIB) {
            uint64_t at = q->body_at + q->gap_n + ((q->flags & F_EMBX) ? q->emb : 0) + ((q->flags & F_ZHDR) ? 2 : 0);
            uint64_t u = vgu_record_kept(record, at, q->unit_n);
            kept = u == UINT64_MAX ? UINT64_MAX : kept + u;
        }
    }
    free_layout(&L);
    return kept;
}
