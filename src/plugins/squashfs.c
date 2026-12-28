/* squashfs.c - the SQUASHFS format plugin, version 1 (vgplugin.h): SquashFS 4.0 file system images, bare (".squashfs",
 * ".sqfs", a snap) or after an ELF program (an APPIMAGE: the AppImage runtime, then the image), with gzip compression
 * (what mksquashfs makes unless told otherwise). Over the shared engine (vgseg.h): every compressed block is a zlib
 * stream (the zlib family, or its tokens), every uncompressed one stored. It reads no side inputs.
 *
 * THE FORMAT (little-endian; every offset in the superblock is from the image's first byte). A 96-byte SUPERBLOCK: the
 * magic "hsqs", the inode count, the build time, the block size (4 KiB to 1 MiB, a power of two) and its log, the
 * fragment count, the compressor (1 gzip, 2 lzma, 3 lzo, 4 xz, 5 lz4, 6 zstd), flags, the id count, the version (4.0),
 * the root inode's reference, the image's length (bytes_used) and where the id, xattr id, inode, directory, fragment and
 * export tables are (0xFFFF...FF: none). With flag 0x400 the compressor's options follow it as a metadata block. Then
 * the DATA: each file's blocks back to back (a block's size in its inode's list: bit 24 set means stored, 0 means a
 * hole of zeros, a SPARSE block) and the FRAGMENT blocks, each holding the tails of several files packed together.
 * Then the tables, made of METADATA blocks (a 2-byte header: bit 15 set means stored, the rest the payload's size,
 * then at most 8 KiB decoded): the inode table and the directory table (inodes and directories are named by a
 * reference, a metadata block's place from its table's start times 65536 plus an offset in its decoded bytes), then
 * the fragment, export, id and xattr tables, each its metadata blocks and an index of where they are (64 bits each).
 * mksquashfs pads the image to a multiple of 4 KiB after bytes_used.
 *
 * An APPIMAGE (type 2: "AI" 2 at the ELF header's byte 8; any ELF whose end is a SquashFS) is the runtime, an ELF
 * program, then the image where the ELF ends: after its section header table or its last section, the later (the
 * runtime's own rule). The runtime's bytes are kept as they are.
 *
 * PIECES. Every metadata block's payload (zlib or stored; its decoded size read by inflating it), every file's data
 * blocks (a block decodes to the block size, a file's last to what is left when it has no fragment) and every
 * fragment block a file's tail lies in (it decodes to the end of the last tail in it). Everything else is GAP, kept in
 * the record as it is: the runtime, the superblock, the compressor's options, the metadata headers, the tables'
 * indexes, the padding. A sparse block's zeros come from the content too: when the image has one, the last compressed
 * piece (in the order they are found: the lookup tables' blocks, the inode and directory tables', the files' blocks,
 * the fragments) is stated as decoding to a block size more than it does, and the engine follows its bytes with that
 * many zeros (vgseg.h's padded pieces); a hole is an extent of them. (An image with holes and no compressed block at
 * all is refused: nothing gives the zeros.)
 *
 * MEMBERS: every folder, file and link reached from the root, by path (names as bytes: valid UTF-8 kept, a control
 * byte, '\' or 0x7F as %XX; in a name that is not UTF-8 every byte from 0x80 as %XX too; "." and ".." as %2E). A file
 * is its blocks' decoded bytes (one extent, holes their own), then its tail in its fragment's decoded bytes. Hard links
 * are each a member of the same bytes. A link is listed when its target is relative, UTF-8 and has no control byte or
 * '\'. Devices, fifos and sockets are no members. List inflates the metadata, never a data or fragment block.
 *
 * Decode refuses an image any of whose coded pieces did not decode (the engine's RAW): its members would not be its
 * files. Refused (with why): another version than 4.0 (3.x and the big-endian "sqsh"), any compressor but gzip (named,
 * with what the engine lacks to make its blocks again: comp_why).
 *
 * Bounds: the decoded metadata at most SQ_META_MAX bytes; folders at most SQ_DEPTH deep; at most VG_MAX_MEMBERS members
 * and VG_MAX_EXTENTS pieces.
 */
#include "vgsegplug.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'S', 'Q', 'F', 'S', '1', 0 };
#define WHO "squashfs"
#define SQ_META_MAX (512u << 20)
#define SQ_META_BLOCK 8192u
#define SQ_DEPTH 256
#define SQ_NONE 0xFFFFFFFFFFFFFFFFull
#define SQ_NOFRAG 0xFFFFFFFFu
#define SQ_STORED_BIT (1u << 24)
#define ELF_SH_MAX 65535u

static inline uint16_t le16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }

/* ---- where the image starts -------------------------------------------------------------------------------------- */

/* the end of an ELF (its section header table or its last section, the later) whose header is h[0, 64); 0: not one */
static uint64_t elf_end(const vg_reader *c, const unsigned char *h)
{
    if (memcmp(h, "\x7f" "ELF", 4) != 0 || h[5] != 1 || (h[4] != 1 && h[4] != 2)) return 0;   /* little-endian only */
    int b64 = h[4] == 2;
    uint64_t shoff = b64 ? le64(h + 0x28) : le32(h + 0x20);
    unsigned she = b64 ? le16(h + 0x3A) : le16(h + 0x2E), shn = b64 ? le16(h + 0x3C) : le16(h + 0x30);
    if (!shoff || !shn || she < (b64 ? 64u : 40u) || shoff > c->size || (uint64_t)she * shn > c->size - shoff) return 0;
    uint64_t end = shoff + (uint64_t)she * shn;
    unsigned char sh[64];
    for (unsigned i = 0; i < shn && i < ELF_SH_MAX; ++i) {
        if (rd(c, shoff + (uint64_t)i * she, sh, b64 ? 64 : 40) != VG_OK) return 0;
        uint32_t type = le32(sh + 4);
        uint64_t off = b64 ? le64(sh + 0x18) : le32(sh + 0x10), sz = b64 ? le64(sh + 0x20) : le32(sh + 0x14);
        if (type == 8 /* SHT_NOBITS */ || off > c->size || sz > c->size - off) continue;
        if (off + sz > end) end = off + sz;
    }
    return end;
}

/* the image's first byte into *start: 0 for a bare image ("hsqs", or a big-endian "sqsh" list then refuses), the runtime's
 * end for an AppImage. 1: an image; 0: none */
static int find_start(const vg_reader *c, uint64_t *start)
{
    unsigned char h[64], m[4];
    if (c->size < 96 || rd(c, 0, h, 64) != VG_OK) return 0;
    if (memcmp(h, "hsqs", 4) == 0 || memcmp(h, "sqsh", 4) == 0) { *start = 0; return 1; }
    uint64_t e = elf_end(c, h);
    if (!e || e > c->size || c->size - e < 96 || rd(c, e, m, 4) != VG_OK || memcmp(m, "hsqs", 4) != 0) return 0;
    *start = e;
    return 1;
}

/* ---- the parse --------------------------------------------------------------------------------------------------- */

typedef struct mblk { uint64_t rel, dec; } mblk;          /* a metadata block: its place from its table's start -> decoded */
typedef struct mtab { unsigned char *d; size_t n, cap; mblk *b; size_t nb, capb; } mtab;
enum { PX_PIECE = 0, PX_FRAG = 1, PX_ZERO = 2 };
typedef struct pext { uint32_t kind; size_t i; uint64_t off, n; } pext;   /* a file's bytes: of a piece, a fragment or the zeros */
typedef struct smem { char *path; char *link; uint32_t kind; uint64_t size; size_t x0, nx; } smem;

typedef struct sq {
    const vg_reader *c;
    uint64_t S, used;                  /* the image's start in the container, its length */
    uint32_t inodes, bs, nfrag, ids;
    uint16_t comp, flags;
    uint64_t root, id_t, xattr_t, ino_t, dir_t, frag_t, exp_t;
    vgs_piece *p;
    size_t np, capp;
    mtab ino, dir, frag;
    uint64_t meta_total;
    size_t last_z;                     /* the piece whose decoded bytes the holes' zeros follow */
    int need_zero;
    uint64_t zero_off;
    uint64_t *frag_need;               /* per fragment: the end of the last tail in it */
    size_t *frag_piece;
    int members;                       /* collect members (list) or only pieces (decode) */
    smem *m;
    size_t nm, capm;
    pext *x;
    size_t nx, capx;
    int oom;
    char *err;
    size_t errlen;
} sq;

static void *grow(void *p, size_t *cap, size_t need, size_t sz, int *oom)
{
    if (need <= *cap) return p;
    size_t c = *cap ? *cap : 64;
    while (c < need) c *= 2;
    void *q = realloc(p, c * sz);
    if (!q) { *oom = 1; return NULL; }
    *cap = c;
    return q;
}

static size_t add_piece(sq *s, uint64_t at, uint64_t n, uint64_t dn, uint32_t kind)
{
    if (s->np >= VG_MAX_EXTENTS) { s->oom = 1; return SIZE_MAX; }
    vgs_piece *q = grow(s->p, &s->capp, s->np + 1, sizeof *s->p, &s->oom);
    if (!q) return SIZE_MAX;
    s->p = q;
    s->p[s->np].at = at;
    s->p[s->np].n = n;
    s->p[s->np].dn = dn;
    s->p[s->np].kind = kind;
    return s->np++;
}

static void mtab_free(mtab *t) { free(t->d); free(t->b); memset(t, 0, sizeof *t); }

/* the metadata block at `at` (the container), ending by `limit`: decoded into out (SQ_META_BLOCK bytes), its piece
 * added. *next: where the next block begins. VG_OK or VG_ERR (err set) */
static int meta_block(sq *s, uint64_t at, uint64_t limit, unsigned char *out, size_t *outn, uint64_t *next)
{
    unsigned char h2[2], z[SQ_META_BLOCK];
    if (at > limit || limit - at < 3 || rd(s->c, at, h2, 2) != VG_OK) { seterr(s->err, s->errlen, WHO ": a metadata block at %llu is past its table", (unsigned long long)at); return VG_ERR; }
    unsigned hdr = le16(h2), n = hdr & 0x7FFFu, stored = hdr & 0x8000u;
    if (n == 0 || n > SQ_META_BLOCK || n > limit - at - 2 || rd(s->c, at + 2, z, n) != VG_OK) {
        seterr(s->err, s->errlen, WHO ": the metadata block at %llu (%u bytes) does not read", (unsigned long long)at, n);
        return VG_ERR;
    }
    if (stored) { memcpy(out, z, n); *outn = n; }
    else {
        uLongf got = SQ_META_BLOCK;
        if (uncompress(out, &got, z, n) != Z_OK || got == 0) {
            seterr(s->err, s->errlen, WHO ": the metadata block at %llu does not inflate", (unsigned long long)at);
            return VG_ERR;
        }
        *outn = (size_t)got;
    }
    s->meta_total += *outn;
    if (s->meta_total > SQ_META_MAX) { seterr(s->err, s->errlen, WHO ": more than %u bytes of metadata", SQ_META_MAX); return VG_ERR; }
    size_t i = add_piece(s, at + 2, n, stored ? n : *outn, stored ? VGS_STORED : VGS_ZLIB);
    if (i == SIZE_MAX) { seterr(s->err, s->errlen, WHO ": out of memory"); return VG_ERR; }
    *next = at + 2 + n;
    return VG_OK;
}

/* one block appended to t (rel: its place from its table's start) */
static int mtab_add(sq *s, mtab *t, uint64_t rel, uint64_t at, uint64_t limit, uint64_t *next)
{
    unsigned char out[SQ_META_BLOCK];
    size_t n = 0;
    if (meta_block(s, at, limit, out, &n, next) != VG_OK) return VG_ERR;
    unsigned char *d = grow(t->d, &t->cap, t->n + n, 1, &s->oom);
    mblk *b = d ? grow(t->b, &t->capb, t->nb + 1, sizeof *t->b, &s->oom) : NULL;
    if (!d || !b) { if (d) t->d = d; seterr(s->err, s->errlen, WHO ": out of memory"); return VG_ERR; }
    t->d = d;
    t->b = b;
    memcpy(t->d + t->n, out, n);
    t->b[t->nb].rel = rel;
    t->b[t->nb].dec = t->n;
    t->nb++;
    t->n += n;
    return VG_OK;
}

/* the blocks of a table back to back from `from` to exactly `to` (the container) */
static int mtab_chain(sq *s, mtab *t, uint64_t from, uint64_t to, const char *what)
{
    uint64_t at = from;
    while (at < to) {
        uint64_t next;
        if (mtab_add(s, t, at - from, at, to, &next) != VG_OK) return VG_ERR;
        at = next;
    }
    if (at != to) { seterr(s->err, s->errlen, WHO ": the %s table's blocks do not end where it does", what); return VG_ERR; }
    return VG_OK;
}

/* a lookup table: `count` entries of `esz` bytes, its index at `idx` (from the image's start); its blocks decoded into
 * t (NULL: a scratch table). *first: where its first block is (SQ_NONE: no blocks) */
static int lookup_table(sq *s, mtab *t, uint64_t idx, uint64_t count, unsigned esz, const char *what, uint64_t *first)
{
    *first = SQ_NONE;
    uint64_t nb = (count * esz + SQ_META_BLOCK - 1) / SQ_META_BLOCK;
    if (!nb) return VG_OK;
    if (idx > s->used || nb > (s->used - idx) / 8) { seterr(s->err, s->errlen, WHO ": the %s table's index is past the image's end", what); return VG_ERR; }
    mtab scratch;
    memset(&scratch, 0, sizeof scratch);
    mtab *tt = t ? t : &scratch;
    int rc = VG_OK;
    for (uint64_t k = 0; k < nb && rc == VG_OK; ++k) {
        unsigned char e[8];
        uint64_t next;
        if (rd(s->c, s->S + idx + 8 * k, e, 8) != VG_OK) { seterr(s->err, s->errlen, WHO ": the %s table's index does not read", what); rc = VG_ERR; break; }
        uint64_t at = le64(e);
        if (at >= idx) { seterr(s->err, s->errlen, WHO ": a %s table block after its index", what); rc = VG_ERR; break; }
        if (!k) *first = at;
        rc = mtab_add(s, tt, k, s->S + at, s->S + idx, &next);
    }
    if (rc == VG_OK && tt->n < count * esz) { seterr(s->err, s->errlen, WHO ": the %s table holds fewer entries than stated", what); rc = VG_ERR; }
    mtab_free(&scratch);
    return rc;
}

/* a reference's decoded place in t (need: the bytes that must follow it there); VG_ERR when it is none */
static int mref(const mtab *t, uint64_t block, uint32_t off, uint64_t need, uint64_t *pos)
{
    size_t lo = 0, hi = t->nb;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (t->b[mid].rel < block) lo = mid + 1; else hi = mid;
    }
    if (lo == t->nb || t->b[lo].rel != block) return VG_ERR;
    uint64_t p = t->b[lo].dec + off;
    if (p > t->n || need > t->n - p) return VG_ERR;
    *pos = p;
    return VG_OK;
}

/* ---- names ------------------------------------------------------------------------------------------------------- */

static int utf8_ok(const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n;) {
        unsigned c = s[i];
        size_t k = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
        if (!k || i + k > n || (k == 2 && c < 0xC2) || (k == 4 && c > 0xF4)) return 0;
        uint32_t v = k == 1 ? c : c & (0x7F >> k);
        for (size_t j = 1; j < k; ++j) { if ((s[i + j] & 0xC0) != 0x80) return 0; v = v << 6 | (s[i + j] & 0x3F); }
        if ((k == 3 && (v < 0x800 || (v >= 0xD800 && v <= 0xDFFF))) || (k == 4 && (v < 0x10000 || v > 0x10FFFF))) return 0;
        i += k;
    }
    return 1;
}

/* a name as a path part into out (room: 3 bytes a byte): its length */
static size_t name_part(const unsigned char *nm, size_t n, char *out)
{
    static const char hx[] = "0123456789ABCDEF";
    if ((n == 1 && nm[0] == '.') || (n == 2 && nm[0] == '.' && nm[1] == '.')) {
        size_t k = 0;
        for (size_t i = 0; i < n; ++i) { out[k++] = '%'; out[k++] = '2'; out[k++] = 'E'; }
        return k;
    }
    int u = utf8_ok(nm, n);
    size_t k = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned c = nm[i];
        if (c < 0x20 || c == 0x7F || c == '\\' || c == '/' || (!u && c >= 0x80)) { out[k++] = '%'; out[k++] = hx[c >> 4]; out[k++] = hx[c & 15]; }
        else out[k++] = (char)c;
    }
    return k;
}

/* a link target fit for the ABI: not empty, relative, UTF-8 with no control byte or '\' */
static int clean_target(const unsigned char *t, size_t n)
{
    if (!n || n > VG_MAX_PATH || t[0] == '/' || !utf8_ok(t, n)) return 0;
    for (size_t i = 0; i < n; ++i) if (t[i] < 0x20 || t[i] == 0x7F || t[i] == '\\') return 0;
    return 1;
}

static int add_member(sq *s, const char *path, size_t pn, uint32_t kind, uint64_t size, const unsigned char *link, size_t ln, size_t x0)
{
    if (!s->members) return VG_OK;
    if (s->nm >= VG_MAX_MEMBERS) { seterr(s->err, s->errlen, WHO ": more than %u members", VG_MAX_MEMBERS); return VG_ERR; }
    smem *m = grow(s->m, &s->capm, s->nm + 1, sizeof *s->m, &s->oom);
    if (!m) { seterr(s->err, s->errlen, WHO ": out of memory"); return VG_ERR; }
    s->m = m;
    smem *e = &s->m[s->nm];
    memset(e, 0, sizeof *e);
    e->path = malloc(pn + 1);
    if (link) e->link = malloc(ln + 1);
    if (!e->path || (link && !e->link)) { free(e->path); free(e->link); seterr(s->err, s->errlen, WHO ": out of memory"); return VG_ERR; }
    memcpy(e->path, path, pn);
    e->path[pn] = 0;
    if (link) { memcpy(e->link, link, ln); e->link[ln] = 0; }
    e->kind = kind;
    e->size = size;
    e->x0 = x0;
    e->nx = s->nx - x0;
    s->nm++;
    return VG_OK;
}

static int add_x(sq *s, uint32_t kind, size_t i, uint64_t off, uint64_t n)
{
    if (!s->members) return VG_OK;
    if (s->nx >= VG_MAX_EXTENTS) { seterr(s->err, s->errlen, WHO ": more than %u extents", VG_MAX_EXTENTS); return VG_ERR; }
    pext *x = grow(s->x, &s->capx, s->nx + 1, sizeof *s->x, &s->oom);
    if (!x) { seterr(s->err, s->errlen, WHO ": out of memory"); return VG_ERR; }
    s->x = x;
    s->x[s->nx].kind = kind;
    s->x[s->nx].i = i;
    s->x[s->nx].off = off;
    s->x[s->nx].n = n;
    s->nx++;
    return VG_OK;
}

/* ---- inodes and folders ------------------------------------------------------------------------------------------ */

static int walk_dir(sq *s, uint64_t block, uint32_t off, uint64_t size, char *path, size_t pn, int depth);

/* the file whose inode is at pos (the inode table, decoded): its pieces, and its member */
static int file_inode(sq *s, uint64_t pos, int ext, const char *path, size_t pn)
{
    const unsigned char *d = s->ino.d;
    uint64_t need = ext ? 56 : 32;
    if (pos + need > s->ino.n) { seterr(s->err, s->errlen, WHO ": a file's inode runs past the inode table"); return VG_ERR; }
    uint64_t start, fsize;
    uint32_t frag, foff;
    if (ext) { start = le64(d + pos + 16); fsize = le64(d + pos + 24); frag = le32(d + pos + 44); foff = le32(d + pos + 48); }
    else { start = le32(d + pos + 16); frag = le32(d + pos + 20); foff = le32(d + pos + 24); fsize = le32(d + pos + 28); }
    uint64_t nb = frag == SQ_NOFRAG ? (fsize + s->bs - 1) / s->bs : fsize / s->bs;
    uint64_t lp = pos + need;
    if (nb > (s->ino.n - lp) / 4) { seterr(s->err, s->errlen, WHO ": a file's block list runs past the inode table"); return VG_ERR; }
    size_t x0 = s->nx;
    uint64_t at = s->S + start;
    if (start > s->used) { seterr(s->err, s->errlen, WHO ": a file's data starts past the image's end"); return VG_ERR; }
    for (uint64_t k = 0; k < nb; ++k) {
        uint32_t v = le32(d + lp + 4 * k), cn = v & (SQ_STORED_BIT - 1);
        uint64_t dn = (k + 1 == nb && frag == SQ_NOFRAG) ? fsize - k * s->bs : s->bs;
        if (v & ~(SQ_STORED_BIT | (SQ_STORED_BIT - 1))) { seterr(s->err, s->errlen, WHO ": a block size with unknown bits"); return VG_ERR; }
        if (cn == 0) {
            s->need_zero = 1;
            if (add_x(s, PX_ZERO, 0, 0, dn) != VG_OK) return VG_ERR;
            continue;
        }
        if (at > s->S + s->used || cn > s->S + s->used - at) { seterr(s->err, s->errlen, WHO ": a data block runs past the image's end"); return VG_ERR; }
        if ((v & SQ_STORED_BIT) && cn != dn) { seterr(s->err, s->errlen, WHO ": a stored block of %u bytes where %llu are stated", cn, (unsigned long long)dn); return VG_ERR; }
        if (cn > s->bs + (s->bs >> 4) + 64) { seterr(s->err, s->errlen, WHO ": a data block larger than the block size"); return VG_ERR; }
        size_t i = add_piece(s, at, cn, dn, (v & SQ_STORED_BIT) ? VGS_STORED : VGS_ZLIB);
        if (i == SIZE_MAX) { seterr(s->err, s->errlen, WHO ": out of memory"); return VG_ERR; }
        if (add_x(s, PX_PIECE, i, 0, dn) != VG_OK) return VG_ERR;
        at += cn;
    }
    if (frag != SQ_NOFRAG) {
        uint64_t tail = fsize - nb * s->bs;
        if (frag >= s->nfrag || tail >= s->bs || foff > s->bs || tail > s->bs - foff) { seterr(s->err, s->errlen, WHO ": a file's tail is outside its fragment"); return VG_ERR; }
        if (tail) {
            if (foff + tail > s->frag_need[frag]) s->frag_need[frag] = foff + tail;
            if (add_x(s, PX_FRAG, frag, foff, tail) != VG_OK) return VG_ERR;
        }
    }
    return add_member(s, path, pn, VG_FILE, fsize, NULL, 0, x0);
}

/* the inode `ref` named `path` */
static int inode(sq *s, uint64_t ref, char *path, size_t pn, int depth)
{
    uint64_t pos;
    if (mref(&s->ino, ref >> 16, (uint32_t)(ref & 0xFFFF), 16, &pos) != VG_OK) { seterr(s->err, s->errlen, WHO ": an inode reference outside the inode table"); return VG_ERR; }
    const unsigned char *d = s->ino.d;
    unsigned type = le16(d + pos);
    switch (type) {
    case 1: case 8: {                                       /* a folder */
        if (pos + (type == 1 ? 32 : 40) > s->ino.n) { seterr(s->err, s->errlen, WHO ": a folder's inode runs past the inode table"); return VG_ERR; }
        uint64_t block, size;
        uint32_t off;
        if (type == 1) { block = le32(d + pos + 16); size = le16(d + pos + 24); off = le16(d + pos + 26); }
        else { size = le32(d + pos + 20); block = le32(d + pos + 24); off = le16(d + pos + 34); }
        if (pn && add_member(s, path, pn, VG_DIR, 0, NULL, 0, s->nx) != VG_OK) return VG_ERR;
        return walk_dir(s, block, off, size, path, pn, depth + 1);
    }
    case 2: case 9: return file_inode(s, pos, type == 9, path, pn);
    case 3: case 10: {                                      /* a link */
        if (pos + 24 > s->ino.n) { seterr(s->err, s->errlen, WHO ": a link's inode runs past the inode table"); return VG_ERR; }
        uint32_t tn = le32(d + pos + 20);
        if (tn > VG_MAX_PATH || pos + 24 + tn > s->ino.n) { seterr(s->err, s->errlen, WHO ": a link's target runs past the inode table"); return VG_ERR; }
        if (!clean_target(d + pos + 24, tn)) return VG_OK;  /* (an absolute or unclean target: not listed) */
        return add_member(s, path, pn, VG_LINK, 0, d + pos + 24, tn, s->nx);
    }
    case 4: case 5: case 6: case 7: case 11: case 12: case 13: case 14: return VG_OK;   /* devices, fifos, sockets */
    default: seterr(s->err, s->errlen, WHO ": an inode of unknown type %u", type); return VG_ERR;
    }
}

/* the folder listing at (block, off) of the directory table, `size` its inode's size (the listing's bytes + 3) */
static int walk_dir(sq *s, uint64_t block, uint32_t off, uint64_t size, char *path, size_t pn, int depth)
{
    if (depth > SQ_DEPTH) { seterr(s->err, s->errlen, WHO ": folders more than %d deep", SQ_DEPTH); return VG_ERR; }
    if (size <= 3) return VG_OK;
    uint64_t len = size - 3, pos;
    if (mref(&s->dir, block, off, len, &pos) != VG_OK) { seterr(s->err, s->errlen, WHO ": a folder's listing is outside the directory table"); return VG_ERR; }
    const unsigned char *d = s->dir.d;
    uint64_t end = pos + len;
    while (pos < end) {
        if (end - pos < 12) { seterr(s->err, s->errlen, WHO ": a folder's listing is cut short"); return VG_ERR; }
        uint32_t count = le32(d + pos) + 1, start = le32(d + pos + 4);
        pos += 12;
        if (count > 256) { seterr(s->err, s->errlen, WHO ": a folder header of more than 256 entries"); return VG_ERR; }
        for (uint32_t k = 0; k < count; ++k) {
            if (end - pos < 8) { seterr(s->err, s->errlen, WHO ": a folder's listing is cut short"); return VG_ERR; }
            uint32_t ioff = le16(d + pos), nn = (uint32_t)le16(d + pos + 6) + 1;
            if (nn > 256 || end - pos - 8 < nn) { seterr(s->err, s->errlen, WHO ": a name runs past its folder's listing"); return VG_ERR; }
            if (pn + 1 + 3 * (size_t)nn > VG_MAX_PATH) { seterr(s->err, s->errlen, WHO ": a path longer than %u bytes", VG_MAX_PATH); return VG_ERR; }
            size_t q = pn;
            if (pn) path[q++] = '/';
            q += name_part(d + pos + 8, nn, path + q);
            pos += 8 + nn;
            if (inode(s, (uint64_t)start << 16 | ioff, path, q, depth) != VG_OK) return VG_ERR;
            d = s->dir.d;
        }
    }
    return VG_OK;
}

static void sq_free(sq *s)
{
    free(s->p);
    mtab_free(&s->ino);
    mtab_free(&s->dir);
    mtab_free(&s->frag);
    free(s->frag_need);
    free(s->frag_piece);
    for (size_t i = 0; i < s->nm; ++i) { free(s->m[i].path); free(s->m[i].link); }
    free(s->m);
    free(s->x);
    memset(s, 0, sizeof *s);
}

/* a compressor this version does not make again, and why (12-15: what the engine's encoders make of 400 blocks of
 * 128 KiB, against the libraries as squashfs-tools' wrappers call them) */
static const char *comp_why(unsigned c)
{
    switch (c) {
    case 2: return "lzma (the legacy LZMA-alone format: no reader or encoder of it in this version)";
    case 3: return "lzo (the engine has no LZO encoder: mksquashfs makes lzo1x_999 at level 8)";
    case 4: return "xz (an xz stream per block: the engine's XZ545 makes their LZMA2 at preset 6 with the block's dictionary, "
                   "a later version can carry it; the BCJ filters of -Xbcj are not built)";
    case 5: return "lz4 (the engine's lz4 1.9.4 encoders do not make liblz4 1.11's LZ4_compress_default or HC 12 blocks)";
    case 6: return "zstd (mksquashfs' default is level 15: the engine's zstd encoders are level 19 only)";
    default: return "an unknown compressor";
    }
}

/* the image's pieces (and members when s->members): VG_OK, or VG_ERR with err set (s freed) */
static int parse(const vg_reader *c, sq *s, int members, char *err, size_t errlen)
{
    memset(s, 0, sizeof *s);
    s->c = c;
    s->members = members;
    s->err = err;
    s->errlen = errlen;
    s->last_z = SIZE_MAX;
    unsigned char sb[96];
    if (!find_start(c, &s->S) || rd(c, s->S, sb, 96) != VG_OK) { seterr(err, errlen, WHO ": no SquashFS superblock (bare, or after an ELF runtime)"); return VG_ERR; }
    if (memcmp(sb, "sqsh", 4) == 0) {
        seterr(err, errlen, WHO ": a big-endian SquashFS %u.%u image: only little-endian SquashFS 4.0 is read", (sb[28] << 8 | sb[29]), (sb[30] << 8 | sb[31]));
        return VG_ERR;
    }
    s->inodes = le32(sb + 4);
    s->bs = le32(sb + 12);
    s->nfrag = le32(sb + 16);
    s->comp = le16(sb + 20);
    unsigned blog = le16(sb + 22);
    s->flags = le16(sb + 24);
    s->ids = le16(sb + 26);
    unsigned vmaj = le16(sb + 28), vmin = le16(sb + 30);
    s->root = le64(sb + 32);
    s->used = le64(sb + 40);
    s->id_t = le64(sb + 48);
    s->xattr_t = le64(sb + 56);
    s->ino_t = le64(sb + 64);
    s->dir_t = le64(sb + 72);
    s->frag_t = le64(sb + 80);
    s->exp_t = le64(sb + 88);
    if (vmaj != 4 || vmin != 0) { seterr(err, errlen, WHO ": a SquashFS %u.%u image: only SquashFS 4.0 is read", vmaj, vmin); return VG_ERR; }
    if (s->comp != 1) {
        seterr(err, errlen, WHO ": compressor %u, %s: SQUASHFS 1 makes gzip (zlib) blocks again only", s->comp, comp_why(s->comp));
        return VG_ERR;
    }
    if (s->bs < 4096 || s->bs > (1u << 20) || (s->bs & (s->bs - 1)) || blog > 20 || (1u << blog) != s->bs) { seterr(err, errlen, WHO ": a block size of %u bytes", s->bs); return VG_ERR; }
    if (s->used < 96 || s->used > c->size - s->S) { seterr(err, errlen, WHO ": the image (%llu bytes) runs past the file's end", (unsigned long long)s->used); return VG_ERR; }
    if (s->ino_t >= s->used || s->dir_t >= s->used || s->ino_t >= s->dir_t || s->id_t >= s->used || s->frag_t > s->used) {
        seterr(err, errlen, WHO ": the tables are not inside the image"); return VG_ERR;
    }
    if (s->nfrag > VG_MAX_EXTENTS || s->inodes > VG_MAX_EXTENTS) { seterr(err, errlen, WHO ": %u fragments, %u inodes: too many", s->nfrag, s->inodes); return VG_ERR; }
    uint64_t first;
    int exportable = s->exp_t != SQ_NONE, xattrs = s->xattr_t != SQ_NONE;
    if ((exportable && s->exp_t >= s->used) || (xattrs && (s->xattr_t >= s->used || s->used - s->xattr_t < 16))) { seterr(err, errlen, WHO ": the tables are not inside the image"); goto fail; }
    /* the lookup tables, and where the directory table must end: the first thing after it */
    uint64_t dir_end = s->used;
    uint64_t cand[8];
    int nc = 0;
    if (lookup_table(s, &s->frag, s->frag_t, s->nfrag, 16, "fragment", &first) != VG_OK) goto fail;
    if (s->nfrag) cand[nc++] = first;
    cand[nc++] = s->frag_t;
    if (exportable) {
        if (lookup_table(s, NULL, s->exp_t, s->inodes, 8, "export", &first) != VG_OK) goto fail;
        if (first != SQ_NONE) cand[nc++] = first;
        cand[nc++] = s->exp_t;
    }
    if (lookup_table(s, NULL, s->id_t, s->ids, 4, "id", &first) != VG_OK) goto fail;
    if (first != SQ_NONE) cand[nc++] = first;
    cand[nc++] = s->id_t;
    if (xattrs) {
        unsigned char xh[16];
        if (rd(c, s->S + s->xattr_t, xh, 16) != VG_OK) { seterr(err, errlen, WHO ": the xattr table does not read"); goto fail; }
        uint64_t kv = le64(xh);
        uint32_t nx = le32(xh + 8);
        if (lookup_table(s, NULL, s->xattr_t + 16, nx, 16, "xattr id", &first) != VG_OK) goto fail;
        uint64_t kv_end = first != SQ_NONE ? first : s->xattr_t;
        if (kv > kv_end) { seterr(err, errlen, WHO ": the xattr table is not inside the image"); goto fail; }
        mtab xkv;
        memset(&xkv, 0, sizeof xkv);
        int r = mtab_chain(s, &xkv, s->S + kv, s->S + kv_end, "xattr");
        mtab_free(&xkv);
        if (r != VG_OK) goto fail;
        cand[nc++] = kv;
    }
    for (int i = 0; i < nc; ++i) if (cand[i] > s->dir_t && cand[i] < dir_end) dir_end = cand[i];
    if (mtab_chain(s, &s->ino, s->S + s->ino_t, s->S + s->dir_t, "inode") != VG_OK) goto fail;
    if (mtab_chain(s, &s->dir, s->S + s->dir_t, s->S + dir_end, "directory") != VG_OK) goto fail;
    /* the files, from the root */
    s->frag_need = calloc(s->nfrag ? s->nfrag : 1, sizeof *s->frag_need);
    s->frag_piece = malloc((s->nfrag ? s->nfrag : 1) * sizeof *s->frag_piece);
    char *path = malloc(VG_MAX_PATH + 1);
    if (!s->frag_need || !s->frag_piece || !path) { free(path); seterr(err, errlen, WHO ": out of memory"); goto fail; }
    int r = inode(s, s->root, path, 0, 0);
    free(path);
    if (r != VG_OK) goto fail;
    if (s->oom) { seterr(err, errlen, WHO ": out of memory"); goto fail; }
    /* the fragment blocks the tails lie in */
    for (uint32_t f = 0; f < s->nfrag; ++f) {
        s->frag_piece[f] = SIZE_MAX;
        if (!s->frag_need[f]) continue;
        const unsigned char *e = s->frag.d + 16 * (size_t)f;
        uint64_t at = le64(e);
        uint32_t v = le32(e + 8), cn = v & (SQ_STORED_BIT - 1);
        if (!cn || at > s->used || cn > s->used - at) { seterr(err, errlen, WHO ": fragment %u runs past the image's end", f); goto fail; }
        if ((v & SQ_STORED_BIT) && cn < s->frag_need[f]) { seterr(err, errlen, WHO ": a stored fragment shorter than its tails"); goto fail; }
        s->frag_piece[f] = add_piece(s, s->S + at, cn, (v & SQ_STORED_BIT) ? cn : s->frag_need[f], (v & SQ_STORED_BIT) ? VGS_STORED : VGS_ZLIB);
        if (s->frag_piece[f] == SIZE_MAX) { seterr(err, errlen, WHO ": out of memory"); goto fail; }
    }
    /* the zeros of the holes, after the last compressed piece's decoded bytes (every piece of its range: a hard link's
     * blocks are its file's again, and the plan takes them for one piece only when they agree) */
    if (s->need_zero) {
        s->last_z = SIZE_MAX;
        for (size_t i = s->np; i-- > 0;) if (s->p[i].kind == VGS_ZLIB) { s->last_z = i; break; }
        if (s->last_z == SIZE_MAX) { seterr(err, errlen, WHO ": a sparse file in an image with no compressed block: no zeros for its holes"); goto fail; }
        const vgs_piece z = s->p[s->last_z];
        s->zero_off = z.dn;
        for (size_t i = 0; i < s->np; ++i) if (s->p[i].at == z.at && s->p[i].n == z.n) s->p[i].dn += s->bs;
    }
    return VG_OK;
fail:
    sq_free(s);
    return VG_ERR;
}

/* ---- the calls --------------------------------------------------------------------------------------------------- */

static int sq_recognise(const vg_reader *c)
{
    uint64_t st;
    return find_start(c, &st);
}

static int by_path(const void *a, const void *b) { return strcmp(((const smem *)a)->path, ((const smem *)b)->path); }

static int sq_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sq s;
    if (parse(c, &s, 1, err, errlen) != VG_OK) return VG_ERR;
    vgs_plan plan;
    size_t *idx = malloc((s.np ? s.np : 1) * sizeof *idx);
    vg_extent *ex = NULL;
    int rc = VG_ERR;
    memset(&plan, 0, sizeof plan);
    if (!idx) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (vgs_plan_make(s.p, s.np, c->size, &plan, idx, WHO, err, errlen) != VG_OK) goto done;
    qsort(s.m, s.nm, sizeof *s.m, by_path);
    for (size_t i = 1; i < s.nm; ++i)
        if (strcmp(s.m[i - 1].path, s.m[i].path) == 0) { seterr(err, errlen, WHO ": two members named %s", s.m[i].path); goto done; }
    size_t maxx = 1;
    for (size_t i = 0; i < s.nm; ++i) if (s.m[i].nx > maxx) maxx = s.m[i].nx;
    ex = malloc(maxx * sizeof *ex);
    if (!ex) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    uint64_t zero_at = s.need_zero ? plan.content_at[idx[s.last_z]] + s.zero_off : 0;
    for (size_t i = 0; i < s.nm; ++i) {
        const smem *m = &s.m[i];
        size_t ne = 0;
        uint64_t sum = 0;
        for (size_t k = 0; k < m->nx; ++k) {
            const pext *x = &s.x[m->x0 + k];
            uint64_t at;
            if (x->kind == PX_ZERO) at = zero_at;
            else {
                size_t pi = x->kind == PX_FRAG ? s.frag_piece[x->i] : x->i;
                if (pi == SIZE_MAX || idx[pi] == SIZE_MAX) { seterr(err, errlen, WHO ": internal error: a file's piece is not planned"); goto done; }
                at = plan.content_at[idx[pi]] + x->off;
            }
            if (ne && ex[ne - 1].at + ex[ne - 1].n == at) ex[ne - 1].n += x->n;
            else { ex[ne].at = at; ex[ne].n = x->n; ne++; }
            sum += x->n;
        }
        if (m->kind == VG_FILE && sum != m->size) { seterr(err, errlen, WHO ": internal error: %s's extents are not its size", m->path); goto done; }
        vg_member vm = { m->path, m->kind == VG_FILE ? m->size : 0, m->kind, VG_IN_CONTENT, m->link, ne, ne ? ex : NULL };
        int r = fn(user, &vm);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, WHO ": the listing was refused"); goto done; }
    }
    rc = VG_OK;
done:
    free(ex);
    free(idx);
    vgs_plan_free(&plan);
    sq_free(&s);
    return rc;
}

static int sq_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    sq s;
    if (parse(c, &s, 0, err, errlen) != VG_OK) return VG_ERR;
    vgs_plan plan;
    vgs_stats st;
    int rc = vgs_plan_make(s.p, s.np, c->size, &plan, NULL, WHO, err, errlen);
    sq_free(&s);
    if (rc != VG_OK) return VG_ERR;
    rc = vgs_decode(c, &plan, MAGIC, WHO, content, record, &st, err, errlen);
    vgs_plan_free(&plan);
    if (rc == VG_OK && st.raw) {
        seterr(err, errlen, WHO ": %llu compressed block(s) did not decode to their stated size: the members would not be the image's files",
               (unsigned long long)st.raw);
        return VG_ERR;
    }
    return rc;
}

VGS_ENCODERS(sq, MAGIC, WHO)

const vg_plugin vg_plugin_squashfs = {
    VG_PLUGIN_ABI, "SQUASHFS", 1,
    "SquashFS 4.0 image, bare or an AppImage (its ELF runtime kept as it is): gzip blocks and metadata as the zlib family "
    "or their tokens, stored blocks as they are; every file, folder and link a member",
    sq_recognise, sq_list, sq_decode, sq_encoded_size, sq_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sq_record_kept
};
