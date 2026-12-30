/* pak.c - the PAK format plugins, version 1 (UEPAK also 2 and 3): archives named .pak that are not zips. One engine, four formats:
 *
 *   UEPAK       Unreal Engine 4's pak, versions 1 to 9 (the index of entries every version up to 4.24 writes; version 9 only
 *               when its index is not frozen). Members stored or zlib-compressed in blocks; an encrypted entry, or one in
 *               another method (Oodle, gzip, LZ4, a custom one), is kept as it is. Versions 10 and later (the path hash
 *               index) and encrypted indexes are refused.
 *               UEPAK 2 reads versions 1 to 9 exactly as UEPAK 1 (the same members and records) and also 10 to 12 (UE
 *               4.25 to 5.x: the paths from the full directory index, each entry encoded in a few bytes; the header before
 *               an encoded entry's data holds its SHA-1, which the index does not, so it is kept in the record). A pak
 *               with only the path hash index (no full directory index) is refused: its paths are only hashes.
 *               UEPAK 3 (arc-oodle) reads everything UEPAK 2 does, and an entry compressed with the method named "Oodle"
 *               (version 8 and later) as blocks like zlib's: each block an Oodle stream (oodle.h: our own Kraken decoder)
 *               of the entry's block size, decoded into the content, made again from a record of the encoder's
 *               decisions; a block oodle.h does not read (another Oodle codec, a damaged one) is RAW. Its records are
 *               layout 2; it closes UEPAK 2's (layout 1) as UEPAK 2 does, and UEPAK 1 and 2 refuse layout 2.
 *               UEPAK 4 (arc-oodle-b) is UEPAK 3 with each Oodle block's record of oodle.h's layout OOD/2 (the block's parse
 *               coded by oodle.h's model: a few per cent of the block instead of a fifth to a third); its records are
 *               layout 3, and it closes layouts 1 and 2 as UEPAK 2 and 3 do; UEPAK 1 to 3 refuse layout 3.
 *               UEPAK 5 (arc-oodle-c) is UEPAK 4 with OOD/3 records (oodle.h: the model with a shallow finder and
 *               predicted Huffman headers; about twice as fast to make again); its records are layout 4; UEPAK 6 with OOD/4
 *               records (the full model and the predicted headers: the smallest), layout 5. Each closes the layouts before
 *               its own. The converter's choice: UEPAK 3 the fastest to read, UEPAK 6 the smallest, UEPAK 5 between.
 *               UEPAK 7 (arc-oodle-e, the user's no-fallback rule of 12-28) is UEPAK 6 EXACT OR REFUSED: its record holds layout
 *               and parameters only (record_kept 0). It reads what UEPAK 6 reads and keeps every path UEPAK 6 makes exactly
 *               (stored entries, zlib blocks the zlib family makes, headers, gaps, the directory); it refuses an encrypted
 *               entry, one of a method it does not read, a zlib block no zlib setting makes, and an Oodle block in none of
 *               oodle.h's FORMS (a Kraken LZ or entropy chunk: Oodle's own encoder decisions, which no encoder here makes;
 *               Xenogears' Weltall-Linux.pak is refused for its 661 such blocks). An entry DAMAGED AS SHIPPED (a stored
 *               entry whose sizes differ, a block table that does not fit its data, a zlib block that does not inflate to
 *               exactly its size followed by its own Adler-32, an Oodle block that does not decode to its size) is listed
 *               as "<path>.stored", ".zlib", ".oodle" or ".compressed" (its method), its data as it is in the content.
 *               Its records are LAYOUT 6; its encoder also closes layouts 1 to 5 when they keep nothing (a record that
 *               keeps bytes is refused: "closes no fallback"); UEPAK 1 to 6 refuse layout 6. An entry whose data runs past
 *               the archive's end is refused with "cut short: the format says N bytes, the file has M".
 *   IDPAK       id Software's PACK (Quake, Quake II, Half-Life): a 12-byte header, 64-byte directory entries.
 *               Recognised only with at least one entry, each named and inside the file (id_plausible: 12-14).
 *   CHROMEPAK   Chromium's resource pack (grit), versions 4 and 5 (Paradox's pdx_browser, CEF): resources by id.
 *   TENTONSPAK  10tons' "PAK\0V11\0" (Crimsonland): a 16-byte header, the files, then an index of names at the end.
 *
 * THE MODEL. A container is DIRECTORY ranges (the bytes that say where everything is: UE's index and footer, id's header
 * and directory, Chromium's header and table, 10tons' header and index), PIECES (an entry's bytes: for UE its header,
 * a copy of its index entry, then its data) and GAPS (everything else: alignment padding, unused bytes). Regions (the
 * directory ranges and the pieces) never overlap; two entries with the very same range share one piece.
 *
 * CONTENT: each piece's decoded bytes, in container order: a stored piece's data; a zlib piece's blocks, each inflated,
 * followed by zeros up to the size the entry states for it (min(block size, what is left of the uncompressed size));
 * nothing for a directory range or an OPAQUE piece (encrypted, another method, a block table that does not fit its
 * data). A block that does not inflate to at most its size is RAW: its bytes stay in the record, its content is zeros.
 *
 * MEMBERS: every entry that is not deleted (UE 6+) or opaque, at its piece's content. Paths: UE the mount point (its
 * leading "../" parts dropped: it is relative to the game's binaries, three folders down) joined to the entry's name;
 * id and 10tons their names; Chromium the resource's id in decimal (an alias of version 5 too). Names are taken as UTF-8
 * when valid, else as Windows-1252 (an undefined byte as %XX); UE's UTF-16 names as UTF-16 (a lone surrogate as %XX
 * of its two bytes); then '\' separates like '/', empty and "." parts are dropped, ".." becomes "%2E%2E", a control
 * byte %XX, an empty path "%2E"; a path already taken gets "~2" after it, or "~3", the first one free (entry order).
 *
 * RECORD: per region in container order its BODY, then the final gap's bytes (when kept), then the directory bytes
 * (zlib, decompressed as they are read), the INDEX (zlib) and a 64-byte trailer. A body is, each only when the index
 * says so: the gap before the region; for a piece the header bytes (UE: when they are not the index entry's bytes with
 * the offset field 0, or with it the piece's own offset); then an opaque piece's data, or per zlib block: the gap before
 * it, its 2-byte zlib header (when not the archive's usual one), its deflate UNIT (deflate.h: the zlib family's setting
 * when zlib makes the stream again, else its tokens), the bytes after its stream (when they are not the Adler-32 of its
 * inflated bytes), or a RAW block's bytes; and the gap after its last block (still inside the entry's data). A gap of
 * zeros costs only its flag: its length follows from the regions around it, which the directory gives.
 *
 * INDEX (varints): the format, the version, the variant, the directory ranges (count, then offset and length), the usual
 * zlib header, the number of regions, then per region its flags (bit 0 its gap kept, 1 the header kept, 2 the header's
 * offset field is the piece's own offset, 3 the gap after its last block kept, bits 4-5 the kind: 0 directory, 1 stored,
 * 2 zlib, 3 opaque) and, for a zlib piece, per block its flags (0 its gap kept, 1 RAW, 2 its zlib header kept, 3 the
 * bytes after the stream kept, 4 zeros after its inflated bytes) with the unit's length, the kept bytes' count and the
 * zeros' count as the flags say; then the final gap's flag. LAYOUT 2 (UEPAK 3) is the same, an Oodle entry's region of
 * kind 2 too: its blocks' flags (0 its gap kept, 1 RAW) and, unless RAW, the length of its body, an OOD/1 record
 * (oodle.h) that makes the block's stream again from its decoded bytes (the block's place, stored and decoded sizes
 * come from the directory, which says the entry is Oodle's). LAYOUT 3 (UEPAK 4) is layout 2 with OOD/2 bodies, LAYOUT 4
 * (UEPAK 5) with OOD/3 bodies, LAYOUT 5 (UEPAK 6) with OOD/4 bodies. LAYOUT 6 (UEPAK 7) is layout 5 with OOD/F bodies
 * (oodle.h's forms: two header bytes and a form per 256 KiB), no RAW block, and an opaque region's data in the CONTENT
 * (an entry damaged as shipped; its flags say kind 3 where the directory says zlib). The trailer's layout word is 1 to 6. Every place and size is derived from the directory, which
 * the encoder parses with the same code decode did.
 * TRAILER: "VGPAKRC1", the format and version (4 bytes each), the container's size, the content's size, where the
 * directory begins in the record, its compressed size, its own size, the index's compressed size.
 *
 * SHA-1. UE keeps a SHA-1 of every entry's stored bytes (in the index and in each entry's header) and one of the index
 * (in the footer). They are kept as they are, in the directory: recomputing an entry's hash would make serving the
 * index (the first thing a game reads) cost encoding the whole archive.
 *
 * Decode checks itself: every gap of zeros and every derived header is compared, every unit is checked by deflate.h
 * as it is made, every implied Adler-32 is compared, the directory and index are decompressed again, parsed and must
 * give the very layout decode made (every byte of the container from the same source). Bounds: at most VG_MAX_MEMBERS
 * entries, VG_MAX_EXTENTS blocks, a directory of at most PAK_MAX_DIR bytes.
 */
#include "cutshort.h"
#include "deflate.h"
#include "oodle.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NONE UINT32_MAX
#define PAK_MAX_DIR (1u << 30)
#define POOL_MAX (256u << 20)
#define TRAILER 64
static const unsigned char MAGIC[8] = { 'V', 'G', 'P', 'A', 'K', 'R', 'C', '1' };

enum { FMT_UE = 1, FMT_ID = 2, FMT_CR = 3, FMT_TT = 4 };
/* the plugin's version rides above the format in the entry points' `fmt` (UEPAK 2: FMT_UE2); records keep the format */
#define FMT_UE2 (FMT_UE | 2 << 8)
#define FMT_UE3 (FMT_UE | 3 << 8)
#define FMT_UE4 (FMT_UE | 4 << 8)
#define FMT_UE5 (FMT_UE | 5 << 8)
#define FMT_UE6 (FMT_UE | 6 << 8)
#define FMT_UE7 (FMT_UE | 7 << 8)
#define OOD_MAX_BLOCK (16u << 20)   /* an Oodle block's stored or decoded bytes, at most (UE writes 64 KiB) */
#define FMT_OF(f) ((f) & 0xFF)
#define PV_OF(f) ((f) >> 8 ? (f) >> 8 : 1)
enum { K_DIR = 0, K_STORED = 1, K_ZLIB = 2, K_OPAQUE = 3 };
#define F_GAPK 1u
#define F_HDRK 2u
#define F_HOFF 4u
#define F_DGAPK 8u
#define F_KIND_SHIFT 4
#define F_ALL 63u
#define B_GAPK 1u
#define B_RAW 2u
#define B_ZHDR 4u
#define B_TAIL 8u
#define B_PAD 16u
#define B_ALL 31u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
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

typedef struct pent {
    uint64_t at, hdr_n, n, un;     /* its piece: [at, at + hdr_n + n), the data from at + hdr_n; un: decoded bytes */
    uint64_t ser_at;               /* UE: its index entry's bytes in the directory (hdr_n of them, from the offset) */
    uint64_t name_at;              /* its name in the directory (NONE: a number, `id`) */
    uint32_t name_n, id;
    uint8_t utf16, kind, deleted;
    uint8_t why;                   /* an opaque entry's reason: 1 encrypted, 2 a method not read, 3 damaged (UEPAK 7) */
    uint8_t mk;                    /* its method: 0 none, 1 zlib, 2 Oodle, 3 another */
    uint8_t dutf16;                /* UE 10+: its folder's name is UTF-16 */
    uint64_t dname_at;             /* UE 10+: its folder's name in the full directory index */
    uint32_t dname_n;
    uint32_t piece;                /* NONE: no piece (deleted) */
    uint64_t blk;                  /* zlib: its first block in pak.b */
    uint32_t nb;
} pent;

typedef struct pblk {
    uint64_t at, n, exp;           /* its range of the container; the bytes it stands for in the content */
    uint32_t flags;                /* B_* */
    uint64_t gap_at;               /* where the gap before it begins */
    uint64_t unit_n, tail_n, pad;  /* the unit's record bytes; the bytes after its stream; zeros after its bytes */
    uint64_t content_at;
    uint8_t oodle;                 /* UEPAK 3: an Oodle block (oodle.h), not a zlib one */
} pblk;

typedef struct region {
    uint64_t at, n;
    uint8_t kind;
    uint32_t ent;                  /* a piece's (first) entry, or the directory range's number */
    uint32_t flags;
    uint64_t content_at, content_n;
} region;

typedef struct pak {
    int fmt;
    int pv;                        /* the plugin's version (UEPAK 2 reads UE 10 to 12) */
    uint32_t ver, variant;         /* UE 8: variant 1 is 4.22's (a 1-byte method, 4 method names) */
    uint32_t ometh;                /* UEPAK 3: Oodle's method number (0: none) */
    uint64_t size;
    unsigned char *dir;
    uint64_t dir_n;
    int ndr;
    vg_extent dr[2];
    uint64_t dr_src[2];            /* each range's place in dir */
    uint64_t mount_at;             /* UE: the mount point in dir (NONE: none) */
    uint32_t mount_n;
    uint8_t mount_utf16;
    pent *e;
    uint32_t ne;
    pblk *b;
    uint64_t nb, bcap;
    region *r;
    uint64_t nr;
    uint64_t content_size;
    uint32_t zhdr;
    uint32_t final_flags;
} pak;

static void pfree(pak *a)
{
    free(a->dir);
    free(a->e);
    free(a->b);
    free(a->r);
    memset(a, 0, sizeof *a);
}

/* ---- locating the directory --------------------------------------------------------------------------------------- */

#define UE_MAGIC 0x5A6F12E1u

/* UE: the footer's size and the version, from the container's last bytes (t: the last n of them, n >= 44) */
static int ue_footer(const unsigned char *t, uint64_t n, uint32_t *ver, uint32_t *variant, uint64_t *fsize)
{
    static const struct { uint32_t back, fs; } C[] = { { 44, 0 }, { 204, 221 }, { 205, 222 }, { 172, 189 } };
    for (size_t i = 0; i < sizeof C / sizeof *C; ++i) {
        if (n < C[i].back) continue;
        const unsigned char *m = t + n - C[i].back;
        if (rd32(m) != UE_MAGIC) continue;
        uint32_t v = rd32(m + 4);
        uint64_t fs;
        if (C[i].back == 44) {
            if (v < 1 || v > 7) continue;
            fs = v <= 3 ? 44 : v <= 6 ? 45 : 61;
        } else if (C[i].back == 204) {
            if (v != 8 && v != 10 && v != 11 && v != 12) continue;
            fs = 221;
        } else if (C[i].back == 205) {
            if (v != 9) continue;
            fs = 222;
        } else {
            if (v != 8) continue;
            fs = 189;
        }
        if (fs > n) continue;
        *ver = v;
        *variant = C[i].back == 172;
        *fsize = fs;
        return 1;
    }
    return 0;
}

/* The directory ranges of a container of format fmt, from its own bytes. VG_OK, or VG_ERR with err set. */
static int locate(int fmt, const vg_reader *c, pak *a, char *err, size_t errlen)
{
    uint64_t size = c->size;
    a->pv = PV_OF(fmt);
    fmt = FMT_OF(fmt);
    a->fmt = fmt;
    a->size = size;
    a->ndr = 0;
    if (fmt == FMT_UE) {
        unsigned char t[256];
        uint64_t n = size < sizeof t ? size : sizeof t;
        if (n < 44 || rd(c, size - n, t, (size_t)n) != VG_OK) { seterr(err, errlen, "uepak: no footer"); return VG_ERR; }
        uint64_t fs;
        if (!ue_footer(t, n, &a->ver, &a->variant, &fs)) { seterr(err, errlen, "uepak: no footer of a version this plugin knows"); return VG_ERR; }
        const unsigned char *m = t + n - fs + (fs == 44 ? 0 : fs == 45 ? 1 : 17);
        uint64_t io = rd64(m + 8), isz = rd64(m + 16);
        /* (10 and later: the path hash and full directory indexes lie between the primary index and the footer) */
        if (io > size - fs || (a->pv >= 2 && a->ver >= 10 ? isz > size - fs - io : isz != size - fs - io)) { seterr(err, errlen, "uepak: the index does not end where the footer begins"); return VG_ERR; }
        a->ndr = 1;
        a->dr[0].at = io;
        a->dr[0].n = size - io;
        return VG_OK;
    }
    unsigned char h[16];
    if (fmt == FMT_ID) {
        if (size < 12 || rd(c, 0, h, 12) != VG_OK || memcmp(h, "PACK", 4) != 0) { seterr(err, errlen, "idpak: not a PACK"); return VG_ERR; }
        uint64_t off = rd32(h + 4), len = rd32(h + 8);
        if (len % 64 || off < 12 || off > size || len > size - off) { seterr(err, errlen, "idpak: the directory is not within the file"); return VG_ERR; }
        a->ndr = 2;
        a->dr[0].at = 0; a->dr[0].n = 12;
        a->dr[1].at = off; a->dr[1].n = len;
        return VG_OK;
    }
    if (fmt == FMT_TT) {
        if (size < 20 || rd(c, 0, h, 16) != VG_OK || memcmp(h, "PAK\0V11\0", 8) != 0) { seterr(err, errlen, "tentonspak: not a PAK V11"); return VG_ERR; }
        uint64_t io = rd32(h + 8), end = rd32(h + 12);
        if (end != size || io < 16 || io > size - 4) { seterr(err, errlen, "tentonspak: the index is not within the file"); return VG_ERR; }
        a->ndr = 2;
        a->dr[0].at = 0; a->dr[0].n = 16;
        a->dr[1].at = io; a->dr[1].n = size - io;
        return VG_OK;
    }
    /* Chromium */
    if (size < 12 || rd(c, 0, h, 12) != VG_OK) { seterr(err, errlen, "chromepak: no header"); return VG_ERR; }
    uint32_t v = rd32(h);
    uint64_t tn;
    if (v == 4) { if (rd32(h + 4) > VG_MAX_MEMBERS) { seterr(err, errlen, "chromepak: more than %u resources", VG_MAX_MEMBERS); return VG_ERR; } tn = 9 + 6 * ((uint64_t)rd32(h + 4) + 1); }
    else if (v == 5) tn = 12 + 6 * ((uint64_t)rd16(h + 8) + 1) + 4 * (uint64_t)rd16(h + 10);
    else { seterr(err, errlen, "chromepak: not version 4 or 5"); return VG_ERR; }
    if (tn > size || tn > PAK_MAX_DIR) { seterr(err, errlen, "chromepak: the table does not fit the file"); return VG_ERR; }
    a->ver = v;
    a->ndr = 1;
    a->dr[0].at = 0; a->dr[0].n = tn;
    return VG_OK;
}

/* ---- parsing the directory ---------------------------------------------------------------------------------------- */

typedef struct cur { const unsigned char *p; uint64_t n, i; } cur;
static int take(cur *c, uint64_t k) { if (k > c->n - c->i) return -1; c->i += k; return 0; }

/* a UE FString: its bytes' place (relative to c->p) and count of code units; -1 when it does not fit */
static int fstring(cur *c, uint64_t *at, uint32_t *n, uint8_t *u16)
{
    if (c->n - c->i < 4) return -1;
    int32_t s = (int32_t)rd32(c->p + c->i);
    c->i += 4;
    if (s == 0) { *at = c->i; *n = 0; *u16 = 0; return 0; }
    if (s == INT32_MIN) return -1;
    uint64_t units = s > 0 ? (uint64_t)s : (uint64_t)-(int64_t)s, bytes = s > 0 ? units : 2 * units;
    if (units > 4 * (uint64_t)VG_MAX_PATH || bytes > c->n - c->i) return -1;
    *at = c->i;
    *u16 = s < 0;
    /* without the NUL it ends with */
    if (s > 0) { if (c->p[c->i + bytes - 1] != 0) return -1; *n = (uint32_t)(units - 1); }
    else { if (c->p[c->i + bytes - 1] != 0 || c->p[c->i + bytes - 2] != 0) return -1; *n = (uint32_t)(units - 1); }
    c->i += bytes;
    return 0;
}

/* a name in the full directory index: an FString, or (version 12, UTF-8 names) bytes that may not end with a NUL */
static int fdi_string(cur *c, uint32_t ver, uint64_t *at, uint32_t *n, uint8_t *u16)
{
    if (ver < 12 || c->n - c->i < 4) return fstring(c, at, n, u16);
    int32_t s = (int32_t)rd32(c->p + c->i);
    if (s <= 0) return fstring(c, at, n, u16);
    uint64_t bytes = (uint64_t)s;
    if (bytes > 4 * (uint64_t)VG_MAX_PATH || bytes > c->n - c->i - 4) return -1;
    c->i += 4;
    *at = c->i;
    *u16 = 0;
    *n = (uint32_t)(c->p[c->i + bytes - 1] == 0 ? bytes - 1 : bytes);
    c->i += bytes;
    return 0;
}

/* a + b + c, or UINT64_MAX when it does not fit (the size a cut-short message states) */
static uint64_t sat3(uint64_t a, uint64_t b, uint64_t c)
{
    if (b > UINT64_MAX - a) return UINT64_MAX;
    a += b;
    return c > UINT64_MAX - a ? UINT64_MAX : a + c;
}

static int add_block(pak *a, uint64_t at, uint64_t n, uint64_t exp)
{
    if (a->nb == a->bcap) {
        uint64_t cap = a->bcap ? a->bcap * 2 : 1024;
        if (cap > VG_MAX_EXTENTS) cap = VG_MAX_EXTENTS;
        if (a->nb == cap) return -1;
        pblk *q = realloc(a->b, (size_t)cap * sizeof *q);
        if (!q) return -1;
        a->b = q;
        a->bcap = cap;
    }
    pblk *b = &a->b[a->nb++];
    memset(b, 0, sizeof *b);
    b->at = at; b->n = n; b->exp = exp;
    return 0;
}

static int ascii_ieq(const unsigned char *p, size_t n, const char *s)
{
    size_t k = strlen(s);
    if (n < k + 1) return 0;
    for (size_t i = 0; i < k; ++i) {
        unsigned c = p[i], d = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        if (d >= 'A' && d <= 'Z') d += 32;
        if (c != d) return 0;
    }
    return p[k] == 0;
}

/* An entry as every version writes it in its index (and before its data), from c's place: its offset, sizes, method,
 * hash, blocks, flags and block size; its piece, kind and zlib blocks set. 0, -1 when it runs past the index's end, or
 * -2 with err set. */
static int ue_legacy(pak *a, cur *cp, pent *e, uint32_t i, uint32_t zmeth, char *err, size_t errlen)
{
    cur c = *cp;
    const unsigned char *d = c.p;
    uint32_t ver = a->ver, variant = a->variant;
    e->ser_at = c.i;
    e->piece = NONE;
    if (take(&c, 24)) return -1;
    const unsigned char *s = d + e->ser_at;
    uint64_t off = rd64(s), size = rd64(s + 8), usize = rd64(s + 16);
    uint32_t meth;
    if (ver >= 8 && variant) { if (take(&c, 1)) return -1; meth = d[c.i - 1]; }
    else { if (take(&c, 4)) return -1; meth = rd32(d + c.i - 4); }
    if (ver == 1 && take(&c, 8)) return -1;
    if (take(&c, 20)) return -1;
    uint32_t flags = 0, bsize = 0;
    int64_t nblk = 0;
    uint64_t blk_at = 0;
    if (ver >= 3) {
        if (meth) {
            if (take(&c, 4)) return -1;
            nblk = (int32_t)rd32(d + c.i - 4);
            if (nblk < 0 || (uint64_t)nblk > (c.n - c.i) / 16) return -1;
            blk_at = c.i;
            c.i += 16 * (uint64_t)nblk;
        }
        if (take(&c, 5)) return -1;
        flags = d[c.i - 5];
        bsize = rd32(d + c.i - 4);
    }
    *cp = c;
    e->hdr_n = c.i - e->ser_at;
    e->at = off;
    e->n = size;
    e->un = usize;
    e->deleted = (flags & 2) != 0;
    if (off > a->size || e->hdr_n > a->size - off || size > a->size - off - e->hdr_n) {
        if (e->deleted) return 0;
        if (a->pv >= 7) { vg_cut_short(err, errlen, sat3(off, e->hdr_n, size), a->size); return -2; }
        seterr(err, errlen, "uepak: entry %u's data runs past the archive's end", i); return -2;
    }
    /* its kind: stored, zlib in blocks that fit its data, or opaque */
    int zl = ver >= 8 ? (meth != 0 && meth == zmeth) : (meth & 0x0F) == 1 && !(meth & ~0x3Fu);
    int oo = !zl && ver >= 8 && meth && meth == a->ometh;
    e->mk = !meth ? 0 : zl ? 1 : oo ? 2 : 3;
    e->why = (flags & 1) ? 1 : (meth && !zl && !oo) || (ver < 3 && meth) ? 2 : 3;
    if ((flags & 1) || (meth && !zl && !oo) || (ver < 3 && meth)) e->kind = K_OPAQUE;
    else if (!meth) e->kind = size == usize ? K_STORED : K_OPAQUE;
    else {
        e->kind = K_OPAQUE;
        uint64_t ds = off + e->hdr_n, de = ds + size, pos = ds, left = usize, first = a->nb;
        uint64_t need = bsize ? (usize + bsize - 1) / bsize : (usize ? 1 : 0);
        int ok = (uint64_t)nblk == need;
        for (int64_t k = 0; ok && k < nblk; ++k) {
            uint64_t s0 = rd64(d + blk_at + 16 * (uint64_t)k), s1 = rd64(d + blk_at + 16 * (uint64_t)k + 8);
            if (ver >= 5) { if (s0 > UINT64_MAX - off || s1 > UINT64_MAX - off) { ok = 0; break; } s0 += off; s1 += off; }
            uint64_t exp = bsize && left > bsize ? bsize : left;
            if (s0 < pos || s1 < s0 || s1 > de || s1 - s0 < (oo ? 2u : 7u) || exp == 0) { ok = 0; break; }
            if (add_block(a, s0, s1 - s0, exp)) { seterr(err, errlen, "uepak: more than %u blocks", VG_MAX_EXTENTS); return -2; }
            a->b[a->nb - 1].gap_at = pos;
            a->b[a->nb - 1].oodle = (uint8_t)oo;
            pos = s1;
            left -= exp;
        }
        if (ok && left == 0) { e->kind = K_ZLIB; e->blk = first; e->nb = (uint32_t)nblk; }
        else a->nb = first;
    }
    return 0;
}

/* An ENCODED entry (UE 10 and later), from p[0, n): a bit field (bit 31 the offset fits 32 bits, 30 the decoded size
 * does, 29 the stored size does, bits 28-23 the method, 22 encrypted, 21-6 the block count, 5-0 the block size / 2048,
 * 0x3F: it follows as 32 bits), the block size when stated, the offset, the decoded size, the stored size (compressed
 * only), then each block's stored size unless there is one block, not encrypted. The header before the data is the entry
 * as earlier versions write it (not in the index: its hash is not here), so it stays in the record. Its bytes' count in
 * *used. 0, -1 when it runs past p's end, or -2 with err set. */
static int ue_encoded(pak *a, const unsigned char *p, uint64_t n, pent *e, uint32_t i, uint32_t zmeth, uint64_t *used, char *err, size_t errlen)
{
    uint64_t q = 4, off, usize, size, bsize;
    if (n < 4) return -1;
    uint32_t v = rd32(p);
    if ((v & 0x3F) == 0x3F) { if (n - q < 4) return -1; bsize = rd32(p + q); q += 4; }
    else bsize = (uint64_t)(v & 0x3F) << 11;
    uint32_t meth = (v >> 23) & 0x3F, nblk = (v >> 6) & 0xFFFF;
    int encr = (v >> 22) & 1;
#define UE_TAKE(dst, bit) do { if (v & (1u << (bit))) { if (n - q < 4) return -1; dst = rd32(p + q); q += 4; } \
                               else { if (n - q < 8) return -1; dst = rd64(p + q); q += 8; } } while (0)
    UE_TAKE(off, 31);
    UE_TAKE(usize, 30);
    if (meth) UE_TAKE(size, 29); else size = usize;
#undef UE_TAKE
    const unsigned char *bs = NULL;
    if (nblk > 1 || (nblk == 1 && encr)) { if ((n - q) / 4 < nblk) return -1; bs = p + q; q += 4 * (uint64_t)nblk; }
    if (nblk == 1) bsize = usize;
    *used = q;
    e->ser_at = NONE;
    e->piece = NONE;
    e->hdr_n = 53 + (meth ? 4 + 16 * (uint64_t)nblk : 0);
    e->at = off;
    e->n = size;
    e->un = usize;
    e->deleted = 0;
    if (off > a->size || e->hdr_n > a->size - off || size > a->size - off - e->hdr_n) {
        if (a->pv >= 7) { vg_cut_short(err, errlen, sat3(off, e->hdr_n, size), a->size); return -2; }
        seterr(err, errlen, "uepak: entry %u's data runs past the archive's end", i); return -2;
    }
    int zl = meth != 0 && meth == zmeth;
    int oo = !zl && meth && meth == a->ometh;
    e->mk = !meth ? 0 : zl ? 1 : oo ? 2 : 3;
    e->why = encr ? 1 : (meth && !zl && !oo) ? 2 : 3;
    if (encr || (meth && !zl && !oo)) e->kind = K_OPAQUE;
    else if (!meth) e->kind = size == usize ? K_STORED : K_OPAQUE;
    else {
        e->kind = K_OPAQUE;
        uint64_t ds = off + e->hdr_n, de = ds + size, pos = ds, left = usize, first = a->nb;
        uint64_t need = bsize ? (usize + bsize - 1) / bsize : (usize ? 1 : 0);
        int ok = nblk == need;
        for (uint32_t k = 0; ok && k < nblk; ++k) {
            uint64_t len = bs ? rd32(bs + 4 * (uint64_t)k) : size, exp = bsize && left > bsize ? bsize : left;
            if (len > de - pos || len < (oo ? 2u : 7u) || exp == 0) { ok = 0; break; }
            if (add_block(a, pos, len, exp)) { seterr(err, errlen, "uepak: more than %u blocks", VG_MAX_EXTENTS); return -2; }
            a->b[a->nb - 1].gap_at = pos;
            a->b[a->nb - 1].oodle = (uint8_t)oo;
            pos += len;
            left -= exp;
        }
        if (ok && left == 0) { e->kind = K_ZLIB; e->blk = first; e->nb = nblk; }
        else a->nb = first;
    }
    return 0;
}

/* a UE bool (32 bits: 0 or 1) at c's place; -1 when it does not read or is neither */
static int ue_bool(cur *c)
{
    if (c->n - c->i < 4) return -1;
    uint32_t v = rd32(c->p + c->i);
    c->i += 4;
    return v <= 1 ? (int)v : -1;
}

/* UE 10 to 12 (4.25's path hash index and later; UEPAK 2). The primary index at the footer's offset: the mount point,
 * the entry count, the path hash seed, whether the path hash index is there (then its offset, size and SHA-1), whether
 * the full directory index is (the same), the encoded entries (a count of bytes, then them), and the entries that do
 * not encode (a count, then each as earlier versions write it). The FULL DIRECTORY INDEX: a count of folders, each its
 * name, a count of files, and per file its name and where its entry is (>= 0: a place in the encoded entries; < 0:
 * -(index + 1) among the others; version 12's UTF-8 names need not end with a NUL). Entries are taken in its order. Both indexes lie between the primary index and the
 * footer, inside the directory range; the path hash index (hashes of the paths) is not needed and stays there. */
static int ue_parse10(pak *a, uint64_t isz, uint64_t fs, uint32_t zmeth, char *err, size_t errlen)
{
    const unsigned char *d = a->dir;
    uint64_t dn = a->dir_n, io = a->dr[0].at, lim = dn - fs;   /* the indexes' bytes, relative to the directory */
    cur c = { d, isz, 0 };
    if (fstring(&c, &a->mount_at, &a->mount_n, &a->mount_utf16) || c.n - c.i < 12) { seterr(err, errlen, "uepak: the mount point does not read"); return VG_ERR; }
    int32_t ne = (int32_t)rd32(d + c.i);
    c.i += 12;                                             /* the count, the path hash seed */
    if (ne < 0 || (uint32_t)ne > VG_MAX_MEMBERS) { seterr(err, errlen, "uepak: the index holds %d entries", ne); return VG_ERR; }
    uint64_t at[2] = { 0, 0 }, len[2] = { 0, 0 };
    int has[2];
    for (int k = 0; k < 2; ++k) {
        has[k] = ue_bool(&c);
        if (has[k] < 0) { seterr(err, errlen, "uepak: the primary index does not read"); return VG_ERR; }
        if (has[k]) {
            if (c.n - c.i < 36) { seterr(err, errlen, "uepak: the primary index does not read"); return VG_ERR; }
            at[k] = rd64(d + c.i); len[k] = rd64(d + c.i + 8);
            c.i += 36;
            if (at[k] < io + isz || at[k] - io > lim || len[k] > lim - (at[k] - io)) { seterr(err, errlen, "uepak: an index lies outside the directory"); return VG_ERR; }
        }
    }
    if (!has[1]) { seterr(err, errlen, "uepak: no full directory index (the paths are only hashed): not read"); return VG_ERR; }
    if (c.n - c.i < 4) { seterr(err, errlen, "uepak: the primary index does not read"); return VG_ERR; }
    int32_t encn = (int32_t)rd32(d + c.i);
    c.i += 4;
    if (encn < 0 || c.n - c.i < 4 || (uint64_t)encn > c.n - c.i - 4) { seterr(err, errlen, "uepak: the encoded entries do not fit the index"); return VG_ERR; }
    uint64_t enc_at = c.i;
    c.i += (uint64_t)encn;
    int32_t nf = (int32_t)rd32(d + c.i);
    c.i += 4;
    if (nf < 0 || (uint64_t)nf > (c.n - c.i) / 53) { seterr(err, errlen, "uepak: the index holds %d entries that do not encode", nf); return VG_ERR; }
    /* the full directory index: counted first (its files are the entries) */
    cur f = { d, at[1] - io + len[1], at[1] - io };
    uint64_t total = 0;
    if (f.n - f.i < 4) goto fdi_bad;
    int32_t nd = (int32_t)rd32(d + f.i);
    f.i += 4;
    if (nd < 0) goto fdi_bad;
    for (int32_t k = 0; k < nd; ++k) {
        uint64_t sa; uint32_t sn; uint8_t su;
        if (fdi_string(&f, a->ver, &sa, &sn, &su) || f.n - f.i < 4) goto fdi_bad;
        int32_t nfile = (int32_t)rd32(d + f.i);
        f.i += 4;
        if (nfile < 0) goto fdi_bad;
        for (int32_t j = 0; j < nfile; ++j) {
            if (fdi_string(&f, a->ver, &sa, &sn, &su) || f.n - f.i < 4) goto fdi_bad;
            f.i += 4;
            if (++total > VG_MAX_MEMBERS) { seterr(err, errlen, "uepak: more than %u entries", VG_MAX_MEMBERS); return VG_ERR; }
        }
    }
    if (f.i != f.n) goto fdi_bad;
    if (total != (uint64_t)ne) { seterr(err, errlen, "uepak: the full directory index names %llu files, the index %d entries", (unsigned long long)total, ne); return VG_ERR; }
    /* the entries that do not encode, as earlier versions write them (their places, to be taken by the directory's) */
    uint64_t *fat = malloc(((size_t)nf + 1) * sizeof *fat);
    a->ne = (uint32_t)total;
    a->e = calloc(a->ne ? a->ne : 1, sizeof *a->e);
    if (!fat || !a->e) { free(fat); seterr(err, errlen, "uepak: out of memory"); return VG_ERR; }
    for (int32_t k = 0; k < nf; ++k) {
        fat[k] = c.i;
        pent tmp;
        memset(&tmp, 0, sizeof tmp);
        uint64_t nb0 = a->nb;
        int r = ue_legacy(a, &c, &tmp, (uint32_t)k, zmeth, err, errlen);
        a->nb = nb0;                                       /* (parsed again for each file naming it) */
        if (r == -1) { free(fat); seterr(err, errlen, "uepak: the index's entries run past its end"); return VG_ERR; }
        if (r == -2) { free(fat); return VG_ERR; }
    }
    fat[nf] = c.i;
    if (c.i != c.n) { free(fat); seterr(err, errlen, "uepak: the primary index does not end where its footer says"); return VG_ERR; }
    /* the files, in the full directory index's order */
    f.i = at[1] - io + 4;
    uint32_t i = 0;
    for (int32_t k = 0; k < nd; ++k) {
        uint64_t da; uint32_t dl; uint8_t du;
        fdi_string(&f, a->ver, &da, &dl, &du);
        int32_t nfile = (int32_t)rd32(d + f.i);
        f.i += 4;
        for (int32_t j = 0; j < nfile; ++j, ++i) {
            pent *e = &a->e[i];
            uint64_t na; uint32_t nl; uint8_t nu;
            fdi_string(&f, a->ver, &na, &nl, &nu);
            int32_t loc = (int32_t)rd32(d + f.i);
            f.i += 4;
            int r;
            if (loc >= 0) {
                uint64_t used;
                if ((uint64_t)loc >= (uint64_t)encn) { free(fat); seterr(err, errlen, "uepak: file %u's entry is past the encoded entries", i); return VG_ERR; }
                r = ue_encoded(a, d + enc_at + (uint64_t)loc, (uint64_t)encn - (uint64_t)loc, e, i, zmeth, &used, err, errlen);
            } else {
                uint64_t x = (uint64_t)(-(int64_t)loc) - 1;
                if (x >= (uint64_t)nf) { free(fat); seterr(err, errlen, "uepak: file %u's entry is not among those that do not encode", i); return VG_ERR; }
                cur ec = { d, fat[x + 1], fat[x] };
                r = ue_legacy(a, &ec, e, i, zmeth, err, errlen);
            }
            if (r == -1) { free(fat); seterr(err, errlen, "uepak: file %u's entry runs past the index's end", i); return VG_ERR; }
            if (r == -2) { free(fat); return VG_ERR; }
            e->name_at = na; e->name_n = nl; e->utf16 = nu;
            e->dname_at = da; e->dname_n = dl; e->dutf16 = du;
        }
    }
    free(fat);
    return VG_OK;
fdi_bad:
    seterr(err, errlen, "uepak: the full directory index does not read");
    return VG_ERR;
}

static int ue_parse(pak *a, char *err, size_t errlen)
{
    const unsigned char *d = a->dir;
    uint64_t dn = a->dir_n;
    uint32_t ver = 0, variant = 0;
    uint64_t fs;
    if (dn < 44 || !ue_footer(d, dn, &ver, &variant, &fs) || fs > dn) { seterr(err, errlen, "uepak: no footer"); return VG_ERR; }
    const unsigned char *f = d + dn - fs;
    const unsigned char *m = f + (fs == 44 ? 0 : fs == 45 ? 1 : 17);
    a->ver = ver;
    a->variant = variant;
    if (ver >= 10 && a->pv < 2) { seterr(err, errlen, "uepak: version %u (the path hash index of UE 4.25 and later) is not read by UEPAK 1", ver); return VG_ERR; }
    if (ver >= 4 && f[fs == 45 ? 0 : 16]) { seterr(err, errlen, "uepak: the index is encrypted (no key is tried)"); return VG_ERR; }
    if (ver == 9 && m[44]) { seterr(err, errlen, "uepak: a frozen index (version 9) is not read by UEPAK %d", a->pv); return VG_ERR; }
    uint64_t io = rd64(m + 8), isz = rd64(m + 16);
    if (a->ndr != 1 || io != a->dr[0].at || (ver >= 10 ? isz > dn - fs : isz != dn - fs)) { seterr(err, errlen, "uepak: the index is not where its footer says"); return VG_ERR; }
    /* the compression methods' names (version 8 and later): zlib's number among them, 0 when none */
    uint32_t zmeth = 1;
    if (ver >= 8) {
        const unsigned char *names = m + 44 + (ver == 9 ? 1 : 0);
        unsigned k = variant ? 4 : 5;
        zmeth = 0;
        for (unsigned i = 0; i < k && !zmeth; ++i) if (ascii_ieq(names + 32 * i, 32, "zlib")) zmeth = i + 1;
        a->ometh = 0;
        for (unsigned i = 0; a->pv >= 3 && i < k && !a->ometh; ++i) if (ascii_ieq(names + 32 * i, 32, "oodle")) a->ometh = i + 1;
    }
    if (ver >= 10) return ue_parse10(a, isz, fs, zmeth, err, errlen);
    cur c = { d, isz, 0 };
    uint64_t mat;
    if (fstring(&c, &mat, &a->mount_n, &a->mount_utf16) || c.n - c.i < 4) { seterr(err, errlen, "uepak: the mount point does not read"); return VG_ERR; }
    a->mount_at = mat;
    int32_t ne = (int32_t)rd32(d + c.i);
    c.i += 4;
    if (ne < 0 || (uint32_t)ne > VG_MAX_MEMBERS || (uint64_t)ne * 52 > isz) { seterr(err, errlen, "uepak: the index holds %d entries", ne); return VG_ERR; }
    a->ne = (uint32_t)ne;
    a->e = calloc(a->ne ? a->ne : 1, sizeof *a->e);
    if (!a->e) { seterr(err, errlen, "uepak: out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < a->ne; ++i) {
        pent *e = &a->e[i];
        uint64_t nat;
        uint8_t u16;
        if (fstring(&c, &nat, &e->name_n, &u16)) { seterr(err, errlen, "uepak: entry %u's name does not read", i); return VG_ERR; }
        e->name_at = nat;
        e->utf16 = u16;
        int r = ue_legacy(a, &c, e, i, zmeth, err, errlen);
        if (r == -1) goto trunc;
        if (r == -2) return VG_ERR;
    }
    return VG_OK;
trunc:
    seterr(err, errlen, "uepak: the index's entries run past its end");
    return VG_ERR;
}

static int id_parse(pak *a, char *err, size_t errlen)
{
    if (a->ndr != 2 || a->dr[0].at != 0 || a->dr[0].n != 12) { seterr(err, errlen, "idpak: not a PACK's directory"); return VG_ERR; }
    uint64_t n = a->dr[1].n / 64;
    if (n > VG_MAX_MEMBERS) { seterr(err, errlen, "idpak: more than %u files", VG_MAX_MEMBERS); return VG_ERR; }
    a->ne = (uint32_t)n;
    a->e = calloc(n ? n : 1, sizeof *a->e);
    if (!a->e) { seterr(err, errlen, "idpak: out of memory"); return VG_ERR; }
    const unsigned char *d = a->dir + a->dr_src[1];
    for (uint32_t i = 0; i < a->ne; ++i) {
        pent *e = &a->e[i];
        const unsigned char *s = d + 64 * (uint64_t)i;
        const unsigned char *z = memchr(s, 0, 56);
        e->name_at = a->dr_src[1] + 64 * (uint64_t)i;
        e->name_n = z ? (uint32_t)(z - s) : 56;
        e->at = rd32(s + 56);
        e->n = e->un = rd32(s + 60);
        e->kind = K_STORED;
        e->piece = NONE;
        if (e->at > a->size || e->n > a->size - e->at) { seterr(err, errlen, "idpak: file %u runs past the archive's end", i); return VG_ERR; }
    }
    return VG_OK;
}

static int tt_parse(pak *a, char *err, size_t errlen)
{
    if (a->ndr != 2 || a->dr[0].at != 0 || a->dr[0].n != 16 || a->dr[1].n < 4) { seterr(err, errlen, "tentonspak: not a PAK V11's directory"); return VG_ERR; }
    const unsigned char *d = a->dir + a->dr_src[1];
    cur c = { d, a->dr[1].n, 4 };
    uint32_t n = rd32(d);
    if (n > VG_MAX_MEMBERS || (uint64_t)n * 17 > c.n) { seterr(err, errlen, "tentonspak: the index holds %u files", n); return VG_ERR; }
    a->ne = n;
    a->e = calloc(n ? n : 1, sizeof *a->e);
    if (!a->e) { seterr(err, errlen, "tentonspak: out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < n; ++i) {
        pent *e = &a->e[i];
        const unsigned char *z = c.i < c.n ? memchr(d + c.i, 0, (size_t)(c.n - c.i)) : NULL;
        if (!z || (uint64_t)(z - d) + 17 > c.n) { seterr(err, errlen, "tentonspak: file %u's entry runs past the index", i); return VG_ERR; }
        e->name_at = a->dr_src[1] + c.i;
        e->name_n = (uint32_t)(z - (d + c.i));
        c.i = (uint64_t)(z - d) + 1;
        e->at = rd32(d + c.i);
        e->n = e->un = rd32(d + c.i + 4);
        c.i += 16;
        e->kind = K_STORED;
        e->piece = NONE;
        if (e->at > a->size || e->n > a->size - e->at) { seterr(err, errlen, "tentonspak: file %u runs past the archive's end", i); return VG_ERR; }
    }
    return VG_OK;
}

static int cr_parse(pak *a, char *err, size_t errlen)
{
    const unsigned char *d = a->dir;
    if (a->ndr != 1 || a->dr[0].at != 0 || a->dir_n < 15) { seterr(err, errlen, "chromepak: not a resource pack's table"); return VG_ERR; }
    uint32_t v = rd32(d);
    uint64_t n, na = 0, t;
    if (v == 4) { n = rd32(d + 4); t = 9; }
    else if (v == 5) { n = rd16(d + 8); na = rd16(d + 10); t = 12; }
    else { seterr(err, errlen, "chromepak: not version 4 or 5"); return VG_ERR; }
    a->ver = v;
    if (n + na > VG_MAX_MEMBERS || a->ndr != 1 || a->dr[0].n != t + 6 * (n + 1) + 4 * na) { seterr(err, errlen, "chromepak: the table is not its stated size"); return VG_ERR; }
    a->ne = (uint32_t)(n + na);
    a->e = calloc(a->ne ? a->ne : 1, sizeof *a->e);
    if (!a->e) { seterr(err, errlen, "chromepak: out of memory"); return VG_ERR; }
    for (uint64_t i = 0; i < n; ++i) {
        pent *e = &a->e[i];
        const unsigned char *s = d + t + 6 * i;
        uint64_t o0 = rd32(s + 2), o1 = rd32(s + 8);
        if (o1 < o0 || o1 > a->size) { seterr(err, errlen, "chromepak: resource %llu's range is not within the file", (unsigned long long)i); return VG_ERR; }
        e->id = rd16(s);
        e->name_at = NONE;
        e->at = o0;
        e->n = e->un = o1 - o0;
        e->kind = K_STORED;
        e->piece = NONE;
    }
    for (uint64_t i = 0; i < na; ++i) {
        const unsigned char *s = d + t + 6 * (n + 1) + 4 * i;
        uint32_t k = rd16(s + 2);
        if (k >= n) { seterr(err, errlen, "chromepak: alias %llu names no resource", (unsigned long long)i); return VG_ERR; }
        pent *e = &a->e[n + i];
        *e = a->e[k];
        e->id = rd16(s);
    }
    return VG_OK;
}

/* a merge sort of entry indexes by range (stable, no global state) */
static int ent_le(const pent *a, const pent *b, uint32_t i, uint32_t j)
{
    if (a->at != b->at) return a->at < b->at;
    uint64_t x = a->hdr_n + a->n, y = b->hdr_n + b->n;
    if (x != y) return x < y;
    return i < j;
}

static void sort_ents(uint32_t *ix, uint32_t *tmp, size_t n, const pent *e)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_ents(ix, tmp, h, e);
    sort_ents(ix + h, tmp, n - h, e);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) tmp[k++] = ent_le(&e[ix[i]], &e[ix[j]], ix[i], ix[j]) ? ix[i++] : ix[j++];
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

/* The directory dir parsed (format, ranges and size set): entries, blocks, and the regions in container order with
 * their content places. */
static int parse(pak *a, char *err, size_t errlen)
{
    int r = a->fmt == FMT_UE ? ue_parse(a, err, errlen) : a->fmt == FMT_ID ? id_parse(a, err, errlen) :
            a->fmt == FMT_TT ? tt_parse(a, err, errlen) : cr_parse(a, err, errlen);
    if (r != VG_OK) return VG_ERR;
    /* pieces: entries with bytes (UE: every entry has its header) */
    uint32_t *ix = malloc((a->ne ? a->ne : 1) * sizeof *ix), *tmp = malloc((a->ne ? a->ne : 1) * sizeof *tmp);
    a->r = calloc((size_t)a->ne + 3, sizeof *a->r);
    if (!ix || !tmp || !a->r) { free(ix); free(tmp); seterr(err, errlen, "pak: out of memory"); return VG_ERR; }
    size_t m = 0;
    for (uint32_t i = 0; i < a->ne; ++i)
        if (!a->e[i].deleted && a->e[i].hdr_n + a->e[i].n) ix[m++] = i;
    sort_ents(ix, tmp, m, a->e);
    free(tmp);
    /* merge the pieces with the directory ranges, in container order */
    a->nr = 0;
    int di = 0;
    uint64_t end = 0, cat = 0;
    for (size_t i = 0; i <= m; ++i) {
        const pent *f = i < m ? &a->e[ix[i]] : NULL;
        while (di < a->ndr && (!f || a->dr[di].at <= f->at)) {
            if (a->dr[di].n) {
                if (a->dr[di].at < end) { free(ix); seterr(err, errlen, "pak: the directory overlaps a file's data"); return VG_ERR; }
                region *g = &a->r[a->nr++];
                memset(g, 0, sizeof *g);
                g->at = a->dr[di].at; g->n = a->dr[di].n; g->kind = K_DIR; g->ent = (uint32_t)di; g->content_at = cat;
                end = g->at + g->n;
            }
            ++di;
        }
        if (!f) break;
        uint32_t fi = ix[i];
        uint64_t fn = f->hdr_n + f->n;
        if (a->nr && a->r[a->nr - 1].kind != K_DIR) {
            region *q = &a->r[a->nr - 1];
            const pent *p0 = &a->e[q->ent];
            if (f->at == q->at && fn == q->n) {
                if (f->kind != p0->kind || f->un != p0->un || f->hdr_n != p0->hdr_n || (f->kind == K_ZLIB && f->nb != p0->nb)) {
                    free(ix); seterr(err, errlen, "pak: two entries share bytes but not how they are stored"); return VG_ERR;
                }
                a->e[fi].piece = (uint32_t)(a->nr - 1);
                continue;
            }
        }
        if (f->at < end) { free(ix); seterr(err, errlen, "pak: entry %u's bytes at %llu overlap others", fi, (unsigned long long)f->at); return VG_ERR; }
        region *g = &a->r[a->nr];
        memset(g, 0, sizeof *g);
        g->at = f->at; g->n = fn; g->kind = f->kind; g->ent = fi; g->content_at = cat;
        if (f->kind == K_STORED || (f->kind == K_OPAQUE && a->pv >= 7)) g->content_n = f->n;   /* (UEPAK 7: opaque = as shipped) */
        else if (f->kind == K_ZLIB) {
            g->content_n = f->un;
            uint64_t bc = cat;
            for (uint32_t k = 0; k < f->nb; ++k) { a->b[f->blk + k].content_at = bc; bc += a->b[f->blk + k].exp; }
        }
        cat += g->content_n;
        a->e[fi].piece = (uint32_t)a->nr++;
        end = g->at + g->n;
    }
    free(ix);
    if (end > a->size) { seterr(err, errlen, "pak: the regions run past the archive's end"); return VG_ERR; }
    a->content_size = cat;
    return VG_OK;
}

/* Locates, reads and parses a container's directory. */
static int popen_c(int fmt, const vg_reader *c, pak *a, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    a->mount_at = NONE;
    if (locate(fmt, c, a, err, errlen) != VG_OK) return VG_ERR;
    uint64_t n = 0;
    for (int i = 0; i < a->ndr; ++i) { a->dr_src[i] = n; n += a->dr[i].n; }
    if (n > PAK_MAX_DIR) { seterr(err, errlen, "pak: a directory of %llu bytes", (unsigned long long)n); return VG_ERR; }
    a->dir_n = n;
    a->dir = malloc(n ? (size_t)n : 1);
    if (!a->dir) { seterr(err, errlen, "pak: out of memory"); return VG_ERR; }
    for (int i = 0; i < a->ndr; ++i)
        if (rd(c, a->dr[i].at, a->dir + a->dr_src[i], (size_t)a->dr[i].n) != VG_OK) { seterr(err, errlen, "pak: the directory does not read"); pfree(a); return VG_ERR; }
    if (parse(a, err, errlen) != VG_OK) { pfree(a); return VG_ERR; }
    return VG_OK;
}

/* IDPAK's magic is a common word: a Bethesda plugin's AI package record ("PACK", its data size, its flags: Skyrim's
 * PACK records, ESP members, took the size for the directory's offset and flags of 0 for an empty directory, 12-14)
 * passes the header's check alone. A PACK is recognised only with at least one directory entry, and each of its first
 * ID_SNIFF entries a name (a first byte that is not NUL, no control byte before its NUL or the field's end) and its
 * bytes inside the file (after the header, unless it has none). Recognition only: what IDPAK 1 lists, decodes and
 * encodes is unchanged. */
#define ID_SNIFF 1024u
static int id_plausible(const vg_reader *c, const pak *a)
{
    uint64_t n = a->dr[1].n / 64;
    if (n == 0) return 0;
    if (n > ID_SNIFF) n = ID_SNIFF;
    unsigned char *d = malloc((size_t)n * 64);
    if (!d) return 0;
    int ok = rd(c, a->dr[1].at, d, (size_t)n * 64) == VG_OK;
    for (uint64_t i = 0; ok && i < n; ++i) {
        const unsigned char *s = d + 64 * i;
        if (s[0] == 0) ok = 0;
        for (int k = 0; ok && k < 56 && s[k]; ++k)
            if (s[k] < 0x20 || s[k] == 0x7F) ok = 0;
        uint64_t at = rd32(s + 56), sz = rd32(s + 60);
        if ((sz && at < 12) || at > a->size || sz > a->size - at) ok = 0;
    }
    free(d);
    return ok;
}

static int recognise_fmt(int fmt, const vg_reader *c)
{
    pak a;
    memset(&a, 0, sizeof a);
    if (FMT_OF(fmt) == FMT_CR) {
        /* a weak magic: the whole table must parse (every range within the file, after the table, in order) */
        char e[8];
        if (popen_c(fmt, c, &a, e, sizeof e) != VG_OK) return 0;
        int ok = a.ne > 0;
        pfree(&a);
        return ok;
    }
    char e[8];
    int ok = locate(fmt, c, &a, e, sizeof e) == VG_OK;
    if (ok && FMT_OF(fmt) == FMT_ID) ok = id_plausible(c, &a);
    return ok;
}

static int ue_recognise(const vg_reader *c) { return recognise_fmt(FMT_UE, c); }
static int ue2_recognise(const vg_reader *c) { return recognise_fmt(FMT_UE2, c); }
static int ue3_recognise(const vg_reader *c) { return recognise_fmt(FMT_UE3, c); }
static int ue4_recognise(const vg_reader *c) { return recognise_fmt(FMT_UE4, c); }
static int ue5_recognise(const vg_reader *c) { return recognise_fmt(FMT_UE5, c); }
static int ue6_recognise(const vg_reader *c) { return recognise_fmt(FMT_UE6, c); }
static int ue7_recognise(const vg_reader *c) { return recognise_fmt(FMT_UE7, c); }
static int id_recognise(const vg_reader *c) { return recognise_fmt(FMT_ID, c); }
static int tt_recognise(const vg_reader *c) { return recognise_fmt(FMT_TT, c); }
static int cr_recognise(const vg_reader *c) { return recognise_fmt(FMT_CR, c); }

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

static size_t put_cp(char *o, uint32_t u)
{
    if (u < 0x80) { o[0] = (char)u; return 1; }
    if (u < 0x800) { o[0] = (char)(0xC0 | u >> 6); o[1] = (char)(0x80 | (u & 63)); return 2; }
    if (u < 0x10000) { o[0] = (char)(0xE0 | u >> 12); o[1] = (char)(0x80 | ((u >> 6) & 63)); o[2] = (char)(0x80 | (u & 63)); return 3; }
    o[0] = (char)(0xF0 | u >> 18); o[1] = (char)(0x80 | ((u >> 12) & 63)); o[2] = (char)(0x80 | ((u >> 6) & 63)); o[3] = (char)(0x80 | (u & 63));
    return 4;
}

/* raw 8-bit bytes as UTF-8 (as they are, or from Windows-1252), appended at tmp + t (tmp: 3n more); the new t */
static size_t to_utf8(const unsigned char *raw, size_t n, char *tmp, size_t t)
{
    if (utf8_valid(raw, n)) { memcpy(tmp + t, raw, n); return t + n; }
    for (size_t i = 0; i < n; ++i) {
        unsigned c = raw[i];
        unsigned u = c < 0x80 ? c : c < 0xA0 ? CP1252[c - 0x80] : c;
        if (!u && c) { t += put_hex(tmp + t, c); continue; }
        t += put_cp(tmp + t, u);
    }
    return t;
}

/* n UTF-16LE code units as UTF-8 at tmp + t (tmp: 6n more); a lone surrogate as %XX%XX; the new t */
static size_t u16_to_utf8(const unsigned char *raw, size_t n, char *tmp, size_t t)
{
    for (size_t i = 0; i < n; ++i) {
        uint32_t u = rd16(raw + 2 * i);
        if (u >= 0xD800 && u < 0xDC00 && i + 1 < n) {
            uint32_t l = rd16(raw + 2 * i + 2);
            if (l >= 0xDC00 && l < 0xE000) { t += put_cp(tmp + t, 0x10000 + ((u - 0xD800) << 10) + (l - 0xDC00)); ++i; continue; }
        }
        if (u >= 0xD800 && u < 0xE000) { t += put_hex(tmp + t, u & 0xFF); t += put_hex(tmp + t, u >> 8); continue; }
        t += put_cp(tmp + t, u);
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

typedef struct item { const char *p; uint32_t n, ent; } item;   /* ent: NONE for a folder */

static int cmp_item(const void *x, const void *y)
{
    const item *a = x, *b = y;
    uint32_t n = a->n < b->n ? a->n : b->n;
    int c = memcmp(a->p, b->p, n);
    if (c) return c;
    return a->n < b->n ? -1 : a->n > b->n;
}

static int listed(const pent *e) { return !e->deleted && e->kind != K_OPAQUE; }

/* an entry's name as UTF-8 at tmp (its mount point first) */
static size_t ent_name(const pak *a, const pent *e, char *tmp)
{
    size_t t = 0;
    if (e->name_at == NONE) return (size_t)snprintf(tmp, 16, "%u", e->id);
    if (a->fmt == FMT_UE && a->mount_at != NONE) {
        /* the mount point without its leading "../" parts (relative to the binaries' folder, three down) */
        size_t mt = a->mount_utf16 ? u16_to_utf8(a->dir + a->mount_at, a->mount_n, tmp, 0) : to_utf8(a->dir + a->mount_at, a->mount_n, tmp, 0);
        size_t s = 0;
        while (mt - s >= 3 && tmp[s] == '.' && tmp[s + 1] == '.' && (tmp[s + 2] == '/' || tmp[s + 2] == '\\')) s += 3;
        memmove(tmp, tmp + s, mt - s);
        t = mt - s;
        if (t) tmp[t++] = '/';
    }
    if (a->fmt == FMT_UE && a->ver >= 10) {
        /* its folder's name (it ends with '/', the top one is "/") */
        t = e->dutf16 ? u16_to_utf8(a->dir + e->dname_at, e->dname_n, tmp, t) : to_utf8(a->dir + e->dname_at, e->dname_n, tmp, t);
        tmp[t++] = '/';
    }
    return e->utf16 ? u16_to_utf8(a->dir + e->name_at, e->name_n, tmp, t) : to_utf8(a->dir + e->name_at, e->name_n, tmp, t);
}

static int ue7_prepare(pak *a, const vg_reader *c, char *err, size_t errlen);

static int list_fmt(int fmt, const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pak a;
    if (popen_c(fmt, c, &a, err, errlen) != VG_OK) return VG_ERR;
    if (ue7_prepare(&a, c, err, errlen) != VG_OK) { pfree(&a); return VG_ERR; }
    int rc = VG_ERR;
    pool P = { 0 };
    htab taken = { 0 }, dups = { 0 };
    /* a name of up to 4 * VG_MAX_PATH code units, its mount point and (UE 10+) its folder as long, 6 bytes each as UTF-8 at most */
    size_t tmpn = 6u * 12u * VG_MAX_PATH + 64;
    char *tmp = malloc(tmpn), *out = malloc(3 * tmpn), *pbuf = malloc(VG_MAX_PATH + 1);
    char **path = calloc(a.ne ? a.ne : 1, sizeof *path);
    uint32_t *plen = calloc(a.ne ? a.ne : 1, sizeof *plen);
    item *it = NULL;
    uint64_t nfolders = 0, prefix_h[VG_MAX_PATH / 2 + 2];
    uint32_t prefix_n[VG_MAX_PATH / 2 + 2];
    if (!tmp || !out || !pbuf || !path || !plen || ht_init(&taken) || ht_init(&dups)) { seterr(err, errlen, "pak: out of memory"); goto done; }
    for (uint32_t i = 0; i < a.ne; ++i) {
        /* (UEPAK 7: an opaque entry is one damaged as shipped, listed as "<path>.<its method>" with its data as it is) */
        int shipped = a.pv >= 7 && a.fmt == FMT_UE && !a.e[i].deleted && a.e[i].kind == K_OPAQUE;
        if (!listed(&a.e[i]) && !shipped) continue;
        size_t t = ent_name(&a, &a.e[i], tmp);
        size_t n = clean_path(tmp, t, out);
        if (n == 0) { memcpy(out, "%2E", 3); n = 3; }
        if (shipped) {
            static const char *const SUF[4] = { ".stored", ".zlib", ".oodle", ".compressed" };
            size_t sl = strlen(SUF[a.e[i].mk & 3]);
            memcpy(out + n, SUF[a.e[i].mk & 3], sl);
            n += sl;
        }
        if (n > VG_MAX_PATH) { seterr(err, errlen, "pak: entry %u's path is longer than %u bytes", i, VG_MAX_PATH); goto done; }
        path[i] = pool_alloc(&P, n + 1);
        if (!path[i]) { seterr(err, errlen, "pak: the paths take too much memory"); goto done; }
        memcpy(path[i], out, n);
        path[i][n] = 0;
        plen[i] = (uint32_t)n;
    }
    for (uint32_t i = 0; i < a.ne; ++i) {
        if (!path[i]) continue;
        int np = 0;
        uint64_t h = 0xcbf29ce484222325ull;
        for (uint32_t k = 0; k < plen[i]; ++k) {
            if (path[i][k] == '/') { prefix_h[np] = h; prefix_n[np++] = k; }
            h = fnv_step(h, (unsigned char)path[i][k]);
        }
        while (np-- > 0) {
            int added;
            if (!ht_add(&taken, path[i], prefix_n[np], prefix_h[np], 1, &added)) { seterr(err, errlen, "pak: out of memory"); goto done; }
            if (!added) break;
            if (++nfolders > VG_MAX_MEMBERS) { seterr(err, errlen, "pak: more than %u folders", VG_MAX_MEMBERS); goto done; }
        }
    }
    uint64_t nfiles = 0;
    for (uint32_t i = 0; i < a.ne; ++i) {
        if (!path[i]) continue;
        ++nfiles;
        int added;
        uint64_t h = fnv(path[i], plen[i]);
        if (!ht_add(&taken, path[i], plen[i], h, 2, &added)) { seterr(err, errlen, "pak: out of memory"); goto done; }
        if (added) continue;
        hslot *d = ht_add(&dups, path[i], plen[i], h, 2, &added);
        if (!d) { seterr(err, errlen, "pak: out of memory"); goto done; }
        for (;;) {
            char suffix[16];
            int sl = snprintf(suffix, sizeof suffix, "~%u", d->v++);
            if (plen[i] + (size_t)sl > VG_MAX_PATH) { seterr(err, errlen, "pak: a renamed duplicate's path is too long"); goto done; }
            char *p = pool_alloc(&P, plen[i] + (size_t)sl + 1);
            if (!p) { seterr(err, errlen, "pak: the paths take too much memory"); goto done; }
            memcpy(p, path[i], plen[i]);
            memcpy(p + plen[i], suffix, (size_t)sl + 1);
            uint32_t pn = plen[i] + (uint32_t)sl;
            if (!ht_add(&taken, p, pn, fnv(p, pn), 2, &added)) { seterr(err, errlen, "pak: out of memory"); goto done; }
            if (added) { path[i] = p; plen[i] = pn; break; }
        }
    }
    if (nfolders + nfiles > VG_MAX_MEMBERS) { seterr(err, errlen, "pak: more than %u members", VG_MAX_MEMBERS); goto done; }
    uint64_t ni = 0;
    it = calloc((size_t)(nfolders + nfiles) + 1, sizeof *it);
    if (!it) { seterr(err, errlen, "pak: out of memory"); goto done; }
    for (size_t i = 0; i < taken.cap; ++i)
        if (taken.t[i].p && taken.t[i].v == 1) { it[ni].p = taken.t[i].p; it[ni].n = taken.t[i].n; it[ni++].ent = NONE; }
    for (uint32_t i = 0; i < a.ne; ++i) if (path[i]) { it[ni].p = path[i]; it[ni].n = plen[i]; it[ni++].ent = i; }
    qsort(it, (size_t)ni, sizeof *it, cmp_item);
    for (uint64_t i = 0; i < ni; ++i) {
        vg_member m;
        vg_extent x;
        memset(&m, 0, sizeof m);
        memcpy(pbuf, it[i].p, it[i].n);
        pbuf[it[i].n] = 0;
        m.path = pbuf;
        if (it[i].ent == NONE) m.kind = VG_DIR;
        else {
            const pent *e = &a.e[it[i].ent];
            m.kind = VG_FILE;
            m.where = VG_IN_CONTENT;
            if (e->piece != NONE && a.r[e->piece].content_n) {
                x.at = a.r[e->piece].content_at;
                x.n = a.r[e->piece].content_n;
                m.size = x.n;
                m.nextents = 1;
                m.extents = &x;
            }
        }
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "pak: listing stopped by its caller"); goto done; }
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
    pfree(&a);
    return rc;
}

static int ue_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_UE, c, fn, u, e, n); }
static int ue2_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_UE2, c, fn, u, e, n); }
static int ue3_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_UE3, c, fn, u, e, n); }
static int ue4_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_UE4, c, fn, u, e, n); }
static int ue5_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_UE5, c, fn, u, e, n); }
static int ue6_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_UE6, c, fn, u, e, n); }
static int ue7_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_UE7, c, fn, u, e, n); }
static int id_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_ID, c, fn, u, e, n); }
static int tt_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_TT, c, fn, u, e, n); }
static int cr_list(const vg_reader *c, vg_member_fn fn, void *u, char *e, size_t n) { return list_fmt(FMT_CR, c, fn, u, e, n); }

/* ---- the layout: every byte of the container and where it comes from ------------------------------------------- */

enum { S_ZERO, S_REC, S_DIR, S_HDR, S_CON, S_ZHDR, S_UNIT, S_ADLER, S_OOD };
typedef struct seg { uint64_t at, n, src; uint32_t kind, x; } seg;   /* x: an entry (S_HDR) or a block (S_UNIT, S_ADLER) */

typedef struct segs { seg *s; size_t n, cap; int oom; } segs;
static void sg_add(segs *S, uint64_t at, uint64_t n, uint32_t kind, uint64_t src, uint32_t x)
{
    if (!n || S->oom) return;
    if (S->n == S->cap) {
        size_t c = S->cap ? S->cap * 2 : 1024;
        seg *q = realloc(S->s, c * sizeof *q);
        if (!q) { S->oom = 1; return; }
        S->s = q;
        S->cap = c;
    }
    seg *g = &S->s[S->n++];
    g->at = at; g->n = n; g->kind = kind; g->src = src; g->x = x;
}

/* The segments of a parsed archive whose flags are set (regions, blocks, final), its record bodies from record byte 0;
 * the record bytes they take in *rec_n. VG_ERR when the flags do not fit the regions. */
static int layout(const pak *a, segs *S, uint64_t *rec_n)
{
    uint64_t pos = 0, rat = 0;
    for (uint64_t i = 0; i < a->nr; ++i) {
        const region *g = &a->r[i];
        if (g->at > pos) {
            if (g->flags & F_GAPK) { sg_add(S, pos, g->at - pos, S_REC, rat, 0); rat += g->at - pos; }
            else sg_add(S, pos, g->at - pos, S_ZERO, 0, 0);
        } else if (g->flags & F_GAPK) return VG_ERR;
        if (g->kind == K_DIR) {
            if (g->flags & ~F_GAPK) return VG_ERR;
            sg_add(S, g->at, g->n, S_DIR, a->dr_src[g->ent], 0);
            pos = g->at + g->n;
            continue;
        }
        const pent *e = &a->e[g->ent];
        if ((uint32_t)(g->flags >> F_KIND_SHIFT) != g->kind) return VG_ERR;
        if ((g->flags & (F_HDRK | F_HOFF)) && (a->fmt != FMT_UE || (g->flags & F_HDRK && g->flags & F_HOFF))) return VG_ERR;
        if ((g->flags & F_DGAPK) && g->kind != K_ZLIB) return VG_ERR;
        if (e->hdr_n) {
            if (g->flags & F_HDRK) { sg_add(S, g->at, e->hdr_n, S_REC, rat, 0); rat += e->hdr_n; }
            else sg_add(S, g->at, e->hdr_n, S_HDR, e->ser_at, g->ent | (g->flags & F_HOFF ? 0x80000000u : 0));
        }
        uint64_t ds = g->at + e->hdr_n;
        if (g->kind == K_STORED) sg_add(S, ds, e->n, S_CON, g->content_at, 0);
        else if (g->kind == K_OPAQUE && a->pv >= 7) sg_add(S, ds, e->n, S_CON, g->content_at, 0);   /* (layout 6: as shipped) */
        else if (g->kind == K_OPAQUE) { sg_add(S, ds, e->n, S_REC, rat, 0); rat += e->n; }
        else {
            uint64_t p = ds;
            for (uint32_t k = 0; k < e->nb; ++k) {
                const pblk *b = &a->b[e->blk + k];
                if (b->at > p) {
                    if (b->flags & B_GAPK) { sg_add(S, p, b->at - p, S_REC, rat, 0); rat += b->at - p; }
                    else sg_add(S, p, b->at - p, S_ZERO, 0, 0);
                } else if (b->flags & B_GAPK) return VG_ERR;
                if (b->flags & B_RAW) {
                    if ((b->flags & ~(B_RAW | B_GAPK)) || a->pv >= 7) return VG_ERR;   /* (layout 6 keeps no block) */
                    sg_add(S, b->at, b->n, S_REC, rat, 0);
                    rat += b->n;
                } else if (b->oodle) {
                    /* an Oodle block: made whole from its record (oodle.h) and its decoded bytes */
                    if ((b->flags & ~B_GAPK) || b->unit_n == 0 || b->n > OOD_MAX_BLOCK || b->exp > OOD_MAX_BLOCK) return VG_ERR;
                    sg_add(S, b->at, b->n, S_OOD, rat, (uint32_t)(e->blk + k));
                    rat += b->unit_n;
                } else {
                    if (b->unit_n == 0 || b->tail_n > b->n - 2 || b->n - 2 - b->tail_n == 0 || b->pad > b->exp) return VG_ERR;
                    if (b->flags & B_ZHDR) { sg_add(S, b->at, 2, S_REC, rat, 0); rat += 2; }
                    else sg_add(S, b->at, 2, S_ZHDR, 0, 0);
                    /* the unit's record bytes come first; the stream is made from them */
                    sg_add(S, b->at + 2, b->n - 2 - b->tail_n, S_UNIT, rat, (uint32_t)(e->blk + k));
                    rat += b->unit_n;
                    if (b->flags & B_TAIL) { sg_add(S, b->at + b->n - b->tail_n, b->tail_n, S_REC, rat, 0); rat += b->tail_n; }
                    else if (b->tail_n != 4) return VG_ERR;
                    else sg_add(S, b->at + b->n - 4, 4, S_ADLER, 0, (uint32_t)(e->blk + k));
                }
                p = b->at + b->n;
            }
            uint64_t de = ds + e->n;
            if (de > p) {
                if (g->flags & F_DGAPK) { sg_add(S, p, de - p, S_REC, rat, 0); rat += de - p; }
                else sg_add(S, p, de - p, S_ZERO, 0, 0);
            } else if (g->flags & F_DGAPK) return VG_ERR;
        }
        pos = g->at + g->n;
    }
    if (pos < a->size) {
        if (a->final_flags & 1) { sg_add(S, pos, a->size - pos, S_REC, rat, 0); rat += a->size - pos; }
        else sg_add(S, pos, a->size - pos, S_ZERO, 0, 0);
    } else if (a->final_flags & 1) return VG_ERR;
    if (a->final_flags > 1) return VG_ERR;
    if (S->oom) return VG_ERR;
    *rec_n = rat;
    return VG_OK;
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

/* 1: the container's bytes [at, at + n) are all zero; 0: not; -1: they do not read */
static int all_zero(const vg_reader *c, uint64_t at, uint64_t n, unsigned char *buf, size_t bufn)
{
    while (n) {
        size_t k = n < bufn ? (size_t)n : bufn;
        if (rd(c, at, buf, k) != VG_OK) return -1;
        for (size_t i = 0; i < k; ++i) if (buf[i]) return 0;
        at += k;
        n -= k;
    }
    return 1;
}

/* A gap: its flag (1: kept, its bytes written to the record), or -1 on an error. */
static int do_gap(const vg_reader *c, uint64_t at, uint64_t n, vg_writer *record, unsigned char *buf, size_t bufn)
{
    if (!n) return 0;
    int z = all_zero(c, at, n, buf, bufn);
    if (z < 0) return -1;
    if (z) return 0;
    return copy_range(c, at, n, record, buf, bufn) == VG_OK ? 1 : -1;
}

/* Inflates the raw deflate stream at [at, at + n) without keeping its bytes: the bytes it uses and makes, their
 * Adler-32. 1: a whole stream of at most max bytes; 0: none. */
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

/* ---- UEPAK 7 (arc-oodle-e): exact or refused --------------------------------------------------------------------- */

/* every region's (and zlib block's) place in the content again, after UEPAK 7 has made damaged entries opaque */
static void recontent(pak *a)
{
    uint64_t cat = 0;
    for (uint64_t i = 0; i < a->nr; ++i) {
        region *g = &a->r[i];
        g->content_at = cat;
        g->content_n = 0;
        if (g->kind == K_DIR) continue;
        const pent *f = &a->e[g->ent];
        if (g->kind == K_STORED || (g->kind == K_OPAQUE && a->pv >= 7)) g->content_n = f->n;
        else if (g->kind == K_ZLIB) {
            g->content_n = f->un;
            uint64_t bc = cat;
            for (uint32_t k = 0; k < f->nb; ++k) { a->b[f->blk + k].content_at = bc; bc += a->b[f->blk + k].exp; }
        }
        cat += g->content_n;
    }
    a->content_size = cat;
}

/* region i (a zlib-kind piece) made opaque: as shipped, its data in the content (UEPAK 7's damaged entry) */
static void make_opaque(pak *a, uint64_t i)
{
    a->r[i].kind = K_OPAQUE;
    for (uint32_t k = 0; k < a->ne; ++k) if (a->e[k].piece == (uint32_t)i) a->e[k].kind = K_OPAQUE;
}

/* UEPAK 7's look at a parsed UE pak before it lists or decodes: an encrypted entry or one of a method it does not read
 * refuses the archive; an entry damaged as shipped (a stored entry whose sizes differ, a block table that does not fit
 * its data, a zlib block that does not inflate to at most its size, an Oodle block oodle.h does not decode to its size)
 * becomes opaque, its data in the content as it is (a zlib block is damaged too when it inflates to fewer bytes than
 * its size, or is not followed by exactly its own Adler-32); an Oodle block that decodes but is in none of oodle.h's FORMS (an
 * LZ or entropy chunk: Oodle's own encoder decisions) refuses the archive. Zlib blocks are checked against the zlib
 * family by decode (a block no setting makes refuses it there). VG_OK, or VG_ERR with err set. */
static int ue7_prepare(pak *a, const vg_reader *c, char *err, size_t errlen)
{
    if (a->fmt != FMT_UE || a->pv < 7) return VG_OK;
    int rc = VG_ERR, changed = 0;
    size_t bufn = 1u << 20;
    unsigned char *ib = malloc(bufn), *ob = malloc(bufn), *os = NULL, *od = NULL;
    if (!ib || !ob) { seterr(err, errlen, "pak: out of memory"); goto out; }
    for (uint64_t i = 0; i < a->nr; ++i) {
        region *g = &a->r[i];
        if (g->kind == K_DIR || g->kind == K_STORED) continue;
        const pent *e = &a->e[g->ent];
        if (g->kind == K_OPAQUE) {
            if (e->why == 1) { seterr(err, errlen, "uepak: entry %u is encrypted (no key is tried), and UEPAK 7 keeps no bytes as they are", g->ent); goto out; }
            if (e->why == 2) { seterr(err, errlen, "uepak: entry %u is compressed with a method UEPAK 7 does not read, and it keeps no bytes as they are", g->ent); goto out; }
            continue;   /* damaged as shipped */
        }
        int damaged = 0;
        for (uint32_t k = 0; k < e->nb && !damaged; ++k) {
            const pblk *b = &a->b[e->blk + k];
            if (b->oodle) {
                if (b->n > OOD_MAX_BLOCK || b->exp > OOD_MAX_BLOCK) { seterr(err, errlen, "uepak: entry %u's Oodle block %u is over %u bytes", g->ent, k, OOD_MAX_BLOCK); goto out; }
                if (!os) { os = malloc(OOD_MAX_BLOCK); od = malloc(OOD_MAX_BLOCK); }
                if (!os || !od) { seterr(err, errlen, "pak: out of memory"); goto out; }
                char why[256];
                if (rd(c, b->at, os, (size_t)b->n) != VG_OK) { seterr(err, errlen, "pak: an Oodle block does not read"); goto out; }
                if (ood_decode(os, (size_t)b->n, od, (size_t)b->exp, why, sizeof why) != 0) { damaged = 1; break; }
                unsigned char *fr = NULL;
                size_t frn = 0;
                if (ood_form(os, (size_t)b->n, od, (size_t)b->exp, &fr, &frn) != 0) {
                    seterr(err, errlen, "uepak: entry %u's Oodle block %u (byte %llu, %llu bytes for %llu) is a Kraken LZ or entropy chunk: no encoder here makes Oodle's compression again exactly, and UEPAK 7 keeps no parse",
                           g->ent, k, (unsigned long long)b->at, (unsigned long long)b->n, (unsigned long long)b->exp);
                    goto out;
                }
                free(fr);
                continue;
            }
            unsigned char h2[2];
            uint64_t used = 0, made = 0;
            uint32_t ad = 0;
            int ok = rd(c, b->at, h2, 2) == VG_OK && (h2[0] & 0x0F) == 8 && (h2[0] >> 4) <= 7 && !(h2[1] & 0x20) &&
                     ((unsigned)h2[0] << 8 | h2[1]) % 31 == 0 && zpre(c, b->at + 2, b->n - 2, b->exp, &used, &made, &ad, ib, ob, bufn);
            /* and to exactly its size, followed by exactly its own Adler-32 (else it fails its own check) */
            unsigned char tb[4];
            ok = ok && made == b->exp && used == b->n - 6 && rd(c, b->at + 2 + used, tb, 4) == VG_OK &&
                 ((uint32_t)tb[0] << 24 | (uint32_t)tb[1] << 16 | (uint32_t)tb[2] << 8 | tb[3]) == ad;
            if (!ok) damaged = 1;
        }
        if (damaged) { make_opaque(a, i); changed = 1; }
    }
    if (changed) recontent(a);
    rc = VG_OK;
out:
    free(ib); free(ob); free(os); free(od);
    return rc;
}

typedef struct stats { uint64_t stored, zlib, opaque, zfam, ztok, raw, oodle; } stats;

/* the record layouts a plugin version closes: 1 (every version), 2 (UEPAK 3: Oodle blocks as units, OOD/1 records),
 * 3 (UEPAK 4: the same, OOD/2 records: the parse by oodle.h's model) */
static int layout_ok(int pv, uint32_t lay) { return lay == 1 || (lay == 2 && pv >= 3) || (lay == 3 && pv >= 4) || (lay == 4 && pv >= 5) || (lay == 5 && pv >= 6) || (lay == 6 && pv >= 7); }

static void put_index(vbuf *x, const pak *a)
{
    vb_v(x, (uint64_t)a->fmt);
    vb_v(x, a->ver);
    vb_v(x, a->variant);
    vb_v(x, (uint64_t)a->ndr);
    for (int i = 0; i < a->ndr; ++i) { vb_v(x, a->dr[i].at); vb_v(x, a->dr[i].n); }
    vb_v(x, a->zhdr);
    vb_v(x, a->nr);
    for (uint64_t i = 0; i < a->nr; ++i) {
        const region *g = &a->r[i];
        vb_v(x, g->flags);
        if (g->kind != K_ZLIB) continue;
        const pent *e = &a->e[g->ent];
        for (uint32_t k = 0; k < e->nb; ++k) {
            const pblk *b = &a->b[e->blk + k];
            vb_v(x, b->flags);
            if (b->flags & B_RAW) continue;
            vb_v(x, b->unit_n);
            if (b->oodle) continue;
            if (b->flags & B_TAIL) vb_v(x, b->tail_n);
            if (b->flags & B_PAD) vb_v(x, b->pad);
        }
    }
    vb_v(x, a->final_flags);
}

/* zlib-compressed bytes out of the record [at, at + zn) into a buffer of n bytes; NULL when they do not */
static unsigned char *unz(const vg_reader *record, uint64_t at, uint64_t zn, uint64_t n)
{
    if (zn > n + n / 100 + 1024 || n > zn * 1032 + 1024 || n > ((uint64_t)1 << 32)) return NULL;
    unsigned char *z = malloc(zn ? (size_t)zn : 1), *o = malloc(n ? (size_t)n : 1);
    if (!z || !o || rd(record, at, z, (size_t)zn) != VG_OK) { free(z); free(o); return NULL; }
    uLongf got = (uLongf)n;
    int r = uncompress(o, &got, z, (uLong)zn);
    free(z);
    if (r != Z_OK || got != n) { free(o); return NULL; }
    return o;
}

/* The record's trailer, directory and index read, parsed and checked: the archive with every flag set, and its
 * segments. */
typedef struct lay { pak a; segs S; uint64_t container_size, content_size, dir_at, dir_zn, index_n, bodies; } lay;
static void free_lay(lay *L) { pfree(&L->a); free(L->S.s); memset(L, 0, sizeof *L); }

static int load_layout(int fmt, const vg_reader *record, uint64_t content_size, lay *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    unsigned char t[TRAILER];
    int pv = PV_OF(fmt);
    fmt = FMT_OF(fmt);
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0 || rd32(t + 8) != (uint32_t)fmt || !layout_ok(pv, rd32(t + 12))) {
        seterr(err, errlen, "pak: the record is not a record of this plugin"); return VG_ERR;
    }
    if (rd32(t + 12) == 1 && pv >= 3) pv = 2;   /* UEPAK 3 and 4 close layout 1 (UEPAK 2's) as UEPAK 2 does */
    else if (pv >= 7 && rd32(t + 12) < 6) pv = (int)rd32(t + 12) + 1;   /* UEPAK 7 closes layouts 2-5 as UEPAK 3-6 do */
    L->container_size = rd64(t + 16); L->content_size = rd64(t + 24); L->dir_at = rd64(t + 32); L->dir_zn = rd64(t + 40);
    uint64_t dir_n = rd64(t + 48);
    L->index_n = rd64(t + 56);
    uint64_t rend = record->size - TRAILER;
    if (L->content_size != content_size) { seterr(err, errlen, "pak: the content is not the size its record says"); return VG_ERR; }
    if (L->dir_at > rend || L->dir_zn > rend - L->dir_at || L->index_n != rend - L->dir_at - L->dir_zn || dir_n > PAK_MAX_DIR || dir_n > L->container_size) {
        seterr(err, errlen, "pak: the record's trailer is not consistent"); return VG_ERR;
    }
    pak *a = &L->a;
    a->fmt = fmt;
    a->pv = pv;
    a->size = L->container_size;
    a->mount_at = NONE;
    a->dir_n = dir_n;
    a->dir = unz(record, L->dir_at, L->dir_zn, dir_n);
    if (!a->dir) { seterr(err, errlen, "pak: the record's directory does not decompress"); return VG_ERR; }
    /* the index: its own size first (a varint), then its bytes */
    unsigned char hb[10];
    size_t hn = L->index_n < 10 ? (size_t)L->index_n : 10, hi = 0;
    uint64_t xn;
    if (rd(record, L->dir_at + L->dir_zn, hb, hn) != VG_OK || iv(hb, hn, &hi, &xn) || xn > (uint64_t)1 << 32) { seterr(err, errlen, "pak: the record's index does not read"); return VG_ERR; }
    unsigned char *x = unz(record, L->dir_at + L->dir_zn + hi, L->index_n - hi, xn);
    if (!x) { seterr(err, errlen, "pak: the record's index does not decompress"); return VG_ERR; }
    size_t i = 0, n = (size_t)xn;
    uint64_t v[4];
    int bad = iv(x, n, &i, &v[0]) || iv(x, n, &i, &v[1]) || iv(x, n, &i, &v[2]) || iv(x, n, &i, &v[3]) ||
              v[0] != (uint64_t)fmt || v[3] < 1 || v[3] > 2;
    if (!bad) {
        a->ndr = (int)v[3];
        uint64_t src = 0;
        for (int k = 0; k < a->ndr && !bad; ++k) {
            bad = iv(x, n, &i, &a->dr[k].at) || iv(x, n, &i, &a->dr[k].n) || a->dr[k].at > a->size || a->dr[k].n > a->size - a->dr[k].at;
            a->dr_src[k] = src;
            src += a->dr[k].n;
        }
        bad = bad || src != dir_n;
    }
    if (bad) { free(x); seterr(err, errlen, "pak: the record's index is not consistent"); return VG_ERR; }
    if (parse(a, err, errlen) != VG_OK) { free(x); return VG_ERR; }
    if (a->ver != v[1] || a->variant != v[2]) { free(x); seterr(err, errlen, "pak: the record's directory is not of its stated version"); return VG_ERR; }
    uint64_t zh, nr, f = 0;
    int reopaque = 0;
    bad = iv(x, n, &i, &zh) || zh > 0xFFFF || iv(x, n, &i, &nr) || nr != a->nr;
    a->zhdr = (uint32_t)zh;
    for (uint64_t k = 0; !bad && k < a->nr; ++k) {
        region *g = &a->r[k];
        if (iv(x, n, &i, &f) || f > F_ALL) { bad = 1; break; }
        g->flags = (uint32_t)f;
        /* (layout 6: an entry damaged as shipped is opaque, its data in the content) */
        if (a->pv >= 7 && g->kind == K_ZLIB && (f >> F_KIND_SHIFT) == K_OPAQUE) { make_opaque(a, k); reopaque = 1; }
        if (g->kind != K_ZLIB) continue;
        const pent *e = &a->e[g->ent];
        for (uint32_t j = 0; !bad && j < e->nb; ++j) {
            pblk *b = &a->b[e->blk + j];
            if (iv(x, n, &i, &f) || f > B_ALL) { bad = 1; break; }
            b->flags = (uint32_t)f;
            b->unit_n = b->tail_n = b->pad = 0;
            if (f & B_RAW) continue;
            if (iv(x, n, &i, &b->unit_n)) { bad = 1; break; }
            if (b->oodle) continue;
            if (f & B_TAIL) { if (iv(x, n, &i, &b->tail_n)) bad = 1; }
            else b->tail_n = 4;
            if (!bad && (f & B_PAD) && (iv(x, n, &i, &b->pad) || b->pad == 0)) bad = 1;
        }
    }
    bad = bad || iv(x, n, &i, &f) || i != n;
    a->final_flags = (uint32_t)f;
    free(x);
    if (reopaque) recontent(a);
    if (bad || a->content_size != content_size) { seterr(err, errlen, "pak: the record's index is not consistent"); return VG_ERR; }
    if (layout(a, &L->S, &L->bodies) != VG_OK || L->bodies != L->dir_at) { seterr(err, errlen, "pak: the record's index does not fit its directory"); return VG_ERR; }
    /* the segments tile the container, and every record or content byte they name is there */
    uint64_t at = 0;
    for (size_t k = 0; k < L->S.n; ++k) {
        const seg *g = &L->S.s[k];
        int ok = g->at == at;
        if (g->kind == S_REC) ok = ok && g->src <= L->dir_at && g->n <= L->dir_at - g->src;
        if (g->kind == S_CON) ok = ok && g->src <= content_size && g->n <= content_size - g->src;
        if (g->kind == S_DIR || g->kind == S_HDR) ok = ok && g->src <= a->dir_n && g->n <= a->dir_n - g->src && (g->kind == S_DIR || g->n >= 8);
        if (!ok) { seterr(err, errlen, "pak: the record's layout does not cover the archive"); return VG_ERR; }
        at += g->n;
    }
    if (at != a->size) { seterr(err, errlen, "pak: the record's layout does not cover the archive"); return VG_ERR; }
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

static int decode_fmt(int fmt, const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    pak a;
    if (popen_c(fmt, c, &a, err, errlen) != VG_OK) return VG_ERR;
    if (ue7_prepare(&a, c, err, errlen) != VG_OK) { pfree(&a); return VG_ERR; }
    const int pv7 = a.fmt == FMT_UE && a.pv >= 7;
    counted cc = { content_out, 0 }, rc_ = { record_out, 0 };
    vg_writer content_w = { &cc, counted_write }, record_w = { &rc_, counted_write };
    vg_writer *content = &content_w, *record = &record_w;
    int rc = VG_ERR;
    size_t bufn = 1u << 20;
    unsigned char *buf = malloc(bufn), *ob = malloc(bufn), *dz = NULL, *xz = NULL, *oz_s = NULL, *oz_d = NULL;
    vgz_search *zs = vgz_search_new();
    vbuf ix = { 0 }, tail = { 0 };
    segs S = { 0 };
    lay back;
    memset(&back, 0, sizeof back);
    stats st = { 0 };
    if (!buf || !ob || !zs) { seterr(err, errlen, "pak: out of memory"); goto done; }
    /* the usual zlib header: the first block's */
    a.zhdr = 0x789C;
    for (uint64_t i = 0; i < a.nb; ++i) {
        unsigned char h2[2];
        if (!a.b[i].oodle && rd(c, a.b[i].at, h2, 2) == VG_OK) { a.zhdr = (uint32_t)h2[0] << 8 | h2[1]; break; }
    }
    uint64_t pos = 0;
    for (uint64_t i = 0; i < a.nr; ++i) {
        region *g = &a.r[i];
        g->flags = g->kind == K_DIR ? 0 : (uint32_t)g->kind << F_KIND_SHIFT;
        int gk = do_gap(c, pos, g->at - pos, record, buf, bufn);
        if (gk < 0) { seterr(err, errlen, "pak: a gap does not read or write"); goto done; }
        if (gk) g->flags |= F_GAPK;
        pos = g->at + g->n;
        if (g->kind == K_DIR) continue;
        pent *e = &a.e[g->ent];
        if (e->hdr_n) {
            /* the header: the index entry with offset 0, or with the piece's own offset, or kept */
            unsigned char *h = e->hdr_n <= bufn ? buf : malloc((size_t)e->hdr_n);
            if (!h || rd(c, g->at, h, (size_t)e->hdr_n) != VG_OK) { if (h != buf) free(h); seterr(err, errlen, "pak: entry %u's header does not read", g->ent); goto done; }
            /* (UE 10+: an encoded entry has no such bytes in the index: its header is kept) */
            const unsigned char *s = e->ser_at == NONE ? NULL : a.dir + e->ser_at;
            unsigned char o8[8];
            wr64(o8, 0);
            int same = s && memcmp(h + 8, s + 8, (size_t)e->hdr_n - 8) == 0;
            int zero_off = same && memcmp(h, o8, 8) == 0;
            wr64(o8, g->at);
            int own_off = same && memcmp(h, o8, 8) == 0;
            if (zero_off) {}
            else if (own_off) g->flags |= F_HOFF;
            else {
                g->flags |= F_HDRK;
                if (record->write(record->ctx, h, (size_t)e->hdr_n) != VG_OK) { if (h != buf) free(h); seterr(err, errlen, "pak: the record cannot be written"); goto done; }
            }
            if (h != buf) free(h);
        }
        uint64_t ds = g->at + e->hdr_n;
        if (g->kind == K_STORED) {
            st.stored++;
            if (copy_range(c, ds, e->n, content, buf, bufn) != VG_OK) { seterr(err, errlen, "pak: the content cannot be written"); goto done; }
            continue;
        }
        if (g->kind == K_OPAQUE) {
            st.opaque++;
            /* (UEPAK 7: an entry damaged as shipped, its data in the content as it is) */
            if (copy_range(c, ds, e->n, pv7 ? content : record, buf, bufn) != VG_OK) { seterr(err, errlen, "pak: the record or content cannot be written"); goto done; }
            continue;
        }
        st.zlib++;
        uint64_t p = ds;
        for (uint32_t k = 0; k < e->nb; ++k) {
            pblk *b = &a.b[e->blk + k];
            b->flags = 0;
            int bg = do_gap(c, p, b->at - p, record, buf, bufn);
            if (bg < 0) { seterr(err, errlen, "pak: a gap does not read or write"); goto done; }
            if (bg) b->flags |= B_GAPK;
            p = b->at + b->n;
            if (b->oodle) {
                /* an Oodle block: its decoded bytes, and a record that makes it again (else RAW) */
                int okb = 0;
                if (b->n <= OOD_MAX_BLOCK && b->exp <= OOD_MAX_BLOCK) {
                    if (!oz_s) { oz_s = malloc(OOD_MAX_BLOCK); oz_d = malloc(OOD_MAX_BLOCK); }
                    if (!oz_s || !oz_d) { seterr(err, errlen, "pak: out of memory"); goto done; }
                    unsigned char *orec = NULL;
                    size_t orecn = 0;
                    char why[256];
                    okb = rd(c, b->at, oz_s, (size_t)b->n) == VG_OK && ood_decode(oz_s, (size_t)b->n, oz_d, (size_t)b->exp, why, sizeof why) == 0;
                    /* UEPAK 7: an OOD/F record (a form the decoded bytes alone make; ue7_prepare refused any other) */
                    if (okb && pv7) okb = ood_form(oz_s, (size_t)b->n, oz_d, (size_t)b->exp, &orec, &orecn) == 0;
                    else if (okb)
                        okb = (PV_OF(fmt) >= 6 ? ood_record4 : PV_OF(fmt) >= 5 ? ood_record3 : PV_OF(fmt) >= 4 ? ood_record2 : ood_record)(oz_s, (size_t)b->n, oz_d, (size_t)b->exp, &orec, &orecn, NULL, why, sizeof why) == 0;
                    if (okb) {
                        if (content->write(content->ctx, oz_d, (size_t)b->exp) != VG_OK || record->write(record->ctx, orec, orecn) != VG_OK) {
                            free(orec); seterr(err, errlen, "pak: the record or content cannot be written"); goto done;
                        }
                        b->unit_n = orecn;
                        st.oodle++;
                    }
                    free(orec);
                }
                if (!okb && pv7) { seterr(err, errlen, "pak: internal error: the Oodle block at byte %llu changed between looks", (unsigned long long)b->at); goto done; }
                if (!okb) {
                    b->flags |= B_RAW;
                    st.raw++;
                    if (copy_range(c, b->at, b->n, record, buf, bufn) != VG_OK || write_zeros(content, b->exp) != VG_OK) { seterr(err, errlen, "pak: the record or content cannot be written"); goto done; }
                }
                continue;
            }
            unsigned char h2[2];
            uint64_t used = 0, made = 0;
            uint32_t ad = 0;
            int ok = rd(c, b->at, h2, 2) == VG_OK && (h2[0] & 0x0F) == 8 && (h2[0] >> 4) <= 7 && !(h2[1] & 0x20) &&
                     ((unsigned)h2[0] << 8 | h2[1]) % 31 == 0 && zpre(c, b->at + 2, b->n - 2, b->exp, &used, &made, &ad, buf, ob, bufn);
            if (!ok && pv7) { seterr(err, errlen, "pak: internal error: the zlib block at byte %llu changed between looks", (unsigned long long)b->at); goto done; }
            if (!ok) {
                /* RAW: its bytes kept, zeros in the content */
                b->flags |= B_RAW;
                st.raw++;
                if (copy_range(c, b->at, b->n, record, buf, bufn) != VG_OK || write_zeros(content, b->exp) != VG_OK) { seterr(err, errlen, "pak: the record or content cannot be written"); goto done; }
                continue;
            }
            uint32_t hv = (uint32_t)h2[0] << 8 | h2[1];
            if (hv != a.zhdr) {
                b->flags |= B_ZHDR;
                if (record->write(record->ctx, h2, 2) != VG_OK) { seterr(err, errlen, "pak: the record cannot be written"); goto done; }
            }
            uint64_t rec_at = rc_.n;
            vgu_decode_args ua = { c, b->at + 2, used, made, NULL, 0, content, record, rec_at, NULL, NULL, zs, NULL, NULL };
            vgu_decode_result res;
            char why[512];
            if (vgu_decode(&ua, &res, why, sizeof why) != VG_OK) { seterr(err, errlen, "pak: the block at byte %llu: %s", (unsigned long long)b->at, why); goto done; }
            if (res.used != used || res.produced != made || res.record_end != rc_.n) { seterr(err, errlen, "pak: the block at byte %llu does not read the same twice", (unsigned long long)b->at); goto done; }
            if (res.kind == VGU_FAMILY) st.zfam++; else st.ztok++;
            if (pv7 && res.kind != VGU_FAMILY) {
                seterr(err, errlen, "uepak: the zlib block at byte %llu (entry %u): no zlib setting here makes it again exactly, and UEPAK 7 keeps no tokens", (unsigned long long)b->at, g->ent);
                goto done;
            }
            b->unit_n = res.record_end - rec_at;
            b->tail_n = b->n - 2 - used;
            unsigned char tb[4];
            int implied = b->tail_n == 4 && rd(c, b->at + 2 + used, tb, 4) == VG_OK &&
                          ((uint32_t)tb[0] << 24 | (uint32_t)tb[1] << 16 | (uint32_t)tb[2] << 8 | tb[3]) == ad;
            if (!implied) {
                b->flags |= B_TAIL;
                if (copy_range(c, b->at + 2 + used, b->tail_n, record, buf, bufn) != VG_OK) { seterr(err, errlen, "pak: the record cannot be written"); goto done; }
            }
            b->pad = b->exp - made;
            if (b->pad) {
                b->flags |= B_PAD;
                if (write_zeros(content, b->pad) != VG_OK) { seterr(err, errlen, "pak: the content cannot be written"); goto done; }
            }
        }
        int dg = do_gap(c, p, ds + e->n - p, record, buf, bufn);
        if (dg < 0) { seterr(err, errlen, "pak: a gap does not read or write"); goto done; }
        if (dg) g->flags |= F_DGAPK;
    }
    {
        int fg = do_gap(c, pos, a.size - pos, record, buf, bufn);
        if (fg < 0) { seterr(err, errlen, "pak: a gap does not read or write"); goto done; }
        a.final_flags = (uint32_t)fg;
    }
    if (cc.n != a.content_size) { seterr(err, errlen, "pak: decode wrote %llu content bytes, the directory states %llu", (unsigned long long)cc.n, (unsigned long long)a.content_size); goto done; }
    uint64_t bodies;
    if (layout(&a, &S, &bodies) != VG_OK || bodies != rc_.n) { seterr(err, errlen, "pak: internal error: the record's bodies are not where the layout puts them"); goto done; }
    /* the directory and index, compressed, then the trailer */
    uint64_t dir_at = rc_.n;
    uLongf zn = compressBound((uLong)a.dir_n);
    dz = malloc((size_t)zn);
    if (!dz || compress2(dz, &zn, a.dir, (uLong)a.dir_n, 9) != Z_OK) { seterr(err, errlen, "pak: the directory does not compress"); goto done; }
    put_index(&ix, &a);
    if (ix.oom) { seterr(err, errlen, "pak: out of memory"); goto done; }
    uLongf xzn = compressBound((uLong)ix.n);
    xz = malloc((size_t)xzn);
    if (!xz || compress2(xz, &xzn, ix.p, (uLong)ix.n, 9) != Z_OK) { seterr(err, errlen, "pak: the index does not compress"); goto done; }
    vb_put(&tail, dz, (size_t)zn);
    vb_v(&tail, ix.n);
    vb_put(&tail, xz, (size_t)xzn);
    uint64_t index_n = tail.n - zn;
    unsigned char t[TRAILER];
    memcpy(t, MAGIC, 8);
    wr32(t + 8, (uint32_t)FMT_OF(fmt)); wr32(t + 12, PV_OF(fmt) >= 7 ? 6 : PV_OF(fmt) >= 6 ? 5 : PV_OF(fmt) >= 5 ? 4 : PV_OF(fmt) >= 4 ? 3 : PV_OF(fmt) >= 3 ? 2 : 1);
    wr64(t + 16, a.size); wr64(t + 24, a.content_size); wr64(t + 32, dir_at); wr64(t + 40, zn); wr64(t + 48, a.dir_n); wr64(t + 56, index_n);
    vb_put(&tail, t, TRAILER);
    if (tail.oom) { seterr(err, errlen, "pak: out of memory"); goto done; }
    {
        /* read back as an encoder reads it: the same segments, every byte from the same source */
        memspan ms = { tail.p, dir_at, tail.n };
        vg_reader back_r = { &ms, dir_at + tail.n, memspan_read };
        if (load_layout(fmt, &back_r, a.content_size, &back, err, errlen) != VG_OK) goto done;
        int same = back.S.n == S.n && back.bodies == bodies;
        for (size_t k = 0; same && k < S.n; ++k) {
            const seg *x = &S.s[k], *y = &back.S.s[k];
            same = x->at == y->at && x->n == y->n && x->kind == y->kind && x->src == y->src && x->x == y->x;
        }
        if (!same) { seterr(err, errlen, "pak: the record's layout does not read back as written"); goto done; }
    }
    if (record->write(record->ctx, tail.p, tail.n) != VG_OK) { seterr(err, errlen, "pak: the record cannot be written"); goto done; }
    rc = VG_OK;
done:
    free(buf);
    free(ob);
    free(oz_s);
    free(oz_d);
    free(dz);
    free(xz);
    free(ix.p);
    free(tail.p);
    free(S.s);
    free_lay(&back);
    vgz_search_free(zs);
    pfree(&a);
    return rc;
}

static int ue_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_UE, c, w, r, e, n); }
static int ue2_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_UE2, c, w, r, e, n); }
static int ue3_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_UE3, c, w, r, e, n); }
static int ue4_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_UE4, c, w, r, e, n); }
static int ue5_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_UE5, c, w, r, e, n); }
static int ue6_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_UE6, c, w, r, e, n); }
static int ue7_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_UE7, c, w, r, e, n); }
static int id_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_ID, c, w, r, e, n); }
static int tt_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_TT, c, w, r, e, n); }
static int cr_decode(const vg_reader *c, vg_writer *w, vg_writer *r, char *e, size_t n) { return decode_fmt(FMT_CR, c, w, r, e, n); }

/* ---- encode ------------------------------------------------------------------------------------------------------- */

static uint64_t encoded_size_fmt(int fmt, const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0 || rd32(t + 8) != (uint32_t)FMT_OF(fmt) || !layout_ok(PV_OF(fmt), rd32(t + 12))) {
        seterr(err, errlen, "pak: the record is not a record of this plugin"); return UINT64_MAX;
    }
    if (rd64(t + 24) != content->size) { seterr(err, errlen, "pak: the content is not the size its record says"); return UINT64_MAX; }
    return rd64(t + 16);
}

static uint64_t ue_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_UE, c, r, e, n); }
static uint64_t ue2_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_UE2, c, r, e, n); }
static uint64_t ue3_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_UE3, c, r, e, n); }
static uint64_t ue4_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_UE4, c, r, e, n); }
static uint64_t ue5_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_UE5, c, r, e, n); }
static uint64_t ue6_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_UE6, c, r, e, n); }
static uint64_t ue7_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_UE7, c, r, e, n); }
static uint64_t id_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_ID, c, r, e, n); }
static uint64_t tt_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_TT, c, r, e, n); }
static uint64_t cr_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoded_size_fmt(FMT_CR, c, r, e, n); }

typedef struct penc {
    lay L;
    const vg_reader *content, *record;
    vgu_cursor *cur;
    uint64_t cur_blk;              /* the block the unit cursor is open on, or UINT64_MAX */
    uint64_t ad_blk;               /* the block whose Adler-32 ad is, or UINT64_MAX */
    uint32_t ad;
    uint64_t ood_blk;              /* the Oodle block made whole in ood (UINT64_MAX: none) */
    unsigned char *ood, *ood_rec, *ood_dec;
} penc;

static void pak_encoder_close(void *h)
{
    penc *e = h;
    if (!e) return;
    free_lay(&e->L);
    vgu_cursor_free(e->cur);
    free(e->ood); free(e->ood_rec); free(e->ood_dec);
    free(e);
}

static uint64_t lay_kept(const lay *L, const vg_reader *record);

static void *encoder_open_fmt(int fmt, const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    penc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "pak: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->cur_blk = e->ad_blk = e->ood_blk = UINT64_MAX;
    if (load_layout(fmt, record, content->size, &e->L, err, errlen) != VG_OK) { pak_encoder_close(e); return NULL; }
    if (PV_OF(fmt) >= 7) {
        /* UEPAK 7 closes every earlier layout, but only a record of layout and parameters: never a fallback */
        uint64_t kept = lay_kept(&e->L, record);
        if (kept) {
            if (kept == UINT64_MAX) seterr(err, errlen, "pak: the record's Oodle forms do not read");
            else seterr(err, errlen, "pak: the record keeps %llu bytes (a fallback), and UEPAK 7 closes no fallback", (unsigned long long)kept);
            pak_encoder_close(e);
            return NULL;
        }
    }
    e->cur = vgu_cursor_new();
    if (!e->cur) { pak_encoder_close(e); seterr(err, errlen, "pak: out of memory"); return NULL; }
    /* every unit's checks now (a family unit's zlib among them): a record this build cannot make is refused here */
    for (size_t k = 0; k < e->L.S.n; ++k) {
        const seg *g = &e->L.S.s[k];
        if (g->kind == S_OOD) {
            /* an Oodle unit states its sizes: they must be the block's */
            const pblk *b = &e->L.a.b[g->x];
            unsigned char h[512];   /* (an OOD/F record of a 16 MiB block: 64 forms, about 210 bytes) */
            size_t hn = b->unit_n < sizeof h ? (size_t)b->unit_n : sizeof h;
            uint64_t on, odn;
            if (rd(record, g->src, h, hn) != VG_OK || (e->L.a.pv >= 7 ? ood_form_sizes(h, hn, &on, &odn) : ood_record_sizes(h, hn, &on, &odn)) != 0 || on != b->n || odn != b->exp) {
                seterr(err, errlen, "pak: the Oodle block at byte %llu: its record is not one for it", (unsigned long long)b->at);
                pak_encoder_close(e);
                return NULL;
            }
            continue;
        }
        if (g->kind != S_UNIT) continue;
        const pblk *b = &e->L.a.b[g->x];
        char why[512];
        if (vgu_check(e->cur, record, g->src, g->src + b->unit_n, why, sizeof why) != VG_OK) {
            seterr(err, errlen, "pak: the block at byte %llu: %s", (unsigned long long)b->at, why);
            pak_encoder_close(e);
            return NULL;
        }
    }
    return e;
}

static void *ue_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_UE, c, r, e, n); }
static void *ue2_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_UE2, c, r, e, n); }
static void *ue3_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_UE3, c, r, e, n); }
static void *ue4_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_UE4, c, r, e, n); }
static void *ue5_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_UE5, c, r, e, n); }
static void *ue6_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_UE6, c, r, e, n); }
static void *ue7_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_UE7, c, r, e, n); }
static void *id_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_ID, c, r, e, n); }
static void *tt_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_TT, c, r, e, n); }
static void *cr_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t n) { return encoder_open_fmt(FMT_CR, c, r, e, n); }

/* k bytes of segment g from offset off of it */
static int seg_read(penc *e, const seg *g, uint64_t off, unsigned char *o, size_t k, char *err, size_t errlen)
{
    const pak *a = &e->L.a;
    switch (g->kind) {
    case S_ZERO: memset(o, 0, k); return VG_OK;
    case S_REC:
        if (rd(e->record, g->src + off, o, k) != VG_OK) { seterr(err, errlen, "pak: the record does not read"); return VG_ERR; }
        return VG_OK;
    case S_CON:
        if (rd(e->content, g->src + off, o, k) != VG_OK) { seterr(err, errlen, "pak: the content does not read"); return VG_ERR; }
        return VG_OK;
    case S_DIR: memcpy(o, a->dir + g->src + off, k); return VG_OK;
    case S_HDR: {
        /* the index entry's bytes, its offset field 0 or the piece's own offset */
        unsigned char o8[8];
        wr64(o8, (g->x & 0x80000000u) ? g->at : 0);
        for (size_t i = 0; i < k; ++i) o[i] = off + i < 8 ? o8[off + i] : a->dir[g->src + off + i];
        return VG_OK;
    }
    case S_ZHDR: {
        unsigned char h2[2] = { (unsigned char)(a->zhdr >> 8), (unsigned char)a->zhdr };
        memcpy(o, h2 + off, k);
        return VG_OK;
    }
    case S_UNIT: {
        const pblk *b = &a->b[g->x];
        if (e->cur_blk != g->x) {
            vgu_unit u = { g->src, g->src + b->unit_n, b->content_at, b->exp - b->pad, 0, g->n, g->n, NULL, 0 };
            e->cur_blk = UINT64_MAX;
            if (vgu_cursor_open(e->cur, e->content, e->record, &u, err, errlen) != VG_OK) return VG_ERR;
            e->cur_blk = g->x;
        }
        if (vgu_cursor_read(e->cur, off, o, k, err, errlen) != VG_OK) { e->cur_blk = UINT64_MAX; return VG_ERR; }
        return VG_OK;
    }
    case S_OOD: {
        const pblk *b = &a->b[g->x];
        if (e->ood_blk != g->x) {
            e->ood_blk = UINT64_MAX;
            if (!e->ood) { e->ood = malloc(OOD_MAX_BLOCK); e->ood_rec = malloc(OOD_MAX_BLOCK + 64); e->ood_dec = malloc(OOD_MAX_BLOCK); }
            if (!e->ood || !e->ood_rec || !e->ood_dec) { seterr(err, errlen, "pak: out of memory"); return VG_ERR; }
            if (b->unit_n > OOD_MAX_BLOCK + 64 || rd(e->record, g->src, e->ood_rec, (size_t)b->unit_n) != VG_OK ||
                rd(e->content, b->content_at, e->ood_dec, (size_t)b->exp) != VG_OK) { seterr(err, errlen, "pak: an Oodle block's record or content does not read"); return VG_ERR; }
            if ((a->pv >= 7 ? ood_form_build : ood_build)(e->ood_rec, (size_t)b->unit_n, e->ood_dec, (size_t)b->exp, e->ood, (size_t)b->n, err, errlen) != 0) return VG_ERR;
            e->ood_blk = g->x;
        }
        memcpy(o, e->ood + off, k);
        return VG_OK;
    }
    case S_ADLER: {
        const pblk *b = &a->b[g->x];
        if (e->ad_blk != g->x) {
            uint32_t ad = (uint32_t)adler32(0, NULL, 0);
            unsigned char tmp[65536];
            uint64_t dec = b->exp - b->pad;
            for (uint64_t p = 0; p < dec;) {
                size_t c = dec - p < sizeof tmp ? (size_t)(dec - p) : sizeof tmp;
                if (rd(e->content, b->content_at + p, tmp, c) != VG_OK) { seterr(err, errlen, "pak: the content does not read"); return VG_ERR; }
                ad = (uint32_t)adler32(ad, tmp, (uInt)c);
                p += c;
            }
            e->ad = ad;
            e->ad_blk = g->x;
        }
        unsigned char t4[4] = { (unsigned char)(e->ad >> 24), (unsigned char)(e->ad >> 16), (unsigned char)(e->ad >> 8), (unsigned char)e->ad };
        memcpy(o, t4 + off, k);
        return VG_OK;
    }
    }
    seterr(err, errlen, "pak: internal error");
    return VG_ERR;
}

static int pak_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    penc *e = h;
    const segs *S = &e->L.S;
    unsigned char *o = buf;
    if (at > e->L.a.size || n > e->L.a.size - at) { seterr(err, errlen, "pak: read past the archive's end"); return VG_ERR; }
    size_t lo = 0, hi = S->n;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (S->s[mid].at + S->s[mid].n <= at) lo = mid + 1; else hi = mid;
    }
    while (n) {
        if (lo >= S->n) { seterr(err, errlen, "pak: internal error: no segment"); return VG_ERR; }
        const seg *g = &S->s[lo];
        uint64_t off = at - g->at;
        size_t k = g->n - off < n ? (size_t)(g->n - off) : n;
        if (seg_read(e, g, off, o, k, err, errlen) != VG_OK) return VG_ERR;
        o += k;
        at += k;
        n -= k;
        ++lo;
    }
    return VG_OK;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t ue_record_kept(const vg_reader *record);
static uint64_t ue2_record_kept(const vg_reader *record);
static uint64_t ue3_record_kept(const vg_reader *record);
static uint64_t ue4_record_kept(const vg_reader *record);
static uint64_t ue5_record_kept(const vg_reader *record);
static uint64_t ue6_record_kept(const vg_reader *record);
static uint64_t ue7_record_kept(const vg_reader *record);
static uint64_t id_record_kept(const vg_reader *record);
static uint64_t cr_record_kept(const vg_reader *record);
static uint64_t tt_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_uepak = {
    VG_PLUGIN_ABI, "UEPAK", 1,
    "Unreal Engine 4 pak, versions 1-9 (stored members, zlib blocks made again by the zlib family; encrypted and other methods kept as they are)",
    ue_recognise, ue_list, ue_decode, ue_encoded_size, ue_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = ue_record_kept
};

const vg_plugin vg_plugin_uepak2 = {
    VG_PLUGIN_ABI, "UEPAK", 2,
    "Unreal Engine 4 and 5 pak, versions 1-12 (as UEPAK 1; 10-12: the full directory index's paths, encoded entries' headers kept)",
    ue2_recognise, ue2_list, ue2_decode, ue2_encoded_size, ue2_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = ue2_record_kept
};

/* arc-oodle */
const vg_plugin vg_plugin_uepak3 = {
    VG_PLUGIN_ABI, "UEPAK", 3,
    "Unreal Engine 4 and 5 pak, versions 1-12 (as UEPAK 2; also Oodle Kraken blocks decoded and made again from a record of the encoder's decisions: oodle.h)",
    ue3_recognise, ue3_list, ue3_decode, ue3_encoded_size, ue3_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = ue3_record_kept
};

/* arc-oodle-b */
const vg_plugin vg_plugin_uepak4 = {
    VG_PLUGIN_ABI, "UEPAK", 4,
    "Unreal Engine 4 and 5 pak, versions 1-12 (as UEPAK 3; an Oodle block's record OOD/2: its parse by oodle.h's model)",
    ue4_recognise, ue4_list, ue4_decode, ue4_encoded_size, ue4_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = ue4_record_kept
};

/* arc-oodle-c */
const vg_plugin vg_plugin_uepak5 = {
    VG_PLUGIN_ABI, "UEPAK", 5,
    "Unreal Engine 4 and 5 pak, versions 1-12 (as UEPAK 4; an Oodle block's record OOD/3: the model with a shallow finder and predicted Huffman headers, made again about twice as fast)",
    ue5_recognise, ue5_list, ue5_decode, ue5_encoded_size, ue5_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = ue5_record_kept
};

const vg_plugin vg_plugin_uepak6 = {
    VG_PLUGIN_ABI, "UEPAK", 6,
    "Unreal Engine 4 and 5 pak, versions 1-12 (as UEPAK 4; an Oodle block's record OOD/4: the full model and predicted Huffman headers, the smallest)",
    ue6_recognise, ue6_list, ue6_decode, ue6_encoded_size, ue6_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = ue6_record_kept
};

/* arc-oodle-e */
const vg_plugin vg_plugin_uepak7 = {
    VG_PLUGIN_ABI, "UEPAK", 7,
    "Unreal Engine 4 and 5 pak, versions 1-12, exact or refused (as UEPAK 6 with no fallback: stored entries, zlib blocks the "
    "zlib family makes, Oodle blocks in a form their bytes make; an entry damaged as shipped listed as <path>.<method>, its data as it is)",
    ue7_recognise, ue7_list, ue7_decode, ue7_encoded_size, ue7_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = ue7_record_kept
};

const vg_plugin vg_plugin_idpak = {
    VG_PLUGIN_ABI, "IDPAK", 1,
    "id Software PACK (Quake, Quake II, Half-Life): stored files",
    id_recognise, id_list, id_decode, id_encoded_size, id_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = id_record_kept
};

const vg_plugin vg_plugin_chromepak = {
    VG_PLUGIN_ABI, "CHROMEPAK", 1,
    "Chromium resource pack (grit .pak), versions 4 and 5: resources by id, stored",
    cr_recognise, cr_list, cr_decode, cr_encoded_size, cr_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = cr_record_kept
};

const vg_plugin vg_plugin_tentonspak = {
    VG_PLUGIN_ABI, "TENTONSPAK", 1,
    "10tons PAK V11 (Crimsonland): stored files, an index of names at the end",
    tt_recognise, tt_list, tt_decode, tt_encoded_size, tt_encoder_open, pak_encode, pak_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = tt_record_kept
};

/* ---- record_kept (vgplugin.h). Kept: a zlib block's deflate unit unless it is a family unit (deflate.h), an Oodle
 * block's OOD record (its parse, or the model's corrections to it), a RAW block's bytes, an opaque entry's data
 * (encrypted, another method: kept as it is). Layout: the directory, the index, kept gaps, headers, zlib headers and the
 * bytes after a stream. ---- */
/* the kept bytes of a loaded record (see above; layout 6: an Oodle unit is an OOD/F record, parameters only, and an
 * opaque entry's data is in the content), or UINT64_MAX */
static uint64_t lay_kept(const lay *L, const vg_reader *record)
{
    const int pv7 = L->a.fmt == FMT_UE && L->a.pv >= 7;
    uint64_t kept = 0;
    for (size_t k = 0; k < L->S.n && kept != UINT64_MAX; ++k) {
        const seg *g = &L->S.s[k];
        uint64_t u = 0;
        if (g->kind == S_UNIT) u = vgu_record_kept(record, g->src, L->a.b[g->x].unit_n);
        else if (g->kind == S_OOD && !pv7) u = L->a.b[g->x].unit_n;
        else if (g->kind == S_OOD) {
            const pblk *b = &L->a.b[g->x];
            unsigned char h[512];
            uint64_t on, odn;
            u = b->unit_n <= sizeof h && rd(record, g->src, h, (size_t)b->unit_n) == VG_OK && ood_form_sizes(h, (size_t)b->unit_n, &on, &odn) == 0 &&
                on == b->n && odn == b->exp ? 0 : UINT64_MAX;
        }
        kept = u == UINT64_MAX ? UINT64_MAX : kept + u;
    }
    for (uint64_t i = 0; i < L->a.nr && kept != UINT64_MAX; ++i) {
        const region *g = &L->a.r[i];
        if (g->kind == K_DIR) continue;
        const pent *e = &L->a.e[g->ent];
        if (g->kind == K_OPAQUE && !pv7) kept += e->n;
        else if (g->kind == K_ZLIB)
            for (uint32_t b = 0; b < e->nb; ++b) if (L->a.b[e->blk + b].flags & B_RAW) kept += L->a.b[e->blk + b].n;
    }
    return kept;
}

static uint64_t pak_record_kept_fmt(int fmt, const vg_reader *record)
{
    char err[160];
    unsigned char t[TRAILER];
    lay L;
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK) return UINT64_MAX;
    if (load_layout(fmt, record, rd64(t + 24), &L, err, sizeof err) != VG_OK) { free_lay(&L); return UINT64_MAX; }
    uint64_t kept = lay_kept(&L, record);
    free_lay(&L);
    return kept;
}
static uint64_t ue_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_UE, r); }
static uint64_t ue2_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_UE2, r); }
static uint64_t ue3_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_UE3, r); }
static uint64_t ue4_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_UE4, r); }
static uint64_t ue5_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_UE5, r); }
static uint64_t ue6_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_UE6, r); }
static uint64_t ue7_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_UE7, r); }
static uint64_t id_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_ID, r); }
static uint64_t tt_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_TT, r); }
static uint64_t cr_record_kept(const vg_reader *r) { return pak_record_kept_fmt(FMT_CR, r); }
