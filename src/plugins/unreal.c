/* unreal.c - the Unreal plugins: UPKG versions 1 to 5, UECHUNK versions 1 to 4, AKPK version 1, UE4PKG version 1 (UE4 packages:
 * described at its section, below). UPKG (Unreal Engine 1, 2, 2.5 and 3 packages: .u .utx .uax .usx .ukx
 * .umx .unr .upk .xxx and the maps and packages of games that renamed them), UECHUNK (files that are UE3 compressed
 * chunks back to back: texture file caches .tfc, fully compressed packages) and AKPK (Audiokinetic Wwise sound packs,
 * .pck, and the localized packs UE3 games name after a language: Dishonored's .int .deu .fra …).
 *
 * THE MODEL (all three). Each format is a VIEW: the container itself when it is not compressed, else the bytes its
 * compressed blocks decode to, at the places the format gives them. The view holds the members as ranges (an Unreal
 * package's EXPORTS, the objects it defines: texture, mesh, sound, script class …; a TFC's chunks; a Wwise pack's sound
 * banks and streamed sounds); ranges that overlap merge into one PIECE. CONTENT: the pieces' bytes back to back, in view
 * order (an export is byte for byte its bytes in the package, so an unchanged texture of another build of the package
 * is found by its CID). The GAPS are the view's bytes outside the pieces (an Unreal package's header, name, import and
 * export tables, …), kept in the record zlib-compressed (decompressed as it is read, never made again).
 *
 * A compressed container is, besides, a list of SEGMENTS in file order, each one of:
 *   VCOPY  bytes of the view as they are (Vengeance packages begin with their uncompressed summary);
 *   RAW    bytes kept in the record as they are (chunk headers, a UE3 package's summary, an LZO block, a block no
 *          encoder here makes again: the per-block fallback);
 *   UNIT   a deflate stream and the bytes after it in its range (zlib's Adler-32), as deflate.h's units: the zlib
 *          family's setting (zfamily.h) when zlib's deflate makes the stream again from its view bytes, its tokens
 *          otherwise. The zlib header before it is a RAW segment.
 *   LZOT   (version 2 and 3) an LZO1X block as its OPS: the stream with its literals taken out (lztok.h); the literals
 *          are its view bytes, so the block costs the record its instructions alone (no LZO compressor is needed).
 *   LZOP   (UPKG 4, UECHUNK 5: arc-oodle-d) an LZO1X block that LZO Professional's compressor (lzopro.h, read from a UE3
 *          game's machine code) makes again from its view bytes: its record two bytes, the compressor's buffer offset
 *          (little-endian). Every LZO block of the real Dishonored and BioShock Infinite packages measured is one. A block
 *          it does not make is LZOM, else LZOT, as in version 3.
 *   LZOM   (version 3 only) an LZO1X block as the LZ model's body (lzmodel.h): its ops as a predictor run over its view
 *          bytes does not guess them (a hash-slot match finder in the manner of LZO 1's lzo1x_1, which LZO Professional's
 *          blocks follow closely), a few percent of the ops. A block the model does not make (or not smaller) is LZOT.
 * A container that is not compressed is its view (no segments).
 *
 * VERSIONS. UPKG 1 and UECHUNK 1 keep every LZO block RAW (whole); UPKG 2 and UECHUNK 2 keep an LZO block that is one
 * LZO1X stream as an LZOT segment (checked as it is made: its ops and view bytes make the block again), and RAW only a
 * block whose stream ends before the block does (bytes after its end marker, which version 1 refuses). UPKG 3 and
 * UECHUNK 3 keep such a block as an LZOM segment instead when the model makes it. UPKG 4 and UECHUNK 5 (UECHUNK 4's reading of UE4's wide
 * headers included) keep it as an LZOP segment when LZO Professional's compressor makes it (magics "VGUPKG04",
 * "VGUECH05"; segment kind 5). Everything else (what they read, list
 * and the rest of the record) is the same. Versions 1 and 2 are kept, unchanged, for their records. UECHUNK 4 is UECHUNK 3
 * that also reads UE4's wide chunk headers (below); its record is version 3's, magic "VGUECH04".
 *
 * RECORD: the RAW region (every RAW segment's bytes and every unit, in file order), the gaps (zlib), the INDEX, then a
 * 64-byte trailer: a magic ("VGUPKG01", "VGUECH01", "VGAKPK01"; version 2: "VGUPKG02", "VGUECH02"; version 3: "VGUPKG03",
 * "VGUECH03"), the container's size, the content's size, the RAW
 * region's size, the gaps' compressed size, where the index begins and its length, the view's size.
 * INDEX (varints): 1 when the container has segments else 0, the number of pieces, then per piece the distance from the
 * end of the one before (the first: from 0) and its length; with segments, their number and per segment its kind (0
 * VCOPY, 1 RAW, 2 UNIT, 3 LZOT, 4 LZOM) and length in the file, then VCOPY: its place in the view (zigzag, from the end of the
 * view range of the segment before); UNIT: the same, its view bytes' count, its record bytes' count and its stream's
 * length (the rest of its range is its tail); LZOT: its place in the view (as VCOPY), its view bytes' count and its ops'
 * count; LZOM: the same, its body's count for its ops'. A RAW segment's, a unit's and an LZOT or LZOM segment's record
 * bytes follow the ones before them.
 * The encoder reads the index and gaps alone: it never parses the container's format again. Decode checks itself: every
 * unit is checked by deflate.h as it is made, the record is read back as the encoder reads it and must give the same
 * layout, and every byte that is not a unit's is made again from content + record and compared.
 *
 * UPKG. A package is the summary (tag 0x9E2A83C1, version and licensee, flags, the counts and offsets of the NAME,
 * IMPORT and EXPORT tables, …), the tables, and each export's serialized bytes at the offset and size its export entry
 * gives. MEMBERS: every export of at least one byte (an export of none: an empty member), its path the names of the
 * objects it is in (its outers, an import's when the outer is one) as folders, then its name, '.', and its class's
 * name ("Class" when it is a class): "Skins/JBunny.Texture". A UE3 name with a number is name_<number-1>. Names are
 * UTF-8 (UTF-16 names converted; byte names as UTF-8 when they are valid UTF-8, else as Windows-1252); '/', '\', '%' and
 * control bytes become %XX, a part "." or ".." %2E or %2E%2E, an empty part %2E, a name longer than 512 bytes
 * "name_<index>", a path deeper than 32 outers or longer than VG_MAX_PATH "deep/<export number>.<class>". A path taken
 * twice gets "~2", "~3" after it (export order). An export of no bytes named None (a removed object's slot, which
 * OldUnreal's 227 leaves) is not a member. The variants read (each as its real files were met):
 *   Unreal Engine 1 (versions 60 to 69: Unreal, Unreal Tournament, Deus Ex, Rune, Jazz Jackrabbit 3, …; names before
 *     64 NUL-terminated), OldUnreal's 227 (69/227: an export flagged 0x100 has 4 more bytes before its offset), Unreal
 *     Engine 2 and 2.5 (up to version 135 with any licensee: UT2004, Unreal II, Splinter Cell, XIII, SWAT 4, Thief:
 *     Deadly Shadows, …): compact indexes, names by length (UTF-16 when negative), 32-bit name flags.
 *   Vengeance (BioShock 141/56, BioShock 2 141/57 and 143/59): names UTF-16 with 64-bit flags, names as index + number,
 *     exports with 4 bytes after their outer and after their offset. Compressed (flag 0x20000 and a chunk table after
 *     the generations): the view is the summary (as in the file) then the chunks' zlib streams decoded back to back;
 *     the file is the summary, the chunk count and offsets, then per chunk its compressed size (from 57 also its
 *     decoded size) and its zlib stream.
 *   Unreal Engine 3: Dishonored (801/30) and BioShock Infinite (727/75: 4 more bytes in the summary; after an export's
 *     flags a list whose entries are a count of numbers, the numbers, a GUID and package flags). Compressed (flag 0x02000000 with a chunk table): each chunk is a
 *     header (tag, block size, compressed and decoded sizes, per block its two sizes) then its blocks, zlib (flag 1),
 *     LZO1X (flag 2) or LZX (4: refused, not decoded here); its decoded bytes are the view at the chunk's decoded
 *     offset. The view's bytes below the first chunk (the uncompressed summary, which the file does not hold) are zeros.
 *     No LZO1X compressor of the open LZO library makes the LZO blocks again (Epic licensed LZO Professional, closed;
 *     measured: lzo1x_1, _1_11, _1_12, _1_15, _999 at every level): version 1 keeps them RAW, decoded by the plugin's
 *     own LZO1X decoder (written here from the format, ~150 lines); version 2 keeps their ops (LZOT).
 *   UPKG 5 (arc-migfix2, 12-24) also reads Splinter Cell: Double Agent's Xbox packages (Ubisoft's Unreal 2.5), as UPKG
 *     4 reads everything else, its record UPKG 4's layout (magic VGUPKG04: UPKG 4's encoder closes it). Version 100
 *     with licensee 127 (the .uax sound packages of Default/DataXb/sounds): a 32-bit word after the package flags, and
 *     each name a length BYTE (the name's length without its NUL), the name's bytes, a NUL, then the 32-bit flags (as
 *     UModel reads Splinter Cell's licensee 85 and later; read here for 127 alone, the one met). Version 201 with
 *     licensee 0 (the .utx of adv/System): UE2's summary and name table, but every name reference in the import and
 *     export tables (an import's class package, class and name; an export's name) is followed by a second compact index
 *     (a number of the game's own, not an instance number: it is skipped, never put in a path).
 * Every table must read inside the view, every index and range must be in bounds, an export's bytes must not overlap
 * the tables, and a UE3 export table must end at the depends table: a package that does not read so is refused (a
 * misread format never lists made-up objects).
 *
 * UECHUNK. Chunks from the file's first byte to its last, each the header above then its blocks (zlib or LZO1X, told
 * apart per block: a zlib header that inflates to the block's size, else an LZO1X stream that does); decoded one chunk
 * at a time, its view and record bytes written as they are made (texture caches reach gigabytes). MEMBERS: each
 * chunk's decoded bytes, "chunk_<its file offset as 12 hex digits>" (a TFC's texture mips; a fully compressed package
 * is one member that is itself a package, decoded by UPKG). Version 4 also reads WIDE chunks, as UE4 writes compressed
 * bulk data (FArchive::SerializeCompressed: FCompressedChunkInfo's fields are 64-bit): the same header and block table
 * with every field 64 bits wide (the tag's high half zero; a file is wide throughout when its first header is). Little
 * Nightmares' font assets keep their font files so (UE4PKG's BulkData member: one zlib chunk of 128 KiB blocks), which
 * versions 1 to 3 do not recognise.
 *
 * AKPK. "AKPK", the header's size, version 1, the sizes of the language map, the sound bank table, the streamed file
 * table and (when the header has room for it) the external file table; the language map (count, then id and string
 * offset per language, then the UTF-16 or byte strings); each table a count then 20-byte entries (id, block size, size,
 * first block, language; an external file's id is 8 bytes). A file's bytes are at first block times block size.
 * MEMBERS: "bank/<language>/<id>.bnk", "stream/<language>/<id>.wem", "external/<language>/<id>.wem" (ids in decimal).
 *
 * Not covered: BioShock's .blk bulk files (raw texture and animation data at offsets the packages give, no directory of
 * their own), Wwise .bnk sound banks (sections, not a directory of files), big-endian console packages, LZX chunks.
 *
 * Bounds: a view held in memory of at most UE_VIEW_MAX bytes, gaps of at most UE_GAPS_MAX, at most VG_MAX_MEMBERS
 * exports or files, UE_MAX_NAMES names, UE_MAX_CHUNKS chunks and UE_MAX_BLOCK decoded bytes per block.
 */
#include "deflate.h"
#include "lzmodel.h"
#include "lzopro.h"
#include "lztok.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NONE UINT32_MAX
#define UE_VIEW_MAX (1ull << 30)
#define UE_GAPS_MAX (512u << 20)
#define UE_MAX_NAMES (1u << 22)
#define UE_MAX_CHUNKS (1u << 20)
#define UE_MAX_BLOCK (16u << 20)
#define UE_TAG 0x9E2A83C1u
#define POOL_MAX (512u << 20)
#define TRAILER 64
#define NAME_MAX_BYTES 512u
#define MAX_DEPTH 32
#define LZO_MAX_IN (UE_MAX_BLOCK + (UE_MAX_BLOCK >> 3) + 1024)   /* an LZO block's stored bytes */

static const unsigned char PKG_MAGIC[8] = { 'V', 'G', 'U', 'P', 'K', 'G', '0', '1' };
static const unsigned char ECH_MAGIC[8] = { 'V', 'G', 'U', 'E', 'C', 'H', '0', '1' };
static const unsigned char AKP_MAGIC[8] = { 'V', 'G', 'A', 'K', 'P', 'K', '0', '1' };
static const unsigned char PKG2_MAGIC[8] = { 'V', 'G', 'U', 'P', 'K', 'G', '0', '2' };
static const unsigned char ECH2_MAGIC[8] = { 'V', 'G', 'U', 'E', 'C', 'H', '0', '2' };
static const unsigned char PKG3_MAGIC[8] = { 'V', 'G', 'U', 'P', 'K', 'G', '0', '3' };
static const unsigned char ECH3_MAGIC[8] = { 'V', 'G', 'U', 'E', 'C', 'H', '0', '3' };
static const unsigned char ECH4_MAGIC[8] = { 'V', 'G', 'U', 'E', 'C', 'H', '0', '4' };
static const unsigned char PKG4_MAGIC[8] = { 'V', 'G', 'U', 'P', 'K', 'G', '0', '4' };
static const unsigned char ECH5_MAGIC[8] = { 'V', 'G', 'U', 'E', 'C', 'H', '0', '5' };
/* a record's version by its magic: 2 (UPKG 2, UECHUNK 2) may hold LZOT segments, 3 also LZOM ones (UECHUNK 4 too),
 * UPKG 4 and UECHUNK 5 also LZOP ones */
static int magic_ver(const unsigned char *m) { return m[7] - '0'; }
static int magic_lzop(const unsigned char *m) { return m[3] == 'E' ? magic_ver(m) >= 5 : magic_ver(m) >= 4; }

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* bytes in memory as a reader */
typedef struct memr { const unsigned char *p; } memr;
static int memr_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((memr *)ctx)->p + at, n); return VG_OK; }
static vg_reader mem_reader(memr *m, const unsigned char *p, uint64_t n)
{
    m->p = p;
    vg_reader r = { m, n, memr_read };
    return r;
}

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
static int vb_write(void *ctx, const void *d, size_t n) { vbuf *b = ctx; vb_put(b, d, n); return b->oom ? VG_ERR : VG_OK; }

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
static uint64_t zz(int64_t v) { return ((uint64_t)v << 1) ^ (uint64_t)(v >> 63); }
static int64_t unzz(uint64_t v) { return (int64_t)(v >> 1) ^ -(int64_t)(v & 1); }

/* ---- a cursor over a reader (buffered), for the formats' tables ---------------------------------------------------- */

#define CUR_BUF 65536
typedef struct cur {
    const vg_reader *r;
    uint64_t p, end;
    int bad;
    uint64_t bat;
    size_t bn;
    unsigned char buf[CUR_BUF];
} cur;

static void c_init(cur *c, const vg_reader *r, uint64_t at, uint64_t end)
{
    c->r = r;
    c->p = at;
    c->end = end < r->size ? end : r->size;
    c->bad = at > c->end;
    c->bat = 0;
    c->bn = 0;
}
static void c_get(cur *c, void *out, size_t n)
{
    unsigned char *o = out;
    if (c->bad || n > c->end - c->p) { c->bad = 1; memset(out, 0, n); return; }
    while (n) {
        if (c->p >= c->bat && c->p < c->bat + c->bn) {
            size_t k = (size_t)(c->bat + c->bn - c->p);
            if (k > n) k = n;
            memcpy(o, c->buf + (c->p - c->bat), k);
            o += k;
            c->p += k;
            n -= k;
            continue;
        }
        size_t k = c->end - c->p < CUR_BUF ? (size_t)(c->end - c->p) : CUR_BUF;
        if (rd(c->r, c->p, c->buf, k) != VG_OK) { c->bad = 1; memset(o, 0, n); return; }
        c->bat = c->p;
        c->bn = k;
    }
}
static uint32_t c_u8(cur *c) { unsigned char b = 0; c_get(c, &b, 1); return b; }
static uint32_t c_u16(cur *c) { unsigned char b[2]; c_get(c, b, 2); return (uint32_t)b[0] | (uint32_t)b[1] << 8; }
static uint32_t c_u32(cur *c) { unsigned char b[4]; c_get(c, b, 4); return le32(b); }
static int32_t c_i32(cur *c) { return (int32_t)c_u32(c); }
static uint64_t c_u64(cur *c) { unsigned char b[8]; c_get(c, b, 8); return le64(b); }
static void c_skip(cur *c, uint64_t n) { if (c->bad || n > c->end - c->p) c->bad = 1; else c->p += n; }
/* Unreal's compact index: a sign bit, 6 bits, then 7 bits a byte (5 bytes at most) */
static int32_t c_ci(cur *c)
{
    uint32_t b = c_u8(c), v = b & 0x3F;
    int neg = (b & 0x80) != 0;
    if (b & 0x40) {
        for (int i = 0, sh = 6; i < 4; ++i, sh += 7) {
            uint32_t x = c_u8(c);
            if (i == 3 && (x & 0xF0)) { c->bad = 1; return 0; }
            v |= (x & 0x7F) << sh;
            if (!(x & 0x80)) break;
            if (i == 3) { c->bad = 1; return 0; }
        }
    }
    if (v > 0x7FFFFFFFu) { c->bad = 1; return 0; }
    return neg ? -(int32_t)v : (int32_t)v;
}

/* ---- names as UTF-8 ----------------------------------------------------------------------------------------------- */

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
static size_t put_u8(unsigned char *o, uint32_t u)
{
    if (u < 0x80) { o[0] = (unsigned char)u; return 1; }
    if (u < 0x800) { o[0] = (unsigned char)(0xC0 | u >> 6); o[1] = (unsigned char)(0x80 | (u & 63)); return 2; }
    if (u < 0x10000) { o[0] = (unsigned char)(0xE0 | u >> 12); o[1] = (unsigned char)(0x80 | ((u >> 6) & 63)); o[2] = (unsigned char)(0x80 | (u & 63)); return 3; }
    o[0] = (unsigned char)(0xF0 | u >> 18); o[1] = (unsigned char)(0x80 | ((u >> 12) & 63)); o[2] = (unsigned char)(0x80 | ((u >> 6) & 63)); o[3] = (unsigned char)(0x80 | (u & 63));
    return 4;
}
/* bytes (UTF-8 when valid, else Windows-1252) as UTF-8 into o (3n bytes of room); its length */
static size_t bytes_utf8(const unsigned char *s, size_t n, unsigned char *o)
{
    if (utf8_valid(s, n)) { memcpy(o, s, n); return n; }
    size_t k = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned c = s[i];
        uint32_t u = c >= 0x80 && c < 0xA0 ? CP1252[c - 0x80] : c;
        k += put_u8(o + k, u ? u : 0xFFFD);
    }
    return k;
}
/* UTF-16LE units as UTF-8 into o (3 bytes of room per unit); a lone surrogate becomes U+FFFD */
static size_t u16_utf8(const unsigned char *s, size_t units, unsigned char *o)
{
    size_t k = 0;
    for (size_t i = 0; i < units; ++i) {
        uint32_t u = (uint32_t)s[2 * i] | (uint32_t)s[2 * i + 1] << 8;
        if (u >= 0xD800 && u < 0xDC00 && i + 1 < units) {
            uint32_t v = (uint32_t)s[2 * i + 2] | (uint32_t)s[2 * i + 3] << 8;
            if (v >= 0xDC00 && v < 0xE000) { k += put_u8(o + k, 0x10000 + ((u - 0xD800) << 10) + (v - 0xDC00)); ++i; continue; }
        }
        if (u >= 0xD800 && u < 0xE000) u = 0xFFFD;
        k += put_u8(o + k, u);
    }
    return k;
}

static size_t put_hex(char *o, unsigned c)
{
    static const char H[] = "0123456789ABCDEF";
    o[0] = '%'; o[1] = H[c >> 4]; o[2] = H[c & 15];
    return 3;
}
/* one path part from UTF-8 bytes (out: 3n + 6 bytes of room): '/', '\', '%' and control bytes as %XX, "." and ".."
 * as %2E and %2E%2E, an empty part %2E */
static size_t put_part(const unsigned char *s, size_t n, char *out)
{
    if (n == 0 || (n == 1 && s[0] == '.')) { memcpy(out, "%2E", 3); return 3; }
    if (n == 2 && s[0] == '.' && s[1] == '.') { memcpy(out, "%2E%2E", 6); return 6; }
    size_t o = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned c = s[i];
        if (c < 0x20 || c == 0x7F || c == '/' || c == '\\' || c == '%') o += put_hex(out + o, c);
        else out[o++] = (char)c;
    }
    return o;
}

/* ---- pools, string sets and the listing (as the Unity plugin's) --------------------------------------------------- */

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

typedef struct item { const char *p; uint32_t n, idx; } item;
static int cmp_item(const void *x, const void *y)
{
    const item *a = x, *b = y;
    uint32_t n = a->n < b->n ? a->n : b->n;
    int c = memcmp(a->p, b->p, n);
    if (c) return c;
    return a->n < b->n ? -1 : a->n > b->n;
}

/* n members: paths (in the pool) and content ranges (size 0: no extent) */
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

/* The listing: folders implied by the paths, a path taken twice renamed "~2", "~3", …, in bytewise order. */
static int mlist_emit(mlist *L, const char *who, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    int rc = VG_ERR;
    htab taken = { 0 }, dups = { 0 };
    item *it = NULL;
    char *pbuf = malloc(VG_MAX_PATH + 1);
    uint64_t nfolders = 0, *prefix_h = malloc((VG_MAX_PATH / 2 + 2) * sizeof *prefix_h);
    uint32_t *prefix_n = malloc((VG_MAX_PATH / 2 + 2) * sizeof *prefix_n);
    if (!pbuf || !prefix_h || !prefix_n || ht_init(&taken) || ht_init(&dups)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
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
        hslot *s = ht_add(&taken, L->path[i], L->plen[i], h, 2, &added);
        if (!s) { seterr(err, errlen, "%s: out of memory", who); goto done; }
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
        if (taken.t[i].p && taken.t[i].v == 1) {
            /* (a file whose path is a folder's was renamed above: folders were taken first) */
            it[ni].p = taken.t[i].p; it[ni].n = taken.t[i].n; it[ni++].idx = NONE;
        }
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
    free(prefix_h);
    free(prefix_n);
    free(it);
    free(taken.t);
    free(dups.t);
    return rc;
}

/* ---- LZO1X: a decoder written here from the format ---------------------------------------------------------------
 *
 * An LZO1X stream is instructions; the STATE is how many literals the instruction before copied (0 to 3, or 4 after a
 * literal run of 4 or more). A first byte above 17 is a literal run of (byte - 17); else, per instruction byte t:
 *   t >= 64        a match of 3 + ((t >> 5) - 2) bytes … precisely: length (t >> 5) + 1, distance 1 + ((t >> 2) & 7)
 *                  + 8 * next byte; then t & 3 literals.
 *   32 <= t < 64   length 2 + (t & 31) (0: 33 + 255 per zero byte + the next byte), then 2 bytes LE: distance 1 + (v >> 2),
 *                  then v & 3 literals.
 *   16 <= t < 32   length 2 + (t & 7) (0: 9 + 255 per zero byte + the next byte), then 2 bytes LE: distance 16384 +
 *                  ((t & 8) << 11) + (v >> 2) (16384 exactly: the end of the stream), then v & 3 literals.
 *   t < 16, state 0      a literal run of 3 + t (t = 0: 18 + 255 per zero byte + the next byte); state becomes 4.
 *   t < 16, state 1..3   a match of 2 bytes, distance 1 + (t >> 2) + 4 * next byte; then t & 3 literals.
 *   t < 16, state 4      a match of 3 bytes, distance 2049 + (t >> 2) + 4 * next byte; then t & 3 literals.
 * Returns 0 when src[0, n) is one whole stream (its end marker its last 3 bytes; with tail, bytes may follow it) that
 * makes exactly un bytes.
 */
static int lzo_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t un, int tail)
{
    size_t ip = 0, op = 0;
    unsigned state = 0;
#define NEED(k) do { if ((k) > n - ip) return -1; } while (0)
#define LIT(k) do { size_t k_ = (k); NEED(k_); if (k_ > un - op) return -1; memcpy(dst + op, src + ip, k_); ip += k_; op += k_; } while (0)
#define EXT(base) do { size_t e_ = 0; for (;;) { NEED(1); unsigned b_ = src[ip++]; if (b_) { len = (base) + e_ + b_; break; } e_ += 255; if (e_ > un) return -1; } } while (0)
    if (n == 0) return -1;
    if (src[0] > 17) {
        size_t k = (size_t)src[0] - 17;
        ip = 1;
        LIT(k);
        state = k < 4 ? (unsigned)k : 4;
    }
    for (;;) {
        NEED(1);
        unsigned t = src[ip++];
        size_t len, dist;
        unsigned s;
        if (t >= 64) {
            NEED(1);
            len = (t >> 5) + 1;
            dist = 1 + ((t >> 2) & 7) + ((size_t)src[ip++] << 3);
            s = t & 3;
        } else if (t >= 32) {
            len = t & 31;
            if (len == 0) EXT(31);
            len += 2;
            NEED(2);
            unsigned v = src[ip] | (unsigned)src[ip + 1] << 8;
            ip += 2;
            dist = 1 + (v >> 2);
            s = v & 3;
        } else if (t >= 16) {
            len = t & 7;
            if (len == 0) EXT(7);
            len += 2;
            NEED(2);
            unsigned v = src[ip] | (unsigned)src[ip + 1] << 8;
            ip += 2;
            dist = ((size_t)(t & 8) << 11) + (v >> 2);
            if (dist == 0) return (ip == n || tail) && op == un ? 0 : -1;   /* the end marker (tail: bytes may follow it) */
            dist += 16384;
            s = v & 3;
        } else if (state == 0) {
            len = t;
            if (len == 0) EXT(15);
            LIT(len + 3);
            state = 4;
            continue;
        } else {
            NEED(1);
            len = state == 4 ? 3 : 2;
            dist = (state == 4 ? 2049 : 1) + (t >> 2) + ((size_t)src[ip++] << 2);
            s = t & 3;
        }
        if (dist > op || len > un - op) return -1;
        for (size_t i = 0; i < len; ++i, ++op) dst[op] = dst[op - dist];
        LIT(s);
        state = s;
    }
#undef NEED
#undef LIT
#undef EXT
}

/* ---- the layout: pieces of the view, segments of the file --------------------------------------------------------- */

typedef struct upiece { uint64_t at, n, content_at; } upiece;
enum { S_VCOPY = 0, S_RAW = 1, S_UNIT = 2, S_LZOT = 3, S_LZOM = 4, S_LZOP = 5 };
typedef struct useg {
    uint8_t kind;
    uint64_t file_at, n;        /* its bytes of the file */
    uint64_t v_at, v_n;         /* VCOPY: its view bytes (v_n = n); UNIT, LZOT: the stream's view bytes */
    uint64_t rec_at, rec_n;     /* RAW: its bytes in the record (rec_n = n); UNIT: the unit; LZOT: the stream's ops;
                                   LZOM: the model's body */
    uint64_t used;              /* UNIT: its stream's bytes (n - used: its tail) */
} useg;

typedef struct ulayout {
    uint64_t file_size, v_size, content_size, raw_n;
    upiece *p;
    uint64_t np, pcap;
    useg *s;
    uint64_t ns, scap;
    int segmented;
} ulayout;

static void ul_free(ulayout *L) { free(L->p); free(L->s); memset(L, 0, sizeof *L); }

static int ul_seg(ulayout *L, const useg *s)
{
    if (s->n == 0) return 0;
    if (s->kind == S_RAW && L->ns && L->s[L->ns - 1].kind == S_RAW) {   /* RAW next to RAW: one segment */
        useg *q = &L->s[L->ns - 1];
        q->n += s->n;
        q->rec_n += s->n;
        return 0;
    }
    if (s->kind == S_VCOPY && L->ns && L->s[L->ns - 1].kind == S_VCOPY && L->s[L->ns - 1].v_at + L->s[L->ns - 1].v_n == s->v_at) {
        useg *q = &L->s[L->ns - 1];
        q->n += s->n;
        q->v_n += s->n;
        return 0;
    }
    if (L->ns == L->scap) {
        uint64_t c = L->scap ? L->scap * 2 : 64;
        useg *q = realloc(L->s, (size_t)c * sizeof *q);
        if (!q) return -1;
        L->s = q;
        L->scap = c;
    }
    L->s[L->ns++] = *s;
    return 0;
}

/* a range of the view to keep as a member's bytes */
typedef struct urange { uint64_t at, n; } urange;
static int cmp_range(const void *x, const void *y)
{
    const urange *a = x, *b = y;
    if (a->at != b->at) return a->at < b->at ? -1 : 1;
    return a->n < b->n ? -1 : a->n > b->n;
}
/* the pieces: the ranges (of at least a byte) merged where they overlap, in view order */
static int ul_pieces(ulayout *L, const urange *r, uint64_t n)
{
    urange *s = malloc((size_t)(n ? n : 1) * sizeof *s);
    if (!s) return -1;
    uint64_t k = 0;
    for (uint64_t i = 0; i < n; ++i) if (r[i].n) s[k++] = r[i];
    qsort(s, (size_t)k, sizeof *s, cmp_range);
    free(L->p);
    L->p = malloc((size_t)(k ? k : 1) * sizeof *L->p);
    if (!L->p) { free(s); return -1; }
    L->np = 0;
    uint64_t cat = 0;
    for (uint64_t i = 0; i < k; ++i) {
        if (L->np && s[i].at < L->p[L->np - 1].at + L->p[L->np - 1].n) {
            upiece *q = &L->p[L->np - 1];
            uint64_t e = s[i].at + s[i].n;
            if (e > q->at + q->n) { cat += e - (q->at + q->n); q->n = e - q->at; }
            continue;
        }
        L->p[L->np].at = s[i].at;
        L->p[L->np].n = s[i].n;
        L->p[L->np].content_at = cat;
        cat += s[i].n;
        L->np++;
    }
    L->content_size = cat;
    free(s);
    return 0;
}
/* the content offset of view range [at, at+n) (which lies in a piece) */
static uint64_t ul_content_at(const ulayout *L, uint64_t at)
{
    uint64_t lo = 0, hi = L->np;
    while (hi - lo > 1) { uint64_t m = (lo + hi) / 2; if (L->p[m].at <= at) lo = m; else hi = m; }
    return L->p[lo].content_at + (at - L->p[lo].at);
}

static void ul_put_index(vbuf *b, const ulayout *L)
{
    vb_v(b, (uint64_t)L->segmented);
    vb_v(b, L->np);
    uint64_t end = 0;
    for (uint64_t i = 0; i < L->np; ++i) { vb_v(b, L->p[i].at - end); vb_v(b, L->p[i].n); end = L->p[i].at + L->p[i].n; }
    if (!L->segmented) return;
    vb_v(b, L->ns);
    uint64_t vend = 0;
    for (uint64_t i = 0; i < L->ns; ++i) {
        const useg *s = &L->s[i];
        vb_v(b, s->kind);
        vb_v(b, s->n);
        if (s->kind == S_VCOPY) { vb_v(b, zz((int64_t)(s->v_at - vend))); vend = s->v_at + s->v_n; }
        else if (s->kind == S_UNIT) {
            vb_v(b, zz((int64_t)(s->v_at - vend)));
            vb_v(b, s->v_n);
            vb_v(b, s->rec_n);
            vb_v(b, s->used);
            vend = s->v_at + s->v_n;
        } else if (s->kind == S_LZOT || s->kind == S_LZOM || s->kind == S_LZOP) {
            vb_v(b, zz((int64_t)(s->v_at - vend)));
            vb_v(b, s->v_n);
            vb_v(b, s->rec_n);
            vend = s->v_at + s->v_n;
        }
    }
}

/* Reads a record's trailer and index (what an encoder needs): the layout, where the gaps are. */
static int ul_load(const vg_reader *record, const unsigned char *magic, const char *who, uint64_t content_size, ulayout *L,
                   uint64_t *gaps_at, uint64_t *gaps_zn, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, magic, 8) != 0) {
        seterr(err, errlen, "%s: not a record of this plugin", who); return VG_ERR;
    }
    uint64_t v[7];
    for (int i = 0; i < 7; ++i) v[i] = le64(t + 8 + 8 * i);
    L->file_size = v[0];
    L->content_size = v[1];
    L->raw_n = v[2];
    *gaps_zn = v[3];
    uint64_t ix_at = v[4], ix_n = v[5];
    L->v_size = v[6];
    uint64_t body = record->size - TRAILER;
    if (L->content_size != content_size || L->raw_n > body || *gaps_zn > body - L->raw_n || ix_at != L->raw_n + *gaps_zn ||
        ix_n != body - ix_at || ix_n > (256u << 20) || L->content_size > L->v_size || L->v_size - L->content_size > UE_GAPS_MAX) {
        seterr(err, errlen, "%s: the record's trailer does not fit it", who); return VG_ERR;
    }
    *gaps_at = L->raw_n;
    unsigned char *ix = malloc((size_t)(ix_n ? ix_n : 1));
    if (!ix) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    if (rd(record, ix_at, ix, (size_t)ix_n) != VG_OK) { free(ix); seterr(err, errlen, "%s: the record's index does not read", who); return VG_ERR; }
    size_t i = 0;
    uint64_t seg = 0, np = 0;
#define GET(x) do { if (iv(ix, (size_t)ix_n, &i, &(x)) != 0) goto bad; } while (0)
    GET(seg);
    GET(np);
    if (seg > 1 || np > VG_MAX_MEMBERS || np > ix_n) goto bad;
    L->segmented = (int)seg;
    L->p = malloc((size_t)(np ? np : 1) * sizeof *L->p);
    if (!L->p) goto oom;
    L->np = np;
    uint64_t end = 0, cat = 0;
    for (uint64_t k = 0; k < np; ++k) {
        uint64_t d, n;
        GET(d);
        GET(n);
        if (n == 0 || d > L->v_size - end || n > L->v_size - end - d) goto bad;
        L->p[k].at = end + d;
        L->p[k].n = n;
        L->p[k].content_at = cat;
        cat += n;
        end = L->p[k].at + n;
    }
    if (cat != L->content_size) goto bad;
    if (L->segmented) {
        uint64_t ns;
        GET(ns);
        if (ns > ix_n) goto bad;
        L->s = malloc((size_t)(ns ? ns : 1) * sizeof *L->s);
        if (!L->s) goto oom;
        L->ns = ns;
        uint64_t fat = 0, rat = 0, vend = 0;
        for (uint64_t k = 0; k < ns; ++k) {
            useg *s = &L->s[k];
            uint64_t kind, n, x;
            memset(s, 0, sizeof *s);
            GET(kind);
            GET(n);
            if (kind > (magic_lzop(magic) ? S_LZOP : magic_ver(magic) >= 3 ? S_LZOM : magic_ver(magic) == 2 ? S_LZOT : S_UNIT) || n == 0 || n > L->file_size - fat) goto bad;
            s->kind = (uint8_t)kind;
            s->file_at = fat;
            s->n = n;
            if (kind == S_VCOPY) {
                GET(x);
                int64_t d = unzz(x);
                uint64_t va = vend + (uint64_t)d;
                if ((d < 0 && (uint64_t)-d > vend) || va > L->v_size || n > L->v_size - va) goto bad;
                s->v_at = va;
                s->v_n = n;
                vend = va + n;
            } else if (kind == S_RAW) {
                if (n > L->raw_n - rat) goto bad;
                s->rec_at = rat;
                s->rec_n = n;
                rat += n;
            } else if (kind == S_LZOT || kind == S_LZOM || kind == S_LZOP) {
                uint64_t vn, rn;
                GET(x);
                GET(vn);
                GET(rn);
                int64_t d = unzz(x);
                uint64_t va = vend + (uint64_t)d;
                if ((d < 0 && (uint64_t)-d > vend) || va > L->v_size || vn > L->v_size - va || vn > UE_MAX_BLOCK ||
                    n > LZO_MAX_IN || rn == 0 || rn > n || rn > L->raw_n - rat || (kind == S_LZOP && rn != 2)) goto bad;
                s->v_at = va;
                s->v_n = vn;
                s->rec_at = rat;
                s->rec_n = rn;
                rat += rn;
                vend = va + vn;
            } else {
                uint64_t vn, rn, used;
                GET(x);
                GET(vn);
                GET(rn);
                GET(used);
                int64_t d = unzz(x);
                uint64_t va = vend + (uint64_t)d;
                if ((d < 0 && (uint64_t)-d > vend) || va > L->v_size || vn > L->v_size - va || vn > UE_MAX_BLOCK ||
                    rn == 0 || rn > L->raw_n - rat || used == 0 || used > n) goto bad;
                s->v_at = va;
                s->v_n = vn;
                s->rec_at = rat;
                s->rec_n = rn;
                s->used = used;
                rat += rn;
                vend = va + vn;
            }
            fat += n;
        }
        if (fat != L->file_size || rat != L->raw_n) goto bad;
    } else if (L->file_size != L->v_size || L->raw_n != 0) goto bad;
    if (i != ix_n) goto bad;
#undef GET
    free(ix);
    return VG_OK;
bad:
    free(ix);
    ul_free(L);
    seterr(err, errlen, "%s: the record's index does not read", who);
    return VG_ERR;
oom:
    free(ix);
    ul_free(L);
    seterr(err, errlen, "%s: out of memory", who);
    return VG_ERR;
}

/* ---- the encoder (one for the three plugins) ---------------------------------------------------------------------- */

typedef struct vspan { uint64_t at, n, src_at; int from_content; } vspan;

typedef struct uenc {
    const char *who;
    ulayout L;
    const vg_reader *content, *record;
    unsigned char *gaps;
    vspan *vs;
    uint64_t nvs;
    vg_reader vr;               /* the view, for the units' cursor */
    vgu_cursor *cur;
    uint64_t cur_seg;
    unsigned char *lz, *lz_dec, *lz_ops;   /* LZOT, LZOM: the block made last (segment lz_seg), its view bytes, its ops
                                              (LZOM: its body) */
    uint64_t lz_seg;
    lzm_ctx *lzx;               /* LZOM: the model's buffers */
} uenc;

static int uenc_vread(void *ctx, uint64_t at, void *buf, size_t n)
{
    uenc *e = ctx;
    unsigned char *o = buf;
    if (at > e->L.v_size || n > e->L.v_size - at) return VG_ERR;
    if (!n) return VG_OK;
    uint64_t lo = 0, hi = e->nvs;
    while (hi - lo > 1) { uint64_t m = (lo + hi) / 2; if (e->vs[m].at <= at) lo = m; else hi = m; }
    for (uint64_t i = lo; n; ++i) {
        if (i >= e->nvs) return VG_ERR;
        const vspan *s = &e->vs[i];
        uint64_t off = at - s->at;
        size_t k = s->n - off < n ? (size_t)(s->n - off) : n;
        if (s->from_content) { if (rd(e->content, s->src_at + off, o, k) != VG_OK) return VG_ERR; }
        else memcpy(o, e->gaps + s->src_at + off, k);
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

static void uenc_close(void *h)
{
    uenc *e = h;
    if (!e) return;
    ul_free(&e->L);
    free(e->gaps);
    free(e->vs);
    vgu_cursor_free(e->cur);
    free(e->lz);
    free(e->lz_dec);
    free(e->lz_ops);
    lzm_ctx_free(e->lzx);
    free(e);
}

static uenc *uenc_open(const vg_reader *content, const vg_reader *record, const unsigned char *magic, const char *who,
                       char *err, size_t errlen)
{
    uenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "%s: out of memory", who); return NULL; }
    e->who = who;
    e->content = content;
    e->record = record;
    e->cur_seg = UINT64_MAX;
    e->lz_seg = UINT64_MAX;
    uint64_t gat, gzn;
    if (ul_load(record, magic, who, content->size, &e->L, &gat, &gzn, err, errlen) != VG_OK) { free(e); return NULL; }
    uint64_t gn = e->L.v_size - e->L.content_size;
    e->gaps = malloc((size_t)(gn ? gn : 1));
    e->vs = malloc((size_t)(2 * e->L.np + 1) * sizeof *e->vs);
    unsigned char *z = malloc((size_t)(gzn ? gzn : 1));
    if (!e->gaps || !e->vs || !z) { free(z); seterr(err, errlen, "%s: out of memory", who); uenc_close(e); return NULL; }
    if (rd(record, gat, z, (size_t)gzn) != VG_OK) { free(z); seterr(err, errlen, "%s: the record's gaps do not read", who); uenc_close(e); return NULL; }
    uLongf dn = (uLongf)gn;
    int zr = gn ? uncompress(e->gaps, &dn, z, (uLong)gzn) : (gzn == 0 ? Z_OK : Z_DATA_ERROR);
    free(z);
    if (zr != Z_OK || dn != gn) { seterr(err, errlen, "%s: the record's gaps do not decompress", who); uenc_close(e); return NULL; }
    uint64_t v = 0, g = 0;
    for (uint64_t i = 0; i < e->L.np; ++i) {
        if (e->L.p[i].at > v) { e->vs[e->nvs++] = (vspan){ v, e->L.p[i].at - v, g, 0 }; g += e->L.p[i].at - v; }
        e->vs[e->nvs++] = (vspan){ e->L.p[i].at, e->L.p[i].n, e->L.p[i].content_at, 1 };
        v = e->L.p[i].at + e->L.p[i].n;
    }
    if (v < e->L.v_size) { e->vs[e->nvs++] = (vspan){ v, e->L.v_size - v, g, 0 }; g += e->L.v_size - v; }
    if (g != gn) { seterr(err, errlen, "%s: the record's gaps do not fit its index", who); uenc_close(e); return NULL; }
    e->vr.ctx = e;
    e->vr.size = e->L.v_size;
    e->vr.read = uenc_vread;
    if (e->L.segmented) {
        e->cur = vgu_cursor_new();
        if (!e->cur) { seterr(err, errlen, "%s: out of memory", who); uenc_close(e); return NULL; }
        for (uint64_t i = 0; i < e->L.ns; ++i) {
            const useg *s = &e->L.s[i];
            if (s->kind != S_UNIT) continue;
            char why[512];
            if (vgu_check(e->cur, record, s->rec_at, s->rec_at + s->rec_n, why, sizeof why) != VG_OK) {
                seterr(err, errlen, "%s: the unit at byte %llu: %s", who, (unsigned long long)s->file_at, why); uenc_close(e); return NULL;
            }
        }
    }
    return e;
}

/* An LZOT segment's block made again: its ops (the record) with the literals its view bytes give back (lztok.h); an
 * LZOM segment's: its ops from the model's body (the record) and its view bytes, then the same (lzmodel.h). */
static int uenc_lzot(uenc *e, uint64_t i, char *err, size_t errlen)
{
    const useg *s = &e->L.s[i];
    e->lz_seg = UINT64_MAX;
    if (!e->lz) {   /* sized once, for the record's largest LZOT block (its ops are never longer than it) */
        uint64_t mn = 1, mv = 1;
        for (uint64_t k = 0; k < e->L.ns; ++k)
            if (e->L.s[k].kind == S_LZOT || e->L.s[k].kind == S_LZOM || e->L.s[k].kind == S_LZOP) {
                if (e->L.s[k].n > mn) mn = e->L.s[k].n;
                if (e->L.s[k].v_n > mv) mv = e->L.s[k].v_n;
                if (e->L.s[k].kind == S_LZOP && LZOPRO_BOUND(e->L.s[k].v_n) > mn) mn = LZOPRO_BOUND(e->L.s[k].v_n);   /* (the compressor's room) */
            }
        e->lz = malloc((size_t)mn);
        e->lz_ops = malloc((size_t)mn);
        e->lz_dec = malloc((size_t)mv);
        if (!e->lz || !e->lz_ops || !e->lz_dec) { seterr(err, errlen, "%s: out of memory", e->who); return VG_ERR; }
    }
    if (uenc_vread(e, s->v_at, e->lz_dec, (size_t)s->v_n) != VG_OK) { seterr(err, errlen, "%s: the content does not read", e->who); return VG_ERR; }
    if (rd(e->record, s->rec_at, e->lz_ops, (size_t)s->rec_n) != VG_OK) { seterr(err, errlen, "%s: the record does not read", e->who); return VG_ERR; }
    if (s->kind == S_LZOP) {
        /* LZO Professional's compressor (lzopro.h), its buffer offset the record's two bytes */
        uint32_t A = (uint32_t)e->lz_ops[0] | (uint32_t)e->lz_ops[1] << 8;
        uint64_t room = LZOPRO_BOUND(s->v_n) > s->n ? LZOPRO_BOUND(s->v_n) : s->n;
        if (lzopro_compress(e->lz_dec, (size_t)s->v_n, A, e->lz, (size_t)room) != s->n) {
            seterr(err, errlen, "%s: the LZO block at byte %llu is not made by LZO Professional's compressor", e->who, (unsigned long long)s->file_at);
            return VG_ERR;
        }
    } else if (s->kind == S_LZOM) {
        char why[160];
        if (!e->lzx && !(e->lzx = lzm_ctx_new())) { seterr(err, errlen, "%s: out of memory", e->who); return VG_ERR; }
        if (lzm_build(e->lzx, LZM_LZO1X, e->lz_ops, (size_t)s->rec_n, e->lz_dec, 0, s->v_n, e->lz, (size_t)s->n, why, sizeof why)) {
            seterr(err, errlen, "%s: the LZO block at byte %llu is not made by its model (%s)", e->who, (unsigned long long)s->file_at, why);
            return VG_ERR;
        }
    } else if (lzt_lzo1x_build(e->lz_ops, (size_t)s->rec_n, e->lz_dec, s->v_n, e->lz, (size_t)s->n) != 0) {
        seterr(err, errlen, "%s: the LZO block at byte %llu is not made by its ops", e->who, (unsigned long long)s->file_at); return VG_ERR;
    }
    e->lz_seg = i;
    return VG_OK;
}

static int uenc_read(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    uenc *e = h;
    unsigned char *o = buf;
    if (at > e->L.file_size || n > e->L.file_size - at) { seterr(err, errlen, "%s: a read past the container's end", e->who); return VG_ERR; }
    if (!e->L.segmented) {
        if (uenc_vread(e, at, buf, n) != VG_OK) { seterr(err, errlen, "%s: the content does not read", e->who); return VG_ERR; }
        return VG_OK;
    }
    uint64_t lo = 0, hi = e->L.ns;
    while (hi - lo > 1) { uint64_t m = (lo + hi) / 2; if (e->L.s[m].file_at <= at) lo = m; else hi = m; }
    for (uint64_t i = lo; n; ++i) {
        if (i >= e->L.ns) { seterr(err, errlen, "%s: internal error", e->who); return VG_ERR; }
        const useg *s = &e->L.s[i];
        uint64_t off = at - s->file_at;
        size_t k = s->n - off < n ? (size_t)(s->n - off) : n;
        if (s->kind == S_VCOPY) {
            if (uenc_vread(e, s->v_at + off, o, k) != VG_OK) { seterr(err, errlen, "%s: the content does not read", e->who); return VG_ERR; }
        } else if (s->kind == S_RAW) {
            if (rd(e->record, s->rec_at + off, o, k) != VG_OK) { seterr(err, errlen, "%s: the record does not read", e->who); return VG_ERR; }
        } else if (s->kind == S_LZOT || s->kind == S_LZOM || s->kind == S_LZOP) {
            if (e->lz_seg != i && uenc_lzot(e, i, err, errlen) != VG_OK) return VG_ERR;
            memcpy(o, e->lz + off, k);
        } else {
            if (e->cur_seg != i) {
                vgu_unit u = { s->rec_at, s->rec_at + s->rec_n, s->v_at, s->v_n, 0, s->n, s->used, NULL, 0 };
                e->cur_seg = UINT64_MAX;
                if (vgu_cursor_open(e->cur, &e->vr, e->record, &u, err, errlen) != VG_OK) return VG_ERR;
                e->cur_seg = i;
            }
            if (vgu_cursor_read(e->cur, off, o, k, err, errlen) != VG_OK) { e->cur_seg = UINT64_MAX; return VG_ERR; }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

static uint64_t uenc_size(const vg_reader *content, const vg_reader *record, const unsigned char *magic, const char *who,
                          char *err, size_t errlen)
{
    ulayout L;
    uint64_t a, b;
    if (ul_load(record, magic, who, content->size, &L, &a, &b, err, errlen) != VG_OK) return UINT64_MAX;
    uint64_t n = L.file_size;
    ul_free(&L);
    return n;
}

/* ---- decode's end (one for the three plugins) ----------------------------------------------------------------------
 *
 * Given the layout (pieces; segments when coded) and the view (vsrc: the container itself when not coded, else the
 * decoded bytes in memory) and the RAW region already made (raw): makes the record (the RAW region, the gaps, the
 * index, the trailer), checks that an encoder reading it gives back every byte of the container that is not a unit's
 * (the units were checked as they were made), then writes the content (the pieces) and the record. */

typedef struct pcread { const ulayout *L; const vg_reader *v; } pcread;
static int pc_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const pcread *P = ctx;
    const ulayout *L = P->L;
    unsigned char *o = buf;
    if (!n) return VG_OK;
    uint64_t lo = 0, hi = L->np;
    while (hi - lo > 1) { uint64_t m = (lo + hi) / 2; if (L->p[m].content_at <= at) lo = m; else hi = m; }
    for (uint64_t i = lo; n; ++i) {
        if (i >= L->np) return VG_ERR;
        uint64_t off = at - L->p[i].content_at;
        size_t k = L->p[i].n - off < n ? (size_t)(L->p[i].n - off) : n;
        if (rd(P->v, L->p[i].at + off, o, k) != VG_OK) return VG_ERR;
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

static int ul_finish(const char *who, const unsigned char *magic, ulayout *L, const vg_reader *c, const vg_reader *vsrc,
                     vbuf *raw, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    int rc = VG_ERR;
    vbuf rec = { 0 }, gaps = { 0 };
    unsigned char *buf = malloc(1u << 20), *chk = malloc(1u << 20), *z = NULL;
    uenc *e = NULL;
    if (!buf || !chk) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    L->file_size = c->size;
    L->raw_n = raw->n;
    if (!L->segmented && L->v_size != c->size) { seterr(err, errlen, "%s: internal error (view)", who); goto done; }
    if (L->v_size - L->content_size > UE_GAPS_MAX) { seterr(err, errlen, "%s: more than %u bytes outside the members", who, UE_GAPS_MAX); goto done; }
    /* the gaps */
    uint64_t v = 0;
    for (uint64_t i = 0; i <= L->np; ++i) {
        uint64_t end = i < L->np ? L->p[i].at : L->v_size;
        while (v < end) {
            size_t k = end - v < (1u << 20) ? (size_t)(end - v) : (1u << 20);
            if (rd(vsrc, v, buf, k) != VG_OK) { seterr(err, errlen, "%s: the container does not read", who); goto done; }
            vb_put(&gaps, buf, k);
            v += k;
        }
        if (i < L->np) v = L->p[i].at + L->p[i].n;
    }
    if (gaps.oom) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    uLongf zn = compressBound((uLong)gaps.n);
    z = malloc((size_t)zn);
    if (!z) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    if (gaps.n == 0) zn = 0;
    else if (compress2(z, &zn, gaps.p, (uLong)gaps.n, 9) != Z_OK) { seterr(err, errlen, "%s: the gaps do not compress", who); goto done; }
    vb_put(&rec, raw->p, raw->n);
    vb_put(&rec, z, (size_t)zn);
    uint64_t ix_at = rec.n;
    ul_put_index(&rec, L);
    uint64_t tv[7] = { L->file_size, L->content_size, L->raw_n, (uint64_t)zn, ix_at, rec.n - ix_at, L->v_size };
    unsigned char t[TRAILER] = { 0 };
    memcpy(t, magic, 8);
    for (int i = 0; i < 7; ++i) wr64(t + 8 + 8 * i, tv[i]);
    vb_put(&rec, t, TRAILER);
    if (rec.oom) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    /* the check: an encoder over the record and the content (read from the view) */
    {
        memr rm;
        vg_reader rr = mem_reader(&rm, rec.p, rec.n);
        pcread P = { L, vsrc };
        vg_reader cr = { &P, L->content_size, pc_read };
        e = uenc_open(&cr, &rr, magic, who, err, errlen);
        if (!e) goto done;
        int same = e->L.np == L->np && e->L.segmented == L->segmented && e->L.ns == (L->segmented ? L->ns : 0) && e->L.v_size == L->v_size;
        for (uint64_t i = 0; same && i < L->np; ++i) same = e->L.p[i].at == L->p[i].at && e->L.p[i].n == L->p[i].n;
        for (uint64_t i = 0; same && i < e->L.ns; ++i) {
            const useg *a = &e->L.s[i], *b = &L->s[i];
            same = a->kind == b->kind && a->file_at == b->file_at && a->n == b->n && a->rec_at == b->rec_at && a->rec_n == b->rec_n &&
                   (a->kind == S_RAW || (a->v_at == b->v_at && a->v_n == b->v_n)) && (a->kind != S_UNIT || a->used == b->used);
        }
        if (!same) { seterr(err, errlen, "%s: the record does not read back as it was made", who); goto done; }
        uint64_t nseg = L->segmented ? L->ns : 1;
        for (uint64_t i = 0; i < nseg; ++i) {
            uint64_t at = L->segmented ? L->s[i].file_at : 0, n = L->segmented ? L->s[i].n : c->size;
            if (L->segmented && L->s[i].kind == S_UNIT) continue;
            while (n) {
                size_t k = n < (1u << 20) ? (size_t)n : (1u << 20);
                if (rd(c, at, buf, k) != VG_OK) { seterr(err, errlen, "%s: the container does not read", who); goto done; }
                if (uenc_read(e, at, chk, k, err, errlen) != VG_OK) goto done;
                if (memcmp(buf, chk, k) != 0) { seterr(err, errlen, "%s: byte %llu is not made again (internal error)", who, (unsigned long long)at); goto done; }
                at += k;
                n -= k;
            }
        }
    }
    /* write them out */
    for (uint64_t i = 0; i < L->np; ++i) {
        uint64_t at = L->p[i].at, n = L->p[i].n;
        while (n) {
            size_t k = n < (1u << 20) ? (size_t)n : (1u << 20);
            if (rd(vsrc, at, buf, k) != VG_OK || content->write(content->ctx, buf, k) != VG_OK) {
                seterr(err, errlen, "%s: the content cannot be written", who); goto done;
            }
            at += k;
            n -= k;
        }
    }
    if (record->write(record->ctx, rec.p, rec.n) != VG_OK) { seterr(err, errlen, "%s: the record cannot be written", who); goto done; }
    rc = VG_OK;
done:
    uenc_close(e);
    free(buf);
    free(chk);
    free(z);
    free(rec.p);
    free(gaps.p);
    return rc;
}

/* ---- building a coded container's view (and, for decode, its segments) ------------------------------------------- */

typedef struct vbuild {
    const char *who;
    const vg_reader *c;
    int decode;                   /* 1: segments and RAW region too; 0: the view only (list) */
    unsigned char *v;             /* the view from byte v_base (UECHUNK: one chunk's at a time; else the whole view) */
    uint64_t v_base, vn, vcap;    /* vn: the view's end made (or reserved); vcap: bytes allocated */
    ulayout *L;
    vbuf raw;                     /* the RAW region from record byte raw_base (UECHUNK writes it out per chunk) */
    uint64_t raw_base;
    vgz_search *zs;
    unsigned char *tmp;           /* a block's compressed bytes */
    size_t tmpcap;
    int lzot;                     /* version 2 and 3: LZO blocks as their ops (LZOT segments) */
    int lzom;                     /* version 3: ... or the model's (LZOM segments) */
    int lzop;                     /* UPKG 4, UECHUNK 5: ... or LZO Professional's compressor's (LZOP segments) */
    lzm_ctx *lzx;
    lzm_memory lzmem;
    unsigned char *ops, *chk;     /* an LZO block's ops, and the block made again from them (tmpcap bytes each) */
    uint64_t n_fam, n_tok, n_zraw, n_lzo, n_lzot, n_lzom, n_lzop;
} vbuild;

static void vbuild_free(vbuild *B)
{
    free(B->v);
    free(B->raw.p);
    free(B->tmp);
    free(B->ops);
    free(B->chk);
    lzm_ctx_free(B->lzx);
    if (B->zs) vgz_search_free(B->zs);
    memset(B, 0, sizeof *B);
}

static uint64_t rpos(const vbuild *B) { return B->raw_base + B->raw.n; }

/* room for the view up to `end` (zeros where nothing is made) */
static int v_room(vbuild *B, uint64_t end, char *err, size_t errlen)
{
    if (end - B->v_base > UE_VIEW_MAX) { seterr(err, errlen, "%s: the decoded package is larger than %llu bytes", B->who, (unsigned long long)UE_VIEW_MAX); return VG_ERR; }
    if (end - B->v_base > B->vcap) {
        uint64_t c = B->vcap ? B->vcap : (1u << 20);
        while (c < end - B->v_base) c *= 2;
        if (c > UE_VIEW_MAX) c = UE_VIEW_MAX;
        unsigned char *q = realloc(B->v, (size_t)c);
        if (!q) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
        memset(q + B->vcap, 0, (size_t)(c - B->vcap));
        B->v = q;
        B->vcap = c;
    }
    if (end > B->vn) B->vn = end;
    return VG_OK;
}

static int tmp_room(vbuild *B, size_t n, char *err, size_t errlen)
{
    if (n <= B->tmpcap) return VG_OK;
    unsigned char *q = realloc(B->tmp, n);
    if (!q) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
    B->tmp = q;
    B->tmpcap = n;
    if (B->lzot) {
        free(B->ops);
        free(B->chk);
        B->ops = malloc(n);
        B->chk = malloc(n);
        if (!B->ops || !B->chk) { B->tmpcap = 0; seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
    }
    return VG_OK;
}

static int seg_raw(vbuild *B, uint64_t at, uint64_t n, char *err, size_t errlen)
{
    if (!B->decode || !n) return VG_OK;
    uint64_t r0 = rpos(B);
    unsigned char buf[65536];
    for (uint64_t k = 0; k < n;) {
        size_t m = n - k < sizeof buf ? (size_t)(n - k) : sizeof buf;
        if (rd(B->c, at + k, buf, m) != VG_OK) { seterr(err, errlen, "%s: the container does not read", B->who); return VG_ERR; }
        vb_put(&B->raw, buf, m);
        k += m;
    }
    useg s = { S_RAW, at, n, 0, 0, r0, n, 0 };
    if (B->raw.oom || ul_seg(B->L, &s)) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
    return VG_OK;
}

static int seg_vcopy(vbuild *B, uint64_t at, uint64_t n, uint64_t v_at, char *err, size_t errlen)
{
    if (!B->decode || !n) return VG_OK;
    useg s = { S_VCOPY, at, n, v_at, n, 0, 0, 0 };
    if (ul_seg(B->L, &s)) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
    return VG_OK;
}

/* the view writer a unit's stream inflates into */
typedef struct vwrite { unsigned char *p; uint64_t at, end; } vwrite;
static int vwrite_put(void *ctx, const void *d, size_t n)
{
    vwrite *w = ctx;
    if (n > w->end - w->at) return VG_ERR;
    memcpy(w->p + w->at, d, n);
    w->at += n;
    return VG_OK;
}

/* plain inflate of a zlib stream at src[0, n) into dst (cap bytes): its decoded size, or UINT64_MAX when it does not
 * decode as one zlib stream within n bytes and cap */
static uint64_t z_inflate(const unsigned char *src, size_t n, unsigned char *dst, uint64_t cap, size_t *used)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit(&z) != Z_OK) return UINT64_MAX;
    z.next_in = (unsigned char *)src;
    z.avail_in = (uInt)n;
    z.next_out = dst;
    z.avail_out = (uInt)(cap > 0xFFFFFFFFu ? 0xFFFFFFFFu : cap);
    int r = inflate(&z, Z_FINISH);
    uint64_t out = z.total_out;
    *used = (size_t)z.total_in;
    inflateEnd(&z);
    return r == Z_STREAM_END ? out : UINT64_MAX;
}

static int zhdr_ok(const unsigned char *h) { return (h[0] & 0x0F) == 8 && (h[0] >> 4) <= 7 && !(h[1] & 0x20) && (((unsigned)h[0] << 8 | h[1]) % 31) == 0; }

/* A zlib block: container bytes [at, at+n), decoding to the view at v_at: exactly `want` bytes (UINT64_MAX: as many as
 * it makes, at most UE_MAX_BLOCK). Its decoded size in *made. Returns VG_OK, or VG_ERR (err set) when it is not one. */
static int block_zlib(vbuild *B, uint64_t at, uint64_t n, uint64_t v_at, uint64_t want, uint64_t *made, char *err, size_t errlen)
{
    uint64_t cap = want == UINT64_MAX ? UE_MAX_BLOCK : want;
    if (n < 3 || n > UE_MAX_BLOCK + (UE_MAX_BLOCK >> 3) + 1024) { seterr(err, errlen, "%s: the zlib block at byte %llu is not one", B->who, (unsigned long long)at); return VG_ERR; }
    if (tmp_room(B, (size_t)n, err, errlen) != VG_OK || v_room(B, v_at + cap, err, errlen) != VG_OK) return VG_ERR;
    if (rd(B->c, at, B->tmp, (size_t)n) != VG_OK) { seterr(err, errlen, "%s: the container does not read", B->who); return VG_ERR; }
    size_t used = 0;
    unsigned char *vp = B->v + (v_at - B->v_base);
    uint64_t got = zhdr_ok(B->tmp) ? z_inflate(B->tmp, (size_t)n, vp, cap, &used) : UINT64_MAX;
    if (got == UINT64_MAX || (want != UINT64_MAX && got != want)) {
        seterr(err, errlen, "%s: the zlib block at byte %llu does not decode to its %llu bytes", B->who, (unsigned long long)at, (unsigned long long)cap);
        return VG_ERR;
    }
    if (want == UINT64_MAX) B->vn = v_at + got;   /* give back the room it did not take */
    *made = got;
    if (!B->decode) return VG_OK;
    /* as a unit: the header RAW, then the stream and the bytes after it in the block (the segments are added once
     * the unit is made: a RAW header merges into the RAW segment before it) */
    size_t n0 = B->raw.n;
    uint64_t r0 = rpos(B);
    vb_put(&B->raw, B->tmp, 2);
    uint64_t r1 = rpos(B);
    vwrite vw = { vp, 0, got };
    vg_writer cw = { &vw, vwrite_put }, rw = { &B->raw, vb_write };
    vgu_decode_args ua = { B->c, at + 2, n - 2, got, NULL, 0, &cw, &rw, r1, NULL, NULL, B->zs, NULL, NULL };
    vgu_decode_result res;
    char why[512];
    if (!B->raw.oom && vgu_decode(&ua, &res, why, sizeof why) == VG_OK && res.produced == got && vw.at == got && res.record_end == rpos(B)) {
        useg h = { S_RAW, at, 2, 0, 0, r0, 2, 0 };
        useg u = { S_UNIT, at + 2, n - 2, v_at, got, r1, res.record_end - r1, res.used };
        if (ul_seg(B->L, &h) || ul_seg(B->L, &u)) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
        if (res.kind == VGU_FAMILY) B->n_fam++; else B->n_tok++;
        return VG_OK;
    }
    if (B->raw.oom) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
    /* no unit: the block stays RAW (the view is inflated again: the failed unit may have written part of it) */
    B->raw.n = n0;
    if (z_inflate(B->tmp, (size_t)n, vp, got, &used) != got) { seterr(err, errlen, "%s: internal error (zlib)", B->who); return VG_ERR; }
    B->n_zraw++;
    return seg_raw(B, at, n, err, errlen);
}

/* An LZO1X block: decoded to the view. Version 2: an LZOT segment (its ops in the record) when the block is one stream
 * that its ops and view bytes make again (checked here: UECHUNK has no later check); else (version 1, and a block with
 * bytes after its stream's end) kept RAW. */
static int block_lzo(vbuild *B, uint64_t at, uint64_t n, uint64_t v_at, uint64_t want, char *err, size_t errlen)
{
    if (n > LZO_MAX_IN || want > UE_MAX_BLOCK) { seterr(err, errlen, "%s: the LZO block at byte %llu is too large", B->who, (unsigned long long)at); return VG_ERR; }
    if (tmp_room(B, (size_t)(n ? n : 1), err, errlen) != VG_OK || v_room(B, v_at + want, err, errlen) != VG_OK) return VG_ERR;
    if (rd(B->c, at, B->tmp, (size_t)n) != VG_OK) { seterr(err, errlen, "%s: the container does not read", B->who); return VG_ERR; }
    unsigned char *vp = B->v + (v_at - B->v_base);
    if (B->decode && B->lzot && n) {
        size_t on = 0, used = 0;
        uint64_t made = 0;
        char why[160];
        if (lzt_lzo1x_split(B->tmp, (size_t)n, vp, 0, want, B->ops, &on, &made, &used, why, sizeof why) == 0 && made == want &&
            used == n && lzt_lzo1x_build(B->ops, on, vp, want, B->chk, (size_t)n) == 0 && memcmp(B->chk, B->tmp, (size_t)n) == 0) {
            if (B->lzop) {
                /* UPKG 4, UECHUNK 5: LZO Professional's very block (lzopro.h): its buffer offset alone */
                uint32_t A;
                int f = lzopro_find(vp, (size_t)want, B->tmp, (size_t)n, &A);
                if (f < 0) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
                if (f) {
                    unsigned char a2[2] = { (unsigned char)A, (unsigned char)(A >> 8) };
                    useg s = { S_LZOP, at, n, v_at, want, rpos(B), 2, 0 };
                    vb_put(&B->raw, a2, 2);
                    if (B->raw.oom || ul_seg(B->L, &s)) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
                    B->n_lzop++;
                    return VG_OK;
                }
            }
            if (B->lzom) {
                /* version 3: the model's body when it makes the block again and is smaller than its ops */
                unsigned char *body = NULL;
                size_t nb = 0;
                if (!B->lzx && !(B->lzx = lzm_ctx_new())) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
                int m = lzm_make(B->lzx, LZM_LZO1X, B->ops, on, vp, 0, want, &B->lzmem, &body, &nb, why, sizeof why);
                if (m < 0) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
                int ok = m && nb < on &&
                         lzm_build(B->lzx, LZM_LZO1X, body, nb, vp, 0, want, B->chk, (size_t)n, why, sizeof why) == 0 &&
                         memcmp(B->chk, B->tmp, (size_t)n) == 0;
                if (ok) {
                    useg s = { S_LZOM, at, n, v_at, want, rpos(B), nb, 0 };
                    vb_put(&B->raw, body, nb);
                    free(body);
                    if (B->raw.oom || ul_seg(B->L, &s)) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
                    B->n_lzom++;
                    return VG_OK;
                }
                free(body);
            }
            useg s = { S_LZOT, at, n, v_at, want, rpos(B), on, 0 };
            vb_put(&B->raw, B->ops, on);
            if (B->raw.oom || ul_seg(B->L, &s)) { seterr(err, errlen, "%s: out of memory", B->who); return VG_ERR; }
            B->n_lzot++;
            return VG_OK;
        }
    }
    if (lzo_decode(B->tmp, (size_t)n, vp, (size_t)want, B->lzot) != 0) {
        seterr(err, errlen, "%s: the LZO block at byte %llu does not decode to its %llu bytes", B->who, (unsigned long long)at, (unsigned long long)want);
        return VG_ERR;
    }
    B->n_lzo++;
    return seg_raw(B, at, n, err, errlen);
}

/* A UE3 compressed chunk at file byte `at` (its bytes end at or before `end`), decoded to the view at v_at.
 * method: 1 zlib, 2 LZO1X, 0 told apart per block. Its file end in *cend, its decoded size in *vlen. */
/* A compressed chunk's header at byte at (before end): NARROW, as UE3 writes it (the tag, the block size, the compressed
 * and decoded sums, 32-bit each, then per block its compressed and decoded sizes, 32-bit), or WIDE, as UE4 writes it
 * (FCompressedChunkInfo: the same fields 64-bit each, the tag's high half zero; UE4's compressed bulk data, Little
 * Nightmares' font files). Its fields, its length (hlen: the block table's end) and the block table (t, malloc'd: the
 * caller frees it), checked to add up. A size past 32 bits in a wide header is refused (no block is that big). */
typedef struct chead { uint64_t bs, csum, usum, nb, hlen; unsigned char *t; } chead;
static uint64_t ch_word(const unsigned char *p, int wide) { return wide ? le64(p) : le32(p); }
static void ch_block(const chead *H, int wide, uint64_t i, uint64_t *bc, uint64_t *bu)
{
    *bc = ch_word(H->t + (wide ? 16 : 8) * i, wide);
    *bu = ch_word(H->t + (wide ? 16 : 8) * i + (wide ? 8 : 4), wide);
}
static int ch_head(const vg_reader *c, uint64_t at, uint64_t end, int wide, chead *H, const char *who, char *err, size_t errlen)
{
    unsigned char h[32];
    const uint64_t w = wide ? 8 : 4, hn = 4 * w, ew = 2 * w;
    memset(H, 0, sizeof *H);
    if (end < at || end - at < hn || rd(c, at, h, (size_t)hn) != VG_OK || ch_word(h, wide) != UE_TAG) {
        seterr(err, errlen, "%s: no compressed chunk at byte %llu", who, (unsigned long long)at); return VG_ERR;
    }
    H->bs = ch_word(h + w, wide); H->csum = ch_word(h + 2 * w, wide); H->usum = ch_word(h + 3 * w, wide);
    if (H->bs == 0 || H->bs > UE_MAX_BLOCK) { seterr(err, errlen, "%s: the chunk at byte %llu has a block size of %llu", who, (unsigned long long)at, (unsigned long long)H->bs); return VG_ERR; }
    if (wide && (H->csum > end - at || H->usum > (uint64_t)UE_MAX_CHUNKS * H->bs)) {   /* (64-bit sums: bounded before any arithmetic) */ seterr(err, errlen, "%s: the chunk at byte %llu states more bytes than it can hold", who, (unsigned long long)at); return VG_ERR; }
    H->nb = (H->usum + H->bs - 1) / H->bs;
    if (H->nb > UE_MAX_CHUNKS || ew * H->nb > end - at - hn) { seterr(err, errlen, "%s: the chunk at byte %llu holds more blocks than it has room for", who, (unsigned long long)at); return VG_ERR; }
    H->t = malloc((size_t)(ew * H->nb + 1));
    if (!H->t) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    if (rd(c, at + hn, H->t, (size_t)(ew * H->nb)) != VG_OK) { free(H->t); H->t = NULL; seterr(err, errlen, "%s: the container does not read", who); return VG_ERR; }
    H->hlen = hn + ew * H->nb;
    uint64_t sc = 0, su = 0;
    for (uint64_t i = 0; i < H->nb; ++i) {
        uint64_t bc, bu;
        ch_block(H, wide, i, &bc, &bu);
        if (bu > H->bs || bc > end - at) { su = UINT64_MAX / 2; break; }
        sc += bc; su += bu;
    }
    if (su != H->usum || sc != H->csum || sc > end - at - H->hlen) {
        free(H->t); H->t = NULL; seterr(err, errlen, "%s: the chunk at byte %llu does not add up", who, (unsigned long long)at); return VG_ERR;
    }
    return VG_OK;
}

static int ue3_chunk(vbuild *B, uint64_t at, uint64_t end, uint64_t v_at, unsigned method, int wide, uint64_t *cend, uint64_t *vlen,
                     char *err, size_t errlen)
{
    chead H;
    if (ch_head(B->c, at, end, wide, &H, B->who, err, errlen) != VG_OK) return VG_ERR;
    unsigned char *t = H.t;
    uint64_t nb = H.nb, usum = H.usum, data = at + H.hlen;
    if (v_room(B, v_at + usum, err, errlen) != VG_OK || seg_raw(B, at, H.hlen, err, errlen) != VG_OK) { free(t); return VG_ERR; }
    uint64_t p = data, v = v_at;
    for (uint64_t i = 0; i < nb; ++i) {
        uint64_t bc, bu, made = 0;
        ch_block(&H, wide, i, &bc, &bu);
        int r;
        unsigned char zh[2] = { 0, 0 };
        unsigned m = method;
        if (m == 0) m = bc >= 3 && rd(B->c, p, zh, 2) == VG_OK && zhdr_ok(zh) ? 1 : 2;
        if (m == 1) {
            r = block_zlib(B, p, bc, v, bu, &made, err, errlen);
            if (r != VG_OK && method == 0) r = block_lzo(B, p, bc, v, bu, err, errlen);   /* a zlib-looking LZO block */
        } else r = block_lzo(B, p, bc, v, bu, err, errlen);
        if (r != VG_OK) { free(t); return VG_ERR; }
        p += bc;
        v += bu;
    }
    free(t);
    *cend = p;
    *vlen = usum;
    return VG_OK;
}

/* ================================================================================================================== */
/* ---- UPKG: Unreal packages ---------------------------------------------------------------------------------------- */
/* ================================================================================================================== */

enum { F_UE12 = 1, F_VENG = 2, F_UE3 = 3, F_UE4 = 4 };

typedef struct uimp { uint32_t name, num; int32_t outer; } uimp;
typedef struct uexp { int32_t cls, outer; uint32_t name, num; uint64_t at, n; } uexp;
typedef struct uchunk { uint64_t uat, un, cat, cn; } uchunk;

typedef struct upkg {
    int family;
    uint32_t ver, lic, flags;
    uint64_t size;
    uint32_t nn, ni, ne;
    uint64_t no, io, eo, dep;
    uint64_t sum_end;             /* where the summary's fields end (as read) */
    int coded;
    uint64_t base;                /* Vengeance: the summary's size (the chunk table follows it) */
    uint32_t cflags;
    uchunk *ch;
    uint64_t nch;
    uint64_t *voffs;              /* Vengeance: the chunks' file offsets */
    /* the tables */
    pool P;
    char **nm;
    uint32_t *nml;
    uimp *im;
    uexp *ex;
    uint64_t tab[3][2];           /* the name, import and export tables' view ranges */
    uint64_t v_lo;                /* UE3 coded: the view below this is not the file's (zeros) */
    /* UE4 (UE4PKG) */
    uint32_t u4ver;               /* the object version its fields are read as (stated, or the one an unversioned one tiles as) */
    int32_t legacy;               /* the legacy file version (-2 to -7) */
    uint64_t total, bulk;         /* the header's size; where the bulk data begins */
    uint32_t gtc;                 /* gatherable text entries (cooked: none) */
    uint64_t gto;
    int hard;                     /* the summary read, and holds what this plugin does not read (not a misread) */
    /* UPKG 5 (arc-migfix2): Splinter Cell: Double Agent's Xbox packages */
    int sc;                       /* version 100, licensee 127: a word after the flags; names a length byte, the bytes, a NUL */
    int nmx;                      /* version 201, licensee 0: every name reference a second compact index after it */
} upkg;

static void pk_free(upkg *k)
{
    free(k->ch);
    free(k->voffs);
    pool_free(&k->P);
    free(k->nm);
    free(k->nml);
    free(k->im);
    free(k->ex);
    memset(k, 0, sizeof *k);
}

static int is_veng(uint32_t v, uint32_t l) { return (v == 141 && (l == 56 || l == 57)) || (v == 143 && l == 59); }
static int is_ue3(uint32_t v, uint32_t l) { return (v == 801 && l == 30) || (v == 727 && l == 75); }

/* An FString (UE3: a 32-bit length, negative for UTF-16) skipped, its length checked */
static void c_fstring_skip(cur *c)
{
    int32_t L = c_i32(c);
    if (L < -65536 || L > 65536) { c->bad = 1; return; }
    c_skip(c, L < 0 ? (uint64_t)(-(int64_t)L) * 2 : (uint64_t)L);
}

/* The summary: the family, the tables' places, whether (and how) the package is compressed. */
static int pk_summary(upkg *k, const vg_reader *c, int pv, char *err, size_t errlen)
{
    memset(k, 0, sizeof *k);
    k->size = c->size;
    cur *q = malloc(sizeof *q);
    if (!q) { seterr(err, errlen, "upkg: out of memory"); return VG_ERR; }
    c_init(q, c, 0, c->size);
    uint32_t tag = c_u32(q);
    k->ver = c_u16(q);
    k->lic = c_u16(q);
    if (q->bad || tag != UE_TAG) { free(q); seterr(err, errlen, "upkg: not an Unreal package"); return VG_ERR; }
    if (is_veng(k->ver, k->lic)) k->family = F_VENG;
    else if (is_ue3(k->ver, k->lic)) k->family = F_UE3;
    else if (k->ver >= 60 && k->ver <= 135) k->family = F_UE12;
    else if (pv >= 5 && k->ver == 201 && k->lic == 0) { k->family = F_UE12; k->nmx = 1; }
    else { free(q); seterr(err, errlen, "upkg: a package of version %u, licensee %u: not one this plugin reads", k->ver, k->lic); return VG_ERR; }
    k->sc = pv >= 5 && k->ver == 100 && k->lic == 127;
    if (k->family == F_UE3) {
        c_i32(q);                                      /* the header's size */
        if (k->lic == 75) c_i32(q);
        c_fstring_skip(q);                             /* the folder name */
    }
    k->flags = c_u32(q);
    if (k->sc) c_u32(q);                               /* (Splinter Cell: Double Agent's word after the flags) */
    uint32_t v[7];
    int nv = k->family == F_UE3 ? 7 : 6;
    for (int i = 0; i < nv; ++i) v[i] = c_u32(q);
    k->nn = v[0]; k->no = v[1]; k->ne = v[2]; k->eo = v[3]; k->ni = v[4]; k->io = v[5];
    k->dep = k->family == F_UE3 ? v[6] : 0;
    if (k->family == F_UE3) {
        c_skip(q, k->lic == 30 ? 16 : 4);              /* import/export GUIDs and thumbnails, or BioShock Infinite's */
        c_skip(q, 16);                                 /* the GUID */
        int32_t gc = c_i32(q);
        if (gc < 0 || gc > 65536) q->bad = 1; else c_skip(q, 12 * (uint64_t)gc);
        c_skip(q, 8);                                  /* engine and cooker versions */
        k->cflags = c_u32(q);
        int32_t nc = c_i32(q);
        if (nc < 0 || (uint32_t)nc > UE_MAX_CHUNKS) q->bad = 1;
        else if (nc > 0) {
            k->ch = calloc((size_t)nc, sizeof *k->ch);
            if (!k->ch) { free(q); seterr(err, errlen, "upkg: out of memory"); return VG_ERR; }
            k->nch = (uint64_t)nc;
            for (int32_t i = 0; i < nc; ++i) {
                k->ch[i].uat = c_u32(q); k->ch[i].un = c_u32(q); k->ch[i].cat = c_u32(q); k->ch[i].cn = c_u32(q);
            }
            k->coded = 1;
        }
    } else if (k->family == F_VENG) {
        c_skip(q, 16);
        int32_t gc = c_i32(q);
        if (gc < 0 || gc > 65536) q->bad = 1; else c_skip(q, 8 * (uint64_t)gc);
    }   /* Unreal Engine 1 and 2: the heritage or GUID and generations (licensees add their own fields) are not needed */
    k->sum_end = q->p;
    if (q->bad) { free(q); seterr(err, errlen, "upkg: the summary does not read"); return VG_ERR; }
    if (k->family == F_VENG && (k->flags & 0x20000)) {
        /* the chunk table: its count, then each chunk's offset (the first right after the table, all rising) */
        k->base = q->p;
        uint32_t n = c_u32(q);
        if (q->bad || n == 0 || n > UE_MAX_CHUNKS || 4 * (uint64_t)n > c->size - q->p) { free(q); seterr(err, errlen, "upkg: the chunk table does not read"); return VG_ERR; }
        k->voffs = malloc((size_t)n * sizeof *k->voffs);
        if (!k->voffs) { free(q); seterr(err, errlen, "upkg: out of memory"); return VG_ERR; }
        k->nch = n;
        for (uint32_t i = 0; i < n; ++i) {
            k->voffs[i] = c_u32(q);
            uint64_t min = i ? k->voffs[i - 1] + (k->lic >= 57 ? 8 : 4) + 2 : k->base + 4 + 4 * (uint64_t)n;
            if (q->bad || (i == 0 ? k->voffs[i] != min : k->voffs[i] < min) || k->voffs[i] >= c->size) {
                free(q); seterr(err, errlen, "upkg: the chunk table does not read"); return VG_ERR;
            }
        }
        k->coded = 1;
    }
    free(q);
    if (k->nn > UE_MAX_NAMES || k->ni > VG_MAX_MEMBERS || k->ne > VG_MAX_MEMBERS) { seterr(err, errlen, "upkg: more names, imports or exports than this plugin reads"); return VG_ERR; }
    if (k->family == F_UE3 && k->coded && k->cflags != 1 && k->cflags != 2) {
        seterr(err, errlen, "upkg: chunks compressed with %s (flags %u): not decoded here", k->cflags == 4 ? "LZX" : "an unknown method", k->cflags); return VG_ERR;
    }
    return VG_OK;
}

/* The view of a coded package (B->v), and for decode its segments. */
static int pk_view(upkg *k, vbuild *B, char *err, size_t errlen)
{
    const vg_reader *c = B->c;
    if (k->family == F_VENG) {
        /* the summary is the view's first bytes; then each chunk's stream decoded, back to back */
        if (v_room(B, k->base, err, errlen) != VG_OK) return VG_ERR;
        if (rd(c, 0, B->v, (size_t)k->base) != VG_OK) { seterr(err, errlen, "upkg: the container does not read"); return VG_ERR; }
        if (seg_vcopy(B, 0, k->base, 0, err, errlen) != VG_OK || seg_raw(B, k->base, 4 + 4 * k->nch, err, errlen) != VG_OK) return VG_ERR;
        uint64_t v = k->base, hn = k->lic >= 57 ? 8 : 4;
        for (uint64_t i = 0; i < k->nch; ++i) {
            uint64_t at = k->voffs[i], end = i + 1 < k->nch ? k->voffs[i + 1] : c->size;
            unsigned char h[8];
            if (end - at < hn || rd(c, at, h, (size_t)hn) != VG_OK) { seterr(err, errlen, "upkg: chunk %llu does not read", (unsigned long long)i); return VG_ERR; }
            uint64_t cs = le32(h), us = hn == 8 ? le32(h + 4) : UINT64_MAX, made = 0;
            if (cs > end - at - hn) { seterr(err, errlen, "upkg: chunk %llu runs past its end", (unsigned long long)i); return VG_ERR; }
            if (seg_raw(B, at, hn, err, errlen) != VG_OK) return VG_ERR;
            if (block_zlib(B, at + hn, cs, v, us, &made, err, errlen) != VG_OK) return VG_ERR;
            v += made;
            if (seg_raw(B, at + hn + cs, end - (at + hn + cs), err, errlen) != VG_OK) return VG_ERR;   /* bytes up to the next chunk */
        }
        B->vn = v;
        return VG_OK;
    }
    /* UE3: the chunks in file order; the summary and any bytes between them RAW */
    uchunk *s = malloc((size_t)k->nch * sizeof *s);
    if (!s) { seterr(err, errlen, "upkg: out of memory"); return VG_ERR; }
    memcpy(s, k->ch, (size_t)k->nch * sizeof *s);
    for (uint64_t i = 1; i < k->nch; ++i)   /* insertion sort by file offset (chunks are few and nearly sorted) */
        for (uint64_t j = i; j > 0 && s[j].cat < s[j - 1].cat; --j) { uchunk x = s[j]; s[j] = s[j - 1]; s[j - 1] = x; }
    uint64_t vend = 0, p = 0;
    k->v_lo = UINT64_MAX;
    for (uint64_t i = 0; i < k->nch; ++i) {
        if (s[i].un == 0 || s[i].uat + s[i].un > UE_VIEW_MAX) { free(s); seterr(err, errlen, "upkg: chunk %llu is empty or too large", (unsigned long long)i); return VG_ERR; }
        if (s[i].uat + s[i].un > vend) vend = s[i].uat + s[i].un;
        if (s[i].uat < k->v_lo) k->v_lo = s[i].uat;
    }
    if (v_room(B, vend, err, errlen) != VG_OK) { free(s); return VG_ERR; }
    /* the chunks' view ranges may not overlap */
    for (uint64_t i = 0; i < k->nch; ++i) {
        if (s[i].cat < k->sum_end || s[i].cat < p || s[i].cn > c->size - s[i].cat) { free(s); seterr(err, errlen, "upkg: chunk %llu is not where the summary says", (unsigned long long)i); return VG_ERR; }
        for (uint64_t j = 0; j < i; ++j)
            if (s[j].uat < s[i].uat + s[i].un && s[i].uat < s[j].uat + s[j].un) { free(s); seterr(err, errlen, "upkg: two chunks decode to the same bytes"); return VG_ERR; }
        if (seg_raw(B, p, s[i].cat - p, err, errlen) != VG_OK) { free(s); return VG_ERR; }
        uint64_t cend, vlen;
        if (ue3_chunk(B, s[i].cat, s[i].cat + s[i].cn, s[i].uat, k->cflags, 0, &cend, &vlen, err, errlen) != VG_OK) { free(s); return VG_ERR; }
        if (vlen != s[i].un) { seterr(err, errlen, "upkg: chunk %llu decodes to %llu bytes, not its %llu", (unsigned long long)i, (unsigned long long)vlen, (unsigned long long)s[i].un); free(s); return VG_ERR; }
        if (seg_raw(B, cend, s[i].cat + s[i].cn - cend, err, errlen) != VG_OK) { free(s); return VG_ERR; }
        p = s[i].cat + s[i].cn;
    }
    free(s);
    if (seg_raw(B, p, c->size - p, err, errlen) != VG_OK) return VG_ERR;
    B->vn = vend;
    return VG_OK;
}

/* a name read into the pool as UTF-8 (raw: bytes or UTF-16 units) */
static int pk_name(upkg *k, uint32_t i, const unsigned char *raw, size_t n, int utf16)
{
    unsigned char *t = malloc(4 * n + 16);
    if (!t) return -1;
    if (utf16) { while (n && raw[2 * n - 2] == 0 && raw[2 * n - 1] == 0) --n; }
    else { while (n && raw[n - 1] == 0) --n; }
    size_t m = utf16 ? u16_utf8(raw, n, t) : bytes_utf8(raw, n, t);
    if (m > NAME_MAX_BYTES) m = (size_t)snprintf((char *)t, 32, "name_%u", i);
    char *p = pool_alloc(&k->P, m + 1);
    if (!p) { free(t); return -1; }
    memcpy(p, t, m);
    p[m] = 0;
    k->nm[i] = p;
    k->nml[i] = (uint32_t)m;
    free(t);
    return 0;
}

/* The name, import and export tables, read from the view. */
static int pk_tables(upkg *k, const vg_reader *v, char *err, size_t errlen)
{
    int rc = VG_ERR;
    cur *q = malloc(sizeof *q);
    unsigned char *sb = malloc(2 * 65536 + 16);
    k->nm = calloc(k->nn ? k->nn : 1, sizeof *k->nm);
    k->nml = calloc(k->nn ? k->nn : 1, sizeof *k->nml);
    k->im = calloc(k->ni ? k->ni : 1, sizeof *k->im);
    k->ex = calloc(k->ne ? k->ne : 1, sizeof *k->ex);
    if (!q || !sb || !k->nm || !k->nml || !k->im || !k->ex) { seterr(err, errlen, "upkg: out of memory"); goto done; }
    /* names */
    c_init(q, v, k->no, v->size);
    for (uint32_t i = 0; i < k->nn && !q->bad; ++i) {
        size_t n = 0;
        int u16 = 0;
        if (k->sc) {                                   /* a length byte, the name's bytes, a NUL */
            n = c_u8(q);
            c_get(q, sb, n);
            if (c_u8(q) != 0) { q->bad = 1; break; }
        } else if (k->family == F_UE12 && k->ver < 64) {
            for (;;) {
                uint32_t b = c_u8(q);
                if (q->bad || b == 0) break;
                if (n == 65536) { q->bad = 1; break; }
                sb[n++] = (unsigned char)b;
            }
        } else {
            int32_t L = k->family == F_UE3 ? c_i32(q) : c_ci(q);
            if (k->family == F_VENG) L = -L;           /* Vengeance: positive lengths are UTF-16 */
            if (L < -65536 || L > 65536) { q->bad = 1; break; }
            if (L < 0) { u16 = 1; n = (size_t)(-(int64_t)L); c_get(q, sb, 2 * n); }
            else { n = (size_t)L; c_get(q, sb, n); }
        }
        if (k->family == F_UE12) c_u32(q); else c_u64(q);   /* the name's flags */
        if (q->bad) break;
        if (pk_name(k, i, sb, n, u16) != 0) { seterr(err, errlen, "upkg: out of memory"); goto done; }
    }
    if (q->bad) { seterr(err, errlen, "upkg: the name table does not read"); goto done; }
    k->tab[0][0] = k->no;
    k->tab[0][1] = q->p;
    /* imports */
    c_init(q, v, k->io, v->size);
    for (uint32_t i = 0; i < k->ni && !q->bad; ++i) {
        uimp *m = &k->im[i];
        int64_t cp, cn, nm;
        if (k->family == F_UE12 && k->nmx) { cp = c_ci(q); c_ci(q); cn = c_ci(q); c_ci(q); m->outer = c_i32(q); nm = c_ci(q); c_ci(q); m->num = 0; }
        else if (k->family == F_UE12) { cp = c_ci(q); cn = c_ci(q); m->outer = c_i32(q); nm = c_ci(q); m->num = 0; }
        else if (k->family == F_VENG) { cp = c_ci(q); c_u32(q); cn = c_ci(q); c_u32(q); m->outer = c_i32(q); nm = c_ci(q); m->num = c_u32(q); }
        else { cp = c_i32(q); c_u32(q); cn = c_i32(q); c_u32(q); m->outer = c_i32(q); nm = c_i32(q); m->num = c_u32(q); }
        if (cp < 0 || cp >= k->nn || cn < 0 || cn >= k->nn || nm < 0 || nm >= k->nn) { q->bad = 1; break; }
        if (m->outer < -(int64_t)k->ni || m->outer > (int64_t)k->ne) { q->bad = 1; break; }
        m->name = (uint32_t)nm;
    }
    if (q->bad) { seterr(err, errlen, "upkg: the import table does not read"); goto done; }
    k->tab[1][0] = k->io;
    k->tab[1][1] = q->p;
    /* exports */
    c_init(q, v, k->eo, v->size);
    for (uint32_t i = 0; i < k->ne && !q->bad; ++i) {
        uexp *x = &k->ex[i];
        int64_t nm, sz, off = 0, sup;
        if (k->family == F_UE12) {
            x->cls = c_ci(q); sup = c_ci(q); x->outer = c_i32(q); nm = c_ci(q); x->num = 0;
            if (k->nmx) c_ci(q);                       /* (version 201: the name reference's second index) */
            uint32_t fl = c_u32(q);
            sz = c_ci(q);
            if (k->ver == 69 && k->lic == 227 && (fl & 0x100)) c_u32(q);
            if (sz > 0) off = c_ci(q);
        } else if (k->family == F_VENG) {
            x->cls = c_ci(q); sup = c_ci(q); x->outer = c_i32(q); c_u32(q); nm = c_ci(q); x->num = c_u32(q);
            c_u64(q);
            sz = c_ci(q);
            if (sz > 0) off = c_ci(q);
            c_u32(q);
        } else {
            x->cls = c_i32(q); sup = c_i32(q); x->outer = c_i32(q); nm = c_i32(q); x->num = c_u32(q); c_i32(q);
            c_u64(q);
            sz = c_i32(q);
            off = c_i32(q);
            c_u32(q);                                  /* export flags */
            int32_t nn = c_i32(q);
            if (nn < 0 || nn > (1 << 20)) { q->bad = 1; break; }
            if (k->lic == 75)   /* BioShock Infinite: per entry a count of numbers, the numbers, a GUID and flags */
                for (int32_t j = 0; j < nn && !q->bad; ++j) {
                    int32_t m = c_i32(q);
                    if (m < 0 || m > 65536) q->bad = 1;
                    else c_skip(q, 4 * (uint64_t)m + 20);
                }
            else { c_skip(q, 4 * (uint64_t)nn); c_skip(q, 20); }
            if (sz == 0) off = 0;
        }
        if (q->bad) break;
        if (nm < 0 || nm >= k->nn || x->cls < -(int64_t)k->ni || x->cls > (int64_t)k->ne || sup < -(int64_t)k->ni || sup > (int64_t)k->ne ||
            x->outer < -(int64_t)k->ni || x->outer > (int64_t)k->ne || sz < 0 || off < 0 || (uint64_t)off > v->size || (uint64_t)sz > v->size - (uint64_t)off) {
            q->bad = 1; break;
        }
        x->name = (uint32_t)nm;
        x->at = (uint64_t)off;
        x->n = (uint64_t)sz;
    }
    if (q->bad) { seterr(err, errlen, "upkg: the export table does not read"); goto done; }
    k->tab[2][0] = k->eo;
    k->tab[2][1] = q->p;
    if (k->family == F_UE3 && k->dep && q->p != k->dep) { seterr(err, errlen, "upkg: the export table does not end where the depends table begins"); goto done; }
    /* an export's bytes are outside the tables, and (UE3 coded) inside what the chunks decode to */
    for (uint32_t i = 0; i < k->ne; ++i) {
        const uexp *x = &k->ex[i];
        if (!x->n) continue;
        for (int t = 0; t < 3; ++t)
            if (x->at < k->tab[t][1] && k->tab[t][0] < x->at + x->n && k->tab[t][0] < k->tab[t][1]) {
                seterr(err, errlen, "upkg: export %u's bytes overlap the package's tables", i); goto done;
            }
        if (k->family == F_UE3 && k->coded && x->at < k->v_lo) { seterr(err, errlen, "upkg: export %u's bytes are before the compressed chunks", i); goto done; }
    }
    rc = VG_OK;
done:
    free(q);
    free(sb);
    return rc;
}

/* an object's name with its number (UE3, Vengeance: name_<number-1>) as a path part, appended at o */
static size_t pk_part(const upkg *k, uint32_t name, uint32_t num, char *o)
{
    size_t n = put_part((const unsigned char *)k->nm[name], k->nml[name], o);
    if (num) n += (size_t)sprintf(o + n, "_%u", num - 1);
    return n;
}

/* the export's path into out (VG_MAX_PATH + 1 bytes of room); its length */
static size_t pk_path(const upkg *k, uint32_t i, char *out, char *tmp)
{
    const uexp *x = &k->ex[i];
    /* the class's name */
    char cls[3 * NAME_MAX_BYTES + 32];
    size_t cn;
    if (x->cls < 0) { const uimp *m = &k->im[-(int64_t)x->cls - 1]; cn = pk_part(k, m->name, m->num, cls); }
    else if (x->cls > 0) { const uexp *y = &k->ex[x->cls - 1]; cn = pk_part(k, y->name, y->num, cls); }
    else { memcpy(cls, "Class", 5); cn = 5; }
    /* the parts, leaf first, into tmp (each at most 3 * NAME_MAX_BYTES + 16 bytes) */
    size_t starts[MAX_DEPTH + 2], lens[MAX_DEPTH + 2], t = 0;
    int np = 0, deep = 0;
    int32_t o = x->outer;
    starts[np] = t;
    lens[np] = pk_part(k, x->name, x->num, tmp + t);
    t += lens[np++];
    while (o != 0) {
        if (np > MAX_DEPTH) { deep = 1; break; }
        uint32_t nm, num;
        if (o > 0) { const uexp *y = &k->ex[o - 1]; nm = y->name; num = y->num; o = y->outer; }
        else { const uimp *m = &k->im[-(int64_t)o - 1]; nm = m->name; num = m->num; o = m->outer; }
        starts[np] = t;
        lens[np] = pk_part(k, nm, num, tmp + t);
        t += lens[np++];
    }
    size_t L = 0;
    if (!deep) {
        for (int j = np - 1; j >= 0; --j) L += lens[j] + 1;
        L += cn;
    }
    if (deep || L > VG_MAX_PATH) return (size_t)snprintf(out, VG_MAX_PATH + 1, "deep/%u.%.*s", i + 1, (int)(cn > 1000 ? 1000 : cn), cls);
    size_t w = 0;
    for (int j = np - 1; j >= 0; --j) {
        memcpy(out + w, tmp + starts[j], lens[j]);
        w += lens[j];
        out[w++] = j ? '/' : '.';
    }
    memcpy(out + w, cls, cn);
    return w + cn;
}

static int pk_none(const upkg *k, uint32_t i)
{
    const uexp *x = &k->ex[i];
    return x->n == 0 && x->num == 0 && k->nml[x->name] == 4 && memcmp(k->nm[x->name], "None", 4) == 0;
}

/* Everything list and decode share: the summary, the view, the tables, the pieces, the members. */
static int pk_open(upkg *k, vbuild *B, ulayout *L, mlist *ml, const vg_reader *c, int decode, int ver, vg_reader *vsrc, memr *vm,
                   char *err, size_t errlen)
{
    memset(B, 0, sizeof *B);
    memset(L, 0, sizeof *L);
    memset(ml, 0, sizeof *ml);
    if (pk_summary(k, c, ver, err, errlen) != VG_OK) return VG_ERR;
    B->who = "upkg";
    B->c = c;
    B->decode = decode;
    B->lzot = ver >= 2;
    B->lzom = ver >= 3;
    B->lzop = ver >= 4;
    B->lzmem.trust = 1;   /* each body makes its block again and is compared (block_lzo) */
    B->L = L;
    if (k->coded) {
        if (decode && !(B->zs = vgz_search_new())) { seterr(err, errlen, "upkg: out of memory"); return VG_ERR; }
        if (pk_view(k, B, err, errlen) != VG_OK) return VG_ERR;
        *vsrc = mem_reader(vm, B->v, B->vn);
        L->segmented = 1;
    } else *vsrc = *c;
    L->v_size = vsrc->size;
    if (pk_tables(k, vsrc, err, errlen) != VG_OK) return VG_ERR;
    urange *r = malloc((size_t)(k->ne ? k->ne : 1) * sizeof *r);
    if (!r) { seterr(err, errlen, "upkg: out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < k->ne; ++i) { r[i].at = k->ex[i].at; r[i].n = k->ex[i].n; }
    int pr = ul_pieces(L, r, k->ne);
    free(r);
    /* the members: every export but the empty ones named None (slots of removed objects, as OldUnreal 227 leaves) */
    uint32_t nm = 0;
    for (uint32_t i = 0; i < k->ne; ++i) nm += !pk_none(k, i);
    if (pr != 0 || mlist_init(ml, nm) != 0) { seterr(err, errlen, "upkg: out of memory"); return VG_ERR; }
    char *out = malloc(VG_MAX_PATH + 1), *tmp = malloc((size_t)(MAX_DEPTH + 2) * (3 * NAME_MAX_BYTES + 32));
    if (!out || !tmp) { free(out); free(tmp); seterr(err, errlen, "upkg: out of memory"); return VG_ERR; }
    for (uint32_t i = 0, j = 0; i < k->ne; ++i) {
        if (pk_none(k, i)) continue;
        size_t n = pk_path(k, i, out, tmp);
        if (mlist_set(ml, j, out, n) != 0) { free(out); free(tmp); seterr(err, errlen, "upkg: the paths take too much memory"); return VG_ERR; }
        ml->size[j] = k->ex[i].n;
        ml->at[j] = k->ex[i].n ? ul_content_at(L, k->ex[i].at) : 0;
        ++j;
    }
    free(out);
    free(tmp);
    return VG_OK;
}

static int upkg_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 64 || rd(c, 0, h, 8) != VG_OK || le32(h) != UE_TAG) return 0;
    uint32_t v = (uint32_t)h[4] | (uint32_t)h[5] << 8, l = (uint32_t)h[6] | (uint32_t)h[7] << 8;
    return is_veng(v, l) || is_ue3(v, l) || (v >= 60 && v <= 135);
}

/* version 5 also recognises Splinter Cell: Double Agent's version 201 packages */
static int upkg5_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 64 || rd(c, 0, h, 8) != VG_OK || le32(h) != UE_TAG) return 0;
    return upkg_recognise(c) || (le32(h + 4) == 201);
}

static int upkg_list_v(const vg_reader *c, int v2, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    upkg k;
    vbuild B;
    ulayout L;
    mlist ml;
    vg_reader vs;
    memr vm;
    int rc = pk_open(&k, &B, &L, &ml, c, 0, v2, &vs, &vm, err, errlen);
    if (rc == VG_OK) rc = mlist_emit(&ml, "upkg", fn, user, err, errlen);
    mlist_free(&ml);
    ul_free(&L);
    vbuild_free(&B);
    pk_free(&k);
    return rc;
}

static int upkg_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    upkg k;
    vbuild B;
    ulayout L;
    mlist ml;
    vg_reader vs;
    memr vm;
    int rc = pk_open(&k, &B, &L, &ml, c, 1, v2, &vs, &vm, err, errlen);
    if (rc == VG_OK) rc = ul_finish("upkg", v2 >= 4 ? PKG4_MAGIC : v2 >= 3 ? PKG3_MAGIC : v2 ? PKG2_MAGIC : PKG_MAGIC, &L, c, &vs, &B.raw, content, record, err, errlen);
    mlist_free(&ml);
    ul_free(&L);
    vbuild_free(&B);
    pk_free(&k);
    return rc;
}

static int upkg_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return upkg_list_v(c, 0, fn, user, err, errlen); }
static int upkg_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return upkg_decode_v(c, 0, content, record, err, errlen); }
static uint64_t upkg_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, PKG_MAGIC, "upkg", err, errlen);
}
static void *upkg_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, PKG_MAGIC, "upkg", err, errlen);
}

static int upkg2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return upkg_list_v(c, 2, fn, user, err, errlen); }
static int upkg2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return upkg_decode_v(c, 2, content, record, err, errlen); }
static int upkg3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return upkg_list_v(c, 3, fn, user, err, errlen); }
static int upkg3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return upkg_decode_v(c, 3, content, record, err, errlen); }
static uint64_t upkg3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, PKG3_MAGIC, "upkg", err, errlen);
}
static void *upkg3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, PKG3_MAGIC, "upkg", err, errlen);
}
/* arc-oodle-d */
static int upkg4_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return upkg_list_v(c, 4, fn, user, err, errlen); }
static int upkg4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return upkg_decode_v(c, 4, content, record, err, errlen); }
static uint64_t upkg4_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, PKG4_MAGIC, "upkg", err, errlen);
}
static void *upkg4_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, PKG4_MAGIC, "upkg", err, errlen);
}
static uint64_t upkg2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, PKG2_MAGIC, "upkg", err, errlen);
}
static void *upkg2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, PKG2_MAGIC, "upkg", err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t upkg_record_kept(const vg_reader *record);
static uint64_t upkg2_record_kept(const vg_reader *record);
static uint64_t upkg3_record_kept(const vg_reader *record);
static uint64_t upkg4_record_kept(const vg_reader *record);
static uint64_t uechunk_record_kept(const vg_reader *record);
static uint64_t uechunk2_record_kept(const vg_reader *record);
static uint64_t uechunk3_record_kept(const vg_reader *record);
static uint64_t uechunk4_record_kept(const vg_reader *record);
static uint64_t uechunk5_record_kept(const vg_reader *record);
static uint64_t akpk_record_kept(const vg_reader *record);
static uint64_t ue4pkg_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_upkg = {
    VG_PLUGIN_ABI, "UPKG", 1,
    "Unreal Engine 1, 2, 2.5 (Vengeance: BioShock 1/2) and 3 (Dishonored, BioShock Infinite) package: its exports",
    upkg_recognise, upkg_list, upkg_decode, upkg_encoded_size, upkg_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = upkg_record_kept
};

const vg_plugin vg_plugin_upkg2 = {
    VG_PLUGIN_ABI, "UPKG", 2,
    "Unreal Engine 1, 2, 2.5 (Vengeance: BioShock 1/2) and 3 (Dishonored, BioShock Infinite) package: its exports; LZO blocks as their ops",
    upkg_recognise, upkg2_list, upkg2_decode, upkg2_encoded_size, upkg2_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = upkg2_record_kept
};

const vg_plugin vg_plugin_upkg3 = {
    VG_PLUGIN_ABI, "UPKG", 3,
    "Unreal Engine 1, 2, 2.5 (Vengeance: BioShock 1/2) and 3 (Dishonored, BioShock Infinite) package: its exports; LZO blocks by the LZ model, else their ops",
    upkg_recognise, upkg3_list, upkg3_decode, upkg3_encoded_size, upkg3_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = upkg3_record_kept
};

/* arc-oodle-d */
const vg_plugin vg_plugin_upkg4 = {
    VG_PLUGIN_ABI, "UPKG", 4,
    "Unreal Engine 1, 2, 2.5 (Vengeance: BioShock 1/2) and 3 (Dishonored, BioShock Infinite) package: its exports; LZO blocks made again by LZO Professional's compressor (lzopro.h: two bytes each), else by the LZ model, else their ops",
    upkg_recognise, upkg4_list, upkg4_decode, upkg4_encoded_size, upkg4_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = upkg4_record_kept
};

/* arc-migfix2: version 4 that also reads Splinter Cell: Double Agent's Xbox packages (record layout UPKG/4) */
static int upkg5_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return upkg_list_v(c, 5, fn, user, err, errlen); }
static int upkg5_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return upkg_decode_v(c, 5, content, record, err, errlen); }
const vg_plugin vg_plugin_upkg5 = {
    VG_PLUGIN_ABI, "UPKG", 5,
    "Unreal Engine 1, 2, 2.5 (Vengeance: BioShock 1/2; Splinter Cell: Double Agent's Xbox packages, versions 100/127 and 201) and 3 (Dishonored, BioShock Infinite) package: its exports; as version 4 (its record layout)",
    upkg5_recognise, upkg5_list, upkg5_decode, upkg4_encoded_size, upkg4_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = upkg4_record_kept
};

/* ================================================================================================================== */
/* ---- UECHUNK: UE3 compressed chunks back to back (texture file caches, fully compressed packages) ---------------- */
/* ================================================================================================================== */

typedef struct echunks { uint64_t *at, *v_at, *v_n; uint64_t n, cap; int wide; } echunks;

static void ech_free(echunks *E) { free(E->at); free(E->v_at); free(E->v_n); memset(E, 0, sizeof *E); }

/* The chunks from their headers alone (list never decodes a block): each one's file offset and decoded place. wide: a
 * file whose first chunk's header is wide (UE4's) is read as wide chunks throughout (version 4); else narrow (UE3's). */
static int ech_scan_(const vg_reader *c, echunks *E, int wide_ok, char *err, size_t errlen)
{
    memset(E, 0, sizeof *E);
    uint64_t p = 0, v = 0;
    unsigned char w0[8];
    if (wide_ok && c->size >= 8 && rd(c, 0, w0, 8) == VG_OK && le32(w0) == UE_TAG && le32(w0 + 4) == 0) E->wide = 1;   /* (a narrow chunk's block size is never 0) */
    while (p < c->size) {
        if (E->n == UE_MAX_CHUNKS) { seterr(err, errlen, "uechunk: more than %u chunks", UE_MAX_CHUNKS); return VG_ERR; }
        if (E->n == E->cap) {
            uint64_t k = E->cap ? 2 * E->cap : 64;
            uint64_t *x = realloc(E->at, (size_t)k * 8);
            if (x) E->at = x;
            uint64_t *y = x ? realloc(E->v_at, (size_t)k * 8) : NULL;
            if (y) E->v_at = y;
            uint64_t *z = y ? realloc(E->v_n, (size_t)k * 8) : NULL;
            if (z) E->v_n = z;
            if (!z) { seterr(err, errlen, "uechunk: out of memory"); return VG_ERR; }
            E->cap = k;
        }
        chead H;
        if (ch_head(c, p, c->size, E->wide, &H, "uechunk", err, errlen) != VG_OK) return VG_ERR;
        free(H.t);
        E->at[E->n] = p;
        E->v_at[E->n] = v;
        E->v_n[E->n] = H.usum;
        E->n++;
        p += H.hlen + H.csum;
        v += H.usum;
    }
    if (E->n == 0) { seterr(err, errlen, "uechunk: no chunk"); return VG_ERR; }
    return VG_OK;
}

static int ech_scan(const vg_reader *c, echunks *E, int wide_ok, char *err, size_t errlen)
{
    int rc = ech_scan_(c, E, wide_ok, err, errlen);
    if (rc != VG_OK) ech_free(E);
    return rc;
}

static int ech_members(const echunks *E, ulayout *L, mlist *ml, char *err, size_t errlen)
{
    urange *r = calloc((size_t)E->n, sizeof *r);
    if (!r) { seterr(err, errlen, "uechunk: out of memory"); return VG_ERR; }
    for (uint64_t i = 0; i < E->n; ++i) { r[i].at = E->v_at[i]; r[i].n = E->v_n[i]; }
    int pr = ul_pieces(L, r, E->n);
    free(r);
    if (pr != 0 || mlist_init(ml, (uint32_t)E->n) != 0) { seterr(err, errlen, "uechunk: out of memory"); return VG_ERR; }
    for (uint64_t i = 0; i < E->n; ++i) {
        char name[32];
        int n = snprintf(name, sizeof name, "chunk_%012llx", (unsigned long long)E->at[i]);
        if (mlist_set(ml, (uint32_t)i, name, (size_t)n) != 0) { seterr(err, errlen, "uechunk: out of memory"); return VG_ERR; }
        ml->size[i] = E->v_n[i];
        ml->at[i] = E->v_n[i] ? ul_content_at(L, E->v_at[i]) : 0;
    }
    return VG_OK;
}

static int uechunk_recognise(const vg_reader *c)
{
    unsigned char h[32];
    if (c->size < 32 || rd(c, 0, h, 32) != VG_OK || le32(h) != UE_TAG) return 0;
    uint32_t bs = le32(h + 4), cs = le32(h + 8), us = le32(h + 12);
    if (bs < 4096 || bs > UE_MAX_BLOCK || (bs & (bs - 1)) || us == 0) return 0;
    uint64_t nb = ((uint64_t)us + bs - 1) / bs;
    if (16 + 8 * nb > c->size || cs > c->size) return 0;
    /* the first block's sizes */
    return le32(h + 16) <= cs && le32(h + 20) <= bs;
}

static int uechunk_list_v(const vg_reader *c, int wide_ok, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    echunks E;
    ulayout L;
    mlist ml;
    memset(&L, 0, sizeof L);
    memset(&ml, 0, sizeof ml);
    int rc = ech_scan(c, &E, wide_ok, err, errlen);
    if (rc == VG_OK) rc = ech_members(&E, &L, &ml, err, errlen);
    if (rc == VG_OK) rc = mlist_emit(&ml, "uechunk", fn, user, err, errlen);
    ech_free(&E);
    ul_free(&L);
    mlist_free(&ml);
    return rc;
}
static int uechunk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return uechunk_list_v(c, 0, fn, user, err, errlen); }
static int uechunk4_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return uechunk_list_v(c, 1, fn, user, err, errlen); }

/* version 4 also recognises a file whose first chunk's header is wide (UE4's FCompressedChunkInfo) */
static int uechunk4_recognise(const vg_reader *c)
{
    if (uechunk_recognise(c)) return 1;
    unsigned char h[48];
    if (c->size < 48 || rd(c, 0, h, 48) != VG_OK || le64(h) != UE_TAG) return 0;
    uint64_t bs = le64(h + 8), cs = le64(h + 16), us = le64(h + 24);
    if (bs < 4096 || bs > UE_MAX_BLOCK || (bs & (bs - 1)) || us == 0 || us > (uint64_t)UE_MAX_CHUNKS * bs || cs > c->size) return 0;
    uint64_t nb = (us + bs - 1) / bs;
    if (32 + 16 * nb > c->size) return 0;
    return le64(h + 32) <= cs && le64(h + 40) <= bs;   /* the first block's sizes */
}

/* a record known only by its tail (index and trailer) at its end: what ul_load reads of it */
typedef struct tailr { const unsigned char *p; uint64_t from; } tailr;
static int tailr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const tailr *t = ctx;
    if (at < t->from) return VG_ERR;
    memcpy(buf, t->p + (at - t->from), n);
    return VG_OK;
}

/* Decode chunk by chunk: each chunk's view written to the content, its RAW bytes and units to the record as it is made
 * (no whole view or RAW region in memory: texture caches reach gigabytes). The units are checked as they are made, the
 * RAW bytes are the container's own, and the index is read back as the encoder reads it. */
static int uechunk_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    const unsigned char *magic = v2 >= 5 ? ECH5_MAGIC : v2 >= 4 ? ECH4_MAGIC : v2 >= 3 ? ECH3_MAGIC : v2 ? ECH2_MAGIC : ECH_MAGIC;
    echunks E;
    vbuild B;
    ulayout L;
    vbuf tail = { 0 };
    int rc = VG_ERR;
    memset(&B, 0, sizeof B);
    memset(&L, 0, sizeof L);
    if (ech_scan(c, &E, v2 >= 4, err, errlen) != VG_OK) return VG_ERR;
    B.who = "uechunk";
    B.c = c;
    B.decode = 1;
    B.lzot = v2 >= 2;
    B.lzom = v2 >= 3;
    B.lzop = v2 >= 5;
    B.lzmem.trust = 1;
    B.L = &L;
    L.segmented = 1;
    urange *r = calloc((size_t)E.n, sizeof *r);
    if (!r || !(B.zs = vgz_search_new())) { free(r); seterr(err, errlen, "uechunk: out of memory"); goto done; }
    for (uint64_t i = 0; i < E.n; ++i) { r[i].at = E.v_at[i]; r[i].n = E.v_n[i]; }
    int pr = ul_pieces(&L, r, E.n);
    free(r);
    if (pr != 0) { seterr(err, errlen, "uechunk: out of memory"); goto done; }
    for (uint64_t i = 0; i < E.n; ++i) {
        uint64_t cend, vlen, end = i + 1 < E.n ? E.at[i + 1] : c->size;
        B.v_base = E.v_at[i];
        B.vn = B.v_base;
        if (ue3_chunk(&B, E.at[i], end, E.v_at[i], 0, E.wide, &cend, &vlen, err, errlen) != VG_OK) goto done;
        if (cend != end || vlen != E.v_n[i]) { seterr(err, errlen, "uechunk: the chunk at byte %llu does not read as its header says", (unsigned long long)E.at[i]); goto done; }
        if (vlen && content->write(content->ctx, B.v, (size_t)vlen) != VG_OK) { seterr(err, errlen, "uechunk: the content cannot be written"); goto done; }
        if (B.raw.n && record->write(record->ctx, B.raw.p, B.raw.n) != VG_OK) { seterr(err, errlen, "uechunk: the record cannot be written"); goto done; }
        B.raw_base += B.raw.n;
        B.raw.n = 0;
    }
    L.file_size = c->size;
    L.v_size = E.n ? E.v_at[E.n - 1] + E.v_n[E.n - 1] : 0;
    L.raw_n = B.raw_base;
    if (L.content_size != L.v_size) { seterr(err, errlen, "uechunk: internal error (content)"); goto done; }
    /* no gaps; the index; the trailer */
    ul_put_index(&tail, &L);
    uint64_t tv[7] = { L.file_size, L.content_size, L.raw_n, 0, L.raw_n, tail.n, L.v_size };
    unsigned char t[TRAILER] = { 0 };
    memcpy(t, magic, 8);
    for (int i = 0; i < 7; ++i) wr64(t + 8 + 8 * i, tv[i]);
    vb_put(&tail, t, TRAILER);
    if (tail.oom) { seterr(err, errlen, "uechunk: out of memory"); goto done; }
    {
        tailr tr = { tail.p, L.raw_n };
        vg_reader rr = { &tr, L.raw_n + tail.n, tailr_read };
        ulayout M;
        uint64_t ga, gz;
        if (ul_load(&rr, magic, "uechunk", L.content_size, &M, &ga, &gz, err, errlen) != VG_OK) goto done;
        int same = M.np == L.np && M.ns == L.ns && M.v_size == L.v_size && gz == 0;
        for (uint64_t i = 0; same && i < L.np; ++i) same = M.p[i].at == L.p[i].at && M.p[i].n == L.p[i].n;
        for (uint64_t i = 0; same && i < L.ns; ++i) {
            const useg *x = &M.s[i], *y = &L.s[i];
            same = x->kind == y->kind && x->file_at == y->file_at && x->n == y->n && x->rec_at == y->rec_at && x->rec_n == y->rec_n &&
                   (x->kind == S_RAW || (x->v_at == y->v_at && x->v_n == y->v_n)) && (x->kind != S_UNIT || x->used == y->used);
        }
        ul_free(&M);
        if (!same) { seterr(err, errlen, "uechunk: the record does not read back as it was made"); goto done; }
    }
    if (record->write(record->ctx, tail.p, tail.n) != VG_OK) { seterr(err, errlen, "uechunk: the record cannot be written"); goto done; }
    rc = VG_OK;
done:
    free(tail.p);
    ech_free(&E);
    vbuild_free(&B);
    ul_free(&L);
    return rc;
}

static int uechunk_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return uechunk_decode_v(c, 0, content, record, err, errlen); }
static int uechunk2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return uechunk_decode_v(c, 2, content, record, err, errlen); }
static int uechunk3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return uechunk_decode_v(c, 3, content, record, err, errlen); }
static int uechunk4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return uechunk_decode_v(c, 4, content, record, err, errlen); }
static int uechunk5_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return uechunk_decode_v(c, 5, content, record, err, errlen); }
static uint64_t uechunk5_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, ECH5_MAGIC, "uechunk", err, errlen);
}
static void *uechunk5_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, ECH5_MAGIC, "uechunk", err, errlen);
}
static uint64_t uechunk4_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, ECH4_MAGIC, "uechunk", err, errlen);
}
static void *uechunk4_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, ECH4_MAGIC, "uechunk", err, errlen);
}
static uint64_t uechunk3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, ECH3_MAGIC, "uechunk", err, errlen);
}
static void *uechunk3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, ECH3_MAGIC, "uechunk", err, errlen);
}
static uint64_t uechunk2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, ECH2_MAGIC, "uechunk", err, errlen);
}
static void *uechunk2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, ECH2_MAGIC, "uechunk", err, errlen);
}

static uint64_t uechunk_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, ECH_MAGIC, "uechunk", err, errlen);
}
static void *uechunk_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, ECH_MAGIC, "uechunk", err, errlen);
}

const vg_plugin vg_plugin_uechunk = {
    VG_PLUGIN_ABI, "UECHUNK", 1,
    "Unreal Engine 3 compressed chunks back to back (a texture file cache .tfc, a fully compressed package): each chunk",
    uechunk_recognise, uechunk_list, uechunk_decode, uechunk_encoded_size, uechunk_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = uechunk_record_kept
};

const vg_plugin vg_plugin_uechunk2 = {
    VG_PLUGIN_ABI, "UECHUNK", 2,
    "Unreal Engine 3 compressed chunks back to back (a texture file cache .tfc, a fully compressed package): each chunk; LZO blocks as their ops",
    uechunk_recognise, uechunk_list, uechunk2_decode, uechunk2_encoded_size, uechunk2_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = uechunk2_record_kept
};

const vg_plugin vg_plugin_uechunk3 = {
    VG_PLUGIN_ABI, "UECHUNK", 3,
    "Unreal Engine 3 compressed chunks back to back (a texture file cache .tfc, a fully compressed package): each chunk; LZO blocks by the LZ model, else their ops",
    uechunk_recognise, uechunk_list, uechunk3_decode, uechunk3_encoded_size, uechunk3_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = uechunk3_record_kept
};

const vg_plugin vg_plugin_uechunk4 = {
    VG_PLUGIN_ABI, "UECHUNK", 4,
    "Unreal Engine compressed chunks back to back: UE3's (a texture file cache .tfc, a fully compressed package) and UE4's 64-bit headers (compressed bulk data): each chunk; LZO blocks by the LZ model, else their ops",
    uechunk4_recognise, uechunk4_list, uechunk4_decode, uechunk4_encoded_size, uechunk4_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = uechunk4_record_kept
};

/* arc-oodle-d */
const vg_plugin vg_plugin_uechunk5 = {
    VG_PLUGIN_ABI, "UECHUNK", 5,
    "Unreal Engine compressed chunks back to back (as UECHUNK 4): each chunk; LZO blocks made again by LZO Professional's compressor (lzopro.h: two bytes each), else by the LZ model, else their ops",
    uechunk4_recognise, uechunk4_list, uechunk5_decode, uechunk5_encoded_size, uechunk5_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = uechunk5_record_kept
};

/* ================================================================================================================== */
/* ---- AKPK: Wwise sound packs -------------------------------------------------------------------------------------- */
/* ================================================================================================================== */

typedef struct akfile { uint64_t id, at, n; uint32_t lang; int table; } akfile;
typedef struct aklang { uint32_t id; char name[3 * 128 + 8]; } aklang;

static int ak_open(ulayout *L, mlist *ml, const vg_reader *c, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    memset(ml, 0, sizeof *ml);
    int rc = VG_ERR;
    unsigned char *h = NULL;
    akfile *f = NULL;
    aklang *lg = NULL;
    unsigned char h0[28];
    if (c->size < 28 || rd(c, 0, h0, 28) != VG_OK || memcmp(h0, "AKPK", 4) != 0) { seterr(err, errlen, "akpk: not a Wwise pack"); return VG_ERR; }
    uint64_t hn = le32(h0 + 4);
    if (le32(h0 + 8) != 1 || hn < 20 || hn > c->size - 8 || hn > (256u << 20)) { seterr(err, errlen, "akpk: a pack of version %u (or its header does not fit it)", le32(h0 + 8)); return VG_ERR; }
    h = malloc((size_t)hn + 8);
    if (!h) { seterr(err, errlen, "akpk: out of memory"); return VG_ERR; }
    if (rd(c, 0, h, (size_t)hn + 8) != VG_OK) { seterr(err, errlen, "akpk: the header does not read"); goto done; }
    uint64_t sz[4] = { le32(h + 12), le32(h + 16), le32(h + 20), 0 };
    uint64_t at = 24;
    int ntab = 3;
    if (16 + sz[0] + sz[1] + sz[2] != hn) {
        sz[3] = le32(h + 24);
        ntab = 4;
        at = 28;
        if (20 + sz[0] + sz[1] + sz[2] + sz[3] != hn) { seterr(err, errlen, "akpk: the header's tables do not fill it"); goto done; }
    }
    /* the language map */
    uint64_t lm = at, lmn = sz[0];
    if (lmn < 4) { seterr(err, errlen, "akpk: the language map does not read"); goto done; }
    uint64_t nl = le32(h + lm);
    if (nl > 4096 || 4 + 8 * nl > lmn) { seterr(err, errlen, "akpk: the language map does not read"); goto done; }
    lg = calloc((size_t)(nl ? nl : 1), sizeof *lg);
    if (!lg) { seterr(err, errlen, "akpk: out of memory"); goto done; }
    for (uint64_t i = 0; i < nl; ++i) {
        uint64_t so = le32(h + lm + 4 + 8 * i);
        lg[i].id = le32(h + lm + 8 + 8 * i);
        if (so >= lmn) { seterr(err, errlen, "akpk: a language's name is outside the map"); goto done; }
        const unsigned char *s = h + lm + so;
        uint64_t room = lmn - so;
        /* UTF-16 when the second byte is 0 (Windows packs), else bytes */
        unsigned char u[3 * 128 + 8];
        size_t un = 0;
        if (room >= 2 && s[1] == 0) {
            size_t k = 0;
            while (2 * k + 1 < room && (s[2 * k] || s[2 * k + 1]) && k < 128) ++k;
            un = u16_utf8(s, k, u);
        } else {
            size_t k = 0;
            while (k < room && s[k] && k < 128) ++k;
            un = bytes_utf8(s, k, u);
        }
        size_t pn = put_part(u, un > 120 ? 120 : un, lg[i].name);
        lg[i].name[pn] = 0;
    }
    /* the tables */
    uint64_t nf = 0, cap = 0, tat = lm + lmn;
    for (int t = 1; t < ntab; ++t) {
        uint64_t tn = sz[t];
        uint64_t es = t == 3 ? 24 : 20;
        if (tn < 4) { seterr(err, errlen, "akpk: table %d does not read", t); goto done; }
        uint64_t n = le32(h + tat);
        if (n > VG_MAX_MEMBERS || 4 + es * n != tn) {
            /* an external table of 20-byte entries */
            if (t == 3 && 4 + 20 * n == tn) es = 20;
            else { seterr(err, errlen, "akpk: table %d's entries do not fill it", t); goto done; }
        }
        if (nf + n > VG_MAX_MEMBERS) { seterr(err, errlen, "akpk: more than %u files", VG_MAX_MEMBERS); goto done; }
        if (nf + n > cap) {
            cap = nf + n;
            akfile *q = realloc(f, (size_t)(cap ? cap : 1) * sizeof *f);
            if (!q) { seterr(err, errlen, "akpk: out of memory"); goto done; }
            f = q;
        }
        for (uint64_t i = 0; i < n; ++i) {
            const unsigned char *e = h + tat + 4 + es * i;
            akfile *x = &f[nf++];
            x->table = t;
            x->id = es == 24 ? le64(e) : le32(e);
            e += es == 24 ? 8 : 4;
            uint64_t bs = le32(e), size = le32(e + 4), first = le32(e + 8);
            x->lang = le32(e + 12);
            x->at = first * (bs ? bs : 1);
            x->n = size;
            if (x->at < hn + 8 || x->at > c->size || size > c->size - x->at) { seterr(err, errlen, "akpk: file %llu is outside the pack", (unsigned long long)x->id); goto done; }
        }
        tat += tn;
    }
    L->v_size = c->size;
    urange *r = malloc((size_t)(nf ? nf : 1) * sizeof *r);
    if (!r) { seterr(err, errlen, "akpk: out of memory"); goto done; }
    for (uint64_t i = 0; i < nf; ++i) { r[i].at = f[i].at; r[i].n = f[i].n; }
    int pr = ul_pieces(L, r, nf);
    free(r);
    if (pr != 0 || mlist_init(ml, (uint32_t)nf) != 0) { seterr(err, errlen, "akpk: out of memory"); goto done; }
    static const char *const TAB[4] = { "", "bank", "stream", "external" };
    for (uint64_t i = 0; i < nf; ++i) {
        char p[512];
        const char *ln = NULL;
        char lb[24];
        for (uint64_t j = 0; j < nl; ++j) if (lg[j].id == f[i].lang) { ln = lg[j].name; break; }
        if (!ln) { snprintf(lb, sizeof lb, "lang%u", f[i].lang); ln = lb; }
        int n = snprintf(p, sizeof p, "%s/%s/%llu.%s", TAB[f[i].table], ln, (unsigned long long)f[i].id, f[i].table == 1 ? "bnk" : "wem");
        if (mlist_set(ml, (uint32_t)i, p, (size_t)n) != 0) { seterr(err, errlen, "akpk: out of memory"); goto done; }
        ml->size[i] = f[i].n;
        ml->at[i] = f[i].n ? ul_content_at(L, f[i].at) : 0;
    }
    rc = VG_OK;
done:
    free(h);
    free(f);
    free(lg);
    return rc;
}

static int akpk_recognise(const vg_reader *c)
{
    unsigned char h[12];
    return c->size >= 28 && rd(c, 0, h, 12) == VG_OK && memcmp(h, "AKPK", 4) == 0 && le32(h + 8) == 1 && le32(h + 4) <= c->size - 8;
}

static int akpk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ulayout L;
    mlist ml;
    int rc = ak_open(&L, &ml, c, err, errlen);
    if (rc == VG_OK) rc = mlist_emit(&ml, "akpk", fn, user, err, errlen);
    mlist_free(&ml);
    ul_free(&L);
    return rc;
}

static int akpk_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    ulayout L;
    mlist ml;
    vbuf raw = { 0 };
    int rc = ak_open(&L, &ml, c, err, errlen);
    if (rc == VG_OK) rc = ul_finish("akpk", AKP_MAGIC, &L, c, c, &raw, content, record, err, errlen);
    mlist_free(&ml);
    ul_free(&L);
    return rc;
}

static uint64_t akpk_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, AKP_MAGIC, "akpk", err, errlen);
}
static void *akpk_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, AKP_MAGIC, "akpk", err, errlen);
}

const vg_plugin vg_plugin_akpk = {
    VG_PLUGIN_ABI, "AKPK", 1,
    "Audiokinetic Wwise sound pack (.pck; Dishonored's .int .deu .fra …): its sound banks and streamed sounds",
    akpk_recognise, akpk_list, akpk_decode, akpk_encoded_size, akpk_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = akpk_record_kept
};

/* ================================================================================================================== */
/* ---- UE4PKG: Unreal Engine 4 packages (.uasset, .umap) ------------------------------------------------------------ */
/* ================================================================================================================== */
/*
 * THE FORMAT (little-endian; the fields by the package's object version, FileVersionUE4). The SUMMARY: the tag, the
 * legacy file version (-2 to -7: UE4), the UE3 version (unless -4), the object version and the licensee's (both 0 in a
 * cooked, UNVERSIONED package), the custom versions (a count, then per entry: -2 a tag and a version; -3 to -5 a GUID, a
 * version and a name; -6 and -7 a GUID and a version), the header's size, the folder name, the package flags, the name
 * count and offset, [516+ and not editor-filtered: the localization id], [459+: the gatherable text count and offset],
 * the export count and offset, the import count and offset, the depends offset, [384+: the soft package references'
 * count and offset], [510+: the searchable names' offset], the thumbnails' offset, the GUID, [518+ not filtered: the
 * persistent GUID; 518-519: the owner's too], the generations (a count, then export and name counts), the saved-by
 * engine version (336+: major, minor, patch, changelist, branch; earlier a changelist), [444+: the compatible engine
 * version], the compression flags, the compressed chunks (a count: none, here), the package source, the additional
 * packages to cook (a count of strings), [before -7: the texture allocations, none], the asset registry's offset, the
 * BULK DATA's offset (64 bits), [224+: the world tile info's offset], [326+: the chunk ids (a count of numbers); 278+:
 * a chunk id], [507+: the preload dependencies' count and offset].
 * NAMES: a string (a 32-bit length, negative: UTF-16), [504+: two 16-bit hashes]. IMPORTS (28 bytes, [520+ not
 * filtered: 8 more]): the class package and class name (names: an index and a number), the outer, the object name.
 * EXPORTS: the class, the super, [508+: the template], the outer, the object name (8), the object flags, the serial size
 * and offset (511+: 64 bits each, else 32), forced export, not for client, not for server, the package GUID, the package
 * flags, [365+: not always loaded for editor game], [485+: is asset], [507+: the first export dependency and four
 * dependency counts].
 * A cooked package is: the summary and its tables (the header, TotalHeaderSize bytes), the exports' serialized bytes
 * back to back, the BULK DATA (texture mips, sounds, … that exports point into, from BulkDataStartOffset), then the tag
 * again (4 bytes).
 *
 * UNVERSIONED packages (cooked: Little Nightmares' 4.13/4.14 build) do not say how their fields are laid out: they are
 * read as each object version whose fields differ, newest first (U4_VERSIONS), and the first whose summary ends where
 * the names begin, whose names end where the imports begin, whose imports end where the exports begin and whose exports
 * end where the depends table begins is the one. A package that tiles as none is refused.
 *
 * MEMBERS (the UPKG model: a view with no segments, the gaps zlib in the record): every export, named as UPKG names them
 * ("Characters/AI/Chef/ANIM_BP_Chef.AnimBlueprintGeneratedClass", a name with a number as name_<number-1>), and the bulk
 * data, from BulkDataStartOffset to the closing tag (or the file's end), as "BulkData" (an export's leaf always has a
 * '.' and its class; a folder of that name would rename it "BulkData~2"). Not read (refused): packages with compressed
 * chunks, texture allocations, UE5 packages (legacy -8 and below), and split packages whose exports lie in a .uexp beside
 * them (their exports are past the .uasset's end; none in this library).
 */
static const unsigned char U4_MAGIC[8] = { 'V', 'G', 'U', '4', 'P', 'K', '0', '1' };

/* an object version from each range whose fields read alike, newest first (UE 4.27 back to 4.2) */
static const uint32_t U4_VERSIONS[] = { 522, 518, 516, 513, 510, 508, 507, 504, 498, 482, 451, 413, 382, 363 };
#define U4_FILTER 0x80000000u       /* PKG_FilterEditorOnly: a cooked package (no editor-only fields) */

/* An FString skipped (at most 64 Ki units) */
static void u4_fstring_skip(cur *c) { c_fstring_skip(c); }

/* The summary read as object version `ver` (the tables' places; the bulk data's). */
static int u4_summary(upkg *k, const vg_reader *c, uint32_t ver, char *err, size_t errlen)
{
    pk_free(k);
    k->size = c->size;
    k->family = F_UE4;
    k->u4ver = ver;
    cur *q = malloc(sizeof *q);
    if (!q) { seterr(err, errlen, "ue4pkg: out of memory"); return VG_ERR; }
    c_init(q, c, 0, c->size);
    uint32_t tag = c_u32(q);
    int32_t legacy = c_i32(q);
    k->legacy = legacy;
    if (q->bad || tag != UE_TAG || legacy > -2 || legacy < -7) { free(q); seterr(err, errlen, "ue4pkg: not a UE4 package (legacy version %d)", legacy); return VG_ERR; }
    if (legacy != -4) c_i32(q);                          /* the UE3 version */
    c_i32(q); c_i32(q);                                  /* the object version, the licensee's */
    int32_t ncv = c_i32(q);
    if (ncv < 0 || ncv > 4096) q->bad = 1;
    for (int32_t i = 0; i < ncv && !q->bad; ++i) {
        if (legacy == -2) c_skip(q, 8);
        else if (legacy >= -5) { c_skip(q, 20); u4_fstring_skip(q); }
        else c_skip(q, 20);
    }
    k->total = (uint32_t)c_i32(q);
    u4_fstring_skip(q);                                  /* the folder name */
    k->flags = c_u32(q);
    int filtered = (k->flags & U4_FILTER) != 0;
    k->nn = c_u32(q); k->no = c_u32(q);
    if (!filtered && ver >= 516) u4_fstring_skip(q);     /* the localization id */
    if (ver >= 459) { k->gtc = c_u32(q); k->gto = c_u32(q); }
    k->ne = c_u32(q); k->eo = c_u32(q); k->ni = c_u32(q); k->io = c_u32(q); k->dep = c_u32(q);
    if (ver >= 384) c_skip(q, 8);                        /* soft package references */
    if (ver >= 510) c_skip(q, 4);                        /* searchable names */
    c_skip(q, 4 + 16);                                   /* thumbnails, the GUID */
    if (!filtered && ver >= 518) c_skip(q, ver < 520 ? 32 : 16);
    int32_t gc = c_i32(q);
    if (gc < 0 || gc > 65536) q->bad = 1; else c_skip(q, 8 * (uint64_t)gc);
    for (int i = 0; i < (ver >= 444 ? 2 : 1); ++i) {
        if (ver >= 336) { c_skip(q, 10); u4_fstring_skip(q); }
        else c_skip(q, 4);
    }
    c_u32(q);                                            /* the compression flags */
    int32_t nch = c_i32(q);
    if (!q->bad && nch != 0) { free(q); k->hard = 1; seterr(err, errlen, "ue4pkg: compressed chunks (%d): not read", nch); return VG_ERR; }
    c_skip(q, 4);                                        /* the package source */
    int32_t na = c_i32(q);
    if (na < 0 || na > 65536) q->bad = 1;
    for (int32_t i = 0; i < na && !q->bad; ++i) u4_fstring_skip(q);
    int32_t ntex = legacy > -7 ? c_i32(q) : 0;
    if (!q->bad && ntex != 0) { free(q); k->hard = 1; seterr(err, errlen, "ue4pkg: texture allocations: not read"); return VG_ERR; }
    c_skip(q, 4);                                        /* the asset registry */
    k->bulk = c_u64(q);
    if (ver >= 224) c_skip(q, 4);
    if (ver >= 326) { int32_t n = c_i32(q); if (n < 0 || n > 65536) q->bad = 1; else c_skip(q, 4 * (uint64_t)n); }
    else if (ver >= 278) c_skip(q, 4);
    if (ver >= 507) c_skip(q, 8);
    k->sum_end = q->p;
    int bad = q->bad;
    free(q);
    if (bad) { seterr(err, errlen, "ue4pkg: the summary does not read"); return VG_ERR; }
    if (k->nn > UE_MAX_NAMES || k->ni > VG_MAX_MEMBERS || k->ne > VG_MAX_MEMBERS) { seterr(err, errlen, "ue4pkg: more names, imports or exports than this plugin reads"); return VG_ERR; }
    if (k->total < k->sum_end || k->total > c->size || k->bulk < k->total) { seterr(err, errlen, "ue4pkg: the header or the bulk data is not within the file"); return VG_ERR; }
    if (k->bulk > c->size) {
        k->hard = k->sum_end == k->no;                   /* (read right, else a misread) */
        seterr(err, errlen, "ue4pkg: the bulk data begins past the file's end (a split package, its exports in a .uexp beside it? not read)");
        return VG_ERR;
    }
    if (k->sum_end != k->no && k->nn) { seterr(err, errlen, "ue4pkg: the names do not begin where the summary ends"); return VG_ERR; }
    return VG_OK;
}

/* The name, import and export tables (as object version k->u4ver), and that they tile the header. */
static int u4_tables(upkg *k, const vg_reader *v, char *err, size_t errlen)
{
    int rc = VG_ERR;
    uint32_t ver = k->u4ver;
    int filtered = (k->flags & U4_FILTER) != 0;
    cur *q = malloc(sizeof *q);
    unsigned char *sb = malloc(2 * 65536 + 16);
    k->nm = calloc(k->nn ? k->nn : 1, sizeof *k->nm);
    k->nml = calloc(k->nn ? k->nn : 1, sizeof *k->nml);
    k->im = calloc(k->ni ? k->ni : 1, sizeof *k->im);
    k->ex = calloc(k->ne ? k->ne : 1, sizeof *k->ex);
    if (!q || !sb || !k->nm || !k->nml || !k->im || !k->ex) { seterr(err, errlen, "ue4pkg: out of memory"); goto done; }
    /* names */
    c_init(q, v, k->no, k->total);
    for (uint32_t i = 0; i < k->nn && !q->bad; ++i) {
        int32_t L = c_i32(q);
        size_t n;
        int u16 = 0;
        if (L < -65536 || L > 65536) { q->bad = 1; break; }
        if (L < 0) { u16 = 1; n = (size_t)(-(int64_t)L); c_get(q, sb, 2 * n); }
        else { n = (size_t)L; c_get(q, sb, n); }
        if (ver >= 504) c_skip(q, 4);                    /* its hashes */
        if (q->bad) break;
        if (pk_name(k, i, sb, n, u16) != 0) { seterr(err, errlen, "ue4pkg: out of memory"); goto done; }
    }
    if (q->bad) { seterr(err, errlen, "ue4pkg: the name table does not read"); goto done; }
    k->tab[0][0] = k->no;
    k->tab[0][1] = k->nn ? q->p : k->no;
    if (k->nn && (k->gtc ? q->p > k->gto : q->p != k->io)) { seterr(err, errlen, "ue4pkg: the names do not end where the imports begin"); goto done; }
    /* imports */
    c_init(q, v, k->io, k->total);
    for (uint32_t i = 0; i < k->ni && !q->bad; ++i) {
        uimp *m = &k->im[i];
        int64_t cp = c_i32(q); c_u32(q);
        int64_t cn = c_i32(q); c_u32(q);
        m->outer = c_i32(q);
        int64_t nm = c_i32(q);
        m->num = c_u32(q);
        if (ver >= 520 && !filtered) c_skip(q, 8);       /* the package name */
        if (cp < 0 || cp >= k->nn || cn < 0 || cn >= k->nn || nm < 0 || nm >= k->nn) { q->bad = 1; break; }
        if (m->outer < -(int64_t)k->ni || m->outer > (int64_t)k->ne) { q->bad = 1; break; }
        m->name = (uint32_t)nm;
    }
    if (q->bad) { seterr(err, errlen, "ue4pkg: the import table does not read"); goto done; }
    k->tab[1][0] = k->io;
    k->tab[1][1] = k->ni ? q->p : k->io;
    if (k->ni && k->ne && q->p != k->eo) { seterr(err, errlen, "ue4pkg: the imports do not end where the exports begin"); goto done; }
    /* exports */
    c_init(q, v, k->eo, k->total);
    for (uint32_t i = 0; i < k->ne && !q->bad; ++i) {
        uexp *x = &k->ex[i];
        int64_t sup, nm, sz, off;
        x->cls = c_i32(q); sup = c_i32(q);
        if (ver >= 508) c_i32(q);                        /* the template */
        x->outer = c_i32(q);
        nm = c_i32(q); x->num = c_u32(q);
        c_u32(q);                                        /* the object flags */
        if (ver >= 511) { sz = (int64_t)c_u64(q); off = (int64_t)c_u64(q); }
        else { sz = c_i32(q); off = c_i32(q); }
        c_skip(q, 12 + 16 + 4);                          /* forced, not for client, not for server; the GUID, flags */
        if (ver >= 365) c_skip(q, 4);
        if (ver >= 485) c_skip(q, 4);
        if (ver >= 507) c_skip(q, 20);
        if (q->bad) break;
        if (nm < 0 || nm >= k->nn || x->cls < -(int64_t)k->ni || x->cls > (int64_t)k->ne || sup < -(int64_t)k->ni || sup > (int64_t)k->ne ||
            x->outer < -(int64_t)k->ni || x->outer > (int64_t)k->ne || sz < 0 || off < 0 || (uint64_t)off > v->size || (uint64_t)sz > v->size - (uint64_t)off ||
            (sz > 0 && (uint64_t)off < k->total)) {
            q->bad = 1; break;
        }
        x->name = (uint32_t)nm;
        x->at = sz ? (uint64_t)off : 0;
        x->n = (uint64_t)sz;
    }
    if (q->bad) { seterr(err, errlen, "ue4pkg: the export table does not read"); goto done; }
    k->tab[2][0] = k->eo;
    k->tab[2][1] = k->ne ? q->p : k->eo;
    if (k->ne && q->p != k->dep) { seterr(err, errlen, "ue4pkg: the export table does not end where the depends table begins"); goto done; }
    rc = VG_OK;
done:
    free(q);
    free(sb);
    return rc;
}

/* The summary and tables: as the version the package states, else (unversioned) the first of U4_VERSIONS that tiles. */
static int u4_read(upkg *k, const vg_reader *c, char *err, size_t errlen)
{
    unsigned char h[20];
    memset(k, 0, sizeof *k);
    if (c->size < 64 || rd(c, 0, h, 20) != VG_OK) { seterr(err, errlen, "ue4pkg: not a UE4 package"); return VG_ERR; }
    int32_t legacy = (int32_t)le32(h + 4);
    if (legacy <= -8) { seterr(err, errlen, "ue4pkg: an Unreal Engine 5 package (legacy version %d): not read", legacy); return VG_ERR; }
    uint32_t stated = le32(h + (legacy != -4 ? 12 : 8));
    if (stated) {
        if (stated < 214 || stated > 522) { seterr(err, errlen, "ue4pkg: object version %u: not one this plugin reads", stated); return VG_ERR; }
        if (u4_summary(k, c, stated, err, errlen) != VG_OK || u4_tables(k, c, err, errlen) != VG_OK) { pk_free(k); return VG_ERR; }
        return VG_OK;
    }
    char first[256] = "", hard[256] = "";
    for (size_t i = 0; i < sizeof U4_VERSIONS / sizeof *U4_VERSIONS; ++i) {
        char e2[256] = "";
        if (u4_summary(k, c, U4_VERSIONS[i], e2, sizeof e2) == VG_OK && u4_tables(k, c, e2, sizeof e2) == VG_OK) return VG_OK;
        if (k->hard && !hard[0]) snprintf(hard, sizeof hard, "%s", e2);
        pk_free(k);
        if (!first[0]) snprintf(first, sizeof first, "%s", e2);
    }
    /* (what a version read and this plugin does not read, before a package no version reads) */
    if (hard[0]) seterr(err, errlen, "%s", hard);
    else seterr(err, errlen, "ue4pkg: an unversioned package that reads as no UE4 version (as 4.27: %s)", first);
    return VG_ERR;
}

/* the bulk data's end: before the closing tag, when the file ends with one */
static uint64_t u4_bulk_end(const upkg *k, const vg_reader *c)
{
    unsigned char t[4];
    if (c->size >= k->bulk + 4 && rd(c, c->size - 4, t, 4) == VG_OK && le32(t) == UE_TAG) return c->size - 4;
    return c->size;
}

/* Everything list and decode share: the tables, the pieces (exports and bulk data), the members. */
static int u4_open(upkg *k, ulayout *L, mlist *ml, const vg_reader *c, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    memset(ml, 0, sizeof *ml);
    if (u4_read(k, c, err, errlen) != VG_OK) return VG_ERR;
    L->v_size = c->size;
    uint64_t bend = u4_bulk_end(k, c), bn = bend > k->bulk ? bend - k->bulk : 0;
    urange *r = malloc((size_t)(k->ne + 1) * sizeof *r);
    if (!r) { seterr(err, errlen, "ue4pkg: out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < k->ne; ++i) { r[i].at = k->ex[i].at; r[i].n = k->ex[i].n; }
    r[k->ne].at = k->bulk;
    r[k->ne].n = bn;
    int pr = ul_pieces(L, r, (uint64_t)k->ne + 1);
    free(r);
    uint32_t nm = bn ? 1 : 0;
    for (uint32_t i = 0; i < k->ne; ++i) nm += !pk_none(k, i);
    if (pr != 0 || mlist_init(ml, nm) != 0) { seterr(err, errlen, "ue4pkg: out of memory"); return VG_ERR; }
    char *out = malloc(VG_MAX_PATH + 1), *tmp = malloc((size_t)(MAX_DEPTH + 2) * (3 * NAME_MAX_BYTES + 32));
    if (!out || !tmp) { free(out); free(tmp); seterr(err, errlen, "ue4pkg: out of memory"); return VG_ERR; }
    uint32_t j = 0;
    for (uint32_t i = 0; i < k->ne; ++i) {
        if (pk_none(k, i)) continue;
        size_t n = pk_path(k, i, out, tmp);
        if (mlist_set(ml, j, out, n) != 0) { free(out); free(tmp); seterr(err, errlen, "ue4pkg: the paths take too much memory"); return VG_ERR; }
        ml->size[j] = k->ex[i].n;
        ml->at[j] = k->ex[i].n ? ul_content_at(L, k->ex[i].at) : 0;
        ++j;
    }
    if (bn) {
        if (mlist_set(ml, j, "BulkData", 8) != 0) { free(out); free(tmp); seterr(err, errlen, "ue4pkg: out of memory"); return VG_ERR; }
        ml->size[j] = bn;
        ml->at[j] = ul_content_at(L, k->bulk);
    }
    free(out);
    free(tmp);
    return VG_OK;
}

static int ue4pkg_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 64 || rd(c, 0, h, 8) != VG_OK || le32(h) != UE_TAG) return 0;
    int32_t legacy = (int32_t)le32(h + 4);
    return legacy <= -2 && legacy >= -7;
}

static int ue4pkg_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    upkg k;
    ulayout L;
    mlist ml;
    int rc = u4_open(&k, &L, &ml, c, err, errlen);
    if (rc == VG_OK) rc = mlist_emit(&ml, "ue4pkg", fn, user, err, errlen);
    mlist_free(&ml);
    ul_free(&L);
    pk_free(&k);
    return rc;
}

static int ue4pkg_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    upkg k;
    ulayout L;
    mlist ml;
    vbuf raw = { 0 };
    int rc = u4_open(&k, &L, &ml, c, err, errlen);
    if (rc == VG_OK) rc = ul_finish("ue4pkg", U4_MAGIC, &L, c, c, &raw, content, record, err, errlen);
    mlist_free(&ml);
    ul_free(&L);
    pk_free(&k);
    free(raw.p);
    return rc;
}

static uint64_t ue4pkg_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_size(content, record, U4_MAGIC, "ue4pkg", err, errlen);
}
static void *ue4pkg_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return uenc_open(content, record, U4_MAGIC, "ue4pkg", err, errlen);
}

const vg_plugin vg_plugin_ue4pkg = {
    VG_PLUGIN_ABI, "UE4PKG", 1,
    "Unreal Engine 4 package (.uasset, .umap; cooked and unversioned too): its exports and its bulk data",
    ue4pkg_recognise, ue4pkg_list, ue4pkg_decode, ue4pkg_encoded_size, ue4pkg_encoder_open, uenc_read, uenc_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = ue4pkg_record_kept
};

/* ---- record_kept (vgplugin.h). Kept: a UNIT segment's deflate unit unless it is a family unit (deflate.h), an LZOT
 * segment's ops, an LZOM segment's model body. Exact: LZOP (LZO Professional's buffer offset, two bytes), VCOPY, the gaps,
 * the index. RAW segments hold headers and summaries (layout), and also every block kept whole (an LZO block in version 1,
 * a block no encoder here makes): the index does not tell them apart, since RAW next to RAW is one segment. A block
 * kept RAW leaves its view bytes covered by no VCOPY or coded segment, so when the view ranges of those segments leave a
 * hole after the first of them (or there is no such segment at all in a segmented container), every RAW byte after the
 * header region is counted as kept: an upper bound, exact in its verdict. ---- */
typedef struct ue_vr { uint64_t at, n; } ue_vr;
static int ue_vr_cmp(const void *x, const void *y)
{
    const ue_vr *a = x, *b = y;
    return a->at < b->at ? -1 : a->at > b->at;
}
static uint64_t ue_record_kept(const vg_reader *record, const unsigned char *magic)
{
    char err[160];
    unsigned char t[TRAILER];
    ulayout L;
    uint64_t ga, gz;
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK) return UINT64_MAX;
    if (ul_load(record, magic, "record_kept", le64(t + 16), &L, &ga, &gz, err, sizeof err) != VG_OK) { ul_free(&L); return UINT64_MAX; }
    uint64_t kept = 0, raw_all = 0, raw_head = 0;
    if (!L.segmented) { ul_free(&L); return 0; }
    ue_vr *vr = malloc((size_t)(L.ns ? L.ns : 1) * sizeof *vr);
    size_t nv = 0;
    if (!vr) { ul_free(&L); return UINT64_MAX; }
    for (uint64_t i = 0; i < L.ns; ++i) {
        const useg *s = &L.s[i];
        if (s->kind == S_RAW) { raw_all += s->rec_n; if (!nv) raw_head += s->rec_n; continue; }
        if (s->kind == S_UNIT) {
            uint64_t u = vgu_record_kept(record, s->rec_at, s->rec_n);
            if (u == UINT64_MAX) { kept = UINT64_MAX; break; }
            kept += u;
        } else if (s->kind == S_LZOT || s->kind == S_LZOM) kept += s->rec_n;
        if (s->v_n) vr[nv++] = (ue_vr){ s->v_at, s->v_n };
    }
    if (kept != UINT64_MAX) {
        int hole = 0;
        if (!nv) hole = raw_all > 0 && L.v_size > 0;
        else {
            qsort(vr, nv, sizeof *vr, ue_vr_cmp);
            uint64_t end = vr[0].at;
            for (size_t k = 0; k < nv && !hole; ++k) {
                if (vr[k].at > end) hole = 1;
                if (vr[k].at + vr[k].n > end) end = vr[k].at + vr[k].n;
            }
            if (end < L.v_size) hole = 1;
        }
        if (hole) kept += nv ? raw_all - raw_head : raw_all;
    }
    free(vr);
    ul_free(&L);
    return kept;
}
static uint64_t upkg_record_kept(const vg_reader *record) { return ue_record_kept(record, PKG_MAGIC); }
static uint64_t upkg2_record_kept(const vg_reader *record) { return ue_record_kept(record, PKG2_MAGIC); }
static uint64_t upkg3_record_kept(const vg_reader *record) { return ue_record_kept(record, PKG3_MAGIC); }
static uint64_t upkg4_record_kept(const vg_reader *record) { return ue_record_kept(record, PKG4_MAGIC); }
static uint64_t uechunk_record_kept(const vg_reader *record) { return ue_record_kept(record, ECH_MAGIC); }
static uint64_t uechunk2_record_kept(const vg_reader *record) { return ue_record_kept(record, ECH2_MAGIC); }
static uint64_t uechunk3_record_kept(const vg_reader *record) { return ue_record_kept(record, ECH3_MAGIC); }
static uint64_t uechunk4_record_kept(const vg_reader *record) { return ue_record_kept(record, ECH4_MAGIC); }
static uint64_t uechunk5_record_kept(const vg_reader *record) { return ue_record_kept(record, ECH5_MAGIC); }
static uint64_t akpk_record_kept(const vg_reader *record) { return ue_record_kept(record, AKP_MAGIC); }
static uint64_t ue4pkg_record_kept(const vg_reader *record) { return ue_record_kept(record, U4_MAGIC); }
