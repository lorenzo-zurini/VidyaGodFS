/* zip.c - the ZIP format plugin, version 1: PKZIP archives whose members are STORED or DEFLATED (methods 0 and 8).
 *
 * CONTENT is the archive with every deflate stream replaced by its inflated bytes: local headers, extra fields, data
 * descriptors, stored data, the central directory, zip64 records and comments all stay exactly where and what they
 * were, so a stored member is a range of the archive (VG_IN_CONTAINER) and a deflated one a range of the content
 * (VG_IN_CONTENT). A deflated member's range is its compressed size as the central directory gives it: the stream
 * there becomes its inflated bytes, and any bytes after the stream's end but inside that size go to the record.
 *
 * The RECORD is each stream's record (deflate.h: block structure, tokens, padding) one after the other, each followed by
 * the bytes its member's compressed size holds after it ends (almost always none); then an index (each stream's place
 * in archive, content and record, and its checkpoints); then a 48-byte trailer that says where the index is.
 *
 * Rules a listing follows, so that every archive lists the same way everywhere:
 *   - Refused: encryption (flag bits 0 or 6), any method but 0 and 8, archives on more than one disk (an entry's
 *     disk may be 1 when the end record says the archive is one disk, as Netscape's installers write), a stored member
 *     whose two sizes differ, deflated members whose data ranges overlap (unless they are the very same range), a
 *     declared size deflate cannot reach (more than 1032 times the compressed size, plus 258), and names longer than
 *     VG_MAX_PATH bytes once made into paths. A whole archive is refused, never a member: the ABI has no way to list a
 *     member that cannot be read.
 *   - Names: with flag bit 11 the name is UTF-8 (a byte that does not fit becomes %XX); without it a name that is
 *     valid UTF-8 is taken as UTF-8 (what Info-ZIP writes on Unix), any other as code page 437. Then '\' separates like
 *     '/', empty and "." parts are dropped, a ".." part becomes "%2E%2E", and control bytes become %XX. A file whose
 *     name is left empty is named "%2E"; a folder whose name is left empty is the root, which is always there.
 *   - A name ending in '/' (or a Unix S_IFDIR mode) with no bytes is a folder; folders are also implied by every
 *     path, and a folder named twice is one folder. A Unix symlink (S_IFLNK) is a link to the target its data holds,
 *     unless that target is empty, absolute, longer than VG_MAX_PATH, or not clean UTF-8: then it is a file.
 *   - Duplicates: in central directory order, a file or link whose path is already taken (by a folder or an earlier
 *     member) gets "~2" after it, or "~3", the first one free. None is dropped.
 *
 * VERSION 3 decodes as version 2, except that a deflated member whose stream does not inflate to the size its headers
 * state (or does not inflate at all: a damaged stream, as two of Crysis's terraintexture.pak hold) no longer refuses the
 * archive: the stream is RAW, found by the inflate that makes the content (no pass of its own), its bytes kept whole at
 * the end of its record range (its index entry's tail is its whole range; unit bytes its decode wrote first stay before
 * them), and the content holds what it inflated to, cut or followed by zeros to the stated size, so every other member
 * decodes as in version 2. Version 3 also lists a member it cannot read, rather than refusing the archive: one whose
 * method is neither 0 nor 8 (Crysis Warhead's level.pak hold Crytek's encrypted method 6) or that is encrypted (flag bits
 * 0 or 6) is OPAQUE: listed as "<its path>.vgencrypted", a file of its stored bytes as they are (a range of the
 * archive, VG_IN_CONTAINER, its compressed size), never a folder or a link. Its bytes stay in the content where they
 * are, so it costs the record nothing; no key is ever tried. Its record ends in "VGZIPRC3"; version 2's encoder reads
 * both.
 *
 * VERSION 4 decodes as version 3, and also DECRYPTS a member whose key a game ships to every copy (USER 2026-12-14: such
 * a key is data, kept in the record), with the ciphers of zcrypt.h, its deflate stream then a unit as any other's:
 *   - PKWARE's traditional encryption (flag bit 0 without bit 6) over a deflated member, when one of the passwords this
 *     plugin knows (KNOWN_KEYS below) gives the header's check byte (the high byte of the local header's time with flag
 *     bit 3, of the CRC-32 without it) and a first decrypted byte that can start a deflate block: Savage XR's
 *     game/python/newerth.zip, opened by its game.dll with a password written in it.
 *   - CryEngine 2's pak cipher: method 6 with none of flag bits 0, 1, 2 and 6 and a "version made by" of 2.0 or later
 *     (PKZIP's own implode, method 6 too, was PKZIP 1's), keyed by the member's CRC-32 as its directory entry gives it,
 *     when a key this plugin knows gives a first decrypted byte that can start a deflate block: Crysis Warhead's
 *     level.pak (the key from its CrySystem.dll).
 * Such a member is listed by its own path, its inflated bytes in the content as a deflated member's are; its stream's
 * range (the 12-byte header included) is replaced by them. One whose stream does not then inflate to its stated size is
 * RAW, as version 3 keeps a damaged stream (its bytes, still encrypted, kept whole). A member whose key the plugin does not
 * know stays "<path>.vgencrypted" as in version 3.
 *
 * Version 4's RECORD is version 2's, each encrypted stream's unit followed by its tail (decrypted, as the stream's) and
 * then its header as it is (ZipCrypto's 12 bytes: the writer's random bytes, never made again); its index (all varints)
 * begins with the KEYS (their number; each one's kind, length and bytes: a ZipCrypto password, or CryEngine 2's constant
 * and permutation), and each stream's six numbers are followed by its key (0: none, else 1 + its place in the keys) and,
 * with a key, its seed (CryEngine 2: the CRC-32; ZipCrypto: 0); after its checkpoints come, with a key, the cipher's
 * states every 64 KiB of the encrypted data after the header (zcrypt.h's bytes, the first at 64 KiB: the start is the
 * key's), so an encoder starts anywhere. Its trailer is version 2's with "VGZIPRC4"; only version 4 reads it.
 *
 * VERSION 5 (USER 2026-12-28: no fallbacks) decodes as version 4, except in three things.
 *   - A DAMAGED deflate member, one whose stream does not inflate to the size its headers state, does not inflate at
 *     all, or (when not encrypted) inflates to bytes whose CRC-32 is not the one its directory entry states (Crysis's
 *     rescue and village terraintexture.pak hold both kinds: mark_damaged names them), is kept exactly as shipped: it is
 *     listed as a member of its own named "<its path>.deflate", a file whose bytes are the member's compressed bytes as
 *     they are in the archive (its compressed size, from its data's first byte), a range of the content (VG_IN_CONTENT).
 *     NOT damaged: a deflated member with no compressed bytes whose entry states 0 bytes and CRC-32 0 (the empty file's;
 *     Kingdom Come's pak writer makes them). That is exactly the empty file the archive says it holds: it is listed by
 *     its own name as an empty file, it is no stream, and its zero compressed bytes are layout its headers state (in the
 *     content). With any other stated size or CRC-32 it is damaged ("<path>.deflate", 0 bytes).
 *     The content holds those bytes where the archive does, as it holds a stored member's, so they cost the record
 *     nothing. The damage is found by inflating each stream once before anything is listed (list does it too, since a
 *     damaged member's name and extent depend on it). One encrypted with a known key that is damaged is refused.
 *   - Every other deflate stream must be made again EXACTLY, by the zlib family (deflate.h's vgu_decode_exact): the
 *     setting of the system zlib, its known-answer check, the stream's sizes and a CRC-32 of every 256 KiB of it. A
 *     stream no setting makes (7-Zip's, Go's compress/flate, Info-ZIP's own deflate past its zlib-like start, any other
 *     encoder) refuses the archive. Version 4's other paths are gone: no 7-Zip emulation with corrections, no deflate
 *     model, no token units, no RAW stream.
 *   - A member encrypted (flag bit 0 or 6) with a key this plugin does not know refuses the archive (version 4 listed
 *     it as "<path>.vgencrypted"). So does a member of a method this plugin does not read, not flagged encrypted (an
 *     unknown method, or method 6 that no known CryEngine 2 key opens, such as PKZIP 1's implode): USER 2026-12-28,
 *     "refuse, set up the plugin". The error names the member and its method, a plugin gap. Version 3's and 4's
 *     "<path>.vgencrypted" listing is NOT inherited by version 5: no ZIP 5 listing has a ".vgencrypted" member.
 *
 * Version 5's RECORD, layout ZIP/5 (closed only by version 5; trailer "VGZIPRC5"):
 *   units      each deflate stream that is not damaged, in archive order: its family unit (deflate.h kind 2: the zlib
 *              setting, the known-answer CRC, the stream's content and compressed sizes, a CRC-32 of every 256 KiB of
 *              the stream), then its tail (the bytes its compressed size holds after the stream's end: padding, almost
 *              always none), then for an encrypted stream its cipher's header as it is (ZipCrypto's 12 bytes).
 *   index      varints LEB128:
 *                the keys: their number, then each one's kind, length and bytes (as version 4);
 *                the streams: their number, then per stream the gap before it (from the previous stream's end, or the
 *                archive's start), its compressed size, its inflated size, its tail's size, its unit's size in the
 *                record (header and tail included), its key (0: none, else 1 + its place in the keys) and, with a key,
 *                its seed, then with a key the cipher's states every 64 KiB of its data after the header (as version 4);
 *                the damaged members: their number, then per damaged range (a range named by two members is one) the
 *                gap before it (from the previous damaged range's end, or the archive's start) and its compressed size.
 *                They hold no bytes: the content has them. They name what was kept as shipped, so a reader of the
 *                record sees it, and the encoder checks that none of them overlaps a stream.
 *   trailer    40 bytes: "VGZIPRC5", the archive's size, the content's size, where the index begins, its length.
 * A family unit has no checkpoints (its segments are its restart points: the stream is made again from the nearest of up
 * to 16 deflate states the encoder keeps, so a seek inside one stream may run zlib from that stream's start once).
 *
 * VERSION 6 (arc-7zdeflate, 12-28) is version 5 with one more exact encoder: a deflate stream the zlib family does not
 * make is tried as 7-Zip's Deflate (deflate.h's vgu_decode_exact_7z: d7zx.h, made again exactly from its content and
 * four parameters, unit kind 5), at 7-Zip's levels as today's 7-Zip sets them and as 7-Zip 9.20 did. It keeps every
 * exact path of version 5 (stored members, the zlib family, damaged members as "<path>.deflate", the game keys, zip64,
 * data descriptors, bytes before the archive) and refuses what neither encoder makes, as version 5 does, and as it does
 * a member encrypted with an unknown key or of a method ZIP does not read (USER 12-28). Its record, layout ZIP/6, is ZIP/5's with the trailer "VGZIPRC6" and each unit a family unit
 * or a 7-Zip unit (kind 5: varints, the encoder's version, its four parameters and the stream's two sizes; no
 * checkpoints). Only version 6 closes ZIP/6 records, and version 6 closes no other layout. Seeking in a 7-Zip unit: the
 * stream is made from its start, or from the nearest of up to 16 copies of the encoder's state its cursor keeps in
 * memory; the record holds no restart point inside a stream.
 *
 * VERSION 7 (arc-cutshort, 28 December): version 6, and an archive CUT SHORT named.
 * Every path of version 6 unchanged (its recognise, listing, content, record (layout ZIP/6, trailer "VGZIPRC6") and
 * encoder; no fallback). The only addition: a file that is a zip's beginning but whose end is missing is recognised and
 * refused, by list and decode, with exactly "cut short: the format says N bytes, the file has M" (cutshort.h).
 * THE RULE. A file is CUT SHORT when no end of central directory record ends it (version 6's search: none in its last
 * 65,557 bytes whose comment ends the file; so version 6 does not recognise it), it begins with a local file header
 * ("PK\3\4" at byte 0), and the WALK below ends past the file's end. M is the file's size, N where the walk ends.
 * The walk reads records back to back from byte 0:
 *   - a local file header ("PK\3\4"): 30 bytes, its name and extra field, then its data, the compressed size it states
 *     (with 0xFFFFFFFF, the zip64 extra field's, which a local header holding it must have), then with flag bit 3 a data
 *     descriptor (16 bytes when it begins with "PK\7\8", else 12; 24 and 20 with zip64 sizes);
 *   - a central directory header ("PK\1\2"): 46 bytes, its name, extra field and comment.
 * At each record the walk ends at the first of: the 30 (or 46) fixed bytes, then the header with its name and extra (and
 * comment), then the data, then the descriptor, that runs past the file's end; N is that end. When the file ends exactly
 * where a record ends, or with 1 to 3 bytes of a "PK" signature, the end record is missing: N is where that record would
 * begin plus 22, the least an end record takes. The walk STOPS, and the file is not cut short (version 6's refusal
 * stands): at any other bytes (an end record, a zip64 record, a signature that is not one of the two above, anything
 * else), at a local header with flag bit 3 and no compressed size (its data's length is not stated), or at a zip64 size
 * with no zip64 extra field.
 */
#include "cutshort.h"
#include "deflate.h"
#include "dizip.h"
#include "vgplugin.h"
#include "zcrypt.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POOL_MAX (256u << 20)    /* the most bytes the members' paths may take together */
#define NONE UINT32_MAX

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
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- the archive's structure -------------------------------------------------------------------------------------- */

typedef struct zent {
    uint64_t data_at, csize, usize;
    uint32_t ext, stream;     /* stream: its deflate stream (deflated members), else NONE */
    uint16_t made_by, method;
    uint8_t dir;              /* 1: a folder, 2: the root (not listed) */
    uint8_t unixlink;
    uint8_t opaque;           /* version 3: a method this plugin does not read, or encrypted ("….vgencrypted") */
    uint8_t cipher, key;      /* version 4: decrypted (zcrypt.h's kind, 0: not), with KNOWN_KEYS[key] */
    uint8_t damaged;          /* version 5: its stream does not inflate to its size ("….deflate"; stream: its place in d) */
    uint8_t empty;            /* version 5: deflated, but no compressed bytes, 0 bytes and CRC-32 0: an empty file */
    uint32_t crc;             /* its directory entry's CRC-32 */
    char *path;               /* its final path, NUL-terminated */
    uint32_t plen;
} zent;

typedef struct zstream {
    uint64_t data_at, csize, content_at, usize;
    uint64_t used, tail_at, cp_first, cp_count;   /* filled by decode, read back from the index */
    uint8_t cipher, key;      /* (version 4) as its member's */
    uint32_t seed;            /* (version 4) the cipher's seed: CryEngine 2's CRC-32 */
    uint8_t damaged;          /* (version 5) found by mark_damaged */
    uint8_t empty;            /* (version 5) no bytes at all, stating an empty file (mark_damaged) */
    uint32_t crc;             /* (version 5) its member's CRC-32 (the directory's) */
} zstream;

/* (version 4) The keys games ship to every copy, each found in the game's own code; decode tries them, the record keeps
 * the one a member was encrypted with. */
typedef struct known_key { int kind; const char *game; size_t n; const unsigned char *b; } known_key;
static const unsigned char SAVAGE_XR[] = "reiyt79fds87fdsHHfdsJK7fdddf89yvufi";   /* game/game.dll: zip.read(name, it) */
static const unsigned char CRYSIS_WARHEAD[68] = {   /* Bin32/CrySystem.dll (and Bin64's): its constant, then its permutation */
    0xBE, 0xBA, 0xFE, 0xCA,
    23, 50, 38, 42, 11, 52, 4, 41, 63, 3, 18, 8, 16, 22, 6, 48, 21, 19, 40, 61, 17, 9, 55, 14, 34, 36, 37, 0, 59, 51, 53, 47,
    54, 56, 27, 7, 10, 29, 20, 33, 35, 44, 62, 13, 25, 58, 60, 15, 39, 28, 30, 5, 12, 43, 1, 45, 46, 24, 32, 26, 31, 49, 57, 2 };
static const known_key KNOWN_KEYS[] = {
    { VGZC_ZIPCRYPTO, "Savage: The Battle for Newerth (Savage XR)", sizeof SAVAGE_XR - 1, SAVAGE_XR },
    { VGZC_CRY2, "Crysis Warhead", sizeof CRYSIS_WARHEAD, CRYSIS_WARHEAD },
};
#define NKNOWN (sizeof KNOWN_KEYS / sizeof KNOWN_KEYS[0])

typedef struct achunk { struct achunk *next; size_t n, cap; char data[]; } achunk;

typedef struct zarc {
    uint64_t size, n, ns, content_size, nfolders;
    int v3;                   /* version 3's reading: unread and encrypted members are OPAQUE */
    int v4;                   /* version 4's: members whose key it knows are decrypted */
    int v5;                   /* version 5's: damaged streams are members of their own, unknown keys refused */
    zent *e;
    zstream *s;
    zstream *d;               /* (version 5) the damaged streams' ranges, in archive order (content_at: theirs) */
    uint64_t nd;
    achunk *pool;
    size_t pooled;
} zarc;

static char *pool_alloc(zarc *z, size_t n)
{
    if (!z->pool || z->pool->cap - z->pool->n < n) {
        size_t cap = n > (1u << 20) ? n : (1u << 20);
        if (z->pooled + cap > POOL_MAX) return NULL;
        achunk *c = malloc(sizeof *c + cap);
        if (!c) return NULL;
        c->next = z->pool;
        c->n = 0;
        c->cap = cap;
        z->pool = c;
        z->pooled += cap;
    }
    char *p = z->pool->data + z->pool->n;
    z->pool->n += n;
    return p;
}

static void zfree(zarc *z)
{
    free(z->e);
    free(z->s);
    free(z->d);
    while (z->pool) { achunk *n = z->pool->next; free(z->pool); z->pool = n; }
    memset(z, 0, sizeof *z);
}

/* the end of central directory record, found from the end; 0 when there is none whose comment ends the archive */
static int find_eocd(const vg_reader *r, uint64_t *at, unsigned char rec[22])
{
    if (r->size < 22) return 0;
    uint64_t tail = r->size < 22 + 65535 ? r->size : 22 + 65535;
    unsigned char *b = malloc((size_t)tail);
    if (!b) return 0;
    int found = 0;
    if (rd(r, r->size - tail, b, (size_t)tail) == VG_OK)
        for (uint64_t i = tail - 22 + 1; i-- > 0;)
            if (b[i] == 'P' && b[i + 1] == 'K' && b[i + 2] == 5 && b[i + 3] == 6 && rd16(b + i + 20) == tail - i - 22) {
                *at = r->size - tail + i;
                memcpy(rec, b + i, 22);
                found = 1;
                break;
            }
    free(b);
    return found;
}

/* reads through a window of the archive, for the central directory's many small records */
typedef struct cache { const vg_reader *r; unsigned char *buf; uint64_t at; size_t n; } cache;
#define CACHE_N (256u << 10)

static int cache_read(cache *c, uint64_t at, void *dst, size_t n)
{
    if (at > c->r->size || n > c->r->size - at) return VG_ERR;
    if (n > CACHE_N) return rd(c->r, at, dst, n);
    if (at < c->at || at + n > c->at + c->n) {
        uint64_t k = c->r->size - at < CACHE_N ? c->r->size - at : CACHE_N;
        if (rd(c->r, at, c->buf, (size_t)k) != VG_OK) { c->n = 0; return VG_ERR; }
        c->at = at;
        c->n = (size_t)k;
    }
    memcpy(dst, c->buf + (at - c->at), n);
    return VG_OK;
}

/* ---- names -------------------------------------------------------------------------------------------------------- */

static const uint16_t CP437[128] = {
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7, 0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
    0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9, 0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192,
    0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA, 0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
    0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F, 0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567,
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B, 0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4, 0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
    0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248, 0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0
};

/* the length of the valid UTF-8 sequence at s (shortest forms only, no surrogates), or 0 */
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

/* A raw name as a path (the rules at the top of this file). out holds 3 * n + 16 bytes; returns the path's length. */
static size_t clean_name(const unsigned char *raw, size_t n, int flag_utf8, char *out, char *tmp)
{
    size_t t = 0;
    int valid = utf8_valid(raw, n);
    for (size_t i = 0; i < n;) {
        if (valid) { tmp[t++] = (char)raw[i++]; continue; }
        if (flag_utf8) {
            size_t L = utf8_seq(raw + i, n - i);
            if (L) { memcpy(tmp + t, raw + i, L); t += L; i += L; }
            else t += put_hex(tmp + t, raw[i++]);
            continue;
        }
        unsigned c = raw[i++];
        if (c < 0x80) { tmp[t++] = (char)c; continue; }
        unsigned u = CP437[c - 0x80];
        if (u < 0x800) { tmp[t++] = (char)(0xC0 | u >> 6); tmp[t++] = (char)(0x80 | (u & 63)); }
        else { tmp[t++] = (char)(0xE0 | u >> 12); tmp[t++] = (char)(0x80 | ((u >> 6) & 63)); tmp[t++] = (char)(0x80 | (u & 63)); }
    }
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

/* a set of strings (open addressing; slots point at strings that outlive it) */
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

/* the slot for (p, n), added with value v when it was not there; NULL when out of memory */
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

/* Every member's final path, and the folders. On VG_OK, folders holds every folder (value 1) and every file or link
 * (value 2). */
#define OPAQUE_SUFFIX ".vgencrypted"
#define DAMAGED_SUFFIX ".deflate"

static int name_all(zarc *z, const unsigned char *const *raw, const uint16_t *rawn, const uint16_t *flags, htab *taken,
                    char *err, size_t errlen)
{
    char *tmp = malloc(3u * 65536u + 16), *out = malloc(3u * 65536u + 16);
    htab dups = { 0 };
    int rc = VG_ERR;
    uint64_t prefix_h[VG_MAX_PATH / 2 + 2];
    uint32_t prefix_n[VG_MAX_PATH / 2 + 2];
    if (!tmp || !out || ht_init(taken) || ht_init(&dups)) { seterr(err, errlen, "zip: out of memory"); goto done; }
    for (uint64_t i = 0; i < z->n; ++i) {
        zent *e = &z->e[i];
        size_t n = clean_name(raw[i], rawn[i], flags[i] & 0x800, out, tmp);
        if (n == 0 && !e->dir) { memcpy(out, "%2E", 3); n = 3; }
        if (e->opaque) { memcpy(out + n, OPAQUE_SUFFIX, sizeof OPAQUE_SUFFIX - 1); n += sizeof OPAQUE_SUFFIX - 1; }
        if (e->damaged) { memcpy(out + n, DAMAGED_SUFFIX, sizeof DAMAGED_SUFFIX - 1); n += sizeof DAMAGED_SUFFIX - 1; }
        if (n > VG_MAX_PATH) { seterr(err, errlen, "zip: member %llu's path is longer than %u bytes", (unsigned long long)i, VG_MAX_PATH); goto done; }
        if (n == 0) { e->dir = 2; continue; }   /* (a file left empty is "%2E", above) */
        e->path = pool_alloc(z, n + 1);
        if (!e->path) { seterr(err, errlen, "zip: the members' paths take too much memory"); goto done; }
        memcpy(e->path, out, n);
        e->path[n] = 0;
        e->plen = (uint32_t)n;
    }
    /* the folders: every path's parents, and the folders named; each path's longest parent first, since once one is
     * there all of its own parents are too */
    for (uint64_t i = 0; i < z->n; ++i) {
        zent *e = &z->e[i];
        if (e->dir == 2) continue;
        int np = 0;
        uint64_t h = 0xcbf29ce484222325ull;
        for (uint32_t k = 0; k < e->plen; ++k) {
            if (e->path[k] == '/') { prefix_h[np] = h; prefix_n[np++] = k; }
            h = fnv_step(h, (unsigned char)e->path[k]);
        }
        if (e->dir) { prefix_h[np] = h; prefix_n[np++] = e->plen; }
        while (np-- > 0) {
            int added;
            if (!ht_add(taken, e->path, prefix_n[np], prefix_h[np], 1, &added)) { seterr(err, errlen, "zip: out of memory"); goto done; }
            if (!added) break;
            if (++z->nfolders > VG_MAX_MEMBERS) { seterr(err, errlen, "zip: more than %u folders", VG_MAX_MEMBERS); goto done; }
        }
    }
    /* the files and links, in central directory order: a taken path gets ~2, ~3, … (the next number to try for each
     * path is kept, so a thousand copies of one name cost a thousand tries, not half a million) */
    for (uint64_t i = 0; i < z->n; ++i) {
        zent *e = &z->e[i];
        if (e->dir) continue;
        int added;
        uint64_t h = fnv(e->path, e->plen);
        if (!ht_add(taken, e->path, e->plen, h, 2, &added)) { seterr(err, errlen, "zip: out of memory"); goto done; }
        if (added) continue;
        hslot *d = ht_add(&dups, e->path, e->plen, h, 2, &added);
        if (!d) { seterr(err, errlen, "zip: out of memory"); goto done; }
        for (;;) {
            char suffix[16];
            int sl = snprintf(suffix, sizeof suffix, "~%u", d->v++);
            if (e->plen + (size_t)sl > VG_MAX_PATH) { seterr(err, errlen, "zip: a renamed duplicate's path is too long"); goto done; }
            char *p = pool_alloc(z, e->plen + (size_t)sl + 1);
            if (!p) { seterr(err, errlen, "zip: the members' paths take too much memory"); goto done; }
            memcpy(p, e->path, e->plen);
            memcpy(p + e->plen, suffix, (size_t)sl + 1);
            uint32_t pn = e->plen + (uint32_t)sl;
            if (!ht_add(taken, p, pn, fnv(p, pn), 2, &added)) { seterr(err, errlen, "zip: out of memory"); goto done; }
            if (added) { e->path = p; e->plen = pn; break; }
        }
    }
    if (z->nfolders + z->n > VG_MAX_MEMBERS) { seterr(err, errlen, "zip: more than %u members", VG_MAX_MEMBERS); goto done; }
    rc = VG_OK;
done:
    free(tmp);
    free(out);
    free(dups.t);
    if (rc != VG_OK) { free(taken->t); taken->t = NULL; }
    return rc;
}

static int cmp_stream(const void *a, const void *b)
{
    const zstream *x = a, *y = b;
    if (x->data_at != y->data_at) return x->data_at < y->data_at ? -1 : 1;
    if (x->csize != y->csize) return x->csize < y->csize ? -1 : 1;
    if (x->usize != y->usize) return x->usize < y->usize ? -1 : 1;
    return 0;
}

/* (version 4) Whether a member a key it knows decrypts: the cipher and the key on 1. Read from its first bytes only (the
 * header's check byte, and the first decrypted byte: a deflate block's type is never 3). ltime: the local header's time. */
static int find_key(cache *cc, zent *e, unsigned flags, unsigned made_by, unsigned ltime)
{
    unsigned char d[64], p[64];
    int kind = 0;
    size_t hdr = 0, n;
    if (e->method == 8 && (flags & 0x41) == 0x01) kind = VGZC_ZIPCRYPTO;
    else if (e->method == 6 && !(flags & 0x47) && (made_by & 0xff) >= 20) kind = VGZC_CRY2;
    if (!kind) return 0;
    hdr = vgzc_header(kind);
    if (e->csize <= hdr || e->usize > (e->csize - hdr) * 1032 + 258) return 0;
    n = kind == VGZC_CRY2 ? (e->csize < 64 ? (size_t)e->csize : 64) : hdr + 1;
    if (cache_read(cc, e->data_at, d, n) != VG_OK) return 0;
    for (size_t k = 0; k < NKNOWN; ++k) {
        const known_key *K = &KNOWN_KEYS[k];
        if (K->kind != kind) continue;
        vgzc_state s;
        unsigned check;
        vgzc_start(kind, K->b, K->n, e->crc, d, &s, &check);
        if (kind == VGZC_ZIPCRYPTO && check != ((flags & 8) ? (ltime >> 8) & 0xff : e->crc >> 24)) continue;
        vgzc_decrypt(kind, K->b, &s, d + hdr, p, n - hdr);
        if (((p[0] >> 1) & 3) == 3) continue;
        e->cipher = (uint8_t)kind;
        e->key = (uint8_t)k;
        return 1;
    }
    return 0;
}

static int find_in(const zstream *s, uint64_t ns, uint64_t data_at, uint64_t csize)
{
    uint64_t lo = 0, hi = ns;
    while (lo < hi) {
        uint64_t m = (lo + hi) / 2;
        if (s[m].data_at < data_at || (s[m].data_at == data_at && s[m].csize < csize)) lo = m + 1; else hi = m;
    }
    return lo < ns && s[lo].data_at == data_at && s[lo].csize == csize ? (int)lo : -1;
}
static int find_stream(const zarc *z, uint64_t data_at, uint64_t csize) { return find_in(z->s, z->ns, data_at, csize); }

static int mark_damaged(zarc *z, const vg_reader *r, char *err, size_t errlen);   /* (version 5, below) */

/* Reads the central directory and every local header, and names every member. With taken set the names' table is
 * kept for list; decode passes NULL and drops it, but runs the names all the same, so that it refuses whatever list
 * refuses. */
static int zparse(zarc *z, const vg_reader *r, htab *taken, int ver, char *err, size_t errlen)
{
    unsigned char e22[22], b[64];
    uint64_t eocd;
    memset(z, 0, sizeof *z);
    z->v3 = ver >= 3;
    z->v4 = ver >= 4;
    z->v5 = ver >= 5;
    z->size = r->size;
    if (!find_eocd(r, &eocd, e22)) { seterr(err, errlen, "zip: no end of central directory record ends the archive"); return VG_ERR; }
    uint64_t disk = rd16(e22 + 4), cddisk = rd16(e22 + 6), ndisk = rd16(e22 + 8), count = rd16(e22 + 10);
    uint64_t cd_size = rd32(e22 + 12), cd_at = rd32(e22 + 16), cd_end = eocd;
    if (eocd >= 20 && rd(r, eocd - 20, b, 20) == VG_OK && rd32(b) == 0x07064b50) {
        /* zip64: the locator names its end record; an archive with bytes before it (self-extracting) may have it
         * moved, so the record just before the locator counts too */
        if (rd32(b + 4) != 0 || rd32(b + 16) > 1) { seterr(err, errlen, "zip: archives on more than one disk are refused"); return VG_ERR; }
        uint64_t z64 = rd64(b + 8), loc = eocd - 20;
        int ok = z64 <= loc && loc - z64 >= 56 && rd(r, z64, b, 56) == VG_OK && rd32(b) == 0x06064b50;
        if (!ok && loc >= 56) { z64 = loc - 56; ok = rd(r, z64, b, 56) == VG_OK && rd32(b) == 0x06064b50; }
        if (!ok) { seterr(err, errlen, "zip: the zip64 end record is not where its locator says"); return VG_ERR; }
        disk = rd32(b + 16); cddisk = rd32(b + 20); ndisk = rd64(b + 24); count = rd64(b + 32);
        cd_size = rd64(b + 40); cd_at = rd64(b + 48); cd_end = z64;
    }
    if (disk != 0 || cddisk != 0 || ndisk != count) { seterr(err, errlen, "zip: archives on more than one disk are refused"); return VG_ERR; }
    if (cd_at > cd_end || cd_size > cd_end - cd_at) { seterr(err, errlen, "zip: the central directory does not fit before its end record"); return VG_ERR; }
    /* bytes before the archive (a self-extractor's) shift every offset; they are found as the gap after the
     * directory, unless the directory is already where it says */
    uint64_t shift = 0, gap = cd_end - (cd_at + cd_size);
    if (count && gap && !(rd(r, cd_at, b, 4) == VG_OK && rd32(b) == 0x02014b50)) {
        if (!(rd(r, cd_at + gap, b, 4) == VG_OK && rd32(b) == 0x02014b50)) { seterr(err, errlen, "zip: no central directory where the end record says"); return VG_ERR; }
        shift = gap;
    }
    if (count > VG_MAX_MEMBERS || count > cd_size / 46) { seterr(err, errlen, "zip: the end record counts more members than its directory can hold"); return VG_ERR; }

    int rc = VG_ERR;
    cache cc = { r, malloc(CACHE_N), 0, 0 };
    unsigned char *extra = malloc(65536);
    const unsigned char **raw = calloc(count ? count : 1, sizeof *raw);
    uint16_t *rawn = calloc(count ? count : 1, sizeof *rawn), *flg = calloc(count ? count : 1, sizeof *flg);
    z->e = calloc(count ? count : 1, sizeof *z->e);
    z->s = calloc(count ? count : 1, sizeof *z->s);
    if (!cc.buf || !extra || !raw || !rawn || !flg || !z->e || !z->s) { seterr(err, errlen, "zip: out of memory"); goto done; }
    z->n = count;
    uint64_t pos = cd_at + shift, end = cd_at + shift + cd_size;
    for (uint64_t i = 0; i < count; ++i) {
        zent *e = &z->e[i];
        if (end - pos < 46 || cache_read(&cc, pos, b, 46) != VG_OK || rd32(b) != 0x02014b50) {
            seterr(err, errlen, "zip: central directory entry %llu is not one", (unsigned long long)i); goto done;
        }
        uint16_t flags = rd16(b + 8), nl = rd16(b + 28), xl = rd16(b + 30), cl = rd16(b + 32);
        if ((uint64_t)46 + nl + xl + cl > end - pos) { seterr(err, errlen, "zip: central directory entry %llu runs past the directory", (unsigned long long)i); goto done; }
        e->made_by = rd16(b + 4);
        e->method = rd16(b + 10);
        e->csize = rd32(b + 20);
        e->usize = rd32(b + 24);
        e->ext = rd32(b + 38);
        e->crc = rd32(b + 16);
        e->stream = NONE;
        uint64_t local = rd32(b + 42);
        uint32_t edisk = rd16(b + 34);
        if ((flags & 0x41) || (e->method != 0 && e->method != 8)) {
            if (z->v3) e->opaque = 1;
            else if (flags & 0x41) { seterr(err, errlen, "zip: encrypted members are refused"); goto done; }
            else { seterr(err, errlen, "zip: method %u is refused (only stored and deflated are read)", e->method); goto done; }
        }
        unsigned char *nm = (unsigned char *)pool_alloc(z, nl ? nl : 1);
        if (!nm || cache_read(&cc, pos + 46, nm, nl) != VG_OK || cache_read(&cc, pos + 46 + nl, extra, xl) != VG_OK) {
            seterr(err, errlen, "zip: the central directory does not read, or its names take too much memory"); goto done;
        }
        raw[i] = nm; rawn[i] = nl; flg[i] = flags;
        /* the zip64 extra field holds, in this order, each field that is all ones in the entry */
        int need = (e->usize == 0xFFFFFFFFu) + (e->csize == 0xFFFFFFFFu) + (local == 0xFFFFFFFFu);
        if (need || edisk == 0xFFFF) {
            const unsigned char *x = NULL;
            for (uint32_t k = 0; k + 4 <= xl;) {
                uint16_t id = rd16(extra + k), sz = rd16(extra + k + 2);
                if (k + 4 + sz > xl) break;
                if (id == 1) { x = extra + k + 4; if (sz < 8 * need) x = NULL; break; }
                k += 4u + sz;
            }
            if (need && !x) { seterr(err, errlen, "zip: member %llu has no zip64 field for its sizes", (unsigned long long)i); goto done; }
            if (e->usize == 0xFFFFFFFFu) { e->usize = rd64(x); x += 8; }
            if (e->csize == 0xFFFFFFFFu) { e->csize = rd64(x); x += 8; }
            if (local == 0xFFFFFFFFu) { local = rd64(x); x += 8; }
            edisk = 0;
        }
        /* (the end record says the archive is one disk; Netscape's installer builder wrote 1, the number of that disk
         * counted from 1, as every entry's disk) */
        if (edisk > 1) { seterr(err, errlen, "zip: archives on more than one disk are refused"); goto done; }
        if (local > r->size - shift || cache_read(&cc, local + shift, b, 30) != VG_OK || rd32(b) != 0x04034b50) {
            seterr(err, errlen, "zip: member %llu has no local header where the directory says", (unsigned long long)i); goto done;
        }
        e->data_at = local + shift + 30 + rd16(b + 26) + rd16(b + 28);
        if (e->data_at > r->size || e->csize > r->size - e->data_at) {
            seterr(err, errlen, "zip: member %llu's data runs past the archive", (unsigned long long)i); goto done;
        }
        if (e->opaque && z->v4 && find_key(&cc, e, flags, e->made_by, rd16(b + 10))) e->opaque = 0;   /* (b: the local header) */
        if (e->opaque && z->v5 && (flags & 0x41)) {
            seterr(err, errlen, "zip: member %llu is encrypted with a key this plugin does not know: refused", (unsigned long long)i); goto done;
        }
        if (e->opaque && z->v5) {
            /* (version 5, USER 2026-12-28: "refuse, set up the plugin") a method no version reads is a plugin gap */
            seterr(err, errlen, "zip: member %llu (\"%.*s\") uses compression method %u, which ZIP does not read (a plugin gap): refused",
                   (unsigned long long)i, nl > 200 ? 200 : (int)nl, (const char *)nm, e->method);
            goto done;
        }
        if (!e->opaque && e->method == 0 && e->csize != e->usize) { seterr(err, errlen, "zip: stored member %llu has two different sizes", (unsigned long long)i); goto done; }
        if (!e->opaque && e->method == 8 && e->usize > e->csize * 1032 + 258) {
            seterr(err, errlen, "zip: member %llu declares more bytes than deflate can make from its data", (unsigned long long)i); goto done;
        }
        unsigned host = e->made_by >> 8, mode = (e->ext >> 16) & 0170000;
        int slash = nl && (nm[nl - 1] == '/' || nm[nl - 1] == '\\');
        e->dir = !e->opaque && !e->cipher && e->usize == 0 && (slash || (host == 3 && mode == 0040000));
        e->unixlink = !e->opaque && !e->cipher && !e->dir && host == 3 && mode == 0120000;
        if ((e->method == 8 || e->cipher) && !e->opaque) {
            zstream *s = &z->s[z->ns++];
            s->data_at = e->data_at; s->csize = e->csize; s->usize = e->usize;
            s->cipher = e->cipher; s->key = e->key; s->seed = e->cipher == VGZC_CRY2 ? e->crc : 0;
            s->crc = e->crc;
        }
        pos += 46u + nl + xl + cl;
    }
    /* the deflate streams in archive order: one range named twice is one stream, ranges that overlap are refused */
    qsort(z->s, z->ns, sizeof *z->s, cmp_stream);
    uint64_t k = 0;
    for (uint64_t i = 0; i < z->ns; ++i) {
        if (k && z->s[i].data_at == z->s[k - 1].data_at && z->s[i].csize == z->s[k - 1].csize) {
            if (z->s[i].usize != z->s[k - 1].usize) { seterr(err, errlen, "zip: two members share a stream but not its size"); goto done; }
            if (z->s[i].cipher != z->s[k - 1].cipher || z->s[i].key != z->s[k - 1].key || z->s[i].seed != z->s[k - 1].seed) {
                seterr(err, errlen, "zip: two members share a stream but not its key"); goto done;
            }
            if (z->v5 && z->s[i].crc != z->s[k - 1].crc) { seterr(err, errlen, "zip: two members share a stream but not its CRC-32"); goto done; }
            continue;
        }
        if (k && z->s[i].data_at < z->s[k - 1].data_at + z->s[k - 1].csize) { seterr(err, errlen, "zip: deflated members overlap"); goto done; }
        z->s[k++] = z->s[i];
    }
    z->ns = k;
    if (z->v5) {
        /* (version 5) the damaged streams: found by inflating each once, then set apart as ranges kept as shipped */
        if (mark_damaged(z, r, err, errlen) != VG_OK) goto done;
        z->d = calloc(z->ns ? z->ns : 1, sizeof *z->d);
        if (!z->d) { seterr(err, errlen, "zip: out of memory"); goto done; }
        uint64_t kept = 0;
        for (uint64_t i = 0; i < z->ns; ++i) {
            if (z->s[i].damaged) z->d[z->nd++] = z->s[i];
            else if (!z->s[i].empty) z->s[kept++] = z->s[i];   /* (an empty one is no stream: nothing to make) */
        }
        z->ns = kept;
    }
    uint64_t csz = z->size;
    for (uint64_t i = 0; i < z->ns; ++i) {
        zstream *s = &z->s[i];
        s->content_at = s->data_at - z->size + csz;   /* (csz - size) is how much longer the content is by now */
        csz = csz - s->csize;
        if (s->usize > UINT64_MAX / 2 - csz) { seterr(err, errlen, "zip: the content would be too large"); goto done; }
        csz += s->usize;
    }
    z->content_size = csz;
    /* (version 5) a damaged range's place in the content: moved by what the streams before it changed */
    for (uint64_t i = 0, j = 0, shrink = 0; i < z->nd; ++i) {
        while (j < z->ns && z->s[j].data_at < z->d[i].data_at) { shrink += z->s[j].csize; shrink -= z->s[j].usize; ++j; }
        z->d[i].content_at = z->d[i].data_at - shrink;   /* (unsigned: shrink may wrap, the sum is right) */
    }
    for (uint64_t i = 0; i < z->n; ++i) {
        zent *e = &z->e[i];
        if (!((e->method == 8 || e->cipher) && !e->opaque)) continue;
        int si = find_stream(z, e->data_at, e->csize);
        if (si < 0 && z->v5) si = find_in(z->d, z->nd, e->data_at, e->csize);
        if (si >= 0 && z->v5 && find_stream(z, e->data_at, e->csize) < 0) {
            /* (version 5) a damaged member: a file of its compressed bytes, never a folder or a link */
            e->damaged = 1;
            e->dir = 0;
            e->unixlink = 0;
        } else if (si < 0 && z->v5) {
            /* (version 5) an empty member: no compressed bytes, stating 0 bytes and CRC-32 0 (mark_damaged): listed by its
             * own name, an empty file (or the folder its name makes it), with no stream */
            e->empty = 1;
            e->stream = NONE;
            continue;
        }
        e->stream = (uint32_t)si;
    }
    {
        htab own = { 0 }, *t = taken ? taken : &own;
        if (name_all(z, raw, rawn, flg, t, err, errlen) != VG_OK) goto done;
        if (!taken) free(own.t);
    }
    rc = VG_OK;
done:
    free(cc.buf);
    free(extra);
    free(raw);
    free(rawn);
    free(flg);
    if (rc != VG_OK) zfree(z);
    return rc;
}

/* ---- recognise and list ------------------------------------------------------------------------------------------- */

/* Whether the archive's structure reads as zip's: an end record (and its zip64 records), a central directory that fits
 * before it, and its first entry a central directory entry whose local header is one too (where the end record says,
 * or past a self-extractor's bytes). An archive of no entries is one only when it is nothing but its end record and
 * comment (a file that merely ends in an empty end record, as FTEQCC's progs.dat files do, is not). */
static int zip_recognise(const vg_reader *c)
{
    uint64_t eocd;
    unsigned char e22[22], b[64];
    if (!find_eocd(c, &eocd, e22)) return 0;
    uint64_t count = rd16(e22 + 10), cd_size = rd32(e22 + 12), cd_at = rd32(e22 + 16), cd_end = eocd;
    if (eocd >= 20 && rd(c, eocd - 20, b, 20) == VG_OK && rd32(b) == 0x07064b50) {
        uint64_t z64 = rd64(b + 8), loc = eocd - 20;
        int ok = z64 <= loc && loc - z64 >= 56 && rd(c, z64, b, 56) == VG_OK && rd32(b) == 0x06064b50;
        if (!ok && loc >= 56) { z64 = loc - 56; ok = rd(c, z64, b, 56) == VG_OK && rd32(b) == 0x06064b50; }
        if (!ok) return 0;
        count = rd64(b + 32); cd_size = rd64(b + 40); cd_at = rd64(b + 48); cd_end = z64;
    }
    if (count == 0) return eocd == 0;
    if (cd_at > cd_end || cd_size > cd_end - cd_at || cd_size < 46) return 0;
    uint64_t shift = 0;
    if (!(rd(c, cd_at, b, 46) == VG_OK && rd32(b) == 0x02014b50)) {
        shift = cd_end - (cd_at + cd_size);
        if (!shift || rd(c, cd_at + shift, b, 46) != VG_OK || rd32(b) != 0x02014b50) return 0;
    }
    uint64_t local = rd32(b + 42);
    unsigned char l4[4];
    if (local != 0xFFFFFFFFu && (local > c->size - shift || rd(c, local + shift, l4, 4) != VG_OK || rd32(l4) != 0x04034b50)) return 0;
    return 1;
}

typedef struct item { const char *p; uint32_t n, ent; } item;   /* ent: NONE for a folder */

static int cmp_item(const void *a, const void *b)
{
    const item *x = a, *y = b;
    uint32_t n = x->n < y->n ? x->n : y->n;
    int c = memcmp(x->p, y->p, n);
    if (c) return c;
    return x->n < y->n ? -1 : x->n > y->n;
}

typedef struct membuf { unsigned char *p; size_t n, cap; } membuf;
static int membuf_write(void *ctx, const void *b, size_t n)
{
    membuf *m = ctx;
    if (n > m->cap - m->n) return VG_ERR;
    memcpy(m->p + m->n, b, n);
    m->n += n;
    return VG_OK;
}

/* a link's target, or 0 when the link is to be listed as a file */
static int link_target(const vg_reader *r, const zent *e, char *t, char *err, size_t errlen, int *bad)
{
    *bad = 0;
    if (e->usize == 0 || e->usize > VG_MAX_PATH) return 0;
    membuf m = { (unsigned char *)t, 0, (size_t)e->usize };
    if (e->method == 0) {
        if (rd(r, e->data_at, t, (size_t)e->usize) != VG_OK) { *bad = 1; seterr(err, errlen, "zip: a link's target does not read"); return 0; }
        m.n = (size_t)e->usize;
    } else {
        vg_writer w = { &m, membuf_write };
        vgd_decode_args a = { r, e->data_at, e->csize, e->usize, NULL, 0, &w, NULL, 0, NULL, NULL, NULL, NULL, NULL };
        vgd_decode_result res;
        if (vgd_decode(&a, &res, err, errlen) != VG_OK) { *bad = 1; return 0; }
        if (res.produced != e->usize) { *bad = 1; seterr(err, errlen, "zip: a link's data is not its declared size"); return 0; }
    }
    t[m.n] = 0;
    if (t[0] == '/' || !utf8_valid((unsigned char *)t, m.n)) return 0;
    for (size_t i = 0; i < m.n; ++i) if ((unsigned char)t[i] < 0x20 || t[i] == 0x7F || t[i] == '\\') return 0;
    return 1;
}

static int zip_list_v(const vg_reader *c, vg_member_fn fn, void *user, int ver, char *err, size_t errlen)
{
    zarc z;
    htab taken = { 0 };
    if (zparse(&z, c, &taken, ver, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    char *pbuf = malloc(VG_MAX_PATH + 1), *tbuf = malloc(VG_MAX_PATH + 1);
    uint64_t ni = 0, cap = z.nfolders + z.n;
    item *it = calloc(cap ? cap : 1, sizeof *it);
    if (!pbuf || !tbuf || !it) { seterr(err, errlen, "zip: out of memory"); goto done; }
    for (size_t i = 0; i < taken.cap; ++i)
        if (taken.t[i].p && taken.t[i].v == 1) { it[ni].p = taken.t[i].p; it[ni].n = taken.t[i].n; it[ni++].ent = NONE; }
    for (uint64_t i = 0; i < z.n; ++i)
        if (!z.e[i].dir) { it[ni].p = z.e[i].path; it[ni].n = z.e[i].plen; it[ni++].ent = (uint32_t)i; }
    qsort(it, ni, sizeof *it, cmp_item);
    for (uint64_t i = 0; i < ni; ++i) {
        vg_member m;
        vg_extent x;
        memset(&m, 0, sizeof m);
        memcpy(pbuf, it[i].p, it[i].n);
        pbuf[it[i].n] = 0;
        m.path = pbuf;
        if (it[i].ent == NONE) {
            m.kind = VG_DIR;
        } else {
            const zent *e = &z.e[it[i].ent];
            int bad = 0;
            if (e->unixlink && link_target(c, e, tbuf, err, errlen, &bad)) {
                m.kind = VG_LINK;
                m.link = tbuf;
            } else if (bad) {
                goto done;
            } else {
                m.kind = VG_FILE;
                m.size = e->usize;
                if (e->opaque) { m.size = e->csize; m.where = VG_IN_CONTAINER; x.at = e->data_at; }   /* as stored */
                else if (e->damaged) { m.size = e->csize; m.where = VG_IN_CONTENT; x.at = z.d[e->stream].content_at; }   /* as shipped */
                else if (e->empty) { m.size = 0; m.where = VG_IN_CONTENT; x.at = 0; }   /* (no extents) */
                else if (e->method == 8 || e->cipher) { m.where = VG_IN_CONTENT; x.at = z.s[e->stream].content_at; }
                else { m.where = VG_IN_CONTAINER; x.at = e->data_at; }
                x.n = m.size;
                if (x.n) { m.nextents = 1; m.extents = &x; }
            }
        }
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "zip: listing stopped by its caller"); goto done; }
    }
    rc = VG_OK;
done:
    free(pbuf);
    free(tbuf);
    free(it);
    free(taken.t);
    zfree(&z);
    return rc;
}

static int zip_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return zip_list_v(c, fn, user, 0, err, errlen);
}

static int zip3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return zip_list_v(c, fn, user, 3, err, errlen);
}

static int zip4_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return zip_list_v(c, fn, user, 4, err, errlen);
}

static int zip5_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return zip_list_v(c, fn, user, 5, err, errlen);
}

static int zip6_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return zip_list_v(c, fn, user, 6, err, errlen);
}

/* ---- the index ---------------------------------------------------------------------------------------------------- */

#define TRAILER 48
#define STREAM_REC 64
#define CP_REC 40
static const unsigned char MAGIC[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', 'C', '1' };

typedef struct zindex {
    uint64_t container_size, content_size, ns, ncp, index_at;
    zstream *s;
    vgd_checkpoint *cp;
} zindex;

static size_t put_index(unsigned char *o, const zstream *s, uint64_t ns, const vgd_checkpoint *cp, uint64_t ncp,
                        uint64_t container_size, uint64_t content_size, uint64_t index_at)
{
    unsigned char *p = o;
    for (uint64_t i = 0; i < ns; ++i, p += STREAM_REC) {
        wr64(p, s[i].data_at); wr64(p + 8, s[i].csize); wr64(p + 16, s[i].content_at); wr64(p + 24, s[i].usize);
        wr64(p + 32, s[i].used); wr64(p + 40, s[i].tail_at); wr64(p + 48, s[i].cp_first); wr64(p + 56, s[i].cp_count);
    }
    for (uint64_t i = 0; i < ncp; ++i, p += CP_REC) {
        wr64(p, cp[i].obit); wr64(p + 8, cp[i].cpos); wr64(p + 16, cp[i].rbit); wr64(p + 24, cp[i].hbit);
        memset(p + 32, 0, 8);
        p[32] = cp[i].mode; p[33] = cp[i].final; p[34] = cp[i].partial;
    }
    memcpy(p, MAGIC, 8);
    wr64(p + 8, container_size); wr64(p + 16, content_size); wr64(p + 24, ns); wr64(p + 32, ncp); wr64(p + 40, index_at);
    return (size_t)(p + TRAILER - o);
}

static int read_trailer(const vg_reader *record, zindex *x, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    memset(x, 0, sizeof *x);
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "zip: the record is not a ZIP 1 record"); return VG_ERR;
    }
    x->container_size = rd64(t + 8); x->content_size = rd64(t + 16); x->ns = rd64(t + 24); x->ncp = rd64(t + 32); x->index_at = rd64(t + 40);
    uint64_t room = record->size - TRAILER;
    if (x->index_at > room || x->ns > (room - x->index_at) / STREAM_REC ||
        x->ncp > (room - x->index_at - x->ns * STREAM_REC) / CP_REC ||
        x->index_at + x->ns * STREAM_REC + x->ncp * CP_REC != room) {
        seterr(err, errlen, "zip: the record's index does not fit it"); return VG_ERR;
    }
    /* decode makes a checkpoint at most every 1016 bytes of compressed data (1 MiB of content at deflate's 1032:1),
     * plus one per stream, so a record claiming more is not one; this also bounds what loading it allocates */
    if (x->ns > x->container_size / 2 + 1 || x->ncp > x->container_size / 512 + x->ns) {
        seterr(err, errlen, "zip: the record's index has more entries than its archive can"); return VG_ERR;
    }
    return VG_OK;
}

/* the index, every number in it checked against the others and against the sizes, so that an encoder over it reads
 * only inside the content and the record */
static int load_index(const vg_reader *record, uint64_t content_size, zindex *x, char *err, size_t errlen)
{
    if (read_trailer(record, x, err, errlen) != VG_OK) return VG_ERR;
    if (x->content_size != content_size) { seterr(err, errlen, "zip: the content is not the size its record says"); return VG_ERR; }
    size_t bytes = (size_t)(x->ns * STREAM_REC + x->ncp * CP_REC);
    unsigned char *b = malloc(bytes ? bytes : 1);
    x->s = calloc(x->ns ? x->ns : 1, sizeof *x->s);
    x->cp = calloc(x->ncp ? x->ncp : 1, sizeof *x->cp);
    if (!b || !x->s || !x->cp) { free(b); seterr(err, errlen, "zip: out of memory"); return VG_ERR; }
    if (rd(record, x->index_at, b, bytes) != VG_OK) { free(b); seterr(err, errlen, "zip: the record does not read"); return VG_ERR; }
    const unsigned char *p = b;
    for (uint64_t i = 0; i < x->ns; ++i, p += STREAM_REC) {
        zstream *s = &x->s[i];
        s->data_at = rd64(p); s->csize = rd64(p + 8); s->content_at = rd64(p + 16); s->usize = rd64(p + 24);
        s->used = rd64(p + 32); s->tail_at = rd64(p + 40); s->cp_first = rd64(p + 48); s->cp_count = rd64(p + 56);
    }
    for (uint64_t i = 0; i < x->ncp; ++i, p += CP_REC) {
        vgd_checkpoint *c = &x->cp[i];
        c->obit = rd64(p); c->cpos = rd64(p + 8); c->rbit = rd64(p + 16); c->hbit = rd64(p + 24);
        c->mode = p[32]; c->final = p[33]; c->partial = p[34];
    }
    free(b);
    uint64_t data_end = 0, content_end = 0, cps = 0;
    for (uint64_t i = 0; i < x->ns; ++i) {
        const zstream *s = &x->s[i];
        if (s->data_at < data_end || s->data_at > x->container_size || s->csize > x->container_size - s->data_at ||
            s->data_at - data_end > x->content_size - content_end || s->content_at != content_end + (s->data_at - data_end) ||
            s->usize > x->content_size - s->content_at || s->used == 0 || s->used > s->csize ||
            s->tail_at > x->index_at || s->csize - s->used > x->index_at - s->tail_at ||
            s->cp_first != cps || s->cp_count == 0 || s->cp_count > x->ncp - cps)
            goto bad;
        for (uint64_t j = 0; j < s->cp_count; ++j) {
            const vgd_checkpoint *c = &x->cp[cps + j], *prev = j ? c - 1 : NULL;
            if (c->mode > VGD_IN_DYNAMIC || c->final > 1 || (c->partial >> (c->obit & 7)) != 0 || c->obit / 8 >= s->used ||
                c->cpos > s->usize || c->rbit / 8 >= x->index_at || (c->mode == VGD_IN_DYNAMIC && c->hbit >= c->rbit) ||
                (!prev && (c->obit || c->cpos || c->mode != VGD_AT_BLOCK)) ||
                (prev && (c->obit <= prev->obit || c->cpos < prev->cpos || c->rbit <= prev->rbit)))
                goto bad;
        }
        cps += s->cp_count;
        data_end = s->data_at + s->csize;
        content_end = s->content_at + s->usize;
    }
    if (cps != x->ncp || x->container_size - data_end != x->content_size - content_end) goto bad;
    return VG_OK;
bad:
    seterr(err, errlen, "zip: the record's index is not consistent");
    return VG_ERR;
}

static void free_index(zindex *x) { free(x->s); free(x->cp); x->s = NULL; x->cp = NULL; }

/* ---- decode ------------------------------------------------------------------------------------------------------- */

/* the bytes [at, at + n) of a record held in memory (decode's index); bytes before them read as zero */
typedef struct memspan { const unsigned char *p; uint64_t at; size_t n; } memspan;
static int memspan_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const memspan *m = ctx;
    memset(buf, 0, n);
    if (at + n <= m->at || at >= m->at + m->n) return VG_OK;
    uint64_t lo = at > m->at ? at : m->at, hi = at + n < m->at + m->n ? at + n : m->at + m->n;
    memcpy((unsigned char *)buf + (lo - at), m->p + (lo - m->at), (size_t)(hi - lo));
    return VG_OK;
}

typedef struct cplist { vgd_checkpoint *p; uint64_t n, cap; } cplist;
static int cp_push(void *user, const vgd_checkpoint *cp)
{
    cplist *l = user;
    if (l->n == l->cap) {
        uint64_t cap = l->cap ? l->cap * 2 : 256;
        vgd_checkpoint *q = realloc(l->p, (size_t)cap * sizeof *q);
        if (!q) return VG_ERR;
        l->p = q;
        l->cap = cap;
    }
    l->p[l->n++] = *cp;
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

/* a writer that counts what passes through it, so decode can check it wrote exactly what its index says */
typedef struct counted { vg_writer *w; uint64_t n; } counted;
static int counted_write(void *ctx, const void *b, size_t n)
{
    counted *c = ctx;
    if (c->w->write(c->w->ctx, b, n) != VG_OK) return VG_ERR;
    c->n += n;
    return VG_OK;
}

static int zip_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    zarc z;
    if (zparse(&z, c, NULL, 0, err, errlen) != VG_OK) return VG_ERR;
    counted cc = { content_out, 0 }, rc_ = { record_out, 0 };
    vg_writer content_w = { &cc, counted_write }, record_w = { &rc_, counted_write };
    vg_writer *content = &content_w, *record = &record_w;
    int rc = VG_ERR;
    cplist cps = { 0 };
    size_t bufn = 1u << 20;
    unsigned char *buf = malloc(bufn), *ix = NULL;
    zindex back = { 0 };
    if (!buf) { seterr(err, errlen, "zip: out of memory"); goto done; }
    uint64_t pos = 0, rec_at = 0;
    for (uint64_t i = 0; i < z.ns; ++i) {
        zstream *s = &z.s[i];
        if (copy_range(c, pos, s->data_at - pos, content, buf, bufn) != VG_OK) { seterr(err, errlen, "zip: the content cannot be written"); goto done; }
        s->cp_first = cps.n;
        vgd_decode_args a = { c, s->data_at, s->csize, s->usize, NULL, 0, content, record, rec_at, cp_push, &cps, NULL, NULL, NULL };
        vgd_decode_result res;
        char why[256];
        if (vgd_decode(&a, &res, why, sizeof why) != VG_OK) {
            seterr(err, errlen, "zip: the stream at byte %llu: %s", (unsigned long long)s->data_at, why); goto done;
        }
        if (res.produced != s->usize) {
            seterr(err, errlen, "zip: the stream at byte %llu inflates to %llu bytes, its header says %llu",
                   (unsigned long long)s->data_at, (unsigned long long)res.produced, (unsigned long long)s->usize);
            goto done;
        }
        s->used = res.used;
        s->cp_count = cps.n - s->cp_first;
        s->tail_at = res.record_end;
        if (copy_range(c, s->data_at + s->used, s->csize - s->used, record, buf, bufn) != VG_OK) {
            seterr(err, errlen, "zip: the record cannot be written"); goto done;
        }
        rec_at = res.record_end + (s->csize - s->used);
        pos = s->data_at + s->csize;
    }
    if (copy_range(c, pos, z.size - pos, content, buf, bufn) != VG_OK) { seterr(err, errlen, "zip: the content cannot be written"); goto done; }
    size_t ixn = (size_t)(z.ns * STREAM_REC + cps.n * CP_REC + TRAILER);
    ix = malloc(ixn);
    if (!ix) { seterr(err, errlen, "zip: out of memory"); goto done; }
    put_index(ix, z.s, z.ns, cps.p, cps.n, z.size, z.content_size, rec_at);
    if (record->write(record->ctx, ix, ixn) != VG_OK) { seterr(err, errlen, "zip: the record cannot be written"); goto done; }
    /* The streams were each checked as they were made; what is left is the index an encoder will read: it is read back
     * here the way encoder_open reads it, and must say exactly what was written. */
    {
        memspan ms = { ix, rec_at, ixn };
        vg_reader back_r = { &ms, rec_at + ixn, memspan_read };
        if (load_index(&back_r, z.content_size, &back, err, errlen) != VG_OK) goto done;
        unsigned char *again = malloc(ixn);
        int same = again && put_index(again, back.s, back.ns, back.cp, back.ncp, back.container_size, back.content_size,
                                      back.index_at) == ixn && memcmp(again, ix, ixn) == 0;
        free(again);
        if (!same) { seterr(err, errlen, "zip: the record's index does not read back as written"); goto done; }
    }
    if (cc.n != z.content_size || rc_.n != rec_at + ixn) { seterr(err, errlen, "zip: decode wrote other sizes than its index says"); goto done; }
    rc = VG_OK;
done:
    free(buf);
    free(ix);
    free(cps.p);
    free_index(&back);
    zfree(&z);
    return rc;
}

/* ---- encode ------------------------------------------------------------------------------------------------------- */

static uint64_t zip_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    zindex x;
    if (read_trailer(record, &x, err, errlen) != VG_OK) return UINT64_MAX;
    if (x.content_size != content->size) { seterr(err, errlen, "zip: the content is not the size its record says"); return UINT64_MAX; }
    return x.container_size;
}

typedef struct zenc {
    zindex x;
    const vg_reader *content, *record;
    vgd_cursor *cur;
    uint64_t cur_stream;       /* the stream the cursor is in, or UINT64_MAX */
} zenc;

static void zip_encoder_close(void *h)
{
    zenc *e = h;
    if (!e) return;
    free_index(&e->x);
    vgd_cursor_free(e->cur);
    free(e);
}

static void *zip_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    zenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "zip: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->cur_stream = UINT64_MAX;
    if (load_index(record, content->size, &e->x, err, errlen) != VG_OK) { zip_encoder_close(e); return NULL; }
    e->cur = vgd_cursor_new();
    if (!e->cur) { zip_encoder_close(e); seterr(err, errlen, "zip: out of memory"); return NULL; }
    return e;
}

static int zip_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    zenc *e = h;
    const zindex *x = &e->x;
    unsigned char *o = buf;
    if (at > x->container_size || n > x->container_size - at) { seterr(err, errlen, "zip: read past the archive's end"); return VG_ERR; }
    while (n) {
        /* the first stream that ends after `at` */
        uint64_t lo = 0, hi = x->ns;
        while (lo < hi) {
            uint64_t m = (lo + hi) / 2;
            if (x->s[m].data_at + x->s[m].csize <= at) lo = m + 1; else hi = m;
        }
        const zstream *s = lo < x->ns ? &x->s[lo] : NULL;
        size_t k;
        if (!s || at < s->data_at) {
            /* bytes kept as they are: the content has them, moved by what the streams before them changed */
            uint64_t end = s ? s->data_at : x->container_size, cat = at;
            if (lo) cat = at - (x->s[lo - 1].data_at + x->s[lo - 1].csize) + (x->s[lo - 1].content_at + x->s[lo - 1].usize);
            k = end - at < n ? (size_t)(end - at) : n;
            if (rd(e->content, cat, o, k) != VG_OK) { seterr(err, errlen, "zip: the content does not read"); return VG_ERR; }
        } else {
            uint64_t off = at - s->data_at;
            if (off >= s->used) {
                /* the bytes a member's compressed size holds after its stream: kept in the record */
                k = s->csize - off < n ? (size_t)(s->csize - off) : n;
                if (rd(e->record, s->tail_at + (off - s->used), o, k) != VG_OK) { seterr(err, errlen, "zip: the record does not read"); return VG_ERR; }
            } else {
                /* the last checkpoint whose first byte is at or before off */
                const vgd_checkpoint *cp = x->cp + s->cp_first;
                uint64_t a = 0, b = s->cp_count;
                while (b - a > 1) {
                    uint64_t m = (a + b) / 2;
                    if (cp[m].obit / 8 <= off) a = m; else b = m;
                }
                uint64_t from = vgd_cursor_from(e->cur);
                if (e->cur_stream != lo || from > off || from < cp[a].obit / 8) {
                    e->cur_stream = UINT64_MAX;
                    if (vgd_cursor_seek(e->cur, e->content, s->content_at, s->usize, e->record, x->index_at, s->used, &cp[a],
                                        err, errlen) != VG_OK)
                        return VG_ERR;
                    e->cur_stream = lo;
                }
                k = s->used - off < n ? (size_t)(s->used - off) : n;
                if (vgd_cursor_read(e->cur, off, o, k, err, errlen) != VG_OK) { e->cur_stream = UINT64_MAX; return VG_ERR; }
            }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t zip_record_kept(const vg_reader *record);
static uint64_t zip2_record_kept(const vg_reader *record);
static uint64_t zip4_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_zip = {
    VG_PLUGIN_ABI, "ZIP", 1,
    "PKZIP archive, stored and deflated members; deflate kept as its tokens, rebuilt bit for bit",
    zip_recognise, zip_list, zip_decode, zip_encoded_size, zip_encoder_open, zip_encode, zip_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip_record_kept
};

/* ==== version 2 ===================================================================================================== *
 *
 * ZIP 2 lists archives exactly as version 1 does (the same code), and keeps every deflate stream as a UNIT (deflate.h):
 * the zlib family's setting when zlib's deflate makes the stream again from its content (zfamily.h), its tokens
 * otherwise, each followed by its tail (the bytes its member's compressed size holds after the stream). Version 1 stays
 * as it is beside it, so every record it made keeps reading.
 *
 * The RECORD is the units one after the other, in archive order; then the INDEX, all varints: the number of streams;
 * then per stream the gap before it (from the previous stream's end, or the archive's start), its compressed size, its
 * inflated size, its tail's size, its unit's size in the record and how many checkpoints it has (a token unit's, from
 * deflate.h; a family unit has none), each checkpoint as the difference from the one before it in its stream (the
 * first from the stream's start, so all zero): output bits, content bytes, record bits, how far back its dynamic
 * block's header begins (0 outside one), then a byte of its mode and final flag and a byte of its partial bits; then a
 * 40-byte trailer: "VGZIPRC2", the archive's size, the content's size, where the index begins and how long it is. */

#define TRAILER2 40
static const unsigned char MAGIC2[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', 'C', '2' };
static const unsigned char MAGIC3[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', 'C', '3' };
static const unsigned char MAGIC4[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', 'C', '4' };
static const unsigned char MAGIC5[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', 'C', '5' };
static const unsigned char MAGIC6[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', 'C', '6' };
static const unsigned char MAGIC8[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', 'C', '8' };   /* (arc-deflatezoo: ZIP/8) */
static const unsigned char MAGIC9[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', 'C', '9' };   /* (arc-deflatezoo: ZIP/9) */
static const unsigned char MAGIC10[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', '1', '0' };  /* (arc-oldzip: ZIP/10) */
static const unsigned char MAGIC11[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', '1', '1' };  /* (arc-zipmakers: ZIP/11) */
static const unsigned char MAGIC12[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', '1', '2' };  /* (arc-zipmakers2: ZIP/12) */
static const unsigned char MAGIC13[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', '1', '3' };  /* (arc-winrarzip: ZIP/13) */
static const unsigned char MAGIC14[8] = { 'V', 'G', 'Z', 'I', 'P', 'R', '1', '4' };  /* (arc-zipgame: ZIP/14) */
/* (arc-zipgame) what ZIP 14 adds to ZIP 13, in one place: PKZIP 2.50 for Win32's deflate, normal setting, one block (unit
 * kind 15) */
#define ZIP14_ZIPGAME (VGU_X_PK25)
/* (arc-winrarzip) what ZIP 13 adds, in one place for the merge with arc-zipgame's ZIP13_ZIPGAME: the encoders (DotNetZip's
 * segments, Info-ZIP's far lazy rule) and the zlib family's engines 4 and 5 */
#define ZIP13_WINRARZIP (VGU_X_SEGZ | VGU_X_IZFAR)
#define ZIP13_WINRARZIP_FAMILY (VGZ_ZLIB11 | VGZ_ZLIB11T)
#define CIPHER_STEP (64u << 10)   /* (version 4) a cipher's state kept every this many encrypted bytes (whole blocks) */
#define MAX_KEYS 255u

typedef struct z2s {
    uint64_t data_at, csize, content_at, usize, tail, rec_at, rec_n, cp_first, cp_count;
    uint32_t cipher;           /* (version 4) 0, or 1 + its key's place in the record's keys */
    uint32_t seed;
    uint64_t hdr, cs_first;    /* its cipher's header bytes; its first kept state in the index's states */
} z2s;
typedef struct zkey { int kind; size_t n; const unsigned char *b; } zkey;
typedef struct z2index {
    uint64_t container_size, content_size, ns, ncp, index_at, index_n;
    int v3;                    /* a ZIP 3 or 4 record: a stream whose tail is its whole range is RAW (its bytes the record's) */
    int v4;                    /* a ZIP 4 (or ZIP 5) record: keys, and streams encrypted with them */
    int v5;                    /* a ZIP 5 (or ZIP 6) record: no checkpoints, no RAW stream, the damaged ranges after the streams */
    int v6;                    /* a ZIP 6 (or ZIP 8) record: its units may also be 7-Zip's (kind 5) */
    int v8;                    /* a ZIP 8 record: and Go's (kind 6) and Info-ZIP's (kind 7) */
    int v9;                    /* a ZIP 9 record: and family units of engine 3 (Microsoft's deflate) */
    int v10;                   /* (arc-oldzip) a ZIP 10 (or ZIP 11) record: and Info-ZIP units of body version 2 (WinZip's), carried */
    int v11;                   /* (arc-zipmakers) a ZIP 11 record: and miniz's units (kind 9) */
    int v12;                   /* (arc-zipmakers2) a ZIP 12 record: and Cloudflare's zlib units (kind 10) */
    int v14;                   /* (arc-zipgame) a ZIP 14 record: PKZIP 2.50's units (kind 15) besides ZIP 13's */
    int v13;                   /* a ZIP 13 record: (arc-winrarzip) family units of engines 4 and 5 (zlib 1.1's ports), segments units (kind 11) and Info-ZIP units of body version 3; (arc-zipgame) Far Cry's packer's units (kind 12) and Info-ZIP's with its own distance limit (kind 13) */
    z2s *s;
    vgd_checkpoint *cp;
    uint32_t nkeys;
    zkey *keys;
    unsigned char *keybytes;   /* the keys' bytes (owned) */
    vgzc_state *cs;            /* every encrypted stream's kept states, in stream order */
    uint64_t ncs;
    uint64_t *dmg;             /* (ZIP 5) the damaged ranges: data_at and csize, two numbers each, in archive order */
    uint64_t nd;
} z2index;

/* (version 4) how many states an encrypted stream of `payload` bytes after its header keeps (at 64 KiB, 128 KiB, …) */
static uint64_t cipher_states(uint64_t payload) { return payload ? (payload - 1) / CIPHER_STEP : 0; }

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
static void vb_u8(vbuf *b, unsigned v) { unsigned char c = (unsigned char)v; vb_put(b, &c, 1); }
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    vb_put(b, t, n);
}

/* the index of x's streams, checkpoints and (v4) keys and states; ver 2, 3 or 4 */
static void put_index2(vbuf *b, const z2index *x, int ver)
{
    size_t start = b->n;
    if (ver >= 4) {
        vb_v(b, x->nkeys);
        for (uint32_t k = 0; k < x->nkeys; ++k) { vb_v(b, (uint64_t)x->keys[k].kind); vb_v(b, x->keys[k].n); vb_put(b, x->keys[k].b, x->keys[k].n); }
    }
    vb_v(b, x->ns);
    uint64_t data_end = 0;
    for (uint64_t i = 0; i < x->ns; ++i) {
        const z2s *s = &x->s[i];
        vb_v(b, s->data_at - data_end); vb_v(b, s->csize); vb_v(b, s->usize); vb_v(b, s->tail);
        vb_v(b, s->rec_n);
        if (ver < 5) vb_v(b, s->cp_count);
        if (ver >= 4) {
            vb_v(b, s->cipher);
            if (s->cipher) vb_v(b, s->seed);
        }
        vgd_checkpoint prev = { 0, 0, (s->rec_at + 1) * 8, 0, 0, 0, 0 };
        for (uint64_t k = 0; k < s->cp_count; ++k) {
            const vgd_checkpoint *c = &x->cp[s->cp_first + k];
            vb_v(b, c->obit - prev.obit); vb_v(b, c->cpos - prev.cpos); vb_v(b, c->rbit - prev.rbit);
            vb_v(b, c->mode == VGD_IN_DYNAMIC ? c->rbit - c->hbit : 0);
            vb_u8(b, (unsigned)(c->mode | c->final << 2)); vb_u8(b, c->partial);
            prev = *c;
        }
        if (ver >= 4 && s->cipher) {
            int kind = x->keys[s->cipher - 1].kind;
            unsigned char st[12];
            for (uint64_t k = 0; k < cipher_states(s->csize - s->hdr); ++k) {
                vgzc_state_put(kind, &x->cs[s->cs_first + k], st);
                vb_put(b, st, vgzc_state_bytes(kind));
            }
        }
        data_end = s->data_at + s->csize;
    }
    if (ver >= 5) {
        uint64_t d_end = 0;
        vb_v(b, x->nd);
        for (uint64_t i = 0; i < x->nd; ++i) {
            vb_v(b, x->dmg[2 * i] - d_end); vb_v(b, x->dmg[2 * i + 1]);
            d_end = x->dmg[2 * i] + x->dmg[2 * i + 1];
        }
    }
    unsigned char t[TRAILER2];
    memcpy(t, ver >= 14 ? MAGIC14 : ver >= 13 ? MAGIC13 : ver >= 12 ? MAGIC12 : ver >= 11 ? MAGIC11 : ver >= 10 ? MAGIC10 : ver >= 9 ? MAGIC9 : ver >= 8 ? MAGIC8 : ver >= 6 ? MAGIC6 : ver >= 5 ? MAGIC5 : ver >= 4 ? MAGIC4 : ver == 3 ? MAGIC3 : MAGIC2, 8);
    wr64(t + 8, x->container_size); wr64(t + 16, x->content_size); wr64(t + 24, x->index_at); wr64(t + 32, b->n - start);
    vb_put(b, t, TRAILER2);
}

/* want: 4, a ZIP 4 record (the encoder of version 4); 5, a ZIP 5 record (version 5's); 6, a ZIP 6 record (version
 * 6's); else a ZIP 2 or ZIP 3 one */
/* (arc-zipgame) ZIP 13's exact encoders beyond ZIP 12's: Info-ZIP's level 6 with a 16 KiB literal buffer and
 * DEFL_UNDETERM, Far Cry's level1.pak packer (unit kind 12) and Info-ZIP's with the full distance limit (kind 13) */
#define ZIP13_ZIPGAME (VGU_X_IZ6U | VGU_X_ZFAR | VGU_X_IZFW)

static int read_trailer2(const vg_reader *record, z2index *x, int want, char *err, size_t errlen)
{
    unsigned char t[TRAILER2];
    memset(x, 0, sizeof *x);
    int ok = record->size >= TRAILER2 && rd(record, record->size - TRAILER2, t, TRAILER2) == VG_OK;
    if (want == 14) ok = ok && memcmp(t, MAGIC14, 8) == 0;
    else if (want == 13) ok = ok && memcmp(t, MAGIC13, 8) == 0;
    else if (want == 12) ok = ok && memcmp(t, MAGIC12, 8) == 0;
    else if (want == 11) ok = ok && memcmp(t, MAGIC11, 8) == 0;
    else if (want == 10) ok = ok && memcmp(t, MAGIC10, 8) == 0;
    else if (want == 9) ok = ok && memcmp(t, MAGIC9, 8) == 0;
    else if (want == 8) ok = ok && memcmp(t, MAGIC8, 8) == 0;
    else if (want == 6) ok = ok && memcmp(t, MAGIC6, 8) == 0;
    else if (want == 5) ok = ok && memcmp(t, MAGIC5, 8) == 0;
    else if (want == 4) ok = ok && memcmp(t, MAGIC4, 8) == 0;
    else ok = ok && (memcmp(t, MAGIC2, 8) == 0 || memcmp(t, MAGIC3, 8) == 0);
    if (!ok) {
        seterr(err, errlen, want == 14 ? "zip: the record is not a ZIP 14 record" : want == 13 ? "zip: the record is not a ZIP 13 record" : want == 12 ? "zip: the record is not a ZIP 12 record" : want == 11 ? "zip: the record is not a ZIP 11 record" : want == 10 ? "zip: the record is not a ZIP 10 record" : want == 9 ? "zip: the record is not a ZIP 9 record" : want == 8 ? "zip: the record is not a ZIP 8 record" : want == 6 ? "zip: the record is not a ZIP 6 record" : want == 5 ? "zip: the record is not a ZIP 5 record" : want == 4 ? "zip: the record is not a ZIP 4 record" :
               "zip: the record is not a ZIP 2 or ZIP 3 record");
        return VG_ERR;
    }
    x->v3 = want == 4 || (want < 4 && memcmp(t, MAGIC3, 8) == 0);   /* (ZIP 5 and 6 have no RAW stream) */
    x->v4 = want >= 4;
    x->v5 = want >= 5;
    x->v6 = want >= 6;
    x->v8 = want >= 8;
    x->v9 = want >= 9;
    x->v10 = want >= 10;
    x->v11 = want >= 11;
    x->v12 = want >= 12;
    x->v13 = want >= 13;
    x->v14 = want >= 14;
    x->container_size = rd64(t + 8); x->content_size = rd64(t + 16); x->index_at = rd64(t + 24); x->index_n = rd64(t + 32);
    if (x->index_at > record->size - TRAILER2 || x->index_n != record->size - TRAILER2 - x->index_at) {
        seterr(err, errlen, "zip: the record's index does not fit it"); return VG_ERR;
    }
    return VG_OK;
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

/* v + d, when it stays at or below lim */
static int addto(uint64_t *v, uint64_t d, uint64_t lim) { if (*v > lim || d > lim - *v) return -1; *v += d; return 0; }

static void free_index2(z2index *x)
{
    free(x->s); free(x->cp); free(x->keys); free(x->keybytes); free(x->cs); free(x->dmg);
    x->s = NULL; x->cp = NULL; x->keys = NULL; x->keybytes = NULL; x->cs = NULL; x->dmg = NULL;
}

/* the index, every number checked against the others and the sizes before an encoder uses it */
static int load_index2(const vg_reader *record, uint64_t content_size, int want, z2index *x, char *err, size_t errlen)
{
    if (read_trailer2(record, x, want, err, errlen) != VG_OK) return VG_ERR;
    if (x->content_size != content_size) { seterr(err, errlen, "zip: the content is not the size its record says"); return VG_ERR; }
    unsigned char *b = malloc(x->index_n ? (size_t)x->index_n : 1);
    if (!b || rd(record, x->index_at, b, (size_t)x->index_n) != VG_OK) { free(b); seterr(err, errlen, "zip: the record's index does not read"); return VG_ERR; }
    size_t i = 0, n = (size_t)x->index_n;
    uint64_t ns;
    int bad = 0;
    if (x->v4) {
        /* the keys: each takes at least 3 index bytes */
        uint64_t nk;
        bad = iv(b, n, &i, &nk) || nk > MAX_KEYS || nk > n / 3;
        if (!bad) {
            x->keys = calloc(nk ? (size_t)nk : 1, sizeof *x->keys);
            x->keybytes = malloc(n ? n : 1);
            if (!x->keys || !x->keybytes) { free(b); seterr(err, errlen, "zip: out of memory"); return VG_ERR; }
            x->nkeys = (uint32_t)nk;
        }
        size_t kb = 0;
        for (uint32_t k = 0; !bad && k < x->nkeys; ++k) {
            uint64_t kind, len;
            if (iv(b, n, &i, &kind) || iv(b, n, &i, &len) || len > VGZC_KEY_MAX || len > n - i ||
                (kind != VGZC_ZIPCRYPTO && kind != VGZC_CRY2) || !vgzc_key_ok((int)kind, b + i, (size_t)len)) { bad = 1; break; }
            memcpy(x->keybytes + kb, b + i, (size_t)len);
            x->keys[k].kind = (int)kind; x->keys[k].n = (size_t)len; x->keys[k].b = x->keybytes + kb;
            kb += (size_t)len; i += (size_t)len;
        }
    }
    bad = bad || iv(b, n, &i, &ns) || ns > x->container_size / 2 + 1;
    /* a checkpoint takes at least 6 index bytes, a stream 6, a kept state 4 */
    if (!bad) {
        x->s = calloc(ns ? (size_t)ns : 1, sizeof *x->s);
        x->cp = calloc(n / 6 + 1, sizeof *x->cp);
        x->cs = x->v4 ? calloc(n / 4 + 1, sizeof *x->cs) : NULL;
        if (!x->s || !x->cp || (x->v4 && !x->cs)) { free(b); seterr(err, errlen, "zip: out of memory"); return VG_ERR; }
        x->ns = ns;
    }
    uint64_t data_end = 0, content_end = 0, rec_at = 0, cps = 0, css = 0;
    for (uint64_t k = 0; !bad && k < ns; ++k) {
        z2s *s = &x->s[k];
        uint64_t gap, ncp, cipher = 0, seed = 0;
        ncp = 0;   /* (ZIP 5: a family unit has none) */
        if (iv(b, n, &i, &gap) || iv(b, n, &i, &s->csize) || iv(b, n, &i, &s->usize) || iv(b, n, &i, &s->tail) ||
            iv(b, n, &i, &s->rec_n) || (!x->v5 && iv(b, n, &i, &ncp))) { bad = 1; break; }
        if (x->v4 && (iv(b, n, &i, &cipher) || cipher > x->nkeys || (cipher && iv(b, n, &i, &seed)) || seed > UINT32_MAX)) { bad = 1; break; }
        int kind = cipher ? x->keys[cipher - 1].kind : 0;
        if (kind == VGZC_ZIPCRYPTO && seed) { bad = 1; break; }
        s->cipher = (uint32_t)cipher; s->seed = (uint32_t)seed; s->hdr = kind ? vgzc_header(kind) : 0; s->cs_first = css;
        s->data_at = data_end;
        s->content_at = content_end;
        s->rec_at = rec_at;
        if (addto(&s->data_at, gap, x->container_size) || addto(&s->content_at, gap, x->content_size) ||
            s->csize > x->container_size - s->data_at || s->usize > x->content_size - s->content_at ||
            s->rec_n > x->index_at - rec_at || ncp > n / 6 + 1 - cps) { bad = 1; break; }
        if (x->v3 && !cipher && s->csize && s->tail == s->csize) {
            /* (ZIP 3) a RAW stream: its bytes end its record range (after any unit bytes its decode left), no checkpoints */
            if (s->rec_n < s->csize || ncp) { bad = 1; break; }
            s->cp_first = cps; s->cp_count = 0;
            data_end = s->data_at + s->csize; content_end = s->content_at + s->usize; rec_at += s->rec_n;
            continue;
        }
        /* (an encrypted stream's range is its header, then the encrypted unit's range: its record range the unit, then
         * the tail, then the header) */
        if (s->csize <= s->hdr || s->tail >= s->csize - s->hdr || s->rec_n < 1 + s->tail + s->hdr) { bad = 1; break; }
        uint64_t used = s->csize - s->hdr - s->tail, body_end = rec_at + s->rec_n - s->hdr - s->tail;
        s->cp_first = cps;
        s->cp_count = ncp;
        vgd_checkpoint prev = { 0, 0, (rec_at + 1) * 8, 0, 0, 0, 0 };
        for (uint64_t j = 0; j < ncp; ++j) {
            vgd_checkpoint *c = &x->cp[cps + j];
            uint64_t dob, dcp, drb, hback;
            if (iv(b, n, &i, &dob) || iv(b, n, &i, &dcp) || iv(b, n, &i, &drb) || iv(b, n, &i, &hback) || i + 2 > n) { bad = 1; break; }
            c->obit = prev.obit; c->cpos = prev.cpos; c->rbit = prev.rbit;
            if (addto(&c->obit, dob, used * 8) || addto(&c->cpos, dcp, s->usize) || addto(&c->rbit, drb, body_end * 8)) { bad = 1; break; }
            c->mode = b[i] & 3; c->final = (b[i] >> 2) & 1; c->partial = b[i + 1];
            int extra = b[i] >> 3;
            i += 2;
            c->hbit = c->mode == VGD_IN_DYNAMIC ? c->rbit - hback : 0;
            if (extra || c->mode > VGD_IN_DYNAMIC || (c->partial >> (c->obit & 7)) != 0 || c->obit / 8 >= used || c->rbit / 8 >= body_end ||
                (c->mode == VGD_IN_DYNAMIC && (hback == 0 || hback > c->rbit - (rec_at + 1) * 8)) || (c->mode != VGD_IN_DYNAMIC && hback) ||
                (j == 0 && (dob || dcp || drb || c->mode != VGD_AT_BLOCK)) || (j > 0 && (dob == 0 || drb == 0))) { bad = 1; break; }
            prev = *c;
        }
        if (bad) break;
        if (cipher) {
            uint64_t nst = cipher_states(s->csize - s->hdr);
            size_t sb = vgzc_state_bytes(kind);
            if (nst > (n - i) / sb) { bad = 1; break; }
            for (uint64_t j = 0; j < nst; ++j, i += sb) vgzc_state_get(kind, b + i, &x->cs[css + j]);
            css += nst;
        }
        cps += ncp;
        data_end = s->data_at + s->csize;
        content_end = s->content_at + s->usize;
        rec_at += s->rec_n;
    }
    if (!bad && x->v5) {
        /* (ZIP 5) the damaged ranges: in order, inside the archive, none overlapping another or a stream (each takes at
         * least two index bytes) */
        uint64_t nd, d_end = 0, si = 0;
        bad = iv(b, n, &i, &nd) || nd > (n - i) / 2;
        if (!bad) {
            x->dmg = calloc(nd ? (size_t)nd * 2 : 1, sizeof *x->dmg);
            if (!x->dmg) { free(b); seterr(err, errlen, "zip: out of memory"); return VG_ERR; }
            x->nd = nd;
        }
        for (uint64_t k = 0; !bad && k < x->nd; ++k) {
            uint64_t gap, cs, at = d_end;
            if (iv(b, n, &i, &gap) || iv(b, n, &i, &cs) || addto(&at, gap, x->container_size) ||
                cs > x->container_size - at) { bad = 1; break; }
            while (si < x->ns && x->s[si].data_at + x->s[si].csize <= at) ++si;
            if (si < x->ns && x->s[si].data_at < at + cs) { bad = 1; break; }
            x->dmg[2 * k] = at; x->dmg[2 * k + 1] = cs;
            d_end = at + cs;
        }
    }
    free(b);
    x->ncp = cps;
    x->ncs = css;
    if (bad || i != n || rec_at != x->index_at || x->container_size - data_end != x->content_size - content_end) {
        seterr(err, errlen, "zip: the record's index is not consistent"); return VG_ERR;
    }
    return VG_OK;
}

/* (ZIP 3) a writer that passes on at most `left` bytes and drops the rest; and one that only counts */
typedef struct capped { vg_writer *to; uint64_t left; } capped;
static int capped_write(void *ctx, const void *b, size_t n)
{
    capped *c = ctx;
    size_t k = n < c->left ? n : (size_t)c->left;
    c->left -= k;
    return k ? c->to->write(c->to->ctx, b, k) : VG_OK;
}
/* (ZIP 3) A RAW stream: one that does not inflate to the size its headers state (a damaged stream; Crysis has two), found
 * by the very inflate that makes the content. The content keeps what it inflated to (capped at the stated size) and gets
 * zeros up to that size; whatever unit record bytes were written for it stay as they are (dead), and the stream's own
 * bytes follow them in the record. */
static int finish_raw_stream(const vg_reader *c, const zstream *s, capped *cap, vg_writer *record, unsigned char *buf,
                             size_t bufn, char *err, size_t errlen)
{
    memset(buf, 0, bufn);
    while (cap->left) {
        size_t k = cap->left < bufn ? (size_t)cap->left : bufn;
        if (cap->to->write(cap->to->ctx, buf, k) != VG_OK) { seterr(err, errlen, "zip: the content cannot be written"); return VG_ERR; }
        cap->left -= k;
    }
    if (copy_range(c, s->data_at, s->csize, record, buf, bufn) != VG_OK) { seterr(err, errlen, "zip: the record cannot be written"); return VG_ERR; }
    return VG_OK;
}

/* (ZIP 4) A reader of an encrypted stream's data after its header, decrypted: 64 KiB at a time, each from the state at
 * its start (the states kept as they are reached: the ones the record keeps). Every piece is encrypted again from the
 * same state and compared with the archive's bytes, so a member is decoded only when encryption makes it again. */
typedef struct dreader {
    const vg_reader *c;
    uint64_t base, n;          /* the encrypted bytes are c's [base, base + n) */
    int kind;
    const unsigned char *key;
    vgzc_state *st;            /* st[k]: the state at k * CIPHER_STEP, for k < nst */
    uint64_t nst, capst;
    unsigned char *win, *raw, *again;   /* a decrypted piece; its encrypted bytes; those made again */
    uint64_t win_at;           /* the piece's start (UINT64_MAX: none) */
    size_t win_n;
    int bad;                   /* 1: encryption did not make a piece again; 2: out of memory */
} dreader;

static int dr_piece(dreader *d, uint64_t k)
{
    while (d->nst <= k) {
        if (dr_piece(d, d->nst - 1) != VG_OK) return VG_ERR;   /* (each piece reached keeps the state after it) */
    }
    uint64_t at = k * CIPHER_STEP;
    size_t len = d->n - at < CIPHER_STEP ? (size_t)(d->n - at) : CIPHER_STEP;
    vgzc_state s = d->st[k], s2 = d->st[k];
    if (rd(d->c, d->base + at, d->raw, len) != VG_OK) return VG_ERR;
    vgzc_decrypt(d->kind, d->key, &s, d->raw, d->win, len);
    vgzc_encrypt(d->kind, d->key, &s2, d->win, d->again, len);
    if (memcmp(d->again, d->raw, len) != 0 || memcmp(&s, &s2, sizeof s) != 0) { d->bad = 1; return VG_ERR; }
    d->win_at = at;
    d->win_n = len;
    if (k + 1 == d->nst && at + len < d->n) {
        if (d->nst == d->capst) {
            uint64_t cap = d->capst * 2;
            vgzc_state *q = realloc(d->st, (size_t)cap * sizeof *q);
            if (!q) { d->bad = 2; return VG_ERR; }
            d->st = q;
            d->capst = cap;
        }
        d->st[d->nst++] = s;
    }
    return VG_OK;
}

static int dr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    dreader *d = ctx;
    unsigned char *o = buf;
    if (at > d->n || n > d->n - at) return VG_ERR;
    while (n) {
        if (d->win_at == UINT64_MAX || at < d->win_at || at >= d->win_at + d->win_n)
            if (dr_piece(d, at / CIPHER_STEP) != VG_OK) return VG_ERR;
        size_t k = (size_t)(d->win_at + d->win_n - at) < n ? (size_t)(d->win_at + d->win_n - at) : n;
        memcpy(o, d->win + (at - d->win_at), k);
        o += k; at += k; n -= k;
    }
    return VG_OK;
}

static void dr_free(dreader *d) { free(d->st); free(d->win); free(d->raw); free(d->again); memset(d, 0, sizeof *d); }

static int dr_open(dreader *d, const vg_reader *c, const zstream *s, int kind, const unsigned char *key, size_t keyn)
{
    unsigned char hdr[VGZC_ZIPCRYPTO_HEADER];
    size_t h = vgzc_header(kind);
    memset(d, 0, sizeof *d);
    d->c = c; d->base = s->data_at + h; d->n = s->csize - h; d->kind = kind; d->key = key; d->win_at = UINT64_MAX;
    d->capst = 16;
    d->st = malloc(d->capst * sizeof *d->st);
    d->win = malloc(CIPHER_STEP); d->raw = malloc(CIPHER_STEP); d->again = malloc(CIPHER_STEP);
    if (!d->st || !d->win || !d->raw || !d->again || rd(c, s->data_at, hdr, h) != VG_OK) { d->bad = 2; return VG_ERR; }
    vgzc_start(kind, key, keyn, s->seed, hdr, &d->st[0], NULL);
    d->nst = 1;
    return VG_OK;
}

/* (ZIP 4) every state the record keeps for a stream: decrypts on to its end (each piece checked as dr_read checks it) */
static int dr_finish(dreader *d)
{
    uint64_t last = d->n ? (d->n - 1) / CIPHER_STEP : 0;
    return d->n ? dr_piece(d, last) : VG_OK;
}

/* (version 5) Whether each stream is what its member's headers say: DAMAGED when it does not inflate to its stated size, does
 * not inflate at all, or (not encrypted) inflates to bytes whose CRC-32 is not its directory entry's. Crysis's rescue
 * terraintexture.pak has both kinds: tile2_5.raw and tile4_4.raw inflate 3 bytes short and 7 past, tile6_2.raw and
 * tile6_3.raw to the right size but with another CRC-32 (version 4 kept those two with the deflate model). An encrypted one
 * is decrypted first (a known key's) and checked by its size only (its CRC-32 is also CryEngine 2's key seed); one that
 * then does not inflate is refused, since its bytes as shipped are not a deflate stream's. One inflate per stream, its
 * output summed and dropped. */
typedef struct crcsink { uint64_t n; uLong crc; } crcsink;
static int count_write(void *ctx, const void *b, size_t n)
{
    crcsink *k = ctx;
    for (size_t at = 0; at < n;) {   /* (zlib's crc32 takes at most UINT_MAX bytes a call) */
        uInt m = n - at > (1u << 30) ? (1u << 30) : (uInt)(n - at);
        k->crc = crc32(k->crc, (const Bytef *)b + at, m);
        at += m;
    }
    k->n += n;
    return VG_OK;
}

static int mark_damaged(zarc *z, const vg_reader *r, char *err, size_t errlen)
{
    for (uint64_t i = 0; i < z->ns; ++i) {
        zstream *s = &z->s[i];
        dreader dr = { 0 };
        vg_reader drr = { &dr, 0, dr_read };
        const vg_reader *src = r;
        uint64_t at = s->data_at, n = s->csize;
        crcsink sink = { 0, crc32(0, Z_NULL, 0) };
        if (!s->cipher && s->csize == 0 && s->usize == 0 && s->crc == 0) {
            /* no compressed bytes at all, and an entry stating an empty file (its size 0, its CRC-32 the empty one's):
             * exactly the empty file the archive says it holds, not a damaged stream (Kingdom Come's pak writer) */
            s->empty = 1;
            continue;
        }
        if (s->cipher) {
            const known_key *K = &KNOWN_KEYS[s->key];
            if (dr_open(&dr, r, s, s->cipher, K->b, K->n) != VG_OK) { dr_free(&dr); seterr(err, errlen, "zip: out of memory"); return VG_ERR; }
            drr.size = dr.n;
            src = &drr; at = 0; n = dr.n;
        }
        vg_writer w = { &sink, count_write };
        vgd_decode_args a = { src, at, n, s->usize, NULL, 0, &w, NULL, 0, NULL, NULL, NULL, NULL, NULL };
        vgd_decode_result res;
        char why[256];
        int ok = vgd_decode(&a, &res, why, sizeof why) == VG_OK && res.produced == s->usize && sink.n == s->usize &&
                 (s->cipher || (uint32_t)sink.crc == s->crc);
        int bad = dr.bad;
        dr_free(&dr);
        if (bad == 2) { seterr(err, errlen, "zip: out of memory"); return VG_ERR; }
        if (s->cipher && (bad || !ok)) {
            seterr(err, errlen, "zip: the encrypted stream at byte %llu does not inflate to its stated size once decrypted: refused",
                   (unsigned long long)s->data_at);
            return VG_ERR;
        }
        s->damaged = !ok;
    }
    return VG_OK;
}

/* (arc-oldzip, ZIP 10) WinZip's window: Info-ZIP's window as the streams before a stream left it, in archive order (every
 * stream that is not damaged, whichever encoder made it; an encrypted one by its decrypted bytes), made by dizip.h's
 * dizip_wpush and dizip_wend from each stream's inflated bytes (Info-ZIP's reads and slides). A stream of 65536 bytes or
 * more fills the whole window, so what came before it no longer matters (the encoder starts there). */
/* the content writer of a stream, its bytes also fed to the window */
typedef struct iztee { vg_writer *to; uint8_t *img; dizip_wstate st; } iztee;
static int iztee_write(void *ctx, const void *b, size_t n)
{
    iztee *t = ctx;
    dizip_wpush(t->img, &t->st, b, n);
    return t->to->write(t->to->ctx, b, n);
}
typedef struct izcont { const vg_reader *r; uint64_t at; } izcont;
static int izcont_pull(void *ctx, uint8_t *buf, size_t n)
{
    izcont *f = ctx;
    if (rd(f->r, f->at, buf, n) != VG_OK) return -1;
    f->at += n;
    return 0;
}

/* ver: 2, 3, 4 or 5 */
static int zip_decode_v(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, int ver, char *err, size_t errlen)
{
    zarc z;
    if (zparse(&z, c, NULL, ver, err, errlen) != VG_OK) return VG_ERR;
    int v3 = ver >= 3 && ver < 5, v4 = ver >= 4, v5 = ver >= 5;   /* (v3: a stream may be RAW; never in version 5) */
    int layout = ver >= 14 ? 14 : ver >= 13 ? 13 : ver >= 12 ? 12 : ver >= 11 ? 11 : ver >= 10 ? 10 : ver >= 9 ? 9 : ver >= 8 ? 8 : ver >= 6 ? 6 : v5 ? 5 : v4 ? 4 : 0;   /* (the record's trailer the read back wants) */
    counted cc = { content_out, 0 }, rc_ = { record_out, 0 };
    vg_writer content_w = { &cc, counted_write }, record_w = { &rc_, counted_write };
    vg_writer *content = &content_w, *record = &record_w;
    int rc = VG_ERR;
    cplist cps = { 0 };
    size_t bufn = 1u << 20;
    unsigned char *buf = malloc(bufn);
    z2s *S = calloc(z.ns ? z.ns : 1, sizeof *S);
    /* (version 9: and Microsoft's deflate; version 13: and zlib 1.1's ports, engines 4 and 5) */
    vgz_search *zs = vgz_search_new_flags((ver >= 9 ? VGZ_MSO_ZLIB : 0u) | (ver >= 13 ? ZIP13_WINRARZIP_FAMILY : 0u));
    uint8_t *izimg = ver >= 10 ? calloc(1, DIZIP_WINDOW) : NULL;          /* (version 10: WinZip's window, carried) */
    uint8_t *izimg2 = ver >= 10 ? calloc(1, DIZIP_WINDOW) : NULL, *izbefore = NULL;
    /* (version 13, arc-winrarzip) the windows before each of the last VGU_IZ_BACK_MAX streams, newest first in izbk, for
     * the far lazy rule's members compressed earlier than they were stored */
    uint8_t *izring = ver >= 13 ? malloc((size_t)VGU_IZ_BACK_MAX * DIZIP_WINDOW) : NULL;
    const unsigned char *izbk[VGU_IZ_BACK_MAX];
    size_t nizbk = 0, izhead = 0;
    vbuf ix = { 0 };
    z2index back = { 0 }, x = { 0 };
    zkey keys[NKNOWN];
    int keyat[NKNOWN];          /* a known key's place in the record's keys, or -1 */
    vgzc_state *cs = NULL;
    uint64_t ncs = 0, capcs = 0;
    for (size_t k = 0; k < NKNOWN; ++k) keyat[k] = -1;
    if (!buf || !S || !zs || (ver >= 10 && (!izimg || !izimg2)) || (ver >= 13 && !izring)) { seterr(err, errlen, "zip: out of memory"); goto done; }
    uint64_t pos = 0, rec_at = 0;
    int mz_late = 0;   /* (version 11) a stream before was made by an exact encoder other than miniz's and the family */
    int cf_first = 0;  /* (version 12) the stream before was Cloudflare's zlib's */
    for (uint64_t i = 0; i < z.ns; ++i) {
        const zstream *s = &z.s[i];
        if (copy_range(c, pos, s->data_at - pos, content, buf, bufn) != VG_OK) { seterr(err, errlen, "zip: the content cannot be written"); goto done; }
        S[i].data_at = s->data_at; S[i].csize = s->csize; S[i].content_at = s->content_at; S[i].usize = s->usize;
        S[i].rec_at = rec_at;
        S[i].cp_first = cps.n;
        S[i].cs_first = ncs;
        capped cap = { content, s->usize };
        vg_writer capw = { &cap, capped_write };
        /* (ZIP 4) an encrypted stream: its unit is made over its decrypted bytes */
        dreader dr = { 0 };
        vg_reader drr = { &dr, 0, dr_read };
        const vg_reader *src = c;
        uint64_t at = s->data_at, n = s->csize, hdr = 0;
        if (v4 && s->cipher) {
            const known_key *K = &KNOWN_KEYS[s->key];
            if (dr_open(&dr, c, s, s->cipher, K->b, K->n) != VG_OK) { dr_free(&dr); seterr(err, errlen, "zip: out of memory"); goto done; }
            drr.size = dr.n;
            src = &drr; at = 0; n = dr.n; hdr = vgzc_header(s->cipher);
        }
        /* (ZIP 3: a stream that runs past its stated size runs on a little, so the content gets its first bytes) */
        /* (version 10) the stream's content also builds the window the next stream starts from; this one starts from izimg */
        iztee tee = { content, NULL, { 0 } };
        vg_writer teew = { &tee, iztee_write };
        if (izimg) { izbefore = izimg; izimg = izimg2; izimg2 = NULL; memcpy(izimg, izbefore, DIZIP_WINDOW); tee.img = izimg; }
        vgu_decode_args a = { src, at, n, v3 ? s->usize + (1u << 20) : s->usize, NULL, 0, v3 ? &capw : izimg ? &teew : content, record, rec_at,
                              cp_push, &cps, zs, NULL, NULL, izbefore };
        if (izring) {
            /* izbk[k]: the window before stream i - 1 - k */
            for (size_t k = 0; k < nizbk; k++) izbk[k] = izring + ((izhead + VGU_IZ_BACK_MAX - 1 - k) % VGU_IZ_BACK_MAX) * (size_t)DIZIP_WINDOW;
            a.izback = izbk; a.nizback = nizbk;
        }
        vgu_decode_result res;
        char why[512];
        int dr_ok = 1;
        /* (version 5: the zlib family or nothing) */
        /* (version 11) miniz's tried early while the streams before were miniz's or the family's, else last */
        /* (version 12) and Cloudflare's zlib, last, or first while the stream before was its */
        /* (version 13: the one place it adds its encoders, arc-winrarzip's ZIP13_WINRARZIP and arc-zipgame's ZIP13_ZIPGAME) */
        int dres = ver >= 12 ? vgu_decode_exact_with(&a, VGU_X_7Z | VGU_X_GO | VGU_X_IZIP | VGU_X_WZ | VGU_X_IZ13C | VGU_X_MZ | (mz_late ? VGU_X_MZ_LAST : 0) |
                                                        VGU_X_CFZ | (cf_first ? VGU_X_CFZ_FIRST : 0) | (ver >= 13 ? (ZIP13_WINRARZIP | ZIP13_ZIPGAME) : 0u) | (ver >= 14 ? ZIP14_ZIPGAME : 0u), &res, why, sizeof why)
                 : ver >= 11 ? vgu_decode_exact_with(&a, VGU_X_7Z | VGU_X_GO | VGU_X_IZIP | VGU_X_WZ | VGU_X_IZ13C | VGU_X_MZ | (mz_late ? VGU_X_MZ_LAST : 0), &res, why, sizeof why)
                 : ver >= 10 ? vgu_decode_exact_with(&a, VGU_X_7Z | VGU_X_GO | VGU_X_IZIP | VGU_X_WZ, &res, why, sizeof why)
                 : ver >= 8 ? vgu_decode_exact_with(&a, VGU_X_7Z | VGU_X_GO | VGU_X_IZIP, &res, why, sizeof why)
                 : ver >= 6 ? vgu_decode_exact_7z(&a, &res, why, sizeof why)
                 : v5 ? vgu_decode_exact(&a, &res, why, sizeof why) : vgu_decode(&a, &res, why, sizeof why);
        if (v4 && s->cipher && dres == VG_OK && res.produced == s->usize) dr_ok = dr_finish(&dr) == VG_OK;
        if (dr.bad) {
            int why_bad = dr.bad;
            dr_free(&dr);
            seterr(err, errlen, why_bad == 2 ? "zip: out of memory" : "zip: the encrypted stream at byte %llu is not made again by encryption",
                   (unsigned long long)s->data_at);
            goto done;
        }
        if (!dr_ok) { dr_free(&dr); seterr(err, errlen, "zip: the encrypted stream at byte %llu does not read", (unsigned long long)s->data_at); goto done; }
        if (v3 && s->csize && (dres != VG_OK || res.produced != s->usize)) {
            /* (ZIP 3) RAW: found by this same inflate (ZIP 4: an encrypted one's bytes kept as they are, still encrypted) */
            dr_free(&dr);
            cps.n = S[i].cp_first;
            if (finish_raw_stream(c, s, &cap, record, buf, bufn, err, errlen) != VG_OK) goto done;
            S[i].tail = s->csize; S[i].rec_n = rc_.n - rec_at; S[i].cp_count = 0;
            rec_at = rc_.n;
            pos = s->data_at + s->csize;
            continue;
        }
        if (dres != VG_OK) {
            seterr(err, errlen, "zip: the stream at byte %llu: %s", (unsigned long long)s->data_at, why); goto done;
        }
        if (res.kind == VGU_MINIZ) mz_late = 0;
        else if (res.kind != VGU_FAMILY) mz_late = 1;
        if (res.kind != VGU_FAMILY) cf_first = res.kind == VGU_CFZ;
        if (res.produced != s->usize) {
            seterr(err, errlen, "zip: the stream at byte %llu inflates to %llu bytes, its header says %llu",
                   (unsigned long long)s->data_at, (unsigned long long)res.produced, (unsigned long long)s->usize);
            goto done;
        }
        S[i].tail = n - res.used;
        S[i].cp_count = cps.n - S[i].cp_first;
        if (izring && izbefore) {
            memcpy(izring + izhead * (size_t)DIZIP_WINDOW, izbefore, DIZIP_WINDOW);   /* (the window before this stream) */
            izhead = (izhead + 1) % VGU_IZ_BACK_MAX;
            if (nizbk < VGU_IZ_BACK_MAX) nizbk++;
        }
        if (izimg) { dizip_wend(izimg, &tee.st); izimg2 = izbefore; izbefore = NULL; }   /* (the next stream's window; the old buffer reused) */
        uint64_t rend = res.record_end;
        if (v4 && s->cipher) {
            /* the header as it is after the unit; the states kept (all but the first, the key's) */
            if (copy_range(c, s->data_at, hdr, record, buf, bufn) != VG_OK) { dr_free(&dr); seterr(err, errlen, "zip: the record cannot be written"); goto done; }
            if (keyat[s->key] < 0) {
                keyat[s->key] = (int)x.nkeys;
                keys[x.nkeys].kind = KNOWN_KEYS[s->key].kind; keys[x.nkeys].n = KNOWN_KEYS[s->key].n; keys[x.nkeys].b = KNOWN_KEYS[s->key].b;
                x.nkeys++;
            }
            S[i].cipher = (uint32_t)keyat[s->key] + 1;
            S[i].seed = s->seed;
            S[i].hdr = hdr;
            uint64_t want = cipher_states(dr.n);
            if (dr.nst != want + 1) { dr_free(&dr); seterr(err, errlen, "zip: the encrypted stream at byte %llu does not read", (unsigned long long)s->data_at); goto done; }
            if (ncs + want > capcs) {
                uint64_t cap2 = capcs ? capcs : 64;
                while (cap2 < ncs + want) cap2 *= 2;
                vgzc_state *q = realloc(cs, (size_t)cap2 * sizeof *q);
                if (!q) { dr_free(&dr); seterr(err, errlen, "zip: out of memory"); goto done; }
                cs = q;
                capcs = cap2;
            }
            if (want) memcpy(cs + ncs, dr.st + 1, (size_t)want * sizeof *cs);
            ncs += want;
            dr_free(&dr);
            rend += hdr;
        }
        S[i].rec_n = rend - rec_at;
        rec_at = rend;
        pos = s->data_at + s->csize;
    }
    if (copy_range(c, pos, z.size - pos, content, buf, bufn) != VG_OK) { seterr(err, errlen, "zip: the content cannot be written"); goto done; }
    x.container_size = z.size; x.content_size = z.content_size; x.ns = z.ns; x.index_at = rec_at;
    x.s = S; x.cp = cps.p; x.keys = keys; x.cs = cs; x.ncs = ncs;
    if (v5) {
        /* the damaged ranges, named (their bytes are in the content already, copied with the bytes around them) */
        x.dmg = calloc(z.nd ? (size_t)z.nd * 2 : 1, sizeof *x.dmg);
        if (!x.dmg) { seterr(err, errlen, "zip: out of memory"); goto done; }
        for (uint64_t i = 0; i < z.nd; ++i) { x.dmg[2 * i] = z.d[i].data_at; x.dmg[2 * i + 1] = z.d[i].csize; }
        x.nd = z.nd;
    }
    put_index2(&ix, &x, ver);
    if (ix.oom) { seterr(err, errlen, "zip: out of memory"); goto done; }
    if (record->write(record->ctx, ix.p, ix.n) != VG_OK) { seterr(err, errlen, "zip: the record cannot be written"); goto done; }
    /* the index read back as an encoder reads it must say exactly what was written */
    {
        memspan ms = { ix.p, rec_at, ix.n };
        vg_reader back_r = { &ms, rec_at + ix.n, memspan_read };
        if (load_index2(&back_r, z.content_size, layout, &back, err, errlen) != VG_OK) goto done;
        vbuf again = { 0 };
        put_index2(&again, &back, ver >= 14 ? 14 : ver >= 13 ? 13 : ver >= 12 ? 12 : ver >= 11 ? 11 : ver >= 10 ? 10 : ver >= 9 ? 9 : ver >= 8 ? 8 : ver >= 6 ? 6 : v5 ? 5 : v4 ? 4 : back.v3 ? 3 : 2);
        int same = !again.oom && again.n == ix.n && memcmp(again.p, ix.p, ix.n) == 0 && back.ncp == cps.n && back.ncs == ncs &&
                   back.nd == x.nd;
        free(again.p);
        if (!same) { seterr(err, errlen, "zip: the record's index does not read back as written"); goto done; }
    }
    if (cc.n != z.content_size || rc_.n != rec_at + ix.n) { seterr(err, errlen, "zip: decode wrote other sizes than its index says"); goto done; }
    rc = VG_OK;
done:
    free(buf);
    free(S);
    free(ix.p);
    free(cps.p);
    free(cs);
    free(x.dmg);
    free_index2(&back);
    free(izimg);
    free(izimg2);
    free(izring);
    free(izbefore);
    vgz_search_free(zs);
    zfree(&z);
    return rc;
}

static int zip2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return zip_decode_v(c, content, record, 2, err, errlen);
}

static int zip3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return zip_decode_v(c, content, record, 3, err, errlen);
}

static int zip4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return zip_decode_v(c, content, record, 4, err, errlen);
}

static int zip5_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return zip_decode_v(c, content, record, 5, err, errlen);
}

static int zip6_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return zip_decode_v(c, content, record, 6, err, errlen);
}

static uint64_t encoded_size_v(const vg_reader *content, const vg_reader *record, int want, char *err, size_t errlen)
{
    z2index x;
    if (read_trailer2(record, &x, want, err, errlen) != VG_OK) return UINT64_MAX;
    if (x.content_size != content->size) { seterr(err, errlen, "zip: the content is not the size its record says"); return UINT64_MAX; }
    return x.container_size;
}

static uint64_t zip2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 0, err, errlen);
}

static uint64_t zip4_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 4, err, errlen);
}

static uint64_t zip5_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 5, err, errlen);
}

static uint64_t zip6_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 6, err, errlen);
}

typedef struct zenc2 {
    z2index x;
    const vg_reader *content, *record;
    vgu_cursor *cur;
    uint64_t cur_stream;       /* the stream the cursor is open on, or UINT64_MAX */
    /* (ZIP 4) the cipher carried on through an encrypted stream: its state at cs_pos (a block's start, or the end) */
    uint64_t cs_stream, cs_pos;
    vgzc_state cs_state;
    unsigned char *plain, *enc;          /* CIPHER_STEP bytes each */
    uint8_t *izimg;                      /* (ZIP 10) WinZip's window before stream iz_before (UINT64_MAX: none yet) */
    uint64_t iz_before;
} zenc2;

static void zip2_encoder_close(void *h)
{
    zenc2 *e = h;
    if (!e) return;
    free_index2(&e->x);
    vgu_cursor_free(e->cur);
    free(e->izimg);
    free(e->plain);
    free(e->enc);
    free(e);
}

static void *encoder_open_v(const vg_reader *content, const vg_reader *record, int want, char *err, size_t errlen)
{
    int want4 = want >= 4;   /* (keys and ciphers: ZIP 4 and ZIP 5) */
    zenc2 *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "zip: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->cur_stream = UINT64_MAX;
    e->cs_stream = UINT64_MAX;
    e->iz_before = UINT64_MAX;
    if (load_index2(record, content->size, want, &e->x, err, errlen) != VG_OK) { zip2_encoder_close(e); return NULL; }
    e->cur = vgu_cursor_new();
    if (want4) { e->plain = malloc(CIPHER_STEP); e->enc = malloc(CIPHER_STEP); }
    if (!e->cur || (want4 && (!e->plain || !e->enc))) { zip2_encoder_close(e); seterr(err, errlen, "zip: out of memory"); return NULL; }
    /* every unit's checks now (a family unit's zlib among them), so that a record this build cannot make is refused here */
    for (uint64_t i = 0; i < e->x.ns; ++i) {
        char why[512];
        const z2s *s = &e->x.s[i];
        if (e->x.v3 && !s->cipher && s->csize && s->tail == s->csize) continue;   /* (a RAW stream) */
        unsigned char kind = 0;
        if (e->x.v5 && (rd(record, s->rec_at, &kind, 1) != VG_OK ||
                        (kind != VGU_FAMILY && !(e->x.v6 && kind == VGU_7ZX) && !(e->x.v8 && (kind == VGU_GOFL || kind == VGU_IZIP)) &&
                         !(e->x.v11 && kind == VGU_MINIZ) && !(e->x.v12 && kind == VGU_CFZ) &&
                         !(e->x.v13 && (kind == VGU_SEGZ || kind == VGU_ZFAR || kind == VGU_IZFW)) && !(e->x.v14 && kind == VGU_PK25)))) {
            /* (ZIP 5) only the zlib family's units, (ZIP 6) and 7-Zip's exact ones: a token, model or 7-Zip emulation
             * unit is a fallback, never closed here */
            if (e->x.v6)
                seterr(err, errlen, "zip: the stream at byte %llu is kept as a unit of kind %u, not an exact encoder's (the zlib family's or 7-Zip's): a ZIP 6 record holds no other",
                       (unsigned long long)s->data_at, kind);
            else
                seterr(err, errlen, "zip: the stream at byte %llu is kept as a unit of kind %u, not the zlib family's: a ZIP 5 record holds no other",
                       (unsigned long long)s->data_at, kind);
            zip2_encoder_close(e);
            return NULL;
        }
        unsigned char bv = 0;
        if (kind == VGU_IZIP && !e->x.v10 && rd(record, s->rec_at + 1, &bv, 1) == VG_OK && bv == 2) {
            /* (arc-oldzip) an Info-ZIP unit of body version 2 (WinZip's configurations, the window carried): ZIP 10 only */
            seterr(err, errlen, "zip: the stream at byte %llu is an Info-ZIP unit of body version 2 (WinZip's): only a ZIP 10 record holds one",
                   (unsigned long long)s->data_at);
            zip2_encoder_close(e);
            return NULL;
        }
        unsigned char bv3 = 0;
        if (kind == VGU_IZIP && !e->x.v13 && rd(record, s->rec_at + 1, &bv3, 1) == VG_OK && bv3 == 3) {
            /* (arc-winrarzip) an Info-ZIP unit of body version 3 (the far lazy rule): ZIP 13 only */
            seterr(err, errlen, "zip: the stream at byte %llu is an Info-ZIP unit of body version 3 (the far lazy rule): only a ZIP 13 record holds one",
                   (unsigned long long)s->data_at);
            zip2_encoder_close(e);
            return NULL;
        }
        unsigned char fl = 0;
        if (e->x.v5 && !e->x.v9 && kind == VGU_FAMILY && rd(record, s->rec_at + 5, &fl, 1) == VG_OK && (fl >> 4 & 3) == VGZ_ENGINE_MSO) {
            /* (engine 3, Microsoft's deflate: ZIP 9 only) */
            seterr(err, errlen, "zip: the stream at byte %llu is a family unit of engine 3 (Microsoft's deflate): only a ZIP 9 record holds one",
                   (unsigned long long)s->data_at);
            zip2_encoder_close(e);
            return NULL;
        }
        unsigned char fl13 = 0;
        if (e->x.v5 && !e->x.v13 && kind == VGU_FAMILY && rd(record, s->rec_at + 5, &fl13, 1) == VG_OK && (fl13 >> 4 & 7) >= VGZ_ENGINE_ZLIB11) {
            /* (arc-winrarzip) engines 4 and 5, zlib 1.1's ports: ZIP 13 only */
            seterr(err, errlen, "zip: the stream at byte %llu is a family unit of engine %u (zlib 1.1's): only a ZIP 13 record holds one",
                   (unsigned long long)s->data_at, (unsigned)(fl13 >> 4 & 7));
            zip2_encoder_close(e);
            return NULL;
        }
        if (vgu_check(e->cur, record, s->rec_at, s->rec_at + s->rec_n - s->hdr, why, sizeof why) != VG_OK) {
            seterr(err, errlen, "zip: the stream at byte %llu: %s", (unsigned long long)s->data_at, why);
            zip2_encoder_close(e);
            return NULL;
        }
    }
    return e;
}

static void *zip2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 0, err, errlen);
}

static void *zip4_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 4, err, errlen);
}

static void *zip5_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 5, err, errlen);
}

static void *zip6_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 6, err, errlen);
}

/* (ZIP 10) e->izimg made the window before stream lo: on from the window it holds when that is before an earlier stream,
 * else from the last stream before lo of 65536 bytes or more (it fills the window whatever was there) or the first */
static int iz_window_before(zenc2 *e, uint64_t lo, char *err, size_t errlen)
{
    if (e->iz_before == lo) return VG_OK;
    if (!e->izimg && !(e->izimg = malloc(DIZIP_WINDOW))) { seterr(err, errlen, "zip: out of memory"); return VG_ERR; }
    uint64_t j;
    if (e->iz_before != UINT64_MAX && e->iz_before < lo) j = e->iz_before;
    else {
        j = lo;
        while (j > 0 && e->x.s[j - 1].usize < DIZIP_WINDOW) j--;
        if (j > 0) j--;
        memset(e->izimg, 0, DIZIP_WINDOW);
    }
    e->iz_before = UINT64_MAX;
    unsigned char buf[16384];
    for (; j < lo; j++) {
        const z2s *s = &e->x.s[j];
        dizip_wstate st = { 0 };
        for (uint64_t p = 0; p < s->usize;) {
            size_t k = s->usize - p < sizeof buf ? (size_t)(s->usize - p) : sizeof buf;
            if (rd(e->content, s->content_at + p, buf, k) != VG_OK) { seterr(err, errlen, "zip: the content does not read"); return VG_ERR; }
            dizip_wpush(e->izimg, &st, buf, k);
            p += k;
        }
        dizip_wend(e->izimg, &st);
    }
    e->iz_before = lo;
    return VG_OK;
}

/* the unit cursor on stream lo (an encrypted stream's unit: its range after the header, its record bytes before it) */
static int open_unit(zenc2 *e, uint64_t lo, char *err, size_t errlen)
{
    const z2s *s = &e->x.s[lo];
    if (e->cur_stream == lo) return VG_OK;
    uint64_t n = s->csize - s->hdr;
    vgu_unit u = { s->rec_at, s->rec_at + s->rec_n - s->hdr, s->content_at, s->usize, 0, n, n - s->tail,
                   e->x.cp + s->cp_first, (size_t)s->cp_count, NULL };
    if (e->x.v10) {
        /* (ZIP 10) an Info-ZIP unit of body version 2 is carried: its window is the one the streams before it left */
        unsigned char kb[2];
        if (rd(e->record, s->rec_at, kb, 2) != VG_OK) { seterr(err, errlen, "zip: the record does not read"); return VG_ERR; }
        /* (ZIP 12) and a Cloudflare zlib unit whose window is carried: the same image (zcf.h) */
        if ((kb[0] == VGU_IZIP && (kb[1] == 2 || (e->x.v13 && kb[1] == 3))) || (e->x.v12 && kb[0] == VGU_CFZ)) {
            /* (mode 1 only: ZIP 10 never writes mode 2, the streams made twice over) */
            int m = vgu_iz_carried(e->record, s->rec_at, s->rec_at + s->rec_n - s->hdr - s->tail);
            if (e->x.v13 && kb[0] == VGU_IZIP && kb[1] == 3 && m >= 3) {
                /* (ZIP 13, the far lazy rule) carried 3 + k: the window before stream lo - 1 - k (compressed earlier than stored) */
                const uint64_t back = (uint64_t)m - 2;
                if (back > lo) { seterr(err, errlen, "zip: the stream at byte %llu takes the window of a stream before the first", (unsigned long long)s->data_at); return VG_ERR; }
                if (iz_window_before(e, lo - back, err, errlen) != VG_OK) return VG_ERR;
                u.izwindow = e->izimg;
                m = 0;
            } else if (m != 1 && m != 0) { seterr(err, errlen, "zip: the stream at byte %llu is an Info-ZIP unit whose window is carried in mode %d, which ZIP never writes", (unsigned long long)s->data_at, m); return VG_ERR; }
            if (m == 1) {
                if (iz_window_before(e, lo, err, errlen) != VG_OK) return VG_ERR;
                u.izwindow = e->izimg;
            }
        }
    }
    e->cur_stream = UINT64_MAX;
    if (vgu_cursor_open(e->cur, e->content, e->record, &u, err, errlen) != VG_OK) return VG_ERR;
    e->cur_stream = lo;
    return VG_OK;
}

/* (ZIP 4) bytes [p, p + k) of encrypted stream lo's data after its header: its unit's bytes encrypted, from the state the
 * encoder carries when it is at or before p and no kept state is nearer, else from the nearest kept state at or before */
static int cipher_read(zenc2 *e, uint64_t lo, uint64_t p, unsigned char *o, size_t k, char *err, size_t errlen)
{
    const z2s *s = &e->x.s[lo];
    const zkey *K = &e->x.keys[s->cipher - 1];
    uint64_t n = s->csize - s->hdr, B = vgzc_block(K->kind), b0 = p - p % B, end = p + k;
    if (open_unit(e, lo, err, errlen) != VG_OK) return VG_ERR;
    if (e->cs_stream != lo || e->cs_pos > b0 || b0 / CIPHER_STEP * CIPHER_STEP > e->cs_pos) {
        uint64_t j = b0 / CIPHER_STEP;
        e->cs_stream = UINT64_MAX;
        if (j) e->cs_state = e->x.cs[s->cs_first + j - 1];
        else {
            unsigned char hdr[VGZC_ZIPCRYPTO_HEADER];
            if (rd(e->record, s->rec_at + s->rec_n - s->hdr, hdr, (size_t)s->hdr) != VG_OK) { seterr(err, errlen, "zip: the record does not read"); return VG_ERR; }
            vgzc_start(K->kind, K->b, K->n, s->seed, hdr, &e->cs_state, NULL);
        }
        e->cs_pos = j * CIPHER_STEP;
        e->cs_stream = lo;
    }
    while (e->cs_pos < end) {
        uint64_t want = (end - e->cs_pos + B - 1) / B * B, left = n - e->cs_pos;
        size_t len = (size_t)(want < CIPHER_STEP ? want : CIPHER_STEP);
        if (len > left) len = (size_t)left;
        if (vgu_cursor_read(e->cur, e->cs_pos, e->plain, len, err, errlen) != VG_OK) { e->cur_stream = e->cs_stream = UINT64_MAX; return VG_ERR; }
        vgzc_encrypt(K->kind, K->b, &e->cs_state, e->plain, e->enc, len);
        uint64_t lo_ = p > e->cs_pos ? p : e->cs_pos, hi = end < e->cs_pos + len ? end : e->cs_pos + len;
        if (hi > lo_) memcpy(o + (lo_ - p), e->enc + (lo_ - e->cs_pos), (size_t)(hi - lo_));
        e->cs_pos += len;
    }
    return VG_OK;
}

static int zip2_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    zenc2 *e = h;
    const z2index *x = &e->x;
    unsigned char *o = buf;
    if (at > x->container_size || n > x->container_size - at) { seterr(err, errlen, "zip: read past the archive's end"); return VG_ERR; }
    while (n) {
        /* the first stream that ends after `at` */
        uint64_t lo = 0, hi = x->ns;
        while (lo < hi) {
            uint64_t m = (lo + hi) / 2;
            if (x->s[m].data_at + x->s[m].csize <= at) lo = m + 1; else hi = m;
        }
        const z2s *s = lo < x->ns ? &x->s[lo] : NULL;
        size_t k;
        if (!s || at < s->data_at) {
            uint64_t end = s ? s->data_at : x->container_size, cat = at;
            if (lo) cat = at - (x->s[lo - 1].data_at + x->s[lo - 1].csize) + (x->s[lo - 1].content_at + x->s[lo - 1].usize);
            k = end - at < n ? (size_t)(end - at) : n;
            if (rd(e->content, cat, o, k) != VG_OK) { seterr(err, errlen, "zip: the content does not read"); return VG_ERR; }
        } else if (x->v3 && !s->cipher && s->tail == s->csize) {
            /* (ZIP 3) a RAW stream: its bytes from the record */
            uint64_t off = at - s->data_at;
            k = s->csize - off < n ? (size_t)(s->csize - off) : n;
            if (rd(e->record, s->rec_at + (s->rec_n - s->csize) + off, o, k) != VG_OK) { seterr(err, errlen, "zip: the record does not read"); return VG_ERR; }
        } else if (s->cipher) {
            /* (ZIP 4) an encrypted stream: its header from the record, then its unit's bytes encrypted */
            uint64_t off = at - s->data_at;
            k = s->csize - off < n ? (size_t)(s->csize - off) : n;
            if (off < s->hdr) {
                if (k > s->hdr - off) k = (size_t)(s->hdr - off);
                if (rd(e->record, s->rec_at + s->rec_n - s->hdr + off, o, k) != VG_OK) { seterr(err, errlen, "zip: the record does not read"); return VG_ERR; }
            } else if (cipher_read(e, lo, off - s->hdr, o, k, err, errlen) != VG_OK) return VG_ERR;
        } else {
            uint64_t off = at - s->data_at;
            if (open_unit(e, lo, err, errlen) != VG_OK) return VG_ERR;
            k = s->csize - off < n ? (size_t)(s->csize - off) : n;
            if (vgu_cursor_read(e->cur, off, o, k, err, errlen) != VG_OK) { e->cur_stream = UINT64_MAX; return VG_ERR; }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

const vg_plugin vg_plugin_zip2 = {
    VG_PLUGIN_ABI, "ZIP", 2,
    "PKZIP archive, stored and deflated members; deflate made again by zlib where it can be (the zlib family), else kept as its tokens",
    zip_recognise, zip_list, zip2_decode, zip2_encoded_size, zip2_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip2_record_kept
};

const vg_plugin vg_plugin_zip3 = {
    VG_PLUGIN_ABI, "ZIP", 3,
    "PKZIP archive as version 2, and a member whose deflate stream does not inflate to its stated size kept as it is "
    "(Crysis's terraintexture.pak), the rest decoded",
    zip_recognise, zip3_list, zip3_decode, zip2_encoded_size, zip2_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip2_record_kept
};

const vg_plugin vg_plugin_zip4 = {
    VG_PLUGIN_ABI, "ZIP", 4,
    "PKZIP archive as version 3, and members encrypted with a key their game ships to every copy decrypted, the key kept "
    "in the record (Savage XR's newerth.zip: ZipCrypto; Crysis Warhead's level.pak: CryEngine 2's method 6)",
    zip_recognise, zip4_list, zip4_decode, zip4_encoded_size, zip4_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip4_record_kept
};

/* ---- record_kept (vgplugin.h). ZIP 1 keeps every stream's token record (kept); the bytes after a stream inside its
 * compressed size are layout. ZIP 2 to 4: each stream's unit by vgu_record_kept (a family unit 0, a token, model or 7-Zip
 * unit kept), its tail and ZipCrypto header layout; a RAW stream (ZIP 3 and 4: damaged, its bytes kept whole) all its
 * record bytes. The index, keys and cipher states are layout. ---- */
static uint64_t zip_record_kept(const vg_reader *record)
{
    char err[160];
    unsigned char t[TRAILER];
    zindex x;
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK) return UINT64_MAX;
    if (load_index(record, rd64(t + 16), &x, err, sizeof err) != VG_OK) { free_index(&x); return UINT64_MAX; }
    uint64_t kept = 0, at = 0;
    for (uint64_t i = 0; i < x.ns; ++i) {
        const zstream *s = &x.s[i];
        if (s->tail_at < at) { kept = UINT64_MAX; break; }
        kept += s->tail_at - at;
        at = s->tail_at + (s->csize - s->used);
    }
    free_index(&x);
    return kept;
}
static uint64_t zip2_kept(const vg_reader *record, int want)
{
    char err[160];
    unsigned char t[TRAILER2];
    z2index x;
    if (record->size < TRAILER2 || rd(record, record->size - TRAILER2, t, TRAILER2) != VG_OK) return UINT64_MAX;
    if (load_index2(record, rd64(t + 16), want, &x, err, sizeof err) != VG_OK) { free_index2(&x); return UINT64_MAX; }
    uint64_t kept = 0;
    for (uint64_t i = 0; i < x.ns && kept != UINT64_MAX; ++i) {
        const z2s *s = &x.s[i];
        uint64_t k;
        if (x.v3 && !s->cipher && s->csize && s->tail == s->csize) k = s->rec_n;           /* a RAW stream */
        else k = vgu_record_kept(record, s->rec_at, s->rec_n - s->hdr - s->tail);
        kept = k == UINT64_MAX ? UINT64_MAX : kept + k;
    }
    free_index2(&x);
    return kept;
}
static uint64_t zip2_record_kept(const vg_reader *record) { return zip2_kept(record, 0); }
static uint64_t zip4_record_kept(const vg_reader *record) { return zip2_kept(record, 4); }
/* (ZIP 5: family units only, 0; its damaged members' bytes are the content's, not the record's. ZIP 6: family and 7-Zip
 * units, both exact: 0. A record holding another kind does not open, and counts as vgu_record_kept says.) */
static uint64_t zip5_record_kept(const vg_reader *record) { return zip2_kept(record, 5); }
static uint64_t zip6_record_kept(const vg_reader *record) { return zip2_kept(record, 6); }

const vg_plugin vg_plugin_zip5 = {
    VG_PLUGIN_ABI, "ZIP", 5,
    "PKZIP archive as version 4, with no fallback: a damaged deflate member (it does not inflate to its stated size, as in "
    "Crysis's terraintexture.pak) is listed as \"<name>.deflate\", its bytes as shipped in the content; every other stream "
    "made again by the zlib family or the archive refused, as is a member encrypted with a key it does not know or "
    "of a method it does not read",
    zip_recognise, zip5_list, zip5_decode, zip5_encoded_size, zip5_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip5_record_kept
};

/* arc-7zdeflate */
const vg_plugin vg_plugin_zip6 = {
    VG_PLUGIN_ABI, "ZIP", 6,
    "PKZIP archive as version 5 (no fallback: damaged deflate members as \"<name>.deflate\", unknown keys refused), each "
    "deflate stream made again exactly by the zlib family or by 7-Zip's Deflate (today's levels and 7-Zip 9.20's), or the "
    "archive refused",
    zip_recognise, zip6_list, zip6_decode, zip6_encoded_size, zip6_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip6_record_kept
};
/* (end arc-7zdeflate) */

/* version 7 (arc-cutshort): see VERSION 7 at the top of this file */
static int zip_cut(const vg_reader *c, uint64_t *need)
{
    uint64_t eocd;
    unsigned char e22[22], b[46];
    if (c->size < 4 || rd(c, 0, b, 4) != VG_OK || rd32(b) != 0x04034b50) return 0;
    if (find_eocd(c, &eocd, e22)) return 0;
    uint64_t at = 0;
    for (uint64_t steps = 0; steps < 2ull * VG_MAX_MEMBERS + 2; ++steps) {
        const uint64_t left = c->size - at;
        if (left < 4) {
            unsigned char t[3];
            if (left && rd(c, at, t, (size_t)left) != VG_OK) return 0;
            if (left >= 1 && t[0] != 'P') return 0;
            if (left >= 2 && t[1] != 'K') return 0;
            *need = at + 22;
            return 1;
        }
        if (rd(c, at, b, 4) != VG_OK) return 0;
        const uint32_t sig = rd32(b);
        if (sig == 0x04034b50) {
            if (left < 30) { *need = at + 30; return 1; }
            if (rd(c, at, b, 30) != VG_OK) return 0;
            const unsigned flags = rd16(b + 6), nl = rd16(b + 26), xl = rd16(b + 28);
            const uint64_t hdr = 30 + (uint64_t)nl + xl;
            if (left < hdr) { *need = at + hdr; return 1; }
            uint64_t csize = rd32(b + 18);
            int z64 = 0;
            if (csize == 0xFFFFFFFFu) {
                /* the zip64 extra field (0x0001): the uncompressed size, then the compressed size */
                unsigned char *x = malloc(xl ? xl : 1);
                int found = 0;
                if (x && (!xl || rd(c, at + 30 + nl, x, xl) == VG_OK))
                    for (size_t i = 0; i + 4 <= xl;) {
                        const unsigned id = rd16(x + i), sz = rd16(x + i + 2);
                        if (i + 4 + sz > xl) break;
                        if (id == 1 && sz >= 16) { csize = rd64(x + i + 12); found = 1; break; }
                        i += 4 + (size_t)sz;
                    }
                free(x);
                if (!found) return 0;
                z64 = 1;
            }
            if ((flags & 8) && csize == 0) return 0;
            const uint64_t data = at + hdr;
            if (csize > c->size - data) { *need = data + csize; return 1; }
            at = data + csize;
            if (flags & 8) {
                uint64_t d = z64 ? 20 : 12;
                const uint64_t l2 = c->size - at;
                if (l2 >= 4 && rd(c, at, b, 4) == VG_OK && rd32(b) == 0x08074b50) d += 4;
                if (d > l2) { *need = at + d; return 1; }
                at += d;
            }
        } else if (sig == 0x02014b50) {
            if (left < 46) { *need = at + 46; return 1; }
            if (rd(c, at, b, 46) != VG_OK) return 0;
            const uint64_t len = 46 + (uint64_t)rd16(b + 28) + rd16(b + 30) + rd16(b + 32);
            if (left < len) { *need = at + len; return 1; }
            at += len;
        } else return 0;
    }
    return 0;
}

static int zip7_recognise(const vg_reader *c)
{
    uint64_t need;
    return zip_recognise(c) || zip_cut(c, &need);
}

static int zip7_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t need;
    if (zip_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return zip6_list(c, fn, user, err, errlen);
}

static int zip7_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (zip_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return zip6_decode(c, content, record, err, errlen);
}

const vg_plugin vg_plugin_zip7 = {
    VG_PLUGIN_ABI, "ZIP", 7,
    "PKZIP archive as version 6 (no fallback), and a zip cut short (local entries from byte 0 with no end record, running "
    "past the file's end) refused as \"cut short: the format says N bytes, the file has M\"",
    zip7_recognise, zip7_list, zip7_decode, zip6_encoded_size, zip6_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip6_record_kept
};

/* VERSION 8 (arc-deflatezoo, 28 December): version 7 (every exact path of versions 5 to 7: stored members, the zlib
 * family, 7-Zip's Deflate, damaged members as "<path>.deflate", the game keys, zip64, descriptors, bytes before the
 * archive, unknown keys and methods refused, the cut-short refusal) and two more exact deflate encoders, tried after
 * 7-Zip's for a stream neither the family nor 7-Zip makes: Go's compress/flate (unit kind 6: Go's archive/zip writes
 * with it; a stream that ends as Go's Close ends it) and Info-ZIP's deflate (unit kind 7: zip, and the tools built on its
 * code: Paradox's DLC zipper "made by 2.0" is level 5 of a MEDIUM_MEM, DEFL_UNDETERM build). Its record, layout ZIP/8,
 * is ZIP/6's with the trailer "VGZIPRC8" and units of kinds 2, 5, 6 and 7. Only version 8 closes ZIP/8 records. An
 * Info-ZIP stream is made with Info-ZIP's window starting as zeros (a member a run's earlier files would change is
 * refused). record_kept: 0 for all four kinds. */
static int zip8_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (zip_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return zip_decode_v(c, content, record, 8, err, errlen);
}
static uint64_t zip8_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 8, err, errlen);
}
static void *zip8_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 8, err, errlen);
}
static uint64_t zip8_record_kept(const vg_reader *record) { return zip2_kept(record, 8); }

const vg_plugin vg_plugin_zip8 = {
    VG_PLUGIN_ABI, "ZIP", 8,
    "PKZIP archive as version 7 (no fallback, cut short refused), each deflate stream made again exactly by the zlib "
    "family, 7-Zip's Deflate, Go's compress/flate or Info-ZIP's deflate, or the archive refused",
    zip7_recognise, zip7_list, zip8_decode, zip8_encoded_size, zip8_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip8_record_kept
};

/* VERSION 9 (arc-deflatezoo, 29 December): version 8 (every exact path of versions 5 to 8: stored members, the zlib
 * family, 7-Zip's Deflate, Go's compress/flate, Info-ZIP's deflate, damaged members as "<path>.deflate", the game keys,
 * zip64, descriptors, bytes before the archive, unknown keys and methods refused, the cut-short refusal), its family
 * search also trying the family's ENGINE 3, Microsoft's deflate (zfamily.h: zlib's decisions with the string at window
 * index 0 matchable), after every other engine. Excel's workbooks are zlib level 1 at memLevel 9 with a sync flush at
 * the end, and Excel matches a content's first byte where zlib cannot (Age of Empires II's Forgotten Empires: the two
 * copies of "Calculate gatherers wood-marathon.xlsx", whose printerSettings1.bin starts with a run of zeros). Its
 * record, layout ZIP/9, is ZIP/8's with the trailer "VGZIPRC9" and family units that may name engine 3; only version 9
 * closes ZIP/9 records, and an engine-3 unit in a record of an older layout is refused. record_kept: 0 for every kind
 * it writes (2, 5, 6 and 7). */
static int zip9_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (zip_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return zip_decode_v(c, content, record, 9, err, errlen);
}
static uint64_t zip9_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 9, err, errlen);
}
static void *zip9_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 9, err, errlen);
}
static uint64_t zip9_record_kept(const vg_reader *record) { return zip2_kept(record, 9); }

const vg_plugin vg_plugin_zip9 = {
    VG_PLUGIN_ABI, "ZIP", 9,
    "PKZIP archive as version 8 (no fallback, cut short refused), each deflate stream made again exactly by the zlib "
    "family (Microsoft's deflate among its engines), 7-Zip's Deflate, Go's compress/flate or Info-ZIP's deflate, or the "
    "archive refused",
    zip7_recognise, zip7_list, zip9_decode, zip9_encoded_size, zip9_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip9_record_kept
};

/* VERSION 10 (arc-oldzip, 29 December): version 9 (every exact path of versions 5 to 9: stored members, the zlib family
 * with its engine 3, 7-Zip's Deflate, Go's compress/flate, Info-ZIP's deflate, damaged members as "<path>.deflate", the
 * game keys, zip64, descriptors, bytes before the archive, unknown keys and methods refused, the cut-short refusal) and
 * one more exact deflate encoder, WINZIP'S (deflate.h's VGU_X_WZ), tried after Info-ZIP's first setting and before
 * 7-Zip's for a stream the family does not make.
 * WHAT MADE THEM. WinZip's deflate is Info-ZIP's lazy deflate (dizip.h) with its own configuration table: "normal"
 * (general purpose bit flag 0) is good 8, lazy 16, nice 258, chain 32, and "maximum" (flags 2) is Info-ZIP level 9's
 * row, 32, 258, 258, 4096; DEFL_UNDETERM's end, a 32 KiB hash and literal buffer, and Info-ZIP's window CARRIED from the
 * file compressed before: its window is a static array that each file's reads overwrite only as far as they go, so a
 * match near a stream's end compares the bytes the files before left past it. Found from the files themselves, by
 * running the Info-ZIP model with every lazy configuration against their members (their headers: made by 2.0 on FAT,
 * Win32 stat modes 0100666 and 040777 above the DOS attributes, folders listed), then the window from file to file:
 * American McGee's Alice's base/pak0.pk3, pak1_large.pk3 and pak1_small.pk3 (2000: 13,061 deflated members, 491 MB),
 * Quake III Arena's point-release pk3s (pak1 to pak3, pak5 to pak7, missionpack pak1 and pak2: normal and maximum
 * members side by side), Sub Culture's 3dfx/grtvgr.exe (a WinZip Self-Extractor, made by 5.0 on NTFS: the same encoder)
 * and No One Lives Forever's Game/NOLFTools001.exe (all maximum): every member made again bit for bit.
 * THE RECORD, layout ZIP/10, is ZIP/9's with the trailer "VGZIPR10" and Info-ZIP units that may be of body version 2
 * (deflate.h: the configuration and the carried flag; every one version 10 writes is carried). The carried window is
 * not kept: the encoder makes it from the content of the streams before, in archive order (every stream that is not
 * damaged), from the last stream of 65536 bytes or more before it, which fills the window whatever was there (dizip.h's
 * dizip_wpush, the reads and slides alone, no compression). Only version 10 closes ZIP/10 records, and an Info-ZIP unit
 * of body version 2 in an older layout is refused. record_kept: 0 for every kind it writes (2, 5, 6 and 7). */
static int zip10_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (zip_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return zip_decode_v(c, content, record, 10, err, errlen);
}
static uint64_t zip10_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 10, err, errlen);
}
static void *zip10_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 10, err, errlen);
}
static uint64_t zip10_record_kept(const vg_reader *record) { return zip2_kept(record, 10); }

const vg_plugin vg_plugin_zip10 = {
    VG_PLUGIN_ABI, "ZIP", 10,
    "PKZIP archive as version 9 (no fallback, cut short refused), each deflate stream made again exactly by the zlib "
    "family (Microsoft's deflate among its engines), 7-Zip's Deflate, Go's compress/flate, Info-ZIP's deflate or WinZip's "
    "(Info-ZIP's code with WinZip's configurations, the window carried from member to member), or the archive refused",
    zip7_recognise, zip7_list, zip10_decode, zip10_encoded_size, zip10_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip10_record_kept
};

/* VERSION 11 (arc-zipmakers, 29 December): version 10 (every exact path of versions 5 to 10: stored members, the zlib
 * family with its engine 3, 7-Zip's Deflate, Go's compress/flate, Info-ZIP's deflate, WinZip's with the window carried,
 * damaged members as "<path>.deflate", the game keys, zip64, descriptors, bytes before the archive, unknown keys and
 * methods refused, the cut-short refusal) and one more exact deflate encoder, MINIZ'S tdefl (dmz.h, deflate.h's
 * VGU_X_MZ: unit kind 9), tried after Go's and before Info-ZIP's for a stream the family does not make.
 * WHAT MADE THEM. Torch, the asset extractor of Ship of Harkinian's ports, writes their .o2r archives with miniz 1.15's
 * mz_zip_writer_add_mem at MZ_BEST_COMPRESSION (level 9: 768 probes, lazy parsing): Super Mario 64's sm64.o2r
 * (Ghostship), Mario Kart 64's mk64.o2r (SpaghettiKart), Star Fox 64's sf64.o2r (Starship), Ocarina of Time's oot.o2r and
 * oot-mq.o2r (Ship of Harkinian): "made by 0.0", version needed 2.0 for a deflated member and 0 for a stored one, no
 * extra fields, members in the order the extractor's threads finished them. ZDoom's zipdir (GZDoom, Raze, UZDoom: raze.pk3,
 * uzdoom.pk3, brightmaps.pk3, game_support.pk3, game_widescreen_gfx.pk3, lights.pk3; "made by 2.0 on FAT", flags 2) writes
 * level 9 streams that are miniz's too (zipdir is GPL and was not read: its members were compared to this encoder's,
 * every one equal). Found by building Torch's miniz (public domain, readable) and miniz 3.1.2 (MIT) and compressing each
 * member's content again: every deflated member of the eleven archives is made bit for bit.
 * THE RECORD, layout ZIP/11, is ZIP/10's with the trailer "VGZIPR11" and units that may be of kind 9 (varints: the
 * encoder's version, its flags, the stream's two sizes). Only version 11 closes ZIP/11 records; a kind 9 unit in an
 * older layout is refused. Seeking in a miniz unit: the stream is made from its start (or from the cursor's copies of
 * the encoder's state, kept every MiB of output); there is no restart point inside a stream. record_kept: 0 for every
 * kind it writes (2, 5, 6, 7 and 9). */
static int zip11_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (zip_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return zip_decode_v(c, content, record, 11, err, errlen);
}
static uint64_t zip11_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 11, err, errlen);
}
static void *zip11_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 11, err, errlen);
}
static uint64_t zip11_record_kept(const vg_reader *record) { return zip2_kept(record, 11); }

const vg_plugin vg_plugin_zip11 = {
    VG_PLUGIN_ABI, "ZIP", 11,
    "PKZIP archive as version 10 (no fallback, cut short refused), each deflate stream made again exactly by the zlib "
    "family (Microsoft's deflate among its engines), 7-Zip's Deflate, Go's compress/flate, miniz's tdefl (Ship of "
    "Harkinian's .o2r archives, ZDoom's zipdir), Info-ZIP's deflate or WinZip's, or the archive refused",
    zip7_recognise, zip7_list, zip11_decode, zip11_encoded_size, zip11_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip11_record_kept
};

/* VERSION 12 (arc-zipmakers2, 30 December): version 11 (every exact path of versions 5 to 11: stored members, the zlib
 * family with its engine 3, 7-Zip's Deflate, Go's compress/flate, miniz's tdefl, Info-ZIP's deflate, Tribes' Info-ZIP
 * setting and WinZip's with the window carried, damaged members as "<path>.deflate", the game keys, zip64, descriptors,
 * bytes before the archive, unknown keys and methods refused, the cut-short refusal) and one more exact deflate encoder,
 * CLOUDFLARE'S ZLIB fork (zcf.h, deflate.h's VGU_X_CFZ: unit kind 10), tried after every other encoder (but miniz when it
 * comes last), or right after the family while the stream before was its.
 * WHAT MADE THEM. fastutil 8.5.15's jar (VidyaGodLibraries/javalibs; Bnd under JDK 21.0.2, "Oracle Corporation", 2024): its
 * 12,901 deflated members are none of zlib's, zlib-ng's (2.0.7 to 2.2.4), Intel's zlib's or the other encoders'; built as
 * an oracle, Cloudflare's fork (branch gcc.amd64) at level 6 makes 12,841 of them, and all 12,901 when longest_match's
 * nice length is not cut to the lookahead and one deflater serves the whole jar (java.util.zip's ZipOutputStream resets
 * it between entries and keeps its window), so a member's last matches compare the bytes the members before left past
 * its end. That window is the one Info-ZIP's reads and slides leave (zcf.h), so it is version 10's carried image (izimg):
 * no new state. fastutil 8.5.18's jar (JDK 24.0.1): 12,979 of 12,981 (two members differ mid-stream): refused.
 * THE RECORD, layout ZIP/12, is ZIP/11's with the trailer "VGZIPR12" and units that may be of kind 10 (varints: the
 * fork's version, level, windowBits, memLevel, strategy, nocap, carried, the stream's two sizes). Only version 12 closes
 * ZIP/12 records; a kind 10 unit in an older layout is refused. Seeking in a kind 10 unit: the stream is made from its
 * start (or from the cursor's copies of the fork's state, kept every MiB of output); no restart point inside a stream.
 * record_kept: 0 for every kind it writes (2, 5, 6, 7, 9 and 10). Recognition and listing are version 11's. */
static int zip12_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (zip_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return zip_decode_v(c, content, record, 12, err, errlen);
}
static uint64_t zip12_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 12, err, errlen);
}
static void *zip12_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 12, err, errlen);
}
static uint64_t zip12_record_kept(const vg_reader *record) { return zip2_kept(record, 12); }

const vg_plugin vg_plugin_zip12 = {
    VG_PLUGIN_ABI, "ZIP", 12,
    "PKZIP archive as version 11 (no fallback, cut short refused), each deflate stream made again exactly by the zlib "
    "family, 7-Zip's Deflate, Go's compress/flate, miniz's tdefl, Info-ZIP's deflate, WinZip's or Cloudflare's zlib fork "
    "(java.util.zip jars), or the archive refused",
    zip7_recognise, zip7_list, zip12_decode, zip12_encoded_size, zip12_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip12_record_kept
};

/* VERSION 13 (31 December): version 12 (every exact path of versions 5 to 12: stored members, the zlib family with its
 * engine 3, 7-Zip's Deflate, Go's compress/flate, miniz's tdefl, Info-ZIP's deflate, Tribes' Info-ZIP setting and WinZip's
 * with the window carried, Cloudflare's zlib fork, damaged members as "<path>.deflate", the game keys, zip64, descriptors,
 * bytes before the archive, unknown keys and methods refused, the cut-short refusal) and more exact deflate encoders.
 * Two agents add to it on their own branches (arc-zipgame, arc-winrarzip); the coordinator merges them into one ZIP 13 whose
 * encoders are the union: each adds its bits to ZIP13_* above, the one place where version 13 differs in what it tries.
 * (arc-winrarzip) the zlib family's ENGINES 4 AND 5 (zfamily.h: zlib 1.1's decisions, and with the block truncation tried
 * every 8192 symbols), searched after the family's other engines. WHAT MADE THEM. Dishonored's UDKRedis.zip (appended to Binaries/Redist/UE3Redist.exe; "made by 4.5", NTFS times in both
 * headers: DotNetZip). DotNetZip's Ionic.Zlib is a port of jzlib, which keeps zlib 1.1's _tr_tally whole: the block
 * truncation test runs every 8192 symbols. Every one of the 82 deflated members is level 9, memLevel 8, made by engine 5:
 * 70 as one stream, the 12 of 512 KiB or more by DotNetZip's ParallelDeflateOutputStream, whose 64 KiB segments are
 * each compressed by a fresh deflater and end with a sync flush, which is a zlib full flush every 65,536 bytes (the full
 * flush forgets the window), then the empty last block of Z_FINISH. Found with zold.c's engine 5 run over each member:
 * all 82 equal (scripts kept in the arc-winrarzip report).
 * (second round) and INFO-ZIP'S DEFLATE WITH THE FAR LAZY RULE (dizip.h's lazy_far 16384, lazy_gap 1500; deflate.h's
 * VGU_X_IZFAR): SWAT 4's SDK zip (Info-ZIP zip 2.x for Win32, -9), Starsiege: Tribes' 286 zips and 130 of Savage's 132
 * (level 6), DEFL_UNDETERM, the window carried, or none, or the window without the last 1 to 64 members; decode keeps the
 * windows before the last 64 streams for it.
 * (arc-zipgame) Far Cry's level1.pak files (2004, three makers besides PKZIP's):
 *   - Levels/Carrier, Cooler and Training (made by 2.0, flags 2, internal attribute 1, external 0x81800020): zlib 1.0's
 *     deflate at level 9 and memLevel 9 with a lazy rule of its own (zfar.h: a far match one byte longer does not replace
 *     a pending one when it reaches 1500 or more farther back): unit kind 12 (VGU_X_ZFAR);
 *   - Levels/Rebellion (flags 0, internal attribute 1): Info-ZIP's deflate with WinZip's "normal" configuration, hash and
 *     literal bits 15, DEFL_UNDETERM, zeros before each member and matches reaching up to 32768 back where Info-ZIP's stop
 *     at 32506: unit kind 13 (VGU_X_IZFW; dizip.h's max_dist);
 *   - Levels/Treehouse's hidetreehouse.bai (its other members are already exact): Info-ZIP's level 6 with hash bits 15, a
 *     16 KiB literal buffer and DEFL_UNDETERM: a kind 7 unit of body version 1 (VGU_X_IZ6U).
 * THE RECORD, layout ZIP/13, is ZIP/12's with the trailer "VGZIPR13", units that may be of kinds 11, 12 and 13 (their bodies
 * in deflate.h), family units that may name engines 4 and 5, and Info-ZIP units of body version 3. Only version 13 closes
 * ZIP/13 records; ZIP 12 refuses them, and any of those in a record of an older layout. Seeking in a kind 12 or 13 unit: the
 * stream is made from its start (or from the cursor's copies of the encoder's state, kept every MiB of output); no restart
 * point inside a stream. record_kept: 0 for every kind it writes. Recognition and listing are version 12's (version 7's):
 * the converter needs nothing new. */
static int zip13_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (zip_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return zip_decode_v(c, content, record, 13, err, errlen);
}
static uint64_t zip13_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 13, err, errlen);
}
static void *zip13_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 13, err, errlen);
}
static uint64_t zip13_record_kept(const vg_reader *record) { return zip2_kept(record, 13); }

const vg_plugin vg_plugin_zip13 = {
    VG_PLUGIN_ABI, "ZIP", 13,
    "PKZIP archive as version 12 (no fallback, cut short refused), each deflate stream made again exactly by the zlib "
    "family (zlib 1.1's ports among its engines: DotNetZip), 7-Zip's Deflate, Go's compress/flate, miniz's tdefl, "
    "Info-ZIP's deflate (also with the far lazy rule of SWAT 4's and Tribes' zippers), WinZip's, Cloudflare's zlib fork "
    "or the makers of Far Cry's level paks, or the archive refused",
    zip7_recognise, zip7_list, zip13_decode, zip13_encoded_size, zip13_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip13_record_kept
};

/* ZIP 14 (arc-zipgame, 31 December): version 13 (every exact path of it, and so of every version before) plus PKZIP 2.50 for
 * Win32's deflate at its normal setting, a stream of one block made again exactly from its content (dpk25.h: unit kind 15,
 * VGU_X_PK25, tried after every other encoder): EA's webhelp.jar (RoboHelp's WebHelp applet in Need for Speed Underground 2
 * and Most Wanted, SimCity 4, FIFA 2005, FIFA 12, Battlefield 2 and 2142: made by 2.5 on FAT, flags 0, the 32-byte local
 * NTFS extra), all 92 of its streams. How the encoder was found: PKZIP25.EXE run as a black box under Wine on probe files
 * built one change at a time (dpk25.h). A stream of more than one block, PKZIP's stored blocks and its fast and maximum
 * settings are not made: such an archive is refused as before.
 * THE RECORD, layout ZIP/14, is ZIP/13's with the trailer "VGZIPR14" and units that may also be of kind 15 (varints
 * VGPK25_VERSION, the setting, the content and stream sizes; then the tail). Only version 14 closes ZIP/14 records; ZIP 13
 * refuses them, and a kind 15 unit in a record of an older layout. Seeking in a kind 15 unit: the stream is made whole from
 * its content (one block holds at most a few MiB of content) and read from memory. record_kept: 0 for every kind it writes.
 * Recognition and listing are version 13's (version 7's): the converter needs nothing new. */
static int zip14_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (zip_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return zip_decode_v(c, content, record, 14, err, errlen);
}
static uint64_t zip14_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 14, err, errlen);
}
static void *zip14_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoder_open_v(content, record, 14, err, errlen);
}
static uint64_t zip14_record_kept(const vg_reader *record) { return zip2_kept(record, 14); }

const vg_plugin vg_plugin_zip14 = {
    VG_PLUGIN_ABI, "ZIP", 14,
    "PKZIP archive as version 13 (no fallback, cut short refused), each deflate stream made again exactly by the zlib "
    "family (zlib 1.1's ports among its engines: DotNetZip), 7-Zip's Deflate, Go's compress/flate, miniz's tdefl, "
    "Info-ZIP's deflate (also with the far lazy rule of SWAT 4's and Tribes' zippers), WinZip's, Cloudflare's zlib fork, "
    "the makers of Far Cry's level paks or PKZIP 2.50's normal setting in one block, or the archive refused",
    zip7_recognise, zip7_list, zip14_decode, zip14_encoded_size, zip14_encoder_open, zip2_encode, zip2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zip14_record_kept
};
