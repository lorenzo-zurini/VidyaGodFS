/* zfamily.h - the ZLIB FAMILY: deflate streams that zlib's own deflate makes again from their content.
 *
 * Many deflate streams were made by zlib (Python's zipfile, Java, InstallShield, Inno Setup's zlib chunks, the MSZIP
 * blocks of some cabinet makers) or by code that decides as zlib does (Info-ZIP's zip at -1 and -9 makes zlib's bytes at
 * memLevel 9). Such a stream is fully described by the SETTING zlib was called with: deflateInit2's level (1..9),
 * windowBits (9..15, a raw stream's), memLevel (1..9) and strategy (default, filtered, Huffman only, RLE, fixed), the
 * FLUSH pattern (Z_FINISH once, or a Z_SYNC_FLUSH or Z_FULL_FLUSH after every so many content bytes), and whether the
 * bytes before the stream were its preset dictionary (MSZIP's carried window). A family record is that setting: a few
 * bytes instead of the stream's tokens.
 *
 * The CALL PATTERN is part of the setting: content goes to deflate() in PIECES that end at every multiple of VGZ_PIECE
 * bytes and at every flush point, each piece in one call (called again while its output buffer of VGZ_OBUF bytes fills),
 * the last piece with Z_FINISH. Decode checks a stream under exactly this pattern and the encoder makes it again under
 * exactly this pattern, so they agree even where zlib's bytes would depend on how it is called.
 *
 * Another zlib can make other bytes from the same setting. So:
 *   - a family record keeps a KNOWN-ANSWER check: the CRC-32 of a built-in 96 KiB text (generated here, never changed)
 *     deflated with its setting, by the zlib that decoded it. An encoder opening a record makes it again with this build's
 *     zlib and refuses the record (VG_ERR, with both zlib versions in the reason) when they differ.
 *   - a family record keeps a CRC-32 of every VGZ_SEG bytes of the stream. The encoder gives no byte of a segment until
 *     it has made the whole segment and its CRC is the record's: a zlib that passes the known-answer check but differs
 *     somewhere later is refused there, never wrong bytes.
 * The predictor was checked with zlib VGZ_ZLIB_CHECKED (the build's own, stated in every refusal).
 *
 * ENGINES. A setting also names the deflate that makes it: 0, the system zlib (every record ZIP 2 and CAB 2 make); 1,
 * zlib 1.0's decisions (zold.c: this build's own port of zlib's deflate, with zlib 1.0.x's block truncation every 4096
 * symbols and without the later cap of nice_match at the input's end); 2, the same truncation with the cap. Old
 * InstallShield volumes need 1 and 2. The engine is part of the record (bits 4 and 5 of the setting's flags byte: builds
 * without engines 1 and 2 refuse such records, since they require those bits to be zero) and of its known-answer check.
 * A search tries engines 1 and 2 only when it is made with VGZ_OLD_ZLIB (vgz_search_new_flags), so the searches and
 * records of the plugins that do not ask stay exactly as they were.
 *
 * The search (vgz_search) is bounded: the survey of a stream (deflate.h) rules out what cannot have made it (distances
 * longer than a window; a first block that is not the last one ends when zlib's symbol buffer fills, which fixes
 * memLevel, and no block holds more symbols than that buffer; matches of distance 1 only, no matches, fixed blocks only,
 * the sync markers a flush leaves, padding bits that are not zero). Each remaining setting is tried on the first 2 KiB
 * of content, then on the first 16000 bytes (their tokens compared with the stream's, or all of its bytes when the stream
 * is that short), then as itself over the first 256 KiB (every byte it has made by then must be the stream's); at most
 * six that pass all three are checked over the whole stream, each as soon as it passes, and the first that makes it bit
 * for bit is the record. A try that already made the whole stream (short streams) is its check. Settings that made
 * earlier streams of the same decode are tried first. Until 16 streams of a decode have had every setting tried and none
 * found, every stream gets every setting; after that only the earlier ones and the common ones (levels 6, 9 and 1, the
 * two likeliest memLevels, the default strategy, a 32 KiB window). Levels 4 to 9 are not tried on a stream with a match
 * zlib drops there (3 bytes from more than 4096 back; with the filtered strategy, 5 bytes or fewer).
 *
 * The FAST CHECK: once a stream of a decode was found, the latest setting found is run along the next stream's survey
 * (the one inflate that also writes its content). When it makes the stream bit for bit, and is the setting the search
 * would try first, it is the record, and nothing else runs: one inflate and one deflate per stream, as a rebuild costs.
 * When it does not, its first differing byte stops it and the search goes on as above (without checking it again).
 */
#ifndef VG_ZFAMILY_H
#define VG_ZFAMILY_H

#include "deflate.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VGZ_ZLIB_CHECKED "1.4"        /* the zlib the predictor and its tests were checked with */

#define VGZ_PIECE 65536u              /* the call pattern: content bytes per deflate() call at most */
#define VGZ_OBUF 65536u               /* its output buffer */
#define VGZ_SEG (256u << 10)          /* a family record keeps a CRC-32 of every this many bytes of the stream */

enum { VGZ_FINISH = 0, VGZ_SYNC = 1, VGZ_FULL = 2 };
enum { VGZ_ENGINE_ZLIB = 0, VGZ_ENGINE_ZLIB10 = 1, VGZ_ENGINE_ZLIB10_CAP = 2, VGZ_ENGINE_MSO = 3, VGZ_ENGINE_ZLIB11 = 4,
       VGZ_ENGINE_ZLIB11T = 5 };
#define VGZ_OLD_ZLIB 1u                /* vgz_search_new_flags: also try engines 1 and 2, zlib 1.0's decisions */
/* (arc-deflatezoo) ENGINE 3, MICROSOFT'S: zlib 1.4's deflate (zold.c, with the cap and without the truncation) where the
 * string at window index 0 can be matched, as Microsoft Office's deflate does. Excel's workbooks (.xlsx, Office Open XML
 * zips: flags 6, made-by 4.5, dates of 1980) hold members that are zlib level 1 at memLevel 9 with one sync flush at the
 * end, then Z_FINISH; a member whose content starts with a run (printerSettings1.bin) is matched from its second byte
 * at distance 1, which zlib never does (its NIL is 0). Searches try it only when made with VGZ_MSO_ZLIB (ZIP 9), after
 * the others; its records say engine 3 (bits 4 and 5 of the flags byte), which builds without it refuse. */
#define VGZ_MSO_ZLIB 4u
/* (arc-smallclosed2) ENGINE 4, ZLIB 1.1'S: zold.c with the cap and the block truncation (engine 2's) and without the
 * carried insert (zold.c's vg_noinsert): the last two positions of a deflate() call's input are never put in the hash
 * chains, as zlib 1.1.4 and earlier did. It differs from engine 2 only where the input comes in several calls (a flush
 * pattern, or more than VGZ_PIECE bytes). Jazz Jackrabbit 2's files: level 9, a sync flush every 16384 bytes. Searches
 * try it only when made with VGZ_ZLIB11 (JJ2 2), after the others; its records say engine 4 (bits 4 to 6 of the flags
 * byte), which builds without it refuse (they require bit 6 to be zero). */
#define VGZ_ZLIB11 8u
/* (arc-zipmakers2) ENGINE 5, ZLIB 1.1 WITH TRUNCATE_BLOCK: engine 4 with the block truncation tried every 8192 symbols
 * instead of every 4096 (zold.c's vg_trunc8k): zlib 1.1.1 to 1.2.x built with TRUNCATE_BLOCK and the tally as a function,
 * and the ports of zlib that keep _tr_tally whole (jzlib, zlib.net, DotNetZip). A community Jazz Jackrabbit 2 tileset
 * (FreeDesertPlatformer.j2t): level 9, memLevel 8, one call. Searches try it only when made with VGZ_ZLIB11T (JJ2 3),
 * after the others; its records say engine 5 (bits 4 to 6 of the flags byte), which builds without it refuse. */
#define VGZ_ZLIB11T 16u
/* A flush at the content's END ONLY (every = VGZ_EVERY_END, flush_end 1): the whole content in its pieces, the last one
 * with the flush, then Z_FINISH with no input; a stream that never had its Z_FINISH (a gzip member left open, gzip.c)
 * is that stream without the empty last block Z_FINISH adds. One setting for every stream so made, whatever its size
 * (every = the stream's size would be another setting per stream). Searches made with VGZ_END_FLUSH record a stream whose
 * one sync marker ends its content so; the others keep every = its size, as before (their records do not change). No
 * search ever recorded every = 2^40 before this (a content that large), so it changes no earlier record; a build without
 * it refuses such a record (its known-answer check differs). */
#define VGZ_END_FLUSH 2u
#define VGZ_EVERY_END (1ull << 40)

typedef struct vgz_setting {
    uint8_t level;                    /* 1..9 */
    uint8_t wbits;                    /* 9..15 (deflateInit2's windowBits is its negative: raw deflate) */
    uint8_t memlevel;                 /* 1..9 */
    uint8_t strategy;                 /* zlib's: 0 default, 1 filtered, 2 Huffman only, 3 RLE, 4 fixed */
    uint8_t flush;                    /* VGZ_FINISH, VGZ_SYNC or VGZ_FULL */
    uint8_t flush_end;                /* with a flush: when the content ends on a flush point it is flushed there too,
                                         then finished with no more input */
    uint8_t dict;                     /* the stream's history (the bytes before it) was its preset dictionary */
    uint64_t every;                   /* with a flush: the content bytes from one flush point to the next
                                         (VGZ_EVERY_END: the end is the only one) */
    uint8_t engine;                   /* VGZ_ENGINE_ZLIB (the system zlib), VGZ_ENGINE_ZLIB10, _ZLIB10_CAP, _MSO, _ZLIB11 or _ZLIB11T (zold.c) */
} vgz_setting;

int vgz_setting_valid(const vgz_setting *s);
/* the setting in words, for messages */
void vgz_describe(const vgz_setting *s, char *buf, size_t n);
/* The known-answer check of a setting with this build's zlib: the CRC-32 of the built-in text deflated with it. */
int vgz_kat(const vgz_setting *s, uint32_t *crc);

/* ---- decode ------------------------------------------------------------------------------------------------------- */

/* One decode's search, across its streams (what made earlier streams is tried first). vgz_search_new is
 * vgz_search_new_flags(0): the system zlib only. */
vgz_search *vgz_search_new(void);
vgz_search *vgz_search_new_flags(unsigned flags);
void vgz_search_free(vgz_search *s);
/* What a search has done (for tests and measurements): the streams the latest hit made in the survey's own pass (the
 * fast check), the settings tried on a stream's first bytes, and the checks that inflated a stream again to deflate it
 * whole (short streams need none: their tries made them whole). */
void vgz_search_counts(const vgz_search *s, uint64_t *fast, uint64_t *tries, uint64_t *checks);

typedef struct vgz_found {
    vgz_setting setting;
    uint32_t kat;
    uint64_t used, produced;
    uint32_t *crc;                    /* ceil(used / VGZ_SEG) of them (malloc'd: the caller frees) */
    size_t ncrc;
    int content_written;              /* the stream's inflated bytes went to the content (whether or not it was found) */
} vgz_found;

/* Tries the family on vgu_decode's stream. 1: found (f filled, the content written); 0: not found (when
 * f->content_written the content is already written, else nothing is); -1: an error the decode must stop for (a writer
 * failed, out of memory), err set. */
int vgz_decode(vgz_search *s, const vgu_decode_args *a, vgz_found *f, char *err, size_t errlen);

/* A family unit's body (after its kind byte): the setting (5 bytes: level, windowBits, memLevel, strategy, then the flush
 * pattern in bits 0-1, flush_end in bit 2, dict in bit 3, the engine in bits 4-6 (6: arc-smallclosed2's engine 4); and `every` as a varint with a flush), the known-
 * answer CRC, the content and stream sizes as varints, then the segment CRCs. */
#define VGZ_BODY_HEAD_MAX 48
size_t vgz_put_head(unsigned char *p, const vgz_found *f);
/* parses a body at record [at, end): its fields, and where its CRCs and its end are */
int vgz_get_body(const vg_reader *record, uint64_t at, uint64_t end, vgz_setting *s, uint32_t *kat, uint64_t *produced,
                 uint64_t *used, uint64_t *crc_at, uint64_t *body_end, char *err, size_t errlen);

/* ---- encode ------------------------------------------------------------------------------------------------------- */

/* An encoder of family streams: a deflate state run forward over the content, copies of it kept as checkpoints (at
 * most VGZ_MAX_CP, made every VGZ_CP_SPACING bytes of output and twice as far apart each time they fill up), the last
 * verified segment, and the known-answer checks already made (up to 64 settings). Under 8 MiB in all. */
#define VGZ_MAX_CP 16
#define VGZ_CP_SPACING (1u << 20)
typedef struct vgz_cursor vgz_cursor;

vgz_cursor *vgz_cursor_new(void);
void vgz_cursor_free(vgz_cursor *c);
/* VG_OK when this build's zlib gives kat for s (kept for the next time), else VG_ERR with why */
int vgz_cursor_check(vgz_cursor *c, const vgz_setting *s, uint32_t kat, char *err, size_t errlen);
/* Starts on a stream: its content [content_at, content_at + content_n), the hist_n content bytes before it (the
 * dictionary, when the setting has one), its used bytes, and its segment CRCs (read from record at crc_at). */
int vgz_cursor_open(vgz_cursor *c, const vg_reader *content, uint64_t content_at, uint64_t content_n, uint64_t hist_n,
                    const vgz_setting *s, uint32_t kat, uint64_t used, const vg_reader *record, uint64_t crc_at,
                    char *err, size_t errlen);
/* the stream's bytes [off, off + n), off + n <= used */
int vgz_cursor_read(vgz_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* VG_ZFAMILY_H */
