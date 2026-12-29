/* lz4x.h - LZ4 for the plugins: blocks and frames decoded, and blocks made again exactly as three releases of the lz4
 * library made them: the LZ4 block and frame formats (lz4_Block_format.md, lz4_Frame_format.md), the encoders adapted
 * from those releases (lz4x.c keeps their licence).
 *
 * DECODING. A BLOCK is sequences of a token (literal count in its high 4 bits, match length minus 4 in its low 4; 15
 * continues in bytes of 255 and a last byte below 255), the literals, a 2-byte little-endian offset (1 to 65535, back
 * from the current output) and the match; the last sequence has literals only and ends the block. A FRAME is the magic
 * 0x184D2204, FLG (version 01 in bits 6-7, bit 5 independent blocks, bit 4 block checksums, bit 3 a content size, bit 2
 * a content checksum), BD (bits 4-6 the block size id 4-7: 64 KiB, 256 KiB, 1 MiB, 4 MiB), the content size (8 bytes,
 * when flagged), a header check byte (the second byte of XXH32 of FLG..content size, seed 0), then blocks (a 4-byte
 * size, bit 31: stored as they are), a zero end mark and the content's XXH32 when flagged. A skippable frame (magic
 * 0x184D2A5x, a 4-byte size, that many bytes) decodes to nothing. The decoders accept every well-formed block, refuse
 * everything else (an offset of 0 or before the history, a length past either end, a block that does not end on its
 * last literals), and produce exactly the bytes the format defines.
 *
 * ENCODING: the decisions of the match finders of lz4 r117 (April 2014), r131 (June 2015) and 1.9.4 (August 2022), each
 * reproduced bit for bit (the plugins' records name a release and a setting, never the bytes):
 *   R117  the "fast" compressor over a linked stream (LZ4_compress_continue): a 4096-entry table of the last position
 *         per hash of 4 bytes; a search that steps 1 for its first 61 misses, then 1 more per 64 misses; a match found is
 *         extended back, never to the stream's first byte nor before the window's start; after a match the position two
 *         bytes before its end is put in the table and the position at its end tried at once.
 *   R131  the hash-chain compressor (LZ4HC, levels 3 to 16: 2^(level-1) attempts per search, 15-bit hash, chains capped
 *         at 65535) with its three-match lazy parse, and LZ4F_compressFrame's frames: the block size reduced to the
 *         smallest that holds the input, independent blocks when one block holds it, each block coded into at most its
 *         size minus 1 bytes (with the compressor's own conservative room checks) or else stored.
 *   R131F the fast compressor of r131's LZ4_compress_default on a 64-bit build (lz4x_r131_fast: a 5-byte hash for both
 *         tables, the search ending 12 bytes before the end).
 *   V194  the fast compressor of LZ4_compress_default (a 16-bit table of 8192 entries by a 4-byte hash below 65547
 *         input bytes, else a 32-bit table of 4096 by a 5-byte hash; 65 steps of 1, then 1 more per 64 misses) and the
 *         optimal parser of LZ4HC levels 10 to 12 (prices in bytes, its chain swap and repeated-byte analysis).
 * Where the releases read past the data they were given (r117's table holds positions as offsets from where the stream
 * began) the same positions are used, so the bytes never depend on memory around the input.
 */
#ifndef VG_LZ4X_H
#define VG_LZ4X_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* the most an encoder here writes for n input bytes (any release, a block) */
#define LZ4X_BOUND(n) ((size_t)(n) + (size_t)(n) / 255u + 16u)

uint32_t lz4x_xxh32(const void *p, size_t n, uint32_t seed);

/* One block src[0, n) decoded into dst (at most cap bytes); matches may reach `hist` bytes before dst. The bytes made,
 * or -1 when the block is not well-formed or makes more than cap. */
long lz4x_block_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t cap, size_t hist);

/* The frame (or skippable frame) at src[0, n), which must end exactly at n, decoded into dst (at most cap bytes): its
 * decoded size, or SIZE_MAX. Frames with block checksums are refused (as lz4 r131 refuses them). */
size_t lz4x_frame_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t cap);

typedef struct lz4x lz4x;   /* tables (allocated as each encoder first needs them; about 400 KiB for the HC ones) */
lz4x *lz4x_new(void);
void lz4x_free(lz4x *x);

/* ---- lz4 r117: a linked stream (each block's matches reach the stream's earlier blocks) ----
 * lz4x_r117_reset starts a stream; lz4x_r117_block codes the next n bytes (n <= maxblock, the largest block the
 * stream was started for) into out (LZ4X_BOUND(n) bytes): its size, or -1. The stream keeps its blocks in a window of
 * 64 KiB + maxblock bytes, moved down (its last 64 KiB kept) when a block does not fit after it, as r117's
 * LZ4_slideInputBuffer does: where that happens decides how far back a match may be extended. */
int lz4x_r117_reset(lz4x *x, size_t maxblock);
long lz4x_r117_block(lz4x *x, const unsigned char *p, size_t n, unsigned char *out);

/* ---- lz4 r131: LZ4F_compressFrame ---- */
typedef struct lz4x_fprefs {
    int level;                 /* 3-16 (higher counts as 16); below 3 r131 uses its fast compressor: not made here */
    unsigned bsid;             /* the block size id asked for: 4-7 (0: 4) */
    int independent;           /* 1: independent blocks, 0: linked */
    int checksum;              /* 1: the content's XXH32 after the end mark */
    int content_size;          /* 1: the content size in the header (left out for no bytes, as r131 does) */
} lz4x_fprefs;
/* the most lz4x_r131_frame writes for n bytes */
size_t lz4x_r131_frame_bound(size_t n);
/* the frame of src[0, n) into out (cap >= lz4x_r131_frame_bound(n)): its size, or SIZE_MAX */
size_t lz4x_r131_frame(lz4x *x, const unsigned char *src, size_t n, const lz4x_fprefs *p, unsigned char *out, size_t cap);
/* one block as r131's LZ4_compress_HC_extStateHC makes it, into at most cap bytes: its size, or 0 when it does not fit */
size_t lz4x_r131_hc(lz4x *x, const unsigned char *src, size_t n, int level, unsigned char *out, size_t cap);

/* ---- lz4 r131: one block as its LZ4_compress_default made it on a 64-bit build (cap >= LZ4X_BOUND(n)): its size, or
 * -1 (arc-smallclosed2) ---- */
long lz4x_r131_fast(lz4x *x, const unsigned char *src, size_t n, unsigned char *out, size_t cap);

/* ---- lz4 1.9.4: one block, with room for its bound (cap >= LZ4X_BOUND(n)) ----
 * level 0: LZ4_compress_default; 10, 11, 12: LZ4_compress_HC at that level. Its size, or -1 (another level, n of 2 GiB
 * or more, too little room). */
long lz4x_v194(lz4x *x, const unsigned char *src, size_t n, int level, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZ4X_H */
