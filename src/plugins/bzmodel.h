/* bzmodel.h - ANY bzip2 block again from its content and a small correction: the bzip2 MODEL (the BZIP2 plugin's version
 * 2 uses it for the streams bzip2 1.0.8 does not make again: 7-Zip's, lbzip2's, other encoders').
 *
 * Everything in a bzip2 block but the entropy coder's choices follows from the block's bytes: the run-length coding of the
 * input (RLE1), the Burrows-Wheeler transform (unique, but for the original pointer of a block that repeats itself), the
 * move-to-front and zero-run coding, the block's CRC. What an encoder chooses: where blocks end (the plugin's index keeps
 * each block's content length), the longest run RLE1 makes (bzip2 255 bytes, 7-Zip 259), the number of Huffman tables
 * (2-6), each table's code lengths, the table (selector) for each group of 50 symbols, and how the code lengths are
 * written (from which 5-bit start). So a block is kept as a BODY of what a PREDICTOR does not guess, range coded:
 *
 *   - The predictor runs an encoder's table procedure over the block's symbols: the initial tables (bzip2's partition of
 *     the symbol counts), then ITERS rounds of "each group to its cheapest table, each table built again from the counts
 *     of its groups" with a BUILDER: bzip2 1.0's BZ2_hbMakeCodeLengths (0) or 7-Zip's Huffman_Generate (1, the counts' zeros
 *     made ones first), the longest code MAX_LEN, a group whose cheapest tables tie going to the lowest of them or (TIES)
 *     the highest. bzip2 1.0 is (0, 17, 4, lowest); 7-Zip (every version seen, 9.x to 26) is (1, 16, 4, lowest); Apache
 *     commons-compress (Java) is (0, 20, 4, highest). Its last tables are the predicted CODE LENGTHS, its last selectors
 *     the EMULATED selectors.
 *   - The code lengths are coded as their differences from the predicted ones (zero nearly always: an encoder builds its
 *     final tables from the counts under its final selectors, as the predictor does).
 *   - Each selector as its RANK in a list of the tables: the emulated selector first, then the table that codes the group
 *     cheapest under the block's actual code lengths, then the others by that cost (in the context of whether the first
 *     two agree). An exact emulation costs nothing; another encoder's selectors are still mostly the cheapest.
 *
 * BODY (range coded with LZMA's binary coder, two adaptation rates mixed, as dmodel.c's), in this order: the builder (1
 * bit), TIES (1), MAX_LEN - 1 (5 bits), ITERS - 1 (4 bits), randomised (1), RLE1's longest run 259 (1), the original
 * pointer given (1, then 24 bits; else the sort's), the used-byte map given (1, then 256 bits; else the bytes the block
 * holds), the number of tables (3 bits); the code lengths: all as predicted (1), else per table as predicted (1), else
 * per symbol its difference (zero or not in the context of the predicted length and the symbol before, then its sign
 * and size); per table the start given (1, then 5 bits; else its first length); the selectors: all the emulated ones
 * (1), else per group its rank. Only integers: every build makes the same bytes.
 *
 * VERSIONS. The predictor, the contexts, their first probabilities and the order of the decisions are what a body means:
 * a change to any of them needs a new VGBM_VERSION (and a new BZIP2 plugin version) with the old kept beside it.
 */
#ifndef VG_BZMODEL_H
#define VG_BZMODEL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VGBM_VERSION 1
#define VGBM_NBLOCK_MAX 900000u            /* a block's RLE1 bytes, at most (bzip2's block size 9) */
#define VGBM_CONTENT_MAX (64u << 20)       /* a block's content, at most (RLE1 makes at most about 46.6 MB of 900000) */
#define VGBM_BLOCK_BYTES_MAX (5u << 20)    /* a block's bits, at most, in bytes (900001 symbols of 20 bits are 2.25 MB) */

typedef struct vgbm_params {
    unsigned builder;                      /* 0 bzip2 1.0's, 1 7-Zip's */
    unsigned max_len;                      /* 1..20 (and 2^max_len at least the block's alphabet) */
    unsigned iters;                        /* 1..16 */
    unsigned ties;                         /* a group's cost tied: 0 the lowest table (bzip2, 7-Zip), 1 the highest */
} vgbm_params;

typedef struct vgbm vgbm;
vgbm *vgbm_new(void);
void vgbm_free(vgbm *m);

/* Parses the block whose magic is at bit `bit` of src (src holds nbits bits and 8 bytes of slack after them), in a stream
 * of block size `level` (1-9), as bzip2 1.0.8's decompressor reads it. 0: read: its bits' length, its CRC as the stream
 * gives it, and its content (*content: inside m, valid until the next call); -1: not read (why in err). */
int vgbm_parse(vgbm *m, const unsigned char *src, uint64_t nbits, uint64_t bit, unsigned level, uint64_t *blen,
               uint32_t *crc, const unsigned char **content, size_t *cn, char *err, size_t errlen);

/* After a parse: a body for the block, *hint the parameters tried first (search: try a wide set too), and the block made
 * again from its content and that body bit for bit. 1: made (*body inside m, valid until the next call; *hint the
 * parameters chosen); 0: not (why in err); -1: out of memory. */
int vgbm_model(vgbm *m, vgbm_params *hint, int search, const unsigned char **body, size_t *nbody, char *err, size_t errlen);

/* The block's bits from its content and its body: *bits inside m (bit 0 its first, valid until the next call), *blen, and
 * its CRC (computed from the content). 0, or -1 (the body does not read, or out of memory; why in err). */
int vgbm_emit(vgbm *m, const unsigned char *content, size_t cn, unsigned level, const unsigned char *body, size_t nbody,
              const unsigned char **bits, uint64_t *blen, uint32_t *crc, char *err, size_t errlen);

/* What the last vgbm_model chose (for tests and reports): parameters, selectors not emulated, lengths not predicted. */
typedef struct vgbm_stats { vgbm_params p; uint64_t groups, sel_missed, lens, lens_missed; unsigned ngroups; } vgbm_stats;
void vgbm_last(const vgbm *m, vgbm_stats *st);

#ifdef __cplusplus
}
#endif

#endif /* VG_BZMODEL_H */
