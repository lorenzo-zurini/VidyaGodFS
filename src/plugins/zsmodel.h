/* zsmodel.h - a zstd frame again from its content and a small correction, when no adapted encoder makes it: the MODEL
 * unit of the ZSTD plugins (zstd.c, kind 2).
 *
 * The frame is read to its parts with the plugin's own decoder (zsdec.c): the frame header, then per block its
 * type and size, and per compressed block its literals section (raw, RLE, Huffman with a new tree or the last block's, one
 * stream or four, the tree's description) and its sequences (literal length, match length and offset value as sent: a
 * repeat code or an offset), with how each of the three codes is sent (predefined, RLE, FSE with its normalized counts,
 * or the last block's table). The block is written again from those parts, the content and the dictionary, and compared:
 * the coding itself leaves no choice beyond those parts, so any encoder's block is modelled. The model holds only
 * what the content does not say.
 *
 * What it keeps is coded against PREDICTIONS with an adaptive binary range coder (dmodel.c's: LZMA's coder, two
 * adaptation rates mixed):
 *   - per block: its type, its size (the window's or 128 KiB, else whole), whether it is the last;
 *   - per compressed block its sequences, against a match finder over the dictionary's content and the frame's (3-byte
 *     hash chains): per position of a literal run whether the match starts there (in the context of the longest match
 *     there and at the next position, the repeat match there and the run so far); whether it is a repeat code (in the
 *     context of the three repeat matches against the finder's candidates) and which; else its offset as its rank among
 *     the PARETO candidates (nearest first, each longer than every nearer one: what a match finder offers), longest
 *     first, else among every chain position that matches, else whole; then its length as how much shorter it is than
 *     the longest match at that offset;
 *   - its entropy choices as sent, each against what most encoders send: the literals' type (in the context of the last
 *     block's), header size and stream count (zstd's rule for their count), the tree's description (or "the last one
 *     sent again"), the sequence count's bytes, each code's encoding type and its normalized counts (or "the last ones
 *     again"), and the state each FSE stream ends in (every libzstd's: the last symbol's first state). The streams are
 *     made by the plugin's own Huffman and FSE coders (zswrite.c);
 *   - the checksum, when the frame has one, as the content's XXH64 or whole.
 * Literals and match bytes are never in the body: they come from the content.
 *
 * BODY (a model unit's bytes in the ZSTD record): ZSM_VERSION; the frame's size and its content's size (varints); the
 * frame header's size and its bytes, as they are; then the range-coded bytes. Only integers: every build makes the same
 * bytes. A change to the predictor, the contexts or their order needs a new ZSM_VERSION with the old one kept for the
 * records made.
 *
 * zsm_make makes a body only when zsm_build gives the frame back bit for bit from it (checked before it returns). */
#ifndef VG_ZSMODEL_H
#define VG_ZSMODEL_H

#include "zsdec.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZSM_VERSION 1
#define ZSM_CONTENT_MAX (64u << 20)        /* a frame's content, at most, for a model unit (the finder: 5 bytes a byte) */
#define ZSM_FRAME_MAX (64u << 20)          /* a frame's bytes, at most */

typedef struct zsm_stats {
    uint64_t blocks, compressed, sequences, literals;   /* what the frame holds */
    uint64_t seq_predicted;                             /* sequences the finder predicted whole */
} zsm_stats;

/* The frame f[0, nf) whose content is c[0, nc) (dict: its dictionary, or NULL). 1: made
 * (*body malloc'd, *nbody its size); 0: not made (why in err); -1: out of memory. st may be NULL. */
int zsm_make(const unsigned char *f, size_t nf, const unsigned char *c, size_t nc, const zsd_dict *dict,
             unsigned char **body, size_t *nbody, zsm_stats *st, char *err, size_t errlen);

/* The frame again: out[0, nf) from a body, the content and the dictionary. 0: made; -1: refused (err). */
int zsm_build(const unsigned char *body, size_t nbody, const unsigned char *c, size_t nc, const zsd_dict *dict,
              unsigned char *out, size_t nf, char *err, size_t errlen);

/* What a body says without building: its version is this build's, and the frame's and content's sizes. 0 or -1. */
int zsm_check(const unsigned char *body, size_t nbody, uint64_t *nf, uint64_t *nc);

#ifdef __cplusplus
}
#endif

#endif /* VG_ZSMODEL_H */
