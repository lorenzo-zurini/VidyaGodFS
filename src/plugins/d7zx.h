/* d7zx.h - 7-ZIP'S DEFLATE ENCODER, EXACT: a deflate stream made again from its content and four parameters, bit for
 * bit as 7-Zip's Deflate encoder makes it (7z -tgzip, -tzip -mm=Deflate, the 7z format's Deflate coder). deflate.h's
 * unit kind 5 (VGU_7ZX). Its record is the parameters and two sizes: no tokens, no corrections, no block lengths.
 *
 * The parameters are 7-Zip's own: the algorithm (-ma: 1 normal, the optimal parser; 0 fast), the fast bytes (-mfb,
 * 3..258), the passes (-mpass, 1..15) and the match finder's cycles (-mmc; 7-Zip's default is 16 + fb / 2). Its levels
 * are these settings: -mx1 to -mx4 are algorithm 0 with 32 fast bytes and one pass; -mx5 and -mx6 algorithm 1, 32 fast
 * bytes, one pass; -mx7 and -mx8 64 fast bytes, 3 passes; -mx9 128 fast bytes, 10 passes (all found by running 7-Zip
 * 26.06 with each level and with the options spelled out, outputs compared; see d7zx.c).
 * 7-Zip 19.00 sets the same; 7-Zip 9.20 kept the cycles at 32 at every level (its -mx7 is 64, 3, 32 and its -mx9 128,
 * 10, 32), and makes 36 of Horn of the Abyss's maps at -mx9. Every rule of the encoder holds for all three releases.
 *
 * HOW IT WAS MADE. 7-Zip is under the LGPL; its source was never opened, read or searched. Every rule in d7zx.c was found
 * by DIFFERENTIAL TESTING: 7-Zip's binaries run as black boxes in scratch, their streams parsed block by block and token
 * by token and compared with this encoder's, each difference explained by a rule and the rule checked on other inputs.
 * d7zx.c says, for each rule, how it was found. It starts from d7z.c (unit kind 4, the emulation with corrections,
 * written the same way), whose finder and Huffman builder are adapted from the LZMA SDK (public domain).
 *
 * STREAMING. The encoder pulls its content in order (a callback) and gives the stream out a block at a time; it holds
 * the match finder (512 KiB), a window of the content (1 MiB) and one block's matches and tokens, whatever the stream's
 * size: there is no limit on a stream's size but 2^64. A stream is made from its start only (7-Zip's match finder state
 * is the whole history), so there is no restart point inside a stream; d7zx_save and d7zx_restore copy the encoder's
 * state at a block boundary so a cursor can keep a few in memory (never in a record).
 *
 * VERSIONS. What the parameters mean is D7ZX_VERSION: a change to any rule is a new version beside the old one.
 */
#ifndef VG_D7ZX_H
#define VG_D7ZX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define D7ZX_VERSION 1

typedef struct d7zx_params {
    uint32_t algo;          /* 1: normal (the optimal parser), 0: fast */
    uint32_t fb;            /* fast bytes, 3..258 */
    uint32_t passes;        /* 1..15 */
    uint32_t mc;            /* match finder cycles, 1..65535 */
} d7zx_params;

/* the parameters of a 7-Zip level (1..9), as 7-Zip 26.06 sets them */
void d7zx_level(int level, d7zx_params *p);
/* VG_OK-like: 0 when this build makes streams with them */
int d7zx_params_valid(const d7zx_params *p);
/* 1 when this build makes streams with these parameters (d7zx_new takes them), else 0 */
int d7zx_makes(const d7zx_params *p);

/* Pulls the next n content bytes into buf (all of them: the encoder never asks past the content's size). 0, or -1. */
typedef int (*d7zx_pull_fn)(void *ctx, uint8_t *buf, size_t n);

typedef struct d7zx d7zx;

/* An encoder over content_n bytes. NULL: out of memory or invalid parameters. */
d7zx *d7zx_new(const d7zx_params *p, uint64_t content_n, d7zx_pull_fn pull, void *ctx);
void d7zx_free(d7zx *e);
/* The next piece of the stream: *out and *n (valid until the next call). 1: a piece (n may be 0 before the end);
 * 0: the stream is done (n = 0); -1: the pull failed or out of memory. */
int d7zx_more(d7zx *e, const uint8_t **out, size_t *n);
/* The stream's bytes given so far (all of them once d7zx_more returned 0). */
uint64_t d7zx_out_pos(const d7zx *e);
/* The content bytes the encoder pulled so far. */
uint64_t d7zx_in_pos(const d7zx *e);

/* A copy of the encoder's state between two pieces (malloc'd, about 600 KiB), and an encoder made from one: it pulls
 * again from content offset d7zx_snap_pull_from(s), so the caller points its pull there first. */
typedef struct d7zx_snap d7zx_snap;
d7zx_snap *d7zx_save(const d7zx *e);
void d7zx_snap_free(d7zx_snap *s);
uint64_t d7zx_snap_out_pos(const d7zx_snap *s);
uint64_t d7zx_snap_pull_from(const d7zx_snap *s);
d7zx *d7zx_restore(const d7zx_snap *s, d7zx_pull_fn pull, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* VG_D7ZX_H */
