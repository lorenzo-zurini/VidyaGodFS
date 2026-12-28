/* dizip.h - INFO-ZIP'S DEFLATE ENCODER, EXACT: a deflate stream made again from its content and a few parameters, bit
 * for bit as Info-ZIP's deflate.c and trees.c make it (zip, and the programs built on the same code by Jean-loup
 * Gailly: the gzip-style deflate with lazy matching, TOO_FAR, and a block cut early when its first 4096, 8192, ...
 * symbols compress well). deflate.h's unit kind 7 (VGU_IZIP). Its record is the parameters and two sizes.
 *
 * THE PARAMETERS are the build's and the run's, as Info-ZIP's sources name them:
 *   level      1..9 (configuration_table; 1..3 deflate_fast, 4..9 the lazy deflate);
 *   hash_bits  13, 14 or 15 (SMALL_MEM, MEDIUM_MEM, the default);
 *   lit_bits   13, 14 or 15: LIT_BUFSIZE = 1 << lit_bits (a block holds at most LIT_BUFSIZE - 1 symbols);
 *   undeterm   1: compiled with DEFL_UNDETERM, the older behaviour: strings are hashed and searched up to the end of
 *              the window whatever the lookahead (nice_match is not cut to the lookahead), so the bytes past the
 *              content's end in the window (stale bytes) can change a match at the very end; 0: zip 2.3 and later;
 *   read16     1: the first read is WSIZE bytes (16-bit builds, MAXSEG_64K), 0: 2 * WSIZE (32-bit builds).
 * The window starts as an image the caller gives (Info-ZIP's window is a static array: zeros for the first file a run
 * compresses, then what the files before left in it) or as zeros.
 *
 * WHERE THEY WERE FOUND: Paradox's DLC zips "made by 2.0" (Europa Universalis IV, Crusader Kings II: 2019 to 2024):
 * their blocks end at 16383 symbols or at a multiple of 4096 (Info-ZIP's ct_tally cut), the parse is level 5's, and the
 * last matches of some members use bytes 32 KiB before the end (the window's stale upper half), as only DEFL_UNDETERM
 * does. Info-ZIP zip 3.0's own source built with -DMEDIUM_MEM -DDEFL_UNDETERM, run at -5, makes every member of
 * them (checked on the zips). See dizip.c.
 *
 * STREAMING. The encoder pulls its content in order and gives the stream a piece at a time; it holds Info-ZIP's state
 * (a 64 KiB window, 32 Ki chain links and 2^hash_bits heads, one block's symbols): under 400 KiB. A stream is made
 * from its start only; dizip_save and dizip_restore copy the state between pieces.
 */
#ifndef VG_DIZIP_H
#define VG_DIZIP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIZIP_VERSION 1
#define DIZIP_WINDOW 65536u

typedef struct dizip_params {
    uint32_t level;        /* 1..9 */
    uint32_t hash_bits;    /* 13..15 */
    uint32_t lit_bits;     /* 13..15 */
    uint32_t undeterm;     /* 0 or 1 */
    uint32_t read16;       /* 0 or 1 */
} dizip_params;

/* 1 when this build makes streams with these parameters */
int dizip_makes(const dizip_params *p);

typedef int (*dizip_pull_fn)(void *ctx, uint8_t *buf, size_t n);
typedef struct dizip dizip;

/* An encoder over content_n bytes; window: DIZIP_WINDOW bytes the window starts as, or NULL for zeros. */
dizip *dizip_new(const dizip_params *p, uint64_t content_n, const uint8_t *window, dizip_pull_fn pull, void *ctx);
void dizip_free(dizip *e);
/* 1: a piece (n may be 0 before the end); 0: done; -1: the pull failed or out of memory */
int dizip_more(dizip *e, const uint8_t **out, size_t *n);
uint64_t dizip_out_pos(const dizip *e);
/* The window as the encoder leaves it after the whole stream (what the next file Info-ZIP compresses starts from);
 * valid once dizip_more returned 0. */
const uint8_t *dizip_window(const dizip *e);

typedef struct dizip_snap dizip_snap;
dizip_snap *dizip_save(const dizip *e);
void dizip_snap_free(dizip_snap *s);
uint64_t dizip_snap_out_pos(const dizip_snap *s);
uint64_t dizip_snap_pull_from(const dizip_snap *s);
dizip *dizip_restore(const dizip_snap *s, dizip_pull_fn pull, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* VG_DIZIP_H */
