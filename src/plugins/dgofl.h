/* dgofl.h - GO'S COMPRESS/FLATE ENCODER, EXACT: a deflate stream made again from its content and its level, bit for bit
 * as Go's standard library compress/flate makes it (flate.NewWriter, Write, Close; compress/zlib and archive/zip wrap
 * the same encoder). deflate.h's unit kind 6 (VGU_GOFL). Its record is the level and two sizes: no tokens, no
 * corrections.
 *
 * WHICH GO. The encoder of Go 1.8 to Go 1.26 (2017 to 2026): levels -2 (HuffmanOnly), 0 (NoCompression), 1 (BestSpeed,
 * the Snappy-like deflatefast), 2 to 9 (hash chains; 4 to 9 lazy), -1 meaning 6. Their sources (compress/flate's
 * deflate.go, deflatefast.go, huffman_bit_writer.go, huffman_code.go, token.go) differ across those releases only in
 * form, but for one thing: before some release, BestSpeed reset its table once its offsets passed 2^30 (resetAll)
 * where later ones shift them (shiftOffsets); this port does the later, so a level 1 stream past 1 GiB of content made
 * by an early release is not made. Go 1.27 replaced the encoder (klauspost/compress's levels): its streams are another
 * encoder's and are not made here. Every stream ends as Close ends it: an empty final stored block.
 *
 * HOW IT WAS MADE. Adapted from Go's compress/flate (BSD-style licence, notice in dgofl.c), Go 1.26.0's source, kept
 * decision for decision, and checked against the real Go 1.8, 1.12, 1.16, 1.21 and 1.26 encoders (their sources built
 * with the installed Go and run on the same inputs, every level).
 *
 * STREAMING. The encoder pulls its content in order (a callback) and gives its stream out a piece at a time; it holds
 * Go's own state (a 64 KiB window, the 128 Ki-entry hash heads and 32 Ki chain, at most one block's tokens): about
 * 900 KiB whatever the stream's size. A stream is made from its start only (the hash chains are its whole history), so
 * there is no restart point inside a stream; dgofl_save and dgofl_restore copy the encoder's state between two pieces
 * so a cursor can keep a few in memory (never in a record).
 *
 * VERSIONS. What a level means is DGOFL_VERSION: a change to any rule is a new version beside the old one.
 */
#ifndef VG_DGOFL_H
#define VG_DGOFL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DGOFL_VERSION 1

/* 1 when this build makes streams of this level (-2..9; -1 is 6), else 0 */
int dgofl_makes(int level);

/* Pulls the next n content bytes into buf (all of them: the encoder never asks past the content's size). 0, or -1. */
typedef int (*dgofl_pull_fn)(void *ctx, uint8_t *buf, size_t n);

typedef struct dgofl dgofl;

/* An encoder of `level` over content_n bytes. NULL: out of memory or a level not made. */
dgofl *dgofl_new(int level, uint64_t content_n, dgofl_pull_fn pull, void *ctx);
void dgofl_free(dgofl *e);
/* The next piece of the stream: *out and *n (valid until the next call). 1: a piece (n may be 0 before the end);
 * 0: the stream is done (n = 0); -1: the pull failed or out of memory. */
int dgofl_more(dgofl *e, const uint8_t **out, size_t *n);
/* The stream's bytes given so far. */
uint64_t dgofl_out_pos(const dgofl *e);

/* A copy of the encoder's state between two pieces (malloc'd, under 1 MiB), and an encoder made from one: it pulls
 * again from content offset dgofl_snap_pull_from(s), so the caller points its pull there first. */
typedef struct dgofl_snap dgofl_snap;
dgofl_snap *dgofl_save(const dgofl *e);
void dgofl_snap_free(dgofl_snap *s);
uint64_t dgofl_snap_out_pos(const dgofl_snap *s);
uint64_t dgofl_snap_pull_from(const dgofl_snap *s);
dgofl *dgofl_restore(const dgofl_snap *s, dgofl_pull_fn pull, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* VG_DGOFL_H */
