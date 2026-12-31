/* dsegz.h - A DEFLATE STREAM MADE OF INDEPENDENT SEGMENTS (deflate.h's unit kind 11, VGU_SEGZ; arc-winrarzip, 31 December).
 *
 * Some encoders cut their input into segments of a fixed size and compress each one with a fresh deflater, ending it
 * with a sync flush (an empty stored block, so every segment ends on a byte), and close the stream with the empty last
 * block that zlib's Z_FINISH writes after it (03 00). The segments share nothing: no window, no hash chains, no Huffman
 * statistics. DotNetZip's ParallelDeflateOutputStream (Ionic.Zip, used for members of 512 KiB or more) is such an encoder
 * with segments of 64 KiB, each made by Ionic.Zlib, a port of jzlib that keeps zlib 1.1's _tr_tally whole (the block
 * truncation test every 8192 symbols): the zlib family's engine 5 (zfamily.h, zold.c's vgzold_new_ex3). Found on
 * Dishonored's UDKRedis.zip: its 12 members of 512 KiB or more are level 9, memLevel 8, segments of 65,536 bytes, made
 * this way bit for bit (each segment equal to a fresh engine-5 deflater's with Z_SYNC_FLUSH, which is also a zlib full
 * flush every 65,536 bytes of one deflater).
 *
 * The parameters: the engine (4 or 5, zfamily.h's VGZ_ENGINE_ZLIB11 and VGZ_ENGINE_ZLIB11T), zlib's level, memLevel and
 * strategy (windowBits 15), and the segment size. A unit also keeps each segment's compressed size: they are where its
 * restart points are (a segment is made from the content alone, so any byte of the stream is one segment's work away).
 *
 * Seeking: every segment is a restart point. */
#ifndef VG_DSEGZ_H
#define VG_DSEGZ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DSEGZ_VERSION 1
#define DSEGZ_SEG_MAX (1u << 20)      /* the largest segment a unit may name */

typedef struct dsegz_params {
    uint32_t engine;                  /* 4 or 5 (zfamily.h) */
    uint32_t level;                   /* 1..9 */
    uint32_t memlevel;                /* 1..9 */
    uint32_t strategy;                /* 0..2 (zlib 1.1 had no RLE or fixed strategy) */
    uint32_t seg;                     /* content bytes per segment, 1..DSEGZ_SEG_MAX */
} dsegz_params;

/* 1 when this build makes segments with these parameters */
int dsegz_makes(const dsegz_params *p);
/* room enough for one segment of n content bytes */
size_t dsegz_bound(size_t n);
/* one segment: n content bytes compressed by a fresh deflater ending with a sync flush, into out (cap bytes); its size,
 * or (size_t)-1 when out of memory or cap is too small */
size_t dsegz_segment(const dsegz_params *p, const uint8_t *in, size_t n, uint8_t *out, size_t cap);
/* the bytes that close the stream after its last segment (Z_FINISH with no input after a sync flush) */
#define DSEGZ_END_N 2u
extern const uint8_t DSEGZ_END[DSEGZ_END_N];

#ifdef __cplusplus
}
#endif

#endif /* VG_DSEGZ_H */
