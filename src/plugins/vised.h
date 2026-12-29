/* vised.h - MindVision Installer VISE's deflate (the compressor of VISE for Windows' archives: Oni's ONISETUP.EXE, Project
 * IGI's setup.exe, Quake III Arena's update checkers), made again exactly from the decoded bytes. Our own code over zold.c
 * (zlib 1.0's deflate decisions, adapted zlib code under its own licence).
 *
 * WHAT IT IS (arc-vise, 12-29), found from the streams themselves: the installers' stub prints "Static trees will be
 * used (ERROR)" and "FlushBlock" (a deflate of the gzip/zlib 1.0 lineage, built in), its blocks end at 4,096-symbol
 * multiples (zlib 1.0's and gzip's block truncation) or at 32,767 symbols (a 32 KiB symbol buffer). Every one of the 14
 * file streams of the four real installers is made bit for bit by zlib 1.0's deflate at level 9 (lazy, max_lazy 258,
 * nice 258, chain 4,096, matches of 3 farther than 4,096 dropped) with a 32 KiB window, memLevel 9's symbol buffer, but a
 * 15-bit hash (gzip's HASH_BITS, where zlib's memLevel 9 has 16) and no cut of the chain after a good match (gzip and
 * zlib cut it to a quarter once the previous match is 32 or longer): measured over the streams, any good length of 64 or
 * more makes them all, 32 does not (Project IGI's vise32ex.dll differs at byte 194,797, a 217-byte match in a run), so
 * the cut is left out. The 15-bit hash: with 16 bits jpeg.dll differs at byte 15,787 (a 4-byte match 27,353 back whose
 * hash bucket is 4,080 deep with 15 bits, past 4,096 with 16). Called in 64 KiB pieces, the last with Z_FINISH.
 * The stream is raw deflate (no zlib header); the archive stores it padded with one zero byte to an even length and
 * its bytes swapped in pairs (vise.c). */
#ifndef VG_VISED_H
#define VG_VISED_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* VISE's deflate stream of in[0, n) into out (room: cap): its length, more than cap when it does not fit (nothing past
 * cap written), SIZE_MAX out of memory. */
size_t vised_encode(const unsigned char *in, size_t n, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_VISED_H */
