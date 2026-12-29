/* rar29m3.h - an exact encoder for WinRAR 3.x's methods -m3 to -m5 ("normal" to "best", RAR 2.9 format, UNP_VER 29),
 * as far as its rules are known: WinRAR's own output made again from the files' bytes and a few parameters, never from a
 * kept parse. rar.c (version 10) uses it: a solid group it makes again bit for bit is coded, any other is refused.
 *
 * HOW IT WAS FOUND. WinRAR is closed. Every rule here was found by DIFFERENTIAL TESTING against RARLAB's own programs run
 * as black boxes (the shareware "rar" 3.93 for Linux, which gives the bytes of WinRAR 3.60-4.11 with one thread): inputs
 * built to isolate one decision were compressed by the oracle and its output tokenized by our own decoder (rar3.h); the
 * rules and the experiments that showed each are written in rar29m3.c where each is implemented. No RARLAB code (unrar's
 * source, a disassembly) was read.
 *
 * WHAT IT MAKES. A solid group's files in order (a file that is not solid is a group of its own), each wholly in one MODE:
 *   M3_LZ   WinRAR's -m3 LZ parse (hash tables, a hash chain, one-step lazy evaluation, repeat distances) in blocks of
 *           16,384 entries that run on over the group's LZ files, no filter;
 *   M3_PPM  one PPM block (PPMd var. H; -m5 order 8 and 25 MB, -m4 order 6 and 20 MB; the group's first PPM block starts the
 *           model, later ones go on with it), runs of 8 or more equal bytes as the escape's run code, matches of 128 bytes
 *           or more on a 16-byte grid as its match code, then the junk LZ block WinRAR leaves after a PPM file.
 * What WinRAR does beyond this (its adaptive price model, which declines short matches in text and low-entropy data, new
 * tables at some file starts of a solid group, PPM/LZ switches inside a file, the filters, the 64 KiB dictionary's limits,
 * several threads) is not made: such a stream comes out different and the caller refuses it.
 *
 * THE INTERFACE. m3e_group makes a whole group from its files' bytes; a group is at most M3E_MAX_GROUP bytes.
 */
#ifndef VG_RAR29M3_H
#define VG_RAR29M3_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { M3_LZ = 0, M3_PPM = 1 };

#define M3E_MAX_GROUP (64u << 20)

typedef struct m3e m3e;
/* a file's packed bytes, whole, as they are made (files in order) */
typedef int (*m3e_put_fn)(void *ctx, size_t file, const uint8_t *p, size_t n);   /* 0, or nonzero to stop */

/* makes a solid group: method 3, 4 or 5 (the file header's 0x33-0x35), dict the dictionary in bytes (64 KiB to 4 MiB, a
   power of two), nf files: data[i][0, n[i]) in mode[i] (M3_LZ or M3_PPM, not PPM for -m3). Each file's packed bytes go
   to put once its last block is written (an LZ block runs on into the next LZ file of the group). 0, or -1 (a mode that
   does not apply, the group larger than M3E_MAX_GROUP, out of memory, put failed) */
int m3e_group(int method, uint32_t dict, size_t nf, const uint8_t *const *data, const size_t *n, const int *mode,
              m3e_put_fn put, void *ctx);

#ifdef __cplusplus
}
#endif

#endif
