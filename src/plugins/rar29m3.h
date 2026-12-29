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
 *   M3_LZ   one LZ block (one table) for the whole file: WinRAR's -m3 parse (hash tables, a hash chain, one-step lazy
 *           evaluation, repeat distances), no filter, no table changed inside the file;
 *   M3_PPM  one PPM block (PPMd var. H; -m5 order 8 and 25 MB, -m4 order 6 and 20 MB; the group's first PPM block starts the
 *           model, later ones go on with it), runs of 8 or more equal bytes coded as the escape's run code.
 * What WinRAR does beyond this (its adaptive price model, which declines short matches in text and low-entropy data, new
 * tables at 32 KiB boundaries, PPM/LZ switches inside a file, the filters, PPM's long match code, several threads) is not
 * made: such a stream comes out different and the caller refuses it.
 *
 * THE INTERFACE. m3e_new for a group, then m3e_file for each file in order (its bytes whole), which gives the file's
 * packed bytes through the callback; m3e_free. The encoder keeps the group's bytes (the window) and its state between
 * files; a group is at most M3E_MAX_GROUP bytes.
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
typedef int (*m3e_out_fn)(void *ctx, const uint8_t *p, size_t n);   /* 0, or nonzero to stop */

/* method 3, 4 or 5 (the file header's 0x33-0x35), dict the dictionary in bytes (64 KiB to 4 MiB, a power of two);
   NULL when not supported or out of memory */
m3e *m3e_new(int method, uint32_t dict);
void m3e_free(m3e *e);
/* the group's next file: data[0, n) in mode M3_LZ or M3_PPM; last: no file of the group follows it. 0, or -1 (the
   mode does not apply, the group too large, out of memory, out failed) */
int m3e_file(m3e *e, const uint8_t *data, size_t n, int mode, int last, m3e_out_fn out, void *ctx);

#ifdef __cplusplus
}
#endif

#endif
