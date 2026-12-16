/* bcj.h - branch converters (BCJ): the filters 7-Zip and xz put before LZMA on machine code, turning a call's or a
 * branch's relative target into an absolute one (encoding) so that the same target compresses alike wherever it is
 * called from, and back (decoding). One module for every plugin that meets them (SEVENZIP's BCJ folders, XZ's BCJ
 * blocks).
 *
 * The converters are the LZMA SDK 9.20's (Bra86.c, Bra.c, BraIA64.c: x86, PowerPC, IA-64, ARM, ARM-Thumb, SPARC) and
 * xz's ARM64 one (liblzma 5.4's arm64.c), adapted: both are in the public domain (Igor Pavlov; Lasse Collin and Igor
 * Pavlov). xz's filters of those names convert alike (they are the same algorithms).
 *
 * A converter runs over a stream from its start address (a filter's start offset, 0 unless given): vgbcj_run converts
 * buf[0, n) as far as it can decide, returns how many bytes it is done with, and keeps what it needs (x86's state, the
 * address) for the next call, which must begin with the bytes it was not done with. At the stream's end the bytes it
 * was not done with stay as they are (both 7-Zip and xz leave them so). vgbcj_buffer does a whole stream at once.
 */
#ifndef VG_BCJ_H
#define VG_BCJ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { VGBCJ_X86 = 1, VGBCJ_PPC = 2, VGBCJ_IA64 = 3, VGBCJ_ARM = 4, VGBCJ_ARMT = 5, VGBCJ_SPARC = 6, VGBCJ_ARM64 = 7 };

typedef struct vgbcj { int kind, encoding; uint32_t pos, state; } vgbcj;

/* a converter of `kind` from address `start`; encoding 1 makes targets absolute, 0 makes them relative again */
void vgbcj_init(vgbcj *s, int kind, uint32_t start, int encoding);
/* converts buf[0, n) in place as far as it can decide (the rest, at most 15 bytes, comes again in front of the next call's
 * bytes, or stays as it is at the stream's end); returns how many bytes it is done with */
size_t vgbcj_run(vgbcj *s, uint8_t *buf, size_t n);
/* a whole stream buf[0, n) in place */
void vgbcj_buffer(int kind, uint32_t start, int encoding, uint8_t *buf, size_t n);
/* the alignment a kind converts in (1 x86, 2 ARM-Thumb, 16 IA-64, else 4): a start offset must be a multiple of it */
unsigned vgbcj_align(int kind);

#ifdef __cplusplus
}
#endif

#endif /* VG_BCJ_H */
