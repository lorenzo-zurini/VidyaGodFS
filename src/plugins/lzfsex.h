/* lzfsex.h - Apple's LZFSE streams ("bvx2", "bvx1", "bvxn" LZVN and "bvx-" raw blocks, ending "bvx$"): the reference
 * decoder and encoder (lzfsex.c, adapted from Apple's BSD-licensed implementation). Plain C, no global state, any thread.
 */
#ifndef VG_LZFSEX_H
#define VG_LZFSEX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The stream src[0, n) decoded into out (room: cap): the decoded size in *dn; the stream's bytes up to and with its
 * end-of-stream block as the return, SIZE_MAX when it does not decode to its end within cap bytes. */
size_t lzfsex_decode(const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn);

/* src[0, n) encoded as Apple's lzfse_encode_buffer encodes it with an output buffer of cap bytes (which can change its
 * choice: a stream that does not fit falls back to a raw block when that fits): its length, SIZE_MAX when nothing fits. */
size_t lzfsex_encode(const unsigned char *src, size_t n, unsigned char *out, size_t cap);

/* As lzfsex_encode, but the input encoded in WINDOWS as Xcode's newer encoder (libcompression, as Riven's ScummVM tvOS
 * catalog shows it) does: the first window ends at `first`, each next one `step` bytes further, the last at the input's
 * end; a match stops 8 bytes before its window's end. first 0 (or an input of at most `first` bytes): lzfsex_encode.
 * The schedule its streams were found with: windows every 523,888 bytes (512 KiB less 400) from 786,432, or the same
 * sequence from its second window (1,310,320); which one a stream took is not known from its bytes alone. */
#define LZFSEX_XCODE_FIRST 786432u
#define LZFSEX_XCODE_STEP 523888u
size_t lzfsex_encode_win(const unsigned char *src, size_t n, unsigned char *out, size_t cap, uint64_t first, uint64_t step);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZFSEX_H */
