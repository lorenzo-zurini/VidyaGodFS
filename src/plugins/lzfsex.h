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

#ifdef __cplusplus
}
#endif

#endif /* VG_LZFSEX_H */
