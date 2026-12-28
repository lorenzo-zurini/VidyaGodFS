/* lzlibenc.h - lzlib's encoder (lzlibenc.c: lzlib 1.13, 2-clause BSD, adapted): lzip members made again exactly. */
#ifndef VG_LZLIBENC_H
#define VG_LZLIBENC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The lzip member lzlib (and lzip) makes of src[0, n): header, LZMA stream with its end mark, trailer. dictionary_size
 * and match_len_limit as lzip's -s and -m (its levels: -0 65535 and 16, the fast encoder; -1 1 MiB and 5; -2 1.5 MiB and
 * 6; -3 2 MiB and 8; -4 3 MiB and 12; -5 4 MiB and 20; -6 8 MiB and 36; -7 16 MiB and 68; -8 24 MiB and 132; -9 32 MiB
 * and 273), one member however long, the input written whole before it is finished (so that an input the encoder's buffer
 * takes whole gets a dictionary of its own size, as lzip writes it). out: *outlen bytes of room; *outlen: the member's
 * length. 0, or -1 (settings lzlib refuses, out of memory, no room). */
int lzlibenc_member(const uint8_t *src, size_t n, int dictionary_size, int match_len_limit, uint8_t *out, size_t *outlen);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZLIBENC_H */
