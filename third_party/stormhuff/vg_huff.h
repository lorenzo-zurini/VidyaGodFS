/* vg_huff.h - StormLib's Huffman coder (huff.cpp: unchanged, MIT, LICENSE) for the C plugins: MPQ's compression 0x01. */
#ifndef VG_HUFF_H
#define VG_HUFF_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* in[0, n) coded with the weights of data type `type` (the stream's first byte) into out (cap bytes): the bytes written,
 * or 0 when they do not fit */
size_t vgsh_compress(int type, const void *in, size_t n, void *out, size_t cap);
/* the stream in[0, n) decoded into out (at most cap bytes): the bytes decoded (0: none, or it does not decode) */
size_t vgsh_decompress(const void *in, size_t n, void *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
