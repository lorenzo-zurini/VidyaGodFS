/* mpqhuff.h - the adaptive Huffman coder of Blizzard's Storm.dll (MPQ compression 0x01), adapted from StormLib's
 * huff.cpp (Ladislav Zezula, MIT): one byte of data type, then each byte's code in a tree that starts from that type's
 * weights and changes as bytes go by (a byte never seen before: the escape code, then its 8 bits), then the end code.
 * The coder decides every bit, so a stream made again from its bytes and type is the original. */
#ifndef VG_MPQHUFF_H
#define VG_MPQHUFF_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* in[0, n) coded with data type `type` (the stream's first byte) into out: the stream's first cap bytes are written and
 * min(its length, cap) returned; 0 when the type is not one of Storm's */
size_t mph_compress(unsigned type, const void *in, size_t n, void *out, size_t cap);
/* the stream in[0, n) decoded into out (at most cap bytes, decoding stops there): the bytes decoded, 0 when it does not
 * decode (a type Storm does not have, the bits ending before the end code) */
size_t mph_decompress(const void *in, size_t n, void *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_MPQHUFF_H */
