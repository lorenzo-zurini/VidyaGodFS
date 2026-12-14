/* nelzss.h - Mark Nelson's LZSS (The Data Compression Book, 1991: lzss.c), decoder and exact encoder, with the window's
 * index width as a parameter: 12 bits (the book's own, 4096-byte window: Relic's Homeworld) or 13 bits (an 8192-byte
 * window: Psygnosis' Wipeout .cmp image sets, as phoboslab's wipeout-rewrite decodes them).
 *
 * THE STREAM: bits from the top of each byte. A 1 bit, then 8 bits: a literal. A 0 bit, then INDEX bits: a window
 * position (0 ends the stream), then 4 bits: a length less BREAK_EVEN + 1, where BREAK_EVEN is (1 + INDEX + 4) / 9
 * (1 for 12 bits, 2 for 13); the match copies that many bytes from the window. The window starts as zeros and the first
 * byte goes to position 1. The last byte is padded with 0 bits after the end code.
 *
 * THE ENCODER is the book's: a binary tree over the window, the longest match (the newest of equal length as the tree
 * finds it), a literal for a match of BREAK_EVEN bytes or fewer. Being the same algorithm with the same tie-breaks, it
 * makes again, bit for bit, every stream Nelson's program made.
 */
#ifndef VG_NELZSS_H
#define VG_NELZSS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NELZ_MIN_BITS 12
#define NELZ_MAX_BITS 13

typedef struct nelz nelz;   /* an encoder's scratch (its tree), reusable */

nelz *nelz_new(unsigned index_bits);   /* NULL: out of memory or a width not 12 or 13 */
void nelz_free(nelz *z);

/* Decodes the stream src[0, n) into out (at most cap bytes). Returns the bytes made; *used: the stream's bytes through
 * its end code's byte, or n + 1 when the stream has no end code within n (or out filled first). */
uint64_t nelz_decode(unsigned index_bits, const unsigned char *src, size_t n, unsigned char *out, uint64_t cap, size_t *used);

/* Compresses dec[0, dn) into out (at most cap bytes): the stream's length, or more than cap when it does not fit. */
size_t nelz_encode(nelz *z, const unsigned char *dec, uint64_t dn, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_NELZSS_H */
