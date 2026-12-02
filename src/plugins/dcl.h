/* dcl.h - the PKWARE Data Compression Library's "implode" format (DCL, 1989; not the zip method of that name): streams
 * exploded, and imploded again exactly as PKWARE's implode makes them (StormLib's reimplementation decides alike).
 *
 * THE FORMAT. Two header bytes: the literal mode (0 binary, 1 ASCII) and the dictionary size in bits (4, 5, 6: 1, 2, 4
 * KiB), then a stream of bits taken from each byte's lowest bit up. Each item is a flag bit: 0, a literal (binary: its
 * 8 bits; ASCII: its Huffman code), or 1, a copy: a length code (16 codes, each followed by 0-8 extra bits: lengths 2 to
 * 518) and a distance code (64 codes: the distance's high bits), then its low bits (2 for a copy of 2 bytes, else the
 * dictionary size's bits). Length 519 (the last length code with all extra bits set) ends the stream. Every Huffman code
 * of the format is the canonical code of its lengths (shorter codes first, then by symbol), its bits inverted and sent
 * from the code's last bit (dcl.c holds the lengths). Bits after the end marker are whatever the coder's buffer held.
 *
 * DECODING follows PKWARE's own reader, which keeps a byte of input ahead of what it decodes: a stream decodes when its
 * end marker is reached with every code before it read in full and one more byte of input after it (the end marker's
 * extra bits may be missing); the header and 3 more bytes at least. A copy reaching before the first byte copies zeros.
 *
 * ENCODING reproduces PKWARE's implode: input read in 4 KiB loads into a window (the dictionary, then the load, then
 * 516 bytes ahead), byte pairs sorted by a pair hash to find earlier occurrences, the longest repetition preferring the
 * most recent, refined by a search for a longer one at a later occurrence, a repetition of 2 bytes dropped when its
 * distance is 256 or more, and one byte of lazy matching (taken when the repetition a byte later is 2 or more bytes
 * longer, or 1 longer and the first one 128 or more bytes back); the bytes PKWARE's search reads past the input (stale
 * window bytes, and the hash index right after the window) are the same here, so the choices are the same.
 */
#ifndef VG_DCL_H
#define VG_DCL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dcl dcl;   /* a work area: the format's codes, and implode's state (about 90 KiB) */
dcl *dcl_new(void);
void dcl_free(dcl *w);

/* src[0, n) exploded into dst (at most cap bytes): 0 and *len bytes made, or -1 (it does not decode, or makes more) */
int dcl_explode(dcl *w, const unsigned char *src, size_t n, unsigned char *dst, size_t cap, size_t *len);
/* in[0, n) imploded with literal mode `mode` (0 binary, 1 ASCII) and dictionary bits `dbits` (4-6): the first cap bytes
 * into out, the stream's whole length in *len; 0, or -1 (a mode or size the format does not have) */
int dcl_implode(dcl *w, const unsigned char *in, size_t n, unsigned mode, unsigned dbits, unsigned char *out, size_t cap,
                size_t *len);

#ifdef __cplusplus
}
#endif

#endif /* VG_DCL_H */
