/* lglzw.h - Looking Glass Technologies' LZW (System Shock's resource files), our own code, decoder and encoder.
 *
 * THE STREAM. 14-bit codes, most significant bit first, packed into bytes. Codes 0-255 are bytes; 256-16381 are the
 * dictionary's strings, added one per code after the first (the previous code's string and the first byte of this
 * one's: a code may name the string being added, as in every LZW); 16382 clears the dictionary (the next code starts
 * afresh); 16383 ends the stream. The last byte is padded with zero bits.
 *
 * THE ENCODER. LG's compressor is greedy (the longest string the dictionary holds, as every LZW compressor) and clears
 * its dictionary where it chooses (not where it fills: a rule not known), so the places it cleared are part of what
 * makes a stream again: lglzw_decode gives them (as offsets of the decoded bytes) and lglzw_encode takes them. Checked on
 * every LZW resource of System Shock (39, three of them clearing twice).
 *
 * Bounds: decode refuses a code no string has, output past outcap, input that ends before the end code; at most
 * LGLZW_MAX_CLEARS clears.
 */
#ifndef VG_LGLZW_H
#define VG_LGLZW_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LGLZW_MAX_CLEARS 4096u

/* Decodes src[0, n) into out (at most outcap bytes): *outlen the bytes made, *used the stream's bytes (to the end code's
 * last byte), clears[0, *nclears) where the dictionary was cleared (offsets of the decoded bytes; room for
 * LGLZW_MAX_CLEARS). 0, or -1 when it is not a whole stream. */
int lglzw_decode(const uint8_t *src, size_t n, uint8_t *out, size_t outcap, size_t *outlen, size_t *used, uint64_t *clears,
                 size_t *nclears);

/* The stream of d[0, dn) clearing the dictionary at clears[0, nclears) (ascending offsets of d) into out (room: cap); its
 * length, or (size_t)-1 when it does not fit or the clears are not ascending. */
size_t lglzw_encode(const uint8_t *d, size_t dn, const uint64_t *clears, size_t nclears, uint8_t *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_LGLZW_H */
