/* arjlz.h - ARJ's compression methods 1, 2 and 3 (arjlz.c): an LZ77 window of 26,624 bytes, matches of 3 to 256 bytes,
 * and static Huffman blocks as in Haruhiko Okumura's ar002 (the scheme LHA's -lh5- also uses): each block a 16-bit
 * count of symbols, then three tables (the code lengths' own code of 19 symbols, the 510 literal-and-length symbols, the
 * 17 position-bit symbols), bits high first. A decoder of our own, and the exact rebuild of a stream from a record of the
 * encoder's decisions.
 *
 * THE RECORD (layout ARJLZ/1): "AJ", 1, then varints: the stream's packed size, its symbols' count, the kept bits'
 * count; then the KEPT bits: every bit of the stream except the literals' codes (block counts and tables, each match's
 * length code, position code and position bits, the bits after the last symbol), with before each non-literal symbol
 * (and before the end) the number of literals since the one before as an adaptive Rice code (as rar3.h's R3LZ/2: with m
 * the runs' running mean times 8, 8 at first, after each run m - m/8 + the run up to 2^24, and k the bit length of m/8
 * less one, the high part in ones and a zero, then k low bits; 24 ones and an Elias gamma code of run + 1 when the high
 * part is 24 or more). The literals' codes are made again from the decoded bytes with each block's literal code.
 *
 * THE RECORD (layout ARJLZ/2, ARJ 2's): as ARJLZ/1 with 2 for the 1, and one bit after each match's run: 1, the match is
 * the LONGEST the decoded bytes have at its place (3 to 256 bytes, at most 26,624 back, among the first 64 earlier places
 * on the chain of equal 3-byte prefixes, the nearest on ties), and nothing more is kept for it (its length code, position
 * code and position bits are made again); 0, the match's bits follow as in ARJLZ/1. (ARJ's encoder takes the longest
 * nearest match 99.8% of the time when 256 places are searched, 96.5% within 16; 64 is the speed choice.)
 */
#ifndef VG_ARJLZ_H
#define VG_ARJLZ_H

#include <stddef.h>
#include <stdint.h>

/* decodes in[0, n) (a method 1-3 stream) into out[0, osize); with rec non-NULL also makes its record (*rec malloc'd).
 * 0, or -1 with err set */
int arjlz_decode(const uint8_t *in, size_t n, uint8_t *out, size_t osize, uint8_t **rec, size_t *recn, char *err, size_t errlen);
/* the same with an ARJLZ/2 record (the stream is decoded twice when a record is asked for) */
int arjlz_decode2(const uint8_t *in, size_t n, uint8_t *out, size_t osize, uint8_t **rec, size_t *recn, char *err, size_t errlen);
/* the stream's n bytes again from its decoded bytes and its record (layout 1 or 2). 0, or -1 with err set */
int arjlz_build(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen);

#endif
