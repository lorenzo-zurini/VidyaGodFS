/* eacodec.h - two of EA Black Box's codecs, as Need for Speed Underground 2 and Most Wanted read them (their texture
 * packs' blocks): HUFF (EA's Huffman, stream type 0x30FB) and JDLZ (an LZ with two flag streams). Each decodes a stream
 * and makes it again exactly from its decoded bytes and a small description.
 *
 * HUFF (found from the game's reader, SPEED2.EXE's decoder, and checked on the games' 10,631 blocks). A big-endian bit
 * stream read from each byte's top bit: the type (16 bits: 0x30FB; 0x8000: 32-bit sizes; 0x100: a compressed size
 * first), the decoded size (24 or 32 bits), the CLUE byte (8 bits); then per code length L = 1, 2, … the number of
 * codes of that length (a NUMBER, below), until a nonzero count fills the code space; then each symbol, in code order,
 * as a NUMBER n: the (n+1)-th byte value after the previous symbol (from -1, wrapping at 256) not yet used. Codes are
 * canonical (length by length, each length's codes consecutive, its symbols in ascending order). Then the data: a code;
 * its symbol is the byte, unless it is the clue: then a NUMBER n > 0 repeats the last byte n times; n = 0 and a bit 0
 * gives a literal byte (8 bits); n = 0 and a bit 1 ends the stream. A NUMBER: a 1 and 2 bits (0 to 3), or z >= 1 zeros,
 * a 1 and z + 2 bits v: v + 2^(z+2) - 4.
 * EA's encoder, as its streams show: symbols in ascending order within a length; a byte equal to the byte the last
 * SYMBOL token gave (a run or a literal resets it) starts a run of its repeats (not counting the stream's last byte, at
 * most 30000) when the clue's code and the run's NUMBER cost fewer bits than that many symbols; a byte not in the table
 * is a literal. The description keeps what this does not decide: the header's bytes, every code length, the tokens where
 * the stream does otherwise (the OVERRIDES: a handful in a few blocks), and the stream's bytes from the one holding its
 * end on.
 *
 * JDLZ: "JDLZ", 02 10 00 00, the decoded size and the stream's size (32-bit little-endian each), then flag bytes in two
 * interleaved streams (each refilled when its 8 bits are used); a flag-1 bit 0: a literal byte; 1: a match of two bytes,
 * whose kind is the flag-2 bit (1: a 4-bit distance less 1 and a 12-bit length less 3; 0: an 11-bit distance less 17 and
 * a 5-bit length less 3). Made again from its OPS (the stream with every literal byte taken out) and the decoded bytes,
 * so any encoder's stream comes back exactly. */
#ifndef VG_EACODEC_H
#define VG_EACODEC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* HUFF: decode src[0, n) (from its type) into dst (exactly dn bytes) and its description (malloc'd, *desc / *descn).
 * 0, or -1 (it does not decode to dn bytes, a type other than 0x30FB-family without deltas, out of memory) */
int eahuff_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, unsigned char **desc, size_t *descn);
/* the stream again from dec[0, dn) and its description, into out (exactly n bytes). 0, or -1 */
int eahuff_make(const unsigned char *dec, size_t dn, const unsigned char *desc, size_t descn, unsigned char *out, size_t n);

/* JDLZ: the whole block src[0, n) ("JDLZ" header included) into dst (exactly dn bytes) and its ops. 0, or -1 */
int eajdlz_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, unsigned char **ops, size_t *opsn);
int eajdlz_make(const unsigned char *dec, size_t dn, const unsigned char *ops, size_t opsn, unsigned char *out, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* VG_EACODEC_H */
