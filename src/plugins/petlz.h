/* petlz.h - Petite's LZ stream (Ian Luck's Petite 2.x executable compressor: its first stage's decompressor), decoded,
 * and made again exactly from its decoded bytes and OPS: a codec module.
 *
 * Written from the format as the packed program's own stub runs it (disassembled from the real file, checked against
 * the image the stub itself makes, run under wine as a black-box oracle in scratch). No Petite code is inside.
 *
 * THE FORMAT. A block of `size` decoded bytes. Bits come from 32-bit little-endian words taken most significant bit
 * first, a word read when a bit is wanted and none is left; bytes are read from the stream where a token needs them.
 * The first byte is a LITERAL; then until `size` bytes are made: bit 0, a LITERAL (the next stream byte XOR the low byte of
 * the bytes still to make, counted before it); bit 1, a MATCH: g = 1, then g = 2g + bit while the bit after is 1 (a
 * gamma); g 2: the last offset again (no extra length); else the offset is ((g - 3) << nb | nb bits) + 1, and the copy is
 * 1 + (offset > t1) + (offset > t2) bytes longer; then the length: two bits n, or (n 0) a gamma + 2; copy n (plus the
 * offset's extra) bytes from `offset` back. The last offset starts at 1. The stub's constants: nb 5, t1 0x3A0, t2 0x3FA0
 * for a block under 50000 bytes, else nb 8, t1 0x500, t2 0x7D00. The block ends when exactly `size` bytes are made.
 *
 * OPS: the stream with every literal byte taken out (the bit words and nothing else: offsets are bits). */
#ifndef VG_PETLZ_H
#define VG_PETLZ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Decodes a block of `size` bytes from src[0, n) into out (size bytes): 0 with *used the stream's bytes and (ops not
 * NULL, room n) its ops in ops[0, *opsn). -1: not such a block (a match before the block's start, past its size, or a
 * stream shorter than it needs). */
int petlz_decode(const uint8_t *src, size_t n, uint8_t *out, size_t size, size_t *used, uint8_t *ops, size_t *opsn);

/* The stream again from its ops and the decoded bytes dec[0, size) into out (exactly `used` bytes): 0, or -1 when they
 * do not make it (every match's bytes are checked). */
int petlz_rebuild(const uint8_t *ops, size_t opsn, const uint8_t *dec, size_t size, uint8_t *out, size_t used);

#ifdef __cplusplus
}
#endif

#endif /* VG_PETLZ_H */
