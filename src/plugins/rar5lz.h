/* rar5lz.h - RAR 5.0's own compression (RAR5 archives, methods 1-5, format version 0; rar5lz.c): our own decoder,
 * written from the published description of the format (as libarchive's BSD-licensed RAR5 reader documents it; no code
 * of RARLAB's unrar is used or adapted), and the exact rebuild of a stream from a record of the encoder's decisions.
 *
 * THE STREAM. Blocks, each at a byte boundary: a flags byte (bits 0-2: the bits used in the block's last byte, less
 * one; bits 3-4: the size field's bytes, less one; bit 6: the file's last block; bit 7: tables follow), a check byte
 * (0x5A XOR the flags XOR each size byte), the block's size in bytes (little-endian), then [the tables] and the
 * symbols, bits high first. The tables: 20 code lengths of 4 bits (15 then a 4-bit count: 0 a length of 15, else
 * count + 2 zeros), then, coded by them, 430 lengths (0-15 themselves; 16 and 17: the length before, 3 + 3 bits or
 * 11 + 7 bits times; 18 and 19: zeros, as many): 306 main symbols, 64 distance slots, 16 low distance values, 44 length
 * slots for repeated distances. Canonical Huffman codes, at most 15 bits. Main symbols: 0-255 a literal; 256 a filter
 * (its start after the current position and its length, each as 2 bits of byte count less one and the bytes, low
 * first; 3 bits of type: 0 DELTA (5 bits: channels less one), 1 E8, 2 E8E9, 3 ARM); 257 the last match again at the
 * last distance; 258-261 a match at the 1st to 4th last distance, its length slot coded by the repeat table; 262-305 a
 * match: its length slot, then a distance slot (low distance values coded apart when 4 or more extra bits), its length
 * one more beyond 256 bytes back, one more beyond 8 KiB, one more beyond 256 KiB. Filters turn the window's bytes into
 * the file's: E8/E8E9 (x86 call/jump targets, a 16 MiB file size), ARM (BL targets), DELTA (bytes stored channel by
 * channel as differences).
 *
 * THE RECORD (layout R5LZ/1): "R5", 1, then varints: the stream's packed size, the file's size, the filters' count and
 * per filter its start (from the last filter's start), its length, its type and (DELTA) its channels; the kept bits'
 * count; then the KEPT bits: every bit of the stream except the literals' codes (block headers with the alignment before
 * them, tables, every non-literal symbol with its extra bits, the bits after the last block), with before each
 * non-literal symbol, each block header and the end the number of literals since the one before, as an adaptive Rice
 * code (as rar3.h's R3LZ/2). The rebuild turns the file's bytes back into the window with each filter's inverse, then
 * makes each literal's code again from the window's byte and the block's main table.
 *
 * THE RECORD (layout R5LZ/2, RAR 6's): as R5LZ/1 with 2 for the 1, and one bit before each non-literal symbol (after
 * its run): 1, a match of symbol 262 or more that is the LONGEST the window has at its place, nearest on ties, as the chain of 3-byte
 * prefixes finds it within R5_PSTEPS places (lengths counted as the symbol counts them: less the one, two or three
 * bytes far distances add; at most 4,097), and nothing more is kept (its symbol, length bits, distance slot and bits are
 * made again); 0, the symbol is kept as in R5LZ/1.
 */
#ifndef VG_RAR5LZ_H
#define VG_RAR5LZ_H

#include <stddef.h>
#include <stdint.h>

/* decodes in[0, n) (one file's stream, not solid) into out[0, unp); with rec non-NULL also makes its record of layout
 * 1 or 2 (*rec malloc'd; the stream is decoded twice then). 0, or -1 with err set */
int r5lz_decode(const uint8_t *in, size_t n, uint8_t *out, size_t unp, int layout, uint8_t **rec, size_t *recn, char *err, size_t errlen);
/* the stream's n bytes again from the file's bytes and the record (layout 1 or 2). 0, or -1 with err set */
int r5lz_build(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen);

#endif
