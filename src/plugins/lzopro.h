/* lzopro.h - LZO Professional's LZO1X compressor (the one Unreal Engine 3 games link: Dishonored, BioShock Infinite),
 * reproduced exactly, so an LZO block it made is made again from its decoded bytes and one number.
 *
 * Our own code. The algorithm was read from the machine code of BioShock Infinite's executable (the 2013-03-25 Steam
 * build, not wrapped in copy protection: its compressor's code is plain; nothing was unpacked or removed) and checked
 * against every LZO block of eleven real packages of Dishonored and BioShock Infinite (1,038 blocks, every one made
 * again byte for byte). Two compressors sit in that executable; the packages use the first (a 15-bit dictionary, the
 * one LZO's sources call lzo1x_1_15); the second (a 9-bit dictionary of 3-byte hashes) made none of them.
 *
 * THE COMPRESSOR (one block of n bytes, its input buffer at an address whose low 16 bits are A):
 *   - a dictionary of 2^15 16-bit entries, all 0 at the start, each holding the low 16 bits of the address of the last
 *     position put in it; a candidate's distance is (the position's low 16 bits - the entry) mod 2^16. So a position
 *     more than 64 KiB back aliases to a nearer one, and an entry never written gives the distance (A + position) mod
 *     2^16: Dishonored's buffers were 64 KiB aligned (A = 0), BioShock Infinite's were not.
 *   - the position's hash: x = ((p[3] << 6 ^ p[2]) << 5 ^ p[1]) << 5 ^ p[0]; index ((x + (x << 5)) >> 5) & 0x7fff;
 *     the second probe (index & 0x7ff) ^ 0x401f. Every probe writes its entry at once (the second probe a second one).
 *   - a candidate is refused when its distance is 0, over 0xbfff or reaches before the block; one farther than 2048
 *     needs its 4th byte equal, else the second probe is tried (with the same rules); then the first 3 bytes must
 *     match. A match is extended as far as the bytes agree (to the block's end).
 *   - the first position looked at is the 4th; after a literal, the next one d bytes past the end of the last match (or
 *     the start) is 1 position further when d < 18, 2 when d < 31, else 3; after a match the next is its end. Positions
 *     inside a match never enter the dictionary. No position within 13 bytes of the end is looked at.
 *   - the LZO1X instructions as LZO writes them: a literal run of up to 3 in the previous instruction's low bits, up to
 *     18 as one byte (n - 3), longer as 0, zero bytes of 255, the rest; a match of up to 8 bytes within 2048 as M2;
 *     within 16384 as M3 (lengths over 33 continued in bytes), farther as M4 (over 9 continued); a block of literals
 *     only, up to 238, as one byte 17 + n; the end marker 0x11 0 0.
 */
#ifndef VG_LZOPRO_H
#define VG_LZOPRO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* the most the compressor writes for n bytes */
#define LZOPRO_BOUND(n) ((size_t)(n) + (size_t)(n) / 16u + 64u + 3u)

/* in[0, n) compressed with buffer offset A (0 to 65535) into out (room cap): the bytes written, or 0 when cap is too
 * small. Deterministic: the same bytes for the same input and A. */
size_t lzopro_compress(const unsigned char *in, size_t n, uint32_t A, unsigned char *out, size_t cap);

/* Whether the LZO1X block blk[0, bn) is LZO Professional's compression of in[0, n): the buffer offset that makes it in
 * *A (the first that does, among 0 and the multiples of 16 up to 1024, where the library's blocks lie), 1; 0 when none
 * does; -1 out of memory. */
int lzopro_find(const unsigned char *in, size_t n, const unsigned char *blk, size_t bn, uint32_t *A);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZOPRO_H */
