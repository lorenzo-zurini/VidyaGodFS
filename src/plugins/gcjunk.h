/* gcjunk.h - Nintendo's disc padding ("junk"): the pseudo-random bytes Nintendo's mastering writes into every stretch of
 * a GameCube disc (and of a Wii partition's data) that no file uses. They are not data: they are made from the disc's
 * four-character ID, its disc number and the place on the disc, so a plugin keeps those few bytes instead of the noise.
 *
 * THE GENERATOR (written here from the algorithm, checked against Super Mario Sunshine's 284 MB of padding, which it
 * makes again byte for byte; the algorithm is described by Dolphin's docs/WiaAndRvz.md and by the MIT-licensed nod
 * library, no code of either is used). The padding restarts every 32 KiB (0x8000 bytes) of the disc. For the block at
 * disc offset B (a multiple of 0x8000):
 *
 *   seed  = the 32-bit big-endian word of the ID's bytes (id[2], id[1], id[3] + id[2], id[0] + id[1]), XOR the disc
 *           number; n = seed * 0x260BCD5 XOR (B / 0x8000) * 0x1EF29123 (all arithmetic modulo 2^32).
 *   words = 17 words w[0..16], each made by 32 steps of n = n * 0x5D588B65 + 1 that shift n's top bit in from the left
 *           (w = w >> 1 | (n & 0x80000000)); then w[16] ^= w[0] >> 9 ^ w[16] << 23.
 *   state = a lagged Fibonacci generator of 521 words (lags 32 and 521): words 17 to 520 are w[i-17] << 23 ^
 *           w[i-16] >> 9 ^ w[i-1]; every word x then becomes (x & 0xFF00FFFF) | (x >> 2 & 0x00FF0000); then the
 *           state goes FORWARD four times. Forward: for i < 32, s[i] ^= s[i + 489]; for i from 32 to 520, s[i] ^= s[i - 32].
 *   bytes = the state's 521 words, big-endian, 2084 bytes; then forward again and the next 2084; and so on to the
 *           block's end. A byte at disc offset p is byte p - B of its block's stream.
 *
 * The Wii's partition padding is the same generator over a partition's data offsets; this module takes any offset. */
#ifndef VG_GCJUNK_H
#define VG_GCJUNK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GCJUNK_BLOCK 0x8000u

/* The padding of disc `id` (4 bytes), disc number `disc`, at disc offsets [at, at + n), into out. */
void gcjunk_fill(const unsigned char id[4], unsigned disc, uint64_t at, unsigned char *out, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* VG_GCJUNK_H */
