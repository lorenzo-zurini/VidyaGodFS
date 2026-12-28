/* lzo1x1.h - LZO1X streams exactly as LZO 1.08's lzo1x_1_compress makes them (the fast LZO1X compressor of LZO's 1.x
 * releases), for the plugins that hold such streams: DUNIA 3 (Far Cry 2's big files) and JADEBIN 2 (Beyond Good &
 * Evil's .bin files).
 *
 * HOW IT WAS FOUND. Clean room: LZO is GPL and its source was never opened, read or grepped. LZO 1.08 and 2.00 to 2.10
 * were downloaded from oberhumer.com, built in SSD scratch (never linked into VidyaGod, never shipped) and run as black
 * boxes through their public compressors only (lzo1x_1, lzo1x_1_11, _12, _15, lzo1x_999 levels 1 to 9, lzo1x_optimize).
 * LZO 1.08's lzo1x_1 (its work memory zeroed before each call) gives every sampled stream of Far Cry 2 (patch.dat 213,
 * common.dat 400) and of Beyond Good & Evil (40 .bin chunks) byte for byte; LZO 2.00 to 2.04's lzo1x_1 gives 80% of
 * them, 2.05 on none. This code was then written from the LZO1X format and from differential tests against that
 * oracle (real streams, 1,300 synthetic inputs, 143 boundary cases), each behaviour below pinned by an experiment:
 *   - the dictionary: 16,384 slots, each the last place written to it, empty at the start; a place's slot is
 *     x = ((p[3] << 6 ^ p[2]) << 5 ^ p[1]) << 5 ^ p[0], ((x << 5) + x) >> 5, its low 14 bits (single-bit flips of p[3]
 *     above bit 2 collide; 60 targeted collision predictions all held);
 *   - a candidate is refused when the slot is empty, its distance is over 49,151, or (farther than 2,048) its 4th byte
 *     differs from the place's: then a second slot, (slot & 0x7ff) ^ 0x201f, is tried with the same rules; then the
 *     first 3 bytes must agree, and the match runs as far as the bytes agree (to the end);
 *   - the place is written into the LAST slot probed only (the first slot keeps its old place when a second is probed):
 *     a place whose first probe failed and whose second probe was empty is not found again by its first slot (this
 *     write rule turned 65 of 213 exact streams into all 213);
 *   - the first place looked at is the 4th; every place after a literal is looked at (no skipping); after a match the
 *     next place is its end; places inside a match never enter the dictionary; no place within 13 bytes of the end is
 *     looked at;
 *   - the bytes: a literal run of up to 3 in the previous instruction's low bits, up to 18 as one byte (n - 3), longer
 *     as 0, zero bytes of 255, the rest; the stream's first literal run in that same code (17 + n only for a stream of
 *     literals alone, up to 238); a match of up to 8 bytes within 2,048 as M2, within 16,384 as M3 (over 33 continued),
 *     farther as M4 (over 9 continued); the end marker 0x11 0 0.
 * Plain C, no global state, any thread. Deterministic: the same bytes for the same input. */
#ifndef VG_LZO1X1_H
#define VG_LZO1X1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* the most the compressor writes for n bytes */
#define LZO1X1_BOUND(n) ((size_t)(n) + (size_t)(n) / 16u + 64u + 3u)

/* in[0, n) compressed as LZO 1.08's lzo1x_1 does into out (room cap): the bytes written, or 0 when cap is too small
 * (or out of memory). */
size_t lzo1x1_compress(const unsigned char *in, size_t n, unsigned char *out, size_t cap);

/* The same with the dictionary carried from one call to the next (arc-lzo8, 12-28): dic holds LZO1X1_SLOTS entries,
 * each a place + 1 (0: empty), all 0 before the first call; a place left by an earlier call is read as a place of THIS
 * call's input (a candidate at or after the current place is refused by its distance). This is LZO 1.08's lzo1x_1 called
 * with its work memory reused uncleared and every input at the same address: Naughty Dog's oZlB tool (Jak II and 3)
 * compressed each 32 KiB chunk of a file so, one after the other, its incompressible chunks too (found by running LZO
 * 1.08 as a black box over CASCITY.DGO's 92 chunks: a fresh dictionary per chunk gives only the first six, a reused one
 * over a buffer at one address gives all of them). The same bytes as lzo1x1_compress when dic is all 0. */
#define LZO1X1_SLOTS 16384u
size_t lzo1x1_compress_dict(const unsigned char *in, size_t n, unsigned char *out, size_t cap, uint32_t *dic);

/* 1 when the LZO1X stream blk[0, bn) is exactly lzo1x1_compress of in[0, n); 0 when not; -1 out of memory */
int lzo1x1_is(const unsigned char *in, size_t n, const unsigned char *blk, size_t bn);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZO1X1_H */
