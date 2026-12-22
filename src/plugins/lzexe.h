/* lzexe.h - the compression of Fabrice Bellard's LZEXE 0.90 and 0.91 (DOS programs packed by it carry "LZ09" or "LZ91"
 * at 0x1C): a decoder, and an encoder that makes the packed stream of every real program tried again bit for bit. Our
 * own code, from the streams themselves (no LZEXE or UNLZEXE code is used).
 *
 * THE STREAM. 16-bit little-endian FLAG WORDS read from their lowest bit, each read as soon as the previous one's 16th
 * bit is taken (so a word may sit between the bytes of one item), and bytes between them. An item is:
 *   1                      a literal: the next byte;
 *   0 0 b1 b0, byte s      a SHORT match: length b1 b0 + 2 (2 to 5), from 256 - s bytes back (1 to 255 here);
 *   0 1, bytes lo hi       a LONG match: 13 bits of distance (lo, then hi's top 5 bits: 8192 - that value bytes back)
 *                          and hi's low 3 bits: length + 2 (3 to 9); when those bits are 0, a third byte n: n + 1 bytes
 *                          (10 to 253 here), or, n = 0, the END, or n = 1, a SEGMENT CHANGE (the decompressor moves
 *                          its 64 KiB windows on; nothing is made). End and segment change carry lo 0, hi 0xF0.
 * THE ENCODER (what LZEXE does, found from the streams): greedy; at each place the LONGEST match (at most 253 bytes)
 * within 8192 - 253 = 7939 bytes back, the NEAREST among equally long ones; a match of 2 only within 255 bytes; a match
 * of 2 to 5 within 255 bytes short, else long; a segment change before the item at each place the caller gives (LZEXE's
 * own rule for them is not known: the decoder reports where they are); the end. Plain C, no global state, any thread. */
#ifndef VG_LZEXE_H
#define VG_LZEXE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LZEXE_MAX_SEGS 4096u

/* src[0, n) decoded into out (room: cap bytes): *made the decoded bytes, *used the stream's bytes to the end item's last
 * byte, segs[0, *nsegs) the decoded offsets at which segment changes stand (room: LZEXE_MAX_SEGS; segs may be NULL to
 * only count them). 0, or -1 (the stream runs out, a match reaches before the start, more than cap bytes or segment
 * changes) */
int lzexe_decode(const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *made, size_t *used,
                 uint32_t *segs, size_t *nsegs);
/* the stream of dec[0, dn) with segment changes at segs[0, nsegs) (ascending) into out (room: cap); its length, or SIZE_MAX
 * when it does not fit or memory runs out */
size_t lzexe_encode(const unsigned char *dec, size_t dn, const uint32_t *segs, size_t nsegs, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZEXE_H */
