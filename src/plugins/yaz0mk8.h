/* yaz0mk8.h - MARIO KART 8 DELUXE'S RUN-TIME Yaz0 ENCODER (the one that packs its time-trial ghosts), as its output
 * shows it is made: zlib's lazy matcher (deflate_slow) over a 4096-byte window in an 8192-byte frame, with the game's
 * own way of sliding that frame. Found from the 1,270 Yaz0 streams of the game's 192 staff ghosts (arc-lzss3, 12-30;
 * the round's lzss3.md says how, step by step); no code of the game was read.
 *
 * The rules (each pinned on the real streams):
 *   - a 15-bit hash of 3-byte prefixes (zlib's, shift 5), a head table and a 4,096-entry prev table indexed by the
 *     frame position & 4,095, positions 16-bit, 0xFFFF empty (so position 0 can be matched);
 *   - lazy matching always (a match found is held one place and replaced by a longer one), a chain of 4,096 links
 *     with no good_match cut, nice 273 (cut to the bytes left), matches of 3 to 273 bytes;
 *   - the first candidate (the head) may be 4,096 back; a chain walk stops at the first link 4,096 or more back;
 *   - the frame is refilled when fewer than 275 bytes are left ahead; then, once the place is 7,917 into the frame or
 *     more, the frame SLIDES so that exactly 4,096 bytes stay behind the place (not by 4,096 as zlib does): the head
 *     and prev values move with it (those it drops become empty), the prev slots do not, so the old chains point into
 *     the wrong slots;
 *   - a match still held when the refill is first due waits one place; held still at the next one, it is dropped and
 *     its first byte goes out as a literal, as a held literal does, before the slide.
 * Each match or literal is Yaz0's: a flag byte per eight, a match in 2 bytes (3 to 17 long) or 3 (18 to 273).
 *
 * What it does NOT make yet: about 18% of the ghosts' streams, mostly in their last few bytes (the game picks a
 * farther match there, by a rule not pinned) and a few after a slide. Exact or not is always checked by a caller.
 * Only integers; any build makes the same bytes. */
#ifndef VG_YAZ0MK8_H
#define VG_YAZ0MK8_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The Yaz0 stream of d[0, n) (header hdr: 16 bytes, written first) into out (cap bytes): its length, or SIZE_MAX when it
 * would pass cap, memory runs out, or (expect not NULL) its bytes differ from expect's (expect has cap bytes at least). */
size_t yaz0mk8_encode(const unsigned char *hdr, const unsigned char *d, size_t n, unsigned char *out, size_t cap,
                      const unsigned char *expect);

#ifdef __cplusplus
}
#endif

#endif /* VG_YAZ0MK8_H */
