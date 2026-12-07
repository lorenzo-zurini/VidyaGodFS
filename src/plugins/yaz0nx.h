/* yaz0nx.h - NINTENDO'S WII U / SWITCH Yaz0 ENCODER, as its output shows it is made: zlib's lazy-matching compressor
 * (deflate_slow, with its longest_match, hash chains and sliding window) sending Yaz0 instead of deflate.
 *
 * Breath of the Wild's and Mario Kart 8 Deluxe's Yaz0 files are what zlib's deflate_slow decides with: a 4096-byte
 * window (windowBits 12: an 8192-byte buffer that slides by 4096 once the position passes 4096 + 3819, every older
 * chain entry dropped then), a 15-bit hash (memLevel 8) of 3-byte prefixes, matches of 3 to 273 bytes (Yaz0's) at most
 * 4096 bytes back (Yaz0's: zlib's MAX_DIST stays 3819 only for when to slide), good_match 32, max_lazy_match 32,
 * nice_match 273 and max_chain 4096. The bytes past the input's end that a search compares are zeros. Each match or
 * literal becomes Yaz0's: a flag byte per eight, a match in 2 bytes (3 to 17 long) or 3 (18 to 273), high bit first.
 *
 * yaz0nx_encode makes the stream (the 16-byte header given) from the decoded bytes; with `expect` it stops at the first
 * group that differs from it (a check that costs only the bytes it reads). Only integers; any build makes the same
 * bytes.
 */
#ifndef VG_YAZ0NX_H
#define VG_YAZ0NX_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The Yaz0 stream of d[0, n) (header hdr: 16 bytes, written first) into out (cap bytes): its length, or SIZE_MAX when it
 * would pass cap, memory runs out, or (expect not NULL) its bytes differ from expect's (expect has cap bytes at least). */
size_t yaz0nx_encode(const unsigned char *hdr, const unsigned char *d, size_t n, unsigned char *out, size_t cap,
                     const unsigned char *expect);

#ifdef __cplusplus
}
#endif

#endif /* VG_YAZ0NX_H */
