/* arjenc.h - ARJ 2.x's own encoder for compression method 1 (and the -jm, -jm1 modes), made again exactly (arjenc.c).
 *
 * Found by differential testing against ARJ 2.41a and 2.50a (shareware DOS programs, run only, under DOSBox-X), never by
 * reading any ARJ code; arjenc.c says how each rule was found. The stream format is arjlz.h's.
 *
 * The encoder has three parameters that differ between ARJ versions and modes:
 *   group  the chain walk's group size: 4 (ARJ 2.41a) or 6 (ARJ 2.50a)
 *   depth  the chain walk's budget: 256 (-m1, ARJ 2.41a), 260 (-m1, ARJ 2.50a), 512 (-jm1), 3000 (-jm)
 *   hist   the history the 31,744-byte (-m1) or 32,256-byte (-jm, -jm1) buffer keeps when it slides by 5,120 bytes:
 *          26,624 (-m1) or 27,136 (-jm, -jm1)
 * Everything else (hashes, buffer, lazy rule, Huffman blocks) is the same in the versions and modes measured.
 */
#ifndef VG_ARJENC_H
#define VG_ARJENC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* the parameter sets of the modes measured, in the order a decoder tries them for an archiver version
 * (version 6 = ARJ 2.39-2.41 style, 7 = ARJ 2.42-2.50 style) */
typedef struct arjenc_mode { uint8_t group; uint16_t depth; uint16_t hist; } arjenc_mode;
/* fills modes[0, *n) for archiver version v (all modes, the likeliest first); returns *n */
size_t arjenc_modes(unsigned v, arjenc_mode *modes, size_t cap);

/* Encodes data[0, n) as ARJ's method 1 stream made in mode m. stale[0, stale_n) are the bytes ARJ's buffer holds past
 * the end of a file that never slid the buffer (n <= hist + 5,120; NULL or short: zeros); a larger file's are its own
 * bytes 5,120 earlier. *out is malloc'd. 0, or -1 with err set (out of memory, bad parameters). */
int arjenc_encode(const uint8_t *data, size_t n, const arjenc_mode *m, const uint8_t *stale, size_t stale_n,
                  uint8_t **out, size_t *outn, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif
