/* lzxdec.h - an LZX decoder (Microsoft's LZX: CAB folders, CHM sections, the Xbox 360's XMemCompress), our own code
 * (the CAB plugin's decoder made a module of its own), for any plugin that holds LZX streams.
 *
 * An LZX STREAM is a run of FRAMES (32 KiB of output each, the last one shorter) over one window of 2^wbits bytes
 * (15..21). The first frame begins with the E8 header (1 bit; when set, 32 bits of the translation size). Blocks
 * (verbatim, aligned offset, uncompressed: 3 bits of type, 24 bits of size) run across frames; a frame's bits are 16-bit
 * little-endian words, most significant bit first, and every frame starts on a fresh word.
 *
 * Bounds: every count read from the stream is checked against the frame, the block and the window before it is used;
 * a frame is refused when its bits run past its payload. Every loop consumes bits or produces bytes.
 */
#ifndef VG_LZXDEC_H
#define VG_LZXDEC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LZX_FRAME 32768u

typedef struct lzxdec lzxdec;

/* a decoder of a window of 2^wbits bytes (15..21); NULL when out of memory or wbits is not one */
lzxdec *lzxdec_new(uint32_t wbits);
void lzxdec_free(lzxdec *d);
/* a new stream: an empty window, R0..R2 = 1, all tree lengths 0, the E8 header to come */
void lzxdec_reset(lzxdec *d);

/* One frame: payload pl[0, pn) gives the stream's next fsize bytes (1..LZX_FRAME) into out (E8 translation undone when
 * the stream asks for it). *used: the payload bytes its bits (and any uncompressed block's bytes) took, padding to the
 * word included. NULL, or why it is refused (the decoder is then unusable until lzxdec_reset). */
const char *lzxdec_frame(lzxdec *d, const uint8_t *pl, size_t pn, uint32_t fsize, uint8_t *out, size_t *used);

/* the stream's E8 header as read (valid after its first frame) */
int lzxdec_e8(const lzxdec *d, uint32_t *size);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZXDEC_H */
