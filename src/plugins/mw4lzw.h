/* mw4lzw.h - the LZW codec of MechWarrior 4's resource files (.mw4, "#VBD"): decode a stream, and make one again
 * exactly as the game's tools made it.
 *
 * THE FORMAT, as the game's reader decodes it (found from the files: every one of their compressed files decodes to its
 * stated size with it, and the encoder below makes each stream again): codes read from each byte's lowest bit up,
 * starting at 9 bits wide; code 256 clears the dictionary (the width back to 9, the next code 258), 257 ends the
 * stream; codes below 256 are bytes; the dictionary grows by one entry per code after the first following a clear
 * (the previous string plus the first byte of the current one; a code equal to the next entry is the previous string
 * plus its own first byte); the width grows by one bit when the next entry reaches 2^width, up to 12 bits. A stream
 * begins with 256.
 * THE ENCODER: greedy longest match; a code written, then the new entry added (while the next entry is below 4096); the
 * width grows when the next entry passes 2^width (one later than the decoder's, which adds its entry a code late); when
 * the dictionary is full the encoder writes 256 at the current width and starts again from 9 bits. Then the last
 * string's code and 257 (at the encoder's width: when the decoder's entry for that last code makes its width grow,
 * the end code is one bit narrower than the decoder's width); the last partial byte padded with zero bits. The game's tool wrote 3 more bytes after that
 * (a flush of its 32-bit buffer: garbage from memory), which a caller keeps as they are. */
#ifndef VG_MW4LZW_H
#define VG_MW4LZW_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* src[0, n) decoded into dst (exactly dn bytes); *used: the stream's bytes up to the end code's last byte. 0, or -1
 * (it does not decode to exactly dn bytes, or does not end) */
int mw4lzw_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, size_t *used);
/* the stream of dec[0, dn) into out (room: cap); its length, or more than cap when it does not fit (nothing more is
 * written then); (size_t)-1 when out of memory */
size_t mw4lzw_encode(const unsigned char *dec, size_t dn, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_MW4LZW_H */
