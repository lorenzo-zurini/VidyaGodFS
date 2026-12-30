/* z093.h - zlib 0.93's deflate (z093.c): InstallShield 5's compressor, made again exactly.
 *
 * A small handle over a private, altered copy of zlib 0.93's deflate (src/plugins/z093/, under the zlib licence): raw
 * deflate streams (no zlib header) fed in pieces, each piece in one deflate() call with the flush its caller names. Its
 * flush values are zlib 0.93's: Z093_NO_FLUSH 0, Z093_PARTIAL 1, Z093_FULL 2, Z093_SYNC 3, Z093_FINISH 4. */
#ifndef VG_Z093_H
#define VG_Z093_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { Z093_NO_FLUSH = 0, Z093_PARTIAL = 1, Z093_FULL = 2, Z093_SYNC = 3, Z093_FINISH = 4 };

typedef struct z093 z093;

/* deflateInit2(level 1..9, raw, windowBits 9..15, memLevel 1..9, strategy 0 default, 1 filtered, 2 Huffman only: zlib
 * 0.93 takes windowBits 8 too, but its 256-byte window is smaller than its lookahead and it runs past it). Its
 * buffers are zeroed (as calloc gives them: the window's bytes past the input are read by zlib 0.93's match search).
 * NULL when out of memory or the parameters are not zlib 0.93's. */
z093 *z093_new(int level, int wbits, int memlevel, int strategy);
void z093_free(z093 *z);
/* a second handle in the same state (every buffer copied), or NULL */
z093 *z093_dup(const z093 *z);
/* deflateReset: a new stream, the window's bytes left as the last one left them (zlib 0.93 neither clears nor moves
 * them, and its match search and its last insertions read past the input), the hash cleared. */
int z093_reset(z093 *z);
/* The most bytes one piece of n input bytes can make (z093_put needs that much room). */
size_t z093_bound(size_t n);
/* One deflate() call over the piece [in, in + n) with flush, its output appended to out (cap bytes of room, at least
 * z093_bound(n)); how many bytes it wrote, or -1 (an error, or out of room). The handle is unusable after an error. */
long z093_put(z093 *z, const unsigned char *in, size_t n, int flush, unsigned char *out, size_t cap);
/* the handle's memory in bytes (for bounds on checkpoints) */
size_t z093_size(const z093 *z);

#ifdef __cplusplus
}
#endif

#endif /* VG_Z093_H */
