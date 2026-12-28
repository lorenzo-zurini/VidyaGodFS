/* qlz14.h - our own QuickLZ 1.4 level 3 compressor (clean room), streaming with a 131,072-byte buffer: the compressor
 * Metro 2033's .vfs archives were made with (VFS4A 4). It makes the chunks QuickLZ 1.4.0 and 1.4.1 make when built with
 * QLZ_COMPRESSION_LEVEL 3 and QLZ_STREAMING_BUFFER 131072, byte for byte, chunk after chunk of one stream.
 *
 * Written from the format alone (lztok.h's QuickLZ level 3, our own decoder) and from differential testing against
 * QuickLZ's releases run as black boxes (never read: QuickLZ is GPL or commercial). qlz14.c says how each behaviour was
 * found. QuickLZ 1.5.0 differs (its decision to store a chunk whole), 1.5.1 more (its matches).
 *
 * A stream: qlz14_new, then qlz14_chunk for each chunk in order (a chunk of 1 to 2^31 bytes); qlz14_reset starts a new
 * stream. To make a chunk out of order, a caller sets the state the stream had before it: qlz14_resume(q, counter) for a
 * chunk the stream begins afresh (see qlz14_fresh), else runs the chunks of its epoch before it first.
 */
#ifndef VG_QLZ14_H
#define VG_QLZ14_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QLZ14_BUF 131072u
/* room for one chunk of n bytes as qlz14_chunk writes it (the header, the stored bytes or what is made before the
 * compressor gives up on a chunk) */
#define QLZ14_BOUND(n) ((size_t)(n) + (size_t)(n) / 4 + 64)

typedef struct qlz14 qlz14;

qlz14 *qlz14_new(void);
void qlz14_free(qlz14 *q);
/* a new stream (the buffer empty) */
void qlz14_reset(qlz14 *q);
/* the stream's buffer position (the bytes of the current epoch's chunks before the next one) */
uint32_t qlz14_counter(const qlz14 *q);
/* Whether a chunk of n bytes at buffer position counter starts afresh (no match of it can reach a byte before it): it
 * does not fit the buffer, or it is the buffer's first, or (after) the chunk before it was stored. after_stored: the
 * chunk before it in the stream was stored. */
int qlz14_fresh(uint32_t counter, uint64_t n, int after_stored);
/* the state a fresh chunk at that buffer position starts from (no history) */
void qlz14_resume(qlz14 *q, uint32_t counter);
/* Compresses the stream's next chunk src[0, n) (1 <= n < 2^31) into dst (QLZ14_BOUND(n) bytes): its length (header
 * included). *stored: 1 when the chunk was stored whole (its header's bit 0 clear), else 0. *pad: the bytes at the
 * chunk's end that are padding: a compressed chunk shorter than 12 bytes is padded to 12, and QuickLZ leaves those bytes
 * as they were in its output buffer (whatever its caller had there), so they are no part of what it makes; we write 0. */
size_t qlz14_chunk(qlz14 *q, const unsigned char *src, uint32_t n, unsigned char *dst, int *stored, unsigned *pad);

#ifdef __cplusplus
}
#endif

#endif /* VG_QLZ14_H */
