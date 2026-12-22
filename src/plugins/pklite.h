/* pklite.h - the compression of PKWARE's PKLITE 1.12 and 1.15 (DOS programs carrying "PKLITE Copr." at 0x1E): a decoder,
 * and an encoder that makes a stream again from the decoded bytes and a short list of CORRECTIONS. Our own code, from
 * the programs' own decompressors (their code and tables read, nothing of it used) and the streams.
 *
 * THE STREAM. 16-bit little-endian flag words read from their lowest bit, the next one read as soon as the 16th bit is
 * taken; bytes between them. An item is 0 and a literal byte (with "extra compression", version bit 0x1000, the byte is
 * XORed with the number of bits left in the flag word after its 0), or 1 and a MATCH: its length by a prefix code (the
 * LARGE model, version bit 0x2000: 2 and 3 in 2 bits, 4 to 24 in 3 to 8 bits, the escape code then a byte b: 25 + b, b
 * 0xFE a segment change, 0xFF the end; the SMALL model: 2 to 9 in 2 to 4 bits, the escape then b: 10 + b, 0xFF the end),
 * then its distance: a 2-byte match one byte (1 to 255 back); else a bit 1 (the high byte 0) or 0 and the high byte by a
 * prefix code of 3 to 6 bits, then the low byte. The tables are the format's own (the same in 1.12 and 1.15).
 * THE ENCODER (PKLITE's, found from the streams): at each place the longest match within 8191 bytes back (a 2-byte one
 * only within 255; at most 277 bytes in the large model), the nearest of equals; taken unless the place after has a
 * longer one, then a literal. That predicts 98.5% to 99.6% of the items of the five real programs; the rest are the
 * CORRECTIONS the decoder reports (an item the prediction does not give, after so many it does), and segment changes
 * stand where the decoder reports them. Plain C, no global state, any thread. */
#ifndef VG_PKLITE_H
#define VG_PKLITE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PKL_LARGE 1u
#define PKL_EXTRA 2u
#define PKL_MAX_SEGS 4096u

typedef struct pkl_fix { uint32_t gap, len, dist; } pkl_fix;   /* gap: predicted items before it; len 0: a literal */

/* src[0, n) decoded into out (room cap): *made, *used (to the end code's last byte), segs[0, *nsegs) (decoded offsets of
 * the segment changes, room PKL_MAX_SEGS). When fixes is given (room *nfix on entry), the corrections against the
 * predictor are written there and *nfix set (-1 when there is no room). 0, or -1. */
int pkl_decode(unsigned flags, const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *made, size_t *used,
               uint32_t *segs, size_t *nsegs, pkl_fix *fixes, size_t *nfix);
/* the stream of dec[0, dn) with the corrections and segment changes into out (room cap): its length, or SIZE_MAX */
size_t pkl_encode(unsigned flags, const unsigned char *dec, size_t dn, const pkl_fix *fixes, size_t nfix, const uint32_t *segs,
                  size_t nsegs, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_PKLITE_H */
