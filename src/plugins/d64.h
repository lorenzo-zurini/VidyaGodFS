/* d64.h - Deflate64 (PKWARE's "enhanced deflate", ZIP method 9) streams as their decoded bytes plus a TOKEN RECORD, and
 * back, bit for bit. A codec module: any plugin holding Deflate64 streams (NEOLITE 2's sections; ZIP's method 9 later)
 * calls it.
 *
 * Deflate64 is RFC 1951 deflate with a 64 KiB window: length code 285 is length 3 plus 16 extra bits (deflate's 285 is
 * 258, no extra bits), distance codes 30 and 31 exist (32769 and 49153, 14 extra bits each), so a dynamic block may
 * declare HDIST up to 32.
 *
 * THE TOKEN RECORD keeps every bit of the stream a decoder cannot know from the decoded bytes, least significant first as
 * deflate packs them: each block's 3 header bits; a stored block's padding bits up to the byte, LEN (16 bits; NLEN must
 * be its complement, as every decoder checks); a dynamic block's header exactly as sent (HLIT, HDIST, HCLEN, the code
 * length code's lengths, every code length symbol with its extra bits); then per symbol of a coded block a 0 bit for a
 * literal (its code is the canonical one of the block's table, its value the next decoded byte) or a 1 bit and the
 * symbol's own bits as sent (a length code and extra bits, the distance code and extra bits, or the end of block); after
 * the final block the padding bits up to the byte. The record is padded with zero bits to a byte.
 * Given the decoded bytes and the record, the stream is made again exactly whatever encoder made it: no decision of the
 * encoder is guessed.
 *
 * Bounds: every read is checked against its buffer; a stream that does not decode, needs more output room than given,
 * or reaches back past the start of its output is refused.
 */
#ifndef VG_D64_H
#define VG_D64_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define D64_OK 0
#define D64_ERR (-1)

/* Decodes the Deflate64 stream at in[0, inn) (its final block ends it): its bytes into out (outcap of room: *outn of them
 * written), *used the stream's bytes (to the byte after its last bit). When rec is not NULL, its token record into rec
 * (reccap bytes of room; *recn written; at most d64_record_bound(inn) are ever needed). D64_OK or D64_ERR. */
int d64_decode(const uint8_t *in, size_t inn, size_t *used, uint8_t *out, size_t outcap, size_t *outn, uint8_t *rec,
               size_t reccap, size_t *recn);

/* The record's room for a stream of inn bytes. */
size_t d64_record_bound(size_t inn);

/* Makes the stream again from its decoded bytes dec[0, decn) and its record rec[0, recn) into out (outcap of room; *outn
 * written). D64_OK, or D64_ERR when the record does not read against the bytes (or the room is short). */
int d64_encode(const uint8_t *dec, size_t decn, const uint8_t *rec, size_t recn, uint8_t *out, size_t outcap, size_t *outn);

#ifdef __cplusplus
}
#endif

#endif /* VG_D64_H */
