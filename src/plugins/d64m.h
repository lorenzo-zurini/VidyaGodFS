/* d64m.h - Deflate64 streams as their decoded bytes plus a MODEL record, and back, bit for bit: a codec module beside
 * d64.h (whose token record keeps every token: any encoder's stream, at about two thirds of its size). Here the TOKENS
 * ARE PREDICTED by a model of NeoLite 2's Deflate64 encoder (StratusBurg, 2001; found from RollerCoaster Tycoon 1 and 2's
 * sections): at each position the longest match within the 64 KiB window (the nearest of equal length; a whole-chain
 * search over a 3-byte hash, at most 8192 candidates), unless the next position has a longer one (then a literal), and
 * never a 3-byte match 16 KiB or more back. The record keeps what the model does not decide: every block's own bits (its
 * type and, for a dynamic block, its header as sent: the Huffman tables the encoder chose), its number of tokens, a
 * stored block's padding and length, the final padding, and the tokens the prediction gets wrong (a literal, or a match's
 * length and distance; a length 258 or less sent with code 285). So ANY Deflate64 stream is made again exactly; a stream
 * NeoLite made costs about 2 to 10 per cent of its size instead of about 65.
 *
 * RECORD (varints, least significant group first): the number of blocks; per block a byte (bit 0 final, bits 1-2 the
 * type), then for a stored block its padding bits' count and value and its length, for a dynamic block its header's bit
 * count and its bits (least significant first, padded to a byte), then (coded blocks) its token count; then the final
 * padding's bit count and value; the number of corrections; per correction its token index less the previous one's, its
 * length << 1 | (1: sent with code 285; 0 for a literal) and, for a match, its distance. The predictor is part of the
 * record's meaning: a change to it is a new layout. */
#ifndef VG_D64M_H
#define VG_D64M_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Decodes the stream in[0, inn) (to its final block): its bytes into out (outcap of room, *outn written), *used its bytes,
 * and its model record (*rec, malloc'd, *recn bytes). 0, or -1 when it does not decode (or out of memory). */
int d64m_decode(const uint8_t *in, size_t inn, size_t *used, uint8_t *out, size_t outcap, size_t *outn, uint8_t **rec, size_t *recn);

/* The stream again from its decoded bytes dec[0, dn) and its record into out (exactly outn bytes). 0, or -1 when the record
 * does not make a stream of that length over these bytes. */
int d64m_encode(const uint8_t *dec, size_t dn, const uint8_t *rec, size_t recn, uint8_t *out, size_t outn);

#ifdef __cplusplus
}
#endif

#endif /* VG_D64M_H */
