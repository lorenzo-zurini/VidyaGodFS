/* nlz.h - NeoLite 2's block LZ (the stub's decoder at RVA 0x4471fe in RollerCoaster Tycoon's RCT.EXE), as decoded bytes
 * plus an OPS record, and back, bit for bit. A codec module for the NEOLITE plugin's version 2.
 *
 * A block decodes to at most 32 KiB from one input buffer that feeds three streams in the order the decoder asks:
 * 32-bit words of 4-bit fields (eight a word, lowest first), 32-bit words of single bits (32 a word, lowest first),
 * and bytes. Sixteen opcodes (a 4-bit field each): matches of 3 to 283 bytes and runs of 1 to 280 literal bytes. A match
 * copies from where an earlier TOKEN began: every literal and every match pushes its output position on a history, and
 * a match names an entry 1 to 8,192 back (a byte, or a byte and a 4- or 8-bit high part). A length byte of 255 in the
 * last opcode ends the block.
 *
 * THE OPS RECORD of a block is its input with every literal byte taken out (the decoded bytes give them back): replaying
 * the decoder over the record and the decoded bytes makes the input again exactly, whatever encoder made it.
 */
#ifndef VG_NLZ_H
#define VG_NLZ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NLZ_MAX_OUT 32768u
#define NLZ_MAX_IN 32768u

/* Decodes the block at in[0, inn): its bytes into out (NLZ_MAX_OUT of room; *outn), the input bytes it used (*used), and
 * when ops is not NULL the ops record (room: inn bytes; *opsn). 0, or -1 when it is not such a block. */
int nlz_decode(const uint8_t *in, size_t inn, uint8_t *out, size_t *outn, size_t *used, uint8_t *ops, size_t *opsn);

/* The block's input again from its decoded bytes (dec: decn available; the block takes the first *decused of them) and
 * its ops (all opsn of them): into out (outcap of room; *outn written). 0 or -1. */
int nlz_encode(const uint8_t *dec, size_t decn, const uint8_t *ops, size_t opsn, uint8_t *out, size_t outcap, size_t *outn,
               size_t *decused);

#ifdef __cplusplus
}
#endif

#endif /* VG_NLZ_H */
