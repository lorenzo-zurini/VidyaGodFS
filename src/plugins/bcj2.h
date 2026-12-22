/* bcj2.h - 7-Zip's BCJ2 x86 branch converter (coder 0303011B: four inputs, one output), a codec module.
 *
 * Written from the format (as the LZMA SDK's public-domain Bcj2.c decodes it). The output is the MAIN stream's bytes,
 * except after an E8 (call), E9 (jump) or a 0F 80..8F (conditional jump) byte: there a bit is decoded from the RANGE
 * CODER stream (probabilities: one per previous byte for E8, one for E9, one for the conditional jumps; 11-bit, shift
 * 5, initialised to 1024; the coder starts with 5 bytes and normalises after each bit below 2^24); bit 1: the next 4
 * bytes are an absolute address, big-endian, from the CALL stream (E8) or the JUMP stream (E9, Jcc), written as the
 * relative address (address - (position after the opcode + 4)), little-endian. */
#ifndef VG_BCJ2_H
#define VG_BCJ2_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Decodes into out[0, outn) exactly: 0, or -1 when a stream runs short. */
int bcj2_decode(const uint8_t *main_, size_t mainn, const uint8_t *call, size_t calln, const uint8_t *jump, size_t jumpn,
                const uint8_t *rc, size_t rcn, uint8_t *out, size_t outn);

#ifdef __cplusplus
}
#endif

#endif /* VG_BCJ2_H */
