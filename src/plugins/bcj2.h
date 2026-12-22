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

/* THE ENCODER. Which branches it converts: a RULE (an encoder's own), then the EXCEPTIONS (the ordinals, ascending,
 * of the decisions that go the other way). A decision is made at every opcode the decoder decodes a bit for; the
 * encoder also codes a 0 for an opcode that is the input's last byte (the decoder never reads it), as 7-Zip's do.
 * Under every rule an opcode is converted only with at least 4 bytes after it and a relative address whose high byte
 * is 0x00 or 0xFF; the address it reaches is (the position after the 4 bytes) + the relative address, signed.
 *   BCJ2_RULE_LIMIT: and that address is in [0, limit) (an encoder that knows only the input's size).
 *   BCJ2_RULE_FILES: and that address is inside the file the 4 bytes start in (the input is the files back to back,
 *     ends[] their ends, ascending; a position past the last end converts nothing): 7-Zip 3.x's to 9.x's encoders (and 4.x's).
 *   BCJ2_RULE_FIRST: as BCJ2_RULE_FILES, but in the first file wherever the address reaches (the encoder does not know
 *     that file's size): 7-Zip 9.x's later encoders (BioShock Infinite's cracks).
 * The outputs: main, call and jump at most n bytes each, rc at most n + 16. */
enum { BCJ2_RULE_LIMIT = 0, BCJ2_RULE_FILES = 1, BCJ2_RULE_FIRST = 2 };
typedef struct bcj2_rule {
    int kind;
    uint64_t limit;          /* BCJ2_RULE_LIMIT */
    const uint64_t *ends;    /* BCJ2_RULE_FILES, BCJ2_RULE_FIRST */
    size_t nends;
} bcj2_rule;
typedef struct bcj2_out {
    uint8_t *main_, *call, *jump, *rc;   /* the caller's buffers */
    size_t mainn, calln, jumpn, rcn;     /* what was written */
} bcj2_out;

/* 0, or -1 when an exception names a decision that cannot be made (a conversion with fewer than 4 bytes left) or the
 * exceptions are not ascending or not all used. */
int bcj2_encode(const uint8_t *in, size_t n, const bcj2_rule *rule, const uint64_t *exc, size_t nexc, bcj2_out *o);

/* The decisions the rule gets wrong: given the range coder stream of the four that decode to in[0, n), the ordinals
 * (ascending) where its bit differs from the rule's, into exc (at most cap of them; the count is returned even past
 * cap), or (size_t)-1 when the stream does not decode or converts what cannot be converted. */
size_t bcj2_exceptions(const uint8_t *in, size_t n, const bcj2_rule *rule, const uint8_t *rc, size_t rcn, uint64_t *exc,
                       size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_BCJ2_H */
