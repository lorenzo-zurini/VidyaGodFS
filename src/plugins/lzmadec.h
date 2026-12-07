/* lzmadec.h - our LZMA and LZMA2 decoders (written from the format: the LZMA range coder, its literal, match and rep
 * symbols, and LZMA2's chunks), shared by the plugins that read LZMA data (INNO, UNITYFS, XZ, …). No library inside.
 *
 * THE FORMAT, as these decoders read it. An LZMA stream is a range-coded run of symbols over a sliding dictionary: a
 * LITERAL (one byte, coded bit by bit in a context of the previous byte's top lc bits and the position's low lp bits;
 * after a match, against the byte at the last distance), a MATCH (a length 2..273 and a new distance), a REP (a length
 * and one of the four last distances, which moves to the front) or a SHORTREP (one byte at the last distance). Which
 * one it is rides on a 12-state machine and the position's low pb bits. The range decoder starts from 5 bytes (the
 * first 0) and takes one byte whenever its range falls below 2^24. A stream either knows its decoded size or ends in an
 * END MARK (a match of distance 2^32 - 1).
 *
 * LZMA2 is a run of CHUNKS, each a control byte: 0x00 ends the stream; 0x01 / 0x02 an uncompressed chunk (with / without
 * a dictionary reset) of a 16-bit size + 1; 0x80-0xFF an LZMA chunk: bits 5-6 say what is reset (0 nothing, 1 the state,
 * 2 the state and new lc/lp/pb (a property byte follows), 3 everything and the dictionary), bits 0-4 and two bytes its
 * decoded size - 1, two bytes its coded size - 1. Each LZMA chunk's range coder starts afresh and ends exactly at its
 * coded size (its code then 0). A literal's position (for lp and pb) counts from the last dictionary reset.
 *
 * Checks (data from peers): distances never reach before the last dictionary reset nor past the dictionary; a rep
 * before any byte, a property byte lc + lp > 4 (LZMA2) or lc lp pb out of range, a chunk whose coder does not end where
 * it says, an LZMA2 stream whose first chunk does not reset the dictionary or whose first LZMA chunk has no properties:
 * all refused, never a crash. */
#ifndef VIDYAGODFS_LZMADEC_H
#define VIDYAGODFS_LZMADEC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- LZMA (one stream, its input whole in memory) ------------------------------------------------------------------ */

/* how lzma1_decode_mem decodes */
enum {
    LZ1_EXACT = 0,      /* exactly outcap bytes, then the stream must end there: with no end mark (its coder at 0, every
                         * input byte used) or with one (every input byte used) */
    LZ1_UNTIL = 1       /* until an end mark or until the next symbol would need bytes past the input (its decoded bytes
                         * up to there; outcap bounds them) */
};
#define LZ1_STATUS_MARK 1       /* ended in an end mark */
#define LZ1_STATUS_NOMARK 2     /* ended without one (EXACT: its coder at 0; UNTIL: the input ran out) */
#define LZ1_STATUS_FULL 3       /* (UNTIL) outcap bytes made, the stream goes on */

/* An LZMA stream: props (5 bytes: lc + 9 lp + 45 pb, then the dictionary size, little-endian), then in[0, n). Decoded
 * into out[0, outcap) (which is its dictionary). 0 when it decodes, *outlen the bytes made, *used the input bytes taken,
 * *status one of LZ1_STATUS_; -1 when it is damaged (or not what mode asks). */
int lzma1_decode_mem(const uint8_t props[5], const uint8_t *in, size_t n, uint8_t *out, size_t outcap, int mode,
                     size_t *outlen, size_t *used, int *status);

/* ---- LZMA2 (streaming) ---------------------------------------------------------------------------------------------- */

typedef struct lz2dec lz2dec;

/* A decoder of LZMA2 data whose dictionary holds dict bytes (at least 4 KiB is kept). NULL: out of memory. */
lz2dec *lz2dec_new(uint32_t dict);
void lz2dec_free(lz2dec *d);
/* Takes in[0, *inlen) and makes out[0, *outlen): on return *inlen and *outlen are what it took and made. Returns
 * LZ2_MORE (it wants more input or more room), LZ2_END (the 0x00 end byte was taken: nothing after it is taken), or
 * LZ2_ERR (the data is damaged: refuse it). */
#define LZ2_MORE 0
#define LZ2_END 1
#define LZ2_ERR (-1)
int lz2dec_run(lz2dec *d, const uint8_t *in, size_t *inlen, uint8_t *out, size_t *outlen);
/* the decoded bytes so far, and the input bytes taken so far */
uint64_t lz2dec_out(const lz2dec *d);
uint64_t lz2dec_in(const lz2dec *d);

#ifdef __cplusplus
}
#endif
#endif
