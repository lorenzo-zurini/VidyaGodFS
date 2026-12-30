/* qtm.h - Quantum (David Stafford's compressor, Cinematronics; a CAB folder's method 2), our own code: a decoder that
 * also gives a frame's LZ parse, and an encoder that makes the frame's bytes again from its decoded bytes and that parse.
 *
 * THE FORMAT (as Microsoft's cabinets hold it). A folder is FRAMES of 32 KiB of output (the last shorter), one per CFDATA
 * block, over a window of 2^wbits bytes (10..21: the folder's type, bits 8-12). The models carry over from frame to frame;
 * each frame restarts the arithmetic coder (H = 0xFFFF, L = 0, C = its first 16 bits) and ends on a byte, padded with zero
 * bytes. Bits are read most significant first, byte by byte.
 *   SYMBOLS come from adaptive frequency MODELS (a symbol list sorted by frequency, cumulative counts, +8 per use; past
 *   3800 the counts are halved, and every 50th time the list is sorted again): a SELECTOR (7 symbols) says what comes:
 *   0-3 a literal from one of four models of 64 bytes each; 4 a match of 3 bytes, 5 of 4 bytes (their positions from
 *   their own models of 24 and 36 slots), 6 a longer match (its length from a model of 27 slots, its position from one of
 *   2 * wbits slots). A slot's extra bits are read raw, MSB first, from the stream where the coder has read up to.
 *   The coder is a 16-bit arithmetic coder (Witten, Neal and Cleary's: E1/E2 shifts, and E3 by flipping bit 14).
 * A frame's ENDING is what its encoder chose when it flushed its coder: the bits from the first one the symbols do not
 * fix (the coder's last 16 bits, and any underflow bits still pending) to the frame's last byte are kept as the TAIL.
 *
 * THE PARSE: the frame's matches in order, as (bytes of literals before it, its length, its distance), then the literals
 * after the last one. With it and the frame's bytes the encoder makes every symbol and raw bit again; Microsoft's own
 * compressor is not needed (nor known). */
#ifndef VG_QTM_H
#define VG_QTM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QTM_FRAME 32768u

typedef struct qtm_model qtm_model;
typedef struct qtm qtm;

/* the models of a folder of a window of 2^wbits bytes (10..21); NULL when out of memory or wbits is not one */
qtm *qtm_new(uint32_t wbits);
void qtm_free(qtm *q);
/* a copy of the models (and the window, when the source has one) into dst, made by qtm_new with the same wbits */
void qtm_copy(qtm *dst, const qtm *src);

/* One frame: payload pl[0, pn) decodes to out[0, fsize) (fsize: 1..QTM_FRAME; the window keeps the folder's bytes for
 * matches). With ops (room for 3 varints a byte of output: at most 30 * fsize + 10 bytes) the frame's parse is written
 * there (*opsn its length), and *tail_at gets where its tail begins (a byte of the payload). NULL, or why it does not
 * decode (the models are then not usable). The payload's bytes after the frame's last byte must be zeros. */
const char *qtm_decode(qtm *q, const uint8_t *pl, size_t pn, uint8_t *out, uint32_t fsize, uint8_t *ops, size_t *opsn,
                       size_t *tail_at);

/* The frame again: from its decoded bytes dec[0, fsize), its parse ops[0, opsn) and its tail (the payload's bytes from
 * tail_at, tail_n of them), into out (room: cap bytes; the payload is tail_at + tail_n bytes). 0, or -1 when the parse
 * does not read, does not fit the frame, or the bits before the tail do not reach tail_at. The models move on as the
 * decoder's do. */
int qtm_encode(qtm *q, const uint8_t *dec, uint32_t fsize, const uint8_t *ops, size_t opsn, const uint8_t *tail, size_t tail_n,
               size_t tail_at, uint8_t *out, size_t cap);

/* A frame of our own (tests; a Quantum writer): dec[0, fsize) by the parse ops[0, opsn), the coder flushed as Witten, Neal
 * and Cleary flush it (the bit that names the interval's quarter and the pending bits), into out (room cap: zeros past
 * the stream). Its length, or (size_t)-1. */
size_t qtm_compress(qtm *q, const uint8_t *dec, uint32_t fsize, const uint8_t *ops, size_t opsn, uint8_t *out, size_t cap);
/* As qtm_compress, with the payload reaching `slack` zero bits past the decoder's look-ahead (Microsoft's compressor:
 * 2, qtmenc.h) */
size_t qtm_compress_x(qtm *q, const uint8_t *dec, uint32_t fsize, const uint8_t *ops, size_t opsn, unsigned slack, uint8_t *out,
                      size_t cap);

/* The models move on over a frame as its decode moved them, without making its bytes (to reach a later frame). */
int qtm_skip(qtm *q, const uint8_t *dec, uint32_t fsize, const uint8_t *ops, size_t opsn);

#ifdef __cplusplus
}
#endif

#endif /* VG_QTM_H */
