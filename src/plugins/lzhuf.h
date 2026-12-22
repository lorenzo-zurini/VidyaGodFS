/* lzhuf.h - LZHUF: LZSS with adaptive Huffman coding, as Haruyasu Yoshizaki's LZHUF.C (1988, public domain; comments
 * translated by Haruhiko Okumura, 1989) makes it, for the plugins whose streams it made (XRDB: the file lists of
 * GSC Game World's X-Ray archives, S.T.A.L.K.E.R.'s .db files).
 *
 * THE CODE. A ring of N = 4096 bytes, its first N - F filled with spaces, and an F-byte lookahead (LZHUF.C: 60). Each
 * step is a literal byte (codes 0-255) or a match of THRESHOLD + 1 to F bytes (codes 256 - THRESHOLD + length - 1 ...,
 * so 256 + length - 3 with THRESHOLD 2) followed by its distance - 1 (12 bits: the upper 6 through LZHUF.C's fixed
 * prefix code, the lower 6 as they are). The symbols go through an adaptive Huffman tree (Vitter-like, one leaf per
 * symbol, every leaf starting at 1) whose counts are halved and the tree rebuilt when the root's count reaches
 * MAX_FREQ (LZHUF.C: 0x8000; X-Ray's copy: 0x4000). Bits are written high bit first and the last byte is padded with
 * zero bits. The encoder finds matches with LZHUF.C's binary trees (one per first byte); among equally long matches it
 * takes the nearest, a match of F bytes replaces its node. A stream is the bits alone: a container states the decoded
 * size (X-Ray: 4 bytes before the bits).
 *
 * Every call starts from a fresh tree. Plain C, no global state, any thread. */
#ifndef VG_LZHUF_H
#define VG_LZHUF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LZHUF_N 4096u
#define LZHUF_MAXF 64u               /* the longest lookahead these calls take */

typedef struct lzhuf_params {
    unsigned f;                      /* the lookahead, the longest match (LZHUF.C 60), 4..LZHUF_MAXF */
    unsigned threshold;              /* matches are longer than this (LZHUF.C 2), 1..f-2 */
    unsigned max_freq;               /* the root's count that halves the counts (LZHUF.C 0x8000, X-Ray 0x4000) */
} lzhuf_params;

extern const lzhuf_params lzhuf_okumura;   /* 60, 2, 0x8000 */
extern const lzhuf_params lzhuf_xray;      /* 60, 2, 0x4000 */

typedef struct lzhuf lzhuf;          /* a work area (about 100 KiB) */

lzhuf *lzhuf_new(void);
void lzhuf_free(lzhuf *w);

/* src[0, n) decoded into out (exactly dn bytes). The stream's bytes used (up to the byte holding its last bit), or
 * SIZE_MAX when it runs out before dn bytes are made or a match reaches outside the ring's bytes. */
size_t lzhuf_decode(lzhuf *w, const lzhuf_params *p, const unsigned char *src, size_t n, unsigned char *out, size_t dn);

/* The stream of dec[0, dn) into out (room: cap bytes); its length, more than cap when it does not fit (nothing past cap
 * is written). */
size_t lzhuf_encode(lzhuf *w, const lzhuf_params *p, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZHUF_H */
