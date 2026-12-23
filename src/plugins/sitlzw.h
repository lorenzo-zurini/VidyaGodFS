/* sitlzw.h - StuffIt's LZW (classic StuffIt compression method 2), our own code, decoder and encoder.
 *
 * THE STREAM is Unix compress's in block mode without its 3-byte header: codes of 9 to 14 bits, least significant bit
 * first; 0-255 are bytes, 256 clears the dictionary, 257 up are the dictionary's strings, one added per code after the
 * first (the previous code's string and the first byte of this one's; a code may name the string being added) until
 * code 16383. Codes go in GROUPS of eight: a group is as many bytes as the codes' width, and a group ends early, its
 * remaining bits unused, when the width grows (the decoder's next free code passes the width's last code) or after a
 * clear code (the width goes back to 9). The last group holds only the bytes its codes reach. No end code: the archive's
 * header gives the decoded size.
 *
 * THE ENCODER is greedy (the longest string the dictionary holds, as every LZW compressor). Where the compressor CLEARED
 * the dictionary is its own choice, and what it left in the unused bits of a group that ends early is whatever its
 * group buffer held (compress leaves the bytes of an earlier group there), so both are part of what makes a stream again:
 * sitlzw_decode gives the places (offsets of the decoded bytes where the code after a clear begins) and the unused bits
 * (SITLZW_PAD_* per early group end), and sitlzw_encode takes them.
 *
 * Restart points: after a clear code the stream is byte-aligned and the dictionary empty, so a stream can be cut there
 * (sitlzw_decode gives each clear's stream offset); the encoder then makes each piece on its own.
 *
 * Bounds: decode refuses a code no string has and stops at outcap bytes or the input's end; at most maxclears clears and
 * maxpads padding records are reported (more: refused).
 */
#ifndef VG_SITLZW_H
#define VG_SITLZW_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* how the unused bits of a group that ends early were filled */
enum { SITLZW_PAD_STALE = 0,   /* the group buffer's earlier bytes, as compress leaves them */
       SITLZW_PAD_ZERO = 1,    /* zero bits */
       SITLZW_PAD_BYTES = 2 }; /* neither: the bytes are kept (sitlzw_pad.bytes) */

typedef struct sitlzw_pad {
    uint8_t kind;              /* SITLZW_PAD_* */
    uint8_t hi;                /* the unused high bits of the last code's byte (compress leaves them 0) */
    uint8_t n;                 /* the unused whole bytes (after the last code's byte) */
    uint8_t bytes[14];         /* SITLZW_PAD_BYTES: those bytes */
} sitlzw_pad;

typedef struct sitlzw_info {
    uint64_t *clears;          /* decoded offsets where the code after each clear begins */
    uint64_t *clear_src;       /* the stream offset of that code (byte-aligned): a restart point */
    size_t *clear_pad;         /* the early group ends before it (its own included) */
    uint8_t (*clear_stale)[14];/* the group buffer there (what a stale padding after it can take) */
    size_t nclears, maxclears;
    sitlzw_pad *pads;          /* every group that ends early, in order */
    size_t npads, maxpads;
    uint64_t used;             /* the stream bytes the codes take (the last group's bytes) */
    uint8_t lastbits;          /* the unused high bits of the last byte: their value (the encoder writes zeros) */
} sitlzw_info;

/* Decodes src[0, n) into out until outcap bytes are made (or the input ends: *outlen says how many). 0, or -1 (a code no
 * string has; more clears or early group ends than info has room for). */
int sitlzw_decode(const uint8_t *src, size_t n, uint8_t *out, size_t outcap, size_t *outlen, sitlzw_info *info);

/* How a piece of a stream is made: from its start, or from a restart point (after a clear). */
typedef struct sitlzw_piece {
    const uint64_t *clears;    /* where it clears (ascending offsets of its bytes, in (0, dn]; one at dn: the piece ends
                                * with that clear, its group closed) */
    size_t nclears;
    const sitlzw_pad *pads;    /* its early group ends, in order (past npads: SITLZW_PAD_STALE) */
    size_t npads;
    uint8_t lastbits;          /* a piece that does not end with a clear: the last byte's unused high bits */
    int after_clear;           /* it begins at a restart point */
    const uint8_t *stale;      /* the group buffer at its start (14 bytes; NULL: zeros) */
} sitlzw_piece;

/* The piece's stream for d[0, dn) into out (cap bytes): its length, or (size_t)-1 (it does not fit; the clears are not
 * ascending or inside d; out of memory). */
size_t sitlzw_encode(const uint8_t *d, size_t dn, const sitlzw_piece *pc, uint8_t *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_SITLZW_H */
