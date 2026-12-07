/* d7z.h - 7-ZIP'S DEFLATE ENCODER, EMULATED: a deflate stream 7-Zip made (its "-mx9" optimal parsing; Bloodborne's DCX
 * files are -mx9 -mfb32 -mpass1) made again from its content and a few corrections. deflate.h's unit kind 4.
 *
 * Written from the encoder's observable behaviour (its streams compared token by token with an emulation, 7-Zip's
 * binary used only as an oracle in scratch) and RFC 1951; 7-Zip's own Deflate encoder (LGPL) was never read or copied.
 * The match finder (a binary tree over 3-byte hashes, "Bt3Zip") and the Huffman code builder are adapted from the LZMA
 * SDK's LzFind.c and HuffEnc.c, which Igor Pavlov placed in the public domain. What the emulation does:
 *
 *   BLOCKS. A block's tokens are chosen with prices taken from the code lengths of the block before it (1/16 bit units;
 *     a symbol the block before did not use costs 11 bits, a distance 6; the first block's prices are 8.75 bits a
 *     literal and 11.5 bits for a length and distance code together); extra bits cost what they are. A block ends at the
 *     first stretch boundary where it holds 11264 tokens or 60923 bytes. Its codes are the Huffman codes of its symbol
 *     counts (end of block counted once) limited to 11 bits when it has more than 7000 tokens, 10 from 2000, else 9; its
 *     code-length codes limited to 7; the header's runs as zlib sends them.
 *   STRETCHES. From the current position the match finder (window 32768, 32 cycles, lengths up to the fast bytes, 32; a
 *     longest match of 32 extended to 258) gives each position's matches; a longest match past the fast bytes is taken at
 *     once; else a shortest-path search runs forward over the positions the matches reach (strictly cheaper wins: the
 *     first path found keeps a tie), stopping where no match reaches further or where a position's longest match is past
 *     the fast bytes (that match follows the path).
 *
 * The emulation reproduces every block after the first exactly on the streams it was checked on; the first block's
 * prices are not exact (some ties). So the unit keeps CORRECTIONS: a token the emulation does not predict is kept (its
 * length and distance; a literal costs its index only), and the emulation goes on from the token after it. Blocks keep
 * their type, their content length and token count; a dynamic block whose codes are not the ones the rule above gives
 * keeps its code lengths. A stream is made only when it is rebuilt bit for bit.
 *
 * BODY (after the unit's kind byte), varints LEB128: version (D7Z_VERSION), fast bytes, cycles, the stream's content
 * size and its bytes used, the number of blocks; per block a flags byte (bits 0-1 the deflate type 0 stored, 1 fixed, 2
 * dynamic; bit 2 the last block; bit 3 code lengths kept), its content length, and for fixed and dynamic blocks its
 * token count, its number of corrections and each one (the index gap from the previous one, the length (0: a literal)
 * and, for a match, the distance); kept code lengths as 316 nibbles (286 literal/length, 30 distance).
 *
 * VERSIONS. The emulation's rules and constants are what a body means: a change needs a new D7Z_VERSION beside the old.
 */
#ifndef VG_D7Z_H
#define VG_D7Z_H

#include "deflate.h"

#ifdef __cplusplus
extern "C" {
#endif

#define D7Z_VERSION 1
#define D7Z_CONTENT_MAX (256ull << 20)     /* a stream's content, at most */

typedef struct d7z_made {
    unsigned char *body;                   /* malloc'd; the unit's body after its kind byte */
    size_t nbody;
    unsigned char *content;                /* malloc'd; the stream's inflated bytes */
    uint64_t produced, used;
    uint64_t corrections, blocks;          /* (for tests and reports) */
} d7z_made;

/* Tries vgu_decode's stream (one without history). 1: made; 0: not 7-Zip's (why in err); -1: out of memory. */
int d7z_make(const vgu_decode_args *a, d7z_made *m, char *err, size_t errlen);

/* The stream again from a body and its content: into out (room: used bytes). VG_OK or VG_ERR. */
int d7z_build(const unsigned char *body, size_t nbody, const unsigned char *content, uint64_t produced, unsigned char *out,
              uint64_t used, char *err, size_t errlen);

/* A body at record [at, end): VG_OK when this build reads it. */
int d7z_check(const vg_reader *record, uint64_t at, uint64_t end, char *err, size_t errlen);

/* An encoder over one unit: the stream is made whole at its first read and kept. */
typedef struct d7z_cursor d7z_cursor;
d7z_cursor *d7z_cursor_new(void);
void d7z_cursor_free(d7z_cursor *c);
int d7z_cursor_open(d7z_cursor *c, const vg_reader *content, uint64_t content_at, uint64_t content_n, const vg_reader *record,
                    uint64_t body_at, uint64_t body_end, uint64_t used, char *err, size_t errlen);
int d7z_cursor_read(d7z_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* VG_D7Z_H */
