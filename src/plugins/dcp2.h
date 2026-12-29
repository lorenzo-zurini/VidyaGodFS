/* dcp2.h - the deflate of Dwango's "CP2" client installer volumes (DWANGO/DW203.001 on the Deathkings of the Dark Citadel
 * CD, 1996), made again EXACTLY from a stream's decoded bytes and a few parameters (arc-pkzip, 12-29).
 *
 * The maker is not identified by name: PKZIP 2.04c, 2.04e and 2.04g (DOS, -ex, under DOSBox-X) make other streams, and so
 * does every Info-ZIP setting. Its behaviour was found from the seven real streams of DW203.001 alone, by differential
 * testing against models written for the purpose (no program was run as an oracle, none was read):
 *   - the parse is Gailly's lazy evaluation (deflate_slow: the match at p+1 is searched while the one at p is pending,
 *     and taken when longer), with good 32, lazy 258, nice 258 and a chain of 4096 (hash bits 13 to 15, chains of 1024 or
 *     more, nice and lazy of 128 or more, and good 8 or 16 make the same seven streams; these are the parameters kept);
 *     there is no TOO_FAR rule: 3-byte matches reach as far as any other;
 *   - the input is read in CHUNKS of 4096 bytes into a 32 KiB RING, and a chunk is read only when the parse reaches it:
 *     a match never runs past the end of the chunk its first byte is in, and the hash of the last two positions of a
 *     chunk is taken with the ring's bytes that the next chunk has not yet replaced (those of the chunk 32 KiB before, or
 *     zeros at first). No real match crosses a multiple of 4096 (4,677 of them), and positions 4094 and 4095 of
 *     DWANGO.DOC are found under the hash they had before the next chunk came in;
 *   - reading a chunk evicts the one 32 KiB before it: a match reaches back only to the start of the chunk seven chunks
 *     before the current one (DWANGO.EXE's 3-byte match at distance 30,229 is not taken, its 32,488 one is);
 *   - a block ends every 8,192 tokens (the literal buffer) and is always dynamic (DMOD203.EXE's last block is dynamic
 *     where the fixed codes are 39 bits shorter);
 *   - the Huffman trees are zlib's build_tree and gen_bitlen with its heap compared on frequency alone: the smaller
 *     child taken only when strictly smaller, and a node stops sinking at a child of equal frequency; on overflow
 *     (lengths past 15, or 7 for the code-length code) zlib's count fix-up, the lengths then given out longest first to
 *     the leaves by their depth in the tree, deepest first, then by symbol, highest first (DWANGO.EXE's third block);
 *   - the code-length code is zlib's (runs of 138 zeros, repeats of 3 to 6), HLIT, HDIST and HCLEN trimmed as zlib's.
 * The window starts at zeros for each stream (no state carries from one file of a volume to the next).
 */
#ifndef VG_DCP2_H
#define VG_DCP2_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DCP2_VERSION 1u

typedef struct dcp2_params {
    uint32_t good, lazy, nice, chain;   /* the lazy evaluation's configuration (32, 258, 258, 4096) */
    uint32_t hash_bits;                 /* 15 */
    uint32_t chunk;                     /* bytes per read: 4096 */
    uint32_t ring;                      /* the ring's bytes: 32768 (a multiple of chunk, a power of two) */
    uint32_t block;                     /* tokens per block: 8192 */
} dcp2_params;

/* the parameters DW203.001's seven streams were made with */
void dcp2_default(dcp2_params *P);
/* 0 when P is one this build makes streams with, else -1 */
int dcp2_check(const dcp2_params *P);

/* Makes the raw deflate stream of in[0, n) under P into *out (malloc'd, *out_n bytes). 0, or -1 (out of memory, or
 * parameters refused by dcp2_check). n at most 64 MiB. */
int dcp2_encode(const unsigned char *in, size_t n, const dcp2_params *P, unsigned char **out, size_t *out_n);

/* the parameters as varints into buf (at most 64 bytes); the byte count */
size_t dcp2_put(const dcp2_params *P, unsigned char *buf);
/* reads what dcp2_put wrote from buf[*q, n): 0 (and *q moved past them), or -1 */
int dcp2_get(const unsigned char *buf, size_t n, size_t *q, dcp2_params *P);

#ifdef __cplusplus
}
#endif

#endif /* VG_DCP2_H */
