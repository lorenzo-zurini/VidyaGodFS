/* sithuff.h - StuffIt's Huffman coding (classic StuffIt compression method 3, as PackIt had it), our own code, decoder and
 * encoder.
 *
 * THE STREAM. Bits most significant first. The code tree comes first, written depth first: a 1 bit is a leaf followed by
 * its byte (8 bits), a 0 bit an inner node followed by its 0 branch and then its 1 branch. Then each byte's code (the
 * path from the root, 0 for the first branch), and zero bits or whatever the compressor left to the byte's end. The
 * stream holds no count: the archive's header gives the decoded size. A tree that is a single leaf gives every byte a
 * code of no bits.
 *
 * THE ENCODER. Writing the codes is exact once the tree is known; StuffIt's tree builder is not reproduced, so the tree
 * is part of what makes a stream again (sithuff_tree_read gives it, as the bits the stream begins with). Codes longer
 * than SITHUFF_MAX_LEN bits are refused (a tree that deep is not a real compressor's).
 *
 * Bounds: at most 256 leaves, codes of at most SITHUFF_MAX_LEN bits; every bit read is checked against the input's end.
 */
#ifndef VG_SITHUFF_H
#define VG_SITHUFF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SITHUFF_MAX_LEN 56u
#define SITHUFF_MAX_TREE_BITS (256u * 9u + 255u)

typedef struct sithuff_tree {
    int16_t kid[255][2];     /* inner nodes: a child is an inner node's index, or -(byte + 1) for a leaf */
    unsigned ninner;         /* 0: the tree is a single leaf (byte `single`) */
    unsigned single;
    uint64_t code[256];      /* each byte's code, its last bit lowest; len 0 with leaf[] 0: not in the tree */
    uint8_t len[256];
    uint8_t leaf[256];
} sithuff_tree;

/* Reads the tree from the start of src (n bytes) into t; *bits: the tree's length in bits. 0, or -1 when it does not read
 * (cut short, more than 256 leaves, a byte twice, a code too long). */
int sithuff_tree_read(const uint8_t *src, size_t n, sithuff_tree *t, size_t *bits);

/* Decodes from bit `bitpos` of src[0, n) at most outcap bytes into out: *outlen the bytes made, *endbit the bit after the
 * last whole code (a code cut short by the input's end is not decoded). 0, or -1 on a path the tree does not have. */
int sithuff_decode(const sithuff_tree *t, const uint8_t *src, size_t n, uint64_t bitpos, uint8_t *out, size_t outcap,
                   size_t *outlen, uint64_t *endbit);
/* the same, stopping before a code that begins at stopbit or later */
int sithuff_decode_to(const sithuff_tree *t, const uint8_t *src, size_t n, uint64_t bitpos, uint64_t stopbit, uint8_t *out,
                      size_t outcap, size_t *outlen, uint64_t *endbit);

/* A bit writer, most significant bit first. */
typedef struct sithuff_bw {
    uint8_t *out;
    size_t cap;
    uint64_t bits;           /* written so far */
    int overflow;            /* set when a bit did not fit (the rest are dropped) */
} sithuff_bw;

void sithuff_bw_put(sithuff_bw *w, uint64_t v, unsigned nbits);   /* v's low nbits, highest first (nbits <= 64) */
/* the tree's bits as the stream begins with them */
void sithuff_put_tree(sithuff_bw *w, const sithuff_tree *t);
/* the codes of d[0, n); -1 when a byte is not in the tree */
int sithuff_put_codes(sithuff_bw *w, const sithuff_tree *t, const uint8_t *d, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* VG_SITHUFF_H */
