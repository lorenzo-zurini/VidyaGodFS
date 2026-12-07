/* mamehuff.h - MAME's Huffman coder (src/lib/util/huffman.cpp and bitstream.h, as chdman uses them): canonical codes of
 * at most maxbits bits over numcodes symbols, a tree built from a histogram by MAME's own weighting search, and the two
 * ways MAME writes a tree (RLE of the code lengths; or those lengths themselves Huffman-coded by a small tree). A CHD's
 * map is RLE-tree coded (16 codes, 8 bits); a CHD hunk of the "huff" codec is the 8-bit coder (256 codes, 16 bits). The
 * bit order is MSB first.
 *
 * Every function is a function of its arguments (no state of its own); the encoder makes exactly MAME's bytes, so a
 * stream it made is made again from its decoded bytes alone. Decoding checks what it reads: a tree whose lengths are not
 * a prefix code (MAME's own consistency check), a code no symbol has, or a stream read past its end are refused. */
#ifndef VIDYAGODFS_MAMEHUFF_H
#define VIDYAGODFS_MAMEHUFF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MH_MAXCODES 256

/* bits in, MSB first: reading past the end gives zeros and sets over */
typedef struct mh_bitin { const uint8_t *p; uint64_t len, pos; int over; } mh_bitin;
void mh_in_init(mh_bitin *b, const void *p, size_t len);
uint32_t mh_read(mh_bitin *b, int n);                 /* n 0..32 */
size_t mh_in_bytes(const mh_bitin *b);                /* bytes taken (the last one partly) */

/* bits out, MSB first, into a buffer of cap bytes: writing past it sets over (nothing is written there) */
typedef struct mh_bitout { uint8_t *p; uint64_t cap, pos; int over; } mh_bitout;
void mh_out_init(mh_bitout *b, void *p, size_t cap);
void mh_write(mh_bitout *b, uint32_t v, int n);       /* the low n bits of v, n 0..32 */
size_t mh_out_bytes(const mh_bitout *b);              /* bytes written, the last one padded with zero bits */

typedef struct mh_tree {
    int numcodes, maxbits;
    uint8_t len[MH_MAXCODES];                         /* each symbol's code length (0: none) */
    uint32_t code[MH_MAXCODES];
    /* (mh_assign fills these for decoding: per length its first code, how many, where its symbols start in sym) */
    uint32_t first[33], count[33], base[33];
    uint16_t sym[MH_MAXCODES];
} mh_tree;

/* codes from lengths (MAME's assign_canonical_codes): 0, or -1 when the lengths are no prefix code or too long */
int mh_assign(mh_tree *t);
/* MAME's compute_tree_from_histo: lengths and codes for a histogram of t->numcodes symbols under t->maxbits */
int mh_from_histo(mh_tree *t, const uint32_t *histo);

int mh_import_rle(mh_tree *t, mh_bitin *b);           /* 0, or -1 (refused) */
void mh_export_rle(const mh_tree *t, mh_bitout *b);
int mh_import_huffman(mh_tree *t, mh_bitin *b);
void mh_export_huffman(const mh_tree *t, mh_bitout *b);

/* one symbol: its value, or -1 when the bits are no code of the tree */
int mh_decode_one(const mh_tree *t, mh_bitin *b);
static inline void mh_encode_one(const mh_tree *t, mh_bitout *b, unsigned sym) { mh_write(b, t->code[sym], t->len[sym]); }

/* the 8-bit coder (chdman's "huff" codec): src[0, n) into dst[0, cap); its length, or 0 when it does not fit */
size_t mh8_encode(const uint8_t *src, size_t n, uint8_t *dst, size_t cap);
/* dst[0, n) from src[0, len); 0, or -1 when it does not decode to exactly that */
int mh8_decode(const uint8_t *src, size_t len, uint8_t *dst, size_t n);

#ifdef __cplusplus
}
#endif
#endif
