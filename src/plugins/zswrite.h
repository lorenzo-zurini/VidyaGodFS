/* zswrite.h - a zstd block written from its parts (zsdec.h's zsd_parts): our own Huffman and FSE coders, the literals and
 * sequences sections laid out as RFC 8878 reads them. Given the parts a block was read to (the literals' type, header
 * size, stream count and tree; the sequences, their encoding types, tables and the states the FSE streams end in), it
 * makes the block's bytes again: the coding itself has no choices left (a Huffman or FSE stream of given codes is one
 * stream), so any encoder's block is made again bit for bit.
 *
 * The tables a block sends are kept for the next one (a tree for literals that repeat it, FSE tables for codes that
 * repeat theirs), as the decoder keeps them; a dictionary's give the first block's. */
#ifndef VG_ZSWRITE_H
#define VG_ZSWRITE_H

#include "zsdec.h"

#ifdef __cplusplus
extern "C" {
#endif

/* an FSE table for encoding: per symbol and next state, the state that leads there */
typedef struct zsw_fse { zsd_fse d; uint16_t owner[53][512]; unsigned nsym; } zsw_fse;

typedef struct zsw {
    zsd_huf huf;                   /* the last tree (and its codes below) */
    uint16_t code[256];
    uint8_t len[256];
    zsw_fse t[3];                  /* LL, OF, ML: the last tables */
} zsw;

/* a writer, its first tables a dictionary's (or none) */
int zsw_init(zsw *w, const zsd_dict *dict);

/* the literals section: type 0 raw, 1 RLE, 2 Huffman with the tree desc[0, ndesc), 3 the last tree; its header's size
 * (raw and RLE 1-3 bytes, Huffman 3-5) and stream count (1 or 4). Returns its size in out, 0: refused. */
size_t zsw_literals(zsw *w, unsigned type, unsigned hsize, unsigned streams, const unsigned char *desc, size_t ndesc,
                    const unsigned char *lits, size_t n, unsigned char *out, size_t cap);

/* the sequences section: the count in nseq_bytes bytes, the encoding types (0 predefined, 1 RLE, 2 FSE with the counts
 * tab[k][0, ntab[k]), 3 the last table), the sequences, and the states each FSE stream ends in (last[k]: the decoder's
 * state at the last sequence). Returns its size, 0: refused. */
size_t zsw_sequences(zsw *w, unsigned nseq_bytes, const unsigned modes[3], const unsigned char *const tab[3], const size_t ntab[3],
                     const zsd_seq *s, size_t nseq, const uint32_t last[3], unsigned char *out, size_t cap);

/* the tables a sequences section of these encoding types and counts codes with (repeated ones the last); 0 or -1 */
int zsw_seq_tables(zsw *w, const unsigned modes[3], const unsigned char *const tab[3], const size_t ntab[3], const zsd_seq *s, size_t nseq);

/* the codes of a sequence: LL, OF and ML */
void zsw_codes(const zsd_seq *s, unsigned *ll, unsigned *of, unsigned *ml);
/* the states of table k (0 LL, 1 OF, 2 ML: as zsw_seq_tables or zsw_sequences left it) symbol sym is in, ascending */
int zsw_states_of(const zsw *w, int k, unsigned sym, uint16_t *out, unsigned *n);

#ifdef __cplusplus
}
#endif

#endif /* VG_ZSWRITE_H */
