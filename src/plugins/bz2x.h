/* bz2x.h - bzip2 for the plugins: streams decoded as bzip2 1.0.8 decodes them, and blocks and streams made exactly as
 * bzip2 1.0.x's compressor makes them. Adapted from bzip2 1.0.8 (bz2x.c, bz2xenc.c and bz2xsort.c keep its licence and
 * copyright notice); the BZIP2 plugin (bzip2.c) and the bzip2 model (bzmodel.c) call it.
 *
 * THE FORMAT. A stream is "BZh" and its block size (a digit 1-9, in units of 100000 bytes), BLOCKS, then the 48-bit end
 * magic 0x177245385090, the stream's combined CRC (32 bits) and zero bits to a byte. Bits are written most significant
 * first and blocks are not byte-aligned. A block is the 48-bit magic 0x314159265359, its CRC (CRC-32/BZIP2 of its decoded
 * bytes: polynomial 0x04c11db7, not reflected, initial and final ~0), a randomised bit, the 24-bit original pointer, the
 * used-byte map (16 bits, then 16 per set bit), the number of Huffman tables (3 bits, 2-6), the number of selectors (15
 * bits), each selector move-to-front coded in unary, each table's code lengths (5 bits, then per symbol a delta in
 * 2-bit steps ended by a 0 bit), then the symbols, 50 per selector: move-to-front indexes + 1 of the BWT's last column,
 * zero runs in bijective base 2 (RUNA 0, RUNB 1), and the end-of-block symbol (the bytes in use + 1). The BWT is of the
 * block's RLE1 bytes: a run of 4 to 255 of a byte written as 4 of it and a count byte (0-251). The combined CRC is, over
 * the blocks, crc = (crc << 1 | crc >> 31) ^ block's CRC.
 *
 * DECODING (bz2x_dec): what bzip2 1.0.8's decompressor accepts, it accepts, giving the same bytes and taking the same
 * input bytes (a stream's last byte holds its combined CRC's last bit); what it refuses (a header, magic, code length,
 * selector, symbol, run, original pointer, run without its count byte, block or combined CRC out of place), it
 * refuses, as it refuses an input that ends early. Randomised blocks (bzip2 0.9's) decode.
 *
 * ENCODING (bz2x_enc): the compressor of bzip2 1.0.x (1.0.3 to 1.0.8: the code lengths capped at 17) at work factor 30,
 * bit for bit: where its blocks end (a block is compressed before an input byte when it holds 100000 * size - 19 RLE1
 * bytes or more; the run still open goes into the next block), its block sort (bz2xsort.c: the main sort with its budget,
 * the fallback sort below 10000 bytes or when the budget runs out), the move-to-front and zero runs, its table procedure
 * (2-6 tables by the number of symbols, its initial partition, 4 rounds of each group to its cheapest table, lowest on a
 * tie, and the tables built again by its heap-based code length builder) and the block and stream writer. Never a
 * randomised block (bzip2 0.9.5 and later never randomise).
 */
#ifndef VG_BZ2X_H
#define VG_BZ2X_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BZ2X_MAX_ALPHA 258       /* symbols: RUNA, RUNB, 255 move-to-front indexes, end of block */
#define BZ2X_MAX_CODE_LEN 23     /* the decode tables' arrays (lengths go to 20) */
#define BZ2X_GROUP 50            /* symbols per selector */
#define BZ2X_MAX_SELECTORS 18002 /* 2 + 900000 / 50 */
#define BZ2X_OVERSHOOT 34        /* the bytes the block sort reads past a block (it copies the block's first ones there) */

/* the most a stream of n bytes takes at any block size (bzip2's bound: n + 1% + 600, and some) */
#define BZ2X_BOUND(n) ((size_t)(n) + (size_t)(n) / 100u + 1200u)

/* ---- the tables ---- */
extern const uint32_t bz2x_crc_table[256];   /* CRC-32/BZIP2, most significant bit first */
extern const int32_t bz2x_rnums[512];        /* the randomised blocks' table (bzip2 0.9's) */
#define BZ2X_CRC(crc, b) ((crc) << 8 ^ bz2x_crc_table[((crc) >> 24) ^ (uint8_t)(b)])
uint32_t bz2x_crc(const unsigned char *p, size_t n);   /* a block's CRC: initial ~0, each byte, final ~ */

/* ---- Huffman (bzip2 1.0.8's huffman.c) ----
 * bz2x_code_lengths: the code lengths of freq[0, alpha) (a zero count taken as 1) at most maxlen long: bzip2's
 * heap-ordered tree, each node's weight its count << 8 | its depth; when a code is longer than maxlen every count c
 * becomes 1 + c / 2 and the tree is built again (the counts end at 1s and 2s, whose tree is complete: any maxlen with
 * 2^maxlen >= alpha is reached). 0, or -1 when maxlen is too short for alpha symbols (bzip2's loop never ends there).
 * The counts add up to less than 2^23 (a block's at most 900001 symbols always do: bzip2's weights are 31 bits).
 * bz2x_decode_tables: the canonical decoding tables of len[0, alpha) with lengths in [minlen, maxlen]: perm the
 * symbols by length then index, limit[l] the last code of length l, base[l] what to subtract from a code of length l to
 * index perm (limit and base have BZ2X_MAX_CODE_LEN entries; limit 0 outside [minlen, maxlen]). */
int bz2x_code_lengths(uint8_t *len, const int32_t *freq, int alpha, int maxlen);
void bz2x_decode_tables(int32_t *limit, int32_t *base, int32_t *perm, const uint8_t *len, int minlen, int maxlen, int alpha);

/* ---- the block sort (bzip2 1.0.8's blocksort.c, work factor 30) ----
 * The block is the nblock (1 to 900000) bytes at (uint8_t *)arr2; arr2 holds nblock + BZ2X_OVERSHOOT uint32_t, ptr
 * nblock, ftab 65537. ptr is left holding the rotations' sorted order, the block's bytes are kept, the rest of arr2 and
 * ftab are overwritten. Returns the original pointer (where rotation 0 is in the order). */
int32_t bz2x_sort(uint32_t *ptr, uint32_t *arr2, uint32_t *ftab, int32_t nblock);

/* ---- decoding ----
 * A decoder reads one stream at a time from `in` (it asks for more bytes as it needs them, and may be given more than
 * the stream holds: what it took is bz2x_dec_used). bz2x_dec_read gives up to cap decoded bytes: BZ2X_MORE (*made > 0:
 * more to come), BZ2X_END (the stream ended, its every CRC right; *made may be > 0), BZ2X_BAD (not a stream bzip2
 * 1.0.8 reads whole: damaged, or the input ended early; nothing more comes) or BZ2X_NOMEM. */
enum { BZ2X_MORE = 0, BZ2X_END = 1, BZ2X_BAD = -1, BZ2X_NOMEM = -2 };
typedef size_t (*bz2x_in_fn)(void *user, unsigned char *buf, size_t cap);   /* bytes given; 0: none left */
typedef struct bz2x_dec bz2x_dec;
bz2x_dec *bz2x_dec_new(void);
void bz2x_dec_free(bz2x_dec *d);
void bz2x_dec_start(bz2x_dec *d, bz2x_in_fn in, void *user);
/* NSIS's bzip2 (the NSIS installers' own fork of bzip2 1.0.0): no "BZh" header (the block size is NSIS's build setting:
 * `level`), each block's magic is its first byte 0x31 alone with no CRC and no randomised bit, then the 24-bit original
 * pointer and the block as bzip2's; the stream ends with the byte 0x17 alone (no combined CRC), then zero bits to a
 * byte. Code lengths go to 20 (bzip2 1.0.0's). Nothing is checked by a CRC: the caller checks what it decodes. randbit:
 * NSIS 2.0's betas still write the randomised bit after the 0x31 (always 0 from their compressor; a set one decodes). */
void bz2x_dec_start_nsis(bz2x_dec *d, bz2x_in_fn in, void *user, unsigned level, int randbit);
int bz2x_dec_read(bz2x_dec *d, unsigned char *out, size_t cap, size_t *made);
uint64_t bz2x_dec_used(const bz2x_dec *d);   /* after BZ2X_END: the stream's bytes */

/* The one stream at src[0, sn) (bytes after it are not read) into dst: 0 with *dn its decoded size (and *used its
 * bytes, when given), -1 when it does not decode or does not fit cap bytes, -2 out of memory. */
int bz2x_decompress(unsigned char *dst, size_t cap, size_t *dn, const unsigned char *src, size_t sn, size_t *used);

/* ---- encoding ---- */
typedef struct bz2x_enc bz2x_enc;   /* the compressor's arrays (about 8 MB, made for the largest block size asked) */
bz2x_enc *bz2x_enc_new(void);
void bz2x_enc_free(bz2x_enc *e);

/* The block bzip2 1.0.x makes of d[0, n) at block size `level` (1-9) when those bytes are one whole block of a stream:
 * 0 with *bits its bits (bit 0 the first of its magic; inside e, valid until e's next use; 8 zero bytes after them, the
 * bits after the last zeros), *nbits and its CRC. -1 when n is 0 or the bytes do not fit one block (bzip2 would end a
 * block before their end), -2 out of memory. */
int bz2x_block(bz2x_enc *e, const unsigned char *d, size_t n, unsigned level, const unsigned char **bits, uint64_t *nbits,
               uint32_t *crc);

/* The stream bzip2 1.0.x makes of src[0, n) (all of it given at once, BZ_FINISH: as BZ2_bzBuffToBuffCompress) at block
 * size `level` into dst: its length, or SIZE_MAX when it does not fit cap bytes (BZ2X_BOUND(n) always fits) or out of
 * memory. */
size_t bz2x_compress(bz2x_enc *e, unsigned char *dst, size_t cap, const unsigned char *src, size_t n, unsigned level);
/* The stream NSIS's bzip2 (bz2x_dec_start_nsis) makes of src[0, n) at block size `level`: bzip2 1.0.0's compressor (code
 * lengths capped at 20, not 17), its blocks framed as NSIS frames them (randbit: NSIS 2.0 beta's framing). As
 * bz2x_compress otherwise. */
size_t bz2x_compress_nsis(bz2x_enc *e, unsigned char *dst, size_t cap, const unsigned char *src, size_t n, unsigned level,
                          int randbit);

#ifdef __cplusplus
}
#endif

#endif /* VG_BZ2X_H */
