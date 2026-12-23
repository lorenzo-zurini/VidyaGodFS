/* arsenic.h - StuffIt's Arsenic compression (method 15 of StuffIt 5 and later, and of classic archives' late writers),
 * our own code, decoder and encoder.
 *
 * THE STREAM. An adaptive arithmetic coder over three kinds of frequency models, read most significant bit first. The
 * coder keeps a 26-bit window: range starts at 2^25, code is the first 26 bits; a symbol is found from
 * code / (range / total) over the model's cumulative frequencies, then code -= (range / total) * low, range becomes
 * (range / total) * freq (the model's last symbol takes all the rest: range -= (range / total) * low), and while range
 * <= 2^24 both double and code takes the next bit. A model has its symbols' frequencies (each starting at its increment);
 * a symbol coded adds the increment to its frequency, and when the total passes the model's limit every frequency
 * becomes (f + 1) / 2. The models: the BIT model (symbols 0 and 1, increment 1, limit 256); the SELECTOR model (0-10,
 * increment 8, limit 1024); seven MOVE-TO-FRONT models for the ranges 2-3, 4-7, ..., 128-255 (increments 8, 4, 4, 4, 2,
 * 2, 1, limit 1024). A number of k bits is k symbols of the bit model, least significant first.
 *
 * The stream: 'A' and 's' (8 bits each), the block size's bits less 9 (4 bits: a block holds at most 2^bits bytes), and
 * an end bit (1: no block follows). Each block: a randomised bit, the transform index (block-size bits), then selectors
 * until 10: 0 and 1 are the digits 1 and 2 of a zero run's length in bijective base 2 (least significant first: a run of
 * the move-to-front list's first byte), 2 is the list's second byte, 3-9 name the move-to-front model whose symbol is the
 * list position. After the block the selector and move-to-front models start again, and an end bit follows; after the
 * last block, the CRC-32 (the zip one) of the decoded bytes (32 bits). The coder's last 26 bits and zero bits to the
 * byte end the stream.
 *
 * A block is the move-to-front list positions of a Burrows-Wheeler transform (the last column of the block's sorted
 * rotations; the transform index is the row of the block itself). Undone, a randomised block has the bit 0 of some bytes
 * flipped: at byte number t[0], then every t[i] bytes on (the table below, 256 entries, round and round; checked against
 * a real randomised block). Then runs: after four equal bytes, the next byte is how many more of it follow (0-251). The
 * run state starts again with each block.
 *
 * THE ENCODER makes the stream again from the decoded bytes and its writer's decisions (arsenic_params, what
 * arsenic_decode gives back): the block size; where each block ends (its length after the run coding: a writer's
 * choice); which blocks it randomised; the CRC it wrote. The run coding is the canonical one (runs of 4 to 255 as four
 * bytes and a count, across block ends); the sort is of the block's rotations; the transform index is the block's own
 * row (the first of its equal rotations, unless arsenic_block.primary names another: a block that repeats itself has
 * several). The coder ends with its 26 bits of low; a stream ended otherwise keeps its last bits elsewhere.
 *
 * Seeking: none inside a stream. A block's coder state runs on from the block before it, so a stream is made whole from
 * its start.
 *
 * Bounds: block sizes up to 2^24 bytes; at most maxblocks blocks; decode stops at outcap bytes (more: refused) and
 * refuses a selector, run or transform index out of place and a CRC that does not match.
 */
#ifndef VG_ARSENIC_H
#define VG_ARSENIC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The coder's state between blocks: low and range, and the bit model (the block models start again with each block). */
typedef struct arsenic_state {
    uint32_t low, range;
    uint16_t f0, f1;       /* the bit model's frequencies (its total is their sum) */
} arsenic_state;

typedef struct arsenic_block {
    uint32_t n;            /* the block's bytes (after the run coding) */
    uint32_t primary;      /* its transform index */
    uint8_t rnd;           /* randomised */
    uint64_t dlen;         /* its decoded bytes */
    /* (decode: where an encoder starting at this block begins, as the stream's own encoder had it then) */
    uint64_t bit;          /* the bit its randomised bit begins at (counting the coder's renormalised bits) */
    arsenic_state st;      /* the coder's state there */
    uint8_t lead;          /* the bits of that bit's byte before it (bit & 7 of them, lowest last), carries of later
                            * blocks not yet in */
    uint8_t pre[8];        /* the 8 bytes before that byte, likewise (their final value less these: the carries that
                            * later blocks sent back past the block's first byte) */
} arsenic_block;

typedef struct arsenic_info {
    unsigned blockbits;    /* 9-24 */
    arsenic_block *blocks;
    size_t nblocks, maxblocks;
    uint32_t crc;          /* the CRC the stream holds (it matches the decoded bytes, or decode refuses) */
    uint64_t databits;     /* the bits the coder had renormalised out after the last symbol */
    int model_holds;       /* the stream's bits before databits are this encoder's (the carries included) */
    arsenic_state end;     /* the coder's state after the last symbol */
} arsenic_info;

/* Decodes the stream src[0, n) into out (room for outcap bytes): *outlen the bytes made. Bits past n read as 0. 0, or -1
 * (not an Arsenic stream, damaged, more than outcap bytes or maxblocks blocks, the CRC does not match). */
int arsenic_decode(const uint8_t *src, size_t n, uint8_t *out, size_t outcap, size_t *outlen, arsenic_info *info);

/* ---- the encoder, a block at a time ---------------------------------------------------------------------------------
 * A stream can be made from any block on given the coder's state there (arsenic_block.st); the bits it writes begin at the bit the coder had
 * renormalised out to (what the bits before it hold of their last byte is `lead`, as the stream had them before the
 * carries of later blocks). A carry that runs past the first bit of the output is counted (carries_out), not applied:
 * it belongs to the bytes before. */

#define ARSENIC_ROW UINT32_MAX     /* the transform index: the block's own row as sorted */

typedef struct arsenic_enc arsenic_enc;

/* an encoder writing into out (cap bytes), its first bits the lead_n (0-7) bits of lead (lowest last), from state st
 * (NULL: the stream's start) */
arsenic_enc *arsenic_enc_new(uint8_t *out, size_t cap, const arsenic_state *st, uint32_t lead, unsigned lead_n);
void arsenic_enc_free(arsenic_enc *e);
/* the stream's head: 'A', 's', the block size, and the end bit (1: no block follows). 0 or -1. */
int arsenic_enc_head(arsenic_enc *e, unsigned blockbits, int no_blocks);
/* one block made of the decoded bytes d[0, dn) (their canonical run coding is the block: at most 2^blockbits bytes),
 * then its end bit, and after the last block the CRC. primary: ARSENIC_ROW or a row whose rotation is the block's. 0, or
 * -1 (a block too long or empty, a primary that is not the block's, out of room or memory). */
int arsenic_enc_block(arsenic_enc *e, unsigned blockbits, const uint8_t *d, size_t dn, int rnd, uint32_t primary, int last,
                      uint32_t crc);
/* the coder's 26 bits of low (the stream's end) */
int arsenic_enc_flush(arsenic_enc *e);
void arsenic_enc_state(const arsenic_enc *e, arsenic_state *st);
uint64_t arsenic_enc_bits(const arsenic_enc *e);          /* written so far, the lead's included */
uint64_t arsenic_enc_carries_out(const arsenic_enc *e);   /* carries past the output's first bit */
/* the transform index the last block written was given (its row as sorted when it was ARSENIC_ROW) */
uint32_t arsenic_enc_last_row(const arsenic_enc *e);

typedef struct arsenic_params {
    unsigned blockbits;
    const arsenic_block *blocks;   /* each block's dlen, rnd and primary (ARSENIC_ROW or the index to write) */
    size_t nblocks;
    uint32_t crc;
} arsenic_params;

/* A whole stream for d[0, dn) (the blocks' dlen add up to dn) up to the coder's end: every renormalised bit then the
 * coder's 26, most significant first into out (cap bytes), the last byte's unused bits zero. *nbits: the bits written;
 * *databits: those before the coder's 26. 0, or -1. */
int arsenic_encode(const uint8_t *d, size_t dn, const arsenic_params *p, uint8_t *out, size_t cap, uint64_t *nbits,
                   uint64_t *databits);

/* the canonical run coding's length for d[0, dn) */
uint64_t arsenic_rle_size(const uint8_t *d, size_t dn);

/* the randomised blocks' table */
extern const uint16_t arsenic_rand[256];

#ifdef __cplusplus
}
#endif

#endif /* VG_ARSENIC_H */
