/* hicomp.h - Capcom's "Hi_Comp" LZSS, as Resident Evil 3's PC port (Sourcenext/Capcom, 2000-2006) stores the blocks of
 * its rofs*.dat files (rofs.c). Our own code, from the game's decompressor (BIOHAZARD(R) 3 PC.exe) and the real blocks.
 *
 * THE STREAM. Bits, most significant first. An item is a flag bit; 0: a literal (8 bits); 1: a match: a 12-bit place in
 * the 4096-byte RING and a 4-bit length - 2 (2 to 17 bytes). The ring starts as every byte value 0 to 255 sixteen times
 * in a row (place 16 * v + i holds v), and 256 bytes past its end hold zeros. A literal is written to the ring at the
 * current place P; a match copies ring[place, place + length) (as it is BEFORE this item: the decoder copies the source
 * to the output first) to the output and then to ring[P, P + length). P moves on by the item's length; when it reaches
 * 4096 or more it goes back to 0 (bytes written past 4095 land in the 256 spare bytes, where a match near 4095 can still
 * read them). Items run until the block's decoded size is reached; the last byte's unused low bits are whatever the
 * tool left there.
 *
 * THE MODEL ENCODER. Capcom's tool is not known; the real blocks follow a simple rule closely: at each place the longest
 * match (up to 17 bytes, at most what is left), ties going to the OLDEST place in the ring (the first one at or after P
 * going round: P, P + 1, ..., 4095, 0, ..., P - 1); a literal when no match of 2 bytes or more exists. Where a real
 * block chose otherwise, the plugin keeps the real choice as an exception (rofs.c's record): vg_hicomp_model gives the
 * rule's choice, the caller decides.
 *
 * Plain C, no global state; a model is the caller's (one per thread). */
#ifndef VG_HICOMP_H
#define VG_HICOMP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HICOMP_RING 4096u
#define HICOMP_SPARE 256u
#define HICOMP_MAXLEN 17u

/* one item: len 1 = a literal (place unused), 2..17 = a match from `place` */
typedef struct hicomp_item { uint16_t place; uint8_t len; } hicomp_item;

typedef struct hicomp_model {
    unsigned char ring[HICOMP_RING + HICOMP_SPARE];
    uint64_t has[256][HICOMP_RING / 64];   /* for each byte value, the places in [0, 4096) holding it */
    unsigned p;                            /* the current place */
    uint64_t used[HICOMP_RING / 64];       /* (model 2) the places an item marked: see hicomp_model2_choose */
} hicomp_model;

void hicomp_model_init(hicomp_model *m);
/* the rule's item for data[0, n) (n >= 1: the bytes from the current place on) */
hicomp_item hicomp_model_choose(const hicomp_model *m, const unsigned char *data, size_t n);
/* the length of the match from `place` against data[0, n) (at most 17) */
unsigned hicomp_match_len(const hicomp_model *m, unsigned place, const unsigned char *data, size_t n);
/* A match's RANK: how many places before it, oldest first from the current place, also match data for at least its
 * length (0: the oldest such place). hicomp_rank gives a match's rank (or -1 when its place does not match that far);
 * hicomp_by_rank the match of a length and rank (len 0 when there is no such place). */
int hicomp_rank(const hicomp_model *m, hicomp_item it, const unsigned char *data, size_t n);
hicomp_item hicomp_by_rank(const hicomp_model *m, unsigned len, unsigned rank, const unsigned char *data, size_t n);
/* apply an item (its bytes are data[0, len), a literal's byte data[0]) */
void hicomp_model_apply(hicomp_model *m, hicomp_item it, const unsigned char *data);

/* MODEL 2 (ROFS 2): closer to Capcom's tool. The longest match as model 1, but among equal ones a USED place first
 * (oldest first among them), then the oldest of all. A place is used when a literal was written there or a match was
 * copied from it; it stops being used when an item writes over it. Model 2's rank orders the places the same way (used
 * ones, oldest first, then the others, oldest first). hicomp_model_apply keeps the marks for both models (model 1
 * ignores them). */
hicomp_item hicomp_model2_choose(const hicomp_model *m, const unsigned char *data, size_t n);
int hicomp_rank2(const hicomp_model *m, hicomp_item it, const unsigned char *data, size_t n);
hicomp_item hicomp_by_rank2(const hicomp_model *m, unsigned len, unsigned rank, const unsigned char *data, size_t n);

/* Decode a block: src[0, srcn) into dst[0, dstn). Each item goes to `item` (when not NULL; return nonzero there to stop
 * with an error). Returns the bits read, or -1 when the stream runs out, a match passes the decoded size, or `item`
 * stops it. */
int64_t hicomp_decode(const unsigned char *src, size_t srcn, unsigned char *dst, size_t dstn,
                      int (*item)(void *user, hicomp_item it), void *user);

/* a bit writer (most significant first) */
typedef struct hicomp_bits { unsigned char *p; size_t cap, n; unsigned acc, nacc; } hicomp_bits;
/* append v's low `count` bits; 0, or -1 when out of room */
int hicomp_put(hicomp_bits *w, unsigned v, unsigned count);
int hicomp_put_item(hicomp_bits *w, hicomp_item it, unsigned char literal);

#ifdef __cplusplus
}
#endif

#endif /* VG_HICOMP_H */
