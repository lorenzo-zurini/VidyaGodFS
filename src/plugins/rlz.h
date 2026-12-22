/* rlz.h - Sony's RLZ ("LZR", "lzrc"): the LZ77 compression with an adaptive binary range coder that Sony's firmware
 * reads (the PSP's compressed modules and RCO compression 0x20; the PS3's "2RLZ" files, which PS3RLZ decodes). Our own
 * code, written from the format's description (libLZR by BenHur, CC BY-SA 3.0, was read as a description only; none of
 * its code is used) and checked on the PS3 system software's two .LZRC files.
 *
 * A STREAM: a type byte, then
 *   type >= 0 (coded): the range coder's first four bytes (big-endian), then the coder's bytes to the end marker;
 *   type < 0 (stored): a 32-bit big-endian length, that many bytes as they are, and one pad byte.
 * The coded stream's MODEL is one table of 2,800 8-bit probabilities, all 0x80 at the start, laid out as the decoder
 * reads it (some regions interleave by the coder's state, stride 8):
 *   literals      ctx * 255 - 1 + x       ctx = (((pos & 7) << 8 | last byte) >> type) & 7; x the bit-tree prefix 1..255
 *   match flags   2488 + st + 8 * k       k 0: literal or match; 1..7: the length's bit count, in unary
 *   lengths       2552 + 32 * (lb - 1) + 8 * ((pos << (lb - 1)) & 3) + st, step 8 between its bits
 *   distance bit count: a bit tree x (1 ..), probability (2032 + lb + 8 x) for matches of 2 or 3 bytes (stops at 8:
 *                 3 bits), (2088 + lb + 8 x) for longer ones (stops at 44: 5 or 6 bits); the count is x - 8 or x - 44
 *   distances     2344 + 8 * (db - 1), step 1 between its bits
 * A bit: before it, when the range is under 2^24, the range and the code shift left a byte (the code taking the next
 * input byte); bound = (range >> 8) * p; p -= p >> 3; code < bound: bit 1, range = bound, p += 31; else bit 0, code and
 * range lose bound. A NUMBER of n bits (a value in [2^n, 2^(n+1)): its top bit is implied): when n > 3 its first bit at
 * p + 3 * step, when n > 4 its second at p + 3 * step too, when n > 5 the next n - 5 bits DIRECT (one normalisation
 * first, then each halves the range: code < range is 1), then its last (up to) three bits at p, p + step, p + 2 * step.
 * An ITEM: the match flag (state st); a literal (st falls by one when above 0) is its byte through the literal tree; a
 * match is lb (0 to 7) set flags then a clear one (none after the seventh), its length - 1 as a number of lb bits (lb 0:
 * length 2), the distance's bit count db, the distance as a number of db bits (db 0: distance 1); after a match st = 6
 * + ((pos + 1) & 1), pos being the place after it. The END is lb 7 with the number 255 (no distance follows). Lengths
 * are 2 to 255; a 2- or 3-byte match's distance is under 256.
 *
 * Sony's encoder (rlz_predict): found from its output, not from its code. At each place it takes the longest match
 * within 2^18 - 1 bytes back, the nearest of equally long ones, under length ceilings by distance: 2 bytes up to 4 back,
 * 3 bytes up to 127, 4 bytes up to 17,409, 5 bytes up to 27,137, 6 bytes up to 164,808, longer ones anywhere in the
 * window (a match beyond its length's ceiling counts as the longest length whose ceiling it is within); no match: a
 * literal. It made 99.9% of the items of the two real files; the rest (mostly which of the distances 1 to 4 a 2-byte
 * match takes, or a literal there instead: a price decision this rule does not model) the caller keeps as corrections.
 *
 * Plain C, no global state, any thread. Every input is checked: a stream that runs out, reaches before its start or
 * makes more than the room given is refused. */
#ifndef VG_RLZ_H
#define VG_RLZ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RLZ_MODEL 2800u
#define RLZ_WINDOW ((1u << 18) - 1u)   /* the predictor's farthest distance */
#define RLZ_MAX_LEN 255u

/* an item: len 1 a literal (dist 0); else a match of len bytes (2..255) at dist (1..) */
typedef struct rlz_item { uint32_t len, dist; } rlz_item;

/* called once per item, in order, with the place it starts at; nonzero stops the decode (refused) */
typedef int (*rlz_item_fn)(void *user, uint64_t pos, rlz_item it);

/* Decodes the one stream at src[0, n) into out (room: cap bytes). *type: its type byte; *dn: the bytes it makes. Calls
 * fn (when not NULL) for every item of a coded stream. Returns the stream's length (to its end marker, or its pad byte),
 * or SIZE_MAX when it is not a whole stream within n bytes, makes more than cap or fn stops it. */
size_t rlz_decode(const unsigned char *src, size_t n, unsigned char *out, size_t cap, int *type, uint64_t *dn,
                  rlz_item_fn fn, void *user);

/* gives the item at place pos of dec (called with increasing pos, once per item, each at the place the last one ended)
 * into *it; nonzero: no item (the encode is refused) */
typedef int (*rlz_next_fn)(void *user, uint64_t pos, rlz_item *it);

/* Encodes dec[0, dn) as a coded stream of type `type` (0..127) with the items next gives, the end marker and the
 * coder's last four bytes, into out (room: cap). Its length; more than cap when it does not fit (nothing past cap is
 * written); SIZE_MAX when next refuses or gives an item that does not fit dec or the format. */
size_t rlz_encode(const unsigned char *dec, uint64_t dn, int type, rlz_next_fn next, void *user, unsigned char *out,
                  size_t cap);

/* Sony's encoder's choice at each place of dec[0, dn) (rlz_predict_at, called with increasing places). */
typedef struct rlz_pred rlz_pred;
rlz_pred *rlz_pred_new(const unsigned char *dec, uint64_t dn);   /* NULL: out of memory (dn over 2^31: too) */
void rlz_pred_free(rlz_pred *p);
rlz_item rlz_predict_at(rlz_pred *p, uint64_t pos);

#ifdef __cplusplus
}
#endif

#endif /* VG_RLZ_H */
