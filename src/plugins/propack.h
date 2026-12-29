/* propack.h - RNC1 streams (rnc.h) made again as Rob Northen's ProPack packer makes them, for the RNC plugin (rncpk.c:
 * Dungeon Keeper's .dat and .raw files).
 *
 * HOW IT WAS MADE. Our own code. ProPack's packer is closed and was not run: its decisions were inferred from its output
 * only, the 295 RNC1 files of Dungeon Keeper's DATA and LEVELS folders, token by token. Two packers are met there; this
 * module makes each one's streams.
 *
 * THE FIRST PACKER (model 1; 273 of the 295 files: the game's .dat and .raw files).
 *   - Chunks of 8,192 decoded bytes; a match never runs past its chunk's end.
 *   - The match finder: a binary search tree of the strings at every position (one tree per first byte), rebuilt for
 *     each chunk from the 24,576 positions before it, then every position of the chunk inserted in order; a position's
 *     match is the node on its insertion path that first reaches the longest common length (cut at the chunk's end), and
 *     a node equal to the new string as far as the compare goes is replaced by it. (The compare runs to the end of the
 *     data; here it stops after 1,024 bytes, which changes a handful of decisions in the files met and keeps the time bounded
 *     on repetitive data.)
 *   - The parse: a match of 3 or more is taken unless the match one position on is 2 or more bytes longer.
 *   - The tables: Huffman code lengths of each chunk's value classes, the two lightest nodes joined (the first of equal
 *     weights in a list of the leaves in symbol order, each join put at the list's end).
 * THE SECOND PACKER (model 2; 22 files: the levels folder's maps).
 *   - The match finder: the nearest of the longest matches, up to 4,096 bytes long and 32,768 back, from a 2-byte hash
 *     chain (here: its 4,096 nearest entries, and no more than 262,144 bytes compared at one place).
 *   - The parse: a match of 3 or more, or of 2 within 256 bytes, is taken unless the match one position on (by the same
 *     rule) is longer.
 *   - Chunks close at item boundaries about every 12,288 decoded bytes; where exactly is not inferred, so the record
 *     gives each chunk's decoded size.
 *   - The tables: Huffman as the first packer's, but each join put where the lightest of the two stood.
 * THE FIRST PACKER PINNED (model 4, propack_build with no corrections; arc-smallclosed2, 12-29: KeeperFX's copy of Dungeon
 * Keeper's DATA, LEVELS and campaign files, 267 of 267 first-packer files made with none):
 *   - The tree holds the 24,575 positions before the chunk (not 24,576: the oldest one is never a source).
 *   - A compare runs to the data's end and one byte past it, a byte (PAD4 in propack.c) no string reaching the end
 *     shares, so no node is "the same" as a string that reaches the data's end.
 *   - A position's match is the first node on its path reaching the longest common length CUT AT THE CHUNK'S END (near
 *     the end of a chunk many nodes reach the cut; the first met wins); no match where 3 bytes or fewer are left.
 *   - The parse and the tables as the first packer's.
 * THE SECOND PACKER PINNED (model 3; arc-smallclosed2, 12-29: Dungeon Keeper's Steam depot, 478 of its 491 RNC1 files
 * made again with no corrections and no chunk sizes; found from the streams, by differential study of the decisions):
 *   - The match finder: the NEAREST of the longest matches (2 to 4,096 bytes, at most 32,768 back), no search limit at
 *     all (here: a binary tree of the strings at every position, one per first 2 bytes, the newest at its root, which
 *     gives exactly that).
 *   - Both searches of a decision see the same positions: those before the current one. So the match one position on
 *     (the lazy look) never sees the current position itself (no match one byte back there).
 *   - The parse: a match of 3 or more, or of 2 within 256 bytes, is taken unless the match one position on (by the same
 *     rule) is longer; the look is made only while that next position is itself a place of decision in the chunk.
 *   - Chunks: a chunk takes decisions while its decoded size is below 12,287 bytes; a match that would take it past
 *     12,288 bytes closes it before that match (which then starts the next chunk, found again the same way); the last
 *     chunk is what is left.
 *   - The tables as the second packer's.
 * Both: codes canonical (rnc.h), the 2 lead bits from the record, the last word cut to its low byte when its bits fit
 * (unless the record says it was written whole, as in 84 of the 295 files).
 *
 * CORRECTIONS (the record's bytes for the parse): a list of varints: per correction the number of decisions since the
 * one before (or the start), then the action: 0 a literal, else the match's length - 1, then its distance. Decisions are
 * the parse's places (each literal byte, each match) in order.
 *
 * Plain C, no global state, any thread. */
#ifndef VG_PROPACK_H
#define VG_PROPACK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { PROPACK_FIRST = 1, PROPACK_SECOND = 2, PROPACK_FIRST4 = 4 };
enum { PROPACK_WHOLE = 4 };   /* in lead: the stream's last word written whole even when its bits fit its low byte */

typedef struct propack propack;   /* a work area (about 1 MiB) */

propack *propack_new(void);
void propack_free(propack *w);

/* The stream for dec[0, dn) as packer `model` makes it with lead bits `lead` (and PROPACK_WHOLE), chunk sizes chunks[0, nchunks) (model 2;
 * the last may be left out: what is left), steered by corrections corr[0, cn): into out (room: cap). Its length, more
 * than cap when it does not fit, or SIZE_MAX when the corrections do not read, name a match that cannot be, or the
 * chunks or tables cannot be. */
size_t propack_build(propack *w, int model, unsigned lead, const uint32_t *chunks, size_t nchunks, const unsigned char *dec,
                     size_t dn, const unsigned char *corr, size_t cn, unsigned char *out, size_t cap);

/* The stream for dec[0, dn) as the pinned second packer (model 3) makes it, lead bits `lead` (and PROPACK_WHOLE), into
 * out (room: cap): its length, more than cap when it does not fit, or SIZE_MAX (out of memory, or a chunk its tables
 * cannot code). No corrections, no chunk sizes. */
size_t propack_build3(propack *w, unsigned lead, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap);
/* (arc-misc5) The same for model 5: the second packer pinned with its window's edge (propack.c: three rules about the
 * position 32,768 back), SIZE_MAX also when its compares pass a bound */
size_t propack_build5(propack *w, unsigned lead, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap);

/* For an RNC1 stream src[0, n) of dec[0, dn) (as rnc1_items read it): the lead bits (and PROPACK_WHOLE), the chunk sizes (model 2) and the
 * corrections that make propack_build give it, malloc'd into *chunks / *corr. 0, or -1 when this packer's shape does
 * not fit (model 1: chunks other than 8,192 bytes); the result is not checked here: the caller builds and compares. */
int propack_corrections(propack *w, int model, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn,
                        unsigned *lead, uint32_t **chunks, size_t *nchunks, unsigned char **corr, size_t *cn);

/* the finder's steps in the last call (a measure of its time) */
uint64_t propack_work(const propack *w);

#ifdef __cplusplus
}
#endif

#endif /* VG_PROPACK_H */
