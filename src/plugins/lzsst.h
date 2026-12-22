/* lzsst.h - LZSS with a binary-tree match finder, as two classic compressors make it, for the plugins whose streams
 * they made (MOPA: Medal of Honor Pacific Assault's .rez; HPI: Total Annihilation's .hpi, .ufo, .ccx, .gp3).
 *
 * Both compress with a 4096-byte ring and a binary search tree over the strings that start in it, and take the longest
 * match the tree walk finds (no lazy matching). They differ in the details that decide WHICH match among equal ones and
 * in how a stream is laid out, so each is its own function here:
 *
 *   OKUMURA (Haruhiko Okumura's LZSS.C, 1989, public domain): 256 trees, one per first byte; bytes compared unsigned;
 *   among matches of one length the first one the walk meets; a match of the longest length (F = 18) replaces its
 *   node. lzsst_ok_rel: the variant EA Los Angeles' Medal of Honor Pacific Assault packed its .rez files with: the ring
 *   is NOT seeded with spaces (no match ever reaches before the stream's start), matches of 3 to 18 bytes, a match
 *   stored as 12 bits of (its place - the current place) mod 4096 (the low 8 bits first, then the length - 3 in the top
 *   nibble and the place's high 4 bits in the low one), flag bytes before each 8 items, bit set = a literal, low bit
 *   first. The ring is not cleared between files: what lies past the end of a short stream (which the tree compares, as
 *   LZSS.C does, when the lookahead runs short) is what earlier files left there. The caller gives those bytes (TAIL:
 *   the F - 1 bytes of the ring right after the stream's last byte, as the ring held them before this stream) or none
 *   (zeros).
 *
 *   NELSON (Mark Nelson's LZSS.C, The Data Compression Book, 1991): one tree; place 0 never used (it ends the stream);
 *   among matches of one length the LAST one the walk meets (>=); a match of the longest length (17) replaces its node;
 *   matches of 2 to 17 bytes. lzsst_nel_ta: the variant Cavedog's Total Annihilation packed its HPI chunks with: bytes
 *   compared as SIGNED chars, the ring starting as zeros at place 1, a match stored as a 16-bit little-endian word
 *   (its place << 4 | (length - 2)), flag bytes before each 8 items, bit set = a match, low bit first; the stream ends
 *   with a match of place 0 (the word 0). Bytes after that end (Cavedog's tool wrote one more) are not made here.
 *
 * Every call starts from a cleared tree. Plain C, no global state, any thread. */
#ifndef VG_LZSST_H
#define VG_LZSST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LZSST_N 4096u
#define LZSST_OK_F 18u          /* Okumura's longest match, and the lookahead */
#define LZSST_NEL_F 17u         /* Nelson's (4 bits + 2) */
#define LZSST_OK_TAIL (LZSST_OK_F - 1u)

typedef struct lzsst lzsst;     /* a work area (about 70 KiB) */

lzsst *lzsst_new(void);
void lzsst_free(lzsst *w);

/* Medal of Honor Pacific Assault's LZSS of dec[0, dn) into out (room: cap bytes); tail: LZSST_OK_TAIL bytes (or NULL:
 * zeros). The stream's length; more than cap when it does not fit (nothing past cap is written). */
size_t lzsst_ok_rel(lzsst *w, const unsigned char *dec, size_t dn, const unsigned char *tail, unsigned char *out, size_t cap);
/* its decoder: src[0, n) into out (exactly dn bytes). The stream's bytes used, or SIZE_MAX when it does not make dn bytes
 * (a match reaching before the start, the stream running out). */
size_t lzsst_ok_rel_decode(const unsigned char *src, size_t n, unsigned char *out, size_t dn);

/* LZSS.C's own stream of dec[0, dn): the ring's first N - F places filled with `fill` (LZSS.C: spaces; Sega's AKLZ:
 * zeros) and inserted as strings before the start (a match may reach into them), a match stored as its ring place
 * (absolute: the low 8 bits, then the high 4 bits in the top nibble of the next byte, the length - 3 in its low one),
 * flag bytes before each 8 items, bit set = a literal, low bit first. Its length; more than cap when it does not fit. */
size_t lzsst_ok_abs(lzsst *w, const unsigned char *dec, size_t dn, unsigned char fill, unsigned char *out, size_t cap);
/* its decoder (the ring filled alike, its last F places zeros): exactly dn bytes; the stream's bytes used, SIZE_MAX when
 * it runs out first */
size_t lzsst_ok_abs_decode(const unsigned char *src, size_t n, unsigned char fill, unsigned char *out, size_t dn);

/* What LZSS.C's tree (as lzsst_ok_abs runs it, the ring filled alike) gives at every place of dec[0, dn): mpos[p] the
 * ring place of the match it finds for an item starting at p, mlen[p] its length (at most what is left of dec; 2 or
 * less: LZSS.C writes a literal there). The tree holds every place whatever items a stream took, so this is the
 * prediction for any stream over the same bytes (MW2PACK's predicted record). */
void lzsst_ok_abs_predict(lzsst *w, const unsigned char *dec, size_t dn, unsigned char fill, uint16_t *mpos, uint8_t *mlen);

/* Total Annihilation's LZSS of dec[0, dn) into out (room: cap bytes), the end marker included. Its length; more than
 * cap when it does not fit. */
size_t lzsst_nel_ta(lzsst *w, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap);
/* its decoder: src[0, n) into out (room: cap bytes): the decoded length in *dn, the stream's bytes up to its end marker
 * as the return, SIZE_MAX when the stream does not end within n bytes, makes more than cap bytes or reads place 0's
 * neighbours before they are written. (The ring starts as zeros: a match may read them, as Cavedog's decoder does.) */
size_t lzsst_nel_ta_decode(const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZSST_H */
