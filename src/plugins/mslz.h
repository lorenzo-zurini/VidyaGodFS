/* mslz.h - Microsoft's LZSS streams (the 4096-byte ring of Haruhiko Okumura's LZSS.C, 1989, public domain), in the two
 * layouts Microsoft's tools wrote, each made again exactly from its decoded bytes and a list of FIXES.
 *
 * LAYOUTS (both: groups of a flag byte, low bit first, and eight items; a match is two bytes and 3 or more bytes long):
 *
 *   MSLZ_SZDD  COMPRESS.EXE's (the SZDD files, "_"-ending names, and KWAJ's method 2): a flag bit set = a literal; a
 *              match is its ring place (absolute: the low 8 bits, then the high 4 bits in the top nibble of the next
 *              byte, the length - 3 in its low one), matches of 3 to 16 bytes; the ring's first 4080 places are spaces
 *              and the stream's first byte goes to place 4080 (N - 16). A match may reach into the spaces.
 *   MSLZ_HELP  the Windows Help compiler's (WinHelp 3.1 and 4 |TOPIC blocks, |Phrases): a flag bit set = a match; a
 *              match is a 16-bit little-endian word, its distance - 1 in the low 12 bits and its length - 3 in the top
 *              4 (3 to 18 bytes, 1 to 4096 back); nothing before the stream's start.
 *
 * THE PREDICTOR is LZSS.C's encoder over the decoded bytes: a binary tree per first byte over every string that starts
 * in the ring, the longest match the walk of the newest string meets (the first met of equal ones), no lazy matching,
 * every position inserted whatever was chosen (so its guess at a position never depends on earlier choices). MSLZ_SZDD:
 * a lookahead of 16, the ring filled with spaces and the 16 strings before the start inserted, as LZSS.C does with its
 * own F: COMPRESS.EXE is exactly that (every real SZDD stream met is made with no fix). MSLZ_HELP: a lookahead of 18,
 * nothing inserted before the start (the Help compiler's tree is close to it: a few fixes a thousand items).
 *
 * FIXES: what the stream does where the predictor guesses otherwise, so any stream of the layout is made again
 * whatever wrote it. Unsigned LEB128 varints: the number of fixes E; E times the items since the previous fix (the
 * items the predictor gives right) and the item: 0 a literal, 1 + the match's 16-bit code as stored (b0 | b1 << 8; a
 * match that runs past the decoded end is cut there, as the decoders cut it), or 0x10000 + R - 1: R literals in a row
 * (R at least 2: each one a fix, none between them); then the last flag byte XOR the
 * predictor's (bits past the stream's last item: zero as LZSS.C leaves them). No fixes at all: the two bytes 0, 0.
 *
 * Plain C, no global state, any thread; a work area of about 70 KiB per mslz. */
#ifndef VG_MSLZ_H
#define VG_MSLZ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { MSLZ_SZDD = 1, MSLZ_HELP = 2, MSLZ_HELP2 = 3 };
/* MSLZ_HELP2 (arc-codecs2-b, 12-22): MSLZ_HELP's layout with the Help compiler's own tree: a window of 4,096 back (a
 * ring of 8,192), and a string of 18 equal bytes put beside its older twin rather than replacing it (so of equal
 * matches the older, farther one stays first); the |TOPIC streams' fixes halve. MSLZ_HELP's predictor is unchanged
 * (WINHELP 1's records). */

typedef struct mslz mslz;
mslz *mslz_new(void);
void mslz_free(mslz *w);

/* The stream src[0, n) decoded to exactly dn bytes into out: the stream's bytes used (up to its last item's end), or
 * SIZE_MAX when it runs out first or a match reaches before the start (MSLZ_HELP). */
size_t mslz_decode(int fmt, const unsigned char *src, size_t n, unsigned char *out, size_t dn);

/* The stream src[0, n) decoded to its very end (the Help compiler's |TOPIC blocks state no decoded size: a block's
 * stream is all its bytes) into out (room: cap): the decoded size in *dn and n, or SIZE_MAX when its last item is cut,
 * a match reaches before the start or more than cap bytes come out. */
size_t mslz_decode_all(int fmt, const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn);

/* The fixes of the stream src[0, n) whose decoded bytes are dec[0, dn) (malloc'd into *fix, *nfix; the stream's bytes
 * in *used). 0; -1 when src does not decode to dec; -2 out of memory. */
int mslz_fixes(mslz *w, int fmt, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **fix,
               size_t *nfix, size_t *used);

/* The stream again from dec[0, dn) and fix[0, nfix) (NULL, 0: none, the predictor's own stream) into out (room: cap).
 * Its length; more than cap when it does not fit (nothing past cap written); SIZE_MAX when the fixes do not read or do
 * not fit the bytes. */
size_t mslz_encode(mslz *w, int fmt, const unsigned char *dec, size_t dn, const unsigned char *fix, size_t nfix,
                   unsigned char *out, size_t cap);

/* The same with some positions held out (lit: dn bytes, or NULL; nonzero = that byte): the predictor writes each of them
 * as a literal and keeps them out of its dictionary (no string starts at one, no match runs through one). The Help
 * compiler wrote each |TOPIC record's first 20 bytes and a topic header's 28 that way: it filled them in afterwards. */
int mslz_fixes_lit(mslz *w, int fmt, const unsigned char *src, size_t n, const unsigned char *dec, const unsigned char *lit,
                   size_t dn, unsigned char **fix, size_t *nfix, size_t *used);
size_t mslz_encode_lit(mslz *w, int fmt, const unsigned char *dec, const unsigned char *lit, size_t dn, const unsigned char *fix,
                       size_t nfix, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_MSLZ_H */
