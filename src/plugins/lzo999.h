/* lzo999.h - LZO1X streams as LZO's lzo1x_999_compress (level 9) followed by lzo1x_optimize make them, for the plugins
 * that hold such streams (XRDB: S.T.A.L.K.E.R. Anomaly's .db files, packed by GSC's xrCompress).
 *
 * HOW IT WAS MADE. Clean room: LZO is GPL and its source was not read, copied or adapted. The stream syntax is the
 * LZO1X format (as lztok.h documents it). The encoder's decisions were inferred from outputs only: the system's
 * liblzo2 2.10 was run as a black box in scratch space (never linked, never shipped) on real and synthetic inputs, and
 * the decisions of this code were compared with its outputs, difference by difference.
 *
 * WHAT IT MAKES. A PARSE (literal runs and matches) by a predictor of lzo1x_999's choices, steered by CORRECTIONS
 * where the predictor and the real encoder differ; then the OPTIMIZE pass (exact: it turns a 2- or 3-byte match into
 * literals when the stream keeps its length byte for byte and every instruction stays one byte, as lzo1x_optimize
 * does in place); then the LZO1X bytes (exact: the shortest code for each match, the first literal run by its own
 * code, the end marker). With no corrections it makes the predictor's own stream; a stream lzo1x_999 + optimize made
 * needs few corrections (one in fifty to a hundred decisions).
 *
 * THE PREDICTOR, version 1. Matches are found among the 2,048 nearest earlier places sharing the next three bytes,
 * within 49,151 bytes back, up to 2,048 bytes long; per length the nearest. At each place, after a literal run of r:
 *   - the longest match (L, D); when L is 4 to 9 and D lies beyond 2,048 while a match of L - 1 lies within it, that
 *     one (its code is a byte shorter);
 *   - no match of 3 or more: a 2-byte match (the nearest, within 1,024) when r is 1 to 3 and the stream has a match
 *     before; else a literal;
 *   - one place of lookahead: a literal when the match one byte on saves at least as many bytes (its length minus its
 *     code's and the literal's bytes, an instruction byte counted when the run crosses 3).
 *
 * CORRECTIONS (the record's bytes): a list of varints: per correction the number of decisions since the one before
 * (or the start), then the action: 0 a literal, else the match's length - 1, then its distance.
 *
 * Plain C, no global state, any thread. */
#ifndef VG_LZO999_H
#define VG_LZO999_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct lzo999 lzo999;     /* a work area (about 2 MiB) */

lzo999 *lzo999_new(void);
void lzo999_free(lzo999 *w);

/* VARIANTS (arc-codecs2-b, 12-22). A work area starts as LZO1X and LZO999_V9 (the predictor above: LZO 2's level 9).
 * LZO999_V1997: LZO 1.0x's 999 as Interstate '76's ZFS files (1997) were packed with, in LZO1X or LZO1Y, found the same
 * clean-room way (the streams' own choices; no LZO source): 1,024 candidates rather than 2,048, no shorter-code rule,
 * and a 3-byte match whose code takes 3 bytes refused after a literal run of 4 or more. LZO1Y's codes: M2 holds 3 to 14
 * bytes at most 1,024 back, the 3-byte M1 after a run reaches 1,025 to 2,048 back. I76's streams need 0.2% (LZO1X) and
 * 0.55% (LZO1Y) of their bytes in corrections with it. 0, or -1 for a pairing not made (LZO1Y with V9). The variant is
 * not in the corrections: the caller states it (its record layout). */
enum { LZO999_1X = 0, LZO999_1Y = 1 };
enum { LZO999_V9 = 0, LZO999_V1997 = 1 };
int lzo999_variant(lzo999 *w, int fmt, int variant);

/* The stream for dec[0, dn) steered by corrections corr[0, cn): into out (room: cap); its length, more than cap when it
 * does not fit, or SIZE_MAX when the corrections do not read or name a match that cannot be. */
size_t lzo999_build(lzo999 *w, const unsigned char *dec, size_t dn, const unsigned char *corr, size_t cn,
                    unsigned char *out, size_t cap);

/* The corrections that make lzo999_build give src[0, n) (an LZO1X stream of dec[0, dn)): malloc'd into *corr, *cn.
 * 0, or -1 when no corrections can (a stream not in the shape these streams have: a code other than the shortest, a
 * literal run or instruction the optimize pass would not leave, ...; the caller keeps the stream another way). The
 * result is not checked here: the caller builds it and compares. */
int lzo999_corrections(lzo999 *w, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn,
                       unsigned char **corr, size_t *cn);

/* the 3-byte candidates the last call looked at (a measure of its time: about 1 ns each) */
uint64_t lzo999_work(const lzo999 *w);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZO999_H */
