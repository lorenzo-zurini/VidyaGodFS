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
enum { LZO999_V9 = 0, LZO999_V1997 = 1, LZO999_V8 = 2, LZO999_V8N = 3 };
/* LZO999_V8 (arc-lzoexact, 12-28; made exact by arc-lzo8, 12-28): lzo1x_999 at LEVEL 8 (the default,
 * lzo1x_999_compress) + lzo1x_optimize, as an EXACT encoder (no corrections: lzo999_corrections refuses; lzo999_build is
 * called with none). It is what made S.T.A.L.K.E.R. Anomaly's streams (LZO 1.08 and 2.00 to 2.10 give them byte for byte
 * at level 8 + optimize), and, without the optimize pass (V8N), Battlefield 1942's RFA segments and Assassin's Creed's
 * FORGE chunks. Found clean room (LZO's source never opened) by black-box experiments on liblzo2 2.10 built in scratch,
 * each rule pinned by planted or edited inputs and checked by comparing the parse token by token:
 *   - the CHAIN: the 2,048 nearest places of the place's BUCKET within 49,151 back, whatever their bytes: bucket =
 *     ((x * 0x9f5f) >> 5) & 0x3fff of x = ((p0 << 5 ^ p1) << 5) ^ p2 (found by collision tests: 2,048 copies of another
 *     3-gram push a match out when they share its bucket; the hash was pruned from 5.5 million forms by 21 oracle
 *     runs and held on 120 more); walked nearest first, a candidate counts only when it is longer than the longest so
 *     far; up to 2,048 bytes;
 *   - per length, the distance of the candidate that first reached EXACTLY that length (a candidate reaching 9 says
 *     nothing of 8);
 *   - a place's own search remembers its longest match; a later search ends at a candidate when its match there is longer
 *     than that candidate's own (a place never searched, inside a coded match, never ends it);
 *   - the decision at a place (lzo999.c, predict8): a literal for no match, for a 2-byte match after a run of 0 or 4 or
 *     more (or beyond 1,024, or before the first match), at the first place, or for a 3-byte match beyond 3,072 after a
 *     run of 4 or more; else the match after the SHORTER-CODE step: beyond 2,048, 4 to 9 bytes become one shorter when
 *     that length was reached within 2,048; else beyond 16,384, exactly 10 become 8 when 8 were reached within 2,048;
 *     else beyond 16,384, 10 to 34 become one shorter when that length was reached within 16,384 (one step at most);
 *   - lookahead: one place on, and a second when the match's code takes 3 bytes or more, none when the match is 128 or
 *     longer; a search made as a lookahead while the match (after its shorter-code step) is 32 or more walks a quarter of
 *     the chain (512); every place
 *     is searched once, in order (a lookahead's result is the one used when the parse gets there). A later match is
 *     weighed when it is longer, or as long and nearer; after its own shorter-code step it wins when it reaches the
 *     current length plus the places ahead, plus 2 when the run crosses from 3 to 4 or more or 1 when it crosses from 18
 *     to 19 or more, plus twice its extra code bytes (never below 0). The place then gets a literal, or, two places on
 *     after a run of 1 to 3, the current match cut to 2 bytes within 1,024; when the place two on wins, BOTH places get
 *     literals: the next place is not decided again;
 *   - then the optimize pass and the LZO1X bytes as V9.
 * arc-lzo8 found the three rules that made the remaining long streams differ: the shorter-code steps' order with exact
 * lengths (textures_ui.db0's stream 8, place 37,664: 8 bytes 16 back, 9 bytes 48 back, 10 bytes 16,816 back; the oracle
 * codes 8@16; the earlier model took the 10 one shorter, 9@48), the run crossing 18 costing one byte of gain, not two
 * (stream 38, place 487,055), and the lookahead's quarter chain decided by the shortened length (streams 74 and 170).
 * Checked: every LZO1X stream of Anomaly's configs.db0 (3,254), scripts.db0 (407), files.db0 (8), textures_ui.db0 (246),
 * textures_concrete.db1 (16) and sounds_music.db0 (45) parses exactly as the oracle's level 8; every segment of the 152
 * Battlefield .rfa archives, all 184,558 LZO1X chunks of Assassin's Creed's 22 .forge files and 1,046 blocks of Metroid Prime 2's paks
 * are made exactly (level 8 without optimize).
 * LZO999_V8N: the same parse with NO optimize pass (lzo1x_999_compress alone): some of Anomaly's files were packed so
 * (a 245-byte file in each level archive), and RFA's and FORGE's streams all are. */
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
