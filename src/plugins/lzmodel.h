/* lzmodel.h - a byte-oriented LZ77 stream again from its decoded bytes and a small correction: the LZ MODEL.
 *
 * Several formats keep a stream as its OPS (lztok.h): the stream with every literal byte taken out, the literals coming
 * back from the decoded content. That is exact whatever compressor made the stream, but it keeps every instruction:
 * a fifth to two thirds of the container. The model keeps instead what a PREDICTOR cheap by construction does not
 * guess (made again as fast as the container is read: speed first, then a small record):
 *
 *   - A greedy parse runs over the decoded bytes (the history before them included), with no lookahead. Its finder
 *     (lzm_params) is either a hash chain over 4-byte keys of which it looks at the P.depth nearest candidates (1 to 8;
 *     the longest match, of equal ones the nearest or the farthest; 32 bytes end the search), then the latest position
 *     of p's 3-byte hash, then LZO1X's 2-byte match; or a fast encoder's one slot per hash (LZO 1's lzo1x_1, which LZO
 *     Professional's blocks follow, or LZO 2's, with its skipping). At each step it predicts a match (length,
 *     distance) or a literal, the format's limits applied (a RefPack 3-byte match reaches 1024 bytes back at most, an
 *     LZO1X 2-byte match only after 1 to 3 literals, ...). The parameters are chosen per stream on its start (the
 *     cheapest set within a few percent of the smallest record) and carried from stream to stream.
 *   - The actual steps are coded against the predictions as RUNS: how many steps the prediction gives right, then the
 *     step it misses (an adaptive binary range coder, LZMA's, two adaptation rates mixed): a literal where a match was
 *     predicted, or a match: at the predicted distance or another (its index among the candidates the step's search
 *     met, nearest first, or the distance whole), its length as all the distance gives or shorter.
 *   - The format's SYNTAX: the matches and literal runs are sent as the format's encoder sends them (the shortest
 *     instruction that holds them, literal runs as the reference encoders cut them, the variants seen: lzo1x_1's, a
 *     first literal run as any other, matches of one code kind). Where the stream's instruction bytes are other than
 *     that, they are kept whole for that instruction (an ESCAPE: its step is then a miss), so any stream is made again
 *     whatever made it.
 * Literal bytes and matched bytes are never in the body: the content has them. A body is made only when it is a fifth
 * smaller than the ops at least: else the caller keeps the ops.
 *
 * FORMATS (each one's ops as its plugin makes them):
 *   LZM_LZO1X    lztok.h's LZO1X ops (the instruction bytes, the end marker included). Matches of 2 bytes (after 1 to 3
 *                literals, at most 1024 back) and of 3 or more (at most 49151 back).
 *   LZM_LZO1Y    lztok.h's LZO1Y ops (arc-codecs2, 12-22: Interstate '76's ZFS method 4): LZO1X's, but its 2-byte M2
 *                code holds 3 to 14 bytes at most 1024 back, and the 3-byte match after a literal run reaches 1025 to
 *                2048 back. A format added beside the others: no body of another format changes.
 *   LZM_REFPACK  EA RefPack's ops: its head (2 + sizes), then the opcodes. Matches of 3 (at most 1024 back), 4 (16384)
 *                and 5 to 1028 bytes (131072).
 *   LZM_YAZ0     Yaz0's ops (vgseg.h): its 16-byte header, then the flag bytes and the match codes. Matches of 3 to 273
 *                bytes, at most 4096 back.
 *   LZM_QLZ3     a QuickLZ 1.5 level 3 chunk's ops (lztok.h; its 3- or 9-byte header not included): the control words
 *                (31 decisions each, the topmost bit set, the bits past the stream's end clear) and the match codes
 *                (1 to 4 bytes, the shortest that holds the match, as QuickLZ sends them). Matches of 3 to 258 bytes (2
 *                to 33 in the 3-byte code), at most 131071 back, ending at least 4 bytes before the chunk's end;
 *                they reach into the history (the stream's chunks before).
 *
 * BODY: LZM_VERSION; the format; the parameters (lzm_params: a byte of finder, syntax and tie rule, then minm, hbits,
 * skip, start, margin and depth, a byte each); the ops' length and the head's (varints) and the head's bytes (the
 * format's own header: kept whole); then the coded bytes.
 *
 * VERSIONS. The predictor, the contexts, their first probabilities, the order of the decisions and the canonical syntax
 * are what a body means: a change to any of them (not to how parameters are chosen, which the body states) needs a new
 * LZM_VERSION with the old model kept beside it for the records already made. Only integers: every build makes the
 * same bytes.
 *
 * lzm_make makes a body only when lzm_ops gives the very ops back from it (checked before it returns, unless the caller
 * says it checks the stream itself: lzm_memory.trust).
 */
#ifndef VG_LZMODEL_H
#define VG_LZMODEL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LZM_VERSION 1
#define LZM_MAX (256u << 20)               /* a stream's decoded bytes (history included), at most */

enum { LZM_LZO1X = 1, LZM_REFPACK = 2, LZM_YAZ0 = 3, LZM_QLZ3 = 4, LZM_LZO1Y = 5 };

typedef struct lzm_params {
    uint8_t finder;                        /* 0: a hash chain (the depth nearest candidates, the longest); 1: one slot
                                              per hash as LZO 1's lzo1x_1 keeps it; 2: as LZO 2's lzo1x_1 does */
    uint8_t syn;                           /* the format's syntax: LZO1X bit 0, no 2-byte M1 for 3-byte matches (lzo1x_1);
                                              bit 1, the first literal run as any other (LZO 1's lzo1x_1); bit 2,
                                              no 2-byte codes for matches of 3 or more (16-63 only) */
    uint8_t far;                           /* finder 0: of equally long candidates the nearest; 1: the farthest */
    uint8_t minm;                          /* the shortest match predicted beyond the format's own (2 to 8) */
    uint8_t hbits;                         /* finder 1: the slots' hash bits (10 to 18) */
    uint8_t skip;                          /* finder 1, 2: literals skip ahead 1 + (run >> skip) (0: never) */
    uint8_t start;                         /* finder 1, 2: the first position the encoder looks at */
    uint8_t margin;                        /* finder 1, 2: it looks at no position this near the end */
    uint8_t depth;                         /* finder 0: the candidates a search looks at (1 to 8) */
} lzm_params;

/* what one decode's streams teach the next ones */
typedef struct lzm_memory {
    int have;
    lzm_params p;                          /* the parameters the latest estimate chose */
    int streak;                            /* how many estimates in a row chose them */
    uint64_t made, refused, estimates;     /* bodies made, streams refused, estimates run (for tests and reports) */
    uint64_t escapes;                      /* instructions kept whole in the bodies made */
    int trust;                             /* set by a caller that makes the stream again from each body and compares
                                              it: lzm_make then skips its own check (the ops decoded again) */
} lzm_memory;

/* A context: the model's buffers (a few MiB), kept from one stream to the next. Any call takes NULL for a context of
 * its own (allocated and freed in the call). */
typedef struct lzm_ctx lzm_ctx;
lzm_ctx *lzm_ctx_new(void);
void lzm_ctx_free(lzm_ctx *x);

/* A body for a stream of format fmt: ops[0, ops_n) its ops, W[hist, hist + dn) its decoded bytes and W[0, hist) the
 * history its matches may reach. 1: made (*body malloc'd, *nbody); 0: not made (why in err: the caller keeps the ops);
 * -1: out of memory. mem may be NULL. */
int lzm_make(lzm_ctx *x, int fmt, const unsigned char *ops, size_t ops_n, const unsigned char *W, uint64_t hist, uint64_t dn,
             lzm_memory *mem, unsigned char **body, size_t *nbody, char *err, size_t errlen);

/* The ops again from a body (as lzm_make made it for the same format and bytes): into ops (room cap), *ops_n. 0, or -1
 * with err set (a damaged body, other bytes). */
int lzm_ops(lzm_ctx *x, int fmt, const unsigned char *body, size_t nbody, const unsigned char *W, uint64_t hist,
            uint64_t dn, unsigned char *ops, size_t cap, size_t *ops_n, char *err, size_t errlen);

/* The stream itself again from a body: exactly cs bytes into dst (the ops with the literals the decoded bytes give).
 * 0, or -1 with err set. */
int lzm_build(lzm_ctx *x, int fmt, const unsigned char *body, size_t nbody, const unsigned char *W, uint64_t hist,
              uint64_t dn, unsigned char *dst, size_t cs, char *err, size_t errlen);

/* What a body states without decoding it: its format and the ops' length (and its parameters, p may be NULL). 0, or -1
 * when it is not a body this build reads. */
int lzm_describe(const unsigned char *body, size_t nbody, int *fmt, uint64_t *ops_n, lzm_params *p);

/* RECORD_KEPT (vgplugin.h's record_kept): a model's body is KEPT whole (a model's corrections), and so are a stream's
 * ops (lztok.h: its instructions): a record's lzmodel body or ops count all their bytes. A format whose encoder makes
 * the stream exactly from parameters (LZO Professional's two bytes a block, lzopro.h; Nintendo's Yaz0 encoders) keeps
 * no body: those bytes are parameters. lzm_record_kept checks that body[0, n) is a body this build reads (its header)
 * and gives n, or UINT64_MAX when it is not. (reckept.c) */
uint64_t lzm_record_kept(const unsigned char *body, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZMODEL_H */
