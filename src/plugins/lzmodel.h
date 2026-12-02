/* lzmodel.h - a byte-oriented LZ77 stream again from its decoded bytes and a small correction: the LZ MODEL.
 *
 * Several formats keep a stream as its OPS (lztok.h): the stream with every literal byte taken out, the literals coming
 * back from the decoded content. That is exact whatever compressor made the stream, but it keeps every instruction:
 * a fifth to two thirds of the container. The model keeps instead what a PREDICTOR cannot guess, in the manner of the
 * deflate model (dmodel.h):
 *
 *   - A match finder runs over the decoded bytes (the history before them included): hash chains over 3-byte keys,
 *     each candidate checked byte for byte, within the format's window. Its PARAMETERS (lzm_params: how it parses, how
 *     deep it searches, which of several equal candidates it takes, the shortest match it takes, how it skips) are
 *     chosen per stream by trying a few sets on the stream's start; they are the body's first bytes. At each position it
 *     predicts a match (length, distance) or a literal, the format's own limits applied (a RefPack 3-byte match reaches
 *     1024 bytes back at most, an LZO1X 2-byte match only after 1 to 3 literals, ...).
 *   - Each actual decision is coded against that prediction with an adaptive binary range coder (LZMA's, two
 *     adaptation rates mixed): match or literal (in the context of the predicted length, the literals since the last
 *     match and what the next position offers); the length as equal, shorter or longer than predicted; the distance as
 *     its RANK among the candidates that match at least that long and that the format can send, nearest first (0
 *     nearly always); a distance the chain does not give is coded whole.
 *   - The format's SYNTAX: the model's matches and literal runs are sent as the format's encoder sends them (the
 *     shortest instruction that holds them, literal runs as the reference encoders cut them). Where the stream's
 *     instruction bytes are other than that, they are kept whole for that instruction (an ESCAPE), so any stream is
 *     made again whatever made it.
 * Literal bytes and matched bytes are never in the body: the content has them.
 *
 * FORMATS (each one's ops as its plugin makes them):
 *   LZM_LZO1X    lztok.h's LZO1X ops (the instruction bytes, the end marker included). Matches of 2 bytes (after 1 to 3
 *                literals, at most 1024 back) and of 3 or more (at most 49151 back).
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
 * BODY: LZM_VERSION; the format; the parameters (lzm_params, as varints); the ops' length; the head's length and its
 * bytes (the format's own header: kept whole); then the coded bytes.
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

enum { LZM_LZO1X = 1, LZM_REFPACK = 2, LZM_YAZ0 = 3, LZM_QLZ3 = 4 };

typedef struct lzm_params {
    uint8_t finder;                        /* 0: hash chains (every candidate, the longest); 1: one slot per hash as
                                              LZO 1's lzo1x_1 keeps it; 2: as LZO 2's lzo1x_1 does */
    uint8_t syn;                           /* the format's syntax: LZO1X bit 0, no 2-byte M1 for 3-byte matches (lzo1x_1);
                                              bit 1, the first literal run as any other (LZO 1's lzo1x_1); bit 2,
                                              no 2-byte codes for matches of 3 or more (16-63 only) */
    uint8_t far;                           /* 0: of equally long candidates the nearest; 1: the farthest */
    uint8_t minm;                          /* the shortest match predicted beyond the format's own (2 to 8) */
    uint8_t hbits;                         /* finder 1: the slots' hash bits (10 to 18) */
    uint8_t skip;                          /* finder 1, 2: literals skip ahead 1 + (run >> skip) (0: never) */
    uint8_t start;                         /* finder 1, 2: the first position the encoder looks at */
    uint8_t margin;                        /* finder 1, 2: it looks at no position this near the end */
    uint16_t nice;                         /* a search stops at a match this long (4 to 65535) */
    uint32_t chain;                        /* candidates a search looks at, at most (1 to 65535) */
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

#ifdef __cplusplus
}
#endif

#endif /* VG_LZMODEL_H */
