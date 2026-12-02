/* dmodel.h - ANY deflate stream again from its content and a small correction: the MODEL unit (deflate.h, kind 3).
 *
 * The zlib family (zfamily.h) makes a stream again when zlib made it. Streams from other encoders (7-Zip, kzip, DICE's
 * tools, a console's SDK) used to keep their token record (deflate.h): every match's bits, about half of the stream. The
 * model keeps instead what a PREDICTOR cannot guess, in the manner of Dirk Steinke's preflate (not vendored: it is C++;
 * this is a model of the same idea written here in C):
 *
 *   - A match finder in the manner of zlib's (a 3-byte rolling hash of hash_bits bits, chains over the last 32 KiB,
 *     greedy or lazy evaluation, chain length, nice length, good length, lazy/insert length, a farthest distance, zlib's
 *     TOO_FAR rule) runs over the content. Its PARAMETERS are chosen per stream by trying zlib's nine levels and then
 *     moving one parameter at a time while the correction gets smaller (on the stream's first EST_BYTES of content);
 *     they are the unit's first bytes. At each token it predicts: a match (length, distance) or a literal.
 *   - Each actual token is coded against that prediction with an adaptive binary range coder (LZMA's, two adaptation
 *     rates mixed): match or literal (in the context of the predicted length, the lazy lookahead and the token before);
 *     the length as equal, shorter or longer than predicted; the distance as its RANK among the chain's candidates that
 *     match at least that long, nearest first (0 nearly always); a distance the chain does not reach is coded whole.
 *   - Each block: its type, its symbol count (the same as the block before, up to the content's end, or coded), a stored
 *     block's padding and length, and a dynamic block's header: the lengths zlib's own tree builder gives the block's
 *     symbol counts, serialized as zlib serializes them, when that is the header; otherwise the lengths against that
 *     prediction, or the header's elements themselves (HLIT, HDIST, HCLEN, code-length lengths and symbols).
 *   - Padding bits that are not zero, and length 258 sent as code 284 with 31 extra bits, are coded where they occur.
 * Content bytes are never in the record: literals come from the content, matches from the chain.
 *
 * SEGMENTS. A unit is cut at block starts into segments of at least VGM_SEG content bytes; each segment's model starts
 * afresh (its chains from the 32 KiB of content before it, its coder and its probabilities new), so an encoder starts at
 * any segment without the ones before. The unit keeps, per segment, where it starts in the content and in the stream
 * (the bits of a partial byte already sent too), how many blocks it holds and how long its coded bytes are.
 *
 * BODY (after deflate.h's kind byte 3): VGM_VERSION; the parameters (flags: bit 0 lazy, bit 1 TOO_FAR; hash_bits; then
 * good, lazy length, nice, chain, farthest distance as varints); the history bytes it uses (at most 32768, the content
 * bytes just before the stream: MSZIP's carried window); the content and stream sizes; the number of segments and per
 * segment its content offset and stream bit offset (from the previous segment's), its partial byte when its bit offset is
 * not on a byte, its blocks and its coded length; then the segments' coded bytes, back to back.
 *
 * VERSIONS. The predictor, the contexts, their first probabilities and the order of the decisions are what a body
 * means: a change to any of them (not to how parameters are estimated, which the body states) needs a new VGM_VERSION
 * with the old model kept beside it for the records already made. Only integers: every build makes the same bytes.
 *
 * Decode makes a unit only when the encoder makes every segment of it again bit for bit from the content and the coded
 * bytes alone (checked as it goes), the stream inflates to at most VGM_CONTENT_MAX bytes and no block holds more than
 * VGM_BLOCK_MAX symbols. It never writes the content or the record itself: it gives them back to vgu_decode.
 */
#ifndef VG_DMODEL_H
#define VG_DMODEL_H

#include "deflate.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VGM_VERSION 1
#define VGM_SEG (1u << 20)                 /* content bytes per segment, at least (a segment ends at a block's start) */
#define VGM_CONTENT_MAX (256ull << 20)     /* a stream's content, at most, for a model unit */
#define VGM_BLOCK_MAX (1u << 21)           /* a block's literals and matches, at most */

typedef struct vgm_params {
    uint8_t lazy;                          /* 0: greedy (zlib's deflate_fast), 1: lazy (deflate_slow) */
    uint8_t too_far;                       /* lazy: a 3-byte match from more than 4096 back is none */
    uint8_t hash_bits;                     /* 8..16 */
    uint16_t good, max_lazy, nice;         /* max_lazy: greedy's longest match whose positions are all hashed */
    uint32_t chain;                        /* 1..65535 */
    uint32_t max_dist;                     /* 1..32768 */
} vgm_params;

/* What one decode's streams teach the next ones (kept in the zlib family's search: vgz_search_memory). */
typedef struct vgm_memory {
    int have;
    vgm_params p;                          /* the parameters the latest estimate chose */
    int streak;                            /* how many estimates in a row chose them */
    uint64_t made, estimates;              /* model units made, estimates run (for tests and reports) */
    uint64_t headers, headers_predicted;   /* their dynamic headers, and those zlib's tree builder predicted whole */
} vgm_memory;

typedef struct vgm_made {
    unsigned char *body;                   /* the unit's body (after its kind byte), malloc'd */
    size_t nbody;
    unsigned char *content;                /* the stream's inflated bytes, malloc'd */
    uint64_t produced, used;
} vgm_made;

/* the model's memory in one decode's search (zfamily.c) */
vgm_memory *vgz_search_memory(vgz_search *s);

/* Tries the model on vgu_decode's stream. 1: made (m filled, and a->window when it is given; the caller frees m->body
 * and m->content); 0: not made (why in err, for tests); -1: out of memory. Writes no content and no record. */
int vgm_make(const vgu_decode_args *a, vgm_memory *mem, vgm_made *m, char *err, size_t errlen);

/* A model unit's body at record [at, end): VG_OK when this build reads it (its version, parameters, segments). */
int vgm_check(const vg_reader *record, uint64_t at, uint64_t end, char *err, size_t errlen);

typedef struct vgm_cursor vgm_cursor;
vgm_cursor *vgm_cursor_new(void);
void vgm_cursor_free(vgm_cursor *c);
/* Starts on a unit: its body at record [body_at, body_end), its content [content_at, content_at + content_n) with the
 * hist_n content bytes before it (its history), its stream's used bytes. */
int vgm_cursor_open(vgm_cursor *c, const vg_reader *content, uint64_t content_at, uint64_t content_n, uint64_t hist_n,
                    const vg_reader *record, uint64_t body_at, uint64_t body_end, uint64_t used, char *err, size_t errlen);
/* the stream's bytes [off, off + n), off + n <= used, in any order */
int vgm_cursor_read(vgm_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen);

/* What a body says (for tests and reports): its parameters, segments and coded bytes, and (seg_byte: room for seg_max)
 * the stream byte each segment starts in. Any pointer may be NULL. */
int vgm_describe(const unsigned char *body, size_t n, vgm_params *p, uint64_t *nseg, uint64_t *coded, uint64_t *seg_byte,
                 size_t seg_max);

#ifdef __cplusplus
}
#endif

#endif /* VG_DMODEL_H */
