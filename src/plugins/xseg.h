/* xseg.h - a container as GAPS and PIECES whose codecs the plugin brings: the shared engine of the arc-classic plugins
 * (rsdk.c: Retro Engine v3 obfuscation, eessa.c: PKWARE DCL members, wolfvga.c: Id's Huffman chunks, and the later
 * ones) whose streams vgseg.h and segs.h do not code.
 *
 * A plugin parses its directory into PIECES: a range of the container [at, at + n), the size its directory says it
 * decodes to (dn) and a KIND: 0 STORED (its bytes are a file's), or k >= 1, the plugin's codec k (its table, below).
 * Pieces lie in the container in the order given, may not overlap and never run past its end; a piece of no bytes is
 * no piece. Everything between them is a GAP. The CONTENT is every piece's decoded bytes in container order (dn bytes
 * each). A codec is two functions over one whole piece:
 *
 *   decode   the piece's bytes into exactly dn decoded bytes, and its PARAMETERS (what making it again needs beyond the
 *            decoded bytes: a stream's tail, a mode), or VG_ERR when it does not decode;
 *   make     the piece's n bytes again from its decoded bytes and its parameters.
 *
 * Decode checks every coded piece as it goes: make must give its bytes back exactly. A piece that does not decode, or
 * does not come back, is RAW: its bytes kept in the record as they are, and as its decoded bytes the content holds what
 * decode made (when it decoded) or dn zeros. Neither refuses the container.
 *
 * RECORD LAYOUT XSEG/1 (stable; a plugin over this engine names it as its own layout 1, with its own magic):
 *   BODY     per piece in container order: the gap before it (its bytes), then the piece's record bytes (a coded
 *            piece: its parameters; a RAW piece: its container bytes; a stored piece: none); then the final gap.
 *   INDEX    LEB128 varints: per piece its flags (bits 0-6 the kind, 128 RAW, 256 RAW whose decoded bytes are in the
 *            content), the gap before it, its container bytes n, its decoded bytes dn, its record bytes; then the final
 *            gap's length.
 *   TRAILER  48 bytes: the plugin's 8-byte magic, then 64-bit little-endian the container's size, the content's size,
 *            where the index begins in the record, its length, and the number of pieces.
 * Every field is read back with bounds (sizes must add up to the container's and the content's sizes, the body to the
 * index's start), so a damaged record is refused, never trusted.
 *
 * Bounds: a coded piece of at most XS_PIECE_MAX bytes (a larger one is RAW) decoding to at most XS_PIECE_MAX bytes (a
 * file said to decode to more is refused), at
 * most VG_MAX_MEMBERS pieces, an index of at most XS_INDEX_MAX bytes. Copies and gaps stream in fixed chunks.
 */
#ifndef VG_XSEG_H
#define VG_XSEG_H

#include "vgplugin.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XS_PIECE_MAX (64ull << 20)
#define XS_INDEX_MAX (256ull << 20)
#define XS_TRAILER 48u
#define XS_MAX_KINDS 127u

typedef struct xs_codec {
    /* src[0, n) decoded into dec (exactly dn bytes); parameters into *par (malloc'd by the codec, or NULL) with *pn.
     * VG_OK, or VG_ERR (the piece is kept RAW) */
    int (*decode)(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par,
                  size_t *pn);
    /* the piece's n bytes from dec[0, dn) and par[0, pn) into out. VG_OK or VG_ERR */
    int (*make)(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out,
                uint64_t n);
} xs_codec;

typedef struct xs_piece { uint64_t at, n, dn; uint32_t kind; } xs_piece;

/* A parsed archive: entries (a name and its piece; a piece of n 0 is an empty file) in directory order. */
typedef struct xs_entry { size_t name_at, name_n; xs_piece p; } xs_entry;
typedef struct xs_parse {
    xs_entry *e;
    size_t ne, cape;
    char *names;
    size_t names_n, names_cap;
    int oom;
} xs_parse;

void xs_add(xs_parse *P, const void *name, size_t name_n, uint64_t at, uint64_t n, uint64_t dn, uint32_t kind);
void xs_parse_free(xs_parse *P);

typedef struct xs_stats { uint64_t pieces, stored, coded, raw, raw_decoded; } xs_stats;

/* The members (vgarc_emit: arcflags VGARC_FLAT or 0; every member VG_IN_CONTENT). VG_OK, or VG_ERR with err set. */
int xs_list(const xs_parse *P, uint64_t container_size, unsigned arcflags, const char *who, vg_member_fn fn, void *user,
            char *err, size_t errlen);
/* The container as content + record. codecs[k] for kind k (codecs[0] unused), nkinds entries; ctx given to them. */
int xs_decode(const vg_reader *c, const xs_parse *P, const char magic[8], const char *who, const xs_codec *codecs,
              uint32_t nkinds, void *ctx, vg_writer *content, vg_writer *record, xs_stats *st, char *err, size_t errlen);
/* What a record holds (tests and reports). */
int xs_record_stats(const char magic[8], const vg_reader *record, xs_stats *st, char *err, size_t errlen);

/* RECORD_KEPT (vgplugin.h) of a record of this engine: a RAW piece (a stream that does not decode or come back) keeps
 * all its bytes; a coded piece of kind k (1 to 63) keeps none when bit k of exact is set (the plugin's table: a codec
 * whose parameters are only a mode, a tail, settings), else fn's count of its parameters (pn bytes at record offset at:
 * at most pn, UINT64_MAX when they do not read) when fn is given, else all its parameter bytes (a codec that keeps ops,
 * a parse or corrections); gaps, stored pieces, the index and the trailer are layout. UINT64_MAX: not magic's, or it
 * does not read. */
typedef uint64_t (*xs_kept_fn)(uint32_t kind, const vg_reader *record, uint64_t at, uint64_t pn);
uint64_t xs_record_kept(const char magic[8], const vg_reader *record, uint64_t exact, xs_kept_fn fn);

uint64_t xs_encoded_size(const char magic[8], const char *who, const vg_reader *content, const vg_reader *record, char *err,
                         size_t errlen);
/* An encoder; ctx is the plugin's (freed by ctx_free at close, also when opening fails; ctx_free may be NULL). */
void *xs_encoder_open(const char magic[8], const char *who, const xs_codec *codecs, uint32_t nkinds, void *ctx,
                      void (*ctx_free)(void *), const vg_reader *content, const vg_reader *record, char *err, size_t errlen);
int xs_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen);
void xs_encoder_close(void *encoder);

#ifdef __cplusplus
}
#endif

#endif /* VG_XSEG_H */
