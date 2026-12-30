/* vgseg.h - a container as PIECES and GAPS, the shared engine of the console archive plugins (dcx.c, bnd.c, tpf.c,
 * bxf.c, yaz0.c, sarc.c, rarc.c, pfs0.c, vpk.c, psarc.c, rcf.c).
 *
 * Those formats are a directory (headers, entries, names, padding) around their files' data, each file's data one
 * range of the container, stored or compressed as a whole (a DCX's zlib stream, a Yaz0 stream, a PSARC block). A
 * plugin parses its directory into PIECES (a range of the container, the decoding it needs and the decoded size its
 * headers state) and leaves the rest to this engine, which makes the container CONTENT + RECORD and back:
 *
 *   PLAN. The pieces sorted by place: two of the very same range are one piece (they must agree on how they decode),
 *   pieces may not overlap or run past the container's end. A piece of no bytes is no piece (an empty member). The
 *   content is every piece's decoded bytes, in the order of the pieces in the container; vgs_plan_make gives each
 *   piece's place in it, which is what list states (list never decodes: a coded piece's member is the size its headers
 *   state). Every byte outside the pieces is a GAP.
 *
 *   PIECE KINDS.
 *     VGS_STORED   its bytes are the file's.
 *     VGS_ZLIB     a zlib stream (RFC 1950: a 2-byte header, raw deflate, the Adler-32 big-endian), then any bytes up
 *                  to the range's end (padding). The deflate stream is a UNIT (deflate.h: the zlib family's setting
 *                  when zlib makes it again, else the model's correction (dmodel.h), else its tokens); the header and
 *                  the padding are kept as they are;
 *                  the Adler-32 costs nothing when it is the decoded bytes'.
 *     VGS_DEFLATE  a raw deflate stream, then any bytes up to the range's end; the stream a unit.
 *     VGS_YAZ0     a Yaz0 stream (Nintendo's LZ77: "Yaz0", the decoded size and 8 bytes, big-endian, then groups of a
 *                  flag byte and eight literals or matches), then any bytes up to the range's end. The record keeps
 *                  its OPS: the stream with every literal byte taken out (the content gives them back), so any stream
 *                  is made again exactly whatever compressor made it (Nintendo's are closed and not unique). A stream that Nintendo's
 *                  GameCube-era encoder makes again (its "lookahead" choices, as thakis' yaz0enc reproduces them:
 *                  Pikmin 2's) keeps no ops at all: flag 64.
 *   A coded piece that does not decode (a damaged stream, one that decodes to more bytes than its headers state) is
 *   kept RAW: its bytes in the record, and zeros as its decoded bytes. One that decodes to fewer is followed by zeros
 *   up to its stated size. Neither ever refuses the container; vgs_stats counts them.
 *
 *   RECORD: per piece in container order, its gap when the gap is kept raw (below), then its BODY (a zlib piece: its
 *   header, its unit, the bytes after its stream except an implied Adler-32; a deflate piece: its unit and the bytes
 *   after it; a Yaz0 piece: its 16-byte header, its ops and the bytes after the stream; a RAW piece: its bytes); then
 *   the final gap when raw; then the GAPS (every gap kept in it, back to back, zlib-compressed: a gap goes there while
 *   they stay under VGS_LIT_MAX bytes together, raw before its piece after that), the INDEX (zlib-compressed varints,
 *   below) and a 96-byte trailer: the plugin's 8-byte magic, then 64-bit little-endian the container's and the
 *   content's sizes, where the gaps are in the record, their compressed and their own size, where the index is, its
 *   compressed and its own size, the number of pieces, the final gap's length and 8 bytes of zeros.
 *   INDEX, per piece: its flags (bits 0-3 the kind as kept: 0 stored, 1 zlib, 2 deflate, 3 Yaz0, 15 RAW; 16 the bytes
 *   after a zlib stream begin with its Adler-32; 32 its gap is raw in the record; 64 a Yaz0 stream made by Nintendo's
 *   GameCube-era encoder; 128 a Yaz0 stream whose ops are the LZ model's body, lzmodel.h; 256 a Yaz0 stream made by
 *   Nintendo's Wii U / Switch encoder, yaz0nx.h: no ops), the gap's length, its size in the
 *   container, its decoded size, the zeros after its decoded bytes, its stream's bytes, its unit's (ops') record bytes,
 *   then (zlib and deflate) the number of its token unit's checkpoints and each one's fields (deflate.h). Then a final
 *   flag (32: the final gap is raw).
 *
 * Decode checks itself: every unit is checked as deflate.h makes it, every Yaz0 stream is made again from its ops and
 * compared; then the index and gaps are read back as an encoder reads them, and, when the coded pieces' decoded bytes
 * and the record fit in VGS_VERIFY_MAX together, the encoder makes the whole container from them and it is compared
 * with the container byte for byte.
 */
#ifndef VG_VGSEG_H
#define VG_VGSEG_H

#include "vgplugin.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { VGS_STORED = 0, VGS_ZLIB = 1, VGS_DEFLATE = 2, VGS_YAZ0 = 3, VGS_RAW = 15 };

#define VGS_LIT_MAX (64u << 20)            /* the gaps kept compressed, together */
#define VGS_VERIFY_MAX (512ull << 20)      /* decode's whole check: coded pieces' decoded bytes + the record */
#define VGS_PIECE_MAX (1ull << 30)         /* a coded piece's range and decoded size, at most */
#define VGS_TRAILER 96u

typedef struct vgs_piece {
    uint64_t at, n;            /* its range of the container (n 0: no piece) */
    uint64_t dn;               /* its decoded size as its headers state (VGS_STORED: n) */
    uint32_t kind;             /* VGS_STORED, VGS_ZLIB, VGS_DEFLATE or VGS_YAZ0 */
} vgs_piece;

typedef struct vgs_plan {
    vgs_piece *p;              /* distinct, in container order, not overlapping */
    uint64_t *content_at;      /* each one's place in the content */
    size_t np;
    uint64_t container_size, content_size;
} vgs_plan;

/* The plan of n pieces of a container of container_size bytes. idx (n entries, or NULL): each piece's index in the
 * plan, SIZE_MAX for a piece of no bytes. VG_OK, or VG_ERR with err set ("who: …"). */
int vgs_plan_make(const vgs_piece *in, size_t n, uint64_t container_size, vgs_plan *plan, size_t *idx, const char *who,
                  char *err, size_t errlen);
void vgs_plan_free(vgs_plan *plan);

typedef struct vgs_stats {
    uint64_t pieces, stored, zfamily, ztokens, deflate_family, deflate_tokens, yaz0, yaz0_family, raw, padded;
    uint64_t zmodel, deflate_model;   /* zlib and deflate pieces whose stream is a model unit (dmodel.h) */
    uint64_t yaz0_model;        /* Yaz0 pieces whose ops are the LZ model's body (lzmodel.h) */
    uint64_t yaz0_nx;           /* Yaz0 pieces Nintendo's Wii U / Switch encoder makes again (yaz0nx.h): no ops */
    uint64_t yaz0_mk8;          /* Yaz0 pieces Mario Kart 8 Deluxe's run-time encoder makes again (yaz0mk8.h): no ops (arc-lzss3) */
    uint64_t z7;                /* zlib and deflate pieces whose stream is 7-Zip's (d7z.h, deflate.h's unit kind 4) */
    uint64_t gaps_raw;          /* gaps kept raw in the record (past VGS_LIT_MAX) */
    uint64_t adler_implied;     /* zlib pieces whose Adler-32 costs nothing */
    int verified_whole;         /* decode made the whole container again and compared it */
} vgs_stats;

/* The container as content + record by its plan. magic: the plugin's 8 bytes, the record's first trailer field. st
 * may be NULL. Refused unless every check passes (see above). */
int vgs_decode(const vg_reader *c, const vgs_plan *plan, const char *magic, const char *who, vg_writer *content,
               vg_writer *record, vgs_stats *st, char *err, size_t errlen);
/* The same, a Yaz0 stream's ops kept as the LZ model's body (lzmodel.h; flag 128) when lzmodel's bit 0 is set and the
 * body is smaller than them, and (lzmodel's bit 1) a stream Nintendo's Wii U / Switch encoder makes again kept as no
 * ops at all (yaz0nx.h; flag 256): a plugin's later version, whose record's magic is its own (the readers read the
 * flags always). lzmodel's bit 4 (arc-smallclosed2): the zlib family's old engines, zlib 1.0's and 1.1's, searched too (JJ2 2). lzmodel's bit 7 (arc-zipmakers2), with bit 4: zlib 1.1's engine with the block truncation every 8192 symbols searched too (zfamily.h's engine 5; JJ2 3). lzmodel's bit 5 (arc-lzss3): Yaz0 pieces exact only (a decodable stream no Nintendo encoder here makes refuses the container); bit 6 (arc-lzss3): Mario Kart 8 Deluxe's run-time Yaz0 encoder tried too (yaz0mk8.h; flag 512, no ops). lzmodel's bit 2 (arc-deflatezoo): ZLIB and DEFLATE pieces exact only, by vgu_decode_exact_with with the
 * encoders lzmodel >> 8 names (deflate.h's VGU_X_* bits): a stream none of them makes refuses the container. */
int vgs_decode_m(const vg_reader *c, const vgs_plan *plan, const char *magic, const char *who, int lzmodel,
                 vg_writer *content, vg_writer *record, vgs_stats *st, char *err, size_t errlen);

/* What a record holds (for tests and reports): its pieces by kind as kept. VG_OK or VG_ERR. */
int vgs_record_stats(const char *magic, const vg_reader *record, vgs_stats *st, char *err, size_t errlen);

/* RECORD_KEPT (vgplugin.h) of a record of this engine: a ZLIB or DEFLATE piece's unit by vgu_record_kept (deflate.h: a
 * family unit 0, a token, model or 7-Zip unit its bytes; the zlib header and the bytes after the stream are layout); a
 * Yaz0 piece's ops or LZ model body all their bytes, none when a Nintendo encoder makes it (flags 64, 256); a RAW piece
 * (a stream that does not decode: damage) all its bytes; stored pieces, gaps, the index and the trailer are layout.
 * UINT64_MAX: not a record of magic's, or it does not read. */
uint64_t vgs_record_kept(const char *magic, const vg_reader *record);

uint64_t vgs_encoded_size(const char *magic, const char *who, const vg_reader *content, const vg_reader *record, char *err,
                          size_t errlen);
void *vgs_encoder_open(const char *magic, const char *who, const vg_reader *content, const vg_reader *record, char *err,
                       size_t errlen);
int vgs_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen);
void vgs_encoder_close(void *encoder);

/* ---- a parsed archive: files, their names and their pieces ------------------------------------------------------
 *
 * What most plugins here do: parse the directory into FILES (a name as the directory gives it, and its pieces, in the
 * order its bytes come: a PSARC file is many blocks), then list (each file's member is its pieces' decoded bytes, which
 * lie back to back in the content as long as its pieces lie back to back in the container) or decode (the plan of all
 * the pieces). Names go through arcnames.h (vgarc_emit: UTF-8 or Windows-1252, '/' and '\' separating folders unless
 * flat, duplicates get "~2", …). A file whose pieces do not lie back to back in the content is refused. */
typedef struct vgs_file { size_t name_at, name_n, first, count; } vgs_file;
typedef struct vgs_parse {
    vgs_piece *p;
    size_t np, capp;
    vgs_file *f;
    size_t nf, capf;
    char *names;
    size_t names_n, names_cap;
    int oom;
} vgs_parse;

/* a file named by name[0, n) (copied), its pieces added next */
void vgs_add_file(vgs_parse *P, const void *name, size_t n);
/* a piece of the last file */
void vgs_add_piece(vgs_parse *P, uint64_t at, uint64_t n, uint64_t dn, uint32_t kind);
void vgs_parse_free(vgs_parse *P);
/* the members (arcflags: arcnames.h's, VGARC_FLAT or 0) */
int vgs_list_parsed(const vgs_parse *P, uint64_t container_size, unsigned arcflags, const char *who, vg_member_fn fn, void *user,
                    char *err, size_t errlen);
int vgs_decode_parsed(const vg_reader *c, const vgs_parse *P, const char *magic, const char *who, vg_writer *content,
                      vg_writer *record, vgs_stats *st, char *err, size_t errlen);
int vgs_decode_parsed_m(const vg_reader *c, const vgs_parse *P, const char *magic, const char *who, int lzmodel,
                        vg_writer *content, vg_writer *record, vgs_stats *st, char *err, size_t errlen);

/* UTF-16 code units (little- or big-endian) as UTF-8 into out (room: 3 bytes per unit); its length. An unpaired
 * surrogate becomes U+FFFD. */
size_t vgs_utf16_to_utf8(const unsigned char *s, size_t units, int big_endian, char *out);

/* a plugin's encoder entry points over this engine */
#define VGS_ENCODERS(prefix, MAGIC, WHO)                                                                                     \
    static uint64_t prefix##_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el)                       \
    { return vgs_encoded_size(MAGIC, WHO, c, r, e, el); }                                                                     \
    static void *prefix##_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)                          \
    { return vgs_encoder_open(MAGIC, WHO, c, r, e, el); }                                                                     \
    static uint64_t prefix##_record_kept(const vg_reader *r) { return vgs_record_kept(MAGIC, r); }

/* ---- Yaz0 --------------------------------------------------------------------------------------------------------- */

/* Decodes the Yaz0 stream src[0, n) (header included): its decoded bytes into dst (dcap bytes: the header's size) and,
 * when ops is not NULL, its ops (room: n bytes) with their count in *opsn. The stream's bytes (it may end before n) in
 * *used. VG_OK, or VG_ERR when it is not a whole Yaz0 stream of at most dcap bytes. */
int vgs_yaz0_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dcap, unsigned char *ops, size_t *opsn,
                    size_t *used);
/* The stream again from its header (16 bytes), ops and decoded bytes, into out (room: used bytes). VG_OK or VG_ERR. */
int vgs_yaz0_rebuild(const unsigned char *hdr, const unsigned char *ops, size_t opsn, const unsigned char *dec, size_t dn,
                     unsigned char *out, size_t used);

#ifdef __cplusplus
}
#endif

#endif /* VG_VGSEG_H */
