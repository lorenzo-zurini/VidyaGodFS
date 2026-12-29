/* segs.h - a coded container as SEGMENTS, for the plugins of plugin-classic (bifc.c, sga.c, rbf.c, big.c, refpack.c,
 * bigc.c): what their records share, how decode builds one and how the encoder reads it back.
 *
 * A container is cut, front to back, into segments that cover it exactly. Each segment is one of:
 *
 *   RAW      its bytes are kept in the record as they are (headers, directories, padding, and every stream no encoder
 *            here makes again). A RAW segment may also hold decoded bytes in the content (a stream kept as it is whose
 *            decoded bytes are still a member's): the content then has them, the encoder does not read them.
 *   COPY     its bytes are bytes of the content (a stored member).
 *   ZLIB     a zlib stream: its 2-byte header (in the record), its deflate stream as a UNIT (deflate.h: the zlib family's
 *            setting when zlib makes it again, its tokens otherwise; no tail), then the Adler-32 of its decoded bytes
 *            (big-endian, computed: never kept).
 *   UNIT     a raw deflate stream and whatever follows it in the segment, as a unit (deflate.h).
 *   REFPACK  EA's RefPack stream: its head and opcodes in the record (the stream with every literal byte taken out),
 *            its literals from the content. No RefPack compressor is needed (EA's is closed).
 *   REFPACKM EA's RefPack stream as the LZ model's body (lzmodel.h: what a predictor run over its decoded bytes does
 *            not guess, a few percent of its opcodes), made only by a builder that asks for it (vgsc_model: the
 *            plugins' later versions), when the body is smaller than the opcodes; else REFPACK.
 *   REFPACKX EA's RefPack stream made again EXACTLY by one of the RefPack encoders of refpackx.h (arc-refpack, 12-28):
 *            its record bytes are the variant (one byte, RPX_*) and the stream's head (2 bytes and its sizes, as they
 *            are); the opcodes are the variant's parse of the decoded bytes, nothing of them kept. Made only by a builder
 *            that asks for it (vgsc_exact).
 *   NLZSS    an LZSS stream as Mark Nelson's LZSS (The Data Compression Book, 1991: 12-bit offsets, 4-bit lengths, a
 *            binary tree, bits from the top of each byte) makes it from its decoded bytes, which Relic's Homeworld made
 *            its .big files with. Its WINDOW starts as zeros, or as the window the previous NLZSS segment left (CHAIN:
 *            Relic's tool never cleared it between files): the bytes a stream's tail compares past its end come from
 *            there. Nothing is kept in the record. A COPY segment can be part of the window too (WIN).
 *   OLZSS    an LZSS stream as Haruhiko Okumura's LZSS.C (1989, public domain: 4096-byte ring, 18-byte matches, flag
 *            bytes) makes it, which Codemasters' BIGC files are. Nothing is kept in the record.
 *
 * CONTENT: every segment's decoded bytes (COPY: its bytes; a stream: its decoded bytes), in segment order.
 *
 * RECORD: the segments' record bytes (RAW: the bytes; ZLIB: the header, then the unit; UNIT: the unit; REFPACK: the
 * ops) in segment order, then the TABLE, then a 56-byte trailer: the plugin's 8-byte magic, then (64-bit little-endian)
 * the container's size, the content's size, the number of segments, where the table begins and its length, and 0.
 * The table holds, per segment, as varints: its kind (bits 0-3; bit 4: CHAIN, the window goes on from the window
 * segment before it; bit 5: WIN, its content is part of the NLZSS window), its container bytes, its
 * content bytes, its record bytes, and for ZLIB and UNIT the deflate stream's bytes.
 *
 * Decode checks itself as it builds: a unit is checked by deflate.h as it is made, a RefPack stream is made again
 * from its ops and its decoded bytes and compared, an LZSS stream is compressed again and compared (a stream that is not
 * made again is RAW, its decoded bytes still in the content); then the table is read back as the encoder reads it and
 * must give the very same segments. A plugin's decode is the format's parsing and these calls, so every coded plugin
 * here is checked the same way.
 *
 * Bounds: a stream of at most VGSC_STREAM_MAX bytes and decoding to at most VGSC_STREAM_MAX bytes (a larger one is RAW
 * when it is compressed); at most VGSC_MAX_SEGS segments; a record table read back only within the record; an LZSS
 * window chain walked back at most VGSC_CHAIN_MAX segments (a stream whose window needs more is RAW).
 */
#ifndef VG_SEGS_H
#define VG_SEGS_H

#include "vgplugin.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VGSC_STREAM_MAX (256u << 20)
#define VGSC_MAX_SEGS (1u << 24)
#define VGSC_CHAIN_MAX 4096u
#define VGSC_TRAILER 56u

enum { VGSC_RAW = 0, VGSC_COPY = 1, VGSC_ZLIB = 2, VGSC_UNIT = 3, VGSC_REFPACK = 4, VGSC_NLZSS = 5, VGSC_OLZSS = 6,
       VGSC_REFPACKM = 7, VGSC_REFPACKX = 8 };
#define VGSC_CHAIN 16u

/* what a decode made: segments by kind, and the streams that fell back to RAW */
typedef struct vgsc_stats {
    uint64_t seg[9];
    uint64_t zfamily, ztokens;      /* ZLIB and UNIT segments by how deflate.h kept them */
    uint64_t fallback;              /* streams kept RAW */
} vgsc_stats;

typedef struct vgsc_build vgsc_build;

/* A decode's builder over the container, writing the content and the record. who: the plugin's name in errors. */
vgsc_build *vgsc_begin(const vg_reader *container, vg_writer *content, vg_writer *record, const char *who);
/* RefPack streams as the LZ model's bodies from now on (REFPACKM; the record's magic must be one whose reader expects
 * them). VG_OK, or VG_ERR when out of memory. */
int vgsc_model(vgsc_build *b);
/* EXACT ONLY from now on (USER 12-28, "no fallbacks"): a RefPack stream is REFPACKX when a refpackx.h variant makes
 * it, else the decode is refused; a deflate stream is a unit only when the zlib family makes it (deflate.h's
 * vgu_decode_exact), else refused; any stream that would be kept RAW (one that does not decode to its stated size, an
 * LZSS stream not made again, vgsc_rest with decoded bytes) refuses the decode. RAW layout (headers, directories,
 * padding, bytes after a stream's end) and COPY stay. VG_OK. */
int vgsc_exact(vgsc_build *b);
/* vgsc_exact, with the refpackx.h variants 1 to `last` (vgsc_exact: to RPX_EAC_NO0, the variants of the container
 * versions of 12-28; a later version names a later last variant, arc-refpack-b 12-29: BIG 4, RPX_EAC_LONG). */
int vgsc_exact_variants(vgsc_build *b, int last);
/* Frees it (after vgsc_end, or to give up). */
void vgsc_free(vgsc_build *b);

/* Each call adds the container's next bytes [at, at + n): `at` must be where the previous segment ended (the first: 0).
 * VG_OK, or VG_ERR with err set (a writer failed, out of memory, a bound): the decode then stops. */
int vgsc_raw(vgsc_build *b, uint64_t at, uint64_t n, char *err, size_t errlen);
int vgsc_copy(vgsc_build *b, uint64_t at, uint64_t n, char *err, size_t errlen);
/* A stored file whose bytes still passed through the NLZSS window (Relic's tool compressed every file and stored the
 * ones that did not shrink): COPY, and the window goes on over its bytes (chain: as vgsc_nlzss's). */
int vgsc_copy_win(vgsc_build *b, uint64_t at, uint64_t n, int chain, char *err, size_t errlen);
/* A compressed stream at [at, at + n) whose decoded bytes are `dec_n` (exactly that many go to the content: a stream
 * that decodes to fewer is followed by zeros, to more is cut; such a stream, one that does not decode, and one no
 * encoder here makes again are RAW). */
int vgsc_zlib(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen);
int vgsc_deflate(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen);
int vgsc_refpack(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen);
/* chain: the stream's window is the one the previous NLZSS stream left (0: zeros) */
int vgsc_nlzss(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, int chain, char *err, size_t errlen);
int vgsc_olzss(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen);
/* The container's next n bytes kept RAW, and dec_n zeros in the content for what they would have decoded to (a
 * fallback when dec_n is not 0). */
int vgsc_rest(vgsc_build *b, uint64_t at, uint64_t n, uint64_t dec_n, char *err, size_t errlen);
/* The end: the segments must cover the container. Writes the table and the trailer and checks them. */
int vgsc_end(vgsc_build *b, const unsigned char magic[8], vgsc_stats *stats, char *err, size_t errlen);
/* The content bytes written so far (where the next segment's decoded bytes begin). */
uint64_t vgsc_content_at(const vgsc_build *b);

/* ---- reading a record back ----------------------------------------------------------------------------------------- */

/* the container's size from content + record (UINT64_MAX: refused, err set) */
uint64_t vgsc_size(const vg_reader *content, const vg_reader *record, const unsigned char magic[8], const char *who,
                  char *err, size_t errlen);
void *vgsc_open(const vg_reader *content, const vg_reader *record, const unsigned char magic[8], const char *who,
               char *err, size_t errlen);
int vgsc_read(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen);
void vgsc_close(void *encoder);

/* RECORD_KEPT (vgplugin.h) of a record of this engine: a RAW segment that holds decoded bytes in the content (a stream
 * kept as it is) all its bytes, a RAW segment without (headers, directories, padding) none; a ZLIB segment's unit by
 * vgu_record_kept (deflate.h; its 2 header bytes are layout), a UNIT segment's likewise; REFPACK ops and a REFPACKM model
 * body all their bytes; COPY, NLZSS and OLZSS (exact encoders, nothing in the record) none; the table and trailer are
 * layout. Every kind is the engine's own, so a plugin passes only its magic. UINT64_MAX: not magic's, or it does not
 * read. */
uint64_t vgsc_record_kept(const vg_reader *record, const unsigned char magic[8]);

/* ---- the codecs, for plugins that look into a stream (a RefPack head) ---------------------------------------------- */

/* A RefPack stream's head: its length and the decoded size it states. 0, or -1 when it is not RefPack's. */
int vgsc_refpack_head(const unsigned char *p, size_t n, size_t *len, uint64_t *size);
/* Whether the container's bytes [at, at + n) begin with a whole RefPack stream, walked in bounded memory (its opcodes
 * read in 64 KiB windows, its literal bytes skipped): a head byte of 0x10, 0x11, 0x90 or 0x91 and 0xFB, every match
 * within the bytes decoded so far, nothing past the stated size, and an end code that leaves exactly the stated size.
 * 1 (*used: the stream's bytes through its end code's literals; *dec: its decoded size), or 0. */
int vgsc_refpack_walk(const vg_reader *c, uint64_t at, uint64_t n, uint64_t *used, uint64_t *dec);
/* Decodes an Okumura LZSS stream src[0, n) into out (exactly out_n bytes; fewer when the stream ends first). Returns
 * the bytes made and *used the stream bytes read. */
uint64_t vgsc_olzss_decode(const unsigned char *src, size_t n, unsigned char *out, uint64_t out_n, size_t *used);

/* The encoders (for tests and tools): the stream of dec[0, dn) into out (at most cap bytes); its length, more than cap
 * when it does not fit (or out of memory). Nelson's starts from the window win0 (4096 bytes; NULL: zeros). */
size_t vgsc_nlzss_encode(const unsigned char *dec, uint64_t dn, const unsigned char *win0, unsigned char *out, size_t cap);
size_t vgsc_olzss_encode(const unsigned char *dec, uint64_t dn, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_SEGS_H */
