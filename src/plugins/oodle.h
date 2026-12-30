/* oodle.h - Oodle's LZ streams for the plugins: decoded by our own decoder (written from the format as observed, checked
 * against real streams), and made again EXACTLY from their decoded bytes and a record of what the encoder chose.
 *
 * Oodle (RAD Game Tools, now Epic) is a closed compressor. Its compressed bytes are the encoder's decisions written in a
 * public bit format; nothing of the encoder is needed to read them, and nothing of it here (no RAD code, no code from
 * the GPL reimplementations either: they were used only as black-box oracles in scratch, never read into this file).
 *
 * THE STREAM. Blocks of 256 KiB of decoded bytes (the last one shorter), back to back. Each opens with 2 bytes: the
 * first's low nibble 0xC, bits 4-5 zero, bit 6 a stored block (that many bytes follow as they are), bit 7 a restart; the
 * second's low 7 bits the codec (6 Kraken, 10 Mermaid and Selkie, 12 Leviathan), bit 7 per-quantum checksums. A
 * Kraken-family block is one QUANTUM: a 3-byte big-endian header (the compressed size minus 1 in its low 18 bits; all 18
 * set and the two bits above them 01: the quantum is one byte repeated, the byte following), then 3 checksum bytes when
 * the block says so, then the quantum: stored as it is when its compressed size equals its decoded size, else CHUNKS of
 * 128 KiB. A chunk's 3-byte header (big-endian) with its top bit clear is the header of one ENTROPY ARRAY that is the
 * chunk's bytes; with it set, its low 19 bits are the chunk's compressed size and bits 19-22 its mode, and the chunk is
 * an LZ chunk (stored as it is when its size is the chunk's decoded size).
 *
 * ENTROPY ARRAYS (every stream of an LZ chunk is one). A header: type in bits 4-6 of the first byte, bit 7 a short
 * header. Type 0 (raw): the size in 12 bits (short) or 18 (3 bytes), then the bytes. Other types: the compressed size
 * and the decoded size minus it minus 1, 10 bits each (short, 3 bytes) or 18 each (5 bytes). Type 1 tANS, 2 Huffman over
 * three interleaved bit streams, 4 Huffman over two halves of three streams each, 3 RLE, 5 a run of arrays (recursive).
 * Huffman code lengths (1 to 11 bits, canonical: shorter codes first, a length's symbols in the order the header gives
 * them) come in one of two headers (MSB-first bits): the older one sparse or as runs of present symbols with lengths
 * Golomb-Rice coded against a running average; the newer one Golomb-Rice lengths against a running sum and the present
 * symbols as ranges. The three streams are read LSB-first: the first forward from the payload's start up to the split
 * the payload states, the second backward from the payload's end, the third forward from the split; they meet exactly.
 *
 * KRAKEN LZ CHUNK (mode 0: literals as the difference from the byte at the last match distance; 1: literals as they
 * are). The stream's first chunk starts with 8 bytes as they are. Then the literal array (its header in the long form:
 * a set top bit there flags excess bytes), the command array, the offset array (long form too: a set top bit there
 * flags scaled offsets), the length array, then raw bits: distances and long lengths from two bit readers (MSB-first),
 * one forward from there and one backward from the chunk's end, which meet; the backward one starts with the count
 * of long lengths (Elias gamma). A command byte: literal count (0-2; 3 takes one from the lengths, plus 3), match
 * length minus 2 (0-14; 15 takes one from the lengths, plus 17), which of three recent distances (move to front; each
 * chunk starts with 8, 8, 8 and its last distance 8) or a new one. A length byte of 255 takes a long length.
 *
 * READ BY THIS DECODER: Kraken (codec 6) with every array type but tANS, offsets in the older coding, no excess bytes,
 * no checksums. Refused with a message saying which: Mermaid, Selkie, Leviathan, LZNA, tANS arrays, scaled offsets,
 * multi-arrays, checksums. None of those occurs in the library (every Oodle stream there is Kraken of this kind:
 * Unreal Engine 5 IoStore and pak blocks); readers of them could be checked against no real stream, so none is shipped
 * (a stream that has one stays whole in its container's record).
 *
 * DECISIONS. Everything but the literals is what the encoder chose: its parse (commands, offsets, lengths, entropy
 * coded as it coded them) and its entropy choices (array types, code lengths, how it cut arrays). A RECORD keeps the
 * stream's bytes as they are EXCEPT every payload the decoded bytes give back: a raw array, a stored quantum or chunk,
 * a Huffman array's bit streams (from its code lengths, which stay), where the array holds literals or a chunk's bytes.
 * Such a payload is a HOLE: made again from the decoded bytes (the literals the parse leaves, as differences in mode 0)
 * when the stream is made again. A payload made again only when the encoder here gives its very bytes back (checked as
 * the record is made); else it stays.
 *
 * RECORD LAYOUT "OOD/1" (stable; a new layout is a new number, this one kept): the 8 bytes "VGOOD1\0\0"; varints: the
 * stream's compressed size, its decoded size, the number of holes, each hole as (the gap from the previous hole's end,
 * its length); then the stream's bytes outside the holes, in order. Integers only: every build makes the same bytes.
 *
 * THE PARSE MODEL (layout OOD/2). What is left in an OOD/1 record is mostly the parse: the command, offset and length
 * arrays and the raw bits of each LZ chunk, as Oodle coded them. OOD/2 codes each chunk's parse against a match finder
 * over the decoded bytes (oodle.c, the model's section: hash chains over 4 and over 8 bytes, the three recent distances)
 * with an adaptive binary range coder, and the chunk's command, offset and length arrays (their payloads, the code
 * lengths kept) and raw bit streams become holes made again from the parse. The model only predicts: a parse it does
 * not guess costs more bits, never fails; a chunk whose arrays the parse does not give back keeps them.
 * RECORD LAYOUT "OOD/2": "VGOOD2\0\0"; varints as OOD/1 (sizes, holes), then the number of BODIES and each body as (its
 * LZ chunk's number in the stream counted from the previous body's plus one, its length); the kept bytes; the bodies'
 * bytes in order. ood_build makes the stream from records of any layout.
 * RECORD LAYOUT "OOD/3": OOD/2's, magic "VGOOD3\0\0", the model with a shallow finder (the context looks 2 positions
 * deep along the 4-byte chain and 1 along the 8-byte one, the candidates 4 and 2), and PREDICTED HEADERS: a Huffman
 * array whose payload is a hole and whose code lengths are the ones package-merge gives its symbols' counts (limited to
 * 11 bits; symbols by count then value; a list's leaves before its packages on equal weight: 80 per cent of the
 * library's arrays) has its header a hole too, written again as Kraken writes it (up to 4 symbols the sparse header,
 * each length in as few bits as the longest needs; else the newer header with the fewest forced bits that make it
 * shortest: every header of the library). RECORD LAYOUT "OOD/4": magic "VGOOD4\0\0", the full model (OOD/2's) and the
 * predicted headers: the smallest records.
 *
 * SPEED AND SIZE (the library's streams, one thread, decoded MB/s to make a stream again; the record against the
 * compressed bytes), for a converter to choose:
 *   Weltall-Linux.ucas (334 blocks): OOD/1 392 MB/s 17.17%; OOD/3 41 MB/s 4.51%; OOD/2 31 MB/s 4.86%; OOD/4 31 MB/s 4.41%.
 *   Weltall-Linux.pak (663 blocks):  OOD/1 331 MB/s 36.33%; OOD/3 39 MB/s 7.99%; OOD/2 21 MB/s 7.51%; OOD/4 20 MB/s 6.54%.
 * Blocks are independent: a container that makes several at once multiplies these.
 */
#ifndef VG_OODLE_H
#define VG_OODLE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OOD_BLOCK 0x40000u            /* a block's decoded bytes */
#define OOD_MAX ((uint64_t)1 << 32)   /* a stream's decoded bytes, at most */

enum { OOD_LZNA = 5, OOD_KRAKEN = 6, OOD_MERMAID = 10, OOD_SELKIE = 11, OOD_LEVIATHAN = 12 };

/* What a stream holds (from its first block's header): its codec (OOD_*), or -1 when src does not start as an Oodle
 * stream. Only OOD_KRAKEN streams are decoded here (see READ BY THIS DECODER). */
int ood_codec(const unsigned char *src, size_t n);

/* The stream src[0, n) decoded into dst: exactly dn bytes (the decoded size, which the stream does not state: its
 * container does). 0, or -1 with err set (a stream that does not decode to exactly dn bytes, or that uses a part of the
 * format this decoder does not read). */
int ood_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, char *err, size_t errlen);

typedef struct ood_stats {
    uint64_t holes, hole_bytes;       /* payloads made again from the decoded bytes */
    uint64_t kept_lit;                /* literal payloads the encoder here does not give back (kept) */
    uint64_t arrays[8];               /* arrays seen by type */
    uint64_t huff_old, huff_new;      /* Huffman arrays by header */
    uint64_t model_chunks, body_bytes; /* OOD/2: LZ chunks whose parse the model makes, and its bodies' bytes */
    uint64_t hdr_holes;               /* OOD/3, OOD/4: Huffman headers made again from predicted lengths */
    uint64_t chunks_lz, chunks_ent, chunks_raw, quanta_raw, quanta_fill;
} ood_stats;

/* A record for the stream src[0, n) whose decoded bytes are dec[0, dn): *rec malloc'd (*recn bytes). It is checked
 * before it is returned (ood_build gives src back). 0, or -1 with err set. st may be NULL. */
int ood_record(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
               ood_stats *st, char *err, size_t errlen);

/* As ood_record, a record of layout OOD/2: the parse of each Kraken LZ chunk is also coded against the model's
 * predictions (see THE PARSE MODEL), and its command, offset and length arrays and raw bits are holes. A stream whose
 * parse the model does not make gives an OOD/2 record without bodies (the parse kept as it is). */
int ood_record2(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
                ood_stats *st, char *err, size_t errlen);

/* As ood_record2, a record of layout OOD/3: the same model with a shallower finder (its chains looked at only a few
 * positions deep), made again several times faster for a little more record. */
int ood_record3(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
                ood_stats *st, char *err, size_t errlen);

/* Layout OOD/4: the full model (as OOD/2) and predicted Huffman headers (as OOD/3): the smallest records. */
int ood_record4(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn,
                ood_stats *st, char *err, size_t errlen);

/* The stream's compressed and decoded sizes as a record states them. 0, or -1 when it is not an OOD/1 or OOD/2 record. */
int ood_record_sizes(const unsigned char *rec, size_t recn, uint64_t *n, uint64_t *dn);

/* The stream again from its record and its decoded bytes: exactly the record's compressed size into dst (room cap).
 * 0, or -1 with err set. */
int ood_build(const unsigned char *rec, size_t recn, const unsigned char *dec, size_t dn, unsigned char *dst, size_t cap,
              char *err, size_t errlen);

/* ---- FORMS (arc-oodle-e). A stream whose every block is in one of three forms that its decoded bytes alone make, with
 * nothing of an encoder's choices in it: a STORED BLOCK (the block header's bit 6, the decoded bytes as they are), a
 * STORED QUANTUM (a quantum header stating the block's decoded size, then the bytes), a FILL (the quantum header
 * 0x07FFFF, then the one byte the block repeats). Any Kraken encoder writes a block of one repeated byte as a fill; a
 * stored form is the one way to write that block uncompressed. Its record, layout OOD/F, holds parameters only: "VGOODF1 ",
 * varints (the compressed size, the decoded size), then per block of 256 KiB its two header bytes and its form (1, 2, 3).
 * This is the only Oodle record a no-fallback plugin writes (UEPAK 7, IOSTORE 3): any other block (an LZ or entropy
 * chunk) needs Oodle's own encoder decisions, which no encoder here makes, and is refused. */
enum { OOD_FORM_STORED_BLOCK = 1, OOD_FORM_STORED_QUANTUM = 2, OOD_FORM_FILL = 3 };

/* The OOD/F record of src[0, n) whose decoded bytes are dec[0, dn): 0 with *rec malloc'd (*recn bytes), or -1 when a
 * block is in no form (or src is not such a stream). Nothing is written to err: a caller says why it refuses. */
int ood_form(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *recn);

/* An OOD/F record's compressed and decoded sizes (checked against its forms). 0, or -1 when it is not one. */
int ood_form_sizes(const unsigned char *rec, size_t recn, uint64_t *n, uint64_t *dn);

/* The stream again from its OOD/F record and its decoded bytes (room cap). 0, or -1 with err set. */
int ood_form_build(const unsigned char *rec, size_t recn, const unsigned char *dec, size_t dn, unsigned char *dst, size_t cap,
                   char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* VG_OODLE_H */
