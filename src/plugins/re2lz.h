/* re2lz.h - Capcom's LZ + Huffman streams of Resident Evil 2 (PC): the .adt files (Common/data, Common/file) and the
 * entries of the Common/bin offset tables. Read from the game's own decoder (bio2.exe, 1998): an LHA-style coder (Haruhiko
 * Okumura's ar002 layout: blocks of items, a Huffman code of literals and lengths and one of distance classes) with
 * Capcom's own way of sending the code lengths.
 *
 * THE STREAM. 4 bytes the decoder skips, then bits read from the highest bit of each byte down. BLOCKS until one of 0
 * items: the item count (16 bits: 8 bits, the low byte, then 8 bits, the high byte); the PRE code: 16 code lengths, each
 * a bit (0: the previous length again; 1: an Elias gamma number XORed with the previous length; the first one's
 * previous is 0); the MAIN code's 512 lengths: a bit saying whether the first run is coded, then alternating runs (an
 * Elias gamma count each) of values sent by the pre code and of zeros, each value the length XORed with the previous
 * length (so a zero is "the same again"); the DISTANCE code: 16 lengths as the pre code's. Codes are canonical (deflate's
 * order: shorter first, then by symbol). Then the items: a main symbol below 256 is a literal; 256 + k a match of k + 3
 * bytes (3 to 258), followed by a distance class c (the distance code): the match reaches 1 back for c = 0, else
 * 2^(c-1) + (c - 1 more bits) + 1 back, within a 16 KiB window (the window starts as zeros). An Elias gamma number: z
 * zero bits, a one, then z bits: the number 1 followed by those bits.
 *
 * MAKING IT AGAIN. The parse and the code lengths are the encoder's decisions; a stream is made again from its decoded
 * bytes and a RECORD of them: the 4 skipped bytes; per block its count and its code-length bits as they are (a few dozen
 * bytes: the codes are made again from them); the items as FIXES against a predictor (mslz.h's idea: LHA's match finder
 * and lazy rule: hash chains over 3 bytes, ((b0 << 5 ^ b1) << 5 ^ b2) mod 2^15, the 256 newest candidates looked at,
 * the longest match of 3 to 258 bytes within the window, the nearest of equal ones, a literal when the next position's
 * longest match is longer; Capcom's streams need no or few fixes with it); the last byte's unused bits. Any stream of
 * the layout is made again exactly whatever made it.
 * RECORD LAYOUT (varints, unsigned LEB128): the 4 bytes; the block count B; B times the item count, the code-length bit
 * count and those bits (bytes, highest bit first); the fix count E and E times the items since the previous fix and the
 * item (0 a literal, 1 + ((length - 3) << 14 | (distance - 1)) a match, or RE2LZ_RUN0 + R - 1: R literals in a row); the
 * last byte's unused bits as stored (their number follows from the stream).
 *
 * Plain C, no global state, any thread. */
#ifndef VG_RE2LZ_H
#define VG_RE2LZ_H

#include "vgplugin.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RE2LZ_WINDOW 16384u
#define RE2LZ_RUN0 (1u << 22)

/* The stream src[0, n) decoded into out (room: cap): its decoded size in *dn, the stream's bytes used (up to the end
 * block's last bit) as the return; SIZE_MAX when it does not read (a code not in its table, a match before the start, more
 * than cap bytes, the stream running out). */
size_t re2lz_decode(const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn);

/* Whether src[0, n) is exactly one stream: it decodes (to at most cap bytes, one or more) and its end block's last bit is
 * in its last byte. 1 or 0 (also 0 when the room cannot be had). A format with no magic checks its streams with it. */
int re2lz_whole(const unsigned char *src, size_t n, size_t cap);

/* (arc-recmem, 12-23) re2lz_decode's answer for the stream at [at, at + n) of c, read through a 64 KiB window and with
 * nothing written (the decoded size in *dn, the bytes used as the return, SIZE_MAX as there): what a recognise asks,
 * in memory independent of the stream's size. */
size_t re2lz_measure(const vg_reader *c, uint64_t at, uint64_t n, size_t cap, size_t *dn);

/* The record of the stream src[0, n) (the bytes re2lz_decode used) whose decoded bytes are dec[0, dn): malloc'd into
 * *rec, *nrec. 0; -1 when src does not decode to dec; -2 out of memory. */
int re2lz_record(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec, size_t *nrec);

/* The stream again from dec[0, dn) and rec[0, nrec) into out (room: cap): its length; more than cap when it does not fit;
 * SIZE_MAX when the record does not read or does not fit the bytes. */
size_t re2lz_encode(const unsigned char *dec, size_t dn, const unsigned char *rec, size_t nrec, unsigned char *out, size_t cap);

/* (arc-capcom, 12-30) THE EXACT ENCODER: the stream made from dec[0, dn) alone, as Capcom's tool makes the streams it
 * matches: the predictor's parse (LHA's lazy rule over hash chains of 3 bytes, the 256 newest candidates, the nearest of
 * the longest, distances up to 16,384), blocks closed as LHA's output() closes them (at a group of 8 items once its buffer
 * holds 16,360 bytes), Capcom's code lengths (each code's counts divided by max / 256 + 1, a heap ordered by weight then
 * age), the main lengths as maximal runs, the pre code from the coded runs' values; then the end block, and `pad` in the
 * last byte's unused bits. head: the 4 bytes the decoder skips. Its length; more than cap when it does not fit; SIZE_MAX
 * when dn is 0, a code length passes 16 or pad does not fit. Capcom's tool sometimes looks at fewer candidates (44 of the
 * 129 .adt files: arc-capcom's report): those streams are not made by it. */
size_t re2lz_make(const unsigned char *dec, size_t dn, const unsigned char head[4], unsigned pad, unsigned char *out, size_t cap);
/* the stream src[0, n)'s last byte's unused bits (after its end block) into *pad: 0, or -1 when it does not decode */
int re2lz_pad(const unsigned char *src, size_t n, unsigned *pad);

#ifdef __cplusplus
}
#endif

#endif /* VG_RE2LZ_H */
