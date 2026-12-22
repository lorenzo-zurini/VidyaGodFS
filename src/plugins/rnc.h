/* rnc.h - Rob Northen's ProPack method 1 (RNC1), for the plugins whose files it packed (RNC: Dungeon Keeper's .dat and
 * .raw). Our own code, from the format as Simon Tatham's public-domain dernc.c reads it.
 *
 * THE STREAM. Bits are taken from 16-bit little-endian WORDS, lowest bit first; between the words lie RAW runs of
 * literal bytes, copied as they are. A word is placed in the stream where the reader first needs one of its bits: right
 * after the word before it, or after the raw runs that came while the word before it was still being read; the
 * stream's last word may be cut to its low byte (the packer writes only the bytes its last bits need). The stream
 * starts with 2 bits (ignored), then CHUNKS: three Huffman tables (each: 5 bits a count of code lengths, then 4 bits
 * per length; the codes are canonical, shorter first, the bits sent lowest first), a 16-bit count of items, then per
 * item: a literal run length (by the first table), that many raw bytes, and, but for the chunk's last item, a match:
 * its distance - 1 (second table) and its length - 2 (third table). A table's symbol v codes the value v when below 2,
 * else 2^(v-1) plus v - 1 more bits. Chunks follow one another until the stated decoded size is made.
 *
 * Rob Northen's packer is closed: no encoder here makes its decisions. A stream is kept instead as its WORDS (every
 * word in order, the raw bytes taken out: they come back from the decoded bytes) and made again exactly from them.
 *
 * Plain C, no global state, any thread. */
#ifndef VG_RNC_H
#define VG_RNC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* src[0, n) decoded into out (exactly dn bytes); its words into words (room: n bytes), *wn their bytes; *used the
 * stream's bytes up to the last word or raw byte read. 0, or -1 (a code no table has, a match before the start, the
 * stream running out, a raw run past dn). */
int rnc1_split(const unsigned char *src, size_t n, unsigned char *out, size_t dn, unsigned char *words, size_t *wn, size_t *used);

/* The stream again: the words words[0, wn) (what follows the words a replay reads is copied after them, as the bytes
 * after the stream's end), the raw bytes from dec[0, dn): exactly cs bytes into dst. 0, or -1 when they do not make
 * exactly that. */
int rnc1_build(const unsigned char *words, size_t wn, const unsigned char *dec, size_t dn, unsigned char *dst, size_t cs);

#ifdef __cplusplus
}
#endif

#endif /* VG_RNC_H */
