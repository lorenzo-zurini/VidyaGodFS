/* caplzh.h - Capcom's PC LZHUF: the LZHUF variant Breath of Fire IV's PC port (Capcom, 2003) compresses its textures with
 * (the BOF4DAT entries of kind (decoded size << 8) | 1: BOF4.exe's loader allocates kind >> 8 bytes and decodes the
 * entry into them before uploading it to VRAM in 2048-byte tiles). Our own code, adapted from LZHUF.C (lzhuf.c's
 * notice: Haruyasu Yoshizaki 1988, Haruhiko Okumura 1989, public domain) and from the game's decoder (BOF4.exe 0x691af0).
 *
 * THE CODE, as LZHUF.C with these differences:
 *   - bits are read LOW bit first (bit k of byte j is the stream's bit 8j + k);
 *   - the lookahead F is 67 and THRESHOLD 2: symbols 0-255 are literals, 256-320 matches of 3 to 67 bytes (N_CHAR 321);
 *   - a match's distance - 1 (12 bits) is its upper 6 bits through a fixed prefix code of 3 to 8 bits (lengths as
 *     LZHUF.C's, the codes Capcom's own: caplzh.c's PCODE), then its lower 6 bits, low bit first; it copies from the decoded
 *     bytes only (no ring before the start);
 *   - the stream ENDS with symbol 256 and distance - 1 = 0xFFF, then zero bits to the byte's end;
 *   - when the root's count reaches 0x8000 the tree is not rebuilt: every symbol whose leaf has an odd count is counted
 *     once more (as a symbol is), then every node's count is halved.
 * The adaptive tree starts as LZHUF.C's (every leaf 1).
 *
 * THE ENCODER (caplzh_encode): LZHUF.C's binary-tree match finder (F = 67) over the decoded bytes with a window of
 * the 4095 bytes before (nothing before the start); at each item the longest match of 3 bytes or more, among equal ones
 * the nearest the tree's walk meets, else a literal. It makes every stream exactly up to its first 4096 bytes; after
 * that Capcom's tool picks another of several equally long matches in about 1 item of 100 (its tree differs once the
 * window starts to drop bytes): those items are EXCEPTIONS (caplzh_exceptions), which the encoder takes in place of
 * its own choice.
 *
 * Plain C, no global state; a work area is the caller's (one per thread). */
#ifndef VG_CAPLZH_H
#define VG_CAPLZH_H

#include "vgplugin.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CAPLZH_N 4096u
#define CAPLZH_F 67u
#define CAPLZH_MAXOUT (64u << 20)   /* the most bytes a stream is decoded to here */

typedef struct caplzh caplzh;       /* a work area (about 110 KiB) */

caplzh *caplzh_new(void);
void caplzh_free(caplzh *w);

/* (arc-capcom, 12-30) The encoder's tree: 0 (the default) LZHUF.C's, as BOF4LZ 1 has it; 1 Capcom's tool as found from
 * the streams: a deleted node with two children is replaced by its in-order successor (LZHUF.C: the predecessor), and the
 * key's bytes past the data's end are the data from its start again. With 1, 1,375 of the game's 1,820 streams are made
 * exactly; the others differ only in the last item (the bytes the tool compared past the end are not known). caplzh_encode
 * and caplzh_exceptions follow the variant set. */
void caplzh_variant(caplzh *w, int v);

/* Decodes src[0, n) up to its end mark into out (room: cap bytes). Returns the decoded size, or SIZE_MAX when the stream
 * runs out, a match reaches before the start, the output passes cap, or (strict) the end mark's byte holds a set bit
 * after it or bytes follow it. *used: the bytes up to the one holding the end mark's last bit. */
size_t caplzh_decode(caplzh *w, const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *used, int strict);

/* (arc-recmem, 12-23) caplzh_decode's answer for the whole of c (its decoded size, *used, SIZE_MAX as there), read through
 * a 64 KiB window and with nothing written: what a recognise asks, in memory independent of the stream's size. */
size_t caplzh_measure(caplzh *w, const vg_reader *c, size_t cap, size_t *used, int strict);

/* an exception: the stream's item number `item` (0: the first) is a literal (len 1) or a match of len bytes at distance
 * pos + 1, whatever the model chooses there */
typedef struct caplzh_exc { uint64_t item; uint16_t len, pos; } caplzh_exc;

/* The stream of dec[0, dn) (its end mark and padding included), with the exceptions (in item order), into out (room:
 * cap bytes); its length, more than cap when it does not fit (nothing past cap is written), SIZE_MAX when an exception
 * does not fit the data. */
size_t caplzh_encode(caplzh *w, const unsigned char *dec, size_t dn, const caplzh_exc *exc, size_t nexc, unsigned char *out, size_t cap);

/* The exceptions that make src[0, n) (a stream that decodes to dec[0, dn)) again: *exc (malloc'd, the caller frees it)
 * and their number. 0, or -1 when the stream does not decode to dec's size or out of memory. */
int caplzh_exceptions(caplzh *w, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, caplzh_exc **exc, size_t *nexc);

#ifdef __cplusplus
}
#endif

#endif /* VG_CAPLZH_H */
