/* krakenlz.h - one Oodle Kraken LZ stream for the container tests (UEPAK 7, IOSTORE 3: an LZ chunk is refused, no
 * encoder here making Oodle's parse). Written by test_oodle.c's own writer of the format (stream(): raw literals,
 * mode 1, one quantum) over the 600 bytes of LZ_TEXT and printed once; oodle.h decodes it to LZ_TEXT. Not game data. */
#ifndef VG_TEST_KRAKENLZ_H
#define VG_TEST_KRAKENLZ_H
static const char LZ_TEXT[] = "of block block an block text, an holds holds Oodle again the holds text, pak text, pak holds of text, again again an holds text, again Oodle holds Oodle text, Oodle Oodle text, text, of the the holds of the holds text, again the an an Oodle an Oodle text, an text, block again holds block the again of text, an holds again pak holds block holds the again text, the pak again of text, holds the again of block of holds an an text, again an pak of holds of again pak holds pak holds again of of Oodle Oodle holds text, pak holds holds pak block text, of holds of Oodle Oodle the of text, Oodle Oodle ag";
static const unsigned char LZ_BLOCK[] = {
#include "krakenlz_bytes.inc"
};
#define LZ_TEXT_N 600u
#endif
