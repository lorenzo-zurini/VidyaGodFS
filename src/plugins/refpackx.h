/* refpackx.h - EA's RefPack (QFS) streams made again EXACTLY from their decoded bytes: the compressor of EA Canada's
 * RefPack library (1995-2002) and the variants of it that EA's and Maxis's games shipped.
 * Our own code, written from the format and from the output of the original encoders run as black boxes (see
 * refpackx.c for how each behaviour was found); no line of any RefPack encoder was read.
 *
 * THE PARSE (every variant): greedy, one step at a time from the first byte. At each position p with at least
 * `minleft` bytes left, every earlier position q with the same three bytes and p - q < 131072 is a candidate (all of
 * them: no chain limit), nearest first; a candidate's match runs as far as the bytes agree, up to 1028 bytes and up to
 * the end less `tail` bytes. A match is usable when it fits one of RefPack's three codes (3 to 10 bytes at most 1024
 * back: 2 bytes; 4 to 67 bytes at most 16384 back: 3 bytes; 5 to 1028 bytes at most 131072 back: 4 bytes) and its
 * worth is its length less its code's size (the shortest code that holds it): the candidate taken is the first of
 * greatest worth (so a longer match farther back is taken only when it saves more bytes than its longer code costs).
 * No usable match: the byte is a literal. Every position, matched or not, enters the hash chains (but see
 * RPX_TOEND_SKIP and RPX_EAC_NO0).
 *
 * THE SYNTAX: literals before a match are sent in runs of 112 (0xFB), then one run of the largest multiple of 4 left
 * (0xE0 + n/4 - 1), then 0 to 3 ride on the match's code; the match takes its shortest code. At the end the literals
 * left go the same way, the last 0 to 3 on the end code (0xFC + n).
 *
 * VARIANTS: what differs between the shipped encoders, found by differential testing (refpackx.c), and where each
 * one's streams were found, every one made again exactly:
 *   RPX_TOEND  matches run to the very end, any position with 3 bytes left is searched; window 131,071 back.
 *              Dungeon Keeper 2 (Bullfrog, 1999: all 2,015 streams of its five WADs), Need for Speed: Porsche Unleashed
 *              (EA Canada, 2000: all 78 compressed files on the disc), SimCity 4 (Maxis, 2003: its QFS resources).
 *   RPX_EAC    the last 4 bytes are never in a match, positions with fewer than 8 bytes left are not searched; window
 *              131,071 back. EA Canada's library as the Command & Conquer Generals source ships it (2002, the oracle),
 *              FIFA Soccer 2005 (EA Canada, 2004: all 16,983 files of its compressed.zip), SSX Tricky (EA Canada, 2001:
 *              the 324 RefPack files of its texxbx.big).
 *   RPX_EAC16  RPX_EAC's ends with a window of 16,383 back (no match farther). Harry Potter: Quidditch World Cup (EA UK,
 *              2003: all 502 .ccd streams).
 *   RPX_TOEND_SKIP  RPX_TOEND, but the positions inside a match never enter the chains (only where a search was made:
 *              each literal and each match's first byte). SimCity 4's saved cities: the game writes its large maps so
 *              (two of the 53 resources of a city: 298 KB and 493 KB), the rest RPX_TOEND.
 *   RPX_EAC_NO0  RPX_EAC, but position 0 never enters the chains (no match copies from the stream's first byte).
 *              FIFA 12 (EA Canada, 2011): the RefPack chunks of its chunkref files.
 *   RPX_EAC_LONG  RPX_EAC's ends and window, but of candidates of equal worth the LONGER is taken (the library takes the
 *              nearer), and when the latest earlier position with the same three bytes is more than 16384 back and
 *              agrees in fewer than 4 bytes, no match is searched at that position at all. FIFA Soccer 2005's installed
 *              BIG files (EA Canada's 2004 build tool): all 8,176 RefPack files of zdata_01..18.big and motion.big.
 *
 * The variant numbers are written in records (segs.h's REFPACKX, DK2WAD 3's RPX pieces): they never change; a new
 * variant takes the next number. The functions write the opcodes and literals only (no head: the head, 2 bytes and
 * its sizes, is the caller's).
 */
#ifndef VG_REFPACKX_H
#define VG_REFPACKX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { RPX_TOEND = 1, RPX_EAC = 2, RPX_EAC16 = 3, RPX_TOEND_SKIP = 4, RPX_EAC_NO0 = 5, RPX_EAC_LONG = 6, RPX_VARIANTS = 7 };   /* (0 is no variant: a record's byte 0 is refused) */

#define RPX_WINDOW 131072u
#define RPX_MAXLEN 1028u

/* The opcodes and literals of dec[0, n) as variant v makes them, into out (at most cap bytes). Returns their length:
 * more than cap when they do not fit (out then holds the first cap bytes), 0 when v is not a variant or memory fails
 * (a stream always has its end code, so 0 is never a length). n at most 2^31 - 1. */
size_t rpx_encode(const unsigned char *dec, size_t n, int v, unsigned char *out, size_t cap);

/* Whether variant v makes exactly ops[0, ops_n) (the stream after its head) from dec[0, n): it stops at the first byte
 * that differs. 1: it does; 0: it does not; -1: out of memory. */
int rpx_check(const unsigned char *dec, size_t n, int v, const unsigned char *ops, size_t ops_n);

/* rpx_find_upto: as rpx_find, trying the variants 1 to `last` only (a container version takes the variants it was
 * made with: rpx_find is rpx_find_upto(..., RPX_EAC_NO0), the variants of the versions that came before RPX_EAC_LONG). */
int rpx_find_upto(const unsigned char *dec, size_t n, const unsigned char *ops, size_t ops_n, int last);

/* The first variant that makes ops[0, ops_n) from dec[0, n) (in the enum's order), 0 when none does, -1
 * when out of memory. */
int rpx_find(const unsigned char *dec, size_t n, const unsigned char *ops, size_t ops_n);

#ifdef __cplusplus
}
#endif

#endif /* VG_REFPACKX_H */
