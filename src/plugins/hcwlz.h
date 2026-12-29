/* hcwlz.h - the Windows 95 Help Workshop's LZ77 encoder (hcrtf.exe 4.0x, "Zeck" compression of |TOPIC blocks and
 * |PhrImage), made again exactly from the decoded bytes and a few layout parameters. Our own code: every rule below was
 * found by differential testing of Microsoft's hcrtf.exe 4.03.0002 run as a black box under Wine on crafted projects
 * (arc-winhelp, 12-29; ~/Storage/tmp/gen10/archives_1221/winhelp.md); nothing of it was read or disassembled. The tree is
 * Haruhiko Okumura's LZSS.C algorithm (1989, public domain), written anew.
 *
 * THE STREAM (as MSLZ_HELP in mslz.h): groups of a flag byte (low bit first, set = a match) and eight items; a literal is
 * its byte; a match is a 16-bit little-endian code, distance - 1 in the low 12 bits, length - 3 in the top 4 (3 to 18
 * bytes, 1 to 4,096 back, nothing before the stream's start); the last flag byte's unused bits are zero.
 *
 * THE ENCODER, rule by rule (positions are of the stream's decoded bytes):
 *  1. A binary tree per first byte over the strings starting at every position (LZSS.C), each position inserted when
 *     it is reached (the coding position's insertion is its search). Bytes order as SIGNED chars (0x80 to 0xFF below
 *     0x00): hcrtf's comparison is key[i] - text[p + i] on char.
 *  2. The tree compares 19 bytes; the match length is the first node's with the most equal bytes met on the walk (a
 *     later node only wins with strictly more), at most 18.
 *  3. Twins: the walk stops at the first node equal to the new string over all 19 bytes. If that node has a right child,
 *     the new string replaces that child (takes its place and both its children; the child leaves the tree); if it has
 *     none, the new string is not linked into the tree at all. The older string stays the one found.
 *  4. The window: a string is deleted (LZSS.C's DeleteNode: a node with two children replaced by the rightmost node of
 *     its left subtree) before the position 4,096 after it is inserted: matches reach at most 4,095 back.
 *  5. The first 4,095 positions after the run of held-out bytes that begins a block (S0 below): a match of distance d
 *     is at most d + 1 bytes (its source does not pass the coded position), and in the tree's comparisons a node's byte
 *     more than one position past the inserted one is "unwritten": below every byte and equal to none.
 *  6. Held-out bytes (lit: each |TOPIC record's TOPICLINK head and a topic header's TOPICHEADER, which the compiler wrote
 *     as literals and filled in later): coded as literals, no string starts at one, no match runs through one; in the
 *     tree's comparisons one orders by its value (signed), then by its position, and equals nothing.
 *  7. The end: no match is chosen at a position within 18 bytes of endlim (the 16,384-byte decoded limit of a |TOPIC
 *     block that is not the last, or the end of the stream's data otherwise); a block whose compressed bytes filled up
 *     ends after its last item, and its remaining bytes are zeros (the caller's padding).
 * S0: the first position whose byte and the next are not held out (0 without held-out bytes).
 *
 * Plain C, no global state, any thread; memory: three int arrays of the decoded size. */
#ifndef VG_HCWLZ_H
#define VG_HCWLZ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The stream Help Workshop writes for dec[0, dn) (lit: dn flags, nonzero = held out, or NULL), with no match within 18
 * of endlim (dn or 16384, see rule 7), into out (room: cap). Its length; more than cap when it does not fit (nothing past
 * cap written); SIZE_MAX out of memory. */
size_t hcwlz_encode(const unsigned char *dec, const unsigned char *lit, size_t dn, size_t endlim, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_HCWLZ_H */
