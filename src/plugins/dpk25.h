/* dpk25.h - the deflate of PKZIP 2.50 for Win32 (PKWARE, 1999), normal compression, as an exact encoder: deflate.h's
 * unit kind 15 (arc-zipgame, ZIP 14, 31 December).
 *
 * What made the streams. EA's webhelp.jar (RoboHelp's WebHelp applet, the same 92 class files in Need for Speed
 * Underground 2 and Most Wanted, SimCity 4, FIFA 2005, FIFA 12, Battlefield 2 and 2142) and System Shock 2's crfs say
 * "made by 2.5 on FAT", flags 0, external attributes 0x20, with a 32-byte NTFS extra in the local headers only: the
 * fingerprint of PKZIP25.EXE's own output, and PKZIP25.EXE (archive.org's pkzip-2.50, run under Wine as a black box:
 * `PKZIP25 -add`) makes all 92 of webhelp.jar's streams bit for bit from the members. Every rule below was found from
 * the program's OUTPUT only: files written, the program run, its streams read back (arc-pkzip on 29 December; arc-zipgame
 * on 31 December, three shifts; the probe scripts are kept in ~/.fastwork/simtest/arc-zipgame/scripts and probes). The
 * program's code was never opened or disassembled.
 *
 * The parse (one block):
 *   - Classification. A file is BINARY when the weighted count of its bytes in a window reaches 256 (weights measured byte
 *     by byte: dpk25.c's table), else TEXT; the window is the first 2,048 bytes (or the whole file) under 12,288 bytes,
 *     else bytes 10,240 to 12,288. Binary: 3-byte matches up to 16,384 back, lazy evaluation for pending matches of up to
 *     12 bytes, a lazy penalty of 512. Text: 3-byte matches up to 512 back (256 from 16,384 bytes), up to 14, 2,048.
 *   - The lazy rule: the match found at p+1 replaces the one pending at p when it is 2 or more longer, or 1 longer and
 *     reaching less than the penalty farther back.
 *   - Hash: ((c0 << 10) + (c1 << 5) + c2) & 0x3FFF over every position; chains newest first; matches up to 32,768 back,
 *     258 long; the longest kept with its nearest distance; a budget of 40.
 *   - The search at p (best starts at 2): walk p's chain. A candidate costs one when the hash of its trigram at
 *     k = best - 2 equals p's there (or while p's bytes best-3 .. best are one repeated byte); when one fails, the head of
 *     p's bucket at k (read at the last improvement, moved on when visited) is taken as a candidate (head - k): if it lies
 *     older than the failing one, the walk JUMPS there and follows that bucket's chain; else the failing one costs one.
 *     After a jump, an improvement to best sets k = best - 3 and the jump target to the next entry of that bucket after the
 *     improving candidate's own (its chain at k), and the same rule goes on.
 *   - The lazy search at p+1 (a match of b0 pending at p) has its own budget of 40 and starts with best = b0 - 1. Until
 *     its first jump it is the rule above; a jump whose target is a hash collision (its bytes differ from p's) is taken
 *     one offset lower instead when the head there is older and is not p's own bucket, and the walk then goes on by the
 *     jumped rule above. After an ordinary first jump, the check offset is b0 - 2 for good (its head moved on when
 *     visited); an improvement switches the walk to the improving candidate's chain at best - 3; a failing candidate jumps
 *     to that head when it is older, else it is free.
 * The block: zlib's heap (on equal children the right one, a node sinking past an equal child), lengths given in the
 * order the leaves left the heap, longest first, zlib's count fix-up on overflow; HLIT, HDIST and HCLEN trimmed as
 * zlib's; code lengths run-length coded as zlib's send_tree, except that a zero run stops at 137 and a repeat right after
 * a run cut at its maximum needs 4; a block without matches sends one distance code of length 1. The fixed codes are used
 * for an input under 300 bytes and never for a longer one, whatever the sizes (probes of 284 to 315 bytes, 19 to 314
 * tokens).
 *
 * Not made (the encoder refuses): a stream of more than one block (the parameters change from block to block by a rule
 * not found yet), PKZIP's stored blocks, and its fast and maximum settings.
 */
#ifndef VG_DPK25_H
#define VG_DPK25_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VGPK25_VERSION 1u

typedef struct vgpk25_params {
    uint32_t setting;      /* 0: normal compression (the only one made) */
} vgpk25_params;

/* 1 when this build makes streams with p, else 0 */
int vgpk25_valid(const vgpk25_params *p);

/* The whole raw deflate stream PKZIP 2.50 makes from in[0..n): 1 with *out (malloc'd) and *outn; 0 when the stream is
 * one this encoder does not make (more than one block, or an empty input), with the reason in err; -1 out of memory. */
int vgpk25_encode(const vgpk25_params *p, const uint8_t *in, size_t n, uint8_t **out, size_t *outn, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif
