/* dizip.h - INFO-ZIP'S DEFLATE ENCODER, EXACT: a deflate stream made again from its content and a few parameters, bit
 * for bit as Info-ZIP's deflate.c and trees.c make it (zip, and the programs built on the same code by Jean-loup
 * Gailly: the gzip-style deflate with lazy matching, TOO_FAR, and a block cut early when its first 4096, 8192, ...
 * symbols compress well). deflate.h's unit kind 7 (VGU_IZIP). Its record is the parameters and two sizes.
 *
 * THE PARAMETERS are the build's and the run's, as Info-ZIP's sources name them:
 *   level      1..9 (configuration_table; 1..3 deflate_fast, 4..9 the lazy deflate);
 *   hash_bits  13, 14 or 15 (SMALL_MEM, MEDIUM_MEM, the default);
 *   lit_bits   13, 14 or 15: LIT_BUFSIZE = 1 << lit_bits (a block holds at most LIT_BUFSIZE - 1 symbols);
 *   undeterm   1: compiled with DEFL_UNDETERM, the older behaviour: strings are hashed and searched up to the end of
 *              the window whatever the lookahead (nice_match is not cut to the lookahead), so the bytes past the
 *              content's end in the window (stale bytes) can change a match at the very end; 0: zip 2.3 and later;
 *   read16     1: the first read is WSIZE bytes (16-bit builds, MAXSEG_64K), 0: 2 * WSIZE (32-bit builds).
 * The window starts as an image the caller gives (Info-ZIP's window is a static array: zeros for the first file a run
 * compresses, then what the files before left in it) or as zeros.
 *
 * WHERE THEY WERE FOUND: Paradox's DLC zips "made by 2.0" (Europa Universalis IV, Crusader Kings II: 2019 to 2024):
 * their blocks end at 16383 symbols or at a multiple of 4096 (Info-ZIP's ct_tally cut), the parse is level 5's, and the
 * last matches of some members use bytes 32 KiB before the end (the window's stale upper half), as only DEFL_UNDETERM
 * does. Info-ZIP zip 3.0's own source built with -DMEDIUM_MEM -DDEFL_UNDETERM, run at -5, makes every member of
 * them (checked on the zips). See dizip.c.
 *
 * WISE (lazy = 1, level 3, undeterm 1): the Wise Installation System's deflate is this code's lazy deflate() run with
 * level 3's configuration (good 4, lazy 6, nice 32, chain 32) and DEFL_UNDETERM's end: every stream of AMD's
 * amdcpusetup.exe (Dishonored) made again (found by searching the configurations against its 189 streams).
 *
 * MICROSOFT'S MSZIP (ms = 1): the compressor of Microsoft's cabinet tools (FCI in cabinet.dll, cabarc, makecab), which
 * is Gailly's lazy deflate with these differences, every one found by running the Cabinet SDK's cabarc.exe (1997, under
 * Wine) as a black box on probes and comparing its blocks (Microsoft's code was never read): the input is cut into
 * blocks of 32768 bytes, each ending as a final block on a byte boundary, while the window and hash chains go on from
 * block to block; good 32, lazy 32, nice 258 and never cut to the lookahead, chain 4096 (probes with decoy chains and
 * lazy pairs); position 0 can be matched (a match to the first bytes of the input is taken); no match is searched
 * with 3 bytes or fewer left in a block, though the position is still hashed; a match's later positions are all
 * hashed when 3 or more bytes are left in the block after it, and none otherwise; at a block's start the hash is
 * taken afresh. A block made from the block before as warm-up equals the continuous run (the chains reach back at
 * most 32506 bytes). The last match of a block can still differ: it may reach past the block's end, where the
 * compressor compares bytes left in its memory that the cabinet does not hold (see dizip.c and the report).
 * THE BYTES PAST A BLOCK'S END (29 December): they are not the cabinet's. Measured on the 37 blocks of Rise of Legends'
 * DirectX cabinets (BDA, BDANT, BDAXP, DirectX, dxnt) that the stale window does not make: a match reaching past the
 * end compares the byte 0x03 there (every one of them needs exactly 0x03, the rest of a fill of 0x03 explains them all
 * with the run continuous), while the August 2005 SDK's cabinets compare 0x00. ms_past names that byte (0x03 + 1 or
 * 0x00 + 1), or 0 for the old reading of the stale window. A block's warm-up can also be longer than one block
 * (dizip_new_hist with 2, 3, ... blocks of history): the chains depend on the matches of the blocks before, which a
 * one-block warm-up can choose otherwise (DirectX block 669 needs two). Neither is a kept byte: a cabinet's record
 * names the byte and the warm-up. DirectX 7's cabinet (No One Lives Forever, 2000) is a third reading: a folder's
 * short last block compares the block before's bytes at the same offset, as a reused 32 KiB input buffer holds them
 * (DIZIP_PAST_BUFFER; folder 13 of its directx.cab needs exactly the byte 0x32 that its block 0 holds there).
 *
 * STREAMING. The encoder pulls its content in order and gives the stream a piece at a time; it holds Info-ZIP's state
 * (a 64 KiB window, 32 Ki chain links and 2^hash_bits heads, one block's symbols): under 400 KiB. A stream is made
 * from its start only; dizip_save and dizip_restore copy the state between pieces.
 */
#ifndef VG_DIZIP_H
#define VG_DIZIP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIZIP_VERSION 1
#define DIZIP_WINDOW 65536u

typedef struct dizip_params {
    uint32_t level;        /* 1..9 */
    uint32_t hash_bits;    /* 13..15 */
    uint32_t lit_bits;     /* 13..15 */
    uint32_t undeterm;     /* 0 or 1 */
    uint32_t read16;       /* 0 or 1 */
    uint32_t ms;           /* 1: Microsoft's MSZIP compressor (below); level 9, undeterm and read16 0 */
    uint32_t lazy;         /* 1: the lazy deflate() whatever the level (levels 1..3 otherwise use deflate_fast) */
    uint32_t ms_past;      /* (MSZIP, arc-deflatezoo 29 December) what a match at a block's end compares past the block:
                              0: the window's own stale bytes, as before; v + 1: the byte v; DIZIP_PAST_BUFFER: the
                              bytes of the block before at the same offsets (a reused 32 KiB input buffer);
                              (arc-misc5, CAB 13) DIZIP_PAST_HEAP: the bytes 03 10 again and again (below) */
    uint32_t ms_search3;   /* (MSZIP) 1: a match is searched with exactly 3 bytes left in the block (DirectX 7's cabinets);
                              0: only with 4 or more, as cabarc 1997 and the later cabinets */
    /* (arc-oldzip, 29 December) the lazy match configuration, when it is not the level's own row of Info-ZIP's
     * configuration_table: all four 0 (the level's), or all four given. WinZip (6 to 8, and its Self-Extractor) is this
     * code with its own table: "normal" (flags 0) is good 8, lazy 16, nice 258, chain 32; "maximum" (flags 2) is level
     * 9's row (32, 258, 258, 4096); both lazy, DEFL_UNDETERM, 32 KiB hash and literal buffer, the window carried from
     * the file before (see dizip_window_after). Found from American McGee's Alice's pk3s, Quake III's point-release
     * pk3s, Sub Culture's Glide self-extractor and No One Lives Forever's NOLFTools001.exe: every member made again. */
    uint32_t cfg_good, cfg_lazy, cfg_nice, cfg_chain;
    /* (arc-winrarzip, 31 December) THE FAR LAZY RULE of a Windows Info-ZIP build (SWAT 4's SDK zip, made by Info-ZIP zip 2.x
     * for Win32 at -9; Starsiege: Tribes' 2008 members and Savage's 3rd-party.zip, made by 2.0 on FAT, flags 0, at level 6
     * with an 8 KiB literal buffer; all with DEFL_UNDETERM and the window carried from the member before): in the lazy
     * evaluation, the match found at the next position counts one byte shorter when it lies more than lazy_far bytes back
     * and more than lazy_gap bytes farther back than the pending match. So a match one byte longer that is far, and much
     * farther than the pending one, does not displace it (SWAT4_Modding_Overview.doc at 29,837: (3,4) kept against
     * (4,28766)); one two bytes longer does, and so does one byte longer that is near, nearer, or little farther. Found by
     * differential testing against the real streams alone (no program of this maker was run or read): lazy_far 16384 and
     * lazy_gap 1500 make all 1,491 deflated members of SWAT4_SDK.zip, all 1,578 of Savage's python272.zip, all 94 of
     * Tribes' Editor.zip and both of Savage's 3rd-party.zip; the sites bound them to 16271 <= lazy_far < 16412 and
     * 1450 < lazy_gap < 1514 (python272.zip's ccompiler.py keeps (4,30220) against (5,31734), 1,514 farther). Both 0: no
     * such rule. */
    uint32_t lazy_far, lazy_gap;
    /* (arc-zipgame, 31 December) the farthest a match may reach: 0 for Info-ZIP's own MAX_DIST (32768 - 262 = 32506), or a
     * limit above it up to 32768 (the window still slides as Info-ZIP's does). Far Cry's Rebellion level1.pak (2004) is
     * WinZip's "normal" configuration with matches up to 32762 back: its streams are made with 32767 and with 32768 alike
     * (no match of exactly 32768 tells them apart), with 32506 they are not. */
    uint32_t max_dist;
} dizip_params;
#define DIZIP_PAST_BUFFER 257u
/* (arc-misc5, 29 December) DirectX 8.1's MSZIP (RollerCoaster Tycoon 2's dxnt.cab, October 2001): past a block's end its
 * compressor compares the bytes 03 10 (block 541 of that folder needs exactly these two: 0x03 alone, as 2004's reading
 * gives it, takes a nearer match of the same length). Read as a 16-bit little-endian value that is 0x1003, the size field
 * of a Windows heap entry (in 8-byte units: 32,792 bytes, a 32 KiB buffer and its header) that would follow the
 * compressor's 32 KiB input buffer in memory: the bytes past the buffer are the next heap block's header. Only the first
 * two bytes are pinned by any block measured (every later byte, tried as 0x03, 0x00 and 03 10 again, makes every block
 * of RollerCoaster Tycoon 2's, Splinter Cell's and F.E.A.R.'s dxnt.cab and RollerCoaster Tycoon 2's DirectX.cab alike);
 * this reading repeats 03 10 (a heap of such blocks: the next header's previous-size field is 0x1003 too). It makes
 * every block that the 0x03 reading makes on those cabinets, and block 541 besides. */
#define DIZIP_PAST_HEAP 258u

/* 1 when this build makes streams with these parameters */
int dizip_makes(const dizip_params *p);

typedef int (*dizip_pull_fn)(void *ctx, uint8_t *buf, size_t n);
typedef struct dizip dizip;

/* An encoder over content_n bytes; window: DIZIP_WINDOW bytes the window starts as, or NULL for zeros. */
dizip *dizip_new(const dizip_params *p, uint64_t content_n, const uint8_t *window, dizip_pull_fn pull, void *ctx);
/* (MSZIP) an encoder of one block whose history is the block before (hist_n = 32768 bytes, pulled first: made again
 * and not given), or of a first block (hist_n 0). Not MSZIP: hist_n must be 0. */
dizip *dizip_new_hist(const dizip_params *p, uint64_t hist_n, uint64_t content_n, const uint8_t *window, dizip_pull_fn pull, void *ctx);
void dizip_free(dizip *e);
/* 1: a piece (n may be 0 before the end); 0: done; -1: the pull failed or out of memory */
int dizip_more(dizip *e, const uint8_t **out, size_t *n);
uint64_t dizip_out_pos(const dizip *e);
/* The window as the encoder leaves it after the whole stream (what the next file Info-ZIP compresses starts from);
 * valid once dizip_more returned 0. */
const uint8_t *dizip_window(const dizip *e);

/* (arc-oldzip) The window as Info-ZIP's encoder leaves it after a stream of content_n bytes, made WITHOUT compressing:
 * only its reads and slides, which depend on the content's size alone (a read always fills the window to its end; the
 * window slides by WSIZE once the position passes WSIZE + MAX_DIST, which a stream that ends there always does before its
 * end). window_in: the window before (DIZIP_WINDOW bytes), or NULL for zeros; window_out: DIZIP_WINDOW bytes (it may
 * be window_in). Equal to dizip_window after the whole stream for every parameter but ms (refused: -1); 0 on success,
 * -1 when the pull fails. */
int dizip_window_after(const dizip_params *p, const uint8_t *window_in, uint64_t content_n, dizip_pull_fn pull, void *ctx,
                       uint8_t *window_out);
/* The same as bytes come (a container's writer can feed it while it writes a stream's content): the window img
 * (DIZIP_WINDOW bytes, the window before), dizip_wpush with every byte of the stream in order, then dizip_wend. The same
 * for a 16-bit first read or not. */
typedef struct dizip_wstate { uint32_t d; } dizip_wstate;
void dizip_wpush(uint8_t *img, dizip_wstate *s, const uint8_t *b, size_t n);
void dizip_wend(uint8_t *img, dizip_wstate *s);

typedef struct dizip_snap dizip_snap;
dizip_snap *dizip_save(const dizip *e);
void dizip_snap_free(dizip_snap *s);
uint64_t dizip_snap_out_pos(const dizip_snap *s);
uint64_t dizip_snap_pull_from(const dizip_snap *s);
dizip *dizip_restore(const dizip_snap *s, dizip_pull_fn pull, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* VG_DIZIP_H */
