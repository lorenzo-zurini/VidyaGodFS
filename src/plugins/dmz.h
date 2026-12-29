/* dmz.h - MINIZ'S DEFLATE ENCODER (tdefl), EXACT: a raw deflate stream made again from its content and its compression
 * flags, bit for bit as miniz's tdefl makes it (mz_zip_writer_add_mem, mz_deflate, tdefl_compress_mem_to_heap and the
 * other miniz entry points all run tdefl with tdefl_create_comp_flags_from_zip_params' flags). deflate.h's unit kind 9
 * (VGU_MINIZ). Its record is the flags and two sizes: no tokens, no corrections.
 *
 * WHO MAKES SUCH STREAMS. Ship of Harkinian's ports write their asset archives (.o2r: Super Mario 64's Ghostship, Mario
 * Kart 64's SpaghettiKart, Star Fox 64's Starship, Ocarina of Time's Ship of Harkinian) with Torch, whose ZWrapper calls
 * mz_zip_writer_add_mem(..., MZ_BEST_COMPRESSION) of miniz 1.15 (the copy in Torch's lib/miniz/zip_file.hpp): level 9,
 * 768 probes, lazy parsing. ZDoom's zipdir (GZDoom, Raze, UZDoom: their .pk3 and the like, "maximum" members) also writes
 * level 9 streams that are miniz's (GZDoom links miniz in place of zlib); zipdir itself is GPL and was never read: its
 * streams were compared to this encoder's, member for member.
 *
 * WHICH MINIZ. Adapted from miniz 3.1.2's miniz_tdef.c (MIT licence, notice in dmz.c), with the paths an x86-64 build
 * with unaligned loads takes (the unaligned match finder, the level 1 fast path, the 64-bit block writer), its unaligned
 * loads written as explicit little-endian byte reads so the same streams are made on any host. The match finder and the
 * block writer make the same streams as the aligned code; the level 1 FAST PATH does not: miniz 1.x on x86 (Torch's
 * 1.15: MINIZ_USE_UNALIGNED_LOADS_AND_STORES 1) takes it at level 1, miniz 3.x by default does not (its x86 default is
 * 0), so it is a flag of its own here, DMZ_FAST. miniz 1.15 and 3.1.2 make the same streams otherwise: checked on every
 * member of the real archives and on test_dmz's synthetic inputs at every level and strategy against both, built as
 * oracles.
 *
 * FLAGS. Only raw deflate: the low 12 bits are the probes (0..4095), with TDEFL_GREEDY_PARSING_FLAG (0x4000),
 * TDEFL_RLE_MATCHES (0x10000), TDEFL_FILTER_MATCHES (0x20000), TDEFL_FORCE_ALL_STATIC_BLOCKS (0x40000) and
 * TDEFL_FORCE_ALL_RAW_BLOCKS (0x80000), and our DMZ_FAST (0x100000); a zlib header, the Adler-32 and the
 * nondeterministic parsing are refused.
 * dmz_level_flags gives a zlib level's flags (0..10) under a strategy as miniz's tdefl_create_comp_flags_from_zip_params
 * does with negative window bits.
 *
 * STREAMING. The encoder pulls its content in order (64 KiB at a time; tdefl's output does not depend on how its input is
 * cut: its lookahead waits for 258 bytes, 4096 at level 1, before it parses) and gives its stream out a piece at a time.
 * It holds tdefl's own state (about 320 KiB whatever the stream's size). A stream is made from its start only (the hash
 * chains are its whole history), so there is no restart point inside a stream; dmz_save and dmz_restore copy the
 * encoder's state between two pieces so a cursor can keep a few in memory (never in a record).
 *
 * VERSIONS. What a set of flags means is DMZ_VERSION: a change to any rule is a new version beside the old one.
 */
#ifndef VG_DMZ_H
#define VG_DMZ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DMZ_VERSION 1

#define DMZ_GREEDY 0x04000u
#define DMZ_RLE 0x10000u
#define DMZ_FILTER 0x20000u
#define DMZ_STATIC 0x40000u
#define DMZ_RAW 0x80000u
#define DMZ_FAST 0x100000u   /* (ours, not miniz's) the build has unaligned loads: level 1 runs tdefl_compress_fast */
#define DMZ_FLAGS_MASK (0xFFFu | DMZ_GREEDY | DMZ_RLE | DMZ_FILTER | DMZ_STATIC | DMZ_RAW | DMZ_FAST)

/* miniz's strategies (MZ_DEFAULT_STRATEGY ... MZ_FIXED) */
enum { DMZ_DEFAULT = 0, DMZ_FILTERED = 1, DMZ_HUFFMAN_ONLY = 2, DMZ_RLE_STRATEGY = 3, DMZ_FIXED = 4 };

/* 1 when this build makes streams with these flags, else 0 */
int dmz_makes(uint32_t flags);
/* the flags miniz gives a level (0..10; below 0: the default, 6) under a strategy, for raw deflate */
uint32_t dmz_level_flags(int level, int strategy);

/* Pulls the next n content bytes into buf (all of them: the encoder never asks past the content's size). 0, or -1. */
typedef int (*dmz_pull_fn)(void *ctx, uint8_t *buf, size_t n);

typedef struct dmz dmz;

/* An encoder with `flags` over content_n bytes. NULL: out of memory or flags not made. */
dmz *dmz_new(uint32_t flags, uint64_t content_n, dmz_pull_fn pull, void *ctx);
void dmz_free(dmz *e);
/* The next piece of the stream: *out and *n (valid until the next call). 1: a piece (n may be 0 before the end);
 * 0: the stream is done (n = 0); -1: the pull failed or out of memory. */
int dmz_more(dmz *e, const uint8_t **out, size_t *n);
/* The stream's bytes given so far. */
uint64_t dmz_out_pos(const dmz *e);

/* A copy of the encoder's state between two pieces (malloc'd, about 320 KiB), and an encoder made from one: it pulls
 * again from content offset dmz_snap_pull_from(s), so the caller points its pull there first. */
typedef struct dmz_snap dmz_snap;
dmz_snap *dmz_save(const dmz *e);
void dmz_snap_free(dmz_snap *s);
uint64_t dmz_snap_out_pos(const dmz_snap *s);
uint64_t dmz_snap_pull_from(const dmz_snap *s);
dmz *dmz_restore(const dmz_snap *s, dmz_pull_fn pull, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* VG_DMZ_H */
