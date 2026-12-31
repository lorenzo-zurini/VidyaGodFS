/* zold.c - zlib 1.0's deflate decisions, for the zlib family's OLD-ZLIB engine (zfamily.h).
 *
 * Old InstallShield volumes (GTA III, Vice City, San Andreas, Worms 4) hold deflate streams that today's zlib does not make
 * again. Their tokens are zlib's, but two of zlib's decisions were different then:
 *   - BLOCK TRUNCATION. zlib 1.0.x and 1.1.x ended a block early: every 4096 symbols, at levels 3 to 9, when fewer than
 *     half of the block's symbols are matches and an upper bound of its compressed size is under half its input (zlib's
 *     trees.c, _tr_tally). zlib 1.2 kept this only under TRUNCATE_BLOCK and later dropped it.
 *   - THE END OF THE INPUT. zlib 1.0 did not cap longest_match's nice_match to the input left, so near the end it searched
 *     on past a match that already reached the end, comparing the window's bytes after the input (zeros: zlib's own
 *     allocation), and could choose another distance. A handle made with cap = 1 caps it as later zlibs do (the old
 *     InstallShield volumes need both: Worms 4 has last chunks of files that only the capped search makes, perhaps
 *     because its compressor's window held the previous chunk's bytes after a short one rather than zeros).
 * Everything else here is zlib 1.4's deflate, unchanged: the version the family's modern engine runs (the system zlib),
 * so the old engine differs from it at exactly those two places. This was checked against the data, not against zlib
 * 1.0's source (none was at hand): on GTA III's volumes these two changes make every chunk today's zlib misses (3424 of
 * 3424) and all but one of the others; with and without the cap they make all of Vice City's misses and all but 16 of
 * Worms 4's (each of those a file's last chunk that differs in its last bytes).
 *
 * ENGINE 3 (arc-deflatezoo, 29 December): two more marked changes, each off unless vgzold_new_ex asks for it. vg_notrunc
 * leaves the block truncation out (zlib 1.2 and later), and vg_nil1 makes the string at window index 0 matchable: zlib
 * keeps 0 in its hash heads and chains for "no string" (NIL), so the first string of a stream can never be matched;
 * Microsoft's deflate can match it. With vg_nil1 the heads and chains hold a position plus one (0 still "none"), and the
 * places that read them (deflate_fast, deflate_slow, longest_match's chain and its limit) take the one off. The window
 * slide needs no change: a stored value v becomes v - w_size, or 0 when the position slides out (v <= w_size). It was
 * found on Excel's workbooks (below, zfamily.h): every member is zlib's level 1 at memLevel 9 except where the content
 * starts with a run, which Excel matches at its second byte with distance 1 (zlib: a literal, then distance 1 from the
 * third). Nothing else of Microsoft's deflate was read or run; the change is the same one found in Microsoft's MSZIP
 * compressor (dizip.c's ms mode, from the Cabinet SDK's cabarc.exe run as a black box).
 *
 * ENGINE 4 (arc-smallclosed2, 29 December): one more marked change, off unless vgzold_new_ex2 asks for it. vg_noinsert
 * never carries the strings a deflate() call could not insert at the end of its input (its last two positions, short of
 * a 3-byte hash) into the next call: zlib 1.2.5.1 added s->insert for that; zlib 1.1 and earlier simply never inserted
 * them. It matters where the input comes in pieces (Jazz Jackrabbit 2 deflated 16 KiB at a time, each piece ended by a
 * Z_SYNC_FLUSH): zlib 1.1.3 and 1.1.4, built and run as oracles, make Jazz Jackrabbit 2's streams, and this engine (the
 * cap, the truncation, vg_noinsert) makes them the same.
 *
 * ENGINE 5 (arc-zipmakers2, 30 December): one more marked change, off unless vgzold_new_ex3 asks for it. vg_trunc8k tries
 * the block truncation every 8192 symbols (the test `(last_lit & 0x1fff) == 0` of zlib 1.1.1 to 1.2.x's _tr_tally under
 * TRUNCATE_BLOCK) instead of zlib 1.0's every 4096. A plain zlib 1.1 build never truncates (deflate.h's inline tally
 * skips the test), but a build with TRUNCATE_BLOCK and the tally as a function does, and so do the zlib ports that keep
 * _tr_tally whole (JCraft's jzlib and the .NET ports made from it). Found on a Jazz Jackrabbit 2 tileset made by a
 * community tool (FreeDesertPlatformer.j2t): its images stream has blocks of 8192 and 16383 symbols, and zlib 1.1.4 built
 * with TRUNCATE_BLOCK and the function tally (deflate.h's inline macros turned off), run as an oracle, makes it bit for
 * bit at level 9, memLevel 8; this engine (the cap, vg_noinsert, vg_trunc8k) makes it the same.
 *
 * The code is zlib's, under the zlib licence (zold/LICENSE: Jean-loup Gailly and Mark Adler). The files in zold/ are
 * ALTERED copies of zlib 1.4's deflate.c, trees.c, zutil.c (as .inc, so the build does not compile them alone) and their
 * headers; each altered file says so at its top, and every change is marked "VidyaGod:". They are compiled here, in one
 * translation unit, with every external name renamed (vgzold_...), so they never meet the system zlib the rest of the
 * plugins link; adler32 is the system zlib's (deflate.c calls it for the zlib wrapper, which raw streams never use).
 */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wimplicit-fallthrough"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#endif

#define NO_GZIP
#define deflateInit_ vgzold_deflateInit_
#define deflateInit2_ vgzold_deflateInit2_
#define deflateSetDictionary vgzold_deflateSetDictionary
#define deflateGetDictionary vgzold_deflateGetDictionary
#define deflateResetKeep vgzold_deflateResetKeep
#define deflateReset vgzold_deflateReset
#define deflateSetHeader vgzold_deflateSetHeader
#define deflatePending vgzold_deflatePending
#define deflateUsed vgzold_deflateUsed
#define deflatePrime vgzold_deflatePrime
#define deflateParams vgzold_deflateParams
#define deflateTune vgzold_deflateTune
#define deflateBound vgzold_deflateBound
#define deflateBound_z vgzold_deflateBound_z
#define deflate vgzold_zdeflate
#define deflateEnd vgzold_deflateEnd
#define deflateCopy vgzold_deflateCopy
#define deflate_copyright vgzold_deflate_copyright
#define _tr_init vgzold_tr_init
#define _tr_stored_block vgzold_tr_stored_block
#define _tr_flush_bits vgzold_tr_flush_bits
#define _tr_align vgzold_tr_align
#define _tr_flush_block vgzold_tr_flush_block
#define _tr_tally vgzold_tr_tally
#define _dist_code vgzold_dist_code
#define _length_code vgzold_length_code
#define zlibVersion vgzold_zlibVersion
#define zlibCompileFlags vgzold_zlibCompileFlags
#define zError vgzold_zError
#define z_errmsg vgzold_z_errmsg
#define zcalloc vgzold_zcalloc
#define zcfree vgzold_zcfree

#include "zold/zutil.inc"
#include "zold/trees.inc"
#include "zold/deflate.inc"

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#include "zold.h"

#include <stdint.h>

struct vgzold { z_stream z; };

vgzold *vgzold_new(int level, int wbits, int memlevel, int strategy, int cap)
{
    return vgzold_new_ex(level, wbits, memlevel, strategy, cap, 0, 0);
}

vgzold *vgzold_new_ex(int level, int wbits, int memlevel, int strategy, int cap, int nil1, int notrunc)
{
    return vgzold_new_ex2(level, wbits, memlevel, strategy, cap, nil1, notrunc, 0);
}

vgzold *vgzold_new_ex2(int level, int wbits, int memlevel, int strategy, int cap, int nil1, int notrunc, int noinsert)
{
    return vgzold_new_ex3(level, wbits, memlevel, strategy, cap, nil1, notrunc, noinsert, 0);
}

vgzold *vgzold_new_ex3(int level, int wbits, int memlevel, int strategy, int cap, int nil1, int notrunc, int noinsert,
                       int trunc8k)
{
    vgzold *h = calloc(1, sizeof *h);
    if (!h) return NULL;
    if (deflateInit2(&h->z, level, Z_DEFLATED, -wbits, memlevel, strategy) != Z_OK) { free(h); return NULL; }
    ((deflate_state *)h->z.state)->vg_cap = cap ? 1 : 0;
    ((deflate_state *)h->z.state)->vg_nil1 = nil1 ? 1 : 0;
    ((deflate_state *)h->z.state)->vg_notrunc = notrunc ? 1 : 0;
    ((deflate_state *)h->z.state)->vg_noinsert = noinsert ? 1 : 0;
    ((deflate_state *)h->z.state)->vg_trunc8k = trunc8k ? 1 : 0;
    return h;
}

vgzold *vgzold_new_far(int level, int wbits, int memlevel, int cap, int notrunc, unsigned farlazy)
{
    vgzold *h = vgzold_new_ex3(level, wbits, memlevel, 0, cap, 0, notrunc, 0, 0);
    if (!h) return NULL;
    ((deflate_state *)h->z.state)->vg_farlazy = farlazy;
    return h;
}

vgzold *vgzold_new_hash(int level, int wbits, int memlevel, int strategy, int cap, int nil1, int notrunc, int hash_bits, int good)
{
    if (hash_bits < 8 || hash_bits > memlevel + 7 || good < 0 || good > 258) return NULL;
    vgzold *h = vgzold_new_ex(level, wbits, memlevel, strategy, cap, nil1, notrunc);
    if (!h) return NULL;
    deflate_state *s = (deflate_state *)h->z.state;
    /* (the head table was made and cleared for memLevel + 7 bits: a smaller hash uses its first entries) */
    s->hash_bits = (uInt)hash_bits;
    s->hash_size = 1u << s->hash_bits;
    s->hash_mask = s->hash_size - 1;
    s->hash_shift = (s->hash_bits + MIN_MATCH - 1) / MIN_MATCH;
    s->good_match = (uInt)good;
    return h;
}

int vgzold_dict(vgzold *h, const unsigned char *dict, unsigned n) { return deflateSetDictionary(&h->z, dict, n); }

int vgzold_deflate(vgzold *h, const unsigned char **in, unsigned *in_n, unsigned char **out, unsigned *out_n, int flush)
{
    h->z.next_in = (Bytef *)(uintptr_t)*in;
    h->z.avail_in = *in_n;
    h->z.next_out = *out;
    h->z.avail_out = *out_n;
    int rc = deflate(&h->z, flush);
    *in = h->z.next_in;
    *in_n = h->z.avail_in;
    *out = h->z.next_out;
    *out_n = h->z.avail_out;
    return rc;
}

vgzold *vgzold_copy(vgzold *h)
{
    vgzold *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    if (deflateCopy(&c->z, &h->z) != Z_OK) { free(c); return NULL; }
    return c;
}

void vgzold_free(vgzold *h)
{
    if (!h) return;
    deflateEnd(&h->z);
    free(h);
}
