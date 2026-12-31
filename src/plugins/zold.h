/* zold.h - zlib 1.0's deflate decisions (zold.c), for the zlib family's OLD-ZLIB engine (zfamily.h).
 *
 * A small handle over a private, altered copy of zlib's deflate: the calls the family makes, nothing else. Its codes and
 * flush values are zlib's (Z_OK, Z_STREAM_END, Z_BUF_ERROR, Z_NO_FLUSH, Z_SYNC_FLUSH, Z_FULL_FLUSH, Z_FINISH). */
#ifndef VG_ZOLD_H
#define VG_ZOLD_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vgzold vgzold;

/* deflateInit2 with a raw stream of 2^wbits bytes of window; NULL when out of memory or the parameters are not zlib's.
 * cap: 1 caps the match search at the input's end as zlib 1.1 and later do, 0 does not (zlib 1.0). */
vgzold *vgzold_new(int level, int wbits, int memlevel, int strategy, int cap);
/* (arc-deflatezoo) the same with the two decisions of the family's engine 3 (zfamily.h): nil1 makes the string at window
 * index 0 matchable (Microsoft's deflate), notrunc leaves out zlib 1.0's block truncation (zlib 1.2 and later). With
 * cap 1, nil1 0 and notrunc 1 it is zlib 1.4's deflate, unchanged. */
vgzold *vgzold_new_ex(int level, int wbits, int memlevel, int strategy, int cap, int nil1, int notrunc);
/* (arc-smallclosed2) the same with engine 4's decision: noinsert never carries the strings left uninserted at the end of
 * a call's input into the next call (zlib 1.1 and earlier). With cap 1, nil1 0, notrunc 0 and noinsert 1 it is zlib 1.1's
 * deflate as Jazz Jackrabbit 2's streams show it. */
vgzold *vgzold_new_ex2(int level, int wbits, int memlevel, int strategy, int cap, int nil1, int notrunc, int noinsert);
/* (arc-zipmakers2) vgzold_new_ex2 with the block truncation tried every 8192 symbols when trunc8k (zold.c's engine 5) */
vgzold *vgzold_new_ex3(int level, int wbits, int memlevel, int strategy, int cap, int nil1, int notrunc, int noinsert,
                       int trunc8k);
/* (arc-zipgame) the default strategy with vg_farlazy (zold/deflate.h): a pending match is kept when the next one is one
 * byte longer, more than 16384 back and at least farlazy farther back (0: off); no NIL change, no carried-insert change,
 * the block truncation every 4096 symbols unless notrunc. Not a family engine: deflate.h's unit kind 12 names it. */
vgzold *vgzold_new_far(int level, int wbits, int memlevel, int cap, int notrunc, unsigned farlazy);
/* (arc-vise) the same with gzip's hash of 2^hash_bits entries (hash_bits at most memlevel + 7) in place of zlib's
 * memlevel + 7, and good_match (the length past which the chain is cut to a quarter) set to good: MindVision VISE's
 * deflate is level 9, memlevel 9's 32 KiB symbol buffer, a 15-bit hash and good 258 (vised.h). NULL as vgzold_new. */
vgzold *vgzold_new_hash(int level, int wbits, int memlevel, int strategy, int cap, int nil1, int notrunc, int hash_bits, int good);
/* deflateSetDictionary */
int vgzold_dict(vgzold *z, const unsigned char *dict, unsigned n);
/* one deflate() call: consumes from *in (*in_n left after), writes to out (*out_n: room before, left after) */
int vgzold_deflate(vgzold *z, const unsigned char **in, unsigned *in_n, unsigned char **out, unsigned *out_n, int flush);
/* deflateCopy: a second handle in the same state, or NULL */
vgzold *vgzold_copy(vgzold *z);
void vgzold_free(vgzold *z);

#ifdef __cplusplus
}
#endif

#endif /* VG_ZOLD_H */
