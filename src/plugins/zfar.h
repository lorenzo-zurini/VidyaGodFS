/* zfar.h - the deflate of Far Cry's level1.pak packer (Crytek, 2004), as an exact encoder: deflate.h's unit kind 12
 * (arc-zipgame, 31 December).
 *
 * What made the streams. Far Cry ships one level1.pak per level beside its level.pak and levellm.pak; three of them
 * (Levels/Carrier, Cooler and Training; made by 2.0 on FAT, flags 2, internal attribute 1, external attributes 0x81800020)
 * hold streams no other encoder of ours makes. They are zlib 1.0's deflate (the block truncation test every 4096
 * symbols; zold.c's engines 1 and 2) at level 9 and memLevel 9 (blocks of 4096, 8192 ... and up to 32767 symbols), with
 * ONE change to the lazy evaluation, found from the streams alone (no program was run or read):
 *   a match pending at strstart - 1 is KEPT when the match found at strstart is exactly one byte longer, reaches more than
 *   16384 bytes back, and reaches at least FARLAZY bytes farther back than the pending one.
 * zlib would take the longer match; this packer judges a one-byte gain not worth a far distance. Measured on the 52,527
 * tokens of Carrier's six members and then on Cooler's and Training's (1,430 such decisions): with d1 and d2 the two
 * distances, every case with d2 at most 16384 takes the longer match (as zlib does), and with d2 above 16384 the pending
 * match is kept exactly when d2 - d1 >= FARLAZY, for FARLAZY anywhere from 1430 to 1509 (the closest cases: kept at
 * 1509, d1 16034 and d2 17543; replaced at 1429, d1 16767 and d2 18196). A ratio d2 / d1 does not separate the cases.
 * Neither the nice-length cap nor its absence changes any of their streams (the record keeps which was tried); memLevel 8
 * and the truncation left out each break some.
 *
 * zold.c (zlib's own deflate, the family's private copy) carries the rule as a marked change (vg_farlazy); this module
 * runs it as a streaming encoder whose state can be copied, so a cursor keeps copies every so many output bytes as the
 * other exact encoders do. There is no restart point inside a stream: a stream is made from its start (or a copy).
 */
#ifndef VG_ZFAR_H
#define VG_ZFAR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VGZFAR_VERSION 1u

typedef struct vgzfar_params {
    uint32_t level;        /* 1..9 (Far Cry: 9) */
    uint32_t wbits;        /* 9..15 (15) */
    uint32_t memlevel;     /* 1..9 (9) */
    uint32_t cap;          /* 0: zlib 1.0's nice length, not cut to the input left; 1: cut (zlib 1.1 and later) */
    uint32_t notrunc;      /* 0: zlib 1.0's block truncation every 4096 symbols; 1: none */
    uint32_t farlazy;      /* the distance gap above which a one-byte longer far match does not replace a pending one
                              (1500); 1..32768 */
} vgzfar_params;

/* 1 when this build makes streams with p, else 0 */
int vgzfar_valid(const vgzfar_params *p);

typedef int (*vgzfar_pull_fn)(void *ctx, uint8_t *buf, size_t n);
typedef struct vgzfar_enc vgzfar_enc;

/* An encoder of a raw stream of content_n bytes pulled in order (the pull must give exactly n bytes). NULL: out of memory
 * or parameters this build does not make. Content goes in 64 KiB pieces, Z_FINISH with the last (zlib's output does not
 * depend on how its input is cut; checked on the real members with pieces of 4096 to 65536 bytes and whole). */
vgzfar_enc *vgzfar_enc_new(const vgzfar_params *p, uint64_t content_n, vgzfar_pull_fn pull, void *ctx);
void vgzfar_enc_free(vgzfar_enc *e);
/* 1: a piece of the stream in *out, *n (n may be 0; valid until the next call); 0: done; -1: the pull failed or out of
 * memory */
int vgzfar_enc_more(vgzfar_enc *e, const uint8_t **out, size_t *n);

/* A copy of the encoder's state between two pieces (NULL when it cannot be taken there: out of memory, or input taken and
 * not yet deflated), its output position, where its pull goes on from, and an encoder made from it. */
typedef struct vgzfar_snap vgzfar_snap;
vgzfar_snap *vgzfar_save(const vgzfar_enc *e);
void vgzfar_snap_free(vgzfar_snap *s);
uint64_t vgzfar_snap_out_pos(const vgzfar_snap *s);
uint64_t vgzfar_snap_pull_from(const vgzfar_snap *s);
vgzfar_enc *vgzfar_restore(const vgzfar_snap *s, vgzfar_pull_fn pull, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* VG_ZFAR_H */
