/* libFLAC 1.5.0's encoder, one frame at a time (the FLAC family, ISA 10): frame k of a stream made from its own block of
 * samples alone. At the levels without loose mid-side (0 2 3 5 6 7 8) a FLAC frame depends only on its block, the
 * stream's settings and its number, so any frame is made without the ones before it. */
#ifndef VGFS_FLACSTEP_H
#define VGFS_FLACSTEP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FlacStepCfg {
    unsigned level;              /* 0..8, as `flac -N` (1 and 4, loose mid-side, are refused) */
    unsigned blocksize;          /* the stream's block size (16..65535) */
    int min_po, max_po;          /* residual partition orders (-r min,max); -1: the level's */
    unsigned channels, bps, rate;/* 1..8, 4..32, 1..655350 */
} FlacStepCfg;

/* 1 when libFLAC takes these settings (and frames are independent under them), else 0 */
int FlacStepValid(const FlacStepCfg *c);
/* 1 when this machine makes the reference frames (its libm, flacmath.h, runs FMA instructions), else 0: FlacStepFrame
 * refuses every frame on a machine without */
int FlacStepMachine(void);

/* (tests) the whole stream's frames as one libFLAC encoder makes them, every block in turn: n samples per channel. 0
 * done (*out, *outn: the frames, after the metadata), -1 refused */
int FlacStepStream(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint8_t **out, size_t *outn);

/* Frame k: its n samples per channel, interleaved (n = the block size, or fewer for the stream's last frame). Its bytes
 * go to *out (malloc'd, the caller frees), *outn their count. 0 done, -1 refused (settings, n, memory). */
int FlacStepFrame(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint32_t k, uint8_t **out, size_t *outn);

#ifdef __cplusplus
}
#endif

#endif
