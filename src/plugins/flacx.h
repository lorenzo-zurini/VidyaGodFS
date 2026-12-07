/* flacx.h - FLAC for the plugins and the coding engine: frames decoded, and frames made again exactly as libFLAC 1.5.0's
 * encoder made them (the FLAC family of the coding algebra, ISA 10). Adapted from libFLAC 1.5.0 (Xiph.Org, BSD; the
 * notice is kept in flacxenc.c and flacxdec.c) and from Arm's optimized-routines (MIT; flacxmath.c).
 *
 * DECODING (flacxdec.c). A FRAME is a header (sync 0xFFF8 or 0xFFF9, block size, sample rate, channel assignment, bits
 * per sample, the frame or sample number in UTF-8, the block size and rate when coded at the end, a CRC-8 of the header),
 * one subframe per channel (CONSTANT, VERBATIM, FIXED order 0-4 or LPC order 1-32, each with optional wasted bits and a
 * partitioned Rice residual), zero bits to a byte and a CRC-16 of the frame. Left/side, right/side and mid/side stereo
 * are undone. Every well-formed frame decodes to the samples the format defines; anything else is refused.
 *
 * ENCODING (flacxenc.c). libFLAC 1.5.0's choices at `flac -0 -2 -3 -5 -6 -7 -8` (with -r min,max, any block size, 1-8
 * channels, 4-32 bits), one frame at a time: at these levels a frame depends only on its block, the stream's settings
 * and its number (levels 1 and 4, loose mid-side, look at the frames before, and are refused). The frames are those of
 * the reference build that made the library's FLACs: Arch Linux's flac 1.5.0 (x86-64, its AVX2 and FMA paths), whose
 * every decision is reproduced here in portable C:
 *   - its float sums in the same order (no -ffast-math, no contraction: the build compiles these files with
 *     -ffp-contract=off), with the reassociations its compiler made written out (lpc[j] * (1 + r), the constants
 *     1/ln 2 and 0.5/ln 2);
 *   - glibc's FMA builds of cosf and log (flacxmath.c: optimized-routines with every fused multiply-add written as
 *     fma(), so any C library's correctly rounded fma gives the same bits on any machine);
 *   - the integer shortcuts of its x86 intrinsic paths (the fixed predictor's guess over four lanes of the block, the
 *     lanes' sums wrapping as theirs do).
 * FlacStepMachine() checks a pinned stream once per process; a build that does not make it makes no frame at all. */
#ifndef VG_FLACX_H
#define VG_FLACX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- encoding: the FLAC family ------------------------------------------------------------------------------------ */

typedef struct FlacStepCfg {
    unsigned level;              /* 0..8, as `flac -N` (1 and 4, loose mid-side, are refused) */
    unsigned blocksize;          /* the stream's block size (16..65535) */
    int min_po, max_po;          /* residual partition orders (-r min,max); -1: the level's */
    unsigned channels, bps, rate;/* 1..8, 4..32, 1..655350 */
} FlacStepCfg;

/* 1 when the settings are taken (and frames are independent under them), else 0 */
int FlacStepValid(const FlacStepCfg *c);
/* 1 when this build makes the reference frames (a pinned 25-frame stream at level 8, checked once a process), else 0:
 * FlacStepFrame refuses every frame where it does not */
int FlacStepMachine(void);

/* (tests) the whole stream's frames, every block in turn: n samples per channel. 0 done (*out, *outn: the frames,
 * without the stream's metadata), -1 refused */
int FlacStepStream(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint8_t **out, size_t *outn);

/* Frame k: its n samples per channel, interleaved (n = the block size, or fewer for the stream's last frame). Its bytes
 * go to *out (malloc'd, the caller frees), *outn their count. 0 done, -1 refused (settings, n, a sample out of range,
 * memory). */
int FlacStepFrame(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint32_t k, uint8_t **out, size_t *outn);

/* ---- decoding ------------------------------------------------------------------------------------------------------ */

typedef struct FlacxFrame {
    unsigned blocksize, rate, channels, bps;
    unsigned assignment;         /* 0 independent, 1 left/side, 2 right/side, 3 mid/side */
    int variable;                /* 1: the header holds a sample number (variable block size), 0: a frame number */
    uint64_t number;             /* the frame number, or the first sample's number */
    size_t bytes;                /* the frame's size, its CRC-16 included */
} FlacxFrame;

/* The frame at in[0, n): si_bps and si_rate are the stream's (STREAMINFO), for a header that refers to them (0: none).
 * Its samples go to pcm (interleaved, cap samples in all, room for blocksize x channels), the frame's description to
 * *f. Returns 0, or -1: not a whole well-formed frame (sync, CRC-8, CRC-16, a code the format reserves, a value out of
 * range, pcm too small). */
int flacx_decode_frame(const uint8_t *in, size_t n, unsigned si_bps, unsigned si_rate, int32_t *pcm, size_t cap,
                       FlacxFrame *f);

/* STREAMINFO's fields from its 34 bytes. 0 ok, -1 not one (a block size under 16, a rate of 0, ...). */
typedef struct FlacxInfo {
    unsigned min_blocksize, max_blocksize, min_framesize, max_framesize, rate, channels, bps;
    uint64_t total_samples;
    uint8_t md5[16];
} FlacxInfo;
int flacx_streaminfo(const uint8_t *b34, FlacxInfo *si);

/* The checks a frame carries: CRC-8 (polynomial 0x07) of its header, CRC-16 (polynomial 0x8005) of the whole frame. */
uint8_t flacx_crc8(const uint8_t *p, size_t n);
uint16_t flacx_crc16(const uint8_t *p, size_t n);

/* (tests) the reference's libm: glibc's x86-64 FMA builds of cosf and log, in portable C */
float flacx_cosf(float x);
double flacx_log(double x);

/* (tests) the encoder's decisions, one at a time, each libFLAC 1.5.0's (as its reference build computes them): the tukey
 * window of L points; the autocorrelation; Levinson-Durbin to *max_order (lp: 32 floats a row); the coefficients
 * quantized (0 done, 1 a shift out of range, 2 all zero); the bits a residual is expected to take, the best order; the
 * fixed predictor's guess (which: 0 32-bit lanes, 1 64-bit lanes, 2 28-32-bit samples, 3 33-bit samples: d an int64_t
 * array), its estimates in rbps. Each reads the 4 samples before d. */
void flacx_t_window(float *win, int32_t L, float p);
void flacx_t_autocorrelation(const float *d, uint32_t len, uint32_t lag, double *autoc);
void flacx_t_lp_coefficients(const double *autoc, uint32_t *max_order, float lp[][32], double *err);
int flacx_t_quantize(const float *lp, uint32_t order, uint32_t precision, int32_t *qlp, int *shift);
double flacx_t_expected_bits(double lpc_error, uint32_t total_samples);
uint32_t flacx_t_best_order(const double *lpc_error, uint32_t max_order, uint32_t total_samples, uint32_t overhead);
uint32_t flacx_t_fixed_guess(int which, const void *d, uint32_t len, float rbps[5]);

#ifdef __cplusplus
}
#endif
#endif
