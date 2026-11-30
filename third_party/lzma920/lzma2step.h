/* LZMA SDK 9.20 (Igor Pavlov, public domain), its LZMA2 encoder driven one sub-block at a time: the coding algebra's LZMA
 * encoder family (Inno Setup 5.x links this version). The files beside this one are the SDK's own, unchanged. */
#ifndef VIDYAGODFS_LZMA2STEP_H
#define VIDYAGODFS_LZMA2STEP_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct Lzma2Step Lzma2Step;
/* Reads n bytes of the input at off into buf; returns how many (0: its end). */
typedef size_t (*Lzma2StepRead)(void *arg, uint64_t off, uint8_t *buf, size_t n);
/* An encoder over an input of Size bytes: dictionary, lc lp pb, fast bytes, algorithm (0 fast, 1 normal), binary-tree mode,
 * hash bytes (2..4), single-threaded, as Lzma2Enc_Encode with one block thread. NULL: settings the SDK refuses. */
Lzma2Step *Lzma2StepNew(uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes,
                        Lzma2StepRead read, void *arg, uint64_t size);
/* The same with the SDK's match finder of mfThreads threads (1, or 2: LzFindMt, as 7-Zip and Inno Setup run it with two
 * threads per encoder; here on one thread, seqmt/lzfindmt_seq.c, with the threaded finder's matches). */
Lzma2Step *Lzma2StepNew2(uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, int mfThreads,
                         Lzma2StepRead read, void *arg, uint64_t size);
/* The next sub-block's bytes (one LZMA chunk, or copy chunks), or at the end the stream's 0x00 end byte (*end = 1).
 * 0: ok; nonzero: the SDK's error. *out stays valid until the next call. */
int Lzma2StepNext(Lzma2Step *s, const uint8_t **out, size_t *n, int *end);
void Lzma2StepFree(Lzma2Step *s);
#ifdef __cplusplus
}
#endif
#endif
