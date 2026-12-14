/* lzmaenc19.h - the LZMA SDK 19.00's LZMA encoder (lzmaenc19.c: its LzmaEnc.c and LzFind.c, public domain, adapted), a
 * codec module of its own beside lzmaenc.h's SDK 9.20 / SDK 4.x / liblzma 5.4.5 encoders: the encoder the LZMA SDK 18.05
 * to 19.00 have (GetOptimum rewritten in 18.06, the price tables refreshed every 64 matches), which Unity 2019.3 and
 * later write their LZMA asset bundles with. It makes the bytes 19.00's LzmaEncode makes from the same input and
 * settings, a piece at a time, from an input it reads, with neither the input nor the stream whole in memory. */
#ifndef VIDYAGODFS_LZMAENC19_H
#define VIDYAGODFS_LZMAENC19_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Reads n bytes of the input at off into buf; returns how many (0: its end). */
typedef size_t (*lzma19_read)(void *arg, uint64_t off, uint8_t *buf, size_t n);

typedef struct lzma19 lzma19;
/* An encoder of an input of `size` bytes: dictionary (at least 4 KiB), lc lp pb, fast bytes (5..273), algorithm (0 fast,
 * 1 normal), binary-tree mode (0: hash chain HC4), hash bytes (2..4; HC4 takes 4), the finder's cut (0: the SDK's,
 * (16 + fb / 2) >> !bt), an end mark or not. NULL: settings the SDK refuses, or out of memory. */
lzma19 *lzma19_new(uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, uint32_t mc, int endMark,
                   lzma19_read read, void *arg, uint64_t size);
/* the 5 property bytes 19.00 writes for it (LzmaEnc_WriteProperties: the dictionary rounded up to 2^i or 3 * 2^i below
 * 4 MiB, to a whole MiB from 4 MiB) */
void lzma19_props(const lzma19 *e, uint8_t props[5]);
/* The stream's next bytes (*n at *out, valid until the next call; *n may be 0 while the input lasts), *end 1 once every
 * byte is out. 0: ok; nonzero: the input did not read, or out of memory. */
int lzma19_next(lzma19 *e, const uint8_t **out, size_t *n, int *end);
/* the stream bytes handed out so far */
uint64_t lzma19_out(const lzma19 *e);
/* a copy of the encoder where it is (its own memory, the same reader), to take the stream up again from; NULL: out of
 * memory. What one holds: lzma19_memory bytes. */
lzma19 *lzma19_clone(const lzma19 *e);
size_t lzma19_memory(const lzma19 *e);
void lzma19_free(lzma19 *e);
/* src[0, n) whole: props and the stream (*outlen: its room in, its length out). 0, or -1 (settings, memory, no room). */
int lzma19_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, uint32_t mc,
                  int endMark, uint8_t props[5], uint8_t *out, size_t *outlen);

#ifdef __cplusplus
}
#endif
#endif
