/* zcf.h - CLOUDFLARE'S ZLIB DEFLATE (github.com/cloudflare/zlib, the gcc.amd64 branch), as an exact encoder: zcf.c holds an
 * altered copy of the fork's deflate.c, trees.c and zutil.c (zlib licence, src/plugins/zcf/LICENSE), compiled apart from
 * the system zlib with every external name renamed (vgzcf_...).
 *
 * The fork changes zlib's deflate in ways that change its streams: the hash is the CRC-32C of four bytes (SSE 4.2's crc32
 * instruction on x86, ARMv8's crc32cw), matches are at least 4 bytes long, longest_match compares 8 bytes at a time, and the
 * tables slide by a saturating subtract. This copy makes the x86-64 build's streams on every platform (the hash in software,
 * little-endian loads). Two settings beyond zlib's: NOCAP, longest_match's nice length not cut to the lookahead (the build
 * that made fastutil 8.5.15's jar: near a member's end its search compares the window's bytes past the input), and a
 * WINDOW IMAGE the state starts from: a reused deflater (java.util.zip's ZipOutputStream calls deflateReset between entries)
 * keeps its window, so the bytes past a member's end are the ones the members before left there (zeros at first). The image
 * after a stream is a function of the image before and the stream's content alone (zlib's reads and slides, which are
 * Info-ZIP's: dizip_window_after makes it; see zcf.c).
 */
#ifndef VG_ZCF_H
#define VG_ZCF_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define VGZCF_WINDOW 65536u
typedef struct vgzcf vgzcf;
/* A raw deflate state (windowBits -wbits) at level 1..9, memLevel, strategy (zlib's 0..4); nocap as above; window: the
 * VGZCF_WINDOW-byte image the window starts as, or NULL (zeros, a fresh deflater). NULL: out of memory or invalid. */
vgzcf *vgzcf_new(int level, int wbits, int memlevel, int strategy, int nocap, const uint8_t *window);
/* zlib's deflate(): flush 0 (Z_NO_FLUSH) or 4 (Z_FINISH); in/out advanced; returns zlib's code (1 at the stream's end) */
int vgzcf_deflate(vgzcf *h, const unsigned char **in, unsigned *in_n, unsigned char **out, unsigned *out_n, int flush);
/* the window as the state holds it now (VGZCF_WINDOW bytes; after the stream's end: the next stream's image) */
const uint8_t *vgzcf_window(const vgzcf *h);
vgzcf *vgzcf_copy(const vgzcf *h);
void vgzcf_free(vgzcf *h);

/* ---- the streaming encoder (deflate.h's unit kind 10) ---------------------------------------------------------------- */
#define VGZCF_VERSION 1
typedef struct vgzcf_params {
    uint32_t level;        /* 1..9 */
    uint32_t wbits;        /* 9..15 */
    uint32_t memlevel;     /* 1..9 */
    uint32_t strategy;     /* 0..4 */
    uint32_t nocap;        /* 0 or 1 */
} vgzcf_params;
typedef int (*vgzcf_pull_fn)(void *ctx, uint8_t *buf, size_t n);
typedef struct vgzcf_enc vgzcf_enc;
/* An encoder of a raw stream of content_n bytes pulled in order (the pull must give exactly n bytes), its window starting as
 * window (VGZCF_WINDOW bytes) or zeros. NULL: out of memory or invalid parameters. */
vgzcf_enc *vgzcf_enc_new(const vgzcf_params *p, uint64_t content_n, const uint8_t *window, vgzcf_pull_fn pull, void *ctx);
void vgzcf_enc_free(vgzcf_enc *e);
/* 1: a piece of the stream in *out, *n (n may be 0; valid until the next call); 0: done; -1: the pull failed or out of memory */
int vgzcf_enc_more(vgzcf_enc *e, const uint8_t **out, size_t *n);
/* A copy of the encoder's state between two pieces (NULL when it cannot be taken there: out of memory, or input taken
 * and not yet deflated; take one at the next piece), its output position, where its pull goes on from, and an encoder made
 * from it (the caller points its pull at vgzcf_snap_pull_from first). */
typedef struct vgzcf_snap vgzcf_snap;
vgzcf_snap *vgzcf_save(const vgzcf_enc *e);
void vgzcf_snap_free(vgzcf_snap *s);
uint64_t vgzcf_snap_out_pos(const vgzcf_snap *s);
uint64_t vgzcf_snap_pull_from(const vgzcf_snap *s);
vgzcf_enc *vgzcf_restore(const vgzcf_snap *s, vgzcf_pull_fn pull, void *ctx);
#ifdef __cplusplus
}
#endif
#endif
