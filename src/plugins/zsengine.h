/* zsengine.h - the zstd encoders adapted from libzstd releases as plain calls, one file per release under names of its own
 * (zs145_ and so on, so that versions never meet; the engine at the end of each implements this header for it):
 *   zstd137/zs137.c  1.3.7, level 19 alone (btopt, btultra, btultra2)
 *   zstd145/zs145.c  1.4.5, every strategy (level 19 alone until arc-zstdlevels added its other strategies)
 *   zstd148/zs148.c  1.4.8, every strategy (arc-zstdlevels 12-28: levels 1 to 22 and the negative levels)
 *   zstd150/zs150.c  1.5.0's level 1 (FR3)
 *   zstd152/zs152.c  1.5.2, every strategy (its lazy strategies and row match finder from arc-goozstd, its fast and
 *                    double-fast strategies and long-distance matching from arc-zstdlevels)
 *   zstd155/zs155.c  1.5.5, every strategy (arc-zstdlevels)
 *   zstd157/zs157.c  1.5.7, every strategy (its fast, double-fast and lazy strategies and long-distance matching added by
 *                    arc-zstdlevels)
 * Callers pass the levels each keeps (1.3.7: 19 alone; 1.5.0: 1 alone).
 *
 * An ENCODER makes one zstd frame from bytes fed to it in pieces, as libzstd's streaming compressor makes it: a compression
 * level, the dictionary (a zstd dictionary or raw content: libzstd tells them apart) and how it is used, and the frame's
 * flags. Fed in pieces it never learns the content's size unless it is PLEDGED: a frame whose header gives its content size
 * was made with the size known (pledged), one without it with the size unknown. Decoding is the plugin's own (zsdec.h). */
#ifndef VG_ZSENGINE_H
#define VG_ZSENGINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* how the dictionary is used */
#define VGZS_ATTACH 0       /* libzstd's default for a dictionary given to the context (ZSTD_CCtx_loadDictionary): its own
                               choice of attaching the dictionary's tables or copying them (or, for a large input, loading it
                               again) */
#define VGZS_LOAD 1         /* the dictionary loaded into the context afresh for each frame, as ZSTD_compress_usingDict does
                               (1.4.5: ZSTD_dictForceLoad; 1.3.7 has no such mode) */

typedef struct vgzs_cfg {
    int level;              /* -131072..22 (0: libzstd's default, 3) */
    int dict_mode;          /* VGZS_ATTACH or VGZS_LOAD (no dictionary: the same) */
    int checksum;           /* the frame ends with a checksum */
    int dict_id;            /* the frame header names the dictionary (when it has an ID) */
    int pledged;            /* the content's size is known (and its header gives it) */
    uint64_t size;          /* (pledged) the content's size */
} vgzs_cfg;

/* 1.4.5, 1.3.7 and 1.5.7: NULL when libzstd refuses the settings or memory runs out */
void *zs145_enc_open(const vgzs_cfg *c, const void *dict, size_t ndict);
void *zs137_enc_open(const vgzs_cfg *c, const void *dict, size_t ndict);
void *zs157_enc_open(const vgzs_cfg *c, const void *dict, size_t ndict);
void *zs152_enc_open(const vgzs_cfg *c, const void *dict, size_t ndict);   /* (1.5.2: zstd152/zs152.c, Dolphin's RVZ) */
void *zs148_enc_open(const vgzs_cfg *c, const void *dict, size_t ndict);   /* (arc-zstdlevels: 1.4.8 and 1.5.5) */
void *zs155_enc_open(const vgzs_cfg *c, const void *dict, size_t ndict);
/* (arc-wrappers) 1.5.0's level 1 (zstd150/zs150.c, OpenGOAL's .fr3): zs150_enc_once at level 1 with VGZS_LOAD */
size_t zs150_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
/* one call of the streaming compressor: takes *used of in[0, nin) and makes *made bytes into out[0, cap). end: in is the
 * content's last piece (called again, with what was not taken, until it returns 1). 1: the frame is done; 0: call again
 * (with more input, or more room); -1: refused. */
int zs145_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
int zs137_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
int zs157_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
int zs152_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
int zs148_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
int zs155_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
void zs145_enc_close(void *e);
void zs137_enc_close(void *e);
void zs157_enc_close(void *e);
void zs152_enc_close(void *e);
void zs148_enc_close(void *e);
void zs155_enc_close(void *e);

/* ONE PASS, as ZSTD_compress_advanced makes a frame (what ZSTD_compress_usingDict does, with the flags of c): the whole
 * content at once, every match over it in place (when the content is longer than the window, the streaming encoder's
 * buffer makes other matches). The dictionary is loaded afresh (VGZS_LOAD). Returns the frame's size, or 0: refused. */
size_t zs145_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
size_t zs137_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
/* 1.5.7: VGZS_LOAD as above; VGZS_ATTACH as ZSTD_compress2 makes it (1.5.x reads the whole content in place too) */
size_t zs157_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
/* 1.5.2, 1.5.5 and 1.4.8: the same as 1.5.7's (1.4.8's ZSTD_compress2 makes the frame in one pass in place too); 1.4.5's
 * VGZS_ATTACH (arc-zstdlevels) is ZSTD_compress2 too */
size_t zs152_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
size_t zs148_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
size_t zs155_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
/* the window log the encoder takes (its level's, for the content's size when pledged, and the dictionary's size); 0: refused */
unsigned zs145_window_log(const vgzs_cfg *c, size_t ndict);
unsigned zs137_window_log(const vgzs_cfg *c, size_t ndict);
unsigned zs157_window_log(const vgzs_cfg *c, size_t ndict);
unsigned zs152_window_log(const vgzs_cfg *c, size_t ndict);
unsigned zs148_window_log(const vgzs_cfg *c, size_t ndict);
unsigned zs155_window_log(const vgzs_cfg *c, size_t ndict);
/* (arc-zstdlevels) the compression parameters the encoder takes for c (as window_log): window, chain, hash and search logs,
 * the shortest match, the target length and the strategy (1 fast ... 9 btultra2), in that order; the releases that keep
 * every strategy */
void zs145_cparams(const vgzs_cfg *c, size_t ndict, unsigned out[7]);
void zs148_cparams(const vgzs_cfg *c, size_t ndict, unsigned out[7]);
void zs152_cparams(const vgzs_cfg *c, size_t ndict, unsigned out[7]);
void zs155_cparams(const vgzs_cfg *c, size_t ndict, unsigned out[7]);
void zs157_cparams(const vgzs_cfg *c, size_t ndict, unsigned out[7]);
#ifdef __cplusplus
}
#endif

#endif /* VG_ZSENGINE_H */
