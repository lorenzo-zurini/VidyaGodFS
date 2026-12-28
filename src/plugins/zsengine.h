/* zsengine.h - the level-19 zstd encoders adapted from zstd 1.4.5, 1.3.7, 1.5.7 and 1.5.2 as plain calls (src/plugins/zstd145/zs145.c,
 * zstd137/zs137.c, zstd157/zs157.c: each one file under names of its own, zs145_ and so on, so that versions never meet; the
 * engine at the end of each implements this header for it). Only level 19 (its strategies btopt, btultra and btultra2) is
 * kept in them: callers pass level 19 alone, except to 1.5.2, which also keeps its lazy strategies and row match finder
 * (greedy, lazy, lazy2, btlazy2: levels 5 to 15; the ZSTD 2 plugin passes it level 9). 1.5.0 (zs150) keeps level 1.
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
/* (arc-wrappers) 1.5.0's level 1 (zstd150/zs150.c, OpenGOAL's .fr3): zs150_enc_once at level 1 with VGZS_LOAD */
size_t zs150_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
/* one call of the streaming compressor: takes *used of in[0, nin) and makes *made bytes into out[0, cap). end: in is the
 * content's last piece (called again, with what was not taken, until it returns 1). 1: the frame is done; 0: call again
 * (with more input, or more room); -1: refused. */
int zs145_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
int zs137_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
int zs157_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
int zs152_enc_step(void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end);
void zs145_enc_close(void *e);
void zs137_enc_close(void *e);
void zs157_enc_close(void *e);
void zs152_enc_close(void *e);

/* ONE PASS, as ZSTD_compress_advanced makes a frame (what ZSTD_compress_usingDict does, with the flags of c): the whole
 * content at once, every match over it in place (when the content is longer than the window, the streaming encoder's
 * buffer makes other matches). The dictionary is loaded afresh (VGZS_LOAD). Returns the frame's size, or 0: refused. */
size_t zs145_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
size_t zs137_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
/* 1.5.7: VGZS_LOAD as above; VGZS_ATTACH as ZSTD_compress2 makes it (1.5.x reads the whole content in place too) */
size_t zs157_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
/* 1.5.2: the same as 1.5.7's */
size_t zs152_enc_once(const vgzs_cfg *c, const void *dict, size_t ndict, const void *src, size_t n, void *dst, size_t cap);
/* the window log the encoder takes (its level's, for the content's size when pledged, and the dictionary's size); 0: refused */
unsigned zs145_window_log(const vgzs_cfg *c, size_t ndict);
unsigned zs137_window_log(const vgzs_cfg *c, size_t ndict);
unsigned zs157_window_log(const vgzs_cfg *c, size_t ndict);
unsigned zs152_window_log(const vgzs_cfg *c, size_t ndict);
#ifdef __cplusplus
}
#endif

#endif /* VG_ZSENGINE_H */
