/* rar3ppm.h - PPMd variant H as RAR 2.9 codes it (rar3.c's PPM blocks) and as 7-Zip codes it in .7z archives (sevenzip.c's
 * PPMd folders, coder 030401): the model (Dmitry Shkarin's PPMd var.H, public domain) and two range coders, RAR's
 * carry-less one and 7z's (the LZMA SDK's Ppmd7z, public domain). Our own code (rar3ppm.c). */
#ifndef VG_RAR3PPM_H
#define VG_RAR3PPM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct r3ppm r3ppm;

/* the bytes the range decoder reads (one at a time, in order); -1 past the end */
typedef int (*r3ppm_getc)(void *ctx);

r3ppm *r3ppm_new(void);
void r3ppm_free(r3ppm *p);
/* a PPM block's start: its first byte (order and flags) was read by the caller as `flags`; reads the rest of the block
 * header (memory, the escape character) and the range decoder's first bytes. 0, or -1 (an error, or a block that
 * continues a model that was never started). *esc: the escape character (kept when the header does not set it); *maxmb:
 * the memory byte (when the header has one). */
int r3ppm_start(r3ppm *p, int flags, r3ppm_getc getc, void *ctx, int *esc, int *maxmb);
/* the next decoded byte, or -1 */
int r3ppm_char(r3ppm *p);

/* ENCODING: the bytes a block's coder writes go to putc, in order */
typedef void (*r3ppm_putc)(void *ctx, uint8_t c);
/* a block's model for its header (flags: the first byte; maxmb: its memory byte when flags has 0x20) and a fresh coder */
int r3ppm_enc_start(r3ppm *p, int flags, int maxmb, r3ppm_putc putc, void *ctx);
/* codes byte c; 0, or -1 when no context codes it */
int r3ppm_enc_char(r3ppm *p, int c);
/* the coder's last bytes (RAR's: four; 7z's: five) */
void r3ppm_enc_flush(r3ppm *p);

/* 7z's PPMd: one stream, the model of `order` (2..64) over `mem` bytes (the coder's properties: order, then mem as
 * 32 bits little-endian), started once at the stream's start; no block headers, no escape character. The decoder reads
 * the coder's five first bytes (the first one 0) and then gives bytes with r3ppm_char; the encoder codes them with
 * r3ppm_enc_char and ends with r3ppm_enc_flush. 0, or -1 (properties out of range, a first byte not 0, no memory). */
#define R3PPM_7Z_MIN_ORDER 2u
#define R3PPM_7Z_MAX_ORDER 64u
#define R3PPM_7Z_MIN_MEM (1u << 11)
#define R3PPM_7Z_MAX_MEM (0xFFFFFFFFu - 12u * 3u)
int r3ppm_start7z(r3ppm *p, unsigned order, uint32_t mem, r3ppm_getc getc, void *ctx);
int r3ppm_enc_start7z(r3ppm *p, unsigned order, uint32_t mem, r3ppm_putc putc, void *ctx);

#ifdef __cplusplus
}
#endif

#endif
