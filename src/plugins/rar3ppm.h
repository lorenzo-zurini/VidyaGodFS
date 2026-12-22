/* rar3ppm.h - PPMd variant H as RAR 2.9 codes it (rar3.c's PPM blocks): the model (Dmitry Shkarin's PPMd var.H, public
 * domain) and RAR's carry-less range decoder. Our own code (rar3ppm.c). */
#ifndef VG_RAR3PPM_H
#define VG_RAR3PPM_H

#include <stddef.h>
#include <stdint.h>

typedef struct r3ppm r3ppm;

/* the bytes the range decoder reads (one at a time, in order); -1 past the end */
typedef int (*r3ppm_getc)(void *ctx);

r3ppm *r3ppm_new(void);
void r3ppm_free(r3ppm *p);
/* a PPM block's start: its first byte (order and flags) was read by the caller as `flags`; reads the rest of the block
 * header (memory, the escape character) and the range decoder's first bytes. 0, or -1 (an error, or a block that
 * continues a model that was never started). *esc: the escape character (kept when the header does not set it). */
int r3ppm_start(r3ppm *p, int flags, r3ppm_getc getc, void *ctx, int *esc);
/* (a solid file that goes on in PPM mode) the same model and coder, reading the next file's bytes */
void r3ppm_set_input(r3ppm *p, r3ppm_getc getc, void *ctx);
/* the next decoded byte, or -1 */
int r3ppm_char(r3ppm *p);

/* ENCODING: the bytes a block's coder writes go to putc, in order */
typedef void (*r3ppm_putc)(void *ctx, uint8_t c);
/* a block's model for its header (flags: the first byte; maxmb: its memory byte when flags has 0x20) and a fresh coder */
int r3ppm_enc_start(r3ppm *p, int flags, int maxmb, r3ppm_putc putc, void *ctx);
/* codes byte c; 0, or -1 when no context codes it */
int r3ppm_enc_char(r3ppm *p, int c);
/* the coder's last four bytes */
void r3ppm_enc_flush(r3ppm *p);

#endif
