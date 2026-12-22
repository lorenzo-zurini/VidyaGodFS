/* rar20.h - the RAR 2.0 compression decoder (rar20.c): files a RAR4 header marks UNP_VER 20 or 26. Decoding only: RAR's
 * plugin keeps such a file's packed bytes whole (the format is in the library once, 10 KB). */
#ifndef VG_RAR20_H
#define VG_RAR20_H

#include <stddef.h>
#include <stdint.h>

typedef struct r20 r20;

r20 *r20_new(void);
void r20_free(r20 *d);
/* one file: its packed bytes in[0, n), its unp decoded bytes into out; solid: it goes on from the file before (tables,
 * window, audio state). 0, or -1 when the stream does not decode. */
int r20_file(r20 *d, const uint8_t *in, size_t n, uint64_t unp, int solid, uint8_t *out);

#endif
