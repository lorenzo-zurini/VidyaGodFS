/* rar20.h - RAR 2.0 compression (rar20.c): files a RAR4 header marks UNP_VER 20 or 26. A decoder and the exact rebuild of
 * a file's stream from its R20/1 record (rar20.c documents the layout). */
#ifndef VG_RAR20_H
#define VG_RAR20_H

#include <stddef.h>
#include <stdint.h>

typedef struct r20 r20;

r20 *r20_new(void);
void r20_free(r20 *d);
/* one file: its packed bytes in[0, n), its unp decoded bytes into out; solid: it goes on from the file before (tables,
 * window, distances, audio state). With rec non-NULL also its R20/1 record (*rec malloc'd). 0, or -1: it does not decode */
int r20_file(r20 *d, const uint8_t *in, size_t n, uint64_t unp, int solid, uint8_t *out, uint8_t **rec, size_t *recn);
/* the file's n packed bytes again from its decoded bytes and its record. 0, or -1 with err set */
int r20_build(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen);

#endif
