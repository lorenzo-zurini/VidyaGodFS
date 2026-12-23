/* stormsparse.h - Storm's sparse coding (StarCraft II's MPQ method 0x20): zero runs and literal runs, after the decoded
 * size. Adapted from StormLib (sparse.cpp, MIT licence: see stormsparse.c). The MPQ plugin's version 2 (mpq.c) calls it.
 *
 * A stream: the decoded size (32-bit big-endian), then chunks: a byte with its top bit set and that many plus one bytes
 * as they are, or a byte below 0x80 for that many plus three zero bytes. A chunk may claim more than is left of the
 * decoded size (Storm's coder ends a stream with 0xFF and the last one to three bytes, or 0x7F for trailing zeros): it
 * then gives only what is left, and must be the stream's last. */
#ifndef VG_STORMSPARSE_H
#define VG_STORMSPARSE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* in[0, n) into out (cap bytes): the decoded length (exactly the size the stream names), or (size_t)-1 when the stream
 * does not decode to it within cap */
size_t stsp_decode(const unsigned char *in, size_t n, unsigned char *out, size_t cap);

/* d[0, n) as Storm's coder (CompressSparse) makes it, into out (cap bytes, which should be generous: the coder gives up
 * where its own buffer would end): its length, or (size_t)-1 where Storm's coder gives up (an input of 4 bytes or fewer,
 * or no room) */
size_t stsp_encode(const unsigned char *d, size_t n, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
