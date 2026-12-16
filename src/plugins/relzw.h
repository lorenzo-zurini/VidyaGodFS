/* relzw.h - the LZW of Resident Evil's PC port (1997, MediaKite and Sourcenext editions: the .pak files of objspr/ and
 * stage1 to stage5, each one TIM picture), for the plugins that hold it (REPAK).
 *
 * Codes are written high bit first, 9 bits wide at the start. Code 256 ends the stream, 257 widens the codes by one
 * bit, 258 clears the dictionary (back to 9 bits); the dictionary's first entry is 259. The encoder is plain greedy LZW:
 * after each code it adds the string and the next byte; when that makes 2^bits entries (bits below 15) it sends 257
 * and widens; when it makes 32768, it sends 258 and starts over. The last code, then 256, then zero bits up to a byte.
 * Our own code, from the streams themselves. Plain C, no global state, any thread. */
#ifndef VG_RELZW_H
#define VG_RELZW_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct relzw relzw;        /* a work area (about 1 MiB) */

relzw *relzw_new(void);
void relzw_free(relzw *w);

/* src[0, n) decoded into out (room: cap bytes): the decoded length in *dn; the stream's bytes up to its end (the byte
 * holding the end code's last bit), or SIZE_MAX when it does not end, holds a code no dictionary has, or makes more
 * than cap bytes */
size_t relzw_decode(relzw *w, const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn);
/* the stream of dec[0, dn) into out (room: cap bytes); its length, more than cap when it does not fit */
size_t relzw_encode(relzw *w, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_RELZW_H */
