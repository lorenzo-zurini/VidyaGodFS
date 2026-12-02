/* pkimp.h - PKWARE DCL implode streams (StormLib's pklib, third_party/pklib) for the plugins that hold them (ARXPAK,
 * MPQ): explode a stream, and make one again as it was.
 *
 * A stream is made again by pklib's implode of its decoded bytes with the stream's own type and dictionary size (its
 * first two bytes), then cut: the first `keep` bytes of implode's output are the stream's, and the bytes after them (the
 * TAIL: the bits after the end marker that PKWARE's DCL left as its output buffer held them, a byte more or less) are
 * kept as they are. A stream whose tail would be longer than PKI_TAIL_MAX bytes is not made again. pklib's implode
 * writes its last byte with bits its work area held from the call before: the work area is cleared before every implode,
 * so what it makes never depends on what it made before. */
#ifndef VG_PKIMP_H
#define VG_PKIMP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PKI_TAIL_MAX 16u

typedef struct pki pki;     /* a work area (pklib's state: about 40 KiB) */

pki *pki_new(void);
void pki_free(pki *w);
/* src[0, n) exploded into dst (exactly dn bytes, no more and no fewer); 0, or -1 */
int pki_explode(pki *w, const unsigned char *src, size_t n, unsigned char *dst, size_t dn);
/* src[0, n) exploded into dst (at most cap bytes): *len bytes; 0, or -1 (it does not explode, or makes more than cap) */
int pki_explode_n(pki *w, const unsigned char *src, size_t n, unsigned char *dst, size_t cap, size_t *len);
/* implode of dec[0, dn) with type ctype (0 binary, 1 ASCII) and dictionary size bits dbits (4, 5, 6): its first `cap`
 * bytes into out, its whole length in *len; 0, or -1 (a type or size implode refuses) */
int pki_implode(pki *w, const unsigned char *dec, size_t dn, unsigned ctype, unsigned dbits, unsigned char *out, size_t cap, size_t *len);
/* how stream src[0, n) is made again from dec[0, dn): *keep bytes of implode's output, then src[*keep, n). 0, or -1 when it
 * is not (a header implode does not write, a stream that differs before its last PKI_TAIL_MAX bytes) */
int pki_match(pki *w, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, size_t *keep);

#ifdef __cplusplus
}
#endif

#endif /* VG_PKIMP_H */
