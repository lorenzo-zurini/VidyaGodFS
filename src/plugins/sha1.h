/* sha1.h - SHA-1 (FIPS 180-4), for the plugins whose formats derive keys or check data with it (rarcrypt.c). Our own
 * code, written from the standard. Not for security: it reads keys and passwords a program ships in the clear. */
#ifndef VG_SHA1_H
#define VG_SHA1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vg_sha1 { uint32_t h[5]; uint64_t n; uint8_t b[64]; uint32_t bn; } vg_sha1;

void vg_sha1_init(vg_sha1 *s);
void vg_sha1_update(vg_sha1 *s, const void *p, size_t n);
/* the digest (20 bytes, big-endian words as the standard writes them); s is used up */
void vg_sha1_final(vg_sha1 *s, uint8_t out[20]);

#ifdef __cplusplus
}
#endif

#endif /* VG_SHA1_H */
