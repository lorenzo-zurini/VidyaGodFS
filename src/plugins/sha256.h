/* sha256.h - SHA-256 (FIPS 180-4), our own: a streaming hasher and a one-call form, for the plugins whose formats carry
 * SHA-256 hashes that a rebuild makes again from the content (the NCA's hash levels and FS header hashes). Plain C, no
 * global state, any thread. */
#ifndef VG_SHA256_H
#define VG_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vg_sha256 {
    uint32_t h[8];
    uint64_t n;          /* bytes hashed so far */
    uint8_t b[64];       /* a block being filled */
    uint32_t bn;
} vg_sha256;

void vg_sha256_init(vg_sha256 *s);
void vg_sha256_update(vg_sha256 *s, const void *p, size_t n);
void vg_sha256_final(vg_sha256 *s, uint8_t out[32]);
/* SHA-256 of p[0, n) */
void vg_sha256_of(const void *p, size_t n, uint8_t out[32]);

#ifdef __cplusplus
}
#endif

#endif /* VG_SHA256_H */
