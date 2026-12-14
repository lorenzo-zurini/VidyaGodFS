/* md5.h - MD5 (RFC 1321), our own: a streaming hasher and a one-call form, for the plugins whose formats carry MD5s
 * (MOLEBOX: the MD5 of a package's plain directory names the key that decrypts it). Plain C, no global state, any
 * thread. */
#ifndef VG_MD5_H
#define VG_MD5_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vg_md5 {
    uint32_t h[4];
    uint64_t n;          /* bytes hashed so far */
    uint8_t b[64];       /* a block being filled */
    uint32_t bn;
} vg_md5;

void vg_md5_init(vg_md5 *s);
void vg_md5_update(vg_md5 *s, const void *p, size_t n);
void vg_md5_final(vg_md5 *s, uint8_t out[16]);
/* MD5 of p[0, n) */
void vg_md5_of(const void *p, size_t n, uint8_t out[16]);

#ifdef __cplusplus
}
#endif

#endif /* VG_MD5_H */
