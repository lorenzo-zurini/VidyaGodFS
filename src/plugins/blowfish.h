/* blowfish.h - Blowfish (Bruce Schneier, 1993: a 64-bit block cipher with a key of 1 to 56 bytes), our own, written from
 * the published description. Its initial tables are the fractional hexadecimal digits of pi (blowfish.c computes nothing:
 * they are written out there, as the description gives them). Blocks are read and written big-endian (the left half is
 * the first four bytes), as the description and every reference implementation have them. Plain C, no global state, any
 * thread. Used by NWNPREM (Neverwinter Nights' premium modules: ECB, a key of 56 bytes). */
#ifndef VG_BLOWFISH_H
#define VG_BLOWFISH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vg_blowfish {
    uint32_t p[18];
    uint32_t s[4][256];
} vg_blowfish;

/* the key schedule over key[0, n), 1 <= n <= 56 (its bytes taken in turn, from the first again after the last) */
void vg_blowfish_init(vg_blowfish *b, const uint8_t *key, size_t n);
/* one block in place: l and r are its two big-endian halves */
void vg_blowfish_encrypt_block(const vg_blowfish *b, uint32_t *l, uint32_t *r);
void vg_blowfish_decrypt_block(const vg_blowfish *b, uint32_t *l, uint32_t *r);
/* n bytes in place, n a multiple of 8, each 8-byte block on its own (ECB) */
void vg_blowfish_ecb_encrypt(const vg_blowfish *b, uint8_t *p, size_t n);
void vg_blowfish_ecb_decrypt(const vg_blowfish *b, uint8_t *p, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* VG_BLOWFISH_H */
