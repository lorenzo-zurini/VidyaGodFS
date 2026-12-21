/* aes.h - AES (FIPS-197), the block cipher, for the plugins that decrypt a layer a game encrypts with a key it ships
 * (roviolua.c). Our own code, written from the standard: 128-, 192- and 256-bit keys, one 16-byte block at a time, both
 * directions. Modes (CBC, …) are the plugin's: they are a few lines over these.
 *
 * Constant tables, no global state: any thread may use its own key schedule. Not hardened against timing attacks (it
 * decrypts data whose key is public, shipped in the game).
 */
#ifndef VG_AES_H
#define VG_AES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vg_aes {
    uint32_t ek[60], dk[60];   /* the encryption and decryption round keys */
    int rounds;                /* 10, 12 or 14 */
} vg_aes;

/* the key schedule of a 16-, 24- or 32-byte key: 0, or -1 for another length */
int vg_aes_init(vg_aes *a, const unsigned char *key, size_t keylen);
void vg_aes_encrypt(const vg_aes *a, const unsigned char in[16], unsigned char out[16]);
void vg_aes_decrypt(const vg_aes *a, const unsigned char in[16], unsigned char out[16]);

#ifdef __cplusplus
}
#endif

#endif /* VG_AES_H */
