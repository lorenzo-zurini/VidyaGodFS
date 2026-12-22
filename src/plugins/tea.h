/* tea.h - TEA, the Tiny Encryption Algorithm (Wheeler and Needham, 1994), for the plugins that remove a layer a game
 * encrypts with TEA under a key it ships (halotea.c: Halo PC's shader collections), and XTEA, its 1997 successor
 * (sampsaa.c: SA-MP's archive). Our own code, written from the published algorithms: 64-bit blocks as two 32-bit words,
 * a 128-bit key as four words, 32 cycles, delta 0x9E3779B9. How a block's bytes become words (the byte order) and the
 * mode are the plugin's. Plain C, no global state. */
#ifndef VG_TEA_H
#define VG_TEA_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void vg_tea_encrypt(const uint32_t k[4], uint32_t v[2]);
void vg_tea_decrypt(const uint32_t k[4], uint32_t v[2]);
void vg_xtea_encrypt(const uint32_t k[4], uint32_t v[2]);
void vg_xtea_decrypt(const uint32_t k[4], uint32_t v[2]);

#ifdef __cplusplus
}
#endif

#endif /* VG_TEA_H */
