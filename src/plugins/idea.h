/* idea.h - IDEA, the International Data Encryption Algorithm (Lai and Massey, 1991), our own: a 64-bit block cipher with a
 * 128-bit key, eight rounds and an output transform of 16-bit words multiplied modulo 65537 (0 standing for 65536),
 * added modulo 65536 and xored. Words are big-endian in the block and in the key, as the algorithm's definition and its
 * published test vectors have them. The patents on it ran out in 2012.
 *
 * For the plugins whose formats encrypt with it: MOLEBOX (molebox.c), MoleBox's external packages, whose chunks are IDEA
 * in ECB mode. A key schedule holds both directions' 52 subkeys; plain C, no global state, any thread. */
#ifndef VG_IDEA_H
#define VG_IDEA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vg_idea {
    uint16_t ek[52];     /* encryption subkeys */
    uint16_t dk[52];     /* decryption subkeys (the encryption ones inverted, in reverse order) */
} vg_idea;

void vg_idea_init(vg_idea *k, const uint8_t key[16]);
/* one block, in place allowed (in == out) */
void vg_idea_encrypt(const vg_idea *k, const uint8_t in[8], uint8_t out[8]);
void vg_idea_decrypt(const vg_idea *k, const uint8_t in[8], uint8_t out[8]);
/* nblocks blocks at p, in place, each on its own (ECB) */
void vg_idea_ecb(const vg_idea *k, int decrypt, uint8_t *p, size_t nblocks);
/* 0 when this build's IDEA gives the published test vectors (the key 0001 0002 ... 0008), else -1 */
int vg_idea_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* VG_IDEA_H */
