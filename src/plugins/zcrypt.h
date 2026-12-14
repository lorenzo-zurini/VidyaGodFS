/* zcrypt.h - the ciphers ZIP archives' members are encrypted with, when the key is one a game ships to every copy (USER
 * 2026-12-14: such a key is data, kept in the record). Each cipher is a stream over a member's stored bytes, decrypted and
 * encrypted alike from a STATE that a key (and, for some, a seed and a header) starts and every byte moves on; so a
 * member is read from any place its state is known at (a record keeps states every so many bytes).
 *
 *   VGZC_ZIPCRYPTO  PKWARE's traditional encryption (APPNOTE 6.1): three 32-bit keys started from the password; a
 *                   12-byte header (random bytes the writer chose, the last one a check byte) comes first. The key is the
 *                   password's bytes; the state after the header is where the member's data starts. Byte by byte.
 *   VGZC_CRY2       CryEngine 2's pak cipher (Crysis Warhead's level.pak, method 6: a deflate stream encrypted): a 32-bit
 *                   register started from the member's CRC-32 (the seed) xor a constant, each byte xored with its low
 *                   byte and fed back as a CRC-32 step of the ENCRYPTED byte; and every whole 64-byte block's bytes
 *                   moved by a 64-entry permutation, turned by six bits of the register at the block's start. The key is
 *                   the constant (4 bytes, little-endian) and the permutation (64 bytes). By 64-byte blocks: a short
 *                   block (the last) is not moved.
 *
 * No global state; every call runs on any thread. */
#ifndef VG_ZCRYPT_H
#define VG_ZCRYPT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { VGZC_ZIPCRYPTO = 1, VGZC_CRY2 = 2 };

#define VGZC_ZIPCRYPTO_HEADER 12u
#define VGZC_KEY_MAX 4096u            /* the longest key (a password) a record may hold */

typedef struct vgzc_state { uint32_t k[3]; } vgzc_state;   /* VGZC_CRY2 uses k[0] */

/* 1 when (kind, key[0, n)) is a key this module runs: a ZipCrypto password of 1 to VGZC_KEY_MAX bytes, a CRY2 key of
 * exactly 68 bytes whose last 64 are a permutation of 0..63 */
int vgzc_key_ok(int kind, const unsigned char *key, size_t n);
/* the block a cipher works by (1 or 64): a piece decrypted or encrypted starts on one, and only the last is short */
size_t vgzc_block(int kind);
/* the header before the data (VGZC_ZIPCRYPTO_HEADER, or 0) */
size_t vgzc_header(int kind);
/* the state's bytes in a record (12 or 4), written and read little-endian */
size_t vgzc_state_bytes(int kind);
void vgzc_state_put(int kind, const vgzc_state *s, unsigned char *out);
void vgzc_state_get(int kind, const unsigned char *in, vgzc_state *s);

/* The state where the data starts: from the key, the seed (CRY2: the member's CRC-32; ZipCrypto: unused) and the
 * header's encrypted bytes (ZipCrypto: vgzc_header bytes; CRY2: none). check, when not NULL, gets the header's last
 * decrypted byte (ZipCrypto's check byte). */
void vgzc_start(int kind, const unsigned char *key, size_t n, uint32_t seed, const unsigned char *hdr, vgzc_state *s,
                unsigned *check);
/* in[0, n) decrypted (or encrypted) into out (it may be in), the state moved past it. n is whole blocks, except that the
 * last piece of a member may end in a short block. */
void vgzc_decrypt(int kind, const unsigned char *key, vgzc_state *s, const unsigned char *in, unsigned char *out, size_t n);
void vgzc_encrypt(int kind, const unsigned char *key, vgzc_state *s, const unsigned char *in, unsigned char *out, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* VG_ZCRYPT_H */
