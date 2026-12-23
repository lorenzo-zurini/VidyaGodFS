/* rarcrypt.h - the cipher of RAR 2.9 to 4.x archives (RAR4 headers, files of UNP_VER 29 and 36 with a salt, and headers
 * encrypted when the main header's flag 0x80 is set): AES-128 in CBC mode under a key and an initialisation vector derived
 * from the password and an 8-byte salt. Our own code, written from the format's published description (the key schedule
 * below); any plugin may use it, rar.c does.
 *
 * THE DERIVATION. The password as UTF-16LE (each character two bytes, no terminator) followed by the salt is the RAW
 * string. A SHA-1 context is fed, for i = 0 .. 0x3FFFF: RAW, then i as three bytes (low first). At each i that is a
 * multiple of 0x4000 the digest of a copy of the context so far is taken and its last byte (byte 19) is byte i / 0x4000
 * of the IV. The key is the final digest's first four 32-bit words, each written low byte first (the digest's bytes 3 2
 * 1 0, 7 6 5 4, 11 10 9 8, 15 14 13 12).
 *
 * WinRAR 2.9 to 4.x fed RAW through a SHA-1 whose block function wrote back into the caller's buffer when it processed a
 * whole 64-byte block in place; that happens only for a RAW of 64 bytes or more (a password of 28 characters or more),
 * which this module refuses rather than imitating.
 *
 * Data is encrypted in 16-byte blocks, CBC, the IV restarting for every header and for every file's data; a header is
 * padded to a multiple of 16 bytes, as is a file's packed data (its PACK_SIZE includes the padding). */
#ifndef VG_RARCRYPT_H
#define VG_RARCRYPT_H

#include "aes.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct rc3_key {
    vg_aes aes;
    unsigned char iv[16];
} rc3_key;

/* the key and IV of a password (UTF-8 here: ASCII is all this module reads; other bytes refused) and a salt. 0, or -1:
 * a password of a byte past ASCII, empty, or 28 characters or more */
int rc3_derive(rc3_key *k, const char *password, size_t pwlen, const unsigned char salt[8]);
/* CBC over n bytes (a multiple of 16) in place, from the key's IV */
void rc3_decrypt(const rc3_key *k, unsigned char *p, size_t n);
void rc3_encrypt(const rc3_key *k, unsigned char *p, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* VG_RARCRYPT_H */
