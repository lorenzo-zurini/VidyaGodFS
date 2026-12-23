/* rarcrypt.c - RAR 2.9 to 4.x's AES-128 key derivation and CBC mode. See rarcrypt.h. */
#include "rarcrypt.h"
#include "sha1.h"

#include <string.h>

int rc3_derive(rc3_key *k, const char *password, size_t pwlen, const unsigned char salt[8])
{
    unsigned char raw[64];
    if (pwlen == 0 || pwlen * 2 + 8 >= 64) return -1;
    for (size_t i = 0; i < pwlen; ++i) {
        if ((unsigned char)password[i] >= 0x80 || password[i] == 0) return -1;
        raw[2 * i] = (unsigned char)password[i];
        raw[2 * i + 1] = 0;
    }
    memcpy(raw + 2 * pwlen, salt, 8);
    const size_t rn = 2 * pwlen + 8;
    vg_sha1 s;
    vg_sha1_init(&s);
    for (uint32_t i = 0; i < 0x40000u; ++i) {
        const unsigned char n3[3] = { (unsigned char)i, (unsigned char)(i >> 8), (unsigned char)(i >> 16) };
        vg_sha1_update(&s, raw, rn);
        vg_sha1_update(&s, n3, 3);
        if (i % 0x4000u == 0) {
            vg_sha1 t = s;
            unsigned char d[20];
            vg_sha1_final(&t, d);
            k->iv[i / 0x4000u] = d[19];
        }
    }
    unsigned char d[20], key[16];
    vg_sha1_final(&s, d);
    for (int w = 0; w < 4; ++w)
        for (int j = 0; j < 4; ++j) key[4 * w + j] = d[4 * w + 3 - j];
    return vg_aes_init(&k->aes, key, 16) == 0 ? 0 : -1;
}

void rc3_decrypt(const rc3_key *k, unsigned char *p, size_t n)
{
    unsigned char prev[16], cur[16], out[16];
    memcpy(prev, k->iv, 16);
    for (size_t at = 0; at + 16 <= n; at += 16) {
        memcpy(cur, p + at, 16);
        vg_aes_decrypt(&k->aes, cur, out);
        for (int j = 0; j < 16; ++j) p[at + j] = (unsigned char)(out[j] ^ prev[j]);
        memcpy(prev, cur, 16);
    }
}

void rc3_encrypt(const rc3_key *k, unsigned char *p, size_t n)
{
    unsigned char prev[16], in[16];
    memcpy(prev, k->iv, 16);
    for (size_t at = 0; at + 16 <= n; at += 16) {
        for (int j = 0; j < 16; ++j) in[j] = (unsigned char)(p[at + j] ^ prev[j]);
        vg_aes_encrypt(&k->aes, in, p + at);
        memcpy(prev, p + at, 16);
    }
}
