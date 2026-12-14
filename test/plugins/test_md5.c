/* test_md5.c - MD5 (src/plugins/md5.c): RFC 1321's test suite, the same input fed in odd pieces, inputs whose padding
 * spills into a second block (55, 56, 63, 64 and 65 bytes; digests from coreutils' md5sum), and the plain directory of
 * Cradle of Rome's res.pak as its trailer states it (checked through test_molebox.c's packages). */
#include "ptest.h"

#include "md5.h"

static int is(const void *p, size_t n, const char *want)
{
    uint8_t h[16];
    char got[33];
    vg_md5_of(p, n, h);
    for (int i = 0; i < 16; ++i) sprintf(got + 2 * i, "%02x", h[i]);
    if (strcmp(got, want)) { fprintf(stderr, "  md5 of %zu bytes: %s, %s wanted\n", n, got, want); return 0; }
    return 1;
}

int main(void)
{
    CHECK(is("", 0, "d41d8cd98f00b204e9800998ecf8427e"));
    CHECK(is("a", 1, "0cc175b9c0f1b6a831c399e269772661"));
    CHECK(is("abc", 3, "900150983cd24fb0d6963f7d28e17f72"));
    CHECK(is("message digest", 14, "f96b697d7cb7938d525a2f31aaf161d0"));
    CHECK(is("abcdefghijklmnopqrstuvwxyz", 26, "c3fcd3d76192e4007dfb496cca67e13b"));
    const char *alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    CHECK(is(alnum, 62, "d174ab98d277d9f5a5611c2c9f419d9f"));
    char digits[81];
    for (int i = 0; i < 80; ++i) digits[i] = "1234567890"[i % 10];
    CHECK(is(digits, 80, "57edf4a22be3c955ac49da2e2107b67a"));
    /* padding at the block's edge: runs of 'a' */
    char a[130];
    memset(a, 'a', sizeof a);
    CHECK(is(a, 55, "ef1772b6dff9a122358552954ad0df65"));
    CHECK(is(a, 56, "3b0c8ac703f828b04c6c197006d17218"));
    CHECK(is(a, 63, "b06521f39153d618550606be297466d5"));
    CHECK(is(a, 64, "014842d480b571495a4a0363793f7367"));
    CHECK(is(a, 65, "c743a45e0d2e6a95cb859adae0248435"));
    CHECK(is(a, 128, "e510683b3f5ffe4093d021808bc6ff70"));
    /* streamed in pieces of every size from 1 to 70: the one-call digest */
    int pieces_ok = 1;
    for (size_t step = 1; step <= 70; ++step) {
        vg_md5 m;
        uint8_t h1[16], h2[16];
        vg_md5_init(&m);
        for (size_t at = 0; at < 80; at += step) vg_md5_update(&m, digits + at, at + step <= 80 ? step : 80 - at);
        vg_md5_final(&m, h1);
        vg_md5_of(digits, 80, h2);
        if (memcmp(h1, h2, 16)) pieces_ok = 0;
    }
    CHECK(pieces_ok);
    return PTEST_DONE();
}
