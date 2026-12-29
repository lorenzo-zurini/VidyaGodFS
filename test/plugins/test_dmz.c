/* test_dmz.c - miniz's tdefl made again exactly (dmz.h) and its deflate unit (deflate.h's kind 9), against KNOWN ANSWERS
 * from miniz itself.
 *
 * The known answers: ten generated inputs (kat_input below: nothing; one byte; "abc"; 300 bytes of words; 70,000 bytes of
 * words, past the encoder's 64 KiB pieces and the 32 KiB window; 200,000 bytes of words, random runs and copies from up to
 * 32 KiB back, several blocks; 40,000 random bytes, raw blocks; 100,000 zeros, matches of 258; 5,000 bytes of "xyz";
 * 60,000 bytes where lazy matching meets a saved match, then one of 125 bytes, then a longer one: its rule that a match
 * of 128 or more is taken at once decides those)
 * compressed by miniz 3.1.2 (tdefl_compress_mem_to_heap with tdefl_create_comp_flags_from_zip_params(level, -15,
 * strategy)) at every level 0 to 10 and strategy 0 to 4, built as it ships (its x86 default runs tdefl_compress_normal at
 * level 1), and, for the DMZ_FAST rows, built with MINIZ_USE_UNALIGNED_LOADS_AND_STORES 1 (level 1 by
 * tdefl_compress_fast, as miniz 1.15, Torch's copy, does on x86; that copy makes the same streams as both builds). Each
 * stream is known here by its length and CRC-32; the encoder must make every one. Then: the encoder's state saved between
 * two pieces and restored gives the same bytes; flags with a zlib header, the Adler-32 or nondeterministic parsing are
 * refused; vgu_decode_exact_with(VGU_X_MZ) takes a miniz stream as a unit of kind 9 whose record is the flags and two
 * sizes, its cursor makes the stream again whole and at random places, and record_kept is 0; level 9's stream is named
 * 768 and level 1's two ways apart; a zlib stream stays the family's; another encoder's stream (Info-ZIP's) is refused
 * with miniz alone; bodies of another version, with flags no miniz has, or with sizes that are not the unit's, are
 * refused.
 */
#define _GNU_SOURCE
#include "psimple.h"
#include "dmz.h"
#include "dizip.h"
#include "deflate.h"
#include "zfamily.h"

#include <zlib.h>

static size_t kat_input(int which, unsigned char *p)
{
    static const size_t N[10] = { 0, 1, 3, 300, 70000, 200000, 40000, 100000, 5000, 60000 };
    static const char *const W[] = { "the ", "miniz ", "tdefl ", "probes ", "block ", "\n", "zip ", "o2r ", "torch ", "level " };
    size_t n = N[which];
    uint64_t x = 0x9E3779B97F4A7C15ull ^ (uint64_t)which;
    if (which == 9) {
        /* lazy matching's long-match rule: at p a 5-byte match is saved, at p + 1 a 125-byte one (shorter than 128, so it
         * is saved too, not taken at once), and at p + 2 a 134-byte one, which wins; then random bytes. Repeated with
         * other random strings until n */
        size_t i = 0;
        while (i + 1200 <= n) {
            unsigned char S[200], T[20];
            for (int k = 0; k < 200; k++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; S[k] = (unsigned char)(x >> 24); }
            for (int k = 0; k < 20; k++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; T[k] = (unsigned char)(x >> 24); }
            memcpy(p + i, S, 200); i += 200;                                        /* S whole */
            p[i++] = 'a'; memcpy(p + i, S, 4); i += 4;                              /* "a" S[0..4) */
            for (int k = 0; k < 30; k++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i++] = (unsigned char)(x >> 24); }
            memcpy(p + i, S + 1, 124); i += 124; memcpy(p + i, T, 10); i += 10;     /* S[1..125) T[0..10) */
            for (int k = 0; k < 30; k++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i++] = (unsigned char)(x >> 24); }
            p[i++] = 'a'; memcpy(p + i, S, 125); i += 125; memcpy(p + i, T, 20); i += 20;   /* the target */
            for (int k = 0; k < 300; k++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i++] = (unsigned char)(x >> 24); }
        }
        while (i < n) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i++] = (unsigned char)(x >> 24); }
        return n;
    }
    for (size_t i = 0; i < n;) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        if (which == 1) { p[i++] = 'q'; continue; }
        if (which == 2) { memcpy(p, "abc", 3); i = 3; continue; }
        if (which == 6) { p[i++] = (unsigned char)(x >> 24); continue; }
        if (which == 7) { p[i++] = 0; continue; }
        if (which == 8) { p[i] = (unsigned char)("xyz"[i % 3]); i++; continue; }
        unsigned r = (unsigned)(x % 100);
        if (which == 5 && r < 6 && i > 40000) { size_t b = 1 + (size_t)(x >> 20) % 32768, L = 3 + (size_t)(x >> 40) % 300; for (size_t k = 0; k < L && i < n; k++, i++) p[i] = p[i - b]; }
        else if (which == 5 && r < 12) { size_t L = 1 + (size_t)(x >> 30) % 60; for (size_t k = 0; k < L && i < n; k++, i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i] = (unsigned char)(x >> 24); } }
        else for (const char *s = W[(x >> 33) % 10]; *s && i < n; s++) p[i++] = (unsigned char)*s;
    }
    return n;
}

typedef struct kat { int input, level, strategy, fast; size_t n; uint32_t crc; } kat;
static const kat KAT[] = {
    { 0, 0, 0, 0, 5, 0x4564cc52u },
    { 0, 0, 1, 0, 5, 0x4564cc52u },
    { 0, 0, 2, 0, 5, 0x4564cc52u },
    { 0, 0, 3, 0, 5, 0x4564cc52u },
    { 0, 0, 4, 0, 5, 0x4564cc52u },
    { 0, 1, 0, 0, 2, 0x6af4413cu },
    { 0, 1, 1, 0, 2, 0x6af4413cu },
    { 0, 1, 2, 0, 2, 0x6af4413cu },
    { 0, 1, 3, 0, 2, 0x6af4413cu },
    { 0, 1, 4, 0, 2, 0x6af4413cu },
    { 0, 2, 0, 0, 2, 0x6af4413cu },
    { 0, 2, 1, 0, 2, 0x6af4413cu },
    { 0, 2, 2, 0, 2, 0x6af4413cu },
    { 0, 2, 3, 0, 2, 0x6af4413cu },
    { 0, 2, 4, 0, 2, 0x6af4413cu },
    { 0, 3, 0, 0, 2, 0x6af4413cu },
    { 0, 3, 1, 0, 2, 0x6af4413cu },
    { 0, 3, 2, 0, 2, 0x6af4413cu },
    { 0, 3, 3, 0, 2, 0x6af4413cu },
    { 0, 3, 4, 0, 2, 0x6af4413cu },
    { 0, 4, 0, 0, 2, 0x6af4413cu },
    { 0, 4, 1, 0, 2, 0x6af4413cu },
    { 0, 4, 2, 0, 2, 0x6af4413cu },
    { 0, 4, 3, 0, 2, 0x6af4413cu },
    { 0, 4, 4, 0, 2, 0x6af4413cu },
    { 0, 5, 0, 0, 2, 0x6af4413cu },
    { 0, 5, 1, 0, 2, 0x6af4413cu },
    { 0, 5, 2, 0, 2, 0x6af4413cu },
    { 0, 5, 3, 0, 2, 0x6af4413cu },
    { 0, 5, 4, 0, 2, 0x6af4413cu },
    { 0, 6, 0, 0, 2, 0x6af4413cu },
    { 0, 6, 1, 0, 2, 0x6af4413cu },
    { 0, 6, 2, 0, 2, 0x6af4413cu },
    { 0, 6, 3, 0, 2, 0x6af4413cu },
    { 0, 6, 4, 0, 2, 0x6af4413cu },
    { 0, 7, 0, 0, 2, 0x6af4413cu },
    { 0, 7, 1, 0, 2, 0x6af4413cu },
    { 0, 7, 2, 0, 2, 0x6af4413cu },
    { 0, 7, 3, 0, 2, 0x6af4413cu },
    { 0, 7, 4, 0, 2, 0x6af4413cu },
    { 0, 8, 0, 0, 2, 0x6af4413cu },
    { 0, 8, 1, 0, 2, 0x6af4413cu },
    { 0, 8, 2, 0, 2, 0x6af4413cu },
    { 0, 8, 3, 0, 2, 0x6af4413cu },
    { 0, 8, 4, 0, 2, 0x6af4413cu },
    { 0, 9, 0, 0, 2, 0x6af4413cu },
    { 0, 9, 1, 0, 2, 0x6af4413cu },
    { 0, 9, 2, 0, 2, 0x6af4413cu },
    { 0, 9, 3, 0, 2, 0x6af4413cu },
    { 0, 9, 4, 0, 2, 0x6af4413cu },
    { 0, 10, 0, 0, 2, 0x6af4413cu },
    { 0, 10, 1, 0, 2, 0x6af4413cu },
    { 0, 10, 2, 0, 2, 0x6af4413cu },
    { 0, 10, 3, 0, 2, 0x6af4413cu },
    { 0, 10, 4, 0, 2, 0x6af4413cu },
    { 1, 0, 0, 0, 6, 0x4c82b9b4u },
    { 1, 0, 1, 0, 6, 0x4c82b9b4u },
    { 1, 0, 2, 0, 6, 0x4c82b9b4u },
    { 1, 0, 3, 0, 6, 0x4c82b9b4u },
    { 1, 0, 4, 0, 6, 0x4c82b9b4u },
    { 1, 1, 0, 0, 6, 0x4c82b9b4u },
    { 1, 1, 1, 0, 6, 0x4c82b9b4u },
    { 1, 1, 2, 0, 6, 0x4c82b9b4u },
    { 1, 1, 3, 0, 6, 0x4c82b9b4u },
    { 1, 1, 4, 0, 6, 0x4c82b9b4u },
    { 1, 2, 0, 0, 6, 0x4c82b9b4u },
    { 1, 2, 1, 0, 6, 0x4c82b9b4u },
    { 1, 2, 2, 0, 6, 0x4c82b9b4u },
    { 1, 2, 3, 0, 6, 0x4c82b9b4u },
    { 1, 2, 4, 0, 6, 0x4c82b9b4u },
    { 1, 3, 0, 0, 6, 0x4c82b9b4u },
    { 1, 3, 1, 0, 6, 0x4c82b9b4u },
    { 1, 3, 2, 0, 6, 0x4c82b9b4u },
    { 1, 3, 3, 0, 6, 0x4c82b9b4u },
    { 1, 3, 4, 0, 6, 0x4c82b9b4u },
    { 1, 4, 0, 0, 6, 0x4c82b9b4u },
    { 1, 4, 1, 0, 6, 0x4c82b9b4u },
    { 1, 4, 2, 0, 6, 0x4c82b9b4u },
    { 1, 4, 3, 0, 6, 0x4c82b9b4u },
    { 1, 4, 4, 0, 6, 0x4c82b9b4u },
    { 1, 5, 0, 0, 6, 0x4c82b9b4u },
    { 1, 5, 1, 0, 6, 0x4c82b9b4u },
    { 1, 5, 2, 0, 6, 0x4c82b9b4u },
    { 1, 5, 3, 0, 6, 0x4c82b9b4u },
    { 1, 5, 4, 0, 6, 0x4c82b9b4u },
    { 1, 6, 0, 0, 6, 0x4c82b9b4u },
    { 1, 6, 1, 0, 6, 0x4c82b9b4u },
    { 1, 6, 2, 0, 6, 0x4c82b9b4u },
    { 1, 6, 3, 0, 6, 0x4c82b9b4u },
    { 1, 6, 4, 0, 6, 0x4c82b9b4u },
    { 1, 7, 0, 0, 6, 0x4c82b9b4u },
    { 1, 7, 1, 0, 6, 0x4c82b9b4u },
    { 1, 7, 2, 0, 6, 0x4c82b9b4u },
    { 1, 7, 3, 0, 6, 0x4c82b9b4u },
    { 1, 7, 4, 0, 6, 0x4c82b9b4u },
    { 1, 8, 0, 0, 6, 0x4c82b9b4u },
    { 1, 8, 1, 0, 6, 0x4c82b9b4u },
    { 1, 8, 2, 0, 6, 0x4c82b9b4u },
    { 1, 8, 3, 0, 6, 0x4c82b9b4u },
    { 1, 8, 4, 0, 6, 0x4c82b9b4u },
    { 1, 9, 0, 0, 6, 0x4c82b9b4u },
    { 1, 9, 1, 0, 6, 0x4c82b9b4u },
    { 1, 9, 2, 0, 6, 0x4c82b9b4u },
    { 1, 9, 3, 0, 6, 0x4c82b9b4u },
    { 1, 9, 4, 0, 6, 0x4c82b9b4u },
    { 1, 10, 0, 0, 6, 0x4c82b9b4u },
    { 1, 10, 1, 0, 6, 0x4c82b9b4u },
    { 1, 10, 2, 0, 6, 0x4c82b9b4u },
    { 1, 10, 3, 0, 6, 0x4c82b9b4u },
    { 1, 10, 4, 0, 6, 0x4c82b9b4u },
    { 2, 0, 0, 0, 8, 0x01c4e617u },
    { 2, 0, 1, 0, 8, 0x01c4e617u },
    { 2, 0, 2, 0, 8, 0x01c4e617u },
    { 2, 0, 3, 0, 8, 0x01c4e617u },
    { 2, 0, 4, 0, 8, 0x01c4e617u },
    { 2, 1, 0, 0, 8, 0x01c4e617u },
    { 2, 1, 1, 0, 8, 0x01c4e617u },
    { 2, 1, 2, 0, 8, 0x01c4e617u },
    { 2, 1, 3, 0, 8, 0x01c4e617u },
    { 2, 1, 4, 0, 8, 0x01c4e617u },
    { 2, 2, 0, 0, 8, 0x01c4e617u },
    { 2, 2, 1, 0, 8, 0x01c4e617u },
    { 2, 2, 2, 0, 8, 0x01c4e617u },
    { 2, 2, 3, 0, 8, 0x01c4e617u },
    { 2, 2, 4, 0, 8, 0x01c4e617u },
    { 2, 3, 0, 0, 8, 0x01c4e617u },
    { 2, 3, 1, 0, 8, 0x01c4e617u },
    { 2, 3, 2, 0, 8, 0x01c4e617u },
    { 2, 3, 3, 0, 8, 0x01c4e617u },
    { 2, 3, 4, 0, 8, 0x01c4e617u },
    { 2, 4, 0, 0, 8, 0x01c4e617u },
    { 2, 4, 1, 0, 8, 0x01c4e617u },
    { 2, 4, 2, 0, 8, 0x01c4e617u },
    { 2, 4, 3, 0, 8, 0x01c4e617u },
    { 2, 4, 4, 0, 8, 0x01c4e617u },
    { 2, 5, 0, 0, 8, 0x01c4e617u },
    { 2, 5, 1, 0, 8, 0x01c4e617u },
    { 2, 5, 2, 0, 8, 0x01c4e617u },
    { 2, 5, 3, 0, 8, 0x01c4e617u },
    { 2, 5, 4, 0, 8, 0x01c4e617u },
    { 2, 6, 0, 0, 8, 0x01c4e617u },
    { 2, 6, 1, 0, 8, 0x01c4e617u },
    { 2, 6, 2, 0, 8, 0x01c4e617u },
    { 2, 6, 3, 0, 8, 0x01c4e617u },
    { 2, 6, 4, 0, 8, 0x01c4e617u },
    { 2, 7, 0, 0, 8, 0x01c4e617u },
    { 2, 7, 1, 0, 8, 0x01c4e617u },
    { 2, 7, 2, 0, 8, 0x01c4e617u },
    { 2, 7, 3, 0, 8, 0x01c4e617u },
    { 2, 7, 4, 0, 8, 0x01c4e617u },
    { 2, 8, 0, 0, 8, 0x01c4e617u },
    { 2, 8, 1, 0, 8, 0x01c4e617u },
    { 2, 8, 2, 0, 8, 0x01c4e617u },
    { 2, 8, 3, 0, 8, 0x01c4e617u },
    { 2, 8, 4, 0, 8, 0x01c4e617u },
    { 2, 9, 0, 0, 8, 0x01c4e617u },
    { 2, 9, 1, 0, 8, 0x01c4e617u },
    { 2, 9, 2, 0, 8, 0x01c4e617u },
    { 2, 9, 3, 0, 8, 0x01c4e617u },
    { 2, 9, 4, 0, 8, 0x01c4e617u },
    { 2, 10, 0, 0, 8, 0x01c4e617u },
    { 2, 10, 1, 0, 8, 0x01c4e617u },
    { 2, 10, 2, 0, 8, 0x01c4e617u },
    { 2, 10, 3, 0, 8, 0x01c4e617u },
    { 2, 10, 4, 0, 8, 0x01c4e617u },
    { 3, 0, 0, 0, 305, 0x691f1af7u },
    { 3, 0, 1, 0, 305, 0x691f1af7u },
    { 3, 0, 2, 0, 305, 0x691f1af7u },
    { 3, 0, 3, 0, 305, 0x691f1af7u },
    { 3, 0, 4, 0, 305, 0x691f1af7u },
    { 3, 1, 0, 0, 117, 0x7fb49717u },
    { 3, 1, 1, 0, 126, 0xd51319ebu },
    { 3, 1, 2, 0, 179, 0x91a4c86au },
    { 3, 1, 3, 0, 179, 0x91a4c86au },
    { 3, 1, 4, 0, 128, 0x4a1fe403u },
    { 3, 2, 0, 0, 115, 0x5df4348cu },
    { 3, 2, 1, 0, 124, 0xdca91c22u },
    { 3, 2, 2, 0, 179, 0x91a4c86au },
    { 3, 2, 3, 0, 179, 0x91a4c86au },
    { 3, 2, 4, 0, 123, 0x1944691du },
    { 3, 3, 0, 0, 116, 0x46d2e8b1u },
    { 3, 3, 1, 0, 124, 0x51ec0367u },
    { 3, 3, 2, 0, 179, 0x91a4c86au },
    { 3, 3, 3, 0, 179, 0x91a4c86au },
    { 3, 3, 4, 0, 122, 0x35658371u },
    { 3, 4, 0, 0, 115, 0x73d67b56u },
    { 3, 4, 1, 0, 124, 0xaec7bc69u },
    { 3, 4, 2, 0, 179, 0x91a4c86au },
    { 3, 4, 3, 0, 179, 0x91a4c86au },
    { 3, 4, 4, 0, 121, 0x1a87b3c2u },
    { 3, 5, 0, 0, 115, 0x73d67b56u },
    { 3, 5, 1, 0, 124, 0xaec7bc69u },
    { 3, 5, 2, 0, 179, 0x91a4c86au },
    { 3, 5, 3, 0, 179, 0x91a4c86au },
    { 3, 5, 4, 0, 121, 0x1a87b3c2u },
    { 3, 6, 0, 0, 115, 0x73d67b56u },
    { 3, 6, 1, 0, 124, 0xaec7bc69u },
    { 3, 6, 2, 0, 179, 0x91a4c86au },
    { 3, 6, 3, 0, 179, 0x91a4c86au },
    { 3, 6, 4, 0, 121, 0x1a87b3c2u },
    { 3, 7, 0, 0, 115, 0x73d67b56u },
    { 3, 7, 1, 0, 124, 0xaec7bc69u },
    { 3, 7, 2, 0, 179, 0x91a4c86au },
    { 3, 7, 3, 0, 179, 0x91a4c86au },
    { 3, 7, 4, 0, 121, 0x1a87b3c2u },
    { 3, 8, 0, 0, 115, 0x73d67b56u },
    { 3, 8, 1, 0, 124, 0xaec7bc69u },
    { 3, 8, 2, 0, 179, 0x91a4c86au },
    { 3, 8, 3, 0, 179, 0x91a4c86au },
    { 3, 8, 4, 0, 121, 0x1a87b3c2u },
    { 3, 9, 0, 0, 115, 0x73d67b56u },
    { 3, 9, 1, 0, 124, 0xaec7bc69u },
    { 3, 9, 2, 0, 179, 0x91a4c86au },
    { 3, 9, 3, 0, 179, 0x91a4c86au },
    { 3, 9, 4, 0, 121, 0x1a87b3c2u },
    { 3, 10, 0, 0, 115, 0x73d67b56u },
    { 3, 10, 1, 0, 124, 0xaec7bc69u },
    { 3, 10, 2, 0, 179, 0x91a4c86au },
    { 3, 10, 3, 0, 179, 0x91a4c86au },
    { 3, 10, 4, 0, 121, 0x1a87b3c2u },
    { 4, 0, 0, 0, 70015, 0xdfa2bea5u },
    { 4, 0, 1, 0, 70015, 0xdfa2bea5u },
    { 4, 0, 2, 0, 70015, 0xdfa2bea5u },
    { 4, 0, 3, 0, 70015, 0xdfa2bea5u },
    { 4, 0, 4, 0, 70015, 0xdfa2bea5u },
    { 4, 1, 0, 0, 14960, 0x8aff9c99u },
    { 4, 1, 1, 0, 17236, 0xc963af55u },
    { 4, 1, 2, 0, 35953, 0xea6e02c5u },
    { 4, 1, 3, 0, 35954, 0x0e9f762du },
    { 4, 1, 4, 0, 22893, 0xca952aa1u },
    { 4, 2, 0, 0, 14108, 0x9ceab264u },
    { 4, 2, 1, 0, 15653, 0x2f88f80bu },
    { 4, 2, 2, 0, 35953, 0xea6e02c5u },
    { 4, 2, 3, 0, 35954, 0x0e9f762du },
    { 4, 2, 4, 0, 19754, 0x47f2010du },
    { 4, 3, 0, 0, 11368, 0x64514926u },
    { 4, 3, 1, 0, 11570, 0xa7299bfbu },
    { 4, 3, 2, 0, 35953, 0xea6e02c5u },
    { 4, 3, 3, 0, 35954, 0x0e9f762du },
    { 4, 3, 4, 0, 14953, 0x4c19dfbbu },
    { 4, 4, 0, 0, 12172, 0x48025248u },
    { 4, 4, 1, 0, 12445, 0x8f27e1aau },
    { 4, 4, 2, 0, 35953, 0xea6e02c5u },
    { 4, 4, 3, 0, 35954, 0x0e9f762du },
    { 4, 4, 4, 0, 15895, 0x102c5300u },
    { 4, 5, 0, 0, 11448, 0x8800a900u },
    { 4, 5, 1, 0, 11619, 0x2ee10f09u },
    { 4, 5, 2, 0, 35953, 0xea6e02c5u },
    { 4, 5, 3, 0, 35954, 0x0e9f762du },
    { 4, 5, 4, 0, 14931, 0x25a10191u },
    { 4, 6, 0, 0, 10535, 0x9a668f40u },
    { 4, 6, 1, 0, 10608, 0x8ace22e7u },
    { 4, 6, 2, 0, 35953, 0xea6e02c5u },
    { 4, 6, 3, 0, 35954, 0x0e9f762du },
    { 4, 6, 4, 0, 13465, 0x59a89d40u },
    { 4, 7, 0, 0, 10099, 0x1d2363e5u },
    { 4, 7, 1, 0, 10150, 0x44878fa5u },
    { 4, 7, 2, 0, 35953, 0xea6e02c5u },
    { 4, 7, 3, 0, 35954, 0x0e9f762du },
    { 4, 7, 4, 0, 12909, 0x57555aa1u },
    { 4, 8, 0, 0, 9960, 0x9a7dc704u },
    { 4, 8, 1, 0, 10001, 0x2d904fc7u },
    { 4, 8, 2, 0, 35953, 0xea6e02c5u },
    { 4, 8, 3, 0, 35954, 0x0e9f762du },
    { 4, 8, 4, 0, 12594, 0x6a85163eu },
    { 4, 9, 0, 0, 9887, 0xf2fe0464u },
    { 4, 9, 1, 0, 9929, 0xa3079a4bu },
    { 4, 9, 2, 0, 35953, 0xea6e02c5u },
    { 4, 9, 3, 0, 35954, 0x0e9f762du },
    { 4, 9, 4, 0, 12453, 0x8b0d21d9u },
    { 4, 10, 0, 0, 9887, 0xf2fe0464u },
    { 4, 10, 1, 0, 9929, 0xa3079a4bu },
    { 4, 10, 2, 0, 35953, 0xea6e02c5u },
    { 4, 10, 3, 0, 35954, 0x0e9f762du },
    { 4, 10, 4, 0, 12453, 0x8b0d21d9u },
    { 5, 0, 0, 0, 200035, 0x1c2d141du },
    { 5, 0, 1, 0, 200035, 0x1c2d141du },
    { 5, 0, 2, 0, 200035, 0x1c2d141du },
    { 5, 0, 3, 0, 200035, 0x1c2d141du },
    { 5, 0, 4, 0, 200035, 0x1c2d141du },
    { 5, 1, 0, 0, 69317, 0xfc2d8d94u },
    { 5, 1, 1, 0, 71853, 0x8cc48e24u },
    { 5, 1, 2, 0, 154008, 0x22aea5ffu },
    { 5, 1, 3, 0, 154014, 0x5e877079u },
    { 5, 1, 4, 0, 75264, 0x2f892e8eu },
    { 5, 2, 0, 0, 66352, 0x3f8a6399u },
    { 5, 2, 1, 0, 67821, 0x00a17d6eu },
    { 5, 2, 2, 0, 154008, 0x22aea5ffu },
    { 5, 2, 3, 0, 154014, 0x5e877079u },
    { 5, 2, 4, 0, 70126, 0x53bda16cu },
    { 5, 3, 0, 0, 60584, 0x6b8c3eeeu },
    { 5, 3, 1, 0, 60976, 0x1075e61au },
    { 5, 3, 2, 0, 154008, 0x22aea5ffu },
    { 5, 3, 3, 0, 154014, 0x5e877079u },
    { 5, 3, 4, 0, 62584, 0xbc17ce3cu },
    { 5, 4, 0, 0, 61658, 0xce3b7692u },
    { 5, 4, 1, 0, 62282, 0x7bb22cb1u },
    { 5, 4, 2, 0, 154008, 0x22aea5ffu },
    { 5, 4, 3, 0, 154014, 0x5e877079u },
    { 5, 4, 4, 0, 63744, 0x989502b1u },
    { 5, 5, 0, 0, 59970, 0xd197667cu },
    { 5, 5, 1, 0, 60545, 0x626b5cc7u },
    { 5, 5, 2, 0, 154008, 0x22aea5ffu },
    { 5, 5, 3, 0, 154014, 0x5e877079u },
    { 5, 5, 4, 0, 61902, 0x00d5cbe7u },
    { 5, 6, 0, 0, 58057, 0xb6cb8b18u },
    { 5, 6, 1, 0, 58480, 0xf5c61cbau },
    { 5, 6, 2, 0, 154008, 0x22aea5ffu },
    { 5, 6, 3, 0, 154014, 0x5e877079u },
    { 5, 6, 4, 0, 59706, 0xcab5978eu },
    { 5, 7, 0, 0, 57003, 0x6641694au },
    { 5, 7, 1, 0, 57414, 0x341d3d9eu },
    { 5, 7, 2, 0, 154008, 0x22aea5ffu },
    { 5, 7, 3, 0, 154014, 0x5e877079u },
    { 5, 7, 4, 0, 58623, 0xcb631187u },
    { 5, 8, 0, 0, 56418, 0xf705ddfdu },
    { 5, 8, 1, 0, 56817, 0x3d42d674u },
    { 5, 8, 2, 0, 154008, 0x22aea5ffu },
    { 5, 8, 3, 0, 154014, 0x5e877079u },
    { 5, 8, 4, 0, 58036, 0xffeabc2eu },
    { 5, 9, 0, 0, 56414, 0xa86caf4eu },
    { 5, 9, 1, 0, 56811, 0xf76db971u },
    { 5, 9, 2, 0, 154008, 0x22aea5ffu },
    { 5, 9, 3, 0, 154014, 0x5e877079u },
    { 5, 9, 4, 0, 58032, 0x981c2db1u },
    { 5, 10, 0, 0, 56414, 0xa86caf4eu },
    { 5, 10, 1, 0, 56811, 0xf76db971u },
    { 5, 10, 2, 0, 154008, 0x22aea5ffu },
    { 5, 10, 3, 0, 154014, 0x5e877079u },
    { 5, 10, 4, 0, 58032, 0x981c2db1u },
    { 6, 0, 0, 0, 40010, 0xe5d850bdu },
    { 6, 0, 1, 0, 40010, 0xe5d850bdu },
    { 6, 0, 2, 0, 40010, 0xe5d850bdu },
    { 6, 0, 3, 0, 40010, 0xe5d850bdu },
    { 6, 0, 4, 0, 40010, 0xe5d850bdu },
    { 6, 1, 0, 0, 40010, 0xe5d850bdu },
    { 6, 1, 1, 0, 40010, 0xe5d850bdu },
    { 6, 1, 2, 0, 40010, 0xe5d850bdu },
    { 6, 1, 3, 0, 40010, 0xe5d850bdu },
    { 6, 1, 4, 0, 40010, 0xe5d850bdu },
    { 6, 2, 0, 0, 40010, 0xe5d850bdu },
    { 6, 2, 1, 0, 40010, 0xe5d850bdu },
    { 6, 2, 2, 0, 40010, 0xe5d850bdu },
    { 6, 2, 3, 0, 40010, 0xe5d850bdu },
    { 6, 2, 4, 0, 40010, 0xe5d850bdu },
    { 6, 3, 0, 0, 40010, 0xe5d850bdu },
    { 6, 3, 1, 0, 40010, 0xe5d850bdu },
    { 6, 3, 2, 0, 40010, 0xe5d850bdu },
    { 6, 3, 3, 0, 40010, 0xe5d850bdu },
    { 6, 3, 4, 0, 40010, 0xe5d850bdu },
    { 6, 4, 0, 0, 40010, 0xe5d850bdu },
    { 6, 4, 1, 0, 40010, 0xe5d850bdu },
    { 6, 4, 2, 0, 40010, 0xe5d850bdu },
    { 6, 4, 3, 0, 40010, 0xe5d850bdu },
    { 6, 4, 4, 0, 40010, 0xe5d850bdu },
    { 6, 5, 0, 0, 40010, 0xe5d850bdu },
    { 6, 5, 1, 0, 40010, 0xe5d850bdu },
    { 6, 5, 2, 0, 40010, 0xe5d850bdu },
    { 6, 5, 3, 0, 40010, 0xe5d850bdu },
    { 6, 5, 4, 0, 40010, 0xe5d850bdu },
    { 6, 6, 0, 0, 40010, 0xe5d850bdu },
    { 6, 6, 1, 0, 40010, 0xe5d850bdu },
    { 6, 6, 2, 0, 40010, 0xe5d850bdu },
    { 6, 6, 3, 0, 40010, 0xe5d850bdu },
    { 6, 6, 4, 0, 40010, 0xe5d850bdu },
    { 6, 7, 0, 0, 40010, 0xe5d850bdu },
    { 6, 7, 1, 0, 40010, 0xe5d850bdu },
    { 6, 7, 2, 0, 40010, 0xe5d850bdu },
    { 6, 7, 3, 0, 40010, 0xe5d850bdu },
    { 6, 7, 4, 0, 40010, 0xe5d850bdu },
    { 6, 8, 0, 0, 40010, 0xe5d850bdu },
    { 6, 8, 1, 0, 40010, 0xe5d850bdu },
    { 6, 8, 2, 0, 40010, 0xe5d850bdu },
    { 6, 8, 3, 0, 40010, 0xe5d850bdu },
    { 6, 8, 4, 0, 40010, 0xe5d850bdu },
    { 6, 9, 0, 0, 40010, 0xe5d850bdu },
    { 6, 9, 1, 0, 40010, 0xe5d850bdu },
    { 6, 9, 2, 0, 40010, 0xe5d850bdu },
    { 6, 9, 3, 0, 40010, 0xe5d850bdu },
    { 6, 9, 4, 0, 40010, 0xe5d850bdu },
    { 6, 10, 0, 0, 40010, 0xe5d850bdu },
    { 6, 10, 1, 0, 40010, 0xe5d850bdu },
    { 6, 10, 2, 0, 40010, 0xe5d850bdu },
    { 6, 10, 3, 0, 40010, 0xe5d850bdu },
    { 6, 10, 4, 0, 40010, 0xe5d850bdu },
    { 7, 0, 0, 0, 100020, 0xdd1d5a85u },
    { 7, 0, 1, 0, 100020, 0xdd1d5a85u },
    { 7, 0, 2, 0, 100020, 0xdd1d5a85u },
    { 7, 0, 3, 0, 100020, 0xdd1d5a85u },
    { 7, 0, 4, 0, 100020, 0xdd1d5a85u },
    { 7, 1, 0, 0, 114, 0x29ab01dbu },
    { 7, 1, 1, 0, 114, 0x29ab01dbu },
    { 7, 1, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 1, 3, 0, 114, 0x29ab01dbu },
    { 7, 1, 4, 0, 635, 0xef4fe933u },
    { 7, 2, 0, 0, 114, 0x29ab01dbu },
    { 7, 2, 1, 0, 114, 0x29ab01dbu },
    { 7, 2, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 2, 3, 0, 114, 0x29ab01dbu },
    { 7, 2, 4, 0, 635, 0xef4fe933u },
    { 7, 3, 0, 0, 114, 0x29ab01dbu },
    { 7, 3, 1, 0, 114, 0x29ab01dbu },
    { 7, 3, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 3, 3, 0, 114, 0x29ab01dbu },
    { 7, 3, 4, 0, 635, 0xef4fe933u },
    { 7, 4, 0, 0, 114, 0x29ab01dbu },
    { 7, 4, 1, 0, 114, 0x29ab01dbu },
    { 7, 4, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 4, 3, 0, 114, 0x29ab01dbu },
    { 7, 4, 4, 0, 635, 0xef4fe933u },
    { 7, 5, 0, 0, 114, 0x29ab01dbu },
    { 7, 5, 1, 0, 114, 0x29ab01dbu },
    { 7, 5, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 5, 3, 0, 114, 0x29ab01dbu },
    { 7, 5, 4, 0, 635, 0xef4fe933u },
    { 7, 6, 0, 0, 114, 0x29ab01dbu },
    { 7, 6, 1, 0, 114, 0x29ab01dbu },
    { 7, 6, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 6, 3, 0, 114, 0x29ab01dbu },
    { 7, 6, 4, 0, 635, 0xef4fe933u },
    { 7, 7, 0, 0, 114, 0x29ab01dbu },
    { 7, 7, 1, 0, 114, 0x29ab01dbu },
    { 7, 7, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 7, 3, 0, 114, 0x29ab01dbu },
    { 7, 7, 4, 0, 635, 0xef4fe933u },
    { 7, 8, 0, 0, 114, 0x29ab01dbu },
    { 7, 8, 1, 0, 114, 0x29ab01dbu },
    { 7, 8, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 8, 3, 0, 114, 0x29ab01dbu },
    { 7, 8, 4, 0, 635, 0xef4fe933u },
    { 7, 9, 0, 0, 114, 0x29ab01dbu },
    { 7, 9, 1, 0, 114, 0x29ab01dbu },
    { 7, 9, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 9, 3, 0, 114, 0x29ab01dbu },
    { 7, 9, 4, 0, 635, 0xef4fe933u },
    { 7, 10, 0, 0, 114, 0x29ab01dbu },
    { 7, 10, 1, 0, 114, 0x29ab01dbu },
    { 7, 10, 2, 0, 12547, 0x4e70f4e8u },
    { 7, 10, 3, 0, 114, 0x29ab01dbu },
    { 7, 10, 4, 0, 635, 0xef4fe933u },
    { 8, 0, 0, 0, 5005, 0xefaa9c00u },
    { 8, 0, 1, 0, 5005, 0xefaa9c00u },
    { 8, 0, 2, 0, 5005, 0xefaa9c00u },
    { 8, 0, 3, 0, 5005, 0xefaa9c00u },
    { 8, 0, 4, 0, 5005, 0xefaa9c00u },
    { 8, 1, 0, 0, 24, 0x6795bb7cu },
    { 8, 1, 1, 0, 24, 0x6795bb7cu },
    { 8, 1, 2, 0, 1262, 0x5781ea23u },
    { 8, 1, 3, 0, 1262, 0x5781ea23u },
    { 8, 1, 4, 0, 39, 0xc89aec13u },
    { 8, 2, 0, 0, 24, 0x6795bb7cu },
    { 8, 2, 1, 0, 24, 0x6795bb7cu },
    { 8, 2, 2, 0, 1262, 0x5781ea23u },
    { 8, 2, 3, 0, 1262, 0x5781ea23u },
    { 8, 2, 4, 0, 39, 0xc89aec13u },
    { 8, 3, 0, 0, 24, 0x6795bb7cu },
    { 8, 3, 1, 0, 24, 0x6795bb7cu },
    { 8, 3, 2, 0, 1262, 0x5781ea23u },
    { 8, 3, 3, 0, 1262, 0x5781ea23u },
    { 8, 3, 4, 0, 39, 0xc89aec13u },
    { 8, 4, 0, 0, 24, 0x6795bb7cu },
    { 8, 4, 1, 0, 24, 0x6795bb7cu },
    { 8, 4, 2, 0, 1262, 0x5781ea23u },
    { 8, 4, 3, 0, 1262, 0x5781ea23u },
    { 8, 4, 4, 0, 39, 0xc89aec13u },
    { 8, 5, 0, 0, 24, 0x6795bb7cu },
    { 8, 5, 1, 0, 24, 0x6795bb7cu },
    { 8, 5, 2, 0, 1262, 0x5781ea23u },
    { 8, 5, 3, 0, 1262, 0x5781ea23u },
    { 8, 5, 4, 0, 39, 0xc89aec13u },
    { 8, 6, 0, 0, 24, 0x6795bb7cu },
    { 8, 6, 1, 0, 24, 0x6795bb7cu },
    { 8, 6, 2, 0, 1262, 0x5781ea23u },
    { 8, 6, 3, 0, 1262, 0x5781ea23u },
    { 8, 6, 4, 0, 39, 0xc89aec13u },
    { 8, 7, 0, 0, 24, 0x6795bb7cu },
    { 8, 7, 1, 0, 24, 0x6795bb7cu },
    { 8, 7, 2, 0, 1262, 0x5781ea23u },
    { 8, 7, 3, 0, 1262, 0x5781ea23u },
    { 8, 7, 4, 0, 39, 0xc89aec13u },
    { 8, 8, 0, 0, 24, 0x6795bb7cu },
    { 8, 8, 1, 0, 24, 0x6795bb7cu },
    { 8, 8, 2, 0, 1262, 0x5781ea23u },
    { 8, 8, 3, 0, 1262, 0x5781ea23u },
    { 8, 8, 4, 0, 39, 0xc89aec13u },
    { 8, 9, 0, 0, 24, 0x6795bb7cu },
    { 8, 9, 1, 0, 24, 0x6795bb7cu },
    { 8, 9, 2, 0, 1262, 0x5781ea23u },
    { 8, 9, 3, 0, 1262, 0x5781ea23u },
    { 8, 9, 4, 0, 39, 0xc89aec13u },
    { 8, 10, 0, 0, 24, 0x6795bb7cu },
    { 8, 10, 1, 0, 24, 0x6795bb7cu },
    { 8, 10, 2, 0, 1262, 0x5781ea23u },
    { 8, 10, 3, 0, 1262, 0x5781ea23u },
    { 8, 10, 4, 0, 39, 0xc89aec13u },
    { 0, 1, 0, 1, 2, 0x6af4413cu },
    { 0, 1, 2, 1, 2, 0x6af4413cu },
    { 0, 1, 4, 1, 2, 0x6af4413cu },
    { 1, 1, 0, 1, 6, 0x4c82b9b4u },
    { 1, 1, 2, 1, 6, 0x4c82b9b4u },
    { 1, 1, 4, 1, 6, 0x4c82b9b4u },
    { 2, 1, 0, 1, 8, 0x01c4e617u },
    { 2, 1, 2, 1, 8, 0x01c4e617u },
    { 2, 1, 4, 1, 8, 0x01c4e617u },
    { 3, 1, 0, 1, 121, 0x2744de5eu },
    { 3, 1, 2, 1, 179, 0x91a4c86au },
    { 3, 1, 4, 1, 133, 0x32e5428bu },
    { 4, 1, 0, 1, 16266, 0x61fe7d3du },
    { 4, 1, 2, 1, 35953, 0xea6e02c5u },
    { 4, 1, 4, 1, 24059, 0xb9b6f49eu },
    { 5, 1, 0, 1, 77863, 0x487fe8cfu },
    { 5, 1, 2, 1, 154008, 0x22aea5ffu },
    { 5, 1, 4, 1, 83763, 0x515e45ebu },
    { 6, 1, 0, 1, 40045, 0x80fa2a64u },
    { 6, 1, 2, 1, 40010, 0xe5d850bdu },
    { 6, 1, 4, 1, 42178, 0x5d546b29u },
    { 7, 1, 0, 1, 476, 0x305216c4u },
    { 7, 1, 2, 1, 12547, 0x4e70f4e8u },
    { 7, 1, 4, 1, 992, 0x88431392u },
    { 8, 1, 0, 1, 46, 0x745fbf80u },
    { 8, 1, 2, 1, 1262, 0x5781ea23u },
    { 8, 1, 4, 1, 55, 0xcd4f39b0u },
    { 9, 0, 0, 0, 60010, 0x952c2959u },
    { 9, 0, 1, 0, 60010, 0x952c2959u },
    { 9, 0, 2, 0, 60010, 0x952c2959u },
    { 9, 0, 3, 0, 60010, 0x952c2959u },
    { 9, 0, 4, 0, 60010, 0x952c2959u },
    { 9, 1, 0, 0, 42443, 0x2f4ec844u },
    { 9, 1, 1, 0, 42441, 0xbd04a67eu },
    { 9, 1, 2, 0, 60010, 0x952c2959u },
    { 9, 1, 3, 0, 60010, 0x952c2959u },
    { 9, 1, 4, 0, 44664, 0xb6112f22u },
    { 9, 2, 0, 0, 42292, 0xc734fddfu },
    { 9, 2, 1, 0, 42456, 0x5b41df61u },
    { 9, 2, 2, 0, 60010, 0x952c2959u },
    { 9, 2, 3, 0, 60010, 0x952c2959u },
    { 9, 2, 4, 0, 44524, 0x3cd5d5d2u },
    { 9, 3, 0, 0, 42292, 0xc734fddfu },
    { 9, 3, 1, 0, 42458, 0xd29c662bu },
    { 9, 3, 2, 0, 60010, 0x952c2959u },
    { 9, 3, 3, 0, 60010, 0x952c2959u },
    { 9, 3, 4, 0, 44524, 0x3cd5d5d2u },
    { 9, 4, 0, 0, 42274, 0x8a6e16f2u },
    { 9, 4, 1, 0, 42383, 0x5cbf7f01u },
    { 9, 4, 2, 0, 60010, 0x952c2959u },
    { 9, 4, 3, 0, 60010, 0x952c2959u },
    { 9, 4, 4, 0, 44509, 0x756ff8afu },
    { 9, 5, 0, 0, 42274, 0x8a6e16f2u },
    { 9, 5, 1, 0, 42383, 0x5cbf7f01u },
    { 9, 5, 2, 0, 60010, 0x952c2959u },
    { 9, 5, 3, 0, 60010, 0x952c2959u },
    { 9, 5, 4, 0, 44509, 0x756ff8afu },
    { 9, 6, 0, 0, 42274, 0x8a6e16f2u },
    { 9, 6, 1, 0, 42383, 0x5cbf7f01u },
    { 9, 6, 2, 0, 60010, 0x952c2959u },
    { 9, 6, 3, 0, 60010, 0x952c2959u },
    { 9, 6, 4, 0, 44509, 0x756ff8afu },
    { 9, 7, 0, 0, 42274, 0x8a6e16f2u },
    { 9, 7, 1, 0, 42383, 0x5cbf7f01u },
    { 9, 7, 2, 0, 60010, 0x952c2959u },
    { 9, 7, 3, 0, 60010, 0x952c2959u },
    { 9, 7, 4, 0, 44509, 0x756ff8afu },
    { 9, 8, 0, 0, 42274, 0x8a6e16f2u },
    { 9, 8, 1, 0, 42383, 0x5cbf7f01u },
    { 9, 8, 2, 0, 60010, 0x952c2959u },
    { 9, 8, 3, 0, 60010, 0x952c2959u },
    { 9, 8, 4, 0, 44509, 0x756ff8afu },
    { 9, 9, 0, 0, 42274, 0x8a6e16f2u },
    { 9, 9, 1, 0, 42383, 0x5cbf7f01u },
    { 9, 9, 2, 0, 60010, 0x952c2959u },
    { 9, 9, 3, 0, 60010, 0x952c2959u },
    { 9, 9, 4, 0, 44509, 0x756ff8afu },
    { 9, 10, 0, 0, 42274, 0x8a6e16f2u },
    { 9, 10, 1, 0, 42383, 0x5cbf7f01u },
    { 9, 10, 2, 0, 60010, 0x952c2959u },
    { 9, 10, 3, 0, 60010, 0x952c2959u },
    { 9, 10, 4, 0, 44509, 0x756ff8afu },
    { 9, 1, 0, 1, 42483, 0xf7317b8eu },
    { 9, 1, 2, 1, 60010, 0x952c2959u },
    { 9, 1, 4, 1, 44708, 0xb7ee5d88u },
};

typedef struct mpull { const unsigned char *p; uint64_t n, at; } mpull;
static int mpull_fn(void *ctx, uint8_t *buf, size_t n)
{
    mpull *m = ctx;
    if (n > m->n - m->at) return -1;
    memcpy(buf, m->p + m->at, n);
    m->at += n;
    return 0;
}

static unsigned char *encode(uint32_t flags, const unsigned char *d, size_t n, size_t *on)
{
    mpull m = { d, n, 0 };
    dmz *e = dmz_new(flags, n, mpull_fn, &m);
    ptest_buf o = { 0 };
    int r = -1;
    for (;;) { const uint8_t *q; size_t k; if (!e || (r = dmz_more(e, &q, &k)) <= 0) break; b_put(&o, q, k); }
    CHECK(e != NULL && r == 0 && (!e || dmz_out_pos(e) == o.n));
    dmz_free(e);
    *on = o.n;
    return o.p ? o.p : calloc(1, 1);
}

static unsigned char *inputs[10];
static size_t ninput[10];

static void case_known_answers(void)
{
    size_t bad = 0, n = sizeof KAT / sizeof KAT[0];
    for (size_t i = 0; i < n; i++) {
        const kat *k = &KAT[i];
        uint32_t fl = dmz_level_flags(k->level, k->strategy) | (k->fast ? DMZ_FAST : 0);
        size_t on = 0;
        unsigned char *o = encode(fl, inputs[k->input], ninput[k->input], &on);
        uint32_t c = (uint32_t)crc32(0, o, (uInt)on);
        if (on != k->n || c != k->crc) {
            if (bad++ < 8) fprintf(stderr, "  input %d level %d strategy %d%s: %zu bytes crc %08x, miniz %zu crc %08x\n", k->input, k->level,
                                   k->strategy, k->fast ? " fast" : "", on, c, k->n, k->crc);
        }
        /* every stream inflates to its input */
        if (k->strategy == 0) {
            unsigned char *back = malloc(ninput[k->input] + 1);
            z_stream z;
            memset(&z, 0, sizeof z);
            inflateInit2(&z, -15);
            z.next_in = o; z.avail_in = (uInt)on; z.next_out = back; z.avail_out = (uInt)ninput[k->input] + 1;
            int r = inflate(&z, Z_FINISH);
            CHECK(r == Z_STREAM_END && z.total_out == ninput[k->input] && memcmp(back, inputs[k->input], ninput[k->input]) == 0);
            inflateEnd(&z);
            free(back);
        }
        free(o);
    }
    CHECK(bad == 0);
    fprintf(stderr, "  known answers: %zu streams, %zu differ\n", n, bad);
    /* the level table and the flags miniz gives a level */
    CHECK(dmz_level_flags(9, DMZ_DEFAULT) == 768 && dmz_level_flags(10, DMZ_DEFAULT) == 1500 && dmz_level_flags(6, DMZ_DEFAULT) == 128);
    /* (miniz quirks: level -1 is level 6's probes with greedy parsing, since -1 <= 3; level 0 is greedy and raw) */
    CHECK(dmz_level_flags(-1, DMZ_DEFAULT) == (128 | DMZ_GREEDY) && dmz_level_flags(3, DMZ_DEFAULT) == (32 | DMZ_GREEDY) && dmz_level_flags(4, DMZ_DEFAULT) == 16);
    CHECK(dmz_level_flags(0, DMZ_DEFAULT) == (DMZ_GREEDY | DMZ_RAW) && dmz_level_flags(6, DMZ_FILTERED) == (128 | DMZ_FILTER));
    CHECK(dmz_level_flags(6, DMZ_HUFFMAN_ONLY) == 0 && dmz_level_flags(6, DMZ_RLE_STRATEGY) == (128 | DMZ_RLE) && dmz_level_flags(6, DMZ_FIXED) == (128 | DMZ_STATIC));
    /* flags no raw miniz stream has */
    static const uint32_t no[] = { 0x1000, 0x2000, 0x8000, 0x200000, 768 | 0x1000 };
    for (size_t i = 0; i < sizeof no / sizeof no[0]; i++) {
        mpull m = { inputs[3], ninput[3], 0 };
        CHECK(!dmz_makes(no[i]));
        dmz *e = dmz_new(no[i], ninput[3], mpull_fn, &m);
        CHECK(e == NULL);
        dmz_free(e);
    }
}

/* the state saved after each of the first pieces and restored: the rest of the stream the same */
static void case_snapshots(void)
{
    static const uint32_t F[] = { 768, 1 | DMZ_GREEDY | DMZ_FAST, 128 | DMZ_RLE };
    for (size_t f = 0; f < 3; f++) {
        const unsigned char *d = inputs[5];
        size_t n = ninput[5], wn = 0;
        unsigned char *whole = encode(F[f], d, n, &wn);
        mpull m = { d, n, 0 };
        dmz *e = dmz_new(F[f], n, mpull_fn, &m);
        dmz_snap *snap[4] = { 0 };
        for (int i = 0; i < 4; i++) {
            const uint8_t *q; size_t k;
            snap[i] = dmz_save(e);
            if (dmz_more(e, &q, &k) <= 0) break;
        }
        dmz_free(e);
        for (int i = 0; i < 4 && snap[i]; i++) {
            mpull m2 = { d, n, dmz_snap_pull_from(snap[i]) };
            dmz *r = dmz_restore(snap[i], mpull_fn, &m2);
            uint64_t from = dmz_snap_out_pos(snap[i]);
            ptest_buf o = { 0 };
            for (;;) { const uint8_t *q; size_t k; int x = dmz_more(r, &q, &k); if (x <= 0) break; b_put(&o, q, k); }
            CHECK(from + o.n == wn && (o.n == 0 || memcmp(o.p, whole + from, o.n) == 0));
            free(o.p);
            dmz_free(r);
            dmz_snap_free(snap[i]);
        }
        free(whole);
    }
}

/* ---- the unit ------------------------------------------------------------------------------------------------- */

typedef struct unit_run { ptest_buf content, record; vgu_decode_result res; char err[512]; int rc; } unit_run;

/* which: 0 vgu_decode_exact_with(MZ | 7Z | IZIP), 1 miniz alone (and the family, always first) */
static void decode_unit(const unsigned char *s, size_t n, int which, unit_run *u)
{
    memset(u, 0, sizeof *u);
    ptest_mem cm;
    vg_reader c = ptest_reader(&cm, s, n);
    vg_writer cw = ptest_writer(&u->content), rw = ptest_writer(&u->record);
    vgz_search *zs = vgz_search_new();
    vgu_decode_args a = { &c, 0, n, 1ull << 32, NULL, 0, &cw, &rw, 0, NULL, NULL, zs, NULL, NULL, NULL, NULL };
    u->rc = vgu_decode_exact_with(&a, which == 1 ? VGU_X_MZ : VGU_X_MZ | VGU_X_7Z | VGU_X_IZIP, &u->res, u->err, sizeof u->err);
    vgz_search_free(zs);
}

static int rebuild_unit(const unsigned char *rec, size_t rn, const unit_run *u, const unsigned char *s, size_t n, char *err, size_t errlen)
{
    ptest_mem cm, rm;
    vg_reader c = ptest_reader(&cm, u->content.p, u->content.n), r = ptest_reader(&rm, rec, rn);
    vgu_cursor *cur = vgu_cursor_new();
    int ok = vgu_check(cur, &r, 0, rn, err, errlen) == VG_OK;
    vgu_unit un = { 0, rn, 0, u->content.n, 0, n, u->res.used, NULL, 0, NULL };
    ok = ok && vgu_cursor_open(cur, &c, &r, &un, err, errlen) == VG_OK;
    unsigned char *o = malloc(n ? n : 1);
    ok = ok && vgu_cursor_read(cur, 0, o, n, err, errlen) == VG_OK && memcmp(o, s, n) == 0;
    for (int i = 0; ok && i < 40 && n; i++) {
        uint64_t at = ps_rnd() % n;
        size_t k = (size_t)(ps_rnd() % 20000) + 1;
        if (k > n - at) k = (size_t)(n - at);
        ok = vgu_cursor_read(cur, at, o, k, err, errlen) == VG_OK && memcmp(o, s + at, k) == 0;
    }
    free(o);
    vgu_cursor_free(cur);
    return ok;
}

static void case_unit(void)
{
    /* level 9, the default, 10, level 1 both ways and level 0, over three inputs, with a tail of 3 bytes */
    static const uint32_t F[] = { 768, 128, 1500, 1 | DMZ_GREEDY, 1 | DMZ_GREEDY | DMZ_FAST, DMZ_RAW };
    static const int IN[] = { 3, 5, 8 };
    for (size_t t = 0; t < sizeof F / sizeof F[0]; t++) {
        for (int j = 0; j < 3; j++) {
            int in = IN[j];
            size_t n = 0, cn = ninput[in];
            unsigned char *s = encode(F[t], inputs[in], cn, &n);
            unsigned char *st = malloc(n + 3);
            memcpy(st, s, n);
            memcpy(st + n, "abc", 3);
            unit_run u;
            decode_unit(st, n + 3, 0, &u);
            CHECK(u.rc == VG_OK);
            if (u.rc != VG_OK) fprintf(stderr, "  flags %u input %d: %s\n", F[t], in, u.err);
            /* (the family, tried first, may make the same bytes: 300 bytes of words, "xyz", raw blocks; then it names the unit) */
            int fam = u.res.kind == VGU_FAMILY;
            CHECK(u.res.kind == VGU_MINIZ || (fam && (F[t] == DMZ_RAW || in == 3 || in == 8)));
            if (!(u.res.kind == VGU_MINIZ || (fam && (F[t] == DMZ_RAW || in == 3 || in == 8)))) fprintf(stderr, "  flags %u input %d: kind %d\n", F[t], in, u.res.kind);
            CHECK(u.res.used == n && u.res.produced == cn && u.content.n == cn && memcmp(u.content.p, inputs[in], cn) == 0);
            if (u.res.kind == VGU_MINIZ) {
                CHECK(u.record.n > 0 && u.record.p[1] == DMZ_VERSION && u.record.n <= 1 + 1 + 3 + 2 * 4 + 3 && u.res.record_end == u.record.n);
                ptest_mem km;
                vg_reader kr = ptest_reader(&km, u.record.p, u.record.n);
                CHECK(vgu_record_kept(&kr, 0, u.record.n) == 0);
            }
            CHECK(memcmp(u.record.p + u.record.n - 3, "abc", 3) == 0);
            char err[256] = "";
            CHECK(rebuild_unit(u.record.p, u.record.n, &u, st, n + 3, err, sizeof err));
            free(u.content.p); free(u.record.p); free(st); free(s);
        }
    }
    /* the flags each stream is named by (input 5: no other level makes the same stream) */
    {
        static const uint32_t W[] = { 768, 128, 1 | DMZ_GREEDY, 1 | DMZ_GREEDY | DMZ_FAST, 6 | DMZ_GREEDY, 256 };
        for (size_t i = 0; i < sizeof W / sizeof W[0]; i++) {
            size_t n = 0;
            unsigned char *s = encode(W[i], inputs[5], ninput[5], &n);
            unit_run u;
            decode_unit(s, n, 1, &u);
            uint64_t fl = 0;
            size_t k = 2;
            for (int sh = 0; u.rc == VG_OK && sh < 35 && k < u.record.n; sh += 7) { fl |= (uint64_t)(u.record.p[k] & 127) << sh; if (!(u.record.p[k++] & 128)) break; }
            CHECK(u.rc == VG_OK && u.res.kind == VGU_MINIZ && fl == W[i]);
            if (u.rc != VG_OK || fl != W[i]) fprintf(stderr, "  flags %u named %llu: %s\n", W[i], (unsigned long long)fl, u.err);
            free(u.content.p); free(u.record.p); free(s);
        }
    }
    /* a zlib stream stays the family's */
    {
        size_t n = ninput[5];
        uLongf zn = compressBound(n);
        unsigned char *z = malloc(zn);
        z_stream zs;
        memset(&zs, 0, sizeof zs);
        deflateInit2(&zs, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        zs.next_in = inputs[5]; zs.avail_in = (uInt)n; zs.next_out = z; zs.avail_out = (uInt)zn;
        deflate(&zs, Z_FINISH);
        size_t used = zs.total_out;
        deflateEnd(&zs);
        unit_run u;
        decode_unit(z, used, 1, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_FAMILY);
        free(u.content.p); free(u.record.p); free(z);
    }
    /* Info-ZIP's stream (Paradox's setting): miniz alone refuses it, naming miniz; with Info-ZIP it is Info-ZIP's */
    {
        dizip_params p = { 5, 14, 14, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        mpull m = { inputs[5], ninput[5], 0 };
        dizip *e = dizip_new(&p, ninput[5], NULL, mpull_fn, &m);
        ptest_buf o = { 0 };
        for (;;) { const uint8_t *q; size_t k; if (!e || dizip_more(e, &q, &k) <= 0) break; b_put(&o, q, k); }
        dizip_free(e);
        unit_run u;
        decode_unit(o.p, o.n, 1, &u);
        CHECK(u.rc == VG_ERR && strstr(u.err, "miniz"));
        free(u.content.p); free(u.record.p);
        decode_unit(o.p, o.n, 0, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_IZIP);
        free(u.content.p); free(u.record.p); free(o.p);
    }
    /* bodies that are not this build's: another version, flags no miniz has, sizes that are not the unit's, flags of
     * another level (the stream comes out other bytes) */
    {
        size_t n = 0;
        unsigned char *s = encode(768, inputs[5], ninput[5], &n);
        unit_run u;
        decode_unit(s, n, 1, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_MINIZ && u.record.p[2] == 0x80 && u.record.p[3] == 0x06);
        char err[256] = "";
        ptest_buf r = { 0 };
        b_put(&r, u.record.p, u.record.n);
        r.p[1] = DMZ_VERSION + 1;
        CHECK(!rebuild_unit(r.p, r.n, &u, s, n, err, sizeof err) && strstr(err, "version"));
        r.p[1] = DMZ_VERSION; r.p[3] = 0x26;   /* (768 | TDEFL_WRITE_ZLIB_HEADER) */
        CHECK(!rebuild_unit(r.p, r.n, &u, s, n, err, sizeof err) && strstr(err, "flags this build does not make"));
        r.p[3] = 0x04;   /* (512: level 8) */
        CHECK(!rebuild_unit(r.p, r.n, &u, s, n, err, sizeof err));
        r.p[3] = 0x06;
        CHECK(rebuild_unit(r.p, r.n, &u, s, n, err, sizeof err));
        r.p[r.n - 1] ^= 1;   /* (the stream's own size) */
        CHECK(!rebuild_unit(r.p, r.n, &u, s, n, err, sizeof err));
        free(r.p); free(u.content.p); free(u.record.p); free(s);
    }
}

int main(void)
{
    for (int i = 0; i < 10; i++) { inputs[i] = malloc(200000); ninput[i] = kat_input(i, inputs[i]); }
    case_known_answers();
    case_snapshots();
    case_unit();
    for (int i = 0; i < 10; i++) free(inputs[i]);
    return PTEST_DONE();
}
