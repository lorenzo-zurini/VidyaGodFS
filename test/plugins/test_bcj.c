/* test_bcj.c - the branch converters (bcj.h), checked against the system's liblzma: for every kind (x86, PowerPC, IA-64,
 * ARM, ARM-Thumb, SPARC, ARM64), machine-code-like bytes full of that kind's calls and branches are converted by liblzma
 * (its raw encoder with the filter before LZMA2, the LZMA2 then undone alone) and by bcj.h, which must give the same
 * bytes; bcj.h's decoder must give the input back; a stream converted in pieces of every size is the stream converted
 * at once; start offsets (liblzma's start_offset) move the addresses alike. */
#include "ptest.h"
#include "bcj.h"

#include <lzma.h>

static uint64_t rs = 0x243F6A8885A308D3ull;
static uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint32_t)(rs >> 16); }

static const struct { int kind; lzma_vli id; const char *name; } K[] = {
    { VGBCJ_X86, LZMA_FILTER_X86, "x86" }, { VGBCJ_PPC, LZMA_FILTER_POWERPC, "PowerPC" }, { VGBCJ_IA64, LZMA_FILTER_IA64, "IA-64" },
    { VGBCJ_ARM, LZMA_FILTER_ARM, "ARM" }, { VGBCJ_ARMT, LZMA_FILTER_ARMTHUMB, "ARM-Thumb" }, { VGBCJ_SPARC, LZMA_FILTER_SPARC, "SPARC" },
    { VGBCJ_ARM64, LZMA_FILTER_ARM64, "ARM64" },
};

/* bytes that hold many of a kind's branch instructions among others */
static unsigned char *code(int kind, size_t n)
{
    unsigned char *p = malloc(n);
    for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)(rnd() % 3 ? rnd() : rnd() % 4);
    for (size_t i = 0; i + 16 <= n; i += 1 + rnd() % 23) {
        const uint32_t r = rnd();
        switch (kind) {
        case VGBCJ_X86: p[i] = rnd() % 2 ? 0xE8 : 0xE9; p[i + 4] = rnd() % 3 ? (rnd() % 2 ? 0 : 0xFF) : (unsigned char)rnd(); if (rnd() % 4 == 0) p[i + 2] = 0xE8; break;
        case VGBCJ_PPC: i &= ~(size_t)3; p[i] = 0x48 | (r & 3); p[i + 3] = (unsigned char)((r >> 8 & ~3u) | 1); break;
        case VGBCJ_IA64: {
            /* a bundle of template 0x10, 0x12 or 0x16 whose branch slots hold IP-relative branches (opcode 5, btype 0) */
            static const unsigned tpl[3] = { 0x10, 0x12, 0x16 }, masks[3] = { 4, 6, 7 };
            i &= ~(size_t)15;
            const unsigned t = rnd() % 3;
            for (int k = 0; k < 16; ++k) p[i + k] = (unsigned char)rnd();
            p[i] = (unsigned char)((p[i] & 0xE0) | tpl[t]);
            for (int slot = 0; slot < 3; ++slot) {
                if (!((masks[t] >> slot) & 1) || rnd() % 4 == 0) continue;
                uint64_t v = ((uint64_t)rnd() << 32 | rnd()) & ((1ull << 41) - 1);
                v = (v & ~(0xFull << 37)) | 5ull << 37;
                v &= ~(7ull << 9);
                for (int b = 0; b < 41; ++b) {
                    const unsigned at = 5 + 41 * (unsigned)slot + (unsigned)b;
                    if ((v >> b) & 1) p[i + at / 8] |= (unsigned char)(1u << (at % 8));
                    else p[i + at / 8] &= (unsigned char)~(1u << (at % 8));
                }
            }
            break;
        }
        case VGBCJ_ARM: i &= ~(size_t)3; p[i + 3] = 0xEB; break;
        case VGBCJ_ARMT: i &= ~(size_t)1; p[i + 1] = (unsigned char)(0xF0 | (r & 7)); p[i + 3] = (unsigned char)(0xF8 | (r >> 3 & 7)); break;
        case VGBCJ_SPARC: i &= ~(size_t)3; if (r & 1) { p[i] = 0x40; p[i + 1] = (unsigned char)(r >> 8 & 0x3F); } else { p[i] = 0x7F; p[i + 1] = (unsigned char)(0xC0 | (r >> 8 & 0x3F)); } break;
        case VGBCJ_ARM64: i &= ~(size_t)3; if (r & 1) p[i + 3] = (unsigned char)(0x94 | (r >> 4 & 3)); else { p[i + 3] = (unsigned char)(0x90 | (r >> 4 & 0x60)); p[i + 2] = (unsigned char)(p[i + 2] & 0x1F); } break;
        }
    }
    return p;
}

/* liblzma's conversion of p[0, n): raw-encode [filter, LZMA2], then raw-decode the LZMA2 alone */
static unsigned char *liblzma_convert(lzma_vli id, uint32_t start, const unsigned char *p, size_t n)
{
    lzma_options_lzma lz;
    lzma_lzma_preset(&lz, 0);
    lzma_options_bcj bo = { start };
    lzma_filter f[3] = { { id, start ? &bo : NULL }, { LZMA_FILTER_LZMA2, &lz }, { LZMA_VLI_UNKNOWN, NULL } };
    size_t cap = n + n / 2 + 65536, on = 0, dn = 0;
    unsigned char *o = malloc(cap), *d = malloc(n + 1);
    if (lzma_raw_buffer_encode(f, NULL, p, n, o, &on, cap) != LZMA_OK) { free(o); free(d); return NULL; }
    lzma_filter g[2] = { { LZMA_FILTER_LZMA2, &lz }, { LZMA_VLI_UNKNOWN, NULL } };
    size_t in = 0;
    if (lzma_raw_buffer_decode(g, NULL, o, &in, on, d, &dn, n) != LZMA_OK || dn != n) { free(o); free(d); return NULL; }
    free(o);
    return d;
}

static void check_kind(int k, size_t n, uint32_t start)
{
    unsigned char *p = code(K[k].kind, n), *want = liblzma_convert(K[k].id, start, p, n), *mine = malloc(n), *back = malloc(n);
    CHECK(want != NULL);
    if (!want) { free(p); free(mine); free(back); return; }
    memcpy(mine, p, n);
    vgbcj_buffer(K[k].kind, start, 1, mine, n);
    size_t changed = 0;
    for (size_t i = 0; i < n; ++i) changed += mine[i] != p[i];
    const int same = memcmp(mine, want, n) == 0;
    CHECK(same);
    CHECK(n < 1000 || changed > n / 50);   /* (the bytes did hold branches to convert) */
    memcpy(back, mine, n);
    vgbcj_buffer(K[k].kind, start, 0, back, n);
    CHECK(memcmp(back, p, n) == 0);
    /* in pieces: each call given what the last one was not done with, then new bytes */
    unsigned char *piece = malloc(n);
    memcpy(piece, p, n);
    vgbcj s;
    vgbcj_init(&s, K[k].kind, start, 1);
    size_t done = 0, have = 0;
    while (have < n) {
        size_t add = 1 + rnd() % (rnd() % 4 ? 37 : 5000);
        have = have + add < n ? have + add : n;
        done += vgbcj_run(&s, piece + done, have - done);
    }
    CHECK(memcmp(piece, want, n) == 0);
    fprintf(stderr, "  %-9s start %-6u %zu bytes, %zu changed: %s\n", K[k].name, start, n, changed, same ? "as liblzma" : "DIFFERENT");
    free(piece); free(p); free(want); free(mine); free(back);
}

int main(void)
{
    for (size_t k = 0; k < sizeof K / sizeof K[0]; ++k) {
        check_kind((int)k, 200000, 0);
        check_kind((int)k, 70001, 16 * 4096);
        check_kind((int)k, 15, 0);
    }
    CHECK(vgbcj_align(VGBCJ_X86) == 1 && vgbcj_align(VGBCJ_ARMT) == 2 && vgbcj_align(VGBCJ_IA64) == 16 && vgbcj_align(VGBCJ_ARM64) == 4);
    unsigned char z[8] = { 0xE8, 1, 2, 3, 0 };
    vgbcj s;
    vgbcj_init(&s, 99, 0, 1);
    CHECK(vgbcj_run(&s, z, 8) == 0);   /* an unknown kind converts nothing */
    return PTEST_DONE();
}
