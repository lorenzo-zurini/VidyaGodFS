/* bcj.c - branch converters (bcj.h).
 *
 * Adapted from the LZMA SDK 9.20 (Bra86.c, Bra.c, BraIA64.c: "2010-04-16 : Igor Pavlov : Public domain") and from xz's
 * liblzma 5.4 (simple/arm64.c: "Authors: Lasse Collin, Jia Tan, Igor Pavlov. This file has been put into the public
 * domain."). Each converter keeps the original's decisions exactly; only the names, the types and the calling
 * convention (a stream position kept here instead of the caller's ip) are ours.
 */
#include "bcj.h"

#include <string.h>

/* ---- x86 (Bra86.c) ------------------------------------------------------------------------------------------------- */

#define TEST86(b) ((b) == 0 || (b) == 0xFF)
static const uint8_t ALLOWED[8] = { 1, 1, 1, 0, 1, 0, 0, 0 };
static const uint8_t BITNUM[8] = { 0, 1, 2, 2, 3, 3, 3, 3 };

static size_t x86(uint8_t *data, size_t size, uint32_t ip, uint32_t *state, int encoding)
{
    size_t pos = 0, prev = (size_t)0 - 1;
    uint32_t mask = *state & 7;
    if (size < 5) return 0;
    ip += 5;
    for (;;) {
        uint8_t *p = data + pos;
        const uint8_t *limit = data + size - 4;
        for (; p < limit; p++)
            if ((*p & 0xFE) == 0xE8) break;
        pos = (size_t)(p - data);
        if (p >= limit) break;
        prev = pos - prev;
        if (prev > 3) mask = 0;
        else {
            mask = (mask << ((int)prev - 1)) & 7;
            if (mask != 0) {
                uint8_t b = p[4 - BITNUM[mask]];
                if (!ALLOWED[mask] || TEST86(b)) {
                    prev = pos;
                    mask = ((mask << 1) & 7) | 1;
                    pos++;
                    continue;
                }
            }
        }
        prev = pos;
        if (TEST86(p[4])) {
            uint32_t src = (uint32_t)p[4] << 24 | (uint32_t)p[3] << 16 | (uint32_t)p[2] << 8 | p[1], dest;
            for (;;) {
                if (encoding) dest = (ip + (uint32_t)pos) + src;
                else dest = src - (ip + (uint32_t)pos);
                if (mask == 0) break;
                const unsigned index = BITNUM[mask] * 8u;
                uint8_t b = (uint8_t)(dest >> (24 - index));
                if (!TEST86(b)) break;
                src = dest ^ ((1u << (32 - index)) - 1);
            }
            p[4] = (uint8_t)(~(((dest >> 24) & 1) - 1));
            p[3] = (uint8_t)(dest >> 16);
            p[2] = (uint8_t)(dest >> 8);
            p[1] = (uint8_t)dest;
            pos += 5;
        } else {
            mask = ((mask << 1) & 7) | 1;
            pos++;
        }
    }
    prev = pos - prev;
    *state = prev > 3 ? 0 : ((mask << ((int)prev - 1)) & 7);
    return pos;
}

/* ---- PowerPC, ARM, ARM-Thumb, SPARC (Bra.c) ----------------------------------------------------------------------- */

static size_t ppc(uint8_t *data, size_t size, uint32_t ip, int encoding)
{
    size_t i;
    if (size < 4) return 0;
    size -= 4;
    for (i = 0; i <= size; i += 4) {
        if ((data[i] >> 2) == 0x12 && (data[i + 3] & 3) == 1) {
            uint32_t src = ((uint32_t)(data[i] & 3) << 24) | (uint32_t)data[i + 1] << 16 | (uint32_t)data[i + 2] << 8 | (data[i + 3] & ~3u), dest;
            if (encoding) dest = ip + (uint32_t)i + src;
            else dest = src - (ip + (uint32_t)i);
            data[i] = (uint8_t)(0x48 | ((dest >> 24) & 3));
            data[i + 1] = (uint8_t)(dest >> 16);
            data[i + 2] = (uint8_t)(dest >> 8);
            data[i + 3] = (uint8_t)((data[i + 3] & 3) | (dest & 0xFF & ~3u));
        }
    }
    return i;
}

static size_t arm(uint8_t *data, size_t size, uint32_t ip, int encoding)
{
    size_t i;
    if (size < 4) return 0;
    size -= 4;
    ip += 8;
    for (i = 0; i <= size; i += 4) {
        if (data[i + 3] == 0xEB) {
            uint32_t src = ((uint32_t)data[i + 2] << 16 | (uint32_t)data[i + 1] << 8 | data[i]) << 2, dest;
            if (encoding) dest = ip + (uint32_t)i + src;
            else dest = src - (ip + (uint32_t)i);
            dest >>= 2;
            data[i + 2] = (uint8_t)(dest >> 16);
            data[i + 1] = (uint8_t)(dest >> 8);
            data[i] = (uint8_t)dest;
        }
    }
    return i;
}

static size_t armt(uint8_t *data, size_t size, uint32_t ip, int encoding)
{
    size_t i;
    if (size < 4) return 0;
    size -= 4;
    ip += 4;
    for (i = 0; i <= size; i += 2) {
        if ((data[i + 1] & 0xF8) == 0xF0 && (data[i + 3] & 0xF8) == 0xF8) {
            uint32_t src = (((uint32_t)data[i + 1] & 7) << 19 | (uint32_t)data[i] << 11 | ((uint32_t)data[i + 3] & 7) << 8 | data[i + 2]) << 1, dest;
            if (encoding) dest = ip + (uint32_t)i + src;
            else dest = src - (ip + (uint32_t)i);
            dest >>= 1;
            data[i + 1] = (uint8_t)(0xF0 | ((dest >> 19) & 7));
            data[i] = (uint8_t)(dest >> 11);
            data[i + 3] = (uint8_t)(0xF8 | ((dest >> 8) & 7));
            data[i + 2] = (uint8_t)dest;
            i += 2;
        }
    }
    return i;
}

static size_t sparc(uint8_t *data, size_t size, uint32_t ip, int encoding)
{
    size_t i;
    if (size < 4) return 0;
    size -= 4;
    for (i = 0; i <= size; i += 4) {
        if ((data[i] == 0x40 && (data[i + 1] & 0xC0) == 0x00) || (data[i] == 0x7F && (data[i + 1] & 0xC0) == 0xC0)) {
            uint32_t src = ((uint32_t)data[i] << 24 | (uint32_t)data[i + 1] << 16 | (uint32_t)data[i + 2] << 8 | data[i + 3]) << 2, dest;
            if (encoding) dest = ip + (uint32_t)i + src;
            else dest = src - (ip + (uint32_t)i);
            dest >>= 2;
            dest = (((0 - ((dest >> 22) & 1)) << 22) & 0x3FFFFFFF) | (dest & 0x3FFFFF) | 0x40000000;
            data[i] = (uint8_t)(dest >> 24);
            data[i + 1] = (uint8_t)(dest >> 16);
            data[i + 2] = (uint8_t)(dest >> 8);
            data[i + 3] = (uint8_t)dest;
        }
    }
    return i;
}

/* ---- IA-64 (BraIA64.c) ------------------------------------------------------------------------------------------- */

static const uint8_t BRANCH[32] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0 };

static size_t ia64(uint8_t *data, size_t size, uint32_t ip, int encoding)
{
    size_t i;
    if (size < 16) return 0;
    size -= 16;
    for (i = 0; i <= size; i += 16) {
        const uint32_t mask = BRANCH[data[i] & 0x1F];
        uint32_t bitpos = 5;
        for (int slot = 0; slot < 3; slot++, bitpos += 41) {
            if (((mask >> slot) & 1) == 0) continue;
            const uint32_t bytepos = bitpos >> 3, bitres = bitpos & 7;
            uint64_t instruction = 0;
            for (int j = 0; j < 6; j++) instruction += (uint64_t)data[i + j + bytepos] << (8 * j);
            uint64_t norm = instruction >> bitres;
            if (((norm >> 37) & 0xF) == 0x5 && ((norm >> 9) & 0x7) == 0) {
                uint32_t src = (uint32_t)((norm >> 13) & 0xFFFFF), dest;
                src |= ((uint32_t)(norm >> 36) & 1) << 20;
                src <<= 4;
                if (encoding) dest = ip + (uint32_t)i + src;
                else dest = src - (ip + (uint32_t)i);
                dest >>= 4;
                norm &= ~((uint64_t)0x8FFFFF << 13);
                norm |= (uint64_t)(dest & 0xFFFFF) << 13;
                norm |= (uint64_t)(dest & 0x100000) << (36 - 20);
                instruction &= ((uint64_t)1 << bitres) - 1;
                instruction |= norm << bitres;
                for (int j = 0; j < 6; j++) data[i + j + bytepos] = (uint8_t)(instruction >> (8 * j));
            }
        }
    }
    return i;
}

/* ---- ARM64 (xz's arm64.c) ---------------------------------------------------------------------------------------- */

static uint32_t rd32le(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32le(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

static size_t arm64(uint8_t *buf, size_t size, uint32_t now, int encoding)
{
    size_t i;
    for (i = 0; i + 4 <= size; i += 4) {
        uint32_t pc = (uint32_t)(now + i), instr = rd32le(buf + i);
        if ((instr >> 26) == 0x25) {          /* BL */
            const uint32_t src = instr;
            instr = 0x94000000;
            pc >>= 2;
            if (!encoding) pc = 0U - pc;
            instr |= (src + pc) & 0x03FFFFFF;
            wr32le(buf + i, instr);
        } else if ((instr & 0x9F000000) == 0x90000000) {   /* ADRP */
            const uint32_t src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001FFFFC);
            if ((src + 0x00020000) & 0x001C0000) continue;   /* outside +-512 MiB */
            instr &= 0x9000001F;
            pc >>= 12;
            if (!encoding) pc = 0U - pc;
            const uint32_t dest = src + pc;
            instr |= (dest & 3) << 29;
            instr |= (dest & 0x0003FFFC) << 3;
            instr |= (0U - (dest & 0x00020000)) & 0x00E00000;
            wr32le(buf + i, instr);
        }
    }
    return i;
}

/* ---- the calls ---------------------------------------------------------------------------------------------------- */

void vgbcj_init(vgbcj *s, int kind, uint32_t start, int encoding)
{
    memset(s, 0, sizeof *s);
    s->kind = kind;
    s->encoding = encoding;
    s->pos = start;
}

size_t vgbcj_run(vgbcj *s, uint8_t *buf, size_t n)
{
    size_t done = 0;
    switch (s->kind) {
    case VGBCJ_X86: done = x86(buf, n, s->pos, &s->state, s->encoding); break;
    case VGBCJ_PPC: done = ppc(buf, n, s->pos, s->encoding); break;
    case VGBCJ_IA64: done = ia64(buf, n, s->pos, s->encoding); break;
    case VGBCJ_ARM: done = arm(buf, n, s->pos, s->encoding); break;
    case VGBCJ_ARMT: done = armt(buf, n, s->pos, s->encoding); break;
    case VGBCJ_SPARC: done = sparc(buf, n, s->pos, s->encoding); break;
    case VGBCJ_ARM64: done = arm64(buf, n, s->pos, s->encoding); break;
    default: return 0;
    }
    if (done > n) done = n;   /* (ARM-Thumb's last step may pass the end by 2: never more than given) */
    s->pos += (uint32_t)done;
    return done;
}

void vgbcj_buffer(int kind, uint32_t start, int encoding, uint8_t *buf, size_t n)
{
    vgbcj s;
    vgbcj_init(&s, kind, start, encoding);
    vgbcj_run(&s, buf, n);
}

unsigned vgbcj_align(int kind)
{
    return kind == VGBCJ_X86 ? 1u : kind == VGBCJ_ARMT ? 2u : kind == VGBCJ_IA64 ? 16u : 4u;
}
