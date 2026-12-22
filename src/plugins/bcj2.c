/* bcj2.c - 7-Zip's BCJ2 decoder (bcj2.h). Our own code, written from the format the LZMA SDK's public-domain Bcj2.c
 * (Igor Pavlov, 2008) decodes. */
#include "bcj2.h"

#define IS_J(b0, b1) (((b1) & 0xFE) == 0xE8 || ((b0) == 0x0F && ((b1) & 0xF0) == 0x80))

int bcj2_decode(const uint8_t *main_, size_t mainn, const uint8_t *call, size_t calln, const uint8_t *jump, size_t jumpn,
                const uint8_t *rc, size_t rcn, uint8_t *out, size_t outn)
{
    uint16_t p[2 + 256];
    for (int i = 0; i < 2 + 256; ++i) p[i] = 1024;
    size_t mi = 0, ci = 0, ji = 0, ri = 0, o = 0;
    uint32_t range = 0xFFFFFFFFu, code = 0;
    if (rcn < 5) return -1;
    for (int i = 0; i < 5; ++i) code = code << 8 | rc[ri++];
    uint8_t prev = 0;
    if (outn == 0) return 0;
    for (;;) {
        /* bytes until a branch opcode */
        while (o < outn) {
            if (mi >= mainn) return -1;
            uint8_t b = main_[mi++];
            out[o++] = b;
            if (IS_J(prev, b)) { prev = b; goto branch; }
            prev = b;
        }
        return mi == mainn ? 0 : -1;
    branch:
        if (o == outn) return mi == mainn ? 0 : -1;
        {
            uint8_t b = prev;
            /* (an E8's probability is the byte before it: the previous byte, or 0 at the start) */
            uint8_t before = o >= 2 ? out[o - 2] : 0;
            uint16_t *pr = b == 0xE8 ? &p[2 + before] : b == 0xE9 ? &p[0] : &p[1];
            uint32_t bound = (range >> 11) * *pr;
            int bit;
            if (code < bound) { range = bound; *pr = (uint16_t)(*pr + ((2048 - *pr) >> 5)); bit = 0; }
            else { range -= bound; code -= bound; *pr = (uint16_t)(*pr - (*pr >> 5)); bit = 1; }
            if (range < (1u << 24)) { if (ri >= rcn) return -1; range <<= 8; code = code << 8 | rc[ri++]; }
            if (!bit) continue;
            const uint8_t *s;
            if (b == 0xE8) { if (calln - ci < 4) return -1; s = call + ci; ci += 4; }
            else { if (jumpn - ji < 4) return -1; s = jump + ji; ji += 4; }
            uint32_t src = (uint32_t)s[0] << 24 | (uint32_t)s[1] << 16 | (uint32_t)s[2] << 8 | s[3];
            uint32_t dest = src - (uint32_t)(o + 4);
            for (int k = 0; k < 4 && o < outn; ++k) out[o++] = (uint8_t)(dest >> (8 * k));
            prev = (uint8_t)(dest >> 24);
        }
    }
}
