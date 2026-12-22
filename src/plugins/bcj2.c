/* bcj2.c - 7-Zip's BCJ2 decoder and encoder (bcj2.h). Our own code, written from the format the LZMA SDK's public-domain Bcj2.c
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

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

typedef struct rcenc { uint64_t low; uint32_t range; uint8_t cache; uint64_t cache_n; uint8_t *out; size_t n; } rcenc;

static void rc_shift(rcenc *r)
{
    if ((uint32_t)r->low < 0xFF000000u || (r->low >> 32) != 0) {
        uint8_t carry = (uint8_t)(r->low >> 32);
        uint8_t t = r->cache;
        do { r->out[r->n++] = (uint8_t)(t + carry); t = 0xFF; } while (--r->cache_n != 0);
        r->cache = (uint8_t)(r->low >> 24);
    }
    r->cache_n++;
    r->low = (r->low & 0x00FFFFFFu) << 8;
}

static void rc_bit(rcenc *r, uint16_t *p, int bit)
{
    uint32_t bound = (r->range >> 11) * *p;
    if (!bit) { r->range = bound; *p = (uint16_t)(*p + ((2048 - *p) >> 5)); }
    else { r->low += bound; r->range -= bound; *p = (uint16_t)(*p - (*p >> 5)); }
    while (r->range < (1u << 24)) { r->range <<= 8; rc_shift(r); }
}

/* the rule's decision for the 4 bytes at in[i] (there are 4); *f: the file before i's (BCJ2_RULE_FILES: kept by the
 * caller, as positions only go forward) */
static int rule_says(const uint8_t *in, size_t i, const bcj2_rule *r, size_t *f)
{
    uint8_t hi = in[i + 3];
    if (hi != 0 && hi != 0xFF) return 0;
    int32_t rel = (int32_t)((uint32_t)in[i] | (uint32_t)in[i + 1] << 8 | (uint32_t)in[i + 2] << 16 | (uint32_t)hi << 24);
    int64_t to = (int64_t)(i + 4) + rel;
    if (r->kind == BCJ2_RULE_LIMIT) return to >= 0 && (uint64_t)to < r->limit;
    while (*f < r->nends && r->ends[*f] <= i) ++*f;
    if (*f >= r->nends) return 0;
    if (r->kind == BCJ2_RULE_FIRST && *f == 0) return 1;
    if (to < 0) return 0;
    uint64_t start = *f ? r->ends[*f - 1] : 0;
    return (uint64_t)to >= start && (uint64_t)to < r->ends[*f];
}

/* One pass over in: with o, encodes (the decisions: the rule's, flipped at exc); without o, compares the rule with the
 * bits the rc stream decodes and lists the differences. */
static size_t pass(const uint8_t *in, size_t n, const bcj2_rule *rule, const uint64_t *exc, size_t nexc, bcj2_out *o,
                   const uint8_t *rc, size_t rcn, uint64_t *list, size_t cap)
{
    uint16_t p[2 + 256];
    for (int k = 0; k < 2 + 256; ++k) p[k] = 1024;
    rcenc R = { 0, 0xFFFFFFFFu, 0, 1, o ? o->rc : NULL, 0 };
    uint32_t range = 0xFFFFFFFFu, code = 0;
    size_t ri = 0, nl = 0, ei = 0;
    if (!o) { if (rcn < 5) return (size_t)-1; for (int k = 0; k < 5; ++k) code = code << 8 | rc[ri++]; }
    else o->mainn = o->calln = o->jumpn = 0;
    uint64_t ord = 0;
    size_t fi = 0;
    uint8_t prev = 0;
    size_t i = 0;
    while (i < n) {
        uint8_t b = in[i++];
        if (o) o->main_[o->mainn++] = b;
        if (!IS_J(prev, b)) { prev = b; continue; }
        uint16_t *pr = b == 0xE8 ? &p[2 + (i >= 2 ? in[i - 2] : 0)] : b == 0xE9 ? &p[0] : &p[1];
        prev = b;
        if (i == n) {   /* the last byte: the encoder codes a 0 the decoder never reads */
            if (o) rc_bit(&R, pr, 0);
            break;
        }
        int want = i + 4 <= n ? rule_says(in, i, rule, &fi) : 0, bit;
        if (o) {
            if (ei < nexc && exc[ei] < ord) return (size_t)-1;
            if (ei < nexc && exc[ei] == ord) { want = !want; ei++; }
            if (want && i + 4 > n) return (size_t)-1;
            rc_bit(&R, pr, want);
            bit = want;
        } else {
            uint32_t bound = (range >> 11) * *pr;
            if (code < bound) { range = bound; *pr = (uint16_t)(*pr + ((2048 - *pr) >> 5)); bit = 0; }
            else { range -= bound; code -= bound; *pr = (uint16_t)(*pr - (*pr >> 5)); bit = 1; }
            if (range < (1u << 24)) { if (ri >= rcn) return (size_t)-1; range <<= 8; code = code << 8 | rc[ri++]; }
            if (bit != want) { if (nl < cap) list[nl] = ord; nl++; }
            if (bit && i + 4 > n) return (size_t)-1;
        }
        ord++;
        if (!bit) continue;
        uint32_t to = (uint32_t)in[i] | (uint32_t)in[i + 1] << 8 | (uint32_t)in[i + 2] << 16 | (uint32_t)in[i + 3] << 24;
        to += (uint32_t)(i + 4);
        if (o) {
            uint8_t *d = b == 0xE8 ? o->call + o->calln : o->jump + o->jumpn;
            d[0] = (uint8_t)(to >> 24); d[1] = (uint8_t)(to >> 16); d[2] = (uint8_t)(to >> 8); d[3] = (uint8_t)to;
            if (b == 0xE8) o->calln += 4; else o->jumpn += 4;
        }
        prev = in[i + 3];
        i += 4;
    }
    if (o) {
        if (ei != nexc) return (size_t)-1;
        for (int k = 0; k < 5; ++k) rc_shift(&R);
        o->rcn = R.n;
        return 0;
    }
    return nl;
}

int bcj2_encode(const uint8_t *in, size_t n, const bcj2_rule *rule, const uint64_t *exc, size_t nexc, bcj2_out *o)
{
    return pass(in, n, rule, exc, nexc, o, NULL, 0, NULL, 0) == 0 ? 0 : -1;
}

size_t bcj2_exceptions(const uint8_t *in, size_t n, const bcj2_rule *rule, const uint8_t *rc, size_t rcn, uint64_t *exc,
                       size_t cap)
{
    return pass(in, n, rule, NULL, 0, NULL, rc, rcn, exc, cap);
}
