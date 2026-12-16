/* relzw.c - Resident Evil PC's LZW (relzw.h). Our own code. */
#include "relzw.h"

#include <stdlib.h>
#include <string.h>

#define FIRST 259u
#define MAXC 32768u
#define HASH (1u << 16)

struct relzw {
    /* decoder: per code its prefix code and last byte, and its length */
    uint16_t pre[MAXC];
    unsigned char ch[MAXC];
    uint32_t len[MAXC];
    unsigned char stack[MAXC];
    /* encoder: a hash of (prefix code, byte) -> code */
    uint32_t hkey[HASH];
    uint16_t hval[HASH];
};

relzw *relzw_new(void) { return calloc(1, sizeof(relzw)); }
void relzw_free(relzw *w) { free(w); }

size_t relzw_decode(relzw *w, const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn)
{
    uint64_t pos = 0, nbits = (uint64_t)n * 8;
    unsigned bits = 9, nxt = FIRST;
    int prev = -1;
    size_t o = 0;
    for (unsigned i = 0; i < 256; ++i) { w->pre[i] = 0xFFFF; w->ch[i] = (unsigned char)i; w->len[i] = 1; }
    for (;;) {
        if (nbits - pos < bits) return SIZE_MAX;
        unsigned c = 0;
        for (unsigned k = 0; k < bits; ++k, ++pos) c = c << 1 | ((src[pos >> 3] >> (7 - (pos & 7))) & 1);
        if (c == 256) { *dn = o; return (size_t)((pos + 7) >> 3); }
        if (c == 257) { if (bits >= 16) return SIZE_MAX; ++bits; continue; }
        if (c == 258) { bits = 9; nxt = FIRST; prev = -1; continue; }
        unsigned first;
        if (c < 256 || (c >= FIRST && c < nxt)) {
            uint32_t L = w->len[c];
            if (L > cap - o) return SIZE_MAX;
            unsigned x = c;
            for (uint32_t k = L; k-- > 0;) { out[o + k] = w->ch[x]; x = w->pre[x]; }
            first = out[o];
            o += L;
        } else if (c == nxt && prev >= 0 && nxt < MAXC) {   /* the string being added: the previous one and its first byte */
            uint32_t L = w->len[prev];
            if (L + 1 > cap - o) return SIZE_MAX;
            unsigned x = (unsigned)prev;
            for (uint32_t k = L; k-- > 0;) { out[o + k] = w->ch[x]; x = w->pre[x]; }
            out[o + L] = out[o];
            first = out[o];
            o += L + 1;
        } else return SIZE_MAX;
        if (prev >= 0 && nxt < MAXC) {
            w->pre[nxt] = (uint16_t)prev;
            w->ch[nxt] = (unsigned char)first;
            w->len[nxt] = w->len[prev] + 1;
            ++nxt;
        }
        prev = (int)c;
    }
}

typedef struct bw { unsigned char *out; size_t cap, n; uint32_t acc; unsigned na; int over; } bw;

static void put(bw *b, unsigned v, unsigned bits)
{
    b->acc = b->acc << bits | v;
    b->na += bits;
    while (b->na >= 8) {
        b->na -= 8;
        if (b->n < b->cap) b->out[b->n] = (unsigned char)(b->acc >> b->na);
        else b->over = 1;
        b->n++;
    }
    b->acc &= (1u << b->na) - 1;
}

static unsigned hslot(uint32_t key) { return (key * 2654435761u) >> 16; }

size_t relzw_encode(relzw *w, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap)
{
    bw b = { out, cap, 0, 0, 0, 0 };
    unsigned bits = 9, nxt = FIRST;
    memset(w->hkey, 0, sizeof w->hkey);
    if (dn) {
        unsigned cur = dec[0];
        for (size_t i = 1; i < dn; ++i) {
            const uint32_t key = (uint32_t)cur << 8 | dec[i] | 0x80000000u;
            unsigned h = hslot(key);
            while (w->hkey[h] && w->hkey[h] != key) h = (h + 1) & (HASH - 1);
            if (w->hkey[h]) { cur = w->hval[h]; continue; }
            put(&b, cur, bits);
            w->hkey[h] = key;
            w->hval[h] = (uint16_t)nxt;
            ++nxt;
            if (nxt == (1u << bits) && bits < 15) { put(&b, 257, bits); ++bits; }
            else if (nxt >= MAXC) { put(&b, 258, bits); bits = 9; nxt = FIRST; memset(w->hkey, 0, sizeof w->hkey); }
            cur = dec[i];
        }
        put(&b, cur, bits);
    }
    put(&b, 256, bits);
    if (b.na) put(&b, 0, 8 - b.na);
    return b.over ? cap + 1 : b.n;
}
