/* sithuff.c - StuffIt's Huffman coding (classic method 3), our own code: sithuff.h. */
#include "sithuff.h"

#include <stdlib.h>
#include <string.h>

static int getbit(const uint8_t *src, size_t n, uint64_t pos)
{
    if (pos >> 3 >= n) return -1;
    return src[pos >> 3] >> (7 - (pos & 7)) & 1;
}

/* walks the tree depth first from node `node`, giving codes; -1 when a code is too long */
static int assign(sithuff_tree *t, int node, uint64_t code, unsigned len)
{
    for (int b = 0; b < 2; ++b) {
        int k = t->kid[node][b];
        uint64_t c = code << 1 | (uint64_t)b;
        if (len + 1 > SITHUFF_MAX_LEN) return -1;
        if (k < 0) { t->code[-k - 1] = c; t->len[-k - 1] = (uint8_t)(len + 1); }
        else if (assign(t, k, c, len + 1)) return -1;
    }
    return 0;
}

int sithuff_tree_read(const uint8_t *src, size_t n, sithuff_tree *t, size_t *bits)
{
    memset(t, 0, sizeof *t);
    uint64_t pos = 0;
    int b = getbit(src, n, pos++);
    if (b < 0) return -1;
    if (b == 1) {
        unsigned v = 0;
        for (int i = 0; i < 8; ++i) { int x = getbit(src, n, pos++); if (x < 0) return -1; v = v << 1 | (unsigned)x; }
        t->single = v;
        t->leaf[v] = 1;
        *bits = (size_t)pos;
        return 0;
    }
    /* an explicit stack of (node, which child is being filled) */
    int stack[256], side[256], sp = 0;
    unsigned leaves = 0;
    t->ninner = 1;
    stack[0] = 0; side[0] = 0; sp = 1;
    while (sp > 0) {
        b = getbit(src, n, pos++);
        if (b < 0) return -1;
        int node = stack[sp - 1], s = side[sp - 1];
        if (b == 1) {
            unsigned v = 0;
            for (int i = 0; i < 8; ++i) { int x = getbit(src, n, pos++); if (x < 0) return -1; v = v << 1 | (unsigned)x; }
            if (t->leaf[v] || ++leaves > 256) return -1;
            t->leaf[v] = 1;
            t->kid[node][s] = (int16_t)(-(int)v - 1);
        } else {
            if (t->ninner >= 255 || sp >= 256) return -1;
            int k = (int)t->ninner++;
            t->kid[node][s] = (int16_t)k;
            side[sp - 1] = s;     /* unchanged until the child is done */
            stack[sp] = k; side[sp] = 0; ++sp;
            continue;
        }
        /* a leaf filled side s of node: move on, popping finished nodes */
        while (sp > 0) {
            if (side[sp - 1] == 0) { side[sp - 1] = 1; break; }
            --sp;
        }
    }
    if (assign(t, 0, 0, 0)) return -1;
    *bits = (size_t)pos;
    return 0;
}

int sithuff_decode(const sithuff_tree *t, const uint8_t *src, size_t n, uint64_t bitpos, uint8_t *out, size_t outcap,
                   size_t *outlen, uint64_t *endbit)
{
    return sithuff_decode_to(t, src, n, bitpos, UINT64_MAX, out, outcap, outlen, endbit);
}

int sithuff_decode_to(const sithuff_tree *t, const uint8_t *src, size_t n, uint64_t bitpos, uint64_t stopbit, uint8_t *out,
                      size_t outcap, size_t *outlen, uint64_t *endbit)
{
    size_t o = 0;
    uint64_t pos = bitpos, total = (uint64_t)n * 8;
    if (t->ninner == 0) {   /* a single leaf: codes of no bits */
        if (pos >= stopbit) outcap = 0;
        if (outcap) memset(out, (int)t->single, outcap);
        *outlen = outcap;
        *endbit = pos;
        return 0;
    }
    while (o < outcap && pos < stopbit) {
        uint64_t p = pos;
        int node = 0;
        for (;;) {
            if (p >= total) { *outlen = o; *endbit = pos; return 0; }   /* a code cut short */
            int k = t->kid[node][src[p >> 3] >> (7 - (p & 7)) & 1];
            ++p;
            if (k < 0) { out[o++] = (uint8_t)(-k - 1); break; }
            node = k;
        }
        pos = p;
    }
    *outlen = o;
    *endbit = pos;
    return 0;
}

void sithuff_bw_put(sithuff_bw *w, uint64_t v, unsigned nbits)
{
    while (nbits > 0) {
        uint64_t byte = w->bits >> 3;
        unsigned used = (unsigned)(w->bits & 7), room = 8 - used, k = nbits < room ? nbits : room;
        if (byte >= w->cap) { w->overflow = 1; return; }
        if (used == 0) w->out[byte] = 0;
        unsigned part = (unsigned)(v >> (nbits - k)) & ((1u << k) - 1u);
        w->out[byte] |= (uint8_t)(part << (room - k));
        w->bits += k;
        nbits -= k;
    }
}

static void put_node(sithuff_bw *w, const sithuff_tree *t, int k)
{
    if (k < 0) { sithuff_bw_put(w, 1, 1); sithuff_bw_put(w, (uint64_t)(-k - 1), 8); return; }
    sithuff_bw_put(w, 0, 1);
    put_node(w, t, t->kid[k][0]);
    put_node(w, t, t->kid[k][1]);
}

void sithuff_put_tree(sithuff_bw *w, const sithuff_tree *t)
{
    if (t->ninner == 0) { sithuff_bw_put(w, 1, 1); sithuff_bw_put(w, t->single, 8); return; }
    put_node(w, t, 0);
}

int sithuff_put_codes(sithuff_bw *w, const sithuff_tree *t, const uint8_t *d, size_t n)
{
    if (t->ninner == 0) {
        for (size_t i = 0; i < n; ++i) if (d[i] != t->single) return -1;
        return 0;
    }
    /* whole bytes go out of a 64-bit accumulator holding fewer than 8 bits between codes (codes are at most 56) */
    uint64_t acc = 0;
    unsigned an = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned l = t->len[d[i]];
        if (!l) return -1;
        acc = acc << l | t->code[d[i]];
        an += l;
        while (an >= 8) { an -= 8; sithuff_bw_put(w, acc >> an, 8); }
        acc &= ((uint64_t)1 << an) - 1;
        if (w->overflow) return 0;
    }
    if (an) sithuff_bw_put(w, acc, an);
    return 0;
}
