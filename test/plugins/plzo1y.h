/* plzo1y.h - an LZO1Y writer for the tests (test_lzo1y.c, test_zfs2.c), written from the instruction set: a first
 * literal run, literal runs with extensions, M2 of 3 to 14 bytes up to 1024 back, M3 and M4 with extensions, the 2-byte
 * match after a match's 1 to 3 literals and the 3-byte one 1025 to 2048 back after a literal run, the end marker. A
 * greedy parse over a hash of 3 bytes (the latest position). */
#ifndef PLZO1Y_H
#define PLZO1Y_H

#include <stdint.h>
#include <string.h>

typedef struct wr { unsigned char *p; size_t n; size_t litpatch; int patch_kind; } wr;   /* patch_kind: where the last match keeps its literal count */

static void put(wr *w, unsigned v) { w->p[w->n++] = (unsigned char)v; }
static void ext(wr *w, size_t v) { while (v > 255) { put(w, 0); v -= 255; } put(w, (unsigned)v); }

/* literals d[0, L) after whatever came before (first: the stream's start); the last match's 2 bits patched */
static int emit_lits(wr *w, const unsigned char *d, size_t L, int first)
{
    int state;
    if (first) {
        if (L == 0) return 0;
        if (L <= 238) put(w, (unsigned)(L + 17));
        else { put(w, 0); ext(w, L - 18); }
    } else if (L <= 3) {
        w->p[w->litpatch] |= (unsigned char)L;
        memcpy(w->p + w->n, d, L);
        w->n += L;
        return (int)L;
    } else {
        if (L <= 18) put(w, (unsigned)(L - 3));
        else { put(w, 0); ext(w, L - 18); }
    }
    memcpy(w->p + w->n, d, L);
    w->n += L;
    state = L >= 4 ? 4 : (int)L;
    return state;
}

/* an LZO1Y stream of d[0, n) */
static size_t lzo1y_write(const unsigned char *d, size_t n, unsigned char *out)
{
    static int32_t h3[1 << 14], h2[1 << 16];
    for (size_t i = 0; i < (1u << 14); ++i) h3[i] = -1;
    for (size_t i = 0; i < (1u << 16); ++i) h2[i] = -1;
    wr w = { out, 0, 0, 0 };
    size_t i = 0, lit0 = 0;
    int first = 1, state = 0;
    while (i + 3 <= n) {
        unsigned k3 = (unsigned)((d[i] * 2654435761u ^ d[i + 1] * 40503u ^ d[i + 2] * 977u) >> 18) & ((1u << 14) - 1), k2 = (unsigned)d[i] | (unsigned)d[i + 1] << 8;
        int32_t c = h3[k3], c2 = h2[k2];
        h3[k3] = (int32_t)i;
        h2[k2] = (int32_t)i;
        size_t len = 0, dist = 0;
        if (c >= 0 && i - (size_t)c <= 49151) {
            dist = i - (size_t)c;
            while (i + len < n && len < 300 && d[c + len] == d[i + len]) ++len;
        }
        size_t L = i - lit0;
        if (len >= 3) {
            state = emit_lits(&w, d + lit0, L, first);
            first = 0;
            if (state == 4 && len == 3 && dist >= 1025 && dist <= 2048) {
                w.litpatch = w.n;
                put(&w, ((unsigned)(dist - 1025) & 3) << 2);
                put(&w, (unsigned)((dist - 1025) >> 2));
            } else if (len <= 14 && dist <= 1024) {
                w.litpatch = w.n;
                put(&w, (unsigned)((len + 1) << 4 | ((dist - 1) & 3) << 2));
                put(&w, (unsigned)((dist - 1) >> 2));
            } else if (dist <= 16384) {
                size_t l2 = len - 2;
                if (l2 <= 31) put(&w, (unsigned)(32 | l2)); else { put(&w, 32); ext(&w, l2 - 31); }
                w.litpatch = w.n;
                put(&w, (unsigned)(((dist - 1) << 2) & 0xFF));
                put(&w, (unsigned)((dist - 1) >> 6));
            } else {
                size_t dd = dist - 0x4000, l2 = len - 2;
                if (l2 <= 7) put(&w, (unsigned)(16 | ((dd >> 11) & 8) | l2)); else { put(&w, (unsigned)(16 | ((dd >> 11) & 8))); ext(&w, l2 - 7); }
                w.litpatch = w.n;
                put(&w, (unsigned)((dd << 2) & 0xFF));
                put(&w, (unsigned)((dd >> 6) & 0xFF));
            }
            i += len;
            lit0 = i;
            state = 0;
            continue;
        }
        /* a 2-byte match after a match's 1 to 3 literals */
        if (!first && L >= 1 && L <= 3 && c2 >= 0 && i - (size_t)c2 <= 1024 && i + 2 <= n && d[c2] == d[i] && d[c2 + 1] == d[i + 1] && i - (size_t)c2 >= 1 && (size_t)c2 != i) {
            size_t d2 = i - (size_t)c2;
            emit_lits(&w, d + lit0, L, 0);
            w.litpatch = w.n;
            put(&w, (unsigned)(((d2 - 1) & 3) << 2));
            put(&w, (unsigned)((d2 - 1) >> 2));
            i += 2;
            lit0 = i;
            continue;
        }
        ++i;
    }
    emit_lits(&w, d + lit0, n - lit0, first);
    put(&w, 0x11); put(&w, 0); put(&w, 0);
    return w.n;
}

#endif
