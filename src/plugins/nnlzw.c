/* nnlzw.c - the compression of the Shadow Warrior prerelease's NINJA.DAT (nnlzw.h): RLE90, then LZW of 9 to 12 bits.
 * Our own code. */
#include "nnlzw.h"

#include <stdlib.h>
#include <string.h>

#define NN_MAXBITS 12
#define NN_ENTRIES (1u << NN_MAXBITS)
#define NN_FIRST 257u

/* ---- the run-length stage, as a byte sink (decode) ------------------------------------------------------------------ */

typedef struct rle_out { unsigned char *dst; size_t dn, made; int last, esc; } rle_out;   /* last: -1 none yet; esc: a 0x90 read */

static int rle_put(rle_out *r, unsigned c)
{
    if (r->esc) {
        r->esc = 0;
        if (c == 0) {
            if (r->made >= r->dn) return -1;
            r->dst[r->made++] = 0x90;
            r->last = 0x90;
            return 0;
        }
        if (r->last < 0 || c - 1 > r->dn - r->made) return -1;
        memset(r->dst + r->made, r->last, c - 1);
        r->made += c - 1;
        return 0;
    }
    if (c == 0x90) { r->esc = 1; return 0; }
    if (r->made >= r->dn) return -1;
    r->dst[r->made++] = (unsigned char)c;
    r->last = (int)c;
    return 0;
}

int nnlzw_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, size_t *used)
{
    rle_out r = { dst, dn, 0, -1, 0 };
    if (dn == 0) { *used = 0; return 0; }
    uint16_t *prefix = malloc(NN_ENTRIES * sizeof *prefix);
    unsigned char *suffix = malloc(NN_ENTRIES), *first = malloc(NN_ENTRIES), *stack = malloc(NN_ENTRIES);
    int rc = -1;
    if (!prefix || !suffix || !first || !stack) goto done;
    uint64_t bit = 0;
    const uint64_t bits = (uint64_t)n * 8;
    unsigned nb = 9, nxt = NN_FIRST;
    int prev = -1;
    while (r.made < dn || r.esc) {
        if (bit + nb > bits) goto done;
        unsigned c = 0;
        for (unsigned k = 0; k < nb; ++k, ++bit) c |= (unsigned)(src[bit >> 3] >> (bit & 7) & 1) << k;
        unsigned len = 0, cur = c, f;
        if (c < 256) { stack[len++] = (unsigned char)c; f = c; }
        else if (c < nxt) {
            while (cur >= NN_FIRST) { stack[len++] = suffix[cur]; cur = prefix[cur]; }
            stack[len++] = (unsigned char)cur;
            f = cur;
        } else if (c == nxt && prev >= 0 && nxt < NN_ENTRIES) {   /* the entry being added: prev and its own first byte */
            f = first[prev];
            stack[len++] = (unsigned char)f;
            cur = (unsigned)prev;
            while (cur >= NN_FIRST) { stack[len++] = suffix[cur]; cur = prefix[cur]; }
            stack[len++] = (unsigned char)cur;
        } else goto done;
        while (len) if (rle_put(&r, stack[--len]) != 0) goto done;
        if (prev >= 0 && nxt < NN_ENTRIES) {
            prefix[nxt] = (uint16_t)prev;
            suffix[nxt] = (unsigned char)f;
            first[nxt] = (unsigned char)(prev < 256 ? prev : first[prev]);
            ++nxt;
            if (nxt >= (1u << nb) && nb < NN_MAXBITS) ++nb;
        }
        if (c < 256) first[c] = (unsigned char)c;
        prev = (int)c;
    }
    const uint64_t pad = (bit + 15) / 16 * 2;
    if (pad > n) goto done;
    *used = (size_t)pad;
    rc = 0;
done:
    free(prefix); free(suffix); free(first); free(stack);
    return rc;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

#define NN_HASH (1u << 14)

typedef struct bitw { unsigned char *out; size_t cap; uint64_t bit; int over; } bitw;

static void put_code(bitw *w, unsigned c, unsigned nb)
{
    for (unsigned k = 0; k < nb; ++k, ++w->bit) {
        if ((w->bit >> 3) >= w->cap) { w->over = 1; return; }
        if (c >> k & 1) w->out[w->bit >> 3] |= (unsigned char)(1u << (w->bit & 7));
    }
}

size_t nnlzw_encode(const unsigned char *dec, size_t dn, unsigned char *out, size_t cap)
{
    if (dn == 0) return 0;
    /* the run-length stage into a buffer (at most 2 bytes per byte) */
    if (dn > (SIZE_MAX - 16) / 2) return SIZE_MAX;
    unsigned char *rl = malloc(2 * dn);
    uint32_t *hkey = malloc(NN_HASH * sizeof *hkey);
    uint16_t *hval = malloc(NN_HASH * sizeof *hval);
    size_t rn = 0, res = SIZE_MAX;
    if (!rl || !hkey || !hval) goto done;
    for (size_t i = 0; i < dn;) {
        const unsigned char c = dec[i];
        size_t j = i + 1;
        while (j < dn && dec[j] == c && j - i < 255) ++j;
        if (c == 0x90) { rl[rn++] = 0x90; rl[rn++] = 0; ++i; }
        else if (j - i >= 4) { rl[rn++] = c; rl[rn++] = 0x90; rl[rn++] = (unsigned char)(j - i); i = j; }
        else { rl[rn++] = c; ++i; }
    }
    /* (rl was sized 2 * dn: a run of 4 or more makes 3 bytes, 0x90 makes 2, any other byte 1) */
    memset(hkey, 0xFF, NN_HASH * sizeof *hkey);
    memset(out, 0, cap);
    bitw w = { out, cap, 0, 0 };
    unsigned nxt = NN_FIRST, dnxt = NN_FIRST, nb = 9, cur = rl[0];
    int first = 1;
    for (size_t i = 1; i <= rn; ++i) {
        if (i < rn) {
            const uint32_t key = (uint32_t)cur << 8 | rl[i];
            uint32_t h = (key * 2654435761u) >> (32 - 14);
            while (hkey[h] != 0xFFFFFFFFu && hkey[h] != key) h = (h + 1) & (NN_HASH - 1);
            if (hkey[h] == key) { cur = hval[h]; continue; }
            if (nxt < NN_ENTRIES) { hkey[h] = key; hval[h] = (uint16_t)nxt; ++nxt; }
        }
        put_code(&w, cur, nb);
        /* the decoder's width: it adds its entry a code late, from the second code on */
        if (!first && dnxt < NN_ENTRIES) { ++dnxt; if (dnxt >= (1u << nb) && nb < NN_MAXBITS) ++nb; }
        first = 0;
        if (i < rn) cur = rl[i];
    }
    const uint64_t len = (w.bit + 15) / 16 * 2;
    if (w.over || len > cap) goto done;
    res = (size_t)len;
done:
    free(rl); free(hkey); free(hval);
    return res;
}
