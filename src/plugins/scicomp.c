/* scicomp.c - SCI's LZW, LZW1 and Huffman (scicomp.h). Our own code. */
#include "scicomp.h"

#include <stdlib.h>
#include <string.h>

#define MAXC 4096u
#define FIRST 258u
#define HBITS 14
#define HSIZE (1u << HBITS)

struct scilzw {
    /* decoder: per code its prefix, its last byte and its length (LZW1); or where it starts in the output and its
     * length (LZW) */
    uint32_t a[MAXC], len[MAXC];
    unsigned char ch[MAXC];
    /* encoder: (prefix code << 8 | byte) -> code, open addressing */
    uint32_t hkey[HSIZE];
    uint16_t hval[HSIZE];
    uint32_t stamp[HSIZE], now;
};

scilzw *scilzw_new(void) { return calloc(1, sizeof(scilzw)); }
void scilzw_free(scilzw *w) { free(w); }

/* ---- bits -------------------------------------------------------------------------------------------------------- */

typedef struct brd { const unsigned char *s; uint64_t nbits, pos; int msb; } brd;

static int getbits(brd *b, unsigned k, unsigned *v)
{
    if (b->nbits - b->pos < k) return -1;
    unsigned x = 0;
    for (unsigned i = 0; i < k; ++i, ++b->pos) {
        unsigned bit = b->msb ? (b->s[b->pos >> 3] >> (7 - (b->pos & 7))) & 1u : (b->s[b->pos >> 3] >> (b->pos & 7)) & 1u;
        x = b->msb ? x << 1 | bit : x | bit << i;
    }
    *v = x;
    return 0;
}

typedef struct bwr { unsigned char *out; size_t cap, n; uint32_t acc; unsigned na; int msb; } bwr;

static void putbits(bwr *b, unsigned v, unsigned k)
{
    for (unsigned i = 0; i < k; ++i) {
        unsigned bit = b->msb ? (v >> (k - 1 - i)) & 1u : (v >> i) & 1u;
        b->acc |= b->msb ? bit << (7 - b->na) : bit << b->na;
        if (++b->na == 8) {
            if (b->n < b->cap) b->out[b->n] = (unsigned char)b->acc;
            b->n++;
            b->acc = 0;
            b->na = 0;
        }
    }
}

static void flush(bwr *b)
{
    if (b->na) {
        if (b->n < b->cap) b->out[b->n] = (unsigned char)b->acc;
        b->n++;
        b->acc = 0;
        b->na = 0;
    }
}

/* an LZW1 code's string into out (at most room bytes of it); its first byte */
static unsigned put_string(const scilzw *w, unsigned c, unsigned char *out, size_t room)
{
    size_t L = c < 256 ? 1 : w->len[c];
    unsigned x = c, b = 0;
    for (size_t k = L; k-- > 0;) {
        b = x < 256 ? x : w->ch[x];
        if (k < room) out[k] = (unsigned char)b;
        if (x >= 256) x = w->a[x];
    }
    return b;
}

/* ---- LZW decode -------------------------------------------------------------------------------------------------- */

size_t scilzw_decode(scilzw *w, int kind, const unsigned char *src, size_t n, unsigned char *out, size_t cap, scilzw_info *info)
{
    memset(info, 0, sizeof *info);
    brd b = { src, (uint64_t)n * 8, 0, kind == SCI_LZW1 };
    unsigned bits = 9, next = FIRST, endtok = 0x1FF;
    size_t o = 0;
    int have_prev = 0;
    unsigned prev = 0;
    uint32_t codes = 0;       /* codes in this dictionary */
    int any = 0;              /* a code read at all (a reset before any is the lead) */
    for (;;) {
        unsigned c;
        if (o == cap) {
            /* made: an end code may follow */
            uint64_t keep = b.pos;
            if (getbits(&b, bits, &c) == 0 && c == 257) info->ended = 1;
            else b.pos = keep;
            break;
        }
        if (getbits(&b, bits, &c) != 0) return SIZE_MAX;
        if (c == 257) { info->ended = 1; break; }
        if (c == 256) {
            if (!any) info->lead = 1;
            else {
                if (info->nepochs == SCILZW_MAXEPOCH) return SIZE_MAX;
                info->epoch[info->nepochs++] = codes;
            }
            any = 1;
            codes = 0;
            bits = 9; next = FIRST; endtok = 0x1FF; have_prev = 0;
            continue;
        }
        any = 1;
        ++codes;
        if (kind == SCI_LZW0) {
            size_t start = o, L;
            if (c < 256) {
                out[o++] = (unsigned char)c;
                L = 1;
            } else {
                if (c >= next) return SIZE_MAX;
                L = w->len[c];
                size_t from = w->a[c];
                if (L > cap - o) L = cap - o;
                for (size_t k = 0; k < L; ++k) out[o + k] = out[from + k];
                o += L;
            }
            if (next > endtok && bits < 12) { bits++; endtok = endtok << 1 | 1; }
            if (next <= endtok) { w->a[next] = (uint32_t)start; w->len[next] = (uint32_t)L + 1; next++; }
            continue;
        }
        /* LZW1 */
        if (!have_prev) {
            if (c > 255) return SIZE_MAX;
            out[o++] = (unsigned char)c;
            prev = c;
            have_prev = 1;
            continue;
        }
        unsigned first;
        size_t room = cap - o;
        if (c < next) {
            first = put_string(w, c, out + o, room);
            size_t L = c < 256 ? 1 : w->len[c];
            o += L < room ? L : room;
        } else if (c == next) {
            /* the previous string and its own first byte */
            size_t Lp = prev < 256 ? 1 : w->len[prev];
            first = put_string(w, prev, out + o, room);
            if (Lp < room) out[o + Lp] = (unsigned char)first;
            o += Lp + 1 < room ? Lp + 1 : room;
        } else return SIZE_MAX;
        if (next <= endtok) {
            w->a[next] = prev;
            w->ch[next] = (unsigned char)first;
            w->len[next] = (prev < 256 ? 1 : w->len[prev]) + 1;
            next++;
            if (next == endtok && bits < 12) { bits++; endtok = endtok << 1 | 1; }
        }
        prev = c;
    }
    info->made = o;
    info->bits = b.pos;
    return (size_t)((b.pos + 7) >> 3);
}

/* ---- LZW encode -------------------------------------------------------------------------------------------------- */

static void hclear(scilzw *w) { if (++w->now == 0) { memset(w->stamp, 0, sizeof w->stamp); w->now = 1; } }

static unsigned hslot(const scilzw *w, uint32_t key)
{
    unsigned h = (key * 2654435761u) >> (32 - HBITS);
    while (w->stamp[h] == w->now && w->hkey[h] != key) h = (h + 1) & (HSIZE - 1);
    return h;
}

static int hget(const scilzw *w, unsigned pre, unsigned char c, unsigned *code)
{
    uint32_t key = (uint32_t)pre << 8 | c;
    unsigned h = hslot(w, key);
    if (w->stamp[h] != w->now) return 0;
    *code = w->hval[h];
    return 1;
}

static void hput(scilzw *w, unsigned pre, unsigned char c, unsigned code)
{
    uint32_t key = (uint32_t)pre << 8 | c;
    unsigned h = hslot(w, key);
    w->stamp[h] = w->now;
    w->hkey[h] = key;
    w->hval[h] = (uint16_t)code;
}

size_t scilzw_encode(scilzw *w, int kind, const unsigned char *dec, size_t dn, const scilzw_plan *plan, unsigned char *out, size_t cap)
{
    bwr b = { out, cap, 0, 0, 0, kind == SCI_LZW1 };
    unsigned bits = 9, next = FIRST, endtok = 0x1FF;
    hclear(w);
    if (plan->lead) putbits(&b, 256, 9);
    size_t i = 0;
    uint32_t codes = 0, e = 0;
    while (i < dn) {
        uint32_t want = e < plan->nepochs ? plan->epoch[e] : plan->dflt;
        if (want && codes == want) {
            putbits(&b, 256, bits);
            bits = 9; next = FIRST; endtok = 0x1FF;
            hclear(w);
            codes = 0;
            ++e;
        }
        unsigned c = dec[i], x;
        size_t j = i + 1;
        while (j < dn && hget(w, c, dec[j], &x)) { c = x; ++j; }
        putbits(&b, c, bits);
        if (kind == SCI_LZW0) {
            if (next > endtok && bits < 12) { bits++; endtok = endtok << 1 | 1; }
            if (next <= endtok) { if (j < dn) hput(w, c, dec[j], next); next++; }
        } else {
            /* the decoder adds (the previous string, this one's first byte) as it reads this code: the encoder put it in
             * the dictionary already when the previous one ended (so this one could use it) */
            if (codes && next <= endtok) {
                next++;
                if (next == endtok && bits < 12) { bits++; endtok = endtok << 1 | 1; }
            }
            if (j < dn && next <= endtok) hput(w, c, dec[j], next);
        }
        ++codes;
        i = j;
    }
    if (plan->end) putbits(&b, 257, bits);
    flush(&b);
    for (uint32_t k = 0; k < plan->pad; ++k) {
        if (b.n < b.cap) b.out[b.n] = 0;
        b.n++;
    }
    return b.n;
}

/* ---- Huffman ------------------------------------------------------------------------------------------------------ */

size_t scihuf_decode(const unsigned char *src, size_t n, unsigned char *out, size_t dn)
{
    if (n < 2) return SIZE_MAX;
    unsigned nn = src[0], term = src[1] | 0x100u;
    if (nn == 0 || 2 + 2 * (size_t)nn > n) return SIZE_MAX;
    const unsigned char *nodes = src + 2;
    brd b = { src + 2 + 2 * nn, (uint64_t)(n - 2 - 2 * nn) * 8, 0, 1 };
    size_t o = 0;
    while (o < dn) {
        unsigned at = 0, steps = 0;
        unsigned v;
        for (;;) {
            unsigned kids = nodes[2 * at + 1];
            if (!kids) { v = nodes[2 * at]; break; }
            unsigned bit;
            if (getbits(&b, 1, &bit) != 0) return SIZE_MAX;
            unsigned nx = bit ? kids & 0x0F : kids >> 4;
            if (bit && nx == 0) {
                if (getbits(&b, 8, &v) != 0) return SIZE_MAX;
                v |= 0x100;
                break;
            }
            if (nx == 0 || at + nx >= nn || ++steps > 256) return SIZE_MAX;
            at += nx;
        }
        if (v == term) return SIZE_MAX;   /* (ended before its bytes were made) */
        out[o++] = (unsigned char)v;
    }
    /* the terminator may follow: read it when it does */
    uint64_t keep = b.pos;
    unsigned at = 0, steps = 0;
    for (;;) {
        unsigned kids = nodes[2 * at + 1], bit, v;
        if (!kids || getbits(&b, 1, &bit) != 0) { b.pos = keep; break; }
        unsigned nx = bit ? kids & 0x0F : kids >> 4;
        if (bit && nx == 0) {
            if (getbits(&b, 8, &v) != 0 || (v | 0x100u) != term) b.pos = keep;
            break;
        }
        if (nx == 0 || at + nx >= nn || ++steps > 256) { b.pos = keep; break; }
        at += nx;
    }
    return 2 + 2 * (size_t)nn + (size_t)((b.pos + 7) >> 3);
}

typedef struct hpath { uint32_t bits; unsigned len; int have; } hpath;

size_t scihuf_encode(const unsigned char *head, size_t hn, const unsigned char *dec, size_t dn, int term, unsigned char *out, size_t cap)
{
    if (hn < 2) return SIZE_MAX;
    unsigned nn = head[0];
    if (nn == 0 || hn != 2 + 2 * (size_t)nn) return SIZE_MAX;
    const unsigned char *nodes = head + 2;
    /* every node's path from the root (the first path found to it, nodes visited in order) */
    hpath *p = calloc(nn, sizeof *p);
    if (!p) return SIZE_MAX;
    p[0].have = 1;
    for (unsigned at = 0; at < nn; ++at) {
        if (!p[at].have) continue;
        unsigned kids = nodes[2 * at + 1];
        if (!kids || p[at].len >= 24) continue;
        unsigned c0 = kids >> 4, c1 = kids & 0x0F;
        if (c0 && at + c0 < nn && !p[at + c0].have) { p[at + c0].have = 1; p[at + c0].bits = p[at].bits << 1; p[at + c0].len = p[at].len + 1; }
        if (c1 && at + c1 < nn && !p[at + c1].have) { p[at + c1].have = 1; p[at + c1].bits = p[at].bits << 1 | 1; p[at + c1].len = p[at].len + 1; }
    }
    hpath leaf[256], esc = { 0, 0, 0 };
    memset(leaf, 0, sizeof leaf);
    for (unsigned at = 0; at < nn; ++at) {
        if (!p[at].have) continue;
        unsigned kids = nodes[2 * at + 1];
        if (!kids) { if (!leaf[nodes[2 * at]].have) leaf[nodes[2 * at]] = p[at]; }
        else if ((kids & 0x0F) == 0 && !esc.have && p[at].len < 24) { esc.have = 1; esc.bits = p[at].bits << 1 | 1; esc.len = p[at].len + 1; }
    }
    free(p);
    bwr b = { out, cap, 0, 0, 0, 1 };
    if (2 + 2 * (size_t)nn <= cap) memcpy(out, head, 2 + 2 * (size_t)nn);
    b.n = 2 + 2 * (size_t)nn;
    if (b.n > cap) b.out = NULL, b.cap = 0;
    for (size_t i = 0; i < dn; ++i) {
        const hpath *h = &leaf[dec[i]];
        if (h->have) putbits(&b, h->bits, h->len);
        else if (esc.have && dec[i] != head[1]) { putbits(&b, esc.bits, esc.len); putbits(&b, dec[i], 8); }
        else return SIZE_MAX;
    }
    if (term) {
        if (!esc.have) return SIZE_MAX;
        putbits(&b, esc.bits, esc.len);
        putbits(&b, head[1], 8);
    }
    flush(&b);
    return b.n;
}
