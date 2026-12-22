/* mslz.c - Microsoft's LZSS streams (mslz.h): the decoders, and the encoder that makes a stream again from its decoded
 * bytes and its fixes. Our own code: the tree is Haruhiko Okumura's LZSS.C algorithm (1989, public domain), written
 * anew, with the parameters and layouts COMPRESS.EXE and the Windows Help compiler used. */
#include "mslz.h"

#include <stdlib.h>
#include <string.h>

#define N 4096                 /* the layouts' window */
#define RMAX 8192              /* the predictor's largest ring */
#define FMAX 18
#define NIL RMAX

struct mslz {
    uint16_t tb[RMAX + FMAX - 1];     /* the ring, its first F - 1 places mirrored past its end; a byte kept out of the
                                         dictionary (lit) is 256 + its position mod 32768: it equals nothing */
    int lson[RMAX + 1], rson[RMAX + 257], dad[RMAX + 1];
    int mpos, mlen;
    /* the predictor's walk: its ring (rn places), the age at which a string leaves it (lag), whether a string of F
     * equal bytes replaces its older twin (repl: LZSS.C) or goes beside it (the Help compiler's) */
    int F, r, s, len, rn, lag, repl;
    const unsigned char *dec, *lit;
    size_t dn, src, cur;          /* cur: the position the predictor is at */
};

mslz *mslz_new(void) { return calloc(1, sizeof(mslz)); }
void mslz_free(mslz *w) { free(w); }

static void ins(mslz *t, int r)
{
    int i, p, cmp = 1;
    const uint16_t *key = &t->tb[r];
    if (key[0] > 255) { t->mlen = 0; return; }   /* (a byte kept out of the dictionary starts no string) */
    p = NIL + 1 + key[0];
    t->rson[r] = t->lson[r] = NIL;
    t->mlen = 0;
    for (;;) {
        if (cmp >= 0) {
            if (t->rson[p] != NIL) p = t->rson[p];
            else { t->rson[p] = r; t->dad[r] = p; return; }
        } else {
            if (t->lson[p] != NIL) p = t->lson[p];
            else { t->lson[p] = r; t->dad[r] = p; return; }
        }
        for (i = 1; i < t->F; i++)
            if ((cmp = key[i] - t->tb[p + i]) != 0) break;
        if (i > t->mlen) {
            t->mpos = p;
            t->mlen = i;
        }
        if (i >= t->F && t->repl) break;   /* (else it goes on: cmp is 0, to the right) */
    }
    /* a string of F equal bytes: the newer one replaces the node */
    t->dad[r] = t->dad[p];
    t->lson[r] = t->lson[p];
    t->rson[r] = t->rson[p];
    t->dad[t->lson[p]] = r;
    t->dad[t->rson[p]] = r;
    if (t->rson[t->dad[p]] == p) t->rson[t->dad[p]] = r;
    else t->lson[t->dad[p]] = r;
    t->dad[p] = NIL;
}

static void del(mslz *t, int p)
{
    int q;
    if (t->dad[p] == NIL) return;
    if (t->rson[p] == NIL) q = t->lson[p];
    else if (t->lson[p] == NIL) q = t->rson[p];
    else {
        q = t->lson[p];
        if (t->rson[q] != NIL) {
            do { q = t->rson[q]; } while (t->rson[q] != NIL);
            t->rson[t->dad[q]] = t->lson[q];
            t->dad[t->lson[q]] = t->dad[q];
            t->lson[q] = t->lson[p];
            t->dad[t->lson[p]] = q;
        }
        t->rson[q] = t->rson[p];
        t->dad[t->rson[p]] = q;
    }
    t->dad[q] = t->dad[p];
    if (t->rson[t->dad[p]] == p) t->rson[t->dad[p]] = q;
    else t->lson[t->dad[p]] = q;
    t->dad[p] = NIL;
}

/* the predictor at the stream's first position (0: nothing to code) */
static uint16_t sym(const mslz *t, size_t i) { return t->lit && t->lit[i] ? (uint16_t)(256 + (i & 0x7FFF)) : t->dec[i]; }

static int pred_init(mslz *t, int fmt, const unsigned char *dec, const unsigned char *lit, size_t dn)
{
    t->F = fmt == MSLZ_SZDD ? 16 : 18;
    t->rn = fmt == MSLZ_HELP2 ? RMAX : N;
    t->lag = fmt == MSLZ_HELP2 ? N : N - t->F;   /* (LZSS.C: the slot the next byte goes to; the Help compiler: 4,096 back) */
    t->repl = fmt != MSLZ_HELP2;
    for (int i = NIL + 1; i <= NIL + 256; i++) t->rson[i] = NIL;
    for (int i = 0; i < RMAX; i++) t->dad[i] = NIL;
    memset(t->tb, 0, sizeof t->tb);   /* as LZSS.C's static buffer: zeros, then the fill before the start */
    if (fmt == MSLZ_SZDD) for (int i = 0; i < N - t->F; i++) t->tb[i] = ' ';
    t->dec = dec;
    t->lit = lit;
    t->dn = dn;
    t->src = 0;
    t->cur = 0;
    t->s = 0;
    t->r = t->rn - t->F;
    for (t->len = 0; t->len < t->F && t->src < dn; t->len++) t->tb[t->r + t->len] = sym(t, t->src++);
    if (t->len == 0) return 0;
    if (fmt == MSLZ_SZDD)   /* LZSS.C: the F strings of spaces before the start (a match may reach them) */
        for (int i = 1; i <= t->F; i++) ins(t, t->r - i);
    ins(t, t->r);
    return 1;
}

/* one position on */
static void pred_step(mslz *t)
{
    const int m = t->rn - 1;
    del(t, (t->r - t->lag) & m);   /* (LZSS.C's: s, the slot the next byte goes to) */
    t->cur++;
    if (t->src < t->dn) {
        uint16_t c = sym(t, t->src++);
        t->tb[t->s] = c;
        if (t->s < t->F - 1) t->tb[t->s + t->rn] = c;
        t->s = (t->s + 1) & m;
        t->r = (t->r + 1) & m;
        ins(t, t->r);
    } else {
        t->s = (t->s + 1) & m;
        t->r = (t->r + 1) & m;
        if (--t->len) ins(t, t->r);
    }
}

/* the predictor's item at its position: 0 a literal, else 1 + the match's code */
static unsigned pred_item(const mslz *t, int fmt)
{
    int ml = t->mlen > t->len ? t->len : t->mlen;
    if (ml <= 2 || (t->lit && t->lit[t->cur])) return 0;
    if (fmt == MSLZ_SZDD)
        return 1 + (((unsigned)t->mpos & 0xFF) | ((((unsigned)t->mpos >> 4) & 0xF0) | (unsigned)(ml - 3)) << 8);
    unsigned dist = (unsigned)(t->r - t->mpos) & (unsigned)(t->rn - 1);
    return 1 + ((dist - 1) | (unsigned)(ml - 3) << 12);
}

static unsigned code_len(int fmt, unsigned code) { return fmt == MSLZ_SZDD ? (code >> 8 & 15) + 3 : (code >> 12) + 3; }
static int is_match(int fmt, unsigned flags, int bit) { return ((flags >> bit) & 1) == (fmt == MSLZ_SZDD ? 0u : 1u); }
static unsigned match_bit(int fmt, int bit, int match) { return (unsigned)(match == (fmt != MSLZ_SZDD)) << bit; }

size_t mslz_decode(int fmt, const unsigned char *src, size_t n, unsigned char *out, size_t dn)
{
    unsigned char ring[N];
    memset(ring, ' ', sizeof ring);
    size_t p = 0, o = 0;
    unsigned r = N - 16, flags = 0;
    int bit = 8;
    while (o < dn) {
        if (bit == 8) {
            if (p >= n) return SIZE_MAX;
            flags = src[p++];
            bit = 0;
        }
        if (!is_match(fmt, flags, bit++)) {
            if (p >= n) return SIZE_MAX;
            out[o] = src[p++];
            if (fmt == MSLZ_SZDD) { ring[r] = out[o]; r = (r + 1) & (N - 1); }
            o++;
            continue;
        }
        if (n - p < 2) return SIZE_MAX;
        unsigned code = src[p] | (unsigned)src[p + 1] << 8, l = code_len(fmt, code);
        p += 2;
        if (fmt == MSLZ_SZDD) {
            unsigned at = (code & 0xFF) | (code >> 4 & 0xF00);
            for (unsigned k = 0; k < l && o < dn; ++k) {
                unsigned char c = ring[(at + k) & (N - 1)];
                out[o++] = ring[r] = c;
                r = (r + 1) & (N - 1);
            }
        } else {
            size_t dist = (code & 0xFFF) + 1;
            if (dist > o) return SIZE_MAX;
            for (unsigned k = 0; k < l && o < dn; ++k, ++o) out[o] = out[o - dist];
        }
    }
    return p;
}

size_t mslz_decode_all(int fmt, const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *dn)
{
    unsigned char ring[N];
    memset(ring, ' ', sizeof ring);
    size_t p = 0, o = 0;
    unsigned r = N - 16;
    while (p < n) {
        unsigned flags = src[p++];
        for (int bit = 0; bit < 8 && p < n; ++bit) {
            if (!is_match(fmt, flags, bit)) {
                if (o >= cap) return SIZE_MAX;
                out[o] = src[p++];
                if (fmt == MSLZ_SZDD) { ring[r] = out[o]; r = (r + 1) & (N - 1); }
                o++;
                continue;
            }
            if (n - p < 2) return SIZE_MAX;
            unsigned code = src[p] | (unsigned)src[p + 1] << 8, l = code_len(fmt, code);
            p += 2;
            if (l > cap - o) return SIZE_MAX;
            if (fmt == MSLZ_SZDD) {
                unsigned at = (code & 0xFF) | (code >> 4 & 0xF00);
                for (unsigned k = 0; k < l; ++k) {
                    unsigned char c = ring[(at + k) & (N - 1)];
                    out[o++] = ring[r] = c;
                    r = (r + 1) & (N - 1);
                }
            } else {
                size_t dist = (code & 0xFFF) + 1;
                if (dist > o) return SIZE_MAX;
                for (unsigned k = 0; k < l; ++k, ++o) out[o] = out[o - dist];
            }
        }
    }
    *dn = o;
    return n;
}

/* ---- fixes --------------------------------------------------------------------------------------------------------- */

#define RUN0 0x10000u   /* an item above it: a run of (item - RUN0 + 1) literals */

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;

static void vput(vbuf *b, uint64_t v)
{
    if (b->n + 10 > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 64;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    do { unsigned char x = v & 0x7F; v >>= 7; b->p[b->n++] = x | (v ? 0x80 : 0); } while (v);
}

static int vget(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int sh = 0; sh < 64; sh += 7) {
        if (*i >= n) return -1;
        unsigned char x = p[(*i)++];
        *v |= (uint64_t)(x & 0x7F) << sh;
        if (!(x & 0x80)) return 0;
    }
    return -1;
}

int mslz_fixes_lit(mslz *w, int fmt, const unsigned char *src, size_t n, const unsigned char *dec, const unsigned char *lit,
                   size_t dn, unsigned char **fix, size_t *nfix, size_t *used)
{
    *fix = NULL;
    *nfix = 0;
    unsigned char *chk = malloc(dn ? dn : 1);
    if (!chk) return -2;
    size_t u = mslz_decode(fmt, src, n, chk, dn);
    int same = u != SIZE_MAX && (dn == 0 || memcmp(chk, dec, dn) == 0);
    free(chk);
    if (!same) return -1;
    *used = u;
    typedef struct fx { uint64_t gap; unsigned item; } fx;
    fx *fl = NULL;
    size_t nfl = 0, cfl = 0;
    int oom = 0;
    uint64_t gap = 0;
    unsigned lastflag = 0, myflag = 0;
    if (dn && pred_init(w, fmt, dec, lit, dn)) {
        size_t p = 0, k = 0;
        unsigned flags = 0;
        int bit = 8;
        while (k < dn) {
            if (bit == 8) { flags = lastflag = src[p++]; myflag = 0; bit = 0; }
            unsigned item = 0, adv = 1;
            int m = is_match(fmt, flags, bit);
            if (m) {
                item = 1 + (src[p] | (unsigned)src[p + 1] << 8);
                adv = code_len(fmt, item - 1);
                p += 2;
            } else p++;
            myflag |= match_bit(fmt, bit, m);
            bit++;
            if (item != pred_item(w, fmt)) {
                if (nfl == cfl) {
                    size_t c = cfl ? cfl * 2 : 256;
                    fx *q = realloc(fl, c * sizeof *q);
                    if (!q) { oom = 1; break; }
                    fl = q;
                    cfl = c;
                }
                fl[nfl++] = (fx){ gap, item };
                gap = 0;
            } else ++gap;
            if (adv > dn - k) adv = (unsigned)(dn - k);
            for (unsigned j = 0; j < adv; ++j) pred_step(w);
            k += adv;
        }
    }
    /* literal fixes one after another: one run */
    vbuf items = { 0 };
    uint64_t nfixes = 0;
    for (size_t i = 0; i < nfl && !oom;) {
        size_t R = 1;
        if (fl[i].item == 0)
            while (i + R < nfl && fl[i + R].gap == 0 && fl[i + R].item == 0 && R < (1u << 30)) ++R;
        vput(&items, fl[i].gap);
        vput(&items, R > 1 ? RUN0 + R - 1 : fl[i].item);
        ++nfixes;
        i += R;
    }
    free(fl);
    vbuf out = { 0 };
    out.oom = oom;
    vput(&out, nfixes);
    if (items.n && !out.oom) {
        if (out.n + items.n + 10 > out.cap) {
            unsigned char *q = realloc(out.p, out.n + items.n + 10);
            if (!q) out.oom = 1;
            else { out.p = q; out.cap = out.n + items.n + 10; }
        }
        if (!out.oom) { memcpy(out.p + out.n, items.p, items.n); out.n += items.n; }
    }
    vput(&out, (lastflag ^ myflag) & 0xFF);
    int bad = out.oom || items.oom;
    free(items.p);
    if (bad) { free(out.p); return -2; }
    *fix = out.p;
    *nfix = out.n;
    return 0;
}

size_t mslz_encode_lit(mslz *w, int fmt, const unsigned char *dec, const unsigned char *lit, size_t dn, const unsigned char *fix,
                       size_t nfix, unsigned char *out, size_t cap)
{
    static const unsigned char none[2] = { 0, 0 };
    if (!fix) { fix = none; nfix = 2; }
    size_t fi = 0;
    uint64_t nfixes, gap = UINT64_MAX, fitem = 0, endx, run = 0;
    if (vget(fix, nfix, &fi, &nfixes) || nfixes > nfix) return SIZE_MAX;
    if (nfixes) {
        if (vget(fix, nfix, &fi, &gap) || vget(fix, nfix, &fi, &fitem) || fitem > RUN0 + (1u << 30)) return SIZE_MAX;
        --nfixes;
    }
    size_t o = 0;
    unsigned flags = 0;
    int bit = 8;
    unsigned char grp[17];
    size_t gn = 0;
    if (dn && pred_init(w, fmt, dec, lit, dn)) {
        size_t k = 0;
        while (k < dn) {
            if (bit == 8) {
                if (gn) { if (o > cap || gn > cap - o) return cap + 1; grp[0] = (unsigned char)flags; memcpy(out + o, grp, gn); o += gn; }
                flags = 0; bit = 0; gn = 1;
            }
            unsigned item;
            if (gap == 0) {
                if (fitem > RUN0 && run == 0) run = fitem - RUN0 + 1;   /* a run of literals */
                item = run ? 0 : (unsigned)fitem;
                if (run && --run) {
                    /* (more of the run to come) */
                } else if (nfixes) {
                    if (vget(fix, nfix, &fi, &gap) || vget(fix, nfix, &fi, &fitem) || fitem > RUN0 + (1u << 30)) return SIZE_MAX;
                    --nfixes;
                } else gap = UINT64_MAX;
            } else {
                item = pred_item(w, fmt);
                if (gap != UINT64_MAX) --gap;
            }
            unsigned adv = 1;
            if (item) {
                unsigned code = item - 1;
                grp[gn++] = (unsigned char)code;
                grp[gn++] = (unsigned char)(code >> 8);
                adv = code_len(fmt, code);
            } else grp[gn++] = dec[k];
            flags |= match_bit(fmt, bit, item != 0);
            bit++;
            if (adv > dn - k) adv = (unsigned)(dn - k);
            for (unsigned j = 0; j < adv; ++j) pred_step(w);
            k += adv;
        }
    }
    if (gap != UINT64_MAX || vget(fix, nfix, &fi, &endx) || fi != nfix || endx > 0xFF) return SIZE_MAX;
    if (gn) {
        if (o > cap || gn > cap - o) return cap + 1;
        grp[0] = (unsigned char)(flags ^ (unsigned)endx);
        memcpy(out + o, grp, gn);
        o += gn;
    } else if (endx) return SIZE_MAX;
    return o;
}

int mslz_fixes(mslz *w, int fmt, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **fix,
               size_t *nfix, size_t *used)
{
    return mslz_fixes_lit(w, fmt, src, n, dec, NULL, dn, fix, nfix, used);
}

size_t mslz_encode(mslz *w, int fmt, const unsigned char *dec, size_t dn, const unsigned char *fix, size_t nfix,
                   unsigned char *out, size_t cap)
{
    return mslz_encode_lit(w, fmt, dec, NULL, dn, fix, nfix, out, cap);
}
