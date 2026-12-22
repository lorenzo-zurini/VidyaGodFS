/* nlz.c - NeoLite 2's block LZ as decoded bytes plus an ops record, and back (nlz.h). Written from the stub's own code
 * (RCT.EXE, RVA 0x4471fe: its jump table at 0x4471be); one routine runs both ways, as d64.c does: DECODE reads the
 * block and writes the decoded bytes and the ops; ENCODE reads the ops and the decoded bytes and writes the block. */
#include "nlz.h"

#include <stdlib.h>
#include <string.h>

typedef struct nst {
    int enc;
    const uint8_t *in; size_t inn, ip;      /* DECODE: the block; ENCODE: the ops */
    uint8_t *out; size_t outcap, op;        /* DECODE: the ops (or NULL); ENCODE: the block */
    uint8_t *dec; size_t decn, dp;          /* DECODE: written (dp = its length); ENCODE: read (decn its size, dp the position) */
    size_t streamed;                        /* the block's bytes so far (both ways) */
    uint32_t nib, bits; int nn, nb;
    uint16_t hist[NLZ_MAX_OUT + 300];
    size_t nh;
    int bad;
} nst;

/* n control bytes (not literals): from `in` to `out` */
static uint32_t ctl(nst *s, int n)
{
    uint32_t v = 0;
    if (s->ip + (size_t)n > s->inn) { s->bad = 1; return 0; }
    for (int i = 0; i < n; ++i) {
        uint8_t b = s->in[s->ip++];
        v |= (uint32_t)b << (8 * i);
        if (s->out) { if (s->op >= s->outcap) { s->bad = 1; return 0; } s->out[s->op++] = b; }
    }
    s->streamed += (size_t)n;
    return v;
}
static unsigned nib(nst *s)
{
    if (s->nn == 0) { s->nib = ctl(s, 4); s->nn = 8; }
    unsigned v = s->nib & 15; s->nib >>= 4; s->nn--;
    return v;
}
static unsigned bit(nst *s)
{
    if (s->nb == 0) { s->bits = ctl(s, 4); s->nb = 32; }
    unsigned v = s->bits & 1; s->bits >>= 1; s->nb--;
    return v;
}
static unsigned hi(nst *s) { unsigned n = nib(s); return n ? n : (nib(s) | 0x10); }

static size_t pos(const nst *s) { return s->dp; }

static void lits(nst *s, unsigned n)
{
    for (unsigned k = 0; k < n && !s->bad; ++k) {
        if (s->nh >= sizeof s->hist / sizeof s->hist[0] || pos(s) >= NLZ_MAX_OUT) { s->bad = 1; return; }
        s->hist[s->nh++] = (uint16_t)pos(s);
        if (!s->enc) {
            if (s->ip >= s->inn) { s->bad = 1; return; }
            s->dec[s->dp++] = s->in[s->ip++];
        } else {
            if (s->dp >= s->decn || s->op >= s->outcap) { s->bad = 1; return; }
            s->out[s->op++] = s->dec[s->dp++];
        }
        s->streamed++;
    }
}

/* a match of n bytes from token idx back; pair: the opcode copies a byte then a word (ops 0 and 3: a distance of 1 reads a
 * byte not yet written, which no decoder here can know: refused) */
static void match(nst *s, unsigned idx, unsigned n, int pair)
{
    if (s->bad) return;
    if (idx >= s->nh || s->nh >= sizeof s->hist / sizeof s->hist[0]) { s->bad = 1; return; }
    size_t src = s->hist[s->nh - 1 - idx], d = pos(s);
    if (src >= d || (pair && d - src == 1) || d + n > NLZ_MAX_OUT) { s->bad = 1; return; }
    s->hist[s->nh++] = (uint16_t)d;
    if (!s->enc) { for (unsigned k = 0; k < n; ++k) s->dec[s->dp + k] = s->dec[src + k]; s->dp += n; }
    else { if (s->decn - s->dp < n) { s->bad = 1; return; } s->dp += n; }
}

static void idxmatch(nst *s, unsigned n, int wide)
{
    if (wide) { unsigned h = hi(s); match(s, h << 8 | ctl(s, 1), n, 0); }
    else match(s, ctl(s, 1), n, 0);
}

static int run(nst *s)
{
    for (;;) {
        if (s->bad) return -1;
        if (s->streamed > NLZ_MAX_IN) return -1;
        unsigned op = nib(s);
        if (s->bad) return -1;
        switch (op) {
        case 0: match(s, ctl(s, 1), 3, 1); break;
        case 1: match(s, ctl(s, 1), 4, 0); break;
        case 2: match(s, ctl(s, 1), 5, 0); break;
        case 3: match(s, ctl(s, 1) + 0x100, 3, 1); break;
        case 4: {
            unsigned n = nib(s);
            if (n >= 2) match(s, n << 8 | ctl(s, 1), 3, 0);
            else match(s, 0, 3 + n, 0);
            break;
        }
        case 5: case 6: { unsigned h = hi(s); match(s, h << 8 | ctl(s, 1), op == 5 ? 4 : 5, 0); break; }
        case 7: idxmatch(s, 6, (int)bit(s)); break;
        case 8: { unsigned n = 7 + bit(s); idxmatch(s, n, (int)bit(s)); break; }
        case 9: { unsigned n = bit(s) << 1; n |= bit(s); idxmatch(s, n + 9, (int)bit(s)); break; }
        case 10: lits(s, 1); break;
        case 11: lits(s, 2); break;
        case 12: { unsigned b = bit(s); lits(s, 3); if (b) lits(s, 1); break; }
        case 13: { unsigned n = bit(s) << 1; n |= bit(s); lits(s, n + 5); break; }
        case 14: lits(s, nib(s) + 9); break;
        default:
            if (!bit(s)) { unsigned n = nib(s) + 13; idxmatch(s, n, (int)bit(s)); }
            else if (!bit(s)) lits(s, ctl(s, 1) + 25);
            else {
                unsigned n = ctl(s, 1) + 29;
                if (s->bad) return -1;
                if (n == 0x11c) return 0;
                idxmatch(s, n, (int)bit(s));
            }
        }
        if (pos(s) > NLZ_MAX_OUT) return -1;
    }
}

int nlz_decode(const uint8_t *in, size_t inn, uint8_t *out, size_t *outn, size_t *used, uint8_t *ops, size_t *opsn)
{
    nst *s = calloc(1, sizeof *s);   /* (a history of 32 Ki entries: not on the stack) */
    if (!s) return -1;
    s->in = in; s->inn = inn; s->out = ops; s->outcap = inn; s->dec = out;
    int rc = run(s);
    if (!rc) { *outn = s->dp; *used = s->ip; if (opsn) *opsn = s->op; }
    free(s);
    return rc;
}

int nlz_encode(const uint8_t *dec, size_t decn, const uint8_t *ops, size_t opsn, uint8_t *out, size_t outcap, size_t *outn,
               size_t *decused)
{
    nst *s = calloc(1, sizeof *s);
    if (!s) return -1;
    s->enc = 1;
    s->in = ops; s->inn = opsn; s->out = out; s->outcap = outcap;
    s->dec = (uint8_t *)dec; s->decn = decn;
    int rc = run(s) || s->ip != opsn ? -1 : 0;
    if (!rc) { *outn = s->op; *decused = s->dp; }
    free(s);
    return rc;
}
