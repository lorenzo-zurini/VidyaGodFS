/* petlz.c - Petite's LZ stream decoded and made again from its ops (petlz.h). One routine runs both ways. */
#include "petlz.h"

#include <string.h>

typedef struct pc {
    int rebuild, err;
    const uint8_t *src; size_t n, sp;          /* decode: the stream in */
    uint8_t *ops_out; size_t on;               /* decode: ops out */
    const uint8_t *ops; size_t opsn, op;       /* rebuild: ops in */
    uint8_t *sout; size_t scap, so;            /* rebuild: the stream out */
    uint8_t *out; const uint8_t *dec;          /* the decoded bytes (written in decode, read in rebuild) */
    size_t size, dp;
    uint32_t bb; int bc;
} pc;

static uint32_t word(pc *c)
{
    uint32_t v = 0;
    if (!c->rebuild) {
        if (c->n - c->sp < 4) { c->err = 1; return 0; }
        for (int i = 0; i < 4; ++i) v |= (uint32_t)c->src[c->sp + (size_t)i] << (8 * i);
        if (c->ops_out) memcpy(c->ops_out + c->on, c->src + c->sp, 4);
        c->sp += 4; c->on += 4;
    } else {
        if (c->opsn - c->op < 4 || c->scap - c->so < 4) { c->err = 1; return 0; }
        for (int i = 0; i < 4; ++i) v |= (uint32_t)c->ops[c->op + (size_t)i] << (8 * i);
        memcpy(c->sout + c->so, c->ops + c->op, 4);
        c->op += 4; c->so += 4;
    }
    return v;
}
static unsigned bit(pc *c)
{
    if (c->bc == 0) { c->bb = word(c); c->bc = 32; }
    c->bc--;
    return (unsigned)(c->bb >> c->bc) & 1u;
}
static void literal(pc *c)
{
    if (c->dp >= c->size) { c->err = 1; return; }
    uint8_t key = (uint8_t)(c->size - c->dp);
    if (!c->rebuild) {
        if (c->sp >= c->n) { c->err = 1; return; }
        c->out[c->dp++] = (uint8_t)(c->src[c->sp++] ^ key);
    } else {
        if (c->so >= c->scap) { c->err = 1; return; }
        c->sout[c->so++] = (uint8_t)(c->dec[c->dp++] ^ key);
    }
}
static uint32_t pgamma(pc *c)
{
    uint32_t g = 1;
    for (int k = 0; k < 32 && !c->err; ++k) {
        g = g * 2 + bit(c);
        if (!bit(c)) return g;
    }
    c->err = 1;
    return 0;
}
static int run(pc *c)
{
    unsigned nb = c->size < 50000 ? 5 : 8;
    uint32_t t1 = c->size < 50000 ? 0x3A0 : 0x500, t2 = c->size < 50000 ? 0x3FA0 : 0x7D00, last = 1;
    literal(c);
    while (!c->err && c->dp < c->size) {
        if (!bit(c)) { literal(c); continue; }
        uint32_t g = pgamma(c), off, extra = 0;
        if (c->err) return -1;
        if (g < 3) off = last;
        else {
            uint32_t v = g - 3;
            if (v >> (32 - nb)) return -1;
            for (unsigned k = 0; k < nb; ++k) v = v * 2 + bit(c);
            if (v == 0xFFFFFFFFu) return -1;
            off = v + 1;
            extra = 1 + (off > t1) + (off > t2);
            last = off;
        }
        uint32_t len = bit(c);
        len = len * 2 + bit(c);
        if (len == 0) len = pgamma(c) + 2;
        len += extra;
        if (c->err || off > c->dp || len > c->size - c->dp) return -1;
        if (!c->rebuild) {
            uint8_t *d = c->out + c->dp;
            for (uint32_t i = 0; i < len; ++i) d[i] = d[(ptrdiff_t)i - (ptrdiff_t)off];
        } else {
            const uint8_t *d = c->dec + c->dp;
            for (uint32_t i = 0; i < len; ++i) if (d[i] != d[(ptrdiff_t)i - (ptrdiff_t)off]) return -1;
        }
        c->dp += len;
    }
    return c->err ? -1 : 0;
}

int petlz_decode(const uint8_t *src, size_t n, uint8_t *out, size_t size, size_t *used, uint8_t *ops, size_t *opsn)
{
    if (size == 0) return -1;
    pc c;
    memset(&c, 0, sizeof c);
    c.src = src; c.n = n; c.ops_out = ops; c.out = out; c.size = size;
    if (run(&c) != 0) return -1;
    *used = c.sp;
    if (opsn) *opsn = c.on;
    return 0;
}

int petlz_rebuild(const uint8_t *ops, size_t opsn, const uint8_t *dec, size_t size, uint8_t *out, size_t used)
{
    if (size == 0) return -1;
    pc c;
    memset(&c, 0, sizeof c);
    c.rebuild = 1; c.ops = ops; c.opsn = opsn; c.sout = out; c.scap = used; c.dec = dec; c.size = size;
    if (run(&c) != 0) return -1;
    return c.so == used && c.op == opsn && c.dp == size ? 0 : -1;
}
