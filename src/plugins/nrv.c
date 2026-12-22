/* nrv.c - the NRV2B, NRV2D and NRV2E bit streams decoded and made again from their ops (nrv.h). Clean-room: written from
 * the format as UPX's decompressor stubs run it, without UCL's or UPX's sources (GPL). One routine runs both ways: decode
 * reads the stream and writes the decoded bytes and the ops; rebuild reads the ops and the decoded bytes and writes the
 * stream. */
#include "nrv.h"

#include <string.h>

typedef struct nctx {
    int rebuild, word, err;
    /* decode: the stream in, the decoded bytes and the ops out */
    const uint8_t *src;
    size_t n, sp;
    uint8_t *ops_out;
    size_t on;
    /* rebuild: the ops and the decoded bytes in, the stream out */
    const uint8_t *ops;
    size_t opsn, op;
    uint8_t *sout;
    size_t scap, so;
    /* the decoded bytes (decode: written; rebuild: read) and where the tokens are in them */
    uint8_t *out;
    const uint8_t *dec;
    size_t cap, dp;
    uint32_t bb;
    int bc;
} nctx;

/* k bytes of the stream that are not a literal (a bit word, an offset byte): their value, little-endian */
static uint32_t unit(nctx *c, int k)
{
    uint32_t v = 0;
    if (!c->rebuild) {
        if (c->n - c->sp < (size_t)k) { c->err = 1; return 0; }
        for (int i = 0; i < k; ++i) v |= (uint32_t)c->src[c->sp + i] << (8 * i);
        if (c->ops_out) memcpy(c->ops_out + c->on, c->src + c->sp, (size_t)k);
        c->sp += (size_t)k;
        c->on += (size_t)k;
    } else {
        if (c->opsn - c->op < (size_t)k || c->scap - c->so < (size_t)k) { c->err = 1; return 0; }
        for (int i = 0; i < k; ++i) v |= (uint32_t)c->ops[c->op + i] << (8 * i);
        memcpy(c->sout + c->so, c->ops + c->op, (size_t)k);
        c->op += (size_t)k;
        c->so += (size_t)k;
    }
    return v;
}

static inline unsigned bit(nctx *c)
{
    if (c->bc == 0) {
        c->bb = unit(c, c->word / 8);
        c->bc = c->word;
    }
    c->bc--;
    return (unsigned)(c->bb >> c->bc) & 1u;
}

static void literal(nctx *c)
{
    if (!c->rebuild) {
        if (c->sp >= c->n || c->dp >= c->cap) { c->err = 1; return; }
        c->out[c->dp++] = c->src[c->sp++];
    } else {
        if (c->dp >= c->cap || c->so >= c->scap) { c->err = 1; return; }
        c->sout[c->so++] = c->dec[c->dp++];
    }
}

static void copy(nctx *c, uint32_t off, uint32_t len)
{
    if (off == 0 || off > c->dp || len > c->cap - c->dp) { c->err = 1; return; }
    if (!c->rebuild) {
        uint8_t *d = c->out + c->dp;
        const uint8_t *s = d - off;
        for (uint32_t i = 0; i < len; ++i) d[i] = s[i];
    } else {
        /* the decoded bytes must be the copy (bytes that are not would make another stream's decoding) */
        const uint8_t *d = c->dec + c->dp;
        for (uint32_t i = 0; i < len; ++i) if (d[i] != d[(int64_t)i - off]) { c->err = 1; return; }
    }
    c->dp += len;
}

/* a gamma code: g = 1, then g = 2g + bit until a bit 1 (NRV2B's offsets and every kind's long lengths) */
static uint32_t gamma1(nctx *c)
{
    uint32_t g = 1;
    for (int k = 0; k < 32 && !c->err; ++k) {
        g = g * 2 + bit(c);
        if (bit(c)) return g;
    }
    c->err = 1;
    return 0;
}

static int run(nctx *c, int kind)
{
    uint32_t last = 1;
    for (;;) {
        if (c->err) return -1;
        while (bit(c)) {
            literal(c);
            if (c->err) return -1;
        }
        uint32_t off, len;
        if (kind == NRV_2B) {
            uint32_t g = gamma1(c);
            if (c->err) return -1;
            if (g == 2) off = last;
            else {
                uint32_t v = (g - 3) * 256u + unit(c, 1);
                if (v == 0xFFFFFFFFu) return c->err ? -1 : 0;
                off = last = v + 1;
            }
            len = bit(c);
            len = len * 2 + bit(c);
            if (len == 0) len = gamma1(c) + 2;
            len += 1 + (off > 0xD00);
        } else {
            uint32_t g = 1, b1;
            int k;
            for (k = 0; k < 32 && !c->err; ++k) {
                g = g * 2 + bit(c);
                if (bit(c)) break;
                g = (g - 1) * 2 + bit(c);
            }
            if (k == 32 || c->err) return -1;
            if (g == 2) { off = last; b1 = bit(c); }
            else {
                uint32_t v = (g - 3) * 256u + unit(c, 1);
                if (v == 0xFFFFFFFFu) return c->err ? -1 : 0;
                b1 = (~v) & 1u;
                off = last = (v >> 1) + 1;
            }
            if (kind == NRV_2D) {
                len = b1 * 2 + bit(c);
                if (len == 0) len = gamma1(c) + 2;
                len += 1 + (off > 0x500);
            } else {
                if (b1) len = 2 + bit(c);
                else if (bit(c)) len = 4 + bit(c);
                else len = gamma1(c) + 4;
                len += (off > 0x500);
            }
        }
        if (c->err) return -1;
        copy(c, off, len);
    }
}

int nrv_decode(int kind, int word, const uint8_t *src, size_t n, uint8_t *out, size_t cap, size_t *outlen, size_t *used,
               uint8_t *ops, size_t *opsn)
{
    if ((kind != NRV_2B && kind != NRV_2D && kind != NRV_2E) || (word != 8 && word != 16 && word != 32)) return -1;
    nctx c;
    memset(&c, 0, sizeof c);
    c.word = word; c.src = src; c.n = n; c.ops_out = ops; c.out = out; c.cap = cap;
    if (run(&c, kind) != 0) return -1;
    *outlen = c.dp;
    *used = c.sp;
    if (opsn) *opsn = c.on;
    return 0;
}

int nrv_rebuild(int kind, int word, const uint8_t *ops, size_t opsn, const uint8_t *dec, size_t dn, uint8_t *out, size_t used)
{
    if ((kind != NRV_2B && kind != NRV_2D && kind != NRV_2E) || (word != 8 && word != 16 && word != 32)) return -1;
    nctx c;
    memset(&c, 0, sizeof c);
    c.rebuild = 1; c.word = word; c.ops = ops; c.opsn = opsn; c.sout = out; c.scap = used; c.dec = dec; c.cap = dn;
    if (run(&c, kind) != 0) return -1;
    return c.so == used && c.op == opsn && c.dp == dn ? 0 : -1;
}
