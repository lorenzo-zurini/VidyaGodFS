/* lzmadec.c - our LZMA and LZMA2 decoders (lzmadec.h). Written from the format; no library code inside.
 *
 * One decoding core serves both: it decodes symbols from an input it may read up to 32 bytes past where it stops
 * looking (an LZMA symbol takes at most 26 bytes: one per halving of the range below 2^24), into a circular window.
 * LZMA2 copies each coded chunk (at most 64 KiB) into a padded buffer of its own before decoding it, so the core never
 * runs past real input; a stream whose input is the caller's (lzma1_decode_mem) is decoded in place up to 32 bytes
 * before its end and through a padded copy of the last bytes after that, one symbol at a time. */
#include "lzmadec.h"

#include <stdlib.h>
#include <string.h>

typedef uint16_t prob;

#define PROB_INIT 1024u
#define TOP (1u << 24)
#define SLACK 32                   /* input bytes the core may look at past where it stops */
#define MAX_LCLP 12                /* lc 8 + lp 4: LZMA1 allows them, LZMA2 at most 4 together */

/* the length coder: a choice bit, then 3 bits (low, per position state), 3 bits (mid, per position state) or 8 bits */
typedef struct lenprobs {
    prob choice, choice2;
    prob low[16][8], mid[16][8], high[256];
} lenprobs;

typedef struct lzcore {
    /* the model */
    prob is_match[12][16], is_rep[12], is_rep0[12], is_rep1[12], is_rep2[12], is_rep0_long[12][16];
    prob slot[4][64], special[114], align[16];
    lenprobs len, replen;
    prob *lit;                     /* 0x300 per literal context */
    unsigned lc, lp, pb, litbits;  /* litbits: lc + lp the literal table is sized for */
    uint32_t state, rep[4];
    /* the range decoder */
    uint32_t range, code;
    /* the window */
    uint8_t *dic;
    size_t wsize, pos;
    uint64_t processed;            /* bytes since the dictionary was last reset */
    uint32_t dictsize;             /* how far back a distance may reach */
    uint32_t rem;                  /* bytes of the last match not yet copied (the window's limit stopped it) */
} lzcore;

static int core_props(lzcore *c, unsigned lclppb)
{
    if (lclppb >= 9 * 5 * 5) return -1;
    const unsigned lc = lclppb % 9, lp = lclppb / 9 % 5, pb = lclppb / 45;
    if (!c->lit || c->litbits < lc + lp) {
        prob *l = (prob *)realloc(c->lit, ((size_t)0x300 << (lc + lp)) * sizeof(prob));
        if (!l) return -1;
        c->lit = l;
        c->litbits = lc + lp;
    }
    c->lc = lc; c->lp = lp; c->pb = pb;
    return 0;
}

static void fill(prob *p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = PROB_INIT; }

static void core_reset_state(lzcore *c)
{
    fill(&c->is_match[0][0], 12 * 16); fill(c->is_rep, 12); fill(c->is_rep0, 12); fill(c->is_rep1, 12); fill(c->is_rep2, 12);
    fill(&c->is_rep0_long[0][0], 12 * 16); fill(&c->slot[0][0], 4 * 64); fill(c->special, 114); fill(c->align, 16);
    fill((prob *)&c->len, sizeof(lenprobs) / sizeof(prob)); fill((prob *)&c->replen, sizeof(lenprobs) / sizeof(prob));
    fill(c->lit, (size_t)0x300 << (c->lc + c->lp));
    c->state = 0;
    c->rep[0] = c->rep[1] = c->rep[2] = c->rep[3] = 0;
    c->rem = 0;
}

/* ---- the symbol decoder ---------------------------------------------------------------------------------------------- */

#define NORM if (range < TOP) { range <<= 8; code = (code << 8) | *ip++; }
/* decodes one bit with probability p into the branch: BIT0 / BIT1 blocks follow */
#define IFBIT0(p) { NORM; bound = (range >> 11) * (uint32_t)*(p); } if (code < bound)
#define UPD0(p) range = bound; *(p) = (prob)(*(p) + ((2048u - *(p)) >> 5))
#define UPD1(p) range -= bound; code -= bound; *(p) = (prob)(*(p) - (*(p) >> 5))
/* a bit into m (tree index: m = m * 2 + bit) */
#define TBIT(p, m) { prob *pp_ = (p); IFBIT0(pp_) { UPD0(pp_); m <<= 1; } else { UPD1(pp_); m = (m << 1) + 1; } }

#define R_OK 0
#define R_ERR (-1)
#define R_MARK 1

/* lengths 0..271 from a length coder */
#define DECODE_LEN(L, out) do {                                                                       \
        prob *cp_ = &(L)->choice;                                                                         \
        IFBIT0(cp_) { UPD0(cp_); unsigned m_ = 1; prob *t_ = (L)->low[ps];                                \
            TBIT(t_ + m_, m_); TBIT(t_ + m_, m_); TBIT(t_ + m_, m_); out = m_ - 8; }                      \
        else { UPD1(cp_); cp_ = &(L)->choice2;                                                            \
            IFBIT0(cp_) { UPD0(cp_); unsigned m_ = 1; prob *t_ = (L)->mid[ps];                            \
                TBIT(t_ + m_, m_); TBIT(t_ + m_, m_); TBIT(t_ + m_, m_); out = m_ - 8 + 8; }              \
            else { UPD1(cp_); unsigned m_ = 1; prob *t_ = (L)->high;                                      \
                for (int k_ = 0; k_ < 8; ++k_) TBIT(t_ + m_, m_);                                         \
                out = m_ - 256 + 16; } }                                                                  \
    } while (0)

#define RUN_ONE 1                  /* one symbol at most */
#define RUN_PROBE 2                /* the symbol must be an end mark (else R_ERR, the window untouched) */

/* Decodes symbols into the window while c->pos < limit and the input pointer is before stop (the first symbol always,
 * when c->pos < limit). The input may be read up to SLACK bytes past stop. *pin moves on. */
static int core_run(lzcore *c, const uint8_t **pin, const uint8_t *stop, size_t limit, int flags)
{
    uint8_t *const dic = c->dic;
    const size_t wsize = c->wsize;
    size_t pos = c->pos;
    /* a match the last call cut short */
    if (c->rem && pos < limit) {
        size_t k = c->rem < limit - pos ? c->rem : limit - pos;
        const size_t d = (size_t)c->rep[0] + 1;
        size_t from = pos >= d ? pos - d : pos + wsize - d;
        c->processed += k; c->rem -= (uint32_t)k;
        while (k--) { dic[pos++] = dic[from++]; if (from == wsize) from = 0; }
    }
    const uint8_t *ip = *pin;
    uint32_t range = c->range, code = c->code, bound;
    uint32_t state = c->state, rep0 = c->rep[0], rep1 = c->rep[1], rep2 = c->rep[2], rep3 = c->rep[3];
    uint64_t processed = c->processed;
    const unsigned lc = c->lc, pbmask = (1u << c->pb) - 1, lpmask = (1u << c->lp) - 1;
    const uint32_t dictsize = c->dictsize;
    int r = R_OK;
    uint32_t rem = c->rem;
    if (pos < limit && !rem) do {
        const unsigned ps = (unsigned)processed & pbmask;
        prob *p = &c->is_match[state][ps];
        IFBIT0(p) {
            if (flags & RUN_PROBE) { r = R_ERR; break; }
            UPD0(p);
            unsigned prev = 0, ctx = 0;
            if (processed) {
                prev = dic[pos ? pos - 1 : wsize - 1];
                ctx = (((unsigned)processed & lpmask) << lc) + (prev >> (8 - lc));
            }
            prob *t = c->lit + (size_t)0x300 * ctx;
            unsigned m = 1;
            if (state < 7) {
                do TBIT(t + m, m) while (m < 0x100);
                state = state < 4 ? 0 : state - 3;
            } else {
                const size_t d = (size_t)rep0 + 1;
                unsigned mb = dic[pos >= d ? pos - d : pos + wsize - d], off = 0x100;
                do {
                    mb <<= 1;
                    const unsigned bitm = mb & off;
                    prob *q = t + off + bitm + m;
                    IFBIT0(q) { UPD0(q); m <<= 1; off &= ~bitm; }
                    else { UPD1(q); m = (m << 1) + 1; off &= bitm; }
                } while (m < 0x100);
                state = state < 10 ? state - 3 : state - 6;
            }
            dic[pos++] = (uint8_t)m;
            ++processed;
            continue;
        }
        UPD1(p);
        unsigned len;
        p = &c->is_rep[state];
        if (flags & RUN_PROBE) {
            /* (a probe takes the match path only) */
            IFBIT0(p) { UPD0(p); } else { r = R_ERR; break; }
            DECODE_LEN(&c->len, len);
            goto probe_dist;
        }
        IFBIT0(p) {
            /* a match: a length, a distance slot, its extra bits */
            UPD0(p);
            DECODE_LEN(&c->len, len);
        probe_dist:;
            prob *s = c->slot[len < 4 ? len : 3];
            unsigned m = 1;
            TBIT(s + m, m); TBIT(s + m, m); TBIT(s + m, m); TBIT(s + m, m); TBIT(s + m, m); TBIT(s + m, m);
            const unsigned slot = m - 64;
            uint32_t dist;
            if (slot < 4) dist = slot;
            else {
                const unsigned nb = (slot >> 1) - 1;
                dist = (2u | (slot & 1)) << nb;
                if (slot < 14) {
                    prob *sp = c->special + dist - slot - 1;
                    unsigned mm = 1;
                    for (unsigned i = 0; i < nb; ++i) {
                        prob *q = sp + mm;
                        IFBIT0(q) { UPD0(q); mm <<= 1; }
                        else { UPD1(q); mm = (mm << 1) + 1; dist |= 1u << i; }
                    }
                } else {
                    /* direct bits (each halves the range: code at or above it is a 1), then 4 reversed align bits */
                    uint32_t direct = 0;
                    for (unsigned i = nb - 4; i; --i) {
                        NORM;
                        range >>= 1;
                        code -= range;
                        const uint32_t t = 0u - (code >> 31);      /* all ones when code was below the range */
                        code += range & t;
                        direct = (direct << 1) + (t + 1);
                    }
                    unsigned mm = 1, a = 0;
                    for (unsigned i = 0; i < 4; ++i) {
                        prob *q = c->align + mm;
                        IFBIT0(q) { UPD0(q); mm <<= 1; }
                        else { UPD1(q); mm = (mm << 1) + 1; a |= 1u << i; }
                    }
                    dist += (direct << 4) + a;
                    if (dist == 0xFFFFFFFFu) { r = R_MARK; break; }
                }
            }
            if ((flags & RUN_PROBE) || dist >= dictsize || dist >= processed) { r = R_ERR; break; }
            rep3 = rep2; rep2 = rep1; rep1 = rep0; rep0 = dist;
            state = state < 7 ? 7 : 10;
        } else {
            UPD1(p);
            if (!processed) { r = R_ERR; break; }
            p = &c->is_rep0[state];
            IFBIT0(p) {
                UPD0(p);
                p = &c->is_rep0_long[state][ps];
                IFBIT0(p) {
                    /* a short rep: one byte at the last distance */
                    UPD0(p);
                    state = state < 7 ? 9 : 11;
                    const size_t d = (size_t)rep0 + 1;
                    dic[pos] = dic[pos >= d ? pos - d : pos + wsize - d];
                    ++pos; ++processed;
                    continue;
                }
                UPD1(p);
            } else {
                UPD1(p);
                uint32_t d;
                p = &c->is_rep1[state];
                IFBIT0(p) { UPD0(p); d = rep1; }
                else {
                    UPD1(p);
                    p = &c->is_rep2[state];
                    IFBIT0(p) { UPD0(p); d = rep2; }
                    else { UPD1(p); d = rep3; rep3 = rep2; }
                    rep2 = rep1;
                }
                rep1 = rep0; rep0 = d;
            }
            DECODE_LEN(&c->replen, len);
            state = state < 7 ? 8 : 11;
        }
        /* copy len + 2 bytes from rep0 back, as far as the limit lets */
        len += 2;
        size_t k = len < limit - pos ? len : limit - pos;
        rem = (uint32_t)(len - k);
        processed += k;
        const size_t d = (size_t)rep0 + 1;
        size_t from = pos >= d ? pos - d : pos + wsize - d;
        if (from + k <= wsize && (from + k <= pos || pos + k <= from)) {
            memcpy(dic + pos, dic + from, k);
            pos += k;
        } else if (from + k <= wsize) {
            uint8_t *o = dic + pos; const uint8_t *s = dic + from;
            for (size_t i = 0; i < k; ++i) o[i] = s[i];
            pos += k;
        } else {
            while (k--) { dic[pos++] = dic[from++]; if (from == wsize) from = 0; }
        }
    } while (pos < limit && ip < stop && !rem && !(flags & RUN_ONE));
    if (r != R_ERR) NORM;
    c->pos = pos; c->processed = processed; c->rem = rem;
    c->range = range; c->code = code; c->state = state;
    c->rep[0] = rep0; c->rep[1] = rep1; c->rep[2] = rep2; c->rep[3] = rep3;
    *pin = ip;
    return r;
}

/* ---- the core's life ------------------------------------------------------------------------------------------------ */

static int core_init(lzcore *c)
{
    memset(c, 0, sizeof *c);
    return core_props(c, 3 + 0 * 9 + 2 * 45);
}

static void core_free(lzcore *c) { free(c->lit); c->lit = NULL; }

/* the range decoder's first 5 bytes (the first is always 0) */
static int core_rc_start(lzcore *c, const uint8_t *p)
{
    if (p[0] != 0) return -1;
    c->range = 0xFFFFFFFFu;
    c->code = (uint32_t)p[1] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 8 | p[4];
    return c->code == 0xFFFFFFFFu ? -1 : 0;
}

/* ---- LZMA, whole in memory ----------------------------------------------------------------------------------------- */

int lzma1_decode_mem(const uint8_t props[5], const uint8_t *in, size_t n, uint8_t *out, size_t outcap, int mode,
                     size_t *outlen, size_t *used, int *status)
{
    *outlen = 0; *used = 0; *status = 0;
    lzcore c;
    int rc = -1, r = R_OK;
    if (core_init(&c) || core_props(&c, props[0])) goto done;
    const uint32_t dict = (uint32_t)props[1] | (uint32_t)props[2] << 8 | (uint32_t)props[3] << 16 | (uint32_t)props[4] << 24;
    c.dictsize = dict < 4096 ? 4096 : dict;
    core_reset_state(&c);
    uint8_t one = 0;
    c.dic = outcap ? out : &one; c.wsize = outcap ? outcap : 1;
    if (n < 5 || core_rc_start(&c, in)) goto done;
    const uint8_t *ip = in + 5, *const end = in + n;
    uint8_t tail[2 * SLACK];
    while (c.pos < outcap) {
        if ((size_t)(end - ip) > SLACK) {
            /* in place, while no symbol can reach the end */
            r = core_run(&c, &ip, end - SLACK, outcap, 0);
            if (r != R_OK) break;
            continue;
        }
        /* the last bytes: through a padded copy, one symbol at a time */
        const size_t left = (size_t)(end - ip), before = c.pos;
        memset(tail, 0, sizeof tail);
        memcpy(tail, ip, left);
        const uint8_t *tp = tail;
        r = core_run(&c, &tp, tail, outcap, RUN_ONE);
        if ((size_t)(tp - tail) > left) {
            /* it needed bytes past the input: UNTIL ends before it (its bytes not made); EXACT is damaged */
            if (mode == LZ1_UNTIL && r != R_ERR) { *outlen = before; *used = n; *status = LZ1_STATUS_NOMARK; rc = 0; }
            goto done;
        }
        ip += tp - tail;
        if (r != R_OK) break;
    }
    if (r == R_ERR) goto done;
    *outlen = c.pos;
    *used = (size_t)(ip - in);
    if (r == R_MARK) {
        if (mode == LZ1_EXACT && (c.pos != outcap || c.code != 0)) goto done;
        *status = LZ1_STATUS_MARK; rc = 0; goto done;
    }
    if (mode == LZ1_UNTIL) { *status = LZ1_STATUS_FULL; rc = 0; goto done; }
    /* EXACT, outcap made: the stream ends here without a mark (its coder at 0), or in one */
    if (c.rem) goto done;
    if (c.code == 0) { *status = LZ1_STATUS_NOMARK; rc = 0; goto done; }
    const size_t left = (size_t)(end - ip);
    if (left > SLACK) {
        r = core_run(&c, &ip, ip, outcap + 1, RUN_ONE | RUN_PROBE);
        if (r != R_MARK || c.code != 0) goto done;
    } else {
        memset(tail, 0, sizeof tail);
        memcpy(tail, ip, left);
        const uint8_t *tp = tail;
        r = core_run(&c, &tp, tail, outcap + 1, RUN_ONE | RUN_PROBE);
        if (r != R_MARK || (size_t)(tp - tail) > left || c.code != 0) goto done;
        ip += tp - tail;
    }
    *used = (size_t)(ip - in);
    *status = LZ1_STATUS_MARK; rc = 0;
done:
    core_free(&c);
    return rc;
}

/* ---- LZMA2 ---------------------------------------------------------------------------------------------------------- */

enum { S_CTRL, S_HDR, S_COPY, S_PACK, S_DATA, S_END, S_BAD };

#define CHUNK_PACK_MAX 65536u

struct lz2dec {
    lzcore c;
    int st;
    uint8_t hdr[6]; unsigned hn, hneed;
    unsigned ctrl;
    uint32_t unpack, pack;                 /* the chunk's sizes; unpack counts down as it is made */
    uint8_t *cbuf; uint32_t cn;            /* the chunk's coded bytes (padded) and how many are in */
    const uint8_t *cp;                     /* where the core is in them */
    int need_dict, need_props, need_state;
    uint64_t out_total, in_total;
};

lz2dec *lz2dec_new(uint32_t dict)
{
    lz2dec *d = (lz2dec *)calloc(1, sizeof *d);
    if (!d) return NULL;
    if (core_init(&d->c)) { free(d); return NULL; }
    if (dict < 4096) dict = 4096;
    d->c.dictsize = dict;
    d->c.wsize = dict;
    d->c.dic = (uint8_t *)malloc(dict);
    d->cbuf = (uint8_t *)malloc(CHUNK_PACK_MAX + 2 * SLACK);
    if (!d->c.dic || !d->cbuf) { lz2dec_free(d); return NULL; }
    d->st = S_CTRL;
    d->need_dict = d->need_props = d->need_state = 1;
    return d;
}

void lz2dec_free(lz2dec *d)
{
    if (!d) return;
    core_free(&d->c);
    free(d->c.dic);
    free(d->cbuf);
    free(d);
}

uint64_t lz2dec_out(const lz2dec *d) { return d->out_total; }
uint64_t lz2dec_in(const lz2dec *d) { return d->in_total; }

/* a dictionary reset: nothing before it may be reached */
static void dict_reset(lz2dec *d) { d->c.processed = 0; }

int lz2dec_run(lz2dec *d, const uint8_t *in, size_t *inlen, uint8_t *out, size_t *outlen)
{
    const size_t ia = *inlen, oa = *outlen;
    size_t ip = 0, op = 0;
    lzcore *c = &d->c;
    int ret = LZ2_MORE;
    for (;;) {
        if (d->st == S_CTRL) {
            if (ip == ia) break;
            const unsigned b = in[ip++];
            d->ctrl = b;
            if (b == 0) { d->st = S_END; ret = LZ2_END; break; }
            if (b == 1 || b == 2) { d->hneed = 2; }
            else if (b >= 0x80) { d->hneed = b >= 0xC0 ? 5 : 4; }
            else { d->st = S_BAD; ret = LZ2_ERR; break; }
            d->hn = 0;
            d->st = S_HDR;
            continue;
        }
        if (d->st == S_HDR) {
            while (d->hn < d->hneed && ip < ia) d->hdr[d->hn++] = in[ip++];
            if (d->hn < d->hneed) break;
            const unsigned b = d->ctrl;
            if (b < 0x80) {
                /* uncompressed: 1 resets the dictionary; the first chunk must */
                if (b == 1) { dict_reset(d); d->need_dict = 0; d->need_props = d->need_state = 1; }
                else if (d->need_dict) { d->st = S_BAD; ret = LZ2_ERR; break; }
                d->unpack = ((uint32_t)d->hdr[0] << 8 | d->hdr[1]) + 1;
                c->rem = 0;
                d->st = S_COPY;
                continue;
            }
            const unsigned mode = (b >> 5) & 3;
            d->unpack = (((uint32_t)(b & 31) << 16) | (uint32_t)d->hdr[0] << 8 | d->hdr[1]) + 1;
            d->pack = ((uint32_t)d->hdr[2] << 8 | d->hdr[3]) + 1;
            if (mode == 3) { dict_reset(d); d->need_dict = 0; }
            else if (d->need_dict) { d->st = S_BAD; ret = LZ2_ERR; break; }
            if (mode >= 2) {
                const unsigned pr = d->hdr[4];
                if (pr >= 9 * 5 * 5 || pr % 9 + pr / 9 % 5 > 4 || core_props(c, pr)) { d->st = S_BAD; ret = LZ2_ERR; break; }
                d->need_props = 0;
            } else if (d->need_props) { d->st = S_BAD; ret = LZ2_ERR; break; }
            if (mode >= 1) { core_reset_state(c); d->need_state = 0; }
            else if (d->need_state) { d->st = S_BAD; ret = LZ2_ERR; break; }
            c->rem = 0;
            d->cn = 0;
            d->st = S_PACK;
            continue;
        }
        if (d->st == S_COPY) {
            if (op == oa) break;
            if (ip == ia) break;
            size_t k = d->unpack;
            if (k > ia - ip) k = ia - ip;
            if (k > oa - op) k = oa - op;
            if (k > c->wsize - c->pos) k = c->wsize - c->pos;
            memcpy(c->dic + c->pos, in + ip, k);
            memcpy(out + op, in + ip, k);
            c->pos += k; if (c->pos == c->wsize) c->pos = 0;
            c->processed += k;
            ip += k; op += k; d->unpack -= (uint32_t)k;
            if (!d->unpack) d->st = S_CTRL;
            continue;
        }
        if (d->st == S_PACK) {
            size_t k = d->pack - d->cn;
            if (k > ia - ip) k = ia - ip;
            memcpy(d->cbuf + d->cn, in + ip, k);
            d->cn += (uint32_t)k; ip += k;
            if (d->cn < d->pack) break;
            memset(d->cbuf + d->cn, 0, 2 * SLACK);
            if (d->pack < 5 || core_rc_start(c, d->cbuf)) { d->st = S_BAD; ret = LZ2_ERR; break; }
            d->cp = d->cbuf + 5;
            d->st = S_DATA;
            continue;
        }
        if (d->st == S_DATA) {
            if (op == oa) break;
            size_t room = oa - op;
            if (room > d->unpack) room = d->unpack;
            if (room > c->wsize - c->pos) room = c->wsize - c->pos;
            const size_t from = c->pos;
            const uint8_t *const cend = d->cbuf + d->pack;
            int r = core_run(c, &d->cp, cend + SLACK, from + room, 0);
            const size_t made = c->pos - from;
            memcpy(out + op, c->dic + from, made);
            op += made; d->unpack -= (uint32_t)made;
            if (c->pos == c->wsize) c->pos = 0;
            /* a mark, a bad symbol, or coded bytes taken past the chunk: damaged */
            if (r != R_OK || d->cp > cend) { d->st = S_BAD; ret = LZ2_ERR; break; }
            if (!d->unpack) {
                if (c->rem || d->cp != cend || c->code != 0) { d->st = S_BAD; ret = LZ2_ERR; break; }
                d->st = S_CTRL;
            }
            continue;
        }
        if (d->st == S_END) { ret = LZ2_END; break; }
        ret = LZ2_ERR;
        break;
    }
    d->in_total += ip; d->out_total += op;
    *inlen = ip; *outlen = op;
    return ret;
}
