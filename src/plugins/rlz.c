/* rlz.c - Sony's RLZ codec: decoder, exact encoder and Sony's encoder's choices (rlz.h). Our own code. */
#include "rlz.h"

#include <stdlib.h>
#include <string.h>

/* the model's regions (rlz.h) */
#define M_DTREE_SHORT 2032
#define M_DTREE_LONG 2088
#define M_DIST 2344
#define M_FLAG 2488
#define M_LEN 2552

static int lit_ctx(uint64_t pos, unsigned last, int type)
{
    return (int)(((((unsigned)(pos & 7)) << 8 | last) >> type) & 7);
}

/* ---- decoder ------------------------------------------------------------------------------------------------------ */

typedef struct {
    const unsigned char *in;
    size_t n, at;
    uint32_t range, code;
    int bad;
    unsigned char p[RLZ_MODEL];
} rdec;

static void d_norm(rdec *d)
{
    if (d->range < (1u << 24)) {
        d->range <<= 8;
        if (d->at < d->n) d->code = d->code << 8 | d->in[d->at++];
        else { d->code <<= 8; d->bad = 1; }
    }
}

static int d_bit(rdec *d, int pi)
{
    unsigned char *p = &d->p[pi];
    d_norm(d);
    uint32_t bound = (d->range >> 8) * *p;
    *p -= *p >> 3;
    if (d->code < bound) { d->range = bound; *p += 31; return 1; }
    d->code -= bound;
    d->range -= bound;
    return 0;
}

/* a number of nbits bits under its implied top bit (rlz.h); nbits 1..43 */
static uint64_t d_number(rdec *d, int base, int step, int nbits)
{
    uint64_t x = 1;
    if (nbits > 3) {
        x = x << 1 | (uint64_t)d_bit(d, base + 3 * step);
        if (nbits > 4) {
            x = x << 1 | (uint64_t)d_bit(d, base + 3 * step);
            if (nbits > 5) {
                d_norm(d);
                for (int i = 0; i < nbits - 5; ++i) {
                    d->range >>= 1;
                    x <<= 1;
                    if (d->code < d->range) x |= 1;
                    else d->code -= d->range;
                }
            }
        }
    }
    x = x << 1 | (uint64_t)d_bit(d, base);
    if (nbits > 1) {
        x = x << 1 | (uint64_t)d_bit(d, base + step);
        if (nbits > 2) x = x << 1 | (uint64_t)d_bit(d, base + 2 * step);
    }
    return x;
}

size_t rlz_decode(const unsigned char *src, size_t n, unsigned char *out, size_t cap, int *type, uint64_t *dn,
                  rlz_item_fn fn, void *user)
{
    if (n < 5) return SIZE_MAX;
    int t = (signed char)src[0];
    *type = t;
    uint32_t first = (uint32_t)src[1] << 24 | (uint32_t)src[2] << 16 | (uint32_t)src[3] << 8 | src[4];
    if (t < 0) {                                   /* stored: length, bytes, a pad byte */
        if (first > cap || (uint64_t)first + 6 > n) return SIZE_MAX;
        memcpy(out, src + 5, first);
        *dn = first;
        return (size_t)first + 6;
    }
    rdec *d = malloc(sizeof *d);
    if (!d) return SIZE_MAX;
    d->in = src;
    d->n = n;
    d->at = 5;
    d->range = 0xFFFFFFFFu;
    d->code = first;
    d->bad = 0;
    memset(d->p, 0x80, sizeof d->p);
    uint64_t pos = 0;
    unsigned last = 0;
    int st = 0;
    size_t ret = SIZE_MAX;
    for (;;) {
        if (!d_bit(d, M_FLAG + st)) {
            if (st > 0) st--;
            int ctx = lit_ctx(pos, last, t), x = 1;
            while (x < 256) x = x << 1 | d_bit(d, ctx * 255 - 1 + x);
            if (d->bad || pos >= cap) break;
            if (fn && fn(user, pos, (rlz_item){ 1, 0 })) break;
            out[pos++] = (unsigned char)x;
        } else {
            int lb = 0;
            while (lb < 7 && d_bit(d, M_FLAG + st + 8 * (lb + 1))) lb++;
            uint64_t ml = 1;
            if (lb) {
                ml = d_number(d, M_LEN + 32 * (lb - 1) + 8 * (int)((pos << (lb - 1)) & 3) + st, 8, lb);
                if (ml == 0xFF) { if (!d->bad) ret = d->at; break; }
            }
            int base = M_DTREE_SHORT + lb, lim = 8;
            if (ml > 2) { base = M_DTREE_LONG + lb; lim = 44; }
            int x = 1;
            while (x < lim) x = x << 1 | d_bit(d, base + 8 * x);
            int db = x - lim;
            if (db > 31) break;                    /* a distance past any stream this codec reads */
            uint64_t md = db > 0 ? d_number(d, M_DIST + 8 * (db - 1), 1, db) : 1;
            if (d->bad || md > pos || ml + 1 > cap - pos) break;
            if (fn && fn(user, pos, (rlz_item){ (uint32_t)ml + 1, (uint32_t)md })) break;
            for (uint64_t i = 0; i <= ml; ++i, ++pos) out[pos] = out[pos - md];
            st = 6 + (int)((pos + 1) & 1);
        }
        last = out[pos - 1];
    }
    free(d);
    if (ret != SIZE_MAX) *dn = pos;
    return ret;
}

/* ---- encoder ------------------------------------------------------------------------------------------------------ */

typedef struct {
    unsigned char *out;
    size_t cap, n;
    uint64_t low;
    uint32_t range;
    unsigned char p[RLZ_MODEL];
} enc;

static void e_byte(enc *e, unsigned b)
{
    if (e->n < e->cap) e->out[e->n] = (unsigned char)b;
    e->n++;
}

/* a carry out of low: into the bytes already written (never into the type byte: the coder's value stays under 1) */
static void e_carry(enc *e)
{
    size_t k = e->n;
    while (k > 1) {
        --k;
        if (k >= e->cap) continue;                 /* past the room: the result is refused for its length anyway */
        if (++e->out[k] != 0) break;
    }
    e->low &= 0xFFFFFFFFu;
}

static void e_norm(enc *e)
{
    if (e->range < (1u << 24)) {
        e_byte(e, (unsigned)(e->low >> 24) & 0xFF);
        e->low = (e->low << 8) & 0xFFFFFFFFu;
        e->range <<= 8;
    }
}

static void e_bit(enc *e, int pi, int b)
{
    unsigned char *p = &e->p[pi];
    e_norm(e);
    uint32_t bound = (e->range >> 8) * *p;
    *p -= *p >> 3;
    if (b) { e->range = bound; *p += 31; }
    else {
        e->low += bound;
        if (e->low >> 32) e_carry(e);
        e->range -= bound;
    }
}

static void e_number(enc *e, int base, int step, int nbits, uint64_t x)
{
    int k = nbits - 1;
    if (nbits > 3) {
        e_bit(e, base + 3 * step, (int)(x >> k) & 1); k--;
        if (nbits > 4) {
            e_bit(e, base + 3 * step, (int)(x >> k) & 1); k--;
            if (nbits > 5) {
                e_norm(e);
                for (int i = 0; i < nbits - 5; ++i, --k) {
                    e->range >>= 1;
                    if (!((x >> k) & 1)) {
                        e->low += e->range;
                        if (e->low >> 32) e_carry(e);
                    }
                }
            }
        }
    }
    e_bit(e, base, (int)(x >> k) & 1); k--;
    if (nbits > 1) {
        e_bit(e, base + step, (int)(x >> k) & 1); k--;
        if (nbits > 2) e_bit(e, base + 2 * step, (int)(x >> k) & 1);
    }
}

static int bits_of(uint64_t v)   /* floor(log2 v), v >= 1 */
{
    int b = 0;
    while (v >> (b + 1)) b++;
    return b;
}

/* the match flags and the length (len - 1 as lb bits); len 256 is the end marker */
static void e_length(enc *e, int st, uint64_t pos, uint32_t ml, int lb)
{
    e_bit(e, M_FLAG + st, 1);
    for (int k = 1; k <= lb; ++k) e_bit(e, M_FLAG + st + 8 * k, 1);
    if (lb < 7) e_bit(e, M_FLAG + st + 8 * (lb + 1), 0);
    if (lb) e_number(e, M_LEN + 32 * (lb - 1) + 8 * (int)((pos << (lb - 1)) & 3) + st, 8, lb, ml);
}

size_t rlz_encode(const unsigned char *dec, uint64_t dn, int type, rlz_next_fn next, void *user, unsigned char *out,
                  size_t cap)
{
    if (type < 0 || type > 127) return SIZE_MAX;
    enc *e = malloc(sizeof *e);
    if (!e) return SIZE_MAX;
    e->out = out;
    e->cap = cap;
    e->n = 0;
    e->low = 0;
    e->range = 0xFFFFFFFFu;
    memset(e->p, 0x80, sizeof e->p);
    e_byte(e, (unsigned)type);
    uint64_t pos = 0;
    unsigned last = 0;
    int st = 0;
    size_t ret = SIZE_MAX;
    for (;;) {
        if (pos == dn) {
            e_length(e, st, pos, 0xFF, 7);
            for (int s = 24; s >= 0; s -= 8) e_byte(e, (unsigned)(e->low >> s) & 0xFF);
            ret = e->n;
            break;
        }
        rlz_item it;
        if (next(user, pos, &it)) break;
        if (it.len == 1) {
            e_bit(e, M_FLAG + st, 0);
            if (st > 0) st--;
            int ctx = lit_ctx(pos, last, type);
            unsigned x = 256u | dec[pos];
            for (int k = 7; k >= 0; --k) e_bit(e, ctx * 255 - 1 + (int)(x >> (k + 1)), (int)(x >> k) & 1);
            pos++;
        } else {
            if (it.len < 2 || it.len > RLZ_MAX_LEN || it.len > dn - pos || it.dist < 1 || it.dist > pos) break;
            if (it.len <= 3 && it.dist > 255) break;
            uint64_t i = 0;
            while (i < it.len && dec[pos + i] == dec[pos + i - it.dist]) i++;
            if (i < it.len) break;
            uint32_t ml = it.len - 1;
            int lb = ml >= 2 ? bits_of(ml) : 0;
            e_length(e, st, pos, ml, lb);
            int db = it.dist >= 2 ? bits_of(it.dist) : 0;
            int base = M_DTREE_SHORT + lb, lim = 8;
            if (ml > 2) { base = M_DTREE_LONG + lb; lim = 44; }
            unsigned x = (unsigned)(lim + db);
            int nb = bits_of(x);
            for (int k = nb - 1; k >= 0; --k) e_bit(e, base + 8 * (int)(x >> (k + 1)), (int)(x >> k) & 1);
            if (db > 0) e_number(e, M_DIST + 8 * (db - 1), 1, db, it.dist);
            pos += it.len;
            st = 6 + (int)((pos + 1) & 1);
        }
        last = dec[pos - 1];
    }
    free(e);
    return ret;
}

/* ---- Sony's encoder's choices ------------------------------------------------------------------------------------- */

struct rlz_pred {
    const unsigned char *d;
    uint64_t n, ins;
    int32_t *head, *prev;
};

#define HBITS 16

static uint32_t h4(const unsigned char *p)
{
    uint32_t v = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
    return (v * 2654435761u) >> (32 - HBITS);
}

rlz_pred *rlz_pred_new(const unsigned char *dec, uint64_t dn)
{
    if (dn > 0x7FFFFFFFu) return NULL;
    rlz_pred *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    p->d = dec;
    p->n = dn;
    p->head = malloc(sizeof(int32_t) << HBITS);
    p->prev = malloc(sizeof(int32_t) * (dn ? dn : 1));
    if (!p->head || !p->prev) { rlz_pred_free(p); return NULL; }
    memset(p->head, 0xFF, sizeof(int32_t) << HBITS);
    return p;
}

void rlz_pred_free(rlz_pred *p)
{
    if (!p) return;
    free(p->head);
    free(p->prev);
    free(p);
}

/* the longest length of a match of raw length l at distance d that Sony's encoder allows (1: none) */
static uint32_t ceiling(uint32_t l, uint64_t d)
{
    if (d > RLZ_WINDOW) return 1;
    if (l >= 7) return l;
    if (l == 6 && d <= 164808u) return 6;
    if (l >= 5 && d <= 27137u) return 5;
    if (l >= 4 && d <= 17409u) return 4;
    if (l >= 3 && d <= 127u) return 3;
    if (l >= 2 && d <= 4u) return 2;
    return 1;
}

rlz_item rlz_predict_at(rlz_pred *P, uint64_t pos)
{
    const unsigned char *d = P->d;
    uint64_t n = P->n;
    while (P->ins < pos) {
        if (P->ins + 4 <= n) {
            uint32_t h = h4(d + P->ins);
            P->prev[P->ins] = P->head[h];
            P->head[h] = (int32_t)P->ins;
        }
        P->ins++;
    }
    rlz_item best = { 1, 0 };
    uint64_t maxl = n - pos < RLZ_MAX_LEN ? n - pos : RLZ_MAX_LEN;
    if (maxl < 2) return best;
    if (maxl >= 4) {
        for (int64_t q = P->head[h4(d + pos)]; q >= 0; q = P->prev[q]) {
            uint64_t dist = pos - (uint64_t)q;
            if (dist > RLZ_WINDOW) break;
            if (best.len >= 4 && best.len < maxl && d[q + best.len] != d[pos + best.len]) continue;
            uint64_t l = 0;
            while (l < maxl && d[q + l] == d[pos + l]) l++;
            if (l < 4) continue;
            uint32_t c = ceiling((uint32_t)l, dist);
            if (c > best.len) {
                best.len = c;
                best.dist = (uint32_t)dist;
                if (c == maxl) break;
            }
        }
        if (best.len >= 4) return best;
    }
    if (maxl >= 3)
        for (uint64_t dist = 1; dist <= 127 && dist <= pos; ++dist)
            if (d[pos - dist] == d[pos] && d[pos - dist + 1] == d[pos + 1] && d[pos - dist + 2] == d[pos + 2])
                return (rlz_item){ 3, (uint32_t)dist };
    for (uint64_t dist = 1; dist <= 4 && dist <= pos; ++dist)
        if (d[pos - dist] == d[pos] && d[pos - dist + 1] == d[pos + 1]) return (rlz_item){ 2, (uint32_t)dist };
    return best;
}
