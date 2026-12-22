/* hicomp.c - Capcom's Hi_Comp LZSS (hicomp.h): the decoder, the model encoder's rule and a bit writer. Our own code. */
#include "hicomp.h"

#include <string.h>

static void setbyte(hicomp_model *m, unsigned q, unsigned char v)
{
    if (q < HICOMP_RING) {
        unsigned char o = m->ring[q];
        m->has[o][q / 64] &= ~(1ull << (q % 64));
        m->has[v][q / 64] |= 1ull << (q % 64);
    }
    m->ring[q] = v;
}

void hicomp_model_init(hicomp_model *m)
{
    memset(m, 0, sizeof *m);
    for (unsigned q = 0; q < HICOMP_RING; ++q) {
        unsigned char v = (unsigned char)(q / 16);
        m->ring[q] = v;
        m->has[v][q / 64] |= 1ull << (q % 64);
    }
}

unsigned hicomp_match_len(const hicomp_model *m, unsigned place, const unsigned char *data, size_t n)
{
    unsigned l = 0;
    while (l < HICOMP_MAXLEN && l < n && m->ring[place + l] == data[l]) ++l;
    return l;
}

hicomp_item hicomp_model_choose(const hicomp_model *m, const unsigned char *data, size_t n)
{
    hicomp_item it = { 0, 1 };
    if (n < 2) return it;
    const unsigned want = n < HICOMP_MAXLEN ? (unsigned)n : HICOMP_MAXLEN;
    const uint64_t *bits = m->has[data[0]];
    unsigned best = 1, bestp = 0;
    /* the places holding data[0], oldest first: from P to 4095, then 0 to P - 1 */
    for (unsigned round = 0; round < 2; ++round) {
        unsigned from = round ? 0 : m->p, to = round ? m->p : HICOMP_RING;
        for (unsigned w = from / 64; w * 64 < to; ++w) {
            uint64_t x = bits[w];
            if (w == from / 64) x &= ~0ull << (from % 64);
            if ((w + 1) * 64 > to) x &= to % 64 ? (1ull << (to % 64)) - 1 : 0;
            while (x) {
                unsigned q = w * 64 + (unsigned)__builtin_ctzll(x);
                x &= x - 1;
                unsigned l = hicomp_match_len(m, q, data, n);
                if (l > best) {
                    best = l;
                    bestp = q;
                    if (best == want) goto done;
                }
            }
        }
    }
done:
    if (best >= 2) {
        it.place = (uint16_t)bestp;
        it.len = (uint8_t)best;
    }
    return it;
}

/* visit the places holding data[0], oldest first; fn returns nonzero to stop (that value is returned) */
static int each_place(const hicomp_model *m, unsigned char first, int (*fn)(void *u, unsigned q), void *u)
{
    const uint64_t *bits = m->has[first];
    for (unsigned round = 0; round < 2; ++round) {
        unsigned from = round ? 0 : m->p, to = round ? m->p : HICOMP_RING;
        for (unsigned w = from / 64; w * 64 < to; ++w) {
            uint64_t x = bits[w];
            if (w == from / 64) x &= ~0ull << (from % 64);
            if ((w + 1) * 64 > to) x &= to % 64 ? (1ull << (to % 64)) - 1 : 0;
            while (x) {
                unsigned q = w * 64 + (unsigned)__builtin_ctzll(x);
                x &= x - 1;
                int r = fn(u, q);
                if (r) return r;
            }
        }
    }
    return 0;
}

typedef struct rankst { const hicomp_model *m; const unsigned char *data; size_t n; unsigned len, place, rank, count; } rankst;

static int rank_fn(void *u, unsigned q)
{
    rankst *s = u;
    if (q == s->place) return 1;
    if (hicomp_match_len(s->m, q, s->data, s->n) >= s->len) ++s->count;
    return 0;
}

int hicomp_rank(const hicomp_model *m, hicomp_item it, const unsigned char *data, size_t n)
{
    if (it.len < 2 || it.len > n || it.place >= HICOMP_RING || hicomp_match_len(m, it.place, data, n) < it.len) return -1;
    rankst s = { m, data, n, it.len, it.place, 0, 0 };
    return each_place(m, data[0], rank_fn, &s) ? (int)s.count : -1;
}

static int byrank_fn(void *u, unsigned q)
{
    rankst *s = u;
    if (hicomp_match_len(s->m, q, s->data, s->n) >= s->len) {
        if (s->count == s->rank) { s->place = q; return 1; }
        ++s->count;
    }
    return 0;
}

hicomp_item hicomp_by_rank(const hicomp_model *m, unsigned len, unsigned rank, const unsigned char *data, size_t n)
{
    hicomp_item it = { 0, 0 };
    if (len < 2 || len > HICOMP_MAXLEN || len > n) return it;
    rankst s = { m, data, n, len, 0, rank, 0 };
    if (each_place(m, data[0], byrank_fn, &s)) {
        it.place = (uint16_t)s.place;
        it.len = (uint8_t)len;
    }
    return it;
}

static int is_used(const hicomp_model *m, unsigned q) { return q < HICOMP_RING && (m->used[q / 64] >> (q % 64) & 1); }
static void set_used(hicomp_model *m, unsigned q, int on)
{
    if (q >= HICOMP_RING) return;
    if (on) m->used[q / 64] |= 1ull << (q % 64);
    else m->used[q / 64] &= ~(1ull << (q % 64));
}

typedef struct ch2 { const hicomp_model *m; const unsigned char *data; size_t n; unsigned want, best, first, firstused; int haveused; } ch2;

static int ch2_fn(void *u, unsigned q)
{
    ch2 *s = u;
    unsigned l = hicomp_match_len(s->m, q, s->data, s->n);
    int used = is_used(s->m, q);
    if (l > s->best) {
        s->best = l;
        s->first = q;
        s->haveused = used;
        s->firstused = q;
    } else if (l == s->best && used && !s->haveused) {
        s->haveused = 1;
        s->firstused = q;
    }
    return s->best == s->want && s->haveused;     /* (nothing can beat a used place of the longest length) */
}

hicomp_item hicomp_model2_choose(const hicomp_model *m, const unsigned char *data, size_t n)
{
    hicomp_item it = { 0, 1 };
    if (n < 2) return it;
    ch2 s = { m, data, n, n < HICOMP_MAXLEN ? (unsigned)n : HICOMP_MAXLEN, 1, 0, 0, 0 };
    each_place(m, data[0], ch2_fn, &s);
    if (s.best >= 2) {
        it.place = (uint16_t)(s.haveused ? s.firstused : s.first);
        it.len = (uint8_t)s.best;
    }
    return it;
}

/* model 2's order: pass 0 the used places, pass 1 the others, each oldest first */
typedef struct rank2st { const hicomp_model *m; const unsigned char *data; size_t n; unsigned len, place, rank, count, pass; int found; } rank2st;

static int rank2_fn(void *u, unsigned q)
{
    rank2st *s = u;
    if (is_used(s->m, q) != (s->pass == 0)) return 0;
    if (q == s->place) { s->found = 1; return 1; }
    if (hicomp_match_len(s->m, q, s->data, s->n) >= s->len) ++s->count;
    return 0;
}

int hicomp_rank2(const hicomp_model *m, hicomp_item it, const unsigned char *data, size_t n)
{
    if (it.len < 2 || it.len > n || it.place >= HICOMP_RING || hicomp_match_len(m, it.place, data, n) < it.len) return -1;
    rank2st s = { m, data, n, it.len, it.place, 0, 0, 0, 0 };
    for (s.pass = 0; s.pass < 2 && !s.found; ++s.pass) each_place(m, data[0], rank2_fn, &s);
    return s.found ? (int)s.count : -1;
}

static int byrank2_fn(void *u, unsigned q)
{
    rank2st *s = u;
    if (is_used(s->m, q) != (s->pass == 0)) return 0;
    if (hicomp_match_len(s->m, q, s->data, s->n) >= s->len) {
        if (s->count == s->rank) { s->place = q; s->found = 1; return 1; }
        ++s->count;
    }
    return 0;
}

hicomp_item hicomp_by_rank2(const hicomp_model *m, unsigned len, unsigned rank, const unsigned char *data, size_t n)
{
    hicomp_item it = { 0, 0 };
    if (len < 2 || len > HICOMP_MAXLEN || len > n) return it;
    rank2st s = { m, data, n, len, 0, rank, 0, 0, 0 };
    for (s.pass = 0; s.pass < 2 && !s.found; ++s.pass) each_place(m, data[0], byrank2_fn, &s);
    if (s.found) {
        it.place = (uint16_t)s.place;
        it.len = (uint8_t)len;
    }
    return it;
}

void hicomp_model_apply(hicomp_model *m, hicomp_item it, const unsigned char *data)
{
    for (unsigned i = 0; i < it.len; ++i) set_used(m, m->p + i, 0);
    set_used(m, it.len == 1 ? m->p : it.place, 1);
    for (unsigned i = 0; i < it.len; ++i) setbyte(m, m->p + i, data[i]);
    m->p += it.len;
    if (m->p >= HICOMP_RING) m->p = 0;
}

typedef struct bitr { const unsigned char *s; size_t n; uint64_t at; } bitr;

static int getbits(bitr *r, unsigned count, unsigned *v)
{
    if (r->at + count > (uint64_t)r->n * 8) return 0;
    unsigned x = 0;
    for (unsigned i = 0; i < count; ++i, ++r->at) x = x << 1 | ((r->s[r->at / 8] >> (7 - r->at % 8)) & 1);
    *v = x;
    return 1;
}

int64_t hicomp_decode(const unsigned char *src, size_t srcn, unsigned char *dst, size_t dstn,
                      int (*item)(void *user, hicomp_item it), void *user)
{
    /* the ring alone (no place sets: the decoder needs none) */
    unsigned char ring[HICOMP_RING + HICOMP_SPARE];
    for (unsigned q = 0; q < HICOMP_RING; ++q) ring[q] = (unsigned char)(q / 16);
    memset(ring + HICOMP_RING, 0, HICOMP_SPARE);
    unsigned p = 0;
    bitr r = { src, srcn, 0 };
    size_t out = 0;
    while (out < dstn) {
        unsigned f, v;
        hicomp_item it;
        if (!getbits(&r, 1, &f)) return -1;
        if (!f) {
            if (!getbits(&r, 8, &v)) return -1;
            it.place = 0;
            it.len = 1;
            dst[out] = (unsigned char)v;
            ring[p] = (unsigned char)v;
        } else {
            unsigned place, l;
            if (!getbits(&r, 12, &place) || !getbits(&r, 4, &l)) return -1;
            it.place = (uint16_t)place;
            it.len = (uint8_t)(l + 2);
            if (it.len > dstn - out) return -1;
            memcpy(dst + out, ring + place, it.len);
            memcpy(ring + p, dst + out, it.len);
        }
        if (item && item(user, it)) return -1;
        out += it.len;
        p += it.len;
        if (p >= HICOMP_RING) p = 0;
    }
    return (int64_t)r.at;
}

int hicomp_put(hicomp_bits *w, unsigned v, unsigned count)
{
    for (unsigned i = count; i-- > 0;) {
        w->acc = w->acc << 1 | ((v >> i) & 1);
        if (++w->nacc == 8) {
            if (w->n >= w->cap) return -1;
            w->p[w->n++] = (unsigned char)w->acc;
            w->acc = 0;
            w->nacc = 0;
        }
    }
    return 0;
}

int hicomp_put_item(hicomp_bits *w, hicomp_item it, unsigned char literal)
{
    if (it.len == 1) return hicomp_put(w, literal, 9);           /* (flag 0, then the byte) */
    return hicomp_put(w, 1u << 16 | (unsigned)it.place << 4 | (unsigned)(it.len - 2), 17);
}
