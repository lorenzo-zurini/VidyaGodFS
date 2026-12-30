/* qtm.c - Quantum (qtm.h), our own code, written from the format. */
#include "qtm.h"

#include <stdlib.h>
#include <string.h>

#define MAXSYM 64

static const uint32_t POS_BASE[42] = {
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144,
    8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 393216, 524288, 786432, 1048576, 1572864 };
static const uint8_t POS_EXTRA[42] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16,
    16, 17, 17, 18, 18, 19, 19 };
static const uint8_t LEN_BASE[27] = { 0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110, 126, 158, 190, 222, 254 };
static const uint8_t LEN_EXTRA[27] = { 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };

struct qtm_model { int shiftsleft, n; uint16_t sym[MAXSYM + 1], cum[MAXSYM + 1]; };

enum { M_LIT0 = 0, M_POS3 = 4, M_POS4 = 5, M_POS = 6, M_LEN = 7, M_SEL = 8, NMODELS = 9 };

struct qtm {
    uint32_t wbits, wsize;
    struct qtm_model m[NMODELS];
    uint8_t *win;           /* the decoder's window (NULL in an encoder that never decoded) */
    uint64_t wpos;          /* the folder's bytes so far */
};

static void model_init(struct qtm_model *m, int start, int n)
{
    m->shiftsleft = 4;
    m->n = n;
    for (int i = 0; i <= n; ++i) { m->sym[i] = (uint16_t)(start + i); m->cum[i] = (uint16_t)(n - i); }
}

/* the counts halved (keeping them strictly decreasing), or every 50th time made frequencies, halved, sorted by
 * frequency (largest first: a selection sort, which keeps the format's order among equals) and made cumulative again */
static void model_rescale(struct qtm_model *m)
{
    int n = m->n;
    if (--m->shiftsleft) {
        for (int i = n - 1; i >= 0; --i) {
            m->cum[i] >>= 1;
            if (m->cum[i] <= m->cum[i + 1]) m->cum[i] = (uint16_t)(m->cum[i + 1] + 1);
        }
        return;
    }
    m->shiftsleft = 50;
    for (int i = 0; i < n; ++i) {
        m->cum[i] = (uint16_t)(m->cum[i] - m->cum[i + 1]);
        m->cum[i] = (uint16_t)((m->cum[i] + 1) >> 1);
    }
    for (int i = 0; i < n - 1; ++i)
        for (int j = i + 1; j < n; ++j)
            if (m->cum[i] < m->cum[j]) {
                uint16_t t = m->cum[i]; m->cum[i] = m->cum[j]; m->cum[j] = t;
                t = m->sym[i]; m->sym[i] = m->sym[j]; m->sym[j] = t;
            }
    for (int i = n - 1; i >= 0; --i) m->cum[i] = (uint16_t)(m->cum[i] + m->cum[i + 1]);
}

static void model_used(struct qtm_model *m, int k)
{
    for (int j = 0; j <= k; ++j) m->cum[j] = (uint16_t)(m->cum[j] + 8);
    if (m->cum[0] > 3800) model_rescale(m);
}

qtm *qtm_new(uint32_t wbits)
{
    if (wbits < 10 || wbits > 21) return NULL;
    qtm *q = calloc(1, sizeof *q);
    if (!q) return NULL;
    q->wbits = wbits;
    q->wsize = 1u << wbits;
    for (int i = 0; i < 4; ++i) model_init(&q->m[M_LIT0 + i], 64 * i, 64);
    int ps = (int)wbits * 2;
    model_init(&q->m[M_POS3], 0, ps < 24 ? ps : 24);
    model_init(&q->m[M_POS4], 0, ps < 36 ? ps : 36);
    model_init(&q->m[M_POS], 0, ps);
    model_init(&q->m[M_LEN], 0, 27);
    model_init(&q->m[M_SEL], 0, 7);
    return q;
}

void qtm_free(qtm *q)
{
    if (!q) return;
    free(q->win);
    free(q);
}

void qtm_copy(qtm *dst, const qtm *src)
{
    memcpy(dst->m, src->m, sizeof dst->m);
    dst->wpos = src->wpos;
    if (src->win) {
        if (!dst->win) dst->win = malloc(dst->wsize);
        if (dst->win) memcpy(dst->win, src->win, dst->wsize);
    }
}

/* ---- the decoder ------------------------------------------------------------------------------------------------- */

typedef struct dec {
    const uint8_t *p; size_t n;
    uint64_t bit;              /* bits taken */
    uint32_t H, L, C;
    uint64_t shifts, emitted, pending;
    uint64_t *anchor, *rawsum; /* raw groups: the coder slot before which each lies, and the raw bits up to it */
    size_t nraw, capraw;
    uint64_t raw;
    int oom;
} dec;

static uint32_t getbit(dec *d)
{
    uint64_t b = d->bit++;
    if ((b >> 3) >= d->n) return 0;
    return (d->p[b >> 3] >> (7 - (b & 7))) & 1;
}

static uint32_t getraw(dec *d, int nb)
{
    uint32_t v = 0;
    for (int i = 0; i < nb; ++i) v = v << 1 | getbit(d);
    if (nb) {
        if (d->nraw == d->capraw) {
            size_t nc = d->capraw ? d->capraw * 2 : 1024;
            uint64_t *a = realloc(d->anchor, nc * sizeof *a), *s;
            if (a) d->anchor = a;
            s = realloc(d->rawsum, nc * sizeof *s);
            if (s) d->rawsum = s;
            if (!a || !s) { d->oom = 1; return v; }
            d->capraw = nc;
        }
        d->raw += (uint64_t)nb;
        d->anchor[d->nraw] = 16 + d->shifts;
        d->rawsum[d->nraw] = d->raw;
        d->nraw++;
    }
    return v;
}

/* a symbol of model m: its index in the model (-1: the stream does not read) */
static int dec_sym(dec *d, struct qtm_model *m)
{
    uint32_t range = ((d->H - d->L) & 0xFFFF) + 1, tot = m->cum[0];
    if (d->C < d->L || d->C > d->H || tot == 0) return -1;
    uint32_t symf = (((d->C - d->L + 1) * tot - 1) / range) & 0xFFFF;
    int i = 1;
    while (i < m->n && m->cum[i] > symf) ++i;
    int k = i - 1;
    range = d->H - d->L + 1;
    uint32_t nh = d->L + (m->cum[k] * range) / tot - 1, nl = d->L + (m->cum[k + 1] * range) / tot;
    d->H = nh & 0xFFFF; d->L = nl & 0xFFFF;
    int sym = m->sym[k];
    model_used(m, k);
    for (;;) {
        if ((d->L & 0x8000) != (d->H & 0x8000)) {
            if ((d->L & 0x4000) && !(d->H & 0x4000)) { d->C ^= 0x4000; d->L &= 0x3FFF; d->H |= 0x4000; d->pending++; }
            else break;
        } else { d->emitted += 1 + d->pending; d->pending = 0; }
        d->L = (d->L << 1) & 0xFFFF; d->H = ((d->H << 1) | 1) & 0xFFFF; d->C = ((d->C << 1) | getbit(d)) & 0xFFFF;
        d->shifts++;
    }
    return sym;
}

static size_t put_v(uint8_t *p, uint64_t v) { size_t i = 0; while (v >= 128) { p[i++] = (uint8_t)(v | 128); v >>= 7; } p[i++] = (uint8_t)v; return i; }

const char *qtm_decode(qtm *q, const uint8_t *pl, size_t pn, uint8_t *out, uint32_t fsize, uint8_t *ops, size_t *opsn,
                       size_t *tail_at)
{
    if (fsize == 0 || fsize > QTM_FRAME) return "a Quantum frame of no bytes or more than 32 KiB";
    if (!q->win) { q->win = malloc(q->wsize); if (!q->win) return "out of memory"; }
    dec d = { pl, pn, 0, 0xFFFF, 0, 0, 0, 0, 0, NULL, NULL, 0, 0, 0, 0 };
    for (int i = 0; i < 16; ++i) d.C = d.C << 1 | getbit(&d);
    const char *why = NULL;
    uint32_t o = 0, run = 0;
    size_t on = 0;
    const uint32_t mask = q->wsize - 1;
    while (o < fsize && !why) {
        int sel = dec_sym(&d, &q->m[M_SEL]);
        if (sel < 0) { why = "a Quantum symbol the coder does not hold"; break; }
        if (sel < 4) {
            int s = dec_sym(&d, &q->m[M_LIT0 + sel]);
            if (s < 0) { why = "a Quantum symbol the coder does not hold"; break; }
            out[o++] = (uint8_t)s;
            q->win[q->wpos & mask] = (uint8_t)s; q->wpos++;
            run++;
            continue;
        }
        uint32_t len, dist;
        int s;
        if (sel == 4 || sel == 5) {
            s = dec_sym(&d, &q->m[sel == 4 ? M_POS3 : M_POS4]);
            if (s < 0) { why = "a Quantum symbol the coder does not hold"; break; }
            dist = POS_BASE[s] + getraw(&d, POS_EXTRA[s]) + 1;
            len = sel == 4 ? 3 : 4;
        } else if (sel == 6) {
            s = dec_sym(&d, &q->m[M_LEN]);
            if (s < 0) { why = "a Quantum symbol the coder does not hold"; break; }
            len = LEN_BASE[s] + getraw(&d, LEN_EXTRA[s]) + 5;
            s = dec_sym(&d, &q->m[M_POS]);
            if (s < 0) { why = "a Quantum symbol the coder does not hold"; break; }
            dist = POS_BASE[s] + getraw(&d, POS_EXTRA[s]) + 1;
        } else { why = "a Quantum selector past 6"; break; }
        if (len > fsize - o) { why = "a Quantum match past its frame"; break; }
        if (dist > q->wpos || dist > q->wsize) { why = "a Quantum match before the folder's start or past the window"; break; }
        if (ops) { on += put_v(ops + on, run); on += put_v(ops + on, len); on += put_v(ops + on, dist); }
        run = 0;
        for (uint32_t k = 0; k < len; ++k) {
            uint8_t c = q->win[(q->wpos - dist) & mask];
            q->win[q->wpos & mask] = c; q->wpos++;
            out[o++] = c;
        }
    }
    if (!why && d.oom) why = "out of memory";
    if (!why && (d.bit + 7) / 8 > pn) why = "a Quantum frame past its payload";
    if (!why) for (size_t k = (size_t)((d.bit + 7) / 8); k < pn; ++k) if (pl[k]) { why = "a Quantum frame followed by bytes that are not zeros"; break; }
    if (!why) {
        if (ops) { on += put_v(ops + on, run); *opsn = on; }
        /* where the bits the symbols fix end: coder slot `emitted`, past the raw groups before it */
        uint64_t e = d.emitted, rb = 0;
        for (size_t k = 0; k < d.nraw && d.anchor[k] <= e; ++k) rb = d.rawsum[k];
        uint64_t p0 = e + rb;
        if (tail_at) *tail_at = (size_t)(p0 / 8 < pn ? p0 / 8 : pn);
    }
    free(d.anchor); free(d.rawsum);
    return why;
}

/* ---- the encoder ------------------------------------------------------------------------------------------------- */

typedef struct enc {
    uint32_t H, L;
    uint64_t shifts, pending;
    uint8_t *out; size_t cap;   /* NULL: models only */
    uint64_t limit;             /* stream bits written, at most (the tail begins there) */
    uint64_t obit;              /* stream bits written so far */
    uint64_t slot;              /* coder bits emitted so far */
    /* raw groups not yet written (their coder slot not reached): value, bits, slot */
    uint32_t *rv; uint8_t *rn; uint64_t *ra;
    size_t r0, r1, rcap;
    uint64_t rawbits;           /* raw bits so far */
    int bad;
} enc;

static void put_stream(enc *e, uint32_t bit)
{
    if (e->obit < e->limit) {
        if (e->obit / 8 >= e->cap) { e->bad = 1; return; }
        if (bit) e->out[e->obit / 8] |= (uint8_t)(0x80 >> (e->obit & 7));
    }
    e->obit++;
}

/* the raw groups whose slot is the next coder bit's, written before it */
static void flush_raw(enc *e)
{
    while (e->r0 < e->r1 && e->ra[e->r0] <= e->slot) {
        for (int i = e->rn[e->r0] - 1; i >= 0; --i) put_stream(e, (e->rv[e->r0] >> i) & 1);
        e->r0++;
    }
}

static void put_coder(enc *e, uint32_t bit)
{
    flush_raw(e);
    put_stream(e, bit);
    e->slot++;
}

static void enc_raw(enc *e, uint32_t v, int nb)
{
    if (!nb || !e->out) return;
    if (e->r1 == e->rcap) {
        size_t nc = e->rcap ? e->rcap * 2 : 1024;
        uint32_t *a = realloc(e->rv, nc * sizeof *a);
        if (a) e->rv = a;
        uint8_t *b = realloc(e->rn, nc);
        if (b) e->rn = b;
        uint64_t *c = realloc(e->ra, nc * sizeof *c);
        if (c) e->ra = c;
        if (!a || !b || !c) { e->bad = 1; return; }
        e->rcap = nc;
    }
    e->rv[e->r1] = v; e->rn[e->r1] = (uint8_t)nb; e->ra[e->r1] = 16 + e->shifts; e->r1++;
    e->rawbits += (uint64_t)nb;
}

static void enc_sym(enc *e, struct qtm_model *m, int sym)
{
    int k = 0;
    while (k < m->n && m->sym[k] != sym) ++k;
    if (k == m->n) { e->bad = 1; return; }
    uint32_t range = e->H - e->L + 1, tot = m->cum[0];
    uint32_t nh = e->L + (m->cum[k] * range) / tot - 1, nl = e->L + (m->cum[k + 1] * range) / tot;
    e->H = nh & 0xFFFF; e->L = nl & 0xFFFF;
    model_used(m, k);
    for (;;) {
        if ((e->L & 0x8000) != (e->H & 0x8000)) {
            if ((e->L & 0x4000) && !(e->H & 0x4000)) { e->L &= 0x3FFF; e->H |= 0x4000; e->pending++; }
            else break;
        } else if (e->out) {
            uint32_t b = e->L >> 15;
            put_coder(e, b);
            for (; e->pending; --e->pending) put_coder(e, !b);
        } else e->pending = 0;
        e->L = (e->L << 1) & 0xFFFF; e->H = ((e->H << 1) | 1) & 0xFFFF;
        e->shifts++;
    }
}

static int get_v(const uint8_t *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        uint8_t b = p[(*i)++];
        *v |= (uint64_t)(b & 127) << s;
        if (!(b & 128)) return 0;
    }
    return -1;
}

static int slot_of(uint32_t dist, int nslots)
{
    uint32_t v = dist - 1;
    int s = 0;
    while (s + 1 < 42 && POS_BASE[s + 1] <= v) ++s;
    return s < nslots ? s : -1;
}

static int run_frame(qtm *q, enc *e, const uint8_t *d, uint32_t fsize, const uint8_t *ops, size_t opsn)
{
    size_t i = 0;
    uint32_t o = 0;
    for (;;) {
        uint64_t run, len, dist;
        if (get_v(ops, opsn, &i, &run) || run > fsize - o) return -1;
        for (uint64_t k = 0; k < run; ++k, ++o) {
            uint8_t c = d[o];
            enc_sym(e, &q->m[M_SEL], c >> 6);
            enc_sym(e, &q->m[M_LIT0 + (c >> 6)], c);
        }
        if (o == fsize) break;
        if (get_v(ops, opsn, &i, &len) || get_v(ops, opsn, &i, &dist) || len < 3 || len > fsize - o || dist == 0 || dist > q->wsize) return -1;
        if (len == 3 || len == 4) {
            int s = slot_of((uint32_t)dist, q->m[len == 3 ? M_POS3 : M_POS4].n);
            if (s < 0) return -1;
            enc_sym(e, &q->m[M_SEL], len == 3 ? 4 : 5);
            enc_sym(e, &q->m[len == 3 ? M_POS3 : M_POS4], s);
            enc_raw(e, (uint32_t)(dist - 1 - POS_BASE[s]), POS_EXTRA[s]);
        } else {
            uint32_t lv = (uint32_t)len - 5;
            int ls = 0;
            while (ls + 1 < 27 && LEN_BASE[ls + 1] <= lv) ++ls;
            if (lv - LEN_BASE[ls] >= (1u << LEN_EXTRA[ls])) return -1;
            int s = slot_of((uint32_t)dist, q->m[M_POS].n);
            if (s < 0) return -1;
            enc_sym(e, &q->m[M_SEL], 6);
            enc_sym(e, &q->m[M_LEN], ls);
            enc_raw(e, lv - LEN_BASE[ls], LEN_EXTRA[ls]);
            enc_sym(e, &q->m[M_POS], s);
            enc_raw(e, (uint32_t)(dist - 1 - POS_BASE[s]), POS_EXTRA[s]);
        }
        o += (uint32_t)len;
        if (e->bad) return -1;
    }
    return i == opsn && !e->bad ? 0 : -1;
}

int qtm_encode(qtm *q, const uint8_t *d, uint32_t fsize, const uint8_t *ops, size_t opsn, const uint8_t *tail, size_t tail_n,
               size_t tail_at, uint8_t *out, size_t cap)
{
    if (tail_at + tail_n > cap || fsize == 0 || fsize > QTM_FRAME) return -1;
    memset(out, 0, tail_at);
    enc e = { 0xFFFF, 0, 0, 0, out, cap, (uint64_t)tail_at * 8, 0, 0, NULL, NULL, NULL, 0, 0, 0, 0, 0 };
    int r = run_frame(q, &e, d, fsize, ops, opsn);
    /* the raw groups at or before the last slot the symbols fix go out too */
    if (!r) flush_raw(&e);
    int ok = !r && !e.bad && e.obit >= e.limit;
    free(e.rv); free(e.rn); free(e.ra);
    if (!ok) return -1;
    memcpy(out + tail_at, tail, tail_n);
    q->wpos += fsize;
    return 0;
}

int qtm_skip(qtm *q, const uint8_t *d, uint32_t fsize, const uint8_t *ops, size_t opsn)
{
    enc e = { 0xFFFF, 0, 0, 0, NULL, 0, 0, 0, 0, NULL, NULL, NULL, 0, 0, 0, 0, 0 };
    if (run_frame(q, &e, d, fsize, ops, opsn)) return -1;
    q->wpos += fsize;
    return 0;
}

size_t qtm_compress(qtm *q, const uint8_t *d, uint32_t fsize, const uint8_t *ops, size_t opsn, uint8_t *out, size_t cap)
{
    return qtm_compress_x(q, d, fsize, ops, opsn, 0, out, cap);
}

size_t qtm_compress_x(qtm *q, const uint8_t *d, uint32_t fsize, const uint8_t *ops, size_t opsn, unsigned slack, uint8_t *out,
                      size_t cap)
{
    if (fsize == 0 || fsize > QTM_FRAME || cap == 0) return (size_t)-1;
    memset(out, 0, cap);
    enc e = { 0xFFFF, 0, 0, 0, out, cap, (uint64_t)cap * 8, 0, 0, NULL, NULL, NULL, 0, 0, 0, 0, 0 };
    int r = run_frame(q, &e, d, fsize, ops, opsn);
    if (!r) {
        /* the flush: one bit more than pending, the interval's quarter, then zeros (the decoder's lookahead) */
        uint32_t b = e.L >= 0x4000;
        e.pending++;
        put_coder(&e, b);
        for (; e.pending; --e.pending) put_coder(&e, !b);
        /* zeros up to the decoder's lookahead (16 coder bits past its last shift), raw groups in their places */
        while (e.slot < 16 + e.shifts && !e.bad) put_coder(&e, 0);
        flush_raw(&e);
    }
    /* the decoder reads 16 bits ahead of its last shift: the payload reaches that far (zeros) */
    uint64_t need = 16 + e.shifts + e.rawbits + slack;
    size_t n = (size_t)(((e.obit > need ? e.obit : need) + 7) / 8);
    int ok = !r && !e.bad && n <= cap;
    free(e.rv); free(e.rn); free(e.ra);
    if (!ok) return (size_t)-1;
    q->wpos += fsize;
    return n;
}
