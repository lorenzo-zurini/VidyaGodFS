/* rar3ppm.c - PPMd variant H as RAR 2.9 codes it, and as 7-Zip's .7z archives code it (rar3ppm.h). Our own code, written
 * from the model Dmitry Shkarin put in the public domain (PPMd var.H, 2001: the context tree, the SEE contexts, the binary
 * contexts, the sub-allocator with its units and free lists) as the public-domain PPMd7 of the LZMA SDK (Igor Pavlov) lays
 * it out over a byte arena with 32-bit references, and two range coders: the carry-less one of RAR's PPM blocks (Dmitry
 * Subbotin's: TOP 2^24, BOT 2^15) and 7z's (the LZMA SDK's public-domain Ppmd7z range coder: a 64-bit low with a cache byte
 * for the carry, as LZMA's, normalised whenever the range falls under 2^24; its binary symbols split the range as
 * (range >> 14) * probability for the first symbol and the rest for the second). Both directions are here: the decoder,
 * and the encoder that makes a stream's bytes again from its symbols.
 */
#include "rar3ppm.h"

#include <stdlib.h>
#include <string.h>

#define MAX_O 64
#define INT_BITS 7
#define PERIOD_BITS 7
#define TOT_BITS (INT_BITS + PERIOD_BITS)
#define INTERVAL (1 << INT_BITS)
#define BIN_SCALE (1 << TOT_BITS)
#define MAX_FREQ 124
#define UNIT_SIZE 12
#define N1 4
#define N2 4
#define N3 4
#define N4 ((128 + 3 - 1 * N1 - 2 * N2 - 3 * N3) / 4)
#define N_INDEXES (N1 + N2 + N3 + N4)
#define TOP (1u << 24)
#define BOT (1u << 15)

typedef uint32_t ref;

/* a state: 6 bytes (symbol, freq, successor low and high halves) */
typedef struct st { uint8_t sym, freq; uint16_t s_lo, s_hi; } st;
/* a context: 12 bytes (NumStats, SummFreq, Stats, Suffix); with one state, the state lives over SummFreq and Stats */
typedef struct ctx { uint16_t nstats, summ; ref stats, suffix; } ctx;
typedef struct see { uint16_t summ; uint8_t shift, count; } see;
/* a free block when gluing: 12 bytes */
typedef struct node { uint16_t stamp, nu; ref next, prev; } node;

struct r3ppm {
    uint8_t *base;                 /* the arena: base[0, align + size) */
    uint32_t size, align;
    uint32_t text, units_start, lo, hi;   /* offsets into the arena */
    uint32_t glue;
    ref free_list[N_INDEXES];
    uint8_t i2u[N_INDEXES], u2i[128], ns2indx[256], ns2bs[256], hb2flag[256];
    see see2[25][16], dummy;
    uint16_t bin[128][64];
    ref minc, maxc;
    ref found;                     /* the found state's offset (0: none) */
    unsigned order_fall, init_esc, prev_success, max_order, hibits;
    int32_t run_length, init_rl;
    int started;
    /* the range coder */
    uint32_t low, code, range;
    r3ppm_getc getc; void *gctx;
    r3ppm_putc putc; void *pctx;
    int encoding;
    /* (7z's coder) the encoder's 64-bit low and its cache; the decoder keeps low at 0 and takes from code */
    int rc7z;
    uint64_t low64, cache_n;
    uint8_t cache;
};

#define CTX(r) ((ctx *)(p->base + (r)))
#define STATE(r) ((st *)(p->base + (r)))
#define ONE(c) ((st *)&(c)->summ)
#define REF(ptr) ((ref)((uint8_t *)(ptr) - p->base))
#define I2U(i) (p->i2u[i])
#define U2I(nu) (p->u2i[(nu) - 1])
#define U2B(nu) ((uint32_t)(nu) * UNIT_SIZE)

static inline ref succ(const st *s) { return (ref)s->s_lo | (ref)s->s_hi << 16; }
static inline void set_succ(st *s, ref v) { s->s_lo = (uint16_t)(v & 0xffff); s->s_hi = (uint16_t)(v >> 16); }

static const uint16_t INIT_BIN_ESC[8] = { 0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051 };
static const uint8_t EXP_ESCAPE[16] = { 25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2 };

r3ppm *r3ppm_new(void)
{
    r3ppm *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    unsigned i, k, m;
    for (i = 0, k = 0; i < N_INDEXES; i++) {
        unsigned step = i >= 12 ? 4 : (i >> 2) + 1;
        do { p->u2i[k++] = (uint8_t)i; } while (--step);
        p->i2u[i] = (uint8_t)k;
    }
    p->ns2bs[0] = 0 << 1;
    p->ns2bs[1] = 1 << 1;
    memset(p->ns2bs + 2, 2 << 1, 9);
    memset(p->ns2bs + 11, 3 << 1, 256 - 11);
    for (i = 0; i < 3; i++) p->ns2indx[i] = (uint8_t)i;
    for (m = i, k = 1; i < 256; i++) {
        p->ns2indx[i] = (uint8_t)m;
        if (--k == 0) k = (++m) - 2;
    }
    memset(p->hb2flag, 0, 0x40);
    memset(p->hb2flag + 0x40, 8, 0x100 - 0x40);
    p->dummy.shift = PERIOD_BITS;
    p->dummy.summ = 0;
    p->dummy.count = 64;
    return p;
}

void r3ppm_free(r3ppm *p)
{
    if (!p) return;
    free(p->base);
    free(p);
}

/* ---- the sub-allocator --------------------------------------------------------------------------------------------- */

static void insert_node(r3ppm *p, uint32_t at, unsigned indx)
{
    memcpy(p->base + at, &p->free_list[indx], 4);
    p->free_list[indx] = at;
}

static uint32_t remove_node(r3ppm *p, unsigned indx)
{
    uint32_t at = p->free_list[indx];
    memcpy(&p->free_list[indx], p->base + at, 4);
    return at;
}

static void split_block(r3ppm *p, uint32_t at, unsigned old_i, unsigned new_i)
{
    unsigned i, nu = I2U(old_i) - I2U(new_i);
    at += U2B(I2U(new_i));
    if (I2U(i = U2I(nu)) != nu) {
        unsigned k = I2U(--i);
        insert_node(p, at + U2B(k), nu - k - 1);
    }
    insert_node(p, at, i);
}

#define NODE(r) ((node *)(p->base + (r)))

static void glue_free_blocks(r3ppm *p)
{
    /* the head node sits just past the arena's end (the arena has one spare unit there) */
    ref head = p->align + p->size;
    ref n = head;
    unsigned i;
    p->glue = 255;
    /* a doubly-linked list of every free block */
    for (i = 0; i < N_INDEXES; i++) {
        uint16_t nu = I2U(i);
        ref next = p->free_list[i];
        p->free_list[i] = 0;
        while (next != 0) {
            node *nd = NODE(next);
            ref after;
            memcpy(&after, nd, 4);
            nd->next = n;
            NODE(n)->prev = next;
            n = next;
            next = after;
            nd->stamp = 0;
            nd->nu = nu;
        }
    }
    NODE(head)->stamp = 1;
    NODE(head)->next = n;
    NODE(n)->prev = head;
    if (p->lo != p->hi) NODE(p->lo)->stamp = 1;
    /* glue neighbours */
    while (n != head) {
        node *nd = NODE(n);
        uint32_t nu = nd->nu;
        for (;;) {
            node *n2 = NODE(n + nu * UNIT_SIZE);
            nu += n2->nu;
            if (n2->stamp != 0 || nu >= 0x10000) break;
            NODE(n2->prev)->next = n2->next;
            NODE(n2->next)->prev = n2->prev;
            nd->nu = (uint16_t)nu;
        }
        n = nd->next;
    }
    /* back into the lists */
    for (n = NODE(head)->next; n != head;) {
        node *nd = NODE(n);
        ref next = nd->next;
        unsigned nu;
        ref at = n;
        for (nu = nd->nu; nu > 128; nu -= 128, at += 128 * UNIT_SIZE) insert_node(p, at, N_INDEXES - 1);
        if (I2U(i = U2I(nu)) != nu) {
            unsigned k = I2U(--i);
            insert_node(p, at + k * UNIT_SIZE, nu - k - 1);
        }
        insert_node(p, at, i);
        n = next;
    }
}

static uint32_t alloc_units_rare(r3ppm *p, unsigned indx)
{
    unsigned i;
    if (p->glue == 0) {
        glue_free_blocks(p);
        if (p->free_list[indx] != 0) return remove_node(p, indx);
    }
    i = indx;
    do {
        if (++i == N_INDEXES) {
            uint32_t nb = U2B(I2U(indx));
            p->glue--;
            return (p->units_start - p->text > nb) ? (p->units_start -= nb) : 0;
        }
    } while (p->free_list[i] == 0);
    uint32_t r = remove_node(p, i);
    split_block(p, r, i, indx);
    return r;
}

static uint32_t alloc_units(r3ppm *p, unsigned indx)
{
    if (p->free_list[indx] != 0) return remove_node(p, indx);
    uint32_t nb = U2B(I2U(indx));
    if (nb <= p->hi - p->lo) { uint32_t r = p->lo; p->lo += nb; return r; }
    return alloc_units_rare(p, indx);
}

static uint32_t shrink_units(r3ppm *p, uint32_t old, unsigned old_nu, unsigned new_nu)
{
    unsigned i0 = U2I(old_nu), i1 = U2I(new_nu);
    if (i0 == i1) return old;
    if (p->free_list[i1] != 0) {
        uint32_t r = remove_node(p, i1);
        memmove(p->base + r, p->base + old, U2B(new_nu));
        insert_node(p, old, i0);
        return r;
    }
    split_block(p, old, i0, i1);
    return old;
}

/* ---- the model ----------------------------------------------------------------------------------------------------- */

static void restart_model(r3ppm *p)
{
    unsigned i, k, m;
    memset(p->free_list, 0, sizeof p->free_list);
    p->text = p->align;
    p->hi = p->text + p->size;
    p->lo = p->units_start = p->hi - p->size / 8 / UNIT_SIZE * 7 * UNIT_SIZE;
    p->glue = 0;
    p->order_fall = p->max_order;
    p->run_length = p->init_rl = -(int32_t)((p->max_order < 12) ? p->max_order : 12) - 1;
    p->prev_success = 0;
    p->hi -= UNIT_SIZE;
    p->minc = p->maxc = p->hi;
    ctx *c = CTX(p->minc);
    c->suffix = 0;
    c->nstats = 256;
    c->summ = 256 + 1;
    p->found = p->lo;
    c->stats = p->lo;
    for (i = 0; i < 256; i++) {
        st *s = STATE(p->lo + 6 * i);
        s->sym = (uint8_t)i;
        s->freq = 1;
        set_succ(s, 0);
    }
    p->lo += U2B(256 / 2);
    for (i = 0; i < 128; i++)
        for (k = 0; k < 8; k++) {
            uint16_t v = (uint16_t)(BIN_SCALE - INIT_BIN_ESC[k] / (i + 2));
            for (m = 0; m < 64; m += 8) p->bin[i][k + m] = v;
        }
    for (i = 0; i < 25; i++)
        for (k = 0; k < 16; k++) {
            see *s = &p->see2[i][k];
            s->shift = PERIOD_BITS - 4;
            s->summ = (uint16_t)((5 * i + 10) << s->shift);
            s->count = 4;
        }
}

static void swap_states(st *a, st *b) { st t = *a; *a = *b; *b = t; }

static ref create_successors(r3ppm *p, int skip)
{
    st up;
    ref c = p->minc;
    ref upbranch = succ(STATE(p->found));
    st *ps[MAX_O];
    unsigned nps = 0;
    if (!skip) ps[nps++] = STATE(p->found);
    while (CTX(c)->suffix) {
        st *s;
        c = CTX(c)->suffix;
        if (CTX(c)->nstats != 1) {
            for (s = STATE(CTX(c)->stats); s->sym != STATE(p->found)->sym; s++) {}
        } else s = ONE(CTX(c));
        ref sc = succ(s);
        if (sc != upbranch) {
            c = sc;
            if (nps == 0) return c;
            break;
        }
        if (nps >= MAX_O) return 0;
        ps[nps++] = s;
    }
    up.sym = p->base[upbranch];
    set_succ(&up, upbranch + 1);
    if (CTX(c)->nstats == 1) up.freq = ONE(CTX(c))->freq;
    else {
        st *s;
        if (c <= p->text) return 0;
        for (s = STATE(CTX(c)->stats); s->sym != up.sym; s++) {}
        uint32_t cf = s->freq - 1u;
        uint32_t s0 = CTX(c)->summ - CTX(c)->nstats - cf;
        up.freq = (uint8_t)(1 + ((2 * cf <= s0) ? (5 * cf > s0) : ((2 * cf + 3 * s0 - 1) / (2 * s0))));
    }
    do {
        ref c1;
        if (p->hi != p->lo) c1 = (p->hi -= UNIT_SIZE);
        else if (p->free_list[0] != 0) c1 = remove_node(p, 0);
        else { c1 = alloc_units_rare(p, 0); if (!c1) return 0; }
        CTX(c1)->nstats = 1;
        *ONE(CTX(c1)) = up;
        CTX(c1)->suffix = c;
        set_succ(ps[--nps], c1);
        c = c1;
    } while (nps != 0);
    return c;
}

static void update_model(r3ppm *p)
{
    st *fs = STATE(p->found);
    ref fsucc = succ(fs), successor;
    uint8_t fsym = fs->sym, ffreq = fs->freq;
    unsigned s0, ns;
    ref c;
    if (ffreq < MAX_FREQ / 4 && CTX(p->minc)->suffix != 0) {
        c = CTX(p->minc)->suffix;
        if (CTX(c)->nstats == 1) {
            st *s = ONE(CTX(c));
            if (s->freq < 32) s->freq++;
        } else {
            st *s = STATE(CTX(c)->stats);
            if (s->sym != fsym) {
                do { s++; } while (s->sym != fsym);
                if (s[0].freq >= s[-1].freq) { swap_states(&s[0], &s[-1]); s--; }
            }
            if (s->freq < MAX_FREQ - 9) { s->freq += 2; CTX(c)->summ += 2; }
        }
    }
    if (p->order_fall == 0) {
        p->minc = p->maxc = create_successors(p, 1);
        if (p->minc == 0) { restart_model(p); return; }
        set_succ(STATE(p->found), p->minc);
        return;
    }
    p->base[p->text++] = fsym;
    successor = p->text;
    if (p->text >= p->units_start) { restart_model(p); return; }
    if (fsucc) {
        if (fsucc <= successor) {
            ref cs = create_successors(p, 0);
            if (cs == 0) { restart_model(p); return; }
            fsucc = cs;
        }
        if (--p->order_fall == 0) {
            successor = fsucc;
            p->text -= (p->maxc != p->minc);
        }
    } else {
        set_succ(STATE(p->found), successor);
        fsucc = p->minc;
    }
    s0 = CTX(p->minc)->summ - (ns = CTX(p->minc)->nstats) - (ffreq - 1u);
    for (c = p->maxc; c != p->minc; c = CTX(c)->suffix) {
        unsigned ns1;
        uint32_t cf, sf;
        if ((ns1 = CTX(c)->nstats) != 1) {
            if ((ns1 & 1) == 0) {
                unsigned old_nu = ns1 >> 1, i = U2I(old_nu);
                if (i != U2I(old_nu + 1)) {
                    uint32_t q = alloc_units(p, i + 1);
                    if (!q) { restart_model(p); return; }
                    uint32_t old = CTX(c)->stats;
                    memcpy(p->base + q, p->base + old, U2B(old_nu));
                    insert_node(p, old, i);
                    CTX(c)->stats = q;
                }
            }
            CTX(c)->summ = (uint16_t)(CTX(c)->summ + (2 * ns1 < ns) + 2 * ((4 * ns1 <= ns) & (CTX(c)->summ <= 8 * ns1)));
        } else {
            uint32_t q = alloc_units(p, 0);
            if (!q) { restart_model(p); return; }
            st *s = STATE(q);
            *s = *ONE(CTX(c));
            CTX(c)->stats = q;
            if (s->freq < MAX_FREQ / 4 - 1) s->freq <<= 1;
            else s->freq = MAX_FREQ - 4;
            CTX(c)->summ = (uint16_t)(s->freq + p->init_esc + (ns > 3));
        }
        cf = 2 * (uint32_t)ffreq * (CTX(c)->summ + 6u);
        sf = (uint32_t)s0 + CTX(c)->summ;
        if (cf < 6 * sf) {
            cf = 1 + (cf > sf) + (cf >= 4 * sf);
            CTX(c)->summ += 3;
        } else {
            cf = 4 + (cf >= 9 * sf) + (cf >= 12 * sf) + (cf >= 15 * sf);
            CTX(c)->summ = (uint16_t)(CTX(c)->summ + cf);
        }
        st *s = STATE(CTX(c)->stats) + ns1;
        set_succ(s, successor);
        s->sym = fsym;
        s->freq = (uint8_t)cf;
        CTX(c)->nstats = (uint16_t)(ns1 + 1);
    }
    p->maxc = p->minc = fsucc;
}

static void rescale(r3ppm *p)
{
    unsigned i, adder, sum, esc;
    ctx *mc = CTX(p->minc);
    st *stats = STATE(mc->stats), *s = STATE(p->found);
    if (s != stats) {
        st t = *s;
        do s[0] = s[-1]; while (--s != stats);
        *s = t;
    }
    esc = mc->summ - s->freq;
    s->freq += 4;
    adder = p->order_fall != 0;
    s->freq = (uint8_t)((s->freq + adder) >> 1);
    sum = s->freq;
    i = mc->nstats - 1u;
    do {
        esc -= (++s)->freq;
        s->freq = (uint8_t)((s->freq + adder) >> 1);
        sum += s->freq;
        if (s[0].freq > s[-1].freq) {
            st *s1 = s, t = *s1;
            do s1[0] = s1[-1]; while (--s1 != stats && t.freq > s1[-1].freq);
            *s1 = t;
        }
    } while (--i);
    if (s->freq == 0) {
        unsigned nstats = mc->nstats, n0, n1;
        do { i++; } while ((--s)->freq == 0);
        esc += i;
        mc->nstats = (uint16_t)(mc->nstats - i);
        if (mc->nstats == 1) {
            st t = *stats;
            do { t.freq = (uint8_t)(t.freq - (t.freq >> 1)); esc >>= 1; } while (esc > 1);
            insert_node(p, mc->stats, U2I((nstats + 1) >> 1));
            *ONE(mc) = t;
            p->found = REF(ONE(mc));
            return;
        }
        n0 = (nstats + 1) >> 1;
        n1 = (mc->nstats + 1u) >> 1;
        if (n0 != n1) mc->stats = shrink_units(p, mc->stats, n0, n1);
    }
    mc->summ = (uint16_t)(sum + esc - (esc >> 1));
    p->found = mc->stats;
}

static see *make_esc_freq(r3ppm *p, unsigned nmasked, uint32_t *escfreq)
{
    see *s;
    ctx *mc = CTX(p->minc);
    unsigned nonmasked = mc->nstats - nmasked;
    if (mc->nstats != 256) {
        s = p->see2[p->ns2indx[nonmasked - 1]] + (nonmasked < (unsigned)CTX(mc->suffix)->nstats - mc->nstats) +
            2 * (unsigned)(mc->summ < 11 * mc->nstats) + 4 * (unsigned)(nmasked > nonmasked) + p->hibits;
        unsigned r = s->summ >> s->shift;
        s->summ = (uint16_t)(s->summ - r);
        *escfreq = r + (r == 0);
    } else {
        s = &p->dummy;
        *escfreq = 1;
    }
    return s;
}

static void see_update(see *s)
{
    if (s->shift < PERIOD_BITS && --s->count == 0) {
        s->summ = (uint16_t)(s->summ << 1);
        s->count = (uint8_t)(3 << s->shift++);
    }
}

static void next_context(r3ppm *p)
{
    ref c = succ(STATE(p->found));
    if (p->order_fall == 0 && c > p->text) p->minc = p->maxc = c;
    else update_model(p);
}

static void update1(r3ppm *p)
{
    st *s = STATE(p->found);
    s->freq += 4;
    CTX(p->minc)->summ += 4;
    if (s[0].freq > s[-1].freq) {
        swap_states(&s[0], &s[-1]);
        p->found = REF(--s);
        if (s->freq > MAX_FREQ) rescale(p);
    }
    next_context(p);
}

static void update1_0(r3ppm *p)
{
    p->prev_success = 2u * STATE(p->found)->freq > CTX(p->minc)->summ;
    p->run_length += (int32_t)p->prev_success;
    CTX(p->minc)->summ += 4;
    if ((STATE(p->found)->freq += 4) > MAX_FREQ) rescale(p);
    next_context(p);
}

static void update_bin(r3ppm *p)
{
    st *s = STATE(p->found);
    s->freq = (uint8_t)(s->freq + (s->freq < 128 ? 1 : 0));
    p->prev_success = 1;
    p->run_length++;
    next_context(p);
}

static void update2(r3ppm *p)
{
    st *s = STATE(p->found);
    s->freq += 4;
    CTX(p->minc)->summ += 4;
    if (s->freq > MAX_FREQ) rescale(p);
    p->run_length = p->init_rl;
    update_model(p);
}

static uint16_t *bin_summ(r3ppm *p)
{
    ctx *mc = CTX(p->minc);
    st *one = ONE(mc);
    p->hibits = p->hb2flag[STATE(p->found)->sym];
    return &p->bin[one->freq - 1][p->prev_success + p->ns2bs[CTX(mc->suffix)->nstats - 1] + p->hibits + 2 * p->hb2flag[one->sym] +
                                  ((p->run_length >> 26) & 0x20)];
}

/* ---- the range coder ----------------------------------------------------------------------------------------------- */

static inline void dec_norm(r3ppm *p)
{
    if (p->rc7z) {
        while (p->range < TOP) {
            int c = p->getc(p->gctx);
            p->code = (p->code << 8) | (uint32_t)(c < 0 ? 0 : c);
            p->range <<= 8;
        }
        return;
    }
    while ((p->low ^ (p->low + p->range)) < TOP || (p->range < BOT && ((p->range = (0u - p->low) & (BOT - 1)), 1))) {
        int c = p->getc(p->gctx);
        p->code = (p->code << 8) | (uint32_t)(c < 0 ? 0 : c);
        p->range <<= 8;
        p->low <<= 8;
    }
}
static inline uint32_t dec_count(r3ppm *p, uint32_t scale) { return (p->code - p->low) / (p->range /= scale); }
static inline void dec_decode(r3ppm *p, uint32_t lo, uint32_t hi)
{
    if (p->rc7z) p->code -= p->range * lo;   /* (7z's coder: low stays 0) */
    else p->low += p->range * lo;
    p->range *= hi - lo;
    dec_norm(p);
}

/* (7z's coder) the top byte of low out, through the cache (a carry may still reach it) */
static void shift_low7(r3ppm *p)
{
    if ((uint32_t)p->low64 < 0xFF000000u || (p->low64 >> 32) != 0) {
        uint8_t t = p->cache;
        do { p->putc(p->pctx, (uint8_t)(t + (uint8_t)(p->low64 >> 32))); t = 0xFF; } while (--p->cache_n != 0);
        p->cache = (uint8_t)((uint32_t)p->low64 >> 24);
    }
    p->cache_n++;
    p->low64 = (uint32_t)((uint32_t)p->low64 << 8);
}

static inline void enc_norm(r3ppm *p)
{
    if (p->rc7z) {
        while (p->range < TOP) { p->range <<= 8; shift_low7(p); }
        return;
    }
    while ((p->low ^ (p->low + p->range)) < TOP || (p->range < BOT && ((p->range = (0u - p->low) & (BOT - 1)), 1))) {
        p->putc(p->pctx, (uint8_t)(p->low >> 24));
        p->range <<= 8;
        p->low <<= 8;
    }
}
static inline void enc_encode(r3ppm *p, uint32_t lo, uint32_t hi, uint32_t scale)
{
    if (p->rc7z) p->low64 += (uint64_t)lo * (p->range /= scale);
    else p->low += lo * (p->range /= scale);
    p->range *= hi - lo;
    enc_norm(p);
}
/* a binary context's symbol: (0, prob) the first, (prob, BIN_SCALE) the second */
static inline void enc_encode_shift(r3ppm *p, uint32_t lo, uint32_t hi)
{
    if (p->rc7z && lo) {   /* (7z's coder) the second symbol takes the rest of the range */
        uint32_t bound = (p->range >> TOT_BITS) * lo;
        p->low64 += bound;
        p->range -= bound;
        enc_norm(p);
        return;
    }
    p->low += lo * (p->range >>= TOT_BITS);
    p->range *= hi - lo;
    enc_norm(p);
}

/* ---- blocks -------------------------------------------------------------------------------------------------------- */

/* the model for a block header's flags and memory; 0 ok */
static int block_model(r3ppm *p, int flags, int maxmb)
{
    if (flags & 0x20) {
        unsigned order = (unsigned)(flags & 0x1f) + 1;
        if (order > 16) order = 16 + (order - 16) * 3;
        if (order == 1) { free(p->base); p->base = NULL; p->started = 0; return -1; }
        uint32_t size = ((uint32_t)maxmb + 1) << 20;
        if (!p->base || p->size != size) {
            free(p->base);
            p->size = size;
            p->align = 4 - (size & 3);
            /* the arena, and one more unit past its end for the glue's head node */
            p->base = malloc((size_t)p->align + size + UNIT_SIZE);
            if (!p->base) { p->started = 0; return -1; }
        }
        p->max_order = order;
        restart_model(p);
        p->started = 1;
        return 0;
    }
    return p->started ? 0 : -1;
}

int r3ppm_start(r3ppm *p, int flags, r3ppm_getc getc, void *gctx, int *esc, int *maxmbp)
{
    int maxmb = 0;
    p->getc = getc; p->gctx = gctx; p->encoding = 0; p->rc7z = 0;
    if (flags & 0x20) { maxmb = getc(gctx); if (maxmb < 0) return -1; *maxmbp = maxmb; }
    if (flags & 0x40) { int e = getc(gctx); if (e < 0) return -1; *esc = e; }
    p->low = p->code = 0;
    p->range = 0xffffffffu;
    for (int i = 0; i < 4; i++) { int c = getc(gctx); p->code = (p->code << 8) | (uint32_t)(c < 0 ? 0 : c); }
    return block_model(p, flags, maxmb);
}

int r3ppm_char(r3ppm *p)
{
    uint8_t mask[256];
    ctx *mc = CTX(p->minc);
    if (p->minc <= p->text || p->minc >= p->align + p->size) return -1;
    if (mc->nstats != 1) {
        st *s = STATE(mc->stats);
        unsigned i;
        uint32_t count, hi;
        if (mc->stats <= p->text || mc->stats >= p->align + p->size) return -1;
        count = dec_count(p, mc->summ);
        if (count >= mc->summ) return -1;
        if (count < (hi = s->freq)) {
            uint8_t sym = s->sym;
            dec_decode(p, 0, hi);
            p->found = REF(s);
            update1_0(p);
            return sym;
        }
        p->prev_success = 0;
        i = mc->nstats - 1u;
        do {
            if ((hi += (++s)->freq) > count) {
                uint8_t sym = s->sym;
                dec_decode(p, hi - s->freq, hi);
                p->found = REF(s);
                update1(p);
                return sym;
            }
        } while (--i);
        p->hibits = p->hb2flag[STATE(p->found)->sym];
        dec_decode(p, hi, mc->summ);
        memset(mask, 0xff, sizeof mask);
        mask[s->sym] = 0;
        i = mc->nstats - 1u;
        do { mask[(--s)->sym] = 0; } while (--i);
    } else {
        uint16_t *prob = bin_summ(p);
        const uint32_t r0 = p->range;
        uint32_t c = (p->code - p->low) / (p->range >>= TOT_BITS);
        if (c < *prob) {
            p->low += 0;
            p->range *= *prob;
            dec_norm(p);
            *prob = (uint16_t)(*prob + INTERVAL - ((*prob + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS));
            p->found = REF(ONE(mc));
            uint8_t sym = ONE(mc)->sym;
            update_bin(p);
            return sym;
        }
        if (p->rc7z) {   /* (7z's coder) the rest of the range */
            uint32_t bound = p->range * *prob;
            p->code -= bound;
            p->range = r0 - bound;
        } else {
            p->low += p->range * *prob;
            p->range *= BIN_SCALE - *prob;
        }
        dec_norm(p);
        *prob = (uint16_t)(*prob - ((*prob + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS));
        p->init_esc = EXP_ESCAPE[*prob >> 10];
        memset(mask, 0xff, sizeof mask);
        mask[ONE(mc)->sym] = 0;
        p->prev_success = 0;
    }
    for (;;) {
        st *ps[256], *s;
        uint32_t freqsum, count, hi;
        see *se;
        unsigned i, num, nmasked = CTX(p->minc)->nstats;
        do {
            p->order_fall++;
            ref suf = CTX(p->minc)->suffix;
            if (!suf || suf <= p->text || suf >= p->align + p->size) return -1;
            p->minc = suf;
        } while (CTX(p->minc)->nstats == nmasked);
        mc = CTX(p->minc);
        if (mc->stats <= p->text || mc->stats >= p->align + p->size) return -1;
        hi = 0;
        s = STATE(mc->stats);
        i = 0;
        num = mc->nstats - nmasked;
        do {
            if (mask[s->sym]) { hi += s->freq; ps[i++] = s; }
            s++;
        } while (i != num);
        se = make_esc_freq(p, nmasked, &freqsum);
        freqsum += hi;
        count = dec_count(p, freqsum);
        if (count < hi) {
            st **pps = ps;
            for (hi = 0; (hi += (*pps)->freq) <= count; pps++) {}
            s = *pps;
            dec_decode(p, hi - s->freq, hi);
            see_update(se);
            p->found = REF(s);
            uint8_t sym = s->sym;
            update2(p);
            return sym;
        }
        if (count >= freqsum) return -1;
        dec_decode(p, hi, freqsum);
        se->summ = (uint16_t)(se->summ + freqsum);
        do { mask[ps[--i]->sym] = 0; } while (i != 0);
    }
}

/* ---- encoding ------------------------------------------------------------------------------------------------------ */

int r3ppm_enc_start(r3ppm *p, int flags, int maxmb, r3ppm_putc putc, void *pctx)
{
    p->putc = putc; p->pctx = pctx; p->encoding = 1; p->rc7z = 0;
    p->low = 0;
    p->range = 0xffffffffu;
    return block_model(p, flags, maxmb);
}

int r3ppm_enc_char(r3ppm *p, int c)
{
    uint8_t mask[256];
    ctx *mc = CTX(p->minc);
    if (mc->nstats != 1) {
        st *s = STATE(mc->stats);
        uint32_t sum;
        unsigned i;
        if (s->sym == c) {
            enc_encode(p, 0, s->freq, mc->summ);
            p->found = REF(s);
            update1_0(p);
            return 0;
        }
        p->prev_success = 0;
        sum = s->freq;
        i = mc->nstats - 1u;
        do {
            if ((++s)->sym == c) {
                enc_encode(p, sum, sum + s->freq, mc->summ);
                p->found = REF(s);
                update1(p);
                return 0;
            }
            sum += s->freq;
        } while (--i);
        p->hibits = p->hb2flag[STATE(p->found)->sym];
        memset(mask, 0xff, sizeof mask);
        mask[s->sym] = 0;
        i = mc->nstats - 1u;
        do { mask[(--s)->sym] = 0; } while (--i);
        enc_encode(p, sum, mc->summ, mc->summ);
    } else {
        uint16_t *prob = bin_summ(p);
        st *s = ONE(mc);
        if (s->sym == c) {
            enc_encode_shift(p, 0, *prob);
            *prob = (uint16_t)(*prob + INTERVAL - ((*prob + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS));
            p->found = REF(s);
            update_bin(p);
            return 0;
        }
        enc_encode_shift(p, *prob, BIN_SCALE);
        *prob = (uint16_t)(*prob - ((*prob + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS));
        p->init_esc = EXP_ESCAPE[*prob >> 10];
        memset(mask, 0xff, sizeof mask);
        mask[s->sym] = 0;
        p->prev_success = 0;
    }
    for (;;) {
        uint32_t escfreq, sum;
        see *se;
        st *s;
        unsigned i, nmasked = CTX(p->minc)->nstats;
        do {
            p->order_fall++;
            ref suf = CTX(p->minc)->suffix;
            if (!suf) return -1;   /* no context codes it */
            p->minc = suf;
        } while (CTX(p->minc)->nstats == nmasked);
        mc = CTX(p->minc);
        se = make_esc_freq(p, nmasked, &escfreq);
        s = STATE(mc->stats);
        sum = 0;
        i = mc->nstats;
        do {
            int cur = s->sym;
            if (cur == c) {
                uint32_t lo = sum;
                st *s1 = s;
                do { if (mask[s->sym]) sum += s->freq; s++; } while (--i);
                enc_encode(p, lo, lo + s1->freq, sum + escfreq);
                see_update(se);
                p->found = REF(s1);
                update2(p);
                return 0;
            }
            if (mask[cur]) sum += s->freq;
            mask[cur] = 0;
            s++;
        } while (--i);
        enc_encode(p, sum, sum + escfreq, sum + escfreq);
        se->summ = (uint16_t)(se->summ + sum + escfreq);
    }
}

void r3ppm_enc_flush(r3ppm *p)
{
    if (p->rc7z) { for (int i = 0; i < 5; i++) shift_low7(p); return; }
    for (int i = 0; i < 4; i++) { p->putc(p->pctx, (uint8_t)(p->low >> 24)); p->low <<= 8; }
}

/* ---- 7z's PPMd (coder 030401) -------------------------------------------------------------------------------------- */

/* the model of order `order` over an arena of `mem` bytes (the coder's five property bytes) */
static int model7z(r3ppm *p, unsigned order, uint32_t mem)
{
    if (order < R3PPM_7Z_MIN_ORDER || order > R3PPM_7Z_MAX_ORDER || mem < R3PPM_7Z_MIN_MEM || mem > R3PPM_7Z_MAX_MEM) return -1;
    if (!p->base || p->size != mem) {
        free(p->base);
        p->size = mem;
        p->align = 4 - (mem & 3);
        p->base = malloc((size_t)p->align + mem + UNIT_SIZE);
        if (!p->base) { p->started = 0; return -1; }
    }
    p->max_order = order;
    restart_model(p);
    p->started = 1;
    return 0;
}

int r3ppm_start7z(r3ppm *p, unsigned order, uint32_t mem, r3ppm_getc getc, void *gctx)
{
    p->getc = getc; p->gctx = gctx; p->encoding = 0; p->rc7z = 1;
    p->low = p->code = 0;
    p->range = 0xffffffffu;
    if (getc(gctx) != 0) return -1;   /* the coder's first byte is always 0 */
    for (int i = 0; i < 4; i++) { int c = getc(gctx); if (c < 0) return -1; p->code = (p->code << 8) | (uint32_t)c; }
    if (p->code == 0xffffffffu) return -1;
    return model7z(p, order, mem);
}

int r3ppm_enc_start7z(r3ppm *p, unsigned order, uint32_t mem, r3ppm_putc putc, void *pctx)
{
    p->putc = putc; p->pctx = pctx; p->encoding = 1; p->rc7z = 1;
    p->low = 0; p->low64 = 0; p->cache = 0; p->cache_n = 1;
    p->range = 0xffffffffu;
    return model7z(p, order, mem);
}
