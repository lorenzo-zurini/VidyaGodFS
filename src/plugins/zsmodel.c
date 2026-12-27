/* zsmodel.c - a zstd frame again from its content and a small correction (zsmodel.h). */
#include "zsmodel.h"
#include "zswrite.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

#define BLOCK_MAX (128u << 10)
#define HBITS 17u
#define CHAIN 48u                /* chain steps a position's longest match takes (the context of whether a match starts) */
#define DEEP 1024u               /* chain steps a match's Pareto candidates take */
#define RANK_STEPS 4096u         /* chain steps an offset not among the Pareto candidates is ranked within */
#define PARETO_MAX 64u
#define NONE 0xFFFFFFFFu
#define DESC_MAX 160u
#define TAB_MAX 128u

/* ---- the range coder (LZMA's carry-less coder, two adaptation rates mixed: dmodel.c's) ------------------------------ */

typedef struct prob { uint16_t a, b; } prob;
static inline unsigned pget(const prob *p) { return ((unsigned)p->a + p->b) >> 1; }
static inline void pupd(prob *p, int bit)
{
    if (bit) { p->a = (uint16_t)(p->a - (p->a >> 4)); p->b = (uint16_t)(p->b - (p->b >> 7)); }
    else { p->a = (uint16_t)(p->a + ((65536u - p->a) >> 4)); p->b = (uint16_t)(p->b + ((65536u - p->b) >> 7)); }
}
static void pinit(prob *p, size_t n) { for (size_t i = 0; i < n; i++) p[i].a = p[i].b = 32768; }

typedef struct rcoder {
    int dec, oom;
    uint32_t range, code;
    uint64_t low, csz;
    unsigned char cache;
    unsigned char *o;
    size_t on, ocap;
    const unsigned char *i;
    size_t in, ipos;
} rcoder;

static void rc_out(rcoder *c, unsigned char b)
{
    if (c->on == c->ocap) {
        size_t cap = c->ocap ? c->ocap * 2 : 4096;
        unsigned char *q = realloc(c->o, cap);
        if (!q) { c->oom = 1; return; }
        c->o = q;
        c->ocap = cap;
    }
    c->o[c->on++] = b;
}
static void rc_shift(rcoder *c)
{
    if ((uint32_t)c->low < 0xFF000000u || (c->low >> 32) != 0) {
        unsigned char t = c->cache;
        do { rc_out(c, (unsigned char)(t + (unsigned char)(c->low >> 32))); t = 0xFF; } while (--c->csz);
        c->cache = (unsigned char)((uint32_t)c->low >> 24);
    }
    c->csz++;
    c->low = (uint64_t)((uint32_t)c->low << 8);
}
static void rc_enc_init(rcoder *c) { memset(c, 0, sizeof *c); c->range = 0xFFFFFFFFu; c->csz = 1; }
static void rc_enc_flush(rcoder *c) { for (int i = 0; i < 5; i++) rc_shift(c); }
static inline uint32_t rc_in(rcoder *c) { return c->ipos < c->in ? c->i[c->ipos++] : (c->ipos++, 0u); }
static void rc_dec_init(rcoder *c, const unsigned char *p, size_t n)
{
    memset(c, 0, sizeof *c);
    c->dec = 1; c->i = p; c->in = n; c->range = 0xFFFFFFFFu;
    for (int k = 0; k < 5; k++) c->code = (c->code << 8) | rc_in(c);
}
#ifdef ZSM_STATS
#include <math.h>
double zsm_cost[16];
int zsm_cat;
#define CAT(k) (zsm_cat = (k))
#else
#define CAT(k) ((void)0)
#endif
static inline int rc_bit(rcoder *c, prob *p, int bit)
{
#ifdef ZSM_STATS
    { double q = pget(p) / 65536.0; zsm_cost[zsm_cat] += -log2(bit ? 1 - q : q); }
#endif
    uint32_t bound = (c->range >> 16) * pget(p);
    if (c->dec) {
        if (c->code < bound) { c->range = bound; bit = 0; }
        else { c->code -= bound; c->range -= bound; bit = 1; }
        pupd(p, bit);
        while (c->range < (1u << 24)) { c->range <<= 8; c->code = (c->code << 8) | rc_in(c); }
    } else {
        bit = bit != 0;
        if (!bit) c->range = bound;
        else { c->low += bound; c->range -= bound; }
        pupd(p, bit);
        while (c->range < (1u << 24)) { c->range <<= 8; rc_shift(c); }
    }
    return bit;
}
static uint32_t rc_direct(rcoder *c, uint32_t v, int k)
{
#ifdef ZSM_STATS
    zsm_cost[zsm_cat] += k;
#endif
    uint32_t r = 0;
    for (int i = k - 1; i >= 0; --i) {
        c->range >>= 1;
        int b;
        if (c->dec) { b = c->code >= c->range; if (b) c->code -= c->range; }
        else { b = (int)((v >> i) & 1); if (b) c->low += c->range; }
        r = r << 1 | (uint32_t)b;
        while (c->range < (1u << 24)) { c->range <<= 8; if (c->dec) c->code = (c->code << 8) | rc_in(c); else rc_shift(c); }
    }
    return r;
}
static uint32_t rc_tree(rcoder *c, prob *t, int k, uint32_t v)
{
    uint32_t m = 1;
    for (int i = k - 1; i >= 0; --i) m = m << 1 | (uint32_t)rc_bit(c, &t[m], (int)((v >> i) & 1));
    return m - (1u << k);
}
static int ilog2(uint32_t v) { int n = 0; while (v >>= 1) n++; return n; }
/* a value below 2^23: its bit count in unary, then its bits below the top one (the first two modelled) */
typedef struct gam { prob u[24]; prob m[24][3]; } gam;
static void ginit(gam *g, size_t n) { pinit(&g->u[0], n * sizeof *g / sizeof(prob)); }
static uint32_t rc_gamma(rcoder *c, gam *g, uint32_t v)
{
    uint32_t x = v + 1;
    int n = c->dec ? 0 : ilog2(x), k = 0;
    while (k < 23 && rc_bit(c, &g->u[k], k < n)) k++;
    n = k;
    uint32_t r = 1;
    for (int i = n - 1; i >= 0; --i) {
        int want = (int)((x >> i) & 1), at = n - 1 - i, b;
        if (at == 0) b = rc_bit(c, &g->m[n][0], want);
        else if (at == 1) b = rc_bit(c, &g->m[n][1 + (r & 1)], want);
        else b = (int)rc_direct(c, (uint32_t)want, 1);
        r = r << 1 | (uint32_t)b;
    }
    return r - 1;
}
/* any 32-bit value: its bit length (6 bits), then the bits below the top one */
static uint32_t rc_u32(rcoder *c, prob *t64, uint32_t v)
{
    uint32_t n = rc_tree(c, t64, 6, c->dec ? 0 : (uint32_t)(v ? ilog2(v) + 1 : 0));
    if (n == 0) return 0;
    if (n > 32) n = 32;
    return (1u << (n - 1)) | rc_direct(c, v & ((n > 1 ? (1u << (n - 1)) : 1u) - 1), (int)n - 1);
}

/* ---- the frame header ----------------------------------------------------------------------------------------------- */

typedef struct fhead { size_t hn; unsigned fhd; int checksum; uint64_t window; int has_size; uint64_t fcs; } fhead;

static int parse_head(const unsigned char *f, size_t nf, fhead *h)
{
    memset(h, 0, sizeof *h);
    if (nf < 6 || f[0] != 0x28 || f[1] != 0xB5 || f[2] != 0x2F || f[3] != 0xFD) return -1;
    unsigned fhd = f[4], fcs_flag = fhd >> 6, ss = (fhd >> 5) & 1, did_flag = fhd & 3;
    if (fhd & 8) return -1;
    unsigned did_n = did_flag == 3 ? 4 : did_flag, fcs_n = fcs_flag ? 1u << fcs_flag : ss;
    size_t hn = 5 + !ss + did_n + fcs_n;
    if (nf < hn) return -1;
    size_t p = 5;
    uint64_t window = 0;
    if (!ss) {
        unsigned wd = f[p++], e = (wd >> 3) + 10;
        if (e > 31) return -1;
        uint64_t base = 1ull << e;
        window = base + (base / 8) * (wd & 7);
    }
    p += did_n;
    uint64_t fcs = 0;
    for (unsigned i = 0; i < fcs_n; ++i) fcs |= (uint64_t)f[p + i] << (8 * i);
    if (fcs_n == 2) fcs += 256;
    if (ss) window = fcs;
    h->hn = hn; h->fhd = fhd; h->checksum = (fhd >> 2) & 1; h->window = window; h->has_size = fcs_n > 0; h->fcs = fcs;
    return 0;
}


/* ---- the model ------------------------------------------------------------------------------------------------------ */

typedef struct zm {
    unsigned char *H;          /* the dictionary's content, then the frame's content */
    size_t hn, base;           /* its size; where the frame's content begins */
    uint32_t *head, *prev;
    size_t ins;                /* positions below this are in the chains */
    uint32_t rep[3];
    /* probabilities */
    prob mstart[6][4][3][2];
    prob isrep[2][4][6];
    prob repidx[2][3][2];
    gam rank[4], rank2;
    prob resc[4], resc2;
    uint32_t coff[PARETO_MAX], clen[PARETO_MAX];
    unsigned nc;
    gam mld[2][6];
    prob off64[64];
    gam nseq;
    prob btype[3][4];
    prob blast[2];
    prob bpred[3];
    gam bsize;
    prob f_hs[4], f_desc_same[1], f_tab_same[3], f_nsb[1], f_state[3];
    gam state_ix;
    prob lt[4][4], hs[4][8], ns[2];
    unsigned last_lit;
    unsigned char last_desc[160], last_tab[3][128];
    size_t nlast_desc, nlast_tab[3];
    prob mode[3][4][4];
    gam desc_n, tab_n;
    prob byte[256];
    prob ck[1];
    unsigned last_type;
    unsigned prev_mode[3];
    uint64_t predicted;        /* sequences whose every decision was the first guess (stats) */
} zm;

static int zm_init(zm *m, const zsd_dict *dict, const unsigned char *c, size_t nc)
{
    memset(m, 0, sizeof *m);
    uint32_t reps[3] = { 1, 4, 8 };
    size_t dn = dict ? dict->ncontent : 0;
    if (dict) memcpy(reps, dict->ent.rep, sizeof reps);
    if (dn + nc + 8 > 0xFFFFFFF0u) return -1;
    m->H = malloc(dn + nc + 8);
    m->head = malloc(sizeof(uint32_t) << HBITS);
    m->prev = malloc((dn + nc + 1) * sizeof(uint32_t));
    if (!m->H || !m->head || !m->prev) return -2;
    if (dn) memcpy(m->H, dict->content, dn);
    memcpy(m->H + dn, c, nc);
    memset(m->H + dn + nc, 0, 8);
    m->hn = dn + nc;
    m->base = dn;
    for (size_t i = 0; i < (1u << HBITS); ++i) m->head[i] = NONE;
    memcpy(m->rep, reps, sizeof reps);
    pinit(&m->mstart[0][0][0][0], sizeof m->mstart / sizeof(prob));
    pinit(&m->isrep[0][0][0], sizeof m->isrep / sizeof(prob));
    pinit(&m->repidx[0][0][0], sizeof m->repidx / sizeof(prob));
    ginit(m->rank, 4);
    ginit(&m->rank2, 1);
    pinit(m->resc, 4);
    pinit(&m->resc2, 1);
    ginit(&m->mld[0][0], 12);
    pinit(m->off64, 64);
    ginit(&m->nseq, 1);
    pinit(&m->btype[0][0], sizeof m->btype / sizeof(prob));
    pinit(m->blast, 2);
    pinit(m->bpred, 3);
    ginit(&m->bsize, 1);
    pinit(m->f_hs, 4); pinit(m->f_desc_same, 1); pinit(m->f_tab_same, 3); pinit(m->f_nsb, 1); pinit(m->f_state, 3);
    ginit(&m->state_ix, 1);
    pinit(&m->lt[0][0], 16); pinit(&m->hs[0][0], 32); pinit(m->ns, 2);
    pinit(&m->mode[0][0][0], sizeof m->mode / sizeof(prob));
    ginit(&m->desc_n, 1); ginit(&m->tab_n, 1);
    pinit(m->byte, 256);
    pinit(m->ck, 1);
    m->last_type = 3;
    return 0;
}

static void zm_free(zm *m) { free(m->H); free(m->head); free(m->prev); }

static inline uint32_t hash3(const unsigned char *p) { return (((uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2]) * 2654435761u) >> (32 - HBITS); }

static void insert_to(zm *m, size_t p)
{
    while (m->ins < p) {
        size_t i = m->ins++;
        if (i + 3 > m->hn) { m->prev[i] = NONE; continue; }
        uint32_t h = hash3(m->H + i);
        m->prev[i] = m->head[h];
        m->head[h] = (uint32_t)i;
    }
}

/* how many bytes at a (before p) are the bytes at p, up to end: eight at a time where eight are left (the same count as
 * one at a time: on images, long runs that repeat, a match is thousands of bytes and each of a position's 1,024
 * candidates was compared a byte at a time. World of Goo 2's 900 MB of images closed at 0.6 MB/s, 27 December) */
static inline size_t mlen(const zm *m, size_t a, size_t p, size_t end)
{
    size_t n = 0;
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    while (p + n + 8 <= end) {
        uint64_t x, y;
        memcpy(&x, m->H + a + n, 8);
        memcpy(&y, m->H + p + n, 8);
        if (x != y) return n + ((size_t)__builtin_ctzll(x ^ y) >> 3);
        n += 8;
    }
#endif
    while (p + n < end && m->H[a + n] == m->H[p + n]) n++;
    return n;
}

/* the longest match at p (positions before it, `steps` of its chain), ending by end */
static size_t longest(zm *m, size_t p, size_t end, unsigned steps)
{
    if (p + 3 > end || p + 3 > m->hn) return 0;
    insert_to(m, p);
    uint32_t j = m->head[hash3(m->H + p)];
    while (j != NONE && j >= p) j = m->prev[j];   /* (a lookahead may have put p and past it in) */
    size_t best = 0;
    for (unsigned s = 0; s < steps && j != NONE; ++s, j = m->prev[j]) {
        if (m->H[j + best] != m->H[p + best]) continue;
        size_t L = mlen(m, j, p, end);
        if (L > best) { best = L; if (p + L == end) break; }
    }
    return best >= 3 ? best : 0;
}

/* the PARETO candidates at p: walking `steps` of its chain nearest first, each position that matches longer than every
 * nearer one (their offsets in m->coff, lengths in m->clen, at most PARETO_MAX); their count */
static unsigned pareto(zm *m, size_t p, size_t end, unsigned steps)
{
    m->nc = 0;
    if (p + 3 > end || p + 3 > m->hn) return 0;
    insert_to(m, p);
    uint32_t j = m->head[hash3(m->H + p)];
    while (j != NONE && j >= p) j = m->prev[j];   /* (a lookahead may have put p and past it in) */
    size_t best = 2;
    for (unsigned s = 0; s < steps && j != NONE && m->nc < PARETO_MAX; ++s, j = m->prev[j]) {
        if (m->H[j + best] != m->H[p + best]) continue;
        size_t L = mlen(m, j, p, end);
        if (L > best) {
            best = L;
            m->coff[m->nc] = (uint32_t)(p - j);
            m->clen[m->nc] = (uint32_t)L;
            m->nc++;
            if (p + L == end) break;
        }
    }
    return m->nc;
}

/* the r-th chain position (nearest first, within RANK_STEPS) matching at least 3 bytes: its offset (0: none); and the
 * rank of an offset among them (UINT32_MAX: not within RANK_STEPS) */
static uint32_t nth_any(zm *m, size_t p, size_t end, uint32_t r)
{
    insert_to(m, p);
    uint32_t j = m->head[hash3(m->H + p)];
    while (j != NONE && j >= p) j = m->prev[j];   /* (a lookahead may have put p and past it in) */
    for (unsigned s = 0; s < RANK_STEPS && j != NONE; ++s, j = m->prev[j]) {
        if (mlen(m, j, p, p + 3 < end ? p + 3 : end) < 3) continue;
        if (r-- == 0) return (uint32_t)(p - j);
    }
    return 0;
}
static uint32_t rank_any(zm *m, size_t p, size_t end, uint32_t off)
{
    insert_to(m, p);
    uint32_t j = m->head[hash3(m->H + p)], r = 0;
    while (j != NONE && j >= p) j = m->prev[j];
    for (unsigned s = 0; s < RANK_STEPS && j != NONE; ++s, j = m->prev[j]) {
        if (mlen(m, j, p, p + 3 < end ? p + 3 : end) < 3) continue;
        if (p - j == off) return r;
        r++;
    }
    return UINT32_MAX;
}

static unsigned lbucket(size_t L) { return L < 3 ? 0 : L == 3 ? 1 : L < 6 ? 2 : L < 12 ? 3 : L < 32 ? 4 : 5; }
static unsigned rbucket(size_t L) { return L < 3 ? 0 : L < 6 ? 1 : L < 16 ? 2 : 3; }

/* the offset a value sends after a literal run of ll (and the repeat offsets after it); 0: not one */
static uint32_t resolve(uint32_t rep[3], uint32_t ov, uint32_t ll)
{
    if (ov > 3) { uint32_t off = ov - 3; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = off; return off; }
    if (ov == 0) return 0;
    unsigned idx = ov - 1 + (ll == 0);
    if (idx == 0) return rep[0];
    uint32_t off = idx == 3 ? rep[0] - 1 : rep[idx];
    if (off == 0) return 0;
    if (idx != 1) rep[2] = rep[1];
    rep[1] = rep[0];
    rep[0] = off;
    return off;
}

/* the offset a repeat code would give (without changing the repeat offsets) */
static uint32_t peek_rep(const uint32_t rep[3], uint32_t ov, uint32_t ll)
{
    uint32_t r[3] = { rep[0], rep[1], rep[2] };
    return resolve(r, ov, ll);
}

/* A compressed block's sequences, coded (c->dec: decoded into seq, *nseq set). p0: the block's start in H, bn its
 * bytes. 0, or -1: they do not fit the content. Per sequence: per position of its literal run whether the match starts
 * there (in the context of the longest match there and at the next position, the repeat match there and the run so
 * far); then a repeat code or not; a repeat code's index and its length against the longest at its offset; or the
 * length against the longest the chain holds, then the offset as its rank among the chain's positions that match that
 * long, nearest first (or whole when the chain does not reach it). */
static int code_seqs(zm *m, rcoder *c, size_t p0, size_t bn, zsd_seq *seq, size_t *nseq, size_t cap)
{
    CAT(6);
    uint32_t n = rc_gamma(c, &m->nseq, c->dec ? 0 : (uint32_t)*nseq);
    if (n > cap || n > bn / 3 + 1) return -1;
    *nseq = n;
    size_t p = p0, end = p0 + bn;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t ll = 0;
        int first = 1;
        size_t Lc = longest(m, p, end, CHAIN), rl = 0;
        for (;;) {
            if (end - p < 3) return -1;
            size_t Ln = longest(m, p + 1, end, CHAIN);
            uint32_t rc0 = peek_rep(m->rep, 1, ll);
            rl = rc0 && rc0 <= p ? mlen(m, p - rc0, p, end) : 0;
            unsigned llb = ll == 0 ? 0 : ll < 8 ? 1 : 2;
            CAT(1);
            int here = rc_bit(c, &m->mstart[lbucket(Lc)][rbucket(rl)][llb][Ln > Lc], c->dec ? 0 : ll == seq[i].ll);
            if (here) break;
            if (Lc >= 3 || rl >= 3) first = 0;
            ll++;
            p++;
            Lc = Ln;
        }
        if (c->dec) seq[i].ll = ll;
        unsigned z = ll == 0;
        /* the Pareto candidates and the three repeat matches here: whether the match is a repeat, and which */
        unsigned k = pareto(m, p, end, DEEP), kb = k == 0 ? 0 : k < 3 ? 1 : k < 8 ? 2 : 3;
        size_t Lp = k ? m->clen[k - 1] : 0, rlen[3], rmax = 0;
        unsigned rbest = 0;
        for (unsigned q = 0; q < 3; ++q) {
            uint32_t o = peek_rep(m->rep, q + 1, ll);
            rlen[q] = o && o <= p ? mlen(m, p - o, p, end) : 0;
            if (rlen[q] > rmax) { rmax = rlen[q]; rbest = q; }
        }
        unsigned cmp = rmax < 3 ? 0 : rmax < Lp ? 1 : rmax == Lp ? 2 : 3;
        CAT(2);
        int isrep = rc_bit(c, &m->isrep[z][cmp][lbucket(Lp)], c->dec ? 0 : seq[i].ov <= 3);
        uint32_t ov, off, ml;
        if (isrep) {
            uint32_t want = c->dec ? 0 : seq[i].ov - 1;
            int b1 = rc_bit(c, &m->repidx[z][rbest][0], want != 0);
            int b2 = b1 ? rc_bit(c, &m->repidx[z][rbest][1], want == 2) : 0;
            ov = 1 + (uint32_t)b1 + (uint32_t)b2;
            if (ov - 1 != rbest) first = 0;
            off = peek_rep(m->rep, ov, ll);
            if (off == 0 || off > p) return -1;
            size_t L = mlen(m, p - off, p, end);
            if (L < 3) return -1;
            CAT(5);
            uint32_t d = rc_gamma(c, &m->mld[1][lbucket(L)], c->dec ? 0 : (seq[i].ml <= L ? (uint32_t)(L - seq[i].ml) : 0xFFFFFFu));
            if (d > L - 3) return -1;
            ml = (uint32_t)(L - d);
            if (d) first = 0;
        } else {
            uint32_t r = k;
            if (!c->dec) for (unsigned q = 0; q < k; ++q) if (m->coff[k - 1 - q] == seq[i].ov - 3) { r = q; break; }
            CAT(3);
            int esc = rc_bit(c, &m->resc[kb], r == k);
            if (!esc) {
                r = rc_gamma(c, &m->rank[kb], r);
                if (r >= k) return -1;
                off = m->coff[k - 1 - r];
                if (r) first = 0;
            } else {
                first = 0;
                uint32_t r2 = c->dec ? 0 : rank_any(m, p, end, seq[i].ov - 3);
                CAT(4);
                int esc2 = rc_bit(c, &m->resc2, r2 == UINT32_MAX);
                if (!esc2) { r2 = rc_gamma(c, &m->rank2, r2); off = nth_any(m, p, end, r2); }
                else off = rc_u32(c, m->off64, c->dec ? 0 : seq[i].ov - 3);
            }
            if (off == 0 || off > p || off > 0xFFFFFFF0u - 3) return -1;
            size_t L = mlen(m, p - off, p, end);
            if (L < 3) return -1;
            CAT(5);
            uint32_t d = rc_gamma(c, &m->mld[0][lbucket(L)], c->dec ? 0 : (seq[i].ml <= L ? (uint32_t)(L - seq[i].ml) : 0xFFFFFFu));
            if (d > L - 3) return -1;
            ml = (uint32_t)(L - d);
            if (d) first = 0;
            ov = off + 3;
        }
        if (!c->dec && (ov != seq[i].ov || ml != seq[i].ml)) return -1;
        if (c->dec) { seq[i].ov = ov; seq[i].ml = ml; }
        resolve(m->rep, ov, ll);
        if (first) m->predicted++;
        p += ml;
        if (p > end) return -1;
    }
    return 0;
}

/* ---- the entropy choices and the block's bytes ------------------------------------------------------------------- */

/* what a compressed block sends beyond its sequences, as sent */
typedef struct echoice {
    unsigned lit_type, lit_hsize, lit_streams;
    unsigned char desc[DESC_MAX];
    size_t ndesc;
    unsigned nseq_bytes;
    unsigned modes[3];
    unsigned char tab[3][TAB_MAX];
    size_t ntab[3];
    uint32_t last[3];                    /* the states the FSE streams end in */
} echoice;

static void code_bytes(rcoder *c, zm *m, unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) b[i] = (unsigned char)rc_tree(c, m->byte, 8, c->dec ? 0 : b[i]);
}

/* the header size and stream count most encoders give literals of n bytes (zstd's own rule) */
static void lit_shape(unsigned type, size_t n, unsigned *hs, unsigned *st)
{
    if (type <= 1) { *hs = 1 + (n > 31) + (n > 4095); *st = 1; return; }
    *hs = 3 + (n >= 1024) + (n >= 16384);
    *st = (*hs == 3 && n < 256) ? 1 : 4;
}

/* the literals section's choices, coded (decoded into e) */
static int code_lit_choices(zm *m, rcoder *c, echoice *e, size_t nl)
{
    CAT(7);
    e->lit_type = rc_tree(c, m->lt[m->last_lit & 3], 2, e->lit_type);
    m->last_lit = e->lit_type;
    unsigned hs, st;
    lit_shape(e->lit_type, nl, &hs, &st);
    if (!rc_bit(c, &m->f_hs[e->lit_type], c->dec ? 0 : (e->lit_hsize == hs && e->lit_streams == st))) {
        e->lit_hsize = rc_tree(c, m->hs[e->lit_type], 3, e->lit_hsize);
        e->lit_streams = rc_bit(c, &m->ns[0], e->lit_streams == 4) ? 4 : 1;
    } else { e->lit_hsize = hs; e->lit_streams = st; }
    if (e->lit_type == 2) {
        int same = rc_bit(c, &m->f_desc_same[0], c->dec ? 0 : (e->ndesc == m->nlast_desc && memcmp(e->desc, m->last_desc, e->ndesc) == 0));
        if (same) { e->ndesc = m->nlast_desc; memcpy(e->desc, m->last_desc, e->ndesc); }
        else {
            uint32_t k = rc_gamma(c, &m->desc_n, (uint32_t)e->ndesc);
            if (k > DESC_MAX || k == 0) return -1;
            e->ndesc = k;
            CAT(8);
            code_bytes(c, m, e->desc, k);
            CAT(7);
        }
        m->nlast_desc = e->ndesc;
        memcpy(m->last_desc, e->desc, e->ndesc);
    }
    return 0;
}

/* the sequences section's choices before its states */
static int code_seq_choices(zm *m, rcoder *c, echoice *e, size_t nseq)
{
    CAT(7);
    unsigned canon = nseq < 128 ? 1 : nseq < 0x7F00 ? 2 : 3;
    if (!rc_bit(c, &m->f_nsb[0], c->dec ? 0 : e->nseq_bytes == canon)) e->nseq_bytes = 1 + rc_tree(c, m->hs[3], 2, e->nseq_bytes - 1);
    else e->nseq_bytes = canon;
    if (nseq == 0) return 0;
    for (int k = 0; k < 3; ++k) {
        e->modes[k] = rc_tree(c, m->mode[k][m->prev_mode[k]], 2, e->modes[k]);
        m->prev_mode[k] = e->modes[k];
        if (e->modes[k] == 1) { unsigned l, o, ml; (void)l; (void)o; (void)ml; e->ntab[k] = 1; }   /* the symbol: the codes' */
        if (e->modes[k] == 2) {
            int same = rc_bit(c, &m->f_tab_same[k], c->dec ? 0 : (e->ntab[k] == m->nlast_tab[k] && memcmp(e->tab[k], m->last_tab[k], e->ntab[k]) == 0));
            if (same) { e->ntab[k] = m->nlast_tab[k]; memcpy(e->tab[k], m->last_tab[k], e->ntab[k]); }
            else {
                uint32_t t = rc_gamma(c, &m->tab_n, (uint32_t)e->ntab[k]);
                if (t > TAB_MAX || t == 0) return -1;
                e->ntab[k] = t;
                CAT(9);
                code_bytes(c, m, e->tab[k], t);
                CAT(7);
            }
            m->nlast_tab[k] = e->ntab[k];
            memcpy(m->last_tab[k], e->tab[k], e->ntab[k]);
        }
    }
    return 0;
}

/* the states the streams end in: the last sequence's symbol's first state (every libzstd's choice), else its index */
static int code_states(zm *m, rcoder *c, zsw *w, echoice *e, const zsd_seq *s, size_t nseq)
{
    CAT(7);
    unsigned cd[3];
    zsw_codes(&s[nseq - 1], &cd[0], &cd[1], &cd[2]);
    for (int k = 0; k < 3; ++k) {
        uint16_t S[512];
        unsigned n;
        if (zsw_states_of(w, k, cd[k], S, &n)) return -1;
        unsigned ix = 0;
        if (!c->dec) { while (ix < n && S[ix] != e->last[k]) ix++; if (ix == n) return -1; }
        if (!rc_bit(c, &m->f_state[k], ix == 0)) { ix = 1 + rc_gamma(c, &m->state_ix, ix - 1); if (ix >= n) return -1; }
        else ix = 0;
        e->last[k] = S[ix];
    }
    return 0;
}

/* the literals of a block's sequences, from the content */
static size_t gather_lits(const zm *m, size_t p0, size_t bn, const zsd_seq *s, size_t nseq, unsigned char *lits)
{
    size_t p = p0, n = 0;
    for (size_t i = 0; i < nseq; ++i) {
        memcpy(lits + n, m->H + p, s[i].ll);
        n += s[i].ll;
        p += (size_t)s[i].ll + s[i].ml;
    }
    memcpy(lits + n, m->H + p, p0 + bn - p);
    return n + (p0 + bn - p);
}

/* ---- the body ------------------------------------------------------------------------------------------------------- */

static size_t put_v(unsigned char *p, uint64_t v) { size_t n = 0; do { p[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) p[n] |= 0x80; n++; } while (v); return n; }
static int get_v(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned b = p[(*i)++]; *v |= (uint64_t)(b & 0x7f) << s; if (!(b & 0x80)) return 0; }
    return -1;
}

typedef struct bhead { uint64_t nf, nc; const unsigned char *fh; size_t nfh; const unsigned char *code; size_t ncode; } bhead;

static int read_body(const unsigned char *b, size_t n, bhead *h)
{
    size_t i = 0;
    uint64_t nf, nc, nfh;
    if (n < 4 || b[i++] != ZSM_VERSION) return -1;
    if (get_v(b, n, &i, &nf) || get_v(b, n, &i, &nc) || get_v(b, n, &i, &nfh) || nf > ZSM_FRAME_MAX || nc > ZSM_CONTENT_MAX || nfh < 6 ||
        nfh > 18 || nfh > n - i) return -1;
    h->nf = nf; h->nc = nc;
    h->fh = b + i; h->nfh = (size_t)nfh;
    i += (size_t)nfh;
    h->code = b + i; h->ncode = n - i;
    return 0;
}

int zsm_check(const unsigned char *body, size_t nbody, uint64_t *nf, uint64_t *nc)
{
    bhead h;
    if (read_body(body, nbody, &h)) return -1;
    *nf = h.nf; *nc = h.nc;
    return 0;
}

/* ---- the walk both ways ----------------------------------------------------------------------------------------- */

/* a parsed block of the frame (make) */
typedef struct pblock { unsigned type, last; size_t at, n, bsize; zsd_parts bp; zsd_seq *seq; } pblock;

typedef struct walker {
    zm m;
    rcoder c;
    zsw *w;
    fhead fh;
    const unsigned char *content;
    size_t nc;
    zsd_seq *seq;
    unsigned char *lits;
    zsm_stats st;
} walker;

/* Codes the frame's blocks (make: the parsed blocks pb, checked against the frame f; build: out, the frame's bytes after
 * its header). Returns the frame's size, or 0 (why in err). */
static size_t walk_blocks(walker *W, const pblock *pb, size_t npb, const unsigned char *f, unsigned char *out, size_t cap,
                          char *err, size_t errlen)
{
    zm *m = &W->m;
    rcoder *c = &W->c;
    size_t o = W->fh.hn, pos = 0;
    uint64_t bmax = W->fh.window < BLOCK_MAX ? W->fh.window : BLOCK_MAX;
    if (bmax == 0) bmax = 1;
    for (size_t bi = 0;; ++bi) {
        if (!c->dec && bi >= npb) { seterr(err, errlen, "model: blocks run out"); return 0; }
        const pblock *B = c->dec ? NULL : &pb[bi];
        CAT(10);
        unsigned type = rc_tree(c, m->btype[m->last_type < 3 ? m->last_type : 0], 2, B ? B->type : 0);
        if (type > 2) { seterr(err, errlen, "model: a reserved block type"); return 0; }
        m->last_type = type;
        size_t rem = W->nc - pos, pred = rem < bmax ? rem : (size_t)bmax;
        int same = rc_bit(c, &m->bpred[type], B ? B->bsize == pred : 0);
        size_t bs = same ? pred : rc_gamma(c, &m->bsize, B ? (uint32_t)B->bsize : 0);
        if (bs > BLOCK_MAX || bs > rem) { seterr(err, errlen, "model: a block past the content"); return 0; }
        int last = rc_bit(c, &m->blast[rem - bs == 0], B ? (int)B->last : 0);
        size_t start = o;
        if (cap - o < 3 + BLOCK_MAX + 64) { seterr(err, errlen, "model: no room"); return 0; }
        o += 3;
        size_t bodyn = 0;
        if (type == 0) { memcpy(out + o, W->content + pos, bs); bodyn = bs; }
        else if (type == 1) {
            if (bs == 0) { seterr(err, errlen, "model: an empty RLE block"); return 0; }
            for (size_t k = 1; k < bs; ++k) if (W->content[pos + k] != W->content[pos]) { seterr(err, errlen, "model: an RLE block of other bytes"); return 0; }
            out[o] = W->content[pos];
            bodyn = 1;
        } else {
            size_t nseq = B ? B->bp.nseq : 0;
            zsd_seq *S = B ? B->seq : W->seq;
            if (code_seqs(m, c, m->base + pos, bs, S, &nseq, BLOCK_MAX / 3 + 1) != 0) { seterr(err, errlen, "model: block %zu's sequences do not fit the content", bi); return 0; }
            size_t nl = gather_lits(m, m->base + pos, bs, S, nseq, W->lits);
            if (B && nl != B->bp.lit_n) { seterr(err, errlen, "model: block %zu's literals are not its sequences'", bi); return 0; }
            echoice e;
            memset(&e, 0, sizeof e);
            const unsigned char *body = B ? f + B->at + 3 : NULL;
            if (B) {
                e.lit_type = B->bp.lit_type; e.lit_hsize = B->bp.lit_hsize; e.lit_streams = B->bp.lit_streams;
                if (B->bp.desc_n > DESC_MAX) { seterr(err, errlen, "model: a tree description too long"); return 0; }
                e.ndesc = B->bp.desc_n;
                memcpy(e.desc, body + B->bp.desc_at, e.ndesc);
                e.nseq_bytes = B->bp.nseq_bytes;
                for (int k = 0; k < 3; ++k) {
                    e.modes[k] = B->bp.modes[k];
                    if (B->bp.tab_n[k] > TAB_MAX) { seterr(err, errlen, "model: a table too long"); return 0; }
                    e.ntab[k] = B->bp.tab_n[k];
                    memcpy(e.tab[k], body + B->bp.tab_at[k], e.ntab[k]);
                    e.last[k] = B->bp.statez[k];
                }
            }
            if (code_lit_choices(m, c, &e, nl)) { seterr(err, errlen, "model: block %zu's literals choices do not read", bi); return 0; }
            size_t a = zsw_literals(W->w, e.lit_type, e.lit_hsize, e.lit_streams, e.desc, e.ndesc, W->lits, nl, out + o, cap - o);
            if (!a) { seterr(err, errlen, "model: block %zu's literals are not written again", bi); return 0; }
            if (code_seq_choices(m, c, &e, nseq)) { seterr(err, errlen, "model: block %zu's sequences choices do not read", bi); return 0; }
            size_t b = 0;
            if (nseq) {
                const unsigned char *tab[3] = { e.tab[0], e.tab[1], e.tab[2] };
                unsigned cd[3];
                zsw_codes(&S[0], &cd[0], &cd[1], &cd[2]);
                for (int k = 0; k < 3; ++k) if (e.modes[k] == 1) e.tab[k][0] = (unsigned char)cd[k];
                if (zsw_seq_tables(W->w, e.modes, tab, e.ntab, S, nseq) || code_states(m, c, W->w, &e, S, nseq)) {
                    seterr(err, errlen, "model: block %zu's tables do not read", bi); return 0;
                }
                b = zsw_sequences(W->w, e.nseq_bytes, e.modes, tab, e.ntab, S, nseq, e.last, out + o + a, cap - o - a);
            } else {
                const unsigned char *tab[3] = { NULL, NULL, NULL };
                b = zsw_sequences(W->w, e.nseq_bytes, e.modes, tab, e.ntab, S, 0, e.last, out + o + a, cap - o - a);
            }
            if (!b) { seterr(err, errlen, "model: block %zu's sequences are not written again", bi); return 0; }
            bodyn = a + b;
            if (B && (bodyn != B->n || memcmp(out + o, body, bodyn) != 0)) { seterr(err, errlen, "model: block %zu is written otherwise", bi); return 0; }
            W->st.compressed++;
            W->st.sequences += nseq;
            W->st.literals += nl;
        }
        uint32_t bh = (uint32_t)last | (uint32_t)type << 1 | (uint32_t)(type == 1 ? bs : bodyn) << 3;
        out[start] = (unsigned char)bh; out[start + 1] = (unsigned char)(bh >> 8); out[start + 2] = (unsigned char)(bh >> 16);
        o += bodyn;
        pos += bs;
        W->st.blocks++;
        if (last) break;
        if (bi > (1u << 24)) { seterr(err, errlen, "model: too many blocks"); return 0; }
    }
    if (pos != W->nc) { seterr(err, errlen, "model: the blocks are not the content"); return 0; }
    if (W->fh.checksum) {
        uint32_t x = (uint32_t)zsd_xxh64_of(W->content, W->nc, 0), v = 0;
        if (!c->dec) v = (uint32_t)f[o] | (uint32_t)f[o + 1] << 8 | (uint32_t)f[o + 2] << 16 | (uint32_t)f[o + 3] << 24;
        if (!rc_bit(c, m->ck, c->dec ? 0 : v == x)) v = rc_direct(c, v, 32); else v = x;
        if (cap - o < 4) { seterr(err, errlen, "model: no room"); return 0; }
        for (int k = 0; k < 4; ++k) out[o++] = (unsigned char)(v >> (8 * k));
    }
    W->st.seq_predicted = m->predicted;
    return o;
}

static void walker_free(walker *W) { zm_free(&W->m); free(W->w); free(W->c.o); free(W->seq); free(W->lits); }

static int walker_init(walker *W, const fhead *fh, const unsigned char *c, size_t nc, const zsd_dict *dict)
{
    memset(W, 0, sizeof *W);
    W->fh = *fh;
    W->content = c;
    W->nc = nc;
    int r = zm_init(&W->m, dict, c, nc);
    if (r) return r;
    W->w = malloc(sizeof *W->w);
    W->seq = malloc((BLOCK_MAX / 3 + 2) * sizeof *W->seq);
    W->lits = malloc(BLOCK_MAX + 64);
    if (!W->w || !W->seq || !W->lits) return -2;
    if (zsw_init(W->w, dict)) return -1;
    return 0;
}

int zsm_build(const unsigned char *body, size_t nbody, const unsigned char *c, size_t nc, const zsd_dict *dict,
              unsigned char *out, size_t nf, char *err, size_t errlen)
{
    bhead h;
    fhead fh;
    if (read_body(body, nbody, &h) || h.nf != nf || h.nc != nc || parse_head(h.fh, h.nfh, &fh) || fh.hn != h.nfh ||
        (fh.has_size && fh.fcs != nc)) { seterr(err, errlen, "model: the body does not read"); return -1; }
    walker W;
    int r = walker_init(&W, &fh, c, nc, dict);
    if (r) { walker_free(&W); seterr(err, errlen, r == -2 ? "model: out of memory" : "model: the dictionary does not read"); return -1; }
    rc_dec_init(&W.c, h.code, h.ncode);
    size_t cap = nf + 3 + BLOCK_MAX + 64;
    unsigned char *o = malloc(cap);
    if (!o) { walker_free(&W); seterr(err, errlen, "model: out of memory"); return -1; }
    memcpy(o, h.fh, h.nfh);
    size_t got = walk_blocks(&W, NULL, 0, NULL, o, cap, err, errlen);
    int rc = -1;
    if (got == nf) { memcpy(out, o, nf); rc = 0; }
    else if (got) seterr(err, errlen, "model: the frame is not its size");
    free(o);
    walker_free(&W);
    return rc;
}

int zsm_make(const unsigned char *f, size_t nf, const unsigned char *c, size_t nc, const zsd_dict *dict,
             unsigned char **body, size_t *nbody, zsm_stats *st, char *err, size_t errlen)
{
    *body = NULL;
    *nbody = 0;
    if (nf > ZSM_FRAME_MAX || nc > ZSM_CONTENT_MAX) { seterr(err, errlen, "model: a frame too large"); return 0; }
    fhead fh;
    if (parse_head(f, nf, &fh) || (fh.has_size && fh.fcs != nc)) { seterr(err, errlen, "model: not a zstd frame"); return 0; }
    pblock *pb = NULL;
    size_t npb = 0, pcap = 0;
    zsd_ent *E = malloc(sizeof *E);
    zsd_seq *seqbuf = malloc((BLOCK_MAX / 3 + 2) * sizeof *seqbuf);
    unsigned char *lits = malloc(BLOCK_MAX + 64);
    int rc = 0;
    walker W;
    memset(&W, 0, sizeof W);
    if (!E || !seqbuf || !lits) { rc = -1; goto done; }
    memset(E, 0, sizeof *E);
    E->rep[0] = 1; E->rep[1] = 4; E->rep[2] = 8;
    if (dict && dict->has_tables) *E = dict->ent;
    {
        size_t at = fh.hn, pos = 0;
        for (;;) {
            if (nf - at < 3) { seterr(err, errlen, "model: the frame ends early"); goto done; }
            uint32_t bh = f[at] | (uint32_t)f[at + 1] << 8 | (uint32_t)f[at + 2] << 16;
            pblock B;
            memset(&B, 0, sizeof B);
            B.last = bh & 1; B.type = (bh >> 1) & 3; B.at = at;
            size_t sz = bh >> 3;
            if (B.type == 3 || sz > BLOCK_MAX) { seterr(err, errlen, "model: a reserved block"); goto done; }
            B.n = B.type == 1 ? 1 : sz;
            if (nf - at - 3 < B.n) { seterr(err, errlen, "model: a block past the frame"); goto done; }
            if (B.type == 2) {
                if (zsd_block_parts(E, f + at + 3, B.n, &B.bp, lits, seqbuf, BLOCK_MAX / 3 + 1, err, errlen)) goto done;
                size_t sum = B.bp.lit_n;
                for (size_t i = 0; i < B.bp.nseq; ++i) sum += seqbuf[i].ml;
                B.bsize = sum;
                B.seq = malloc((B.bp.nseq ? B.bp.nseq : 1) * sizeof *B.seq);
                if (!B.seq) { rc = -1; goto done; }
                memcpy(B.seq, seqbuf, B.bp.nseq * sizeof *B.seq);
            } else B.bsize = sz;
            if (B.bsize > BLOCK_MAX || B.bsize > nc - pos) { free(B.seq); seterr(err, errlen, "model: a block past the content"); goto done; }
            if (npb == pcap) {
                size_t cp = pcap ? pcap * 2 : 16;
                pblock *q = realloc(pb, cp * sizeof *q);
                if (!q) { free(B.seq); rc = -1; goto done; }
                pb = q; pcap = cp;
            }
            pb[npb++] = B;
            pos += B.bsize;
            at += 3 + B.n;
            if (B.last) break;
        }
        if (pos != nc) { seterr(err, errlen, "model: the blocks are not the content"); goto done; }
        if (fh.checksum) at += 4;
        if (at != nf) { seterr(err, errlen, "model: bytes after the frame"); goto done; }
    }
    unsigned char *tmp = malloc(nf + 3 + BLOCK_MAX + 64), *bout = NULL;
    size_t blen = 0;
    if (!tmp) { rc = -1; goto done; }
    {
        int r = walker_init(&W, &fh, c, nc, dict);
        if (r) { free(tmp); rc = r == -2 ? -1 : 0; seterr(err, errlen, "model: the dictionary does not read"); goto done; }
        rc_enc_init(&W.c);
        memcpy(tmp, f, fh.hn);
        size_t got = walk_blocks(&W, pb, npb, f, tmp, nf + 3 + BLOCK_MAX + 64, err, errlen);
        if (got == nf && !W.c.oom) {
            rc_enc_flush(&W.c);
            bout = malloc(W.c.on ? W.c.on : 1);
            if (bout) { memcpy(bout, W.c.o, W.c.on); blen = W.c.on; }
        }
        int oom = W.c.oom || (got == nf && !bout);
        free(tmp);
        if (oom) { rc = -1; goto done; }
    }
    if (!bout) goto done;
    {
        size_t cap = 1 + 10 * 3 + fh.hn + blen;
        unsigned char *b = malloc(cap);
        if (!b) { free(bout); rc = -1; goto done; }
        size_t n = 0;
        b[n++] = ZSM_VERSION;
        n += put_v(b + n, nf);
        n += put_v(b + n, nc);
        n += put_v(b + n, fh.hn);
        memcpy(b + n, f, fh.hn);
        n += fh.hn;
        memcpy(b + n, bout, blen);
        n += blen;
        free(bout);
        /* checked: the frame made again from the body alone */
        unsigned char *again = malloc(nf);
        char why[200];
        int ok = again && zsm_build(b, n, c, nc, dict, again, nf, why, sizeof why) == 0 && memcmp(again, f, nf) == 0;
        free(again);
        if (!ok) { free(b); seterr(err, errlen, "model: the body does not make the frame again"); goto done; }
        *body = b;
        *nbody = n;
        if (st) *st = W.st;
        rc = 1;
    }
done:
    walker_free(&W);
    for (size_t i = 0; i < npb; ++i) free(pb[i].seq);
    free(pb);
    free(seqbuf);
    free(lits);
    free(E);
    return rc;
}
