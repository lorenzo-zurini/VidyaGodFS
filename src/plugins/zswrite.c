/* zswrite.c - a zstd block written from its parts (zswrite.h). */
#include "zswrite.h"

#include <string.h>

static unsigned hibit(uint32_t v) { unsigned n = 0; while (v >>= 1) n++; return n; }

/* ---- a backward bitstream, written: fields appended lowest bit first, the decoder reads the last one first ---------- */

typedef struct bw { unsigned char *p; size_t cap, n; uint64_t acc; unsigned nacc; int over; } bw;
static void bw_init(bw *b, unsigned char *p, size_t cap) { b->p = p; b->cap = cap; b->n = 0; b->acc = 0; b->nacc = 0; b->over = 0; }
static inline void bw_put(bw *b, uint32_t v, unsigned k)
{
    if (k == 0) return;
    b->acc |= (uint64_t)(v & ((k == 32 ? 0u : (1u << k)) - 1u)) << b->nacc;
    b->nacc += k;
    while (b->nacc >= 8) {
        if (b->n == b->cap) { b->over = 1; b->nacc -= 8; b->acc >>= 8; continue; }
        b->p[b->n++] = (unsigned char)b->acc;
        b->acc >>= 8;
        b->nacc -= 8;
    }
}
/* the closing 1 bit and the zeros to the byte: the stream's size, 0 when it did not fit */
static size_t bw_close(bw *b)
{
    bw_put(b, 1, 1);
    if (b->nacc) { if (b->n == b->cap) b->over = 1; else b->p[b->n++] = (unsigned char)b->acc; }
    return b->over ? 0 : b->n;
}

/* ---- tables ---------------------------------------------------------------------------------------------------------- */

static int fse_enc(zsw_fse *t, const short *norm, unsigned max, unsigned log)
{
    if (zsd_fse_build(&t->d, norm, max, log)) return -1;
    t->nsym = max + 1;
    unsigned size = 1u << log;
    for (unsigned u = 0; u < size; ++u) {
        unsigned s = t->d.sym[u], lo = t->d.base[u], k = 1u << t->d.nb[u];
        if (s > 52 || lo + k > size) return -1;
        for (unsigned x = lo; x < lo + k; ++x) t->owner[s][x] = (uint16_t)u;
    }
    return 0;
}

static int fse_enc_rle(zsw_fse *t, unsigned sym)
{
    if (sym > 52) return -1;
    t->d.sym[0] = (uint16_t)sym; t->d.nb[0] = 0; t->d.base[0] = 0; t->d.log = 0; t->d.ok = 1;
    t->nsym = sym + 1;
    t->owner[sym][0] = 0;
    return 0;
}

static void huf_codes(zsw *w)
{
    unsigned at = 0, mb = w->huf.maxbits;
    memset(w->len, 0, sizeof w->len);
    for (unsigned wt = 1; wt <= mb; ++wt)
        for (unsigned s = 0; s < w->huf.nsym; ++s)
            if (w->huf.w[s] == wt) {
                w->code[s] = (uint16_t)(at >> (wt - 1));
                w->len[s] = (uint8_t)(mb + 1 - wt);
                at += 1u << (wt - 1);
            }
}

int zsw_init(zsw *w, const zsd_dict *dict)
{
    memset(w, 0, sizeof *w);
    if (!dict || !dict->has_tables) return 0;
    w->huf = dict->ent.huf;
    if (w->huf.ok) huf_codes(w);
    for (int k = 0; k < 3; ++k) if (fse_enc(&w->t[k], dict->norm[k], dict->nmax[k], dict->nlog[k])) return -1;
    return 0;
}

/* ---- literals ---------------------------------------------------------------------------------------------------- */

static size_t huf_stream(const zsw *w, const unsigned char *s, size_t n, unsigned char *out, size_t cap)
{
    bw b;
    bw_init(&b, out, cap);
    for (size_t i = n; i-- > 0;) {
        if (!w->len[s[i]]) return 0;
        bw_put(&b, w->code[s[i]], w->len[s[i]]);
    }
    return bw_close(&b);
}

size_t zsw_literals(zsw *w, unsigned type, unsigned hsize, unsigned streams, const unsigned char *desc, size_t ndesc,
                    const unsigned char *lits, size_t n, unsigned char *out, size_t cap)
{
    if (type <= 1) {
        size_t body = type == 0 ? n : 1;
        if (hsize < 1 || hsize > 3 || cap < hsize + body || (type == 1 && n == 0)) return 0;
        if ((hsize == 1 && n > 31) || (hsize == 2 && n > 4095) || n > 0xFFFFF) return 0;
        uint32_t v = hsize == 1 ? (uint32_t)(type | n << 3) : hsize == 2 ? (uint32_t)(type | 1u << 2 | n << 4) : (uint32_t)(type | 3u << 2 | n << 4);
        for (unsigned i = 0; i < hsize; ++i) out[i] = (unsigned char)(v >> (8 * i));
        if (type == 0) memcpy(out + hsize, lits, n);
        else { for (size_t i = 1; i < n; ++i) if (lits[i] != lits[0]) return 0; out[hsize] = lits[0]; }
        return hsize + body;
    }
    if (type > 3 || hsize < 3 || hsize > 5 || (hsize > 3 && streams != 4) || (streams != 1 && streams != 4) || n == 0) return 0;
    size_t at = hsize;
    if (type == 2) {
        zsd_huf h;
        if (ndesc == 0 || zsd_read_huf(&h, desc, ndesc) != ndesc || cap < at + ndesc) return 0;
        w->huf = h;
        huf_codes(w);
        memcpy(out + at, desc, ndesc);
        at += ndesc;
    } else if (!w->huf.ok) return 0;
    if (streams == 1) {
        size_t k = huf_stream(w, lits, n, out + at, cap - at);
        if (!k) return 0;
        at += k;
    } else {
        size_t seg = (n + 3) / 4;
        if (n < 3 * seg || cap < at + 6) return 0;
        size_t base = at + 6, sz[4];
        at = base;
        for (int k = 0; k < 4; ++k) {
            size_t m = k < 3 ? seg : n - 3 * seg;
            sz[k] = m ? huf_stream(w, lits + k * seg, m, out + at, cap - at) : 0;
            if (m && !sz[k]) return 0;
            if (!m) return 0;
            at += sz[k];
        }
        if (sz[0] > 65535 || sz[1] > 65535 || sz[2] > 65535) return 0;
        unsigned char *j = out + base - 6;
        for (int k = 0; k < 3; ++k) { j[2 * k] = (unsigned char)sz[k]; j[2 * k + 1] = (unsigned char)(sz[k] >> 8); }
    }
    size_t csize = at - hsize;
    uint32_t st = streams == 1 ? 0 : (hsize == 3 ? 1 : hsize == 4 ? 2 : 3);
    if (hsize == 3) {
        if (n > 1023 || csize > 1023) return 0;
        uint32_t v = type | st << 2 | (uint32_t)n << 4 | (uint32_t)csize << 14;
        out[0] = (unsigned char)v; out[1] = (unsigned char)(v >> 8); out[2] = (unsigned char)(v >> 16);
    } else if (hsize == 4) {
        if (n > 16383 || csize > 16383) return 0;
        uint32_t v = type | st << 2 | (uint32_t)n << 4 | (uint32_t)csize << 18;
        for (int i = 0; i < 4; ++i) out[i] = (unsigned char)(v >> (8 * i));
    } else {
        if (n > 262143 || csize > 262143) return 0;
        uint32_t v = type | st << 2 | (uint32_t)n << 4 | (uint32_t)csize << 22;
        for (int i = 0; i < 4; ++i) out[i] = (unsigned char)(v >> (8 * i));
        out[4] = (unsigned char)(csize >> 10);
    }
    return at;
}

/* ---- sequences --------------------------------------------------------------------------------------------------- */

void zsw_codes(const zsd_seq *s, unsigned *ll, unsigned *of, unsigned *ml)
{
    const uint32_t *lb, *mb;
    const uint8_t *lx, *mx;
    zsd_code_tables(&lb, &lx, &mb, &mx);
    unsigned c = 0;
    if (s->ll < 16) c = s->ll; else { c = 35; while (lb[c] > s->ll) c--; }
    *ll = c;
    c = 52;
    if (s->ml < 35) c = s->ml - 3; else while (mb[c] > s->ml) c--;
    *ml = c;
    *of = hibit(s->ov);
}

int zsw_seq_tables(zsw *w, const unsigned modes[3], const unsigned char *const tab[3], const size_t ntab[3], const zsd_seq *s, size_t nseq)
{
    static const unsigned MAXLOG[3] = { 9, 8, 9 }, MAXSYM[3] = { 35, 31, 52 };
    for (int k = 0; k < 3; ++k) {
        switch (modes[k]) {
        case 0: { unsigned max, log; const short *d = zsd_default_norm(k, &max, &log); if (fse_enc(&w->t[k], d, max, log)) return -1; break; }
        case 1: {
            if (ntab[k] != 1 || nseq == 0) return -1;
            unsigned l, o, m;
            zsw_codes(&s[0], &l, &o, &m);
            unsigned c = k == 0 ? l : k == 1 ? o : m;
            if (tab[k][0] != c || fse_enc_rle(&w->t[k], c)) return -1;
            break; }
        case 2: {
            short norm[64];
            unsigned max, log;
            if (zsd_read_ncount(tab[k], ntab[k], norm, &max, &log, MAXLOG[k], MAXSYM[k]) != ntab[k] || fse_enc(&w->t[k], norm, max, log)) return -1;
            break; }
        default:
            if (!w->t[k].d.ok) return -1;
        }
    }
    return 0;
}

int zsw_states_of(const zsw *w, int k, unsigned sym, uint16_t *out, unsigned *n)
{
    const zsd_fse *d = &w->t[k].d;
    *n = 0;
    if (!d->ok) return -1;
    for (unsigned u = 0; u < (1u << d->log); ++u) if (d->sym[u] == sym) out[(*n)++] = (uint16_t)u;
    return *n ? 0 : -1;
}

size_t zsw_sequences(zsw *w, unsigned nseq_bytes, const unsigned modes[3], const unsigned char *const tab[3], const size_t ntab[3],
                     const zsd_seq *s, size_t nseq, const uint32_t last[3], unsigned char *out, size_t cap)
{
    size_t at = 0;
    if (cap < 4) return 0;
    if (nseq_bytes == 1) { if (nseq >= 128) return 0; out[at++] = (unsigned char)nseq; }
    else if (nseq_bytes == 2) { if (nseq < 128 || nseq >= 0x7F00) return 0; out[at++] = (unsigned char)((nseq >> 8) + 128); out[at++] = (unsigned char)nseq; }
    else if (nseq_bytes == 3) { if (nseq < 0x7F00 || nseq > 0x7F00 + 0xFFFF) return 0; out[at++] = 0xFF; out[at++] = (unsigned char)(nseq - 0x7F00); out[at++] = (unsigned char)((nseq - 0x7F00) >> 8); }
    else return 0;
    if (nseq == 0) return at;
    if (zsw_seq_tables(w, modes, tab, ntab, s, nseq)) return 0;
    out[at++] = (unsigned char)(modes[0] << 6 | modes[1] << 4 | modes[2] << 2);
    for (int k = 0; k < 3; ++k)
        if (modes[k] == 1 || modes[k] == 2) {
            if (cap - at < ntab[k]) return 0;
            memcpy(out + at, tab[k], ntab[k]);
            at += ntab[k];
        }
    const uint32_t *lb, *mb;
    const uint8_t *lx, *mx;
    zsd_code_tables(&lb, &lx, &mb, &mx);
    bw b;
    bw_init(&b, out + at, cap - at);
    const zsw_fse *T[3] = { &w->t[0], &w->t[1], &w->t[2] };
    uint32_t st[3];
    for (size_t i = nseq; i-- > 0;) {
        unsigned c[3];
        zsw_codes(&s[i], &c[0], &c[1], &c[2]);
        if (c[0] >= T[0]->nsym || c[1] >= T[1]->nsym || c[2] >= T[2]->nsym || c[1] > 31) return 0;
        if (i == nseq - 1) {
            for (int k = 0; k < 3; ++k) {
                if (last[k] >= (1u << T[k]->d.log) || T[k]->d.sym[last[k]] != c[k]) return 0;
                st[k] = last[k];
            }
        } else {
            /* the states of sequence i lead to those of i + 1: the bits the decoder reads in going there (it reads
             * LL, ML, OF: written OF, ML, LL) */
            static const int ORDER[3] = { 1, 2, 0 };
            for (int q = 0; q < 3; ++q) {
                int k = ORDER[q];
                uint32_t nxt = st[k];
                unsigned u = T[k]->owner[c[k]][nxt];
                if (T[k]->d.sym[u] != c[k] || nxt < T[k]->d.base[u] || nxt - T[k]->d.base[u] >= (1u << T[k]->d.nb[u])) return 0;
                bw_put(&b, nxt - T[k]->d.base[u], T[k]->d.nb[u]);
                st[k] = u;
            }
        }
        /* its extra bits (read OF, ML, LL: written LL, ML, OF) */
        bw_put(&b, s[i].ll - lb[c[0]], lx[c[0]]);
        bw_put(&b, s[i].ml - mb[c[2]], mx[c[2]]);
        bw_put(&b, s[i].ov - (1u << c[1]), c[1]);
    }
    /* the first states (read LL, OF, ML: written ML, OF, LL) */
    bw_put(&b, st[2], T[2]->d.log);
    bw_put(&b, st[1], T[1]->d.log);
    bw_put(&b, st[0], T[0]->d.log);
    size_t k = bw_close(&b);
    return k ? at + k : 0;
}
