/* pd64.h - small writers for the tests of d64.c, nlz.c and NEOLITE 2 (test_d64.c, test_neolite.c): Deflate64 streams
 * (stored, fixed and dynamic blocks, chosen tokens) and NeoLite 2 LZ blocks (chosen opcodes), written here from the
 * formats, independently of the modules. */
#ifndef PD64_H
#define PD64_H

#include "psimple.h"

/* ---- bits, least significant first ---------------------------------------------------------------------------------- */

typedef struct pbw { ptest_buf *b; uint32_t acc; int n; } pbw;
static inline void pbw_put(pbw *w, uint32_t v, int n) { for (int i = 0; i < n; ++i) { w->acc |= ((v >> i) & 1u) << w->n; if (++w->n == 8) { b_u8(w->b, w->acc); w->acc = 0; w->n = 0; } } }
static inline void pbw_code(pbw *w, uint32_t code, int len) { for (int i = len - 1; i >= 0; --i) pbw_put(w, (code >> i) & 1u, 1); }
/* pads to the byte with the bits of pad (low first) */
static inline void pbw_align(pbw *w, uint32_t pad) { int k = 0; while (w->n) pbw_put(w, (pad >> k++) & 1u, 1); }

/* ---- Deflate64 ------------------------------------------------------------------------------------------------------ */

static const int P_LB[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3 };
static const int P_LE[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16 };
static const int P_DB[32] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073,
                              4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153 };
static const int P_DE[32] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14 };

typedef struct pcodes { int len[288]; uint32_t code[288]; } pcodes;
static inline void pcanon(pcodes *c, const int *len, int n)
{
    int count[16] = { 0 }, next[16] = { 0 };
    for (int i = 0; i < n; ++i) { c->len[i] = len[i]; count[len[i]]++; }
    count[0] = 0;
    int code = 0;
    for (int b = 1; b < 16; ++b) { code = (code + count[b - 1]) << 1; next[b] = code; }
    for (int i = 0; i < n; ++i) if (len[i]) c->code[i] = (uint32_t)next[len[i]]++;
}

/* a token: lit >= 0 a literal; else a match of len at dist */
typedef struct ptok { int lit, len, dist; } ptok;

static inline void p_tokens(pbw *w, const pcodes *L, const pcodes *D, const ptok *t, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (t[i].lit >= 0) { pbw_code(w, L->code[t[i].lit], L->len[t[i].lit]); continue; }
        int lc = 28;   /* (285: 3 plus 16 bits, for any length; a token with lit == -2 takes it even when another code fits) */
        if (t[i].lit != -2 && t[i].len <= 258) for (lc = 0; lc < 27 && !(t[i].len >= P_LB[lc] && t[i].len < P_LB[lc] + (1 << P_LE[lc])); ++lc) {}
        pbw_code(w, L->code[257 + lc], L->len[257 + lc]);
        pbw_put(w, (uint32_t)(t[i].len - P_LB[lc]), P_LE[lc]);
        int dc = 0;
        while (dc < 31 && t[i].dist >= P_DB[dc + 1]) dc++;
        pbw_code(w, D->code[dc], D->len[dc]);
        pbw_put(w, (uint32_t)(t[i].dist - P_DB[dc]), P_DE[dc]);
    }
    pbw_code(w, L->code[256], L->len[256]);
}
static inline void p_fixed(pcodes *L, pcodes *D)
{
    int l[288], d[32];
    for (int i = 0; i < 288; ++i) l[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
    for (int i = 0; i < 32; ++i) d[i] = 5;
    pcanon(L, l, 288); pcanon(D, d, 32);
}
/* a dynamic block's header for lengths ll (nl of them) and dl (nd): code lengths sent with 16/17/18 runs where they fit */
static inline void p_dynamic_header(pbw *w, const int *ll, int nl, const int *dl, int nd)
{
    int all[320], na = 0, sym[400], ext[400], ns = 0;
    for (int i = 0; i < nl; ++i) all[na++] = ll[i];
    for (int i = 0; i < nd; ++i) all[na++] = dl[i];
    for (int i = 0; i < na;) {
        int r = 1;
        while (i + r < na && all[i + r] == all[i] && r < 138) r++;
        if (all[i] == 0 && r >= 11) { sym[ns] = 18; ext[ns++] = r - 11; i += r; }
        else if (all[i] == 0 && r >= 3) { sym[ns] = 17; ext[ns++] = (r > 10 ? 10 : r) - 3; i += r > 10 ? 10 : r; }
        else if (i > 0 && all[i] == all[i - 1] && r >= 3) { int k = r > 6 ? 6 : r; sym[ns] = 16; ext[ns++] = k - 3; i += k; }
        else { sym[ns] = all[i]; ext[ns++] = 0; i++; }
    }
    int cl[19] = { 0 };
    for (int i = 0; i < 19; ++i) cl[i] = i < 13 ? 4 : 5;   /* (13 of 4 bits and 6 of 5: a complete code) */
    static const int order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    pcodes C; pcanon(&C, cl, 19);
    pbw_put(w, (uint32_t)(nl - 257), 5); pbw_put(w, (uint32_t)(nd - 1), 5); pbw_put(w, 19 - 4, 4);
    for (int i = 0; i < 19; ++i) pbw_put(w, (uint32_t)cl[order[i]], 3);
    for (int i = 0; i < ns; ++i) {
        pbw_code(w, C.code[sym[i]], C.len[sym[i]]);
        if (sym[i] == 16) pbw_put(w, (uint32_t)ext[i], 2);
        if (sym[i] == 17) pbw_put(w, (uint32_t)ext[i], 3);
        if (sym[i] == 18) pbw_put(w, (uint32_t)ext[i], 7);
    }
}

/* ---- NeoLite 2's block LZ ----------------------------------------------------------------------------------------- */

/* The block's input as the decoder reads it: three streams interleaved, a 32-bit word reserved where the decoder would
 * load it. */
typedef struct pnlz { ptest_buf *b; size_t nibw; int nn; size_t bitw; int nb; size_t outpos; uint16_t hist[40000]; size_t nh; } pnlz;
static inline void pn_word(ptest_buf *b, size_t *at) { *at = b->n; b_u32(b, 0); }
static inline void pn_nib(pnlz *z, unsigned v)
{
    if (z->nn == 0 || z->nn == 8) { pn_word(z->b, &z->nibw); z->nn = 0; }
    uint32_t w = (uint32_t)z->b->p[z->nibw] | (uint32_t)z->b->p[z->nibw + 1] << 8 | (uint32_t)z->b->p[z->nibw + 2] << 16 | (uint32_t)z->b->p[z->nibw + 3] << 24;
    w |= (uint32_t)(v & 15) << (4 * z->nn++);
    p32(z->b->p + z->nibw, w);
}
static inline void pn_bit(pnlz *z, unsigned v)
{
    if (z->nb == 0 || z->nb == 32) { pn_word(z->b, &z->bitw); z->nb = 0; }
    if (v) z->b->p[z->bitw + (size_t)z->nb / 8] |= (unsigned char)(1u << (z->nb % 8));
    z->nb++;
}
static inline void pn_byte(pnlz *z, unsigned v) { b_u8(z->b, v & 255); }
static inline void pn_lits(pnlz *z, const unsigned char *d, unsigned n) { for (unsigned k = 0; k < n; ++k) { z->hist[z->nh++] = (uint16_t)z->outpos++; pn_byte(z, d[k]); } }
/* the history index of the token that began at output position p (the latest such) */
static inline unsigned pn_idx(const pnlz *z, size_t p) { for (size_t k = z->nh; k-- > 0;) if (z->hist[k] == p) return (unsigned)(z->nh - 1 - k); return 0xffff; }
static inline void pn_index(pnlz *z, unsigned idx, int wide)   /* after the opcode's own fields: (hi nibble(s)) then the byte */
{
    if (wide) { unsigned h = idx >> 8; if (h >= 1 && h <= 15) pn_nib(z, h); else { pn_nib(z, 0); pn_nib(z, h & 15); } }
    pn_byte(z, idx & 255);
}
static inline void pn_match_done(pnlz *z, unsigned n) { z->hist[z->nh++] = (uint16_t)z->outpos; z->outpos += n; }
static inline void pn_end(pnlz *z) { pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 1); pn_byte(z, 255); }

#endif /* PD64_H */
