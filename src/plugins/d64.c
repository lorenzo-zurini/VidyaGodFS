/* d64.c - Deflate64 streams as decoded bytes plus a token record, and back (d64.h).
 *
 * The decoder follows the way of Mark Adler's puff.c (zlib's contrib/puff: canonical codes decoded a bit at a time from
 * per-length counts; puff.c is under the zlib licence, Copyright (C) 2002-2013 Mark Adler): written again here for
 * Deflate64's tables and so that every bit it reads can be copied to a record or, in the encoder, come from one. One
 * routine runs both ways: in DECODE mode it reads the stream and writes the decoded bytes and the record; in ENCODE mode
 * it reads the record and the decoded bytes and writes the stream. What differs is only where a bit comes from and where
 * it goes (see `bit`, `lit_code`).
 */
#include "d64.h"

#include <string.h>

#define MAXBITS 15
#define MAXLCODES 286
#define MAXDCODES 32
#define FIXLCODES 288

typedef struct huff { short count[MAXBITS + 1]; short symbol[FIXLCODES]; short code_of[FIXLCODES]; unsigned char len_of[FIXLCODES]; } huff;

typedef struct bits {
    const uint8_t *p; size_t n, pos; int bit;    /* reading: pos bytes, bit within */
    uint8_t *w; size_t cap, wn; int wbit;        /* writing */
    int over;
} bits;

typedef struct st {
    int enc;
    bits in;          /* DECODE: the stream; ENCODE: the record */
    bits out;         /* DECODE: the record; ENCODE: the stream */
    int rec;          /* DECODE: write a record */
    uint8_t *dec; size_t decn, deccap;   /* DECODE: written; ENCODE: read (decn its size, deccap the position) */
} st;

static int rbit(bits *b)
{
    if (b->pos >= b->n) { b->over = 1; return 0; }
    int v = (b->p[b->pos] >> b->bit) & 1;
    if (++b->bit == 8) { b->bit = 0; b->pos++; }
    return v;
}
static void wbit(bits *b, int v)
{
    if (!b->w) return;
    if (b->wn >= b->cap) { b->over = 1; return; }
    if (b->wbit == 0) b->w[b->wn] = 0;
    if (v) b->w[b->wn] |= (uint8_t)(1u << b->wbit);
    if (++b->wbit == 8) { b->wbit = 0; b->wn++; }
}
/* a bit that is in both the stream and the record (read from one, written to the other) */
static int bit(st *s) { int v = rbit(&s->in); if (s->rec) wbit(&s->out, v); return v; }
static unsigned bitsn(st *s, int n) { unsigned v = 0; for (int i = 0; i < n; ++i) v |= (unsigned)bit(s) << i; return v; }
/* a bit only of the stream (DECODE: read and not recorded; ENCODE: written) */
static int sbit_dec(st *s) { return rbit(&s->in); }

static int construct(huff *h, const unsigned char *length, int n)
{
    memset(h->count, 0, sizeof h->count);
    for (int s = 0; s < n; s++) h->count[length[s]]++;
    if (h->count[0] == n) return 0;   /* (no codes: complete enough for an empty distance table) */
    int left = 1;
    for (int len = 1; len <= MAXBITS; len++) { left <<= 1; left -= h->count[len]; if (left < 0) return -1; }
    short offs[MAXBITS + 1];
    offs[1] = 0;
    for (int len = 1; len < MAXBITS; len++) offs[len + 1] = offs[len] + h->count[len];
    for (int s = 0; s < n; s++) if (length[s] != 0) h->symbol[offs[length[s]]++] = (short)s;
    /* the canonical code of each symbol (for the encoder's literals) */
    int code = 0, idx = 0;
    for (int s = 0; s < FIXLCODES; s++) h->len_of[s] = 0;
    for (int len = 1; len <= MAXBITS; len++) {
        for (int k = 0; k < h->count[len]; k++) { int sy = h->symbol[idx++]; h->code_of[sy] = (short)code; h->len_of[sy] = (unsigned char)len; code++; }
        code <<= 1;
    }
    return left;
}

/* a symbol whose bits are in both (DECODE: read from the stream; ENCODE: read from the record), copied across */
static int decode_sym(st *s, const huff *h)
{
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= MAXBITS; len++) {
        code |= bit(s);
        int count = h->count[len];
        if (code - count < first) return h->symbol[index + (code - first)];
        index += count; first += count; first <<= 1; code <<= 1;
        if (s->in.over) return -1;
    }
    return -1;
}

/* a literal: DECODE: its code read from the stream (not recorded), the value out; ENCODE: the code of the next decoded
 * byte written to the stream */
static int lit_dec(st *s, const huff *h, int *sym)
{
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= MAXBITS; len++) {
        code |= sbit_dec(s);
        int count = h->count[len];
        if (code - count < first) { *sym = h->symbol[index + (code - first)]; return 0; }
        index += count; first += count; first <<= 1; code <<= 1;
        if (s->in.over) return -1;
    }
    return -1;
}

static const short LBASE[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3 };
static const short LEXT[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16 };
static const unsigned DBASE[32] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073,
                                    4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153 };
static const short DEXT[32] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14 };

static int put_byte(st *s, uint8_t v)
{
    if (s->enc) return 0;
    if (s->decn >= s->deccap) return -1;
    s->dec[s->decn++] = v;
    return 0;
}

/* the codes of a coded block */
static int codes(st *s, const huff *lc, const huff *dc)
{
    for (;;) {
        int sym;
        if (!s->enc) {
            /* a literal is told apart only by decoding it: peek by decoding from the stream */
            size_t pos = s->in.pos; int bt = s->in.bit;
            if (lit_dec(s, lc, &sym)) return -1;
            if (sym < 256) {
                if (s->rec) wbit(&s->out, 0);
                if (put_byte(s, (uint8_t)sym)) return -1;
                continue;
            }
            s->in.pos = pos; s->in.bit = bt;   /* read it again, this time copied to the record */
            if (s->rec) wbit(&s->out, 1);
            sym = decode_sym(s, lc);
        } else {
            int f = rbit(&s->in);
            if (s->in.over) return -1;
            if (!f) {
                if (s->deccap >= s->decn) return -1;
                int v = s->dec[s->deccap++];
                if (!lc->len_of[v]) return -1;
                for (int k = lc->len_of[v] - 1; k >= 0; --k) wbit(&s->out, (lc->code_of[v] >> k) & 1);
                continue;
            }
            sym = decode_sym(s, lc);
        }
        if (sym < 0 || sym > 285) return -1;
        if (sym == 256) return 0;
        sym -= 257;
        unsigned len = (unsigned)LBASE[sym] + bitsn(s, LEXT[sym]);
        int ds = decode_sym(s, dc);
        if (ds < 0 || ds >= MAXDCODES) return -1;
        unsigned dist = DBASE[ds] + bitsn(s, DEXT[ds]);
        if (s->in.over) return -1;
        if (!s->enc) {
            if (dist > s->decn) return -1;
            for (unsigned k = 0; k < len; ++k) if (put_byte(s, s->dec[s->decn - dist])) return -1;
        } else {
            if (dist > s->deccap || len > s->decn - s->deccap) return -1;
            s->deccap += len;
        }
    }
}

static int fixed(huff *lc, huff *dc)
{
    unsigned char l[FIXLCODES];
    int k = 0;
    for (; k < 144; k++) l[k] = 8;
    for (; k < 256; k++) l[k] = 9;
    for (; k < 280; k++) l[k] = 7;
    for (; k < FIXLCODES; k++) l[k] = 8;
    construct(lc, l, FIXLCODES);
    for (k = 0; k < MAXDCODES; k++) l[k] = 5;
    construct(dc, l, MAXDCODES);
    return 0;
}

static int dynamic(st *s, huff *lc, huff *dc)
{
    static const short order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    unsigned char lengths[MAXLCODES + MAXDCODES];
    int nlen = (int)bitsn(s, 5) + 257, ndist = (int)bitsn(s, 5) + 1, ncode = (int)bitsn(s, 4) + 4;
    if (nlen > MAXLCODES || ndist > MAXDCODES) return -1;
    int idx;
    for (idx = 0; idx < ncode; idx++) lengths[order[idx]] = (unsigned char)bitsn(s, 3);
    for (; idx < 19; idx++) lengths[order[idx]] = 0;
    huff *cl = lc;   /* (the code length code, built in the literal table's place first) */
    if (construct(cl, lengths, 19) != 0) return -1;
    idx = 0;
    while (idx < nlen + ndist) {
        int sym = decode_sym(s, cl);
        if (sym < 0) return -1;
        if (sym < 16) lengths[idx++] = (unsigned char)sym;
        else {
            int len = 0, rep;
            if (sym == 16) { if (idx == 0) return -1; len = lengths[idx - 1]; rep = 3 + (int)bitsn(s, 2); }
            else if (sym == 17) rep = 3 + (int)bitsn(s, 3);
            else rep = 11 + (int)bitsn(s, 7);
            if (idx + rep > nlen + ndist) return -1;
            while (rep--) lengths[idx++] = (unsigned char)len;
        }
        if (s->in.over) return -1;
    }
    if (lengths[256] == 0) return -1;
    int err = construct(lc, lengths, nlen);
    if (err < 0 || (err > 0 && nlen - lc->count[0] != 1)) return -1;
    err = construct(dc, lengths + nlen, ndist);
    if (err < 0 || (err > 0 && ndist - dc->count[0] != 1)) return -1;
    return 0;
}

static int run(st *s)
{
    huff lc, dc;
    int last;
    do {
        last = bit(s);
        int type = (int)bitsn(s, 2);
        if (s->in.over) return -1;
        if (type == 0) {
            /* the padding bits to the byte: DECODE reads them from the stream; ENCODE from the record */
            if (!s->enc) { while (s->in.bit) { int v = rbit(&s->in); if (s->rec) wbit(&s->out, v); } }
            else {
                /* the stream's own position decides how many: as many as its partial byte lacks */
                while (s->out.wbit) wbit(&s->out, rbit(&s->in));
            }
            unsigned len = bitsn(s, 16);
            if (s->in.over) return -1;
            if (!s->enc) {
                unsigned nlen = 0;
                for (int i = 0; i < 16; ++i) nlen |= (unsigned)rbit(&s->in) << i;
                if (s->in.over || (nlen ^ 0xffffu) != len) return -1;
                for (unsigned k = 0; k < len; ++k) {
                    unsigned v = 0;
                    for (int i = 0; i < 8; ++i) v |= (unsigned)rbit(&s->in) << i;
                    if (s->in.over || put_byte(s, (uint8_t)v)) return -1;
                }
            } else {
                for (int i = 0; i < 16; ++i) wbit(&s->out, (~len >> i) & 1);
                if (len > s->decn - s->deccap) return -1;
                for (unsigned k = 0; k < len; ++k) { uint8_t v = s->dec[s->deccap++]; for (int i = 0; i < 8; ++i) wbit(&s->out, (v >> i) & 1); }
            }
        } else if (type == 1) {
            fixed(&lc, &dc);
            if (codes(s, &lc, &dc)) return -1;
        } else if (type == 2) {
            if (dynamic(s, &lc, &dc) || codes(s, &lc, &dc)) return -1;
        } else return -1;
        if (s->in.over || s->out.over) return -1;
    } while (!last);
    /* the final padding bits */
    if (!s->enc) { while (s->in.bit) { int v = rbit(&s->in); if (s->rec) wbit(&s->out, v); } }
    else { while (s->out.wbit) wbit(&s->out, rbit(&s->in)); }
    return s->in.over || s->out.over ? -1 : 0;
}

size_t d64_record_bound(size_t inn) { return inn + inn / 8 + 64; }

int d64_decode(const uint8_t *in, size_t inn, size_t *used, uint8_t *out, size_t outcap, size_t *outn, uint8_t *rec,
               size_t reccap, size_t *recn)
{
    st s;
    memset(&s, 0, sizeof s);
    s.in.p = in; s.in.n = inn;
    s.out.w = rec; s.out.cap = reccap; s.rec = rec != NULL;
    s.dec = out; s.deccap = outcap;
    if (run(&s)) return D64_ERR;
    if (s.out.wbit) { s.out.wbit = 0; s.out.wn++; }   /* (zero bits to the byte) */
    *used = s.in.pos;
    *outn = s.decn;
    if (recn) *recn = s.out.wn;
    return D64_OK;
}

int d64_encode(const uint8_t *dec, size_t decn, const uint8_t *rec, size_t recn, uint8_t *out, size_t outcap, size_t *outn)
{
    st s;
    memset(&s, 0, sizeof s);
    s.enc = 1;
    s.in.p = rec; s.in.n = recn;
    s.out.w = out; s.out.cap = outcap; s.rec = 1;
    s.dec = (uint8_t *)dec; s.decn = decn; s.deccap = 0;
    if (run(&s)) return D64_ERR;
    if (s.deccap != decn || s.out.wbit) return D64_ERR;
    *outn = s.out.wn;
    return D64_OK;
}
