/* hcwlz.c - the Windows 95 Help Workshop's LZ77 encoder (hcwlz.h): rules found by black-box differential testing of
 * hcrtf.exe 4.03 (arc-winhelp, 12-29). Our own code; the tree is Haruhiko Okumura's LZSS.C algorithm (1989, public
 * domain), written anew with the Help Workshop's differences. */
#include "hcwlz.h"

#include <stdlib.h>
#include <string.h>

#define F 18          /* the longest match */
#define FT 19         /* the bytes the tree compares */
#define WIN 4096      /* a string is deleted before the position WIN after it is inserted */
#define BOUND 4095    /* rule 5's span after S0 */

/* symbols: a byte b orders as (signed char)b; a held-out byte above its value's plain one, unique by position; an
 * unwritten byte below all; past the data a value equal to nothing above all */
#define SH 20
#define SYM_UNWRITTEN (-200 * (1L << SH))
#define SYM_END (1000L * (1L << SH))

typedef struct hz {
    long n;                       /* positions; index n is NIL, n + 1 + c the root of first byte c (rson only) */
    int *l, *r, *d;
    const unsigned char *dec, *lit;
    long dn;
} hz;

static long sym(const hz *h, long p)
{
    if (p >= h->dn) return SYM_END;
    long v = (long)(signed char)h->dec[p] * (1L << SH);
    if (h->lit && h->lit[p]) return v + 1 + (p & ((1L << SH) - 2));
    return v;
}

static int held(const hz *h, long p) { return p < h->dn && h->lit && h->lit[p]; }

/* inserts position r (its tree comparisons bounded when bound: rule 5); the best match met in *mpos, *mlen */
static void insert(hz *h, long r, int bound, long *mpos, long *mlen)
{
    const long NIL = h->n;
    *mpos = 0;
    *mlen = 0;
    if (held(h, r) || r >= h->dn) return;
    long p = NIL + 1 + h->dec[r], cmp = 1, ml = 0, mp = 0;
    h->r[r] = h->l[r] = (int)NIL;
    for (;;) {
        if (cmp >= 0) {
            if (h->r[p] != NIL) p = h->r[p];
            else { h->r[p] = (int)r; h->d[r] = (int)p; break; }
        } else {
            if (h->l[p] != NIL) p = h->l[p];
            else { h->l[p] = (int)r; h->d[r] = (int)p; break; }
        }
        int i;
        for (i = 1; i < FT; i++) {
            long b = (bound && p + i > r + 1) ? SYM_UNWRITTEN : sym(h, p + i);
            if ((cmp = sym(h, r + i) - b) != 0) break;
        }
        /* the match this node gives: no further than the coded position (rule 5), never through a held-out byte */
        long sel = i;
        if (bound && sel > r - p + 1) sel = r - p + 1;
        for (long j = 0; j < sel; j++)
            if (held(h, r + j) || held(h, p + j)) { sel = j; break; }
        if (sel > ml) { ml = sel; mp = p; }
        if (i >= FT) {
            /* rule 3: the equal node's right child replaced, or the new string left out */
            long q = h->r[p];
            if (q == NIL) { h->d[r] = (int)NIL; break; }
            h->d[r] = (int)p; h->l[r] = h->l[q]; h->r[r] = h->r[q];
            h->d[h->l[q]] = (int)r; h->d[h->r[q]] = (int)r;
            h->r[p] = (int)r;
            h->d[q] = (int)NIL;
            break;
        }
    }
    *mpos = mp;
    *mlen = ml;
}

static void delete_node(hz *h, long p)
{
    const long NIL = h->n;
    long q;
    if (h->d[p] == NIL) return;
    if (h->r[p] == NIL) q = h->l[p];
    else if (h->l[p] == NIL) q = h->r[p];
    else {
        q = h->l[p];
        if (h->r[q] != NIL) {
            do { q = h->r[q]; } while (h->r[q] != NIL);
            h->r[h->d[q]] = h->l[q]; h->d[h->l[q]] = h->d[q];
            h->l[q] = h->l[p]; h->d[h->l[p]] = (int)q;
        }
        h->r[q] = h->r[p]; h->d[h->r[p]] = (int)q;
    }
    h->d[q] = h->d[p];
    if (h->r[h->d[p]] == p) h->r[h->d[p]] = (int)q;
    else h->l[h->d[p]] = (int)q;
    h->d[p] = (int)NIL;
}

size_t hcwlz_encode(const unsigned char *dec, const unsigned char *lit, size_t dn, size_t endlim, unsigned char *out, size_t cap)
{
    if (dn > (size_t)1 << 30) return SIZE_MAX;
    hz h;
    h.n = (long)dn;
    h.dec = dec;
    h.lit = lit;
    h.dn = (long)dn;
    size_t cells = dn + 258;
    h.l = malloc(cells * sizeof *h.l);
    h.r = malloc(cells * sizeof *h.r);
    h.d = malloc(cells * sizeof *h.d);
    if (!h.l || !h.r || !h.d) { free(h.l); free(h.r); free(h.d); return SIZE_MAX; }
    for (size_t i = 0; i < cells; i++) { h.l[i] = h.r[i] = h.d[i] = (int)dn; }
    long s0 = 0;
    if (lit) {
        while (s0 < (long)dn && !(!lit[s0] && (s0 + 1 >= (long)dn || !lit[s0 + 1]))) s0++;
    }
    size_t o = 0;
    unsigned char grp[17];
    size_t gn = 0;
    unsigned flags = 0;
    int bit = 8;
    long mp = 0, ml = 0;
    if (dn) insert(&h, 0, 0 - s0 < BOUND, &mp, &ml);
    for (long k = 0; k < (long)dn;) {
        if (bit == 8) {
            if (gn) {
                if (o < cap) { size_t m = gn > cap - o ? cap - o : gn; grp[0] = (unsigned char)flags; memcpy(out + o, grp, m); }
                o += gn;
            }
            flags = 0; bit = 0; gn = 1;
        }
        long len = 1;
        if (!held(&h, k) && ml >= 3 && !((size_t)k + F >= endlim)) {
            long L = ml > F ? F : ml, d = k - mp;
            if (L > (long)dn - k) L = (long)dn - k;
            /* (rule 5's d + 1 is already in the walk's match length: insert() bounds it) */
            if (L >= 3 && d >= 1 && d <= WIN) {
                unsigned code = (unsigned)(d - 1) | (unsigned)(L - 3) << 12;
                grp[gn++] = (unsigned char)code;
                grp[gn++] = (unsigned char)(code >> 8);
                flags |= 1u << bit;
                len = L;
            }
        }
        if (len == 1) grp[gn++] = dec[k];
        bit++;
        for (long j = 1; j <= len; j++) {
            long q = k + j;
            if (q >= (long)dn) break;
            if (q >= WIN) delete_node(&h, q - WIN);
            long a, b;
            insert(&h, q, q - s0 < BOUND, &a, &b);
            if (j == len) { mp = a; ml = b; }
        }
        k += len;
    }
    if (gn) {
        if (o < cap) { size_t m = gn > cap - o ? cap - o : gn; grp[0] = (unsigned char)flags; memcpy(out + o, grp, m); }
        o += gn;
    }
    free(h.l); free(h.r); free(h.d);
    return o;
}

/* ---- WINHELP 5's rules (arc-winhelp2, 12-29): rules 5', 6' and 8 of hcwlz.h ---------------------------------------- */

/* can the compiler read the byte at q while inserting r? (rule 5': up to r + 1 always; past it only where the
 * position WIN before was a plain one) */
static int ahead5(const hz *h, long q) { return q - WIN >= 0 && !held(h, q - WIN); }
static int readable5(const hz *h, long r, long q) { return q <= r + 1 || ahead5(h, q); }

/* inserts position r; the chosen match in *mpos, *mlen (rules 1 to 4, 5', 6', 8) */
static void insert5(hz *h, long r, long *mpos, long *mlen)
{
    const long NIL = h->n;
    *mpos = 0;
    *mlen = 0;
    if (held(h, r) || r >= h->dn) return;
    long p = NIL + 1 + h->dec[r], ml = 0, mp = 0, best = 0;
    int cmp = 1;
    h->r[r] = h->l[r] = (int)NIL;
    for (;;) {
        if (cmp >= 0) {
            if (h->r[p] != NIL) p = h->r[p];
            else { h->r[p] = (int)r; h->d[r] = (int)p; break; }
        } else {
            if (h->l[p] != NIL) p = h->l[p];
            else { h->l[p] = (int)r; h->d[r] = (int)p; break; }
        }
        int i;
        for (i = 1; i < FT; i++) {
            long kq = r + i, nq = p + i;
            if (kq >= h->dn || nq >= h->dn) {   /* past the data: above every byte, equal only to itself */
                if (kq >= h->dn && nq >= h->dn) continue;
                cmp = kq >= h->dn ? 1 : -1;
                break;
            }
            if (!readable5(h, r, nq)) { cmp = 1; break; }   /* unwritten: below every byte */
            int kv = (signed char)h->dec[kq], nv = (signed char)h->dec[nq];
            if (kv != nv) { cmp = kv > nv ? 1 : -1; break; }
            if (held(h, nq)) { cmp = 1; break; }            /* a node's held-out byte: just below its value */
        }
        /* rule 8: the candidate's length as compared, cut only where the source runs past r onto a byte the compiler
         * cannot read; the match it gives is then cut at a held-out byte of either string */
        long cmpd = i;
        for (long j = r - p + 1; j < cmpd; j++)
            if (!ahead5(h, p + j)) { cmpd = j; break; }
        long take = cmpd;
        for (long j = 0; j < take; j++)
            if (held(h, r + j) || held(h, p + j)) { take = j; break; }
        if (cmpd > best) { best = cmpd; mp = p; ml = take; }
        if (i >= FT) {
            /* rule 3: the equal node's right child replaced, or the new string left out */
            long q = h->r[p];
            if (q == NIL) { h->d[r] = (int)NIL; break; }
            h->d[r] = (int)p; h->l[r] = h->l[q]; h->r[r] = h->r[q];
            h->d[h->l[q]] = (int)r; h->d[h->r[q]] = (int)r;
            h->r[p] = (int)r;
            h->d[q] = (int)NIL;
            break;
        }
    }
    *mpos = mp;
    *mlen = ml;
}

size_t hcwlz_encode5(const unsigned char *dec, const unsigned char *lit, size_t dn, size_t endlim, unsigned char *out, size_t cap)
{
    if (dn > (size_t)1 << 30) return SIZE_MAX;
    hz h;
    h.n = (long)dn;
    h.dec = dec;
    h.lit = lit;
    h.dn = (long)dn;
    size_t cells = dn + 258;
    h.l = malloc(cells * sizeof *h.l);
    h.r = malloc(cells * sizeof *h.r);
    h.d = malloc(cells * sizeof *h.d);
    if (!h.l || !h.r || !h.d) { free(h.l); free(h.r); free(h.d); return SIZE_MAX; }
    for (size_t i = 0; i < cells; i++) { h.l[i] = h.r[i] = h.d[i] = (int)dn; }
    size_t o = 0;
    unsigned char grp[17];
    size_t gn = 0;
    unsigned flags = 0;
    int bit = 8;
    long mp = 0, ml = 0;
    if (dn) insert5(&h, 0, &mp, &ml);
    for (long k = 0; k < (long)dn;) {
        if (bit == 8) {
            if (gn) {
                if (o < cap) { size_t m = gn > cap - o ? cap - o : gn; grp[0] = (unsigned char)flags; memcpy(out + o, grp, m); }
                o += gn;
            }
            flags = 0; bit = 0; gn = 1;
        }
        long len = 1;
        if (!held(&h, k) && ml >= 3 && !((size_t)k + F >= endlim)) {
            long L = ml > F ? F : ml, d = k - mp;
            if (L > (long)dn - k) L = (long)dn - k;
            if (L >= 3 && d >= 1 && d <= WIN) {
                unsigned code = (unsigned)(d - 1) | (unsigned)(L - 3) << 12;
                grp[gn++] = (unsigned char)code;
                grp[gn++] = (unsigned char)(code >> 8);
                flags |= 1u << bit;
                len = L;
            }
        }
        if (len == 1) grp[gn++] = dec[k];
        bit++;
        for (long j = 1; j <= len; j++) {
            long q = k + j;
            if (q >= (long)dn) break;
            if (q >= WIN) delete_node(&h, q - WIN);
            long a, b;
            insert5(&h, q, &a, &b);
            if (j == len) { mp = a; ml = b; }
        }
        k += len;
    }
    if (gn) {
        if (o < cap) { size_t m = gn > cap - o ? cap - o : gn; grp[0] = (unsigned char)flags; memcpy(out + o, grp, m); }
        o += gn;
    }
    free(h.l); free(h.r); free(h.d);
    return o;
}
