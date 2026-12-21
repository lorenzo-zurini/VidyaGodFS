/* lzhuf.c - LZHUF (lzhuf.h), adapted from LZHUF.C:
 *
 *     lzhuf.c
 *     written by Haruyasu Yoshizaki 11/20/1988
 *     some minor changes 4/6/1989
 *     comments translated by Haruhiko Okumura 4/7/1989
 *
 * which its authors released to the public domain. Taken: the tree match finder (InitTree, InsertNode, DeleteNode),
 * the adaptive Huffman tree (StartHuff, reconst, update), the position code and the Encode / Decode loops, fitted to
 * memory buffers, a work area instead of globals and the lookahead and halving point as parameters. */
#include "lzhuf.h"

#include <stdlib.h>
#include <string.h>

#define N LZHUF_N
#define NIL N
#define MAXCHAR (256u + LZHUF_MAXF)
#define MAXT (MAXCHAR * 2u - 1u)

const lzhuf_params lzhuf_okumura = { 60, 2, 0x8000 };
const lzhuf_params lzhuf_xray = { 60, 2, 0x4000 };

struct lzhuf {
    unsigned char text[N + LZHUF_MAXF - 1];
    int lson[N + 1], rson[N + 257], dad[N + 1];
    int match_position, match_length;
    unsigned freq[MAXT + 1];
    int prnt[MAXT + MAXCHAR];
    int son[MAXT];
    unsigned nchar, t, r, f, threshold, max_freq;
};

lzhuf *lzhuf_new(void) { return calloc(1, sizeof(lzhuf)); }
void lzhuf_free(lzhuf *w) { free(w); }

static int params_ok(const lzhuf_params *p)
{
    return p->f >= 4 && p->f <= LZHUF_MAXF && p->threshold >= 1 && p->threshold + 2 <= p->f && p->max_freq >= 2 && p->max_freq <= 0xFFFF;
}

/* ---- the upper 6 bits of a distance: a fixed prefix code (LZHUF.C's d_code / d_len, p_code / p_len) ---------------- */

/* how many byte values code each upper value: 32 for 0, 16 for 1-3, 8 for 4-11, 4 for 12-23, 2 for 24-47, 1 for 48-63 */
static unsigned span(unsigned u) { return u == 0 ? 32 : u < 4 ? 16 : u < 12 ? 8 : u < 24 ? 4 : u < 48 ? 2 : 1; }
static unsigned clen(unsigned u) { return u == 0 ? 3 : u < 4 ? 4 : u < 12 ? 5 : u < 24 ? 6 : u < 48 ? 7 : 8; }

typedef struct ptab { unsigned char d_code[256], d_len[256], p_code[64], p_len[64]; } ptab;

static void make_ptab(ptab *t)
{
    unsigned b = 0;
    for (unsigned u = 0; u < 64; ++u) {
        t->p_code[u] = (unsigned char)b;
        t->p_len[u] = (unsigned char)clen(u);
        for (unsigned k = 0; k < span(u); ++k, ++b) { t->d_code[b] = (unsigned char)u; t->d_len[b] = (unsigned char)clen(u); }
    }
}

/* ---- the adaptive Huffman tree --------------------------------------------------------------------------------------- */

static void start_huff(lzhuf *w)
{
    const unsigned NC = w->nchar, T = w->t, R = T - 1;
    unsigned i, j;
    for (i = 0; i < NC; i++) {
        w->freq[i] = 1;
        w->son[i] = (int)(i + T);
        w->prnt[i + T] = (int)i;
    }
    i = 0; j = NC;
    while (j <= R) {
        w->freq[j] = w->freq[i] + w->freq[i + 1];
        w->son[j] = (int)i;
        w->prnt[i] = w->prnt[i + 1] = (int)j;
        i += 2; j++;
    }
    w->freq[T] = 0xFFFF;
    w->prnt[R] = 0;
}

static void reconst(lzhuf *w)
{
    const unsigned NC = w->nchar, T = w->t;
    unsigned i, j, k, f;
    /* the leaves to the table's first half, their counts halved (rounded up) */
    j = 0;
    for (i = 0; i < T; i++) {
        if ((unsigned)w->son[i] >= T) {
            w->freq[j] = (w->freq[i] + 1) / 2;
            w->son[j] = w->son[i];
            j++;
        }
    }
    /* the inner nodes again, each placed by its count among those before it */
    for (i = 0, j = NC; j < T; i += 2, j++) {
        f = w->freq[j] = w->freq[i] + w->freq[i + 1];
        for (k = j - 1; f < w->freq[k]; k--) ;
        k++;
        memmove(&w->freq[k + 1], &w->freq[k], (j - k) * sizeof w->freq[0]);
        w->freq[k] = f;
        memmove(&w->son[k + 1], &w->son[k], (j - k) * sizeof w->son[0]);
        w->son[k] = (int)i;
    }
    for (i = 0; i < T; i++) {
        if ((k = (unsigned)w->son[i]) >= T) w->prnt[k] = (int)i;
        else w->prnt[k] = w->prnt[k + 1] = (int)i;
    }
}

static void update(lzhuf *w, unsigned c)
{
    const unsigned T = w->t, R = T - 1;
    unsigned i, j, k, l;
    if (w->freq[R] == w->max_freq) reconst(w);
    c = (unsigned)w->prnt[c + T];
    do {
        k = ++w->freq[c];
        if (k > w->freq[l = c + 1]) {
            while (k > w->freq[++l]) ;
            l--;
            w->freq[c] = w->freq[l];
            w->freq[l] = k;
            i = (unsigned)w->son[c];
            w->prnt[i] = (int)l;
            if (i < T) w->prnt[i + 1] = (int)l;
            j = (unsigned)w->son[l];
            w->son[l] = (int)i;
            w->prnt[j] = (int)c;
            if (j < T) w->prnt[j + 1] = (int)c;
            w->son[c] = (int)j;
            c = l;
        }
    } while ((c = (unsigned)w->prnt[c]) != 0);
}

static void setup(lzhuf *w, const lzhuf_params *p)
{
    w->f = p->f;
    w->threshold = p->threshold;
    w->max_freq = p->max_freq;
    w->nchar = 256 - p->threshold + p->f;
    w->t = w->nchar * 2 - 1;
}

/* ---- decode ------------------------------------------------------------------------------------------------------ */

typedef struct brd { const unsigned char *s; size_t n; uint64_t pos; int over; } brd;

static unsigned getbit(brd *b)
{
    if (b->pos >= (uint64_t)b->n * 8) { b->over = 1; b->pos++; return 0; }
    unsigned v = (b->s[b->pos >> 3] >> (7 - (b->pos & 7))) & 1u;
    b->pos++;
    return v;
}

static unsigned getbits(brd *b, unsigned k)
{
    unsigned v = 0;
    while (k--) v = v << 1 | getbit(b);
    return v;
}

size_t lzhuf_decode(lzhuf *w, const lzhuf_params *p, const unsigned char *src, size_t n, unsigned char *out, size_t dn)
{
    if (!params_ok(p)) return SIZE_MAX;
    setup(w, p);
    start_huff(w);
    ptab pt;
    make_ptab(&pt);
    const unsigned T = w->t, R = T - 1, F = w->f;
    memset(w->text, ' ', N - F);
    memset(w->text + N - F, 0, F);
    unsigned r = N - F;
    brd b = { src, n, 0, 0 };
    size_t o = 0;
    while (o < dn) {
        unsigned c = (unsigned)w->son[R];
        while (c < T) {
            c += getbit(&b);
            c = (unsigned)w->son[c];
        }
        c -= T;
        update(w, c);
        if (b.over) return SIZE_MAX;
        if (c < 256) {
            out[o++] = (unsigned char)c;
            w->text[r++] = (unsigned char)c;
            r &= N - 1;
            continue;
        }
        unsigned i = getbits(&b, 8), u = pt.d_code[i], j = pt.d_len[i] - 2u;
        i = i << j | getbits(&b, j);
        if (b.over) return SIZE_MAX;
        unsigned pos = u << 6 | (i & 0x3F);
        unsigned from = (r - pos - 1) & (N - 1), len = c - 255 + w->threshold;
        for (unsigned k = 0; k < len && o < dn; k++) {
            unsigned char x = w->text[(from + k) & (N - 1)];
            out[o++] = x;
            w->text[r++] = x;
            r &= N - 1;
        }
    }
    return (size_t)((b.pos + 7) >> 3);
}

/* ---- encode ------------------------------------------------------------------------------------------------------ */

static void init_tree(lzhuf *w)
{
    for (unsigned i = N + 1; i <= N + 256; i++) w->rson[i] = NIL;
    for (unsigned i = 0; i < N; i++) w->dad[i] = NIL;
}

static void insert_node(lzhuf *w, int r)
{
    const int F = (int)w->f;
    int i, p, cmp = 1;
    const unsigned char *key = &w->text[r];
    unsigned c;
    p = N + 1 + key[0];
    w->rson[r] = w->lson[r] = NIL;
    w->match_length = 0;
    for (;;) {
        if (cmp >= 0) {
            if (w->rson[p] != NIL) p = w->rson[p];
            else { w->rson[p] = r; w->dad[r] = p; return; }
        } else {
            if (w->lson[p] != NIL) p = w->lson[p];
            else { w->lson[p] = r; w->dad[r] = p; return; }
        }
        for (i = 1; i < F; i++)
            if ((cmp = (int)key[i] - (int)w->text[p + i]) != 0) break;
        if (i > (int)w->threshold) {
            if (i > w->match_length) {
                w->match_position = ((r - p) & (N - 1)) - 1;
                if ((w->match_length = i) >= F) break;
            }
            if (i == w->match_length) {
                if ((c = (unsigned)(((r - p) & (N - 1)) - 1)) < (unsigned)w->match_position) w->match_position = (int)c;
            }
        }
    }
    w->dad[r] = w->dad[p];
    w->lson[r] = w->lson[p];
    w->rson[r] = w->rson[p];
    w->dad[w->lson[p]] = r;
    w->dad[w->rson[p]] = r;
    if (w->rson[w->dad[p]] == p) w->rson[w->dad[p]] = r;
    else w->lson[w->dad[p]] = r;
    w->dad[p] = NIL;
}

static void delete_node(lzhuf *w, int p)
{
    int q;
    if (w->dad[p] == NIL) return;
    if (w->rson[p] == NIL) q = w->lson[p];
    else if (w->lson[p] == NIL) q = w->rson[p];
    else {
        q = w->lson[p];
        if (w->rson[q] != NIL) {
            do { q = w->rson[q]; } while (w->rson[q] != NIL);
            w->rson[w->dad[q]] = w->lson[q];
            w->dad[w->lson[q]] = w->dad[q];
            w->lson[q] = w->lson[p];
            w->dad[w->lson[p]] = q;
        }
        w->rson[q] = w->rson[p];
        w->dad[w->rson[p]] = q;
    }
    w->dad[q] = w->dad[p];
    if (w->rson[w->dad[p]] == p) w->rson[w->dad[p]] = q;
    else w->lson[w->dad[p]] = q;
    w->dad[p] = NIL;
}

typedef struct bwr { unsigned char *out; size_t cap, n; uint32_t acc; unsigned na; } bwr;

static void putbits(bwr *b, uint32_t v, unsigned k)   /* k bits of v, high first (k <= 24) */
{
    b->acc = b->acc << k | (v & ((1u << k) - 1));
    b->na += k;
    while (b->na >= 8) {
        b->na -= 8;
        if (b->n < b->cap) b->out[b->n] = (unsigned char)(b->acc >> b->na);
        b->n++;
    }
    b->acc &= (1u << b->na) - 1;
}

static void encode_char(lzhuf *w, bwr *b, unsigned c)
{
    const unsigned T = w->t, R = T - 1;
    unsigned char bits[MAXT];
    unsigned j = 0, k = (unsigned)w->prnt[c + T];
    do {
        bits[j++] = (unsigned char)(k & 1);   /* an odd node: the bigger brother */
    } while ((k = (unsigned)w->prnt[k]) != R);
    while (j--) putbits(b, bits[j], 1);
    update(w, c);
}

size_t lzhuf_encode(lzhuf *w, const lzhuf_params *p, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap)
{
    if (!params_ok(p)) return SIZE_MAX;
    setup(w, p);
    ptab pt;
    make_ptab(&pt);
    bwr b = { out, cap, 0, 0, 0 };
    if (dn == 0) return 0;
    const int F = (int)w->f;
    start_huff(w);
    init_tree(w);
    memset(w->text, 0, sizeof w->text);
    int i, c, len, r, s, last_match_length;
    size_t in = 0;
    s = 0;
    r = N - F;
    for (i = s; i < r; i++) w->text[i] = ' ';
    for (len = 0; len < F && in < dn; len++) w->text[r + len] = dec[in++];
    for (i = 1; i <= F; i++) insert_node(w, r - i);
    insert_node(w, r);
    do {
        if (w->match_length > len) w->match_length = len;
        if (w->match_length <= (int)w->threshold) {
            w->match_length = 1;
            encode_char(w, &b, w->text[r]);
        } else {
            encode_char(w, &b, (unsigned)(255 - (int)w->threshold + w->match_length));
            unsigned pos = (unsigned)w->match_position, u = pos >> 6;
            putbits(&b, pt.p_code[u] >> (8 - pt.p_len[u]), pt.p_len[u]);
            putbits(&b, pos & 0x3F, 6);
        }
        last_match_length = w->match_length;
        for (i = 0; i < last_match_length && in < dn; i++) {
            c = dec[in++];
            delete_node(w, s);
            w->text[s] = (unsigned char)c;
            if (s < F - 1) w->text[s + N] = (unsigned char)c;
            s = (s + 1) & (N - 1);
            r = (r + 1) & (N - 1);
            insert_node(w, r);
        }
        while (i++ < last_match_length) {
            delete_node(w, s);
            s = (s + 1) & (N - 1);
            r = (r + 1) & (N - 1);
            if (--len) insert_node(w, r);
        }
    } while (len > 0);
    if (b.na) putbits(&b, 0, 8 - b.na);
    return b.n;
}
