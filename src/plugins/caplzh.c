/* caplzh.c - Capcom's PC LZHUF (caplzh.h), adapted from LZHUF.C:
 *
 *     lzhuf.c
 *     written by Haruyasu Yoshizaki 11/20/1988
 *     some minor changes 4/6/1989
 *     comments translated by Haruhiko Okumura 4/7/1989
 *
 * which its authors released to the public domain (as lzhuf.c takes it). Taken: the tree match finder, the adaptive
 * Huffman tree (StartHuff, update) and the Encode / Decode loops; Capcom's bit order, position code, end mark and count
 * halving from Breath of Fire IV's decoder. */
#include "caplzh.h"

#include <stdlib.h>
#include <string.h>

#define N CAPLZH_N
#define F ((int)CAPLZH_F)
#define NIL N
#define THRESHOLD 2
#define N_CHAR (256 - THRESHOLD + F)    /* 321 */
#define T (N_CHAR * 2 - 1)              /* 641 */
#define R (T - 1)
#define MAX_FREQ 0x8000u
#define END_POS 0xFFFu

/* the upper 6 bits of distance - 1: Capcom's code of each (low bit first) and its length (LZHUF.C's lengths) */
static const unsigned char PCODE[64] = {
    0x07, 0x0D, 0x0B, 0x03, 0x1E, 0x19, 0x15, 0x11, 0x0E, 0x09, 0x05, 0x01, 0x3A, 0x36, 0x32, 0x2A,
    0x26, 0x22, 0x1A, 0x16, 0x12, 0x0A, 0x06, 0x02, 0x7C, 0x78, 0x74, 0x6C, 0x68, 0x64, 0x5C, 0x58,
    0x54, 0x4C, 0x48, 0x44, 0x3C, 0x38, 0x34, 0x2C, 0x28, 0x24, 0x1C, 0x18, 0x14, 0x0C, 0x08, 0x04,
    0xF0, 0xE0, 0xD0, 0xC0, 0xB0, 0xA0, 0x90, 0x80, 0x70, 0x60, 0x50, 0x40, 0x30, 0x20, 0x10, 0x00,
};
static unsigned plen(unsigned u) { return u == 0 ? 3 : u < 4 ? 4 : u < 12 ? 5 : u < 24 ? 6 : u < 48 ? 7 : 8; }

#define RN 8192                         /* the encoder's ring: the window (4096) and the lookahead fit with room */
#define RNIL RN

struct caplzh {
    unsigned char text[RN + F - 1];
    int lson[RN + 1], rson[RN + 257], dad[RN + 1];
    int match_position, match_length;
    unsigned freq[T + 1];
    int prnt[T + N_CHAR];
    int son[T];
    unsigned char d_code[256], d_len[256];
    int variant;                        /* (arc-capcom) 0: LZHUF.C's tree as BOF4LZ 1; 1: Capcom's (caplzh_variant) */
};

caplzh *caplzh_new(void)
{
    caplzh *w = calloc(1, sizeof(caplzh));
    if (!w) return NULL;
    for (unsigned u = 0; u < 64; ++u) {
        const unsigned l = plen(u);
        for (unsigned i = 0; i < 256; ++i)
            if ((i & ((1u << l) - 1)) == PCODE[u]) { w->d_code[i] = (unsigned char)u; w->d_len[i] = (unsigned char)l; }
    }
    return w;
}

void caplzh_free(caplzh *w) { free(w); }

void caplzh_variant(caplzh *w, int v) { w->variant = v ? 1 : 0; }

/* ---- the adaptive Huffman tree --------------------------------------------------------------------------------------- */

static void start_huff(caplzh *w)
{
    int i, j;
    for (i = 0; i < N_CHAR; i++) {
        w->freq[i] = 1;
        w->son[i] = i + T;
        w->prnt[i + T] = i;
    }
    i = 0; j = N_CHAR;
    while (j <= R) {
        w->freq[j] = w->freq[i] + w->freq[i + 1];
        w->son[j] = i;
        w->prnt[i] = w->prnt[i + 1] = j;
        i += 2; j++;
    }
    w->freq[T] = 0xFFFF;
    w->prnt[R] = 0;
}

/* a symbol counted once more: its leaf and every node above it, keeping the counts in order (LZHUF.C's update, without
 * the halving) */
static void count(caplzh *w, unsigned c)
{
    unsigned i, j, k, l;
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

/* Capcom's halving: each symbol whose leaf's count is odd counted once more, then every node's count halved */
static void halve(caplzh *w)
{
    for (unsigned s = 0; s < N_CHAR; ++s)
        if (w->freq[w->prnt[s + T]] & 1) count(w, s);
    for (unsigned i = 0; i < T; ++i) w->freq[i] >>= 1;
}

static void update(caplzh *w, unsigned c)
{
    if (w->freq[R] == MAX_FREQ) halve(w);
    count(w, c);
}

/* ---- decode ------------------------------------------------------------------------------------------------------ */

/* (arc-recmem, 12-23: r set) the stream read through a window of RDWIN bytes of r, not from s; a byte that does not read
 * sets bad */
#define RDWIN (64u << 10)
typedef struct brd {
    const unsigned char *s; size_t n; uint64_t pos; int over;
    const vg_reader *r; unsigned char *win; uint64_t base; size_t wn; int bad;
} brd;

static unsigned byte_at(brd *b, uint64_t q)
{
    if (!b->r) return b->s[q];
    if (q < b->base || q - b->base >= b->wn) {
        b->base = q >= 2 ? q - 2 : 0;   /* (two bytes kept before: the distance code is looked at 8 bits ahead, then backed) */
        b->wn = b->n - b->base < RDWIN ? (size_t)(b->n - b->base) : RDWIN;
        if (b->r->read(b->r->ctx, b->base, b->win, b->wn) != VG_OK) { b->wn = 0; b->bad = 1; return 0; }
    }
    return b->win[q - b->base];
}

static unsigned getbit(brd *b)
{
    if (b->pos >= (uint64_t)b->n * 8) { b->over = 1; b->pos++; return 0; }
    unsigned v = (byte_at(b, b->pos >> 3) >> (b->pos & 7)) & 1u;
    b->pos++;
    return v;
}

static unsigned getbits(brd *b, unsigned k)   /* low bit first */
{
    unsigned v = 0;
    for (unsigned i = 0; i < k; ++i) v |= getbit(b) << i;
    return v;
}

/* (out NULL: the sizes only, nothing written; arc-recmem, 12-23) */
static size_t decode_brd(caplzh *w, brd *bp, unsigned char *out, size_t cap, size_t *used, int strict)
{
    start_huff(w);
    brd b = *bp;
    const size_t n = b.n;
    size_t o = 0;
    for (;;) {
        unsigned c = (unsigned)w->son[R];
        while (c < T) c = (unsigned)w->son[c + getbit(&b)];
        c -= T;
        update(w, c);
        if (b.over || b.bad) return SIZE_MAX;
        if (c < 256) {
            if (o >= cap) return SIZE_MAX;
            if (out) out[o] = (unsigned char)c;
            o++;
            continue;
        }
        /* the upper bits' code: 8 bits looked at, its length taken */
        const uint64_t at = b.pos;
        const unsigned i = getbits(&b, 8);
        b.pos = at + w->d_len[i];
        b.over = 0;
        const unsigned pos = (unsigned)w->d_code[i] << 6 | getbits(&b, 6);
        if (b.over || b.bad) return SIZE_MAX;
        if (pos == END_POS) break;
        const size_t len = c - 253, d = (size_t)pos + 1;
        if (d > o || len > cap - o) return SIZE_MAX;
        if (!out) o += len;
        else for (size_t k = 0; k < len; k++, o++) out[o] = out[o - d];
    }
    const size_t u = (size_t)((b.pos + 7) >> 3);
    if (strict) {
        if (u != n) return SIZE_MAX;
        if (b.pos & 7) { if (byte_at(&b, u - 1) >> (b.pos & 7)) return SIZE_MAX; }
        if (b.bad) return SIZE_MAX;
    }
    if (used) *used = u;
    return o;
}

size_t caplzh_decode(caplzh *w, const unsigned char *src, size_t n, unsigned char *out, size_t cap, size_t *used, int strict)
{
    brd b = { src, n, 0, 0, NULL, NULL, 0, 0, 0 };
    return decode_brd(w, &b, out, cap, used, strict);
}

size_t caplzh_measure(caplzh *w, const vg_reader *c, size_t cap, size_t *used, int strict)
{
    if (c->size > SIZE_MAX / 16) return SIZE_MAX;
    brd b = { NULL, (size_t)c->size, 0, 0, c, malloc(RDWIN), 0, 0, 0 };
    if (!b.win) return SIZE_MAX;
    const size_t r = decode_brd(w, &b, NULL, cap, used, strict);
    free(b.win);
    return r;
}

/* ---- encode ------------------------------------------------------------------------------------------------------ */

static void init_tree(caplzh *w)
{
    for (unsigned i = RN + 1; i <= RN + 256; i++) w->rson[i] = RNIL;
    for (unsigned i = 0; i < RN; i++) w->dad[i] = RNIL;
}

static void insert_node(caplzh *w, int r)
{
    int i, p, cmp = 1;
    const unsigned char *key = &w->text[r];
    unsigned c;
    p = RN + 1 + key[0];
    w->rson[r] = w->lson[r] = RNIL;
    w->match_length = 0;
    for (;;) {
        if (cmp >= 0) {
            if (w->rson[p] != RNIL) p = w->rson[p];
            else { w->rson[p] = r; w->dad[r] = p; return; }
        } else {
            if (w->lson[p] != RNIL) p = w->lson[p];
            else { w->lson[p] = r; w->dad[r] = p; return; }
        }
        for (i = 1; i < F; i++)
            if ((cmp = (int)key[i] - (int)w->text[p + i]) != 0) break;
        if (i > THRESHOLD) {
            if (i > w->match_length) {
                w->match_position = ((r - p) & (RN - 1)) - 1;
                if ((w->match_length = i) >= F) break;
            }
            if (i == w->match_length) {
                if ((c = (unsigned)(((r - p) & (RN - 1)) - 1)) < (unsigned)w->match_position) w->match_position = (int)c;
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
    w->dad[p] = RNIL;
}

/* (arc-capcom) Capcom's tool: a node with two children is replaced by its in-order SUCCESSOR (the leftmost node of its
 * right subtree), where LZHUF.C's DeleteNode takes the predecessor */
static void delete_node_succ(caplzh *w, int p)
{
    int q;
    if (w->dad[p] == RNIL) return;
    if (w->lson[p] == RNIL) q = w->rson[p];
    else if (w->rson[p] == RNIL) q = w->lson[p];
    else {
        q = w->rson[p];
        if (w->lson[q] != RNIL) {
            do { q = w->lson[q]; } while (w->lson[q] != RNIL);
            w->lson[w->dad[q]] = w->rson[q];
            w->dad[w->rson[q]] = w->dad[q];
            w->rson[q] = w->rson[p];
            w->dad[w->rson[p]] = q;
        }
        w->lson[q] = w->lson[p];
        w->dad[w->lson[p]] = q;
    }
    w->dad[q] = w->dad[p];
    if (w->rson[w->dad[p]] == p) w->rson[w->dad[p]] = q;
    else w->lson[w->dad[p]] = q;
    w->dad[p] = RNIL;
}

static void delete_node(caplzh *w, int p)
{
    int q;
    if (w->variant) { delete_node_succ(w, p); return; }
    if (w->dad[p] == RNIL) return;
    if (w->rson[p] == RNIL) q = w->lson[p];
    else if (w->lson[p] == RNIL) q = w->rson[p];
    else {
        q = w->lson[p];
        if (w->rson[q] != RNIL) {
            do { q = w->rson[q]; } while (w->rson[q] != RNIL);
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
    w->dad[p] = RNIL;
}

typedef struct bwr { unsigned char *out; size_t cap, n; uint32_t acc; unsigned na; } bwr;

static void putbits(bwr *b, uint32_t v, unsigned k)   /* k bits of v, low first (k <= 24) */
{
    b->acc |= (v & ((1u << k) - 1)) << b->na;
    b->na += k;
    while (b->na >= 8) {
        if (b->n < b->cap) b->out[b->n] = (unsigned char)b->acc;
        b->n++;
        b->acc >>= 8;
        b->na -= 8;
    }
}

static void encode_char(caplzh *w, bwr *b, unsigned c)
{
    unsigned char bits[T];
    unsigned j = 0, k = (unsigned)w->prnt[c + T];
    do {
        bits[j++] = (unsigned char)(k & 1);   /* an odd node: the bigger brother */
    } while ((k = (unsigned)w->prnt[k]) != R);
    while (j--) putbits(b, bits[j], 1);
    update(w, c);
}

static void encode_pos(bwr *b, unsigned pos)
{
    const unsigned u = pos >> 6;
    putbits(b, PCODE[u], plen(u));
    putbits(b, pos & 0x3F, 6);
}

/* the model: the tree over the decoded bytes, advanced one position at a time (an item's choice is the match found when
 * its first position goes in) */
typedef struct model { caplzh *w; const unsigned char *dec; size_t dn, cur; } model;

static void model_begin(model *m, caplzh *w, const unsigned char *dec, size_t dn)
{
    m->w = w; m->dec = dec; m->dn = dn; m->cur = 0;
    init_tree(w);
    memset(w->text, 0, sizeof w->text);
    for (size_t k = 0; k < (size_t)F && k < dn; k++) w->text[k] = dec[k];
    w->match_length = 0;
    w->match_position = 0;
    if (dn) insert_node(w, 0);
}

/* the choice at the current position: a literal (len 1) or a match of len 3..67 at distance - 1 *pos */
static unsigned model_choice(const model *m, unsigned *pos)
{
    const size_t left = m->dn - m->cur;
    unsigned len = (unsigned)m->w->match_length;
    if (len > left) len = (unsigned)left;
    if (len <= THRESHOLD) { *pos = 0; return 1; }
    *pos = (unsigned)m->w->match_position;
    return len;
}

static void model_advance(model *m, size_t k)
{
    caplzh *w = m->w;
    while (k-- && m->cur < m->dn) {
        /* the window keeps 4096 bytes before the next position: the oldest leaves, the next byte comes in */
        if (m->cur + 1 >= N) delete_node(w, (int)((m->cur + 1 - N) & (RN - 1)));
        const size_t in = m->cur + (size_t)F;
        const int at = (int)(in & (RN - 1));
        w->text[at] = in < m->dn ? m->dec[in] : w->variant ? m->dec[(in - m->dn) % m->dn] : 0;   /* (variant 1: the bytes past the end read the data from its start again) */
        if (at < F - 1) w->text[at + RN] = w->text[at];
        m->cur++;
        if (m->cur < m->dn) insert_node(w, (int)(m->cur & (RN - 1)));
    }
}

size_t caplzh_encode(caplzh *w, const unsigned char *dec, size_t dn, const caplzh_exc *exc, size_t nexc, unsigned char *out, size_t cap)
{
    bwr b = { out, cap, 0, 0, 0 };
    model m;
    start_huff(w);
    model_begin(&m, w, dec, dn);
    size_t item = 0, e = 0;
    while (m.cur < dn) {
        unsigned pos, len = model_choice(&m, &pos);
        if (e < nexc && exc[e].item == item) {
            len = exc[e].len;
            pos = exc[e].pos;
            e++;
            if (len != 1 && (len < THRESHOLD + 1 || len > (unsigned)F || len > dn - m.cur || pos >= END_POS || pos >= m.cur)) return SIZE_MAX;
        }
        if (len == 1) encode_char(w, &b, dec[m.cur]);
        else {
            encode_char(w, &b, 253 + len);
            encode_pos(&b, pos);
        }
        model_advance(&m, len);
        item++;
    }
    if (e != nexc) return SIZE_MAX;
    encode_char(w, &b, 256);
    encode_pos(&b, END_POS);
    if (b.na) putbits(&b, 0, 8 - b.na);
    return b.n;
}

int caplzh_exceptions(caplzh *w, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, caplzh_exc **exc, size_t *nexc)
{
    *exc = NULL;
    *nexc = 0;
    /* the stream's items, as decoding meets them */
    unsigned char *ilen = malloc(dn ? dn : 1);
    uint16_t *ipos = malloc((dn ? dn : 1) * sizeof *ipos);
    size_t ni = 0, o = 0, cap = 0;
    int rc = -1;
    if (!ilen || !ipos) goto done;
    start_huff(w);
    brd b = { src, n, 0, 0, NULL, NULL, 0, 0, 0 };
    for (;;) {
        unsigned c = (unsigned)w->son[R];
        while (c < T) c = (unsigned)w->son[c + getbit(&b)];
        c -= T;
        update(w, c);
        if (b.over || (c < 256 && o >= dn)) goto done;
        if (c < 256) { ilen[ni] = 1; ipos[ni] = 0; ni++; o++; continue; }
        const uint64_t at = b.pos;
        const unsigned i = getbits(&b, 8);
        b.pos = at + w->d_len[i];
        b.over = 0;
        const unsigned pos = (unsigned)w->d_code[i] << 6 | getbits(&b, 6);
        if (b.over) goto done;
        if (pos == END_POS) break;
        if (c - 253 > dn - o || ni >= dn) goto done;
        ilen[ni] = (unsigned char)(c - 253); ipos[ni] = (uint16_t)pos; ni++; o += c - 253;
    }
    if (o != dn) goto done;
    /* where the model chose otherwise */
    model m;
    model_begin(&m, w, dec, dn);
    for (size_t k = 0; k < ni; ++k) {
        unsigned pos, len = model_choice(&m, &pos);
        if (len != ilen[k] || (len > 1 && pos != ipos[k])) {
            if (*nexc == cap) {
                size_t nc = cap ? cap * 2 : 64;
                caplzh_exc *t = realloc(*exc, nc * sizeof *t);
                if (!t) goto done;
                *exc = t;
                cap = nc;
            }
            (*exc)[(*nexc)++] = (caplzh_exc){ k, ilen[k], ilen[k] > 1 ? ipos[k] : 0 };
        }
        model_advance(&m, ilen[k]);
    }
    rc = 0;
done:
    if (rc) { free(*exc); *exc = NULL; *nexc = 0; }
    free(ilen);
    free(ipos);
    return rc;
}
