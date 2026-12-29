/* propack.c - RNC1 streams as Rob Northen's ProPack packer makes them (propack.h). Our own code.
 *
 * THE FIRST PACKER'S FINDER here: per chunk, the tree is built over at most 32,768 positions (the 24,576 before the
 * chunk and the chunk's own), node i standing for position base + i. The search keeps the common lengths with the
 * nearest nodes below and above the new string met on the way down (lo, hi): every node further down lies between
 * them, so its common length with the new string is at least the smaller of the two, and its compare starts there (the
 * same answers as comparing from the second byte each time, in a fraction of the time on repetitive data). */
#include "propack.h"
#include "rnc.h"

#include <stdlib.h>
#include <string.h>

enum {
    CHUNK1 = 8192, BACK1 = 24576, CMP1 = 1024,          /* the first packer */
    WIN2 = 32768, MAXL2 = 4096, CHAIN2 = 4096, NEAR2 = 256, /* the second packer */
    BUDGET2 = 1 << 18,                                 /* bytes compared at one place, at most */
    NSYM = 32
};

typedef struct item { uint32_t run, dist, len; } item;

struct propack {
    /* first packer: the tree */
    int32_t lt[BACK1 + CHUNK1], rt[BACK1 + CHUNK1], up[BACK1 + CHUNK1];   /* up: the parent, or -1 - first byte (a root) */
    int32_t root[256];
    uint32_t bl[CHUNK1 + 2], bd[CHUNK1 + 2];
    /* second packer: hash chains over 2 bytes, positions kept mod 65,536 */
    int32_t head[65536];
    uint32_t prev[65536];
    size_t ins;                                       /* positions below it are in the chains */
    size_t c_at[2]; uint32_t c_l[2], c_d[2];          /* the last two answers */
    /* the chunk being made */
    item *it; size_t ni, icap;
    /* the stream */
    unsigned char *o; size_t on, ocap; size_t slot; unsigned used; uint32_t word; int open; int oom;
    uint64_t work;
    /* the first packer pinned: each place's run of equal bytes (the byte past the end, PAD4, counted), for its compares */
    uint32_t *run4;
    size_t run4n;
};

propack *propack_new(void)
{
    return calloc(1, sizeof(propack));
}

void propack_free(propack *w)
{
    if (!w) return;
    free(w->it);
    free(w->o);
    free(w->run4);
    free(w);
}

uint64_t propack_work(const propack *w) { return w->work; }

/* ---- varints ---- */

static int getv(const unsigned char *p, size_t n, size_t *q, uint64_t *v)
{
    uint64_t x = 0;
    for (unsigned s = 0; s < 64; s += 7) {
        if (*q >= n) return -1;
        unsigned char c = p[(*q)++];
        x |= (uint64_t)(c & 127) << s;
        if (!(c & 128)) { *v = x; return 0; }
    }
    return -1;
}

typedef struct vb { unsigned char *p; size_t n, cap; int oom; } vb;

static void putv(vb *b, uint64_t v)
{
    if (b->cap - b->n < 10) {
        size_t c = b->cap ? b->cap * 2 : 256;
        unsigned char *t = realloc(b->p, c);
        if (!t) { b->oom = 1; return; }
        b->p = t; b->cap = c;
    }
    while (v >= 128) { b->p[b->n++] = (unsigned char)(v | 128); v >>= 7; }
    b->p[b->n++] = (unsigned char)v;
}

/* ---- the first packer's finder ---- */

/* insert position q (node q - base); its match into *len, *dist (0 when none) */
static void tree_insert(propack *w, const unsigned char *d, size_t dn, size_t base, size_t q, uint32_t *len, uint32_t *dist)
{
    int32_t x = (int32_t)(q - base);
    size_t lim = dn - q < CMP1 ? dn - q : CMP1;
    unsigned b = d[q];
    w->lt[x] = w->rt[x] = -1;
    *len = 0; *dist = 0;
    if (w->root[b] < 0) { w->root[b] = x; w->up[x] = -1 - (int32_t)b; return; }
    int32_t p = w->root[b];
    size_t lo = 1, hi = 1, best = 0;
    for (;;) {
        size_t i = lo < hi ? lo : hi;
        const unsigned char *s = d + q, *t = d + base + (size_t)p;
        while (i < lim && s[i] == t[i]) ++i;
        w->work++;
        if (i > best) { best = i; *len = (uint32_t)i; *dist = (uint32_t)(q - base - (size_t)p); }
        if (i >= lim) {   /* the same as far as the compare goes: x takes p's place */
            int32_t l = w->lt[p], r = w->rt[p], u = w->up[p];
            w->lt[x] = l; w->rt[x] = r; w->up[x] = u;
            if (l >= 0) w->up[l] = x;
            if (r >= 0) w->up[r] = x;
            if (u < 0) w->root[-1 - u] = x;
            else if (w->lt[u] == p) w->lt[u] = x;
            else w->rt[u] = x;
            return;
        }
        if (s[i] > t[i]) {
            lo = i;
            if (w->rt[p] < 0) { w->rt[p] = x; w->up[x] = p; return; }
            p = w->rt[p];
        } else {
            hi = i;
            if (w->lt[p] < 0) { w->lt[p] = x; w->up[x] = p; return; }
            p = w->lt[p];
        }
    }
}

/* the matches of chunk [cs, ce): bl, bd (lengths cut at ce) */
static void tree_chunk(propack *w, const unsigned char *d, size_t dn, size_t cs, size_t ce)
{
    size_t base = cs > BACK1 ? cs - BACK1 : 0;
    uint32_t l, dd;
    for (int i = 0; i < 256; ++i) w->root[i] = -1;
    for (size_t q = base; q < cs; ++q) tree_insert(w, d, dn, base, q, &l, &dd);
    for (size_t q = cs; q < ce; ++q) {
        tree_insert(w, d, dn, base, q, &l, &dd);
        if (l > ce - q) l = (uint32_t)(ce - q);
        w->bl[q - cs] = l;
        w->bd[q - cs] = l ? dd : 0;
    }
    w->bl[ce - cs] = w->bl[ce - cs + 1] = 0;
}

/* ---- the first packer pinned (model 4; arc-smallclosed2): its finder ----
 * As tree_insert, with three differences found from the KeeperFX data files (every one of 267 made with no corrections):
 * the tree holds the 24,575 positions before the chunk (not 24,576); a compare runs to the data's end and one byte
 * further, that byte being PAD4, so a string that reaches the data's end is not "the same" as another and replaces no
 * node; and a position's match is the node on its insertion path
 * that first reaches the longest common length CUT AT THE CHUNK'S END (so near the end the first node reaching the cut
 * length wins), with no match where 3 bytes or fewer are left in the chunk. */
#define PAD4 255u
static inline unsigned b4(const unsigned char *d, size_t dn, size_t i) { return i < dn ? d[i] : PAD4; }

static void tree_insert4(propack *w, const unsigned char *d, size_t dn, size_t base, size_t q, size_t ce, uint32_t *len, uint32_t *dist)
{
    int32_t x = (int32_t)(q - base);
    const size_t lim = dn + 1 - q, cut = ce > q ? ce - q : 0;
    unsigned b = d[q];
    w->lt[x] = w->rt[x] = -1;
    *len = 0; *dist = 0;
    if (w->root[b] < 0) { w->root[b] = x; w->up[x] = -1 - (int32_t)b; return; }
    int32_t p = w->root[b];
    size_t lo = 1, hi = 1, best = 0;
    for (;;) {
        size_t i = lo < hi ? lo : hi;
        const size_t tq = base + (size_t)p;
        /* (a run of equal bytes at both places is passed at once: the shorter one's end is the first difference) */
        while (i < lim && b4(d, dn, q + i) == b4(d, dn, tq + i)) {
            const size_t ra = w->run4[q + i], rb = w->run4[tq + i];
            size_t k = ra < rb ? ra : rb;
            if (k > lim - i) k = lim - i;
            i += k;
            if (ra != rb) break;
        }
        w->work++;
        const size_t ic = i < cut ? i : cut;
        if (ic > best) { best = ic; *len = (uint32_t)ic; *dist = (uint32_t)(q - tq); }
        if (i >= lim) {   /* the same as far as the compare goes: x takes p's place */
            int32_t l = w->lt[p], r = w->rt[p], u = w->up[p];
            w->lt[x] = l; w->rt[x] = r; w->up[x] = u;
            if (l >= 0) w->up[l] = x;
            if (r >= 0) w->up[r] = x;
            if (u < 0) w->root[-1 - u] = x;
            else if (w->lt[u] == p) w->lt[u] = x;
            else w->rt[u] = x;
            return;
        }
        if (b4(d, dn, q + i) > b4(d, dn, tq + i)) {
            lo = i;
            if (w->rt[p] < 0) { w->rt[p] = x; w->up[x] = p; return; }
            p = w->rt[p];
        } else {
            hi = i;
            if (w->lt[p] < 0) { w->lt[p] = x; w->up[x] = p; return; }
            p = w->lt[p];
        }
    }
}

static void tree_chunk4(propack *w, const unsigned char *d, size_t dn, size_t cs, size_t ce)
{
    const size_t base = cs > BACK1 - 1 ? cs - (BACK1 - 1) : 0;
    uint32_t l, dd;
    for (int i = 0; i < 256; ++i) w->root[i] = -1;
    for (size_t q = base; q < cs; ++q) tree_insert4(w, d, dn, base, q, ce, &l, &dd);
    for (size_t q = cs; q < ce; ++q) {
        tree_insert4(w, d, dn, base, q, ce, &l, &dd);
        if (ce - q <= 3) l = 0;
        w->bl[q - cs] = l;
        w->bd[q - cs] = l ? dd : 0;
    }
    w->bl[ce - cs] = w->bl[ce - cs + 1] = 0;
}

/* ---- the second packer's finder ---- */

static void chain_reset(propack *w)
{
    for (size_t i = 0; i < 65536; ++i) w->head[i] = -1;
    w->ins = 0;
    w->c_at[0] = w->c_at[1] = SIZE_MAX;
}

static void chain_find(propack *w, const unsigned char *d, size_t dn, size_t r, uint32_t *len, uint32_t *dist)
{
    for (int k = 0; k < 2; ++k)
        if (w->c_at[k] == r) { *len = w->c_l[k]; *dist = w->c_d[k]; return; }
    while (w->ins < r && w->ins + 1 < dn) {
        size_t q = w->ins++;
        unsigned key = d[q] | (unsigned)d[q + 1] << 8;
        w->prev[q & 65535] = (uint32_t)w->head[key];
        w->head[key] = (int32_t)(q & 0x7fffffff);
    }
    size_t bl = 0, bdist = 0;
    if (r + 1 < dn) {
        size_t lim = dn - r < MAXL2 ? dn - r : MAXL2;
        unsigned key = d[r] | (unsigned)d[r + 1] << 8;
        int32_t p = w->head[key];
        size_t budget = BUDGET2;
        for (unsigned steps = 0; p >= 0 && steps < CHAIN2; ++steps) {
            size_t q = (size_t)p;
            if (q >= r || r - q > WIN2) break;   /* (never: positions from r on are not in the chains yet) */
            w->work++;
            if (bl == 0 || d[q + bl] == d[r + bl]) {
                size_t l = 2;
                while (l < lim && d[q + l] == d[r + l]) ++l;
                if (l > budget) break;   /* (the compares' budget spent: periodic data) */
                budget -= l;
                if (l > bl) { bl = l; bdist = r - q; if (l == lim) break; }
            }
            uint32_t nx = w->prev[q & 65535];
            if (nx == UINT32_MAX || (int32_t)nx < 0) break;
            /* the ring holds 65,536 positions: an entry older than that is not this chain's */
            if ((size_t)nx >= q || q - (size_t)nx > WIN2) break;
            p = (int32_t)nx;
        }
    }
    w->c_at[1] = w->c_at[0]; w->c_l[1] = w->c_l[0]; w->c_d[1] = w->c_d[0];
    w->c_at[0] = r; w->c_l[0] = (uint32_t)bl; w->c_d[0] = (uint32_t)bdist;
    *len = (uint32_t)bl; *dist = (uint32_t)bdist;
}

static int ok2(uint32_t l, uint32_t d) { return l >= 3 || (l == 2 && d <= NEAR2); }

/* ---- the stream ---- */

static void ob_room(propack *w, size_t k)
{
    if (w->ocap - w->on >= k) return;
    size_t c = w->ocap ? w->ocap : 4096;
    while (c - w->on < k) c *= 2;
    unsigned char *t = realloc(w->o, c);
    if (!t) { w->oom = 1; return; }
    w->o = t; w->ocap = c;
}

static void putbits(propack *w, uint32_t v, unsigned k)
{
    for (unsigned i = 0; i < k; ++i) {
        if (!w->open || w->used == 16) {
            if (w->open) { w->o[w->slot] = (unsigned char)w->word; w->o[w->slot + 1] = (unsigned char)(w->word >> 8); }
            ob_room(w, 2);
            if (w->oom) return;
            w->slot = w->on; w->on += 2; w->used = 0; w->word = 0; w->open = 1;
        }
        if (v >> i & 1) w->word |= 1u << w->used;
        w->used++;
    }
}

static void putraw(propack *w, const unsigned char *p, size_t k)
{
    ob_room(w, k);
    if (w->oom) return;
    memcpy(w->o + w->on, p, k);
    w->on += k;
}

static unsigned cls(uint32_t x)
{
    if (x < 2) return x;
    unsigned c = 1;
    while (x >> c) ++c;
    return c;   /* the bit length */
}

/* Huffman code lengths of f[0, NSYM): model 1 puts each join at the list's end, model 2 where the lighter stood */
static void huff(int model, const uint64_t *f, unsigned *len)
{
    uint64_t wt[NSYM];
    uint32_t mem[NSYM];   /* the symbols under each list entry, as a bit set */
    int n = 0;
    for (unsigned s = 0; s < NSYM; ++s) {
        len[s] = 0;
        if (f[s]) { wt[n] = f[s]; mem[n] = 1u << s; n++; }
    }
    if (n == 1) { for (unsigned s = 0; s < NSYM; ++s) if (mem[0] >> s & 1) len[s] = 1; return; }
    while (n > 1) {
        int a = -1, b = -1;
        for (int i = 0; i < n; ++i) {
            if (a < 0 || wt[i] < wt[a]) { b = a; a = i; }
            else if (b < 0 || wt[i] < wt[b]) b = i;
        }
        uint64_t nw = wt[a] + wt[b];
        uint32_t nm = mem[a] | mem[b];
        for (unsigned s = 0; s < NSYM; ++s) if (nm >> s & 1) len[s]++;
        if (model == PROPACK_FIRST) {
            int k = 0;
            for (int i = 0; i < n; ++i) if (i != a && i != b) { wt[k] = wt[i]; mem[k] = mem[i]; k++; }
            wt[k] = nw; mem[k] = nm; n = k + 1;
        } else {
            wt[a] = nw; mem[a] = nm;
            for (int i = b; i + 1 < n; ++i) { wt[i] = wt[i + 1]; mem[i] = mem[i + 1]; }
            n--;
        }
    }
}

typedef struct tab { unsigned len[NSYM]; uint32_t code[NSYM]; unsigned num; } tab;

static int mktab(int model, const uint64_t *f, tab *t)
{
    huff(model, f, t->len);
    t->num = 0;
    unsigned mx = 0;
    for (unsigned s = 0; s < NSYM; ++s) if (t->len[s]) { t->num = s + 1; if (t->len[s] > mx) mx = t->len[s]; }
    if (mx > 15) return -1;   /* a length its 4 bits cannot hold */
    uint32_t code = 0;
    for (unsigned l = 1; l <= mx; ++l) {
        for (unsigned s = 0; s < t->num; ++s)
            if (t->len[s] == l) {
                uint32_t m = 0;
                for (unsigned i = 0; i < l; ++i) if (code >> i & 1) m |= 1u << (l - 1 - i);
                t->code[s] = m;
                code++;
            }
        code <<= 1;
    }
    return 0;
}

static void puttab(propack *w, const tab *t)
{
    putbits(w, t->num, 5);
    for (unsigned s = 0; s < t->num; ++s) putbits(w, t->len[s], 4);
}

static void putval(propack *w, const tab *t, uint32_t x)
{
    unsigned c = cls(x);
    putbits(w, t->code[c], t->len[c]);
    if (c >= 2) {
        uint32_t extra = x & ((1u << (c - 1)) - 1);
        if (c - 1 > 16) { putbits(w, extra & 0xffff, 16); putbits(w, extra >> 16, c - 17); }
        else putbits(w, extra, c - 1);
    }
}

static int add_item(propack *w, uint32_t run, uint32_t dist, uint32_t len)
{
    if (w->ni == w->icap) {
        size_t c = w->icap ? w->icap * 2 : 1024;
        item *t = realloc(w->it, c * sizeof *t);
        if (!t) return -1;
        w->it = t; w->icap = c;
    }
    item x = { run, dist, len };
    w->it[w->ni++] = x;
    return 0;
}

/* the chunk's items (the last with no match) into the stream; the raw bytes from dec, the chunk starting at cs */
static int emit_chunk(propack *w, int model, const unsigned char *dec, size_t cs)
{
    uint64_t fr[NSYM] = { 0 }, fd[NSYM] = { 0 }, fl[NSYM] = { 0 };
    if (w->ni == 0 || w->ni > 65535) return -1;
    for (size_t k = 0; k < w->ni; ++k) {
        fr[cls(w->it[k].run)]++;
        if (k + 1 < w->ni) { fd[cls(w->it[k].dist - 1)]++; fl[cls(w->it[k].len - 2)]++; }
    }
    tab tr, td, tl;
    if (mktab(model, fr, &tr) || mktab(model, fd, &td) || mktab(model, fl, &tl)) return -1;
    puttab(w, &tr); puttab(w, &td); puttab(w, &tl);
    putbits(w, (uint32_t)w->ni, 16);
    size_t pos = cs;
    for (size_t k = 0; k < w->ni; ++k) {
        putval(w, &tr, w->it[k].run);
        putraw(w, dec + pos, w->it[k].run);
        pos += w->it[k].run;
        if (k + 1 < w->ni) {
            putval(w, &td, w->it[k].dist - 1);
            putval(w, &tl, w->it[k].len - 2);
            pos += w->it[k].len;
        }
    }
    w->ni = 0;
    return w->oom ? -1 : 0;
}

/* ---- the parse ---- */

/* The prediction at r: a match (*len, *dist) or a literal (*len 0). Model 1 reads bl/bd of the chunk at cs. */
static void predict(propack *w, int model, const unsigned char *d, size_t dn, size_t r, size_t cs, uint32_t *len, uint32_t *dist)
{
    *len = 0; *dist = 0;
    if (model == PROPACK_FIRST || model == PROPACK_FIRST4) {
        uint32_t l = w->bl[r - cs], l1 = w->bl[r - cs + 1];
        if (l >= 3 && l1 < l + 2) { *len = l; *dist = w->bd[r - cs]; }
    } else {
        uint32_t l, dd, l1, d1;
        chain_find(w, d, dn, r, &l, &dd);
        if (!ok2(l, dd)) return;
        chain_find(w, d, dn, r + 1, &l1, &d1);
        if (ok2(l1, d1) && l1 > l) return;
        *len = l; *dist = dd;
    }
}

/* The corrections, read one at a time: the decision index of the next, its action. */
typedef struct cr { const unsigned char *p; size_t n, q; uint64_t at; uint32_t len, dist; int have; } cr;

static int cr_next(cr *c, uint64_t from)
{
    uint64_t gap, a, dist = 0;
    if (c->q >= c->n) { c->have = 0; return 0; }
    if (getv(c->p, c->n, &c->q, &gap) || getv(c->p, c->n, &c->q, &a)) return -1;
    if (a && getv(c->p, c->n, &c->q, &dist)) return -1;
    if (a > 0xffffffffu || dist > 0xffffffffu || gap > UINT64_MAX - from) return -1;
    c->at = from + gap; c->len = a ? (uint32_t)(a + 1) : 0; c->dist = (uint32_t)dist; c->have = 1;
    return 0;
}

size_t propack_build(propack *w, int model, unsigned lead, const uint32_t *chunks, size_t nchunks, const unsigned char *dec,
                     size_t dn, const unsigned char *corr, size_t cn, unsigned char *out, size_t cap)
{
    if ((model != PROPACK_FIRST && model != PROPACK_SECOND && model != PROPACK_FIRST4) || dn > 0x7fffffff) return SIZE_MAX;
    w->work = 0; w->on = 0; w->open = 0; w->oom = 0; w->ni = 0;
    if (model == PROPACK_SECOND) chain_reset(w);
    cr c = { corr, cn, 0, 0, 0, 0, 0 };
    if (cr_next(&c, 0)) return SIZE_MAX;
    uint64_t k = 0;   /* decisions */
    putbits(w, lead & 3, 2);
    size_t r = 0, ch = 0;
    while (r < dn) {
        size_t cs = r, ce;
        if (model == PROPACK_FIRST || model == PROPACK_FIRST4) {
            ce = dn - cs < CHUNK1 ? dn : cs + CHUNK1;
            if (model == PROPACK_FIRST4) {
                if (cs == 0) {   /* the runs, once per build */
                    uint32_t *rr = realloc(w->run4, (dn + 1) * sizeof *rr);
                    if (!rr) return SIZE_MAX;
                    w->run4 = rr; w->run4n = dn + 1;
                    rr[dn] = 1;
                    for (size_t i = dn; i-- > 0;) rr[i] = b4(dec, dn, i) == b4(dec, dn, i + 1) ? rr[i + 1] + 1 : 1;
                }
                tree_chunk4(w, dec, dn, cs, ce);
            } else tree_chunk(w, dec, dn, cs, ce);
        } else {
            if (ch < nchunks) { if (chunks[ch] == 0 || chunks[ch] > dn - cs) return SIZE_MAX; ce = cs + chunks[ch]; }
            else if (ch == nchunks) ce = dn;
            else return SIZE_MAX;
            ch++;
        }
        uint32_t run = 0;
        while (r < ce) {
            uint32_t len, dist;
            if (c.have && c.at == k) {
                len = c.len; dist = c.dist;
                if (cr_next(&c, k + 1)) return SIZE_MAX;
            } else predict(w, model, dec, dn, r, cs, &len, &dist);
            k++;
            if (len) {
                if (len < 2 || dist == 0 || dist > r || len > ce - r) return SIZE_MAX;
                for (uint32_t i = 0; i < len; ++i) if (dec[r + i] != dec[r - dist + i]) return SIZE_MAX;
                if (add_item(w, run, dist, len)) return SIZE_MAX;
                run = 0;
                r += len;
            } else { run++; r++; }
        }
        if (add_item(w, run, 0, 0) || emit_chunk(w, model == PROPACK_FIRST4 ? PROPACK_FIRST : model, dec, cs)) return SIZE_MAX;
    }
    if (c.have || (model == PROPACK_SECOND && ch < nchunks)) return SIZE_MAX;   /* corrections or chunks never used */
    if (w->open) { w->o[w->slot] = (unsigned char)w->word; w->o[w->slot + 1] = (unsigned char)(w->word >> 8); }
    if (w->open && w->used <= 8 && w->slot + 2 == w->on && !(lead & PROPACK_WHOLE)) w->on--;
    if (w->oom) return SIZE_MAX;
    if (w->on <= cap) memcpy(out, w->o, w->on);
    return w->on;
}

int propack_corrections(propack *w, int model, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn,
                        unsigned *lead, uint32_t **chunks, size_t *nchunks, unsigned char **corr, size_t *cn)
{
    *chunks = NULL; *nchunks = 0; *corr = NULL; *cn = 0;
    if ((model != PROPACK_FIRST && model != PROPACK_SECOND) || dn > 0x7fffffff) return -1;
    unsigned char *out = malloc(dn ? dn : 1);
    rnc1_item *it = NULL;
    size_t ni = 0, used = 0;
    if (!out) return -1;
    int whole = 0;
    int rc = rnc1_items(src, n, out, dn, lead, &it, &ni, &used, &whole);
    if (whole) *lead |= PROPACK_WHOLE;
    if (rc == 0 && memcmp(out, dec, dn)) rc = -1;
    free(out);
    if (rc) { free(it); return -1; }
    w->work = 0;
    if (model == PROPACK_SECOND) chain_reset(w);
    vb cb = { 0 };
    uint32_t *chs = NULL;
    size_t nch = 0;
    uint64_t k = 0, last = 0;
    size_t r = 0, cs = 0, ce = 0;
    rc = -1;
    for (size_t i = 0; i < ni; ++i) {
        if (it[i].first) {
            /* a chunk starts at r: its end is the sum of its items */
            cs = r; ce = r;
            for (size_t j = i; j < ni; ++j) {
                if (j > i && it[j].first) break;
                ce += it[j].run + it[j].len;
                if (ce > dn) goto done;
            }
            if (model == PROPACK_FIRST) {
                if (ce - cs != (dn - cs < CHUNK1 ? dn - cs : CHUNK1)) goto done;
                tree_chunk(w, dec, dn, cs, ce);
            } else {
                uint32_t *t = realloc(chs, (nch + 1) * sizeof *t);
                if (!t) goto done;
                chs = t; chs[nch++] = (uint32_t)(ce - cs);
            }
        }
        /* the run's literals, then the match */
        for (int part = 0; part < 2; ++part) {
            uint32_t todo = part == 0 ? it[i].run : (it[i].dist ? 1 : 0);
            for (uint32_t j = 0; j < todo; ++j) {
                uint32_t len, dist, tl = part ? it[i].len : 0, td = part ? it[i].dist : 0;
                predict(w, model, dec, dn, r, cs, &len, &dist);
                if (len != tl || dist != td) {
                    putv(&cb, k - last);
                    putv(&cb, tl ? tl - 1 : 0);
                    if (tl) putv(&cb, td);
                    last = k + 1;
                }
                k++;
                r += part ? tl : 1;
            }
        }
    }
    if (r != dn || cb.oom) goto done;
    if (model == PROPACK_SECOND && nch) nch--;   /* the last chunk: what is left */
    rc = 0;
done:
    free(it);
    if (rc) { free(cb.p); free(chs); return -1; }
    *corr = cb.p; *cn = cb.n;
    *chunks = chs; *nchunks = nch;
    return 0;
}

/* ---- the second packer pinned (model 3; arc-smallclosed2) ----------------------------------------------------------
 * The finder: one binary tree per first 2 bytes of the strings at every position, the newest at its root (each
 * insertion splits the tree along the new string's path, LZMA's binary-tree way), so the first node met on the path that
 * reaches a common length is the newest one reaching it: the nearest of the longest. A node equal to the new string as
 * far as the compare goes (4,096 bytes, or the data's end) is replaced by it; nodes more than 32,768 back end a path. */

enum { WIN3 = 32768, MAXL3 = 4096, NEAR3 = 256, CHUNK3 = 12288 };

typedef struct bt3 { const unsigned char *d; size_t n; int32_t *lt, *rt, *root; } bt3;

/* the nearest of the longest matches at r among the positions in the trees (all before r); r put in when ins */
static size_t bt3_walk(bt3 *t, size_t r, int ins, size_t *dist)
{
    *dist = 0;
    if (r + 1 >= t->n) return 0;
    const unsigned char *d = t->d;
    const size_t lim = t->n - r < MAXL3 ? t->n - r : MAXL3;
    const unsigned key = d[r] | (unsigned)d[r + 1] << 8;
    int32_t p = t->root[key], dl, dr;
    int32_t *lp = &dl, *rp = &dr;
    if (ins) { t->root[key] = (int32_t)r; lp = &t->lt[r]; rp = &t->rt[r]; }
    size_t best = 0, lo = 2, hi = 2;
    for (;;) {
        if (p < 0 || r - (size_t)p > WIN3) { *lp = -1; *rp = -1; break; }
        size_t i = lo < hi ? lo : hi;
        while (i < lim && d[(size_t)p + i] == d[r + i]) ++i;
        if (i > best) { best = i; *dist = r - (size_t)p; }
        if (i >= lim) { if (ins) { *lp = t->lt[p]; *rp = t->rt[p]; } break; }   /* p replaced by r */
        if (d[(size_t)p + i] < d[r + i]) { *lp = p; lp = ins ? &t->rt[p] : &dl; lo = i; p = t->rt[p]; }
        else { *rp = p; rp = ins ? &t->lt[p] : &dr; hi = i; p = t->lt[p]; }
    }
    if (best < 2) { best = 0; *dist = 0; }
    return best;
}

static int ok3(size_t l, size_t d) { return l >= 3 || (l == 2 && d <= NEAR3); }

size_t propack_build3(propack *w, unsigned lead, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap)
{
    if (dn > 0x7fffffff) return SIZE_MAX;
    w->work = 0; w->on = 0; w->open = 0; w->oom = 0; w->ni = 0;
    bt3 t = { dec, dn, malloc((dn ? dn : 1) * sizeof(int32_t)), malloc((dn ? dn : 1) * sizeof(int32_t)), malloc(65536 * sizeof(int32_t)) };
    size_t res = SIZE_MAX;
    if (!t.lt || !t.rt || !t.root) goto done;
    for (size_t i = 0; i < 65536; ++i) t.root[i] = -1;
    putbits(w, lead & 3, 2);
    size_t r = 0, ins = 0, l0 = 0, d0 = 0, l1 = 0, d1 = 0;
    int pend = 0;
    while (r < dn) {
        const size_t cs = r, ce = cs + CHUNK3;
        uint32_t run = 0;
        while (r < dn && r < ce - 1) {
            if (pend) pend = 0;   /* (the decision that closed the chunk before: the same searches) */
            else {
                size_t dd;
                for (; ins < r; ++ins) bt3_walk(&t, ins, 1, &dd);
                l1 = r + 1 < dn ? bt3_walk(&t, r + 1, 0, &d1) : 0;
                if (r + 1 >= dn) d1 = 0;
                l0 = bt3_walk(&t, r, 1, &d0);
                ins = r + 1;
                w->work++;
            }
            const int look = r + 1 < ce - 1;   /* the next position decides in this chunk */
            size_t len = 0, dist = 0;
            if (ok3(l0, d0) && !(look && ok3(l1, d1) && l1 > l0)) { len = l0; dist = d0; }
            if (len && r + len > ce) { pend = 1; break; }   /* does not fit: the chunk closes before it */
            if (len) {
                if (add_item(w, run, (uint32_t)dist, (uint32_t)len)) goto done;
                run = 0;
                r += len;
            } else { run++; r++; }
        }
        if (add_item(w, run, 0, 0) || emit_chunk(w, PROPACK_SECOND, dec, cs)) goto done;
    }
    if (w->open) { w->o[w->slot] = (unsigned char)w->word; w->o[w->slot + 1] = (unsigned char)(w->word >> 8); }
    if (w->open && w->used <= 8 && w->slot + 2 == w->on && !(lead & PROPACK_WHOLE)) w->on--;
    if (w->oom) goto done;
    if (w->on <= cap) memcpy(out, w->o, w->on);
    res = w->on;
done:
    free(t.lt); free(t.rt); free(t.root);
    return res;
}

/* ---- the second packer at its window's edge (model 5; arc-misc5, 12-29) --------------------------------------------
 * Model 3's parse, chunks and tables, with three things the 13 Steam depot files model 3 does not make showed (found
 * from the streams, decision by decision, against a finder over every position; study tools in the arc-misc5 report).
 * Call c the position exactly 32,768 back from a search at s (the oldest a match may reach), key(p) a position's first
 * 2 bytes, and a RUN the positions of equal keys in a row:
 *   1. c is no candidate when key(c - 1) = key(c) (its run began outside the window): FRAC01.DAT at 60,501 takes a
 *      literal where c gives 3 bytes; the levels' long runs take a nearer, shorter match (MAP00008.OWN: 1,108 bytes 32,512
 *      back, not c's 1,364).
 *   2. when the decision's position r begins a run (key(r - 1) differs from key(r)), every position p of a run that
 *      began at b < c, with p < 2c - b, is no candidate either, in both searches of the decision (FRAC07.DAT at 37,260:
 *      the zero run at 0 hides 29,243 back; MAP00016.DAT at 96,170: 32,762 back).
 *   3. the look one position on sees r itself when key(r - 32,768) = key(r) and key(r - 32,769) differs (MAP00003.WIB at
 *      49,637 and five more: a literal, then the run at distance 1).
 * All three are what a ring of 32,768 chain links shared by c and r would do (c and r share a slot); the exact
 * mechanism is not pinned: GMAPHI.RAW has one decision (at 139,275) that rule 1 gets wrong, and model 3 makes that file.
 * The finder walks every position of the 2-byte chain, newest first, within 32,768, and takes the nearest of the longest
 * (2 to 4,096 bytes), as model 3's tree does; a walk is bounded (PROPACK5_WORK compares in all, else the build is
 * refused). */

#ifndef PROPACK5_WORK
#define PROPACK5_WORK (1ull << 33)   /* bytes compared in one build, at most (the depot files: 6.5e8 at most) */
#endif

typedef struct ch5 { const unsigned char *d; size_t n; int32_t *prev, *head; uint32_t *rs; uint64_t work; } ch5;

static unsigned key5(const ch5 *t, size_t p) { return t->d[p] | (unsigned)t->d[p + 1] << 8; }

/* the nearest of the longest match at s among positions < vis, the decision being at r */
static size_t ch5_find(ch5 *t, size_t s, size_t vis, size_t r, size_t *dist)
{
    *dist = 0;
    if (s + 1 >= t->n) return 0;
    const unsigned char *d = t->d;
    const size_t lim = t->n - s < MAXL3 ? t->n - s : MAXL3;
    const int edge = s >= WIN3, rstart = r >= 1 && r + 1 < t->n && key5(t, r - 1) != key5(t, r);
    const size_t c = edge ? s - WIN3 : 0;
    /* the newest position below vis with s's key: s's own chain link (every position below s is in it) */
    int32_t p = t->prev[s];
    while (p >= 0 && (size_t)p >= vis) p = t->prev[p];
    size_t best = 0;
    for (; p >= 0 && s - (size_t)p <= WIN3; p = t->prev[p]) {
        const size_t q = (size_t)p;
        if (edge && q == c && q >= 1 && key5(t, q - 1) == key5(t, q)) continue;                    /* rule 1 */
        if (edge && rstart && t->rs[q] < c && q < 2 * c - t->rs[q]) continue;                      /* rule 2 */
        size_t l = 2;
        while (l < lim && d[q + l] == d[s + l]) ++l;
        t->work += l;
        if (l > best) { best = l; *dist = s - q; if (l == lim) break; }
    }
    if (best < 2) { best = 0; *dist = 0; }
    return best;
}

size_t propack_build5(propack *w, unsigned lead, const unsigned char *dec, size_t dn, unsigned char *out, size_t cap)
{
    if (dn > 0x7fffffff) return SIZE_MAX;
    w->work = 0; w->on = 0; w->open = 0; w->oom = 0; w->ni = 0;
    ch5 t = { dec, dn, malloc((dn ? dn : 1) * sizeof(int32_t)), malloc(65536 * sizeof(int32_t)), malloc((dn ? dn : 1) * sizeof(uint32_t)), 0 };
    size_t res = SIZE_MAX;
    if (!t.prev || !t.head || !t.rs) goto done;
    for (size_t i = 0; i < 65536; ++i) t.head[i] = -1;
    /* every position's chain link (the newest before it with its key) and the start of its run of equal keys */
    for (size_t p = 0; p + 1 < dn; ++p) {
        const unsigned k = key5(&t, p);
        t.prev[p] = t.head[k];
        t.head[k] = (int32_t)p;
        t.rs[p] = p && key5(&t, p - 1) == k ? t.rs[p - 1] : (uint32_t)p;
    }
    if (dn) { t.prev[dn - 1] = -1; t.rs[dn - 1] = (uint32_t)(dn - 1); }
    putbits(w, lead & 3, 2);
    size_t r = 0, l0 = 0, d0 = 0, l1 = 0, d1 = 0;
    int pend = 0;
    while (r < dn) {
        const size_t cs = r, ce = cs + CHUNK3;
        uint32_t run = 0;
        while (r < dn && r < ce - 1) {
            if (pend) pend = 0;   /* (the decision that closed the chunk before: the same searches) */
            else {
                const int see = r >= WIN3 + 1 && r + 1 < dn && key5(&t, r - WIN3) == key5(&t, r) && key5(&t, r - WIN3 - 1) != key5(&t, r - WIN3);   /* rule 3 */
                l1 = r + 1 < dn ? ch5_find(&t, r + 1, see ? r + 1 : r, r, &d1) : 0;
                if (r + 1 >= dn) d1 = 0;
                l0 = ch5_find(&t, r, r, r, &d0);
                w->work++;
                if (t.work > PROPACK5_WORK) goto done;
            }
            const int look = r + 1 < ce - 1;
            size_t len = 0, dist = 0;
            if (ok3(l0, d0) && !(look && ok3(l1, d1) && l1 > l0)) { len = l0; dist = d0; }
            if (len && r + len > ce) { pend = 1; break; }
            if (len) {
                if (add_item(w, run, (uint32_t)dist, (uint32_t)len)) goto done;
                run = 0;
                r += len;
            } else { run++; r++; }
        }
        if (add_item(w, run, 0, 0) || emit_chunk(w, PROPACK_SECOND, dec, cs)) goto done;
    }
    if (w->open) { w->o[w->slot] = (unsigned char)w->word; w->o[w->slot + 1] = (unsigned char)(w->word >> 8); }
    if (w->open && w->used <= 8 && w->slot + 2 == w->on && !(lead & PROPACK_WHOLE)) w->on--;
    if (w->oom) goto done;
    if (w->on <= cap) memcpy(out, w->o, w->on);
    res = w->on;
done:
    free(t.prev); free(t.head); free(t.rs);
    return res;
}
