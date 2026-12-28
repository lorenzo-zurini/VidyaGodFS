/* uwstr.c - the UWSTR format plugin, version 1 (vgplugin.h): Ultima Underworld's string archive (DATA/STRINGS.PAK of
 * Ultima Underworld I and II, 1992-1993): every block of the game's strings Huffman-coded. It reads no side inputs.
 *
 * THE FORMAT (little-endian). The number of NODES of the Huffman tree (16 bits), then the nodes, 4 bytes each: a symbol,
 * its parent, its left and its right child (a leaf has both children 0xFF); the root is the last node. Then the number
 * of BLOCKS (16 bits) and per block its number (16 bits) and where it begins (32 bits). A block is its number of strings
 * (16 bits), each string's place (16 bits, from the end of these places), then the strings: each one is coded from a
 * byte's top bit down, a 0 bit going left from the root and a 1 right, a leaf giving its symbol, up to and including
 * the symbol '|' that ends it; its last byte's unused bits are 0 and the next string begins after it.
 *
 * CONTENT: per block, in the file's order, its strings decoded back to back (each ending in its '|'). MEMBERS: every
 * block of the block table, "<number>" in 4 hexadecimal digits (a number taken twice gets "~2"), VG_IN_CONTENT at its
 * strings. A block that does not read so (a string that does not end in its room, a symbol the tree codes twice coded
 * at its second leaf, places out of order, more than 65535 strings) is COPIED: its bytes are its member's content as
 * they are.
 *
 * RECORD: the bytes before the first block (the tree, the block table, anything after it); then per block (in file
 * order) its kind (0 coded, 1 copied) and, coded, the place of its first string and its EXCEPTIONS: the strings whose
 * last byte's unused bits are not 0 or after which bytes follow before the next string (or the block's end), each as
 * its number (from the last exception's), the unused bits' value, and the bytes that follow (their number, then the
 * bytes); everything else (the number of strings, their places, every coded bit) is made from the content and the
 * tree. All numbers are varints. Then a 40-byte trailer: "VGUWST01", the file's size, the content's size, where the
 * per-block part begins and its length.
 *
 * Decode makes the file again from content + record as the encoder does and compares it before it succeeds; the encoder
 * makes the whole file when it opens (a STRINGS.PAK is a few hundred KiB; at most FILE_MAX bytes are read).
 *
 * Recognised: a node count of 1 to 256 whose tables fit in the file, a tree whose every inner node's children are
 * nodes and every node reached once from the root, a '|' leaf; at least one block, and every block's place after the
 * block table and inside the file. (arc-recmem, 12-23: recognise reads only the head, up to the block table's end.)
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FILE_MAX (64u << 20)
#define TRAILER 40u
#define BAR 0x7Cu                 /* '|': a string's end */
static const unsigned char MAGIC[8] = { 'V', 'G', 'U', 'W', 'S', 'T', '0', '1' };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* ---- a growing buffer ------------------------------------------------------------------------------------------------ */

typedef struct ubuf { unsigned char *p; size_t n, cap; int oom; } ubuf;
static void put(ubuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void put_u8(ubuf *b, unsigned v) { unsigned char c = (unsigned char)v; put(b, &c, 1); }
static void put_v(ubuf *b, uint64_t v) { unsigned char t[10]; size_t k = 0; do { t[k++] = (unsigned char)((v & 127) | (v > 127 ? 128 : 0)); v >>= 7; } while (v); put(b, t, k); }
static int get_v(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        const unsigned char c = p[(*i)++];
        *v |= (uint64_t)(c & 127) << s;
        if (!(c & 128)) return 0;
    }
    return -1;
}

/* ---- the tree -------------------------------------------------------------------------------------------------------- */

typedef struct tree {
    unsigned n, root;
    unsigned char node[256][4];
    /* each symbol's code: the bits from the root to its first leaf (left before right), top bit first */
    unsigned char code[256][32];
    unsigned len[256];             /* 0: no leaf */
} tree;

static int is_leaf(const tree *t, unsigned i) { return t->node[i][2] == 0xFF && t->node[i][3] == 0xFF; }

/* the tree at the file's start h[0, hn): 0, or -1 when it is not one this plugin reads */
static int tree_read(const unsigned char *h, size_t hn, tree *t)
{
    memset(t, 0, sizeof *t);
    if (hn < 2) return -1;
    t->n = rd16(h);
    if (t->n == 0 || t->n > 256 || hn < 2 + 4u * t->n) return -1;
    memcpy(t->node, h + 2, 4u * t->n);
    t->root = t->n - 1;
    if (is_leaf(t, t->root)) return -1;
    /* depth first, left first: each node's code made from its parent's as it is pushed */
    static const unsigned char ZERO[32];
    unsigned char (*pc)[32] = malloc(256 * 32);
    unsigned *plen = malloc(256 * sizeof *plen), stack[256], sp = 0;
    unsigned char seen[256] = { 0 };
    int ok = pc && plen;
    if (ok) { memcpy(pc[t->root], ZERO, 32); plen[t->root] = 0; stack[sp++] = t->root; seen[t->root] = 1; }
    while (ok && sp) {
        const unsigned i = stack[--sp];
        if (is_leaf(t, i)) {
            const unsigned s = t->node[i][0];
            if (!t->len[s]) { t->len[s] = plen[i]; memcpy(t->code[s], pc[i], 32); }
            continue;
        }
        const unsigned l = t->node[i][2], r = t->node[i][3];
        if (l >= t->n || r >= t->n || seen[l] || seen[r] || l == r || plen[i] >= 255 || sp + 2 > 256) { ok = 0; break; }
        seen[l] = seen[r] = 1;
        for (unsigned k = 0; k < 2; ++k) {
            const unsigned c = k ? l : r;          /* right pushed first: left popped first */
            memcpy(pc[c], pc[i], 32);
            plen[c] = plen[i] + 1;
            if (!k) pc[c][plen[i] >> 3] |= (unsigned char)(0x80u >> (plen[i] & 7));
            stack[sp++] = c;
        }
    }
    for (unsigned i = 0; ok && i < t->n; ++i) if (!seen[i]) ok = 0;
    free(pc);
    free(plen);
    return ok && t->len[BAR] ? 0 : -1;
}

/* decodes one string from s[0, room): its symbols to out (at most room * 8), *bits its coded bits. 0, or -1 when it does
 * not end in its room */
static int string_decode(const tree *t, const unsigned char *s, size_t room, ubuf *out, uint64_t *bits)
{
    uint64_t b = 0;
    const uint64_t nb = (uint64_t)room * 8;
    for (;;) {
        unsigned i = t->root;
        while (!is_leaf(t, i)) {
            if (b >= nb) return -1;
            i = (s[b >> 3] >> (7 - (b & 7))) & 1 ? t->node[i][3] : t->node[i][2];
            ++b;
        }
        put_u8(out, t->node[i][0]);
        if (t->node[i][0] == BAR) break;
    }
    *bits = b;
    return out->oom ? -1 : 0;
}

/* codes the string str[0, sn) (ending in '|') into out at bit 0 (out zeroed, room for it): its bits, or 0 when a
 * symbol has no code */
static uint64_t string_encode(const tree *t, const unsigned char *str, size_t sn, unsigned char *out)
{
    uint64_t b = 0;
    for (size_t k = 0; k < sn; ++k) {
        const unsigned s = str[k], L = t->len[s];
        if (!L) return 0;
        for (unsigned j = 0; j < L; ++j, ++b)
            if (t->code[s][j >> 3] & (0x80u >> (j & 7))) out[b >> 3] |= (unsigned char)(0x80u >> (b & 7));
    }
    return b;
}

/* the bits a string takes coded (0: a symbol without a code) */
static uint64_t string_bits(const tree *t, const unsigned char *str, size_t sn)
{
    uint64_t b = 0;
    for (size_t k = 0; k < sn; ++k) { if (!t->len[str[k]]) return 0; b += t->len[str[k]]; }
    return b;
}

/* ---- the layout --------------------------------------------------------------------------------------------------------- */

typedef struct blk { uint32_t at, end; uint16_t id; } blk;     /* (a block table entry; at, end: its bytes) */

typedef struct layout {
    tree t;
    uint32_t nb;              /* block table entries */
    blk *b;                   /* in table order */
    uint32_t *order;          /* the distinct places, in file order: indexes of b (the first entry of each place) */
    uint32_t *pl;             /* per entry of b: its place's index in order */
    uint32_t nplaces;
    uint32_t head;            /* where the first block begins (the bytes before it: the record's) */
} layout;

static void layout_free(layout *L) { free(L->b); free(L->order); free(L->pl); memset(L, 0, sizeof *L); }

/* sorts idx[0, n) by place then index (a bottom-up merge sort) */
static void sort_places(uint32_t *idx, uint32_t *tmp, uint32_t n, const blk *b)
{
    for (uint32_t w = 1; w < n; w *= 2) {
        for (uint32_t lo = 0; lo < n; lo += 2 * w) {
            uint32_t mid = lo + w < n ? lo + w : n, hi = lo + 2 * w < n ? lo + 2 * w : n, i = lo, j = mid, k = lo;
            while (i < mid && j < hi) {
                const blk *x = &b[idx[i]], *y = &b[idx[j]];
                tmp[k++] = (x->at < y->at || (x->at == y->at && idx[i] < idx[j])) ? idx[i++] : idx[j++];
            }
            while (i < mid) tmp[k++] = idx[i++];
            while (j < hi) tmp[k++] = idx[j++];
        }
        memcpy(idx, tmp, n * sizeof *idx);
    }
}

/* the tree and block table of the file f[0, n): 0, or -1 */
static int layout_read(const unsigned char *f, size_t n, layout *L)
{
    memset(L, 0, sizeof *L);
    if (tree_read(f, n, &L->t) != 0) return -1;
    const size_t bt = 2 + 4u * L->t.n;
    if (n < bt + 2) return -1;
    L->nb = rd16(f + bt);
    const size_t tend = bt + 2 + 6u * L->nb;
    if (L->nb == 0 || tend > n) return -1;
    L->b = calloc(L->nb, sizeof *L->b);
    L->order = calloc(L->nb, sizeof *L->order);
    L->pl = calloc(L->nb, sizeof *L->pl);
    uint32_t *tmp = calloc(L->nb, sizeof *tmp);
    if (!L->b || !L->order || !L->pl || !tmp) { free(tmp); layout_free(L); return -1; }
    for (uint32_t i = 0; i < L->nb; ++i) {
        L->b[i].id = rd16(f + bt + 2 + 6u * i);
        L->b[i].at = rd32(f + bt + 4 + 6u * i);
        if (L->b[i].at < tend || L->b[i].at >= n) { free(tmp); layout_free(L); return -1; }
        L->order[i] = i;
    }
    sort_places(L->order, tmp, L->nb, L->b);
    free(tmp);
    /* the distinct places (order keeps the first entry of each), each entry's place, each entry's end: the next place
     * (or the file's end) */
    uint32_t k = 0;
    for (uint32_t i = 0; i < L->nb; ++i) {
        const uint32_t idx = L->order[i];
        if (k == 0 || L->b[idx].at != L->b[L->order[k - 1]].at) L->order[k++] = idx;
        L->pl[idx] = k - 1;
    }
    L->nplaces = k;
    for (uint32_t i = 0; i < L->nb; ++i) L->b[i].end = L->pl[i] + 1 < k ? L->b[L->order[L->pl[i] + 1]].at : (uint32_t)n;
    L->head = L->b[L->order[0]].at;
    return 0;
}

/* ---- a block coded or copied ---------------------------------------------------------------------------------------------- */

/* Decodes the block f[s, e) into content (its strings) and its record part into rec; 0 coded, 1 copied (its bytes
 * to the content), -1 out of memory. */
static int block_decode(const tree *t, const unsigned char *f, uint32_t s, uint32_t e, ubuf *content, ubuf *rec)
{
    const size_t c0 = content->n, r0 = rec->n;
    if (e - s < 2) goto copy;
    const uint32_t ns = rd16(f + s), base = s + 2 + 2 * ns;
    if (ns == 0 || base > e) goto copy;
    ubuf ex = { 0 };
    uint64_t exn = 0, last = 0;
    for (uint32_t i = 0; i < ns; ++i) {
        const uint32_t a = base + rd16(f + s + 2 + 2 * i);
        const uint32_t b = i + 1 < ns ? base + rd16(f + s + 4 + 2 * i) : e;
        if (a >= b || b > e || (i == 0 && a != base + rd16(f + s + 2))) { free(ex.p); goto copy; }
        const size_t sc = content->n;
        uint64_t bits;
        if (string_decode(t, f + a, b - a, content, &bits) != 0) { free(ex.p); if (content->oom) return -1; goto copy; }
        /* coded again from its symbols, the same bits */
        const size_t sn = content->n - sc, nby = (size_t)((bits + 7) / 8);
        if (string_bits(t, content->p + sc, sn) != bits) { free(ex.p); goto copy; }
        unsigned char *re = calloc(nby ? nby : 1, 1);
        if (!re) { free(ex.p); return -1; }
        string_encode(t, content->p + sc, sn, re);
        const unsigned pad = (unsigned)(bits & 7) ? f[a + nby - 1] & ((1u << (8 - (bits & 7))) - 1) : 0;
        const int same = nby == 0 || (memcmp(re, f + a, nby - 1) == 0 && (re[nby - 1] | pad) == f[a + nby - 1]);
        free(re);
        if (!same) { free(ex.p); goto copy; }
        const size_t follow = (b - a) - nby;
        if (pad || follow) {
            put_v(&ex, i - last); put_v(&ex, pad); put_v(&ex, follow); put(&ex, f + a + nby, follow);
            last = i;
            ++exn;
        }
    }
    put_u8(rec, 0);
    put_v(rec, rd16(f + s + 2));
    put_v(rec, exn);
    put(rec, ex.p, ex.n);
    free(ex.p);
    return content->oom || rec->oom || ex.oom ? -1 : 0;
copy:
    content->n = c0;
    rec->n = r0;
    put(content, f + s, e - s);
    put_u8(rec, 1);
    return content->oom || rec->oom ? -1 : 1;
}

/* ---- the file made from content + record --------------------------------------------------------------------------------- */

/* The whole file from content + record into *out (its size *on). 0, or -1 with err set. */
static int build(const vg_reader *content, const vg_reader *record, unsigned char **out, uint64_t *on, uint64_t *content_used,
                 char *err, size_t errlen)
{
    unsigned char tr[TRAILER];
    *out = NULL;
    if (record->size < TRAILER || record->read(record->ctx, record->size - TRAILER, tr, TRAILER) != VG_OK || memcmp(tr, MAGIC, 8) != 0) {
        seterr(err, errlen, "uwstr: not a record of this plugin");
        return -1;
    }
    const uint64_t size = rd64(tr + 8), csize = rd64(tr + 16), pat = rd64(tr + 24), pn = rd64(tr + 32);
    if (size > FILE_MAX || csize != content->size || pat > record->size - TRAILER || pn != record->size - TRAILER - pat ||
        pat > size || csize > (uint64_t)FILE_MAX * 8) {
        seterr(err, errlen, "uwstr: the record's trailer does not fit it");
        return -1;
    }
    unsigned char *f = calloc(size ? (size_t)size : 1, 1), *r = malloc(record->size ? (size_t)record->size : 1);
    unsigned char *c = malloc(csize ? (size_t)csize : 1);
    layout L;
    memset(&L, 0, sizeof L);
    int rc = -1;
    if (!f || !r || !c) { seterr(err, errlen, "uwstr: out of memory"); goto done; }
    if (record->read(record->ctx, 0, r, (size_t)record->size) != VG_OK || (csize && content->read(content->ctx, 0, c, (size_t)csize) != VG_OK)) {
        seterr(err, errlen, "uwstr: content or record does not read");
        goto done;
    }
    memcpy(f, r, (size_t)pat);           /* the bytes before the first block: the tree and the block table */
    if (layout_read(f, (size_t)size, &L) != 0) { seterr(err, errlen, "uwstr: the record's head is not a string archive's"); goto done; }
    if (L.head != pat) { seterr(err, errlen, "uwstr: the record's head does not end where the first block begins"); goto done; }
    const unsigned char *q = r + pat, *qe = r + pat + pn;
    size_t qi = 0, qn = (size_t)pn;
    uint64_t ci = 0;
    uint32_t at = (uint32_t)pat;
    for (uint32_t k = 0; k < L.nplaces; ++k) {
        const blk *B = &L.b[L.order[k]];
        if (B->at != at) { seterr(err, errlen, "uwstr: a block does not begin where the one before it ends"); goto done; }
        if (qi >= qn) { seterr(err, errlen, "uwstr: the record ends early"); goto done; }
        const unsigned kind = q[qi++];
        if (kind == 1) {
            const uint32_t n = B->end - B->at;
            if (n > csize - ci) { seterr(err, errlen, "uwstr: the content ends early"); goto done; }
            memcpy(f + at, c + ci, n);
            ci += n;
            at += n;
            continue;
        }
        if (kind != 0) { seterr(err, errlen, "uwstr: a block of no kind"); goto done; }
        uint64_t first, exn;
        if (get_v(q, qn, &qi, &first) || get_v(q, qn, &qi, &exn)) { seterr(err, errlen, "uwstr: the record ends early"); goto done; }
        /* the strings: up to each '|' of the content, as many as make the block's bytes */
        uint32_t ns = 0;
        {
            /* count the strings first: the block's end is where its last string's bytes end */
            uint64_t bytes = 0, cj = ci, ek = 0, enext = 0, nex = exn;
            size_t qj = qi;
            uint64_t dv, padv, fol;
            int have = 0;
            if (nex) { if (get_v(q, qn, &qj, &dv) || get_v(q, qn, &qj, &padv) || get_v(q, qn, &qj, &fol) || fol > qn - qj) goto bad; enext = dv; have = 1; }
            bytes = 0;
            for (;;) {
                const unsigned char *bar = cj < csize ? memchr(c + cj, BAR, (size_t)(csize - cj)) : NULL;
                if (!bar) goto bad;
                const size_t sn = (size_t)(bar - (c + cj)) + 1;
                const uint64_t bits = string_bits(&L.t, c + cj, sn);
                if (!bits) goto bad;
                bytes += (bits + 7) / 8;
                if (have && ns == enext) {
                    bytes += fol;
                    qj += (size_t)fol;
                    ++ek;
                    have = 0;
                    if (ek < nex) { if (get_v(q, qn, &qj, &dv) || get_v(q, qn, &qj, &padv) || get_v(q, qn, &qj, &fol) || fol > qn - qj) goto bad; enext = ns + dv; have = 1; }
                }
                cj += sn;
                ++ns;
                if (ns > 65535) goto bad;
                if (2 + 2ull * ns + first + bytes >= B->end - B->at) break;
            }
            if (2 + 2ull * ns + first + bytes != B->end - B->at || ek != nex) goto bad;
        }
        /* now make it: the count, the places, the strings */
        {
            f[at] = (unsigned char)ns; f[at + 1] = (unsigned char)(ns >> 8);
            const uint32_t base = at + 2 + 2 * ns;
            uint64_t place = first, dv = 0, padv = 0, fol = 0, nextex = 0, done_ex = 0;
            int have = 0;
            if (exn) { if (get_v(q, qn, &qi, &dv) || get_v(q, qn, &qi, &padv) || get_v(q, qn, &qi, &fol)) goto bad; nextex = dv; have = 1; }
            if (place > 0xFFFF) goto bad;
            for (uint32_t i = 0; i < ns; ++i) {
                if (place > 0xFFFF) goto bad;
                f[at + 2 + 2 * i] = (unsigned char)place; f[at + 3 + 2 * i] = (unsigned char)(place >> 8);
                const unsigned char *bar = memchr(c + ci, BAR, (size_t)(csize - ci));
                const size_t sn = (size_t)(bar - (c + ci)) + 1;
                const uint64_t bits = string_bits(&L.t, c + ci, sn), nby = (bits + 7) / 8;
                unsigned char *o = f + base + place;
                string_encode(&L.t, c + ci, sn, o);
                ci += sn;
                place += nby;
                if (have && i == nextex) {
                    if (nby && (bits & 7)) o[nby - 1] |= (unsigned char)(padv & ((1u << (8 - (bits & 7))) - 1));
                    if (fol > qn - qi) goto bad;
                    memcpy(o + nby, q + qi, (size_t)fol);
                    qi += (size_t)fol;
                    place += fol;
                    ++done_ex;
                    have = 0;
                    if (done_ex < exn) { if (get_v(q, qn, &qi, &dv) || get_v(q, qn, &qi, &padv) || get_v(q, qn, &qi, &fol)) goto bad; nextex = i + dv; have = 1; }
                }
            }
            at = B->end;
        }
    }
    if (at != size || ci != csize || q + qi != qe) { seterr(err, errlen, "uwstr: content and record do not make the whole file"); goto done; }
    *out = f;
    f = NULL;
    *on = size;
    if (content_used) *content_used = ci;
    rc = 0;
    goto done;
bad:
    seterr(err, errlen, "uwstr: a coded block of the record does not read");
done:
    layout_free(&L);
    free(f);
    free(r);
    free(c);
    return rc;
}

/* ---- the plugin ---------------------------------------------------------------------------------------------------------- */

/* the file whole (at most FILE_MAX bytes), or NULL */
static unsigned char *slurp(const vg_reader *c)
{
    if (c->size == 0 || c->size > FILE_MAX) return NULL;
    unsigned char *f = malloc((size_t)c->size);
    if (f && c->read(c->ctx, 0, f, (size_t)c->size) != VG_OK) { free(f); f = NULL; }
    return f;
}

/* (arc-recmem, 12-23) the file's head only: layout_read looks at nothing past the block table, which ends within
 * HEAD_MAX bytes (256 nodes, 65,535 blocks); it read the whole file (up to 64 MiB) before */
#define HEAD_MAX (2u + 4u * 256u + 2u + 6u * 65535u)
static int uwstr_recognise(const vg_reader *c)
{
    if (c->size == 0 || c->size > FILE_MAX) return 0;
    const size_t hn = c->size < HEAD_MAX ? (size_t)c->size : HEAD_MAX;
    unsigned char *f = malloc(hn);
    if (!f || c->read(c->ctx, 0, f, hn) != VG_OK) { free(f); return 0; }
    layout L;
    const int ok = layout_read(f, (size_t)c->size, &L) == 0;
    if (ok) layout_free(&L);
    free(f);
    return ok;
}

static int uwstr_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *f = slurp(c);
    layout L;
    if (!f || layout_read(f, (size_t)c->size, &L) != 0) { free(f); seterr(err, errlen, "uwstr: not an Ultima Underworld string archive"); return VG_ERR; }
    /* each place's content: the decoded strings, or its bytes when copied (the decode's walk, sizes only kept) */
    uint64_t *cat = calloc(L.nplaces, sizeof *cat), *cn = calloc(L.nplaces, sizeof *cn);
    vgarc_entry *e = calloc(L.nb, sizeof *e);
    char (*names)[8] = calloc(L.nb, 8);
    ubuf content = { 0 }, rec = { 0 };
    int rc = VG_ERR;
    if (!cat || !cn || !e || !names) { seterr(err, errlen, "uwstr: out of memory"); goto done; }
    for (uint32_t k = 0; k < L.nplaces; ++k) {
        const blk *B = &L.b[L.order[k]];
        cat[k] = content.n;
        if (block_decode(&L.t, f, B->at, B->end, &content, &rec) < 0) { seterr(err, errlen, "uwstr: out of memory"); goto done; }
        cn[k] = content.n - cat[k];
        content.n = 0;        /* (only sizes are needed: places add up) */
        cat[k] = k ? cat[k - 1] + cn[k - 1] : 0;
        rec.n = 0;
    }
    for (uint32_t i = 0; i < L.nb; ++i) {
        const uint32_t k = L.pl[i];
        snprintf(names[i], 8, "%04x", L.b[i].id);
        e[i].name = (const unsigned char *)names[i];
        e[i].name_n = strlen(names[i]);
        e[i].at = cn[k] ? cat[k] : 0;
        e[i].n = cn[k];
    }
    rc = vgarc_emit(e, L.nb, VGARC_FLAT, VG_IN_CONTENT, "uwstr", fn, user, err, errlen);
done:
    free(content.p);
    free(rec.p);
    free(cat);
    free(cn);
    free(e);
    free(names);
    layout_free(&L);
    free(f);
    return rc;
}

/* a reader over memory */
typedef struct memr { const unsigned char *p; } memr;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((memr *)ctx)->p + at, n); return VG_OK; }

static int uwstr_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char *f = slurp(c);
    layout L;
    if (!f || layout_read(f, (size_t)c->size, &L) != 0) { free(f); seterr(err, errlen, "uwstr: not an Ultima Underworld string archive"); return VG_ERR; }
    ubuf cb = { 0 }, rb = { 0 };
    int rc = VG_ERR;
    put(&rb, f, L.head);
    const uint64_t pat = rb.n;
    uint32_t copied = 0;
    for (uint32_t k = 0; k < L.nplaces; ++k) {
        const blk *B = &L.b[L.order[k]];
        const int r = block_decode(&L.t, f, B->at, B->end, &cb, &rb);
        if (r < 0) { seterr(err, errlen, "uwstr: out of memory"); goto done; }
        copied += r == 1;
    }
    unsigned char tr[TRAILER];
    memcpy(tr, MAGIC, 8);
    wr64(tr + 8, c->size);
    wr64(tr + 16, cb.n);
    wr64(tr + 24, pat);
    wr64(tr + 32, rb.n - pat);
    put(&rb, tr, TRAILER);
    if (cb.oom || rb.oom) { seterr(err, errlen, "uwstr: out of memory"); goto done; }
    /* made again as the encoder makes it, and compared */
    {
        memr cm = { cb.p }, rm = { rb.p };
        vg_reader cr = { &cm, cb.n, mem_read }, rr = { &rm, rb.n, mem_read };
        unsigned char *g;
        uint64_t gn;
        if (build(&cr, &rr, &g, &gn, NULL, err, errlen) != 0) goto done;
        const int same = gn == c->size && memcmp(g, f, (size_t)gn) == 0;
        free(g);
        if (!same) { seterr(err, errlen, "uwstr: the file is not made again bit for bit (%u blocks copied)", copied); goto done; }
    }
    if (content->write(content->ctx, cb.p, cb.n) != VG_OK || record->write(record->ctx, rb.p, rb.n) != VG_OK) {
        seterr(err, errlen, "uwstr: a writer failed");
        goto done;
    }
    rc = VG_OK;
done:
    free(cb.p);
    free(rb.p);
    layout_free(&L);
    free(f);
    return rc;
}

typedef struct uwenc { unsigned char *f; uint64_t n; } uwenc;

static uint64_t uwstr_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char *f;
    uint64_t n;
    if (build(content, record, &f, &n, NULL, err, errlen) != 0) return UINT64_MAX;
    free(f);
    return n;
}

static void *uwstr_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uwenc *h = calloc(1, sizeof *h);
    if (!h) { seterr(err, errlen, "uwstr: out of memory"); return NULL; }
    if (build(content, record, &h->f, &h->n, NULL, err, errlen) != 0) { free(h); return NULL; }
    return h;
}

static int uwstr_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    uwenc *h = (uwenc *)e;
    if (at > h->n || n > h->n - at) { seterr(err, errlen, "uwstr: a read past the file's end"); return VG_ERR; }
    memcpy(buf, h->f + at, n);
    return VG_OK;
}

static void uwstr_encoder_close(void *e)
{
    uwenc *h = (uwenc *)e;
    if (h) free(h->f);
    free(h);
}

const vg_plugin vg_plugin_uwstr = {
    VG_PLUGIN_ABI,
    "UWSTR",
    1,
    "Ultima Underworld string archive (DATA/STRINGS.PAK): every block's Huffman-coded strings decoded, coded again from the file's own tree",
    uwstr_recognise,
    uwstr_list,
    uwstr_decode,
    uwstr_encoded_size,
    uwstr_encoder_open,
    uwstr_encode,
    uwstr_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
