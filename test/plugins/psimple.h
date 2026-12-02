/* psimple.h - what the simple archive plugins' tests share (test_wad.c, test_grp.c, test_afs.c, test_dgo.c, test_rff.c,
 * test_ozlb.c, test_dk2wad.c): a plugin's listing collected and checked (path order, folders before their files, sizes
 * that are their extents' sums), a coded plugin's round trip (decode, then the container made again whole, front to
 * back in odd pieces and at random places), a little-endian byte builder, and hostile inputs (random damage: refused or
 * read, never a crash; run under ASan for that to mean something). */
#ifndef PSIMPLE_H
#define PSIMPLE_H

#include "ptest.h"

#include <stdint.h>

static uint64_t ps_rs = 0x9E3779B97F4A7C15ull;
static inline uint64_t ps_rnd(void) { ps_rs ^= ps_rs << 13; ps_rs ^= ps_rs >> 7; ps_rs ^= ps_rs << 17; return ps_rs; }

/* ---- bytes ------------------------------------------------------------------------------------------------------ */

static inline void b_put(ptest_buf *b, const void *p, size_t n) { if (n) ptest_buf_write(b, p, n); }
static inline void b_u8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; b_put(b, &c, 1); }
static inline void b_u16(ptest_buf *b, unsigned v) { b_u8(b, v & 255); b_u8(b, (v >> 8) & 255); }
static inline void b_u32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) b_u8(b, (v >> (8 * i)) & 255); }
static inline void b_zeros(ptest_buf *b, size_t n) { for (size_t i = 0; i < n; ++i) b_u8(b, 0); }
/* a fixed-width name field: the name, then NULs (no NUL when it fills the field) */
static inline void b_name(ptest_buf *b, const char *s, size_t w) { size_t n = strlen(s); b_put(b, s, n < w ? n : w); b_zeros(b, n < w ? w - n : 0); }
static inline void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* bytes of a kind: text (compresses), random (does not), zeros */
static unsigned char *ps_bytes(size_t n, int kind)
{
    unsigned char *p = malloc(n ? n : 1);
    for (size_t i = 0; i < n; ++i)
        p[i] = kind == 0 ? (unsigned char)"the quick brown fox jumps over the lazy dog, "[(i * 7 + i / 45) % 45] : kind == 1 ? (unsigned char)ps_rnd() : 0;
    return p;
}

/* ---- listings ---------------------------------------------------------------------------------------------------- */

typedef struct lmember { char *path; uint64_t size, at; uint32_t kind, where; size_t nx; } lmember;
typedef struct listing { lmember *m; size_t n, cap; int order_ok, parents_ok; } listing;

static inline int ps_collect(void *user, const vg_member *m)
{
    listing *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    const char *slash = strrchr(m->path, '/');
    if (slash) {
        size_t pn = (size_t)(slash - m->path);
        int found = 0;
        for (size_t i = l->n; i-- > 0;)
            if (strlen(l->m[i].path) == pn && memcmp(l->m[i].path, m->path, pn) == 0 && l->m[i].kind == VG_DIR) { found = 1; break; }
        if (!found) l->parents_ok = 0;
    }
    uint64_t sum = 0;
    for (size_t i = 0; i < m->nextents; ++i) sum += m->extents[i].n;
    if (sum != m->size || m->nextents > 1) l->order_ok = 0;
    lmember x = { strdup(m->path), m->size, m->nextents ? m->extents[0].at : 0, m->kind, m->where, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}

static inline void ps_free_listing(listing *l)
{
    for (size_t i = 0; i < l->n; ++i) free(l->m[i].path);
    free(l->m);
    memset(l, 0, sizeof *l);
}

static inline int ps_list(const vg_plugin *P, const unsigned char *a, size_t n, listing *l, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->list(&r, ps_collect, l, err, 256);
}

static const lmember *ps_find(const listing *l, const char *path)
{
    for (size_t i = 0; i < l->n; ++i) if (strcmp(l->m[i].path, path) == 0) return &l->m[i];
    return NULL;
}

static inline int ps_recognise(const vg_plugin *P, const unsigned char *a, size_t n)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    return P->recognise(&r);
}

/* a listed member's bytes (base: the container, or the content) are want[0, wn) */
static inline int ps_member_is(const listing *l, const char *path, const unsigned char *base, const void *want, size_t wn)
{
    const lmember *m = ps_find(l, path);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return 0; }
    if (m->kind != VG_FILE || m->size != wn) { fprintf(stderr, "  %s: size %llu, want %zu\n", path, (unsigned long long)m->size, wn); return 0; }
    return wn == 0 ? m->nx == 0 : m->nx == 1 && memcmp(base + m->at, want, wn) == 0;
}

/* ---- coded plugins ------------------------------------------------------------------------------------------------- */

static inline int ps_decode(const vg_plugin *P, const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return P->decode(&r, &cw, &rw, err, 256);
}

static inline int ps_enc(const vg_plugin *P, void *e, uint64_t at, unsigned char *out, size_t n)
{
    char err[256] = "";
    int r = P->encode(e, at, out, n, err, sizeof err);
    if (r != VG_OK) fprintf(stderr, "  encode %llu+%zu: %s\n", (unsigned long long)at, n, err);
    return r;
}

/* decode, then encode whole, front to back in odd pieces, and at random places: all of it the container's bytes */
static inline int ps_round_trip(const vg_plugin *P, const char *label, const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, int nrandom)
{
    char err[256] = "";
    int ok = ps_decode(P, a, n, content, record, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, record->p, record->n);
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", label, err); return 0; }
    unsigned char *out = malloc(n ? n : 1);
    int whole = ps_enc(P, e, 0, out, n) == VG_OK && memcmp(out, a, n) == 0;
    CHECK(whole);
    if (!whole) fprintf(stderr, "  %s: the whole container is not made again\n", label);
    P->encoder_close(e);
    e = P->encoder_open(&cr, &rr, err, sizeof err);
    memset(out, 0, n);
    int seq = 1;
    for (size_t at = 0; at < n && seq;) {
        size_t k = 1 + (size_t)(ps_rnd() % 9000);
        if (k > n - at) k = n - at;
        seq = ps_enc(P, e, at, out + at, k) == VG_OK;
        at += k;
    }
    CHECK(seq && memcmp(out, a, n) == 0);
    int rnd_ok = 1;
    unsigned char *piece = malloc(200000);
    for (int i = 0; i < nrandom && rnd_ok && n; ++i) {
        uint64_t at = ps_rnd() % n;
        size_t k = (size_t)(ps_rnd() % (i % 4 == 0 ? 200000 : 300)) + 1;
        if (k > n - at) k = (size_t)(n - at);
        rnd_ok = ps_enc(P, e, at, piece, k) == VG_OK && memcmp(piece, a + at, k) == 0;
    }
    CHECK(rnd_ok);
    /* a read past the end is refused */
    CHECK(n == 0 || P->encode(e, n - 1, piece, 2, err, sizeof err) != VG_OK);
    free(piece);
    free(out);
    P->encoder_close(e);
    return whole && seq && rnd_ok;
}

/* ---- hostile inputs ---------------------------------------------------------------------------------------------- */

static inline int ps_count(void *user, const vg_member *m) { (void)m; ++*(size_t *)user; return VG_OK; }

/* random damage to the container's first `span` bytes (and anywhere, now and then): recognise, list and (coded) decode
 * and the round trip of whatever decodes never crash; whatever decodes is made again bit for bit */
static inline void ps_hostile_container(const vg_plugin *P, const unsigned char *a, size_t n, size_t span, int rounds)
{
    unsigned char *x = malloc(n ? n : 1);
    int made = 1;
    for (int k = 0; k < rounds; ++k) {
        memcpy(x, a, n);
        size_t xn = n;
        int flips = 1 + (int)(ps_rnd() % 4);
        for (int f = 0; f < flips && n; ++f) {
            size_t at = (ps_rnd() % 8) ? (size_t)(ps_rnd() % (span < n ? span : n)) : (size_t)(ps_rnd() % n);
            x[at] = (ps_rnd() % 3) ? (unsigned char)ps_rnd() : (unsigned char)(x[at] ^ (1u << (ps_rnd() % 8)));
        }
        if (k % 7 == 3 && n) xn = (size_t)(ps_rnd() % n);   /* cut short */
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x, xn);
        char err[256];
        size_t count = 0;
        if (P->recognise(&r) == 1) (void)P->list(&r, ps_count, &count, err, sizeof err);
        if (P->decode && P->recognise(&r) == 1) {
            ptest_buf c = { 0 }, rec = { 0 };
            vg_writer cw = ptest_writer(&c), rw = ptest_writer(&rec);
            if (P->decode(&r, &cw, &rw, err, sizeof err) == VG_OK) {
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
                void *e = P->encoder_open(&cr, &rr, err, sizeof err);
                unsigned char *o = malloc(xn ? xn : 1);
                if (!e || P->encode(e, 0, o, xn, err, sizeof err) != VG_OK || memcmp(o, x, xn) != 0) made = 0;
                if (e) P->encoder_close(e);
                free(o);
            }
            free(c.p);
            free(rec.p);
        }
    }
    CHECK(made);
    free(x);
}

/* random damage to a good record (its head and index mostly): encoder_open refuses or the encoder reads without a crash */
static inline void ps_hostile_record(const vg_plugin *P, const ptest_buf *content, const ptest_buf *record, uint64_t size, size_t span, int rounds)
{
    unsigned char *x = malloc(record->n ? record->n : 1), *o = malloc(size ? size : 1);
    for (int k = 0; k < rounds; ++k) {
        memcpy(x, record->p, record->n);
        size_t xn = record->n;
        int flips = 1 + (int)(ps_rnd() % 3);
        for (int f = 0; f < flips && xn; ++f) {
            size_t at = (size_t)(ps_rnd() % (span < xn ? span : xn));
            x[at] = (ps_rnd() % 2) ? (unsigned char)ps_rnd() : (unsigned char)(x[at] ^ (1u << (ps_rnd() % 8)));
        }
        if (k % 5 == 2 && xn) xn = (size_t)(ps_rnd() % xn);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content->p, content->n - (k % 9 == 4 && content->n ? 1 : 0)), rr = ptest_reader(&rm, x, xn);
        char err[256];
        uint64_t es = P->encoded_size(&cr, &rr, err, sizeof err);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        if (e) {
            if (es != UINT64_MAX && es <= size) (void)P->encode(e, 0, o, (size_t)es, err, sizeof err);
            P->encoder_close(e);
        }
    }
    free(x);
    free(o);
}

/* The plugin's later version P2 over a container P1 decodes too: the same content, the container made again bit for bit
 * (whole, in pieces, at random places), a record smaller than P1's by at least a factor `shrink`, each version refusing
 * the other's record (its magic), and P2's record damaged without a crash. */
static inline void ps_later_version(const vg_plugin *P1, const vg_plugin *P2, const char *label, const unsigned char *a, size_t n, double shrink)
{
    ptest_buf c1, r1, c2, r2;
    char err[256] = "";
    uint64_t keep_rs = ps_rs;   /* (the caller's random sequence goes on as without this) */
    CHECK(P2 != NULL && P2 != P1);
    if (!P2) return;
    CHECK(ps_decode(P1, a, n, &c1, &r1, err) == VG_OK);
    if (ps_round_trip(P2, label, a, n, &c2, &r2, 80)) {
        CHECK(c2.n == c1.n && memcmp(c2.p, c1.p, c1.n) == 0);
        CHECK((double)r2.n * shrink < (double)r1.n);
        fprintf(stderr, "  %s: record %zu bytes (version %u: %zu)\n", label, r2.n, P1->version, r1.n);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
        CHECK(P2->encoded_size(&cr, &rr1, err, sizeof err) == UINT64_MAX);
        vg_reader rr2 = ptest_reader(&rm, r2.p, r2.n);
        CHECK(P1->encoded_size(&cr, &rr2, err, sizeof err) == UINT64_MAX);
        ps_hostile_record(P2, &c2, &r2, n, r2.n, 200);
        free(c2.p); free(r2.p);
    }
    free(c1.p); free(r1.p);
    ps_rs = keep_rs;
}

#endif
