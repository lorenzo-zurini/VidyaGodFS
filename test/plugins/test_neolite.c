/* test_neolite.c - the NEOLITE plugin (programs packed by Lee Hasiuk's EXE/DLL Compression, 1997). Packed programs are
 * built here: a PE whose first section holds the stub's head (E9 A5 00 00 00, three words, the overlay's offset, then
 * "EXE/DLL Compression/Decompression"), and an overlay of the magic, the table and the blocks: Huffman blocks whose
 * trees a small builder here makes from the bytes' counts (in two shapes), random bits left in each block's last word,
 * a fill block (t = 0), a block of one byte value whose tree has it at two leaves (no code this coder makes: kept as it
 * is), a block whose bits end exactly at a word's end, bytes after the last block. Each decodes and is made again bit
 * for bit (whole, in pieces, at random places); its members are the stub and every block's bytes. Not recognised: no
 * stub text, the wrong magic; refused: a tree child past the tree. Hostile files and records never crash.
 *
 * Extra arguments are real packed programs: each is decoded and made again bit for bit.
 */
#include "ppe.h"
#include "segrec.h"

static const vg_plugin *P;

/* ---- a block writer (bits from the lowest, 32-bit words) ------------------------------------------------------------ */

typedef struct wbits { ptest_buf *b; uint32_t word; int n; } wbits;
static void wb(wbits *w, unsigned bit) { if (bit) w->word |= 1u << w->n; if (++w->n == 32) { b_u32(w->b, w->word); w->word = 0; w->n = 0; } }
static void wflush(wbits *w, uint32_t junk) { if (w->n) { w->word |= junk & ~((1u << w->n) - 1); b_u32(w->b, w->word); w->word = 0; w->n = 0; } }

/* a tree over the bytes present: shape 0 a chain (Huffman-like by counts), shape 1 balanced; e[node][bit] */
static int build_tree(const unsigned char *d, size_t n, int shape, uint16_t e[256][2])
{
    unsigned cnt[256] = { 0 };
    for (size_t i = 0; i < n; ++i) cnt[d[i]]++;
    unsigned sym[256], ns = 0;
    for (unsigned v = 0; v < 256; ++v) if (cnt[v]) sym[ns++] = v;
    if (ns < 2) return 0;
    /* items: leaves (value < 256) and nodes (256 + index); combine two at a time */
    unsigned item[512], wt[512], ni = 0, t = 0;
    for (unsigned i = 0; i < ns; ++i) { item[ni] = sym[i]; wt[ni] = cnt[sym[i]]; ni++; }
    while (ni > 1) {
        unsigned a = 0, b = 1;
        if (shape == 0) {   /* the two lightest */
            for (unsigned i = 0; i < ni; ++i) if (wt[i] < wt[a]) a = i;
            b = a == 0 ? 1 : 0;
            for (unsigned i = 0; i < ni; ++i) if (i != a && wt[i] < wt[b]) b = i;
        }
        e[t][0] = (uint16_t)item[a]; e[t][1] = (uint16_t)item[b];
        unsigned nw = wt[a] + wt[b];
        unsigned hi = a > b ? a : b, lo = a > b ? b : a;
        item[hi] = item[ni - 1]; wt[hi] = wt[ni - 1]; ni--;
        item[lo] = 256 + t; wt[lo] = nw;
        if (shape == 1) { unsigned x = item[lo], y = wt[lo]; item[lo] = item[ni - 1]; wt[lo] = wt[ni - 1]; item[ni - 1] = x; wt[ni - 1] = y; }
        t++;
    }
    return (int)t;   /* the root is node t - 1 */
}

static void put_block(ptest_buf *o, const unsigned char *d, size_t n, int shape, uint32_t junk)
{
    uint16_t e[256][2];
    int t = build_tree(d, n, shape, e);
    b_u32(o, (uint32_t)n);
    wbits w = { o, 0, 0 };
    for (int i = 0; i < 8; ++i) wb(&w, ((unsigned)t >> i) & 1);
    for (int i = 0; i < t; ++i) for (int k = 0; k < 2; ++k) for (int c = 0; c < 9; ++c) wb(&w, (e[i][k] >> c) & 1);
    /* codes: the path from the root to each leaf */
    for (size_t i = 0; i < n; ++i) {
        unsigned path[256], pl = 0, target = d[i];
        /* find target by walking up: parent search */
        for (;;) {
            int found = 0;
            for (int nd = 0; nd < t && !found; ++nd)
                for (int k = 0; k < 2; ++k)
                    if (e[nd][k] == target) { path[pl++] = (unsigned)k; target = 256u + (unsigned)nd; found = 1; break; }
            if (target == 256u + (unsigned)(t - 1)) break;
        }
        while (pl) wb(&w, path[--pl]);
    }
    wflush(&w, junk);
}

/* a block of one byte value whose tree has it at both leaves: valid for the stub, no code from this coder */
static void put_twin(ptest_buf *o, unsigned char v, size_t n, uint32_t junk)
{
    b_u32(o, (uint32_t)n);
    wbits w = { o, 0, 0 };
    for (int i = 0; i < 8; ++i) wb(&w, (1u >> i) & 1);
    for (int k = 0; k < 2; ++k) for (int c = 0; c < 9; ++c) wb(&w, ((unsigned)v >> c) & 1);
    for (size_t i = 0; i < n; ++i) wb(&w, (unsigned)(i & 1));
    wflush(&w, junk);
}

/* ---- a packed program ------------------------------------------------------------------------------------------------ */

typedef struct sec { const unsigned char *d; size_t n; int kind; /* 0 tree shape 0, 1 shape 1, 2 fill, 3 twin */ } sec;

static void make(ptest_buf *a, const sec *S, int ns, const unsigned char *rel, size_t reln, size_t tail, uint32_t magic, int sig)
{
    static const char *const names[4] = { ".text", ".rdata", ".data", ".dllent" };
    ppe_make(a, 4, 600, names);
    size_t E = a->n;
    unsigned char *st = a->p + 0x400;   /* the first section's raw data: the stub's head */
    st[0] = 0xE9; st[1] = 0xA5; st[2] = st[3] = st[4] = 0;
    p32(st + 5, 0x1001a1f4); p32(st + 9, 0x1001a1f0); p32(st + 13, 0xffffffff); p32(st + 17, (uint32_t)E);
    memcpy(st + 21, sig ? "EXE/DLL Compression/Decompression\r\n" : "EXE/DLL Compressior/Decompression\r\n", 35);
    b_u32(a, magic); b_u32(a, (uint32_t)ns); b_u32(a, 0x16710); b_u32(a, (uint32_t)reln);
    for (int i = 0; i < ns; ++i) { b_u32(a, (uint32_t)i); b_u32(a, 0x60000020); }
    for (int i = 0; i < ns; ++i) {
        uint32_t junk = (uint32_t)ps_rnd();
        if (S[i].kind == 2) { b_u32(a, (uint32_t)S[i].n); b_u32(a, (uint32_t)S[i].d[0] << 8 | 0xAB0000u); }
        else if (S[i].kind == 3) put_twin(a, S[i].d[0], S[i].n, junk);
        else put_block(a, S[i].d, S[i].n, S[i].kind, junk);
    }
    put_block(a, rel, reln, 0, 0x5a5a5a5a);
    for (size_t i = 0; i < tail; ++i) b_u8(a, (unsigned)(i * 7 + 1));
}

/* the record's segments by kind (segrec.h's table: kind, arg, n, then c_n and r_n as the kind has them) */
static int kinds(const ptest_buf *r, unsigned cnt[8])
{
    memset(cnt, 0, 8 * sizeof cnt[0]);
    if (r->n < SR_TRAILER) return 0;
    const unsigned char *t = r->p + r->n - SR_TRAILER;
    uint64_t ns = 0, at = 0, len = 0;
    for (int i = 7; i >= 0; --i) { ns = ns << 8 | t[24 + i]; at = at << 8 | t[32 + i]; len = len << 8 | t[40 + i]; }
    if (at + len > r->n) return 0;
    size_t i = 0;
    for (uint64_t k = 0; k < ns; ++k) {
        uint64_t kind, v;
        if (sr_get_v(r->p + at, (size_t)len, &i, &kind) || sr_get_v(r->p + at, (size_t)len, &i, &v) || sr_get_v(r->p + at, (size_t)len, &i, &v)) return 0;
        if (kind >= SR_KEEP && sr_get_v(r->p + at, (size_t)len, &i, &v)) return 0;
        if (kind >= SR_CODED && sr_get_v(r->p + at, (size_t)len, &i, &v)) return 0;
        cnt[kind < 8 ? kind : 7]++;
    }
    return 1;
}

static void check(const char *label, const ptest_buf *a, const sec *S, int ns, const unsigned char *rel, size_t reln, int kept)
{
    ptest_buf c, r;
    CHECK(ps_recognise(P, a->p, a->n) == 1);
    if (!ps_round_trip(P, label, a->p, a->n, &c, &r, 80)) return;
    listing l; char err[256] = "";
    CHECK(ps_list(P, a->p, a->n, &l, err) == VG_OK && l.order_ok);
    const lmember *m = ps_find(&l, "stub.exe");
    CHECK(m && m->size == 0x400 + 4 * 0x400 && m->at == 0 && memcmp(c.p, a->p, (size_t)m->size) == 0);
    CHECK(ps_find(&l, "section0.text") != NULL);
    m = ps_find(&l, "relocations.bin");
    CHECK(m && m->size == reln && memcmp(c.p + m->at, rel, reln) == 0);
    /* the blocks' bytes in order after the stub */
    size_t at = 0x400 + 4 * 0x400;
    for (int i = 0; i < ns; ++i) {
        int same = 1;
        if (S[i].kind == 2 || S[i].kind == 3) { for (size_t k = 0; k < S[i].n; ++k) if (c.p[at + k] != S[i].d[0]) same = 0; }
        else same = memcmp(c.p + at, S[i].d, S[i].n) == 0;
        CHECK(same);
        at += S[i].n;
    }
    CHECK(l.n == (size_t)ns + 2);
    fprintf(stderr, "%s: %zu bytes, content %zu, record %zu\n", label, a->n, c.n, r.n);
    unsigned cnt[8];
    CHECK(kinds(&r, cnt) && cnt[SR_KEEP] == (unsigned)kept && cnt[SR_STORED] == 1 && cnt[SR_CODED] + cnt[SR_CODED + 1] + cnt[SR_KEEP] == (unsigned)ns + 1);
    ps_hostile_record(P, &c, &r, a->n, r.n, 150);
    ps_free_listing(&l);
    free(c.p); free(r.p);
}

static void cases(void)
{
    unsigned char *text = ps_bytes(30000, 0), *rnd = ps_bytes(5000, 1), *rel = ps_bytes(700, 0), z = 0, x = 0x77;
    for (size_t i = 0; i < 30000; i += 97) text[i] = (unsigned char)(i * 13);
    sec S[4] = { { text, 30000, 0 }, { rnd, 5000, 1 }, { &z, 4096, 2 }, { text + 5, 2000, 0 } };
    ptest_buf a;
    make(&a, S, 4, rel, 700, 0, 0x04181996u, 1);
    check("four sections", &a, S, 4, rel, 700, 0);
    ps_hostile_container(P, a.p, a.n, a.n, 200);
    /* damaged: a tree child past the tree (the first block's first entry made 256 + 255) */
    {
        size_t blk = 0x400 + 4 * 0x400 + 16 + 8 * 4;   /* the first block */
        ptest_buf d = { 0 }; b_put(&d, a.p, a.n);
        /* entry 0's 9 bits start at bit 8 of the block's second word */
        uint32_t w = (uint32_t)d.p[blk + 4] | (uint32_t)d.p[blk + 5] << 8 | (uint32_t)d.p[blk + 6] << 16 | (uint32_t)d.p[blk + 7] << 24;
        w = (w & ~(0x1FFu << 8)) | (511u << 8);
        p32(d.p + blk + 4, w);
        listing l; char err[256] = "";
        CHECK(ps_list(P, d.p, d.n, &l, err) == VG_ERR && strstr(err, "does not decode"));
        free(d.p);
    }
    /* not this format: the stub's text changed; the overlay's magic changed */
    {
        ptest_buf b;
        make(&b, S, 4, rel, 700, 0, 0x04181996u, 0);
        CHECK(ps_recognise(P, b.p, b.n) == 0);
        free(b.p);
        make(&b, S, 4, rel, 700, 0, 0x04181997u, 1);
        CHECK(ps_recognise(P, b.p, b.n) == 0);
        free(b.p);
        make(&b, S, 4, rel, 700, 0, 0x04181996u, 1);
        b.p[0x400] = 0x90;   /* no jump to the decoder before the stub's head */
        CHECK(ps_recognise(P, b.p, b.n) == 0);
        free(b.p);
    }
    free(a.p);
    /* a twin-leaf block (kept as it is) and bytes after the last block */
    sec T[2] = { { text, 20000, 1 }, { &x, 3000, 3 } };
    make(&a, T, 2, rel, 300, 13, 0x04181996u, 1);
    check("a kept block, a tail", &a, T, 2, rel, 300, 1);
    free(a.p);
    /* a block whose bits end at a word's end: 8 + 18 t + codes = 32 k (two values, one bit each: t = 1, 8 + 18 + n) */
    {
        unsigned char ab[38];
        for (int i = 0; i < 38; ++i) ab[i] = (unsigned char)(i % 3 ? 'a' : 'b');
        sec U[1] = { { ab, 38, 0 } };
        make(&a, U, 1, rel, 50, 0, 0x04181996u, 1);
        check("a block ending at a word's end", &a, U, 1, rel, 50, 0);
        free(a.p);
    }
    free(text); free(rnd); free(rel);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 40)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a, n, &l, err) == VG_OK && l.order_ok);
        fprintf(stderr, "%s: %zu bytes, %zu members, content %zu, record %zu (%.2f%%):", path, n, l.n, c.n, r.n, 100.0 * (double)r.n / (double)n);
        for (size_t i = 0; i < l.n; ++i) fprintf(stderr, " %s %llu", l.m[i].path, (unsigned long long)l.m[i].size);
        fprintf(stderr, "\n");
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("NEOLITE", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) cases();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
