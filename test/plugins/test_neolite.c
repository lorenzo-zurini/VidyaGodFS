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
#include "pd64.h"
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
    b_u32(a, magic); b_u32(a, (uint32_t)ns); b_u32(a, 0x16710); b_u32(a, rel ? (uint32_t)reln : 0);   /* (rel NULL: an EXE, no relocation block) */
    for (int i = 0; i < ns; ++i) { b_u32(a, (uint32_t)i); b_u32(a, 0x60000020); }
    for (int i = 0; i < ns; ++i) {
        uint32_t junk = (uint32_t)ps_rnd();
        if (S[i].kind == 2) { b_u32(a, (uint32_t)S[i].n); b_u32(a, (uint32_t)S[i].d[0] << 8 | 0xAB0000u); }
        else if (S[i].kind == 3) put_twin(a, S[i].d[0], S[i].n, junk);
        else put_block(a, S[i].d, S[i].n, S[i].kind, junk);
    }
    if (rel) put_block(a, rel, reln, 0, 0x5a5a5a5a);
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
        unsigned cnt[8];
        CHECK(kinds(&r, cnt) && cnt[SR_KEEP] == 0 && cnt[SR_RAW] <= 3);
        fprintf(stderr, "%s: %zu bytes, %zu members, content %zu, record %zu (%.2f%%), segments raw %u stored %u kept %u coded %u+%u:", path, n, l.n, c.n, r.n,
                100.0 * (double)r.n / (double)n, cnt[SR_RAW], cnt[SR_STORED], cnt[SR_KEEP], cnt[SR_CODED], cnt[SR_CODED + 1]);
        for (size_t i = 0; i < l.n; ++i) fprintf(stderr, " %s %llu", l.m[i].path, (unsigned long long)l.m[i].size);
        fprintf(stderr, "\n");
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

/* ---- version 2: NeoLite 2.x ------------------------------------------------------------------------------------ */

/* a NeoLite 2 program: sections .text (raw pointer 0, as NeoLite leaves it), .rsrc, .neolit (the stub); the overlay:
 * header, table, blob 0 (a stored block and an LZ block), blob 1 (an LZ block), two Deflate64 sections, 2 bytes after */
static void make2(ptest_buf *a, const unsigned char *s0, size_t n0, const unsigned char *s1, size_t n1, int damage)
{
    memset(a, 0, sizeof *a);
    const char *names[3] = { ".text", ".rsrc", ".neolit" };
    b_u8(a, 'M'); b_u8(a, 'Z'); b_zeros(a, 58); b_u32(a, 64);
    b_put(a, "PE\0\0", 4);
    b_u16(a, 0x14c); b_u16(a, 3); b_u32(a, 0); b_u32(a, 0); b_u32(a, 0); b_u16(a, 224); b_u16(a, 0x10f);
    b_u16(a, 0x10b); b_zeros(a, 90); b_u32(a, 16); b_zeros(a, 128);
    for (int i = 0; i < 3; ++i) {
        char nm[8] = { 0 }; memcpy(nm, names[i], strlen(names[i])); b_put(a, nm, 8);
        if (i == 0) { b_u32(a, 0x20000); b_u32(a, 0x1000); b_u32(a, 0x20000); b_u32(a, 0); }
        else if (i == 1) { b_u32(a, 0x200); b_u32(a, 0x21000); b_u32(a, 0x200); b_u32(a, 0x400); }
        else { b_u32(a, 0x3000); b_u32(a, 0x22000); b_u32(a, 0x300); b_u32(a, 0x600); }
        b_zeros(a, 16);
    }
    b_zeros(a, 0x400 - a->n);
    for (int k = 0; k < 0x200; ++k) b_u8(a, (unsigned)(k * 7));            /* .rsrc */
    for (int k = 0; k < 0x300; ++k) b_u8(a, (unsigned)"stub"[k % 4] ^ 0x5a);   /* .neolit */
    /* blobs */
    unsigned char *bl0 = ps_bytes(1500, 0), *bl1 = ps_bytes(700, 0);
    ptest_buf B0 = { 0 }, B1 = { 0 }, L = { 0 };
    pnlz *z = calloc(1, sizeof *z);
    /* blob 0: 100 stored bytes, then an LZ block of the rest (literals and a match) */
    b_u16(&B0, 99); b_put(&B0, bl0, 100);
    z->b = &L;
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 255); pn_lits(z, bl0 + 100, 280);
    memcpy(bl0 + 380, bl0 + 100, 20);
    pn_nib(z, 15); pn_bit(z, 0); pn_nib(z, 7); pn_bit(z, 0); pn_byte(z, pn_idx(z, 0)); pn_match_done(z, 20);
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 255); pn_lits(z, bl0 + 400, 280);
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 255); pn_lits(z, bl0 + 680, 280);
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 255); pn_lits(z, bl0 + 960, 280);
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 260 - 25); pn_lits(z, bl0 + 1240, 260);
    pn_end(z);
    b_u16(&B0, 0x8000 | (unsigned)(L.n + 3)); b_put(&B0, L.p, L.n); b_put(&B0, "abc", 3);   /* (3 bytes after its stream) */
    free(L.p); memset(&L, 0, sizeof L); memset(z, 0, sizeof *z); z->b = &L;
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 255); pn_lits(z, bl1, 280);
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 0); pn_byte(z, 255); pn_lits(z, bl1 + 280, 280);
    pn_nib(z, 14); pn_nib(z, 15); pn_lits(z, bl1 + 560, 24);
    memcpy(bl1 + 584, bl1 + 3, 116);
    pn_nib(z, 15); pn_bit(z, 1); pn_bit(z, 1); pn_byte(z, 116 - 29); pn_bit(z, 0); pn_byte(z, pn_idx(z, 3)); pn_match_done(z, 116);
    pn_end(z);
    if (damage == 1) L.p[0] ^= 0x0f;   /* (the first opcode changed: the blob no longer decodes as it should) */
    b_u16(&B1, 0x8000 | (unsigned)L.n); b_put(&B1, L.p, L.n);
    /* sections: Deflate64 fixed blocks */
    ptest_buf S0 = { 0 }, S1 = { 0 };
    pcodes LC, DC; p_fixed(&LC, &DC);
    ptok *t = malloc(sizeof *t * (n0 + n1 + 10));
    size_t nt = 0;
    for (size_t k = 0; k < n0; ++k) { t[nt].lit = s0[k]; nt++; }
    pbw w = { &S0, 0, 0 }; pbw_put(&w, 1, 1); pbw_put(&w, 1, 2); p_tokens(&w, &LC, &DC, t, nt); pbw_align(&w, 0);
    nt = 0;
    for (size_t k = 0; k < 10; ++k) { t[nt].lit = s1[k]; nt++; }
    t[nt].lit = -1; t[nt].len = (int)n1 - 10; t[nt].dist = 10; nt++;
    pbw w1 = { &S1, 0, 0 }; pbw_put(&w1, 1, 1); pbw_put(&w1, 1, 2); p_tokens(&w1, &LC, &DC, t, nt); pbw_align(&w1, 0);
    /* the overlay */
    b_u32(a, 0x04181996u); b_u32(a, 0x5000); b_u32(a, 0x1970); b_u32(a, damage == 3 ? 1400 : 1500);   /* (3: blocks past it) */ b_u32(a, 0x3000); b_u32(a, 700); b_u32(a, 0);
    b_u32(a, 2); b_zeros(a, 0x54 - 32);
    b_u32(a, 0); b_u32(a, 0x60000020); b_u32(a, (uint32_t)n0); b_u32(a, (uint32_t)S0.n);
    b_u32(a, 1); b_u32(a, 0x40000040); b_u32(a, (uint32_t)n1); b_u32(a, (uint32_t)S1.n + (damage == 2 ? 1 : 0));
    b_put(a, B0.p, B0.n); b_put(a, B1.p, B1.n); b_put(a, S0.p, S0.n); b_put(a, S1.p, S1.n);
    b_u8(a, 0xee); b_u8(a, 0x11);
    free(t); free(B0.p); free(B1.p); free(L.p); free(S0.p); free(S1.p); free(z); free(bl0); free(bl1);
}

static void case_v2(void)
{
    const vg_plugin *P2 = vg_plugin_find("NEOLITE", 2);
    CHECK(P2 != NULL && P2 != P);
    if (!P2) return;
    unsigned char *s0 = ps_bytes(5000, 0), *s1 = malloc(3000);
    for (int k = 0; k < 3000; ++k) s1[k] = (unsigned char)"0123456789"[k % 10];
    ptest_buf a, c, r;
    make2(&a, s0, 5000, s1, 3000, 0);
    CHECK(ps_recognise(P2, a.p, a.n) == 1 && ps_recognise(P, a.p, a.n) == 0);
    if (ps_round_trip(P2, "NeoLite 2", a.p, a.n, &c, &r, 80)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 5);
        CHECK(ps_member_is(&l, "section0.text", c.p, s0, 5000) && ps_member_is(&l, "section1.rsrc", c.p, s1, 3000));
        const lmember *m = ps_find(&l, "stub.stage2.0.bin");
        CHECK(m && m->size == 1500 && ps_find(&l, "stub.stage2.1.bin") && ps_find(&l, "stub.stage2.1.bin")->size == 700);
        CHECK(ps_find(&l, "stub.exe") && ps_find(&l, "stub.exe")->size == 0x900);
        unsigned cnt[8];
        CHECK(kinds(&r, cnt) && cnt[SR_KEEP] == 0 && cnt[SR_CODED] == 2 && cnt[SR_CODED + 1] == 2 && cnt[SR_RAW] == 2);
        fprintf(stderr, "NeoLite 2: %zu bytes, content %zu, record %zu\n", a.n, c.n, r.n);
        ps_hostile_record(P2, &c, &r, a.n, r.n, 200);
        /* version 1 cannot open version 2's record; version 2 still reads version 1's files and records */
        ptest_mem cm, rm; vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        char e2[256];
        CHECK(P->encoded_size(&cr, &rr, e2, sizeof e2) == UINT64_MAX);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P2, a.p, a.n, a.n, 300);
    free(a.p);
    /* a blob that does not decode is kept raw and not listed; a section whose coded size is one more than its stream:
     * its stream does not end there, so it is kept raw too */
    for (int dmg = 1; dmg <= 3; ++dmg) {
        make2(&a, s0, 5000, s1, 3000, dmg);
        char err[256] = "";
        listing l;
        if (dmg != 2) { CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_ERR); }
        else {
            CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.n == 4 && !ps_find(&l, "section1.rsrc"));
            ps_free_listing(&l);
            CHECK(ps_round_trip(P2, "NeoLite 2, a section kept raw", a.p, a.n, &c, &r, 20));
            free(c.p); free(r.p);
        }
        free(a.p);
    }
    /* a version 1 file through version 2: the same record as version 1's */
    {
        unsigned char *text = ps_bytes(30000, 0), *rel = ps_bytes(700, 0);
        sec S[2] = { { text, 30000, 0 }, { text + 9, 4000, 1 } };
        make(&a, S, 2, rel, 700, 0, 0x04181996u, 1);
        ptest_buf c1, r1, c2, r2;
        char err[256];
        CHECK(ps_decode(P, a.p, a.n, &c1, &r1, err) == VG_OK && ps_round_trip(P2, "version 1 through version 2", a.p, a.n, &c2, &r2, 20));
        CHECK(r1.n == r2.n && memcmp(r1.p, r2.p, r1.n) == 0 && c1.n == c2.n);
        free(c1.p); free(r1.p); free(c2.p); free(r2.p); free(a.p); free(text); free(rel);
    }
    free(s0); free(s1);
}

/* version 3: the sections by the model of NeoLite 2's encoder (d64m.h) when it is the smaller record */
static void case_v3(void)
{
    const vg_plugin *P2 = vg_plugin_find("NEOLITE", 2), *P3 = vg_plugin_find("NEOLITE", 3);
    CHECK(P2 != NULL && P3 != NULL);
    if (!P2 || !P3) return;
    unsigned char *s0 = ps_bytes(5000, 1), *s1 = malloc(3000);   /* (noise: all literals, as the model predicts) */
    for (int k = 0; k < 3000; ++k) s1[k] = (unsigned char)"0123456789"[k % 10];
    ptest_buf a, c, r, c2, r2;
    make2(&a, s0, 5000, s1, 3000, 0);
    CHECK(ps_recognise(P3, a.p, a.n) == 1);
    char err[256] = "";
    if (ps_round_trip(P3, "NeoLite 2 through version 3", a.p, a.n, &c, &r, 60) && ps_decode(P2, a.p, a.n, &c2, &r2, err) == VG_OK) {
        unsigned cnt[8];
        /* both sections' streams by the model (their tokens are the model's: literals, then the longest match) */
        CHECK(kinds(&r, cnt) && cnt[SR_CODED + 2] == 2 && cnt[SR_CODED + 1] == 0 && cnt[SR_CODED] == 2);
        CHECK(r.n + 300 < r2.n && c.n == c2.n && memcmp(c.p, c2.p, c.n) == 0);
        fprintf(stderr, "NeoLite 2 through version 3: record %zu (version 2: %zu)\n", r.n, r2.n);
        ps_hostile_record(P3, &c, &r, a.n, r.n, 200);
        /* version 2 cannot open version 3's record; version 3 reads version 2's */
        ptest_mem cm, rm, rm2; vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n), rr2 = ptest_reader(&rm2, r2.p, r2.n);
        char e2[256];
        CHECK(P2->encoded_size(&cr, &rr, e2, sizeof e2) == UINT64_MAX);
        CHECK(P3->encoded_size(&cr, &rr2, e2, sizeof e2) == a.n);
        free(c.p); free(r.p); free(c2.p); free(r2.p);
    }
    free(a.p);
    /* a section's stream that the model gets mostly wrong (another encoder's: a match where the model sees a literal):
     * still made again exactly, by its tokens or its corrections */
    {
        unsigned char *s2 = malloc(6000);
        for (int k = 0; k < 6000; ++k) s2[k] = (unsigned char)(k < 3000 ? "abcdefghij"[k % 7] : s2[k - 2999]);
        make2(&a, s2, 6000, s1, 3000, 0);
        CHECK(ps_round_trip(P3, "another encoder's sections", a.p, a.n, &c, &r, 30));
        free(c.p); free(r.p); free(a.p); free(s2);
    }
    free(s0); free(s1);
}

/* ---- version 4: no relocation block when the header's relocation size is 0 ------------------------------------- */

/* the whole container made again by plugin Q from content and record made by another version */
static int closes(const vg_plugin *Q, const ptest_buf *c, const ptest_buf *r, const unsigned char *a, size_t n)
{
    char err[256] = "";
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c->p, c->n), rr = ptest_reader(&rm, r->p, r->n);
    if (Q->encoded_size(&cr, &rr, err, sizeof err) != n) return 0;
    void *e = Q->encoder_open(&cr, &rr, err, sizeof err);
    if (!e) return 0;
    unsigned char *out = malloc(n);
    int ok = out && Q->encode(e, 0, out, n, err, sizeof err) == VG_OK && memcmp(out, a, n) == 0;
    free(out);
    Q->encoder_close(e);
    return ok;
}

static void case_v4(void)
{
    const vg_plugin *P1 = vg_plugin_find("NEOLITE", 1), *P2 = vg_plugin_find("NEOLITE", 2), *P3 = vg_plugin_find("NEOLITE", 3),
                    *P4 = vg_plugin_find("NEOLITE", 4);
    CHECK(P1 && P2 && P3 && P4 && P4 != P3);
    if (!P1 || !P2 || !P3 || !P4) return;
    unsigned char *text = ps_bytes(9000, 0), *rnd = ps_bytes(2000, 1), *rel = ps_bytes(700, 0), z = 0;
    sec S[3] = { { text, 9000, 0 }, { rnd, 2000, 1 }, { &z, 2048, 2 } };
    ptest_buf a, c, r;
    listing l;
    char err[256] = "";
    /* an EXE: relocation size 0 and the file ends with the last section's block (MechWarrior 2's netmech.exe) */
    make(&a, S, 3, NULL, 0, 0, 0x04181996u, 1);
    CHECK(ps_recognise(P4, a.p, a.n) == 1 && ps_recognise(P1, a.p, a.n) == 1);
    CHECK(ps_list(P1, a.p, a.n, &l, err) == VG_ERR && strstr(err, "block 3 is past the end"));
    CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_ERR && ps_list(P3, a.p, a.n, &l, err) == VG_ERR);
    CHECK(ps_decode(P3, a.p, a.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    if (ps_round_trip(P4, "an EXE with no relocation block", a.p, a.n, &c, &r, 60)) {
        CHECK(ps_list(P4, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 4);
        CHECK(ps_find(&l, "relocations.bin") == NULL && ps_find(&l, "stub.exe") && ps_find(&l, "stub.exe")->size == 0x400 + 4 * 0x400);
        CHECK(ps_member_is(&l, "section0.text", c.p, text, 9000) && ps_member_is(&l, "section1.rdata", c.p, rnd, 2000));
        const lmember *m = ps_find(&l, "section2.data");
        int zeros = m && m->size == 2048;
        for (size_t k = 0; zeros && k < 2048; ++k) if (c.p[m->at + k]) zeros = 0;
        CHECK(zeros);
        CHECK(c.n == 0x400 + 4 * 0x400 + 9000 + 2000 + 2048);
        unsigned cnt[8];
        CHECK(kinds(&r, cnt) && cnt[SR_STORED] == 1 && cnt[SR_RAW] == 1 && cnt[SR_CODED] == 2 && cnt[SR_CODED + 1] == 1 && cnt[SR_KEEP] == 0);
        /* the record is NEOLITE/1's layout: version 1's encoder closes it */
        CHECK(closes(P1, &c, &r, a.p, a.n) && closes(P3, &c, &r, a.p, a.n));
        ps_hostile_record(P4, &c, &r, a.n, r.n, 150);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P4, a.p, a.n, a.n, 150);
    /* the same with bytes after the last block: they are the tail, not a relocation block */
    free(a.p);
    make(&a, S, 3, NULL, 0, 9, 0x04181996u, 1);
    if (ps_round_trip(P4, "an EXE with 9 bytes after", a.p, a.n, &c, &r, 20)) {
        CHECK(ps_list(P4, a.p, a.n, &l, err) == VG_OK && l.n == 4 && !ps_find(&l, "relocations.bin"));
        unsigned cnt[8];
        CHECK(kinds(&r, cnt) && cnt[SR_RAW] == 2);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a.p);
    /* a DLL: version 4 decodes it to version 3's content and record, byte for byte */
    make(&a, S, 3, rel, 700, 0, 0x04181996u, 1);
    {
        ptest_buf c3, r3;
        CHECK(ps_decode(P3, a.p, a.n, &c3, &r3, err) == VG_OK);
        if (ps_round_trip(P4, "a DLL", a.p, a.n, &c, &r, 20)) {
            CHECK(c.n == c3.n && memcmp(c.p, c3.p, c.n) == 0 && r.n == r3.n && memcmp(r.p, r3.p, r.n) == 0);
            CHECK(ps_list(P4, a.p, a.n, &l, err) == VG_OK && l.n == 5 && ps_member_is(&l, "relocations.bin", c.p, rel, 700));
            ps_free_listing(&l);
            free(c.p); free(r.p);
        }
        free(c3.p); free(r3.p);
    }
    /* the header's relocation size not the block's: version 3 takes it, version 4 refuses it */
    {
        size_t E = 0x400 + 4 * 0x400;
        CHECK(a.p[E] == 0x96 && a.p[E + 12] == (700 & 255));
        p32(a.p + E + 12, 699);
        CHECK(ps_list(P3, a.p, a.n, &l, err) == VG_OK);
        ps_free_listing(&l);
        CHECK(ps_list(P4, a.p, a.n, &l, err) == VG_ERR && strstr(err, "the header says 699"));
        CHECK(ps_decode(P4, a.p, a.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        p32(a.p + E + 12, 0);   /* 0 with a relocation block there: its bytes are the tail */
        if (ps_round_trip(P4, "a relocation block the header does not count", a.p, a.n, &c, &r, 20)) {
            CHECK(ps_list(P4, a.p, a.n, &l, err) == VG_OK && l.n == 4 && !ps_find(&l, "relocations.bin"));
            ps_free_listing(&l);
            free(c.p); free(r.p);
        }
    }
    free(a.p);
    free(text); free(rnd); free(rel);
    fprintf(stderr, "version 4: an EXE with no relocation block, a DLL as version 3, a relocation size not the block's\n");
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("NEOLITE", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) { cases(); case_v2(); case_v3(); case_v4(); }
    if (argc > 1) { P = vg_plugin_find("NEOLITE", getenv("NEOLITE_VERSION") ? (uint32_t)atoi(getenv("NEOLITE_VERSION")) : 4); CHECK(P != NULL); if (!P) return PTEST_DONE(); }
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
