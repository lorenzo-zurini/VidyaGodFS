/* test_dbpf.c - the DBPF plugin (src/plugins/dbpf.c): Maxis's DBPF 1.0 files (SimCity 4).
 *
 * Synthetic files built here as SimCity 4's are (the 96-byte header, resources, a hole, the index of 20-byte entries,
 * and the directory of compressed resources): stored resources, QFS resources (a RefPack writer's streams, literals and
 * every match kind) made again exactly from their opcodes, two resources of one range, a resource of one TGI twice
 * ("~2"); a damaged stream kept RAW, still made again; refused: an index of another version, a resource past the end,
 * overlapping resources; random damage and damaged records never crash.
 *
 * VERSION 2 (arc-refpack, 12-28): the same file with its QFS streams made by Maxis's encoder (refpackx.h's RPX_TOEND)
 * is made again with a record of layout only (record_kept 0); the test's own writer (a chain depth of 64, the longest
 * match: another encoder) and the damaged stream are refused; EA's library variant is made again too (any variant of
 * refpackx.h is exact, the record names it); DBPF 1's exact file (stored only) is DBPF 2's too.
 *
 *   vgfs_ptest_dbpf                the synthetic tests
 *   vgfs_ptest_dbpf FILE…          real files: listed, decoded and made again bit for bit
 */
#include "pxseg.h"
#include "refpackx.h"

static int rp_variant;   /* nonzero: refpack() writes refpackx.h's variant's stream instead of the writer's own */

static void b_put(ptest_buf *b, const void *p, size_t n) { if (n) ptest_buf_write(b, p, n); }
static void b_u8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; b_put(b, &c, 1); }
static void b_u32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) b_u8(b, (v >> (8 * i)) & 255); }
static void b_zeros(ptest_buf *b, size_t n) { for (size_t i = 0; i < n; ++i) b_u8(b, 0); }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static unsigned char *ps_bytes(size_t n, int random)
{
    unsigned char *p = malloc(n ? n : 1);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; p[i] = random ? (unsigned char)s : (unsigned char)("region city zone "[(i * 3 + i / 77) % 17]); }
    return p;
}

/* ---- a RefPack writer (greedy, hash chains) -------------------------------------------------------------------- */

static unsigned rp_kinds[5];   /* literal runs, 2-, 3-, 4-byte matches, the end */

static void rp_lits(ptest_buf *b, const unsigned char *p, size_t *L)
{
    while (*L > 3) {
        size_t k = *L & ~(size_t)3;
        if (k > 112) k = 112;
        b_u8(b, 0xE0 + (unsigned)((k - 4) / 4));
        b_put(b, p, k);
        p += k;
        *L -= k;
        ++rp_kinds[0];
    }
}

static void refpack(const unsigned char *d, size_t n, ptest_buf *b)
{
    b_u8(b, 0x10); b_u8(b, 0xFB);
    b_u8(b, (unsigned)(n >> 16) & 255); b_u8(b, (unsigned)(n >> 8) & 255); b_u8(b, (unsigned)n & 255);
    if (rp_variant) {
        unsigned char *o = malloc(2 * n + 64);
        size_t m = rpx_encode(d, n, rp_variant, o, 2 * n + 64);
        b_put(b, o, m);
        free(o);
        return;
    }
    enum { HB = 15 };
    int32_t *head = malloc(sizeof *head << HB), *prev = malloc(sizeof *prev * (n + 1));
    for (size_t i = 0; i < (1u << HB); ++i) head[i] = -1;
#define H(p) ((((unsigned)d[p] << 10) ^ ((unsigned)d[(p) + 1] << 5) ^ d[(p) + 2]) & ((1u << HB) - 1))
    size_t i = 0, lit = 0;
    while (i < n) {
        size_t best = 0, bd = 0;
        if (i + 2 < n) {
            int depth = 0;
            for (int32_t c = head[H(i)]; c >= 0 && depth < 64; c = prev[c], ++depth) {
                size_t dist = i - (size_t)c, k = 0;
                if (dist > 131072) break;
                while (i + k < n && k < 1028 && d[c + k] == d[i + k]) ++k;
                if (k > best) { best = k; bd = dist; }
            }
        }
        int ok = best >= 5 || (best >= 4 && bd <= 16384) || (best >= 3 && bd <= 1024);
        if (ok) {
            size_t L = i - lit;
            rp_lits(b, d + lit, &L);
            const unsigned char *lp = d + i - L;
            size_t dd = bd - 1;
            if (best <= 10 && bd <= 1024) { b_u8(b, (unsigned)(((dd >> 8) << 5) | ((best - 3) << 2) | L)); b_u8(b, (unsigned)(dd & 255)); ++rp_kinds[1]; }
            else if (best <= 67 && bd <= 16384) { b_u8(b, 0x80 | (unsigned)(best - 4)); b_u8(b, (unsigned)((L << 6) | (dd >> 8))); b_u8(b, (unsigned)(dd & 255)); ++rp_kinds[2]; }
            else { b_u8(b, 0xC0 | (unsigned)(((dd >> 16) << 4) | (((best - 5) >> 8) << 2) | L)); b_u8(b, (unsigned)((dd >> 8) & 255)); b_u8(b, (unsigned)(dd & 255)); b_u8(b, (unsigned)((best - 5) & 255)); ++rp_kinds[3]; }
            b_put(b, lp, L);
            for (size_t k = 0; k < best; ++k) if (i + k + 2 < n) { unsigned h = H(i + k); prev[i + k] = head[h]; head[h] = (int32_t)(i + k); }
            i += best;
            lit = i;
        } else {
            if (i + 2 < n) { unsigned h = H(i); prev[i] = head[h]; head[h] = (int32_t)i; }
            ++i;
        }
    }
    size_t L = n - lit;
    rp_lits(b, d + lit, &L);
    b_u8(b, 0xFC | (unsigned)L);
    b_put(b, d + n - L, L);
    ++rp_kinds[4];
#undef H
    free(head);
    free(prev);
}

typedef struct dres { uint32_t t, g, i; const unsigned char *d; size_t n; int comp; } dres;

/* bad: 1 index version 8, 2 the last resource past the end, 3 the second resource starting inside the first */
static ptest_buf make_dbpf(const dres *r, int n, int share, int bad)
{
    ptest_buf b = { 0 }, ix = { 0 }, dir = { 0 };
    b_put(&b, "DBPF", 4); b_u32(&b, 1); b_u32(&b, 0);
    b_zeros(&b, 96 - 12);
    uint32_t off[16], sz[16];
    for (int k = 0; k < n; ++k) {
        off[k] = (uint32_t)b.n;
        if (r[k].comp) {
            ptest_buf z = { 0 };
            refpack(r[k].d, r[k].n, &z);
            b_u32(&b, (uint32_t)z.n + 4);
            b_put(&b, z.p, z.n);
            free(z.p);
            b_u32(&dir, r[k].t); b_u32(&dir, r[k].g); b_u32(&dir, r[k].i); b_u32(&dir, (uint32_t)r[k].n);
        } else
            b_put(&b, r[k].d, r[k].n);
        sz[k] = (uint32_t)b.n - off[k];
        if (k == 0) b_zeros(&b, 32);   /* (a hole) */
    }
    const uint32_t dat = (uint32_t)b.n;
    b_put(&b, dir.p, dir.n);
    const uint32_t io = (uint32_t)b.n;
    int extra = share ? 1 : 0;
    /* (the shared entry, not in the directory, comes first: the range is QFS because another entry is) */
    if (share) { b_u32(&ix, 0x12345678); b_u32(&ix, 1); b_u32(&ix, 2); b_u32(&ix, off[0]); b_u32(&ix, sz[0]); }
    for (int k = 0; k < n; ++k) {
        b_u32(&ix, r[k].t); b_u32(&ix, r[k].g); b_u32(&ix, r[k].i);
        b_u32(&ix, off[k] + (bad == 3 && k == 1 ? (uint32_t)-40 : 0)); b_u32(&ix, sz[k] + (bad == 2 && k == n - 1 ? 1000000 : 0));
    }
    b_u32(&ix, 0xE86B1EEFu); b_u32(&ix, 0xE86B1EEFu); b_u32(&ix, 0x286B1F03u); b_u32(&ix, dat); b_u32(&ix, (uint32_t)dir.n);
    b_put(&b, ix.p, ix.n);
    p32(b.p + 32, bad == 1 ? 8 : 7); p32(b.p + 36, (uint32_t)(n + extra + 1)); p32(b.p + 40, io); p32(b.p + 44, (uint32_t)ix.n);
    p32(b.p + 48, 1); p32(b.p + 52, off[0] + sz[0]); p32(b.p + 56, 32);
    free(ix.p); free(dir.p);
    return b;
}

/* one decode, its result (err: its message) */
static int decode_once(const unsigned char *a, size_t n, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    ptest_buf c = { 0 }, rb = { 0 };
    vg_writer cw = ptest_writer(&c), rw = ptest_writer(&rb);
    err[0] = 0;
    int rc = P->decode(&r, &cw, &rw, err, 256);
    free(c.p); free(rb.p);
    return rc;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DBPF", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    unsigned char *a = ps_bytes(40000, 0), *b = ps_bytes(3000, 1), *c0 = ps_bytes(70000, 0);
    for (size_t k = 0; k < 70000; ++k) c0[k] = (unsigned char)("lot exemplar prop building zone "[(k * 5 + k / 1000) % 32]);
    const dres r[4] = { { 0x6534284A, 0x1, 0x100, a, 40000, 1 }, { 0xCA63E2A3, 0x4A5E8EF6, 0x7, b, 3000, 0 },
                      { 0x6534284A, 0x1, 0x101, c0, 70000, 1 }, { 0x6534284A, 0x1, 0x100, b, 1000, 0 } };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_dbpf(r, 4, 1, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok);
        CHECK(round_trip("dbpf", x.p, x.n, NULL, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "6534284A-00000001-00000100", a, 40000));
        CHECK(member_is(&l, &cont, "CA63E2A3-4A5E8EF6-00000007", b, 3000));
        CHECK(member_is(&l, &cont, "6534284A-00000001-00000101", c0, 70000));
        CHECK(member_is(&l, &cont, "6534284A-00000001-00000100~2", b, 1000));
        CHECK(member_is(&l, &cont, "12345678-00000001-00000002", a, 40000));
        CHECK(rp_kinds[0] && rp_kinds[1] && rp_kinds[2] && rp_kinds[4]);
        CHECK(cont.n < 40000 + 3000 + 70000 + 1000 + 200);
        fuzz(x.p, x.n, NULL, 100);
        free_listing(&l); free(cont.p); free(rec.p);
        /* a damaged stream (a copy reaching before the start): RAW, still made again */
        x.p[96 + 4 + 5] = 0x7F; x.p[96 + 4 + 6] = 0xFF;
        CHECK(round_trip("dbpf-damaged", x.p, x.n, NULL, &cont, &rec, 50));
        free(cont.p); free(rec.p); free(x.p);
    }
    for (int bad = 1; bad <= 3; ++bad) {
        static const char *why[4] = { "", "index other than 7.0", "outside the file", "overlap" };
        ptest_buf x = make_dbpf(r, 3, 0, bad);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, why[bad]));
        if (!strstr(err, why[bad])) fprintf(stderr, "  bad %d: %s\n", bad, err);
        free_listing(&l); free(x.p);
    }
    /* ---- version 2 ---- */
    const vg_plugin *P1 = P;
    P = vg_plugin_find("DBPF", 2);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    {
        rp_variant = RPX_TOEND;
        ptest_buf x = make_dbpf(r, 4, 1, 0);
        CHECK(round_trip("dbpf2", x.p, x.n, NULL, &cont, &rec, 100));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK);
        CHECK(member_is(&l, &cont, "6534284A-00000001-00000101", c0, 70000));
        free_listing(&l);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, rec.p, rec.n);
        CHECK(P->record_kept(&rr) == 0 && rec.n < 600);
        free(cont.p); free(rec.p);
        fuzz(x.p, x.n, NULL, 60);
        /* the damaged stream: refused (version 1 keeps it RAW) */
        x.p[96 + 4 + 5] = 0x7F; x.p[96 + 4 + 6] = 0xFF;
        CHECK(decode_once(x.p, x.n, err) != VG_OK);
        free(x.p);
        /* EA's library variant (4 short of the end): made again too (the record names it); the test's own writer: refused */
        rp_variant = RPX_EAC;
        x = make_dbpf(r, 4, 1, 0);
        CHECK(round_trip("dbpf2-eac", x.p, x.n, NULL, &cont, &rec, 20));
        free(cont.p); free(rec.p); free(x.p);
        rp_variant = 0;
        x = make_dbpf(r, 4, 1, 0);
        CHECK(decode_once(x.p, x.n, err) != VG_OK && strstr(err, "not made again"));
        free(x.p);
        rp_variant = 0;
        /* stored only: version 1's exact path, version 2's too */
        const dres st[2] = { { 0xCA63E2A3, 0x4A5E8EF6, 0x7, b, 3000, 0 }, { 0x6534284A, 0x1, 0x100, a, 4000, 0 } };
        x = make_dbpf(st, 2, 0, 0);
        const vg_plugin *P2 = P;
        P = P1;
        CHECK(round_trip("dbpf1-stored", x.p, x.n, NULL, &cont, &rec, 20));
        free(cont.p); free(rec.p);
        P = P2;
        CHECK(round_trip("dbpf2-stored", x.p, x.n, NULL, &cont, &rec, 20));
        free(cont.p); free(rec.p); free(x.p);
    }
    free(a); free(b); free(c0);
    return PTEST_DONE();
}
