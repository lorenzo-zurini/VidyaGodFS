/* test_ccd.c - the CCD plugin (EA UK's .ccd link files, "FKNL"): link files made here (a root folder of files, a
 * folder inside it, the tool's leftover bytes after the names, an empty one as Quidditch World Cup's fx.ccd is, one whose
 * stream ends early: kept RAW, its file bytes zeros) list every file at its bytes of the decoded stream and are made
 * again bit for bit (whole, in pieces, at random places); the stream costs the record a few percent; folder trees that do
 * not add up, names outside the header and files outside the stream are refused; damaged files and records are refused
 * or read without a crash.
 *
 * VERSION 2 (arc-refpack, 12-28): the tree and the empty link file with their streams made by EA UK's encoder
 * (refpackx.h's RPX_EAC16) are made again with a record of layout only (record_kept 0); the test's own writer's stream
 * (another encoder) and the stream that ends early are refused.
 *
 * Extra arguments are real .ccd files to round-trip too (read only).
 */
#include "psimple.h"
#include "refpackx.h"

static int rp_variant;   /* nonzero: refpack15() writes refpackx.h's variant's stream instead of the writer's own */

#include <time.h>

static const vg_plugin *P;

/* ---- a RefPack writer (greedy, hash chains; test_big.c's), with the .ccd head: 0x15 0xFB and a 4-byte size --------- */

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

/* stated: the size the head states (n unless a test lies); cut: end the stream after this many bytes (n: all) */
static void refpack15(const unsigned char *d, size_t n, size_t stated, ptest_buf *b)
{
    b_u8(b, 0x15); b_u8(b, 0xFB);
    b_u8(b, (unsigned)(stated >> 24) & 255); b_u8(b, (unsigned)(stated >> 16) & 255); b_u8(b, (unsigned)(stated >> 8) & 255); b_u8(b, (unsigned)stated & 255);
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

/* ---- link files ------------------------------------------------------------------------------------------------- */

typedef struct cfile { const char *name; size_t n; int kind; } cfile;    /* kind: ps_bytes' */
typedef struct cdir { const char *name; int nfiles; int nsub; } cdir;    /* folders in pre-order, files in folder order */

/* a link file of folders d[0, nd) (pre-order) and files f[0, nf) (each folder's files in turn); junk: leftover bytes
 * after the names; stated: 0, or the decoded size the stream's head states (a lie); payload: the files' bytes */
static unsigned char *make_ccd(const cdir *d, int nd, const cfile *f, int nf, size_t junk, size_t stated, size_t *out_n,
                               unsigned char **payload, size_t *payload_n)
{
    ptest_buf names = { 0 }, data = { 0 };
    uint32_t dname[16], fname[32], foff[32];
    const size_t ftab = 32 + 24u * (size_t)nd, nbase = ftab + 16u * (size_t)nf;
    for (int i = 0; i < nd; ++i) { dname[i] = (uint32_t)(nbase + names.n); b_put(&names, d[i].name, strlen(d[i].name) + 1); }
    for (int i = 0; i < nf; ++i) {
        fname[i] = (uint32_t)(nbase + names.n);
        b_put(&names, f[i].name, strlen(f[i].name) + 1);
        foff[i] = (uint32_t)data.n;
        unsigned char *x = ps_bytes(f[i].n, f[i].kind);
        b_put(&data, x, f[i].n);
        free(x);
    }
    for (size_t k = 0; k < junk; ++k) b_u8(&names, (unsigned)(0x55 + (k * 13) % 7));
    const size_t hsize = nbase + names.n;
    ptest_buf s = { 0 };
    refpack15(data.p, data.n, stated ? stated : data.n, &s);
    ptest_buf b = { 0 };
    b_put(&b, "FKNL", 4); b_u32(&b, 2); b_u32(&b, (uint32_t)hsize); b_u32(&b, (uint32_t)(stated ? stated : data.n));
    b_u32(&b, (uint32_t)s.n); b_u32(&b, (uint32_t)nf); b_u32(&b, (uint32_t)nd); b_put(&b, "ERTS", 4);
    int fi = 0;
    for (int i = 0; i < nd; ++i) {
        const uint32_t fa = (uint32_t)(ftab + 16u * (size_t)fi);
        b_u32(&b, dname[i]); b_u32(&b, (uint32_t)(32 + 24 * i + 8)); b_u32(&b, fa); b_u32(&b, fa + 16u * (uint32_t)d[i].nfiles);
        b_u32(&b, (uint32_t)d[i].nfiles); b_u32(&b, (uint32_t)d[i].nsub);
        fi += d[i].nfiles;
    }
    for (int i = 0; i < nf; ++i) { b_u32(&b, fname[i]); b_u32(&b, foff[i]); b_u32(&b, (uint32_t)f[i].n); b_u32(&b, (uint32_t)f[i].n); }
    b_put(&b, names.p, names.n);
    CHECK(b.n == hsize);
    b_put(&b, s.p, s.n);
    free(names.p);
    free(s.p);
    *payload = data.p;
    *payload_n = data.n;
    *out_n = b.n;
    return b.p;
}

static void case_tree(void)
{
    const cdir d[] = { { "", 2, 1 }, { "qwc_logo", 2, 1 }, { "deeper", 1, 0 } };
    const cfile f[] = { { "beater1.fpm", 30000, 0 }, { "noise.bin", 5000, 1 }, { "qwc_logo.fsh", 20000, 0 }, { "empty.txt", 0, 0 },
                        { "Z.dat", 777, 2 } };
    size_t n, pn;
    unsigned char *pay, *a = make_ccd(d, 3, f, 5, 300, 0, &n, &pay, &pn);
    CHECK(ps_recognise(P, a, n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "tree", a, n, &c, &r, 200));
    CHECK(c.n == pn && memcmp(c.p, pay, pn) == 0);
    CHECK(ps_member_is(&L, "beater1.fpm", c.p, pay, 30000));
    CHECK(ps_member_is(&L, "noise.bin", c.p, pay + 30000, 5000));
    CHECK(ps_member_is(&L, "qwc_logo/qwc_logo.fsh", c.p, pay + 35000, 20000));
    CHECK(ps_member_is(&L, "qwc_logo/empty.txt", c.p, pay, 0));
    CHECK(ps_member_is(&L, "qwc_logo/deeper/Z.dat", c.p, pay + 55000, 777));
    CHECK(ps_find(&L, "qwc_logo") && ps_find(&L, "qwc_logo")->kind == VG_DIR && ps_find(&L, "qwc_logo/deeper") != NULL);
    CHECK(L.n == 7);
    /* the stream costs the record far less than itself: its 5000 random bytes are literals in the content */
    fprintf(stderr, "  tree: %zu bytes, content %zu, record %zu (opcodes: %u %u %u %u %u)\n", n, c.n, r.n, rp_kinds[0], rp_kinds[1], rp_kinds[2], rp_kinds[3], rp_kinds[4]);
    const size_t hsize = (size_t)a[8] | (size_t)a[9] << 8;
    CHECK(r.n < hsize + 300);
    CHECK(rp_kinds[0] && rp_kinds[1] && rp_kinds[2] && rp_kinds[3] && rp_kinds[4]);
    /* the record is the patched view's: its trailer names the one patch, 0x15 seen as 0x90 */
    CHECK(r.n > 12 && memcmp(r.p + r.n - 8, "VGCCDP1", 8) == 0);
    ps_hostile_record(P, &c, &r, n, r.n, 300);
    /* a record whose patch was not 0x15 makes another container: refused at open (its bytes are checked) */
    {
        unsigned char *x = malloc(r.n);
        memcpy(x, r.p, r.n);
        const size_t e0 = r.n - 12 - 25;
        CHECK(x[e0 + 8] == 1 && x[e0 + 9] == 0x15 && x[e0 + 17] == 0x90);
        x[e0 + 17] = 0x91;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, x, r.n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL);
        if (e) P->encoder_close(e);
        free(x);
    }
    ps_hostile_container(P, a, n, 400, 400);
    /* the folder tree must add up: a root that holds two folders where one follows */
    {
        unsigned char *x = malloc(n);
        memcpy(x, a, n);
        p32(x + 32 + 20, 2);
        CHECK(ps_list(P, x, n, &L, err) != VG_OK);
        memcpy(x, a, n);
        p32(x + 32 + 24 + 16, 3);        /* qwc_logo takes three files: its end no longer matches */
        CHECK(ps_list(P, x, n, &L, err) != VG_OK);
        memcpy(x, a, n);
        p32(x + 32 + 72 + 16 * 4 + 4, 55001);                       /* Z.dat past the stream's end */
        CHECK(ps_list(P, x, n, &L, err) != VG_OK);
        memcpy(x, a, n);
        p32(x + 32 + 72 + 16 * 1, (uint32_t)n);                     /* a name outside the header */
        CHECK(ps_list(P, x, n, &L, err) != VG_OK);
        memcpy(x, a, n);
        p32(x + 32 + 72 + 16 * 1 + 12, 4999);                       /* its two sizes differ */
        CHECK(ps_list(P, x, n, &L, err) != VG_OK);
        memcpy(x, a, n);
        x[a[8] | a[9] << 8] = 0x10;                                 /* RefPack's own head: not this format */
        CHECK(ps_recognise(P, x, n) == 0);
        free(x);
    }
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a); free(pay);
}

/* Quidditch World Cup's fx.ccd: no files, no folders but the root, the stream of nothing */
static void case_empty(void)
{
    const cdir d[] = { { "", 0, 0 } };
    size_t n, pn;
    unsigned char *pay, *a = make_ccd(d, 1, NULL, 0, 0, 0, &n, &pay, &pn);
    CHECK(n == 65 - 0x3a + 32 + 24 + 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.n == 0);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "empty", a, n, &c, &r, 20));
    CHECK(c.n == 0);
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a); free(pay);
}

/* a stream that ends before the size it states: kept RAW, its file's bytes what decodes and zeros */
static void case_short_stream(void)
{
    const cdir d[] = { { "", 1, 0 } };
    const cfile f[] = { { "a.txt", 3000, 0 } };
    size_t n, pn;
    unsigned char *pay, *a = make_ccd(d, 1, f, 1, 0, 3100, &n, &pay, &pn);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "short", a, n, &c, &r, 50));
    CHECK(c.n == 3100 && memcmp(c.p, pay, 3000) == 0 && c.p[3050] == 0);
    CHECK(r.n > n - 100);   /* the stream is in the record whole */
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a); free(pay);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    ptest_buf c, r;
    clock_t t0 = clock();
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 20));
    double s = (double)(clock() - t0) / CLOCKS_PER_SEC;
    fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu, record %zu (%.1f%%), %.1f s round trip\n", path, n, L.n, c.n, r.n,
            100.0 * (double)r.n / (double)(n ? n : 1), s);
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CCD", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "EA UK link files (.ccd)\n");
    case_tree();
    case_empty();
    case_short_stream();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    if (argc > 1) return PTEST_DONE();
    /* ---- version 2 ---- */
    P = vg_plugin_find("CCD", 2);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "CCD 2\n");
    const cdir d[] = { { "", 2, 1 }, { "qwc_logo", 2, 1 }, { "deeper", 1, 0 } };
    const cfile f[] = { { "beater1.fpm", 30000, 0 }, { "noise.bin", 5000, 1 }, { "qwc_logo.fsh", 20000, 0 }, { "empty.txt", 0, 0 },
                        { "Z.dat", 777, 2 } };
    for (int k = 0; k < 2; ++k) {
        rp_variant = k == 0 ? RPX_EAC16 : 0;
        size_t n, pn;
        unsigned char *pay, *a = make_ccd(d, 3, f, 5, 300, 0, &n, &pay, &pn);
        ptest_buf c, r;
        char err[256] = "";
        if (k == 0) {
            CHECK(ps_round_trip(P, "tree2", a, n, &c, &r, 100));
            CHECK(c.n == pn && memcmp(c.p, pay, pn) == 0);
            ptest_mem m;
            vg_reader rr = ptest_reader(&m, r.p, r.n);
            CHECK(P->record_kept(&rr) == 0 && r.n < 900);
            fprintf(stderr, "  tree2: record %zu of %zu, kept %llu\n", r.n, n, (unsigned long long)P->record_kept(&rr));
            ps_hostile_record(P, &c, &r, n, r.n, 100);
        } else
            CHECK(ps_decode(P, a, n, &c, &r, err) != VG_OK && strstr(err, "not made again"));
        free(c.p); free(r.p); free(a); free(pay);
    }
    {
        rp_variant = RPX_EAC16;
        const cdir d0[] = { { "", 0, 0 } };
        size_t n, pn;
        unsigned char *pay, *a = make_ccd(d0, 1, NULL, 0, 0, 0, &n, &pay, &pn);
        ptest_buf c, r;
        CHECK(ps_round_trip(P, "empty2", a, n, &c, &r, 10));
        free(c.p); free(r.p); free(a); free(pay);
        const cdir d1[] = { { "", 1, 0 } };
        const cfile f1[] = { { "a.txt", 3000, 0 } };
        a = make_ccd(d1, 1, f1, 1, 0, 3100, &n, &pay, &pn);   /* a stream that ends before its stated size */
        char err[256] = "";
        CHECK(ps_decode(P, a, n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p); free(a); free(pay);
    }
    return PTEST_DONE();
}
