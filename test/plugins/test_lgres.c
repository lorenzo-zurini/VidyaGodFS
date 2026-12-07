/* test_lgres.c - the LGRES plugin, version 1, and LG's LZW (lglzw.h): Looking Glass resource files made here list a
 * plain resource as "NNNNN", a compound one as the folder "NNNNN" of its items ("NNN", an empty one too), each at its
 * bytes in the content (resources on multiples of 4); LZW-compressed resources (plain, and compound with the table as it
 * is), made here by the LZW encoder with dictionary clears and a byte after the stream, decode to their bytes and are made
 * again bit for bit; a damaged LZW stream is kept (zeros in the content); a compound resource whose table does not read
 * is one member; a resource past the end, a directory past the end or another signature is not recognised; damaged
 * files are refused or made again, never crash.
 *
 * Extra arguments are real .RES files (or path:offset:size ranges) to code too (read only).
 */
#include "plist.h"
#include "lglzw.h"

static const vg_plugin *P;

/* an LZW stream of d[0, n) clearing at clears */
static size_t lzw(unsigned char *out, size_t cap, const unsigned char *d, size_t n, const uint64_t *clears, size_t nc)
{
    size_t m = lglzw_encode(d, n, clears, nc, out, cap);
    CHECK(m != (size_t)-1);
    return m;
}

static void case_lzw(void)
{
    /* the codec alone: clears come back where they were made; a code no string has is refused */
    unsigned char *t = ps_bytes(200000, 0), *o = malloc(200000), *z = malloc(400000);
    uint64_t cl[3] = { 0, 70000, 150000 }, got[LGLZW_MAX_CLEARS];
    size_t m = lzw(z, 400000, t, 200000, cl + 1, 2), ol, used, nc;
    CHECK(lglzw_decode(z, m, o, 200000, &ol, &used, got, &nc) == 0 && ol == 200000 && used == m && nc == 2 && got[0] == 70000 && got[1] == 150000 && !memcmp(o, t, ol));
    /* a long run without clears fills the dictionary (16126 strings) and goes on */
    unsigned char *r = ps_bytes(150000, 1);
    m = lzw(z, 400000, r, 150000, NULL, 0);
    CHECK(lglzw_decode(z, m, o, 200000, &ol, &used, got, &nc) == 0 && ol == 150000 && nc == 0 && !memcmp(o, r, ol));
    /* runs: codes naming the string being added (prev + its first byte) */
    unsigned char runs[20000];
    for (size_t i = 0; i < sizeof runs; ++i) runs[i] = i < 10000 ? "ab"[i % 2] : (i < 15000 ? 'a' : "xyz"[i % 3]);
    size_t m2 = lzw(z, 400000, runs, sizeof runs, NULL, 0);
    CHECK(lglzw_decode(z, m2, o, 200000, &ol, &used, got, &nc) == 0 && ol == sizeof runs && !memcmp(o, runs, ol));
    m = lzw(z, 400000, r, 150000, NULL, 0);
    CHECK(lglzw_decode(z, m - 3, o, 200000, &ol, &used, got, &nc) == -1);       /* no end code */
    CHECK(lglzw_decode(z, m, o, 1000, &ol, &used, got, &nc) == -1);             /* past outcap */
    unsigned char bad[4] = { 0x40, 0x10, 0, 0 };                                 /* code 256 first */
    CHECK(lglzw_decode(bad, 4, o, 1000, &ol, &used, got, &nc) == -1);
    CHECK(lglzw_encode(t, 1000, cl + 1, 2, z, 3) == (size_t)-1);                /* no room */
    uint64_t back[2] = { 500, 100 };
    CHECK(lglzw_encode(t, 1000, back, 2, z, 4000) == (size_t)-1);               /* clears not ascending */
    free(t); free(o); free(z); free(r);
}

static void case_res(void)
{
    unsigned char *t = ps_bytes(90000, 0), *r = ps_bytes(3000, 1);
    /* a compound resource: four items (the second empty) */
    ptest_buf c = { 0 };
    b_u16(&c, 4); b_u32(&c, 22); b_u32(&c, 22 + 100); b_u32(&c, 22 + 100); b_u32(&c, 22 + 100 + 333); b_u32(&c, 22 + 100 + 333 + 55);
    b_put(&c, t + 100, 100); b_put(&c, r, 333); b_put(&c, t + 700, 55);
    /* one whose table does not add up (its last offset is not its size) */
    ptest_buf bad = { 0 };
    b_u16(&bad, 1); b_u32(&bad, 10); b_u32(&bad, 999);
    b_put(&bad, t, 50);
    /* compressed: a plain one (two clears, a byte after the stream), a compound one (its table as it is), a damaged one */
    unsigned char *z = malloc(200000);
    uint64_t cl[2] = { 20000, 50000 };
    size_t zn = lzw(z, 200000, t + 1000, 60000, cl, 2);
    z[zn++] = 0;
    ptest_buf cz = { 0 };
    b_u16(&cz, 2); b_u32(&cz, 14); b_u32(&cz, 14 + 4000); b_u32(&cz, 14 + 4000 + 2500);
    unsigned char *items = malloc(6500);
    memcpy(items, t + 5000, 4000); memcpy(items + 4000, r + 100, 2500);
    unsigned char *z2 = malloc(20000);
    size_t z2n = lzw(z2, 20000, items, 6500, NULL, 0);
    b_put(&cz, z2, z2n);
    unsigned char *z3 = malloc(20000);
    size_t z3n = lzw(z3, 20000, t + 3000, 5000, NULL, 0);
    z3[z3n / 2] ^= 0x5A;
    typedef struct cres { uint16_t id; uint8_t flags; const unsigned char *d; size_t n; size_t size; } cres;
    cres R[] = { { 2741, 0, t, 1001, 1001 }, { 1350, 2, c.p, c.n, c.n }, { 37, 1, z, zn, 60000 }, { 2741, 0, t + 2000, 7, 7 },
                 { 12, 2, bad.p, bad.n, bad.n }, { 40, 3, cz.p, cz.n, 14 + 6500 }, { 41, 1, z3, z3n, 5000 } };
    size_t nr = sizeof R / sizeof R[0];
    ptest_buf b;
    memset(&b, 0, sizeof b);
    b_put(&b, "LG Res File v2\r\n", 16); b_u8(&b, 0x1A); b_zeros(&b, 95 + 12); b_u32(&b, 0);
    for (size_t i = 0; i < nr; ++i) { b_put(&b, R[i].d, R[i].n); while (b.n % 4) b_u8(&b, 0); }
    p32(b.p + 124, (uint32_t)b.n);
    b_u16(&b, (unsigned)nr); b_u32(&b, 128);
    for (size_t i = 0; i < nr; ++i) {
        b_u16(&b, R[i].id);
        b_u8(&b, R[i].size & 255); b_u8(&b, (R[i].size >> 8) & 255); b_u8(&b, (R[i].size >> 16) & 255);
        b_u8(&b, R[i].flags);
        b_u8(&b, R[i].n & 255); b_u8(&b, (R[i].n >> 8) & 255); b_u8(&b, (R[i].n >> 16) & 255);
        b_u8(&b, 2);
    }
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    ptest_buf C, Rec;
    if (ps_round_trip(P, "resources", b.p, b.n, &C, &Rec, 80)) {
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
        CHECK(L.order_ok && L.parents_ok);
        CHECK(ps_member_is(&L, "02741", C.p, t, 1001));
        CHECK(ps_member_is(&L, "01350/000", C.p, t + 100, 100));
        CHECK(ps_member_is(&L, "01350/001", C.p, NULL, 0));
        CHECK(ps_member_is(&L, "01350/002", C.p, r, 333));
        CHECK(ps_member_is(&L, "01350/003", C.p, t + 700, 55));
        CHECK(ps_member_is(&L, "00037", C.p, t + 1000, 60000));
        CHECK(ps_member_is(&L, "02741~2", C.p, t + 2000, 7));
        CHECK(ps_member_is(&L, "00012", C.p, bad.p, bad.n));
        CHECK(ps_member_is(&L, "00040/000", C.p, t + 5000, 4000));
        CHECK(ps_member_is(&L, "00040/001", C.p, r + 100, 2500));
        unsigned char zeros[5000] = { 0 };
        CHECK(ps_member_is(&L, "00041", C.p, zeros, 5000));
        ps_free_listing(&L);
        /* the record: the damaged stream whole, the others a few bytes each */
        CHECK(Rec.n > z3n && Rec.n < z3n + 128 + 2000 + 16 + 400);
        fprintf(stderr, "  resources: %zu bytes, content %zu, record %zu\n", b.n, C.n, Rec.n);
        ps_hostile_record(P, &C, &Rec, b.n, Rec.n, 150);
        free(C.p); free(Rec.p);
    }
    ps_hostile_container(P, b.p, b.n, b.n, 100);
    unsigned char *x = malloc(b.n);
    listing L;
    char err[256] = "";
    size_t dir = b.n - 6 - 10 * nr;
    /* a resource past the end (its stored size) */
    memcpy(x, b.p, b.n); x[dir + 6 + 6 + 2] = 0x7F;
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "lgres"));
    ps_free_listing(&L);
    /* the directory past the end; more entries than fit; another signature */
    memcpy(x, b.p, b.n); p32(x + 124, (uint32_t)b.n - 5);
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[dir] = 60;
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[13] = '1';
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 100) == 0);
    free(x); free(b.p); free(c.p); free(bad.p); free(cz.p); free(z); free(z2); free(z3); free(items); free(t); free(r);
}

static void real(const char *spec)
{
    size_t n;
    unsigned char *a = pl_read_spec(spec, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, spec, a, n, &c, &r, 20)) { fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", spec, n, c.n, r.n); free(c.p); free(r.p); }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("LGRES", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "LG's LZW\n");
    case_lzw();
    fprintf(stderr, "a resource file\n");
    case_res();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
