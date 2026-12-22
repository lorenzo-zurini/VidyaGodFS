/* test_unityweb.c - the UNITYWEB plugin, versions 1 and 2 (Unity 3-5 web bundles): bundles made here list their files and are made again
 * bit for bit (whole, in pieces, at random places): a UnityRaw (stored) bundle of two levels; UnityWeb bundles whose
 * LZMA stream the LZMA SDK 4.x's prices made (Unity 3.x's: fb 273) and the 9.20's (fb 64, with an end mark), each
 * kept as its setting alone (the record a few dozen bytes past the header); one made at a setting not tried (fb 32): its
 * coded bytes kept RAW; a file table that lies outside the data, a stated size that is not the level's and an unknown
 * format are refused; damaged bundles and records are refused or read without a crash. Version 2 does all of that too,
 * and reads a stream without an end mark whose coder's last bytes would decode into symbols past its stated size (as
 * KSP's KSPedia bundles are): version 1 refuses such a bundle ("the data does not decode"), version 2 makes it again
 * bit for bit from its setting alone; each version refuses the other's record.
 *
 * Extra arguments are real .unity3d files to round-trip too (read only).
 */
#include "psimple.h"
#include "lzmaenc.h"

static const vg_plugin *P, *P1, *P2;

static void be32b(ptest_buf *b, uint32_t v) { b_u8(b, v >> 24); b_u8(b, (v >> 16) & 255); b_u8(b, (v >> 8) & 255); b_u8(b, v & 255); }
static void pbe(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

/* the decoded data: a file table and its files (aligned to 4) */
static unsigned char *make_data(size_t *n, uint32_t *off1, uint32_t *off2)
{
    ptest_buf b = { 0 };
    const char *n1 = "CustomAssetBundle-d88635433d3bad149bb5ead5da5199fe", *n2 = "sub/dir/level0.resS";
    be32b(&b, 2);
    b_put(&b, n1, strlen(n1) + 1); be32b(&b, 0); be32b(&b, 30000);
    b_put(&b, n2, strlen(n2) + 1); be32b(&b, 0); be32b(&b, 5000);
    while (b.n % 4) b_u8(&b, 0);
    *off1 = (uint32_t)b.n;
    unsigned char *t = ps_bytes(30000, 0), *r = ps_bytes(5000, 1);
    b_put(&b, t, 30000);
    *off2 = (uint32_t)b.n;
    b_put(&b, r, 5000);
    pbe(b.p + 4 + strlen(n1) + 1, *off1);
    pbe(b.p + 4 + strlen(n1) + 9 + strlen(n2) + 1, *off2);
    free(t); free(r);
    *n = b.n;
    return b.p;
}

/* a bundle: raw (UnityRaw: the data stored) or an LZMA stream of `model` (0 9.20, 1 SDK 4.x) at fb, with or without an
 * end mark; tail: bytes after the data */
static unsigned char *make_bundle(int raw, int model, int fb, int em, size_t tail, size_t *n, unsigned char **data, size_t *dn)
{
    uint32_t o1, o2;
    unsigned char *d = make_data(dn, &o1, &o2);
    ptest_buf s = { 0 };
    if (raw) b_put(&s, d, *dn);
    else {
        size_t cap = *dn * 2 + 4096;
        unsigned char *c = malloc(cap + 13);
        /* the 13-byte LZMA header: the 5 property bytes the encoder gives, then the decoded size (8 bytes) */
        const int r = model ? lzma_sdk4_encode(d, *dn, 1u << 23, 3, 0, 2, fb, 1, 1, 4, em, c, c + 13, &cap)
                            : lzma_sdk920_encode(d, *dn, 1u << 23, 3, 0, 2, fb, 1, 1, 4, em, c, c + 13, &cap);
        CHECK(r == 0);
        for (int i = 0; i < 8; ++i) c[5 + i] = (unsigned char)((uint64_t)*dn >> (8 * i));
        b_put(&s, c, cap + 13);
        free(c);
    }
    ptest_buf b = { 0 };
    b_put(&b, raw ? "UnityRaw" : "UnityWeb", 9);
    be32b(&b, 3);
    b_put(&b, "3.x.x", 6);
    b_put(&b, "3.5.0f1", 8);
    const size_t at_min = b.n;
    be32b(&b, 0); be32b(&b, 0); be32b(&b, 1); be32b(&b, 2);
    be32b(&b, (uint32_t)(s.n / 2)); be32b(&b, (uint32_t)(*dn / 2));     /* level 0: halfway (streaming) */
    be32b(&b, (uint32_t)s.n); be32b(&b, (uint32_t)*dn);                 /* level 1: all of it */
    be32b(&b, 0); be32b(&b, 64);
    while (b.n % 4) b_u8(&b, 0);
    const size_t h = b.n;
    b_put(&b, s.p, s.n);
    for (size_t k = 0; k < tail; ++k) b_u8(&b, 0x5A);
    pbe(b.p + at_min, (uint32_t)b.n);
    pbe(b.p + at_min + 4, (uint32_t)h);
    pbe(b.p + at_min + 32, (uint32_t)b.n);
    free(s.p);
    *data = d;
    *n = b.n;
    return b.p;
}

static void one(const char *label, int raw, int model, int fb, int em, size_t tail, size_t record_max)
{
    size_t n, dn;
    unsigned char *d, *a = make_bundle(raw, model, fb, em, tail, &n, &d, &dn);
    CHECK(ps_recognise(P, a, n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    if (*err) fprintf(stderr, "  %s: %s\n", label, err);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, label, a, n, &c, &r, 100));
    CHECK(c.n == dn && memcmp(c.p, d, dn) == 0);
    uint32_t o1 = 0;
    for (size_t i = 0; i < 4; ++i) o1 = o1 << 8 | d[4 + 50 + 1 + i];
    const lmember *m1 = ps_find(&L, "CustomAssetBundle-d88635433d3bad149bb5ead5da5199fe"), *m2 = ps_find(&L, "sub/dir/level0.resS");
    CHECK(m1 && m1->where == VG_IN_CONTENT && m1->size == 30000 && m1->at == o1);
    CHECK(m2 && m2->size == 5000 && m2->at == o1 + 30000);
    CHECK(ps_find(&L, "sub") && ps_find(&L, "sub/dir"));
    fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", label, n, c.n, r.n);
    CHECK(r.n <= record_max);
    ps_hostile_record(P, &c, &r, n, r.n, 150);
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a); free(d);
}

static void case_refusals(void)
{
    size_t n, dn;
    unsigned char *d, *a = make_bundle(0, 1, 273, 0, 0, &n, &d, &dn);
    unsigned char *x = malloc(n);
    listing L;
    char err[256] = "";
    memcpy(x, a, n);
    x[12] = 9;                                         /* format 9 */
    CHECK(ps_recognise(P, x, n) == 0);
    memcpy(x, a, n);
    const size_t h = (size_t)x[9 + 4 + 6 + 8 + 4 + 3] | (size_t)x[9 + 4 + 6 + 8 + 4 + 2] << 8;
    x[h + 5] ^= 1;                                     /* the stream's stated size is not the level's */
    CHECK(ps_recognise(P, x, n) == 0);
    free(x);
    /* a stored bundle whose file table puts a file past the data */
    size_t rn, rdn;
    unsigned char *rd, *r = make_bundle(1, 0, 0, 0, 0, &rn, &rd, &rdn);
    const size_t hr = (size_t)r[9 + 4 + 6 + 8 + 4 + 3] | (size_t)r[9 + 4 + 6 + 8 + 4 + 2] << 8;
    pbe(r + hr + 4 + 50 + 1 + 4, 0x7FFFFFF0u);
    CHECK(ps_recognise(P, r, rn) == 1);
    CHECK(ps_list(P, r, rn, &L, err) != VG_OK);
    ps_hostile_container(P, a, n, 120, 200);   /* (a's own size: the stored bundle above has its own) */
    free(r); free(rd); free(a); free(d);
}

/* version 2: a stream that stops at its stated size, its coder's last bytes making symbols past it (made here until one
 * does: about every other stream does); and on a bundle both read, each version refuses the other's record */
static void case_v2(void)
{
    int found = 0;
    for (int t = 0; t < 40 && !found; ++t) {
        size_t n, dn;
        unsigned char *d, *a = make_bundle(0, 1, 273, 0, (size_t)t, &n, &d, &dn);
        ptest_buf c, r;
        char err[256] = "";
        if (ps_decode(P1, a, n, &c, &r, err) != VG_OK) {
            found = 1;
            CHECK(strstr(err, "does not decode") != NULL);
            listing L;
            CHECK(ps_list(P1, a, n, &L, err) != VG_OK);
            ps_free_listing(&L);
            CHECK(ps_list(P2, a, n, &L, err) == VG_OK && L.n >= 2);
            ps_free_listing(&L);
            ptest_buf c2, r2;
            CHECK(ps_round_trip(P2, "version 2: a stream that stops at its size", a, n, &c2, &r2, 100));
            CHECK(c2.n == dn && memcmp(c2.p, d, dn) == 0);
            CHECK(r2.n < 200);
            fprintf(stderr, "  version 2, a stream that stops at its size (try %d): %zu bytes, record %zu\n", t, n, r2.n);
            ps_hostile_record(P2, &c2, &r2, n, r2.n, 150);
            free(c2.p); free(r2.p);
        }
        free(c.p); free(r.p); free(a); free(d);
    }
    CHECK(found);
    /* a bundle both versions read: the same content; each refuses the other's record */
    size_t n, dn;
    unsigned char *d, *a = make_bundle(0, 0, 64, 1, 0, &n, &d, &dn);
    ptest_buf c1, r1, c2, r2;
    char err[256] = "";
    CHECK(ps_decode(P1, a, n, &c1, &r1, err) == VG_OK && ps_decode(P2, a, n, &c2, &r2, err) == VG_OK);
    CHECK(c1.n == c2.n && memcmp(c1.p, c2.p, c1.n) == 0 && r1.n == r2.n);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
    CHECK(P2->encoded_size(&cr, &rr1, err, sizeof err) == UINT64_MAX && P2->encoder_open(&cr, &rr1, err, sizeof err) == NULL);
    vg_reader rr2 = ptest_reader(&rm, r2.p, r2.n);
    CHECK(P1->encoded_size(&cr, &rr2, err, sizeof err) == UINT64_MAX && P1->encoder_open(&cr, &rr2, err, sizeof err) == NULL);
    free(c1.p); free(r1.p); free(c2.p); free(r2.p); free(a); free(d);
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
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 30));
    fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu, record %zu\n", path, n, L.n, c.n, r.n);
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P1 = vg_plugin_find("UNITYWEB", 1);
    P2 = vg_plugin_find("UNITYWEB", 2);
    CHECK(P1 != NULL && P2 != NULL);
    if (!P1 || !P2) return PTEST_DONE();
    for (int v = 0; v < 2; ++v) {
        P = v ? P2 : P1;
        fprintf(stderr, "Unity web bundles, version %u\n", P->version);
        one("raw", 1, 0, 0, 0, 0, 200);
        one("sdk4 fb 273", 0, 1, 273, 0, 0, 200);
        one("sdk920 fb 64 mark", 0, 0, 64, 1, 3, 200);
        one("sdk4 fb 32 (raw)", 0, 1, 32, 0, 0, 100000);
        case_refusals();
    }
    case_v2();
    P = P2;
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
