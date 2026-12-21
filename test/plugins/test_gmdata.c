/* test_gmdata.c - the GMDATA plugin (Game Maker 5, 6 and 7 game data): plain game data substituted here with each
 * version's table and layout (5.x: the header, the seed, filler text; 6.x: 1230600, two filler runs around the seed and
 * a few filler bytes; 7.x: the filler runs, the seed, the offset added), the member is the plain data, every file
 * round-trips bit for bit; the table is checked against a known answer (the 6.x table of seed 20881, Barkley's: its
 * first bytes); a wrong seed is not recognised; hostile files and records never crash.
 *
 * Extra arguments are real game.gmd files (GMEXE members) to round-trip too.
 */
#include "psimple.h"

#include <zlib.h>

static const vg_plugin *P;

static void table(int ver, uint32_t seed, unsigned char *t)
{
    uint64_t a = ver == 5 ? seed % 254 : 6 + seed % 250, b = ver == 5 ? 0 : seed / 250;
    for (int i = 0; i < 256; ++i) t[i] = (unsigned char)i;
    for (uint64_t i = 1; i <= 10000; ++i) { uint64_t j = 1 + (i * a + b) % 254; unsigned char x = t[j]; t[j] = t[j + 1]; t[j + 1] = x; }
}

/* plain game data: the 1234321 header, the version, then text and numbers */
static unsigned char *plain(size_t n, uint32_t ver)
{
    unsigned char *p = ps_bytes(n, 0);
    p32(p, 1234321); p32(p + 4, ver);
    for (size_t i = 8; i < 24; ++i) p[i] = (unsigned char)ps_rnd();
    p32(p + 24, ver);
    return p;
}

static void put_sub(ptest_buf *b, int ver, uint32_t seed, const unsigned char *d, size_t n)
{
    unsigned char t[256];
    table(ver, seed, t);
    for (size_t i = 0; i < n; ++i) b_u8(b, t[(unsigned char)(d[i] + (ver == 7 ? (unsigned)((b->n) & 255) : 0u))]);
}

static void roundtrip(const char *label, ptest_buf *a, const unsigned char *d, size_t n)
{
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a->p, a->n) == 1);
    CHECK(ps_list(P, a->p, a->n, &l, err) == VG_OK && l.n == 1);
    ptest_buf c, r;
    if (ps_round_trip(P, label, a->p, a->n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "data", c.p, d, n));
        ps_hostile_record(P, &c, &r, a->n, 40, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
}

static void case_versions(void)
{
    const size_t n = 30000;
    /* 5.x */
    {
        unsigned char *d = plain(n, 530);
        ptest_buf a = { 0 };
        b_u32(&a, 1230500); b_u32(&a, 390); b_u32(&a, 13665); b_u32(&a, 21); b_put(&a, "DATSVRKRZNBOTBXCVERBN", 21);
        put_sub(&a, 5, 390, d, n);
        roundtrip("5.x", &a, d, n);
        ps_hostile_container(P, a.p, a.n, 64, 200);
        a.p[4] ^= 1;                                   /* the seed: the header no longer reads 1234321 */
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        free(a.p); free(d);
    }
    /* 6.x */
    {
        unsigned char *d = plain(n, 600);
        ptest_buf a = { 0 };
        uint32_t s1 = 37, s2 = 51, seed = 1234567;
        b_u32(&a, 1230600); b_u32(&a, s1); b_u32(&a, s2);
        for (uint32_t i = 0; i < s1; ++i) b_u32(&a, (uint32_t)(ps_rnd() % 3000));
        b_u32(&a, seed);
        for (uint32_t i = 0; i < s2; ++i) b_u32(&a, (uint32_t)(ps_rnd() % 3000));
        for (int i = 0; i < 16; ++i) b_u8(&a, (unsigned)ps_rnd());
        size_t start = a.n;
        put_sub(&a, 6, seed, d, n);
        roundtrip("6.x", &a, d, n);
        ps_hostile_container(P, a.p, a.n, start + 64, 200);
        a.p[4 * (3 + s1)] ^= 2;
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        free(a.p); free(d);
    }
    /* 7.x */
    {
        unsigned char *d = plain(n, 700);
        ptest_buf a = { 0 };
        uint32_t s1 = 11, s2 = 7, seed = 22143;
        b_u32(&a, s1); b_u32(&a, s2);
        for (uint32_t i = 0; i < s1; ++i) b_u32(&a, (uint32_t)(ps_rnd() % 3000));
        b_u32(&a, seed);
        for (uint32_t i = 0; i < s2; ++i) b_u32(&a, (uint32_t)(ps_rnd() % 3000));
        size_t start = a.n;
        put_sub(&a, 7, seed, d, n);
        roundtrip("7.x", &a, d, n);
        ps_hostile_container(P, a.p, a.n, start + 64, 200);
        /* without the offset added (a 6.x-style table on a 7.x layout): the settings' version does not read */
        ptest_buf b = { 0 };
        b_put(&b, a.p, start);
        unsigned char t[256];
        table(7, seed, t);
        for (size_t i = 0; i < n; ++i) b_u8(&b, t[d[i]]);
        CHECK(ps_recognise(P, b.p, b.n) == 0);
        free(b.p); free(a.p); free(d);
    }
}

/* 8.1: the runner's XOR, written here from its description (gmdata.c) */
static void xor81(unsigned char *d, size_t n)
{
    uint32_t key = (uint32_t)d[8] | (uint32_t)d[9] << 8 | (uint32_t)d[10] << 16 | (uint32_t)d[11] << 24;
    char t[32];
    unsigned char u[64];
    int k = snprintf(t, sizeof t, "_MJD%u#RWK", key);
    for (int i = 0; i < k; ++i) { u[2 * i] = (unsigned char)t[i]; u[2 * i + 1] = 0; }
    uint32_t s2 = ~(uint32_t)crc32(0, u, (uInt)(2 * k));
    uint32_t s1 = (uint32_t)crc32(0, d + 20, (uInt)(n - 20));      /* CHECK over the plain bytes */
    s1 = ~s1;
    p32(d + 12, s1);
    size_t L = n - 20;
    for (size_t i = (s2 & 255) + 6; i < L - 5; i += 4) {
        s1 = (s1 & 0xFFFF) * 0x9069u + (s1 >> 16);
        s2 = (s2 & 0xFFFF) * 0x4650u + (s2 >> 16);
        uint32_t m = (s1 << 16) + (s2 & 0xFFFF);
        for (int b = 0; b < 4; ++b) d[20 + i + (size_t)b] ^= (unsigned char)(m >> (8 * b));
    }
}

static void case_gm81(void)
{
    for (int round = 0; round < 3; ++round) {
        size_t n = round == 0 ? 3000 : round == 1 ? 70001 : 200003;
        unsigned char *d = ps_bytes(n, round == 2 ? 1 : 0);
        p32(d, 0xF7000061u ^ (uint32_t)(ps_rnd() & 0x00FF00FFu)); p32(d + 4, 0x00140067u | (uint32_t)(ps_rnd() & 0xFF00FF00u));
        p32(d + 8, (uint32_t)ps_rnd());
        p32(d + 36, 2);                                     /* (a settings stream that does not inflate: plain check) */
        d[40] = 0x78; d[41] = 0x9c;
        unsigned char *x = malloc(n);
        memcpy(x, d, n);
        xor81(x, n);
        memcpy(d + 12, x + 12, 4);                          /* CHECK is in the plain data too */
        ptest_buf a = { 0 };
        b_put(&a, x, n);
        roundtrip(round == 0 ? "8.1 small" : round == 1 ? "8.1" : "8.1 random", &a, d, n);
        /* the check: a damaged word is refused by decode */
        a.p[n / 2] ^= 0x40;
        ptest_buf c, r;
        char err[256];
        CHECK(ps_decode(P, a.p, a.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        free(a.p); free(x); free(d);
    }
}

/* 8.0: the runner's encryption, written here from its description (gmdata.c) */
static void enc80_ref(const unsigned char *t, unsigned char *d, size_t n)
{
    for (size_t i = 0; i < n; ++i) { size_t j = i >= t[i & 255] ? i - t[i & 255] : 0; unsigned char x = d[i]; d[i] = d[j]; d[j] = x; }
    for (size_t i = 1; i < n; ++i) d[i] = t[(unsigned char)(d[i] + d[i - 1] + (unsigned)(i & 255))];
}

static void case_gm80(void)
{
    const size_t sizes[3] = { 100, 70000, 300001 };
    for (int round = 0; round < 3; ++round) {
        size_t n = sizes[round];
        unsigned char t[256];
        for (int i = 0; i < 256; ++i) t[i] = (unsigned char)i;
        for (int i = 255; i > 0; --i) { int j = (int)(ps_rnd() % (uint64_t)(i + 1)); unsigned char x = t[i]; t[i] = t[j]; t[j] = x; }
        unsigned char *d = ps_bytes(n, round == 2 ? 1 : 0), *e = malloc(n);
        memcpy(e, d, n);
        enc80_ref(t, e, n);
        ptest_buf a = { 0 };
        uint32_t g1 = 3 + (uint32_t)round, g2 = 5;
        b_u32(&a, g1); b_u32(&a, g2);
        for (uint32_t i = 0; i < g1; ++i) b_u32(&a, (uint32_t)ps_rnd());
        b_put(&a, t, 256);
        for (uint32_t i = 0; i < g2; ++i) b_u32(&a, (uint32_t)ps_rnd());
        b_u32(&a, (uint32_t)n);
        b_put(&a, e, n);
        roundtrip(round == 0 ? "8.0 small" : round == 1 ? "8.0" : "8.0 random", &a, d, n);
        /* reads that end just before and just after the encoder's checkpoints (every 65536 bytes of the block) */
        if (n > 70000) {
            ptest_buf c, r;
            char err[256];
            if (ps_decode(P, a.p, a.n, &c, &r, err) == VG_OK) {
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
                void *en = P->encoder_open(&cr, &rr, err, sizeof err);
                size_t start = a.n - n;
                int ok = en != NULL;
                for (size_t back = 250; ok && back <= 320; back += 7)
                    for (size_t cp = 65536; ok && cp + 64 < n; cp += 65536) {
                        unsigned char o[40];
                        ok = P->encode(en, start + cp - back, o, 40, err, sizeof err) == VG_OK && memcmp(o, a.p + start + cp - back, 40) == 0;
                    }
                CHECK(ok);
                if (en) P->encoder_close(en);
                free(c.p); free(r.p);
            }
        }
        /* a table that is no permutation, or a size that does not end the file: not this plugin's */
        unsigned char keep = a.p[8 + 4 * g1];
        a.p[8 + 4 * g1] = a.p[8 + 4 * g1 + 1];
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        a.p[8 + 4 * g1] = keep;
        b_u8(&a, 0);
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        free(a.p); free(d); free(e);
    }
}

static void case_known_answer(void)
{
    /* the 6.x table of seed 20881 (Barkley, Shut Up and Jam: Gaiden), its first entries, as the runner makes it */
    static const unsigned char want[8] = { 0, 61, 63, 60, 64, 66, 58, 68 };
    unsigned char t[256];
    table(6, 20881, t);
    ptest_buf a = { 0 };
    unsigned char *d = plain(4000, 600);
    b_u32(&a, 1230600); b_u32(&a, 0); b_u32(&a, 0); b_u32(&a, 20881);
    size_t start = a.n;
    put_sub(&a, 6, 20881, d, 4000);
    ptest_buf c, r;
    if (ps_round_trip(P, "known answer", a.p, a.n, &c, &r, 10)) {
        CHECK(r.n == 32 + start && c.n == 4000);
        free(c.p); free(r.p);
    }
    int same = memcmp(t, want, 8) == 0;
    if (!same) { fprintf(stderr, "  table:"); for (int i = 0; i < 8; ++i) fprintf(stderr, " %u", t[i]); fprintf(stderr, "\n"); }
    CHECK(same);
    free(a.p); free(d);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 20)) {
        fprintf(stderr, "  %s: content %zu, record %zu (container %zu)\n", path, c.n, r.n, n);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GMDATA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    case_versions();
    case_known_answer();
    case_gm81();
    case_gm80();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
