/* test_ubistream.c - the UBISTREAM and UBILAYERS plugins (src/plugins/ubistream.c): Splinter Cell's stream files.
 *
 * UBISTREAM: a synthetic sound map (version 7, two maps) whose external sound headers name two stream files,
 * "Music_A.LS0" (four sounds: PCM, Ubi ADPCM, IMA ADPCM; one named again by the second map and by a second header; pads
 * of 0 to 3 bytes) and "other.ls0", beside internal sounds and other header types that must be ignored; the container is
 * Music_A's bytes. Checked: every distinct sound once, "<offset>.<pcm|adp|ima>", its range the header's; names matched
 * without case; the stream file found by its layout alone. Refused: a map that is not one, a container no name fills (a
 * byte more or less, a gap of 4, an overlap), two names that both fill it with other ranges (the same ranges are
 * fine). Random damage to the map and the container: refused or listed, never a crash.
 * UBILAYERS: three layered streams (one with a pad of 2, the last's pad cut short), each listed by its offset; refused:
 * one stream alone, another layer count, bytes after the last that are no stream, a size past the end.
 * Extra arguments: real files, "stream=map" for UBISTREAM, a file alone for UBILAYERS (each must list). */
#include "ptest.h"

extern const vg_plugin vg_plugin_ubistream, vg_plugin_ubilayers;

static uint32_t le32p(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[64]; uint64_t size, at; } mem;
typedef struct lst { mem m[64]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 64) return VG_ERR;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static int slist(const unsigned char *a, size_t n, const unsigned char *map, size_t mn, lst *L, char *err)
{
    ptest_mem m1, m2;
    vg_reader c = ptest_reader(&m1, a, n), s = ptest_reader(&m2, map, mn);
    memset(L, 0, sizeof *L);
    return vg_plugin_ubistream.list_sides(&c, &s, on_member, L, err, 256);
}
static int llist(const unsigned char *a, size_t n, lst *L, char *err)
{
    ptest_mem m;
    vg_reader c = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return vg_plugin_ubilayers.list(&c, on_member, L, err, 256);
}
static int lrecog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader c = ptest_reader(&m, a, n); return vg_plugin_ubilayers.recognise(&c); }
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; ++i) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }

/* ---- the map ---- */
static unsigned char MAP[8192];
static size_t MAPN;
typedef struct hd { uint32_t type, ext, at, n, stype; const char *name; } hd;
static uint32_t HDR1;   /* (where map 1's headers begin, for the damage cases) */
static size_t mkmap(const hd *h1, size_t n1, const hd *h2, size_t n2)
{
    memset(MAP, 0, sizeof MAP);
    w32(MAP, 7); w32(MAP + 4, 12); w32(MAP + 8, 2);
    uint32_t mo = 12 + 2 * 0x30;
    const hd *hs[2] = { h1, h2 };
    size_t ns[2] = { n1, n2 };
    for (int k = 0; k < 2; ++k) {
        unsigned char *e = MAP + 12 + 0x30 * k, *m = MAP + mo;
        const uint32_t s2 = 0x24, ms = s2 + (uint32_t)ns[k] * 128 + 20;
        w32(e + 8, mo); w32(e + 12, ms); memcpy(e + 16, k ? "Two" : "One", 3);
        w32(m + 4, 0x24); w32(m + 12, s2); w32(m + 16, (uint32_t)ns[k]); w32(m + 20, ms - 20); w32(m + 24, 1); w32(m + 28, ms - 20);
        if (!k) HDR1 = mo + s2;
        for (size_t i = 0; i < ns[k]; ++i) {
            unsigned char *r = m + s2 + 128 * i;
            w32(r, 0x000B0100 + (uint32_t)i); w32(r + 4, hs[k][i].type); w32(r + 12, hs[k][i].n); w32(r + 0x14, hs[k][i].at);
            w32(r + 0x28, hs[k][i].ext); w32(r + 0x4C, hs[k][i].stype); memcpy(r + 0x50, hs[k][i].name, strlen(hs[k][i].name));
        }
        mo += ms;
    }
    MAPN = mo;
    return MAPN;
}
static const hd H1[] = {
    { 1, 1, 0, 100, 1, "Music_A.LS0" },
    { 1, 1, 102, 197, 2, "Music_A.LS0" },
    { 1, 0, 0, 5000, 1, "Music_A.LS0" },      /* (internal, though it names the file: ignored) */
    { 10, 1, 0, 9999, 1, "Music_A.LS0" },     /* (not a sound header: ignored) */
    { 1, 1, 0, 64, 1, "other.ls0" },
    { 1, 1, 64, 64, 1, "other.ls0" },
};
static const hd H2[] = {
    { 1, 1, 102, 197, 2, "music_a.ls0" },     /* (named again, in another case) */
    { 1, 1, 300, 50, 4, "MUSIC_A.LS0" },
    { 1, 1, 0, 100, 1, "Music_A.LS0" },
    { 1, 1, 350, 51, 1, "Music_A.LS0" },
};
static unsigned char S[512];
#define SN 404u   /* 350 + 51 = 401, then 3 bytes of pad */

int main(int argc, char **argv)
{
    char err[256] = "";
    lst L;
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            char *eq = strchr(argv[i], '=');
            if (eq) *eq = 0;
            size_t n = 0, mn = 0;
            unsigned char *a = ptest_slurp(argv[i], &n), *m = eq ? ptest_slurp(eq + 1, &mn) : NULL;
            CHECK(a != NULL);
            if (!a) continue;
            ptest_mem m1, m2;
            vg_reader c = ptest_reader(&m1, a, n), s = ptest_reader(&m2, m, mn);
            size_t cnt = 0;
            int ok;
            if (eq) ok = vg_plugin_ubistream.list_sides(&c, &s, on_member, &L, err, sizeof err) == VG_OK;
            else ok = vg_plugin_ubilayers.recognise(&c) && vg_plugin_ubilayers.list(&c, on_member, &L, err, sizeof err) == VG_OK;
            memset(&L, 0, sizeof L);
            (void)cnt;
            CHECK(ok);
            fprintf(stderr, "  %s: %s %s\n", argv[i], ok ? "listed" : "REFUSED", ok ? "" : err);
            free(a); free(m);
        }
        return PTEST_DONE();
    }
    for (unsigned k = 0; k < sizeof S; ++k) S[k] = (unsigned char)(k * 11 + 5);
    mkmap(H1, 6, H2, 4);
    {
        ptest_mem m; vg_reader c = ptest_reader(&m, S, SN);
        CHECK(vg_plugin_ubistream.recognise(&c) == 0 && vg_plugin_ubistream.nsides == 1 && vg_plugin_ubistream.list == NULL);   /* (offered by name only) */
        static unsigned char z4[4], o8[8] = { 'R', 'I', 'F', 'F', 0, 0, 0, 0 };
        ptest_mem m4, m8; vg_reader c4 = ptest_reader(&m4, z4, 4), c8 = ptest_reader(&m8, o8, 8);
        CHECK(vg_plugin_ubistream.recognise(&c4) == 0 && vg_plugin_ubistream.recognise(&c8) == 0);
    }
    CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_OK && L.n == 4);
    const mem *x;
    CHECK((x = find(&L, "00000000.pcm")) && x->at == 0 && x->size == 100);
    CHECK((x = find(&L, "00000066.adp")) && x->at == 102 && x->size == 197);
    CHECK((x = find(&L, "0000012c.ima")) && x->at == 300 && x->size == 50);
    CHECK((x = find(&L, "0000015e.pcm")) && x->at == 350 && x->size == 51);
    for (size_t i = 1; i < L.n; ++i) CHECK(strcmp(L.m[i - 1].path, L.m[i].path) < 0);
    CHECK(slist(S, 401, MAP, MAPN, &L, err) == VG_OK && L.n == 4);   /* (no pad after the last) */
    CHECK(slist(S, 128, MAP, MAPN, &L, err) == VG_OK && L.n == 2 && find(&L, "00000040.pcm"));   /* (the other file) */
    /* refused */
    CHECK(slist(S, SN + 1, MAP, MAPN, &L, err) == VG_ERR && strstr(err, "no stream file"));
    CHECK(slist(S, 400, MAP, MAPN, &L, err) == VG_ERR && strstr(err, "no stream file"));
    {
        hd g[4]; memcpy(g, H2, sizeof g); g[3].at = 354; g[3].n = 47;   /* (a gap of 4 before the last) */
        mkmap(H1, 6, g, 4); CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_ERR && strstr(err, "no stream file"));
        memcpy(g, H2, sizeof g); g[1].n = 51;                        /* (the IMA sound overlaps the next) */
        mkmap(H1, 6, g, 4); CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_ERR && strstr(err, "no stream file"));
        memcpy(g, H2, sizeof g); g[3].at = 352; g[3].n = 49;          /* (another file of the same size, other ranges) */
        g[0].name = g[1].name = g[2].name = g[3].name = "B.LS0";
        hd h[10]; memcpy(h, H1, sizeof H1); memcpy(h + 6, H2, sizeof H2);
        mkmap(h, 10, g, 4); CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_ERR && strstr(err, "both fit"));
        memcpy(g, H2, sizeof g); g[0].name = g[1].name = g[2].name = g[3].name = "B.LS0";   /* (the same ranges: fine) */
        mkmap(h, 10, g, 4); CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_OK && L.n == 4);
    }
    mkmap(H1, 6, H2, 4); w32(MAP, 6);
    CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_ERR && strstr(err, "not a version 7"));
    mkmap(H1, 6, H2, 4); w32(MAP + 12 + 0x30 + 12, 9000);
    CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_ERR && strstr(err, "not inside"));
    {
        ptest_mem m; vg_reader c = ptest_reader(&m, S, 403);
        CHECK(vg_plugin_ubistream.recognise(&c) == 0);
    }
    /* random damage to the map and the container */
    {
        mkmap(H1, 6, H2, 4);
        unsigned char *y = malloc(MAPN), *z = malloc(SN);
        uint64_t s = 0x9E3779B97F4A7C15ull;
        int ok = 0, bad = 0;
        for (int it = 0; it < 4000; ++it) {
            memcpy(y, MAP, MAPN); memcpy(z, S, SN);
            for (int j = 0; j < 1 + it % 4; ++j) {
                s ^= s << 13; s ^= s >> 7; s ^= s << 17;
                const size_t at = (s >> 8) % 4 == 0 ? (s >> 12) % 120 : HDR1 + (s >> 12) % (MAPN - HDR1);
                y[at] ^= (unsigned char)(1u << (s % 8));
                z[(s >> 20) % SN] ^= 1;
            }
            if (slist(z, SN, y, MAPN, &L, err) == VG_OK) { ++ok; for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].at + L.m[i].size <= SN); }
            else ++bad;
        }
        fprintf(stderr, "ubistream random damage: %d listed, %d refused (no crash)\n", ok, bad);
        free(y); free(z);
    }

    /* ---- UBILAYERS ---- */
    {
        static unsigned char A[2048];
        const uint32_t sz[3] = { 300, 402, 501 };
        uint32_t at = 0, st[3];
        memset(A, 0, sizeof A);
        for (int k = 0; k < 3; ++k) {
            st[k] = at;
            unsigned char *h = A + at;
            w32(h, 2); w32(h + 4, 3); w32(h + 8, sz[k]); w32(h + 12, 20); w32(h + 16, 1104);
            for (uint32_t q = 44; q < sz[k]; ++q) h[q] = (unsigned char)(q * 3 + k);
            at += sz[k] + (4 - sz[k] % 4) % 4;
        }
        const size_t AN = st[2] + sz[2] + 1;   /* (the last pad cut to 1 byte) */
        CHECK(lrecog(A, AN) == 1 && vg_plugin_ubilayers.nsides == 0);
        CHECK(llist(A, AN, &L, err) == VG_OK && L.n == 3);
        CHECK((x = find(&L, "00000000.lyr")) && x->size == 300);
        CHECK((x = find(&L, "0000012c.lyr")) && x->at == 300 && x->size == 402);
        CHECK((x = find(&L, "000002c0.lyr")) && x->at == 704 && x->size == 501);
        CHECK(llist(A, st[2] + sz[2], &L, err) == VG_OK && L.n == 3);
        CHECK(lrecog(A, st[1]) == 0 && llist(A, st[1], &L, err) == VG_ERR && strstr(err, "alone"));
        CHECK(lrecog(A, AN + 3) == 0 && llist(A, AN + 3, &L, err) == VG_ERR);   /* (a pad longer than 3: no stream after) */
        CHECK(lrecog(A, st[2] + 60) == 0 && llist(A, st[2] + 60, &L, err) == VG_ERR && strstr(err, "head"));   /* (past the end) */
        w32(A + st[1] + 4, 2);
        CHECK(lrecog(A, AN) == 0 && llist(A, AN, &L, err) == VG_ERR && strstr(err, "layers"));
        w32(A + st[1] + 4, 3); w32(A + st[1], 3);
        CHECK(lrecog(A, AN) == 0 && llist(A, AN, &L, err) == VG_ERR && strstr(err, "head at 300"));
        w32(A + st[1], 2);
        uint64_t s = 12345;
        int ok = 0;
        for (int it = 0; it < 3000; ++it) {
            unsigned char B[2048];
            memcpy(B, A, AN);
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            const uint32_t k = (uint32_t)(s % 3), off = (uint32_t)((s >> 8) % 16);
            B[st[k] + off] ^= (unsigned char)(1u << ((s >> 20) % 8));
            if (lrecog(B, AN)) { CHECK(llist(B, AN, &L, err) == VG_OK); ++ok; for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].at + L.m[i].size <= AN); }
        }
        fprintf(stderr, "ubilayers random damage: %d still listed (no crash)\n", ok);
        (void)le32p;
    }
    return PTEST_DONE();
}
