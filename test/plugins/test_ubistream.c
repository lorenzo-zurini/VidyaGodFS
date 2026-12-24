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
 * UBISTREAM 2 passes every UBISTREAM check above (run twice). Its version 0x00160002 side input: a map file whose audio
 * headers with flag bit 3 and layer headers (type 6) name "Amb.SS2" (an Xbox IMA sound, a PCM sound, a layered stream,
 * a sound named again; an internal sound and another file's sound ignored); each sound on a 2,048-byte boundary.
 * Checked: "<offset>.<ima|pcm|lyr>" and their ranges; refused: a size not a multiple of 2,048, a gap of a whole 2,048,
 * a file longer than the last sound's rounded end.
 * UBIDATSTREAM 1: a DAT2 archive (side 1) and its index (side 2, entries out of offset order) holding a member that is
 * no bank, a broken bank, and banks of two identities in two languages (in language order) naming "Speech.LS2", and a
 * bank naming "Music.SS2". Checked: each language's file listed with its own banks' sounds (k = 0 and k = 1), the .SS2
 * by its one bank; refused: a file neither language fills, two languages filling one file with other ranges, an index
 * that does not fill side 2, an entry past side 1. Random damage to the banks: refused or listed inside, no crash.
 * Extra arguments: real files, "stream=map" for UBISTREAM (version 2), "stream=dat+fat" for UBIDATSTREAM, a file alone
 * for UBILAYERS (each must list). */
#include "ptest.h"

extern const vg_plugin vg_plugin_ubistream, vg_plugin_ubistream2, vg_plugin_ubidatstream, vg_plugin_ubilayers, vg_plugin_ubilayers2;
static const vg_plugin *LP = &vg_plugin_ubilayers;
static const vg_plugin *SP = &vg_plugin_ubistream;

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
    return SP->list_sides(&c, &s, on_member, L, err, 256);
}
static int llist(const unsigned char *a, size_t n, lst *L, char *err)
{
    ptest_mem m;
    vg_reader c = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return LP->list(&c, on_member, L, err, 256);
}
static int lrecog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader c = ptest_reader(&m, a, n); return LP->recognise(&c); }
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

/* ---- UBISTREAM 2's version 0x00160002 side input ---- */
static unsigned char M2[4096];
static size_t M2N;
typedef struct h16 { uint32_t type, flags, at, n, st; int xn; } h16;
static void hw(unsigned char *r, uint32_t id, const h16 *h)
{
    memset(r, 0, 0x58);
    w32(r, id); w32(r + 4, h->type);
    if (h->type == 6) { w32(r + 0x20, 2); w32(r + 0x2C, h->n); w32(r + 0x34, h->at); w32(r + 0x3C, h->xn < 0 ? 0xFFFFFFFF : (uint32_t)h->xn); }
    else { w32(r + 8, h->n); w32(r + 0x10, h->at); w32(r + 0x20, h->flags); w32(r + 0x48, h->st); w32(r + 0x4C, h->xn < 0 ? 0xFFFFFFFF : (uint32_t)h->xn); }
}
/* one map (section X: "Amb.SS2" at 0, "Other.SS2" at 8) holding the headers h[0, nh) */
static size_t mk16(const h16 *h, size_t nh)
{
    memset(M2, 0, sizeof M2);
    w32(M2, 0x00160002); w32(M2 + 4, 12); w32(M2 + 8, 1); w32(M2 + 12, 1); w32(M2 + 16, 0);
    const uint32_t mo = 12 + 8 + 52, s2 = 44, xb = s2 + (uint32_t)nh * 0x58, sxs = 24, s3 = xb + sxs, ms = s3 + 20;
    w32(M2 + 20, mo); w32(M2 + 24, ms); memcpy(M2 + 28, "level", 5);
    unsigned char *m = M2 + mo;
    w32(m + 4, 44); w32(m + 8, 0); w32(m + 12, s2); w32(m + 16, (uint32_t)nh); w32(m + 20, xb); w32(m + 28, s3); w32(m + 32, 1); w32(m + 36, 0); w32(m + 40, sxs);
    for (size_t i = 0; i < nh; ++i) hw(m + s2 + 0x58 * i, 0x00300000u + (uint32_t)i, &h[i]);
    memcpy(m + xb, "Amb.SS2\0Other.SS2", 17);
    w32(m + s3, 0xFFFFFFFF); w32(m + s3 + 4, 20); w32(m + s3 + 12, 20);
    M2N = mo + ms;
    return M2N;
}
static const h16 HA[] = {
    { 1, 0x0F, 0, 3000, 0, 0 },          /* Xbox IMA at 0 */
    { 1, 0x09, 4096, 100, 1, 0 },        /* PCM at 4,096 (3,000 rounds up to 4,096) */
    { 6, 0, 6144, 5000, 0, 0 },          /* a layered stream at 6,144 */
    { 1, 0x0F, 0, 3000, 0, 0 },          /* (named again) */
    { 1, 0x07, 0, 9000, 0, 0 },          /* (internal: no flag bit 3, ignored) */
    { 1, 0x0F, 0, 2048, 0, 8 },          /* (Other.SS2) */
    { 6, 0, 0, 77, 0, -1 },              /* (a layer naming no file: ignored) */
    { 5, 0, 0, 0, 0, 0 },                /* (a sequence: ignored) */
};
static unsigned char Z[16384];
static void zero(uint32_t a, uint32_t b) { memset(Z + a, 0, b - a); }

static void v2_checks(void)
{
    lst L;
    char err[256] = "";
    const mem *x;
    SP = &vg_plugin_ubistream2;
    for (unsigned k = 0; k < sizeof Z; ++k) Z[k] = (unsigned char)(k * 13 + 7) | 1;
    zero(3000, 4096); zero(4196, 6144); zero(11144, 12288);   /* (the pads of zeros) */
    Z[2999] = 0;   /* (a sound's last byte a zero: another name's pad there, in the cases below) */
    mk16(HA, 8);
    CHECK(slist(Z, 12288, M2, M2N, &L, err) == VG_OK && L.n == 3);
    CHECK((x = find(&L, "00000000.ima")) && x->at == 0 && x->size == 3000);
    CHECK((x = find(&L, "00001000.pcm")) && x->at == 4096 && x->size == 100);
    CHECK((x = find(&L, "00001800.lyr")) && x->at == 6144 && x->size == 5000);
    CHECK(slist(Z, 2048, M2, M2N, &L, err) == VG_OK && L.n == 1 && find(&L, "00000000.ima"));   /* (Other.SS2) */
    CHECK(slist(Z, 12287, M2, M2N, &L, err) == VG_ERR && strstr(err, "2,048"));
    CHECK(slist(Z, 14336, M2, M2N, &L, err) == VG_ERR && strstr(err, "no stream file the map names has sounds that fill this file"));
    {
        h16 g[8]; memcpy(g, HA, sizeof g); g[1].at = 6144; g[2].at = 8192;   /* (a gap of a whole 2,048) */
        mk16(g, 8); CHECK(slist(Z, 14336, M2, M2N, &L, err) == VG_ERR && strstr(err, "no stream file"));
        memcpy(g, HA, sizeof g); g[1].at = 3000;                          /* (off its boundary) */
        mk16(g, 8); CHECK(slist(Z, 12288, M2, M2N, &L, err) == VG_ERR && strstr(err, "no stream file"));
    }
    mk16(HA, 8);
    Z[3500] = 1;
    CHECK(slist(Z, 12288, M2, M2N, &L, err) == VG_ERR && strstr(err, "not zeros"));
    Z[3500] = 0;
    {
        h16 g[9]; memcpy(g, HA, sizeof HA); g[8] = (h16){ 1, 0x0F, 4096, 2000, 0, 8 };   /* (Other.SS2 also fills it, fewer pad bytes) */
        g[5].at = 0; g[5].n = 3001; g[6] = (h16){ 6, 0, 6144, 5001, 0, 8 };
        mk16(g, 9); CHECK(slist(Z, 12288, M2, M2N, &L, err) == VG_OK && L.n == 3 && (x = find(&L, "00000000.ima")) && x->size == 3000);
        g[8].n = 101; g[5].n = 2999; g[6].n = 5000;                                       /* (as many pad bytes, other ranges) */
        mk16(g, 9); CHECK(slist(Z, 12288, M2, M2N, &L, err) == VG_ERR && strstr(err, "as many pad bytes"));
    }
    mk16(HA, 8); w32(M2 + 8, 0);
    CHECK(slist(Z, 12288, M2, M2N, &L, err) == VG_ERR && strstr(err, "maps"));
    mk16(HA, 8); w32(M2 + 8, 2);   /* (a second entry over the map itself: not after the table) */
    CHECK(slist(Z, 12288, M2, M2N, &L, err) == VG_ERR && strstr(err, "not inside"));
    mk16(HA, 8); w32(M2 + 20 + 4, 4000);
    CHECK(slist(Z, 12288, M2, M2N, &L, err) == VG_ERR && strstr(err, "not inside"));
    {
        mk16(HA, 8);
        unsigned char *y = malloc(M2N);
        uint64_t s = 77;
        int ok = 0, bad = 0;
        for (int it = 0; it < 4000; ++it) {
            memcpy(y, M2, M2N);
            for (int j = 0; j < 1 + it % 4; ++j) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; y[(s >> 12) % M2N] ^= (unsigned char)(1u << (s % 8)); }
            if (slist(Z, 12288, y, M2N, &L, err) == VG_OK) { ++ok; for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].at + L.m[i].size <= 12288); }
            else ++bad;
        }
        fprintf(stderr, "ubistream 2 (0x00160002) random damage: %d listed, %d refused (no crash)\n", ok, bad);
        free(y);
    }
}

/* ---- UBIDATSTREAM ---- */
static unsigned char D[8192], F[256];
static size_t DN, FN;
typedef struct bs { uint32_t at, n, st; int xn; } bs;
/* a whole 0x00150000 bank at D + DN: headers id (ident << 16) + i, every sound external, section X "Speech.LS2\0Music.SS2" */
static uint32_t mkbank(uint32_t ident, const bs *b, uint32_t nb, int broken)
{
    unsigned char *p = D + DN;
    const uint32_t s2 = 28, sx = s2 + nb * 0x58, sxs = 24;
    memset(p, 0, sx + sxs);
    w32(p, 0x00150000); w32(p + 4, 0); w32(p + 8, nb); w32(p + 12, 0); w32(p + 16, sxs); w32(p + 20, 0xFFFFFFFF); w32(p + 24, 0xFFFFFFFF);
    for (uint32_t i = 0; i < nb; ++i) {
        h16 h = { 1, 0x0F, b[i].at, b[i].n, b[i].st, b[i].xn };
        hw(p + s2 + 0x58 * i, (ident << 16) + i, &h);
    }
    memcpy(p + sx, "Speech.LS2\0Music.SS2", 20);
    const uint32_t n = sx + sxs + (broken ? 4 : 0);
    DN += n;
    return n;
}
static uint32_t FOFF[8], FSZ[8], FCNT;
static void addf(uint32_t off, uint32_t n) { FOFF[FCNT] = off; FSZ[FCNT] = n; ++FCNT; }
static void mkdat(int swap)
{
    memset(D, 0x11, sizeof D);
    DN = 0; FCNT = 0;
    addf(0, 100); DN = 100;                                                      /* (no bank) */
    { bs b[1] = { { 0, 10, 0, 0 } }; uint32_t o = (uint32_t)DN; addf(o, mkbank(9, b, 1, 1)); }   /* (not whole: skipped) */
    /* language 0's banks, then language 1's (identity 1 and 2 each) */
    { bs b[2] = { { 0, 3000, 0, 0 }, { 0, 1000, 3, 11 } }; uint32_t o = (uint32_t)DN; addf(o, mkbank(1, b, 2, 0)); }
    { bs b[1] = { { 4096, 100, 0, 0 } }; uint32_t o = (uint32_t)DN; addf(o, mkbank(2, b, 1, 0)); }
    { bs b[1] = { { 0, swap == 1 ? 2999 : swap == 2 ? 3000 : 2000, 0, 0 } }; uint32_t o = (uint32_t)DN; addf(o, mkbank(1, b, 1, 0)); }
    { bs b[1] = { { swap ? 4096 : 2048, swap ? 101 : 1000, 0, 0 } }; uint32_t o = (uint32_t)DN; addf(o, mkbank(2, b, 1, 0)); }
    memcpy(F, "DAT2", 4); w32(F + 4, FCNT);
    for (uint32_t i = 0; i < FCNT; ++i) { const uint32_t j = FCNT - 1 - i; w32(F + 8 + 12 * i, FOFF[j]); w32(F + 12 + 12 * i, FSZ[j]); w32(F + 16 + 12 * i, 0x1000u * i); }
    FN = 8 + 12 * FCNT;
}
static int dlist(const unsigned char *a, size_t n, lst *L, char *err)
{
    ptest_mem m1, m2, m3;
    vg_reader c = ptest_reader(&m1, a, n), s[2] = { ptest_reader(&m2, D, DN), ptest_reader(&m3, F, FN) };
    memset(L, 0, sizeof *L);
    return vg_plugin_ubidatstream.list_sides(&c, s, on_member, L, err, 256);
}
static void dat_checks(void)
{
    lst L;
    char err[256] = "";
    const mem *x;
    CHECK(vg_plugin_ubidatstream.nsides == 2 && vg_plugin_ubidatstream.list == NULL);
    for (unsigned k = 0; k < sizeof Z; ++k) Z[k] = (unsigned char)(k * 13 + 7) | 1;
    zero(3000, 4096); zero(4196, 6144); zero(2000, 2048); zero(1000, 2048);
    Z[2999] = 0;
    mkdat(0);
    CHECK(dlist(Z, 6144, &L, err) == VG_OK && L.n == 2);                                  /* language 0 */
    CHECK((x = find(&L, "00000000.ima")) && x->size == 3000 && (x = find(&L, "00001000.ima")) && x->size == 100);
    CHECK(dlist(Z, 4096, &L, err) == VG_OK && L.n == 2);                                  /* language 1 */
    CHECK((x = find(&L, "00000000.ima")) && x->size == 2000 && (x = find(&L, "00000800.ima")) && x->at == 2048 && x->size == 1000);
    CHECK(dlist(Z, 2048, &L, err) == VG_OK && L.n == 1 && (x = find(&L, "00000000.adp")) && x->size == 1000);   /* Music.SS2 */
    CHECK(dlist(Z, 8192, &L, err) == VG_ERR && strstr(err, "no stream file the banks name has sounds that fill this file"));
    CHECK(dlist(Z, 6145, &L, err) == VG_ERR && strstr(err, "2,048"));
    mkdat(1);   /* (both languages fill 6,144 bytes, with other ranges and as many pad bytes) */
    CHECK(dlist(Z, 6144, &L, err) == VG_ERR && strstr(err, "both fill"));
    mkdat(2);   /* (both fill it; language 0 leaves one pad byte more) */
    CHECK(dlist(Z, 6144, &L, err) == VG_OK && L.n == 2 && (x = find(&L, "00001000.ima")) && x->size == 100);
    mkdat(0); w32(F + 4, FCNT + 1);
    CHECK(dlist(Z, 6144, &L, err) == VG_ERR && strstr(err, "do not fill"));
    mkdat(0); w32(F + 4, FCNT - 1);
    CHECK(dlist(Z, 6144, &L, err) == VG_ERR && strstr(err, "do not fill"));
    mkdat(0); w32(F + 8, (uint32_t)DN);
    CHECK(dlist(Z, 6144, &L, err) == VG_ERR && strstr(err, "past side input 1"));
    mkdat(0); memcpy(F, "FAT2", 4);
    CHECK(dlist(Z, 6144, &L, err) == VG_ERR && strstr(err, "not a DAT2"));
    {
        ptest_mem m; vg_reader c = ptest_reader(&m, Z, 6144);
        CHECK(vg_plugin_ubidatstream.recognise(&c) == 0);   /* (offered by name only) */
        c.size = 6000; CHECK(vg_plugin_ubidatstream.recognise(&c) == 0);
        CHECK(dlist(Z, 6000, &L, err) == VG_ERR && strstr(err, "2,048-byte"));
    }
    mkdat(0);
    unsigned char save[8192];
    memcpy(save, D, DN);
    uint64_t s = 99;
    int ok = 0, bad = 0;
    for (int it = 0; it < 4000; ++it) {
        memcpy(D, save, DN);
        for (int j = 0; j < 1 + it % 4; ++j) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; D[100 + (s >> 12) % (DN - 100)] ^= (unsigned char)(1u << (s % 8)); }
        if (dlist(Z, 6144, &L, err) == VG_OK) { ++ok; for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].at + L.m[i].size <= 6144); }
        else ++bad;
    }
    fprintf(stderr, "ubidatstream random damage: %d listed, %d refused (no crash)\n", ok, bad);
    memcpy(D, save, DN);
}

/* ---- UBILAYERS 2: version 7 heads ---- */
static unsigned char Y[16384];
static size_t mk7(uint32_t n0, uint32_t n1, uint32_t l1)
{
    memset(Y, 0, sizeof Y);
    w32(Y, 7); w32(Y + 4, 0x3B); w32(Y + 8, 3); w32(Y + 12, n0);
    for (uint32_t k = 16; k < n0; ++k) Y[k] = (unsigned char)(k * 5 + 1);
    const uint32_t b = (n0 + 2047) / 2048 * 2048;
    w32(Y + b, 7); w32(Y + b + 4, 4); w32(Y + b + 8, l1); w32(Y + b + 12, n1);
    for (uint32_t k = 16; k < n1; ++k) Y[b + k] = (unsigned char)(k * 3 + 2);
    return (b + n1 + 2047) / 2048 * 2048;
}
static void layers7_checks(void)
{
    lst L;
    char err[256] = "";
    const mem *x;
    LP = &vg_plugin_ubilayers2;
    size_t n = mk7(3000, 2500, 3);
    CHECK(n == 8192 && lrecog(Y, n) == 1);
    CHECK(llist(Y, n, &L, err) == VG_OK && L.n == 2);
    CHECK((x = find(&L, "00000000.lyr")) && x->size == 3000 && (x = find(&L, "00001000.lyr")) && x->at == 4096 && x->size == 2500);
    LP = &vg_plugin_ubilayers;
    CHECK(lrecog(Y, n) == 0);   /* (version 1 never takes version 7 heads) */
    LP = &vg_plugin_ubilayers2;
    CHECK(lrecog(Y, 4096) == 0 && llist(Y, 4096, &L, err) == VG_ERR && strstr(err, "alone"));
    CHECK(lrecog(Y, n + 2048) == 0 && llist(Y, n + 2048, &L, err) == VG_ERR && strstr(err, "head at 8192"));
    CHECK(lrecog(Y, n - 1) == 0 && llist(Y, n - 1, &L, err) == VG_ERR && strstr(err, "2,048-byte end"));
    n = mk7(3000, 2500, 2); CHECK(lrecog(Y, n) == 0 && llist(Y, n, &L, err) == VG_ERR && strstr(err, "layers"));
    n = mk7(3000, 2500, 3); w32(Y + 12, 4097);   /* (the first stream runs over the second's head) */
    CHECK(lrecog(Y, n) == 0 && llist(Y, n, &L, err) == VG_ERR);
    n = mk7(3000, 6000, 3);                    /* (the last ends exactly on the file's end) */
    CHECK(n == 10240 && llist(Y, n, &L, err) == VG_OK && L.n == 2);
    n = mk7(3000, 2500, 3); w32(Y + 4096 + 12, 4097);   /* (the last runs past the file's end) */
    CHECK(lrecog(Y, n) == 0 && llist(Y, n, &L, err) == VG_ERR && strstr(err, "head at 4096"));
}

int main(int argc, char **argv)
{
    char err[256] = "";
    lst L;
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            char *eq = strchr(argv[i], '=');
            if (eq) *eq = 0;
            char *plus = eq ? strchr(eq + 1, '+') : NULL;
            if (plus) *plus = 0;
            size_t n = 0, mn = 0, fn = 0;
            unsigned char *a = ptest_slurp(argv[i], &n), *m = eq ? ptest_slurp(eq + 1, &mn) : NULL, *f = plus ? ptest_slurp(plus + 1, &fn) : NULL;
            CHECK(a != NULL);
            if (!a) continue;
            ptest_mem m1, m2;
            vg_reader c = ptest_reader(&m1, a, n), s = ptest_reader(&m2, m, mn);
            size_t cnt = 0;
            int ok;
            ptest_mem m3;
            vg_reader ss[2] = { s, ptest_reader(&m3, f, fn) };
            memset(&L, 0, sizeof L);
            if (plus) ok = vg_plugin_ubidatstream.list_sides(&c, ss, on_member, &L, err, sizeof err) == VG_OK;
            else if (eq) ok = vg_plugin_ubistream2.list_sides(&c, &s, on_member, &L, err, sizeof err) == VG_OK;
            else ok = vg_plugin_ubilayers.recognise(&c) && vg_plugin_ubilayers.list(&c, on_member, &L, err, sizeof err) == VG_OK;
            (void)cnt;
            CHECK(ok);
            fprintf(stderr, "  %s: %s %s (%zu members shown of at most 64)\n", argv[i], ok ? "listed" : "REFUSED", ok ? "" : err, L.n);
            free(a); free(m); free(f);
        }
        return PTEST_DONE();
    }
    const mem *x;
    for (int pv = 1; pv <= 2; ++pv) {
    SP = pv == 1 ? &vg_plugin_ubistream : &vg_plugin_ubistream2;
    for (unsigned k = 0; k < sizeof S; ++k) S[k] = (unsigned char)(k * 11 + 5);
    mkmap(H1, 6, H2, 4);
    {
        ptest_mem m; vg_reader c = ptest_reader(&m, S, SN);
        CHECK(SP->recognise(&c) == 0 && SP->nsides == 1 && SP->list == NULL);   /* (offered by name only) */
        static unsigned char z4[4], o8[8] = { 'R', 'I', 'F', 'F', 0, 0, 0, 0 };
        ptest_mem m4, m8; vg_reader c4 = ptest_reader(&m4, z4, 4), c8 = ptest_reader(&m8, o8, 8);
        CHECK(SP->recognise(&c4) == 0 && SP->recognise(&c8) == 0);
    }
    CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_OK && L.n == 4);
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
    CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_ERR && strstr(err, pv == 1 ? "not a version 7" : "neither a version 7"));
    mkmap(H1, 6, H2, 4); w32(MAP + 12 + 0x30 + 12, 9000);
    CHECK(slist(S, SN, MAP, MAPN, &L, err) == VG_ERR && strstr(err, "not inside"));
    {
        ptest_mem m; vg_reader c = ptest_reader(&m, S, 403);
        CHECK(SP->recognise(&c) == 0);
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
        fprintf(stderr, "ubistream %d random damage: %d listed, %d refused (no crash)\n", pv, ok, bad);
        free(y); free(z);
    }
    }
    v2_checks();
    dat_checks();

    /* ---- UBILAYERS (both versions) ---- */
    for (int pv = 1; pv <= 2; ++pv) {
        LP = pv == 1 ? &vg_plugin_ubilayers : &vg_plugin_ubilayers2;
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
        CHECK(lrecog(A, AN) == 1 && LP->nsides == 0);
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
        fprintf(stderr, "ubilayers %d random damage: %d still listed (no crash)\n", pv, ok);
        (void)le32p;
    }
    layers7_checks();
    return PTEST_DONE();
}
