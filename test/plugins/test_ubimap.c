/* test_ubimap.c - the UBIMAP plugin (src/plugins/ubimap.c): Ubisoft's version 7 sound maps (Splinter Cell's MAPS.SM0 and
 * MAPS.LM0).
 *
 * A synthetic file laid out as Splinter Cell's: two maps. "First" has four sound headers (a 10-type event header, two
 * PCM sounds, one external sound no pair names) and one PCM group with a 2-byte pad between its sounds; "Menu" has a
 * PCM sound and an ADPCM sound (stream type 2: group 1), its group table listing group 1 first, and a pair whose offset is
 * FFFFFFFF. Checked: every pair's sound by "<map>/<name>", at its group's offset plus the pair's, its size the header's;
 * the group by stream type (1: group 0, else group 1); a repeated name gets "~2"; an unnamed sound "<index>.snd".
 * Refused: another version, maps past the file, a pair naming a header past the section or one that is not a sound, a
 * sound past its group, a group the map lacks, a group inside the map's header, no sound. Random damage: refused or
 * listed, never a crash. Version 2 passes every one of those checks too (run twice, once a version).
 *
 * UBIMAP 2's newer layouts. A 0x00160002 map file (Double Agent's MAPS.SM2) of two maps: "MapA" has a sequence header,
 * an internal Xbox IMA sound (stream type 0: group 0), an internal Ubi ADPCM sound (type 3: group 1, listed first in
 * its pair table with flag bit 31) and an external sound no pair names; its groups follow its 2,048-byte header, padded;
 * "MapB" names one range by two headers (listed once, under the smaller id). Refused: a pair naming the external
 * header, a sound past its group's used size, a group inside its map's header, a pair index past the headers, a map
 * table head other than 1, 0, a map file whose sounds are all external (MAPS.LM2). A 0x00150000 bank (Far Cry Instincts):
 * two internal sounds and an external one; refused: a byte more, a sound past its group, a bank whose sounds are all
 * external. Random damage to both: refused or listed inside the file, never a crash.
 * Extra arguments: real files (each must list through version 2; the member count printed). */
#include "ptest.h"

extern const vg_plugin vg_plugin_ubimap, vg_plugin_ubimap2;
static const vg_plugin *P = &vg_plugin_ubimap2;

static uint32_t le32p(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[96]; uint64_t size, at; uint32_t kind; } mem;
typedef struct lst { mem m[32]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 32) return VG_ERR;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0; x->kind = m->kind;
    return VG_OK;
}
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }
static const mem *find(const lst *L, const char *path)
{
    for (size_t i = 0; i < L->n; ++i) if (!strcmp(L->m[i].path, path)) return &L->m[i];
    return NULL;
}
static size_t count = 0;
static int counter(void *u, const vg_member *m) { (void)u; if (m->kind == VG_FILE) ++count; return VG_OK; }

static unsigned char A[8192];
static size_t AN;

/* a sound header at h: id, type, size, external flag, stream type, name */
static void hdr(unsigned char *h, uint32_t type, uint32_t size, uint32_t external, uint32_t stype, const char *name)
{
    memset(h, 0, 128);
    w32(h, 0x000B0100); w32(h + 4, type); w32(h + 8, 1); w32(h + 12, size); w32(h + 0x28, external); w32(h + 0x4C, stype);
    memcpy(h + 0x50, name, strlen(name));
    w32(h + 0x78, 1); w32(h + 0x7C, 0xFFFFFFFF);
}

/* the map header at mo with nh sound headers, ns events; section 3 with np pairs and ng groups; returns the header's
 * size. pairs: (index, offset); groups: (id, size, file offset) */
static uint32_t map(uint32_t mo, uint32_t nh, uint32_t np, const uint32_t (*pairs)[2], uint32_t ng, const uint32_t (*groups)[3])
{
    unsigned char *m = A + mo;
    const uint32_t ns = 2, s1 = 0x24, s2 = s1 + ns * 0x58, sx = s2 + nh * 128, sxs = 24, s3 = sx + sxs;
    w32(m, 0); w32(m + 4, s1); w32(m + 8, ns); w32(m + 12, s2); w32(m + 16, nh); w32(m + 20, s3); w32(m + 24, 1); w32(m + 28, sx); w32(m + 32, sxs);
    memset(m + s1, 0x5A, ns * 0x58);
    memset(m + sx, 0x33, sxs);
    unsigned char *q = m + s3;
    w32(q, 0xFFFFFFFF); w32(q + 4, 20); w32(q + 8, np); w32(q + 12, 20 + 8 * np); w32(q + 16, ng);
    for (uint32_t i = 0; i < np; ++i) { w32(q + 20 + 8 * i, 0x40000000u | pairs[i][0]); w32(q + 24 + 8 * i, pairs[i][1]); }
    for (uint32_t i = 0; i < ng; ++i) { unsigned char *g = q + 20 + 8 * np + 16 * i; w32(g, groups[i][0]); w32(g + 4, groups[i][1]); w32(g + 8, groups[i][1]); w32(g + 12, groups[i][2]); }
    return s3 + 20 + 8 * np + 16 * ng;
}

/* offsets of the two maps' sections (for the damage cases) */
static uint32_t M1, M1S2, M2, M2S2, G1, G2a, G2b;

static size_t make(const char *n2, const char *n3)
{
    memset(A, 0, sizeof A);
    w32(A, 7); w32(A + 4, 12); w32(A + 8, 2);
    const uint32_t tab = 12;
    M1 = tab + 2 * 0x30;
    /* map 1: headers 0 (event), 1, 2 (PCM sounds in group 0), 3 (external) */
    const uint32_t p1[2][2] = { { 2, 0 }, { 1, 302 } };
    uint32_t g1[1][3] = { { 0, 302 + 200 + 2, 0 } };
    uint32_t sz1 = map(M1, 4, 2, p1, 1, g1);   /* (size first: the group lies after it) */
    G1 = M1 + sz1;
    g1[0][2] = G1;
    sz1 = map(M1, 4, 2, p1, 1, g1);
    M1S2 = M1 + 0x24 + 2 * 0x58;
    hdr(A + M1S2, 10, 0, 0, 0, "");
    hdr(A + M1S2 + 128, 1, 200, 0, 1, n2);
    hdr(A + M1S2 + 256, 1, 300, 0, 1, n3);
    hdr(A + M1S2 + 384, 1, 999, 1, 1, "EXTERN.wav");
    for (uint32_t k = 0; k < 504; ++k) A[G1 + k] = (unsigned char)(k * 7 + 3);
    /* map 2 after map 1's group: header 0 PCM in group 0, header 1 ADPCM in group 1, header 2 a sound whose pair is FFFFFFFF */
    M2 = G1 + 504;
    const uint32_t p2[3][2] = { { 1, 0 }, { 0, 0 }, { 2, 0xFFFFFFFF } };
    uint32_t g2[2][3] = { { 1, 401, 0 }, { 0, 150, 0 } };
    uint32_t sz2 = map(M2, 3, 3, p2, 2, g2);
    G2b = M2 + sz2;            /* group 1 first in the file, then group 0 */
    G2a = G2b + 401;
    g2[0][2] = G2b; g2[1][2] = G2a;
    sz2 = map(M2, 3, 3, p2, 2, g2);
    M2S2 = M2 + 0x24 + 2 * 0x58;
    hdr(A + M2S2, 1, 150, 0, 1, "click.wav");
    hdr(A + M2S2 + 128, 1, 401, 0, 2, "MENU.adp");
    hdr(A + M2S2 + 256, 1, 10, 0, 1, "gone.wav");
    for (uint32_t k = 0; k < 551; ++k) A[G2b + k] = (unsigned char)(k * 13 + 1);
    AN = G2a + 150;
    unsigned char *e = A + tab;
    w32(e + 8, M1); w32(e + 12, sz1); memcpy(e + 16, "First\0junk", 10);
    w32(e + 0x30, 1); w32(e + 0x30 + 8, M2); w32(e + 0x30 + 12, sz2); memcpy(e + 0x30 + 16, "Menu", 4);
    return AN;
}

/* ---- version 2: the 0x00160002 map file and the 0x00150000 bank ---- */

static unsigned char B[24576];
static size_t BN;
static uint32_t MA, MB;

/* an 88-byte header at r: id, type, size, offset, flags, stream type, name offset in section X */
static void h2(unsigned char *r, uint32_t id, uint32_t type, uint32_t size, uint32_t off, uint32_t flags, uint32_t st, uint32_t xn)
{
    memset(r, 0, 0x58);
    w32(r, id); w32(r + 4, type); w32(r + 8, size); w32(r + 0x10, off); w32(r + 0x20, flags); w32(r + 0x48, st); w32(r + 0x4C, xn);
}

/* one map at mo: nh headers (filled by the caller at the returned offset of section 2), pairs and groups; ms its size */
static uint32_t map16(uint32_t mo, uint32_t ms, uint32_t nh, uint32_t np, const uint32_t (*pairs)[2], uint32_t ng, const uint32_t (*groups)[4])
{
    unsigned char *m = B + mo;
    const uint32_t s1 = 44, s2 = s1 + 72, xb = s2 + nh * 0x58, sxs = 16, s3 = xb + sxs;
    w32(m, 0); w32(m + 4, s1); w32(m + 8, 1); w32(m + 12, s2); w32(m + 16, nh); w32(m + 20, xb); w32(m + 24, 0);
    w32(m + 28, s3); w32(m + 32, 1); w32(m + 36, 0); w32(m + 40, sxs);
    memset(m + s1, 0x5A, 72);
    memcpy(m + xb, "STREAM.SS2", 10);
    unsigned char *q = m + s3;
    w32(q, 0xFFFFFFFF); w32(q + 4, 20); w32(q + 8, np); w32(q + 12, 20 + 8 * np); w32(q + 16, ng);
    for (uint32_t i = 0; i < np; ++i) { w32(q + 20 + 8 * i, pairs[i][0]); w32(q + 24 + 8 * i, pairs[i][1]); }
    for (uint32_t i = 0; i < ng; ++i) { unsigned char *g = q + 20 + 8 * np + 16 * i; w32(g, groups[i][0]); w32(g + 4, groups[i][1]); w32(g + 8, groups[i][2]); w32(g + 12, groups[i][3]); }
    (void)ms;
    return s2;
}

static size_t make16(void)
{
    memset(B, 0, sizeof B);
    w32(B, 0x00160002); w32(B + 4, 0x40); w32(B + 8, 2);
    w32(B + 0x40, 1); w32(B + 0x44, 0);
    MA = 0x800; MB = MA + 3 * 2048;
    /* MapA: header 2,048 bytes, group 0 (300 used) at MA + 2048, group 1 (150 used) at MA + 4096 */
    const uint32_t pa[2][2] = { { 0x80000000u | 2, 0 }, { 1, 0 } };
    const uint32_t ga[2][4] = { { 0, 2048, 300, MA + 2048 }, { 1, 2048, 150, MA + 4096 } };
    uint32_t s2 = map16(MA, 2048, 4, 2, pa, 2, ga);
    h2(B + MA + s2, 0x00010005, 5, 0, 0, 0, 0, 0xFFFFFFFF);
    h2(B + MA + s2 + 0x58, 0x00010001, 1, 300, 0, 0x06, 0, 0xFFFFFFFF);
    h2(B + MA + s2 + 0xB0, 0x00010002, 1, 150, 0, 0x07, 3, 0xFFFFFFFF);
    h2(B + MA + s2 + 0x108, 0x00010003, 1, 999, 0x800, 0x0F, 0, 0);
    for (uint32_t k = 0; k < 300; ++k) B[MA + 2048 + k] = (unsigned char)(k * 7 + 1);
    for (uint32_t k = 0; k < 150; ++k) B[MA + 4096 + k] = (unsigned char)(k * 5 + 2);
    /* MapB: one range named by two headers */
    const uint32_t pb[2][2] = { { 1, 0 }, { 0, 0 } };
    const uint32_t gb[1][4] = { { 0, 2048, 100, MB + 2048 } };
    s2 = map16(MB, 2048, 2, 2, pb, 1, gb);
    h2(B + MB + s2, 0x00020009, 1, 100, 0, 0x06, 0, 0xFFFFFFFF);
    h2(B + MB + s2 + 0x58, 0x00020004, 1, 100, 0, 0x06, 0, 0xFFFFFFFF);
    for (uint32_t k = 0; k < 100; ++k) B[MB + 2048 + k] = (unsigned char)(k * 3 + 9);
    unsigned char *e = B + 0x48;
    w32(e, MA); w32(e + 4, 2048); memcpy(e + 8, "MapA", 4);
    w32(e + 52, MB); w32(e + 56, 2048); memcpy(e + 60, "MapB\0junk", 9);
    BN = MB + 4096;
    return BN;
}

static size_t make15(void)
{
    memset(B, 0, sizeof B);
    w32(B, 0x00150000); w32(B + 4, 1); w32(B + 8, 3); w32(B + 12, 1); w32(B + 16, 16); w32(B + 20, 0xFFFFFFFF); w32(B + 24, 0xFFFFFFFF);
    memset(B + 28, 0x5A, 72);
    const uint32_t s2 = 28 + 72, sx = s2 + 3 * 0x58, s3 = sx + 16, d = s3 + 8;
    h2(B + s2, 0x02C60000, 1, 200, 0, 0x07, 0, 0xFFFFFFFF);
    h2(B + s2 + 0x58, 0x02C60001, 1, 5000, 0, 0x0F, 0, 0);
    h2(B + s2 + 0xB0, 0x02C60002, 1, 100, 200, 0x07, 0, 0xFFFFFFFF);
    memcpy(B + sx, "GameCommon.LS2", 14);
    w32(B + s3, 0); w32(B + s3 + 4, 300);
    for (uint32_t k = 0; k < 300; ++k) B[d + k] = (unsigned char)(k * 11 + 4);
    BN = d + 300;
    return BN;
}

static void damage(size_t n, size_t hi, const char *what)
{
    unsigned char *y = malloc(n);
    uint64_t s = 0x2545F4914F6CDD1Dull;
    int ok = 0, bad = 0;
    lst L;
    char err[256];
    for (int it = 0; it < 4000; ++it) {
        memcpy(y, B, n);
        for (int j = 0; j < 1 + it % 4; ++j) {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            y[(s >> 12) % hi] ^= (unsigned char)(1u << (s % 8));
        }
        if (recog(y, n)) {
            if (list(y, n, &L, err, sizeof err) == VG_OK || L.n >= 32) { ++ok; for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].kind != VG_FILE || L.m[i].at + L.m[i].size <= n); }
            else ++bad;
        }
    }
    fprintf(stderr, "%s random damage: %d listed, %d refused after recognised (no crash)\n", what, ok, bad);
    CHECK(bad == 0);
    free(y);
}

static void v2_checks(void)
{
    lst L;
    char err[256] = "";
    const mem *x;
    P = &vg_plugin_ubimap2;
    CHECK(P->version == 2 && P->nsides == 0 && P->decode == NULL);
    size_t n = make16();
    CHECK(recog(B, n) == 1);
    CHECK(list(B, n, &L, err, sizeof err) == VG_OK && L.n == 2 + 3);
    CHECK((x = find(&L, "MapA/00010001.ima")) && x->at == MA + 2048 && x->size == 300);
    CHECK((x = find(&L, "MapA/00010002.adp")) && x->at == MA + 4096 && x->size == 150);
    CHECK((x = find(&L, "MapB/00020004.ima")) && x->at == MB + 2048 && x->size == 100);
    CHECK(find(&L, "MapA/00010003.ima") == NULL && find(&L, "MapB/00020009.ima") == NULL);
    {
        ptest_mem m; vg_reader r = ptest_reader(&m, B, n);
        CHECK(vg_plugin_ubimap.recognise(&r) == 0);   /* (version 1 never takes the newer layouts) */
    }
    const uint32_t s2a = 44 + 72, s3a = s2a + 4 * 0x58 + 16;
    n = make16(); w32(B + MA + s3a + 20 + 8, 3);                      CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "not an internal sound"));
    n = make16(); w32(B + MA + s2a + 0x58 + 8, 301);                  CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "runs past its group"));
    n = make16(); w32(B + MA + s2a + 0x58 + 8, 300); w32(B + MA + s3a + 36 + 8, 2049); CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "not after its header"));
    n = make16(); w32(B + MA + s3a + 36 + 12, MA + 2000);             CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "not after its header"));
    n = make16(); w32(B + MA + s3a + 20, 0x80000000u | 4);            CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "names header 4"));
    n = make16(); w32(B + 0x40, 2);                                   CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "1, 0"));
    n = make16(); w32(B + 8, 3);                                      CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "not inside"));
    n = make16(); w32(B + MA + s3a + 8, 0); w32(B + MB + 44 + 72 + 2 * 0x58 + 16 + 8, 0);
    CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "no sound"));
    n = make16(); CHECK(recog(B, n - 1) == 0);
    n = make16(); damage(n, MB + 600, "0x00160002 map");

    n = make15();
    CHECK(recog(B, n) == 1);
    CHECK(list(B, n, &L, err, sizeof err) == VG_OK && L.n == 2);
    CHECK((x = find(&L, "02c60000.ima")) && x->at == n - 300 && x->size == 200);
    CHECK((x = find(&L, "02c60002.ima")) && x->at == n - 100 && x->size == 100);
    CHECK(recog(B, n + 1) == 0 && list(B, n + 1, &L, err, sizeof err) == VG_ERR && strstr(err, "not at its end"));
    n = make15(); w32(B + 28 + 72 + 0xB0 + 8, 101);                   CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "runs past its group"));
    n = make15(); w32(B + 28 + 72 + 0x20, 0x0F); w32(B + 28 + 72 + 0xB0 + 0x20, 0x0F);
    CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "no sound"));
    n = make15(); w32(B + 28 + 72 + 0x48, 3);                          CHECK(recog(B, n) == 0 && list(B, n, &L, err, sizeof err) == VG_ERR && strstr(err, "does not have"));
    n = make15(); damage(n, n, "0x00150000 bank");
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            CHECK(a != NULL);
            if (!a) continue;
            ptest_mem m;
            vg_reader r = ptest_reader(&m, a, n);
            char err[256] = "";
            count = 0;
            int ok = P->recognise(&r) == 1 && P->list(&r, counter, NULL, err, sizeof err) == VG_OK;
            CHECK(ok);
            fprintf(stderr, "  %s: %s, %zu sounds %s\n", argv[i], ok ? "listed" : "REFUSED", count, err);
            free(a);
        }
        return PTEST_DONE();
    }
    lst L;
    char err[256] = "";
    for (int pv = 1; pv <= 2; ++pv) {
    P = pv == 1 ? &vg_plugin_ubimap : &vg_plugin_ubimap2;
    size_t n = make("A.wav", "B.wav");
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK);
    CHECK(L.n == 2 + 2 + 2);   /* two folders, four sounds */
    const mem *x;
    CHECK((x = find(&L, "First")) && x->kind == VG_DIR);
    CHECK((x = find(&L, "Menu")) && x->kind == VG_DIR);
    CHECK((x = find(&L, "First/A.wav")) && x->at == G1 + 302 && x->size == 200);
    CHECK((x = find(&L, "First/B.wav")) && x->at == G1 && x->size == 300);
    CHECK((x = find(&L, "Menu/click.wav")) && x->at == G2a && x->size == 150);
    CHECK((x = find(&L, "Menu/MENU.adp")) && x->at == G2b && x->size == 401);
    CHECK(find(&L, "First/EXTERN.wav") == NULL && find(&L, "Menu/gone.wav") == NULL);
    for (size_t i = 1; i < L.n; ++i) CHECK(strcmp(L.m[i - 1].path, L.m[i].path) < 0);
    CHECK(P->decode == NULL && P->encoder_open == NULL && P->nsides == 0);
    /* a repeated name, an empty name */
    n = make("A.wav", "A.wav");
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && find(&L, "First/A.wav") && find(&L, "First/A.wav~2"));
    n = make("", "B.wav");
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && (x = find(&L, "First/1.snd")) && x->size == 200);
    /* refused */
    n = make("A.wav", "B.wav"); w32(A, 6);                           CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "version 7"));
    n = make("A.wav", "B.wav"); w32(A + 8, 200);                     CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "maps"));
    n = make("A.wav", "B.wav"); w32(A + 12 + 0x30 + 12, 8000);       CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "not inside the file"));
    n = make("A.wav", "B.wav"); w32(A + M1S2 + 128 + 12, 203);        CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "runs past its group"));
    n = make("A.wav", "B.wav"); w32(A + M1S2 + 128 + 12, 202);        CHECK(recog(A, n) == 1);   /* (to the group's pad: still inside) */
    n = make("A.wav", "B.wav"); w32(A + M1S2 + 256 + 4, 10);          CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "not a sound"));
    n = make("A.wav", "B.wav"); w32(A + M1S2 + 256 + 0x4C, 4);        CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "does not have"));
    n = make("A.wav", "B.wav"); w32(A + M2S2 + 128 + 0x4C, 1);        CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "runs past"));
    {
        n = make("A.wav", "B.wav");
        const uint32_t s3 = le32p(A + M1 + 20);
        w32(A + M1 + s3 + 20, 0x40000000u | 9);                       CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "names header 9"));
        n = make("A.wav", "B.wav");
        w32(A + M1 + s3 + 20 + 16 + 12, M1 + 10);                     CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "not after its header"));
        n = make("A.wav", "B.wav");
        w32(A + M1 + s3 + 8, 0); w32(A + M2 + le32p(A + M2 + 20) + 8, 0);
        CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "no sound"));
    }
    n = make("A.wav", "B.wav");                                     CHECK(recog(A, 60) == 0 && recog(A, M2 + 10) == 0);
    /* random damage */
    n = make("A.wav", "B.wav");
    unsigned char *y = malloc(n);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 5000; it++) {
        memcpy(y, A, n);
        for (int j = 0; j < 1 + it % 5; j++) {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            const size_t at = (s >> 8) % 3 == 0 ? (s >> 12) % 120 : (s >> 8) % 3 == 1 ? M1 + (s >> 12) % (G1 - M1) : M2 + (s >> 12) % (G2b - M2);
            y[at] ^= (unsigned char)(1u << (s % 8));
        }
        if (recog(y, n)) { if (list(y, n, &L, err, sizeof err) == VG_OK || L.n >= 32) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused after recognised (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(y);
    }
    v2_checks();
    return PTEST_DONE();
}
