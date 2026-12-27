/* test_esbar.c - the ESBAR plugin (src/plugins/esbar.c): Ensemble Studios' .bar archives.
 *
 * A synthetic Age of Mythology archive (28-byte header, three files, one in a folder by '\', one of no bytes, the
 * directory's offsets and entries ending the archive) and a synthetic Age of Empires III one ("ESPN", a 292-byte header,
 * the UTF-16 directory with a non-ASCII name): names, ranges. Refused or not recognised: the two sizes unequal, a file
 * over the directory, a file in the header, an unterminated name, a directory not ending at the end, the counts
 * disagreeing, a wrong version. Random damage: refused or listed, never a crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_esbar;
static const vg_plugin *P = &vg_plugin_esbar;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[64]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 16 || m->kind != VG_FILE) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->nx = m->nextents; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

static unsigned char A[4096];
static size_t D0;
/* Age of Mythology: files at 28 (100 bytes), 128 (0 bytes), 128 (50 bytes) */
static size_t make_aom(void)
{
    memset(A, 0, sizeof A);
    const char *nm[3] = { "game.cfg", "empty.txt", "spc\\aomsp01.scn" };
    const uint32_t at[3] = { 28, 128, 128 }, len[3] = { 100, 0, 50 };
    for (uint32_t k = 28; k < 178; ++k) A[k] = (unsigned char)(k * 3);
    const size_t D = 178;
    D0 = D;
    w32(A + 8, 0x7b5f0451); w32(A + 12, 3); w32(A + 20, (uint32_t)D); w32(A + 24, 8);
    size_t p = D + 12, rel = 0;
    for (int i = 0; i < 3; ++i) {
        w32(A + D + 4 * i, (uint32_t)rel);
        w32(A + p, at[i]); w32(A + p + 4, len[i]); w32(A + p + 8, len[i]);
        A[p + 12] = 0xd2; A[p + 13] = 0x07; A[p + 14] = 9; A[p + 15] = 30;
        strcpy((char *)A + p + 20, nm[i]);
        const size_t e = 20 + strlen(nm[i]) + 1;
        p += e; rel += e;
    }
    return p;
}
/* Age of Empires III: files at 292 (40 bytes) and 332 (12 bytes) */
static size_t make_aoe3(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "ESPN", 4); w32(A + 4, 2); w32(A + 8, 0x44332211u);
    for (uint32_t k = 292; k < 344; ++k) A[k] = (unsigned char)(k * 5);
    const size_t D = 344;
    D0 = D;
    w32(A + 276, 0x1234); w32(A + 280, 2); w32(A + 284, (uint32_t)D);
    size_t p = D;
    const char *root = "Data\\";
    w32(A + p, 5); p += 4;
    for (int k = 0; k < 5; ++k) { A[p] = (unsigned char)root[k]; p += 2; }
    w32(A + p, 2); p += 4;
    const uint16_t n0[] = { 'a', '\\', 'x', '.', 'x', 'm', 'b' }, n1[] = { 0x00e9, '.', 't', 'x', 't' };
    w32(A + p, 292); w32(A + p + 4, 40); w32(A + p + 8, 40); memset(A + p + 12, 0xcc, 16); w32(A + p + 28, 7); p += 32;
    for (int k = 0; k < 7; ++k) { A[p] = (unsigned char)n0[k]; A[p + 1] = (unsigned char)(n0[k] >> 8); p += 2; }
    w32(A + p, 332); w32(A + p + 4, 12); w32(A + p + 8, 12); memset(A + p + 12, 0xcc, 16); w32(A + p + 28, 5); p += 32;
    for (int k = 0; k < 5; ++k) { A[p] = (unsigned char)n1[k]; A[p + 1] = (unsigned char)(n1[k] >> 8); p += 2; }
    return p;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    unsigned char *x = malloc(sizeof A);
    /* Age of Mythology */
    size_t n = make_aom();
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK((m = find(&L, "game.cfg")) && m->at == 28 && m->size == 100);
    CHECK((m = find(&L, "empty.txt")) && m->size == 0 && m->nx == 0);
    CHECK((m = find(&L, "spc/aomsp01.scn")) && m->at == 128 && m->size == 50);
    const size_t e0 = D0 + 12;
    memcpy(x, A, sizeof A); w32(x + e0 + 8, 99);         CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "outside"));
    memcpy(x, A, sizeof A); w32(x + e0 + 4, 151); w32(x + e0 + 8, 151); CHECK(recog(x, n) == 0);   /* (over the directory) */
    memcpy(x, A, sizeof A); w32(x + e0 + 4, 150); w32(x + e0 + 8, 150); CHECK(recog(x, n) == 1);   /* (up to it) */
    memcpy(x, A, sizeof A); w32(x + e0, 20);              CHECK(recog(x, n) == 0);                 /* (in the header) */
    memcpy(x, A, sizeof A);                              CHECK(recog(x, n - 1) == 0 && list(x, n - 1, &L, err, sizeof err) == VG_ERR);   /* (the last name cut) */
    memcpy(x, A, sizeof A); x[n] = 0;                    CHECK(recog(x, n + 1) == 0 && list(x, n + 1, &L, err, sizeof err) == VG_ERR && strstr(err, "does not end"));
    memcpy(x, A, sizeof A); x[4] = 1;                    CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 12, 0);              CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + D0 + 8, 4000);       CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);   /* (an entry offset past the directory) */
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; size_t at = (s >> 8) % (n - D0 + 28); x[at < 28 ? at : D0 + at - 28] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage (Age of Mythology): %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    /* Age of Empires III */
    n = make_aoe3();
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 2);
    CHECK((m = find(&L, "a/x.xmb")) && m->at == 292 && m->size == 40);
    CHECK((m = find(&L, "\xc3\xa9.txt")) && m->at == 332 && m->size == 12);
    memcpy(x, A, sizeof A); w32(x + 4, 3);               CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A); w32(x + D0 + 14, 3);         CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "count"));
    memcpy(x, A, sizeof A); w32(x + D0 + 18 + 28, 8);    CHECK(recog(x, n) == 0);   /* (a name one character too long) */
    memcpy(x, A, sizeof A); w32(x + D0 + 18, 280);       CHECK(recog(x, n) == 0);   /* (in the header) */
    memcpy(x, A, sizeof A); x[n] = 0;                    CHECK(recog(x, n + 1) == 0);
    s = 0x1234567ull; ok = bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[D0 + (s >> 8) % (n - D0)] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage (Age of Empires III): %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
