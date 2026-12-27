/* test_p5ck.c - the P5CK plugin (src/plugins/p5ck.c): TimeSplitters: Future Perfect's packs.
 *
 * A synthetic pack as the game's (three files at 16-byte boundaries from 16, two of them with the same hash, a file of no
 * bytes, the directory ending the pack): names, ranges. Refused or not recognised: another magic, a directory that does
 * not end the pack, a directory not a whole number of entries, a file out of order, a file over the directory, a file
 * in the header, a non-zero fourth word. Random damage: refused or listed, never a crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_p5ck;
static const vg_plugin *P = &vg_plugin_p5ck;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[32]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 16) return VG_OK;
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
static size_t make(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "P5CK", 4);
    const uint32_t h[4] = { 0x88f0d885u, 0xed386e3fu, 0xed386e3fu, 0x12345678u }, at[4] = { 16, 1040, 1600, 1600 }, len[4] = { 1018, 555, 0, 300 };
    for (int i = 0; i < 4; ++i) for (uint32_t k = 0; k < len[i]; ++k) A[at[i] + k] = (unsigned char)(i * 31 + k);
    const uint32_t D = 1904;
    w32(A + 4, D); w32(A + 8, 64);
    for (int i = 0; i < 4; ++i) { w32(A + D + 16 * i, h[i]); w32(A + D + 16 * i + 4, at[i]); w32(A + D + 16 * i + 8, len[i]); }
    return D + 64;
}

int main(void)
{
    char err[256] = "";
    lst L;
    size_t n = make();
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 4);
    const mem *m;
    CHECK((m = find(&L, "88f0d885.bin")) && m->at == 16 && m->size == 1018);
    CHECK((m = find(&L, "ed386e3f.bin")) && m->at == 1040 && m->size == 555);
    CHECK((m = find(&L, "ed386e3f.bin~2")) && m->size == 0 && m->nx == 0);
    CHECK((m = find(&L, "12345678.bin")) && m->at == 1600 && m->size == 300);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); x[1] = '6';                 CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A);                             CHECK(recog(x, n + 16) == 0 && list(x, n + 16, &L, err, sizeof err) == VG_ERR && strstr(err, "does not end"));
    memcpy(x, A, sizeof A); w32(x + 8, 60); w32(x + 4, 1908); CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 1904 + 16 + 4, 900); CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "out of order"));
    memcpy(x, A, sizeof A); w32(x + 1904 + 48 + 8, 305); CHECK(recog(x, n) == 0);   /* (one byte over the directory) */
    memcpy(x, A, sizeof A); w32(x + 1904 + 48 + 8, 304); CHECK(recog(x, n) == 1);   /* (up to it) */
    memcpy(x, A, sizeof A); w32(x + 1904 + 4, 8);       CHECK(recog(x, n) == 0);   /* (inside the header) */
    memcpy(x, A, sizeof A); x[1904 + 16 + 12] = 1;      CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "fourth"));
    memcpy(x, A, sizeof A); w32(x + 4, 8); w32(x + 8, (uint32_t)n - 8); CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 8, 72);            CHECK(recog(x, n + 8) == 0 && list(x, n + 8, &L, err, sizeof err) == VG_ERR);   /* (not a whole number of entries) */
    CHECK(recog(A, 20) == 0);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; size_t at = (s >> 8) % 80; x[at < 16 ? at : 1904 + at - 16] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
