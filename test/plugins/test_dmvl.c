/* test_dmvl.c - the DMVL plugin (src/plugins/dmvl.c): Descent II's movie libraries.
 *
 * A synthetic library (three files, one of no bytes): names, ranges. Refused or not recognised: another magic, no files,
 * a table past the end, sizes that do not add up (short and long), an empty name, a name not terminated in 13 bytes.
 * Random damage: refused or listed, never a crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_dmvl;
static const vg_plugin *P = &vg_plugin_dmvl;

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

static unsigned char A[1024];
static size_t make(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "DMVL", 4); w32(A + 4, 3);
    const char *nm[3] = { "INTRO.MVE", "EMPTY.MVE", "ABCDEFGHIJ.M" };
    const uint32_t len[3] = { 300, 0, 120 };
    for (int i = 0; i < 3; ++i) { memcpy(A + 8 + 17 * i, nm[i], strlen(nm[i])); w32(A + 8 + 17 * i + 13, len[i]); }
    for (size_t k = 59; k < 59 + 420; ++k) A[k] = (unsigned char)(k * 11);
    return 59 + 420;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    size_t n = make();
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK((m = find(&L, "INTRO.MVE")) && m->at == 59 && m->size == 300);
    CHECK((m = find(&L, "EMPTY.MVE")) && m->size == 0 && m->nx == 0);
    CHECK((m = find(&L, "ABCDEFGHIJ.M")) && m->at == 359 && m->size == 120);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); x[0] = 'X';                 CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A); w32(x + 4, 0);              CHECK(recog(x, n) == 0 && recog(x, 8) == 0 && list(x, 8, &L, err, sizeof err) == VG_ERR);   /* (no files: not a library, even when nothing follows) */
    memcpy(x, A, sizeof A); w32(x + 4, 1000);           CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "does not fit"));
    memcpy(x, A, sizeof A);                             CHECK(recog(x, n - 1) == 0 && strstr((list(x, n - 1, &L, err, sizeof err), err), "add up"));
    memcpy(x, A, sizeof A);                             CHECK(recog(x, n + 1) == 0);
    memcpy(x, A, sizeof A); x[8] = 0;                   CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "name"));
    memcpy(x, A, sizeof A); x[8 + 34 + 12] = 'K';       CHECK(recog(x, n) == 0);   /* (13 characters, no NUL) */
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % 59] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
