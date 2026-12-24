/* test_jimage.c - the JIMAGE plugin (src/plugins/jimage.c): the Java runtime's lib/modules.
 *
 * A synthetic image (three resources: one with a parent folder and an extension, one without a parent, one of no
 * bytes): names, ranges. Refused or not recognised: another magic, another version, an index past the end, a location
 * past the locations, an attribute of an unknown kind, a name offset past the strings, a resource past the end. Random
 * damage: refused or listed, never a crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_jimage;
static const vg_plugin *P = &vg_plugin_jimage;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[96]; uint64_t size, at; size_t nx; } mem;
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

static unsigned char A[1024];
static size_t I0, LOC0, STR0;
/* strings: 0 "", 1 "java.base", 11 "java/lang", 21 "Object", 28 "class", 34 "module-info" */
static const char STRS[] = "\0java.base\0java/lang\0Object\0class\0module-info";
static size_t loc(unsigned char *p, uint32_t mod, uint32_t par, uint32_t base, uint32_t ext, uint32_t off, uint32_t size, uint32_t csize)
{
    size_t k = 0;
    p[k++] = 1 << 3; p[k++] = (unsigned char)mod;
    if (par) { p[k++] = 2 << 3; p[k++] = (unsigned char)par; }
    p[k++] = 3 << 3; p[k++] = (unsigned char)base;
    if (ext) { p[k++] = 4 << 3; p[k++] = (unsigned char)ext; }
    p[k++] = 5 << 3 | 1; p[k++] = (unsigned char)(off >> 8); p[k++] = (unsigned char)off;
    if (csize) { p[k++] = 6 << 3; p[k++] = (unsigned char)csize; }
    p[k++] = 7 << 3 | 1; p[k++] = (unsigned char)(size >> 8); p[k++] = (unsigned char)size;
    p[k++] = 0;
    return k;
}
static size_t make(void)
{
    memset(A, 0, sizeof A);
    const uint32_t T = 3;
    unsigned char L[128];
    size_t l0 = 0, o[3];
    o[0] = l0; l0 += loc(L + l0, 1, 11, 21, 28, 0, 300, 0);
    o[1] = l0; l0 += loc(L + l0, 1, 0, 34, 28, 300, 80, 50);   /* (compressed: 50 bytes stored, 80 when inflated) */
    o[2] = l0; l0 += loc(L + l0, 1, 11, 21, 0, 0, 0, 0);
    w32(A, 0xCAFEDADAu); w32(A + 4, 0x00010000u); w32(A + 12, T); w32(A + 16, T); w32(A + 20, (uint32_t)l0); w32(A + 24, sizeof STRS);
    for (uint32_t k = 0; k < T; ++k) { w32(A + 28 + 4 * k, k); w32(A + 28 + 4 * T + 4 * k, (uint32_t)o[k]); }
    LOC0 = 28 + 8 * T;
    memcpy(A + LOC0, L, l0);
    STR0 = LOC0 + l0;
    memcpy(A + STR0, STRS, sizeof STRS);
    I0 = STR0 + sizeof STRS;
    for (size_t k = I0; k < I0 + 350; ++k) A[k] = (unsigned char)(k * 7);
    return I0 + 350;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    size_t n = make();
    CHECK(recog(A, n) == 1 && list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK((m = find(&L, "java.base/java/lang/Object.class")) && m->at == I0 && m->size == 300);
    CHECK((m = find(&L, "java.base/module-info.class")) && m->at == I0 + 300 && m->size == 50);
    CHECK((m = find(&L, "java.base/java/lang/Object")) && m->size == 0 && m->nx == 0);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); x[0] = 0xDB;                 CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A); w32(x + 4, 0x00020000u);     CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "version"));
    memcpy(x, A, sizeof A); w32(x + 24, 5000);           CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "does not fit"));
    memcpy(x, A, sizeof A); w32(x + 28 + 12 + 8, 200);   CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "past the locations"));
    memcpy(x, A, sizeof A); x[LOC0] = 9 << 3;            CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "kind"));
    memcpy(x, A, sizeof A); x[LOC0 + 1] = 200;           CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "strings"));
    memcpy(x, A, sizeof A);                              CHECK(recog(x, n - 1) == 0 && strstr((list(x, n - 1, &L, err, sizeof err), err), "outside"));
    memcpy(x, A, sizeof A); x[STR0 + sizeof STRS - 1] = 'x'; CHECK(recog(x, n) == 0);   /* (the last string unterminated) */
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % I0] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
