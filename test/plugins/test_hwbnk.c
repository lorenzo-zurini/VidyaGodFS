/* test_hwbnk.c - the HWBNK plugin (src/plugins/hwbnk.c): Homeworld's sound banks.
 *
 * A synthetic bank (three PCH0 patches, the sounds after them each after 4 bytes, one in another order than its patch):
 * names, ranges. Refused or not recognised: another magic, no patches, a table past the end, a patch that is not PCH0, a
 * sound inside the patches, a sound past the end, two sounds overlapping. Random damage: refused or listed, never a
 * crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_hwbnk;
static const vg_plugin *P = &vg_plugin_hwbnk;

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
enum { H = 12 + 3 * 56 };
static size_t make(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "BNK0", 4); w32(A + 4, 0x12345678); w32(A + 8, 3);
    const uint32_t at[3] = { H + 4, H + 4 + 100 + 4 + 50 + 4, H + 4 + 100 + 4 }, len[3] = { 100, 30, 50 };
    for (int i = 0; i < 3; ++i) {
        memcpy(A + 12 + 56 * i, "PCH0", 4); w32(A + 12 + 56 * i + 12, at[i]); w32(A + 12 + 56 * i + 16, len[i]);
        for (uint32_t k = 0; k < len[i]; ++k) A[at[i] + k] = (unsigned char)(i * 50 + k);
    }
    return at[1] + len[1];
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    size_t n = make();
    CHECK(recog(A, n) == 1 && list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK((m = find(&L, "000.pcm")) && m->at == H + 4 && m->size == 100);
    CHECK((m = find(&L, "001.pcm")) && m->at == H + 4 + 158 && m->size == 30);
    CHECK((m = find(&L, "002.pcm")) && m->at == H + 4 + 104 && m->size == 50);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); x[3] = '1';                      CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A); w32(x + 8, 0);                   CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 8, 100);                 CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "does not fit"));
    memcpy(x, A, sizeof A); x[12 + 56] = 'p';                CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "PCH0"));
    memcpy(x, A, sizeof A); w32(x + 12 + 12, H - 4);         CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "outside"));
    memcpy(x, A, sizeof A);                                  CHECK(recog(x, n - 1) == 0);
    memcpy(x, A, sizeof A); w32(x + 12 + 16, 105);           CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "overlap"));
    memcpy(x, A, sizeof A); w32(x + 12 + 16, 104);           CHECK(recog(x, n) == 1);   /* (up to the next sound) */
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % H] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
