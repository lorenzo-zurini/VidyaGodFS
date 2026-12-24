/* test_pvol.c - the PVOL plugin (src/plugins/pvol.c): Starsiege: Tribes' Darkstar volumes.
 *
 * A synthetic volume (two VBLK blocks, a vols chunk of odd size padded to even, a voli chunk of two entries ending the
 * volume, and the same without the last padding byte): names, ranges. Refused or not recognised: another magic, the index
 * past the end, no vols or voli chunk, a voli size not a whole number of entries, bytes after the voli chunk, a name
 * offset past the names, a block that is not a VBLK or whose size is not the entry's, a block over the index. Random
 * damage: refused or listed, never a crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_pvol;
static const vg_plugin *P = &vg_plugin_pvol;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[64]; uint64_t size, at; size_t nx; } mem;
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
enum { B0 = 8, B1 = 8 + 8 + 100, I = 8 + 8 + 100 + 8 + 40 };
static size_t VOLI;
static size_t make(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "PVOL", 4); w32(A + 4, I);
    memcpy(A + B0, "VBLK", 4); w32(A + B0 + 4, 100 | 0x80000000u); for (int k = 0; k < 100; ++k) A[B0 + 8 + k] = (unsigned char)(k + 1);
    memcpy(A + B1, "VBLK", 4); w32(A + B1 + 4, 40 | 0x80000000u); for (int k = 0; k < 40; ++k) A[B1 + 8 + k] = (unsigned char)(k * 3);
    memcpy(A + I, "vols", 4); w32(A + I + 4, 19);   /* "action.cs\0shell.gui\0" less one: 9+1+9 = 19 */
    memcpy(A + I + 8, "action.cs\0shell.gu", 19);
    A[I + 8 + 18] = 0;   /* (the second name is "shell.gu") */
    size_t p = I + 8 + 19 + 1;
    VOLI = p;
    memcpy(A + p, "voli", 4); w32(A + p + 4, 34);
    w32(A + p + 8 + 4, 0); w32(A + p + 8 + 8, B0); w32(A + p + 8 + 12, 100);
    w32(A + p + 25 + 4, 10); w32(A + p + 25 + 8, B1); w32(A + p + 25 + 12, 40);
    return p + 8 + 34;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    size_t n = make();
    CHECK(recog(A, n) == 1 && list(A, n, &L, err, sizeof err) == VG_OK && L.n == 2);
    CHECK((m = find(&L, "action.cs")) && m->at == B0 + 8 && m->size == 100);
    CHECK((m = find(&L, "shell.gu")) && m->at == B1 + 8 && m->size == 40);
    CHECK(recog(A, n + 1) == 1);   /* (the voli chunk's padding byte there) */
    CHECK(recog(A, n + 2) == 0);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); x[1] = 'W';                       CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 4, (uint32_t)n);         CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); x[I] = 'V';                       CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "vols"));
    memcpy(x, A, sizeof A); x[VOLI] = 'V';                    CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "voli"));
    memcpy(x, A, sizeof A); w32(x + VOLI + 4, 33);            CHECK(recog(x, n - 1) == 0);
    memcpy(x, A, sizeof A); w32(x + VOLI + 25 + 4, 19);       CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "name"));
    memcpy(x, A, sizeof A); x[B1] = 'W';                      CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "VBLK"));
    memcpy(x, A, sizeof A); w32(x + VOLI + 25 + 12, 39);      CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + VOLI + 25 + 12, 41); w32(x + B1 + 4, 41 | 0x80000000u); CHECK(recog(x, n) == 0);   /* (over the index) */
    memcpy(x, A, sizeof A); w32(x + VOLI + 8 + 8, 4);         CHECK(recog(x, n) == 0);   /* (in the header) */
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; size_t at = (s >> 8) % (n - I + 16); x[at < 16 ? at : I + at - 16] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
