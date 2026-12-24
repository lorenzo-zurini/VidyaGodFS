/* test_scuas.c - the SCUAS plugin (src/plugins/scuas.c): Splinter Cell: Double Agent's .uas sound packages.
 *
 * A synthetic package (a count and a table, two RIFF WAVE files, a second table, a third RIFF WAVE to the end): ranges.
 * Refused or not recognised: no count, no RIFF in the first 64 KiB, a table of 64 KiB or more, a last file past the end,
 * bytes after the last file that are no RIFF, one sound alone, a "RIFF" without "WAVE". Random damage: refused or listed,
 * never a crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_scuas;
static const vg_plugin *P = &vg_plugin_scuas;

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

static unsigned char A[200000];
static size_t riff(size_t at, uint32_t datan)
{
    memcpy(A + at, "RIFF", 4); w32(A + at + 4, 4 + datan); memcpy(A + at + 8, "WAVE", 4);
    for (uint32_t k = 0; k < datan; ++k) A[at + 12 + k] = (unsigned char)(k * 5 + at);
    return 12 + datan;
}
static size_t T2;
static size_t make(void)
{
    memset(A, 0, sizeof A);
    w32(A, 3); memcpy(A + 4, "Amb_Ship\xa7(1621295)", 18);
    size_t p = 372;
    p += riff(p, 1000);
    p += riff(p, 501);
    T2 = p;
    memset(A + p, 0xff, 300); p += 300;   /* (a second table) */
    p += riff(p, 64);
    return p;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    size_t n = make();
    CHECK(recog(A, n) == 1 && list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK((m = find(&L, "0000.wav")) && m->at == 372 && m->size == 1012);
    CHECK((m = find(&L, "0001.wav")) && m->at == 372 + 1012 && m->size == 513);
    CHECK((m = find(&L, "0002.wav")) && m->at == T2 + 300 && m->size == 76);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); w32(x, 0);                CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A);                           CHECK(recog(x, n - 1) == 0 && strstr((list(x, n - 1, &L, err, sizeof err), err), "past the end"));
    memcpy(x, A, sizeof A); x[n] = 1;                 CHECK(recog(x, n + 1) == 0 && strstr((list(x, n + 1, &L, err, sizeof err), err), "neither"));
    memcpy(x, A, sizeof A); x[372 + 8] = 'w'; CHECK(list(x, n, &L, err, sizeof err) == VG_OK && L.n == 2 && (m = find(&L, "0000.wav")) && m->at == 372 + 1012);   /* ("RIFF" without "WAVE": a table's bytes, skipped) */
    CHECK(recog(A, 372 + 1012) == 0 && strstr((list(A, 372 + 1012, &L, err, sizeof err), err), "alone"));
    /* a table of 64 KiB before the first file: not found */
    memset(x, 0, sizeof A); w32(x, 1);
    memcpy(x + 65537, A + 372, 1012 + 513); w32(x + 65537 + 4, 1004);
    CHECK(recog(x, 65537 + 1012 + 513) == 0 && strstr((list(x, 65537 + 1012 + 513, &L, err, sizeof err), err), "first 64 KiB"));
    memmove(x + 65536, x + 65537, 1525); CHECK(recog(x, 65536 + 1525) == 1);   /* (64 KiB of table exactly: found) */
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 2000; it++) {
        memcpy(x, A, n);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; size_t at = (s >> 8) % 48; x[at < 24 ? 372 + at : 372 + 1012 + at - 24] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
