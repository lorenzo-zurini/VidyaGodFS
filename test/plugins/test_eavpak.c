/* test_eavpak.c - the EAVPAK plugin (src/plugins/eavpak.c): EA's attribute vault packs (Need for Speed: Most Wanted's
 * gameplay.bin). A synthetic pack of three vaults laid out as the real one (the table, the string table, each vault's
 * .vlt and .bin on 64-byte boundaries with zero pads, the files in another order than the table's for one vault, a
 * repeated name). Checked: "<name>.vlt" and "<name>.bin" with the table's ranges, "~2" for the repeated name, path
 * order. Refused: another magic, no entry, a string table past the pack, a name past the string table or empty, a file
 * inside the tables, a file past the end, two files overlapping, 64 bytes or more between files or after the last.
 * Random damage: refused or listed inside the pack, never a crash. Extra arguments: real files (each must list). */
#include "ptest.h"

extern const vg_plugin vg_plugin_eavpak;
static const vg_plugin *P = &vg_plugin_eavpak;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[64]; uint64_t size, at; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (m->kind != VG_FILE) return VG_OK;
    if (L->n >= 16) return VG_ERR;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static int list(const unsigned char *a, size_t n, lst *L, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, 256);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; ++i) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }

static size_t COUNT;
static int counter(void *u, const vg_member *m) { (void)u; if (m->kind == VG_FILE) ++COUNT; return VG_OK; }

static unsigned char A[4096];
static uint32_t SO, F[6][2];   /* the string table's offset; the files (offset, size) by entry and kind */

static size_t make(const char *n3)
{
    memset(A, 0, sizeof A);
    const uint32_t n = 3, so = 16 + 20 * n + 4;   /* (4 bytes of pad before the strings) */
    memcpy(A, "VPAK", 4); w32(A + 4, n); w32(A + 8, so);
    const char *names[3] = { "10_2_1_sprint", "gpcore", n3 };
    uint32_t sp = 0;
    uint32_t no[3];
    for (int i = 0; i < 3; ++i) { no[i] = sp; memcpy(A + so + sp, names[i], strlen(names[i])); sp += (uint32_t)strlen(names[i]) + 1; }
    w32(A + 12, sp);
    SO = so;
    const uint32_t sz[6] = { 100, 300, 64, 129, 1, 70 };   /* vlt, bin of each */
    uint32_t at = (so + sp + 63) / 64 * 64;
    /* vault 1's .bin before its .vlt; the others .vlt first */
    const int ord[6] = { 1, 0, 2, 3, 4, 5 };
    for (int k = 0; k < 6; ++k) { const int j = ord[k]; F[j][0] = at; F[j][1] = sz[j]; for (uint32_t q = 0; q < sz[j]; ++q) A[at + q] = (unsigned char)(q * 7 + j + 1); at = (at + sz[j] + 63) / 64 * 64; }
    for (int i = 0; i < 3; ++i) { unsigned char *e = A + 16 + 20 * i; w32(e, no[i]); w32(e + 4, F[2 * i][1]); w32(e + 8, F[2 * i + 1][1]); w32(e + 12, F[2 * i][0]); w32(e + 16, F[2 * i + 1][0]); }
    return F[5][0] + F[5][1] + 10;   /* (a pad of 10 after the last) */
}

int main(int argc, char **argv)
{
    char err[256] = "";
    lst L;
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            CHECK(a != NULL);
            if (!a) continue;
            ptest_mem m;
            vg_reader r = ptest_reader(&m, a, n);
            COUNT = 0;
            int ok = P->recognise(&r) == 1 && P->list(&r, counter, NULL, err, sizeof err) == VG_OK;
            CHECK(ok);
            fprintf(stderr, "  %s: %s, %zu files %s\n", argv[i], ok ? "listed" : "REFUSED", COUNT, err);
            free(a);
        }
        return PTEST_DONE();
    }
    size_t n = make("race_bin_01");
    const mem *x;
    CHECK(recog(A, n) == 1 && P->nsides == 0 && P->decode == NULL);
    CHECK(list(A, n, &L, err) == VG_OK && L.n == 6);
    CHECK((x = find(&L, "10_2_1_sprint.vlt")) && x->at == F[0][0] && x->size == 100);
    CHECK((x = find(&L, "10_2_1_sprint.bin")) && x->at == F[1][0] && x->size == 300 && F[1][0] < F[0][0]);
    CHECK((x = find(&L, "gpcore.vlt")) && x->at == F[2][0] && x->size == 64);
    CHECK((x = find(&L, "gpcore.bin")) && x->at == F[3][0] && x->size == 129);
    CHECK((x = find(&L, "race_bin_01.vlt")) && x->size == 1 && (x = find(&L, "race_bin_01.bin")) && x->size == 70);
    for (size_t i = 1; i < L.n; ++i) CHECK(strcmp(L.m[i - 1].path, L.m[i].path) < 0);
    n = make("gpcore");
    CHECK(list(A, n, &L, err) == VG_OK && L.n == 6 && find(&L, "gpcore.vlt~2") && find(&L, "gpcore.bin~2"));
    /* refused */
    n = make("x"); A[0] = 'W';                       CHECK(recog(A, n) == 0 && list(A, n, &L, err) == VG_ERR && strstr(err, "not a vault pack"));
    n = make("x"); w32(A + 4, 0);                    CHECK(recog(A, n) == 0 && list(A, n, &L, err) == VG_ERR && strstr(err, "do not fit"));
    n = make("x"); w32(A + 12, 5000);                CHECK(recog(A, n) == 0 && list(A, n, &L, err) == VG_ERR && strstr(err, "do not fit"));
    n = make("x"); w32(A + 16 + 40, 500);            CHECK(recog(A, n) == 0 && list(A, n, &L, err) == VG_ERR && strstr(err, "past the string table"));
    n = make("x"); w32(A + 16 + 40, 20);             CHECK(recog(A, n) == 0 && list(A, n, &L, err) == VG_ERR && strstr(err, "empty"));
    n = make("x"); w32(A + 16 + 12, SO);             CHECK(recog(A, n) == 0 && list(A, n, &L, err) == VG_ERR && strstr(err, "not after the string table"));
    n = make("x"); w32(A + 16 + 40 + 8, 81);         CHECK(recog(A, n) == 0 && list(A, n, &L, err) == VG_ERR && strstr(err, "after the string table inside"));
    n = make("x"); w32(A + 16 + 4, 101);             CHECK(recog(A, n) == 1);   /* (into its pad: still fine) */
    n = make("x"); w32(A + 16 + 8, 400);             CHECK(recog(A, n) == 0 && list(A, n, &L, err) == VG_ERR && strstr(err, "overlaps"));
    n = make("x"); w32(A + 16 + 4, 30);              CHECK(recog(A, n) == 0 && list(A, n, &L, err) == VG_ERR && strstr(err, "leaves"));
    n = make("x");                                   CHECK(recog(A, n + 54) == 0 && list(A, n + 54, &L, err) == VG_ERR && strstr(err, "after the last"));
    CHECK(recog(A, n + 53) == 1);
    /* random damage */
    n = make("race_bin_01");
    unsigned char *y = malloc(n);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 5000; ++it) {
        memcpy(y, A, n);
        for (int j = 0; j < 1 + it % 4; ++j) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; y[(s >> 12) % (SO + 40)] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(y, n)) { if (list(y, n, &L, err) == VG_OK) { ++ok; for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].at + L.m[i].size <= n); } else ++bad; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused after recognised (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(y);
    return PTEST_DONE();
}
