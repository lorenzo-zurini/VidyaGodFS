/* test_drs.c - the DRS plugin (src/plugins/drs.c): Genie engine resource archives (Age of Empires II's .drs).
 *
 * A synthetic archive as Ensemble Studios' tools lay one out (three tables: bina, slp, wav; types stored reversed and
 * space-padded), with an id twice in one table, a file of no bytes and two files sharing bytes: every member's name and
 * range. Then damaged archives: a table's entries past the end, a file past the end or before the files' data, no tables,
 * too many tables, another version; and random damage (refused or listed, never a crash). VGFS_DRS_DIR: every .drs in
 * that folder is listed and its members checked to cover the archive after its tables exactly. */
#include "ptest.h"

#include <dirent.h>

extern const vg_plugin vg_plugin_drs;
static const vg_plugin *P = &vg_plugin_drs;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
static uint32_t r32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct mem { char path[64]; uint64_t size, at; uint32_t kind, where; size_t nx; } mem;
typedef struct lst { mem m[64]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 64) return VG_ERR;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->kind = m->kind; x->where = m->where; x->nx = m->nextents; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

/* the archive: tables bina (2 files), slp (3: id 7 twice, one of no bytes), wav (1, sharing the first slp's bytes) */
static unsigned char A[4096];
static size_t make(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "Copyright (c) 1997 Ensemble Studios.\x1a", 37);
    memcpy(A + 40, "1.00", 4); memcpy(A + 44, "tribe", 5);
    const uint32_t nt = 3, nent = 2 + 3 + 1, first = 64 + 12 * nt + 12 * nent;
    w32(A + 56, nt); w32(A + 60, first);
    const unsigned char *types[3] = { (const unsigned char *)"anib", (const unsigned char *)" pls", (const unsigned char *)" vaw" };
    const uint32_t counts[3] = { 2, 3, 1 };
    uint32_t at = 64 + 12 * nt;
    for (uint32_t t = 0; t < nt; t++) { memcpy(A + 64 + 12 * t, types[t], 4); w32(A + 64 + 12 * t + 4, at); w32(A + 64 + 12 * t + 8, counts[t]); at += 12 * counts[t]; }
    /* the files: bina 50001 (100 bytes), bina 50002 (50), slp 7 (300), slp 7 (20), slp 9 (0), wav 7 = slp 7's first bytes */
    const uint32_t ids[6] = { 50001, 50002, 7, 7, 9, 7 }, sizes[6] = { 100, 50, 300, 20, 0, 300 };
    uint32_t data = first, offs[6];
    for (int i = 0; i < 6; i++) {
        offs[i] = i == 5 ? offs[2] : sizes[i] ? data : 0;
        if (i != 5) { for (uint32_t k = 0; k < sizes[i]; k++) A[data + k] = (unsigned char)(i * 37 + k); data += sizes[i]; }
    }
    for (int i = 0; i < 6; i++) { unsigned char *e = A + 64 + 12 * nt + 12 * i; w32(e, ids[i]); w32(e + 4, offs[i]); w32(e + 8, sizes[i]); }
    return data;
}

/* the real archives: every file's range, sorted, back to back from the first file's data to the archive's end */
typedef struct rngs { uint64_t *at, *n; size_t k, cap; } rngs;
static int on_range(void *u, const vg_member *m)
{
    rngs *R = u;
    if (m->kind != VG_FILE || !m->nextents) return VG_OK;
    if (R->k == R->cap) {
        R->cap = R->cap ? 2 * R->cap : 256;
        R->at = realloc(R->at, R->cap * sizeof *R->at); R->n = realloc(R->n, R->cap * sizeof *R->n);
        if (!R->at || !R->n) return VG_ERR;
    }
    R->at[R->k] = m->extents[0].at; R->n[R->k] = m->extents[0].n; R->k++;
    return VG_OK;
}
static void real_dir(void)
{
    const char *dir = getenv("VGFS_DRS_DIR");
    if (!dir) return;
    DIR *d = opendir(dir);
    CHECK(d != NULL);
    if (!d) return;
    struct dirent *de;
    int seen = 0;
    while ((de = readdir(d))) {
        size_t l = strlen(de->d_name);
        if (l < 5 || (strcmp(de->d_name + l - 4, ".drs") && strcmp(de->d_name + l - 4, ".DRS"))) continue;
        char p[4096]; snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
        size_t n = 0;
        unsigned char *a = ptest_slurp(p, &n);
        CHECK(a != NULL);
        if (!a) continue;
        ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
        rngs R = { 0 };
        char err[256] = "";
        CHECK(P->recognise(&r) == 1);
        CHECK(P->list(&r, on_range, &R, err, sizeof err) == VG_OK);
        uint64_t files = 0;
        const uint32_t nt = r32(a + 56), first = r32(a + 60);
        for (uint32_t t = 0; t < nt; t++) files += r32(a + 64 + 12 * t + 8);
        /* (insertion sort by start: the archives keep their files in order, so it is quick) */
        for (size_t i = 1; i < R.k; i++) for (size_t j = i; j > 0 && R.at[j - 1] > R.at[j]; j--) {
            uint64_t t = R.at[j]; R.at[j] = R.at[j - 1]; R.at[j - 1] = t; t = R.n[j]; R.n[j] = R.n[j - 1]; R.n[j - 1] = t;
        }
        uint64_t pos = first;
        int tight = 1;
        for (size_t i = 0; i < R.k; i++) { if (R.at[i] != pos) tight = 0; pos = R.at[i] + R.n[i]; }
        CHECK(R.k == files && tight && pos == n);
        fprintf(stderr, "  %s: %zu files, %s\n", de->d_name, R.k, tight && pos == n ? "back to back to the end" : "NOT TIGHT");
        free(R.at); free(R.n); free(a);
        seen++;
    }
    closedir(d);
    fprintf(stderr, "real DRS archives: %d\n", seen);
}

int main(void)
{
    const size_t n = make();
    lst L;
    char err[256] = "";
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK);
    CHECK(L.n == 6);
    const mem *m;
    CHECK((m = find(&L, "50001.bina")) && m->size == 100 && m->where == VG_IN_CONTAINER && m->nx == 1 && m->at == 64 + 36 + 72);
    CHECK((m = find(&L, "50002.bina")) && m->size == 50 && m->at == 64 + 36 + 72 + 100);
    CHECK((m = find(&L, "7.slp")) && m->size == 300 && m->at == 64 + 36 + 72 + 150);
    CHECK((m = find(&L, "7.slp~2")) && m->size == 20 && m->at == 64 + 36 + 72 + 450);
    CHECK((m = find(&L, "9.slp")) && m->size == 0 && m->nx == 0);
    CHECK((m = find(&L, "7.wav")) && m->size == 300 && m->at == 64 + 36 + 72 + 150);
    for (size_t i = 1; i < L.n; i++) CHECK(strcmp(L.m[i - 1].path, L.m[i].path) < 0);
    CHECK(P->decode == NULL && P->encoder_open == NULL && P->nsides == 0);
    /* damaged */
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); w32(x + 64 + 12 * 2 + 8, 1000);                     CHECK(list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "do not fit"));
    {   /* the last table's entries one past the end (fewer than the archive's whole size would hold) */
        const uint32_t at = r32(A + 64 + 12 * 2 + 4);
        memcpy(x, A, sizeof A); w32(x + 64 + 12 * 2 + 8, (uint32_t)((n - at) / 12 + 1));
        CHECK(list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "do not fit"));
    }
    memcpy(x, A, sizeof A); w32(x + 64 + 36 + 12 * 1 + 8, 5000);                CHECK(list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "outside"));
    memcpy(x, A, sizeof A); w32(x + 64 + 36 + 12 * 1 + 4, 64);                  CHECK(list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "outside"));
    memcpy(x, A, sizeof A); w32(x + 64 + 36 + 4, (uint32_t)n - 99);             CHECK(list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "outside"));
    memcpy(x, A, sizeof A); w32(x + 64 + 36 + 4, (uint32_t)n - 100);            CHECK(list(x, n, &L, err, sizeof err) == VG_OK);   /* (the last 100 bytes: still inside) */
    memcpy(x, A, sizeof A); w32(x + 56, 0);                                      CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A); w32(x + 56, 257);                                    CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 56, 256);                                    CHECK(recog(x, n) == 0 && recog(x, sizeof A) == 1);   /* (256 tables: when they fit) */
    memcpy(x, A, sizeof A); memcpy(x + 40, "2.00", 4);                           CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); x[0] = 'c';                                          CHECK(recog(x, n) == 0);
    CHECK(recog(A, 63) == 0);
    CHECK(recog(A, 64 + 35) == 0 && recog(A, 64 + 36) == 1);
    /* random damage: refused or listed, never a crash */
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 5; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % 400] ^= (unsigned char)(1u << (s % 8)); }
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        size_t xn = it % 9 == 0 ? (size_t)(s % n) : n;
        if (recog(x, xn)) { if (list(x, xn, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    free(x);
    real_dir();
    return PTEST_DONE();
}
