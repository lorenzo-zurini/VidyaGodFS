/* test_sap.c - the SAP plugin (src/plugins/sap.c): Resident Evil 2's PC sound archives (.sap).
 *
 * A synthetic archive as the game's are laid out (an 8-byte header, then three whole RIFF WAVE files back to back, one
 * of them with an odd size): every member's name and range. Not recognised: the header alone (an empty archive), a
 * first file that is no RIFF WAVE. Refused: bytes after the last file, a file running past the end, a second file that is
 * no RIFF WAVE. Random damage: refused or listed, never a crash. VGFS_SAP_DIR: every .sap in that folder (recursively
 * not: one folder) is listed, its sounds checked to cover the archive from byte 8 to its end and each to begin "RIFF". */
#include "ptest.h"

#include <dirent.h>

extern const vg_plugin vg_plugin_sap;
static const vg_plugin *P = &vg_plugin_sap;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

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

/* a RIFF WAVE of `body` bytes after its 12-byte head (fmt and data chunks are the sound's business, not the archive's) */
static size_t wav(unsigned char *p, uint32_t body, int seed)
{
    memcpy(p, "RIFF", 4); w32(p + 4, 4 + body); memcpy(p + 8, "WAVE", 4);
    for (uint32_t k = 0; k < body; k++) p[12 + k] = (unsigned char)(seed * 31 + k * 7);
    return 12 + body;
}

static unsigned char A[8192];
static size_t make(void)
{
    memset(A, 0, sizeof A);
    w32(A, 1); w32(A + 4, 0x1c);
    size_t at = 8;
    at += wav(A + at, 100, 1);
    at += wav(A + at, 301, 2);
    at += wav(A + at, 2000, 3);
    return at;
}

typedef struct rngs { uint64_t at[256], n[256]; size_t k; } rngs;
static int on_range(void *u, const vg_member *m)
{
    rngs *R = u;
    if (m->kind != VG_FILE || !m->nextents || R->k >= 256) return VG_OK;
    R->at[R->k] = m->extents[0].at; R->n[R->k] = m->extents[0].n; R->k++;
    return VG_OK;
}
static void real_dir(void)
{
    const char *dir = getenv("VGFS_SAP_DIR");
    if (!dir) return;
    DIR *d = opendir(dir);
    CHECK(d != NULL);
    if (!d) return;
    struct dirent *de;
    int seen = 0, empty = 0;
    size_t sounds = 0;
    while ((de = readdir(d))) {
        size_t l = strlen(de->d_name);
        if (l < 5 || (strcmp(de->d_name + l - 4, ".sap") && strcmp(de->d_name + l - 4, ".SAP"))) continue;
        char p[4096]; snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
        size_t n = 0;
        unsigned char *a = ptest_slurp(p, &n);
        CHECK(a != NULL);
        if (!a) continue;
        ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
        if (n == 8) { CHECK(P->recognise(&r) == 0); empty++; free(a); continue; }   /* (the header alone: nothing inside) */
        rngs R = { 0 };
        char err[256] = "";
        CHECK(P->recognise(&r) == 1);
        CHECK(P->list(&r, on_range, &R, err, sizeof err) == VG_OK);
        uint64_t pos = 8;
        int tight = 1;
        for (size_t i = 0; i < R.k; i++) { if (R.at[i] != pos || memcmp(a + R.at[i], "RIFF", 4)) tight = 0; pos = R.at[i] + R.n[i]; }
        CHECK(tight && pos == n && R.k >= 1);
        if (!(tight && pos == n)) fprintf(stderr, "  %s: NOT TIGHT\n", de->d_name);
        sounds += R.k;
        free(a);
        seen++;
    }
    closedir(d);
    fprintf(stderr, "real SAP archives: %d listed (%zu sounds), %d of the header alone\n", seen, sounds, empty);
}

int main(void)
{
    const size_t n = make();
    lst L;
    char err[256] = "";
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK);
    CHECK(L.n == 3);
    const mem *m;
    CHECK((m = find(&L, "0000.wav")) && m->size == 112 && m->at == 8 && m->where == VG_IN_CONTAINER && m->nx == 1);
    CHECK((m = find(&L, "0001.wav")) && m->size == 313 && m->at == 120);
    CHECK((m = find(&L, "0002.wav")) && m->size == 2012 && m->at == 433);
    CHECK(P->decode == NULL && P->encoder_open == NULL && P->nsides == 0);
    /* one sound only */
    CHECK(recog(A, 8 + 112) == 1 && list(A, 8 + 112, &L, err, sizeof err) == VG_OK && L.n == 1);
    /* not recognised: the header alone, too small, a first file that is no RIFF WAVE */
    CHECK(recog(A, 8) == 0 && list(A, 8, &L, err, sizeof err) == VG_ERR);
    CHECK(recog(A, 19) == 0);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); x[8] = 'r';                     CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "no RIFF WAVE"));
    memcpy(x, A, sizeof A); memcpy(x + 16, "AVI ", 4);      CHECK(recog(x, n) == 0);
    /* refused: bytes after the last file (one, eleven, twelve), a file past the end, a later file no RIFF WAVE */
    CHECK(recog(A, n + 1) == 0 && list(A, n + 1, &L, err, sizeof err) == VG_ERR);
    CHECK(list(A, n + 11, &L, err, sizeof err) == VG_ERR && strstr(err, "no whole RIFF"));
    CHECK(list(A, n + 12, &L, err, sizeof err) == VG_ERR && strstr(err, "no RIFF WAVE"));
    CHECK(recog(A, n - 1) == 0 && list(A, n - 1, &L, err, sizeof err) == VG_ERR && strstr(err, "past the archive's end"));
    memcpy(x, A, sizeof A); memcpy(x + 120 + 8, "WAVF", 4); CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "at 120"));
    memcpy(x, A, sizeof A); w32(x + 120 + 4, 4 + 302);      CHECK(list(x, n, &L, err, sizeof err) == VG_ERR);   /* (one byte too long: the next file is off by one) */
    /* random damage: refused or listed, never a crash */
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 5; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % 460] ^= (unsigned char)(1u << (s % 8)); }
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        size_t xn = it % 9 == 0 ? (size_t)(s % n) : n;
        if (recog(x, xn)) { if (list(x, xn, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    free(x);
    real_dir();
    return PTEST_DONE();
}
