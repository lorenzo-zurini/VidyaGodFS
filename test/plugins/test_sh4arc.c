/* test_sh4arc.c - the SH4ARC plugin (src/plugins/sh4arc.c): Silent Hill 4's .sh4 archives.
 *
 * A synthetic archive as the game's (four entries: files at 2,048-byte boundaries, one of no bytes, padding after the
 * last): every member's name and range, the empty one with no extent. Refused or not recognised: another magic, no
 * files, a table past the end, a file past the end, a file inside the table. Random damage: refused or listed, never a
 * crash. VGFS_SH4_DIR: every .sh4 there listed, every file inside it. */
#include "ptest.h"

#include <dirent.h>

extern const vg_plugin vg_plugin_sh4arc;
static const vg_plugin *P = &vg_plugin_sh4arc;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[32]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[64]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 64) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->nx = m->nextents; x->at = m->nextents ? m->extents[0].at : 0;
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

static unsigned char A[5 * 2048 + 100];
static size_t make(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "SH4\0", 4); w32(A + 4, 4);
    const uint32_t at[4] = { 2048, 2048, 4096, 8192 }, len[4] = { 0, 1500, 4000, 2048 };
    for (int i = 0; i < 4; ++i) {
        w32(A + 8 + 8 * i, at[i]); w32(A + 12 + 8 * i, len[i]);
        for (uint32_t k = 0; k < len[i]; ++k) A[at[i] + k] = (unsigned char)(i * 41 + k * 3 + 1);
    }
    return 8192 + 2048 + 60;   /* (60 bytes of padding after the last) */
}

static void real_dir(void)
{
    const char *dir = getenv("VGFS_SH4_DIR");
    if (!dir) return;
    DIR *d = opendir(dir);
    CHECK(d != NULL);
    if (!d) return;
    struct dirent *de;
    int seen = 0;
    while ((de = readdir(d))) {
        size_t l = strlen(de->d_name);
        if (l < 5 || strcmp(de->d_name + l - 4, ".sh4")) continue;
        char p[4096]; snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
        size_t n = 0;
        unsigned char *a = ptest_slurp(p, &n);
        CHECK(a != NULL);
        if (!a) continue;
        lst L;
        char err[256] = "";
        CHECK(recog(a, n) == 1);
        CHECK(list(a, n, &L, err, sizeof err) == VG_OK);
        fprintf(stderr, "  %s: %u files listed%s\n", de->d_name, a[4] | a[5] << 8, *err ? err : "");
        free(a);
        seen++;
    }
    closedir(d);
    fprintf(stderr, "real SH4 archives: %d\n", seen);
}

int main(void)
{
    size_t n = make();
    lst L;
    char err[256] = "";
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 4);
    const mem *m;
    CHECK((m = find(&L, "0000.bin")) && m->size == 0 && m->nx == 0);
    CHECK((m = find(&L, "0001.bin")) && m->size == 1500 && m->at == 2048 && m->nx == 1);
    CHECK((m = find(&L, "0002.bin")) && m->size == 4000 && m->at == 4096);
    CHECK((m = find(&L, "0003.bin")) && m->size == 2048 && m->at == 8192);
    CHECK(P->decode == NULL && P->encoder_open == NULL && P->nsides == 0);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); x[2] = '5';                 CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A); w32(x + 4, 0);              CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); x[3] = 1;                   CHECK(recog(x, n) == 0);   /* ("SH4" and not its NUL) */
    memcpy(x, A, sizeof A); w32(x + 4, 2000);           CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "does not fit"));
    memcpy(x, A, sizeof A); w32(x + 8 + 8 * 3 + 4, 2048 + 61);   CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "outside"));
    memcpy(x, A, sizeof A); w32(x + 8 + 8 * 3 + 4, 2048 + 60);   CHECK(recog(x, n) == 1);   /* (to the archive's last byte) */
    memcpy(x, A, sizeof A); w32(x + 8 + 8 * 1, 16);     CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "outside"));
    memcpy(x, A, sizeof A); w32(x + 8 + 8 * 1, 8 + 32); CHECK(recog(x, n) == 1);   /* (right after the table: allowed) */
    memcpy(x, A, sizeof A); w32(x + 8 + 8 * 0, 1u << 30); CHECK(recog(x, n) == 1); /* (an empty entry's offset is not read) */
    CHECK(recog(A, 15) == 0);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % 48] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    real_dir();
    return PTEST_DONE();
}
