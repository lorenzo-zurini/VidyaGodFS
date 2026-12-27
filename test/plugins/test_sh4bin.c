/* test_sh4bin.c - the SH4BIN plugin (src/plugins/sh4bin.c): Silent Hill 4's data/*.bin packs.
 *
 * A synthetic pack as the game's (a count, ascending offsets aligned to 16, the first at the table's end rounded up to
 * 128 with zeros before it; one file of no bytes; the last file to the end): every member's name and range. Refused or
 * not recognised: no files, a table past the end, offsets out of order, an offset not aligned, an offset past the end,
 * the first file inside the table or too far after it, non-zero bytes after the table. Random damage: refused or listed,
 * never a crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_sh4bin;
static const vg_plugin *P = &vg_plugin_sh4bin;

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

static unsigned char A[8192];
static size_t make(void)
{
    memset(A, 0, sizeof A);
    w32(A, 4);
    const uint32_t at[4] = { 128, 1280, 1280, 4096 };
    for (int i = 0; i < 4; ++i) w32(A + 4 + 4 * i, at[i]);
    for (size_t k = 128; k < 5000; ++k) A[k] = (unsigned char)(k * 7 + 1);
    return 5000;
}

int main(void)
{
    size_t n = make();
    lst L;
    char err[256] = "";
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 4);
    const mem *m;
    CHECK((m = find(&L, "0000.bin")) && m->size == 1152 && m->at == 128 && m->nx == 1);
    CHECK((m = find(&L, "0001.bin")) && m->size == 0 && m->nx == 0);
    CHECK((m = find(&L, "0002.bin")) && m->size == 4096 - 1280 && m->at == 1280);
    CHECK((m = find(&L, "0003.bin")) && m->size == 5000 - 4096 && m->at == 4096);
    CHECK(P->decode == NULL && P->encoder_open == NULL && P->nsides == 0);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); w32(x, 0);                CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "0 files whose table"));
    memcpy(x, A, sizeof A); w32(x, 2000);             CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "does not fit"));
    memcpy(x, A, sizeof A); w32(x + 8, 4112);         CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "not in order"));
    memcpy(x, A, sizeof A); w32(x + 16, 4100);        CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "aligned"));
    memcpy(x, A, sizeof A); w32(x + 16, 5008);        CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A); w32(x + 16, 4992);        CHECK(recog(x, n) == 1 && list(x, n, &L, err, sizeof err) == VG_OK && (m = find(&L, "0003.bin")) && m->size == 8);
    memcpy(x, A, sizeof A); w32(x + 4, 16);           CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "just after"));
    memcpy(x, A, sizeof A); w32(x + 4, 32);           CHECK(recog(x, n) == 1);   /* (the table's end rounded up to 16) */
    memcpy(x, A, sizeof A); w32(x + 4, 20 + 4096 + 12); CHECK(recog(x, n) == 0);   /* (more than 4,096 bytes after the table) */
    memcpy(x, A, sizeof A); x[100] = 1;               CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "zeros"));
    memcpy(x, A, sizeof A); x[20] = 1;                CHECK(recog(x, n) == 0);   /* (the first byte after the table) */
    /* one file, 4,104 zero bytes after its table: too far (4,096 bytes of padding at most) */
    memset(x, 0, sizeof A); w32(x, 1); w32(x + 4, 4112); CHECK(recog(x, 5000) == 0 && list(x, 5000, &L, err, sizeof err) == VG_ERR && strstr(err, "just after"));
    w32(x + 4, 4096);                                  CHECK(recog(x, 5000) == 1);   /* (4,088 bytes: allowed) */
    CHECK(recog(A, 15) == 0);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % 160] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
