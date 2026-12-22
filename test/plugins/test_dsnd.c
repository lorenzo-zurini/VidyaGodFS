/* test_dsnd.c - the DSND plugin (src/plugins/dsnd.c): Descent II's sound packs (.S11, .S22).
 *
 * A synthetic pack as the game's (three sounds, one name of 8 characters with no NUL, one name twice, one sound of no
 * bytes): every member's name and range. Refused or not recognised: another magic, another version, no sounds, a table
 * past the end, a sound past the end. Random damage never crashes it. Extra arguments: real packs (each must list; the
 * count printed). */
#include "ptest.h"

extern const vg_plugin vg_plugin_dsnd;
static const vg_plugin *P = &vg_plugin_dsnd;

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
static int count_m(void *u, const vg_member *m) { (void)m; ++*(size_t *)u; return VG_OK; }
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

static unsigned char A[2048];
static size_t make(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "DSND", 4); w32(A + 4, 1); w32(A + 8, 4);
    const char *nm[4] = { "arnold_1", "baby_1", "baby_1", "empty" };
    const uint32_t len[4] = { 300, 77, 120, 0 };
    uint32_t off = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned char *e = A + 12 + 20 * i;
        memcpy(e, nm[i], strlen(nm[i])); w32(e + 8, len[i]); w32(e + 12, len[i]); w32(e + 16, off);
        for (uint32_t k = 0; k < len[i]; ++k) A[12 + 80 + off + k] = (unsigned char)(0x80 + i * 9 + k);
        off += len[i];
    }
    return 12 + 80 + off;
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            CHECK(a != NULL);
            if (!a) continue;
            ptest_mem m;
            vg_reader r = ptest_reader(&m, a, n);
            char err[256] = "";
            size_t k = 0;
            int ok = P->recognise(&r) == 1 && P->list(&r, count_m, &k, err, sizeof err) == VG_OK;
            CHECK(ok);
            fprintf(stderr, "  %s: %zu members %s\n", argv[i], k, ok ? "" : err);
            free(a);
        }
        return PTEST_DONE();
    }
    size_t n = make();
    lst L;
    char err[256] = "";
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 4);
    const mem *m;
    CHECK((m = find(&L, "arnold_1.raw")) && m->at == 92 && m->size == 300 && m->nx == 1);
    CHECK((m = find(&L, "baby_1.raw")) && m->at == 392 && m->size == 77);
    CHECK((m = find(&L, "baby_1.raw~2")) && m->at == 469 && m->size == 120);
    CHECK((m = find(&L, "empty.raw")) && m->size == 0 && m->nx == 0);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); x[0] = 'd';                       CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A); w32(x + 4, 2);                    CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 8, 0);                    CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 8, 200);                  CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "does not fit"));
    memcpy(x, A, sizeof A); w32(x + 12 + 40 + 12, 121);       CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "sound 2"));
    memcpy(x, A, sizeof A); w32(x + 12 + 20 + 16, 600);       CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "sound 1"));
    CHECK(recog(A, n - 1) == 0);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % 92] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    free(x);
    return PTEST_DONE();
}
