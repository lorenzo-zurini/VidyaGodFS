/* test_zbdsnd.c - the ZBDSND plugin (src/plugins/zbdsnd.c): Zipper Interactive's .zbd sound archives.
 *
 * A synthetic archive as MechWarrior 3's (three RIFF WAVE files, one of odd size; a directory of 148-byte entries with
 * names and leftover bytes; the trailer 1, 3): every sound by its name and range. Refused or not recognised: a trailer
 * whose first word is not 1, a count that does not fit, an entry whose offset or size is not its sound's, a directory
 * that does not begin where the sounds end, a file that does not begin with a sound. Random damage never crashes it.
 * Extra arguments: real archives (each must list; the number of sounds printed). */
#include "ptest.h"

extern const vg_plugin vg_plugin_zbdsnd;
static const vg_plugin *P = &vg_plugin_zbdsnd;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[80]; uint64_t size, at; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 16) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0;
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

static unsigned char A[4096];
static size_t make(void)
{
    memset(A, 0, sizeof A);
    const uint32_t body[3] = { 200, 33, 600 };
    const char *nm[3] = { "demointr.wav", "cheesit.wav", "sfx_button1.wav" };
    uint32_t at = 0, off[3], len[3];
    for (int i = 0; i < 3; ++i) {
        off[i] = at; len[i] = 12 + body[i];
        memcpy(A + at, "RIFF", 4); w32(A + at + 4, 4 + body[i]); memcpy(A + at + 8, "WAVE", 4);
        for (uint32_t k = 0; k < body[i]; ++k) A[at + 12 + k] = (unsigned char)(i * 17 + k);
        at += len[i];
    }
    for (int i = 0; i < 3; ++i) {
        unsigned char *e = A + at + 148 * i;
        w32(e, off[i]); w32(e + 4, len[i]); memcpy(e + 8, nm[i], strlen(nm[i]));
        for (int k = 72; k < 148; ++k) e[k] = (unsigned char)(0xBF ^ k);
    }
    at += 3 * 148;
    w32(A + at, 1); w32(A + at + 4, 3);
    return at + 8;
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
            fprintf(stderr, "  %s: %zu sounds %s\n", argv[i], k, ok ? "" : err);
            free(a);
        }
        return PTEST_DONE();
    }
    size_t n = make();
    lst L;
    char err[256] = "";
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    const mem *m;
    CHECK((m = find(&L, "demointr.wav")) && m->at == 0 && m->size == 212);
    CHECK((m = find(&L, "cheesit.wav")) && m->at == 212 && m->size == 45);
    CHECK((m = find(&L, "sfx_button1.wav")) && m->at == 257 && m->size == 612);
    CHECK(P->decode == NULL && P->nsides == 0);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); w32(x + n - 8, 2);                  CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "trailer"));
    memcpy(x, A, sizeof A); w32(x + n - 4, 30);                 CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + n - 4, 2);                  CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "entry 0"));   /* (the directory then begins one entry late) */
    memcpy(x, A, sizeof A); w32(x + 869 + 148 + 4, 46);         CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "entry 1"));
    memcpy(x, A, sizeof A); w32(x + 869 + 296, 258);            CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "entry 2"));
    memcpy(x, A, sizeof A); x[0] = 'r';                          CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); memcpy(x + 212 + 8, "AVI ", 4);     CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "no RIFF WAVE"));
    {   /* four bytes between the last sound and the directory: the sounds end before it begins */
        unsigned char *y = calloc(1, sizeof A + 8);
        memcpy(y, A, 869); memcpy(y + 873, A + 869, n - 869);
        CHECK(recog(y, n + 4) == 0 && list(y, n + 4, &L, err, sizeof err) == VG_ERR && (strstr(err, "end at") || strstr(err, "no RIFF")));
        free(y);
    }
    memcpy(x, A, sizeof A); w32(x + 212 + 4, 4 + 34);           CHECK(recog(x, n) == 0);   /* (the second sound one byte longer) */
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; size_t at = (s >> 8) % 3 ? 869 + (s >> 12) % 452 : (s >> 12) % 16; x[at] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    free(x);
    return PTEST_DONE();
}
