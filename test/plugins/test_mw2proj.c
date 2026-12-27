/* test_mw2proj.c - the MW2PROJ plugin (src/plugins/mw2proj.c): MechWarrior 2's resource projects.
 *
 * A synthetic project as the game's: the header ("PROJ", the size, "DDIT", two types), a FREE type (its INDX naming one
 * free block, no SYMB) and a SNDS type (an INDX of 4 slots: two DATA chunks and an empty slot; a SYMB naming one of them),
 * the chunks after zeros: members (the named one, the unnamed one as "#<slot>") and their ranges. Refused or not
 * recognised: the size word, a slot past the end, a slot not a DATA chunk of its size, an INDX of another type, slots
 * past the INDX chunk, a name for a slot past the capacity. Random damage: refused or listed, never a crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_mw2proj;
static const vg_plugin *P = &vg_plugin_mw2proj;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
static void w16(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }

typedef struct mem { char path[64]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 16 || m->kind != VG_FILE) return VG_OK;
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

static unsigned char A[2048];
enum { FREEIX = 200, SNDSIX = 260, SNDSSY = 320, D1 = 500, D2 = 600, FB = 700, END = 760 };
static void indx(size_t at, const char *type, uint32_t cap, const uint32_t *slots)
{
    const uint32_t n = 22 + 8 * cap;
    memcpy(A + at, "INDX", 4); w32(A + at + 4, n - 8); w32(A + at + 8, 0x1234); memcpy(A + at + 12, type, 4);
    w16(A + at + 16, cap); w16(A + at + 18, cap); w16(A + at + 20, cap);
    for (uint32_t k = 0; k < cap; ++k) { w32(A + at + 22 + 8 * k, slots[2 * k]); w32(A + at + 26 + 8 * k, slots[2 * k + 1]); }
}
static size_t make(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "PROJ", 4); w32(A + 4, END - 8); w16(A + 8, 354); w16(A + 10, 0x0c07);
    memcpy(A + 12, "DDIT", 4); w32(A + 16, 0x1806); w32(A + 20, 0x7cdd); w16(A + 24, 2);
    /* types */
    memcpy(A + 26, "FREE", 4); w32(A + 30, FREEIX); w32(A + 34, 22 + 8 * 2); w16(A + 46, 62); w16(A + 48, 58);
    memcpy(A + 50, "SNDS", 4); w32(A + 54, SNDSIX); w32(A + 58, 22 + 8 * 4); w32(A + 62, SNDSSY); w32(A + 66, 22 + 18 * 3); w16(A + 70, 62); w16(A + 72, 58);
    const uint32_t fs[4] = { 0, 0, FB, END - FB }, ss[8] = { 0, 0, D1, 60, 0, 0, D2, 8 + 40 };
    indx(FREEIX, "FREE", 2, fs);
    indx(SNDSIX, "SNDS", 4, ss);
    memcpy(A + SNDSSY, "SYMB", 4); w32(A + SNDSSY + 4, 22 + 18 * 3 - 8); memcpy(A + SNDSSY + 12, "SNDS", 4); w16(A + SNDSSY + 16, 3); w16(A + SNDSSY + 18, 1);
    strcpy((char *)A + SNDSSY + 22, "ATLASTAK"); w16(A + SNDSSY + 22 + 16, 1);
    memcpy(A + D1, "DATA", 4); w32(A + D1 + 4, 52); for (int k = 0; k < 52; ++k) A[D1 + 8 + k] = (unsigned char)(k + 1);
    memcpy(A + D2, "DATA", 4); w32(A + D2 + 4, 40); for (int k = 0; k < 40; ++k) A[D2 + 8 + k] = (unsigned char)(k * 7);
    return END;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    size_t n = make();
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 2);
    CHECK((m = find(&L, "SNDS/ATLASTAK")) && m->at == D1 + 8 && m->size == 52);
    CHECK((m = find(&L, "SNDS/#3")) && m->at == D2 + 8 && m->size == 40);
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); w32(x + 4, END);                      CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, sizeof A); w32(x + SNDSIX + 22 + 8 * 3 + 4, 400); CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "outside"));
    memcpy(x, A, sizeof A); w32(x + SNDSIX + 22 + 8 * 3 + 4, 47); CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "DATA chunk"));
    memcpy(x, A, sizeof A); x[D1] = 'd';                           CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); memcpy(x + SNDSIX + 12, "SNDT", 4);    CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "not the type's"));
    memcpy(x, A, sizeof A); w16(x + SNDSIX + 16, 5);               CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "past its INDX"));
    memcpy(x, A, sizeof A); w16(x + SNDSSY + 22 + 16, 4);          CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "past its"));
    memcpy(x, A, sizeof A); w32(x + FREEIX + 22 + 8 + 4, 100);     CHECK(recog(x, n) == 0);   /* (a free block past the end) */
    memcpy(x, A, sizeof A); w16(x + 24, 0);                        CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w16(x + 24, 60);                       CHECK(recog(x, n) == 0);   /* (types that are not there) */
    memcpy(x, A, sizeof A); memcpy(x + 12, "DDIX", 4);             CHECK(recog(x, n) == 0);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; size_t at = (s >> 8) % 300; x[at < 74 ? at : FREEIX + at - 74] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
