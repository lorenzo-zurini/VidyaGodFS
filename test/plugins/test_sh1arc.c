/* test_sh1arc.c - the SH1ARC plugin (src/plugins/sh1arc.c): Silent Hill's SILENT and HILL blobs, with the boot
 * executable's file table as the side input.
 *
 * A synthetic PS-X EXE (load address 0x80010000) holding a file table of six entries (two blobs: the first of four files
 * from sector 64, one of them named twice; the second of two XA streams whose last size is in its name) and, right after
 * it, the folder and extension pointer arrays. Each blob listed at 2,048 and at 2,336 bytes a sector: names, ranges.
 * Refused: a blob of a size that matches no place, an executable without the arrays, one that is not a PS-X EXE, a
 * damaged name. Never recognised by its bytes. */
#include "ptest.h"

extern const vg_plugin vg_plugin_sh1arc;
static const vg_plugin *P = &vg_plugin_sh1arc;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[48]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[32]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 32 || m->kind != VG_FILE) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->nx = m->nextents; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }

static unsigned char X[0x4000];
#define BASE 0x80010000u
static void name8(const char *s, uint32_t *b, uint32_t *c)
{
    char nm[8]; memset(nm, ' ', 8); memcpy(nm, s, strlen(s));
    for (int k = 0; k < 4; ++k) *b |= (uint32_t)(nm[k] - 0x20) << (4 + 6 * k);
    for (int k = 0; k < 4; ++k) *c |= (uint32_t)(nm[4 + k] - 0x20) << (6 * k);
}
static void entry(size_t at, uint32_t start, uint32_t blocks, uint32_t dir, const char *nm, uint32_t ext)
{
    uint32_t b = dir, c = ext << 24;
    name8(nm, &b, &c);
    w32(X + at, start | blocks << 19); w32(X + at + 4, b); w32(X + at + 8, c);
}
static size_t ptr(size_t o) { return BASE + o - 0x800; }
static size_t make(void)
{
    memset(X, 0, sizeof X);
    memcpy(X, "PS-X EXE", 8); w32(X + 0x18, BASE);
    /* strings at 0x3000 */
    const char *dirs[3] = { "\\1ST\\", "\\SND\\", "\\XA\\" }, *exts[3] = { ".TIM", ".VAB", ".BIN" };
    size_t so = 0x3000, dp[3], ep[3];
    for (int i = 0; i < 3; ++i) { dp[i] = so; strcpy((char *)X + so, dirs[i]); so += 8; }
    for (int i = 0; i < 3; ++i) { ep[i] = so; strcpy((char *)X + so, exts[i]); so += 8; }
    /* something before the table that is not an entry */
    w32(X + 0x1000 - 12, 0x1400008); w32(X + 0x1000 - 8, 0x24090049); w32(X + 0x1000 - 4, 0);
    size_t t = 0x1000;
    entry(t, 64, 8 * 4, 0, "TITLE", 0); t += 12;       /* 4 sectors (32 blocks of 256) */
    entry(t, 68, 3, 1, "BANK", 1); t += 12;             /* 1 sector */
    entry(t, 69, 16, 0, "PROG", 2); t += 12;            /* 2 sectors */
    entry(t, 69, 16, 0, "PROGB", 2); t += 12;           /* the same start: named twice */
    entry(t, 71, 0, 2, "05_00010", 15); t += 12;        /* XA: 10 sectors */
    entry(t, 81, 77, 2, "ZZ_00005", 15); t += 12;       /* XA: 5 sectors, by its name */
    for (int i = 0; i < 3; ++i) { w32(X + t, (uint32_t)ptr(dp[i])); t += 4; }
    for (int i = 0; i < 3; ++i) { w32(X + t, (uint32_t)ptr(ep[i])); t += 4; }
    w32(X + t, 0);
    return 0x3800;
}
static int list(size_t blob, size_t xn, lst *L, char *err, size_t errlen)
{
    static unsigned char B[16 * 2336];
    ptest_mem bm, xm;
    vg_reader b = ptest_reader(&bm, B, blob), x = ptest_reader(&xm, X, xn);
    memset(L, 0, sizeof *L);
    return P->list_sides(&b, &x, on_member, L, err, errlen);
}

int main(void)
{
    char err[256] = "";
    lst L;
    size_t xn = make();
    CHECK(P->nsides == 1 && P->list == NULL);
    { ptest_mem m; vg_reader r = ptest_reader(&m, X, xn); CHECK(P->recognise(&r) == 0); }
    /* SILENT: 7 sectors from 64 */
    CHECK(list(7 * 2048, xn, &L, err, sizeof err) == VG_OK && L.n == 4);
    const mem *m;
    CHECK((m = find(&L, "1ST/TITLE.TIM")) && m->at == 0 && m->size == 4 * 2048);
    CHECK((m = find(&L, "SND/BANK.VAB")) && m->at == 4 * 2048 && m->size == 2048);
    CHECK((m = find(&L, "1ST/PROG.BIN")) && m->at == 5 * 2048 && m->size == 2 * 2048);
    CHECK((m = find(&L, "1ST/PROGB.BIN")) && m->at == 5 * 2048 && m->size == 2 * 2048);
    CHECK(list(7 * 2336, xn, &L, err, sizeof err) == VG_OK && (m = find(&L, "1ST/PROG.BIN")) && m->at == 5 * 2336 && m->size == 2 * 2336);
    /* HILL: 15 sectors from 71, its end the last stream's (its name's 5 sectors) */
    CHECK(list(15 * 2048, xn, &L, err, sizeof err) == VG_OK && L.n == 2);
    CHECK((m = find(&L, "XA/05_00010")) && m->at == 0 && m->size == 10 * 2048);
    CHECK((m = find(&L, "XA/ZZ_00005")) && m->at == 10 * 2048 && m->size == 5 * 2048);
    CHECK(list(15 * 2336, xn, &L, err, sizeof err) == VG_OK && (m = find(&L, "XA/ZZ_00005")) && m->at == 10 * 2336);
    /* sizes that match no place */
    CHECK(list(16 * 2048, xn, &L, err, sizeof err) == VG_ERR && strstr(err, "no place"));
    CHECK(list(6 * 2048, xn, &L, err, sizeof err) == VG_ERR);
    CHECK(list(7 * 2048 + 1, xn, &L, err, sizeof err) == VG_ERR);
    /* 2 sectors fit twice (64..? no; 69..71 and 81..? ) : from 69 to 71 only, a lone match away from the first start */
    CHECK(list(2 * 2048, xn, &L, err, sizeof err) == VG_OK && L.n == 2 && find(&L, "1ST/PROG.BIN"));
    /* 1 sector fits at 68 only (68 -> 69) */
    CHECK(list(1 * 2048, xn, &L, err, sizeof err) == VG_OK && L.n == 1 && find(&L, "SND/BANK.VAB"));
    /* 17 sectors fit at 64 (to 81) and at 69 (to the last file's end, 86): the table's first place wins */
    CHECK(list(17 * 2048, xn, &L, err, sizeof err) == VG_OK && find(&L, "1ST/TITLE.TIM") && !find(&L, "XA/ZZ_00005"));
    /* a valid-looking entry before the table whose start is past the first one's: not part of the table */
    entry(0x1000 - 12, 100, 4, 0, "JUNK", 0);
    CHECK(list(7 * 2048, xn, &L, err, sizeof err) == VG_OK && L.n == 4 && find(&L, "1ST/TITLE.TIM"));
    make();
    /* the executable */
    unsigned char keep[16];
    memcpy(keep, X, 8); X[0] = 'Q';
    CHECK(list(7 * 2048, xn, &L, err, sizeof err) == VG_ERR && strstr(err, "PS-X EXE"));
    memcpy(X, keep, 8);
    memcpy(keep, X + 0x1000 + 72 + 12, 4); w32(X + 0x1000 + 72 + 12, 0);   /* the extension array's first pointer */
    CHECK(list(7 * 2048, xn, &L, err, sizeof err) == VG_ERR && strstr(err, "no file table"));
    memcpy(X + 0x1000 + 72 + 12, keep, 4);
    X[0x1000 + 4] = (unsigned char)((X[0x1000 + 4] & 0x0F) | 0x10); X[0x1000 + 5] &= 0xFC;   /* the first entry's first character '!': the table starts after it */
    CHECK(list(7 * 2048, xn, &L, err, sizeof err) == VG_ERR);
    CHECK(list(3 * 2048, xn, &L, err, sizeof err) == VG_OK && L.n == 3);   /* (68..71 is now the table's first place) */
    make();
    CHECK(list(7 * 2048, xn, &L, err, sizeof err) == VG_OK);
    return PTEST_DONE();
}
