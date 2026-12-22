/* test_cricsb.c - the CRICSB plugin (src/plugins/cricsb.c): CRI cue sheet binaries (.csb).
 *
 * Tables written here as CRI's tools lay them out (big-endian @UTF: header, columns with per-row, constant and zero
 * storage, rows, strings, data): a TBLCSB whose "SOUND_ELEMENT" row's data is a nested table of two sounds (an ADX and an
 * HCA) and an empty one, and whose "CUE" row's data is a table with no sounds; a constant data column. Every sound is a
 * member at "<table>/<row>/<column>.<ext>". Not recognised: a top table of another name, no sound at all, a value past
 * its table, a table past the file's end, a bad storage nibble. Random damage never crashes it. Extra arguments: real
 * files (each must list; the count printed). */
#include "ptest.h"

extern const vg_plugin vg_plugin_cricsb;
static const vg_plugin *P = &vg_plugin_cricsb;

typedef struct buf { unsigned char p[65536]; size_t n; } buf;
static void put(buf *b, const void *d, size_t n) { memcpy(b->p + b->n, d, n); b->n += n; }
static void u8(buf *b, unsigned v) { b->p[b->n++] = (unsigned char)v; }
static void be16(buf *b, unsigned v) { u8(b, v >> 8); u8(b, v & 255); }
static void be32(buf *b, uint32_t v) { be16(b, v >> 16); be16(b, v & 0xFFFF); }

/* a table of columns (flags, name) and rows: per-row values given as strings (type A: the text) or data (type B: bytes);
 * a constant column's value given once. Simplified to what the tests need: up to 4 columns, up to 4 rows. */
typedef struct col { unsigned flags; const char *name; } col;
typedef struct val { const char *s; const unsigned char *d; size_t n; unsigned u; } val;
static size_t table(unsigned char *out, const char *tname, const col *cols, int nc, const val rows[][4], int nr, const val *consts)
{
    buf st = { .n = 0 }, da = { .n = 0 }, hd = { .n = 0 }, rw = { .n = 0 };
    put(&st, "<NULL>", 7);
    const uint32_t tn = (uint32_t)st.n; put(&st, tname, strlen(tname) + 1);
    uint32_t cn[4];
    for (int i = 0; i < nc; ++i) { cn[i] = (uint32_t)st.n; put(&st, cols[i].name, strlen(cols[i].name) + 1); }
    /* row strings and data */
    uint32_t so[4][4], dof[4][4];
    for (int r = 0; r < nr; ++r)
        for (int i = 0; i < nc; ++i) {
            if (rows[r][i].s) { so[r][i] = (uint32_t)st.n; put(&st, rows[r][i].s, strlen(rows[r][i].s) + 1); }
            if (rows[r][i].d) { while (da.n % 32) u8(&da, 0); dof[r][i] = (uint32_t)da.n; put(&da, rows[r][i].d, rows[r][i].n); }
        }
    uint32_t cdo[4] = { 0 };
    for (int i = 0; i < nc; ++i) if (consts && consts[i].d) { while (da.n % 32) u8(&da, 0); cdo[i] = (uint32_t)da.n; put(&da, consts[i].d, consts[i].n); }
    /* columns */
    unsigned width = 0;
    static const unsigned sz[16] = { 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 4, 8 };
    for (int i = 0; i < nc; ++i) {
        u8(&hd, cols[i].flags); be32(&hd, cn[i]);
        if ((cols[i].flags >> 4) == 3) { if ((cols[i].flags & 15) == 11) { be32(&hd, cdo[i]); be32(&hd, (uint32_t)consts[i].n); } else be32(&hd, consts[i].u); }
        if ((cols[i].flags >> 4) == 5) width += sz[cols[i].flags & 15];
    }
    for (int r = 0; r < nr; ++r)
        for (int i = 0; i < nc; ++i) {
            if ((cols[i].flags >> 4) != 5) continue;
            const unsigned ty = cols[i].flags & 15;
            if (ty == 10) be32(&rw, so[r][i]);
            else if (ty == 11) { be32(&rw, rows[r][i].d ? dof[r][i] : 0); be32(&rw, (uint32_t)(rows[r][i].d ? rows[r][i].n : 0)); }
            else if (ty == 0) u8(&rw, rows[r][i].u);
            else be32(&rw, rows[r][i].u);
        }
    const uint32_t rows_at = 24 + (uint32_t)hd.n, strs = rows_at + (uint32_t)rw.n, data = (strs + (uint32_t)st.n + 31) & ~31u;
    buf t = { .n = 0 };
    put(&t, "@UTF", 4); be32(&t, data + (uint32_t)da.n);
    be16(&t, 0); be16(&t, rows_at); be32(&t, strs); be32(&t, data); be32(&t, tn); be16(&t, (unsigned)nc); be16(&t, width); be32(&t, (uint32_t)nr);
    put(&t, hd.p, hd.n); put(&t, rw.p, rw.n); put(&t, st.p, st.n);
    while (t.n < 8 + data) u8(&t, 0);
    put(&t, da.p, da.n);
    memcpy(out, t.p, t.n);
    return t.n;
}

typedef struct mem { char path[200]; uint64_t size, at; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (m->kind != VG_FILE || L->n >= 16) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static int count_m(void *u, const vg_member *m) { if (m->kind == VG_FILE) ++*(size_t *)u; return VG_OK; }
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

static unsigned char ADX[300], HCA[200], SE[8192], CUE[4096], TOP[32768];
static size_t make(const char *topname)
{
    ADX[0] = 0x80; ADX[1] = 0; for (int i = 2; i < 300; ++i) ADX[i] = (unsigned char)(i * 7);
    memcpy(HCA, "HCA\0", 4); for (int i = 4; i < 200; ++i) HCA[i] = (unsigned char)(i * 3);
    /* (a constant 32-bit column before the per-row ones: its value sits in the column table) */
    const col sec[4] = { { 0x5A, "name" }, { 0x34, "sfreq" }, { 0x50, "fmt" }, { 0x5B, "data" } };
    const val ser[3][4] = { { { "boss_hover", 0, 0, 0 }, { 0 }, { 0, 0, 0, 2 }, { 0, ADX, 300, 0 } },
                            { { "boss_fire", 0, 0, 0 }, { 0 }, { 0, 0, 0, 8 }, { 0, HCA, 200, 0 } },
                            { { "silent", 0, 0, 0 }, { 0 }, { 0, 0, 0, 0 }, { 0, 0, 0, 0 } } };
    const val sconst[4] = { { 0 }, { 0, 0, 0, 48000 }, { 0 }, { 0 } };
    const size_t sen = table(SE, "SOUND_ELEMENT", sec, 4, ser, 3, sconst);
    const col cuc[2] = { { 0x5A, "name" }, { 0x54, "id" } };
    const val cur[1][4] = { { { "boss_hover", 0, 0, 0 }, { 0, 0, 0, 7 } } };
    const size_t cun = table(CUE, "TBLCUE", cuc, 2, cur, 1, NULL);
    const col tc[4] = { { 0x5A, "name" }, { 0x50, "ttype" }, { 0x5B, "utf" }, { 0x3B, "extra" } };
    static unsigned char EX[40]; for (int i = 0; i < 40; ++i) EX[i] = (unsigned char)(0x55 + i);
    const val consts[4] = { { 0 }, { 0 }, { 0 }, { 0, EX, 40, 0 } };
    const val tr[2][4] = { { { "CUE", 0, 0, 0 }, { 0, 0, 0, 1 }, { 0, CUE, cun, 0 }, { 0 } },
                           { { "SOUND_ELEMENT", 0, 0, 0 }, { 0, 0, 0, 4 }, { 0, SE, sen, 0 }, { 0 } } };
    return table(TOP, topname, tc, 4, tr, 2, consts);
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
    size_t n = make("TBLCSB");
    lst L;
    char err[256] = "";
    CHECK(recog(TOP, n) == 1);
    CHECK(list(TOP, n, &L, err, sizeof err) == VG_OK);
    if (*err) fprintf(stderr, "  %s\n", err);
    for (size_t i = 0; i < L.n; ++i) fprintf(stderr, "    %s %llu at %llu\n", L.m[i].path, (unsigned long long)L.m[i].size, (unsigned long long)L.m[i].at);
    CHECK(L.n == 4);
    const mem *m;
    CHECK((m = find(&L, "TBLCSB/SOUND_ELEMENT/utf/SOUND_ELEMENT/boss_hover/data.adx")) && m->size == 300 && !memcmp(TOP + m->at, ADX, 300));
    CHECK((m = find(&L, "TBLCSB/SOUND_ELEMENT/utf/SOUND_ELEMENT/boss_fire/data.hca")) && m->size == 200 && !memcmp(TOP + m->at, HCA, 200));
    CHECK((m = find(&L, "TBLCSB/CUE/extra.bin")) && m->size == 40);
    CHECK((m = find(&L, "TBLCSB/SOUND_ELEMENT/extra.bin")) && m->size == 40);
    CHECK(P->decode == NULL && P->nsides == 0);
    /* not this plugin's: another top name; no sound at all; a table past the end; a bad storage nibble; a value past
     * its table */
    n = make("Header");                                     CHECK(recog(TOP, n) == 0 && list(TOP, n, &L, err, sizeof err) == VG_ERR && strstr(err, "not a cue sheet"));
    n = make("TBLCSB");                                     CHECK(recog(TOP, n - 1) == 0);
    unsigned char *x = malloc(n);
    memcpy(x, TOP, n); x[32] = 0x9A;                        CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "columns"));
    {   /* the SOUND_ELEMENT row's utf value one byte longer than its table's data */
        memcpy(x, TOP, n);
        const uint32_t rows_at = 8 + (x[10] << 8 | x[11]), width = x[26] << 8 | x[27];
        unsigned char *v = x + rows_at + width + 4 + 1 + 4;   /* (row 1: name 4, ttype 1, then utf: offset 4, size 4) */
        const uint32_t sz = (uint32_t)v[0] << 24 | v[1] << 16 | v[2] << 8 | v[3];
        const uint32_t big = sz + 0x10000;
        v[0] = (unsigned char)(big >> 24); v[1] = (unsigned char)(big >> 16); v[2] = (unsigned char)(big >> 8); v[3] = (unsigned char)big;
        CHECK(recog(x, n) == 0 && list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "outside"));
    }
    {   /* no sound anywhere: a CSB whose only data are empty */
        const col tc[1] = { { 0x5A, "name" } };
        const val tr[1][4] = { { { "CUE", 0, 0, 0 } } };
        unsigned char E[4096];
        const size_t en = table(E, "TBLCSB", tc, 1, tr, 1, NULL);
        CHECK(recog(E, en) == 0 && list(E, en, &L, err, sizeof err) == VG_ERR && strstr(err, "no sound"));
    }
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, TOP, n);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % n] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    free(x);
    return PTEST_DONE();
}
