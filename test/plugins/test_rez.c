/* test_rez.c - the REZ plugin, version 1 (listed only): a REZ file made here (RezMgr's head, nested directories, an
 * old copy of a directory left behind, resources with keys and descriptions, a type of no characters) lists every
 * resource at its bytes as "DIR/SUB/NAME.EXT"; duplicates ~2; a resource outside the file, a directory loop and a
 * directory cut short are refused; what is not a REZ file is not recognised; damaged ones never crash. With the
 * allocator filling new memory with junk (M_PERTURB), a directory of 600 resources lists 600 files, every one a file.
 *
 * Extra arguments are real REZ files to list too (read only).
 */
#include "psimple.h"

#include <malloc.h>

static const vg_plugin *P;

static void head(ptest_buf *b, uint32_t root, uint32_t rsize)
{
    char t[61];
    b_u8(b, '\r'); b_u8(b, '\n');
    snprintf(t, sizeof t, "%-60s", "RezMgr Version 1 Copyright (C) 1995 MONOLITH INC.");
    b_put(b, t, 60);
    b_u8(b, '\r'); b_u8(b, '\n');
    snprintf(t, sizeof t, "%-60s", "");
    b_put(b, t, 60);
    b_u8(b, '\r'); b_u8(b, '\n'); b_u8(b, 0x1A);
    b_u32(b, 1); b_u32(b, root); b_u32(b, rsize); b_u32(b, 0); b_u32(b, 0); b_u32(b, 0);
    b_u32(b, 0); b_u32(b, 0); b_u32(b, 0); b_u32(b, 0); b_u8(b, 1);
}

static void dent(ptest_buf *b, uint32_t pos, uint32_t size, const char *name)
{
    b_u32(b, 1); b_u32(b, pos); b_u32(b, size); b_u32(b, 0);
    b_put(b, name, strlen(name) + 1);
}

static void rent(ptest_buf *b, uint32_t pos, uint32_t size, const char *type, const char *name, const char *desc, int nkeys)
{
    uint32_t t = 0;
    for (size_t i = 0; type[i]; ++i) t = t << 8 | (unsigned char)type[i];
    b_u32(b, 0); b_u32(b, pos); b_u32(b, size); b_u32(b, 0);
    b_u32(b, 7); b_u32(b, t); b_u32(b, (uint32_t)nkeys);
    b_put(b, name, strlen(name) + 1);
    b_put(b, desc, strlen(desc) + 1);
    for (int k = 0; k < nkeys; ++k) b_u32(b, 0xC0FFEE00u + (uint32_t)k);
}

static size_t dsize_res(const char *name, const char *desc, int nkeys) { return 28 + strlen(name) + 1 + strlen(desc) + 1 + 4 * (size_t)nkeys; }

static void case_rez(void)
{
    unsigned char *t = ps_bytes(5000, 0), *r = ps_bytes(3000, 1);
    /* layout: head (0xA8), data, SUB dir, old copy of SUB, TEX dir, root */
    const size_t D = 0xA8;
    size_t a0 = D, a1 = a0 + 2000, a2 = a1 + 1000, a3 = a2 + 3000, dend = a3 + 0;
    size_t sub_n = dsize_res("A", "", 0) + dsize_res("A", "dup", 2);
    size_t sub_at = dend, old_at = sub_at + sub_n, tex_at = old_at + sub_n;
    size_t tex_n = dsize_res("WALL", "", 1) + 16 + strlen("SUB") + 1;
    size_t root_at = tex_at + tex_n;
    size_t root_n = (16 + strlen("TEX") + 1) + dsize_res("CONFIG", "a description", 0) + dsize_res("EMPTY", "", 0);
    ptest_buf b;
    memset(&b, 0, sizeof b);
    head(&b, (uint32_t)root_at, (uint32_t)root_n);
    CHECK(b.n == D);
    b_put(&b, t, 2000);
    b_put(&b, t + 2000, 1000);
    b_put(&b, r, 3000);
    for (int copy = 0; copy < 2; ++copy) {
        rent(&b, (uint32_t)a0, 500, "DTX", "A", "", 0);
        rent(&b, (uint32_t)(a0 + 500), 1500, "DTX", "A", "dup", 2);
    }
    rent(&b, (uint32_t)a2, 3000, "DTX", "WALL", "", 1);
    dent(&b, (uint32_t)sub_at, (uint32_t)sub_n, "SUB");
    dent(&b, (uint32_t)tex_at, (uint32_t)tex_n, "TEX");
    rent(&b, (uint32_t)a1, 1000, "TXT", "CONFIG", "a description", 0);
    rent(&b, 0, 0, "", "EMPTY", "", 0);
    CHECK(b.n == root_at + root_n);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok && L.n == 7);
    CHECK(ps_member_is(&L, "TEX/WALL.DTX", b.p, r, 3000));
    CHECK(ps_member_is(&L, "TEX/SUB/A.DTX", b.p, t, 500));
    CHECK(ps_member_is(&L, "TEX/SUB/A.DTX~2", b.p, t + 500, 1500));
    CHECK(ps_member_is(&L, "CONFIG.TXT", b.p, t + 2000, 1000));
    CHECK(ps_member_is(&L, "EMPTY", b.p, NULL, 0));
    const lmember *m = ps_find(&L, "TEX/SUB");
    CHECK(m && m->kind == VG_DIR);
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, b.n, 600);
    unsigned char *x = malloc(b.n);
    /* a resource outside the file */
    memcpy(x, b.p, b.n);
    p32(x + root_at + (16 + 4) + 4, 0x7FFFFFF0u);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "outside"));
    ps_free_listing(&L);
    /* a loop: SUB points at TEX */
    memcpy(x, b.p, b.n);
    p32(x + tex_at + dsize_res("WALL", "", 1) + 4, (uint32_t)tex_at);
    p32(x + tex_at + dsize_res("WALL", "", 1) + 8, (uint32_t)tex_n);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "rez"));
    ps_free_listing(&L);
    /* the root cut short */
    memcpy(x, b.p, b.n);
    p32(x + 131 + 4, (uint32_t)root_n - 3);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    /* a directory that holds itself twice: refused at once (its entries outrun the file), never walked 2^64 times */
    {
        ptest_buf w;
        memset(&w, 0, sizeof w);
        size_t rn = 2 * (16 + 2);
        head(&w, 0xA8, (uint32_t)rn);
        dent(&w, 0xA8, (uint32_t)rn, "A");
        dent(&w, 0xA8, (uint32_t)rn, "B");
        CHECK(ps_list(P, w.p, w.n, &L, err) == VG_ERR && strstr(err, "rez"));
        ps_free_listing(&L);
        free(w.p);
    }
    /* forty directories, each holding the next one twice: no loop and not too deep, but 2^40 walks; refused at once */
    {
        ptest_buf w;
        memset(&w, 0, sizeof w);
        const size_t dn = 2 * (16 + 2), nd = 40;
        head(&w, 0xA8, (uint32_t)dn);
        for (size_t k = 0; k < nd; ++k) {
            uint32_t next = (uint32_t)(0xA8 + (k + 1) * dn), nn = k + 1 < nd ? (uint32_t)dn : 0;
            dent(&w, next, nn, "A");
            dent(&w, next, nn, "B");
        }
        CHECK(ps_list(P, w.p, w.n, &L, err) == VG_ERR && strstr(err, "more bytes"));
        ps_free_listing(&L);
        free(w.p);
    }
    /* not REZ files */
    memcpy(x, b.p, b.n);
    x[126] = 0;
    CHECK(ps_recognise(P, x, b.n) == 0);
    x[126] = 0x1A;
    p32(x + 127, 2);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 100) == 0);
    free(x);
    free(b.p);
    free(t);
    free(r);
}

static void real_rez(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok && L.order_ok);
    fprintf(stderr, "  %s: %zu members %s\n", path, L.n, ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

/* 600 resources in one directory: the entry array grows past its first 256 (realloc), and every entry is a file */
static void case_grown(void)
{
    const size_t D = 0xA8, N = 600, LEN = 10;
    char nm[16];
    size_t dir_n = 0;
    for (size_t i = 0; i < N; ++i) { snprintf(nm, sizeof nm, "R%04zu", i); dir_n += dsize_res(nm, "", 0); }
    const size_t root_at = D + N * LEN;
    ptest_buf b;
    memset(&b, 0, sizeof b);
    head(&b, (uint32_t)root_at, (uint32_t)dir_n);
    for (size_t i = 0; i < N * LEN; ++i) b_u8(&b, (unsigned)(i * 7));
    for (size_t i = 0; i < N; ++i) { snprintf(nm, sizeof nm, "R%04zu", i); rent(&b, (uint32_t)(D + i * LEN), (uint32_t)LEN, "WAV", nm, "", 0); }
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    size_t files = 0;
    for (size_t i = 0; i < L.n; ++i) if (L.m[i].kind == VG_FILE && L.m[i].size == LEN) ++files;
    CHECK(L.n == N && files == N);
    ps_free_listing(&L);
    free(b.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("REZ", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "a REZ file\n");
    case_rez();
    mallopt(M_PERTURB, 0x5A);                  /* new memory is junk, not zeros: a field left unset shows */
    case_grown();
    mallopt(M_PERTURB, 0);
    for (int i = 1; i < argc; ++i) real_rez(argv[i]);
    return PTEST_DONE();
}
