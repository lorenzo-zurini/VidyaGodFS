/* test_wad2.c - the WAD2 plugin, version 1 (listed only): Quake WAD2 and Half-Life WAD3 files made here list every lump
 * at its bytes by its name (bytes after the name's NUL ignored, as tools leave memory there; a 16-character name; "*lava1"
 * a file; a duplicate ~2; an empty lump; a lump after the directory); a lump past the end is refused; what is not a WAD2
 * or WAD3 is not recognised; damaged ones never crash it.
 *
 * Extra arguments are real WADs (or path:offset:size ranges) to list too (read only).
 */
#include "plist.h"

static const vg_plugin *P;

static uint32_t rd32le(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct lump { const char *name; const unsigned char *d; size_t n; int after; } lump;

static void make(ptest_buf *b, const char *magic, const lump *L, size_t n)
{
    memset(b, 0, sizeof *b);
    b_put(b, magic, 4); b_u32(b, (uint32_t)n); b_u32(b, 0);
    size_t *at = calloc(n, sizeof *at);
    for (size_t i = 0; i < n; ++i) if (!L[i].after) { at[i] = b->n; b_put(b, L[i].d, L[i].n); }
    p32(b->p + 8, (uint32_t)b->n);
    size_t dir = b->n;
    b_zeros(b, 32 * n);
    for (size_t i = 0; i < n; ++i) if (L[i].after) { at[i] = b->n; b_put(b, L[i].d, L[i].n); }
    for (size_t i = 0; i < n; ++i) {
        unsigned char *r = b->p + dir + 32 * i;
        p32(r, (uint32_t)at[i]); p32(r + 4, (uint32_t)L[i].n); p32(r + 8, (uint32_t)L[i].n);
        r[12] = 0x44; r[13] = 0; r[14] = 0xFF; r[15] = 0xFF;
        size_t k = strlen(L[i].name);
        memcpy(r + 16, L[i].name, k < 16 ? k : 16);
        if (k < 15) memcpy(r + 16 + k + 1, "junk", 16 - k - 1 < 4 ? 16 - k - 1 : 4);   /* memory after the NUL */
    }
    free(at);
}

static void case_wad(const char *magic)
{
    unsigned char *t = ps_bytes(9000, 0), *r = ps_bytes(5000, 1);
    lump L[] = { { "*lava1", t, 4096, 0 }, { "palette", r, 768, 0 }, { "empty", NULL, 0, 0 }, { "sixteen_chars_ab", t + 4096, 100, 0 },
                 { "palette", r + 768, 50, 0 }, { "conchars", t + 5000, 2000, 1 } };
    ptest_buf b;
    make(&b, magic, L, 6);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing M;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &M, err) == VG_OK);
    CHECK(M.order_ok && M.n == 6);
    CHECK(ps_member_is(&M, "*lava1", b.p, t, 4096));
    CHECK(ps_member_is(&M, "palette", b.p, r, 768));
    CHECK(ps_member_is(&M, "empty", b.p, NULL, 0));
    CHECK(ps_member_is(&M, "sixteen_chars_ab", b.p, t + 4096, 100));
    CHECK(ps_member_is(&M, "palette~2", b.p, r + 768, 50));
    CHECK(ps_member_is(&M, "conchars", b.p, t + 5000, 2000));
    for (size_t i = 0; i < M.n; ++i) CHECK(M.m[i].where == VG_IN_CONTAINER);
    ps_free_listing(&M);
    ps_hostile_container(P, b.p, b.n, b.n, 400);
    unsigned char *x = malloc(b.n);
    size_t dir = rd32le(b.p + 8);
    /* a lump past the end */
    memcpy(x, b.p, b.n); p32(x + dir + 32 * 2 + 4, 0x7FFFFFFF);
    CHECK(ps_list(P, x, b.n, &M, err) == VG_ERR && strstr(err, "wad2"));
    ps_free_listing(&M);
    /* not WADs: an IWAD, a directory past the end, more lumps than fit, a directory inside the header */
    memcpy(x, b.p, b.n); memcpy(x, "IWAD", 4);
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); p32(x + 8, (uint32_t)b.n - 31);
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); p32(x + 4, 1000);
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); p32(x + 8, 4);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 11) == 0);
    free(x); free(b.p); free(t); free(r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WAD2", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "a WAD2\n");
    case_wad("WAD2");
    fprintf(stderr, "a WAD3\n");
    case_wad("WAD3");
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
