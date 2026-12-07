/* test_hhar.c - the HHAR plugin, version 1 (listed only): Hedgehog Engine archives made here (a .pfd's 0x800 alignment,
 * and none) list every file at its bytes by its name (folders from '/', a duplicate ~2, an empty file); an entry that
 * does not fit is refused, what is not an archive is not recognised, damaged ones never crash it.
 *
 * Extra arguments are real archives (or path:offset:size ranges) to list too (read only).
 */
#include "plist.h"

static const vg_plugin *P;

static size_t up(size_t v, size_t a) { return a > 1 ? (v + a - 1) / a * a : v; }

static void make(ptest_buf *b, uint32_t align, const char *const *names, const size_t *sizes, const unsigned char *const *data, size_t n)
{
    memset(b, 0, sizeof *b);
    b_u32(b, 0); b_u32(b, 16); b_u32(b, 20); b_u32(b, align);
    for (size_t i = 0; i < n; ++i) {
        size_t at = b->n, nl = strlen(names[i]) + 1;
        size_t doff = up(at + 20 + nl, align ? align : 4) - at, tot = up(at + doff + sizes[i], align ? align : 1) - at;
        b_u32(b, (uint32_t)tot); b_u32(b, (uint32_t)sizes[i]); b_u32(b, (uint32_t)doff); b_u32(b, 0x12345678); b_u32(b, 0x01CA0000);
        b_put(b, names[i], nl);
        b_zeros(b, doff - 20 - nl);
        b_put(b, data[i], sizes[i]);
        b_zeros(b, tot - doff - sizes[i]);
    }
}

static void case_ar(uint32_t align)
{
    unsigned char *t = ps_bytes(9000, 0), *r = ps_bytes(5000, 1);
    const char *names[] = { "gia-825.ar", "Stage/terrain.xml", "empty.bin", "gia-825.ar", "Stage/sky.dds" };
    size_t sizes[] = { 3000, 5000, 0, 70, 4321 };
    const unsigned char *d[] = { t, r, NULL, t + 3000, t + 4000 };
    ptest_buf b;
    make(&b, align, names, sizes, d, 5);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok && L.n == 6);   /* five files and the folder Stage */
    CHECK(ps_member_is(&L, "gia-825.ar", b.p, t, 3000));
    CHECK(ps_member_is(&L, "Stage/terrain.xml", b.p, r, 5000));
    CHECK(ps_member_is(&L, "empty.bin", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "gia-825.ar~2", b.p, t + 3000, 70));
    CHECK(ps_member_is(&L, "Stage/sky.dds", b.p, t + 4000, 4321));
    for (size_t i = 0; i < L.n; ++i) if (L.m[i].kind == VG_FILE) CHECK(L.m[i].where == VG_IN_CONTAINER);
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, 200, 300);
    unsigned char *x = malloc(b.n);
    /* an entry whose data runs past it: refused (recognised: the first entry still fits) */
    size_t second = up(16 + 20 + 11, align ? align : 4);
    second = up(second + 3000, align ? align : 1);
    memcpy(x, b.p, b.n); p32(x + second + 4, 0x7FFFFFF0);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "hhar"));
    ps_free_listing(&L);
    /* a name with no end */
    memcpy(x, b.p, b.n); memset(x + 16 + 20, 'a', 11 + (align > 4 ? 0 : 1));
    if (align <= 4) { CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "no end")); ps_free_listing(&L); }
    /* the header's fields; an alignment that is no power of two */
    memcpy(x, b.p, b.n); x[0] = 1;
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[8] = 24;
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); p32(x + 12, 0x900);
    CHECK(ps_recognise(P, x, b.n) == 0);
    /* the first entry's data offset inside its header */
    memcpy(x, b.p, b.n); p32(x + 16 + 8, 20);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 15) == 0);
    /* an archive of no entries */
    CHECK(ps_recognise(P, b.p, 16) == 1 && ps_list(P, b.p, 16, &L, err) == VG_OK && L.n == 0);
    ps_free_listing(&L);
    free(x); free(b.p); free(t); free(r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("HHAR", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "an archive aligned to 0x800 (a .pfd)\n");
    case_ar(0x800);
    fprintf(stderr, "an archive of no alignment\n");
    case_ar(0);
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
