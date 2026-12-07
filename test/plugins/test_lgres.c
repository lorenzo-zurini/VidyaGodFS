/* test_lgres.c - the LGRES plugin, version 1 (listed only): Looking Glass resource files made here list a plain resource
 * as "NNNNN", a compound one as the folder "NNNNN" of its items ("NNN", an empty one too), an LZW-compressed one as
 * "NNNNN.lzw" (its stored bytes), each at its bytes (resources on multiples of 4); a compound resource whose table does
 * not read is one member; a resource past the end, a directory past the end or another signature is not recognised;
 * damaged ones never crash it.
 *
 * Extra arguments are real .RES files (or path:offset:size ranges) to list too (read only).
 */
#include "plist.h"

static const vg_plugin *P;

typedef struct res { uint16_t id; uint8_t flags; const unsigned char *d; size_t n; } res;

static void make(ptest_buf *b, const res *R, size_t n)
{
    memset(b, 0, sizeof *b);
    b_put(b, "LG Res File v2\r\n", 16); b_u8(b, 0x1A); b_zeros(b, 95 + 12); b_u32(b, 0);
    for (size_t i = 0; i < n; ++i) { b_put(b, R[i].d, R[i].n); while (b->n % 4) b_u8(b, 0); }
    p32(b->p + 124, (uint32_t)b->n);
    b_u16(b, (unsigned)n); b_u32(b, 128);
    for (size_t i = 0; i < n; ++i) {
        b_u16(b, R[i].id);
        b_u8(b, R[i].n & 255); b_u8(b, (R[i].n >> 8) & 255); b_u8(b, (R[i].n >> 16) & 255);
        b_u8(b, R[i].flags);
        b_u8(b, R[i].n & 255); b_u8(b, (R[i].n >> 8) & 255); b_u8(b, (R[i].n >> 16) & 255);
        b_u8(b, 2);
    }
}

static void case_res(void)
{
    unsigned char *t = ps_bytes(9000, 0), *r = ps_bytes(3000, 1);
    /* a compound resource: four items (the second empty) */
    ptest_buf c = { 0 };
    b_u16(&c, 4); b_u32(&c, 22); b_u32(&c, 22 + 100); b_u32(&c, 22 + 100); b_u32(&c, 22 + 100 + 333); b_u32(&c, 22 + 100 + 333 + 55);
    b_put(&c, t + 100, 100); b_put(&c, r, 333); b_put(&c, t + 700, 55);
    /* one whose table does not add up (its last offset is not its size) */
    ptest_buf bad = { 0 };
    b_u16(&bad, 1); b_u32(&bad, 10); b_u32(&bad, 999);
    b_put(&bad, t, 50);
    res R[] = { { 2741, 0, t, 1001 }, { 1350, 2, c.p, c.n }, { 37, 3, r + 333, 501 }, { 2741, 0, t + 2000, 7 }, { 12, 2, bad.p, bad.n } };
    ptest_buf b;
    make(&b, R, 5);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    CHECK(ps_member_is(&L, "02741", b.p, t, 1001));
    CHECK(ps_member_is(&L, "01350/000", b.p, t + 100, 100));
    CHECK(ps_member_is(&L, "01350/001", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "01350/002", b.p, r, 333));
    CHECK(ps_member_is(&L, "01350/003", b.p, t + 700, 55));
    CHECK(ps_member_is(&L, "00037.lzw", b.p, r + 333, 501));
    CHECK(ps_member_is(&L, "02741~2", b.p, t + 2000, 7));
    CHECK(ps_member_is(&L, "00012", b.p, bad.p, bad.n));
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, b.n, 400);
    unsigned char *x = malloc(b.n);
    size_t dir = b.n - 6 - 50;
    /* a resource past the end (its stored size) */
    memcpy(x, b.p, b.n); x[dir + 6 + 6 + 2] = 0x7F;
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "lgres"));
    ps_free_listing(&L);
    /* the directory past the end; more entries than fit; another signature */
    memcpy(x, b.p, b.n); p32(x + 124, (uint32_t)b.n - 5);
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[dir] = 6;
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[13] = '1';
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 100) == 0);
    free(x); free(b.p); free(c.p); free(bad.p); free(t); free(r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("LGRES", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "a resource file\n");
    case_res();
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
