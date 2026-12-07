/* test_ilffres.c - the ILFFRES plugin, version 1 (listed only): Innerloop resource files made here (resources of
 * alignment 4 and 32, a CSTR table, a PATH chunk that is no resource, a resource with no NAME, a duplicate name) list
 * every resource's data at its bytes; a chunk past the file's end is refused; what is not one is not recognised; damaged
 * ones never crash it.
 *
 * Extra arguments are real .res files (or path:offset:size ranges) to list too (read only).
 */
#include "plist.h"

static const vg_plugin *P;

static size_t up(size_t v, size_t a) { return a > 1 ? (v + a - 1) / a * a : v; }

/* a chunk: its header at b->n, its data aligned, `last`: no next */
static void chunk(ptest_buf *b, const char *id, const void *d, size_t n, uint32_t align, int last)
{
    size_t at = b->n, data = up(at + 16, align);
    size_t next = up(data + n, 4) - at;
    b_put(b, id, 4); b_u32(b, (uint32_t)n); b_u32(b, align); b_u32(b, last ? 0 : (uint32_t)next);
    b_zeros(b, data - at - 16);
    b_put(b, d, n);
    if (!last) b_zeros(b, at + next - b->n);
}

static void make(ptest_buf *b, uint32_t file_align, uint32_t body_align, const unsigned char *t, const unsigned char *r)
{
    memset(b, 0, sizeof *b);
    b_put(b, "ILFF", 4); b_u32(b, 0); b_u32(b, file_align); b_u32(b, 0); b_put(b, "IRES", 4);
    b_zeros(b, up(20, file_align) - 20);
    chunk(b, "NAME", "LOCAL:models/a.mef", 19, 4, 0);
    chunk(b, "BODY", t, 3001, body_align, 0);
    chunk(b, "NAME", "LOCAL:strings/en.txt", 21, 4, 0);
    chunk(b, "CSTR", t + 3001, 500, 4, 0);
    chunk(b, "BODY", r, 777, body_align, 0);                 /* no NAME before it */
    chunk(b, "NAME", "LOCAL:models/a.mef", 19, 4, 0);
    chunk(b, "BODY", r + 777, 1000, body_align, 0);
    chunk(b, "PATH", "LOCAL:\0", 7, 4, 1);
    p32(b->p + 4, (uint32_t)b->n);
}

static void case_res(uint32_t fa, uint32_t ba)
{
    unsigned char *t = ps_bytes(4000, 0), *r = ps_bytes(2000, 1);
    ptest_buf b;
    make(&b, fa, ba, t, r);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    CHECK(ps_member_is(&L, "LOCAL:models/a.mef", b.p, t, 3001));
    CHECK(ps_member_is(&L, "LOCAL:strings/en.txt", b.p, t + 3001, 500));
    CHECK(ps_member_is(&L, "#5", b.p, r, 777));
    CHECK(ps_member_is(&L, "LOCAL:models/a.mef~2", b.p, r + 777, 1000));
    size_t files = 0;
    for (size_t i = 0; i < L.n; ++i) if (L.m[i].kind == VG_FILE) { files++; CHECK(L.m[i].where == VG_IN_CONTAINER); }
    CHECK(files == 4);
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, b.n, 400);
    unsigned char *x = malloc(b.n);
    /* the last chunk's data past the end */
    memcpy(x, b.p, b.n);
    size_t last = b.n - 7 - 16;
    p32(x + last + 4, 100);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "ilffres"));
    ps_free_listing(&L);
    /* a next chunk inside the one before */
    memcpy(x, b.p, b.n);
    p32(x + up(20, fa) + 12, 8);
    CHECK(ps_recognise(P, x, b.n) == 0);
    /* not one: another form, a size that is not the file's */
    memcpy(x, b.p, b.n); x[16] = 'X';
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); p32(x + 4, (uint32_t)b.n + 1);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 30) == 0);
    free(x); free(b.p); free(t); free(r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ILFFRES", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "a resource file, alignment 4\n");
    case_res(4, 4);
    fprintf(stderr, "a resource file, alignment 32 (textures)\n");
    case_res(32, 32);
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
