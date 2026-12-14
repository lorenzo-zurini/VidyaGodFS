/* test_unityres.c - the UNITYRES plugin, version 1 (listed only): Unity .resource files of video clips made here (MP4
 * movies back to back as BallisticNG's are, an FSB5 bank of either header size among them, zeros between resources
 * where the next box's size begins with zeros too, a 64-bit box size, a last box of size 0) list every resource at its
 * bytes as "<index>.mp4" / "<index>.fsb"; a file of one movie (with or without zeros after it), one that begins with a
 * bank, and one with any other byte between resources, a box past the file's end or a box type that is not printable
 * are not recognised; damaged files never crash it.
 *
 * Extra arguments are real .resource files to list too (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

static void be32b(ptest_buf *b, uint32_t v) { b_u8(b, v >> 24); b_u8(b, (v >> 16) & 255); b_u8(b, (v >> 8) & 255); b_u8(b, v & 255); }

/* a box: size, type, then n bytes of a kind */
static void box(ptest_buf *b, const char *type, size_t n, int kind)
{
    be32b(b, (uint32_t)(8 + n));
    b_put(b, type, 4);
    unsigned char *d = ps_bytes(n, kind);
    b_put(b, d, n);
    free(d);
}

/* a movie as an encoder writes one: ftyp, (uuid), mdat, moov; big: the mdat with a 64-bit size; last0: a last box of
 * size 0 (to the file's end) */
static size_t movie(ptest_buf *b, size_t mdat, int uuid, int big, int last0)
{
    const size_t at = b->n;
    be32b(b, 24); b_put(b, "ftypmp42", 8); be32b(b, 0); b_put(b, "mp41isom", 8);
    if (uuid) box(b, "uuid", 36, 0);
    if (big) {
        be32b(b, 1); b_put(b, "mdat", 4); be32b(b, 0); be32b(b, (uint32_t)(16 + mdat));
        unsigned char *d = ps_bytes(mdat, 1);
        b_put(b, d, mdat);
        free(d);
    } else box(b, "mdat", mdat, 1);
    if (last0) { be32b(b, 0); b_put(b, "moov", 4); unsigned char *d = ps_bytes(500, 0); b_put(b, d, 500); free(d); }
    else box(b, "moov", 1900, 0);
    return b->n - at;
}

/* an FSB5 bank of header version v (0: 0x40 bytes, 1: 0x3C) */
static size_t bank(ptest_buf *b, uint32_t v, uint32_t shdr, uint32_t names, uint32_t data)
{
    const size_t at = b->n;
    b_put(b, "FSB5", 4); b_u32(b, v); b_u32(b, 2); b_u32(b, shdr); b_u32(b, names); b_u32(b, data);
    b_zeros(b, (v == 0 ? 0x40u : 0x3Cu) - 24);
    unsigned char *d = ps_bytes(shdr + names + data, 1);
    b_put(b, d, shdr + names + data);
    free(d);
    return b->n - at;
}

static void case_movies(void)
{
    ptest_buf b = { 0 };
    size_t at[6], n[6];
    at[0] = b.n; n[0] = movie(&b, 30000, 1, 0, 0);
    at[1] = b.n; n[1] = movie(&b, 20000, 0, 1, 0);
    b_zeros(&b, 13);                                    /* zeros, then a box whose size begins with zeros */
    at[2] = b.n; n[2] = bank(&b, 1, 64, 16, 5000);
    at[3] = b.n; n[3] = bank(&b, 0, 32, 0, 3000);
    at[4] = b.n; n[4] = movie(&b, 9000, 1, 0, 0);
    b_zeros(&b, 3);
    at[5] = b.n; n[5] = movie(&b, 4000, 0, 0, 0);
    b_zeros(&b, 6);                                     /* zeros after the last */
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    if (*err) fprintf(stderr, "  %s\n", err);
    CHECK(L.order_ok && L.n == 6);
    static const char *names[6] = { "0.mp4", "1.mp4", "2.fsb", "3.fsb", "4.mp4", "5.mp4" };
    for (int i = 0; i < 6; ++i) {
        CHECK(ps_member_is(&L, names[i], b.p, b.p + at[i], n[i]));
        const lmember *m = ps_find(&L, names[i]);
        CHECK(m && m->where == VG_IN_CONTAINER);
    }
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, 200, 300);
    free(b.p);
    /* eleven movies: two-digit names; the last one's last box of size 0 */
    ptest_buf c = { 0 };
    size_t last_at = 0, last_n = 0;
    for (int i = 0; i < 11; ++i) { last_at = c.n; last_n = movie(&c, 1000 + 37 * (size_t)i, i % 2, 0, i == 10); }
    CHECK(ps_list(P, c.p, c.n, &L, err) == VG_OK && L.n == 11);
    CHECK(ps_find(&L, "00.mp4") && ps_find(&L, "09.mp4"));
    CHECK(ps_member_is(&L, "10.mp4", c.p, c.p + last_at, last_n));
    ps_free_listing(&L);
    free(c.p);
}

static void case_not(void)
{
    listing L;
    char err[256] = "";
    /* one movie, with or without zeros after it: a movie file, no container */
    ptest_buf b = { 0 };
    movie(&b, 5000, 1, 0, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_ERR && strstr(err, "unityres"));
    ps_free_listing(&L);
    b_zeros(&b, 100);
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    /* two movies, then a byte that begins nothing */
    movie(&b, 5000, 0, 0, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    b_u8(&b, 0x41);
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    free(b.p);
    /* a bank first: the FSB plugin's */
    ptest_buf c = { 0 };
    bank(&c, 1, 64, 16, 500);
    movie(&c, 5000, 0, 0, 0);
    movie(&c, 5000, 0, 0, 0);
    CHECK(ps_recognise(P, c.p, c.n) == 0);
    free(c.p);
    /* a box that runs past the end; a box type that is not printable */
    ptest_buf d = { 0 };
    movie(&d, 5000, 0, 0, 0);
    const size_t second = d.n;
    movie(&d, 5000, 0, 0, 0);
    CHECK(ps_recognise(P, d.p, d.n) == 1);
    CHECK(ps_recognise(P, d.p, d.n - 1) == 0);
    d.p[second + 24 + 4] = 0x01;                      /* the second movie's mdat type */
    CHECK(ps_recognise(P, d.p, d.n) == 0);
    free(d.p);
    /* nothing like a movie */
    CHECK(ps_recognise(P, (const unsigned char *)"0123456789abcdefghij", 20) == 0);
}

static void real_res(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    int ok = ps_list(P, a, n, &L, err) == VG_OK;
    uint64_t bytes = 0;
    for (size_t i = 0; ok && i < L.n; ++i) { bytes += L.m[i].size; CHECK(L.m[i].at + L.m[i].size <= n); }
    fprintf(stderr, "  %s: %zu bytes, recognised %d, %zu resources, %llu bytes in none %s\n", path, n, ps_recognise(P, a, n), ok ? L.n : 0,
            (unsigned long long)(n - bytes), ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("UNITYRES", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "movies and banks\n");
    case_movies();
    fprintf(stderr, "what is not a .resource of movies\n");
    case_not();
    for (int i = 1; i < argc; ++i) real_res(argv[i]);
    return PTEST_DONE();
}
