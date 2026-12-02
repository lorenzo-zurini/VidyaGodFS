/* test_rarc.c - the RARC plugin, version 1: an archive with a root, a sub-folder, "." and ".." entries, two files of
 * one name in different folders and an empty file: members by path, round trips bit for bit, no file's bytes in the
 * record; a node loop and hostile archives refused without a crash.
 *
 * Extra arguments are real RARC files to round-trip too (read only), their numbers printed.
 */
#include "pconsole.h"

static void w32(ptest_buf *b, uint32_t v) { unsigned char x[4] = { (unsigned char)(v >> 24), (unsigned char)(v >> 16), (unsigned char)(v >> 8), (unsigned char)v }; ptest_buf_write(b, x, 4); }
static void w16(ptest_buf *b, uint32_t v) { unsigned char x[2] = { (unsigned char)(v >> 8), (unsigned char)v }; ptest_buf_write(b, x, 2); }
static void p32(ptest_buf *b, size_t at, uint32_t v) { for (int i = 0; i < 4; ++i) b->p[at + i] = (unsigned char)(v >> (24 - 8 * i)); }

/* root "arc": files a.bmd (A), b.bti (empty), folder "sub" with a.bmd (B); "." and ".." in both nodes */
static ptest_buf make_rarc(const unsigned char *A, size_t an, const unsigned char *B, size_t bn)
{
    ptest_buf b = { 0 };
    const char strs[] = ".\0..\0arc\0a.bmd\0b.bti\0sub\0";
    enum { S_DOT = 0, S_DOTDOT = 2, S_ARC = 5, S_A = 9, S_B = 15, S_SUB = 21 };
    ptest_buf_write(&b, "RARC", 4);
    w32(&b, 0); w32(&b, 0x20); w32(&b, 0); w32(&b, 0); w32(&b, 0); w32(&b, 0); w32(&b, 0);
    /* info: 2 nodes at 0x20 (from 0x20), 7 entries at 0x40, strings at 0x40 + 140 */
    w32(&b, 2); w32(&b, 0x20); w32(&b, 7); w32(&b, 0x40); w32(&b, sizeof strs); w32(&b, 0x40 + 140); w16(&b, 3); w16(&b, 0x0100); w32(&b, 0);
    /* nodes */
    ptest_buf_write(&b, "ROOT", 4); w32(&b, S_ARC); w16(&b, 0x1111); w16(&b, 5); w32(&b, 0);
    ptest_buf_write(&b, "SUB ", 4); w32(&b, S_SUB); w16(&b, 0x2222); w16(&b, 2); w32(&b, 5);
    /* entries: root: a.bmd, b.bti, sub, ., .. ; sub: a.bmd, .. */
    size_t e0 = b.n;
    w16(&b, 0); w16(&b, 1); w16(&b, 0x1100); w16(&b, S_A); w32(&b, 0); w32(&b, (uint32_t)an); w32(&b, 0);
    w16(&b, 1); w16(&b, 2); w16(&b, 0x1100); w16(&b, S_B); w32(&b, 0); w32(&b, 0); w32(&b, 0);
    w16(&b, 0xFFFF); w16(&b, 3); w16(&b, 0x0200); w16(&b, S_SUB); w32(&b, 1); w32(&b, 0x10); w32(&b, 0);
    w16(&b, 0xFFFF); w16(&b, 4); w16(&b, 0x0200); w16(&b, S_DOT); w32(&b, 0); w32(&b, 0x10); w32(&b, 0);
    w16(&b, 0xFFFF); w16(&b, 5); w16(&b, 0x0200); w16(&b, S_DOTDOT); w32(&b, 0xFFFFFFFFu); w32(&b, 0x10); w32(&b, 0);
    size_t e5 = b.n;
    w16(&b, 2); w16(&b, 6); w16(&b, 0x1100); w16(&b, S_A); w32(&b, 0); w32(&b, (uint32_t)bn); w32(&b, 0);
    w16(&b, 0xFFFF); w16(&b, 7); w16(&b, 0x0200); w16(&b, S_DOTDOT); w32(&b, 0); w32(&b, 0x10); w32(&b, 0);
    ptest_buf_write(&b, strs, sizeof strs);
    while (b.n % 32) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    size_t data = b.n;
    p32(&b, 12, (uint32_t)(data - 0x20));
    p32(&b, e0 + 8, 0);
    ptest_buf_write(&b, A, an);
    while (b.n % 32) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    p32(&b, e5 + 8, (uint32_t)(b.n - data));
    ptest_buf_write(&b, B, bn);
    while (b.n % 32) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    p32(&b, 4, (uint32_t)b.n);
    p32(&b, 16, (uint32_t)(b.n - data));
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0x31337ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RARC", 1);
    PMAGIC = "VGRARC1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *A = sample(5000, 1), *B = sample(333, 2);
    ptest_buf c, r;
    listing l;
    char err[256];
    ptest_buf x = make_rarc(A, 5000, B, 333);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("rarc", x.p, x.n, NULL, &c, &r, 150));
    CHECK(member_is(&l, &c, "arc/a.bmd", A, 5000));
    CHECK(member_is(&l, &c, "arc/sub/a.bmd", B, 333));
    CHECK(member_is(&l, &c, "arc/b.bti", A, 0));
    CHECK(rec_stats(&r).stored == 2 && r.n < 400);
    damaged_records(x.p, x.n, &c, &r, NULL);
    fuzz(x.p, x.n, NULL, 100);
    free_listing(&l); free(c.p); free(r.p);
    /* a loop: the sub-folder entry points back at the root node */
    size_t e2 = 0x60 + 2 * 20;
    p32(&x, e2 + 8, 0);
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "twice"));
    free_listing(&l);
    p32(&x, e2 + 8, 1);
    /* a file past the end */
    p32(&x, 0x60 + 12, 0x7FFFFFFF);
    CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    free(x.p);
    free(A); free(B);
    real_files(argc, argv);
    return PTEST_DONE();
}
