/* test_wbfs.c - the WBFS plugin, version 1: WBFS files made here as libwbfs lays one disc out (the head, the disc info
 * with its WLBA table, blocks in an order of their own, a scrubbed block absent) round-trip bit for bit, their content
 * the disc up to its last block with zeros where a block is absent; a byte in the head's unused area is kept. 32 KiB
 * WBFS sectors keep the files small. Damaged files (a sector named twice, a sector past the file, no disc slot) are
 * refused; random damage to files and records never crashes.
 *
 * Extra arguments are real .wbfs files to round-trip (read whole: small ones only). */
#include "psimple.h"

static const vg_plugin *P;

#define BS (1u << 15)
#define NBLOCKS (143432u * 2u)

/* disc blocks 0..7: present ones in file sectors given by place[] (0: absent) */
static ptest_buf make_wbfs(const unsigned char *disc, int nblocks, const unsigned *place, int stray)
{
    unsigned maxs = 0;
    for (int j = 0; j < nblocks; ++j) if (place[j] > maxs) maxs = place[j];
    ptest_buf b = { 0 };
    b_zeros(&b, (size_t)(maxs + 1) * BS);
    memcpy(b.p, "WBFS", 4);
    b.p[4] = 0; b.p[5] = 0x10; b.p[6] = 0; b.p[7] = 0;   /* sector count */
    b.p[8] = 9; b.p[9] = 15; b.p[10] = 1; b.p[12] = 1;
    memcpy(b.p + 512, disc, 0x100);
    for (int j = 0; j < nblocks; ++j) {
        b.p[512 + 0x100 + 2 * j] = (unsigned char)(place[j] >> 8);
        b.p[512 + 0x100 + 2 * j + 1] = (unsigned char)place[j];
        if (place[j]) memcpy(b.p + (size_t)place[j] * BS, disc + (size_t)j * BS, BS);
    }
    if (stray) b.p[300] = 0x7E;
    return b;
}

static void case_disc(void)
{
    const int nb = 8;
    /* the WLBA table needs NBLOCKS * 2 bytes of info: 573 KiB, so sector 18 is the first free one */
    const unsigned place[8] = { 30, 25, 0, 19, 0, 18, 22, 27 };
    unsigned char *disc = calloc((size_t)nb, BS);
    for (size_t i = 0; i < (size_t)nb * BS; ++i) disc[i] = (unsigned char)(i * 13 + i / 977);
    memcpy(disc + 0x18, "\x5d\x1c\x9e\xa3", 4);
    memset(disc + 2 * BS, 0, BS);
    memset(disc + 4 * BS, 0, BS);
    ptest_buf b = make_wbfs(disc, nb, place, 1);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK);
    ptest_buf c, r;
    if (ps_round_trip(P, "one disc", b.p, b.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "disc.iso", c.p, disc, (size_t)nb * BS));
        CHECK(r.n < 3000);
        fprintf(stderr, "  one disc: %zu bytes, content %zu, record %zu\n", b.n, c.n, r.n);
        ps_hostile_record(P, &c, &r, b.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, b.p, b.n, 512 + 0x100 + 32, 300);
    /* damage */
    ptest_buf x = { 0 };
    b_put(&x, b.p, b.n);
    x.p[512 + 0x100 + 2 * 1 + 1] = 30;              /* block 1 in block 0's sector */
    CHECK(ps_list(P, x.p, x.n, &l, err) == VG_ERR);
    ps_free_listing(&l);
    memcpy(x.p, b.p, b.n);
    x.p[512 + 0x100 + 2 * 1] = 0x10;                 /* a sector past the file */
    CHECK(ps_list(P, x.p, x.n, &l, err) == VG_ERR);
    ps_free_listing(&l);
    memcpy(x.p, b.p, b.n);
    x.p[512 + 0x100 + 2 * 1 + 1] = 2;                /* a sector inside the disc info */
    CHECK(ps_list(P, x.p, x.n, &l, err) == VG_ERR);
    ps_free_listing(&l);
    memcpy(x.p, b.p, b.n);
    x.p[12] = 0;                                     /* no disc in slot 0 */
    CHECK(ps_recognise(P, x.p, x.n) == 0);
    free(x.p); free(b.p); free(disc);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WBFS", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    (void)NBLOCKS;
    case_disc();
    for (int i = 1; i < argc; ++i) {
        size_t n = 0;
        unsigned char *a = ptest_slurp(argv[i], &n);
        ptest_buf c, r;
        if (a && ps_round_trip(P, argv[i], a, n, &c, &r, 20)) { fprintf(stderr, "  %s: content %zu, record %zu\n", argv[i], c.n, r.n); free(c.p); free(r.p); }
        free(a);
    }
    return PTEST_DONE();
}
