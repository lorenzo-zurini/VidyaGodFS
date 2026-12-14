/* test_easchl.c - the EASCHL plugin, version 1 (listed only): EA's banks of SCHl audio streams (Need for Speed's speech
 * .big). A bank made here (streams of SCHl, SCCl, SCDl…, SCEl blocks on 256-byte boundaries, gaps of zeros and of
 * leftover bytes, zeros after the last) lists every stream at its bytes, named by its offset; not recognised: a lone
 * stream (an audio file), a first block that is not SCHl, a first stream whose blocks break, a second stream too far
 * after the first; listing refuses a later stream whose blocks break before its SCEl; damaged banks never crash it.
 *
 *   vgfs_ptest_easchl            the synthetic tests
 *   vgfs_ptest_easchl FILE…      real banks: listed, every member inside
 */
#include "plist.h"

static const vg_plugin *P;

static void block(ptest_buf *b, const char *tag, const unsigned char *d, size_t n)
{
    b_put(b, tag, 4); b_u32(b, (uint32_t)(8 + n)); b_put(b, d, n);
}

/* one stream of `blocks` data blocks; its offset and length */
static void stream(ptest_buf *b, const unsigned char *pcm, int blocks, size_t *at, size_t *len)
{
    *at = b->n;
    static const unsigned char pt[] = { 'P', 'T', 0, 0, 6, 1, 0x65, 0xfd, 0x80, 1, 2, 0x85, 3, 7, 0x36, 0xf4, 0xff, 0 };
    block(b, "SCHl", pt, sizeof pt);
    unsigned char cnt[4] = { (unsigned char)blocks, 0, 0, 0 };
    block(b, "SCCl", cnt, 4);
    for (int i = 0; i < blocks; ++i) block(b, "SCDl", pcm + 100 * i, 100 + 4 * (size_t)i);
    block(b, "SCEl", NULL, 0);
    *len = b->n - *at;
}

static void pad(ptest_buf *b, int junk)
{
    size_t k = 0;
    while (b->n % 256) b_u8(b, junk ? (unsigned)(k++ & 3) : 0);
}

static void case_bank(void)
{
    unsigned char *pcm = ps_bytes(4000, 1);
    ptest_buf b = { 0 };
    size_t at[3], len[3];
    stream(&b, pcm, 3, &at[0], &len[0]);
    pad(&b, 0);
    stream(&b, pcm + 7, 5, &at[1], &len[1]);
    pad(&b, 1);
    b_zeros(&b, 512);   /* (a longer gap than the boundary: a stream is found wherever its SCHl is) */
    stream(&b, pcm + 9, 1, &at[2], &len[2]);
    b_zeros(&b, 300);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 3);
    char nm[32];
    for (int i = 0; i < 3; ++i) {
        snprintf(nm, sizeof nm, "%08zx.asf", at[i]);
        CHECK(ps_member_is(&l, nm, b.p, b.p + at[i], len[i]));
    }
    CHECK(ps_find(&l, "00000000.asf") != NULL);
    for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].where == VG_IN_CONTAINER);
    ps_free_listing(&l);
    /* a later stream's block of size 4 (under 8): listing refuses it, recognise (two streams' starts) still takes it */
    {
        const size_t blk = at[1] + 8 + 18 + 8 + 4;   /* its first SCDl */
        unsigned char keep = b.p[blk + 4];
        b.p[blk + 4] = 4;
        CHECK(ps_recognise(P, b.p, b.n) == 1 && ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "breaks"));
        ps_free_listing(&l);
        b.p[blk + 4] = keep;
    }
    /* a block of another family inside the first stream: not recognised */
    b.p[8 + 18] = 'X';
    CHECK(ps_recognise(P, b.p, b.n) == 0 && ps_list(P, b.p, b.n, &l, err) == VG_ERR);
    ps_free_listing(&l);
    b.p[8 + 18] = 'S';
    /* a first block that is not SCHl */
    b.p[2] = 'D';
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[2] = 'H';
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    /* a lone stream: an audio file, no bank */
    CHECK(ps_recognise(P, b.p, len[0]) == 0);
    CHECK(ps_list(P, b.p, len[0], &l, err) == VG_ERR && strstr(err, "lone"));
    ps_free_listing(&l);
    /* a second stream more than 64 KiB after the first */
    {
        ptest_buf f = { 0 };
        size_t a0, l0, a1, l1;
        stream(&f, pcm, 2, &a0, &l0);
        b_zeros(&f, 70000);
        stream(&f, pcm, 2, &a1, &l1);
        CHECK(ps_recognise(P, f.p, f.n) == 0);
        CHECK(ps_list(P, f.p, f.n, &l, err) == VG_OK && l.n == 2);   /* (listing finds it all the same) */
        ps_free_listing(&l);
        free(f.p);
    }
    ps_hostile_container(P, b.p, b.n, 600, 3000);
    free(b.p);
    free(pcm);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("EASCHL", 1);
    CHECK(P != NULL && P->decode == NULL && P->nsides == 0);
    if (!P) return PTEST_DONE();
    case_bank();
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
