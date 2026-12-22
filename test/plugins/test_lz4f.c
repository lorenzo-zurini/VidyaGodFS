/* test_lz4f.c - the LZ4F plugin: frames made here by the system's liblz4 (LZ4F_compressFrame: linked and independent
 * 64 KiB blocks, block and content checksums, a content size, the fast and the HC compressors, incompressible bytes as
 * stored blocks), a skippable frame before one, two frames back to back, bytes after the last, an empty frame, and a
 * damaged block (kept raw): the member is the decoded bytes, every file is made again bit for bit and its record holds no
 * literal; a frame cut short is refused; damaged files and records never crash.
 *
 * Extra arguments are real .lz4 files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

#include <lz4frame.h>
#include <lz4hc.h>
#include "lz4x.h"

extern const vg_plugin vg_plugin_lz4f;
static const vg_plugin *P = &vg_plugin_lz4f;

static void frame(ptest_buf *b, const unsigned char *d, size_t n, int linked, int bsum, int csum, int csize, int level)
{
    LZ4F_preferences_t p;
    memset(&p, 0, sizeof p);
    p.frameInfo.blockSizeID = LZ4F_max64KB;
    p.frameInfo.blockMode = linked ? LZ4F_blockLinked : LZ4F_blockIndependent;
    p.frameInfo.blockChecksumFlag = bsum ? LZ4F_blockChecksumEnabled : LZ4F_noBlockChecksum;
    p.frameInfo.contentChecksumFlag = csum ? LZ4F_contentChecksumEnabled : LZ4F_noContentChecksum;
    p.frameInfo.contentSize = csize ? n : 0;
    p.compressionLevel = level;
    size_t cap = LZ4F_compressFrameBound(n, &p);
    unsigned char *z = malloc(cap);
    size_t zn = LZ4F_compressFrame(z, cap, d, n, &p);
    CHECK(!LZ4F_isError(zn));
    if (!LZ4F_isError(zn)) b_put(b, z, zn);
    free(z);
}

static void one(const char *label, ptest_buf *f, const unsigned char *want, size_t wn, size_t max_record)
{
    ptest_buf c, r;
    CHECK(ps_recognise(P, f->p, f->n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, f->p, f->n, &l, err) == VG_OK);
    CHECK(l.n == 1);
    if (ps_round_trip(P, label, f->p, f->n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "data", c.p, want, wn));
        if (max_record) CHECK(r.n <= max_record);
        fprintf(stderr, "  %s: %zu bytes, decoded %zu, record %zu\n", label, f->n, wn, r.n);
        ps_hostile_record(P, &c, &r, f->n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, f->p, f->n, f->n < 64 ? f->n : 64, 200);
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 20)) {
        fprintf(stderr, "  %s: %zu bytes, decoded %zu, record %zu\n", path, n, c.n, r.n);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    const size_t N = 300000;
    unsigned char *t = ps_bytes(N, 0), *rnd = ps_bytes(100000, 1);
    /* words of random letters, now and then repeated: literals dominate, so a record without them is clearly smaller */
    for (size_t i = 0; i < N; ++i) t[i] = (i % 7 == 6) ? ' ' : (i > 5000 && ps_rnd() % 4 == 0) ? t[i - 3000] : (unsigned char)('a' + ps_rnd() % 26);
    /* text in a few configurations: the record is the ops, far below the literal bytes */
    struct { const char *label; int linked, bsum, csum, csize, level; } K[] = {
        { "linked, content checksum (lz4's default)", 1, 0, 1, 0, 0 },
        { "independent, block checksums, content size", 0, 1, 1, 1, 0 },
        { "linked, HC level 9", 1, 0, 0, 0, 9 },
        { "independent, HC level 12", 0, 0, 1, 0, LZ4HC_CLEVEL_MAX },
    };
    for (size_t k = 0; k < sizeof K / sizeof *K; ++k) {
        ptest_buf f = { 0 };
        frame(&f, t, N, K[k].linked, K[k].bsum, K[k].csum, K[k].csize, K[k].level);
        one(K[k].label, &f, t, N, f.n * 3 / 4);
        free(f.p);
    }
    /* incompressible: stored blocks (their bytes the content's, nothing in the record but layout) */
    {
        ptest_buf f = { 0 };
        frame(&f, rnd, 100000, 1, 0, 1, 0, 0);
        one("random (stored blocks)", &f, rnd, 100000, 400);
        free(f.p);
    }
    /* linked, written by hand: a stored block, then a block whose match reaches into it (the window after a stored
     * block) */
    {
        ptest_buf f = { 0 };
        b_u32(&f, 0x184D2204u);
        const unsigned char hd[2] = { 0x40, 0x40 };   /* version 1, linked, no checksums; 64 KiB blocks */
        b_put(&f, hd, 2);
        b_u8(&f, (lz4x_xxh32(hd, 2, 0) >> 8) & 0xFF);
        b_u32(&f, 0x80000000u | 16); b_put(&f, "ABCDEFGHIJKLMNOP", 16);
        const unsigned char blk[9] = { 0x0C, 0x10, 0x00, 0x50, 'Q', 'R', 'S', 'T', 'U' };   /* 16 bytes 16 back, then 5 literals */
        b_u32(&f, 9); b_put(&f, blk, 9);
        b_u32(&f, 0);
        one("linked: a stored block, then one matching into it", &f, (const unsigned char *)"ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOPQRSTU", 37, 0);
        free(f.p);
    }
    /* a skippable frame, two frames, bytes after */
    {
        ptest_buf f = { 0 };
        b_u32(&f, 0x184D2A53u); b_u32(&f, 5); b_put(&f, "skip!", 5);
        frame(&f, t, 1000, 1, 0, 1, 0, 0);
        frame(&f, t + 1000, 2000, 0, 0, 0, 1, 0);
        b_put(&f, "\0\0garbage", 9);
        one("skippable, two frames, trailing bytes", &f, t, 3000, 0);
        free(f.p);
    }
    /* an empty frame */
    {
        ptest_buf f = { 0 };
        frame(&f, t, 0, 1, 0, 1, 0, 0);
        one("empty", &f, t, 0, 0);
        free(f.p);
    }
    /* a damaged block (an offset of 0): kept raw, its bytes not in the content, the file still made again */
    {
        ptest_buf f = { 0 };
        unsigned char *rep = ps_bytes(1000, 0);
        frame(&f, rep, 1000, 0, 0, 0, 0, 0);
        free(rep);
        /* the first block's first sequence: token, literals, then its offset: zero it */
        const size_t b0 = 7 + 4;   /* header (no size, no ID), the block's size */
        const unsigned tok = f.p[b0];
        size_t ll = tok >> 4, i = b0 + 1;
        if (ll == 15) { while (f.p[i] == 255) { ll += 255; ++i; } ll += f.p[i++]; }
        f.p[i + ll] = 0; f.p[i + ll + 1] = 0;
        ptest_buf c, r;
        CHECK(ps_round_trip(P, "a damaged block", f.p, f.n, &c, &r, 20));
        CHECK(c.n == 0);
        free(c.p); free(r.p); free(f.p);
    }
    /* cut short: refused; not LZ4: not recognised */
    {
        ptest_buf f = { 0 }, c, r;
        char err[256] = "";
        frame(&f, t, 5000, 1, 0, 1, 0, 0);
        CHECK(ps_decode(P, f.p, f.n - 3, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        f.p[1] ^= 0x40;
        CHECK(ps_recognise(P, f.p, f.n) == 0);
        f.p[1] ^= 0x40;
        f.p[6] ^= 1;   /* the header check byte */
        CHECK(ps_decode(P, f.p, f.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p); free(f.p);
    }
    for (int i = 1; i < argc; ++i) real(argv[i]);
    free(t); free(rnd);
    return PTEST_DONE();
}
