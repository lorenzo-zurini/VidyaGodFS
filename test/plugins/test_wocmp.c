/* test_wocmp.c - the WOCMP plugin, version 1: Wipeout's .cmp image sets (a count, sizes, one 13-bit Nelson LZSS stream).
 * A set made here (three TIM images) lists "0000.tim"…, decodes to the images and is made again bit for bit with
 * nothing of the stream in its record; a stream Nelson's encoder does not make (literals only) is kept, its images still
 * decoded; a stream cut short is kept, its missing bytes zeros; bytes after the end code are kept; not recognised: a
 * count of 0, an image of no bytes, sizes past 8 times the stream, a head past the file, a first token not a literal;
 * damaged sets and records never crash it.
 *
 *   vgfs_ptest_wocmp            the synthetic tests
 *   vgfs_ptest_wocmp FILE…      real .cmp files: listed, decoded and made again bit for bit
 */
#include "psimple.h"

#include "nelzss.h"

static const vg_plugin *P;

static void le32w(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* a PlayStation TIM of n bytes (n >= 64): 10 00 00 00, its type (8 + seed: a CLUT, 4 or 8 bits a pixel), a CLUT block of
 * 16 x 1 words (44 bytes), then an image block of the rest, its width x height words filling it but for spare bytes */
static unsigned char *image(size_t n, int seed, int spare)
{
    unsigned char *d = ps_bytes(n, 0);
    d[0] = 0x10; d[1] = d[2] = d[3] = 0; d[4] = (unsigned char)(8 + seed); d[5] = d[6] = d[7] = 0;
    le32w(d + 8, 44); d[16] = 16; d[17] = 0; d[18] = 1; d[19] = 0;
    const uint32_t b = (uint32_t)(n - 52), w = (b - 12 - (uint32_t)spare) / 2;
    le32w(d + 52, b); d[60] = (unsigned char)w; d[61] = (unsigned char)(w >> 8); d[62] = 1; d[63] = 0;
    for (size_t i = 64; i < n; i += 37) d[i] = (unsigned char)(seed * 31 + i);
    return d;
}

/* literal_only: every byte a literal (a valid stream Nelson's encoder does not make of these bytes) */
static void make_cmp(ptest_buf *b, const unsigned char *const *img, const size_t *sz, int n, int literal_only, size_t cut, size_t extra)
{
    memset(b, 0, sizeof *b);
    size_t sum = 0;
    for (int i = 0; i < n; ++i) sum += sz[i];
    unsigned char *all = malloc(sum + 1);
    size_t at = 0;
    for (int i = 0; i < n; ++i) { memcpy(all + at, img[i], sz[i]); at += sz[i]; }
    size_t cap = sum + sum / 7 + 64, zn;
    unsigned char *z = calloc(cap, 1);
    if (!literal_only) { nelz *e = nelz_new(13); zn = nelz_encode(e, all, sum, z, cap); nelz_free(e); }
    else {
        size_t bit = 0;
        for (size_t i = 0; i < sum; ++i) {
            const unsigned v = 0x100u | all[i];
            for (int k = 8; k >= 0; --k, ++bit) if ((v >> k) & 1) z[bit >> 3] |= (unsigned char)(0x80 >> (bit & 7));
        }
        bit += 14;   /* the end code: a 0 bit and 13 zero bits */
        zn = (bit + 7) >> 3;
    }
    b_u32(b, (uint32_t)n);
    for (int i = 0; i < n; ++i) b_u32(b, (uint32_t)sz[i]);
    b_put(b, z, zn - cut);
    for (size_t i = 0; i < extra; ++i) b_u8(b, 0x5A);
    free(z); free(all);
}

static void case_cmp(void)
{
    unsigned char *im[3] = { image(576, 0, 0), image(2080, 1, 2), image(16928, 2, 0) };
    const size_t sz[3] = { 576, 2080, 16928 };
    ptest_buf b, c, r;
    listing l;
    char err[256] = "";
    make_cmp(&b, (const unsigned char *const *)im, sz, 3, 0, 0, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 3);
    CHECK(ps_round_trip(P, "wocmp", b.p, b.n, &c, &r, 200));
    CHECK(ps_member_is(&l, "0000.tim", c.p, im[0], 576));
    CHECK(ps_member_is(&l, "0001.tim", c.p, im[1], 2080));
    CHECK(ps_member_is(&l, "0002.tim", c.p, im[2], 16928));
    CHECK(r.n < 120);   /* the head, the table and the trailer: nothing of the stream */
    fprintf(stderr, "  wocmp: %zu bytes, record %zu\n", b.n, r.n);
    ps_hostile_record(P, &c, &r, b.n, r.n, 300);
    ps_free_listing(&l);
    free(c.p); free(r.p);
    /* not recognised: a count of 0, an image of no bytes, sizes past 8 times the stream, a count whose sizes pass the end */
    b.p[0] = 0;
    CHECK(ps_recognise(P, b.p, b.n) == 0 && ps_list(P, b.p, b.n, &l, err) == VG_ERR);
    ps_free_listing(&l);
    b.p[0] = 3;
    b.p[4] = 0; b.p[5] = 0;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    p32(b.p + 4, 576);
    p32(b.p + 12, (uint32_t)(8 * (b.n - 16)));
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    p32(b.p + 12, 16928);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    {   /* (arc-classic-b) a first image that is no TIM: not recognised; list is unchanged */
        ptest_buf y = { 0 };
        unsigned char *bad = ps_bytes(576, 0);
        bad[0] = 0x10; bad[1] = bad[2] = bad[3] = 0; bad[4] = 5;   /* (TIM's magic, but a type no TIM has) */
        const size_t one = 576;
        make_cmp(&y, (const unsigned char *const *)&bad, &one, 1, 0, 0, 0);
        CHECK(ps_recognise(P, y.p, y.n) == 0);
        CHECK(ps_list(P, y.p, y.n, &l, err) == VG_OK);
        ps_free_listing(&l);
        free(y.p); free(bad);
    }
    {   /* (arc-recognise) a first image whose TIM blocks do not end at its size, or claim more words than they hold: not
         * recognised (Breath of Fire IV entries, Resident Evil 3 .SLD files, WinHelp's |PhrIndex began as a TIM); list
         * is unchanged */
        const size_t one = 576;
        unsigned char *t = image(576, 1, 0);
        for (int k = 0; k < 4; ++k) {
            ptest_buf y = { 0 };
            if (k == 0) le32w(t + 52, 576 - 52 - 2);   /* (the image block ends 2 bytes early) */
            if (k == 1) { le32w(t + 52, 576 - 52); t[60] += 1; }   /* (one word more than the block holds) */
            if (k == 2) { t[60] -= 1; le32w(t + 8, 46); }      /* (the CLUT block 2 bytes longer: the image block past the end) */
            if (k == 3) le32w(t + 8, 44);                      /* (restored: a TIM again) */
            make_cmp(&y, (const unsigned char *const *)&t, &one, 1, 0, 0, 0);
            CHECK(ps_recognise(P, y.p, y.n) == (k == 3));
            CHECK(ps_list(P, y.p, y.n, &l, err) == VG_OK);
            ps_free_listing(&l);
            free(y.p);
        }
        free(t);
        /* a whole TIM of flags 10 (16 bits a pixel with a CLUT: no TIM has it) */
        {
            const size_t one2 = 576;
            unsigned char *u = image(576, 2, 0);
            ptest_buf y2 = { 0 };
            make_cmp(&y2, (const unsigned char *const *)&u, &one2, 1, 0, 0, 0);
            CHECK(ps_recognise(P, y2.p, y2.n) == 0);
            free(y2.p);
            u[4] = 9;
            make_cmp(&y2, (const unsigned char *const *)&u, &one2, 1, 0, 0, 0);
            CHECK(ps_recognise(P, y2.p, y2.n) == 1);
            free(y2.p);
            free(u);
        }
        /* a whole TIM with 2 bytes after it in its image: the blocks end before the image's size */
        const size_t two = 578;
        t = image(578, 1, 0);
        le32w(t + 52, 524); t[60] = 0; t[61] = 1;   /* (256 x 1 words: the block 524 bytes, ending at 576) */
        ptest_buf y = { 0 };
        make_cmp(&y, (const unsigned char *const *)&t, &two, 1, 0, 0, 0);
        CHECK(ps_recognise(P, y.p, y.n) == 0);
        free(y.p);
        le32w(t + 52, 526);                          /* (the block to the image's end: a TIM again) */
        make_cmp(&y, (const unsigned char *const *)&t, &two, 1, 0, 0, 0);
        CHECK(ps_recognise(P, y.p, y.n) == 1);
        free(y.p);
        free(t);
    }
    b.p[16] &= 0x7f;   /* (the stream's first token a match) */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[16] |= 0x80;
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    p32(b.p, 0x10000);
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    p32(b.p, 3);
    ps_hostile_container(P, b.p, b.n, 64, 200);
    free(b.p);
    /* literals only: kept, still decoded */
    make_cmp(&b, (const unsigned char *const *)im, sz, 2, 1, 0, 0);
    CHECK(ps_round_trip(P, "wocmp-literals", b.p, b.n, &c, &r, 50));
    CHECK(c.n == 576 + 2080 && memcmp(c.p, im[0], 576) == 0 && memcmp(c.p + 576, im[1], 2080) == 0 && r.n > b.n);
    free(c.p); free(r.p); free(b.p);
    /* cut short: kept, the missing bytes zeros */
    make_cmp(&b, (const unsigned char *const *)im, sz, 3, 0, 40, 0);
    CHECK(ps_round_trip(P, "wocmp-cut", b.p, b.n, &c, &r, 50));
    CHECK(c.n == 576 + 2080 + 16928 && memcmp(c.p, im[0], 576) == 0 && c.p[c.n - 1] == 0);
    free(c.p); free(r.p); free(b.p);
    /* bytes after the end code: kept, the stream still made again */
    make_cmp(&b, (const unsigned char *const *)im, sz, 3, 0, 0, 7);
    CHECK(ps_round_trip(P, "wocmp-extra", b.p, b.n, &c, &r, 50));
    CHECK(r.n < 130);
    free(c.p); free(r.p); free(b.p);
    for (int i = 0; i < 3; ++i) free(im[i]);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1 && ps_list(P, a, n, &l, err) == VG_OK);
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 20));
    printf("REAL %s | %zu bytes | %zu images, %zu bytes | record %zu\n", path, n, l.n, c.n, r.n);
    ps_free_listing(&l);
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WOCMP", 1);
    CHECK(P != NULL && P->decode != NULL && P->nsides == 0);
    if (!P) return PTEST_DONE();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real(argv[i]); return PTEST_DONE(); }
    case_cmp();
    return PTEST_DONE();
}
