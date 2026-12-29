/* test_ufospk.c - the UFOSPK plugin (X-COM's run-length coded 320 x 200 pictures: UFO's .SPK, UFOGRAPH's .PCK without
 * a .TAB): pictures coded here (skips of the background, runs of pixels holding 0 bytes too, a picture split in odd
 * places, codes of 0 pixels) decode to their 64000 bytes and are made again bit for bit (whole, in pieces, at random
 * places), the record a few bytes per code, a content with a pixel where the record skips refused; files that are not such pictures (fewer or more pixels, no end code, a byte
 * after it, an unknown code, only skips, a sprite pack's bytes) are not recognised; damaged files and records never crash.
 *
 * Version 2 (arc-smallclosed): a picture coded in its maximal runs (as X-COM's packer codes it) is made again from its
 * pixels alone, the record 16 bytes and record_kept 0; known answers written here by hand (a tiny picture's exact bytes);
 * every other split (pieces of 37 pairs, a code of 0 pixels, a skip of a run that version 1 keeps) is refused; a record
 * of version 1 is not read; hostile records and containers never crash.
 *
 * Extra arguments are real pictures to round-trip too (read only), through both versions.
 */
#include "psimple.h"

static const vg_plugin *P;

static size_t ncodes;
static void code(ptest_buf *b, unsigned c, unsigned n) { b_u16(b, c); b_u16(b, n); ++ncodes; }

/* the picture pic coded in pieces of at most `piece` pixel pairs: zero pairs as skips, others as pixels */
static unsigned char *make_spk(const unsigned char *pic, unsigned piece, int zero_code, size_t *n)
{
    ptest_buf b = { 0 };
    unsigned px = 0;
    if (zero_code) code(&b, 0xFFFF, 0);
    while (px < 64000) {
        const int zero = !pic[px] && !pic[px + 1];
        unsigned k = 0;
        while (px + 2 * k < 64000 && k < piece && (!pic[px + 2 * k] && !pic[px + 2 * k + 1]) == zero) ++k;
        code(&b, zero ? 0xFFFF : 0xFFFE, k);
        if (!zero) b_put(&b, pic + px, 2 * k);
        px += 2 * k;
    }
    b_u16(&b, 0xFFFD);
    *n = b.n;
    return b.p;
}

static unsigned char *picture(void)
{
    unsigned char *p = calloc(1, 64000);
    for (unsigned y = 20; y < 180; ++y)
        for (unsigned x = 10; x < 310; ++x) if ((x / 7 + y / 5) % 3) p[y * 320 + x] = (unsigned char)((x * y) % 7);   /* (zeros inside) */
    return p;
}

static void case_pictures(void)
{
    unsigned char *pic = picture();
    static const unsigned PIECES[3] = { 0xFFFF, 37, 1 };
    for (int k = 0; k < 3; ++k) {
        size_t n;
        ncodes = 0;
        unsigned char *a = make_spk(pic, PIECES[k], k == 1, &n);
        CHECK(ps_recognise(P, a, n) == 1);
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.n == 1);
        ptest_buf c, r;
        CHECK(ps_round_trip(P, "picture", a, n, &c, &r, 100));
        CHECK(ps_member_is(&L, "image", c.p, pic, 64000));
        fprintf(stderr, "  pieces of %u: %zu bytes, %zu codes, record %zu\n", PIECES[k], n, ncodes, r.n);
        CHECK(r.n <= 24 + 4 * ncodes && r.n < n / 2);
        if (k == 1) { ps_hostile_record(P, &c, &r, n, r.n, 300); ps_hostile_container(P, a, n, n, 300); }
        /* a content with a pixel where the record skips: refused (the skipped pixels are the background, 0) */
        if (k == 0) {
            unsigned char *y = malloc(c.n);
            memcpy(y, c.p, c.n);
            y[5] = 9;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, y, c.n), rr = ptest_reader(&rm, r.p, r.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(e == NULL);
            if (e) P->encoder_close(e);
            free(y);
        }
        /* a record naming a skip where the content has pixels: refused */
        if (k == 0) {
            unsigned char *x = malloc(r.n);
            memcpy(x, r.p, r.n);
            for (size_t i = 0; i + 24 < r.n; ++i) if (x[i] == 1) { x[i] = 0; break; }
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, x, r.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(e == NULL);
            if (e) P->encoder_close(e);
            free(x);
        }
        ps_free_listing(&L);
        free(c.p); free(r.p); free(a);
    }
    /* not pictures */
    size_t n;
    unsigned char *a = make_spk(pic, 0xFFFF, 0, &n), *x = malloc(n + 4);
    memcpy(x, a, n); x[n] = 0; CHECK(ps_recognise(P, x, n + 1) == 0);             /* a byte after the end */
    CHECK(ps_recognise(P, a, n - 2) == 0);                                          /* no end code */
    memcpy(x, a, n); x[1] = 0xFC; CHECK(ps_recognise(P, x, n) == 0);                /* an unknown code */
    memcpy(x, a, n); x[2] = (unsigned char)(x[2] + 1); CHECK(ps_recognise(P, x, n) == 0);   /* more pixels */
    memcpy(x, a, n); x[2] = (unsigned char)(x[2] - 1); CHECK(ps_recognise(P, x, n) == 0);   /* fewer pixels */
    ptest_buf s = { 0 };
    for (int i = 0; i < 4; ++i) code(&s, 0xFFFF, 8000);
    b_u16(&s, 0xFFFD);
    CHECK(ps_recognise(P, s.p, s.n) == 0);                                          /* nothing but skips */
    const unsigned char pack[] = { 0x05, 0xFE, 0x03, 0xEA, 0xE3, 0xFF, 0x00, 0x10, 0xFF };
    CHECK(ps_recognise(P, pack, sizeof pack) == 0);                                 /* a sprite pack */
    free(s.p); free(x); free(a); free(pic);
}

static const vg_plugin *P2;

/* the picture of version 2's known answer: background but for 3 pixel pairs, 2 of them together, across a row's end */
static unsigned char *small_picture(void)
{
    unsigned char *p = calloc(1, 64000);
    p[318] = 7; p[319] = 0;   /* pair 159 (the first row's last) */
    p[320] = 0; p[321] = 5;   /* pair 160 (the next row's first): one run of 2 pairs with pair 159 */
    p[63998] = 1;             /* the last pair */
    return p;
}

static void case_version2(void)
{
    char err[256] = "";
    /* the known answer: skip 159, pixels 2 (07 00 00 05), skip 31838, pixels 1 (01 00), end */
    unsigned char *pic = small_picture();
    static const unsigned char want[] = { 0xFF, 0xFF, 159, 0, 0xFE, 0xFF, 2, 0, 7, 0, 0, 5, 0xFF, 0xFF, 0x5E, 0x7C, 0xFE, 0xFF, 1, 0, 1, 0, 0xFD, 0xFF };
    CHECK(31838 == 0x7C5E);
    ptest_buf c, r;
    CHECK(ps_round_trip(P2, "known answer", want, sizeof want, &c, &r, 20));
    CHECK(c.n == 64000 && memcmp(c.p, pic, 64000) == 0);
    CHECK(r.n == 16 && memcmp(r.p, "VGUFOSP2", 8) == 0);
    {   /* the file comes from the pixels alone: the encoder's bytes are the known answer */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, pic, 64000), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == sizeof want);
        void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
        unsigned char got[sizeof want];
        CHECK(e && P2->encode(e, 0, got, sizeof got, err, sizeof err) == VG_OK && memcmp(got, want, sizeof want) == 0);
        if (e) P2->encoder_close(e);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, r.p, r.n);
        CHECK(P2->record_kept && P2->record_kept(&kr) == 0);
    }
    /* a record of another layout: version 1's, or damaged */
    {
        ptest_buf c1, r1;
        CHECK(ps_decode(P, want, sizeof want, &c1, &r1, err) == VG_OK);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c1.p, c1.n), rr = ptest_reader(&rm, r1.p, r1.n);
        void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL);
        if (e) P2->encoder_close(e);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, r1.p, r1.n);
        CHECK(P2->record_kept(&kr) == UINT64_MAX);
        unsigned char x[16];
        memcpy(x, r.p, 16); x[8] ^= 1;   /* another content size */
        vg_reader xr = ptest_reader(&rm, x, 16);
        e = P2->encoder_open(&cr, &xr, err, sizeof err);
        CHECK(e == NULL);
        if (e) P2->encoder_close(e);
        free(c1.p); free(r1.p);
    }
    /* any other split of a picture is refused (version 1 keeps it) */
    {
        size_t n;
        unsigned char *a = make_spk(pic, 1, 0, &n);   /* pixel runs of 1 pair */
        CHECK(ps_recognise(P2, a, n) == 1);
        ptest_buf c2, r2;
        CHECK(ps_decode(P2, a, n, &c2, &r2, err) == VG_ERR);
        CHECK(ps_decode(P, a, n, &c2, &r2, err) == VG_OK);
        free(c2.p); free(r2.p); free(a);
        unsigned char x[sizeof want + 4];
        memcpy(x, "\xFF\xFF\x00\x00", 4); memcpy(x + 4, want, sizeof want);   /* a code of 0 pixels first */
        CHECK(ps_decode(P2, x, sizeof x, &c2, &r2, err) == VG_ERR);
        CHECK(ps_decode(P, x, sizeof x, &c2, &r2, err) == VG_OK);
        free(c2.p); free(r2.p);
    }
    /* a split of the very same size as the maximal runs (two background pairs coded as pixels, one skip cut in four):
       refused by its bytes, not its size */
    {
        unsigned char *q = calloc(1, 64000);
        const unsigned char six[12] = { 3, 3, 0, 0, 4, 4, 3, 3, 0, 0, 4, 4 };
        memcpy(q, six, 12);
        ptest_buf b = { 0 }, m = { 0 };
        code(&b, 0xFFFE, 6); b_put(&b, six, 12);
        const unsigned rest = 32000 - 6;
        code(&b, 0xFFFF, 1); code(&b, 0xFFFF, 1); code(&b, 0xFFFF, 1); code(&b, 0xFFFF, rest - 3);
        q[63999] = 0;
        b_u16(&b, 0xFFFD);
        /* the maximal runs of q: px 1, skip 1, px 2, skip 1, px 1, skip rest */
        code(&m, 0xFFFE, 1); b_put(&m, six, 2); code(&m, 0xFFFF, 1); code(&m, 0xFFFE, 2); b_put(&m, six + 4, 4);
        code(&m, 0xFFFF, 1); code(&m, 0xFFFE, 1); b_put(&m, six + 10, 2); code(&m, 0xFFFF, rest);
        b_u16(&m, 0xFFFD);
        CHECK(b.n == m.n);
        ptest_buf c3, r3;
        CHECK(ps_decode(P2, b.p, b.n, &c3, &r3, err) == VG_ERR);
        free(c3.p); free(r3.p);
        CHECK(ps_round_trip(P2, "maximal runs of the same picture", m.p, m.n, &c3, &r3, 10));
        free(c3.p); free(r3.p); free(b.p); free(m.p); free(q);
    }
    free(c.p); free(r.p); free(pic);
    /* the big picture: maximal runs round-trip, pieces of 37 refused */
    unsigned char *big = picture();
    size_t n;
    unsigned char *a = make_spk(big, 0xFFFF, 0, &n);
    CHECK(ps_round_trip(P2, "picture, maximal runs", a, n, &c, &r, 100));
    CHECK(r.n == 16 && c.n == 64000 && memcmp(c.p, big, 64000) == 0);
    ps_hostile_record(P2, &c, &r, n, r.n, 300);
    ps_hostile_container(P2, a, n, n, 300);
    free(c.p); free(r.p); free(a);
    a = make_spk(big, 37, 0, &n);
    CHECK(ps_decode(P2, a, n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p); free(a); free(big);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 50));
    fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", path, n, c.n, r.n);
    free(c.p); free(r.p);
    CHECK(ps_round_trip(P2, path, a, n, &c, &r, 50));
    CHECK(r.n == 16);
    fprintf(stderr, "  %s (version 2): record %zu\n", path, r.n);
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    P = vg_plugin_find("UFOSPK", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    P2 = vg_plugin_find("UFOSPK", 2);
    CHECK(P2 != NULL);
    if (!P2) return PTEST_DONE();
    fprintf(stderr, "X-COM pictures\n");
    case_pictures();
    fprintf(stderr, "version 2: maximal runs\n");
    case_version2();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
