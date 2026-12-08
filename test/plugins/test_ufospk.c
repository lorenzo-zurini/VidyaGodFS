/* test_ufospk.c - the UFOSPK plugin (X-COM's run-length coded 320 x 200 pictures: UFO's .SPK, UFOGRAPH's .PCK without
 * a .TAB): pictures coded here (skips of the background, runs of pixels holding 0 bytes too, a picture split in odd
 * places, codes of 0 pixels) decode to their 64000 bytes and are made again bit for bit (whole, in pieces, at random
 * places), the record a few bytes per code, a content with a pixel where the record skips refused; files that are not such pictures (fewer or more pixels, no end code, a byte
 * after it, an unknown code, only skips, a sprite pack's bytes) are not recognised; damaged files and records never crash.
 *
 * Extra arguments are real pictures to round-trip too (read only).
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

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 50));
    fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", path, n, c.n, r.n);
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    P = vg_plugin_find("UFOSPK", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "X-COM pictures\n");
    case_pictures();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
