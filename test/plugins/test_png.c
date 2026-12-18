/* test_png.c - the PNG plugin, version 1: PNGs made here with zlib (several levels, the small windows libpng picks for
 * small images, a filtered strategy), their image data in one IDAT chunk, in libpng's 8 KiB chunks and in chunks of odd
 * sizes; text chunks before and after the image; bytes after IEND; a chunk CRC that is wrong (kept wrong); a stream zlib
 * does not make (the fallback) decode to their pixels and are made again bit for bit from content + record, at any
 * offset. IDAT chunks that are not one run, a zlib header with a preset dictionary, a chunk past the file's end are
 * refused; damaged files and records are refused or read without a crash.
 *
 * Extra arguments are real PNG files to round-trip too (read only): each one's unit kind and record size are printed.
 */
#include "psimple.h"

#include <zlib.h>

static const vg_plugin *P;

static void be(ptest_buf *b, uint32_t v) { b_u8(b, v >> 24); b_u8(b, (v >> 16) & 255); b_u8(b, (v >> 8) & 255); b_u8(b, v & 255); }

static void chunk(ptest_buf *b, const char *type, const unsigned char *d, size_t n, int bad_crc)
{
    be(b, (uint32_t)n);
    size_t at = b->n;
    b_put(b, type, 4);
    b_put(b, d, n);
    uint32_t c = (uint32_t)crc32(0, b->p + at, (uInt)(n + 4));
    be(b, bad_crc ? c ^ 0x5a5a5a5au : c);
}

/* the rows of a w x h RGB image (filter byte + scanline), a pattern zlib finds matches in */
static unsigned char *rows(unsigned w, unsigned h, int seed, size_t *n)
{
    *n = (size_t)h * (1 + 3 * (size_t)w);
    unsigned char *r = malloc(*n);
    for (unsigned y = 0; y < h; ++y) {
        unsigned char *p = r + (size_t)y * (1 + 3 * (size_t)w);
        p[0] = (unsigned char)(y % 5);
        for (unsigned x = 0; x < 3 * w; ++x) p[1 + x] = (unsigned char)((x / 3 * (unsigned)seed + y * 7 + (x % 3) * 40) ^ ((x * y) >> 6));
    }
    return r;
}

static void zlib_stream(ptest_buf *z, const unsigned char *d, size_t n, int level, int wbits, int strategy)
{
    z_stream s;
    memset(&s, 0, sizeof s);
    deflateInit2(&s, level, Z_DEFLATED, wbits, 8, strategy);
    unsigned char out[65536];
    s.next_in = (unsigned char *)d;
    s.avail_in = (uInt)n;
    int r;
    do {
        s.next_out = out; s.avail_out = sizeof out;
        r = deflate(&s, Z_FINISH);
        b_put(z, out, sizeof out - s.avail_out);
    } while (r != Z_STREAM_END);
    deflateEnd(&s);
}

/* a PNG of the zlib stream z, its IDAT chunks `every` bytes (0: one chunk) */
static ptest_buf make_png(unsigned w, unsigned h, const ptest_buf *z, size_t every, int text, int bad_crc, int after_iend)
{
    ptest_buf b = { 0 };
    static const unsigned char sig[8] = { 0x89, 'P', 'N', 'G', 13, 10, 26, 10 };
    b_put(&b, sig, 8);
    unsigned char ihdr[13];
    ihdr[0] = (unsigned char)(w >> 24); ihdr[1] = (unsigned char)(w >> 16); ihdr[2] = (unsigned char)(w >> 8); ihdr[3] = (unsigned char)w;
    ihdr[4] = (unsigned char)(h >> 24); ihdr[5] = (unsigned char)(h >> 16); ihdr[6] = (unsigned char)(h >> 8); ihdr[7] = (unsigned char)h;
    ihdr[8] = 8; ihdr[9] = 2; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
    chunk(&b, "IHDR", ihdr, 13, 0);
    if (text) chunk(&b, "tEXt", (const unsigned char *)"Software\0VidyaGod test", 22, 0);
    size_t at = 0, k = 0;
    while (at < z->n) {
        size_t m = every ? (z->n - at < every ? z->n - at : every) : z->n;
        chunk(&b, "IDAT", z->p + at, m, bad_crc && k == 1);
        at += m; ++k;
    }
    if (text) chunk(&b, "tEXt", (const unsigned char *)"Comment\0after the image", 23, 0);
    chunk(&b, "IEND", NULL, 0, 0);
    if (after_iend) b_put(&b, "junk after the end", 18);
    return b;
}

static void case_made(void)
{
    struct { unsigned w, h; int level, wbits, strategy; size_t every; int text, bad_crc, after; const char *label; } C[] = {
        { 200, 150, 9, 15, Z_DEFAULT_STRATEGY, 8192, 0, 0, 0, "libpng's 8 KiB chunks, level 9" },
        { 200, 150, 6, 15, Z_FILTERED, 0, 0, 0, 0, "one chunk, filtered" },
        { 30, 20, 9, 9, Z_DEFAULT_STRATEGY, 0, 1, 0, 0, "a small image, a 512-byte window, text chunks" },
        { 64, 64, 6, 12, Z_DEFAULT_STRATEGY, 1000, 0, 1, 1, "odd chunks, a wrong CRC kept, bytes after IEND" },
        { 300, 300, 1, 15, Z_DEFAULT_STRATEGY, 65536, 1, 0, 0, "level 1, 64 KiB chunks" },
        { 120, 90, 0, 15, Z_DEFAULT_STRATEGY, 4096, 0, 0, 0, "stored blocks" },
    };
    for (size_t i = 0; i < sizeof C / sizeof *C; ++i) {
        size_t n;
        unsigned char *r = rows(C[i].w, C[i].h, (int)i + 3, &n);
        ptest_buf z = { 0 };
        zlib_stream(&z, r, n, C[i].level, C[i].wbits, C[i].strategy);
        ptest_buf b = make_png(C[i].w, C[i].h, &z, C[i].every, C[i].text, C[i].bad_crc, C[i].after);
        CHECK(ps_recognise(P, b.p, b.n) == 1);
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK && L.n == 1);
        ptest_buf c, rec;
        CHECK(ps_round_trip(P, C[i].label, b.p, b.n, &c, &rec, 40));
        CHECK(L.n == 1 && ps_member_is(&L, "pixels", c.p, r, n));
        ps_free_listing(&L);
        if (i == 0) { ps_hostile_container(P, b.p, b.n, b.n, 200); ps_hostile_record(P, &c, &rec, b.n, rec.n, 200); }
        free(c.p); free(rec.p); free(b.p); free(z.p); free(r);
    }
}

static void case_fallback(void)
{
    /* a deflate stream zlib does not make (fixed codes block by block, written here): the model or the tokens keep it */
    size_t n;
    unsigned char *r = rows(80, 60, 11, &n);
    ptest_buf z = { 0 };
    z_stream s;
    memset(&s, 0, sizeof s);
    deflateInit2(&s, 9, Z_DEFLATED, 15, 9, Z_FIXED);
    unsigned char out[65536];
    s.next_in = r; s.avail_in = (uInt)n;
    int rr;
    do { s.next_out = out; s.avail_out = 777; rr = deflate(&s, Z_FINISH); b_put(&z, out, 777 - s.avail_out); } while (rr != Z_STREAM_END);
    deflateEnd(&s);
    ptest_buf b = make_png(80, 60, &z, 3000, 0, 0, 0);
    ptest_buf c, rec;
    CHECK(ps_round_trip(P, "fixed codes", b.p, b.n, &c, &rec, 40));
    free(c.p); free(rec.p); free(b.p); free(z.p); free(r);
}

static void case_refused(void)
{
    size_t n;
    unsigned char *r = rows(40, 40, 5, &n);
    ptest_buf z = { 0 };
    zlib_stream(&z, r, n, 6, 15, Z_DEFAULT_STRATEGY);
    char err[256];
    ptest_buf c = { 0 }, rec = { 0 };
    /* IDAT chunks that are not one run */
    {
        ptest_buf b = { 0 };
        ptest_buf one = make_png(40, 40, &z, 0, 0, 0, 0);
        size_t iend = one.n - 12, first_idat = 8 + 25;
        b_put(&b, one.p, first_idat);
        size_t half = z.n / 2;
        chunk(&b, "IDAT", z.p, half, 0);
        chunk(&b, "tEXt", (const unsigned char *)"a\0b", 3, 0);
        chunk(&b, "IDAT", z.p + half, z.n - half, 0);
        b_put(&b, one.p + iend, 12);
        CHECK(ps_decode(P, b.p, b.n, &c, &rec, err) != VG_OK && strstr(err, "one run"));
        free(b.p); free(one.p);
    }
    /* a preset dictionary */
    {
        ptest_buf z2 = { 0 };
        b_put(&z2, z.p, z.n);
        z2.p[1] |= 0x20;
        z2.p[1] = (unsigned char)(z2.p[1] - ((z2.p[0] * 256u + z2.p[1]) % 31u));
        if ((z2.p[0] * 256u + z2.p[1]) % 31u) z2.p[1] = (unsigned char)(z2.p[1] + 31);
        ptest_buf b = make_png(40, 40, &z2, 0, 0, 0, 0);
        CHECK(ps_decode(P, b.p, b.n, &c, &rec, err) != VG_OK);
        free(b.p); free(z2.p);
    }
    /* a chunk past the end */
    {
        ptest_buf b = make_png(40, 40, &z, 0, 0, 0, 0);
        CHECK(ps_decode(P, b.p, b.n - 20, &c, &rec, err) != VG_OK);
        free(b.p);
    }
    /* not a PNG */
    CHECK(ps_recognise(P, (const unsigned char *)"GIF89a not a png at all, padding padding padding", 48) == 0);
    free(c.p); free(rec.p); free(z.p); free(r);
}

static void real_png(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "%s: cannot be read\n", path); return; }
    ptest_buf b = { 0 };
    unsigned char t[65536];
    size_t k;
    while ((k = fread(t, 1, sizeof t, f)) > 0) b_put(&b, t, k);
    fclose(f);
    ptest_buf c, rec;
    CHECK(ps_round_trip(P, path, b.p, b.n, &c, &rec, 10));
    fprintf(stderr, "%s: %zu bytes, pixels and the rest %zu, record %zu\n", path, b.n, c.n, rec.n);
    free(c.p); free(rec.p); free(b.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PNG", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_png(argv[i]); return PTEST_DONE(); }
    fprintf(stderr, "made with zlib\n");
    case_made();
    fprintf(stderr, "the fallback\n");
    case_fallback();
    fprintf(stderr, "refused\n");
    case_refused();
    return PTEST_DONE();
}
