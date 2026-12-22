/* test_zfs.c - the ZFS plugin (src/plugins/zfs.c): Interstate '76 .zfs archives. Synthetic archives: a stored file, an
 * LZO1X file (made here by a greedy LZO1X writer), an LZO1Y file using the codes LZO1Y reads otherwise than LZO1X (a
 * 2-byte match code of 64 and up, a 3-byte match after a literal run), an empty file, a stream with a byte after its end
 * (kept), directory blocks chained (unused entries in the last one) and a gap; damaged archives and records; refusals
 * (a wrong index, a method other than 0, 2 and 4, blocks that do not chain to the count, overlapping data); then real
 * archives given on the command line. */
#include "ppc.h"

#include "lztok.h"

static unsigned char TEXT[60000], RAND[3000];

/* an LZO1Y stream of 1100 literals, a 3-byte match 1025 back after them (and 1 literal), a 3-byte match 6 back and a
 * 7-byte one 14 back by 2-byte codes (LZO1Y: (t >> 4) - 1 bytes, (h << 2) + ((t >> 2) & 3) + 1 back), the end; *dec its
 * decoded bytes */
static void lzo1y_stream(ptest_buf *o, ptest_buf *dec)
{
    w8(o, 0); lzo_ext(o, 1100 - 18); wbytes(o, RAND, 1100); wbytes(dec, RAND, 1100);
    w8(o, 0x01); w8(o, 0x00);                         /* (t 1: 0 << 2 | 1 literal; h 0: 1025 back) */
    for (int k = 0; k < 3; ++k) w8(dec, dec->p[dec->n - 1025]);
    w8(o, 'Q'); w8(dec, 'Q');
    w8(o, 0x40 | (1 << 2)); w8(o, 1);                /* (3 bytes, (1 << 2) + 1 + 1 = 6 back, no literals) */
    for (int k = 0; k < 3; ++k) w8(dec, dec->p[dec->n - 6]);
    w8(o, 0x80 | (1 << 2) | 2); w8(o, 3);            /* (7 bytes, (3 << 2) + 1 + 1 = 14 back, 2 literals: LZO1X reads 5) */
    for (int k = 0; k < 7; ++k) w8(dec, dec->p[dec->n - 14]);
    w8(o, 'Z'); w8(dec, 'Z'); w8(o, 'z'); w8(dec, 'z');
    w8(o, 0x11); w8(o, 0); w8(o, 0);
}

typedef struct zf { const char *name; unsigned method; ptest_buf data; size_t ds; } zf;

/* an archive of the files, B entries a block, a gap of `gap` bytes before the last file */
static ptest_buf make_zfs(zf *f, int nf, unsigned B, size_t gap)
{
    ptest_buf a = { 0 };
    const size_t L = 16, es = L + 20;
    wbytes(&a, "ZFSF", 4); w32(&a, 1); w32(&a, (uint32_t)L); w32(&a, B); w32(&a, (uint32_t)nf); w32(&a, 0); w32(&a, 28);
    size_t prev_next = 0;
    for (int i = 0; i < nf; i += (int)B) {
        if (i) p32(a.p + prev_next, (uint32_t)a.n);
        size_t blk = a.n;
        prev_next = blk;
        w32(&a, 0);
        for (unsigned j = 0; j < B; ++j) for (size_t k = 0; k < es; ++k) w8(&a, 0);
        for (unsigned j = 0; j < B && i + (int)j < nf; ++j) {
            zf *z = &f[i + (int)j];
            if (gap && i + (int)j == nf - 1) for (size_t k = 0; k < gap; ++k) w8(&a, 0xEE);
            size_t e = blk + 4 + j * es;
            memcpy(a.p + e, z->name, strlen(z->name));
            p32(a.p + e + L, (uint32_t)a.n); p32(a.p + e + L + 4, (uint32_t)(i + (int)j)); p32(a.p + e + L + 8, (uint32_t)z->data.n);
            p32(a.p + e + L + 12, 867972556u); p32(a.p + e + L + 16, z->method | (uint32_t)(z->method ? z->ds : 0) << 8);
            wbytes(&a, z->data.p, z->data.n);
        }
    }
    return a;
}

static void members(const ptest_buf *a, zf *f, const unsigned char *const *want, int nf, const char *label, const char *stats_want)
{
    listing l;
    char err[256];
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&r));
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK && l.order_ok && l.n == (size_t)nf);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip(label, a->p, a->n, &c, &rec, 80, stats));
    if (stats_want && !strstr(stats, stats_want)) { CHECK(0); fprintf(stderr, "  %s: %s (wanted %s)\n", label, stats, stats_want); }
    for (int i = 0; i < nf; ++i) check_member(&l, &c, f[i].name, want[i], f[i].ds);
    fprintf(stderr, "  %s: %zu bytes, record %zu: %s\n", label, a->n, rec.n, stats);
    free_listing(&l);
    free(c.p); free(rec.p);
}

static int refused(const ptest_buf *a)
{
    listing l;
    char err[256];
    ptest_buf c, rec;
    int no = do_list(a->p, a->n, &l, err) == VG_ERR && do_decode(a->p, a->n, &c, &rec, err) == VG_ERR;
    free_listing(&l);
    free(c.p); free(rec.p);
    return no;
}

static void case_zfs(void)
{
    zf f[5] = { { "01sbu01.wav", 2, { 0 }, 30000 }, { "a2fnsg16.pix", 0, { 0 }, 900 }, { "01sgc12.wav", 4, { 0 }, 0 },
                { "empty.txt", 0, { 0 }, 0 }, { "tail.wav", 2, { 0 }, 5000 } };
    lzo1x(&f[0].data, TEXT, 30000);
    wbytes(&f[1].data, RAND, 900);
    ptest_buf ydec = { 0 };
    lzo1y_stream(&f[2].data, &ydec);
    f[2].ds = ydec.n;
    lzo1x(&f[4].data, TEXT + 7000, 5000);
    const unsigned char *want[5] = { TEXT, RAND, ydec.p, NULL, TEXT + 7000 };
    /* the LZO1Y stream is not an LZO1X one: LZO1X reads it otherwise */
    {
        unsigned char *out = malloc(ydec.n + 64), *ops = malloc(f[2].data.n + 8);
        size_t on = 0, used = 0;
        uint64_t made = 0;
        char err[256];
        int x = lzt_lzo1x_split(f[2].data.p, f[2].data.n, out, 0, ydec.n + 64, ops, &on, &made, &used, err, sizeof err);
        CHECK(x != 0 || made != ydec.n || memcmp(out, ydec.p, ydec.n) != 0);
        on = 0;
        CHECK(lzt_lzo1y_split(f[2].data.p, f[2].data.n, out, 0, ydec.n, ops, &on, &made, &used, err, sizeof err) == 0 && made == ydec.n &&
              used == f[2].data.n && memcmp(out, ydec.p, ydec.n) == 0);
        unsigned char *back = malloc(f[2].data.n);
        CHECK(lzt_lzo1y_build(ops, on, ydec.p, ydec.n, back, f[2].data.n) == 0 && memcmp(back, f[2].data.p, f[2].data.n) == 0);
        free(back); free(out); free(ops);
    }
    /* one block of 8 (3 unused entries), a gap */
    ptest_buf a = make_zfs(f, 5, 8, 37);
    members(&a, f, want, 5, "zfs one block", "1 stored files");
    fuzz_archive("zfs", a.p, a.n, 200);
    fuzz_record("zfs", a.p, a.n, 300);
    free(a.p);
    /* blocks of 2, chained */
    ptest_buf b = make_zfs(f, 5, 2, 0);
    members(&b, f, want, 5, "zfs three blocks", "1 LZO1Y by ops, 0 kept");
    {
        ptest_buf x = { 0 };
        wbytes(&x, b.p, b.n);
        p32(x.p + 28 + 4 + 36 + 16 + 4, 7);           /* (the second entry's index) */
        CHECK(refused(&x));
        memcpy(x.p, b.p, b.n);
        p32(x.p + 28 + 4 + 16 + 16, 3 | 300u << 8);   /* (method 3) */
        CHECK(refused(&x));
        memcpy(x.p, b.p, b.n);
        p32(x.p + 16, 7);                              /* (seven files: the blocks end before) */
        CHECK(refused(&x));
        memcpy(x.p, b.p, b.n);
        p32(x.p + 16, 3);                              /* (three files: the second block still chains on) */
        CHECK(refused(&x));
        memcpy(x.p, b.p, b.n);
        p32(x.p + 28 + 4 + 36 + 16, g32(x.p + 28 + 4 + 16) + 10);   /* (the second file inside the first) */
        CHECK(refused(&x));
        free(x.p);
    }
    free(b.p);
    /* a byte after an LZO1X stream's end: the file is kept whole */
    w8(&f[4].data, 0x5A);
    ptest_buf k = make_zfs(f, 5, 8, 0);
    members(&k, f, want, 5, "zfs kept", "1 kept");
    free(k.p);
    for (int i = 0; i < 5; ++i) free(f[i].data.p);
    free(ydec.p);
    /* another magic or version: not recognised */
    ptest_buf v = { 0 };
    wbytes(&v, "ZFSF", 4); w32(&v, 2); w32(&v, 16); w32(&v, 100); w32(&v, 0); w32(&v, 0); w32(&v, 28); w32(&v, 0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, v.p, v.n);
    CHECK(!P->recognise(&r));
    free(v.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ZFS", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    static const char *words[] = { "RIFF", "WAVEfmt ", "data", "a2_1sg_1.m16 ", "\r\n", "PIX", "interstate ", "76 " };
    for (size_t i = 0; i < sizeof TEXT;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < sizeof TEXT; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < sizeof RAND; ++i) RAND[i] = (unsigned char)rnd();
    fprintf(stderr, "Interstate '76 .zfs\n");
    case_zfs();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    return PTEST_DONE();
}
