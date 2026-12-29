/* test_wise.c - the WISE plugin (Wise Installation System self-extractors): programs built here (a header with its font
 * and texts, then files as raw deflate streams each with its CRC-32: one by zlib, one of stored blocks with the zero
 * byte Wise leaves after such a stream, an empty one, a program), the members are the stub and the inflated files by
 * place with their extensions, everything round-trips bit for bit; a wrong CRC or bytes after the last file are refused;
 * hostile files and records never crash.
 *
 * Extra arguments are real Wise installers to round-trip too (read only).
 */
#include "ppe.h"
#include "vgseg.h"
#include "dizip.h"

#include <zlib.h>

static const vg_plugin *P;

static void raw_deflate(ptest_buf *b, const unsigned char *d, size_t n, int level)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    size_t cap = deflateBound(&z, n) + 16;
    unsigned char *o = malloc(cap);
    z.next_in = (unsigned char *)d; z.avail_in = (uInt)n; z.next_out = o; z.avail_out = (uInt)cap;
    deflate(&z, Z_FINISH);
    b_put(b, o, cap - z.avail_out);
    deflateEnd(&z);
    free(o);
}

/* stored blocks of 700 bytes, then Wise's zero byte */
static void raw_stored(ptest_buf *b, const unsigned char *d, size_t n)
{
    for (size_t at = 0; at < n; at += 700) {
        size_t k = n - at < 700 ? n - at : 700;
        b_u8(b, at + k == n); b_u16(b, (unsigned)k); b_u16(b, (unsigned)~k & 0xffff); b_put(b, d + at, k);
    }
    b_u8(b, 0);
}

typedef struct wpull { const unsigned char *p; size_t n, at; } wpull;
static int wpull_fn(void *c, uint8_t *b, size_t n) { wpull *w = c; if (n > w->n - w->at) return -1; memcpy(b, w->p + w->at, n); w->at += n; return 0; }
/* the Wise Installation System's own deflate: Info-ZIP's lazy deflate at level 3's configuration, DEFL_UNDETERM (dizip.h) */
static void raw_wise(ptest_buf *b, const unsigned char *d, size_t n)
{
    dizip_params p = { 3, 15, 15, 1, 0, 0, 1 };
    wpull w = { d, n, 0 };
    dizip *e = dizip_new(&p, n, NULL, wpull_fn, &w);
    for (;;) { const uint8_t *q; size_t k; if (!e || dizip_more(e, &q, &k) <= 0) break; b_put(b, q, k); }
    dizip_free(e);
}
static int g_wise_deflate;   /* (version 3's case) files by Wise's own deflate */
static void file(ptest_buf *b, const unsigned char *d, size_t n, int stored)
{
    if (stored) raw_stored(b, d, n); else if (g_wise_deflate) raw_wise(b, d, n); else raw_deflate(b, d, n, 9);
    b_u32(b, (uint32_t)crc32(0, d, (uInt)n));
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WISE", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    ptest_buf a;
    size_t E = ppe_make(&a, 4, 1200, NULL);
    for (int i = 0; i < 20; ++i) b_u32(&a, (uint32_t)ps_rnd());
    b_u8(&a, 8);
    const char *texts = "MS Sans Serif\0Test Installation\0Initializing Wise Installation Wizard...";
    b_put(&a, texts, 14 + 18 + 41);
    unsigned char *bmp = ps_bytes(9000, 0), *gif = ps_bytes(3000, 1), *prog = ps_bytes(20000, 0);
    bmp[0] = 40; bmp[1] = bmp[2] = bmp[3] = 0;
    memcpy(gif, "GIF89a", 6);
    prog[0] = 'M'; prog[1] = 'Z';
    file(&a, bmp, 9000, 0);
    file(&a, gif, 3000, 1);
    file(&a, NULL, 0, 0);
    file(&a, prog, 20000, 0);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 5 && l.order_ok);
    ptest_buf c, r;
    if (ps_round_trip(P, "wise", a.p, a.n, &c, &r, 80)) {
        CHECK(ps_member_is(&l, "0000.dib", c.p, bmp, 9000));
        CHECK(ps_member_is(&l, "0001.gif", c.p, gif, 3000));
        CHECK(ps_member_is(&l, "0002.bin", c.p, NULL, 0));
        CHECK(ps_member_is(&l, "0003.exe", c.p, prog, 20000));
        CHECK(ps_member_is(&l, "stub.exe", c.p, a.p, E));
        vgs_stats st;
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(vgs_record_stats("VGWISE1", &rr, &st, err, sizeof err) == VG_OK && st.raw == 0);
        CHECK(st.deflate_family >= 2);                        /* the zlib-made streams cost a setting */
        ps_hostile_record(P, &c, &r, a.n, r.n, 100);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, a.n, 150);
    /* a wrong CRC on the last file: the walk does not reach the end */
    a.p[a.n - 1] ^= 1;
    CHECK(ps_list(P, a.p, a.n, &l, err) != VG_OK);
    a.p[a.n - 1] ^= 1;
    /* a byte after the last file */
    b_u8(&a, 0x55);
    CHECK(ps_list(P, a.p, a.n, &l, err) != VG_OK);
    /* version 2: zero padding after the last file is the record's; a non-zero byte still refused */
    {
        const vg_plugin *P2 = vg_plugin_find("WISE", 2);
        CHECK(P2 != NULL);
        a.p[a.n - 1] = 0; b_zeros(&a, 85);
        CHECK(ps_list(P, a.p, a.n, &l, err) != VG_OK);
        CHECK(P2 && ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.n == 5);
        ps_free_listing(&l);
        if (P2 && ps_round_trip(P2, "wise 2, zero padding", a.p, a.n, &c, &r, 40)) { free(c.p); free(r.p); }
        a.p[a.n - 10] = 1;
        CHECK(P2 && ps_list(P2, a.p, a.n, &l, err) != VG_OK);
    }
    free(a.p); free(bmp); free(gif); free(prog);
    /* version 3: Wise's own deflate made again exactly (kind 7 units), zlib's too, no fallback */
    {
        const vg_plugin *P2 = vg_plugin_find("WISE", 2), *P3 = vg_plugin_find("WISE", 3);
        CHECK(P3 != NULL && P3->version == 3);
        ptest_buf w;
        ppe_make(&w, 4, 1200, NULL);
        for (int i = 0; i < 20; ++i) b_u32(&w, (uint32_t)ps_rnd());
        b_u8(&w, 8);
        b_put(&w, texts, 14 + 18 + 41);
        unsigned char *t1 = malloc(60000), *t2 = ps_bytes(3000, 1);
        static const char *const WD[] = { "wise ", "setup ", "amd ", "install ", "wizard ", "file\n" };
        for (size_t i = 0; i < 60000;) { const char *x = WD[ps_rnd() % 6]; while (*x && i < 60000) t1[i++] = (unsigned char)*x++; }
        t1[0] = 40; t1[1] = t1[2] = t1[3] = 0;
        g_wise_deflate = 1;
        file(&w, t1, 60000, 0);
        file(&w, t2, 3000, 0);   /* (random bytes: Wise's deflate stores them) */
        file(&w, t1 + 100, 30000, 0);
        g_wise_deflate = 0;
        file(&w, t1, 20000, 0);   /* (one by zlib) */
        if (P3 && ps_round_trip(P3, "wise 3, Wise's deflate", w.p, w.n, &c, &r, 60)) {
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n);
            CHECK(P3->record_kept(&rr) == 0);
            vgs_stats st;
            rr = ptest_reader(&rm, r.p, r.n);
            CHECK(vgs_record_stats("VGWISE3", &rr, &st, err, sizeof err) == VG_OK && st.deflate_family >= 1 && st.deflate_model == 0);
            CHECK(r.n < 400);
            /* version 2's encoder does not open a WISE/3 record */
            ptest_mem cm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n);
            rr = ptest_reader(&rm, r.p, r.n);
            CHECK(P2->encoder_open(&cr, &rr, err, sizeof err) == NULL);
            fprintf(stderr, "  wise 3: %zu bytes, record %zu\n", w.n, r.n);
            ps_hostile_record(P3, &c, &r, w.n, r.n, 100);
            free(c.p); free(r.p);
        }
        /* version 2 keeps Wise's streams as fallback units: its record keeps bytes */
        if (P2 && ps_round_trip(P2, "wise 2, Wise's deflate", w.p, w.n, &c, &r, 10)) {
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n);
            uint64_t k2 = P2->record_kept(&rr);
            CHECK(k2 > 0 && k2 != UINT64_MAX);
            free(c.p); free(r.p);
        }
        /* a stream neither the family nor Wise's deflate makes: version 3 refuses the installer */
        {
            ptest_buf v;
            ppe_make(&v, 4, 1200, NULL);
            for (int i = 0; i < 20; ++i) b_u32(&v, (uint32_t)ps_rnd());
            b_u8(&v, 8);
            b_put(&v, texts, 14 + 18 + 41);
            /* (stored blocks of 700 bytes and a zero byte: neither zlib nor Wise's deflate writes them) */
            file(&v, t2, 3000, 1);
            ptest_buf c3, r3;
            CHECK(P3 && ps_decode(P3, v.p, v.n, &c3, &r3, err) == VG_ERR);
            free(c3.p); free(r3.p);
            free(v.p);
        }
        free(w.p); free(t1); free(t2);
    }
    P = vg_plugin_find("WISE", 3);
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        if (ps_round_trip(P, argv[i], x, n, &c, &r, 20)) {
            fprintf(stderr, "  %s: content %zu, record %zu (container %zu)\n", argv[i], c.n, r.n, n);
            free(c.p); free(r.p);
        }
        free(x);
    }
    return PTEST_DONE();
}
