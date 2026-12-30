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
/* (arc-oldzip, version 4) Wise's deflate with the window carried in: win (DIZIP_WINDOW bytes) is the window before, and
 * after it is the window the stream left */
static void raw_wise_w(ptest_buf *b, const unsigned char *d, size_t n, uint8_t *win)
{
    dizip_params p = { 3, 15, 15, 1, 0, 0, 1 };
    wpull w = { d, n, 0 };
    dizip *e = dizip_new(&p, n, win, wpull_fn, &w);
    for (;;) { const uint8_t *q; size_t k; if (!e || dizip_more(e, &q, &k) <= 0) break; b_put(b, q, k); }
    if (e) memcpy(win, dizip_window(e), DIZIP_WINDOW);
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
    /* version 4 (arc-oldzip): version 3's installer again (every exact path of version 3), then Wise's deflate with its
     * window carried from file to file: in mode 1 (from zeros) a file whose end compares the bytes the file before left
     * past it, and in mode 2 (the files made twice over) a first file whose end compares what the whole first pass
     * left, as Tribes 2's setup.exe; version 3 refuses both, and does not open a WISE/4 record. */
    /* (arc-zipmakers2) the same cases under version 5: version 4's exact paths carried */
    for (int ver = 4; ver <= 5; ver++) {
        const vg_plugin *P3 = vg_plugin_find("WISE", 3), *P4 = vg_plugin_find("WISE", ver);
        const char *M4 = ver == 4 ? "VGWISE4" : "VGWISE5";
        CHECK(P4 != NULL && P4->version == ver);
        unsigned char *t1 = malloc(80000);
        static const char *const WD[] = { "wise ", "setup ", "tribes ", "install ", "wizard ", "file\n" };
        for (size_t i = 0; i < 80000;) { const char *x = WD[ps_rnd() % 6]; while (*x && i < 80000) t1[i++] = (unsigned char)*x++; }
        memset(t1 + 1000, 0, 24);          /* (a run of zeros early in the first file) */
        for (int mode = 1; mode <= 2; mode++) {
            /* the files: mode 1, a long file then a short one beginning with its last 40 bytes (searched for a cut whose
             * stream the zero window makes otherwise); mode 2, a first file ending in three zeros, then the others */
            size_t len[4] = { 0 }, at[4] = { 0 };
            int found = 0;
            for (size_t k = 0; k < 300 && !found; k++) {
                if (mode == 1) { at[0] = 0; len[0] = 2000; at[1] = 3000; len[1] = 40000 + k * 41; at[2] = at[1] + len[1] - 40; len[2] = 200 + (k * 29) % 700; at[3] = 50000; len[3] = 5000; }
                else { at[0] = 0; len[0] = 1500 + k * 7; at[1] = 3000; len[1] = 30000; at[2] = 40000; len[2] = 900; at[3] = 50000; len[3] = 5000; }
                unsigned char *f0 = malloc(len[0]);
                memcpy(f0, t1 + at[0], len[0]);
                memset(f0 + len[0] - 3, 0, 3);
                /* the window each file starts from: carried from zeros (and for mode 2 from a first pass) */
                uint8_t *w = calloc(1, DIZIP_WINDOW), *wz = calloc(1, DIZIP_WINDOW);
                ptest_buf s[4], z0 = { 0 };
                if (mode == 2) for (int f = 0; f < 4; f++) { ptest_buf tmp = { 0 }; raw_wise_w(&tmp, f ? t1 + at[f] : f0, len[f], w); free(tmp.p); }
                for (int f = 0; f < 4; f++) { memset(&s[f], 0, sizeof s[f]); }
                int dep = 0;
                for (int f = 0; f < 4; f++) {
                    raw_wise_w(&s[f], f ? t1 + at[f] : f0, len[f], w);
                    ptest_buf q = { 0 };
                    memset(wz, 0, DIZIP_WINDOW);
                    raw_wise_w(&q, f ? t1 + at[f] : f0, len[f], wz);   /* (the same file from a zero window) */
                    if ((mode == 1 && f == 2) || (mode == 2 && f == 0)) dep = q.n != s[f].n || memcmp(q.p, s[f].p, q.n) != 0;
                    free(q.p);
                }
                free(z0.p);
                if (dep) {
                    found = 1;
                    ptest_buf v;
                    ppe_make(&v, 4, 1200, NULL);
                    for (int i = 0; i < 20; ++i) b_u32(&v, (uint32_t)ps_rnd());
                    b_u8(&v, 8);
                    b_put(&v, texts, 14 + 18 + 41);
                    for (int f = 0; f < 4; f++) { b_put(&v, s[f].p, s[f].n); b_u32(&v, (uint32_t)crc32(0, f ? t1 + at[f] : f0, (uInt)len[f])); }
                    char lab[64];
                    snprintf(lab, sizeof lab, "wise %d, window carried (mode %d)", ver, mode);
                    if (P4 && ps_round_trip(P4, lab, v.p, v.n, &c, &r, 60)) {
                        ptest_mem rm, cm;
                        vg_reader rr = ptest_reader(&rm, r.p, r.n);
                        CHECK(P4->record_kept(&rr) == 0);
                        vgs_stats st;
                        rr = ptest_reader(&rm, r.p, r.n);
                        CHECK(vgs_record_stats(M4, &rr, &st, err, sizeof err) == VG_OK && st.raw == 0);
                        /* the dependent file's unit carries the mode, a parameter (kind 7, body version 2) */
                        int seen = 0;
                        for (size_t i = 0; i + 16 < r.n; i++)
                            if (r.p[i] == 7 && r.p[i + 1] == 2 && r.p[i + 2] == 3 && r.p[i + 3] == 15 && r.p[i + 4] == 15 && r.p[i + 8] == 4 && r.p[i + 9] == 6 && r.p[i + 10] == 32 && r.p[i + 11] == 32 && r.p[i + 12] == (unsigned)mode) seen = 1;
                        CHECK(seen);
                        fprintf(stderr, "  %s: %zu bytes, record %zu\n", lab, v.n, r.n);
                        cm.p = NULL;
                        vg_reader cr = ptest_reader(&cm, c.p, c.n);
                        rr = ptest_reader(&rm, r.p, r.n);
                        CHECK(P3->encoder_open(&cr, &rr, err, sizeof err) == NULL);   /* (version 3 does not open WISE/4) */
                        free(c.p); free(r.p);
                    }
                    ptest_buf c3, r3;
                    CHECK(P3 && ps_decode(P3, v.p, v.n, &c3, &r3, err) == VG_ERR);
                    free(c3.p); free(r3.p);
                    free(v.p);
                }
                for (int f = 0; f < 4; f++) free(s[f].p);
                free(w); free(wz); free(f0);
            }
            CHECK(found);
        }
        free(t1);
        /* version 3's installer under version 4: every exact path of version 3 */
        ptest_buf w3;
        ppe_make(&w3, 4, 1200, NULL);
        for (int i = 0; i < 20; ++i) b_u32(&w3, (uint32_t)ps_rnd());
        b_u8(&w3, 8);
        b_put(&w3, texts, 14 + 18 + 41);
        unsigned char *u1 = malloc(60000), *u2 = ps_bytes(3000, 1);
        static const char *const WD2[] = { "wise ", "setup ", "amd ", "install ", "wizard ", "file\n" };
        for (size_t i = 0; i < 60000;) { const char *x = WD2[ps_rnd() % 6]; while (*x && i < 60000) u1[i++] = (unsigned char)*x++; }
        g_wise_deflate = 1;
        file(&w3, u1, 60000, 0);
        file(&w3, u2, 3000, 0);
        /* (a file ending in three zeros after a run of zeros, made from a zero window as version 3's Wise deflate makes
         * it: carried from the files before, its last match would be another) */
        unsigned char *u3 = malloc(1500);
        memcpy(u3, u1 + 7, 1500);
        memset(u3 + 700, 0, 24);
        memset(u3 + 1497, 0, 3);
        {
            uint8_t *wc = calloc(1, DIZIP_WINDOW);
            ptest_buf q0 = { 0 }, q1 = { 0 }, tmp = { 0 }, tmp2 = { 0 };
            raw_wise_w(&tmp, u1, 60000, wc);
            raw_wise_w(&tmp2, u2, 3000, wc);
            raw_wise_w(&q1, u3, 1500, wc);
            raw_wise(&q0, u3, 1500);
            CHECK(q0.n != q1.n || memcmp(q0.p, q1.p, q0.n) != 0);
            free(q0.p); free(q1.p); free(tmp.p); free(tmp2.p); free(wc);
        }
        file(&w3, u3, 1500, 0);
        g_wise_deflate = 0;
        file(&w3, u1, 20000, 0);
        free(u3);
        if (P4 && ps_round_trip(P4, "wise 4, version 3's installer", w3.p, w3.n, &c, &r, 30)) {
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n);
            CHECK(P4->record_kept(&rr) == 0);
            free(c.p); free(r.p);
        }
        free(w3.p); free(u1); free(u2);
    }

    /* version 5 (arc-zipmakers2): a file compressed earlier than stored. Files: fz (600 random bytes, so that the windows
     * kept before the last streams are told apart by their order), f0 (40000 bytes of words), f1 (20000
     * random bytes), f2 (30000 random bytes), then f3, a prefix of f0 made with the window f0 alone left (the window
     * past f3's end holds f0's own continuation; after f1 or f2 it holds their random bytes): carried field 4 (the last two
     * streams left out). Searched for a length whose stream no other window makes (mode 1, mode 2, zeros, after f0 and f1).
     * Version 4 refuses it; version 5 makes it from a record that keeps nothing; version 4 does not open the record. */
    {
        const vg_plugin *P4 = vg_plugin_find("WISE", 4), *P5 = vg_plugin_find("WISE", 5);
        CHECK(P5 != NULL && P5->version == 5);
        unsigned char *t1 = malloc(40000), *f1 = ps_bytes(20000, 1), *f2 = ps_bytes(30000, 1), *fz = ps_bytes(600, 1);
        static const char *const WD5[] = { "wise ", "setup ", "gamespy ", "arcade ", "install ", "bitmap\n" };
        for (size_t i = 0; i < 40000;) { const char *x = WD5[ps_rnd() % 6]; while (*x && i < 40000) t1[i++] = (unsigned char)*x++; }
        int found = 0;
        for (size_t len3 = 900; len3 < 9000 && !found; len3 += 37) {
            uint8_t *w = calloc(1, DIZIP_WINDOW), *w0 = NULL, *w01 = NULL;
            ptest_buf s[4], sz = { 0 };
            const unsigned char *fd[4] = { t1, f1, f2, t1 };
            const size_t fl[4] = { 40000, 20000, 30000, len3 };
            raw_wise_w(&sz, fz, 600, w);
            for (int f = 0; f < 3; f++) {
                memset(&s[f], 0, sizeof s[f]);
                raw_wise_w(&s[f], fd[f], fl[f], w);
                if (f == 0) { w0 = malloc(DIZIP_WINDOW); memcpy(w0, w, DIZIP_WINDOW); }
                if (f == 1) { w01 = malloc(DIZIP_WINDOW); memcpy(w01, w, DIZIP_WINDOW); }
            }
            /* f3 from f0's window, and the streams the other windows make */
            memset(&s[3], 0, sizeof s[3]);
            uint8_t *wt = malloc(DIZIP_WINDOW);
            memcpy(wt, w0, DIZIP_WINDOW); raw_wise_w(&s[3], t1, len3, wt);
            ptest_buf o1 = { 0 }, o01 = { 0 }, oz = { 0 }, o2 = { 0 };
            memcpy(wt, w, DIZIP_WINDOW); raw_wise_w(&o1, t1, len3, wt);         /* (mode 1: after f0, f1 and f2) */
            memcpy(wt, w01, DIZIP_WINDOW); raw_wise_w(&o01, t1, len3, wt);      /* (after f0 and f1) */
            memset(wt, 0, DIZIP_WINDOW); raw_wise_w(&oz, t1, len3, wt);         /* (zeros) */
            {   /* (mode 2: a whole first pass, then f0 to f2 again) */
                memset(wt, 0, DIZIP_WINDOW);
                for (int pass = 0; pass < 2; pass++) {
                    ptest_buf tmp = { 0 };
                    raw_wise_w(&tmp, fz, 600, wt); free(tmp.p);
                    for (int f = 0; f < 4 - pass; f++) { ptest_buf t2 = { 0 }; raw_wise_w(&t2, fd[f], fl[f], wt); free(t2.p); }
                }
                raw_wise_w(&o2, t1, len3, wt);
            }
#define SAMEB(a, b) ((a).n == (b).n && memcmp((a).p, (b).p, (a).n) == 0)
            if (!SAMEB(s[3], o1) && !SAMEB(s[3], o01) && !SAMEB(s[3], oz) && !SAMEB(s[3], o2)) {
#undef SAMEB
                found = 1;
                ptest_buf v;
                ppe_make(&v, 4, 1200, NULL);
                for (int i = 0; i < 20; ++i) b_u32(&v, (uint32_t)ps_rnd());
                b_u8(&v, 8);
                b_put(&v, texts, 14 + 18 + 41);
                b_put(&v, sz.p, sz.n); b_u32(&v, (uint32_t)crc32(0, fz, 600));
                for (int f = 0; f < 4; f++) { b_put(&v, s[f].p, s[f].n); b_u32(&v, (uint32_t)crc32(0, fd[f], (uInt)fl[f])); }
                if (P5 && ps_round_trip(P5, "wise 5, a file compressed before the two stored ahead of it", v.p, v.n, &c, &r, 60)) {
                    ptest_mem rm, cm;
                    vg_reader rr = ptest_reader(&rm, r.p, r.n);
                    CHECK(P5->record_kept(&rr) == 0);
                    vgs_stats st;
                    rr = ptest_reader(&rm, r.p, r.n);
                    CHECK(vgs_record_stats("VGWISE5", &rr, &st, err, sizeof err) == VG_OK && st.raw == 0);
                    /* f3's unit: kind 7, body version 2, level 3's configuration, carried field 4 */
                    int seen = 0;
                    for (size_t i = 0; i + 16 < r.n; i++)
                        if (r.p[i] == 7 && r.p[i + 1] == 2 && r.p[i + 2] == 3 && r.p[i + 3] == 15 && r.p[i + 4] == 15 && r.p[i + 8] == 4 && r.p[i + 9] == 6 && r.p[i + 10] == 32 && r.p[i + 11] == 32 && r.p[i + 12] == 4) seen = 1;
                    CHECK(seen);
                    fprintf(stderr, "  wise 5: f3 of %zu bytes, installer %zu bytes, record %zu\n", len3, v.n, r.n);
                    cm.p = NULL;
                    vg_reader cr = ptest_reader(&cm, c.p, c.n);
                    rr = ptest_reader(&rm, r.p, r.n);
                    CHECK(P4->encoder_open(&cr, &rr, err, sizeof err) == NULL);   /* (version 4 does not open WISE/5) */
                    free(c.p); free(r.p);
                }
                ptest_buf c4, r4;
                CHECK(P4 && ps_decode(P4, v.p, v.n, &c4, &r4, err) == VG_ERR);
                free(c4.p); free(r4.p);
                free(v.p);
            }
            for (int f = 0; f < 4; f++) free(s[f].p);
            free(sz.p);
            free(o1.p); free(o01.p); free(oz.p); free(o2.p);
            free(w); free(w0); free(w01); free(wt);
        }
        CHECK(found);
        free(t1); free(f1); free(f2); free(fz);
    }
    P = vg_plugin_find("WISE", getenv("WISE_V") ? atoi(getenv("WISE_V")) : 4);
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
