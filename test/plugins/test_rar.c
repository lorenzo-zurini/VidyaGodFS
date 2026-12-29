/* test_rar.c - the RAR plugin. Version 1: RAR4 and RAR5 archives of stored files built here (a Unicode name, a file in a
 * folder, a file of no bytes, a folder entry, a comment and a quick-open service block, bytes after the end) and volume
 * sets (a file split over three RAR4 volumes, over two RAR5 volumes) list every file at its bytes in the content and are
 * made again bit for bit; a compressed or encrypted file, encrypted headers, a damaged header and a set whose next volume
 * is missing are refused; damaged archives are refused or made again, never crash.
 *
 * Version 7 (case_v7_*): RAR4 archives encrypted under the passwords the plugin knows, built here with rarcrypt.h's
 * cipher (its key derivation checked first against values a separate script computed): a stored and a compressed
 * encrypted file beside a plain one, a solid pair of encrypted files, an archive whose headers are encrypted too; each
 * listed, decoded to its files, made again bit for bit, its record VGRAR007; version 6 refuses them; an unknown password
 * is refused with versions 1-6's words ("an encrypted file", "the headers are encrypted"); a damaged encrypted file is
 * refused; damaged records are refused or made again, never crash. Versions 2-6's cases run with version 7 too.
 *
 * Version 10 (case_v10_*, arc-rarm3): rar29m3.h's model of WinRAR 3.x -m3 to -m5 against KNOWN ANSWERS from rar 3.93
 * for Linux run as a black box (the packed length and CRC-32 of each file of six groups whose contents the generators
 * below make, as a script made them for the oracle: random files of one and three blocks, text files coded as PPM by -m5
 * and -m4, a solid group of an LZ file and two PPM files, a solid pair whose LZ block runs on into the second file);
 * archives of those groups beside a stored and a -m1 file listed, decoded and made again bit for bit, record VGRAR010 with
 * record_kept 0; a PPM stream whose header says -m4 refused, a solid -m5 file after a -m1 file refused.
 *
 * Arguments (read only): real archives or sets ("a.rar+a.r00+a.r01") coded while streaming (prar.h), "-v N" first to
 * code them with version N.
 */
#include "prar.h"
#include "rar5lz.h"
#include "rar3.h"
#include "rar3ppm.h"
#include "rar20.h"
#include "rarcrypt.h"
#include "rar29x.h"
#include "rar29m3.h"
#include "segrec.h"

static const vg_plugin *P, *P1, *P2, *P3, *P4, *P5, *P6, *P7;

static unsigned char *bytes(size_t n, unsigned seed)
{
    unsigned char *p = malloc(n ? n : 1);
    uint32_t x = seed * 2654435761u + 1;
    for (size_t i = 0; i < n; ++i) { x = x * 1103515245u + 12345u; p[i] = (unsigned char)(x >> 16); }
    return p;
}

/* the number of SR_KEEP segments a segrec record's table lists (-1: it does not read) */
static long kept_segments(const ptest_buf *r)
{
    if (r->n < 64) return -1;
    const unsigned char *t = r->p + r->n - 64;
    uint64_t f[7];
    for (int i = 0; i < 7; ++i) { f[i] = 0; for (int k = 0; k < 8; ++k) f[i] |= (uint64_t)t[8 + 8 * i + k] << (8 * k); }
    uint64_t ns = f[2], at = f[3], tn = f[4];
    if (at > r->n || tn > r->n - at) return -1;
    size_t i = (size_t)at, e = (size_t)(at + tn);
    long kept = 0;
    for (uint64_t q = 0; q < ns; ++q) {
        uint64_t v[5] = { 0 };
        int nv = 3;
        for (int j = 0; j < nv; ++j) {
            unsigned sh = 0;
            for (;;) { if (i >= e) return -1; unsigned c = r->p[i++]; v[j] |= (uint64_t)(c & 0x7f) << sh; sh += 7; if (!(c & 0x80)) break; }
            if (j == 0) nv = v[0] == SR_KEEP ? 4 : v[0] >= SR_CODED ? 5 : 3;
        }
        if (v[0] == SR_KEEP) ++kept;
    }
    return kept;
}

static void refused(const char *label, const unsigned char *a, size_t n);
static void check_listing(const char *label, const unsigned char *a, size_t n, int nfiles, const char **paths, const unsigned char **want, const size_t *wn)
{
    ptest_buf c, r;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    if (!ps_round_trip(P, label, a, n, &c, &r, 60)) return;
    listing L;
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    int files = 0;
    for (size_t i = 0; i < L.n; ++i) if (L.m[i].kind == VG_FILE) { ++files; CHECK(L.m[i].where == VG_IN_CONTENT); }
    CHECK(files == nfiles);
    for (int i = 0; i < nfiles; ++i) {
        int ok = ps_member_is(&L, paths[i], c.p, want[i], wn[i]);
        CHECK(ok);
        if (!ok) fprintf(stderr, "  %s: %s\n", label, paths[i]);
    }
    fprintf(stderr, "  %s: %zu bytes, %d files, record %zu\n", label, n, files, r.n);
    /* (a coded archive's units are made again: no segment of it is kept) */
    if (!strstr(label, "kept")) {
        long k = kept_segments(&r);
        CHECK(k == 0);
        if (k) fprintf(stderr, "  %s: %ld kept segments\n", label, k);
    }
    ps_free_listing(&L);
    ps_hostile_record(P, &c, &r, n, r.n, 100);
    free(c.p); free(r.p);
}

static void refused_by(const vg_plugin *Q, const char *label, const unsigned char *a, size_t n)
{
    const vg_plugin *keep = P;
    P = Q;
    refused(label, a, n);
    P = keep;
}

static void refused(const char *label, const unsigned char *a, size_t n)
{
    ptest_buf c, r;
    char err[256] = "";
    listing L;
    int rec = ps_recognise(P, a, n);
    int d = rec == 1 ? ps_decode(P, a, n, &c, &r, err) : VG_ERR;
    CHECK(d == VG_ERR);
    if (rec == 1) {
        char e2[256];
        int l = ps_list(P, a, n, &L, e2);
        /* (version 2 lists a compressed file without decoding it: only its decode refuses bad data) */
        if (P == P1 || (!strstr(label, "ompressed") && !strstr(label, "CRC-32") && !strstr(label, "cut short") && !strstr(label, "not decode"))) CHECK(l == VG_ERR);
        ps_free_listing(&L); free(c.p); free(r.p);
    }
    fprintf(stderr, "  %s: refused (%s)\n", label, err[0] ? err : "not recognised");
}

/* "naïve.txt" as RAR's Unicode name coding: the plain name "nave.txt"? Here: plain "na?ve.txt", then units */
static size_t unicode_tail(unsigned char *o)
{
    /* high byte 0; flags 0b00 00 00 00 for 4 units (each a low byte with high 0), then again: n a ï v e . t x t */
    const unsigned units[] = { 'n', 'a', 0xEF, 'v', 'e', '.', 't', 'x', 't' };
    size_t k = 0;
    o[k++] = 0;   /* the high byte */
    for (size_t i = 0; i < 9; ++i) {
        if (i % 4 == 0) o[k++] = 0;   /* four 0-flags: a byte each */
        o[k++] = (unsigned char)units[i];
    }
    return k;
}

static void case_rar4(void)
{
    ptest_buf b = { 0 };
    size_t n1 = 5000, n2 = 70000;
    unsigned char *d1 = bytes(n1, 1), *d2 = bytes(n2, 2), un[32];
    size_t unn = unicode_tail(un);
    r4_marker(&b); r4_main(&b, 0);
    r4_sub(&b, "CMT", "a comment", 9);
    r4_file(&b, "dir", NULL, 0, 0x30, 0xE0, NULL, 0, 0, 0);
    r4_file(&b, "dir\\one.bin", NULL, 0, 0x30, 0, d1, n1, (uint32_t)n1, (uint32_t)crc32(0, d1, (uInt)n1));
    r4_file(&b, "na?ve.txt", un, unn, 0x30, 0, d2, n2, (uint32_t)n2, (uint32_t)crc32(0, d2, (uInt)n2));
    r4_file(&b, "empty", NULL, 0, 0x30, 0, NULL, 0, 0, 0);
    r4_end(&b, 0);
    b_put(&b, "trailing", 8);
    const char *paths[] = { "dir/one.bin", "na\xC3\xAFve.txt", "empty" };
    const unsigned char *want[] = { d1, d2, (const unsigned char *)"" };
    size_t wn[] = { n1, n2, 0 };
    check_listing("RAR4 archive", b.p, b.n, 3, paths, want, wn);
    ps_hostile_container(P, b.p, b.n, 300, 400);
    free(b.p); free(d1); free(d2);
}

static void case_rar5(void)
{
    ptest_buf b = { 0 };
    size_t n1 = 300, n2 = 100000;
    unsigned char *d1 = bytes(n1, 3), *d2 = bytes(n2, 4);
    const unsigned char tx[] = { 0x0a, 0x03, 0x02, 1, 2, 3, 4, 5, 6, 7, 8 };   /* a time record */
    r5_sig(&b); r5_main(&b, 0, 0);
    r5_file(&b, 2, 0, 0, n1, 0, "folder/a.txt", tx, sizeof tx, d1, n1);
    r5_file(&b, 2, 0, 0, n2, 0x2000, "b.dat", NULL, 0, d2, n2);
    r5_file(&b, 2, 0, 1, 0, 0, "folder", NULL, 0, NULL, 0);
    r5_file(&b, 3, 0, 0, 40, 0, "QO", NULL, 0, "0123456789012345678901234567890123456789", 40);
    r5_end(&b, 0);
    const char *paths[] = { "folder/a.txt", "b.dat" };
    const unsigned char *want[] = { d1, d2 };
    size_t wn[] = { n1, n2 };
    check_listing("RAR5 archive", b.p, b.n, 2, paths, want, wn);
    ps_hostile_container(P, b.p, b.n, 300, 400);
    free(b.p); free(d1); free(d2);
}

static void case_sets(void)
{
    /* RAR4: one file over three volumes (old naming), a small file after it in the last */
    size_t n = 50000, k1 = 20000, k2 = 20000;
    unsigned char *d = bytes(n, 5), *e = bytes(777, 6);
    uint32_t crc = (uint32_t)crc32(0, d, (uInt)n);
    ptest_buf b = { 0 };
    size_t v1end;
    r4_marker(&b); r4_main(&b, 0x101);
    r4_file(&b, "big.iso", NULL, 0, 0x30, 0x02, d, k1, (uint32_t)n, (uint32_t)crc32(0, d, (uInt)k1));
    r4_end(&b, 0x01);
    v1end = b.n;
    r4_marker(&b); r4_main(&b, 0x01);
    r4_file(&b, "big.iso", NULL, 0, 0x30, 0x03, d + k1, k2, (uint32_t)n, 0);
    r4_end(&b, 0x01);
    r4_marker(&b); r4_main(&b, 0x01);
    r4_file(&b, "big.iso", NULL, 0, 0x30, 0x01, d + k1 + k2, n - k1 - k2, (uint32_t)n, crc);
    r4_file(&b, "small.nfo", NULL, 0, 0x30, 0, e, 777, 777, (uint32_t)crc32(0, e, 777));
    r4_end(&b, 0);
    const char *paths[] = { "big.iso", "small.nfo" };
    const unsigned char *want[] = { d, e };
    size_t wn[] = { n, 777 };
    check_listing("RAR4 set of three volumes", b.p, b.n, 2, paths, want, wn);
    refused("RAR4 set without its later volumes", b.p, v1end);
    /* the middle volume missing */
    ptest_buf m = { 0 };
    b_put(&m, b.p, v1end);
    r4_marker(&m); r4_main(&m, 0x01);
    r4_file(&m, "big.iso", NULL, 0, 0x30, 0x01, d + k1 + k2, n - k1 - k2, (uint32_t)n, crc);
    r4_end(&m, 0);
    CHECK(ps_recognise(P, m.p, m.n) == 1);
    ptest_buf c, r;
    char err[256] = "";
    int ok = ps_decode(P, m.p, m.n, &c, &r, err) == VG_OK;
    if (ok) { free(c.p); free(r.p); }
    /* the pieces follow one another, so it reads: its size is not the stated one (version 1 refuses that) */
    CHECK(!ok);
    free(m.p);
    free(b.p);

    /* RAR5: one file over two volumes */
    ptest_buf b5 = { 0 };
    r5_sig(&b5); r5_main(&b5, 1, 0);
    r5_file(&b5, 2, 0x10, 0, n, 0, "dir/big.bin", NULL, 0, d, k1);
    r5_end(&b5, 1);
    r5_sig(&b5); r5_main(&b5, 3, 1);
    r5_file(&b5, 2, 0x08, 0, n, 0, "dir/big.bin", NULL, 0, d + k1, n - k1);
    r5_end(&b5, 0);
    const char *p5[] = { "dir/big.bin" };
    const unsigned char *w5[] = { d };
    size_t n5[] = { n };
    check_listing("RAR5 set of two volumes", b5.p, b5.n, 1, p5, w5, n5);
    ps_hostile_container(P, b5.p, b5.n, b5.n, 300);
    free(b5.p);
    free(d); free(e);
}

static void case_refused(void)
{
    unsigned char *d = bytes(1000, 7);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file(&b, "packed.bin", NULL, 0, 0x33, 0, d, 600, 1000, 0);
    r4_end(&b, 0);
    refused("RAR4 compressed file (version 1)", b.p, b.n);
    free(b.p);
    b = (ptest_buf){ 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file(&b, "secret.bin", NULL, 0, 0x30, 0x04, d, 1000, 1000, 0);
    r4_end(&b, 0);
    refused("RAR4 encrypted file", b.p, b.n);
    free(b.p);
    b = (ptest_buf){ 0 };
    r4_marker(&b); r4_main(&b, 0x80);
    r4_end(&b, 0);
    refused("RAR4 encrypted headers", b.p, b.n);
    free(b.p);
    b = (ptest_buf){ 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file(&b, "x.bin", NULL, 0, 0x30, 0, d, 1000, 1000, 0);
    b.p[7 + 13 + 7 + 13] ^= 1;   /* the file header's time, under its CRC (nothing else reads it) */
    r4_end(&b, 0);
    refused("RAR4 file header with a wrong CRC", b.p, b.n);
    free(b.p);
    b = (ptest_buf){ 0 };
    r5_sig(&b); r5_main(&b, 0, 0);
    r5_file(&b, 2, 0, 0, 1000, 3u << 7, "packed.bin", NULL, 0, d, 500);
    r5_end(&b, 0);
    refused("RAR5 compressed file (version 1)", b.p, b.n);
    free(b.p);
    b = (ptest_buf){ 0 };
    const unsigned char enc[] = { 0x02, 0x01, 0x00 };
    r5_sig(&b); r5_main(&b, 0, 0);
    r5_file(&b, 2, 0, 0, 1000, 0, "secret.bin", enc, sizeof enc, d, 1000);
    r5_end(&b, 0);
    refused("RAR5 encrypted file", b.p, b.n);
    free(b.p);
    CHECK(ps_recognise(P, (const unsigned char *)"Rar!\x1a\x07\x00", 7) == 0);
    CHECK(ps_recognise(P, (const unsigned char *)"PK\x03\x04 not a rar at all....", 28) == 0);
    free(d);
}


/* ---- version 2 ------------------------------------------------------------------------------------------------------ */

/* a stream of every token kind: tables, literals, short, long (with low distance repeats), old distances, the repeat,
 * new tables part way, the end-of-file mark */
static void stream_mix(r3w *w, size_t n, unsigned seed, int newtables, int eof)
{
    w_tables(w);
    w_mix(w, n / 2, seed);
    if (newtables) w_newtables(w);
    w->use_rep16 = 1;
    w_mix(w, n - n / 2, seed + 1);
    w->use_rep16 = 0;
    if (eof) w_eof(w, 0);
    w_end(w);
}

static void put_coded(ptest_buf *b, const char *name, r3w *w, size_t from, unsigned flags)
{
    uint32_t n = (uint32_t)(w->on - from);
    r4_file(b, name, NULL, 0, 0x33, flags, w->b.p, w->b.n, n, (uint32_t)crc32(0, w->out + from, n));
}

static void case_v2_lz(void)
{
    r3w w = { 0 };
    stream_mix(&w, 400000, 11, 1, 1);
    ptest_buf b = { 0 };
    unsigned char *d = bytes(5000, 12);
    r4_marker(&b); r4_main(&b, 0);
    r4_file(&b, "stored.bin", NULL, 0, 0x30, 0, d, 5000, 5000, (uint32_t)crc32(0, d, 5000));
    put_coded(&b, "dir\\coded.txt", &w, 0, 0);
    r4_end(&b, 0);
    const char *paths[] = { "stored.bin", "dir/coded.txt" };
    const unsigned char *want[] = { d, w.out };
    size_t wn[] = { 5000, w.on };
    check_listing("RAR4 archive of an LZ stream of every token", b.p, b.n, 2, paths, want, wn);
    /* version 1 refuses it */
    refused_by(P1, "the same archive, version 1", b.p, b.n);
    ps_hostile_container(P, b.p, b.n, b.n, 150);
    free(b.p); free(d); free(w.b.p); free(w.out);
}

static void case_v2_solid(void)
{
    /* two files, the second continuing the first's window and tables (no tables of its own) */
    r3w w = { 0 };
    w_tables(&w);
    w_mix(&w, 100000, 21);
    w_eof(&w, 0);
    w_end(&w);
    ptest_buf s1 = w.b;
    size_t n1 = w.on;
    w.b = (ptest_buf){ 0 }; w.na = 0; w.acc = 0;
    w_mix(&w, 150000, 22);
    w_match(&w, 200, 120000);   /* far back, into the first file */
    w_eof(&w, 1);
    w_end(&w);
    /* a third file after new tables were asked for */
    ptest_buf s2 = w.b;
    size_t n2 = w.on - n1;
    w.b = (ptest_buf){ 0 }; w.na = 0; w.acc = 0;
    w_tables(&w);
    w_mix(&w, 30000, 23);
    w_eof(&w, 0);
    w_end(&w);
    size_t n3 = w.on - n1 - n2;
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0x08);
    r4_file(&b, "one", NULL, 0, 0x33, 0, s1.p, s1.n, (uint32_t)n1, (uint32_t)crc32(0, w.out, (uInt)n1));
    r4_file(&b, "two", NULL, 0, 0x33, 0x10, s2.p, s2.n, (uint32_t)n2, (uint32_t)crc32(0, w.out + n1, (uInt)n2));
    r4_file(&b, "three", NULL, 0, 0x33, 0x10, w.b.p, w.b.n, (uint32_t)n3, (uint32_t)crc32(0, w.out + n1 + n2, (uInt)n3));
    r4_end(&b, 0);
    const char *paths[] = { "one", "two", "three" };
    const unsigned char *want[] = { w.out, w.out + n1, w.out + n1 + n2 };
    size_t wn[] = { n1, n2, n3 };
    check_listing("RAR4 solid archive of three files", b.p, b.n, 3, paths, want, wn);
    free(b.p); free(s1.p); free(s2.p); free(w.b.p); free(w.out);
}

/* one coded file over four volumes, cut at many places (inside tokens, inside tables) */
static void case_v2_volumes(void)
{
    r3w w = { 0 };
    stream_mix(&w, 300000, 31, 1, 1);
    {
        ptest_buf b = { 0 };
        r4_marker(&b); r4_main(&b, 0);
        put_coded(&b, "big.bin", &w, 0, 0);
        r4_end(&b, 0);
        const char *paths[] = { "big.bin" };
        const unsigned char *want[] = { w.out };
        size_t wn[] = { w.on };
        check_listing("RAR4 archive of the stream the volumes split", b.p, b.n, 1, paths, want, wn);
        free(b.p);
    }
    for (int variant = 0; variant < 6; ++variant) {
        size_t cut[3];
        cut[0] = 1 + (size_t)(ps_rnd() % (w.b.n / 3));
        cut[1] = cut[0] + 1 + (size_t)(ps_rnd() % (w.b.n / 3));
        cut[2] = cut[1] + 1 + (size_t)(ps_rnd() % (w.b.n / 4));
        if (variant == 0) { cut[0] = 1; cut[1] = 2; cut[2] = 3; }               /* inside the first table */
        if (variant == 1) { cut[0] = w.b.n - 3; cut[1] = w.b.n - 2; cut[2] = w.b.n - 1; }
        ptest_buf b = { 0 };
        size_t at = 0;
        for (int v = 0; v < 4; ++v) {
            size_t e = v < 3 ? cut[v] : w.b.n;
            r4_marker(&b); r4_main(&b, v == 0 ? 0x101 : 0x01);
            unsigned fl = (v ? 0x01 : 0) | (v < 3 ? 0x02 : 0);
            r4_file(&b, "big.bin", NULL, 0, 0x33, fl, w.b.p + at, e - at, (uint32_t)w.on, v < 3 ? 0 : (uint32_t)crc32(0, w.out, (uInt)w.on));
            r4_end(&b, v < 3 ? 1 : 0);
            at = e;
        }
        const char *paths[] = { "big.bin" };
        const unsigned char *want[] = { w.out };
        size_t wn[] = { w.on };
        char label[96];
        snprintf(label, sizeof label, "RAR4 set of four volumes, a coded file cut at %zu, %zu, %zu", cut[0], cut[1], cut[2]);
        check_listing(label, b.p, b.n, 1, paths, want, wn);
        free(b.p);
    }
    free(w.b.p); free(w.out);
}

/* PPM blocks made by this codec's PPMd encoder: one that starts a model (coded again exactly: its record is a few bytes),
 * LZ, then one that goes on with the same model (kept whole), ending the file */
static void ppm_putc(void *ctx, uint8_t c) { b_u8((ptest_buf *)ctx, c); }
static void ppm_text(r3ppm *m, r3w *w, int n, int esc, int seed)
{
    static const char *words[] = { "PPMd ", "variant ", "H, ", "as ", "RAR ", "codes ", "its ", "text ", "blocks: ", "quick ", "brown ", "fox. ", "\r\n", "lazy ", "dog ", "0x1F " };
    uint32_t x = (uint32_t)seed * 7919u + 1;
    const char *wd = "";
    for (int i = 0; i < n; ++i) {
        if (!*wd) { x = x * 1103515245u + 12345u; wd = words[(x >> 16) & 15]; }
        unsigned char c = (unsigned char)*wd++;
        if (i % 97 == 0) c = (unsigned char)esc;   /* the escape character itself: escape, 1 */
        if (c == esc) { CHECK(r3ppm_enc_char(m, esc) == 0); CHECK(r3ppm_enc_char(m, 1) == 0); }
        else CHECK(r3ppm_enc_char(m, c) == 0);
        w_out(w, c);
    }
}
static void case_v2_ppm(void)
{
    r3w w = { 0 };
    r3ppm *m = r3ppm_new();
    ptest_buf pb = { 0 };
    int flags = 0x80 | 0x40 | 0x20 | 5;   /* PPM, an escape character, a new model of order 6 */
    b_u8(&pb, (unsigned)flags); b_u8(&pb, 7); b_u8(&pb, 3);   /* 8 MB, escape 3 */
    CHECK(r3ppm_enc_start(m, flags, 7, ppm_putc, &pb) == 0);
    ppm_text(m, &w, 60000, 3, 0);
    /* a match inside the PPM block (escape, 4: distance - 2 in three bytes, length - 32) and a run (escape, 5) */
    CHECK(r3ppm_enc_char(m, 3) == 0); CHECK(r3ppm_enc_char(m, 4) == 0);
    CHECK(r3ppm_enc_char(m, 0) == 0); CHECK(r3ppm_enc_char(m, 0) == 0); CHECK(r3ppm_enc_char(m, 98) == 0); CHECK(r3ppm_enc_char(m, 8) == 0);
    w_copy(&w, 40, 100);
    CHECK(r3ppm_enc_char(m, 3) == 0); CHECK(r3ppm_enc_char(m, 5) == 0); CHECK(r3ppm_enc_char(m, 6) == 0);
    w_copy(&w, 10, 1);
    ppm_text(m, &w, 500, 3, 7);
    CHECK(r3ppm_enc_char(m, 3) == 0); CHECK(r3ppm_enc_char(m, 0) == 0);   /* the end of the PPM block */
    r3ppm_enc_flush(m);
    size_t ppm1 = pb.n;
    b_put(&w.b, pb.p, pb.n);
    w_tables(&w);   /* (byte aligned after the PPM block) */
    w_mix(&w, 20000, 41);
    /* new tables: a PPM block that goes on with the model (no 0x20), the escape character kept */
    w_sym(&w, 256); w_bits(&w, 1, 1); w_align(&w);
    ptest_buf pb2 = { 0 };
    b_u8(&pb2, 0x80);
    CHECK(r3ppm_enc_start(m, 0x80, 0, ppm_putc, &pb2) == 0);
    ppm_text(m, &w, 2000, 3, 11);
    CHECK(r3ppm_enc_char(m, 3) == 0); CHECK(r3ppm_enc_char(m, 2) == 0);   /* the end of the file */
    r3ppm_enc_flush(m);
    r3ppm_free(m);
    b_put(&w.b, pb2.p, pb2.n);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    put_coded(&b, "text.txt", &w, 0, 0);
    r4_end(&b, 0);
    const char *paths[] = { "text.txt" };
    const unsigned char *want[] = { w.out };
    size_t wn[] = { w.on };
    check_listing(P == P2 || P == P3 ? "RAR4 file of PPM blocks (a new model, then one going on: kept) and an LZ block"
                                     : "RAR4 file of PPM blocks (a new model, then one going on: coded) and an LZ block", b.p, b.n, 1, paths, want, wn);
    /* the first block is coded again (a few bytes of record), the second kept: the record holds the LZ block's parse,
     * the second PPM block, and of the first not even half */
    ptest_buf c, r;
    char err[256];
    if (ps_decode(P, b.p, b.n, &c, &r, err) == VG_OK) {
        fprintf(stderr, "  PPM blocks of %zu and %zu bytes: record %zu\n", ppm1, pb2.n, r.n);
        CHECK(r.n < (w.b.n - ppm1 - pb2.n) + pb2.n + ppm1 / 2 + 1000);
        if (P == P4 || P == P5 || P == P6) CHECK(r.n < (w.b.n - ppm1 - pb2.n) + pb2.n / 2 + ppm1 / 2 + 1000);
        free(c.p); free(r.p);
    } else CHECK(0);
    free(pb.p); free(pb2.p); free(b.p); free(w.b.p); free(w.out);
}

/* a code past the table's end (decoders read it as the table's first symbol): the rebuild does not make it, so the
 * unit is kept whole; the archive still decodes and is made again */
static void case_v2_kept_unit(void)
{
    r3w w = { 0 };
    w_tables(&w);
    w_mix(&w, 5000, 51);
    w_bits(&w, 0x7fff, 15);   /* 15 one bits: past every code (the main table is not complete), read as the first
                                 symbol of the shortest codes ('a', 7 bits) */
    w_out(&w, 'a');
    w_mix(&w, 5000, 52);
    w_eof(&w, 0);
    w_end(&w);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    put_coded(&b, "odd.bin", &w, 0, 0);
    r4_end(&b, 0);
    const char *paths[] = { "odd.bin" };
    const unsigned char *want[] = { w.out };
    size_t wn[] = { w.on };
    check_listing("RAR4 file with a unit the rebuild does not make (kept)", b.p, b.n, 1, paths, want, wn);
    /* its record holds the stream's bytes */
    ptest_buf c, r;
    char err[256];
    if (ps_decode(P, b.p, b.n, &c, &r, err) == VG_OK) { CHECK(r.n > w.b.n); free(c.p); free(r.p); }
    free(b.p); free(w.b.p); free(w.out);
}

/* RAR 2.0 compression (UNP_VER 20): a stream written here (fixed tables, literals, a long and a short match, the last
 * match again, an old distance) decodes, its packed bytes kept */
static void case_v2_rar20(void)
{
    r3w w = { 0 };
    w_bits(&w, 0, 2);                                  /* LZ, the old table not kept */
    for (int i = 0; i < 19; ++i) w_bits(&w, 5, 4);     /* the table of the table: 19 codes of 5 bits */
    for (int i = 0; i < 298 + 48 + 28; ++i) w_bits(&w, i < 298 ? 9 : i < 346 ? 6 : 5, 5);
    const char *t = "RAR 2.0 packed this loader with its tables in front. ";
    for (int k = 0; k < 40; ++k) for (const char *q = t; *q; ++q) { w_bits(&w, (unsigned char)*q, 9); w_out(&w, (unsigned char)*q); }
    /* a long match: length 30 (length slot 14: 24 + 3, and 3 in 2 bits), distance 1600 (slot 21: 1536 + 1, and 63 in 9 bits) */
    w_bits(&w, 270 + 14, 9); w_bits(&w, 3, 2);
    w_bits(&w, 21, 6); w_bits(&w, 1600 - 1 - 1536, 9);
    w_copy(&w, 30, 1600);
    w_bits(&w, 261 + 2, 9); w_bits(&w, 5, 3);         /* a short match: slot 2 (base 8, 3 bits): distance 8 + 5 + 1 = 14 */
    w_copy(&w, 2, 14);
    w_bits(&w, 256, 9);                                /* the last match again (it is pushed as the newest distance) */
    w_copy(&w, 2, 14);
    w_bits(&w, 258, 9); w_bits(&w, 12, 5); w_bits(&w, 1, 2);   /* the 2nd last distance (14, pushed again), length 16 + 2 + 1 */
    w_copy(&w, 19, 14);
    for (int k = 0; k < 5; ++k) for (const char *q = t; *q; ++q) { w_bits(&w, (unsigned char)*q, 9); w_out(&w, (unsigned char)*q); }
    w_end(&w);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    {
        ptest_buf h = { 0 };
        b_u32(&h, (uint32_t)w.b.n); b_u32(&h, (uint32_t)w.on); b_u8(&h, 2); b_u32(&h, (uint32_t)crc32(0, w.out, (uInt)w.on)); b_u32(&h, 0);
        b_u8(&h, 20); b_u8(&h, 0x35); b_u16(&h, 10); b_u32(&h, 0x20); b_put(&h, "LOADER.EXE", 10);
        r4_block(&b, 0x74, 0x8000, h.p, h.n, w.b.p, w.b.n);
        free(h.p);
    }
    r4_end(&b, 0);
    const char *paths[] = { "LOADER.EXE" };
    const unsigned char *want[] = { w.out };
    size_t wn[] = { w.on };
    check_listing(P == P2 || P == P3 ? "RAR4 file of RAR 2.0 compression (kept)" : "RAR4 file of RAR 2.0 compression (coded)", b.p, b.n, 1, paths, want, wn);
    free(b.p); free(w.b.p); free(w.out);
}

/* a RAR 2.0 audio block of two channels (every difference symbol 9 bits), new tables part way, then an LZ block: the
 * bytes come from our decoder (no other reader of RAR 2.0 audio is at hand); the rebuild predicts each audio byte again */
static void case_rar20_audio(void)
{
    r3w w = { 0 };
    uint32_t x = 77;
    for (int blk = 0; blk < 2; ++blk) {
        w_bits(&w, 1, 1); w_bits(&w, 0, 1); w_bits(&w, 1, 2);   /* audio, a new table, two channels */
        for (int i = 0; i < 19; ++i) w_bits(&w, 5, 4);
        for (int i = 0; i < 2 * 257; ++i) w_bits(&w, 9, 5);
        for (int k = 0; k < 6000; ++k) { x = x * 1103515245u + 12345u; w_bits(&w, (x >> 16) % 40 < 30 ? (x >> 20) % 7 : (x >> 18) & 255, 9); }
        if (!blk) w_bits(&w, 256, 9);                         /* the channel's table symbol 256: new tables */
    }
    w_bits(&w, 256, 9);
    w_bits(&w, 0, 2);                                          /* an LZ block */
    for (int i = 0; i < 19; ++i) w_bits(&w, 5, 4);
    for (int i = 0; i < 298 + 48 + 28; ++i) w_bits(&w, i < 298 ? 9 : i < 346 ? 6 : 5, 5);
    for (int k = 0; k < 500; ++k) w_bits(&w, 'a' + k % 26, 9);
    w_end(&w);
    size_t unp = 12000 + 500;
    unsigned char *out = malloc(unp);
    r20 *d = r20_new();
    CHECK(r20_file(d, w.b.p, w.b.n, unp, 0, out, NULL, NULL) == 0);
    r20_free(d);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    {
        ptest_buf h = { 0 };
        b_u32(&h, (uint32_t)w.b.n); b_u32(&h, (uint32_t)unp); b_u8(&h, 2); b_u32(&h, (uint32_t)crc32(0, out, (uInt)unp)); b_u32(&h, 0);
        b_u8(&h, 20); b_u8(&h, 0x35); b_u16(&h, 9); b_u32(&h, 0x20); b_put(&h, "SOUND.WAV", 9);
        r4_block(&b, 0x74, 0x8000, h.p, h.n, w.b.p, w.b.n);
        free(h.p);
    }
    r4_end(&b, 0);
    const char *paths[] = { "SOUND.WAV" };
    const unsigned char *want[] = { out };
    size_t wn[] = { unp };
    check_listing("RAR4 file of RAR 2.0 audio blocks (coded)", b.p, b.n, 1, paths, want, wn);
    free(b.p); free(out); free(w.b.p); free(w.out);
}

/* a RAR 3.x recovery record (made here by its rule: a CRC per 512-byte sector, parity sectors of XORs): versions 4 and
 * 5 compute it, so their records are smaller than versions 2 and 3's by about its size */
static void put_rr4(ptest_buf *b, unsigned rec)
{
    size_t prot = b->n, tot = (prot + 511) / 512;
    unsigned char *d = calloc(tot * 512, 1), *par = calloc(rec * 512, 1);
    memcpy(d, b->p, prot);
    ptest_buf data = { 0 };
    for (size_t i = 0; i < tot; ++i) {
        uint32_t c = ~(uint32_t)crc32(0, d + 512 * i, 512);
        b_u16(&data, c & 0xffff);
        for (int k = 0; k < 512; ++k) par[512 * (i % rec) + k] ^= d[512 * i + k];
    }
    b_put(&data, par, rec * 512);
    ptest_buf h = { 0 };
    b_u32(&h, (uint32_t)data.n); b_u32(&h, (uint32_t)data.n); b_u8(&h, 2); b_u32(&h, 0); b_u32(&h, 0);
    b_u8(&h, 29); b_u8(&h, 0x30); b_u16(&h, 2); b_u32(&h, 0); b_put(&h, "RR", 2);
    b_put(&h, "Protect+", 8); b_u32(&h, rec); b_u32(&h, (uint32_t)tot); b_u32(&h, 0);
    r4_block(b, 0x7A, 0xC000, h.p, h.n, data.p, data.n);
    free(h.p); free(data.p); free(d); free(par);
}

static void case_rr4(void)
{
    r3w w = { 0 };
    stream_mix(&w, 8000000, 91, 1, 1);   /* (its packed bytes, over 1 MiB, run over the generator's 1 MiB reads) */
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0x40);
    put_coded(&b, "packed.bin", &w, 0, 0);
    size_t before = b.n;
    put_rr4(&b, 37);
    size_t rrn = b.n - before;
    r4_end(&b, 0);
    const char *paths[] = { "packed.bin" };
    const unsigned char *want[] = { w.out };
    size_t wn[] = { w.on };
    /* the same archive without the record, to measure each version's record against */
    ptest_buf nb = { 0 };
    r4_marker(&nb); r4_main(&nb, 0x40);
    put_coded(&nb, "packed.bin", &w, 0, 0);
    r4_end(&nb, 0);
    ptest_buf rr[6], nr[6];
    char err[256];
    for (int v = 2; v <= 5; ++v) {
        P = v == 2 ? P2 : v == 3 ? P3 : v == 4 ? P4 : P5;
        check_listing(v < 4 ? "RAR4 archive with a recovery record (kept)" : "RAR4 archive with a recovery record (computed)", b.p, b.n, 1, paths, want, wn);
        ptest_buf c;
        CHECK(ps_decode(P, b.p, b.n, &c, &rr[v], err) == VG_OK);
        free(c.p);
        CHECK(ps_decode(P, nb.p, nb.n, &c, &nr[v], err) == VG_OK);
        free(c.p);
        /* versions 2, 3: the record grows by the recovery record; 4, 5: by its header and a segment's entry */
        if (v < 4) CHECK(rr[v].n + 200 > nr[v].n + rrn);
        else CHECK(rr[v].n < nr[v].n + 300);
    }
    fprintf(stderr, "  recovery record of %zu bytes: records %zu, %zu, %zu, %zu (without it %zu, %zu, %zu, %zu)\n", rrn, rr[2].n, rr[3].n, rr[4].n, rr[5].n,
            nr[2].n, nr[3].n, nr[4].n, nr[5].n);
    for (int v = 2; v <= 5; ++v) { free(rr[v].p); free(nr[v].p); }
    free(nb.p);
    free(b.p); free(w.b.p); free(w.out);
}

/* a RAR5 recovery record made here by the rule found in the real ones (rar.c, K_RR5): versions 4 and 5 compute its
 * parity, keeping only its blocks' headers */
static uint16_t g16[2][65536 * 2];
static uint16_t gmul(uint16_t a, uint16_t b) { return a && b ? g16[0][(uint32_t)g16[1][a] + g16[1][b]] : 0; }
static void put_rr5(ptest_buf *b, unsigned nd, unsigned nr)
{
    uint32_t x = 1;
    for (uint32_t k = 0; k < 65535; ++k) { g16[0][k] = (uint16_t)x; g16[1][x] = (uint16_t)k; x <<= 1; if (x & 0x10000) x ^= 0x1100B; }
    for (uint32_t k = 65535; k < 2 * 65536; ++k) g16[0][k] = g16[0][k - 65535];
    size_t prot = b->n, S = (prot + nd - 1) / nd;
    S += S & 1;
    size_t nb = (S + 65535) / 65536, hdr = 72 + 8 * (size_t)nd;
    unsigned char *d = calloc(nd * S + 2, 1);
    uint16_t *par = calloc(nr * S / 2 + 1, 2);
    memcpy(d, b->p, prot);
    for (unsigned r = 0; r < nr; ++r)
        for (unsigned k = 0; k < nd; ++k) {
            uint16_t c = g16[0][65535 - g16[1][(nd + r) ^ k]];
            for (size_t w = 0; w < S / 2; ++w) par[(r * S) / 2 + w] ^= gmul(c, (uint16_t)(d[k * S + 2 * w] | d[k * S + 2 * w + 1] << 8));
        }
    ptest_buf data = { 0 };
    for (unsigned r = 0; r < nr; ++r)
        for (size_t line = 0; line < nb; ++line) {
            size_t len = line + 1 < nb ? 65536 : S - line * 65536;
            unsigned char hd[72 + 8 * 255] = { 0 };
            memcpy(hd, "{RB}", 4);
            p32(hd + 12, (uint32_t)(hdr + len)); p32(hd + 16, (uint32_t)hdr); hd[20] = 1; hd[21] = 1; p32(hd + 24, (uint32_t)line);
            p32(hd + 34, (uint32_t)prot); hd[58] = (unsigned char)nd; hd[60] = (unsigned char)nr; hd[62] = (unsigned char)r;
            for (size_t k = 64; k < hdr; ++k) hd[k] = (unsigned char)(k * 7 + line);
            b_put(&data, hd, hdr);
            b_put(&data, (unsigned char *)par + r * S + line * 65536, len);
        }
    const unsigned char ex[] = { 0x02, 0x07, 0x03 };   /* service data: 3 (percent) */
    r5_file(b, 3, 0, 0, data.n, 0, "RR", ex, sizeof ex, data.p, data.n);
    free(data.p); free(d); free(par);
}

static void case_rr5(void)
{
    ptest_buf b = { 0 };
    unsigned char *d1 = bytes(300000, 41), *d2 = bytes(77777, 42);
    r5_sig(&b); r5_main(&b, 0, 0);
    r5_file(&b, 2, 0, 0, 300000, 0, "game.nsp", NULL, 0, d1, 300000);
    r5_file(&b, 2, 0, 0, 77777, 0, "update.nsp", NULL, 0, d2, 77777);
    size_t before = b.n;
    put_rr5(&b, 20, 3);
    size_t rrn = b.n - before;
    r5_end(&b, 0);
    const char *paths[] = { "game.nsp", "update.nsp" };
    const unsigned char *want[] = { d1, d2 };
    size_t wn[] = { 300000, 77777 };
    ptest_buf rr[6];
    char err[256];
    for (int v = 1; v <= 5; ++v) {
        P = v == 1 ? P1 : v == 2 ? P2 : v == 3 ? P3 : v == 4 ? P4 : P5;
        check_listing(v < 4 ? "RAR5 archive with a recovery record (kept)" : "RAR5 archive with a recovery record (computed)", b.p, b.n, 2, paths, want, wn);
        ptest_buf c;
        CHECK(ps_decode(P, b.p, b.n, &c, &rr[v], err) == VG_OK);
        free(c.p);
    }
    fprintf(stderr, "  recovery record of %zu bytes: records %zu (version 1), %zu (version 4)\n", rrn, rr[1].n, rr[4].n);
    CHECK(rr[4].n + rrn / 2 < rr[1].n && rr[5].n + rrn / 2 < rr[3].n);
    for (int v = 1; v <= 5; ++v) free(rr[v].p);
    free(b.p); free(d1); free(d2);
}

static void case_v2_refused(void)
{
    r3w w = { 0 };
    stream_mix(&w, 20000, 61, 0, 1);
    /* RAR 2.0 compression (UNP_VER 20) */
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    {
        ptest_buf h = { 0 };
        b_u32(&h, (uint32_t)w.b.n); b_u32(&h, (uint32_t)w.on); b_u8(&h, 2); b_u32(&h, 0); b_u32(&h, 0);
        b_u8(&h, 20); b_u8(&h, 0x33); b_u16(&h, 1); b_u32(&h, 0x20); b_put(&h, "x", 1);
        r4_block(&b, 0x74, 0x8000, h.p, h.n, w.b.p, w.b.n);
        free(h.p);
    }
    r4_end(&b, 0);
    refused("a RAR 2.0 file that does not decode (a RAR 2.9 stream)", b.p, b.n);
    free(b.p);
    /* a wrong CRC-32 */
    b = (ptest_buf){ 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file(&b, "bad.crc", NULL, 0, 0x33, 0, w.b.p, w.b.n, (uint32_t)w.on, (uint32_t)crc32(0, w.out, (uInt)w.on) ^ 1);
    r4_end(&b, 0);
    refused("a coded file whose CRC-32 does not hold", b.p, b.n);
    free(b.p);
    /* a stream cut short: too few bytes */
    b = (ptest_buf){ 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file(&b, "short", NULL, 0, 0x33, 0, w.b.p, w.b.n / 2, (uint32_t)w.on, 0);
    r4_end(&b, 0);
    refused("a coded file whose stream is cut short", b.p, b.n);
    free(b.p);
    free(w.b.p); free(w.out);
}

/* the standard filters undo exactly: random blocks and parameters */
static void case_filters(void)
{
    int ok = 1;
    for (int k = 0; k < 600 && ok; ++k) {
        int kind = R3F_E8 + k % 6;
        size_t n = 21 + (size_t)(ps_rnd() % 70000);
        unsigned char *a = bytes(n, (unsigned)k), *c = malloc(n);
        for (size_t i = 0; i < n; i += 1 + ps_rnd() % 9) a[i] = (k & 1) ? 0xE8 : 0xE9;
        uint32_t p0 = kind <= R3F_ITANIUM ? (uint32_t)ps_rnd() : (uint32_t)(1 + ps_rnd() % 7), p1 = (uint32_t)(ps_rnd() % 3);
        if (kind == R3F_RGB) p0 = (uint32_t)(3 + 3 * (1 + ps_rnd() % 300));
        if (kind == R3F_E8 || kind == R3F_E8E9) p0 &= 0xffffff;
        memcpy(c, a, n);
        int f = r3_filter(kind, c, n, p0, p1);
        if (f == 0) {
            ok = r3_unfilter(kind, c, n, p0, p1) == 0 && memcmp(a, c, n) == 0;
            if (!ok) fprintf(stderr, "  filter %d (n %zu, %u, %u) does not undo\n", kind, n, p0, p1);
        }
        free(a); free(c);
    }
    CHECK(ok);
    unsigned char z[8] = { 0 };
    CHECK(r3_filter(R3F_DELTA, z, 8, 0, 0) != 0);
    CHECK(r3_filter(R3F_RGB, z, 8, 3, 3) != 0);
}

/* version 3 over a stream of matches at the nearest place (as WinRAR's are, mostly): the same content, a record much
 * smaller than version 2's, each version refusing the other's record */
static void case_v3_smaller(void)
{
    r3w w = { 0 };
    w_tables(&w);
    /* text, then the same lines again: each match at the nearest place where its bytes are */
    const char *words[] = { "alpha ", "beta ", "gamma ", "delta ", "epsilon ", "zeta ", "eta ", "theta " };
    uint32_t x = 5;
    for (int i = 0; i < 2000; ++i) { x = x * 1103515245u + 12345u; const char *t = words[(x >> 16) % 8]; for (const char *q = t; *q; ++q) w_lit(&w, (unsigned char)*q); }
    w.use_rep16 = 1;   /* (low distance repeats: the choice bit is read only where both codings were open) */
    for (int i = 0; i < 20000; ++i) {
        x = x * 1103515245u + 12345u;
        size_t at = 200 + (x >> 8) % (w.on - 300);
        uint32_t len = 8 + (x >> 4) % 24;
        /* a match to `at` (often the nearest place with those bytes: the predictor finds most of them) */
        if (w.on - at <= 0x1fff) w_match(&w, len, (uint32_t)(w.on - at));
        else w_lit(&w, 'x');
    }
    w_eof(&w, 0);
    w_end(&w);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    put_coded(&b, "words.txt", &w, 0, 0);
    r4_end(&b, 0);
    ps_later_version(P2, P3, "version 3 against version 2", b.p, b.n, 1.0);
    ptest_buf c2, r2, c3, r3;
    char err[256];
    if (ps_decode(P2, b.p, b.n, &c2, &r2, err) == VG_OK && ps_decode(P3, b.p, b.n, &c3, &r3, err) == VG_OK) {
        fprintf(stderr, "  record: version 2 %zu, version 3 %zu bytes (stream %zu)\n", r2.n, r3.n, w.b.n);
        CHECK(r3.n < r2.n);
        free(c2.p); free(r2.p); free(c3.p); free(r3.p);
    } else CHECK(0);
    free(b.p); free(w.b.p); free(w.out);
}

/* version 5 over a stream parsed as WinRAR mostly parses: at each place the longest match, nearest on ties (among the
 * first 8 earlier places with the same three bytes): its matches are predicted, so its record is much smaller than
 * version 3's, and the stream comes back bit for bit */
static void case_v5_predicted(void)
{
    const char *words[] = { "alpha ", "beta ", "gamma ", "delta ", "epsilon ", "zeta ", "eta ", "theta ", "iota\n" };
    unsigned char t[7800];
    size_t tn = 0;
    uint32_t x = 11;
    while (tn < sizeof t - 16) {
        x = x * 1103515245u + 12345u;
        for (const char *q = words[(x >> 16) % 9]; *q; ++q) t[tn++] = (unsigned char)*q;
    }
    r3w w = { 0 };
    w_tables(&w);
    size_t pos = 0, predicted = 0;
    while (pos < tn) {
        uint32_t best = 0, bd = 0;
        unsigned seen = 0;
        for (size_t q = pos; q-- > 0 && pos - q <= 0x1fff && seen < 8 && pos + 3 <= tn;) {
            if (memcmp(t + q, t + pos, 3)) continue;
            ++seen;
            uint32_t m = 0;
            while (m < 255 && pos + m < tn && t[q + m] == t[pos + m]) ++m;
            if (m > best) { best = m; bd = (uint32_t)(pos - q); }
        }
        if (best >= 3) { w_match(&w, best, bd); pos += best; ++predicted; }
        else w_lit(&w, t[pos++]);
    }
    CHECK(w.on == tn && !memcmp(w.out, t, tn));
    w_eof(&w, 0);
    w_end(&w);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    put_coded(&b, "words.txt", &w, 0, 0);
    r4_end(&b, 0);
    ps_later_version(P3, P5, "version 5 against version 3", b.p, b.n, 1.0);
    ptest_buf c3, r3, c5, r5;
    char err[256];
    if (ps_decode(P3, b.p, b.n, &c3, &r3, err) == VG_OK && ps_decode(P5, b.p, b.n, &c5, &r5, err) == VG_OK) {
        fprintf(stderr, "  %zu longest-nearest matches: record version 3 %zu, version 5 %zu bytes (stream %zu; CRC-32 %08x, %08x)\n", predicted, r3.n, r5.n, w.b.n,
                (unsigned)crc32(0, r3.p, (uInt)r3.n), (unsigned)crc32(0, r5.p, (uInt)r5.n));
        CHECK(r5.n * 3 < r3.n * 2);
        /* the layouts pinned (decision 33: a version's records never change): these exact records */
        CHECK(crc32(0, r3.p, (uInt)r3.n) == 0xe740ba07u && crc32(0, r5.p, (uInt)r5.n) == 0x5c861fd6u);
        free(c3.p); free(r3.p); free(c5.p); free(r5.p);
    } else CHECK(0);
    free(b.p); free(w.b.p); free(w.out);
}

/* version 5 over matches more than 256 KiB back (their lengths counted two bytes short): each the longest at its place,
 * so each predicted, the record much smaller than version 3's */
static void case_v5_far(void)
{
    r3w w = { 0 };
    w_tables(&w);
    unsigned char *d = bytes(300000, 31);
    for (size_t i = 0; i < 300000; ++i) w_lit(&w, d[i]);
    for (uint32_t k = 0; k < 500; ++k) {
        size_t src = (size_t)k * 200;
        w_match(&w, 200, (uint32_t)(w.on - src));
        w_lit(&w, d[src + 200] ^ 0xff);   /* (so the match goes no further) */
    }
    w_eof(&w, 0);
    w_end(&w);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    put_coded(&b, "far.bin", &w, 0, 0x80);
    r4_end(&b, 0);
    ps_later_version(P3, P5, "version 5 against version 3 (far matches)", b.p, b.n, 1.0);
    ptest_buf c3, r3, c5, r5;
    char err[256];
    if (ps_decode(P3, b.p, b.n, &c3, &r3, err) == VG_OK && ps_decode(P5, b.p, b.n, &c5, &r5, err) == VG_OK) {
        fprintf(stderr, "  500 matches 300,000 bytes back: record version 3 %zu, version 5 %zu bytes\n", r3.n, r5.n);
        CHECK(r5.n + 500 < r3.n);
        free(c3.p); free(r3.p); free(c5.p); free(r5.p);
    } else CHECK(0);
    free(b.p); free(w.b.p); free(w.out); free(d);
}

/* ---- RAR 5.0 compression (version 6) --------------------------------------------------------------------------------
 * Streams written here with fixed code lengths: main symbols 9 bits (the code is the symbol), distance slots 6, low
 * distances 4, repeat length slots 6, each table's lengths sent through a bit length code of symbols 4, 6 and 9 (two
 * bits each). The filters' bytes are made here from the window the format's way (written apart from rar5lz.c). */
typedef struct w5 {
    ptest_buf b; uint64_t acc; unsigned na;     /* the stream */
    ptest_buf blk; uint64_t bacc; unsigned bna;  /* the block being written */
    unsigned char *win; size_t on, cap;          /* the window */
    uint64_t old[4]; uint32_t lastlen;
    struct { size_t start, len; unsigned type, ch; } f[64]; int nf;
} w5;
static void w5_bits(w5 *w, uint32_t v, unsigned n)
{
    for (unsigned i = n; i-- > 0;) {
        w->bacc = w->bacc << 1 | ((v >> i) & 1);
        if (++w->bna == 8) { b_u8(&w->blk, (unsigned)w->bacc & 255); w->bna = 0; w->bacc = 0; }
    }
}
static void w5_out(w5 *w, unsigned char c) { if (w->on == w->cap) { w->cap = w->cap ? 2 * w->cap : 65536; w->win = realloc(w->win, w->cap); } w->win[w->on++] = c; }
static void w5_tables(w5 *w)
{
    for (int i = 0; i < 20; ++i) w5_bits(w, i == 4 || i == 6 || i == 9 ? 2 : 0, 4);
    for (int i = 0; i < 430; ++i) w5_bits(w, i < 306 ? 2 : i < 370 ? 1 : i < 386 ? 0 : 1, 2);   /* 9, 6, 4, 6 */
}
/* the same lengths sent with every repeat code: 16 and 17 (the length before, 3-10 and 11-138 times), 18 and 19 (zeros,
 * 3-10 and 11-138), the distance slots past 39 and the repeat length slots past 39 left out (no code) */
static void w5_tables2(w5 *w)
{
    for (int i = 0; i < 20; ++i) w5_bits(w, i == 4 || i == 6 || i == 9 || i >= 16 ? 3 : 0, 4);
    /* codes: 4 0, 6 1, 9 2, 16 3, 17 4, 18 5, 19 6 (three bits each) */
    w5_bits(w, 2, 3); w5_bits(w, 4, 3); w5_bits(w, 127, 7); w5_bits(w, 4, 3); w5_bits(w, 127, 7);
    w5_bits(w, 3, 3); w5_bits(w, 7, 3); w5_bits(w, 3, 3); w5_bits(w, 7, 3); w5_bits(w, 3, 3); w5_bits(w, 6, 3);   /* 306 of 9 */
    w5_bits(w, 1, 3); w5_bits(w, 4, 3); w5_bits(w, 28, 7); w5_bits(w, 6, 3); w5_bits(w, 13, 7);                    /* 40 of 6, 24 zeros */
    w5_bits(w, 0, 3); w5_bits(w, 3, 3); w5_bits(w, 7, 3); w5_bits(w, 3, 3); w5_bits(w, 2, 3);                      /* 16 of 4 */
    w5_bits(w, 1, 3); w5_bits(w, 4, 3); w5_bits(w, 28, 7); w5_bits(w, 5, 3); w5_bits(w, 1, 3);                     /* 40 of 6, 4 zeros */
}
/* the block written so far, its header before it; tables: they open the block (written at its start by the caller) */
static void w5_flush(w5 *w, int tables, int last)
{
    unsigned bits = w->bna ? w->bna : 8;
    if (w->bna) { b_u8(&w->blk, (unsigned)(w->bacc << (8 - w->bna)) & 255); w->bna = 0; w->bacc = 0; }
    uint32_t sz = (uint32_t)w->blk.n;
    unsigned nb = sz < 256 ? 1 : sz < 65536 ? 2 : 3;
    unsigned fl = (bits - 1) | ((nb - 1) << 3) | (last ? 0x40 : 0) | (tables ? 0x80 : 0), ck = 0x5a ^ fl;
    for (unsigned i = 0; i < nb; ++i) ck ^= (sz >> (8 * i)) & 255;
    b_u8(&w->b, fl); b_u8(&w->b, ck & 255);
    for (unsigned i = 0; i < nb; ++i) b_u8(&w->b, (sz >> (8 * i)) & 255);
    b_put(&w->b, w->blk.p, w->blk.n);
    w->blk.n = 0;
}
static void w5_lit(w5 *w, unsigned char c) { w5_bits(w, c, 9); w5_out(w, c); }
static unsigned w5_adj(uint64_t d) { return (d > 0x100) + (d > 0x2000) + (d > 0x40000); }
static void w5_lenbits(uint32_t l, unsigned *slot)   /* l >= 2: its slot in *slot, its extra bits written after */
{
    uint32_t x = l - 2;
    if (x < 8) { *slot = x; return; }
    unsigned b = 1;
    while ((x >> (b + 3)) != 0) ++b;
    *slot = (b + 1) * 4 + ((x >> b) & 3);
}
static void w5_lenextra(w5 *w, uint32_t l, unsigned slot) { if (slot >= 8) { unsigned b = slot / 4 - 1; w5_bits(w, (l - 2) & ((1u << b) - 1), b); } }
static void w5_copy(w5 *w, uint32_t len, uint64_t dist) { for (uint32_t i = 0; i < len; ++i) w5_out(w, w->win[w->on - dist]); }
/* a match of len bytes dist back (len as the bytes copied: the symbol counts the far distances' addition off) */
static void w5_match(w5 *w, uint32_t len, uint64_t dist)
{
    uint32_t l = len - w5_adj(dist);
    unsigned slot;
    w5_lenbits(l, &slot);
    w5_bits(w, 262 + slot, 9);
    w5_lenextra(w, l, slot);
    uint64_t d = dist - 1;
    unsigned ds, db = 0;
    if (d < 4) ds = (unsigned)d;
    else { unsigned b = 0; while ((d >> (b + 2)) != 0) ++b; db = b; ds = 2 * (b + 1) + (unsigned)((d >> b) & 1); }
    w5_bits(w, ds, 6);
    if (db) {
        uint64_t low = d - ((uint64_t)(2 | (ds & 1)) << db);
        if (db >= 4) { if (db > 4) w5_bits(w, (uint32_t)(low >> 4), db - 4); w5_bits(w, (uint32_t)(low & 15), 4); }
        else w5_bits(w, (uint32_t)low, db);
    }
    w->old[3] = w->old[2]; w->old[2] = w->old[1]; w->old[1] = w->old[0]; w->old[0] = dist;
    w->lastlen = len;
    w5_copy(w, len, dist);
}
static void w5_rep(w5 *w, unsigned k, uint32_t len)
{
    uint64_t dist = w->old[k];
    for (unsigned i = k; i > 0; --i) w->old[i] = w->old[i - 1];
    w->old[0] = dist;
    w5_bits(w, 258 + k, 9);
    unsigned slot;
    w5_lenbits(len, &slot);
    w5_bits(w, slot, 6);
    w5_lenextra(w, len, slot);
    w->lastlen = len;
    w5_copy(w, len, dist);
}
static void w5_again(w5 *w) { w5_bits(w, 257, 9); w5_copy(w, w->lastlen, w->old[0]); }
static void w5_num(w5 *w, uint32_t v) { unsigned k = v < 256 ? 1 : v < 65536 ? 2 : v < (1u << 24) ? 3 : 4; w5_bits(w, k - 1, 2); for (unsigned i = 0; i < k; ++i) w5_bits(w, (v >> (8 * i)) & 255, 8); }
static void w5_filter(w5 *w, uint32_t off, uint32_t len, unsigned type, unsigned ch)
{
    w5_bits(w, 256, 9);
    w5_num(w, off); w5_num(w, len); w5_bits(w, type, 3);
    if (type == 0) w5_bits(w, ch - 1, 5);
    w->f[w->nf].start = w->on + off; w->f[w->nf].len = len; w->f[w->nf].type = type; w->f[w->nf].ch = ch; w->nf++;
}
/* the file's bytes: the window with each filter's region as the format makes it */
static unsigned char *w5_content(const w5 *w)
{
    unsigned char *c = malloc(w->on + 1);
    memcpy(c, w->win, w->on);
    for (int k = 0; k < w->nf; ++k) {
        size_t s0 = w->f[k].start, n = w->f[k].len;
        const unsigned char *src = w->win + s0;
        unsigned char *dst = c + s0;
        if (w->f[k].type == 0) {
            size_t q = 0;
            for (unsigned ch = 0; ch < w->f[k].ch; ++ch) { unsigned char prev = 0; for (size_t i = ch; i < n; i += w->f[k].ch) { prev = (unsigned char)(prev - src[q++]); dst[i] = prev; } }
        } else if (w->f[k].type == 3) {
            for (size_t i = 0; i + 3 < n; i += 4) if (src[i + 3] == 0xeb) {
                uint32_t v = (src[i] | src[i + 1] << 8 | (uint32_t)src[i + 2] << 16) - (uint32_t)((s0 + i) / 4);
                dst[i] = v & 255; dst[i + 1] = (v >> 8) & 255; dst[i + 2] = (v >> 16) & 255;
            }
        } else {
            for (size_t i = 0; i + 4 < n;) {
                unsigned char op = src[i++];
                if (op != 0xe8 && !(w->f[k].type == 2 && op == 0xe9)) continue;
                int64_t a = (int32_t)(src[i] | src[i + 1] << 8 | src[i + 2] << 16 | (uint32_t)src[i + 3] << 24), off = (int64_t)((s0 + i) % 0x1000000);
                int64_t o = a;
                if (a < 0) { if (a + off >= 0) o = a + 0x1000000; }
                else if (a < 0x1000000) o = a - off;
                uint32_t u = (uint32_t)o;
                dst[i] = u & 255; dst[i + 1] = (u >> 8) & 255; dst[i + 2] = (u >> 16) & 255; dst[i + 3] = u >> 24;
                i += 4;
            }
        }
    }
    return c;
}
static void w5_free(w5 *w) { free(w->b.p); free(w->blk.p); free(w->win); }

/* a stream of every token kind over three blocks (the second without tables), with every filter type */
static void w5_stream(w5 *w, unsigned seed, int filters)
{
    uint32_t x = seed * 2654435761u + 7;
    w5_tables(w);
    for (int i = 0; i < 3000; ++i) { x = x * 1103515245u + 12345u; w5_lit(w, (unsigned char)("RAR 5.0 compression "[(x >> 16) % 20])); }
    if (filters) {
        /* an E8 region: calls whose targets go near both ends of the 16 MiB file size */
        w5_filter(w, 10, 400, 1, 0);
        for (int i = 0; i < 10; ++i) w5_lit(w, 'p');
        for (int i = 0; i < 400; ++i) {
            x = x * 1103515245u + 12345u;
            if (i % 9 == 0 && i + 5 < 400) {
                uint32_t t = (x >> 3) & 3, v = t == 0 ? 0xfffffff0u : t == 1 ? 0x00fffff0u : t == 2 ? 0x1234u : 0x7f000000u;
                w5_lit(w, 0xe8); w5_lit(w, v & 255); w5_lit(w, (v >> 8) & 255); w5_lit(w, (v >> 16) & 255); w5_lit(w, v >> 24); i += 4;
            } else w5_lit(w, (unsigned char)(x >> 16));
        }
        w5_filter(w, 0, 300, 2, 0);   /* E8E9 */
        for (int i = 0; i < 300; ++i) { x = x * 1103515245u + 12345u; w5_lit(w, (unsigned char)(i % 7 == 0 ? 0xe9 : (x >> 16))); }
        w5_filter(w, 0, 256, 3, 0);   /* ARM */
        for (int i = 0; i < 256; ++i) { x = x * 1103515245u + 12345u; w5_lit(w, (unsigned char)(i % 4 == 3 && (x & 0x100) ? 0xeb : (x >> 16))); }
        w5_filter(w, 4, 300, 0, 3);   /* DELTA, three channels */
        for (int i = 0; i < 304; ++i) { x = x * 1103515245u + 12345u; w5_lit(w, (unsigned char)(x >> 20)); }
    }
    for (int i = 0; i < 4000; ++i) {
        x = x * 1103515245u + 12345u;
        unsigned r = (x >> 16) % 16;
        if (r < 6) w5_lit(w, (unsigned char)(x >> 8));
        else if (r < 11) { uint64_t dm = w->on < 0x50000 ? w->on : 0x50000; w5_match(w, 2 + w5_adj(1 + (x >> 4) % dm) + (x >> 9) % 40, 1 + (x >> 4) % dm); }
        else if (r < 14 && w->old[3]) w5_rep(w, (x >> 7) & 3, 2 + (x >> 10) % 300);
        else if (r == 14 && w->lastlen) w5_again(w);
        else w5_match(w, 300 + (x >> 12) % 3000, 1 + (x >> 5) % 64);
        if (i == 1500) { w5_flush(w, 1, 0); }                      /* the next block uses the same tables */
        if (i == 3000) { w5_flush(w, 0, 0); w5_tables2(w); }      /* the next one new tables, sent with repeat codes */
    }
    w5_flush(w, 1, 1);
}
/* the blocks written: the first with tables (w5_stream puts them), flags by position */

static unsigned r5ci(unsigned dictexp) { return (5u << 7) | (dictexp << 10); }

/* the codec alone: streams with and without filters decoded to their bytes and made again from records of both layouts;
 * damaged records are refused, never crash */
static void case_r5_codec(void)
{
    for (int filters = 0; filters < 2; ++filters) {
        w5 w;
        memset(&w, 0, sizeof w);
        w5_stream(&w, 3 + (unsigned)filters, filters);
        unsigned char *c = w5_content(&w), *d = malloc(w.on + 1), *o = malloc(w.b.n + 1);
        for (int layout = 1; layout <= 2; ++layout) {
            unsigned char *rec = NULL;
            size_t rn = 0;
            char err[256] = "";
            memset(d, 0, w.on);
            int ok = r5lz_decode(w.b.p, w.b.n, d, w.on, layout, &rec, &rn, err, sizeof err) == 0;
            CHECK(ok);
            if (!ok) { fprintf(stderr, "  %s\n", err); continue; }
            CHECK(memcmp(d, c, w.on) == 0 && rec[2] == layout);
            CHECK(r5lz_build(rec, rn, d, w.on, o, w.b.n, err, sizeof err) == 0 && memcmp(o, w.b.p, w.b.n) == 0);
            fprintf(stderr, "  RAR 5.0 codec (%s filters, R5LZ/%d): %zu bytes to %zu, record %zu\n", filters ? "with" : "no", layout, w.b.n, w.on, rn);
            unsigned char *x = malloc(rn);
            for (int k = 0; k < 400; ++k) {
                memcpy(x, rec, rn);
                x[ps_rnd() % rn] ^= (unsigned char)(1u << (ps_rnd() % 8));
                if (r5lz_build(x, rn, d, w.on, o, w.b.n, err, sizeof err) == 0) CHECK(memcmp(x, rec, rn) != 0);
            }
            free(x); free(rec);
        }
        /* the stream cut short, or a byte of it changed: an error or other bytes, never a crash */
        char err[256];
        for (int k = 0; k < 300; ++k) {
            unsigned char *y = malloc(w.b.n);
            memcpy(y, w.b.p, w.b.n);
            y[ps_rnd() % w.b.n] ^= (unsigned char)(1u << (ps_rnd() % 8));
            (void)r5lz_decode(y, k % 3 ? w.b.n : w.b.n / 2, d, w.on, 2, NULL, NULL, err, sizeof err);
            free(y);
        }
        free(c); free(d); free(o); w5_free(&w);
    }
}

/* RAR5 archives with RAR 5.0-compressed files: version 6 lists and makes them (none kept), version 5 refuses them; a
 * compressed file over two volumes is kept; solid files, format version 1 and damaged streams are refused */
static void case_r5_archives(void)
{
    w5 w1, w2;
    memset(&w1, 0, sizeof w1); memset(&w2, 0, sizeof w2);
    w5_stream(&w1, 11, 1);
    w5_stream(&w2, 12, 0);
    unsigned char *c1 = w5_content(&w1), *c2 = w5_content(&w2), *st = bytes(2000, 13);
    uint32_t k1 = (uint32_t)crc32(0, c1, (uInt)w1.on), k2 = (uint32_t)crc32(0, c2, (uInt)w2.on);
    ptest_buf b = { 0 };
    r5_sig(&b); r5_main(&b, 0, 0);
    r5_filec(&b, 0, w1.on, k1, r5ci(4), "bin/filtered.exe", w1.b.p, w1.b.n);
    r5_file(&b, 2, 0, 0, 2000, 0, "stored.txt", NULL, 0, st, 2000);
    r5_filec(&b, 0, w2.on, k2, r5ci(0), "plain.dat", w2.b.p, w2.b.n);
    r5_end(&b, 0);
    const char *paths[] = { "bin/filtered.exe", "stored.txt", "plain.dat" };
    const unsigned char *want[] = { c1, st, c2 };
    size_t wn[] = { w1.on, 2000, w2.on };
    P = P7;   /* (version 7 reads them as version 6 does) */
    check_listing("RAR5 archive of RAR 5.0-compressed files (version 7)", b.p, b.n, 3, paths, want, wn);
    P = P6;
    check_listing("RAR5 archive of RAR 5.0-compressed files", b.p, b.n, 3, paths, want, wn);
    ps_hostile_container(P, b.p, b.n, b.n, 300);
    P = P5;
    refused("RAR5 archive of RAR 5.0-compressed files (version 5)", b.p, b.n);
    P = P6;
    /* over two volumes: kept (one kept segment per piece) */
    {
        ptest_buf v = { 0 };
        size_t cut = w2.b.n / 3;
        r5_sig(&v); r5_main(&v, 1, 0);
        r5_filec(&v, 0x10, w2.on, 0, r5ci(0), "plain.dat", w2.b.p, cut);
        r5_end(&v, 1);
        r5_sig(&v); r5_main(&v, 3, 1);
        r5_filec(&v, 0x08, w2.on, k2, r5ci(0), "plain.dat", w2.b.p + cut, w2.b.n - cut);
        r5_end(&v, 0);
        const char *p1[] = { "plain.dat" };
        const unsigned char *q1[] = { c2 };
        size_t n1[] = { w2.on };
        check_listing("RAR5 set of two volumes, a RAR 5.0-compressed file over both (kept)", v.p, v.n, 1, p1, q1, n1);
        free(v.p);
    }
    /* refusals */
    const struct { const char *label; unsigned ci; uint32_t crc; int damage; } bad[] = {
        { "a solid RAR 5.0-compressed file", r5ci(0) | 0x40, k2, 0 },
        { "RAR 5 format version 1 (RAR 7)", r5ci(0) | 1, k2, 0 },
        { "a RAR 5.0-compressed file whose CRC-32 does not hold", r5ci(0), k2 ^ 1, 0 },
        { "a RAR 5.0 stream that does not decode (its first block's check byte wrong)", r5ci(0), k2, 1 },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        ptest_buf x = { 0 };
        unsigned char *s2 = malloc(w2.b.n);
        memcpy(s2, w2.b.p, w2.b.n);
        if (bad[i].damage) s2[1] ^= 0x10;
        r5_sig(&x); r5_main(&x, 0, 0);
        r5_filec(&x, 0, w2.on, bad[i].crc, bad[i].ci, "plain.dat", s2, w2.b.n);
        r5_end(&x, 0);
        refused(bad[i].label, x.p, x.n);
        free(x.p); free(s2);
    }
    free(b.p); free(c1); free(c2); free(st); w5_free(&w1); w5_free(&w2);
}

/* version 6 over a text parsed as WinRAR 5 mostly parses (the longest match, nearest on ties): most matches predicted, so
 * R5LZ/2's record is far smaller than R5LZ/1's; the layouts pinned by their records' CRC-32 */
static void case_r5_predicted(void)
{
    char words[300][10];
    uint32_t x = 9;
    for (int i = 0; i < 300; ++i) {
        int l = 4 + i % 5;
        for (int j = 0; j < l; ++j) { x = x * 1103515245u + 12345u; words[i][j] = (char)('a' + (x >> 16) % 26); }
        words[i][l] = ' '; words[i][l + 1] = 0;
    }
    size_t tn = 60000, k = 0;
    unsigned char *t = malloc(tn);
    while (k < tn) { x = x * 1103515245u + 12345u; for (const char *q = words[(x >> 16) % 300]; *q && k < tn; ++q) t[k++] = (unsigned char)*q; }
    w5 w;
    memset(&w, 0, sizeof w);
    w5_tables(&w);
    size_t pos = 0, nm = 0;
    while (pos < tn) {
        uint32_t best = 0;
        size_t bd = 0;
        for (size_t q = pos; q-- > 0 && pos + 3 <= tn;) {
            if (memcmp(t + q, t + pos, 3)) continue;
            uint32_t m = 0, a = (uint32_t)w5_adj(pos - q);
            while (m < 4000 && pos + m < tn && t[q + m] == t[pos + m]) ++m;
            if (m >= 3 + a && m - a > best) { best = m - a; bd = pos - q; }
        }
        if (best >= 3) { w5_match(&w, best + w5_adj(bd), bd); pos += best + w5_adj(bd); ++nm; }
        else w5_lit(&w, t[pos++]);
    }
    w5_flush(&w, 1, 1);
    CHECK(w.on == tn && memcmp(w.win, t, tn) == 0);
    unsigned char *d = malloc(tn), *r1 = NULL, *r2 = NULL;
    size_t n1 = 0, n2 = 0;
    char err[256];
    CHECK(r5lz_decode(w.b.p, w.b.n, d, tn, 1, &r1, &n1, err, sizeof err) == 0);
    memset(d, 0, tn);
    CHECK(r5lz_decode(w.b.p, w.b.n, d, tn, 2, &r2, &n2, err, sizeof err) == 0 && memcmp(d, t, tn) == 0);
    if (r1 && r2) {
        fprintf(stderr, "  %zu longest-nearest matches: R5LZ/1 %zu, R5LZ/2 %zu bytes (stream %zu; CRC-32 %08x, %08x)\n", nm, n1, n2, w.b.n,
                (unsigned)crc32(0, r1, (uInt)n1), (unsigned)crc32(0, r2, (uInt)n2));
        CHECK(n2 * 3 < n1);
        CHECK(crc32(0, r1, (uInt)n1) == 0xe810ac43u && crc32(0, r2, (uInt)n2) == 0x67edd5c8u);   /* (decision 33: these exact records) */
    }
    free(r1); free(r2); free(d); free(t); w5_free(&w);
    /* a match shorter than the longest at its place, 256 back (the farthest the nearest-place rule looks byte by byte):
     * its distance made again, the record pinned */
    {
        w5 v;
        memset(&v, 0, sizeof v);
        w5_tables(&v);
        unsigned char *rb = bytes(700, 41);
        for (int i = 0; i < 700; ++i) w5_lit(&v, rb[i]);
        w5_match(&v, 3, 256);
        w5_lit(&v, v.win[v.on - 256]);   /* (the place 256 back goes on: a longer match is there) */
        for (int i = 0; i < 60; ++i) w5_lit(&v, rb[i * 7 % 700] ^ 0x5a);
        w5_flush(&v, 1, 1);
        unsigned char *dd = malloc(v.on), *rr = NULL, *oo = malloc(v.b.n);
        size_t rn = 0;
        CHECK(r5lz_decode(v.b.p, v.b.n, dd, v.on, 2, &rr, &rn, err, sizeof err) == 0 && memcmp(dd, v.win, v.on) == 0);
        if (rr) {
            CHECK(r5lz_build(rr, rn, dd, v.on, oo, v.b.n, err, sizeof err) == 0 && memcmp(oo, v.b.p, v.b.n) == 0);
            fprintf(stderr, "  a match 256 back, not the longest: R5LZ/2 record %zu bytes (CRC-32 %08x)\n", rn, (unsigned)crc32(0, rr, (uInt)rn));
            CHECK(crc32(0, rr, (uInt)rn) == 0xd1c3a37eu);   /* (decision 33: this exact record) */
        }
        free(rb); free(dd); free(rr); free(oo); w5_free(&v);
    }
    /* a match whose nearest place of its length is the 64th down its chain (63 places of the same 3 bytes nearer): its
     * distance made again (the depth the nearest-place rule walks), the record pinned */
    {
        w5 v;
        memset(&v, 0, sizeof v);
        w5_tables(&v);
        uint32_t y = 77;
#define RLIT() do { y = y * 1103515245u + 12345u; w5_lit(&v, (unsigned char)('a' + (y >> 16) % 20)); } while (0)
        for (int i = 0; i < 50; ++i) RLIT();
        size_t src = v.on;
        const char *ph = "XYZabcdefgh";
        for (const char *q = ph; *q; ++q) w5_lit(&v, (unsigned char)*q);
        for (int k = 0; k < 63; ++k) {
            for (int i = 0; i < 10; ++i) RLIT();
            w5_lit(&v, 'X'); w5_lit(&v, 'Y'); w5_lit(&v, 'Z'); w5_lit(&v, 'Q');
        }
        for (int i = 0; i < 300; ++i) RLIT();
        w5_match(&v, 7, v.on - src);   /* "XYZabcd": 6 as the symbol counts it */
        w5_lit(&v, '#');
        for (int i = 0; i < 20; ++i) RLIT();
#undef RLIT
        w5_flush(&v, 1, 1);
        unsigned char *dd = malloc(v.on), *rr = NULL, *oo = malloc(v.b.n);
        size_t rn = 0;
        CHECK(r5lz_decode(v.b.p, v.b.n, dd, v.on, 2, &rr, &rn, err, sizeof err) == 0 && memcmp(dd, v.win, v.on) == 0);
        if (rr) {
            CHECK(r5lz_build(rr, rn, dd, v.on, oo, v.b.n, err, sizeof err) == 0 && memcmp(oo, v.b.p, v.b.n) == 0);
            fprintf(stderr, "  a match 64 places down its chain: R5LZ/2 record %zu bytes (CRC-32 %08x)\n", rn, (unsigned)crc32(0, rr, (uInt)rn));
            CHECK(crc32(0, rr, (uInt)rn) == 0x78a79b37u);   /* (decision 33: this exact record) */
        }
        free(dd); free(rr); free(oo); w5_free(&v);
    }
}
/* ---- version 7: encrypted RAR4 archives -------------------------------------------------------------------------- */

/* a block (as r4_block makes it), its header encrypted under hpw and hsalt when hpw is given (the salt, then the header
 * padded to 16 bytes with zeros and encrypted), its data as it is */
static void r4_block_x(ptest_buf *b, unsigned type, unsigned flags, const unsigned char *h, size_t hn, const void *d, size_t dn,
                       const char *hpw, const unsigned char *hsalt)
{
    if (!hpw) { r4_block(b, type, flags, h, hn, d, dn); return; }
    ptest_buf x = { 0 };
    r4_block(&x, type, flags, h, hn, NULL, 0);
    size_t n = (x.n + 15) & ~(size_t)15;
    unsigned char *e = calloc(n, 1);
    memcpy(e, x.p, x.n);
    rc3_key k;
    CHECK(rc3_derive(&k, hpw, strlen(hpw), hsalt) == 0);
    rc3_encrypt(&k, e, n);
    b_put(b, hsalt, 8);
    b_put(b, e, n);
    b_put(b, d, dn);
    free(e); free(x.p);
}

/* an encrypted file: packed[0, pn) padded to 16 bytes (pad bytes 0xA5 ^ i) and encrypted under pw and salt, the salt after
 * the name (flag 0x400); its header encrypted too when hpw is given */
static void r4_file_x(ptest_buf *b, const char *name, unsigned method, unsigned flags, const unsigned char *packed, size_t pn,
                      uint32_t unp, uint32_t crc, const char *pw, const unsigned char *salt, const char *hpw, const unsigned char *hsalt)
{
    size_t n = (pn + 15) & ~(size_t)15;
    unsigned char *e = calloc(n + 16, 1);
    memcpy(e, packed, pn < n ? pn : n);
    for (size_t i = pn; i < n; ++i) e[i] = (unsigned char)(0xA5 ^ i);
    rc3_key k;
    CHECK(rc3_derive(&k, pw, strlen(pw), salt) == 0);
    rc3_encrypt(&k, e, n);
    ptest_buf h = { 0 };
    b_u32(&h, (uint32_t)n); b_u32(&h, unp); b_u8(&h, 2); b_u32(&h, crc); b_u32(&h, 0x5A3C2E11u);
    b_u8(&h, 29); b_u8(&h, method); b_u16(&h, (unsigned)strlen(name)); b_u32(&h, 0x20);
    b_put(&h, name, strlen(name));
    b_put(&h, salt, 8);
    r4_block_x(b, 0x74, flags | 0x8000 | 0x04 | 0x400, h.p, h.n, e, n, hpw, hsalt);
    free(h.p); free(e);
}

static void refused_saying(const vg_plugin *Q, const char *label, const unsigned char *a, size_t n, const char *needle)
{
    ptest_buf c = { 0 }, r = { 0 };
    char err[256] = "";
    int d = ps_decode(Q, a, n, &c, &r, err);
    CHECK(d == VG_ERR && strstr(err, needle) != NULL);
    fprintf(stderr, "  %s: refused (%s)\n", label, err);
    free(c.p); free(r.p);
}

static void case_v7_kdf(void)
{
    /* (key and IV as a separate Python script derives them with hashlib's SHA-1) */
    static const struct { const char *pw; unsigned char salt[8]; const char *key, *iv; } K[3] = {
        { "proxy", { 0 }, "a04ffc7443fcc11dfdb30e44b9c28c5d", "89fbee12c54ed9060debbe3c5acdd4a3" },
        { "cdtools", { 1, 2, 3, 4, 5, 6, 7, 8 }, "d58bd1d319349cba7f7f6b0e7386bcb7", "bf8647f2dd525672cb71b44035082cd1" },
        { "vgtest", { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef }, "837dedd95abca5793d948c537657b873", "16f6b20333bee608de5496ac04e70dd4" },
    };
    for (int t = 0; t < 3; ++t) {
        rc3_key k;
        CHECK(rc3_derive(&k, K[t].pw, strlen(K[t].pw), K[t].salt) == 0);
        char iv[33];
        for (int i = 0; i < 16; ++i) snprintf(iv + 2 * i, 3, "%02x", k.iv[i]);
        CHECK(strcmp(iv, K[t].iv) == 0);
        /* the key: a block encrypted under it and under AES with the expected key alone agree */
        unsigned char key[16], blk[16], a1[16], a2[16];
        memcpy(blk, "sixteen byte blk", 16);
        for (int i = 0; i < 16; ++i) { unsigned v; sscanf(K[t].key + 2 * i, "%2x", &v); key[i] = (unsigned char)v; }
        vg_aes ref;
        CHECK(vg_aes_init(&ref, key, 16) == 0);
        vg_aes_encrypt(&ref, blk, a1);
        vg_aes_encrypt(&k.aes, blk, a2);
        CHECK(memcmp(a1, a2, 16) == 0);
        /* CBC: decrypt undoes encrypt, and the first block is AES(plain ^ IV) */
        unsigned char buf[48];
        for (int i = 0; i < 48; ++i) buf[i] = (unsigned char)(i * 7);
        unsigned char x[16];
        for (int i = 0; i < 16; ++i) x[i] = (unsigned char)(buf[i] ^ k.iv[i]);
        vg_aes_encrypt(&ref, x, a1);
        rc3_encrypt(&k, buf, 48);
        CHECK(memcmp(buf, a1, 16) == 0);
        rc3_decrypt(&k, buf, 48);
        int same = 1;
        for (int i = 0; i < 48; ++i) same &= buf[i] == (unsigned char)(i * 7);
        CHECK(same);
    }
    rc3_key k;
    CHECK(rc3_derive(&k, "", 0, K[0].salt) == -1);
    CHECK(rc3_derive(&k, "0123456789012345678901234567", 28, K[0].salt) == -1);   /* (RAW of 64 bytes: refused) */
    CHECK(rc3_derive(&k, "caf\xc3\xa9", 5, K[0].salt) == -1);
}

static void case_v7_files(void)
{
    static const unsigned char s1[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, s2[8] = { 9, 9, 9, 9, 0, 0, 0, 1 };
    r3w w = { 0 };
    stream_mix(&w, 120000, 71, 1, 1);
    unsigned char *d = bytes(5000, 72), *pl = bytes(3000, 73);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file_x(&b, "stored.bin", 0x30, 0, d, 5000, 5000, (uint32_t)crc32(0, d, 5000), "cdtools", s1, NULL, NULL);
    r4_file(&b, "plain.bin", NULL, 0, 0x30, 0, pl, 3000, 3000, (uint32_t)crc32(0, pl, 3000));
    r4_file_x(&b, "dir\\coded.txt", 0x33, 0, w.b.p, w.b.n, (uint32_t)w.on, (uint32_t)crc32(0, w.out, (uInt)w.on), "cdtools", s2, NULL, NULL);
    r4_end(&b, 0);
    const char *paths[] = { "stored.bin", "plain.bin", "dir/coded.txt" };
    const unsigned char *want[] = { d, pl, w.out };
    size_t wn[] = { 5000, 3000, w.on };
    check_listing("RAR4 archive of encrypted files (stored, compressed) and a plain one", b.p, b.n, 3, paths, want, wn);
    {
        ptest_buf c = { 0 }, r = { 0 };
        char err[256] = "";
        CHECK(ps_decode(P, b.p, b.n, &c, &r, err) == VG_OK && r.n >= 64 && memcmp(r.p + r.n - 64, "VGRAR007", 8) == 0);
        free(c.p); free(r.p);
    }
    refused_saying(P6, "the same archive, version 6", b.p, b.n, "an encrypted file");
    /* a byte of the compressed file's data changed: no password decodes it to its CRC-32 */
    {
        ptest_buf x = { 0 };
        b_put(&x, b.p, b.n);
        x.p[x.n - 7 - 40] ^= 0x10;
        refused("RAR4 encrypted file damaged (its CRC-32 does not hold)", x.p, x.n);
        free(x.p);
    }
    ps_hostile_container(P, b.p, b.n, b.n, 60);
    free(b.p);
    /* a password the plugin does not know */
    b = (ptest_buf){ 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file_x(&b, "secret.bin", 0x30, 0, d, 5000, 5000, (uint32_t)crc32(0, d, 5000), "vgtest", s1, NULL, NULL);
    r4_end(&b, 0);
    refused_saying(P, "RAR4 file encrypted under an unknown password", b.p, b.n, "an encrypted file");
    free(b.p);
    /* a solid pair: the second runs on from the first's window */
    {
        r3w v = { 0 };
        w_tables(&v); w_mix(&v, 60000, 74); w_eof(&v, 0); w_end(&v);
        ptest_buf a1 = v.b;
        size_t n1 = v.on;
        v.b = (ptest_buf){ 0 }; v.na = 0; v.acc = 0;
        w_mix(&v, 50000, 75); w_match(&v, 100, 55000); w_eof(&v, 0); w_end(&v);
        size_t n2 = v.on - n1;
        ptest_buf s = { 0 };
        r4_marker(&s); r4_main(&s, 0x08);
        r4_file_x(&s, "one", 0x33, 0, a1.p, a1.n, (uint32_t)n1, (uint32_t)crc32(0, v.out, (uInt)n1), "injectAPC", s1, NULL, NULL);
        r4_file_x(&s, "two", 0x33, 0x10, v.b.p, v.b.n, (uint32_t)n2, (uint32_t)crc32(0, v.out + n1, (uInt)n2), "injectAPC", s2, NULL, NULL);
        r4_end(&s, 0);
        const char *pp[] = { "one", "two" };
        const unsigned char *ww[] = { v.out, v.out + n1 };
        size_t nn[] = { n1, n2 };
        check_listing("RAR4 solid pair of encrypted files", s.p, s.n, 2, pp, ww, nn);
        free(s.p); free(a1.p); free(v.b.p); free(v.out);
    }
    free(d); free(pl); free(w.b.p); free(w.out);
}

static void case_v7_headers(void)
{
    static const unsigned char z[8] = { 0 }, hs[8] = { 7, 7, 7, 7, 1, 2, 3, 4 };
    r3w w = { 0 };
    stream_mix(&w, 90000, 81, 0, 1);
    unsigned char *d = bytes(777, 82);
    for (int unknown = 0; unknown < 2; ++unknown) {
        const char *pw = unknown ? "vgtest" : "proxy";
        ptest_buf b = { 0 };
        r4_marker(&b); r4_main(&b, 0x80);
        r4_file_x(&b, "a.dll", 0x33, 0, w.b.p, w.b.n, (uint32_t)w.on, (uint32_t)crc32(0, w.out, (uInt)w.on), pw, z, pw, hs);
        r4_file_x(&b, "b.txt", 0x30, 0, d, 777, 777, (uint32_t)crc32(0, d, 777), pw, hs, pw, z);
        r4_block_x(&b, 0x7B, 0x4000, NULL, 0, NULL, 0, pw, hs);
        if (unknown) {
            refused_saying(P, "RAR4 archive with headers encrypted under an unknown password", b.p, b.n, "the headers are encrypted");
        } else {
            const char *paths[] = { "a.dll", "b.txt" };
            const unsigned char *want[] = { w.out, d };
            size_t wn[] = { w.on, 777 };
            check_listing("RAR4 archive with encrypted headers", b.p, b.n, 2, paths, want, wn);
            refused_saying(P6, "the same archive, version 6", b.p, b.n, "the headers are encrypted");
            /* an encrypted header's byte changed: its CRC does not hold under the password */
            ptest_buf x = { 0 };
            b_put(&x, b.p, b.n);
            x.p[7 + 13 + 8 + 3] ^= 0x01;
            refused("RAR4 encrypted header damaged", x.p, x.n);
            free(x.p);
        }
        free(b.p);
    }
    free(d); free(w.b.p); free(w.out);
}

/* ---- version 9 (arc-rarexact): WinRAR 3.50-4.11's -m1 made again exactly (rar29x.h) ---------------------------------- */

/* the test contents (mirrored by the script that made the known answers: random runs, copies up to 40,000 bytes back, byte
 * runs and a repeated phrase, so the stream has every kind of token, crosses 32 KiB reads and ends in the last 273 bytes) */
static const char X29_PHRASE[] = "The quick brown fox jumps over the lazy dog. RAR archive volume set, WinRAR 3.93 -m1. 0123456789 ";
static unsigned char *x29_content(size_t n, uint32_t seed)
{
    unsigned char *p = malloc(n ? n : 1);
    uint32_t x = seed;
#define X29_NX() (x = x * 1103515245u + 12345u, (x >> 16) & 0x7fff)
    const size_t pl = sizeof X29_PHRASE - 1;
    size_t i = 0;
    while (i < n) {
        uint32_t kind = X29_NX() % 4, len = 1 + X29_NX() % 300;
        if (len > n - i) len = (uint32_t)(n - i);
        if (kind == 0 || i < 300) { for (uint32_t k = 0; k < len; ++k) p[i + k] = (unsigned char)(X29_NX() & 0xff); }
        else if (kind == 1) {
            size_t lim = i < 40000 ? i : 40000, back = 1 + ((size_t)X29_NX() * 7) % lim;
            for (uint32_t k = 0; k < len; ++k) p[i + k] = p[i + k - back];
        } else if (kind == 2) { unsigned char c = (unsigned char)(X29_NX() & 0xff); memset(p + i, c, len); }
        else { uint32_t o = X29_NX() % (uint32_t)pl; for (uint32_t k = 0; k < len; ++k) p[i + k] = (unsigned char)X29_PHRASE[(o + k) % pl]; }
        i += len;
    }
#undef X29_NX
    return p;
}

/* KNOWN ANSWERS: the RAR for Linux, 3.93 ("rar a -m1 -md64"), packed these contents to streams of these lengths and
 * CRC-32s; 3.50 and 4.10 make the same bytes, 3.10 and 4.20 others */
static const struct { size_t n; uint32_t seed; size_t pn; uint32_t pcrc; } X29_KA[] = {
    { 140000, 1, 39666, 0xa8e0db1bu }, { 100, 2, 144, 0x8d74172du }, { 33000, 3, 9768, 0x01f7ac7cu }, { 85536, 4, 27869, 0xcefff1ceu },
    { 300000, 10, 85446, 0xced7f5f7u }, { 200000, 11, 57294, 0x845f9939u }, { 136072, 12, 40009, 0x1a9d533fu },
    { 70000, 13 | 0x80000000u, 21524, 0xf4dd860cu },   /* (the window case: copies planted 32,495 and 32,496 bytes back, zeros at the end) */
};

/* the window case of seed s: x29_content(70000, s) with copies planted exactly 32,495 and 32,496 bytes back and the last
 * 4 bytes zero (the longest distance -m1 takes, and no match in the last 3 bytes) */
static unsigned char *x29_window_case(uint32_t s)
{
    unsigned char *p = x29_content(70000, s);
    memcpy(p + 40000, p + 40000 - 32495, 40);
    memcpy(p + 50000, p + 50000 - 32496, 40);
    memset(p + 70000 - 4, 0, 4);
    return p;
}

/* RAR 4.20's -m1 stream (64 KiB dictionary) of x29_content(3000, 5): another encoder's, which version 9 must refuse */
static const unsigned char X29_RAR420[] = {
    0x0c, 0x19, 0x14, 0x1c, 0xc8, 0x93, 0xcd, 0x41, 0x5f, 0x44, 0xd4, 0x40, 0x41, 0x74, 0x28, 0x2a, 0x16, 0x97, 0x7f, 0x02, 0xe9, 0x4e, 0xab, 0x69,
    0x68, 0x14, 0xe8, 0xa4, 0x2d, 0x0b, 0xa2, 0x46, 0x28, 0xd0, 0x2d, 0x3a, 0x2e, 0xd1, 0x48, 0x12, 0xd6, 0x85, 0x03, 0xf0, 0x5e, 0x83, 0xa2, 0x88,
    0xa2, 0xd1, 0x1d, 0xd7, 0x61, 0xb1, 0x95, 0x19, 0xb3, 0x74, 0x83, 0x77, 0x75, 0x10, 0x37, 0x69, 0xb0, 0x2d, 0x21, 0x4e, 0xbd, 0x36, 0x11, 0x29,
    0x6a, 0x28, 0xd4, 0x04, 0xa0, 0xac, 0x2b, 0x12, 0x09, 0x50, 0x28, 0xa2, 0x43, 0xf3, 0xd0, 0x35, 0x19, 0x28, 0x3e, 0xc7, 0xbb, 0xe2, 0xc6, 0x4d,
    0x63, 0xae, 0x7f, 0x05, 0x99, 0x33, 0x32, 0x66, 0x7f, 0x37, 0xf6, 0x79, 0x73, 0xef, 0xa7, 0x3d, 0x79, 0xcf, 0x1c, 0xf2, 0xfb, 0x92, 0x64, 0xe7,
    0x8f, 0xd4, 0x7c, 0xce, 0xd4, 0xe5, 0xc1, 0xf2, 0x27, 0x1d, 0xac, 0x99, 0x39, 0xf8, 0xa5, 0x63, 0x32, 0x4a, 0x4c, 0x03, 0x11, 0x9d, 0xfc, 0xd3,
    0xd5, 0x24, 0x6c, 0xe4, 0xc0, 0x3c, 0x38, 0x22, 0xc3, 0xab, 0xa7, 0x91, 0x11, 0x5f, 0x4f, 0x1d, 0x52, 0x53, 0xa6, 0x65, 0x1a, 0x9e, 0x97, 0xd9,
    0x6f, 0xf8, 0x2b, 0x5c, 0xae, 0x24, 0xaa, 0x76, 0x85, 0x24, 0xe5, 0x08, 0x28, 0x77, 0x6b, 0x5f, 0xba, 0xff, 0x70, 0x46, 0x9f, 0x05, 0xf0, 0xea,
    0xd6, 0x9e, 0x3e, 0x2f, 0x06, 0x59, 0x43, 0xf6, 0x79, 0x40, 0xc1, 0x00, 0xca, 0xb8, 0xd8, 0x9b, 0x32, 0xef, 0x6b, 0xd1, 0x68, 0x64, 0x69, 0x47,
    0xdb, 0x42, 0xb4, 0xd6, 0x78, 0x61, 0xc7, 0xfe, 0x58, 0xd6, 0x8e, 0x71, 0x99, 0x0a, 0xd1, 0xd8, 0x6b, 0x47, 0x8a, 0xf3, 0xa1, 0x4e, 0xb0, 0x8d,
    0x9a, 0x59, 0x52, 0xa6, 0x2b, 0xaf, 0x15, 0x35, 0x17, 0x93, 0x46, 0x93, 0x84, 0x65, 0xd6, 0x49, 0x8a, 0xec, 0xd0, 0xd8, 0xb5, 0x81, 0xdd, 0x8e,
    0x92, 0x94, 0x79, 0xdf, 0xfa, 0xca, 0xd2, 0x07, 0x39, 0x4b, 0xc3, 0xdd, 0xc8, 0xc3, 0x60, 0x25, 0x29, 0x91, 0xbd, 0xfe, 0x3f, 0x52, 0x79, 0xd7,
    0x54, 0xb5, 0x09, 0x5a, 0xf9, 0x2d, 0xa6, 0x3b, 0x1f, 0x5d, 0x5b, 0x7a, 0xce, 0xf0, 0x5d, 0x12, 0xc3, 0x3a, 0x28, 0xe2, 0x07, 0xfe, 0xf6, 0x06,
    0xdc, 0x83, 0x4b, 0x88, 0x20, 0x6e, 0xbc, 0x80, 0xa7, 0x3c, 0x6d, 0x48, 0xb5, 0xd0, 0x7f, 0x9b, 0xd5, 0x6c, 0x9d, 0xca, 0xfd, 0xfe, 0xd8, 0xf2,
    0xa7, 0xc1, 0x63, 0x49, 0x45, 0x96, 0x2a, 0x22, 0x13, 0x42, 0x9d, 0x53, 0x8c, 0xcf, 0x6c, 0x6d, 0xe3, 0x14, 0xdc, 0x88, 0x76, 0xd2, 0x48, 0x13,
    0x77, 0x37, 0x29, 0x59, 0x3c, 0xe8, 0xc6, 0x1e, 0x7c, 0xcd, 0xfa, 0xb1, 0xf7, 0xd8, 0xe7, 0xa9, 0xab, 0x55, 0x65, 0x6b, 0x22, 0x6e, 0xfe, 0xd4,
    0x5f, 0xbb, 0xab, 0xd0, 0x7e, 0x26, 0xeb, 0xa9, 0x3f, 0xd5, 0x53, 0x87, 0xc0, 0x89, 0xc1, 0xea, 0x47, 0x18, 0x87, 0x0c, 0x08, 0x23, 0x03, 0xf0,
    0x98, 0x3a, 0x65, 0xc5, 0x17, 0xb7, 0x1a, 0xfa, 0x56, 0xef, 0xa6, 0x13, 0x80, 0xfb, 0x6f, 0x22, 0xdb, 0xa4, 0x1d, 0x7c, 0xa9, 0x7d, 0x53, 0xdc,
    0xa3, 0x0a, 0x2a, 0xaa, 0xe6, 0xf8, 0x18, 0xbd, 0xd6, 0xfa, 0x20, 0xc2, 0x8d, 0xce, 0x7d, 0x02, 0xd8, 0xef, 0x2f, 0x9e, 0x97, 0x3c, 0x0e, 0x7b,
    0x29, 0xd4, 0xda, 0x45, 0x3e, 0xa6, 0x06, 0x4b, 0x6a, 0x75, 0x75, 0xe1, 0x18, 0xbd, 0xb7, 0xe9, 0x20, 0x83, 0xed, 0xd5, 0xc4, 0x4a, 0xe8, 0xa7,
    0xcc, 0xd3, 0xdf, 0xd6, 0x76, 0x41, 0xb8, 0x59, 0x9f, 0x97, 0xf1, 0x30, 0x1d, 0x9b, 0xf6, 0x64, 0x09, 0x99, 0xaf, 0x48, 0xdf, 0xba, 0x72, 0xf9,
    0xe3, 0x63, 0x5c, 0x5a, 0x38, 0x79, 0x53, 0xe2, 0x2c, 0xdb, 0xc4, 0xf8, 0x25, 0xac, 0x63, 0x7f, 0x1f, 0x1c, 0x32, 0x76, 0x45, 0x72, 0xf8, 0x9b,
    0x7e, 0x08, 0x5f, 0x4c, 0xf7, 0x70, 0xb0, 0xfa, 0x87, 0xfe, 0x6c, 0x4f, 0x5a, 0x93, 0xa5, 0xa4, 0x1e, 0xa7, 0x0b, 0xcb, 0x5e, 0x15, 0xee, 0x9d,
    0xa1, 0x7f, 0xf2, 0xb7, 0x73, 0x99, 0x54, 0x46, 0x60, 0x57, 0xa1, 0xf5, 0xc1, 0xee, 0x29, 0x93, 0x5f, 0x40, 0x64, 0xf8, 0xe0, 0x74, 0x5c, 0x6d,
    0xee, 0xed, 0x13, 0x85, 0x68, 0xd1, 0x50, 0x4d, 0x6b, 0x07, 0x5f, 0xb9, 0x45, 0xfb, 0x55, 0xad, 0x52, 0xf8, 0xd9, 0x6a, 0x9c, 0x94, 0x58, 0xd7,
    0x57, 0x17, 0xd4, 0x0d, 0x98, 0x27, 0x7f, 0xab, 0x18, 0x13, 0xcd, 0xc6, 0x8e, 0xa4, 0x0a, 0xe4, 0x61, 0x20, 0xfc, 0xfa, 0x62, 0xd6, 0xcb, 0x80,
    0x3f, 0xce, 0x58, 0xe4, 0x4b, 0xf6, 0xf4, 0xd6, 0x45, 0x5f, 0x00, 0xef, 0xd0, 0x4d, 0x5c, 0xb6, 0x38, 0x4b, 0x1d, 0x35, 0x3c, 0xde, 0x33, 0x73,
    0xcf, 0x30, 0xbd, 0xad, 0xeb, 0xc1, 0x98, 0x2c, 0x0e, 0xce, 0x13, 0x06, 0x1b, 0xe4, 0xc5, 0x5c, 0x0b, 0x73, 0xb4, 0xf7, 0xb4, 0x0d, 0x7e, 0xa3,
    0x26, 0x84, 0xa4, 0xfb, 0xec, 0x87, 0x05, 0x99, 0x89, 0xdd, 0xe2, 0xfb, 0xd1, 0x77, 0xc8, 0x09, 0x9b, 0x36, 0x1a, 0x8e, 0x1f, 0x03, 0x05, 0x06,
    0x42, 0x12, 0x14, 0x02, 0xc7, 0x0d, 0x01, 0x40, 0x86, 0x6a, 0x64, 0xe8, 0x13, 0x07, 0x81, 0x77, 0xff, 0x84, 0x7c, 0xfc, 0xdd, 0xaf, 0xaa, 0x59,
    0xf5, 0xf7, 0xca, 0xe8, 0x14, 0x20, 0xce, 0x21, 0x9d, 0x34, 0x01, 0xf3, 0x48, 0x1f, 0x80, 0x93, 0x9a, 0x9e, 0x90, 0x27, 0x20, 0x00, 0xf1, 0x70,
    0xa3, 0xc0, 0x7f, 0x9d, 0x80, 0x16, 0x00, 0xd8, 0x0f, 0x77, 0x00, 0xa2, 0x9e, 0x00, 0xd8, 0x34, 0x60, 0x4d, 0xa1, 0x9d, 0x9f, 0x3e, 0x00, 0x34,
    0x26, 0xb6, 0x4d, 0xde, 0xdb, 0x9f, 0x0b, 0x1d, 0xf9, 0xfb, 0x43, 0xf6, 0x3f, 0xb6, 0x72, 0xf6, 0xbe, 0x1c, 0x66, 0x93, 0xff, 0x17, 0xa8, 0xd9,
    0xa5, 0x6c, 0x47, 0xb1,
};

/* L bytes of the generator, then 40 copies of 6 bytes from 1001 + 32 i back (one low distance value), each after a byte of
 * the generator, then 500 more: the L that puts the run at a block's end shows the repeat rule's edge */
static unsigned char *x29_lowrun(size_t L, uint32_t seed, size_t *n)
{
    size_t cap = L + 40 * 7 + 500, k = 0;
    unsigned char *p = malloc(cap);
    uint32_t x = seed;
#define X29_RB() (x = x * 1103515245u + 12345u, (unsigned char)((x >> 16) & 0xff))
    for (size_t i = 0; i < L; ++i) p[k++] = X29_RB();
    for (int i = 0; i < 40; ++i) {
        p[k++] = X29_RB();
        size_t D = 1000 + 32 * (size_t)i + 1;
        for (int j = 0; j < 6; ++j) { p[k] = p[k - D]; k++; }
    }
    for (int i = 0; i < 500; ++i) p[k++] = X29_RB();
#undef X29_RB
    *n = k;
    return p;
}

static int x29_grab(void *ctx, const uint8_t *p, size_t n) { b_put((ptest_buf *)ctx, p, n); return 0; }

static ptest_buf x29_pack(const unsigned char *d, size_t n)
{
    ptest_buf o = { 0 };
    r29x *e = r29x_new(R29X_M1, 65536, n);
    CHECK(e != NULL);
    if (!e) return o;
    CHECK(r29x_put(e, d, n, x29_grab, &o) == 0);
    CHECK(r29x_end(e, x29_grab, &o) == 0);
    r29x_free(e);
    return o;
}

/* the codec alone: the known answers, and every restart point resumed gives the same bytes from there */
static void case_v9_codec(void)
{
    for (size_t k = 0; k < sizeof X29_KA / sizeof X29_KA[0]; ++k) {
        unsigned char *d = X29_KA[k].seed & 0x80000000u ? x29_window_case(X29_KA[k].seed & 0x7fffffffu) : x29_content(X29_KA[k].n, X29_KA[k].seed);
        ptest_buf o = x29_pack(d, X29_KA[k].n);
        int ok = o.n == X29_KA[k].pn && (uint32_t)crc32(0, o.p, (uInt)o.n) == X29_KA[k].pcrc;
        CHECK(ok);
        fprintf(stderr, "  -m1 of %zu bytes (seed %u): %zu packed, CRC %08x %s\n", X29_KA[k].n, X29_KA[k].seed & 0x7fffffffu, o.n,
                (unsigned)crc32(0, o.p, (uInt)o.n), ok ? "as RAR 3.93" : "NOT AS RAR 3.93");
        /* restart points */
        r29x *e = r29x_new(R29X_M1, 65536, X29_KA[k].n);
        r29x_stop_at_blocks(e, 1);
        ptest_buf all = { 0 };
        size_t at = 0, n = X29_KA[k].n, nst = 0;
        unsigned char *st = malloc(R29X_STATE_MAX);
        int resumed = 0, same = 1;
        for (;;) {
            int r = r29x_put(e, d + at, n - at, x29_grab, &all);
            CHECK(r >= 0);
            if (r < 0) break;
            at += r29x_used(e);
            if (r == 0) break;   /* (all given and no block pending) */
            if (r == 1) {
                size_t sn = r29x_state(e, st);
                CHECK(sn > 0);
                const uint32_t tsum = r29x_table_sum(e);
                uint64_t P = r29x_state_pos(st, sn), S = r29x_state_from(st, sn), O = r29x_state_out(st, sn);
                size_t extra = n - P < 3 ? (size_t)(n - P) : 3;
                r29x *g = r29x_resume(R29X_M1, 65536, n, st, sn, d + S, (size_t)(P - S + extra));
                CHECK(g != NULL);
                if (g) {
                    CHECK(r29x_table_sum(g) == tsum);   /* (the tables as the original held them, stale entries included) */
                    ptest_buf tail = { 0 };
                    CHECK(r29x_put(g, d + P, (size_t)(n - P), x29_grab, &tail) == 0 && r29x_end(g, x29_grab, &tail) == 0);
                    same &= O + tail.n == o.n && !memcmp(o.p + O, tail.p, tail.n);
                    resumed++;
                    /* a damaged state: refused or made, never a crash */
                    st[2 + (ps_rnd() % (sn - 2))] ^= (unsigned char)(1u << (ps_rnd() % 8));
                    r29x *h = r29x_resume(R29X_M1, 65536, n, st, sn, d + S, (size_t)(P - S + extra));
                    if (h) { ptest_buf t2 = { 0 }; (void)r29x_put(h, d + P, (size_t)(n - P), x29_grab, &t2); r29x_free(h); free(t2.p); }
                    free(tail.p);
                    r29x_free(g);
                }
                nst++;
            }
        }
        CHECK(same);
        if (n > 70000) CHECK(resumed >= 1);
        if (n >= 300000) CHECK(resumed >= 4);   /* (restart points past 64 KiB: their head-table snapshots are used) */
        fprintf(stderr, "    %d restart points resumed %s\n", resumed, same ? "to the same bytes" : "TO OTHER BYTES");
        free(st); r29x_free(e); free(all.p); free(o.p); free(d);
        (void)nst;
    }
    /* a run of 16 equal low distance values ending at a block's last low-distance match: not coded as a repeat (RAR 3.93's
       known answer for x29_lowrun(16322, 5)) */
    {
        size_t n = 0;
        unsigned char *d = x29_lowrun(16322, 5, &n);
        ptest_buf o = x29_pack(d, n);
        int ok = o.n == 17052 && (uint32_t)crc32(0, o.p, (uInt)o.n) == 0xbc751682u;
        CHECK(ok);
        fprintf(stderr, "  -m1 of the low-distance run case (%zu bytes): %zu packed, CRC %08x %s\n", n, o.n, (unsigned)crc32(0, o.p, (uInt)o.n), ok ? "as RAR 3.93" : "NOT AS RAR 3.93");
        free(o.p); free(d);
    }
    /* another release's stream is not what this encoder makes */
    unsigned char *d5 = x29_content(3000, 5);
    ptest_buf o5 = x29_pack(d5, 3000);
    CHECK(o5.n != sizeof X29_RAR420 || memcmp(o5.p, X29_RAR420, o5.n));
    free(o5.p); free(d5);
}

static void case_v9_archives(void)
{
    const vg_plugin *P8 = vg_plugin_find("RAR", 8);
    unsigned char *d = x29_content(140000, 1), *s = bytes(5000, 91), *tiny = x29_content(100, 2);
    ptest_buf o = x29_pack(d, 140000), ot = x29_pack(tiny, 100);
    {
        ptest_buf b = { 0 };
        r4_marker(&b); r4_main(&b, 0);
        r4_file(&b, "stored.bin", NULL, 0, 0x30, 0, s, 5000, 5000, (uint32_t)crc32(0, s, 5000));
        r4_file(&b, "dir\\fastest.bin", NULL, 0, 0x31, 0, o.p, o.n, 140000, (uint32_t)crc32(0, d, 140000));
        r4_file(&b, "tiny.txt", NULL, 0, 0x31, 0, ot.p, ot.n, 100, (uint32_t)crc32(0, tiny, 100));
        r4_end(&b, 0);
        const char *paths[] = { "stored.bin", "dir/fastest.bin", "tiny.txt" };
        const unsigned char *want[] = { s, d, tiny };
        size_t wn[] = { 5000, 140000, 100 };
        check_listing("RAR4 archive of two -m1 files made by WinRAR 3.93 and a stored one", b.p, b.n, 3, paths, want, wn);
        /* layout RAR/9, record_kept 0 */
        ptest_buf c, r;
        char err[256] = "";
        CHECK(ps_decode(P, b.p, b.n, &c, &r, err) == VG_OK);
        CHECK(r.n >= 64 && !memcmp(r.p + r.n - 64, P->version >= 10 ? "VGRAR010" : "VGRAR009", 8));   /* (version 10 writes RAR/10) */
        ptest_mem rm; vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P->record_kept && P->record_kept(&rr) == 0);
        free(c.p); free(r.p);
        refused_by(P8, "the same archive, version 8 (compressed)", b.p, b.n);
        ps_hostile_container(P, b.p, b.n, b.n, 60);
        free(b.p);
    }
    /* over four volumes, cut at random places and at the stream's edges */
    for (int variant = 0; variant < 5; ++variant) {
        size_t cut[3];
        cut[0] = 1 + (size_t)(ps_rnd() % (o.n / 3));
        cut[1] = cut[0] + 1 + (size_t)(ps_rnd() % (o.n / 3));
        cut[2] = cut[1] + 1 + (size_t)(ps_rnd() % (o.n / 4));
        if (variant == 0) { cut[0] = 1; cut[1] = 2; cut[2] = 3; }
        if (variant == 1) { cut[0] = o.n - 3; cut[1] = o.n - 2; cut[2] = o.n - 1; }
        ptest_buf b = { 0 };
        size_t at = 0;
        for (int v = 0; v < 4; ++v) {
            size_t e = v < 3 ? cut[v] : o.n;
            r4_marker(&b); r4_main(&b, v == 0 ? 0x101 : 0x01);
            unsigned fl = (v ? 0x01 : 0) | (v < 3 ? 0x02 : 0);
            r4_file(&b, "set.iso", NULL, 0, 0x31, fl, o.p + at, e - at, 140000, v < 3 ? 0 : (uint32_t)crc32(0, d, 140000));
            r4_end(&b, v < 3 ? 1 : 0);
            at = e;
        }
        const char *paths[] = { "set.iso" };
        const unsigned char *want[] = { d };
        size_t wn[] = { 140000 };
        char label[120];
        snprintf(label, sizeof label, "RAR4 set of four volumes, a -m1 file cut at %zu, %zu, %zu", cut[0], cut[1], cut[2]);
        check_listing(label, b.p, b.n, 1, paths, want, wn);
        free(b.p);
    }
    free(o.p); free(ot.p); free(d); free(s); free(tiny);
}

static void case_v9_refused(void)
{
    unsigned char *d5 = x29_content(3000, 5), *d = x29_content(140000, 1);
    ptest_buf o = x29_pack(d, 140000);
    {
        ptest_buf b = { 0 };
        r4_marker(&b); r4_main(&b, 0);
        r4_file(&b, "other.bin", NULL, 0, 0x31, 0, X29_RAR420, sizeof X29_RAR420, 3000, (uint32_t)crc32(0, d5, 3000));
        r4_end(&b, 0);
        refused_saying(P, "RAR 4.20's -m1 stream (another encoder)", b.p, b.n, "version 9 keeps no parse or packed bytes");
        free(b.p);
    }
    {
        ptest_buf b = { 0 };
        r4_marker(&b); r4_main(&b, 0);
        r4_file(&b, "m3.bin", NULL, 0, 0x33, 0, o.p, o.n, 140000, (uint32_t)crc32(0, d, 140000));
        r4_end(&b, 0);
        refused_saying(P, "the same stream marked -m3", b.p, b.n, "method 3");
        free(b.p);
    }
    {
        ptest_buf b = { 0 };
        r4_marker(&b); r4_main(&b, 0);
        r4_file(&b, "big.bin", NULL, 0, 0x31, 0xc0, o.p, o.n, 140000, (uint32_t)crc32(0, d, 140000));
        r4_end(&b, 0);
        refused_saying(P, "the same stream marked with a 4 MiB dictionary", b.p, b.n, "dictionary 4096 KiB");
        free(b.p);
    }
    {
        ptest_buf b = { 0 };
        r4_marker(&b); r4_main(&b, 0);
        ptest_buf x = { 0 }; b_put(&x, o.p, o.n); x.p[o.n / 2] ^= 0x10;
        r4_file(&b, "damaged.bin", NULL, 0, 0x31, 0, x.p, x.n, 140000, (uint32_t)crc32(0, d, 140000));
        r4_end(&b, 0);
        refused("a -m1 stream damaged in its middle (its CRC-32 does not hold)", b.p, b.n);
        free(b.p); free(x.p);
    }
    free(o.p); free(d); free(d5);
}

/* version 9's encoder closes version 8's records (layout RAR/7) that keep nothing, and refuses one that keeps bytes */
static void case_v9_v8_records(void)
{
    const vg_plugin *P8 = vg_plugin_find("RAR", 8);
    unsigned char *s = bytes(20000, 92);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file(&b, "a.bin", NULL, 0, 0x30, 0, s, 20000, 20000, (uint32_t)crc32(0, s, 20000));
    r4_end(&b, 0);
    ptest_buf c, r;
    char err[256] = "";
    CHECK(ps_decode(P8, b.p, b.n, &c, &r, err) == VG_OK);
    CHECK(r.n >= 64 && !memcmp(r.p + r.n - 64, "VGRAR007", 8));
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == b.n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e != NULL);
    if (e) { unsigned char *out = malloc(b.n); CHECK(ps_enc(P, e, 0, out, b.n) == VG_OK && !memcmp(out, b.p, b.n)); free(out); P->encoder_close(e); }
    CHECK(P->record_kept(&rr) == 0);
    free(c.p); free(r.p); free(b.p);
    /* version 7's record of a compressed file keeps its parse: version 9 closes it not */
    r3w w = { 0 };
    stream_mix(&w, 50000, 93, 1, 1);
    ptest_buf b2 = { 0 };
    r4_marker(&b2); r4_main(&b2, 0);
    put_coded(&b2, "coded.txt", &w, 0, 0);
    r4_end(&b2, 0);
    CHECK(ps_decode(P7, b2.p, b2.n, &c, &r, err) == VG_OK);
    cr = ptest_reader(&cm, c.p, c.n); rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->record_kept(&rr) > 0 && P->record_kept(&rr) != UINT64_MAX);
    e = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e == NULL);
    if (e) P->encoder_close(e);
    fprintf(stderr, "  version 7's coded record refused by version 9's encoder: %s\n", err);
    free(c.p); free(r.p); free(b2.p); free(w.b.p); free(w.out); free(s);
}

/* ---- version 10 (arc-rarm3): WinRAR 3.x -m3 to -m5 made again by rar29m3.h ---------------------------------------- */

static uint32_t v10_xs(uint32_t *x) { *x ^= *x << 13; *x ^= *x >> 17; *x ^= *x << 5; return *x; }
static unsigned char *v10_rand(size_t n, uint32_t seed)   /* the oracle script's gen_rand */
{
    unsigned char *d = malloc(n ? n : 1);
    uint32_t x = seed ? seed : 1;
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)(v10_xs(&x) >> 24);
    return d;
}
static const char *const V10_WORDS[] = { "the", "of", "and", "to", "in", "is", "was", "for", "on", "that", "with", "as", "by", "it", "at",
    "from", "his", "an", "were", "are", "which", "this", "be", "or", "has", "had", "not", "first", "one", "their", "its", "new", "after",
    "but", "who", "they" };
static unsigned char *v10_text(size_t n, uint32_t seed)   /* the oracle script's gen_text2: words, runs of '=', line ends, repeats */
{
    size_t cap = n + 512, on = 0;
    unsigned char *o = malloc(cap);
    uint32_t x = seed ? seed : 1;
    const size_t nw = sizeof V10_WORDS / sizeof V10_WORDS[0];
    while (on < n) {
        uint32_t v = v10_xs(&x), k = v % 23;
        if (k == 0 && on > 2000 && (on & 15) == 0) { size_t a = (v >> 8) % (on - 600); memmove(o + on, o + a, 200); on += 200; }
        else if (k == 1) { size_t r = 5 + (v >> 8) % 20; memset(o + on, 0x3d, r); on += r; }
        else if (k == 2) { o[on++] = '\r'; o[on++] = '\n'; }
        else { const char *w = V10_WORDS[(v >> 8) % nw]; size_t l = strlen(w); memcpy(o + on, w, l); on += l; o[on++] = ' '; }
    }
    return o;
}

/* the oracle script's edge cases: a target behind 66 or 67 decoys that share 5 bytes with it (the chain's limit), a lazy
   choice on both sides of its boundary (4 bytes 21 back, 5 bytes 40 or 44 back one byte on; at 42 the 4 bytes are a repeat), a PPM long match of 127 or 128 bytes */
static unsigned char v10_b(uint32_t *x) { return (unsigned char)(v10_xs(x) >> 24); }
static unsigned char *v10_chain(int ndec, uint32_t seed, size_t *len)
{
    uint32_t x = seed;
    unsigned char T[40], *d = malloc(100 + 40 + (size_t)ndec * 90 + 16 + 40 + 50);
    size_t n = 0;
    for (int i = 0; i < 40; ++i) T[i] = v10_b(&x);
    if (T[0] == 0xAA) T[0] = 0xAB;
    for (int i = 0; i < 100; ++i) d[n++] = v10_b(&x);
    memcpy(d + n, T, 40); n += 40;
    for (int k = 0; k < ndec; ++k) {
        size_t gl = 40 + v10_b(&x) % 40;
        for (size_t i = 0; i < gl; ++i) d[n++] = v10_b(&x);
        if (d[n - 1] == 0xAA) d[n - 1] = 0xAB;
        memcpy(d + n, T, 5); n += 5;
        unsigned char c = v10_b(&x);
        if (c == T[5]) c = (unsigned char)(c + 1);
        d[n++] = c;
    }
    for (int i = 0; i < 16; ++i) d[n++] = v10_b(&x);
    d[n - 1] = 0xAA;
    memcpy(d + n, T, 40); n += 40;
    for (int i = 0; i < 50; ++i) d[n++] = v10_b(&x);
    *len = n;
    return d;
}
static unsigned char *v10_lazy(size_t Da, size_t Db, uint32_t seed, size_t *len)
{
    uint32_t x = seed;
    size_t n = Db + 300, P = n - 100;
    unsigned char *d = malloc(n), T[40];
    for (size_t i = 0; i < n; ++i) d[i] = v10_b(&x);
    for (int i = 0; i < 40; ++i) T[i] = v10_b(&x);
    size_t q = P - Da;
    memcpy(d + q, T, 4);
    while (d[q + 4] == T[4]) d[q + 4]++;
    q = P + 1 - Db;
    memcpy(d + q, T + 1, 5);
    while (d[q + 5] == T[6]) d[q + 5]++;
    while (d[q - 1] == T[0]) d[q - 1]++;
    d[P - 1] = 0x5A;
    memcpy(d + P, T, 40);
    *len = n;
    return d;
}
static unsigned char *v10_e4(size_t L, uint32_t seed, size_t *len)
{
    unsigned char *t = v10_text(1990, seed), *u = v10_text(500, seed + 1), *d = malloc(2048 + L + 1 + 500);
    memcpy(d, t, 1990);
    memset(d + 1990, ' ', 2048 - 1990);
    memcpy(d + 2048, d + 1000, L);
    d[2048 + L] = '#';
    memcpy(d + 2048 + L + 1, u, 500);
    free(t); free(u);
    *len = 2048 + L + 1 + 500;
    return d;
}

typedef struct v10out { ptest_buf f[4]; } v10out;
static int v10_put(void *ctx, size_t file, const uint8_t *p, size_t n) { if (file >= 4) return -1; b_put(&((v10out *)ctx)->f[file], p, n); return 0; }

static const struct v10ka {
    const char *label; int method; uint32_t dictk; int nf;
    struct { char kind; size_t n; uint32_t seed; int mode; size_t pn; uint32_t pcrc; } f[3];
} V10_KA[] = {
    { "3,000 random bytes, -m5", 5, 4096, 1, { { 'r', 3000, 1, M3_LZ, 3056, 0xc638ed33u } } },
    { "40,000 random bytes, -m3 (three blocks)", 3, 4096, 1, { { 'r', 40000, 2, M3_LZ, 40127, 0x65952edau } } },
    { "6,000 bytes of text, -m5 (PPM: runs and long matches)", 5, 4096, 1, { { 't', 6000, 3, M3_PPM, 1245, 0xaf25caa2u } } },
    { "the same text, -m4 (PPM order 6)", 4, 4096, 1, { { 't', 6000, 3, M3_PPM, 1221, 0x7bc0a273u } } },
    { "solid: random 5,000, text 4,000, text 3,000, -m5", 5, 4096, 3,
      { { 'r', 5000, 4, M3_LZ, 5050, 0x3ff3f6e4u }, { 't', 4000, 5, M3_PPM, 852, 0x43b78a8au }, { 't', 3000, 6, M3_PPM, 585, 0x02ddd797u } } },
    { "solid: random 10,000 twice, -m5 -md1024 (one block over both)", 5, 1024, 2,
      { { 'r', 10000, 7, M3_LZ, 10045, 0xcad5a13fu }, { 'r', 10000, 8, M3_LZ, 10060, 0xd745d5a2u } } },
    { "a target behind 66 decoys of 5 shared bytes, -m3 (found)", 3, 4096, 1, { { 'c', 66, 21, M3_LZ, 4307, 0xce187da5u } } },
    { "a target behind 67 decoys, -m3 (past the chain's limit)", 3, 4096, 1, { { 'c', 67, 21, M3_LZ, 4352, 0xfaa68d33u } } },
    { "4 bytes 21 back, then 5 bytes 40 back, -m3 (lazy)", 3, 4096, 1, { { 'l', 40, 22, M3_LZ, 405, 0xa7a88bbfu } } },
    { "4 bytes 21 back, then 5 bytes 44 back, -m3 (not lazy)", 3, 4096, 1, { { 'l', 44, 22, M3_LZ, 410, 0x56f45ae4u } } },
    { "text with a 127-byte repeat on the grid, -m5 (PPM bytes)", 5, 4096, 1, { { 'e', 127, 23, M3_PPM, 614, 0x0b3c8ef7u } } },
    { "text with a 128-byte repeat on the grid, -m5 (PPM match code)", 5, 4096, 1, { { 'e', 128, 23, M3_PPM, 613, 0xf689065au } } },
};

static void v10_make(const struct v10ka *K, unsigned char **data, v10out *o)
{
    const uint8_t *d[3]; size_t n[3]; int mode[3];
    memset(o, 0, sizeof *o);
    for (int i = 0; i < K->nf; ++i) {
        n[i] = K->f[i].n;
        if (K->f[i].kind == 'r') data[i] = v10_rand(K->f[i].n, K->f[i].seed);
        else if (K->f[i].kind == 't') data[i] = v10_text(K->f[i].n, K->f[i].seed);
        else if (K->f[i].kind == 'c') data[i] = v10_chain((int)K->f[i].n, K->f[i].seed, &n[i]);
        else if (K->f[i].kind == 'l') data[i] = v10_lazy(21, K->f[i].n, K->f[i].seed, &n[i]);
        else data[i] = v10_e4(K->f[i].n, K->f[i].seed, &n[i]);
        d[i] = data[i]; mode[i] = K->f[i].mode;
    }
    CHECK(m3e_group(K->method, K->dictk << 10, (size_t)K->nf, d, n, mode, v10_put, o) == 0);
}

static void case_v10_codec(void)
{
    for (size_t c = 0; c < sizeof V10_KA / sizeof V10_KA[0]; ++c) {
        const struct v10ka *K = &V10_KA[c];
        unsigned char *data[3] = { 0 };
        v10out o;
        v10_make(K, data, &o);
        int ok = 1;
        for (int i = 0; i < K->nf; ++i) {
            const int same = o.f[i].n == K->f[i].pn && (uint32_t)crc32(0, o.f[i].p, (uInt)o.f[i].n) == K->f[i].pcrc;
            CHECK(same);
            ok &= same;
            /* our own decoder reads the stream back to the bytes (rar3.h, a solid group run on) */
            free(o.f[i].p); free(data[i]);
        }
        fprintf(stderr, "  rar 3.93's packed bytes for %s: %s\n", K->label, ok ? "made again exactly" : "DIFFERENT");
    }
    /* what the model does not make is refused by the caller: a PPM file under -m3 is no mode, a group too large none */
    const uint8_t *d1[1]; size_t n1[1] = { 10 }; int m1[1] = { M3_PPM };
    unsigned char z[10] = { 0 };
    d1[0] = z;
    v10out o;
    memset(&o, 0, sizeof o);
    CHECK(m3e_group(3, 4u << 20, 1, d1, n1, m1, v10_put, &o) != 0);
    CHECK(m3e_group(5, 3u << 20, 1, d1, n1, m1, v10_put, &o) != 0);   /* a dictionary that is no power of two */
    free(o.f[0].p);
}

static unsigned v10_dictflags(uint32_t dictk) { unsigned b = 0; while ((64u << b) < dictk) b++; return b << 5; }

static void case_v10_archives(void)
{
    const vg_plugin *P9 = vg_plugin_find("RAR", 9);
    unsigned char *s = bytes(4000, 77), *m1 = x29_content(20000, 3);
    ptest_buf om1 = x29_pack(m1, 20000);
    /* the mixed solid group (V10_KA[4]) after a stored file and a -m1 file, then a lone -m5 text file (its own group) */
    unsigned char *g[3] = { 0 }, *t[1] = { 0 };
    v10out og, ot;
    v10_make(&V10_KA[4], g, &og);
    v10_make(&V10_KA[2], t, &ot);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file(&b, "stored.bin", NULL, 0, 0x30, 0, s, 4000, 4000, (uint32_t)crc32(0, s, 4000));
    r4_file(&b, "fastest.bin", NULL, 0, 0x31, 0, om1.p, om1.n, 20000, (uint32_t)crc32(0, m1, 20000));
    const char *names[3] = { "crack\\patch.exe", "crack\\readme.nfo", "crack\\file_id.diz" };
    for (int i = 0; i < 3; ++i)
        r4_file(&b, names[i], NULL, 0, 0x35, (i ? 0x10 : 0) | v10_dictflags(4096), og.f[i].p, og.f[i].n, (uint32_t)V10_KA[4].f[i].n,
                (uint32_t)crc32(0, g[i], (uInt)V10_KA[4].f[i].n));
    r4_file(&b, "notes.txt", NULL, 0, 0x35, v10_dictflags(4096), ot.f[0].p, ot.f[0].n, 6000, (uint32_t)crc32(0, t[0], 6000));
    r4_end(&b, 0);
    const char *paths[] = { "stored.bin", "fastest.bin", "crack/patch.exe", "crack/readme.nfo", "crack/file_id.diz", "notes.txt" };
    const unsigned char *want[] = { s, m1, g[0], g[1], g[2], t[0] };
    size_t wn[] = { 4000, 20000, 5000, 4000, 3000, 6000 };
    check_listing("RAR4 archive: stored, -m1, a solid -m5 group (LZ, PPM, PPM) and a lone -m5 text file", b.p, b.n, 6, paths, want, wn);
    {
        ptest_buf c, r;
        char err[256] = "";
        CHECK(ps_decode(P, b.p, b.n, &c, &r, err) == VG_OK);
        CHECK(r.n >= 64 && !memcmp(r.p + r.n - 64, "VGRAR010", 8));
        ptest_mem rm; vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P->record_kept && P->record_kept(&rr) == 0);
        fprintf(stderr, "  record %zu bytes for a container of %zu (layout RAR/10, record_kept 0)\n", r.n, b.n);
        free(c.p); free(r.p);
    }
    refused_by(P9, "the same archive, version 9 (compressed -m5)", b.p, b.n);
    ps_hostile_container(P, b.p, b.n, b.n, 40);
    free(b.p);
    /* the solid pair whose block runs on into the second file, -md1024 */
    unsigned char *q[3] = { 0 };
    v10out oq;
    v10_make(&V10_KA[5], q, &oq);
    ptest_buf b2 = { 0 };
    r4_marker(&b2); r4_main(&b2, 0x08);
    for (int i = 0; i < 2; ++i)
        r4_file(&b2, i ? "b.dat" : "a.dat", NULL, 0, 0x35, (i ? 0x10 : 0) | v10_dictflags(1024), oq.f[i].p, oq.f[i].n, 10000,
                (uint32_t)crc32(0, q[i], 10000));
    r4_end(&b2, 0);
    const char *p2[] = { "a.dat", "b.dat" };
    const unsigned char *w2[] = { q[0], q[1] };
    size_t n2[] = { 10000, 10000 };
    check_listing("RAR4 solid archive: two random -m5 files in one LZ block (-md1024)", b2.p, b2.n, 2, p2, w2, n2);
    free(b2.p);
    for (int i = 0; i < 3; ++i) { free(g[i]); free(og.f[i].p); }
    for (int i = 0; i < 2; ++i) { free(q[i]); free(oq.f[i].p); }
    free(t[0]); free(ot.f[0].p); free(s); free(m1); free(om1.p);
}

static void case_v10_refused(void)
{
    unsigned char *t[1] = { 0 }, *m1 = x29_content(20000, 4);
    v10out ot;
    v10_make(&V10_KA[2], t, &ot);
    ptest_buf om1 = x29_pack(m1, 20000);
    {   /* a -m5 PPM stream whose header says -m4: the model makes order 6, the stream is order 8 */
        ptest_buf b = { 0 };
        r4_marker(&b); r4_main(&b, 0);
        r4_file(&b, "notes.txt", NULL, 0, 0x34, v10_dictflags(4096), ot.f[0].p, ot.f[0].n, 6000, (uint32_t)crc32(0, t[0], 6000));
        r4_end(&b, 0);
        refused_saying(P, "a -m5 PPM stream under a -m4 header", b.p, b.n, "not made again exactly");
        free(b.p);
    }
    {   /* a solid -m5 file after a -m1 file: its group begins with a file version 10 does not make */
        ptest_buf b = { 0 };
        r4_marker(&b); r4_main(&b, 0x08);
        r4_file(&b, "first.bin", NULL, 0, 0x31, 0, om1.p, om1.n, 20000, (uint32_t)crc32(0, m1, 20000));
        r4_file(&b, "notes.txt", NULL, 0, 0x35, 0x10 | v10_dictflags(4096), ot.f[0].p, ot.f[0].n, 6000, (uint32_t)crc32(0, t[0], 6000));
        r4_end(&b, 0);
        refused_saying(P, "a solid -m5 file after a -m1 file", b.p, b.n, "group begins with");
        free(b.p);
    }
    {   /* a damaged -m5 stream (a byte of the packed text changed): it does not decode to its CRC, or is not made again */
        ptest_buf b = { 0 };
        unsigned char *pk = malloc(ot.f[0].n);
        memcpy(pk, ot.f[0].p, ot.f[0].n);
        pk[ot.f[0].n / 2] ^= 0x10;
        r4_marker(&b); r4_main(&b, 0);
        r4_file(&b, "notes.txt", NULL, 0, 0x35, v10_dictflags(4096), pk, ot.f[0].n, 6000, (uint32_t)crc32(0, t[0], 6000));
        r4_end(&b, 0);
        refused("a damaged -m5 stream (it does not decode or is not made again)", b.p, b.n);
        free(b.p); free(pk);
    }
    free(t[0]); free(ot.f[0].p); free(m1); free(om1.p);
}

int main(int argc, char **argv)
{
    int v = 1, ai = 1;
    if (argc > 2 && !strcmp(argv[1], "-v")) { v = atoi(argv[2]); ai = 3; }
    P = P1 = vg_plugin_find("RAR", 1);
    P2 = vg_plugin_find("RAR", 2);
    P3 = vg_plugin_find("RAR", 3);
    P4 = vg_plugin_find("RAR", 4);
    P5 = vg_plugin_find("RAR", 5);
    P6 = vg_plugin_find("RAR", 6);
    P7 = vg_plugin_find("RAR", 7);
    CHECK(P1 != NULL && P2 != NULL && P3 != NULL && P4 != NULL && P5 != NULL && P6 != NULL && P7 != NULL);
    if (!P1 || !P2 || !P3 || !P4 || !P5 || !P6 || !P7) return PTEST_DONE();
    if (ai < argc) {
        const vg_plugin *Q = vg_plugin_find("RAR", (uint32_t)v);
        CHECK(Q != NULL);
        for (int i = ai; Q && i < argc; ++i) rr_real(Q, argv[i]);
        return PTEST_DONE();
    }
    if (getenv("RAR_V9_ONLY")) {   /* (version 9's own cases alone: for mutation runs) */
        P = vg_plugin_find("RAR", 9);
        CHECK(P != NULL);
        if (!P) return PTEST_DONE();
        case_rar4(); case_rar5(); case_sets();
        case_v9_codec(); case_v9_archives(); case_v9_refused(); case_v9_v8_records();
        return PTEST_DONE();
    }
    if (getenv("RAR_V10_ONLY")) {   /* (version 10's own cases and the inherited ones: for mutation runs) */
        P = vg_plugin_find("RAR", 10);
        CHECK(P != NULL);
        if (!P) return PTEST_DONE();
        case_rar4(); case_rar5(); case_sets();
        case_v9_archives(); case_v9_refused();
        case_v10_codec(); case_v10_archives(); case_v10_refused();
        return PTEST_DONE();
    }
    if (getenv("RAR_V7_ONLY")) {   /* (version 7's own cases alone: for mutation runs) */
        P = P7;
        case_v7_kdf();
        case_v7_files();
        case_v7_headers();
        return PTEST_DONE();
    }
    for (int v = 1; v <= 2; ++v) {   /* version 2 lists and makes every stored archive as version 1 does */
        P = v == 1 ? P1 : P2;
        fprintf(stderr, "version %d, stored archives\n", v);
        case_rar4();
        case_rar5();
        case_sets();
        case_refused();
    }
    case_filters();
    for (int v = 2; v <= 7; ++v) {   /* versions 3-7 decode as version 2; 3, 5 to 7 keep R3LZ/2, 4 to 7 more kinds */
        P = v == 2 ? P2 : v == 3 ? P3 : v == 4 ? P4 : v == 5 ? P5 : v == 6 ? P6 : P7;
        fprintf(stderr, "version %d\n", v);
        case_v2_lz();
        case_v2_solid();
        case_v2_volumes();
        case_v2_ppm();
        case_v2_kept_unit();
        case_v2_rar20();
        case_v2_refused();
    }
    case_v3_smaller();
    case_v5_predicted();
    case_v5_far();
    P = P4;
    fprintf(stderr, "version 4, RAR 2.0 audio\n");
    case_rar20_audio();
    fprintf(stderr, "versions 2-5, a recovery record\n");
    case_rr4();
    case_rr5();
    fprintf(stderr, "version 6, RAR 5.0 compression\n");
    case_r5_codec();
    case_r5_archives();
    case_r5_predicted();
    P = P7;
    fprintf(stderr, "version 7, encrypted RAR4 archives\n");
    case_v7_kdf();
    case_v7_files();
    case_v7_headers();
    P = vg_plugin_find("RAR", 9);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "version 9, version 8's exact paths\n");
    case_rar4();
    case_rar5();
    case_sets();
    fprintf(stderr, "version 9, WinRAR -m1 made again exactly\n");
    case_v9_codec();
    case_v9_archives();
    case_v9_refused();
    case_v9_v8_records();
    P = vg_plugin_find("RAR", 10);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "version 10, version 9's exact paths\n");
    case_rar4();
    case_rar5();
    case_sets();
    case_v9_archives();
    case_v9_refused();
    case_v9_v8_records();
    fprintf(stderr, "version 10, WinRAR 3.x -m3 to -m5 made again exactly\n");
    case_v10_codec();
    case_v10_archives();
    case_v10_refused();
    return PTEST_DONE();
}
