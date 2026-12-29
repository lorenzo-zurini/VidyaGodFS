/* test_vise.c - the VISE plugin (MindVision Installer VISE for Windows). Installers are built here: a PE, "ESIV", its
 * header, a block ending with the file count, files whose data is a raw deflate stream (zlib at levels 9 and 1, and one
 * stream of a stored block) with its bytes swapped in pairs (one of odd length, one with a byte after its stream), then a
 * catalog in the clear and the trailer. Each decodes and is made again bit for bit; its members are the files as they
 * are. Not recognised: no trailer, a count that the files do not follow; a file whose data does not inflate is kept raw
 * and not listed. Hostile files and records never crash.
 *
 * Extra arguments are real installers: each is decoded and made again bit for bit. */
#include "ppe.h"
#include "vised.h"

#include <zlib.h>


static const vg_plugin *P, *P2;

static void put_file(ptest_buf *a, const char *name, const unsigned char *d, size_t n, int level, int extra, int broken)
{
    ptest_buf z = { 0 };
    if (level == -2) {   /* VISE's own deflate (vised.h), padded with a zero byte to an even length */
        z.cap = n + n / 8 + 1024; z.p = malloc(z.cap);
        z.n = vised_encode(d, n, z.p, z.cap);
        if (z.n & 1) z.p[z.n++] = 0;
    } else if (level < 0) {   /* one stored block */
        b_u8(&z, 1); b_u16(&z, (unsigned)n); b_u16(&z, (unsigned)~n & 0xffff); b_put(&z, d, n);
    } else {
        z_stream s; memset(&s, 0, sizeof s);
        deflateInit2(&s, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        size_t cap = deflateBound(&s, (uLong)n) + 16;
        z.p = malloc(cap); z.cap = cap;
        s.next_in = (Bytef *)d; s.avail_in = (uInt)n; s.next_out = z.p; s.avail_out = (uInt)cap;
        deflate(&s, Z_FINISH); z.n = cap - s.avail_out; deflateEnd(&s);
    }
    for (int k = 0; k < extra; ++k) b_u8(&z, 0x5a);
    if (broken) z.p[0] ^= 0x06;   /* (block type 3) */
    for (size_t k = 0; k + 1 < z.n; k += 2) { unsigned char x = z.p[k]; z.p[k] = z.p[k + 1]; z.p[k + 1] = x; }
    b_u8(a, (unsigned)strlen(name)); b_put(a, name, strlen(name));
    b_u32(a, 0x544a28dc); b_u32(a, 0); b_u32(a, 0); b_u32(a, (uint32_t)z.n); b_put(a, z.p, z.n);
    free(z.p);
}

static void make(ptest_buf *a, const unsigned char *t, int count_off, int trailer, int broken)
{
    ppe_make(a, 2, 800, NULL);
    size_t E = a->n;
    b_put(a, "ESIV", 4); b_u32(a, 0x3a07bc24); b_u32(a, 1); b_u32(a, 0);
    for (int k = 0; k < 40; ++k) b_u8(a, (unsigned)(k * 37 + 11));   /* (the block this plugin does not read) */
    b_u16(a, 9); b_u16(a, (unsigned)(4 + count_off));
    put_file(a, "vise32ex.dll", t, 40000, 9, 1, 0);
    put_file(a, "English.vlg", t + 100, 3001, 1, 0, 0);
    put_file(a, "readme.txt", t + 7, 500, -1, 0, 0);
    put_file(a, "jpeg.dll", t + 50, 9000, 6, 0, broken);
    for (int k = 0; k < 300; ++k) b_u8(a, (unsigned)"\x07\x00English\x00\x01"[k % 11]);
    if (trailer) b_put(a, "ESIV\0\x10\x01\0", 8); else b_put(a, "ESIV\0\x10\x02\0", 8);
    p32(a->p + E + 12, (uint32_t)(a->n - E - 8));
}

/* an installer of VISE's own streams (vised.h): vise32ex.dll odd (a zero pad byte), English.vlg, readme.txt (VISE's own
 * deflate of short text), jpeg.dll broken (does not inflate) when broken */
static void make2(ptest_buf *a, const unsigned char *t, int broken, int zlib_one)
{
    ppe_make(a, 2, 800, NULL);
    size_t E = a->n;
    b_put(a, "ESIV", 4); b_u32(a, 0x3a07bc24); b_u32(a, 1); b_u32(a, 0);
    for (int k = 0; k < 40; ++k) b_u8(a, (unsigned)(k * 37 + 11));
    b_u16(a, 9); b_u16(a, 4);
    put_file(a, "vise32ex.dll", t, 40000, -2, 0, 0);
    put_file(a, "English.vlg", t + 100, 3001, zlib_one ? 1 : -2, 0, 0);   /* (zlib level 1: not VISE's) */
    put_file(a, "readme.txt", t + 7, 500, zlib_one == 2 ? -1 : -2, 0, 0);
    put_file(a, "jpeg.dll", t + 50, 9000, -2, 0, broken);
    for (int k = 0; k < 300; ++k) b_u8(a, (unsigned)"\x07\x00English\x00\x01"[k % 11]);
    b_put(a, "ESIV\0\x10\x01\0", 8);
    p32(a->p + E + 12, (uint32_t)(a->n - E - 8));
}

/* the contents of the known answers: kat_a (a small alphabet, runs, bytes of the zero hash bucket, far repeats) and kat_b
 * (words, runs of 40 to 340 bytes, far copies): where VISE's settings decide otherwise than zlib's (kat_a: the 15-bit hash
 * and the 32 KiB symbol buffer; kat_b: no good-match cut and zlib 1.0's block truncation; both: level 9) */
static unsigned char *kat_a(size_t n)
{
    unsigned char *t = malloc(n);
    uint32_t x = 12345;
    for (size_t i = 0; i < n; ++i) {
        x = x * 1103515245u + 12345u;
        unsigned v = (x >> 16) & 0xff;
        size_t ph = (i / 4096) % 4;
        if (ph == 0) t[i] = (unsigned char)(v & 0x1f);
        else if (ph == 1) t[i] = (i % 61 < 50) ? 0x66 : (unsigned char)v;
        else if (ph == 2) t[i] = (unsigned char)((v & 0xf0) | ((i & 3) ? 0 : v & 0x0f));
        else t[i] = i >= 30000 ? t[i - 30000 + (v & 3)] : (unsigned char)v;
    }
    return t;
}
static unsigned char *kat_b(size_t n)
{
    static const char *w[] = { "the ", "file ", "setup ", "install ", "of ", "and ", "VISE ", "folder ", "to ", "a ", "copy ", "disk " };
    unsigned char *t = malloc(n);
    uint32_t x = 12345;
    size_t i = 0;
    while (i < n) {
        x = x * 1103515245u + 12345u;
        unsigned v = (x >> 16) & 0xffff;
        size_t ph = (i / 8192) % 5, k;
        if (ph == 0) { const char *s = w[v % 12]; for (k = 0; s[k] && i < n; ++k) t[i++] = (unsigned char)s[k]; }
        else if (ph == 1) { size_t L = 40 + v % 300; for (k = 0; k < L && i < n; ++k) t[i++] = 0x66; if (i < n) t[i++] = (unsigned char)(v >> 8); }
        else if (ph == 2) { t[i++] = (unsigned char)((v & 0xf0)); if (i < n) t[i++] = 0; if (i < n) t[i++] = 0; if (i < n) t[i++] = (unsigned char)(v >> 8); }
        else if (ph == 3) { size_t L = 3 + v % 40, from = i > 30000 ? i - 30000 + (v % 512) : 0; for (k = 0; k < L && i < n; ++k) t[i++] = i > 30000 ? t[from + k] : (unsigned char)(v >> (k & 7)); }
        else t[i++] = (unsigned char)(v >> 3);
    }
    return t;
}
static void cases2(void)
{
    /* VISE's deflate (vised.h): known answers (CRC-32 of its streams of the crafted texts; these settings make all 14 real
     * file streams of the four installers bit for bit) */
    {
        static const uint32_t want[] = { 0x2b77619eu, 0x84a1748bu, 0x10bfcdd8u, 0x22006ba7u };
        unsigned char *ta = kat_a(200000), *tb = kat_b(200000), *o = malloc(260000);
        for (int k = 0; k < 4; ++k) {
            unsigned char *t = k < 2 ? ta : tb;
            size_t sz = (k & 1) ? 200000 : 70000;
            size_t m = vised_encode(t, sz, o, 260000);
            uint32_t crc = (uint32_t)crc32(0, o, (uInt)m);
            if (crc != want[k]) fprintf(stderr, "  vised known answer %d: %zu bytes, crc %08x\n", k, m, crc);
            CHECK(crc == want[k]);
            /* the stream inflates to its content */
            z_stream s; memset(&s, 0, sizeof s);
            unsigned char *back = malloc(sz + 1);
            inflateInit2(&s, -15);
            s.next_in = o; s.avail_in = (uInt)m; s.next_out = back; s.avail_out = (uInt)sz + 1;
            CHECK(inflate(&s, Z_FINISH) == Z_STREAM_END && s.total_out == sz && memcmp(back, t, sz) == 0);
            inflateEnd(&s); free(back);
        }
        free(ta); free(tb); free(o);
    }
    unsigned char *t = ps_bytes(60000, 0);
    ptest_buf a, c, r;
    char err[256] = "";
    /* every stream VISE's own: made again with no record bytes kept, record_kept 0 */
    make2(&a, t, 0, 0);
    if (ps_round_trip(P2, "VISE 2", a.p, a.n, &c, &r, 80)) {
        listing l;
        CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 6 && ps_find(&l, "vise.catalog") && ps_find(&l, "vise.catalog")->size == 300);
        CHECK(ps_member_is(&l, "vise32ex.dll", c.p, t, 40000) && ps_member_is(&l, "jpeg.dll", c.p, t + 50, 9000));
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->record_kept && P2->record_kept(&rr) == 0);
        ps_hostile_record(P2, &c, &r, a.n, r.n, 200);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    {
        ptest_buf c1 = { 0 }, r1 = { 0 };
        CHECK(ps_decode(P2, a.p, a.n, &c1, &r1, err) == VG_OK && strstr(err, "4 by VISE's deflate") != NULL);
        fprintf(stderr, "VISE 2: %s\n", err);
        free(c1.p); free(r1.p);
    }
    ps_hostile_container(P2, a.p, a.n, a.n, 200);
    free(a.p);
    /* VISE 1's exact path carried: a zlib family stream beside VISE's own */
    make2(&a, t, 0, 1);
    {
        CHECK(ps_round_trip(P2, "VISE 2, a zlib stream", a.p, a.n, &c, &r, 40));
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->record_kept(&rr) == 0);
        free(c.p); free(r.p);
        CHECK(ps_decode(P2, a.p, a.n, &c, &r, err) == VG_OK && strstr(err, "3 by VISE's deflate, 1 by the zlib family") != NULL);
        if (!strstr(err, "1 by the zlib family")) fprintf(stderr, "  %s\n", err);
        free(c.p); free(r.p);
    }
    free(a.p);
    /* a stream neither makes (one stored block): VISE 1 keeps its tokens, VISE 2 refuses the installer */
    make2(&a, t, 0, 2);
    CHECK(ps_decode(P2, a.p, a.n, &c, &r, err) == VG_ERR && strstr(err, "refused") != NULL);
    free(c.p); free(r.p);
    CHECK(ps_decode(P, a.p, a.n, &c, &r, err) == VG_OK);
    free(c.p); free(r.p);
    free(a.p);
    /* damaged as shipped (does not inflate): stored, a member of its own */
    make2(&a, t, 1, 0);
    {
        listing l;
        CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.n == 6 && ps_find(&l, "jpeg.dll") != NULL);
        ps_free_listing(&l);
        CHECK(ps_round_trip(P2, "VISE 2, damaged as shipped", a.p, a.n, &c, &r, 20));
        CHECK(ps_decode(P2, a.p, a.n, &c, &r, err) == VG_OK && strstr(err, "1 damaged") != NULL);
        free(c.p); free(r.p);
    }
    free(a.p);
    /* VISE 1's own cases through VISE 2: the zlib streams with no byte after them are made (the family) */
    free(t);
}

static void cases(void)
{
    unsigned char *t = ps_bytes(60000, 0);
    ptest_buf a, c, r;
    make(&a, t, 0, 1, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, "VISE", a.p, a.n, &c, &r, 80)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 5);
        CHECK(ps_member_is(&l, "vise32ex.dll", c.p, t, 40000) && ps_member_is(&l, "English.vlg", c.p, t + 100, 3001));
        CHECK(ps_member_is(&l, "readme.txt", c.p, t + 7, 500) && ps_member_is(&l, "jpeg.dll", c.p, t + 50, 9000));
        CHECK(ps_find(&l, "stub.exe") && ps_find(&l, "stub.exe")->size == 0x400 + 2 * 0x400);
        fprintf(stderr, "VISE: %zu bytes, content %zu, record %zu\n", a.n, c.n, r.n);
        CHECK(r.n < 2000);   /* (zlib's streams: family units of a few bytes) */
        ps_hostile_record(P, &c, &r, a.n, r.n, 200);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P, a.p, a.n, a.n, 200);
    free(a.p);
    /* not recognised: the trailer changed; a count the files do not follow (5 files claimed) */
    make(&a, t, 0, 0, 0); CHECK(ps_recognise(P, a.p, a.n) == 0); free(a.p);
    make(&a, t, 1, 1, 0); CHECK(ps_recognise(P, a.p, a.n) == 0); free(a.p);
    make(&a, t, 0, 1, 0);   /* a name with a control byte: no file chain */
    {
        size_t at = 0;
        for (size_t k = 0; k + 12 < a.n; ++k) if (memcmp(a.p + k, "vise32ex.dll", 12) == 0) { at = k; break; }
        CHECK(at != 0);
        a.p[at + 4] = 0x07;
        CHECK(ps_recognise(P, a.p, a.n) == 0);
    }
    free(a.p);
    /* a file that does not inflate: kept raw, not listed, the rest made again */
    make(&a, t, 0, 1, 1);
    {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 4 && !ps_find(&l, "jpeg.dll"));
        ps_free_listing(&l);
        CHECK(ps_round_trip(P, "VISE, a file kept raw", a.p, a.n, &c, &r, 20));
        free(c.p); free(r.p);
    }
    free(a.p); free(t);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 40)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a, n, &l, err) == VG_OK && l.order_ok);
        fprintf(stderr, "%s: %zu bytes, %zu members, content %zu, record %zu (%.2f%%):", path, n, l.n, c.n, r.n, 100.0 * (double)r.n / (double)n);
        for (size_t i = 0; i < l.n; ++i) fprintf(stderr, " %s %llu", l.m[i].path, (unsigned long long)l.m[i].size);
        fprintf(stderr, "\n");
        if (P->record_kept) { ptest_mem rm; vg_reader rr = ptest_reader(&rm, r.p, r.n); fprintf(stderr, "  record_kept %llu\n", (unsigned long long)P->record_kept(&rr)); }
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("VISE", 1);
    P2 = vg_plugin_find("VISE", 2);
    CHECK(P != NULL && P2 != NULL);
    if (!P || !P2) return PTEST_DONE();
    if (argc == 1) { cases(); cases2(); }
    for (int i = 1; i < argc; ++i) { real(argv[i]); const vg_plugin *P1 = P; P = P2; real(argv[i]); P = P1; }
    return PTEST_DONE();
}
