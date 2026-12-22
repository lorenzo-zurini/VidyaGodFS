/* test_vise.c - the VISE plugin (MindVision Installer VISE for Windows). Installers are built here: a PE, "ESIV", its
 * header, a block ending with the file count, files whose data is a raw deflate stream (zlib at levels 9 and 1, and one
 * stream of a stored block) with its bytes swapped in pairs (one of odd length, one with a byte after its stream), then a
 * catalog in the clear and the trailer. Each decodes and is made again bit for bit; its members are the files as they
 * are. Not recognised: no trailer, a count that the files do not follow; a file whose data does not inflate is kept raw
 * and not listed. Hostile files and records never crash.
 *
 * Extra arguments are real installers: each is decoded and made again bit for bit. */
#include "ppe.h"

#include <zlib.h>

static const vg_plugin *P;

static void put_file(ptest_buf *a, const char *name, const unsigned char *d, size_t n, int level, int extra, int broken)
{
    ptest_buf z = { 0 };
    if (level < 0) {   /* one stored block */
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
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("VISE", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) cases();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
