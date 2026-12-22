/* test_isioux.c - the ISIOUX plugin (I-Sioux's game programs). Games are built here: a PE, the project's magic, its
 * structure (a name in the name cipher, form sizes), files under their keystreams (a CWS movie, a program, an MP3, a
 * blob of no known kind that stays structure, the icon's zlib stream), version strings. Each decodes and is made again
 * bit for bit, and its members are the files with the keystream off. Not recognised: no magic. Hostile files and records
 * never crash.
 *
 * Extra arguments are real games: each is decoded and made again bit for bit. */
#include "ppe.h"

#include <zlib.h>

static const vg_plugin *P;

static void xr(unsigned char *b, size_t n, unsigned key) { for (size_t i = 0; i < n; ++i) b[i] ^= (unsigned char)(key + 0x21u * (unsigned)i); }
static void put_file(ptest_buf *a, const unsigned char *d, size_t n, unsigned base)
{
    unsigned char *x = malloc(n); memcpy(x, d, n);
    xr(x, n, (base + (unsigned)n) & 255);
    b_u32(a, 1); b_u32(a, (uint32_t)n); b_put(a, x, n);
    free(x);
}

static void make(ptest_buf *a, unsigned char **parts, size_t *pn, unsigned char *icon, size_t iconn, unsigned char *z, size_t *zn)
{
    ppe_make(a, 2, 700, NULL);
    b_put(a, "\x14\x09\x13\x49\x49\x13\x09\x14", 8);
    b_u32(a, 11); b_u32(a, 0);
    const char *nm = "Gop2Wallpaper";
    b_u32(a, 13); for (int i = 0; i < 13; ++i) b_u8(a, (unsigned)(nm[i] ^ ((0x92 + 13 + 0x21 * i) & 255)));
    b_zeros(a, 32); b_u32(a, 1); b_u32(a, 12); b_u32(a, 8); b_put(a, "MainForm", 8);
    for (int i = 0; i < 24; ++i) b_u32(a, (uint32_t)(i == 4 ? 124 : i == 5 ? 63 : 0));
    put_file(a, parts[0], pn[0], 0x7a);   /* a movie */
    b_zeros(a, 20); b_u32(a, 1); b_u32(a, 1); b_u32(a, 4);
    put_file(a, parts[1], pn[1], 0x7d);   /* a program */
    put_file(a, parts[2], pn[2], 0x7d);   /* music */
    put_file(a, parts[3], pn[3], 0x7d);   /* no known kind under its key: structure */
    /* the icon */
    uLongf cap = compressBound(iconn) + 16;
    compress2(z, &cap, icon, iconn, 9); *zn = cap;
    unsigned char *x = malloc(cap); memcpy(x, z, cap); xr(x, cap, (0xb8 + (unsigned)cap) & 255);
    b_zeros(a, 16); b_u32(a, 0x07d8051e); b_zeros(a, 12); b_u32(a, 0x4c1a2a6e); b_zeros(a, 12);
    b_u32(a, (uint32_t)cap); b_u32(a, (uint32_t)iconn); b_put(a, x, cap); free(x);
    const char *v = "1.0.0.0";
    b_u32(a, 7); for (int i = 0; i < 7; ++i) b_u8(a, (unsigned)(v[i] ^ ((0x92 + 7 + 0x21 * i) & 255)));
    b_u32(a, 0);
}

static void cases(void)
{
    unsigned char *swf = ps_bytes(9000, 1), *dll = ps_bytes(5000, 0), *mp3 = ps_bytes(4000, 1), *odd = ps_bytes(600, 1), *icon = ps_bytes(3000, 0);
    memcpy(swf, "CWS\x0a", 4); memcpy(dll, "MZ\x90\x00", 4); memcpy(mp3, "ID3\x03", 4); memcpy(odd, "CWS\x08", 4);   /* (a movie under the programs' key: not a file of this format) */
    unsigned char *parts[4] = { swf, dll, mp3, odd };
    size_t pn[4] = { 9000, 5000, 4000, 600 }, zn;
    unsigned char *z = malloc(compressBound(3000) + 16);
    ptest_buf a, c, r;
    make(&a, parts, pn, icon, 3000, z, &zn);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, "I-Sioux", a.p, a.n, &c, &r, 80)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.n == 5);
        CHECK(ps_member_is(&l, "file000.swf", c.p, swf, 9000) && ps_member_is(&l, "file001.dll", c.p, dll, 5000));
        CHECK(ps_member_is(&l, "file002.mp3", c.p, mp3, 4000) && ps_member_is(&l, "icon.ico.zlib", c.p, z, zn));
        CHECK(ps_find(&l, "stub.exe") && ps_find(&l, "stub.exe")->size == 0x400 + 2 * 0x400);
        fprintf(stderr, "I-Sioux: %zu bytes, content %zu, record %zu\n", a.n, c.n, r.n);
        ps_hostile_record(P, &c, &r, a.n, r.n, 200);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P, a.p, a.n, a.n, 200);
    a.p[0x400 + 2 * 0x400] ^= 1;
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(z);
    free(swf); free(dll); free(mp3); free(odd); free(icon);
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
        fprintf(stderr, "%s: %zu bytes, %zu members, content %zu, record %zu (%.3f%%):", path, n, l.n, c.n, r.n, 100.0 * (double)r.n / (double)n);
        for (size_t i = 0; i < l.n; ++i) fprintf(stderr, " %s %llu", l.m[i].path, (unsigned long long)l.m[i].size);
        fprintf(stderr, "\n");
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ISIOUX", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) cases();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
