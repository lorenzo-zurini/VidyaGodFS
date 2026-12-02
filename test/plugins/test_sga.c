/* test_sga.c - the SGA plugin, version 1: a Homeworld 2 archive made here (a ToC, folders, stored and zlib files with
 * Relic's 264 bytes before each, two files sharing one range, a file of no bytes, a zlib file stating another size)
 * decodes to its files and is made again bit for bit; paths are alias/folder/name; overlapping files, a version other
 * than 2 and damaged archives and records are refused or read without a crash.
 *
 * Extra arguments are real SGA archives to round-trip too (read only).
 */
#include "psimple.h"

#include <zlib.h>

static const vg_plugin *P;

typedef struct sf { const char *name; int folder; int flags; const unsigned char *d; size_t n; int same_as; int stated_extra; } sf;

static void make(ptest_buf *b, const sf *f, size_t nf, int overlap)
{
    const char *folders[] = { "", "scripts", "scripts\\ai" };
    /* strings */
    ptest_buf st;
    memset(&st, 0, sizeof st);
    uint32_t fo_name[3], fi_name[16];
    for (int i = 0; i < 3; ++i) { fo_name[i] = (uint32_t)st.n; b_put(&st, folders[i], strlen(folders[i]) + 1); }
    for (size_t i = 0; i < nf; ++i) { fi_name[i] = (uint32_t)st.n; b_put(&st, f[i].name, strlen(f[i].name) + 1); }
    /* data: per file 264 bytes then its stored bytes */
    ptest_buf data;
    memset(&data, 0, sizeof data);
    uint32_t off[16], cn[16], dn[16];
    for (size_t i = 0; i < nf; ++i) {
        if (f[i].same_as >= 0) { off[i] = off[f[i].same_as]; cn[i] = cn[f[i].same_as]; dn[i] = dn[f[i].same_as]; continue; }
        b_name(&data, f[i].name, 256);
        b_u32(&data, 0x3FDF91A8u);
        b_u32(&data, (uint32_t)crc32(0, f[i].d, (uInt)f[i].n));
        off[i] = (uint32_t)data.n;
        dn[i] = (uint32_t)f[i].n + (uint32_t)f[i].stated_extra;
        if (!f[i].flags) { b_put(&data, f[i].d, f[i].n); cn[i] = (uint32_t)f[i].n; }
        else {
            uLongf z = compressBound(f[i].n);
            unsigned char *zb = malloc(z);
            compress2(zb, &z, f[i].d, f[i].n, 9);
            b_put(&data, zb, z);
            cn[i] = (uint32_t)z;
            free(zb);
        }
    }
    if (overlap) off[nf - 1] = off[3] + 1;
    /* the data header */
    uint32_t toc = 24, fo = toc + 138, fi = fo + 12 * 3, so = fi + 17 * (uint32_t)nf, dhn = so + (uint32_t)st.n;
    memset(b, 0, sizeof *b);
    b_put(b, "_ARCHIVE", 8);
    b_u32(b, 2);
    b_zeros(b, 16);
    for (const char *p = "TestArchive"; *p; ++p) b_u16(b, (unsigned char)*p);
    b_zeros(b, 128 - 2 * 11);
    b_zeros(b, 16);
    b_u32(b, dhn);
    b_u32(b, 180 + dhn);
    b_u32(b, toc); b_u16(b, 1); b_u32(b, fo); b_u16(b, 3); b_u32(b, fi); b_u16(b, (unsigned)nf); b_u32(b, so); b_u16(b, 9);
    b_name(b, "data", 64); b_name(b, "test", 64);
    b_u16(b, 0); b_u16(b, 3); b_u16(b, 0); b_u16(b, (unsigned)nf); b_u16(b, 0);
    /* folders: root holds file 0, scripts 1..3, scripts\ai the rest */
    b_u32(b, fo_name[0]); b_u16(b, 1); b_u16(b, 2); b_u16(b, 0); b_u16(b, 1);
    b_u32(b, fo_name[1]); b_u16(b, 2); b_u16(b, 3); b_u16(b, 1); b_u16(b, 3);
    b_u32(b, fo_name[2]); b_u16(b, 3); b_u16(b, 3); b_u16(b, 3); b_u16(b, (unsigned)nf);
    for (size_t i = 0; i < nf; ++i) { b_u32(b, fi_name[i]); b_u8(b, (unsigned)f[i].flags); b_u32(b, off[i]); b_u32(b, cn[i]); b_u32(b, dn[i]); }
    b_put(b, st.p, st.n);
    b_put(b, data.p, data.n);
    free(st.p);
    free(data.p);
}

static void case_sga(void)
{
    unsigned char *t = ps_bytes(70000, 0), *r = ps_bytes(5000, 1);
    sf f[] = {
        { "readme.txt", 0, 0, r, 1000, -1, 0 },
        { "main.lua", 1, 16, t, 60000, -1, 0 },
        { "same.lua", 1, 16, t, 60000, 1, 0 },
        { "cpu.lua", 2, 32, t + 100, 5000, -1, 0 },
        { "empty.lua", 2, 0, t, 0, -1, 0 },
        { "odd.lua", 2, 32, t + 500, 3000, -1, 7 },
    };
    ptest_buf b, c, rec;
    make(&b, f, 6, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_round_trip(P, "sga", b.p, b.n, &c, &rec, 80));
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    CHECK(ps_member_is(&L, "data/readme.txt", c.p, r, 1000));
    CHECK(ps_member_is(&L, "data/scripts/main.lua", c.p, t, 60000));
    CHECK(ps_member_is(&L, "data/scripts/same.lua", c.p, t, 60000));
    CHECK(ps_member_is(&L, "data/scripts/ai/cpu.lua", c.p, t + 100, 5000));
    CHECK(ps_member_is(&L, "data/scripts/ai/empty.lua", c.p, NULL, 0));
    const lmember *m = ps_find(&L, "data/scripts/ai/odd.lua");
    CHECK(m && m->size == 3007 && memcmp(c.p + m->at, t + 500, 3000) == 0 && c.p[m->at + 3006] == 0);
    CHECK(c.n == 1000 + 60000 + 5000 + 3007);
    ps_free_listing(&L);
    fprintf(stderr, "  SGA: %zu bytes, content %zu, record %zu\n", b.n, c.n, rec.n);
    CHECK(rec.n < 4 * 264 + 600 + 3200);   /* the 264-byte heads, the header, one stream kept RAW */
    ps_hostile_record(P, &c, &rec, b.n, rec.n, 300);
    ps_hostile_container(P, b.p, b.n, 180 + 24 + 138 + 36 + 17 * 6, 200);
    free(c.p);
    free(rec.p);
    free(b.p);
    make(&b, f, 6, 1);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_ERR && strstr(err, "overlap"));
    ps_free_listing(&L);
    p32(b.p + 8, 4);
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(b.p);
    free(t);
    free(r);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 20));
    fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", path, n, c.n, r.n);
    free(c.p);
    free(r.p);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("SGA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "an SGA archive\n");
    case_sga();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
