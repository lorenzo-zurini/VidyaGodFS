/* test_zfs2.c - ZFS 2 (src/plugins/zfs.c): Interstate '76 .zfs archives whose LZO1Y files the LZ model keeps
 * (lzmodel.h's LZM_LZO1Y). A synthetic archive of LZO1Y files (plzo1y.h's greedy writer: the model's own kind of parse),
 * an LZO1X file, a stored one and an empty one: made again bit for bit, LZO1Y files by the model, the record a fraction
 * of ZFS 1's; each version refusing the other's record; damaged archives and records. With file arguments: each real
 * archive made again by ZFS 2, and its record against ZFS 1's. */
#include "lzmodel.h"
#include "lztok.h"

#include "pcodec.h"
#include "plzo1y.h"
#include "ppc.h"

typedef struct zf { const char *name; unsigned method; ptest_buf data; size_t ds; } zf;

static ptest_buf make_zfs(zf *f, int nf, unsigned B)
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
            size_t e = blk + 4 + j * es;
            memcpy(a.p + e, z->name, strlen(z->name));
            p32(a.p + e + L, (uint32_t)a.n); p32(a.p + e + L + 4, (uint32_t)(i + (int)j)); p32(a.p + e + L + 8, (uint32_t)z->data.n);
            p32(a.p + e + L + 12, 867972556u); p32(a.p + e + L + 16, z->method | (uint32_t)(z->method ? z->ds : 0) << 8);
            wbytes(&a, z->data.p, z->data.n);
        }
    }
    return a;
}

static const vg_plugin *P1, *P2;

static void case_zfs2(void)
{
    enum { NF = 9 };
    static unsigned char D[NF][40000];
    zf f[NF];
    static const char *names[NF] = { "01sbu01.wav", "01sgc06.wav", "a2fnsg16.pix", "01sgc12.wav", "empty.txt", "m1.map", "m2.map", "zz.wav", "big.wav" };
    unsigned char *s = malloc(60000);
    for (int i = 0; i < NF; ++i) {
        memset(&f[i], 0, sizeof f[i]);
        f[i].name = names[i];
        f[i].ds = i == 4 ? 0 : 3000 + (size_t)i * 4000;
        pc_data(1 + i % 5, D[i], f[i].ds);
        f[i].method = i == 2 || i == 4 ? 0 : i == 1 ? 2 : 4;
        if (f[i].method == 0) wbytes(&f[i].data, D[i], f[i].ds);
        else if (f[i].method == 4) { size_t m = lzo1y_write(D[i], f[i].ds, s); wbytes(&f[i].data, s, m); }
        else {   /* LZO1X: literals only (a run, then the end) */
            w8(&f[i].data, 0); size_t v = f[i].ds - 18; while (v > 255) { w8(&f[i].data, 0); v -= 255; } w8(&f[i].data, (unsigned)v);
            wbytes(&f[i].data, D[i], f[i].ds);
            w8(&f[i].data, 0x11); w8(&f[i].data, 0); w8(&f[i].data, 0);
        }
    }
    free(s);
    ptest_buf a = make_zfs(f, NF, 4), c, rec;
    char stats[300] = "", err[256];
    P = P2;
    CHECK(round_trip("zfs2", a.p, a.n, &c, &rec, 80, stats));
    fprintf(stderr, "  zfs2: %zu bytes, record %zu: %s\n", a.n, rec.n, stats);
    CHECK(strstr(stats, "6 LZO1Y by the model, 0 LZO1Y by ops") != NULL);
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == NF);
    for (int i = 0; i < NF; ++i) check_member(&l, &c, f[i].name, D[i], f[i].ds);
    free_listing(&l);
    free(c.p); free(rec.p);
    /* ZFS 2's record against ZFS 1's (the LZO1Y files' ops), both ways refused */
    P = P1;
    later_version("zfs2-later", P2, a.p, a.n, "LZO1Y by the model", 2.0);
    P = P2;
    fuzz_archive("zfs2", a.p, a.n, 60);
    fuzz_record("zfs2", a.p, a.n, 150);
    for (int i = 0; i < NF; ++i) free(f[i].data.p);
    free(a.p);
}

int main(int argc, char **argv)
{
    P1 = vg_plugin_find("ZFS", 1);
    P2 = vg_plugin_find("ZFS", 2);
    CHECK(P1 && P2);
    if (!P1 || !P2) return PTEST_DONE();
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) { P = P2; real_file(argv[i], NULL); }
        return PTEST_DONE();
    }
    fprintf(stderr, "ZFS 2\n");
    case_zfs2();
    return PTEST_DONE();
}
