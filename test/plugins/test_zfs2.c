/* test_zfs2.c - ZFS 2 and ZFS 3 (src/plugins/zfs.c, lzo999.h's 1997 variant): Interstate '76 .zfs archives whose LZO1Y files the LZ model keeps
 * (lzmodel.h's LZM_LZO1Y). A synthetic archive of LZO1Y files (plzo1y.h's greedy writer: the model's own kind of parse),
 * an LZO1X file, a stored one and an empty one: made again bit for bit, LZO1Y files by the model, the record a fraction
 * of ZFS 1's; each version refusing the other's record; damaged archives and records. With file arguments: each real
 * archive made again by ZFS 2, and its record against ZFS 1's. */
#include "lzmodel.h"
#include "lzo999.h"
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


/* ---- ZFS 3 and lzo999's 1997 variant ---------------------------------------------------------------------------- */

static const vg_plugin *P3;

/* lzo999 in LZO1X and LZO1Y, LZO999_V1997: its own streams decode to the data and need no correction; another parse's
 * stream (the plzo1y.h writer's: not in 999's shape) has none; LZO1Y with V9 is refused */
static void case_v1997(void)
{
    lzo999 *w = lzo999_new();
    unsigned char *d = malloc(60000), *s = malloc(80000), *o = malloc(60100), *ops = malloc(80000), *b = malloc(80000);
    int bad = 0;
    for (int y = 0; y < 2; ++y)
        for (int kind = 1; kind < 6; ++kind) {
            size_t n = 3000 + (size_t)kind * 9000;
            pc_data(kind, d, n);
            CHECK(lzo999_variant(w, y ? LZO999_1Y : LZO999_1X, LZO999_V1997) == 0);
            size_t m = lzo999_build(w, d, n, NULL, 0, s, 80000), on = 0, used = 0;
            uint64_t made = 0;
            char err[200];
            int ok0 = 0, ok1 = 0, ok2 = 0;
            int ok = m < 80000 && (y ? lzt_lzo1y_split : lzt_lzo1x_split)(s, m, o, 0, 60100, ops, &on, &made, &used, err, sizeof err) == 0 && made == n && used == m && !memcmp(o, d, n);
            unsigned char *c = NULL;
            size_t cn = 99;
            ok0 = ok;
            ok = ok && lzo999_corrections(w, s, m, d, n, &c, &cn) == 0 && cn == 0;
            ok1 = ok;
            free(c);
            /* another parse: the 1Y writer (LZO1Y only) */
            if (ok && y) {
                size_t m2 = lzo1y_write(d, n, s);
                int rc2 = lzo999_corrections(w, s, m2, d, n, &c, &cn);
                ok2 = rc2;
                ok = rc2 == -1;   /* (not a stream in 999's shape: codes and runs it never leaves; ZFS 3 keeps it another way) */
                free(c);
            }
            if (!ok) { ++bad; fprintf(stderr, "  v1997: y %d kind %d (%d %d %d)\n", y, kind, ok0, ok1, ok2); }
        }
    CHECK(bad == 0);
    /* V1997 is not V9: the same data, other streams (the shorter-code rule, the chain, the 3-byte rule) */
    pc_data(1, d, 50000);
    CHECK(lzo999_variant(w, LZO999_1X, LZO999_V9) == 0);
    size_t m9 = lzo999_build(w, d, 50000, NULL, 0, s, 80000);
    CHECK(lzo999_variant(w, LZO999_1X, LZO999_V1997) == 0);
    size_t m7 = lzo999_build(w, d, 50000, NULL, 0, b, 80000);
    CHECK(m9 != m7 || memcmp(s, b, m9) != 0);
    CHECK(lzo999_variant(w, LZO999_1Y, LZO999_V9) == -1 && lzo999_variant(w, 7, LZO999_V1997) == -1);
    /* LZO1Y's far M1: a 3-byte match 1,500 back after a literal run (random bytes around it) */
    {
        pc_data(0, d, 3000);
        memcpy(d + 1600, d + 100, 3);
        CHECK(lzo999_variant(w, LZO999_1Y, LZO999_V1997) == 0);
        size_t m = lzo999_build(w, d, 3000, NULL, 0, s, 80000), on = 0, used = 0;
        uint64_t made = 0;
        char err[200];
        CHECK(m < 3000 && lzt_lzo1y_split(s, m, o, 0, 3100, ops, &on, &made, &used, err, sizeof err) == 0 && made == 3000 && !memcmp(o, d, 3000));
    }
    /* known answers: V1997's own streams, both codes (recorded once they made I76.ZFS's files with 0.2 and 0.55% of
     * corrections) */
    {
        uint64_t h[2];
        size_t mm[2];
        for (int y = 0; y < 2; ++y) {
            /* every kind of data (two letters: thousands of candidates a key; records: 3-byte matches after runs) */
            h[y] = 0xcbf29ce484222325ull;
            mm[y] = 0;
            lzo999_variant(w, y ? LZO999_1Y : LZO999_1X, LZO999_V1997);
            for (int kind = 1; kind < 6; ++kind) {
                pc_data(kind, d, 60000);
                size_t m = lzo999_build(w, d, 60000, NULL, 0, s, 80000);
                mm[y] += m;
                for (size_t i = 0; i < m; ++i) h[y] = (h[y] ^ s[i]) * 0x100000001b3ull;
                /* and each decodes back */
                size_t on = 0, used = 0; uint64_t made = 0; char err[200];
                unsigned char *dd = malloc(60100), *op = malloc(80000);
                CHECK((y ? lzt_lzo1y_split : lzt_lzo1x_split)(s, m, dd, 0, 60100, op, &on, &made, &used, err, sizeof err) == 0 && made == 60000 && !memcmp(dd, d, 60000));
                free(dd); free(op);
            }
        }
#define KA_X_N 79773
#define KA_X_H 0x7db11d7434f1bf30ull
#define KA_Y_N 78064
#define KA_Y_H 0xd5b0648e762ffb75ull
        CHECK(mm[0] == KA_X_N && h[0] == KA_X_H && mm[1] == KA_Y_N && h[1] == KA_Y_H);
        if (mm[0] != KA_X_N || h[0] != KA_X_H || mm[1] != KA_Y_N || h[1] != KA_Y_H)
            fprintf(stderr, "  v1997 known answers: %zu 0x%016llxull %zu 0x%016llxull\n", mm[0], (unsigned long long)h[0], mm[1], (unsigned long long)h[1]);
    }
    free(d); free(s); free(o); free(ops); free(b);
    lzo999_free(w);
}

static void case_zfs3(void)
{
    enum { NF = 6 };
    static unsigned char D[NF][30000];
    zf f[NF];
    static const char *names[NF] = { "01sbu01.wav", "a2fnsg16.pix", "01sgc12.wav", "m1.map", "m2.map", "zz.wav" };
    lzo999 *w = lzo999_new();
    unsigned char *s = malloc(60000);
    for (int i = 0; i < NF; ++i) {
        memset(&f[i], 0, sizeof f[i]);
        f[i].name = names[i];
        f[i].ds = 4000 + (size_t)i * 4000;
        pc_data(1 + i % 5, D[i], f[i].ds);
        f[i].method = i == 1 ? 0 : (i % 2 && i != 5) ? 2 : 4;
        if (!f[i].method) { wbytes(&f[i].data, D[i], f[i].ds); continue; }
        lzo999_variant(w, f[i].method == 4 ? LZO999_1Y : LZO999_1X, LZO999_V1997);
        size_t m = i == 5 ? lzo1y_write(D[i], f[i].ds, s) : lzo999_build(w, D[i], f[i].ds, NULL, 0, s, 60000);
        wbytes(&f[i].data, s, m);
    }
    free(s);
    lzo999_free(w);
    ptest_buf a = make_zfs(f, NF, 4), c, rec;
    char stats[300] = "", err[256];
    P = P3;
    CHECK(round_trip("zfs3", a.p, a.n, &c, &rec, 60, stats));
    fprintf(stderr, "  zfs3: %zu bytes, record %zu: %s\n", a.n, rec.n, stats);
    CHECK(strstr(stats, "1 stored files, 1 LZO1X by 1997's 999, 0 by the model, 0 by ops, 3 LZO1Y by 1997's 999, 1 by the model") != NULL);
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == NF);
    for (int i = 0; i < NF; ++i) check_member(&l, &c, f[i].name, D[i], f[i].ds);
    free_listing(&l);
    free(c.p); free(rec.p);
    P = P2;
    later_version("zfs3-later", P3, a.p, a.n, "by 1997's 999", 2.5);
    P = P3;
    fuzz_archive("zfs3", a.p, a.n, 60);
    fuzz_record("zfs3", a.p, a.n, 150);
    for (int i = 0; i < NF; ++i) free(f[i].data.p);
    free(a.p);
}

int main(int argc, char **argv)
{
    P1 = vg_plugin_find("ZFS", 1);
    P2 = vg_plugin_find("ZFS", 2);
    P3 = vg_plugin_find("ZFS", 3);
    CHECK(P1 && P2 && P3);
    if (!P1 || !P2 || !P3) return PTEST_DONE();
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) { P = P3; real_file(argv[i], NULL); }
        return PTEST_DONE();
    }
    fprintf(stderr, "ZFS 2\n");
    case_zfs2();
    case_v1997();
    case_zfs3();
    return PTEST_DONE();
}
