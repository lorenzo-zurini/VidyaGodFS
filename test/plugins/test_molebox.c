/* test_molebox.c - the MOLEBOX plugin, version 1: packages made here as MoleBox lays res.pak out (each file a table of
 * 64 KiB chunk sizes, then its chunks: zlib at level 9, or stored with bit 31 when zlib does not shrink them; random
 * filler of 2 to 14 bytes after each file; the directory of names and 16-byte entries; the 44-byte trailer with the
 * plain directory's MD5), every chunk and the directory IDEA-ECB over their whole blocks under Cradle of Rome's key.
 * Members by their names ('\' folders), every zlib chunk a family unit, round trips bit for bit (whole, in odd pieces, at
 * random places); two files sharing one chunk; a chunk zlib's levels do not make (level 0: its tokens) and a damaged
 * chunk (RAW: the package still made again); a package no known key decrypts, other flags, a table outside the data and
 * a wrong size refused; damaged records refused or still exact; random damage never crashes.
 *
 * Extra arguments are real packages to round-trip too (read only), their numbers printed.
 */
#define _GNU_SOURCE
#include "pconsole.h"

#include "idea.h"
#include "md5.h"

#include <zlib.h>

static const uint8_t KEY[16] = { 0x94, 0xB6, 0x99, 0xBE, 0xE4, 0xB0, 0x62, 0x30, 0x84, 0x32, 0x63, 0xA9, 0x13, 0x78, 0x77, 0xF6 };

static void w32(ptest_buf *b, uint32_t v) { unsigned char c[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ptest_buf_write(b, c, 4); }
static void p32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mf { const char *name; const unsigned char *d; size_t n; int share; } mf;   /* share: 1 = the file before's data */

typedef struct opts { int level; uint32_t flags; int break_md5; } opts;

static ptest_buf make_box(const mf *f, int n, opts o)
{
    vg_idea k;
    vg_idea_init(&k, KEY);
    ptest_buf b = { 0 }, names = { 0 };
    uint32_t *noff = calloc((size_t)n, 4), *doff = calloc((size_t)n, 4);
    unsigned char *z = malloc(2 * 0x10000 + 64);
    uint64_t st = 0x5EED;
    for (int i = 0; i < n; ++i) {
        noff[i] = (uint32_t)names.n;
        ptest_buf_write(&names, f[i].name, strlen(f[i].name) + 1);
        if (f[i].share) { doff[i] = doff[i - 1]; continue; }
        size_t nc = (f[i].n + 0xFFFF) / 0x10000;
        size_t tab = b.n;
        for (size_t c = 0; c < nc; ++c) w32(&b, 0);
        doff[i] = (uint32_t)b.n;
        for (size_t c = 0; c < nc; ++c) {
            size_t len = f[i].n - c * 0x10000 < 0x10000 ? f[i].n - c * 0x10000 : 0x10000;
            uLongf zn = 2 * 0x10000 + 64;
            compress2(z, &zn, f[i].d + c * 0x10000, (uLong)len, o.level);
            uint32_t word;
            size_t at = b.n;
            if (zn < len) { ptest_buf_write(&b, z, zn); word = (uint32_t)zn; }
            else { ptest_buf_write(&b, f[i].d + c * 0x10000, len); word = 0x80000000u | (uint32_t)len; }
            vg_idea_ecb(&k, 0, b.p + at, (b.n - at) / 8);
            p32(b.p + tab + 4 * c, word);
        }
        int fill = 2 + 4 * (i % 4);
        for (int j = 0; j < fill; ++j) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; unsigned char c = (unsigned char)st; ptest_buf_write(&b, &c, 1); }
    }
    ptest_buf d = { 0 };
    ptest_buf_write(&d, names.p, names.n);
    for (int i = 0; i < n; ++i) { w32(&d, noff[i]); w32(&d, doff[i]); w32(&d, (uint32_t)f[i].n); w32(&d, o.flags ? o.flags : 0x33); }
    while (d.n % 8) { unsigned char zero = 0; ptest_buf_write(&d, &zero, 1); }
    uint8_t md5[16];
    vg_md5_of(d.p, d.n, md5);
    if (o.break_md5) md5[0] ^= 1;
    vg_idea_ecb(&k, 0, d.p, d.n / 8);
    uint32_t dat = (uint32_t)b.n;
    ptest_buf_write(&b, d.p, d.n);
    w32(&b, (uint32_t)d.n); w32(&b, (uint32_t)d.n); w32(&b, dat); w32(&b, (uint32_t)names.n); w32(&b, (uint32_t)n);
    w32(&b, (uint32_t)(b.n + 4 + 16 + 4));
    ptest_buf_write(&b, md5, 16);
    w32(&b, 0x9232286Fu);
    free(noff); free(doff); free(z); free(names.p); free(d.p);
    return b;
}

static unsigned char *sample(size_t n, int seed, int random)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "<Level Episode=\"0\" goal=\"build the colosseum\"> aqueduct forum temple ";
    uint64_t s = 0x7777ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = random ? (unsigned char)s : (unsigned char)words[(i * 7 + seed + i / 97) % (sizeof words - 1)]; }
    return d;
}

/* the vgseg part of a record (its footer names its size) */
static vgs_stats box_stats(const ptest_buf *r)
{
    vgs_stats st;
    memset(&st, 0xFF, sizeof st);
    if (r->n < 32 || memcmp(r->p + r->n - 32, "VGMBOXK1", 8)) return st;
    uint64_t vlen = 0;
    for (int i = 0; i < 8; ++i) vlen |= (uint64_t)r->p[r->n - 24 + i] << (8 * i);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, vlen);
    char err[256];
    if (vgs_record_stats(PMAGIC, &rr, &st, err, sizeof err) != VG_OK) memset(&st, 0xFF, sizeof st);
    return st;
}

static void real(const char *path)
{
    real_file(path, NULL);
    mapped f;
    if (map_file(path, &f)) return;
    ptest_buf c, r;
    char err[256];
    if (do_decode(f.p, f.n, NULL, &c, &r, err) == VG_OK) {
        vgs_stats st = box_stats(&r);
        printf("MOLEBOX %s | content %zu | record %zu | chunks %llu: zlib family %llu, tokens %llu, stored %llu, RAW %llu\n", path, c.n, r.n,
               (unsigned long long)st.pieces, (unsigned long long)st.zfamily, (unsigned long long)st.ztokens, (unsigned long long)st.stored,
               (unsigned long long)st.raw);
    }
    free(c.p); free(r.p);
    unmap_file(&f);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("MOLEBOX", 1);
    PMAGIC = "VGMBOX1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *lvl = sample(200000, 1, 0), *rnd_ = sample(70000, 2, 1), *edge = sample(65536, 3, 0), *small = sample(37, 4, 0);
    const mf files[] = {
        { "Levels\\Episode_0\\Level_0.xml", lvl, 200000, 0 },        /* 4 zlib chunks */
        { "Textures\\Tiles\\noise.dds", rnd_, 70000, 0 },            /* 2 stored chunks */
        { "Textures\\Tiles\\noise_copy.dds", rnd_, 70000, 1 },       /* the same chunks */
        { "Settings\\edge.xml", edge, 65536, 0 },                     /* one whole chunk */
        { "Settings\\empty.xml", small, 0, 0 },
        { "Hints.xml", small, 37, 0 },                                /* under one block: nothing encrypted */
    };
    const int nf = 6;
    ptest_buf c, r;
    listing l;
    char err[256];
    ptest_buf x = make_box(files, nf, (opts){ 9, 0, 0 });
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("box9", x.p, x.n, NULL, &c, &r, 300));
    CHECK(member_is(&l, &c, "Levels/Episode_0/Level_0.xml", lvl, 200000));
    CHECK(member_is(&l, &c, "Textures/Tiles/noise.dds", rnd_, 70000));
    CHECK(member_is(&l, &c, "Textures/Tiles/noise_copy.dds", rnd_, 70000));
    CHECK(member_is(&l, &c, "Settings/edge.xml", edge, 65536));
    CHECK(member_is(&l, &c, "Settings/empty.xml", small, 0));
    CHECK(member_is(&l, &c, "Hints.xml", small, 37));
    CHECK(find_member(&l, "Settings") && find_member(&l, "Settings")->kind == VG_DIR);
    CHECK(c.n == 200000 + 70000 + 65536 + 37);                         /* the shared chunks once */
    vgs_stats st = box_stats(&r);
    CHECK(st.zfamily == 5 && st.stored == 3 && st.raw == 0 && st.ztokens == 0);   /* Hints.xml does not shrink */
    CHECK(r.n < 1500);
    /* the content holds no ciphertext: the plain directory's names are in the record, not the content */
    CHECK(memmem(c.p, c.n, "Level_0.xml", 11) == NULL);
    damaged_records(x.p, x.n, &c, &r, NULL);
    fuzz(x.p, x.n, NULL, 120);
    free_listing(&l); free(c.p); free(r.p);
    /* a damaged chunk (its ciphertext): RAW, still made again */
    ptest_buf y = { 0 };
    ptest_buf_write(&y, x.p, x.n);
    for (size_t i = 16 + 40; i < 16 + 80; ++i) y.p[i] ^= 0x5A;
    CHECK(round_trip("box-damaged", y.p, y.n, NULL, &c, &r, 60));
    CHECK(box_stats(&r).raw >= 1);
    free(c.p); free(r.p);
    /* the trailer's size is not the file's; the last byte cut */
    memcpy(y.p, x.p, x.n);
    p32(y.p + x.n - 44 + 20, (uint32_t)x.n + 8);
    rr = ptest_reader(&m, y.p, y.n);
    CHECK(!P->recognise(&rr));
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    rr = ptest_reader(&m, x.p, x.n - 1);
    CHECK(!P->recognise(&rr));
    free(y.p);
    /* no known key: the trailer's MD5 is not the plain directory's */
    y = make_box(files, nf, (opts){ 9, 0, 1 });
    rr = ptest_reader(&m, y.p, y.n);
    CHECK(!P->recognise(&rr));
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p); free(y.p);
    /* other flags (a one-byte xor, a cipher across chunks): refused */
    y = make_box(files, nf, (opts){ 9, 0x13, 0 });
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "flags"));
    free(c.p); free(r.p); free(y.p);
    y = make_box(files, nf, (opts){ 9, 0x31, 0 });
    CHECK(do_list(y.p, y.n, NULL, &l, err) == VG_ERR);
    free_listing(&l); free(y.p);
    /* a file's size wants more chunks than its table has room for before its data */
    {
        const mf big[] = { { "a.bin", small, 37, 0 } };
        y = make_box(big, 1, (opts){ 9, 0, 0 });
        /* re-make the directory with a size of 1 GiB: 16384 chunks, a table of 64 KiB before offset 4 */
        vg_idea k;
        vg_idea_init(&k, KEY);
        size_t dat = y.n - 44 - 24;
        unsigned char *d = y.p + dat;
        vg_idea_ecb(&k, 1, d, 3);
        p32(d + 6 + 8, 1u << 30);
        uint8_t md5[16];
        vg_md5_of(d, 24, md5);
        vg_idea_ecb(&k, 0, d, 3);
        memcpy(y.p + y.n - 20, md5, 16);
        rr = ptest_reader(&m, y.p, y.n);
        CHECK(P->recognise(&rr));
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "table"));
        free(c.p); free(r.p); free(y.p);
    }
    free(x.p);
    /* level 0 (stored deflate blocks inside zlib streams): not the family's, their tokens; still exact */
    x = make_box(files, 2, (opts){ 0, 0, 0 });
    CHECK(round_trip("box0", x.p, x.n, NULL, &c, &r, 60));
    st = box_stats(&r);
    CHECK(st.zfamily == 0 && st.raw == 0);
    free(c.p); free(r.p); free(x.p);
    free(lvl); free(rnd_); free(edge); free(small);
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
