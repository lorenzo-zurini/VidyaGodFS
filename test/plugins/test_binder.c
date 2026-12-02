/* test_binder.c - the BND plugin (BND3 big-endian with Shift-JIS names, as Demon's Souls'; BND4 little-endian with
 * UTF-16 names, as Bloodborne's; one without names, named by ids; two files of one name) and the BXF plugin (a BHF4
 * header file as the side input of its BDF4 data file; a BHF3/BDF3 pair): members by name, round trips bit for bit,
 * the files' bytes never in the record, hostile binders refused without a crash.
 *
 * Extra arguments: real binders (BND3/BND4), or "data=header" pairs for BXF (a .tpfbdt with its .tpfbhd), round-tripped
 * too (read only), their numbers printed.
 */
#include "pconsole.h"

static const vg_plugin *BND, *BXF;

static void wx(ptest_buf *b, uint64_t v, int n, int be)
{
    for (int i = 0; i < n; ++i) { unsigned char c = (unsigned char)(v >> (8 * (be ? n - 1 - i : i))); ptest_buf_write(b, &c, 1); }
}
static void px(ptest_buf *b, size_t at, uint64_t v, int n, int be)
{
    for (int i = 0; i < n; ++i) b->p[at + i] = (unsigned char)(v >> (8 * (be ? n - 1 - i : i)));
}
static void pad(ptest_buf *b, size_t a) { while (b->n % a) { unsigned char z = 0; ptest_buf_write(b, &z, 1); } }

typedef struct tfile { const char *name; const unsigned char *d; size_t n; int id; } tfile;

/* A BND3: big-endian, format 0x2E (ids, names, compression field), Shift-JIS names; or, names 0, format 0x0E without
 * names (ids only: 0x02 | 0x20 → 0x22) */
static ptest_buf make_bnd3(const tfile *f, int n, int names)
{
    ptest_buf b = { 0 };
    unsigned fmt = names ? 0x2E : 0x22;
    int be = 1;
    ptest_buf_write(&b, "BND307D7R6\0\0", 12);
    unsigned char h4[4] = { (unsigned char)fmt, 1, 1, 0 };
    ptest_buf_write(&b, h4, 4);
    wx(&b, (uint64_t)n, 4, be); wx(&b, 0, 4, be); wx(&b, 0, 4, be); wx(&b, 0, 4, be);
    size_t stride = names ? 24 : 20, ent = b.n;
    for (int i = 0; i < n * (int)stride; ++i) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    size_t *no = calloc((size_t)n, sizeof *no);
    if (names) for (int i = 0; i < n; ++i) { no[i] = b.n; ptest_buf_write(&b, f[i].name, strlen(f[i].name) + 1); }
    px(&b, 0x14, b.n, 4, be);
    for (int i = 0; i < n; ++i) {
        pad(&b, 16);
        size_t at = b.n;
        ptest_buf_write(&b, f[i].d, f[i].n);
        size_t e = ent + (size_t)i * stride;
        b.p[e] = 0x40;
        px(&b, e + 4, f[i].n, 4, be); px(&b, e + 8, at, 4, be); px(&b, e + 12, (uint64_t)f[i].id, 4, be);
        if (names) { px(&b, e + 16, no[i], 4, be); px(&b, e + 20, f[i].n, 4, be); }
        else px(&b, e + 16, f[i].n, 4, be);
    }
    free(no);
    return b;
}

static void put_utf16le(ptest_buf *b, const char *s) { for (; *s; ++s) { unsigned char u[2] = { (unsigned char)*s, 0 }; ptest_buf_write(b, u, 2); } unsigned char z[2] = { 0, 0 }; ptest_buf_write(b, z, 2); }

/* A BND4 (magic "BND4") or BHF4 header (magic "BHF4", data offsets into a BDF4 made alongside): little-endian, Unicode,
 * format byte 0x74 (bit-reversed: ids, names, compression), 36-byte file headers */
static ptest_buf make_bnd4(const char *magic, const tfile *f, int n, ptest_buf *bdf)
{
    ptest_buf b = { 0 };
    int be = 0;
    ptest_buf_write(&b, magic, 4);
    unsigned char h[8] = { 0, 0, 0, 0, 0, 0, 1, 0 };
    ptest_buf_write(&b, h, 8);
    wx(&b, (uint64_t)n, 4, be); wx(&b, 0x40, 8, be); ptest_buf_write(&b, "07D7R6\0\0", 8); wx(&b, 36, 8, be); wx(&b, 0, 8, be);
    unsigned char u[8] = { 1, 0x74, 0, 0, 0, 0, 0, 0 };
    ptest_buf_write(&b, u, 8);
    wx(&b, 0, 8, be);
    size_t ent = b.n;
    for (int i = 0; i < n * 36; ++i) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    size_t *no = calloc((size_t)n, sizeof *no);
    for (int i = 0; i < n; ++i) { no[i] = b.n; put_utf16le(&b, f[i].name); }
    px(&b, 0x28, b.n, 8, be);
    ptest_buf *d = &b;
    if (bdf) {
        memset(bdf, 0, sizeof *bdf);
        ptest_buf_write(bdf, "BDF4", 4);
        unsigned char x[8] = { 0, 0, 0, 0, 0, 0, 1, 0 };
        ptest_buf_write(bdf, x, 8);
        wx(bdf, 0, 4, be); wx(bdf, 0x30, 8, be); ptest_buf_write(bdf, "07D7R6\0\0", 8); wx(bdf, 0, 8, be); wx(bdf, 0, 8, be);
        d = bdf;
    }
    for (int i = 0; i < n; ++i) {
        pad(d, 16);
        size_t at = d->n;
        ptest_buf_write(d, f[i].d, f[i].n);
        size_t e = ent + (size_t)i * 36;
        b.p[e] = 0x40;
        px(&b, e + 4, 0xFFFFFFFFu, 4, be);
        px(&b, e + 8, f[i].n, 8, be); px(&b, e + 16, f[i].n, 8, be); px(&b, e + 24, at, 4, be); px(&b, e + 28, (uint64_t)f[i].id, 4, be);
        px(&b, e + 32, no[i], 4, be);
    }
    pad(d, 16);
    free(no);
    return b;
}

/* a BHF3 header (big-endian, format 0x2E) and its BDF3 */
static ptest_buf make_bhf3(const tfile *f, int n, ptest_buf *bdf)
{
    ptest_buf b = { 0 };
    int be = 1;
    ptest_buf_write(&b, "BHF307D7R6\0\0", 12);
    unsigned char h4[4] = { 0x2E, 1, 1, 0 };
    ptest_buf_write(&b, h4, 4);
    wx(&b, (uint64_t)n, 4, be); wx(&b, 0, 4, be); wx(&b, 0, 4, be); wx(&b, 0, 4, be);
    size_t ent = b.n;
    for (int i = 0; i < n * 24; ++i) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    size_t *no = calloc((size_t)n, sizeof *no);
    for (int i = 0; i < n; ++i) { no[i] = b.n; ptest_buf_write(&b, f[i].name, strlen(f[i].name) + 1); }
    memset(bdf, 0, sizeof *bdf);
    ptest_buf_write(bdf, "BDF307D7R6\0\0\0\0\0\0", 16);
    for (int i = 0; i < n; ++i) {
        pad(bdf, 16);
        size_t at = bdf->n;
        ptest_buf_write(bdf, f[i].d, f[i].n);
        size_t e = ent + (size_t)i * 24;
        b.p[e] = 0x40;
        px(&b, e + 4, f[i].n, 4, be); px(&b, e + 8, at, 4, be); px(&b, e + 12, (uint64_t)f[i].id, 4, be);
        px(&b, e + 16, no[i], 4, be); px(&b, e + 20, f[i].n, 4, be);
    }
    free(no);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0x9876543ull * (uint64_t)(seed + 3);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)(i % 5 ? s : i); }
    return d;
}

int main(int argc, char **argv)
{
    BND = vg_plugin_find("BND", 1);
    BXF = vg_plugin_find("BXF", 1);
    CHECK(BND && BXF);
    if (!BND || !BXF) return PTEST_DONE();
    CHECK(BXF->nsides == 1 && BND->nsides == 0);
    unsigned char *a = sample(5000, 1), *b2 = sample(70000, 2), *c3 = sample(1, 3);
    /* a Shift-JIS name (not UTF-8: read as Windows-1252), a duplicate, an empty file */
    const tfile files[] = {
        { "N:\\DemonsSoul\\data\\Model\\obj\\o0020\\sib\\o0020.flver", a, 5000, 200 },
        { "N:\\DemonsSoul\\data\\Model\\obj\\o0020\\o0020.tpf", b2, 70000, 100 },
        { "N:\\DemonsSoul\\data\\Model\\obj\\o0020\\\x83\x65\x83\x58\x83\x67.hkx", c3, 1, 300 },
        { "N:\\DemonsSoul\\data\\Model\\obj\\o0020\\o0020.tpf", a, 777, 101 },
        { "empty.bin", a, 0, 5 },
    };
    ptest_buf c, r;
    listing l;
    char err[256];

    /* BND3 */
    P = BND;
    PMAGIC = "VGBND1\0";
    ptest_buf x = make_bnd3(files, 5, 1);
    { ptest_mem m; vg_reader rr = ptest_reader(&m, x.p, x.n); CHECK(P->recognise(&rr)); }
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("bnd3", x.p, x.n, NULL, &c, &r, 200));
    CHECK(member_is(&l, &c, "N:/DemonsSoul/data/Model/obj/o0020/sib/o0020.flver", a, 5000));
    CHECK(member_is(&l, &c, "N:/DemonsSoul/data/Model/obj/o0020/o0020.tpf", b2, 70000));
    CHECK(member_is(&l, &c, "N:/DemonsSoul/data/Model/obj/o0020/o0020.tpf~2", a, 777));
    CHECK(member_is(&l, &c, "N:/DemonsSoul/data/Model/obj/o0020/\xC6\x92\x65\xC6\x92\x58\xC6\x92\x67.hkx", c3, 1));
    CHECK(member_is(&l, &c, "empty.bin", a, 0));
    vgs_stats st = rec_stats(&r);
    CHECK(st.pieces == 4 && st.stored == 4);
    CHECK(c.n == 5000 + 70000 + 1 + 777);
    CHECK(r.n < 600);                                           /* the headers and names, compressed: no file bytes */
    damaged_records(x.p, x.n, &c, &r, NULL);
    fuzz(x.p, x.n, NULL, 80);
    free_listing(&l); free(c.p); free(r.p);
    /* hostile: a file past the end, overlapping files */
    px(&x, 0x20 + 8, x.n, 4, 1);
    CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(x.p + 0x20 + 8, x.p + 0x20 + 24 + 8, 4);           /* file 0 at file 1's offset: they overlap */
    CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR);
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "overlap"));
    free_listing(&l);
    free(c.p); free(r.p); free(x.p);
    /* BND3 without names: ids */
    x = make_bnd3(files, 2, 0);
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK);
    CHECK(round_trip("bnd3-ids", x.p, x.n, NULL, &c, &r, 50));
    CHECK(member_is(&l, &c, "200", a, 5000) && member_is(&l, &c, "100", b2, 70000));
    free_listing(&l); free(c.p); free(r.p); free(x.p);
    /* BND4 */
    x = make_bnd4("BND4", files, 5, NULL);
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("bnd4", x.p, x.n, NULL, &c, &r, 200));
    CHECK(member_is(&l, &c, "N:/DemonsSoul/data/Model/obj/o0020/sib/o0020.flver", a, 5000));
    CHECK(member_is(&l, &c, "N:/DemonsSoul/data/Model/obj/o0020/o0020.tpf~2", a, 777));
    CHECK(rec_stats(&r).stored == 4);
    fuzz(x.p, x.n, NULL, 80);
    free_listing(&l); free(c.p); free(r.p);
    /* a BHF4 is not a BND */
    memcpy(x.p, "BHF4", 4);
    { ptest_mem m; vg_reader rr = ptest_reader(&m, x.p, x.n); CHECK(!BND->recognise(&rr)); }
    free(x.p);

    /* BXF: BDF4 + BHF4 */
    P = BXF;
    PMAGIC = "VGBXF1\0";
    ptest_buf bdt;
    ptest_buf bhd = make_bnd4("BHF4", files, 5, &bdt);
    ptest_mem sm;
    vg_reader side[1] = { ptest_reader(&sm, bhd.p, bhd.n) };
    { ptest_mem m; vg_reader rr = ptest_reader(&m, bdt.p, bdt.n); CHECK(P->recognise(&rr)); }
    CHECK(do_list(bdt.p, bdt.n, side, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("bxf4", bdt.p, bdt.n, side, &c, &r, 200));
    CHECK(member_is(&l, &c, "N:/DemonsSoul/data/Model/obj/o0020/o0020.tpf", b2, 70000));
    CHECK(rec_stats(&r).stored == 4 && r.n < 300);
    /* the header is never in the record: a record of another header's size */
    fuzz(bdt.p, bdt.n, side, 60);
    free_listing(&l); free(c.p); free(r.p);
    /* the wrong side: a BND4, or a BHF3 for a BDF4 */
    ptest_buf other = make_bnd4("BND4", files, 2, NULL);
    vg_reader side2[1] = { ptest_reader(&sm, other.p, other.n) };
    CHECK(do_list(bdt.p, bdt.n, side2, &l, err) == VG_ERR);
    free_listing(&l);
    free(other.p);
    free(bhd.p); free(bdt.p);
    /* BXF: BDF3 + BHF3 */
    bhd = make_bhf3(files, 3, &bdt);
    side[0] = ptest_reader(&sm, bhd.p, bhd.n);
    CHECK(do_list(bdt.p, bdt.n, side, &l, err) == VG_OK);
    CHECK(round_trip("bxf3", bdt.p, bdt.n, side, &c, &r, 100));
    CHECK(member_is(&l, &c, "N:/DemonsSoul/data/Model/obj/o0020/sib/o0020.flver", a, 5000));
    free_listing(&l); free(c.p); free(r.p); free(bhd.p); free(bdt.p);
    free(a); free(b2); free(c3);

    /* real files: BND for plain names, BXF for "data=header" */
    for (int i = 1; i < argc; ++i) {
        char *eq = strchr(argv[i], '=');
        P = eq ? BXF : BND;
        PMAGIC = eq ? "VGBXF1\0" : "VGBND1\0";
        if (eq) { *eq = 0; real_file(argv[i], eq + 1); } else real_file(argv[i], NULL);
    }
    return PTEST_DONE();
}
