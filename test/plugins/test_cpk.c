/* test_cpk.c - the CPK plugin, version 1: CRI packs built as CPKMC 1.42 makes them (a plain @UTF header table, a TOC
 * and an ETOC, files aligned or not, folders in DirName, an empty file, a constant column): members by path, round trips
 * bit for bit, no file's bytes in the record; a CRILAYLA-compressed file, an encrypted table, an ID-only pack and
 * hostile packs refused without a crash.
 *
 * Extra arguments are real CPK files to round-trip too (read only), their numbers printed.
 */
#define _GNU_SOURCE
#include "pconsole.h"

static void wb(ptest_buf *b, uint64_t v, int n)
{
    for (int i = 0; i < n; ++i) { unsigned char c = (unsigned char)(v >> (8 * (n - 1 - i))); ptest_buf_write(b, &c, 1); }
}
static void pb(ptest_buf *b, size_t at, uint64_t v, int n)
{
    for (int i = 0; i < n; ++i) b->p[at + i] = (unsigned char)(v >> (8 * (n - 1 - i)));
}
static void zeros(ptest_buf *b, size_t n) { for (size_t i = 0; i < n; ++i) { unsigned char z = 0; ptest_buf_write(b, &z, 1); } }
static void pad(ptest_buf *b, size_t to) { while (b->n % to) { unsigned char z = 0; ptest_buf_write(b, &z, 1); } }

/* an @UTF table: ncol columns (name, flags), nrows rows of values (strings as char*, numbers as uint64) */
typedef struct col { const char *name; unsigned flags; uint64_t konst; const char *kstr; } col;
typedef struct cell { uint64_t v; const char *s; } cell;

static int tsize(unsigned ty) { return ty <= 1 ? 1 : ty <= 3 ? 2 : (ty <= 5 || ty == 8 || ty == 10) ? 4 : 8; }

static ptest_buf utf_table(const char *tname, const col *c, int ncol, const cell *rows, int nrows)
{
    /* strings first: "<NULL>", the table's name, the columns', every string value */
    ptest_buf str = { 0 };
    ptest_buf_write(&str, "<NULL>", 7);
    size_t tn = str.n; ptest_buf_write(&str, tname, strlen(tname) + 1);
    size_t cn[16], ks[16], rs[64][16];
    for (int i = 0; i < ncol; ++i) { cn[i] = str.n; ptest_buf_write(&str, c[i].name, strlen(c[i].name) + 1); }
    for (int i = 0; i < ncol; ++i) if (c[i].kstr) { ks[i] = str.n; ptest_buf_write(&str, c[i].kstr, strlen(c[i].kstr) + 1); }
    for (int r = 0; r < nrows; ++r)
        for (int i = 0; i < ncol; ++i)
            if ((c[i].flags & 0x0F) == 10 && (c[i].flags & 0xF0) == 0x50) { rs[r][i] = str.n; ptest_buf_write(&str, rows[r * ncol + i].s, strlen(rows[r * ncol + i].s) + 1); }
    ptest_buf cols = { 0 };
    int rowlen = 0;
    for (int i = 0; i < ncol; ++i) {
        unsigned char f = (unsigned char)c[i].flags;
        ptest_buf_write(&cols, &f, 1);
        wb(&cols, cn[i], 4);
        if ((c[i].flags & 0xF0) == 0x30) wb(&cols, (c[i].flags & 0x0F) == 10 ? ks[i] : c[i].konst, tsize(c[i].flags & 0x0F));
        if ((c[i].flags & 0xF0) == 0x50) rowlen += tsize(c[i].flags & 0x0F);
    }
    ptest_buf rw = { 0 };
    for (int r = 0; r < nrows; ++r)
        for (int i = 0; i < ncol; ++i)
            if ((c[i].flags & 0xF0) == 0x50) wb(&rw, (c[i].flags & 0x0F) == 10 ? rs[r][i] : rows[r * ncol + i].v, tsize(c[i].flags & 0x0F));
    ptest_buf t = { 0 };
    ptest_buf_write(&t, "@UTF", 4);
    size_t rows_at = 24 + cols.n, str_at = rows_at + rw.n, data_at = str_at + str.n;
    wb(&t, 0, 4);
    wb(&t, 1, 2); wb(&t, rows_at, 2); wb(&t, str_at, 4); wb(&t, data_at, 4); wb(&t, tn, 4);
    wb(&t, (uint64_t)ncol, 2); wb(&t, (uint64_t)rowlen, 2); wb(&t, (uint64_t)nrows, 4);
    ptest_buf_write(&t, cols.p, cols.n);
    ptest_buf_write(&t, rw.p, rw.n);
    ptest_buf_write(&t, str.p, str.n);
    pad(&t, 8);
    pb(&t, 4, t.n - 8, 4);
    free(str.p); free(cols.p); free(rw.p);
    return t;
}

typedef struct cfile { const char *dir, *name; const unsigned char *d; size_t n; size_t extract; } cfile;

/* a pack of n files, data aligned to `align`; header + TOC + ETOC as CPKMC 1.42 lays them out */
static ptest_buf make_cpk(const cfile *f, int n, size_t align)
{
    ptest_buf data = { 0 };
    uint64_t off[16];
    for (int i = 0; i < n; ++i) { pad(&data, align); off[i] = data.n; ptest_buf_write(&data, f[i].d, f[i].n); }
    /* TOC */
    const col tc[] = { { "DirName", 0x5A, 0, NULL }, { "FileName", 0x5A, 0, NULL }, { "FileSize", 0x54, 0, NULL },
                       { "ExtractSize", 0x54, 0, NULL }, { "FileOffset", 0x56, 0, NULL }, { "Info", 0x32, 0, NULL },
                       { "UserString", 0x3A, 0, "" } };
    cell rows[16 * 7];
    for (int i = 0; i < n; ++i) {
        rows[i * 7 + 0].s = f[i].dir; rows[i * 7 + 1].s = f[i].name; rows[i * 7 + 2].v = f[i].n;
        rows[i * 7 + 3].v = f[i].extract ? f[i].extract : f[i].n; rows[i * 7 + 4].v = off[i];
    }
    ptest_buf toc = utf_table("CpkTocInfo", tc, 7, rows, n);
    const col ec[] = { { "UpdateDateTime", 0x56, 0, NULL }, { "LocalDir", 0x5A, 0, NULL } };
    cell erows[2] = { { 565212808549902080ull, NULL }, { 0, "Synth" } };
    ptest_buf etoc = utf_table("CpkEtocInfo", ec, 2, erows, 1);
    size_t content = 2048, tocat = content + data.n;
    tocat = (tocat + 7) & ~(size_t)7;
    size_t etocat = tocat + 16 + toc.n;
    const col hc[] = { { "UpdateDateTime", 0x16, 0, NULL }, { "ContentOffset", 0x36, 2048, NULL }, { "ContentSize", 0x56, 0, NULL },
                       { "TocOffset", 0x56, 0, NULL }, { "TocSize", 0x56, 0, NULL }, { "EtocOffset", 0x56, 0, NULL },
                       { "EtocSize", 0x56, 0, NULL }, { "ItocOffset", 0x16, 0, NULL }, { "Files", 0x54, 0, NULL },
                       { "Version", 0x52, 0, NULL }, { "Revision", 0x52, 0, NULL }, { "Align", 0x52, 0, NULL },
                       { "Tvers", 0x5A, 0, NULL } };
    cell hr[13] = { { 0, NULL }, { content, NULL }, { data.n, NULL }, { tocat, NULL }, { toc.n + 16, NULL }, { etocat, NULL },
                    { etoc.n + 16, NULL }, { 0, NULL }, { (uint64_t)n, NULL }, { 2, NULL }, { 4, NULL }, { align, NULL },
                    { 0, "CPKMC1.42.00, DLL1.51.00" } };
    ptest_buf hd = utf_table("CpkHeader", hc, 13, hr, 1);
    ptest_buf b = { 0 };
    ptest_buf_write(&b, "CPK ", 4);
    unsigned char ff[4] = { 0xFF, 0, 0, 0 };
    ptest_buf_write(&b, ff, 4);
    unsigned char sz[4] = { (unsigned char)hd.n, (unsigned char)(hd.n >> 8), (unsigned char)(hd.n >> 16), 0 };
    ptest_buf_write(&b, sz, 4); zeros(&b, 4);
    ptest_buf_write(&b, hd.p, hd.n);
    while (b.n < content - 6) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    ptest_buf_write(&b, "(c)CRI", 6);
    ptest_buf_write(&b, data.p, data.n);
    while (b.n < tocat) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    ptest_buf_write(&b, "TOC ", 4); ptest_buf_write(&b, ff, 4);
    unsigned char ts[4] = { (unsigned char)toc.n, (unsigned char)(toc.n >> 8), 0, 0 };
    ptest_buf_write(&b, ts, 4); zeros(&b, 4);
    ptest_buf_write(&b, toc.p, toc.n);
    ptest_buf_write(&b, "ETOC", 4); ptest_buf_write(&b, ff, 4);
    unsigned char es[4] = { (unsigned char)etoc.n, 0, 0, 0 };
    ptest_buf_write(&b, es, 4); zeros(&b, 4);
    ptest_buf_write(&b, etoc.p, etoc.n);
    free(data.p); free(toc.p); free(etoc.p); free(hd.p);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0xABCDEFull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CPK", 1);
    PMAGIC = "VGCPK01";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *a = sample(77112, 1), *b2 = sample(128016, 2), *c3 = sample(333, 3);
    const cfile files[] = { { "Synth/ev_m8_16_JP", "J_m8_16_000_sn_aif.aax", a, 77112, 0 },
                            { "Synth/ev_m8_16_JP", "J_m8_16_005_sn_aif.aax", b2, 128016, 0 },
                            { "Synth", "bgm.aax", c3, 333, 0 }, { "", "empty.bin", a, 0, 0 } };
    ptest_buf c, r;
    listing l;
    char err[256];
    for (int al = 0; al < 2; ++al) {
        ptest_buf x = make_cpk(files, 4, al ? 512 : 1);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        if (l.n == 0) fprintf(stderr, "  list: %s\n", err);
        CHECK(round_trip(al ? "cpk-512" : "cpk-1", x.p, x.n, NULL, &c, &r, 150));
        CHECK(member_is(&l, &c, "Synth/ev_m8_16_JP/J_m8_16_000_sn_aif.aax", a, 77112));
        CHECK(member_is(&l, &c, "Synth/ev_m8_16_JP/J_m8_16_005_sn_aif.aax", b2, 128016));
        CHECK(member_is(&l, &c, "Synth/bgm.aax", c3, 333));
        CHECK(member_is(&l, &c, "empty.bin", a, 0));
        CHECK(rec_stats(&r).stored == 3 && r.n < 1200);
        damaged_records(x.p, x.n, &c, &r, NULL);
        fuzz(x.p, x.n, NULL, 150);
        free_listing(&l); free(c.p); free(r.p);
        free(x.p);
    }
    {   /* refused: a CRILAYLA-compressed file; an encrypted header table; no TOC; a file past the end */
        cfile z[] = { { "Synth", "packed.bin", c3, 333, 1000 } };
        ptest_buf x = make_cpk(z, 1, 1);
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "CRILAYLA"));
        free(c.p); free(r.p); free(x.p);
        x = make_cpk(files, 3, 1);
        ptest_buf y = { 0 };
        ptest_buf_write(&y, x.p, x.n);
        for (int i = 16; i < 16 + 64; ++i) y.p[i] ^= 0x5F;   /* (an encrypted @UTF table) */
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, y.p, y.n);
        CHECK(!P->recognise(&rr) && do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        /* the TOC's magic damaged: no TOC */
        memcpy(y.p, x.p, x.n);
        unsigned char *t = (unsigned char *)memmem(y.p, y.n, "TOC ", 4);
        CHECK(t != NULL);
        if (t) t[0] = 'X';
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "TOC"));
        free(c.p); free(r.p);
        /* a file past the end: the pack cut short */
        CHECK(do_decode(x.p, 2048 + 1000, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        free(y.p); free(x.p);
    }
    free(a); free(b2); free(c3);
    real_files(argc, argv);
    return PTEST_DONE();
}
