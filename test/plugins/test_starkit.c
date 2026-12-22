/* test_starkit.c - the STARKIT plugin (Tcl starpacks: a program with a Metakit database of files, vfs::mk4). Databases
 * are written here as Metakit 2.4 lays them out (a small writer: header, columns, the dirs and files subviews, the
 * TOC, the tail), after a program built in memory: directories in a tree, files stored and zlib-compressed (by zlib, at
 * levels 9 and 1, and one stream zlib does not make: a stored block), one file's contents a MEMO (out of line), an
 * empty file, an empty directory, ints at 8, 16, 32 and 4 bits (three rows of 4 bits in 2 bytes: Metakit's table of small
 * widths), two memos in one column, BitRock's 48-byte tag after the database or none. Each
 * decodes and is made again bit for bit (whole, in pieces, at random places), its members are the files as they really
 * are. Refused: another description, a parent cycle, a name without its NUL, a file whose stored contents do not
 * decode; hostile files and records never crash.
 *
 * Extra arguments are real starpacks: each is decoded and made again bit for bit.
 */
#include "ppe.h"

#include "vgseg.h"

#include <zlib.h>

static const vg_plugin *P;

/* ---- Metakit varints and columns ------------------------------------------------------------------------------------- */

static void mv(ptest_buf *b, int64_t v)
{
    unsigned char t[12];
    int n = 0, neg = v < 0;
    uint64_t x = neg ? (uint64_t)~v : (uint64_t)v;
    t[n++] = (unsigned char)(0x80 | (x & 0x7f));
    x >>= 7;
    while (x) { t[n++] = (unsigned char)(x & 0x7f); x >>= 7; }
    if (neg) b_u8(b, 0);
    while (n--) b_u8(b, t[n]);
}

typedef struct db { ptest_buf d; } db;   /* the database's bytes; columns are appended to it */

static void loc(ptest_buf *meta, uint64_t n, uint64_t at) { mv(meta, (int64_t)n); if (n) mv(meta, (int64_t)at); }

/* an int column of rows values at width w (4, 8, 16 or 32), its location into meta */
static void icol(db *D, ptest_buf *meta, const int64_t *v, size_t rows, int w)
{
    size_t at = D->d.n, n = 0;
    if (rows && w == 4) {
        for (size_t i = 0; i < rows; i += 2) b_u8(&D->d, (unsigned)((v[i] & 15) | (i + 1 < rows ? (v[i + 1] & 15) << 4 : 0)));
    } else if (rows) {
        for (size_t i = 0; i < rows; ++i) { if (w == 8) b_u8(&D->d, (unsigned)v[i] & 255); else if (w == 16) b_u16(&D->d, (unsigned)v[i] & 0xffff); else b_u32(&D->d, (uint32_t)v[i]); }
    }
    n = D->d.n - at;
    loc(meta, n, at);
}

/* a bytes column: items (memo: the rows kept out of line) */
static void bcol(db *D, ptest_buf *meta, const unsigned char *const *item, const size_t *len, size_t rows, const int *memo, int sw)
{
    size_t at = D->d.n;
    int64_t sizes[64];
    for (size_t r = 0; r < rows; ++r) {
        sizes[r] = memo && memo[r] ? 0 : (int64_t)len[r];
        if (!(memo && memo[r])) b_put(&D->d, item[r], len[r]);
    }
    size_t n = D->d.n - at;
    loc(meta, n, at);
    if (n) icol(D, meta, sizes, rows, sw);
    ptest_buf mm = { 0 };
    int64_t last = -1;
    for (size_t r = 0; r < rows; ++r)
        if (memo && memo[r]) {
            size_t ma = D->d.n;
            b_put(&D->d, item[r], len[r]);
            mv(&mm, (int64_t)r - last - 1); loc(&mm, len[r], ma);
            last = (int64_t)r;
        }
    size_t ma = D->d.n;
    b_put(&D->d, mm.p, mm.n);
    loc(meta, mm.n, ma);
    free(mm.p);
}

/* ---- a starpack ------------------------------------------------------------------------------------------------------ */

typedef struct tfile { int dir; const char *name; const unsigned char *data; size_t n; int how; /* 0 stored, 1 zlib 9, 2 zlib 1, 3 stored block */ int memo; } tfile;
typedef struct tdir { const char *name; int parent; } tdir;

static const char *DESC = "dirs[name:S,parent:I,files[name:S,size:I,date:I,contents:B]]";

static unsigned char *pack(const unsigned char *src, size_t n, int how, size_t *zn)
{
    uLongf cap = compressBound(n) + 64;
    unsigned char *z = malloc(cap);
    if (how == 0) { memcpy(z, src, n); *zn = n; return z; }
    if (how == 3) {   /* zlib header, one stored block, Adler-32 */
        size_t k = 0;
        z[k++] = 0x78; z[k++] = 0x01; z[k++] = 1; z[k++] = (unsigned char)n; z[k++] = (unsigned char)(n >> 8);
        z[k++] = (unsigned char)~n; z[k++] = (unsigned char)(~n >> 8);
        memcpy(z + k, src, n); k += n;
        uLong a = adler32(adler32(0, NULL, 0), src, (uInt)n);
        z[k++] = (unsigned char)(a >> 24); z[k++] = (unsigned char)(a >> 16); z[k++] = (unsigned char)(a >> 8); z[k++] = (unsigned char)a;
        *zn = k; return z;
    }
    compress2(z, &cap, src, n, how == 1 ? 9 : 1);
    *zn = cap;
    return z;
}

/* the program, the database (opts: 1 BitRock's tag, 2 a stale 40 bytes before the columns, 4 sizes under 16 at 4 bits) */
static void make(ptest_buf *a, const tdir *dirs, int nd, const tfile *files, int nf, int opts, const char *desc)
{
    ppe_make(a, 2, 1500, NULL);
    b_put(a, "\x0e\0\0\0.eh_frame\0", 14);       /* (what BitRock's stub leaves before its database) */
    size_t base = a->n;
    db D = { { 0 } };
    b_put(&D.d, "JL\x1a\0\0\0\0\0", 8);
    if (opts & 2) b_zeros(&D.d, 40);
    ptest_buf dv = { 0 };   /* the dirs subview's data */
    mv(&dv, 0); mv(&dv, nd);
    {
        const unsigned char *it[64] = { 0 }; size_t ln[64] = { 0 }; char nm[64][64];
        for (int d = 0; d < nd; ++d) { snprintf(nm[d], 64, "%s", dirs[d].name); it[d] = (const unsigned char *)nm[d]; ln[d] = strlen(nm[d]) + 1; }
        bcol(&D, &dv, it, ln, (size_t)nd, NULL, 8);
        int64_t par[64] = { 0 };
        for (int d = 0; d < nd; ++d) par[d] = dirs[d].parent;
        icol(&D, &dv, par, (size_t)nd, 8);
    }
    ptest_buf fv = { 0 };   /* the files subview column: per directory */
    unsigned char *packed[64] = { 0 };
    for (int d = 0; d < nd; ++d) {
        int idx[64], k = 0;
        for (int f = 0; f < nf; ++f) if (files[f].dir == d) idx[k++] = f;
        mv(&fv, 0); mv(&fv, k);
        if (!k) continue;
        const unsigned char *it[64], *ct[64]; size_t ln[64], cl[64]; int memo[64];
        int64_t sz[64], dt[64];
        for (int j = 0; j < k; ++j) {
            const tfile *f = &files[idx[j]];
            it[j] = (const unsigned char *)f->name; ln[j] = strlen(f->name) + 1;
            sz[j] = (int64_t)f->n; dt[j] = 1200000000 + j;
            packed[idx[j]] = pack(f->data, f->n, f->how, &cl[j]);
            ct[j] = packed[idx[j]]; memo[j] = f->memo;
        }
        bcol(&D, &fv, it, ln, (size_t)k, NULL, 8);
        int big = 0, tiny = 1; for (int j = 0; j < k; ++j) { if (sz[j] > 32767) big = 1; if (sz[j] > 15) tiny = 0; }
        icol(&D, &fv, sz, (size_t)k, big ? 32 : tiny && (opts & 4) ? 4 : 16);
        icol(&D, &fv, dt, (size_t)k, 32);
        bcol(&D, &fv, ct, cl, (size_t)k, memo, big ? 32 : 16);
    }
    size_t fat = D.d.n; b_put(&D.d, fv.p, fv.n);
    loc(&dv, fv.n, fat);
    size_t dat = D.d.n; b_put(&D.d, dv.p, dv.n);
    size_t toc = D.d.n;
    mv(&D.d, 0); mv(&D.d, (int64_t)strlen(desc)); b_put(&D.d, desc, strlen(desc)); mv(&D.d, 1); loc(&D.d, dv.n, dat);
    size_t tl = D.d.n - toc, tail = D.d.n;
    unsigned char t[16];
    uint32_t v[4] = { 0x80000000u, (uint32_t)tail, 0x80000000u | (uint32_t)tl, (uint32_t)toc };
    for (int i = 0; i < 4; ++i) { t[4 * i] = (unsigned char)(v[i] >> 24); t[4 * i + 1] = (unsigned char)(v[i] >> 16); t[4 * i + 2] = (unsigned char)(v[i] >> 8); t[4 * i + 3] = (unsigned char)v[i]; }
    b_put(&D.d, t, 16);
    uint32_t len = (uint32_t)D.d.n;
    D.d.p[4] = (unsigned char)(len >> 24); D.d.p[5] = (unsigned char)(len >> 16); D.d.p[6] = (unsigned char)(len >> 8); D.d.p[7] = (unsigned char)len;
    b_put(a, D.d.p, D.d.n);
    if (opts & 1) b_put(a, "bitrock-lzma-4.0mFC3acAOJrQinu5aEHu0uH7N5XSQ3Z14", 48);
    (void)base;
    for (int f = 0; f < nf; ++f) free(packed[f]);
    free(D.d.p); free(dv.p); free(fv.p);
}

static int has(const listing *l, const char *p, const ptest_buf *c, const unsigned char *want, size_t n)
{
    const lmember *m = ps_find(l, p);
    if (!m) { fprintf(stderr, "  no member %s\n", p); return 0; }
    return m->kind == VG_FILE && m->where == VG_IN_CONTENT && m->size == n && m->at + n <= c->n && memcmp(c->p + m->at, want, n) == 0;
}

static void case_main(int opts)
{
    unsigned char *txt = ps_bytes(70000, 0), *rnd = ps_bytes(3000, 1);
    tdir dirs[6] = { { "<root>", -1 }, { "lib", 0 }, { "tcl8.5", 1 }, { "empty", 0 }, { "images", 0 }, { "tiny", 1 } };
    tfile files[10] = { { 5, "five", txt + 9, 5, 0, (opts & 8) ? 1 : 0 }, { 5, "nine", txt + 3, 9, 0, (opts & 8) ? 1 : 0 }, { 5, "one", txt + 1, 1, 0, 0 },
        { 0, "boot.tcl", txt, 5000, 1, 0 }, { 0, "headsize", (const unsigned char *)"981518", 6, 0, 0 },
        { 2, "init.tcl", txt + 100, 40000, 2, (opts & 8) ? 1 : 0 }, { 2, "zero", txt, 0, 0, 0 },
        { 4, "logo.png", rnd, 3000, 0, 0 }, { 1, "big.tcl", txt, 70000, 1, 1 }, { 4, "raw.dat", txt + 7, 900, 3, 0 } };
    ptest_buf a, c, r;
    make(&a, dirs, 6, files, 10, opts, DESC);
    char label[64]; snprintf(label, sizeof label, "starpack (options %d)", opts);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, label, a.p, a.n, &c, &r, 60)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(has(&l, "boot.tcl", &c, txt, 5000) && has(&l, "headsize", &c, (const unsigned char *)"981518", 6));
        CHECK(has(&l, "lib/tcl8.5/init.tcl", &c, txt + 100, 40000) && has(&l, "lib/tcl8.5/zero", &c, txt, 0));
        CHECK(has(&l, "images/logo.png", &c, rnd, 3000) && has(&l, "lib/big.tcl", &c, txt, 70000) && has(&l, "images/raw.dat", &c, txt + 7, 900));
        CHECK(ps_find(&l, "stub.exe") && ps_find(&l, "stub.exe")->size == 0x400 + 2 * 1536);
        size_t files_n = 0; for (size_t i = 0; i < l.n; ++i) if (l.m[i].kind == VG_FILE) files_n++;
        CHECK(files_n == 11 && has(&l, "lib/tiny/one", &c, txt + 1, 1) && has(&l, "lib/tiny/five", &c, txt + 9, 5) && has(&l, "lib/tiny/nine", &c, txt + 3, 9));
        vgs_stats st; ptest_mem rm; vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(vgs_record_stats("VGSTARK1", &rr, &st, err, sizeof err) == VG_OK && st.zfamily + st.ztokens + st.zmodel + st.z7 == 4 && st.zfamily >= 3 && st.stored == 6 && st.raw == 0);
        fprintf(stderr, "%s: %zu bytes, content %zu, record %zu; zlib family %llu, tokens %llu, model %llu, 7-Zip %llu, stored %llu\n", label, a.n, c.n, r.n,
                (unsigned long long)st.zfamily, (unsigned long long)st.ztokens, (unsigned long long)st.zmodel, (unsigned long long)st.z7, (unsigned long long)st.stored);
        if (opts == 1) { ps_hostile_container(P, a.p, a.n, a.n, 300); ps_hostile_record(P, &c, &r, a.n, r.n, 200); }
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a.p); free(txt); free(rnd);
}

static void case_refused(void)
{
    unsigned char *txt = ps_bytes(2000, 0);
    tdir dirs[3] = { { "<root>", -1 }, { "a", 2 }, { "b", 1 } };   /* a cycle: a under b under a */
    tfile files[1] = { { 1, "x.tcl", txt, 2000, 1, 0 } };
    ptest_buf a; listing l; char err[256] = "";
    make(&a, dirs, 3, files, 1, 0, DESC);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_ERR && strstr(err, "cycle"));
    free(a.p);
    /* another schema */
    tdir d2[1] = { { "<root>", -1 } };
    make(&a, d2, 1, files, 0, 0, "dirs[name:S,parent:I,files[name:S,size:I,date:I,contents:B,mode:I]]");
    CHECK(ps_recognise(P, a.p, a.n) == 1 && ps_list(P, a.p, a.n, &l, err) == VG_ERR && strstr(err, "vfs"));
    free(a.p);
    /* a stored file whose contents are not a zlib stream of its size (two bytes too few) */
    tfile f3[1] = { { 0, "bad.bin", txt, 2000, 0, 0 } };
    tdir d3[1] = { { "<root>", -1 } };
    make(&a, d3, 1, f3, 1, 0, DESC);
    /* its size column says 2002 (16-bit, the only file: the size is at the column's start) */
    ptest_buf c, r;
    {
        size_t at = 0;
        for (size_t i = 0x400 + 3072 + 14; i + 2 <= a.n; ++i) if (a.p[i] == (2000 & 255) && a.p[i + 1] == (2000 >> 8)) { at = i; break; }
        CHECK(at != 0);
        a.p[at] = (unsigned char)(2002 & 255);
        CHECK(ps_decode(P, a.p, a.n, &c, &r, err) == VG_OK);
        vgs_stats st; ptest_mem rm; vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(vgs_record_stats("VGSTARK1", &rr, &st, err, sizeof err) == VG_OK && st.raw == 1);   /* kept as it is */
        free(c.p); free(r.p);
    }
    free(a.p);
    /* the tail's TOC offset past the database; not a program */
    make(&a, d3, 1, f3, 1, 0, DESC);
    a.p[a.n - 1] ^= 0x40;
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_ERR);
    a.p[a.n - 1] ^= 0x40;
    a.p[0] = 'X';
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    free(txt);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 40)) {
        vgs_stats st; char err[256] = ""; ptest_mem rm; vg_reader rr = ptest_reader(&rm, r.p, r.n);
        listing l;
        CHECK(ps_list(P, a, n, &l, err) == VG_OK && l.order_ok);
        size_t files_n = 0; for (size_t i = 0; i < l.n; ++i) if (l.m[i].kind == VG_FILE) files_n++;
        vgs_record_stats("VGSTARK1", &rr, &st, err, sizeof err);
        fprintf(stderr, "%s: %zu bytes, %zu files, content %zu, record %zu (%.2f%%); zlib family %llu, tokens %llu, model %llu, stored %llu, raw %llu\n",
                path, n, files_n, c.n, r.n, 100.0 * (double)r.n / (double)n, (unsigned long long)st.zfamily, (unsigned long long)st.ztokens,
                (unsigned long long)st.zmodel, (unsigned long long)st.stored, (unsigned long long)st.raw);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("STARKIT", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    case_main(0);
    case_main(1);
    case_main(1 | 2 | 4 | 8);
    case_refused();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
