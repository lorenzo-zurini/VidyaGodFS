/* test_romfs.c - the ROMFS plugin, version 1: RomFS images built here as Nintendo's builder lays them out (header, file
 * data aligned to 16 bytes, then the directory hash table, directory entries, file hash table and file entries): files
 * at the root and in nested directories, an empty file, an empty directory, two files of one data range, padding that is
 * not zero; members by path, round trips bit for bit, no file's bytes in the record; loops and data past the image
 * refused; damage never a crash.
 *
 * Extra arguments are real RomFS images to round-trip too (read only). "-z PATH OFFSET SIZE" takes an image stored at
 * OFFSET of PATH (a zip's stored member) and decodes it there without holding it: the content is counted, not kept (the
 * engine's decode makes the whole image again and compares it), the listing and record are reported.
 */
#include "pconsole.h"

static void w32(ptest_buf *b, uint32_t v) { unsigned char x[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ptest_buf_write(b, x, 4); }
static void w64(ptest_buf *b, uint64_t v) { w32(b, (uint32_t)v); w32(b, (uint32_t)(v >> 32)); }
static uint64_t le64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void p64(unsigned char *p, uint64_t v) { p32(p, (uint32_t)v); p32(p + 4, (uint32_t)(v >> 32)); }

/* a tree to build: directories by index (0 the root), files in them */
typedef struct rdir { int parent; const char *name; } rdir;
typedef struct rfile { int dir; const char *name; const unsigned char *d; size_t n; int share; /* -1, or the file whose data it shares */ } rfile;

#define N_NONE 0xFFFFFFFFu

static ptest_buf build(const rdir *D, int nd, const rfile *F, int nf, unsigned char pad)
{
    /* file data, each aligned to 16 */
    ptest_buf data = { 0 };
    uint64_t *off = calloc((size_t)nf, 8);
    for (int i = 0; i < nf; ++i) {
        if (F[i].share >= 0) { off[i] = off[F[i].share]; continue; }
        while (data.n % 16) ptest_buf_write(&data, &pad, 1);
        off[i] = data.n;
        ptest_buf_write(&data, F[i].d, F[i].n);
    }
    while (data.n % 4) ptest_buf_write(&data, &pad, 1);
    /* directory entries: offsets */
    uint32_t *doff = calloc((size_t)nd, 4), *foff = calloc((size_t)nf, 4);
    uint32_t at = 0;
    for (int i = 0; i < nd; ++i) { doff[i] = at; at += 0x18 + (uint32_t)((strlen(D[i].name) + 3) & ~3u); }
    uint32_t dmn = at;
    at = 0;
    for (int i = 0; i < nf; ++i) { foff[i] = at; at += 0x20 + (uint32_t)((strlen(F[i].name) + 3) & ~3u); }
    uint32_t fmn = at;
    unsigned char *dm = calloc(dmn, 1), *fm = calloc(fmn ? fmn : 1, 1);
    for (int i = 0; i < nd; ++i) {
        unsigned char *e = dm + doff[i];
        uint32_t sib = N_NONE, child = N_NONE, file = N_NONE;
        for (int j = i + 1; j < nd; ++j) if (i && D[j].parent == D[i].parent) { sib = doff[j]; break; }
        for (int j = 1; j < nd; ++j) if (D[j].parent == i) { child = doff[j]; break; }
        for (int j = 0; j < nf; ++j) if (F[j].dir == i) { file = foff[j]; break; }
        p32(e, doff[D[i].parent < 0 ? 0 : D[i].parent]); p32(e + 4, sib); p32(e + 8, child); p32(e + 12, file); p32(e + 16, N_NONE);
        p32(e + 20, (uint32_t)strlen(D[i].name));
        memcpy(e + 24, D[i].name, strlen(D[i].name));
    }
    for (int i = 0; i < nf; ++i) {
        unsigned char *e = fm + foff[i];
        uint32_t sib = N_NONE;
        for (int j = i + 1; j < nf; ++j) if (F[j].dir == F[i].dir) { sib = foff[j]; break; }
        p32(e, doff[F[i].dir]); p32(e + 4, sib); p64(e + 8, off[i]); p64(e + 16, F[i].n); p32(e + 24, N_NONE);
        p32(e + 28, (uint32_t)strlen(F[i].name));
        memcpy(e + 32, F[i].name, strlen(F[i].name));
    }
    uint64_t dataoff = 0x200, dh = dataoff + data.n, dhn = 4 * 3, dmo = dh + dhn, fh = dmo + dmn, fhn = 4 * 5, fmo = fh + fhn;
    ptest_buf b = { 0 };
    w64(&b, 0x50); w64(&b, dh); w64(&b, dhn); w64(&b, dmo); w64(&b, dmn); w64(&b, fh); w64(&b, fhn); w64(&b, fmo); w64(&b, fmn); w64(&b, dataoff);
    while (b.n < dataoff) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
    ptest_buf_write(&b, data.p, data.n);
    for (int i = 0; i < 3; ++i) w32(&b, i ? N_NONE : 0);
    ptest_buf_write(&b, dm, dmn);
    for (int i = 0; i < 5; ++i) w32(&b, i < nf ? foff[i] : N_NONE);
    ptest_buf_write(&b, fm, fmn);
    free(data.p); free(off); free(doff); free(foff); free(dm); free(fm);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0x4242ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

/* ---- a real image inside another file, without holding it ------------------------------------------------------- */

typedef struct preader { int fd; uint64_t base; } preader;
static int pread_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const preader *p = ctx;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(p->fd, (char *)buf + got, n - got, (off_t)(p->base + at + got));
        if (r <= 0) return VG_ERR;
        got += (size_t)r;
    }
    return VG_OK;
}
typedef struct counter { uint64_t n; } counter;
static int count_write(void *ctx, const void *b, size_t n) { (void)b; ((counter *)ctx)->n += n; return VG_OK; }
static int count_member(void *user, const vg_member *m) { if (m->kind == VG_FILE) ++*(uint64_t *)user; return VG_OK; }

static void real_inside(const char *path, uint64_t base, uint64_t size)
{
    preader pr = { open(path, O_RDONLY), base };
    if (pr.fd < 0) { fprintf(stderr, "  %s: does not open\n", path); CHECK(0); return; }
    vg_reader c = { &pr, size, pread_read };
    char err[256] = "";
    CHECK(P->recognise(&c) == 1);
    uint64_t files = 0;
    double t0 = now();
    int lok = P->list(&c, count_member, &files, err, sizeof err) == VG_OK;
    double t1 = now();
    CHECK(lok);
    if (!lok) fprintf(stderr, "  list: %s\n", err);
    counter cn = { 0 };
    ptest_buf rec = { 0 };
    vg_writer cw = { &cn, count_write }, rw = ptest_writer(&rec);
    int dok = P->decode(&c, &cw, &rw, err, sizeof err) == VG_OK;
    double t2 = now();
    CHECK(dok);
    if (!dok) fprintf(stderr, "  decode: %s\n", err);
    vgs_stats st = rec_stats(&rec);
    printf("REAL %s | %s @%llu | %llu bytes | %llu files (list %.1f s) | pieces %llu stored %llu | content %llu | record %zu (%.4f%%) | "
           "decode + whole rebuild compared %.1f MB/s\n", dok ? "EXACT" : "FAILED", path, (unsigned long long)base, (unsigned long long)size,
           (unsigned long long)files, t1 - t0, (unsigned long long)st.pieces, (unsigned long long)st.stored, (unsigned long long)cn.n, rec.n,
           100.0 * (double)rec.n / (double)size, size / 1048576.0 / (t2 - t1));
    free(rec.p);
    close(pr.fd);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ROMFS", 1);
    PMAGIC = "VGROMFS1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 4 && strcmp(argv[1], "-z") == 0) { real_inside(argv[2], strtoull(argv[3], NULL, 10), strtoull(argv[4], NULL, 10)); return PTEST_DONE(); }
    unsigned char *a = sample(70000, 1), *b2 = sample(1234, 2), *z = sample(33, 3);
    const rdir D[] = { { -1, "" }, { 0, "Pack" }, { 1, "Actor" }, { 0, "Empty" }, { 0, "UI" } };
    const rfile F[] = {
        { 0, "romfs.txt", z, 33, -1 },
        { 1, "ZsDic.pack.zs", a, 70000, -1 },
        { 2, "Obj_A.pack.zs", b2, 1234, -1 },
        { 2, "Obj_B.pack.zs", b2, 1234, 2 },      /* the same data range as Obj_A */
        { 4, "empty.bin", a, 0, -1 },
    };
    ptest_buf c, r;
    listing l;
    char err[256];
    for (int pass = 0; pass < 2; ++pass) {
        ptest_buf x = build(D, 5, F, 5, pass ? 0xAB : 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip(pass ? "romfs, padding" : "romfs", x.p, x.n, NULL, &c, &r, 150));
        CHECK(member_is(&l, &c, "romfs.txt", z, 33));
        CHECK(member_is(&l, &c, "Pack/ZsDic.pack.zs", a, 70000));
        CHECK(member_is(&l, &c, "Pack/Actor/Obj_A.pack.zs", b2, 1234));
        CHECK(member_is(&l, &c, "Pack/Actor/Obj_B.pack.zs", b2, 1234));
        CHECK(member_is(&l, &c, "UI/empty.bin", a, 0));
        CHECK(find_member(&l, "Empty") == NULL || find_member(&l, "Empty")->kind == VG_DIR);
        CHECK(c.n == 33 + 70000 + 1234);   /* a shared range is one piece */
        vgs_stats st = rec_stats(&r);
        CHECK(st.stored == 3 && r.n < 600);
        damaged_records(x.p, x.n, &c, &r, NULL);
        fuzz(x.p, x.n, NULL, 120);
        free_listing(&l); free(c.p); free(r.p);
        /* a file's data past the image; a directory loop; a file loop; not a header */
        uint64_t fmo = le64(x.p + 56), dmo = le64(x.p + 24);
        unsigned char keep[8];
        memcpy(keep, x.p + fmo + 0x20 + 12 + 16, 8);
        p64(x.p + fmo + 0x20 + 12 + 16, 1ull << 40);   /* Pack/ZsDic's size (the second file entry: after "romfs.txt") */
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        memcpy(x.p + fmo + 0x20 + 12 + 16, keep, 8);
        unsigned char k4[4];
        uint32_t pack = 0x18 + 0;   /* the root's name is empty: Pack's entry right after it */
        memcpy(k4, x.p + dmo + pack + 8, 4);
        p32(x.p + dmo + pack + 8, pack);   /* Pack's first child is Pack */
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "twice"));
        free(c.p); free(r.p);
        memcpy(x.p + dmo + pack + 8, k4, 4);
        memcpy(k4, x.p + fmo + 4, 4);
        p32(x.p + fmo + 4, 0);   /* romfs.txt's sibling is itself */
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "twice"));
        free(c.p); free(r.p);
        memcpy(x.p + fmo + 4, k4, 4);
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_OK);
        free(c.p); free(r.p);
        x.p[0] = 0x51;
        rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    free(a); free(b2); free(z);
    real_files(argc, argv);
    return PTEST_DONE();
}
