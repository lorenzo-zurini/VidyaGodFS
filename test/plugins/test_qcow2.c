/* test_qcow2.c - the QCOW2 plugin (QEMU copy-on-write disk images).
 *
 * Images are built here: versions 2 and 3, 512-byte to 64 KiB clusters, data clusters, a cluster compressed as QEMU
 * compresses (raw deflate, a 4 KiB window), unallocated and all-zero clusters, a host cluster two guest clusters share, a
 * guest size that ends inside a cluster. Each is made again bit for bit and its disk.img is the guest disk. Refused: a
 * backing file, encryption, snapshots, a table past the end. Damaged images and records never crash.
 *
 * Extra arguments are real images: each is decoded and made again bit for bit, and the SHA-256 of its guest disk as the
 * listing's extents give it is printed (compare: qemu-img convert -O raw IMAGE out.raw; sha256sum out.raw). */
#include "psimple.h"
#include "sha256.h"

#include <zlib.h>

static const vg_plugin *P;

typedef struct whole { vg_extent *x; size_t nx; uint64_t size; int n; char path[64]; } whole;
static int collect(void *user, const vg_member *m)
{
    whole *w = user;
    w->n++;
    snprintf(w->path, sizeof w->path, "%s", m->path);
    w->size = m->size;
    free(w->x);
    w->x = malloc((m->nextents ? m->nextents : 1) * sizeof *w->x);
    memcpy(w->x, m->extents, m->nextents * sizeof *w->x);
    w->nx = m->nextents;
    return VG_OK;
}


static void p64be(ptest_buf *b, uint64_t v) { for (int i = 7; i >= 0; --i) b_u8(b, (unsigned)(v >> (8 * i)) & 255); }
static void s64be(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * (7 - i))); }
static void p32be(ptest_buf *b, uint32_t v) { for (int i = 3; i >= 0; --i) b_u8(b, (v >> (8 * i)) & 255); }

/* An image of version ver, cluster bits cb, guest size vs: guest clusters 0 data, 1 compressed (QEMU's raw deflate,
 * window 4 KiB), 2 unallocated, 3 all zeros (version 3; version 2: unallocated), 4 the same host cluster as 0, 5 data,
 * the last one partly past vs. The guest disk it holds into *g (vs bytes). */
static void make_img(ptest_buf *a, int ver, unsigned cb, uint64_t vs, unsigned char **g, int compress_level)
{
    uint64_t cs = 1ull << cb, ncl = (vs + cs - 1) >> cb;
    unsigned char *disk = calloc(1, (size_t)vs);
    for (uint64_t i = 0; i < vs; ++i) {
        uint64_t k = i >> cb;
        if (k == 0 || k == 4) disk[i] = (unsigned char)(i * 3 % 251);
        else if (k == 1) disk[i] = (unsigned char)("compressible text "[i % 18]);
        else if (k >= 5) disk[i] = (unsigned char)(i * 7 + (i >> 9));
    }
    for (uint64_t i = 4 << cb; i < (5ull << cb) && i < vs; ++i) disk[i] = disk[i - (4ull << cb)];
    memset(a, 0, sizeof *a);
    /* layout: header cluster 0, L1 cluster 1, L2 cluster 2, refcount table cluster 3, data from cluster 4 */
    b_put(a, "QFI\xfb", 4); p32be(a, (uint32_t)ver); p64be(a, 0); p32be(a, 0); p32be(a, cb); p64be(a, vs); p32be(a, 0);
    uint64_t per = cs / 8, l1n = (ncl + per - 1) / per;
    p32be(a, (uint32_t)l1n); p64be(a, cs); p64be(a, 3 * cs); p32be(a, 1); p32be(a, 0); p64be(a, 0);
    if (ver == 3) { p64be(a, 0); p64be(a, 0); p64be(a, 0); p32be(a, 4); p32be(a, 104); }
    b_zeros(a, (size_t)(4 * cs - a->n));
    /* L1 -> L2 at cluster 2 (one L2 table is enough: the tests' disks are small) */
    s64be(a->p + cs, (2 * cs) | (1ull << 63));
    uint64_t at = 4 * cs, host0 = 0;
    for (uint64_t k = 0; k < ncl; ++k) {
        uint64_t e = 0;
        if (k == 1) {
            z_stream z;
            memset(&z, 0, sizeof z);
            deflateInit2(&z, compress_level, Z_DEFLATED, -12, 9, Z_DEFAULT_STRATEGY);
            unsigned char *cbuf = malloc((size_t)cs * 2);
            z.next_in = disk + (k << cb); z.avail_in = (uInt)cs; z.next_out = cbuf; z.avail_out = (uInt)(cs * 2);
            deflate(&z, Z_FINISH);
            size_t cn = cs * 2 - z.avail_out;
            deflateEnd(&z);
            uint64_t x = 62 - (cb - 8), nsec = ((at + cn + 511) / 512) - at / 512 - 1;
            e = (1ull << 62) | (nsec << x) | at;
            b_put(a, cbuf, cn);
            while (a->n % 512) b_u8(a, 0);
            while (a->n % cs) b_u8(a, 0);   /* (the next data cluster aligned) */
            at = a->n;
            free(cbuf);
        } else if (k == 2) e = 0;
        else if (k == 3) e = ver == 3 ? 1 : 0;
        else if (k == 4) e = host0 | (1ull << 63);
        else {
            if (k == 0) host0 = at;
            e = at | (1ull << 63);
            size_t take = (size_t)((k << cb) + cs <= vs ? cs : vs - (k << cb));
            b_put(a, disk + (k << cb), take);
            b_zeros(a, (size_t)cs - take);
            at = a->n;
        }
        s64be(a->p + 2 * cs + 8 * k, e);
    }
    /* the refcount table: some non-zero bytes the record keeps */
    s64be(a->p + 3 * cs, 0x12345);
    *g = disk;
}

static void check_img(const char *label, int ver, unsigned cb, uint64_t vs, int level)
{
    ptest_buf a, c, r;
    unsigned char *disk;
    make_img(&a, ver, cb, vs, &disk, level);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, label, a.p, a.n, &c, &r, 20)) {
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        whole w;
        memset(&w, 0, sizeof w);
        char err[256] = "";
        CHECK(P->list(&rd, collect, &w, err, sizeof err) == VG_OK && w.n == 1 && w.size == vs);
        uint64_t at = 0;
        int same = 1;
        for (size_t i = 0; i < w.nx; ++i) {
            if (i) CHECK(w.x[i - 1].at + w.x[i - 1].n != w.x[i].at);
            if (w.x[i].at + w.x[i].n > c.n || at + w.x[i].n > vs || memcmp(c.p + w.x[i].at, disk + at, (size_t)w.x[i].n) != 0) same = 0;
            at += w.x[i].n;
        }
        CHECK(same && at == vs);
        CHECK(r.n < a.n / 4);
        fprintf(stderr, "  %s: %zu bytes, %zu extents, content %zu, record %zu\n", label, a.n, w.nx, c.n, r.n);
        free(w.x);
        free(c.p); free(r.p);
    }
    free(a.p); free(disk);
}

static void cases(void)
{
    check_img("version 3, 64 KiB clusters", 3, 16, (6ull << 16) + 1000, 6);
    check_img("version 2, 4 KiB clusters", 2, 12, 7ull << 12, 6);
    check_img("version 3, 512-byte clusters, level 1", 3, 9, (8ull << 9) - 7, 1);
    /* refused: a backing file, encryption, snapshots, an L2 table past the end */
    ptest_buf a, c, r;
    unsigned char *disk;
    char err[256] = "";
    for (int k = 0; k < 4; ++k) {
        make_img(&a, 3, 12, 7ull << 12, &disk, 6);
        if (k == 0) a.p[15] = 0x40;                 /* backing file offset */
        else if (k == 1) a.p[35] = 1;               /* encryption */
        else if (k == 2) a.p[63] = 1;               /* snapshots */
        else s64be(a.p + 4096, (uint64_t)a.n * 4);   /* L2 past the end */
        CHECK(ps_decode(P, a.p, a.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p); free(a.p); free(disk);
    }
    make_img(&a, 3, 12, 7ull << 12, &disk, 6);
    ps_hostile_container(P, a.p, a.n, 4096 * 3, 60);
    if (ps_decode(P, a.p, a.n, &c, &r, err) == VG_OK) ps_hostile_record(P, &c, &r, a.n, r.n, 60);
    free(c.p); free(r.p); free(a.p); free(disk);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 40)) {
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a, n);
        whole w;
        memset(&w, 0, sizeof w);
        char err[256] = "";
        CHECK(P->list(&rd, collect, &w, err, sizeof err) == VG_OK && w.n == 1 && strcmp(w.path, "disk.img") == 0);
        uint64_t sum = 0;
        vg_sha256 h;
        vg_sha256_init(&h);
        for (size_t i = 0; i < w.nx; ++i) {
            CHECK(w.x[i].at + w.x[i].n <= c.n);
            if (i) CHECK(w.x[i - 1].at + w.x[i - 1].n != w.x[i].at);   /* (touching extents are one) */
            if (w.x[i].at + w.x[i].n <= c.n) vg_sha256_update(&h, c.p + w.x[i].at, (size_t)w.x[i].n);
            sum += w.x[i].n;
        }
        CHECK(sum == w.size);
        uint8_t d[32];
        vg_sha256_final(&h, d);
        fprintf(stderr, "%s: %zu bytes, %s %llu bytes in %zu extents, content %zu, record %zu (%.3f%%), disk sha256 ", path, n, w.path,
                (unsigned long long)w.size, w.nx, c.n, r.n, 100.0 * (double)r.n / (double)n);
        for (int i = 0; i < 32; ++i) fprintf(stderr, "%02x", d[i]);
        fprintf(stderr, "\n");
        free(w.x);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("QCOW2", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) cases();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
