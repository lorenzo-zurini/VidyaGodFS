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

/* An image of version ver, cluster bits cb, guest size vs, its guest clusters as `plan` says (one letter each, the last
 * one repeated to the end): D data, C compressed as QEMU compresses (raw deflate, a 4 KiB window; consecutive C's packed
 * byte after byte, so one's last sector holds the next one's start), U unallocated, Z all zeros (version 3; version 2:
 * unallocated), z all zeros with a host cluster kept (version 3: QEMU's preallocated zeros), S the host cluster of the
 * first D. The guest disk it holds into *g (vs bytes). */
static void make_img(ptest_buf *a, int ver, unsigned cb, uint64_t vs, unsigned char **g, int compress_level, const char *plan)
{
    uint64_t cs = 1ull << cb, ncl = (vs + cs - 1) >> cb;
    size_t pl = strlen(plan);
    unsigned char *disk = calloc(1, (size_t)vs);
    uint64_t first_d = UINT64_MAX;
    for (uint64_t k = 0; k < ncl; ++k) {
        char t = plan[k < pl ? k : pl - 1];
        if (t == 'D' && first_d == UINT64_MAX) first_d = k;
        for (uint64_t i = k << cb; i < ((k + 1) << cb) && i < vs; ++i) {
            if (t == 'D') disk[i] = (unsigned char)(i * 3 % 251 + k);
            else if (t == 'C') {   /* half text, half noise: streams of several sectors, of either parity */
                uint64_t o = i & (cs - 1);
                disk[i] = o < cs / 2 ? (unsigned char)("compressible text "[(i + k) % 18]) : (unsigned char)((o * 2654435761u + k * 97) >> 13);
            }
        }
    }
    for (uint64_t k = 0; k < ncl; ++k)
        if (plan[k < pl ? k : pl - 1] == 'S')
            for (uint64_t i = 0; i < cs && (k << cb) + i < vs; ++i) disk[(k << cb) + i] = disk[(first_d << cb) + i];
    memset(a, 0, sizeof *a);
    /* header cluster 0, L1 cluster 1, L2 tables from cluster 2 (as many as needed), the refcount table after them */
    uint64_t per = cs / 8, l1n = (ncl + per - 1) / per, l2at = 2 * cs, rcat = l2at + l1n * cs;
    b_put(a, "QFI\xfb", 4); p32be(a, (uint32_t)ver); p64be(a, 0); p32be(a, 0); p32be(a, cb); p64be(a, vs); p32be(a, 0);
    p32be(a, (uint32_t)l1n); p64be(a, cs); p64be(a, rcat); p32be(a, 1); p32be(a, 0); p64be(a, 0);
    if (ver == 3) { p64be(a, 0); p64be(a, 0); p64be(a, 0); p32be(a, 4); p32be(a, 104); }
    b_zeros(a, (size_t)(rcat + cs - a->n));
    for (uint64_t i = 0; i < l1n; ++i) s64be(a->p + cs + 8 * i, (l2at + i * cs) | (1ull << 63));
    s64be(a->p + rcat, 0x12345);   /* (the refcount table: some bytes the record keeps) */
    uint64_t host0 = 0;
    for (uint64_t k = 0; k < ncl; ++k) {
        char t = plan[k < pl ? k : pl - 1], prev = k ? plan[k - 1 < pl ? k - 1 : pl - 1] : 0;
        uint64_t e = 0;
        if (t != 'C' && prev == 'C') { while (a->n % cs) b_u8(a, 0); }
        if (t == 'C') {
            z_stream z;
            memset(&z, 0, sizeof z);
            deflateInit2(&z, compress_level, Z_DEFLATED, -12, 9, Z_DEFAULT_STRATEGY);
            unsigned char *cbuf = malloc((size_t)cs * 2);
            z.next_in = disk + (k << cb); z.avail_in = (uInt)cs; z.next_out = cbuf; z.avail_out = (uInt)(cs * 2);
            deflate(&z, Z_FINISH);
            size_t cn = cs * 2 - z.avail_out;
            deflateEnd(&z);
            uint64_t at = a->n, x = 62 - (cb - 8), nsec = ((at + cn - 1) >> 9) - (at >> 9);
            e = (1ull << 62) | (nsec << x) | at;
            b_put(a, cbuf, cn);
            free(cbuf);
        } else if (t == 'U') e = 0;
        else if (t == 'Z') e = ver == 3 ? 1 : 0;
        else if (t == 'S') e = host0 | (1ull << 63);
        else {
            uint64_t at = a->n;
            if (t == 'D' && k == first_d) host0 = at;
            e = at | (1ull << 63) | (t == 'z' ? 1 : 0);
            size_t take = (size_t)((k << cb) + cs <= vs ? cs : vs - (k << cb));
            if (t == 'z') for (size_t i = 0; i < cs; ++i) b_u8(a, 0x77);   /* (stale bytes the guest never sees) */
            else { b_put(a, disk + (k << cb), take); b_zeros(a, (size_t)cs - take); }
        }
        s64be(a->p + l2at + 8 * k, e);
    }
    *g = disk;
}

static void check_img(const char *label, int ver, unsigned cb, uint64_t vs, int level, const char *plan)
{
    ptest_buf a, c, r;
    unsigned char *disk;
    make_img(&a, ver, cb, vs, &disk, level, plan);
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
        CHECK(r.n < a.n / 4 + 2048);
        fprintf(stderr, "  %s: %zu bytes, %zu extents, content %zu, record %zu\n", label, a.n, w.nx, c.n, r.n);
        free(w.x);
        free(c.p); free(r.p);
    }
    free(a.p); free(disk);
}

static void cases(void)
{
    check_img("version 3, 64 KiB clusters", 3, 16, (7ull << 16) + 1000, 6, "DCUZSzD");
    check_img("version 2, 4 KiB clusters", 2, 12, 9ull << 12, 6, "DCCCUZSD");
    check_img("version 3, 512-byte clusters, level 1", 3, 9, (12ull << 9) - 7, 1, "DCCzCCUZSD");
    check_img("version 3, 4 KiB clusters, a long unallocated run", 3, 12, 700ull << 12, 6, "DCSU");
    /* refused: a backing file, encryption, snapshots, an L2 table past the end */
    ptest_buf a, c, r;
    unsigned char *disk;
    char err[256] = "";
    for (int k = 0; k < 4; ++k) {
        make_img(&a, 3, 12, 7ull << 12, &disk, 6, "DCUZSD");
        if (k == 0) a.p[15] = 0x40;                 /* backing file offset */
        else if (k == 1) a.p[35] = 1;               /* encryption */
        else if (k == 2) a.p[63] = 1;               /* snapshots */
        else s64be(a.p + 4096, (uint64_t)a.n * 4);   /* L2 past the end */
        CHECK(ps_decode(P, a.p, a.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p); free(a.p); free(disk);
    }
    make_img(&a, 3, 12, 7ull << 12, &disk, 6, "DCCUZSD");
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
