/* test_qcow2.c - the QCOW2 plugin (QEMU copy-on-write disk images).
 *
 * Extra arguments are real images: each is decoded and made again bit for bit, and the SHA-256 of its guest disk as the
 * listing's extents give it is printed (compare: qemu-img convert -O raw IMAGE out.raw; sha256sum out.raw). */
#include "psimple.h"
#include "sha256.h"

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

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 40)) {
        ptest_mem m = { a, n };
        vg_reader rd = { &m, n, ptest_mem_read };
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
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
