/* test_smallarc3d.c - the arc-small3-d listed-only plugins of src/plugins/smallarc.c: EBPAK. Synthetic files: members at
 * their ranges (names, sizes, bytes), and what it must refuse (a record past the ROM's size, records short of or past the
 * end, a head that is not hex, damage anywhere: list refuses or lists ranges inside the file, never crashes). Then real
 * files given on the command line, each to the plugin that recognises it (read through a file, never whole). */
#include <zlib.h>

#include "ppc.h"

static unsigned char D[300000];

static void listed(const char *label, ptest_buf *a, size_t want_n)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    int rc = do_list(a->p, a->n, &l, err);
    CHECK(rc == VG_OK && l.order_ok && l.n == want_n);
    if (rc != VG_OK || l.n != want_n) fprintf(stderr, "  %s: %s, %zu members\n", label, rc == VG_OK ? "listed" : err, l.n);
    free_listing(&l);
}

/* a member's bytes are the container's bytes at its range */
static void at_range(ptest_buf *a, const char *path, const unsigned char *want, size_t n)
{
    listing l;
    char err[256];
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK);
    const lmember *m = find_member(&l, path);
    CHECK(m != NULL);
    if (!m) fprintf(stderr, "  no member %s\n", path);
    else {
        CHECK(m->kind == VG_FILE && m->where == VG_IN_CONTAINER && m->size == n);
        CHECK(n == 0 || (m->at <= a->n && n <= a->n - m->at && memcmp(a->p + m->at, want, n) == 0));
    }
    free_listing(&l);
}

static int refused(ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    listing l;
    memset(&l, 0, sizeof l);   /* (do_list does not run when recognise says yes) */
    char err[256];
    int no = !P->recognise(&r) && do_list(a->p, a->n, &l, err) == VG_ERR;
    free_listing(&l);
    return no;
}

/* damage: every listing that still succeeds keeps its ranges inside the file */
static void damage(const char *label, ptest_buf *a, int rounds)
{
    int still = 0;
    for (int k = 0; k < rounds; ++k) {
        ptest_buf b = { 0 };
        wbytes(&b, a->p, a->n);
        if (k % 3 == 2) b.n = (size_t)(rnd() % b.n);
        else for (int j = 0; j < 4; ++j) b.p[rnd() % b.n] ^= (unsigned char)(1 + rnd() % 255);
        listing l;
        char err[256];
        if (do_list(b.p, b.n, &l, err) == VG_OK) {
            ++still;
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].size == 0 || (l.m[i].at <= b.n && l.m[i].size <= b.n - l.m[i].at));
        }
        free_listing(&l);
        free(b.p);
    }
    fprintf(stderr, "  %s: %d of %d damaged files still listed\n", label, still, rounds);
}

/* ---- EBPAK ---- */

/* the head, then records of ROM ranges (offset, size) whose bytes are D's at that offset. bad: 1 a record past the ROM's
 * size, 2 one byte short of the end, 3 one byte past it, 4 a head digit not hex, 5 the count one too many */
static ptest_buf make_ebpak(const uint32_t *off, const uint32_t *sz, int n, int bad)
{
    ptest_buf a = { 0 };
    wbytes(&a, "EBCDATA1", 8);
    w32(&a, 0x40000);
    w32(&a, (uint32_t)n + (bad == 5));
    for (int i = 0; i < 64; ++i) w8(&a, (unsigned char)("0123456789abcdef"[i % 16]));
    if (bad == 4) a.p[0x20] = 'g';   /* (a lowercase letter past f) */
    for (int i = 0; i < n; ++i) {
        w32(&a, off[i] + (bad == 1 && i == n - 1 ? 0x40000 : 0));
        w32(&a, sz[i]);
        wbytes(&a, D + off[i], sz[i]);
    }
    if (bad == 2) a.n--;
    if (bad == 3) w8(&a, 0);
    return a;
}

static void case_ebpak(void)
{
    P = vg_plugin_find("EBPAK", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    const uint32_t off[4] = { 0x6E02, 0x7D1C, 0x100, 0x3FFF0 }, sz[4] = { 24, 740, 0, 16 };
    ptest_buf a = make_ebpak(off, sz, 4, 0);
    listed("ebpak", &a, 4);
    at_range(&a, "006E02.bin", D + 0x6E02, 24);
    at_range(&a, "007D1C.bin", D + 0x7D1C, 740);
    at_range(&a, "000100.bin", D + 0x100, 0);
    at_range(&a, "03FFF0.bin", D + 0x3FFF0, 16);
    damage("ebpak", &a, 200);
    free(a.p);
    for (int bad = 1; bad <= 5; ++bad) {
        ptest_buf b = make_ebpak(off, sz, 4, bad);
        if (!refused(&b)) { CHECK(0); fprintf(stderr, "  ebpak: damage %d not refused\n", bad); }
        free(b.p);
    }
}

/* ---- real files: read through a FILE, never whole ------------------------------------------------------------------ */

typedef struct fsrc { FILE *f; } fsrc;
static int f_read(void *c, uint64_t at, void *b, size_t n)
{
    FILE *f = ((fsrc *)c)->f;
    if (fseeko(f, (off_t)at, SEEK_SET)) return VG_ERR;
    return fread(b, 1, n, f) == n ? VG_OK : VG_ERR;
}

static int count_extents(void *user, const vg_member *m)
{
    uint64_t *s = user;
    if (m->kind == VG_FILE) { s[0]++; s[1] += m->size; }
    for (size_t i = 0; i < m->nextents; ++i) if (m->extents[i].at > s[3] || m->extents[i].n > s[3] - m->extents[i].at) s[2]++;
    return VG_OK;
}

int main(int argc, char **argv)
{
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)rnd();
    fprintf(stderr, "EBPAK\n"); case_ebpak();
    static const char *const names[] = { "EBPAK" };
    const size_t nn = sizeof names / sizeof names[0];
    for (int i = 1; i < argc; ++i) {
        fsrc fs = { fopen(argv[i], "rb") };
        if (!fs.f) { CHECK(0); fprintf(stderr, "  %s: cannot open\n", argv[i]); continue; }
        fseeko(fs.f, 0, SEEK_END);
        vg_reader r = { &fs, (uint64_t)ftello(fs.f), f_read };
        P = NULL;
        for (size_t k = 0; k < nn && !P; ++k) {
            const vg_plugin *q = vg_plugin_find(names[k], 1);
            if (q && q->recognise(&r)) P = q;
        }
        if (!P) { CHECK(0); fprintf(stderr, "  %s: no plugin of these recognises it\n", argv[i]); fclose(fs.f); continue; }
        uint64_t s[4] = { 0, 0, 0, r.size };
        char err[256] = "";
        int rc = P->list(&r, count_extents, s, err, sizeof err);
        CHECK(rc == VG_OK && s[2] == 0);
        fprintf(stderr, "  %s: %s, %llu members, %llu of %llu bytes%s%s\n", argv[i], P->name, (unsigned long long)s[0],
                (unsigned long long)s[1], (unsigned long long)r.size, rc == VG_OK ? "" : ": ", rc == VG_OK ? "" : err);
        fclose(fs.f);
    }
    return PTEST_DONE();
}
