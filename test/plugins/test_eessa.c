/* test_eessa.c - the EESSA plugin (src/plugins/eessa.c): Empire Earth's .ssa archives.
 *
 * Synthetic archives built here as the game's are ("rass", the directory of names and inclusive ranges, then the
 * data): stored files, PK01 files imploded by dcl.c (binary and ASCII literals, 1, 2 and 4 KiB dictionaries) made again
 * exactly, one with bytes after its stream's end (kept as its tail), a damaged stream kept RAW, an empty file; refused:
 * a range that does not add up, a file outside the data, a directory that ends inside an entry; random damage and
 * damaged records never crash.
 *
 *   vgfs_ptest_eessa                the synthetic tests
 *   vgfs_ptest_eessa FILE…          real archives: listed, decoded and made again bit for bit
 */
#include "pxseg.h"
#include "dcl.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

typedef struct sf { const char *name; const unsigned char *d; size_t n; int pk; unsigned mode, dbits; int tail; } sf;

/* bad: 1 a size one more than the range, 2 a file past the end, 3 the directory's length cut into the last entry */
static ptest_buf make_ssa(const sf *f, int n, int bad)
{
    ptest_buf data[16], dir = { 0 }, b = { 0 };
    dcl *w = dcl_new();
    for (int i = 0; i < n; ++i) {
        memset(&data[i], 0, sizeof data[i]);
        if (f[i].pk) {
            ptest_buf_write(&data[i], "PK01", 4);
            w32(&data[i], (uint32_t)f[i].n);
            w32(&data[i], 0);
            size_t cap = f[i].n * 2 + 64, len = 0;
            unsigned char *z = malloc(cap);
            CHECK(dcl_implode(w, f[i].d, f[i].n, f[i].mode, f[i].dbits, z, cap, &len) == 0 && len <= cap);
            ptest_buf_write(&data[i], z, len);
            for (int k = 0; k < f[i].tail; ++k) w8(&data[i], 0xA5);
            free(z);
        } else
            ptest_buf_write(&data[i], f[i].d, f[i].n);
    }
    dcl_free(w);
    size_t dl = 0;
    for (int i = 0; i < n; ++i) dl += 16 + strlen(f[i].name) + 1;
    uint32_t at = 16 + (uint32_t)dl;
    for (int i = 0; i < n; ++i) {
        w32(&dir, (uint32_t)strlen(f[i].name) + 1);
        ptest_buf_write(&dir, f[i].name, strlen(f[i].name) + 1);
        const uint32_t s = (uint32_t)data[i].n;
        w32(&dir, at);
        w32(&dir, at + s - 1 + (bad == 2 && i == n - 1 ? 10 : 0));
        w32(&dir, s + (bad == 1 && i == 0) + (bad == 2 && i == n - 1 ? 10 : 0));
        at += s;
    }
    ptest_buf_write(&b, "rass", 4);
    w32(&b, 1); w32(&b, 0); w32(&b, (uint32_t)dl - (bad == 3 ? 3 : 0));
    ptest_buf_write(&b, dir.p, dir.n);
    for (int i = 0; i < n; ++i) { ptest_buf_write(&b, data[i].p, data[i].n); free(data[i].p); }
    free(dir.p);
    return b;
}

static unsigned char *sample(size_t n, int seed, int random)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "civilization unit_ai scenario tribute epoch hoplite citadel prophet plague ";
    uint64_t s = 0x5151ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = random ? (unsigned char)s : (unsigned char)words[(i * 3 + (size_t)seed + i / 97) % (sizeof words - 1)]; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("EESSA", 1);
    XMAGIC = "VGEESSA1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    unsigned char *a = sample(20000, 1, 0), *b = sample(3000, 2, 1), *c0 = sample(9000, 3, 0), *d0 = sample(700, 4, 0);
    const sf files[6] = {
        { "civilizations\\assyrian empire.civ", a, 20000, 1, 0, 6, 0 },
        { "civilizations\\babylon.civ", c0, 9000, 1, 1, 5, 0 },
        { "scenarios\\a new dynasty.jpg", b, 3000, 0, 0, 0, 0 },
        { "unit ai scripts\\transport.tai", d0, 700, 1, 0, 4, 2 },
        { "unit ai scripts\\empty.tai", a, 0, 0, 0, 0, 0 },
        { "random.bin", b, 3000, 1, 0, 6, 0 },
    };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_ssa(files, 6, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("eessa", x.p, x.n, NULL, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "civilizations/assyrian empire.civ", a, 20000));
        CHECK(member_is(&l, &cont, "civilizations/babylon.civ", c0, 9000));
        CHECK(member_is(&l, &cont, "scenarios/a new dynasty.jpg", b, 3000));
        CHECK(member_is(&l, &cont, "unit ai scripts/transport.tai", d0, 700));
        CHECK(member_is(&l, &cont, "unit ai scripts/empty.tai", a, 0));
        CHECK(member_is(&l, &cont, "random.bin", b, 3000));
        xs_stats st = xrec_stats(&rec);
        CHECK(st.coded == 4 && st.stored == 1 && st.raw == 0);
        CHECK(rec.n < 400);
        xdamaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 150);
        free_listing(&l); free(cont.p); free(rec.p);
        /* a damaged stream (its literal mode byte: 7) is RAW, still made again */
        const lmember *m0 = NULL;
        (void)m0;
        size_t at = 16;
        uint32_t nl = (uint32_t)x.p[at] | (uint32_t)x.p[at + 1] << 8;
        uint32_t first = (uint32_t)x.p[at + 4 + nl] | (uint32_t)x.p[at + 5 + nl] << 8 | (uint32_t)x.p[at + 6 + nl] << 16;
        x.p[first + 12] = 7;
        CHECK(round_trip("eessa-damaged", x.p, x.n, NULL, &cont, &rec, 50));
        st = xrec_stats(&rec);
        CHECK(st.raw == 1 && st.coded == 3);
        free(cont.p); free(rec.p); free(x.p);
    }
    for (int bad = 1; bad <= 3; ++bad) {
        ptest_buf x = make_ssa(files, 6, bad);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR);
        CHECK(bad == 3 ? strstr(err, "inside an entry") != NULL : strstr(err, "does not add up") != NULL);
        free_listing(&l); free(x.p);
    }
    {
        unsigned char h[16] = "rass\2\0\0\0";
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, h, 16);
        CHECK(!P->recognise(&rr));
        h[4] = 1;
        CHECK(P->recognise(&rr));
        h[12] = 1;
        CHECK(!P->recognise(&rr));
    }
    free(a); free(b); free(c0); free(d0);
    return PTEST_DONE();
}
