/* test_fodat.c - the FODAT2 plugin (src/plugins/fodat.c): Fallout 2's data files.
 *
 * Synthetic data files built here as Fallout 2's are (the files' data, the directory of names, types, sizes and
 * offsets, the directory's length and the file's length): zlib files the zfamily makes again (levels 1, 6, 9), stored
 * files, an empty file, files under folders; a damaged stream kept RAW, still made again; refused: a type other than 0
 * or 1, a file outside the data, a stored file whose sizes differ, bytes after the directory; the trailer's length
 * wrong is not recognised; random damage and damaged records never crash.
 *
 *   vgfs_ptest_fodat                the synthetic tests
 *   vgfs_ptest_fodat FILE…          real data files: listed, decoded and made again bit for bit
 */
#include "pconsole.h"

#include <zlib.h>

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

typedef struct ff { const char *name; const unsigned char *d; size_t n; int level; } ff;   /* level -1: stored */

/* bad: 1 a type of 2, 2 a file past the data, 3 a stored file's packed size one more, 4 a byte after the directory */
static ptest_buf make_dat(const ff *f, int n, int bad)
{
    ptest_buf b = { 0 }, dir = { 0 };
    w32(&dir, (uint32_t)n);
    for (int i = 0; i < n; ++i) {
        const uint32_t off = (uint32_t)b.n;
        uint32_t packed = (uint32_t)f[i].n;
        if (f[i].level >= 0) {
            uLongf zn = compressBound((uLong)f[i].n);
            unsigned char *z = malloc(zn);
            compress2(z, &zn, f[i].d, (uLong)f[i].n, f[i].level);
            ptest_buf_write(&b, z, zn);
            packed = (uint32_t)zn;
            free(z);
        } else
            ptest_buf_write(&b, f[i].d, f[i].n);
        w32(&dir, (uint32_t)strlen(f[i].name));
        ptest_buf_write(&dir, f[i].name, strlen(f[i].name));
        w8(&dir, bad == 1 && i == 0 ? 2 : f[i].level >= 0);
        w32(&dir, (uint32_t)f[i].n);
        w32(&dir, packed + (bad == 3 && f[i].level < 0 && f[i].n ? 1 : 0));
        w32(&dir, off + (bad == 2 && i == n - 1 ? 1000000 : 0));
    }
    if (bad == 4) w8(&dir, 0);
    ptest_buf_write(&b, dir.p, dir.n);
    w32(&b, (uint32_t)dir.n);
    w32(&b, (uint32_t)b.n + 4);
    free(dir.p);
    return b;
}

static unsigned char *sample(size_t n, int seed, int random)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "vault dweller chosen one brahmin gecko enclave navarro klamath den modoc vault city ";
    uint64_t s = 0x4242ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = random ? (unsigned char)s : (unsigned char)words[(i * 3 + (size_t)seed + i / 89) % (sizeof words - 1)]; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("FODAT2", 1);
    PMAGIC = "VGFODAT2";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { real_files(argc, argv); return PTEST_DONE(); }
    unsigned char *a = sample(40000, 1, 0), *b = sample(3000, 2, 1), *c0 = sample(120000, 3, 0), *d0 = sample(900, 4, 0);
    const ff files[6] = {
        { "art\\intrface\\ACTMENU.FRM", a, 40000, 9 }, { "Data\\CITY.TXT", c0, 120000, 6 }, { "sound\\sfx\\noise.acm", b, 3000, -1 },
        { "text\\english\\game\\misc.msg", d0, 900, 1 }, { "empty.lst", a, 0, -1 }, { "Data\\random.bin", b, 3000, 6 },
    };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_dat(files, 6, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("fodat2", x.p, x.n, NULL, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "art/intrface/ACTMENU.FRM", a, 40000));
        CHECK(member_is(&l, &cont, "Data/CITY.TXT", c0, 120000));
        CHECK(member_is(&l, &cont, "sound/sfx/noise.acm", b, 3000));
        CHECK(member_is(&l, &cont, "text/english/game/misc.msg", d0, 900));
        CHECK(member_is(&l, &cont, "empty.lst", a, 0));
        CHECK(member_is(&l, &cont, "Data/random.bin", b, 3000));
        vgs_stats st = rec_stats(&rec);
        CHECK(st.zfamily == 4 && st.stored == 1 && st.raw == 0);
        CHECK(rec.n < 1000);
        damaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 120);
        free_listing(&l); free(cont.p); free(rec.p);
        /* a damaged stream: its first deflate block of the reserved type 3, RAW, still made again */
        x.p[2] = 0x07;
        CHECK(round_trip("fodat2-damaged", x.p, x.n, NULL, &cont, &rec, 50));
        CHECK(rec_stats(&rec).raw == 1);
        free(cont.p); free(rec.p);
        /* the trailer's file length one off: not ours */
        x.p[x.n - 4] ^= 1;
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    for (int bad = 1; bad <= 4; ++bad) {
        static const char *why[5] = { "", "type", "outside the data", "sizes differ", "after the directory" };
        ptest_buf x = make_dat(files, 6, bad);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, why[bad]));
        free_listing(&l); free(x.p);
    }
    {
        ptest_buf x = make_dat(NULL, 0, 0);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 0);
        CHECK(round_trip("fodat2-empty", x.p, x.n, NULL, &cont, &rec, 5));
        free_listing(&l); free(cont.p); free(rec.p); free(x.p);
    }
    free(a); free(b); free(c0); free(d0);
    return PTEST_DONE();
}
