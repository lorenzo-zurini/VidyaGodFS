/* test_jz2pak.c - the JZ2PAK plugin (src/plugins/jz2pak.c): Jazz² Resurrection's packs.
 *
 * Synthetic packs built here as Jazz² writes them (the header, raw deflate files back to back, the directory of varints
 * with each file's flags, hash, offset and sizes, the footer): every file a member named by its hash, made again by the
 * zlib family (levels 6 and 9), a file of incompressible bytes, an empty pack; a directory of many files (varints of
 * several bytes); a damaged stream kept RAW, still made again; refused: folders, flags not seen, a file outside the
 * data, bytes after the directory, a footer pointing past the pack; random damage and damaged records never crash.
 *
 *   vgfs_ptest_jz2pak                the synthetic tests
 *   vgfs_ptest_jz2pak FILE…          real packs: listed, decoded and made again bit for bit
 */
#include "pconsole.h"

#include <zlib.h>

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void wvar(ptest_buf *b, uint64_t v) { do { unsigned x = (unsigned)(v & 0x7f); v >>= 7; w8(b, x | (v ? 0x80u : 0)); } while (v); }
static void w64(ptest_buf *b, uint64_t v) { for (int i = 0; i < 8; i++) w8(b, (unsigned)(v >> (8 * i)) & 255); }

static int g_bad_off;   /* the first file's offset past the data */

typedef struct jf { const unsigned char *d; size_t n; uint64_t hash; } jf;

/* flags_override: 0 for Jazz²'s 256; folders: the directory's first varint */
static ptest_buf make_pak(const jf *f, int nf, int level, uint64_t flags_override, uint64_t folders, int tail_byte)
{
    ptest_buf b = { 0 }, dir = { 0 };
    static const unsigned char head[8] = { 0xEF, 0xBB, 0xBF, 0xF0, 0x9F, 0x8C, 0xAA, 0x3A };
    ptest_buf_write(&b, head, 8);
    wvar(&dir, folders); wvar(&dir, (uint64_t)nf);
    for (int i = 0; i < nf; i++) {
        z_stream s;
        memset(&s, 0, sizeof s);
        deflateInit2(&s, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        size_t cap = deflateBound(&s, f[i].n);
        unsigned char *z = malloc(cap);
        s.next_in = (unsigned char *)f[i].d; s.avail_in = (uInt)f[i].n; s.next_out = z; s.avail_out = (uInt)cap;
        deflate(&s, Z_FINISH);
        const size_t zn = s.total_out;
        deflateEnd(&s);
        const uint64_t off = b.n;
        ptest_buf_write(&b, z, zn);
        free(z);
        wvar(&dir, flags_override ? flags_override : 256);
        for (int k = 7; k >= 0; k--) w8(&dir, (unsigned)(f[i].hash >> (8 * k)) & 255);
        wvar(&dir, g_bad_off && i == 0 ? (uint64_t)1 << 30 : off); wvar(&dir, f[i].n); wvar(&dir, zn);
    }
    if (tail_byte) w8(&dir, 0);
    const uint64_t dat = b.n;
    ptest_buf_write(&b, dir.p, dir.n);
    static const unsigned char foot[8] = { 0xF0, 0x9F, 0x8C, 0xAA, 1, 0, 4, 0 };
    ptest_buf_write(&b, foot, 8);
    w64(&b, dat);
    free(dir.p);
    return b;
}

static unsigned char *sample(size_t n, int seed, int random)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "jazz spaz lori carrot devan shell turtle goon blaster seeker toaster ";
    uint64_t s = 0x2222ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = random ? (unsigned char)s : (unsigned char)words[(i * 3 + seed + i / 97) % (sizeof words - 1)]; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("JZ2PAK", 1);
    PMAGIC = "VGJZ2PK1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { real_files(argc, argv); return PTEST_DONE(); }
    unsigned char *a = sample(30000, 1, 0), *b = sample(5000, 2, 1), *c0 = sample(170000, 3, 0);
    const jf files[3] = { { a, 30000, 0x000e8f5759464bd0ull }, { b, 5000, 0x0085295db3d83b32ull }, { c0, 170000, 0xffeeddccbbaa9988ull } };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    for (int level = 6; level <= 9; level += 3) {
        ptest_buf x = make_pak(files, 3, level, 0, 0, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 3);
        CHECK(round_trip(level == 6 ? "jz2pak6" : "jz2pak9", x.p, x.n, NULL, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "000e8f5759464bd0", a, 30000));
        CHECK(member_is(&l, &cont, "0085295db3d83b32", b, 5000));
        CHECK(member_is(&l, &cont, "ffeeddccbbaa9988", c0, 170000));
        vgs_stats st = rec_stats(&rec);
        CHECK(st.deflate_family == 3 && st.raw == 0);
        CHECK(rec.n < 600);
        if (level == 9) { damaged_records(x.p, x.n, &cont, &rec, NULL); fuzz(x.p, x.n, NULL, 120); }
        free_listing(&l); free(cont.p); free(rec.p);
        /* a damaged stream: RAW, still made again */
        if (level == 6) {
            ptest_buf y = { 0 };
            ptest_buf_write(&y, x.p, x.n);
            y.p[8] = 0x07;   /* (the first stream's first block of the reserved type 3: it does not inflate) */
            CHECK(round_trip("jz2pak-damaged", y.p, y.n, NULL, &cont, &rec, 50));
            CHECK(rec_stats(&rec).raw >= 1);
            free(cont.p); free(rec.p); free(y.p);
        }
        free(x.p);
    }
    /* many files: varints of several bytes (offsets past 2^14, a count past 127) */
    {
        enum { N = 300 };
        jf *many = calloc(N, sizeof *many);
        unsigned char *s = sample(400, 7, 0);
        for (int i = 0; i < N; i++) { many[i].d = s; many[i].n = 100 + (size_t)(i % 3) * 100; many[i].hash = 0x0100000000000000ull * (uint64_t)(i % 200) + (uint64_t)i; }
        ptest_buf x = make_pak(many, N, 6, 0, 0, 0);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == N);
        CHECK(round_trip("jz2pak-many", x.p, x.n, NULL, &cont, &rec, 100));
        free_listing(&l); free(cont.p); free(rec.p); free(x.p); free(many); free(s);
    }
    /* an empty pack */
    {
        ptest_buf x = make_pak(NULL, 0, 6, 0, 0, 0);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 0);
        CHECK(round_trip("jz2pak-empty", x.p, x.n, NULL, &cont, &rec, 10));
        free_listing(&l); free(cont.p); free(rec.p); free(x.p);
    }
    /* refused: folders, flags not seen, bytes after the directory, a file outside the data, a footer past the pack */
    {
        ptest_buf x = make_pak(files, 3, 6, 0, 1, 0);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "folders"));
        free_listing(&l); free(x.p);
        x = make_pak(files, 3, 6, 257, 0, 0);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "flags"));
        free_listing(&l); free(x.p);
        x = make_pak(files, 3, 6, 0, 0, 1);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "after the directory"));
        free_listing(&l); free(x.p);
        g_bad_off = 1;
        x = make_pak(files, 3, 6, 0, 0, 0);
        g_bad_off = 0;
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "outside the data"));
        free_listing(&l); free(x.p);
        x = make_pak(files, 3, 6, 0, 0, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        x.p[x.n - 16] ^= 1;   /* (the footer's U+1F32A) */
        CHECK(!P->recognise(&rr));
        x.p[x.n - 16] ^= 1;
        x.p[x.n - 8] = 0xff; x.p[x.n - 7] = 0xff; x.p[x.n - 6] = 0xff;
        CHECK(!P->recognise(&rr));
        x.p[0] = 0;
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    free(a); free(b); free(c0);
    return PTEST_DONE();
}
