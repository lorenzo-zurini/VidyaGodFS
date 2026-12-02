/* test_psarc.c - the PSARC plugin, version 1: an archive made here as Sony's packer lays them out (64 KiB blocks, zlib
 * at level 9 for blocks that shrink, stored blocks for those that do not, a whole-block size written as 0, the
 * manifest first): members by the manifest's names, every zlib block a family unit (nothing of it kept), round trips
 * bit for bit; a block zlib's levels do not make (stored deflate blocks: its tokens), a damaged block (RAW: the archive
 * still made again), and hostile tables refused without a crash; an encrypted table and LZMA are not recognised.
 *
 * Extra arguments are real PSARC files to round-trip too (read only), their numbers printed.
 */
#include "pconsole.h"

#include <zlib.h>

static void wbe(ptest_buf *b, uint64_t v, int n) { for (int i = 0; i < n; ++i) { unsigned char c = (unsigned char)(v >> (8 * (n - 1 - i))); ptest_buf_write(b, &c, 1); } }
static void pbe(ptest_buf *b, size_t at, uint64_t v, int n) { for (int i = 0; i < n; ++i) b->p[at + i] = (unsigned char)(v >> (8 * (n - 1 - i))); }

typedef struct af { const char *name; const unsigned char *d; size_t n; } af;

/* level: zlib's level for the blocks (0: stored deflate blocks inside a zlib stream: not the family's) */
static ptest_buf make_psarc(const af *f, int n, int level)
{
    const uint32_t B = 0x10000;
    ptest_buf man = { 0 }, data = { 0 }, sizes = { 0 };
    for (int i = 0; i < n; ++i) { if (i) ptest_buf_write(&man, "\n", 1); ptest_buf_write(&man, f[i].name, strlen(f[i].name)); }
    int nf = n + 1;
    uint64_t *bi = calloc((size_t)nf, 8), *dn = calloc((size_t)nf, 8), *off = calloc((size_t)nf, 8);
    unsigned char *z = malloc(2 * B + 64);
    uint64_t nblocks = 0;
    for (int i = 0; i < nf; ++i) {
        const unsigned char *d = i ? f[i - 1].d : man.p;
        size_t len = i ? f[i - 1].n : man.n;
        bi[i] = nblocks; dn[i] = len; off[i] = data.n;
        for (size_t at = 0; at < len; at += B) {
            size_t k = len - at < B ? len - at : B;
            uLongf zn = 2 * B + 64;
            z_stream s;
            memset(&s, 0, sizeof s);
            deflateInit2(&s, level, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY);
            s.next_in = (unsigned char *)d + at; s.avail_in = (uInt)k; s.next_out = z; s.avail_out = (uInt)zn;
            deflate(&s, Z_FINISH);
            zn = s.total_out;
            deflateEnd(&s);
            if (zn < k) { ptest_buf_write(&data, z, zn); wbe(&sizes, zn, 2); }
            else { ptest_buf_write(&data, d + at, k); wbe(&sizes, k == B ? 0 : k, 2); }
            nblocks++;
        }
    }
    ptest_buf b = { 0 };
    uint64_t toc = 32 + 30 * (uint64_t)nf + sizes.n;
    ptest_buf_write(&b, "PSAR", 4); wbe(&b, 1, 2); wbe(&b, 4, 2); ptest_buf_write(&b, "zlib", 4);
    wbe(&b, toc, 4); wbe(&b, 30, 4); wbe(&b, (uint64_t)nf, 4); wbe(&b, B, 4); wbe(&b, 0, 4);
    for (int i = 0; i < nf; ++i) {
        for (int k = 0; k < 16; ++k) { unsigned char h = (unsigned char)(i ? i * 13 + k : 0); ptest_buf_write(&b, &h, 1); }
        wbe(&b, bi[i], 4); wbe(&b, dn[i], 5); wbe(&b, toc + off[i], 5);
    }
    ptest_buf_write(&b, sizes.p, sizes.n);
    ptest_buf_write(&b, data.p, data.n);
    free(bi); free(dn); free(off); free(z); free(man.p); free(data.p); free(sizes.p);
    return b;
}

static unsigned char *sample(size_t n, int seed, int random)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "wipeout hd fury zone mode piranha feisar ag systems ";
    uint64_t s = 0x6161ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = random ? (unsigned char)s : (unsigned char)words[(i + seed) % (sizeof words - 1)]; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PSARC", 1);
    PMAGIC = "VGPSAR1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *t = sample(200000, 1, 0), *rnd_ = sample(70000, 2, 1), *e = sample(0, 3, 0);
    const af files[] = { { "/data/tracks/vineta_k/track.trk", t, 200000 }, { "/data/ships/feisar.tex", rnd_, 70000 }, { "/data/empty.bin", e, 0 } };
    ptest_buf c, r;
    listing l;
    char err[256];
    ptest_buf x = make_psarc(files, 3, 9);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("psarc9", x.p, x.n, NULL, &c, &r, 200));
    CHECK(member_is(&l, &c, "data/tracks/vineta_k/track.trk", t, 200000));
    CHECK(member_is(&l, &c, "data/ships/feisar.tex", rnd_, 70000));
    CHECK(member_is(&l, &c, "data/empty.bin", e, 0));
    CHECK(find_member(&l, "#manifest") != NULL);
    vgs_stats st = rec_stats(&r);
    CHECK(st.zfamily == 5 && st.stored == 2 && st.raw == 0);     /* the manifest and 4 text blocks; 2 random ones stored */
    CHECK(r.n < 1200);
    damaged_records(x.p, x.n, &c, &r, NULL);
    fuzz(x.p, x.n, NULL, 80);
    free_listing(&l); free(c.p); free(r.p);
    /* a damaged block: RAW, still made again */
    size_t toc = 32 + 30 * 4 + 2 * 7;
    ptest_buf y = { 0 };
    ptest_buf_write(&y, x.p, x.n);
    for (size_t i = toc + 60; i < toc + 90; ++i) y.p[i] ^= 0x33;
    CHECK(round_trip("psarc-damaged", y.p, y.n, NULL, &c, &r, 50));
    CHECK(rec_stats(&r).raw >= 1);
    free(c.p); free(r.p);
    /* hostile: a block index past the table; a file past the end; encrypted; LZMA */
    memcpy(y.p, x.p, x.n);
    pbe(&y, 32 + 30 + 16, 999, 4);
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(y.p, x.p, x.n);
    pbe(&y, 32 + 30 + 25, 0xFFFFFFFFull, 5);
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(y.p, x.p, x.n);
    pbe(&y, 28, 4, 4);
    rr = ptest_reader(&m, y.p, y.n);
    CHECK(!P->recognise(&rr));
    memcpy(y.p + 8, "lzma", 4);
    pbe(&y, 28, 0, 4);
    CHECK(!P->recognise(&rr));
    free(y.p); free(x.p);
    /* stored deflate blocks (level 0): tokens, still exact */
    x = make_psarc(files, 1, 0);
    CHECK(round_trip("psarc0", x.p, x.n, NULL, &c, &r, 50));
    CHECK(rec_stats(&r).zfamily == 0);
    free(c.p); free(r.p); free(x.p);
    free(t); free(rnd_); free(e);
    real_files(argc, argv);
    return PTEST_DONE();
}
