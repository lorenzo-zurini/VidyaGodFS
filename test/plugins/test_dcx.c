/* test_dcx.c - the DCX plugin, version 1: DFLT files (zlib level 9: a family unit, nothing of the stream kept), EDGE
 * files (64 KiB raw deflate chunks and a stored one), the older DCP form, a stream zlib's levels do not make (stored
 * blocks: its tokens), a damaged stream (kept RAW: still made again, its content zeros), bytes after the stream, and
 * hostile files: all round-trip bit for bit or are refused without a crash.
 *
 * Extra arguments are real DCX files to round-trip too (read only), with their numbers printed.
 */
#include "pconsole.h"

#include <zlib.h>

static void w32be(ptest_buf *b, uint32_t v) { unsigned char x[4] = { (unsigned char)(v >> 24), (unsigned char)(v >> 16), (unsigned char)(v >> 8), (unsigned char)v }; ptest_buf_write(b, x, 4); }
static void put(ptest_buf *b, const char *s, size_t n) { ptest_buf_write(b, s, n); }

static size_t deflate_with(const unsigned char *d, size_t n, unsigned char *out, size_t cap, int level, int wbits)
{
    z_stream s;
    memset(&s, 0, sizeof s);
    deflateInit2(&s, level, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY);
    s.next_in = (unsigned char *)d; s.avail_in = (uInt)n; s.next_out = out; s.avail_out = (uInt)cap;
    deflate(&s, Z_FINISH);
    size_t r = s.total_out;
    deflateEnd(&s);
    return r;
}

/* a DCX 0x10000 DFLT file of data (zlib at level; trail bytes after the stream) */
static ptest_buf make_dflt(const unsigned char *d, size_t n, int level, size_t trail)
{
    ptest_buf b = { 0 };
    size_t cap = compressBound((uLong)n) + 64;
    unsigned char *z = malloc(cap);
    size_t zn = deflate_with(d, n, z, cap, level, 15);
    put(&b, "DCX\0", 4); w32be(&b, 0x10000); w32be(&b, 0x18); w32be(&b, 0x24); w32be(&b, 0x44); w32be(&b, 0x4C);
    put(&b, "DCS\0", 4); w32be(&b, (uint32_t)n); w32be(&b, (uint32_t)zn);
    put(&b, "DCP\0DFLT", 8); w32be(&b, 0x20); w32be(&b, 0x09000000); w32be(&b, 0); w32be(&b, 0); w32be(&b, 0); w32be(&b, 0x00010100);
    put(&b, "DCA\0", 4); w32be(&b, 8);
    ptest_buf_write(&b, z, zn);
    for (size_t i = 0; i < trail; ++i) { unsigned char c = (unsigned char)(0xA5 ^ i); ptest_buf_write(&b, &c, 1); }
    free(z);
    return b;
}

/* a DCX EDGE file: 64 KiB chunks, raw deflate at level 9, chunk `stored` kept stored */
static ptest_buf make_edge(const unsigned char *d, size_t n, int stored)
{
    ptest_buf b = { 0 }, data = { 0 };
    uint32_t chunk = 0x10000, cnt = (uint32_t)((n + chunk - 1) / chunk);
    uint32_t *off = calloc(cnt + 1, 4), *sz = calloc(cnt + 1, 4), *cf = calloc(cnt + 1, 4);
    unsigned char *z = malloc(chunk * 2);
    for (uint32_t k = 0; k < cnt; ++k) {
        size_t dn = k + 1 < cnt ? chunk : n - (size_t)k * chunk;
        while (data.n % 16) { unsigned char c = 0; ptest_buf_write(&data, &c, 1); }
        off[k] = (uint32_t)data.n;
        if ((int)k == stored) { ptest_buf_write(&data, d + (size_t)k * chunk, dn); sz[k] = (uint32_t)dn; cf[k] = 0; }
        else { size_t zn = deflate_with(d + (size_t)k * chunk, dn, z, chunk * 2, 9, -15); ptest_buf_write(&data, z, zn); sz[k] = (uint32_t)zn; cf[k] = 1; }
    }
    uint32_t dca = 8 + 0x24 + 16 * cnt;
    put(&b, "DCX\0", 4); w32be(&b, 0x10000); w32be(&b, 0x18); w32be(&b, 0x24); w32be(&b, 0x24); w32be(&b, 0x44 + dca);
    put(&b, "DCS\0", 4); w32be(&b, (uint32_t)n); w32be(&b, (uint32_t)data.n);
    put(&b, "DCP\0EDGE", 8); w32be(&b, 0x20); w32be(&b, 0x09000000); w32be(&b, 0x00010000); w32be(&b, 0); w32be(&b, 0); w32be(&b, 0x00100100);
    put(&b, "DCA\0", 4); w32be(&b, dca);
    put(&b, "EgdT", 4); w32be(&b, 0x00010100); w32be(&b, 0x24); w32be(&b, 0x10); w32be(&b, chunk); w32be(&b, (uint32_t)(n - (size_t)(cnt - 1) * chunk));
    w32be(&b, 0x24 + 16 * cnt); w32be(&b, cnt); w32be(&b, 0x100000);
    for (uint32_t k = 0; k < cnt; ++k) { w32be(&b, 0); w32be(&b, off[k]); w32be(&b, sz[k]); w32be(&b, cf[k]); }
    ptest_buf_write(&b, data.p, data.n);
    while (b.n % 16) { unsigned char c = 0; ptest_buf_write(&b, &c, 1); }
    free(off); free(sz); free(cf); free(z); free(data.p);
    return b;
}

/* the older DCP form */
static ptest_buf make_dcp(const unsigned char *d, size_t n, size_t trail)
{
    ptest_buf b = { 0 };
    size_t cap = compressBound((uLong)n) + 64;
    unsigned char *z = malloc(cap);
    size_t zn = deflate_with(d, n, z, cap, 9, 15);
    put(&b, "DCP\0DFLT", 8); w32be(&b, 0x20); w32be(&b, 0x09000000); w32be(&b, 0); w32be(&b, 0); w32be(&b, 0); w32be(&b, 0x00010100);
    put(&b, "DCS\0", 4); w32be(&b, (uint32_t)n); w32be(&b, (uint32_t)zn);
    ptest_buf_write(&b, z, zn);
    for (size_t i = 0; i < trail; ++i) { unsigned char c = 0; ptest_buf_write(&b, &c, 1); }
    free(z);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "the moon presence hunts the hunter of hunters under a paleblood sky ";
    uint64_t s = 0x1234567ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        d[i] = (i % 97 < 80) ? (unsigned char)words[(i / 3 + seed) % (sizeof words - 1)] : (unsigned char)s;
    }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DCX", 1);
    PMAGIC = "VGDCX1\0";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    ptest_buf c, r;
    char err[256];
    listing l;

    /* DFLT at level 9: one family unit, the Adler-32 implied, nothing of the stream in the record */
    {
        size_t n = 300000;
        unsigned char *d = sample(n, 1);
        ptest_buf a = make_dflt(d, n, 9, 0);
        ptest_mem m;
        vg_reader ar = ptest_reader(&m, a.p, a.n);
        CHECK(P->recognise(&ar));
        CHECK(do_list(a.p, a.n, NULL, &l, err) == VG_OK && l.n == 1 && l.order_ok);
        CHECK(round_trip("dflt9", a.p, a.n, NULL, &c, &r, 200));
        CHECK(member_is(&l, &c, "data", d, n));
        vgs_stats st = rec_stats(&r);
        CHECK(st.pieces == 1 && st.zfamily == 1 && st.raw == 0 && st.adler_implied == 1);
        CHECK(r.n < 400);
        damaged_records(a.p, a.n, &c, &r, NULL);
        fuzz(a.p, a.n, NULL, 60);
        free_listing(&l); free(c.p); free(r.p); free(a.p);
        /* bytes after the stream are kept */
        a = make_dflt(d, n, 6, 13);
        CHECK(round_trip("dflt6+trail", a.p, a.n, NULL, &c, &r, 50));
        st = rec_stats(&r);
        CHECK(st.zfamily == 1 && st.adler_implied == 1);
        free(c.p); free(r.p); free(a.p);
        /* a wrong Adler-32: kept as it is */
        a = make_dflt(d, 5000, 9, 0);
        a.p[a.n - 1] ^= 1;
        CHECK(round_trip("dflt-badadler", a.p, a.n, NULL, &c, &r, 20));
        st = rec_stats(&r);
        CHECK(st.zfamily == 1 && st.adler_implied == 0);
        free(c.p); free(r.p); free(a.p);
        /* level 0 (stored blocks): not the family's: 7-Zip's emulation makes stored blocks again (a few bytes) */
        a = make_dflt(d, 70000, 0, 0);
        CHECK(round_trip("dflt0", a.p, a.n, NULL, &c, &r, 50));
        st = rec_stats(&r);
        CHECK(st.z7 == 1 && st.zmodel == 0 && st.ztokens == 0 && st.zfamily == 0);
        CHECK(r.n < 400);
        free(c.p); free(r.p); free(a.p);
        /* a damaged stream: RAW, the container still made again, the member zeros */
        a = make_dflt(d, n, 9, 0);
        for (size_t i = 0x4C + 40; i < 0x4C + 60; ++i) a.p[i] ^= 0x5A;
        CHECK(round_trip("dflt-damaged", a.p, a.n, NULL, &c, &r, 50));
        st = rec_stats(&r);
        CHECK(st.raw == 1 && st.zfamily == 0);
        CHECK(c.n == n);
        int zeros = 1;
        for (size_t i = 0; i < c.n; ++i) zeros &= c.p[i] == 0;
        CHECK(zeros);
        free(c.p); free(r.p); free(a.p);
        /* EDGE: chunks of raw deflate and one stored */
        size_t en = 0x10000 * 3 + 777;
        unsigned char *ed = sample(en, 2);
        a = make_edge(ed, en, 1);
        CHECK(do_list(a.p, a.n, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("edge", a.p, a.n, NULL, &c, &r, 200));
        CHECK(member_is(&l, &c, "data", ed, en));
        st = rec_stats(&r);
        CHECK(st.pieces == 4 && st.stored == 1 && st.deflate_family == 3);
        fuzz(a.p, a.n, NULL, 60);
        free_listing(&l); free(c.p); free(r.p); free(a.p);
        /* the DCP form, with bytes after its stream */
        a = make_dcp(d, n, 8);
        CHECK(do_list(a.p, a.n, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("dcp", a.p, a.n, NULL, &c, &r, 50));
        CHECK(member_is(&l, &c, "data", d, n));
        CHECK(rec_stats(&r).zfamily == 1);
        free_listing(&l); free(c.p); free(r.p); free(a.p);
        /* hostile: a compressed size past the end, a KRAK method, an EgdT chunk past the end, too short */
        a = make_dflt(d, 1000, 9, 0);
        a.p[0x20] = 0x7F;
        CHECK(do_decode(a.p, a.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        a.p[0x20] = 0;
        memcpy(a.p + 0x28, "KRAK", 4);
        CHECK(do_decode(a.p, a.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "KRAK"));
        { ptest_mem m2; vg_reader rr = ptest_reader(&m2, a.p, a.n); CHECK(!P->recognise(&rr)); }
        free(c.p); free(r.p);
        CHECK(do_decode(a.p, 20, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p); free(a.p);
        a = make_edge(ed, en, -1);
        a.p[0x44 + 8 + 0x24 + 16 + 8] = 0x7F;      /* chunk 1's size */
        CHECK(do_decode(a.p, a.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p); free(a.p);
        free(d);
        free(ed);
    }
    real_files(argc, argv);
    return PTEST_DONE();
}
