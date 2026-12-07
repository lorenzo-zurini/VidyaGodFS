/* test_c3pak.c - the C3PAK plugin (src/plugins/c3pak.c): Caesar III's mission pack.
 *
 * Synthetic packs built here as mission1.pak is: a 50-slot table, missions of two words then chunks (DCL streams PKWARE's
 * implode makes, binary and ASCII, dictionaries of 1, 2 and 4 KiB, behind their length words) and raw runs between
 * them. Every mission a member "mission_NN" holding its chunks' bytes in order (exploded or raw); the pack made again
 * bit for bit; a stream implode does not make again (bytes after its end) stays in a raw run and is still made again;
 * not recognised: a table whose first offset is not its length, offsets out of order, a mission without its DCL header;
 * random damage and damaged records never crash.
 *
 *   vgfs_ptest_c3pak               the synthetic tests
 *   vgfs_ptest_c3pak FILE…         real packs: listed, decoded and made again bit for bit
 */
#include "pconsole.h"
#include "dcl.h"

static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; i++) { unsigned char c = (unsigned char)(v >> (8 * i)); ptest_buf_write(b, &c, 1); } }
static void p32(ptest_buf *b, size_t at, uint32_t v) { for (int i = 0; i < 4; i++) b->p[at + i] = (unsigned char)(v >> (8 * i)); }

static unsigned char *sample(size_t n, int seed, int random)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "caesar plebs patrician forum senate granary prefecture aqueduct reservoir ";
    uint64_t s = 0x3333ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = random ? (unsigned char)s : (i % 50 < 30 ? 0 : (unsigned char)words[(i + seed) % (sizeof words - 1)]); }
    return d;
}

static dcl *W;
/* a chunk: its length word and its imploded stream (extra: bytes after the stream, which implode does not make) */
static void chunk(ptest_buf *b, ptest_buf *mem, const unsigned char *d, size_t n, unsigned mode, unsigned dbits, size_t extra)
{
    size_t len;
    dcl_implode(W, d, n, mode, dbits, NULL, 0, &len);
    unsigned char *z = malloc(len + extra);
    dcl_implode(W, d, n, mode, dbits, z, len, &len);
    for (size_t i = 0; i < extra; i++) z[len + i] = (unsigned char)(0x5a ^ i);
    w32(b, (uint32_t)(len + extra));
    ptest_buf_write(b, z, len + extra);
    if (extra) { w32(mem, (uint32_t)(len + extra)); ptest_buf_write(mem, z, len + extra); }   /* (a raw run: its bytes are the member's) */
    else ptest_buf_write(mem, d, n);
    free(z);
}
static void raw(ptest_buf *b, ptest_buf *mem, const unsigned char *d, size_t n) { ptest_buf_write(b, d, n); ptest_buf_write(mem, d, n); }

/* mission k's bytes into b, its member's into mem */
static void mission(ptest_buf *b, ptest_buf *mem, int k, int bad_stream)
{
    unsigned char *g = sample(26244, k, 0), *s = sample(1200, k + 9, 0), *r = sample(300 + 37 * (size_t)k, k + 20, 1);
    w32(b, (uint32_t)(k % 3 ? 0 : 14)); w32(b, 0x66);
    chunk(b, mem, g, 26244, 0, 6, 0);
    chunk(b, mem, s, 1200, 1, 5, 0);
    raw(b, mem, g, 26244);                       /* a map grid saved as it is */
    chunk(b, mem, s + 100, 900, 0, 4, 0);
    raw(b, mem, r, 300 + 37 * (size_t)k);        /* fields */
    {   /* inside a raw run, bytes that read as a tiny chunk (a length and a stream implode makes): too short to be one */
        size_t tl;
        unsigned char tz[64];
        dcl_implode(W, (const unsigned char *)"AB", 2, 0, 4, tz, sizeof tz, &tl);
        ptest_buf t = { 0 };
        w32(&t, (uint32_t)tl); ptest_buf_write(&t, tz, tl);
        raw(b, mem, t.p, t.n);
        free(t.p);
    }
    chunk(b, mem, g + 1000, 5000, 0, 6, bad_stream ? 40 : 0);
    raw(b, mem, r, 12);
    free(g); free(s); free(r);
}

static ptest_buf make_pak(int nm, int bad_stream, ptest_buf *mems)
{
    ptest_buf b = { 0 };
    for (int i = 0; i < 50; i++) w32(&b, 0);
    for (int k = 0; k < nm; k++) {
        p32(&b, 4 * (size_t)k, (uint32_t)b.n);
        memset(&mems[k], 0, sizeof mems[k]);
        mission(&b, &mems[k], k, bad_stream && k == 1);
    }
    return b;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("C3PAK", 1);
    PMAGIC = "VGC3PK1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1) { real_files(argc, argv); return PTEST_DONE(); }
    W = dcl_new();
    ptest_buf mems[4], cont, rec;
    listing l;
    char err[256];
    ptest_buf x = make_pak(4, 0, mems);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 4);
    CHECK(round_trip("c3pak", x.p, x.n, NULL, &cont, &rec, 200));
    CHECK(!find_member(&l, "mission_04") && !find_member(&l, "mission_05"));
    for (int k = 0; k < 4; k++) {
        char name[32];
        snprintf(name, sizeof name, "mission_%02d", k);
        CHECK(member_is(&l, &cont, name, mems[k].p, mems[k].n));
    }
    CHECK(rec.n < 2000);
    fprintf(stderr, "c3pak: %zu bytes, content %zu, record %zu\n", x.n, cont.n, rec.n);
    damaged_records(x.p, x.n, &cont, &rec, NULL);
    fuzz(x.p, x.n, NULL, 60);
    free_listing(&l); free(cont.p); free(rec.p);
    for (int k = 0; k < 4; k++) free(mems[k].p);
    /* a stream implode does not make again (40 bytes after its end): part of a raw run, the pack still made again */
    {
        ptest_buf y = make_pak(3, 1, mems);
        CHECK(do_list(y.p, y.n, NULL, &l, err) == VG_OK && l.n == 3);
        CHECK(round_trip("c3pak-stream", y.p, y.n, NULL, &cont, &rec, 100));
        CHECK(member_is(&l, &cont, "mission_01", mems[1].p, mems[1].n));
        CHECK(member_is(&l, &cont, "mission_02", mems[2].p, mems[2].n));
        free_listing(&l); free(cont.p); free(rec.p); free(y.p);
        for (int k = 0; k < 3; k++) free(mems[k].p);
    }
    /* not recognised: a first offset other than the table's length, offsets out of order, a mission without its header */
    {
        ptest_buf y = { 0 };
        ptest_buf_write(&y, x.p, x.n);
        rr = ptest_reader(&m, y.p, y.n);
        p32(&y, 0, 204);
        CHECK(!P->recognise(&rr));
        memcpy(y.p, x.p, x.n);
        uint32_t o1 = (uint32_t)(y.p[4] | y.p[5] << 8 | y.p[6] << 16), o2 = (uint32_t)(y.p[8] | y.p[9] << 8 | y.p[10] << 16);
        p32(&y, 4, o2); p32(&y, 8, o1);
        CHECK(!P->recognise(&rr));
        memcpy(y.p, x.p, x.n);
        y.p[o1 + 13] = 7;   /* (mission 1's first stream's dictionary size) */
        CHECK(!P->recognise(&rr));
        memcpy(y.p, x.p, x.n);
        const uint32_t o3 = (uint32_t)(y.p[12] | y.p[13] << 8 | y.p[14] << 16);
        p32(&y, 12, 0); p32(&y, 4 * 5, o3);  /* a used slot after an empty one */
        CHECK(!P->recognise(&rr));
        free(y.p);
    }
    free(x.p);
    dcl_free(W);
    return PTEST_DONE();
}
