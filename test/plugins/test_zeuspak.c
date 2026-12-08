/* test_zeuspak.c - the ZEUSPAK plugin (src/plugins/c3pak.c): Zeus: Master of Olympus's adventures (the .pak files of Adventures).
 *
 * Synthetic adventures built here as the game's are: 0x22A7, then chunks (DCL streams PKWARE's implode makes, binary and
 * ASCII, dictionaries of 1, 2 and 4 KiB, behind their length words) and raw runs between them; one member "adventure"
 * holding the chunks' bytes in order (exploded or raw); the file made again bit for bit; a stream implode does not make
 * again stays in a raw run and is still made again; a C3PAK record is not ZEUSPAK's; not recognised: another number;
 * random damage and damaged records never crash.
 *
 *   vgfs_ptest_zeuspak               the synthetic tests
 *   vgfs_ptest_zeuspak FILE...       real adventures: listed, decoded and made again bit for bit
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

static ptest_buf make_adv(int bad_stream, ptest_buf *mem)
{
    ptest_buf b = { 0 };
    unsigned char *g = sample(51984, 1, 0), *s = sample(1200, 9, 0), *r = sample(337, 20, 1);
    memset(mem, 0, sizeof *mem);
    w32(&b, 0x22A7); raw(&b, mem, r, 24);
    chunk(&b, mem, g, 51984, 0, 6, 0);
    chunk(&b, mem, s, 1200, 1, 5, 0);
    raw(&b, mem, g, 4000);
    chunk(&b, mem, s + 100, 900, 0, 4, 0);
    raw(&b, mem, r, 337);
    chunk(&b, mem, g + 1000, 5000, 0, 6, bad_stream ? 40 : 0);
    raw(&b, mem, r, 12);
    free(g); free(s); free(r);
    return b;
}

int main(int argc, char **argv)
{
    (void)p32;
    P = vg_plugin_find("ZEUSPAK", 1);
    PMAGIC = "VGZSPK1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1) { real_files(argc, argv); return PTEST_DONE(); }
    W = dcl_new();
    ptest_buf mem, cont, rec;
    listing l;
    char err[256];
    ptest_buf x = make_adv(0, &mem);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.n == 1);
    CHECK(round_trip("zeuspak", x.p, x.n, NULL, &cont, &rec, 200));
    CHECK(member_is(&l, &cont, "adventure", mem.p, mem.n));
    CHECK(rec.n < 1000);
    fprintf(stderr, "zeuspak: %zu bytes, content %zu, record %zu\n", x.n, cont.n, rec.n);
    /* C3PAK's code, its own record: the other plugin's magic refused */
    {
        const vg_plugin *C = vg_plugin_find("C3PAK", 1);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, cont.p, cont.n), rr2 = ptest_reader(&rm, rec.p, rec.n);
        CHECK(C && C->encoded_size(&cr, &rr2, err, sizeof err) == UINT64_MAX);
    }
    damaged_records(x.p, x.n, &cont, &rec, NULL);
    fuzz(x.p, x.n, NULL, 60);
    free_listing(&l); free(cont.p); free(rec.p); free(mem.p);
    {
        ptest_buf y = make_adv(1, &mem);
        CHECK(do_list(y.p, y.n, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("zeuspak-stream", y.p, y.n, NULL, &cont, &rec, 100));
        CHECK(member_is(&l, &cont, "adventure", mem.p, mem.n));
        free_listing(&l); free(cont.p); free(rec.p); free(y.p); free(mem.p);
    }
    x.p[0] = 0xA8;
    CHECK(!P->recognise(&rr));
    free(x.p);
    dcl_free(W);
    return PTEST_DONE();
}
