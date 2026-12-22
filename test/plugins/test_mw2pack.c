/* test_mw2pack.c - the MW2PACK plugin (src/plugins/mw2pack.c): sets packed here (a greedy encoder of the format, matches
 * into the ring's zeros and 4096 back, every length), their members, the stream made again from the record's ops,
 * hostile files and records (ppc.h), and what is not this format. Then real files given on the command line. */
#include "ppc.h"

/* a stream of d[0, n): greedy longest match in the ring (decoder's view: zeros not yet written), 3 to 18 bytes; lits:
 * every item a literal */
static void pack(ptest_buf *o, const unsigned char *d, size_t n, int lits)
{
    unsigned char ring[4096] = { 0 };
    unsigned r = 0xFEE;
    size_t pos = 0, fp = 0;
    unsigned bit = 8;
    while (pos < n) {
        if (bit == 8) { fp = o->n; w8(o, 0); bit = 0; }
        unsigned best = 0, bp = 0;
        if (!lits) {
            for (unsigned p = 0; p < 4096; p += 1) {
                unsigned l = 0;
                unsigned char tmp[18];
                while (l < 18 && pos + l < n) {
                    const unsigned q = (p + l) & 4095;
                    /* (a place this match writes before reading it holds the byte written) */
                    unsigned char c = ring[q];
                    for (unsigned j = 0; j < l; ++j) if (((r + j) & 4095) == q) c = tmp[j];
                    if (c != d[pos + l]) break;
                    tmp[l] = c;
                    ++l;
                }
                if (l > best) { best = l; bp = p; if (l == 18) break; }
            }
        }
        if (best >= 3) {
            w8(o, bp & 0xFF); w8(o, ((best - 3) << 4) | (bp >> 8));
            for (unsigned j = 0; j < best; ++j) { ring[r] = d[pos + j]; r = (r + 1) & 4095; }
            pos += best;
        } else {
            o->p[fp] |= (unsigned char)(1u << bit);
            w8(o, d[pos]); ring[r] = d[pos]; r = (r + 1) & 4095; ++pos;
        }
        ++bit;
    }
}

static unsigned char D[60000];

static ptest_buf make_set(const size_t *sizes, int n, int lits_entry)
{
    ptest_buf a = { 0 }, body = { 0 };
    uint32_t offs[8];
    const uint32_t te = 4 + 4 * (uint32_t)n;
    size_t from = 0;
    for (int i = 0; i < n; ++i) {
        offs[i] = te + (uint32_t)body.n;
        w32(&body, (uint32_t)sizes[i]);
        pack(&body, D + from, sizes[i], i == lits_entry);
        from += 1000;
    }
    w32(&a, (uint32_t)n);
    for (int i = 0; i < n; ++i) w32(&a, offs[i]);
    wbytes(&a, body.p, body.n);
    free(body.p);
    return a;
}

int main(int argc, char **argv)
{
    /* a PCX-like start (0A first), zero runs, repeats and noise */
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(i % 700 < 300 ? 0 : (i % 7 == 0 ? rnd() % 256 : (i / 3) % 11));
    D[0] = 0x0A; D[1000] = 0x0A;
    P = vg_plugin_find("MW2PACK", 1);
    CHECK(P && !P->nsides && P->decode);
    const size_t sizes[3] = { 9000, 5000, 3000 };
    ptest_buf a = make_set(sizes, 3, 2);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 3 && l.order_ok);
    ptest_buf c, rec;
    CHECK(round_trip("mw2", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "3 entries")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "00.pcx", D, 9000);
    check_member(&l, &c, "01.pcx", D + 1000, 5000);
    check_member(&l, &c, "02.bin", D + 2000, 3000);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("mw2", a.p, a.n, 90);
    fuzz_record("mw2", a.p, a.n, 200);
    /* not this format: a stated size one more (the stream does not make it), the first offset not the table's end, an
     * offset going down, a byte after the last stream */
    ptest_buf b = { 0 };
    wbytes(&b, a.p, a.n);
    const uint32_t o1 = g32(b.p + 8);
    p32(b.p + o1, (uint32_t)sizes[1] + 1);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(!P->recognise(&rd));
    p32(b.p + o1, (uint32_t)sizes[1]);
    p32(b.p + 4, 20);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(!P->recognise(&rd));
    p32(b.p + 4, 16);
    p32(b.p + 12, o1 - 1);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(!P->recognise(&rd));
    p32(b.p + 12, g32(a.p + 12));
    w8(&b, 0);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(!P->recognise(&rd));
    b.n--;
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(P->recognise(&rd));
    free(b.p);
    /* four bytes between the table and the first entry (every offset moved on by 4): not this format */
    ptest_buf g = { 0 };
    wbytes(&g, a.p, 16);
    for (int i = 0; i < 3; ++i) p32(g.p + 4 + 4 * i, g32(a.p + 4 + 4 * i) + 4);
    w32(&g, 0);
    wbytes(&g, a.p + 16, a.n - 16);
    rd = ptest_reader(&m, g.p, g.n);
    CHECK(!P->recognise(&rd));
    free(g.p);
    free(a.p);
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    return PTEST_DONE();
}
