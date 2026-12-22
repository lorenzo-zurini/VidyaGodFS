/* test_yay0.c - the YAY0 plugin: files made here by a greedy Yay0 encoder (short and long matches, overlapping copies),
 * one of literals only, one whose mask stream stops inside its last word (the link table starting there, as Dolphin's
 * GameCube fonts have it), one with bytes after its byte table, an empty one: the member is the decoded bytes, the
 * record holds no literal, everything round-trips bit for bit; files whose streams do not decode are refused, damaged
 * files and records never crash.
 *
 * Extra arguments are real Yay0 files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

extern const vg_plugin vg_plugin_yay0;
static const vg_plugin *P = &vg_plugin_yay0;

static void be32p(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

/* greedy: the longest match (3..273) in the last 4096 bytes, else a literal. cut: the mask stream's last word written
 * only as far as `cut` bytes of it (1-4). tail: bytes after the byte table. */
static ptest_buf yay0_make(const unsigned char *d, size_t n, int literals_only, int cut, size_t tail)
{
    ptest_buf masks = { 0 }, links = { 0 }, bytes = { 0 };
    uint32_t mask = 0;
    int bits = 0;
    size_t i = 0;
    while (i < n) {
        size_t best = 0, dist = 0;
        if (!literals_only) {
            size_t lo = i > 4096 ? i - 4096 : 0;
            for (size_t j = lo; j < i; ++j) {
                size_t L = 0;
                while (L < 273 && i + L < n && d[j + L] == d[i + L]) ++L;
                if (L > best) { best = L; dist = i - j; }
            }
        }
        mask <<= 1;
        if (best >= 3) {
            const unsigned dd = (unsigned)(dist - 1);
            if (best >= 18) { b_u8(&links, dd >> 8); b_u8(&links, dd & 255); b_u8(&bytes, (unsigned)(best - 18)); }
            else { b_u8(&links, (unsigned)((best - 2) << 4) | (dd >> 8)); b_u8(&links, dd & 255); }
            i += best;
        } else {
            mask |= 1;
            b_u8(&bytes, d[i++]);
        }
        if (++bits == 32) { unsigned char w[4]; be32p(w, mask); b_put(&masks, w, 4); mask = 0; bits = 0; }
    }
    if (bits) { unsigned char w[4]; be32p(w, mask << (32 - bits)); b_put(&masks, w, 4); }
    /* the last word cut short: its last bytes are the link table's first (the decoder reads them as mask bits it never
     * uses, so they may be anything: only possible when the unused bits are where the cut is) */
    size_t mn = masks.n;
    if (cut && cut < 4 && mn >= 4 && bits && bits <= 8 * cut) mn = masks.n - 4 + (size_t)cut;
    ptest_buf f = { 0 };
    unsigned char h[16] = { 'Y', 'a', 'y', '0' };
    be32p(h + 4, (uint32_t)n);
    be32p(h + 8, (uint32_t)(16 + mn));
    be32p(h + 12, (uint32_t)(16 + mn + links.n));
    b_put(&f, h, 16);
    b_put(&f, masks.p, mn);
    b_put(&f, links.p, links.n);
    b_put(&f, bytes.p, bytes.n);
    for (size_t k = 0; k < tail; ++k) b_u8(&f, (unsigned)(k * 7 + 1));
    /* (a cut word with no links after it would read past the file: pad as an encoder would) */
    if (mn < masks.n && links.n + bytes.n + tail < 4) b_zeros(&f, 4);
    free(masks.p); free(links.p); free(bytes.p);
    return f;
}

static void one(const char *label, const unsigned char *d, size_t n, int literals_only, int cut, size_t tail)
{
    ptest_buf f = yay0_make(d, n, literals_only, cut, tail), c, r;
    CHECK(ps_recognise(P, f.p, f.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, f.p, f.n, &l, err) == VG_OK);
    CHECK(l.n == 1 && l.order_ok);
    if (ps_round_trip(P, label, f.p, f.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "data", c.p, d, n));
        CHECK(r.n <= f.n + 24);
        fprintf(stderr, "  %s: %zu bytes, decoded %zu, record %zu\n", label, f.n, n, r.n);
        ps_hostile_record(P, &c, &r, f.n, r.n, 150);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, f.p, f.n, f.n, 200);
    free(f.p);
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 50)) {
        fprintf(stderr, "  %s: %zu bytes, decoded %zu, record %zu\n", path, n, c.n, r.n);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    unsigned char *t = ps_bytes(20000, 0), *rnd = ps_bytes(3000, 1), *z = ps_bytes(9000, 2);
    one("text", t, 20000, 0, 0, 0);
    one("text, last mask word cut to 2 bytes", t, 777, 0, 2, 0);
    one("text, last mask word cut to 1 byte", t, 1001, 0, 1, 0);
    one("text, 13 bytes after the byte table", t, 5000, 0, 0, 13);
    one("random", rnd, 3000, 0, 0, 0);
    one("literals only", t, 600, 1, 0, 0);
    one("zeros (long overlapping matches)", z, 9000, 0, 0, 0);
    one("empty", t, 0, 0, 0, 0);

    /* every literal byte is out of the record: a literal-only file's record is its head and mask words */
    {
        ptest_buf f = yay0_make(t, 640, 1, 0, 0), c, r;
        char err[256] = "";
        CHECK(ps_decode(P, f.p, f.n, &c, &r, err) == VG_OK);
        CHECK(r.n == 16 + 640 / 8 + 24);
        free(c.p); free(r.p); free(f.p);
    }
    /* refused: a match before the start, tables out of order, a byte table that runs out, not Yay0 */
    {
        ptest_buf f = yay0_make(t, 4000, 0, 0, 0), c, r;
        char err[256] = "";
        unsigned char *x = malloc(f.n);
        memcpy(x, f.p, f.n);
        x[16] = 0x00;   /* the first op a match (nothing before it) */
        CHECK(ps_decode(P, x, f.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        memcpy(x, f.p, f.n);
        be32p(x + 8, 0x100000); /* link past bytes */
        CHECK(ps_recognise(P, x, f.n) == 0);
        memcpy(x, f.p, f.n);
        CHECK(ps_decode(P, x, f.n - 40, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        memcpy(x, f.p, f.n);
        x[3] = 'z';
        CHECK(ps_recognise(P, x, f.n) == 0);
        CHECK(ps_recognise(P, f.p, 15) == 0);
        /* another record: refused */
        CHECK(ps_decode(P, f.p, f.n, &c, &r, err) == VG_OK);
        r.p[r.n - 17] ^= 1;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        r.p[r.n - 17] ^= 1;
        CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == f.n);
        /* a content that is not the record's: refused (its size) */
        cr.size -= 1;
        CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        free(c.p); free(r.p); free(x); free(f.p);
    }
    for (int i = 1; i < argc; ++i) real(argv[i]);
    free(t); free(rnd); free(z);
    return PTEST_DONE();
}
