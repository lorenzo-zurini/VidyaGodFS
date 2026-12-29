/* test_yay0.c - the YAY0 plugin: files made here by a greedy Yay0 encoder (short and long matches, overlapping copies),
 * one of literals only, one whose mask stream stops inside its last word (the link table starting there, as Dolphin's
 * GameCube fonts have it), one with bytes after its byte table, an empty one: the member is the decoded bytes, the
 * record holds no literal, everything round-trips bit for bit; files whose streams do not decode are refused, damaged
 * files and records never crash.
 *
 * Extra arguments are real Yay0 files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

extern const vg_plugin vg_plugin_yay0, vg_plugin_yay02, vg_plugin_yay03;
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

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

/* (version 2) Nintendo's encoder as the GameCube fonts show it, written here plainly (no hash chains: every position
 * of the window, nearest first): the longest match of 3 to 273 within 4096 bytes back, never reaching the last byte; the
 * mask bits as ceil(ops / 8) bytes */
static ptest_buf nintendo(const unsigned char *d, size_t n)
{
    ptest_buf m = { 0 }, l = { 0 }, b = { 0 };
    size_t ops = 0, pos = 0;
    unsigned char cur = 0;
    while (pos < n) {
        size_t best = 0, dist = 0;
        const size_t lim = n - pos > 1 ? (n - pos - 1 < 273 ? n - pos - 1 : 273) : 0;
        for (size_t back = 1; back <= 4096 && back <= pos && lim >= 3; ++back) {
            size_t L = 0;
            while (L < lim && d[pos - back + L] == d[pos + L]) ++L;
            if (L > best) { best = L; dist = back; if (L == lim) break; }
        }
        if (best >= 3) {
            const unsigned dd = (unsigned)(dist - 1);
            if (best >= 18) { b_u8(&l, dd >> 8); b_u8(&l, dd & 255); b_u8(&b, (unsigned)(best - 18)); }
            else { b_u8(&l, (unsigned)((best - 2) << 4) | (dd >> 8)); b_u8(&l, dd & 255); }
            pos += best;
        } else { cur |= (unsigned char)(0x80u >> (ops % 8)); b_u8(&b, d[pos++]); }
        if (++ops % 8 == 0) { b_u8(&m, cur); cur = 0; }
    }
    if (ops % 8) b_u8(&m, cur);
    ptest_buf f = { 0 };
    unsigned char h[16] = { 'Y', 'a', 'y', '0' };
    be32p(h + 4, (uint32_t)n); be32p(h + 8, (uint32_t)(16 + m.n)); be32p(h + 12, (uint32_t)(16 + m.n + l.n));
    b_put(&f, h, 16); b_put(&f, m.p, m.n); b_put(&f, l.p, l.n); b_put(&f, b.p, b.n);
    free(m.p); free(l.p); free(b.p);
    return f;
}

static void version2(const unsigned char *t, const unsigned char *z)
{
    const vg_plugin *P2 = &vg_plugin_yay02;
    /* a small alphabet (equally long matches at several distances: the nearest wins), and a run repeated exactly 4096
     * bytes back (the window's far edge) */
    unsigned char *abc = malloc(8000), *far = malloc(9000);
    for (size_t i = 0; i < 8000; ++i) abc[i] = (unsigned char)('a' + ps_rnd() % 3);
    for (size_t i = 0; i < 9000; ++i) far[i] = i >= 4096 ? far[i - 4096] : (unsigned char)ps_rnd();
    struct { const char *label; const unsigned char *d; size_t n; } K[] = {
        { "Nintendo's: three letters", abc, 8000 }, { "Nintendo's: a repeat 4096 back", far, 9000 },
        { "Nintendo's: text", t, 20000 }, { "Nintendo's: zeros (matches to the last byte but one)", z, 9000 },
        { "Nintendo's: five bytes", t, 5 }, { "Nintendo's: 17 bytes", t, 17 },
    };
    for (size_t k = 0; k < sizeof K / sizeof *K; ++k) {
        ptest_buf f = nintendo(K[k].d, K[k].n), c, r;
        if (ps_round_trip(P2, K[k].label, f.p, f.n, &c, &r, 40)) {
            CHECK(r.n == 16 + 24 && c.n == K[k].n && memcmp(c.p, K[k].d, K[k].n) == 0);
            fprintf(stderr, "  version 2, %s: %zu bytes, record %zu\n", K[k].label, f.n, r.n);
            ps_hostile_record(P2, &c, &r, f.n, r.n, 100);
            /* a made record with a byte more: refused */
            unsigned char *x = malloc(r.n + 1);
            memcpy(x, r.p, 16); x[16] = 0; memcpy(x + 17, r.p + 16, r.n - 16);
            char err[256];
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), xr = ptest_reader(&rm, x, r.n + 1);
            CHECK(P2->encoder_open(&cr, &xr, err, sizeof err) == NULL);
            free(x);
            free(c.p); free(r.p);
        }
        free(f.p);
    }
    free(abc); free(far);
    /* the greedy encoder's (the farthest of equal matches, to the last byte): kept as version 1 keeps it */
    ptest_buf g = yay0_make(t, 5000, 0, 0, 0), c, r;
    if (ps_round_trip(P2, "version 2, another encoder's", g.p, g.n, &c, &r, 40)) {
        CHECK(r.n > 16 + 24 && r.p[r.n - 8] == 0);
        /* that record called kind 1: refused (the file is not Nintendo's) */
        r.p[r.n - 8] = 1;
        char err[256];
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        free(c.p); free(r.p);
    }
    free(g.p);
    ptest_buf nf = nintendo(t, 20000);
    ps_later_version(P, P2, "versions 1 and 2", nf.p, nf.n, 4.0);
    free(nf.p);
    /* a Nintendo file with one mask byte's unused bits set: not Nintendo's, kept */
    ptest_buf f = nintendo(t, 1001);
    const size_t last_mask = be32(f.p + 8) - 1;
    f.p[last_mask] |= 1;
    if (ps_round_trip(P2, "version 2, unused mask bits set", f.p, f.n, &c, &r, 20)) { CHECK(r.p[r.n - 8] == 0); free(c.p); free(r.p); }
    free(f.p);
}

/* (version 3) the GameCube SDK's encoder written plainly (every place of the window, OLDEST first, the first longest;
 * the one-step look; 32-bit mask words), then pad zeros */
static size_t sdk_find_plain(const unsigned char *d, size_t n, size_t pos, size_t *mp)
{
    if (pos >= n) return 0;
    const size_t lim = n - pos < 273 ? n - pos : 273;
    size_t best = 0;
    if (lim < 3) return 0;
    for (size_t c = pos > 4096 ? pos - 4096 : 0; c < pos; ++c) {
        size_t L = 0;
        while (L < lim && d[c + L] == d[pos + L]) ++L;
        if (L > best) { best = L; *mp = c; if (L == lim) break; }
    }
    return best >= 3 ? best : 0;
}

static ptest_buf sdk(const unsigned char *d, size_t n, size_t pad)
{
    ptest_buf m = { 0 }, l = { 0 }, b = { 0 };
    size_t ops = 0, pos = 0;
    uint32_t cur = 0;
    while (pos < n) {
        size_t mp = 0, len = sdk_find_plain(d, n, pos, &mp);
        if (len) {
            size_t mp1 = 0, len1 = sdk_find_plain(d, n, pos + 1, &mp1);
            if (len1 >= len + 2) {
                cur |= 0x80000000u >> (ops % 32); b_u8(&b, d[pos++]);
                if (++ops % 32 == 0) { unsigned char w[4]; be32p(w, cur); b_put(&m, w, 4); cur = 0; }
                len = len1; mp = mp1;
            }
            const unsigned dd = (unsigned)(pos - mp - 1);
            if (len >= 18) { b_u8(&l, dd >> 8); b_u8(&l, dd & 255); b_u8(&b, (unsigned)(len - 18)); }
            else { b_u8(&l, (unsigned)((len - 2) << 4) | (dd >> 8)); b_u8(&l, dd & 255); }
            pos += len;
        } else { cur |= 0x80000000u >> (ops % 32); b_u8(&b, d[pos++]); }
        if (++ops % 32 == 0) { unsigned char w[4]; be32p(w, cur); b_put(&m, w, 4); cur = 0; }
    }
    if (ops % 32) { unsigned char w[4]; be32p(w, cur); b_put(&m, w, 4); }
    ptest_buf f = { 0 };
    unsigned char h[16] = { 'Y', 'a', 'y', '0' };
    be32p(h + 4, (uint32_t)n); be32p(h + 8, (uint32_t)(16 + m.n)); be32p(h + 12, (uint32_t)(16 + m.n + l.n));
    b_put(&f, h, 16); b_put(&f, m.p, m.n); b_put(&f, l.p, l.n); b_put(&f, b.p, b.n);
    b_zeros(&f, pad);
    free(m.p); free(l.p); free(b.p);
    return f;
}

static uint64_t kept_of(const vg_plugin *Q, const ptest_buf *r)
{
    ptest_mem rm;
    vg_reader rr = ptest_reader(&rm, r->p, r->n);
    return Q->record_kept(&rr);
}

static void version3(const unsigned char *t, const unsigned char *z)
{
    const vg_plugin *P3 = &vg_plugin_yay03;
    char err[256];
    /* a known answer, worked by hand: "ABCD" x 4 then "E": four literals, a match of 12 four back (the match one byte on is
     * 11: no literal first), "E" a literal; the mask F4000000 (one whole word), the link A0 03, the bytes ABCDE */
    {
        static const unsigned char want[27] = { 'Y', 'a', 'y', '0', 0, 0, 0, 17, 0, 0, 0, 20, 0, 0, 0, 22,
                                                0xF4, 0, 0, 0, 0xA0, 0x03, 'A', 'B', 'C', 'D', 'E' };
        const unsigned char *d = (const unsigned char *)"ABCDABCDABCDABCDE";
        ptest_buf f = sdk(d, 17, 0), c, r;
        CHECK(f.n == 27 && memcmp(f.p, want, 27) == 0);
        if (ps_round_trip(P3, "version 3, the hand-worked file", want, 27, &c, &r, 20)) {
            CHECK(r.n == 40 && c.n == 17 && memcmp(c.p, d, 17) == 0 && r.p[32] == 2 && kept_of(P3, &r) == 0);
            free(c.p); free(r.p);
        }
        free(f.p);
    }
    /* the earliest of equal matches: "abcQabcRabc": the last "abc" 8 back (the IPL fonts' encoder takes 4 back) */
    {
        const unsigned char *d = (const unsigned char *)"abcQabcRabcSabcT";
        ptest_buf f = sdk(d, 16, 0), c, r;
        CHECK(f.n > 21 && f.p[20 + 2] == 0x10 && f.p[20 + 3] == 0x07);   /* the second link: 3 bytes, 8 back */
        if (ps_round_trip(P3, "version 3, the earliest of equal matches", f.p, f.n, &c, &r, 20)) { CHECK(r.n == 40 && r.p[32] == 2); free(c.p); free(r.p); }
        free(f.p);
    }
    /* the look one byte on: "xyzA" then "yzABCDE...": at "xyz" the 3-byte match loses to the longer one a byte later */
    unsigned char *look = malloc(64);
    memcpy(look, "xyzQRSTUVWyzQRSTUVW_xyzQRSTUVW", 30);
    unsigned char *abc = malloc(8000), *far = malloc(9000);
    for (size_t i = 0; i < 8000; ++i) abc[i] = (unsigned char)('a' + ps_rnd() % 3);
    for (size_t i = 0; i < 9000; ++i) far[i] = i >= 4096 ? far[i - 4096] : (unsigned char)ps_rnd();
    struct { const char *label; const unsigned char *d; size_t n; size_t pad; } K[] = {
        { "SDK: three letters", abc, 8000, 0 }, { "SDK: a repeat 4096 back", far, 9000, 7 }, { "SDK: text", t, 20000, 0 },
        { "SDK: text, padded to 32", t, 20000, 32 }, { "SDK: zeros (matches to the last byte)", z, 9000, 3 },
        { "SDK: the look one byte on", look, 30, 0 }, { "SDK: five bytes", t, 5, 11 }, { "SDK: empty", t, 0, 16 },
    };
    for (size_t k = 0; k < sizeof K / sizeof *K; ++k) {
        ptest_buf f = sdk(K[k].d, K[k].n, K[k].pad), c, r;
        if (ps_round_trip(P3, K[k].label, f.p, f.n, &c, &r, 40)) {
            CHECK(r.n == 40 && c.n == K[k].n && memcmp(c.p, K[k].d, K[k].n) == 0 && kept_of(P3, &r) == 0);
            fprintf(stderr, "  version 3, %s: %zu bytes, record %zu, kind %u\n", K[k].label, f.n, r.n, r.p[32]);
            ps_hostile_record(P3, &c, &r, f.n, r.n, 100);
            free(c.p); free(r.p);
        }
        /* a non-zero byte in the padding: refused */
        if (K[k].pad) {
            f.p[f.n - 1] = 1;
            CHECK(ps_decode(P3, f.p, f.n, &c, &r, err) != VG_OK);
            free(c.p); free(r.p);
        }
        free(f.p);
    }
    /* the look matters: the same file made without it differs (so the case above tests it) */
    {
        ptest_buf f = sdk(look, 30, 0);
        size_t lits = 0;
        uint32_t mw = be32(f.p + 16);
        for (int i = 0; i < 32; ++i) if (mw & (0x80000000u >> i)) ++lits;
        CHECK(lits >= 2);
        free(f.p);
    }
    /* version 2's exact path is carried: the IPL fonts' encoder's files are kind 1 */
    struct { const char *label; const unsigned char *d; size_t n; } N[] = {
        { "IPL: three letters", abc, 8000 }, { "IPL: text", t, 20000 }, { "IPL: zeros", z, 9000 }, { "IPL: 17 bytes", t, 17 },
    };
    for (size_t k = 0; k < sizeof N / sizeof *N; ++k) {
        ptest_buf f = nintendo(N[k].d, N[k].n), c, r;
        if (ps_round_trip(P3, N[k].label, f.p, f.n, &c, &r, 40)) {
            CHECK(r.n == 40 && r.p[32] == 1 && kept_of(P3, &r) == 0);
            /* that record called kind 2: refused (the SDK's encoder makes another file) */
            r.p[32] = 2;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
            CHECK(P3->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
            free(c.p); free(r.p);
        }
        free(f.p);
    }
    /* another encoder's stream (greedy, the farthest of equal matches): REFUSED, where versions 1 and 2 keep it */
    {
        ptest_buf g = yay0_make(t, 5000, 0, 0, 0), c, r;
        CHECK(ps_decode(P3, g.p, g.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        CHECK(ps_decode(&vg_plugin_yay02, g.p, g.n, &c, &r, err) == VG_OK);
        CHECK(kept_of(&vg_plugin_yay02, &r) > 0 && kept_of(P3, &r) == UINT64_MAX);
        free(c.p); free(r.p);
        free(g.p);
    }
    /* an SDK file with one mask bit it never uses set: refused */
    {
        ptest_buf f = sdk(t, 1001, 0), c, r;
        f.p[be32(f.p + 8) - 1] |= 1;
        CHECK(ps_decode(P3, f.p, f.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p); free(f.p);
    }
    /* records: another size, another kind, a content of another size: refused */
    {
        ptest_buf f = sdk(t, 3000, 5), c, r;
        CHECK(ps_decode(P3, f.p, f.n, &c, &r, err) == VG_OK);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P3->encoded_size(&cr, &rr, err, sizeof err) == f.n);
        unsigned char keep[8];
        memcpy(keep, r.p + 24, 8);
        for (int i = 0; i < 8; ++i) r.p[24 + i] = (unsigned char)((uint64_t)(f.n + 3) >> (8 * i));   /* 3 zeros more: made so */
        CHECK(P3->encoded_size(&cr, &rr, err, sizeof err) == f.n + 3);
        for (int i = 0; i < 8; ++i) r.p[24 + i] = (unsigned char)((uint64_t)(f.n - 6) >> (8 * i));   /* shorter than the stream */
        CHECK(P3->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        memcpy(r.p + 24, keep, 8);
        r.p[32] = 3;
        CHECK(P3->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX && kept_of(P3, &r) == UINT64_MAX);
        r.p[32] = 2;
        cr.size -= 1;
        CHECK(P3->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        free(c.p); free(r.p); free(f.p);
    }
    ptest_buf nf = sdk(t, 20000, 0);
    ps_later_version(&vg_plugin_yay02, P3, "versions 2 and 3", nf.p, nf.n, 4.0);
    free(nf.p);
    free(look); free(abc); free(far);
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
    version2(t, z);
    version3(t, z);
    for (int i = 1; i < argc; ++i) {
        real(argv[i]); P = &vg_plugin_yay02; real(argv[i]);
        P = &vg_plugin_yay03; real(argv[i]); P = &vg_plugin_yay0;
    }
    free(t); free(rnd); free(z);
    return PTEST_DONE();
}
