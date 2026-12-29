/* test_mw2pack.c - the MW2PACK plugin (src/plugins/mw2pack.c): sets packed here (a greedy encoder of the format, matches
 * into the ring's zeros and 4096 back, every length), their members, the stream made again from the record's ops,
 * hostile files and records (ppc.h), and what is not this format. Then real files given on the command line. */
#include "ppc.h"
#include "lzsst.h"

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

/* LZSS.C's own stream of d[0, n) (lzsst_ok_abs, the ring zeros) in this format's layout: each match's second byte with
 * its nibbles the other way round; pad: bits set in the last flag byte's unused bits */
static void pack_okumura(ptest_buf *o, const unsigned char *d, size_t n, unsigned pad)
{
    lzsst *w = lzsst_new();
    unsigned char *s = malloc(2 * n + 64);
    size_t sn = lzsst_ok_abs(w, d, n, 0, s, 2 * n + 64);
    lzsst_free(w);
    size_t k = 0, out = 0, fpos = 0;
    unsigned fl = 0, used = 0;
    while (out < n) {
        fl >>= 1;
        if (!(fl & 0x100)) { fpos = k; fl = s[k++] | 0xFF00u; used = 0; }
        ++used;
        if (fl & 1) { ++k; ++out; }
        else {
            const unsigned pos = s[k] | (s[k + 1] & 0xF0u) << 4, len = (s[k + 1] & 15u) + 3;
            s[k + 1] = (unsigned char)((len - 3) << 4 | pos >> 8);
            k += 2;
            out += len;
        }
    }
    CHECK(k == sn);
    if (used < 8) s[fpos] |= (unsigned char)(pad & (0xFFu << used));
    wbytes(o, s, sn);
    free(s);
}

/* lits_entry: that entry all literals; okumura: every entry LZSS.C's stream (pad: its last flag byte's unused bits) */
static ptest_buf make_set_v(const size_t *sizes, int n, int lits_entry, int okumura, unsigned pad)
{
    ptest_buf a = { 0 }, body = { 0 };
    uint32_t offs[8];
    const uint32_t te = 4 + 4 * (uint32_t)n;
    size_t from = 0;
    for (int i = 0; i < n; ++i) {
        offs[i] = te + (uint32_t)body.n;
        w32(&body, (uint32_t)sizes[i]);
        if (okumura) pack_okumura(&body, D + from, sizes[i], pad);
        else pack(&body, D + from, sizes[i], i == lits_entry);
        from += 1000;
    }
    w32(&a, (uint32_t)n);
    for (int i = 0; i < n; ++i) w32(&a, offs[i]);
    wbytes(&a, body.p, body.n);
    free(body.p);
    return a;
}

static ptest_buf make_set(const size_t *sizes, int n, int lits_entry) { return make_set_v(sizes, n, lits_entry, 0, 0); }

/* version 2: the predicted record (LZSS.C's tree and corrections) */
static void case_v2(void)
{
    const vg_plugin *v1 = vg_plugin_find("MW2PACK", 1);
    P = vg_plugin_find("MW2PACK", 2);
    CHECK(P && v1 && P->decode);
    if (!P || !v1) return;
    const size_t sizes[3] = { 9000, 5000, 3001 };
    /* LZSS.C's own streams: no corrections, a record of a few bytes per stream; one with its last flag byte's unused bits
     * set (kept in the pad byte) */
    for (int k = 0; k < 2; ++k) {
        ptest_buf a = make_set_v(sizes, 3, -1, 1, k ? 0xA0 : 0);
        listing l;
        char err[256], stats[256] = "";
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 3);
        ptest_buf c, rec;
        CHECK(round_trip("mw2-okumura", a.p, a.n, &c, &rec, 60, stats));
        if (!strstr(stats, "3 entries, 3 predicted (0 corrections)")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        CHECK(rec.n < 200);
        check_member(&l, &c, "00.pcx", D, 9000);
        check_member(&l, &c, "02.bin", D + 2000, 3001);
        free_listing(&l); free(c.p); free(rec.p);
        if (!k) fuzz_record("mw2-okumura", a.p, a.n, 200);
        free(a.p);
    }
    /* another encoder's streams (greedy over the whole ring): corrections, each stream the smaller of its records */
    {
        ptest_buf a = make_set(sizes, 3, 2);
        char stats[256] = "";
        ptest_buf c, rec, c1, rec1;
        CHECK(round_trip("mw2-v2-greedy", a.p, a.n, &c, &rec, 60, stats));
        fprintf(stderr, "  greedy: %s\n", stats);
        if (!strstr(stats, "3 entries, 2 predicted")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        /* version 1's record of the same set: version 2 makes the set again from it */
        const vg_plugin *v2 = P;
        P = v1;
        CHECK(round_trip("mw2-v1", a.p, a.n, &c1, &rec1, 10, stats));
        P = v2;
        CHECK(rec.n <= rec1.n);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c1.p, c1.n), rr = ptest_reader(&rm, rec1.p, rec1.n);
        char err[256];
        CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == a.n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e != NULL);
        if (e) {
            unsigned char *o = malloc(a.n);
            CHECK(P->encode(e, 0, o, a.n, err, sizeof err) == VG_OK && memcmp(o, a.p, a.n) == 0);
            free(o);
            P->encoder_close(e);
        }
        /* and version 1 does not read version 2's records */
        cr = ptest_reader(&cm, c.p, c.n); rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(v1->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        fuzz_record("mw2-v2-greedy", a.p, a.n, 200);
        free(c.p); free(rec.p); free(c1.p); free(rec1.p); free(a.p);
    }
}

/* version 3 (arc-screen1): a database, packed and stored entries mixed (a RIFF WAVE, a "1.10" record, an empty one) */
static void case_v3(void)
{
    const vg_plugin *v2 = vg_plugin_find("MW2PACK", 2);
    P = vg_plugin_find("MW2PACK", 3);
    CHECK(P && v2 && P->decode);
    if (!P || !v2) return;
    ptest_buf a = { 0 }, body = { 0 };
    unsigned char wav[200], rec110[50];
    memcpy(wav, "RIFF", 4); p32(wav + 4, 192); memcpy(wav + 8, "WAVEfmt ", 8);
    for (int i = 16; i < 200; ++i) wav[i] = (unsigned char)(i * 13);
    memcpy(rec110, "1.10", 4);
    for (int i = 4; i < 50; ++i) rec110[i] = (unsigned char)(i < 20 ? 0 : 'a' + i % 26);
    uint32_t offs[6];
    const uint32_t te = 4 + 4 * 6;
    for (int i = 0; i < 6; ++i) {
        offs[i] = te + (uint32_t)body.n;
        if (i == 0) { w32(&body, 4000); pack(&body, D, 4000, 0); }
        else if (i == 1) wbytes(&body, wav, sizeof wav);
        else if (i == 2) { w32(&body, 3000); pack_okumura(&body, D + 1000, 3000, 0); }
        else if (i == 3) wbytes(&body, rec110, sizeof rec110);
        else if (i == 4) { /* an empty entry */ }
        else { w32(&body, 2500); pack(&body, D + 2000, 2500, 1); }
    }
    w32(&a, 6);
    for (int i = 0; i < 6; ++i) w32(&a, offs[i]);
    wbytes(&a, body.p, body.n);
    free(body.p);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&rd) == 1 && v2->recognise(&rd) == 0);
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 6 && l.order_ok);
    ptest_buf c, rec;
    CHECK(round_trip("mw2-v3", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "6 entries, 3 stored")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "00.pcx", D, 4000);
    check_member(&l, &c, "01.wav", wav, sizeof wav);
    check_member(&l, &c, "02.pcx", D + 1000, 3000);
    check_member(&l, &c, "03.bin", rec110, sizeof rec110);
    check_member(&l, &c, "04.bin", NULL, 0);
    check_member(&l, &c, "05.bin", D + 2000, 2500);
    /* the content is the members back to back: the stored entries' bytes are not kept in the record too */
    CHECK(c.n == 4000 + 200 + 3000 + 50 + 2500 && rec.n < a.n - 250);
    free_listing(&l); free(c.p); free(rec.p);
    fuzz_archive("mw2-v3", a.p, a.n, 90);
    fuzz_record("mw2-v3", a.p, a.n, 200);
    /* every packed entry made stored (its size one more: its stream no longer makes it): no packed entry, not version 3's */
    ptest_buf b = { 0 };
    wbytes(&b, a.p, a.n);
    p32(b.p + offs[0], 4001); p32(b.p + offs[2], 3001); p32(b.p + offs[5], 2501);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(P->recognise(&rd) == 0 && do_list(b.p, b.n, &l, err) == VG_ERR);
    free_listing(&l);
    /* one of them left packed: version 3's again, the other two now stored members */
    p32(b.p + offs[2], 3000);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(P->recognise(&rd) == 1 && do_list(b.p, b.n, &l, err) == VG_OK && find_member(&l, "00.bin") && find_member(&l, "00.bin")->size == offs[1] - offs[0]);
    CHECK(round_trip("mw2-v3-stored", b.p, b.n, &c, &rec, 20, stats));
    free_listing(&l); free(c.p); free(rec.p);
    /* an offset going down, the first offset not the table's end: not this format */
    memcpy(b.p, a.p, a.n);
    p32(b.p + 12, offs[2] - 1); p32(b.p + 8, offs[2]);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(P->recognise(&rd) == 0);
    memcpy(b.p, a.p, a.n);
    p32(b.p + 4, te + 4);
    rd = ptest_reader(&m, b.p, b.n);
    CHECK(P->recognise(&rd) == 0);
    /* the version 2 sets are version 3's too, with the same members */
    const size_t sizes[3] = { 9000, 5000, 3000 };
    ptest_buf s2 = make_set(sizes, 3, 2);
    rd = ptest_reader(&m, s2.p, s2.n);
    CHECK(P->recognise(&rd) == 1 && do_list(s2.p, s2.n, &l, err) == VG_OK && find_member(&l, "02.bin") && l.n == 3);
    free_listing(&l);
    CHECK(round_trip("mw2-v3-set", s2.p, s2.n, &c, &rec, 20, stats));
    free(c.p); free(rec.p); free(s2.p);
    free(b.p); free(a.p);
}

/* version 4 (arc-lzss3, the no fallback ruling): exact only. A database of LZSS.C's own streams and stored entries is
 * made again with a record of layout only (record_kept 0, one pad byte per stream); version 3's exact cases (the stored
 * entries, LZSS.C's streams, a pad) carry over; another encoder's stream refuses the whole file, counted and named. */
static ptest_buf make_db4(int greedy_at, unsigned pad)
{
    ptest_buf a = { 0 }, body = { 0 };
    unsigned char wav[200], rec110[50];
    memcpy(wav, "RIFF", 4); p32(wav + 4, 192); memcpy(wav + 8, "WAVEfmt ", 8);
    for (int i = 16; i < 200; ++i) wav[i] = (unsigned char)(i * 13);
    memcpy(rec110, "1.10", 4);
    for (int i = 4; i < 50; ++i) rec110[i] = (unsigned char)(i < 20 ? 0 : 'a' + i % 26);
    uint32_t offs[6];
    const uint32_t te = 4 + 4 * 6;
    const size_t sz[6] = { 4000, 0, 3000, 0, 0, 2500 }, from[6] = { 0, 0, 1000, 0, 0, 2000 };
    for (int i = 0; i < 6; ++i) {
        offs[i] = te + (uint32_t)body.n;
        if (i == 1) wbytes(&body, wav, sizeof wav);
        else if (i == 3) wbytes(&body, rec110, sizeof rec110);
        else if (i == 4) { /* an empty entry */ }
        else {
            w32(&body, (uint32_t)sz[i]);
            if (i == greedy_at) pack(&body, D + from[i], sz[i], 0);
            else pack_okumura(&body, D + from[i], sz[i], i == 5 ? pad : 0);
        }
    }
    w32(&a, 6);
    for (int i = 0; i < 6; ++i) w32(&a, offs[i]);
    wbytes(&a, body.p, body.n);
    free(body.p);
    return a;
}

static void case_v4(void)
{
    const vg_plugin *v3 = vg_plugin_find("MW2PACK", 3);
    P = vg_plugin_find("MW2PACK", 4);
    CHECK(P && v3 && P->decode && P->record_kept);
    if (!P || !v3) return;
    char err[256] = "", stats[256] = "";
    /* LZSS.C's streams (one with its last flag byte's unused bits set) and stored entries: made again, layout only */
    for (int k = 0; k < 2; ++k) {
        ptest_buf a = make_db4(-1, k ? 0xC0 : 0);
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        CHECK(P->recognise(&rd) == 1);
        listing l;
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 6 && l.order_ok);
        ptest_buf c, rec;
        CHECK(round_trip("mw2-v4", a.p, a.n, &c, &rec, 60, stats));
        if (!strstr(stats, "6 entries, 3 stored, 3 packed by LZSS.C")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        check_member(&l, &c, "00.pcx", D, 4000);
        check_member(&l, &c, "02.pcx", D + 1000, 3000);
        check_member(&l, &c, "05.bin", D + 2000, 2500);
        CHECK(c.n == 4000 + 200 + 3000 + 50 + 2500);
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P->record_kept(&rr) == 0);
        /* the record: the table, the sizes, three pad bytes and segrec's own table and trailer, nothing per item */
        CHECK(rec.n < 4 + 4 * 6 + 3 * 4 + 3 + 64 + 64);
        /* version 3 reads none of version 4's records, version 4 none of version 3's */
        ptest_mem cm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n);
        rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(v3->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        ptest_buf c3, r3;
        const vg_plugin *v4 = P;
        P = v3;
        CHECK(do_decode(a.p, a.n, &c3, &r3, err) == VG_OK);
        P = v4;
        cr = ptest_reader(&cm, c3.p, c3.n);
        rr = ptest_reader(&rm, r3.p, r3.n);
        CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX && P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        CHECK(P->record_kept(&rr) == UINT64_MAX);
        free(c3.p); free(r3.p);
        if (!k) { fuzz_archive("mw2-v4", a.p, a.n, 90); fuzz_record("mw2-v4", a.p, a.n, 200); }
        free_listing(&l); free(c.p); free(rec.p); free(a.p);
    }
    /* version 2's and 3's exact cases: the sets of LZSS.C's streams (pad bits too) */
    const size_t sizes[3] = { 9000, 5000, 3001 };
    for (int k = 0; k < 2; ++k) {
        ptest_buf a = make_set_v(sizes, 3, -1, 1, k ? 0xA0 : 0);
        ptest_buf c, rec;
        CHECK(round_trip("mw2-v4-set", a.p, a.n, &c, &rec, 30, stats));
        if (!strstr(stats, "3 entries, 0 stored, 3 packed by LZSS.C")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        free(c.p); free(rec.p); free(a.p);
    }
    /* another encoder's stream (greedy over the whole ring) in entry 2: the file is refused, the entry named */
    {
        ptest_buf a = make_db4(2, 0), c, rec;
        CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_ERR);
        if (!strstr(err, "1 of 3 packed entries are not LZSS.C's own streams (the first: entry 2)")) { CHECK(0); fprintf(stderr, "  %s\n", err); }
        /* version 3 still keeps it (its corrections): the old version is unchanged */
        P = v3;
        CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_OK);
        free(c.p); free(rec.p);
        P = vg_plugin_find("MW2PACK", 4);
        free(a.p);
        const size_t s3[3] = { 9000, 5000, 3000 };
        ptest_buf g = make_set(s3, 3, -1);
        CHECK(do_decode(g.p, g.n, &c, &rec, err) == VG_ERR && strstr(err, "of 3 packed entries are not LZSS.C"));
        free(g.p);
    }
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
    fprintf(stderr, "MW2PACK 2\n");
    case_v2();
    fprintf(stderr, "MW2PACK 3\n");
    case_v3();
    fprintf(stderr, "MW2PACK 4\n");
    case_v4();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    return PTEST_DONE();
}
