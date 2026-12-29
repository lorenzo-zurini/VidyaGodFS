/* test_winhelp.c - the WINHELP plugin (src/plugins/winhelp.c). Help files written here: WinHelp 4 style (|SYSTEM minor
 * 33, compressed |TOPIC in 4096- or 2048-byte blocks padded with zeros, a compressed |Phrases, stored bitmaps, unused
 * space after files, freed blocks between them, the directory in the middle, a one-level and a two-level B+ tree),
 * WinHelp 3.0 style (minor 15: nothing compressed), a |TOPIC block that does not decode (|TOPIC kept as it is), two
 * names of one file; members checked against the decoded bytes; refusals (magic, size, overlapping files, a directory
 * that leads nowhere) and damaged files and records. With file arguments: each real file is made again. */
#include "hcwlz.h"
#include "mslz.h"
#include "winhelp_hcw.h"
#include "winhelp_hcw5.h"

#include "pcodec.h"
#include "ppc.h"

typedef struct hfile { const char *name; ptest_buf data; size_t slack, gap; } hfile;

static void put32(ptest_buf *b, size_t at, uint32_t v) { p32(b->p + at, v); }

/* the help file of files f[0, n) (in that order), the directory after file dir_after (n: at the end), pages of psize
 * bytes, two levels when two_level */
static ptest_buf build(hfile *f, size_t n, size_t dir_after, unsigned psize, int two_level, size_t **at_out)
{
    ptest_buf o = { 0 };
    static size_t at[64];
    w32(&o, 0x00035F3F); w32(&o, 0); w32(&o, 0xFFFFFFFF); w32(&o, 0);
    size_t dir_at = 0;
    for (size_t i = 0; i <= n; ++i) {
        if (i == dir_after || (i == n && dir_after >= n)) {
            /* the directory: a placeholder, filled below */
            dir_at = o.n;
            size_t npages = two_level ? 3 : 1, used = 38 + npages * psize;
            w32(&o, (uint32_t)(9 + used + 5)); w32(&o, (uint32_t)used); w8(&o, 4);
            for (size_t k = 0; k < used + 5; ++k) w8(&o, 0);
        }
        if (i == n) break;
        for (size_t k = 0; k < f[i].gap; ++k) w8(&o, 0xEE);   /* a freed block */
        at[i] = o.n;
        w32(&o, (uint32_t)(9 + f[i].data.n + f[i].slack)); w32(&o, (uint32_t)f[i].data.n); w8(&o, 0);
        wbytes(&o, f[i].data.p, f[i].data.n);
        for (size_t k = 0; k < f[i].slack; ++k) w8(&o, 0);
    }
    put32(&o, 4, (uint32_t)dir_at);
    put32(&o, 12, (uint32_t)o.n);
    unsigned char *b = o.p + dir_at + 9;
    size_t npages = two_level ? 3 : 1;
    b[0] = 0x3B; b[1] = 0x29; b[2] = 0x02; b[3] = 0x04; b[4] = (unsigned char)psize; b[5] = (unsigned char)(psize >> 8);
    memcpy(b + 6, "z4", 2);
    b[26] = 0; b[27] = 0;                        /* root page 0 */
    b[28] = 0xFF; b[29] = 0xFF;
    b[30] = (unsigned char)npages; b[32] = two_level ? 2 : 1;
    p32(b + 34, (uint32_t)n);
    unsigned char *pages = b + 38;
    if (!two_level) {
        unsigned char *q = pages;
        q[2] = (unsigned char)n; q[4] = 0xFF; q[5] = 0xFF; q[6] = 0xFF; q[7] = 0xFF;
        size_t p = 8;
        for (size_t i = 0; i < n; ++i) { size_t L = strlen(f[i].name); memcpy(q + p, f[i].name, L + 1); p32(q + p + L + 1, (uint32_t)at[i]); p += L + 5; }
    } else {
        /* page 0: the index (first child: page 1); leaves 1 and 2 */
        unsigned char *q = pages;
        q[2] = 1; q[4] = 1; q[5] = 0;
        memcpy(q + 6, "|m", 3); q[9] = 2; q[10] = 0;
        size_t half = n / 2;
        for (int pg = 1; pg <= 2; ++pg) {
            q = pages + (size_t)pg * psize;
            size_t from = pg == 1 ? 0 : half, to = pg == 1 ? half : n;
            q[2] = (unsigned char)(to - from);
            q[4] = pg == 1 ? 0xFF : 1; q[5] = pg == 1 ? 0xFF : 0;
            q[6] = pg == 1 ? 2 : 0xFF; q[7] = pg == 1 ? 0 : 0xFF;
            size_t p = 8;
            for (size_t i = from; i < to; ++i) { size_t L = strlen(f[i].name); memcpy(q + p, f[i].name, L + 1); p32(q + p + L + 1, (uint32_t)at[i]); p += L + 5; }
        }
    }
    if (at_out) *at_out = at;
    return o;
}

static ptest_buf sys_file(unsigned minor, unsigned flags)
{
    ptest_buf s = { 0 };
    w16(&s, 0x036C); w16(&s, minor); w16(&s, 1); w32(&s, 0x34567890); w16(&s, flags);
    wbytes(&s, "\x01\0\x0bHelp title\0", 14);
    return s;
}

/* |TOPIC of the decoded text t[0, n) in blocks of bs bytes (each block's stream padded with zeros to the block's end
 * but the last); *dec: what each block decodes to, headers included, back to back (the member) */
/* |TOPIC: TOPICLINK records (a 21-byte head: the record's size, the second data's size, the previous and the next
 * record's places, the first data's size, the type; every fifth a topic header, type 2, with its 28-byte TOPICHEADER)
 * around the text t[0, n), cut into blocks of CH decoded bytes; each block's stream is the predictor's with the heads
 * (and topic headers) held out, as the Help compiler wrote them, then zeros to the block's end but the last. *dec: what
 * each block decodes to, headers included, back to back (the member). */
#define CH 3000u
static ptest_buf topic(const unsigned char *t, size_t n, unsigned bs, ptest_buf *dec, int break_block)
{
    ptest_buf o = { 0 }, g = { 0 }, lit = { 0 };
    memset(dec, 0, sizeof *dec);
    /* the records back to back, and which bytes are held out */
    size_t at = 0, prev = 0xFFFFFFFFu;
    for (int k = 0; at < n; ++k) {
        size_t take = 40 + (size_t)(rnd() % 400), d1 = k % 5 == 0 ? 21 + 28 : 21 + 8;
        if (take > n - at) take = n - at;
        size_t me = g.n, size = d1 + take;
        uint32_t pos_me = (uint32_t)((me / CH) << 14 | (12 + me % CH));
        uint32_t nxt = at + take < n ? (uint32_t)(((me + size) / CH) << 14 | (12 + (me + size) % CH)) : 0xFFFFFFFFu;
        w32(&g, (uint32_t)size); w32(&g, (uint32_t)take); w32(&g, (uint32_t)prev); w32(&g, nxt); w32(&g, (uint32_t)d1);
        w8(&g, k % 5 == 0 ? 2 : 0x20);
        for (size_t i = 21; i < d1; ++i) w8(&g, (unsigned)("\x80\x02 topic \x01head\x00 of the help file"[(i - 21) % 32]));   /* (the same in every record: a match there unless held out) */
        wbytes(&g, t + at, take);
        for (size_t i = 0; i < size; ++i) w8(&lit, i < 20 || (k % 5 == 0 && i >= 21 && i < d1));
        prev = pos_me;
        at += take;
    }
    mslz *w = mslz_new();
    unsigned char *s = malloc(70000), *d = malloc(70000);
    size_t nb = (g.n + CH - 1) / CH;
    for (size_t blk = 0; blk < nb; ++blk) {
        size_t from = blk * CH, cn = g.n - from < CH ? g.n - from : CH;
        /* the first record that begins in the block */
        uint32_t first = 0xFFFFFFFFu;
        for (size_t r = 0; r < g.n;) { if (r >= from && r < from + cn) { first = (uint32_t)(blk << 14 | (12 + r - from)); break; } r += g32(g.p + r); }
        unsigned char h[12];
        p32(h, 0); p32(h + 4, first); p32(h + 8, 0);
        wbytes(&o, h, 12);
        wbytes(dec, h, 12);
        size_t m = mslz_encode_lit(w, MSLZ_HELP, g.p + from, lit.p + from, cn, NULL, 0, s, 70000);
        CHECK(m <= bs - 12);
        size_t sn = m;
        if (blk + 1 < nb) { memset(s + m, 0, bs - 12 - m); sn = bs - 12; }   /* padding: zeros (eight literal zeros a byte) */
        if ((int)blk == break_block) { s[0] |= 1; s[1] = 0x40; s[2] = 0x00; }   /* a match reaching before the start */
        wbytes(&o, s, sn);
        size_t dn = 0;
        if (mslz_decode_all(MSLZ_HELP, s, sn, d, 70000, &dn) != SIZE_MAX) wbytes(dec, d, dn);
    }
    free(s); free(d); free(g.p); free(lit.p);
    mslz_free(w);
    return o;
}

static ptest_buf phrases(const unsigned char *t, size_t n, ptest_buf *dec)
{
    ptest_buf o = { 0 };
    memset(dec, 0, sizeof *dec);
    unsigned np = 40;
    w16(&o, np); w16(&o, 0x0100); w32(&o, (uint32_t)n);
    for (unsigned i = 0; i <= np; ++i) w16(&o, (unsigned)(2 * (np + 1) + i * (n / np)));
    wbytes(dec, o.p, o.n);
    mslz *w = mslz_new();
    unsigned char *s = malloc(n * 2 + 64);
    size_t m = mslz_encode(w, MSLZ_HELP, t, n, NULL, 0, s, n * 2 + 64);
    wbytes(&o, s, m);
    wbytes(dec, t, n);
    free(s);
    mslz_free(w);
    return o;
}

static ptest_buf blob(int kind, size_t n) { ptest_buf b = { 0 }; unsigned char *p = malloc(n ? n : 1); pc_data(kind, p, n); wbytes(&b, p, n); free(p); return b; }


/* ---- WINHELP 3 (arc-winhelp, 12-29): every exact path of versions 1 and 2, no fixes, nothing kept ---- */
static const vg_plugin *P3, *P4, *P5;

/* the file a[0, n) through WINHELP 3: the same content as version 1's, made again with no fix and nothing kept, the
 * versions refusing each other's records, record_kept 0 (and UINT64_MAX for a record that does not read) */
static void v3_same(const char *label, const unsigned char *a, size_t n)
{
    char l3[80];
    snprintf(l3, sizeof l3, "%s/v3", label);
    later_version(l3, P3, a, n, "0 fixes, 0 kept", 0.0);
    snprintf(l3, sizeof l3, "%s/v4", label);
    later_version(l3, P4, a, n, "0 fixes, 0 kept", 0.0);   /* (version 4 carries every exact path of version 3) */
    snprintf(l3, sizeof l3, "%s/v5", label);
    later_version(l3, P5, a, n, "0 fixes, 0 kept", 0.0);   /* (and version 5 every one of version 4) */
    const vg_plugin *P1 = P;
    P = P3;
    ptest_buf c, r;
    char err[256] = "";
    CHECK(do_decode(a, n, &c, &r, err) == VG_OK);
    ptest_mem rm;
    vg_reader rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P3->record_kept && P3->record_kept(&rr) == 0);
    {
        const vg_plugin *Pk = P;
        ptest_buf c4, r4;
        char e4[256] = "";
        P = P4;
        CHECK(do_decode(a, n, &c4, &r4, e4) == VG_OK && c4.n == c.n && memcmp(c4.p, c.p, c.n) == 0);
        ptest_mem rm4;
        vg_reader rr4 = ptest_reader(&rm4, r4.p, r4.n);
        CHECK(P4->record_kept && P4->record_kept(&rr4) == 0);
        P = Pk;
        free(c4.p); free(r4.p);
    }
    if (r.n > 40) {
        r.p[r.n - 40] ^= 0x55;   /* (in the trailer or the table) */
        vg_reader rb = ptest_reader(&rm, r.p, r.n);
        uint64_t k = P3->record_kept(&rb);
        CHECK(k == 0 || k == UINT64_MAX);
    }
    P = P1;
    free(c.p); free(r.p);
}

static void member_is(const listing *l, const ptest_buf *c, const char *name, const ptest_buf *want)
{
    check_member(l, c, name, want->p, want->n);
}

static void case_v4(unsigned bs, int two_level, int break_block)
{
    char label[64], err[256], stats[256];
    snprintf(label, sizeof label, "winhelp-v4-%u%s%s", bs, two_level ? "-2lev" : "", break_block >= 0 ? "-broken" : "");
    static unsigned char T[60000];
    pc_data(1, T, sizeof T);
    ptest_buf tdec, pdec;
    hfile f[6];
    memset(f, 0, sizeof f);
    f[0].name = "|Phrases"; f[0].data = phrases(T + 100, 7000, &pdec); f[0].slack = 0;
    f[1].name = "|SYSTEM"; f[1].data = sys_file(33, bs == 2048 ? 8 : 4); f[1].slack = 9; f[1].gap = 300;
    f[2].name = "|TOPIC"; f[2].data = topic(T, sizeof T, bs, &tdec, break_block); f[2].slack = 9;
    f[3].name = "|FONT"; f[3].data = blob(3, 344);
    f[4].name = "|bm0"; f[4].data = blob(0, 13333); f[4].gap = 1490;
    f[5].name = "|bm1"; f[5].data = blob(2, 0);
    ptest_buf a = build(f, 6, 3, 1024, two_level, NULL), c, rec;
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 6);
    CHECK(round_trip(label, a.p, a.n, &c, &rec, 60, stats));
    fprintf(stderr, "  %s: %zu bytes, record %zu: %s\n", label, a.n, rec.n, stats);
    /* WINHELP 2 over the same file: made again too; each version refuses the other's record */
    {
        const vg_plugin *P1 = P, *P2 = vg_plugin_find("WINHELP", 2);
        ptest_buf c2, rec2;
        char st2[256] = "";
        P = P2;
        CHECK(P2 && round_trip(label, a.p, a.n, &c2, &rec2, 30, st2) && c2.n == c.n && memcmp(c2.p, c.p, c.n) == 0 && (break_block >= 0 || strstr(st2, ", 0 kept")));
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(do_size(&cr, &rr, err) == UINT64_MAX);   /* (version 1's record under version 2) */
        P = P1;
        vg_reader rr2 = ptest_reader(&rm, rec2.p, rec2.n);
        CHECK(do_size(&cr, &rr2, err) == UINT64_MAX);
        free(c2.p); free(rec2.p);
    }
    member_is(&l, &c, "|Phrases", &pdec);
    if (break_block < 0) { member_is(&l, &c, "|TOPIC", &tdec); CHECK(strstr(stats, "made again") && strstr(stats, ", 0 kept")); }
    else { member_is(&l, &c, "|TOPIC", &f[2].data); }
    member_is(&l, &c, "|SYSTEM", &f[1].data);
    member_is(&l, &c, "|bm0", &f[4].data);
    member_is(&l, &c, "|bm1", &f[5].data);
    /* the predictor's own streams: no fixes but the padding's (a run each): the record is the freed blocks, the
     * directory and the headers, and a few bytes a block (its segments, its padding's run) */
    if (break_block < 0) CHECK(rec.n < 1790 + 38 + (two_level ? 3 : 1) * 1024 + 400 + 30 * (f[2].data.n / bs + 1));
    free_listing(&l);
    if (bs == 4096) v3_same(label, a.p, a.n);   /* (version 1's predictor, the padding as layout; the broken block's |TOPIC kept whole) */
    else {
        /* (a block here takes held-out places the record walk guesses otherwise: version 1 makes it with fixes, so it is
         * no exact path of an earlier version, and version 3 refuses the file rather than keep them) */
        const vg_plugin *P1 = P;
        ptest_buf c3, r3;
        char e3[256] = "";
        P = P3;
        int d3 = do_decode(a.p, a.n, &c3, &r3, e3);
        CHECK(d3 == VG_OK || strstr(e3, "refused"));
        if (d3 == VG_OK) { free(c3.p); free(r3.p); }
        P = P1;
    }
    free(c.p); free(rec.p);
    if (!two_level && bs == 4096 && break_block < 0) {
        fuzz_archive(label, a.p, a.n, 60);
        fuzz_record(label, a.p, a.n, 150);
        /* refusals */
        unsigned char *x = malloc(a.n);
        memcpy(x, a.p, a.n); x[0] ^= 1;
        CHECK(do_list(x, a.n, &l, err) == VG_ERR); free_listing(&l);
        vg_reader rx = ptest_reader(&m, x, a.n);
        CHECK(!P->recognise(&rx));
        memcpy(x, a.p, a.n); p32(x + 12, (uint32_t)a.n + 1);
        rx = ptest_reader(&m, x, a.n);
        CHECK(!P->recognise(&rx) && do_list(x, a.n, &l, err) == VG_ERR); free_listing(&l);
        /* a file reaching into the next */
        size_t *at;
        ptest_buf a2 = build(f, 6, 3, 1024, 0, &at);
        p32(a2.p + at[3], g32(a2.p + at[3]) + 20000);
        CHECK(do_list(a2.p, a2.n, &l, err) == VG_ERR && strstr(err, "winhelp"));
        free_listing(&l);
        free(a2.p);
        free(x);
    }
    for (int i = 0; i < 6; ++i) free(f[i].data.p);
    free(a.p); free(tdec.p); free(pdec.p);
}

static void case_v3(void)
{
    char err[256], stats[256];
    static unsigned char T[20000];
    pc_data(1, T, sizeof T);
    hfile f[3];
    memset(f, 0, sizeof f);
    f[0].name = "|SYSTEM"; f[0].data = sys_file(15, 0);
    f[1].name = "|TOPIC"; f[1].data = blob(1, 9000);
    f[2].name = "|Phrases"; f[2].data = blob(1, 3000);
    ptest_buf a = build(f, 3, 0, 2048, 0, NULL), c, rec;
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 3);
    CHECK(round_trip("winhelp-v3", a.p, a.n, &c, &rec, 30, stats) && strstr(stats, "0 made again, 0 with fixes, 0 kept"));
    member_is(&l, &c, "|TOPIC", &f[1].data);
    member_is(&l, &c, "|Phrases", &f[2].data);
    free_listing(&l);
    free(c.p); free(rec.p);
    v3_same("winhelp-v3", a.p, a.n);   /* (nothing compressed) */
    /* bytes past the size the header states (Claw's CLAW.HLP: 72): kept; a size past the file's end: refused */
    {
        ptest_buf x = { 0 };
        wbytes(&x, a.p, a.n);
        for (int i = 0; i < 72; ++i) w8(&x, (unsigned)(i * 13));
        CHECK(round_trip("winhelp-longer", x.p, x.n, &c, &rec, 20, stats));
        free(c.p); free(rec.p);
        v3_same("winhelp-longer", x.p, x.n);
        p32(x.p + 12, (uint32_t)x.n + 1);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR);
        free_listing(&l);
        free(x.p);
    }
    /* two names of one file */
    {
        size_t *at;
        ptest_buf a2 = build(f, 3, 0, 2048, 0, &at);
        /* point |Phrases at |TOPIC's header */
        unsigned char *dir = a2.p + g32(a2.p + 4) + 9 + 38;
        size_t p = 8;
        for (int i = 0; i < 3; ++i) { size_t L = strlen((char *)dir + p); if (i == 2) p32(dir + p + L + 1, (uint32_t)at[1]); p += L + 5; }
        /* (the old |Phrases is now a freed block) */
        CHECK(do_list(a2.p, a2.n, &l, err) == VG_OK && l.n == 3);
        const lmember *x = find_member(&l, "|Phrases"), *y = find_member(&l, "|TOPIC");
        CHECK(x && y && x->at == y->at && x->size == 9000);
        free_listing(&l);
        CHECK(round_trip("winhelp-twonames", a2.p, a2.n, &c, &rec, 20, stats));
        free(c.p); free(rec.p);
        free(a2.p);
    }
    for (int i = 0; i < 3; ++i) free(f[i].data.p);
    free(a.p);
}


/* one |TOPIC block (no padding) of records and topic headers written with their heads held out as the Help compiler
 * did: every stream made again with no fix */
static void case_one_block(void)
{
    static unsigned char T[2400];
    pc_data(1, T, sizeof T);
    ptest_buf tdec, pdec, c, rec;
    hfile f[5];
    memset(f, 0, sizeof f);
    f[0].name = "|Phrases"; f[0].data = phrases(T + 100, 900, &pdec);
    f[1].name = "|SYSTEM"; f[1].data = sys_file(33, 4);
    f[2].name = "|TOPIC"; f[2].data = topic(T, sizeof T, 4096, &tdec, -1);
    CHECK(f[2].data.n <= 4096);
    /* Hall compression: |PhrIndex's header states |PhrImage's decoded and stored sizes */
    {
        mslz *w = mslz_new();
        unsigned char s[3000];
        size_t m = mslz_encode(w, MSLZ_HELP, T + 300, 1500, NULL, 0, s, sizeof s);
        mslz_free(w);
        f[3].name = "|PhrImage"; wbytes(&f[3].data, s, m);
        f[4].name = "|PhrIndex"; w32(&f[4].data, 1); w32(&f[4].data, 40); w32(&f[4].data, 30); w32(&f[4].data, 1500); w32(&f[4].data, (uint32_t)m); w32(&f[4].data, 0);
        for (int i = 0; i < 30; ++i) w8(&f[4].data, (unsigned)(i * 7));
    }
    ptest_buf a = build(f, 5, 3, 1024, 0, NULL);
    char stats[256] = "";
    CHECK(round_trip("winhelp-one-block", a.p, a.n, &c, &rec, 20, stats) && strstr(stats, "3 made again, 0 with fixes, 0 kept"));
    if (!strstr(stats, "3 made again, 0 with fixes")) fprintf(stderr, "  one block: %s\n", stats);
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
    member_is(&l, &c, "|TOPIC", &tdec);
    check_member(&l, &c, "|PhrImage", T + 300, 1500);
    free_listing(&l);
    free(c.p); free(rec.p);
    v3_same("winhelp-one-block", a.p, a.n);
    for (int i = 0; i < 5; ++i) free(f[i].data.p);
    free(a.p); free(tdec.p); free(pdec.p);
}


/* WINHELP 2: a |Phrases the Help compiler's own tree made (far and long repeats, where MSLZ_HELP's predictor differs) is
 * made again with no fix and nothing kept */
static void case_v2_tree(void)
{
    static unsigned char T[20000];
    pc_data(4, T, sizeof T);
    hfile f[2];
    memset(f, 0, sizeof f);
    f[0].name = "|SYSTEM"; f[0].data = sys_file(33, 4);
    {
        ptest_buf o = { 0 };
        unsigned np = 40;
        w16(&o, np); w16(&o, 0x0100); w32(&o, (uint32_t)sizeof T);
        for (unsigned i = 0; i <= np; ++i) w16(&o, (unsigned)(2 * (np + 1) + i * (sizeof T / np)));
        mslz *w = mslz_new();
        unsigned char *s = malloc(sizeof T * 2);
        size_t m = mslz_encode(w, MSLZ_HELP2, T, sizeof T, NULL, 0, s, sizeof T * 2);
        size_t m1 = mslz_encode(w, MSLZ_HELP, T, sizeof T, NULL, 0, s + sizeof T, sizeof T);
        CHECK(m != m1 || memcmp(s, s + sizeof T, m) != 0);   /* (the two trees differ on it) */
        wbytes(&o, s, m);
        free(s);
        mslz_free(w);
        f[1].name = "|Phrases"; f[1].data = o;
    }
    ptest_buf a = build(f, 2, 2, 1024, 0, NULL), c, rec;
    char stats[256] = "";
    const vg_plugin *P1 = P;
    P = vg_plugin_find("WINHELP", 2);
    CHECK(round_trip("winhelp2-tree", a.p, a.n, &c, &rec, 20, stats) && strstr(stats, "1 made again, 0 with fixes, 0 kept"));
    if (!strstr(stats, "1 made again, 0 with fixes, 0 kept")) fprintf(stderr, "  winhelp2-tree: %s\n", stats);
    P = vg_plugin_find("WINHELP", 2);
    v3_same("winhelp2-tree", a.p, a.n);   /* (version 2's predictor: an inherited path) */
    P = P1;
    free(c.p); free(rec.p);
    for (int i = 0; i < 2; ++i) free(f[i].data.p);
    free(a.p);
}

/* WINHELP 3 refuses a stream another encoder made (here every item a literal, then one match the predictors would not
 * choose), which version 2 makes again only with fixes; and a |TOPIC block whose padding is not zeros */
static void case_v3_refusals(void)
{
    static unsigned char T[3000];
    pc_data(1, T, sizeof T);
    hfile f[2];
    memset(f, 0, sizeof f);
    f[0].name = "|SYSTEM"; f[0].data = sys_file(33, 4);
    ptest_buf o = { 0 };
    unsigned np = 10;
    w16(&o, np); w16(&o, 0x0100); w32(&o, (uint32_t)sizeof T);
    for (unsigned i = 0; i <= np; ++i) w16(&o, (unsigned)(2 * (np + 1) + i * (sizeof T / np)));
    for (size_t i = 0; i < sizeof T; i += 8) {   /* groups of eight literals */
        w8(&o, 0);
        for (size_t k = i; k < i + 8 && k < sizeof T; ++k) w8(&o, T[k]);
    }
    f[1].name = "|Phrases"; f[1].data = o;
    ptest_buf a = build(f, 2, 2, 1024, 0, NULL), c, rec;
    char err[256] = "", stats[256] = "";
    const vg_plugin *P1 = P;
    P = vg_plugin_find("WINHELP", 2);
    CHECK(round_trip("winhelp2-literals", a.p, a.n, &c, &rec, 10, stats) && strstr(stats, "0 made again, 1 with fixes"));
    free(c.p); free(rec.p);
    P = P3;
    CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_ERR && strstr(err, "refused"));
    if (!strstr(err, "refused")) fprintf(stderr, "  winhelp3-literals: %s\n", err);
    P = P4;
    CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_ERR && strstr(err, "refused"));
    P = P1;
    free(a.p);
    for (int i = 0; i < 2; ++i) free(f[i].data.p);
}

/* WINHELP 4: the Help Workshop's own streams (winhelp_hcw.h, compiled by hcrtf.exe 4.03 from crafted text) made again with
 * no fix by its encoder (hcwlz.h), which versions 1 to 3 cannot do; a stream made by another encoder refused */
static void case_v4_hcw(void)
{
    for (size_t t = 0; t < sizeof hcw_answers / sizeof hcw_answers[0]; ++t) {
        hfile f[2];
        memset(f, 0, sizeof f);
        f[0].name = "|SYSTEM"; f[0].data = sys_file(33, 4);
        int topic = strcmp(hcw_answers[t].file, "|TOPIC") == 0;
        f[1].name = hcw_answers[t].file; wbytes(&f[1].data, hcw_answers[t].p, hcw_answers[t].n); f[1].slack = 9;
        ptest_buf a = build(f, 2, 2, 1024, 0, NULL), c, rec;
        char label[64], stats[256] = "", err[256] = "";
        snprintf(label, sizeof label, "winhelp4-hcw-%s", hcw_answers[t].name);
        const vg_plugin *P1 = P;
        P = P4;
        CHECK(round_trip(label, a.p, a.n, &c, &rec, 30, stats) && strstr(stats, "by the Help Workshop's encoder") && strstr(stats, "0 fixes, 0 kept"));
        if (!strstr(stats, "0 kept")) fprintf(stderr, "  %s: %s\n", label, stats);
        else fprintf(stderr, "  %s: %zu bytes, record %zu: %s\n", label, a.n, rec.n, stats);
        size_t nb = topic ? (hcw_answers[t].n + 4095) / 4096 : 1;
        char want[64];
        snprintf(want, sizeof want, "(%zu by the Help Workshop's encoder", nb);
        CHECK(strstr(stats, want) != NULL);
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P4->record_kept(&rr) == 0);
        free(c.p); free(rec.p);
        /* versions 2 and 3 cannot make it with no fix */
        P = P3;
        CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_ERR && strstr(err, "refused"));
        /* the same text through hcwlz directly: the stream again, byte for byte (the block's own; one block files) */
        if (nb == 1 && topic) {
            ptest_buf d = { 0 };
            unsigned char *dd = malloc(70000);
            size_t dn = 0;
            CHECK(mslz_decode_all(MSLZ_HELP, hcw_answers[t].p + 12, hcw_answers[t].n - 12, dd, 70000, &dn) != SIZE_MAX);
            unsigned char *lit = malloc(dn ? dn : 1);
            memset(lit, 0, dn);
            /* the held-out heads, as the record walk finds them (winhelp.c's help_mask): records from the block's first */
            size_t r = (size_t)(g32(hcw_answers[t].p + 4) - 12);
            for (unsigned g = 0; r + 21 <= dn && g < 10000; ++g) {
                for (size_t i = r; i < r + 20; ++i) lit[i] = 1;
                uint32_t bs = g32(dd + r), d1 = g32(dd + r + 16);
                if (dd[r + 20] == 2) for (size_t i = r + 21; i < r + d1 && i < dn; ++i) lit[i] = 1;
                if (bs < 21) break;
                r += bs;
            }
            unsigned char *o = malloc(8192);
            size_t m = hcwlz_encode(dd, lit, dn, dn, o, 8192);
            CHECK(m == hcw_answers[t].n - 12 && memcmp(o, hcw_answers[t].p + 12, m) == 0);
            /* teeth: the same bytes with no held-out heads are another stream */
            size_t m2 = hcwlz_encode(dd, NULL, dn, dn, o, 8192);
            CHECK(m2 != m || memcmp(o, hcw_answers[t].p + 12, m) != 0);
            free(o); free(lit); free(dd); free(d.p);
        }
        P = P1;
        free(a.p);
        for (int i = 0; i < 2; ++i) free(f[i].data.p);
    }
}

/* WINHELP 5 (arc-winhelp2): the Help Workshop's streams of winhelp_hcw5.h made again with no fix by hcwlz_encode5,
 * which WINHELP 4 refuses; WINHELP 4's own known answers made again by version 5 too (an inherited path) */
static void case_v5_hcw(void)
{
    for (int set = 0; set < 2; ++set) {
        size_t na = set ? sizeof hcw_answers / sizeof hcw_answers[0] : sizeof hcw5_answers / sizeof hcw5_answers[0];
        for (size_t t = 0; t < na; ++t) {
            hfile f[2];
            memset(f, 0, sizeof f);
            f[0].name = "|SYSTEM"; f[0].data = sys_file(33, 4);
            f[1].name = set ? hcw_answers[t].file : "|TOPIC";
            if (set) wbytes(&f[1].data, hcw_answers[t].p, hcw_answers[t].n); else wbytes(&f[1].data, hcw5_answers[t].p, hcw5_answers[t].n);
            f[1].slack = 9;
            ptest_buf a = build(f, 2, 2, 1024, 0, NULL), c, rec;
            char label[64], stats[256] = "", err[256] = "";
            snprintf(label, sizeof label, "winhelp5-hcw-%s", set ? hcw_answers[t].name : hcw5_answers[t].name);
            const vg_plugin *P1 = P;
            P = P5;
            CHECK(round_trip(label, a.p, a.n, &c, &rec, 30, stats) && strstr(stats, "by the Help Workshop's encoder") && strstr(stats, "0 fixes, 0 kept"));
            fprintf(stderr, "  %s: %zu bytes, record %zu: %s\n", label, a.n, rec.n, stats);
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, rec.p, rec.n);
            CHECK(P5->record_kept(&rr) == 0);
            free(c.p); free(rec.p);
            if (!set) {
                /* version 4 cannot make it with no fix */
                P = P4;
                CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_ERR && strstr(err, "refused"));
            }
            P = P1;
            free(a.p);
            for (int i = 0; i < 2; ++i) free(f[i].data.p);
        }
    }
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WINHELP", 1);
    P3 = vg_plugin_find("WINHELP", 3);
    P4 = vg_plugin_find("WINHELP", 4);
    P5 = vg_plugin_find("WINHELP", 5);
    CHECK(P != NULL && P3 != NULL && P4 != NULL && P5 != NULL);
    if (!P || !P3 || !P4 || !P5) return PTEST_DONE();
    if (argc > 1) {
        /* real files: WINHELP 3 (exact or refused), and version 2's record for comparison */
        const vg_plugin *P2 = vg_plugin_find("WINHELP", 2);
        for (int i = 1; i < argc; ++i) {
            size_t n;
            unsigned char *a = ptest_slurp(argv[i], &n);
            if (!a) { CHECK(0); continue; }
            ptest_buf c, r;
            char err[256] = "";
            P = P2;
            if (do_decode(a, n, &c, &r, err) == VG_OK) {
                ptest_mem rm;
                vg_reader rr = ptest_reader(&rm, r.p, r.n);
                fprintf(stderr, "  %s: %zu bytes; WINHELP 2 record %zu, kept %llu: %s\n", argv[i], n, r.n, (unsigned long long)P2->record_kept(&rr), err);
                free(c.p); free(r.p);
            }
            P = P5;
            if (do_decode(a, n, &c, &r, err) == VG_OK) { free(c.p); free(r.p); real_file(argv[i], NULL); }
            else fprintf(stderr, "  %s: WINHELP 5: %s\n", argv[i], err);
            free(a);
        }
        return PTEST_DONE();
    }
    fprintf(stderr, "WINHELP\n");
    case_v4(4096, 0, -1);
    case_v4(2048, 1, -1);
    case_v4(4096, 1, 2);
    case_v3();
    case_one_block();
    case_v2_tree();
    case_v3_refusals();
    case_v4_hcw();
    case_v5_hcw();
    return PTEST_DONE();
}
