/* test_esp.c - the ESP plugin, version 1: Bethesda plugin files made here round-trip bit for bit - TES4 with 24-byte
 * headers (Skyrim, Fallout 3 and New Vegas: zlib at level 9 and at level 6 side by side), TES4 with 20-byte headers
 * (Oblivion) and TES3 (Morrowind) - their records read back from the content as members (a compressed record
 * decompressed, its header with the flag cleared and the stated size), paths and duplicates as the rules state, and the
 * record keeps what it should: a stream zlib makes again costs its setting only, a stream no setting makes (stored
 * blocks) becomes a model or token unit, a compressed record with no zlib header is kept as it is (a fallback), a bad
 * Adler-32, an overstated size, a group that passes its parent's end and bytes after the last group are kept and given
 * back. Hostile files and records are refused without a crash.
 *
 * Extra arguments are real plugin files to round-trip too (read only), with their record sizes, counts and speeds.
 * ESP_DUMP=<file>: for each real file, a line per member (a 128-bit hash of its bytes, its size, the file, its path).
 * Run it under ASan (VGFS_SANITIZE=ON) for the fuzz loops to mean something.
 */
#include "ptest.h"

#include <zlib.h>

#include <stdint.h>
#include <time.h>

static const vg_plugin *P;

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* ---- the plugin's calls over memory ------------------------------------------------------------------------------- */

typedef struct lmember { char *path; uint64_t size; uint32_t kind, where; uint64_t at; size_t nx; } lmember;
typedef struct listing { lmember *m; size_t n, cap; int order_ok, parents_ok; } listing;

static int collect(void *user, const vg_member *m)
{
    listing *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    const char *slash = strrchr(m->path, '/');
    if (slash) {
        /* its folder was listed (folders come before their members; the latest folder of that path) */
        size_t pn = (size_t)(slash - m->path);
        int found = 0;
        for (size_t i = l->n; i-- > 0 && !found;)
            if (strlen(l->m[i].path) == pn && memcmp(l->m[i].path, m->path, pn) == 0 && l->m[i].kind == VG_DIR) found = 1;
        if (!found) l->parents_ok = 0;
    }
    uint64_t sum = 0;
    for (size_t i = 0; i < m->nextents; ++i) sum += m->extents[i].n;
    if (sum != m->size) l->order_ok = 0;
    lmember x = { strdup(m->path), m->size, m->kind, m->where, m->nextents ? m->extents[0].at : 0, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}

/* the same without the parents' search (real files: a million members) */
static int collect_fast(void *user, const vg_member *m)
{
    listing *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    lmember x = { strdup(m->path), m->size, m->kind, m->where, m->nextents ? m->extents[0].at : 0, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}

static void free_listing(listing *l)
{
    for (size_t i = 0; i < l->n; ++i) free(l->m[i].path);
    free(l->m);
    memset(l, 0, sizeof *l);
}

static int do_list_fn(const unsigned char *a, size_t n, listing *l, char *err, vg_member_fn fn)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->list(&r, fn, l, err, 256);
}
static int do_list(const unsigned char *a, size_t n, listing *l, char *err) { return do_list_fn(a, n, l, err, collect); }

static const lmember *find_member(const listing *l, const char *path)
{
    for (size_t i = 0; i < l->n; ++i) if (strcmp(l->m[i].path, path) == 0) return &l->m[i];
    return NULL;
}

static int do_decode(const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return P->decode(&r, &cw, &rw, err, 256);
}

static int enc_range(void *e, uint64_t at, unsigned char *out, size_t n)
{
    char err[256] = "";
    int r = P->encode(e, at, out, n, err, sizeof err);
    if (r != VG_OK) fprintf(stderr, "  encode %llu+%zu: %s\n", (unsigned long long)at, n, err);
    return r;
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }
static double t_dec, t_enc;

/* decode, then encode whole, front to back in odd pieces, and at random places: all of it the file's bytes */
static int round_trip(const char *label, const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, int nrandom)
{
    char err[256] = "";
    double t0 = now();
    int ok = do_decode(a, n, content, record, err) == VG_OK;
    t_dec = now() - t0;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, record->p, record->n);
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == n);
    t0 = now();
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", label, err); return 0; }
    unsigned char *out = malloc(n ? n : 1);
    int whole = enc_range(e, 0, out, n) == VG_OK && memcmp(out, a, n) == 0;
    t_enc = now() - t0;
    CHECK(whole);
    if (!whole) {
        size_t d = 0;
        while (d < n && out[d] == a[d]) ++d;
        fprintf(stderr, "  %s: the whole file is not made again (first difference at byte %zu)\n", label, d);
    }
    P->encoder_close(e);
    e = P->encoder_open(&cr, &rr, err, sizeof err);
    memset(out, 0, n);
    int seq = 1;
    for (size_t at = 0; at < n && seq;) {
        size_t k = 1 + (size_t)(rnd() % (n > 50000000 ? 900000 : 9000));
        if (k > n - at) k = n - at;
        seq = enc_range(e, at, out + at, k) == VG_OK;
        at += k;
    }
    CHECK(seq && memcmp(out, a, n) == 0);
    int rnd_ok = 1;
    unsigned char *piece = malloc(200000);
    for (int i = 0; i < nrandom && rnd_ok && n; ++i) {
        uint64_t at = rnd() % n;
        size_t k = (size_t)(rnd() % (i % 4 == 0 ? 200000 : 300)) + 1;
        if (k > n - at) k = (size_t)(n - at);
        rnd_ok = enc_range(e, at, piece, k) == VG_OK && memcmp(piece, a + at, k) == 0;
    }
    CHECK(rnd_ok);
    free(piece);
    free(out);
    P->encoder_close(e);
    return whole && seq && rnd_ok;
}

/* what a record's head says */
typedef struct rstats { uint64_t variant, zhdr, items, recs, zrecs, zfam, zmodel, ztok, fallback, groups, gaps, gap_bytes; } rstats;
static uint64_t rd64t(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static int gv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t r = 0;
    for (int s = 0; s < 64 && *i < n; s += 7) { unsigned char b = p[(*i)++]; r |= (uint64_t)(b & 0x7F) << s; if (!(b & 0x80)) { *v = r; return 0; } }
    return -1;
}
static rstats record_stats(const ptest_buf *r)
{
    rstats s;
    memset(&s, 0, sizeof s);
    if (r->n < 64) return s;
    const unsigned char *t = r->p + r->n - 64;
    uint64_t at = rd64t(t + 40), hn = rd64t(t + 48);
    if (at + hn > r->n) return s;
    uint64_t *f = &s.variant;
    size_t i = 0;
    for (int k = 0; k < 12; ++k) if (gv(r->p + at, (size_t)hn, &i, &f[k])) break;
    return s;
}

/* ---- making plugin files ------------------------------------------------------------------------------------------ */

static void w8(ptest_buf *b, unsigned v) { unsigned char x = (unsigned char)v; ptest_buf_write(b, &x, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 255); w8(b, (v >> 8) & 255); }
static void w32(ptest_buf *b, uint32_t v) { unsigned char x[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ptest_buf_write(b, x, 4); }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static uint32_t g32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wsig(ptest_buf *b, const char *s) { ptest_buf_write(b, s, 4); }

static int HS = 24;   /* the header length of the file being made */

/* a subrecord */
static void sub(ptest_buf *b, const char *sig, const void *d, size_t n) { wsig(b, sig); if (HS == 16) w32(b, (uint32_t)n); else w16(b, (unsigned)n); ptest_buf_write(b, d, n); }

/* a record from its data (TES4: flags, FormID; TES3: flags); returns where it starts */
static size_t rec(ptest_buf *b, const char *sig, uint32_t flags, uint32_t fid, const unsigned char *d, size_t n)
{
    size_t at = b->n;
    wsig(b, sig);
    w32(b, (uint32_t)n);
    if (HS == 16) { w32(b, 0); w32(b, flags); }
    else { w32(b, flags); w32(b, fid); w32(b, 0x0001A2B3u + fid % 3u); if (HS == 24) { w16(b, 44); w16(b, 0); } }
    ptest_buf_write(b, d, n);
    return at;
}

/* how a compressed record's stream is made */
enum { Z9 = 0, Z6 = 1, ZSTORED = 2, ZBADADLER = 3, ZOVER = 4, ZNOHDR = 5, ZEXTRA = 6 };

static size_t SC = 1;   /* compressed records' sizes divided by this (the fuzz loops: small streams, quick searches) */

static size_t zrec(ptest_buf *b, const char *sig, uint32_t fid, const unsigned char *d, size_t n, int how)
{
    uLongf zn = compressBound((uLong)n) + 64;
    unsigned char *z = malloc(zn + 8);
    int lv = how == Z6 ? 6 : how == ZSTORED ? 0 : 9;
    compress2(z, &zn, d, (uLong)n, lv);
    if (how == ZBADADLER) z[zn - 1] ^= 0x5A;
    if (how == ZNOHDR) z[0] = 0x00;                       /* not a zlib header: kept as it is */
    if (how == ZEXTRA) { z[zn] = 0xEE; z[zn + 1] = 0xFF; zn += 2; }
    ptest_buf body = { 0 };
    w32(&body, (uint32_t)(n + (how == ZOVER ? 37 : 0)));
    ptest_buf_write(&body, z, zn);
    size_t at = rec(b, sig, 0x40000 | 0x400, fid, body.p, body.n);
    free(z);
    free(body.p);
    return at;
}

/* a group: opened (returns where; its size written by gend) */
static size_t gopen(ptest_buf *b, uint32_t label, uint32_t type)
{
    size_t at = b->n;
    wsig(b, "GRUP");
    w32(b, 0);
    w32(b, label);
    w32(b, type);
    w32(b, 0x0003C1D2);
    if (HS == 24) w32(b, 0);
    return at;
}
static void gend(ptest_buf *b, size_t at) { p32(b->p + at + 4, (uint32_t)(b->n - at)); }
static uint32_t lab(const char *s) { return g32((const unsigned char *)s); }

static unsigned char *TEXT, *RAND, *MIXED;
static size_t TEXT_N = 120000, RAND_N = 20000, MIXED_N = 90000;

static void make_sources(void)
{
    TEXT = malloc(TEXT_N); RAND = malloc(RAND_N); MIXED = malloc(MIXED_N);
    const char *w[] = { "the ", "dragon", "born ", "comes ", "skyrim ", "whiterun ", "\x01\x02", "ITEM", "EDID", "\0\0\0" };
    for (size_t i = 0; i < TEXT_N;) { const char *s = w[rnd() % 10]; size_t k = strlen(s) ? strlen(s) : 3; for (size_t j = 0; j < k && i < TEXT_N; ++j) TEXT[i++] = (unsigned char)s[j]; }
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
    for (size_t i = 0; i < MIXED_N; ++i) MIXED[i] = i % 7 ? (unsigned char)('a' + rnd() % 5) : (unsigned char)rnd();
}

/* what one made record should list as */
typedef struct want { char path[96]; size_t at; int z; size_t n; const unsigned char *d; size_t dn; int pad; } want;
static want W[64];
static int NW;
static void expect(const char *path, size_t at, int z, const unsigned char *d, size_t dn, int pad)
{
    want *x = &W[NW++];
    snprintf(x->path, sizeof x->path, "%s", path);
    x->at = at; x->z = z; x->d = d; x->dn = dn; x->pad = pad;
}

/* a TES4 file: the header, NPC_ (plain records, a duplicate FormID), WEAP (compressed: level 9, level 6, stored blocks,
 * a bad Adler-32, an overstated size, no zlib header, bytes after the stream), a world with its blocks and a cell's
 * children, a topic, then (gaps) a group that passes its parent's end and bytes after the last group */
static ptest_buf make_tes4(int hs, int with_gaps)
{
    HS = hs;
    NW = 0;
    ptest_buf b = { 0 };
    unsigned char hedr[12] = { 0x9a, 0x99, 0xd9, 0x3f, 5, 0, 0, 0, 0, 1, 0, 0 };
    ptest_buf d = { 0 };
    sub(&d, "HEDR", hedr, 12);
    sub(&d, "CNAM", "tester", 7);
    size_t at = rec(&b, "TES4", 1, 0, d.p, d.n);
    expect("TES4_00000000", at, 2, NULL, 0, 0);
    free(d.p);
    /* NPC_ */
    size_t g = gopen(&b, lab("NPC_"), 0);
    at = rec(&b, "NPC_", 0, 0x00012345, TEXT, 500);  expect("NPC_/NPC__00012345", at, 0, TEXT, 500, 0);
    at = rec(&b, "NPC_", 0, 0x00000007, MIXED, 0);   expect("NPC_/NPC__00000007", at, 0, MIXED, 0, 0);
    at = rec(&b, "NPC_", 0x20, 0x00012345, RAND, 333); expect("NPC_/NPC__00012345~2", at, 0, RAND, 333, 0);
    gend(&b, g);
    /* WEAP: compressed */
    g = gopen(&b, lab("WEAP"), 0);
    at = zrec(&b, "WEAP", 0x0A000001, TEXT, 40000 / SC, Z9);       expect("WEAP/WEAP_0A000001", at, 1, TEXT, 40000 / SC, 0);
    at = zrec(&b, "WEAP", 0x0A000002, MIXED, 30000 / SC, Z6);      expect("WEAP/WEAP_0A000002", at, 1, MIXED, 30000 / SC, 0);
    at = zrec(&b, "WEAP", 0x0A000003, TEXT + 7, 9000 / SC, Z9);    expect("WEAP/WEAP_0A000003", at, 1, TEXT + 7, 9000 / SC, 0);
    at = zrec(&b, "WEAP", 0x0A000004, MIXED + 3, 5000 / SC, ZSTORED); expect("WEAP/WEAP_0A000004", at, 1, MIXED + 3, 5000 / SC, 0);
    at = zrec(&b, "WEAP", 0x0A000005, TEXT + 100, 3000 / SC, ZBADADLER); expect("WEAP/WEAP_0A000005", at, 1, TEXT + 100, 3000 / SC, 0);
    at = zrec(&b, "WEAP", 0x0A000006, TEXT + 200, 2000 / SC, ZOVER); expect("WEAP/WEAP_0A000006", at, 1, TEXT + 200, 2000 / SC, 37);
    at = zrec(&b, "WEAP", 0x0A000007, TEXT + 300, 1000 / SC, ZNOHDR); expect("WEAP/WEAP_0A000007", at, 2, NULL, 0, 0);
    at = zrec(&b, "WEAP", 0x0A000008, RAND, 4000 / SC, ZEXTRA);    expect("WEAP/WEAP_0A000008", at, 1, RAND, 4000 / SC, 0);
    at = zrec(&b, "WEAP", 0x0A000009, MIXED, 0, Z9);              expect("WEAP/WEAP_0A000009", at, 1, MIXED, 0, 0);
    gend(&b, g);
    /* a world: WRLD, its children, an exterior block and sub-block, a cell with persistent and temporary children */
    g = gopen(&b, lab("WRLD"), 0);
    at = rec(&b, "WRLD", 0, 0x0000003C, TEXT + 5, 120);       expect("WRLD/WRLD_0000003C", at, 0, TEXT + 5, 120, 0);
    size_t g1 = gopen(&b, 0x0000003C, 1);
    at = rec(&b, "CELL", 0x400, 0x0000D74C, TEXT + 9, 40);    expect("WRLD/world_0000003C/CELL_0000D74C", at, 0, TEXT + 9, 40, 0);
    size_t g4 = gopen(&b, (uint32_t)(0xFFFF0000u | 2u), 4);    /* x -1, y 2 */
    size_t g5 = gopen(&b, (uint32_t)(0xFFFD0000u | 5u), 5);
    at = rec(&b, "CELL", 0, 0x00009000, TEXT + 11, 60);       expect("WRLD/world_0000003C/block_-1_2/subblock_-3_5/CELL_00009000", at, 0, TEXT + 11, 60, 0);
    size_t g6 = gopen(&b, 0x00009000, 6);
    size_t g8 = gopen(&b, 0x00009000, 8);
    at = rec(&b, "REFR", 0x400, 0x00009001, TEXT + 13, 50);   expect("WRLD/world_0000003C/block_-1_2/subblock_-3_5/cell_00009000/persistent/REFR_00009001", at, 0, TEXT + 13, 50, 0);
    gend(&b, g8);
    size_t g9 = gopen(&b, 0x00009000, 9);
    at = rec(&b, "REFR", 0, 0x00009002, TEXT + 17, 50);       expect("WRLD/world_0000003C/block_-1_2/subblock_-3_5/cell_00009000/temporary/REFR_00009002", at, 0, TEXT + 17, 50, 0);
    at = zrec(&b, "LAND", 0x00009003, MIXED + 50, 12000 / SC, Z6); expect("WRLD/world_0000003C/block_-1_2/subblock_-3_5/cell_00009000/temporary/LAND_00009003", at, 1, MIXED + 50, 12000 / SC, 0);
    gend(&b, g9);
    gend(&b, g6);
    gend(&b, g5);
    gend(&b, g4);
    gend(&b, g1);
    gend(&b, g);
    /* a topic, an interior block, a group of a type no game has, and an empty group */
    g = gopen(&b, lab("DIAL"), 0);
    at = rec(&b, "DIAL", 0, 0x00000444, TEXT + 21, 30);       expect("DIAL/DIAL_00000444", at, 0, TEXT + 21, 30, 0);
    size_t g7 = gopen(&b, 0x00000444, 7);
    at = rec(&b, "INFO", 0, 0x00000445, TEXT + 23, 30);       expect("DIAL/topic_00000444/INFO_00000445", at, 0, TEXT + 23, 30, 0);
    gend(&b, g7);
    gend(&b, g);
    g = gopen(&b, lab("CELL"), 0);
    size_t g2 = gopen(&b, 7, 2), g3 = gopen(&b, 1, 3);
    at = rec(&b, "CELL", 0, 0x00000ABC, TEXT + 25, 30);       expect("CELL/block_7/subblock_1/CELL_00000ABC", at, 0, TEXT + 25, 30, 0);
    gend(&b, g3);
    gend(&b, g2);
    size_t gx = gopen(&b, 0x12345678, 13);
    at = rec(&b, "ACHR", 0, 0x00000ABD, TEXT + 27, 30);       expect("CELL/group13_12345678/ACHR_00000ABD", at, 0, TEXT + 27, 30, 0);
    gend(&b, gx);
    gend(&b, g);
    g = gopen(&b, lab("PERK"), 0);
    gend(&b, g);
    if (with_gaps) {
        /* a top group whose inner group says it is longer than it: the rest of the top group is a gap */
        g = gopen(&b, lab("KYWD"), 0);
        at = rec(&b, "KYWD", 0, 0x00000F00, TEXT + 29, 20);   expect("KYWD/KYWD_00000F00", at, 0, TEXT + 29, 20, 0);
        size_t bad = gopen(&b, lab("BAD!"), 0);
        rec(&b, "KYWD", 0, 0x00000F01, TEXT + 31, 20);
        gend(&b, g);
        p32(b.p + bad + 4, 5000);
        ptest_buf_write(&b, "trailing bytes", 14);
    }
    return b;
}

static void check_members(const char *label, const listing *l, const ptest_buf *content, const ptest_buf *file)
{
    int ok = 1;
    for (int i = 0; i < NW; ++i) {
        const want *x = &W[i];
        const lmember *m = find_member(l, x->path);
        if (!m) { fprintf(stderr, "  %s: %s is not listed\n", label, x->path); ok = 0; continue; }
        const unsigned char *orig = file->p + x->at;
        if (x->z == 2 || x->z == 0) {
            /* its bytes, a TES4 record's version-control bytes zero */
            uint64_t n = HS + (uint64_t)g32(orig + 4);
            unsigned char h[24];
            memcpy(h, orig, HS);
            if (HS != 16) p32(h + 16, 0);
            if (m->size != n || m->at + n > content->n || memcmp(content->p + m->at, h, HS) || memcmp(content->p + m->at + HS, orig + HS, n - HS)) {
                fprintf(stderr, "  %s: %s is not its record\n", label, x->path); ok = 0;
            }
            if (x->z == 0 && (g32(orig + 4) != x->dn || memcmp(orig + HS, x->d, x->dn))) { fprintf(stderr, "  %s: %s (the test's own record)\n", label, x->path); ok = 0; }
            continue;
        }
        /* decompressed: the header with the flag cleared and the stated size, the bytes, the zeros */
        uint64_t n = HS + x->dn + x->pad;
        unsigned char h[24];
        memcpy(h, orig, HS);
        p32(h + 4, (uint32_t)(x->dn + x->pad));
        p32(h + 8, g32(orig + 8) & ~0x40000u);
        p32(h + 16, 0);
        int good = m->size == n && m->at + n <= content->n && memcmp(content->p + m->at, h, HS) == 0 &&
                   memcmp(content->p + m->at + HS, x->d, x->dn) == 0;
        for (int k = 0; good && k < x->pad; ++k) good = content->p[m->at + HS + x->dn + k] == 0;
        if (!good) { fprintf(stderr, "  %s: %s is not its record decompressed\n", label, x->path); ok = 0; }
    }
    CHECK(ok);
}

static void case_tes4(int hs, int with_gaps)
{
    char label[64];
    snprintf(label, sizeof label, "TES4/%d%s", hs, with_gaps ? " with gaps" : "");
    ptest_buf f = make_tes4(hs, with_gaps);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, f.p, f.n);
    CHECK(P->recognise(&r) == 1);
    listing l;
    char err[256];
    CHECK(do_list(f.p, f.n, &l, err) == VG_OK);
    CHECK(l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    if (round_trip(label, f.p, f.n, &c, &rec, 400)) {
        check_members(label, &l, &c, &f);
        rstats s = record_stats(&rec);
        fprintf(stderr, "  %s: %zu bytes, record %zu; items %llu: records %llu, compressed %llu (family %llu, model %llu, tokens %llu), fallbacks %llu, groups %llu, gaps %llu (%llu bytes)\n",
                label, f.n, rec.n, (unsigned long long)s.items, (unsigned long long)s.recs, (unsigned long long)s.zrecs, (unsigned long long)s.zfam,
                (unsigned long long)s.zmodel, (unsigned long long)s.ztok, (unsigned long long)s.fallback, (unsigned long long)s.groups,
                (unsigned long long)s.gaps, (unsigned long long)s.gap_bytes);
        CHECK(s.variant == (hs == 24 ? 0u : 1u));
        CHECK(s.zrecs == 9 && s.fallback == 1 && s.recs == (with_gaps ? 15u : 14u) && s.groups == (with_gaps ? 17u : 16u));
        CHECK(s.zfam == 8 && s.zmodel + s.ztok == 1);      /* the stream of stored blocks: no zlib setting makes it */
        CHECK(s.gaps == (with_gaps ? 2u : 0u));
        /* the record: far less than the compressed bytes (their settings), plus what had to be kept */
        CHECK(rec.n < 4000 + (with_gaps ? 60u : 0u));
        /* every member listed is a range of the content, and they cover it (no group headers in it) */
        uint64_t files = 0, bytes = 0;
        for (size_t i = 0; i < l.n; ++i) if (l.m[i].kind == VG_FILE) { files++; bytes += l.m[i].size; CHECK(l.m[i].where == VG_IN_CONTENT); }
        CHECK(bytes == c.n && files == s.recs + s.zrecs);
    }
    free_listing(&l);
    free(c.p); free(rec.p); free(f.p);
}

/* ---- TES3 --------------------------------------------------------------------------------------------------------- */

static ptest_buf make_tes3(void)
{
    HS = 16;
    NW = 0;
    ptest_buf b = { 0 }, d = { 0 };
    unsigned char hedr[300];
    memset(hedr, 0, sizeof hedr);
    sub(&d, "HEDR", hedr, 300);
    size_t at = rec(&b, "TES3", 0, 0, d.p, d.n);              expect("TES3/_1", at, 2, NULL, 0, 0);
    free(d.p);
#define REC3(sig, flags, build, path) do { ptest_buf q = { 0 }; build; size_t a_ = rec(&b, sig, flags, 0, q.p, q.n); expect(path, a_, 2, NULL, 0, 0); free(q.p); } while (0)
    REC3("STAT", 0, (sub(&q, "NAME", "ex_common_door\0", 15), sub(&q, "MODL", "x.nif\0", 6)), "STAT/ex_common_door");
    REC3("STAT", 0x400, (sub(&q, "NAME", "ex_common_door\0", 15)), "STAT/ex_common_door~2");
    REC3("STAT", 0, (sub(&q, "NAME", "a/b:c\x93\x81~\0junk", 14)), "STAT/a%2Fb%3Ac\xE2\x80\x9C%81%7E");
    REC3("STAT", 0, (sub(&q, "NAME", "..\0", 3)), "STAT/%2E%2E");
    REC3("STAT", 0, (sub(&q, "NAME", "\0", 1), sub(&q, "MODL", "y\0", 2)), "STAT/_1");
    {
        unsigned char sc[52];
        memset(sc, 0, sizeof sc);
        memcpy(sc, "MyScript", 8);
        REC3("SCPT", 0, (sub(&q, "SCHD", sc, 52), sub(&q, "SCTX", "begin\0", 6)), "SCPT/MyScript");
        unsigned char ix[4] = { 12, 0, 0, 0 };
        REC3("SKIL", 0, (sub(&q, "INDX", ix, 4), sub(&q, "SKDT", sc, 24)), "SKIL/12");
        unsigned char cd[12] = { 2, 0, 0, 0, 0xFE, 0xFF, 0xFF, 0xFF, 7, 0, 0, 0 };   /* exterior -2, 7 */
        REC3("CELL", 0, (sub(&q, "NAME", "Ascadian Isles\0", 15), sub(&q, "DATA", cd, 12)), "CELL/-2,7");
        unsigned char ci[12] = { 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        REC3("CELL", 0, (sub(&q, "NAME", "Balmora, Guild\0", 15), sub(&q, "DATA", ci, 12)), "CELL/Balmora, Guild");
        unsigned char pg[12] = { 0xFE, 0xFF, 0xFF, 0xFF, 7, 0, 0, 0, 0, 0, 3, 0 };
        REC3("PGRD", 0, (sub(&q, "DATA", pg, 12), sub(&q, "NAME", "Ascadian Isles\0", 15)), "PGRD/-2,7");
        unsigned char pz[12] = { 0 };
        REC3("PGRD", 0, (sub(&q, "DATA", pz, 12), sub(&q, "NAME", "Balmora, Guild\0", 15)), "PGRD/Balmora, Guild");
        unsigned char iv[8] = { 3, 0, 0, 0, 0xFC, 0xFF, 0xFF, 0xFF };
        REC3("LAND", 0, (sub(&q, "INTV", iv, 8), sub(&q, "DATA", ix, 4)), "LAND/3,-4");
    }
    REC3("DIAL", 0, (sub(&q, "NAME", "Greeting 1\0", 11), sub(&q, "DATA", "\0", 1)), "DIAL/Greeting 1");
    REC3("INFO", 0, (sub(&q, "INAM", "1234\0", 5), sub(&q, "PNAM", "\0", 1)), "INFO/Greeting 1/1234");
    REC3("INFO", 0, (sub(&q, "INAM", "1235\0", 5), sub(&q, "PNAM", "1234\0", 5)), "INFO/Greeting 1/1235");
    REC3("DIAL", 0, (sub(&q, "NAME", "Greeting 2\0", 11)), "DIAL/Greeting 2");
    REC3("INFO", 0, (sub(&q, "INAM", "1234\0", 5)), "INFO/Greeting 2/1234");
    /* a folder whose name begins another's: "Greeting" < "Greeting 1" < "Greeting 1/..." < "Greeting/..." */
    REC3("DIAL", 0, (sub(&q, "NAME", "Greeting\0", 9)), "DIAL/Greeting");
    REC3("INFO", 0, (sub(&q, "INAM", "999\0", 4)), "INFO/Greeting/999");
    REC3("GRUP", 0, (sub(&q, "NAME", "not a group\0", 12)), "GRUP/not a group");
#undef REC3
    return b;
}

static void case_tes3(int trailing)
{
    ptest_buf f = make_tes3();
    if (trailing) ptest_buf_write(&f, "\x01\x02\x03", 3);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, f.p, f.n);
    CHECK(P->recognise(&r) == 1);
    listing l;
    char err[256];
    CHECK(do_list(f.p, f.n, &l, err) == VG_OK);
    CHECK(l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    if (round_trip("TES3", f.p, f.n, &c, &rec, 300)) {
        check_members("TES3", &l, &c, &f);
        rstats s = record_stats(&rec);
        CHECK(s.variant == 2 && s.zrecs == 0 && s.groups == 0 && s.recs == (uint64_t)NW && s.gaps == (trailing ? 1u : 0u));
        CHECK(c.n + (trailing ? 3 : 0) == f.n);
        CHECK(rec.n < 200);
        fprintf(stderr, "  TES3%s: %zu bytes, %llu records, record %zu bytes\n", trailing ? " with trailing bytes" : "", f.n, (unsigned long long)s.recs, rec.n);
    }
    free_listing(&l);
    free(c.p); free(rec.p); free(f.p);
}

/* many records: blocks (a block holds at most 1024 items or 1 MiB), the encoder's walk across them */
static void case_many(void)
{
    HS = 24;
    ptest_buf b = { 0 }, d = { 0 };
    unsigned char hedr[12] = { 0 };
    sub(&d, "HEDR", hedr, 12);
    rec(&b, "TES4", 0, 0, d.p, d.n);
    free(d.p);
    size_t g = gopen(&b, lab("REFR"), 0);
    for (uint32_t i = 0; i < 5000; ++i) {
        if (i % 97 == 5) zrec(&b, "REFR", 0x1000 + i, TEXT + (i % 1000), 300 + i % 50, i % 2 ? Z9 : Z6);
        else if (i % 1500 == 7) rec(&b, "REFR", 0, 0x1000 + i, MIXED, 70000);     /* big ones: blocks end by span */
        else rec(&b, "REFR", 0, 0x1000 + i, TEXT + (i % 2000), 20 + i % 90);
        if (i % 400 == 3) { size_t g2 = gopen(&b, 0x1000 + i, 6); rec(&b, "ACHR", 0, 0x9000 + i, TEXT, 10); gend(&b, g2); }
    }
    gend(&b, g);
    listing l;
    char err[256];
    CHECK(do_list(b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec_;
    if (round_trip("many", b.p, b.n, &c, &rec_, 2000)) {
        rstats s = record_stats(&rec_);
        CHECK(s.items == 1 + 1 + 5000 + 13 * 2 && s.zrecs == 52 && s.zfam == 52);
        fprintf(stderr, "  many: %zu bytes, %llu items, record %zu bytes\n", b.n, (unsigned long long)s.items, rec_.n);
    }
    free_listing(&l);
    free(c.p); free(rec_.p); free(b.p);
}

/* ---- hostile ------------------------------------------------------------------------------------------------------ */

static int count_member(void *user, const vg_member *m) { (void)m; ++*(size_t *)user; return VG_OK; }

/* random damage to a file: decode refuses or makes it again exactly; list never crashes */
static void fuzz_file(const char *label, const ptest_buf *a, int rounds)
{
    unsigned char *b = malloc(a->n);
    int bad = 0, decoded = 0;
    for (int i = 0; i < rounds; ++i) {
        memcpy(b, a->p, a->n);
        size_t n = a->n;
        int kind = (int)(rnd() % 3);
        if (kind == 0) n = 24 + (size_t)(rnd() % (a->n - 24));
        else for (int k = 0; k < 1 + (int)(rnd() % 4); ++k) {
            size_t at = rnd() % a->n;
            if (kind == 1) { at = (at / 4) * 4; if (at + 4 <= a->n) p32(b + at, (uint32_t)rnd() >> (rnd() % 32)); }   /* a 32-bit field */
            else b[at] ^= (unsigned char)(1 + rnd() % 255);
        }
        ptest_mem m;
        vg_reader r = ptest_reader(&m, b, n);
        char err[256];
        size_t cnt = 0;
        (void)P->list(&r, count_member, &cnt, err, sizeof err);
        ptest_buf c, rec;
        if (do_decode(b, n, &c, &rec, err) == VG_OK) {
            decoded++;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            unsigned char *o = malloc(n ? n : 1);
            if (!e || P->encode(e, 0, o, n, err, sizeof err) != VG_OK || memcmp(o, b, n) != 0) bad++;
            if (e) P->encoder_close(e);
            free(o);
        }
        free(c.p); free(rec.p);
    }
    CHECK(bad == 0);
    fprintf(stderr, "  %s: %d of %d damaged files decoded (each made again exactly), %d did not round-trip\n", label, decoded, rounds, bad);
    free(b);
}

/* random damage to a record: the encoder refuses, or gives bytes (maybe others), never a crash */
static void fuzz_record(const char *label, const ptest_buf *a, int rounds)
{
    ptest_buf c, r;
    char err[256];
    if (do_decode(a->p, a->n, &c, &r, err) != VG_OK) { CHECK(0); return; }
    unsigned char *rb = malloc(r.n), *o = malloc(a->n), *cb = malloc(c.n);
    int refused = 0;
    for (int i = 0; i < rounds; ++i) {
        memcpy(rb, r.p, r.n);
        memcpy(cb, c.p, c.n);
        size_t rn = r.n;
        if (i % 5 == 0) rn = (size_t)(rnd() % r.n);
        else if (i % 7 == 0) { size_t at = rnd() % c.n; cb[at] ^= (unsigned char)(1 + rnd() % 255); }   /* the content instead */
        else for (int k = 0; k < 1 + (int)(rnd() % 3); ++k) {
            size_t at = i % 2 ? r.n - 1 - (size_t)(rnd() % (r.n < 400 ? r.n : 400)) : (size_t)(rnd() % r.n);
            rb[at] ^= (unsigned char)(1 + rnd() % 255);
        }
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, cb, c.n), rr = ptest_reader(&rm, rb, rn);
        uint64_t sz = P->encoded_size(&cr, &rr, err, sizeof err);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        if (!e) { refused++; continue; }
        if (sz != UINT64_MAX && sz <= a->n) (void)P->encode(e, 0, o, (size_t)sz, err, sizeof err);
        for (int k = 0; k < 20 && sz != UINT64_MAX && sz; ++k) {
            uint64_t at = rnd() % sz;
            size_t n = (size_t)(rnd() % 5000) + 1;
            if (n > sz - at) n = (size_t)(sz - at);
            if (n <= a->n) (void)P->encode(e, at, o, n, err, sizeof err);
        }
        P->encoder_close(e);
    }
    fprintf(stderr, "  %s: %d of %d damaged records refused at open\n", label, refused, rounds);
    CHECK(refused > rounds / 4);
    free(rb); free(o); free(cb); free(c.p); free(r.p);
}

static void hostile(void)
{
    SC = 40;
    ptest_buf a = make_tes4(24, 1);
    fuzz_file("TES4/24", &a, 500);
    fuzz_record("TES4/24", &a, 300);
    ptest_buf o = make_tes4(20, 0);
    fuzz_file("TES4/20", &o, 300);
    SC = 1;
    ptest_buf t = make_tes3();
    fuzz_file("TES3", &t, 300);
    fuzz_record("TES3", &t, 200);
    char err[256];
    /* a compressed record whose stream makes more than it states: the file is refused, not mislisted */
    {
        HS = 24;
        ptest_buf b = { 0 }, d = { 0 };
        unsigned char hedr[12] = { 0 };
        sub(&d, "HEDR", hedr, 12);
        rec(&b, "TES4", 0, 0, d.p, d.n);
        size_t at = zrec(&b, "WEAP", 1, TEXT, 3000, Z9);
        p32(b.p + at + 24, 100);                     /* states 100 of 3000 */
        ptest_buf c, r;
        CHECK(do_decode(b.p, b.n, &c, &r, err) == VG_ERR && strstr(err, "stated"));
        free(c.p); free(r.p);
        /* and one whose stream does not inflate */
        p32(b.p + at + 24, 3000);
        b.p[at + 24 + 4 + 2] ^= 0xFF;
        b.p[at + 24 + 4 + 3] ^= 0xFF;
        CHECK(do_decode(b.p, b.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p); free(b.p); free(d.p);
    }
    /* a compressed record stating far more than any deflate stream of its length makes: kept as it is (a fallback), never
     * listed or decoded at its stated size */
    {
        HS = 24;
        ptest_buf b = { 0 }, d = { 0 };
        unsigned char hedr[12] = { 0 };
        sub(&d, "HEDR", hedr, 12);
        rec(&b, "TES4", 0, 0, d.p, d.n);
        size_t at = zrec(&b, "WEAP", 1, TEXT, 300, Z9);
        p32(b.p + at + 24, 100000000);
        listing l;
        CHECK(do_list(b.p, b.n, &l, err) == VG_OK);
        const lmember *m = find_member(&l, "WEAP_00000001");
        CHECK(m && m->size == g32(b.p + at + 4) + 24u);
        free_listing(&l);
        ptest_buf c, r;
        CHECK(round_trip("overstated", b.p, b.n, &c, &r, 20));
        rstats st = record_stats(&r);
        CHECK(st.fallback == 1 && st.zrecs == 0 && c.n == b.n);
        free(c.p); free(r.p); free(b.p); free(d.p);
    }
    /* not plugin files */
    {
        unsigned char x[64];
        memset(x, 0, sizeof x);
        memcpy(x, "TES4SAVEGAME", 12);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x, sizeof x);
        CHECK(P->recognise(&r) == 0);
        memcpy(x, "TES4", 4); p32(x + 4, 1000); memcpy(x + 24, "HEDR", 4);     /* a header past the end */
        CHECK(P->recognise(&r) == 0);
        p32(x + 4, 20);
        CHECK(P->recognise(&r) == 1);
        listing l;
        CHECK(do_list(x, sizeof x, &l, err) == VG_OK);
        free_listing(&l);
    }
    /* groups nested deeper than the plugin follows: the rest is a gap, and the file still round-trips */
    {
        HS = 24;
        ptest_buf b = { 0 }, d = { 0 };
        unsigned char hedr[12] = { 0 };
        sub(&d, "HEDR", hedr, 12);
        rec(&b, "TES4", 0, 0, d.p, d.n);
        size_t gs[40];
        for (int i = 0; i < 40; ++i) gs[i] = gopen(&b, (uint32_t)i, 6);
        rec(&b, "REFR", 0, 77, TEXT, 10);
        for (int i = 39; i >= 0; --i) gend(&b, gs[i]);
        ptest_buf c, r;
        CHECK(round_trip("deep", b.p, b.n, &c, &r, 50));
        rstats s = record_stats(&r);
        CHECK(s.gaps == 1 && s.groups == 32);
        free(c.p); free(r.p); free(b.p); free(d.p);
    }
    free(a.p); free(o.p); free(t.p);
}

/* ---- real files --------------------------------------------------------------------------------------------------- */

static void hash128(const unsigned char *p, size_t n, uint64_t *h1, uint64_t *h2)
{
    uint64_t a = 0xcbf29ce484222325ull, b = 0x9E3779B97F4A7C15ull ^ n;
    for (size_t i = 0; i < n; ++i) {
        a = (a ^ p[i]) * 0x100000001b3ull;
        b = (b + p[i] + 1) * 0xff51afd7ed558ccdull;
        b ^= b >> 29;
    }
    *h1 = a;
    *h2 = b;
}

static void real_file(const char *path, FILE *dump)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    listing l;
    char err[256];
    double t0 = now();
    int lok = do_list_fn(a, n, &l, err, collect_fast) == VG_OK;
    double t_list = now() - t0;
    CHECK(lok && l.order_ok);
    if (!lok) fprintf(stderr, "  %s: list: %s\n", path, err);
    if (round_trip(path, a, n, &c, &r, 200)) {
        rstats s = record_stats(&r);
        uint64_t files = 0, dirs = 0, bytes = 0;
        for (size_t i = 0; i < l.n; ++i) { if (l.m[i].kind == VG_FILE) { files++; bytes += l.m[i].size; } else dirs++; }
        CHECK(bytes == c.n && files == s.recs + s.zrecs);
        double mb = (double)n / 1e6;
        fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu (%.3f%%); %llu members (%llu records: %llu compressed - family %llu, model %llu, tokens %llu; %llu fallbacks), %llu folders (%llu groups), %llu gaps (%llu bytes); list %.1f MB/s, decode %.1f MB/s, rebuild %.1f MB/s\n",
                path, n, c.n, r.n, 100.0 * (double)r.n / (double)n, (unsigned long long)files, (unsigned long long)(s.recs + s.zrecs),
                (unsigned long long)s.zrecs, (unsigned long long)s.zfam, (unsigned long long)s.zmodel, (unsigned long long)s.ztok,
                (unsigned long long)s.fallback, (unsigned long long)dirs, (unsigned long long)s.groups, (unsigned long long)s.gaps,
                (unsigned long long)s.gap_bytes, mb / t_list, mb / t_dec, mb / t_enc);
        if (dump)
            for (size_t i = 0; i < l.n; ++i) {
                if (l.m[i].kind != VG_FILE) continue;
                uint64_t h1, h2;
                hash128(c.p + l.m[i].at, (size_t)l.m[i].size, &h1, &h2);
                fprintf(dump, "%016llx%016llx\t%llu\t%s\t%s\n", (unsigned long long)h1, (unsigned long long)h2, (unsigned long long)l.m[i].size, path, l.m[i].path);
            }
    }
    free_listing(&l);
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ESP", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    if (argc == 1) {
        fprintf(stderr, "TES4, 24-byte headers\n");
        case_tes4(24, 0);
        case_tes4(24, 1);
        fprintf(stderr, "TES4, 20-byte headers (Oblivion)\n");
        case_tes4(20, 0);
        case_tes4(20, 1);
        fprintf(stderr, "TES3\n");
        case_tes3(0);
        case_tes3(1);
        fprintf(stderr, "many records, many blocks\n");
        case_many();
        fprintf(stderr, "hostile files and records\n");
        hostile();
    }
    const char *dp = getenv("ESP_DUMP");
    FILE *dump = dp && argc > 1 ? fopen(dp, "a") : NULL;
    for (int i = 1; i < argc; ++i) real_file(argv[i], dump);
    if (dump) fclose(dump);
    free(TEXT); free(RAND); free(MIXED);
    return PTEST_DONE();
}
