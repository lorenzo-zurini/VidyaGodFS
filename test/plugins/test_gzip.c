/* test_gzip.c - the GZIP plugin, version 1: gzip files made here with zlib (one member; FEXTRA, FNAME, FCOMMENT and
 * FHCRC; several members at several levels; Frostpunk's OPEN members, each a zlib stream ended by a sync flush and never
 * finished; a full flush every so many bytes; an empty member; a stream zlib does not make (stored blocks of odd sizes:
 * the token fallback); a trailer that is not the content's; tails of zeros and of junk; a trailer the file ends inside)
 * decode to their bytes and are made again bit for bit from content + record, at any offset. Damaged files and records
 * are refused or read without a crash.
 *
 * Extra arguments are real gzip files to round-trip too (read only): each one's members, units (family or tokens),
 * record size and speeds are printed.
 */
#include "psimple.h"

#include <time.h>
#include <zlib.h>

static const vg_plugin *P;

/* ---- making gzip files -------------------------------------------------------------------------------------------- */

/* a raw deflate stream of d[0, n) by zlib: flush Z_FINISH (finished), or Z_SYNC_FLUSH / Z_FULL_FLUSH every `every`
 * bytes and at the end, then left open (finish 0) or finished (finish 1) */
static void deflate_raw(ptest_buf *b, const unsigned char *d, size_t n, int level, int flush, size_t every, int finish)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    unsigned char out[65536];
    size_t at = 0;
    do {
        size_t k = flush == Z_FINISH ? n : (n - at < every ? n - at : every);
        z.next_in = (unsigned char *)d + at;
        z.avail_in = (uInt)k;
        at += k;
        int f = flush == Z_FINISH ? Z_FINISH : flush;
        do {
            z.next_out = out;
            z.avail_out = sizeof out;
            deflate(&z, f);
            b_put(b, out, sizeof out - z.avail_out);
        } while (z.avail_out == 0);
    } while (at < n);
    if (flush != Z_FINISH && finish) {
        do {
            z.next_out = out;
            z.avail_out = sizeof out;
            deflate(&z, Z_FINISH);
            b_put(b, out, sizeof out - z.avail_out);
        } while (z.avail_out == 0);
    }
    deflateEnd(&z);
}

static void header(ptest_buf *b, unsigned flags, const char *name, const char *comment, unsigned xlen)
{
    size_t start = b->n;
    b_u8(b, 0x1f); b_u8(b, 0x8b); b_u8(b, 8); b_u8(b, flags);
    b_u32(b, 0x5f000000u); b_u8(b, 0); b_u8(b, 3);
    if (flags & 4) { b_u16(b, xlen); for (unsigned i = 0; i < xlen; ++i) b_u8(b, i * 7); }
    if (flags & 8) b_put(b, name, strlen(name) + 1);
    if (flags & 16) b_put(b, comment, strlen(comment) + 1);
    if (flags & 2) { uLong c = crc32(0, b->p + start, (uInt)(b->n - start)); b_u16(b, (unsigned)(c & 0xffff)); }
}

static void trailer(ptest_buf *b, const unsigned char *d, size_t n)
{
    b_u32(b, (uint32_t)crc32(0, d, (uInt)n));
    b_u32(b, (uint32_t)n);
}

/* a finished member of d[0, n) */
static void member(ptest_buf *b, const unsigned char *d, size_t n, int level)
{
    header(b, 0, NULL, NULL, 0);
    deflate_raw(b, d, n, level, Z_FINISH, 0, 1);
    trailer(b, d, n);
}

/* an open member: zlib's stream of d[0, n) flushed (every `every` bytes and at the end) and never finished */
static void open_member(ptest_buf *b, const unsigned char *d, size_t n, int level, int flush, size_t every)
{
    b_u8(b, 0x1f); b_u8(b, 0x8b); b_u8(b, 8); b_u8(b, 0); b_u32(b, 0); b_u8(b, 0); b_u8(b, 0);
    deflate_raw(b, d, n, level, flush, every, 0);
}

/* stored blocks of 777 bytes (zlib never makes these): the token fallback */
static void stored_member(ptest_buf *b, const unsigned char *d, size_t n)
{
    header(b, 0, NULL, NULL, 0);
    for (size_t at = 0;;) {
        size_t k = n - at < 777 ? n - at : 777;
        int last = at + k == n;
        b_u8(b, last ? 1 : 0);
        b_u16(b, (unsigned)k); b_u16(b, (unsigned)(~k & 0xffff));
        b_put(b, d + at, k);
        at += k;
        if (last) break;
    }
    trailer(b, d, n);
}

/* ---- reading the record (its index, as gzip.c writes it), for the counts the tests and reports want --------------- */

typedef struct rstat { uint64_t members, family, tokens, open, hdr_raw, tr_raw, tail_n, tail_mode; } rstat;

static int rv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned c = p[(*i)++]; *v |= (uint64_t)(c & 127) << s; if (!(c & 128)) return 0; }
    return -1;
}

static int record_stats(const ptest_buf *r, rstat *st)
{
    memset(st, 0, sizeof *st);
    if (r->n < 40 || memcmp(r->p + r->n - 40, "VGGZIPR1", 8) != 0) return -1;
    const unsigned char *t = r->p + r->n - 40;
    uint64_t ia = 0, in = 0;
    for (int k = 0; k < 8; ++k) { ia |= (uint64_t)t[24 + k] << (8 * k); in |= (uint64_t)t[32 + k] << (8 * k); }
    const unsigned char *x = r->p + ia;
    size_t i = 0, n = (size_t)in;
    uint64_t nm, rat = 0;
    if (rv(x, n, &i, &nm)) return -1;
    st->members = nm;
    for (uint64_t m = 0; m < nm; ++m) {
        uint64_t hm, hn, used, usize, tr, op, un, ncp;
        if (rv(x, n, &i, &hm) || rv(x, n, &i, &hn) || rv(x, n, &i, &used) || rv(x, n, &i, &usize) || rv(x, n, &i, &tr) ||
            rv(x, n, &i, &op) || rv(x, n, &i, &un) || rv(x, n, &i, &ncp)) return -1;
        if (hm) { rat += hn; ++st->hdr_raw; }
        if (r->p[rat] == 2) ++st->family; else { ++st->tokens; if (getenv("GZ_DEBUG")) fprintf(stderr, "  member %llu: unit kind %u, %llu bytes, decoded %llu, stream %llu\n", (unsigned long long)m, r->p[rat], (unsigned long long)un, (unsigned long long)usize, (unsigned long long)used); }
        rat += un;
        if (tr == 1) { rat += 8; ++st->tr_raw; }
        st->open += op;
        for (uint64_t k = 0; k < ncp; ++k) { uint64_t v; for (int f = 0; f < 4; ++f) if (rv(x, n, &i, &v)) return -1; i += 2; }
    }
    if (rv(x, n, &i, &st->tail_n) || rv(x, n, &i, &st->tail_mode)) return -1;
    return 0;
}

/* ---- cases ---------------------------------------------------------------------------------------------------------- */

static int content_is(const ptest_buf *c, const unsigned char *d, size_t n) { return c->n == n && (n == 0 || memcmp(c->p, d, n) == 0); }

static void case_one(void)
{
    size_t n = 300000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    member(&b, d, n, 6);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_round_trip(P, "one member", b.p, b.n, &c, &r, 60));
    CHECK(content_is(&c, d, n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.members == 1 && st.family == 1 && st.tr_raw == 0 && st.tail_n == 0);
    CHECK(r.n < 200);   /* a setting, a check, sizes and CRCs: no tokens */
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1 && ps_member_is(&l, "data", c.p, d, n) && l.m[0].where == VG_IN_CONTENT);
    ps_free_listing(&l);
    free(c.p); free(r.p); free(b.p); free(d);
}

static void case_header_fields(void)
{
    size_t n = 50000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    header(&b, 2 | 4 | 8 | 16, "some/dir\\hello.txt", "a comment", 300);
    deflate_raw(&b, d, n, 9, Z_FINISH, 0, 1);
    trailer(&b, d, n);
    CHECK(ps_round_trip(P, "header fields", b.p, b.n, &c, &r, 40));
    CHECK(content_is(&c, d, n));
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1 && ps_member_is(&l, "hello.txt", c.p, d, n));
    ps_free_listing(&l);
    free(c.p); free(r.p); free(b.p);
    /* a name that leaves nothing after its last '/': "data"; a name with a control byte: %XX */
    b.p = NULL; b.n = b.cap = 0;
    header(&b, 8, "dir/", NULL, 0);
    deflate_raw(&b, d, 100, 6, Z_FINISH, 0, 1);
    trailer(&b, d, 100);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1 && strcmp(l.m[0].path, "data") == 0);
    ps_free_listing(&l);
    free(b.p);
    b.p = NULL; b.n = b.cap = 0;
    header(&b, 8, "a\tb", NULL, 0);
    deflate_raw(&b, d, 100, 6, Z_FINISH, 0, 1);
    trailer(&b, d, 100);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1 && strcmp(l.m[0].path, "a%09b") == 0);
    ps_free_listing(&l);
    free(b.p); free(d);
}

static void case_members(void)
{
    size_t n = 120000;
    unsigned char *d = ps_bytes(n, 0), *rnd = ps_bytes(40000, 1);
    ptest_buf b = { 0 }, c, r, want = { 0 };
    member(&b, d, 50000, 1); b_put(&want, d, 50000);
    member(&b, d + 50000, 70000, 9); b_put(&want, d + 50000, 70000);
    member(&b, rnd, 40000, 6); b_put(&want, rnd, 40000);
    member(&b, d, 0, 6);
    member(&b, d, 3000, 6); b_put(&want, d, 3000);
    b_zeros(&b, 1000);   /* a tail of zeros (a tape's padding) */
    CHECK(ps_round_trip(P, "members", b.p, b.n, &c, &r, 80));
    CHECK(content_is(&c, want.p, want.n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.members == 5 && st.family == 5 && st.tail_n == 1000 && st.tail_mode == 0);
    CHECK(st.hdr_raw == 1);   /* the same header four times over: kept once */
    size_t rn = r.n;
    free(c.p); free(r.p);
    /* a tail of junk: kept in the record */
    b.n -= 1000;
    b_put(&b, "this is no gzip member, just bytes after the last one", 54);
    CHECK(ps_round_trip(P, "junk tail", b.p, b.n, &c, &r, 40));
    CHECK(content_is(&c, want.p, want.n));
    CHECK(record_stats(&r, &st) == 0 && st.members == 5 && st.tail_n == 54 && st.tail_mode == 1 && r.n >= rn + 50);
    free(c.p); free(r.p);
    /* a member whose trailer the file ends inside: the last member, its bytes the tail */
    b.n -= 54;
    member(&b, d, 2000, 6);
    b.n -= 3;
    b_put(&want, d, 2000);
    CHECK(ps_round_trip(P, "cut trailer", b.p, b.n, &c, &r, 40));
    CHECK(content_is(&c, want.p, want.n));
    CHECK(record_stats(&r, &st) == 0 && st.members == 6 && st.tail_n == 5 && st.tail_mode == 1);
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, b.n, 150);
    free(want.p); free(b.p); free(d); free(rnd);
}

/* Frostpunk's data files: open members back to back */
static void case_open(void)
{
    size_t n = 400000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    size_t at = 0, k = 0;
    while (at < n) {
        size_t len = 1 + (size_t)(ps_rnd() % (k % 5 == 0 ? 60000 : 3000));
        if (len > n - at) len = n - at;
        open_member(&b, d + at, len, 6, Z_SYNC_FLUSH, len);
        at += len;
        ++k;
    }
    /* one flushed every 1000 bytes with full flushes, and one finished after its flush */
    open_member(&b, d, 9000, 6, Z_FULL_FLUSH, 1000);
    header(&b, 0, NULL, NULL, 0);
    deflate_raw(&b, d, 5000, 6, Z_SYNC_FLUSH, 5000, 1);
    trailer(&b, d, 5000);
    ptest_buf want = { 0 };
    b_put(&want, d, n); b_put(&want, d, 9000); b_put(&want, d, 5000);
    CHECK(ps_round_trip(P, "open members", b.p, b.n, &c, &r, 120));
    CHECK(content_is(&c, want.p, want.n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.members == k + 2 && st.open == k + 1 && st.family == k + 2 && st.tail_n == 0);
    fprintf(stderr, "  %llu open members: record %zu bytes for %zu\n", (unsigned long long)st.open, r.n, b.n);
    free(c.p); free(r.p);
    /* the file ends in an open member */
    b.n = 0;
    open_member(&b, d, 7000, 6, Z_SYNC_FLUSH, 7000);
    CHECK(ps_round_trip(P, "open at the end", b.p, b.n, &c, &r, 30));
    CHECK(content_is(&c, d, 7000));
    free(c.p); free(r.p);
    /* an open member, then junk: the stream ends at its flush, the junk is the tail */
    b_put(&b, "\x07junk junk junk", 15);
    CHECK(ps_round_trip(P, "open then junk", b.p, b.n, &c, &r, 30));
    CHECK(content_is(&c, d, 7000));
    CHECK(record_stats(&r, &st) == 0 && st.members == 1 && st.open == 1 && st.tail_n == 15 && st.tail_mode == 1);
    free(c.p); free(r.p);
    /* an open member, then a block that does not end on a byte (a fixed one of one literal, its last bits padded) and
     * the file's end: the member ends at the last byte boundary between blocks (its flush), the rest is the tail */
    b.n = 0;
    open_member(&b, d, 7000, 6, Z_SYNC_FLUSH, 7000);
    b_u8(&b, 0x02 | (0x15 << 3));           /* BFINAL 0, BTYPE 01; then 'x' (code 10101000, sent from its top bit) */
    b_u8(&b, 0);                            /* the code's last 3 bits (zeros), then end-of-block (7 zero bits), padding */
    b_u8(&b, 0);
    CHECK(ps_round_trip(P, "open, then an unaligned block", b.p, b.n, &c, &r, 30));
    CHECK(content_is(&c, d, 7000));
    CHECK(record_stats(&r, &st) == 0 && st.members == 1 && st.open == 1 && st.tail_n == 3 && st.tail_mode == 1);
    free(c.p); free(r.p);
    free(want.p); free(b.p); free(d);
}

static void case_fallback(void)
{
    size_t n = 20000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    stored_member(&b, d, n);
    member(&b, d, 5000, 6);
    /* a trailer that is not the content's */
    member(&b, d, 6000, 6);
    b.p[b.n - 6] ^= 0x40;
    CHECK(ps_round_trip(P, "fallback", b.p, b.n, &c, &r, 60));
    ptest_buf want = { 0 };
    b_put(&want, d, n); b_put(&want, d, 5000); b_put(&want, d, 6000);
    CHECK(content_is(&c, want.p, want.n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.members == 3 && st.tokens == 1 && st.family == 2 && st.tr_raw == 1);
    ps_hostile_record(P, &c, &r, b.n, r.n, 400);
    free(c.p); free(r.p); free(want.p); free(b.p); free(d);
}

static void case_refused(void)
{
    size_t n = 30000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    char err[256] = "";
    member(&b, d, n, 6);
    /* cut inside its one stream (one block: no boundary to end at) */
    CHECK(ps_decode(P, b.p, b.n / 2, &c, &r, err) == VG_ERR && strstr(err, "gzip"));
    free(c.p); free(r.p);
    listing l;
    CHECK(ps_list(P, b.p, b.n / 2, &l, err) == VG_ERR);
    ps_free_listing(&l);
    /* not gzip */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    x[2] = 7;
    CHECK(ps_recognise(P, x, b.n) == 0);
    x[2] = 8;
    x[3] = 0x20;
    CHECK(ps_recognise(P, x, b.n) == 0);
    x[3] = 8;   /* FNAME with no NUL in the file */
    memset(x + 10, 'a', b.n - 10);
    CHECK(ps_decode(P, x, b.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    CHECK(ps_recognise(P, b.p, 11) == 0);
    /* a stream that does not inflate */
    memcpy(x, b.p, b.n);
    x[10] = 0x07;   /* a last block of type 3 */
    CHECK(ps_decode(P, x, b.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    /* records: not this plugin's, content of the wrong size */
    CHECK(ps_round_trip(P, "refused", b.p, b.n, &c, &r, 10));
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n - 1), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "content"));
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    r.p[r.n - 40 + 3] = 'X';
    cr = ptest_reader(&cm, c.p, c.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "not a GZIP"));
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, 64, 200);
    free(x); free(b.p); free(d);
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static void real_gzip(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    char err[512] = "";
    double t0 = now();
    int ok = ps_decode(P, a, n, &c, &r, err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", path, err); free(a); free(c.p); free(r.p); return; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(n ? n : 1);
    int same = e && P->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) == 0;
    double t2 = now();
    CHECK(same);
    if (!e) fprintf(stderr, "  %s: encoder_open: %s\n", path, err);
    if (!same && e) {
        size_t d = 0;
        while (d < n && o[d] == a[d]) ++d;
        fprintf(stderr, "  %s: first difference at byte %zu (%s)\n", path, d, err);
    }
    /* and at random places */
    int rnd_ok = 1;
    for (int i = 0; e && i < 40 && rnd_ok && n; ++i) {
        uint64_t at = ps_rnd() % n;
        size_t k = (size_t)(ps_rnd() % 100000) + 1;
        if (k > n - at) k = (size_t)(n - at);
        rnd_ok = P->encode(e, at, o, k, err, sizeof err) == VG_OK && memcmp(o, a + at, k) == 0;
    }
    CHECK(rnd_ok);
    if (e) P->encoder_close(e);
    rstat st;
    record_stats(&r, &st);
    fprintf(stderr, "  %s: %s, %zu bytes, %llu members (%llu open), %llu family, %llu tokens, %llu raw trailers, tail %llu; content %zu, "
            "record %zu (%.3f%%); decode %.1f MB/s, rebuild %.1f MB/s\n", path, same && rnd_ok ? "BIT-EXACT" : "DIFFERS", n,
            (unsigned long long)st.members, (unsigned long long)st.open, (unsigned long long)st.family, (unsigned long long)st.tokens,
            (unsigned long long)st.tr_raw, (unsigned long long)st.tail_n, c.n, r.n, 100.0 * (double)r.n / (double)n,
            n / 1e6 / (t1 - t0), n / 1e6 / (t2 - t1));
    free(o); free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GZIP", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_gzip(argv[i]); return PTEST_DONE(); }
    fprintf(stderr, "one member\n");
    case_one();
    fprintf(stderr, "header fields\n");
    case_header_fields();
    fprintf(stderr, "several members, tails\n");
    case_members();
    fprintf(stderr, "open members\n");
    case_open();
    fprintf(stderr, "the token fallback, a raw trailer\n");
    case_fallback();
    fprintf(stderr, "refused\n");
    case_refused();
    return PTEST_DONE();
}
