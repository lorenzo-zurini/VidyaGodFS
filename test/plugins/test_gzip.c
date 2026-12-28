/* test_gzip.c - the GZIP plugin, versions 1 and 2: gzip files made here with zlib (one member; FEXTRA, FNAME, FCOMMENT and
 * FHCRC; several members at several levels; Frostpunk's OPEN members, each a zlib stream ended by a sync flush and never
 * finished; a full flush every so many bytes; an empty member; a stream zlib does not make (stored blocks of odd sizes:
 * the token fallback); a trailer that is not the content's; tails of zeros and of junk; a trailer the file ends inside)
 * decode to their bytes and are made again bit for bit from content + record, at any offset. Damaged files and records
 * are refused or read without a crash.
 *
 * VERSION 2 (no fallbacks): every case of version 1 that its zlib family makes exactly (one member, header fields,
 * several members and tails, open members, the refusals) is run again with version 2: same content, bit for bit, family
 * units only. Then version 2's own: members 7-Zip's Deflate made (by d7zx, whose streams test_d7zx.c checks against
 * 7-Zip's own binaries) at -mx5, -mx9 and -mx1, beside a zlib member and an open one, are kept as 7-Zip units of a few
 * bytes; a stream neither encoder makes (stored blocks of 777 bytes) refuses the file (version 1 keeps its tokens);
 * each version refuses the other's record, and version 2's encoder refuses a record whose unit is not exact.
 * GZIP_ONLY_V2=1 runs version 2's cases alone.
 *
 * Extra arguments are real gzip files to round-trip too (read only; GZIP_VERSION=2 for version 2): each one's members,
 * units (family, 7-Zip or tokens), record size and speeds are printed.
 */
#include "psimple.h"
#include "d7zx.h"
#include "dgofl.h"
#include "dizip.h"

#include <time.h>
#include <zlib.h>

static const vg_plugin *P, *P1;   /* (P: the version a case runs with; P1: version 1) */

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

typedef struct rstat { uint64_t members, family, tokens, x7, open, hdr_raw, tr_raw, tail_n, tail_mode, go, iz; } rstat;

static int rv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned c = p[(*i)++]; *v |= (uint64_t)(c & 127) << s; if (!(c & 128)) return 0; }
    return -1;
}

static int record_stats(const ptest_buf *r, rstat *st)
{
    memset(st, 0, sizeof *st);
    if (r->n < 40 || (memcmp(r->p + r->n - 40, "VGGZIPR1", 8) != 0 && memcmp(r->p + r->n - 40, "VGGZIPR2", 8) != 0 && memcmp(r->p + r->n - 40, "VGGZIPR3", 8) != 0)) return -1;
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
        if (getenv("GZ_KINDS")) fprintf(stderr, "  member %llu kind %u\n", (unsigned long long)m, r->p[rat]);
        if (r->p[rat] == 2) ++st->family; else if (r->p[rat] == 5) ++st->x7; else if (r->p[rat] == 6) ++st->go; else if (r->p[rat] == 7) ++st->iz; else { ++st->tokens; if (getenv("GZ_DEBUG")) fprintf(stderr, "  member %llu: unit kind %u, %llu bytes, decoded %llu, stream %llu\n", (unsigned long long)m, r->p[rat], (unsigned long long)un, (unsigned long long)usize, (unsigned long long)used); }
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
    ps_hostile_container(P, b.p, b.n, b.n, P->version >= 2 ? 12 : 150);   /* (version 2 tries 7-Zip's settings on each damaged stream: fewer rounds) */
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
    ps_hostile_container(P, b.p, b.n, 64, P->version >= 2 ? 30 : 200);
    free(x); free(b.p); free(d);
}

/* ---- version 2 -------------------------------------------------------------------------------------------------- */

/* the content a d7zx encoder pulls, in order */
typedef struct mpull { const unsigned char *p; size_t n, at; } mpull;
static int mpull_fn(void *ctx, uint8_t *buf, size_t n)
{
    mpull *m = ctx;
    if (n > m->n - m->at) return -1;
    memcpy(buf, m->p + m->at, n);
    m->at += n;
    return 0;
}

/* the raw deflate stream 7-Zip's Deflate makes of d[0, n) with p */
static void deflate_7z(ptest_buf *b, const unsigned char *d, size_t n, const d7zx_params *p)
{
    mpull m = { d, n, 0 };
    d7zx *e = d7zx_new(p, n, mpull_fn, &m);
    for (;;) {
        const uint8_t *q;
        size_t k;
        if (!e || d7zx_more(e, &q, &k) <= 0) break;
        b_put(b, q, k);
    }
    d7zx_free(e);
}

/* a finished member whose stream 7-Zip's Deflate made with p */
static void member_7z(ptest_buf *b, const unsigned char *d, size_t n, const d7zx_params *p)
{
    header(b, 8, "seven.tar", NULL, 0);
    deflate_7z(b, d, n, p);
    trailer(b, d, n);
}

static void case_7zip2(void)
{
    size_t n = 200000;
    unsigned char *d = ps_bytes(n, 0), *rnd = ps_bytes(30000, 1);
    for (size_t i = 0; i < n; i += 997) d[i] = (unsigned char)ps_rnd();   /* (not one period: blocks of their own) */
    ptest_buf b = { 0 }, c, r, want = { 0 };
    d7zx_params p5, p9, p1;
    d7zx_level(5, &p5); d7zx_level(9, &p9); d7zx_level(1, &p1);
    member_7z(&b, d, n, &p5); b_put(&want, d, n);
    member_7z(&b, d + 1000, 60000, &p9); b_put(&want, d + 1000, 60000);
    member_7z(&b, rnd, 30000, &p1); b_put(&want, rnd, 30000);
    member(&b, d, 40000, 6); b_put(&want, d, 40000);
    member_7z(&b, d, 0, &p5);
    open_member(&b, d + 5000, 9000, 6, Z_SYNC_FLUSH, 9000); b_put(&want, d + 5000, 9000);
    CHECK(ps_round_trip(P, "7-Zip members", b.p, b.n, &c, &r, 80));
    CHECK(content_is(&c, want.p, want.n));
    rstat st;
    /* (version 3 tries Go (a stream ending as Go's do) and Paradox's Info-ZIP setting before 7-Zip's: a stream both make, such as an empty one, is not 7-Zip's unit there) */
    CHECK(record_stats(&r, &st) == 0 && st.members == 6 && st.x7 + st.iz + st.go + st.family == 6 && st.x7 >= 2 && st.family >= 2 && st.tokens == 0 && st.open == 1);
    if (P->version < 3) CHECK(st.x7 == 4 && st.family == 2);
    CHECK(r.n < 400);   /* parameters and sizes: no tokens */
    {
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, r.p, r.n);
        CHECK(P->record_kept && P->record_kept(&kr) == 0);   /* (record_kept: layout and parameters only) */
    }
    fprintf(stderr, "  7-Zip members: record %zu bytes for %zu\n", r.n, b.n);
    /* version 1 keeps 7-Zip's streams as emulation units or tokens: a record many times larger */
    ptest_buf c1, r1;
    CHECK(ps_round_trip(P1, "7-Zip members, version 1", b.p, b.n, &c1, &r1, 10));
    rstat st1;
    CHECK(record_stats(&r1, &st1) == 0 && st1.x7 == 0 && st1.tokens >= 3);   /* (version 1: emulation, model or token units) */
    {
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, r1.p, r1.n);
        uint64_t k1 = P1->record_kept ? P1->record_kept(&kr) : UINT64_MAX;
        CHECK(k1 > 0 && k1 != UINT64_MAX);   /* version 1's units are kept bytes */
        kr = ptest_reader(&km, r1.p, r1.n);
        CHECK(P->record_kept(&kr) == UINT64_MAX);   /* version 2 does not read version 1's record */
    }
    fprintf(stderr, "  version 1 kept them in a record of %zu bytes (%llu units not exact)\n", r1.n, (unsigned long long)st1.tokens);
    /* each version refuses the other's record */
    ptest_mem cm, rm;
    char err[256];
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
    CHECK(P1->encoder_open(&cr, &rr, err, sizeof err) == NULL && P1->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    rr1 = ptest_reader(&rm, r1.p, r1.n);
    CHECK(P->encoder_open(&cr, &rr1, err, sizeof err) == NULL && strstr(err, P->version == 3 ? "GZIP 3" : "GZIP 2"));
    /* a version 2 record whose first 7-Zip unit is relabelled as tokens (kind 1): refused at open */
    {
        uint64_t ia = 0;
        for (int k = 0; k < 8; ++k) ia |= (uint64_t)r.p[r.n - 40 + 24 + k] << (8 * k);
        size_t hn = 10 + strlen("seven.tar") + 1;   /* the first member's header, then its unit */
        CHECK(r.p[hn] == 5);
        r.p[hn] = 1;
        rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && (strstr(err, "family and 7-Zip") || P->version == 3));
        r.p[hn] = 5;
        (void)ia;
    }
    ps_hostile_record(P, &c, &r, b.n, r.n, 300);
    free(c.p); free(r.p); free(c1.p); free(r1.p);
    free(want.p); free(b.p); free(d); free(rnd);
}

/* a stream neither the family nor 7-Zip makes: version 2 refuses the file */
static void case_refused2(void)
{
    size_t n = 20000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    char err[512] = "";
    member(&b, d, 5000, 6);
    stored_member(&b, d, n);
    CHECK(ps_decode(P, b.p, b.n, &c, &r, err) == VG_ERR && strstr(err, "7-Zip"));
    free(c.p); free(r.p);
    CHECK(ps_decode(P1, b.p, b.n, &c, &r, err) == VG_OK);   /* (version 1: its tokens) */
    free(c.p); free(r.p);
    /* 7-Zip at a setting decode does not try (40 fast bytes, 36 cycles) */
    b.n = 0;
    d7zx_params p = { 1, 40, 1, 36 };
    member_7z(&b, d, n, &p);
    CHECK(ps_decode(P, b.p, b.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    free(b.p); free(d);
}

/* ---- version 3: Go's and Info-ZIP's (GNU gzip's) deflate ---------------------------------------------------------- */

static void member_iz(ptest_buf *b, const unsigned char *d, size_t n, dizip_params p)
{
    header(b, 8, "gnu.tar", NULL, 0);
    mpull m = { d, n, 0 };
    dizip *e = dizip_new(&p, n, NULL, mpull_fn, &m);
    for (;;) { const uint8_t *q; size_t k; if (!e || dizip_more(e, &q, &k) <= 0) break; b_put(b, q, k); }
    dizip_free(e);
    trailer(b, d, n);
}
static void member_go(ptest_buf *b, const unsigned char *d, size_t n, int level)
{
    header(b, 8, "go.tar", NULL, 0);
    mpull m = { d, n, 0 };
    dgofl *e = dgofl_new(level, n, mpull_fn, &m);
    for (;;) { const uint8_t *q; size_t k; if (!e || dgofl_more(e, &q, &k) <= 0) break; b_put(b, q, k); }
    dgofl_free(e);
    trailer(b, d, n);
}

static void case_v3(const vg_plugin *P2)
{
    size_t n = 200000;
    unsigned char *d = malloc(n);
    static const char *const W[] = { "gnu ", "gzip ", "info ", "zip ", "lazy ", "match\n", "go ", "flate ", "tar, ", "deflate. " };
    for (size_t i = 0; i < n;) { const char *w = W[ps_rnd() % 10]; while (*w && i < n) d[i++] = (unsigned char)*w++; }
    ptest_buf b = { 0 }, c, r, want = { 0 };
    dizip_params gnu6 = { 6, 15, 15, 0, 0, 0, 0 }, gnu9 = { 9, 15, 15, 0, 0, 0, 0 }, pdx = { 5, 14, 14, 1, 0, 0, 0 };
    member_iz(&b, d, n, gnu6); b_put(&want, d, n);                   /* gzip -6 */
    member_iz(&b, d + 3000, 70000, gnu9); b_put(&want, d + 3000, 70000);
    member_iz(&b, d + 9000, 90000, pdx); b_put(&want, d + 9000, 90000);
    dizip_params wise = { 3, 15, 15, 1, 0, 0, 1 };   /* (lazy at level 3: no zlib setting makes it) */
    member_iz(&b, d + 20000, 80000, wise); b_put(&want, d + 20000, 80000);
    member_go(&b, d, 120000, 6); b_put(&want, d, 120000);
    member(&b, d, 40000, 6); b_put(&want, d, 40000);
    CHECK(ps_round_trip(P, "GNU gzip, Info-ZIP and Go members", b.p, b.n, &c, &r, 80));
    CHECK(content_is(&c, want.p, want.n));
    rstat st;
    /* (the zlib family's zlib 1.0 engines also make Info-ZIP's default streams: those stay family units) */
    CHECK(record_stats(&r, &st) == 0 && st.members == 6 && st.go == 1 && st.family + st.iz == 5 && st.iz >= 1 && st.tokens == 0);
    CHECK(r.n < 300);
    ptest_mem km;
    vg_reader kr = ptest_reader(&km, r.p, r.n);
    CHECK(P->record_kept && P->record_kept(&kr) == 0);
    fprintf(stderr, "  record %zu bytes for %zu (%llu Info-ZIP, %llu Go, %llu family units)\n", r.n, b.n, (unsigned long long)st.iz,
            (unsigned long long)st.go, (unsigned long long)st.family);
    /* version 2 refuses the file; neither version opens the other's record */
    char err[512] = "";
    ptest_buf c2, r2;
    CHECK(ps_decode(P2, b.p, b.n, &c2, &r2, err) == VG_ERR);
    free(c2.p); free(r2.p);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P2->encoder_open(&cr, &rr, err, sizeof err) == NULL && P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    /* an Info-ZIP unit relabelled as tokens: refused at open */
    {
        size_t hn = 10 + strlen("gnu.tar") + 1;
        unsigned char k0 = r.p[hn];
        CHECK(k0 == 7 || k0 == 2);
        r.p[hn] = 1;
        rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        r.p[hn] = k0;
    }
    ps_hostile_record(P, &c, &r, b.n, r.n, 200);
    free(c.p); free(r.p); free(want.p); free(b.p); free(d);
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
    P1 = vg_plugin_find("GZIP", 1);
    const vg_plugin *P2 = vg_plugin_find("GZIP", 2);
    CHECK(P1 != NULL && P2 != NULL);
    if (!P1 || !P2) return PTEST_DONE();
    CHECK(P2->nsides == 0 && P2->decode && P2->encoder_open);
    P = getenv("GZIP_VERSION") && atoi(getenv("GZIP_VERSION")) == 2 ? P2 : P1;
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_gzip(argv[i]); return PTEST_DONE(); }
    if (getenv("GZIP_ONLY_V2")) goto v2;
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
v2:
    /* version 2: version 1's exact cases again, then its own */
    P = P2;
    fprintf(stderr, "version 2: one member\n");
    case_one();
    fprintf(stderr, "version 2: header fields\n");
    case_header_fields();
    fprintf(stderr, "version 2: several members, tails\n");
    case_members();
    fprintf(stderr, "version 2: open members\n");
    case_open();
    fprintf(stderr, "version 2: refused\n");
    case_refused();
    fprintf(stderr, "version 2: 7-Zip's members\n");
    case_7zip2();
    fprintf(stderr, "version 2: a stream neither encoder makes\n");
    case_refused2();
    /* version 3: version 2's exact cases again, then its own */
    P = vg_plugin_find("GZIP", 3);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "version 3: one member, header fields, members, open members, refused\n");
    case_one();
    case_header_fields();
    case_members();
    case_open();
    case_refused();
    fprintf(stderr, "version 3: 7-Zip's members\n");
    case_7zip2();
    fprintf(stderr, "version 3: GNU gzip's, Info-ZIP's and Go's members\n");
    case_v3(P2);
    return PTEST_DONE();
}
