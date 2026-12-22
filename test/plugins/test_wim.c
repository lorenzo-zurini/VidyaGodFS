/* test_wim.c - the WIM plugin: images made here (a lookup table, an uncompressed file resource, a compressed one (kept
 * and unlisted), a file of no data, a folder and a reparse point; the metadata uncompressed, or XPRESS-compressed by a
 * literal-only encoder written here; two images) list the uncompressed files by path and are made again bit for bit; a
 * split WIM is refused; damaged images and records never crash.
 *
 * Extra arguments are real .wim files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

extern const vg_plugin vg_plugin_wim;
static const vg_plugin *P = &vg_plugin_wim;
int vg_wim_unlisted(const vg_reader *c, uint64_t *n, char *err, size_t errlen);

static void le(unsigned char *p, uint64_t v, int n) { for (int i = 0; i < n; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void b_le(ptest_buf *b, uint64_t v, int n) { for (int i = 0; i < n; ++i) b_u8(b, (unsigned)(v >> (8 * i)) & 255); }
static void b_res(ptest_buf *b, uint64_t size, unsigned flags, uint64_t off, uint64_t orig) { b_le(b, size, 7); b_u8(b, flags); b_le(b, off, 8); b_le(b, orig, 8); }

/* a dentry: its name, attributes, children's offset, SHA-1 (NULL: zero) */
static void dentry(ptest_buf *m, const char *name, uint32_t attr, uint64_t sub, const unsigned char *sha)
{
    const size_t start = m->n, nl = strlen(name);
    b_zeros(m, 0x66 + 2 * nl + 2);
    unsigned char *d = m->p + start;
    le(d + 8, attr, 4);
    le(d + 16, sub, 8);
    if (sha) memcpy(d + 0x40, sha, 20);
    le(d + 0x64, 2 * nl, 2);
    for (size_t i = 0; i < nl; ++i) d[0x66 + 2 * i] = (unsigned char)name[i];
    while ((m->n - start) % 8) b_u8(m, 0);
    le(m->p + start, m->n - start, 8);
}

/* XPRESS as written here: code lengths that differ between neighbouring symbols (literals: even 8 bits, odd 10; matches:
 * even 9, odd 11), canonical codes, greedy matches of 3 to 17 bytes up to 4096 back (no extra length bytes), the bits
 * written high first into 16-bit little-endian words */
static void xpress_encode(ptest_buf *o, const unsigned char *d, size_t n)
{
    unsigned char len[512];
    for (int s = 0; s < 512; ++s) len[s] = s < 256 ? (s % 2 ? 10 : 8) : (s % 2 ? 11 : 9);
    for (int i = 0; i < 256; ++i) b_u8(o, (unsigned)(len[2 * i] | len[2 * i + 1] << 4));
    uint32_t code[512], next[16] = { 0 }, cnt[16] = { 0 }, c = 0;
    for (int s = 0; s < 512; ++s) cnt[len[s]]++;
    for (int l = 1; l <= 15; ++l) { c = (c + cnt[l - 1]) << 1; next[l] = c; }
    for (int s = 0; s < 512; ++s) code[s] = next[len[s]]++;
    uint64_t acc = 0;
    int nb = 0;
#define PUT(v, k) do { acc = acc << (k) | (uint64_t)(v); nb += (k); while (nb >= 16) { const unsigned w = (unsigned)(acc >> (nb - 16)) & 0xFFFF; b_u8(o, w & 255); b_u8(o, w >> 8); nb -= 16; } } while (0)
    for (size_t i = 0; i < n;) {
        size_t best = 0, dist = 0;
        for (size_t j = i > 4096 ? i - 4096 : 0; j < i; ++j) {
            size_t L = 0;
            while (L < 17 && i + L < n && d[j + L] == d[i + L]) ++L;
            if (L > best) { best = L; dist = i - j; }
        }
        if (best >= 3) {
            unsigned lg = 0;
            while ((2u << lg) <= dist) ++lg;
            const unsigned sym = 256 + (lg << 4) + (unsigned)(best - 3);
            PUT(code[sym], len[sym]);
            if (lg) PUT(dist - (1u << lg), lg);
            i += best;
        } else { PUT(code[d[i]], len[d[i]]); ++i; }
    }
    if (nb) { const unsigned w = (unsigned)(acc << (16 - nb)) & 0xFFFF; b_u8(o, w & 255); b_u8(o, w >> 8); }
#undef PUT
    b_u16(o, 0); b_u16(o, 0);
}

static const unsigned char SHA_A[20] = { 1, 2, 3 }, SHA_B[20] = { 4, 5, 6 }, SHA_C[20] = { 7, 8, 9 };

static ptest_buf image(const unsigned char *t, int xpress, int images, int parts)
{
    ptest_buf f = { 0 };
    b_zeros(&f, 208);
    /* a.txt's resource, uncompressed (300 bytes); b.bin's, "compressed" (kept as it is) */
    const uint64_t a_at = f.n;
    b_put(&f, t, 300);
    const uint64_t b_at = f.n;
    b_put(&f, t + 500, 77);
    const uint64_t c_at = f.n;   /* c.bin: flagged compressed, its sizes equal (a chunk table and data, not its bytes) */
    b_put(&f, t + 600, 50);
    /* metadata: security data (8 bytes: length 8, 0 entries), root, root's run, dir's run */
    ptest_buf m = { 0 };
    b_le(&m, 8, 4); b_le(&m, 0, 4);
    const size_t root = m.n;
    dentry(&m, "", 0x10, 0, NULL);
    const size_t run1 = m.n;
    dentry(&m, "a.txt", 0x20, 0, SHA_A);
    dentry(&m, "b.bin", 0x20, 0, SHA_B);
    dentry(&m, "c.bin", 0x20, 0, SHA_C);
    const size_t dir_at = m.n;
    dentry(&m, "dir", 0x10, 0, NULL);
    dentry(&m, "lnk", 0x400, 0, NULL);
    b_zeros(&m, 8);
    const size_t run2 = m.n;
    dentry(&m, "empty", 0x20, 0, NULL);
    b_zeros(&m, 8);
    le(m.p + root + 16, run1, 8);
    le(m.p + dir_at + 16, run2, 8);
    uint64_t meta_at[2], meta_n[2];
    for (int i = 0; i < images; ++i) {
        meta_at[i] = f.n;
        if (xpress) {
            ptest_buf x = { 0 };
            xpress_encode(&x, m.p, m.n);
            b_put(&f, x.p, x.n);
            meta_n[i] = x.n;
            free(x.p);
        } else { b_put(&f, m.p, m.n); meta_n[i] = m.n; }
    }
    /* the lookup table */
    const uint64_t lt_at = f.n;
    b_res(&f, 300, 0, a_at, 300); b_u16(&f, 1); b_u32(&f, 1); b_put(&f, SHA_A, 20);
    b_res(&f, 77, 4, b_at, 900); b_u16(&f, 1); b_u32(&f, 1); b_put(&f, SHA_B, 20);
    b_res(&f, 50, 4, c_at, 50); b_u16(&f, 1); b_u32(&f, 1); b_put(&f, SHA_C, 20);
    for (int i = 0; i < images; ++i) {
        b_res(&f, meta_n[i], 2 | (xpress ? 4 : 0), meta_at[i], m.n); b_u16(&f, 1); b_u32(&f, 1);
        unsigned char sh[20] = { 9, (unsigned char)i };
        b_put(&f, sh, 20);
    }
    const uint64_t lt_n = f.n - lt_at;
    const char *xml = "<\0W\0I\0M\0>\0";
    const uint64_t xml_at = f.n;
    b_put(&f, xml, 10);
    /* the header */
    memcpy(f.p, "MSWIM\0\0\0", 8);
    le(f.p + 8, 208, 4); le(f.p + 12, 0x10D00, 4); le(f.p + 16, xpress ? 0x20002 : 0, 4); le(f.p + 20, 32768, 4);
    le(f.p + 40, 1, 2); le(f.p + 42, (uint64_t)parts, 2); le(f.p + 44, (uint64_t)images, 4);
    ptest_buf h = { 0 };
    b_res(&h, lt_n, 2, lt_at, lt_n);
    b_res(&h, 10, 0, xml_at, 10);
    memcpy(f.p + 48, h.p, 48);
    free(h.p);
    free(m.p);
    return f;
}

static void one(const char *label, int xpress, int images)
{
    unsigned char *t = ps_bytes(1000, 0);
    ptest_buf f = image(t, xpress, images, 1), c, r;
    CHECK(ps_recognise(P, f.p, f.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, f.p, f.n, &l, err) == VG_OK);
    if (*err) fprintf(stderr, "  %s: %s\n", label, err);
    CHECK(l.order_ok && l.parents_ok);
    if (ps_round_trip(P, label, f.p, f.n, &c, &r, 60)) {
        const char *a = images > 1 ? "2/a.txt" : "a.txt", *e = images > 1 ? "1/dir/empty" : "dir/empty";
        CHECK(ps_member_is(&l, a, c.p, t, 300));
        CHECK(ps_member_is(&l, e, c.p, "", 0));
        CHECK(ps_find(&l, images > 1 ? "1/c.bin" : "c.bin") == NULL && ps_find(&l, images > 1 ? "1/b.bin" : "b.bin") == NULL && ps_find(&l, images > 1 ? "1/dir/lnk" : "dir/lnk") == NULL);
        CHECK(l.n == (images > 1 ? 2u * 4 : 3u));
        uint64_t un = 0;
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, f.p, f.n);
        CHECK(vg_wim_unlisted(&rr, &un, err, sizeof err) == VG_OK && un == 2u * (uint64_t)images);
        fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", label, f.n, c.n, r.n);
        ps_hostile_record(P, &c, &r, f.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, f.p, f.n, f.n, 300);
    free(f.p);
    free(t);
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &l, err) == VG_OK);
    if (ps_round_trip(P, path, a, n, &c, &r, 20)) {
        fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu, record %zu\n", path, n, l.n, c.n, r.n);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    free(a);
}

int main(int argc, char **argv)
{
    one("uncompressed metadata", 0, 1);
    one("XPRESS metadata", 1, 1);
    one("two images", 0, 2);
    /* a split WIM: refused */
    {
        unsigned char *t = ps_bytes(1000, 0);
        ptest_buf f = image(t, 0, 1, 2);
        listing l;
        char err[256] = "";
        CHECK(ps_list(P, f.p, f.n, &l, err) != VG_OK && strstr(err, "split"));
        ps_free_listing(&l);
        free(f.p); free(t);
    }
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
