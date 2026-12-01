/* test_rff.c - the RFF plugin, version 1: Blood's resource files of version 3 (enciphered directory) and 2 (plain) made
 * here decode to their files' plain bytes (a file flagged 0x10 deciphered: its first 256 bytes, or fewer) and are made
 * again bit for bit from content + record; the record keeps the header, the directory, the gaps and the bytes after the
 * last file, and nothing of the files; members are NAME.TYPE (duplicates ~2), two entries of one range share one piece;
 * overlapping files, a file past the end and damaged files and records are refused or read without a crash.
 *
 * Extra arguments are real RFFs to round-trip too (read only), with their record sizes reported.
 */
#include "psimple.h"

static const vg_plugin *P;

typedef struct rfile { const char *name, *type; const unsigned char *data; size_t n; unsigned flags; size_t gap; int share; } rfile;

/* Blood's cipher: byte i XOR the low byte of (key + i) >> 1, over 16 bits */
static void cipher(unsigned char *p, size_t n, unsigned key) { for (size_t i = 0; i < n; ++i) p[i] ^= (unsigned char)(((key + i) & 0xFFFF) >> 1); }

/* share >= 0: the entry takes file `share`'s range */
static void make_rff(ptest_buf *b, unsigned version, const rfile *f, size_t n, size_t trailer_gap)
{
    memset(b, 0, sizeof *b);
    b_put(b, "RFF\x1A", 4);
    b_u16(b, version);
    b_u16(b, 0);
    b_u32(b, 0);
    b_u32(b, (uint32_t)n);
    b_put(b, "0123456789abcdef", 16);
    uint32_t *at = calloc(n + 1, sizeof *at);
    for (size_t i = 0; i < n; ++i) {
        if (f[i].share >= 0) { at[i] = at[f[i].share]; continue; }
        for (size_t g = 0; g < f[i].gap; ++g) b_u8(b, 0xC0 + (unsigned)g);
        at[i] = (uint32_t)b->n;
        size_t s = b->n;
        b_put(b, f[i].data, f[i].n);
        if (f[i].flags & 0x10) cipher(b->p + s, f[i].n < 256 ? f[i].n : 256, 0);
    }
    b_zeros(b, trailer_gap);
    uint32_t dir = (uint32_t)b->n;
    p32(b->p + 8, dir);
    for (size_t i = 0; i < n; ++i) {
        size_t s = f[i].share >= 0 ? (size_t)f[i].share : i;
        b_zeros(b, 16);
        b_u32(b, at[i]);
        b_u32(b, (uint32_t)f[s].n);
        b_put(b, "\x01\x02\x03\x04\x05\x06\x07\x08", 8);
        b_u8(b, f[i].flags);
        b_name(b, f[i].type, 3);
        b_name(b, f[i].name, 8);
        b_u32(b, (uint32_t)(1000 + i));
    }
    if ((version >> 8) == 3) cipher(b->p + dir, b->n - dir, (dir + (version & 0xFF) * dir) & 0xFFFF);
    free(at);
}

static size_t record_gaps(const ptest_buf *r) { return r->n; }

static void case_rff(unsigned version)
{
    unsigned char *t = ps_bytes(70000, 0), *r = ps_bytes(9000, 1);
    rfile f[] = {
        { "COPYRITE", "TXT", (const unsigned char *)"(c) 1997 Monolith", 17, 0x01, 0, -1 },
        { "MOUSE1", "QBM", t, 134, 0x14, 3, -1 },          /* enciphered, shorter than 256 */
        { "LOGO", "WAV", r, 9000, 0x10, 0, -1 },            /* enciphered: its first 256 bytes */
        { "LOGO", "WAV", t + 1000, 20000, 0x00, 57, -1 },   /* a duplicate name, after a gap */
        { "ALIAS", "WAV", NULL, 0, 0x10, 0, 2 },            /* LOGO.WAV's range again */
        { "EMPTY", "", NULL, 0, 0x00, 0, -1 },
        { "FULLNAME", "SEQ", t + 30000, 256, 0x10, 0, -1 }, /* exactly 256: all of it enciphered */
    };
    ptest_buf b, c, rec;
    make_rff(&b, version, f, 7, 11);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    if (ps_round_trip(P, version == 0x200 ? "rff v2" : "rff v3", b.p, b.n, &c, &rec, 60)) {
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
        CHECK(L.order_ok && L.parents_ok && L.n == 7);
        CHECK(ps_member_is(&L, "COPYRITE.TXT", c.p, "(c) 1997 Monolith", 17));
        CHECK(ps_member_is(&L, "MOUSE1.QBM", c.p, t, 134));
        CHECK(ps_member_is(&L, "LOGO.WAV", c.p, r, 9000));
        CHECK(ps_member_is(&L, "LOGO.WAV~2", c.p, t + 1000, 20000));
        CHECK(ps_member_is(&L, "ALIAS.WAV", c.p, r, 9000));
        CHECK(ps_member_is(&L, "EMPTY", c.p, NULL, 0));
        CHECK(ps_member_is(&L, "FULLNAME.SEQ", c.p, t + 30000, 256));
        for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].where == VG_IN_CONTENT);
        ps_free_listing(&L);
        /* the content is the files' plain bytes, each piece once; the record the rest and its index */
        CHECK(c.n == 17 + 134 + 9000 + 20000 + 256);
        CHECK(record_gaps(&rec) < 40 + 30 + 32 + 3 + 57 + 11 + 48 * 7 + 1);
        ps_hostile_record(P, &c, &rec, b.n, 60, 400);
        free(c.p);
        free(rec.p);
    }
    ps_hostile_container(P, b.p, b.n, 32, 150);
    /* refused: a file past the end; two files overlapping */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    unsigned dir = (unsigned)b.n - 48 * 7, key = (dir + (version & 0xFF) * dir) & 0xFFFF;
    if ((version >> 8) == 3) cipher(x + dir, 48 * 7, key);
    p32(x + dir + 48 * 3 + 20, 1u << 30);
    if ((version >> 8) == 3) cipher(x + dir, 48 * 7, key);
    char err[256] = "";
    CHECK(ps_decode(P, x, b.n, &c, &rec, err) == VG_ERR && strstr(err, "past"));
    free(c.p); free(rec.p);
    memcpy(x, b.p, b.n);
    if ((version >> 8) == 3) cipher(x + dir, 48 * 7, key);
    p32(x + dir + 48 * 3 + 20, 20000 + 100);   /* LOGO.WAV~2 now runs into FULLNAME.SEQ */
    if ((version >> 8) == 3) cipher(x + dir, 48 * 7, key);
    CHECK(ps_decode(P, x, b.n, &c, &rec, err) == VG_ERR && strstr(err, "overlaps"));
    free(c.p); free(rec.p);
    free(x);
    free(b.p);
    free(t);
    free(r);
}

static void case_not(void)
{
    unsigned char h[32] = { 'R', 'F', 'F', 0x1A, 0x00, 0x01, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0 };
    CHECK(ps_recognise(P, h, 32) == 0);   /* version 1 */
    h[5] = 3;
    CHECK(ps_recognise(P, h, 32) == 1);   /* an empty RFF */
    ptest_buf c, rec;
    CHECK(ps_round_trip(P, "empty rff", h, 32, &c, &rec, 4));
    CHECK(c.n == 0);
    free(c.p); free(rec.p);
    h[12] = 1;                            /* one entry: no room for it */
    CHECK(ps_recognise(P, h, 32) == 0);
    h[3] = 0x1B;
    CHECK(ps_recognise(P, h, 32) == 0);
    CHECK(ps_recognise(P, h, 31) == 0);
}

static void real_rff(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 50)) {
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.order_ok);
        fprintf(stderr, "  %s: %zu bytes, %zu files, content %zu, record %zu (%.3f%%)\n", path, n, L.n, c.n, r.n, 100.0 * (double)r.n / (double)n);
        ps_free_listing(&L);
    }
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RFF", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "RFF version 3 (enciphered directory)\n");
    case_rff(0x301);
    fprintf(stderr, "RFF version 2\n");
    case_rff(0x200);
    fprintf(stderr, "what is not an RFF; an empty one\n");
    case_not();
    for (int i = 1; i < argc; ++i) real_rff(argv[i]);
    return PTEST_DONE();
}
