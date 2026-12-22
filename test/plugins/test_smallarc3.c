/* test_smallarc3.c - the arc-small3 listed-only plugins of src/plugins/smallarc.c: PSTRP (versions 1 and 3), BLOXXBIN, XZWRAP
 * (its member decoded by XZ), AOECPN. Synthetic
 * files of each: members at their ranges (names, sizes, bytes), and what each must refuse (a stated size not the file's,
 * another version, entries of another size, overlapping files, a file inside the table, a name without its NULs, damage
 * anywhere: list refuses or lists ranges inside the file, never crashes). Then real files given on the command line,
 * each to the plugin that recognises it (read through a file, never whole). */
#include <zlib.h>

#include "ppc.h"

static unsigned char D[300000];

static void listed(const char *label, ptest_buf *a, size_t want_n)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    int rc = do_list(a->p, a->n, &l, err);
    CHECK(rc == VG_OK && l.order_ok && l.n == want_n);
    if (rc != VG_OK || l.n != want_n) fprintf(stderr, "  %s: %s, %zu members\n", label, rc == VG_OK ? "listed" : err, l.n);
    free_listing(&l);
}

/* a member's bytes are the container's bytes at its range */
static void at_range(ptest_buf *a, const char *path, const unsigned char *want, size_t n)
{
    listing l;
    char err[256];
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK);
    const lmember *m = find_member(&l, path);
    CHECK(m != NULL);
    if (!m) fprintf(stderr, "  no member %s\n", path);
    else {
        CHECK(m->kind == VG_FILE && m->where == VG_IN_CONTAINER && m->size == n);
        CHECK(n == 0 || (m->at <= a->n && n <= a->n - m->at && memcmp(a->p + m->at, want, n) == 0));
    }
    free_listing(&l);
}

static int refused(ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    listing l;
    memset(&l, 0, sizeof l);   /* (do_list does not run when recognise says yes) */
    char err[256];
    int no = !P->recognise(&r) && do_list(a->p, a->n, &l, err) == VG_ERR;
    free_listing(&l);
    return no;
}

/* damage: every listing that still succeeds keeps its ranges inside the file */
static void damage(const char *label, ptest_buf *a, int rounds)
{
    int still = 0;
    for (int k = 0; k < rounds; ++k) {
        ptest_buf b = { 0 };
        wbytes(&b, a->p, a->n);
        if (k % 3 == 2) b.n = (size_t)(rnd() % b.n);
        else for (int j = 0; j < 4; ++j) b.p[rnd() % b.n] ^= (unsigned char)(1 + rnd() % 255);
        listing l;
        char err[256];
        if (do_list(b.p, b.n, &l, err) == VG_OK) {
            ++still;
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].size == 0 || (l.m[i].at <= b.n && l.m[i].size <= b.n - l.m[i].at));
        }
        free_listing(&l);
        free(b.p);
    }
    fprintf(stderr, "  %s: %d of %d damaged files still listed\n", label, still, rounds);
}

static void wbe32(ptest_buf *b, uint32_t v) { w8(b, v >> 24); w8(b, (v >> 16) & 255); w8(b, (v >> 8) & 255); w8(b, v & 255); }
static void wbe64(ptest_buf *b, uint64_t v) { wbe32(b, (uint32_t)(v >> 32)); wbe32(b, (uint32_t)v); }
static void pbe32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

/* ---- PSTRP -------------------------------------------------------------------------------------------------------- */

typedef struct tf { const char *name; size_t n, seed; uint32_t flag; } tf;

/* a trophy file of version ver: the header (64 bytes, 96 from version 3), the table, the files 16-byte aligned */
static ptest_buf make_trp(uint32_t ver, const tf *f, int nf)
{
    const size_t hs = ver >= 3 ? 96 : 64;
    size_t at[16], pos = hs + 64 * (size_t)nf;
    for (int i = 0; i < nf; ++i) { pos = (pos + 15) & ~(size_t)15; at[i] = pos; pos += f[i].n; }
    pos = (pos + 15) & ~(size_t)15;
    ptest_buf a = { 0 };
    wbytes(&a, "\xDC\xA2\x4D\x00", 4); wbe32(&a, ver); wbe64(&a, pos); wbe32(&a, (uint32_t)nf); wbe32(&a, 64); wbe32(&a, 0);
    while (a.n < hs) w8(&a, ver >= 3 ? 0x5A : 0);   /* (version 3's SHA-1 and the rest: kept in the container) */
    for (int i = 0; i < nf; ++i) {
        char nm[32] = { 0 };
        memcpy(nm, f[i].name, strlen(f[i].name));
        wbytes(&a, nm, 32); wbe64(&a, at[i]); wbe64(&a, f[i].n); wbe32(&a, f[i].flag);
        for (int k = 0; k < 12; ++k) w8(&a, 0);
    }
    for (int i = 0; i < nf; ++i) { while (a.n < at[i]) w8(&a, 0); wbytes(&a, D + f[i].seed, f[i].n); }
    while (a.n < pos) w8(&a, 0);
    return a;
}

static void case_pstrp(void)
{
    P = vg_plugin_find("PSTRP", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    tf f[] = { { "TROPCONF.SFM", 2520, 0, 1 }, { "TROP.SFM", 6831, 100, 1 }, { "ICON0.PNG", 43969, 7, 0 }, { "TROP000.PNG", 0, 0, 0 } };
    ptest_buf a = make_trp(1, f, 4);
    listed("trp1", &a, 4);
    at_range(&a, "TROP.SFM", D + 100, 6831);
    at_range(&a, "ICON0.PNG", D + 7, 43969);
    at_range(&a, "TROP000.PNG", D, 0);
    damage("trp1", &a, 300);
    pbe32(a.p + 12, (uint32_t)a.n + 16);              /* (a stated size not the file's) */
    CHECK(refused(&a));
    pbe32(a.p + 12, (uint32_t)a.n);
    pbe32(a.p + 4, 4);                                /* (another version) */
    CHECK(refused(&a));
    pbe32(a.p + 4, 1);
    pbe32(a.p + 20, 48);                              /* (entries of another size) */
    CHECK(refused(&a));
    pbe32(a.p + 20, 64);
    unsigned char *e1 = a.p + 64 + 64;               /* (the second file moved 16 bytes back: overlapping the first) */
    const uint32_t keep = (uint32_t)(e1[32 + 4] << 24 | e1[32 + 5] << 16 | e1[32 + 6] << 8 | e1[32 + 7]);
    pbe32(e1 + 36, keep - 16);
    CHECK(refused(&a));
    pbe32(e1 + 36, keep);
    unsigned char *e3 = a.p + 64 + 3 * 64;           /* (the empty file inside the table: overlapping no file) */
    const uint32_t keep3 = (uint32_t)(e3[36] << 24 | e3[37] << 16 | e3[38] << 8 | e3[39]);
    pbe32(e3 + 36, 64 + 3 * 64 + 8);
    CHECK(refused(&a));
    pbe32(e3 + 36, keep3);
    e1[20] = 'x';                                     /* (bytes after a name's NUL) */
    CHECK(refused(&a));
    e1[20] = 0;
    listed("trp1 again", &a, 4);
    free(a.p);
    /* version 3 (PS4): a 96-byte header, encrypted ESFM files listed as they are */
    tf g[] = { { "TROPCONF.ESFM", 2768, 9, 3 }, { "TROP.ESFM", 7456, 50, 3 }, { "TROP001.PNG", 109061, 1000, 0 } };
    ptest_buf b = make_trp(3, g, 3);
    listed("trp3", &b, 3);
    at_range(&b, "TROPCONF.ESFM", D + 9, 2768);
    at_range(&b, "TROP001.PNG", D + 1000, 109061);
    damage("trp3", &b, 200);
    pbe32(b.p + 4, 2);                                /* (version 2's header is 64 bytes: the table would start in the SHA-1) */
    CHECK(refused(&b));
    pbe32(b.p + 4, 4);                                /* (a version after 3) */
    CHECK(refused(&b));
    pbe32(b.p + 4, 3);
    listed("trp3 again", &b, 3);
    free(b.p);
}

/* ---- BLOXXBIN ----------------------------------------------------------------------------------------------------- */

static void case_bloxxbin(void)
{
    P = vg_plugin_find("BLOXXBIN", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    const size_t n0 = 5000, n1 = 0, n2 = 7001;
    ptest_buf a = { 0 };
    wbe32(&a, (uint32_t)(8 + 12 + 8 + n0 + n1 + n2)); wbe32(&a, 3);
    wbe32(&a, 20); wbe32(&a, (uint32_t)(20 + 8 + n0)); wbe32(&a, (uint32_t)(20 + 8 + n0 + n1));
    wbytes(&a, "\x89PNG\r\n\x1a\n", 8); wbytes(&a, D, n0);
    wbytes(&a, D + 9, n2);
    listed("bloxx", &a, 3);
    at_range(&a, "000.png", a.p + 20, 8 + n0);
    at_range(&a, "001.bin", D, 0);
    at_range(&a, "002.bin", D + 9, n2);
    damage("bloxx", &a, 300);
    pbe32(a.p, (uint32_t)a.n - 1);                    /* (a stated size not the file's) */
    CHECK(refused(&a));
    pbe32(a.p, (uint32_t)a.n);
    pbe32(a.p + 8, 24);                               /* (the first file not at the table's end) */
    CHECK(refused(&a));
    pbe32(a.p + 8, 20);
    pbe32(a.p + 16, (uint32_t)(20 + 8 + n0 - 1));     /* (an offset going down) */
    CHECK(refused(&a));
    pbe32(a.p + 16, (uint32_t)(20 + 8 + n0));
    pbe32(a.p + 4, 0);                                /* (no files) */
    CHECK(refused(&a));
    pbe32(a.p + 4, 3);
    listed("bloxx again", &a, 3);
    free(a.p);
}

/* ---- XZWRAP ------------------------------------------------------------------------------------------------------- */

static void wvli(ptest_buf *b, uint64_t v) { while (v >= 0x80) { w8(b, (unsigned)(v & 0x7F) | 0x80); v >>= 7; } w8(b, (unsigned)v); }
static void wcrc(ptest_buf *b, size_t from) { w32(b, (uint32_t)crc32(0, b->p + from, (uInt)(b->n - from))); }

/* an .xz stream of one block (an LZMA2 stored chunk of d[0, n), n at most 65536; no check) into b */
static void make_xz(ptest_buf *b, const unsigned char *d, size_t n)
{
    size_t s0 = b->n;
    wbytes(b, "\xFD" "7zXZ\0", 6); w8(b, 0); w8(b, 0); wcrc(b, s0 + 6);
    const size_t bh = b->n;
    w8(b, 2); w8(b, 0); w8(b, 0x21); w8(b, 1); w8(b, 0); w8(b, 0); w8(b, 0); w8(b, 0); wcrc(b, bh);
    w8(b, 1); w8(b, (unsigned)((n - 1) >> 8)); w8(b, (unsigned)((n - 1) & 255)); wbytes(b, d, n); w8(b, 0);
    const size_t unpadded = b->n - bh;
    while ((b->n - s0) % 4) w8(b, 0);
    const size_t ix = b->n;
    w8(b, 0); wvli(b, 1); wvli(b, unpadded); wvli(b, n);
    while ((b->n - ix) % 4) w8(b, 0);
    wcrc(b, ix);
    const size_t isz = b->n - ix, ft = b->n;
    w32(b, 0); w32(b, (uint32_t)(isz / 4 - 1)); w8(b, 0); w8(b, 0); wbytes(b, "YZ", 2);
    p32(b->p + ft, (uint32_t)crc32(0, b->p + ft + 4, 6));
}

static void case_xzwrap(void)
{
    P = vg_plugin_find("XZWRAP", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    ptest_buf a = { 0 };
    wbytes(&a, "OTTX", 4); w8(&a, 1); w8(&a, 0x5C); w8(&a, 0); w8(&a, 0);
    make_xz(&a, D, 30000);
    listed("ottx", &a, 1);
    at_range(&a, "data.xz", a.p + 8, a.n - 8);
    /* the member is an .xz file: XZ decodes it to the bytes */
    const vg_plugin *X = vg_plugin_find("XZ", 1);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p + 8, a.n - 8);
    CHECK(X && X->recognise(&r));
    ptest_buf c = { 0 }, rec = { 0 };
    vg_writer cw = ptest_writer(&c), rw = ptest_writer(&rec);
    char err[256] = "";
    CHECK(X && X->decode(&r, &cw, &rw, err, sizeof err) == VG_OK && c.n == 30000 && memcmp(c.p, D, 30000) == 0);
    free(c.p); free(rec.p);
    damage("ottx", &a, 300);
    a.p[a.n - 1] = 'X';                               /* (no footer magic) */
    CHECK(refused(&a));
    a.p[a.n - 2] = 'Y';
    a.p[a.n - 1] = 'Z';
    a.p[a.n - 4] ^= 1;                                /* (the footer's flags not the header's: its CRC-32 made right) */
    p32(a.p + a.n - 12, (uint32_t)crc32(0, a.p + a.n - 8, 6));
    CHECK(refused(&a));
    a.p[a.n - 4] ^= 1;
    p32(a.p + a.n - 12, (uint32_t)crc32(0, a.p + a.n - 8, 6));
    a.p[a.n - 12] ^= 1;                               /* (a footer CRC-32 wrong) */
    CHECK(refused(&a));
    a.p[a.n - 12] ^= 1;
    a.p[17] ^= 1;                                     /* (the stream header's CRC-32 wrong: no stream found) */
    CHECK(refused(&a));
    a.p[17] ^= 1;
    const size_t ix = a.n - 12 - (size_t)(g32(a.p + a.n - 8) + 1) * 4;
    a.p[ix] = 1;                                      /* (what the footer sizes as the index does not start with 00) */
    CHECK(refused(&a));
    a.p[ix] = 0;
    listed("ottx again", &a, 1);
    /* an .xz file from its first byte: XZ's, not this one's */
    ptest_buf x = { 0 };
    make_xz(&x, D + 5, 1000);
    CHECK(refused(&x));
    /* a stream after 4096 bytes of head: not found */
    ptest_buf f = { 0 };
    for (int i = 0; i < 4100; ++i) w8(&f, 0x41);
    make_xz(&f, D, 1000);
    CHECK(refused(&f));
    /* bytes after the stream: not this format */
    w32(&a, 0);
    CHECK(refused(&a));
    free(a.p); free(x.p); free(f.p);
}

/* ---- AOECPN ------------------------------------------------------------------------------------------------------- */

static void case_aoecpn(void)
{
    P = vg_plugin_find("AOECPN", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    static const char *const fn[3] = { "September 408.scx", "Legionnaires.scx", "Rome.scx" };
    const size_t sz[3] = { 5000, 3000, 7001 };
    ptest_buf a = { 0 };
    wbytes(&a, "1.00", 4);
    char nm[256] = "AoFE - Alaric";
    wbytes(&a, nm, 256); w32(&a, 3);
    uint32_t at = 264 + 3 * 520;
    for (int i = 0; i < 3; ++i) {
        char n1[255] = { 0 }, n2[257] = { 0 };
        memcpy(n1, fn[i], strlen(fn[i]) - 4);
        memcpy(n2, fn[i], strlen(fn[i]));
        w32(&a, (uint32_t)sz[i]); w32(&a, at); wbytes(&a, n1, 255); wbytes(&a, n2, 257);
        at += (uint32_t)sz[i];
    }
    for (int i = 0; i < 3; ++i) wbytes(&a, D + 100 * i, sz[i]);
    listed("cpx", &a, 3);
    at_range(&a, "Rome.scx", D + 200, 7001);
    at_range(&a, "September 408.scx", D, 5000);
    damage("cpx", &a, 300);
    a.p[3] = '1';                                     /* (another version) */
    CHECK(refused(&a));
    a.p[3] = '0';
    p32(a.p + 260, 0);                                /* (no scenarios) */
    CHECK(refused(&a));
    p32(a.p + 260, 3);
    unsigned char *e2 = a.p + 264 + 2 * 520;
    p32(e2 + 4, 264 + 520);                           /* (a scenario inside the table) */
    CHECK(refused(&a));
    p32(e2 + 4, (uint32_t)(a.n - 7001));
    p32(e2, 7002);                                    /* (a scenario past the end) */
    CHECK(refused(&a));
    p32(e2, 7001);
    memset(e2 + 263, 'x', 257);                       /* (a file name without its NUL) */
    CHECK(refused(&a));
    free(a.p);
}

/* ---- real files: read through a FILE, never whole ------------------------------------------------------------------ */

typedef struct fsrc { FILE *f; } fsrc;
static int f_read(void *c, uint64_t at, void *b, size_t n)
{
    FILE *f = ((fsrc *)c)->f;
    if (fseeko(f, (off_t)at, SEEK_SET)) return VG_ERR;
    return fread(b, 1, n, f) == n ? VG_OK : VG_ERR;
}

static int count_extents(void *user, const vg_member *m)
{
    uint64_t *s = user;
    if (m->kind == VG_FILE) { s[0]++; s[1] += m->size; }
    for (size_t i = 0; i < m->nextents; ++i) if (m->extents[i].at > s[3] || m->extents[i].n > s[3] - m->extents[i].at) s[2]++;
    return VG_OK;
}

int main(int argc, char **argv)
{
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)rnd();
    fprintf(stderr, "PSTRP\n"); case_pstrp();
    fprintf(stderr, "BLOXXBIN\n"); case_bloxxbin();
    fprintf(stderr, "XZWRAP\n"); case_xzwrap();
    fprintf(stderr, "AOECPN\n"); case_aoecpn();
    static const char *const names[] = { "PSTRP", "BLOXXBIN", "XZWRAP", "AOECPN" };
    const size_t nn = sizeof names / sizeof names[0];
    for (int i = 1; i < argc; ++i) {
        fsrc fs = { fopen(argv[i], "rb") };
        if (!fs.f) { CHECK(0); fprintf(stderr, "  %s: cannot open\n", argv[i]); continue; }
        fseeko(fs.f, 0, SEEK_END);
        vg_reader r = { &fs, (uint64_t)ftello(fs.f), f_read };
        P = NULL;
        for (size_t k = 0; k < nn && !P; ++k) {
            const vg_plugin *q = vg_plugin_find(names[k], 1);
            if (q && q->recognise(&r)) P = q;
        }
        if (!P) { CHECK(0); fprintf(stderr, "  %s: no plugin of these recognises it\n", argv[i]); fclose(fs.f); continue; }
        uint64_t s[4] = { 0, 0, 0, r.size };
        char err[256] = "";
        int rc = P->list(&r, count_extents, s, err, sizeof err);
        CHECK(rc == VG_OK && s[2] == 0);
        fprintf(stderr, "  %s: %s, %llu members, %llu of %llu bytes%s%s\n", argv[i], P->name, (unsigned long long)s[0],
                (unsigned long long)s[1], (unsigned long long)r.size, rc == VG_OK ? "" : ": ", rc == VG_OK ? "" : err);
        fclose(fs.f);
    }
    return PTEST_DONE();
}
