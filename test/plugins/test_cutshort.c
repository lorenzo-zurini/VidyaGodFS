/* test_cutshort.c - RAR 8, CAB 9 and ZIP 7 (arc-cutshort, 28 December): an archive CUT SHORT (its file ends before its
 * format says it does) is recognised and refused, by list and decode, with exactly "cut short: the format says N bytes,
 * the file has M"; everything else behaves as the version before (RAR 7, CAB 8, ZIP 6): the same recognise result, the
 * same listing, content and record byte for byte, and the same refusals; and none of them keeps a fallback.
 *
 * Archives made here: RAR4 and RAR5 archives of stored files (a RAR4 recovery record, a RAR4 volume set), a RAR4 archive
 * with a file compressed by RAR 2.9 (prar.h's writer); cabinets of a stored folder, an MSZIP folder zlib made (each block
 * with the folder's last 32 KiB as its dictionary, as Microsoft's coder does), an LZX folder MAKECAB 1.00 made
 * (lzxmakecab.h), an MSZIP folder of literal-only fixed-code blocks (no zlib setting makes them) and a set of two
 * cabinets joined; zips of deflated (zlib) and stored members, with data descriptors, with a zip64 local extra, and one
 * that 7-Zip made (when `7z` is on PATH). Each is cut at several points: in a header, in a member's data, before the
 * central directory, in it, in the end record; the expected N is worked out from the bytes written.
 *
 * Arguments: a folder holding shared-mime-info 2.4's cut samples (serafettin.rar, fuji.themepack, test.key, each the
 * first 131,072 bytes of its file), read only: each must be refused with its own N and M. */
#define _GNU_SOURCE
#include "prar.h"
#include "rarcrypt.h"
#include "../../src/lzxmakecab.h"
#include "cutshort.h"

#include <sys/stat.h>
#include <unistd.h>

static const vg_plugin *R7, *R8, *C8, *C9, *Z5, *Z6, *Z7;

static unsigned char *bytes(size_t n, unsigned seed)
{
    unsigned char *p = malloc(n ? n : 1);
    uint32_t x = seed * 2654435761u + 1;
    for (size_t i = 0; i < n; ++i) { x = x * 1103515245u + 12345u; p[i] = (unsigned char)(x >> 16); }
    return p;
}

static char want_buf[256];
static const char *cutmsg(uint64_t need, uint64_t has)
{
    snprintf(want_buf, sizeof want_buf, "cut short: the format says %llu bytes, the file has %llu", (unsigned long long)need, (unsigned long long)has);
    return want_buf;
}

/* P recognises a[0, n) and refuses it in list and decode with exactly the cut-short message for N = need */
static void expect_cut(const vg_plugin *P, const char *label, const unsigned char *a, size_t n, uint64_t need)
{
    char err[256] = "", err2[256] = "";
    listing l;
    ptest_buf c, r;
    const char *w = cutmsg(need, n);
    const int rec = ps_recognise(P, a, n);
    const int lr = ps_list(P, a, n, &l, err);
    ps_free_listing(&l);
    const int dr = ps_decode(P, a, n, &c, &r, err2);
    free(c.p); free(r.p);
    CHECK(rec == 1);
    CHECK(lr == VG_ERR && strcmp(err, w) == 0);
    CHECK(dr == VG_ERR && strcmp(err2, w) == 0);
    if (rec != 1 || lr != VG_ERR || dr != VG_ERR || strcmp(err, w) || strcmp(err2, w))
        fprintf(stderr, "  %s %u, %s: recognise %d, list \"%s\", decode \"%s\"; want \"%s\"\n", P->name, P->version, label, rec, err, err2, w);
}

static int same_listing(const listing *a, const listing *b)
{
    if (a->n != b->n) return 0;
    for (size_t i = 0; i < a->n; ++i)
        if (strcmp(a->m[i].path, b->m[i].path) || a->m[i].size != b->m[i].size || a->m[i].kind != b->m[i].kind ||
            a->m[i].where != b->m[i].where || a->m[i].at != b->m[i].at || a->m[i].nx != b->m[i].nx) return 0;
    return 1;
}

/* NOT cut short: P behaves as Q, its predecessor: the same recognise, the same listing or the same refusal, the same
 * content and record or the same refusal; want_ok: list and decode must succeed (then the record keeps nothing and P
 * makes the container again from it) */
static void same_as(const vg_plugin *Q, const vg_plugin *P, const char *label, const unsigned char *a, size_t n, int want_ok)
{
    char eq[256] = "", ep[256] = "";
    listing lq, lp;
    const int rq = ps_recognise(Q, a, n), rp = ps_recognise(P, a, n);
    CHECK(rq == rp);
    const int lsq = ps_list(Q, a, n, &lq, eq), lsp = ps_list(P, a, n, &lp, ep);
    int ok = lsq == lsp && (lsq == VG_OK ? same_listing(&lq, &lp) : strcmp(eq, ep) == 0);
    CHECK(ok);
    CHECK(strncmp(ep, VG_CUT_SHORT, strlen(VG_CUT_SHORT)) != 0);
    if (!ok) fprintf(stderr, "  %s, %s: listings differ (%d \"%s\" / %d \"%s\")\n", P->name, label, lsq, eq, lsp, ep);
    if (want_ok) { CHECK(lsp == VG_OK && rp == 1); if (lsp != VG_OK || rp != 1) fprintf(stderr, "  %s %u, %s: recognise %d, list \"%s\"\n", P->name, P->version, label, rp, ep); }
    ps_free_listing(&lq); ps_free_listing(&lp);
    ptest_buf cq, rcq, cp, rcp;
    eq[0] = ep[0] = 0;
    const int dq = ps_decode(Q, a, n, &cq, &rcq, eq), dp = ps_decode(P, a, n, &cp, &rcp, ep);
    ok = dq == dp && (dq == VG_OK ? cq.n == cp.n && rcq.n == rcp.n && !memcmp(cq.p, cp.p, cq.n) && !memcmp(rcq.p, rcp.p, rcq.n) : strcmp(eq, ep) == 0);
    CHECK(ok);
    if (!ok) fprintf(stderr, "  %s, %s: decodes differ (%d \"%s\" / %d \"%s\")\n", P->name, label, dq, eq, dp, ep);
    if (want_ok) {
        CHECK(dp == VG_OK);
        if (dp != VG_OK) fprintf(stderr, "  %s %u, %s: decode \"%s\"\n", P->name, P->version, label, ep);
        else {
            ptest_mem m;
            vg_reader rr = ptest_reader(&m, rcp.p, rcp.n);
            CHECK(P->record_kept && P->record_kept(&rr) == 0);
            ptest_buf c2, r2;
            CHECK(ps_round_trip(P, label, a, n, &c2, &r2, 40));
            free(c2.p); free(r2.p);
        }
    }
    free(cq.p); free(rcq.p); free(cp.p); free(rcp.p);
}

/* a FALLBACK case: Q decodes with a record that keeps bytes; P lists as Q does, refuses to decode (its message holds
 * `needle`) and its encoder refuses Q's record */
static void no_fallback(const vg_plugin *Q, const vg_plugin *P, const char *label, const unsigned char *a, size_t n, const char *needle)
{
    char e[256] = "";
    listing lq, lp;
    CHECK(ps_list(Q, a, n, &lq, e) == VG_OK && ps_list(P, a, n, &lp, e) == VG_OK && same_listing(&lq, &lp));
    ps_free_listing(&lq); ps_free_listing(&lp);
    ptest_buf cq, rq, cp, rp;
    const int dq = ps_decode(Q, a, n, &cq, &rq, e);
    CHECK(dq == VG_OK);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, cq.p, cq.n), rr = ptest_reader(&rm, rq.p, rq.n);
    const uint64_t kept = dq == VG_OK ? Q->record_kept(&rr) : 0;
    CHECK(kept > 0 && kept != UINT64_MAX);
    e[0] = 0;
    const int dp = ps_decode(P, a, n, &cp, &rp, e);
    CHECK(dp == VG_ERR && strstr(e, needle) != NULL);
    if (dp != VG_ERR || !strstr(e, needle)) fprintf(stderr, "  %s %u, %s: decode %d \"%s\" (want \"%s\")\n", P->name, P->version, label, dp, e, needle);
    e[0] = 0;
    void *x = dq == VG_OK ? P->encoder_open(&cr, &rr, e, sizeof e) : NULL;
    CHECK(x == NULL && strstr(e, "closes no fallback") != NULL);
    if (x) P->encoder_close(x);
    free(cq.p); free(rq.p); free(cp.p); free(rp.p);
}

/* text-like bytes: words, numbers and now and then noise */
static unsigned char *text(size_t n, unsigned seed)
{
    static const char *W[] = { "the ", "cabinet ", "archive ", "member ", "folder ", "stream ", "of ", "and ", "data ", "\n",
                               "VidyaGod ", "record ", "content ", "header ", "cut ", "short " };
    unsigned char *p = malloc(n ? n : 1);
    uint32_t x = seed * 2654435761u + 3;
    size_t i = 0;
    while (i < n) {
        x = x * 1103515245u + 12345u;
        const char *w = W[(x >> 16) % 16];
        if ((x >> 8) % 23 == 0) { char t[16]; snprintf(t, sizeof t, "%u ", x % 100000); w = t; for (size_t k = 0; t[k] && i < n; ++k) p[i++] = (unsigned char)t[k]; continue; }
        for (size_t k = 0; w[k] && i < n; ++k) p[i++] = (unsigned char)w[k];
    }
    return p;
}

/* ================================================================================================================== */
/* RAR                                                                                                                  */

static void put_rr4(ptest_buf *b, unsigned rec)
{
    size_t prot = b->n, tot = (prot + 511) / 512;
    unsigned char *d = calloc(tot * 512, 1), *par = calloc(rec * 512, 1);
    memcpy(d, b->p, prot);
    ptest_buf data = { 0 };
    for (size_t i = 0; i < tot; ++i) {
        uint32_t c = ~(uint32_t)crc32(0, d + 512 * i, 512);
        b_u16(&data, c & 0xffff);
        for (int k = 0; k < 512; ++k) par[512 * (i % rec) + k] ^= d[512 * i + k];
    }
    b_put(&data, par, rec * 512);
    ptest_buf h = { 0 };
    b_u32(&h, (uint32_t)data.n); b_u32(&h, (uint32_t)data.n); b_u8(&h, 2); b_u32(&h, 0); b_u32(&h, 0);
    b_u8(&h, 29); b_u8(&h, 0x30); b_u16(&h, 2); b_u32(&h, 0); b_put(&h, "RR", 2);
    b_put(&h, "Protect+", 8); b_u32(&h, rec); b_u32(&h, (uint32_t)tot); b_u32(&h, 0);
    r4_block(b, 0x7A, 0xC000, h.p, h.n, data.p, data.n);
    free(h.p); free(data.p); free(d); free(par);
}

static void case_rar4(void)
{
    unsigned char *d1 = bytes(5000, 1), *d2 = bytes(3000, 2);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    const size_t f1 = b.n;
    r4_file(&b, "a.bin", NULL, 0, 0x30, 0, d1, 5000, 5000, (uint32_t)crc32(0, d1, 5000));
    const size_t f1d = b.n - 5000, f2 = b.n;
    r4_file(&b, "dir\\b.txt", NULL, 0, 0x30, 0, d2, 3000, 3000, (uint32_t)crc32(0, d2, 3000));
    const size_t f2d = b.n - 3000, rr = b.n;
    put_rr4(&b, 2);
    const size_t e = b.n;
    r4_end(&b, 0);
    same_as(R7, R8, "RAR4: two stored files and a recovery record", b.p, b.n, 1);
    /* cut in the first file's header, in its data, in the second's header and data, in the recovery record */
    expect_cut(R8, "RAR4 cut in a file's header", b.p, f1 + 10, f1d);
    expect_cut(R8, "RAR4 cut in a file's data", b.p, f1d + 100, f1d + 5000);
    expect_cut(R8, "RAR4 cut one byte into a file's data", b.p, f1d + 1, f1d + 5000);
    expect_cut(R8, "RAR4 cut in the second header", b.p, f2 + 20, f2d);
    expect_cut(R8, "RAR4 cut one byte short of the second file", b.p, f2d + 2999, f2d + 3000);
    expect_cut(R8, "RAR4 cut in the recovery record", b.p, rr + 100, e);
    /* RAR 7 refuses those with its own words */
    {
        char err[256] = "";
        listing l;
        CHECK(ps_list(R7, b.p, f1d + 100, &l, err) == VG_ERR && strstr(err, "a RAR4 header does not read at") != NULL);
        ps_free_listing(&l);
    }
    /* not cut short: fewer than 7 bytes after the last block, no end block, bytes after the end block */
    same_as(R7, R8, "RAR4: 3 bytes of a header after the first file", b.p, f2 + 3, 1);
    same_as(R7, R8, "RAR4: no end block", b.p, e, 1);
    same_as(R7, R8, "RAR4: cut 2 bytes into the end block", b.p, e + 2, 1);
    /* the main header cut: no RAR archive for either (recognise needs it) */
    same_as(R7, R8, "RAR4: cut in the main header", b.p, 15, 0);
    CHECK(ps_recognise(R8, b.p, 15) == 0);
    free(b.p); free(d1); free(d2);
}

static void case_rar5(void)
{
    unsigned char *d1 = bytes(5000, 3), *d2 = bytes(300, 4);
    ptest_buf b = { 0 };
    r5_sig(&b); r5_main(&b, 0, 0);
    const size_t f1 = b.n;
    r5_file(&b, 2, 0, 0, 5000, 0, "a.bin", NULL, 0, d1, 5000);
    const size_t f1d = b.n - 5000, f2 = b.n;
    r5_file(&b, 2, 0, 0, 300, 0, "dir/b.txt", NULL, 0, d2, 300);
    const size_t f2d = b.n - 300, e = b.n;
    r5_end(&b, 0);
    same_as(R7, R8, "RAR5: two stored files", b.p, b.n, 1);
    expect_cut(R8, "RAR5 cut in a file's header", b.p, f1 + 8, f1d);
    expect_cut(R8, "RAR5 cut in a file's data", b.p, f1d + 4000, f1d + 5000);
    expect_cut(R8, "RAR5 cut in the second header", b.p, f2d - 2, f2d);
    expect_cut(R8, "RAR5 cut in the second file's data", b.p, f2d + 1, f2d + 300);
    same_as(R7, R8, "RAR5: 4 bytes of a header after the first file", b.p, f2 + 4, 1);
    same_as(R7, R8, "RAR5: no end block", b.p, e, 1);
    free(b.p); free(d1); free(d2);
}

/* a file split over two RAR4 volumes, joined: the set read as one; cut in the second volume */
static void case_rar_set(void)
{
    unsigned char *d = bytes(9000, 5);
    const uint32_t crc = (uint32_t)crc32(0, d, 9000);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0x0101);
    r4_file(&b, "big.bin", NULL, 0, 0x30, 0x02, d, 4000, 9000, crc);
    r4_end(&b, 0x01);
    const size_t v2 = b.n;
    r4_marker(&b); r4_main(&b, 0x0001);
    const size_t p2 = b.n;
    r4_file(&b, "big.bin", NULL, 0, 0x30, 0x01, d + 4000, 5000, 9000, crc);
    const size_t p2d = b.n - 5000;
    r4_end(&b, 0);
    (void)v2;
    same_as(R7, R8, "RAR4 set of two volumes", b.p, b.n, 1);
    expect_cut(R8, "RAR4 set cut in the second volume's piece", b.p, p2d + 10, p2d + 5000);
    expect_cut(R8, "RAR4 set cut in the second volume's file header", b.p, p2 + 12, p2d);
    free(b.p); free(d);
}

/* a file RAR 2.9 compressed: version 7 decodes it with its parse kept; version 8 refuses it (and lists it) */
static void case_rar_fallback(void)
{
    r3w w = { 0 };
    w_tables(&w);
    w_mix(&w, 30000, 9);
    w_eof(&w, 0);
    w_end(&w);
    unsigned char *d = bytes(2000, 6);
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    r4_file(&b, "s.bin", NULL, 0, 0x30, 0, d, 2000, 2000, (uint32_t)crc32(0, d, 2000));
    const size_t f = b.n;
    r4_file(&b, "c.txt", NULL, 0, 0x33, 0, w.b.p, w.b.n, (uint32_t)w.on, (uint32_t)crc32(0, w.out, (uInt)w.on));
    const size_t fd = f + 32 + 5;
    r4_end(&b, 0);
    no_fallback(R7, R8, "RAR4 with a file RAR 2.9 compressed", b.p, b.n, "a compressed file");
    /* cut short wins over the compressed file: the walk refuses first */
    expect_cut(R8, "RAR4 compressed file cut in its data", b.p, fd + 50, fd + w.b.n);
    free(b.p); free(d); free(w.b.p); free(w.out);
}

/* (version 7's path, kept) files encrypted under a password DxWnd ships: a stored file of whole cipher blocks is made
 * again exactly, with its headers encrypted too; one whose padding is kept is refused by version 8 */
static void r4_block_x(ptest_buf *b, unsigned type, unsigned flags, const unsigned char *h, size_t hn, const void *d, size_t dn,
                       const char *hpw, const unsigned char *hsalt)
{
    if (!hpw) { r4_block(b, type, flags, h, hn, d, dn); return; }
    ptest_buf x = { 0 };
    r4_block(&x, type, flags, h, hn, NULL, 0);
    size_t n = (x.n + 15) & ~(size_t)15;
    unsigned char *e = calloc(n, 1);
    memcpy(e, x.p, x.n);
    rc3_key k;
    CHECK(rc3_derive(&k, hpw, strlen(hpw), hsalt) == 0);
    rc3_encrypt(&k, e, n);
    b_put(b, hsalt, 8);
    b_put(b, e, n);
    b_put(b, d, dn);
    free(e); free(x.p);
}

static void r4_file_x(ptest_buf *b, const char *name, const unsigned char *d, size_t dn, const char *pw, const unsigned char *salt,
                      const char *hpw, const unsigned char *hsalt)
{
    size_t n = (dn + 15) & ~(size_t)15;
    unsigned char *e = calloc(n + 16, 1);
    memcpy(e, d, dn);
    for (size_t i = dn; i < n; ++i) e[i] = (unsigned char)(0xA5 ^ i);
    rc3_key k;
    CHECK(rc3_derive(&k, pw, strlen(pw), salt) == 0);
    rc3_encrypt(&k, e, n);
    ptest_buf h = { 0 };
    b_u32(&h, (uint32_t)n); b_u32(&h, (uint32_t)dn); b_u8(&h, 2); b_u32(&h, (uint32_t)crc32(0, d, (uInt)dn)); b_u32(&h, 0x5A3C2E11u);
    b_u8(&h, 29); b_u8(&h, 0x30); b_u16(&h, (unsigned)strlen(name)); b_u32(&h, 0x20);
    b_put(&h, name, strlen(name));
    b_put(&h, salt, 8);
    r4_block_x(b, 0x74, 0x8000 | 0x04 | 0x400, h.p, h.n, e, n, hpw, hsalt);
    free(h.p); free(e);
}

static void case_rar_crypt(void)
{
    static const unsigned char salt[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, hsalt[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
    unsigned char *d = bytes(4096, 7);
    /* files encrypted, headers plain: a file of whole cipher blocks */
    ptest_buf b = { 0 };
    r4_marker(&b); r4_main(&b, 0);
    const size_t f = b.n;
    r4_file_x(&b, "enc.bin", d, 4096, "proxy", salt, NULL, NULL);
    const size_t fd = b.n - 4096;
    r4_end(&b, 0);
    same_as(R7, R8, "RAR4 with a stored file encrypted (whole cipher blocks)", b.p, b.n, 1);
    expect_cut(R8, "RAR4 encrypted file cut in its data", b.p, fd + 9, fd + 4096);
    (void)f;
    free(b.p);
    /* the headers encrypted too */
    memset(&b, 0, sizeof b);
    r4_marker(&b); r4_main(&b, 0x80);
    r4_file_x(&b, "enc.bin", d, 4096, "cdtools", salt, "cdtools", hsalt);
    const size_t gd = b.n - 4096;
    r4_block_x(&b, 0x7B, 0, NULL, 0, NULL, 0, "cdtools", hsalt);
    same_as(R7, R8, "RAR4 with its headers encrypted", b.p, b.n, 1);
    expect_cut(R8, "RAR4 with its headers encrypted, cut in the file's data", b.p, gd + 100, gd + 4096);
    free(b.p);
    /* a file whose cipher padding version 7 keeps: version 8 refuses it */
    memset(&b, 0, sizeof b);
    r4_marker(&b); r4_main(&b, 0);
    r4_file_x(&b, "pad.bin", d, 4001, "proxy", salt, NULL, NULL);
    r4_end(&b, 0);
    no_fallback(R7, R8, "RAR4 with an encrypted file's padding kept", b.p, b.n, "padding");
    free(b.p);
    free(d);
}

/* ================================================================================================================== */
/* CAB                                                                                                                  */

static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v); w16(p + 2, v >> 16); }
static uint32_t r32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t csum(const uint8_t *p, size_t n, uint32_t s)
{
    size_t i = 0;
    for (; i + 4 <= n; i += 4) s ^= r32(p + i);
    uint32_t u = 0;
    switch (n & 3) { case 3: u |= (uint32_t)p[i++] << 16; /* fall through */ case 2: u |= (uint32_t)p[i++] << 8; /* fall through */ case 1: u |= p[i]; /* fall through */ default: break; }
    return s ^ u;
}

enum { F_STORED, F_ZLIB, F_HAND, F_LZX };
typedef struct tfold { int type; const unsigned char *d; uint32_t n; } tfold;
typedef struct frames { unsigned char *pay[64]; uint32_t n[64], un[64]; int count; } frames;

static int lzx_sink(void *arg, const uint8_t *p, uint32_t n, uint32_t un)
{
    frames *H = arg;
    H->pay[H->count] = malloc(n ? n : 1); memcpy(H->pay[H->count], p, n); H->n[H->count] = n; H->un[H->count] = un; H->count++;
    return 0;
}

/* deflate bits, least significant first; a Huffman code is sent from its top bit */
typedef struct dbits { unsigned char *p; size_t n; uint32_t acc; int bits; } dbits;
static void dput(dbits *w, int n, uint32_t v) { for (int i = 0; i < n; ++i) { w->acc |= ((v >> i) & 1u) << w->bits; if (++w->bits == 8) { w->p[w->n++] = (unsigned char)w->acc; w->acc = 0; w->bits = 0; } } }
static void dcode(dbits *w, int len, uint32_t code) { for (int i = len - 1; i >= 0; --i) dput(w, 1, (code >> i) & 1); }

/* one MSZIP block of [s, e): "CK", then zlib (the folder's last 32 KiB its dictionary) or a fixed-code literal-only block */
static size_t mszip(const unsigned char *d, uint32_t s, uint32_t e, unsigned char *out, int hand)
{
    out[0] = 'C'; out[1] = 'K';
    if (!hand) {
        z_stream z;
        memset(&z, 0, sizeof z);
        deflateInit2(&z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        const uint32_t nd = s < 32768 ? s : 32768;
        if (nd) deflateSetDictionary(&z, d + s - nd, nd);
        z.next_in = (Bytef *)d + s; z.avail_in = e - s; z.next_out = out + 2; z.avail_out = 70000 - 2;
        deflate(&z, Z_FINISH);
        const size_t n = 2 + z.total_out;
        deflateEnd(&z);
        return n;
    }
    dbits w = { out + 2, 0, 0, 0 };
    dput(&w, 1, 1); dput(&w, 2, 1);
    for (uint32_t i = s; i < e; ++i) { const unsigned c = d[i]; if (c < 144) dcode(&w, 8, 0x30 + c); else dcode(&w, 9, 0x190 + c - 144); }
    dcode(&w, 7, 0);
    if (w.bits) dput(&w, 8 - w.bits, 0);
    return 2 + w.n;
}

/* a cabinet of one file per folder ("f0.bin", "sub\f1.bin", ...); set: 0 alone, 1 names a next one, 2 a previous one;
 * icab: its number in the set */
static unsigned char *mk_cab(const tfold *fo, int nf, int set, unsigned icab, size_t *outn)
{
    frames *H = calloc((size_t)nf, sizeof *H);
    for (int f = 0; f < nf; ++f) {
        const tfold *F = &fo[f];
        if (F->type == F_LZX) {
            LzxMakecab *m = LzxMakecabNew(16, 0x10000);
            for (uint32_t s = 0; s < F->n; s += 32768) LzxMakecabCompress(m, F->d + s, (F->n - s < 32768 ? F->n - s : 32768), 12000000, 1, lzx_sink, &H[f]);
            LzxMakecabFlush(m, lzx_sink, &H[f]);
            LzxMakecabFree(m);
            continue;
        }
        for (uint32_t s = 0; s < F->n; s += 32768) {
            const uint32_t e = s + 32768 < F->n ? s + 32768 : F->n;
            unsigned char *pl = malloc(70000);
            size_t pn;
            if (F->type == F_STORED) { memcpy(pl, F->d + s, e - s); pn = e - s; }
            else pn = mszip(F->d, s, e, pl, F->type == F_HAND);
            H[f].pay[H[f].count] = pl; H[f].n[H[f].count] = (uint32_t)pn; H[f].un[H[f].count] = e - s; H[f].count++;
        }
    }
    const char *names[2] = { set == 2 ? "ONE.CAB" : "TWO.CAB", set == 2 ? "Disk 1" : "Disk 2" };
    size_t hdr = 36 + (set ? strlen(names[0]) + 1 + strlen(names[1]) + 1 : 0);
    size_t ftab = (size_t)nf * 8, files = 0;
    char fname[32];
    for (int i = 0; i < nf; ++i) { snprintf(fname, sizeof fname, i % 2 ? "sub\\f%d.bin" : "f%d.bin", i + 10 * (int)icab); files += 16 + strlen(fname) + 1; }
    size_t dat = hdr + ftab + files, total = dat;
    for (int f = 0; f < nf; ++f) for (int k = 0; k < H[f].count; ++k) total += 8 + H[f].n[k];
    ptest_buf h = { 0 };
    uint8_t t[36];
    memset(t, 0, sizeof t);
    memcpy(t, "MSCF", 4); w32(t + 8, (uint32_t)total); w32(t + 16, (uint32_t)(hdr + ftab)); t[24] = 3; t[25] = 1;
    w16(t + 26, (uint32_t)nf); w16(t + 28, (uint32_t)nf); w16(t + 30, set == 1 ? 2 : set == 2 ? 1 : 0); w16(t + 32, 0x4321); w16(t + 34, icab);
    b_put(&h, t, 36);
    if (set) { b_put(&h, names[0], strlen(names[0]) + 1); b_put(&h, names[1], strlen(names[1]) + 1); }
    size_t at = dat;
    for (int f = 0; f < nf; ++f) {
        const unsigned type = fo[f].type == F_STORED ? 0 : fo[f].type == F_LZX ? 3 | 16u << 8 : 1;
        b_u32(&h, (uint32_t)at); b_u16(&h, (unsigned)H[f].count); b_u16(&h, type);
        for (int k = 0; k < H[f].count; ++k) at += 8 + H[f].n[k];
    }
    for (int i = 0; i < nf; ++i) {
        snprintf(fname, sizeof fname, i % 2 ? "sub\\f%d.bin" : "f%d.bin", i + 10 * (int)icab);
        b_u32(&h, fo[i].n); b_u32(&h, 0); b_u16(&h, (unsigned)i); b_u16(&h, 0x5A21); b_u16(&h, 0x6000); b_u16(&h, 0x20);
        b_put(&h, fname, strlen(fname) + 1);
    }
    for (int f = 0; f < nf; ++f)
        for (int k = 0; k < H[f].count; ++k) {
            uint8_t hd[8];
            w16(hd + 4, H[f].n[k]); w16(hd + 6, H[f].un[k]);
            w32(hd, csum(hd + 4, 4, csum(H[f].pay[k], H[f].n[k], 0)));
            b_put(&h, hd, 8); b_put(&h, H[f].pay[k], H[f].n[k]);
            free(H[f].pay[k]);
        }
    free(H);
    *outn = h.n;
    return h.p;
}

static void case_cab(void)
{
    unsigned char *t1 = text(40000, 1), *t2 = text(70000, 2), *t3 = text(70000, 3);
    tfold fo[3] = { { F_STORED, t1, 40000 }, { F_ZLIB, t2, 70000 }, { F_LZX, t3, 70000 } };
    size_t n;
    unsigned char *a = mk_cab(fo, 3, 0, 0, &n);
    same_as(C8, C9, "cabinet: stored, zlib MSZIP and MAKECAB LZX folders", a, n, 1);
    const size_t cuts[] = { 36, 60, 120, 1000, n / 3, n / 2, n - 1 };
    for (size_t i = 0; i < sizeof cuts / sizeof *cuts; ++i) {
        char label[64];
        snprintf(label, sizeof label, "cabinet cut at %zu of %zu", cuts[i], n);
        expect_cut(C9, label, a, cuts[i], n);
        CHECK(ps_recognise(C8, a, cuts[i]) == 0);
    }
    /* not cut short: bytes after the cabinet; a head too short to be a cabinet's */
    unsigned char *b = malloc(n + 100);
    memcpy(b, a, n); memset(b + n, 0x5A, 100);
    same_as(C8, C9, "cabinet with 100 bytes after it", b, n + 100, 1);
    same_as(C8, C9, "35 bytes of a cabinet", a, 35, 0);
    /* a head that is not version 8's: format 2.x, coffFiles past cbCabinet */
    memcpy(b, a, n);
    b[25] = 2;
    CHECK(ps_recognise(C9, b, 1000) == 0);
    memcpy(b, a, n);
    w32(b + 16, (uint32_t)n + 1);
    CHECK(ps_recognise(C9, b, 1000) == 0);
    free(b); free(a);
    free(t1); free(t2); free(t3);
}

static void case_cab_fallback(void)
{
    unsigned char *t1 = text(50000, 4), *t2 = text(10000, 5);
    tfold fo[2] = { { F_HAND, t1, 50000 }, { F_STORED, t2, 10000 } };
    size_t n;
    unsigned char *a = mk_cab(fo, 2, 0, 0, &n);
    no_fallback(C8, C9, "cabinet with literal-only MSZIP blocks", a, n, "no setting of the zlib family");
    expect_cut(C9, "cabinet with literal-only MSZIP blocks, cut", a, n - 5000, n);
    free(a); free(t1); free(t2);
}

/* two cabinets of a set joined (no folder continued): version 8 reads them as one; cut in the second */
static void case_cab_set(void)
{
    unsigned char *t1 = text(30000, 6), *t2 = text(40000, 7);
    tfold f1[1] = { { F_ZLIB, t1, 30000 } }, f2[1] = { { F_STORED, t2, 40000 } };
    size_t n1, n2;
    unsigned char *a1 = mk_cab(f1, 1, 1, 0, &n1), *a2 = mk_cab(f2, 1, 2, 1, &n2);
    unsigned char *s = malloc(n1 + n2);
    memcpy(s, a1, n1); memcpy(s + n1, a2, n2);
    same_as(C8, C9, "a set of two cabinets joined", s, n1 + n2, 1);
    {
        listing l;
        char err[256] = "";
        CHECK(ps_list(C9, s, n1 + n2, &l, err) == VG_OK && ps_find(&l, "f0.bin") && ps_find(&l, "f10.bin"));
        ps_free_listing(&l);
    }
    expect_cut(C9, "a set cut in its second cabinet's data", s, n1 + n2 - 100, n1 + n2);
    expect_cut(C9, "a set cut in its second cabinet's header", s, n1 + 40, n1 + n2);
    /* the first cabinet alone (it names a next one that is not there): not cut short, as version 8 */
    same_as(C8, C9, "the set's first cabinet alone", s, n1, 0);
    free(s); free(a1); free(a2); free(t1); free(t2);
}

/* ================================================================================================================== */
/* ZIP                                                                                                                  */

typedef struct zmem { const char *name; const unsigned char *d; uint32_t n; int deflated, desc, z64; } zmem;
typedef struct zlay { size_t local[8], data[8], dend[8], cd, cdent[8], eocd; } zlay;

static void z16(ptest_buf *b, unsigned v) { b_u16(b, v); }
static void z32(ptest_buf *b, uint32_t v) { b_u32(b, v); }

/* a zip of the members in order; desc: flag bit 3 (1: sizes in the local header too, descriptor with its signature;
 * 2: no sizes in the local header, descriptor without one); z64: the local header's sizes in a zip64 extra field */
static unsigned char *mk_zip(const zmem *m, int nm, size_t *outn, zlay *L)
{
    ptest_buf b = { 0 }, cd = { 0 };
    for (int i = 0; i < nm; ++i) {
        unsigned char *c = malloc(m[i].n + 1024);
        uint32_t cn = m[i].n;
        if (m[i].deflated) {
            z_stream z;
            memset(&z, 0, sizeof z);
            deflateInit2(&z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
            z.next_in = (Bytef *)m[i].d; z.avail_in = m[i].n; z.next_out = c; z.avail_out = m[i].n + 1024;
            deflate(&z, Z_FINISH);
            cn = (uint32_t)z.total_out;
            deflateEnd(&z);
        } else memcpy(c, m[i].d, m[i].n);
        const uint32_t crc = (uint32_t)crc32(0, m[i].d, m[i].n);
        const unsigned flags = m[i].desc ? 8 : 0, method = m[i].deflated ? 8 : 0, nl = (unsigned)strlen(m[i].name);
        L->local[i] = b.n;
        z32(&b, 0x04034b50); z16(&b, m[i].z64 ? 45 : 20); z16(&b, flags); z16(&b, method); z16(&b, 0x6000); z16(&b, 0x5A21);
        const int nosize = m[i].desc == 2;
        z32(&b, nosize ? 0 : crc);
        z32(&b, nosize ? 0 : m[i].z64 ? 0xFFFFFFFFu : cn); z32(&b, nosize ? 0 : m[i].z64 ? 0xFFFFFFFFu : m[i].n);
        z16(&b, nl); z16(&b, m[i].z64 ? 20 : 0);
        b_put(&b, m[i].name, nl);
        if (m[i].z64) { z16(&b, 1); z16(&b, 16); z32(&b, m[i].n); z32(&b, 0); z32(&b, cn); z32(&b, 0); }
        L->data[i] = b.n;
        b_put(&b, c, cn);
        L->dend[i] = b.n;
        if (m[i].desc) { if (m[i].desc == 1) z32(&b, 0x08074b50); z32(&b, crc); z32(&b, cn); z32(&b, m[i].n); }
        free(c);
        L->cdent[i] = cd.n;
        z32(&cd, 0x02014b50); z16(&cd, 20); z16(&cd, 20); z16(&cd, flags); z16(&cd, method); z16(&cd, 0x6000); z16(&cd, 0x5A21);
        z32(&cd, crc); z32(&cd, cn); z32(&cd, m[i].n); z16(&cd, nl); z16(&cd, 0); z16(&cd, 0); z16(&cd, 0); z16(&cd, 0);
        z32(&cd, 0); z32(&cd, (uint32_t)L->local[i]);
        b_put(&cd, m[i].name, nl);
    }
    L->cd = b.n;
    for (int i = 0; i < nm; ++i) L->cdent[i] += L->cd;
    b_put(&b, cd.p, cd.n);
    L->eocd = b.n;
    z32(&b, 0x06054b50); z16(&b, 0); z16(&b, 0); z16(&b, (unsigned)nm); z16(&b, (unsigned)nm); z32(&b, (uint32_t)cd.n); z32(&b, (uint32_t)L->cd); z16(&b, 0);
    free(cd.p);
    *outn = b.n;
    return b.p;
}

static void case_zip(void)
{
    unsigned char *t1 = text(60000, 8), *t2 = bytes(3000, 9), *t3 = text(20000, 10);
    zmem m[3] = { { "a.txt", t1, 60000, 1, 0, 0 }, { "dir/b.bin", t2, 3000, 0, 0, 0 }, { "c.txt", t3, 20000, 1, 0, 0 } };
    zlay L;
    size_t n;
    unsigned char *a = mk_zip(m, 3, &n, &L);
    same_as(Z6, Z7, "zip: deflated (zlib), stored, deflated", a, n, 1);
    const size_t h2 = 30 + strlen("dir/b.bin");
    expect_cut(Z7, "zip cut in a local header's fixed part", a, L.local[1] + 10, L.local[1] + 30);
    expect_cut(Z7, "zip cut in a local header's name", a, L.local[1] + 33, L.local[1] + h2);
    expect_cut(Z7, "zip cut in the first member's data", a, L.data[0] + 100, L.dend[0]);
    expect_cut(Z7, "zip cut one byte short of the last member", a, L.dend[2] - 1, L.dend[2]);
    expect_cut(Z7, "zip cut before its central directory", a, L.cd, L.cd + 22);
    expect_cut(Z7, "zip cut in a central directory entry's fixed part", a, L.cdent[1] + 20, L.cdent[1] + 46);
    expect_cut(Z7, "zip cut in a central directory entry's name", a, L.cdent[1] + 47, L.cdent[2]);
    expect_cut(Z7, "zip cut after its central directory", a, L.eocd, L.eocd + 22);
    expect_cut(Z7, "zip cut 2 bytes into its end record", a, L.eocd + 2, L.eocd + 22);
    expect_cut(Z7, "zip cut 1 byte into a local header", a, L.local[2] + 1, L.local[2] + 22);
    /* not cut short: the end record's signature whole but the record cut (the walk stops there); not a zip at byte 0 */
    same_as(Z6, Z7, "zip cut 21 bytes into its end record", a, L.eocd + 21, 0);
    CHECK(ps_recognise(Z7, a, L.eocd + 21) == 0);
    unsigned char *s = malloc(n + 64);
    memset(s, 0x90, 64); memcpy(s + 64, a, n);
    same_as(Z6, Z7, "a zip after 64 bytes of a stub", s, n + 64, 1);
    same_as(Z6, Z7, "a zip after a stub, cut in its data", s, 64 + L.data[0] + 100, 0);
    CHECK(ps_recognise(Z7, s, 64 + L.data[0] + 100) == 0);
    /* the RAR and CAB plugins do not take a zip, cut or not */
    CHECK(ps_recognise(R8, a, L.data[0] + 100) == 0 && ps_recognise(C9, a, L.data[0] + 100) == 0);
    free(s); free(a);
    free(t1); free(t2); free(t3);
}

static void case_zip_descriptors(void)
{
    unsigned char *t1 = text(30000, 11), *t2 = text(9000, 12);
    zlay L;
    size_t n;
    /* sizes stated and a descriptor with its signature */
    zmem m[2] = { { "a.txt", t1, 30000, 1, 1, 0 }, { "b.txt", t2, 9000, 1, 1, 0 } };
    unsigned char *a = mk_zip(m, 2, &n, &L);
    same_as(Z6, Z7, "zip with data descriptors", a, n, 1);
    expect_cut(Z7, "zip cut in a data descriptor", a, L.dend[0] + 6, L.dend[0] + 16);
    expect_cut(Z7, "zip cut after a data descriptor's signature", a, L.dend[0] + 4, L.dend[0] + 16);
    expect_cut(Z7, "zip cut in the second member after descriptors", a, L.data[1] + 5, L.dend[1]);
    free(a);
    /* no sizes in the local header: the walk stops at it, nothing is cut short (version 6's refusal stands) */
    zmem m2[2] = { { "a.txt", t1, 30000, 1, 2, 0 }, { "b.txt", t2, 9000, 1, 0, 0 } };
    a = mk_zip(m2, 2, &n, &L);
    same_as(Z6, Z7, "zip whose first member states no sizes", a, n, 1);
    same_as(Z6, Z7, "zip whose first member states no sizes, cut in its second", a, L.data[1] + 5, 0);
    CHECK(ps_recognise(Z7, a, L.data[1] + 5) == 0);
    free(a);
    /* a zip64 local extra field: the compressed size from it */
    zmem m3[2] = { { "a.txt", t1, 30000, 1, 0, 1 }, { "b.txt", t2, 9000, 0, 0, 0 } };
    a = mk_zip(m3, 2, &n, &L);
    expect_cut(Z7, "zip with a zip64 local extra field, cut in its data", a, L.data[0] + 9, L.dend[0]);
    expect_cut(Z7, "zip with a zip64 local extra field, cut in the next member", a, L.data[1] + 9, L.dend[1]);
    free(a);
    free(t1); free(t2);
}

/* ZIP 6's 7-Zip path (ZIP 5 refuses it): a zip 7-Zip made, as it is and cut */
static void case_zip_7z(void)
{
    if (system("7z i > /dev/null 2>&1") != 0) { fprintf(stderr, "  (no 7z on PATH: the 7-Zip zip case is skipped)\n"); return; }
    const char *td = getenv("TMPDIR");
    char tmpl[4096];
    snprintf(tmpl, sizeof tmpl, "%s/vgcutXXXXXX", td && *td ? td : "/tmp");
    char *dp = mkdtemp(tmpl);
    CHECK(dp != NULL);
    if (!dp) return;
    char path[4200], cmd[9000];
    unsigned char *t = text(90000, 13);
    snprintf(path, sizeof path, "%s/a.txt", dp);
    FILE *f = fopen(path, "wb");
    fwrite(t, 1, 90000, f); fclose(f);
    snprintf(cmd, sizeof cmd, "cd '%s' && 7z a -tzip -mx5 x.zip a.txt > /dev/null 2>&1", dp);
    CHECK(system(cmd) == 0);
    snprintf(path, sizeof path, "%s/x.zip", dp);
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (a) {
        same_as(Z6, Z7, "a zip 7-Zip made (-mx5)", a, n, 1);
        ptest_buf c, r;
        char err[256] = "";
        CHECK(ps_decode(Z5, a, n, &c, &r, err) == VG_ERR);   /* (so the case reaches version 6's own path) */
        free(c.p); free(r.p);
        const uint64_t local = 30 + 5 + (uint64_t)(a[28] | a[29] << 8);
        const uint64_t cs = (uint64_t)a[18] | (uint64_t)a[19] << 8 | (uint64_t)a[20] << 16 | (uint64_t)a[21] << 24;
        expect_cut(Z7, "a zip 7-Zip made, cut in its member", a, (size_t)(local + 1000), local + cs);
        free(a);
    }
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dp);
    CHECK(system(cmd) == 0);
    free(t);
}

/* ================================================================================================================== */

static void case_samples(const char *dir)
{
    static const struct { const char *file; const vg_plugin **P; uint64_t need; } S[] = {
        { "serafettin.rar", &R8, 45703082 }, { "fuji.themepack", &C9, 827518 }, { "test.key", &Z7, 488676 } };
    for (size_t i = 0; i < sizeof S / sizeof *S; ++i) {
        char path[4096];
        snprintf(path, sizeof path, "%s/%s", dir, S[i].file);
        size_t n = 0;
        unsigned char *a = ptest_slurp(path, &n);
        CHECK(a != NULL && n == 131072);
        if (!a) { fprintf(stderr, "  %s does not read\n", path); continue; }
        expect_cut(*S[i].P, S[i].file, a, n, S[i].need);
        /* the predecessor does not name it */
        const vg_plugin *Q = *S[i].P == R8 ? R7 : *S[i].P == C9 ? C8 : Z6;
        char err[256] = "";
        listing l;
        CHECK(ps_list(Q, a, n, &l, err) == VG_ERR && strncmp(err, VG_CUT_SHORT, strlen(VG_CUT_SHORT)) != 0);
        ps_free_listing(&l);
        free(a);
    }
}

int main(int argc, char **argv)
{
    R7 = vg_plugin_find("RAR", 7); R8 = vg_plugin_find("RAR", 8);
    C8 = vg_plugin_find("CAB", 8); C9 = vg_plugin_find("CAB", 9);
    Z5 = vg_plugin_find("ZIP", 5); Z6 = vg_plugin_find("ZIP", 6); Z7 = vg_plugin_find("ZIP", 7);
    CHECK(R7 && R8 && C8 && C9 && Z5 && Z6 && Z7);
    if (!(R7 && R8 && C8 && C9 && Z5 && Z6 && Z7)) return PTEST_DONE();
    CHECK(R8->record_kept && C9->record_kept && Z7->record_kept);
    fprintf(stderr, "RAR\n");
    case_rar4(); case_rar5(); case_rar_set(); case_rar_fallback(); case_rar_crypt();
    fprintf(stderr, "CAB\n");
    case_cab(); case_cab_fallback(); case_cab_set();
    fprintf(stderr, "ZIP\n");
    case_zip(); case_zip_descriptors(); case_zip_7z();
    if (argc > 1) { fprintf(stderr, "samples in %s\n", argv[1]); case_samples(argv[1]); }
    else fprintf(stderr, "  (no samples folder given: shared-mime-info's three cut samples are not checked)\n");
    return PTEST_DONE();
}
