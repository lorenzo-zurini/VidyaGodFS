/* test_is3ex.c - the IS3EX plugin (InstallShield 3 compressed packages, Stirling's .EX_): packages built here (the
 * signature and copyright, entries with their names and stored names, imploded streams, one with tail bytes, one that
 * does not explode), the members are the exploded files by name, everything round-trips bit for bit; streams that do not
 * follow each other or do not reach the end are not recognised; hostile files and records never crash.
 *
 * VERSION 2 (arc-implode, 12-29): version 1's package (every coded path: both literal modes, dictionary sizes 4 to 6, a
 * tail) decodes with a record of layout and implode's parameters only; a stream that does not explode, and one that
 * explodes to another size than its entry states, are kept as shipped as "<name>.dcl"; a stream PKWARE's implode does not
 * make (literals only) refuses the package where version 1 keeps it; version 1's record with that kept stream, under
 * version 2's magic, is refused by version 2's encoder and its record_kept.
 *
 * Extra arguments are real packages to round-trip too (read only), by both versions.
 */
#include "psimple.h"
#include "dcl.h"

#include <time.h>

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static const vg_plugin *P;

static ptest_buf implode(const unsigned char *d, size_t n, unsigned mode, unsigned dbits)
{
    dcl *W = dcl_new();
    size_t len = 0;
    dcl_implode(W, d, n, mode, dbits, NULL, 0, &len);
    ptest_buf z = { 0 };
    z.p = malloc(len + 8); z.cap = len + 8;
    dcl_implode(W, d, n, mode, dbits, z.p, len, &len);
    z.n = len;
    dcl_free(W);
    return z;
}

typedef struct f { const char *name, *stored; ptest_buf z; size_t orig; } f;

static ptest_buf build(f *fs, int nf)
{
    ptest_buf a = { 0 };
    const unsigned char sig[8] = { 0x2a, 0xab, 0x79, 0xd8, 0x00, 0x01, 0x00, 0x00 };
    b_put(&a, sig, 8);
    const char *cr = "Copyright (c) 1990-1995 Stirling Technologies, Inc. All Rights Reserve";
    b_put(&a, cr, strlen(cr));
    while (a.n < 78) b_u8(&a, 0);
    b_u32(&a, (uint32_t)nf);
    size_t hdr = a.n;
    for (int i = 0; i < nf; ++i) hdr += 22 + strlen(fs[i].name) + 2 + strlen(fs[i].stored);
    size_t at = hdr;
    for (int i = 0; i < nf; ++i) {
        b_u32(&a, (uint32_t)at); b_u32(&a, (uint32_t)fs[i].z.n); b_u32(&a, (uint32_t)fs[i].orig); b_zeros(&a, 8);
        b_u16(&a, (unsigned)strlen(fs[i].name)); b_put(&a, fs[i].name, strlen(fs[i].name));
        b_u16(&a, (unsigned)strlen(fs[i].stored)); b_put(&a, fs[i].stored, strlen(fs[i].stored));
        at += fs[i].z.n;
    }
    for (int i = 0; i < nf; ++i) b_put(&a, fs[i].z.p, fs[i].z.n);
    return a;
}

/* a stream PKWARE's implode does not make: every byte a literal (binary), then the end marker as implode writes it */
static ptest_buf literals_only(const unsigned char *d, size_t n)
{
    ptest_buf e = implode(d, 0, 0, 6);
    unsigned endbits = (unsigned)e.p[2] | (unsigned)e.p[3] << 8;
    ptest_buf z = { 0 };
    b_u8(&z, 0); b_u8(&z, 6);
    uint64_t acc = 0; unsigned have = 0;
    for (size_t i = 0; i <= n; ++i) {
        if (i < n) { acc |= (uint64_t)d[i] << (have + 1); have += 9; }
        else { acc |= (uint64_t)endbits << have; have += 16; }
        while (have >= 8) { b_u8(&z, (unsigned)(acc & 255)); acc >>= 8; have -= 8; }
    }
    if (have) b_u8(&z, (unsigned)(acc & 255));
    free(e.p);
    return z;
}

static uint64_t kept(const vg_plugin *Q, const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return Q->record_kept(&rr);
}


/* the listing and the decode agree: the files' sizes add up to the content */
static int sizes_match(const listing *l, size_t content_n)
{
    uint64_t t = 0;
    for (size_t k = 0; k < l->n; ++k) if (l->m[k].kind != VG_DIR) t += l->m[k].size;
    return t == content_n;
}

static void case_v2(void)
{
    const vg_plugin *P2 = vg_plugin_find("IS3EX", 2);
    CHECK(P2 != NULL && P2->record_kept != NULL);
    if (!P2) return;
    unsigned char *t1 = ps_bytes(25000, 0), *t2 = ps_bytes(3000, 1), *t3 = ps_bytes(8000, 0);
    f fs[6] = { { "install.exe", "_ins0432._mp", implode(t1, 25000, 0, 6), 25000 }, { "boot16.exe", "_inj0432._mp", implode(t2, 3000, 1, 4), 3000 },
                { "raw.bin", "_raw._mp", { 0 }, 60 }, { "wrong.dll", "_wro._mp", implode(t3, 8000, 0, 5), 8001 },
                { "empty.ini", "_emp._mp", implode(t3, 0, 1, 4), 0 }, { "ascii.txt", "_asc._mp", implode(t3, 5000, 1, 5), 5000 } };
    b_put(&fs[1].z, "\x33", 1);
    b_put(&fs[2].z, "\x07\x00", 2); b_put(&fs[2].z, t2, 58);
    ptest_buf a = build(fs, 6);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P2, a.p, a.n) == 1);
    CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.n == 6 && l.order_ok);
    {   /* an empty file's stream (too short to explode): an empty member, not damage */
        const lmember *e = ps_find(&l, "empty.ini");
        CHECK(e != NULL && e->size == 0 && ps_find(&l, "empty.ini.dcl") == NULL);
    }
    CHECK(ps_find(&l, "raw.bin") == NULL && ps_find(&l, "wrong.dll") == NULL);
    ptest_buf c, r;
    if (ps_round_trip(P2, "is3ex2", a.p, a.n, &c, &r, 60)) {
        CHECK(sizes_match(&l, c.n));
        CHECK(ps_member_is(&l, "install.exe", c.p, t1, 25000));
        CHECK(ps_member_is(&l, "boot16.exe", c.p, t2, 3000));
        CHECK(ps_member_is(&l, "ascii.txt", c.p, t3, 5000));
        CHECK(ps_member_is(&l, "raw.bin.dcl", c.p, fs[2].z.p, fs[2].z.n));
        CHECK(ps_member_is(&l, "wrong.dll.dcl", c.p, fs[3].z.p, fs[3].z.n));
        CHECK(r.n >= 64 && memcmp(r.p + r.n - 64, "VGIS3X2", 8) == 0 && r.n < 600);
        CHECK(kept(P2, &r) == 0);
        ps_hostile_record(P2, &c, &r, a.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    free(a.p);
    /* a stream implode does not make: version 2 refuses the package, version 1 keeps it */
    free(fs[5].z.p);
    fs[5].z = literals_only(t3, 5000);
    fs[5].name = "hand.txt";
    a = build(fs, 6);
    {
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        ptest_buf cw = { 0 }, rw = { 0 };
        vg_writer W = ptest_writer(&cw), R = ptest_writer(&rw);
        err[0] = 0;
        CHECK(P2->decode(&rd, &W, &R, err, sizeof err) == VG_ERR && strstr(err, "hand.txt") && strstr(err, "plugin gap"));
        free(cw.p); free(rw.p);
    }
    if (ps_round_trip(P, "is3ex1-kept", a.p, a.n, &c, &r, 10)) {
        CHECK(kept(P, &r) >= fs[5].z.n);
        memcpy(r.p + r.n - 64, "VGIS3X2", 8);
        CHECK(kept(P2, &r) == UINT64_MAX);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL && strstr(err, "kept segment"));
        if (e) P2->encoder_close(e);
        free(c.p); free(r.p);
    }
    free(a.p);
    for (int i = 0; i < 6; ++i) free(fs[i].z.p);
    free(t1); free(t2); free(t3);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("IS3EX", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *t1 = ps_bytes(25000, 0), *t2 = ps_bytes(3000, 1);
    f fs[3] = { { "install.exe", "_ins0432._mp", implode(t1, 25000, 0, 6), 25000 }, { "boot16.exe", "_inj0432._mp", implode(t2, 3000, 1, 4), 3000 },
                { "raw.bin", "_raw._mp", { 0 }, 60 } };
    b_put(&fs[1].z, "\x33", 1);
    b_put(&fs[2].z, "\x07\x00", 2); b_put(&fs[2].z, t2, 58);
    ptest_buf a = build(fs, 3);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3 && l.order_ok);
    ptest_buf c, r;
    if (ps_round_trip(P, "is3ex", a.p, a.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "install.exe", c.p, t1, 25000));
        CHECK(ps_member_is(&l, "boot16.exe", c.p, t2, 3000));
        CHECK(ps_member_is(&l, "raw.bin", c.p, fs[2].z.p, fs[2].z.n));
        ps_hostile_record(P, &c, &r, a.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, 200, 200);
    b_u8(&a, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.n--;
    a.p[1] ^= 1;                                             /* the signature */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.p[1] ^= 1;
    p32(a.p + 82, a.p[82] + 1u);                              /* the first stream's offset one on */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    for (int i = 0; i < 3; ++i) free(fs[i].z.p);
    free(t1); free(t2);
    case_v2();
    const vg_plugin *P2 = vg_plugin_find("IS3EX", 2);
    for (int i = 1; i < argc && P2; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        for (int v = 1; v <= 2; ++v) {
            const vg_plugin *Q = v == 1 ? P : P2;
            double t0 = now_s();
            if (ps_round_trip(Q, argv[i], x, n, &c, &r, 20)) {
                fprintf(stderr, "  IS3EX %d %s: content %zu, record %zu (container %zu), record_kept %llu, %.2f s\n", v, argv[i], c.n, r.n, n,
                        (unsigned long long)kept(Q, &r), now_s() - t0);
                free(c.p); free(r.p);
            }
        }
        free(x);
    }
    return PTEST_DONE();
}
