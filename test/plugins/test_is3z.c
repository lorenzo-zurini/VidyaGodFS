/* test_is3z.c - the IS3Z plugin (InstallShield 3 Z archives, _SETUP.LIB): archives built here (the 255-byte header,
 * imploded streams of each literal mode, a stream with tail bytes, a stream that does not explode, two directories, the
 * tables at the end), the members are the exploded files by directory and name, everything round-trips bit for bit; a
 * file table that does not end the archive, a stream overlapping the tables are not recognised; hostile files and
 * records never crash.
 *
 * VERSION 2 (arc-implode, 12-29): the same archives with their files' true sizes decode with a record of layout and
 * implode's parameters only (every coded stream of version 1: both literal modes, the three dictionary sizes, a tail);
 * a stream that does not explode, and one that explodes to another size than its entry states, are kept as shipped as
 * members "<path>.dcl" whose bytes are the streams; a stream PKWARE's implode does not make (literals only, a hand-made
 * coder's) refuses the archive, where version 1 keeps it; version 1's record with that kept stream, under version 2's
 * magic, is refused by version 2's encoder and its record_kept; version 1's own archive (sizes that are not the files')
 * reads under version 2 with every stream kept as shipped.
 *
 * Extra arguments are real Z archives to round-trip too (read only), by both versions.
 */
#include "psimple.h"
#include "dcl.h"

#include <time.h>

static double ptest_now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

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

typedef struct f { const char *name; unsigned dir; ptest_buf z; } f;

static uint32_t g_size[8];   /* the sizes the entries state (version 2's cases), else 12345 */
static int g_sized;

static ptest_buf build(f *fs, int nf, const char *const *dirs, int nd)
{
    ptest_buf a = { 0 };
    b_zeros(&a, 255);
    size_t *off = calloc((size_t)nf, sizeof *off);
    for (int i = 0; i < nf; ++i) { off[i] = a.n; b_put(&a, fs[i].z.p, fs[i].z.n); }
    size_t dt = a.n;
    for (int d = 0; d < nd; ++d) {
        size_t nl = strlen(dirs[d]), es = 6 + nl + 5;
        unsigned cnt = 0;
        for (int i = 0; i < nf; ++i) cnt += fs[i].dir == (unsigned)d;
        b_u16(&a, cnt); b_u16(&a, (unsigned)es); b_u16(&a, (unsigned)nl); b_put(&a, dirs[d], nl); b_zeros(&a, 5);
    }
    size_t ft = a.n;
    for (int i = 0; i < nf; ++i) {
        size_t nl = strlen(fs[i].name), el = 30 + nl + 12;
        b_u8(&a, 0); b_u16(&a, fs[i].dir); b_u32(&a, g_sized ? g_size[i] : 12345); b_u32(&a, (uint32_t)fs[i].z.n); b_u32(&a, (uint32_t)off[i]);
        b_u32(&a, 0x5bce1f92u); b_u32(&a, 0x80); b_u16(&a, (unsigned)el); b_u32(&a, 0); b_u8(&a, (unsigned)nl);
        b_put(&a, fs[i].name, nl); b_zeros(&a, 12);
    }
    p32(a.p, 0x8C655D13u); a.p[4] = 0x3a; a.p[5] = 1; a.p[6] = 2;
    a.p[12] = (unsigned char)nf; a.p[13] = 0;
    p32(a.p + 18, (uint32_t)a.n);
    p32(a.p + 41, (uint32_t)dt); p32(a.p + 45, (uint32_t)(ft - dt)); a.p[49] = (unsigned char)nd; a.p[50] = 0;
    p32(a.p + 51, (uint32_t)ft); p32(a.p + 55, (uint32_t)(a.n - ft));
    free(off);
    return a;
}

/* a stream PKWARE's implode does not make: every byte a literal (binary), then the end marker as implode writes it */
static ptest_buf literals_only(const unsigned char *d, size_t n)
{
    ptest_buf e = implode(d, 0, 0, 6);                  /* header, the end marker's 16 bits */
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
    const vg_plugin *P2 = vg_plugin_find("IS3Z", 2);
    CHECK(P2 != NULL && P2->record_kept != NULL && P->record_kept != NULL);
    if (!P2) return;
    unsigned char *t1 = ps_bytes(30000, 0), *t2 = ps_bytes(4000, 1), *t3 = ps_bytes(9000, 0);
    /* every coded path of version 1, the files' true sizes */
    f fs[7] = { { "INST.BMP", 0, implode(t1, 30000, 0, 6) }, { "readme.txt", 1, implode(t1, 7000, 1, 5) },
                { "tail.dll", 1, implode(t2, 4000, 0, 4) }, { "raw.bin", 0, { 0 } },
                { "short.exe", 1, implode(t3, 9000, 0, 6) }, { "ascii4.txt", 0, implode(t3, 3000, 1, 4) },
                { "empty.ini", 1, implode(t3, 0, 0, 6) } };
    b_put(&fs[2].z, "\x11\x22", 2);
    b_put(&fs[3].z, "\x09\x09", 2); b_put(&fs[3].z, t2, 100);
    uint32_t sz[7] = { 30000, 7000, 4000, 102, 8999, 3000, 0 };   /* short.exe: its entry says a byte fewer */
    memcpy(g_size, sz, sizeof sz); g_sized = 1;
    const char *dirs[2] = { "", "PROGRAM" };
    ptest_buf a = build(fs, 7, dirs, 2);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P2, a.p, a.n) == 1);
    CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 8);
    {   /* an empty file's stream (too short to explode): an empty member, not damage */
        const lmember *e = ps_find(&l, "PROGRAM/empty.ini");
        CHECK(e != NULL && e->size == 0 && ps_find(&l, "PROGRAM/empty.ini.dcl") == NULL);
    }
    CHECK(ps_find(&l, "raw.bin") == NULL && ps_find(&l, "PROGRAM/short.exe") == NULL);
    ptest_buf c, r;
    if (ps_round_trip(P2, "is3z2", a.p, a.n, &c, &r, 80)) {
        CHECK(sizes_match(&l, c.n));
        CHECK(ps_member_is(&l, "INST.BMP", c.p, t1, 30000));
        CHECK(ps_member_is(&l, "PROGRAM/readme.txt", c.p, t1, 7000));
        CHECK(ps_member_is(&l, "PROGRAM/tail.dll", c.p, t2, 4000));
        CHECK(ps_member_is(&l, "ascii4.txt", c.p, t3, 3000));
        CHECK(ps_member_is(&l, "raw.bin.dcl", c.p, fs[3].z.p, fs[3].z.n));
        CHECK(ps_member_is(&l, "PROGRAM/short.exe.dcl", c.p, fs[4].z.p, fs[4].z.n));
        CHECK(r.n >= 64 && memcmp(r.p + r.n - 64, "VGIS3Z2", 8) == 0 && r.n < 900);
        CHECK(kept(P2, &r) == 0);
        ps_hostile_record(P2, &c, &r, a.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    /* version 1 keeps short.exe SR_KEEP (it explodes, to another size than stated, and implode makes it: so CODED there) */
    if (ps_round_trip(P, "is3z1-sized", a.p, a.n, &c, &r, 10)) { CHECK(kept(P, &r) == 0); free(c.p); free(r.p); }
    free(a.p);
    /* a stream implode does not make: version 2 refuses the archive, version 1 keeps it */
    free(fs[5].z.p);
    fs[5].z = literals_only(t3, 3000);
    sz[5] = 3000; g_size[5] = 3000; fs[5].name = "hand.txt";
    a = build(fs, 7, dirs, 2);
    {
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        ptest_buf cw = { 0 }, rw = { 0 };
        vg_writer W = ptest_writer(&cw), R = ptest_writer(&rw);
        err[0] = 0;
        CHECK(P2->decode(&rd, &W, &R, err, sizeof err) == VG_ERR && strstr(err, "hand.txt") && strstr(err, "plugin gap"));
        free(cw.p); free(rw.p);
    }
    CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && ps_find(&l, "hand.txt") != NULL);   /* it lists (it explodes) */
    ps_free_listing(&l);
    if (ps_round_trip(P, "is3z1-kept", a.p, a.n, &c, &r, 10)) {
        CHECK(kept(P, &r) >= fs[5].z.n);
        /* version 1's record under version 2's magic: version 2's encoder and record_kept refuse it */
        memcpy(r.p + r.n - 64, "VGIS3Z2", 8);
        CHECK(kept(P2, &r) == UINT64_MAX);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL && strstr(err, "kept segment"));
        if (e) P2->encoder_close(e);
        free(c.p); free(r.p);
    }
    free(a.p);
    /* version 1's own archive (every size 12345): version 2 keeps every stream as shipped, a record of layout only */
    g_sized = 0;
    a = build(fs, 4, dirs, 2);
    if (ps_round_trip(P2, "is3z2-v1-archive", a.p, a.n, &c, &r, 20)) {
        CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && ps_find(&l, "INST.BMP.dcl") && ps_find(&l, "PROGRAM/tail.dll.dcl"));
        ps_free_listing(&l);
        CHECK(kept(P2, &r) == 0);
        free(c.p); free(r.p);
    }
    free(a.p);
    for (int i = 0; i < 7; ++i) free(fs[i].z.p);
    free(t1); free(t2); free(t3);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("IS3Z", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *t1 = ps_bytes(30000, 0), *t2 = ps_bytes(4000, 1);
    f fs[4] = { { "INST.BMP", 0, implode(t1, 30000, 0, 6) }, { "readme.txt", 1, implode(t1, 7000, 1, 5) },
                { "tail.dll", 1, implode(t2, 4000, 0, 4) }, { "raw.bin", 0, { 0 } } };
    b_put(&fs[2].z, "\x11\x22", 2);
    b_put(&fs[3].z, "\x09\x09", 2); b_put(&fs[3].z, t2, 100);
    const char *dirs[2] = { "", "PROGRAM" };
    ptest_buf a = build(fs, 4, dirs, 2);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 5);
    ptest_buf c, r;
    if (ps_round_trip(P, "is3z", a.p, a.n, &c, &r, 80)) {
        CHECK(ps_member_is(&l, "INST.BMP", c.p, t1, 30000));
        CHECK(ps_member_is(&l, "PROGRAM/readme.txt", c.p, t1, 7000));
        CHECK(ps_member_is(&l, "PROGRAM/tail.dll", c.p, t2, 4000));
        CHECK(ps_member_is(&l, "raw.bin", c.p, fs[3].z.p, fs[3].z.n));
        ps_hostile_record(P, &c, &r, a.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, 255, 200);
    /* a byte after the file table */
    b_u8(&a, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.n--;
    /* the last stream's size reaching into the tables (entry 3: raw.bin, the last stream) */
    size_t ft = (size_t)a.p[51] | (size_t)a.p[52] << 8 | (size_t)a.p[53] << 16;
    size_t e3 = ft;
    for (int i = 0; i < 3; ++i) e3 += (size_t)a.p[e3 + 23] | (size_t)a.p[e3 + 24] << 8;
    p32(a.p + e3 + 7, (uint32_t)(fs[3].z.n + 1));
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    p32(a.p + e3 + 7, (uint32_t)fs[3].z.n);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    /* bytes in the file table after its last entry */
    b_zeros(&a, 3);
    p32(a.p + 55, (uint32_t)(a.n - ft));
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    for (int i = 0; i < 4; ++i) free(fs[i].z.p);
    free(t1); free(t2);
    case_v2();
    const vg_plugin *P2 = vg_plugin_find("IS3Z", 2);
    for (int i = 1; i < argc && P2; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        for (int v = 1; v <= 2; ++v) {
            const vg_plugin *Q = v == 1 ? P : P2;
            double t0 = ptest_now();
            if (ps_round_trip(Q, argv[i], x, n, &c, &r, 20)) {
                listing ll;
                char e2[256];
                size_t dcl = 0;
                if (ps_list(Q, x, n, &ll, e2) == VG_OK)
                    for (size_t k = 0; k < ll.n; ++k) dcl += strlen(ll.m[k].path) > 4 && !strcmp(ll.m[k].path + strlen(ll.m[k].path) - 4, ".dcl");
                ps_free_listing(&ll);
                fprintf(stderr, "  IS3Z %d %s: content %zu, record %zu (container %zu), record_kept %llu, kept as shipped %zu, %.2f s\n", v,
                        argv[i], c.n, r.n, n, (unsigned long long)kept(Q, &r), dcl, ptest_now() - t0);
                free(c.p); free(r.p);
            }
        }
        free(x);
    }
    return PTEST_DONE();
}
