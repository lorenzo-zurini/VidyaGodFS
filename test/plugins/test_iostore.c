/* test_iostore.c - the IOSTORE plugin (an Unreal I/O store .ucas, side input its .utoc): containers made here (version 8
 * tables, a directory index of nested folders under "../../../", a chunk of two stored blocks with fill between them,
 * a chunk of one, a chunk no file names, a chunk whose block is "Oodle" (kept as it is and listed nowhere), an empty
 * chunk; a version 3 one with no index) list each stored chunk by its name with its bytes and are made again bit for
 * bit; a .utoc that is not one, an encrypted one, a chunk off its blocks are refused; damaged .utoc, .ucas and record
 * never crash.
 *
 * Extra arguments: pairs of real .ucas and .utoc files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

extern const vg_plugin vg_plugin_iostore;
static const vg_plugin *P = &vg_plugin_iostore;
int vg_iostore_stats(const vg_reader *ucas, const vg_reader *utoc, uint64_t out[7], char *err, size_t errlen);

#define BS 4096u   /* the compression block size here */

static void b_be40(ptest_buf *b, uint64_t v) { for (int i = 4; i >= 0; --i) b_u8(b, (unsigned)(v >> (8 * i)) & 255); }
static void b_le(ptest_buf *b, uint64_t v, int n) { for (int i = 0; i < n; ++i) b_u8(b, (unsigned)(v >> (8 * i)) & 255); }
static void b_fstr(ptest_buf *b, const char *s) { b_u32(b, (uint32_t)strlen(s) + 1); b_put(b, s, strlen(s) + 1); }

typedef struct blk { uint64_t at; uint32_t cs, us; unsigned m; } blk;

typedef struct pair { ptest_buf ucas, utoc; unsigned char *data[5]; size_t len[5]; } pair;

/* chunks: 0 "A/x.uasset" 5000 bytes stored (2 blocks), 1 "A/B/y.ubulk" 100 stored, 2 no name 300 stored, 3 "A/z.uasset"
 * 4096 decoded in one "Oodle" block of 777 bytes, 4 "A/B/empty" 0 bytes */
static pair make(unsigned version, unsigned flags, int with_dir)
{
    pair X;
    memset(&X, 0, sizeof X);
    const size_t len[5] = { 5000, 100, 300, 4096, 0 };
    blk B[8];
    size_t nb = 0;
    uint64_t uoff[5];
    uint64_t u = 0;
    for (int c = 0; c < 5; ++c) {
        X.len[c] = len[c];
        X.data[c] = ps_bytes(len[c], c == 3 ? 1 : 0);
        for (size_t i = 0; i < len[c]; ++i) X.data[c][i] = (unsigned char)(X.data[c][i] + c);
        uoff[c] = u;
        for (size_t at = 0; at < len[c]; at += BS) {
            const uint32_t us = (uint32_t)(len[c] - at < BS ? len[c] - at : BS);
            B[nb].us = us;
            B[nb].m = c == 3 ? 1 : 0;
            B[nb].cs = c == 3 ? 777 : us;
            B[nb].at = X.ucas.n;
            if (c == 3) { unsigned char *r = ps_bytes(777, 1); b_put(&X.ucas, r, 777); free(r); }
            else b_put(&X.ucas, X.data[c] + at, us);
            /* fill to 16, and the first chunk's blocks to 64 bytes with nonzero bytes */
            while (X.ucas.n % (c == 0 ? 64 : 16)) b_u8(&X.ucas, c == 0 ? 0xA5 : 0);
            ++nb;
        }
        u += (len[c] + BS - 1) / BS * BS;
    }
    ptest_buf *t = &X.utoc;
    const char magic[] = "-==--==--==--==-";
    b_put(t, magic, 16);
    b_u8(t, version); b_u8(t, 0); b_u16(t, 0);
    b_u32(t, 144); b_u32(t, 5); b_u32(t, (uint32_t)nb); b_u32(t, 12); b_u32(t, 1); b_u32(t, 32); b_u32(t, BS);
    ptest_buf dir = { 0 };
    if (with_dir) {
        b_fstr(&dir, "../../../");
        /* directories: 0 root, 1 "A" (child of root), 2 "B" (child of A) */
        b_u32(&dir, 3);
        b_u32(&dir, UINT32_MAX); b_u32(&dir, 1); b_u32(&dir, UINT32_MAX); b_u32(&dir, UINT32_MAX);
        b_u32(&dir, 0); b_u32(&dir, 2); b_u32(&dir, UINT32_MAX); b_u32(&dir, 0);
        b_u32(&dir, 1); b_u32(&dir, UINT32_MAX); b_u32(&dir, UINT32_MAX); b_u32(&dir, 2);
        /* files: 0 x.uasset (chunk 0) -> 1 z.uasset (chunk 3); 2 y.ubulk (chunk 1) -> 3 empty (chunk 4) */
        b_u32(&dir, 4);
        b_u32(&dir, 2); b_u32(&dir, 1); b_u32(&dir, 0);
        b_u32(&dir, 3); b_u32(&dir, UINT32_MAX); b_u32(&dir, 3);
        b_u32(&dir, 4); b_u32(&dir, 3); b_u32(&dir, 1);
        b_u32(&dir, 6); b_u32(&dir, UINT32_MAX); b_u32(&dir, 4);
        /* strings */
        b_u32(&dir, 7);
        b_fstr(&dir, "A"); b_fstr(&dir, "B"); b_fstr(&dir, "x.uasset"); b_fstr(&dir, "z.uasset"); b_fstr(&dir, "y.ubulk");
        /* (one UTF-16 name: "é.txt" is unused; "empty" as UTF-16) */
        b_u32(&dir, (uint32_t)-4); b_u16(&dir, 0xE9); b_u16(&dir, 'x'); b_u16(&dir, 'y'); b_u16(&dir, 0);
        b_u32(&dir, (uint32_t)-6); b_u16(&dir, 'e'); b_u16(&dir, 'm'); b_u16(&dir, 'p'); b_u16(&dir, 't'); b_u16(&dir, 'y'); b_u16(&dir, 0);
    }
    b_u32(t, (uint32_t)dir.n);
    b_u32(t, 1);                               /* partitions */
    b_le(t, 0x1122334455667788ull, 8);          /* container ID */
    b_zeros(t, 16);                             /* key GUID */
    b_u8(t, flags | (with_dir ? 8 : 0)); b_u8(t, 0); b_u16(t, 0);
    b_u32(t, version >= 4 ? 2 : 0);             /* seeds */
    b_le(t, UINT64_MAX, 8);                     /* partition size */
    b_u32(t, version >= 5 ? 1 : 0);             /* chunks without a perfect hash */
    b_u32(t, 0);
    b_zeros(t, 40);
    for (int c = 0; c < 5; ++c) { b_le(t, 0xABCD000000000000ull + (uint64_t)c, 8); b_u16(t, 0); b_u8(t, 0); b_u8(t, c == 1 ? 2 : c == 2 ? 9 : 1); }
    for (int c = 0; c < 5; ++c) { b_be40(t, uoff[c]); b_be40(t, len[c]); }
    if (version >= 4) { b_u32(t, 7); b_u32(t, 9); }
    if (version >= 5) b_u32(t, 2);
    for (size_t i = 0; i < nb; ++i) { b_le(t, B[i].at, 5); b_le(t, B[i].cs, 3); b_le(t, B[i].us, 3); b_u8(t, B[i].m); }
    b_name(t, "Oodle", 32);
    b_put(t, dir.p, dir.n);
    b_zeros(t, 24 * 5);                         /* the chunks' metadata */
    free(dir.p);
    b_zeros(&X.ucas, 9);                        /* a tail after the last block */
    return X;
}

static void pair_free(pair *X) { free(X->ucas.p); free(X->utoc.p); for (int c = 0; c < 5; ++c) free(X->data[c]); }

static int list_of(const unsigned char *u, size_t un, const unsigned char *t, size_t tn, listing *l, char *err)
{
    ptest_mem m, s;
    vg_reader r = ptest_reader(&m, u, un), side = ptest_reader(&s, t, tn);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->list_sides(&r, &side, ps_collect, l, err, 256);
}

static int decode_of(const unsigned char *u, size_t un, const unsigned char *t, size_t tn, ptest_buf *c, ptest_buf *r, char *err)
{
    ptest_mem m, s;
    vg_reader rd = ptest_reader(&m, u, un), side = ptest_reader(&s, t, tn);
    memset(c, 0, sizeof *c); memset(r, 0, sizeof *r);
    vg_writer cw = ptest_writer(c), rw = ptest_writer(r);
    return P->decode_sides(&rd, &side, &cw, &rw, err, 256);
}

/* decode, then the .ucas made again whole and in odd pieces */
static int round_trip(const char *label, const unsigned char *u, size_t un, const unsigned char *t, size_t tn, ptest_buf *c, ptest_buf *r)
{
    char err[256] = "";
    int ok = decode_of(u, un, t, tn, c, r, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    ptest_mem cm, rm, sm;
    vg_reader cr = ptest_reader(&cm, c->p, c->n), rr = ptest_reader(&rm, r->p, r->n), side = ptest_reader(&sm, t, tn);
    CHECK(P->encoded_size_sides(&cr, &rr, &side, err, sizeof err) == un);
    void *e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
    CHECK(e != NULL);
    if (!e) return 0;
    unsigned char *o = malloc(un ? un : 1);
    int whole = P->encode(e, 0, o, un, err, sizeof err) == VG_OK && memcmp(o, u, un) == 0;
    CHECK(whole);
    memset(o, 0, un);
    int seq = 1;
    for (size_t at = 0; at < un && seq;) {
        size_t k = 1 + (size_t)(ps_rnd() % 3000);
        if (k > un - at) k = un - at;
        seq = P->encode(e, at, o + at, k, err, sizeof err) == VG_OK;
        at += k;
    }
    CHECK(seq && memcmp(o, u, un) == 0);
    CHECK(un == 0 || P->encode(e, un - 1, o, 2, err, sizeof err) != VG_OK);
    P->encoder_close(e);
    free(o);
    return whole && seq;
}

static void synthetic(unsigned version, int with_dir)
{
    pair X = make(version, 1, with_dir);
    listing l;
    char err[256] = "";
    ptest_mem m;
    vg_reader r = ptest_reader(&m, X.ucas.p, X.ucas.n);
    CHECK(P->recognise(&r) == 0);
    CHECK(list_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &l, err) == VG_OK);
    CHECK(l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    if (round_trip(with_dir ? "version 8, indexed" : "no index", X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &c, &rec)) {
        const lmember *a = ps_find(&l, with_dir ? "A/x.uasset" : "_chunks/ExportBundleData/000000000000cdab00000001");
        CHECK(a != NULL);
        /* x.uasset is two blocks, back to back in the content: one extent */
        if (a) CHECK(a->size == 5000 && a->nx == 1 && memcmp(c.p + a->at, X.data[0], 5000) == 0);
        CHECK(with_dir ? ps_member_is(&l, "A/B/y.ubulk", c.p, X.data[1], 100) : 1);
        CHECK(ps_member_is(&l, "_chunks/ShaderCode/020000000000cdab00000009", c.p, X.data[2], 300));
        /* the Oodle chunk is listed nowhere; the empty one is */
        CHECK(ps_find(&l, "A/z.uasset") == NULL);
        CHECK(!with_dir || ps_member_is(&l, "A/B/empty", c.p, "", 0));
        /* the content is the stored chunks' bytes: 5000 + 100 + 300 */
        CHECK(c.n == 5400);
        uint64_t st[7];
        ptest_mem um, tm;
        vg_reader ur = ptest_reader(&um, X.ucas.p, X.ucas.n), tr = ptest_reader(&tm, X.utoc.p, X.utoc.n);
        CHECK(vg_iostore_stats(&ur, &tr, st, err, sizeof err) == VG_OK && st[0] == 5 && st[1] == 4 && st[2] == 1 && st[5] == 1 && st[6] == 777);
        free(c.p); free(rec.p);
    }
    ps_free_listing(&l);
    pair_free(&X);
}

static void hostile(void)
{
    pair X = make(8, 1, 1);
    unsigned char *t = malloc(X.utoc.n), *u = malloc(X.ucas.n);
    int made = 1;
    for (int k = 0; k < 600; ++k) {
        memcpy(t, X.utoc.p, X.utoc.n);
        memcpy(u, X.ucas.p, X.ucas.n);
        size_t tn = X.utoc.n, un = X.ucas.n;
        for (int f = 0, nf = 1 + (int)(ps_rnd() % 4); f < nf; ++f) {
            size_t at = (size_t)(ps_rnd() % tn);
            t[at] = (ps_rnd() % 2) ? (unsigned char)ps_rnd() : (unsigned char)(t[at] ^ (1u << (ps_rnd() % 8)));
        }
        if (k % 5 == 1) u[ps_rnd() % un] ^= 0x10;
        if (k % 7 == 3) tn = (size_t)(ps_rnd() % tn);
        if (k % 11 == 5) un = (size_t)(ps_rnd() % un);
        listing l;
        char err[256];
        (void)list_of(u, un, t, tn, &l, err);
        ps_free_listing(&l);
        ptest_buf c, r;
        if (decode_of(u, un, t, tn, &c, &r, err) == VG_OK) {
            ptest_mem cm, rm, sm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n), side = ptest_reader(&sm, t, tn);
            void *e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
            unsigned char *o = malloc(un ? un : 1);
            if (!e || P->encode(e, 0, o, un, err, sizeof err) != VG_OK || memcmp(o, u, un) != 0) made = 0;
            if (e) P->encoder_close(e);
            free(o);
        }
        free(c.p); free(r.p);
    }
    CHECK(made);
    /* a damaged record: refused or read without a crash */
    ptest_buf c, r;
    char err[256];
    CHECK(decode_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &c, &r, err) == VG_OK);
    unsigned char *x = malloc(r.n), *o = malloc(X.ucas.n);
    for (int k = 0; k < 300; ++k) {
        memcpy(x, r.p, r.n);
        x[ps_rnd() % r.n] ^= (unsigned char)(1u << (ps_rnd() % 8));
        ptest_mem cm, rm, sm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, x, r.n), side = ptest_reader(&sm, X.utoc.p, X.utoc.n);
        uint64_t es = P->encoded_size_sides(&cr, &rr, &side, err, sizeof err);
        void *e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
        if (e) { if (es != UINT64_MAX && es <= X.ucas.n) (void)P->encode(e, 0, o, (size_t)es, err, sizeof err); P->encoder_close(e); }
    }
    free(x); free(o); free(c.p); free(r.p);
    free(t); free(u);
    pair_free(&X);
}

static void refused(void)
{
    char err[256];
    ptest_buf c, r;
    listing l;
    /* encrypted */
    pair X = make(8, 1 | 2, 1);
    CHECK(decode_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &c, &r, err) != VG_OK && strstr(err, "encrypted"));
    free(c.p); free(r.p);
    pair_free(&X);
    /* not a .utoc */
    X = make(8, 1, 1);
    X.utoc.p[3] = 'x';
    CHECK(list_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &l, err) != VG_OK);
    ps_free_listing(&l);
    X.utoc.p[3] = '-';
    /* chunk 1 moved off its block (offset + 1) */
    const size_t ol = 144 + 12 * 5 + 10 * 1 + 4;
    X.utoc.p[ol] ^= 1;
    CHECK(list_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &l, err) != VG_OK);
    ps_free_listing(&l);
    X.utoc.p[ol] ^= 1;
    /* a block marked stored whose stored size is not its decoded size: its chunk (y.ubulk, block 2) is listed nowhere */
    {
        const size_t be = 144 + 12 * 5 + 10 * 5 + 4 * 2 + 4 + 12 * 2 + 5;   /* (version 8: block 2's stored size) */
        X.utoc.p[be] ^= 1;
        CHECK(list_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &l, err) == VG_OK && ps_find(&l, "A/B/y.ubulk") == NULL && ps_find(&l, "A/x.uasset") != NULL);
        ps_free_listing(&l);
        CHECK(decode_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &c, &r, err) == VG_OK && c.n == 5300);
        free(c.p); free(r.p);
        X.utoc.p[be] ^= 1;
    }
    /* a .ucas cut short: a block outside it */
    CHECK(list_of(X.ucas.p, X.ucas.n - 2000, X.utoc.p, X.utoc.n, &l, err) != VG_OK);
    ps_free_listing(&l);
    CHECK(list_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &l, err) == VG_OK);
    ps_free_listing(&l);
    pair_free(&X);
}

static void real(const char *ucas, const char *utoc)
{
    size_t un = 0, tn = 0;
    unsigned char *u = ptest_slurp(ucas, &un), *t = ptest_slurp(utoc, &tn);
    CHECK(u && t);
    ptest_buf c, r;
    if (u && t && round_trip(ucas, u, un, t, tn, &c, &r)) {
        listing l;
        char err[256];
        CHECK(list_of(u, un, t, tn, &l, err) == VG_OK);
        fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu, record %zu\n", ucas, un, l.n, c.n, r.n);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(u); free(t);
}

int main(int argc, char **argv)
{
    synthetic(8, 1);
    synthetic(5, 1);
    synthetic(4, 1);
    synthetic(3, 0);
    refused();
    hostile();
    for (int i = 1; i + 1 < argc; i += 2) real(argv[i], argv[i + 1]);
    return PTEST_DONE();
}
