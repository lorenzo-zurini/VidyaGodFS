/* test_iostore.c - the IOSTORE plugin (an Unreal I/O store .ucas, side input its .utoc): containers made here (version 8
 * tables, a directory index of nested folders under "../../../", a chunk of two stored blocks with fill between them,
 * a chunk of one, a chunk no file names, a chunk whose block is "Oodle" (kept as it is and listed nowhere), an empty
 * chunk; a version 3 one with no index) list each stored chunk by its name with its bytes and are made again bit for
 * bit; a .utoc that is not one, an encrypted one, a chunk off its blocks are refused; damaged .utoc, .ucas and record
 * never crash.
 *
 * Extra arguments: pairs of real .ucas and .utoc files to round-trip too (read only), their numbers printed.
 */
#include "krakenlz.h"
#include "psimple.h"

extern const vg_plugin vg_plugin_iostore, vg_plugin_iostore2, vg_plugin_iostore3;
int vg_iostore3_record_stats(const vg_reader *record, uint64_t count[5], uint64_t bytes[5], char *err, size_t errlen);
static const vg_plugin *P = &vg_plugin_iostore;
int vg_iostore2_record_stats(const vg_reader *record, uint64_t count[6], uint64_t bytes[6], char *err, size_t errlen);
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

/* ---- version 2: Oodle blocks ------------------------------------------------------------------------------------ */

/* a block as the test writes it: stored (method 0), an Oodle (Kraken) stream of one quantum filled with one byte, one
 * stored quantum, or an Oodle "stream" of codec 7 (not decoded: kept raw, its chunk unlisted) */
enum { B_STORED, B_FILL, B_SQUANT, B_BAD, B_OTHER, B_SBLOCK, B_LZ, B_SHORT };
/* (B_OTHER: an Oodle fill quantum under the method "Zlib"; B_SBLOCK an Oodle stored block; B_LZ krakenlz.h's Kraken LZ
 * stream, 600 bytes decoded; B_SHORT stored (method 0), 10 bytes fewer than its decoded size says) */
static int orphan_lz;   /* make2: one more block, krakenlz.h's stream, that no chunk names */
typedef struct bspec { int kind; size_t us; unsigned char byte; } bspec;

static void oodle_block(ptest_buf *u, const bspec *b, const unsigned char *d)
{
    if (b->kind == B_FILL) { b_u8(u, 0x8C); b_u8(u, 6); b_u8(u, 0x07); b_u8(u, 0xFF); b_u8(u, 0xFF); b_u8(u, b->byte); }
    else if (b->kind == B_SBLOCK) { b_u8(u, 0xCC); b_u8(u, 6); b_put(u, d, b->us); }
    else if (b->kind == B_LZ) b_put(u, LZ_BLOCK, sizeof LZ_BLOCK);
    else if (b->kind == B_SQUANT) { const uint32_t h = (uint32_t)b->us - 1; b_u8(u, 0x8C); b_u8(u, 6); b_u8(u, h >> 16); b_u8(u, (h >> 8) & 255); b_u8(u, h & 255); b_put(u, d, b->us); }
    else { b_u8(u, 0x8C); b_u8(u, 7); b_put(u, d, 40); }
}

/* chunks of blocks (bs: per chunk, its blocks), no directory index; fill between blocks: 16-byte alignment, then
 * (after block 1) 300 zeros and 5 other bytes. Returns the pair and each chunk's decoded bytes. */
static pair make2(const bspec *const *bs, const size_t *nbs, int nchunks, unsigned char **dec, size_t *decn)
{
    pair X;
    memset(&X, 0, sizeof X);
    unsigned char *t = ps_bytes(20000, 0);
    blk B[32];
    size_t nb = 0;
    uint64_t uoff[8], u = 0;
    for (int c = 0; c < nchunks; ++c) {
        uoff[c] = u;
        size_t tot = 0;
        for (size_t k = 0; k < nbs[c]; ++k) tot += bs[c][k].us;
        dec[c] = malloc(tot ? tot : 1);
        decn[c] = 0;
        for (size_t k = 0; k < nbs[c]; ++k) {
            const bspec *b = &bs[c][k];
            const unsigned char *src = b->kind == B_LZ ? (const unsigned char *)LZ_TEXT : t + 97 * (size_t)c + 13 * k;
            B[nb].at = X.ucas.n;
            B[nb].us = (uint32_t)b->us;
            if (b->kind == B_STORED) { b_put(&X.ucas, src, b->us); B[nb].m = 0; memcpy(dec[c] + decn[c], src, b->us); }
            else if (b->kind == B_SHORT) { b_put(&X.ucas, src, b->us - 10); B[nb].m = 0; memcpy(dec[c] + decn[c], src, b->us - 10); }
            else if (b->kind == B_OTHER) {
                const bspec f = { B_FILL, b->us, b->byte };
                oodle_block(&X.ucas, &f, src);
                B[nb].m = 2;
                memset(dec[c] + decn[c], b->byte, b->us);
            } else {
                oodle_block(&X.ucas, b, src);
                B[nb].m = 1;
                if (b->kind == B_FILL) memset(dec[c] + decn[c], b->byte, b->us);
                else memcpy(dec[c] + decn[c], src, b->us);
            }
            decn[c] += b->us;
            B[nb].cs = (uint32_t)(X.ucas.n - B[nb].at);
            while (X.ucas.n % 16) b_u8(&X.ucas, 0);
            if (nb == 1) { b_zeros(&X.ucas, 300); b_put(&X.ucas, "\1\2\3\4\5", 5); while (X.ucas.n % 16) b_u8(&X.ucas, 0); }
            ++nb;
        }
        u += (tot + BS - 1) / BS * BS;
    }
    if (orphan_lz) {
        B[nb].at = X.ucas.n; B[nb].us = LZ_TEXT_N; B[nb].m = 1;
        b_put(&X.ucas, LZ_BLOCK, sizeof LZ_BLOCK);
        B[nb].cs = (uint32_t)(X.ucas.n - B[nb].at);
        while (X.ucas.n % 16) b_u8(&X.ucas, 0);
        ++nb;
    }
    ptest_buf *T = &X.utoc;
    b_put(T, "-==--==--==--==-", 16);
    b_u8(T, 8); b_u8(T, 0); b_u16(T, 0);
    b_u32(T, 144); b_u32(T, (uint32_t)nchunks); b_u32(T, (uint32_t)nb); b_u32(T, 12); b_u32(T, 2); b_u32(T, 32); b_u32(T, BS);
    b_u32(T, 0); b_u32(T, 1); b_le(T, 7, 8); b_zeros(T, 16); b_u8(T, 1); b_u8(T, 0); b_u16(T, 0);
    b_u32(T, 0); b_le(T, UINT64_MAX, 8); b_u32(T, 0); b_u32(T, 0); b_zeros(T, 40);
    for (int c = 0; c < nchunks; ++c) { b_le(T, 0x77000000ull + (uint64_t)c, 8); b_u16(T, 0); b_u8(T, 0); b_u8(T, 2); }
    for (int c = 0; c < nchunks; ++c) { b_be40(T, uoff[c]); b_be40(T, decn[c]); }
    for (size_t i = 0; i < nb; ++i) { b_le(T, B[i].at, 5); b_le(T, B[i].cs, 3); b_le(T, B[i].us, 3); b_u8(T, B[i].m); }
    b_name(T, "Oodle", 32);
    b_name(T, "Zlib", 32);
    b_zeros(T, 24 * (size_t)nchunks);
    b_put(&X.ucas, "tail", 4);
    free(t);
    return X;
}

static void version2(void)
{
    const vg_plugin *P2 = &vg_plugin_iostore2;
    const bspec c0[2] = { { B_STORED, BS, 0 }, { B_STORED, 1000, 0 } };
    const bspec c1[2] = { { B_FILL, BS, 'Q' }, { B_SQUANT, 500, 0 } };
    const bspec c2[1] = { { B_BAD, BS, 0 } };
    const bspec c3[2] = { { B_STORED, BS, 0 }, { B_FILL, 2000, 'Z' } };
    const bspec c4[1] = { { B_OTHER, BS, 'W' } };
    const bspec *const bs[5] = { c0, c1, c2, c3, c4 };
    const size_t nbs[5] = { 2, 2, 1, 2, 1 };
    unsigned char *dec[5];
    size_t decn[5];
    pair X = make2(bs, nbs, 5, dec, decn);
    listing l;
    char err[256] = "";
    ptest_mem m, sm;
    vg_reader r = ptest_reader(&m, X.ucas.p, X.ucas.n), side = ptest_reader(&sm, X.utoc.p, X.utoc.n);
    memset(&l, 0, sizeof l);
    l.order_ok = l.parents_ok = 1;
    CHECK(P2->list_sides(&r, &side, ps_collect, &l, err, sizeof err) == VG_OK);
    if (*err) fprintf(stderr, "  version 2: %s\n", err);
    ptest_buf c = { 0 }, rec = { 0 };
    vg_writer cw = ptest_writer(&c), rw = ptest_writer(&rec);
    CHECK(P2->decode_sides(&r, &side, &cw, &rw, err, sizeof err) == VG_OK);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
    CHECK(P2->encoded_size_sides(&cr, &rr, &side, err, sizeof err) == X.ucas.n);
    void *e = P2->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
    CHECK(e != NULL);
    if (e) {
        unsigned char *o = malloc(X.ucas.n);
        CHECK(P2->encode(e, 0, o, X.ucas.n, err, sizeof err) == VG_OK && memcmp(o, X.ucas.p, X.ucas.n) == 0);
        int seq = 1;
        memset(o, 0, X.ucas.n);
        for (size_t at = X.ucas.n; at > 0 && seq;) {   /* backwards, in odd pieces: blocks made again out of order */
            size_t k = 1 + (size_t)(ps_rnd() % 700);
            if (k > at) k = at;
            at -= k;
            seq = P2->encode(e, at, o + at, k, err, sizeof err) == VG_OK;
        }
        CHECK(seq && memcmp(o, X.ucas.p, X.ucas.n) == 0);
        CHECK(P2->encode(e, X.ucas.n - 1, o, 2, err, sizeof err) != VG_OK);
        free(o);
        P2->encoder_close(e);
    }
    /* members: chunks 0, 1 (Oodle) and 3 (stored + Oodle); chunk 2 (codec 7) unlisted */
    CHECK(l.n == 3 + 2);   /* (and the folders _chunks, _chunks/BulkData) */
    CHECK(ps_member_is(&l, "_chunks/BulkData/010000770000000000000002", c.p, dec[1], decn[1]));
    CHECK(ps_member_is(&l, "_chunks/BulkData/030000770000000000000002", c.p, dec[3], decn[3]));
    CHECK(ps_member_is(&l, "_chunks/BulkData/000000770000000000000002", c.p, dec[0], decn[0]));
    CHECK(ps_find(&l, "_chunks/BulkData/020000770000000000000002") == NULL);
    CHECK(ps_find(&l, "_chunks/BulkData/040000770000000000000002") == NULL);   /* (an Oodle stream, but its method is not Oodle) */
    uint64_t cnt[6], by[6];
    CHECK(vg_iostore2_record_stats(&rr, cnt, by, err, sizeof err) == VG_OK);
    CHECK(cnt[2] == 3 && cnt[3] == 3 && cnt[4] == 0 && cnt[5] == 2 && cnt[1] >= 1 && by[5] == 42 + 6);
    /* the record holds no Oodle literal: the stored quantum's 500 bytes come from the content */
    CHECK(by[3] < 200);
    fprintf(stderr, "  version 2: %zu bytes, content %zu, record %zu (Oodle records %llu bytes)\n", X.ucas.n, c.n, rec.n, (unsigned long long)by[3]);
    /* version 1 lists only chunk 0; version 2 refuses version 1's record and the other way round */
    listing l1;
    CHECK(list_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &l1, err) == VG_OK && l1.n == 1 + 2);
    ps_free_listing(&l1);
    ptest_buf c1b, r1b;
    CHECK(decode_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &c1b, &r1b, err) == VG_OK);
    ptest_mem c1m, r1m;
    vg_reader c1r = ptest_reader(&c1m, c1b.p, c1b.n), r1r = ptest_reader(&r1m, r1b.p, r1b.n);
    CHECK(P2->encoded_size_sides(&c1r, &r1r, &side, err, sizeof err) == UINT64_MAX);
    CHECK(P->encoded_size_sides(&cr, &rr, &side, err, sizeof err) == UINT64_MAX);
    free(c1b.p); free(r1b.p);
    /* damaged records: refused or read without a crash */
    unsigned char *x = malloc(rec.n), *o = malloc(X.ucas.n);
    for (int k = 0; k < 400; ++k) {
        memcpy(x, rec.p, rec.n);
        const size_t at = k % 3 == 0 ? rec.n - 1 - (size_t)(ps_rnd() % 60) : (size_t)(ps_rnd() % rec.n);
        x[at] ^= (unsigned char)(1u << (ps_rnd() % 8));
        vg_reader xr = ptest_reader(&rm, x, rec.n - (k % 7 == 3 ? 5 : 0));
        void *ee = P2->encoder_open_sides(&cr, &xr, &side, err, sizeof err);
        if (ee) { (void)P2->encode(ee, 0, o, X.ucas.n, err, sizeof err); P2->encoder_close(ee); }
    }
    /* damaged .ucas and .utoc: refused or made again bit for bit */
    int made = 1;
    for (int k = 0; k < 300; ++k) {
        unsigned char *uu = malloc(X.ucas.n), *tt = malloc(X.utoc.n);
        memcpy(uu, X.ucas.p, X.ucas.n); memcpy(tt, X.utoc.p, X.utoc.n);
        if (k % 2) uu[ps_rnd() % X.ucas.n] ^= (unsigned char)(1u << (ps_rnd() % 8));
        else tt[ps_rnd() % X.utoc.n] ^= (unsigned char)ps_rnd();
        ptest_mem um, tm;
        vg_reader ur = ptest_reader(&um, uu, X.ucas.n), trd = ptest_reader(&tm, tt, X.utoc.n);
        listing lx;
        memset(&lx, 0, sizeof lx);
        (void)P2->list_sides(&ur, &trd, ps_collect, &lx, err, sizeof err);
        ps_free_listing(&lx);
        ptest_buf cc = { 0 }, rr2 = { 0 };
        vg_writer cw2 = ptest_writer(&cc), rw2 = ptest_writer(&rr2);
        if (P2->decode_sides(&ur, &trd, &cw2, &rw2, err, sizeof err) == VG_OK) {
            ptest_mem a, b;
            vg_reader ca = ptest_reader(&a, cc.p, cc.n), ra = ptest_reader(&b, rr2.p, rr2.n);
            void *ee = P2->encoder_open_sides(&ca, &ra, &trd, err, sizeof err);
            if (!ee || P2->encode(ee, 0, o, X.ucas.n, err, sizeof err) != VG_OK || memcmp(o, uu, X.ucas.n) != 0) made = 0;
            if (ee) P2->encoder_close(ee);
        }
        free(cc.p); free(rr2.p); free(uu); free(tt);
    }
    CHECK(made);
    free(x); free(o);
    ps_free_listing(&l);
    free(c.p); free(rec.p);
    for (int k = 0; k < 5; ++k) free(dec[k]);
    pair_free(&X);
}


/* ---- version 3: exact or refused ---------------------------------------------------------------------------------- */

static int v3_list(const pair *X, listing *l, char *err)
{
    ptest_mem m, sm;
    vg_reader r = ptest_reader(&m, X->ucas.p, X->ucas.n), side = ptest_reader(&sm, X->utoc.p, X->utoc.n);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return vg_plugin_iostore3.list_sides(&r, &side, ps_collect, l, err, 256);
}

static uint64_t v3_kept(const ptest_buf *rec)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, rec->p, rec->n);
    return vg_plugin_iostore3.record_kept(&r);
}

static void version3(void)
{
    const vg_plugin *keep = P;
    char err[256] = "";
    /* exact: stored chunks, Oodle blocks in forms (fills, a stored quantum, a stored block), a block no chunk names (an LZ
     * stream: unreferenced space, layout); then damaged as shipped: an Oodle block that does not decode, a stored block
     * shorter than it says */
    for (int damaged = 0; damaged <= 1; ++damaged) {
        const bspec c0[2] = { { B_STORED, BS, 0 }, { B_STORED, 1000, 0 } };
        const bspec c1[2] = { { B_FILL, BS, 'Q' }, { B_SQUANT, 500, 0 } };
        const bspec c2[2] = { { B_STORED, BS, 0 }, { B_FILL, 2000, 'Z' } };
        const bspec c3[1] = { { B_SBLOCK, 700, 0 } };
        const bspec c4[2] = { { B_STORED, BS, 0 }, { B_BAD, BS, 0 } };
        const bspec c5[1] = { { B_SHORT, 900, 0 } };
        const bspec *const bs[6] = { c0, c1, c2, c3, c4, c5 };
        const size_t nbs[6] = { 2, 2, 2, 1, 2, 1 };
        unsigned char *dec[6];
        size_t decn[6];
        const int nch = damaged ? 6 : 4;
        orphan_lz = 1;
        pair X = make2(bs, nbs, nch, dec, decn);
        orphan_lz = 0;
        P = &vg_plugin_iostore3;
        ptest_buf c, rec;
        int ok = round_trip(damaged ? "version 3 damaged" : "version 3", X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &c, &rec);
        listing l;
        CHECK(v3_list(&X, &l, err) == VG_OK);
        CHECK(l.n == (size_t)nch + 2);   /* (and the folders) */
        if (ok) {
            CHECK(ps_member_is(&l, "_chunks/BulkData/000000770000000000000002", c.p, dec[0], decn[0]));
            CHECK(ps_member_is(&l, "_chunks/BulkData/010000770000000000000002", c.p, dec[1], decn[1]));
            CHECK(ps_member_is(&l, "_chunks/BulkData/020000770000000000000002", c.p, dec[2], decn[2]));
            CHECK(ps_member_is(&l, "_chunks/BulkData/030000770000000000000002", c.p, dec[3], decn[3]));
            CHECK(v3_kept(&rec) == 0);
            uint64_t cnt[5], by[5];
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, rec.p, rec.n);
            CHECK(vg_iostore3_record_stats(&rr, cnt, by, err, sizeof err) == VG_OK);
            CHECK(cnt[3] == 4 && by[3] < 4 * 24 && cnt[4] == (damaged ? 3u : 0u));
            /* the orphan's bytes are layout in the record (no chunk reads them) */
            CHECK(memmem(rec.p, rec.n, LZ_BLOCK, sizeof LZ_BLOCK) != NULL);
            if (damaged) {
                CHECK(ps_find(&l, "_chunks/BulkData/040000770000000000000002") == NULL);
                CHECK(ps_find(&l, "_chunks/BulkData/050000770000000000000002") == NULL);
                const lmember *a = ps_find(&l, "_chunks/BulkData/040000770000000000000002.oodle");
                const lmember *b = ps_find(&l, "_chunks/BulkData/050000770000000000000002.stored");
                CHECK(a != NULL && b != NULL);
                if (a) CHECK(a->size == BS + 42 && memcmp(c.p + a->at, dec[4], BS) == 0);   /* the stored block, then the 42 bytes as shipped */
                if (b) CHECK(b->size == 890 && memcmp(c.p + b->at, dec[5], 890) == 0);
            }
            /* version 2 refuses version 3's records, version 3 version 2's */
            ptest_mem cm, sm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), side = ptest_reader(&sm, X.utoc.p, X.utoc.n);
            CHECK(vg_plugin_iostore2.encoded_size_sides(&cr, &rr, &side, err, sizeof err) == UINT64_MAX);
            ptest_buf c2 = { 0 }, r2 = { 0 };
            vg_writer cw2 = ptest_writer(&c2), rw2 = ptest_writer(&r2);
            ptest_mem um;
            vg_reader ur = ptest_reader(&um, X.ucas.p, X.ucas.n);
            CHECK(vg_plugin_iostore2.decode_sides(&ur, &side, &cw2, &rw2, err, sizeof err) == VG_OK);
            ptest_mem c2m, r2m;
            vg_reader c2r = ptest_reader(&c2m, c2.p, c2.n), r2r = ptest_reader(&r2m, r2.p, r2.n);
            CHECK(vg_plugin_iostore3.encoder_open_sides(&c2r, &r2r, &side, err, sizeof err) == NULL);
            CHECK(vg_plugin_iostore3.record_kept(&r2r) == UINT64_MAX && vg_plugin_iostore2.record_kept(&r2r) > 0);
            free(c2.p); free(r2.p);
            /* a FORM record whose sizes are not its block's is refused when the encoder opens */
            unsigned char *f = memmem(rec.p, rec.n, "VGOODF1", 7);
            CHECK(f != NULL);
            if (f) {
                f[8] ^= 1;
                vg_reader fr = ptest_reader(&rm, rec.p, rec.n);
                CHECK(vg_plugin_iostore3.encoder_open_sides(&cr, &fr, &side, err, sizeof err) == NULL);
                CHECK(vg_plugin_iostore3.record_kept(&fr) == UINT64_MAX);
                f[8] ^= 1;
            }
        }
        fprintf(stderr, "  version 3%s: %zu bytes, content %zu, record %zu\n", damaged ? " (damaged chunks)" : "", X.ucas.n, c.n, rec.n);
        ps_free_listing(&l);
        free(c.p); free(rec.p);
        for (int k = 0; k < nch; ++k) free(dec[k]);
        pair_free(&X);
    }
    /* refused, in list and decode: a chunk's Kraken LZ block; a block of another method */
    for (int k = 0; k < 2; ++k) {
        const bspec c0[1] = { { B_STORED, 1000, 0 } };
        const bspec c1[1] = { { k ? B_OTHER : B_LZ, k ? BS : LZ_TEXT_N, 'W' } };
        const bspec *const bs[2] = { c0, c1 };
        const size_t nbs[2] = { 1, 1 };
        unsigned char *dec[2];
        size_t decn[2];
        pair X = make2(bs, nbs, 2, dec, decn);
        const char *want = k ? "does not read" : "LZ or entropy chunk";
        listing l;
        CHECK(v3_list(&X, &l, err) == VG_ERR && strstr(err, want));
        ps_free_listing(&l);
        P = &vg_plugin_iostore3;
        ptest_buf c, rec;
        CHECK(decode_of(X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &c, &rec, err) == VG_ERR && strstr(err, want));
        if (!k) fprintf(stderr, "  refused: %s\n", err);
        free(c.p); free(rec.p);
        /* version 2 lists the LZ chunk (its record keeps the parse) */
        if (!k) {
            P = &vg_plugin_iostore2;
            CHECK(round_trip("version 2 LZ", X.ucas.p, X.ucas.n, X.utoc.p, X.utoc.n, &c, &rec));
            free(c.p); free(rec.p);
        }
        for (int j = 0; j < 2; ++j) free(dec[j]);
        pair_free(&X);
    }
    {
        unsigned char junk[100];
        memset(junk, 0x33, sizeof junk);
        ptest_buf j = { junk, sizeof junk, sizeof junk };
        CHECK(v3_kept(&j) == UINT64_MAX);
    }
    P = keep;
}

static void real3(const char *ucas, const char *utoc)
{
    size_t un = 0, tn = 0;
    unsigned char *u = ptest_slurp(ucas, &un), *t = ptest_slurp(utoc, &tn);
    CHECK(u && t);
    if (!u || !t) { free(u); free(t); return; }
    const vg_plugin *keep = P;
    P = &vg_plugin_iostore3;
    ptest_buf c = { 0 }, r = { 0 };
    char err[512] = "";
    if (decode_of(u, un, t, tn, &c, &r, err) != VG_OK) fprintf(stderr, "  version 3, %s: refused: %s\n", ucas, err);
    else {
        free(c.p); free(r.p);
        CHECK(round_trip(ucas, u, un, t, tn, &c, &r));
        fprintf(stderr, "  version 3, %s: %zu bytes, content %zu, record %zu, record_kept %llu\n", ucas, un, c.n, r.n, (unsigned long long)v3_kept(&r));
    }
    free(c.p); free(r.p);
    P = keep;
    free(u); free(t);
}

static void real2(const char *ucas, const char *utoc)
{
    size_t un = 0, tn = 0;
    unsigned char *u = ptest_slurp(ucas, &un), *t = ptest_slurp(utoc, &tn);
    CHECK(u && t);
    if (!u || !t) { free(u); free(t); return; }
    const vg_plugin *keep = P;
    P = &vg_plugin_iostore2;
    ptest_buf c, r;
    if (round_trip(ucas, u, un, t, tn, &c, &r)) {
        listing l;
        char err[256];
        CHECK(list_of(u, un, t, tn, &l, err) == VG_OK);
        fprintf(stderr, "  version 2, %s: %zu bytes, %zu members, content %zu, record %zu\n", ucas, un, l.n, c.n, r.n);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    P = keep;
    free(u); free(t);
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
    version2();
    version3();
    for (int i = 1; i + 1 < argc; i += 2) { real(argv[i], argv[i + 1]); real2(argv[i], argv[i + 1]); real3(argv[i], argv[i + 1]); }
    return PTEST_DONE();
}
