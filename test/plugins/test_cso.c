/* test_cso.c - the CSO plugin, version 1: images made here the way ciso, ziso and maxcso make them round-trip bit for
 * bit, their content the ISO image ("image.iso"): CISO 1 at zlib level 9 (stored blocks among them), CISO 0 at level 6
 * with an index alignment of 2 (zero padding, and one padding byte that is not zero: an exception), ZISO of lz4 1.9.4
 * level 12 blocks, CISO 2 of LZ4, deflate and stored blocks, and a CISO whose one block was deflated at another
 * setting (a fallback). Damaged images (slots out of order, a block that does not inflate) are refused; random damage
 * to images and records never crashes; a record whose group CRC lies is refused.
 *
 * Extra arguments are real CSO/ZSO files to round-trip (read whole: small ones only). */
#include "psimple.h"

#include "lz4x.h"

#include <zlib.h>

static const vg_plugin *P;

static void le(unsigned char *p, uint64_t v, int n) { for (int i = 0; i < n; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static uint32_t deflate_raw(const unsigned char *s, uint32_t n, unsigned char *d, uint32_t cap, int level, int memlevel)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, -15, memlevel, Z_DEFAULT_STRATEGY);
    z.next_in = (Bytef *)s; z.avail_in = n; z.next_out = d; z.avail_out = cap;
    const int r = deflate(&z, Z_FINISH);
    const uint32_t out = r == Z_STREAM_END ? (uint32_t)z.total_out : 0;
    deflateEnd(&z);
    return out;
}

/* the image: blocks of text, a random one every fifth (it does not shrink: stored) */
static unsigned char *make_iso(size_t n)
{
    unsigned char *a = malloc(n);
    static const char *const words[16] = { "PSP_GAME ", "USRDIR/", "data ", "of ", "the ", "game, ", "files ", "and ", "folders ",
                                           "EBOOT.BIN ", "PARAM.SFO ", "umd ", "sector ", "0x", "ICON0.PNG ", "\n" };
    for (size_t i = 0; i < n;) { const char *w = words[ps_rnd() % 16]; for (; *w && i < n; ++w) a[i++] = (unsigned char)*w; }
    for (size_t b = 0; b * 2048 < n; ++b)
        if (b % 5 == 4) for (size_t i = b * 2048; i < n && i < b * 2048 + 2048; ++i) a[i] = (unsigned char)ps_rnd();
    return a;
}

/* ver 0/1/2, ziso; mode per block: 0 deflate (level, memlevel), 1 LZ4 (1.9.4 at lz4level), chosen by `pick` */
typedef struct how { int ziso, ver, align, level, memlevel, lz4level, odd_block, pad_byte, mixed; } how;

static ptest_buf make_cso(const unsigned char *iso, size_t n, const how *w)
{
    const uint32_t bs = 2048, nb = (uint32_t)((n + bs - 1) / bs);
    ptest_buf b = { 0 };
    unsigned char h[24] = { 0 };
    memcpy(h, w->ziso ? "ZISO" : "CISO", 4);
    le(h + 4, 24, 4); le(h + 8, n, 8); le(h + 16, bs, 4); h[20] = (unsigned char)w->ver; h[21] = (unsigned char)w->align;
    b_put(&b, h, 24);
    b_zeros(&b, ((size_t)nb + 1) * 4);
    lz4x *lz = lz4x_new();
    unsigned char *z = malloc(LZ4X_BOUND(bs) + bs);
    uint32_t *idx = calloc(nb + 1, 4);
    for (uint32_t i = 0; i < nb; ++i) {
        while (b.n % (1u << w->align)) b_u8(&b, 0);
        const unsigned char *s = iso + (size_t)i * bs;
        const uint32_t dn = (uint32_t)(n - (size_t)i * bs < bs ? n - (size_t)i * bs : bs);
        uint32_t flag = 0, zn = 0;
        int lz4 = w->ziso || (w->mixed && i % 3 == 1);
        if (lz4) { const long r = lz4x_v194(lz, s, dn, w->lz4level, z, LZ4X_BOUND(bs) + bs); zn = r > 0 ? (uint32_t)r : 0; }
        else zn = deflate_raw(s, dn, z, bs * 2, (int)i == w->odd_block ? 1 : w->level, (int)i == w->odd_block ? 9 : w->memlevel);
        int stored = zn >= dn || (w->mixed && i % 3 == 2);
        if (stored) { memcpy(z, s, dn); zn = dn; }
        if (w->ziso) flag = stored ? 1 : 0;
        else if (w->ver == 2) flag = lz4 && !stored;
        else flag = stored;
        if (w->ver == 2 && !w->ziso && !stored && !lz4 && zn >= bs) { memcpy(z, s, dn); zn = dn; flag = 0; }
        idx[i] = (uint32_t)(b.n >> w->align) | flag << 31;
        b_put(&b, z, zn);
        if (w->pad_byte && i == 3) { b_u8(&b, 0x5A); }
    }
    while (b.n % (1u << w->align)) b_u8(&b, 0);
    idx[nb] = (uint32_t)(b.n >> w->align);
    for (uint32_t i = 0; i <= nb; ++i) le(b.p + 24 + 4 * i, idx[i], 4);
    free(idx); free(z); lz4x_free(lz);
    return b;
}

static int gv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned x = p[(*i)++]; *v |= (uint64_t)(x & 127) << s; if (!(x & 128)) return 0; }
    return -1;
}
typedef struct rstats { uint64_t fallbacks, exceptions, groups_at, zlevel, zmem, lengine, llevel; } rstats;
static rstats stats(const ptest_buf *r)
{
    rstats s;
    memset(&s, 0, sizeof s);
    const unsigned char *t = r->p + r->n - 24;
    uint64_t at = 0, n = 0, v, k;
    for (int i = 0; i < 8; ++i) { at |= (uint64_t)t[8 + i] << (8 * i); n |= (uint64_t)t[16 + i] << (8 * i); }
    const unsigned char *x = r->p + at;
    size_t i = 0;
    gv(x, n, &i, &v); gv(x, n, &i, &s.zlevel); gv(x, n, &i, &s.zmem); i += 4; gv(x, n, &i, &s.lengine); gv(x, n, &i, &s.llevel);
    gv(x, n, &i, &k);
    for (uint64_t j = 0; j < k; ++j) { gv(x, n, &i, &v); gv(x, n, &i, &v); }
    gv(x, n, &i, &k);
    for (uint64_t j = 0; j < k; ++j) { uint64_t kind; gv(x, n, &i, &kind); gv(x, n, &i, &v); gv(x, n, &i, &v); if (kind) s.exceptions++; else s.fallbacks++; }
    gv(x, n, &i, &v);
    s.groups_at = at + i;
    return s;
}

static void one(const char *label, const how *w, uint64_t want_fallbacks, uint64_t want_exceptions, int hostile)
{
    const size_t n = 2048 * 150 + 700;
    unsigned char *iso = make_iso(n);
    ptest_buf b = make_cso(iso, n, w);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK);
    ptest_buf c, r;
    if (ps_round_trip(P, label, b.p, b.n, &c, &r, 80)) {
        CHECK(ps_member_is(&l, "image.iso", c.p, iso, n));
        rstats s = stats(&r);
        CHECK(s.fallbacks == want_fallbacks);
        CHECK(s.exceptions == want_exceptions);
        if (!w->ziso) CHECK(s.zlevel == (uint64_t)w->level && s.zmem == (uint64_t)w->memlevel);   /* the setting that made them */
        if (w->ziso || w->mixed) CHECK(s.lengine == 1 && s.llevel == (uint64_t)w->lz4level);
        fprintf(stderr, "  %s: %zu bytes, record %zu (fallbacks %llu, exceptions %llu)\n", label, b.n, r.n,
                (unsigned long long)s.fallbacks, (unsigned long long)s.exceptions);
        if (hostile) {
            ptest_buf bad = { 0 };
            b_put(&bad, r.p, r.n);
            bad.p[s.groups_at + 1] ^= 4;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, bad.p, bad.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            unsigned char *o = malloc(b.n);
            CHECK(e && P->encode(e, 0, o, b.n, err, sizeof err) == VG_ERR);
            if (e) P->encoder_close(e);
            free(o); free(bad.p);
            ps_hostile_record(P, &c, &r, b.n, r.n, 150);
            ps_hostile_container(P, b.p, b.n, 24 + 160 * 4, 200);
        }
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    free(b.p);
    free(iso);
}

static void damaged(void)
{
    const size_t n = 2048 * 20;
    unsigned char *iso = make_iso(n);
    const how w = { 0, 1, 0, 9, 8, 0, -1, 0, 0 };
    ptest_buf b = make_cso(iso, n, &w);
    ptest_buf c, r;
    char err[256] = "";
    ptest_buf x = { 0 };
    b_put(&x, b.p, b.n);
    le(x.p + 24 + 4 * 3, 30, 4);                     /* block 3 starts before block 2 ends */
    CHECK(ps_decode(P, x.p, x.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(x.p, b.p, b.n);
    const uint32_t at1 = (uint32_t)x.p[28] | (uint32_t)x.p[29] << 8;
    x.p[at1] = 0xFF;                                 /* block 1: a deflate block of the reserved type */
    CHECK(ps_decode(P, x.p, x.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(x.p, b.p, b.n);
    le(x.p + 16, 3000, 4);                          /* not a power of two */
    CHECK(ps_recognise(P, x.p, x.n) == 0);
    free(x.p); free(b.p); free(iso);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CSO", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    const how v1 = { 0, 1, 0, 9, 8, 0, -1, 0, 0 };
    one("CISO 1, level 9", &v1, 0, 0, 1);
    const how v0 = { 0, 0, 2, 6, 8, 0, -1, 1, 0 };
    one("CISO 0, level 6, aligned", &v0, 0, 1, 0);
    const how zs = { 1, 1, 0, 0, 0, 12, -1, 0, 0 };
    one("ZISO, lz4 level 12", &zs, 0, 0, 1);
    const how v2 = { 0, 2, 0, 9, 8, 10, -1, 0, 1 };
    one("CISO 2, LZ4 + deflate + stored", &v2, 0, 0, 0);
    const how odd = { 0, 1, 0, 9, 8, 0, 6, 0, 0 };
    one("CISO 1, one block at another setting", &odd, 1, 0, 0);
    damaged();
    for (int i = 1; i < argc; ++i) {
        size_t n = 0;
        unsigned char *a = ptest_slurp(argv[i], &n);
        ptest_buf c, r;
        if (a && ps_round_trip(P, argv[i], a, n, &c, &r, 20)) {
            fprintf(stderr, "  %s: %zu bytes, record %zu\n", argv[i], n, r.n);
            free(c.p); free(r.p);
        }
        free(a);
    }
    return PTEST_DONE();
}
