/* test_blk.c - the BLK plugin (src/plugins/blk.c): BioShock's bulk content files listed through their Catalog.bdc.
 *
 * Synthetic catalogs and .blk files built here: the right catalog file picked by where the container ends (a tail of
 * zeros after the last object allowed, less than 32 KiB), every object a member "<package>/<name>" with its bytes,
 * compact indices of one and several bytes (70 objects, a name of 80 characters), UTF-16 names made UTF-8 (an accent, a
 * character outside the BMP), a repeated name "~2"; refused: no file that fits, two that fit, flags or two sizes not
 * seen, bytes after the catalog, a cut catalog, a first compact index other than 0; recognised by its first 32 KiB of
 * zeros only; random damage to a catalog never crashes.
 *
 *   vgfs_ptest_blk                       the synthetic tests
 *   vgfs_ptest_blk CATALOG BLK…          real files: each .blk listed through the catalog, every member inside it
 */
#include "psimple.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const vg_plugin vg_plugin_blk;
static const vg_plugin *P = &vg_plugin_blk;

/* ---- building ------------------------------------------------------------------------------------------------------ */

static void b_cidx(ptest_buf *b, int64_t v)
{
    uint64_t a = v < 0 ? (uint64_t)-v : (uint64_t)v;
    unsigned first = (v < 0 ? 0x80u : 0) | (unsigned)(a & 0x3f);
    a >>= 6;
    if (a) first |= 0x40;
    b_u8(b, first);
    while (a) { unsigned x = (unsigned)(a & 0x7f); a >>= 7; b_u8(b, x | (a ? 0x80u : 0)); }
}
/* a string from UTF-16 code units (n of them), its NUL added */
static void b_ustr16(ptest_buf *b, const uint16_t *u, size_t n)
{
    b_cidx(b, (int64_t)n + 1);
    for (size_t i = 0; i < n; i++) b_u16(b, u[i]);
    b_u16(b, 0);
}
static void b_ustr(ptest_buf *b, const char *s)
{
    uint16_t u[512];
    size_t n = strlen(s);
    for (size_t i = 0; i < n; i++) u[i] = (unsigned char)s[i];
    b_ustr16(b, u, n);
}

typedef struct tobj { const char *name, *pkg; uint32_t size; uint32_t flags, size2; } tobj;   /* size2 0: as size */
typedef struct tfile { const char *name; const tobj *o; size_t n; uint32_t at0; } tfile;   /* at0: the first object's offset */

/* object k of a file: at at0 + 32 KiB boundaries, in order */
static uint32_t obj_at(const tfile *f, size_t k)
{
    uint32_t at = f->at0;
    for (size_t j = 0; j < k; j++) at += (f->o[j].size + 32767u) / 32768u * 32768u + (f->o[j].size ? 0 : 32768u);
    return at;
}
static uint64_t file_end(const tfile *f) { return f->n ? obj_at(f, f->n - 1) + f->o[f->n - 1].size : 0; }

static void catalog(ptest_buf *b, const tfile *F, size_t nf)
{
    b_cidx(b, 0);
    for (int i = 0; i < 8; i++) b_u8(b, 0x41 + i);   /* (a float: when it was made) */
    b_u32(b, 0);
    b_cidx(b, (int64_t)nf);
    for (size_t f = 0; f < nf; f++) {
        for (int i = 0; i < 8; i++) b_u8(b, 0x40 + i);
        b_ustr(b, F[f].name);
        b_cidx(b, (int64_t)F[f].n);
        for (size_t k = 0; k < F[f].n; k++) {
            const tobj *o = &F[f].o[k];
            b_ustr(b, o->name); b_ustr(b, o->pkg);
            b_u32(b, o->flags); b_u32(b, obj_at(&F[f], k)); b_u32(b, o->size); b_u32(b, o->size2 ? o->size2 : o->size);
            b_u32(b, (uint32_t)(k * 3 + 1));
        }
    }
}

/* object k's bytes: its own pattern (never zero), so a member at the wrong place shows */
static unsigned char obyte(size_t f, size_t k, size_t i) { return (unsigned char)(1 + (f * 131 + k * 31 + i * 7 + i / 251) % 255); }
static unsigned char *blk(const tfile *f, size_t fi, size_t tail, size_t *n)
{
    *n = (size_t)file_end(f) + tail;
    unsigned char *p = calloc(*n ? *n : 1, 1);
    for (size_t k = 0; k < f->n; k++) {
        const uint32_t at = obj_at(f, k);
        for (uint32_t i = 0; i < f->o[k].size; i++) p[at + i] = obyte(fi, k, i);
    }
    return p;
}

static int list_with(const unsigned char *c, size_t cn, const ptest_buf *cat, listing *l, char *err)
{
    ptest_mem mc, ms;
    vg_reader r = ptest_reader(&mc, c, cn), s = ptest_reader(&ms, cat->p, cat->n);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->list_sides(&r, &s, ps_collect, l, err, 256);
}

static int member_bytes(const listing *l, const char *path, const unsigned char *c, size_t f, size_t k, uint32_t size)
{
    const lmember *m = ps_find(l, path);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return 0; }
    if (m->kind != VG_FILE || m->where != VG_IN_CONTAINER || m->size != size) { fprintf(stderr, "  %s: size %llu, want %u\n", path, (unsigned long long)m->size, size); return 0; }
    for (uint32_t i = 0; i < size; i++) if (c[m->at + i] != obyte(f, k, i)) { fprintf(stderr, "  %s: byte %u differs\n", path, i); return 0; }
    return 1;
}

/* ---- the tests ------------------------------------------------------------------------------------------------------ */

static tobj A[70];
static char anames[70][96];

static void test_pick_and_members(void)
{
    for (int k = 0; k < 70; k++) {
        if (k == 5) snprintf(anames[k], sizeof anames[k], "a_name_of_eighty_characters_%s", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
        else snprintf(anames[k], sizeof anames[k], "tex_%02d", k);
        A[k].name = anames[k]; A[k].pkg = k % 3 ? "Gen_Architecture" : "Gen_Glass"; A[k].size = 1000 + (uint32_t)k * 977;
    }
    A[9].size = 0;                                       /* an object of no bytes */
    static const tobj B[3] = { { "glass_condensation", "Gen_Glass", 349184, 0, 0 }, { "Loadroom_Door_Diffuse", "Gen_Architecture", 174592, 0, 0 },
                               { "DefaultTexture", "Engine_res", 16384, 0, 0 } };
    const tfile F[2] = { { "0-lighthouseLevel.blk", A, 70, 32768 }, { "2-subbayLevel.blk", B, 3, 32768 } };
    ptest_buf cat = { 0 };
    catalog(&cat, F, 2);
    for (size_t fi = 0; fi < 2; fi++) {
        for (size_t tail = 0; tail <= 16; tail += 16) {
            size_t n;
            unsigned char *c = blk(&F[fi], fi, tail, &n);
            listing l;
            char err[256] = "";
            int rc = list_with(c, n, &cat, &l, err);
            if (rc) fprintf(stderr, "  %s, tail %zu: %s\n", F[fi].name, tail, err);
            CHECK(rc == VG_OK && l.order_ok && l.parents_ok);
            size_t files = 0;
            for (size_t i = 0; i < l.n; i++) files += l.m[i].kind == VG_FILE;
            CHECK(files == F[fi].n);
            for (size_t k = 0; k < F[fi].n; k++) {
                char path[256];
                snprintf(path, sizeof path, "%s/%s", F[fi].o[k].pkg, F[fi].o[k].name);
                CHECK(member_bytes(&l, path, c, fi, k, F[fi].o[k].size));
            }
            CHECK(ps_find(&l, "Gen_Glass") && ps_find(&l, "Gen_Glass")->kind == VG_DIR);
            ps_free_listing(&l);
            free(c);
        }
    }
    /* a container 32 KiB longer than a file's end, or shorter: no file fits */
    {
        size_t n;
        unsigned char *c = blk(&F[1], 1, 32768, &n);
        listing l;
        char err[256] = "";
        CHECK(list_with(c, n, &cat, &l, err) == VG_ERR && strstr(err, "none of"));
        ps_free_listing(&l);
        CHECK(list_with(c, (size_t)file_end(&F[1]) - 1, &cat, &l, err) == VG_ERR && strstr(err, "none of"));
        ps_free_listing(&l);
        free(c);
    }
    free(cat.p);
    fprintf(stderr, "pick and members: 70 and 3 objects, each file picked by its end (and with 16 bytes after it)\n");
}

static void test_names(void)
{
    /* an accent and a character outside the BMP (UTF-16 surrogates), and a repeated name */
    ptest_buf cat = { 0 };
    b_cidx(&cat, 0); b_zeros(&cat, 12); b_cidx(&cat, 1);
    b_zeros(&cat, 8); b_ustr(&cat, "DynamicBulkFileTextures.blk"); b_cidx(&cat, 3);
    const uint16_t caf[] = { 'c', 'a', 'f', 0xE9, '_', 0xD83D, 0xDE00 };
    b_ustr16(&cat, caf, 7); b_ustr(&cat, "Pkg"); b_u32(&cat, 0); b_u32(&cat, 32768); b_u32(&cat, 100); b_u32(&cat, 100); b_u32(&cat, 1);
    b_ustr(&cat, "same"); b_ustr(&cat, "Pkg"); b_u32(&cat, 0); b_u32(&cat, 65536); b_u32(&cat, 200); b_u32(&cat, 200); b_u32(&cat, 2);
    b_ustr(&cat, "same"); b_ustr(&cat, "Pkg"); b_u32(&cat, 0); b_u32(&cat, 98304); b_u32(&cat, 300); b_u32(&cat, 300); b_u32(&cat, 3);
    size_t n = 98304 + 300;
    unsigned char *c = calloc(n, 1);
    memset(c + 98304, 7, 300);
    listing l;
    char err[256] = "";
    CHECK(list_with(c, n, &cat, &l, err) == VG_OK);
    const lmember *m1 = ps_find(&l, "Pkg/caf\xc3\xa9_\xf0\x9f\x98\x80"), *m2 = ps_find(&l, "Pkg/same"), *m3 = ps_find(&l, "Pkg/same~2");
    CHECK(m1 && m1->size == 100 && m1->at == 32768);
    CHECK(m2 && m2->size == 200 && m2->at == 65536);
    CHECK(m3 && m3->size == 300 && m3->at == 98304);
    ps_free_listing(&l);
    free(c); free(cat.p);
    fprintf(stderr, "names: UTF-16 made UTF-8 (an accent, a surrogate pair), a repeated name ~2\n");
}

static void test_refusals(void)
{
    static const tobj X[2] = { { "a", "P", 5000, 0, 0 }, { "b", "P", 7000, 0, 0 } };
    static const tobj Y[1] = { { "c", "Q", 65536 + 7000 - 32768, 0, 0 } };   /* (ends where X does) */
    static const tobj Fl[1] = { { "a", "P", 5000, 4, 0 } }, Sz[1] = { { "a", "P", 5000, 0, 6000 } };
    const tfile two[2] = { { "x.blk", X, 2, 32768 }, { "y.blk", Y, 1, 32768 } };
    char err[256] = "";
    listing l;
    size_t n;
    unsigned char *c = blk(&two[0], 0, 0, &n);
    CHECK(file_end(&two[0]) == file_end(&two[1]));
    ptest_buf cat = { 0 };
    catalog(&cat, two, 2);
    CHECK(list_with(c, n, &cat, &l, err) == VG_ERR && strstr(err, "two of"));
    ps_free_listing(&l);
    free(cat.p); memset(&cat, 0, sizeof cat);
    /* the same file listed three times, byte for byte (BioShock 2's 2013 catalog): that file; a copy of another name, or
     * with one field changed, is another file that fits: refused */
    {
        const tfile same[3] = { { "x.blk", X, 2, 32768 }, { "x.blk", X, 2, 32768 }, { "x.blk", X, 2, 32768 } };
        const tfile other[2] = { { "x.blk", X, 2, 32768 }, { "z.blk", X, 2, 32768 } };
        ptest_buf k = { 0 };
        catalog(&k, same, 3);
        CHECK(list_with(c, n, &k, &l, err) == VG_OK && l.n == 3 && ps_find(&l, "P/a") && ps_find(&l, "P/b"));
        ps_free_listing(&l); free(k.p); memset(&k, 0, sizeof k);
        catalog(&k, other, 2);
        CHECK(list_with(c, n, &k, &l, err) == VG_ERR && strstr(err, "two of"));
        ps_free_listing(&l); free(k.p); memset(&k, 0, sizeof k);
        catalog(&k, same, 2);
        k.p[k.n - 4] ^= 1;   /* (the second copy's last object's export index: a copy no longer) */
        CHECK(list_with(c, n, &k, &l, err) == VG_ERR && strstr(err, "two of"));
        ps_free_listing(&l); free(k.p);
    }
    /* one file: listed; then flags, two sizes, a byte after it, a cut, a first index other than 0 */
    catalog(&cat, two, 1);
    CHECK(list_with(c, n, &cat, &l, err) == VG_OK);
    ps_free_listing(&l);
    {   ptest_buf more = { 0 }; b_put(&more, cat.p, cat.n); b_u8(&more, 0);
        CHECK(list_with(c, n, &more, &l, err) == VG_ERR && strstr(err, "after the catalog")); ps_free_listing(&l); free(more.p); }
    cat.n--;
    CHECK(list_with(c, n, &cat, &l, err) == VG_ERR);
    ps_free_listing(&l);
    cat.n++;
    cat.p[0] = 1;
    CHECK(list_with(c, n, &cat, &l, err) == VG_ERR && strstr(err, "not a bulk content catalog"));
    ps_free_listing(&l);
    free(cat.p);
    const tfile fl[1] = { { "x.blk", Fl, 1, 32768 } }, sz[1] = { { "x.blk", Sz, 1, 32768 } };
    for (int t = 0; t < 2; t++) {
        ptest_buf k = { 0 };
        catalog(&k, t ? sz : fl, 1);
        size_t m;
        unsigned char *d = blk(t ? sz : fl, 0, 0, &m);
        CHECK(list_with(d, m, &k, &l, err) == VG_ERR && strstr(err, "not seen"));
        ps_free_listing(&l);
        free(d); free(k.p);
    }
    free(c);
    fprintf(stderr, "refusals: two files that fit, flags, two sizes, bytes after the catalog, a cut, another first index\n");
}

static void test_recognise(void)
{
    unsigned char *z = calloc(70000, 1);
    CHECK(ps_recognise(P, z, 40000) == 0);   /* (zeros only: no object at 32 KiB) */
    CHECK(ps_recognise(P, z, 32767) == 0);
    z[32767] = 1;
    CHECK(ps_recognise(P, z, 40000) == 0);
    z[32767] = 0; z[32768] = 1;
    CHECK(ps_recognise(P, z, 40000) == 1);
    CHECK(ps_recognise(P, z, 32769) == 1);   /* (the object's one byte is the file's last) */
    CHECK(ps_recognise(P, z, 32768) == 0);
    z[32768] = 0; z[65535] = 1;
    CHECK(ps_recognise(P, z, 70000) == 1);   /* (the first object's first 32 KiB, its last byte not 0) */
    z[65535] = 0; z[65536] = 1;
    CHECK(ps_recognise(P, z, 70000) == 0);   /* (a CD audio track's long pregap: nothing until past 64 KiB) */
    /* an ISO 9660 image: its system area's 32 KiB of zeros, then the primary volume descriptor; High Sierra's and UDF's */
    memcpy(z + 32768, "\001CD001\001", 7);
    CHECK(ps_recognise(P, z, 70000) == 0);
    memcpy(z + 32768, "\001CD002\001", 7);
    CHECK(ps_recognise(P, z, 70000) == 1);   /* (no such identifier: bulk data) */
    memcpy(z + 32768, "\0BEA01\001", 7);
    CHECK(ps_recognise(P, z, 70000) == 0);
    memset(z + 32768, 0, 16);
    memcpy(z + 32768, "\0\0\0\020\0\0\0\0\001CDROM\001", 15);
    CHECK(ps_recognise(P, z, 70000) == 0);
    free(z);
}

/* random damage to a catalog: refused or listed (every member inside), never a crash */
static void test_hostile(int rounds)
{
    static const tobj X[3] = { { "alpha", "P", 5000, 0, 0 }, { "beta", "Q", 70000, 0, 0 }, { "gamma", "P", 100, 0, 0 } };
    const tfile f[1] = { { "x.blk", X, 3, 32768 } };
    ptest_buf cat = { 0 };
    catalog(&cat, f, 1);
    size_t n;
    unsigned char *c = blk(f, 0, 0, &n);
    int ok = 0, refused = 0;
    for (int t = 0; t < rounds; t++) {
        ptest_buf d = { 0 };
        b_put(&d, cat.p, cat.n);
        const int flips = 1 + (int)(ps_rnd() % 4);
        for (int k = 0; k < flips; k++) d.p[ps_rnd() % d.n] ^= (unsigned char)(1 + ps_rnd() % 255);
        if (t % 5 == 0) d.n = (size_t)(ps_rnd() % d.n);
        listing l;
        char err[256] = "";
        if (list_with(c, n, &d, &l, err) == VG_OK) { ok++; for (size_t i = 0; i < l.n; i++) CHECK(l.m[i].at + l.m[i].size <= n); }
        else refused++;
        ps_free_listing(&l);
        free(d.p);
    }
    free(c); free(cat.p);
    fprintf(stderr, "hostile: %d damaged catalogs, %d listed, %d refused (no crash)\n", rounds, ok, refused);
}

/* ---- real files ----------------------------------------------------------------------------------------------------- */

static int real(int argc, char **argv)
{
    size_t cn;
    unsigned char *cat = ptest_slurp(argv[1], &cn);
    if (!cat) { fprintf(stderr, "%s: does not read\n", argv[1]); return 2; }
    for (int a = 2; a < argc; a++) {
        size_t n;
        unsigned char *c = ptest_slurp(argv[a], &n);
        if (!c) { fprintf(stderr, "%s: does not read\n", argv[a]); CHECK(0); continue; }
        ptest_buf cb = { cat, cn, cn };
        listing l;
        char err[256] = "";
        CHECK(ps_recognise(P, c, n) == 1);
        int rc = list_with(c, n, &cb, &l, err);
        if (rc) fprintf(stderr, "  %s: %s\n", argv[a], err);
        CHECK(rc == VG_OK && l.order_ok && l.parents_ok);
        uint64_t bytes = 0, files = 0, zero_out = 1;
        unsigned char *in = calloc(n ? n : 1, 1);
        for (size_t i = 0; i < l.n; i++) {
            if (l.m[i].kind != VG_FILE) continue;
            files++; bytes += l.m[i].size;
            CHECK(l.m[i].at + l.m[i].size <= n);
            if (l.m[i].at + l.m[i].size <= n) memset(in + l.m[i].at, 1, l.m[i].size);
        }
        for (size_t i = 0; i < n; i++) if (!in[i] && c[i]) { zero_out = 0; break; }
        fprintf(stderr, "  %s: %zu bytes, %llu members (%llu bytes), the rest zeros: %s\n", argv[a], n, (unsigned long long)files,
                (unsigned long long)bytes, zero_out ? "yes" : "NO");
        CHECK(zero_out);
        free(in);
        ps_free_listing(&l);
        free(c);
    }
    free(cat);
    return PTEST_DONE();
}

int main(int argc, char **argv)
{
    if (argc > 2) return real(argc, argv);
    CHECK(vg_plugin_find("BLK", 1) == P && P->nsides == 1 && P->list_sides && !P->decode_sides);
    test_pick_and_members();
    test_names();
    test_refusals();
    test_recognise();
    test_hostile(argc > 1 ? atoi(argv[1]) : 3000);
    return PTEST_DONE();
}
