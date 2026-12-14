/* test_ue4pkg.c - the UE4PKG plugin, version 1: Unreal Engine 4 packages (.uasset, .umap).
 *
 * Packages made here in each layout the plugin reads - unversioned and cooked (Little Nightmares' 4.13/4.14: legacy -6,
 * name hashes, no preload dependencies), 4.27 stated (legacy -7: a template index, 64-bit serial sizes, searchable names,
 * preload dependencies), 4.8 stated (legacy -3: custom versions with names, no name hashes), 4.25 not editor-filtered
 * (a localization id, persistent and owner GUIDs, import package names) and 4.2 (legacy -2: custom versions as tags) -
 * round-trip bit for bit; every export is its bytes in the content under its path ("Outer/Name.Class", a numbered name
 * name_<n-1>), an export of no bytes is an empty member, one named None is not a member, overlapping exports share a
 * piece, the bulk data (up to the closing tag) is the member "BulkData", and a package with no bulk data has none; the
 * record keeps the header (zlib) and little else. Refused: compressed chunks, texture allocations, a UE5 package, an
 * export past the file's end (a split .uexp package), an unversioned package whose tables tile as no version, cut
 * packages; hostile containers and records (bytes flipped) are refused or round-trip, never crash.
 *
 * Extra arguments are real packages (read only): each listed, decoded and made again whole and in pieces, reported with
 * its members, the bulk data's size, the record's size and the speeds.
 */
#include "ptest.h"

#include <stdint.h>
#include <time.h>

static const vg_plugin *P;

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* ---- listing, decoding, rebuilding ---------------------------------------------------------------------------- */

typedef struct lmember { char *path; uint64_t size, at; uint32_t kind; size_t nx; } lmember;
typedef struct listing { lmember *m; size_t n, cap; int order_ok; } listing;

static int collect(void *user, const vg_member *m)
{
    listing *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    lmember x = { strdup(m->path), m->size, m->nextents ? m->extents[0].at : 0, m->kind, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}
static void free_listing(listing *l) { for (size_t i = 0; i < l->n; ++i) free(l->m[i].path); free(l->m); memset(l, 0, sizeof *l); }
static int do_list(const unsigned char *a, size_t n, listing *l, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(l, 0, sizeof *l);
    l->order_ok = 1;
    return P->list(&r, collect, l, err, 256);
}
static const lmember *find_member(const listing *l, const char *path)
{
    for (size_t i = 0; i < l->n; ++i) if (strcmp(l->m[i].path, path) == 0) return &l->m[i];
    return NULL;
}
static size_t nfiles(const listing *l) { size_t k = 0; for (size_t i = 0; i < l->n; ++i) k += l->m[i].kind == VG_FILE; return k; }

static int do_decode(const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return P->decode(&r, &cw, &rw, err, 256);
}

/* made again whole, front to back in odd pieces and at random places: all the package's bytes */
static int rebuild_ok(const unsigned char *a, size_t n, const ptest_buf *content, const ptest_buf *record, int nrandom)
{
    char err[256] = "";
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, record->p, record->n);
    if (P->encoded_size(&cr, &rr, err, sizeof err) != n) { fprintf(stderr, "  encoded_size: %s\n", err); return 0; }
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    if (!e) { fprintf(stderr, "  encoder_open: %s\n", err); return 0; }
    unsigned char *out = malloc(n ? n : 1);
    int ok = P->encode(e, 0, out, n, err, sizeof err) == VG_OK && memcmp(out, a, n) == 0;
    memset(out, 0, n);
    for (size_t at = 0; ok && at < n;) {
        size_t k = 1 + (size_t)(rnd() % 777);
        if (k > n - at) k = n - at;
        ok = P->encode(e, at, out + at, k, err, sizeof err) == VG_OK;
        at += k;
    }
    ok = ok && memcmp(out, a, n) == 0;
    for (int i = 0; ok && i < nrandom && n; ++i) {
        uint64_t at = rnd() % n;
        size_t k = (size_t)(rnd() % 5000) + 1;
        if (k > n - at) k = (size_t)(n - at);
        ok = P->encode(e, at, out, k, err, sizeof err) == VG_OK && memcmp(out, a + at, k) == 0;
    }
    if (!ok) fprintf(stderr, "  rebuild: %s\n", err);
    free(out);
    P->encoder_close(e);
    return ok;
}

/* ---- packages made here --------------------------------------------------------------------------------------- */

typedef struct bb { unsigned char *p; size_t n, cap; } bb;
static void put(bb *b, const void *d, size_t n)
{
    if (b->n + n > b->cap) { size_t c = b->cap ? b->cap : 4096; while (c < b->n + n) c *= 2; b->p = realloc(b->p, c); b->cap = c; }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void u8(bb *b, unsigned v) { unsigned char c = (unsigned char)v; put(b, &c, 1); }
static void u16(bb *b, unsigned v) { u8(b, v & 0xFF); u8(b, (v >> 8) & 0xFF); }
static void u32(bb *b, uint32_t v) { for (int i = 0; i < 4; ++i) u8(b, (v >> (8 * i)) & 0xFF); }
static void u64(bb *b, uint64_t v) { u32(b, (uint32_t)v); u32(b, (uint32_t)(v >> 32)); }
static void set32(bb *b, size_t at, uint32_t v) { for (int i = 0; i < 4; ++i) b->p[at + i] = (unsigned char)(v >> (8 * i)); }
static void set64(bb *b, size_t at, uint64_t v) { set32(b, at, (uint32_t)v); set32(b, at + 4, (uint32_t)(v >> 32)); }
static void fstr(bb *b, const char *s) { if (!*s) { u32(b, 0); return; } u32(b, (uint32_t)strlen(s) + 1); put(b, s, strlen(s) + 1); }
static void fstr16(bb *b, const char *s)
{
    int32_t n = (int32_t)strlen(s) + 1;
    u32(b, (uint32_t)-n);
    for (int32_t i = 0; i < n; ++i) u16(b, (unsigned char)s[i]);
}

typedef struct lay {
    const char *label;
    int32_t legacy;              /* -2 .. -7 */
    uint32_t ver;                /* the layout's object version */
    int stated;                  /* the summary states it (else 0: unversioned) */
    int filtered;                /* cooked (PKG_FilterEditorOnly) */
    int ncustom;
    int nobulk;                  /* no bulk data */
    int notag;                   /* no closing tag */
} lay;

/* names: 0 None, 1 /Script/CoreUObject, 2 /Script/Engine, 3 Class, 4 Package, 5 Texture2D, 6 StaticMesh, 7 Chef,
 * 8 Kitchen, 9 Knife, 10 Wide (UTF-16), 11 Pan */
static const char *const NM[] = { "None", "/Script/CoreUObject", "/Script/Engine", "Class", "Package", "Texture2D", "StaticMesh",
                                  "Chef", "Kitchen", "Knife", "Wide", "Pan" };
#define NNM 12
/* imports: -1 /Script/Engine (Package), -2 Texture2D (Class, outer -1), -3 StaticMesh (Class, outer -1) */
typedef struct xdef { int32_t cls, outer; int name; uint32_t num; uint32_t size; int overlap_prev; } xdef;
static const xdef XD[] = {
    { -3, 0, 8, 0, 3000, 0 },    /* 1 Kitchen.StaticMesh */
    { -2, 1, 7, 0, 5000, 0 },    /* 2 Kitchen/Chef.Texture2D */
    { -3, 1, 9, 3, 700, 0 },     /* 3 Kitchen/Knife_2.StaticMesh */
    { -3, 0, 10, 0, 0, 0 },      /* 4 Wide.StaticMesh: no bytes, an empty member */
    { -2, 0, 0, 0, 0, 0 },       /* 5 None: no bytes, not a member */
    { -2, 2, 11, 0, 900, 1 },    /* 6 Kitchen/Chef/Pan.Texture2D: overlaps export 3's last bytes */
};
#define NXD 6

static unsigned char DATA[1 << 16];

typedef struct built { bb a; size_t bulk_at, bulk_n, ex_at[NXD], sum_end, chunks_at, tex_at, dep_field; } built;

static void build(const lay *o, built *B)
{
    memset(B, 0, sizeof *B);
    bb *b = &B->a;
    int filtered = o->filtered;
    uint32_t v = o->ver;
    u32(b, 0x9E2A83C1u);
    u32(b, (uint32_t)o->legacy);
    if (o->legacy != -4) u32(b, 864);
    u32(b, o->stated ? v : 0);
    u32(b, 0);
    u32(b, (uint32_t)o->ncustom);
    for (int i = 0; i < o->ncustom; ++i) {
        if (o->legacy == -2) { u32(b, 0x1000 + (uint32_t)i); u32(b, 3); }
        else if (o->legacy >= -5) { for (int k = 0; k < 16; ++k) u8(b, (unsigned)rnd()); u32(b, 7); fstr(b, "SomeCustomVersion"); }
        else { for (int k = 0; k < 16; ++k) u8(b, (unsigned)rnd()); u32(b, 9); }
    }
    size_t at_total = b->n; u32(b, 0);
    fstr(b, "None");
    u32(b, filtered ? 0x80000000u : 0x00000001u);
    u32(b, NNM); size_t at_no = b->n; u32(b, 0);
    if (!filtered && v >= 516) fstr(b, "LOCALIZATIONID0123");
    if (v >= 459) { u32(b, 0); u32(b, 0); }
    u32(b, NXD); size_t at_eo = b->n; u32(b, 0);
    u32(b, 3); size_t at_io = b->n; u32(b, 0);
    size_t at_dep = b->n; u32(b, 0);
    B->dep_field = at_dep;
    if (v >= 384) { u32(b, 0); u32(b, 0); }
    if (v >= 510) u32(b, 0);
    u32(b, 0);
    for (int k = 0; k < 16; ++k) u8(b, (unsigned)rnd());
    if (!filtered && v >= 518) { for (int k = 0; k < (v < 520 ? 32 : 16); ++k) u8(b, (unsigned)rnd()); }
    u32(b, 1); u32(b, NXD); u32(b, NNM);
    for (int i = 0; i < (v >= 444 ? 2 : 1); ++i) {
        if (v >= 336) { u16(b, 4); u16(b, 13); u16(b, 2); u32(b, 3142249); fstr(b, i ? "" : "++UE4+Release-4.13"); }
        else u32(b, 2342);
    }
    u32(b, 0);
    B->chunks_at = b->n; u32(b, 0);
    u32(b, 0x5C49C51Eu);
    u32(b, 2); fstr(b, "/Game/Extra1"); fstr(b, "/Game/Extra2");
    B->tex_at = 0;
    if (o->legacy > -7) { B->tex_at = b->n; u32(b, 0); }
    size_t at_ar = b->n; u32(b, 0);
    size_t at_bulk = b->n; u64(b, 0);
    if (v >= 224) u32(b, 0);
    if (v >= 326) { u32(b, 2); u32(b, 0); u32(b, 7); }
    else if (v >= 278) u32(b, 0);
    if (v >= 507) { u32(b, 0); u32(b, 0); }
    B->sum_end = b->n;
    /* names */
    set32(b, at_no, (uint32_t)b->n);
    for (int i = 0; i < NNM; ++i) {
        if (i == 10) fstr16(b, NM[i]); else fstr(b, NM[i]);
        if (v >= 504) u32(b, (uint32_t)rnd());
    }
    /* imports */
    set32(b, at_io, (uint32_t)b->n);
    static const int32_t IM[3][4] = { { 1, 4, 0, 2 }, { 1, 3, -1, 5 }, { 1, 3, -1, 6 } };   /* class package, class, outer, name */
    for (int i = 0; i < 3; ++i) {
        u32(b, (uint32_t)IM[i][0]); u32(b, 0); u32(b, (uint32_t)IM[i][1]); u32(b, 0); u32(b, (uint32_t)IM[i][2]); u32(b, (uint32_t)IM[i][3]); u32(b, 0);
        if (v >= 520 && !filtered) { u32(b, 2); u32(b, 0); }
    }
    /* exports (their offsets set below) */
    set32(b, at_eo, (uint32_t)b->n);
    size_t xat[NXD];
    for (int i = 0; i < NXD; ++i) {
        u32(b, (uint32_t)XD[i].cls); u32(b, 0);
        if (v >= 508) u32(b, 0);
        u32(b, (uint32_t)XD[i].outer); u32(b, (uint32_t)XD[i].name); u32(b, XD[i].num);
        u32(b, 0x00000001u);
        xat[i] = b->n;
        if (v >= 511) { u64(b, XD[i].size); u64(b, 0); } else { u32(b, XD[i].size); u32(b, 0); }
        u32(b, 0); u32(b, 0); u32(b, 0);
        for (int k = 0; k < 16; ++k) u8(b, 0);
        u32(b, 0);
        if (v >= 365) u32(b, 0);
        if (v >= 485) u32(b, 1);
        if (v >= 507) { u32(b, 0); u32(b, 0); u32(b, 0); u32(b, 0); u32(b, 0); }
    }
    set32(b, at_dep, (uint32_t)b->n);
    for (int i = 0; i < NXD; ++i) u32(b, 0);                 /* the depends map */
    set32(b, at_ar, (uint32_t)b->n);
    u32(b, 0);                                               /* the asset registry */
    set32(b, at_total, (uint32_t)b->n);
    /* the exports' bytes */
    for (int i = 0; i < NXD; ++i) {
        size_t at = b->n;
        if (XD[i].overlap_prev) at -= 200;                   /* its first 200 bytes are the export before's last */
        B->ex_at[i] = XD[i].size ? at : 0;
        if (v >= 511) set64(b, xat[i] + 8, XD[i].size ? at : 0); else set32(b, xat[i] + 4, XD[i].size ? (uint32_t)at : 0);
        if (XD[i].overlap_prev) put(b, DATA + 6000 * i + 200, XD[i].size - 200);
        else put(b, DATA + 6000 * i, XD[i].size);
    }
    /* overlap: the export before ends with the same 200 bytes this one starts with */
    for (int i = 0; i < NXD; ++i) if (XD[i].overlap_prev) memcpy(DATA + 6000 * i, b->p + B->ex_at[i], 200);
    B->bulk_at = b->n;
    set64(b, at_bulk, b->n);
    if (!o->nobulk) { put(b, DATA + 40000, 12345); B->bulk_n = 12345; }
    if (!o->notag) u32(b, 0x9E2A83C1u);
}

/* the export i's expected bytes */
static const unsigned char *xbytes(int i) { return DATA + 6000 * i; }

static const lay LAYS[] = {
    { "4.13 unversioned (Little Nightmares)", -6, 504, 0, 1, 0, 0, 0 },
    { "4.27 stated, legacy -7", -7, 522, 1, 1, 3, 0, 0 },
    { "4.8 stated, legacy -3", -3, 451, 1, 1, 2, 0, 0 },
    { "4.25 not filtered", -7, 518, 1, 0, 1, 0, 0 },
    { "4.26 not filtered, import package names", -7, 520, 1, 0, 1, 0, 0 },
    { "4.2, legacy -2", -2, 363, 1, 1, 2, 0, 0 },
    { "4.16 unversioned, no bulk data", -7, 510, 0, 1, 0, 1, 0 },
    { "4.13 unversioned, no closing tag", -6, 504, 0, 1, 0, 0, 1 },
};

static void check_members(const built *B, const lay *o, const listing *l, const ptest_buf *content)
{
    static const char *const path[NXD] = { "Kitchen.StaticMesh", "Kitchen/Chef.Texture2D", "Kitchen/Knife_2.StaticMesh", "Wide.StaticMesh", NULL,
                                           "Kitchen/Chef/Pan.Texture2D" };
    for (int i = 0; i < NXD; ++i) {
        if (!path[i]) continue;
        const lmember *m = find_member(l, path[i]);
        CHECK(m && m->kind == VG_FILE && m->size == XD[i].size);
        if (m && m->size) CHECK(m->at + m->size <= content->n && memcmp(content->p + m->at, B->a.p + B->ex_at[i], m->size) == 0 &&
                                memcmp(content->p + m->at, xbytes(i), m->size) == 0);
        if (!m) fprintf(stderr, "  %s: no %s\n", o->label, path[i]);
    }
    CHECK(find_member(l, "None.Texture2D") == NULL);
    const lmember *bk = find_member(l, "BulkData");
    if (o->nobulk) CHECK(bk == NULL);
    else {
        CHECK(bk && bk->size == B->bulk_n);
        if (bk) CHECK(bk->at + bk->size <= content->n && memcmp(content->p + bk->at, DATA + 40000, B->bulk_n) == 0);
    }
    CHECK(nfiles(l) == (o->nobulk ? 5u : 6u));
    CHECK(find_member(l, "Kitchen") && find_member(l, "Kitchen")->kind == VG_DIR);
    /* the content: the exports' and bulk data's bytes once each (the overlap shared) */
    size_t want = 3000 + 5000 + 700 + 900 - 200 + B->bulk_n;
    CHECK(content->n == want);
}

static void hostile(const unsigned char *a, size_t n, const ptest_buf *content, const ptest_buf *record, int rounds)
{
    unsigned char *x = malloc(n);
    char err[256];
    for (int r = 0; r < rounds; ++r) {
        memcpy(x, a, n);
        int flips = 1 + (int)(rnd() % 4);
        for (int k = 0; k < flips; ++k) x[rnd() % (n < 600 ? n : 600)] ^= (unsigned char)(1 + rnd() % 255);   /* the header */
        listing l;
        if (do_list(x, n, &l, err) == VG_OK) free_listing(&l);
        ptest_buf c2, r2;
        if (do_decode(x, n, &c2, &r2, err) == VG_OK) CHECK(rebuild_ok(x, n, &c2, &r2, 20));
        free(c2.p); free(r2.p);
        /* a cut container */
        size_t cut = (size_t)(rnd() % n);
        if (do_decode(x, cut, &c2, &r2, err) == VG_OK) CHECK(rebuild_ok(x, cut, &c2, &r2, 5));
        free(c2.p); free(r2.p);
    }
    /* a damaged record: refused or (when the flip lands in the gaps' stream) refused by zlib; never a crash */
    unsigned char *y = malloc(record->n);
    for (int r = 0; r < rounds; ++r) {
        memcpy(y, record->p, record->n);
        y[rnd() % record->n] ^= (unsigned char)(1 + rnd() % 255);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, y, record->n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        if (e) {
            unsigned char buf[4096];
            uint64_t sz = P->encoded_size(&cr, &rr, err, sizeof err);
            if (sz != UINT64_MAX && sz) { size_t k = sz < sizeof buf ? (size_t)sz : sizeof buf; (void)P->encode(e, 0, buf, k, err, sizeof err); }
            P->encoder_close(e);
        }
    }
    free(y);
    free(x);
}

static void test_layouts(void)
{
    for (size_t li = 0; li < sizeof LAYS / sizeof *LAYS; ++li) {
        const lay *o = &LAYS[li];
        built B;
        build(o, &B);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, B.a.p, B.a.n);
        CHECK(P->recognise(&r) == 1);
        listing l;
        char err[256] = "";
        int lr = do_list(B.a.p, B.a.n, &l, err);
        CHECK(lr == VG_OK);
        if (lr != VG_OK) { fprintf(stderr, "  %s: list: %s\n", o->label, err); free(B.a.p); continue; }
        CHECK(l.order_ok);
        ptest_buf content, record;
        int dr = do_decode(B.a.p, B.a.n, &content, &record, err);
        CHECK(dr == VG_OK);
        if (dr != VG_OK) { fprintf(stderr, "  %s: decode: %s\n", o->label, err); free_listing(&l); free(B.a.p); continue; }
        check_members(&B, o, &l, &content);
        CHECK(rebuild_ok(B.a.p, B.a.n, &content, &record, 200));
        /* the record: the header (zlib), the tag, the trailer and index - a few hundred bytes */
        CHECK(record.n < B.bulk_at - (3000 + 5000 + 700 + 900 - 200) + 200);
        fprintf(stderr, "  %-44s %zu bytes: %zu members, content %zu, record %zu\n", o->label, B.a.n, nfiles(&l), content.n, record.n);
        if (li == 0) hostile(B.a.p, B.a.n, &content, &record, 300);
        free_listing(&l);
        free(content.p); free(record.p); free(B.a.p);
    }
}

static void expect_refused(const unsigned char *a, size_t n, const char *what, const char *needle)
{
    char err[256] = "";
    ptest_buf content, record;
    int dr = do_decode(a, n, &content, &record, err);
    CHECK(dr == VG_ERR);
    if (dr == VG_ERR && needle) CHECK(strstr(err, needle) != NULL);
    if (dr != VG_ERR || (needle && !strstr(err, needle))) fprintf(stderr, "  %s: %s (\"%s\")\n", what, dr == VG_OK ? "decoded" : "refused otherwise", err);
    free(content.p); free(record.p);
}

static void test_refused(void)
{
    built B;
    /* compressed chunks */
    build(&LAYS[0], &B);
    set32(&B.a, B.chunks_at, 1);
    expect_refused(B.a.p, B.a.n, "compressed chunks", "compressed chunks");
    free(B.a.p);
    /* texture allocations */
    build(&LAYS[0], &B);
    set32(&B.a, B.tex_at, 3);
    expect_refused(B.a.p, B.a.n, "texture allocations", "texture allocations");
    free(B.a.p);
    /* a UE5 package */
    build(&LAYS[1], &B);
    set32(&B.a, 4, (uint32_t)-8);
    expect_refused(B.a.p, B.a.n, "UE5", "Unreal Engine 5");
    free(B.a.p);
    /* a split package: its exports past the end (cut where the exports begin) */
    build(&LAYS[1], &B);
    expect_refused(B.a.p, B.ex_at[0], "split (.uexp) package", "split package");
    free(B.a.p);
    /* unversioned, its import offset one byte off: no version tiles */
    build(&LAYS[0], &B);
    {
        size_t io_field = 0;
        for (size_t at = 0x20; at + 4 < B.sum_end; ++at) {
            uint32_t v = (uint32_t)B.a.p[at] | (uint32_t)B.a.p[at + 1] << 8 | (uint32_t)B.a.p[at + 2] << 16 | (uint32_t)B.a.p[at + 3] << 24;
            if (v == 3 && at + 8 < B.sum_end) { io_field = at + 4; break; }   /* the import count (3), then its offset */
        }
        CHECK(io_field != 0);
        if (io_field) {
            uint32_t v = (uint32_t)B.a.p[io_field] | (uint32_t)B.a.p[io_field + 1] << 8 | (uint32_t)B.a.p[io_field + 2] << 16 | (uint32_t)B.a.p[io_field + 3] << 24;
            set32(&B.a, io_field, v + 1);
            expect_refused(B.a.p, B.a.n, "unversioned, tiles as nothing", "reads as no UE4 version");
        }
    }
    free(B.a.p);
    /* the depends table 4 bytes after the export table's end (stated 4.8: no other version to try) */
    build(&LAYS[2], &B);
    {
        uint32_t v = (uint32_t)B.a.p[B.dep_field] | (uint32_t)B.a.p[B.dep_field + 1] << 8 | (uint32_t)B.a.p[B.dep_field + 2] << 16 | (uint32_t)B.a.p[B.dep_field + 3] << 24;
        set32(&B.a, B.dep_field, v + 4);
        expect_refused(B.a.p, B.a.n, "depends table not at the exports' end", "depends table");
    }
    free(B.a.p);
    /* an export past the end */
    build(&LAYS[2], &B);
    expect_refused(B.a.p, B.bulk_at - 1, "an export cut", "past the file's end");
    free(B.a.p);
    /* a UE3 package is not this plugin's */
    unsigned char ue3[64] = { 0xC1, 0x83, 0x2A, 0x9E, 0x21, 0x03, 0x1E, 0x00 };
    ptest_mem m;
    vg_reader r = ptest_reader(&m, ue3, sizeof ue3);
    CHECK(P->recognise(&r) == 0);
}

/* ---- real packages -------------------------------------------------------------------------------------------- */

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static int real_ok = 0, real_n = 0;
static uint64_t real_bytes = 0, real_rec = 0, real_bulk = 0, real_members = 0;
static double real_dt = 0, real_et = 0;

static void real_file(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    const char *base = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ++real_n;
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    if (!P->recognise(&r)) { fprintf(stderr, "  %-60.60s not recognised\n", base); CHECK(0); free(a); return; }
    char err[256] = "";
    listing l;
    if (do_list(a, n, &l, err) != VG_OK) { fprintf(stderr, "  %-60.60s list: %s\n", base, err); CHECK(0); free(a); return; }
    CHECK(l.order_ok);
    ptest_buf content, record;
    double t0 = now();
    int dr = do_decode(a, n, &content, &record, err);
    double t1 = now();
    if (dr != VG_OK) { fprintf(stderr, "  %-60.60s decode: %s\n", base, err); CHECK(0); free_listing(&l); free(a); return; }
    double t2 = now();
    int same = rebuild_ok(a, n, &content, &record, 50);
    double t3 = now();
    CHECK(same);
    const lmember *bk = find_member(&l, "BulkData");
    real_ok += same;
    real_bytes += n; real_rec += record.n; real_bulk += bk ? bk->size : 0; real_members += nfiles(&l);
    real_dt += t1 - t0; real_et += t3 - t2;
    if (getenv("UE4PKG_VERBOSE") || !same)
        fprintf(stderr, "  %-50.50s %s %5zu members  bulk %9llu  content %9zu  record %7zu (%5.2f%%)\n", base, same ? "OK  " : "FAIL",
                nfiles(&l), (unsigned long long)(bk ? bk->size : 0), content.n, record.n, 100.0 * (double)record.n / (double)(n ? n : 1));
    free(content.p); free(record.p);
    free_listing(&l);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("UE4PKG", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    for (size_t i = 0; i < sizeof DATA; ++i) DATA[i] = (unsigned char)(i % 7 ? 'a' + rnd() % 13 : rnd());
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) real_file(argv[i]);
        fprintf(stderr, "real packages: %d of %d bit-exact, %llu bytes, %llu members, bulk data %llu bytes, records %llu bytes (%.3f%%), decode %.0f MB/s, rebuild %.0f MB/s\n",
                real_ok, real_n, (unsigned long long)real_bytes, (unsigned long long)real_members, (unsigned long long)real_bulk,
                (unsigned long long)real_rec, real_bytes ? 100.0 * (double)real_rec / (double)real_bytes : 0.0,
                real_dt > 0 ? real_bytes / 1e6 / real_dt : 0.0, real_et > 0 ? real_bytes / 1e6 / real_et : 0.0);
        return PTEST_DONE();
    }
    fprintf(stderr, "UE4 package layouts\n");
    test_layouts();
    fprintf(stderr, "refused\n");
    test_refused();
    return PTEST_DONE();
}
