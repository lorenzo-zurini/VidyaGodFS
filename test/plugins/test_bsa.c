/* test_bsa.c - the BSA plugin, version 1: archives of every version made here (TES4 103 and 104 with zlib members,
 * 105 with LZ4 frames made by lz4 r131 at Bethesda's settings, TES3) round-trip bit for bit, their members read back
 * as their files from the content, and the record keeps what it should: a member made with zlib or Bethesda's LZ4
 * settings costs no bytes of its own, a frame no setting here makes is kept RAW (the archive still decodes), the gaps,
 * an odd zlib header, a dropped Adler-32, an overstated decoded size and an embedded name that is not the directory's
 * are kept and given back. Names follow the stated rules. Hostile archives and records are refused without a crash.
 *
 * Extra arguments are real BSAs to round-trip too (read only), with their record sizes reported.
 * Run it under ASan (VGFS_SANITIZE=ON) for the fuzz loops to mean something.
 */
#include "ptest.h"

#include "lz4x.h"

#include <zlib.h>

#include <stdint.h>

static const vg_plugin *P;

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* ---- the plugin's calls over memory ------------------------------------------------------------------------------- */

typedef struct lmember { char *path; uint64_t size; uint32_t kind, where; uint64_t at; size_t nx; } lmember;
typedef struct listing { lmember *m; size_t n, cap; int order_ok, parents_ok; } listing;

static int collect(void *user, const vg_member *m)
{
    listing *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    const char *slash = strrchr(m->path, '/');
    if (slash) {
        size_t pn = (size_t)(slash - m->path);
        int found = 0;
        for (size_t i = l->n; i-- > 0;)
            if (strlen(l->m[i].path) == pn && memcmp(l->m[i].path, m->path, pn) == 0 && l->m[i].kind == VG_DIR) { found = 1; break; }
        if (!found) l->parents_ok = 0;
    }
    uint64_t sum = 0;
    for (size_t i = 0; i < m->nextents; ++i) sum += m->extents[i].n;
    if (sum != m->size) l->order_ok = 0;
    lmember x = { strdup(m->path), m->size, m->kind, m->where, m->nextents ? m->extents[0].at : 0, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}

static void free_listing(listing *l)
{
    for (size_t i = 0; i < l->n; ++i) free(l->m[i].path);
    free(l->m);
    memset(l, 0, sizeof *l);
}

static int do_list(const unsigned char *a, size_t n, listing *l, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->list(&r, collect, l, err, 256);
}

static const lmember *find_member(const listing *l, const char *path)
{
    for (size_t i = 0; i < l->n; ++i) if (strcmp(l->m[i].path, path) == 0) return &l->m[i];
    return NULL;
}

static int do_decode(const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return P->decode(&r, &cw, &rw, err, 256);
}

static int enc_range(void *e, uint64_t at, unsigned char *out, size_t n)
{
    char err[256] = "";
    int r = P->encode(e, at, out, n, err, sizeof err);
    if (r != VG_OK) fprintf(stderr, "  encode %llu+%zu: %s\n", (unsigned long long)at, n, err);
    return r;
}

/* decode, then encode whole, front to back in odd pieces, and at random places: all of it the archive's bytes */
static int round_trip(const char *label, const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, int nrandom)
{
    char err[256] = "";
    int ok = do_decode(a, n, content, record, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, record->p, record->n);
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", label, err); return 0; }
    unsigned char *out = malloc(n ? n : 1);
    int whole = enc_range(e, 0, out, n) == VG_OK && memcmp(out, a, n) == 0;
    CHECK(whole);
    if (!whole) fprintf(stderr, "  %s: the whole archive is not made again\n", label);
    P->encoder_close(e);
    e = P->encoder_open(&cr, &rr, err, sizeof err);
    memset(out, 0, n);
    int seq = 1;
    for (size_t at = 0; at < n && seq;) {
        size_t k = 1 + (size_t)(rnd() % 9000);
        if (k > n - at) k = n - at;
        seq = enc_range(e, at, out + at, k) == VG_OK;
        at += k;
    }
    CHECK(seq && memcmp(out, a, n) == 0);
    int rnd_ok = 1;
    unsigned char *piece = malloc(200000);
    for (int i = 0; i < nrandom && rnd_ok && n; ++i) {
        uint64_t at = rnd() % n;
        size_t k = (size_t)(rnd() % (i % 4 == 0 ? 200000 : 300)) + 1;
        if (k > n - at) k = (size_t)(n - at);
        rnd_ok = enc_range(e, at, piece, k) == VG_OK && memcmp(piece, a + at, k) == 0;
    }
    CHECK(rnd_ok);
    free(piece);
    free(out);
    P->encoder_close(e);
    return whole && seq && rnd_ok;
}

/* what a record's index head says: pieces, then stored, zlib family, zlib tokens, LZ4, RAW; and per piece flags */
typedef struct rstats { uint64_t np, stored, zfam, ztok, lz4, raw, gaps, names, zhdrs, tails, pads, lzset; } rstats;
static uint32_t rd32le(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64t(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static int gv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned b = p[(*i)++]; *v |= (uint64_t)(b & 127) << s; if (!(b & 128)) return 0; }
    return -1;
}
static rstats record_stats(const ptest_buf *r)
{
    rstats s;
    memset(&s, 0, sizeof s);
    if (r->n < 64) return s;
    const unsigned char *t = r->p + r->n - 64;
    uint64_t ia = rd64t(t + 48), in = rd64t(t + 56), v, zh, fg;
    const unsigned char *ix = r->p + ia;
    size_t i = 0;
    gv(ix, in, &i, &s.np); gv(ix, in, &i, &zh); gv(ix, in, &i, &fg);
    gv(ix, in, &i, &s.stored); gv(ix, in, &i, &s.zfam); gv(ix, in, &i, &s.ztok); gv(ix, in, &i, &s.lz4); gv(ix, in, &i, &s.raw);
    for (uint64_t k = 0; k < s.np; ++k) {
        uint64_t fl;
        gv(ix, in, &i, &fl);
        int kind = fl & 3;
        if (fl & 4) { s.gaps++; gv(ix, in, &i, &v); }
        if (fl & 8) { s.names++; gv(ix, in, &i, &v); }
        if (kind) gv(ix, in, &i, &v);
        if (fl & 16) { s.pads++; gv(ix, in, &i, &v); }
        if (kind == 1) { gv(ix, in, &i, &v); if (fl & 32) s.zhdrs++; if (fl & 64) { s.tails++; gv(ix, in, &i, &v); } }
        if (kind == 2 && (fl & 32)) { gv(ix, in, &i, &v); if (!s.lzset) s.lzset = v; }
    }
    return s;
}

/* ---- archives made here ------------------------------------------------------------------------------------------- */

enum { M_STORE, M_ZLIB6, M_ZLIB9, M_ZLIB6_NOADLER, M_ZLIB6_ODDHDR, M_LZ4_16, M_LZ4_4, M_LZ4_OVER, M_GARBAGE0 };

typedef struct tfile {
    const char *folder, *name;
    const unsigned char *data;
    size_t n;
    int mode;
    int toggle;            /* bit 30 set: compressed when the archive is not, and the other way round */
    size_t gap;            /* bytes of garbage before its data */
    int odd_name;          /* its embedded name is not "folder\name" */
    int share_prev;        /* the same data as the file before it */
} tfile;

static void w8(ptest_buf *b, unsigned v) { unsigned char x = (unsigned char)v; ptest_buf_write(b, &x, 1); }
static void w32(ptest_buf *b, uint32_t v) { unsigned char x[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ptest_buf_write(b, x, 4); }
static void w64(ptest_buf *b, uint64_t v) { w32(b, (uint32_t)v); w32(b, (uint32_t)(v >> 32)); }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static void zstream(ptest_buf *b, const unsigned char *d, size_t n, int level)
{
    uLongf zn = compressBound((uLong)n);
    unsigned char *z = malloc(zn);
    z_stream s;
    memset(&s, 0, sizeof s);
    deflateInit2(&s, level, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY);
    s.next_in = (unsigned char *)d; s.avail_in = (uInt)n; s.next_out = z; s.avail_out = (uInt)zn;
    deflate(&s, Z_FINISH);
    ptest_buf_write(b, z, s.total_out);
    deflateEnd(&s);
    free(z);
}

static void lz4frame(ptest_buf *b, const unsigned char *d, size_t n, int level)
{
    lz4x_fprefs p = { level, 7, 0, 0, 0 };
    size_t cap = lz4x_r131_frame_bound(n);
    unsigned char *o = malloc(cap);
    lz4x *x = lz4x_new();
    size_t r = lz4x_r131_frame(x, d, n, &p, o, cap);
    lz4x_free(x);
    if (r == SIZE_MAX) { fprintf(stderr, "lz4 failed\n"); exit(2); }
    ptest_buf_write(b, o, r);
    free(o);
}

static uint64_t fnvh(const char *s) { uint64_t h = 0xcbf29ce484222325ull; while (*s) h = (h ^ (unsigned char)*s++) * 0x100000001b3ull; return h; }

/* A TES4 BSA of the given version and archive flags holding files (grouped into folders in the order their folders
 * first appear), with final_gap bytes of garbage after the last file's data. */
static ptest_buf make_tes4(uint32_t version, uint32_t flags, const tfile *f, int nf, size_t final_gap)
{
    const char *folders[64];
    int nfo = 0, order[256], no = 0;
    for (int i = 0; i < nf; ++i) {
        int k = 0;
        while (k < nfo && strcmp(folders[k], f[i].folder)) ++k;
        if (k == nfo) folders[nfo++] = f[i].folder;
    }
    for (int k = 0; k < nfo; ++k)
        for (int i = 0; i < nf; ++i) if (!strcmp(f[i].folder, folders[k])) order[no++] = i;
    uint32_t tfn = 0, tfl = 0;
    for (int k = 0; k < nfo; ++k) tfn += (uint32_t)strlen(folders[k]) + 1;
    for (int i = 0; i < nf; ++i) tfl += (uint32_t)strlen(f[i].name) + 1;
    ptest_buf b = { 0 };
    ptest_buf_write(&b, "BSA\0", 4);
    w32(&b, version); w32(&b, 36); w32(&b, flags); w32(&b, (uint32_t)nfo); w32(&b, (uint32_t)nf); w32(&b, tfn); w32(&b, tfl);
    w32(&b, 0x113);
    for (int k = 0; k < nfo; ++k) {
        int cnt = 0;
        for (int i = 0; i < nf; ++i) cnt += !strcmp(f[i].folder, folders[k]);
        w64(&b, fnvh(folders[k])); w32(&b, (uint32_t)cnt);
        if (version == 105) { w32(&b, 0); w64(&b, 0x1234); } else w32(&b, 0x1234);
    }
    size_t rec_at[256];
    int j = 0;
    for (int k = 0; k < nfo; ++k) {
        if (flags & 1) { w8(&b, (unsigned)strlen(folders[k]) + 1); ptest_buf_write(&b, folders[k], strlen(folders[k]) + 1); }
        for (; j < no && !strcmp(f[order[j]].folder, folders[k]); ++j) {
            rec_at[order[j]] = b.n;
            w64(&b, fnvh(f[order[j]].name)); w32(&b, 0); w32(&b, 0);
        }
    }
    if (flags & 2) for (int i = 0; i < no; ++i) ptest_buf_write(&b, f[order[i]].name, strlen(f[order[i]].name) + 1);
    /* the data, in record order */
    size_t prev_at = 0, prev_n = 0;
    for (int jj = 0; jj < no; ++jj) {
        const tfile *x = &f[order[jj]];
        if (x->share_prev) {
            p32(b.p + rec_at[order[jj]] + 8, (uint32_t)prev_n | (x->toggle ? 0x40000000u : 0));
            p32(b.p + rec_at[order[jj]] + 12, (uint32_t)prev_at);
            continue;
        }
        for (size_t g = 0; g < x->gap; ++g) w8(&b, (unsigned)(0xA5 ^ g));
        size_t at = b.n;
        if (version >= 104 && (flags & 0x100)) {
            char nm[300];
            snprintf(nm, sizeof nm, x->odd_name ? "%s/%s" : "%s\\%s", x->folder, x->name);
            w8(&b, (unsigned)strlen(nm));
            ptest_buf_write(&b, nm, strlen(nm));
        }
        int comp = ((flags >> 2) & 1) ^ (x->toggle ? 1 : 0);
        if (!comp || x->mode == M_STORE) ptest_buf_write(&b, x->data, x->n);
        else {
            w32(&b, (uint32_t)x->n + (x->mode == M_LZ4_OVER ? 1000 : 0));
            switch (x->mode) {
            case M_ZLIB6: zstream(&b, x->data, x->n, 6); break;
            case M_ZLIB9: zstream(&b, x->data, x->n, 9); break;
            case M_ZLIB6_NOADLER: zstream(&b, x->data, x->n, 6); b.n -= 4; break;
            case M_ZLIB6_ODDHDR: { size_t h = b.n; zstream(&b, x->data, x->n, 6); b.p[h] = 0x78; b.p[h + 1] = 0x01; break; }
            case M_LZ4_16: case M_LZ4_OVER: lz4frame(&b, x->data, x->n, 16); break;
            case M_LZ4_4: lz4frame(&b, x->data, x->n, 4); break;
            case M_GARBAGE0: b.n -= 4; w32(&b, 0); w32(&b, 0xDEADBEEF); w8(&b, 7); break;
            }
        }
        prev_at = at;
        prev_n = b.n - at;
        p32(b.p + rec_at[order[jj]] + 8, (uint32_t)prev_n | (x->toggle ? 0x40000000u : 0));
        p32(b.p + rec_at[order[jj]] + 12, (uint32_t)at);
    }
    for (size_t g = 0; g < final_gap; ++g) w8(&b, (unsigned)(0x3C + g));
    return b;
}

/* a TES3 BSA of the files (name: its whole path), uncompressed */
static ptest_buf make_tes3(const char *const *names, const unsigned char *const *data, const size_t *n, int nf)
{
    size_t names_n = 0;
    for (int i = 0; i < nf; ++i) names_n += strlen(names[i]) + 1;
    uint32_t hoff = (uint32_t)(12 * nf + names_n);
    ptest_buf b = { 0 };
    w32(&b, 0x100); w32(&b, hoff); w32(&b, (uint32_t)nf);
    uint32_t off = 0;
    for (int i = 0; i < nf; ++i) { w32(&b, (uint32_t)n[i]); w32(&b, off); off += (uint32_t)n[i]; }
    uint32_t no = 0;
    for (int i = 0; i < nf; ++i) { w32(&b, no); no += (uint32_t)strlen(names[i]) + 1; }
    for (int i = 0; i < nf; ++i) ptest_buf_write(&b, names[i], strlen(names[i]) + 1);
    for (int i = 0; i < nf; ++i) w64(&b, fnvh(names[i]));
    for (int i = 0; i < nf; ++i) ptest_buf_write(&b, data[i], n[i]);
    return b;
}

/* the sources */
static unsigned char *TEXT, *RAND, *ZEROS, *MIXED, *BIG;
static size_t TEXT_N = 70000, RAND_N = 30000, ZEROS_N = 100000, MIXED_N = 150000, BIG_N = (4u << 20) + 300000;

static void gen_mix(unsigned char *p, size_t n, uint64_t seed)
{
    static const char *W[] = { "the ", "archive ", "mesh ", "texture ", "skyrim ", "whiterun ", "dragon ", "0.25 ", "\n", "vertex " };
    uint64_t s = seed;
    for (size_t i = 0; i < n;) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        if (s % 7 == 0) { p[i++] = (unsigned char)(s >> 24); continue; }
        const char *w = W[(s >> 8) % 10];
        for (size_t k = 0; w[k] && i < n; ++k) p[i++] = (unsigned char)w[k];
    }
}

static void make_sources(void)
{
    TEXT = malloc(TEXT_N); RAND = malloc(RAND_N); ZEROS = calloc(1, ZEROS_N); MIXED = malloc(MIXED_N); BIG = malloc(BIG_N);
    for (size_t i = 0; i < TEXT_N; ++i) TEXT[i] = (unsigned char)("Lorem ipsum dolor sit amet, consectetur adipiscing elit. "[i % 57] + (i / 4096) % 3);
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)(rnd() >> 24);
    gen_mix(MIXED, MIXED_N, 7);
    gen_mix(BIG, BIG_N, 11);
}

/* every listed file's bytes in the content are want's */
static void check_file(const listing *l, const ptest_buf *content, const char *path, const unsigned char *want, size_t n, size_t pad)
{
    const lmember *m = find_member(l, path);
    CHECK(m != NULL);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return; }
    CHECK(m->kind == VG_FILE && m->size == n + pad && m->where == VG_IN_CONTENT);
    int same = m->size == n + pad && (n == 0 || (m->nx == 1 && m->at + m->size <= content->n && memcmp(content->p + m->at, want, n) == 0));
    for (size_t i = 0; same && i < pad; ++i) same = content->p[m->at + n + i] == 0;
    CHECK(same);
    if (!same) fprintf(stderr, "  %s: not its bytes\n", path);
}

static void expect_list(const char *label, const unsigned char *a, size_t n, listing *l)
{
    char err[256] = "";
    int ok = do_list(a, n, l, err) == VG_OK;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  %s: list: %s\n", label, err);
    CHECK(l->order_ok && l->parents_ok);
}

/* ---- the cases ---------------------------------------------------------------------------------------------------- */

static void case_104(void)
{
    /* Fallout 3 / New Vegas: compressed archive, embedded names, zlib level 6 and 9, a stored file by bit 30, a gap, a
     * dropped Adler-32, an odd header, an embedded name not the directory's, shared data, an empty file */
    tfile f[] = {
        { "textures\\armor", "plate.dds", TEXT, TEXT_N, M_ZLIB6, 0, 0, 0, 0 },
        { "textures\\armor", "noise.dds", RAND, RAND_N, M_ZLIB6, 0, 0, 0, 0 },
        { "textures\\armor", "zeros.dds", ZEROS, ZEROS_N, M_ZLIB9, 0, 0, 0, 0 },
        { "meshes\\clutter", "stored.nif", MIXED, MIXED_N, M_STORE, 1, 0, 0, 0 },
        { "meshes\\clutter", "gap.nif", TEXT, 5000, M_ZLIB6, 0, 37, 0, 0 },
        { "meshes\\clutter", "tiny.nif", (const unsigned char *)"abc", 3, M_ZLIB6_NOADLER, 0, 0, 0, 0 },
        { "meshes\\clutter", "oddhdr.nif", MIXED, 20000, M_ZLIB6_ODDHDR, 0, 0, 0, 0 },
        { "meshes\\clutter", "oddname.nif", MIXED + 5, 9000, M_ZLIB6, 0, 0, 1, 0 },
        { "meshes\\clutter", "copy.nif", NULL, 0, M_ZLIB6, 0, 0, 0, 1 },
        { "meshes\\clutter", "empty.nif", (const unsigned char *)"", 0, M_STORE, 1, 0, 0, 0 },
        { "meshes\\clutter", "mixed.nif", MIXED, MIXED_N, M_ZLIB6, 0, 0, 0, 0 },
    };
    ptest_buf a = make_tes4(104, 0x1 | 0x2 | 0x4 | 0x100, f, (int)(sizeof f / sizeof *f), 11);
    ptest_buf c, r;
    int ok = round_trip("104", a.p, a.n, &c, &r, 300);
    if (ok) {
        rstats s = record_stats(&r);
        fprintf(stderr, "  104: %zu bytes, record %zu (stored %llu, family %llu, tokens %llu, RAW %llu; gaps %llu, names %llu, headers %llu, tails %llu)\n",
                a.n, r.n, (unsigned long long)s.stored, (unsigned long long)s.zfam, (unsigned long long)s.ztok, (unsigned long long)s.raw,
                (unsigned long long)s.gaps, (unsigned long long)s.names, (unsigned long long)s.zhdrs, (unsigned long long)s.tails);
        CHECK(s.stored == 2);                  /* stored.nif by its bit 30, and empty.nif: only its embedded name */
        CHECK(s.zfam == 8 && s.ztok == 0);     /* copy.nif shares oddname.nif's data */
        CHECK(s.raw == 0 && s.lz4 == 0);
        CHECK(s.gaps == 1 && s.names == 1 && s.zhdrs == 2 && s.tails == 1);   /* zeros.dds's 78 DA and oddhdr's 78 01 */
        listing l;
        expect_list("104", a.p, a.n, &l);
        check_file(&l, &c, "textures/armor/plate.dds", TEXT, TEXT_N, 0);
        check_file(&l, &c, "textures/armor/noise.dds", RAND, RAND_N, 0);
        check_file(&l, &c, "textures/armor/zeros.dds", ZEROS, ZEROS_N, 0);
        check_file(&l, &c, "meshes/clutter/stored.nif", MIXED, MIXED_N, 0);
        check_file(&l, &c, "meshes/clutter/gap.nif", TEXT, 5000, 0);
        check_file(&l, &c, "meshes/clutter/tiny.nif", (const unsigned char *)"abc", 3, 0);
        check_file(&l, &c, "meshes/clutter/oddname.nif", MIXED + 5, 9000, 0);
        check_file(&l, &c, "meshes/clutter/copy.nif", MIXED + 5, 9000, 0);
        check_file(&l, &c, "meshes/clutter/mixed.nif", MIXED, MIXED_N, 0);
        check_file(&l, &c, "meshes/clutter/empty.nif", (const unsigned char *)"", 0, 0);
        CHECK(find_member(&l, "meshes") && find_member(&l, "meshes")->kind == VG_DIR);
        /* the record holds what no encoder makes, and little else: far below the compressed bytes */
        CHECK(r.n < 3000);
        free_listing(&l);
    }
    free(c.p); free(r.p); free(a.p);
}

static void case_105(void)
{
    /* Skyrim SE: LZ4 frames at Bethesda's settings (one of more than 4 MiB: linked blocks), a frame made at level 4 (no
     * setting tried makes it: RAW), an overstated decoded size, a stored file by bit 30, an empty frame */
    tfile f[] = {
        { "meshes\\actors", "a.nif", TEXT, TEXT_N, M_LZ4_16, 0, 0, 0, 0 },
        { "meshes\\actors", "b.nif", MIXED, MIXED_N, M_LZ4_16, 0, 0, 0, 0 },
        { "meshes\\actors", "noise.nif", RAND, RAND_N, M_LZ4_16, 0, 0, 0, 0 },
        { "meshes\\actors", "big.nif", BIG, BIG_N, M_LZ4_16, 0, 0, 0, 0 },
        { "meshes\\actors", "level4.nif", MIXED + 1000, 60000, M_LZ4_4, 0, 0, 0, 0 },
        { "meshes\\actors", "over.nif", TEXT + 3, 20000, M_LZ4_OVER, 0, 0, 0, 0 },
        { "meshes\\actors", "loose.nif", ZEROS, 1000, M_STORE, 1, 0, 0, 0 },
        { "meshes\\actors", "nothing.nif", ZEROS, 0, M_LZ4_16, 0, 0, 0, 0 },
    };
    ptest_buf a = make_tes4(105, 0x1 | 0x2 | 0x4 | 0x80, f, (int)(sizeof f / sizeof *f), 0);
    ptest_buf c, r;
    int ok = round_trip("105", a.p, a.n, &c, &r, 60);
    if (ok) {
        rstats s = record_stats(&r);
        fprintf(stderr, "  105: %zu bytes, record %zu (stored %llu, LZ4 %llu, RAW %llu, padded %llu)\n", a.n, r.n,
                (unsigned long long)s.stored, (unsigned long long)s.lz4, (unsigned long long)s.raw, (unsigned long long)s.pads);
        CHECK(s.stored == 1 && s.lz4 == 6 && s.raw == 1 && s.pads == 1 && s.zfam + s.ztok == 0);
        /* Bethesda's preferences: level 16, 4 MiB blocks requested (id 7), linked, no checksums, no size */
        CHECK(s.lzset == (16u | (3u << 5)));
        listing l;
        expect_list("105", a.p, a.n, &l);
        check_file(&l, &c, "meshes/actors/a.nif", TEXT, TEXT_N, 0);
        check_file(&l, &c, "meshes/actors/big.nif", BIG, BIG_N, 0);
        check_file(&l, &c, "meshes/actors/level4.nif", MIXED + 1000, 60000, 0);
        check_file(&l, &c, "meshes/actors/over.nif", TEXT + 3, 20000, 1000);
        check_file(&l, &c, "meshes/actors/loose.nif", ZEROS, 1000, 0);
        check_file(&l, &c, "meshes/actors/nothing.nif", ZEROS, 0, 0);
        /* the RAW frame's bytes are the record's bulk; the rest is the directory and the index */
        CHECK(r.n < 60000 + 2000);
        free_listing(&l);
    }
    free(c.p); free(r.p); free(a.p);
}

static void case_103(void)
{
    /* Oblivion: flag 0x100 means no embedded names before version 104; no file names (0x2 clear): files by hash */
    tfile f[] = {
        { "sound\\fx", "x.wav", TEXT, 4000, M_ZLIB9, 0, 0, 0, 0 },
        { "sound\\fx", "y.wav", RAND, 3000, M_ZLIB9, 0, 0, 0, 0 },
        { "sound\\voice", "z.mp3", MIXED, 50000, M_STORE, 1, 0, 0, 0 },
    };
    ptest_buf a = make_tes4(103, 0x1 | 0x4 | 0x100, f, 3, 0);
    /* without 0x2 the builder still wrote no name block (tfl counts names, so clear it) */
    p32(a.p + 28, 0);
    ptest_buf c, r;
    int ok = round_trip("103", a.p, a.n, &c, &r, 50);
    CHECK(ok);
    if (ok) {
        rstats s = record_stats(&r);
        CHECK(s.zfam == 2 && s.stored == 1 && s.zhdrs == 0 && s.names == 0);
        listing l;
        expect_list("103", a.p, a.n, &l);
        char p[64];
        snprintf(p, sizeof p, "sound/fx/%016llx", (unsigned long long)fnvh("x.wav"));
        check_file(&l, &c, p, TEXT, 4000, 0);
        free_listing(&l);
    }
    free(c.p); free(r.p); free(a.p);
}

static void case_tes3(void)
{
    const char *names[] = { "meshes\\a\\b.nif", "icons\\caf\xe9.dds", "textures\\..\\up.dds", "meshes\\a\\B.nif", "meshes\\a\\b.nif" };
    const unsigned char *data[] = { TEXT, RAND, MIXED, ZEROS, TEXT + 100 };
    size_t n[] = { 1000, 2000, 3000, 0, 500 };
    ptest_buf a = make_tes3(names, data, n, 5);
    ptest_buf c, r;
    int ok = round_trip("tes3", a.p, a.n, &c, &r, 50);
    if (ok) {
        listing l;
        expect_list("tes3", a.p, a.n, &l);
        check_file(&l, &c, "meshes/a/b.nif", TEXT, 1000, 0);
        check_file(&l, &c, "icons/caf\xc3\xa9.dds", RAND, 2000, 0);          /* Windows-1252 0xE9 as UTF-8 */
        check_file(&l, &c, "textures/%2E%2E/up.dds", MIXED, 3000, 0);
        check_file(&l, &c, "meshes/a/B.nif", ZEROS, 0, 0);
        check_file(&l, &c, "meshes/a/b.nif~2", TEXT + 100, 500, 0);           /* a duplicate path */
        rstats s = record_stats(&r);
        CHECK(s.stored == 4 && s.np == 4);
        free_listing(&l);
    }
    free(c.p); free(r.p); free(a.p);
}

static void case_raw_zlib(void)
{
    /* a compressed file that states 0 bytes and holds no stream: kept as it is */
    tfile f[] = {
        { "misc", "odd.bin", TEXT, 10, M_GARBAGE0, 0, 0, 0, 0 },
        { "misc", "ok.bin", TEXT, 1000, M_ZLIB6, 0, 0, 0, 0 },
    };
    ptest_buf a = make_tes4(104, 0x7, f, 2, 0);
    ptest_buf c, r;
    if (round_trip("raw zlib", a.p, a.n, &c, &r, 20)) {
        rstats s = record_stats(&r);
        CHECK(s.raw == 1 && s.zfam == 1);
    }
    free(c.p); free(r.p); free(a.p);
}

/* ---- hostile ------------------------------------------------------------------------------------------------------ */

static int count_member(void *user, const vg_member *m) { (void)m; ++*(size_t *)user; return VG_OK; }

/* random damage to an archive: decode refuses or makes it again exactly; list never crashes */
static void fuzz_archive(const char *label, const ptest_buf *a, int rounds)
{
    unsigned char *b = malloc(a->n);
    int bad = 0;
    for (int i = 0; i < rounds; ++i) {
        memcpy(b, a->p, a->n);
        size_t n = a->n;
        int kind = (int)(rnd() % 3);
        if (kind == 0) n = (size_t)(rnd() % a->n);
        else for (int k = 0; k < 1 + (int)(rnd() % 4); ++k) {
            size_t at = rnd() % (kind == 1 ? (a->n < 600 ? a->n : 600) : a->n);   /* the directory, or anywhere */
            b[at] ^= (unsigned char)(1 + rnd() % 255);
        }
        ptest_mem m;
        vg_reader r = ptest_reader(&m, b, n);
        char err[256];
        size_t cnt = 0;
        (void)P->list(&r, count_member, &cnt, err, sizeof err);
        ptest_buf c, rec;
        if (do_decode(b, n, &c, &rec, err) == VG_OK) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            unsigned char *o = malloc(n ? n : 1);
            if (!e || P->encode(e, 0, o, n, err, sizeof err) != VG_OK || memcmp(o, b, n) != 0) bad++;
            if (e) P->encoder_close(e);
            free(o);
        }
        free(c.p); free(rec.p);
    }
    CHECK(bad == 0);
    if (bad) fprintf(stderr, "  %s: %d damaged archives decoded but did not round-trip\n", label, bad);
    free(b);
}

/* random damage to a record: the encoder refuses, or gives bytes (maybe others), never a crash */
static void fuzz_record(const char *label, const ptest_buf *a, int rounds)
{
    ptest_buf c, r;
    char err[256];
    if (do_decode(a->p, a->n, &c, &r, err) != VG_OK) { CHECK(0); return; }
    unsigned char *rb = malloc(r.n), *o = malloc(a->n);
    int refused = 0;
    for (int i = 0; i < rounds; ++i) {
        memcpy(rb, r.p, r.n);
        size_t rn = r.n;
        if (i % 5 == 0) rn = (size_t)(rnd() % r.n);
        else for (int k = 0; k < 1 + (int)(rnd() % 3); ++k) {
            size_t at = i % 2 ? r.n - 1 - (size_t)(rnd() % (r.n < 400 ? r.n : 400)) : (size_t)(rnd() % r.n);   /* the index and trailer, or anywhere */
            rb[at] ^= (unsigned char)(1 + rnd() % 255);
        }
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rb, rn);
        uint64_t sz = P->encoded_size(&cr, &rr, err, sizeof err);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        if (!e) { refused++; continue; }
        if (sz != UINT64_MAX && sz <= a->n) (void)P->encode(e, 0, o, (size_t)sz, err, sizeof err);
        for (int k = 0; k < 20 && sz != UINT64_MAX && sz; ++k) {
            uint64_t at = rnd() % sz;
            size_t n = (size_t)(rnd() % 5000) + 1;
            if (n > sz - at) n = (size_t)(sz - at);
            if (n <= a->n) (void)P->encode(e, at, o, n, err, sizeof err);
        }
        P->encoder_close(e);
    }
    fprintf(stderr, "  %s: %d of %d damaged records refused at open\n", label, refused, rounds);
    CHECK(refused > rounds / 4);
    free(rb); free(o); free(c.p); free(r.p);
}

static void hostile(void)
{
    tfile f4[] = {
        { "textures\\x", "a.dds", TEXT, 3000, M_ZLIB6, 0, 0, 0, 0 },
        { "textures\\x", "b.dds", MIXED, 4000, M_ZLIB6, 1, 0, 0, 0 },
        { "textures\\y", "c.dds", RAND, 500, M_ZLIB6, 0, 5, 0, 0 },
    };
    ptest_buf a = make_tes4(104, 0x107, f4, 3, 3);
    fuzz_archive("104", &a, 400);
    fuzz_record("104", &a, 300);
    tfile f5[] = {
        { "meshes\\x", "a.nif", TEXT, 3000, M_LZ4_16, 0, 0, 0, 0 },
        { "meshes\\x", "b.nif", MIXED, 4000, M_LZ4_4, 0, 0, 0, 0 },
    };
    ptest_buf b = make_tes4(105, 0x7, f5, 2, 0);
    fuzz_archive("105", &b, 300);
    fuzz_record("105", &b, 300);
    const char *names[] = { "a\\b.txt", "c.txt" };
    const unsigned char *data[] = { TEXT, MIXED };
    size_t n[] = { 100, 200 };
    ptest_buf t = make_tes3(names, data, n, 2);
    fuzz_archive("tes3", &t, 300);
    fuzz_record("tes3", &t, 200);
    /* a long Windows-1252 name: every byte three in UTF-8 (the path's buffers hold it), and one too long is refused */
    {
        char *nm = malloc(1500);
        memset(nm, 0x80, 1499);
        nm[1499] = 0;
        nm[1300] = 0;
        const char *ns[] = { nm };
        const unsigned char *ds[] = { TEXT };
        size_t ls[] = { 10 };
        ptest_buf x = make_tes3(ns, ds, ls, 1);
        listing l;
        char err[256];
        CHECK(do_list(x.p, x.n, &l, err) == VG_OK && l.n == 1 && strlen(l.m[0].path) == 3900);
        free_listing(&l);
        free(x.p);
        nm[1300] = (char)0x80;
        x = make_tes3(ns, ds, ls, 1);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "longer"));
        free_listing(&l);
        free(x.p);
        free(nm);
    }
    /* crafted: overlapping data, a stream that inflates past its stated size, a directory past the end */
    {
        ptest_buf x = make_tes4(104, 0x107, f4, 3, 3);
        unsigned char *rec = x.p + 36 + 2 * 16 + 1 + strlen("textures\\x") + 1;   /* a.dds's record */
        p32(rec + 16 + 12, (uint32_t)(rd64t(rec + 12) & 0xFFFFFFFFu) + 2);      /* b.dds starts inside a.dds */
        char err[256];
        listing l;
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "overlaps"));
        free_listing(&l);
        free(x.p);
    }
    {
        tfile g[] = { { "a", "b", TEXT, 3000, M_ZLIB6, 0, 0, 0, 0 } };
        ptest_buf x = make_tes4(104, 0x7, g, 1, 0);
        size_t data_at = x.n - (size_t)(rd64t(x.p + 36 + 16 + 1 + 2 + 8) & 0x3FFFFFFFu);
        p32(x.p + data_at, 100);                                                   /* states 100 bytes of 3000 */
        ptest_buf c, r;
        char err[256];
        CHECK(do_decode(x.p, x.n, &c, &r, err) == VG_ERR && strstr(err, "stated"));
        free(c.p); free(r.p); free(x.p);
    }
    {
        ptest_buf x = make_tes4(104, 0x107, f4, 3, 3);
        p32(x.p + 28, 0x7FFFFFF0u);                                                /* a file name block past the end */
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&r) == 0);
        free(x.p);
    }
    free(a.p); free(b.p); free(t.p);
}

/* ---- real archives ------------------------------------------------------------------------------------------------ */

static void real_bsa(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (round_trip(path, a, n, &c, &r, 50)) {
        rstats s = record_stats(&r);
        fprintf(stderr, "  %s: %zu bytes, record %zu (%.3f%%); stored %llu, zlib family %llu, tokens %llu, LZ4 %llu, RAW %llu\n", path, n, r.n,
                100.0 * (double)r.n / (double)n, (unsigned long long)s.stored, (unsigned long long)s.zfam, (unsigned long long)s.ztok,
                (unsigned long long)s.lz4, (unsigned long long)s.raw);
    }
    free(c.p); free(r.p); free(a);
}

/* recognition: a TES3 header (0x100 and two sizes) is common by chance (a Quake .lmp begins 00 01 00 00 80 00 00 00
 * 00 00 00 00): only one with files, its first name at 0 and its name table ending in a NUL is one */
static void case_tes3_recognition(void)
{
    const char *names[] = { "meshes\\a.nif", "textures\\b.dds" };
    const unsigned char *data[] = { TEXT, RAND };
    size_t n[] = { 1000, 500 };
    ptest_buf b = make_tes3(names, data, n, 2);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, b.p, b.n);
    CHECK(P->recognise(&r) == 1);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n); p32(x + 12 + 16, 1);          /* the first name not at 0 */
    r = ptest_reader(&m, x, b.n);
    CHECK(P->recognise(&r) == 0);
    memcpy(x, b.p, b.n); x[12 + rd32le(b.p + 4) - 1] = 'x';   /* the name table not ended */
    CHECK(P->recognise(&r) == 0);
    memcpy(x, b.p, b.n); p32(x + 12, 0x7FFFFFF);       /* the first file past the end */
    CHECK(P->recognise(&r) == 0);
    unsigned char lmp[600] = { 0, 1, 0, 0, 0x80, 0, 0, 0 };
    r = ptest_reader(&m, lmp, sizeof lmp);
    CHECK(P->recognise(&r) == 0);
    free(x); free(b.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("BSA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    fprintf(stderr, "BSA 104 (zlib)\n");
    case_104();
    fprintf(stderr, "BSA 105 (LZ4)\n");
    case_105();
    fprintf(stderr, "BSA 103\n");
    case_103();
    fprintf(stderr, "TES3\n");
    case_tes3();
    case_tes3_recognition();
    fprintf(stderr, "a compressed file with no stream\n");
    case_raw_zlib();
    fprintf(stderr, "hostile archives and records\n");
    hostile();
    for (int i = 1; i < argc; ++i) real_bsa(argv[i]);
    free(TEXT); free(RAND); free(ZEROS); free(MIXED); free(BIG);
    return PTEST_DONE();
}
