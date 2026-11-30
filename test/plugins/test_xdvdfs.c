/* test_xdvdfs.c - the XDVDFS plugin's tests.
 *
 * Images built here entry by entry, with directory tables as balanced trees and as chains to either side (files of
 * many sizes, empty folders of both kinds, Windows-1252 names, names that clash, names that only differ in case), each
 * read from all four places a game partition may begin; hostile images (loops within a table and between tables,
 * offsets and names past a table's end, absurd sizes, overlapping tables, deep folders, more members than the ABI
 * allows); images extract-xiso makes from a tree of known files, whose every file must read back through its extent as
 * the file it was made from; a fuzz loop of byte flips over them; and any real Xbox images named on the command line,
 * compared with what extract-xiso -l lists.
 *
 * Run: vgfs_ptest_xdvdfs [image ...]. XDVDFS_FUZZ sets the fuzz iterations per image (default 3000); XDVDFS_BIG=0
 * leaves out the test of more than VG_MAX_MEMBERS members (it needs some 600 MB). TMPDIR is where the extract-xiso
 * images are made (and removed again).
 */
#define _GNU_SOURCE
#include "ptest.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_xdvdfs;
static const vg_plugin *P = &vg_plugin_xdvdfs;

#define SEC 2048u
static const uint64_t bases[] = { 0, 0x18300000ull, 0xFD90000ull, 0x2080000ull };

/* ---- a listing, with every ABI rule checked as it arrives ---------------------------------------------------- */

typedef struct {
    char *path;
    uint64_t size;
    uint32_t kind;
    size_t nx;
    vg_extent *x;
} ment;

typedef struct {
    ment *m;
    size_t n, cap;
    uint64_t imgsize;
    size_t calls, stop_after;
    int bad;
    char why[512];
} listing;

static void bad(listing *L, const char *fmt, ...)
{
    if (!L->bad) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(L->why, sizeof L->why, fmt, ap);
        va_end(ap);
    }
    L->bad = 1;
}

static int utf8_ok(const unsigned char *p)
{
    while (*p) {
        unsigned c = *p, l;
        uint32_t v, min;
        if (c < 0x80) { ++p; continue; }
        if (c >= 0xC2 && c <= 0xDF) { l = 2; v = c & 0x1F; min = 0x80; }
        else if (c >= 0xE0 && c <= 0xEF) { l = 3; v = c & 0x0F; min = 0x800; }
        else if (c >= 0xF0 && c <= 0xF4) { l = 4; v = c & 0x07; min = 0x10000; }
        else return 0;
        for (unsigned i = 1; i < l; ++i) {
            if ((p[i] & 0xC0) != 0x80) return 0;
            v = v << 6 | (p[i] & 0x3F);
        }
        if (v < min || v > 0x10FFFF || (v >= 0xD800 && v < 0xE000)) return 0;
        p += l;
    }
    return 1;
}

/* the rules vgplugin.h gives a member's path */
static int path_ok(const char *p)
{
    size_t n = strlen(p);
    if (n == 0 || n > VG_MAX_PATH || !utf8_ok((const unsigned char *)p)) return 0;
    for (const char *q = p;;) {
        const char *e = strchr(q, '/');
        size_t l = e ? (size_t)(e - q) : strlen(q);
        if (l == 0 || (l == 1 && q[0] == '.') || (l == 2 && q[0] == '.' && q[1] == '.')) return 0;
        for (size_t i = 0; i < l; ++i)
            if (q[i] == '\\' || q[i] == '\t' || q[i] == '\r' || q[i] == '\n') return 0;
        if (!e) break;
        q = e + 1;
    }
    return 1;
}

static int collect(void *u, const vg_member *m)
{
    listing *L = u;
    ++L->calls;
    if (!m->path || !path_ok(m->path)) bad(L, "bad path \"%s\"", m->path ? m->path : "(null)");
    if (L->n && strcmp(L->m[L->n - 1].path, m->path) >= 0) bad(L, "order: \"%s\" then \"%s\"", L->m[L->n - 1].path, m->path);
    if (m->kind != VG_FILE && m->kind != VG_DIR) bad(L, "kind %u", m->kind);
    if (m->where != VG_IN_CONTAINER) bad(L, "where %u", m->where);
    if (m->link) bad(L, "a link target on \"%s\"", m->path);
    if (m->kind != VG_FILE && (m->size || m->nextents)) bad(L, "a folder with bytes: \"%s\"", m->path);
    if (m->kind == VG_FILE && m->nextents != (m->size ? 1u : 0u)) bad(L, "%zu extents for \"%s\"", m->nextents, m->path);
    uint64_t sum = 0;
    for (size_t i = 0; i < m->nextents; ++i) {
        const vg_extent *x = &m->extents[i];
        if (x->n == 0 || x->at > L->imgsize || x->n > L->imgsize - x->at) bad(L, "extent outside the image in \"%s\"", m->path);
        sum += x->n;
    }
    if (sum != m->size) bad(L, "size %llu, extents %llu: \"%s\"", (unsigned long long)m->size, (unsigned long long)sum, m->path);
    if (L->n == L->cap) { L->cap = L->cap ? L->cap * 2 : 64; L->m = realloc(L->m, L->cap * sizeof *L->m); }
    ment *e = &L->m[L->n++];
    e->path = strdup(m->path);
    e->size = m->size;
    e->kind = m->kind;
    e->nx = m->nextents;
    e->x = m->nextents ? malloc(m->nextents * sizeof *e->x) : NULL;
    if (m->nextents) memcpy(e->x, m->extents, m->nextents * sizeof *e->x);
    return L->stop_after && L->calls >= L->stop_after ? VG_STOP : VG_OK;
}

/* a member by path (the listing is in bytewise order, so a binary search) */
static ment *find(listing *L, const char *path)
{
    size_t lo = 0, hi = L->n;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = strcmp(L->m[mid].path, path);
        if (c == 0) return &L->m[mid];
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    for (size_t i = 0; i < L->n; ++i)   /* a listing out of order (which the checks report): look through it all */
        if (strcmp(L->m[i].path, path) == 0) return &L->m[i];
    return NULL;
}

/* every member's folders are listed before it */
static void parents_check(listing *L)
{
    for (size_t i = 0; i < L->n; ++i) {
        char *p = strdup(L->m[i].path), *s = strrchr(p, '/');
        if (s) {
            *s = 0;
            ment *d = NULL;
            for (size_t j = i; j-- > 0;)
                if (strcmp(L->m[j].path, p) == 0) { d = &L->m[j]; break; }
            if (!d || d->kind != VG_DIR) bad(L, "\"%s\" before its folder", L->m[i].path);
        }
        free(p);
    }
}

static void listing_free(listing *L)
{
    for (size_t i = 0; i < L->n; ++i) { free(L->m[i].path); free(L->m[i].x); }
    free(L->m);
    memset(L, 0, sizeof *L);
}

static int run_list(const vg_reader *r, listing *L, char *err, int parents)
{
    memset(L, 0, sizeof *L);
    L->imgsize = r->size;
    err[0] = 0;
    int rc = P->list(r, collect, L, err, 256);
    if (rc == VG_OK && parents) parents_check(L);
    return rc;
}

/* a member's bytes, read through its extents */
static unsigned char *member_bytes(const vg_reader *r, const ment *e)
{
    unsigned char *b = malloc(e->size ? e->size : 1);
    uint64_t o = 0;
    for (size_t i = 0; i < e->nx; ++i) {
        if (r->read(r->ctx, e->x[i].at, b + o, e->x[i].n) != VG_OK) { free(b); return NULL; }
        o += e->x[i].n;
    }
    return b;
}

static void print_listing(const listing *L)
{
    for (size_t i = 0; i < L->n; ++i)
        fprintf(stderr, "    %s %-40s %llu\n", L->m[i].kind == VG_DIR ? "d" : "f", L->m[i].path, (unsigned long long)L->m[i].size);
}

/* ---- an image whose game partition begins at `base` ----------------------------------------------------------- */

/* The partition's bytes, after `base` bytes that are not stored: they read as a pattern (a video partition stand-in
 * that holds no signature), so that a full XGD1 image's 400 MB before its game partition cost nothing. */
typedef struct { const unsigned char *p; size_t n; uint64_t base; } vimg;

static int vimg_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const vimg *v = ctx;
    unsigned char *o = buf;
    if (at > v->base + v->n || n > v->base + v->n - at) return VG_ERR;
    for (; n && at < v->base; --n, ++at) *o++ = (unsigned char)((at * 31) >> 3);
    if (n) memcpy(o, v->p + (at - v->base), n);
    return VG_OK;
}
static vg_reader vreader(vimg *v, const unsigned char *p, size_t n, uint64_t base)
{
    v->p = p; v->n = n; v->base = base;
    vg_reader r = { v, base + n, vimg_read };
    return r;
}

/* ---- images built entry by entry ----------------------------------------------------------------------------- */

typedef struct { unsigned char *p; size_t nsec; uint32_t next; } part;

static void put16(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void put32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> 8 * i); }

static part part_new(size_t nsec)
{
    part m = { calloc(nsec, SEC), nsec, 33 };
    /* every sector a pattern of its own, so a wrong extent reads wrong bytes */
    for (size_t s = 0; s < nsec; ++s)
        for (unsigned i = 0; i < SEC; ++i) m.p[s * SEC + i] = (unsigned char)(s * 7 + i * 13 + (i >> 8) + 0x55);
    return m;
}

static void vdesc(part *m, uint32_t root, uint32_t root_size)
{
    unsigned char *v = m->p + 32 * SEC;
    memset(v, 0, SEC);
    memcpy(v, "MICROSOFT*XBOX*MEDIA", 20);
    put32(v + 20, root);
    put32(v + 24, root_size);
    memcpy(v + 0x7EC, "MICROSOFT*XBOX*MEDIA", 20);
}

static unsigned char *content(size_t i, size_t n)
{
    unsigned char *b = malloc(n ? n : 1);
    uint64_t x = 0x1234567 + i * 0x9E3779B9ull;
    for (size_t k = 0; k < n; ++k) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; b[k] = (unsigned char)x; }
    return b;
}

/* the files the built image should list: path, content, size */
typedef struct { char path[600]; int kind; size_t ci, size; } want;
static want wants[1024];
static size_t nwants;

static void want_add(const char *path, int kind, size_t ci, size_t size)
{
    want *w = &wants[nwants++];
    snprintf(w->path, sizeof w->path, "%s", path);
    w->kind = kind; w->ci = ci; w->size = size;
}

typedef struct { unsigned char name[256]; unsigned nl; uint8_t attr; uint32_t sector, size; uint16_t off; } xent;
typedef struct { xent e[256]; int n; } xdir;
enum { BALANCED, RIGHT_CHAIN, LEFT_CHAIN };

static xent *ent(xdir *d, const void *name, unsigned nl, uint8_t attr, uint32_t sector, uint32_t size)
{
    xent *e = &d->e[d->n++];
    memcpy(e->name, name, nl);
    e->nl = nl; e->attr = attr; e->sector = sector; e->size = size;
    return e;
}

/* a file of `size` bytes of content ci, in sectors of its own */
static size_t next_ci = 1;
static xent *file(part *m, xdir *d, const char *name, size_t size)
{
    size_t ci = next_ci++;
    uint32_t at = size ? m->next : 0;
    if (size) {
        unsigned char *b = content(ci, size);
        memcpy(m->p + (size_t)at * SEC, b, size);
        free(b);
        m->next += (uint32_t)((size + SEC - 1) / SEC);
    }
    xent *e = ent(d, name, (unsigned)strlen(name), 0x20, at, (uint32_t)size);
    e->off = (uint16_t)ci;   /* until the table is written: which content it holds */
    return e;
}

static int ci_cmp(const xent *a, const xent *b)
{
    for (unsigned i = 0; i < a->nl && i < b->nl; ++i) {
        int x = a->name[i] >= 'a' && a->name[i] <= 'z' ? a->name[i] - 32 : a->name[i];
        int y = b->name[i] >= 'a' && b->name[i] <= 'z' ? b->name[i] - 32 : b->name[i];
        if (x != y) return x - y;
    }
    return (int)a->nl - (int)b->nl;
}

/* the sectors of the descriptor and of every table written (where the fuzz flips bytes) */
static uint32_t metasec[4096];
static size_t nmeta;

/* the tree's shape: for each entry (by its place in sorted order) its left and right child, -1 for none */
static int lt[256], rt[256], pre[256], npre;
static int balanced(int lo, int hi)
{
    if (lo >= hi) return -1;
    int mid = (lo + hi) / 2;
    lt[mid] = balanced(lo, mid);
    rt[mid] = balanced(mid + 1, hi);
    return mid;
}
static void preorder(int i)
{
    if (i < 0) return;
    pre[npre++] = i;
    preorder(lt[i]);
    preorder(rt[i]);
}

/* A folder's table at the next free sectors, the tree of the given shape over its entries sorted by name without regard
 * to case (as the Xbox's writers sort them), laid out in preorder from offset 0, 4-byte aligned, no entry crossing a
 * sector (the rest of a sector, and of the table, 0xFF). Returns the table's sector; *size its bytes. Each entry's
 * `off` becomes its offset in 4-byte units. */
static uint32_t table(part *m, xdir *d, int shape, uint32_t *size)
{
    int n = d->n;
    /* sorted (a stable insertion sort, so entries that compare equal stay in the order they were added) */
    for (int i = 1; i < n; ++i)
        for (int j = i; j > 0 && ci_cmp(&d->e[j - 1], &d->e[j]) > 0; --j) { xent t = d->e[j]; d->e[j] = d->e[j - 1]; d->e[j - 1] = t; }
    for (int i = 0; i < n; ++i) lt[i] = rt[i] = -1;
    int root;
    if (shape == BALANCED) root = balanced(0, n);
    else if (shape == RIGHT_CHAIN) { root = 0; for (int i = 0; i + 1 < n; ++i) rt[i] = i + 1; }
    else { root = n - 1; for (int i = n - 1; i > 0; --i) lt[i] = i - 1; }
    npre = 0;
    preorder(root);
    uint32_t off[256], pos = 0;
    for (int k = 0; k < npre; ++k) {
        xent *e = &d->e[pre[k]];
        uint32_t L = (14 + e->nl + 3) & ~3u;
        if (pos / SEC != (pos + L - 1) / SEC) pos = (pos / SEC + 1) * SEC;
        off[pre[k]] = pos;
        pos += L;
    }
    uint32_t nsec = pos ? (pos + SEC - 1) / SEC : 1;
    uint32_t at = m->next;
    m->next += nsec;
    for (uint32_t i = 0; i < nsec && nmeta < sizeof metasec / sizeof *metasec; ++i) metasec[nmeta++] = at + i;
    unsigned char *t = m->p + (size_t)at * SEC;
    memset(t, 0xFF, (size_t)nsec * SEC);
    for (int i = 0; i < n; ++i) {
        xent *e = &d->e[i];
        unsigned char *p = t + off[i];
        put16(p, lt[i] < 0 ? 0 : off[lt[i]] / 4);
        put16(p + 2, rt[i] < 0 ? 0 : off[rt[i]] / 4);
        put32(p + 4, e->sector);
        put32(p + 8, e->size);
        p[12] = e->attr;
        p[13] = (unsigned char)e->nl;
        memcpy(p + 14, e->name, e->nl);
        e->off = (uint16_t)(off[i] / 4);
    }
    *size = nsec * SEC;
    return at;
}

/* a folder entry for a table written */
static xent *folder(xdir *d, const char *name, uint32_t sector, uint32_t size)
{
    return ent(d, name, (unsigned)strlen(name), 0x10, sector, size);
}

/* the wants of a folder's files, named as given (call before the table is written: `off` still holds the content) */
static void want_files(const char *prefix, xdir *d, int from)
{
    for (int i = from; i < d->n; ++i) {
        if (d->e[i].attr & 0x10) continue;
        char p[600];
        snprintf(p, sizeof p, "%s%s%.*s", prefix, prefix[0] ? "/" : "", (int)d->e[i].nl, (const char *)d->e[i].name);
        want_add(p, VG_FILE, d->e[i].off, d->e[i].size);
    }
}

/* the image every offset is tested with */
static part build_basic(void)
{
    nwants = 0;
    next_ci = 1;
    nmeta = 0;
    metasec[nmeta++] = 32;
    part m = part_new(600);
    static xdir root, media, sub, a, chain, lchain;

    /* Media: a balanced tree of files of many sizes, a folder, an empty folder of size 0 and one of a sector of 0xFF */
    media.n = sub.n = 0;
    static const size_t sizes[] = { 1, 2, 3, 4, 100, 2047, 2048, 2049, 4096, 5000, 10000, 0, 13, 6144, 777, 2, 1, 3000, 4095, 9 };
    for (int i = 0; i < 20; ++i) {
        char nm[32];
        snprintf(nm, sizeof nm, "%s%02d.%s", i & 1 ? "Track" : "movie", i, i % 3 ? "xmv" : "wma");
        file(&m, &media, nm, sizes[i]);
    }
    want_files("Media", &media, 0);
    file(&m, &sub, "inner.bin", 321);
    want_files("Media/Sub", &sub, 0);
    uint32_t sz, at = table(&m, &sub, BALANCED, &sz);
    folder(&media, "Sub", at, sz);
    want_add("Media/Sub", VG_DIR, 0, 0);
    folder(&media, "Empty", 0, 0);
    want_add("Media/Empty", VG_DIR, 0, 0);
    at = m.next++;
    memset(m.p + (size_t)at * SEC, 0xFF, SEC);
    folder(&media, "Empty2", at, SEC);
    want_add("Media/Empty2", VG_DIR, 0, 0);
    at = table(&m, &media, BALANCED, &sz);

    root.n = 0;
    folder(&root, "Media", at, sz);
    want_add("Media", VG_DIR, 0, 0);

    /* "a", "a-b", "a.txt", "a0": the folder's contents ("a/", whose '/' sorts after '-' and '.') between them */
    a.n = 0;
    file(&m, &a, "x", 50);
    want_files("a", &a, 0);
    at = table(&m, &a, BALANCED, &sz);
    folder(&root, "a", at, sz);
    want_add("a", VG_DIR, 0, 0);
    int from = root.n;
    file(&m, &root, "default.xbe", 8192);
    file(&m, &root, "a-b", 7);
    file(&m, &root, "a.txt", 8);
    file(&m, &root, "a0", 9);
    file(&m, &root, "zero", 0);
    file(&m, &root, "Case", 11);
    file(&m, &root, "CASE", 12);   /* differs only in case: both stay */
    want_files("", &root, from);

    /* chains of forty entries to the right and to the left */
    chain.n = lchain.n = 0;
    for (int i = 0; i < 40; ++i) {
        char nm[16];
        snprintf(nm, sizeof nm, "c%02d", i);
        file(&m, &chain, nm, 10 + (size_t)i);
        snprintf(nm, sizeof nm, "L%02d", i);
        file(&m, &lchain, nm, 20 + (size_t)i);
    }
    want_files("Chain", &chain, 0);
    want_files("LChain", &lchain, 0);
    at = table(&m, &chain, RIGHT_CHAIN, &sz);
    folder(&root, "Chain", at, sz);
    want_add("Chain", VG_DIR, 0, 0);
    at = table(&m, &lchain, LEFT_CHAIN, &sz);
    folder(&root, "LChain", at, sz);
    want_add("LChain", VG_DIR, 0, 0);

    at = table(&m, &root, BALANCED, &sz);
    vdesc(&m, at, sz);
    m.nsec = m.next + 3;   /* a little past the last table, as a trimmed xiso ends */
    return m;
}

/* every want listed, with its bytes, and nothing else */
static void check_wants(listing *L, const vg_reader *r, uint64_t base)
{
    CHECK(L->n == nwants);
    if (L->n != nwants) { fprintf(stderr, "  %zu members, want %zu\n", L->n, nwants); print_listing(L); }
    size_t same = 0;
    for (size_t i = 0; i < nwants; ++i) {
        const want *w = &wants[i];
        ment *e = find(L, w->path);
        CHECK(e && (int)e->kind == w->kind);
        if (!e) { fprintf(stderr, "  missing \"%s\"\n", w->path); continue; }
        if (w->kind != VG_FILE) continue;
        CHECK(e->size == w->size);
        CHECK(e->nx == 0 || e->x[0].at >= base + 33 * SEC);
        unsigned char *got = member_bytes(r, e), *exp = content(w->ci, w->size);
        int ok = got && e->size == w->size && memcmp(got, exp, w->size) == 0;
        CHECK(ok);
        same += ok;
        free(got);
        free(exp);
    }
    (void)same;
}

static void test_basic(void)
{
    part m = build_basic();
    for (size_t b = 0; b < sizeof bases / sizeof *bases; ++b) {
        fprintf(stderr, "basic image, game partition at 0x%llX\n", (unsigned long long)bases[b]);
        vimg v;
        vg_reader r = vreader(&v, m.p, m.nsec * SEC, bases[b]);
        CHECK(P->recognise(&r) == 1);
        listing L;
        char err[256];
        CHECK(run_list(&r, &L, err, 1) == VG_OK);
        CHECK(!L.bad);
        if (L.bad || err[0]) fprintf(stderr, "  %s %s\n", err, L.why);
        check_wants(&L, &r, bases[b]);
        /* the root's order, written out: folders' contents where "name/" sorts, upper case before lower */
        static const char *const top[] = { "CASE", "Case", "Chain", "LChain", "Media", "a", "a-b", "a.txt", "a/x", "a0", "default.xbe", "zero" };
        size_t k = 0;
        for (size_t i = 0; i < L.n && k < sizeof top / sizeof *top; ++i)
            if (strchr(L.m[i].path, '/') == NULL || strcmp(L.m[i].path, "a/x") == 0) {
                CHECK(strcmp(L.m[i].path, top[k]) == 0);
                if (strcmp(L.m[i].path, top[k])) fprintf(stderr, "  [%zu] \"%s\", want \"%s\"\n", k, L.m[i].path, top[k]);
                ++k;
            }
        CHECK(k == sizeof top / sizeof *top);
        ment *e = find(&L, "zero");
        CHECK(e && e->kind == VG_FILE && e->size == 0 && e->nx == 0);
        e = find(&L, "Media/Empty");
        CHECK(e && e->kind == VG_DIR);
        e = find(&L, "Media/Empty2");
        CHECK(e && e->kind == VG_DIR);
        e = find(&L, "default.xbe");
        CHECK(e && e->nx == 1 && e->x[0].at >= bases[b] && (e->x[0].at - bases[b]) % SEC == 0);
        listing_free(&L);

        /* a host that stops after two members */
        memset(&L, 0, sizeof L);
        L.imgsize = r.size;
        L.stop_after = 2;
        CHECK(P->list(&r, collect, &L, err, sizeof err) == VG_OK && L.calls == 2);
        listing_free(&L);
    }

    /* the partition at a place that is none of the four, and an image too short to reach it */
    vimg v;
    vg_reader r = vreader(&v, m.p, m.nsec * SEC, 0x1000000);
    CHECK(P->recognise(&r) == 0);
    listing L;
    char err[256];
    CHECK(run_list(&r, &L, err, 1) == VG_ERR && L.n == 0 && strstr(err, "not an XDVDFS image"));
    listing_free(&L);
    r = vreader(&v, m.p, 32 * SEC + 100, 0);
    CHECK(P->recognise(&r) == 0);
    /* the descriptor's second signature missing */
    r = vreader(&v, m.p, m.nsec * SEC, 0);
    m.p[32 * SEC + 0x7EC] = 'X';
    CHECK(P->recognise(&r) == 0);
    m.p[32 * SEC + 0x7EC] = 'M';
    m.p[32 * SEC + 3] = 'x';
    CHECK(P->recognise(&r) == 0);
    m.p[32 * SEC + 3] = 'R';
    CHECK(P->recognise(&r) == 1);
    free(m.p);
}

/* Windows-1252 names, and names that clash once made UTF-8 and safe */
static void test_names(void)
{
    fprintf(stderr, "names: Windows-1252, unsafe bytes, duplicates\n");
    nwants = 0;
    part m = part_new(200);
    xdir *root = calloc(1, sizeof *root), *same = calloc(1, sizeof *same);
    file(&m, root, "caf\xE9", 1);
    file(&m, root, "\x80uro", 2);
    file(&m, root, "\x81\x8D\x9F", 3);
    file(&m, root, "\xFF", 4);
    file(&m, root, "tab\there", 5);
    xent *e0 = file(&m, root, "x", 6);
    e0->name[0] = 0;                                    /* a NUL byte */
    file(&m, root, "\\", 7);
    file(&m, root, ".", 8);                             /* clashes with the NUL byte, the empty name and "/" made '_' */
    file(&m, root, "", 9);
    file(&m, root, "/", 10);
    file(&m, root, "..", 11);
    xent *dup1 = file(&m, root, "same", 12), *dup2 = file(&m, root, "same", 13);
    size_t ci1 = dup1->off, ci2 = dup2->off;
    file(&m, same, "in", 14);
    uint32_t sz, at = table(&m, same, BALANCED, &sz);
    folder(root, "same", at, sz);                       /* a folder keeps the name over both files */
    at = table(&m, root, BALANCED, &sz);
    vdesc(&m, at, sz);
    m.nsec = m.next;

    /* the clashing entries' offsets, from the written table, in the order they were added above */
    uint16_t off_nul = 0, off_bs = 0, off_dot = 0, off_empty = 0, off_slash = 0, off_f1 = 0, off_f2 = 0;
    int nf = 0;
    for (int i = 0; i < root->n; ++i) {
        xent *e = &root->e[i];
        if (e->nl == 1 && e->name[0] == 0) off_nul = e->off;
        if (e->nl == 1 && e->name[0] == '\\') off_bs = e->off;
        if (e->nl == 1 && e->name[0] == '.') off_dot = e->off;
        if (e->nl == 0) off_empty = e->off;
        if (e->nl == 1 && e->name[0] == '/') off_slash = e->off;
        if (e->nl == 4 && memcmp(e->name, "same", 4) == 0 && !(e->attr & 0x10)) { if (nf++ == 0) off_f1 = e->off; else off_f2 = e->off; }
    }
    vimg v;
    vg_reader r = vreader(&v, m.p, m.nsec * SEC, 0);
    listing L;
    char err[256];
    CHECK(run_list(&r, &L, err, 1) == VG_OK && !L.bad);
    if (L.bad || err[0]) fprintf(stderr, "  %s %s\n", err, L.why);
    CHECK(find(&L, "caf\xC3\xA9") && find(&L, "caf\xC3\xA9")->size == 1);
    CHECK(find(&L, "\xE2\x82\xAC" "uro") && find(&L, "\xE2\x82\xAC" "uro")->size == 2);
    CHECK(find(&L, "\xC2\x81\xC2\x8D\xC5\xB8") && find(&L, "\xC2\x81\xC2\x8D\xC5\xB8")->size == 3);
    CHECK(find(&L, "\xC3\xBF") && find(&L, "\xC3\xBF")->size == 4);
    CHECK(find(&L, "tab_here") && find(&L, "tab_here")->size == 5);
    CHECK(find(&L, "__") && find(&L, "__")->size == 11);
    /* the five that are "_": the one first in the table keeps the name, each other one is "_~<its offset>" */
    uint16_t offs[5] = { off_nul, off_bs, off_dot, off_empty, off_slash };
    size_t sizes4[5] = { 6, 7, 8, 9, 10 }, keeper = 0;
    for (int i = 1; i < 5; ++i) if (offs[i] < offs[keeper]) keeper = (size_t)i;
    for (int i = 0; i < 5; ++i) {
        char nm[32];
        if ((size_t)i == keeper) snprintf(nm, sizeof nm, "_");
        else snprintf(nm, sizeof nm, "_~%u", (unsigned)offs[i]);
        ment *e = find(&L, nm);
        CHECK(e && e->size == sizes4[i]);
        if (!e || e->size != sizes4[i]) fprintf(stderr, "  want \"%s\" of %zu bytes\n", nm, sizes4[i]);
    }
    ment *e = find(&L, "same");
    CHECK(e && e->kind == VG_DIR && find(&L, "same/in"));
    char n1[32], n2[32];
    snprintf(n1, sizeof n1, "same~%u", (unsigned)off_f1);
    snprintf(n2, sizeof n2, "same~%u", (unsigned)off_f2);
    ment *f1 = find(&L, n1), *f2 = find(&L, n2);
    CHECK(f1 && f2 && f1 != f2);
    /* each renamed file still has its own bytes */
    if (f1 && f2) {
        unsigned char *g1 = member_bytes(&r, f1), *g2 = member_bytes(&r, f2), *x1 = content(ci1, 12), *x2 = content(ci2, 13);
        int a1 = f1->size == 12 && !memcmp(g1, x1, 12), a2 = f2->size == 13 && !memcmp(g2, x2, 13);
        int b1 = f1->size == 13 && !memcmp(g1, x2, 13), b2 = f2->size == 12 && !memcmp(g2, x1, 12);
        CHECK((a1 && a2) || (b1 && b2));
        free(g1); free(g2); free(x1); free(x2);
    }
    CHECK(L.n == 15);
    if (L.n != 15) print_listing(&L);
    listing_free(&L);

    /* a renamed name that clashes again: "k~N" is already an entry's name, so the loser takes "~N" twice */
    part m2 = part_new(100);
    xdir *d2 = calloc(1, sizeof *d2);
    file(&m2, d2, "k", 1);
    file(&m2, d2, "k", 2);
    file(&m2, d2, "k~0", 3);
    at = table(&m2, d2, RIGHT_CHAIN, &sz);   /* sorted "k", "k", "k~0": offsets 0, 4, 8 (in 4-byte units: 0, 4, 8) */
    vdesc(&m2, at, sz);
    m2.nsec = m2.next;
    r = vreader(&v, m2.p, m2.nsec * SEC, 0);
    CHECK(run_list(&r, &L, err, 1) == VG_OK && !L.bad);
    /* the first "k" (offset 0) keeps "k"; the second (offset 4) is "k~4"; nothing clashes then */
    CHECK(L.n == 3 && find(&L, "k") && find(&L, "k")->size == 1 && find(&L, "k~4") && find(&L, "k~4")->size == 2 && find(&L, "k~0"));
    if (L.n != 3) print_listing(&L);
    listing_free(&L);
    /* with an entry named "k~4" already there, a second round is needed */
    d2->n = 0;
    file(&m2, d2, "k", 1);
    file(&m2, d2, "k", 2);
    file(&m2, d2, "k~4", 3);
    at = table(&m2, d2, RIGHT_CHAIN, &sz);
    vdesc(&m2, at, sz);
    m2.nsec = m2.next;
    r = vreader(&v, m2.p, m2.nsec * SEC, 0);
    CHECK(run_list(&r, &L, err, 1) == VG_OK && !L.bad);
    /* "k" at 0 keeps its name; "k" at 4 becomes "k~4", which clashes with the entry "k~4" at 8; the one at 4 lies
     * first in the table, so it keeps "k~4" and the one at 8 becomes "k~4~8" */
    CHECK(L.n == 3 && find(&L, "k") && find(&L, "k~4") && find(&L, "k~4")->size == 2 && find(&L, "k~4~8") && find(&L, "k~4~8")->size == 3);
    if (L.n != 3) print_listing(&L);
    listing_free(&L);
    free(m2.p);
    free(d2);
    free(root); free(same);
    free(m.p);
}

/* ---- hostile images ------------------------------------------------------------------------------------------ */

static int refused(const part *m, size_t size, const char *why)
{
    vimg v;
    vg_reader r = vreader(&v, m->p, size, 0);
    listing L;
    char err[256];
    int rc = run_list(&r, &L, err, 0);
    int ok = rc == VG_ERR && L.n == 0 && err[0] && (!why || strstr(err, why));
    if (!ok) fprintf(stderr, "  want refused (\"%s\"): rc %d, %zu members, \"%s\"\n", why ? why : "", rc, L.n, err);
    listing_free(&L);
    return ok;
}

/* one raw entry at byte `o` of a table */
static void raw(unsigned char *t, uint32_t o, uint32_t l, uint32_t r, uint32_t sector, uint32_t size, uint8_t attr, const char *name)
{
    unsigned char *p = t + o;
    put16(p, l); put16(p + 2, r); put32(p + 4, sector); put32(p + 8, size);
    p[12] = attr; p[13] = (unsigned char)strlen(name);
    memcpy(p + 14, name, strlen(name));
}

static void test_hostile(void)
{
    fprintf(stderr, "hostile images\n");
    part m = part_new(100);
    unsigned char *t = m.p + 40 * SEC, *t2 = m.p + 41 * SEC;
    vdesc(&m, 40, SEC);

    /* loops within a table: an entry that is its own subtree, a cycle of three, two entries sharing one subtree */
    memset(t, 0xFF, SEC);
    raw(t, 0, 0, 4, 50, 1, 0, "a");
    raw(t, 16, 0, 4, 50, 1, 0, "b");
    CHECK(refused(&m, m.nsec * SEC, "reached twice"));
    raw(t, 16, 0, 8, 50, 1, 0, "b");
    raw(t, 32, 4, 0, 50, 1, 0, "c");
    CHECK(refused(&m, m.nsec * SEC, "reached twice"));
    raw(t, 0, 8, 4, 50, 1, 0, "a");
    raw(t, 16, 8, 0, 50, 1, 0, "b");
    raw(t, 32, 0, 0, 50, 1, 0, "c");
    CHECK(refused(&m, m.nsec * SEC, "reached twice"));
    /* the same, well formed, lists: the guard is not what refuses a good table; 0xFFFF names no subtree, as 0 does */
    raw(t, 16, 0xFFFF, 0xFFFF, 50, 1, 0, "b");
    {
        vimg v;
        vg_reader r = vreader(&v, m.p, m.nsec * SEC, 0);
        listing L;
        char err[256];
        CHECK(run_list(&r, &L, err, 1) == VG_OK && !L.bad && L.n == 3);
        listing_free(&L);
    }

    /* a subtree past the table's end, a name past it, an entry whose fixed part does not fit */
    memset(t, 0xFF, SEC);
    raw(t, 0, 0, 0x8000, 50, 1, 0, "a");
    CHECK(refused(&m, m.nsec * SEC, "past its table's end"));
    raw(t, 0, 0, (SEC - 20) / 4, 50, 1, 0, "a");
    raw(t, SEC - 20, 0, 0, 50, 1, 0, "b");
    t[SEC - 20 + 13] = 200;
    CHECK(refused(&m, m.nsec * SEC, "name in the folder"));
    raw(t, 0, 0, (SEC - 8) / 4, 50, 1, 0, "a");
    CHECK(refused(&m, m.nsec * SEC, "past its table's end"));
    /* a table that is the image's last bytes and has no room for its first entry */
    vdesc(&m, (uint32_t)m.nsec - 1, 10);
    memset(m.p + (m.nsec - 1) * SEC, 0, SEC);
    CHECK(refused(&m, m.nsec * SEC, "past its table's end"));
    vdesc(&m, 40, SEC);

    /* absurd sizes: a file, a folder's table and the root's table past the image's end; a file's sector past it */
    memset(t, 0xFF, SEC);
    raw(t, 0, 0, 0, 50, 0xFFFFFFFFu, 0, "huge");
    CHECK(refused(&m, m.nsec * SEC, "file in the folder \"/\" runs past"));
    raw(t, 0, 0, 0, 0xFFFFFFF0u, 1, 0, "far");
    CHECK(refused(&m, m.nsec * SEC, "runs past the image's end"));
    raw(t, 0, 0, 0, 41, 0xFFFFF800u, 0x10, "D");
    CHECK(refused(&m, m.nsec * SEC, "table of the folder \"D\" runs past"));
    vdesc(&m, 40, 0x10000000u);
    CHECK(refused(&m, m.nsec * SEC, "table of the folder \"/\" runs past"));
    vdesc(&m, 40, SEC);
    /* a file whose last byte is the image's last: listed; one byte more: refused */
    raw(t, 0, 0, 0, 99, SEC, 0, "last");
    {
        vimg v;
        vg_reader r = vreader(&v, m.p, m.nsec * SEC, 0);
        listing L;
        char err[256];
        CHECK(run_list(&r, &L, err, 1) == VG_OK && L.n == 1 && L.m[0].x[0].at == 99 * SEC && L.m[0].size == SEC);
        listing_free(&L);
    }
    raw(t, 0, 0, 0, 99, SEC + 1, 0, "last");
    CHECK(refused(&m, m.nsec * SEC, "runs past"));

    /* loops between tables: a folder at the root's table, one at its parent's, two folders sharing one table */
    memset(t, 0xFF, SEC);
    raw(t, 0, 0, 0, 40, SEC, 0x10, "LOOP");
    CHECK(refused(&m, m.nsec * SEC, "directory loop"));
    raw(t, 0, 0, 0, 41, SEC, 0x10, "A");
    memset(t2, 0xFF, SEC);
    raw(t2, 0, 0, 0, 40, SEC, 0x10, "UP");
    CHECK(refused(&m, m.nsec * SEC, "directory loop"));
    raw(t, 0, 0, 4, 41, SEC, 0x10, "A");
    raw(t, 16, 0, 0, 41, SEC, 0x10, "B");
    raw(t2, 0, 0, 0, 50, 3, 0, "f");
    CHECK(refused(&m, m.nsec * SEC, "directory loop"));
    /* two empty folders sharing one sector of padding are no loop: neither has an entry to repeat */
    memset(t2, 0xFF, SEC);
    {
        vimg v;
        vg_reader r = vreader(&v, m.p, m.nsec * SEC, 0);
        listing L;
        char err[256];
        CHECK(run_list(&r, &L, err, 1) == VG_OK && !L.bad && L.n == 2);
        listing_free(&L);
    }
    free(m.p);

    /* overlapping tables, together more than the image: refused rather than read again and again */
    m = part_new(100);
    vdesc(&m, 40, SEC);
    t = m.p + 40 * SEC;
    memset(t, 0xFF, SEC);
    for (uint32_t i = 0; i < 40; ++i) {
        char nm[8];
        snprintf(nm, sizeof nm, "D%02u", i);
        raw(t, i * 20, 0, i + 1 < 40 ? (i + 1) * 5 : 0, 41 + i, (uint32_t)(100 - 41 - i) * SEC, 0x10, nm);
        raw(m.p + (41 + i) * SEC, 0, 0, 0, 0, 0, 0, "f");
    }
    CHECK(refused(&m, m.nsec * SEC, "more than the image holds"));
    free(m.p);

    /* a chain of folders: 300 deep lists, 2100 deep is a path past VG_MAX_PATH */
    for (int depth = 300; depth <= 2100; depth += 1800) {
        m = part_new(64 + (size_t)depth);
        vdesc(&m, 40, SEC);
        for (int i = 0; i < depth; ++i) {
            unsigned char *d = m.p + (size_t)(40 + i) * SEC;
            memset(d, 0xFF, SEC);
            if (i + 1 < depth) raw(d, 0, 0, 0, 41 + (uint32_t)i, SEC, 0x10, "D");
            else raw(d, 0, 0, 0, 30, 5, 0, "END");
        }
        if (depth == 300) {
            vimg v;
            vg_reader r = vreader(&v, m.p, m.nsec * SEC, 0);
            listing L;
            char err[256];
            CHECK(run_list(&r, &L, err, 1) == VG_OK && !L.bad && L.n == 300);
            CHECK(L.n == 300 && strlen(L.m[L.n - 1].path) == 299 * 2 + 3);
            listing_free(&L);
        } else {
            CHECK(refused(&m, m.nsec * SEC, "longer than"));
        }
        free(m.p);
    }

    /* a table as long as its 16-bit offsets reach, 13107 entries of 20 bytes each pointing at the next */
    {
        size_t tsec = 129;
        m = part_new(64 + tsec);
        vdesc(&m, 40, (uint32_t)(tsec * SEC));
        t = m.p + 40 * SEC;
        memset(t, 0xFF, tsec * SEC);
        uint32_t cnt = 0;
        for (uint32_t o = 0; o / 4 < 0xFFFFu; o += 20, ++cnt) {
            char nm[4] = { (char)('a' + cnt % 26), (char)('a' + cnt / 26 % 26), (char)('a' + cnt / 676 % 26), 0 };
            raw(t, o, 0, (o + 20) / 4 < 0xFFFFu ? (o + 20) / 4 : 0, 0, 0, 0, nm);
        }
        vimg v;
        vg_reader r = vreader(&v, m.p, m.nsec * SEC, 0);
        listing L;
        char err[256] = "";
        CHECK(cnt == 13107);
        CHECK(run_list(&r, &L, err, 0) == VG_OK && !L.bad && L.n == cnt);
        if (L.n != cnt) fprintf(stderr, "  %zu members, want %u: %s\n", L.n, cnt, err);
        listing_free(&L);
        free(m.p);
    }
}

/* ---- more members than VG_MAX_MEMBERS, from a reader that makes the image as it is read --------------------------- */

#define BIG_ENTRIES 13000u        /* entries per folder table, 20 bytes each */
#define BIG_TABLE (128u * SEC)    /* each folder's table: 256 KiB */
#define BIG_FOLDERS (VG_MAX_MEMBERS / BIG_ENTRIES + 2)
#define BIG_FIRST 64u             /* the sector of the first folder's table */

typedef struct { unsigned char head[BIG_FIRST * SEC]; unsigned char tab[BIG_TABLE]; } bigimg;

static int big_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const bigimg *b = ctx;
    unsigned char *o = buf;
    for (; n; --n, ++at) {
        if (at < sizeof b->head) *o++ = b->head[at];
        else *o++ = b->tab[(at - sizeof b->head) % BIG_TABLE];
    }
    return VG_OK;
}

static void test_too_many(void)
{
    fprintf(stderr, "more than %u members\n", VG_MAX_MEMBERS);
    bigimg *b = calloc(1, sizeof *b);
    part m = { b->head, BIG_FIRST, 33 };
    /* the root: BIG_FOLDERS folders, a chain to the right in a table of its own at sector 33 */
    uint32_t root_sec = 33, rootlen = BIG_FOLDERS * 20;
    vdesc(&m, root_sec, rootlen);
    unsigned char *rt_ = b->head + root_sec * SEC;
    memset(rt_, 0xFF, BIG_FIRST * SEC - root_sec * SEC);
    for (uint32_t i = 0; i < BIG_FOLDERS; ++i) {
        char nm[8];
        snprintf(nm, sizeof nm, "D%03u", i);
        raw(rt_, i * 20, 0, i + 1 < BIG_FOLDERS ? (i + 1) * 5 : 0, BIG_FIRST + i * (BIG_TABLE / SEC), BIG_TABLE, 0x10, nm);
    }
    memset(b->tab, 0xFF, BIG_TABLE);
    for (uint32_t k = 0; k < BIG_ENTRIES; ++k) {
        char nm[4] = { (char)('a' + k % 26), (char)('a' + k / 26 % 26), (char)('a' + k / 676 % 26), 0 };
        raw(b->tab, k * 20, 0, k + 1 < BIG_ENTRIES ? (k + 1) * 5 : 0, 0, 0, 0, nm);
    }
    vg_reader r = { b, (uint64_t)BIG_FIRST * SEC + (uint64_t)BIG_FOLDERS * BIG_TABLE, big_read };
    CHECK(P->recognise(&r) == 1);
    listing L;
    char err[256];
    memset(&L, 0, sizeof L);
    int rc = P->list(&r, collect, &L, err, sizeof err);
    CHECK(rc == VG_ERR && L.n == 0 && strstr(err, "more than"));
    if (rc != VG_ERR) fprintf(stderr, "  listed %zu members\n", L.n);
    listing_free(&L);
    free(b);
}

/* ---- fuzz ---------------------------------------------------------------------------------------------------- */

static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

/* byte flips over an image, seven in eight of them in the given sectors (its descriptor and tables) */
static void fuzz(const char *name, const unsigned char *img0, size_t n, const uint32_t *secs, size_t nsecs, uint64_t base, long iters)
{
    unsigned char *b = malloc(n);
    long ok = 0, refusedn = 0, broken = 0;
    char why[512] = "";
    for (long it = 0; it < iters; ++it) {
        memcpy(b, img0, n);
        int flips = 1 + (int)(rnd() % (it & 1 ? 4 : 24));
        for (int f = 0; f < flips; ++f) {
            size_t at = rnd() % 8 ? (size_t)secs[rnd() % nsecs] * SEC + rnd() % SEC : rnd() % n;
            if (at >= n) at = rnd() % n;
            uint64_t v = rnd();
            switch (v & 3) {
            case 0: b[at] ^= (unsigned char)(1u << (v >> 2 & 7)); break;
            case 1: b[at] = (unsigned char)(v >> 16); break;
            case 2: b[at] = 0; break;
            default: b[at] = 0xFF; break;
            }
        }
        vimg v;
        vg_reader r = vreader(&v, b, n, base);
        (void)P->recognise(&r);
        listing L;
        char err[256];
        int rc = run_list(&r, &L, err, 1);
        if (rc == VG_OK) ++ok; else ++refusedn;
        if (rc == VG_OK && L.bad) { if (!broken) snprintf(why, sizeof why, "%s", L.why); ++broken; }
        if (rc == VG_ERR && (L.n || !err[0])) { if (!broken) snprintf(why, sizeof why, "refused with members or no message"); ++broken; }
        listing_free(&L);
    }
    fprintf(stderr, "  fuzz %-14s %ld flips: %ld listed, %ld refused, %ld broke the ABI%s%s\n", name, iters, ok, refusedn, broken,
            broken ? ": " : "", why);
    CHECK(broken == 0);
    free(b);
}

/* ---- images extract-xiso makes ------------------------------------------------------------------------------- */

static char tmpdir[512];
static int have_extract_xiso;

static int sh(const char *fmt, ...)
{
    char cmd[8192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    return system(cmd);
}

/* a path in single quotes for the shell, its own single quotes written '\'' */
static const char *shq(char *o, size_t cap, const char *p)
{
    size_t k = 0;
    o[k++] = '\'';
    for (; *p && k + 6 < cap; ++p) {
        if (*p == '\'') { memcpy(o + k, "'\\''", 4); k += 4; }
        else o[k++] = *p;
    }
    o[k++] = '\'';
    o[k] = 0;
    return o;
}

typedef struct { const char *path, *listed; int kind; size_t size; } srcent;

static const srcent tree[] = {
    { "default.xbe", NULL, VG_FILE, 70000 },
    { "readme.txt", NULL, VG_FILE, 1000 },
    { "README.TXT2", NULL, VG_FILE, 77 },
    { "empty", NULL, VG_FILE, 0 },
    { "caf\xE9.txt", "caf\xC3\xA9.txt", VG_FILE, 3000 },    /* a Latin-1 byte in the file name, as Windows-1252 */
    { "a.txt", NULL, VG_FILE, 2048 },
    { "Mixed Case.Data", NULL, VG_FILE, 12 },
    { "big.bin", NULL, VG_FILE, 300001 },
    { "a-b", NULL, VG_DIR, 0 },
    { "a-b/x.bin", NULL, VG_FILE, 4097 },
    { "emptydir", NULL, VG_DIR, 0 },
    { "a", NULL, VG_DIR, 0 },
    { "a/b", NULL, VG_DIR, 0 },
    { "a/b/c", NULL, VG_DIR, 0 },
    { "a/b/c/d", NULL, VG_DIR, 0 },
    { "a/b/c/d/deep.txt", NULL, VG_FILE, 300 },
    { "many", NULL, VG_DIR, 0 },
};
#define NTREE (sizeof tree / sizeof *tree)
#define NMANY 300   /* files in "many": a table of several sectors */

static int make_tree(const char *root)
{
    if (mkdir(root, 0755)) return -1;
    char p[1024];
    for (size_t i = 0; i < NTREE; ++i) {
        snprintf(p, sizeof p, "%s/%s", root, tree[i].path);
        if (tree[i].kind == VG_DIR && mkdir(p, 0755)) return -1;
        if (tree[i].kind == VG_FILE) {
            FILE *f = fopen(p, "wb");
            if (!f) return -1;
            unsigned char *b = content(1000 + i, tree[i].size);
            fwrite(b, 1, tree[i].size, f);
            free(b);
            fclose(f);
        }
    }
    for (int i = 0; i < NMANY; ++i) {
        snprintf(p, sizeof p, "%s/many/file_%03d_%s.dat", root, i, i % 2 ? "odd" : "EVEN");
        FILE *f = fopen(p, "wb");
        if (!f) return -1;
        unsigned char *b = content(5000 + (size_t)i, (size_t)i * 37 + 1);
        fwrite(b, 1, (size_t)i * 37 + 1, f);
        free(b);
        fclose(f);
    }
    return 0;
}

/* extract-xiso -l's listing: "/path (N bytes)", a folder's path ending in '/' */
typedef struct { char *path; uint64_t size; int dir; } xlent;

static size_t xl_count;
static xlent *xl_list(const char *image, size_t *n)
{
    char lst[600], q[2400];
    snprintf(lst, sizeof lst, "%s/xl.txt", tmpdir);
    *n = 0;
    if (sh("extract-xiso -l %s > '%s' 2>/dev/null", shq(q, sizeof q, image), lst)) return NULL;
    FILE *f = fopen(lst, "r");
    if (!f) return NULL;
    size_t cap = 1024;
    xlent *v = malloc(cap * sizeof *v);
    char line[8192];
    xl_count = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        if (line[0] != '/') {
            const char *t = strstr(line, " files in ");
            if (t) xl_count = strtoull(line, NULL, 10);
            continue;
        }
        char *op = strrchr(line, '(');
        if (!op || op == line || op[-1] != ' ' || !strstr(op, " bytes)")) continue;
        op[-1] = 0;
        if (*n == cap) { cap *= 2; v = realloc(v, cap * sizeof *v); }
        xlent *e = &v[(*n)++];
        size_t l = strlen(line);
        e->dir = l > 1 && line[l - 1] == '/';
        if (e->dir) line[--l] = 0;
        e->size = strtoull(op + 1, NULL, 10);
        /* its name bytes as the plugin names them: Windows-1252 into UTF-8 (only Latin-1 bytes occur here) */
        char *o = malloc(3 * l + 1);
        size_t k = 0;
        for (size_t i = 1; i < l; ++i) {
            unsigned char c = (unsigned char)line[i];
            if (c < 0x80) o[k++] = (char)c;
            else { o[k++] = (char)(0xC0 | c >> 6); o[k++] = (char)(0x80 | (c & 0x3F)); }
        }
        o[k] = 0;
        e->path = o;
    }
    fclose(f);
    return v;
}

/* the plugin's listing and extract-xiso -l's: the same paths, kinds and sizes */
static void check_against_xl(listing *L, const char *image)
{
    size_t n = 0;
    xlent *v = xl_list(image, &n);
    CHECK(v && n > 0);
    size_t match = 0;
    for (size_t i = 0; i < n; ++i) {
        ment *e = find(L, v[i].path);
        if (e && (e->kind == VG_DIR) == v[i].dir && (v[i].dir || e->size == v[i].size)) ++match;
        else if (i - match < 5) fprintf(stderr, "  extract-xiso has \"%s\" (%llu%s), the plugin %s\n", v[i].path,
                                        (unsigned long long)v[i].size, v[i].dir ? ", a folder" : "", e ? "another" : "not");
        free(v[i].path);
    }
    fprintf(stderr, "  extract-xiso -l: %zu entries (it counts %zu files), %zu the same in the plugin's listing of %zu\n", n, xl_count, match, L->n);
    CHECK(match == n && n == L->n);
    free(v);
}

static unsigned char *keep_xiso;
static size_t keep_xiso_n, keep_xiso_hi;

static void test_extract_xiso(void)
{
    if (!have_extract_xiso) { fprintf(stderr, "extract-xiso: SKIPPED (not installed)\n"); return; }
    fprintf(stderr, "extract-xiso -c\n");
    char src[600], image[600], q1[2400], q2[2400];
    snprintf(src, sizeof src, "%s/src", tmpdir);
    snprintf(image, sizeof image, "%s/made.iso", tmpdir);
    CHECK(make_tree(src) == 0);
    CHECK(sh("cd '%s' && extract-xiso -Q -m -c %s %s", tmpdir, shq(q1, sizeof q1, src), shq(q2, sizeof q2, image)) == 0);
    size_t n = 0;
    unsigned char *b = ptest_slurp(image, &n);
    CHECK(b != NULL);
    if (!b) return;
    vimg v;
    vg_reader r = vreader(&v, b, n, 0);
    CHECK(P->recognise(&r) == 1);
    listing L;
    char err[256];
    CHECK(run_list(&r, &L, err, 1) == VG_OK && !L.bad);
    if (err[0] || L.bad) fprintf(stderr, "  %s %s\n", err, L.why);
    size_t want = 0;
    for (size_t i = 0; i < NTREE; ++i) {
        const srcent *t = &tree[i];
        const char *path = t->listed ? t->listed : t->path;
        ++want;
        ment *e = find(&L, path);
        CHECK(e && (int)e->kind == t->kind && e->size == t->size);
        if (!e) { fprintf(stderr, "  missing \"%s\"\n", path); continue; }
        if (t->kind == VG_FILE && e->size == t->size) {
            unsigned char *got = member_bytes(&r, e), *exp = content(1000 + i, t->size);
            CHECK(got && memcmp(got, exp, t->size) == 0);
            free(got);
            free(exp);
        }
    }
    for (int i = 0; i < NMANY; ++i) {
        char p[128];
        snprintf(p, sizeof p, "many/file_%03d_%s.dat", i, i % 2 ? "odd" : "EVEN");
        ++want;
        ment *e = find(&L, p);
        size_t sz = (size_t)i * 37 + 1;
        CHECK(e && e->size == sz);
        if (e && e->size == sz) {
            unsigned char *got = member_bytes(&r, e), *exp = content(5000 + (size_t)i, sz);
            CHECK(got && memcmp(got, exp, sz) == 0);
            free(got);
            free(exp);
        }
    }
    CHECK(L.n == want);
    if (L.n != want) { fprintf(stderr, "  %zu members, want %zu\n", L.n, want); print_listing(&L); }
    check_against_xl(&L, image);
    /* the fuzz flips its tables: they lie before the first file's data */
    uint64_t lowest = n;
    for (size_t i = 0; i < L.n; ++i) if (L.m[i].nx && L.m[i].x[0].at < lowest) lowest = L.m[i].x[0].at;
    listing_free(&L);
    keep_xiso = b;
    keep_xiso_n = n;
    keep_xiso_hi = (size_t)lowest;
    unlink(image);
}

/* ---- real Xbox images ---------------------------------------------------------------------------------------- */

typedef struct { int fd; uint64_t size; } freader;

static int fr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    freader *f = ctx;
    unsigned char *o = buf;
    while (n) {
        ssize_t k = pread(f->fd, o, n, (off_t)at);
        if (k <= 0) return VG_ERR;
        o += k; at += (uint64_t)k; n -= (size_t)k;
    }
    return VG_OK;
}

static int ext_cmp(const void *a, const void *b)
{
    const vg_extent *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

static void test_real(const char *path)
{
    fprintf(stderr, "real image %s\n", path);
    freader f = { open(path, O_RDONLY), 0 };
    CHECK(f.fd >= 0);
    if (f.fd < 0) return;
    struct stat st;
    fstat(f.fd, &st);
    f.size = (uint64_t)st.st_size;
    vg_reader r = { &f, f.size, fr_read };
    CHECK(P->recognise(&r) == 1);
    listing L;
    char err[256];
    CHECK(run_list(&r, &L, err, 1) == VG_OK && !L.bad);
    if (err[0] || L.bad) fprintf(stderr, "  %s %s\n", err, L.why);
    size_t files = 0, dirs = 0, xbes = 0, xbeok = 0, nx = 0;
    uint64_t bytes = 0;
    vg_extent *all = malloc((L.n + 1) * sizeof *all);
    for (size_t i = 0; i < L.n; ++i) {
        if (L.m[i].kind == VG_DIR) ++dirs; else ++files;
        bytes += L.m[i].size;
        if (L.m[i].nx) all[nx++] = L.m[i].x[0];
        size_t pl = strlen(L.m[i].path);
        /* an Xbox program begins "XBEH", an Xbox 360 one "XEX2" */
        int xbe = pl > 4 && strcasecmp(L.m[i].path + pl - 4, ".xbe") == 0, xex = pl > 4 && strcasecmp(L.m[i].path + pl - 4, ".xex") == 0;
        if ((xbe || xex) && L.m[i].size >= 4) {
            ++xbes;
            unsigned char h[4];
            if (fr_read(&f, L.m[i].x[0].at, h, 4) == VG_OK && memcmp(h, xbe ? "XBEH" : "XEX2", 4) == 0) ++xbeok;
        }
    }
    uint64_t base = 0;
    for (size_t b = 0; b < sizeof bases / sizeof *bases; ++b) {
        unsigned char m[20];
        if (fr_read(&f, bases[b] + 32 * SEC, m, 20) == VG_OK && memcmp(m, "MICROSOFT*XBOX*MEDIA", 20) == 0) { base = bases[b]; break; }
    }
    fprintf(stderr, "  game partition at 0x%llX: %zu files, %zu folders, %llu bytes; %zu of %zu .xbe and .xex files begin with XBEH or XEX2\n",
            (unsigned long long)base, files, dirs, (unsigned long long)bytes, xbeok, xbes);
    CHECK(xbes > 0 && xbeok == xbes);
    /* no two files share a byte */
    qsort(all, nx, sizeof *all, ext_cmp);
    size_t overlaps = 0;
    for (size_t i = 1; i < nx; ++i) if (all[i - 1].at + all[i - 1].n > all[i].at) ++overlaps;
    fprintf(stderr, "  %zu extents, %zu overlapping\n", nx, overlaps);
    CHECK(overlaps == 0);
    free(all);
    if (have_extract_xiso && base == 0) check_against_xl(&L, path);
    listing_free(&L);
    close(f.fd);
}

int main(int argc, char **argv)
{
    (void)ptest_writer;   /* ptest.h's writer is for coded formats; this one has none */
    (void)ptest_reader;
    CHECK(vg_plugin_find("XDVDFS", 1) == P);
    CHECK(P->abi == VG_PLUGIN_ABI && P->decode == NULL && P->encoded_size == NULL && P->encoder_open == NULL && P->encode == NULL &&
          P->encoder_close == NULL && P->nsides == 0 && P->list_sides == NULL);
    /* the registry is in name order, then version order (one encoding may have several versions) */
    for (const vg_plugin *const *p = vg_plugins; p[0] && p[1]; ++p)
        CHECK(strcmp(p[0]->name, p[1]->name) < 0 || (strcmp(p[0]->name, p[1]->name) == 0 && p[0]->version < p[1]->version));
    const char *t = getenv("TMPDIR");
    snprintf(tmpdir, sizeof tmpdir, "%s/vgfs_xdvdfs_XXXXXX", t && t[0] ? t : "/tmp");
    CHECK(mkdtemp(tmpdir) != NULL);
    have_extract_xiso = sh("command -v extract-xiso > /dev/null 2>&1") == 0;

    test_basic();
    test_names();
    test_hostile();
    test_extract_xiso();
    if (!getenv("XDVDFS_BIG") || atoi(getenv("XDVDFS_BIG"))) test_too_many();

    long iters = getenv("XDVDFS_FUZZ") ? atol(getenv("XDVDFS_FUZZ")) : 3000;
    fprintf(stderr, "fuzz\n");
    part a = build_basic();
    fuzz("basic", a.p, a.nsec * SEC, metasec, nmeta, 0, iters);
    fuzz("basic @XGD3", a.p, a.nsec * SEC, metasec, nmeta, 0x2080000ull, iters / 4);
    if (keep_xiso) {
        /* extract-xiso puts every table from the root's on, before the first file's data */
        nmeta = 0;
        metasec[nmeta++] = 32;
        uint32_t rootsec = (uint32_t)keep_xiso[32 * SEC + 20] | (uint32_t)keep_xiso[32 * SEC + 21] << 8 | (uint32_t)keep_xiso[32 * SEC + 22] << 16;
        for (uint32_t sct = rootsec; (size_t)sct * SEC < keep_xiso_hi && nmeta < sizeof metasec / sizeof *metasec; ++sct) metasec[nmeta++] = sct;
        fuzz("extract-xiso", keep_xiso, keep_xiso_n, metasec, nmeta, 0, iters);
    }
    free(a.p);
    free(keep_xiso);

    for (int i = 1; i < argc; ++i) test_real(argv[i]);

    sh("rm -rf '%s'", tmpdir);
    return PTEST_DONE();
}
