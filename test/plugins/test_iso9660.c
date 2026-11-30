/* test_iso9660.c - the ISO9660 plugin's tests.
 *
 * Images built here record by record (multi-extent and interleaved files, versions, associated, hidden and empty
 * files, Rock Ridge beside Joliet, relocated folders, and hostile records: loops, overruns, absurd sizes and depths);
 * images mkisofs makes from a tree of known files (plain, level 3, Joliet, Rock Ridge, both), whose every file must read
 * back through its extents as the file it was made from; a fuzz loop of byte flips over all of them; and any real disc
 * images named on the command line (a cooked .iso, or a raw 2352-byte-sector .bin read as cooked).
 *
 * Run: vgfs_ptest_iso9660 [image ...]. ISO9660_FUZZ sets the fuzz iterations per image (default 3000). TMPDIR is where
 * the mkisofs images are made (and removed again).
 */
#define _GNU_SOURCE
#include "ptest.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_iso9660;
static const vg_plugin *P = &vg_plugin_iso9660;

#define SEC 2048u

/* ---- a listing, with every ABI rule checked as it arrives ---------------------------------------------------- */

typedef struct {
    char *path, *link;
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
    if (m->kind > VG_LINK) bad(L, "kind %u", m->kind);
    if (m->where != VG_IN_CONTAINER) bad(L, "where %u", m->where);
    if ((m->kind == VG_LINK) != (m->link != NULL)) bad(L, "link pointer of \"%s\"", m->path);
    if (m->link && (m->link[0] == '/' || strstr(m->link, "//") || !utf8_ok((const unsigned char *)m->link) || strlen(m->link) > VG_MAX_PATH)) bad(L, "link target \"%s\"", m->link);
    if (m->kind != VG_FILE && (m->size || m->nextents)) bad(L, "a folder or link with bytes: \"%s\"", m->path);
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
    e->link = m->link ? strdup(m->link) : NULL;
    e->size = m->size;
    e->kind = m->kind;
    e->nx = m->nextents;
    e->x = m->nextents ? malloc(m->nextents * sizeof *e->x) : NULL;
    if (m->nextents) memcpy(e->x, m->extents, m->nextents * sizeof *e->x);
    return L->stop_after && L->calls >= L->stop_after ? VG_STOP : VG_OK;
}

static ment *find(listing *L, const char *path)
{
    for (size_t i = 0; i < L->n; ++i)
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
            for (size_t j = 0; j < i; ++j)
                if (strcmp(L->m[j].path, p) == 0) { d = &L->m[j]; break; }
            if (!d || d->kind != VG_DIR) bad(L, "\"%s\" before its folder", L->m[i].path);
        }
        free(p);
    }
}

static void listing_free(listing *L)
{
    for (size_t i = 0; i < L->n; ++i) { free(L->m[i].path); free(L->m[i].link); free(L->m[i].x); }
    free(L->m);
    memset(L, 0, sizeof *L);
}

static int run_list(const vg_reader *r, listing *L, char *err)
{
    memset(L, 0, sizeof *L);
    L->imgsize = r->size;
    err[0] = 0;
    int rc = P->list(r, collect, L, err, 256);
    if (rc == VG_OK) parents_check(L);
    return rc;
}

static int list_mem(const unsigned char *img, size_t n, listing *L, char *err)
{
    ptest_mem pm;
    vg_reader r = ptest_reader(&pm, img, n);
    return run_list(&r, L, err);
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
        fprintf(stderr, "    %s %-40s %llu%s%s\n", L->m[i].kind == VG_DIR ? "d" : L->m[i].kind == VG_LINK ? "l" : "f", L->m[i].path,
                (unsigned long long)L->m[i].size, L->m[i].link ? " -> " : "", L->m[i].link ? L->m[i].link : "");
}

/* ---- images built record by record --------------------------------------------------------------------------- */

typedef struct { unsigned char *p; size_t nsec; } img;

static img img_new(size_t nsec)
{
    img m = { calloc(nsec, SEC), nsec };
    /* every data sector a pattern of its own, so a wrong extent reads wrong bytes */
    for (size_t s = 24; s < nsec; ++s)
        for (unsigned i = 0; i < SEC; ++i) m.p[s * SEC + i] = (unsigned char)(s * 7 + i * 13 + (i >> 8));
    return m;
}

static void both32(unsigned char *p, uint32_t v)
{
    for (int i = 0; i < 4; ++i) { p[i] = (unsigned char)(v >> 8 * i); p[7 - i] = (unsigned char)(v >> 8 * i); }
}
static void both16(unsigned char *p, uint16_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = p[1]; p[3] = p[0]; }

/* one directory record into o; returns its length */
static size_t rec(unsigned char *o, uint32_t lba, uint32_t len, uint8_t flags, const void *id, unsigned nl, const void *su, unsigned sun)
{
    size_t L = 33 + nl + !(nl & 1) + sun;
    L += L & 1;
    memset(o, 0, L);
    o[0] = (unsigned char)L;
    both32(o + 2, lba);
    both32(o + 10, len);
    o[25] = flags;
    both16(o + 28, 1);
    o[32] = (unsigned char)nl;
    memcpy(o + 33, id, nl);
    if (sun) memcpy(o + 33 + nl + !(nl & 1), su, sun);
    return L;
}

/* a folder's records, one after another, a new sector when one is full */
typedef struct { img *m; uint32_t lba, sec, pos; } dirw;

static void dw_raw(dirw *d, const unsigned char *r, size_t L)
{
    if (d->pos + L > SEC) { d->sec++; d->pos = 0; }
    memcpy(d->m->p + (size_t)(d->lba + d->sec) * SEC + d->pos, r, L);
    d->pos += (uint32_t)L;
}
static void dw_add(dirw *d, uint32_t lba, uint32_t len, uint8_t flags, const char *id, const void *su, unsigned sun)
{
    unsigned char r[256];
    dw_raw(d, r, rec(r, lba, len, flags, id, (unsigned)strlen(id), su, sun));
}
static void dw_addn(dirw *d, uint32_t lba, uint32_t len, uint8_t flags, const void *id, unsigned nl, const void *su, unsigned sun)
{
    unsigned char r[256];
    dw_raw(d, r, rec(r, lba, len, flags, id, nl, su, sun));
}
/* a folder of `nsec` sectors at lba: its "." (with a system use area, for the root's SP) and ".." records */
static dirw dw_begin(img *m, uint32_t lba, uint32_t nsec, uint32_t parent, uint32_t parent_nsec, const void *su, unsigned sun)
{
    dirw d = { m, lba, 0, 0 };
    memset(m->p + (size_t)lba * SEC, 0, (size_t)nsec * SEC);
    dw_addn(&d, lba, nsec * SEC, 2, "\0", 1, su, sun);
    dw_addn(&d, parent, parent_nsec * SEC, 2, "\1", 1, NULL, 0);
    return d;
}

static void vdesc(img *m, unsigned sector, int type, uint32_t root, uint32_t root_nsec, int joliet)
{
    unsigned char *v = m->p + (size_t)sector * SEC;
    memset(v, 0, SEC);
    v[0] = (unsigned char)type;
    memcpy(v + 1, "CD001", 5);
    v[6] = 1;
    both32(v + 80, (uint32_t)m->nsec);
    if (joliet) { v[88] = '%'; v[89] = '/'; v[90] = 'E'; }
    both16(v + 120, 1);
    both16(v + 124, 1);
    both16(v + 128, SEC);
    rec(v + 156, root, root_nsec * SEC, 2, "\0", 1, NULL, 0);
    v[881] = 1;
}
static void vterm(img *m, unsigned sector)
{
    unsigned char *v = m->p + (size_t)sector * SEC;
    memset(v, 0, SEC);
    v[0] = 255;
    memcpy(v + 1, "CD001", 5);
    v[6] = 1;
}

/* a plain ISO image: every kind of record the primary tree can hold */
static img build_basic(void)
{
    img m = img_new(80);
    vdesc(&m, 16, 1, 20, 1, 0);
    vterm(&m, 17);
    dirw r = dw_begin(&m, 20, 1, 20, 1, NULL, 0);
    /* "AB" before the folder "A": out of ISO order, so that the order rule has to put A's contents ("A/", whose '/'
     * sorts before 'B') ahead of a sibling it met first */
    dw_add(&r, 71, 2, 0, "AB.;1", NULL, 0);
    dw_add(&r, 21, SEC, 2, "A", NULL, 0);
    dw_add(&r, 61, 3, 0, "A-B.;1", NULL, 0);
    dw_add(&r, 62, 4, 0, "A.TXT;1", NULL, 0);
    dw_add(&r, 65, 8, 4, "BAR.;1", NULL, 0);           /* associated */
    dw_add(&r, 66, 9, 0, "BAR.;1", NULL, 0);
    dw_add(&r, 30, 4096, 0x80, "BIG.DAT;1", NULL, 0);  /* multi-extent: three records */
    dw_add(&r, 33, 2048, 0x80, "BIG.DAT;1", NULL, 0);
    dw_add(&r, 40, 100, 0, "BIG.DAT;1", NULL, 0);
    dw_add(&r, 22, SEC, 2, "DIR", NULL, 0);
    dw_add(&r, 68, 11, 0, "DIR.;1", NULL, 0);
    dw_add(&r, 63, 6, 0, "FOO.TXT;1", NULL, 0);
    dw_add(&r, 64, 7, 0, "FOO.TXT;2", NULL, 0);
    dw_add(&r, 79, 0xFFFFFFF0u, 0, "GHOST.;1", NULL, 0);  /* runs past the image's end */
    dw_add(&r, 67, 10, 1, "HID.TXT;1", NULL, 0);       /* hidden */
    unsigned char x[64];
    size_t xl = rec(x, 44, 5 * SEC + 100, 0, "INTER.DAT;1", 11, NULL, 0);
    x[26] = 2; x[27] = 1;                               /* interleaved: units of 2 blocks, gaps of 1 */
    dw_raw(&r, x, xl);
    xl = rec(x, 69, 12, 0, "XAR.;1", 6, NULL, 0);
    x[1] = 1;                                           /* one block of extended attributes before the data */
    dw_raw(&r, x, xl);
    dw_add(&r, 0xFFFFFFF0u, 0, 0, "ZERO.;1", NULL, 0);
    dirw a = dw_begin(&m, 21, 1, 20, 1, NULL, 0);
    dw_add(&a, 60, 5, 0, "B.TXT;1", NULL, 0);
    dw_begin(&m, 22, 1, 20, 1, NULL, 0);
    return m;
}

static int ext_is(const ment *e, size_t i, uint64_t lba, uint64_t off, uint64_t n)
{
    return e && i < e->nx && e->x[i].at == lba * SEC + off && e->x[i].n == n;
}

static int bytes_at(const img *m, const ment *e, uint64_t lba)
{
    return e && e->nx == 1 && e->x[0].at == lba * SEC && memcmp(m->p + lba * SEC, m->p + e->x[0].at, e->size) == 0;
}

static void test_basic(void)
{
    fprintf(stderr, "basic: ISO names, versions, multi-extent, interleaved, associated, hidden, empty\n");
    img m = build_basic();
    ptest_mem pm;
    vg_reader r = ptest_reader(&pm, m.p, m.nsec * SEC);
    CHECK(P->recognise(&r) == 1);
    listing L;
    char err[256];
    CHECK(run_list(&r, &L, err) == VG_OK);
    CHECK(!L.bad);
    if (L.bad) fprintf(stderr, "  %s\n", L.why);
    static const char *want[] = { "A", "A-B", "A.TXT", "A/B.TXT", "AB", "BAR", "BAR;1", "BIG.DAT", "DIR", "DIR;1", "FOO.TXT",
                                  "FOO.TXT;1", "GHOST", "HID.TXT", "INTER.DAT", "XAR", "ZERO" };
    size_t nw = sizeof want / sizeof *want;
    CHECK(L.n == nw);
    for (size_t i = 0; i < nw && i < L.n; ++i) {
        CHECK(strcmp(L.m[i].path, want[i]) == 0);
        if (strcmp(L.m[i].path, want[i])) fprintf(stderr, "  [%zu] \"%s\", want \"%s\"\n", i, L.m[i].path, want[i]);
    }
    if (L.n != nw) print_listing(&L);
    ment *e = find(&L, "BIG.DAT");
    CHECK(e && e->kind == VG_FILE && e->size == 4096 + 2048 + 100 && e->nx == 3);
    CHECK(ext_is(e, 0, 30, 0, 4096) && ext_is(e, 1, 33, 0, 2048) && ext_is(e, 2, 40, 0, 100));
    e = find(&L, "INTER.DAT");
    CHECK(e && e->size == 5 * SEC + 100 && e->nx == 3);
    CHECK(ext_is(e, 0, 44, 0, 2 * SEC) && ext_is(e, 1, 47, 0, 2 * SEC) && ext_is(e, 2, 50, 0, SEC + 100));
    /* the higher version keeps the name; the main file keeps it over its associated file; a folder over a file */
    CHECK(bytes_at(&m, find(&L, "FOO.TXT"), 64) && find(&L, "FOO.TXT")->size == 7);
    CHECK(bytes_at(&m, find(&L, "FOO.TXT;1"), 63) && find(&L, "FOO.TXT;1")->size == 6);
    CHECK(bytes_at(&m, find(&L, "BAR"), 66) && find(&L, "BAR")->size == 9);
    CHECK(bytes_at(&m, find(&L, "BAR;1"), 65) && find(&L, "BAR;1")->size == 8);
    CHECK(find(&L, "DIR") && find(&L, "DIR")->kind == VG_DIR && bytes_at(&m, find(&L, "DIR;1"), 68));
    CHECK(bytes_at(&m, find(&L, "HID.TXT"), 67));
    CHECK(bytes_at(&m, find(&L, "XAR"), 70) && find(&L, "XAR")->size == 12);
    e = find(&L, "ZERO");
    CHECK(e && e->kind == VG_FILE && e->size == 0 && e->nx == 0);
    e = find(&L, "GHOST");
    CHECK(e && e->size == SEC && ext_is(e, 0, 79, 0, SEC));
    CHECK(find(&L, "A")->kind == VG_DIR && bytes_at(&m, find(&L, "A/B.TXT"), 60));
    listing_free(&L);

    /* a host that stops after two members */
    memset(&L, 0, sizeof L);
    L.imgsize = r.size;
    L.stop_after = 2;
    CHECK(P->list(&r, collect, &L, err, sizeof err) == VG_OK && L.calls == 2);
    listing_free(&L);
    free(m.p);
}

/* SUSP entries */
static size_t su_entry(unsigned char *o, const char *sig, const void *data, unsigned n)
{
    o[0] = (unsigned char)sig[0]; o[1] = (unsigned char)sig[1]; o[2] = (unsigned char)(4 + n); o[3] = 1;
    if (n) memcpy(o + 4, data, n);
    return 4 + n;
}
static size_t su_nm(unsigned char *o, unsigned flags, const char *name)
{
    unsigned char d[256];
    d[0] = (unsigned char)flags;
    memcpy(d + 1, name, strlen(name));
    return su_entry(o, "NM", d, 1 + (unsigned)strlen(name));
}
static size_t su_root_sp(unsigned char *o)
{
    unsigned char sp[3] = { 0xBE, 0xEF, 0 };
    size_t n = su_entry(o, "SP", sp, 3);
    unsigned char er[4 + 10] = { 10, 0, 0, 1 };
    memcpy(er + 4, "RRIP_1991A", 10);
    return n + su_entry(o + n, "ER", er, sizeof er);
}
/* an SL entry from components: "/" is the root, "." and ".." themselves, anything else a name */
static size_t su_sl(unsigned char *o, const char *const *comp, int nc)
{
    unsigned char d[256];
    size_t n = 1;
    d[0] = 0;
    for (int i = 0; i < nc; ++i) {
        const char *c = comp[i];
        if (strcmp(c, "/") == 0) { d[n++] = 0x08; d[n++] = 0; }
        else if (strcmp(c, ".") == 0) { d[n++] = 0x02; d[n++] = 0; }
        else if (strcmp(c, "..") == 0) { d[n++] = 0x04; d[n++] = 0; }
        else { d[n++] = 0; d[n++] = (unsigned char)strlen(c); memcpy(d + n, c, strlen(c)); n += strlen(c); }
    }
    return su_entry(o, "SL", d, (unsigned)n);
}
static size_t su_ce(unsigned char *o, uint32_t blk, uint32_t off, uint32_t len)
{
    unsigned char d[24];
    both32(d, blk); both32(d + 8, off); both32(d + 16, len);
    return su_entry(o, "CE", d, 24);
}
static size_t su_cl(unsigned char *o, uint32_t blk) { unsigned char d[8]; both32(d, blk); return su_entry(o, "CL", d, 8); }

/* a Joliet identifier from code points */
static unsigned ucs2(unsigned char *o, const uint32_t *cp, int n)
{
    unsigned k = 0;
    for (int i = 0; i < n; ++i) {
        uint32_t c = cp[i];
        if (c >= 0x10000) {
            uint32_t h = 0xD800 + ((c - 0x10000) >> 10), l = 0xDC00 + ((c - 0x10000) & 0x3FF);
            o[k++] = (unsigned char)(h >> 8); o[k++] = (unsigned char)h; o[k++] = (unsigned char)(l >> 8); o[k++] = (unsigned char)l;
        } else { o[k++] = (unsigned char)(c >> 8); o[k++] = (unsigned char)c; }
    }
    return k;
}
static unsigned ucs2s(unsigned char *o, const char *ascii)
{
    uint32_t cp[128];
    int n = 0;
    for (; ascii[n]; ++n) cp[n] = (unsigned char)ascii[n];
    return ucs2(o, cp, n);
}

/* Rock Ridge in the primary tree (with a relocated folder, links, split and continued names) and a Joliet tree beside
 * it with other names; rr = 0 leaves out the root's SP, so the same image reads through Joliet. */
static img build_rr_joliet(int rr)
{
    img m = img_new(60);
    vdesc(&m, 16, 1, 20, 1, 0);
    vdesc(&m, 17, 2, 30, 1, 1);
    vterm(&m, 18);
    unsigned char su[512];
    size_t n = rr ? su_root_sp(su) : 0;
    dirw r = dw_begin(&m, 20, 1, 20, 1, su, (unsigned)n);
    n = su_nm(su, 0, "rrname");
    dw_add(&r, 50, 5, 0, "ISONAME.;1", su, (unsigned)n);
    dw_add(&r, 51, 6, 0, "PLAIN.TXT;1", NULL, 0);          /* no NM: its ISO name */
    n = su_nm(su, 0, "moved");
    n += su_cl(su + n, 23);
    dw_add(&r, 0, 0, 0, "MOVED", su, (unsigned)n);           /* where the relocated folder belongs */
    n = su_nm(su, 0, "rr_moved");
    dw_add(&r, 22, SEC, 2, "RR_MOVED", su, (unsigned)n);
    n = su_nm(su, 0, "sub");
    dw_add(&r, 21, SEC, 2, "SUB", su, (unsigned)n);

    dirw s = dw_begin(&m, 21, 1, 20, 1, NULL, 0);
    static const char *const abs[] = { "/", "etc", "passwd" }, *const rel[] = { "x", "y" }, *const dots[] = { "..", "f" };
    n = su_nm(su, 0, "abs");
    n += su_sl(su + n, abs, 3);
    dw_add(&s, 0, 0, 0, "ABS.;1", su, (unsigned)n);
    n = su_nm(su, 0, "rel");
    n += su_sl(su + n, rel, 2);
    dw_add(&s, 0, 0, 0, "REL.;1", su, (unsigned)n);
    n = su_nm(su, 0, "dots");
    n += su_sl(su + n, dots, 2);
    dw_add(&s, 0, 0, 0, "DOTS.;1", su, (unsigned)n);
    /* empty components (a root component whose flag was lost reads so): no text and no separator, never "/etc//x" */
    static const char *const empty[] = { "", "etc", "", "x" };
    n = su_nm(su, 0, "emptycomp");
    n += su_sl(su + n, empty, 4);
    dw_add(&s, 0, 0, 0, "EMPTY.;1", su, (unsigned)n);
    n = su_nm(su, 1, "part1");
    n += su_nm(su + n, 0, "part2");
    dw_add(&s, 52, 3, 0, "CONT.;1", su, (unsigned)n);
    n = su_ce(su, 40, 100, 64);                              /* the name is in a continuation area */
    dw_add(&s, 53, 4, 0, "CEN.;1", su, (unsigned)n);
    memset(m.p + 40 * SEC, 0, SEC);
    su_nm(m.p + 40 * SEC + 100, 0, "continued_name");

    n = su_nm(su, 0, "moved");
    n += su_entry(su + n, "RE", NULL, 0);
    dirw mv = dw_begin(&m, 22, 1, 20, 1, NULL, 0);
    dw_add(&mv, 23, SEC, 2, "MOVED", su, (unsigned)n);       /* the relocated folder itself: listed at its CL */
    dirw in = dw_begin(&m, 23, 1, 22, 1, NULL, 0);
    n = su_nm(su, 0, "inner.txt");
    dw_add(&in, 54, 7, 0, "INNER.;1", su, (unsigned)n);

    /* the Joliet tree */
    dirw j = dw_begin(&m, 30, 1, 30, 1, NULL, 0);
    unsigned char id[128];
    unsigned l = ucs2s(id, "Jdir");
    dw_addn(&j, 31, SEC, 2, id, l, NULL, 0);
    l = ucs2s(id, "jolietname;1");
    dw_addn(&j, 50, 5, 0, id, l, NULL, 0);
    static const uint32_t nihon[] = { 0x65E5, 0x672C, ';', '1' }, smile[] = { 0x1F600, '.', 't', 'x', 't', ';', '1' };
    l = ucs2(id, nihon, 4);
    dw_addn(&j, 51, 6, 0, id, l, NULL, 0);
    l = ucs2(id, smile, 7);
    dw_addn(&j, 52, 3, 0, id, l, NULL, 0);
    dirw jd = dw_begin(&m, 31, 1, 30, 1, NULL, 0);
    l = ucs2s(id, "inner;1");
    dw_addn(&jd, 54, 7, 0, id, l, NULL, 0);
    return m;
}

static int names_are(listing *L, const char *const *want, size_t nw)
{
    int ok = L->n == nw;
    for (size_t i = 0; ok && i < nw; ++i) ok = strcmp(L->m[i].path, want[i]) == 0;
    if (!ok) { fprintf(stderr, "  got:\n"); print_listing(L); }
    return ok;
}

static void test_rr_joliet(void)
{
    fprintf(stderr, "Rock Ridge over Joliet, Joliet over ISO\n");
    img m = build_rr_joliet(1);
    listing L;
    char err[256];
    CHECK(list_mem(m.p, m.nsec * SEC, &L, err) == VG_OK && !L.bad);
    if (err[0] || L.bad) fprintf(stderr, "  %s %s\n", err, L.why);
    static const char *const want[] = { "PLAIN.TXT", "moved", "moved/inner.txt", "rr_moved", "rrname", "sub", "sub/abs",
                                        "sub/continued_name", "sub/dots", "sub/emptycomp", "sub/part1part2", "sub/rel" };
    CHECK(names_are(&L, want, sizeof want / sizeof *want));
    ment *e = find(&L, "sub/abs");
    CHECK(e && e->kind == VG_LINK && strcmp(e->link, "../etc/passwd") == 0);
    e = find(&L, "sub/rel");
    CHECK(e && e->kind == VG_LINK && strcmp(e->link, "x/y") == 0);
    e = find(&L, "sub/dots");
    CHECK(e && e->kind == VG_LINK && strcmp(e->link, "../f") == 0);
    e = find(&L, "sub/emptycomp");
    CHECK(e && e->kind == VG_LINK && strcmp(e->link, "etc/x") == 0);
    CHECK(bytes_at(&m, find(&L, "rrname"), 50) && bytes_at(&m, find(&L, "moved/inner.txt"), 54));
    CHECK(find(&L, "rr_moved") && find(&L, "rr_moved")->kind == VG_DIR);
    listing_free(&L);
    free(m.p);

    m = build_rr_joliet(0);
    CHECK(list_mem(m.p, m.nsec * SEC, &L, err) == VG_OK && !L.bad);
    static const char *const wantj[] = { "Jdir", "Jdir/inner", "jolietname", "\xE6\x97\xA5\xE6\x9C\xAC", "\xF0\x9F\x98\x80.txt" };
    CHECK(names_are(&L, wantj, sizeof wantj / sizeof *wantj));
    CHECK(bytes_at(&m, find(&L, "jolietname"), 50) && bytes_at(&m, find(&L, "Jdir/inner"), 54));
    listing_free(&L);
    free(m.p);
}

/* ---- hostile images ------------------------------------------------------------------------------------------ */

static int refused(img *m, size_t size, const char *why)
{
    listing L;
    char err[256];
    int rc = list_mem(m->p, size, &L, err);
    int ok = rc == VG_ERR && L.n == 0 && err[0] && (!why || strstr(err, why));
    if (!ok) fprintf(stderr, "  want refused (\"%s\"): rc %d, %zu members, \"%s\"\n", why ? why : "", rc, L.n, err);
    listing_free(&L);
    return ok;
}

static void test_hostile(void)
{
    fprintf(stderr, "hostile records\n");
    /* a folder pointing back at the root, and one pointing back at its grandparent */
    img m = img_new(40);
    vdesc(&m, 16, 1, 20, 1, 0);
    vterm(&m, 17);
    dirw r = dw_begin(&m, 20, 1, 20, 1, NULL, 0);
    dw_add(&r, 20, SEC, 2, "LOOP", NULL, 0);
    CHECK(refused(&m, m.nsec * SEC, "loop"));
    r = dw_begin(&m, 20, 1, 20, 1, NULL, 0);
    dw_add(&r, 21, SEC, 2, "A", NULL, 0);
    dirw a = dw_begin(&m, 21, 1, 20, 1, NULL, 0);
    dw_add(&a, 22, SEC, 2, "B", NULL, 0);
    dirw b = dw_begin(&m, 22, 1, 21, 1, NULL, 0);
    dw_add(&b, 21, SEC, 2, "UP", NULL, 0);
    CHECK(refused(&m, m.nsec * SEC, "loop"));
    /* two folders sharing one extent */
    b = dw_begin(&m, 22, 1, 21, 1, NULL, 0);
    dw_add(&b, 23, SEC, 2, "C", NULL, 0);
    dw_add(&b, 23, SEC, 2, "D", NULL, 0);
    dw_begin(&m, 23, 1, 22, 1, NULL, 0);
    CHECK(refused(&m, m.nsec * SEC, "loop"));

    /* a record running past its sector, a name past its record, a folder past the image's end */
    r = dw_begin(&m, 20, 1, 20, 1, NULL, 0);
    for (int i = 0; r.pos < 1900; ++i) {
        char nm[16];
        snprintf(nm, sizeof nm, "F%03d.;1", i % 1000);
        dw_add(&r, 30, 1, 0, nm, NULL, 0);
    }
    m.p[20 * SEC + r.pos] = 200;                   /* a record of 200 bytes, with fewer than that left */
    CHECK(refused(&m, m.nsec * SEC, "past the end of its sector"));
    r = dw_begin(&m, 20, 1, 20, 1, NULL, 0);
    unsigned char x[64];
    size_t xl = rec(x, 30, 1, 0, "N.;1", 4, NULL, 0);
    x[32] = 250;
    dw_raw(&r, x, xl);
    CHECK(refused(&m, m.nsec * SEC, "name runs past"));
    r = dw_begin(&m, 20, 1, 20, 1, NULL, 0);
    dw_add(&r, 21, 0xFFFFF800u, 2, "HUGE", NULL, 0);
    CHECK(refused(&m, m.nsec * SEC, "past the image's end"));
    /* a root whose length overruns the image */
    vdesc(&m, 16, 1, 20, 0x100000, 0);
    CHECK(refused(&m, m.nsec * SEC, "past the image's end"));
    vdesc(&m, 16, 1, 20, 1, 0);

    /* overlapping folders, together more than the image: refused rather than read again and again */
    free(m.p);
    m = img_new(100);
    vdesc(&m, 16, 1, 20, 1, 0);
    vterm(&m, 17);
    r = dw_begin(&m, 20, 1, 20, 1, NULL, 0);
    memset(m.p + 21 * SEC, 0, (100 - 21) * SEC);
    for (int i = 0; i < 40; ++i) {
        char nm[16];
        snprintf(nm, sizeof nm, "D%02d", i);
        dw_add(&r, 21 + (uint32_t)i, (uint32_t)(100 - 21 - i) * SEC, 2, nm, NULL, 0);
    }
    CHECK(refused(&m, m.nsec * SEC, "more than the image holds"));

    /* not an image: no terminator, no primary descriptor, too short; blocks of 512 bytes */
    vterm(&m, 17);
    m.p[17 * SEC] = 3;
    {
        ptest_mem pm;
        vg_reader rd = ptest_reader(&pm, m.p, m.nsec * SEC);
        CHECK(P->recognise(&rd) == 0);
        CHECK(refused(&m, m.nsec * SEC, "not an ISO 9660 image"));
        vterm(&m, 17);
        CHECK(P->recognise(&rd) == 1);
        rd = ptest_reader(&pm, m.p, 16 * SEC + 50);
        CHECK(P->recognise(&rd) == 0);
        m.p[16 * SEC] = 2;
        rd = ptest_reader(&pm, m.p, m.nsec * SEC);
        CHECK(P->recognise(&rd) == 0);
        m.p[16 * SEC] = 1;
        m.p[16 * SEC + 1] = 'X';
        CHECK(P->recognise(&rd) == 0);
        m.p[16 * SEC + 1] = 'C';
        both16(m.p + 16 * SEC + 128, 512);
        CHECK(refused(&m, m.nsec * SEC, "2048"));
    }
    free(m.p);

    /* Rock Ridge continuation areas all pointing at one block: more than the image holds */
    m = img_new(60);
    vdesc(&m, 16, 1, 20, 4, 0);
    vterm(&m, 17);
    unsigned char su[128];
    size_t n = su_root_sp(su);
    r = dw_begin(&m, 20, 4, 20, 4, su, (unsigned)n);
    for (int i = 0; i < 70; ++i) {
        char nm[16];
        snprintf(nm, sizeof nm, "F%02d.;1", i);
        n = su_ce(su, 40, 0, SEC);
        dw_add(&r, 30, 1, 0, nm, su, (unsigned)n);
    }
    memset(m.p + 40 * SEC, 0, SEC);
    CHECK(refused(&m, m.nsec * SEC, "continuation"));
    free(m.p);

    /* a chain of folders: 300 deep reads, 2100 deep is a path past VG_MAX_PATH */
    for (int depth = 300; depth <= 2100; depth += 1800) {
        m = img_new(24 + (size_t)depth + 2);
        vdesc(&m, 16, 1, 20, 1, 0);
        vterm(&m, 17);
        for (int i = 0; i < depth; ++i) {
            uint32_t at = i ? 23 + (uint32_t)i : 20;
            dirw d = dw_begin(&m, at, 1, i > 1 ? at - 1 : 20, 1, NULL, 0);
            if (i + 1 < depth) dw_add(&d, 24 + (uint32_t)i, SEC, 2, "D", NULL, 0);
            else dw_add(&d, 30, 5, 0, "END.;1", NULL, 0);
        }
        if (depth == 300) {
            listing L;
            char err[256];
            CHECK(list_mem(m.p, m.nsec * SEC, &L, err) == VG_OK && !L.bad && L.n == 300);
            CHECK(L.n == 300 && strlen(L.m[L.n - 1].path) == 299 * 2 + 3);
            listing_free(&L);
        } else {
            CHECK(refused(&m, m.nsec * SEC, "longer than"));
        }
        free(m.p);
    }
}

/* ---- fuzz ---------------------------------------------------------------------------------------------------- */

static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

static void fuzz(const char *name, const unsigned char *img0, size_t n, long iters)
{
    unsigned char *b = malloc(n);
    size_t meta = n < 96 * SEC ? n : 96 * SEC;   /* the descriptors and folders mkisofs and the builders put first */
    long ok = 0, refusedn = 0, broken = 0;
    char why[512] = "";
    for (long it = 0; it < iters; ++it) {
        memcpy(b, img0, n);
        /* a few flips or many; mostly in the descriptors and folders, sometimes in the first 24 sectors' worth of
         * records alone; a bit flipped, a byte set at random, or set to 0x00 or 0xFF (the extremes of a count) */
        int flips = 1 + (int)(rnd() % (it & 1 ? 4 : 24));
        size_t lo = 16 * SEC, hi = it % 3 == 0 && meta > 40 * SEC ? 40 * SEC : meta;
        for (int f = 0; f < flips; ++f) {
            size_t at = rnd() % 8 ? lo + rnd() % (hi - lo) : rnd() % n;
            uint64_t v = rnd();
            switch (v & 3) {
            case 0: b[at] ^= (unsigned char)(1u << (v >> 2 & 7)); break;
            case 1: b[at] = (unsigned char)(v >> 16); break;
            case 2: b[at] = 0; break;
            default: b[at] = 0xFF; break;
            }
        }
        ptest_mem pm;
        vg_reader r = ptest_reader(&pm, b, n);
        (void)P->recognise(&r);
        listing L;
        char err[256];
        int rc = run_list(&r, &L, err);
        if (rc == VG_OK) ++ok; else ++refusedn;
        if (rc == VG_OK && L.bad) { if (!broken) snprintf(why, sizeof why, "%s", L.why); ++broken; }
        if (rc == VG_ERR && (L.n || !err[0])) { if (!broken) snprintf(why, sizeof why, "refused with members or no message"); ++broken; }
        listing_free(&L);
    }
    fprintf(stderr, "  fuzz %-12s %ld flips: %ld listed, %ld refused, %ld broke the ABI%s%s\n", name, iters, ok, refusedn, broken,
            broken ? ": " : "", why);
    CHECK(broken == 0);
    free(b);
}

/* ---- images mkisofs makes ------------------------------------------------------------------------------------ */

static char tmpdir[512];
static int have_mkisofs, have_isoinfo;

typedef struct { const char *path; int kind; size_t size; const char *link; } srcent;

#define LONGNAME "LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL.txt"
static const srcent tree[] = {
    { "readme.txt", VG_FILE, 1000, NULL },
    { "README", VG_FILE, 77, NULL },
    { "empty", VG_FILE, 0, NULL },
    { "caf\xC3\xA9.txt", VG_FILE, 3000, NULL },
    { "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E.txt", VG_FILE, 5000, NULL },
    { "a.txt", VG_FILE, 2048, NULL },
    { "Mixed Case.Data", VG_FILE, 12, NULL },
    { "big.bin", VG_FILE, 300001, NULL },
    { LONGNAME, VG_FILE, 10, NULL },
    { "a-b", VG_DIR, 0, NULL },
    { "a-b/x.bin", VG_FILE, 4097, NULL },
    { "a", VG_DIR, 0, NULL },
    { "a/b", VG_DIR, 0, NULL },
    { "a/b/c", VG_DIR, 0, NULL },
    { "a/b/c/d", VG_DIR, 0, NULL },
    { "a/b/c/d/e", VG_DIR, 0, NULL },
    { "a/b/c/d/e/f", VG_DIR, 0, NULL },
    { "a/b/c/d/e/f/g", VG_DIR, 0, NULL },
    { "a/b/c/d/e/f/g/h", VG_DIR, 0, NULL },
    { "a/b/c/d/e/f/g/h/i", VG_DIR, 0, NULL },
    { "a/b/c/d/e/f/g/h/i/j", VG_DIR, 0, NULL },
    { "a/b/c/d/e/f/g/h/i/j/deep.txt", VG_FILE, 300, NULL },
    { "a/b/c/d/e/f/g/h/i/j/k", VG_DIR, 0, NULL },
    { "a/b/c/d/e/f/g/h/i/j/k/deeper.txt", VG_FILE, 301, NULL },
    { "link", VG_LINK, 0, "readme.txt" },
    { "abs", VG_LINK, 0, "/etc/passwd" },
    { "dirlink", VG_LINK, 0, "a/b" },
    { "a/abs2", VG_LINK, 0, "/x/y" },
};
#define NTREE (sizeof tree / sizeof *tree)

static unsigned char *content(size_t i, size_t n)
{
    unsigned char *b = malloc(n ? n : 1);
    uint64_t x = 0x1234567 + i * 0x9E3779B9ull;
    for (size_t k = 0; k < n; ++k) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; b[k] = (unsigned char)x; }
    return b;
}

static int make_tree(const char *root)
{
    if (mkdir(root, 0755)) return -1;
    char p[1024];
    for (size_t i = 0; i < NTREE; ++i) {
        snprintf(p, sizeof p, "%s/%s", root, tree[i].path);
        if (tree[i].kind == VG_DIR && mkdir(p, 0755)) return -1;
        if (tree[i].kind == VG_LINK && symlink(tree[i].link, p)) return -1;
        if (tree[i].kind == VG_FILE) {
            FILE *f = fopen(p, "wb");
            if (!f) return -1;
            unsigned char *b = content(i, tree[i].size);
            fwrite(b, 1, tree[i].size, f);
            free(b);
            fclose(f);
        }
    }
    return 0;
}

static int sh(const char *fmt, ...)
{
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    return system(cmd);
}

/* the expected listing of the tree as an image names it: links only with Rock Ridge (an absolute target relative to
 * the image's root), Joliet's 64-character cut, and the folder mkisofs relocates deep folders into */
static void check_against_tree(listing *L, const vg_reader *r, int rr, int joliet)
{
    size_t want = 0;
    for (size_t i = 0; i < NTREE; ++i) {
        const srcent *t = &tree[i];
        if (t->kind == VG_LINK && !rr) continue;
        char path[512];
        snprintf(path, sizeof path, "%s", t->path);
        if (joliet && !rr && strcmp(t->path, LONGNAME) == 0) path[64] = 0;
        ++want;
        ment *e = find(L, path);
        CHECK(e != NULL);
        if (!e) { fprintf(stderr, "  missing \"%s\"\n", path); continue; }
        CHECK((int)e->kind == t->kind && e->size == t->size);
        if (t->kind == VG_LINK) {
            const char *w = strcmp(t->link, "/etc/passwd") == 0 ? "etc/passwd" : strcmp(t->link, "/x/y") == 0 ? "../x/y" : t->link;
            CHECK(e->link && strcmp(e->link, w) == 0);
            if (e->link && strcmp(e->link, w)) fprintf(stderr, "  \"%s\" -> \"%s\", want \"%s\"\n", path, e->link, w);
        }
        if (t->kind == VG_FILE && e->size == t->size) {
            unsigned char *got = member_bytes(r, e), *exp = content(i, t->size);
            CHECK(got && memcmp(got, exp, t->size) == 0);
            free(got);
            free(exp);
        }
    }
    /* the folder deep folders were relocated into: genisoimage shows it, schily's mkisofs marks it RE (hidden) */
    ment *moved = rr ? find(L, "rr_moved") : NULL;
    if (moved) { CHECK(moved->kind == VG_DIR); ++want; }
    CHECK(L->n == want);
    if (L->n != want) { fprintf(stderr, "  %zu members, want %zu\n", L->n, want); print_listing(L); }
}

/* isoinfo -l's listing of a plain image: every name with its version and trailing dot removed, and its size */
typedef struct { char path[2100], raw[2100]; uint64_t size; int dir; } isoent;

static size_t isoinfo_listing(const char *image, isoent *out, size_t max)
{
    char lst[600];
    snprintf(lst, sizeof lst, "%s/isoinfo.txt", tmpdir);
    if (sh("isoinfo -l -i '%s' > '%s' 2>/dev/null", image, lst)) return 0;
    FILE *f = fopen(lst, "r");
    if (!f) return 0;
    char line[1024], dir[1024] = "";
    size_t n = 0;
    while (fgets(line, sizeof line, f) && n < max) {
        line[strcspn(line, "\n")] = 0;
        if (strncmp(line, "Directory listing of /", 22) == 0) {
            snprintf(dir, sizeof dir, "%s", line + 22);
            size_t l = strlen(dir);
            if (l && dir[l - 1] == '/') dir[l - 1] = 0;
            continue;
        }
        char *lb = strchr(line, '['), *rb = strchr(line, ']');
        if (!lb || !rb) continue;
        char *name = rb + 1;
        while (*name == ' ') ++name;
        size_t l = strlen(name);
        while (l && name[l - 1] == ' ') name[--l] = 0;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        char *tok[16];
        int nt = 0;
        *lb = 0;
        for (char *t = strtok(line, " "); t && nt < 16; t = strtok(NULL, " ")) tok[nt++] = t;
        if (nt < 8) continue;
        isoent *e = &out[n++];
        e->dir = tok[nt - 8][0] == 'd';
        e->size = strtoull(tok[nt - 4], NULL, 10);
        char clean[1024];
        snprintf(clean, sizeof clean, "%s", name);
        if (!e->dir) {
            char *semi = strrchr(clean, ';');
            if (semi) *semi = 0;
            size_t cl = strlen(clean);
            if (cl && clean[cl - 1] == '.') clean[cl - 1] = 0;
        } else e->size = 0;
        snprintf(e->path, sizeof e->path, "%s%s%s", dir, dir[0] ? "/" : "", clean);
        snprintf(e->raw, sizeof e->raw, "/%s%s%s", dir, dir[0] ? "/" : "", name);
    }
    fclose(f);
    return n;
}

static void check_against_isoinfo(listing *L, const vg_reader *r, const char *image)
{
    static isoent ents[512];
    size_t n = isoinfo_listing(image, ents, 512);
    CHECK(n > 5);
    CHECK(L->n == n);
    for (size_t i = 0; i < n; ++i) {
        ment *e = find(L, ents[i].path);
        CHECK(e && (e->kind == VG_DIR) == ents[i].dir && e->size == ents[i].size);
        if (!e) { fprintf(stderr, "  isoinfo has \"%s\", the plugin not\n", ents[i].path); continue; }
        if (ents[i].dir || !e->size) continue;
        char out[1024];
        snprintf(out, sizeof out, "%s/x.bin", tmpdir);
        CHECK(sh("isoinfo -i '%s' -x '%s' > '%s'", image, ents[i].raw, out) == 0);
        size_t xn = 0;
        unsigned char *x = ptest_slurp(out, &xn), *got = member_bytes(r, e);
        CHECK(x && got && xn == e->size && memcmp(x, got, xn) == 0);
        free(x);
        free(got);
    }
}

static unsigned char *mk_image(const char *tag, const char *opts, size_t *n)
{
    char image[600];
    snprintf(image, sizeof image, "%s/%s.iso", tmpdir, tag);
    if (sh("mkisofs -quiet -input-charset utf-8 %s -o '%s' '%s/src' 2>/dev/null", opts, image, tmpdir)) return NULL;
    return ptest_slurp(image, n);
}

static unsigned char *keep_rj, *keep_plain;
static size_t keep_rj_n, keep_plain_n;

static void test_mkisofs(void)
{
    if (!have_mkisofs) { fprintf(stderr, "mkisofs: SKIPPED (no mkisofs or genisoimage)\n"); return; }
    char src[600];
    snprintf(src, sizeof src, "%s/src", tmpdir);
    CHECK(make_tree(src) == 0);
    static const struct { const char *tag, *opts; int rr, joliet, plain; } v[] = {
        { "plain", "", 0, 0, 1 },
        { "level3", "-iso-level 3 -D", 0, 0, 1 },
        { "joliet", "-J -D", 0, 1, 0 },
        { "rr", "-R", 1, 0, 0 },
        { "rr_joliet", "-R -J -hidden readme.txt", 1, 1, 0 },
    };
    for (size_t i = 0; i < sizeof v / sizeof *v; ++i) {
        fprintf(stderr, "mkisofs %s\n", v[i].opts[0] ? v[i].opts : "(level 1)");
        size_t n = 0;
        unsigned char *b = mk_image(v[i].tag, v[i].opts, &n);
        CHECK(b != NULL);
        if (!b) continue;
        ptest_mem pm;
        vg_reader r = ptest_reader(&pm, b, n);
        CHECK(P->recognise(&r) == 1);
        listing L;
        char err[256];
        CHECK(run_list(&r, &L, err) == VG_OK && !L.bad);
        if (err[0] || L.bad) fprintf(stderr, "  %s %s\n", err, L.why);
        if (v[i].plain) {
            char image[600];
            snprintf(image, sizeof image, "%s/%s.iso", tmpdir, v[i].tag);
            if (have_isoinfo) check_against_isoinfo(&L, &r, image);
            for (size_t k = 0; k < L.n; ++k) CHECK(!strchr(L.m[k].path, ';'));
        } else {
            check_against_tree(&L, &r, v[i].rr, v[i].joliet);
        }
        listing_free(&L);
        if (strcmp(v[i].tag, "rr_joliet") == 0) { keep_rj = b; keep_rj_n = n; }
        else if (strcmp(v[i].tag, "level3") == 0) { keep_plain = b; keep_plain_n = n; }
        else free(b);
    }
}

/* ---- real disc images ---------------------------------------------------------------------------------------- */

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

typedef struct { int fd; uint64_t size; int raw; unsigned off; } freader;

static int fr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    freader *f = ctx;
    unsigned char *o = buf;
    while (n) {
        uint64_t src = at;
        size_t chunk = n;
        if (f->raw) {
            size_t in = (size_t)(at % SEC);
            chunk = SEC - in < n ? SEC - in : n;
            src = at / SEC * 2352 + f->off + in;
        }
        ssize_t k = pread(f->fd, o, chunk, (off_t)src);
        if (k <= 0) return VG_ERR;
        o += k; at += (uint64_t)k; n -= (size_t)k;
    }
    return VG_OK;
}

static void test_real(const char *path)
{
    fprintf(stderr, "real image %s\n", path);
    freader f = { open(path, O_RDONLY), 0, 0, 0 };
    CHECK(f.fd >= 0);
    if (f.fd < 0) return;
    struct stat st;
    fstat(f.fd, &st);
    f.size = (uint64_t)st.st_size;
    unsigned char h[16];
    static const unsigned char sync[12] = { 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0 };
    if (f.size % 2352 == 0 && pread(f.fd, h, 16, 16 * 2352) == 16 && memcmp(h, sync, 12) == 0) {
        f.raw = 1;
        f.off = h[15] == 2 ? 24 : 16;
        f.size = f.size / 2352 * SEC;
        fprintf(stderr, "  raw sectors, mode %u, read as cooked\n", h[15]);
    }
    vg_reader r = { &f, f.size, fr_read };
    CHECK(P->recognise(&r) == 1);
    listing L;
    char err[256];
    CHECK(run_list(&r, &L, err) == VG_OK && !L.bad);
    if (err[0] || L.bad) fprintf(stderr, "  %s %s\n", err, L.why);
    size_t files = 0, dirs = 0, multi = 0;
    uint64_t bytes = 0;
    for (size_t i = 0; i < L.n; ++i) {
        if (L.m[i].kind == VG_DIR) ++dirs; else ++files;
        if (L.m[i].nx > 1) ++multi;
        bytes += L.m[i].size;
    }
    fprintf(stderr, "  %zu files, %zu folders, %llu bytes, %zu with several extents\n", files, dirs, (unsigned long long)bytes, multi);

    /* spot checks against 7z: the same names and sizes, and a few files' bytes (a raw image is first written cooked) */
    char cooked[600];
    snprintf(cooked, sizeof cooked, "%s", path);
    if (f.raw) {
        snprintf(cooked, sizeof cooked, "%s/cooked.iso", tmpdir);
        FILE *o = fopen(cooked, "wb");
        unsigned char *b = malloc(1 << 20);
        for (uint64_t at = 0; o && b && at < f.size;) {
            size_t n = f.size - at < (1u << 20) ? (size_t)(f.size - at) : (1u << 20);
            if (fr_read(&f, at, b, n)) break;
            fwrite(b, 1, n, o);
            at += n;
        }
        if (o) fclose(o);
        free(b);
    }
    char lst[600];
    snprintf(lst, sizeof lst, "%s/7z.txt", tmpdir);
    char qimg[2400], qpath[2400];
    shq(qimg, sizeof qimg, cooked);
    if (sh("7z l -slt %s > '%s' 2>/dev/null", qimg, lst) == 0) {
        FILE *t = fopen(lst, "r");
        char line[2048], cur[2048] = "";
        size_t seen = 0, match = 0;
        uint64_t size = 0;
        int started = 0, folder = 0;
        while (t && fgets(line, sizeof line, t)) {
            line[strcspn(line, "\n")] = 0;
            if (strcmp(line, "----------") == 0) { started = 1; continue; }
            if (!started) continue;
            if (strncmp(line, "Path = ", 7) == 0) { snprintf(cur, sizeof cur, "%s", line + 7); size = 0; folder = 0; }
            else if (strncmp(line, "Size = ", 7) == 0) size = strtoull(line + 7, NULL, 10);
            else if (strncmp(line, "Folder = +", 10) == 0) folder = 1;
            else if (line[0] == 0 && cur[0]) {
                ++seen;
                ment *e = find(&L, cur);
                if (e && (e->kind == VG_DIR) == folder && (folder || e->size == size)) ++match;
                else if (seen - match <= 5) fprintf(stderr, "  7z has \"%s\" (%llu%s), the plugin %s\n", cur, (unsigned long long)size, folder ? ", a folder" : "", e ? "another" : "not");
                cur[0] = 0;
            }
        }
        if (t) fclose(t);
        fprintf(stderr, "  7z: %zu entries, %zu the same in the plugin's listing\n", seen, match);
        CHECK(match == seen && seen == L.n);
        /* the bytes of the first, the last and the largest file, and of a few in between */
        size_t pick[8], np = 0, largest = 0;
        for (size_t i = 0; i < L.n; ++i) if (L.m[i].size > L.m[largest].size) largest = i;
        if (L.n) pick[np++] = largest;
        for (size_t k = 0; k < 7 && L.n; ++k) pick[np++] = (L.n - 1) * k / 6;
        for (size_t k = 0; k < np; ++k) {
            ment *e = &L.m[pick[k]];
            if (e->kind != VG_FILE || e->size > (64u << 20)) continue;
            char out[600];
            snprintf(out, sizeof out, "%s/x.bin", tmpdir);
            int rc = sh("7z e -so %s %s > '%s' 2>/dev/null", qimg, shq(qpath, sizeof qpath, e->path), out);
            size_t xn = 0;
            unsigned char *x = ptest_slurp(out, &xn), *got = member_bytes(&r, e);
            int same = rc == 0 && x && got && xn == e->size && memcmp(x, got, xn) == 0;
            CHECK(same);
            fprintf(stderr, "  bytes of %s (%llu): %s\n", e->path, (unsigned long long)e->size, same ? "the same" : "DIFFERENT");
            free(x);
            free(got);
        }
    }
    if (f.raw) unlink(cooked);
    listing_free(&L);
    close(f.fd);
}

int main(int argc, char **argv)
{
    (void)ptest_writer;   /* ptest.h's writer is for coded formats; this one has none */
    CHECK(vg_plugin_find("ISO9660", 1) == P);
    CHECK(P->abi == VG_PLUGIN_ABI && P->decode == NULL && P->encoder_open == NULL && P->encode == NULL);
    const char *t = getenv("TMPDIR");
    snprintf(tmpdir, sizeof tmpdir, "%s/vgfs_iso9660_XXXXXX", t && t[0] ? t : "/tmp");
    CHECK(mkdtemp(tmpdir) != NULL);
    have_mkisofs = sh("mkisofs -version > /dev/null 2>&1") == 0;
    have_isoinfo = sh("isoinfo -version > /dev/null 2>&1") == 0 || sh("command -v isoinfo > /dev/null 2>&1") == 0;

    test_basic();
    test_rr_joliet();
    test_hostile();
    test_mkisofs();

    long iters = getenv("ISO9660_FUZZ") ? atol(getenv("ISO9660_FUZZ")) : 3000;
    fprintf(stderr, "fuzz\n");
    img a = build_basic(), b = build_rr_joliet(1), c = build_rr_joliet(0);
    fuzz("basic", a.p, a.nsec * SEC, iters);
    fuzz("rr+joliet", b.p, b.nsec * SEC, iters);
    fuzz("joliet", c.p, c.nsec * SEC, iters);
    if (keep_rj) fuzz("mkisofs -R -J", keep_rj, keep_rj_n, iters);
    if (keep_plain) fuzz("mkisofs -l3", keep_plain, keep_plain_n, iters);
    free(a.p); free(b.p); free(c.p); free(keep_rj); free(keep_plain);

    for (int i = 1; i < argc; ++i) test_real(argv[i]);

    sh("rm -rf '%s'", tmpdir);
    return PTEST_DONE();
}
