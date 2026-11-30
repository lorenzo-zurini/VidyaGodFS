/* test_iso9660.c - the ISO9660 plugin's tests.
 *
 * Images built here record by record (multi-extent and interleaved files, versions, associated, hidden and empty
 * files, Rock Ridge beside Joliet, relocated folders, and hostile records: loops, overruns, absurd sizes and depths);
 * images mkisofs makes from a tree of known files (plain, level 3, Joliet, Rock Ridge, both), whose every file must read
 * back through its extents as the file it was made from; a fuzz loop of byte flips over all of them; and any real disc
 * images named on the command line (a cooked .iso, or a raw 2352-byte-sector .bin read as cooked).
 *
 * Version 2 runs all of version 1's tests again (on a cooked image it must be version 1 exactly), then its own: raw
 * Mode 1 and Mode 2 Form 1 tracks wrapped around every image here, Form 2 and formless files, raw tracks it must not
 * take, a virtual 650 MB track whose one file has a third of a million extents (memory stays linear), a fuzz loop over
 * raw tracks, and each raw real image listed as raw against version 1 over a cooked reading of it.
 *
 * Version 3 runs them all once more, version 1's and version 2's raw ones too, then the raw ones again at a stride of
 * 2448 (each sector followed by 96 bytes of subchannel, as an Alcohol 120% .mdf keeps it), with the tracks it must not
 * take because their stride cannot be told. A real image is read raw at whichever stride it has.
 *
 * Run: vgfs_ptest_iso9660 [image ...]. ISO9660_FUZZ sets the fuzz iterations per image (default 3000). TMPDIR is where
 * the mkisofs images are made (and removed again).
 */
#define _GNU_SOURCE
#include "ptest.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_iso9660;
extern const vg_plugin vg_plugin_iso9660v2;
extern const vg_plugin vg_plugin_iso9660v3;
static const vg_plugin *const P1 = &vg_plugin_iso9660, *const P2 = &vg_plugin_iso9660v2, *const P3 = &vg_plugin_iso9660v3;
static const vg_plugin *P = &vg_plugin_iso9660;   /* the version the shared tests run against */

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

static int run_list_with(const vg_plugin *pl, const vg_reader *r, listing *L, char *err)
{
    memset(L, 0, sizeof *L);
    L->imgsize = r->size;
    err[0] = 0;
    int rc = pl->list(r, collect, L, err, 256);
    if (rc == VG_OK) parents_check(L);
    return rc;
}

static int run_list(const vg_reader *r, listing *L, char *err) { return run_list_with(P, r, L, err); }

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

#define NMK 5
static unsigned char *mk[NMK];
static size_t mk_n[NMK];
static int tree_made;

static void test_mkisofs(void)
{
    if (!have_mkisofs) { fprintf(stderr, "mkisofs: SKIPPED (no mkisofs or genisoimage)\n"); return; }
    char src[600];
    snprintf(src, sizeof src, "%s/src", tmpdir);
    if (!tree_made) { CHECK(make_tree(src) == 0); tree_made = 1; }
    static const struct { const char *tag, *opts; int rr, joliet, plain; } v[] = {
        { "plain", "", 0, 0, 1 },
        { "level3", "-iso-level 3 -D", 0, 0, 1 },
        { "joliet", "-J -D", 0, 1, 0 },
        { "rr", "-R", 1, 0, 0 },
        { "rr_joliet", "-R -J -hidden readme.txt", 1, 1, 0 },
    };
    for (size_t i = 0; i < sizeof v / sizeof *v; ++i) {
        fprintf(stderr, "mkisofs %s\n", v[i].opts[0] ? v[i].opts : "(level 1)");
        size_t n = mk_n[i];
        unsigned char *b = mk[i] ? mk[i] : mk_image(v[i].tag, v[i].opts, &n);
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
        mk[i] = b;
        mk_n[i] = n;
    }
}

/* ---- version 2: raw tracks ----------------------------------------------------------------------------------- */

/* the raw tests' stride (2352, or 2448 with subchannel) and the version they run against */
static unsigned RAW = 2352u;
static const vg_plugin *PR = &vg_plugin_iso9660v2;

static unsigned bcd(unsigned v) { return v / 10 << 4 | v % 10; }

/* raw sector i's sync, header (its address, 150 frames after the start, as a first track's are) and mode */
static void raw_head(unsigned char *o, size_t i, unsigned mode)
{
    static const unsigned char sync[12] = { 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0 };
    size_t f = i + 150;
    memcpy(o, sync, 12);
    o[12] = (unsigned char)bcd((unsigned)(f / 4500));
    o[13] = (unsigned char)bcd((unsigned)(f / 75 % 60));
    o[14] = (unsigned char)bcd((unsigned)(f % 75));
    o[15] = (unsigned char)mode;
}

/* a cooked image as a raw track at the stride RAW: every sector Mode 1 (mode 1) or Mode 2 Form 1 (mode 2), EDC and
 * ECC left zero, and after each sector at a stride of 2448 its 96 bytes of subchannel, a pattern */
static unsigned char *wrap(const unsigned char *c, size_t n, unsigned mode, size_t *rn)
{
    size_t ns = n / SEC;
    unsigned char *r = calloc(ns, RAW);
    for (size_t i = 0; i < ns; ++i) {
        unsigned char *o = r + i * RAW;
        raw_head(o, i, mode);
        for (unsigned k = 2352; k < RAW; ++k) o[k] = (unsigned char)(0x80 | ((i + k) & 0x7F));   /* subchannel */
        if (mode == 1) memcpy(o + 16, c + i * SEC, SEC);
        else { o[18] = o[22] = 0x08; memcpy(o + 24, c + i * SEC, SEC); }
    }
    *rn = ns * RAW;
    return r;
}

/* raw sector i made Form 2 (an XA audio sector), its 2324 bytes of data a pattern of their own */
static void make_form2(unsigned char *r, size_t i)
{
    unsigned char *o = r + i * RAW;
    o[16] = o[20] = 1;
    o[17] = o[21] = 0;
    o[18] = o[22] = 0x24;
    o[19] = o[23] = 0;
    for (unsigned k = 0; k < 2324; ++k) o[24 + k] = (unsigned char)(i * 3 + k * 5);
}

static int same_bytes(const vg_reader *ra, const ment *a, const vg_reader *rb, const ment *b)
{
    if (a->size != b->size) return 0;
    unsigned char *x = member_bytes(ra, a), *y = member_bytes(rb, b);
    int ok = x && y && memcmp(x, y, a->size) == 0;
    free(x);
    free(y);
    return ok;
}

/* version 2 over a raw track against version 1 over the cooked image it wraps: the same members, the same bytes, one
 * extent per sector, no two of them touching */
static void raw_against_cooked(const char *name, const unsigned char *c, size_t n, unsigned mode)
{
    size_t rn;
    unsigned char *r = wrap(c, n, mode, &rn);
    ptest_mem pc, pr;
    vg_reader rc = ptest_reader(&pc, c, n), rr = ptest_reader(&pr, r, rn);
    CHECK(PR->recognise(&rr) == 1 && P1->recognise(&rr) == 0);
    listing L1, L2, L3;
    char e1[256], e2[256], e3[256];
    if (RAW != 2352) {                                                 /* version 2 never takes a 2448 stride */
        CHECK(P2->recognise(&rr) == 0);
        CHECK(run_list_with(P2, &rr, &L3, e3) == VG_ERR && L3.n == 0);
        listing_free(&L3);
    }
    CHECK(run_list_with(P1, &rc, &L1, e1) == VG_OK && !L1.bad);
    CHECK(run_list_with(PR, &rr, &L2, e2) == VG_OK && !L2.bad);
    if (e2[0] || L2.bad) fprintf(stderr, "  %s mode %u: %s %s\n", name, mode, e2, L2.why);
    CHECK(run_list_with(P1, &rr, &L3, e3) == VG_ERR);
    CHECK(L1.n == L2.n);
    size_t files = 0, sectors = 0, bad = 0;
    for (size_t i = 0; i < L1.n && i < L2.n; ++i) {
        const ment *a = &L1.m[i], *b = &L2.m[i];
        int ok = strcmp(a->path, b->path) == 0 && a->kind == b->kind && a->size == b->size &&
                 ((a->link == NULL) == (b->link == NULL)) && (!a->link || strcmp(a->link, b->link) == 0);
        if (ok && a->kind == VG_FILE) {
            ++files;
            size_t want = 0;
            for (size_t k = 0; k < a->nx; ++k) want += (size_t)((a->x[k].n + SEC - 1) / SEC);
            ok = b->nx == want && same_bytes(&rc, a, &rr, b);
            for (size_t k = 0; ok && k < b->nx; ++k) {
                ok = b->x[k].n <= SEC && b->x[k].at % RAW == (mode == 1 ? 16u : 24u);
                if (k) ok = ok && b->x[k - 1].at + b->x[k - 1].n != b->x[k].at;
            }
            sectors += b->nx;
        }
        if (!ok && bad++ < 3) fprintf(stderr, "  %s mode %u: \"%s\" differs\n", name, mode, a->path);
    }
    CHECK(bad == 0);
    fprintf(stderr, "  raw %u %-12s mode %u: %zu members, %zu files on %zu sectors, the same bytes as cooked\n", RAW, name, mode, L2.n, files, sectors);
    listing_free(&L1);
    listing_free(&L2);
    listing_free(&L3);
    free(r);
}

/* on a 2352-byte track version 3 is version 2: the same listing, extent for extent */
static void v3_is_v2(const char *name, const unsigned char *c, size_t n, unsigned mode)
{
    unsigned keep = RAW;
    RAW = 2352;
    size_t rn;
    unsigned char *r = wrap(c, n, mode, &rn);
    RAW = keep;
    ptest_mem pr;
    vg_reader rr = ptest_reader(&pr, r, rn);
    listing L2, L3;
    char e2[256], e3[256];
    int r2 = run_list_with(P2, &rr, &L2, e2), r3 = run_list_with(P3, &rr, &L3, e3);
    int ok = r2 == VG_OK && r3 == VG_OK && L2.n == L3.n && P2->recognise(&rr) == 1 && P3->recognise(&rr) == 1;
    for (size_t i = 0; ok && i < L2.n; ++i) {
        const ment *a = &L2.m[i], *b = &L3.m[i];
        ok = strcmp(a->path, b->path) == 0 && a->kind == b->kind && a->size == b->size && a->nx == b->nx &&
             (!a->nx || memcmp(a->x, b->x, a->nx * sizeof *a->x) == 0);
    }
    CHECK(ok);
    if (!ok) fprintf(stderr, "  %s mode %u: version 3 differs from version 2 on a 2352-byte track\n", name, mode);
    listing_free(&L2);
    listing_free(&L3);
    free(r);
}

/* on a cooked image version 2 is version 1: the same listing, extent for extent */
static void cooked_same(const char *name, const unsigned char *c, size_t n)
{
    ptest_mem pc;
    vg_reader rc = ptest_reader(&pc, c, n);
    listing L1, L2;
    char e1[256], e2[256];
    int r1 = run_list_with(P1, &rc, &L1, e1), r2 = run_list_with(PR, &rc, &L2, e2);
    int ok = r1 == r2 && strcmp(e1, e2) == 0 && L1.n == L2.n && P1->recognise(&rc) == PR->recognise(&rc);
    for (size_t i = 0; ok && i < L1.n; ++i) {
        const ment *a = &L1.m[i], *b = &L2.m[i];
        ok = strcmp(a->path, b->path) == 0 && a->kind == b->kind && a->size == b->size && a->nx == b->nx &&
             (!a->nx || memcmp(a->x, b->x, a->nx * sizeof *a->x) == 0);
    }
    CHECK(ok);
    if (!ok) fprintf(stderr, "  %s: version 2 differs from version 1 on the cooked image\n", name);
    listing_free(&L1);
    listing_free(&L2);
}

static void test_raw_form2(void)
{
    fprintf(stderr, "raw %u Mode 2: Form 2 and formless files, damaged sectors, strides\n", RAW);
    img m = build_basic();
    size_t rn;
    unsigned char *r = wrap(m.p, m.nsec * SEC, 2, &rn);
    make_form2(r, 30); make_form2(r, 31); make_form2(r, 33); make_form2(r, 40);   /* every sector of BIG.DAT */
    make_form2(r, 47);                                                              /* one of INTER.DAT's six */
    r[62 * RAW + 20] ^= 0x55;                                                       /* A.TXT's sector: formless */
    ptest_mem pm;
    vg_reader rr = ptest_reader(&pm, r, rn);
    CHECK(PR->recognise(&rr) == 1);
    listing L;
    char err[256];
    CHECK(run_list_with(PR, &rr, &L, err) == VG_OK && !L.bad);
    if (err[0] || L.bad) fprintf(stderr, "  %s %s\n", err, L.why);
    ment *e = find(&L, "BIG.DAT");
    static const unsigned big[] = { 30, 31, 33, 40 };
    CHECK(e && e->size == 4 * 2336 && e->nx == 4);
    for (unsigned k = 0; e && k < 4 && k < e->nx; ++k) CHECK(e->x[k].at == big[k] * RAW + 16 && e->x[k].n == 2336);
    e = find(&L, "INTER.DAT");
    static const unsigned inter[] = { 44, 45, 47, 48, 50, 51 };
    CHECK(e && e->size == 6 * 2336 && e->nx == 6);
    for (unsigned k = 0; e && k < 6 && k < e->nx; ++k) CHECK(e->x[k].at == inter[k] * RAW + 16 && e->x[k].n == 2336);
    e = find(&L, "A.TXT");
    CHECK(e && e->size == 2336 && e->nx == 1 && e->x[0].at == 62 * RAW + 16);
    e = find(&L, "FOO.TXT");                                                        /* untouched: Form 1 data */
    CHECK(e && e->size == 7 && e->nx == 1 && e->x[0].at == 64 * RAW + 24 && memcmp(r + e->x[0].at, m.p + 64 * SEC, 7) == 0);
    listing_free(&L);

    /* a file on a sector with no sync pattern, or with mode 3; a folder on a Form 2 sector */
    unsigned char save = r[64 * RAW + 5];
    r[64 * RAW + 5] = 0;
    CHECK(run_list_with(PR, &rr, &L, err) == VG_ERR && L.n == 0 && strstr(err, "raw sector 64"));
    listing_free(&L);
    r[64 * RAW + 5] = save;
    r[64 * RAW + 15] = 3;
    CHECK(run_list_with(PR, &rr, &L, err) == VG_ERR && strstr(err, "raw sector 64"));
    listing_free(&L);
    r[64 * RAW + 15] = 2;
    CHECK(run_list_with(PR, &rr, &L, err) == VG_OK);
    listing_free(&L);
    make_form2(r, 21);                                                              /* the folder A */
    CHECK(run_list_with(PR, &rr, &L, err) == VG_ERR && strstr(err, "do not read"));
    listing_free(&L);
    free(r);

    /* tracks version 2 must not take as raw */
    r = wrap(m.p, m.nsec * SEC, 1, &rn);
    rr = ptest_reader(&pm, r, rn);
    CHECK(PR->recognise(&rr) == 1);
    rr = ptest_reader(&pm, r, rn - 1);
    CHECK(PR->recognise(&rr) == 0);
    rr = ptest_reader(&pm, r, rn);
    r[5 * RAW + 3] = 0;                                                             /* sector 5 without sync */
    CHECK(PR->recognise(&rr) == 0);
    CHECK(run_list_with(PR, &rr, &L, err) == VG_ERR && strstr(err, "not an ISO 9660 image"));
    listing_free(&L);
    r[5 * RAW + 3] = 0xFF;
    r[16 * RAW + 14] = 0x7A;                                                        /* frame 7A is not BCD */
    CHECK(PR->recognise(&rr) == 0);
    r[16 * RAW + 14] = 0x75;                                                        /* frame 75 is past 74 */
    CHECK(PR->recognise(&rr) == 0);
    raw_head(r + 16 * RAW, 16, 1);
    CHECK(PR->recognise(&rr) == 1);
    r[16 * RAW + 15] = 3;
    CHECK(PR->recognise(&rr) == 0);
    r[16 * RAW + 15] = 1;
    r[17 * RAW + 15] = 2;                                                           /* the terminator, Mode 2 formless */
    r[17 * RAW + 16] = 1;
    CHECK(PR->recognise(&rr) == 0);
    free(r);

    /* version 3's stride: the sync pattern again at exactly one of 2352 and 2448 */
    static const unsigned char sync[12] = { 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0 };
    r = wrap(m.p, m.nsec * SEC, 1, &rn);
    rr = ptest_reader(&pm, r, rn);
    CHECK(P3->recognise(&rr) == 1);
    unsigned other = RAW == 2352 ? 2448 : 2352;
    memcpy(r + other, sync, 12);                                                    /* at both: which is it? */
    CHECK(P3->recognise(&rr) == 0);
    CHECK(run_list_with(P3, &rr, &L, err) == VG_ERR && strstr(err, "not an ISO 9660 image"));
    listing_free(&L);
    if (RAW == 2352) CHECK(P2->recognise(&rr) == 1);                              /* version 2 does not look there */
    memset(r + other, 0x11, 12);
    CHECK(P3->recognise(&rr) == 1);
    r[RAW + 4] = 0;                                                                 /* at neither */
    CHECK(P3->recognise(&rr) == 0);
    r[RAW + 4] = 0xFF;
    r[1] = 0;                                                                       /* not at byte 0 */
    CHECK(P3->recognise(&rr) == 0);
    r[1] = 0xFF;
    rr = ptest_reader(&pm, r, rn - RAW / 2);                                        /* not a whole number of sectors */
    CHECK(P3->recognise(&rr) == 0);
    free(r);
    free(m.p);
}

/* A virtual raw track of any size, made as it is read: Mode 1 sectors, the first 24 from a small cooked image, the
 * rest zeros. One file ALL.DAT covers every sector from 20 on. */
typedef struct { unsigned char cooked[24 * SEC]; uint64_t nsec; } vtrack;

static int vt_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    vtrack *v = ctx;
    unsigned char *o = buf;
    while (n) {
        uint64_t sec = at / RAW;
        size_t in = (size_t)(at % RAW), l = RAW - in < n ? RAW - in : n;
        unsigned char s[2448];
        memset(s, 0, sizeof s);
        raw_head(s, (size_t)sec, 1);
        if (sec < 24) memcpy(s + 16, v->cooked + sec * SEC, SEC);
        memcpy(o, s + in, l);
        o += l; at += l; n -= l;
    }
    return VG_OK;
}

typedef struct { size_t members, extents; int ok; } vcount;

static int vt_member(void *u, const vg_member *m)
{
    vcount *c = u;
    ++c->members;
    if (m->kind != VG_FILE || strcmp(m->path, "ALL.DAT") != 0) { c->ok = 0; return VG_OK; }
    c->extents = m->nextents;
    for (size_t i = 0; i < m->nextents; ++i)
        if (m->extents[i].at != (20 + i) * RAW + 16 || m->extents[i].n != SEC) { c->ok = 0; break; }
    return VG_OK;
}

static long maxrss_kb(void) { struct rusage u; getrusage(RUSAGE_SELF, &u); return u.ru_maxrss; }

static void test_raw_big(void)
{
    fprintf(stderr, "raw %u: a virtual 650 MB track with one file on every sector\n", RAW);
    vtrack *v = calloc(1, sizeof *v);
    img m = { v->cooked, 24 };
    vdesc(&m, 16, 1, 18, 1, 0);
    vterm(&m, 17);
    v->nsec = 330000;
    dirw r = dw_begin(&m, 18, 1, 18, 1, NULL, 0);
    dw_add(&r, 20, (uint32_t)((v->nsec - 20) * SEC), 0, "ALL.DAT;1", NULL, 0);
    vg_reader rd = { v, v->nsec * RAW, vt_read };
    long before = maxrss_kb();
    CHECK(PR->recognise(&rd) == 1);
    vcount c = { 0, 0, 1 };
    char err[256] = "";
    CHECK(PR->list(&rd, vt_member, &c, err, sizeof err) == VG_OK);
    long grew = maxrss_kb() - before;
    CHECK(c.ok && c.members == 1 && c.extents == v->nsec - 20);
    fprintf(stderr, "  %zu extents, the peak memory grew by %ld KiB\n", c.extents, grew);
    CHECK(grew < 64 * 1024);
    /* past a CD's last address: not a raw track, and nothing of it is read */
    rd.size = (uint64_t)450001 * RAW;
    CHECK(PR->recognise(&rd) == 0);
    rd.size = (uint64_t)450000 * RAW;
    CHECK(PR->recognise(&rd) == 1);
    free(v);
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

typedef struct { int fd; uint64_t size; int raw; unsigned off, stride; } freader;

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
            src = at / SEC * f->stride + f->off + in;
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
    freader f = { open(path, O_RDONLY), 0, 0, 0, 0 };
    CHECK(f.fd >= 0);
    if (f.fd < 0) return;
    struct stat st;
    fstat(f.fd, &st);
    f.size = (uint64_t)st.st_size;
    unsigned char h[16];
    static const unsigned char sync[12] = { 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0 };
    /* raw when the sync pattern is at 0 and again one stride on (2448: with subchannel), the size a whole number */
    unsigned char h1[12], h2[12];
    int s0 = pread(f.fd, h, 16, 0) == 16 && memcmp(h, sync, 12) == 0;
    int s1 = pread(f.fd, h1, 12, 2352) == 12 && memcmp(h1, sync, 12) == 0;
    int s2 = pread(f.fd, h2, 12, 2448) == 12 && memcmp(h2, sync, 12) == 0;
    unsigned stride = s0 && s1 && !s2 ? 2352 : s0 && s2 && !s1 ? 2448 : 0;
    if (stride && f.size % stride == 0 && pread(f.fd, h, 16, 16 * (off_t)stride) == 16 && memcmp(h, sync, 12) == 0) {
        f.raw = 1;
        f.stride = stride;
        f.off = h[15] == 2 ? 24 : 16;
        f.size = f.size / stride * SEC;
        fprintf(stderr, "  raw sectors of %u bytes, mode %u, read as cooked\n", stride, h[15]);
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
    if (f.raw) {
        unlink(cooked);
        /* version 2 over the raw track itself: the same members as version 1 over the cooked reading, every file's
         * bytes the same, its extents ranges of the raw track */
        freader g = { f.fd, (uint64_t)st.st_size, 0, 0, 0 };
        vg_reader rr = { &g, g.size, fr_read };
        CHECK(P1->recognise(&rr) == 0);
        CHECK(P2->recognise(&rr) == (f.stride == 2352));
        for (int v = 2; v <= 3; ++v) {
            const vg_plugin *pl = v == 2 ? P2 : P3;
            if (v == 2 && f.stride != 2352) continue;
            CHECK(pl->recognise(&rr) == 1);
            listing L2;
            char e2[256];
            CHECK(run_list_with(pl, &rr, &L2, e2) == VG_OK && !L2.bad);
            if (e2[0] || L2.bad) fprintf(stderr, "  version %d: %s %s\n", v, e2, L2.why);
            size_t same = 0, extents = 0;
            for (size_t i = 0; i < L.n && i < L2.n; ++i) {
                const ment *a = &L.m[i], *b = &L2.m[i];
                if (strcmp(a->path, b->path) || a->kind != b->kind || a->size != b->size) continue;
                if (a->kind == VG_FILE && !same_bytes(&r, a, &rr, b)) continue;
                extents += b->nx;
                ++same;
            }
            fprintf(stderr, "  version %d raw: %zu members, %zu the same as cooked (every byte), %zu extents\n", v, L2.n, same, extents);
            CHECK(L2.n == L.n && same == L.n);
            listing_free(&L2);
        }
    }
    listing_free(&L);
    close(f.fd);
}

int main(int argc, char **argv)
{
    (void)ptest_writer;   /* ptest.h's writer is for coded formats; this one has none */
    CHECK(vg_plugin_find("ISO9660", 1) == P);
    CHECK(P->abi == VG_PLUGIN_ABI && P->decode == NULL && P->encoder_open == NULL && P->encode == NULL);
    CHECK(vg_plugin_find("ISO9660", 2) == P2 && P2->abi == VG_PLUGIN_ABI && P2->decode == NULL && P2->encode == NULL && P2->nsides == 0);
    CHECK(vg_plugin_find("ISO9660", 3) == P3 && P3->abi == VG_PLUGIN_ABI && P3->decode == NULL && P3->encode == NULL && P3->nsides == 0);
    const char *t = getenv("TMPDIR");
    snprintf(tmpdir, sizeof tmpdir, "%s/vgfs_iso9660_XXXXXX", t && t[0] ? t : "/tmp");
    CHECK(mkdtemp(tmpdir) != NULL);
    have_mkisofs = sh("mkisofs -version > /dev/null 2>&1") == 0;
    have_isoinfo = sh("isoinfo -version > /dev/null 2>&1") == 0 || sh("command -v isoinfo > /dev/null 2>&1") == 0;

    long iters = getenv("ISO9660_FUZZ") ? atol(getenv("ISO9660_FUZZ")) : 3000;
    /* the raw tests' versions and strides */
    static const struct { const vg_plugin *pl; unsigned stride; } rawcfg[] = { { &vg_plugin_iso9660v2, 2352 }, { &vg_plugin_iso9660v3, 2352 }, { &vg_plugin_iso9660v3, 2448 } };
    for (int k = 0; k < 3; ++k) {   /* first, so that the memory peak is theirs */
        PR = rawcfg[k].pl;
        RAW = rawcfg[k].stride;
        test_raw_big();
    }
    for (int v = 1; v <= 3; ++v) {
        P = v == 1 ? P1 : v == 2 ? P2 : P3;
        fprintf(stderr, "==== version %d: the shared tests\n", v);
        test_basic();
        test_rr_joliet();
        test_hostile();
        test_mkisofs();
        fprintf(stderr, "fuzz\n");
        img a = build_basic(), b = build_rr_joliet(1), c = build_rr_joliet(0);
        fuzz("basic", a.p, a.nsec * SEC, iters);
        fuzz("rr+joliet", b.p, b.nsec * SEC, iters);
        fuzz("joliet", c.p, c.nsec * SEC, iters);
        if (mk[4]) fuzz("mkisofs -R -J", mk[4], mk_n[4], iters);
        if (mk[1]) fuzz("mkisofs -l3", mk[1], mk_n[1], iters);
        free(a.p); free(b.p); free(c.p);
    }

    for (int k = 0; k < 3; ++k) {
        PR = rawcfg[k].pl;
        RAW = rawcfg[k].stride;
        fprintf(stderr, "==== version %u: raw tracks of %u-byte sectors\n", PR->version, RAW);
        img a = build_basic(), b = build_rr_joliet(1), c = build_rr_joliet(0);
        const unsigned char *im[3 + NMK] = { a.p, b.p, c.p };
        size_t in[3 + NMK] = { a.nsec * SEC, b.nsec * SEC, c.nsec * SEC };
        const char *nm[3 + NMK] = { "basic", "rr+joliet", "joliet", "mk plain", "mk level3", "mk joliet", "mk rr", "mk rr+joliet" };
        for (int i = 0; i < NMK; ++i) { im[3 + i] = mk[i]; in[3 + i] = mk_n[i]; }
        for (int i = 0; i < 3 + NMK; ++i) {
            if (!im[i]) continue;
            cooked_same(nm[i], im[i], in[i]);
            raw_against_cooked(nm[i], im[i], in[i], 1);
            raw_against_cooked(nm[i], im[i], in[i], 2);
            if (PR == P3 && RAW == 2352) { v3_is_v2(nm[i], im[i], in[i], 1); v3_is_v2(nm[i], im[i], in[i], 2); }
        }
        test_raw_form2();

        if (RAW == 2352) {
            /* An image that reads both ways: a raw track with a cooked primary descriptor planted in sector 13's ECC
             * bytes and a terminator in sector 14's data. It is taken as cooked, as version 1 takes it (and refused,
             * since its cooked root record runs into sector 14's header), never as the raw track it also is. */
            size_t pn;
            unsigned char *pg = wrap(a.p, a.nsec * SEC, 1, &pn);
            unsigned char *pvd = pg + 16 * SEC, *term = pg + 17 * SEC;
            pvd[0] = 1; memcpy(pvd + 1, "CD001", 5); pvd[6] = 1;
            pvd[128] = 0; pvd[129] = 8; pvd[156] = 34;
            term[0] = 255; memcpy(term + 1, "CD001", 5); term[6] = 1;
            ptest_mem pp;
            vg_reader rp = ptest_reader(&pp, pg, pn);
            CHECK(P1->recognise(&rp) == 1 && PR->recognise(&rp) == 1);
            listing LP;
            char ep[256];
            CHECK(run_list_with(PR, &rp, &LP, ep) == VG_ERR);
            listing_free(&LP);
            cooked_same("both ways", pg, pn);
            free(pg);
        }
        P = PR;
        fprintf(stderr, "fuzz raw\n");
        size_t rn;
        unsigned char *r = wrap(a.p, a.nsec * SEC, 2, &rn);
        make_form2(r, 30); make_form2(r, 31); make_form2(r, 33); make_form2(r, 40); make_form2(r, 47);
        fuzz("raw form 2", r, rn, iters);
        free(r);
        if (mk[4]) {
            r = wrap(mk[4], mk_n[4], 1, &rn);
            fuzz("raw mk -R -J", r, rn, iters);
            free(r);
            r = wrap(mk[4], mk_n[4], 2, &rn);
            fuzz("raw2 mk -R -J", r, rn, iters);
            free(r);
        }
        free(a.p); free(b.p); free(c.p);
    }
    for (int i = 0; i < NMK; ++i) free(mk[i]);

    P = P1;
    for (int i = 1; i < argc; ++i) test_real(argv[i]);

    sh("rm -rf '%s'", tmpdir);
    return PTEST_DONE();
}
