/* test_zip.c - the ZIP plugin, version 1: real archives made by Info-ZIP and 7-Zip round-trip bit for bit, members
 * read back as their files, names follow the stated rules, and hostile archives and records are refused without a
 * crash. Extra arguments are real zips to round-trip too (read only), with their record size reported.
 *
 * Needs `zip` and `7z` on PATH. Run it under ASan (VGFS_SANITIZE=ON) for the fuzz loops to mean something.
 */
#define _GNU_SOURCE
#include "ptest.h"

#include <stdarg.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

static const vg_plugin *P;
static char dir[1024];

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static int sh(const char *fmt, ...)
{
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    int r = system(cmd);
    if (r != 0) fprintf(stderr, "  command failed (%d): %s\n", r, cmd);
    return r;
}

static void put_file(const char *rel, const unsigned char *p, size_t n)
{
    char path[2048];
    snprintf(path, sizeof path, "%s/src/%s", dir, rel);
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); exit(2); }
    fwrite(p, 1, n, f);
    fclose(f);
}

static ptest_buf readall(const char *path)
{
    ptest_buf b = { 0 };
    b.p = ptest_slurp(path, &b.n);
    b.cap = b.n;
    return b;
}

/* ---- the plugin's calls over memory ------------------------------------------------------------------------------- */

typedef struct lmember { char *path, *link; uint64_t size; uint32_t kind, where; uint64_t at; size_t nx; } lmember;
typedef struct listing { lmember *m; size_t n, cap; int order_ok, parents_ok; } listing;

static int collect(void *user, const vg_member *m)
{
    listing *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    /* its folder must have come before it */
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
    lmember x = { strdup(m->path), m->link ? strdup(m->link) : NULL, m->size, m->kind, m->where,
                  m->nextents ? m->extents[0].at : 0, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}

static void free_listing(listing *l)
{
    for (size_t i = 0; i < l->n; ++i) { free(l->m[i].path); free(l->m[i].link); }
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

/* encodes [at, at + n) with an encoder already open */
static int enc_range(void *e, uint64_t at, unsigned char *out, size_t n)
{
    char err[256] = "";
    int r = P->encode(e, at, out, n, err, sizeof err);
    if (r != VG_OK) fprintf(stderr, "  encode %llu+%zu: %s\n", (unsigned long long)at, n, err);
    return r;
}

/* the compressed bytes of the archive's deflate streams, from the record's index (STREAM_REC entries of 64 bytes) */
static uint64_t rd64t(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static uint64_t cp_modes[3];
static uint64_t deflated_bytes(const ptest_buf *record, uint64_t *nstreams, uint64_t *ncp)
{
    memset(cp_modes, 0, sizeof cp_modes);
    *nstreams = *ncp = 0;
    /* (a decode that failed leaves no index: a check has already said so) */
    if (record->n < 48 || memcmp(record->p + record->n - 48, "VGZIPRC1", 8) != 0) return 0;
    const unsigned char *t = record->p + record->n - 48;
    uint64_t ns = rd64t(t + 24), at = rd64t(t + 40), sum = 0;
    if (at + ns * 64 + rd64t(t + 32) * 40 + 48 != record->n) return 0;
    for (uint64_t i = 0; i < ns; ++i) sum += rd64t(record->p + at + i * 64 + 8);
    *nstreams = ns;
    *ncp = rd64t(t + 32);
    memset(cp_modes, 0, sizeof cp_modes);
    for (uint64_t i = 0; i < *ncp; ++i) cp_modes[record->p[at + ns * 64 + i * 40 + 32] % 3]++;
    return sum;
}

/* the whole round trip on one archive: decode, sizes, full encode, sequential and random reads */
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
    /* a fresh encoder read front to back in odd-sized pieces: the cursor carries on between calls */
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
    /* reads that start on a checkpoint's first byte and just before it, each from a fresh encoder and from one that
     * has just read elsewhere */
    {
        const unsigned char *t = record->p + record->n - 48;
        uint64_t ns = rd64t(t + 24), ix = rd64t(t + 40), edge_ok = 1;
        for (uint64_t si = 0; si < ns && edge_ok; ++si) {
            const unsigned char *S = record->p + ix + si * 64;
            uint64_t data_at = rd64t(S), cf = rd64t(S + 48), cc = rd64t(S + 56);
            for (uint64_t k = cf; k < cf + cc && edge_ok; ++k) {
                uint64_t at = data_at + rd64t(record->p + ix + ns * 64 + k * 40) / 8;
                for (int fresh = 0; fresh < 2 && edge_ok; ++fresh) {
                    void *f = fresh ? P->encoder_open(&cr, &rr, err, sizeof err) : e;
                    uint64_t lo = at ? at - 1 : at;
                    edge_ok = f && enc_range(f, at, piece, 1) == VG_OK && piece[0] == a[at] &&
                              enc_range(f, lo, piece, 2) == VG_OK && memcmp(piece, a + lo, at + 1 < n ? 2 : 1) == 0;
                    if (fresh && f) P->encoder_close(f);
                }
            }
        }
        CHECK(edge_ok);
        rnd_ok = rnd_ok && edge_ok;
    }
    free(piece);
    free(out);
    P->encoder_close(e);
    return whole && seq && rnd_ok;
}

/* ---- archives made by real tools ---------------------------------------------------------------------------------- */

static const char *SRC_FILES[] = { "text.txt", "random.bin", "zeros.bin", "mixed.bin", "empty", "sub/dir/small.c", NULL };

static void make_sources(void)
{
    sh("rm -rf '%s/src' && mkdir -p '%s/src/sub/dir' '%s/src/emptydir'", dir, dir, dir);
    static const char *words[] = { "the", "deflate", "stream", "record", "token", "archive", "member", "content",
                                   "checkpoint", "header", "block", "literal", "match", "distance", "length", "zip" };
    size_t n = 300000, k = 0;
    unsigned char *t = malloc(n + 64);
    while (k < n) {
        const char *w = words[rnd() % 16];
        size_t L = strlen(w);
        memcpy(t + k, w, L); k += L;
        t[k++] = rnd() % 11 == 0 ? '\n' : ' ';
        if (rnd() % 97 == 0) k += (size_t)snprintf((char *)t + k, 32, "%llu ", (unsigned long long)(rnd() % 100000));
    }
    put_file("text.txt", t, n);
    unsigned char *r = malloc(200000);
    for (size_t i = 0; i < 200000; ++i) r[i] = (unsigned char)rnd();
    put_file("random.bin", r, 200000);
    unsigned char *z = calloc(1, 12u << 20);
    put_file("zeros.bin", z, 12u << 20);
    /* text and noise in turns, so the compressor changes block types */
    size_t mn = 0;
    unsigned char *m = malloc(1u << 20);
    for (int i = 0; i < 16; ++i) {
        if (i & 1) { memcpy(m + mn, r + (size_t)i * 5000, 20000); mn += 20000; }
        else { memcpy(m + mn, t + (size_t)i * 10000, 30000); mn += 30000; }
    }
    put_file("mixed.bin", m, mn);
    put_file("empty", NULL, 0);
    static const char small[] = "int main(void) { return 0; }\n";
    put_file("sub/dir/small.c", (const unsigned char *)small, sizeof small - 1);
    sh("cd '%s/src/sub' && ln -s dir/small.c link", dir);
    free(t); free(r); free(z); free(m);
}

/* the listing has every source file with its bytes, the folders, and (when links) the link */
static void check_members(const char *label, const unsigned char *a, size_t n, const ptest_buf *content, int links,
                          const char *prefix)
{
    char err[256] = "", path[2048];
    listing l;
    int ok = do_list(a, n, &l, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: list: %s\n", label, err); return; }
    CHECK(l.order_ok);
    CHECK(l.parents_ok);
    for (const char **f = SRC_FILES; *f; ++f) {
        snprintf(path, sizeof path, "%s%s", prefix, *f);
        const lmember *m = find_member(&l, path);
        CHECK(m != NULL);
        if (!m) { fprintf(stderr, "  %s: no member %s\n", label, path); continue; }
        char src[2048];
        snprintf(src, sizeof src, "%s/src/%s", dir, *f);
        ptest_buf s = readall(src);
        CHECK(m->kind == VG_FILE && m->size == s.n);
        const unsigned char *base = m->where == VG_IN_CONTENT ? content->p : a;
        size_t bn = m->where == VG_IN_CONTENT ? content->n : n;
        int same = m->size == s.n && (m->nx == 0 || (m->at + m->size <= bn && memcmp(base + m->at, s.p, s.n) == 0));
        CHECK(same);
        if (!same) fprintf(stderr, "  %s: %s does not read back as its file\n", label, path);
        free(s.p);
    }
    if (links >= 0) {
        const lmember *d = find_member(&l, "sub/dir"), *e = find_member(&l, "emptydir");
        CHECK(d && d->kind == VG_DIR);
        CHECK(e && e->kind == VG_DIR);
        if (links) {
            const lmember *k = find_member(&l, "sub/link");
            CHECK(k && k->kind == VG_LINK && k->link && strcmp(k->link, "dir/small.c") == 0 && k->size == 0);
        }
    }
    free_listing(&l);
}

static void tool_archive(const char *label, const char *cmd, int links, const char *prefix)
{
    char zpath[2048];
    snprintf(zpath, sizeof zpath, "%s/%s.zip", dir, label);
    unlink(zpath);
    if (sh("cd '%s/src' && %s '%s' . >/dev/null", dir, cmd, zpath)) { CHECK(0); return; }
    ptest_buf a = readall(zpath), content, record;
    CHECK(a.p != NULL);
    if (!a.p) return;
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r) == 1);
    /* the archives meant to have data descriptors and zip64 records do have them */
    if (strcmp(label, "stream") == 0) CHECK(a.n > 8 && (a.p[6] & 8));
    if (strcmp(label, "zip64") == 0) CHECK(memmem(a.p, a.n, "PK\6\6", 4) && memmem(a.p, a.n, "PK\6\7", 4));
    if (round_trip(label, a.p, a.n, &content, &record, 300)) {
        uint64_t ns, ncp, d = deflated_bytes(&record, &ns, &ncp);
        fprintf(stderr, "  %-6s %9zu bytes, %llu streams, deflated %llu, record %zu (%.1f%%), checkpoints %llu (%llu/%llu/%llu at block/fixed/dynamic)\n",
                label, a.n, (unsigned long long)ns, (unsigned long long)d, record.n, d ? 100.0 * record.n / d : 0.0,
                (unsigned long long)ncp, (unsigned long long)cp_modes[0], (unsigned long long)cp_modes[1], (unsigned long long)cp_modes[2]);
        check_members(label, a.p, a.n, &content, links, prefix);
    }
    free(a.p); free(content.p); free(record.p);
}

/* ---- archives made by hand ---------------------------------------------------------------------------------------- */

typedef struct zspec {
    const char *name; size_t nlen;     /* nlen 0: strlen */
    uint16_t method, flags, made_by;
    uint32_t ext;
    const unsigned char *data; size_t n;
    uint64_t usize;
    int same_local_as;                 /* >= 0: its directory entry names that entry's local header */
    uint64_t cd_csize;                 /* nonzero: the directory's compressed size instead of n */
    int zip64;                         /* the directory gives both sizes and the offset in a zip64 field */
} zspec;

static void w16(ptest_buf *b, unsigned v) { unsigned char x[2] = { (unsigned char)v, (unsigned char)(v >> 8) }; ptest_buf_write(b, x, 2); }
static void w32(ptest_buf *b, uint32_t v) { w16(b, v & 0xffff); w16(b, v >> 16); }

static ptest_buf mkzip(const zspec *e, int ne, uint32_t eocd_count_override, uint32_t cd_at_override)
{
    ptest_buf b = { 0 };
    uint32_t local[64];
    for (int i = 0; i < ne; ++i) {
        size_t nl = e[i].nlen ? e[i].nlen : strlen(e[i].name);
        local[i] = (uint32_t)b.n;
        if (e[i].same_local_as >= 0) continue;
        w32(&b, 0x04034b50); w16(&b, 20); w16(&b, e[i].flags); w16(&b, e[i].method); w16(&b, 0); w16(&b, 0);
        w32(&b, 0); w32(&b, (uint32_t)e[i].n); w32(&b, (uint32_t)e[i].usize); w16(&b, (unsigned)nl); w16(&b, 0);
        ptest_buf_write(&b, e[i].name, nl);
        if (e[i].n) ptest_buf_write(&b, e[i].data, e[i].n);
    }
    uint32_t cd = (uint32_t)b.n;
    for (int i = 0; i < ne; ++i) {
        size_t nl = e[i].nlen ? e[i].nlen : strlen(e[i].name);
        int li = e[i].same_local_as >= 0 ? e[i].same_local_as : i;
        uint64_t cs = e[i].cd_csize ? e[i].cd_csize : e[i].n;
        w32(&b, 0x02014b50); w16(&b, e[i].made_by ? e[i].made_by : 20); w16(&b, 20); w16(&b, e[i].flags); w16(&b, e[i].method);
        w16(&b, 0); w16(&b, 0); w32(&b, 0); w32(&b, e[i].zip64 ? 0xFFFFFFFFu : (uint32_t)cs);
        w32(&b, e[i].zip64 ? 0xFFFFFFFFu : (uint32_t)e[i].usize); w16(&b, (unsigned)nl); w16(&b, e[i].zip64 ? 28 : 0);
        w16(&b, 0); w16(&b, 0); w16(&b, 0);
        w32(&b, e[i].ext); w32(&b, e[i].zip64 ? 0xFFFFFFFFu : local[li]);
        ptest_buf_write(&b, e[i].name, nl);
        if (e[i].zip64) {
            w16(&b, 1); w16(&b, 24);
            w32(&b, (uint32_t)e[i].usize); w32(&b, (uint32_t)(e[i].usize >> 32));
            w32(&b, (uint32_t)cs); w32(&b, (uint32_t)(cs >> 32)); w32(&b, local[li]); w32(&b, 0);
        }
    }
    uint32_t cdn = (uint32_t)b.n - cd;
    w32(&b, 0x06054b50); w16(&b, 0); w16(&b, 0);
    w16(&b, eocd_count_override ? eocd_count_override : (unsigned)ne); w16(&b, eocd_count_override ? eocd_count_override : (unsigned)ne);
    w32(&b, cdn); w32(&b, cd_at_override ? cd_at_override : cd); w16(&b, 0);
    return b;
}

/* deflate bits by hand, lowest first */
typedef struct bw { unsigned char p[65536]; size_t n; uint32_t acc; int nacc; } bw;
static void bput(bw *w, uint32_t v, int n) { w->acc |= v << w->nacc; w->nacc += n; while (w->nacc >= 8) { w->p[w->n++] = (unsigned char)w->acc; w->acc >>= 8; w->nacc -= 8; } }
static void bhuff(bw *w, uint32_t code, int n) { for (int i = n - 1; i >= 0; --i) bput(w, (code >> i) & 1, 1); }
static void bflush(bw *w) { if (w->nacc) bput(w, 0, 8 - w->nacc); }
static void fixed_lit(bw *w, unsigned c) { if (c < 144) bhuff(w, 0x30 + c, 8); else bhuff(w, 0x190 + c - 144, 9); }
static void fixed_eob(bw *w) { bhuff(w, 0, 7); }
static void fixed_string(bw *w, const char *s) { bput(w, 1, 1); bput(w, 1, 2); while (*s) fixed_lit(w, (unsigned char)*s++); fixed_eob(w); bflush(w); }

static int expect_refusal(const char *label, ptest_buf *a, const char *needle, int at_list)
{
    char err[256] = "";
    listing l;
    ptest_buf c, r;
    int lr = do_list(a->p, a->n, &l, err);
    free_listing(&l);
    int refused = at_list ? lr == VG_ERR : (lr == VG_OK && do_decode(a->p, a->n, &c, &r, err) == VG_ERR);
    if (!at_list) { free(c.p); free(r.p); }
    int says = refused && (!needle || strstr(err, needle));
    if (!says) fprintf(stderr, "  %s: expected a refusal (\"%s\"), got rc %d: %s\n", label, needle ? needle : "", lr, err);
    return says;
}

static void crafted(void)
{
    static const unsigned char hi[] = "hi";
    /* names */
    {
        zspec e[] = {
            { "../evil", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "/abs/x", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "a\\b", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "dup", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "dup", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "x", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "x/y", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "dir/", 0, 0, 0, 0, 0, NULL, 0, 0, -1, 0, 0 },
            { "./", 0, 0, 0, 0, 0, NULL, 0, 0, -1, 0, 0 },
            { "c\001d", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "\201ber", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "bad\377", 0, 0, 0x800, 0, 0, hi, 2, 2, -1, 0, 0 },
            { "dup~2", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 0 },
        };
        static const char *want[] = { "%2E%2E", "%2E%2E/evil", "a", "a/b", "abs", "abs/x", "bad%FF", "c%01d", "dir", "dup",
                                      "dup~2", "dup~2~2", "x", "x/y", "x~2", "\303\274ber", NULL };
        ptest_buf a = mkzip(e, (int)(sizeof e / sizeof *e), 0, 0);
        listing l;
        char err[256] = "";
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        size_t i = 0;
        for (; want[i]; ++i) {
            int same = i < l.n && strcmp(l.m[i].path, want[i]) == 0;
            CHECK(same);
            if (!same) fprintf(stderr, "  names: member %zu is \"%s\", expected \"%s\"\n", i, i < l.n ? l.m[i].path : "(none)", want[i]);
        }
        CHECK(l.n == i);
        CHECK(l.order_ok && l.parents_ok);
        const lmember *x2 = find_member(&l, "x~2"), *d = find_member(&l, "dir");
        CHECK(x2 && x2->kind == VG_FILE && x2->size == 2);
        CHECK(d && d->kind == VG_DIR);
        free_listing(&l);
        ptest_buf c, r;
        CHECK(round_trip("names", a.p, a.n, &c, &r, 50));
        CHECK(r.n == 48 && c.n == a.n && memcmp(c.p, a.p, a.n) == 0);   /* stored only: the content is the archive */
        free(a.p); free(c.p); free(r.p);
    }
    /* zip64 fields in the directory, every one of them used, read in their order */
    {
        bw w = { 0 };
        fixed_string(&w, "seventeen bytes!!");
        zspec e[] = { { "s", 0, 0, 0, 0, 0, hi, 2, 2, -1, 0, 1 }, { "d", 0, 8, 0, 0, 0, w.p, w.n, 17, -1, 0, 1 } };
        ptest_buf a = mkzip(e, 2, 0, 0), c, r;
        listing l;
        char err[256] = "";
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        const lmember *d = find_member(&l, "d"), *st = find_member(&l, "s");
        CHECK(d && d->size == 17 && d->where == VG_IN_CONTENT);
        CHECK(st && st->size == 2 && st->where == VG_IN_CONTAINER && st->at + 2 <= a.n && memcmp(a.p + st->at, "hi", 2) == 0);
        uint64_t dat = d ? d->at : UINT64_MAX;
        free_listing(&l);
        CHECK(round_trip("zip64 fields", a.p, a.n, &c, &r, 20));
        CHECK(dat + 17 <= c.n && memcmp(c.p + dat, "seventeen bytes!!", 17) == 0);
        free(a.p); free(c.p); free(r.p);
    }
    /* a deflated symlink: its target is inflated for the listing */
    {
        bw w = { 0 };
        fixed_string(&w, "../target");
        zspec e[] = { { "ln", 0, 8, 0, 0x0314, 0120777u << 16, w.p, w.n, 9, -1, 0, 0 } };
        ptest_buf a = mkzip(e, 1, 0, 0), c, r;
        listing l;
        char err[256] = "";
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        CHECK(l.n == 1 && l.m[0].kind == VG_LINK && l.m[0].link && strcmp(l.m[0].link, "../target") == 0);
        free_listing(&l);
        CHECK(round_trip("deflated link", a.p, a.n, &c, &r, 20));
        free(a.p); free(c.p); free(r.p);
        /* an absolute target is not a link: it is listed as the file it is */
        bw w2 = { 0 };
        fixed_string(&w2, "/etc/passwd");
        zspec e2[] = { { "ln", 0, 8, 0, 0x0314, 0120777u << 16, w2.p, w2.n, 11, -1, 0, 0 } };
        a = mkzip(e2, 1, 0, 0);
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        CHECK(l.n == 1 && l.m[0].kind == VG_FILE && l.m[0].size == 11 && l.m[0].where == VG_IN_CONTENT);
        free_listing(&l);
        free(a.p);
    }
    /* padding bits that are not zero: before a stored block's LEN, and after the last block */
    {
        bw w = { 0 };
        bput(&w, 0, 1); bput(&w, 0, 2); bput(&w, 0x15, 5);           /* a stored block, its 5 padding bits 10101 */
        bput(&w, 3, 16); bput(&w, 0xfffc, 16);
        bput(&w, 'a', 8); bput(&w, 'b', 8); bput(&w, 'c', 8);
        bput(&w, 1, 1); bput(&w, 1, 2); fixed_lit(&w, 'd'); fixed_eob(&w);
        bput(&w, 0x3f, 8 - w.nacc);                                    /* the last padding: all ones */
        zspec e[] = { { "p", 0, 8, 0, 0, 0, w.p, w.n, 4, -1, 0, 0 } };
        ptest_buf a = mkzip(e, 1, 0, 0), c, r;
        CHECK(round_trip("padding", a.p, a.n, &c, &r, 30));
        CHECK(c.n > 35 && memcmp(c.p + 31, "abcd", 4) == 0);
        free(a.p); free(c.p); free(r.p);
    }
    /* bytes after a stream's end, inside its member's compressed size, are kept */
    {
        bw w = { 0 };
        fixed_string(&w, "tail");
        memcpy(w.p + w.n, "GARBAGE", 7);
        zspec e[] = { { "t", 0, 8, 0, 0, 0, w.p, w.n + 7, 4, -1, 0, 0 } };
        ptest_buf a = mkzip(e, 1, 0, 0), c, r;
        CHECK(round_trip("tail", a.p, a.n, &c, &r, 50));
        CHECK(r.n > 7 && memmem(r.p, r.n, "GARBAGE", 7) != NULL);
        free(a.p); free(c.p); free(r.p);
    }
    /* one stream named by two members is one stream; the same start with another size overlaps */
    {
        bw w = { 0 };
        fixed_string(&w, "shared bytes");
        zspec e[] = { { "a", 0, 8, 0, 0, 0, w.p, w.n, 12, -1, 0, 0 }, { "b", 0, 8, 0, 0, 0, w.p, w.n, 12, 0, 0, 0 } };
        ptest_buf a = mkzip(e, 2, 0, 0), c, r;
        listing l;
        char err[256] = "";
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 2 && l.m[0].at == l.m[1].at && l.m[0].where == VG_IN_CONTENT);
        free_listing(&l);
        CHECK(round_trip("shared", a.p, a.n, &c, &r, 20));
        free(a.p); free(c.p); free(r.p);
        e[1].cd_csize = w.n - 1;
        a = mkzip(e, 2, 0, 0);
        CHECK(expect_refusal("overlap", &a, "overlap", 1));
        free(a.p);
    }
    /* one fixed block of 5 MB of zeros: a checkpoint falls between two of its tokens */
    {
        static bw w;
        memset(&w, 0, sizeof w);
        bput(&w, 1, 1); bput(&w, 1, 2);
        fixed_lit(&w, 0);
        for (int i = 0; i < 20000; ++i) { bhuff(&w, 0xC5, 8); bhuff(&w, 0, 5); }   /* length 258, distance 1 */
        fixed_eob(&w); bflush(&w);
        zspec e[] = { { "z", 0, 8, 0, 0, 0, w.p, w.n, 1 + 20000u * 258u, -1, 0, 0 } };
        ptest_buf a = mkzip(e, 1, 0, 0), c, r;
        CHECK(round_trip("long fixed block", a.p, a.n, &c, &r, 100));
        uint64_t ns, ncp;
        deflated_bytes(&r, &ns, &ncp);
        CHECK(cp_modes[1] >= 1);
        int zeros = c.n > 5160001;
        for (size_t i = 0; zeros && i < 5160001; ++i) zeros = c.p[30 + 1 + i] == 0;
        CHECK(zeros);
        free(a.p); free(c.p); free(r.p);
    }
    /* a distance before the stream's start */
    {
        bw w = { 0 };
        bput(&w, 1, 1); bput(&w, 1, 2);
        bhuff(&w, 1, 7); bhuff(&w, 0, 5);   /* length 3, distance 1, with nothing before it */
        fixed_eob(&w); bflush(&w);
        zspec e[] = { { "d", 0, 8, 0, 0, 0, w.p, w.n, 3, -1, 0, 0 } };
        ptest_buf a = mkzip(e, 1, 0, 0);
        CHECK(expect_refusal("distance", &a, "before the stream", 0));
        free(a.p);
    }
    /* an over-subscribed code-length code */
    {
        bw w = { 0 };
        bput(&w, 1, 1); bput(&w, 2, 2);
        bput(&w, 0, 5); bput(&w, 0, 5); bput(&w, 15, 4);
        for (int i = 0; i < 19; ++i) bput(&w, 1, 3);
        bflush(&w);
        zspec e[] = { { "h", 0, 8, 0, 0, 0, w.p, w.n, 1, -1, 0, 0 } };
        ptest_buf a = mkzip(e, 1, 0, 0);
        CHECK(expect_refusal("huffman", &a, "over-subscribed", 0));
        free(a.p);
    }
    /* a stored block whose NLEN is wrong */
    {
        unsigned char s[] = { 1, 2, 0, 0xfc, 0xff, 'h', 'i' };
        zspec e[] = { { "s", 0, 8, 0, 0, 0, s, sizeof s, 2, -1, 0, 0 } };
        ptest_buf a = mkzip(e, 1, 0, 0);
        CHECK(expect_refusal("nlen", &a, "NLEN", 0));
        free(a.p);
        s[3] = 0xfd;   /* now NLEN is ~LEN */
        a = mkzip(e, 1, 0, 0);
        ptest_buf c, r;
        CHECK(round_trip("stored block", a.p, a.n, &c, &r, 10));
        free(a.p); free(c.p); free(r.p);
    }
    /* a zip bomb's declared size, and a real stream bigger than declared */
    {
        bw w = { 0 };
        fixed_string(&w, "x");
        zspec e[] = { { "b", 0, 8, 0, 0, 0, w.p, w.n, 4000000000u, -1, 0, 0 } };
        ptest_buf a = mkzip(e, 1, 0, 0);
        CHECK(expect_refusal("bomb size", &a, "deflate can make", 1));
        free(a.p);
        e[0].usize = 0;
        a = mkzip(e, 1, 0, 0);
        CHECK(expect_refusal("bigger than declared", &a, "past its declared size", 0));
        free(a.p);
    }
    /* encryption, other methods, huge counts, a directory outside the archive */
    {
        zspec e[] = { { "e", 0, 0, 1, 0, 0, hi, 2, 2, -1, 0, 0 } };
        ptest_buf a = mkzip(e, 1, 0, 0);
        CHECK(expect_refusal("encrypted", &a, "encrypted", 1));
        free(a.p);
        e[0].flags = 0; e[0].method = 12;
        a = mkzip(e, 1, 0, 0);
        CHECK(expect_refusal("bzip2", &a, "method 12", 1));
        free(a.p);
        e[0].method = 0;
        a = mkzip(e, 1, 65535, 0);
        CHECK(expect_refusal("count", &a, "counts more", 1));
        free(a.p);
        a = mkzip(e, 1, 0, 0x7fffffff);
        CHECK(expect_refusal("cd offset", &a, NULL, 1));
        free(a.p);
    }
}

/* ---- hostile bytes: random damage to archives and records, under ASan ---------------------------------------------- */

static int count_member(void *user, const vg_member *m) { (void)m; ++*(size_t *)user; return VG_OK; }

static void fuzz(const char *zpath, int rounds)
{
    ptest_buf a = readall(zpath), c0, r0;
    CHECK(a.p != NULL);
    if (!a.p) return;
    char err[256];
    int base = do_decode(a.p, a.n, &c0, &r0, err) == VG_OK;
    CHECK(base);
    if (!base || !r0.n || !c0.n) { free(a.p); free(c0.p); free(r0.p); return; }
    unsigned char *x = malloc(a.n), *y = malloc(r0.n), *out = malloc(a.n + 1);
    int decoded = 0, opened = 0, wrong = 0;
    for (int it = 0; it < rounds; ++it) {
        /* the archive, damaged: whenever decode takes it, encode must give it back exactly */
        memcpy(x, a.p, a.n);
        int flips = 1 + (int)(rnd() % 8);
        for (int f = 0; f < flips; ++f) {
            size_t at = (size_t)(rnd() % a.n);
            if (rnd() % 3 == 0) at = a.n - 1 - (size_t)(rnd() % (a.n < 200 ? a.n : 200));   /* the directory's end */
            x[at] = rnd() % 2 ? (unsigned char)rnd() : (unsigned char)(x[at] ^ (1u << (rnd() % 8)));
        }
        size_t xn = rnd() % 16 == 0 ? (size_t)(rnd() % a.n) : a.n;
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x, xn);
        size_t count = 0;
        P->recognise(&r);
        P->list(&r, count_member, &count, err, sizeof err);
        ptest_buf c, rec;
        if (do_decode(x, xn, &c, &rec, err) == VG_OK) {
            ++decoded;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            if (!e || P->encode(e, 0, out, xn, err, sizeof err) != VG_OK || memcmp(out, x, xn) != 0) ++wrong;
            if (e) P->encoder_close(e);
        }
        free(c.p); free(rec.p);
        /* the record (or the content), damaged: the encoder refuses or gives some bytes, never crashes or hangs */
        memcpy(y, r0.p, r0.n);
        int rf = 1 + (int)(rnd() % 6);
        for (int f = 0; f < rf; ++f) {
            size_t at = rnd() % 2 ? (size_t)(rnd() % r0.n) : r0.n - 1 - (size_t)(rnd() % (r0.n < 400 ? r0.n : 400));
            y[at] = rnd() % 2 ? (unsigned char)rnd() : (unsigned char)(y[at] ^ (1u << (rnd() % 8)));
        }
        size_t yn = rnd() % 16 == 0 ? (size_t)(rnd() % r0.n) : r0.n;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c0.p, rnd() % 16 == 0 ? (size_t)(rnd() % c0.n) : c0.n), rr = ptest_reader(&rm, y, yn);
        uint64_t sz = P->encoded_size(&cr, &rr, err, sizeof err);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        if (e) {
            ++opened;
            for (int k = 0; k < 4 && sz != UINT64_MAX && sz; ++k) {
                uint64_t at = rnd() % sz;
                size_t n = (size_t)(rnd() % 5000) + 1;
                if (n > sz - at) n = (size_t)(sz - at);
                if (n <= a.n + 1) P->encode(e, at, out, n, err, sizeof err);
            }
            P->encoder_close(e);
        }
    }
    CHECK(wrong == 0);
    fprintf(stderr, "  fuzz: %d rounds, %d damaged archives decoded (each encoded back exactly), %d damaged records opened\n",
            rounds, decoded, opened);
    free(x); free(y); free(out); free(a.p); free(c0.p); free(r0.p);
}

/* ---- real archives ------------------------------------------------------------------------------------------------ */

static void real_zip(const char *path)
{
    ptest_buf a = readall(path), content, record;
    CHECK(a.p != NULL);
    if (!a.p) { fprintf(stderr, "  %s does not read\n", path); return; }
    listing l;
    char err[256] = "";
    int lok = do_list(a.p, a.n, &l, err) == VG_OK;
    CHECK(lok);
    if (!lok) fprintf(stderr, "  %s: list: %s\n", path, err);
    CHECK(l.order_ok && l.parents_ok);
    size_t nm = l.n;
    free_listing(&l);
    if (round_trip(path, a.p, a.n, &content, &record, 200)) {
        uint64_t ns, ncp, d = deflated_bytes(&record, &ns, &ncp);
        const char *base = strrchr(path, '/');
        fprintf(stderr, "  real: %s\n        %zu bytes, %zu members, %llu streams, deflated %llu, record %zu (%.1f%% of deflated), checkpoints %llu (%llu/%llu/%llu)\n",
                base ? base + 1 : path, a.n, nm, (unsigned long long)ns, (unsigned long long)d, record.n,
                d ? 100.0 * record.n / d : 0.0, (unsigned long long)ncp, (unsigned long long)cp_modes[0],
                (unsigned long long)cp_modes[1], (unsigned long long)cp_modes[2]);
    }
    free(a.p); free(content.p); free(record.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ZIP", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    const char *tmp = getenv("TMPDIR");
    snprintf(dir, sizeof dir, "%s/vgfs_ptest_zip.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(dir)) { perror(dir); return 2; }
    make_sources();

    tool_archive("zip0", "zip -q -0 -r -y", 1, "");
    tool_archive("zip1", "zip -q -1 -r -y", 1, "");
    tool_archive("zip9", "zip -q -9 -r -y", 1, "");
    tool_archive("zip64", "zip -q -9 -fz -r -y", 1, "");
    tool_archive("7z", "7z a -tzip -mx9 -snl", 1, "");
    /* written to a pipe, zip cannot seek back: every member gets a data descriptor */
    {
        char cmd[512];
        snprintf(cmd, sizeof cmd, "sh -c 'zip -q -9 - text.txt random.bin zeros.bin mixed.bin empty sub/dir/small.c | cat > \"$0\"'");
        tool_archive("stream", cmd, -1, "");
    }
    /* Python's zipfile deflates even what does not shrink, so random.bin's stream is made of stored blocks */
    tool_archive("python", "python3 -I -c 'import os,sys,zipfile; z=zipfile.ZipFile(sys.argv[1],\"w\",zipfile.ZIP_DEFLATED,compresslevel=6); "
                 "[z.write(os.path.join(d,f)) for d,_,fs in sorted(os.walk(sys.argv[2])) for f in sorted(fs)]; z.close()'", -1, "");
    crafted();
    /* bytes before the archive (a self-extractor's stub) move every offset its directory names */
    {
        char zpath[2048], spath[2048];
        snprintf(zpath, sizeof zpath, "%s/zip9.zip", dir);
        snprintf(spath, sizeof spath, "%s/sfx.zip", dir);
        sh("head -c 1000 '%s/src/random.bin' > '%s' && cat '%s' >> '%s'", dir, spath, zpath, spath);
        ptest_buf a = readall(spath), c, r;
        CHECK(a.p && round_trip("sfx", a.p, a.n, &c, &r, 100));
        if (a.p) check_members("sfx", a.p, a.n, &c, 1, "");
        free(a.p); free(c.p); free(r.p);
    }
    {
        char zpath[2048];
        snprintf(zpath, sizeof zpath, "%s/fz.zip", dir);
        sh("cd '%s/src' && zip -q -9 -y '%s' sub/dir/small.c sub/link empty && head -c 6000 text.txt > t6 && zip -q -9 '%s' t6 && "
           "head -c 3000 random.bin > r3 && zip -q -6 '%s' r3", dir, zpath, zpath, zpath);
        fuzz(zpath, getenv("ZIP_FUZZ_ROUNDS") ? atoi(getenv("ZIP_FUZZ_ROUNDS")) : 3000);
    }
    for (int i = 1; i < argc; ++i) real_zip(argv[i]);
    sh("rm -rf '%s'", dir);
    return PTEST_DONE();
}
