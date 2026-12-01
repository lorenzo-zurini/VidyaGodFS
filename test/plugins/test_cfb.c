/* test_cfb.c - the CFB plugin, version 1: compound files made here (version 3 with 512-byte sectors, version 4 with
 * 4096, a DIFAT chain, storages inside storages, big and mini streams, chains out of order, junk in free sectors and
 * after streams, an orphan entry, a partial last sector, Windows Installer names) round-trip bit for bit; their streams
 * read back from the content; a stream whose chain does not read (past the end, cross-linked, a mini chain out of the
 * mini stream) is no member and its bytes are kept (a fallback, counted); names follow the stated rules; the record of a
 * clean file is small. Hostile files and records are refused without a crash.
 *
 * Extra arguments are real compound files to round-trip too (read only), with their record sizes and speeds reported.
 * Run it under ASan (VGFS_SANITIZE=ON) for the fuzz loops to mean something.
 */
#include "ptest.h"

#include <zlib.h>

#include <stdint.h>
#include <time.h>

static const vg_plugin *P;

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static uint32_t g32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void p16(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void p64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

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
    for (const char *c = m->path; *c; ++c) if ((unsigned char)*c < 0x20 || *c == '\\') l->order_ok = 0;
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

/* decode, then encode whole, front to back in odd pieces, and at random places: all of it the file's bytes */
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
    if (!whole) fprintf(stderr, "  %s: the whole file is not made again\n", label);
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

/* the record's trailer: member streams and broken ones */
static void record_counts(const ptest_buf *r, uint32_t *members, uint32_t *broken)
{
    *members = *broken = UINT32_MAX;
    if (r->n < 80 || memcmp(r->p + r->n - 80, "VGCFBRC1", 8) != 0) return;
    *members = g32(r->p + r->n - 16);
    *broken = g32(r->p + r->n - 12);
}

/* the record's META, inflated (NULL when it does not) */
static unsigned char *record_meta(const ptest_buf *r, size_t *n)
{
    if (r->n < 80) return NULL;
    const unsigned char *t = r->p + r->n - 80;
    uint64_t lit = g32(t + 32), meta = g32(t + 40), metaz = g32(t + 48);
    unsigned char *m = malloc(meta ? meta : 1);
    uLongf mn = (uLongf)meta;
    if (!m || lit + metaz > r->n || uncompress(m, &mn, r->p + lit, (uLong)metaz) != Z_OK || mn != meta) { free(m); return NULL; }
    *n = (size_t)meta;
    return m;
}

/* ---- compound files made here ------------------------------------------------------------------------------------- */

#define FREESECT 0xFFFFFFFFu
#define ENDCHAIN 0xFFFFFFFEu
#define FATSECT 0xFFFFFFFDu
#define DIFSECT 0xFFFFFFFCu
#define NOSTREAM 0xFFFFFFFFu

typedef struct sent {
    uint16_t name[32];
    int nlen;
    int type;                  /* 1 storage, 2 stream */
    int parent;                /* the storage's index in the spec, -1 the root */
    const unsigned char *data;
    uint64_t n;
    int orphan;                /* not linked into the tree */
    uint32_t start;            /* (made) */
} sent;

enum {
    F_V4 = 1,                  /* version 4: 4096-byte sectors */
    F_JUNK_SLACK = 2,          /* the bytes after a stream's end in its last sector or mini sector are not zero */
    F_FREE_JUNK = 4,           /* free sectors (full of junk) among the others */
    F_REVERSE = 8,             /* big streams' chains run backwards through their sectors */
    F_MSI = 16,                /* the root's CLSID is MSI's */
    F_META_FIRST = 32          /* FAT and directory before the streams (else after) */
};

static void ascii_name(sent *e, const char *s)
{
    e->nlen = 0;
    while (*s && e->nlen < 31) e->name[e->nlen++] = (unsigned char)*s++;
}

static int m64(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    if (c >= 'a' && c <= 'z') return c - 'a' + 36;
    return c == '.' ? 62 : c == '_' ? 63 : -1;
}

/* MSI's stream name coding (a leading '!' is a table's 0x4840) */
static void msi_name(sent *e, const char *s)
{
    e->nlen = 0;
    if (*s == '!') { e->name[e->nlen++] = 0x4840; ++s; }
    while (*s && e->nlen < 31) {
        int a = m64((unsigned char)*s);
        if (a < 0) { e->name[e->nlen++] = (unsigned char)*s++; continue; }
        int b = s[1] ? m64((unsigned char)s[1]) : -1;
        if (b >= 0) { e->name[e->nlen++] = (uint16_t)(0x3800 + a + (b << 6)); s += 2; }
        else { e->name[e->nlen++] = (uint16_t)(0x4800 + a); s += 1; }
    }
}

typedef struct mk {
    uint32_t S;
    unsigned char *sec;        /* sectors, S bytes each */
    uint32_t *fat;
    size_t nsec, cap;
} mk;

static uint32_t mk_alloc(mk *m, uint32_t fatv)
{
    if (m->nsec == m->cap) {
        m->cap = m->cap ? m->cap * 2 : 64;
        m->sec = realloc(m->sec, m->cap * m->S);
        m->fat = realloc(m->fat, m->cap * sizeof *m->fat);
    }
    memset(m->sec + m->nsec * m->S, 0, m->S);
    m->fat[m->nsec] = fatv;
    return (uint32_t)m->nsec++;
}

static void fill_junk(unsigned char *p, size_t n, uint64_t seed)
{
    for (size_t i = 0; i < n; ++i) { seed = seed * 6364136223846793005ull + 1442695040888963407ull; p[i] = (unsigned char)(seed >> 56) | 1; }
}

/* a chain of k sectors holding bytes (k sectors allocated now); its first sector */
static uint32_t mk_chain(mk *m, const unsigned char *d, uint64_t n, int reverse, int junk)
{
    uint32_t S = m->S, k = (uint32_t)((n + S - 1) / S);
    if (!k) return ENDCHAIN;
    uint32_t first = (uint32_t)m->nsec;
    for (uint32_t i = 0; i < k; ++i) mk_alloc(m, FREESECT);
    /* the i-th sector of the chain is first + (reverse ? k - 1 - i : i) */
    for (uint32_t i = 0; i < k; ++i) {
        uint32_t s = first + (reverse ? k - 1 - i : i);
        uint64_t len = n - (uint64_t)i * S < S ? n - (uint64_t)i * S : S;
        memcpy(m->sec + (size_t)s * S, d + (size_t)i * S, (size_t)len);
        if (junk && len < S) fill_junk(m->sec + (size_t)s * S + len, S - len, n);
        m->fat[s] = i + 1 < k ? first + (reverse ? k - 2 - i : i + 1) : ENDCHAIN;
    }
    return reverse ? first + k - 1 : first;
}

/* a balanced tree over kids[lo, hi) (their entry numbers): its root's entry number, or NOSTREAM; left and right set */
static uint32_t balance(unsigned char *dir, const int *kids, int lo, int hi)
{
    if (lo >= hi) return NOSTREAM;
    int mid = (lo + hi) / 2;
    unsigned char *d = dir + 128 * (size_t)kids[mid];
    p32(d + 68, balance(dir, kids, lo, mid));
    p32(d + 72, balance(dir, kids, mid + 1, hi));
    return (uint32_t)kids[mid];
}

static void link_tree(sent *ents, int ne, unsigned char *dir)
{
    /* each storage's children (entry number = spec index + 1): a balanced tree through left and right */
    int *kids = malloc(sizeof *kids * (size_t)(ne + 1));
    for (int s = -1; s < ne; ++s) {
        if (s >= 0 && ents[s].type != 1) continue;
        int nk = 0;
        for (int i = 0; i < ne; ++i) if (ents[i].parent == s && !ents[i].orphan) kids[nk++] = i + 1;
        p32(dir + 128 * (size_t)(s + 1) + 76, balance(dir, kids, 0, nk));
    }
    free(kids);
}

static ptest_buf make_cfb(sent *ents, int ne, int flags, int extra_free)
{
    mk m = { (flags & F_V4) ? 4096u : 512u, NULL, NULL, 0, 0 };
    uint32_t S = m.S;
    /* the mini stream: small streams in mini sectors */
    unsigned char *mini = NULL;
    uint32_t *mfat = NULL, nmini = 0;
    for (int i = 0; i < ne; ++i) {
        sent *e = &ents[i];
        if (e->type != 2 || e->n >= 4096 || !e->n) continue;
        uint32_t k = (uint32_t)((e->n + 63) / 64);
        mini = realloc(mini, (size_t)(nmini + k) * 64);
        mfat = realloc(mfat, (size_t)(nmini + k) * sizeof *mfat);
        memset(mini + (size_t)nmini * 64, 0, (size_t)k * 64);
        memcpy(mini + (size_t)nmini * 64, e->data, (size_t)e->n);
        if ((flags & F_JUNK_SLACK) && e->n % 64) fill_junk(mini + (size_t)nmini * 64 + e->n, 64 - e->n % 64, e->n);
        for (uint32_t j = 0; j < k; ++j) mfat[nmini + j] = j + 1 < k ? nmini + j + 1 : ENDCHAIN;
        e->start = nmini;
        nmini += k;
    }
    size_t dir_n = (size_t)(ne + 1) * 128;
    dir_n = (dir_n + S - 1) / S * S;
    unsigned char *dir = calloc(1, dir_n);
    uint32_t dirstart = 0, mfstart = ENDCHAIN, nmfs = 0, ministart = ENDCHAIN;
    int meta_first = (flags & F_META_FIRST) != 0;
    if (meta_first) { dirstart = (uint32_t)m.nsec; for (size_t i = 0; i < dir_n / S; ++i) mk_alloc(&m, i + 1 < dir_n / S ? (uint32_t)m.nsec + 1 : ENDCHAIN); }
    for (int i = 0; i < ne; ++i) {
        sent *e = &ents[i];
        if (e->type == 2 && e->n >= 4096) e->start = mk_chain(&m, e->data, e->n, (flags & F_REVERSE) != 0, (flags & F_JUNK_SLACK) != 0);
        if ((flags & F_FREE_JUNK) && i % 2 == 0) { uint32_t f = mk_alloc(&m, FREESECT); fill_junk(m.sec + (size_t)f * S, S, (uint64_t)i * 77 + 1); }
    }
    if (nmini) ministart = mk_chain(&m, mini, (uint64_t)nmini * 64, 0, 0);
    if (nmini) {
        size_t mf_n = ((size_t)nmini * 4 + S - 1) / S * S;
        unsigned char *mf = malloc(mf_n);
        memset(mf, 0xFF, mf_n);
        for (uint32_t j = 0; j < nmini; ++j) p32(mf + 4 * j, mfat[j]);
        mfstart = mk_chain(&m, mf, mf_n, 0, 0);
        nmfs = (uint32_t)(mf_n / S);
        free(mf);
    }
    if (!meta_first) { dirstart = (uint32_t)m.nsec; for (size_t i = 0; i < dir_n / S; ++i) mk_alloc(&m, i + 1 < dir_n / S ? (uint32_t)m.nsec + 1 : ENDCHAIN); }
    for (int i = 0; i < extra_free; ++i) { uint32_t f = mk_alloc(&m, FREESECT); fill_junk(m.sec + (size_t)f * S, S, (uint64_t)i + 99); }
    /* the directory */
    unsigned char *d0 = dir;
    static const uint16_t root[] = { 'R', 'o', 'o', 't', ' ', 'E', 'n', 't', 'r', 'y' };
    for (int k = 0; k < 10; ++k) p16(d0 + 2 * k, root[k]);
    p16(d0 + 64, 22); d0[66] = 5; d0[67] = 1;
    p32(d0 + 68, NOSTREAM); p32(d0 + 72, NOSTREAM); p32(d0 + 76, NOSTREAM);
    if (flags & F_MSI) { static const unsigned char cl[16] = { 0x84, 0x10, 0x0C, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46 }; memcpy(d0 + 80, cl, 16); }
    p32(d0 + 116, ministart); p64(d0 + 120, (uint64_t)nmini * 64);
    for (int i = 0; i < ne; ++i) {
        unsigned char *d = dir + 128 * (size_t)(i + 1);
        for (int k = 0; k < ents[i].nlen; ++k) p16(d + 2 * k, ents[i].name[k]);
        p16(d + 64, (uint32_t)(ents[i].nlen + 1) * 2);
        d[66] = (unsigned char)ents[i].type; d[67] = 1;
        p32(d + 68, NOSTREAM); p32(d + 72, NOSTREAM); p32(d + 76, NOSTREAM);
        if (ents[i].type == 2) { p32(d + 116, ents[i].n ? ents[i].start : ENDCHAIN); p64(d + 120, ents[i].n); }
    }
    for (size_t i = (size_t)ne + 1; i < dir_n / 128; ++i) { unsigned char *d = dir + 128 * i; p32(d + 68, NOSTREAM); p32(d + 72, NOSTREAM); p32(d + 76, NOSTREAM); }
    link_tree(ents, ne, dir);
    memcpy(m.sec + (size_t)dirstart * S, dir, dir_n);
    /* the FAT and DIFAT sectors, at the end */
    uint32_t per = S / 4, nfat = 0, ndif = 0;
    for (;;) {
        uint32_t total = (uint32_t)m.nsec + nfat + ndif;
        uint32_t nf = (total + per - 1) / per, nd = nf > 109 ? (nf - 109 + per - 2) / (per - 1) : 0;
        if (nf == nfat && nd == ndif) break;
        nfat = nf; ndif = nd;
    }
    uint32_t fat0 = (uint32_t)m.nsec;
    for (uint32_t i = 0; i < nfat; ++i) mk_alloc(&m, FATSECT);
    uint32_t dif0 = (uint32_t)m.nsec;
    for (uint32_t i = 0; i < ndif; ++i) mk_alloc(&m, DIFSECT);
    for (uint32_t i = 0; i < nfat; ++i) {
        unsigned char *p = m.sec + (size_t)(fat0 + i) * S;
        for (uint32_t k = 0; k < per; ++k) { size_t s = (size_t)i * per + k; p32(p + 4 * k, s < m.nsec ? m.fat[s] : FREESECT); }
    }
    for (uint32_t i = 0; i < ndif; ++i) {
        unsigned char *p = m.sec + (size_t)(dif0 + i) * S;
        memset(p, 0xFF, S);
        for (uint32_t k = 0; k < per - 1; ++k) { uint32_t f = 109 + i * (per - 1) + k; if (f < nfat) p32(p + 4 * k, fat0 + f); }
        p32(p + S - 4, i + 1 < ndif ? dif0 + i + 1 : ENDCHAIN);
    }
    /* the header */
    ptest_buf b = { 0 };
    unsigned char *h = calloc(1, S);
    static const unsigned char sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    memcpy(h, sig, 8);
    p16(h + 0x18, 0x3E); p16(h + 0x1A, (flags & F_V4) ? 4 : 3); p16(h + 0x1C, 0xFFFE); p16(h + 0x1E, (flags & F_V4) ? 12 : 9); p16(h + 0x20, 6);
    p32(h + 0x28, (flags & F_V4) ? (uint32_t)(dir_n / S) : 0); p32(h + 0x2C, nfat); p32(h + 0x30, dirstart); p32(h + 0x38, 4096);
    p32(h + 0x3C, mfstart); p32(h + 0x40, nmfs); p32(h + 0x44, ndif ? dif0 : ENDCHAIN); p32(h + 0x48, ndif);
    for (uint32_t i = 0; i < 109; ++i) p32(h + 0x4C + 4 * i, i < nfat ? fat0 + i : FREESECT);
    ptest_buf_write(&b, h, S);
    ptest_buf_write(&b, m.sec, m.nsec * S);
    free(h); free(dir); free(mini); free(mfat); free(m.sec); free(m.fat);
    return b;
}

/* ---- sources ------------------------------------------------------------------------------------------------------ */

static unsigned char *TEXT, *RAND, *BIG;
static size_t TEXT_N = 70000, RAND_N = 30000, BIG_N = 8u << 20;

static void make_sources(void)
{
    TEXT = malloc(TEXT_N); RAND = malloc(RAND_N); BIG = malloc(BIG_N);
    const char *w = "the installer copies the files of the product to the disk ";
    for (size_t i = 0; i < TEXT_N; ++i) TEXT[i] = (unsigned char)w[i % strlen(w)];
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
    for (size_t i = 0; i < BIG_N; ++i) BIG[i] = (unsigned char)(i % 7 ? rnd() : 0);
}

static void check_stream(const listing *l, const ptest_buf *content, const char *path, const unsigned char *want, size_t n)
{
    const lmember *m = find_member(l, path);
    CHECK(m != NULL);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return; }
    CHECK(m->kind == VG_FILE && m->where == VG_IN_CONTENT && m->size == n && m->nx == (n ? 1u : 0u));
    CHECK(m->at + n <= content->n && (!n || memcmp(content->p + m->at, want, n) == 0));
}

static void expect_list(const char *label, const unsigned char *a, size_t n, listing *l)
{
    char err[256] = "";
    int ok = do_list(a, n, l, err) == VG_OK;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  %s: list: %s\n", label, err);
    CHECK(l->order_ok && l->parents_ok);
}

/* ---- cases -------------------------------------------------------------------------------------------------------- */

/* version 3: storages, big and mini streams, an empty stream, junk after streams and in free sectors, chains backwards */
static void case_v3(int flags)
{
    sent e[8];
    memset(e, 0, sizeof e);
    ascii_name(&e[0], "Big"); e[0].type = 2; e[0].parent = -1; e[0].data = TEXT; e[0].n = TEXT_N;
    ascii_name(&e[1], "Store"); e[1].type = 1; e[1].parent = -1;
    ascii_name(&e[2], "small.txt"); e[2].type = 2; e[2].parent = 1; e[2].data = RAND; e[2].n = 1000;
    ascii_name(&e[3], "Inner"); e[3].type = 1; e[3].parent = 1;
    ascii_name(&e[4], "deep"); e[4].type = 2; e[4].parent = 3; e[4].data = RAND + 5; e[4].n = 5000;
    ascii_name(&e[5], "empty"); e[5].type = 2; e[5].parent = -1;
    e[6].name[0] = 5; memcpy(e[6].name + 1, (const uint16_t[]){ 'S', 'u', 'm', 'm', 'a', 'r', 'y' }, 14); e[6].nlen = 8;
    e[6].type = 2; e[6].parent = -1; e[6].data = TEXT + 3; e[6].n = 63;
    ascii_name(&e[7], "tiny"); e[7].type = 2; e[7].parent = 1; e[7].data = RAND + 9; e[7].n = 1;
    ptest_buf a = make_cfb(e, 8, flags, 3);
    {   /* "Big"'s size's high word: junk */
        uint32_t ds = g32(a.p + 0x30);
        p32(a.p + (size_t)(ds + 1) * 512 + 128 + 124, 0x12345678u);
    }
    listing l;
    expect_list("v3", a.p, a.n, &l);
    ptest_buf c, r;
    if (round_trip("v3", a.p, a.n, &c, &r, 200)) {
        check_stream(&l, &c, "Big", TEXT, TEXT_N);
        check_stream(&l, &c, "Store/small.txt", RAND, 1000);
        check_stream(&l, &c, "Store/Inner/deep", RAND + 5, 5000);
        check_stream(&l, &c, "empty", NULL, 0);
        check_stream(&l, &c, "%05Summary", TEXT + 3, 63);
        check_stream(&l, &c, "Store/tiny", RAND + 9, 1);
        const lmember *s = find_member(&l, "Store"), *in = find_member(&l, "Store/Inner");
        CHECK(s && s->kind == VG_DIR && in && in->kind == VG_DIR);
        CHECK(l.n == 8);
        CHECK(c.n == TEXT_N + 1000 + 5000 + 63 + 1);
        uint32_t mem, brk;
        record_counts(&r, &mem, &brk);
        CHECK(mem == 6 && brk == 0);
        /* the record: meta and junk, never the streams */
        size_t junk = (flags & F_FREE_JUNK) ? 7 * 512 : 3 * 512;
        if (flags & F_JUNK_SLACK) junk += 6 * 512;
        CHECK(r.n < junk + 2500);
        if (r.n >= junk + 2500) fprintf(stderr, "  v3 flags %d: record %zu bytes\n", flags, r.n);
    }
    free_listing(&l); free(c.p); free(r.p); free(a.p);
}

/* version 4 (4096-byte sectors, the header sector's padding) */
static void case_v4(void)
{
    sent e[3];
    memset(e, 0, sizeof e);
    ascii_name(&e[0], "a"); e[0].type = 2; e[0].parent = -1; e[0].data = TEXT; e[0].n = 10000;
    ascii_name(&e[1], "b"); e[1].type = 2; e[1].parent = -1; e[1].data = RAND; e[1].n = 4095;
    ascii_name(&e[2], "c"); e[2].type = 2; e[2].parent = -1; e[2].data = RAND + 100; e[2].n = 4096;
    ptest_buf a = make_cfb(e, 3, F_V4 | F_JUNK_SLACK | F_FREE_JUNK, 1);
    listing l;
    expect_list("v4", a.p, a.n, &l);
    ptest_buf c, r;
    if (round_trip("v4", a.p, a.n, &c, &r, 100)) {
        check_stream(&l, &c, "a", TEXT, 10000);
        check_stream(&l, &c, "b", RAND, 4095);
        check_stream(&l, &c, "c", RAND + 100, 4096);
    }
    free_listing(&l); free(c.p); free(r.p); free(a.p);
}

/* a DIFAT chain: more than 109 FAT sectors (an 8 MiB stream in 512-byte sectors), FAT kept in a few bytes */
static void case_difat(void)
{
    sent e[2];
    memset(e, 0, sizeof e);
    ascii_name(&e[0], "big.bin"); e[0].type = 2; e[0].parent = -1; e[0].data = BIG; e[0].n = BIG_N;
    ascii_name(&e[1], "s"); e[1].type = 2; e[1].parent = -1; e[1].data = TEXT; e[1].n = 300;
    for (int rev = 0; rev < 2; ++rev) {
        ptest_buf a = make_cfb(e, 2, rev ? F_REVERSE : F_META_FIRST, 0);
        CHECK(g32(a.p + 0x48) >= 1);   /* DIFAT sectors */
        listing l;
        expect_list("difat", a.p, a.n, &l);
        ptest_buf c, r;
        if (round_trip("difat", a.p, a.n, &c, &r, 50)) {
            check_stream(&l, &c, "big.bin", BIG, BIG_N);
            check_stream(&l, &c, "s", TEXT, 300);
            CHECK(r.n < 6000);
            /* META as stated: the header, the DIFAT sectors, then the FAT, each entry below 0xFFFFFFFA as its distance
             * from the next sector's number (a chain running forward: 0; backwards: -2 mod 0xFFFFFFFA) */
            size_t mn = 0;
            unsigned char *m = record_meta(&r, &mn);
            uint32_t ndif = g32(a.p + 0x48), nfat = g32(a.p + 0x2C);
            CHECK(m && mn >= 512 + (size_t)(ndif + nfat) * 512 && memcmp(m, a.p, 512) == 0);
            if (m) {
                const unsigned char *f = m + 512 + (size_t)ndif * 512;
                size_t want = 0;
                uint32_t expect = rev ? 0xFFFFFFFAu - 2 : 0;
                for (size_t k = 0; k < (size_t)nfat * 128; ++k) want += g32(f + 4 * k) == expect;
                CHECK(want > (size_t)nfat * 128 * 9 / 10);
                CHECK(memcmp(m + 512, a.p + (size_t)(g32(a.p + 0x44) + 1) * 512, 512) == 0);   /* the first DIFAT sector, as it is */
            }
            free(m);
            fprintf(stderr, "  difat%s: %zu bytes, %u FAT sectors, record %zu\n", rev ? " (chains backwards)" : "", a.n, g32(a.p + 0x2C), r.n);
        }
        free_listing(&l); free(c.p); free(r.p); free(a.p);
    }
}

/* Windows Installer names: tables (0x4840), two characters per unit, one, other characters as they are */
static void case_msi_names(void)
{
    sent e[6];
    memset(e, 0, sizeof e);
    msi_name(&e[0], "Data1.cab"); e[0].type = 2; e[0].parent = -1; e[0].data = TEXT; e[0].n = 5000;
    msi_name(&e[1], "!_StringPool"); e[1].type = 2; e[1].parent = -1; e[1].data = RAND; e[1].n = 200;
    msi_name(&e[2], "!File"); e[2].type = 2; e[2].parent = -1; e[2].data = RAND + 1; e[2].n = 100;
    msi_name(&e[3], "Binary.x-y"); e[3].type = 2; e[3].parent = -1; e[3].data = RAND + 2; e[3].n = 50;
    e[4].name[0] = 5; memcpy(e[4].name + 1, (const uint16_t[]){ 'S', 'u', 'm' }, 6); e[4].nlen = 4;
    e[4].type = 2; e[4].parent = -1; e[4].data = TEXT; e[4].n = 10;
    msi_name(&e[5], "Data1.cab"); e[5].type = 2; e[5].parent = -1; e[5].data = RAND + 3; e[5].n = 7;   /* the same name again */
    for (int clsid = 0; clsid < 2; ++clsid) {
        ptest_buf a = make_cfb(e, 6, clsid ? F_MSI : 0, 0);
        listing l;
        expect_list("msi", a.p, a.n, &l);
        ptest_buf c, r;
        if (round_trip("msi", a.p, a.n, &c, &r, 50)) {
            /* MSI by its CLSID, or (without it) by a table's mark */
            check_stream(&l, &c, "Data1.cab", TEXT, 5000);
            check_stream(&l, &c, "Data1.cab~2", RAND + 3, 7);
            check_stream(&l, &c, "!_StringPool", RAND, 200);
            check_stream(&l, &c, "!File", RAND + 1, 100);
            check_stream(&l, &c, "Binary.x-y", RAND + 2, 50);
            check_stream(&l, &c, "%05Sum", TEXT, 10);
        }
        free_listing(&l); free(c.p); free(r.p); free(a.p);
    }
    /* not MSI (no CLSID, no table): the same units are CJK characters */
    sent f[1];
    memset(f, 0, sizeof f);
    msi_name(&f[0], "ab"); f[0].type = 2; f[0].parent = -1; f[0].data = TEXT; f[0].n = 5;
    ptest_buf a = make_cfb(f, 1, 0, 0);
    listing l;
    expect_list("cjk", a.p, a.n, &l);
    uint32_t u = 0x3800 + 36 + (37 << 6);
    char want[4] = { (char)(0xE0 | u >> 12), (char)(0x80 | ((u >> 6) & 63)), (char)(0x80 | (u & 63)), 0 };
    CHECK(l.n == 1 && strcmp(l.m[0].path, want) == 0);
    free_listing(&l); free(a.p);
}

/* odd names: separators and control characters escaped, ".", "..", empty, a lone surrogate, a pair */
static void case_names(void)
{
    sent e[7];
    memset(e, 0, sizeof e);
    for (int i = 0; i < 7; ++i) { e[i].type = 2; e[i].parent = -1; e[i].data = TEXT + i; e[i].n = 1 + (uint64_t)i; }
    ascii_name(&e[0], "a/b\\c");
    ascii_name(&e[1], ".");
    ascii_name(&e[2], "..");
    e[3].nlen = 0;
    e[4].name[0] = 'x'; e[4].name[1] = 0xD800; e[4].name[2] = 'y'; e[4].nlen = 3;
    e[5].name[0] = 0xD83D; e[5].name[1] = 0xDE00; e[5].nlen = 2;
    ascii_name(&e[6], "a/b\\c");                     /* the same as the first: ~2 */
    ptest_buf a = make_cfb(e, 7, 0, 0);
    listing l;
    expect_list("names", a.p, a.n, &l);
    ptest_buf c, r;
    if (round_trip("names", a.p, a.n, &c, &r, 20)) {
        check_stream(&l, &c, "a%2Fb%5Cc", TEXT, 1);
        check_stream(&l, &c, "%2E", TEXT + 1, 2);
        check_stream(&l, &c, "%2E%2E", TEXT + 2, 3);
        check_stream(&l, &c, "%2E~2", TEXT + 3, 4);  /* empty is "%2E" too */
        check_stream(&l, &c, "x%uD800y", TEXT + 4, 5);
        check_stream(&l, &c, "\xF0\x9F\x98\x80", TEXT + 5, 6);
        check_stream(&l, &c, "a%2Fb%5Cc~2", TEXT + 6, 7);
    }
    free_listing(&l); free(c.p); free(r.p); free(a.p);
}

/* streams whose data does not read: no members, their bytes kept, counted; the file still made again */
static void case_broken(void)
{
    sent e[7];
    memset(e, 0, sizeof e);
    ascii_name(&e[0], "good"); e[0].type = 2; e[0].parent = -1; e[0].data = TEXT; e[0].n = 9000;
    ascii_name(&e[5], "minigood"); e[5].type = 2; e[5].parent = -1; e[5].data = TEXT + 7; e[5].n = 200;
    ascii_name(&e[6], "minicross"); e[6].type = 2; e[6].parent = -1; e[6].data = RAND + 8; e[6].n = 100;
    ascii_name(&e[1], "past"); e[1].type = 2; e[1].parent = -1; e[1].data = RAND; e[1].n = 9000;
    ascii_name(&e[2], "cross"); e[2].type = 2; e[2].parent = -1; e[2].data = RAND + 1; e[2].n = 5000;
    ascii_name(&e[3], "minibad"); e[3].type = 2; e[3].parent = -1; e[3].data = RAND + 2; e[3].n = 300;
    ascii_name(&e[4], "orphan"); e[4].type = 2; e[4].parent = -1; e[4].data = RAND + 3; e[4].n = 7000; e[4].orphan = 1;
    ptest_buf a = make_cfb(e, 7, 0, 0);
    /* "past": its second sector's FAT entry points past the end; "cross": starts where "good" does; "minibad": a mini
     * sector past the mini stream */
    uint32_t S = 512, fat0 = g32(a.p + 0x4C);
    unsigned char *fat = a.p + (size_t)(fat0 + 1) * S;
    uint32_t past = e[1].start;
    p32(fat + 4 * (size_t)g32(fat + 4 * (size_t)past), 0x00FFFFF0u);
    /* the directory: entries 3 and 4 (spec 2, 3) */
    uint32_t dirstart = g32(a.p + 0x30);
    unsigned char *dir = a.p + (size_t)(dirstart + 1) * S;
    p32(dir + 128 * 3 + 116, e[0].start);
    p32(dir + 128 * 4 + 116, 1000);
    p32(dir + 128 * 7 + 116, e[5].start);            /* "minicross" starts where "minigood" does */
    listing l;
    expect_list("broken", a.p, a.n, &l);
    ptest_buf c, r;
    if (round_trip("broken", a.p, a.n, &c, &r, 100)) {
        check_stream(&l, &c, "good", TEXT, 9000);
        check_stream(&l, &c, "minigood", TEXT + 7, 200);
        CHECK(!find_member(&l, "past") && !find_member(&l, "cross") && !find_member(&l, "minibad") && !find_member(&l, "orphan") &&
              !find_member(&l, "minicross"));
        CHECK(l.n == 2 && c.n == 9200);
        uint32_t mem, brk;
        record_counts(&r, &mem, &brk);
        CHECK(mem == 2 && brk == 4);
        CHECK(r.n > 9000 + 7000);                     /* the broken and orphan streams' bytes */
    }
    free_listing(&l); free(c.p); free(r.p); free(a.p);
}

/* a partial last sector: free junk cut short (made again), or a stream's end cut off (broken) */
static void case_partial(void)
{
    sent e[2];
    memset(e, 0, sizeof e);
    ascii_name(&e[0], "a"); e[0].type = 2; e[0].parent = -1; e[0].data = TEXT; e[0].n = 6000;
    ascii_name(&e[1], "b"); e[1].type = 2; e[1].parent = -1; e[1].data = RAND; e[1].n = 100;
    ptest_buf a = make_cfb(e, 2, F_META_FIRST, 0);
    /* move the FAT before the stream? the FAT is last: add a free junk sector after it, then cut it */
    unsigned char *b = malloc(a.n + 512);
    memcpy(b, a.p, a.n);
    fill_junk(b + a.n, 512, 5);
    for (size_t cut = 1; cut < 512; cut += 170) {
        ptest_buf c, r;
        listing l;
        expect_list("partial", b, a.n + cut, &l);
        if (round_trip("partial", b, a.n + cut, &c, &r, 30)) check_stream(&l, &c, "a", TEXT, 6000);
        free_listing(&l); free(c.p); free(r.p);
    }
    free(b);
    /* "a" (6000 bytes: 11 sectors whole, 368 bytes in its 12th) ends in a sector after the FAT instead: cut before its
     * 368th byte there, it is broken (its bytes kept); from it on, a member again (the old last sector now free) */
    uint32_t S = 512, fat0 = g32(a.p + 0x4C), last = 0, prev = 0, s = e[0].start;
    for (int k = 0; k < 11; ++k) { prev = s; s = g32(a.p + (size_t)(fat0 + 1) * S + 4 * (size_t)s); }
    last = s;
    (void)last;
    uint32_t nsec = (uint32_t)(a.n / S - 1);
    b = malloc(a.n + S);
    memcpy(b, a.p, a.n);
    memcpy(b + a.n, a.p + (size_t)(last + 1) * S, S);
    p32(b + (size_t)(fat0 + 1) * S + 4 * (size_t)prev, nsec);
    p32(b + (size_t)(fat0 + 1) * S + 4 * (size_t)nsec, 0xFFFFFFFEu);
    p32(b + (size_t)(fat0 + 1) * S + 4 * (size_t)last, 0xFFFFFFFFu);
    static const size_t cuts[] = { 300, 367, 368, 450 };
    for (int ci = 0; ci < 4; ++ci) {
        size_t cut = cuts[ci];
        ptest_buf c, r;
        listing l;
        expect_list("cut stream", b, a.n + cut, &l);
        if (round_trip("cut stream", b, a.n + cut, &c, &r, 30)) {
            uint32_t mem, brk;
            record_counts(&r, &mem, &brk);
            if (cut < 368) CHECK(!find_member(&l, "a") && mem == 1 && brk == 1);
            else { check_stream(&l, &c, "a", TEXT, 6000); CHECK(mem == 2 && brk == 0); }
        }
        free_listing(&l); free(c.p); free(r.p);
    }
    free(b);
    free(a.p);
}

/* ---- hostile ------------------------------------------------------------------------------------------------------ */

static int count_member(void *user, const vg_member *m) { (void)m; ++*(size_t *)user; return VG_OK; }

/* random damage to a file: decode refuses or makes it again exactly; list never crashes */
static void fuzz_file(const char *label, const ptest_buf *a, int rounds)
{
    unsigned char *b = malloc(a->n);
    int bad = 0, decoded = 0;
    for (int i = 0; i < rounds; ++i) {
        memcpy(b, a->p, a->n);
        size_t n = a->n;
        int kind = (int)(rnd() % 4);
        if (kind == 0) n = (size_t)(rnd() % a->n);
        else for (int k = 0; k < 1 + (int)(rnd() % 4); ++k) {
            size_t at = kind == 1 ? (size_t)(rnd() % 512) : kind == 2 ? a->n - 1 - (size_t)(rnd() % (a->n < 4096 ? a->n : 4096)) : (size_t)(rnd() % a->n);
            b[at] ^= (unsigned char)(1 + rnd() % 255);
        }
        ptest_mem m;
        vg_reader r = ptest_reader(&m, b, n);
        char err[256];
        size_t cnt = 0;
        (void)P->recognise(&r);
        (void)P->list(&r, count_member, &cnt, err, sizeof err);
        ptest_buf c, rec;
        if (do_decode(b, n, &c, &rec, err) == VG_OK) {
            ++decoded;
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
    fprintf(stderr, "  %s: %d of %d damaged files decoded (each made again exactly), %d did not\n", label, decoded, rounds, bad);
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
            size_t at = i % 2 ? r.n - 1 - (size_t)(rnd() % (r.n < 400 ? r.n : 400)) : (size_t)(rnd() % r.n);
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
    sent e[4];
    memset(e, 0, sizeof e);
    ascii_name(&e[0], "a"); e[0].type = 2; e[0].parent = -1; e[0].data = TEXT; e[0].n = 6000;
    ascii_name(&e[1], "S"); e[1].type = 1; e[1].parent = -1;
    ascii_name(&e[2], "b"); e[2].type = 2; e[2].parent = 1; e[2].data = RAND; e[2].n = 700;
    ascii_name(&e[3], "c"); e[3].type = 2; e[3].parent = 1; e[3].data = RAND + 1; e[3].n = 70;
    ptest_buf a = make_cfb(e, 4, F_JUNK_SLACK, 1);
    fuzz_file("v3", &a, 600);
    fuzz_record("v3", &a, 300);
    ptest_buf b = make_cfb(e, 4, F_V4, 0);
    fuzz_file("v4", &b, 200);
    fuzz_record("v4", &b, 200);
    char err[256];
    listing l;
    /* crafted: a bad sector shift, a FAT sector past the end, the directory chained into itself, a tree that loops */
    {
        ptest_buf x = { 0 };
        ptest_buf_write(&x, a.p, a.n);
        p16(x.p + 0x1E, 10);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&r) == 0);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR);
        free_listing(&l);
        memcpy(x.p, a.p, a.n);
        p32(x.p + 0x4C, 0x7FFFFFF0u);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "past"));
        free_listing(&l);
        memcpy(x.p, a.p, a.n);
        uint32_t ds = g32(x.p + 0x30), fat0 = g32(x.p + 0x4C);
        p32(x.p + (size_t)(fat0 + 1) * 512 + 4 * (size_t)ds, ds);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "twice"));
        free_listing(&l);
        memcpy(x.p, a.p, a.n);
        unsigned char *dir = x.p + (size_t)(ds + 1) * 512;
        p32(dir + 128 * 4 + 72, 2);                   /* c's right sibling is the storage holding it */
        p32(dir + 128 * 2 + 68, 1);                   /* the storage's left is a */
        CHECK(do_list(x.p, x.n, &l, err) == VG_OK && l.n == 4);
        free_listing(&l);
        ptest_buf c, rec;
        CHECK(do_decode(x.p, x.n, &c, &rec, err) == VG_OK);
        free(c.p); free(rec.p);
        memcpy(x.p, a.p, a.n);
        dir[66] = 1;                                  /* the root is not a root */
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "root"));
        free_listing(&l);
        free(x.p);
    }
    free(a.p); free(b.p);
}

/* ---- real files --------------------------------------------------------------------------------------------------- */

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + (double)t.tv_nsec * 1e-9; }

static void real_file(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing l;
    char err[256] = "";
    int ok = do_list(a, n, &l, err) == VG_OK;
    CHECK(ok && l.order_ok && l.parents_ok);
    if (!ok) fprintf(stderr, "  %s: list: %s\n", path, err);
    ptest_buf c, r;
    double t0 = now();
    ok = do_decode(a, n, &c, &r, err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", path, err); free_listing(&l); free(a); return; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(n);
    int same = e && P->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) == 0;
    double t2 = now();
    if (e) P->encoder_close(e);
    CHECK(same);
    /* every stream is its bytes in the content (spot check: a CAB's magic where one is named so) */
    size_t cabs = 0, files = 0;
    for (size_t i = 0; i < l.n; ++i) {
        if (l.m[i].kind != VG_FILE) continue;
        ++files;
        size_t pl = strlen(l.m[i].path);
        if (l.m[i].size >= 4 && pl > 4 && strcmp(l.m[i].path + pl - 4, ".cab") == 0 && memcmp(c.p + l.m[i].at, "MSCF", 4) == 0) ++cabs;
    }
    uint32_t mem, brk;
    record_counts(&r, &mem, &brk);
    CHECK(mem == files);
    const char *base = strrchr(path, '/');
    fprintf(stderr, "  %-48.48s %s %9zu bytes, %4zu members (%zu cabinets), %u broken, content %9zu, record %7zu (%.3f%%), decode %.0f MB/s, rebuild %.0f MB/s\n",
            base ? base + 1 : path, same ? "OK " : "BAD", n, l.n, cabs, brk, c.n, r.n, 100.0 * (double)r.n / (double)n,
            (double)n / 1e6 / (t1 - t0), (double)n / 1e6 / (t2 - t1));
    if (getenv("CFB_LIST")) for (size_t i = 0; i < l.n; ++i) fprintf(stderr, "      %s %llu\n", l.m[i].path, (unsigned long long)l.m[i].size);
    /* CFB_DUMP=<folder>: each member stream named *.cab written there (for the CAB plugin), as <file>__<member> */
    const char *dump = getenv("CFB_DUMP");
    for (size_t i = 0; dump && i < l.n; ++i) {
        size_t pl = strlen(l.m[i].path);
        if (l.m[i].kind != VG_FILE || pl < 4 || strcmp(l.m[i].path + pl - 4, ".cab") != 0) continue;
        char out[4096];
        snprintf(out, sizeof out, "%s/%s__%s", dump, base ? base + 1 : path, l.m[i].path);
        for (char *q = out + strlen(dump) + 1; *q; ++q) if (*q == '/') *q = '_';
        FILE *f = fopen(out, "wb");
        if (f) { fwrite(c.p + l.m[i].at, 1, (size_t)l.m[i].size, f); fclose(f); }
    }
    free(o); free_listing(&l); free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CFB", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    fprintf(stderr, "version 3\n");
    case_v3(0);
    case_v3(F_JUNK_SLACK);
    case_v3(F_FREE_JUNK | F_REVERSE);
    case_v3(F_JUNK_SLACK | F_FREE_JUNK | F_META_FIRST | F_MSI);
    fprintf(stderr, "version 4\n");
    case_v4();
    fprintf(stderr, "a DIFAT chain\n");
    case_difat();
    fprintf(stderr, "Windows Installer names\n");
    case_msi_names();
    fprintf(stderr, "odd names\n");
    case_names();
    fprintf(stderr, "broken streams\n");
    case_broken();
    fprintf(stderr, "a partial last sector\n");
    case_partial();
    fprintf(stderr, "hostile files and records\n");
    hostile();
    for (int i = 1; i < argc; ++i) real_file(argv[i]);
    free(TEXT); free(RAND); free(BIG);
    return PTEST_DONE();
}
