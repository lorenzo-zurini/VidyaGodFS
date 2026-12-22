/* test_fatx.c - the FATX plugin (the Xbox's file system).
 *
 * Images are built here: a partition (16-bit FAT; a 32-bit one past 0xFFF0 clusters) with nested folders, a file in
 * one cluster, a fragmented file over three runs, an empty file, a deleted entry, a directory over two clusters, a name
 * with a '/' and a Windows-1252 byte; and a whole Xbox hard disk (sparse: the partitions at their fixed places, C and E
 * formatted, X unformatted). Every file's bytes are its extents'. Refused, never a crash: a FAT chain that loops, one
 * that ends early, a directory cycle, a name of 43 bytes; random damage.
 *
 * Extra arguments are real images (read from the file, never whole into memory): every member is printed, its extents
 * checked inside the image, and each file's bytes hashed. */
#include "psimple.h"
#include "sha256.h"

static const vg_plugin *P;

typedef struct rf { FILE *f; } rf;
static int rf_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    rf *r = ctx;
    return fseeko(r->f, (off_t)at, SEEK_SET) == 0 && fread(buf, 1, n, r->f) == n ? VG_OK : VG_ERR;
}
typedef struct pr { const vg_reader *c; size_t n, files, dirs; uint64_t bytes; int bad; } pr;
static int print_member(void *user, const vg_member *m)
{
    pr *p = user;
    p->n++;
    if (m->kind == VG_DIR) { p->dirs++; fprintf(stderr, "  %s/\n", m->path); return VG_OK; }
    p->files++;
    uint64_t sum = 0;
    vg_sha256 h;
    vg_sha256_init(&h);
    unsigned char *buf = malloc(1 << 16);
    for (size_t i = 0; i < m->nextents; ++i) {
        if (m->extents[i].at + m->extents[i].n > p->c->size) { p->bad = 1; continue; }
        for (uint64_t o = 0; o < m->extents[i].n;) {
            size_t k = m->extents[i].n - o < (1 << 16) ? (size_t)(m->extents[i].n - o) : (1 << 16);
            if (p->c->read(p->c->ctx, m->extents[i].at + o, buf, k) != VG_OK) { p->bad = 1; break; }
            vg_sha256_update(&h, buf, k);
            o += k;
        }
        sum += m->extents[i].n;
    }
    free(buf);
    if (sum != m->size) p->bad = 1;
    p->bytes += m->size;
    uint8_t d[32];
    vg_sha256_final(&h, d);
    fprintf(stderr, "  %s %llu (%zu extents) ", m->path, (unsigned long long)m->size, m->nextents);
    for (int i = 0; i < 8; ++i) fprintf(stderr, "%02x", d[i]);
    fprintf(stderr, "\n");
    return VG_OK;
}


/* ---- a sparse image built here: regions of bytes over zeros ---- */
typedef struct region { uint64_t at; unsigned char *p; size_t n; } region;
typedef struct sparse { region r[16]; int nr; uint64_t size; } sparse;
static int sp_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    sparse *s = ctx;
    memset(buf, 0, n);
    for (int i = 0; i < s->nr; ++i) {
        const region *g = &s->r[i];
        uint64_t a = at > g->at ? at : g->at, b = at + n < g->at + g->n ? at + n : g->at + g->n;
        if (a < b) memcpy((unsigned char *)buf + (a - at), g->p + (a - g->at), (size_t)(b - a));
    }
    return VG_OK;
}

/* a partition of `size` bytes with 16 KiB clusters (spc 32): its first `used` bytes into a buffer; the files' bytes
 * are known from F1..F3 */
static unsigned char F1[5000], F2[40000];
static void wfat(unsigned char *p, int fat32, uint32_t cl, uint32_t v) { if (fat32) p32(p + 4096 + 4 * cl, v); else { p[4096 + 2 * cl] = (unsigned char)v; p[4097 + 2 * cl] = (unsigned char)(v >> 8); } }
static void dent(unsigned char *d, const char *name, size_t nl, unsigned attr, uint32_t fc, uint32_t size)
{
    memset(d, 0xff, 64);
    d[0] = (unsigned char)nl; d[1] = (unsigned char)attr;
    memset(d + 2, 0xff, 42); memcpy(d + 2, name, nl);
    p32(d + 44, fc); p32(d + 48, size); memset(d + 52, 0, 12);
}
/* layout: cluster 1 root (2 clusters: 1 then 7), 2 folder "Saves", 3 F1, 4..5 and 8 F2 (fragmented), 6 "Saves/deep" */
static unsigned char *make_part(uint64_t size, size_t *used, int damage)
{
    uint64_t cs = 16384, ncl = (size - 4096) / cs;
    int fat32 = ncl >= 0xFFF0;
    uint64_t fn = ((ncl + 1) * (fat32 ? 4 : 2) + 4095) & ~4095ull, data = 4096 + fn;
    *used = (size_t)(data + 8 * cs);
    unsigned char *p = calloc(1, *used);
    memcpy(p, "FATX", 4); p32(p + 4, 0x12345678); p32(p + 8, 32); p32(p + 12, 1); memset(p + 16, 0xff, 4096 - 16);
    memset(p + 4096, 0, (size_t)fn);
    wfat(p, fat32, 0, fat32 ? 0xFFFFFFF8u : 0xFFF8);
    uint32_t END = fat32 ? 0xFFFFFFFFu : 0xFFFF;
    wfat(p, fat32, 1, 7); wfat(p, fat32, 7, END);                 /* root over clusters 1 and 7 */
    wfat(p, fat32, 2, END); wfat(p, fat32, 6, END);
    wfat(p, fat32, 3, END);
    wfat(p, fat32, 4, 5); wfat(p, fat32, 5, 8); wfat(p, fat32, 8, END);
    if (damage == 1) wfat(p, fat32, 5, 4);                          /* a loop in F2's chain */
    if (damage == 2) wfat(p, fat32, 5, END);                        /* F2's chain ends early */
    unsigned char *cl[9];
    for (int i = 1; i <= 8; ++i) { cl[i] = p + data + (uint64_t)(i - 1) * cs; memset(cl[i], 0xff, (size_t)cs); }
    /* root, cluster 1: 255 deleted entries then "Saves" and the file; cluster 7: more entries */
    for (int i = 0; i < 250; ++i) { dent(cl[1] + 64 * i, "gone.txt", 8, 0, 3, 10); cl[1][64 * i] = 0xE5; }
    dent(cl[1] + 64 * 250, "Saves", 5, 0x10, 2, 0);
    dent(cl[1] + 64 * 251, "readme.txt", 10, 0, 3, sizeof F1);
    dent(cl[1] + 64 * 252, "big.bin", 7, 0, 4, sizeof F2);
    dent(cl[1] + 64 * 253, "a/b\xe9.txt", 8, 0, 0, 0);               /* (an empty file: no cluster) */
    dent(cl[1] + 64 * 254, damage == 4 ? "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" : "empty", damage == 4 ? 43 : 5, 0, 0, 0);
    dent(cl[1] + 64 * 255, "zlast.txt", 9, 0, 3, 100);              /* (cluster 1 full: the next entries are in cluster 7) */
    dent(cl[7], "z2.txt", 6, 0, 3, 1);
    dent(cl[2], "deep", 4, 0x10, damage == 3 ? 1 : 6, 0);           /* (3: a folder that is the root again) */
    dent(cl[2] + 64, "save1.dat", 9, 0, 3, 2000);
    dent(cl[6], "note.txt", 8, 0, 3, 50);
    memcpy(cl[3], F1, sizeof F1);
    memcpy(cl[4], F2, 16384); memcpy(cl[5], F2 + 16384, 16384); memcpy(cl[8], F2 + 32768, sizeof F2 - 32768);
    return p;
}

typedef struct coll { listing L; const unsigned char *img; size_t imgn; const vg_reader *rd; int bytes_ok; char seen[4096]; } coll;
static int coll_fn(void *user, const vg_member *m)
{
    coll *c = user;
    int r = ps_collect(&c->L, m);
    /* the file's bytes from its extents, checked against what the test put there */
    if (m->kind == VG_FILE && m->size) {
        unsigned char *b = malloc((size_t)m->size), *q = b;
        for (size_t i = 0; i < m->nextents; ++i) { c->rd->read(c->rd->ctx, m->extents[i].at, q, (size_t)m->extents[i].n); q += m->extents[i].n; }
        const char *base = strrchr(m->path, '/');
        base = base ? base + 1 : m->path;
        const unsigned char *want = strcmp(base, "big.bin") == 0 ? F2 : F1;
        if (memcmp(b, want, (size_t)m->size) != 0) c->bytes_ok = 0;
        free(b);
    }
    snprintf(c->seen + strlen(c->seen), sizeof c->seen - strlen(c->seen), "%s|", m->path);
    return r;
}

static void check_part(const char *label, uint64_t size)
{
    size_t used;
    unsigned char *p = make_part(size, &used, 0);
    sparse s = { { { 0, p, used } }, 1, size };
    vg_reader rd = { &s, size, sp_read };
    CHECK(P->recognise(&rd) == 1);
    coll c;
    memset(&c, 0, sizeof c);
    c.rd = &rd; c.bytes_ok = 1; c.L.order_ok = c.L.parents_ok = 1;
    char err[256] = "";
    CHECK(P->list(&rd, coll_fn, &c, err, sizeof err) == VG_OK);
    CHECK(c.bytes_ok && c.L.parents_ok);
    CHECK(strcmp(c.seen, "Saves|Saves/deep|Saves/deep/note.txt|Saves/save1.dat|a%2Fb\xc3\xa9.txt|big.bin|empty|readme.txt|z2.txt|zlast.txt|") == 0);
    const lmember *big = ps_find(&c.L, "big.bin");
    CHECK(big && big->size == sizeof F2 && big->nx == 2);   /* (clusters 4-5 one extent, 8 another) */
    fprintf(stderr, "  %s: %zu members: %s\n", label, c.L.n, c.seen);
    ps_free_listing(&c.L);
    /* damage: refused, never a crash */
    for (int d = 1; d <= 4; ++d) {
        unsigned char *q = make_part(size, &used, d);
        sparse s2 = { { { 0, q, used } }, 1, size };
        vg_reader r2 = { &s2, size, sp_read };
        listing L2;
        memset(&L2, 0, sizeof L2);
        CHECK(P->list(&r2, ps_collect, &L2, err, sizeof err) != VG_OK);
        ps_free_listing(&L2);
        free(q);
    }
    /* random damage to the header, FAT and directories */
    for (int k = 0; k < 300; ++k) {
        unsigned char *q = malloc(used);
        memcpy(q, p, used);
        for (int j = 0; j < 4; ++j) { size_t at = ps_rnd() % used; if (k % 2) at = 4096 + ps_rnd() % 8192; q[at] ^= (unsigned char)(1u << (ps_rnd() % 8)); }
        sparse s2 = { { { 0, q, used } }, 1, size };
        vg_reader r2 = { &s2, size, sp_read };
        listing L2;
        memset(&L2, 0, sizeof L2);
        (void)P->recognise(&r2);
        (void)P->list(&r2, ps_collect, &L2, err, sizeof err);
        ps_free_listing(&L2);
        free(q);
    }
    free(p);
}

static void cases(void)
{
    for (size_t i = 0; i < sizeof F1; ++i) F1[i] = (unsigned char)("Xbox save "[i % 10]);
    for (size_t i = 0; i < sizeof F2; ++i) F2[i] = (unsigned char)(ps_rnd());
    check_part("a partition, 16-bit FAT", 64ull << 20);
    check_part("a partition, 32-bit FAT (exactly 0xFFF0 clusters)", 0xFFF0ull * 16384 + 4096);
    /* a whole hard disk: C and E formatted at their places, X unformatted, nothing else */
    {
        size_t uc, ue;
        unsigned char *pc = make_part(0x1F400000ull, &uc, 0), *pe = make_part(0x1312D6000ull, &ue, 0);
        sparse s = { { { 0x8CA80000ull, pc, uc }, { 0xABE80000ull, pe, ue } }, 2, 0x1DD156000ull + (1ull << 20) };
        vg_reader rd = { &s, s.size, sp_read };
        CHECK(P->recognise(&rd) == 1);
        coll c;
        memset(&c, 0, sizeof c);
        c.rd = &rd; c.bytes_ok = 1; c.L.order_ok = c.L.parents_ok = 1; c.L.order_ok = c.L.parents_ok = 1;
        char err[256] = "";
        CHECK(P->list(&rd, coll_fn, &c, err, sizeof err) == VG_OK && c.bytes_ok);
        CHECK(ps_find(&c.L, "C/Saves/deep/note.txt") && ps_find(&c.L, "E/big.bin") && !ps_find(&c.L, "X") && ps_find(&c.L, "C") && c.L.n == 22);
        CHECK(c.L.parents_ok);
        fprintf(stderr, "  a whole disk: %zu members\n", c.L.n);
        ps_free_listing(&c.L);
        /* not a disk: C without its header */
        s.nr = 1; s.r[0].at = 0xABE80000ull;
        CHECK(P->recognise(&rd) == 0);
        free(pc); free(pe);
    }
}

static void real(const char *path)
{
    rf r = { fopen(path, "rb") };
    if (!r.f) { fprintf(stderr, "  %s: does not open\n", path); CHECK(0); return; }
    fseeko(r.f, 0, SEEK_END);
    vg_reader c = { &r, (uint64_t)ftello(r.f), rf_read };
    CHECK(P->recognise(&c) == 1);
    pr p = { &c, 0, 0, 0, 0, 0 };
    char err[256] = "";
    int ok = P->list(&c, print_member, &p, err, sizeof err) == VG_OK;
    CHECK(ok && !p.bad);
    fprintf(stderr, "%s: %llu bytes, %zu members (%zu folders, %zu files, %llu bytes) %s\n", path, (unsigned long long)c.size, p.n, p.dirs,
            p.files, (unsigned long long)p.bytes, ok ? "" : err);
    fclose(r.f);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("FATX", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) cases();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
