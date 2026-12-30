/* test_pak.c - the PAK plugins, version 1 (UEPAK, IDPAK, CHROMEPAK, TENTONSPAK) and UEPAK 2: archives of every version made here
 * round-trip bit for bit, their members read back as their files from the content, and the record keeps what it should.
 *
 * UEPAK: versions 1 to 9 (8 in both of its forms), stored members and zlib blocks of several block sizes and levels;
 * alignment padding of zeros costs no record bytes, a gap of other bytes is kept, a header whose offset field is the
 * entry's own offset or that is not the index's at all is given back, a block zlib does not make again (level 0) is kept
 * as tokens, a block that does not inflate is RAW (zeros in the content) and the archive still decodes, an encrypted
 * entry and one in another method (Oodle) are kept as they are and not listed, a UTF-16 name and the mount point make
 * the paths. Versions 10 and later, encrypted and frozen indexes are refused. UEPAK 2: versions 10, 11 and 12 (encoded
 * entries with 32- and 64-bit fields, one zlib block, several, a stated block size, entries that do not encode, an entry
 * named twice, Oodle and encrypted entries opaque, version 12's UTF-8 names without a NUL, UTF-16 names) round-trip with
 * their paths from the full directory index; a pak without one, a count that is not its, an entry place past the encoded
 * entries and an encrypted index are refused; versions 1 to 9 give UEPAK 1's very members and record. IDPAK, CHROMEPAK (4 and 5, with an alias)
 * and TENTONSPAK round-trip with their names. Hostile archives and records are refused without a crash.
 *
 * Extra arguments are real archives (PAK_REAL_ONLY=1: only them) (read only, through files: they may be larger than memory): each is decoded by
 * the plugin that recognises it, its content written beside it in $PAK_SCRATCH (default /tmp), made again whole and in
 * random pieces and compared, with members, fallbacks, record size and speeds reported.
 * Run it under ASan (VGFS_SANITIZE=ON) for the fuzz loops to mean something.
 */
#define _GNU_SOURCE   /* (memmem) */
#include "krakenlz.h"
#include "ptest.h"

#include <zlib.h>

#include <stdint.h>
#include <time.h>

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

static size_t nfiles(const listing *l)
{
    size_t k = 0;
    for (size_t i = 0; i < l->n; ++i) k += l->m[i].kind == VG_FILE;
    return k;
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

/* the record's index (after its trailer's directory): a few of its counts, by reading it as the plugin lays it out */
static uint64_t rd64t(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static int gv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned b = p[(*i)++]; *v |= (uint64_t)(b & 127) << s; if (!(b & 128)) return 0; }
    return -1;
}
typedef struct rstats { uint64_t regions, gapk, hdrk, hoff, dgapk, kinds[4], blocks, raw, zhdr, tail, pad, final; size_t bodies; int ok; } rstats;
/* nb[k]: the blocks of the k-th zlib region, in order (the test knows them) */
static rstats rstat(const ptest_buf *rec, const uint32_t *nb)
{
    rstats s;
    memset(&s, 0, sizeof s);
    if (rec->n < 64) return s;
    const unsigned char *t = rec->p + rec->n - 64;
    uint64_t dir_at = rd64t(t + 32), dzn = rd64t(t + 40), xn_all = rd64t(t + 56);
    if (memcmp(t, "VGPAKRC1", 8) != 0 || dir_at > rec->n || dzn > rec->n - dir_at || xn_all != rec->n - 64 - dir_at - dzn) return s;
    s.bodies = (size_t)dir_at;
    size_t hi = 0;
    uint64_t xn;
    const unsigned char *xp = rec->p + dir_at + dzn;
    if (gv(xp, (size_t)xn_all, &hi, &xn) || xn > (64u << 20)) return s;
    unsigned char *x = malloc((size_t)xn + 1);
    uLongf got = (uLongf)xn;
    if (uncompress(x, &got, xp + hi, (uLong)(xn_all - hi)) != Z_OK || got != xn) { free(x); return s; }
    size_t i = 0, n = (size_t)xn;
    uint64_t v, ndr, nr, f;
    gv(x, n, &i, &v); gv(x, n, &i, &v); gv(x, n, &i, &v); gv(x, n, &i, &ndr);
    for (uint64_t k = 0; k < 2 * ndr; ++k) gv(x, n, &i, &v);
    gv(x, n, &i, &v);
    gv(x, n, &i, &nr);
    s.regions = nr;
    size_t zk = 0;
    for (uint64_t r = 0; r < nr; ++r) {
        gv(x, n, &i, &f);
        s.gapk += f & 1; s.hdrk += (f >> 1) & 1; s.hoff += (f >> 2) & 1; s.dgapk += (f >> 3) & 1;
        unsigned kind = (unsigned)(f >> 4) & 3;
        s.kinds[kind]++;
        if (kind != 2) continue;
        for (uint32_t b = 0; nb && b < nb[zk]; ++b) {
            gv(x, n, &i, &f);
            s.blocks++;
            if (f & 2) { s.raw++; continue; }
            s.zhdr += (f >> 2) & 1; s.tail += (f >> 3) & 1; s.pad += (f >> 4) & 1;
            gv(x, n, &i, &v);
            if (f & 8) gv(x, n, &i, &v);
            if (f & 16) gv(x, n, &i, &v);
        }
        zk++;
    }
    gv(x, n, &i, &s.final);
    s.ok = i == n;
    free(x);
    return s;
}

/* ---- sources ------------------------------------------------------------------------------------------------------ */

static unsigned char *TEXT, *MIXED, *RAND;
#define SRC_N (600u << 10)
static void make_sources(void)
{
    static const char *words[] = { "the ", "nightmare ", "six ", "maw ", "janitor ", "chef ", "hunger ", "lantern ", "\n" };
    TEXT = malloc(SRC_N); MIXED = malloc(SRC_N); RAND = malloc(SRC_N);
    for (size_t i = 0; i < SRC_N;) { const char *w = words[rnd() % 9]; for (size_t k = 0; w[k] && i < SRC_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < SRC_N; ++i) MIXED[i] = i % 7 ? (unsigned char)('a' + rnd() % 5) : (unsigned char)rnd();
    for (size_t i = 0; i < SRC_N; ++i) RAND[i] = (unsigned char)rnd();
}

/* ---- UE paks made here -------------------------------------------------------------------------------------------- */

typedef struct buf { unsigned char *p; size_t n, cap; } buf;
static void bput(buf *b, const void *d, size_t n)
{
    if (b->n + n > b->cap) { size_t c = b->cap ? b->cap : 4096; while (c < b->n + n) c *= 2; b->p = realloc(b->p, c); b->cap = c; }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void b8(buf *b, unsigned v) { unsigned char c = (unsigned char)v; bput(b, &c, 1); }
static void b32(buf *b, uint32_t v) { unsigned char t[4]; for (int i = 0; i < 4; ++i) t[i] = (unsigned char)(v >> (8 * i)); bput(b, t, 4); }
static void b64(buf *b, uint64_t v) { b32(b, (uint32_t)v); b32(b, (uint32_t)(v >> 32)); }

enum { UM_NONE = 0, UM_ZLIB = 1, UM_OODLE = 2, UM_KRAKEN = 3, UM_KRAKENLZ = 4 };   /* (UM_OODLE: random bytes; UM_KRAKEN: Oodle Kraken in forms; UM_KRAKENLZ: krakenlz.h's LZ stream, data LZ_TEXT) */
typedef struct uefile {
    const char *name;          /* ASCII (or, with utf16, ASCII stored as UTF-16) */
    const unsigned char *data;
    size_t n;
    int method, level, utf16, encrypted;
    uint32_t bsize;
    int hoff;                  /* the header's offset field is the entry's offset */
    int badhdr;                /* the header's hash differs from the index's */
    int junk;                  /* bytes other than zeros before it */
    int rawblock;              /* its second block (or first) does not inflate */
    int dgap;                  /* 5 bytes of junk after its last block, inside its size */
    int badadler;              /* its first block's Adler-32 is wrong */
} uefile;

typedef struct ueopt { uint32_t ver; int v8a; uint32_t align; const char *mount; int deleted_extra; } ueopt;

static void fstr(buf *b, const char *s, int utf16)
{
    size_t n = strlen(s) + 1;
    if (!utf16) { b32(b, (uint32_t)n); bput(b, s, n); return; }
    b32(b, (uint32_t)-(int32_t)n);
    for (size_t i = 0; i < n; ++i) { b8(b, (unsigned char)s[i]); b8(b, 0); }
}

/* one entry's serialization (index form); offsets of blocks as the version keeps them */
static void ser(buf *b, const ueopt *o, uint64_t off, uint64_t size, uint64_t usize, uint32_t meth, const unsigned char *hash,
                const uint64_t (*blk)[2], uint32_t nb, uint8_t flags, uint32_t bsize)
{
    b64(b, off); b64(b, size); b64(b, usize);
    if (o->ver >= 8 && o->v8a) b8(b, meth); else b32(b, meth);
    if (o->ver == 1) b64(b, 0x01D2C3B4A5968778ull);
    bput(b, hash, 20);
    if (o->ver >= 3) {
        if (meth) {
            b32(b, nb);
            for (uint32_t k = 0; k < nb; ++k) { b64(b, blk[k][0]); b64(b, blk[k][1]); }
        }
        b8(b, flags);
        b32(b, bsize);
    }
}

typedef struct uebuilt { buf a; uint32_t nb[64]; size_t nz; } uebuilt;

static void build_ue(const ueopt *o, const uefile *f, size_t nf, uebuilt *out)
{
    memset(out, 0, sizeof *out);
    buf *A = &out->a;
    buf idx = { 0 };
    fstr(&idx, o->mount ? o->mount : "../../../", 0);
    b32(&idx, (uint32_t)(nf + (o->deleted_extra ? 1 : 0)));
    for (size_t i = 0; i < nf; ++i) {
        const uefile *F = &f[i];
        if (F->junk) { for (int k = 0; k < F->junk; ++k) b8(A, 0xA0 + k); }
        if (o->align) while (A->n % o->align) b8(A, 0);
        uint64_t off = A->n;
        unsigned char hash[20];
        for (int k = 0; k < 20; ++k) hash[k] = (unsigned char)rnd();
        uint32_t meth = 0;
        if (F->method == UM_ZLIB) meth = o->ver >= 8 ? 1 : 1;
        if (F->method == UM_OODLE) meth = o->ver >= 8 ? 2 : 4;
        /* the blocks */
        uint32_t nb = 0;
        uint64_t (*blk)[2] = NULL;
        buf data = { 0 };
        if (F->method != UM_NONE) {
            uint32_t bs = F->bsize;
            nb = bs ? (uint32_t)((F->n + bs - 1) / bs) : 1;
            blk = calloc(nb ? nb : 1, sizeof *blk);
            for (uint32_t k = 0; k < nb; ++k) {
                size_t s0 = (size_t)k * bs, sn = bs && F->n - s0 > bs ? bs : F->n - s0;
                uLongf zn = compressBound((uLong)sn);
                unsigned char *z = malloc(zn);
                if (F->method == UM_OODLE) { zn = sn / 2 + 3; for (size_t q = 0; q < zn; ++q) z[q] = (unsigned char)rnd(); }
                else compress2(z, &zn, F->data + s0, (uLong)sn, F->level);
                if (F->rawblock && k == (nb > 1 ? 1u : 0u)) { z[0] = 0x00; z[1] = 0x00; }   /* not a zlib header */
                if (F->badadler && k == 0) z[zn - 1] ^= 0x01;
                blk[k][0] = data.n;
                bput(&data, z, zn);
                blk[k][1] = data.n;
                free(z);
            }
            if (F->dgap) for (int q = 0; q < 5; ++q) b8(&data, 0xEE);
            if (F->method == UM_ZLIB && !F->encrypted) out->nb[out->nz++] = nb;   /* an encrypted one is opaque */
        } else bput(&data, F->data, F->n);
        uint8_t flags = F->encrypted ? 1 : 0;
        /* header size: a serialization with any offsets */
        buf h = { 0 };
        ser(&h, o, 0, data.n, F->n, meth, hash, (const uint64_t (*)[2])blk, nb, flags, F->bsize);
        uint64_t hn = h.n;
        free(h.p);
        for (uint32_t k = 0; k < nb; ++k) {
            uint64_t base = o->ver >= 5 ? hn : off + hn;
            blk[k][0] += base;
            blk[k][1] += base;
        }
        buf e = { 0 };
        ser(&e, o, off, data.n, F->n, meth, hash, (const uint64_t (*)[2])blk, nb, flags, F->bsize);
        /* the header in the data: the index's with its offset 0 (or its own), or a different hash */
        buf hd = { 0 };
        bput(&hd, e.p, e.n);
        if (!F->hoff) memset(hd.p, 0, 8);
        if (F->badhdr) hd.p[hd.n - 30] ^= 0x5A;
        bput(A, hd.p, hd.n);
        bput(A, data.p, data.n);
        fstr(&idx, F->name, F->utf16);
        bput(&idx, e.p, e.n);
        free(hd.p); free(e.p); free(data.p); free(blk);
    }
    if (o->deleted_extra) {
        /* a deleted record (version 6+): an index entry with no data */
        unsigned char hash[20] = { 0 };
        fstr(&idx, "Gone/Deleted.uasset", 0);
        ser(&idx, o, 0, 0, 0, 0, hash, NULL, 0, 2, 0);
    }
    uint64_t io = A->n, isz = idx.n;
    bput(A, idx.p, idx.n);
    free(idx.p);
    unsigned char ih[20];
    for (int k = 0; k < 20; ++k) ih[k] = (unsigned char)rnd();
    if (o->ver >= 7) for (int k = 0; k < 16; ++k) b8(A, 0);   /* the encryption key's GUID */
    if (o->ver >= 4) b8(A, 0);                                  /* the index is not encrypted */
    b32(A, 0x5A6F12E1u); b32(A, o->ver); b64(A, io); b64(A, isz); bput(A, ih, 20);
    if (o->ver == 9) b8(A, 0);                                   /* not frozen */
    if (o->ver >= 8) {
        static const char *names[5] = { "Zlib", "Oodle", "", "", "" };
        int k = o->v8a ? 4 : 5;
        for (int q = 0; q < k; ++q) { unsigned char nm[32] = { 0 }; memcpy(nm, names[q], strlen(names[q])); bput(A, nm, 32); }
    }
}

static const char *vname(const ueopt *o)
{
    static char s[16];
    snprintf(s, sizeof s, "v%u%s", o->ver, o->ver == 8 ? (o->v8a ? "a" : "b") : "");
    return s;
}

/* the member at path holds data[0, n) in the content */
static int member_is(const listing *l, const ptest_buf *content, const char *path, const unsigned char *data, size_t n)
{
    const lmember *m = find_member(l, path);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return 0; }
    if (m->kind != VG_FILE || m->where != VG_IN_CONTENT || m->size != n) { fprintf(stderr, "  member %s: size %llu, want %zu\n", path, (unsigned long long)m->size, n); return 0; }
    return n == 0 || (m->at + n <= content->n && memcmp(content->p + m->at, data, n) == 0);
}

static void case_ue_versions(void)
{
    static const ueopt V[] = { { 1, 0, 0, 0, 0 }, { 2, 0, 0, 0, 0 }, { 3, 0, 2048, 0, 0 }, { 4, 0, 0, 0, 0 }, { 5, 0, 0, 0, 0 },
                               { 6, 0, 0, 0, 1 }, { 7, 0, 4096, 0, 0 }, { 8, 1, 0, 0, 1 }, { 8, 0, 2048, 0, 0 }, { 9, 0, 0, 0, 1 } };
    for (size_t v = 0; v < sizeof V / sizeof *V; ++v) {
        const ueopt *o = &V[v];
        int z = o->ver >= 3;
        uefile F[] = {
            { "Atlas/Content/Maps/Level01.umap", TEXT, 70000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            { "Atlas/Content/Empty.uasset", TEXT, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            { "Atlas/Content/Text.uexp", TEXT, 200000, z ? UM_ZLIB : 0, 6, 0, 0, 65536, 0, 0, 0, 0, 0 },
            { "Atlas/Content/Mixed.ubulk", MIXED, 150001, z ? UM_ZLIB : 0, 9, 0, 0, 32768, 0, 0, 0, 0, 0 },
            { "Atlas/Content/One.uasset", MIXED + 7, 5000, z ? UM_ZLIB : 0, 1, 0, 0, 65536, 0, 0, 0, 0, 0 },
            { "Engine/Rand.bin", RAND, 40000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        };
        size_t nf = sizeof F / sizeof *F;
        uebuilt U;
        build_ue(o, F, nf, &U);
        ptest_buf content, record;
        char err[256] = "";
        P = vg_plugin_find("UEPAK", 1);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, U.a.p, U.a.n);
        CHECK(P->recognise(&r) == 1);
        int ok = round_trip(vname(o), U.a.p, U.a.n, &content, &record, 200);
        listing l;
        CHECK(do_list(U.a.p, U.a.n, &l, err) == VG_OK);
        CHECK(l.order_ok && l.parents_ok);
        CHECK(nfiles(&l) == nf);
        for (size_t i = 0; ok && i < nf; ++i) CHECK(member_is(&l, &content, F[i].name, F[i].data, F[i].n));
        CHECK(find_member(&l, "Gone/Deleted.uasset") == NULL);
        /* stored files, zeros and family blocks cost the record only its directory and flags */
        rstats s = rstat(&record, U.nb);
        CHECK(s.ok);
        /* family units take a few bytes each; the level 9 and level 1 blocks keep their zlib headers (2 bytes) */
        CHECK(s.bodies <= (z ? 6 * 2 + 10 * 32 : 0));
        CHECK(s.gapk == 0 && s.hdrk == 0 && s.hoff == 0 && s.raw == 0 && s.tail == 0 && s.zhdr == (z ? 6u : 0u));
        CHECK(s.kinds[1] == (z ? 3u : 6u) && s.kinds[2] == (z ? 3u : 0u) && s.kinds[0] == 1);
        size_t want_blocks = z ? 4 + 5 + 1 : 0;
        CHECK(s.blocks == want_blocks);
        CHECK(content.n == 70000 + 200000 + 150001 + 5000 + 40000);
        fprintf(stderr, "  %s: %zu bytes, record %zu (%zu blocks)\n", vname(o), U.a.n, record.n, want_blocks);
        CHECK(record.n < 2000);
        free_listing(&l);
        free(content.p); free(record.p); free(U.a.p);
    }
}

static void case_ue_kept(void)
{
    /* what costs record bytes: junk gaps, odd headers, tokens, RAW blocks, opaque entries, a gap after the blocks */
    ueopt o = { 8, 0, 2048, "../../../Atlas/Content/Paks/", 0 };
    uefile F[] = {
        { "Junk.bin", TEXT, 5000, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0 },                       /* a different hash; junk before */
        { "Stored.bin", MIXED, 3000, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 },                    /* header offset: its own (not 0) */
        { "Tokens.bin", TEXT, 100000, UM_ZLIB, 0, 0, 0, 65536, 0, 0, 0, 0, 0 },         /* level 0: stored blocks, tokens */
        { "Raw.bin", TEXT + 99, 150000, UM_ZLIB, 6, 0, 0, 65536, 0, 0, 0, 1, 1 },       /* its second block RAW; a gap after */
        { "Secret.bin", RAND, 10000, UM_ZLIB, 6, 0, 1, 65536, 0, 0, 0, 0, 0 },          /* encrypted */
        { "Oodle.bin", RAND, 10000, UM_OODLE, 0, 0, 0, 65536, 0, 0, 0, 0, 0 },          /* another method */
        { "Wide.bin", MIXED + 1, 777, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 },                   /* a UTF-16 name */
        { "Adler.bin", MIXED + 3, 70000, UM_ZLIB, 6, 0, 0, 65536, 0, 0, 0, 0, 0, 1 },   /* a wrong Adler-32 kept */
    };
    uebuilt U;
    build_ue(&o, F, sizeof F / sizeof *F, &U);
    P = vg_plugin_find("UEPAK", 1);
    ptest_buf content, record;
    char err[256] = "";
    CHECK(round_trip("kept", U.a.p, U.a.n, &content, &record, 300));
    listing l;
    CHECK(do_list(U.a.p, U.a.n, &l, err) == VG_OK);
    CHECK(l.order_ok && l.parents_ok);
    CHECK(nfiles(&l) == 6);
    CHECK(member_is(&l, &content, "Atlas/Content/Paks/Adler.bin", MIXED + 3, 70000));
    CHECK(member_is(&l, &content, "Atlas/Content/Paks/Stored.bin", MIXED, 3000));
    CHECK(member_is(&l, &content, "Atlas/Content/Paks/Junk.bin", TEXT, 5000));
    CHECK(member_is(&l, &content, "Atlas/Content/Paks/Tokens.bin", TEXT, 100000));
    CHECK(member_is(&l, &content, "Atlas/Content/Paks/Wide.bin", MIXED + 1, 777));
    CHECK(find_member(&l, "Atlas/Content/Paks/Secret.bin") == NULL && find_member(&l, "Atlas/Content/Paks/Oodle.bin") == NULL);
    /* the RAW block's bytes are zeros in the content, its others the file's */
    const lmember *m = find_member(&l, "Atlas/Content/Paks/Raw.bin");
    CHECK(m && m->size == 150000);
    if (m && m->at + 150000 <= content.n) {
        static unsigned char z[65536];
        CHECK(memcmp(content.p + m->at, TEXT + 99, 65536) == 0);
        CHECK(memcmp(content.p + m->at + 65536, z, 65536) == 0);
        CHECK(memcmp(content.p + m->at + 131072, TEXT + 99 + 131072, 150000 - 131072) == 0);
    }
    rstats s = rstat(&record, U.nb);
    CHECK(s.ok);
    fprintf(stderr, "  gapk %llu hdrk %llu hoff %llu dgapk %llu raw %llu\n", (unsigned long long)s.gapk, (unsigned long long)s.hdrk, (unsigned long long)s.hoff, (unsigned long long)s.dgapk, (unsigned long long)s.raw);
    CHECK(s.hoff == 1 && s.hdrk == 1 && s.gapk == 1 && s.dgapk == 1 && s.raw == 1);
    CHECK(s.kinds[3] == 2 && s.kinds[2] == 3 && s.kinds[1] == 3 && s.tail == 1);
    fprintf(stderr, "  kept: %zu bytes, record %zu (bodies %zu)\n", U.a.n, record.n, s.bodies);
    free_listing(&l);
    free(content.p); free(record.p); free(U.a.p);
}

static void case_ue_refused(void)
{
    P = vg_plugin_find("UEPAK", 1);
    uefile F[] = { { "A.bin", TEXT, 1000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } };
    ptest_buf content, record;
    char err[256] = "";
    /* an encrypted index, a frozen one, version 11's footer */
    ueopt o = { 7, 0, 0, 0, 0 };
    uebuilt U;
    build_ue(&o, F, 1, &U);
    U.a.p[U.a.n - 45] = 1;
    CHECK(do_decode(U.a.p, U.a.n, &content, &record, err) == VG_ERR && strstr(err, "encrypted"));
    free(content.p); free(record.p); free(U.a.p);
    o.ver = 9;
    build_ue(&o, F, 1, &U);
    U.a.p[U.a.n - 161] = 1;
    CHECK(do_decode(U.a.p, U.a.n, &content, &record, err) == VG_ERR && strstr(err, "frozen"));
    free(content.p); free(record.p); free(U.a.p);
    o.ver = 8;
    build_ue(&o, F, 1, &U);
    U.a.p[U.a.n - 200] = 11;
    CHECK(do_decode(U.a.p, U.a.n, &content, &record, err) == VG_ERR && strstr(err, "version 11"));
    free(content.p); free(record.p); free(U.a.p);
}

/* ---- UEPAK 2: versions 10 to 12 (the path hash and full directory indexes, encoded entries) ---------------------- */

typedef struct ue10file {
    const char *dir, *name;    /* its folder ("Atlas/Content/", "/" for the top) and name */
    const unsigned char *data;
    size_t n;
    int method;                /* UM_NONE, UM_ZLIB, UM_OODLE */
    uint32_t bsize;
    int encrypted;
    int wide;                  /* 64-bit offset and sizes in its encoded entry (32 would do) */
    int legacy;                /* not encoded: among the entries that do not encode */
    int dup_of;                /* (1-based) another file's entry: the same bytes under a second name */
    int utf16;                 /* its name as UTF-16 (10 and 11) */
} ue10file;

typedef struct ue10opt { uint32_t ver; int no_fdi; int count_off; int bad_loc; int enc_index; } ue10opt;

/* An Oodle Kraken stream of d[0, n) (n <= 256 KiB) as a block of the k-th kind: one byte repeated (when it is), a
 * stored quantum, or a stored block; into z, its length */
static uLongf kraken_block(const unsigned char *d, size_t n, uint32_t k, unsigned char *z)
{
    size_t same = 0;
    while (same < n && d[same] == d[0]) same++;
    z[0] = 0x8C; z[1] = 0x06;
    if (same == n) { z[2] = 0x07; z[3] = 0xFF; z[4] = 0xFF; z[5] = d[0]; return 6; }
    if (k % 2 == 0) { z[2] = (unsigned char)((n - 1) >> 16); z[3] = (unsigned char)((n - 1) >> 8); z[4] = (unsigned char)(n - 1); memcpy(z + 5, d, n); return (uLongf)(n + 5); }
    z[0] = 0xCC; memcpy(z + 2, d, n); return (uLongf)(n + 2);
}

static void fdi_str(buf *b, uint32_t ver, const char *s, int utf16)
{
    if (ver >= 12 && !utf16) { b32(b, (uint32_t)strlen(s)); bput(b, s, strlen(s)); return; }   /* UTF-8, no NUL */
    fstr(b, s, utf16);
}

static void build_ue10(const ue10opt *o, const ue10file *f, size_t nf, uebuilt *out)
{
    memset(out, 0, sizeof *out);
    buf *A = &out->a;
    buf enc = { 0 }, leg = { 0 };
    int32_t *loc = calloc(nf, sizeof *loc);
    uint32_t nleg = 0;
    ueopt lo = { o->ver, 0, 0, 0, 0 };
    for (size_t i = 0; i < nf; ++i) {
        const ue10file *F = &f[i];
        if (F->dup_of) { loc[i] = loc[F->dup_of - 1]; continue; }
        while (A->n % 16) b8(A, 0);
        uint64_t off = A->n;
        unsigned char hash[20];
        for (int k = 0; k < 20; ++k) hash[k] = (unsigned char)rnd();
        uint32_t meth = F->method == UM_ZLIB ? 1 : F->method == UM_OODLE || F->method == UM_KRAKEN || F->method == UM_KRAKENLZ ? 2 : 0;
        uint32_t nb = 0, bs = F->bsize;
        uint64_t (*blk)[2] = NULL;
        uint32_t *bsz = NULL;
        buf data = { 0 };
        if (meth) {
            nb = bs ? (uint32_t)((F->n + bs - 1) / bs) : 1;
            blk = calloc(nb, sizeof *blk); bsz = calloc(nb, sizeof *bsz);
            for (uint32_t k = 0; k < nb; ++k) {
                size_t s0 = (size_t)k * bs, sn = bs && F->n - s0 > bs ? bs : F->n - s0;
                uLongf zn = compressBound((uLong)sn);
                unsigned char *z = malloc(zn);
                if (F->method == UM_KRAKEN) zn = kraken_block(F->data + s0, sn, k, z);
                else if (F->method == UM_KRAKENLZ) { memcpy(z, LZ_BLOCK, sizeof LZ_BLOCK); zn = sizeof LZ_BLOCK; }
                else if (meth == 2) { zn = sn / 2 + 3; for (size_t q = 0; q < zn; ++q) z[q] = (unsigned char)rnd(); }
                else compress2(z, &zn, F->data + s0, (uLong)sn, 6);
                blk[k][0] = data.n; bput(&data, z, zn); blk[k][1] = data.n; bsz[k] = (uint32_t)zn;
                if (F->encrypted) while (data.n % 16) b8(&data, 0);
                free(z);
            }
            if (F->method == UM_ZLIB && !F->encrypted) out->nb[out->nz++] = nb;
        } else bput(&data, F->data, F->n);
        uint64_t hn = 53 + (meth ? 4 + 16 * (uint64_t)nb : 0);
        for (uint32_t k = 0; k < nb; ++k) { blk[k][0] += hn; blk[k][1] += hn; }   /* relative to the entry */
        uint64_t dsize = F->encrypted ? data.n : (meth ? data.n : F->n);
        /* the header before the data: the legacy form, offset 0 */
        buf h = { 0 };
        ser(&h, &lo, 0, dsize, F->n, meth, hash, (const uint64_t (*)[2])blk, nb, F->encrypted ? 1 : 0, meth ? (nb == 1 ? (uint32_t)F->n : bs) : 0);
        bput(A, h.p, h.n);
        bput(A, data.p, data.n);
        if (F->legacy) {
            loc[i] = -(int32_t)(++nleg);
            ser(&leg, &lo, off, dsize, F->n, meth, hash, (const uint64_t (*)[2])blk, nb, F->encrypted ? 1 : 0, meth ? (nb == 1 ? (uint32_t)F->n : bs) : 0);
        } else {
            loc[i] = (int32_t)enc.n;
            uint32_t bsf = bs && (bs & 2047) == 0 && (bs >> 11) < 0x3F ? bs >> 11 : 0x3F;
            if (!meth || nb == 0) bsf = 0;
            int w = F->wide;
            uint32_t v = bsf | (nb & 0xFFFF) << 6 | (F->encrypted ? 1u << 22 : 0) | (meth & 0x3F) << 23 | (w ? 0 : 7u << 29);
            b32(&enc, v);
            if (bsf == 0x3F) b32(&enc, bs);
            if (w) { b64(&enc, off); b64(&enc, F->n); if (meth) b64(&enc, dsize); }
            else { b32(&enc, (uint32_t)off); b32(&enc, (uint32_t)F->n); if (meth) b32(&enc, (uint32_t)dsize); }
            if (nb > 1 || (nb == 1 && F->encrypted)) for (uint32_t k = 0; k < nb; ++k) b32(&enc, bsz[k]);
        }
        free(h.p); free(data.p); free(blk); free(bsz);
    }
    /* the primary index (its offsets filled in below) */
    uint64_t io = A->n;
    buf pi = { 0 };
    fstr(&pi, "../../../", 0);
    b32(&pi, (uint32_t)nf + (uint32_t)o->count_off);
    b64(&pi, 0x4B99ECCAull);
    b32(&pi, 1); size_t ph_at = pi.n; b64(&pi, 0); b64(&pi, 0); for (int k = 0; k < 20; ++k) b8(&pi, (unsigned)rnd());
    b32(&pi, o->no_fdi ? 0 : 1); size_t fd_at = pi.n;
    if (!o->no_fdi) { b64(&pi, 0); b64(&pi, 0); for (int k = 0; k < 20; ++k) b8(&pi, (unsigned)rnd()); }
    b32(&pi, (uint32_t)enc.n); bput(&pi, enc.p, enc.n);
    b32(&pi, nleg); bput(&pi, leg.p, leg.n);
    /* the path hash index: hashes (not read) */
    buf ph = { 0 };
    b32(&ph, (uint32_t)nf);
    for (size_t i = 0; i < nf; ++i) { b64(&ph, rnd()); b32(&ph, (uint32_t)loc[i]); }
    b32(&ph, 0);
    /* the full directory index: folders in first-seen order */
    buf fd = { 0 };
    const char *dirs[64];
    size_t nd = 0;
    for (size_t i = 0; i < nf; ++i) {
        size_t d = 0;
        while (d < nd && strcmp(dirs[d], f[i].dir) != 0) ++d;
        if (d == nd) dirs[nd++] = f[i].dir;
    }
    b32(&fd, (uint32_t)nd);
    for (size_t d = 0; d < nd; ++d) {
        fstr(&fd, dirs[d], 0);                               /* (folder names keep their NUL, as Weltall's) */
        uint32_t c = 0;
        for (size_t i = 0; i < nf; ++i) c += strcmp(f[i].dir, dirs[d]) == 0;
        b32(&fd, c);
        for (size_t i = 0; i < nf; ++i) {
            if (strcmp(f[i].dir, dirs[d]) != 0) continue;
            fdi_str(&fd, o->ver, f[i].name, f[i].utf16);
            b32(&fd, (uint32_t)(o->bad_loc && i == 0 ? (int32_t)enc.n + 5 : loc[i]));
        }
    }
    uint64_t pho = io + pi.n, fdo = pho + ph.n;
    for (int k = 0; k < 8; ++k) { pi.p[ph_at + k] = (unsigned char)(pho >> (8 * k)); pi.p[ph_at + 8 + k] = (unsigned char)((uint64_t)ph.n >> (8 * k)); }
    if (!o->no_fdi) for (int k = 0; k < 8; ++k) { pi.p[fd_at + k] = (unsigned char)(fdo >> (8 * k)); pi.p[fd_at + 8 + k] = (unsigned char)((uint64_t)fd.n >> (8 * k)); }
    uint64_t isz = pi.n;
    bput(A, pi.p, pi.n); bput(A, ph.p, ph.n);
    if (!o->no_fdi) bput(A, fd.p, fd.n);
    for (int k = 0; k < 16; ++k) b8(A, 0);
    b8(A, o->enc_index ? 1 : 0);
    unsigned char ih[20];
    for (int k = 0; k < 20; ++k) ih[k] = (unsigned char)rnd();
    b32(A, 0x5A6F12E1u); b32(A, o->ver); b64(A, io); b64(A, isz); bput(A, ih, 20);
    static const char *names[5] = { "Zlib", "Oodle", "", "", "" };
    for (int q = 0; q < 5; ++q) { unsigned char nm[32] = { 0 }; memcpy(nm, names[q], strlen(names[q])); bput(A, nm, 32); }
    free(enc.p); free(leg.p); free(pi.p); free(ph.p); free(fd.p); free(loc);
}

/* UEPAK 3: Oodle Kraken entries decoded (members, their bytes in the content, made again from records); Oodle
 * entries that do not decode keep their blocks RAW; UEPAK 2's records are closed by UEPAK 3 too */
static void case_ue3(int pv)
{
    const vg_plugin *P2 = vg_plugin_find("UEPAK", 2), *P3 = vg_plugin_find("UEPAK", (uint32_t)pv);
    CHECK(P3 != NULL && P3->decode && P3->encoder_open);
    if (!P3) return;
    unsigned char *zeros = calloc(70000, 1);
    for (uint32_t ver = 11; ver <= 12; ++ver) {
        ue10file F[] = {
            { "/", "Atlas.uproject", TEXT, 3000, 0, 0, 0, 0, 0, 0, 0 },
            { "Atlas/Content/", "Text.uexp", TEXT + 5, 200000, UM_KRAKEN, 65536, 0, 0, 0, 0, 0 },  /* 4 Kraken blocks */
            { "Atlas/Content/", "Zero.ubulk", zeros, 70000, UM_KRAKEN, 65536, 0, 0, 0, 0, 0 },     /* one byte repeated */
            { "Atlas/Content/", "One.uasset", MIXED + 9, 30000, UM_KRAKEN, 65536, 0, 0, 0, 0, 0 }, /* one block */
            { "Atlas/Content/", "Z.uasset", MIXED + 3, 90000, UM_ZLIB, 65536, 0, 0, 0, 0, 0 },     /* zlib beside them */
            { "Engine/", "Noise.bin", RAND, 20000, UM_OODLE, 65536, 0, 0, 0, 0, 0 },               /* not a stream: RAW */
            { "Engine/", "Secret.bin", TEXT, 20000, UM_KRAKEN, 65536, 1, 0, 0, 0, 0 },             /* encrypted: opaque */
        };
        size_t nf = sizeof F / sizeof *F;
        ue10opt o = { ver, 0, 0, 0, 0 };
        uebuilt U;
        build_ue10(&o, F, nf, &U);
        char label[32];
        snprintf(label, sizeof label, "UEPAK %d v%u", pv, ver);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, U.a.p, U.a.n);
        CHECK(P3->recognise(&r) == 1);
        P = P3;
        ptest_buf content, record;
        char err[256] = "";
        int ok = round_trip(label, U.a.p, U.a.n, &content, &record, 300);
        listing l;
        CHECK(do_list(U.a.p, U.a.n, &l, err) == VG_OK);
        CHECK(nfiles(&l) == nf - 1);                             /* only the encrypted one is not a member */
        if (ok) {
            for (size_t i = 0; i < nf; ++i) {
                if (F[i].encrypted || F[i].method == UM_OODLE) continue;
                char path[256];
                snprintf(path, sizeof path, "%s%s", strcmp(F[i].dir, "/") ? F[i].dir : "", F[i].name);
                CHECK(member_is(&l, &content, path, F[i].data, F[i].n));
            }
            const lmember *nz = find_member(&l, "Engine/Noise.bin");
            CHECK(nz != NULL && nz->size == 20000);              /* RAW: its content zeros, its bytes in the record */
            CHECK(find_member(&l, "Engine/Secret.bin") == NULL);
            /* the Kraken entries' stored bytes are not in the record (a stored quantum's bytes are a hole) */
            CHECK(record.n + 200000 < U.a.n);
        }
        /* UEPAK 2 keeps them opaque; its record is closed by UEPAK 3 as UEPAK 2 closes it, and not the other way */
        P = P2;
        ptest_buf c2, r2;
        CHECK(do_decode(U.a.p, U.a.n, &c2, &r2, err) == VG_OK);
        ptest_mem cm, rm, cm3, rm3;
        vg_reader cr2 = ptest_reader(&cm, c2.p, c2.n), rr2 = ptest_reader(&rm, r2.p, r2.n);
        CHECK(P3->encoded_size(&cr2, &rr2, err, sizeof err) == U.a.n);
        void *e3 = P3->encoder_open(&cr2, &rr2, err, sizeof err);
        CHECK(e3 != NULL);
        if (e3) {
            unsigned char *out = malloc(U.a.n);
            CHECK(P3->encode(e3, 0, out, U.a.n, err, sizeof err) == VG_OK && memcmp(out, U.a.p, U.a.n) == 0);
            free(out);
            P3->encoder_close(e3);
        }
        if (ok) {
            vg_reader cr3 = ptest_reader(&cm3, content.p, content.n), rr3 = ptest_reader(&rm3, record.p, record.n);
            CHECK(P2->encoded_size(&cr3, &rr3, err, sizeof err) == UINT64_MAX);
            CHECK(P2->encoder_open(&cr3, &rr3, err, sizeof err) == NULL);
            /* a record whose Oodle unit is for other sizes is refused when the encoder opens */
            if (content.n > 10) {
                ptest_buf other = { 0 };
                ptest_buf_write(&other, content.p, content.n);
                other.p[3000 + 100] ^= 0x40;   /* a byte of Text.uexp's first (stored) block: its stream differs */
                vg_reader cro = ptest_reader(&cm3, other.p, other.n);
                void *eo = P3->encoder_open(&cro, &rr3, err, sizeof err);
                CHECK(eo != NULL);
                if (eo) {
                    unsigned char *out = malloc(U.a.n);
                    CHECK(P3->encode(eo, 0, out, U.a.n, err, sizeof err) != VG_OK || memcmp(out, U.a.p, U.a.n) != 0);
                    free(out);
                    P3->encoder_close(eo);
                }
                free(other.p);
            }
        }
        fprintf(stderr, "  %s: %zu bytes, %zu members, record %zu\n", label, U.a.n, nfiles(&l), record.n);
        free_listing(&l);
        free(content.p); free(record.p); free(c2.p); free(r2.p); free(U.a.p);
    }
    free(zeros);
}


/* ---- UEPAK 7 (arc-oodle-e): exact or refused ------------------------------------------------------------------ */

static uint64_t kept_of(const vg_plugin *Q, const ptest_buf *rec)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, rec->p, rec->n);
    return Q->record_kept(&r);
}

/* Q's encoder over (content, record): opens, and makes a[0, n) again */
static int closes(const vg_plugin *Q, const ptest_buf *c, const ptest_buf *r, const unsigned char *a, size_t n, char *err)
{
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c->p, c->n), rr = ptest_reader(&rm, r->p, r->n);
    void *e = Q->encoder_open(&cr, &rr, err, 256);
    if (!e) return 0;
    unsigned char *out = malloc(n ? n : 1);
    int ok = Q->encode(e, 0, out, n, err, 256) == VG_OK && memcmp(out, a, n) == 0;
    free(out);
    Q->encoder_close(e);
    return ok;
}

static void case_ue7(void)
{
    const vg_plugin *P2 = vg_plugin_find("UEPAK", 2), *P6 = vg_plugin_find("UEPAK", 6), *P7 = vg_plugin_find("UEPAK", 7);
    CHECK(P7 != NULL && P7->record_kept != NULL && P7->decode && P7->encoder_open);
    if (!P7) return;
    unsigned char *zeros = calloc(70000, 1);
    char err[256] = "";
    /* 1. exact: stored, Kraken blocks in forms (stored quanta and blocks, fills), zlib blocks the family makes; an entry
     *    whose Oodle "block" is not a stream is damaged as shipped: "<path>.oodle", its stored bytes in the content */
    for (int damaged = 0; damaged <= 1; ++damaged) {
        ue10file F[] = {
            { "/", "Atlas.uproject", TEXT, 3000, 0, 0, 0, 0, 0, 0, 0 },
            { "Atlas/Content/", "Text.uexp", TEXT + 5, 200000, UM_KRAKEN, 65536, 0, 0, 0, 0, 0 },
            { "Atlas/Content/", "Zero.ubulk", zeros, 70000, UM_KRAKEN, 65536, 0, 0, 0, 0, 0 },
            { "Atlas/Content/", "Z.uasset", MIXED + 3, 90000, UM_ZLIB, 65536, 0, 0, 0, 0, 0 },
            { "Engine/", "Noise.bin", RAND, 20000, UM_OODLE, 65536, 0, 0, 0, 0, 0 },
        };
        size_t nf = damaged ? 5 : 4;
        ue10opt o = { 12, 0, 0, 0, 0 };
        uebuilt U;
        build_ue10(&o, F, nf, &U);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, U.a.p, U.a.n);
        CHECK(P7->recognise(&r) == 1);
        P = P7;
        ptest_buf content, record;
        int ok = round_trip(damaged ? "UEPAK 7 damaged" : "UEPAK 7", U.a.p, U.a.n, &content, &record, 300);
        listing l;
        CHECK(do_list(U.a.p, U.a.n, &l, err) == VG_OK);
        CHECK(l.order_ok && l.parents_ok);
        CHECK(nfiles(&l) == nf);
        if (ok) {
            for (size_t i = 0; i < 4; ++i) {
                char path[256];
                snprintf(path, sizeof path, "%s%s", strcmp(F[i].dir, "/") ? F[i].dir : "", F[i].name);
                CHECK(member_is(&l, &content, path, F[i].data, F[i].n));
            }
            CHECK(kept_of(P7, &record) == 0);
            CHECK(record.n < 3000);   /* forms, family units, the directory: no block's bytes */
            CHECK(memmem(record.p, record.n, "VGOODF1", 7) != NULL && memmem(record.p, record.n, "VGOOD4", 6) == NULL);
            CHECK(record.n >= 64 && rd64t(record.p + record.n - 64 + 8) >> 32 == 6);   /* the trailer's layout word */
            if (damaged) {
                CHECK(find_member(&l, "Engine/Noise.bin") == NULL);
                const lmember *nz = find_member(&l, "Engine/Noise.bin.oodle");
                CHECK(nz != NULL && nz->size == 20000 / 2 + 3);
                /* its bytes: the entry's data as it is in the archive */
                if (nz && nz->at + nz->size <= content.n) {
                    const unsigned char *hit = memmem(U.a.p, U.a.n, content.p + nz->at, (size_t)nz->size);
                    CHECK(hit != NULL);
                }
            }
            /* UEPAK 6 keeps the Oodle blocks' records (a fallback); UEPAK 7 refuses to close that record; UEPAK 6
             * refuses UEPAK 7's layout */
            P = P6;
            ptest_buf c6, r6;
            CHECK(do_decode(U.a.p, U.a.n, &c6, &r6, err) == VG_OK);
            CHECK(kept_of(P6, &r6) > 0);
            CHECK(!closes(P7, &c6, &r6, U.a.p, U.a.n, err) && strstr(err, "closes no fallback"));
            CHECK(!closes(P6, &content, &record, U.a.p, U.a.n, err));
            CHECK(kept_of(P6, &record) == UINT64_MAX);
            free(c6.p); free(r6.p);
        }
        fprintf(stderr, "  UEPAK 7%s: %zu bytes, %zu members, record %zu\n", damaged ? " (damaged entry)" : "", U.a.n, nfiles(&l), record.n);
        free_listing(&l);
        free(content.p); free(record.p); free(U.a.p);
    }
    /* 2. refused: an encrypted entry, an Oodle Kraken LZ block (in list and decode alike) */
    for (int k = 0; k < 2; ++k) {
        ue10file F[] = {
            { "/", "Atlas.uproject", TEXT, 3000, 0, 0, 0, 0, 0, 0, 0 },
            { "Engine/", k ? "Lz.bin" : "Secret.bin", k ? (const unsigned char *)LZ_TEXT : TEXT, k ? LZ_TEXT_N : 20000, k ? UM_KRAKENLZ : UM_ZLIB, 65536, k ? 0 : 1, 0, 0, 0, 0 },
        };
        ue10opt o = { 12, 0, 0, 0, 0 };
        uebuilt U;
        build_ue10(&o, F, 2, &U);
        P = P7;
        listing l;
        ptest_buf content, record;
        const char *want = k ? "LZ or entropy chunk" : "encrypted";
        CHECK(do_list(U.a.p, U.a.n, &l, err) == VG_ERR && strstr(err, want));
        free_listing(&l);
        CHECK(do_decode(U.a.p, U.a.n, &content, &record, err) == VG_ERR && strstr(err, want));
        if (k) fprintf(stderr, "  refused: %s\n", err);
        free(content.p); free(record.p);
        /* UEPAK 6 takes it with a fallback; the LZ block decodes to its text */
        P = P6;
        CHECK(do_decode(U.a.p, U.a.n, &content, &record, err) == VG_OK && (!k || memmem(content.p, content.n, LZ_TEXT, LZ_TEXT_N) != NULL));
        CHECK(kept_of(P6, &record) > 0);
        free(content.p); free(record.p); free(U.a.p);
    }
    /* 3. versions up to 9: zlib blocks damaged as shipped (one that does not inflate, one with a wrong Adler-32) are
     *    "<path>.zlib"; a block no zlib setting makes (level 0) and an entry of another method are refused */
    {
        ueopt o = { 8, 0, 0, 0, 0 };
        uefile F[] = {
            { "Stored.bin", MIXED, 3000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            { "Good.bin", TEXT, 100000, UM_ZLIB, 6, 0, 0, 65536, 0, 0, 0, 0, 0 },
            { "Raw.bin", TEXT + 99, 150000, UM_ZLIB, 6, 0, 0, 65536, 0, 0, 0, 1, 0 },
            { "Adler.bin", MIXED + 3, 70000, UM_ZLIB, 6, 0, 0, 65536, 0, 0, 0, 0, 0, 1 },
        };
        uebuilt U;
        build_ue(&o, F, 4, &U);
        P = P7;
        ptest_buf content, record;
        int ok = round_trip("UEPAK 7 v8 damaged", U.a.p, U.a.n, &content, &record, 200);
        listing l;
        CHECK(do_list(U.a.p, U.a.n, &l, err) == VG_OK);
        CHECK(nfiles(&l) == 4);
        if (ok) {
            CHECK(member_is(&l, &content, "Stored.bin", MIXED, 3000));
            CHECK(member_is(&l, &content, "Good.bin", TEXT, 100000));
            CHECK(find_member(&l, "Raw.bin") == NULL && find_member(&l, "Adler.bin") == NULL);
            const lmember *a = find_member(&l, "Raw.bin.zlib"), *b = find_member(&l, "Adler.bin.zlib");
            CHECK(a != NULL && b != NULL);
            if (b && b->at + b->size <= content.n) CHECK(memmem(U.a.p, U.a.n, content.p + b->at, (size_t)b->size) != NULL);
            CHECK(kept_of(P7, &record) == 0);
        }
        free_listing(&l);
        free(content.p); free(record.p); free(U.a.p);
        /* UEPAK 2's record of a pak it makes exactly (stored, family zlib): UEPAK 7 closes it */
        uebuilt V;
        build_ue(&o, F, 2, &V);
        P = P2;
        CHECK(do_decode(V.a.p, V.a.n, &content, &record, err) == VG_OK && kept_of(P2, &record) == 0);
        CHECK(closes(P7, &content, &record, V.a.p, V.a.n, err));
        free(content.p); free(record.p); free(V.a.p);
    }
    {
        ueopt o = { 8, 0, 0, 0, 0 };
        uefile F[] = { { "Tokens.bin", TEXT, 100000, UM_ZLIB, 0, 0, 0, 65536, 0, 0, 0, 0, 0 } };
        uebuilt U;
        build_ue(&o, F, 1, &U);
        P = P7;
        ptest_buf content, record;
        CHECK(do_decode(U.a.p, U.a.n, &content, &record, err) == VG_ERR && strstr(err, "no zlib setting"));
        free(content.p); free(record.p); free(U.a.p);
        ueopt o7 = { 7, 0, 0, 0, 0 };   /* (version 7: the method field 4, not zlib's) */
        uefile G[] = { { "Other.bin", RAND, 10000, UM_OODLE, 0, 0, 0, 65536, 0, 0, 0, 0, 0 } };
        build_ue(&o7, G, 1, &U);
        CHECK(do_decode(U.a.p, U.a.n, &content, &record, err) == VG_ERR && strstr(err, "method"));
        free(content.p); free(record.p); free(U.a.p);
    }
    /* 4. cut short: an entry whose data runs past the archive's end */
    {
        ueopt o = { 8, 0, 0, 0, 0 };
        uefile F[] = { { "A.bin", TEXT, 1000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, { "B.bin", MIXED, 2000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } };
        uebuilt U;
        build_ue(&o, F, 2, &U);
        unsigned char *nm = memmem(U.a.p + 3000, U.a.n - 3000, "B.bin", 6);
        CHECK(nm != NULL);
        if (nm) {
            uint64_t off = U.a.n - 10;
            for (int k = 0; k < 8; ++k) nm[6 + k] = (unsigned char)(off >> (8 * k));
            P = P7;
            listing l;
            CHECK(do_list(U.a.p, U.a.n, &l, err) == VG_ERR && strncmp(err, "cut short: the format says ", 27) == 0);
            char tail[64];
            snprintf(tail, sizeof tail, " bytes, the file has %zu", U.a.n);
            CHECK(strstr(err, tail) != NULL && strstr(err, tail)[strlen(tail)] == 0);
            free_listing(&l);
        }
        free(U.a.p);
    }
    free(zeros);
}

static void case_ue10(void)
{
    const vg_plugin *P1 = vg_plugin_find("UEPAK", 1), *P2 = vg_plugin_find("UEPAK", 2);
    CHECK(P2 != NULL && P2->decode && P2->encoder_open);
    if (!P2) return;
    for (uint32_t ver = 10; ver <= 12; ++ver) {
        ue10file F[] = {
            { "/", "Atlas.uproject", TEXT, 3000, 0, 0, 0, 0, 0, 0, 0 },
            { "Atlas/Content/", "Level01.umap", MIXED, 90000, 0, 0, 0, 1, 0, 0, 0 },              /* stored, 64-bit fields */
            { "Atlas/Content/", "Text.uexp", TEXT + 5, 200000, UM_ZLIB, 65536, 0, 0, 0, 0, 0 },   /* 4 zlib blocks */
            { "Atlas/Content/", "One.uasset", MIXED + 9, 30000, UM_ZLIB, 65536, 0, 0, 0, 0, 0 },  /* one block: no sizes stored */
            { "Atlas/Content/", "Odd.ubulk", TEXT + 77, 150000, UM_ZLIB, 100000, 0, 0, 0, 0, 0 }, /* block size stated (0x3F) */
            { "Engine/Config/", "Base.ini", TEXT + 3, 777, 0, 0, 0, 0, 1, 0, 0 },                 /* not encoded */
            { "Engine/Config/", "Zipped.ini", TEXT + 11, 70000, UM_ZLIB, 65536, 0, 0, 1, 0, 0 },  /* not encoded, zlib */
            { "Engine/", "Oodle.bin", RAND, 20000, UM_OODLE, 65536, 0, 0, 0, 0, 0 },              /* another method: opaque */
            { "Engine/", "Secret.bin", TEXT, 20000, UM_ZLIB, 65536, 1, 0, 0, 0, 0 },              /* encrypted: opaque */
            { "Engine/", "Again.ini", NULL, 0, 0, 0, 0, 0, 0, 6, 0 },                            /* Base.ini's entry again */
            { "Engine/", "Wide.txt", MIXED + 1, 555, 0, 0, 0, 0, 0, 0, ver < 12 },               /* a UTF-16 name (10, 11) */
            { "Atlas/Content/", "Empty.uasset", TEXT, 0, 0, 0, 0, 0, 0, 0, 0 },
        };
        F[9].data = F[5].data; F[9].n = F[5].n;
        size_t nf = sizeof F / sizeof *F;
        ue10opt o = { ver, 0, 0, 0, 0 };
        uebuilt U;
        build_ue10(&o, F, nf, &U);
        char label[32];
        snprintf(label, sizeof label, "v%u", ver);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, U.a.p, U.a.n);
        CHECK(P1->recognise(&r) == 0);                           /* UEPAK 1 does not take it */
        CHECK(P2->recognise(&r) == 1);
        P = P2;
        ptest_buf content, record;
        char err[256] = "";
        int ok = round_trip(label, U.a.p, U.a.n, &content, &record, 300);
        listing l;
        CHECK(do_list(U.a.p, U.a.n, &l, err) == VG_OK);
        if (l.n == 0) fprintf(stderr, "  %s: list: %s\n", label, err);
        CHECK(l.order_ok && l.parents_ok);
        CHECK(nfiles(&l) == nf - 2);                             /* Oodle and Secret are not members */
        if (ok) {
            for (size_t i = 0; i < nf; ++i) {
                if (F[i].method == UM_OODLE || F[i].encrypted) continue;
                char path[256];
                snprintf(path, sizeof path, "%s%s", strcmp(F[i].dir, "/") ? F[i].dir : "", F[i].name);
                CHECK(member_is(&l, &content, path, F[i].data, F[i].n));
            }
            CHECK(find_member(&l, "Engine/Oodle.bin") == NULL && find_member(&l, "Engine/Secret.bin") == NULL);
        }
        rstats s = rstat(&record, U.nb);
        CHECK(s.ok);
        /* encoded entries keep their headers (their hashes are not in the index); the two that do not encode give them */
        CHECK(s.hdrk == 9 && s.hoff == 0 && s.raw == 0 && s.kinds[3] == 2 && s.kinds[2] == 4 && s.kinds[1] == 5);
        fprintf(stderr, "  %s: %zu bytes, %zu members, record %zu (headers kept %llu)\n", label, U.a.n, nfiles(&l), record.n, (unsigned long long)s.hdrk);
        free_listing(&l);
        free(content.p); free(record.p); free(U.a.p);
    }
    /* refused: no full directory index, a count that is not the directory's, an entry place past the encoded bytes,
     * an encrypted index */
    ue10file G[] = { { "/", "A.bin", TEXT, 1000, 0, 0, 0, 0, 0, 0, 0 }, { "X/", "B.bin", MIXED, 2000, 0, 0, 0, 0, 0, 0, 0 } };
    static const struct { ue10opt o; const char *needle; } R[] = {
        { { 11, 1, 0, 0, 0 }, "no full directory index" },
        { { 11, 0, 1, 0, 0 }, "names 2 files" },
        { { 12, 0, 0, 1, 0 }, "past the encoded entries" },
        { { 10, 0, 0, 0, 1 }, "encrypted" },
    };
    P = P2;
    for (size_t i = 0; i < sizeof R / sizeof *R; ++i) {
        uebuilt U;
        build_ue10(&R[i].o, G, 2, &U);
        ptest_buf content, record;
        char err[256] = "";
        int r = do_decode(U.a.p, U.a.n, &content, &record, err);
        CHECK(r == VG_ERR && strstr(err, R[i].needle));
        if (r != VG_ERR || !strstr(err, R[i].needle)) fprintf(stderr, "  refusal %zu: \"%s\"\n", i, err);
        free(content.p); free(record.p); free(U.a.p);
    }
    /* flipped bytes in the indexes and footer: never a crash, what decodes round-trips */
    {
        ue10opt o = { 12, 0, 0, 0, 0 };
        ue10file H[] = { { "/", "A.bin", TEXT, 3000, 0, 0, 0, 0, 0, 0, 0 }, { "X/", "B.bin", MIXED, 70000, UM_ZLIB, 16384, 0, 0, 0, 0, 0 },
                         { "X/", "C.bin", RAND, 500, 0, 0, 0, 0, 1, 0, 0 } };
        uebuilt U;
        build_ue10(&o, H, 3, &U);
        unsigned char *x = malloc(U.a.n);
        int decoded = 0, bad = 0;
        size_t tailn = U.a.n - 3000 - 70000;                     /* (roughly the indexes and the footer) */
        for (int it = 0; it < 3000; ++it) {
            memcpy(x, U.a.p, U.a.n);
            int flips = 1 + (int)(rnd() % 3);
            for (int k = 0; k < flips; ++k) x[U.a.n - 1 - (size_t)(rnd() % (tailn < 2000 ? tailn : 2000))] = it % 5 == 0 ? 0xFF : (unsigned char)rnd();
            listing l;
            if (do_list(x, U.a.n, &l, (char[256]){0}) == VG_OK) free_listing(&l); else free_listing(&l);
            ptest_buf content, record;
            char err[256];
            if (do_decode(x, U.a.n, &content, &record, err) == VG_OK) {
                decoded++;
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, record.p, record.n);
                void *e = P->encoder_open(&cr, &rr, err, sizeof err);
                unsigned char *out = malloc(U.a.n);
                if (!e || P->encode(e, 0, out, U.a.n, err, sizeof err) != VG_OK || memcmp(out, x, U.a.n) != 0) bad++;
                free(out);
                if (e) P->encoder_close(e);
            }
            free(content.p); free(record.p);
        }
        CHECK(bad == 0);
        fprintf(stderr, "  v12 flipped: %d of 3000 decoded, all made again\n", decoded);
        free(x); free(U.a.p);
    }
}

/* UEPAK 2 reads versions 1 to 9 as UEPAK 1 does: the same members and the very same record, and each reads the other's */
static void case_ue2_same(void)
{
    const vg_plugin *P1 = vg_plugin_find("UEPAK", 1), *P2 = vg_plugin_find("UEPAK", 2);
    static const ueopt V[] = { { 1, 0, 0, 0, 0 }, { 3, 0, 2048, 0, 0 }, { 6, 0, 0, 0, 1 }, { 7, 0, 4096, 0, 0 }, { 8, 1, 0, 0, 1 }, { 8, 0, 2048, 0, 0 }, { 9, 0, 0, 0, 1 } };
    for (size_t v = 0; v < sizeof V / sizeof *V; ++v) {
        int z = V[v].ver >= 3;
        uefile F[] = {
            { "Atlas/Content/Maps/Level01.umap", TEXT, 70000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            { "Atlas/Content/Text.uexp", TEXT, 200000, z ? UM_ZLIB : 0, 6, 0, 0, 65536, 0, 0, 0, 0, 0 },
            { "Junk.bin", MIXED, 5000, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0 },
            { "Oodle.bin", RAND, 10000, z ? UM_OODLE : 0, 0, 0, 0, 65536, 0, 0, 0, 0, 0 },
        };
        uebuilt U;
        build_ue(&V[v], F, 4, &U);
        ptest_buf c1, r1, c2, r2;
        char err[256] = "";
        P = P1; CHECK(do_decode(U.a.p, U.a.n, &c1, &r1, err) == VG_OK);
        P = P2; CHECK(do_decode(U.a.p, U.a.n, &c2, &r2, err) == VG_OK);
        CHECK(c1.n == c2.n && r1.n == r2.n && memcmp(c1.p, c2.p, c1.n) == 0 && memcmp(r1.p, r2.p, r1.n) == 0);
        listing l1, l2;
        P = P1; CHECK(do_list(U.a.p, U.a.n, &l1, err) == VG_OK);
        P = P2; CHECK(do_list(U.a.p, U.a.n, &l2, err) == VG_OK);
        int same = l1.n == l2.n;
        for (size_t i = 0; same && i < l1.n; ++i) same = strcmp(l1.m[i].path, l2.m[i].path) == 0 && l1.m[i].size == l2.m[i].size && l1.m[i].at == l2.m[i].at;
        CHECK(same);
        /* each version's encoder over the other's record */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c1.p, c1.n), rr = ptest_reader(&rm, r1.p, r1.n);
        void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
        unsigned char *out = malloc(U.a.n);
        CHECK(e && P2->encode(e, 0, out, U.a.n, err, sizeof err) == VG_OK && memcmp(out, U.a.p, U.a.n) == 0);
        if (e) P2->encoder_close(e);
        free(out);
        free_listing(&l1); free_listing(&l2);
        free(c1.p); free(r1.p); free(c2.p); free(r2.p); free(U.a.p);
    }
}

/* ---- the other formats -------------------------------------------------------------------------------------------- */

static void case_idpak(void)
{
    P = vg_plugin_find("IDPAK", 1);
    buf A = { 0 };
    bput(&A, "PACK", 4); b32(&A, 0); b32(&A, 0);
    const char *names[] = { "maps/base1.bsp", "pics/colormap.pcx", "sound/empty.wav", "textures/e1u1/x.wal" };
    const unsigned char *data[] = { TEXT, MIXED, TEXT, RAND };
    size_t sizes[] = { 30000, 4000, 0, 9999 }, offs[4];
    for (int i = 0; i < 4; ++i) { offs[i] = A.n; bput(&A, data[i], sizes[i]); if (i == 1) bput(&A, "junk", 4); }
    uint32_t dir = (uint32_t)A.n;
    for (int i = 0; i < 4; ++i) { unsigned char nm[56] = { 0 }; memcpy(nm, names[i], strlen(names[i])); bput(&A, nm, 56); b32(&A, (uint32_t)offs[i]); b32(&A, (uint32_t)sizes[i]); }
    for (int k = 0; k < 4; ++k) { A.p[4 + k] = (unsigned char)(dir >> (8 * k)); A.p[8 + k] = (unsigned char)((4 * 64) >> (8 * k)); }
    ptest_buf content, record;
    char err[256] = "";
    ptest_mem m;
    vg_reader r = ptest_reader(&m, A.p, A.n);
    CHECK(P->recognise(&r) == 1);
    CHECK(round_trip("idpak", A.p, A.n, &content, &record, 100));
    listing l;
    CHECK(do_list(A.p, A.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && nfiles(&l) == 4);
    for (int i = 0; i < 4; ++i) CHECK(member_is(&l, &content, names[i], data[i], sizes[i]));
    rstats s = rstat(&record, NULL);
    CHECK(s.ok && s.gapk == 1 && s.bodies == 4 && s.kinds[0] == 2);
    fprintf(stderr, "  idpak: %zu bytes, record %zu\n", A.n, record.n);
    free_listing(&l);
    free(content.p); free(record.p);

    /* recognition (12-14): the archive above with one thing wrong in its directory is not a PACK */
    size_t e0 = dir, e3 = dir + 3 * 64;
    struct { size_t at; unsigned char v; int ok; const char *what; } flips[] = {
        { e0, 0, 0, "the first entry has no name" },
        { e3, 0, 0, "the last entry has no name" },
        { e0 + 4, 0x07, 0, "a control byte in a name" },
        { e3 + 10, 0x7F, 0, "DEL in a name" },
        { e0 + 4, 0xE9, 1, "a Windows-1252 byte in a name" },
        { e0 + 59, 0x01, 0, "a file's offset past the end" },
        { e3 + 63, 0x01, 0, "a file's size past the end" },
    };
    for (size_t i = 0; i < sizeof flips / sizeof *flips; ++i) {
        unsigned char keep = A.p[flips[i].at];
        A.p[flips[i].at] = flips[i].v;
        r = ptest_reader(&m, A.p, A.n);
        int got = P->recognise(&r);
        if (got != flips[i].ok) fprintf(stderr, "  idpak recognise: %s: %d\n", flips[i].what, got);
        CHECK(got == flips[i].ok);
        A.p[flips[i].at] = keep;
    }
    /* a file before the header's end: refused with bytes, accepted with none (an empty file's offset says nothing) */
    unsigned char keep8[8];
    memcpy(keep8, A.p + e0 + 56, 8);
    memset(A.p + e0 + 56, 0, 8); A.p[e0 + 56] = 4; A.p[e0 + 60] = 8;
    r = ptest_reader(&m, A.p, A.n);
    CHECK(P->recognise(&r) == 0);
    memset(A.p + e0 + 56, 0, 8);
    r = ptest_reader(&m, A.p, A.n);
    CHECK(P->recognise(&r) == 1);
    memcpy(A.p + e0 + 56, keep8, 8);
    /* a 56-byte name with no NUL (the field full) is still a name */
    unsigned char keepn[56];
    memcpy(keepn, A.p + e0, 56);
    memset(A.p + e0, 'n', 56);
    r = ptest_reader(&m, A.p, A.n);
    CHECK(P->recognise(&r) == 1);
    memcpy(A.p + e0, keepn, 56);
    /* an empty directory: not a PACK (nothing to list), even a header alone */
    for (int k = 0; k < 4; ++k) A.p[8 + k] = 0;
    r = ptest_reader(&m, A.p, A.n);
    CHECK(P->recognise(&r) == 0);
    r = ptest_reader(&m, "PACK\x0c\0\0\0\0\0\0\0", 12);
    CHECK(P->recognise(&r) == 0);
    free(A.p);

    /* A Bethesda plugin's AI package record (Skyrim.esm's PACK records, members of ESP): "PACK", its data's size, flags
     * of 0, its form ID, then subrecords. The header's check alone takes it (the size for the directory's offset, the
     * flags for an empty directory, 24 bytes from the offset to the end); recognition refuses it */
    buf E = { 0 };
    bput(&E, "PACK", 4); b32(&E, 0); b32(&E, 0); b32(&E, 0x050009C6u); b32(&E, 0); b32(&E, 0x2C);
    const char *edid = "ccAARSSE001MaintenanceSandbox";
    bput(&E, "EDID", 4); b8(&E, (unsigned)strlen(edid) + 1); b8(&E, 0); bput(&E, edid, strlen(edid) + 1);
    bput(&E, "PKDT", 4); b8(&E, 12); b8(&E, 0); b32(&E, 0x400); b32(&E, 0x12); b32(&E, 0);
    bput(&E, "PSDT", 4); b8(&E, 12); b8(&E, 0); bput(&E, MIXED, 12);
    for (int s = 0; s < 40; ++s) { bput(&E, "ANAM", 4); b8(&E, 64); b8(&E, 0); bput(&E, TEXT + 64 * s, 64); }
    uint32_t ds = (uint32_t)E.n - 24;
    for (int k = 0; k < 4; ++k) E.p[4 + k] = (unsigned char)(ds >> (8 * k));
    r = ptest_reader(&m, E.p, E.n);
    CHECK(P->recognise(&r) == 0);
    /* and every other PAK plugin leaves it alone too */
    for (int i = 0; i < 4; ++i) {
        static const char *pn[] = { "UEPAK", "CHROMEPAK", "TENTONSPAK", "UEPAK" };
        const vg_plugin *Q = vg_plugin_find(pn[i], i == 3 ? 2 : 1);
        CHECK(Q && Q->recognise(&r) == 0);
    }
    free(E.p);
}

static void case_tentons(void)
{
    P = vg_plugin_find("TENTONSPAK", 1);
    buf A = { 0 };
    bput(&A, "PAK\0V11\0", 8); b32(&A, 0); b32(&A, 0);
    const char *names[] = { "sfx/a.ogg", "music/b.ogg", "gfx/c.png" };
    const unsigned char *data[] = { RAND, TEXT, MIXED };
    size_t sizes[] = { 1000, 50000, 3333 }, offs[3];
    for (int i = 0; i < 3; ++i) { offs[i] = A.n; bput(&A, data[i], sizes[i]); }
    uint32_t io = (uint32_t)A.n;
    b32(&A, 3);
    for (int i = 0; i < 3; ++i) { bput(&A, names[i], strlen(names[i]) + 1); b32(&A, (uint32_t)offs[i]); b32(&A, (uint32_t)sizes[i]); b32(&A, 0x50E226FFu); b32(&A, 0x20); }
    for (int k = 0; k < 4; ++k) { A.p[8 + k] = (unsigned char)(io >> (8 * k)); A.p[12 + k] = (unsigned char)(A.n >> (8 * k)); }
    ptest_buf content, record;
    char err[256] = "";
    CHECK(round_trip("tentons", A.p, A.n, &content, &record, 100));
    listing l;
    CHECK(do_list(A.p, A.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && nfiles(&l) == 3);
    for (int i = 0; i < 3; ++i) CHECK(member_is(&l, &content, names[i], data[i], sizes[i]));
    rstats s = rstat(&record, NULL);
    CHECK(s.ok && s.bodies == 0);
    free_listing(&l);
    free(content.p); free(record.p); free(A.p);
}

static void case_chrome(void)
{
    P = vg_plugin_find("CHROMEPAK", 1);
    for (int v = 4; v <= 5; ++v) {
        buf A = { 0 };
        uint16_t ids[] = { 400, 401, 402, 9000 };
        size_t sizes[] = { 2000, 0, 7000, 123 };
        const unsigned char *data[] = { TEXT, TEXT, MIXED, RAND };
        size_t nres = 4, tn = v == 4 ? 9 + 6 * (nres + 1) : 12 + 6 * (nres + 1) + 4;
        if (v == 4) { b32(&A, 4); b32(&A, (uint32_t)nres); b8(&A, 1); }
        else { b32(&A, 5); b32(&A, 1); b8(&A, (unsigned)nres); b8(&A, 0); b8(&A, 1); b8(&A, 0); }
        size_t off = tn;
        for (size_t i = 0; i <= nres; ++i) {
            b8(&A, i < nres ? ids[i] & 0xFF : 0); b8(&A, i < nres ? ids[i] >> 8 : 0);
            b32(&A, (uint32_t)off);
            if (i < nres) off += sizes[i];
        }
        if (v == 5) { b8(&A, 0x34); b8(&A, 0x12); b8(&A, 2); b8(&A, 0); }   /* alias 0x1234 -> resource 2 */
        for (size_t i = 0; i < nres; ++i) bput(&A, data[i], sizes[i]);
        ptest_buf content, record;
        char err[256] = "";
        ptest_mem m;
        vg_reader r = ptest_reader(&m, A.p, A.n);
        CHECK(P->recognise(&r) == 1);
        CHECK(round_trip("chrome", A.p, A.n, &content, &record, 100));
        listing l;
        CHECK(do_list(A.p, A.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(nfiles(&l) == (v == 4 ? 4u : 5u));
        CHECK(member_is(&l, &content, "400", TEXT, 2000));
        CHECK(member_is(&l, &content, "401", TEXT, 0));
        CHECK(member_is(&l, &content, "402", MIXED, 7000));
        CHECK(member_is(&l, &content, "9000", RAND, 123));
        if (v == 5) CHECK(member_is(&l, &content, "4660", MIXED, 7000));
        CHECK(record.n < 300);
        free_listing(&l);
        free(content.p); free(record.p); free(A.p);
    }
}

/* ---- hostile archives and records --------------------------------------------------------------------------------- */

static int noop(void *u, const vg_member *m) { (void)u; (void)m; return VG_OK; }

static void hostile(void)
{
    ueopt o = { 5, 0, 512, 0, 0 };
    uefile F[] = {
        { "A.bin", TEXT, 3000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        { "B.bin", MIXED, 70000, UM_ZLIB, 6, 0, 0, 16384, 0, 0, 0, 0, 0 },
        { "C.bin", RAND, 500, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    };
    uebuilt U;
    build_ue(&o, F, 3, &U);
    P = vg_plugin_find("UEPAK", 1);
    ptest_buf content, record;
    char err[256] = "";
    /* truncated anywhere: refused or (when it still makes sense) round-trips */
    int refused = 0;
    for (size_t cut = 0; cut < U.a.n; cut += 1 + U.a.n / 97) {
        if (do_decode(U.a.p, cut, &content, &record, err) == VG_ERR) refused++;
        free(content.p); free(record.p);
    }
    CHECK(refused > 0);
    /* bytes flipped in the index, footer and headers: never a crash, and what decodes round-trips */
    unsigned char *x = malloc(U.a.n);
    int decoded = 0, bad = 0;
    for (int it = 0; it < 3000; ++it) {
        memcpy(x, U.a.p, U.a.n);
        int flips = 1 + (int)(rnd() % 4);
        for (int k = 0; k < flips; ++k) {
            size_t at = it % 3 == 0 ? (size_t)(rnd() % U.a.n) : U.a.n - 1 - (size_t)(rnd() % (U.a.n < 600 ? U.a.n : 600));
            x[at] = it % 5 == 0 ? 0xFF : (unsigned char)rnd();
        }
        listing l;
        if (do_list(x, U.a.n, &l, err) == VG_OK) free_listing(&l); else free_listing(&l);
        if (do_decode(x, U.a.n, &content, &record, err) == VG_OK) {
            decoded++;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, record.p, record.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            unsigned char *out = malloc(U.a.n);
            if (!e || P->encode(e, 0, out, U.a.n, err, sizeof err) != VG_OK || memcmp(out, x, U.a.n) != 0) bad++;
            free(out);
            if (e) P->encoder_close(e);
        }
        free(content.p); free(record.p);
    }
    CHECK(bad == 0);
    fprintf(stderr, "  flipped archives: %d of 3000 decoded, all made again\n", decoded);
    free(x);
    /* records damaged: refused when they open, never a crash */
    CHECK(do_decode(U.a.p, U.a.n, &content, &record, err) == VG_OK);
    unsigned char *rx = malloc(record.n), *out = malloc(U.a.n);
    int opened = 0;
    for (int it = 0; it < 2000; ++it) {
        memcpy(rx, record.p, record.n);
        size_t at = it % 2 ? record.n - 1 - (size_t)(rnd() % (record.n < 200 ? record.n : 200)) : (size_t)(rnd() % record.n);
        rx[at] ^= (unsigned char)(1 + rnd() % 255);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, rx, record.n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        if (e) { opened++; (void)P->encode(e, 0, out, U.a.n, err, sizeof err); P->encoder_close(e); }
    }
    fprintf(stderr, "  damaged records: %d of 2000 opened\n", opened);
    /* a content of another size */
    {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content.p, content.n - 1), rr = ptest_reader(&rm, record.p, record.n);
        CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    }
    /* another plugin's record */
    {
        const vg_plugin *Q = vg_plugin_find("IDPAK", 1);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, record.p, record.n);
        CHECK(Q->encoder_open(&cr, &rr, err, sizeof err) == NULL);
    }
    free(rx); free(out);
    free(content.p); free(record.p); free(U.a.p);
    /* the other formats' headers lying */
    unsigned char h[64] = "PACK";
    h[4] = 0xFF; h[5] = 0xFF; h[8] = 64;
    P = vg_plugin_find("IDPAK", 1);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, h, sizeof h);
    CHECK(P->list(&r, noop, NULL, err, sizeof err) == VG_ERR);
    unsigned char c4[64] = { 4, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x0F, 1 };
    P = vg_plugin_find("CHROMEPAK", 1);
    r = ptest_reader(&m, c4, sizeof c4);
    CHECK(P->recognise(&r) == 0);
    CHECK(P->list(&r, noop, NULL, err, sizeof err) == VG_ERR);
    unsigned char t[64] = "PAK\0V11\0";
    t[8] = 20; t[12] = 64; t[20] = 0xFF; t[21] = 0xFF; t[22] = 0xFF;
    P = vg_plugin_find("TENTONSPAK", 1);
    r = ptest_reader(&m, t, sizeof t);
    CHECK(P->list(&r, noop, NULL, err, sizeof err) == VG_ERR);
}

/* ---- real archives, through files --------------------------------------------------------------------------------- */

typedef struct ffile { FILE *f; } ffile;
static int ff_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    FILE *f = ((ffile *)ctx)->f;
    if (fseeko(f, (off_t)at, SEEK_SET) != 0) return VG_ERR;
    return fread(buf, 1, n, f) == n ? VG_OK : VG_ERR;
}
static int ff_write(void *ctx, const void *b, size_t n) { return fwrite(b, 1, n, ((ffile *)ctx)->f) == n ? VG_OK : VG_ERR; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }
static uint64_t fsize(FILE *f) { fseeko(f, 0, SEEK_END); return (uint64_t)ftello(f); }

typedef struct lcount { uint64_t files, bytes; } lcount;
static int count_member(void *u, const vg_member *m) { lcount *c = u; if (m->kind == VG_FILE) { c->files++; c->bytes += m->size; } return VG_OK; }

static void real_pak(const char *path)
{
    static const char *names[] = { "UEPAK", "IDPAK", "CHROMEPAK", "TENTONSPAK" };
    ffile in = { fopen(path, "rb") };
    if (!in.f) { fprintf(stderr, "  %s: cannot open\n", path); CHECK(0); return; }
    vg_reader cr = { &in, fsize(in.f), ff_read };
    P = NULL;
    {   /* UEPAK 4 first (or the version PAK_UEPAK names): they read every version UEPAK 1 does, and 10 to 12 */
        const vg_plugin *Q = vg_plugin_find("UEPAK", getenv("PAK_UEPAK") ? (uint32_t)atoi(getenv("PAK_UEPAK")) : 4);
        if (Q && Q->recognise(&cr)) P = Q;
    }
    for (int i = 0; i < 4 && !P; ++i) { const vg_plugin *Q = vg_plugin_find(names[i], 1); if (Q->recognise(&cr)) P = Q; }
    if (!P) { fprintf(stderr, "  %s: no PAK plugin recognises it\n", path); CHECK(0); fclose(in.f); return; }
    char err[512] = "";
    lcount lc = { 0, 0 };
    CHECK(P->list(&cr, count_member, &lc, err, sizeof err) == VG_OK);
    const char *dir = getenv("PAK_SCRATCH") ? getenv("PAK_SCRATCH") : "/tmp";
    char cpath[4096], rpath[4096];
    snprintf(cpath, sizeof cpath, "%s/test_pak.content", dir);
    snprintf(rpath, sizeof rpath, "%s/test_pak.record", dir);
    ffile co = { fopen(cpath, "w+b") }, ro = { fopen(rpath, "w+b") };
    if (!co.f || !ro.f) { fprintf(stderr, "  cannot write in %s\n", dir); CHECK(0); fclose(in.f); return; }
    vg_writer cw = { &co, ff_write }, rw = { &ro, ff_write };
    double t0 = now();
    int ok = P->decode(&cr, &cw, &rw, err, sizeof err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", path, err); fclose(in.f); fclose(co.f); fclose(ro.f); return; }
    fflush(co.f); fflush(ro.f);
    vg_reader cnr = { &co, fsize(co.f), ff_read }, rer = { &ro, fsize(ro.f), ff_read };
    CHECK(P->encoded_size(&cnr, &rer, err, sizeof err) == cr.size);
    void *e = P->encoder_open(&cnr, &rer, err, sizeof err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", path, err); fclose(in.f); fclose(co.f); fclose(ro.f); return; }
    size_t bn = 8u << 20;
    unsigned char *a = malloc(bn), *b = malloc(bn);
    int same = 1;
    double t2 = now();
    for (uint64_t at = 0; at < cr.size && same;) {
        size_t k = cr.size - at < bn ? (size_t)(cr.size - at) : bn;
        same = P->encode(e, at, b, k, err, sizeof err) == VG_OK && ff_read(&in, at, a, k) == VG_OK && memcmp(a, b, k) == 0;
        if (!same) fprintf(stderr, "  %s: differs in [%llu, +%zu): %s\n", path, (unsigned long long)at, k, err);
        at += k;
    }
    double t3 = now();
    CHECK(same);
    int rnd_ok = 1;
    for (int i = 0; i < 400 && rnd_ok && same; ++i) {
        uint64_t at = rnd() % cr.size;
        size_t k = (size_t)(rnd() % (i % 4 == 0 ? 1000000 : 5000)) + 1;
        if (k > cr.size - at) k = (size_t)(cr.size - at);
        rnd_ok = P->encode(e, at, b, k, err, sizeof err) == VG_OK && ff_read(&in, at, a, k) == VG_OK && memcmp(a, b, k) == 0;
    }
    CHECK(rnd_ok);
    P->encoder_close(e);
    /* the record's counts */
    unsigned char *rec = malloc((size_t)rer.size);
    ptest_buf R = { rec, (size_t)rer.size, (size_t)rer.size };
    ff_read(&ro, 0, rec, (size_t)rer.size);
    rstats s = rstat(&R, NULL);
    fprintf(stderr, "  %s: %s %s, %llu bytes, %llu members (%llu bytes), content %llu, record %llu (%.4f%%; bodies %zu, gaps kept %llu, "
            "headers kept %llu, own-offset headers %llu, stored %llu, zlib %llu, opaque %llu); decode %.0f MB/s, rebuild %.0f MB/s, %s\n",
            path, P->name, same && rnd_ok ? "BIT-EXACT" : "DIFFERS", (unsigned long long)cr.size, (unsigned long long)lc.files,
            (unsigned long long)lc.bytes, (unsigned long long)cnr.size, (unsigned long long)rer.size, 100.0 * (double)rer.size / (double)cr.size,
            s.bodies, (unsigned long long)s.gapk, (unsigned long long)s.hdrk, (unsigned long long)s.hoff, (unsigned long long)s.kinds[1],
            (unsigned long long)s.kinds[2], (unsigned long long)s.kinds[3], cr.size / 1e6 / (t1 - t0), cr.size / 1e6 / (t3 - t2),
            s.kinds[2] ? "(zlib blocks: see the record's index)" : "");
    free(rec); free(a); free(b);
    fclose(in.f); fclose(co.f); fclose(ro.f);
    remove(cpath); remove(rpath);
}

int main(int argc, char **argv)
{
    static const char *names[] = { "UEPAK", "IDPAK", "CHROMEPAK", "TENTONSPAK" };
    for (int i = 0; i < 4; ++i) {
        const vg_plugin *Q = vg_plugin_find(names[i], 1);
        CHECK(Q != NULL);
        if (!Q) return PTEST_DONE();
        CHECK(Q->nsides == 0 && Q->decode && Q->encoder_open);
    }
    make_sources();
    if (getenv("PAK_REAL_ONLY")) goto real;   /* only the archives given */
    fprintf(stderr, "UEPAK versions 1-9\n");
    case_ue_versions();
    fprintf(stderr, "UEPAK: what the record keeps\n");
    case_ue_kept();
    fprintf(stderr, "UEPAK: what is refused\n");
    case_ue_refused();
    fprintf(stderr, "UEPAK 2: versions 10 to 12\n");
    case_ue10();
    fprintf(stderr, "UEPAK 3: Oodle Kraken blocks\n");
    case_ue3(3);
    fprintf(stderr, "UEPAK 4: Oodle Kraken blocks, OOD/2 records\n");
    case_ue3(4);
    fprintf(stderr, "UEPAK 5: Oodle Kraken blocks, OOD/3 records\n");
    case_ue3(5);
    fprintf(stderr, "UEPAK 6: Oodle Kraken blocks, OOD/4 records\n");
    case_ue3(6);
    for (int v = 4; v <= 5; ++v) {   /* UEPAK v refuses UEPAK v+1's records; UEPAK v+1 closes UEPAK v's; each its own Oodle layout */
        static const char *const LAY[7] = { "", "", "", "VGOOD1", "VGOOD2", "VGOOD3", "VGOOD4" };
        ue10file F[] = { { "/", "A.uasset", TEXT, 150000, UM_KRAKEN, 65536, 0, 0, 0, 0, 0 } };
        ue10opt o = { 12, 0, 0, 0, 0 };
        uebuilt U;
        build_ue10(&o, F, 1, &U);
        const vg_plugin *Qa = vg_plugin_find("UEPAK", (uint32_t)v), *Qb = vg_plugin_find("UEPAK", (uint32_t)v + 1);
        char err[256];
        ptest_buf ca, ra, cb, rb;
        P = Qa; CHECK(do_decode(U.a.p, U.a.n, &ca, &ra, err) == VG_OK);
        P = Qb; CHECK(do_decode(U.a.p, U.a.n, &cb, &rb, err) == VG_OK);
        CHECK(memmem(rb.p, rb.n, LAY[v + 1], 6) != NULL && memmem(rb.p, rb.n, LAY[v], 6) == NULL);
        ptest_mem m1, m2, m3, m4;
        vg_reader CA = ptest_reader(&m1, ca.p, ca.n), RA = ptest_reader(&m2, ra.p, ra.n), CB = ptest_reader(&m3, cb.p, cb.n), RB = ptest_reader(&m4, rb.p, rb.n);
        CHECK(Qa->encoded_size(&CB, &RB, err, sizeof err) == UINT64_MAX);
        CHECK(Qb->encoded_size(&CA, &RA, err, sizeof err) == U.a.n);
        void *eb = Qb->encoder_open(&CA, &RA, err, sizeof err);
        CHECK(eb != NULL);
        if (eb) { unsigned char *out = malloc(U.a.n); CHECK(Qb->encode(eb, 0, out, U.a.n, err, sizeof err) == VG_OK && memcmp(out, U.a.p, U.a.n) == 0); free(out); Qb->encoder_close(eb); }
        free(ca.p); free(ra.p); free(cb.p); free(rb.p); free(U.a.p);
    }
    {   /* UEPAK 3 refuses UEPAK 4's records (layout 3); UEPAK 4 closes UEPAK 3's */
        ue10file F[] = { { "/", "A.uasset", TEXT, 150000, UM_KRAKEN, 65536, 0, 0, 0, 0, 0 } };
        ue10opt o = { 12, 0, 0, 0, 0 };
        uebuilt U;
        build_ue10(&o, F, 1, &U);
        const vg_plugin *Q3 = vg_plugin_find("UEPAK", 3), *Q4 = vg_plugin_find("UEPAK", 4);
        char err[256];
        ptest_buf c3, r3, c4, r4;
        P = Q3; CHECK(do_decode(U.a.p, U.a.n, &c3, &r3, err) == VG_OK);
        P = Q4; CHECK(do_decode(U.a.p, U.a.n, &c4, &r4, err) == VG_OK);
        ptest_mem m1, m2, m3, m4;
        vg_reader C3 = ptest_reader(&m1, c3.p, c3.n), R3 = ptest_reader(&m2, r3.p, r3.n), C4 = ptest_reader(&m3, c4.p, c4.n), R4 = ptest_reader(&m4, r4.p, r4.n);
        /* each writes its own Oodle record layout */
        CHECK(memmem(r3.p, r3.n, "VGOOD1", 6) != NULL && memmem(r3.p, r3.n, "VGOOD2", 6) == NULL);
        CHECK(memmem(r4.p, r4.n, "VGOOD2", 6) != NULL && memmem(r4.p, r4.n, "VGOOD1", 6) == NULL);
        CHECK(Q3->encoded_size(&C4, &R4, err, sizeof err) == UINT64_MAX);
        CHECK(Q4->encoded_size(&C3, &R3, err, sizeof err) == U.a.n);
        void *e4 = Q4->encoder_open(&C3, &R3, err, sizeof err);
        CHECK(e4 != NULL);
        if (e4) { unsigned char *out = malloc(U.a.n); CHECK(Q4->encode(e4, 0, out, U.a.n, err, sizeof err) == VG_OK && memcmp(out, U.a.p, U.a.n) == 0); free(out); Q4->encoder_close(e4); }
        free(c3.p); free(r3.p); free(c4.p); free(r4.p); free(U.a.p);
    }
    fprintf(stderr, "UEPAK 7: exact or refused\n");
    case_ue7();
    fprintf(stderr, "UEPAK 2: versions 1 to 9 as UEPAK 1\n");
    case_ue2_same();
    fprintf(stderr, "IDPAK\n");
    case_idpak();
    fprintf(stderr, "TENTONSPAK\n");
    case_tentons();
    fprintf(stderr, "CHROMEPAK 4 and 5\n");
    case_chrome();
    fprintf(stderr, "hostile archives and records\n");
    hostile();
real:
    for (int i = 1; i < argc; ++i) real_pak(argv[i]);
    free(TEXT); free(MIXED); free(RAND);
    return PTEST_DONE();
}
