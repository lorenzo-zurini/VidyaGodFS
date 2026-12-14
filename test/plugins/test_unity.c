/* test_unity.c - the Unity plugins: UNITYSF 1, UNITYFS 1 to 3. UNITYSF: serialized files made here in formats 9, 10, 15, 17, 21 and 22,
 * little- and big-endian, with and without type trees (both tree layouts), objects out of path order, of odd sizes (so
 * that Unity's 8-byte alignment pads after them), sharing a range, overlapping, of no bytes, round-trip bit for bit;
 * every object is its bytes in the content under "obj/<path id>.<class id>"; zero padding costs the record nothing and
 * a gap that is not zeros is kept; a metadata that does not read to its last byte is refused. UNITYFS: bundles of
 * formats 6, 7 and 8 (the blocks info compressed or not, at the start or the end, the data aligned or not) with stored,
 * LZ4HC (lz4 1.9.4 level 12), LZ4 and LZMA (Unity's settings) blocks round-trip, each made again at no cost; a block no
 * setting here makes (lz4 r131's LZ4HC level 3, LZMA fb 32) is kept RAW and the bundle still decodes; its nodes are their bytes in
 * the content, and a node that is a serialized file decodes again with UNITYSF. Hostile files and records are refused
 * without a crash. UNITYFS 2 does all of that too, and a streamed bundle (one LZMA block of 66 MiB, above version 1's
 * 64 MiB remake bound: version 1 keeps it RAW) is made again a piece at a time: whole, in order, a little behind (from
 * the encoder's last bytes), far behind and far ahead (from its copies of the encoder), from a fresh encoder at the end;
 * its record is a few hundred bytes, each version refuses the other's record, and a damaged setting is refused or read
 * without a crash. UNITYFS 3 does all of that too, and makes the LZMA SDK 19.00's blocks (Unity 2019.3 on) again, whole
 * and streamed (version 2 keeps them RAW).
 *
 * Extra arguments are real files (read only) to round-trip with whichever plugin recognises them, reported: members,
 * RAW blocks, record size, decode and rebuild speed, and (for a bundle) its serialized-file nodes round-tripped too.
 * Run it under ASan (VGFS_SANITIZE=ON) for the fuzz loops to mean something.
 */
#include "ptest.h"

#include "lz4x.h"

#include "lzmaenc.h"
#include "lzmaenc19.h"

#include <stdint.h>
#include <time.h>

static const vg_plugin *SF, *FS, *FS2, *FS3, *FSX, *P;   /* FSX: the UNITYFS version a case runs */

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

static uint64_t rd64t(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static int gv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned b = p[(*i)++]; *v |= (uint64_t)(b & 127) << s; if (!(b & 128)) return 0; }
    return -1;
}

/* a UNITYSF record's kept gaps; a UNITYFS record's blocks by kind (stored, LZ4, LZMA, RAW) */
static uint64_t sf_kept(const ptest_buf *r)
{
    if (r->n < 64 || memcmp(r->p + r->n - 64, "VGUNSF01", 8)) return UINT64_MAX;
    const unsigned char *t = r->p + r->n - 64;
    uint64_t ia = rd64t(t + 48), in = rd64t(t + 56), v;
    size_t i = 0;
    gv(r->p + ia, in, &i, &v); gv(r->p + ia, in, &i, &v); gv(r->p + ia, in, &i, &v);
    return v;
}
static void fs_kinds(const ptest_buf *r, uint64_t k[4])
{
    memset(k, 0, 4 * sizeof *k);
    if (r->n < 64 || (memcmp(r->p + r->n - 64, "VGUNFS01", 8) && memcmp(r->p + r->n - 64, "VGUNFS02", 8) && memcmp(r->p + r->n - 64, "VGUNFS03", 8))) return;
    const unsigned char *t = r->p + r->n - 64;
    uint64_t ia = rd64t(t + 48), in = rd64t(t + 56), nb, c, v;
    size_t i = 0;
    gv(r->p + ia, in, &i, &nb);
    for (uint64_t b = 0; b < nb; ++b) {
        if (gv(r->p + ia, in, &i, &c)) return;
        k[c & 3]++;
        if (c & 4) gv(r->p + ia, in, &i, &v);
    }
}

/* ---- serialized files made here ----------------------------------------------------------------------------------- */

typedef struct sobj { int64_t pid; int32_t cls; size_t n; int same_as; int overlap; } sobj;   /* same_as/overlap: -1 or an object */

static int BE;   /* the file being made is big-endian */
static void w8(ptest_buf *b, unsigned v) { unsigned char x = (unsigned char)v; ptest_buf_write(b, &x, 1); }
static void w16(ptest_buf *b, uint32_t v) { unsigned char x[2]; if (BE) { x[0] = (unsigned char)(v >> 8); x[1] = (unsigned char)v; } else { x[0] = (unsigned char)v; x[1] = (unsigned char)(v >> 8); } ptest_buf_write(b, x, 2); }
static void w32(ptest_buf *b, uint32_t v) { unsigned char x[4]; for (int i = 0; i < 4; ++i) x[BE ? 3 - i : i] = (unsigned char)(v >> (8 * i)); ptest_buf_write(b, x, 4); }
static void w64(ptest_buf *b, uint64_t v) { if (BE) { w32(b, (uint32_t)(v >> 32)); w32(b, (uint32_t)v); } else { w32(b, (uint32_t)v); w32(b, (uint32_t)(v >> 32)); } }
static void wstr(ptest_buf *b, const char *s) { ptest_buf_write(b, s, strlen(s) + 1); }
static void wz(ptest_buf *b, size_t n) { while (n--) w8(b, 0); }
static void wbe32(ptest_buf *b, uint32_t v) { int s = BE; BE = 1; w32(b, v); BE = s; }
static void wbe64(ptest_buf *b, uint64_t v) { int s = BE; BE = 1; w64(b, v); BE = s; }

/* one type entry: its class id, and a little tree when trees are on */
static void put_type(ptest_buf *m, uint32_t v, int trees, int32_t cid)
{
    w32(m, (uint32_t)cid);
    if (v >= 16) w8(m, 0);
    if (v >= 17) w16(m, cid == 114 ? 0 : 0xFFFF);
    if (v >= 13) {
        if ((v < 16 && cid < 0) || (v >= 16 && cid == 114)) for (int i = 0; i < 16; ++i) w8(m, 0xA0 + i);
        for (int i = 0; i < 16; ++i) w8(m, (unsigned)(cid * 7 + i));
    }
    if (!trees) return;
    if (v >= 12 || v == 10) {
        w32(m, 2);
        w32(m, 9);
        for (int k = 0; k < 2; ++k) {
            w16(m, 1); w8(m, (unsigned)k); w8(m, 0); w32(m, k ? 5 : 0); w32(m, 0); w32(m, k ? 4 : 0xFFFFFFFF); w32(m, (uint32_t)k); w32(m, 0);
            if (v >= 19) w64(m, 0);
        }
        ptest_buf_write(m, "Base\0m_X\0", 9);
    } else {
        wstr(m, "Base"); wstr(m, "Base"); w32(m, 0xFFFFFFFF); w32(m, 0); w32(m, 0); w32(m, 1); w32(m, 0); w32(m, 2);
        wstr(m, "int"); wstr(m, "m_X"); w32(m, 4); w32(m, 1); w32(m, 0); w32(m, 1); w32(m, 0); w32(m, 1);
        wstr(m, "UInt8"); wstr(m, "data"); w32(m, 1); w32(m, 2); w32(m, 0); w32(m, 1); w32(m, 0x4000); w32(m, 0);
        wstr(m, "float"); wstr(m, "m_Y"); w32(m, 4); w32(m, 3); w32(m, 0); w32(m, 1); w32(m, 0); w32(m, 0);
    }
    if (v >= 21) { w32(m, 1); w32(m, 0); }
}

/* A serialized file of format v; objects o (their bytes pseudo-random, placed in reverse order, each on 8 bytes); bytes
 * in `data` (n each, at their places). gap_garbage: the padding after the first placed object is not zeros. */
static void build_sf(ptest_buf *F, uint32_t v, int be, int trees, const sobj *o, size_t no, int gap_garbage, unsigned char **data, uint64_t *where)
{
    BE = be;
    ptest_buf m = { 0 };
    uint64_t hdr = v >= 22 ? 48 : 20;
    for (int pad = 0; pad < (int)hdr; ++pad) w8(&m, 0);   /* the metadata is laid out at its place: alignment is absolute */
    wstr(&m, v >= 17 ? "2019.4.40f1" : "5.1.1f1");
    w32(&m, 19);
    if (v >= 13) w8(&m, (unsigned)trees);
    int32_t cls[32];
    size_t nt = 0;
    for (size_t i = 0; i < no; ++i) {
        size_t k = 0;
        while (k < nt && cls[k] != o[i].cls) ++k;
        if (k == nt) cls[nt++] = o[i].cls;
    }
    /* before format 13 a file without type trees lists no types (its objects carry their class ids) */
    size_t nt_put = v < 13 && !trees ? 0 : nt;
    w32(&m, (uint32_t)nt_put);
    for (size_t k = 0; k < nt_put; ++k) put_type(&m, v, trees, cls[k]);
    if (v >= 7 && v < 14) w32(&m, 0);
    /* places: reverse order, each on 8 bytes; an object "same_as" another takes its range, "overlap" begins 3 bytes
     * into another one's */
    uint64_t at = 0;
    for (size_t r = no; r-- > 0;) {
        if (o[r].same_as >= 0 || o[r].overlap >= 0) continue;
        where[r] = at;
        at += o[r].n;
        if (o[r].n) at = (at + 7) & ~(uint64_t)7;
    }
    for (size_t r = 0; r < no; ++r) {
        if (o[r].same_as >= 0) where[r] = where[o[r].same_as];
        if (o[r].overlap >= 0) where[r] = where[o[r].overlap] + 3;
    }
    uint64_t data_n = at;
    w32(&m, (uint32_t)no);
    for (size_t i = 0; i < no; ++i) {
        if (v < 14) w32(&m, (uint32_t)o[i].pid);
        else { while (m.n % 4) w8(&m, 0); w64(&m, (uint64_t)o[i].pid); }
        if (v >= 22) w64(&m, where[i]); else w32(&m, (uint32_t)where[i]);
        w32(&m, (uint32_t)o[i].n);
        size_t k = 0;
        while (cls[k] != o[i].cls) ++k;
        w32(&m, v >= 16 ? (uint32_t)k : (uint32_t)o[i].cls);
        if (v < 16) w16(&m, (uint32_t)o[i].cls);
        if (v < 17) w16(&m, 0xFFFF);
        if (v == 15 || v == 16) w8(&m, 0);
    }
    if (v >= 11) {
        w32(&m, 1);
        w32(&m, 0);
        if (v < 14) w32(&m, 11); else { while (m.n % 4) w8(&m, 0); w64(&m, 11); }
    }
    w32(&m, 1);
    wstr(&m, "");
    for (int i = 0; i < 16; ++i) w8(&m, (unsigned)i);
    w32(&m, 3);
    wstr(&m, "library/unity default resources");
    if (v >= 20) w32(&m, 0);
    wstr(&m, "");
    uint64_t ms = m.n - hdr, doff = (m.n + 15) & ~(uint64_t)15, fs = doff + data_n;
    F->n = 0;
    if (v >= 22) { wbe32(F, 0); wbe32(F, 0); wbe32(F, v); wbe32(F, 0); w8(F, (unsigned)be); wz(F, 3); wbe32(F, (uint32_t)ms); wbe64(F, fs); wbe64(F, doff); wbe64(F, 0); }
    else { wbe32(F, (uint32_t)ms); wbe32(F, (uint32_t)fs); wbe32(F, v); wbe32(F, (uint32_t)doff); w8(F, (unsigned)be); wz(F, 3); }
    ptest_buf_write(F, m.p + hdr, (size_t)ms);
    wz(F, (size_t)(doff - m.n));
    size_t base = F->n;
    wz(F, (size_t)data_n);
    for (size_t r = 0; r < no; ++r) {
        if (o[r].same_as >= 0 || o[r].overlap >= 0) continue;
        for (size_t i = 0; i < o[r].n; ++i) F->p[base + where[r] + i] = (unsigned char)(i % 3 ? rnd() : 0x41 + r);
    }
    for (size_t r = 0; r < no; ++r) {
        where[r] += doff;
        data[r] = F->p + where[r];
    }
    if (gap_garbage) {
        /* the padding after the object placed last (the first one: the file's last bytes), when it has any */
        size_t r = 0;
        uint64_t e = where[r] + o[r].n;
        if (e % 8) F->p[e] = 0x5A;
    }
    free(m.p);
}

static void test_sf_case(const char *label, uint32_t v, int be, int trees, int gap_garbage)
{
    static const sobj o[] = {
        { 1, 1, 77, -1, -1 },         /* GameObject, odd size: 3 bytes of padding after it */
        { 2, 4, 40, -1, -1 },
        { -5, 114, 1001, -1, -1 },    /* a MonoBehaviour, a negative path id */
        { 7, 21, 0, -1, -1 },         /* no bytes */
        { 9, 28, 4096, -1, -1 },
        { 10, 28, 4096, 4, -1 },      /* the same range as object 4 */
        { 12, 49, 20, -1, 2 },        /* 3 bytes into object 2's */
        { 3, 1, 13, -1, -1 },         /* placed first (reverse order), odd */
        { 14, 83, 30, -1, 7 },        /* 3 bytes into object 7's, and past its end into the next one's */
    };
    size_t no = sizeof o / sizeof *o;
    ptest_buf F = { 0 }, content, record;
    unsigned char *data[16];
    uint64_t where[16];
    build_sf(&F, v, be, trees, o, no, gap_garbage, data, where);
    CHECK(SF->recognise(&(vg_reader){ &(ptest_mem){ F.p }, F.n, ptest_mem_read }));
    CHECK(!FS->recognise(&(vg_reader){ &(ptest_mem){ F.p }, F.n, ptest_mem_read }));
    P = SF;
    listing l;
    char err[256] = "";
    int lr = do_list(F.p, F.n, &l, err);
    CHECK(lr == VG_OK);
    if (lr != VG_OK) fprintf(stderr, "  %s: list: %s\n", label, err);
    CHECK(l.order_ok && l.parents_ok);
    CHECK(l.n == no + 1);
    int ok = round_trip(label, F.p, F.n, &content, &record, 200);
    if (ok && lr == VG_OK) {
        for (size_t i = 0; i < no; ++i) {
            char nm[64];
            snprintf(nm, sizeof nm, "obj/%lld.%d", (long long)o[i].pid, o[i].cls);
            const lmember *m = find_member(&l, nm);
            CHECK(m != NULL);
            if (!m) { fprintf(stderr, "  %s: no member %s\n", label, nm); continue; }
            CHECK(m->kind == VG_FILE && m->where == VG_IN_CONTENT && m->size == o[i].n && m->nx == (o[i].n ? 1u : 0u));
            if (o[i].n) CHECK(m->at + m->size <= content.n && memcmp(content.p + m->at, data[i], o[i].n) == 0);
        }
        /* the content: the objects' ranges, each byte once (overlapping ones merged, the padding between them in) */
        unsigned char *cov = calloc(F.n, 1);
        size_t want = 0;
        for (size_t i = 0; i < no; ++i) for (size_t k = 0; k < o[i].n; ++k) cov[where[i] + k] = 1;
        for (size_t k = 0; k < F.n; ++k) want += cov[k];
        free(cov);
        CHECK(content.n == want);
        /* the record: the head (compressed) and the gap that is not zeros, nothing per object */
        CHECK(sf_kept(&record) == (uint64_t)(gap_garbage ? 1 : 0));
        CHECK(record.n < 200 + 64 + (gap_garbage ? 8 : 0) + F.n - content.n);
    }
    free_listing(&l);
    free(content.p);
    free(record.p);
    /* hostile: every byte of the header and metadata changed in turn decodes (and round-trips) or is refused */
    size_t hn = (size_t)where[0];
    for (size_t i = 1; i < no; ++i) if (where[i] < hn) hn = (size_t)where[i];
    unsigned char *bad = malloc(F.n);
    int survived = 1;
    for (size_t i = 0; i < hn && i < 4096; ++i) {
        memcpy(bad, F.p, F.n);
        bad[i] ^= (unsigned char)(1u << (rnd() % 8));
        ptest_buf c2, r2;
        if (do_decode(bad, F.n, &c2, &r2, err) == VG_OK) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c2.p, c2.n), rr = ptest_reader(&rm, r2.p, r2.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            unsigned char *out = malloc(F.n);
            if (!e || P->encode(e, 0, out, F.n, err, sizeof err) != VG_OK || memcmp(out, bad, F.n) != 0) survived = 0;
            if (e) P->encoder_close(e);
            free(out);
        }
        free(c2.p);
        free(r2.p);
        listing l2;
        if (do_list(bad, F.n, &l2, err) == VG_OK) free_listing(&l2);
    }
    CHECK(survived);
    /* the metadata's last byte cut off (the user information string's NUL becomes the data's): refused */
    free(bad);
    free(F.p);
}

/* a metadata that does not end where its size says is refused, and so is one of a format this plugin does not read */
static void test_sf_refusals(void)
{
    static const sobj o[] = { { 1, 1, 64, -1, -1 }, { 2, 4, 32, -1, -1 } };
    ptest_buf F = { 0 }, c, r;
    unsigned char *data[4];
    uint64_t where[4];
    char err[256];
    P = SF;
    build_sf(&F, 17, 0, 0, o, 2, 0, data, where);
    CHECK(do_decode(F.p, F.n, &c, &r, err) == VG_OK);
    free(c.p); free(r.p);
    /* one more byte of metadata than it holds */
    uint32_t ms = (uint32_t)F.p[0] << 24 | (uint32_t)F.p[1] << 16 | (uint32_t)F.p[2] << 8 | F.p[3];
    ms += 1;
    F.p[0] = (unsigned char)(ms >> 24); F.p[1] = (unsigned char)(ms >> 16); F.p[2] = (unsigned char)(ms >> 8); F.p[3] = (unsigned char)ms;
    CHECK(do_decode(F.p, F.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    free(F.p);
    /* format 8 (metadata at the end) and 23 are not read */
    F.p = NULL; F.n = F.cap = 0;
    build_sf(&F, 17, 0, 0, o, 2, 0, data, where);
    F.p[11] = 8;
    CHECK(!SF->recognise(&(vg_reader){ &(ptest_mem){ F.p }, F.n, ptest_mem_read }));
    F.p[11] = 23;
    CHECK(!SF->recognise(&(vg_reader){ &(ptest_mem){ F.p }, F.n, ptest_mem_read }));
    CHECK(do_decode(F.p, F.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    /* an object past the file's end */
    F.p[11] = 17;
    F.n -= 1;
    CHECK(do_decode(F.p, F.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    free(F.p);
}

/* ---- bundles made here -------------------------------------------------------------------------------------------- */

enum { B_STORED, B_HC12, B_FAST, B_HC3, B_LZMA64, B_LZMA32, B_LZMA19 };

static size_t lz4_make(int mode, const unsigned char *src, size_t n, unsigned char *dst, size_t cap)
{
    /* B_HC3: lz4 r131's LZ4HC level 3, which no setting the plugin tries makes */
    lz4x *x = lz4x_new();
    long r = mode == B_HC3 ? (long)lz4x_r131_hc(x, src, n, 3, dst, cap) : lz4x_v194(x, src, n, mode == B_FAST ? 0 : 12, dst, cap);
    lz4x_free(x);
    return (size_t)r;
}

static size_t lzma_make(int fb, int em, const unsigned char *src, size_t n, unsigned char *dst, size_t cap)
{
    /* the LZMA SDK 9.20's LzmaEncode at its defaults but these (our reimplementation: test_lzma.c holds it to the SDK's
     * own bytes) */
    size_t ol = cap - 5;
    if (lzma_sdk920_encode(src, n, 1u << 19, 3, 0, 2, fb, 1, 1, 4, em, dst, dst + 5, &ol) != 0) return 0;
    return ol + 5;
}

typedef struct bnode { const char *path; uint64_t off, size; } bnode;

/* A bundle of format fmt over `data` (n bytes) cut into blocks of bs bytes, block i stored per modes[i % nm]; the
 * blocks info compressed by bicomp (0, 1 LZMA, 3 LZ4HC), at the end when at_end, the data aligned when pad. */
static void build_fs(ptest_buf *F, uint32_t fmt, unsigned bicomp, int at_end, int pad, const unsigned char *data, size_t n, size_t bs,
                     const int *modes, size_t nm, const bnode *nodes, size_t nn)
{
    BE = 1;
    ptest_buf bi = { 0 }, blocks = { 0 };
    size_t nb = (n + bs - 1) / bs;
    wz(&bi, 16);
    w32(&bi, (uint32_t)nb);
    unsigned char *tmp = malloc(bs * 2 + 65536);
    for (size_t i = 0; i < nb; ++i) {
        size_t u = n - i * bs < bs ? n - i * bs : bs, c = 0;
        int mode = modes[i % nm];
        unsigned fl = 0;
        if (mode == B_STORED) { memcpy(tmp, data + i * bs, u); c = u; fl = 0x40; }
        else if (mode == B_LZMA64 || mode == B_LZMA32) { c = lzma_make(mode == B_LZMA64 ? 64 : 32, 1, data + i * bs, u, tmp, bs * 2 + 65536); fl = 1; }
        else if (mode == B_LZMA19) {
            /* the LZMA SDK 19.00's encoder at Unity 2019.4's settings (lzmaenc19.h: test_lzmaenc19.c holds it to the SDK's bytes) */
            size_t ol = bs * 2 + 65536 - 5;
            CHECK(lzma19_encode(data + i * bs, u, 1u << 19, 3, 0, 2, 64, 1, 1, 4, 0, 1, tmp, tmp + 5, &ol) == 0);
            c = ol + 5; fl = 1;
        }
        else { c = lz4_make(mode, data + i * bs, u, tmp, bs * 2 + 65536); fl = mode == B_FAST ? 2 : 3; }
        ptest_buf_write(&blocks, tmp, c);
        w32(&bi, (uint32_t)u); w32(&bi, (uint32_t)c); w16(&bi, fl);
    }
    w32(&bi, (uint32_t)nn);
    for (size_t i = 0; i < nn; ++i) { w64(&bi, nodes[i].off); w64(&bi, nodes[i].size); w32(&bi, 4); wstr(&bi, nodes[i].path); }
    unsigned char *cbi = malloc(bi.n * 2 + 65536);
    size_t cn = bi.n;
    if (bicomp == 0) memcpy(cbi, bi.p, bi.n);
    else if (bicomp == 1) cn = lzma_make(64, 1, bi.p, bi.n, cbi, bi.n * 2 + 65536);
    else cn = lz4_make(B_HC12, bi.p, bi.n, cbi, bi.n * 2 + 65536);
    uint32_t flags = bicomp | (at_end ? 0x80u : 0) | (pad ? 0x200u : 0) | 0x40u;
    F->n = 0;
    ptest_buf_write(F, "UnityFS", 8);
    w32(F, fmt);
    wstr(F, "5.x.x");
    wstr(F, "2020.3.45f1");
    size_t size_at = F->n;
    w64(F, 0); w32(F, (uint32_t)cn); w32(F, (uint32_t)bi.n); w32(F, flags);
    if (fmt >= 7) while (F->n % 16) w8(F, 0);
    if (!at_end) ptest_buf_write(F, cbi, cn);
    if (pad) while (F->n % 16) w8(F, 0);
    ptest_buf_write(F, blocks.p, blocks.n);
    if (at_end) ptest_buf_write(F, cbi, cn);
    for (int i = 0; i < 8; ++i) F->p[size_at + i] = (unsigned char)((uint64_t)F->n >> (56 - 8 * i));
    free(tmp);
    free(cbi);
    free(bi.p);
    free(blocks.p);
}

/* text-like bytes (they compress) with a serialized file of format 21 inside, at sf_at */
static unsigned char *bundle_data(size_t n, size_t *sf_at, size_t *sf_n)
{
    unsigned char *d = malloc(n);
    static const char words[] = "the rain falls on the slugcat and the iterator thinks of ";
    for (size_t i = 0; i < n; ++i) d[i] = i % 97 < 80 ? (unsigned char)words[i % (sizeof words - 1)] : (unsigned char)rnd();
    static const sobj o[] = { { 1, 142, 300, -1, -1 }, { 2, 28, 777, -1, -1 }, { 3, 114, 51, -1, -1 } };
    ptest_buf F = { 0 };
    unsigned char *data[4];
    uint64_t where[4];
    build_sf(&F, 21, 0, 1, o, 3, 0, data, where);
    *sf_at = 1000;
    *sf_n = F.n;
    if (*sf_at + F.n <= n) memcpy(d + *sf_at, F.p, F.n);
    free(F.p);
    return d;
}

static void test_fs_case(const char *label, uint32_t fmt, unsigned bicomp, int at_end, int pad, const int *modes, size_t nm,
                         uint64_t want_stored, uint64_t want_lz4, uint64_t want_lzma, uint64_t want_raw)
{
    size_t n = 70000, sf_at, sf_n, bs = 8192;
    unsigned char *d = bundle_data(n, &sf_at, &sf_n);
    bnode nodes[3] = { { "CAB-0123456789abcdef", sf_at, sf_n }, { "CAB-0123456789abcdef.resS", sf_at + sf_n, 20000 }, { "archive:/x/../y", 0, 10 } };
    ptest_buf F = { 0 }, content, record;
    build_fs(&F, fmt, bicomp, at_end, pad, d, n, bs, modes, nm, nodes, 3);
    vg_reader fr = { &(ptest_mem){ F.p }, F.n, ptest_mem_read };
    CHECK(FSX->recognise(&fr));
    CHECK(!SF->recognise(&fr));
    P = FSX;
    listing l;
    char err[256] = "";
    int lr = do_list(F.p, F.n, &l, err);
    CHECK(lr == VG_OK);
    if (lr != VG_OK) fprintf(stderr, "  %s: list: %s\n", label, err);
    CHECK(l.order_ok && l.parents_ok);
    int ok = round_trip(label, F.p, F.n, &content, &record, 150);
    if (ok) {
        CHECK(content.n == n && memcmp(content.p, d, n) == 0);
        const lmember *cab = find_member(&l, "CAB-0123456789abcdef"), *res = find_member(&l, "CAB-0123456789abcdef.resS"),
                      *odd = find_member(&l, "archive:/x/%2E%2E/y");
        CHECK(cab && res && odd);
        CHECK(find_member(&l, "archive:") && find_member(&l, "archive:/x"));
        if (cab) CHECK(cab->where == VG_IN_CONTENT && cab->at == sf_at && cab->size == sf_n);
        if (res) CHECK(res->at == sf_at + sf_n && res->size == 20000);
        /* the node that is a serialized file decodes again with UNITYSF */
        if (cab) {
            P = SF;
            ptest_buf c2, r2;
            CHECK(round_trip("the bundle's CAB file", content.p + cab->at, (size_t)cab->size, &c2, &r2, 20));
            free(c2.p); free(r2.p);
            P = FSX;
        }
        uint64_t k[4];
        fs_kinds(&record, k);
        CHECK(k[0] == want_stored && k[1] == want_lz4 && k[2] == want_lzma && k[3] == want_raw);
        if (!(k[0] == want_stored && k[1] == want_lz4 && k[2] == want_lzma && k[3] == want_raw))
            fprintf(stderr, "  %s: blocks stored %llu lz4 %llu lzma %llu raw %llu\n", label, (unsigned long long)k[0], (unsigned long long)k[1], (unsigned long long)k[2], (unsigned long long)k[3]);
        /* blocks made again cost the record nothing: RAW blocks, head, tail and index are all it holds */
        if (!want_raw) CHECK(record.n < 600);
    }
    free_listing(&l);
    /* hostile records: cut short, a byte changed in the index: refused or (by chance) still the bundle */
    if (ok) {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content.p, content.n);
        for (int t = 0; t < 40; ++t) {
            ptest_buf r2 = { malloc(record.n), record.n, record.n };
            memcpy(r2.p, record.p, record.n);
            if (t == 0) r2.n -= 1;
            else r2.p[rnd() % r2.n] ^= (unsigned char)(1u << (rnd() % 8));
            vg_reader rr = ptest_reader(&rm, r2.p, r2.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            if (e) {
                unsigned char *out = malloc(F.n);
                (void)P->encode(e, 0, out, F.n, err, sizeof err);
                free(out);
                P->encoder_close(e);
            }
            free(r2.p);
        }
    }
    free(content.p);
    free(record.p);
    /* hostile bundles: a byte of the header or blocks info changed: refused, or decodes and round-trips */
    unsigned char *bad = malloc(F.n);
    int survived = 1;
    for (int t = 0; t < 300; ++t) {
        memcpy(bad, F.p, F.n);
        size_t at = (size_t)(rnd() % (t < 200 ? 200 : F.n));
        bad[at] ^= (unsigned char)(1u << (rnd() % 8));
        ptest_buf c2, r2;
        if (do_decode(bad, F.n, &c2, &r2, err) == VG_OK) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c2.p, c2.n), rr = ptest_reader(&rm, r2.p, r2.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            unsigned char *out = malloc(F.n);
            if (!e || P->encode(e, 0, out, F.n, err, sizeof err) != VG_OK || memcmp(out, bad, F.n) != 0) survived = 0;
            if (e) P->encoder_close(e);
            free(out);
        }
        free(c2.p);
        free(r2.p);
        listing l2;
        if (do_list(bad, F.n, &l2, err) == VG_OK) free_listing(&l2);
    }
    CHECK(survived);
    free(bad);
    free(F.p);
    free(d);
}

static double now(void);

/* ---- UNITYFS 2: a streamed bundle ---------------------------------------------------------------------------------- */

/* one LZMA block of 66 MiB (Unity's streamed bundles: flags 0x41, Unity's settings, an end mark) over text with random
 * runs, so that it compresses to about 10 MiB: above version 1's remake bound */
static void test_fs_streamed(int e19)
{
    const vg_plugin *Raw = e19 ? FS2 : FS, *Made = e19 ? FS3 : FS2;
    fprintf(stderr, "UNITYFS %u: a streamed bundle (the LZMA SDK %s's)\n", Made->version, e19 ? "19.00" : "9.20");
    const size_t n = (size_t)66 << 20;
    unsigned char *d = malloc(n);
    static const char words[] = "the rain falls on the slugcat and the iterator thinks of ";
    for (size_t i = 0; i < n; ++i) d[i] = i % 4001 < 3401 ? (unsigned char)words[(i / 7 + i / 1000) % (sizeof words - 1)] : (unsigned char)rnd();
    static const int lzma[] = { B_LZMA64 }, lzma19[] = { B_LZMA19 };
    bnode nodes[2] = { { "CAB-streamed", 0, 1000 }, { "CAB-streamed.resS", 1000, n - 1000 } };
    ptest_buf F = { 0 }, c1, r1, c2, r2;
    build_fs(&F, 6, 3, 0, 0, d, n, n, e19 ? lzma19 : lzma, 1, nodes, 2);
    char err[256] = "";
    /* the version before: the block kept RAW (its stored bytes in the record) */
    P = Raw;
    CHECK(do_decode(F.p, F.n, &c1, &r1, err) == VG_OK);
    uint64_t k[4];
    fs_kinds(&r1, k);
    CHECK(k[3] == 1 && r1.n > F.n - 1000);
    /* made again; its record a few hundred bytes */
    P = Made;
    double t0 = now();
    int ok = do_decode(F.p, F.n, &c2, &r2, err) == VG_OK;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  decode: %s\n", err);
    fs_kinds(&r2, k);
    CHECK(ok && k[2] == 1 && k[3] == 0 && r2.n < 600);
    CHECK(ok && c2.n == n && memcmp(c2.p, d, n) == 0);
    fprintf(stderr, "  %zu bytes, content %zu, record %zu (version 1's: %zu); decode %.1fs\n", F.n, c2.n, r2.n, r1.n, now() - t0);
    if (ok) {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c2.p, c2.n), rr = ptest_reader(&rm, r2.p, r2.n);
        CHECK(Made->encoded_size(&cr, &rr, err, sizeof err) == F.n);
        unsigned char *out = malloc(F.n);
        /* whole */
        void *e = Made->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e != NULL);
        int whole = e && enc_range(e, 0, out, F.n) == VG_OK && memcmp(out, F.p, F.n) == 0;
        CHECK(whole);
        /* in order, odd pieces, now and then a little behind (the encoder's last bytes) */
        memset(out, 0, F.n);
        int seq = 1;
        for (size_t at = 0; at < F.n && seq;) {
            size_t q = 1 + (size_t)(rnd() % 70000);
            if (q > F.n - at) q = F.n - at;
            seq = enc_range(e, at, out + at, q) == VG_OK;
            if (seq && at > 300000 && rnd() % 20 == 0) {
                uint64_t b = at - 1 - rnd() % 300000;
                unsigned char tmp[777];
                seq = enc_range(e, b, tmp, sizeof tmp) == VG_OK && memcmp(tmp, F.p + b, sizeof tmp) == 0;
            }
            at += q;
        }
        CHECK(seq && memcmp(out, F.p, F.n) == 0);
        /* far behind and far ahead: from the encoder's copies, or from the start */
        int far = 1;
        unsigned char *piece = malloc(100000);
        const uint64_t pts[] = { 7, F.n / 2, F.n / 9, F.n - 5000, 100, F.n / 3, F.n / 4 * 3, 0, F.n / 5, F.n - 1 };
        for (size_t i = 0; i < sizeof pts / sizeof pts[0] && far; ++i) {
            size_t q = F.n - pts[i] < 100000 ? (size_t)(F.n - pts[i]) : 100000;
            far = enc_range(e, pts[i], piece, q) == VG_OK && memcmp(piece, F.p + pts[i], q) == 0;
        }
        CHECK(far);
        CHECK(Made->encode(e, F.n - 1, piece, 2, err, sizeof err) != VG_OK);
        if (e) Made->encoder_close(e);
        /* a fresh encoder asked for the last bytes first */
        e = Made->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e && enc_range(e, F.n - 4096, piece, 4096) == VG_OK && memcmp(piece, F.p + F.n - 4096, 4096) == 0);
        if (e) Made->encoder_close(e);
        /* each version refuses the other's record */
        vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
        CHECK(Made->encoder_open(&cr1, &rr1, err, sizeof err) == NULL && Made->encoded_size(&cr1, &rr1, err, sizeof err) == UINT64_MAX);
        vg_reader cr2 = ptest_reader(&cm, c2.p, c2.n), rr2 = ptest_reader(&rm, r2.p, r2.n);
        CHECK(Raw->encoder_open(&cr2, &rr2, err, sizeof err) == NULL && Raw->encoded_size(&cr2, &rr2, err, sizeof err) == UINT64_MAX);
        /* a damaged setting (the index's last bytes) or content: refused, or read without a crash and not the bundle */
        for (int t = 0; t < 4; ++t) {
            ptest_buf rb = { malloc(r2.n), r2.n, r2.n };
            memcpy(rb.p, r2.p, r2.n);
            const uint64_t ia = rd64t(rb.p + rb.n - 64 + 48), in = rd64t(rb.p + rb.n - 64 + 56);
            if (t < 3) rb.p[ia + in - 1 - (size_t)t] ^= 0x10;
            vg_reader rbr = ptest_reader(&rm, rb.p, rb.n);
            ptest_buf cb = { malloc(c2.n), c2.n, c2.n };
            memcpy(cb.p, c2.p, c2.n);
            if (t == 3) cb.p[n / 2] ^= 1;
            vg_reader cbr = ptest_reader(&cm, cb.p, cb.n);
            void *e2 = Made->encoder_open(&cbr, &rbr, err, sizeof err);
            if (e2) {
                int r = Made->encode(e2, 0, out, F.n, err, sizeof err);
                CHECK(r != VG_OK || memcmp(out, F.p, F.n) != 0);
                Made->encoder_close(e2);
            }
            free(rb.p);
            free(cb.p);
        }
        free(piece);
        free(out);
    }
    free(c1.p); free(r1.p); free(c2.p); free(r2.p);
    free(F.p);
    free(d);
}

/* ---- real files --------------------------------------------------------------------------------------------------- */

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static int count_member(void *user, const vg_member *m) { if (m->kind == VG_FILE) ++*(uint64_t *)user; return VG_OK; }

static void real_file(const char *label, const unsigned char *a, size_t n, int depth)
{
    vg_reader r = { &(ptest_mem){ a }, n, ptest_mem_read };
    P = FS3->recognise(&r) ? FS3 : SF->recognise(&r) ? SF : NULL;   /* (UNITYFS 3: every earlier version's bundles, the SDK 19.00's blocks) */
    if (!P) { fprintf(stderr, "  %s: neither plugin's\n", label); return; }
    char err[256] = "";
    uint64_t nm = 0;
    if (P->list(&r, count_member, &nm, err, sizeof err) != VG_OK) { fprintf(stderr, "  %s: list: %s\n", label, err); CHECK(0); return; }
    ptest_buf content = { 0 }, record = { 0 };
    vg_writer cw = ptest_writer(&content), rw = ptest_writer(&record);
    double t0 = now();
    int ok = P->decode(&r, &cw, &rw, err, sizeof err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); free(content.p); free(record.p); return; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, record.p, record.n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *out = malloc(n ? n : 1);
    int same = 0;
    double t2 = now(), t3 = t2;
    if (e) {
        same = P->encode(e, 0, out, n, err, sizeof err) == VG_OK && memcmp(out, a, n) == 0;
        t3 = now();
        P->encoder_close(e);
    }
    CHECK(same);
    char extra[128] = "";
    if (P == FS3) {
        uint64_t k[4];
        fs_kinds(&record, k);
        snprintf(extra, sizeof extra, " blocks: stored %llu, LZ4 %llu, LZMA %llu, RAW %llu", (unsigned long long)k[0], (unsigned long long)k[1], (unsigned long long)k[2], (unsigned long long)k[3]);
    } else snprintf(extra, sizeof extra, " kept gaps %llu", (unsigned long long)sf_kept(&record));
    fprintf(stderr, "%*s%s %s: %zu bytes, %llu members, content %zu, record %zu (%.4f%%),%s; decode %.1f MB/s, rebuild %.1f MB/s: %s\n",
            depth * 2, "", P->name, label, n, (unsigned long long)nm, content.n, record.n, 100.0 * (double)record.n / (double)(n ? n : 1), extra,
            n / 1e6 / (t1 - t0 + 1e-9), n / 1e6 / (t3 - t2 + 1e-9), same ? "bit for bit" : "DIFFERENT");
    /* a bundle's nodes that are serialized files, again (UNITYSF) */
    if (P == FS3 && depth == 0) {
        typedef struct { uint64_t at, n; char path[200]; } nd;
        nd *v = calloc(4096, sizeof *v);
        size_t nv = 0;
        listing l;
        P = FS3;
        if (do_list(a, n, &l, err) == VG_OK) {
            for (size_t i = 0; i < l.n && nv < 4096; ++i)
                if (l.m[i].kind == VG_FILE && l.m[i].size) { v[nv].at = l.m[i].at; v[nv].n = l.m[i].size; snprintf(v[nv].path, sizeof v[nv].path, "%s", l.m[i].path); ++nv; }
            free_listing(&l);
        }
        for (size_t i = 0; i < nv; ++i) {
            vg_reader nr = { &(ptest_mem){ content.p + v[i].at }, v[i].n, ptest_mem_read };
            if (SF->recognise(&nr)) real_file(v[i].path, content.p + v[i].at, (size_t)v[i].n, 1);
        }
        free(v);
    }
    free(out);
    free(content.p);
    free(record.p);
}

int main(int argc, char **argv)
{
    SF = vg_plugin_find("UNITYSF", 1);
    FS = vg_plugin_find("UNITYFS", 1);
    FS2 = vg_plugin_find("UNITYFS", 2);
    FS3 = vg_plugin_find("UNITYFS", 3);
    CHECK(SF != NULL && FS != NULL && FS2 != NULL && FS3 != NULL);
    if (!SF || !FS || !FS2 || !FS3) return PTEST_DONE();
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            if (!a) { fprintf(stderr, "%s: does not read\n", argv[i]); CHECK(0); continue; }
            const char *base = strrchr(argv[i], '/');
            real_file(base ? base + 1 : argv[i], a, n, 0);
            free(a);
        }
        return PTEST_DONE();
    }
    /* serialized files: every format's layout, both endiannesses, both type tree layouts */
    test_sf_case("format 9, no trees", 9, 0, 0, 0);
    test_sf_case("format 9, old trees", 9, 0, 1, 0);
    test_sf_case("format 10, blob trees", 10, 0, 1, 0);
    test_sf_case("format 15", 15, 0, 0, 0);
    test_sf_case("format 15, big-endian, trees", 15, 1, 1, 0);
    test_sf_case("format 17", 17, 0, 0, 0);
    test_sf_case("format 17, big-endian", 17, 1, 0, 1);
    test_sf_case("format 21, trees", 21, 0, 1, 0);
    test_sf_case("format 22", 22, 0, 0, 0);
    test_sf_case("format 22, big-endian, trees", 22, 1, 1, 0);
    test_sf_case("format 22, a gap that is not zeros", 22, 0, 0, 1);
    test_sf_case("format 9, a gap that is not zeros", 9, 0, 0, 1);
    test_sf_refusals();
    /* bundles: 70000 bytes in 9 blocks of 8192 */
    static const int all_hc[] = { B_HC12 };
    static const int mixed[] = { B_HC12, B_STORED, B_HC12, B_FAST };
    static const int fallback[] = { B_HC12, B_HC3, B_STORED };
    static const int lzma[] = { B_LZMA64, B_STORED, B_LZMA32 };
    static const int stored[] = { B_STORED };
    static const int sdk19[] = { B_LZMA19, B_STORED };
    for (int v = 0; v < 3; ++v) {
        FSX = v == 2 ? FS3 : v ? FS2 : FS;
        fprintf(stderr, "UNITYFS %u\n", FSX->version);
        test_fs_case("format 6, LZ4HC blocks", 6, 3, 0, 0, all_hc, 1, 0, 9, 0, 0);
        test_fs_case("format 7, mixed blocks", 7, 3, 0, 0, mixed, 4, 2, 7, 0, 0);
        test_fs_case("format 8, mixed blocks, padded", 8, 3, 0, 1, mixed, 4, 2, 7, 0, 0);
        test_fs_case("format 8, blocks info at the end", 8, 0, 1, 1, mixed, 4, 2, 7, 0, 0);
        test_fs_case("format 6, LZMA blocks info, a fallback block", 6, 1, 0, 0, fallback, 3, 3, 3, 0, 3);
        test_fs_case("format 7, LZMA blocks", 7, 3, 0, 0, lzma, 3, 3, 0, 3, 3);
        test_fs_case("format 8, stored", 8, 0, 0, 1, stored, 1, 9, 0, 0, 0);
        /* the LZMA SDK 19.00's blocks (Unity 2019.3 on): the 9.20's encoder happens to make 4 of these 8 KiB ones too, not
         * the fifth (kept RAW before version 3); version 3 makes all five */
        if (v < 2) test_fs_case("format 7, the SDK 19.00's LZMA blocks (one RAW)", 7, 3, 0, 0, sdk19, 2, 4, 0, 4, 1);
        else test_fs_case("format 7, the SDK 19.00's LZMA blocks", 7, 3, 0, 0, sdk19, 2, 4, 0, 5, 0);
    }
    test_fs_streamed(0);
    test_fs_streamed(1);
    return PTEST_DONE();
}
