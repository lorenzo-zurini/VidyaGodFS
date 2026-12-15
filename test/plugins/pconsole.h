/* pconsole.h - what the console plugins' tests share (test_dcx.c, test_binder.c, test_tpf.c, test_yaz0.c, test_sarc.c,
 * test_pfs0.c, test_tvpk.c, test_psarc.c, test_rcf.c): a plugin's calls over memory (with side inputs when it reads
 * them), a round trip that makes the container again whole, in odd pieces and at random places, a listing with its
 * order and folders checked, and a runner over real files given on the command line (read only, mapped), which prints
 * per file its members, the record's pieces by kind, the record's size and the decode and rebuild speeds. */
#ifndef PCONSOLE_H
#define PCONSOLE_H

#include "ptest.h"
#include "vgseg.h"

#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const vg_plugin *P;
static const char *PMAGIC;            /* the record's magic, for vgs_record_stats */

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

/* end: past its last byte (a member's extents may lie apart: a SquashFS file's blocks, then its tail in a fragment) */
typedef struct lmember { char *path; uint64_t size, at, end; uint32_t kind, where; size_t nx; } lmember;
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
    uint64_t sum = 0, end = 0;
    for (size_t i = 0; i < m->nextents; ++i) {
        sum += m->extents[i].n;
        if (m->extents[i].at + m->extents[i].n > end) end = m->extents[i].at + m->extents[i].n;
    }
    if (sum != m->size) l->order_ok = 0;
    lmember x = { strdup(m->path), m->size, m->nextents ? m->extents[0].at : 0, end, m->kind, m->where, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}

static void free_listing(listing *l)
{
    for (size_t i = 0; i < l->n; ++i) free(l->m[i].path);
    free(l->m);
    memset(l, 0, sizeof *l);
}

static const lmember *find_member(const listing *l, const char *path)
{
    for (size_t i = 0; i < l->n; ++i) if (strcmp(l->m[i].path, path) == 0) return &l->m[i];
    return NULL;
}

static int do_list_r(const vg_reader *r, const vg_reader *sides, listing *l, char *err)
{
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->nsides ? P->list_sides(r, sides, collect, l, err, 256) : P->list(r, collect, l, err, 256);
}

static int do_list(const unsigned char *a, size_t n, const vg_reader *sides, listing *l, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    return do_list_r(&r, sides, l, err);
}

static int do_decode_r(const vg_reader *r, const vg_reader *sides, ptest_buf *content, ptest_buf *record, char *err)
{
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return P->nsides ? P->decode_sides(r, sides, &cw, &rw, err, 256) : P->decode(r, &cw, &rw, err, 256);
}

static int do_decode(const unsigned char *a, size_t n, const vg_reader *sides, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    return do_decode_r(&r, sides, content, record, err);
}

static void *enc_open(const vg_reader *cr, const vg_reader *rr, const vg_reader *sides, char *err)
{
    return P->nsides ? P->encoder_open_sides(cr, rr, sides, err, 256) : P->encoder_open(cr, rr, err, 256);
}

static uint64_t enc_size(const vg_reader *cr, const vg_reader *rr, const vg_reader *sides, char *err)
{
    return P->nsides ? P->encoded_size_sides(cr, rr, sides, err, 256) : P->encoded_size(cr, rr, err, 256);
}

static int enc_range(void *e, uint64_t at, unsigned char *out, size_t n)
{
    char err[256] = "";
    int r = P->encode(e, at, out, n, err, sizeof err);
    if (r != VG_OK) fprintf(stderr, "  encode %llu+%zu: %s\n", (unsigned long long)at, n, err);
    return r;
}

/* decode, then encode whole, front to back in odd pieces, and at random places: all of it the container's bytes */
static int round_trip(const char *label, const unsigned char *a, size_t n, const vg_reader *sides, ptest_buf *content,
                      ptest_buf *record, int nrandom)
{
    char err[256] = "";
    int ok = do_decode(a, n, sides, content, record, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, record->p, record->n);
    CHECK(enc_size(&cr, &rr, sides, err) == n);
    void *e = enc_open(&cr, &rr, sides, err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", label, err); return 0; }
    unsigned char *out = malloc(n ? n : 1);
    int whole = enc_range(e, 0, out, n) == VG_OK && memcmp(out, a, n) == 0;
    CHECK(whole);
    if (!whole) fprintf(stderr, "  %s: the whole container is not made again\n", label);
    P->encoder_close(e);
    e = enc_open(&cr, &rr, sides, err);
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

static vgs_stats rec_stats(const ptest_buf *record)
{
    vgs_stats st;
    ptest_mem m;
    vg_reader r = ptest_reader(&m, record->p, record->n);
    char err[256];
    if (vgs_record_stats(PMAGIC, &r, &st, err, sizeof err) != VG_OK) memset(&st, 0xFF, sizeof st);
    return st;
}

/* every member of a listing reads as want[i] from the content (by path) */
static int member_is(const listing *l, const ptest_buf *content, const char *path, const void *want, size_t n)
{
    const lmember *m = find_member(l, path);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return 0; }
    if (m->size != n || m->kind != VG_FILE) { fprintf(stderr, "  member %s: %llu bytes, %zu wanted\n", path, (unsigned long long)m->size, n); return 0; }
    if (!n) return 1;
    if (m->where != VG_IN_CONTENT || m->at + n > content->n || memcmp(content->p + m->at, want, n) != 0) { fprintf(stderr, "  member %s: not its bytes\n", path); return 0; }
    return 1;
}

/* ---- real files --------------------------------------------------------------------------------------------------- */

typedef struct mapped { const unsigned char *p; size_t n; int fd; } mapped;
static int map_file(const char *path, mapped *m)
{
    m->fd = open(path, O_RDONLY);
    if (m->fd < 0) return -1;
    struct stat s;
    fstat(m->fd, &s);
    m->n = (size_t)s.st_size;
    m->p = m->n ? mmap(NULL, m->n, PROT_READ, MAP_PRIVATE, m->fd, 0) : (const unsigned char *)"";
    if (m->p == MAP_FAILED) { close(m->fd); return -1; }
    return 0;
}
static void unmap_file(mapped *m) { if (m->n) munmap((void *)m->p, m->n); close(m->fd); }

/* One real file (and its side input when the plugin reads one): decode, rebuild whole, compare; print the numbers. */
static void real_file(const char *path, const char *side_path)
{
    mapped f, s;
    if (map_file(path, &f)) { fprintf(stderr, "  %s: does not open\n", path); CHECK(0); return; }
    vg_reader sides[1];
    ptest_mem sm, fm;
    if (side_path) {
        if (map_file(side_path, &s)) { fprintf(stderr, "  %s: does not open\n", side_path); CHECK(0); unmap_file(&f); return; }
        sides[0] = ptest_reader(&sm, s.p, s.n);
    }
    vg_reader cr0 = ptest_reader(&fm, f.p, f.n);
    char err[256] = "";
    listing l;
    int recog = P->recognise(&cr0);
    int lok = do_list_r(&cr0, side_path ? sides : NULL, &l, err) == VG_OK;
    if (!lok) fprintf(stderr, "  %s: list: %s\n", path, err);
    CHECK(recog && lok && l.order_ok && l.parents_ok);
    ptest_buf content, record;
    double t0 = now();
    int dok = do_decode_r(&cr0, side_path ? sides : NULL, &content, &record, err) == VG_OK;
    double t1 = now();
    CHECK(dok);
    if (!dok) { fprintf(stderr, "  %s: decode: %s\n", path, err); free_listing(&l); unmap_file(&f); if (side_path) unmap_file(&s); return; }
    /* every member's extent lies in the content */
    int ext_ok = 1;
    size_t files = 0;
    for (size_t i = 0; i < l.n; ++i) if (l.m[i].kind == VG_FILE) { files++; if (l.m[i].nx && l.m[i].end > content.n) ext_ok = 0; }
    CHECK(ext_ok);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, record.p, record.n);
    void *e = enc_open(&cr, &rr, side_path ? sides : NULL, err);
    CHECK(e != NULL);
    int same = 0;
    double t2 = now(), t3 = t2;
    if (e) {
        unsigned char *buf = malloc(1u << 20);
        same = enc_size(&cr, &rr, side_path ? sides : NULL, err) == f.n;
        for (size_t at = 0; at < f.n && same; at += 1u << 20) {
            size_t k = f.n - at < (1u << 20) ? f.n - at : (1u << 20);
            same = enc_range(e, at, buf, k) == VG_OK && memcmp(buf, f.p + at, k) == 0;
        }
        t3 = now();
        /* a few random reads too */
        for (int i = 0; i < 64 && same && f.n; ++i) {
            uint64_t at = rnd() % f.n;
            size_t k = (size_t)(rnd() % 70000) + 1;
            if (k > f.n - at) k = (size_t)(f.n - at);
            same = enc_range(e, at, buf, k) == VG_OK && memcmp(buf, f.p + at, k) == 0;
        }
        free(buf);
        P->encoder_close(e);
    }
    CHECK(same);
    vgs_stats st = rec_stats(&record);
    double mb = f.n / 1048576.0;
    printf("REAL %s | %s | %zu bytes | %zu files | pieces %llu: stored %llu, zlib fam %llu model %llu tok %llu, deflate fam %llu model %llu tok %llu, "
           "7z %llu, yaz0 %llu (family %llu, nx %llu, model %llu), RAW %llu, padded %llu | record %zu (%.4f%%) | decode %.1f MB/s, rebuild %.1f MB/s\n",
           same ? "EXACT" : "DIFFERS", path, f.n, files, (unsigned long long)st.pieces, (unsigned long long)st.stored,
           (unsigned long long)st.zfamily, (unsigned long long)st.zmodel, (unsigned long long)st.ztokens, (unsigned long long)st.deflate_family,
           (unsigned long long)st.deflate_model, (unsigned long long)st.deflate_tokens, (unsigned long long)st.z7, (unsigned long long)st.yaz0, (unsigned long long)st.yaz0_family, (unsigned long long)st.yaz0_nx, (unsigned long long)st.yaz0_model, (unsigned long long)st.raw,
           (unsigned long long)st.padded, record.n, f.n ? 100.0 * record.n / f.n : 0.0, mb / (t1 - t0 + 1e-9),
           mb / (t3 - t2 + 1e-9));
    fflush(stdout);
    free(content.p);
    free(record.p);
    free_listing(&l);
    unmap_file(&f);
    if (side_path) unmap_file(&s);
}

/* the real files on the command line: "file" or, for a plugin with a side input, "container=side" */
__attribute__((unused)) static void real_files(int argc, char **argv)
{
    for (int i = 1; i < argc; ++i) {
        char *eq = P->nsides ? strchr(argv[i], '=') : NULL;
        if (eq) { *eq = 0; real_file(argv[i], eq + 1); *eq = '='; }
        else real_file(argv[i], NULL);
    }
}

/* a container's bytes damaged at random places never crash list, decode or the encoder (a decode that succeeds must
 * still make the damaged bytes again) */
static void fuzz(const unsigned char *a, size_t n, const vg_reader *sides, int rounds)
{
    unsigned char *b = malloc(n ? n : 1);
    for (int r = 0; r < rounds; ++r) {
        memcpy(b, a, n);
        int hits = 1 + (int)(rnd() % 4);
        for (int k = 0; k < hits && n; ++k) {
            size_t at = (size_t)(rnd() % (r % 2 ? n : (n < 256 ? n : 256)));
            b[at] = (unsigned char)rnd();
        }
        size_t m = r % 7 == 0 && n ? (size_t)(rnd() % n) : n;   /* sometimes cut short too */
        listing l;
        char err[256];
        do_list(b, m, sides, &l, err);
        free_listing(&l);
        ptest_buf c, rec;
        if (do_decode(b, m, sides, &c, &rec, err) == VG_OK) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
            void *e = enc_open(&cr, &rr, sides, err);
            unsigned char *o = malloc(m ? m : 1);
            int same = e && enc_range(e, 0, o, m) == VG_OK && memcmp(o, b, m) == 0;
            CHECK(same);
            if (e) P->encoder_close(e);
            free(o);
        }
        free(c.p);
        free(rec.p);
    }
    free(b);
}

/* a record damaged (each of a few bytes of its tail, one at a time) is refused or still makes the container: never a
 * crash, never other bytes without an error */
static void damaged_records(const unsigned char *a, size_t n, const ptest_buf *content, const ptest_buf *record, const vg_reader *sides)
{
    unsigned char *r = malloc(record->n), *o = malloc(n ? n : 1);
    size_t from = record->n > 400 ? record->n - 400 : 0;
    int silent_wrong = 0;
    for (size_t i = from; i < record->n; i += 1 + (size_t)(rnd() % 3)) {
        memcpy(r, record->p, record->n);
        r[i] ^= (unsigned char)(1 + rnd() % 255);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, r, record->n);
        char err[256];
        void *e = enc_open(&cr, &rr, sides, err);
        if (!e) continue;
        uint64_t sz = enc_size(&cr, &rr, sides, err);
        if (sz == n && enc_range(e, 0, o, n) == VG_OK && memcmp(o, a, n) != 0) {
            /* a changed gap byte or kept header byte gives other bytes: that is the record's content, not an error;
             * count only changes outside what a record holds as data (its trailer's last 96 bytes are checked) */
            if (i >= record->n - VGS_TRAILER) silent_wrong++;
        }
        P->encoder_close(e);
    }
    CHECK(silent_wrong == 0);
    free(r);
    free(o);
}

#endif
