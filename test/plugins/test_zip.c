/* test_zip.c - the ZIP plugin, versions 1 and 2: real archives made by Info-ZIP and 7-Zip round-trip bit for bit,
 * members read back as their files, names follow the stated rules, and hostile archives and records are refused without
 * a crash; all of it for each version. Version 2's zlib family besides: streams zlib made (Python's zipfile at every
 * level, and streams made here with every level, windowBits, memLevel, strategy and flush pattern it supports) become
 * family units of a few bytes, 7-Zip's stay tokens, and a record whose setting or check does not hold is refused.
 * Version 5 (no fallbacks): damaged members listed as "<path>.deflate" with their bytes as shipped in the content, every
 * other stream the zlib family's or the archive refused, unknown keys refused (case_damaged5, case_exact5; ZIP_ONLY_V5=1
 * runs those alone).
 * ZIP 6 (arc-7zdeflate): version 5's cases run again with version 6 (damaged members, every exact path of versions 1
 * to 5), then its own: zips 7-Zip 26.06 makes itself (7z a -tzip at -mx1, -mx5, -mx7, -mx9) and crafted ones with
 * 7-Zip's streams beside zlib's and stored members are made bit for bit with 7-Zip units of a few bytes; version 5
 * refuses them; a stream neither encoder makes and an unknown key refuse the archive (case_7zip6; ZIP_ONLY_V6=1 runs
 * version 6's cases alone).
 * Extra arguments are real zips to round-trip too (read only), with both versions' record sizes reported.
 *
 * Needs `zip`, `7z` and python3 on PATH. Run it under ASan (VGFS_SANITIZE=ON) for the fuzz loops to mean something.
 */
#define _GNU_SOURCE
#include "ptest.h"
#include "zcrypt.h"
#include "d7zx.h"
#include "dgofl.h"
#include "dizip.h"
#include "dmz.h"
#include "deflate.h"
#include "zfamily.h"
#include "zold.h"
#include "zcf.h"
#include "dsegz.h"
#include "zfar.h"
#include "dpk25.h"
#include "sha256.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>

static const vg_plugin *P;
static uint32_t V;               /* P's version */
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

/* What a record's index says about its streams (either version's layout), read here only to report and to aim reads. */
static uint64_t rd64t(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
typedef struct sinfo { uint64_t data_at, csize, rec_at, rec_n, cp_first, ncp, hdr; int kind, cipher; } sinfo;
typedef struct rinfo { sinfo *s; uint64_t ns, ncp, deflated, family, family_csize, family_rec, encrypted, raw, x7, go, iz, ms, mz, cf; uint64_t sz, e5, pk; uint64_t *obit; uint8_t *mode;
                       uint64_t nd, nd_bytes, nd_at; size_t nd_gap_at, nd_gap_len; } rinfo;   /* (ZIP 5) the damaged ranges */
static uint64_t cp_modes[3];

static int gv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned b = p[(*i)++]; *v |= (uint64_t)(b & 127) << s; if (!(b & 128)) return 0; }
    return -1;
}

static void rinfo_free(rinfo *ri) { free(ri->s); free(ri->obit); free(ri->mode); memset(ri, 0, sizeof *ri); }

static int read_rinfo(const ptest_buf *record, rinfo *ri)
{
    memset(ri, 0, sizeof *ri);
    memset(cp_modes, 0, sizeof cp_modes);
    if (record->n >= 48 && memcmp(record->p + record->n - 48, "VGZIPRC1", 8) == 0) {
        const unsigned char *t = record->p + record->n - 48;
        uint64_t ns = rd64t(t + 24), at = rd64t(t + 40), ncp = rd64t(t + 32);
        if (at + ns * 64 + ncp * 40 + 48 != record->n) return 0;
        ri->s = calloc(ns + 1, sizeof *ri->s); ri->obit = calloc(ncp + 1, 8); ri->mode = calloc(ncp + 1, 1);
        for (uint64_t i = 0; i < ns; ++i) {
            const unsigned char *S = record->p + at + i * 64;
            ri->s[i].data_at = rd64t(S); ri->s[i].csize = rd64t(S + 8); ri->s[i].cp_first = rd64t(S + 48); ri->s[i].ncp = rd64t(S + 56);
            ri->s[i].kind = 1;
            ri->deflated += ri->s[i].csize;
        }
        for (uint64_t k = 0; k < ncp; ++k) {
            ri->obit[k] = rd64t(record->p + at + ns * 64 + k * 40);
            ri->mode[k] = record->p[at + ns * 64 + k * 40 + 32];
            cp_modes[ri->mode[k] % 3]++;
        }
        ri->ns = ns; ri->ncp = ncp;
        return 1;
    }
    int v5 = record->n >= 40 && (memcmp(record->p + record->n - 40, "VGZIPRC5", 8) == 0 || memcmp(record->p + record->n - 40, "VGZIPRC6", 8) == 0 ||
                                 memcmp(record->p + record->n - 40, "VGZIPRC8", 8) == 0 || memcmp(record->p + record->n - 40, "VGZIPRC9", 8) == 0 ||
                                 memcmp(record->p + record->n - 40, "VGZIPR10", 8) == 0 || memcmp(record->p + record->n - 40, "VGZIPR11", 8) == 0 ||
                                 memcmp(record->p + record->n - 40, "VGZIPR12", 8) == 0 ||
                                 memcmp(record->p + record->n - 40, "VGZIPR13", 8) == 0 ||
                                 memcmp(record->p + record->n - 40, "VGZIPR14", 8) == 0);   /* (arc-zipgame: ZIP 14) */
    int v4 = v5 || (record->n >= 40 && memcmp(record->p + record->n - 40, "VGZIPRC4", 8) == 0);
    if (record->n >= 40 && (memcmp(record->p + record->n - 40, "VGZIPRC2", 8) == 0 || memcmp(record->p + record->n - 40, "VGZIPRC3", 8) == 0 || v4)) {
        const unsigned char *t = record->p + record->n - 40;
        uint64_t at = rd64t(t + 24), n = rd64t(t + 32), ns, data_end = 0, rec_at = 0, nk = 0, kinds[256];
        if (at + n + 40 != record->n) return 0;
        const unsigned char *p = record->p + at;
        size_t i = 0;
        if (v4) {   /* (ZIP 4) the keys first: their kinds are what is kept */
            if (gv(p, n, &i, &nk) || nk > 255) return 0;
            for (uint64_t k = 0; k < nk; ++k) { uint64_t len; if (gv(p, n, &i, &kinds[k]) || gv(p, n, &i, &len)) return 0; i += (size_t)len; }
        }
        if (gv(p, n, &i, &ns)) return 0;
        ri->s = calloc(ns + 1, sizeof *ri->s); ri->obit = calloc(n / 6 + 1, 8); ri->mode = calloc(n / 6 + 1, 1);
        for (uint64_t k = 0; k < ns; ++k) {
            sinfo *S = &ri->s[k];
            uint64_t gap, usize, tail, ncp;
            ncp = 0;   /* (ZIP 5 keeps none) */
            if (gv(p, n, &i, &gap) || gv(p, n, &i, &S->csize) || gv(p, n, &i, &usize) || gv(p, n, &i, &tail) || gv(p, n, &i, &S->rec_n) || (!v5 && gv(p, n, &i, &ncp))) return 0;
            uint64_t cipher = 0, seed = 0;
            if (v4 && (gv(p, n, &i, &cipher) || cipher > nk || (cipher && gv(p, n, &i, &seed)))) return 0;
            S->cipher = (int)cipher;
            S->hdr = cipher && kinds[cipher - 1] == 1 ? 12 : 0;
            S->data_at = data_end + gap; S->rec_at = rec_at; S->cp_first = ri->ncp; S->ncp = ncp;
            S->kind = tail == S->csize && !v5 ? 0 : S->rec_at < record->n ? record->p[S->rec_at] : 0;   /* (ZIP 3: a RAW stream, kind 0) */
            if (cipher) ri->encrypted++;
            if (!S->kind) ri->raw++;
            uint64_t ob = 0, d;
            for (uint64_t j = 0; j < ncp; ++j) {
                if (gv(p, n, &i, &d)) return 0;
                ob += d; ri->obit[ri->ncp] = ob;
                for (int q = 0; q < 3; ++q) if (gv(p, n, &i, &d)) return 0;
                ri->mode[ri->ncp] = p[i] & 3; i += 2;
                cp_modes[ri->mode[ri->ncp] % 3]++;
                ri->ncp++;
            }
            if (cipher) {   /* (ZIP 4) its kept states, every 64 KiB after its header */
                uint64_t payload = S->csize - S->hdr;
                i += (size_t)((payload ? (payload - 1) / (64u << 10) : 0) * (kinds[cipher - 1] == 1 ? 12 : 4));
            }
            ri->deflated += S->csize;
            if (S->kind == 2) { ri->family++; ri->family_csize += S->csize; ri->family_rec += S->rec_n; }
            if (S->kind == 2 && S->rec_at + 5 < record->n && (record->p[S->rec_at + 5] >> 4 & 3) == VGZ_ENGINE_MSO) ri->ms++;
            if (S->kind == 5) ri->x7++;
            if (S->kind == 6) ri->go++;
            if (S->kind == 7) ri->iz++;
            if (S->kind == 9) ri->mz++;   /* (arc-zipmakers) miniz's */
            if (S->kind == 10) ri->cf++;   /* (arc-zipmakers2) Cloudflare's zlib */
            if (S->kind == 11) ri->sz++;   /* (arc-winrarzip) segments compressed apart */
            if (S->kind == 15) ri->pk++;   /* (arc-zipgame, ZIP 14) PKZIP 2.50's normal setting */
            if (S->kind == 2 && S->rec_at + 5 < record->n && (record->p[S->rec_at + 5] >> 4 & 7) == VGZ_ENGINE_ZLIB11T) ri->e5++;
            data_end = S->data_at + S->csize; rec_at += S->rec_n;
        }
        ri->ns = ns;
        if (v5) {   /* (ZIP 5) the damaged ranges: their number, then each one's gap and size (where the first gap is, kept) */
            uint64_t gap, cs;
            if (gv(p, n, &i, &ri->nd)) return 0;
            for (uint64_t k = 0; k < ri->nd; ++k) {
                size_t g0 = i;
                if (gv(p, n, &i, &gap)) return 0;
                if (k == 0) { ri->nd_gap_at = at + g0; ri->nd_gap_len = i - g0; ri->nd_at = gap; }
                if (gv(p, n, &i, &cs)) return 0;
                ri->nd_bytes += cs;
            }
        }
        return v5 ? i == n : 1;
    }
    return 0;
}

/* the whole round trip on one archive: decode, sizes, full encode, sequential and random reads */
static double rt_decode_s, rt_encode_s;   /* (arc-zipmakers) the last round trip's decode and whole encode, in seconds */
static double now_s(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec + ts.tv_nsec / 1e9; }

static int round_trip(const char *label, const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, int nrandom)
{
    char err[256] = "";
    double t0 = now_s();
    int ok = do_decode(a, n, content, record, err) == VG_OK;
    rt_decode_s = now_s() - t0;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, record->p, record->n);
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", label, err); return 0; }
    unsigned char *out = malloc(n ? n : 1);
    t0 = now_s();
    int whole = enc_range(e, 0, out, n) == VG_OK;
    rt_encode_s = now_s() - t0;
    whole = whole && memcmp(out, a, n) == 0;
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
    /* reads that start on a checkpoint's first byte and just before it (and, for a family unit, on its segments' first
     * bytes), each from a fresh encoder and from one that has just read elsewhere */
    {
        rinfo ri;
        int edge_ok = read_rinfo(record, &ri);
        for (uint64_t si = 0; si < ri.ns && edge_ok; ++si) {
            uint64_t npos = ri.s[si].kind == 2 ? (ri.s[si].csize - ri.s[si].hdr + VGZ_SEG - 1) / VGZ_SEG : ri.s[si].ncp;
            /* (ZIP 4) an encrypted stream: also every 64 KiB of it, where a kept state starts the cipher */
            if (ri.s[si].cipher) npos += (ri.s[si].csize - ri.s[si].hdr) / (64u << 10) + 1;
            for (uint64_t k = 0; k < npos && edge_ok; ++k) {
                uint64_t nfirst = ri.s[si].kind == 2 ? (ri.s[si].csize - ri.s[si].hdr + VGZ_SEG - 1) / VGZ_SEG : ri.s[si].ncp;
                uint64_t at = ri.s[si].data_at + ri.s[si].hdr + (k >= nfirst ? (k - nfirst) * (64u << 10) :
                              ri.s[si].kind == 2 ? k * VGZ_SEG : ri.obit[ri.s[si].cp_first + k] / 8);
                if (at >= n) continue;
                for (int fresh = 0; fresh < 2 && edge_ok; ++fresh) {
                    void *f = fresh ? P->encoder_open(&cr, &rr, err, sizeof err) : e;
                    uint64_t lo = at ? at - 1 : at;
                    edge_ok = f && enc_range(f, at, piece, 1) == VG_OK && piece[0] == a[at] &&
                              enc_range(f, lo, piece, 2) == VG_OK && memcmp(piece, a + lo, at + 1 < n ? 2 : 1) == 0;
                    if (fresh && f) P->encoder_close(f);
                }
            }
        }
        rinfo_free(&ri);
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
        rinfo ri;
        CHECK(read_rinfo(&record, &ri));
        fprintf(stderr, "  %-6s %9zu bytes, %llu streams (%llu zlib family), deflated %llu, record %zu (%.1f%%), checkpoints %llu (%llu/%llu/%llu at block/fixed/dynamic)\n",
                label, a.n, (unsigned long long)ri.ns, (unsigned long long)ri.family, (unsigned long long)ri.deflated, record.n,
                ri.deflated ? 100.0 * record.n / ri.deflated : 0.0, (unsigned long long)ri.ncp, (unsigned long long)cp_modes[0],
                (unsigned long long)cp_modes[1], (unsigned long long)cp_modes[2]);
        /* 7-Zip's deflate is its own: no zlib setting makes it, so its streams stay tokens */
        if (strcmp(label, "7z") == 0) CHECK(ri.family == 0);
        /* Info-ZIP's zip has its own deflate. At -9 it decides as zlib does at memLevel 9 (its 32 KiB symbol buffer) until
         * its early block flush (a block every 4096 symbols that look incompressible: zlib's TRUNCATE_BLOCK, not built
         * into zlib) fires, as it does on mixed.bin; at -1 it parses otherwise than zlib's level 1 but on the zeros. Every
         * stream here was compared with each zlib setting by brute force (Python's zlib): these are exactly the ones zlib
         * makes again, and the search finds all of them. */
        if (V == 2 && strcmp(label, "zip1") == 0) CHECK(ri.family == 1);
        if (V == 2 && (strcmp(label, "zip9") == 0 || strcmp(label, "zip64") == 0)) CHECK(ri.family == 3);
        rinfo_free(&ri);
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
static const uint32_t *mk_crc;         /* (ZIP 4's cases) each entry's CRC-32 for both headers, or NULL: 0 */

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
        w32(&b, mk_crc ? mk_crc[i] : 0); w32(&b, (uint32_t)e[i].n); w32(&b, (uint32_t)e[i].usize); w16(&b, (unsigned)nl); w16(&b, 0);
        ptest_buf_write(&b, e[i].name, nl);
        if (e[i].n) ptest_buf_write(&b, e[i].data, e[i].n);
    }
    uint32_t cd = (uint32_t)b.n;
    for (int i = 0; i < ne; ++i) {
        size_t nl = e[i].nlen ? e[i].nlen : strlen(e[i].name);
        int li = e[i].same_local_as >= 0 ? e[i].same_local_as : i;
        uint64_t cs = e[i].cd_csize ? e[i].cd_csize : e[i].n;
        w32(&b, 0x02014b50); w16(&b, e[i].made_by ? e[i].made_by : 20); w16(&b, 20); w16(&b, e[i].flags); w16(&b, e[i].method);
        w16(&b, 0); w16(&b, 0); w32(&b, mk_crc ? mk_crc[i] : 0); w32(&b, e[i].zip64 ? 0xFFFFFFFFu : (uint32_t)cs);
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
        CHECK(r.n == (V == 1 ? 48u : 41u) && c.n == a.n && memcmp(c.p, a.p, a.n) == 0);   /* stored only: the content is the archive */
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
    /* one fixed block of 5 MB of zeros: in ZIP 1 a checkpoint falls between two of its tokens; ZIP 2 keeps it as a model
     * unit (dmodel.h: no zlib setting makes it), a few bytes */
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
        rinfo ri;
        CHECK(read_rinfo(&r, &ri));
        rinfo_free(&ri);
        if (V == 1) CHECK(cp_modes[1] >= 1);
        else CHECK(r.n < 2000);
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
        rinfo ri;
        CHECK(read_rinfo(&record, &ri));
        const char *base = strrchr(path, '/');
        fprintf(stderr, "  real (ZIP %u): %s\n        %zu bytes, %zu members, %llu streams (Cloudflare %llu, miniz %llu, Info-ZIP %llu, 7-Zip %llu, Go %llu; %llu zlib family: %llu deflated bytes in %llu record bytes), "
                "deflated %llu, record %zu (%.2f%% of deflated), checkpoints %llu (%llu/%llu/%llu)\n",
                V, base ? base + 1 : path, a.n, nm, (unsigned long long)ri.ns, (unsigned long long)ri.cf, (unsigned long long)ri.mz, (unsigned long long)ri.iz,
                (unsigned long long)ri.x7, (unsigned long long)ri.go, (unsigned long long)ri.family,
                (unsigned long long)ri.family_csize, (unsigned long long)ri.family_rec, (unsigned long long)ri.deflated, record.n,
                ri.deflated ? 100.0 * record.n / ri.deflated : 0.0, (unsigned long long)ri.ncp, (unsigned long long)cp_modes[0],
                (unsigned long long)cp_modes[1], (unsigned long long)cp_modes[2]);
        if (P->record_kept) {
            ptest_mem km;
            vg_reader kr = ptest_reader(&km, record.p, record.n);
            fprintf(stderr, "        record_kept %llu, decode %.2f s (%.1f MB/s), whole rebuild %.2f s (%.1f MB/s), bit for bit\n",
                    (unsigned long long)P->record_kept(&kr), rt_decode_s, a.n / 1e6 / (rt_decode_s > 0 ? rt_decode_s : 1e-9),
                    rt_encode_s, a.n / 1e6 / (rt_encode_s > 0 ? rt_encode_s : 1e-9));
        }
        rinfo_free(&ri);
    }
    free(a.p); free(content.p); free(record.p);
}

/* ---- the zlib family (version 2) ---------------------------------------------------------------------------------- */

/* A stream made with zlib here the way a program would make it: input in chunks of `chunk` bytes (never the plugin's
 * 64 KiB pieces), a flush after every `every` bytes when flush is not Z_NO_FLUSH (and at the end too with flush_end),
 * then Z_FINISH. */
static size_t zmake(const unsigned char *in, size_t n, int level, int wbits, int mem, int strat, int flush, size_t every,
                    int flush_end, const unsigned char *dict, size_t ndict, size_t chunk, unsigned char *out, size_t cap)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (deflateInit2(&z, level, Z_DEFLATED, -wbits, mem, strat) != Z_OK) return 0;
    if (dict && deflateSetDictionary(&z, dict, (uInt)ndict) != Z_OK) return 0;
    z.next_out = out;
    z.avail_out = (uInt)cap;
    size_t at = 0;
    while (at < n) {
        size_t k = chunk;
        if (flush != Z_NO_FLUSH) { size_t nf = (at / every + 1) * every - at; if (nf < k) k = nf; }
        if (k > n - at) k = n - at;
        z.next_in = (Bytef *)(in + at);
        z.avail_in = (uInt)k;
        at += k;
        int f = flush != Z_NO_FLUSH && at % every == 0 && (at < n || flush_end) ? flush : Z_NO_FLUSH;
        if (deflate(&z, f) == Z_STREAM_ERROR || z.avail_in) { deflateEnd(&z); return 0; }
    }
    z.next_in = NULL;
    z.avail_in = 0;
    int rc;
    while ((rc = deflate(&z, Z_FINISH)) == Z_OK) {}
    size_t o = rc == Z_STREAM_END ? z.total_out : 0;
    deflateEnd(&z);
    return o;
}

/* data with a little of everything: words, noise, runs, copies from far back */
static void gen_mix(unsigned char *p, size_t n, uint64_t seed)
{
    static const char *const w[] = { "zlib ", "family ", "the ", "record ", "of ", "a ", "stream ", "\n", "level ", "window " };
    uint64_t x = seed;
    for (size_t i = 0; i < n;) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        unsigned r = (unsigned)(x % 100);
        if (r < 4 && i > 40000) { size_t b = 1000 + (size_t)(x >> 20) % 30000, L = 10 + (size_t)(x >> 40) % 200; for (size_t k = 0; k < L && i < n; k++, i++) p[i] = p[i - b]; }
        else if (r < 9) { size_t L = 1 + (size_t)(x >> 30) % 90; for (size_t k = 0; k < L && i < n; k++, i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i] = (unsigned char)(x >> 24); } }
        else if (r < 11) { size_t L = 3 + (size_t)(x >> 30) % 300; for (size_t k = 0; k < L && i < n; k++, i++) p[i] = (unsigned char)(x >> 50); }
        else for (const char *s = w[(x >> 33) % 10]; *s && i < n; s++) p[i++] = (unsigned char)*s;
    }
}

typedef struct zcase { const char *what; int level, wbits, mem, strat, flush; size_t every; int flush_end, data; } zcase;

static void family_cases(void)
{
    /* data 0: 220 KB of everything (several blocks); 1: 3000 bytes; 2: 40 bytes; 3: 15000 bytes; 4: nothing; 5: 200000
     * bytes; 6: 60000 bytes that begin with 3000 of noise holding a few short repeats (zlib keeps a try of its first 2 KiB
     * as a stored block, while the stream's first block, mostly text, is dynamic: the tries must not read the stored
     * block as having no matches) */
    static const size_t DN[7] = { 220000, 3000, 40, 15000, 0, 200000, 60000 };
    unsigned char *data[7];
    for (int i = 0; i < 7; i++) { data[i] = malloc(DN[i] + 1); gen_mix(data[i], DN[i], 0x1234567ull * (uint64_t)(i + 1)); }
    {
        uint64_t x = 0xABCDEF12345ull;
        for (size_t i = 0; i < 3000; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; data[6][i] = (unsigned char)(x >> 24); }
        for (size_t i = 300; i + 6 < 3000; i += 150) memcpy(data[6] + i, data[6] + i - 290, 6);
    }
    static const zcase C[] = {
        { "level 1", 1, 15, 8, 0, 0, 0, 0, 0 }, { "level 2", 2, 15, 8, 0, 0, 0, 0, 0 }, { "level 3", 3, 15, 8, 0, 0, 0, 0, 0 },
        { "level 4", 4, 15, 8, 0, 0, 0, 0, 0 }, { "level 5", 5, 15, 8, 0, 0, 0, 0, 0 }, { "level 6", 6, 15, 8, 0, 0, 0, 0, 0 },
        { "level 7", 7, 15, 8, 0, 0, 0, 0, 0 }, { "level 8", 8, 15, 8, 0, 0, 0, 0, 0 }, { "level 9", 9, 15, 8, 0, 0, 0, 0, 0 },
        { "windowBits 9", 6, 9, 8, 0, 0, 0, 0, 0 }, { "windowBits 10", 6, 10, 8, 0, 0, 0, 0, 0 }, { "windowBits 11", 6, 11, 8, 0, 0, 0, 0, 0 },
        { "windowBits 12", 6, 12, 8, 0, 0, 0, 0, 0 }, { "windowBits 13", 6, 13, 8, 0, 0, 0, 0, 0 }, { "windowBits 14", 9, 14, 8, 0, 0, 0, 0, 0 },
        { "memLevel 1", 6, 15, 1, 0, 0, 0, 0, 0 }, { "memLevel 2", 6, 15, 2, 0, 0, 0, 0, 0 }, { "memLevel 3", 6, 15, 3, 0, 0, 0, 0, 0 },
        { "memLevel 4", 6, 15, 4, 0, 0, 0, 0, 0 }, { "memLevel 5", 6, 15, 5, 0, 0, 0, 0, 0 }, { "memLevel 6", 6, 15, 6, 0, 0, 0, 0, 0 },
        { "memLevel 7", 6, 15, 7, 0, 0, 0, 0, 0 }, { "memLevel 9", 6, 15, 9, 0, 0, 0, 0, 0 },
        { "level 9 memLevel 9", 9, 15, 9, 0, 0, 0, 0, 0 }, { "level 1 memLevel 9", 1, 15, 9, 0, 0, 0, 0, 0 },
        { "filtered", 6, 15, 8, Z_FILTERED, 0, 0, 0, 0 }, { "Huffman only", 6, 15, 8, Z_HUFFMAN_ONLY, 0, 0, 0, 0 },
        { "RLE", 6, 15, 8, Z_RLE, 0, 0, 0, 0 }, { "fixed", 6, 15, 8, Z_FIXED, 0, 0, 0, 0 }, { "filtered level 9 windowBits 12", 9, 12, 7, Z_FILTERED, 0, 0, 0, 0 },
        { "sync every 20000", 6, 15, 8, 0, Z_SYNC_FLUSH, 20000, 0, 0 }, { "full every 30000", 6, 15, 8, 0, Z_FULL_FLUSH, 30000, 0, 0 },
        { "sync every 65536", 9, 15, 8, 0, Z_SYNC_FLUSH, 65536, 0, 0 }, { "full every 131072", 1, 15, 8, 0, Z_FULL_FLUSH, 131072, 0, 0 },
        { "sync every 25000, the end too", 6, 15, 8, 0, Z_SYNC_FLUSH, 25000, 1, 5 },
        { "small", 6, 15, 8, 0, 0, 0, 0, 1 }, { "small windowBits 10", 6, 10, 8, 0, 0, 0, 0, 1 }, { "tiny", 6, 15, 8, 0, 0, 0, 0, 2 },
        { "15000 bytes level 9", 9, 15, 8, 0, 0, 0, 0, 3 }, { "empty", 6, 15, 8, 0, 0, 0, 0, 4 }, { "200000 bytes memLevel 3", 3, 15, 3, 0, 0, 0, 0, 5 },
        { "noise first", 6, 15, 8, 0, 0, 0, 0, 6 }, { "noise first, level 9", 9, 15, 9, 0, 0, 0, 0, 6 },
    };
    const int NC = (int)(sizeof C / sizeof *C);
    zspec e[64];
    unsigned char *streams[64];
    char names[64][16];
    for (int i = 0; i < NC; i++) {
        size_t n = DN[C[i].data], cap = n + n / 8 + 4096;
        streams[i] = malloc(cap);
        size_t sn = zmake(data[C[i].data], n, C[i].level, C[i].wbits, C[i].mem, C[i].strat, C[i].flush, C[i].every, C[i].flush_end,
                          NULL, 0, 7919, streams[i], cap);
        CHECK(sn > 0);
        snprintf(names[i], sizeof names[i], "s%02d", i);
        zspec z = { names[i], 0, 8, 0, 0, 0, streams[i], sn, n, -1, 0, 0 };
        e[i] = z;
    }
    ptest_buf a = mkzip(e, NC, 0, 0), c, r;
    CHECK(round_trip("zlib settings", a.p, a.n, &c, &r, 400));
    rinfo ri;
    CHECK(read_rinfo(&r, &ri));
    for (uint64_t i = 0; i < ri.ns; i++) {
        /* streams are in archive order, which is the cases' order */
        int fam = ri.s[i].kind == 2;
        CHECK(fam);
        if (!fam) fprintf(stderr, "  zlib settings: \"%s\" was not found\n", C[i].what);
    }
    fprintf(stderr, "  zlib settings: %d streams (%llu found by the family), deflated %llu, record %zu\n", NC,
            (unsigned long long)ri.family, (unsigned long long)ri.deflated, r.n);
    rinfo_free(&ri);
    free(a.p); free(c.p); free(r.p);
    for (int i = 0; i < NC; i++) free(streams[i]);
    for (int i = 0; i < 7; i++) free(data[i]);
}

/* a family unit's record bytes, found from the index; changes to them are refused at open or at encode, never wrong bytes */
static void family_refusals(void)
{
    size_t n = 1500000, cap = n + 65536;   /* (several segments) */
    unsigned char *d = malloc(n), *s = malloc(cap);
    gen_mix(d, n, 77);
    size_t sn = zmake(d, n, 6, 15, 8, 0, Z_NO_FLUSH, 0, 0, NULL, 0, 4096, s, cap);
    zspec e[] = { { "f", 0, 8, 0, 0, 0, s, sn, n, -1, 0, 0 } };
    ptest_buf a = mkzip(e, 1, 0, 0), c, r;
    char err[512] = "";
    CHECK(do_decode(a.p, a.n, &c, &r, err) == VG_OK);
    rinfo ri;
    CHECK(read_rinfo(&r, &ri) && ri.ns == 1 && ri.s[0].kind == 2);
    size_t u = (size_t)(ri.ns ? ri.s[0].rec_at : 0);   /* [2][level][wbits][memLevel][strategy][flags][KAT][sizes][CRCs] */
    unsigned char *y = malloc(r.n), *out = malloc(a.n);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, y, r.n);
    /* the record as made opens and encodes */
    memcpy(y, r.p, r.n);
    void *E = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(E && P->encode(E, 0, out, a.n, err, sizeof err) == VG_OK && memcmp(out, a.p, a.n) == 0);
    if (E) P->encoder_close(E);
    /* another level, the check left as it was: the known-answer check refuses it at open */
    memcpy(y, r.p, r.n);
    y[u + 1] = 5;
    E = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(!E && strstr(err, "known-answer") && strstr(err, zlibVersion()));
    if (E) P->encoder_close(E);
    /* another level with its own right check: it opens, but its stream's segment CRCs refuse it at encode */
    vgz_setting st = { 5, 15, 8, 0, 0, 0, 0, 0, VGZ_ENGINE_ZLIB };
    uint32_t kat = 0;
    CHECK(vgz_kat(&st, &kat) == VG_OK);
    y[u + 6] = (unsigned char)kat; y[u + 7] = (unsigned char)(kat >> 8); y[u + 8] = (unsigned char)(kat >> 16); y[u + 9] = (unsigned char)(kat >> 24);
    E = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(E != NULL);
    if (E) {
        err[0] = 0;
        int rc = P->encode(E, 0, out, a.n, err, sizeof err);
        CHECK(rc == VG_ERR && strstr(err, "other bytes"));
        P->encoder_close(E);
    }
    /* a known-answer check another zlib gave (one bit off): refused at open, both checks and this zlib named */
    memcpy(y, r.p, r.n);
    y[u + 6] ^= 1;
    E = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(!E && strstr(err, "known-answer") && strstr(err, VGZ_ZLIB_CHECKED));
    if (E) P->encoder_close(E);
    /* a segment's CRC one bit off: the bytes of that segment are refused, the others still read */
    memcpy(y, r.p, r.n);
    {
        size_t i = u + 10;
        while (y[i] & 0x80) i++;
        i++;
        while (y[i] & 0x80) i++;
        i++;                                   /* past the content and stream sizes: the first CRC */
        y[i + 4] ^= 0x10;                      /* the second segment's */
    }
    E = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(E != NULL);
    if (E) {
        uint64_t s0 = ri.s[0].data_at;
        CHECK(P->encode(E, s0 + 10, out, 100, err, sizeof err) == VG_OK && memcmp(out, a.p + s0 + 10, 100) == 0);
        CHECK(P->encode(E, s0 + VGZ_SEG + 10, out, 100, err, sizeof err) == VG_ERR && strstr(err, "other bytes"));
        CHECK(P->encode(E, s0 + 10, out, 100, err, sizeof err) == VG_OK && memcmp(out, a.p + s0 + 10, 100) == 0);
        P->encoder_close(E);
    }
    /* a unit of a kind this build does not know (kinds 1 to 8 are known since ZIP 8 and 9: 200 is none) */
    memcpy(y, r.p, r.n);
    y[u] = 200;
    E = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(!E && strstr(err, "kind 200"));
    if (E) P->encoder_close(E);
    rinfo_free(&ri);
    free(y); free(out); free(a.p); free(c.p); free(r.p); free(d); free(s);
}

/* one stream far longer than a segment and the checkpoint spacing: random reads everywhere, forwards and backwards */
static void family_big(void)
{
    size_t n = 26u << 20, cap = n + (1u << 20);
    unsigned char *d = malloc(n), *s = malloc(cap);
    gen_mix(d, n, 99);
    size_t sn = zmake(d, n, 6, 15, 8, 0, Z_NO_FLUSH, 0, 0, NULL, 0, 65000, s, cap);
    zspec e[] = { { "big", 0, 8, 0, 0, 0, s, sn, n, -1, 0, 0 } };
    ptest_buf a = mkzip(e, 1, 0, 0), c, r;
    CHECK(round_trip("big family stream", a.p, a.n, &c, &r, 120));
    rinfo ri;
    CHECK(read_rinfo(&r, &ri) && ri.ns == 1 && ri.family == 1);
    fprintf(stderr, "  big family stream: %zu content bytes, deflated %zu, record %zu\n", n, sn, r.n);
    rinfo_free(&ri);
    free(a.p); free(c.p); free(r.p); free(d); free(s);
}

/* Python's zipfile (zlib, memLevel 8) at every level: every stream is the family's */
static void family_python(void)
{
    for (int lv = 1; lv <= 9; lv++) {
        char label[32], cmd[1024];
        snprintf(label, sizeof label, "python%d", lv);
        snprintf(cmd, sizeof cmd, "python3 -I -c 'import os,sys,zipfile; z=zipfile.ZipFile(sys.argv[1],\"w\",zipfile.ZIP_DEFLATED,compresslevel=%d); "
                 "[z.write(os.path.join(d,f)) for d,_,fs in sorted(os.walk(sys.argv[2])) for f in sorted(fs)]; z.close()'", lv);
        char zpath[2048];
        snprintf(zpath, sizeof zpath, "%s/%s.zip", dir, label);
        unlink(zpath);
        if (sh("cd '%s/src' && %s '%s' . >/dev/null", dir, cmd, zpath)) { CHECK(0); continue; }
        ptest_buf a = readall(zpath), c, r;
        if (!a.p) { CHECK(0); continue; }
        CHECK(round_trip(label, a.p, a.n, &c, &r, 60));
        rinfo ri;
        CHECK(read_rinfo(&r, &ri));
        CHECK(ri.family == ri.ns);
        fprintf(stderr, "  %-8s %zu bytes, %llu streams (%llu zlib family), deflated %llu, record %zu (%.3f%%)\n", label, a.n,
                (unsigned long long)ri.ns, (unsigned long long)ri.family, (unsigned long long)ri.deflated, r.n,
                ri.deflated ? 100.0 * r.n / ri.deflated : 0.0);
        rinfo_free(&ri);
        free(a.p); free(c.p); free(r.p);
    }
}

static void suite(void)
{
    tool_archive("zip0", "zip -q -0 -r -y", 1, "");
    tool_archive("zip1", "zip -q -1 -r -y", 1, "");
    tool_archive("zip6", "zip -q -6 -r -y", 1, "");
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
    /* a small archive for the fuzz loop: Info-ZIP's streams (the family's in version 2), 7-Zip's (tokens), a stored one */
    {
        char zpath[2048];
        snprintf(zpath, sizeof zpath, "%s/fz.zip", dir);
        unlink(zpath);
        sh("mkdir -p '%s/fz' && cd '%s/src' && head -c 6000 text.txt > ../fz/t6 && head -c 3000 random.bin > ../fz/r3 && "
           "head -c 9000 mixed.bin > ../fz/m9 && zip -q -9 -y '%s' sub/dir/small.c sub/link empty && cd ../fz && zip -q -9 '%s' t6 && "
           "zip -q -6 '%s' r3 && 7z a -tzip -mx9 '%s' m9 >/dev/null", dir, dir, zpath, zpath, zpath, zpath);
        fuzz(zpath, getenv("ZIP_FUZZ_ROUNDS") ? atoi(getenv("ZIP_FUZZ_ROUNDS")) : 3000);
    }
}

/* an entry whose disk is 1 in an archive of one disk (Netscape's installers write it): read; a disk of 2 is refused */
static void case_disk1(void)
{
    unsigned char *t = malloc(4000);
    for (int i = 0; i < 4000; ++i) t[i] = (unsigned char)"netscape "[i % 9];
    zspec e[1] = { { "_setup.lib", 0, 0, 0, 0, 0, t, 4000, 4000, -1, 0, 0 } };
    ptest_buf z = mkzip(e, 1, 0, 0);
    const unsigned char *q = z.p + z.n - 6;
    uint32_t cd = (uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24;
    z.p[cd + 34] = 1;
    ptest_buf c, r;
    CHECK(round_trip("disk 1", z.p, z.n, &c, &r, 20));
    free(c.p); free(r.p);
    z.p[cd + 34] = 2;
    char err[256] = "";
    CHECK(do_decode(z.p, z.n, &c, &r, err) == VG_ERR && strstr(err, "more than one disk"));
    free(c.p); free(r.p);
    free(z.p); free(t);
}

/* recognition: a zip's structure, not an end record found by chance (FTEQCC's progs.dat ends in an empty one) */
static void case_recognition(void)
{
    unsigned char *t = malloc(5000);
    for (int i = 0; i < 5000; ++i) t[i] = (unsigned char)"progs.dat bytes "[i % 16];
    zspec e[2] = { { "a.txt", 0, 0, 0, 0, 0, t, 3000, 3000, -1, 0, 0 }, { "b.txt", 0, 0, 0, 0, 0, t + 3000, 100, 100, -1, 0, 0 } };
    ptest_buf z = mkzip(e, 2, 0, 0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, z.p, z.n);
    CHECK(P->recognise(&r) == 1);
    /* bytes before it (a self-extractor's): still one */
    ptest_buf sfx = { 0 };
    ptest_buf_write(&sfx, t, 777);
    ptest_buf_write(&sfx, z.p, z.n);
    r = ptest_reader(&m, sfx.p, sfx.n);
    CHECK(P->recognise(&r) == 1);
    /* the first directory entry's local header is not one */
    unsigned char *x = malloc(z.n);
    memcpy(x, z.p, z.n); x[0] = 'Q';
    r = ptest_reader(&m, x, z.n);
    CHECK(P->recognise(&r) == 0);
    /* the directory is not where the end record says */
    memcpy(x, z.p, z.n);
    const unsigned char *q = z.p + z.n - 6;   /* the end record's directory offset */
    uint32_t cd = (uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24;
    x[cd] = 'Q';
    r = ptest_reader(&m, x, z.n);
    CHECK(P->recognise(&r) == 0);
    /* an empty zip is one; data that merely ends in an empty end record (its directory at the record) is not */
    ptest_buf empty = mkzip(e, 0, 0, 0);
    r = ptest_reader(&m, empty.p, empty.n);
    CHECK(P->recognise(&r) == 1);
    ptest_buf progs = { 0 };
    ptest_buf_write(&progs, t, 5000);
    w32(&progs, 0x06054b50); w16(&progs, 0); w16(&progs, 0); w16(&progs, 0); w16(&progs, 0); w32(&progs, 0); w32(&progs, 5000); w16(&progs, 0);
    r = ptest_reader(&m, progs.p, progs.n);
    CHECK(P->recognise(&r) == 0);
    free(x); free(z.p); free(sfx.p); free(empty.p); free(progs.p); free(t);
}

/* ZIP 3: a member whose deflate stream inflates to other than its stated size (3 bytes short, 4 past: Crysis's two
 * terraintexture.pak) or not at all is kept RAW, the other members decoded; ZIP 2 refuses all three archives */
static ptest_buf deflated(const unsigned char *d, size_t n)
{
    ptest_buf b = { 0 };
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    b.p = malloc(n + 1024); b.cap = n + 1024;
    z.next_in = (unsigned char *)d; z.avail_in = (uInt)n; z.next_out = b.p; z.avail_out = (uInt)b.cap;
    deflate(&z, Z_FINISH);
    b.n = z.total_out;
    deflateEnd(&z);
    return b;
}

static void case_raw3(void)
{
    const vg_plugin *Z2 = vg_plugin_find("ZIP", 2), *Z3 = vg_plugin_find("ZIP", 3), *keep = P;
    CHECK(Z3 != NULL);
    if (!Z3) return;
    unsigned char *t = malloc(60000);
    for (int i = 0; i < 60000; ++i) t[i] = (unsigned char)"terraintexture tile "[i % 20] ^ (unsigned char)(i / 977);
    ptest_buf a = deflated(t, 20000), b = deflated(t + 20000, 30000), c = deflated(t + 50000, 10000);
    unsigned char junk[300];
    for (int i = 0; i < 300; ++i) junk[i] = (unsigned char)(i * 151 + 7);
    ptest_buf d = deflated(t + 20000, 30000);
    memset(d.p + d.n / 2, 0xFF, 40);           /* damaged half way */
    struct { uint64_t usize; const unsigned char *data; size_t n; const char *label; } cases[4] = {
        { 30000 + 3, b.p, b.n, "short" },      /* inflates 3 bytes short of its header */
        { 30000 - 4, b.p, b.n, "past" },       /* inflates past it */
        { 5000, junk, 300, "no stream" },      /* does not inflate */
        { 30000, d.p, d.n, "damaged" } };      /* inflates half way */
    for (int k = 0; k < 4; ++k) {
        zspec e[3] = { { "a.raw", 0, 8, 0, 0, 0, a.p, a.n, 20000, -1, 0, 0 }, { "tile2_5.raw", 0, 8, 0, 0, 0, cases[k].data, cases[k].n, cases[k].usize, -1, 0, 0 },
                       { "c.raw", 0, 8, 0, 0, 0, c.p, c.n, 10000, -1, 0, 0 } };
        ptest_buf z = mkzip(e, 3, 0, 0), co, re;
        char err[256] = "";
        P = Z2;
        CHECK(do_decode(z.p, z.n, &co, &re, err) == VG_ERR);
        free(co.p); free(re.p);
        P = Z3;
        if (round_trip(cases[k].label, z.p, z.n, &co, &re, 30)) {
            listing L;
            CHECK(do_list(z.p, z.n, &L, err) == VG_OK);
            const lmember *m = find_member(&L, "a.raw");
            CHECK(m && m->size == 20000 && !memcmp(co.p + m->at, t, 20000));
            m = find_member(&L, "c.raw");
            CHECK(m && m->size == 10000 && !memcmp(co.p + m->at, t + 50000, 10000));
            m = find_member(&L, "tile2_5.raw");
            CHECK(m && m->size == cases[k].usize);
            if (m && k == 0) CHECK(!memcmp(co.p + m->at, t + 20000, 30000) && !co.p[m->at + 30000] && !co.p[m->at + 30002]);   /* zeros after */
            if (m && k == 1) CHECK(!memcmp(co.p + m->at, t + 20000, 30000 - 4));                                              /* cut */
            free_listing(&L);
            CHECK(re.n > cases[k].n && re.n < cases[k].n + 1200);   /* the raw stream whole, a.raw and c.raw as zlib's */
            fprintf(stderr, "  ZIP 3 %s: %zu bytes, record %zu\n", cases[k].label, z.n, re.n);
            free(co.p); free(re.p);
        }
        free(z.p);
    }
    P = keep;
    free(a.p); free(b.p); free(c.p); free(d.p); free(t);
}

/* ZIP 3: members it cannot read (Crytek's encrypted method 6, an unknown method, the encryption flag) are listed as
 * "<path>.vgencrypted", their stored bytes as they are, among sound members; ZIP 2 refuses the archive */
static void case_opaque3(void)
{
    const vg_plugin *Z2 = vg_plugin_find("ZIP", 2), *Z3 = vg_plugin_find("ZIP", 3), *keep = P;
    if (!Z3) { CHECK(Z3 != NULL); return; }
    unsigned char *t = malloc(40000), enc[400], unk[123];
    for (int i = 0; i < 40000; ++i) t[i] = (unsigned char)"sound member "[i % 13] ^ (unsigned char)(i / 501);
    for (int i = 0; i < 400; ++i) enc[i] = (unsigned char)(i * 197 + 31);
    for (int i = 0; i < 123; ++i) unk[i] = (unsigned char)(i * 89 + 5);
    ptest_buf a = deflated(t, 20000), c = deflated(t + 20000, 20000);
    zspec e[9] = { { "a.raw", 0, 8, 0, 0, 0, a.p, a.n, 20000, -1, 0, 0 },
                   { "levels/mission.xml", 0, 6, 0, 0, 0, enc, 400, 5000, -1, 0, 0 },       /* Crytek's method 6 */
                   { "b.bin", 0, 0, 0, 0, 0, t, 777, 777, -1, 0, 0 },
                   { "enc.txt", 0, 8, 1, 0, 0, enc + 100, 200, 300, -1, 0, 0 },           /* flag bit 0 */
                   { "x.dat", 0, 99, 0, 0, 0, unk, 123, 9, -1, 0, 0 },                     /* a method nobody knows */
                   { "empty/", 0, 6, 0, 0, 0, NULL, 0, 0, -1, 0, 0 },                      /* not a folder */
                   { "c.raw", 0, 8, 0, 0, 0, c.p, c.n, 20000, -1, 0, 0 },
                   { "", 0, 0, 0, 0, 0, t + 1000, 5, 5, -1, 0, 0 },                        /* names left empty */
                   { "", 0, 6, 0, 0, 0, unk + 7, 50, 70, -1, 0, 0 } };
    ptest_buf z = mkzip(e, 9, 0, 0), co, re, co2, re2;
    /* the same archive with those members stored: the record must be the very same bytes */
    zspec f[9];
    memcpy(f, e, sizeof f);
    for (int i = 1; i < 9; ++i) if (e[i].method != 8 || e[i].flags) if (e[i].method) { f[i].method = 0; f[i].flags = 0; f[i].usize = f[i].n; }
    ptest_buf zs = mkzip(f, 9, 0, 0);
    CHECK(z.n == zs.n);
    char err[256] = "";
    listing L;
    P = Z2;
    CHECK(do_list(z.p, z.n, &L, err) == VG_ERR && strstr(err, "method 6"));
    free_listing(&L);
    CHECK(do_decode(z.p, z.n, &co, &re, err) == VG_ERR);
    free(co.p); free(re.p);
    P = Z3;
    if (round_trip("opaque", z.p, z.n, &co, &re, 40) && do_decode(zs.p, zs.n, &co2, &re2, err) == VG_OK) {
        CHECK(co.n == co2.n && re.n == re2.n && !memcmp(re.p, re2.p, re.n));   /* (headers differ: method, flags) */
        CHECK(do_list(z.p, z.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
        struct { const char *path; const unsigned char *d; size_t n; } want[7] = {
            { "levels/mission.xml.vgencrypted", enc, 400 }, { "enc.txt.vgencrypted", enc + 100, 200 },
            { "x.dat.vgencrypted", unk, 123 }, { "empty.vgencrypted", NULL, 0 }, { "b.bin", t, 777 },
            { "%2E", t + 1000, 5 }, { "%2E.vgencrypted", unk + 7, 50 } };
        for (int k = 0; k < 7; ++k) {
            const lmember *m = find_member(&L, want[k].path);
            CHECK(m && m->kind == VG_FILE && m->size == want[k].n && m->nx == (want[k].n != 0));
            if (m && want[k].n) CHECK(m->where == VG_IN_CONTAINER && m->at + want[k].n <= z.n && !memcmp(z.p + m->at, want[k].d, want[k].n));
        }
        CHECK(!find_member(&L, "levels/mission.xml") && !find_member(&L, "enc.txt") && !find_member(&L, "empty"));
        const lmember *m = find_member(&L, "a.raw");
        CHECK(m && m->where == VG_IN_CONTENT && m->size == 20000 && !memcmp(co.p + m->at, t, 20000));
        m = find_member(&L, "c.raw");
        CHECK(m && m->where == VG_IN_CONTENT && m->size == 20000 && !memcmp(co.p + m->at, t + 20000, 20000));
        CHECK(L.n == 10);   /* the 9 members and the folder "levels" */
        free_listing(&L);
        free(co.p); free(re.p); free(co2.p); free(re2.p);
    }
    P = keep;
    free(z.p); free(zs.p); free(a.p); free(c.p); free(t);
}


/* ---- ZIP 4: members encrypted with a key their game ships to every copy --------------------------------------------- */

/* the fuzz loop over an archive made here */
static void fuzz_mem(const unsigned char *a, size_t n, const char *name)
{
    char path[2048];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) { CHECK(0); return; }
    fwrite(a, 1, n, f);
    fclose(f);
    fuzz(path, getenv("ZIP_FUZZ_ROUNDS") ? atoi(getenv("ZIP_FUZZ_ROUNDS")) / 10 : 200);
}

static const char SAVAGE_PW[] = "reiyt79fds87fdsHHfdsJK7fdddf89yvufi";
static const unsigned char CRY2_KEY[68] = {
    0xBE, 0xBA, 0xFE, 0xCA,
    23, 50, 38, 42, 11, 52, 4, 41, 63, 3, 18, 8, 16, 22, 6, 48, 21, 19, 40, 61, 17, 9, 55, 14, 34, 36, 37, 0, 59, 51, 53, 47,
    54, 56, 27, 7, 10, 29, 20, 33, 35, 44, 62, 13, 25, 58, 60, 15, 39, 28, 30, 5, 12, 43, 1, 45, 46, 24, 32, 26, 31, 49, 57, 2 };

/* CryEngine 2's decryption as Crysis Warhead's CrySystem.dll runs it, written here apart from zcrypt.c: the archives
 * below are encrypted with zcrypt.c, and this gives their streams back */
static void cry2_reference_decrypt(uint32_t crc, unsigned char *buf, size_t n)
{
    uint32_t T[256];
    for (uint32_t i = 0; i < 256; ++i) { uint32_t c = i; for (int k = 0; k < 8; ++k) c = c & 1 ? (c >> 1) ^ 0xEDB88320u : c >> 1; T[i] = c; }
    uint32_t key = crc ^ 0xCAFEBABEu;
    for (size_t pos = 0; pos < n; pos += 64) {
        size_t len = n - pos > 64 ? 64 : n - pos;
        unsigned sh = (key >> 16) & 0x3f;
        unsigned char tmp[64];
        for (size_t i = 0; i < len; ++i) { unsigned char c = buf[pos + i]; tmp[i] = (unsigned char)(c ^ (key & 0xff)); key = (key >> 8) ^ T[c]; }
        if (len == 64) for (int j = 0; j < 64; ++j) buf[pos + j] = tmp[(CRY2_KEY[4 + j] + sh) & 63];
        else memcpy(buf + pos, tmp, len);
    }
}

/* a member's stream encrypted with zcrypt.c: CryEngine 2's (hdr NULL) or ZipCrypto's after the 12 header bytes given */
static ptest_buf encrypt_stream(int kind, const unsigned char *key, size_t kn, uint32_t seed, const unsigned char *hdr,
                                const unsigned char *d, size_t n)
{
    ptest_buf b = { 0 };
    vgzc_state s;
    unsigned char h[12];
    if (kind == VGZC_ZIPCRYPTO) {
        /* hdr: the header's 12 bytes as the archive holds them (encrypted: the writer's random bytes) */
        vgzc_start(kind, key, kn, 0, hdr, &s, NULL);
        memcpy(h, hdr, 12);
        ptest_buf_write(&b, h, 12);
    } else vgzc_start(kind, key, kn, seed, NULL, &s, NULL);
    unsigned char *o = malloc(n ? n : 1);
    vgzc_encrypt(kind, key, &s, d, o, n);
    ptest_buf_write(&b, o, n);
    free(o);
    return b;
}

static uint32_t crc_of(const unsigned char *d, size_t n) { return (uint32_t)crc32(0, d, (uInt)n); }

/* ZipCrypto: Info-ZIP's `zip -P` with Savage XR's password (flag bit 3: the check byte is the time's), with another
 * password, stored, and crafted members whose check byte is the CRC's, whose check byte is wrong, and whose stream is
 * damaged after a sound start (RAW) */
static void case_zipcrypto4(void)
{
    const vg_plugin *Z3 = vg_plugin_find("ZIP", 3), *Z4 = vg_plugin_find("ZIP", 4), *keep = P;
    CHECK(Z4 != NULL && Z4->version == 4);
    if (!Z4 || !Z3) return;
    uint32_t keepv = V;
    V = 4;
    char err[256] = "";
    struct { const char *label, *cmd; int nenc; const char *encrypted, *plain; } tc[4] = {
        { "zc savage", "zip -q -P '%s' zc.zip text.txt mixed.bin && zip -q zc.zip sub/dir/small.c", 2, NULL, "text.txt" },
        { "zc stream", "sh -c 'zip -q -P \"$0\" - text.txt mixed.bin | cat > zc.zip' '%s'", 2, NULL, "mixed.bin" },
        { "zc other", "zip -q -P 'not%s' zc.zip text.txt", 0, "text.txt.vgencrypted", NULL },
        { "zc stored", "zip -q -0 -P '%s' zc.zip text.txt", 0, "text.txt.vgencrypted", NULL } };
    for (int k = 0; k < 4; ++k) {
        char cmd[1024], zpath[2048];
        snprintf(cmd, sizeof cmd, tc[k].cmd, SAVAGE_PW);
        snprintf(zpath, sizeof zpath, "%s/src/zc.zip", dir);
        unlink(zpath);
        if (sh("cd '%s/src' && %s", dir, cmd)) { CHECK(0); continue; }
        ptest_buf a = readall(zpath), co, re;
        sh("mv '%s' '%s/%s.zip'", zpath, dir, k == 0 ? "zc_savage" : k == 2 ? "zc_other" : "zc_x");
        P = Z4;
        if (round_trip(tc[k].label, a.p, a.n, &co, &re, 200)) {
            rinfo ri;
            CHECK(read_rinfo(&re, &ri) && ri.encrypted == (uint64_t)tc[k].nenc);
            listing L;
            CHECK(do_list(a.p, a.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
            if (tc[k].plain) {
                /* every member by its own name, its bytes its file's */
                const char *names[3] = { "text.txt", "mixed.bin", k == 0 ? "sub/dir/small.c" : NULL };
                for (int j = 0; j < 3 && names[j]; ++j) {
                    char src[2048];
                    snprintf(src, sizeof src, "%s/src/%s", dir, names[j]);
                    ptest_buf f = readall(src);
                    const lmember *m = find_member(&L, names[j]);
                    /* (small.c, added without a password, is stored: a range of the archive) */
                    const unsigned char *base = m && m->where == VG_IN_CONTENT ? co.p : a.p;
                    size_t bn = m && m->where == VG_IN_CONTENT ? co.n : a.n;
                    CHECK(m && m->kind == VG_FILE && m->size == f.n && (m->where == VG_IN_CONTENT || j == 2) && m->at + f.n <= bn &&
                          !memcmp(base + m->at, f.p, f.n));
                    free(f.p);
                }
                CHECK(!find_member(&L, "text.txt.vgencrypted") && !find_member(&L, "mixed.bin.vgencrypted"));
            }
            if (tc[k].encrypted) CHECK(find_member(&L, tc[k].encrypted) != NULL);
            fprintf(stderr, "  ZIP 4 %s: %zu bytes, %llu encrypted streams, record %zu\n", tc[k].label, a.n, (unsigned long long)ri.encrypted, re.n);
            free_listing(&L);
            rinfo_free(&ri);
            free(co.p); free(re.p);
        }
        /* version 3 keeps them as they are */
        if (k < 2) {
            P = Z3;
            listing L;
            CHECK(do_list(a.p, a.n, &L, err) == VG_OK && find_member(&L, "text.txt.vgencrypted") && find_member(&L, "mixed.bin.vgencrypted"));
            free_listing(&L);
        }
        free(a.p);
    }
    /* crafted: the check byte is the CRC's (no flag bit 3); wrong; and a sound start but a damaged stream */
    {
        unsigned char *t = malloc(70000);
        for (int i = 0; i < 70000; ++i) t[i] = (unsigned char)"savage newerth python "[i % 22] ^ (unsigned char)(i / 3001);
        ptest_buf d = deflated(t, 70000);
        uint32_t crc = crc_of(t, 70000);
        unsigned char hdr[12];
        for (int i = 0; i < 12; ++i) hdr[i] = (unsigned char)(i * 37 + 11);
        /* a header whose last decrypted byte is the CRC's high byte: try last bytes until one decrypts to it */
        vgzc_state s;
        unsigned check = 0;
        for (int v = 0; v < 256; ++v) {
            hdr[11] = (unsigned char)v;
            vgzc_start(VGZC_ZIPCRYPTO, (const unsigned char *)SAVAGE_PW, sizeof SAVAGE_PW - 1, 0, hdr, &s, &check);
            if (check == crc >> 24) break;
        }
        CHECK(check == crc >> 24);
        ptest_buf good = encrypt_stream(VGZC_ZIPCRYPTO, (const unsigned char *)SAVAGE_PW, sizeof SAVAGE_PW - 1, 0, hdr, d.p, d.n);
        ptest_buf wrong = encrypt_stream(VGZC_ZIPCRYPTO, (const unsigned char *)SAVAGE_PW, sizeof SAVAGE_PW - 1, 0, hdr, d.p, d.n);
        wrong.p[11] ^= 0x5A;                       /* the check byte no longer holds */
        ptest_buf damaged = encrypt_stream(VGZC_ZIPCRYPTO, (const unsigned char *)SAVAGE_PW, sizeof SAVAGE_PW - 1, 0, hdr, d.p, d.n);
        for (size_t i = damaged.n / 2; i < damaged.n / 2 + 40; ++i) damaged.p[i] ^= 0xA5;
        zspec e[4] = { { "cl_newerth.py", 0, 8, 1, 0, 0, good.p, good.n, 70000, -1, 0, 0 },
                       { "db_motd.txt", 0, 8, 1, 0, 0, wrong.p, wrong.n, 70000, -1, 0, 0 },
                       { "sv_newerth.py", 0, 8, 1, 0, 0, damaged.p, damaged.n, 70000, -1, 0, 0 },
                       { "plain.txt", 0, 0, 0, 0, 0, t, 1000, 1000, -1, 0, 0 } };
        uint32_t crcs[4] = { crc, crc, crc, crc_of(t, 1000) };
        mk_crc = crcs;
        ptest_buf z = mkzip(e, 4, 0, 0), co, re;
        mk_crc = NULL;
        P = Z4;
        if (round_trip("zc crafted", z.p, z.n, &co, &re, 100)) {
            listing L;
            CHECK(do_list(z.p, z.n, &L, err) == VG_OK);
            const lmember *m = find_member(&L, "cl_newerth.py");
            CHECK(m && m->size == 70000 && m->where == VG_IN_CONTENT && !memcmp(co.p + m->at, t, 70000));
            CHECK(find_member(&L, "db_motd.txt.vgencrypted") != NULL);
            m = find_member(&L, "sv_newerth.py");          /* RAW: listed, its stated size, its bytes kept */
            CHECK(m && m->size == 70000 && m->where == VG_IN_CONTENT);
            rinfo ri;
            CHECK(read_rinfo(&re, &ri) && ri.encrypted == 1 && ri.raw == 1);
            CHECK(re.n > damaged.n && memmem(re.p, re.n, damaged.p, damaged.n) != NULL);   /* the RAW stream whole, still encrypted */
            rinfo_free(&ri);
            free_listing(&L);
            free(co.p); free(re.p);
        }
        fuzz_mem(z.p, z.n, "zc_crafted.zip");
        free(z.p); free(good.p); free(wrong.p); free(damaged.p); free(d.p); free(t);
    }
    P = keep;
    V = keepv;
}

/* CryEngine 2: method 6 members as Crysis Warhead's level.pak holds them (made by 2.0, flags 0, keyed by their CRC-32),
 * among stored and deflated ones; one made by PKZIP 1 (its implode) and one whose CRC-32 is not its key */
/* ne: 8, or 7 without wrongkey.cgf (which ZIP 4 may decrypt with the wrong key and keep RAW) */
static ptest_buf cry2_archive(unsigned char **tp, int ne)
{
    unsigned char *t = malloc(400000);
    for (int i = 0; i < 200000; ++i) t[i] = (unsigned char)"brush/solid10_{6d8680be}.cgf "[i % 29] ^ (unsigned char)(i / 1777);
    for (int i = 200000; i < 400000; ++i) t[i] = (unsigned char)rnd();
    struct { size_t at, n; } part[4] = { { 0, 50000 }, { 200000, 200000 }, { 1000, 20 }, { 60000, 3036 } };
    ptest_buf enc[4], dfl[4];
    uint32_t crc[4];
    for (int k = 0; k < 4; ++k) {
        dfl[k] = deflated(t + part[k].at, part[k].n);
        crc[k] = crc_of(t + part[k].at, part[k].n);
        enc[k] = encrypt_stream(VGZC_CRY2, CRY2_KEY, 68, crc[k], NULL, dfl[k].p, dfl[k].n);
        /* the reference decryptor gives the stream back */
        unsigned char *x = malloc(enc[k].n);
        memcpy(x, enc[k].p, enc[k].n);
        cry2_reference_decrypt(crc[k], x, enc[k].n);
        CHECK(!memcmp(x, dfl[k].p, dfl[k].n) && memcmp(enc[k].p, dfl[k].p, dfl[k].n > 64 ? 64 : dfl[k].n));
        free(x);
    }
    ptest_buf plain = deflated(t + 7000, 9000);
    zspec e[8] = { { "brush/solid10.cgf", 0, 6, 0, 20, 0, enc[0].p, enc[0].n, 50000, -1, 0, 0 },
                   { "terrain/cover.ctc", 0, 6, 0, 20, 0, enc[1].p, enc[1].n, 200000, -1, 0, 0 },
                   { "tiny.xml", 0, 6, 0, 20, 0, enc[2].p, enc[2].n, 20, -1, 0, 0 },
                   { "filelist.xml", 0, 0, 0, 20, 0, t + 3000, 4000, 4000, -1, 0, 0 },
                   { "leveldata.xml", 0, 8, 0, 20, 0, plain.p, plain.n, 9000, -1, 0, 0 },
                   { "brush/solid2.cgf", 0, 6, 0, 20, 0, enc[3].p, enc[3].n, 3036, -1, 0, 0 },
                   { "pkzip1.dat", 0, 6, 0, 10, 0, enc[0].p, enc[0].n, 50000, -1, 0, 0 },        /* made by 1.0 */
                   { "wrongkey.cgf", 0, 6, 0, 20, 0, enc[3].p, enc[3].n, 3036, -1, 0, 0 } };   /* its CRC-32 not its key */
    uint32_t crcs[8] = { crc[0], crc[1], crc[2], crc_of(t + 3000, 4000), crc_of(t + 7000, 9000), crc[3], crc[0], crc[3] ^ 0x10000u };
    mk_crc = crcs;
    ptest_buf z = mkzip(e, ne, 0, 0);
    mk_crc = NULL;
    for (int k = 0; k < 4; ++k) { free(enc[k].p); free(dfl[k].p); }
    free(plain.p);
    *tp = t;
    return z;
}

static void case_cry2_4(void)
{
    const vg_plugin *Z3 = vg_plugin_find("ZIP", 3), *Z4 = vg_plugin_find("ZIP", 4), *keep = P;
    if (!Z4 || !Z3) { CHECK(0); return; }
    uint32_t keepv = V;
    V = 4;
    unsigned char *t;
    ptest_buf z = cry2_archive(&t, 8), co, re;
    char err[256] = "";
    P = Z4;
    if (round_trip("cry2", z.p, z.n, &co, &re, 300)) {
        listing L;
        CHECK(do_list(z.p, z.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
        struct { const char *path; size_t at, n; } want[5] = { { "brush/solid10.cgf", 0, 50000 }, { "terrain/cover.ctc", 200000, 200000 },
                                                               { "tiny.xml", 1000, 20 }, { "brush/solid2.cgf", 60000, 3036 },
                                                               { "leveldata.xml", 7000, 9000 } };
        for (int k = 0; k < 5; ++k) {
            const lmember *m = find_member(&L, want[k].path);
            CHECK(m && m->kind == VG_FILE && m->size == want[k].n && m->where == VG_IN_CONTENT && !memcmp(co.p + m->at, t + want[k].at, want[k].n));
        }
        CHECK(find_member(&L, "pkzip1.dat.vgencrypted") != NULL);
        CHECK(find_member(&L, "wrongkey.cgf") || find_member(&L, "wrongkey.cgf.vgencrypted"));   /* RAW or kept */
        rinfo ri;
        CHECK(read_rinfo(&re, &ri) && ri.encrypted == 4);
        fprintf(stderr, "  ZIP 4 cry2: %zu bytes, %llu encrypted streams, record %zu\n", z.n, (unsigned long long)ri.encrypted, re.n);
        rinfo_free(&ri);
        free_listing(&L);
        /* the record's key is the one used: its constant changed, the encoder still opens but makes other bytes */
        unsigned char *key = memmem(re.p, re.n, CRY2_KEY, 68);
        CHECK(key != NULL);
        if (key) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
            key[0] ^= 1;
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            unsigned char *out = malloc(z.n);
            CHECK(e && P->encode(e, 0, out, z.n, err, sizeof err) == VG_OK && memcmp(out, z.p, z.n) != 0);
            if (e) P->encoder_close(e);
            key[0] ^= 1;
            /* a permutation that is none is refused */
            uint8_t was = key[10];
            key[10] = key[11];
            e = P->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(e == NULL && strstr(err, "not consistent"));
            if (e) P->encoder_close(e);
            key[10] = was;
            /* the other versions' encoders do not read a ZIP 4 record, nor ZIP 4's a ZIP 3 one */
            e = Z3->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(e == NULL && strstr(err, "not a ZIP 2 or ZIP 3"));
            if (e) Z3->encoder_close(e);
            ptest_buf c3, r3;
            P = Z3;
            CHECK(do_decode(z.p, z.n, &c3, &r3, err) == VG_OK);
            vg_reader cr3 = ptest_reader(&cm, c3.p, c3.n), rr3 = ptest_reader(&rm, r3.p, r3.n);
            e = Z4->encoder_open(&cr3, &rr3, err, sizeof err);
            CHECK(e == NULL && strstr(err, "not a ZIP 4"));
            if (e) Z4->encoder_close(e);
            free(c3.p); free(r3.p);
            P = Z4;
            free(out);
        }
        free(co.p); free(re.p);
    }
    /* version 3 keeps them as they are */
    P = Z3;
    listing L;
    CHECK(do_list(z.p, z.n, &L, err) == VG_OK && find_member(&L, "brush/solid10.cgf.vgencrypted") && find_member(&L, "terrain/cover.ctc.vgencrypted"));
    free_listing(&L);
    /* hostile bytes over an archive of encrypted members and its record */
    P = Z4;
    fuzz_mem(z.p, z.n, "cry2.zip");
    free(z.p); free(t);
    P = keep;
    V = keepv;
}

/* ZIP 5 keeps every exact path of versions 1 to 4 (the builder names only ZIP 5): on archives that ZIP 4 makes with a
 * parameters-only record (stored members, zip64 records, data descriptors, a self-extractor's bytes before the archive,
 * folders and links, the zlib family's streams, Savage XR's ZipCrypto key, CryEngine 2's key), ZIP 5 lists the very same
 * members, makes the very same content and rebuilds the archive bit for bit. One path of ZIP 3 and 4 is NOT inherited:
 * a member of a method no version reads ("<path>.vgencrypted"), which ZIP 5 refuses (USER 2026-12-28) */
static uint32_t zv5 = 5;   /* the no-fallback version version 5's cases run with (6: ZIP 6 runs them again) */

static void inherit_check(const char *label, const unsigned char *a, size_t n)
{
    const vg_plugin *Z4 = vg_plugin_find("ZIP", 4), *Z5 = vg_plugin_find("ZIP", zv5), *keep = P;
    uint32_t keepv = V;
    char err[256] = "";
    ptest_buf c4, r4, c5, r5;
    P = Z4; V = 4;
    int ok4 = do_decode(a, n, &c4, &r4, err) == VG_OK;
    CHECK(ok4);
    rinfo ri;
    int exact4 = ok4 && read_rinfo(&r4, &ri) && ri.raw == 0 && ri.family == ri.ns;
    CHECK(exact4);   /* (the archive is one ZIP 4 made exactly: every stream a family unit) */
    if (exact4) rinfo_free(&ri);
    listing L4, L5;
    CHECK(do_list(a, n, &L4, err) == VG_OK);
    P = Z5; V = zv5;
    int ok5 = round_trip(label, a, n, &c5, &r5, 100);
    if (!ok5) fprintf(stderr, "  %s: ZIP %u does not make it again\n", label, zv5);
    int lok = do_list(a, n, &L5, err) == VG_OK;
    if (!lok) fprintf(stderr, "  %s: ZIP 5 list: %s\n", label, err);
    CHECK(lok);
    int same = lok && L4.n == L5.n;
    for (size_t i = 0; same && i < L4.n; ++i) {
        const lmember *x = &L4.m[i], *y = &L5.m[i];
        same = !strcmp(x->path, y->path) && x->kind == y->kind && x->size == y->size && x->where == y->where && x->at == y->at &&
               x->nx == y->nx && ((!x->link && !y->link) || (x->link && y->link && !strcmp(x->link, y->link)));
        if (!same) fprintf(stderr, "  %s: member %zu is \"%s\" under ZIP 4, \"%s\" under ZIP 5\n", label, i, x->path, y->path);
    }
    CHECK(same);
    CHECK(ok5 && ok4 && c4.n == c5.n && !memcmp(c4.p, c5.p, c4.n));
    if (ok5) {
        CHECK(read_rinfo(&r5, &ri) && ri.nd == 0 && ri.family == ri.ns);
        fprintf(stderr, "  ZIP %u as ZIP 4 %-12s %8zu bytes, %zu members, %llu streams, record %zu (ZIP 4: %zu)\n", zv5, label, n, L5.n,
                (unsigned long long)ri.ns, r5.n, r4.n);
        rinfo_free(&ri);
    }
    free_listing(&L4); free_listing(&L5);
    free(c4.p); free(r4.p); free(c5.p); free(r5.p);
    P = keep; V = keepv;
}

static void case_inherited5(void)
{
    static const char *const tools[][2] = {
        { "stored", "zip -q -0 -r -y" },
        { "zip64", "zip -q -0 -fz -r -y" },
        { "descriptors", "sh -c 'zip -q -0 - text.txt random.bin zeros.bin mixed.bin empty sub/dir/small.c | cat > \"$0\"'" },
        { "python6", "python3 -I -c 'import os,sys,zipfile; z=zipfile.ZipFile(sys.argv[1],\"w\",zipfile.ZIP_DEFLATED,compresslevel=6); "
                     "[z.write(os.path.join(d,f)) for d,_,fs in sorted(os.walk(sys.argv[2])) for f in sorted(fs)]; z.close()'" },
        { "python1", "python3 -I -c 'import os,sys,zipfile; z=zipfile.ZipFile(sys.argv[1],\"w\",zipfile.ZIP_DEFLATED,compresslevel=1); "
                     "[z.write(os.path.join(d,f)) for d,_,fs in sorted(os.walk(sys.argv[2])) for f in sorted(fs)]; z.close()'" } };
    for (size_t k = 0; k < sizeof tools / sizeof *tools; ++k) {
        char zpath[2048];
        snprintf(zpath, sizeof zpath, "%s/inh_%s.zip", dir, tools[k][0]);
        unlink(zpath);
        if (sh("cd '%s/src' && %s '%s' . >/dev/null", dir, tools[k][1], zpath)) { CHECK(0); continue; }
        ptest_buf a = readall(zpath);
        if (a.p) inherit_check(tools[k][0], a.p, a.n);
        /* the same with a self-extractor's bytes before it */
        if (a.p && k == 3) {
            ptest_buf sfx = { 0 };
            ptest_buf_write(&sfx, a.p + 100, 1000);
            ptest_buf_write(&sfx, a.p, a.n);
            inherit_check("sfx", sfx.p, sfx.n);
            free(sfx.p);
        }
        free(a.p);
    }
    /* an entry whose disk is 1 (Netscape's installers) */
    {
        unsigned char *t = malloc(4000);
        for (int i = 0; i < 4000; ++i) t[i] = (unsigned char)"netscape "[i % 9];
        zspec e[1] = { { "_setup.lib", 0, 0, 0, 0, 0, t, 4000, 4000, -1, 0, 0 } };
        ptest_buf z = mkzip(e, 1, 0, 0);
        const unsigned char *q = z.p + z.n - 6;
        uint32_t cd = (uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24;
        z.p[cd + 34] = 1;
        inherit_check("disk 1", z.p, z.n);
        free(z.p); free(t);
    }
    /* Savage XR's ZipCrypto over zlib's stream (flag bit 3: the check byte is the time's, here 0), and a stored member */
    {
        unsigned char *t = malloc(70000);
        for (int i = 0; i < 70000; ++i) t[i] = (unsigned char)"savage newerth python "[i % 22] ^ (unsigned char)(i / 3001);
        ptest_buf d = deflated(t, 70000);
        uint32_t crc = crc_of(t, 70000);
        unsigned char hdr[12];
        for (int i = 0; i < 12; ++i) hdr[i] = (unsigned char)(i * 41 + 3);
        vgzc_state st;
        unsigned check = 1;
        for (int v = 0; v < 256 && check != (crc >> 24); ++v) {
            hdr[11] = (unsigned char)v;
            vgzc_start(VGZC_ZIPCRYPTO, (const unsigned char *)SAVAGE_PW, sizeof SAVAGE_PW - 1, 0, hdr, &st, &check);
        }
        ptest_buf good = encrypt_stream(VGZC_ZIPCRYPTO, (const unsigned char *)SAVAGE_PW, sizeof SAVAGE_PW - 1, 0, hdr, d.p, d.n);
        zspec e[2] = { { "cl_newerth.py", 0, 8, 1, 0, 0, good.p, good.n, 70000, -1, 0, 0 },
                       { "plain.txt", 0, 0, 0, 0, 0, t, 1000, 1000, -1, 0, 0 } };
        uint32_t crcs[2] = { crc, crc_of(t, 1000) };
        mk_crc = crcs;
        ptest_buf z = mkzip(e, 2, 0, 0);
        mk_crc = NULL;
        inherit_check("zipcrypto", z.p, z.n);
        free(z.p); free(good.p); free(d.p); free(t);
    }
    /* CryEngine 2's method 6 (Crysis Warhead), with a stored and a deflated member. NOT inherited (USER 2026-12-28,
     * "refuse, set up the plugin"): a member of a method no version reads, which ZIP 3 and 4 list as "<path>.vgencrypted";
     * ZIP 5 refuses the archive instead (case_exact5), so the archive here leaves out cry2_archive's PKZIP 1 member */
    {
        unsigned char *t = NULL;
        ptest_buf z = cry2_archive(&t, 6);
        inherit_check("cryengine 2", z.p, z.n);
        free(z.p); free(t);
    }
}

/* ---- ZIP 5: no fallbacks ------------------------------------------------------------------------------------------- */

/* ZIP 5: damaged members (a stream that inflates short of its stated size, one that inflates past it, one whose bytes are
 * not a stream, one damaged half way, and a sound stream whose CRC-32 is not its entry's: Crysis's terraintexture.pak
 * hold the first two kinds and the last) are members of their own, "<path>.deflate", their bytes the compressed bytes as
 * shipped, in the content; the record names them and holds none of their bytes; ZIP 4 kept them in its record */
static void case_damaged5(void)
{
    const vg_plugin *Z4 = vg_plugin_find("ZIP", 4), *Z5 = vg_plugin_find("ZIP", zv5), *keep = P;
    CHECK(Z5 != NULL && Z5->version == zv5);
    if (!Z4 || !Z5) return;
    uint32_t keepv = V;
    V = zv5;
    unsigned char *t = malloc(90000), junk[300];
    for (int i = 0; i < 90000; ++i) t[i] = (unsigned char)"terraintexture tile "[i % 20] ^ (unsigned char)(i / 977);
    for (int i = 0; i < 300; ++i) junk[i] = (unsigned char)(i * 151 + 7);
    ptest_buf a = deflated(t, 20000), b = deflated(t + 20000, 30000), b2 = deflated(t + 50000, 20000), c = deflated(t + 70000, 10000);
    ptest_buf d = deflated(t + 20000, 30000);
    memset(d.p + d.n / 2, 0xFF, 40);             /* damaged half way */
    const char *dmg_names[5] = { "tiles/tile2_5.raw", "tiles/tile4_4.raw", "tiles/tile6_2.raw", "junk.bin", "half.raw" };
    const unsigned char *dmg_bytes[5] = { b.p, b.p, b2.p, junk, d.p };
    size_t dmg_n[5] = { b.n, b.n, b2.n, 300, d.n };
    /* (tile4_4 holds the very bytes of tile2_5, in a range of its own) */
    zspec e[8] = { { "a.raw", 0, 8, 0, 0, 0, a.p, a.n, 20000, -1, 0, 0 },
                   { "tiles/tile2_5.raw", 0, 8, 0, 0, 0, b.p, b.n, 30000 + 3, -1, 0, 0 },     /* 3 bytes short */
                   { "tiles/tile4_4.raw", 0, 8, 0, 0, 0, b.p, b.n, 30000 - 7, -1, 0, 0 },     /* 7 past */
                   { "tiles/tile6_2.raw", 0, 8, 0, 0, 0, b2.p, b2.n, 20000, -1, 0, 0 },       /* its size, another CRC-32 */
                   { "junk.bin", 0, 8, 0, 0, 0, junk, 300, 5000, -1, 0, 0 },                  /* no stream */
                   { "half.raw", 0, 8, 0, 0, 0, d.p, d.n, 30000, -1, 0, 0 },
                   { "c.raw", 0, 8, 0, 0, 0, c.p, c.n, 10000, -1, 0, 0 },
                   { "s.txt", 0, 0, 0, 0, 0, t + 1000, 777, 777, -1, 0, 0 } };
    uint32_t crcs[8] = { crc_of(t, 20000), crc_of(t + 20000, 30000), crc_of(t + 20000, 30000), crc_of(t + 50000, 20000) ^ 0x10u,
                         crc_of(t, 300), crc_of(t + 20000, 30000), crc_of(t + 70000, 10000), crc_of(t + 1000, 777) };
    mk_crc = crcs;
    ptest_buf z = mkzip(e, 8, 0, 0), co, re;
    mk_crc = NULL;
    char err[256] = "";
    P = Z5;
    if (round_trip("zip5 damaged", z.p, z.n, &co, &re, 200)) {
        listing L;
        CHECK(do_list(z.p, z.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
        CHECK(L.n == 9);   /* the 8 members and the folder "tiles" */
        for (int k = 0; k < 5; ++k) {
            char nm[256];
            snprintf(nm, sizeof nm, "%s.deflate", dmg_names[k]);
            const lmember *m = find_member(&L, nm);
            /* a file of its compressed bytes as shipped, a range of the content */
            CHECK(m && m->kind == VG_FILE && m->where == VG_IN_CONTENT && m->size == dmg_n[k] && m->nx == 1 &&
                  m->at + dmg_n[k] <= co.n && !memcmp(co.p + m->at, dmg_bytes[k], dmg_n[k]));
            CHECK(!find_member(&L, dmg_names[k]));
            CHECK(memmem(re.p, re.n, dmg_bytes[k], dmg_n[k] < 64 ? dmg_n[k] : 64) == NULL);   /* none of its bytes in the record */
        }
        const lmember *m = find_member(&L, "a.raw");
        CHECK(m && m->where == VG_IN_CONTENT && m->size == 20000 && !memcmp(co.p + m->at, t, 20000));
        m = find_member(&L, "c.raw");
        CHECK(m && m->where == VG_IN_CONTENT && m->size == 10000 && !memcmp(co.p + m->at, t + 70000, 10000));
        m = find_member(&L, "s.txt");
        CHECK(m && m->where == VG_IN_CONTAINER && m->size == 777 && !memcmp(z.p + m->at, t + 1000, 777));
        CHECK(co.n == z.n - a.n - c.n + 30000);   /* only the two sound streams inflated */
        rinfo ri;
        CHECK(read_rinfo(&re, &ri) && ri.ns == 2 && ri.family == 2 && ri.raw == 0 && ri.nd == 5 &&
              ri.nd_bytes == 2 * b.n + b2.n + 300 + d.n);
        CHECK(re.n < 400);   /* two family units, the index and the trailer */
        fprintf(stderr, "  ZIP %u damaged: %zu bytes, %llu streams (all the family's), %llu damaged members kept as shipped (%llu bytes), record %zu\n",
                zv5, z.n, (unsigned long long)ri.ns, (unsigned long long)ri.nd, (unsigned long long)ri.nd_bytes, re.n);
        /* a record that says a damaged range begins on a stream (its first gap 0: the first member's data, a.raw's) */
        if (ri.nd_gap_len) {
            ptest_buf bad = { 0 };
            ptest_buf_write(&bad, re.p, re.n);
            for (size_t q = 0; q < ri.nd_gap_len; ++q) bad.p[ri.nd_gap_at + q] = q + 1 < ri.nd_gap_len ? 0x80 : 0x00;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, bad.p, bad.n);
            void *en = P->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "not consistent"));
            if (en) P->encoder_close(en);
            free(bad.p);
        }
        /* a unit that is not the family's (its kind byte made a token unit's) is never closed by ZIP 5 */
        if (ri.ns) {
            ptest_buf bad = { 0 };
            ptest_buf_write(&bad, re.p, re.n);
            CHECK(bad.p[ri.s[0].rec_at] == 2);
            bad.p[ri.s[0].rec_at] = 1;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, bad.p, bad.n);
            void *en = P->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, zv5 == 5 ? "not the zlib family's" : "not an exact encoder's"));
            if (en) P->encoder_close(en);
            free(bad.p);
        }
        rinfo_free(&ri);
        free_listing(&L);
        /* ZIP 4 kept the damaged streams in its record, and lists them by their own names */
        ptest_buf co4, re4;
        P = Z4;
        CHECK(do_decode(z.p, z.n, &co4, &re4, err) == VG_OK && re4.n > 2 * b.n + d.n);
        CHECK(do_list(z.p, z.n, &L, err) == VG_OK && find_member(&L, "tiles/tile2_5.raw") && !find_member(&L, "tiles/tile2_5.raw.deflate"));
        free_listing(&L);
        /* each version reads only its own layout */
        {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, co4.p, co4.n), rr = ptest_reader(&rm, re4.p, re4.n);
            void *en = Z5->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, zv5 == 5 ? "not a ZIP 5 record" : zv5 == 14 ? "not a ZIP 14 record" : zv5 == 13 ? "not a ZIP 13 record" : zv5 == 12 ? "not a ZIP 12 record" : zv5 == 11 ? "not a ZIP 11 record" : zv5 == 10 ? "not a ZIP 10 record" : zv5 == 9 ? "not a ZIP 9 record" : zv5 == 8 ? "not a ZIP 8 record" : "not a ZIP 6 record") && Z5->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
            if (en) Z5->encoder_close(en);
            cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, re.p, re.n);
            en = Z4->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "not a ZIP 4 record"));
            if (en) Z4->encoder_close(en);
        }
        free(co4.p); free(re4.p);
        free(co.p); free(re.p);
    }
    P = Z5;
    fuzz_mem(z.p, z.n, "zip5_damaged.zip");
    P = keep;
    V = keepv;
    free(z.p); free(a.p); free(b.p); free(b2.p); free(c.p); free(d.p); free(t);
}

/* ZIP 5: a deflated member with no compressed bytes whose entry states 0 bytes and CRC-32 0 (Kingdom Come's GameData.pak
 * and shaders.pak hold three) is the empty file it says it is: listed by its own name, no stream, rebuilt bit for bit.
 * With no bytes but a stated size of 5, or a CRC-32 that is not the empty one's, it is damaged ("<path>.deflate", 0
 * bytes). ZIP 4 refused such archives */
static void case_empty5(void)
{
    const vg_plugin *Z4 = vg_plugin_find("ZIP", 4), *Z5 = vg_plugin_find("ZIP", zv5), *keep = P;
    uint32_t keepv = V;
    unsigned char *t = malloc(30000);
    for (int i = 0; i < 30000; ++i) t[i] = (unsigned char)"gamedata empty.txt "[i % 19] ^ (unsigned char)(i / 991);
    ptest_buf a = deflated(t, 30000);
    zspec e[5] = { { "Libs/UI/a.xml", 0, 8, 0, 0, 0, a.p, a.n, 30000, -1, 0, 0 },
                   { "Libs/UI/Textures/Dynamic/empty.txt", 0, 8, 0, 0, 0, NULL, 0, 0, -1, 0, 0 },
                   { "Shaders/LensOptics.ext", 0, 8, 0, 0, 0, NULL, 0, 0, -1, 0, 0 },
                   { "says5.bin", 0, 8, 0, 0, 0, NULL, 0, 5, -1, 0, 0 },          /* no bytes, 5 stated: damaged */
                   { "badcrc.bin", 0, 8, 0, 0, 0, NULL, 0, 0, -1, 0, 0 } };      /* no bytes, CRC-32 not 0: damaged */
    uint32_t crcs[5] = { crc_of(t, 30000), 0, 0, 0, 0x1234u };
    mk_crc = crcs;
    ptest_buf z = mkzip(e, 5, 0, 0), co, re;
    mk_crc = NULL;
    char err[256] = "";
    P = Z5; V = 5;
    if (round_trip("zip5 empty", z.p, z.n, &co, &re, 100)) {
        listing L;
        CHECK(do_list(z.p, z.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
        const char *empties[2] = { "Libs/UI/Textures/Dynamic/empty.txt", "Shaders/LensOptics.ext" };
        for (int k = 0; k < 2; ++k) {
            char nm[256];
            snprintf(nm, sizeof nm, "%s.deflate", empties[k]);
            const lmember *m = find_member(&L, empties[k]);
            CHECK(m && m->kind == VG_FILE && m->size == 0 && m->nx == 0);
            CHECK(!find_member(&L, nm));
        }
        const lmember *m = find_member(&L, "says5.bin.deflate");
        CHECK(m && m->kind == VG_FILE && m->size == 0 && !find_member(&L, "says5.bin"));
        m = find_member(&L, "badcrc.bin.deflate");
        CHECK(m && m->kind == VG_FILE && m->size == 0 && !find_member(&L, "badcrc.bin"));
        m = find_member(&L, "Libs/UI/a.xml");
        CHECK(m && m->where == VG_IN_CONTENT && m->size == 30000 && !memcmp(co.p + m->at, t, 30000));
        rinfo ri;
        CHECK(read_rinfo(&re, &ri) && ri.ns == 1 && ri.family == 1 && ri.nd == 2 && ri.nd_bytes == 0);
        rinfo_free(&ri);
        free_listing(&L);
        free(co.p); free(re.p);
    }
    P = Z4; V = 4;
    CHECK(do_decode(z.p, z.n, &co, &re, err) == VG_ERR);   /* (version 4 refused it) */
    free(co.p); free(re.p);
    P = keep; V = keepv;
    free(z.p); free(a.p); free(t);
}

/* ZIP 5: only exact encoders. Python's zipfile (zlib) and a ZipCrypto member under Savage XR's key are made bit for bit;
 * 7-Zip's deflate (no exact encoder of ours: version 4 kept it with its emulation or tokens), a member encrypted with a
 * key the plugin does not know, a known key's damaged stream, and a member of a method no version reads (an unknown
 * method, and method 6 that no known key opens: PKZIP 1's implode) are refused, the last naming the member and its
 * method; ZIP 4 listed such a member as "<path>.vgencrypted" */
static void case_exact5(void)
{
    const vg_plugin *Z4 = vg_plugin_find("ZIP", 4), *Z5 = vg_plugin_find("ZIP", 5), *keep = P;
    if (!Z4 || !Z5) { CHECK(0); return; }
    uint32_t keepv = V;
    V = 5;
    P = Z5;
    char err[256] = "";
    tool_archive("python", "python3 -I -c 'import os,sys,zipfile; z=zipfile.ZipFile(sys.argv[1],\"w\",zipfile.ZIP_DEFLATED,compresslevel=9); "
                 "[z.write(os.path.join(d,f)) for d,_,fs in sorted(os.walk(sys.argv[2])) for f in sorted(fs)]; z.close()'", -1, "");
    /* 7-Zip's deflate: refused at decode, not listed differently */
    {
        char zpath[2048];
        snprintf(zpath, sizeof zpath, "%s/z5_7z.zip", dir);
        unlink(zpath);
        if (sh("cd '%s/src' && 7z a -tzip -mx9 '%s' text.txt mixed.bin >/dev/null", dir, zpath) == 0) {
            ptest_buf a = readall(zpath), co, re;
            CHECK(expect_refusal("zip5 7-Zip", &a, "no setting of the zlib family", 0));
            P = Z4;
            CHECK(do_decode(a.p, a.n, &co, &re, err) == VG_OK);   /* (version 4: kept by a fallback) */
            free(co.p); free(re.p);
            P = Z5;
            free(a.p);
        } else CHECK(0);
    }
    /* Info-ZIP's zip with another password: its key is not known */
    {
        char zpath[2048];
        snprintf(zpath, sizeof zpath, "%s/src/z5_other.zip", dir);
        unlink(zpath);
        if (sh("cd '%s/src' && zip -q -P 'not%s' z5_other.zip text.txt", dir, SAVAGE_PW) == 0) {
            ptest_buf a = readall(zpath);
            CHECK(expect_refusal("zip5 unknown key", &a, "key this plugin does not know", 1));
            listing L;
            P = Z4;
            CHECK(do_list(a.p, a.n, &L, err) == VG_OK && find_member(&L, "text.txt.vgencrypted"));
            free_listing(&L);
            P = Z5;
            free(a.p);
            unlink(zpath);
        } else CHECK(0);
    }
    /* crafted: Savage XR's key over zlib's stream (made), the same key over a damaged stream (refused), an unknown method */
    {
        unsigned char *t = malloc(70000), unk[123];
        for (int i = 0; i < 70000; ++i) t[i] = (unsigned char)"savage newerth python "[i % 22] ^ (unsigned char)(i / 3001);
        for (int i = 0; i < 123; ++i) unk[i] = (unsigned char)(i * 89 + 5);
        ptest_buf d = deflated(t, 70000);
        uint32_t crc = crc_of(t, 70000);
        unsigned char hdr[12];
        for (int i = 0; i < 12; ++i) hdr[i] = (unsigned char)(i * 37 + 11);
        vgzc_state st;
        unsigned check = 0;
        for (int v = 0; v < 256; ++v) {
            hdr[11] = (unsigned char)v;
            vgzc_start(VGZC_ZIPCRYPTO, (const unsigned char *)SAVAGE_PW, sizeof SAVAGE_PW - 1, 0, hdr, &st, &check);
            if (check == crc >> 24) break;
        }
        CHECK(check == crc >> 24);
        ptest_buf good = encrypt_stream(VGZC_ZIPCRYPTO, (const unsigned char *)SAVAGE_PW, sizeof SAVAGE_PW - 1, 0, hdr, d.p, d.n);
        ptest_buf damaged = encrypt_stream(VGZC_ZIPCRYPTO, (const unsigned char *)SAVAGE_PW, sizeof SAVAGE_PW - 1, 0, hdr, d.p, d.n);
        for (size_t i = damaged.n / 2; i < damaged.n / 2 + 40; ++i) damaged.p[i] ^= 0xA5;
        zspec e[3] = { { "cl_newerth.py", 0, 8, 1, 0, 0, good.p, good.n, 70000, -1, 0, 0 },
                       { "sv_newerth.py", 0, 8, 1, 0, 0, damaged.p, damaged.n, 70000, -1, 0, 0 },
                       { "x.dat", 0, 99, 0, 0, 0, unk, 123, 9, -1, 0, 0 } };
        zspec e3[2] = { e[0], e[2] };
        uint32_t crcs[3] = { crc, crc, 0 };
        mk_crc = crcs;
        ptest_buf z = mkzip(e, 1, 0, 0), z2 = mkzip(e, 2, 0, 0), co, re;
        uint32_t crcs3[2] = { crc, 0 };
        mk_crc = crcs3;
        ptest_buf z3 = mkzip(e3, 2, 0, 0);
        mk_crc = NULL;
        if (round_trip("zip5 zipcrypto", z.p, z.n, &co, &re, 100)) {
            listing L;
            CHECK(do_list(z.p, z.n, &L, err) == VG_OK);
            const lmember *m = find_member(&L, "cl_newerth.py");
            CHECK(m && m->size == 70000 && m->where == VG_IN_CONTENT && !memcmp(co.p + m->at, t, 70000));
            rinfo ri;
            CHECK(read_rinfo(&re, &ri) && ri.ns == 1 && ri.encrypted == 1 && ri.family == 1 && ri.nd == 0);
            CHECK(re.n < 300);
            rinfo_free(&ri);
            free_listing(&L);
            free(co.p); free(re.p);
        }
        CHECK(expect_refusal("zip5 damaged encrypted", &z2, "once decrypted", 1));
        /* an unknown method beside a sound member: refused, the member and its method named; ZIP 4 kept it as stored */
        CHECK(expect_refusal("zip5 unknown method", &z3, "member 1 (\"x.dat\") uses compression method 99", 1));
        CHECK(expect_refusal("zip5 unknown method", &z3, "a plugin gap", 1));
        listing L;
        P = Z4;
        CHECK(do_list(z3.p, z3.n, &L, err) == VG_OK && find_member(&L, "x.dat.vgencrypted"));
        free_listing(&L);
        P = Z5;
        free(z.p); free(z2.p); free(z3.p); free(good.p); free(damaged.p); free(d.p); free(t);
    }
    /* method 6 that no known key opens (a member made by PKZIP 1: its implode), among CryEngine 2 members: refused */
    {
        unsigned char *t = NULL;
        ptest_buf z = cry2_archive(&t, 7);
        CHECK(expect_refusal("zip5 implode", &z, "(\"pkzip1.dat\") uses compression method 6", 1));
        free(z.p); free(t);
    }
    P = keep;
    V = keepv;
}

/* ---- ZIP 6: 7-Zip's Deflate, exact -------------------------------------------------------------------------------- */

/* the raw deflate stream d7zx makes of d[0, n) with p */
typedef struct mpull { const unsigned char *p; size_t n, at; } mpull;
static int mpull_fn(void *ctx, uint8_t *buf, size_t n)
{
    mpull *m = ctx;
    if (n > m->n - m->at) return -1;
    memcpy(buf, m->p + m->at, n);
    m->at += n;
    return 0;
}
static ptest_buf deflated_7z(const unsigned char *d, size_t n, const d7zx_params *p)
{
    ptest_buf b = { 0 };
    mpull m = { d, n, 0 };
    d7zx *e = d7zx_new(p, n, mpull_fn, &m);
    for (;;) {
        const uint8_t *q;
        size_t k;
        if (!e || d7zx_more(e, &q, &k) <= 0) break;
        ptest_buf_write(&b, q, k);
    }
    d7zx_free(e);
    return b;
}

/* ZIP 6: zips 7-Zip makes itself, at four levels, made bit for bit with 7-Zip units; crafted archives with 7-Zip's
 * streams (as test_d7zx.c checks them against 7-Zip's binaries) beside zlib's and stored members, a damaged member and a
 * ZipCrypto one; version 5 refuses what holds 7-Zip's streams; a stream neither encoder makes and an unknown key refuse
 * the archive; each version reads only its own layout */
static void case_7zip6(void)
{
    const vg_plugin *Z5 = vg_plugin_find("ZIP", 5), *Z6 = vg_plugin_find("ZIP", 6), *keep = P;
    CHECK(Z6 != NULL && Z6->version == 6);
    if (!Z5 || !Z6) return;
    uint32_t keepv = V;
    char err[256] = "";
    static const char *const lv[] = { "5", "9", "1", "7" };
    for (int k = 0; k < 4; ++k) {
        char zpath[2048];
        snprintf(zpath, sizeof zpath, "%s/z6_7z%s.zip", dir, lv[k]);
        unlink(zpath);
        if (sh("cd '%s/src' && 7z a -tzip -mx%s '%s' text.txt mixed.bin random.bin sub >/dev/null", dir, lv[k], zpath)) { CHECK(0); continue; }
        ptest_buf a = readall(zpath), co, re;
        P = Z6; V = 6;
        char label[32];
        snprintf(label, sizeof label, "zip6 7z -mx%s", lv[k]);
        if (round_trip(label, a.p, a.n, &co, &re, 60)) {
            rinfo ri;
            CHECK(read_rinfo(&re, &ri) && ri.x7 >= 2 && ri.x7 + ri.family == ri.ns && ri.nd == 0);
            CHECK(re.n < 120 + 40 * ri.ns);   /* parameters and sizes per stream: no tokens */
            {
                ptest_mem km;
                vg_reader kr = ptest_reader(&km, re.p, re.n);
                CHECK(Z6->record_kept && Z6->record_kept(&kr) == 0 && Z5->record_kept(&kr) == UINT64_MAX);
            }
            fprintf(stderr, "  %s: %zu bytes, %llu streams (%llu 7-Zip, %llu zlib family), record %zu\n", label, a.n, (unsigned long long)ri.ns,
                    (unsigned long long)ri.x7, (unsigned long long)ri.family, re.n);
            /* a unit relabelled as tokens is never closed */
            for (uint64_t q = 0; q < ri.ns; ++q) {
                if (ri.s[q].kind != 5) continue;
                ptest_buf bad = { 0 };
                ptest_buf_write(&bad, re.p, re.n);
                bad.p[ri.s[q].rec_at] = 1;
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, bad.p, bad.n);
                void *en = P->encoder_open(&cr, &rr, err, sizeof err);
                CHECK(en == NULL && strstr(err, "not an exact encoder's"));
                if (en) P->encoder_close(en);
                free(bad.p);
                break;
            }
            /* each version reads only its own layout */
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
            void *en = Z5->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "not a ZIP 5 record"));
            if (en) Z5->encoder_close(en);
            rinfo_free(&ri);
            free(co.p); free(re.p);
        }
        P = Z5; V = 5;
        CHECK(expect_refusal("zip5 refuses 7-Zip", &a, "no setting of the zlib family", 0));
        P = Z6; V = 6;
        free(a.p);
    }
    /* crafted: 7-Zip's streams at -mx5, -mx9 and -mx1 and 7-Zip 9.20's -mx9, a zlib stream, a stored member, a damaged one */
    {
        unsigned char *t = malloc(200000);
        for (int i = 0; i < 200000; ++i) t[i] = (unsigned char)"seven zip deflate for the paradox dlc "[i % 38] ^ (unsigned char)(i / 1231);
        d7zx_params p5, p9, p1, q9 = { 1, 128, 10, 32 };
        d7zx_level(5, &p5); d7zx_level(9, &p9); d7zx_level(1, &p1);
        ptest_buf s5 = deflated_7z(t, 80000, &p5), s9 = deflated_7z(t + 80000, 50000, &p9), s1 = deflated_7z(t + 130000, 30000, &p1);
        ptest_buf q = deflated_7z(t + 160000, 40000, &q9), z = deflated(t, 20000), bad = deflated(t + 20000, 9000);
        zspec e[7] = { { "dlc/a.txt", 0, 8, 0, 0, 0, s5.p, s5.n, 80000, -1, 0, 0 },
                       { "dlc/b.gfx", 0, 8, 0, 0, 0, s9.p, s9.n, 50000, -1, 0, 0 },
                       { "dlc/c.dds", 0, 8, 0, 0, 0, s1.p, s1.n, 30000, -1, 0, 0 },
                       { "hota.h3m", 0, 8, 0, 0, 0, q.p, q.n, 40000, -1, 0, 0 },
                       { "zlib.txt", 0, 8, 0, 0, 0, z.p, z.n, 20000, -1, 0, 0 },
                       { "stored.txt", 0, 0, 0, 0, 0, t + 7, 999, 999, -1, 0, 0 },
                       { "short.raw", 0, 8, 0, 0, 0, bad.p, bad.n, 9000 + 5, -1, 0, 0 } };
        uint32_t crcs[7] = { crc_of(t, 80000), crc_of(t + 80000, 50000), crc_of(t + 130000, 30000), crc_of(t + 160000, 40000),
                             crc_of(t, 20000), crc_of(t + 7, 999), crc_of(t + 20000, 9000) };
        mk_crc = crcs;
        ptest_buf zz = mkzip(e, 7, 0, 0), co, re;
        mk_crc = NULL;
        if (round_trip("zip6 crafted", zz.p, zz.n, &co, &re, 120)) {
            rinfo ri;
            CHECK(read_rinfo(&re, &ri) && ri.ns == 5 && ri.x7 == 4 && ri.family == 1 && ri.nd == 1);
            listing L;
            CHECK(do_list(zz.p, zz.n, &L, err) == VG_OK);
            const lmember *m = find_member(&L, "dlc/b.gfx");
            CHECK(m && m->where == VG_IN_CONTENT && m->size == 50000 && !memcmp(co.p + m->at, t + 80000, 50000));
            m = find_member(&L, "short.raw.deflate");
            CHECK(m && m->where == VG_IN_CONTENT && m->size == bad.n);
            CHECK(re.n < 400);
            fprintf(stderr, "  zip6 crafted: %zu bytes, %llu streams (%llu 7-Zip), record %zu\n", zz.n, (unsigned long long)ri.ns,
                    (unsigned long long)ri.x7, re.n);
            free_listing(&L);
            rinfo_free(&ri);
            free(co.p); free(re.p);
        }
        fuzz_mem(zz.p, zz.n, "zip6_crafted.zip");
        /* stored blocks of 777 bytes, which neither encoder makes: refused */
        ptest_buf sb = { 0 };
        for (size_t at = 0; at < 5000; at += 777) {
            size_t k = 5000 - at < 777 ? 5000 - at : 777;
            unsigned char h[5] = { (unsigned char)(at + k == 5000), (unsigned char)k, (unsigned char)(k >> 8), (unsigned char)~k, (unsigned char)(~k >> 8) };
            ptest_buf_write(&sb, h, 5);
            ptest_buf_write(&sb, t + at, k);
        }
        zspec e2[2] = { { "dlc/a.txt", 0, 8, 0, 0, 0, s5.p, s5.n, 80000, -1, 0, 0 }, { "odd.bin", 0, 8, 0, 0, 0, sb.p, sb.n, 5000, -1, 0, 0 } };
        uint32_t crcs2[2] = { crc_of(t, 80000), crc_of(t, 5000) };
        mk_crc = crcs2;
        ptest_buf z2 = mkzip(e2, 2, 0, 0);
        mk_crc = NULL;
        CHECK(expect_refusal("zip6 neither encoder", &z2, "7-Zip's Deflate", 0));
        free(z2.p); free(sb.p);
        free(zz.p); free(s5.p); free(s9.p); free(s1.p); free(q.p); free(z.p); free(bad.p); free(t);
    }
    /* Info-ZIP's zip with another password: its key is not known (refused, as by version 5) */
    {
        char zpath[2048];
        snprintf(zpath, sizeof zpath, "%s/src/z6_other.zip", dir);
        unlink(zpath);
        if (sh("cd '%s/src' && zip -q -P 'not%s' z6_other.zip text.txt", dir, SAVAGE_PW) == 0) {
            ptest_buf a = readall(zpath);
            CHECK(expect_refusal("zip6 unknown key", &a, "key this plugin does not know", 1));
            free(a.p);
            unlink(zpath);
        } else CHECK(0);
    }
    P = keep;
    V = keepv;
}

/* ---- ZIP 8: Go's compress/flate and Info-ZIP's deflate (arc-deflatezoo) ------------------------------------------- */

static ptest_buf deflated_iz(const unsigned char *d, size_t n, dizip_params p)
{
    ptest_buf b = { 0 };
    mpull m = { d, n, 0 };
    dizip *e = dizip_new(&p, n, NULL, mpull_fn, &m);
    for (;;) { const uint8_t *q; size_t k; if (!e || dizip_more(e, &q, &k) <= 0) break; ptest_buf_write(&b, q, k); }
    dizip_free(e);
    return b;
}
static ptest_buf deflated_go(const unsigned char *d, size_t n, int level)
{
    ptest_buf b = { 0 };
    mpull m = { d, n, 0 };
    dgofl *e = dgofl_new(level, n, mpull_fn, &m);
    for (;;) { const uint8_t *q; size_t k; if (!e || dgofl_more(e, &q, &k) <= 0) break; ptest_buf_write(&b, q, k); }
    dgofl_free(e);
    return b;
}

/* (ver 8: ZIP 8 and the version before it, 7; ver 9: ZIP 9, which carries every path of 8, and 8) */
static void case_v8(uint32_t ver)
{
    const vg_plugin *Z7 = vg_plugin_find("ZIP", ver - 1), *Z8 = vg_plugin_find("ZIP", ver), *keep = P;
    CHECK(Z7 != NULL && Z8 != NULL && Z8->version == ver);
    if (!Z7 || !Z8) return;
    uint32_t keepv = V;
    char err[256] = "";
    unsigned char *t = malloc(300000);
    static const char *const W[] = { "paradox ", "dlc ", "europa ", "crusader ", "info ", "zip ", "go ", "flate ", "wise ", "gfx\n" };
    uint64_t sd = 77;
    for (size_t i = 0; i < 300000;) { sd = sd * 6364136223846793005ull + 1; const char *w = W[(sd >> 33) % 10]; while (*w && i < 300000) t[i++] = (unsigned char)*w++; }
    dizip_params pdx = { 5, 14, 14, 1, 0, 0, 0 }, wise = { 3, 15, 15, 1, 0, 0, 1 };
    d7zx_params p5;
    d7zx_level(5, &p5);
    ptest_buf a = deflated_iz(t, 90000, pdx), b = deflated_iz(t + 90000, 60000, wise), g = deflated_go(t + 150000, 70000, 6);
    ptest_buf x = deflated_7z(t + 220000, 50000, &p5), z = deflated(t, 20000);
    zspec e[6] = { { "dlc/a.txt", 0, 8, 0, 0, 0, a.p, a.n, 90000, -1, 0, 0 },
                   { "setup/b.dat", 0, 8, 0, 0, 0, b.p, b.n, 60000, -1, 0, 0 },
                   { "galaxy/c.bin", 0, 8, 0, 0, 0, g.p, g.n, 70000, -1, 0, 0 },
                   { "dlc/d.gfx", 0, 8, 0, 0, 0, x.p, x.n, 50000, -1, 0, 0 },
                   { "zlib.txt", 0, 8, 0, 0, 0, z.p, z.n, 20000, -1, 0, 0 },
                   { "stored.txt", 0, 0, 0, 0, 0, t + 7, 999, 999, -1, 0, 0 } };
    uint32_t crcs[6] = { crc_of(t, 90000), crc_of(t + 90000, 60000), crc_of(t + 150000, 70000), crc_of(t + 220000, 50000),
                         crc_of(t, 20000), crc_of(t + 7, 999) };
    mk_crc = crcs;
    ptest_buf zz = mkzip(e, 6, 0, 0), co, re;
    mk_crc = NULL;
    P = Z8; V = ver;
    if (round_trip(ver == 11 ? "zip11 crafted (ZIP 8's)" : ver == 10 ? "zip10 crafted (ZIP 8's)" : ver == 9 ? "zip9 crafted (ZIP 8's)" : "zip8 crafted", zz.p, zz.n, &co, &re, 120)) {
        rinfo ri;
        CHECK(read_rinfo(&re, &ri) && ri.ns == 5 && ri.go == 1 && ri.iz >= 1 && ri.x7 + ri.iz + ri.family + ri.go == 5 && ri.x7 >= 1);
        CHECK(re.n < 400);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z8->record_kept && Z8->record_kept(&kr) == 0);
        kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z7->record_kept(&kr) == UINT64_MAX);
        fprintf(stderr, "  zip%u crafted: %zu bytes, units: %llu Info-ZIP, %llu Go, %llu 7-Zip, %llu family; record %zu\n", ver, zz.n,
                (unsigned long long)ri.iz, (unsigned long long)ri.go, (unsigned long long)ri.x7, (unsigned long long)ri.family, re.n);
        /* an Info-ZIP or Go unit relabelled as tokens: never closed */
        for (uint64_t q = 0; q < ri.ns; ++q) {
            if (ri.s[q].kind != 6 && ri.s[q].kind != 7) continue;
            ptest_buf bad = { 0 };
            ptest_buf_write(&bad, re.p, re.n);
            bad.p[ri.s[q].rec_at] = 1;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, bad.p, bad.n);
            void *en = Z8->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "not an exact encoder's"));
            if (en) Z8->encoder_close(en);
            free(bad.p);
        }
        /* ZIP 7 does not open a ZIP 8 record (nor ZIP 8 a ZIP 9 one) */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
        void *en = Z7->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, ver == 14 ? "not a ZIP 13 record" : ver == 13 ? "not a ZIP 12 record" : ver == 12 ? "not a ZIP 11 record" : ver == 11 ? "not a ZIP 10 record" : ver == 10 ? "not a ZIP 9 record" : ver == 9 ? "not a ZIP 8 record" : "not a ZIP 6 record"));
        if (en) Z7->encoder_close(en);
        rinfo_free(&ri);
        free(co.p); free(re.p);
    }
    P = Z7; V = ver - 1;
    if (ver == 8) CHECK(expect_refusal("zip7 refuses Info-ZIP's and Go's streams", &zz, "no setting of the zlib family", 0));
    /* a stream none of ZIP 8's encoders makes: refused */
    {
        ptest_buf q = { 0 };
        for (size_t at = 0; at < 5000; at += 1000) {
            unsigned char h[5] = { (unsigned char)(at + 1000 >= 5000), 0xe8, 0x03, 0x17, 0xfc };
            ptest_buf_write(&q, h, 5); ptest_buf_write(&q, t + at, 1000);
        }
        zspec e2[1] = { { "odd.bin", 0, 8, 0, 0, 0, q.p, q.n, 5000, -1, 0, 0 } };
        uint32_t c2[1] = { crc_of(t, 5000) };
        mk_crc = c2;
        ptest_buf z2 = mkzip(e2, 1, 0, 0);
        mk_crc = NULL;
        P = Z8; V = ver;
        CHECK(expect_refusal(ver == 11 ? "zip11 refuses stored blocks of 1000 bytes" : ver == 10 ? "zip10 refuses stored blocks of 1000 bytes" : ver == 9 ? "zip9 refuses stored blocks of 1000 bytes" : "zip8 refuses stored blocks of 1000 bytes", &z2, "Info-ZIP", 0));
        free(z2.p); free(q.p);
    }
    free(zz.p); free(a.p); free(b.p); free(g.p); free(x.p); free(z.p); free(t);
    P = keep; V = keepv;
}

/* ZIP 9: an Excel-like workbook (members zlib level 1 at memLevel 9 with a sync flush at the end, then Z_FINISH, made by
 * the family's engine 3, Microsoft's deflate: a member whose content starts with a run is matched from its second byte)
 * is made again from a record of layout ZIP/9 that keeps nothing; ZIP 8 refuses it; a ZIP 9 record relabelled ZIP 8 is
 * refused for its engine-3 unit; ZIP 8 does not open a ZIP 9 record nor ZIP 9 a ZIP 8 one. */
static ptest_buf deflated_excel(const unsigned char *d, size_t n)
{
    ptest_buf o = { 0 };
    o.p = malloc(n * 2 + 1000);
    vgzold *h = vgzold_new_ex(1, 15, 9, 0, 1, 1, 1);
    const unsigned char *ip = d;
    unsigned in_n = (unsigned)n, on = (unsigned)(n * 2 + 1000);
    unsigned char *op = o.p;
    vgzold_deflate(h, &ip, &in_n, &op, &on, Z_SYNC_FLUSH);
    vgzold_deflate(h, &ip, &in_n, &op, &on, Z_FINISH);
    vgzold_free(h);
    o.n = n * 2 + 1000 - on;
    return o;
}

static void case_v9(void)
{
    const vg_plugin *Z8 = vg_plugin_find("ZIP", 8), *Z9 = vg_plugin_find("ZIP", 9), *keep = P;
    CHECK(Z8 != NULL && Z9 != NULL && Z9->version == 9);
    if (!Z8 || !Z9) return;
    uint32_t keepv = V;
    char err[256] = "";
    unsigned char *t = malloc(60000);
    static const char *const W[] = { "<row r=\"", "\"><c s=\"1\">", "<v>", "</v></c>", "wood ", "gatherers ", "<f>SUM(", ")</f>", "\r\n", "1" };
    uint64_t sd = 1999;
    for (size_t i = 0; i < 60000;) { sd = sd * 6364136223846793005ull + 1; const char *w = W[(sd >> 33) % 10]; while (*w && i < 60000) t[i++] = (unsigned char)*w++; }
    memset(t + 50000, 0, 64);   /* (a printer settings member: 64 zeros first) */
    ptest_buf a = deflated_excel(t, 20000), b = deflated_excel(t + 20000, 30000), c = deflated_excel(t + 50000, 220);
    ptest_buf c0 = { 0 };
    {   /* (zlib makes other bytes of the third: its first string cannot be matched) */
        z_stream z;
        memset(&z, 0, sizeof z);
        deflateInit2(&z, 1, Z_DEFLATED, -15, 9, 0);
        c0.p = malloc(2000);
        z.next_in = t + 50000; z.avail_in = 220; z.next_out = c0.p; z.avail_out = 2000;
        deflate(&z, Z_SYNC_FLUSH); deflate(&z, Z_FINISH);
        c0.n = z.total_out;
        deflateEnd(&z);
    }
    CHECK(c0.n != c.n || memcmp(c0.p, c.p, c.n) != 0);
    zspec e[3] = { { "xl/worksheets/sheet1.xml", 0, 8, 6, 45, 0, a.p, a.n, 20000, -1, 0, 0 },
                   { "xl/styles.xml", 0, 8, 6, 45, 0, b.p, b.n, 30000, -1, 0, 0 },
                   { "xl/printerSettings/printerSettings1.bin", 0, 8, 6, 45, 0, c.p, c.n, 220, -1, 0, 0 } };
    uint32_t crcs[3] = { crc_of(t, 20000), crc_of(t + 20000, 30000), crc_of(t + 50000, 220) };
    mk_crc = crcs;
    ptest_buf zz = mkzip(e, 3, 0, 0), co, re;
    mk_crc = NULL;
    P = Z9; V = 9;
    if (round_trip("zip9 workbook", zz.p, zz.n, &co, &re, 40)) {
        rinfo ri;
        CHECK(read_rinfo(&re, &ri) && ri.ns == 3 && ri.family == 3 && ri.ms >= 1);
        CHECK(memcmp(re.p + re.n - 40, "VGZIPRC9", 8) == 0);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z9->record_kept && Z9->record_kept(&kr) == 0);
        kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z8->record_kept(&kr) == UINT64_MAX);
        fprintf(stderr, "  zip9 workbook: %zu bytes, %llu family units (%llu of engine 3); record %zu\n", zz.n,
                (unsigned long long)ri.family, (unsigned long long)ri.ms, re.n);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
        /* ZIP 8 does not open a ZIP 9 record */
        void *en = Z8->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "not a ZIP 8 record"));
        if (en) Z8->encoder_close(en);
        /* relabelled ZIP 8: its engine-3 unit refused */
        ptest_buf bad = { 0 };
        ptest_buf_write(&bad, re.p, re.n);
        bad.p[bad.n - 40 + 7] = '8';
        cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, bad.p, bad.n);
        en = Z8->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "engine 3"));
        if (en) Z8->encoder_close(en);
        free(bad.p);
        rinfo_free(&ri);
        free(co.p); free(re.p);
    }
    P = Z8; V = 8;
    CHECK(expect_refusal("zip8 refuses Excel's first-string match", &zz, "no setting of the zlib family", 0));
    /* ZIP 9 does not open a ZIP 8 record */
    {
        ptest_buf p8 = deflated(t, 20000);   /* (zlib's: ZIP 8 makes it) */
        zspec e8[1] = { { "xl/worksheets/sheet1.xml", 0, 8, 6, 45, 0, p8.p, p8.n, 20000, -1, 0, 0 } };
        mk_crc = crcs;
        ptest_buf z8 = mkzip(e8, 1, 0, 0);
        mk_crc = NULL;
        free(p8.p);
        P = Z8; V = 8;
        ptest_buf co8, re8;
        if (round_trip("zip8 zlib member", z8.p, z8.n, &co8, &re8, 4)) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, co8.p, co8.n), rr = ptest_reader(&rm, re8.p, re8.n);
            void *en = Z9->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "not a ZIP 9 record"));
            if (en) Z9->encoder_close(en);
            free(co8.p); free(re8.p);
        }
        free(z8.p);
    }
    free(zz.p); free(a.p); free(b.p); free(c.p); free(c0.p); free(t);
    P = keep; V = keepv;
}

/* ZIP 10 (arc-oldzip): WinZip's deflate, Info-ZIP's lazy deflate with WinZip's configurations (normal: 8, 16, 258, 32;
 * maximum: level 9's row), DEFL_UNDETERM, 32 KiB hash and literal buffer, the window carried from member to member. The
 * members below are made in archive order with one window going on (as WinZip's static window does), one of them a
 * member whose stream the carried window changes (its last match compares the bytes the member before left past its
 * end: made again with a zero window it is other bytes); a stored member between them; ZIP 9 refuses the archive; ZIP 9
 * does not open a ZIP 10 record nor ZIP 10 a ZIP 9 one; a ZIP 10 record relabelled ZIP 9 is refused for its body
 * version 2 units; a unit's carried flag cleared is refused (its window is not the one the streams before left). */
static ptest_buf deflated_wz(const unsigned char *d, size_t n, int maximum, uint8_t *win)
{
    dizip_params p = maximum ? (dizip_params){ 9, 15, 15, 1, 0, 0, 1, 0, 0, 32, 258, 258, 4096 }
                             : (dizip_params){ 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 258, 32 };
    ptest_buf b = { 0 };
    mpull m = { d, n, 0 };
    dizip *e = dizip_new(&p, n, win, mpull_fn, &m);
    for (;;) { const uint8_t *q; size_t k; if (!e || dizip_more(e, &q, &k) <= 0) break; ptest_buf_write(&b, q, k); }
    if (e && win) memcpy(win, dizip_window(e), DIZIP_WINDOW);
    dizip_free(e);
    return b;
}

static void case_v10(uint32_t vt)
{
    /* (arc-zipmakers: vt 11 runs these cases again under ZIP 11, which carries every exact path of version 10) */
    const vg_plugin *Z9 = vg_plugin_find("ZIP", 9), *Z10 = vg_plugin_find("ZIP", vt), *keep = P;
    CHECK(Z9 != NULL && Z10 != NULL && Z10->version == vt);
    if (!Z9 || !Z10) return;
    uint32_t keepv = V;
    char err[256] = "";
    const size_t T = 400000;
    unsigned char *t = malloc(T);
    static const char *const W[] = { "textures/", "models/", "alice ", "queen ", "{\n", "}\n", "map ", "$lightmap ", "rgbGen ", "\t" };
    uint64_t sd = 2000;
    for (size_t i = 0; i < T;) { sd = sd * 6364136223846793005ull + 1; const char *w = W[(sd >> 33) % 10]; while (*w && i < T) t[i++] = (unsigned char)*w++; }
    /* the member the carried window changes: a short text after a member whose bytes past its end repeat its own end
     * (searched over a few cut points: the first where the zero window makes other bytes) */
    /* (some long repeats in the text, so that matches longer than 128 bytes are taken: WinZip's nice length is 258) */
    /* (a string at q - 5000 copied to q, and its first 150 bytes also to q - 1000: nice 128 stops at the near copy of
     * 150 bytes, nice 258 goes on to the far one of 258) */
    for (size_t q = 210000; q + 400 < T; q += 6007) {
        for (size_t j = 0; j < 300; j++) { sd = sd * 6364136223846793005ull + 1; t[q - 5000 + j] = (unsigned char)(sd >> 56); }   /* (a string of its own, not text) */
        memcpy(t + q, t + q - 5000, 300); memcpy(t + q - 1000, t + q - 5000, 150);
    }
    size_t cut = 0, blen = 0;
    for (size_t k = 0; k < 2000 && !cut; ++k) {
        size_t c0 = 300000 + k * 40, bl = 6000 + (k * 37) % 3000;   /* (c0 + bl stays below T; long enough to hold a far copy) */
        uint8_t *w1 = calloc(1, DIZIP_WINDOW);
        ptest_buf pa = deflated_wz(t + 200000, c0 - 200000, 0, w1);
        uint8_t *w2 = malloc(DIZIP_WINDOW);
        memcpy(w2, w1, DIZIP_WINDOW);
        ptest_buf pb = deflated_wz(t + c0 - 40, bl, 0, w1), pz = deflated_wz(t + c0 - 40, bl, 0, NULL);
        /* (and one whose stream WinZip's nice length decides: nice 128 makes other bytes) */
        dizip_params n128 = { 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 128, 32 };
        ptest_buf p1 = { 0 };
        mpull m1 = { t + c0 - 40, bl, 0 };
        dizip *e1 = dizip_new(&n128, bl, w2, mpull_fn, &m1);
        for (;;) { const uint8_t *q; size_t kk; if (!e1 || dizip_more(e1, &q, &kk) <= 0) break; ptest_buf_write(&p1, q, kk); }
        dizip_free(e1);
        int ca = pb.n != pz.n || memcmp(pb.p, pz.p, pb.n) != 0, cb = pb.n != p1.n || memcmp(pb.p, p1.p, pb.n) != 0;
        if (getenv("ZIP_DEBUG") && (ca || cb) && k < 3000) fprintf(stderr, "  cut %zu: window %d nice %d\n", c0, ca, cb);
        if (ca && cb) { cut = c0; blen = bl; }
        free(pa.p); free(pb.p); free(pz.p); free(p1.p); free(w1); free(w2);
    }
    CHECK(cut != 0);
    if (!cut) { free(t); return; }
    uint8_t *win = calloc(1, DIZIP_WINDOW);
    ptest_buf a = deflated_wz(t, 120000, 1, win);                          /* maximum, a whole window and more */
    ptest_buf b = deflated_wz(t + 200000, cut - 200000, 0, win);           /* normal */
    ptest_buf c = deflated_wz(t + cut - 40, blen, 0, win);                 /* normal, its end the window's */
    ptest_buf d = deflated_wz(t + 5000, 3000, 1, win);                     /* maximum, short */
    /* a member whose last match runs past the encoder's first read (65,536 bytes) with every compressed byte already
     * given to inflate: the pull that makes the content for an encoder must still get the match's rest (Alice's
     * keep_brick1_4ash.ftx) */
    unsigned char *f = malloc(65830);
    uint64_t fs = 99;
    memcpy(f, t + 123457, 65530);
    (void)fs;
    memset(f + 65530, 0, 300);
    ptest_buf fz = deflated_wz(f, 65830, 0, win);
    /* then a member of WinZip's maximum that fills the window (h), and a short one of maximum whose last match the
     * window decides (g), searched as c was */
    size_t hl = 0, gl = 0;
    for (size_t k = 0; k < 2000 && !hl; ++k) {
        size_t h0 = 66000 + k * 31, g0 = 300 + (k * 53) % 1700;
        uint8_t *w1 = calloc(1, DIZIP_WINDOW);
        ptest_buf ph = deflated_wz(t + 100000, h0, 1, w1);
        ptest_buf pg = deflated_wz(t + 100000 + h0 - 40, g0, 1, w1), pz = deflated_wz(t + 100000 + h0 - 40, g0, 1, NULL);
        if (pg.n != pz.n || memcmp(pg.p, pz.p, pg.n) != 0) { hl = h0; gl = g0; }
        free(ph.p); free(pg.p); free(pz.p); free(w1);
    }
    CHECK(hl != 0);
    if (!hl) { hl = 66000; gl = 300; }
    ptest_buf hz = deflated_wz(t + 100000, hl, 1, win), gz = deflated_wz(t + 100000 + hl - 40, gl, 1, win);
    free(win);
    zspec e[8] = { { "pak/a.shader", 0, 8, 2, 20, 0, a.p, a.n, 120000, -1, 0, 0 },
                   { "pak/b.st", 0, 8, 0, 20, 0, b.p, b.n, cut - 200000, -1, 0, 0 },
                   { "pak/stored.dat", 0, 0, 0, 10, 0, t + 7, 999, 999, -1, 0, 0 },
                   { "pak/c.cfg", 0, 8, 0, 20, 0, c.p, c.n, blen, -1, 0, 0 },
                   { "pak/d.txt", 0, 8, 2, 20, 0, d.p, d.n, 3000, -1, 0, 0 },
                   { "pak/f.ftx", 0, 8, 0, 20, 0, fz.p, fz.n, 65830, -1, 0, 0 },
                   { "pak/h.txt", 0, 8, 2, 20, 0, hz.p, hz.n, hl, -1, 0, 0 },
                   { "pak/g.txt", 0, 8, 2, 20, 0, gz.p, gz.n, gl, -1, 0, 0 } };
    uint32_t crcs[8] = { crc_of(t, 120000), crc_of(t + 200000, cut - 200000), crc_of(t + 7, 999), crc_of(t + cut - 40, blen), crc_of(t + 5000, 3000),
                         crc_of(f, 65830), crc_of(t + 100000, hl), crc_of(t + 100000 + hl - 40, gl) };
    mk_crc = crcs;
    ptest_buf zz = mkzip(e, 8, 0, 0), co, re;
    mk_crc = NULL;
    P = Z10; V = vt;
    if (round_trip("zip10 WinZip members", zz.p, zz.n, &co, &re, 120)) {
        rinfo ri;
        /* (the zlib family makes some of them first: zlib and Info-ZIP often agree; the carried one only WinZip's makes) */
        int rok = read_rinfo(&re, &ri);
        if (getenv("ZIP_DEBUG")) fprintf(stderr, "  rinfo %d ns %llu iz %llu family %llu x7 %llu go %llu\n", rok, (unsigned long long)ri.ns, (unsigned long long)ri.iz, (unsigned long long)ri.family, (unsigned long long)ri.x7, (unsigned long long)ri.go);
        CHECK(rok && ri.ns == 7 && ri.iz + ri.family + ri.x7 + ri.go == 7 && ri.iz >= 2);
        /* g (the last stream) is WinZip's maximum, carried: a kind 7 unit of body version 2 */
        CHECK(rok && ri.s[6].kind == 7 && re.p[ri.s[6].rec_at + 1] == 2);
        CHECK(memcmp(re.p + re.n - 40, vt == 14 ? "VGZIPR14" : vt == 13 ? "VGZIPR13" : vt == 12 ? "VGZIPR12" : vt == 11 ? "VGZIPR11" : "VGZIPR10", 8) == 0);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z10->record_kept && Z10->record_kept(&kr) == 0);
        kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z9->record_kept(&kr) == UINT64_MAX);
        fprintf(stderr, "  zip10 WinZip members: %zu bytes, units: %llu Info-ZIP, %llu family; record %zu\n", zz.n,
                (unsigned long long)ri.iz, (unsigned long long)ri.family, re.n);
        /* the third stream (c.cfg) is WinZip's normal with the window carried: a kind 7 unit of body version 2, carried */
        const sinfo *sc = &ri.s[2];
        CHECK(sc->kind == 7 && re.p[sc->rec_at + 1] == 2);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
        void *en = Z9->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "not a ZIP 9 record"));
        if (en) Z9->encoder_close(en);
        /* relabelled ZIP 9: its body version 2 units refused */
        ptest_buf bad = { 0 };
        ptest_buf_write(&bad, re.p, re.n);
        memcpy(bad.p + bad.n - 40, "VGZIPRC9", 8);
        cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, bad.p, bad.n);
        en = Z9->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "body version 2"));
        if (en) Z9->encoder_close(en);
        free(bad.p);
        /* its carried flag cleared (the field before the two sizes): the encoder refuses or makes other bytes */
        {
            ptest_buf b2 = { 0 };
            ptest_buf_write(&b2, re.p, re.n);
            size_t i = sc->rec_at + 1, f = 0;
            while (f < 11) { if (!(b2.p[i] & 128)) f++; i++; }   /* (past version, 6 parameters, 4 configuration fields) */
            CHECK(b2.p[i] == 1);
            b2.p[i] = 0;
            cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, b2.p, b2.n);
            en = Z10->encoder_open(&cr, &rr, err, sizeof err);
            int differs = en == NULL;
            if (en) {
                unsigned char *o = malloc(zz.n);
                differs = Z10->encode(en, 0, o, zz.n, err, sizeof err) != VG_OK || memcmp(o, zz.p, zz.n) != 0;
                free(o);
                Z10->encoder_close(en);
            }
            CHECK(differs);
            free(b2.p);
        }
        rinfo_free(&ri);
        free(co.p); free(re.p);
    }
    P = Z9; V = 9;
    CHECK(expect_refusal("zip9 refuses WinZip's carried window", &zz, "no setting of the zlib family", 0));
    /* ZIP 10 does not open a ZIP 9 record */
    {
        ptest_buf p9 = deflated(t, 20000);
        zspec e9[1] = { { "a.txt", 0, 8, 0, 20, 0, p9.p, p9.n, 20000, -1, 0, 0 } };
        uint32_t c9[1] = { crc_of(t, 20000) };
        mk_crc = c9;
        ptest_buf z9 = mkzip(e9, 1, 0, 0);
        mk_crc = NULL;
        free(p9.p);
        ptest_buf co9, re9;
        if (round_trip("zip9 zlib member", z9.p, z9.n, &co9, &re9, 4)) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, co9.p, co9.n), rr = ptest_reader(&rm, re9.p, re9.n);
            void *en = Z10->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, vt == 14 ? "not a ZIP 14 record" : vt == 13 ? "not a ZIP 13 record" : vt == 12 ? "not a ZIP 12 record" : vt == 11 ? "not a ZIP 11 record" : "not a ZIP 10 record"));
            if (en) Z10->encoder_close(en);
            free(co9.p); free(re9.p);
        }
        free(z9.p);
    }
    free(zz.p); free(a.p); free(b.p); free(c.p); free(d.p); free(fz.p); free(hz.p); free(gz.p); free(f); free(t);
    P = keep; V = keepv;
}

/* ZIP 11 (arc-zipmakers): miniz's tdefl (dmz.h), as Torch writes Ship of Harkinian's .o2r archives (mz_zip_writer_add_mem
 * at level 9) and as ZDoom's zipdir writes its "maximum" members. The archive below holds miniz streams at level 9, at the
 * default level 6, at level 1 by tdefl_compress_normal (miniz 3.x's x86 default) and by tdefl_compress_fast (miniz 1.x's,
 * DMZ_FAST), a stored member and a zlib member, after an Info-ZIP member (so the first miniz stream is found with
 * miniz's tried last, VGU_X_MZ_LAST, and the next ones early) and, first of all, a member made as Starsiege: Tribes'
 * 2008 zips are (Info-ZIP's level 6 with hash bits 15 and an 8 KiB literal buffer, the window carried: VGU_X_IZ13C);
 * ZIP 11 makes it again bit for bit with miniz units (kind 9), two Info-ZIP units and a family unit; ZIP 10 refuses it; ZIP 10 does not open a ZIP 11 record nor ZIP 11 a ZIP 10 one; a ZIP 11 record
 * relabelled ZIP 10 is refused for its kind 9 units; a unit's flags changed to another level's makes other bytes or is
 * refused. dmz's own streams are pinned to miniz's by test_dmz's known answers. */
static ptest_buf deflated_mz(const unsigned char *d, size_t n, uint32_t flags)
{
    ptest_buf b = { 0 };
    mpull m = { d, n, 0 };
    dmz *e = dmz_new(flags, n, mpull_fn, &m);
    for (;;) { const uint8_t *q; size_t k; if (!e || dmz_more(e, &q, &k) <= 0) break; ptest_buf_write(&b, q, k); }
    dmz_free(e);
    return b;
}

static uint32_t zv11 = 11;   /* (arc-zipmakers2) the version version 11's cases run with (12: ZIP 12 runs them again) */
static void case_v11(void)
{
    const vg_plugin *Z10 = vg_plugin_find("ZIP", 10), *Z11 = vg_plugin_find("ZIP", zv11), *keep = P;
    CHECK(Z10 != NULL && Z11 != NULL && Z11->version == zv11);
    if (!Z10 || !Z11) return;
    uint32_t keepv = V;
    char err[256] = "";
    const size_t T = 300000;
    unsigned char *t = malloc(T);
    static const char *const W[] = { "actors/", "amp/", "anims/", "_dl", "vertices ", "gfx ", "mario ", "\x01\x02\x03\x04", "\0\0\0\0", "geo " };
    uint64_t sd = 2011;
    for (size_t i = 0; i < T;) {
        sd = sd * 6364136223846793005ull + 1;
        if ((sd >> 60) == 3) { for (int k = 0; k < 40 && i < T; k++) { sd = sd * 6364136223846793005ull + 1; t[i++] = (unsigned char)(sd >> 41); } continue; }
        const char *w = W[(sd >> 33) % 10]; size_t L = (sd >> 33) % 10 == 8 ? 4 : strlen(w);
        for (size_t k = 0; k < L && i < T; k++) t[i++] = (unsigned char)w[k];
    }
    const uint32_t F9 = dmz_level_flags(9, DMZ_DEFAULT), F6 = dmz_level_flags(6, DMZ_DEFAULT), F1 = dmz_level_flags(1, DMZ_DEFAULT);
    CHECK(F9 == 768 && F6 == 128 && F1 == (1 | DMZ_GREEDY));
    ptest_buf a = deflated_mz(t, 120000, F9), b = deflated_mz(t + 120000, 40000, F6), c = deflated_mz(t + 160000, 30000, F1),
              d = deflated_mz(t + 190000, 30000, F1 | DMZ_FAST), z = deflated(t + 220000, 20000);
    ptest_buf c2 = deflated_mz(t + 160000, 30000, F1 | DMZ_FAST), d2 = deflated_mz(t + 190000, 30000, F1);
    ptest_buf iz = { 0 }, tr = { 0 }, tx = { 0 };
    /* (Tribes': Info-ZIP's level 6, hash bits 15, an 8 KiB literal buffer, DEFL_UNDETERM; the window carried: a first
     * member P from zeros, then a member X whose last match the bytes P left in the window past X's end decide. The cut is
     * searched as test_zip's WinZip case does: the first where a zero window makes X other bytes) */
    const dizip_params p13 = { 6, 15, 13, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    size_t pcut = 0, xl = 0;
    for (size_t K = 0; K < 400 && !pcut; ++K) {
        /* (X of 40 KB: WinZip's configurations make another parse, and it is shorter than the 64 KiB window, so its end still compares what P left) */
        const size_t C0 = 100000 + K * 97, B0 = 40000 + (K * 37) % 900;
        uint8_t *w = calloc(1, DIZIP_WINDOW);
        ptest_buf P1 = { 0 }, X1 = { 0 }, X0 = { 0 };
        for (int pass = 0; pass < 3; pass++) {
            const unsigned char *src = pass == 0 ? t : t + C0 - 40;
            size_t n = pass == 0 ? C0 : B0;
            mpull m = { src, n, 0 };
            dizip *e = dizip_new(&p13, n, pass == 2 ? NULL : w, mpull_fn, &m);
            ptest_buf *o = pass == 0 ? &P1 : pass == 1 ? &X1 : &X0;
            for (;;) { const uint8_t *q; size_t k; if (!e || dizip_more(e, &q, &k) <= 0) break; ptest_buf_write(o, q, k); }
            if (e && pass == 0) memcpy(w, dizip_window(e), DIZIP_WINDOW);
            dizip_free(e);
        }
        /* (and zlib's level 6 at memLevel 7 to 9 makes other bytes than X: the family must not take it) */
        int zl_same = 0;
        for (int mem = 7; mem <= 9 && !zl_same; mem++) {
            unsigned char *zo = malloc(B0 + 4096);
            size_t zn = zmake(t + C0 - 40, B0, 6, 15, mem, Z_DEFAULT_STRATEGY, Z_NO_FLUSH, 0, 0, NULL, 0, B0, zo, B0 + 4096);
            zl_same = zn == X1.n && memcmp(zo, X1.p, zn) == 0;
            free(zo);
        }
        if (!zl_same && (X1.n != X0.n || memcmp(X1.p, X0.p, X1.n) != 0)) { pcut = C0; xl = B0; tr = P1; tx = X1; free(X0.p); }
        else { free(P1.p); free(X1.p); free(X0.p); }
        free(w);
    }
    CHECK(pcut != 0);
    {   /* (Paradox's Info-ZIP setting, level 5 MEDIUM_MEM DEFL_UNDETERM: no miniz level makes it) */
        dizip_params pdx = { 5, 14, 14, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        mpull m = { t + 260000, 30000, 0 };
        dizip *e = dizip_new(&pdx, 30000, NULL, mpull_fn, &m);
        for (;;) { const uint8_t *q; size_t k; if (!e || dizip_more(e, &q, &k) <= 0) break; ptest_buf_write(&iz, q, k); }
        dizip_free(e);
    }
    /* (the fast path and tdefl_compress_normal make other streams at level 1: each member needs its own) */
    CHECK(c2.n != c.n || memcmp(c2.p, c.p, c.n) != 0);
    CHECK(d2.n != d.n || memcmp(d2.p, d.p, d.n) != 0);
    zspec e[9] = { { "aaa/tribes1", 0, 8, 0, 0, 0x2020, tr.p, tr.n, pcut, -1, 0, 0 },
                   { "aaa/tribes2", 0, 8, 0, 0, 0x2020, tx.p, tx.n, xl, -1, 0, 0 },
                   { "aaa/infozip", 0, 8, 0, 0, 0, iz.p, iz.n, 30000, -1, 0, 0 },
                   { "actors/amp/amp_body", 0, 8, 0, 0, 0, a.p, a.n, 120000, -1, 0, 0 },
                   { "actors/amp/amp_body_dl", 0, 8, 0, 0, 0, b.p, b.n, 40000, -1, 0, 0 },
                   { "level1/normal", 0, 8, 0, 0, 0, c.p, c.n, 30000, -1, 0, 0 },
                   { "level1/fast", 0, 8, 0, 0, 0, d.p, d.n, 30000, -1, 0, 0 },
                   { "portVersion", 0, 0, 0, 0, 0, t + 250000, 6, 6, -1, 0, 0 },
                   { "zlib/member", 0, 8, 0, 0, 0, z.p, z.n, 20000, -1, 0, 0 } };
    uint32_t crcs[9] = { crc_of(t, pcut), crc_of(t + pcut - 40, xl), crc_of(t + 260000, 30000), crc_of(t, 120000), crc_of(t + 120000, 40000), crc_of(t + 160000, 30000), crc_of(t + 190000, 30000),
                         crc_of(t + 250000, 6), crc_of(t + 220000, 20000) };
    mk_crc = crcs;
    ptest_buf zz = mkzip(e, 9, 0, 0), co, re;
    mk_crc = NULL;
    P = Z11; V = zv11;
    if (round_trip("zip11 miniz members", zz.p, zz.n, &co, &re, 120)) {
        rinfo ri;
        int rok = read_rinfo(&re, &ri);
        /* (ZIP 13: the plain Info-ZIP member, unit 2, is made by the family's engine 4, zlib 1.1's decisions, which ZIP 13
         * searches first: Gailly's lazy deflate with zlib 1.1's block ends at memLevel 9 is Info-ZIP's) */
        CHECK(rok && ri.ns == 8 && ri.mz == 4 && ri.family + ri.iz == 4 && ri.s[1].kind == 7 && ri.s[2].kind == (zv11 >= 13 ? 2 : 7));
        if (getenv("ZIP_DEBUG_KINDS")) for (uint64_t q = 0; rok && q < ri.ns; q++) fprintf(stderr, "    unit %llu kind %d\n", (unsigned long long)q, ri.s[q].kind);
        /* the Tribes member: a kind 7 unit of body version 2, level 6, hash bits 15, literal bits 13, carried */
        if (rok) {
            const unsigned char *u = re.p + ri.s[1].rec_at;
            CHECK(u[1] == 2 && u[2] == 6 && u[3] == 15 && u[4] == 13 && u[5] == 1 && u[12] == 1);
            if (!(u[1] == 2 && u[12] == 1)) { fprintf(stderr, "  tribes unit:"); for (int q = 0; q < 16; q++) fprintf(stderr, " %02x", u[q]); fprintf(stderr, "\n"); }
        }
        /* each miniz unit names its own flags: 768 (level 9), 128 (6), level 1 normal and fast */
        static const uint32_t want[4] = { 768, 128, 1 | DMZ_GREEDY, 1 | DMZ_GREEDY | DMZ_FAST };
        for (int k = 0; rok && k < 4; k++) {
            const unsigned char *u = re.p + ri.s[k + 3].rec_at;
            size_t i = 2;
            uint64_t fl = 0;
            for (int s = 0; s < 35; s += 7) { fl |= (uint64_t)(u[i] & 127) << s; if (!(u[i++] & 128)) break; }
            CHECK(u[0] == VGU_MINIZ && u[1] == DMZ_VERSION && fl == want[k]);
        }
        CHECK(memcmp(re.p + re.n - 40, zv11 == 14 ? "VGZIPR14" : zv11 == 13 ? "VGZIPR13" : zv11 == 12 ? "VGZIPR12" : "VGZIPR11", 8) == 0);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z11->record_kept && Z11->record_kept(&kr) == 0);
        kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z10->record_kept(&kr) == UINT64_MAX);
        fprintf(stderr, "  zip11 miniz members: %zu bytes, units: %llu miniz, %llu family; record %zu\n", zz.n,
                (unsigned long long)ri.mz, (unsigned long long)ri.family, re.n);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
        void *en = Z10->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "not a ZIP 10 record"));
        if (en) Z10->encoder_close(en);
        /* relabelled ZIP 10: its kind 9 units refused */
        ptest_buf bad = { 0 };
        ptest_buf_write(&bad, re.p, re.n);
        memcpy(bad.p + bad.n - 40, "VGZIPR10", 8);
        cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, bad.p, bad.n);
        en = Z10->encoder_open(&cr, &rr, err, sizeof err);
        /* (a ZIP 13 record: its engine 4 unit, before the miniz ones, is refused first) */
        CHECK(en == NULL && strstr(err, zv11 >= 13 ? "engine 4" : "unit of kind 9"));
        if (en) Z10->encoder_close(en);
        free(bad.p);
        /* the first miniz unit's flags (768, two varint bytes 0x80 0x06) changed to level 8's (512: 0x80 0x04): other bytes */
        if (rok) {
            ptest_buf b2 = { 0 };
            ptest_buf_write(&b2, re.p, re.n);
            unsigned char *u = b2.p + ri.s[3].rec_at;
            CHECK(u[2] == 0x80 && u[3] == 0x06);
            u[3] = 0x04;
            cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, b2.p, b2.n);
            en = Z11->encoder_open(&cr, &rr, err, sizeof err);
            int differs = en == NULL;
            if (en) {
                unsigned char *o = malloc(zz.n);
                differs = Z11->encode(en, 0, o, zz.n, err, sizeof err) != VG_OK || memcmp(o, zz.p, zz.n) != 0;
                free(o);
                Z11->encoder_close(en);
            }
            CHECK(differs);
            /* and flags no miniz has (a zlib header) refused when the encoder opens */
            u[3] = 0x26;   /* (768 | 0x1000, TDEFL_WRITE_ZLIB_HEADER: 0x80 0x26) */
            cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, b2.p, b2.n);
            en = Z11->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "flags this build does not make"));
            if (en) Z11->encoder_close(en);
            free(b2.p);
        }
        rinfo_free(&ri);
        free(co.p); free(re.p);
    }
    P = Z10; V = 10;
    CHECK(expect_refusal("zip10 refuses miniz's streams", &zz, "no setting of the zlib family", 0));
    /* ZIP 11 does not open a ZIP 10 record */
    {
        ptest_buf p10 = deflated(t, 20000);
        zspec e10[1] = { { "a.txt", 0, 8, 0, 20, 0, p10.p, p10.n, 20000, -1, 0, 0 } };
        uint32_t c10[1] = { crc_of(t, 20000) };
        mk_crc = c10;
        ptest_buf z10 = mkzip(e10, 1, 0, 0);
        mk_crc = NULL;
        free(p10.p);
        ptest_buf co10, re10;
        if (round_trip("zip10 zlib member", z10.p, z10.n, &co10, &re10, 4)) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, co10.p, co10.n), rr = ptest_reader(&rm, re10.p, re10.n);
            void *en = Z11->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, zv11 == 14 ? "not a ZIP 14 record" : zv11 == 13 ? "not a ZIP 13 record" : zv11 == 12 ? "not a ZIP 12 record" : "not a ZIP 11 record"));
            if (en) Z11->encoder_close(en);
            free(co10.p); free(re10.p);
        }
        free(z10.p);
    }
    free(zz.p); free(a.p); free(b.p); free(c.p); free(d.p); free(z.p); free(c2.p); free(d2.p); free(iz.p); free(tr.p); free(tx.p); free(t);
    P = keep; V = keepv;
}

/* ---- version 12 (arc-zipmakers2): Cloudflare's zlib fork ------------------------------------------------------------ */

/* the members of the known answers: A, 40000 bytes of class-file-like words; B, A's bytes 1000 to 1852 */
static void cf_text(unsigned char *d, size_t n, uint32_t x)
{
    static const char *const W[] = { "fastutil ", "map ", "int ", "long ", "AVL ", "tree ", "submap ", "\0\0\0\0", "\0\x0d\0\x13", "java/lang/" };
    size_t i = 0;
    while (i < n) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        const char *w = W[x % 10];
        size_t L = (x % 10 == 7 || x % 10 == 8) ? 4 : strlen(w);
        for (size_t k = 0; k < L && i < n; k++) d[i++] = (unsigned char)w[k];
    }
}
/* one raw stream of the fork (level 6, memLevel 8), its window starting as win (or zeros); the window after in after */
static ptest_buf cf_stream_m(const unsigned char *d, size_t n, int nocap, const uint8_t *win, uint8_t *after, int mem)
{
    ptest_buf b = { 0 };
    vgzcf *h = vgzcf_new(6, 15, mem, 0, nocap, win);
    if (!h) return b;
    b.cap = n + n / 2 + 1024; b.p = malloc(b.cap);
    const unsigned char *ip = d; unsigned in = (unsigned)n, on = (unsigned)b.cap; unsigned char *op = b.p;
    vgzcf_deflate(h, &ip, &in, &op, &on, 4);
    b.n = (size_t)(op - b.p);
    if (after) memcpy(after, vgzcf_window(h), VGZCF_WINDOW);
    vgzcf_free(h);
    return b;
}
static ptest_buf cf_stream(const unsigned char *d, size_t n, int nocap, const uint8_t *win, uint8_t *after) { return cf_stream_m(d, n, nocap, win, after, 8); }

static void case_v12(void)
{
    const vg_plugin *Z11 = vg_plugin_find("ZIP", 11), *Z12 = vg_plugin_find("ZIP", 12), *keep = P;
    CHECK(Z11 != NULL && Z12 != NULL && Z12->version == 12);
    if (!Z11 || !Z12) return;
    uint32_t keepv = V;
    char err[256] = "";
    const size_t NA = 40000, NB = 852;
    unsigned char *A = malloc(NA), *B;
    cf_text(A, NA, 1);
    B = A + 1000;
    /* KNOWN ANSWERS of the oracle: Cloudflare's fork (branch gcc.amd64, built with SSE 4.2 and without the nice cap's line),
     * one deflater reset between members as java.util.zip does, level 6: A, then B. A: 5703 bytes, CRC-32 3b69261a; B: 219
     * bytes, f66c2609. The fork as it ships (the cap) makes B as 4f8ae8b1, and a fresh deflater without the cap d57f8cf6. */
    uint8_t *wa = malloc(VGZCF_WINDOW);
    ptest_buf a = cf_stream(A, NA, 1, NULL, wa), b = cf_stream(B, NB, 1, wa, NULL);
    CHECK(a.n == 5703 && crc_of(a.p, a.n) == 0x3b69261au);
    CHECK(b.n == 219 && crc_of(b.p, b.n) == 0xf66c2609u);
    {
        ptest_buf bc = cf_stream(B, NB, 0, wa, NULL), bf = cf_stream(B, NB, 1, NULL, NULL);
        CHECK(crc_of(bc.p, bc.n) == 0x4f8ae8b1u && crc_of(bf.p, bf.n) == 0xd57f8cf6u);
        free(bc.p); free(bf.p);
        /* memLevel 1 (an 8-bit hash: chains full of the CRC-32C hash's collisions), a fresh deflater: the oracle makes A
         * as 6055 bytes, b55f86bd (nocap) and 51ee1e26 (the cap); memLevel 2: 5867 bytes, 37512fbe */
        ptest_buf m1 = cf_stream_m(A, NA, 1, NULL, NULL, 1), m1c = cf_stream_m(A, NA, 0, NULL, NULL, 1), m2 = cf_stream_m(A, NA, 1, NULL, NULL, 2);
        CHECK(m1.n == 6055 && crc_of(m1.p, m1.n) == 0xb55f86bdu && crc_of(m1c.p, m1c.n) == 0x51ee1e26u);
        CHECK(m2.n == 5867 && crc_of(m2.p, m2.n) == 0x37512fbeu);
        free(m1.p); free(m1c.p); free(m2.p);
        /* 150000 bytes (cf_text, seed 7): past the window's slides; a fresh deflater without the cap, memLevel 8: 20755 bytes,
         * 88adaf73; memLevel 1: 22419 bytes, 6de099be */
        unsigned char *C = malloc(150000);
        cf_text(C, 150000, 7);
        ptest_buf c8 = cf_stream_m(C, 150000, 1, NULL, NULL, 8), c1 = cf_stream_m(C, 150000, 1, NULL, NULL, 1);
        CHECK(c8.n == 20755 && crc_of(c8.p, c8.n) == 0x88adaf73u && c1.n == 22419 && crc_of(c1.p, c1.n) == 0x6de099beu);
        free(c8.p); free(c1.p); free(C);
    }
    /* the window after A is Info-ZIP's reads-and-slides image of A (what ZIP carries) */
    {
        uint8_t *iw = calloc(1, DIZIP_WINDOW);
        dizip_params ip = { 6, 15, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        mpull m = { A, NA, 0 };
        CHECK(dizip_window_after(&ip, iw, NA, mpull_fn, &m, iw) == 0 && memcmp(iw, wa, VGZCF_WINDOW) == 0);
        free(iw);
    }
    /* a jar: A and B (Cloudflare's), a stored member, a zlib member after them (the family) */
    ptest_buf z = deflated(A + 5000, 20000);
    zspec e[4] = { { "it/A.class", 0, 8, 0x0808, 20, 0, a.p, a.n, NA, -1, 0, 0 },
                   { "it/B.class", 0, 8, 0x0808, 20, 0, b.p, b.n, NB, -1, 0, 0 },
                   { "META-INF/stored", 0, 0, 0, 20, 0, A + 30000, 100, 100, -1, 0, 0 },
                   { "zlib/member", 0, 8, 0, 20, 0, z.p, z.n, 20000, -1, 0, 0 } };
    uint32_t crcs[4] = { crc_of(A, NA), crc_of(B, NB), crc_of(A + 30000, 100), crc_of(A + 5000, 20000) };
    mk_crc = crcs;
    ptest_buf zz = mkzip(e, 4, 0, 0), co, re;
    mk_crc = NULL;
    P = Z12; V = 12;
    if (round_trip("zip12 Cloudflare members", zz.p, zz.n, &co, &re, 120)) {
        rinfo ri;
        int rok = read_rinfo(&re, &ri);
        CHECK(rok && ri.ns == 3 && ri.cf == 2 && ri.family == 1 && ri.s[0].kind == VGU_CFZ && ri.s[1].kind == VGU_CFZ);
        /* B's unit: version 1, level 6, windowBits 15, memLevel 8, the default strategy, nocap 1, carried 1 */
        if (rok) {
            const unsigned char *u = re.p + ri.s[1].rec_at;
            CHECK(u[0] == VGU_CFZ && u[1] == VGZCF_VERSION && u[2] == 6 && u[3] == 15 && u[4] == 8 && u[5] == 0 && u[6] == 1 && u[7] == 1);
        }
        CHECK(memcmp(re.p + re.n - 40, "VGZIPR12", 8) == 0);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z12->record_kept && Z12->record_kept(&kr) == 0);
        kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z11->record_kept(&kr) == UINT64_MAX);
        fprintf(stderr, "  zip12 Cloudflare members: %zu bytes, units: %llu Cloudflare, %llu family; record %zu\n", zz.n,
                (unsigned long long)ri.cf, (unsigned long long)ri.family, re.n);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
        void *en = Z11->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "not a ZIP 11 record"));
        if (en) Z11->encoder_close(en);
        /* relabelled ZIP 11: its kind 10 units refused */
        ptest_buf bad = { 0 };
        ptest_buf_write(&bad, re.p, re.n);
        memcpy(bad.p + bad.n - 40, "VGZIPR11", 8);
        cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, bad.p, bad.n);
        en = Z11->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "unit of kind 10"));
        if (en) Z11->encoder_close(en);
        free(bad.p);
        if (rok) {
            /* B's unit with its window from zeros (carried 0): other bytes; with the cap (nocap 0): other bytes */
            for (int f = 0; f < 2; f++) {
                ptest_buf b2 = { 0 };
                ptest_buf_write(&b2, re.p, re.n);
                b2.p[ri.s[1].rec_at + (f ? 6 : 7)] = 0;
                cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, b2.p, b2.n);
                en = Z12->encoder_open(&cr, &rr, err, sizeof err);
                int differs = en == NULL;
                if (en) {
                    unsigned char *o = malloc(zz.n);
                    differs = Z12->encode(en, 0, o, zz.n, err, sizeof err) != VG_OK || memcmp(o, zz.p, zz.n) != 0;
                    free(o);
                    Z12->encoder_close(en);
                }
                CHECK(differs);
                /* and a setting the fork has not (memLevel 10) refused when the encoder opens */
                b2.p[ri.s[1].rec_at + (f ? 6 : 7)] = 1;
                b2.p[ri.s[1].rec_at + 4] = 10;
                cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, b2.p, b2.n);
                en = Z12->encoder_open(&cr, &rr, err, sizeof err);
                CHECK(en == NULL);
                if (en) Z12->encoder_close(en);
                free(b2.p);
            }
        }
        rinfo_free(&ri);
        free(co.p); free(re.p);
    }
    P = Z11; V = 11;
    CHECK(expect_refusal("zip11 refuses Cloudflare's streams", &zz, "no setting of the zlib family", 0));
    free(zz.p); free(a.p); free(b.p); free(z.p); free(wa); free(A);
    P = keep; V = keepv;
}


/* ---- ZIP 13 (arc-winrarzip): the family's engines 4 and 5 and unit kind 11 (DotNetZip) ---------------------------- */

/* 3 random bytes, then a copy of 12 to 41 bytes from up to 20000 back, again and again (test_jj2's ka8k_input) */
/* the segments of ka8k_in's 300000 bytes, engine 5, level 9, made by this build when it remade every one of Dishonored's
 * parallel members (a pin) */
#define SEG_KA_N 75716u
#define SEG_KA_CRC 0x83db79c2u
static void ka8k_in(unsigned char *d, size_t n)
{
    uint32_t x = 12345;
    size_t i = 0;
    while (i < n) {
        for (int k = 0; k < 3 && i < n; k++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; d[i++] = (unsigned char)(x >> 24); }
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        size_t len = 12 + (x >> 8) % 30, dist = 1 + (x >> 16) % (i < 20000 ? i : 20000);
        if (dist > i) continue;
        for (size_t k = 0; k < len && i < n; k++, i++) d[i] = d[i - dist];
    }
}
/* zold.c's engine 5 (trunc8k) or 4, level 9, memLevel 8: one raw stream; with every > 0 a full flush after every `every`
 * content bytes (the last piece too), then Z_FINISH with no input: the independent form of DotNetZip's segments */
static ptest_buf e5_raw(const unsigned char *in, size_t n, int trunc8k, size_t every)
{
    ptest_buf z = { 0 };
    vgzold *h = vgzold_new_ex3(9, 15, 8, 0, 1, 0, 0, 1, trunc8k);
    if (!h) return z;
    z.cap = n + n / 2 + 4096; z.p = malloc(z.cap);
    unsigned char *op = z.p;
    unsigned out_n = (unsigned)z.cap;
    size_t pos = 0;
    while (every && pos < n) {
        size_t k = n - pos < every ? n - pos : every;
        const unsigned char *ip = in + pos;
        unsigned in_n = (unsigned)k;
        vgzold_deflate(h, &ip, &in_n, &op, &out_n, Z_FULL_FLUSH);
        pos += k;
    }
    const unsigned char *ip = in + pos;
    unsigned in_n = (unsigned)(n - pos);
    vgzold_deflate(h, &ip, &in_n, &op, &out_n, Z_FINISH);
    z.n = (size_t)(op - z.p);
    vgzold_free(h);
    return z;
}
/* dsegz.c's segments of 65536 bytes, then 03 00 */
static ptest_buf seg_raw(const unsigned char *in, size_t n, uint32_t engine, uint32_t level)
{
    ptest_buf z = { 0 };
    dsegz_params p = { engine, level, 8, 0, 65536 };
    z.cap = n + n / 2 + 4096; z.p = malloc(z.cap);
    for (size_t pos = 0; pos < n; pos += 65536) {
        size_t k = n - pos < 65536 ? n - pos : 65536;
        size_t w = dsegz_segment(&p, in + pos, k, z.p + z.n, z.cap - z.n);
        if (w == (size_t)-1) { free(z.p); memset(&z, 0, sizeof z); return z; }
        z.n += w;
    }
    memcpy(z.p + z.n, DSEGZ_END, DSEGZ_END_N);
    z.n += DSEGZ_END_N;
    return z;
}

static void case_v13(void)
{
    const vg_plugin *Z12 = vg_plugin_find("ZIP", 12), *Z13 = vg_plugin_find("ZIP", 13), *keep = P;
    CHECK(Z12 != NULL && Z13 != NULL && Z13->version == 13);
    if (!Z12 || !Z13) return;
    uint32_t keepv = V;
    char err[256] = "";
    const size_t NK = 120000, NS = 300000;
    unsigned char *K = malloc(NK), *S = malloc(NS);
    ka8k_in(K, NK);
    ka8k_in(S, NS);
    /* KNOWN ANSWER of the oracle for engine 5: zlib 1.1.4 built with -DTRUNCATE_BLOCK (test_jj2's): K at level 9 is 23858
     * raw bytes, CRC-32 f48ed503; engine 4 (the truncation every 4096) makes other bytes */
    ptest_buf k5 = e5_raw(K, NK, 1, 0), k4 = e5_raw(K, NK, 0, 0);
    CHECK(k5.n == 23858 && crc_of(k5.p, k5.n) == 0xf48ed503u);
    CHECK(k4.n != k5.n || memcmp(k4.p, k5.p, k5.n) != 0);
    /* the segments: dsegz's fresh deflater per 64 KiB equals one engine-5 deflater with a full flush every 65536 bytes (the
     * form that made all 12 of Dishonored's parallel members), and a pinned size and CRC-32 */
    ptest_buf sg = seg_raw(S, NS, 5, 9), sf = e5_raw(S, NS, 1, 65536), s4 = seg_raw(S, NS, 4, 9);
    CHECK(sg.n && sg.n == sf.n && memcmp(sg.p, sf.p, sg.n) == 0);
    CHECK(s4.n != sg.n || memcmp(s4.p, sg.p, sg.n) != 0);
    fprintf(stderr, "  zip13 segments: %zu bytes, CRC-32 %08x\n", sg.n, (unsigned)crc_of(sg.p, sg.n));
    CHECK(sg.n == SEG_KA_N && crc_of(sg.p, sg.n) == SEG_KA_CRC);
    /* an archive as DotNetZip writes it: the segmented member, an engine-5 member, a stored one, a zlib one, and a
     * Cloudflare member (ZIP 12's path, inherited) */
    ptest_buf z = deflated(S + 5000, 20000);
    const size_t NA = 40000;
    unsigned char *A = malloc(NA);
    cf_text(A, NA, 1);
    ptest_buf a = cf_stream(A, NA, 1, NULL, NULL);
    zspec e[5] = { { "vcredist.exe", 0, 8, 0, 45, 0, sg.p, sg.n, NS, -1, 0, 0 },
                   { "eula.rtf", 0, 8, 0, 45, 0, k5.p, k5.n, NK, -1, 0, 0 },
                   { "stored.txt", 0, 0, 0, 45, 0, S + 1000, 100, 100, -1, 0, 0 },
                   { "zlib.bin", 0, 8, 0, 45, 0, z.p, z.n, 20000, -1, 0, 0 },
                   { "it/A.class", 0, 8, 0, 20, 0, a.p, a.n, NA, -1, 0, 0 } };
    uint32_t crcs[5] = { crc_of(S, NS), crc_of(K, NK), crc_of(S + 1000, 100), crc_of(S + 5000, 20000), crc_of(A, NA) };
    mk_crc = crcs;
    ptest_buf zz = mkzip(e, 5, 0, 0), co, re;
    mk_crc = NULL;
    P = Z13; V = 13;
    if (round_trip("zip13 DotNetZip members", zz.p, zz.n, &co, &re, 120)) {
        rinfo ri;
        int rok = read_rinfo(&re, &ri);
        CHECK(rok && ri.ns == 4 && ri.sz == 1 && ri.e5 == 1 && ri.cf == 1 && ri.s[0].kind == VGU_SEGZ && ri.s[1].kind == VGU_FAMILY);
        /* the segmented unit: version 1, engine 5, level 9, memLevel 8, the default strategy, 65536 bytes a segment */
        if (rok) {
            const unsigned char *u = re.p + ri.s[0].rec_at;
            CHECK(u[0] == VGU_SEGZ && u[1] == DSEGZ_VERSION && u[2] == 5 && u[3] == 9 && u[4] == 8 && u[5] == 0 && u[6] == 0x80 && u[7] == 0x80 && u[8] == 4);
        }
        CHECK(memcmp(re.p + re.n - 40, "VGZIPR13", 8) == 0);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z13->record_kept && Z13->record_kept(&kr) == 0);
        kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z12->record_kept(&kr) == UINT64_MAX);
        fprintf(stderr, "  zip13 DotNetZip members: %zu bytes, units: %llu segmented, %llu engine 5, %llu family, %llu Cloudflare; record %zu\n",
                zz.n, (unsigned long long)ri.sz, (unsigned long long)ri.e5, (unsigned long long)ri.family, (unsigned long long)ri.cf, re.n);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
        void *en = Z12->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "not a ZIP 12 record"));
        if (en) Z12->encoder_close(en);
        /* relabelled ZIP 12: its kind 11 unit refused */
        ptest_buf bad = { 0 };
        ptest_buf_write(&bad, re.p, re.n);
        memcpy(bad.p + bad.n - 40, "VGZIPR12", 8);
        cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, bad.p, bad.n);
        en = Z12->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "unit of kind 11"));
        if (en) Z12->encoder_close(en);
        free(bad.p);
        if (rok) {
            /* the segmented unit with engine 4, or level 6: other bytes; a segment size of 65535: refused when it opens or
             * other bytes; one segment's size changed: refused */
            const size_t at = (size_t)ri.s[0].rec_at;
            const size_t pos[4] = { at + 2, at + 3, at + 6, at + 10 };
            const unsigned char val[4] = { 4, 6, 0xFF, 0 };
            for (int f = 0; f < 4; f++) {
                ptest_buf b2 = { 0 };
                ptest_buf_write(&b2, re.p, re.n);
                if (f == 3) b2.p[pos[f]] ^= 1; else b2.p[pos[f]] = val[f];
                cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, b2.p, b2.n);
                en = Z13->encoder_open(&cr, &rr, err, sizeof err);
                int differs = en == NULL;
                if (en) {
                    unsigned char *o = malloc(zz.n);
                    differs = Z13->encode(en, 0, o, zz.n, err, sizeof err) != VG_OK || memcmp(o, zz.p, zz.n) != 0;
                    free(o);
                    Z13->encoder_close(en);
                }
                CHECK(differs);
                free(b2.p);
            }
            /* the engine-5 family unit relabelled ZIP 12: refused for its engine */
            ptest_buf b3 = { 0 };
            ptest_buf_write(&b3, re.p, re.n);
            memcpy(b3.p + b3.n - 40, "VGZIPR12", 8);
            b3.p[at] = VGU_FAMILY;   /* (so the first unit no longer stops it: it then fails its own body or the engine check) */
            cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, b3.p, b3.n);
            en = Z12->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL);
            if (en) Z12->encoder_close(en);
            free(b3.p);
        }
        rinfo_free(&ri);
        free(co.p); free(re.p);
    }
    /* an archive of the engine-5 member alone: ZIP 13 opens it with the family unit of engine 5; ZIP 12 refuses its
     * record relabelled (the engine check) and refuses the archive */
    {
        zspec e1[1] = { { "eula.rtf", 0, 8, 0, 45, 0, k5.p, k5.n, NK, -1, 0, 0 } };
        uint32_t c1[1] = { crc_of(K, NK) };
        mk_crc = c1;
        ptest_buf z1 = mkzip(e1, 1, 0, 0), c, r;
        mk_crc = NULL;
        P = Z13; V = 13;
        if (round_trip("zip13 engine 5 member", z1.p, z1.n, &c, &r, 20)) {
            ptest_buf b4 = { 0 };
            ptest_buf_write(&b4, r.p, r.n);
            memcpy(b4.p + b4.n - 40, "VGZIPR12", 8);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, b4.p, b4.n);
            void *en = Z12->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "engine 5"));
            if (!strstr(err, "engine 5")) fprintf(stderr, "    zip12 on an engine 5 unit: %s\n", en ? "opened" : err);
            if (en) Z12->encoder_close(en);
            free(b4.p); free(c.p); free(r.p);
        }
        P = Z12; V = 12;
        CHECK(expect_refusal("zip12 refuses an engine 5 stream", &z1, "no setting of the zlib family", 0));
        free(z1.p);
    }
    P = Z12; V = 12;
    CHECK(expect_refusal("zip12 refuses DotNetZip's parallel streams", &zz, "no setting of the zlib family", 0));
    free(zz.p); free(z.p); free(a.p); free(A); free(k5.p); free(k4.p); free(sg.p); free(sf.p); free(s4.p); free(K); free(S);
    P = keep; V = keepv;
}
#define FAR_KA1_N 75742u
#define FAR_KA1_CRC 0x34fd8947u
#define FAR_KA2_N 45434u
#define FAR_KA2_CRC 0x4cbc0763u

/* (arc-winrarzip) the far lazy rule (dizip.h's lazy_far, lazy_gap): Info-ZIP at level 9 (SWAT 4's SDK) and at level 6 with
 * an 8 KiB literal buffer (Tribes, Savage), DEFL_UNDETERM, the window carried */
/* random symbols of a 64-letter alphabet with a site every 997 bytes from 21000 on: a 3-byte match 100 back and, one byte
 * later, a 4-byte match 20000 back (the far rule keeps the first); every other site a pair the rule lets through */
static void far_text(unsigned char *d, size_t n, uint32_t x)
{
    for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; d[i] = (unsigned char)(0x30 + (x >> 8) % 64); }
    for (size_t p = 21000, k = 0; p + 16 < n; p += 997, k++) {
        if (k & 1) {
            /* (every other site: a 4-byte match 19000 back, then a 5-byte one 20000 back, little farther: displaced) */
            memcpy(d + p - 19000, d + p, 4); d[p + 4 - 19000] = d[p + 4] ^ 0x55;
            memcpy(d + p + 1 - 20000, d + p + 1, 5); d[p + 6 - 20000] = d[p + 6] ^ 0x55;
            continue;
        }
        memcpy(d + p - 100, d + p, 3); d[p - 97] = d[p + 3] ^ 0x55;
        memcpy(d + p + 1 - 20000, d + p + 1, 4); d[p + 5 - 20000] = d[p + 5] ^ 0x55;
    }
}
static ptest_buf deflated_far(const unsigned char *d, size_t n, int tribes, int far, uint8_t *win)
{
    dizip_params p = tribes ? (dizip_params){ 6, 15, 13, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } : (dizip_params){ 9, 15, 15, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    if (far) { p.lazy_far = 16384; p.lazy_gap = 1500; }
    ptest_buf b = { 0 };
    mpull m = { d, n, 0 };
    dizip *e = dizip_new(&p, n, win, mpull_fn, &m);
    for (;;) { const uint8_t *q; size_t k; if (!e || dizip_more(e, &q, &k) <= 0) break; ptest_buf_write(&b, q, k); }
    if (e && win) memcpy(win, dizip_window(e), DIZIP_WINDOW);
    dizip_free(e);
    return b;
}
static void case_v13_far(void)
{
    const vg_plugin *Z12 = vg_plugin_find("ZIP", 12), *Z13 = vg_plugin_find("ZIP", 13), *keep = P;
    if (!Z12 || !Z13) { CHECK(0); return; }
    uint32_t keepv = V;
    char err[256] = "";
    const size_t N1 = 100000, N2 = 60000;
    unsigned char *T1 = malloc(N1), *T2 = malloc(N2);
    far_text(T1, N1, 11);
    far_text(T2, N2, 12);
    uint8_t *w = calloc(1, DIZIP_WINDOW), *w0 = calloc(1, DIZIP_WINDOW);
    /* SWAT 4's setting: the first member from zeros, the second from the window the first left */
    ptest_buf f1 = deflated_far(T1, N1, 0, 1, w), f2 = deflated_far(T2, N2, 0, 1, w);
    ptest_buf g1 = deflated_far(T1, N1, 0, 0, w0), g2 = deflated_far(T2, N2, 0, 0, w0);
    /* the rule changes both streams; and a pin of what this build makes (the rule was found on real streams: no program
     * of the maker exists to give known answers) */
    CHECK(f1.n != g1.n || memcmp(f1.p, g1.p, f1.n) != 0);
    CHECK(f2.n != g2.n || memcmp(f2.p, g2.p, f2.n) != 0);
    fprintf(stderr, "  zip13 far rule: %zu bytes %08x, %zu bytes %08x\n", f1.n, (unsigned)crc_of(f1.p, f1.n), f2.n, (unsigned)crc_of(f2.p, f2.n));
    CHECK(f1.n == FAR_KA1_N && crc_of(f1.p, f1.n) == FAR_KA1_CRC && f2.n == FAR_KA2_N && crc_of(f2.p, f2.n) == FAR_KA2_CRC);
    /* the gap matters: the rule with a gap of 1 makes other bytes (the sites 1000 farther are then kept) */
    {
        dizip_params q = { 9, 15, 15, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16384, 1 };
        ptest_buf h1 = deflated_iz(T1, N1, q);
        CHECK(h1.n != f1.n || memcmp(h1.p, f1.p, f1.n) != 0);
        free(h1.p);
    }
    /* Tribes' setting differs from SWAT 4's */
    memset(w, 0, DIZIP_WINDOW);
    ptest_buf t1 = deflated_far(T1, N1, 1, 1, w);
    CHECK(t1.n != f1.n || memcmp(t1.p, f1.p, f1.n) != 0);
    zspec e[3] = { { "SDK/a.uc", 0, 8, 2, 20, 0x81800020u, f1.p, f1.n, N1, -1, 0, 0 },
                   { "SDK/b.uc", 0, 8, 2, 20, 0x81800020u, f2.p, f2.n, N2, -1, 0, 0 },
                   { "SDK/c.txt", 0, 0, 0, 20, 0x81800020u, T1 + 500, 200, 200, -1, 0, 0 } };
    uint32_t crcs[3] = { crc_of(T1, N1), crc_of(T2, N2), crc_of(T1 + 500, 200) };
    mk_crc = crcs;
    ptest_buf zz = mkzip(e, 3, 0, 0), co, re;
    mk_crc = NULL;
    P = Z13; V = 13;
    if (round_trip("zip13 far rule members", zz.p, zz.n, &co, &re, 60)) {
        rinfo ri;
        int rok = read_rinfo(&re, &ri);
        CHECK(rok && ri.ns == 2 && ri.iz == 2 && ri.s[0].kind == VGU_IZIP && ri.s[1].kind == VGU_IZIP);
        if (rok) {
            /* body version 3: level 9, hash 15, literal 15, DEFL_UNDETERM, the level's row, carried 1, 16384, 1500 */
            const unsigned char *u = re.p + ri.s[1].rec_at;
            CHECK(u[1] == 3 && u[2] == 9 && u[3] == 15 && u[4] == 15 && u[5] == 1 && u[12] == 1 && u[13] == 0x80 && u[14] == 0x80 && u[15] == 0x01 && u[16] == 0xdc && u[17] == 0x0b);
        }
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z13->record_kept(&kr) == 0);
        ptest_mem cm, rm;
        ptest_buf bad = { 0 };
        ptest_buf_write(&bad, re.p, re.n);
        memcpy(bad.p + bad.n - 40, "VGZIPR12", 8);
        vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, bad.p, bad.n);
        void *en = Z12->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "body version 3"));
        if (en) Z12->encoder_close(en);
        free(bad.p);
        if (rok) {
            /* the second unit's threshold made 20480 (past the sites' 20000), or 32768: other bytes; its window carried in
             * mode 2: refused (Info-ZIP's carried window only matters to a stream's last match, which these do not reach) */
            const size_t at = (size_t)ri.s[1].rec_at;
            for (int f = 0; f < 3; f++) {
                ptest_buf b2 = { 0 };
                ptest_buf_write(&b2, re.p, re.n);
                if (f == 0) b2.p[at + 14] = 0xa0;
                else if (f == 1) b2.p[at + 15] = 0x02;
                else b2.p[at + 12] = 2;   /* (carried mode 2: ZIP never writes it, refused) */
                cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, b2.p, b2.n);
                en = Z13->encoder_open(&cr, &rr, err, sizeof err);
                int differs = en == NULL;
                if (en) {
                    unsigned char *o = malloc(zz.n);
                    differs = Z13->encode(en, 0, o, zz.n, err, sizeof err) != VG_OK || memcmp(o, zz.p, zz.n) != 0;
                    free(o);
                    Z13->encoder_close(en);
                }
                CHECK(differs);
                if (!differs) fprintf(stderr, "    far-rule unit mutation %d made the same bytes\n", f);
                free(b2.p);
            }
        }
        rinfo_free(&ri);
        free(co.p); free(re.p);
    }
    /* Tribes' setting alone */
    {
        zspec e1[1] = { { "base/x.dts", 0, 8, 0, 20, 0x20, t1.p, t1.n, N1, -1, 0, 0 } };
        uint32_t c1[1] = { crc_of(T1, N1) };
        mk_crc = c1;
        ptest_buf z1 = mkzip(e1, 1, 0, 0), c, r;
        mk_crc = NULL;
        P = Z13; V = 13;
        if (round_trip("zip13 far rule, Tribes' setting", z1.p, z1.n, &c, &r, 20)) {
            rinfo ri;
            CHECK(read_rinfo(&r, &ri) && ri.ns == 1 && ri.s[0].kind == VGU_IZIP && r.p[ri.s[0].rec_at + 2] == 6 && r.p[ri.s[0].rec_at + 4] == 13);
            rinfo_free(&ri);
            free(c.p); free(r.p);
        }
        P = Z12; V = 12;
        CHECK(expect_refusal("zip12 refuses Tribes' far-rule stream", &z1, "no setting of the zlib family", 0));
        free(z1.p);
    }
    P = Z12; V = 12;
    CHECK(expect_refusal("zip12 refuses the far rule's streams", &zz, "no setting of the zlib family", 0));
    free(zz.p); free(f1.p); free(f2.p); free(g1.p); free(g2.p); free(t1.p); free(w); free(w0); free(T1); free(T2);
    P = keep; V = keepv;
}

/* (arc-winrarzip) the far rule's members compressed earlier than they were stored (a window without the last streams) and
 * with no carried window at all: Tribes' fonts.zip and opencall3.zip */
static void case_v13_back(void)
{
    const vg_plugin *Z13 = vg_plugin_find("ZIP", 13), *keep = P;
    if (!Z13) { CHECK(0); return; }
    uint32_t keepv = V;
    const size_t NA = 60000, NB = 30000;
    unsigned char *A = malloc(NA), *B = malloc(NB);
    cf_text(A, NA, 21);
    cf_text(B, NB, 22);
    uint8_t *wa = calloc(1, DIZIP_WINDOW), *wab = calloc(1, DIZIP_WINDOW), *w0 = calloc(1, DIZIP_WINDOW);
    ptest_buf sa = deflated_far(A, NA, 1, 1, wa);
    memcpy(wab, wa, DIZIP_WINDOW);
    ptest_buf sb = deflated_far(B, NB, 1, 1, wab);
    /* a slice of A whose stream needs the window after A alone: not the one after A and B, nor zeros */
    size_t L = 0;
    ptest_buf sc = { 0 };
    for (size_t n = 600; n < 8000 && !L; n += 7) {
        uint8_t *w1 = malloc(DIZIP_WINDOW), *w2 = malloc(DIZIP_WINDOW), *w3 = calloc(1, DIZIP_WINDOW);
        memcpy(w1, wa, DIZIP_WINDOW); memcpy(w2, wab, DIZIP_WINDOW);
        ptest_buf c1 = deflated_far(A + 30000, n, 1, 1, w1), c2 = deflated_far(A + 30000, n, 1, 1, w2), c3 = deflated_far(A + 30000, n, 1, 1, w3);
        int d12 = c1.n != c2.n || memcmp(c1.p, c2.p, c1.n) != 0, d13 = c1.n != c3.n || memcmp(c1.p, c3.p, c1.n) != 0;
        if (d12 && d13) { L = n; sc = c1; c1.p = NULL; }
        free(c1.p); free(c2.p); free(c3.p); free(w1); free(w2); free(w3);
    }
    CHECK(L != 0);
    /* a fourth member made from zeros where the carried window would make other bytes (opencall3.zip's spinfish7-00.dig) */
    size_t L0 = 0;
    ptest_buf sd = { 0 };
    {
        uint8_t *wc = malloc(DIZIP_WINDOW);
        memcpy(wc, wab, DIZIP_WINDOW);
        ptest_buf t = deflated_far(A + 30000, L ? L : 1, 1, 1, wc);   /* (the window after A, B, C: what the archive carries) */
        free(t.p);
        for (size_t n = 600; n < 8000 && !L0; n += 7) {
            uint8_t *w1 = malloc(DIZIP_WINDOW), *w3 = calloc(1, DIZIP_WINDOW);
            memcpy(w1, wc, DIZIP_WINDOW);
            ptest_buf c1 = deflated_far(B + 10000, n, 1, 1, w1), c3 = deflated_far(B + 10000, n, 1, 1, w3);
            if (c1.n != c3.n || memcmp(c1.p, c3.p, c1.n) != 0) { L0 = n; sd = c3; c3.p = NULL; }
            free(c1.p); free(c3.p); free(w1); free(w3);
        }
        free(wc);
    }
    CHECK(L0 != 0);
    if (L && L0) {
        zspec e[4] = { { "base/a.dts", 0, 8, 0, 20, 0x20, sa.p, sa.n, NA, -1, 0, 0 },
                       { "base/b.dts", 0, 8, 0, 20, 0x20, sb.p, sb.n, NB, -1, 0, 0 },
                       { "base/c.pft", 0, 8, 0, 20, 0x20, sc.p, sc.n, L, -1, 0, 0 },
                       { "base/d.dig", 0, 8, 0, 20, 0x20, sd.p, sd.n, L0, -1, 0, 0 } };
        uint32_t crcs[4] = { crc_of(A, NA), crc_of(B, NB), crc_of(A + 30000, L), crc_of(B + 10000, L0) };
        mk_crc = crcs;
        ptest_buf zz = mkzip(e, 4, 0, 0), co, re;
        mk_crc = NULL;
        P = Z13; V = 13;
        if (round_trip("zip13 far rule, back and zero windows", zz.p, zz.n, &co, &re, 40)) {
            rinfo ri;
            int rok = read_rinfo(&re, &ri);
            CHECK(rok && ri.ns == 4);
            /* c: carried 3 (the window before the stream before it); d: carried 0 */
            if (rok) {
                CHECK(re.p[ri.s[2].rec_at] == VGU_IZIP && re.p[ri.s[2].rec_at + 1] == 3 && re.p[ri.s[2].rec_at + 12] == 3);
                /* (d: made from zeros, which the archive's carried window does not make; another exact encoder may take it
                 * first, Info-ZIP's general settings having no window; when the far rule's unit takes it, carried is 0) */
                CHECK(!(re.p[ri.s[3].rec_at] == VGU_IZIP && re.p[ri.s[3].rec_at + 1] == 3) || re.p[ri.s[3].rec_at + 12] == 0);
                fprintf(stderr, "  zip13 back windows: slice %zu bytes (carried 3), zero-window member %zu bytes (unit kind %d, body %d)\n",
                        L, L0, re.p[ri.s[3].rec_at], re.p[ri.s[3].rec_at + 1]);
                /* c's back count made one more: other bytes, or refused */
                ptest_buf b2 = { 0 };
                ptest_buf_write(&b2, re.p, re.n);
                b2.p[ri.s[2].rec_at + 12] = 4;
                ptest_mem cm, rm;
                char err[256] = "";
                vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, b2.p, b2.n);
                void *en = Z13->encoder_open(&cr, &rr, err, sizeof err);
                int differs = en == NULL;
                if (en) {
                    unsigned char *o = malloc(zz.n);
                    differs = Z13->encode(en, 0, o, zz.n, err, sizeof err) != VG_OK || memcmp(o, zz.p, zz.n) != 0;
                    free(o);
                    Z13->encoder_close(en);
                }
                CHECK(differs);
                free(b2.p);
            }
            rinfo_free(&ri);
            free(co.p); free(re.p);
        }
        free(zz.p);
    }
    free(sa.p); free(sb.p); free(sc.p); free(sd.p); free(wa); free(wab); free(w0); free(A); free(B);
    P = keep; V = keepv;
}

/* ---- version 13 (arc-zipgame): Far Cry's level1.pak makers -------------------------------------------------------- */

static uint32_t zg_x = 1;
static unsigned zg_rnd(void) { zg_x = zg_x * 1103515245u + 12345u; return (zg_x >> 16) & 0xFF; }

/* Far Cry's packer (zfar.h) over d[0, n) with farlazy (0: zlib 1.0's own lazy rule) */
static ptest_buf zfar_stream(const unsigned char *d, size_t n, uint32_t farlazy)
{
    ptest_buf o = { 0 };
    mpull m = { d, n, 0 };
    vgzfar_params p = { 9, 15, 9, 0, 0, farlazy ? farlazy : 1 };
    vgzfar_enc *e = vgzfar_enc_new(&p, n, mpull_fn, &m);
    if (!farlazy && e) {
        /* (farlazy 0 is no setting of the packer: zold's own engine, the rule off, for comparison) */
        vgzfar_enc_free(e);
        e = NULL;
        vgzold *h = vgzold_new_far(9, 15, 9, 0, 0, 0);
        unsigned char *ob = malloc(n + n / 2 + 65536);
        unsigned char *op = ob;
        unsigned on = (unsigned)(n + n / 2 + 65536);
        const unsigned char *ip = d;
        unsigned in = (unsigned)n;
        if (h && ob) { vgzold_deflate(h, &ip, &in, &op, &on, 4); ptest_buf_write(&o, ob, (size_t)(op - ob)); }
        vgzold_free(h);
        free(ob);
        return o;
    }
    for (;;) {
        const uint8_t *q;
        size_t k;
        int r = e ? vgzfar_enc_more(e, &q, &k) : -1;
        if (r <= 0) break;
        ptest_buf_write(&o, q, k);
    }
    vgzfar_enc_free(e);
    return o;
}

/* Info-ZIP's deflate (dizip.h) over d[0, n), the window from zeros */
static ptest_buf iz_stream(const unsigned char *d, size_t n, const dizip_params *p)
{
    ptest_buf o = { 0 };
    mpull m = { d, n, 0 };
    dizip *e = dizip_new(p, n, NULL, mpull_fn, &m);
    for (;;) {
        const uint8_t *q;
        size_t k;
        int r = e ? dizip_more(e, &q, &k) : -1;
        if (r <= 0) break;
        ptest_buf_write(&o, q, k);
    }
    dizip_free(e);
    return o;
}

/* A: 40000 bytes of text where Far Cry's rule decides at five planted places, each a 4-byte match at d1 from p and a 5-byte
 * match at d2 from p + 1 (bytes no text has): (300, 20000) kept (d2 past 16384, 19700 farther), (100, 12000) replaced (d2
 * within 16384), (17000, 18600) kept (1600 farther), (17000, 18300) replaced (1300 farther), (5000, 30000) kept. */
/* (measured with this build when the test was written: the rule's stream of zg_far_text) */
#define ZG_FAR_N 5530
#define ZG_FAR_CRC 0xa7f3a183u
static void zg_far_text(unsigned char *d, size_t n)
{
    cf_text(d, n, 5);
    static const size_t PP[5] = { 36000, 38000, 39000, 39500, 37000 }, D1[5] = { 300, 100, 17000, 17000, 5000 },
                        D2[5] = { 20000, 12000, 18600, 18300, 30000 };
    for (int k = 0; k < 5; k++) {
        unsigned char *p = d + PP[k];
        p[0] = 0xA1; p[1] = (unsigned char)(0xB2 + k); p[2] = 0xC3; p[3] = 0xD4; p[4] = 0xE5; p[5] = 0xF6; p[6] = 0x87;
        unsigned char *a = p - D1[k], *b = p + 1 - D2[k];
        a[0] = p[0]; a[1] = p[1]; a[2] = p[2]; a[3] = p[3]; a[4] = 0x99;
        b[0] = p[1]; b[1] = p[2]; b[2] = p[3]; b[3] = p[4]; b[4] = p[5]; b[5] = 0x98;
    }
}

static void case_v13_zg(void)
{
    const vg_plugin *Z12 = vg_plugin_find("ZIP", 12), *Z13 = vg_plugin_find("ZIP", 13), *keep = P;
    CHECK(Z12 != NULL && Z13 != NULL && Z13->version == 13);
    if (!Z12 || !Z13) return;
    uint32_t keepv = V;
    char err[256] = "";
    const size_t NA = 40000;
    unsigned char *A = malloc(NA);
    zg_far_text(A, NA);
    /* Far Cry's rule: the stream with it is not zlib 1.0's; the rule at 1430 and at 1509 (the ends of the range the real
     * files allow) makes the same stream as at 1500; at 1700 (the 1600 case replaced) and at 1200 (the 1300 case kept)
     * others. Pinned: 1500 makes 40130 bytes, CRC-32 below (this build's; the real files are the oracle: Far Cry's
     * Carrier, Cooler and Training level1.pak, every member made again). */
    ptest_buf f0 = zfar_stream(A, NA, 0), f15 = zfar_stream(A, NA, 1500), f1430 = zfar_stream(A, NA, 1430), f1509 = zfar_stream(A, NA, 1509),
              f17 = zfar_stream(A, NA, 1700), f12 = zfar_stream(A, NA, 1200);
    CHECK(f15.n && (f0.n != f15.n || memcmp(f0.p, f15.p, f0.n) != 0));
    CHECK(f1430.n == f15.n && memcmp(f1430.p, f15.p, f15.n) == 0 && f1509.n == f15.n && memcmp(f1509.p, f15.p, f15.n) == 0);
    CHECK(f17.n != f15.n || memcmp(f17.p, f15.p, f15.n) != 0);
    CHECK(f12.n != f15.n || memcmp(f12.p, f15.p, f15.n) != 0);
    fprintf(stderr, "  zip13 Far Cry's rule: %zu bytes, CRC-32 %08x (zlib 1.0's: %zu bytes)\n", f15.n, (unsigned)crc_of(f15.p, f15.n), f0.n);
    CHECK(f15.n == ZG_FAR_N && crc_of(f15.p, f15.n) == ZG_FAR_CRC);
    /* the full window: a 20-byte string 32600 back (past Info-ZIP's 32506) is taken with max_dist 32768 and 32767 */
    const size_t NW = 70000;
    unsigned char *W = malloc(NW);
    zg_x = 7;
    for (size_t i = 0; i < NW; i++) W[i] = (unsigned char)zg_rnd();
    memcpy(W + 1000 + 32600, W + 1000, 20);
    dizip_params wz = { 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 258, 32 };
    wz.max_dist = 32768;
    dizip_params wz7 = wz, wzs = wz;
    wz7.max_dist = 32767; wzs.max_dist = 0;
    ptest_buf w8 = iz_stream(W, NW, &wz), w7 = iz_stream(W, NW, &wz7), ws = iz_stream(W, NW, &wzs);
    CHECK(w8.n && w8.n == w7.n && memcmp(w8.p, w7.p, w8.n) == 0 && (ws.n != w8.n || memcmp(ws.p, w8.p, w8.n) != 0));
    dizip_params bad = wz;
    bad.max_dist = 40000;
    CHECK(!dizip_makes(&bad));
    bad.max_dist = 32000;
    CHECK(!dizip_makes(&bad));
    /* Info-ZIP's level 6 with a 16 KiB literal buffer and DEFL_UNDETERM (Treehouse's): 32000 random letters (more than 16383
     * symbols, so the literal buffer cuts the blocks) ending in six bytes that occur twice before, 500 back followed by 'A'
     * and 1000 back followed by zeros: past the input's end DEFL_UNDETERM compares the window's zeros and takes the farther
     * one, where zlib and Info-ZIP without it take the nearer */
    const size_t NT = 32000;
    unsigned char *T = malloc(NT);
    zg_x = 13;
    for (size_t i = 0; i < NT; i++) T[i] = (unsigned char)('A' + zg_rnd() % 26);
    cf_text(T + 22000, 9000, 21);   /* (text, where level 5's chain of 32 and level 6's of 128 part) */
    /* (a 10-byte string 4000 back behind 200 strings "QBC", which share its first three bytes' hash at 14 bits only: Info-ZIP's
     * hash keeps 4 bits of the first byte at 14 bits and 5 at 15, and 'Q' is 'A' with bit 4 set; a chain of 128 does not
     * reach it at 14 bits) */
    memcpy(T + 1000, "ABCDEFGHIJ", 10);
    for (int k = 0; k < 200; k++) memcpy(T + 2000 + 4 * k, "QBC", 3);
    memcpy(T + 5000, "ABCDEFGHIJ", 10);
    static const unsigned char tail6[6] = { 0x80, 0x81, 0x82, 0x83, 0x84, 0x85 };
    memcpy(T + NT - 6, tail6, 6);
    memcpy(T + NT - 6 - 500, tail6, 6); T[NT - 500] = 'A';
    memcpy(T + NT - 6 - 1000, tail6, 6); memset(T + NT - 1000, 0, 3);
    dizip_params t6 = { 6, 15, 14, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, t6d = t6, t6l = t6;
    dizip_params t5 = { 5, 14, 14, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, t614 = t6;
    t614.hash_bits = 14;
    t6d.undeterm = 0; t6l.lit_bits = 15;
    ptest_buf t = iz_stream(T, NT, &t6);
    {
        ptest_buf td = iz_stream(T, NT, &t6d), tl = iz_stream(T, NT, &t6l), t5s = iz_stream(T, NT, &t5), t14 = iz_stream(T, NT, &t614);
        CHECK(t.n && (td.n != t.n || memcmp(td.p, t.p, t.n) != 0) && (tl.n != t.n || memcmp(tl.p, t.p, t.n) != 0) &&
              (t5s.n != t.n || memcmp(t5s.p, t.p, t.n) != 0) && (t14.n != t.n || memcmp(t14.p, t.p, t.n) != 0));
        free(td.p); free(tl.p); free(t5s.p); free(t14.p);
    }
    /* an archive: Far Cry's packer, the full window, Treehouse's setting, a stored member and a zlib member */
    ptest_buf z = deflated(A + 5000, 20000);
    zspec e[5] = { { "far.xml", 0, 8, 2, 20, 0, f15.p, f15.n, NA, -1, 0, 0 },
                   { "wide.xml", 0, 8, 0, 20, 0, w8.p, w8.n, NW, -1, 0, 0 },
                   { "hide.bai", 0, 8, 2, 20, 0, t.p, t.n, NT, -1, 0, 0 },
                   { "stored.txt", 0, 0, 0, 10, 0, A + 30000, 100, 100, -1, 0, 0 },
                   { "zlib.xml", 0, 8, 0, 20, 0, z.p, z.n, 20000, -1, 0, 0 } };
    uint32_t crcs[5] = { crc_of(A, NA), crc_of(W, NW), crc_of(T, NT), crc_of(A + 30000, 100), crc_of(A + 5000, 20000) };
    mk_crc = crcs;
    ptest_buf zz = mkzip(e, 5, 0, 0), co, re;
    mk_crc = NULL;
    P = Z13; V = 13;
    if (round_trip("zip13 Far Cry members", zz.p, zz.n, &co, &re, 120)) {
        rinfo ri;
        int rok = read_rinfo(&re, &ri);
        /* (since the ZIP 13 merge, arc-winrarzip's Info-ZIP far lazy rule, searched before Far Cry's packer, may make far.xml
         * first: the same far rule over Gailly's lazy deflate; either unit is exact, the round trip above proves it) */
        const int zf = rok && ri.s[0].kind == VGU_ZFAR;
        const int izf = rok && ri.s[0].kind == VGU_IZIP && re.p[ri.s[0].rec_at + 1] == 3;
        CHECK(rok && ri.ns == 4 && (zf || izf) && ri.s[1].kind == VGU_IZFW && ri.s[2].kind == VGU_IZIP && ri.s[3].kind == VGU_FAMILY);
        if (rok) fprintf(stderr, "  zip13 units: %d %d %d %d\n", (int)ri.s[0].kind, (int)ri.s[1].kind, (int)ri.s[2].kind, (int)ri.s[3].kind);
        if (rok) {
            /* the units: Far Cry's (version 1, level 9, windowBits 15, memLevel 9, cap 0, truncation, 1500 as two varint bytes);
             * the full window (32768: 3 varint bytes, the first 0x80); Treehouse's (body version 1: level 6, 15, 14, 1, 0, 0) */
            const unsigned char *u = re.p + ri.s[0].rec_at;
            if (izf) CHECK(u[0] == VGU_IZIP && u[1] == 3 && u[2] == 9);
            else CHECK(u[0] == VGU_ZFAR && u[1] == VGZFAR_VERSION && u[2] == 9 && u[3] == 15 && u[4] == 9 && u[5] == 0 && u[6] == 0 &&
                  u[7] == (1500 & 127 | 128) && u[8] == 1500 >> 7);
            u = re.p + ri.s[1].rec_at;
            CHECK(u[0] == VGU_IZFW && u[1] == 1 && u[10] == 0x82 && u[11] == 0x02 && u[12] == 32 && u[13] == 0x80 && u[14] == 0x80 && u[15] == 0x02);
            u = re.p + ri.s[2].rec_at;
            fprintf(stderr, "  zip13 Treehouse unit: %u %u %u %u %u %u %u %u\n", u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7]);
            CHECK(u[0] == VGU_IZIP && u[1] == DIZIP_VERSION && u[2] == 6 && u[3] == 15 && u[4] == 14 && u[5] == 1 && u[6] == 0 && u[7] == 0);
        }
        CHECK(memcmp(re.p + re.n - 40, "VGZIPR13", 8) == 0);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z13->record_kept && Z13->record_kept(&kr) == 0);
        kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z12->record_kept(&kr) == UINT64_MAX);
        fprintf(stderr, "  zip13 Far Cry members: %zu bytes; record %zu\n", zz.n, re.n);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
        void *en = Z12->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "not a ZIP 12 record"));
        if (en) Z12->encoder_close(en);
        /* relabelled ZIP 12: its kind 12 unit (or Info-ZIP body version 3 unit) refused */
        ptest_buf rb = { 0 };
        ptest_buf_write(&rb, re.p, re.n);
        memcpy(rb.p + rb.n - 40, "VGZIPR12", 8);
        cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, rb.p, rb.n);
        en = Z12->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, zf ? "unit of kind 12" : "body version 3"));
        if (en) Z12->encoder_close(en);
        free(rb.p);
        if (rok) {
            /* Far Cry's unit with farlazy 1200, and the full window's with 32506's neighbour 32600: other bytes; a farlazy of 0
             * and a memLevel of 10 refused when the encoder opens */
            for (int f = 0; f < 4; f++) {
                ptest_buf b2 = { 0 };
                ptest_buf_write(&b2, re.p, re.n);
                if (f == 0) { b2.p[ri.s[0].rec_at + 7] = 1200 & 127 | 128; b2.p[ri.s[0].rec_at + 8] = 1200 >> 7; }
                if (f == 1) { b2.p[ri.s[1].rec_at + 13] = 32600 & 127 | 128; b2.p[ri.s[1].rec_at + 14] = (32600 >> 7) & 127 | 128; b2.p[ri.s[1].rec_at + 15] = 32600 >> 14; }
                if (f == 2) b2.p[ri.s[0].rec_at + 4] = 10;
                if (f == 3) { b2.p[ri.s[0].rec_at + 7] = 128; b2.p[ri.s[0].rec_at + 8] = 0; }
                cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, b2.p, b2.n);
                en = Z13->encoder_open(&cr, &rr, err, sizeof err);
                int differs = en == NULL;
                if (en) {
                    unsigned char *o = malloc(zz.n);
                    differs = Z13->encode(en, 0, o, zz.n, err, sizeof err) != VG_OK || memcmp(o, zz.p, zz.n) != 0;
                    free(o);
                    Z13->encoder_close(en);
                }
                if (f < 2) CHECK(differs); else CHECK(en == NULL || differs);
                free(b2.p);
            }
        }
        rinfo_free(&ri);
        free(co.p); free(re.p);
    }
    P = Z12; V = 12;
    CHECK(expect_refusal("zip12 refuses Far Cry's streams", &zz, "no setting of the zlib family", 0));
    /* ZIP 12's own exact path under ZIP 13: a jar of Cloudflare's streams (java.util.zip), the window carried */
    {
        const size_t NJ = 40000, NB = 852;
        unsigned char *J = malloc(NJ);
        cf_text(J, NJ, 1);
        uint8_t *wa = malloc(VGZCF_WINDOW);
        ptest_buf a = cf_stream(J, NJ, 1, NULL, wa), b = cf_stream(J + 1000, NB, 1, wa, NULL);
        zspec j[2] = { { "it/A.class", 0, 8, 0x0808, 20, 0, a.p, a.n, NJ, -1, 0, 0 },
                       { "it/B.class", 0, 8, 0x0808, 20, 0, b.p, b.n, NB, -1, 0, 0 } };
        uint32_t jc[2] = { crc_of(J, NJ), crc_of(J + 1000, NB) };
        mk_crc = jc;
        ptest_buf jz = mkzip(j, 2, 0, 0), jco, jre;
        mk_crc = NULL;
        P = Z13; V = 13;
        if (round_trip("zip13 Cloudflare members (ZIP 12's path)", jz.p, jz.n, &jco, &jre, 40)) {
            rinfo ri;
            int rok = read_rinfo(&jre, &ri);
            CHECK(rok && ri.ns == 2 && ri.s[0].kind == VGU_CFZ && ri.s[1].kind == VGU_CFZ);
            if (rok) rinfo_free(&ri);
            free(jco.p); free(jre.p);
        }
        free(jz.p); free(a.p); free(b.p); free(wa); free(J);
    }
    free(zz.p); free(z.p); free(f0.p); free(f15.p); free(f1430.p); free(f1509.p); free(f17.p); free(f12.p);
    free(w8.p); free(w7.p); free(ws.p); free(t.p); free(A); free(W); free(T);
    P = keep; V = keepv;
}

/* ---- version 14 (arc-zipgame): PKZIP 2.50 for Win32's normal setting, one block ------------------------------------ */

/* the known-answer inputs (generated here and by the same code for the oracle runs) */
static uint32_t kg_x;
static unsigned kg_r(void) { kg_x = kg_x * 1103515245u + 12345u; return (kg_x >> 16) & 0x7FFF; }
static size_t kg_make(int which, uint8_t *b)
{
    static const char *Wd[] = { "the ", "help ", "topic ", "index ", "search ", "window ", "applet ", "frame ", "of ", "and ",
                                "java ", "class ", "string ", "\r\n", "contents ", "glossary ", "a ", "to " };
    size_t n = 0;
    kg_x = 12345u + (uint32_t)which * 7919u;
    if (which == 0) {
        while (n < 6000) { const char *w = Wd[kg_r() % 18]; while (*w && n < 6000) b[n++] = (uint8_t)*w++; }
    } else if (which == 1) {
        while (n < 9000) {
            if (n > 64 && kg_r() % 9 == 0) { size_t L = 3 + kg_r() % 20, D = 1 + kg_r() % (n < 4000 ? n : 4000);
                for (size_t i = 0; i < L && n < 9000; i++, n++) b[n] = b[n - D]; }
            else b[n++] = (uint8_t)(0xF0 | (kg_r() & 15));
        }
    } else if (which == 2) {
        static const uint8_t X[4] = { 0x07, 0x0b, 0x0d, 0x0f };
        unsigned cnt = 0x40;
        while (n + 7 <= 12000) {
            b[n++] = 0x54; b[n++] = 0x59; b[n++] = (uint8_t)(kg_r() % 5 ? 0x11 : 0x10); b[n++] = 0x00;
            b[n++] = (uint8_t)cnt; b[n++] = 0x10; b[n++] = X[kg_r() & 3];
            cnt = (cnt + 1 + (kg_r() % 3 == 0)) & 0xFF;
        }
    } else if (which == 3) {
        while (n < 7000) {
            unsigned t = kg_r() % 6;
            if (t == 0) { b[n++] = 0; b[n++] = 1; b[n++] = 0; b[n++] = (uint8_t)(kg_r() & 3); }
            else if (t == 1) { for (int i = 0; i < 3 + (int)(kg_r() % 5); i++) b[n++] = 0; }
            else if (t == 2) { const char *w = Wd[kg_r() % 18]; while (*w) b[n++] = (uint8_t)*w++; }
            else { b[n++] = (uint8_t)(kg_r() & 0xFF); b[n++] = (uint8_t)(0xB0 + kg_r() % 6); }
        }
    } else if (which == 4) {
        const char *t = "public interface IChunkedData { int getChunk(int i); void setListener(Object o); }\r\n";
        while (*t) b[n++] = (uint8_t)*t++;
    }
    return n;
}
static int hex_is(const uint8_t h[32], const char *x)
{
    for (int i = 0; i < 32; i++) { unsigned v; if (sscanf(x + 2 * i, "%2x", &v) != 1 || v != h[i]) return 0; }
    return 1;
}
/* (more known-answer inputs: kind 0 upper-case text, kind 1 short java-like lines) */
static uint32_t k2_x;
static unsigned k2_r(void) { k2_x = k2_x * 1103515245u + 12345u; return (k2_x >> 16) & 0x7FFF; }
static size_t k2_make(int kind, int seed, uint8_t *b)
{
    static const char *U[] = { "THE ", "HELP ", "TOPIC ", "INDEX ", "SEARCH ", "WINDOW ", "APPLET ", "FRAME ", "OF ", "AND ",
                               "2004 ", "1999 ", "42 ", "\r\n", "CONTENTS ", "GLOSSARY ", "A ", "TO " };
    static const char *J[] = { "public ", "void ", "int ", "String ", "get", "set", "Chunk", "Listener", "(", ")", "; ", "{ ", "} ",
                               "Object ", "data", "i", "o", "interface " };
    size_t n = 0;
    k2_x = 777u + (uint32_t)seed * 104729u + (uint32_t)kind * 31u;
    if (kind == 0) { while (n < 5000) { const char *w = U[k2_r() % 18]; while (*w && n < 5000) b[n++] = (uint8_t)*w++; } }
    else { size_t L = 90 + k2_r() % 120; while (n < L) { const char *w = J[k2_r() % 18]; while (*w && n < L) b[n++] = (uint8_t)*w++; } }
    return n;
}
static ptest_buf pk25_stream(const uint8_t *d, size_t n)
{
    ptest_buf o = { 0 };
    vgpk25_params p = { 0 };
    uint8_t *out = NULL; size_t on = 0; char err[160];
    if (vgpk25_encode(&p, d, n, &out, &on, err, sizeof err) == 1) { o.p = out; o.n = on; }
    return o;
}

static void case_v14(void)
{
    const vg_plugin *Z13 = vg_plugin_find("ZIP", 13), *Z14 = vg_plugin_find("ZIP", 14), *keep = P;
    CHECK(Z13 != NULL && Z14 != NULL && Z14->version == 14 && Z14->record_kept != NULL);
    if (!Z13 || !Z14) return;
    uint32_t keepv = V;
    char err[256] = "";
    /* known answers: PKZIP25.EXE's own streams (archive.org's pkzip-2.50, `PKZIP25 -add` under Wine, 31 December) for
     * crafted inputs: a text (dynamic), 16 high byte values with copies (binary, dynamic), a short text (the fixed codes) */
    static const char *KA[5] = { "d65873ac2c2e34ab81e34482d13863fbdfecbb962c833f60b9ba636530503000",
                                 "d857fca93c2739355093abc8c1d762b424d02676be85ee693aba429bfcff1669", NULL, NULL,
                                 "9064538e096ce89ab3fa427ba5da05d7dfd0904f34e8b893a9f90e96ab1a0fe7" };
    static const size_t KN[5] = { 1292, 3235, 0, 0, 77 };
    uint8_t *K[5]; size_t Kn[5]; ptest_buf Ks[5];
    for (int w = 0; w < 5; w++) {
        K[w] = malloc(16384); Kn[w] = kg_make(w, K[w]);
        Ks[w] = pk25_stream(K[w], Kn[w]);
        if (!KA[w]) continue;
        uint8_t h[32];
        vg_sha256_of(Ks[w].p, Ks[w].n, h);
        CHECK(Ks[w].n == KN[w] && hex_is(h, KA[w]));
        if (Ks[w].n != KN[w] || !hex_is(h, KA[w])) fprintf(stderr, "  zip14 known answer %d: %zu bytes, not PKZIP's\n", w, Ks[w].n);
        /* the stream inflates to its input */
        unsigned char *back = malloc(Kn[w]);
        z_stream zs; memset(&zs, 0, sizeof zs); inflateInit2(&zs, -15);
        zs.next_in = Ks[w].p; zs.avail_in = (uInt)Ks[w].n; zs.next_out = back; zs.avail_out = (uInt)Kn[w];
        CHECK(inflate(&zs, Z_FINISH) == Z_STREAM_END && zs.total_out == Kn[w] && memcmp(back, K[w], Kn[w]) == 0);
        inflateEnd(&zs); free(back);
    }
    /* more known answers: an upper-case text (a zero run of code lengths past 137, lazy matches), a 130-byte line that
     * takes the fixed codes though they cost 21 bits more, and one repeated phrase of 299 bytes (fixed codes) and of 300
     * (a dynamic block): under 300 bytes PKZIP 2.50 always takes the fixed codes, from 300 never */
    {
        static const struct { int kind, seed, rep; size_t n; const char *h; } KB[4] = {
            { 0, 0, 0, 1136, "7ebc323c18f89e134c64c15569c083c8a4be6b2ce8105ef427537ef562b38879" },
            { 1, 18, 0, 91, "e73537f501e26f83d7250ab20753b0f5eb40ca9c539dc96bcede329217de6456" },
            { 0, 0, 299, 23, "741f398708b608bf44804c435c9980f73f53dcbe3cdd0555c460f01d64afae17" },
            { 0, 0, 300, 35, "2d944478a03680b43ffa8755b55d15ee20b3273f98e025f4aaf3f37e1b5d0e8e" } };
        uint8_t *G = malloc(16384);
        for (int i = 0; i < 4; i++) {
            size_t gn;
            if (KB[i].rep) { const char *ph = "help topic index "; for (gn = 0; gn < (size_t)KB[i].rep; gn++) G[gn] = (uint8_t)ph[gn % 17]; }
            else gn = k2_make(KB[i].kind, KB[i].seed, G);
            ptest_buf g = pk25_stream(G, gn);
            uint8_t h[32];
            vg_sha256_of(g.p, g.n, h);
            CHECK(g.n == KB[i].n && hex_is(h, KB[i].h));
            if (g.n != KB[i].n || !hex_is(h, KB[i].h)) fprintf(stderr, "  zip14 known answer B%d: %zu bytes, not PKZIP's\n", i, g.n);
            if (i >= 2) CHECK(g.n && (g.p[0] & 7) == (i == 2 ? 3 : 5));
            free(g.p);
        }
        free(G);
    }
    /* the fixed codes for the short text (block type 1) and dynamic ones for the others */
    CHECK(Ks[4].n && (Ks[4].p[0] & 7) == 3 && Ks[0].n && (Ks[0].p[0] & 7) == 5);
    /* another encoder's stream is not PKZIP's: zlib's level 6 for the binary input */
    ptest_buf zk1 = deflated(K[1], Kn[1]);
    CHECK(zk1.n && (zk1.n != Ks[1].n || memcmp(zk1.p, Ks[1].p, zk1.n) != 0));
    /* refused by the encoder: an empty input and a stream of more than one block (300 KB of 16 byte values) */
    {
        vgpk25_params p = { 0 }, bad = { 1 };
        uint8_t *o = NULL; size_t on = 0; char why[160] = "";
        CHECK(vgpk25_encode(&p, K[0], 0, &o, &on, why, sizeof why) == 0);
        const size_t NB = 300000;
        uint8_t *B = malloc(NB);
        zg_x = 11;
        for (size_t i = 0; i < NB; i++) B[i] = (uint8_t)(0xF0 | (zg_rnd() & 15));
        CHECK(vgpk25_encode(&p, B, NB, &o, &on, why, sizeof why) == 0 && strstr(why, "more than one block"));
        CHECK(!vgpk25_valid(&bad) && vgpk25_encode(&bad, K[0], Kn[0], &o, &on, why, sizeof why) == 0);
        free(B);
    }
    /* an inherited ZIP 13 path (arc-zipgame's): Info-ZIP's deflate with the full window (unit kind 13) */
    const size_t NW = 70000;
    unsigned char *W = malloc(NW);
    zg_x = 7;
    for (size_t i = 0; i < NW; i++) W[i] = (unsigned char)zg_rnd();
    memcpy(W + 1000 + 32600, W + 1000, 20);
    dizip_params wz = { 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 258, 32 };
    wz.max_dist = 32768;
    ptest_buf w8 = iz_stream(W, NW, &wz);
    /* the archive: PKZIP's three streams (made by 2.5), the full window, a stored member and a zlib member */
    ptest_buf z = deflated(K[0], 3000);
    zspec e[6] = { { "text.txt", 0, 8, 0, 25, 0x20, Ks[0].p, Ks[0].n, Kn[0], -1, 0, 0 },
                   { "bin.dat", 0, 8, 0, 25, 0x20, Ks[1].p, Ks[1].n, Kn[1], -1, 0, 0 },
                   { "IChunkedData.class", 0, 8, 0, 25, 0x20, Ks[4].p, Ks[4].n, Kn[4], -1, 0, 0 },
                   { "wide.xml", 0, 8, 0, 20, 0, w8.p, w8.n, NW, -1, 0, 0 },
                   { "stored.txt", 0, 0, 0, 10, 0, K[0] + 100, 100, 100, -1, 0, 0 },
                   { "zlib.txt", 0, 8, 0, 20, 0, z.p, z.n, 3000, -1, 0, 0 } };
    uint32_t crcs[6] = { crc_of(K[0], Kn[0]), crc_of(K[1], Kn[1]), crc_of(K[4], Kn[4]), crc_of(W, NW), crc_of(K[0] + 100, 100), crc_of(K[0], 3000) };
    mk_crc = crcs;
    ptest_buf zz = mkzip(e, 6, 0, 0), co, re;
    mk_crc = NULL;
    P = Z14; V = 14;
    if (round_trip("zip14 PKZIP 2.50 members", zz.p, zz.n, &co, &re, 120)) {
        rinfo ri;
        int rok = read_rinfo(&re, &ri);
        /* (the short text's fixed-code stream is also zlib's: the family, searched first, makes it) */
        CHECK(rok && ri.ns == 5 && ri.s[0].kind == VGU_PK25 && ri.s[1].kind == VGU_PK25 && ri.s[2].kind == VGU_FAMILY &&
              ri.s[3].kind == VGU_IZFW && ri.s[4].kind == VGU_FAMILY && ri.pk == 2);
        if (rok) {
            const unsigned char *u = re.p + ri.s[1].rec_at;
            /* kind 15: version 1, setting 0, 9000 (two varint bytes), the stream's size */
            CHECK(u[0] == VGU_PK25 && u[1] == VGPK25_VERSION && u[2] == 0 && u[3] == (9000 & 127 | 128) && u[4] == 9000 >> 7);
            fprintf(stderr, "  zip14 units: %d %d %d %d %d\n", (int)ri.s[0].kind, (int)ri.s[1].kind, (int)ri.s[2].kind, (int)ri.s[3].kind, (int)ri.s[4].kind);
        }
        CHECK(memcmp(re.p + re.n - 40, "VGZIPR14", 8) == 0);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z14->record_kept(&kr) == 0);
        kr = ptest_reader(&km, re.p, re.n);
        CHECK(Z13->record_kept(&kr) == UINT64_MAX);
        fprintf(stderr, "  zip14 PKZIP 2.50 members: %zu bytes; record %zu\n", zz.n, re.n);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, re.p, re.n);
        void *en = Z13->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "not a ZIP 13 record"));
        if (en) Z13->encoder_close(en);
        /* relabelled ZIP 13: its kind 15 units refused */
        ptest_buf rb = { 0 };
        ptest_buf_write(&rb, re.p, re.n);
        memcpy(rb.p + rb.n - 40, "VGZIPR13", 8);
        cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, rb.p, rb.n);
        en = Z13->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "unit of kind 15"));
        if (en) Z13->encoder_close(en);
        free(rb.p);
        /* a kind 15 unit of another version or setting: refused */
        if (rok) {
            ptest_buf rv = { 0 };
            ptest_buf_write(&rv, re.p, re.n);
            rv.p[ri.s[1].rec_at + 1] = 2;
            cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, rv.p, rv.n);
            en = Z14->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "PKZIP 2.50 unit of version 2"));
            if (en) Z14->encoder_close(en);
            rv.p[ri.s[1].rec_at + 1] = 1; rv.p[ri.s[1].rec_at + 2] = 1;
            cr = ptest_reader(&cm, co.p, co.n); rr = ptest_reader(&rm, rv.p, rv.n);
            en = Z14->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "setting this build does not make"));
            if (en) Z14->encoder_close(en);
            free(rv.p);
        }
        rinfo_free(&ri);
        free(co.p); free(re.p);
    }
    /* ZIP 13 refuses the archive: no encoder of its makes PKZIP's streams */
    P = Z13; V = 13;
    CHECK(expect_refusal("zip13 PKZIP 2.50 members", &zz, "no setting of the zlib family", 0));
    /* ZIP 14 refuses a stream no encoder makes (the text as fixed literals, no match), naming PKZIP's setting as tried */
    {
        bw *w = calloc(1, sizeof *w);
        char txt[2001]; memcpy(txt, K[0], 2000); txt[2000] = 0;
        fixed_string(w, txt);
        zspec e1[1] = { { "lit.txt", 0, 8, 0, 25, 0x20, w->p, w->n, 2000, -1, 0, 0 } };
        uint32_t c1[1] = { crc_of(K[0], 2000) };
        mk_crc = c1;
        ptest_buf zl = mkzip(e1, 1, 0, 0);
        mk_crc = NULL;
        P = Z14; V = 14;
        CHECK(expect_refusal("zip14 literals only", &zl, "no setting of the zlib family makes this stream again", 0));
        free(zl.p); free(w);
    }
    P = keep; V = keepv;
    for (int w = 0; w < 5; w++) { free(K[w]); free(Ks[w].p); }
    free(zk1.p); free(W); free(w8.p); free(z.p); free(zz.p);
}

int main(int argc, char **argv)
{
    const char *tmp = getenv("TMPDIR");
    snprintf(dir, sizeof dir, "%s/vgfs_ptest_zip.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(dir)) { perror(dir); return 2; }
    make_sources();
    fprintf(stderr, "zlib %s (the family was checked with %s)\n", zlibVersion(), VGZ_ZLIB_CHECKED);
    if (getenv("ZIP_REAL_ONLY")) {
        /* (arc-zipmakers: the real archives named on the command line alone, under version ZIP_REAL_ONLY) */
        V = (uint32_t)atoi(getenv("ZIP_REAL_ONLY"));
        P = vg_plugin_find("ZIP", V);
        CHECK(P != NULL);
        for (int i = 1; P && i < argc; ++i) real_zip(argv[i]);
        if (!getenv("ZIP_KEEP")) sh("rm -rf '%s'", dir);
        return PTEST_DONE();
    }
    if (getenv("ZIP_ONLY_V14")) {
        /* (arc-zipgame: version 14's cases alone, for mutation runs: 5's, 8's, 10's and 11's again under it, then its own,
         * which carry an inherited ZIP 13 member through it too) */
        zv5 = 14;
        case_damaged5(); case_empty5(); case_inherited5();
        zv5 = 5;
        case_v8(14);
        case_v10(14);
        zv11 = 14; case_v11(); zv11 = 11;
        case_v14();
        if (!getenv("ZIP_KEEP")) sh("rm -rf '%s'", dir);
        return PTEST_DONE();
    }
    if (getenv("ZIP_ONLY_V13")) {
        /* (arc-winrarzip: version 13's cases alone, for mutation runs: 5's, 8's, 10's and 11's again under it, then its own,
         * which carry a Cloudflare member through it too) */
        zv5 = 13;
        case_damaged5(); case_empty5(); case_inherited5();
        zv5 = 5;
        case_v8(13);
        case_v10(13);
        zv11 = 13; case_v11(); zv11 = 11;
        case_v13();
        case_v13_far();
        case_v13_back();
        case_v13_zg();
        if (!getenv("ZIP_KEEP")) sh("rm -rf '%s'", dir);
        return PTEST_DONE();
    }
    if (getenv("ZIP_ONLY_V12")) {
        /* (arc-zipmakers2: version 12's cases alone, for mutation runs: 5's, 8's, 10's and 11's again under it, then its own) */
        zv5 = 12;
        case_damaged5(); case_empty5(); case_inherited5();
        zv5 = 5;
        case_v8(12);
        case_v10(12);
        zv11 = 12; case_v11(); zv11 = 11;
        case_v12();
        if (!getenv("ZIP_KEEP")) sh("rm -rf '%s'", dir);
        return PTEST_DONE();
    }
    if (getenv("ZIP_ONLY_V11")) {
        /* (arc-zipmakers: version 11's cases alone, for mutation runs: 5's, 8's and 10's again under it, then its own) */
        zv5 = 11;
        case_damaged5(); case_empty5(); case_inherited5();
        zv5 = 5;
        case_v8(11);
        case_v10(11);
        case_v11();
        if (!getenv("ZIP_KEEP")) sh("rm -rf '%s'", dir);
        return PTEST_DONE();
    }
    if (getenv("ZIP_ONLY_V10")) {
        /* (arc-oldzip: version 10's cases alone, for mutation runs: 5's, 8's and 9's again under it, then its own) */
        zv5 = 10;
        case_damaged5(); case_empty5(); case_inherited5();
        zv5 = 5;
        case_v8(10);
        case_v10(10);
        if (!getenv("ZIP_KEEP")) sh("rm -rf '%s'", dir);
        return PTEST_DONE();
    }
    /* (ZIP_ONLY_V4: version 4's and 5's cases alone, for mutation runs; ZIP_ONLY_V5: version 5's alone) */
    int only6 = getenv("ZIP_ONLY_V6") != NULL;
    int only5 = getenv("ZIP_ONLY_V5") != NULL || only6;
    for (V = 1; V <= 2 && !getenv("ZIP_ONLY_FAMILY") && !getenv("ZIP_ONLY_V4") && !only5; ++V) {
        P = vg_plugin_find("ZIP", V);
        CHECK(P != NULL && P->version == V);
        if (!P) return PTEST_DONE();
        fprintf(stderr, "ZIP %u\n", V);
        case_recognition();
        case_disk1();
        suite();
    }
    V = 2;
    P = vg_plugin_find("ZIP", 2);
    if (!getenv("ZIP_ONLY_V4") && !only5) {
        fprintf(stderr, "ZIP 2: the zlib family\n");
        family_python();
        family_cases();
        family_refusals();
    }
    if (!only5) {
        fprintf(stderr, "ZIP 3: raw streams\n");
        case_raw3();
        fprintf(stderr, "ZIP 3: members it cannot read\n");
        case_opaque3();
        fprintf(stderr, "ZIP 4: archives without encrypted members\n");
    }
    V = 4;
    P = vg_plugin_find("ZIP", 4);
    CHECK(P != NULL);
    if (P && !only5) {
        tool_archive("zip9", "zip -q -9 -r -y", 1, "");
        tool_archive("7z", "7z a -tzip -mx9 -snl", 1, "");
        tool_archive("python", "python3 -I -c 'import os,sys,zipfile; z=zipfile.ZipFile(sys.argv[1],\"w\",zipfile.ZIP_DEFLATED,compresslevel=6); "
                     "[z.write(os.path.join(d,f)) for d,_,fs in sorted(os.walk(sys.argv[2])) for f in sorted(fs)]; z.close()'", -1, "");
        case_recognition();
        case_disk1();
    }
    if (!only5) {
        fprintf(stderr, "ZIP 4: ZipCrypto (Savage XR)\n");
        case_zipcrypto4();
        fprintf(stderr, "ZIP 4: CryEngine 2's method 6 (Crysis Warhead)\n");
        case_cry2_4();
    }
    if (!only6) {
        fprintf(stderr, "ZIP 5: damaged members kept as shipped\n");
        case_damaged5();
        fprintf(stderr, "ZIP 5: exact encoders only\n");
        case_exact5();
        fprintf(stderr, "ZIP 5: empty members with no compressed bytes\n");
        case_empty5();
        fprintf(stderr, "ZIP 5: every exact path of versions 1 to 4\n");
        case_inherited5();
    }
    /* ZIP 6: version 5's cases again, then its own */
    zv5 = 6;
    fprintf(stderr, "ZIP 6: damaged members kept as shipped\n");
    case_damaged5();
    fprintf(stderr, "ZIP 6: empty members with no compressed bytes\n");
    case_empty5();
    fprintf(stderr, "ZIP 6: every exact path of versions 1 to 5\n");
    case_inherited5();
    zv5 = 5;
    fprintf(stderr, "ZIP 6: 7-Zip's Deflate\n");
    case_7zip6();
    /* ZIP 8: version 5's cases again (every exact path of versions 5 to 7), then its own */
    zv5 = 8;
    fprintf(stderr, "ZIP 8: damaged members kept as shipped\n");
    case_damaged5();
    fprintf(stderr, "ZIP 8: empty members with no compressed bytes\n");
    case_empty5();
    fprintf(stderr, "ZIP 8: every exact path of versions 1 to 7\n");
    case_inherited5();
    zv5 = 5;
    fprintf(stderr, "ZIP 8: Go's and Info-ZIP's deflate\n");
    case_v8(8);
    /* ZIP 9: version 5's and 8's cases again (every exact path of versions 5 to 8), then its own */
    zv5 = 9;
    fprintf(stderr, "ZIP 9: damaged members kept as shipped\n");
    case_damaged5();
    fprintf(stderr, "ZIP 9: empty members with no compressed bytes\n");
    case_empty5();
    fprintf(stderr, "ZIP 9: every exact path of versions 1 to 8\n");
    case_inherited5();
    zv5 = 5;
    fprintf(stderr, "ZIP 9: Go's and Info-ZIP's deflate, as version 8\n");
    case_v8(9);
    fprintf(stderr, "ZIP 9: Microsoft's deflate (Excel's workbooks)\n");
    case_v9();
    /* ZIP 10: version 5's, 8's and 9's cases again (every exact path of versions 5 to 9), then its own */
    zv5 = 10;
    fprintf(stderr, "ZIP 10: damaged members kept as shipped\n");
    case_damaged5();
    fprintf(stderr, "ZIP 10: empty members with no compressed bytes\n");
    case_empty5();
    fprintf(stderr, "ZIP 10: every exact path of versions 1 to 9\n");
    case_inherited5();
    zv5 = 5;
    fprintf(stderr, "ZIP 10: Go's and Info-ZIP's deflate, as version 8\n");
    case_v8(10);
    fprintf(stderr, "ZIP 10: WinZip's deflate, the window carried\n");
    case_v10(10);
    /* ZIP 11 (arc-zipmakers): version 5's, 8's and 10's cases again (every exact path of versions 5 to 10), then its own */
    zv5 = 11;
    fprintf(stderr, "ZIP 11: damaged members kept as shipped\n");
    case_damaged5();
    fprintf(stderr, "ZIP 11: empty members with no compressed bytes\n");
    case_empty5();
    fprintf(stderr, "ZIP 11: every exact path of versions 1 to 10\n");
    case_inherited5();
    zv5 = 5;
    fprintf(stderr, "ZIP 11: Go's and Info-ZIP's deflate, as version 8\n");
    case_v8(11);
    fprintf(stderr, "ZIP 11: WinZip's deflate, the window carried, as version 10\n");
    case_v10(11);
    fprintf(stderr, "ZIP 11: miniz's tdefl\n");
    case_v11();
    /* ZIP 12 (arc-zipmakers2): version 5's, 8's, 10's and 11's cases again (every exact path of versions 5 to 11), then its own */
    zv5 = 12;
    fprintf(stderr, "ZIP 12: damaged members kept as shipped\n");
    case_damaged5();
    fprintf(stderr, "ZIP 12: empty members with no compressed bytes\n");
    case_empty5();
    fprintf(stderr, "ZIP 12: every exact path of versions 1 to 11\n");
    case_inherited5();
    zv5 = 5;
    fprintf(stderr, "ZIP 12: Go's and Info-ZIP's deflate, as version 8\n");
    case_v8(12);
    fprintf(stderr, "ZIP 12: WinZip's deflate, the window carried, as version 10\n");
    case_v10(12);
    fprintf(stderr, "ZIP 12: miniz's tdefl, as version 11\n");
    zv11 = 12; case_v11(); zv11 = 11;
    fprintf(stderr, "ZIP 12: Cloudflare's zlib\n");
    case_v12();
    fprintf(stderr, "ZIP 13: DotNetZip (the family's engines 4 and 5, segments compressed apart)\n");
    case_v13();
    case_v13_far();
    case_v13_back();
    case_v13_zg();
    case_v14();
    V = 2;
    P = vg_plugin_find("ZIP", 2);
    if (!getenv("ZIP_NO_BIG") && !getenv("ZIP_ONLY_V4") && !only5) family_big();
    /* real archives under versions 1 and 2, or (ZIP_REAL_V=3) under version 3 only (archives 1 and 2 refuse) */
    const char *rv = getenv("ZIP_REAL_V");
    for (int i = 1; i < argc; ++i)
        for (V = rv ? (uint32_t)atoi(rv) : 1; V <= (rv ? (uint32_t)atoi(rv) : 2); ++V) { P = vg_plugin_find("ZIP", V); real_zip(argv[i]); }
    if (!getenv("ZIP_KEEP")) sh("rm -rf '%s'", dir);
    return PTEST_DONE();
}
