/* test_dmodel.c - the model unit (dmodel.h): any deflate stream made again from its content and a small correction.
 *
 * Streams come from zlib at odd settings (through vgm_make directly: the family would take them through units) and from
 * a hand-made encoder here that decides nothing as zlib does: random block splits, random lazy and short-match choices,
 * far and non-nearest distances, stored, fixed and dynamic blocks, Huffman lengths from another builder, headers
 * serialized without zlib's run-lengths or with every code counted, length 258 as code 284 + 31, padding bits that are
 * not zero. Each must become a model unit through vgu_decode and be made again bit for bit, whole and in random ranges
 * (long ones across segments); damaged and cut records are refused or rebuild other bytes, never crash.
 *
 * Real files on the command line (a ZIP, a DCX, a raw deflate stream as "raw:path"): each deflate stream in them is
 * decoded as a unit, and the report gives per kind the streams, their bytes and their record bytes, and the decode and
 * rebuild speeds. */
#include "ptest.h"
#include "deflate.h"
#include "dmodel.h"
#include "zfamily.h"

#include <time.h>
#include <zlib.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

static uint64_t rs = 0x2545F4914F6CDD1Dull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* text-like data with repeats near and far, some noise */
static void gen(unsigned char *p, size_t n, uint64_t seed)
{
    static const char *const w[] = { "model ", "deflate ", "stream ", "the ", "of ", "block ", "\r\n", "match ", "0123", "zz" };
    uint64_t x = seed | 1;
    for (size_t i = 0; i < n;) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        int k = (int)(x % 100);
        if (k < 60) for (const char *s = w[(x >> 20) % 10]; *s && i < n; s++) p[i++] = (unsigned char)*s;
        else if (k < 90 && i > 300) {
            size_t d = 1 + (x >> 24) % (i < 40000 ? i : 40000), l = 3 + (x >> 40) % 60;
            for (size_t j = 0; j < l && i < n; j++, i++) p[i] = p[i - d];
        } else p[i++] = (unsigned char)(x >> 33);
    }
}

/* ---- a hand-made deflate encoder ---------------------------------------------------------------------------------- */

typedef struct bw { unsigned char *p; size_t n, cap; uint64_t acc; int nacc; } bw;
static void bw_put(bw *b, uint32_t v, int k)
{
    b->acc |= (uint64_t)v << b->nacc;
    b->nacc += k;
    while (b->nacc >= 8) {
        if (b->n == b->cap) { b->cap = b->cap ? b->cap * 2 : 65536; b->p = realloc(b->p, b->cap); }
        b->p[b->n++] = (unsigned char)b->acc;
        b->acc >>= 8;
        b->nacc -= 8;
    }
}
static int bw_room(const bw *b) { return (8 - b->nacc) & 7; }

static const uint16_t LB[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t LX[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t DB[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t DX[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
static const uint8_t ORD[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
static int lsym(int L) { int s = 28; while (LB[s] > L) s--; return s; }
static int dsym(int D) { int s = 29; while (DB[s] > D) s--; return s; }

static void canon(const uint8_t *len, int n, uint16_t *code)
{
    int cnt[16] = { 0 }, next[16];
    for (int i = 0; i < n; i++) cnt[len[i]]++;
    cnt[0] = 0;
    int c = 0;
    for (int l = 1; l < 16; l++) { c = (c + cnt[l - 1]) << 1; next[l] = c; }
    for (int i = 0; i < n; i++) if (len[i]) { int v = next[len[i]]++, r = 0; for (int k = 0; k < len[i]; k++) { r = r << 1 | (v & 1); v >>= 1; } code[i] = (uint16_t)r; }
}

/* lengths not zlib's: ceil(log2(total / f)) + a random 0..1, at most 15 (Kraft holds: never over 1) */
static void odd_lengths(const uint32_t *f, int n, uint8_t *len, int min_used)
{
    uint64_t tot = 0;
    int used = 0;
    for (int i = 0; i < n; i++) { tot += f[i]; used += f[i] != 0; }
    for (int i = 0; i < n; i++) {
        if (!f[i]) { len[i] = 0; continue; }
        int l = 1;
        while (l < 15 && ((uint64_t)f[i] << l) < tot) l++;
        l += (int)(rnd() % 2);
        len[i] = (uint8_t)(l > 15 ? 15 : l);
    }
    /* deflate wants at least min_used codes: give unused ones length 15 */
    for (int i = 0; i < n && used < min_used; i++) if (!len[i]) { len[i] = 15; used++; }
}

typedef struct tok { int L, D; unsigned char b; } tok;

/* one block of tokens t[0, nt) */
static void emit_block(bw *o, const tok *t, int nt, const unsigned char *data, size_t c0, size_t c1, int final, int type,
                       int style)
{
    bw_put(o, (uint32_t)final, 1);
    bw_put(o, (uint32_t)type, 2);
    if (type == 0) {
        int pad = bw_room(o);
        bw_put(o, style & 1 ? (uint32_t)(rnd() & ((1u << pad) - 1)) : 0, pad);
        uint32_t len = (uint32_t)(c1 - c0);
        bw_put(o, len, 16);
        bw_put(o, ~len & 0xffff, 16);
        for (size_t i = c0; i < c1; i++) bw_put(o, data[i], 8);
        return;
    }
    uint8_t ll[288] = { 0 }, dl[30] = { 0 };
    uint16_t lc[288], dc[30];
    if (type == 1) {
        for (int i = 0; i < 288; i++) ll[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        memset(dl, 5, 30);
    } else {
        uint32_t lf[286] = { 0 }, df[30] = { 0 };
        for (int i = 0; i < nt; i++) {
            if (!t[i].L) lf[t[i].b]++;
            else { lf[257 + (t[i].L == 258 && (style & 2) ? 27 : lsym(t[i].L))]++; df[dsym(t[i].D)]++; }
        }
        lf[256] = 1;
        odd_lengths(lf, 286, ll, 2);
        odd_lengths(df, 30, dl, 1);
        int hlit = 286, hdist = 30;
        if (!(style & 4)) { while (hlit > 257 && !ll[hlit - 1]) hlit--; while (hdist > 1 && !dl[hdist - 1]) hdist--; }
        uint8_t all[316];
        memcpy(all, ll, (size_t)hlit);
        memcpy(all + hlit, dl, (size_t)hdist);
        /* code-length symbols: plain lengths, or zero runs only (style 8) */
        int syms[316], ext[316], ns = 0, total = hlit + hdist;
        for (int i = 0; i < total;) {
            if ((style & 8) && all[i] == 0) {
                int r = 1;
                while (i + r < total && all[i + r] == 0 && r < 138) r++;
                if (r >= 11) { syms[ns] = 18; ext[ns++] = r - 11; i += r; continue; }
                if (r >= 3) { syms[ns] = 17; ext[ns++] = r - 3; i += r; continue; }
            }
            syms[ns] = all[i]; ext[ns++] = 0; i++;
        }
        uint8_t cl[19];
        for (int i = 0; i < 19; i++) cl[i] = 5;
        uint16_t cc[19];
        canon(cl, 19, cc);
        bw_put(o, (uint32_t)(hlit - 257), 5);
        bw_put(o, (uint32_t)(hdist - 1), 5);
        bw_put(o, 19 - 4, 4);
        for (int i = 0; i < 19; i++) bw_put(o, cl[ORD[i]], 3);
        for (int i = 0; i < ns; i++) {
            bw_put(o, cc[syms[i]], cl[syms[i]]);
            if (syms[i] == 17) bw_put(o, (uint32_t)ext[i], 3);
            if (syms[i] == 18) bw_put(o, (uint32_t)ext[i], 7);
        }
    }
    canon(ll, 288, lc);
    canon(dl, 30, dc);
    for (int i = 0; i < nt; i++) {
        if (!t[i].L) { bw_put(o, lc[t[i].b], ll[t[i].b]); continue; }
        int s = t[i].L == 258 && (style & 2) ? 27 : lsym(t[i].L), d = dsym(t[i].D);
        bw_put(o, lc[257 + s], ll[257 + s]);
        bw_put(o, (uint32_t)(t[i].L - LB[s]), LX[s]);
        bw_put(o, dc[d], dl[d]);
        bw_put(o, (uint32_t)(t[i].D - DB[d]), DX[d]);
    }
    bw_put(o, lc[256], ll[256]);
}

/* the longest match at i (any distance up to 32768, the nearest of the longest; a random one of the matching when far) */
static void find(const unsigned char *d, size_t i, size_t n, int far, int *L, int *D)
{
    *L = 0; *D = 0;
    size_t maxl = n - i < 258 ? n - i : 258;
    if (maxl < 3) return;
    size_t lo = i > 32768 ? i - 32768 : 0;
    int seenk = 0;
    for (size_t q = i; q-- > lo;) {
        if (d[q] != d[i] || d[q + 1] != d[i + 1] || d[q + 2] != d[i + 2]) continue;
        size_t l = 3;
        while (l < maxl && d[q + l] == d[i + l]) l++;
        if ((int)l > *L || (far && (int)l == *L && rnd() % (++seenk + 1) == 0)) { *L = (int)l; *D = (int)(i - q); }
        if (l == maxl && !far) break;
        if (i - q > 6000 && !far) break;
    }
}

/* A stream of data[0, n) by the hand-made encoder. style bits: 1 noisy padding, 2 length 258 as 284+31, 4 every code
 * counted, 8 zero runs only, 16 dynamic only, 32 non-nearest distances, 64 random shorter matches and lazy literals */
static size_t handmade(const unsigned char *data, size_t n, int style, unsigned char **out)
{
    bw o = { 0 };
    tok *t = malloc((n + 1) * sizeof *t);
    size_t c0 = 0, i = 0;
    int nt = 0, first = 1;
    while (i < n || first) {
        first = 0;
        size_t bend = i + 500 + rnd() % 40000;
        if (bend > n) bend = n;
        int type = style & 16 ? 2 : (int)(rnd() % 6 == 0 ? 0 : rnd() % 5 == 0 ? 1 : 2);
        if (type == 0 && bend - i > 65535) bend = i + 65535;
        nt = 0;
        c0 = i;
        if (type != 0) {
            while (i < bend) {
                int L, D;
                find(data, i, n, style & 32, &L, &D);
                if (L >= 3 && (style & 64) && rnd() % 5 == 0) L = 3 + (int)(rnd() % (unsigned)(L - 2));
                if (L >= 3 && (style & 64) && rnd() % 9 == 0) L = 0;
                if (L >= 3) { t[nt].L = L; t[nt].D = D; nt++; i += (size_t)L; }
                else { t[nt].L = 0; t[nt].b = data[i]; nt++; i++; }
            }
        } else {
            i = bend;
        }
        emit_block(&o, t, nt, data, c0, i, i >= n, type, style);
    }
    int pad = bw_room(&o);
    bw_put(&o, style & 1 ? (uint32_t)(rnd() & ((1u << pad) - 1)) : 0, pad);
    free(t);
    *out = o.p;
    return o.n;
}

static size_t zmake(const unsigned char *in, size_t n, int lv, int w, int m, int st, int flush_every, unsigned char *out, size_t cap)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (deflateInit2(&z, lv, Z_DEFLATED, -w, m, st) != Z_OK) return 0;
    z.next_out = out; z.avail_out = (uInt)cap;
    size_t at = 0;
    while (at < n) {
        size_t k = flush_every ? (size_t)flush_every : 9973;
        if (k > n - at) k = n - at;
        z.next_in = (Bytef *)(in + at); z.avail_in = (uInt)k; at += k;
        deflate(&z, flush_every ? Z_SYNC_FLUSH : Z_NO_FLUSH);
    }
    while (deflate(&z, Z_FINISH) == Z_OK) {}
    size_t o = z.total_out;
    deflateEnd(&z);
    return o;
}

/* ---- units ---------------------------------------------------------------------------------------------------------- */

typedef struct unitr { ptest_buf c, r; vgu_decode_result res; } unitr;

static int udecode(const unsigned char *s, size_t sn, size_t usize, const unsigned char *hist, size_t nh, vgz_search *S, unitr *u, char *err)
{
    memset(u, 0, sizeof *u);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, s, sn);
    vg_writer cw = ptest_writer(&u->c), rw = ptest_writer(&u->r);
    vgu_decode_args a = { &r, 0, sn, usize, hist, nh, &cw, &rw, 0, NULL, NULL, S, NULL, NULL };
    err[0] = 0;
    return vgu_decode(&a, &u->res, err, 512) == VG_OK;
}

/* encodes the unit back whole and in random ranges: 1 when every byte is the stream's */
static vgu_cursor *shared;   /* (real files: one cursor for all of a file's units, as an encoder keeps one) */

static int uencode(const unitr *u, const unsigned char *rec, size_t rn, const unsigned char *s, size_t sn, const unsigned char *hist,
                   size_t nh, int ranges, double *secs, char *err)
{
    ptest_buf c2 = { 0 };
    if (nh) ptest_buf_write(&c2, hist, nh);
    if (u->c.n) ptest_buf_write(&c2, u->c.p, u->c.n);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c2.p ? c2.p : (unsigned char *)"", c2.n), rr = ptest_reader(&rm, rec, rn);
    vgu_cursor *c = shared ? shared : vgu_cursor_new();
    vgu_unit x = { 0, rn, nh, u->c.n, nh, sn, u->res.used, NULL, 0 };
    unsigned char *o = malloc(sn + 1);
    err[0] = 0;
    double t0 = now();
    int ok = vgu_check(c, &rr, 0, rn, err, 512) == VG_OK && vgu_cursor_open(c, &cr, &rr, &x, err, 512) == VG_OK &&
             vgu_cursor_read(c, 0, o, sn, err, 512) == VG_OK && memcmp(o, s, sn) == 0;
    if (secs) *secs = now() - t0;
    for (int i = 0; ok && i < ranges; i++) {
        size_t at = sn ? (size_t)(rnd() % sn) : 0, k = (size_t)(rnd() % 70000) + 1;
        if (k > sn - at) k = sn - at;
        ok = vgu_cursor_read(c, at, o, k, err, 512) == VG_OK && memcmp(o, s + at, k) == 0;
    }
    if (!shared) vgu_cursor_free(c);
    free(o);
    free(c2.p);
    return ok;
}

static void ufree(unitr *u) { free(u->c.p); free(u->r.p); }

/* a stream that must become a model unit and come back bit for bit; returns its body size (0: failed) */
static size_t must_model(const char *label, const unsigned char *s, size_t sn, const unsigned char *data, size_t n,
                         const unsigned char *hist, size_t nh)
{
    vgz_search *S = vgz_search_new();
    unitr u;
    char err[512];
    size_t body = 0;
    int ok = udecode(s, sn, n, hist, nh, S, &u, err);
    if (!ok) fprintf(stderr, "  %s: decode: %s\n", label, err);
    CHECK(ok);
    if (ok) {
        CHECK(u.res.kind == VGU_MODEL);
        CHECK(u.c.n == n && memcmp(u.c.p, data, n) == 0);
        int e = uencode(&u, u.r.p, u.r.n, s, sn, hist, nh, 40, NULL, err);
        if (!e) fprintf(stderr, "  %s: encode: %s\n", label, err);
        CHECK(e);
        if (u.res.kind == VGU_MODEL) body = u.r.n - 1 - (sn - u.res.used);
        if (u.res.kind != VGU_MODEL) fprintf(stderr, "  %s: a unit of kind %d\n", label, u.res.kind);
        /* the same stream's token record (no search: tokens only) */
        unitr t;
        int tok = udecode(s, sn, n, hist, nh, NULL, &t, err) && t.res.kind == VGU_TOKENS;
        CHECK(tok);
        size_t tn = tok ? t.r.n : 0;
        ufree(&t);
        fprintf(stderr, "  %-34s %8zu content, stream %8zu, model unit %6zu (%.2f%%), tokens %7zu (%.2f%%)\n", label, n, sn, body,
                sn ? 100.0 * body / sn : 0.0, tn, sn ? 100.0 * tn / sn : 0.0);
        CHECK(body * 2 < tn);
    }
    ufree(&u);
    vgz_search_free(S);
    return body;
}

/* vgm_make on a stream directly (the zlib family is not asked) */
static int direct_ranges = 0;   /* random range reads direct() makes after the whole stream */

static size_t direct(const char *label, const unsigned char *s, size_t sn, size_t n, const unsigned char *hist, size_t nh,
                     vgm_memory *mem, double *mk, double *rb)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, s, sn);
    vgu_decode_args a = { &r, 0, sn, n, hist, nh, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL };
    vgm_made md;
    char err[512] = "";
    double t0 = now();
    int rc = vgm_make(&a, mem, &md, err, sizeof err);
    if (mk) *mk += now() - t0;
    if (rc != 1) { fprintf(stderr, "  %s: not made: %s\n", label, err); return 0; }
    /* as a unit: kind byte + body */
    unitr u;
    memset(&u, 0, sizeof u);
    unsigned char k = VGU_MODEL;
    vg_writer rw = ptest_writer(&u.r);
    rw.write(rw.ctx, &k, 1);
    rw.write(rw.ctx, md.body, md.nbody);
    if (md.produced) ptest_buf_write(&u.c, md.content, (size_t)md.produced);
    u.res.used = md.used;
    u.res.produced = md.produced;
    u.res.kind = VGU_MODEL;
    double secs = 0;
    int e = uencode(&u, u.r.p, u.r.n, s, (size_t)md.used, hist, nh, direct_ranges, &secs, err);
    if (rb) *rb += secs;
    if (!e) fprintf(stderr, "  %s: encode: %s\n", label, err);
    CHECK(e);
    size_t b = md.nbody;
    free(md.body); free(md.content); ufree(&u);
    return b;
}

/* ---- real files ---------------------------------------------------------------------------------------------------- */

typedef struct tally { uint64_t n[4], sbytes[4], rbytes[4]; double dec, enc; uint64_t total; } tally;

static void real_stream(const char *label, const unsigned char *s, size_t sn, uint64_t usize, vgz_search *S, tally *T, int verbose)
{
    unitr u;
    char err[512];
    double t0 = now();
    int ok = udecode(s, sn, usize, NULL, 0, S, &u, err);
    T->dec += now() - t0;
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); CHECK(ok); ufree(&u); return; }
    double secs = 0;
    int e = uencode(&u, u.r.p, u.r.n, s, sn, NULL, 0, 4, &secs, err);
    T->enc += secs;
    if (!e) fprintf(stderr, "  %s: encode: %s\n", label, err);
    CHECK(e);
    int k = u.res.kind;
    T->n[k]++;
    T->sbytes[k] += u.res.used;
    T->rbytes[k] += u.r.n - (sn - u.res.used);
    T->total += sn;
    if (verbose && k == VGU_MODEL) {
        vgm_params p;
        uint64_t ns, coded;
        vgm_describe(u.r.p + 1, u.r.n - 1 - (sn - u.res.used), &p, &ns, &coded, NULL, 0);
        fprintf(stderr, "    %s: %zu -> model %zu (%.2f%%), %s chain %u nice %u good %u lazy %u hash %u dist %u%s, %llu segments\n",
                label, sn, u.r.n, 100.0 * u.r.n / sn, p.lazy ? "lazy" : "greedy", p.chain, p.nice, p.good, p.max_lazy, p.hash_bits,
                p.max_dist, p.too_far ? " too_far" : "", (unsigned long long)ns);
    }
    ufree(&u);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

/* a whole container through its plugin ("plugin:NAME:VERSION:path"): record size, decode and rebuild speed */
static void real_container(const char *arg)
{
    char name[32];
    unsigned ver = 0;
    int k = 0;
    if (sscanf(arg, "plugin:%31[^:]:%u:%n", name, &ver, &k) != 2 || !k) { fprintf(stderr, "  bad argument %s\n", arg); CHECK(0); return; }
    const char *path = arg + k;
    const vg_plugin *P = vg_plugin_find(name, ver);
    size_t n;
    unsigned char *f = ptest_slurp(path, &n);
    CHECK(P && f);
    if (!P || !f) { free(f); return; }
    ptest_mem m;
    vg_reader r = ptest_reader(&m, f, n);
    ptest_buf c = { 0 }, rec = { 0 };
    vg_writer cw = ptest_writer(&c), rw = ptest_writer(&rec);
    char err[512] = "";
    double t0 = now();
    int ok = P->decode(&r, &cw, &rw, err, sizeof err) == VG_OK;
    double t1 = now();
    if (!ok) fprintf(stderr, "  %s: decode: %s\n", path, err);
    CHECK(ok);
    int same = 0;
    double t2 = now(), t3 = t2;
    if (ok) {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        unsigned char *o = malloc(1u << 20);
        same = e != NULL;
        t2 = now();
        for (size_t at = 0; same && at < n; at += 1u << 20) {
            size_t q = n - at < (1u << 20) ? n - at : (1u << 20);
            same = P->encode(e, at, o, q, err, sizeof err) == VG_OK && memcmp(o, f + at, q) == 0;
        }
        t3 = now();
        if (e) P->encoder_close(e);
        free(o);
        if (!same) fprintf(stderr, "  %s: encode: %s\n", path, err);
    }
    CHECK(same);
    printf("REAL %s %s %u | %zu bytes | content %zu, record %zu (%.2f%%) | decode %.1f MB/s, rebuild %.1f MB/s\n", same ? "EXACT" : "DIFFERS",
           name, ver, n, c.n, rec.n, 100.0 * rec.n / n, n / 1048576.0 / (t1 - t0 + 1e-9), n / 1048576.0 / (t3 - t2 + 1e-9));
    fflush(stdout);
    free(c.p); free(rec.p); free(f);
}

static void real_file(const char *arg)
{
    if (strncmp(arg, "plugin:", 7) == 0) { real_container(arg); return; }
    const char *path = strncmp(arg, "raw:", 4) == 0 ? arg + 4 : arg;
    size_t n;
    unsigned char *f = ptest_slurp(path, &n);
    if (!f) { fprintf(stderr, "  %s does not read\n", path); CHECK(0); return; }
    tally T;
    memset(&T, 0, sizeof T);
    vgz_search *S = vgz_search_new();
    shared = vgu_cursor_new();
    int verbose = getenv("DMODEL_VERBOSE") != NULL;
    if (path != arg) {
        real_stream("raw", f, n, UINT64_MAX, S, &T, 1);
    } else if (n > 0x50 && memcmp(f, "DCX\0", 4) == 0) {
        real_stream("dcx", f + 0x4E, n - 0x4E, be32(f + 0x1C), S, &T, 1);
    } else if (n > 4 && memcmp(f, "PK\3\4", 4) == 0) {
        size_t at = 0;
        while (at + 30 <= n && le32(f + at) == 0x04034b50) {
            unsigned meth = f[at + 8] | f[at + 9] << 8, nl = f[at + 26] | f[at + 27] << 8, el = f[at + 28] | f[at + 29] << 8;
            uint32_t cs = le32(f + at + 18), us = le32(f + at + 22);
            size_t d = at + 30 + nl + el;
            if (d + cs > n) break;
            char name[300];
            snprintf(name, sizeof name, "%.*s", nl < 290 ? (int)nl : 290, (const char *)f + at + 30);
            if (meth == 8) real_stream(name, f + d, cs, us, S, &T, verbose);
            at = d + cs;
        }
    }
    uint64_t sb = T.sbytes[1] + T.sbytes[2] + T.sbytes[3];
    vgm_memory *mem = vgz_search_memory(S);
    printf("REAL %s | %llu bytes of streams | tokens %llu (%llu -> %llu) | family %llu (%llu -> %llu) | model %llu (%llu -> %llu, %.2f%%) | "
           "records %.2f%% | estimates %llu | decode %.1f MB/s, rebuild %.1f MB/s\n",
           path, (unsigned long long)T.total, (unsigned long long)T.n[1], (unsigned long long)T.sbytes[1],
           (unsigned long long)T.rbytes[1], (unsigned long long)T.n[2], (unsigned long long)T.sbytes[2],
           (unsigned long long)T.rbytes[2], (unsigned long long)T.n[3], (unsigned long long)T.sbytes[3],
           (unsigned long long)T.rbytes[3], T.sbytes[3] ? 100.0 * T.rbytes[3] / T.sbytes[3] : 0.0,
           sb ? 100.0 * (T.rbytes[1] + T.rbytes[2] + T.rbytes[3]) / sb : 0.0, (unsigned long long)mem->estimates,
           T.total / 1048576.0 / (T.dec + 1e-9), T.total / 1048576.0 / (T.enc + 1e-9));
    fflush(stdout);
    vgz_search_free(S);
    vgu_cursor_free(shared);
    shared = NULL;
    free(f);
}

/* ---- damaged records ------------------------------------------------------------------------------------------------ */

static void damage(const unitr *u, const unsigned char *s, size_t sn, int rounds)
{
    unsigned char *r = malloc(u->r.n);
    int refused = 0, other = 0;
    for (int i = 0; i < rounds; i++) {
        memcpy(r, u->r.p, u->r.n);
        size_t rn = u->r.n;
        if (i % 5 == 4) rn = 1 + (size_t)(rnd() % (u->r.n - 1));
        else for (int k = 0; k < 1 + i % 3; k++) r[1 + rnd() % (u->r.n - 1)] ^= (unsigned char)(1 + rnd() % 255);
        char err[512];
        if (uencode(u, r, rn, s, sn, NULL, 0, 3, NULL, err)) continue;   /* (a change the stream does not see) */
        if (err[0]) refused++; else other++;
    }
    fprintf(stderr, "  damaged model records: %d refused, %d rebuild other bytes (none crashed)\n", refused, other);
    free(r);
}

int main(int argc, char **argv)
{
    size_t n = 900000;
    unsigned char *d = malloc(n), *z = malloc(2 * n + 1000);
    gen(d, n, 7);

    fprintf(stderr, "zlib at odd settings, the model alone (vgm_make):\n");
    {
        static const int set[][5] = { { 9, 15, 9, 0, 0 }, { 1, 15, 8, 0, 0 }, { 6, 12, 5, 0, 0 }, { 4, 15, 8, 1, 0 }, { 3, 10, 2, 0, 0 },
                                      { 6, 15, 8, 2, 0 }, { 6, 15, 8, 3, 0 }, { 6, 15, 8, 4, 0 }, { 6, 15, 8, 0, 3000 }, { 8, 9, 1, 0, 0 } };
        for (size_t i = 0; i < sizeof set / sizeof set[0]; i++) {
            size_t k = i == 0 ? n : 200000;
            size_t zn = zmake(d, k, set[i][0], set[i][1], set[i][2], set[i][3], set[i][4], z, 2 * n + 1000);
            vgm_memory mem;
            memset(&mem, 0, sizeof mem);
            char label[80];
            snprintf(label, sizeof label, "zlib -%d w%d m%d s%d f%d", set[i][0], set[i][1], set[i][2], set[i][3], set[i][4]);
            size_t b = direct(label, z, zn, k, NULL, 0, &mem, NULL, NULL);
            CHECK(b > 0);
            fprintf(stderr, "  %-34s %8zu content, stream %8zu, model %6zu (%.2f%%)\n", label, k, zn, b, 100.0 * b / zn);
            /* zlib's own decisions at its own settings cost next to nothing */
            if (set[i][3] == 0 && set[i][4] == 0) CHECK(b * 100 < zn);
            /* zlib's own trees: every dynamic header is the one zlib's tree builder gives */
            CHECK(mem.headers > 0 || set[i][3] == 4);
            CHECK(mem.headers_predicted == mem.headers);
            CHECK(b * 25 < zn);
        }
    }

    fprintf(stderr, "segments (a stream of 3.5 MB of content: its model starts afresh every MiB or so):\n");
    {
        size_t bn = 3500000;
        unsigned char *bd = malloc(bn), *bz = malloc(bn + 100000);
        gen(bd, bn, 21);
        size_t zn = zmake(bd, bn, 5, 15, 9, 0, 0, bz, bn + 100000);
        vgm_memory mem;
        memset(&mem, 0, sizeof mem);
        direct_ranges = 300;
        ptest_mem m;
        vg_reader r = ptest_reader(&m, bz, zn);
        vgu_decode_args a = { &r, 0, zn, bn, NULL, 0, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL };
        vgm_made md;
        char err[256] = "";
        CHECK(vgm_make(&a, &mem, &md, err, sizeof err) == 1);
        uint64_t nseg = 0, sb[16];
        int bounds = 1;
        if (md.body) {
            CHECK(vgm_describe(md.body, md.nbody, NULL, &nseg, NULL, sb, 16) == VG_OK);
            /* reads across every segment's first byte, last segment first (each one a seek) */
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, md.content, md.produced), rr = ptest_reader(&rm, md.body, md.nbody);
            vgm_cursor *c = vgm_cursor_new();
            bounds = vgm_cursor_open(c, &cr, 0, md.produced, 0, &rr, 0, md.nbody, md.used, err, sizeof err) == VG_OK;
            for (uint64_t i = nseg < 16 ? nseg : 16; bounds && i-- > 1;)
                for (uint64_t at = sb[i] + 1; bounds && at-- > sb[i] - 4;) {   /* (4 bytes from 4 before its first to it) */
                    unsigned char o[4];
                    bounds = vgm_cursor_read(c, at, o, 4, err, sizeof err) == VG_OK && memcmp(o, bz + at, 4) == 0;
                }
            if (!bounds) fprintf(stderr, "  segment boundaries: %s\n", err);
            vgm_cursor_free(c);
            free(md.body); free(md.content);
        }
        CHECK(nseg >= 3);
        CHECK(bounds);
        size_t b = direct("zlib -5 m9, 3.5 MB", bz, zn, bn, NULL, 0, &mem, NULL, NULL);
        CHECK(b > 0 && b * 100 < zn);
        fprintf(stderr, "  %-34s %8zu content, stream %8zu, model %6zu (%.2f%%), %llu segments\n", "zlib -5 m9, 3.5 MB", bn, zn, b,
                100.0 * b / zn, (unsigned long long)nseg);
        direct_ranges = 0;
        free(bd); free(bz);
    }

    fprintf(stderr, "the hand-made encoder, through units:\n");
    static const int styles[] = { 0, 1, 2, 4, 8, 16, 32, 64, 127, 16 | 64 };
    for (size_t i = 0; i < sizeof styles / sizeof styles[0]; i++) {
        size_t k = i == 0 ? n : 150000 + 10000 * i;
        unsigned char *s;
        size_t sn = handmade(d, k, styles[i], &s);
        char label[64];
        snprintf(label, sizeof label, "hand-made style %d", styles[i]);
        size_t b = must_model(label, s, sn, d, k, NULL, 0);
        CHECK(b > 0);
        if (i == 8) {
            /* damaged records */
            vgz_search *S = vgz_search_new();
            unitr u;
            char err[512];
            if (udecode(s, sn, k, NULL, 0, S, &u, err) && u.res.kind == VGU_MODEL) damage(&u, s, sn, 150);
            ufree(&u);
            vgz_search_free(S);
        }
        free(s);
    }

    fprintf(stderr, "history (MSZIP's carried window), and edge streams:\n");
    {
        unsigned char *s;
        size_t sn = handmade(d + 40000, 30000, 32, &s);
        /* the hand-made encoder never reaches back: make one that does, with zlib and a dictionary */
        free(s);
        z_stream zs;
        memset(&zs, 0, sizeof zs);
        deflateInit2(&zs, 7, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        deflateSetDictionary(&zs, d + 8000, 32768);
        zs.next_in = d + 40768; zs.avail_in = 30000; zs.next_out = z; zs.avail_out = (uInt)(2 * n);
        deflate(&zs, Z_FINISH);
        sn = zs.total_out;
        deflateEnd(&zs);
        vgm_memory mem;
        memset(&mem, 0, sizeof mem);
        size_t b = direct("zlib -7 with a 32 KiB history", z, sn, 30000, d + 8000, 32768, &mem, NULL, NULL);
        CHECK(b > 0 && b * 20 < sn);
        /* empty content; a single byte; stored only */
        sn = zmake(d, 0, 6, 15, 8, 0, 0, z, 1000);
        CHECK(direct("empty", z, sn, 0, NULL, 0, &mem, NULL, NULL) > 0);
        sn = zmake(d, 1, 6, 15, 8, 0, 0, z, 1000);
        CHECK(direct("one byte", z, sn, 1, NULL, 0, &mem, NULL, NULL) > 0);
        sn = zmake(d, 200000, 0, 15, 8, 0, 0, z, 2 * n);
        b = direct("stored blocks", z, sn, 200000, NULL, 0, &mem, NULL, NULL);
        CHECK(b > 0 && b < 64);
        /* not deflate: never made */
        memset(z, 0xFF, 100);
        vgm_made md;
        ptest_mem m;
        vg_reader r = ptest_reader(&m, z, 100);
        vgu_decode_args a = { &r, 0, 100, 1000, NULL, 0, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL };
        char err[256];
        CHECK(vgm_make(&a, &mem, &md, err, sizeof err) == 0);
    }

    for (int i = 1; i < argc; i++) real_file(argv[i]);
    free(d);
    free(z);
    return PTEST_DONE();
}
