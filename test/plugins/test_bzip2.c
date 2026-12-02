/* test_bzip2.c - the BZIP2 plugin, version 1: bzip2 files made here with the plugins' own bzip2 1.0.8 (one block; many
 * blocks at block size 1, with long runs of one byte across their ends, where bzip2 carries the open run into the next
 * block; several streams at several block sizes, an empty one; tails of zeros and of junk; a stream whose padding bits are
 * not zeros: kept raw) decode to their bytes and are made again bit for bit from content + record, at any offset.
 * Damaged files and records are refused or read without a crash.
 *
 * Extra arguments are real bzip2 files to round-trip too (read only): their streams, how many were made again, the record
 * size and speeds are printed.
 */
#include "psimple.h"

#include "bzip2108/bz108_names.h"
#include "bzip2108/bzlib_private.h"

#include <time.h>

static const vg_plugin *P, *P1, *P2;

static void stream(ptest_buf *b, const unsigned char *d, size_t n, int level)
{
    unsigned cap = (unsigned)(n + n / 100 + 1200);
    char *o = malloc(cap);
    unsigned m = cap;
    int r = BZ2_bzBuffToBuffCompress(o, &m, (char *)(uintptr_t)d, (unsigned)n, level, 0, 30);
    CHECK(r == BZ_OK);
    b_put(b, o, m);
    free(o);
}

/* the record's index, as bzip2.c writes it */
typedef struct rstat { uint64_t streams, made, raw, modelled, blocks, bodies, bits, body_bytes, tail_n, tail_mode; unsigned ver; } rstat;

static int rv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned c = p[(*i)++]; *v |= (uint64_t)(c & 127) << s; if (!(c & 128)) return 0; }
    return -1;
}

static int record_stats(const ptest_buf *r, rstat *st)
{
    memset(st, 0, sizeof *st);
    if (r->n < 40) return -1;
    if (memcmp(r->p + r->n - 40, "VGBZIP21", 8) == 0) st->ver = 1;
    else if (memcmp(r->p + r->n - 40, "VGBZIP22", 8) == 0) st->ver = 2;
    else return -1;
    const unsigned char *t = r->p + r->n - 40;
    uint64_t ia = 0, in = 0;
    for (int k = 0; k < 8; ++k) { ia |= (uint64_t)t[24 + k] << (8 * k); in |= (uint64_t)t[32 + k] << (8 * k); }
    const unsigned char *x = r->p + ia;
    size_t i = 0, n = (size_t)in;
    if (rv(x, n, &i, &st->streams)) return -1;
    for (uint64_t s = 0; s < st->streams; ++s) {
        uint64_t kind, level, used, usize, nb, v, mv;
        if (rv(x, n, &i, &kind) || rv(x, n, &i, &level) || rv(x, n, &i, &used) || rv(x, n, &i, &usize)) return -1;
        if (kind == 0) { ++st->raw; continue; }
        if (kind == 1) {
            ++st->made;
            if (rv(x, n, &i, &nb)) return -1;
            st->blocks += nb;
            for (uint64_t k = 0; k < 3 * nb; ++k) if (rv(x, n, &i, &v)) return -1;
            continue;
        }
        if (kind != 2 || st->ver != 2) return -1;
        ++st->modelled;
        if (rv(x, n, &i, &mv) || mv != 1 || rv(x, n, &i, &nb)) return -1;
        st->blocks += nb;
        for (uint64_t k = 0; k < nb; ++k) {
            uint64_t bk;
            if (rv(x, n, &i, &bk)) return -1;
            for (int j = 0; j < 3; ++j) if (rv(x, n, &i, &v)) return -1;
            if (bk == 0) { ++st->bodies; if (rv(x, n, &i, &v)) return -1; st->body_bytes += v; }
            else ++st->bits;
        }
    }
    if (rv(x, n, &i, &st->tail_n) || rv(x, n, &i, &st->tail_mode)) return -1;
    return 0;
}

static int content_is(const ptest_buf *c, const unsigned char *d, size_t n) { return c->n == n && (n == 0 || memcmp(c->p, d, n) == 0); }

/* text, random bytes and runs of one byte (some of them past 255, some far longer) */
static unsigned char *mixed(size_t n)
{
    unsigned char *d = malloc(n), *t = ps_bytes(n, 0);
    size_t i = 0;
    while (i < n) {
        size_t k = 1 + (size_t)(ps_rnd() % 4000);
        if (k > n - i) k = n - i;
        int kind = (int)(ps_rnd() % 4);
        if (kind == 0) memcpy(d + i, t + i, k);
        else if (kind == 1) for (size_t j = 0; j < k; ++j) d[i + j] = (unsigned char)ps_rnd();
        else memset(d + i, kind == 2 ? 'a' : (int)(ps_rnd() & 255), k);
        i += k;
    }
    free(t);
    return d;
}

static void case_one(void)
{
    size_t n = 200000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    stream(&b, d, n, 9);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_round_trip(P, "one block", b.p, b.n, &c, &r, 60));
    CHECK(content_is(&c, d, n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.streams == 1 && st.made == 1 && st.blocks == 1 && st.tail_n == 0);
    CHECK(r.n < 100);
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1 && ps_member_is(&l, "data", c.p, d, n));
    ps_free_listing(&l);
    free(c.p); free(r.p); free(b.p); free(d);
}

static void case_blocks(void)
{
    for (int round = 0; round < 3; ++round) {
        size_t n = 1500000 + (size_t)round * 77777;
        unsigned char *d = mixed(n);
        /* runs that straddle where block size 1's blocks end, whatever they are */
        for (size_t at = 90000; at + 3000 < n; at += 97001) memset(d + at, 'z', 2000 + (size_t)round * 400);
        ptest_buf b = { 0 }, c, r;
        stream(&b, d, n, 1);
        char label[32];
        snprintf(label, sizeof label, "blocks %d", round);
        CHECK(ps_round_trip(P, label, b.p, b.n, &c, &r, 80));
        CHECK(content_is(&c, d, n));
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.made == 1 && st.blocks >= 5);
        fprintf(stderr, "  %zu bytes in %llu blocks: record %zu bytes for %zu\n", n, (unsigned long long)st.blocks, r.n, b.n);
        free(c.p); free(r.p); free(b.p); free(d);
    }
}

static void case_streams(void)
{
    size_t n = 300000;
    unsigned char *d = mixed(n);
    ptest_buf b = { 0 }, c, r, want = { 0 };
    stream(&b, d, 120000, 2); b_put(&want, d, 120000);
    stream(&b, d, 0, 9);
    stream(&b, d + 120000, 180000, 9); b_put(&want, d + 120000, 180000);
    b_zeros(&b, 700);
    CHECK(ps_round_trip(P, "streams", b.p, b.n, &c, &r, 80));
    CHECK(content_is(&c, want.p, want.n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.streams == 3 && st.made == 3 && st.tail_n == 700 && st.tail_mode == 0);
    free(c.p); free(r.p);
    b.n -= 700;
    b_put(&b, "BZh9 but not a stream at all", 28);
    CHECK(ps_round_trip(P, "junk tail", b.p, b.n, &c, &r, 40));
    CHECK(content_is(&c, want.p, want.n));
    CHECK(record_stats(&r, &st) == 0 && st.streams == 3 && st.tail_n == 28 && st.tail_mode == 1);
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, b.n, 60);
    free(want.p); free(b.p); free(d);
}

static void case_raw(void)
{
    /* a stream whose last byte has padding bits: one of them set */
    unsigned char *d = mixed(60000);
    ptest_buf b = { 0 }, c, r;
    size_t n = 50000;
    for (;; ++n) {
        b.n = 0;
        stream(&b, d, n, 9);
        /* the padding: bits after the combined CRC; find them by making the stream with a zero bit flipped */
        unsigned char last = b.p[b.n - 1];
        if ((last & 1) == 0) {
            b.p[b.n - 1] |= 1;
            ptest_buf c2, r2;
            char err[256];
            int ok = ps_decode(P, b.p, b.n, &c2, &r2, err) == VG_OK;
            rstat st;
            int raw = ok && record_stats(&r2, &st) == 0 && st.raw == 1;
            free(c2.p); free(r2.p);
            if (raw) break;
            b.p[b.n - 1] = last;
        }
        if (n > 50200) { CHECK(0); break; }
    }
    CHECK(ps_round_trip(P, "raw", b.p, b.n, &c, &r, 40));
    CHECK(content_is(&c, d, n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.raw == 1 && st.made == 0 && r.n >= b.n);
    ps_hostile_record(P, &c, &r, b.n, r.n, 300);
    free(c.p); free(r.p); free(b.p); free(d);
}

static void case_refused(void)
{
    size_t n = 100000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    char err[256] = "";
    stream(&b, d, n, 9);
    CHECK(ps_decode(P, b.p, b.n - 20, &c, &r, err) == VG_ERR && strstr(err, "bzip2"));
    free(c.p); free(r.p);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    x[3] = '0';
    CHECK(ps_recognise(P, x, b.n) == 0);
    x[3] = '9';
    x[4] = 0;
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n);
    x[b.n / 2] ^= 0x10;   /* the block's CRC no longer holds */
    CHECK(ps_decode(P, x, b.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    CHECK(ps_recognise(P, b.p, 13) == 0);
    CHECK(ps_round_trip(P, "refused", b.p, b.n, &c, &r, 10));
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n - 1), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "content"));
    /* a record whose block CRC is not the block's: refused when the block is made */
    ps_hostile_record(P, &c, &r, b.n, r.n, 300);
    r.p[r.n - 40 + 2] = 'X';
    cr = ptest_reader(&cm, c.p, c.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "not a BZIP2"));
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, 64, 40);
    free(x); free(b.p); free(d);
}

/* ==================================================================================================================== */
/* ---- version 2: streams from an encoder written here (not the plugin's model): every choice an encoder has, varied --- */
/* ==================================================================================================================== */

/* what the writer chooses for a block */
typedef struct wopts {
    unsigned cap;            /* RLE1's longest run: 255 (bzip2), 259 (7-Zip), else a way no known encoder has */
    int rnd;                 /* the randomised bit (bzip2 0.9.0) */
    int extra_inuse;         /* a byte in the used-byte map the block does not hold */
    unsigned ngroups;        /* 2..6 */
    unsigned maxlen, iters;  /* the table procedure: bzip2's builder, longest code, rounds */
    int ties_high;           /* a tie to the highest table (commons-compress), else the lowest */
    unsigned odd_lens;       /* code lengths made longer than the procedure's (some symbols) */
    unsigned odd_sels;       /* selectors moved to another table */
    int odd_start;           /* a table's 5-bit start not its first length */
    int zigzag;              /* a code length written with a move up and a move down (no known encoder): kept as bits */
    int extra_sel;           /* one selector more than the groups (no known encoder): kept as bits */
    int last_optr;           /* a block that repeats itself: the original pointer the last of the equal rotations */
} wopts;

typedef struct wbits { ptest_buf b; uint64_t acc; unsigned nacc; } wbits;
static void wput(wbits *w, uint32_t v, unsigned k)
{
    for (unsigned i = k; i-- > 0;) {
        w->acc = w->acc << 1 | ((v >> i) & 1);
        if (++w->nacc == 8) { b_u8(&w->b, (unsigned)(w->acc & 255)); w->nacc = 0; w->acc = 0; }
    }
}

static uint32_t crc_table[256];
static void crc_init(void)
{
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i << 24;
        for (int k = 0; k < 8; ++k) c = c & 0x80000000u ? (c << 1) ^ 0x04c11db7u : c << 1;
        crc_table[i] = c;
    }
}
static uint32_t crc_of(const unsigned char *p, size_t n)
{
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; ++i) c = (c << 8) ^ crc_table[(c >> 24) ^ p[i]];
    return ~c;
}

static const unsigned char *rot_base;
static size_t rot_n;
static int rot_cmp(const void *a, const void *b)
{
    size_t i = *(const size_t *)a, j = *(const size_t *)b;
    for (size_t k = 0; k < rot_n; ++k) {
        unsigned x = rot_base[(i + k) % rot_n], y = rot_base[(j + k) % rot_n];
        if (x != y) return x < y ? -1 : 1;
    }
    return i < j ? -1 : i > j;
}

/* a block of d[0, n) into w (its CRC to *crc) */
static void wblock(wbits *w, const unsigned char *d, size_t n, const wopts *o, uint32_t *crc)
{
    /* RLE1 */
    unsigned char *r = malloc(n * 2 + 8);
    size_t rn = 0;
    for (size_t i = 0; i < n;) {
        size_t k = 1;
        while (i + k < n && d[i + k] == d[i] && k < o->cap) k++;
        if (k < 4) for (size_t j = 0; j < k; ++j) r[rn++] = d[i];
        else { memset(r + rn, d[i], 4); r[rn + 4] = (unsigned char)(k - 4); rn += 5; }
        i += k;
    }
    if (o->rnd) {
        int togo = 0, tpos = 0;
        for (size_t i = 0; i < rn; ++i) {
            if (togo == 0) { togo = BZ2_rNums[tpos]; if (++tpos == 512) tpos = 0; }
            togo--;
            r[i] ^= (unsigned char)(togo == 1);
        }
    }
    /* the BWT, rotations sorted plainly */
    size_t *ix = malloc(rn * sizeof *ix);
    for (size_t i = 0; i < rn; ++i) ix[i] = i;
    rot_base = r;
    rot_n = rn;
    qsort(ix, rn, sizeof *ix, rot_cmp);
    size_t optr = 0;
    for (size_t i = 0; i < rn; ++i) if (ix[i] == 0) optr = i;
    if (o->last_optr)   /* the rotations equal to the original's: any of them is an original pointer */
        while (optr + 1 < rn) { size_t a = ix[optr + 1], k; for (k = 0; k < rn && r[(a + k) % rn] == r[k % rn]; ++k) {} if (k < rn) break; optr++; }
    /* the used bytes, MTF and zero runs */
    unsigned char inuse[256] = { 0 }, seq[256], yy[256];
    for (size_t i = 0; i < rn; ++i) inuse[r[i]] = 1;
    if (o->extra_inuse) for (unsigned v = 0; v < 256; ++v) if (!inuse[v]) { inuse[v] = 1; break; }
    unsigned nu = 0;
    for (unsigned v = 0; v < 256; ++v) if (inuse[v]) { seq[v] = (unsigned char)nu; yy[nu] = (unsigned char)nu; nu++; }
    unsigned alpha = nu + 2;
    uint16_t *mtf = malloc((rn + 2) * sizeof *mtf);
    size_t nm = 0, zp = 0;
    for (size_t i = 0; i < rn; ++i) {
        unsigned char v = seq[r[(ix[i] + rn - 1) % rn]];
        if (yy[0] == v) { zp++; continue; }
        while (zp) { zp--; mtf[nm++] = (uint16_t)(zp & 1); zp /= 2; }
        unsigned k = 0;
        while (yy[k] != v) k++;
        memmove(yy + 1, yy, k);
        yy[0] = v;
        mtf[nm++] = (uint16_t)(k + 1);
    }
    while (zp) { zp--; mtf[nm++] = (uint16_t)(zp & 1); zp /= 2; }
    mtf[nm++] = (uint16_t)(nu + 1);
    /* the tables: bzip2's first partition, then rounds of cheapest tables and tables built again */
    unsigned ng = o->ngroups, groups = (unsigned)((nm + 49) / 50);
    unsigned char len[6][258];
    unsigned char *sel = malloc(groups + 1);
    int freq[258] = { 0 };
    for (size_t i = 0; i < nm; ++i) freq[mtf[i]]++;
    {
        int remf = (int)nm, gs = 0;
        for (int np = (int)ng; np > 0; --np) {
            int tf = remf / np, ge = gs - 1, af = 0;
            while (af < tf && ge < (int)alpha - 1) af += freq[++ge];
            if (ge > gs && np != (int)ng && np != 1 && ((ng - np) & 1)) af -= freq[ge--];
            for (unsigned v = 0; v < alpha; ++v) len[np - 1][v] = (unsigned char)((int)v >= gs && (int)v <= ge ? 0 : 15);
            gs = ge + 1;
            remf -= af;
        }
    }
    int rf[6][258];
    for (unsigned it = 0; it <= o->iters; ++it) {
        memset(rf, 0, sizeof rf);
        for (unsigned g = 0; g < groups; ++g) {
            if (it < o->iters) {
                unsigned best = 0, bc = ~0u;
                for (unsigned t = 0; t < ng; ++t) {
                    unsigned c = 0;
                    for (size_t i = g * 50; i < nm && i < g * 50 + 50; ++i) c += len[t][mtf[i]];
                    if (c < bc || (o->ties_high && c == bc)) { bc = c; best = t; }
                }
                sel[g] = (unsigned char)best;
            } else if (g < o->odd_sels) sel[(g * 7919) % groups] = (unsigned char)((sel[(g * 7919) % groups] + 1) % ng);
        }
        for (unsigned g = 0; g < groups; ++g)
            for (size_t i = g * 50; i < nm && i < g * 50 + 50; ++i) rf[sel[g]][mtf[i]]++;
        for (unsigned t = 0; t < ng; ++t) BZ2_hbMakeCodeLengths(len[t], rf[t], (int)alpha, (int)o->maxlen);
    }
    /* longer codes stay a prefix code */
    for (unsigned k = 0; k < o->odd_lens; ++k) { unsigned t = k % ng, v = (k * 37) % alpha; if (len[t][v] < 20) len[t][v]++; }
    /* the block */
    *crc = crc_of(d, n);
    wput(w, 0x314159, 24); wput(w, 0x265359, 24);
    wput(w, *crc, 32);
    wput(w, (uint32_t)o->rnd, 1);
    wput(w, (uint32_t)optr, 24);
    unsigned u16 = 0;
    for (unsigned i = 0; i < 256; ++i) if (inuse[i]) u16 |= 0x8000u >> (i / 16);
    wput(w, u16, 16);
    for (unsigned i = 0; i < 16; ++i)
        if (u16 & (0x8000u >> i)) { unsigned v = 0; for (unsigned j = 0; j < 16; ++j) if (inuse[i * 16 + j]) v |= 0x8000u >> j; wput(w, v, 16); }
    wput(w, ng, 3);
    wput(w, groups + (o->extra_sel ? 1 : 0), 15);
    unsigned char pos[6] = { 0, 1, 2, 3, 4, 5 };
    for (unsigned g = 0; g < groups + (o->extra_sel ? 1 : 0); ++g) {
        unsigned char v = g < groups ? sel[g] : 0;
        unsigned j = 0;
        while (pos[j] != v) j++;
        memmove(pos + 1, pos, j);
        pos[0] = v;
        for (unsigned k = 0; k < j; ++k) wput(w, 1, 1);
        wput(w, 0, 1);
    }
    uint32_t code[6][258];
    for (unsigned t = 0; t < ng; ++t) {
        int cur = len[t][0];
        if (o->odd_start) cur = cur > 10 ? cur - 3 : cur + 3;
        wput(w, (uint32_t)cur, 5);
        for (unsigned v = 0; v < alpha; ++v) {
            if (o->zigzag && t == 0 && v == 1 && cur < 20) { wput(w, 2, 2); wput(w, 3, 2); }
            while (cur < len[t][v]) { wput(w, 2, 2); cur++; }
            while (cur > len[t][v]) { wput(w, 3, 2); cur--; }
            wput(w, 0, 1);
        }
        uint32_t c = 0;
        for (unsigned L = 1; L <= 20; ++L) { for (unsigned v = 0; v < alpha; ++v) if (len[t][v] == L) code[t][v] = c++; c <<= 1; }
    }
    for (size_t i = 0; i < nm; ++i) { unsigned t = sel[i / 50]; wput(w, code[t][mtf[i]], len[t][mtf[i]]); }
    free(r); free(ix); free(mtf); free(sel);
}

/* a stream of d's blocks (cut where cuts[] says, cuts[ncut - 1] == n) at block size `level` */
static unsigned wpad = 0;   /* the padding bits after the end marker (bzip2's: zeros) */
static void wstream(ptest_buf *out, const unsigned char *d, const size_t *cuts, size_t ncut, unsigned level, const wopts *o, size_t no)
{
    wbits w;
    memset(&w, 0, sizeof w);
    wput(&w, 0x425a68, 24);
    wput(&w, '0' + level, 8);
    uint32_t comb = 0;
    size_t at = 0;
    for (size_t k = 0; k < ncut; ++k) {
        uint32_t crc;
        wblock(&w, d + at, cuts[k] - at, &o[k % no], &crc);
        comb = (comb << 1 | comb >> 31) ^ crc;
        at = cuts[k];
    }
    wput(&w, 0x177245, 24); wput(&w, 0x385090, 24);
    wput(&w, comb, 32);
    while (w.nacc) wput(&w, wpad, 1);
    b_put(out, w.b.p, w.b.n);
    free(w.b.p);
}

/* the stream inflates to want with bzip2 1.0.8 (the writer above writes bzip2 streams) */
static int inflates_to(const ptest_buf *b, const unsigned char *want, size_t n)
{
    unsigned m = (unsigned)n + 16;
    char *o = malloc(m);
    int r = BZ2_bzBuffToBuffDecompress(o, &m, (char *)b->p, (unsigned)b->n, 0, 0);
    int ok = r == BZ_OK && m == n && memcmp(o, want, n) == 0;
    free(o);
    return ok;
}

static wopts W(void) { wopts o = { 255, 0, 0, 6, 17, 4, 0, 0, 0, 0, 0, 0, 0 }; return o; }

static void model_case(const char *label, const unsigned char *d, const size_t *cuts, size_t ncut, unsigned level, const wopts *o,
                       size_t no, int want_bits, size_t max_record)
{
    ptest_buf b = { 0 }, c, r;
    wstream(&b, d, cuts, ncut, level, o, no);
    CHECK(inflates_to(&b, d, cuts[ncut - 1]));
    CHECK(ps_round_trip(P, label, b.p, b.n, &c, &r, 30));
    CHECK(content_is(&c, d, cuts[ncut - 1]));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.ver == 2 && st.modelled == 1 && st.raw == 0 && st.blocks == ncut);
    CHECK(want_bits ? st.bits >= 1 && st.bits < ncut : st.bits == 0);
    CHECK(r.n <= max_record);
    fprintf(stderr, "  %s: %zu blocks (%llu bodies of %llu bytes, %llu as bits): record %zu for %zu\n", label, ncut,
            (unsigned long long)st.bodies, (unsigned long long)st.body_bytes, (unsigned long long)st.bits, r.n, b.n);
    /* BZIP2 1 keeps it raw, and its record is no smaller than the stream */
    ptest_buf c1, r1;
    char err[256];
    CHECK(ps_decode(P1, b.p, b.n, &c1, &r1, err) == VG_OK && record_stats(&r1, &st) == 0 && st.raw == 1 && r1.n >= b.n);
    free(c1.p); free(r1.p);
    free(c.p); free(r.p); free(b.p);
}

static void case_model(void)
{
    crc_init();
    size_t n = 60000;
    unsigned char *d = mixed(n);
    size_t cuts[8] = { 7000, 15000, 15001, 24000, 33333, 41000, 52000, 60000 };
    wopts o = W();
    /* bzip2 1.0's procedure, with block ends of no encoder's: predicted whole (tiny bodies) */
    model_case("bzip2's tables", d, cuts, 8, 9, &o, 1, 0, 8 * 24 + 160);
    /* every procedure the model knows, a block each: 1..6 tables, longest 17 or 20, rounds 1-6, ties either way, runs of 259 */
    wopts v[8];
    for (int i = 0; i < 8; ++i) {
        v[i] = W();
        v[i].ngroups = 2 + (unsigned)i % 5;
        v[i].maxlen = i & 1 ? 20 : 17;
        v[i].iters = 1 + (unsigned)i % 6;
        v[i].ties_high = (i >> 1) & 1;
        v[i].cap = i % 3 == 0 ? 259 : 255;
    }
    model_case("procedures", d, cuts, 8, 9, v, 8, 0, 8 * 40 + 160);
    /* what no procedure predicts: longer codes, selectors moved, starts, an unused byte in use, the randomised bit */
    for (int i = 0; i < 8; ++i) {
        v[i] = W();
        v[i].ngroups = 2 + (unsigned)i % 5;
        v[i].odd_lens = i & 1 ? 9 : 0;
        v[i].odd_sels = i & 2 ? 25 : 0;
        v[i].odd_start = i % 3 == 0;
        v[i].extra_inuse = i % 4 == 1;
        v[i].rnd = i % 4 == 2;
    }
    model_case("odd choices", d, cuts, 8, 9, v, 8, 0, 8 * 160 + 400);
    /* blocks the model cannot describe are kept as their bits; the others still modelled */
    for (int i = 0; i < 8; ++i) v[i] = W();
    v[1].zigzag = 1;
    v[4].extra_sel = 1;
    v[6].cap = 100;
    model_case("bits fallback", d, cuts, 8, 9, v, 8, 1, 60000);
    /* a block that repeats itself: the original pointer is any of several (one no sort gives), and runs past 255 */
    {
        unsigned char rep[6000];
        for (size_t i = 0; i < sizeof rep; ++i) rep[i] = (unsigned char)"abcab"[i % 5];
        memset(rep + 3000, 'q', 1000);
        size_t rc[2] = { 3000, 6000 };
        wopts rv[2] = { W(), W() };
        rv[0].last_optr = 1;
        rv[1].cap = 259;
        model_case("repeats", rep, rc, 2, 1, rv, 2, 0, 400);
    }
    /* several streams: a writer's, bzip2 1.0.8's (made), one with nonzero padding (raw), in one file */
    {
        ptest_buf b = { 0 }, c, r;
        size_t c1[3] = { 9000, 20000, 30000 };
        wstream(&b, d, c1, 3, 5, &o, 1);
        stream(&b, d + 30000, 20000, 3);
        /* the third with padding of ones: a size whose stream does not end on a byte */
        size_t c2[1] = { 10000 };
        for (;; c2[0]--) {
            ptest_buf z = { 0 }, one = { 0 };
            wstream(&z, d + 50000, c2, 1, 2, &o, 1);
            wpad = 1;
            wstream(&one, d + 50000, c2, 1, 2, &o, 1);
            wpad = 0;
            int differ = z.n == one.n && memcmp(z.p, one.p, z.n) != 0;
            if (differ) b_put(&b, one.p, one.n);
            free(z.p); free(one.p);
            if (differ) break;
        }
        CHECK(ps_round_trip(P, "streams of three kinds", b.p, b.n, &c, &r, 30));
        CHECK(content_is(&c, d, 50000 + c2[0]));
        rstat st;
        int okst = record_stats(&r, &st) == 0;
        CHECK(okst && st.streams == 3 && st.modelled == 1 && st.made == 1 && st.raw == 1);
        free(c.p); free(r.p); free(b.p);
    }
    free(d);
}

/* damaged version 2 records: refused, never a wrong file in silence where the record checks it */
static void case_model_damaged(void)
{
    size_t n = 40000;
    unsigned char *d = mixed(n);
    size_t cuts[4] = { 9000, 20000, 31000, 40000 };
    wopts v[4] = { W(), W(), W(), W() };
    v[1].odd_sels = 30; v[2].odd_lens = 11; v[3].ngroups = 3;
    ptest_buf b = { 0 }, c, r;
    wstream(&b, d, cuts, 4, 9, v, 4);
    CHECK(ps_round_trip(P, "damaged base", b.p, b.n, &c, &r, 10));
    char err[256];
    ptest_mem cm, rm;
    unsigned char *o = malloc(b.n);
    /* every body byte changed in turn: the block it is in is refused, or made the same (a byte the coder never reads) */
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.bodies == 4);
    size_t refused = 0, same = 0, wrong = 0;
    for (size_t i = 0; i < st.body_bytes; ++i) {
        unsigned char *x = malloc(r.n);
        memcpy(x, r.p, r.n);
        x[i] ^= 0x5a;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, x, r.n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        if (!e || P->encode(e, 0, o, b.n, err, sizeof err) != VG_OK) refused++;
        else if (memcmp(o, b.p, b.n) == 0) same++;
        else wrong++;
        if (e) P->encoder_close(e);
        free(x);
    }
    fprintf(stderr, "  %llu body bytes damaged: %zu refused, %zu made the same, %zu made wrong\n", (unsigned long long)st.body_bytes, refused, same, wrong);
    CHECK(refused + same + wrong == st.body_bytes && refused * 4 >= st.body_bytes * 3 && wrong * 10 <= st.body_bytes);
    /* a block's CRC in the index: refused */
    {
        unsigned char *x = malloc(r.n);
        memcpy(x, r.p, r.n);
        const unsigned char *t = x + r.n - 40;
        uint64_t ia = 0;
        for (int k = 0; k < 8; ++k) ia |= (uint64_t)t[24 + k] << (8 * k);
        /* index: streams, kind, level, used, usize, version, blocks, then block 0: kind, cn, blen, crc... */
        size_t i = (size_t)ia;
        uint64_t v;
        for (int k = 0; k < 10; ++k) rv(x, r.n, &i, &v);
        x[i] ^= 1;   /* the first block's CRC's low bits */
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, x, r.n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL || P->encode(e, 0, o, b.n, err, sizeof err) != VG_OK);
        if (e) P->encoder_close(e);
        free(x);
    }
    /* the content changed: the block it is in is refused */
    {
        unsigned char *cc = malloc(c.n);
        memcpy(cc, c.p, c.n);
        cc[25000] ^= 1;
        vg_reader cr = ptest_reader(&cm, cc, c.n), rr = ptest_reader(&rm, r.p, r.n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e != NULL && P->encode(e, 0, o, b.n, err, sizeof err) != VG_OK);
        CHECK(e != NULL && P->encode(e, 0, o, 100, err, sizeof err) == VG_OK && memcmp(o, b.p, 100) == 0);
        if (e) P->encoder_close(e);
        free(cc);
    }
    /* a version 1 record is not a version 2 one, nor the other way */
    {
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P1->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "not a BZIP2 1"));
    }
    ps_hostile_record(P, &c, &r, b.n, r.n, 300);
    ps_hostile_container(P, b.p, b.n, b.n, 60);
    free(o); free(c.p); free(r.p); free(b.p); free(d);
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static void real_bz(const vg_plugin *Pv, const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    char err[512] = "";
    double t0 = now();
    int ok = ps_decode(Pv, a, n, &c, &r, err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", path, err); free(a); free(c.p); free(r.p); return; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    void *e = Pv->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(n ? n : 1);
    int same = e && Pv->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) == 0;
    double t2 = now();
    CHECK(same);
    if (!same) fprintf(stderr, "  %s: %s\n", path, err);
    int rnd_ok = 1;
    for (int i = 0; e && i < 20 && rnd_ok && n; ++i) {
        uint64_t at = ps_rnd() % n;
        size_t k = (size_t)(ps_rnd() % 100000) + 1;
        if (k > n - at) k = (size_t)(n - at);
        rnd_ok = Pv->encode(e, at, o, k, err, sizeof err) == VG_OK && memcmp(o, a + at, k) == 0;
    }
    CHECK(rnd_ok);
    if (e) Pv->encoder_close(e);
    rstat st;
    record_stats(&r, &st);
    fprintf(stderr, "  BZIP2 %u %s: %s, %zu bytes, %llu streams (%llu made, %llu modelled, %llu raw), %llu blocks (%llu bodies of %llu bytes, %llu as bits), "
            "tail %llu; content %zu, record %zu (%.3f%%); decode %.1f MB/s, rebuild %.1f MB/s (of the file)\n", Pv->version, path,
            same && rnd_ok ? "BIT-EXACT" : "DIFFERS", n, (unsigned long long)st.streams, (unsigned long long)st.made,
            (unsigned long long)st.modelled, (unsigned long long)st.raw, (unsigned long long)st.blocks, (unsigned long long)st.bodies,
            (unsigned long long)st.body_bytes, (unsigned long long)st.bits, (unsigned long long)st.tail_n, c.n, r.n,
            100.0 * (double)r.n / (double)n, n / 1e6 / (t1 - t0), n / 1e6 / (t2 - t1));
    free(o); free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P1 = vg_plugin_find("BZIP2", 1);
    P2 = vg_plugin_find("BZIP2", 2);
    CHECK(P1 != NULL && P2 != NULL);
    if (!P1 || !P2) return PTEST_DONE();
    CHECK(P1->nsides == 0 && P1->decode && P1->encoder_open && P2->nsides == 0 && P2->decode && P2->encoder_open);
    if (argc > 1) {
        const char *only = getenv("VGBZ_VERSION");
        for (int i = 1; i < argc; ++i) {
            if (!only || *only == '1') real_bz(P1, argv[i]);
            if (!only || *only == '2') real_bz(P2, argv[i]);
        }
        return PTEST_DONE();
    }
    for (unsigned v = 1; v <= 2; ++v) {
        P = v == 1 ? P1 : P2;
        fprintf(stderr, "BZIP2 %u: one block\n", v);
        case_one();
        fprintf(stderr, "BZIP2 %u: many blocks, runs across their ends\n", v);
        case_blocks();
        fprintf(stderr, "BZIP2 %u: several streams, tails\n", v);
        case_streams();
        fprintf(stderr, "BZIP2 %u: a raw stream\n", v);
        case_raw();
        fprintf(stderr, "BZIP2 %u: refused\n", v);
        case_refused();
    }
    P = P2;
    fprintf(stderr, "BZIP2 2: the model, every choice varied\n");
    case_model();
    fprintf(stderr, "BZIP2 2: damaged records\n");
    case_model_damaged();
    return PTEST_DONE();
}
