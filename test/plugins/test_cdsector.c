/* test_cdsector.c - the CDSECTOR plugin's tests, versions 1 and 2 (every test runs against both, with each version's
 * own expectations of the content's layout and of the record).
 *
 * The synthetic tracks are made here with an implementation of the sector layout of our own, written from ECMA-130's
 * description rather than from the plugin's tables: the EDC bit by bit, and the P and Q parity solved in GF(2^8) from
 * the two syndrome equations of each codeword, with the codewords' bytes found by ECMA-130's word formulas. A clean
 * track must decode with no exceptions at all, so the plugin's EDC and ECC have to agree with this one byte for byte;
 * and this one is itself checked against the syndromes (and, when a real track is given, against a real disc).
 *
 * Run: vgfs_ptest_cdsector [real-track.bin ...]  (each real track is decoded and encoded back whole by both versions;
 *      read-only)
 */
#include "ptest.h"

#include <fcntl.h>
#include <time.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_cdsector;
extern const vg_plugin vg_plugin_cdsector2;
static const vg_plugin *P = &vg_plugin_cdsector;   /* the version under test */

#define SEC 2352u

/* ------------------------------------------------------------------------------------------ our own sector writer */

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) { rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17; return rng_state; }

static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1d : 0));
        b >>= 1;
    }
    return r;
}
static uint8_t gf_pow(uint8_t a, unsigned e) { uint8_t r = 1; while (e--) r = gf_mul(r, a); return r; }
static uint8_t gf_inv(uint8_t a) { return gf_pow(a, 254); }

static uint32_t t_edc(const uint8_t *p, size_t n)
{
    uint32_t crc = 0;
    for (size_t i = 0; i < n; ++i) {
        crc ^= p[i];
        for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ ((crc & 1) ? 0xd8018001u : 0);
    }
    return crc;
}

/* The byte of 16-bit word w (0..1117 after the sync), low (b = 0) or high (b = 1) half, of the region ECC covers. */
static uint8_t *word_byte(uint8_t *s, unsigned w, unsigned b) { return s + 12 + 2 * w + b; }

/* One codeword: N data symbols at words wd[0..N-1], parity at words wp0, wp1, solved so that both syndromes are zero
 * (sum of c[k] = 0 and sum of c[k] * alpha^(N + 1 - k) = 0, the parity being c[N], c[N + 1]). */
static void t_codeword(uint8_t *s, const unsigned *wd, unsigned N, unsigned wp0, unsigned wp1, unsigned b)
{
    uint8_t A = 0, B = 0;
    for (unsigned k = 0; k < N; ++k) {
        uint8_t d = *word_byte(s, wd[k], b);
        A ^= gf_mul(d, gf_pow(2, N - k));
        B ^= d;
    }
    uint8_t p0 = gf_mul(gf_mul(2, A) ^ B, gf_inv(3));
    *word_byte(s, wp0, b) = p0;
    *word_byte(s, wp1, b) = p0 ^ B;
}

static int t_syndromes_zero(uint8_t *s, const unsigned *w, unsigned N, unsigned b)   /* w has N + 2 words */
{
    uint8_t s0 = 0, s1 = 0;
    for (unsigned k = 0; k < N + 2; ++k) {
        uint8_t c = *word_byte(s, w[k], b);
        s0 ^= c;
        s1 ^= gf_mul(c, gf_pow(2, N + 1 - k));
    }
    return s0 == 0 && s1 == 0;
}

/* ECMA-130 Annex A: P codeword Np (0..42) is words 43 * Mp + Np for Mp = 0..25; Q codeword Nq (0..25) is words
 * (44 * Mq + 43 * Nq) mod 1118 for Mq = 0..42, then 1118 + Nq and 1144 + Nq. */
static void p_words(unsigned Np, unsigned *w) { for (unsigned m = 0; m < 26; ++m) w[m] = 43 * m + Np; }
static void q_words(unsigned Nq, unsigned *w) { for (unsigned m = 0; m < 43; ++m) w[m] = (44 * m + 43 * Nq) % 1118; w[43] = 1118 + Nq; w[44] = 1144 + Nq; }

static void t_ecc(uint8_t *s, int zero_header)
{
    uint8_t h[4];
    memcpy(h, s + 12, 4);
    if (zero_header) memset(s + 12, 0, 4);
    unsigned w[45];
    for (unsigned n = 0; n < 43; ++n) { p_words(n, w); for (unsigned b = 0; b < 2; ++b) t_codeword(s, w, 24, w[24], w[25], b); }
    for (unsigned n = 0; n < 26; ++n) { q_words(n, w); for (unsigned b = 0; b < 2; ++b) t_codeword(s, w, 43, w[43], w[44], b); }
    memcpy(s + 12, h, 4);
}

static int t_ecc_ok(const uint8_t *sector, int zero_header)
{
    uint8_t s[SEC];
    memcpy(s, sector, SEC);
    if (zero_header) memset(s + 12, 0, 4);
    unsigned w[45];
    for (unsigned n = 0; n < 43; ++n) { p_words(n, w); for (unsigned b = 0; b < 2; ++b) if (!t_syndromes_zero(s, w, 24, b)) return 0; }
    for (unsigned n = 0; n < 26; ++n) { q_words(n, w); for (unsigned b = 0; b < 2; ++b) if (!t_syndromes_zero(s, w, 43, b)) return 0; }
    return 1;
}

enum { T_MODE1, T_FORM1, T_FORM2, T_FORM2_NOEDC, T_FORMLESS, T_NOSYNC };

static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint8_t bcd(unsigned v) { return (uint8_t)((v / 10) * 16 + v % 10); }

/* A sector of kind t at absolute frame `frame` (minutes * 4500 + seconds * 75 + frames), with subheader sub (4 bytes,
 * written twice) and user data `data` (as long as the kind's). */
static void t_make(uint8_t *s, int t, unsigned frame, const uint8_t *sub, const uint8_t *data)
{
    memset(s, 0, SEC);
    if (t == T_NOSYNC) { memcpy(s, data, SEC); return; }
    s[0] = 0; memset(s + 1, 0xff, 10); s[11] = 0;
    s[12] = bcd(frame / 4500); s[13] = bcd(frame / 75 % 60); s[14] = bcd(frame % 75);
    s[15] = t == T_MODE1 ? 1 : 2;
    if (t == T_MODE1) { memcpy(s + 16, data, 2048); put32(s + 2064, t_edc(s, 2064)); t_ecc(s, 0); return; }
    if (t == T_FORMLESS) { memcpy(s + 16, data, 2336); return; }
    memcpy(s + 16, sub, 4); memcpy(s + 20, sub, 4);
    if (t == T_FORM1) { memcpy(s + 24, data, 2048); put32(s + 2072, t_edc(s + 16, 2056)); t_ecc(s, 1); return; }
    memcpy(s + 24, data, 2324);
    if (t == T_FORM2) put32(s + 2348, t_edc(s + 16, 2332));
}

static unsigned data_size(int t) { return t == T_MODE1 || t == T_FORM1 ? 2048 : t == T_FORMLESS ? 2336 : t == T_NOSYNC ? 2352 : 2324; }

/* A track: its container, and what the content must be: version 1's two regions, and version 2's every sector's user
 * data in order. */
typedef struct track {
    uint8_t *c; size_t n;
    uint8_t *cooked; size_t ncooked;
    uint8_t *form2; size_t nform2;
    uint8_t *all; size_t nall;
    unsigned sectors;
} track;

static void track_free(track *T) { free(T->c); free(T->cooked); free(T->form2); free(T->all); memset(T, 0, sizeof *T); }

/* kinds[i] and subs[i] (4 bytes each, or NULL for zero) per sector, from frame `start`. */
static track make_track(const int *kinds, const uint8_t (*subs)[4], unsigned sectors, unsigned start)
{
    track T;
    memset(&T, 0, sizeof T);
    T.sectors = sectors;
    T.n = (size_t)sectors * SEC;
    T.c = malloc(T.n);
    T.ncooked = (size_t)sectors * 2048;
    T.cooked = calloc(1, T.ncooked);
    T.form2 = malloc((size_t)sectors * SEC + 1);
    T.all = malloc((size_t)sectors * SEC + 1);
    uint8_t data[SEC];
    static const uint8_t zero[4] = { 0 };
    for (unsigned i = 0; i < sectors; ++i) {
        int t = kinds[i];
        for (unsigned k = 0; k < SEC; ++k) data[k] = (uint8_t)rnd();
        if (t == T_NOSYNC) data[0] = 0x55;   /* surely no sync */
        t_make(T.c + (size_t)i * SEC, t, start + i, subs ? subs[i] : zero, data);
        if (t == T_MODE1 || t == T_FORM1) memcpy(T.cooked + (size_t)i * 2048, data, 2048);
        else { memcpy(T.form2 + T.nform2, data, data_size(t)); T.nform2 += data_size(t); }
        memcpy(T.all + T.nall, data, data_size(t));
        T.nall += data_size(t);
    }
    return T;
}

/* -------------------------------------------------------------------------------------------------- the plugin run */

typedef struct dres { ptest_buf content, record; int rc; char err[256]; } dres;

static void dres_free(dres *d) { free(d->content.p); free(d->record.p); memset(d, 0, sizeof *d); }

static int decode(const uint8_t *c, size_t n, dres *d)
{
    memset(d, 0, sizeof *d);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, c, n);
    vg_writer wc = ptest_writer(&d->content), wr = ptest_writer(&d->record);
    d->rc = P->decode(&r, &wc, &wr, d->err, sizeof d->err);
    return d->rc;
}

static uint32_t rec_u32(const dres *d, unsigned at) { return d->record.n >= at + 4 ? get32(d->record.p + at) : UINT32_MAX; }
#define REC_NRUNS(d) rec_u32(d, 12)
#define REC_NSUBS(d) rec_u32(d, 16)
#define REC_NEXC(d) rec_u32(d, 20)

/* Version 2's record header, read here with a varint reader of our own: field k after the magic (0 sectors, 1 start,
 * 2 subheaders, 3 runs, 4 exception sectors). */
static uint64_t rec2_field(const dres *d, int k)
{
    size_t pos = 4;
    uint64_t v = UINT64_MAX;
    for (int f = 0; f <= k; ++f) {
        v = 0;
        for (unsigned shift = 0;; shift += 7) {
            if (pos >= d->record.n || shift > 63) return UINT64_MAX;
            uint8_t b = d->record.p[pos++];
            v |= (uint64_t)(b & 0x7f) << shift;
            if (!(b & 0x80)) break;
        }
    }
    return v;
}
static uint64_t rec_nexc(const dres *d) { return P->version == 1 ? REC_NEXC(d) : rec2_field(d, 4); }
static uint64_t rec_start(const dres *d) { return P->version == 1 ? get32(d->record.p + 8) : rec2_field(d, 1); }

/* Everything about a decoded track's encoding: its size, the whole track, and random ranges, equal to the original. */
static int encodes_back(const uint8_t *c, size_t n, const dres *d, unsigned ranges)
{
    ptest_mem mc, mr;
    vg_reader content = ptest_reader(&mc, d->content.p, d->content.n), record = ptest_reader(&mr, d->record.p, d->record.n);
    char err[256] = "";
    if (P->encoded_size(&content, &record, err, sizeof err) != n) return 0;
    void *E = P->encoder_open(&content, &record, err, sizeof err);
    if (!E) return 0;
    uint8_t *out = malloc(n);
    int ok = P->encode(E, 0, out, n, err, sizeof err) == VG_OK && memcmp(out, c, n) == 0;
    for (unsigned k = 0; ok && k < ranges; ++k) {
        uint64_t at = rnd() % n, len = rnd() % (3 * SEC + 1);
        if (len > n - at) len = n - at;
        memset(out, 0xa5, len);
        ok = P->encode(E, at, out, len, err, sizeof err) == VG_OK && memcmp(out, c + at, len) == 0;
    }
    free(out);
    P->encoder_close(E);
    return ok;
}

typedef struct listed { int count; char path[4][16]; uint64_t size[4], at[4], n[4]; uint32_t where[4]; } listed;
static int on_member(void *user, const vg_member *m)
{
    listed *L = (listed *)user;
    if (L->count < 4) {
        snprintf(L->path[L->count], sizeof L->path[0], "%s", m->path);
        L->size[L->count] = m->size;
        L->where[L->count] = m->where;
        L->at[L->count] = m->nextents ? m->extents[0].at : UINT64_MAX;
        L->n[L->count] = m->nextents == 1 ? m->extents[0].n : UINT64_MAX;
    }
    ++L->count;
    return VG_OK;
}
static int list(const uint8_t *c, size_t n, listed *L)
{
    memset(L, 0, sizeof *L);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, c, n);
    char err[256];
    return P->list(&r, on_member, L, err, sizeof err);
}

static int recognise(const uint8_t *c, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, c, n); return P->recognise(&r); }

/* The checks every synthetic track gets: it decodes, the content is the expected two regions, list agrees, it
 * encodes back (whole and in random ranges), and decoding again makes the same record. */
static void check_track(const track *T, uint32_t want_exceptions, dres *d)
{
    CHECK(recognise(T->c, T->n));
    CHECK(decode(T->c, T->n, d) == VG_OK);
    if (d->rc != VG_OK) { fprintf(stderr, "  decode: %s\n", d->err); return; }
    CHECK(rec_nexc(d) == want_exceptions);
    CHECK(encodes_back(T->c, T->n, d, 300));
    listed L;
    CHECK(list(T->c, T->n, &L) == VG_OK);
    if (P->version == 1) {
        CHECK(d->content.n == T->ncooked + T->nform2);
        CHECK(d->content.n >= T->ncooked && memcmp(d->content.p, T->cooked, T->ncooked) == 0);
        CHECK(d->content.n == T->ncooked + T->nform2 && memcmp(d->content.p + T->ncooked, T->form2, T->nform2) == 0);
        CHECK(L.count == (T->nform2 ? 2 : 1));
        CHECK(strcmp(L.path[0], "data") == 0 && L.where[0] == VG_IN_CONTENT && L.at[0] == 0 && L.n[0] == T->ncooked && L.size[0] == T->ncooked);
        if (T->nform2) CHECK(strcmp(L.path[1], "form2") == 0 && L.where[1] == VG_IN_CONTENT && L.at[1] == T->ncooked && L.n[1] == T->nform2);
    } else {
        /* every sector's user data, in order, nothing else; one member over all of it */
        CHECK(d->content.n == T->nall && memcmp(d->content.p, T->all, T->nall) == 0);
        CHECK(d->content.n <= T->n);
        CHECK(L.count == 1 && strcmp(L.path[0], "data") == 0 && L.where[0] == VG_IN_CONTENT && L.at[0] == 0 &&
              L.n[0] == T->nall && L.size[0] == T->nall);
    }
    dres d2;
    decode(T->c, T->n, &d2);
    CHECK(d2.rc == VG_OK && d2.record.n == d->record.n && memcmp(d2.record.p, d->record.p, d->record.n) == 0);
    dres_free(&d2);
}

/* --------------------------------------------------------------------------------------------------------- tests */

static void test_own_writer(void)
{
    /* Our sector writer must satisfy the definitions it was written from. */
    int kinds[3] = { T_MODE1, T_FORM1, T_FORM2 };
    uint8_t subs[3][4] = { { 0 }, { 0, 0, 8, 0 }, { 1, 1, 0x64, 1 } };
    track T = make_track(kinds, subs, 3, 150);
    CHECK(t_ecc_ok(T.c, 0));
    CHECK(t_ecc_ok(T.c + SEC, 1));
    CHECK(!t_ecc_ok(T.c + SEC, 0));          /* Mode 2's parity is over a zero header, not the real one */
    CHECK(get32(T.c + 2064) == t_edc(T.c, 2064));
    T.c[100] ^= 1;
    CHECK(!t_ecc_ok(T.c, 0));
    track_free(&T);
}

static void test_mode1(void)
{
    enum { N = 60 };
    int kinds[N];
    for (int i = 0; i < N; ++i) kinds[i] = T_MODE1;
    track T = make_track(kinds, NULL, N, 150);   /* 00:02:00, LBA 0 */
    dres d;
    check_track(&T, 0, &d);
    CHECK(d.content.n == (size_t)N * 2048);       /* nothing but the cooked image, in both versions */
    if (P->version == 1) {
        CHECK(d.record.n == 45);                  /* a clean Mode 1 track: header and one run */
        CHECK(REC_NRUNS(&d) == 1 && REC_NSUBS(&d) == 0);
    } else {
        /* "CDS2", 60, 150 (two bytes), no subheaders, one run, no exceptions; the run: 60 sectors of kind 1 */
        static const uint8_t want[] = { 'C', 'D', 'S', '2', 60, 0x96, 0x01, 0, 1, 0, 60, 1 };
        CHECK(d.record.n == sizeof want && memcmp(d.record.p, want, sizeof want) == 0);
    }
    dres_free(&d);
    track_free(&T);
}

static void test_mode2_mixed(void)
{
    /* A PlayStation-like track at 30:00:00: Form 1 files (data, then an end-of-file subheader), an interleaved XA
     * stream of Form 2 audio and Form 1 video, a zero-subheader Form 1 sector, and Form 2 postgap with EDC left out. */
    enum { N = 64 };
    int kinds[N];
    uint8_t subs[N][4];
    for (int i = 0; i < N; ++i) {
        uint8_t data[4] = { 0, 0, 0x08, 0 }, eof[4] = { 0, 0, 0x89, 0 }, audio[4] = { 1, 1, 0x64, 1 }, video[4] = { 1, 1, 0x48, 0 };
        uint8_t post[4] = { 0, 0, 0x20, 0 }, zero[4] = { 0 };
        if (i < 20) { kinds[i] = T_FORM1; memcpy(subs[i], i == 19 ? eof : data, 4); }
        else if (i < 44) { kinds[i] = i % 4 == 0 ? T_FORM2 : T_FORM1; memcpy(subs[i], i % 4 == 0 ? audio : video, 4); }
        else if (i == 44) { kinds[i] = T_FORM1; memcpy(subs[i], zero, 4); }
        else if (i < 54) { kinds[i] = T_FORM1; memcpy(subs[i], data, 4); }
        else { kinds[i] = T_FORM2_NOEDC; memcpy(subs[i], post, 4); }
    }
    track T = make_track(kinds, (const uint8_t (*)[4])subs, N, 30 * 4500);
    dres d;
    check_track(&T, 0, &d);
    /* The runs: Form 1 to sector 20, then 6 alternations of Form 2 / Form 1 for the stream, Form 1 to the postgap,
     * Form 2 without EDC. The subheader runs: data, eof, one for each change of subheader in the stream (12), none for
     * the zero one, data, postgap. */
    if (P->version == 1) {
        CHECK(REC_NRUNS(&d) == 1 + 12 + 1);
        CHECK(REC_NSUBS(&d) == 2 + 12 + 1 + 1);
        CHECK(d.record.n == 32 + 13 * REC_NRUNS(&d) + 16 * REC_NSUBS(&d));
    } else {
        /* Version 2's runs are of one kind and one subheader: data, eof, the stream's 12 alternations, the zero
         * subheader, data, postgap: 17 runs of two bytes each, over a dictionary of 5 subheaders (data, eof, audio,
         * video, postgap). The header: magic, 64, 135000 (three bytes), 5, 17, 0. */
        CHECK(rec2_field(&d, 2) == 5 && rec2_field(&d, 3) == 17);
        CHECK(d.record.n == 4 + 1 + 3 + 1 + 1 + 1 + 5 * 8 + 17 * 2);
        static const uint8_t dict[5][8] = { { 0, 0, 8, 0, 0, 0, 8, 0 }, { 0, 0, 0x89, 0, 0, 0, 0x89, 0 },
                                            { 1, 1, 0x64, 1, 1, 1, 0x64, 1 }, { 1, 1, 0x48, 0, 1, 1, 0x48, 0 },
                                            { 0, 0, 0x20, 0, 0, 0, 0x20, 0 } };
        CHECK(d.record.n > 11 + 40 && memcmp(d.record.p + 11, dict, 40) == 0);   /* in the order of first use */
    }
    CHECK(rec_start(&d) == 30 * 4500);           /* the start address */
    dres_free(&d);
    track_free(&T);
}

static void test_damage(void)
{
    enum { N = 24 };
    int kinds[N];
    for (int i = 0; i < N; ++i) kinds[i] = T_MODE1;
    track T = make_track(kinds, NULL, N, 150);
    dres d;

    /* A wrong EDC: one exception of one byte (four bytes of span header, one of data). */
    T.c[3 * SEC + 2065] ^= 0x40;
    check_track(&T, 1, &d);
    /* version 2: the 12 bytes of a clean record, and the exception: sector 3, one span at 2065 (two bytes), 1 byte */
    CHECK(d.record.n == (P->version == 1 ? 45 + 16 + 5 : 12u + 1 + 1 + 2 + 1 + 1));
    dres_free(&d);

    /* Two differences three equal bytes apart (an EDC byte and a reserved byte of sector 4): version 1 keeps them in
     * one span (its span header costs four bytes), version 2 in two (its spans cost two). */
    T.c[4 * SEC + 2064] ^= 0x01;
    T.c[4 * SEC + 2068] = 0x01;
    check_track(&T, 2, &d);
    CHECK(d.record.n == (P->version == 1 ? 45 + 16 + 5 + 16 + 4 + 5
                                         : 12u + 6 + 1 + 1 + (2 + 1 + 1) + (1 + 1 + 1)));
    dres_free(&d);

    /* A damaged address in a header (still valid BCD), a damaged mode byte (the sector keeps its place in the
     * cooked image), a non-zero reserved field, and a damaged P parity byte: one exception each. */
    T.c[5 * SEC + 13] = 0x59;
    T.c[6 * SEC + 15] = 0x41;
    T.c[7 * SEC + 2070] = 0x01;
    T.c[8 * SEC + 2100] ^= 0xff;
    check_track(&T, 6, &d);
    dres_free(&d);

    /* A damaged first header: the start is taken from sectors 1 and 2, so it costs one exception, not one a sector. */
    T.c[14] = 0x01;
    check_track(&T, 7, &d);
    CHECK(rec_start(&d) == 150);
    dres_free(&d);
    track_free(&T);

    /* A sector with no sync (RAW: all of it in region B) and a formless Mode 2 sector inside a Mode 2 track. */
    int k2[8] = { T_FORM1, T_FORM1, T_NOSYNC, T_FORM1, T_FORMLESS, T_FORM2, T_FORM1, T_FORM1 };
    uint8_t subs[8][4];
    for (int i = 0; i < 8; ++i) { subs[i][0] = 0; subs[i][1] = 0; subs[i][2] = k2[i] == T_FORM2 ? 0x20 : 0x08; subs[i][3] = 0; }
    track T2 = make_track(k2, (const uint8_t (*)[4])subs, 8, 150);
    check_track(&T2, 0, &d);
    CHECK(d.content.n == (P->version == 1 ? 8 * 2048 : 5 * 2048) + 2352 + 2336 + 2324);
    dres_free(&d);
    track_free(&T2);
}

static int fullwrite(void *ctx, const void *b, size_t n) { (void)ctx; (void)b; (void)n; return VG_ERR; }
static int failread(void *ctx, uint64_t at, void *buf, size_t n) { (void)ctx; (void)at; (void)buf; (void)n; return VG_ERR; }

/* A reader of any size whose every sector is the first sector of firstsector (recognise reads only that one). */
static const uint8_t *firstsector;
static int firstsector_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    (void)ctx;
    for (size_t k = 0; k < n; ++k) ((uint8_t *)buf)[k] = firstsector[(at + k) % SEC];
    return VG_OK;
}

/* Version 2's record, written here from its description with a varint writer of our own. runs: count, kind + 8 * sub
 * pairs. */
static size_t vput(uint8_t *p, uint64_t v) { size_t n = 0; while (v >= 0x80) { p[n++] = (uint8_t)(v | 0x80); v >>= 7; } p[n++] = (uint8_t)v; return n; }
static size_t mk2(uint8_t *out, uint64_t nsectors, uint64_t start, uint64_t ndict, const uint8_t *dict, size_t dictbytes,
                  uint64_t nruns, const uint64_t *runs, size_t nrunvalues, uint64_t nexc, const uint8_t *exc, size_t excbytes)
{
    size_t n = 4;
    memcpy(out, "CDS2", 4);
    n += vput(out + n, nsectors); n += vput(out + n, start); n += vput(out + n, ndict); n += vput(out + n, nruns); n += vput(out + n, nexc);
    if (dictbytes) memcpy(out + n, dict, dictbytes);
    n += dictbytes;
    for (size_t k = 0; k < nrunvalues; ++k) n += vput(out + n, runs[k]);
    if (excbytes) memcpy(out + n, exc, excbytes);
    n += excbytes;
    return n;
}

/* The records of version 2 that lie, over the content of a 4-sector Mode 1 track (or of the same track as Form 1:
 * the content is the same 4 * 2048 bytes). */
static void record_lies2(const dres *d, const track *T)
{
    char err[256];
    ptest_mem mc, mr;
    vg_reader content = ptest_reader(&mc, d->content.p, d->content.n);
    uint8_t *rec = malloc(64 + 2 * SEC), *x = malloc(16 + 2 * SEC);
    static const uint8_t sub[8] = { 1, 2, 8, 0, 1, 2, 8, 0 };
    size_t n;
#define OPENS(len, yes) do { vg_reader rr = ptest_reader(&mr, rec, (len)); \
        uint64_t sz_ = P->encoded_size(&content, &rr, err, sizeof err); \
        void *E_ = P->encoder_open(&content, &rr, err, sizeof err); \
        CHECK((sz_ != UINT64_MAX) == (yes) && (E_ != NULL) == (yes)); if (E_) P->encoder_close(E_); } while (0)

    /* The record decode made is the one the description says. */
    uint64_t r1[] = { 4, 1 };
    n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 0, NULL, 0);
    CHECK(n == d->record.n && memcmp(rec, d->record.p, n) == 0);
    OPENS(n, 1);
    OPENS(n - 1, 0);                                            /* cut short */
    OPENS(0, 0);
    rec[n] = 0; OPENS(n + 1, 0);                                /* a byte after the end */
    rec[0] = 'X'; OPENS(n, 0);
    n = mk2(rec, 5, 150, 0, NULL, 0, 1, r1, 2, 0, NULL, 0); OPENS(n, 0);   /* runs short of the sectors */
    n = mk2(rec, 0, 150, 0, NULL, 0, 1, r1, 2, 0, NULL, 0); OPENS(n, 0);
    n = mk2(rec, 450001, 150, 0, NULL, 0, 1, r1, 2, 0, NULL, 0); OPENS(n, 0);
    n = mk2(rec, 4, 450000, 0, NULL, 0, 1, r1, 2, 0, NULL, 0); OPENS(n, 0); /* an address BCD cannot write */
    n = mk2(rec, 4, 449999, 0, NULL, 0, 1, r1, 2, 0, NULL, 0); OPENS(n, 1);
    uint64_t r7[] = { 4, 7 }, r0[] = { 4, 0 }, rc0[] = { 0, 1, 4, 1 }, r3[] = { 3, 1 }, r5[] = { 5, 1 };
    n = mk2(rec, 4, 150, 0, NULL, 0, 1, r7, 2, 0, NULL, 0); OPENS(n, 0);   /* an unknown kind */
    n = mk2(rec, 4, 150, 0, NULL, 0, 1, r0, 2, 0, NULL, 0); OPENS(n, 0);
    n = mk2(rec, 4, 150, 0, NULL, 0, 2, rc0, 4, 0, NULL, 0); OPENS(n, 0);  /* a run of no sectors */
    n = mk2(rec, 4, 150, 0, NULL, 0, 1, r3, 2, 0, NULL, 0); OPENS(n, 0);   /* runs that do not add up */
    n = mk2(rec, 4, 150, 0, NULL, 0, 1, r5, 2, 0, NULL, 0); OPENS(n, 0);
    n = mk2(rec, 4, 150, 0, NULL, 0, 2, r1, 2, 0, NULL, 0); OPENS(n, 0);   /* a run counted but missing */
    n = mk2(rec, 4, 150, 1000, NULL, 0, 1, r1, 2, 0, NULL, 0); OPENS(n, 0);/* a dictionary longer than the record */
    uint64_t m1s[] = { 4, 1 + 8 * 1 }, f1s[] = { 4, 2 + 8 * 1 }, f1s2[] = { 4, 2 + 8 * 2 };
    n = mk2(rec, 4, 150, 1, sub, 8, 1, m1s, 2, 0, NULL, 0); OPENS(n, 0);   /* a subheader on Mode 1 */
    n = mk2(rec, 4, 150, 1, sub, 8, 1, f1s2, 2, 0, NULL, 0); OPENS(n, 0);  /* a subheader past the dictionary */
    n = mk2(rec, 4, 150, 1, sub, 8, 1, f1s, 2, 0, NULL, 0); OPENS(n, 1);   /* Form 1 with it: fine, and it is used */
    {
        vg_reader rr = ptest_reader(&mr, rec, n);
        void *E = P->encoder_open(&content, &rr, err, sizeof err);
        uint8_t out[24];
        CHECK(E && P->encode(E, 2 * SEC, out, 24, err, sizeof err) == VG_OK && out[15] == 2 && memcmp(out + 16, sub, 8) == 0);
        if (E) P->encoder_close(E);
    }
    /* An over-long varint (eleven bytes) where the sector count goes. */
    memcpy(rec, "CDS2", 4); memset(rec + 4, 0x80, 10); rec[14] = 0; OPENS(15, 0);

    /* A sector-wide exception in sector 1 (valid: it replaces it whole by sector 2's bytes), then broken ones. */
    size_t xn;
#define EXC(gap, nspans, g, len) (xn = 0, xn += vput(x + xn, gap), xn += vput(x + xn, nspans), xn += vput(x + xn, g), \
                                  xn += vput(x + xn, len), memcpy(x + xn, T->c + 2 * SEC, SEC), xn += (len) <= SEC ? (len) : SEC)
    EXC(1, 1, 0, SEC); n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 1, x, xn); OPENS(n, 1);
    {
        vg_reader rr = ptest_reader(&mr, rec, n);
        void *E = P->encoder_open(&content, &rr, err, sizeof err);
        uint8_t out[SEC];
        CHECK(E && P->encode(E, SEC, out, SEC, err, sizeof err) == VG_OK && memcmp(out, T->c + 2 * SEC, SEC) == 0);
        CHECK(E && P->encode(E, 0, out, SEC, err, sizeof err) == VG_OK && memcmp(out, T->c, SEC) == 0);
        if (E) P->encoder_close(E);
    }
    EXC(1, 1, 0, SEC + 1); n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 1, x, xn); OPENS(n, 0);   /* past the sector */
    EXC(1, 1, 1, SEC); n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 1, x, xn); OPENS(n, 0);       /* offset + length past it */
    EXC(4, 1, 0, SEC); n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 1, x, xn); OPENS(n, 0);       /* no such sector */
    EXC(1, 0, 0, SEC); n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 1, x, xn); OPENS(n, 0);       /* no spans */
    EXC(1, 1, 0, 0); n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 1, x, xn); OPENS(n, 0);         /* an empty span */
    EXC(1, 2, 0, SEC); n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 1, x, xn); OPENS(n, 0);       /* a span missing */
    EXC(1, 1, 0, SEC); n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 2, x, xn); OPENS(n, 0);       /* an exception missing */
    EXC(1, 1, 0, SEC); n = mk2(rec, 4, 150, 0, NULL, 0, 1, r1, 2, 0, x, xn); OPENS(n, 0);       /* one too many */
#undef EXC
#undef OPENS
    free(rec); free(x);
}

static void test_refusals(void)
{
    char err[256];
    dres d;
    int kinds[4] = { T_MODE1, T_MODE1, T_MODE1, T_MODE1 };
    track T = make_track(kinds, NULL, 4, 150);

    /* Not a track: not a whole number of sectors, empty, no sync, an invalid header. */
    CHECK(!recognise(T.c, T.n - 1) && decode(T.c, T.n - 1, &d) == VG_ERR && d.err[0]); dres_free(&d);
    CHECK(!recognise(T.c, 0) && decode(T.c, 0, &d) == VG_ERR); dres_free(&d);
    uint8_t *bad = malloc(T.n);
    memcpy(bad, T.c, T.n); bad[5] = 0;
    CHECK(!recognise(bad, T.n) && decode(bad, T.n, &d) == VG_ERR); dres_free(&d);
    memcpy(bad, T.c, T.n); bad[13] = 0x60;        /* 60 seconds */
    CHECK(!recognise(bad, T.n) && decode(bad, T.n, &d) == VG_ERR); dres_free(&d);
    memcpy(bad, T.c, T.n); bad[15] = 3;
    CHECK(!recognise(bad, T.n));
    free(bad);
    listed L;
    CHECK(list(T.c, T.n - 1, &L) == VG_ERR && L.count == 0);

    /* A track longer than a header can address: refused without reading past the first sector. */
    {
        firstsector = T.c;
        vg_reader big = { NULL, (uint64_t)450001 * SEC, firstsector_read };
        CHECK(!P->recognise(&big));
        big.size = (uint64_t)450000 * SEC;
        CHECK(P->recognise(&big));
    }

    /* A writer that runs out of room: decode returns VG_ERR. */
    CHECK(decode(T.c, T.n, &d) == VG_OK);
    ptest_buf rb = { 0 };
    ptest_mem m;
    vg_reader r = ptest_reader(&m, T.c, T.n);
    vg_writer wfull = { NULL, NULL }, wr = ptest_writer(&rb);
    wfull.write = fullwrite;
    CHECK(P->decode(&r, &wfull, &wr, err, sizeof err) == VG_ERR);
    free(rb.p);

    /* Records that lie. Each is refused by both encoded_size and encoder_open. */
    ptest_mem mc, mr;
    vg_reader content = ptest_reader(&mc, d.content.p, d.content.n);
    if (P->version == 2) record_lies2(&d, &T);
    else {
    uint8_t *rec = malloc(d.record.n + 16 + 4 + SEC);   /* room for one sector-wide exception */
#define REFUSED(len) do { vg_reader rr = ptest_reader(&mr, rec, (len)); \
        CHECK(P->encoded_size(&content, &rr, err, sizeof err) == UINT64_MAX); \
        void *E_ = P->encoder_open(&content, &rr, err, sizeof err); CHECK(E_ == NULL); if (E_) P->encoder_close(E_); } while (0)
#define RESET() memcpy(rec, d.record.p, d.record.n)
    RESET(); REFUSED(d.record.n - 1);
    RESET(); REFUSED(0);
    RESET(); rec[0] = 'X'; REFUSED(d.record.n);
    RESET(); put32(rec + 4, 5); REFUSED(d.record.n);               /* one sector more than the content holds */
    RESET(); put32(rec + 4, 0); REFUSED(d.record.n);
    RESET(); put32(rec + 8, 450000); REFUSED(d.record.n);
    RESET(); rec[32 + 4] = 7; REFUSED(d.record.n);                 /* an unknown kind */
    RESET(); rec[32 + 4] = 0; REFUSED(d.record.n);
    RESET(); put32(rec + 32, 1); REFUSED(d.record.n);              /* the first run not at sector 0 */
    RESET(); rec[32 + 5] = 1; REFUSED(d.record.n);                 /* a B offset that is not the running sum */
    RESET(); put32(rec + 12, 2); REFUSED(d.record.n);              /* counts that do not match the size */
    RESET(); put32(rec + 12, 0xffffffffu); REFUSED(d.record.n);
    /* A sector-wide exception in sector 1 (valid), then broken ones. */
    RESET();
    put32(rec + 20, 1); put32(rec + 24, 2352 + 4); put32(rec + 28, 0);
    uint8_t *e = rec + 45;
    put32(e, 1); put32(e + 4, 2352 + 4); memset(e + 8, 0, 8);
    e[16] = 0; e[17] = 0; e[18] = (uint8_t)(2352 & 0xff); e[19] = (uint8_t)(2352 >> 8);
    memcpy(e + 20, T.c + 2 * SEC, 2352);                            /* sector 1 replaced whole by sector 2's bytes */
    size_t elen = 45 + 16 + 2356;
    {
        vg_reader rr = ptest_reader(&mr, rec, elen);
        void *E = P->encoder_open(&content, &rr, err, sizeof err);
        CHECK(E != NULL);
        uint8_t out[SEC];
        if (E) { CHECK(P->encode(E, SEC, out, SEC, err, sizeof err) == VG_OK && memcmp(out, T.c + 2 * SEC, SEC) == 0); P->encoder_close(E); }
    }
    uint8_t keep[4]; memcpy(keep, e + 16, 4);
    e[18] = (uint8_t)(2353 & 0xff); e[19] = (uint8_t)(2353 >> 8); REFUSED(elen);   /* past the sector */
    memcpy(e + 16, keep, 4); e[16] = 1; REFUSED(elen);                              /* offset + length past it */
    memcpy(e + 16, keep, 4); put32(e, 4); REFUSED(elen);                            /* no such sector */
    put32(e, 1); e[8] = 1; REFUSED(elen);                                           /* offset not the running sum */
    e[8] = 0; e[18] = 0; e[19] = 0; REFUSED(elen);                                  /* an empty span */
    free(rec);
#undef REFUSED
#undef RESET
    }

    /* Content of the wrong size; an encode past the end; a content reader that fails. */
    {
        vg_reader rr = ptest_reader(&mr, d.record.p, d.record.n);
        vg_reader shortc = ptest_reader(&mc, d.content.p, d.content.n - 1);
        CHECK(P->encoder_open(&shortc, &rr, err, sizeof err) == NULL);
        CHECK(P->encoded_size(&shortc, &rr, err, sizeof err) == UINT64_MAX);
        vg_reader okc = ptest_reader(&mc, d.content.p, d.content.n);
        void *E = P->encoder_open(&okc, &rr, err, sizeof err);
        uint8_t out[16];
        CHECK(E && P->encode(E, T.n - 8, out, 16, err, sizeof err) == VG_ERR);
        CHECK(E && P->encode(E, UINT64_MAX - 4, out, 16, err, sizeof err) == VG_ERR);
        CHECK(E && P->encode(E, T.n, out, 0, err, sizeof err) == VG_OK);
        if (E) P->encoder_close(E);
        vg_reader badc = { NULL, d.content.n, failread };
        E = P->encoder_open(&badc, &rr, err, sizeof err);
        CHECK(E && P->encode(E, 0, out, 16, err, sizeof err) == VG_ERR);
        if (E) P->encoder_close(E);
    }
    dres_free(&d);
    track_free(&T);
}

static void test_fuzz(unsigned rounds)
{
    /* Random byte flips of a mixed track: decode must succeed exactly when the first sector is still a valid one, and
     * then rebuild the flipped track bit for bit. Flips land mostly where the regenerated fields are. */
    enum { N = 40 };
    int kinds[N];
    uint8_t subs[N][4];
    for (int i = 0; i < N; ++i) {
        kinds[i] = i < 10 ? T_MODE1 : i % 3 == 0 ? T_FORM2 : i % 7 == 0 ? T_FORMLESS : i == 33 ? T_NOSYNC : T_FORM1;
        subs[i][0] = (uint8_t)(i / 8); subs[i][1] = 0; subs[i][2] = kinds[i] == T_FORM2 ? 0x24 : 0x08; subs[i][3] = 0;
    }
    track T = make_track(kinds, (const uint8_t (*)[4])subs, N, 150);
    uint8_t *c = malloc(T.n);
    int bad = 0, decoded = 0;
    for (unsigned r = 0; r < rounds; ++r) {
        memcpy(c, T.c, T.n);
        unsigned flips = 1 + (unsigned)(rnd() % 16);
        for (unsigned f = 0; f < flips; ++f) {
            uint64_t sec = rnd() % N, pos;
            switch (rnd() % 4) {
            case 0: pos = rnd() % 24; break;                    /* sync, header, subheader */
            case 1: pos = 2064 + rnd() % (SEC - 2064); break;   /* EDC, zero field, parity */
            default: pos = rnd() % SEC; break;
            }
            c[sec * SEC + pos] ^= (uint8_t)(1 + rnd() % 255);
        }
        dres d;
        int rc = decode(c, T.n, &d);
        if ((rc == VG_OK) != (recognise(c, T.n) != 0)) ++bad;
        if (rc == VG_OK) { ++decoded; if (!encodes_back(c, T.n, &d, 4)) ++bad; }
        dres_free(&d);
    }
    CHECK(bad == 0);
    CHECK(decoded > (int)rounds / 2);

    /* Random byte flips, truncations and extensions of a record: never a crash; encoded_size and encoder_open agree;
     * an encoder that opens encodes the whole track (or says it cannot). */
    dres d;
    CHECK(decode(T.c, T.n, &d) == VG_OK);
    uint8_t *rec = malloc(d.record.n + 64), *out = malloc(T.n + SEC);
    char err[256];
    int disagree = 0, opened = 0;
    for (unsigned r = 0; r < rounds * 4; ++r) {
        memcpy(rec, d.record.p, d.record.n);
        size_t n = d.record.n;
        unsigned what = (unsigned)(rnd() % 8);
        if (what == 0) n = rnd() % (d.record.n + 1);
        else if (what == 1) { size_t add = 1 + rnd() % 64; for (size_t k = 0; k < add; ++k) rec[n + k] = (uint8_t)rnd(); n += add; }
        else { unsigned flips = 1 + (unsigned)(rnd() % 6); for (unsigned f = 0; f < flips; ++f) rec[rnd() % n] ^= (uint8_t)(1u << (rnd() % 8)); }
        ptest_mem mc, mr;
        vg_reader content = ptest_reader(&mc, d.content.p, d.content.n), record = ptest_reader(&mr, rec, n);
        uint64_t size = P->encoded_size(&content, &record, err, sizeof err);
        void *E = P->encoder_open(&content, &record, err, sizeof err);
        if ((size != UINT64_MAX) != (E != NULL)) ++disagree;
        if (E) {
            ++opened;
            if (size <= T.n + SEC) P->encode(E, 0, out, (size_t)size, err, sizeof err);
            P->encoder_close(E);
        }
    }
    CHECK(disagree == 0);
    CHECK(opened > 0);
    free(rec); free(out); free(c);
    dres_free(&d);
    track_free(&T);
}

static void test_registry(void)
{
    CHECK(vg_plugin_find("CDSECTOR", 1) == &vg_plugin_cdsector);
    CHECK(vg_plugin_find("CDSECTOR", 2) == &vg_plugin_cdsector2);
    CHECK(vg_plugin_find("CDSECTOR", 3) == NULL);
    CHECK(P->version == (P == &vg_plugin_cdsector ? 1u : 2u) && strcmp(P->name, "CDSECTOR") == 0 && P->nsides == 0);
    CHECK(P->abi == VG_PLUGIN_ABI && P->decode && P->encode && P->encoder_open && P->encoder_close && P->encoded_size);
}

/* ------------------------------------------------------------------------------------------------ a real track */

typedef struct { int fd; } fileio;
static int file_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    fileio *F = (fileio *)ctx;
    uint8_t *p = (uint8_t *)buf;
    while (n) {
        ssize_t r = pread(F->fd, p, n, (off_t)at);
        if (r <= 0) return VG_ERR;
        p += r; at += (uint64_t)r; n -= (size_t)r;
    }
    return VG_OK;
}

static void test_real(const char *path)
{
    fileio F = { open(path, O_RDONLY) };
    CHECK(F.fd >= 0);
    if (F.fd < 0) return;
    off_t size = lseek(F.fd, 0, SEEK_END);
    vg_reader c = { &F, (uint64_t)size, file_read };
    CHECK(P->recognise(&c));
    struct timespec t0, t1, t2;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    dres d;
    memset(&d, 0, sizeof d);
    vg_writer wc = ptest_writer(&d.content), wr = ptest_writer(&d.record);
    char err[256] = "";
    int rc = P->decode(&c, &wc, &wr, err, sizeof err);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    CHECK(rc == VG_OK);
    if (rc != VG_OK) { fprintf(stderr, "  %s: %s\n", path, err); close(F.fd); return; }

    /* Encoded back whole, a megabyte at a time, equal to the file. */
    ptest_mem mc, mr;
    vg_reader content = ptest_reader(&mc, d.content.p, d.content.n), record = ptest_reader(&mr, d.record.p, d.record.n);
    CHECK(P->encoded_size(&content, &record, err, sizeof err) == (uint64_t)size);
    void *E = P->encoder_open(&content, &record, err, sizeof err);
    CHECK(E != NULL);
    size_t chunk = 1u << 20;
    uint8_t *a = malloc(chunk), *b = malloc(chunk);
    int same = E != NULL;
    for (uint64_t at = 0; same && at < (uint64_t)size; at += chunk) {
        size_t n = (uint64_t)size - at < chunk ? (size_t)((uint64_t)size - at) : chunk;
        same = P->encode(E, at, a, n, err, sizeof err) == VG_OK && file_read(&F, at, b, n) == VG_OK && memcmp(a, b, n) == 0;
    }
    clock_gettime(CLOCK_MONOTONIC, &t2);
    CHECK(same);
    for (unsigned k = 0; same && k < 200; ++k) {
        uint64_t at = rnd() % (uint64_t)size, n = 1 + rnd() % (2 * SEC);
        if (n > (uint64_t)size - at) n = (uint64_t)size - at;
        same = P->encode(E, at, a, n, err, sizeof err) == VG_OK && file_read(&F, at, b, n) == VG_OK && memcmp(a, b, n) == 0;
    }
    CHECK(same);

    /* Version 2: the content is every sector's user data in order, each found here by our own reading of the sector. */
    uint8_t s[SEC], mine[SEC];
    if (P->version == 2) {
        uint64_t at = 0;
        int layout_ok = 1;
        for (uint64_t i = 0; layout_ok && i < (uint64_t)size / SEC; ++i) {
            file_read(&F, i * SEC, s, SEC);
            unsigned off, len;
            if (s[0] != 0 || s[1] != 0xff || s[11] != 0) { off = 0; len = SEC; }
            else if (s[15] == 1) { off = 16; len = 2048; }
            else if (memcmp(s + 16, s + 20, 4) != 0) { off = 16; len = 2336; }
            else if (s[18] & 0x20) { off = 24; len = 2324; }
            else { off = 24; len = 2048; }
            layout_ok = at + len <= d.content.n && memcmp(d.content.p + at, s + off, len) == 0;
            at += len;
        }
        CHECK(layout_ok && at == d.content.n);
        CHECK(d.content.n <= (uint64_t)size);
    }

    /* Version 1: the cooked image, a Mode 1 or Form 1 sector's user data at its sector number times 2048. And our own
     * sector writer, given a real sector's data, writes the real sector. */
    int cooked_ok = 1, writer_ok = 1, checked = 0;
    for (unsigned k = 0; k < 64; ++k) {
        uint64_t i = k < 32 ? k : rnd() % ((uint64_t)size / SEC);
        file_read(&F, i * SEC, s, SEC);
        if (s[15] == 1 || (s[15] == 2 && !(s[18] & 0x20) && memcmp(s + 16, s + 20, 4) == 0)) {
            unsigned off = s[15] == 1 ? 16 : 24;
            if (P->version == 1 && memcmp(d.content.p + i * 2048, s + off, 2048) != 0) cooked_ok = 0;
            unsigned frame = (s[12] >> 4) * 45000u + (s[12] & 15) * 4500u + (s[13] >> 4) * 750u + (s[13] & 15) * 75u + (s[14] >> 4) * 10u + (s[14] & 15);
            t_make(mine, s[15] == 1 ? T_MODE1 : T_FORM1, frame, s + 16, s + off);
            if (memcmp(mine, s, SEC) == 0) ++checked; else writer_ok = 0;
        }
    }
    CHECK(cooked_ok);
    CHECK(writer_ok && checked > 0);
    if (P->version == 1)
        fprintf(stderr, "  v1 %s\n    %llu sectors; record %zu bytes (%u runs, %u subheader runs, %u exception sectors); "
                "content %zu; ", path, (unsigned long long)size / SEC, d.record.n, REC_NRUNS(&d), REC_NSUBS(&d), REC_NEXC(&d),
                d.content.n);
    else
        fprintf(stderr, "  v2 %s\n    %llu sectors; record %zu bytes (%llu runs, %llu subheaders, %llu exception sectors); "
                "content %zu (%.3f of the track); ", path, (unsigned long long)size / SEC, d.record.n,
                (unsigned long long)rec2_field(&d, 3), (unsigned long long)rec2_field(&d, 2),
                (unsigned long long)rec2_field(&d, 4), d.content.n, (double)d.content.n / (double)size);
    fprintf(stderr, "decode %.2f s, encode %.2f s\n", (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9,
            (t2.tv_sec - t1.tv_sec) + (t2.tv_nsec - t1.tv_nsec) / 1e9);
    free(a); free(b);
    if (E) P->encoder_close(E);
    dres_free(&d);
    close(F.fd);
}

int main(int argc, char **argv)
{
    (void)ptest_slurp;   /* (ptest.h's file reader: the real tracks here are read through pread instead) */
    test_own_writer();
    const vg_plugin *versions[2] = { &vg_plugin_cdsector, &vg_plugin_cdsector2 };
    for (int v = 0; v < 2; ++v) {
        P = versions[v];
        int before = ptest_failed;
        test_registry();
        test_mode1();
        test_mode2_mixed();
        test_damage();
        test_refusals();
        test_fuzz(400);
        for (int i = 1; i < argc; ++i) test_real(argv[i]);
        fprintf(stderr, "version %u: %d failures\n", P->version, ptest_failed - before);
    }
    return PTEST_DONE();
}
