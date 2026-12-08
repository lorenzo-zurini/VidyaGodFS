/* test_fsb.c - the FSB plugin, version 1: sound banks of every kind made here (FSB3 with full and basic headers, FSB4,
 * FSB5 versions 0 and 1 with chunks, names, samples out of offset order and sharing an offset, several FSB5 banks back
 * to back as in Unity's .resource, an FMOD Studio bank) round-trip bit for bit, every sample's data reads back from the
 * content at its member's extent, the paths follow the stated rules, the record holds the skeleton only (no sample's
 * bytes), and an encrypted Studio bank, damaged banks and damaged records are refused without a crash.
 *
 * Extra arguments are real files to round-trip too (read only), with their members and record sizes reported.
 * Run it under ASan (VGFS_SANITIZE=ON) for the fuzz loops to mean something.
 */
#include "ptest.h"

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

static int do_decode(const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return P->decode(&r, &cw, &rw, err, 256);
}

static int recognised(const unsigned char *a, size_t n)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    return P->recognise(&r);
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

/* ---- banks made here ---------------------------------------------------------------------------------------------- */

static void put(ptest_buf *b, const void *d, size_t n) { if (n) ptest_buf_write(b, d, n); }
static void p16(ptest_buf *b, uint32_t v) { unsigned char t[2] = { (unsigned char)v, (unsigned char)(v >> 8) }; put(b, t, 2); }
static void p32(ptest_buf *b, uint32_t v) { unsigned char t[4]; for (int i = 0; i < 4; ++i) t[i] = (unsigned char)(v >> (8 * i)); put(b, t, 4); }
static void s32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void zeros(ptest_buf *b, size_t n) { for (size_t i = 0; i < n; ++i) { unsigned char z = 0; put(b, &z, 1); } }

/* a sample: its name (NULL: none), its data */
typedef struct tsamp { const char *name; const unsigned char *data; size_t n; } tsamp;

static unsigned char *DATA[8];
static size_t DATAN[8] = { 3000, 4096, 1, 70000, 32, 999, 5000, 12345 };

static void make_sources(void)
{
    for (int i = 0; i < 8; ++i) {
        DATA[i] = malloc(DATAN[i]);
        for (size_t k = 0; k < DATAN[i]; ++k) DATA[i][k] = (unsigned char)(i % 2 ? rnd() : (k * (i + 3)) >> 2);
    }
}

/* FSB3 (v 3.1, 80-byte headers) or FSB4 (80-byte headers); basic: flag 0x2, every sample after the first 8 bytes;
 * shpad: bytes after the sample headers within their stated size; tail: data bytes after the last sample */
/* shared (NULL: none): shared[i] != 0, sample i has its header only, its data the sample's before it */
static ptest_buf make_fsb34s(int four, int basic, const tsamp *s, size_t ns, size_t shpad, size_t tail, const int *shared)
{
    ptest_buf b = { 0 };
    size_t shs = shpad, ds = tail;
    for (size_t i = 0; i < ns; ++i) { shs += (basic && i) ? 8 : 80; ds += shared && shared[i] ? 0 : s[i].n; }
    put(&b, four ? "FSB4" : "FSB3", 4);
    p32(&b, (uint32_t)ns); p32(&b, (uint32_t)shs); p32(&b, (uint32_t)ds); p32(&b, four ? 0x40000 : 0x30001); p32(&b, basic ? 2 : 0);
    if (four) { zeros(&b, 8); for (int i = 0; i < 16; ++i) { unsigned char h = (unsigned char)(0xA0 + i); put(&b, &h, 1); } }
    for (size_t i = 0; i < ns; ++i) {
        if (basic && i) { p32(&b, (uint32_t)s[i].n / 2); p32(&b, (uint32_t)s[i].n); continue; }
        p16(&b, 80);
        char nm[30] = { 0 };
        if (s[i].name) memcpy(nm, s[i].name, strlen(s[i].name) < 30 ? strlen(s[i].name) : 30);
        put(&b, nm, 30);
        p32(&b, (uint32_t)s[i].n / 2); p32(&b, (uint32_t)s[i].n); p32(&b, 0); p32(&b, (uint32_t)s[i].n / 2 - 1);
        p32(&b, 0x400020); p32(&b, 44100); p16(&b, 255); p16(&b, 128); p16(&b, 128); p16(&b, 1);
        p32(&b, 0x3f800000); p32(&b, 0x461c4000); p32(&b, 0); p16(&b, 0); p16(&b, 0);
    }
    for (size_t i = 0; i < shpad; ++i) { unsigned char z = (unsigned char)(0x11 * (i + 1)); put(&b, &z, 1); }
    for (size_t i = 0; i < ns; ++i) if (!shared || !shared[i]) put(&b, s[i].data, s[i].n);
    for (size_t i = 0; i < tail; ++i) { unsigned char z = (unsigned char)(0x5A ^ i); put(&b, &z, 1); }
    return b;
}

static ptest_buf make_fsb34(int four, int basic, const tsamp *s, size_t ns, size_t shpad, size_t tail)
{
    return make_fsb34s(four, basic, s, ns, shpad, tail, NULL);
}

/* FSB5: version 0 or 1; samples laid out in `order` (a permutation of 0..ns-1; NULL: as given), each aligned to 32 with
 * zeros; share[i] != 0: sample i has sample share[i]-1's offset and no data of its own; chunks: per sample a chunk or
 * two; names: a name table */
static ptest_buf make_fsb5(int ver, const tsamp *s, size_t ns, const size_t *order, const int *share, int chunks, int names)
{
    ptest_buf b = { 0 }, sh = { 0 }, nt = { 0 }, data = { 0 };
    uint32_t *off = calloc(ns + 1, sizeof *off);
    for (size_t k = 0; k < ns; ++k) {
        size_t i = order ? order[k] : k;
        if (share && share[i]) continue;
        off[i] = (uint32_t)data.n;
        put(&data, s[i].data, s[i].n);
        zeros(&data, (32 - data.n % 32) % 32);
    }
    for (size_t i = 0; i < ns; ++i) if (share && share[i]) off[i] = off[share[i] - 1];
    for (size_t i = 0; i < ns; ++i) {
        uint64_t m = (chunks ? 1u : 0u) | (9u << 1) | (1u << 5) | ((uint64_t)(off[i] >> 5) << 7) | ((uint64_t)(s[i].n / 4) << 34);
        p32(&sh, (uint32_t)m); p32(&sh, (uint32_t)(m >> 32));
        if (chunks) {
            int two = i % 2;
            p32(&sh, (two ? 1u : 0u) | (4u << 1) | (3u << 25)); p32(&sh, 0x1234);            /* a loop chunk, 4 bytes */
            if (two) { p32(&sh, (10u << 1) | (11u << 25)); for (int k = 0; k < 10; ++k) { unsigned char c = (unsigned char)k; put(&sh, &c, 1); } }
        }
    }
    if (names) {
        ptest_buf str = { 0 };
        for (size_t i = 0; i < ns; ++i) { p32(&nt, (uint32_t)(4 * ns + str.n)); const char *nm = s[i].name ? s[i].name : ""; put(&str, nm, strlen(nm) + 1); }
        put(&nt, str.p, str.n);
        zeros(&nt, (16 - nt.n % 16) % 16);
        free(str.p);
    }
    put(&b, "FSB5", 4);
    p32(&b, (uint32_t)ver); p32(&b, (uint32_t)ns); p32(&b, (uint32_t)sh.n); p32(&b, (uint32_t)nt.n); p32(&b, (uint32_t)data.n); p32(&b, 15);
    zeros(&b, ver == 0 ? 4 : 0);
    zeros(&b, 8);
    for (int i = 0; i < 16; ++i) { unsigned char h = (unsigned char)(0x30 + i); put(&b, &h, 1); }
    zeros(&b, 8);
    if (sh.n) put(&b, sh.p, sh.n);
    if (nt.n) put(&b, nt.p, nt.n);
    if (data.n) put(&b, data.p, data.n);
    free(sh.p); free(nt.p); free(data.p); free(off);
    return b;
}

/* an FMOD Studio bank: RIFF "FEV " with FMT, a LIST of metadata, then SND: zeros up to a 32-byte boundary and the banks */
static ptest_buf make_fev(const ptest_buf *banks, size_t nb, int with_snd)
{
    ptest_buf b = { 0 };
    put(&b, "RIFF", 4); p32(&b, 0); put(&b, "FEV ", 4);
    put(&b, "FMT ", 4); p32(&b, 8); p32(&b, 125); p32(&b, 119);
    put(&b, "LIST", 4); p32(&b, 4 + 8 + 30); put(&b, "PROJ", 4); put(&b, "BNKI", 4); p32(&b, 30);
    for (int i = 0; i < 30; ++i) { unsigned char c = (unsigned char)(i * 7 + 1); put(&b, &c, 1); }
    put(&b, "STRR", 4); p32(&b, 5); put(&b, "odd!!", 5); zeros(&b, 1);   /* an odd chunk: RIFF's pad byte follows */
    if (with_snd) {
        size_t at = b.n;
        put(&b, "SND ", 4); p32(&b, 0);
        zeros(&b, (32 - b.n % 32) % 32);
        for (size_t i = 0; i < nb; ++i) { put(&b, banks[i].p, banks[i].n); if (i + 1 < nb) zeros(&b, 32); }
        size_t sz = b.n - at - 8;
        s32(b.p + at + 4, (uint32_t)sz);
        if (sz & 1) zeros(&b, 1);
    }
    s32(b.p + 4, (uint32_t)(b.n - 8));
    return b;
}

/* the member's bytes in the content are exactly `want` */
static int member_is(const listing *l, const ptest_buf *content, const char *path, const unsigned char *want, size_t n)
{
    const lmember *m = find_member(l, path);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return 0; }
    if (m->kind != VG_FILE || m->where != VG_IN_CONTENT || m->size != n) { fprintf(stderr, "  %s: size %llu, want %zu\n", path, (unsigned long long)m->size, n); return 0; }
    if (!n) return m->nx == 0;
    return m->nx == 1 && m->at + n <= content->n && memcmp(content->p + m->at, want, n) == 0;
}

/* the record holds no sample's bytes: smaller than the file less the content, plus its index and trailer */
static int record_is_skeleton(const ptest_buf *a, const ptest_buf *c, const ptest_buf *r, size_t slack)
{
    return c->n <= a->n && r->n <= (a->n - c->n) + slack;
}

static void case_fsb3(void)
{
    tsamp s[] = { { "vo_1_fortune_01.wav", DATA[0], DATAN[0] }, { "music\\loop.wav", DATA[1], DATAN[1] },
                  { "vo_machine_vending_idle_vox.wav", DATA[2], DATAN[2] }, { "empty.wav", NULL, 0 }, { "vo_1_fortune_01.wav", DATA[3], DATAN[3] } };
    ptest_buf a = make_fsb34(0, 0, s, 5, 8, 0), c, r;
    CHECK(recognised(a.p, a.n));
    CHECK(round_trip("fsb3", a.p, a.n, &c, &r, 200));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(c.n == DATAN[0] + DATAN[1] + DATAN[2] + DATAN[3]);
    CHECK(member_is(&l, &c, "vo_1_fortune_01.wav", DATA[0], DATAN[0]));
    CHECK(member_is(&l, &c, "music/loop.wav", DATA[1], DATAN[1]));
    CHECK(member_is(&l, &c, "vo_machine_vending_idle_vox.wa", DATA[2], DATAN[2]));   /* 30 bytes, no NUL */
    CHECK(member_is(&l, &c, "empty.wav", NULL, 0));
    CHECK(member_is(&l, &c, "vo_1_fortune_01.wav~2", DATA[3], DATAN[3]));
    CHECK(find_member(&l, "music") && find_member(&l, "music")->kind == VG_DIR);
    CHECK(l.n == 6);
    CHECK(record_is_skeleton(&a, &c, &r, 128));
    free_listing(&l); free(c.p); free(r.p); free(a.p);

    /* basic headers: the samples after the first have no names (their numbers) and their data's tail stays */
    tsamp t[] = { { "first", DATA[4], DATAN[4] }, { NULL, DATA[5], DATAN[5] }, { NULL, DATA[6], DATAN[6] } };
    a = make_fsb34(0, 1, t, 3, 0, 17);
    CHECK(round_trip("fsb3 basic", a.p, a.n, &c, &r, 100));
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 3);
    CHECK(member_is(&l, &c, "first", DATA[4], DATAN[4]));
    CHECK(member_is(&l, &c, "1", DATA[5], DATAN[5]));
    CHECK(member_is(&l, &c, "2", DATA[6], DATAN[6]));
    free_listing(&l); free(c.p); free(r.p); free(a.p);
}

/* Shared samples (Crysis Warhead): nameless samples with the lengths of the one before them and no data of their own */
static void case_shared(void)
{
    char err[256];
    listing l;
    ptest_buf c, r;
    tsamp s[] = { { "fire.wav", DATA[0], DATAN[0] }, { NULL, DATA[0], DATAN[0] }, { NULL, DATA[0], DATAN[0] },
                  { "b.wav", DATA[1], DATAN[1] }, { NULL, DATA[3], DATAN[3] }, { NULL, DATA[3], DATAN[3] } };
    const int sh[] = { 0, 1, 1, 0, 0, 1 };
    for (int four = 0; four < 2; ++four) {
        ptest_buf a = make_fsb34s(four, 0, s, 6, 0, four ? 9 : 0, sh);
        CHECK(round_trip(four ? "fsb4 shared" : "fsb3 shared", a.p, a.n, &c, &r, 200));
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 6);
        CHECK(c.n == DATAN[0] + DATAN[1] + DATAN[3]);
        CHECK(member_is(&l, &c, "fire.wav", DATA[0], DATAN[0]));
        CHECK(member_is(&l, &c, "1", DATA[0], DATAN[0]) && member_is(&l, &c, "2", DATA[0], DATAN[0]));
        CHECK(find_member(&l, "1") && find_member(&l, "2") && find_member(&l, "fire.wav") && find_member(&l, "1")->at == find_member(&l, "fire.wav")->at
              && find_member(&l, "2")->at == find_member(&l, "fire.wav")->at);
        CHECK(member_is(&l, &c, "b.wav", DATA[1], DATAN[1]));
        CHECK(member_is(&l, &c, "4", DATA[3], DATAN[3]) && member_is(&l, &c, "5", DATA[3], DATAN[3]));
        CHECK(find_member(&l, "5") && find_member(&l, "4") && find_member(&l, "5")->at == find_member(&l, "4")->at);
        CHECK(record_is_skeleton(&a, &c, &r, 160));
        free_listing(&l); free(c.p); free(r.p);
        /* a shared sample whose length of data is one more than the one before it: its own, and past the bank's */
        ptest_buf x = { 0 };
        put(&x, a.p, a.n);
        s32(x.p + (four ? 48 : 24) + 80 + 36, (uint32_t)DATAN[0] + 1);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "past"));
        free_listing(&l);
        CHECK(do_decode(x.p, x.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        /* ... or the same with a name, or another length in samples */
        memcpy(x.p, a.p, a.n);
        x.p[(four ? 48 : 24) + 80 + 2] = 'n';
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "past"));
        free_listing(&l);
        memcpy(x.p, a.p, a.n);
        s32(x.p + (four ? 48 : 24) + 5 * 80 + 32, (uint32_t)DATAN[3] / 2 + 1);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "sample 5's data runs past"));
        free_listing(&l);
        free(x.p); free(a.p);
    }
    /* nameless samples with the lengths of the one before them, when the data holds them all: their own data */
    tsamp t[] = { { "x.wav", DATA[0], DATAN[0] }, { NULL, DATA[0], DATAN[0] } };
    ptest_buf a = make_fsb34(0, 0, t, 2, 0, 0);
    CHECK(round_trip("fsb3 not shared", a.p, a.n, &c, &r, 100));
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 2 && c.n == 2 * DATAN[0]);
    CHECK(find_member(&l, "1") && find_member(&l, "1")->at == DATAN[0] && member_is(&l, &c, "1", DATA[0], DATAN[0]));
    free_listing(&l); free(c.p); free(r.p); free(a.p);
}

static void case_fsb4(void)
{
    tsamp s[12];
    char names[12][32];
    for (int i = 0; i < 12; ++i) {
        snprintf(names[i], sizeof names[i], i == 3 ? "caf\xe9.wav" : i == 4 ? ".." : i == 5 ? "a\x01" "b" : "npc_vo_%02d.wav", i);
        s[i].name = names[i]; s[i].data = DATA[i % 8]; s[i].n = DATAN[i % 8];
    }
    ptest_buf a = make_fsb34(1, 0, s, 12, 0, 0), c, r;
    CHECK(recognised(a.p, a.n));
    CHECK(round_trip("fsb4", a.p, a.n, &c, &r, 200));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 12);
    CHECK(member_is(&l, &c, "npc_vo_00.wav", DATA[0], DATAN[0]));
    CHECK(member_is(&l, &c, "npc_vo_11.wav", DATA[3], DATAN[3]));
    CHECK(member_is(&l, &c, "caf\xc3\xa9.wav", DATA[3], DATAN[3]));                    /* Windows-1252 into UTF-8 */
    CHECK(member_is(&l, &c, "%2E%2E", DATA[4], DATAN[4]));
    CHECK(member_is(&l, &c, "a%01b", DATA[5], DATAN[5]));
    CHECK(record_is_skeleton(&a, &c, &r, 128));
    free_listing(&l); free(c.p); free(r.p); free(a.p);
}

static void case_fsb5(void)
{
    tsamp s[] = { { "c107001001", DATA[0], DATAN[0] }, { "c107001001b", DATA[1], DATAN[1] }, { "shared", NULL, 0 },
                  { "c107001001d", DATA[3], DATAN[3] }, { "tiny", DATA[2], DATAN[2] } };
    size_t order[] = { 3, 0, 4, 1, 2 };
    int share[] = { 0, 0, 2, 0, 0 };                    /* "shared" sits at c107001001b's offset */
    for (int ver = 0; ver <= 1; ++ver)
        for (int ch = 0; ch <= 1; ++ch) {
            ptest_buf a = make_fsb5(ver, s, 5, order, share, ch, 1), c, r;
            CHECK(recognised(a.p, a.n));
            CHECK(round_trip("fsb5", a.p, a.n, &c, &r, 200));
            listing l;
            char err[256];
            CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 5);
            /* a sample's member is its slot: its data and the zeros up to the next sample */
            const lmember *m = find_member(&l, "c107001001");
            CHECK(m && m->size == (DATAN[0] + 31) / 32 * 32 && memcmp(c.p + m->at, DATA[0], DATAN[0]) == 0);
            m = find_member(&l, "tiny");
            CHECK(m && m->size == 32 && c.p[m->at] == DATA[2][0]);
            const lmember *x = find_member(&l, "c107001001b"), *y = find_member(&l, "shared");
            CHECK(x && y && x->at == y->at && x->size == y->size && x->size == 4096);           /* one piece, two members */
            m = find_member(&l, "c107001001d");                                                   /* first in the data */
            CHECK(m && m->size == (DATAN[3] + 31) / 32 * 32 && memcmp(c.p + m->at, DATA[3], DATAN[3]) == 0);
            uint64_t want = (DATAN[0] + 31) / 32 * 32 + 4096 + 32 + (DATAN[3] + 31) / 32 * 32;
            CHECK(c.n == want);                                                                   /* the shared piece once */
            CHECK(record_is_skeleton(&a, &c, &r, 128));
            free_listing(&l); free(c.p); free(r.p); free(a.p);
        }
    /* no name table: the samples' numbers, zero-padded */
    tsamp u[11];
    for (int i = 0; i < 11; ++i) { u[i].name = NULL; u[i].data = DATA[i % 8]; u[i].n = DATAN[i % 8]; }
    ptest_buf a = make_fsb5(1, u, 11, NULL, NULL, 0, 0), c, r;
    CHECK(round_trip("fsb5 nameless", a.p, a.n, &c, &r, 100));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 11 && find_member(&l, "00") && find_member(&l, "10"));
    const lmember *m7 = find_member(&l, "07");                                  /* its slot: its data, then zeros */
    CHECK(m7 && m7->size == (DATAN[7] + 31) / 32 * 32 && memcmp(c.p + m7->at, DATA[7], DATAN[7]) == 0 && c.p[m7->at + DATAN[7]] == 0);
    free_listing(&l); free(c.p); free(r.p); free(a.p);
}

/* Unity's .resource: FSB5 banks of one nameless sample each, back to back, then bytes that are no bank */
static void case_concat(void)
{
    ptest_buf all = { 0 };
    for (int i = 0; i < 3; ++i) {
        tsamp s = { NULL, DATA[i + 3], DATAN[i + 3] };
        ptest_buf b = make_fsb5(1, &s, 1, NULL, NULL, i == 1, 0);
        put(&all, b.p, b.n);
        if (i == 1) zeros(&all, 64);                    /* zeros between banks are skipped */
        free(b.p);
    }
    const char junk[] = "not a bank";
    ptest_buf a = all, c, r;
    put(&a, junk, sizeof junk);
    CHECK(recognised(a.p, a.n));
    CHECK(round_trip("concat", a.p, a.n, &c, &r, 100));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 6);
    for (int i = 0; i < 3; ++i) {
        char p[16];
        snprintf(p, sizeof p, "%d/0", i);
        const lmember *m = find_member(&l, p);
        CHECK(m && m->size >= DATAN[i + 3] && memcmp(c.p + m->at, DATA[i + 3], DATAN[i + 3]) == 0);
        snprintf(p, sizeof p, "%d", i);
        CHECK(find_member(&l, p) && find_member(&l, p)->kind == VG_DIR);
    }
    free_listing(&l); free(c.p); free(r.p);
    /* a damaged second bank (its data past the file's end) ends the banks: the first one stays a member */
    ptest_buf one = { 0 };
    tsamp s0 = { "x", DATA[0], DATAN[0] };
    ptest_buf b0 = make_fsb5(1, &s0, 1, NULL, NULL, 0, 1), b1 = make_fsb5(1, &s0, 1, NULL, NULL, 0, 1);
    put(&one, b0.p, b0.n);
    s32(b1.p + 20, 0x7FFFFFFF);
    put(&one, b1.p, b1.n);
    CHECK(round_trip("concat damaged", one.p, one.n, &c, &r, 50));
    CHECK(do_list(one.p, one.n, &l, err) == VG_OK && l.n == 1 && find_member(&l, "x"));
    free_listing(&l); free(c.p); free(r.p); free(one.p); free(b0.p); free(b1.p);
    free(a.p);
}

static void case_fev(void)
{
    tsamp s[] = { { "music_a", DATA[3], DATAN[3] }, { "music_b", DATA[7], DATAN[7] } };
    ptest_buf b = make_fsb5(1, s, 2, NULL, NULL, 1, 1);
    ptest_buf a = make_fev(&b, 1, 1), c, r;
    CHECK(recognised(a.p, a.n));
    CHECK(round_trip("fev", a.p, a.n, &c, &r, 100));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 2);
    CHECK(find_member(&l, "music_a") && memcmp(c.p + find_member(&l, "music_a")->at, DATA[3], DATAN[3]) == 0);
    CHECK(record_is_skeleton(&a, &c, &r, 128));
    free_listing(&l); free(c.p); free(r.p); free(a.p);
    /* two banks in one SND chunk */
    ptest_buf two[2] = { b, b };
    a = make_fev(two, 2, 1);
    CHECK(round_trip("fev two", a.p, a.n, &c, &r, 50));
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 6 && find_member(&l, "1/music_b"));
    free_listing(&l); free(c.p); free(r.p); free(a.p);
    /* encrypted: the SND chunk's bank is not an FSB5 (reported, refused) */
    ptest_buf e = { 0 };
    put(&e, b.p, b.n);
    for (size_t i = 0; i < e.n; ++i) e.p[i] ^= (unsigned char)(0x5C + i * 13);
    a = make_fev(&e, 1, 1);
    CHECK(recognised(a.p, a.n));
    CHECK(do_list(a.p, a.n, &l, err) == VG_ERR && strstr(err, "encrypted"));
    free_listing(&l);
    CHECK(do_decode(a.p, a.n, &c, &r, err) == VG_ERR && strstr(err, "encrypted"));
    free(c.p); free(r.p); free(a.p); free(e.p);
    /* a Studio bank of events only (no SND chunk) is not this format's; nor is a .fev of FMOD Designer */
    a = make_fev(&b, 1, 0);
    CHECK(!recognised(a.p, a.n));
    CHECK(do_list(a.p, a.n, &l, err) == VG_ERR);
    free_listing(&l); free(a.p);
    const unsigned char fev1[16] = { 'F', 'E', 'V', '1', 0, 0, 0x3d, 0, 0x90, 2, 0, 0 };
    CHECK(!recognised(fev1, sizeof fev1));
    free(b.p);
}

/* An FSB5 whose second sample begins past 1 GiB of data (its offset's top bits are in the header's second word): the
 * file is read through a reader that gives zeros past the headers, and only listed (list reads headers only). */
typedef struct sparse { const unsigned char *h; size_t hn; uint64_t size; } sparse;
static int sparse_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const sparse *s = ctx;
    for (size_t i = 0; i < n; ++i) ((unsigned char *)buf)[i] = at + i < s->hn ? s->h[at + i] : 0;
    return VG_OK;
}

static void case_far_offset(void)
{
    const uint64_t off1 = (3ull << 30) + 64;                         /* 3 GiB in: bits 25 and 26 of offset/32 set */
    ptest_buf b = { 0 };
    put(&b, "FSB5", 4);
    p32(&b, 1); p32(&b, 2); p32(&b, 16); p32(&b, 0); p32(&b, (uint32_t)(off1 + 96)); p32(&b, 2);
    zeros(&b, 0x3C - b.n);
    uint64_t m0 = (9u << 1) | (100ull << 34), m1 = (9u << 1) | ((off1 >> 5) << 7) | (100ull << 34);
    p32(&b, (uint32_t)m0); p32(&b, (uint32_t)(m0 >> 32)); p32(&b, (uint32_t)m1); p32(&b, (uint32_t)(m1 >> 32));
    sparse sp = { b.p, b.n, b.n + off1 + 96 };
    vg_reader r = { &sp, sp.size, sparse_read };
    listing l;
    memset(&l, 0, sizeof l);
    l.order_ok = l.parents_ok = 1;
    char err[256];
    CHECK(P->recognise(&r) == 1);
    CHECK(P->list(&r, collect, &l, err, sizeof err) == VG_OK && l.n == 2);
    const lmember *a = find_member(&l, "0"), *c = find_member(&l, "1");
    CHECK(a && c && a->size == off1 && c->size == 96 && c->at == off1);
    free_listing(&l);
    free(b.p);
}

/* ---- hostile banks and records ------------------------------------------------------------------------------------ */

static int count_member(void *user, const vg_member *m) { (void)m; ++*(size_t *)user; return VG_OK; }

static void fuzz_file(const char *label, const ptest_buf *a, int rounds)
{
    unsigned char *b = malloc(a->n);
    int bad = 0;
    for (int i = 0; i < rounds; ++i) {
        memcpy(b, a->p, a->n);
        size_t n = a->n;
        int kind = (int)(rnd() % 3);
        if (kind == 0) n = (size_t)(rnd() % a->n);
        else for (int k = 0; k < 1 + (int)(rnd() % 4); ++k) {
            size_t at = rnd() % (kind == 1 ? (a->n < 300 ? a->n : 300) : a->n);   /* the headers, or anywhere */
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
    if (bad) fprintf(stderr, "  %s: %d damaged files decoded but did not round-trip\n", label, bad);
    free(b);
}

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
            size_t at = i % 2 ? r.n - 1 - (size_t)(rnd() % (r.n < 120 ? r.n : 120)) : (size_t)(rnd() % r.n);   /* the index and trailer, or anywhere */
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
    tsamp s[] = { { "a", DATA[0], DATAN[0] }, { "b", DATA[1], DATAN[1] }, { "c", DATA[4], DATAN[4] } };
    ptest_buf f3 = make_fsb34(0, 0, s, 3, 0, 0), f4 = make_fsb34(1, 1, s, 3, 0, 5), f5 = make_fsb5(1, s, 3, NULL, NULL, 1, 1);
    fuzz_file("fsb3", &f3, 400);
    fuzz_file("fsb4", &f4, 400);
    fuzz_file("fsb5", &f5, 400);
    fuzz_record("fsb3", &f3, 300);
    fuzz_record("fsb5", &f5, 300);
    ptest_buf ev = make_fev(&f5, 1, 1);
    fuzz_file("fev", &ev, 300);
    fuzz_record("fev", &ev, 200);
    char err[256];
    listing l;
    ptest_buf c, r;
    /* a sample's data past the bank's data: refused */
    {
        ptest_buf x = { 0 };
        put(&x, f3.p, f3.n);
        s32(x.p + 24 + 80 + 36, (uint32_t)DATAN[1] + 1);                     /* b's length one more than there is */
        CHECK(recognised(x.p, x.n));
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "past"));
        free_listing(&l);
        CHECK(do_decode(x.p, x.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p); free(x.p);
    }
    /* an FSB5 sample whose offset is past the data, and chunks running past the sample headers: refused */
    {
        ptest_buf x = { 0 };
        put(&x, f5.p, f5.n);
        x.p[0x3C + 3] = 0x7F;                                                 /* offset bits */
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "past"));
        free_listing(&l); free(x.p);
        x.n = 0; x.p = NULL; x.cap = 0;
        put(&x, f5.p, f5.n);
        s32(x.p + 0x3C + 8, (1u << 1 | 0x3000u << 1) | (3u << 25));          /* a chunk of 0x3001 bytes */
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "chunks"));
        free_listing(&l); free(x.p);
    }
    /* a bank stating more data than the file holds is not recognised, and is refused */
    {
        ptest_buf x = { 0 };
        put(&x, f4.p, f4.n);
        s32(x.p + 12, 0x7FFFFFF0u);
        CHECK(!recognised(x.p, x.n));
        CHECK(do_decode(x.p, x.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p); free(x.p);
    }
    free(f3.p); free(f4.p); free(f5.p); free(ev.p);
}

/* ---- real files ----------------------------------------------------------------------------------------------------- */

static void real_file(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c = { 0 }, r = { 0 };
    listing l;
    char err[256] = "";
    if (!recognised(a, n)) { fprintf(stderr, "  %s: not recognised\n", path); CHECK(0); free(a); return; }
    struct timespec t0, t1, t2;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int ok = do_decode(a, n, &c, &r, err) == VG_OK;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", path, err); CHECK(0); free(c.p); free(r.p); free(a); return; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(n ? n : 1);
    int same = e && P->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) == 0;
    clock_gettime(CLOCK_MONOTONIC, &t2);
    CHECK(same);
    if (e) P->encoder_close(e);
    CHECK(do_list(a, n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    size_t files = 0;
    for (size_t i = 0; i < l.n; ++i) files += l.m[i].kind == VG_FILE;
    double dt = (double)(t1.tv_sec - t0.tv_sec) + 1e-9 * (double)(t1.tv_nsec - t0.tv_nsec);
    double et = (double)(t2.tv_sec - t1.tv_sec) + 1e-9 * (double)(t2.tv_nsec - t1.tv_nsec);
    fprintf(stderr, "  %s %s: %zu bytes, %zu samples, content %zu, record %zu (%.3f%%), fallbacks 0, decode %.0f MB/s, rebuild %.0f MB/s\n",
            same ? "SAME" : "DIFFERENT", path, n, files, c.n, r.n, 100.0 * (double)r.n / (double)(n ? n : 1),
            dt > 0 ? (double)n / dt / 1e6 : 0.0, et > 0 ? (double)n / et / 1e6 : 0.0);
    free_listing(&l); free(o); free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("FSB", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) real_file(argv[i]);
        return PTEST_DONE();
    }
    fprintf(stderr, "FSB3\n");
    case_fsb3();
    fprintf(stderr, "FSB3 and FSB4: shared samples\n");
    case_shared();
    fprintf(stderr, "FSB4\n");
    case_fsb4();
    fprintf(stderr, "FSB5\n");
    case_fsb5();
    fprintf(stderr, "FSB5: a sample past 1 GiB\n");
    case_far_offset();
    fprintf(stderr, "FSB5 banks back to back\n");
    case_concat();
    fprintf(stderr, "FMOD Studio banks\n");
    case_fev();
    fprintf(stderr, "hostile banks and records\n");
    hostile();
    for (int i = 0; i < 8; ++i) free(DATA[i]);
    return PTEST_DONE();
}
