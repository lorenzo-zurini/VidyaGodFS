/* test_innosetup.c - the INNOSETUP plugin, version 1: Inno Setup setup programs made here (a PE loader whose RCDATA #11111
 * is the loader table; the setup header's two blocks, LZMA and stored; setup.e32 as a block of LZMA after Inno's call
 * transform; bytes between and after them) - with slices beside them (Offset1 0), data-less (Offset1 = Offset0), and with
 * their data cut out (INNOEXE's content) - decode to the loader, setup.0, setup.1 and setup.e32 and are made again bit for
 * bit. An LZMA block no setting makes is kept; a setup.e32 whose CRC-32 is not the table's keeps its transform; a stream
 * without an end mark is made without one. A program that holds its data, damaged blocks and tables, and damaged records
 * are refused or read without a crash.
 *
 * Extra arguments are real setup programs (or INNOEXE contents' first bytes) to round-trip too (read only).
 */
#include "psimple.h"
#include "lzmaenc.h"

#include <time.h>
#include <zlib.h>

static const vg_plugin *P;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

/* the minimal PE loader: its loader table in RCDATA #11111 at file offset 0x200 + 0x58; 0x400 bytes */
static void put_pe(ptest_buf *b, const unsigned char table[44])
{
    unsigned char h[0x400];
    memset(h, 0, sizeof h);
    h[0] = 'M'; h[1] = 'Z'; w32(h + 0x3c, 0x40);
    memcpy(h + 0x40, "PE\0\0", 4);
    h[0x44] = 0x4c; h[0x45] = 0x01; h[0x46] = 1;
    h[0x54] = 224;
    unsigned char *o = h + 0x58;
    o[0] = 0x0b; o[1] = 0x01; w32(o + 92, 16);
    w32(o + 96 + 16, 0x1000); w32(o + 96 + 20, 0x84);
    unsigned char *s = h + 0x58 + 224;
    memcpy(s, ".rsrc", 5); w32(s + 8, 0x100); w32(s + 12, 0x1000); w32(s + 16, 0x200); w32(s + 20, 0x200);
    unsigned char *r = h + 0x200;
    r[14] = 1; w32(r + 16, 10); w32(r + 20, 0x80000018u);
    r[0x18 + 14] = 1; w32(r + 0x18 + 16, 11111); w32(r + 0x18 + 20, 0x80000030u);
    r[0x30 + 14] = 1; w32(r + 0x30 + 16, 0); w32(r + 0x30 + 20, 0x48);
    w32(r + 0x48, 0x1058); w32(r + 0x4c, 44);
    memcpy(r + 0x58, table, 44);
    for (int k = 0x300; k < 0x400; ++k) h[k] = (unsigned char)(k * 7);   /* the loader's code */
    b_put(b, h, sizeof h);
}

/* a block of payload p[0, n): header, then 4096-byte pieces after their CRC-32s */
static void put_block(ptest_buf *b, const unsigned char *p, size_t n, int compressed)
{
    size_t stored = n + 4 * ((n + 4095) / 4096);
    unsigned char h[9];
    w32(h + 4, (uint32_t)stored); h[8] = (unsigned char)compressed;
    w32(h, (uint32_t)crc32(0, h + 4, 5));
    b_put(b, h, 9);
    for (size_t o = 0; o < n; o += 4096) {
        size_t k = n - o < 4096 ? n - o : 4096;
        b_u32(b, (uint32_t)crc32(0, p + o, (uInt)k));
        b_put(b, p + o, k);
    }
}

/* an LZMA payload (properties, stream) of d[0, n) by the SDK 9.20 encoder */
static void lzma_payload(ptest_buf *b, const unsigned char *d, size_t n, uint32_t dict, int fb, int algo, int bt, int endmark)
{
    size_t cap = n + n / 2 + 65536;
    unsigned char *o = malloc(cap), props[5];
    CHECK(lzma_sdk920_encode(d, n, dict, 3, 0, 2, fb, algo, bt, 4, endmark, props, o, &cap) == 0);
    b_put(b, props, 5);
    b_put(b, o, cap);
    free(o);
}

/* Inno's call transform, done (encode) or undone, over a whole file */
static void transform(unsigned char *p, size_t n, int encode)
{
    if (n < 5) return;
    for (size_t i = 0; i < n - 4;) {
        unsigned char c = p[i++];
        if (c != 0xE8 && c != 0xE9) continue;
        if (p[i + 3] == 0 || p[i + 3] == 0xFF) {
            uint32_t addr = (uint32_t)(i + 4) & 0xFFFFFF, rel = p[i] | p[i + 1] << 8 | (uint32_t)p[i + 2] << 16;
            if (!encode) rel -= addr;
            if (rel & 0x800000) p[i + 3] = (unsigned char)~p[i + 3];
            if (encode) rel += addr;
            p[i] = (unsigned char)rel; p[i + 1] = (unsigned char)(rel >> 8); p[i + 2] = (unsigned char)(rel >> 16);
        }
        i += 4;
    }
}

/* x86-like code: calls and jumps with near operands among other bytes */
static unsigned char *code(size_t n)
{
    unsigned char *p = malloc(n);
    for (size_t i = 0; i < n;) {
        if (ps_rnd() % 5 == 0 && i + 5 <= n) {
            p[i] = ps_rnd() % 2 ? 0xE8 : 0xE9;
            int32_t rel = (int32_t)(ps_rnd() % 200000) - 100000;
            w32(p + i + 1, (uint32_t)rel);
            i += 5;
        } else p[i++] = (unsigned char)"\x55\x8b\xec\x83\xc4\x50\x53\x56\x57\x8b\x45\x08\xc3\x90"[ps_rnd() % 14];
    }
    return p;
}

typedef struct opts {
    int form;                 /* 0 slices beside (Offset1 0), 1 data-less (Offset1 = Offset0), 2 data inside (INNOEXE's) */
    int h0_fb, h0_endmark;    /* the first block's encoder (fb 0: fast mode with BT4 and 48 fast bytes, no setting's) */
    int h1_lzma;              /* the second block LZMA (1) or stored (0) */
    int bad_crc;              /* the table's setup.e32 CRC-32 wrong: the transform is not undone */
    size_t gap;               /* bytes between the header and setup.e32 */
} opts;

typedef struct sp {
    ptest_buf exe;            /* the setup program */
    size_t loader, data_at, data_n;
    unsigned char *h0, *h1, *e32;
    size_t h0n, h1n, e32n;
} sp;

static void build(sp *S, const opts *o)
{
    memset(S, 0, sizeof *S);
    S->h0n = 150000; S->h1n = 9000; S->e32n = 300000;
    S->h0 = ps_bytes(S->h0n, 0); S->h1 = ps_bytes(S->h1n, 1); S->e32 = code(S->e32n);
    for (size_t k = 0; k < S->h1n; k += 3) S->h1[k] = 0;   /* (compresses somewhat) */
    ptest_buf hdr = { 0 }, pay = { 0 };
    char id[64];
    memset(id, 0, sizeof id);
    strcpy(id, "Inno Setup Setup Data (5.5.7) (u)");
    b_put(&hdr, id, 64);
    if (o->h0_fb) lzma_payload(&pay, S->h0, S->h0n, 2u << 20, o->h0_fb, 1, 1, o->h0_endmark);
    else lzma_payload(&pay, S->h0, S->h0n, 2u << 20, 48, 0, 1, o->h0_endmark);
    put_block(&hdr, pay.p, pay.n, 1);
    pay.n = 0;
    if (o->h1_lzma) { lzma_payload(&pay, S->h1, S->h1n, 2u << 20, 32, 1, 1, 1); put_block(&hdr, pay.p, pay.n, 1); }
    else put_block(&hdr, S->h1, S->h1n, 0);
    for (size_t k = 0; k < o->gap; ++k) b_u8(&hdr, 0x5A);
    const size_t exe_at_hdr = hdr.n;
    unsigned char *t = malloc(S->e32n);
    memcpy(t, S->e32, S->e32n);
    transform(t, S->e32n, 1);
    pay.n = 0;
    lzma_payload(&pay, t, S->e32n, 2u << 20, 32, 1, 1, 1);
    put_block(&hdr, pay.p, pay.n, 1);
    free(t);
    const size_t data_n = o->form == 2 ? 70000 : 0;
    const uint32_t off1 = o->form == 0 ? 0 : 0x400, off0 = (uint32_t)(0x400 + data_n);
    const uint32_t total = off0 + (uint32_t)hdr.n;
    unsigned char table[44];
    memcpy(table, "rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a", 12);
    w32(table + 12, 1); w32(table + 16, total); w32(table + 20, off0 + (uint32_t)exe_at_hdr); w32(table + 24, (uint32_t)S->e32n);
    w32(table + 28, (uint32_t)crc32(0, S->e32, (uInt)S->e32n) ^ (o->bad_crc ? 1u : 0u));
    w32(table + 32, off0); w32(table + 36, off1);
    w32(table + 40, (uint32_t)crc32(0, table, 40));
    put_pe(&S->exe, table);
    S->loader = 0x400;
    S->data_at = 0x400; S->data_n = data_n;
    for (size_t k = 0; k < data_n; ++k) b_u8(&S->exe, (unsigned)(k * 31 + 7));
    b_put(&S->exe, hdr.p, hdr.n);
    b_put(&S->exe, "0123456789ABCDEF#GOGCRCSTRING", 29);
    for (int k = 0; k < 300; ++k) b_u8(&S->exe, 0x30 + k % 50);   /* a signature */
    free(hdr.p); free(pay.p);
}

static void sp_free(sp *S) { free(S->exe.p); free(S->h0); free(S->h1); free(S->e32); }

/* the program with its data cut out, as INNOEXE's content begins */
static unsigned char *cut(const sp *S, size_t *n)
{
    *n = S->exe.n - S->data_n;
    unsigned char *p = malloc(*n);
    memcpy(p, S->exe.p, S->data_at);
    memcpy(p + S->data_at, S->exe.p + S->data_at + S->data_n, S->exe.n - S->data_at - S->data_n);
    return p;
}

/* the record's blocks (from its index): how many were made, kept and stored; g_scrc_at: where the first made block's
 * stream CRC-32 is in the record */
static size_t g_scrc_at;
static void kinds(const ptest_buf *r, int *made, int *kept, int *stored)
{
    g_scrc_at = 0;
    *made = *kept = *stored = 0;
    if (r->n < 40 || memcmp(r->p + r->n - 40, "VGINSTP1", 8) != 0) return;
    uint64_t ia = 0;
    for (int k = 0; k < 8; ++k) ia |= (uint64_t)r->p[r->n - 16 + k] << (8 * k);
    const unsigned char *x = r->p + ia;
    size_t i = 0;
#define V(v) do { v = 0; for (int s_ = 0;; s_ += 7) { unsigned c_ = x[i++]; v |= (uint64_t)(c_ & 127) << s_; if (!(c_ & 128)) break; } } while (0)
    uint64_t np, kind, len, role, flag, plen, cn, bk, v;
    V(np);
    for (uint64_t k = 0; k < np; ++k) {
        V(kind); V(len);
        if (!kind) continue;
        V(role); V(flag); V(plen); V(cn); V(bk);
        (void)role; (void)flag; (void)plen; (void)cn; (void)len;
        if (bk == 0) { ++*stored; continue; }
        V(v);
        if (bk == 2) { ++*kept; continue; }
        ++*made;
        V(v); V(v); i += 5;
        if (!g_scrc_at) g_scrc_at = (size_t)(x - r->p) + i;
        V(v);
        (void)v;
    }
#undef V
}

static void check_members(const sp *S, const unsigned char *a, size_t n, const ptest_buf *c, int filtered)
{
    listing l;
    char err[256];
    CHECK(ps_list(P, a, n, &l, err) == VG_OK && l.n == 4 && l.order_ok);
    CHECK(ps_member_is(&l, "setup.0", c->p, S->h0, S->h0n));
    CHECK(ps_member_is(&l, "setup.1", c->p, S->h1, S->h1n));
    if (filtered) CHECK(ps_member_is(&l, "setup.e32", c->p, S->e32, S->e32n));
    else {
        unsigned char *t = malloc(S->e32n);
        memcpy(t, S->e32, S->e32n);
        transform(t, S->e32n, 1);
        CHECK(ps_member_is(&l, "setup.e32", c->p, t, S->e32n));
        free(t);
    }
    CHECK(ps_member_is(&l, "setupldr.e32", c->p, S->exe.p, S->loader));
    ps_free_listing(&l);
}

static void case_forms(void)
{
    for (int form = 0; form < 2; ++form) {
        opts o = { form, 32, 1, form, 0, form ? 0 : 777 };
        sp S;
        build(&S, &o);
        CHECK(ps_recognise(P, S.exe.p, S.exe.n) == 1);
        ptest_buf c, r;
        CHECK(ps_round_trip(P, form ? "data-less" : "slices beside", S.exe.p, S.exe.n, &c, &r, 60));
        check_members(&S, S.exe.p, S.exe.n, &c, 1);
        int made, kept, stored;
        kinds(&r, &made, &kept, &stored);
        CHECK(made == 2 + form && kept == 0 && stored == 1 - form);
        CHECK(r.n < 200);
        fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", form ? "data-less" : "slices beside", S.exe.n, c.n, r.n);
        if (!form) ps_hostile_record(P, &c, &r, S.exe.n, r.n, 300);
        free(c.p); free(r.p);
        sp_free(&S);
    }
}

static void case_cut(void)
{
    opts o = { 2, 32, 1, 0, 0, 0 };
    sp S;
    build(&S, &o);
    char err[256];
    listing l;
    CHECK(ps_recognise(P, S.exe.p, S.exe.n) == 0);   /* it holds its data: INNOEXE's */
    CHECK(ps_list(P, S.exe.p, S.exe.n, &l, err) == VG_ERR && strstr(err, "INNOEXE"));
    ps_free_listing(&l);
    size_t n;
    unsigned char *a = cut(&S, &n);
    CHECK(ps_recognise(P, a, n) == 1);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "data cut out", a, n, &c, &r, 60));
    check_members(&S, a, n, &c, 1);
    int made, kept, stored;
    kinds(&r, &made, &kept, &stored);
    CHECK(made == 2 && stored == 1 && kept == 0);
    free(c.p); free(r.p);
    ps_hostile_container(P, a, n, 3000, 120);
    free(a);
    sp_free(&S);
}

static void case_fallbacks(void)
{
    /* the first block made in fast mode with BT4 and 48 fast bytes: no setting makes it, its payload kept; the table's
     * CRC-32 wrong: the transform stays */
    opts o = { 0, 0, 1, 0, 1, 0 };
    sp S;
    build(&S, &o);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "kept, transform kept", S.exe.p, S.exe.n, &c, &r, 60));
    check_members(&S, S.exe.p, S.exe.n, &c, 0);
    int made, kept, stored;
    kinds(&r, &made, &kept, &stored);
    CHECK(made == 1 && kept == 1 && stored == 1);
    CHECK(r.n > 300);   /* the kept payload */
    fprintf(stderr, "  a kept block: record %zu\n", r.n);
    ps_hostile_record(P, &c, &r, S.exe.n, r.n, 200);
    free(c.p); free(r.p);
    sp_free(&S);
    /* a stream without an end mark: made without one */
    opts o2 = { 0, 32, 0, 1, 0, 0 };
    build(&S, &o2);
    CHECK(ps_round_trip(P, "no end mark", S.exe.p, S.exe.n, &c, &r, 30));
    kinds(&r, &made, &kept, &stored);
    CHECK(made == 3 && kept == 0);
    free(c.p); free(r.p);
    sp_free(&S);
}

static void case_refused(void)
{
    opts o = { 0, 32, 1, 0, 0, 0 };
    sp S;
    build(&S, &o);
    unsigned char *x = malloc(S.exe.n);
    char err[256];
    ptest_buf c, r;
    /* a piece's CRC-32, a block header's CRC-32, the table's CRC-32, the setup header's version string */
    const size_t h = S.loader;
    const size_t at[4] = { h + 64 + 9 + 4 + 100, h + 64 + 2, 0x200 + 0x58 + 20, h + 3 };
    for (int k = 0; k < 4; ++k) {
        memcpy(x, S.exe.p, S.exe.n);
        x[at[k]] ^= 0x10;
        CHECK(ps_recognise(P, x, S.exe.n) == 0);
        CHECK(ps_decode(P, x, S.exe.n, &c, &r, err) == VG_ERR && strstr(err, "innosetup"));
        free(c.p); free(r.p);
    }
    /* cut inside setup.e32's block */
    CHECK(ps_decode(P, S.exe.p, S.exe.n - 400, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    /* records: content of the wrong size, not this plugin's */
    CHECK(ps_round_trip(P, "refused", S.exe.p, S.exe.n, &c, &r, 5));
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n - 1), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "content"));
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    /* a made block whose content changed: its stream's CRC-32 refuses it at open */
    c.p[S.loader + 64 + 50] ^= 1;
    cr = ptest_reader(&cm, c.p, c.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "other bytes"));
    c.p[S.loader + 64 + 50] ^= 1;
    /* the stream CRC-32 the record gives changed: the made stream is refused */
    int made, kept, stored;
    kinds(&r, &made, &kept, &stored);
    CHECK(g_scrc_at > 0);
    r.p[g_scrc_at] ^= 0x01;
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "other bytes"));
    r.p[g_scrc_at] ^= 0x01;
    r.p[r.n - 40 + 3] = 'X';
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "not an INNOSETUP 1"));
    free(c.p); free(r.p);
    ps_hostile_container(P, S.exe.p, S.exe.n, 2000, 150);
    free(x);
    sp_free(&S);
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static int show(void *u, const vg_member *m) { (void)u; fprintf(stderr, "    %s  %llu bytes\n", m->path, (unsigned long long)m->size); return VG_OK; }

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { CHECK(0); return; }
    ptest_buf c, r;
    char err[256] = "";
    double t0 = now();
    int ok = ps_decode(P, a, n, &c, &r, err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: %s\n", path, err); free(a); free(c.p); free(r.p); return; }
    ptest_mem cm, rm, am;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n), ar = ptest_reader(&am, a, n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(n);
    int same = e && P->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) == 0;
    double t2 = now();
    CHECK(same);
    if (e) P->encoder_close(e);
    int made, kept, stored;
    kinds(&r, &made, &kept, &stored);
    fprintf(stderr, "  %s: %s, %zu bytes, blocks made %d, kept %d, stored %d; content %zu, record %zu; decode %.1f MB/s, rebuild %.1f MB/s\n",
            path, same ? "BIT-EXACT" : "DIFFERS", n, made, kept, stored, c.n, r.n, n / 1e6 / (t1 - t0), n / 1e6 / (t2 - t1));
    P->list(&ar, show, NULL, err, sizeof err);
    free(o); free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("INNOSETUP", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real(argv[i]); return PTEST_DONE(); }
    fprintf(stderr, "slices beside, data-less\n");
    case_forms();
    fprintf(stderr, "the data cut out\n");
    case_cut();
    fprintf(stderr, "fallbacks: a kept block, a kept transform, no end mark\n");
    case_fallbacks();
    fprintf(stderr, "refused\n");
    case_refused();
    return PTEST_DONE();
}
