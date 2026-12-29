/* test_innosetup.c - the INNOSETUP plugin, versions 1 and 2 (version 2 at the end: the LZMA SDK 4.43's encoder with its
 * known answers, no fallback, damaged blocks as shipped, programs cut short). Version 1: Inno Setup setup programs made here (a PE loader whose RCDATA #11111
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

static const vg_plugin *P, *P2;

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

/* the known-answer inputs: an image-like run of pixel rows (the case the SDK 4.43's finder rule decides most), a mix of
 * copies, runs and noise, and words; each from its own generator, so the bytes never change */
static void ka_input(int kind, unsigned char *p, size_t n)
{
    uint32_t x = 2463534242u + (uint32_t)kind * 977u;
#define KA_R() (x ^= x << 13, x ^= x >> 17, x ^= x << 5, x)
    size_t i = 0;
    if (kind == 0) {          /* pixel rows: 3 channels drifting by small steps, a row of 96 pixels like the one above */
        unsigned c[3] = { 40, 120, 200 };
        while (i < n) {
            if (i >= 288 && KA_R() % 4 == 0) { size_t k = 3 + KA_R() % 30; while (k-- && i < n) { p[i] = (unsigned char)(p[i - 288] + (KA_R() % 3) - 1); i++; } continue; }
            for (int ch = 0; ch < 3 && i < n; ch++) { c[ch] = (c[ch] + (KA_R() % 5) - 2) & 255; p[i++] = (unsigned char)(c[ch] & ~1u); }
        }
    } else if (kind == 1) {   /* copies from up to 4 KiB back, runs, and noise of a small alphabet */
        while (i < n) {
            uint32_t r = KA_R() % 10;
            if (r < 4 && i > 16) { size_t d = 1 + KA_R() % (i < 4096 ? i : 4096), k = 2 + KA_R() % 12; while (k-- && i < n) { p[i] = p[i - d]; i++; } }
            else if (r < 5) { size_t k = 1 + KA_R() % 20; unsigned char b = (unsigned char)KA_R(); while (k-- && i < n) p[i++] = b; }
            else { size_t k = 1 + KA_R() % 8; while (k-- && i < n) p[i++] = (unsigned char)(KA_R() % 24); }
        }
    } else {                  /* words */
        static const char *W[] = { "setup", "the ", "Inno ", "data ", "file", "s, ", "LZMA", "\r\n", "compress", "ion ", "of ", "a" };
        while (i < n) { const char *w = W[KA_R() % 12]; while (*w && i < n) p[i++] = (unsigned char)*w++; }
    }
#undef KA_R
}

typedef struct src_t0 { const unsigned char *p; size_t n; } src_t0;
static size_t ka_read(void *arg, uint64_t off, uint8_t *b, size_t n)
{
    const src_t0 *s = arg;
    if (off >= s->n) return 0;
    if (n > s->n - off) n = (size_t)(s->n - off);
    memcpy(b, s->p + off, n);
    return n;
}

typedef struct opts {
    int form;                 /* 0 slices beside (Offset1 0), 1 data-less (Offset1 = Offset0), 2 data inside (INNOEXE's) */
    int h0_fb, h0_endmark;    /* the first block's encoder (fb 0: fast mode with BT4 and 48 fast bytes, no setting's) */
    int h1_lzma;              /* the second block LZMA (1) or stored (0) */
    int bad_crc;              /* the table's setup.e32 CRC-32 wrong: the transform is not undone */
    size_t gap;               /* bytes between the header and setup.e32 */
    int h0_sdk443;            /* (version 2) the first block made by the LZMA SDK 4.43's encoder at h0_fb fast bytes */
    int e32_delta;            /* (version 2) the table's setup.e32 size off by this many bytes (setup.e32 damaged) */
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
    if (o->h0_sdk443) ka_input(0, S->h0, S->h0n);   /* (pixel rows: the SDK 4.x's other settings make other streams) */
    for (size_t k = 0; k < S->h1n; k += 3) S->h1[k] = 0;   /* (compresses somewhat) */
    ptest_buf hdr = { 0 }, pay = { 0 };
    char id[64];
    memset(id, 0, sizeof id);
    strcpy(id, "Inno Setup Setup Data (5.5.7) (u)");
    b_put(&hdr, id, 64);
    if (o->h0_sdk443) {
        size_t cap = S->h0n + S->h0n / 2 + 65536;
        unsigned char *q = malloc(cap), props[5];
        CHECK(lzma_sdk443_encode(S->h0, S->h0n, 32u << 20, 3, 0, 2, o->h0_fb, 1, props, q, &cap) == 0);
        b_put(&pay, props, 5); b_put(&pay, q, cap);
        free(q);
    } else if (o->h0_fb) lzma_payload(&pay, S->h0, S->h0n, 2u << 20, o->h0_fb, 1, 1, o->h0_endmark);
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
    w32(table + 12, 1); w32(table + 16, total); w32(table + 20, off0 + (uint32_t)exe_at_hdr); w32(table + 24, (uint32_t)((int)S->e32n + o->e32_delta));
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


/* ---- version 2 ------------------------------------------------------------------------------------------------------ */

/* KNOWN ANSWERS from the oracle: the LZMA SDK 4.43's own lzma.exe (lzma443.tar.bz2, 2006-06-04), run as a black box under
 * Wine with "e in out -a1 -d21 -fbFB -mfbt4 -eos" on ka_input(kind, 70000 bytes): each stream's length and CRC-32 (after
 * its 13-byte header; properties 5d, a 2 MiB dictionary). */
static void case_sdk443_known_answers(void)
{
    static const struct { int kind, fb; size_t n; uint32_t crc; } KA[] = {
        { 0, 64, 44052, 0x9067f3dcu }, { 0, 32, 44087, 0x77b0a128u }, { 0, 273, 43932, 0x4ec71831u },
        { 1, 64, 28307, 0x6da67202u }, { 1, 32, 28300, 0x31fcca49u }, { 1, 273, 28303, 0xf33d4c4au },
        { 2, 64, 12299, 0x57e1589au }, { 2, 32, 12288, 0xeb9942d7u }, { 2, 273, 12305, 0xf542fb08u },
    };
    unsigned char *in = malloc(70000), *o = malloc(140000), props[5];
    int sdk4_differs = 0;
    for (size_t k = 0; k < sizeof KA / sizeof KA[0]; ++k) {
        ka_input(KA[k].kind, in, 70000);
        size_t n = 140000;
        CHECK(lzma_sdk443_encode(in, 70000, 2u << 20, 3, 0, 2, KA[k].fb, 1, props, o, &n) == 0);
        CHECK(props[0] == 0x5d && props[1] == 0 && props[2] == 0 && props[3] == 0x20 && props[4] == 0);
        CHECK(n == KA[k].n && (uint32_t)crc32(0, o, (uInt)n) == KA[k].crc);
        if (n != KA[k].n || (uint32_t)crc32(0, o, (uInt)n) != KA[k].crc) fprintf(stderr, "  known answer %zu: %zu bytes, CRC-32 %08x\n", k, n, (unsigned)crc32(0, o, (uInt)n));
        /* the same a piece at a time (Lzma1Step's sdk4 4), as INNOSETUP 2 makes it */
        ptest_buf st = { 0 };
        src_t0 S0 = { in, 70000 };
        Lzma1Step *e = Lzma1StepNew(4, 2u << 20, 3, 0, 2, KA[k].fb, 1, 1, 4, 1, ka_read, &S0, 70000);
        CHECK(e != NULL);
        int end = 0;
        while (e && !end) { const uint8_t *q; size_t m; if (Lzma1StepNext(e, &q, &m, &end)) break; b_put(&st, q, m); }
        if (e) Lzma1StepFree(e);
        CHECK(st.n == KA[k].n && (uint32_t)crc32(0, st.p, (uInt)st.n) == KA[k].crc);
        free(st.p);
        /* the SDK 4.x pricing without the 4.43 finder rule makes other bytes of the pixel rows */
        size_t m4 = 140000;
        CHECK(lzma_sdk4_encode(in, 70000, 2u << 20, 3, 0, 2, KA[k].fb, 1, 1, 4, 1, props, o, &m4) == 0);
        if (m4 != KA[k].n || (uint32_t)crc32(0, o, (uInt)m4) != KA[k].crc) ++sdk4_differs;
    }
    CHECK(sdk4_differs >= 2);
    /* the step encoder takes sdk4 4 only for the normal mode, BT4, one thread */
    src_t0 z = { in, 100 };
    CHECK(Lzma1StepNew(4, 1u << 20, 3, 0, 2, 64, 0, 1, 4, 1, ka_read, &z, 100) == NULL);
    CHECK(Lzma1StepNew(4, 1u << 20, 3, 0, 2, 64, 1, 0, 4, 1, ka_read, &z, 100) == NULL);
    CHECK(Lzma1StepNew(5, 1u << 20, 3, 0, 2, 64, 1, 1, 4, 1, ka_read, &z, 100) == NULL);
    free(in); free(o);
}

/* the record's blocks of an INNOSETUP/2 record: made, damaged, stored */
static void kinds2(const ptest_buf *r, int *made, int *damaged, int *stored)
{
    *made = *damaged = *stored = 0;
    if (r->n < 40 || memcmp(r->p + r->n - 40, "VGINSTP2", 8) != 0) { *made = -1; return; }
    uint64_t ia = 0;
    for (int k = 0; k < 8; ++k) ia |= (uint64_t)r->p[r->n - 16 + k] << (8 * k);
    const unsigned char *x = r->p + ia;
    size_t i = 0;
#define V(v) do { v = 0; for (int s_ = 0;; s_ += 7) { unsigned c_ = x[i++]; v |= (uint64_t)(c_ & 127) << s_; if (!(c_ & 128)) break; } } while (0)
    uint64_t np, kind, len, v;
    V(np);
    for (uint64_t k = 0; k < np; ++k) {
        V(kind); V(len); (void)len;
        if (!kind) continue;
        uint64_t bk;
        V(v); V(v); V(v); V(v); V(bk);
        if (bk == 0) { ++*stored; continue; }
        if (bk == 3) { ++*damaged; continue; }
        CHECK(bk == 1);
        ++*made;
        V(v); V(v); V(v); i += 5; V(v);
    }
#undef V
}

static uint64_t kept_of(const vg_plugin *Q, const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return Q->record_kept(&rr);
}

/* version 1's exact cases: the same members and blocks made, a record of its own layout keeping nothing */
static void case_v2_inherited(void)
{
    for (int form = 0; form < 2; ++form) {
        opts o = { form, 32, 1, form, 0, form ? 0 : 777, 0, 0 };
        sp S;
        build(&S, &o);
        CHECK(ps_recognise(P2, S.exe.p, S.exe.n) == 1);
        ptest_buf c, r;
        const int ok = ps_round_trip(P2, form ? "v2 data-less" : "v2 slices beside", S.exe.p, S.exe.n, &c, &r, 40);
        CHECK(ok);
        if (!ok) { free(c.p); free(r.p); sp_free(&S); continue; }
        int made, damaged, stored;
        kinds2(&r, &made, &damaged, &stored);
        CHECK(made == 2 + form && damaged == 0 && stored == 1 - form);
        CHECK(kept_of(P2, &r) == 0);
        listing l;
        char err[256];
        CHECK(ps_list(P2, S.exe.p, S.exe.n, &l, err) == VG_OK && l.n == 4 && l.order_ok);
        CHECK(ps_member_is(&l, "setup.0", c.p, S.h0, S.h0n) && ps_member_is(&l, "setup.e32", c.p, S.e32, S.e32n));
        ps_free_listing(&l);
        /* the versions read only their own records */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "not an INNOSETUP 1"));
        CHECK(P->record_kept(&rr) == UINT64_MAX);
        if (!form) ps_hostile_record(P2, &c, &r, S.exe.n, r.n, 200);
        free(c.p); free(r.p);
        CHECK(ps_decode(P, S.exe.p, S.exe.n, &c, &r, err) == VG_OK);
        rr = ptest_reader(&rm, r.p, r.n); cr = ptest_reader(&cm, c.p, c.n);
        CHECK(P2->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "not an INNOSETUP 2"));
        CHECK(P2->record_kept(&rr) == UINT64_MAX);
        free(c.p); free(r.p);
        sp_free(&S);
    }
    /* the data cut out (INNOEXE's content), and a stream without an end mark */
    opts oc = { 2, 32, 1, 0, 0, 0, 0, 0 };
    sp S;
    build(&S, &oc);
    size_t n;
    unsigned char *a = cut(&S, &n);
    ptest_buf c, r;
    CHECK(ps_round_trip(P2, "v2 data cut out", a, n, &c, &r, 30));
    int made, damaged, stored;
    kinds2(&r, &made, &damaged, &stored);
    CHECK(made == 2 && stored == 1);
    free(c.p); free(r.p); free(a);
    sp_free(&S);
    opts on = { 0, 32, 0, 1, 0, 0, 0, 0 };
    build(&S, &on);
    CHECK(ps_round_trip(P2, "v2 no end mark", S.exe.p, S.exe.n, &c, &r, 20));
    kinds2(&r, &made, &damaged, &stored);
    CHECK(made == 3);
    free(c.p); free(r.p);
    sp_free(&S);
}

/* the LZMA SDK 4.43's block: version 2 makes it again, version 1 keeps it */
static void case_v2_sdk443(void)
{
    opts o = { 0, 64, 1, 1, 0, 0, 1, 0 };
    sp S;
    build(&S, &o);
    ptest_buf c, r;
    CHECK(ps_round_trip(P2, "v2 SDK 4.43 block", S.exe.p, S.exe.n, &c, &r, 40));
    int made, damaged, stored;
    kinds2(&r, &made, &damaged, &stored);
    CHECK(made == 3 && damaged == 0 && stored == 0);
    CHECK(kept_of(P2, &r) == 0 && r.n < 200);
    fprintf(stderr, "  the SDK 4.43's block: record %zu (version 2)\n", r.n);
    free(c.p); free(r.p);
    CHECK(ps_round_trip(P, "v1 SDK 4.43 block", S.exe.p, S.exe.n, &c, &r, 5));
    int m1, k1, s1;
    kinds(&r, &m1, &k1, &s1);
    CHECK(m1 == 2 && k1 == 1);   /* (version 1: kept) */
    CHECK(kept_of(P, &r) > 40000);
    free(c.p); free(r.p);
    sp_free(&S);
}

/* no fallback: a block no setting makes refuses the program */
static void case_v2_gap(void)
{
    opts o = { 0, 0, 1, 0, 1, 0, 0, 0 };   /* fast mode, BT4, 48 fast bytes: version 1 keeps it */
    sp S;
    build(&S, &o);
    ptest_buf c, r;
    char err[256];
    CHECK(ps_recognise(P2, S.exe.p, S.exe.n) == 1);
    CHECK(ps_decode(P2, S.exe.p, S.exe.n, &c, &r, err) == VG_ERR && strstr(err, "a plugin gap") && strstr(err, "setup.0"));
    free(c.p); free(r.p);
    listing l;
    CHECK(ps_list(P2, S.exe.p, S.exe.n, &l, err) == VG_OK && l.n == 4);   /* (listing needs no encoder) */
    ps_free_listing(&l);
    sp_free(&S);
}

/* damaged as shipped: a piece's CRC-32, setup.e32's size */
static void case_v2_damaged(void)
{
    opts o = { 0, 32, 1, 1, 0, 0, 0, 0 };
    sp S;
    build(&S, &o);
    char err[256];
    listing l;
    ptest_buf c, r;
    const size_t h = S.loader, at = h + 64 + 9 + 4 + 100;
    S.exe.p[at] ^= 0x10;   /* a byte of setup.0's first piece: its CRC-32 differs */
    CHECK(ps_recognise(P2, S.exe.p, S.exe.n) == 1);
    CHECK(ps_decode(P, S.exe.p, S.exe.n, &c, &r, err) == VG_ERR && strstr(err, "CRC-32"));
    free(c.p); free(r.p);
    const int ok = ps_round_trip(P2, "v2 damaged setup.0", S.exe.p, S.exe.n, &c, &r, 30);
    CHECK(ok);
    if (!ok) { free(c.p); free(r.p); sp_free(&S); return; }
    int made, damaged, stored;
    kinds2(&r, &made, &damaged, &stored);
    CHECK(made == 2 && damaged == 1);
    CHECK(kept_of(P2, &r) == 0 && r.n < 200);
    CHECK(ps_list(P2, S.exe.p, S.exe.n, &l, err) == VG_OK && l.n == 4 && l.order_ok);
    const lmember *m = ps_find(&l, "setup.0.block");
    CHECK(m != NULL && ps_find(&l, "setup.0") == NULL);
    /* the block as shipped: from its header at the setup header's end + 64 to setup.1's header */
    if (m) {
        const unsigned char *b = S.exe.p + h + 64;
        uint32_t stored_n = b[4] | b[5] << 8 | (uint32_t)b[6] << 16 | (uint32_t)b[7] << 24;
        CHECK(m->size == 9 + stored_n && memcmp(c.p + m->at, b, (size_t)m->size) == 0);
    }
    ps_free_listing(&l);
    free(c.p); free(r.p);
    sp_free(&S);
    /* setup.e32 not the size its table says */
    opts oe = { 0, 32, 1, 1, 0, 0, 0, 5 };
    build(&S, &oe);
    CHECK(ps_round_trip(P2, "v2 damaged setup.e32", S.exe.p, S.exe.n, &c, &r, 20));
    kinds2(&r, &made, &damaged, &stored);
    CHECK(made == 2 && damaged == 1);
    CHECK(ps_list(P2, S.exe.p, S.exe.n, &l, err) == VG_OK && ps_find(&l, "setup.e32.block") && ps_find(&l, "setup.0") && l.order_ok);
    ps_free_listing(&l);
    free(c.p); free(r.p);
    sp_free(&S);
    /* a block header's CRC-32: no block to keep, refused */
    opts oh = { 0, 32, 1, 1, 0, 0, 0, 0 };
    build(&S, &oh);
    S.exe.p[h + 64 + 2] ^= 0x10;
    CHECK(ps_recognise(P2, S.exe.p, S.exe.n) == 0);
    CHECK(ps_decode(P2, S.exe.p, S.exe.n, &c, &r, err) == VG_ERR && strstr(err, "header's CRC-32"));
    free(c.p); free(r.p);
    sp_free(&S);
}

/* cut short: before the loader table's total size, inside a block */
static void case_v2_cut_short(void)
{
    opts o = { 0, 32, 1, 1, 0, 0, 0, 0 };
    sp S;
    build(&S, &o);
    char err[256], want[128];
    ptest_buf c, r;
    listing l;
    const uint32_t total = S.exe.p[0x200 + 0x58 + 16] | S.exe.p[0x200 + 0x58 + 17] << 8 | (uint32_t)S.exe.p[0x200 + 0x58 + 18] << 16 | (uint32_t)S.exe.p[0x200 + 0x58 + 19] << 24;
    const size_t cuts[3] = { S.exe.n - 400, S.loader + 64 + 5000, S.loader + 30 };
    for (int k = 0; k < 3; ++k) {
        snprintf(want, sizeof want, "cut short: the format says %u bytes, the file has %zu", total, cuts[k]);
        CHECK(ps_recognise(P2, S.exe.p, cuts[k]) == 1);
        CHECK(ps_decode(P2, S.exe.p, cuts[k], &c, &r, err) == VG_ERR && strcmp(err, want) == 0);
        free(c.p); free(r.p);
        CHECK(ps_list(P2, S.exe.p, cuts[k], &l, err) == VG_ERR && strcmp(err, want) == 0);
        ps_free_listing(&l);
        CHECK(ps_recognise(P, S.exe.p, cuts[k]) == 0);
    }
    /* the same program's bytes after its total size (a signature) cut off: whole, not cut short */
    CHECK(ps_round_trip(P2, "v2 signature cut off", S.exe.p, total, &c, &r, 10));
    free(c.p); free(r.p);
    ps_hostile_container(P2, S.exe.p, S.exe.n, 2000, 120);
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
    if (P == P2) kinds2(&r, &made, &kept, &stored);   /* (version 2: kept is the damaged blocks) */
    else kinds(&r, &made, &kept, &stored);
    fprintf(stderr, "  %s: %s, %zu bytes, blocks made %d, %s %d, stored %d; content %zu, record %zu, record_kept %llu; decode %.2f s, rebuild %.2f s\n",
            path, same ? "BIT-EXACT" : "DIFFERS", n, made, P == P2 ? "damaged" : "kept", kept, stored, c.n, r.n,
            (unsigned long long)kept_of(P, &r), t1 - t0, t2 - t1);
    P->list(&ar, show, NULL, err, sizeof err);
    free(o); free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("INNOSETUP", 1);
    P2 = vg_plugin_find("INNOSETUP", 2);
    CHECK(P != NULL && P2 != NULL);
    if (!P || !P2) return PTEST_DONE();
    CHECK(P2->nsides == 0 && P2->decode && P2->record_kept);
    if (argc > 1 && !strcmp(argv[1], "--v2")) { P = P2; for (int i = 2; i < argc; ++i) real(argv[i]); return PTEST_DONE(); }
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
    fprintf(stderr, "version 2: the LZMA SDK 4.43's known answers\n");
    case_sdk443_known_answers();
    fprintf(stderr, "version 2: version 1's exact cases\n");
    case_v2_inherited();
    fprintf(stderr, "version 2: an SDK 4.43 block made, no fallback\n");
    case_v2_sdk443();
    case_v2_gap();
    fprintf(stderr, "version 2: damaged as shipped, cut short\n");
    case_v2_damaged();
    case_v2_cut_short();
    return PTEST_DONE();
}
