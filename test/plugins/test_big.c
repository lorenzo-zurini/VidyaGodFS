/* test_big.c - the BIG and REFPACK plugins, versions 1 and 2 (version 2: the LZ model's bodies): an EA BIGF made here (stored files, RefPack files from a small
 * RefPack writer below using every opcode, a RefPack file with bytes after its end, one stating another size, two files
 * sharing a range, alignment padding, "L253" after the entries) and a BIG4 with chunkzip (raw deflate, stored (kinds 0, 4) and
 * RefPack chunks, aligned) and chunkref files decode to their files and are made again bit for bit; RefPack costs the
 * record its opcodes only; a stored file that merely starts like RefPack but is not plausible stays stored; the
 * REFPACK plugin makes a RefPack-wrapped file again; overlapping files and damaged archives and records are refused or
 * read without a crash.
 *
 * BIG VERSION 3 (arc-refpack, 12-28): the same archives with their RefPack streams made by EA's encoders (refpackx.h)
 * are made again with records of layout only (record_kept 0): RefPack files, a stream with bytes after its end (the
 * bytes RAW layout), chunkzip (zlib's deflate, stored and RefPack chunks) and chunkref files; a file whose head only
 * looks like RefPack, or states another size, is STORED (its bytes the member); the test writer's streams (another
 * encoder) and a damaged chunk are refused.
 *
 * Extra arguments are real BIG archives (or, with a leading "rp:", RefPack files) to round-trip too (read only).
 */
#include "psimple.h"

#include <zlib.h>

#include "refpackx.h"

static const vg_plugin *P, *PR;
static int rp_variant;   /* nonzero: refpack() writes refpackx.h's variant's stream instead of the writer's own */
static int stored_deflate;   /* nonzero: chunkfile()'s deflate chunks are two stored blocks (a stream zlib does not write) */

/* ---- a RefPack writer (greedy, hash chains) -------------------------------------------------------------------- */

static unsigned rp_kinds[5];   /* literal runs, 2-, 3-, 4-byte matches, the end */

static void rp_lits(ptest_buf *b, const unsigned char *p, size_t *L)
{
    while (*L > 3) {
        size_t k = *L & ~(size_t)3;
        if (k > 112) k = 112;
        b_u8(b, 0xE0 + (unsigned)((k - 4) / 4));
        b_put(b, p, k);
        p += k;
        *L -= k;
        ++rp_kinds[0];
    }
}

static void refpack_own(const unsigned char *d, size_t n, ptest_buf *b);
static void refpack(const unsigned char *d, size_t n, ptest_buf *b)
{
    if (!rp_variant) { refpack_own(d, n, b); return; }
    b_u8(b, 0x10); b_u8(b, 0xFB);
    b_u8(b, (unsigned)(n >> 16) & 255); b_u8(b, (unsigned)(n >> 8) & 255); b_u8(b, (unsigned)n & 255);
    if (rp_variant < 0) {   /* literals only: a valid stream no encoder of ours writes for matchable bytes */
        size_t L = n;
        rp_lits(b, d, &L);
        b_u8(b, 0xFC | (unsigned)L);
        b_put(b, d + n - L, L);
        return;
    }
    unsigned char *o = malloc(2 * n + 64);
    size_t m = rpx_encode(d, n, rp_variant, o, 2 * n + 64);
    b_put(b, o, m);
    free(o);
}
static void refpack_own(const unsigned char *d, size_t n, ptest_buf *b)
{
    b_u8(b, 0x10); b_u8(b, 0xFB);
    b_u8(b, (unsigned)(n >> 16) & 255); b_u8(b, (unsigned)(n >> 8) & 255); b_u8(b, (unsigned)n & 255);
    enum { HB = 15 };
    int32_t *head = malloc(sizeof *head << HB), *prev = malloc(sizeof *prev * (n + 1));
    for (size_t i = 0; i < (1u << HB); ++i) head[i] = -1;
#define H(p) ((((unsigned)d[p] << 10) ^ ((unsigned)d[(p) + 1] << 5) ^ d[(p) + 2]) & ((1u << HB) - 1))
    size_t i = 0, lit = 0;
    while (i < n) {
        size_t best = 0, bd = 0;
        if (i + 2 < n) {
            int depth = 0;
            for (int32_t c = head[H(i)]; c >= 0 && depth < 64; c = prev[c], ++depth) {
                size_t dist = i - (size_t)c, k = 0;
                if (dist > 131072) break;
                while (i + k < n && k < 1028 && d[c + k] == d[i + k]) ++k;
                if (k > best) { best = k; bd = dist; }
            }
        }
        int ok = best >= 5 || (best >= 4 && bd <= 16384) || (best >= 3 && bd <= 1024);
        if (ok) {
            size_t L = i - lit;
            rp_lits(b, d + lit, &L);
            const unsigned char *lp = d + i - L;
            size_t dd = bd - 1;
            if (best <= 10 && bd <= 1024) { b_u8(b, (unsigned)(((dd >> 8) << 5) | ((best - 3) << 2) | L)); b_u8(b, (unsigned)(dd & 255)); ++rp_kinds[1]; }
            else if (best <= 67 && bd <= 16384) { b_u8(b, 0x80 | (unsigned)(best - 4)); b_u8(b, (unsigned)((L << 6) | (dd >> 8))); b_u8(b, (unsigned)(dd & 255)); ++rp_kinds[2]; }
            else { b_u8(b, 0xC0 | (unsigned)(((dd >> 16) << 4) | (((best - 5) >> 8) << 2) | L)); b_u8(b, (unsigned)((dd >> 8) & 255)); b_u8(b, (unsigned)(dd & 255)); b_u8(b, (unsigned)((best - 5) & 255)); ++rp_kinds[3]; }
            b_put(b, lp, L);
            for (size_t k = 0; k < best; ++k) if (i + k + 2 < n) { unsigned h = H(i + k); prev[i + k] = head[h]; head[h] = (int32_t)(i + k); }
            i += best;
            lit = i;
        } else {
            if (i + 2 < n) { unsigned h = H(i); prev[i] = head[h]; head[h] = (int32_t)i; }
            ++i;
        }
    }
    size_t L = n - lit;
    rp_lits(b, d + lit, &L);
    b_u8(b, 0xFC | (unsigned)L);
    b_put(b, d + n - L, L);
    ++rp_kinds[4];
#undef H
    free(head);
    free(prev);
}

/* ---- EA archives --------------------------------------------------------------------------------------------- */

static void be(ptest_buf *b, uint32_t v) { b_u8(b, v >> 24); b_u8(b, (v >> 16) & 255); b_u8(b, (v >> 8) & 255); b_u8(b, v & 255); }
static void pbe(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

enum { STORED = 0, RP = 1, CHUNK = 2 };
typedef struct bf { const char *name; const unsigned char *d; size_t n; int kind; int share; int junk; int lie; } bf;

/* a chunkzip (ref: chunkref, RefPack chunks) of d[0, n): chunks of cs bytes, aligned to 16 */
static void chunkfile(ptest_buf *b, const unsigned char *d, size_t n, size_t cs, int ref)
{
    size_t start = b->n;
    b_put(b, ref ? "chunkref" : "chunkzip", 8);
    be(b, 2); be(b, (uint32_t)n); be(b, (uint32_t)cs); be(b, (uint32_t)((n + cs - 1) / cs)); be(b, 16);
    for (size_t o = 0, k = 0; o < n; o += cs, ++k) {
        size_t m = n - o < cs ? n - o : cs;
        while ((b->n - start + 8) % 16) b_u8(b, 0);
        ptest_buf z;
        memset(&z, 0, sizeof z);
        uint32_t kind;
        if (ref || k == 2) { refpack(d + o, m, &z); kind = 2; }
        else if (k == 1 || k == 3) { b_put(&z, d + o, m); kind = k == 1 ? 0 : 4; }
        else if (stored_deflate) {
            size_t h = m / 2;
            z.p = malloc(m + 10);
            unsigned char *q = z.p;
            for (int bl = 0; bl < 2; ++bl) {
                size_t len = bl ? m - h : h;
                *q++ = (unsigned char)bl; *q++ = (unsigned char)len; *q++ = (unsigned char)(len >> 8);
                *q++ = (unsigned char)~len; *q++ = (unsigned char)(~len >> 8);
                memcpy(q, d + o + (bl ? h : 0), len); q += len;
            }
            z.n = (size_t)(q - z.p);
            kind = 1;
        } else {
            z_stream s;
            memset(&s, 0, sizeof s);
            deflateInit2(&s, 9, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
            z.p = malloc(deflateBound(&s, m));
            s.next_in = (unsigned char *)(d + o); s.avail_in = (uInt)m; s.next_out = z.p; s.avail_out = (uInt)deflateBound(&s, m);
            deflate(&s, Z_FINISH);
            z.n = s.total_out;
            deflateEnd(&s);
            kind = 1;
        }
        be(b, (uint32_t)z.n); be(b, kind);
        b_put(b, z.p, z.n);
        free(z.p);
    }
}

static void make(ptest_buf *b, const char *magic, const bf *f, size_t nf, int l253, int overlap)
{
    memset(b, 0, sizeof *b);
    b_put(b, magic, 4);
    b_u32(b, 0);
    be(b, (uint32_t)nf);
    be(b, 0);
    size_t ents = b->n;
    for (size_t i = 0; i < nf; ++i) { be(b, 0); be(b, 0); b_put(b, f[i].name, strlen(f[i].name) + 1); }
    if (l253) { b_put(b, "L253", 4); b_u32(b, 0x12345678); }
    pbe(b->p + 12, (uint32_t)b->n);
    uint32_t at[16], n[16];
    for (size_t i = 0; i < nf; ++i) {
        if (f[i].share >= 0) { at[i] = at[f[i].share]; n[i] = n[f[i].share]; continue; }
        while (b->n % 64) b_u8(b, 0);
        at[i] = (uint32_t)b->n;
        if (f[i].kind == STORED) b_put(b, f[i].d, f[i].n);
        else if (f[i].kind == RP) {
            size_t s = b->n;
            refpack(f[i].d, f[i].n, b);
            if (f[i].lie) b->p[s + 3] += 9;
            if (f[i].junk) b_put(b, "JUNK", 4);
        } else chunkfile(b, f[i].d, f[i].n, 16384, f[i].junk);
        n[i] = (uint32_t)(b->n - at[i]);
    }
    if (overlap) at[1] = at[0] + 1;
    size_t p = ents;
    for (size_t i = 0; i < nf; ++i) { pbe(b->p + p, at[i]); pbe(b->p + p + 4, n[i]); p += 8 + strlen(f[i].name) + 1; }
    p32(b->p + 4, (uint32_t)b->n);
}

static void case_bigf(void)
{
    unsigned char *t = ps_bytes(90000, 0), *r = ps_bytes(9000, 1);
    unsigned char fake[64];
    memcpy(fake, "\x10\xfb\x7f\xff\xff", 5);   /* starts like RefPack, states 8 MB: not plausible for 64 bytes */
    memcpy(fake + 5, t, 59);
    memset(rp_kinds, 0, sizeof rp_kinds);
    bf f[] = {
        { "data\\fe\\logo.fsh", t, 30000, RP, -1, 0, 0 },
        { "data/ini/game.ini", r, 9000, STORED, -1, 0, 0 },
        { "data\\fe\\same.fsh", t, 30000, RP, 0, 0, 0 },
        { "data\\junk.fsh", t + 500, 4000, RP, -1, 1, 0 },
        { "data\\lie.fsh", t + 900, 3000, RP, -1, 0, 1 },
        { "data\\fake.bin", fake, 64, STORED, -1, 0, 0 },
        { "empty.dat", t, 0, STORED, -1, 0, 0 },
    };
    ptest_buf b, c, rec;
    make(&b, "BIGF", f, 7, 1, 0);
    CHECK(rp_kinds[0] && rp_kinds[1] && rp_kinds[2] && rp_kinds[4]);
    CHECK(ps_recognise(P, b.p, b.n) == 1 && ps_recognise(PR, b.p, b.n) == 0);
    CHECK(ps_round_trip(P, "bigf", b.p, b.n, &c, &rec, 80));
    ps_later_version(P, vg_plugin_find("BIG", 2), "bigf v2", b.p, b.n, 1.3);   /* version 2: RefPack by the LZ model */
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    CHECK(ps_member_is(&L, "data/fe/logo.fsh", c.p, t, 30000));
    CHECK(ps_member_is(&L, "data/ini/game.ini", c.p, r, 9000));
    CHECK(ps_member_is(&L, "data/fe/same.fsh", c.p, t, 30000));
    CHECK(ps_member_is(&L, "data/junk.fsh", c.p, t + 500, 4000));
    CHECK(ps_member_is(&L, "data/fake.bin", c.p, fake, 64));
    CHECK(ps_member_is(&L, "empty.dat", c.p, NULL, 0));
    const lmember *m = ps_find(&L, "data/lie.fsh");
    CHECK(m && m->size == 3000 + 9 * 256);   /* the stated size; decoded bytes then zeros */
    ps_free_listing(&L);
    fprintf(stderr, "  BIGF: %zu bytes, content %zu, record %zu\n", b.n, c.n, rec.n);
    CHECK(rec.n < b.n / 2);
    ps_hostile_record(P, &c, &rec, b.n, rec.n, 300);
    ps_hostile_container(P, b.p, b.n, 200, 150);
    free(c.p);
    free(rec.p);
    free(b.p);
    make(&b, "BIGF", f, 7, 0, 1);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_ERR && strstr(err, "overlap"));
    ps_free_listing(&L);
    b.p[3] = 'X';
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(b.p);
    /* a BIG4 of chunked files */
    bf g[] = {
        { "data/rendering.cdb", t, 70000, CHUNK, -1, 0, 0 },
        { "data/ref.cdb", t + 100, 40000, CHUNK, -1, 1, 0 },
        { "data/plain.ini", r, 777, STORED, -1, 0, 0 },
    };
    make(&b, "BIG4", g, 3, 0, 0);
    CHECK(ps_round_trip(P, "big4", b.p, b.n, &c, &rec, 80));
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(ps_member_is(&L, "data/rendering.cdb", c.p, t, 70000));
    CHECK(ps_member_is(&L, "data/ref.cdb", c.p, t + 100, 40000));
    CHECK(ps_member_is(&L, "data/plain.ini", c.p, r, 777));
    ps_free_listing(&L);
    fprintf(stderr, "  BIG4: %zu bytes, content %zu, record %zu\n", b.n, c.n, rec.n);
    CHECK(rec.n < 3000 + b.n / 4);
    ps_hostile_record(P, &c, &rec, b.n, rec.n, 200);
    free(c.p);
    free(rec.p);
    /* a damaged chunk: the rest of that file kept as it is, zeros in its place */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    size_t ch = 0;
    for (size_t i = 0; i + 8 < b.n; ++i) if (memcmp(x + i, "chunkzip", 8) == 0) { ch = i; break; }
    pbe(x + ch + 0x28 + 4, 7);   /* the first chunk's kind */
    ptest_buf c2, r2;
    CHECK(ps_round_trip(P, "big4 damaged", x, b.n, &c2, &r2, 20));
    CHECK(c2.n == c.n || c2.n == 70000 + 40000 + 777);
    free(c2.p);
    free(r2.p);
    free(x);
    free(b.p);
    /* REFPACK: one stream */
    ptest_buf s;
    memset(&s, 0, sizeof s);
    unsigned char *mix = malloc(50000);
    memcpy(mix, t, 41000);
    memcpy(mix + 41000, r, 9000);   /* literals: the record keeps none of them */
    refpack(mix, 50000, &s);
    CHECK(ps_recognise(PR, s.p, s.n) == 1);
    CHECK(ps_round_trip(PR, "refpack", s.p, s.n, &c, &rec, 60));
    CHECK(c.n == 50000 && memcmp(c.p, mix, 50000) == 0);
    CHECK(rec.n + 9000 < s.n);
    ps_later_version(PR, vg_plugin_find("REFPACK", 2), "refpack v2", s.p, s.n, 2.0);
    CHECK(ps_list(PR, s.p, s.n, &L, err) == VG_OK && ps_member_is(&L, "data", c.p, mix, 50000));
    ps_free_listing(&L);
    ps_hostile_record(PR, &c, &rec, s.n, rec.n, 200);
    ps_hostile_container(PR, s.p, s.n, 64, 150);
    free(c.p);
    free(rec.p);
    s.p[2] = 0x7F;   /* a size it cannot state for so few bytes */
    CHECK(ps_recognise(PR, s.p, s.n) == 0);
    free(s.p);
    free(mix);
    free(t);
    free(r);
}

static void case_big3(void)
{
    const vg_plugin *P3 = vg_plugin_find("BIG", 3), *P2 = vg_plugin_find("BIG", 2);
    CHECK(P3 && P2);
    if (!P3 || !P2) return;
    fprintf(stderr, "BIG 3\n");
    unsigned char *t = ps_bytes(90000, 0), *r = ps_bytes(9000, 1);
    unsigned char fake[3005];
    memcpy(fake, "\x10\xfb\x00\x10\x00", 5);   /* plausible: states 4,096 bytes for 3,005; does not walk */
    memcpy(fake + 5, r, 3000);
    bf f[] = {
        { "data\\fe\\logo.fsh", t, 30000, RP, -1, 0, 0 },
        { "data/ini/game.ini", r, 9000, STORED, -1, 0, 0 },
        { "data\\fe\\same.fsh", t, 30000, RP, 0, 0, 0 },
        { "data\\junk.fsh", t + 500, 4000, RP, -1, 1, 0 },
        { "data\\lie.fsh", t + 900, 3000, RP, -1, 0, 1 },
        { "data\\fake.bin", fake, sizeof fake, STORED, -1, 0, 0 },
        { "empty.dat", t, 0, STORED, -1, 0, 0 },
    };
    ptest_buf b, c, rec;
    listing L;
    char err[256] = "";
    rp_variant = RPX_EAC;
    make(&b, "BIGF", f, 7, 1, 0);
    CHECK(ps_round_trip(P3, "bigf3", b.p, b.n, &c, &rec, 60));
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, rec.p, rec.n);
    CHECK(P3->record_kept(&rr) == 0);
    CHECK(ps_list(P3, b.p, b.n, &L, err) == VG_OK);
    CHECK(ps_member_is(&L, "data/fe/logo.fsh", c.p, t, 30000));
    CHECK(ps_member_is(&L, "data/junk.fsh", c.p, t + 500, 4000));
    CHECK(ps_member_is(&L, "data/fake.bin", c.p, fake, sizeof fake));
    const lmember *lm = ps_find(&L, "data/lie.fsh");
    CHECK(lm && lm->size < 3000);   /* stored: its compressed bytes are the member, not the stated 5,304 */
    ps_free_listing(&L);
    /* version 2 reads the fake file as RefPack (its listing: the stated 4,096 bytes) */
    CHECK(ps_list(P2, b.p, b.n, &L, err) == VG_OK && (lm = ps_find(&L, "data/fake.bin")) && lm->size == 4096);
    ps_free_listing(&L);
    ps_hostile_record(P3, &c, &rec, b.n, rec.n, 150);
    ps_hostile_container(P3, b.p, b.n, 200, 80);
    free(c.p); free(rec.p); free(b.p);
    /* another encoder's streams (literals only): refused */
    rp_variant = -1;
    make(&b, "BIGF", f, 7, 1, 0);
    CHECK(ps_decode(P3, b.p, b.n, &c, &rec, err) != VG_OK && strstr(err, "not made again"));
    free(c.p); free(rec.p); free(b.p);
    /* chunked files: zlib's deflate (the family), stored and RefPack chunks */
    rp_variant = RPX_TOEND;
    bf g[] = {
        { "data/rendering.cdb", t, 70000, CHUNK, -1, 0, 0 },
        { "data/ref.cdb", t + 100, 40000, CHUNK, -1, 1, 0 },
        { "data/plain.ini", r, 777, STORED, -1, 0, 0 },
    };
    make(&b, "BIG4", g, 3, 0, 0);
    CHECK(ps_round_trip(P3, "big4-3", b.p, b.n, &c, &rec, 60));
    rr = ptest_reader(&m, rec.p, rec.n);
    CHECK(P3->record_kept(&rr) == 0);
    CHECK(ps_list(P3, b.p, b.n, &L, err) == VG_OK && ps_member_is(&L, "data/ref.cdb", c.p, t + 100, 40000));
    ps_free_listing(&L);
    free(c.p); free(rec.p);
    /* a deflate chunk zlib does not write (two stored blocks): refused; version 2 keeps it as tokens */
    stored_deflate = 1;
    {
        ptest_buf b2;
        make(&b2, "BIG4", g, 3, 0, 0);
        CHECK(ps_decode(P3, b2.p, b2.n, &c, &rec, err) != VG_OK);
        free(c.p); free(rec.p);
        CHECK(ps_round_trip(P2, "big4-2 stored deflate", b2.p, b2.n, &c, &rec, 10));
        free(c.p); free(rec.p); free(b2.p);
    }
    stored_deflate = 0;
    /* a damaged chunk: refused (version 1 keeps the rest of the file) */
    for (size_t i = 0; i + 8 < b.n; ++i) if (memcmp(b.p + i, "chunkzip", 8) == 0) { pbe(b.p + i + 0x28 + 4, 7); break; }
    CHECK(ps_decode(P3, b.p, b.n, &c, &rec, err) != VG_OK);
    free(c.p); free(rec.p); free(b.p);
    rp_variant = 0;
    free(t); free(r);
}

/* BIG 4 (arc-refpack-b): a RefPack file of FIFA 2005's build tool (refpackx.h's RPX_EAC_LONG: here its gate, the latest
 * "XYZ" 20,000 back agreeing in 3 bytes only) is BIG 4's with a layout-only record and refused by BIG 3 */
static void case_big4(void)
{
    const vg_plugin *P4 = vg_plugin_find("BIG", 4), *P3 = vg_plugin_find("BIG", 3);
    CHECK(P4 && P3);
    if (!P4 || !P3) return;
    fprintf(stderr, "BIG 4\n");
    size_t n = 40000;
    unsigned char *d = ps_bytes(n, 1), *r = ps_bytes(5000, 0);
    memcpy(d + 39000, d + 9000, 40);
    memcpy(d + 19000, d + 39000, 3);
    d[19003] = (unsigned char)(d[39003] ^ 0x55);
    bf f[] = { { "data\\gate.bin", d, n, RP, -1, 0, 0 }, { "data\\text.ini", r, 5000, RP, -1, 0, 0 }, { "plain.txt", r, 300, STORED, -1, 0, 0 } };
    ptest_buf b, c, rec;
    char err[256] = "";
    rp_variant = RPX_EAC_LONG;
    make(&b, "BIGF", f, 3, 0, 0);
    CHECK(ps_round_trip(P4, "big4", b.p, b.n, &c, &rec, 40));
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, rec.p, rec.n);
    CHECK(P4->record_kept(&rr) == 0 && c.n == n + 5000 + 300);
    free(c.p); free(rec.p);
    CHECK(ps_decode(P3, b.p, b.n, &c, &rec, err) != VG_OK && strstr(err, "not made again"));
    free(c.p); free(rec.p); free(b.p);
    /* BIG 3's own streams are BIG 4's too (its exact paths) */
    rp_variant = RPX_EAC;
    make(&b, "BIGF", f, 3, 0, 0);
    CHECK(ps_round_trip(P4, "big4-eac", b.p, b.n, &c, &rec, 20));
    free(c.p); free(rec.p); free(b.p);
    rp_variant = 0;
    free(d); free(r);
}

static void real(const char *path)
{
    const vg_plugin *Q = P;
    if (strncmp(path, "rp:", 3) == 0) { Q = PR; path += 3; }
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    CHECK(ps_round_trip(Q, path, a, n, &c, &r, 20));
    fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", path, n, c.n, r.n);
    free(c.p);
    free(r.p);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("BIG", 1);
    PR = vg_plugin_find("REFPACK", 1);
    CHECK(P && PR);
    if (!P || !PR) return PTEST_DONE();
    fprintf(stderr, "EA BIG archives and RefPack files\n");
    case_bigf();
    if (argc == 1) { case_big3(); case_big4(); }
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
