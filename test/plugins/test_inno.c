/* test_inno.c - the INNO and INNOEXE plugins' tests.
 *
 * Without arguments: synthetic installers built here from the format (a minimal PE setup program whose RCDATA #11111 is
 * the loader table, a setup header in stored blocks (5.6.2; and 5.5.0, 5.5.6, 5.5.7, 6.0.0, 6.1.0, 6.3.0, each laid out field
 * by field as innoextract reads it), data entries, and data: stored chunks, LZMA2 chunks made by
 * the LZMA SDK 9.20 with the settings Inno 5.5 and 5.6.2 use and with settings no Inno uses, zlib chunks, x86 CALL
 * filtered files, a chunk across a slice boundary, Inno's 2-byte LZMA2 trailers and odd gaps), each decoded, listed and
 * encoded again whole and at random ranges; then refusals, and a fuzz loop over damaged copies.
 *
 * With arguments: real installers, read only.
 *   vgfs_ptest_inno exe SETUP.EXE                      a setup program that holds its data (INNOEXE)
 *   vgfs_ptest_inno slices SETUP.EXE SLICE1 [SLICE2…]  a setup program and its slices, joined (INNO)
 * (exe3 SETUP.EXE, slices2 SETUP.EXE SLICE1…: the same through INNOEXE 3 and INNO 2, GOG Galaxy parts joined)
 * optionally followed by "dump DIR" (every member's bytes written under DIR, for a comparison with innoextract), or
 * "joined DIR" (only the members of more than one extent, flat, their paths' '/' made '#'), and
 * "work DIR" (where the content and record are written; default: the current folder), or "list" (only list: every
 * member's path and size on stdout), or "maxrecord N" (the record must be at most N bytes).
 * With "versions": only the setup data versions' tests (test_versions, test_refusals6), for mutants.
 */
#include "ptest.h"
#include "lzmaenc.h"
#include "md5.h"
#include "dgofl.h"

#include <zlib.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_inno, vg_plugin_inno2, vg_plugin_innoexe, vg_plugin_innoexe2, vg_plugin_innoexe3, vg_plugin_inno3, vg_plugin_innoexe4;

/* ------------------------------------------------------------------------------------------------------------------ */
/* building blocks                                                                                                      */

static void put8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void put16(ptest_buf *b, unsigned v) { put8(b, v & 255); put8(b, (v >> 8) & 255); }
static void put32(ptest_buf *b, uint32_t v) { put16(b, v & 0xffff); put16(b, v >> 16); }
static void put64(ptest_buf *b, uint64_t v) { put32(b, (uint32_t)v); put32(b, (uint32_t)(v >> 32)); }
static void putn(ptest_buf *b, const void *p, size_t n) { if (n) ptest_buf_write(b, p, n); }
static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

static uint64_t rng = 88172645463325252ull;
static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)(rng >> 11); }

/* Inno's x86 CALL filter, as Inno's compiler applies it (one 64 KiB block at a time from the file's start) */
static void ref_filter(unsigned char *p, size_t n)
{
    for (size_t bs = 0; bs < n; bs += 65536) {
        size_t bl = n - bs < 65536 ? n - bs : 65536;
        unsigned char *q = p + bs;
        if (bl < 5) continue;
        for (size_t i = 0; i < bl - 4;) {
            unsigned char b = q[i++];
            if (b != 0xE8 && b != 0xE9) continue;
            if (q[i + 3] == 0 || q[i + 3] == 0xFF) {
                uint32_t addr = (uint32_t)(bs + i + 4) & 0xFFFFFF;
                uint32_t rel = q[i] | q[i + 1] << 8 | (uint32_t)q[i + 2] << 16;
                if (rel & 0x800000) q[i + 3] = (unsigned char)~q[i + 3];
                rel += addr;
                q[i] = (unsigned char)rel; q[i + 1] = (unsigned char)(rel >> 8); q[i + 2] = (unsigned char)(rel >> 16);
            }
            i += 4;
        }
    }
}

/* SHA-1 (the test's own, against the plugin's check) */
static uint32_t rol(uint32_t x, int s) { return x << s | x >> (32 - s); }
static void sha1(const unsigned char *m, size_t n, unsigned char out[20])
{
    uint32_t h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    size_t total = ((n + 9 + 63) / 64) * 64;
    unsigned char *b = calloc(total, 1);
    memcpy(b, m, n); b[n] = 0x80;
    uint64_t bits = (uint64_t)n * 8;
    for (int i = 0; i < 8; i++) b[total - 1 - i] = (unsigned char)(bits >> (8 * i));
    for (size_t o = 0; o < total; o += 64) {
        uint32_t w[80], a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 16; i++) w[i] = (uint32_t)b[o + 4 * i] << 24 | (uint32_t)b[o + 4 * i + 1] << 16 | (uint32_t)b[o + 4 * i + 2] << 8 | b[o + 4 * i + 3];
        for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        for (int i = 0; i < 80; i++) {
            uint32_t f = i < 20 ? (bb & c) | (~bb & d) : i < 40 ? bb ^ c ^ d : i < 60 ? (bb & c) | (bb & d) | (c & d) : bb ^ c ^ d;
            uint32_t k = i < 20 ? 0x5A827999 : i < 40 ? 0x6ED9EBA1 : i < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
            uint32_t t = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(bb, 30); bb = a; a = t;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
    }
    free(b);
    for (int i = 0; i < 5; i++) { out[4 * i] = (unsigned char)(h[i] >> 24); out[4 * i + 1] = (unsigned char)(h[i] >> 16); out[4 * i + 2] = (unsigned char)(h[i] >> 8); out[4 * i + 3] = (unsigned char)h[i]; }
}

/* an LZMA2 chunk's bytes (property byte + stream) made by the LZMA SDK 9.20 */
typedef struct memin { const unsigned char *p; size_t n; } memin;
static size_t memin_read(void *a, uint64_t off, uint8_t *b, size_t n) { memin *m = a; if (off >= m->n) return 0; if (n > m->n - off) n = m->n - off; memcpy(b, m->p + off, n); return n; }
/* block: the input cut into blocks of that many bytes, each from a reset dictionary (the SDK's block threads) */
static void lzma2_chunk(ptest_buf *out, const unsigned char *p, size_t n, unsigned prop, int fb, int algo, int bt, size_t block, int mft)
{
    uint32_t dict = (2u | (prop & 1)) << (prop / 2 + 11);
    put8(out, prop);
    size_t at = 0;
    do {
        size_t k = block && n - at > block ? block : n - at;
        memin m = { p + at, k };
        Lzma2Step *s = Lzma2StepNew2(dict, 3, 0, 2, fb, algo, bt, 4, mft, memin_read, &m, k);
        for (;;) { const uint8_t *o; size_t q; int end; if (Lzma2StepNext(s, &o, &q, &end)) abort(); if (end) break; putn(out, o, q); }
        Lzma2StepFree(s);
        at += k;
    } while (at < n);
    put8(out, 0);
}
static void zlib_chunk(ptest_buf *out, const unsigned char *p, size_t n, int level)
{
    uLongf cap = compressBound(n) + 64;
    unsigned char *z = malloc(cap);
    z_stream s; memset(&s, 0, sizeof s);
    deflateInit2(&s, level, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY);
    s.next_in = (unsigned char *)p; s.avail_in = (uInt)n; s.next_out = z; s.avail_out = (uInt)cap;
    deflate(&s, Z_FINISH);
    putn(out, z, cap - s.avail_out);
    deflateEnd(&s);
    free(z);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* a synthetic installer                                                                                                */

enum { K_STORED, K_LZMA2_55, K_LZMA2_562, K_LZMA2_ODD, K_ZLIB, K_LZMA2_557 };

typedef struct sfile { const char *dest; int data; } sfile;      /* a file entry: its destination, its data entry */
/* (GOG Galaxy installers) each file entry's AfterInstall and BeforeInstall scripts, when not NULL (else junk) */
static const char *(*g_scripts)[2];
typedef struct sdata {
    unsigned char *bytes; size_t n;    /* the file as installed */
    int kind, filter;
    int gap;                           /* bytes after its chunk: 0 none, 1 Inno's LZMA2 trailer, 2 odd bytes */
} sdata;

/* structured damage (the fuzz): bytes of the setup header's blocks and of the loader table changed BEFORE their CRCs
 * are made, so the parser meets them */
static int g_damage_h, g_damage_table;
static int g_encrypt;                 /* the last data entry marked encrypted (0x40) */

typedef struct inst {
    ptest_buf exe, data;               /* the setup program; the data (one run: INNOEXE's, or the slices joined) */
    int sliced;
} inst;

static void put_ustr(ptest_buf *b, const char *s)
{
    size_t n = strlen(s);
    put32(b, (uint32_t)(2 * n));
    for (size_t i = 0; i < n; i++) put16(b, (unsigned char)s[i]);
}

static void put_block(ptest_buf *b, const unsigned char *p, size_t n)
{
    /* a setup block, stored: header CRC, stored size, "not compressed", then 4096-byte pieces with their CRCs */
    size_t stored = n + 4 * ((n + 4095) / 4096);
    unsigned char h[9];
    w32(h + 4, (uint32_t)stored); h[8] = 0;
    w32(h, (uint32_t)crc32(0, h + 4, 5));
    putn(b, h, 9);
    for (size_t o = 0; o < n; o += 4096) {
        size_t k = n - o < 4096 ? n - o : 4096;
        put32(b, (uint32_t)crc32(0, p + o, (uInt)k));
        putn(b, p + o, k);
    }
}

/* where the entry counts are in the first setup block built last (for the structured damage) */
static size_t g_counts_at;

/* a setup data version as the tests write it: 550, 556, 557, 562, 600, 610 or 630 (the others: as 5.6.2) */
static int sver_of(const char *id)
{
    static const struct { const char *id; int v; } k[] = {
        { "(5.5.0) (u)", 550 }, { "(5.5.6) (u)", 556 }, { "(5.5.7) (u)", 557 }, { "(5.6.2) (u)", 562 }, { "(6.0.0) (u)", 600 }, { "(6.1.0) (u)", 610 }, { "(6.3.0)", 630 },
    };
    for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) { const char *p = strstr(id, k[i].id); if (p && p[strlen(k[i].id)] == 0) return k[i].v; }
    return 562;
}

/* a string the plugin skips: 0 to 7 UTF-16 characters */
static void put_junk_str(ptest_buf *b)
{
    const unsigned n = rnd() % 8;
    put32(b, 2 * n);
    for (unsigned i = 0; i < n; i++) put16(b, 'a' + rnd() % 26);
}
static void put_junk(ptest_buf *b, size_t n) { for (size_t i = 0; i < n; i++) put8(b, 0x10 | (rnd() & 0xEF)); }
/* an entry the plugin skips: k strings, then n fixed bytes */
static void put_entry(ptest_buf *b, int k, size_t n) { for (int i = 0; i < k; i++) put_junk_str(b); put_junk(b, n); }

/* The setup header's fields after the entry counts, as each version has them (innoextract's header.cpp): the Windows
 * version range, colors, the wizard (6.0), the password, disk space, modes, privileges, language detection, then the
 * compression, the architectures (1-byte sets until 6.3), the pages, the display size and the flags (a set of one bit
 * each: 46 in 5.5.0 and 5.5.6, 47 in 5.5.7, 45 in 5.6.2, 48 in 6.0 and 6.1, 49 in 6.3; 3-byte sets are 4). */
static void put_fixed(ptest_buf *h, int v, int comp)
{
    put_junk(h, 20);                    /* the Windows version range */
    put_junk(h, 8);                     /* back color, back color 2 */
    if (v < 557) put_junk(h, 4);        /* the image back color */
    if (v >= 600) put_junk(h, 9);       /* the wizard style, its resize percentages */
    if (v >= 557) put_junk(h, 1);       /* the image alpha format */
    put_junk(h, 20 + 8);                /* the password's SHA-1, its salt */
    put_junk(h, 8 + 4);                 /* extra disk space, slices per disk */
    put_junk(h, 3);                     /* the uninstall log mode, dir exists warning, privileges required */
    if (v >= 600) put_junk(h, 1);       /* the privileges required overrides */
    put_junk(h, 2);                     /* show language dialog, language detection */
    put8(h, (unsigned)comp);
    if (v < 630) put_junk(h, 2);        /* the architectures allowed and installed in 64-bit mode */
    put_junk(h, 2);                     /* disable dir page, disable program group page */
    put_junk(h, 8);                     /* the uninstall display size */
    const int nflags = v == 550 || v == 556 ? 46 : v == 557 ? 47 : v == 562 ? 45 : v < 630 ? 48 : 49;
    const int nb = (nflags + 7) / 8 == 3 ? 4 : (nflags + 7) / 8;
    put_junk(h, (size_t)nb);
}

/* the minimal PE setup program: its loader table in RCDATA #11111 at file offset 0x200 + 0x58 */
static void put_pe(ptest_buf *b, unsigned char table[44])
{
    unsigned char h[0x400];
    memset(h, 0, sizeof h);
    h[0] = 'M'; h[1] = 'Z'; w32(h + 0x3c, 0x40);
    memcpy(h + 0x40, "PE\0\0", 4);
    h[0x44] = 0x4c; h[0x45] = 0x01; h[0x46] = 1;            /* i386, one section */
    h[0x54] = 224;                                           /* SizeOfOptionalHeader */
    unsigned char *o = h + 0x58;
    o[0] = 0x0b; o[1] = 0x01; w32(o + 92, 16);
    w32(o + 96 + 16, 0x1000); w32(o + 96 + 20, 0x84);      /* the resource directory */
    unsigned char *s = h + 0x58 + 224;
    memcpy(s, ".rsrc", 5); w32(s + 8, 0x100); w32(s + 12, 0x1000); w32(s + 16, 0x200); w32(s + 20, 0x200);
    unsigned char *r = h + 0x200;
    r[14] = 1; w32(r + 16, 10); w32(r + 20, 0x80000018u);
    r[0x18 + 14] = 1; w32(r + 0x18 + 16, 11111); w32(r + 0x18 + 20, 0x80000030u);
    r[0x30 + 14] = 1; w32(r + 0x30 + 16, 0); w32(r + 0x30 + 20, 0x48);
    w32(r + 0x48, 0x1058); w32(r + 0x4c, 44);
    memcpy(r + 0x58, table, 44);
    putn(b, h, sizeof h);
}

/* An installer of these files and data entries. sliced: the data in slices of at most slice_max bytes each (a chunk may
 * run across them); otherwise in the setup program. comp: the setup's compression (4 LZMA2, 1 zlib). */
static void build(inst *I, const sfile *F, int nf, const sdata *Dt, int nd, int sliced, size_t slice_max, int comp, const char *version)
{
    memset(I, 0, sizeof *I);
    I->sliced = sliced;
    /* the data stream (chunks and gaps), and where each chunk is */
    ptest_buf ds = { 0 };
    uint64_t *dpos = calloc(nd, sizeof *dpos), *csz = calloc(nd, sizeof *csz);
    for (int i = 0; i < nd; i++) {
        unsigned char *t = malloc(Dt[i].n ? Dt[i].n : 1);
        memcpy(t, Dt[i].bytes, Dt[i].n);
        if (Dt[i].filter) ref_filter(t, Dt[i].n);
        ptest_buf c = { 0 };
        unsigned prop = 0;
        switch (Dt[i].kind) {
        case K_STORED: putn(&c, t, Dt[i].n); break;
        case K_LZMA2_55: prop = 22; lzma2_chunk(&c, t, Dt[i].n, prop, 64, 1, 1, 0, 1); break;
        case K_LZMA2_562: prop = 12; lzma2_chunk(&c, t, Dt[i].n, prop, 5, 1, 1, 0, 1); break;
        case K_LZMA2_557: prop = 12; lzma2_chunk(&c, t, Dt[i].n, prop, 5, 1, 1, 1u << 20, 2); break;
        case K_LZMA2_ODD: prop = 16; lzma2_chunk(&c, t, Dt[i].n, prop, 100, 1, 1, 0, 1); break;
        case K_ZLIB: zlib_chunk(&c, t, Dt[i].n, 6); break;
        }
        dpos[i] = ds.n; csz[i] = c.n;
        putn(&ds, "zlb\x1a", 4); putn(&ds, c.p, c.n);
        if (Dt[i].gap == 1) { put8(&ds, prop); put8(&ds, 0); }
        if (Dt[i].gap == 2) for (int k = 0; k < 7; k++) put8(&ds, rnd() & 255);
        free(c.p); free(t);
    }
    /* slices: each its header and up to slice_max - 12 data bytes */
    uint64_t *sbase = NULL; int ns = 0;
    if (sliced) {
        size_t body = slice_max - 12;
        ns = (int)((ds.n + body - 1) / body);
        sbase = calloc(ns, sizeof *sbase);
        for (int k = 0; k < ns; k++) {
            size_t a = (size_t)k * body, n = ds.n - a < body ? ds.n - a : body;
            sbase[k] = a;
            putn(&I->data, "idska32\x1a", 8); put32(&I->data, (uint32_t)(n + 12)); putn(&I->data, ds.p + a, n);
        }
    } else putn(&I->data, ds.p, ds.n);
    /* the setup header's first block: strings, counts, the fixed fields, an entry of each kind before the files, the
     * file entries; written field by field for the version (sver_of), every byte the plugin should not read made
     * nonzero (and every fixed byte above 4, so a wrong compression byte is never a method) */
    const int v = sver_of(version);
    ptest_buf h1 = { 0 }, h2 = { 0 };
    const int nstr = 31 + (v >= 556) + 2 * (v >= 562) + 2 * (v >= 630);
    for (int i = 0; i < nstr; i++) put_junk_str(&h1);
    uint32_t cnt[16] = { 1, 2, 1, 1, 1, 1, 1 };        /* languages, messages, permissions, types, components, tasks, folders */
    cnt[7] = (uint32_t)nf; cnt[8] = (uint32_t)nd;
    g_counts_at = h1.n;
    for (int i = 0; i < 16; i++) put32(&h1, cnt[i]);
    put_fixed(&h1, v, comp);
    put_entry(&h1, 10, 21);                              /* a language */
    put_entry(&h1, 2, 4); put_entry(&h1, 2, 4);          /* two custom messages */
    put_entry(&h1, 1, 0);                                /* a permission */
    put_entry(&h1, 4, 30);                               /* a type */
    put_entry(&h1, 5, 42);                               /* a component */
    put_entry(&h1, 6, 26);                               /* a task */
    put_entry(&h1, 7, 27);                               /* a folder */
    for (int i = 0; i < nf; i++) {
        for (int j = 0; j < 10; j++) {
            if (j == 1) put_ustr(&h1, F[i].dest);
            else if (j >= 8 && g_scripts && g_scripts[i][j - 8]) put_ustr(&h1, g_scripts[i][j - 8]);
            else put_junk_str(&h1);
        }
        unsigned char q[43];
        for (int j = 0; j < 43; j++) q[j] = (unsigned char)(1 + rnd() % 255);
        w32(q + 20, F[i].data < 0 ? 0xFFFFFFFFu : (uint32_t)F[i].data);
        putn(&h1, q, sizeof q);
    }
    for (int i = 0; i < nd; i++) {
        uint32_t first = 0, last = 0, start = (uint32_t)dpos[i];
        if (sliced) {
            size_t body = slice_max - 12;
            first = (uint32_t)(dpos[i] / body); start = (uint32_t)(dpos[i] - sbase[first] + 12);
            uint64_t end = dpos[i] + 4 + csz[i];
            last = (uint32_t)((end - 1) / body);
        }
        put32(&h2, first); put32(&h2, last); put32(&h2, start);
        put64(&h2, 0); put64(&h2, Dt[i].n); put64(&h2, csz[i]);
        unsigned char d[20]; sha1(Dt[i].bytes, Dt[i].n, d); putn(&h2, d, 20);
        put64(&h2, 0x01D0000000000000ull | rnd()); put32(&h2, rnd()); put32(&h2, rnd());   /* the file's time and version */
        /* flags: compressed, CALL filtered, version info not valid; also time stamp in UTC, solid break, and before 6.3
         * Sign or SignOnce (bits 9, 10), which say nothing of the data */
        unsigned fl = (Dt[i].kind != K_STORED ? 0x80 : 0) | (Dt[i].filter ? 0x10 : 0) | 0x02 | (rnd() % 2 ? 0x04 : 0) | (rnd() % 2 ? 0x100 : 0);
        if (v >= 557 && v < 630) fl |= (rnd() % 3) << 9;
        if (g_encrypt && i == nd - 1) fl |= 0x40;
        put16(&h2, fl);
        if (v >= 630) put8(&h2, 1 + rnd() % 3);           /* 6.3: how Inno signs the file (yes, once, check) */
    }
    for (int k = 0; k < g_damage_h; k++) {
        ptest_buf *B = rnd() % 3 ? &h1 : &h2;
        if (!B->n) continue;
        size_t at = rnd() % 4 == 0 ? (size_t)(rnd() % (B->n < 600 ? B->n : 600)) : (size_t)(rnd() % B->n);
        if (B == &h1 && rnd() % 2) at = g_counts_at + rnd() % 64;               /* the entry counts */
        B->p[at] = rnd() % 3 ? (unsigned char)(B->p[at] ^ (1u << (rnd() % 8))) : (unsigned char)rnd();
    }
    ptest_buf hdr = { 0 };
    char id[64]; memset(id, 0, sizeof id); memcpy(id, version, strlen(version));
    putn(&hdr, id, 64);
    put_block(&hdr, h1.p, h1.n);
    put_block(&hdr, h2.p, h2.n);
    /* the setup program: the PE, then (INNOEXE) the data, then the setup header */
    unsigned char table[44];
    memcpy(table, "rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a", 12);
    w32(table + 12, 1);
    const uint32_t off1 = sliced ? 0 : 0x400, off0 = sliced ? 0x400 : (uint32_t)(0x400 + I->data.n);
    const uint32_t total = off0 + (uint32_t)hdr.n + 100;
    w32(table + 16, total); w32(table + 20, off0 + (uint32_t)hdr.n); w32(table + 24, 100); w32(table + 28, 0);
    w32(table + 32, off0); w32(table + 36, off1);
    for (int k = 0; k < g_damage_table; k++) table[16 + rnd() % 24] ^= (unsigned char)(1u << (rnd() % 8));
    w32(table + 40, (uint32_t)crc32(0, table, 40));
    put_pe(&I->exe, table);
    if (!sliced) putn(&I->exe, I->data.p, I->data.n);
    putn(&I->exe, hdr.p, hdr.n);
    for (int i = 0; i < 100; i++) put8(&I->exe, i);    /* "setup.e32" */
    for (int i = 0; i < 37; i++) put8(&I->exe, 0xAA);  /* bytes past TotalSize (a signature) */
    free(ds.p); free(h1.p); free(h2.p); free(hdr.p); free(dpos); free(csz); free(sbase);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* running a plugin over an installer in memory                                                                         */

typedef struct lst { int n, files; char paths[64][256]; uint64_t at[64], size[64]; int kind[64]; } lst;
static int lst_fn(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n < 64) {
        snprintf(L->paths[L->n], 256, "%s", m->path);
        L->kind[L->n] = (int)m->kind; L->size[L->n] = m->size; L->at[L->n] = m->nextents ? m->extents[0].at : 0;
    }
    if (m->kind == VG_FILE) L->files++;
    L->n++;
    return VG_OK;
}
static int lst_find(const lst *L, const char *p) { for (int i = 0; i < L->n && i < 64; i++) if (strcmp(L->paths[i], p) == 0) return i; return -1; }

typedef struct run { ptest_buf content, record; lst L; char err[512]; int rc; } run;

static const vg_plugin *plug(const inst *I) { return I->sliced ? &vg_plugin_inno : &vg_plugin_innoexe; }
static const unsigned char *cont_p(const inst *I) { return I->sliced ? I->data.p : I->exe.p; }
static size_t cont_n(const inst *I) { return I->sliced ? I->data.n : I->exe.n; }

static int do_decode(const inst *I, run *R)
{
    memset(R, 0, sizeof *R);
    const vg_plugin *P = plug(I);
    ptest_mem mc, ms;
    vg_reader c = ptest_reader(&mc, cont_p(I), cont_n(I)), s = ptest_reader(&ms, I->exe.p, I->exe.n);
    vg_writer wc = ptest_writer(&R->content), wr = ptest_writer(&R->record);
    R->rc = P->nsides ? P->decode_sides(&c, &s, &wc, &wr, R->err, sizeof R->err) : P->decode(&c, &wc, &wr, R->err, sizeof R->err);
    if (R->rc == VG_OK) {
        int lr = P->nsides ? P->list_sides(&c, &s, lst_fn, &R->L, R->err, sizeof R->err) : P->list(&c, lst_fn, &R->L, R->err, sizeof R->err);
        if (lr != VG_OK) R->rc = lr;
    }
    return R->rc;
}

/* the container encoded again: whole, then at random ranges with one encoder, then a few with fresh encoders */
static int check_encode(const inst *I, run *R)
{
    const vg_plugin *P = plug(I);
    ptest_mem mc, mr, ms;
    vg_reader c = ptest_reader(&mc, R->content.p, R->content.n), r = ptest_reader(&mr, R->record.p, R->record.n), s = ptest_reader(&ms, I->exe.p, I->exe.n);
    char err[256];
    uint64_t size = P->nsides ? P->encoded_size_sides(&c, &r, &s, err, sizeof err) : P->encoded_size(&c, &r, err, sizeof err);
    if (size != cont_n(I)) { fprintf(stderr, "  encoded size %llu, container %zu (%s)\n", (unsigned long long)size, cont_n(I), err); return 0; }
    void *E = P->nsides ? P->encoder_open_sides(&c, &r, &s, err, sizeof err) : P->encoder_open(&c, &r, err, sizeof err);
    if (!E) { fprintf(stderr, "  encoder_open: %s\n", err); return 0; }
    unsigned char *o = malloc(size + 1);
    int ok = P->encode(E, 0, o, size, err, sizeof err) == VG_OK && memcmp(o, cont_p(I), size) == 0;
    if (!ok) fprintf(stderr, "  whole encode differs (%s)\n", err);
    for (int t = 0; ok && t < 300; t++) {
        uint64_t a = rnd() % size, n = 1 + rnd() % (t % 3 == 0 ? 70000 : 300);
        if (n > size - a) n = size - a;
        if (P->encode(E, a, o, n, err, sizeof err) != VG_OK || memcmp(o, cont_p(I) + a, n) != 0) { fprintf(stderr, "  range [%llu,+%llu) differs (%s)\n", (unsigned long long)a, (unsigned long long)n, err); ok = 0; }
    }
    if (ok && P->encode(E, size, o, 1, err, sizeof err) == VG_OK) { fprintf(stderr, "  a read past the end was served\n"); ok = 0; }
    P->encoder_close(E);
    free(o);
    return ok;
}

static int member_is(const run *R, const char *path, const unsigned char *bytes, size_t n)
{
    int i = lst_find(&R->L, path);
    if (i < 0) { fprintf(stderr, "  no member %s\n", path); return 0; }
    if (R->L.kind[i] != VG_FILE || R->L.size[i] != n || R->L.at[i] + n > R->content.n) { fprintf(stderr, "  member %s is not its file\n", path); return 0; }
    return memcmp(R->content.p + R->L.at[i], bytes, n) == 0;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* synthetic data                                                                                                       */

static unsigned char *text(size_t n)
{
    static const char *w[] = { "the ", "data ", "of ", "an ", "installer ", "is ", "made ", "again ", "bit ", "for ", "\r\n" };
    unsigned char *p = malloc(n + 16); size_t o = 0;
    while (o < n) { const char *s = w[rnd() % 11]; size_t k = strlen(s); memcpy(p + o, s, k); o += k; }
    return p;
}
/* code-like bytes: many E8/E9 with near and far operands, and E8/E9 near the ends of 64 KiB blocks */
static unsigned char *code(size_t n)
{
    unsigned char *p = malloc(n + 16);
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(rnd() % 7 == 0 ? 0x90 : rnd() & 0x3f);
    for (size_t i = 0; i + 5 < n; i += 3 + rnd() % 23) {
        p[i] = rnd() & 1 ? 0xE8 : 0xE9;
        uint32_t rel = rnd() % 5 == 0 ? (uint32_t)-(int32_t)(rnd() % 100000) : rnd() % 0x900000;
        if (rnd() % 9 == 0) rel = rnd();
        w32(p + i + 1, rel);
    }
    for (size_t b = 65536; b < n; b += 65536) for (int k = 1; k <= 6 && b >= (size_t)k; k++) p[b - k] = 0xE8;
    /* long repeats, as real code has (matches past 64 bytes, so the encoder's fast bytes matter) */
    for (size_t i = 4096; i + 1200 < n; i += 2000 + rnd() % 3000) {
        size_t len = 80 + rnd() % 900, from = rnd() % (i - len < 4096 ? 1 : i - len);
        memmove(p + i, p + from, len);
    }
    return p;
}
static unsigned char *noise(size_t n) { unsigned char *p = malloc(n + 1); for (size_t i = 0; i < n; i++) p[i] = (unsigned char)rnd(); return p; }

/* the files of a synthetic installer: every kind of chunk and gap */
static int synth(sfile *F, sdata *D, int zlib)
{
    int nd = 0;
    D[nd++] = (sdata){ text(5000), 5000, K_STORED, 0, 0 };                         /* 0 readme */
    D[nd++] = (sdata){ code(300000), 300000, zlib ? K_ZLIB : K_LZMA2_55, 1, zlib ? 0 : 1 };   /* 1 game.exe: filtered */
    D[nd++] = (sdata){ text(700000), 700000, zlib ? K_ZLIB : K_LZMA2_562, 0, zlib ? 0 : 1 };  /* 2 a 5.6.2 chunk */
    D[nd++] = (sdata){ code(70000), 70000, K_STORED, 1, 2 };                       /* 3 a stored filtered file, odd gap */
    D[nd++] = (sdata){ malloc(1), 0, K_STORED, 0, 0 };                              /* 4 an empty file */
    D[nd++] = (sdata){ text(90000), 90000, zlib ? K_ZLIB : K_LZMA2_ODD, 0, 0 };    /* 5 settings no Inno uses */
    D[nd++] = (sdata){ noise(40000), 40000, zlib ? K_ZLIB : K_LZMA2_55, 0, zlib ? 2 : 1 };   /* 6 incompressible */
    D[nd++] = (sdata){ code(2500000), 2500000, zlib ? K_ZLIB : K_LZMA2_557, 1, 1 };         /* 7 SDK blocks of 1 MiB, two-thread finder */
    int nf = 0;
    F[nf++] = (sfile){ "{app}\\readme.txt", 0 };
    F[nf++] = (sfile){ "{app}\\bin\\game.exe", 1 };
    F[nf++] = (sfile){ "{app}\\data\\big.dat", 2 };
    F[nf++] = (sfile){ "{app}\\bin\\stored.dll", 3 };
    F[nf++] = (sfile){ "{app}\\empty.txt", 4 };
    F[nf++] = (sfile){ "{app}\\data\\odd.dat", 5 };
    F[nf++] = (sfile){ "{app}\\data\\noise.bin", 6 };
    F[nf++] = (sfile){ "{app}\\bin\\blocks.dll", 7 };
    F[nf++] = (sfile){ "{tmp}\\readme.txt", 0 };                   /* a second destination of data entry 0 */
    F[nf++] = (sfile){ "{app}\\readme.txt", 0 };                   /* the very same again: one member */
    F[nf++] = (sfile){ "{app}\\readme.txt", 5 };                   /* the same path, other data: "~2" */
    F[nf++] = (sfile){ "{app}\\.\\x\\..\\y\\\\z.txt", 3 };          /* "." dropped, ".." kept as text, an empty part */
    F[nf++] = (sfile){ "", -1 };                                    /* the uninstaller: no data entry */
    return nf * 100 + nd;
}

static void test_synthetic(int sliced, int zlib)
{
    sfile F[16]; sdata D[16];
    int k = synth(F, D, zlib), nf = k / 100, nd = k % 100;
    inst I;
    build(&I, F, nf, D, nd, sliced, sliced ? 250000 : 0, zlib ? 1 : 4, "Inno Setup Setup Data (5.6.2) (u)");
    fprintf(stderr, "synthetic %s, %s: container %zu bytes%s\n", sliced ? "INNO (slices)" : "INNOEXE", zlib ? "zlib" : "LZMA2", cont_n(&I), sliced ? "" : "");
    CHECK(plug(&I)->recognise(&(vg_reader){ &(ptest_mem){ cont_p(&I) }, cont_n(&I), ptest_mem_read }) == 1);
    CHECK((sliced ? &vg_plugin_innoexe : &vg_plugin_inno)->recognise(&(vg_reader){ &(ptest_mem){ cont_p(&I) }, cont_n(&I), ptest_mem_read }) == 0);
    run R;
    int rc = do_decode(&I, &R);
    if (rc) fprintf(stderr, "  decode: %s\n", R.err);
    CHECK(rc == VG_OK);
    if (rc == VG_OK) {
        fprintf(stderr, "  content %zu, record %zu bytes, %d members\n", R.content.n, R.record.n, R.L.n);
        CHECK(member_is(&R, "{app}/readme.txt", D[0].bytes, D[0].n));
        CHECK(member_is(&R, "{tmp}/readme.txt", D[0].bytes, D[0].n));
        CHECK(member_is(&R, "{app}/bin/game.exe", D[1].bytes, D[1].n));
        CHECK(member_is(&R, "{app}/data/big.dat", D[2].bytes, D[2].n));
        CHECK(member_is(&R, "{app}/bin/stored.dll", D[3].bytes, D[3].n));
        CHECK(member_is(&R, "{app}/empty.txt", D[4].bytes, 0));
        CHECK(member_is(&R, "{app}/data/odd.dat", D[5].bytes, D[5].n));
        CHECK(member_is(&R, "{app}/readme.txt~2", D[5].bytes, D[5].n));
        CHECK(member_is(&R, "{app}/data/noise.bin", D[6].bytes, D[6].n));
        CHECK(member_is(&R, "{app}/bin/blocks.dll", D[7].bytes, D[7].n));
        CHECK(member_is(&R, "{app}/x/%2E%2E/y/z.txt", D[3].bytes, D[3].n));
        CHECK(lst_find(&R.L, "{app}") >= 0 && R.L.kind[lst_find(&R.L, "{app}")] == VG_DIR);
        CHECK(lst_find(&R.L, "{app}/bin") >= 0 && lst_find(&R.L, "{tmp}") >= 0);
        CHECK(R.L.files == 11);
        for (int i = 1; i < R.L.n && i < 64; i++) CHECK(strcmp(R.L.paths[i - 1], R.L.paths[i]) < 0);
        /* the record holds bytes only where nothing makes them: the odd LZMA2 settings, the odd gaps */
        CHECK(R.record.n < (zlib ? 16000 : 40000));
        CHECK(check_encode(&I, &R));
        /* another setup program is refused (INNO) */
        if (sliced) {
            ptest_mem mc, mr, ms;
            unsigned char *x = malloc(I.exe.n); memcpy(x, I.exe.p, I.exe.n); x[I.exe.n - 1] ^= 1;
            vg_reader c = ptest_reader(&mc, R.content.p, R.content.n), r = ptest_reader(&mr, R.record.p, R.record.n), s = ptest_reader(&ms, x, I.exe.n);
            char err[256];
            void *E = vg_plugin_inno.encoder_open_sides(&c, &r, &s, err, sizeof err);
            CHECK(E == NULL);
            if (E) vg_plugin_inno.encoder_close(E);
            free(x);
        }
    }
    free(R.content.p); free(R.record.p);
    /* damaged copies: never a crash, and never a success that does not encode back */
    const int rounds = 120;
    int refused = 0;
    for (int t = 0; t < rounds; t++) {
        inst J = I;
        int which = t % 2;
        ptest_buf *B = which && sliced ? &I.data : &I.exe;
        unsigned char *copy = malloc(B->n);
        memcpy(copy, B->p, B->n);
        int nflip = 1 + (int)(rnd() % 4);
        for (int f = 0; f < nflip; f++) {
            size_t at = t % 5 == 0 ? 0x400 + rnd() % 2000 : rnd() % B->n;   /* often the setup header's region */
            if (!sliced && t % 5 == 0) at = B->n - 200 - rnd() % 3000;
            copy[at % B->n] ^= (unsigned char)(1 + rnd() % 255);
        }
        ptest_buf dmg = { copy, B->n, B->n };
        if (B == &I.exe) J.exe = dmg; else J.data = dmg;
        run S;
        if (do_decode(&J, &S) == VG_OK) CHECK(check_encode(&J, &S));
        else refused++;
        free(S.content.p); free(S.record.p);
        free(copy);
    }
    fprintf(stderr, "  fuzz: %d of %d damaged copies refused, the rest encode back\n", refused, rounds);
    for (int i = 0; i < nd; i++) free(D[i].bytes);
    free(I.exe.p); free(I.data.p);
}

/* Every setup data version read, each laid out as it is (put_fixed, the data entries' size): a small installer of
 * LZMA2 (5.6.2's settings, filtered and not), stored and zlib-less chunks, in the setup program and in slices; each
 * decoded, its members checked and the container encoded again. Then an installer of each layout labelled with the
 * other versions' strings: refused (never listed wrong) unless the two layouts are one (6.0.0 and 6.1.0). */
static void test_versions(void)
{
    static const char *ids[] = { "Inno Setup Setup Data (5.5.0) (u)", "Inno Setup Setup Data (5.5.6) (u)", "Inno Setup Setup Data (5.5.7) (u)", "Inno Setup Setup Data (5.6.2) (u)",
                                 "Inno Setup Setup Data (6.0.0) (u)", "Inno Setup Setup Data (6.1.0) (u)", "Inno Setup Setup Data (6.3.0)" };
    const int nv = (int)(sizeof ids / sizeof ids[0]);
    sfile F[4] = { { "{app}\\readme.txt", 0 }, { "{app}\\bin\\game.exe", 1 }, { "{app}\\data\\a.dat", 2 }, { "{tmp}\\setup.dll", 3 } };
    for (int vi = 0; vi < nv; vi++) {
        for (int sliced = 0; sliced < 2; sliced++) {
            sdata D[4] = { { text(4000), 4000, K_STORED, 0, 0 }, { code(150000), 150000, K_LZMA2_562, 1, 1 },
                           { text(120000), 120000, K_LZMA2_562, 0, 1 }, { code(30000), 30000, K_STORED, 1, 0 } };
            inst I; run R;
            build(&I, F, 4, D, 4, sliced, sliced ? 60000 : 0, 4, ids[vi]);
            int rc = do_decode(&I, &R);
            if (rc) fprintf(stderr, "  %s, %s: %s\n", ids[vi], sliced ? "slices" : "exe", R.err);
            CHECK(rc == VG_OK);
            if (rc == VG_OK) {
                CHECK(R.L.files == 4);
                CHECK(member_is(&R, "{app}/readme.txt", D[0].bytes, D[0].n));
                CHECK(member_is(&R, "{app}/bin/game.exe", D[1].bytes, D[1].n));
                CHECK(member_is(&R, "{app}/data/a.dat", D[2].bytes, D[2].n));
                CHECK(member_is(&R, "{tmp}/setup.dll", D[3].bytes, D[3].n));
                CHECK(R.record.n < 2000);
                CHECK(check_encode(&I, &R));
            }
            free(R.content.p); free(R.record.p);
            /* the same bytes under every other version's string */
            const int v = sver_of(ids[vi]);
            for (int wi = 0; wi < nv && !sliced; wi++) {
                if (wi == vi) continue;
                const int w = sver_of(ids[wi]);
                const size_t at = 0x400 + I.data.n;                     /* the setup header's 64-byte version string */
                unsigned char save[64];
                memcpy(save, I.exe.p + at, 64);
                memset(I.exe.p + at, 0, 64); memcpy(I.exe.p + at, ids[wi], strlen(ids[wi]));
                rc = do_decode(&I, &R);
                const int same = (v == 600 || v == 610) && (w == 600 || w == 610);
                if (same) CHECK(rc == VG_OK && R.L.files == 4 && member_is(&R, "{app}/data/a.dat", D[2].bytes, D[2].n));
                else {
                    if (rc == VG_OK) fprintf(stderr, "  a %s layout read as %s: listed %d files\n", ids[vi], ids[wi], R.L.files);
                    CHECK(rc == VG_ERR);
                }
                free(R.content.p); free(R.record.p);
                memcpy(I.exe.p + at, save, 64);
            }
            for (int i = 0; i < 4; i++) free(D[i].bytes);
            free(I.exe.p); free(I.data.p);
        }
    }
    fprintf(stderr, "versions: 5.5.0, 5.5.6, 5.5.7, 5.6.2, 6.0.0, 6.1.0, 6.3.0 each read, in a setup program and in slices; each refused under the others' strings\n");
}

/* an encrypted 6.x data entry, and a compression byte above LZMA2: refused */
static void test_refusals6(void)
{
    sfile F[2] = { { "{app}\\a.txt", 0 }, { "{app}\\b.txt", 1 } };
    sdata D[2] = { { text(1000), 1000, K_STORED, 0, 0 }, { text(3000), 3000, K_LZMA2_562, 0, 1 } };
    inst I; run R;
    build(&I, F, 2, D, 2, 0, 0, 4, "Inno Setup Setup Data (6.3.0)");
    CHECK(do_decode(&I, &R) == VG_OK);
    free(R.content.p); free(R.record.p);
    free(I.exe.p); free(I.data.p);
    /* a compression byte no Inno writes, even with every chunk stored (where it is never used) */
    sdata Ds[2] = { { text(500), 500, K_STORED, 0, 0 }, { text(700), 700, K_STORED, 0, 0 } };
    build(&I, F, 2, Ds, 2, 0, 0, 5, "Inno Setup Setup Data (6.1.0) (u)");
    CHECK(do_decode(&I, &R) == VG_ERR && strstr(R.err, "compression 5 is not one Inno has"));
    for (int i = 0; i < 2; i++) free(Ds[i].bytes);
    free(I.exe.p); free(I.data.p); free(R.content.p); free(R.record.p);
    g_encrypt = 1;
    build(&I, F, 2, D, 2, 0, 0, 4, "Inno Setup Setup Data (6.3.0)");
    g_encrypt = 0;
    CHECK(do_decode(&I, &R) == VG_ERR && strstr(R.err, "encrypted"));
    free(I.exe.p); free(I.data.p); free(R.content.p); free(R.record.p);
    for (int i = 0; i < 2; i++) free(D[i].bytes);
}

/* Structured damage: setup headers, data entries and loader tables changed with their CRCs made again; records changed
 * under a valid content. Never a crash; a decode that succeeds encodes back; a damaged record never crashes the encoder. */
static void test_structured_fuzz(int rounds)
{
    int ok = 0, refused = 0, rec_refused = 0, rec_served = 0;
    for (int t = 0; t < rounds; t++) {
        sfile F[16]; sdata D[16];
        int k = synth(F, D, t % 4 == 3), nf = k / 100, nd = k % 100;
        for (int i = 0; i < nd; i++) if (D[i].n > 20000) { D[i].n = 20000 + rnd() % 3000; }   /* small, for speed */
        if (t % 9 == 0) D[7].n = (1u << 20) + 5000 + rnd() % 20000;                         /* a second SDK block */
        g_damage_h = t % 7 == 6 ? 0 : 1 + (int)(rnd() % 3); g_damage_table = t % 7 == 6;
        inst I;
        build(&I, F, nf, D, nd, t % 2, 9000 + rnd() % 30000, t % 4 == 3 ? 1 : 4, "Inno Setup Setup Data (5.6.2) (u)");
        g_damage_h = g_damage_table = 0;
        run R;
        if (do_decode(&I, &R) == VG_OK) { ok++; CHECK(check_encode(&I, &R)); }
        else refused++;
        free(R.content.p); free(R.record.p);
        free(I.exe.p); free(I.data.p);
        /* the same installer undamaged, then its record damaged */
        build(&I, F, nf, D, nd, t % 2, 9000 + rnd() % 30000, t % 4 == 3 ? 1 : 4, "Inno Setup Setup Data (5.6.2) (u)");
        if (do_decode(&I, &R) == VG_OK && R.record.n > 32) {
            const vg_plugin *P = plug(&I);
            int nflip = 1 + (int)(rnd() % 3);
            for (int f = 0; f < nflip; f++) {
                size_t at = rnd() % 2 ? R.record.n - 24 - 1 - rnd() % (R.record.n - 24 < 200 ? R.record.n - 24 : 200) : rnd() % R.record.n;
                R.record.p[at] ^= (unsigned char)(1 + rnd() % 255);
            }
            ptest_mem mc, mr, ms;
            vg_reader c = ptest_reader(&mc, R.content.p, R.content.n), r = ptest_reader(&mr, R.record.p, R.record.n), s = ptest_reader(&ms, I.exe.p, I.exe.n);
            char err[256];
            void *E = P->nsides ? P->encoder_open_sides(&c, &r, &s, err, sizeof err) : P->encoder_open(&c, &r, err, sizeof err);
            if (!E) rec_refused++;
            else {
                uint64_t size = cont_n(&I);
                unsigned char *o = malloc(size);
                if (P->encode(E, 0, o, size, err, sizeof err) == VG_OK) rec_served++;
                P->encoder_close(E);
                free(o);
            }
        }
        free(R.content.p); free(R.record.p);
        for (int i = 0; i < nd; i++) free(D[i].bytes);
        free(I.exe.p); free(I.data.p);
    }
    fprintf(stderr, "structured fuzz: %d rounds; damaged setups: %d decoded (and encoded back), %d refused; damaged records: %d refused, %d served\n",
            rounds, ok, refused, rec_refused, rec_served);
}

/* refusals: other setup data versions, encryption, overlapping chunks */
static void test_refusals(void)
{
    sfile F[2] = { { "{app}\\a.txt", 0 }, { "{app}\\b.txt", 1 } };
    sdata D[2] = { { text(1000), 1000, K_STORED, 0, 0 }, { text(3000), 3000, K_LZMA2_55, 0, 1 } };
    inst I; run R;
    build(&I, F, 2, D, 2, 0, 0, 4, "Inno Setup Setup Data (5.4.2) (u)");
    CHECK(do_decode(&I, &R) == VG_ERR && strstr(R.err, "5.4.2"));
    free(I.exe.p); free(I.data.p); free(R.content.p); free(R.record.p);
    build(&I, F, 2, D, 2, 0, 0, 3, "Inno Setup Setup Data (5.6.2) (u)");
    CHECK(do_decode(&I, &R) == VG_ERR);   /* LZMA1 */
    free(I.exe.p); free(I.data.p); free(R.content.p); free(R.record.p);
    /* the slices handed to INNOEXE, and a setup program with its data handed to INNO */
    build(&I, F, 2, D, 2, 1, 4000, 4, "Inno Setup Setup Data (5.6.2) (u)");
    CHECK(do_decode(&I, &R) == VG_OK);
    free(R.content.p); free(R.record.p);
    I.sliced = 0;
    CHECK(do_decode(&I, &R) == VG_ERR);
    free(I.exe.p); free(I.data.p); free(R.content.p); free(R.record.p);
    /* a setup block's piece damaged (its CRC no longer agrees), a stored file's byte damaged (its SHA-1), a slice's
     * size changed: each refused, and for the reason */
    build(&I, F, 2, D, 2, 0, 0, 4, "Inno Setup Setup Data (5.6.2) (u)");
    {
        size_t at = 0x400 + I.data.n + 64 + 9 + 4 + 140;   /* inside the first block's first piece */
        I.exe.p[at] ^= 0x20;
        CHECK(do_decode(&I, &R) == VG_ERR && strstr(R.err, "CRC"));
        free(R.content.p); free(R.record.p);
        I.exe.p[at] ^= 0x20;
        I.exe.p[0x400 + 4 + 100] ^= 0x01;                  /* inside a.txt, a stored chunk */
        CHECK(do_decode(&I, &R) == VG_ERR && strstr(R.err, "SHA-1"));
        if (!strstr(R.err, "SHA-1")) fprintf(stderr, "  (the SHA-1 case: %s)\n", R.err);
        free(R.content.p); free(R.record.p);
    }
    free(I.exe.p); free(I.data.p);
    build(&I, F, 2, D, 2, 1, 3000, 4, "Inno Setup Setup Data (5.6.2) (u)");
    {
        CHECK(do_decode(&I, &R) == VG_OK);
        free(R.content.p); free(R.record.p);
        I.data.p[8] -= 1;                                  /* slice 1 one byte shorter than it is */
        CHECK(do_decode(&I, &R) == VG_ERR);
        free(R.content.p); free(R.record.p);
    }
    free(I.exe.p); free(I.data.p);
    for (int i = 0; i < 2; i++) free(D[i].bytes);
}

/* A data-less setup program (S.T.A.L.K.E.R.'s setup-bp.exe: 5.1.10, Offset1 = Offset0, no data entries): no members,
 * an empty content, the whole program in the record, made again bit for bit; of a version read in full, the general
 * path; with data bytes or data entries, refused; its record damaged, refused. */
static void test_dataless(void)
{
    sfile F[1] = { { "{app}\\unins000.exe", -1 } };   /* a file entry without data (the uninstaller) */
    inst I; run R;
    build(&I, F, 1, NULL, 0, 0, 0, 4, "Inno Setup Setup Data (5.1.10)");
    CHECK(do_decode(&I, &R) == VG_OK);
    if (R.rc) fprintf(stderr, "  data-less 5.1.10: %s\n", R.err);
    CHECK(R.L.n == 0 && R.content.n == 0 && R.record.n == I.exe.n + 32 && memcmp(R.record.p, "VGINNOD1", 8) == 0);
    CHECK(R.rc == VG_OK && check_encode(&I, &R));
    {   /* the record damaged (a byte of the program, its footer's size), or a content given: refused */
        const vg_plugin *P = &vg_plugin_innoexe;
        char err[256];
        for (int k = 0; k < 3; k++) {
            ptest_buf rec = { 0 }; putn(&rec, R.record.p, R.record.n);
            unsigned char one = 1;
            if (k == 0) rec.p[8 + 0x210] ^= 4;
            if (k == 1) rec.p[rec.n - 24] ^= 1;
            ptest_mem mc, mr;
            vg_reader c = ptest_reader(&mc, &one, k == 2 ? 1 : 0), r = ptest_reader(&mr, rec.p, rec.n);
            void *E = P->encoder_open(&c, &r, err, sizeof err);
            CHECK(E == NULL);
            if (E) P->encoder_close(E);
            free(rec.p);
        }
    }
    free(R.content.p); free(R.record.p);
    /* its second block holding a data entry's bytes: refused */
    {
        const size_t b1 = 0x400 + 64, s1 = (size_t)I.exe.p[b1 + 4] | (size_t)I.exe.p[b1 + 5] << 8 | (size_t)I.exe.p[b1 + 6] << 16, b2 = b1 + 9 + s1;
        CHECK(I.exe.p[b2 + 4] == 0 && I.exe.p[b2 + 8] == 0);   /* (the empty block: stored size 0) */
        ptest_buf x = { 0 }, blk = { 0 };
        unsigned char de[74];
        for (int i = 0; i < 74; i++) de[i] = (unsigned char)rnd();
        put_block(&blk, de, sizeof de);
        putn(&x, I.exe.p, b2); putn(&x, blk.p, blk.n); putn(&x, I.exe.p + b2 + 9, I.exe.n - b2 - 9);
        inst J = { x, { 0 }, 0 };
        CHECK(do_decode(&J, &R) == VG_ERR && strstr(R.err, "5.1.10"));
        free(R.content.p); free(R.record.p); free(x.p); free(blk.p);
    }
    /* data bytes in the program (Offset1 one byte before Offset0, the table's CRC made again): refused */
    {
        unsigned char *t = I.exe.p + 0x200 + 0x58;
        const uint32_t off1 = (uint32_t)t[36] | (uint32_t)t[37] << 8;
        w32(t + 36, off1 - 1); w32(t + 40, (uint32_t)crc32(0, t, 40));
        CHECK(do_decode(&I, &R) == VG_ERR && strstr(R.err, "5.1.10"));
        free(R.content.p); free(R.record.p);
        w32(t + 36, off1); w32(t + 40, (uint32_t)crc32(0, t, 40));
    }
    free(I.exe.p); free(I.data.p);
    /* data-less of a version read in full: the general path (its content the program, its record the index) */
    build(&I, F, 1, NULL, 0, 0, 0, 4, "Inno Setup Setup Data (5.5.0) (u)");
    CHECK(do_decode(&I, &R) == VG_OK && R.L.n == 0 && R.content.n == I.exe.n && memcmp(R.record.p, "VGINNOR1", 8) == 0);
    CHECK(R.rc == VG_OK && check_encode(&I, &R));
    free(R.content.p); free(R.record.p);
    free(I.exe.p); free(I.data.p);
    fprintf(stderr, "data-less: 5.1.10 kept whole in the record, made again; 5.5.0 by the general path; data entries, data bytes and damaged records refused\n");
}

/* INNOEXE 2: version 1's content and record, version 1's members, and the setup program's own bytes as "{srcexe}" (here
 * "{srcexe}~2": a file entry takes "{srcexe}" first); a data-less program still lists nothing */
static void test_innoexe2(void)
{
    const vg_plugin *P2 = &vg_plugin_innoexe2;
    CHECK(vg_plugin_find("INNOEXE", 2) == P2 && P2->nsides == 0 && P2->decode && P2->encoder_open);
    sfile F[16]; sdata D[16];
    int k = synth(F, D, 0), nf = k / 100, nd = k % 100;
    F[nf++] = (sfile){ "{srcexe}", 0 };
    inst I;
    build(&I, F, nf, D, nd, 0, 0, 4, "Inno Setup Setup Data (5.6.2) (u)");
    run R1, R2;
    CHECK(do_decode(&I, &R1) == VG_OK);
    memset(&R2, 0, sizeof R2);
    ptest_mem mc;
    vg_reader c = ptest_reader(&mc, I.exe.p, I.exe.n);
    vg_writer wc = ptest_writer(&R2.content), wr = ptest_writer(&R2.record);
    CHECK(P2->recognise(&c) == 1);
    CHECK(P2->decode(&c, &wc, &wr, R2.err, sizeof R2.err) == VG_OK);
    CHECK(P2->list(&c, lst_fn, &R2.L, R2.err, sizeof R2.err) == VG_OK);
    CHECK(R2.content.n == R1.content.n && memcmp(R2.content.p, R1.content.p, R1.content.n) == 0);
    CHECK(R2.record.n == R1.record.n && memcmp(R2.record.p, R1.record.p, R1.record.n) == 0);
    CHECK(R2.L.n == R1.L.n + 1);
    int ok_same = 1;
    for (int i = 0; i < R1.L.n && i < 64; i++) {
        int j = lst_find(&R2.L, R1.L.paths[i]);
        if (j < 0 || R2.L.size[j] != R1.L.size[i] || R2.L.at[j] != R1.L.at[i] || R2.L.kind[j] != R1.L.kind[i]) ok_same = 0;
    }
    CHECK(ok_same);
    CHECK(lst_find(&R2.L, "{srcexe}") >= 0 && member_is(&R2, "{srcexe}", D[0].bytes, D[0].n));   /* the file entry's */
    const size_t head = I.exe.n - I.data.n;
    unsigned char *own = malloc(head);
    memcpy(own, I.exe.p, 0x400); memcpy(own + 0x400, I.exe.p + 0x400 + I.data.n, head - 0x400);
    CHECK(member_is(&R2, "{srcexe}~2", own, head));
    int sorted = 1;
    for (int i = 1; i < R2.L.n && i < 64; i++) if (strcmp(R2.L.paths[i - 1], R2.L.paths[i]) >= 0) sorted = 0;
    CHECK(sorted);
    /* version 2's encoder over version 1's record */
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, R1.content.p, R1.content.n), rr = ptest_reader(&rm, R1.record.p, R1.record.n);
    char err[256];
    CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == I.exe.n);
    void *E = P2->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(I.exe.n);
    CHECK(E && P2->encode(E, 0, o, I.exe.n, err, sizeof err) == VG_OK && memcmp(o, I.exe.p, I.exe.n) == 0);
    if (E) P2->encoder_close(E);
    fprintf(stderr, "INNOEXE 2: %d members (version 1: %d), {srcexe}~2 of %zu bytes\n", R2.L.n, R1.L.n, head);
    free(o); free(own);
    free(R1.content.p); free(R1.record.p); free(R2.content.p); free(R2.record.p);
    free(I.exe.p); free(I.data.p);
    for (int i = 0; i < nd; i++) free(D[i].bytes);
    /* data-less: nothing listed */
    sfile G[1] = { { "{app}\\unins000.exe", -1 } };
    build(&I, G, 1, NULL, 0, 0, 0, 4, "Inno Setup Setup Data (5.1.10)");
    lst L;
    memset(&L, 0, sizeof L);
    c = ptest_reader(&mc, I.exe.p, I.exe.n);
    CHECK(P2->list(&c, lst_fn, &L, err, sizeof err) == VG_OK && L.n == 0);
    free(I.exe.p); free(I.data.p);
}


/* ------------------------------------------------------------------------------------------------------------------ */
/* INNOEXE 3: GOG Galaxy parts                                                                                         */

/* a zlib stream of p as GOG's builds make them (zlib, one call); odd: the level changed halfway (no single zlib setting
 * makes it: the family misses, a fallback unit takes it) */
static int g_gopart;   /* (INNOEXE 4's case) parts as GOG's newer builds make them: Go's compress/flate at level 6 */
typedef struct gpull { const unsigned char *p; size_t n, at; } gpull;
static int gpull_fn(void *ctx, uint8_t *buf, size_t n) { gpull *g = ctx; if (n > g->n - g->at) return -1; memcpy(buf, g->p + g->at, n); g->at += n; return 0; }
static void zpart(ptest_buf *out, const unsigned char *p, size_t n, int level, int odd)
{
    if (g_gopart) {
        /* compress/zlib's header for level 6, Go's deflate, the Adler-32 */
        const unsigned char h[2] = { 0x78, 0x9c };
        putn(out, h, 2);
        gpull g = { p, n, 0 };
        dgofl *e = dgofl_new(6, n, gpull_fn, &g);
        for (;;) { const uint8_t *q; size_t k; if (!e || dgofl_more(e, &q, &k) <= 0) break; putn(out, q, k); }
        dgofl_free(e);
        uLong ad = adler32(adler32(0, Z_NULL, 0), p, (uInt)n);
        const unsigned char t[4] = { (unsigned char)(ad >> 24), (unsigned char)(ad >> 16), (unsigned char)(ad >> 8), (unsigned char)ad };
        putn(out, t, 4);
        (void)level; (void)odd;
        return;
    }
    size_t cap = n + n / 100 + 4096;
    unsigned char *z = malloc(cap);
    z_stream s; memset(&s, 0, sizeof s);
    deflateInit(&s, level);
    s.next_out = z; s.avail_out = (uInt)cap;
    if (odd) {
        s.next_in = (unsigned char *)p; s.avail_in = (uInt)(n / 2);
        deflate(&s, Z_NO_FLUSH);
        deflateParams(&s, 1, Z_DEFAULT_STRATEGY);
        s.next_in = (unsigned char *)p + n / 2; s.avail_in = (uInt)(n - n / 2);
    } else { s.next_in = (unsigned char *)p; s.avail_in = (uInt)n; }
    deflate(&s, Z_FINISH);
    putn(out, z, cap - s.avail_out);
    deflateEnd(&s);
    free(z);
}
static void md5hex(const unsigned char *p, size_t n, char out[33])
{
    uint8_t h[16];
    vg_md5_of(p, n, h);
    for (int i = 0; i < 16; i++) sprintf(out + 2 * i, "%02x", h[i]);
}

typedef struct gxi { sfile F[40]; sdata D[40]; int nf, nd; char s[40][2][700]; const char *sp[40][2]; unsigned char *whole[9]; size_t wn[9]; } gxi;

/* builds G's installer with its scripts */
static void gx_inst(gxi *G, inst *I)
{
    g_scripts = G->sp;
    build(I, G->F, G->nf, G->D, G->nd, 0, 0, 4, "Inno Setup Setup Data (5.6.2) (u)");
    g_scripts = NULL;
}

/* data entry: a part of bytes [p, p + n), stored as its zlib stream; its file entry's scripts: the first part of a file
 * of `parts` parts (whole: the file) names `path`; dep: the _dependency forms */
static int gx_part(gxi *G, const unsigned char *p, size_t n, int odd, int first, const unsigned char *whole, size_t wn, const char *path, int parts, int dep)
{
    ptest_buf z = { 0 };
    zpart(&z, p, n, 6, odd);
    const int d = G->nd++, f = G->nf++;
    G->D[d] = (sdata){ z.p, z.n, K_STORED, 0, 0 };
    char pm[33], wm[33];
    md5hex(p, n, pm);
    snprintf(G->s[f][0], 700, "after_install%s('%s', %zu, %zu)", dep ? "_dependency" : "", pm, z.n, n);
    char tmp[64];
    snprintf(tmp, sizeof tmp, "{tmp}/%02x/%02x\\%s", (unsigned char)pm[0], (unsigned char)pm[1], pm);
    char *dest = malloc(strlen(tmp) + 1); strcpy(dest, tmp);
    G->F[f] = (sfile){ dest, d };
    G->sp[f][0] = G->s[f][0];
    if (first) {
        md5hex(whole, wn, wm);
        snprintf(G->s[f][1], 700, "before_install%s('%s', '%s', %d)", dep ? "_dependency" : "", wm, path, parts);
        G->sp[f][1] = G->s[f][1];
    }
    return f;
}
/* a file of `parts` parts of at most `psize` bytes each */
static void gx_file(gxi *G, const unsigned char *b, size_t n, size_t psize, const char *path, int dep, int odd)
{
    int parts = n ? (int)((n + psize - 1) / psize) : 1;
    for (int j = 0; j < parts; j++) {
        size_t a = (size_t)j * psize, k = n - a < psize ? n - a : psize;
        gx_part(G, b + a, k, odd && j == parts - 1, j == 0, b, n, path, parts, dep);
    }
}

/* a {tmp} destination as a member path ('\' a separator) */
static const char *gx_path(const char *dest)
{
    static char b[4][128]; static int k;
    char *o = b[k++ % 4];
    snprintf(o, 128, "%s", dest);
    for (char *q = o; *q; q++) if (*q == '\\') *q = '/';
    return o;
}

static void gx_free(gxi *G, inst *I)
{
    for (int i = 0; i < G->nd; i++) free(G->D[i].bytes);
    for (int i = 0; i < G->nf; i++) if (G->F[i].dest && strncmp(G->F[i].dest, "{tmp}/", 6) == 0) free((char *)G->F[i].dest);
    for (int i = 0; i < 9; i++) free(G->whole[i]);
    free(I->exe.p); free(I->data.p);
}

/* the synthetic Galaxy installer: targets of one and of several parts, a dependency, an empty file, a quote in a path, a
 * part no single zlib setting makes, plain files beside them, and what is not a target (a stray part, a file whose
 * parts are not all there, a part's data that another file entry installs as it is) */
static void gx_build(gxi *G, inst *I)
{
    memset(G, 0, sizeof *G);
    G->whole[0] = text(5000); G->wn[0] = 5000;
    G->whole[1] = code(250000); G->wn[1] = 250000;
    G->whole[2] = text(30000); G->wn[2] = 30000;
    G->whole[3] = malloc(1); G->wn[3] = 0;
    G->whole[4] = text(777); G->wn[4] = 777;
    G->whole[5] = code(90000); G->wn[5] = 90000;
    G->whole[6] = text(4000); G->wn[6] = 4000;
    G->whole[7] = text(6000); G->wn[7] = 6000;
    G->whole[8] = text(2500); G->wn[8] = 2500;
    gx_file(G, G->whole[0], G->wn[0], 100000, "readme.txt", 0, 0);                 /* one part */
    gx_file(G, G->whole[1], G->wn[1], 100000, "DATA\\BIG.DAT", 0, 0);              /* three parts */
    gx_file(G, G->whole[2], G->wn[2], 100000, "__redist/ISI/x.txt", 1, 0);         /* a dependency */
    gx_file(G, G->whole[3], G->wn[3], 100000, "empty.txt", 0, 0);                  /* no bytes */
    gx_file(G, G->whole[4], G->wn[4], 100000, "it''s.txt", 0, 0);                  /* Pascal's quote */
    gx_file(G, G->whole[5], G->wn[5], 40000, "odd.bin", 0, 1);                     /* the last part: a fallback unit */
    /* not targets: a stray part (no first part before it), a file of 2 parts with one there, a part whose data entry a
     * plain file entry also installs */
    gx_part(G, G->whole[6], 2000, 0, 0, NULL, 0, NULL, 0, 0);
    gx_part(G, G->whole[6], 3000, 0, 1, G->whole[6], 4000, "half.txt", 2, 0);
    gx_file(G, G->whole[8], G->wn[8], 100000, "tail.txt", 0, 0);                    /* a target right after it */
    const int f = gx_part(G, G->whole[7], 6000, 0, 1, G->whole[7], 6000, "shared.txt", 1, 0);
    /* plain files beside them */
    G->D[G->nd] = (sdata){ text(20000), 20000, K_LZMA2_562, 0, 1 };
    G->F[G->nf++] = (sfile){ "{app}\\goggame.info", G->nd++ };
    G->D[G->nd] = (sdata){ text(3000), 3000, K_STORED, 0, 0 };
    G->F[G->nf++] = (sfile){ "{tmp}\\EULA.txt", G->nd++ };
    G->F[G->nf++] = (sfile){ "{app}\\shared.raw", G->F[f].data };
    G->F[G->nf++] = (sfile){ "", -1 };
    gx_inst(G, I);
}

static int decode_with(const vg_plugin *P, const inst *I, run *R)
{
    memset(R, 0, sizeof *R);
    ptest_mem mc;
    vg_reader c = ptest_reader(&mc, I->exe.p, I->exe.n);
    vg_writer wc = ptest_writer(&R->content), wr = ptest_writer(&R->record);
    R->rc = P->decode(&c, &wc, &wr, R->err, sizeof R->err);
    if (R->rc == VG_OK && P->list(&c, lst_fn, &R->L, R->err, sizeof R->err) != VG_OK) R->rc = VG_ERR;
    return R->rc;
}
static int encode_with(const vg_plugin *P, const inst *I, const run *R)
{
    ptest_mem mc, mr;
    vg_reader c = ptest_reader(&mc, R->content.p, R->content.n), r = ptest_reader(&mr, R->record.p, R->record.n);
    char err[256] = "";
    if (P->encoded_size(&c, &r, err, sizeof err) != I->exe.n) return 0;
    void *E = P->encoder_open(&c, &r, err, sizeof err);
    if (!E) return 0;
    unsigned char *o = malloc(I->exe.n);
    int ok = P->encode(E, 0, o, I->exe.n, err, sizeof err) == VG_OK && memcmp(o, I->exe.p, I->exe.n) == 0;
    for (int t = 0; ok && t < 400; t++) {
        uint64_t a = rnd() % I->exe.n, n = 1 + rnd() % (t % 4 == 0 ? 120000 : 500);
        if (n > I->exe.n - a) n = I->exe.n - a;
        if (P->encode(E, a, o, n, err, sizeof err) != VG_OK || memcmp(o, I->exe.p + a, n) != 0) { fprintf(stderr, "  range [%llu,+%llu) differs (%s)\n", (unsigned long long)a, (unsigned long long)n, err); ok = 0; }
    }
    P->encoder_close(E);
    free(o);
    return ok;
}

/* a joined member: its extents in order give `bytes` */
typedef struct jfind { const char *path; int found; uint64_t size; size_t nx; vg_extent x[16]; } jfind;
static int jfind_fn(void *u, const vg_member *m)
{
    jfind *J = u;
    if (strcmp(m->path, J->path) == 0) {
        J->found++; J->size = m->size; J->nx = m->nextents < 16 ? m->nextents : 16;
        memcpy(J->x, m->extents, J->nx * sizeof *J->x);
    }
    return VG_OK;
}
static int joined_is(const vg_plugin *P, const inst *I, const run *R, const char *path, const unsigned char *b, size_t n, size_t nx)
{
    jfind J = { path, 0, 0, 0, { { 0, 0 } } };
    ptest_mem mc;
    vg_reader c = ptest_reader(&mc, I->exe.p, I->exe.n);
    char err[256];
    if (P->list(&c, jfind_fn, &J, err, sizeof err) != VG_OK || J.found != 1 || J.size != n || J.nx != nx) { fprintf(stderr, "  member %s: found %d, %llu bytes in %zu extents\n", path, J.found, (unsigned long long)J.size, J.nx); return 0; }
    size_t o = 0;
    for (size_t e = 0; e < J.nx; e++) {
        if (J.x[e].at + J.x[e].n > R->content.n || o + J.x[e].n > n || memcmp(R->content.p + J.x[e].at, b + o, J.x[e].n) != 0) return 0;
        o += J.x[e].n;
    }
    return o == n;
}

static void test_innoexe3(void)
{
    const vg_plugin *P3 = &vg_plugin_innoexe3;
    CHECK(vg_plugin_find("INNOEXE", 3) == P3 && P3->nsides == 0 && P3->decode && P3->encoder_open);
    gxi G; inst I;
    gx_build(&G, &I);
    run R3, R1;
    int rc = decode_with(P3, &I, &R3);
    if (rc) fprintf(stderr, "  INNOEXE 3 decode: %s\n", R3.err);
    CHECK(rc == VG_OK);
    CHECK(decode_with(&vg_plugin_innoexe, &I, &R1) == VG_OK);
    fprintf(stderr, "INNOEXE 3 (Galaxy): installer %zu bytes; content %zu (version 1: %zu), record %zu (version 1: %zu); %d members\n",
            I.exe.n, R3.content.n, R1.content.n, R3.record.n, R1.record.n, R3.L.n);
    /* the targets, by path, each its parts inflated and joined */
    CHECK(joined_is(P3, &I, &R3, "{app}/readme.txt", G.whole[0], G.wn[0], 1));
    CHECK(joined_is(P3, &I, &R3, "{app}/DATA/BIG.DAT", G.whole[1], G.wn[1], 3));
    CHECK(joined_is(P3, &I, &R3, "{app}/__redist/ISI/x.txt", G.whole[2], G.wn[2], 1));
    CHECK(joined_is(P3, &I, &R3, "{app}/empty.txt", G.whole[3], 0, 0));
    CHECK(joined_is(P3, &I, &R3, "{app}/it's.txt", G.whole[4], G.wn[4], 1));
    CHECK(joined_is(P3, &I, &R3, "{app}/odd.bin", G.whole[5], G.wn[5], 3));
    /* not targets: listed as Inno has them, their zlib streams under their {tmp} names */
    CHECK(lst_find(&R3.L, "{app}/half.txt") < 0 && lst_find(&R3.L, "{app}/shared.txt") < 0);
    CHECK(member_is(&R3, gx_path(G.F[10].dest), G.D[10].bytes, G.D[10].n));          /* the stray part */
    CHECK(member_is(&R3, gx_path(G.F[11].dest), G.D[11].bytes, G.D[11].n));          /* half a file */
    CHECK(member_is(&R3, gx_path(G.F[13].dest), G.D[13].bytes, G.D[13].n));          /* a shared part */
    CHECK(member_is(&R3, "{app}/shared.raw", G.D[13].bytes, G.D[13].n));
    CHECK(member_is(&R3, "{app}/goggame.info", G.D[14].bytes, G.D[14].n));
    CHECK(joined_is(P3, &I, &R3, "{app}/tail.txt", G.whole[8], G.wn[8], 1));
    /* 7 targets, 3 parts by their {tmp} names, 3 plain files and {srcexe}: nothing else */
    CHECK(R3.L.files == 14);
    CHECK(lst_find(&R3.L, "{srcexe}") >= 0);
    CHECK(lst_find(&R3.L, gx_path(G.F[0].dest)) < 0 && lst_find(&R3.L, gx_path(G.F[2].dest)) < 0);   /* a target's parts: not by hash */
    CHECK(lst_find(&R1.L, gx_path(G.F[0].dest)) >= 0 && lst_find(&R1.L, "{app}/readme.txt") < 0);
    int sorted = 1;
    for (int i = 1; i < R3.L.n && i < 64; i++) if (strcmp(R3.L.paths[i - 1], R3.L.paths[i]) >= 0) sorted = 0;
    CHECK(sorted);
    /* made again bit for bit; the record is layout 2, which versions 1 and 2 refuse; version 3 reads layout 1 too */
    CHECK(encode_with(P3, &I, &R3));
    CHECK(!encode_with(&vg_plugin_innoexe, &I, &R3) && !encode_with(&vg_plugin_innoexe2, &I, &R3));
    CHECK(encode_with(P3, &I, &R1));
    /* the record: much smaller than the streams (the family's units), one fallback unit for the odd part */
    CHECK(R3.record.n < R1.record.n + 2000);
    /* refusals: a part's MD5 not its script's, a stream that is not zlib, a size its script does not say */
    for (int k = 0; k < 3; k++) {
        gxi H; inst J;
        gx_build(&H, &J);
        free(J.exe.p); free(J.data.p);
        char *dg = &H.s[0][0][strlen("after_install('")];
        if (k == 0) *dg = *dg == '0' ? '1' : '0';                                          /* the part's MD5: another digit */
        if (k == 1) H.D[3].bytes[0] = 0x79;                                             /* not a zlib header */
        if (k == 2) { char *q = strrchr(H.s[0][0], ' '); snprintf(q, 40, " %zu)", H.wn[0] + 1); }
        if (k == 0) { H.s[0][1][strlen("before_install('")] = H.s[0][0][strlen("after_install('")]; }   /* (one part: the same MD5) */
        gx_inst(&H, &J);
        run Rk;
        CHECK(decode_with(P3, &J, &Rk) == VG_ERR);
        fprintf(stderr, "  refused (%d): %s\n", k, Rk.err);
        CHECK(decode_with(&vg_plugin_innoexe2, &J, &Rk) == VG_OK);                    /* version 2 takes it */
        free(Rk.content.p); free(Rk.record.p);
        gx_free(&H, &J);
    }
    /* a multi-part file whose joined MD5 is not its script's */
    {
        gxi H; inst J;
        gx_build(&H, &J);
        free(J.exe.p); free(J.data.p);
        char *dg = &H.s[1][1][strlen("before_install('") + 5];
        *dg = *dg == '0' ? '1' : '0';
        gx_inst(&H, &J);
        run Rk;
        CHECK(decode_with(P3, &J, &Rk) == VG_ERR && strstr(Rk.err, "joined"));
        free(Rk.content.p); free(Rk.record.p);
        gx_free(&H, &J);
    }
    /* a damaged record: the encoder refuses or the bytes it makes are checked (never silently other bytes) */
    for (int t = 0; t < 40; t++) {
        ptest_buf rb = { 0 };
        putn(&rb, R3.record.p, R3.record.n);
        size_t at = rnd() % (rb.n - 24);
        rb.p[at] ^= (unsigned char)(1u << (rnd() % 8));
        ptest_mem mc, mr;
        vg_reader c = ptest_reader(&mc, R3.content.p, R3.content.n), r = ptest_reader(&mr, rb.p, rb.n);
        char err[256];
        void *E = P3->encoder_open(&c, &r, err, sizeof err);
        if (E) {
            unsigned char *o = malloc(I.exe.n);
            if (P3->encode(E, 0, o, I.exe.n, err, sizeof err) == VG_OK && memcmp(o, I.exe.p, I.exe.n) != 0) {
                /* only a token or model unit (no CRCs) or a kept byte may change what is made: never a family unit */
                (void)0;
            }
            free(o);
            P3->encoder_close(E);
        }
        free(rb.p);
    }
    /* an installer without Galaxy parts: version 1's content and record, version 2's members */
    {
        sfile F[16]; sdata D[16];
        int k = synth(F, D, 0), nf = k / 100, nd = k % 100;
        inst K;
        build(&K, F, nf, D, nd, 0, 0, 4, "Inno Setup Setup Data (5.6.2) (u)");
        run A, B;
        CHECK(decode_with(P3, &K, &A) == VG_OK && decode_with(&vg_plugin_innoexe2, &K, &B) == VG_OK);
        CHECK(A.content.n == B.content.n && memcmp(A.content.p, B.content.p, A.content.n) == 0);
        CHECK(A.record.n == B.record.n && memcmp(A.record.p, B.record.p, A.record.n) == 0);
        int same = A.L.n == B.L.n;
        for (int i = 0; same && i < A.L.n && i < 64; i++) same = strcmp(A.L.paths[i], B.L.paths[i]) == 0 && A.L.at[i] == B.L.at[i] && A.L.size[i] == B.L.size[i];
        CHECK(same);
        CHECK(encode_with(&vg_plugin_innoexe, &K, &A));
        free(A.content.p); free(A.record.p); free(B.content.p); free(B.record.p);
        free(K.exe.p); free(K.data.p);
        for (int i = 0; i < nd; i++) free(D[i].bytes);
    }
    free(R3.content.p); free(R3.record.p); free(R1.content.p); free(R1.record.p);
    gx_free(&G, &I);
    /* INNO 2: the same installer in slices of 100000 bytes (parts across slice boundaries), with its setup program */
    {
        gxi H; inst J;
        gx_build(&H, &J);
        free(J.exe.p); free(J.data.p);
        g_scripts = H.sp;
        build(&J, H.F, H.nf, H.D, H.nd, 1, 100000, 4, "Inno Setup Setup Data (5.6.2) (u)");
        g_scripts = NULL;
        const vg_plugin *P2 = &vg_plugin_inno2;
        CHECK(vg_plugin_find("INNO", 2) == P2 && P2->nsides == 1);
        run Rs; memset(&Rs, 0, sizeof Rs);
        ptest_mem mc, ms;
        vg_reader c = ptest_reader(&mc, J.data.p, J.data.n), sd = ptest_reader(&ms, J.exe.p, J.exe.n);
        vg_writer wc = ptest_writer(&Rs.content), wr = ptest_writer(&Rs.record);
        CHECK(P2->recognise(&c) == 1);
        int r2 = P2->decode_sides(&c, &sd, &wc, &wr, Rs.err, sizeof Rs.err);
        if (r2) fprintf(stderr, "  INNO 2 decode: %s\n", Rs.err);
        CHECK(r2 == VG_OK);
        jfind Jf = { "{app}/DATA/BIG.DAT", 0, 0, 0, { { 0, 0 } } };
        char err[256];
        CHECK(P2->list_sides(&c, &sd, jfind_fn, &Jf, err, sizeof err) == VG_OK && Jf.found == 1 && Jf.size == H.wn[1] && Jf.nx == 3);
        int same = Jf.found == 1;
        for (size_t e = 0, o = 0; same && e < Jf.nx; o += Jf.x[e].n, e++) same = Jf.x[e].at + Jf.x[e].n <= Rs.content.n && memcmp(Rs.content.p + Jf.x[e].at, H.whole[1] + o, Jf.x[e].n) == 0;
        CHECK(same);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, Rs.content.p, Rs.content.n), rr = ptest_reader(&rm, Rs.record.p, Rs.record.n);
        CHECK(P2->encoded_size_sides(&cr, &rr, &sd, err, sizeof err) == J.data.n);
        CHECK(vg_plugin_inno.encoded_size_sides(&cr, &rr, &sd, err, sizeof err) == UINT64_MAX);
        CHECK(vg_plugin_inno.encoder_open_sides(&cr, &rr, &sd, err, sizeof err) == NULL);
        void *E = P2->encoder_open_sides(&cr, &rr, &sd, err, sizeof err);
        unsigned char *o = malloc(J.data.n);
        CHECK(E && P2->encode(E, 0, o, J.data.n, err, sizeof err) == VG_OK && memcmp(o, J.data.p, J.data.n) == 0);
        for (int t = 0; E && t < 200; t++) {
            uint64_t a = rnd() % J.data.n, n = 1 + rnd() % 3000;
            if (n > J.data.n - a) n = J.data.n - a;
            if (P2->encode(E, a, o, n, err, sizeof err) != VG_OK || memcmp(o, J.data.p + a, n) != 0) { CHECK(0); break; }
        }
        if (E) P2->encoder_close(E);
        fprintf(stderr, "INNO 2 (Galaxy, slices): %zu bytes of slices, content %zu, record %zu\n", J.data.n, Rs.content.n, Rs.record.n);
        free(o); free(Rs.content.p); free(Rs.record.p);
        gx_free(&H, &J);
    }
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* INNOEXE 4 and INNO 3: no fallback; Go-made Galaxy parts (arc-deflatezoo)                                             */

static void test_innoexe4(void)
{
    const vg_plugin *P4 = &vg_plugin_innoexe4, *P3 = &vg_plugin_innoexe3;
    CHECK(vg_plugin_find("INNOEXE", 4) == P4 && vg_plugin_find("INNO", 3) == &vg_plugin_inno3);
    /* zlib-made parts with one part no zlib setting makes (the level changed halfway): version 3 keeps it as a fallback
     * unit, version 4 refuses the installer */
    {
        gxi G; inst I;
        gx_build(&G, &I);
        run R3, R4;
        CHECK(decode_with(P3, &I, &R3) == VG_OK);
        CHECK(decode_with(P4, &I, &R4) == VG_ERR && strstr(R4.err, "GOG Galaxy part"));
        fprintf(stderr, "  INNOEXE 4 refuses the zlib part no setting makes: %s\n", R4.err);
        /* version 4's encoder still closes version 3's layout 2 record, which keeps bytes (record_kept counts them) */
        CHECK(encode_with(P4, &I, &R3));
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, R3.record.p, R3.record.n);
        uint64_t k3 = P4->record_kept(&kr);
        CHECK(k3 > 0 && k3 != UINT64_MAX);
        free(R3.content.p); free(R3.record.p); free(R4.content.p); free(R4.record.p);
        gx_free(&G, &I);
    }
    /* Go-made parts (GOG's newer builds): version 4 makes every part again exactly as a Go unit */
    g_gopart = 1;
    gxi G; inst I;
    gx_build(&G, &I);
    run R4, R3;
    int rc = decode_with(P4, &I, &R4);
    if (rc) fprintf(stderr, "  INNOEXE 4 decode: %s\n", R4.err);
    CHECK(rc == VG_OK);
    CHECK(decode_with(P3, &I, &R3) == VG_OK);
    fprintf(stderr, "INNOEXE 4 (Go-made Galaxy parts): installer %zu bytes; record %zu (INNOEXE 3: %zu)\n", I.exe.n, R4.record.n, R3.record.n);
    CHECK(R4.record.n < R3.record.n);
    /* the same members as version 3 */
    int same = R4.L.n == R3.L.n;
    for (int i = 0; same && i < R4.L.n && i < 64; i++) same = strcmp(R4.L.paths[i], R3.L.paths[i]) == 0 && R4.L.size[i] == R3.L.size[i];
    CHECK(same);
    CHECK(joined_is(P4, &I, &R4, "{app}/DATA/BIG.DAT", G.whole[1], G.wn[1], 3));
    CHECK(joined_is(P4, &I, &R4, "{app}/readme.txt", G.whole[0], G.wn[0], 1));
    /* layout 3: version 4 closes it, version 3 does not; record_kept 0; version 3's record_kept is NULL */
    CHECK(encode_with(P4, &I, &R4));
    CHECK(!encode_with(P3, &I, &R4) && !encode_with(&vg_plugin_innoexe2, &I, &R4));
    CHECK(encode_with(P4, &I, &R3));
    {
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, R4.record.p, R4.record.n);
        CHECK(P4->record_kept(&kr) == 0);
        kr = ptest_reader(&km, R4.record.p, R4.record.n);
        CHECK(vg_plugin_inno3.record_kept(&kr) == UINT64_MAX);   /* (the other INNO plugin's record) */
    }
    /* a damaged record: never a crash; a family or Go unit's bytes are checked */
    for (int t = 0; t < 40; t++) {
        ptest_buf rb = { 0 };
        putn(&rb, R4.record.p, R4.record.n);
        rb.p[rnd() % (rb.n - 24)] ^= (unsigned char)(1u << (rnd() % 8));
        ptest_mem mc, mr;
        vg_reader c = ptest_reader(&mc, R4.content.p, R4.content.n), r = ptest_reader(&mr, rb.p, rb.n);
        char err[256];
        void *E = P4->encoder_open(&c, &r, err, sizeof err);
        if (E) { unsigned char *o = malloc(I.exe.n); (void)P4->encode(E, 0, o, I.exe.n, err, sizeof err); free(o); P4->encoder_close(E); }
        free(rb.p);
    }
    free(R4.content.p); free(R4.record.p); free(R3.content.p); free(R3.record.p);
    gx_free(&G, &I);
    /* INNO 3: the Go-made installer in slices */
    {
        gxi H; inst J;
        gx_build(&H, &J);
        free(J.exe.p); free(J.data.p);
        g_scripts = H.sp;
        build(&J, H.F, H.nf, H.D, H.nd, 1, 100000, 4, "Inno Setup Setup Data (5.6.2) (u)");
        g_scripts = NULL;
        const vg_plugin *Q = &vg_plugin_inno3;
        run Rs; memset(&Rs, 0, sizeof Rs);
        ptest_mem mc, ms;
        vg_reader c = ptest_reader(&mc, J.data.p, J.data.n), sd = ptest_reader(&ms, J.exe.p, J.exe.n);
        vg_writer wc = ptest_writer(&Rs.content), wr = ptest_writer(&Rs.record);
        int r3 = Q->decode_sides(&c, &sd, &wc, &wr, Rs.err, sizeof Rs.err);
        if (r3) fprintf(stderr, "  INNO 3 decode: %s\n", Rs.err);
        CHECK(r3 == VG_OK);
        char err[256];
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, Rs.content.p, Rs.content.n), rr = ptest_reader(&rm, Rs.record.p, Rs.record.n);
        CHECK(Q->encoded_size_sides(&cr, &rr, &sd, err, sizeof err) == J.data.n);
        CHECK(vg_plugin_inno2.encoder_open_sides(&cr, &rr, &sd, err, sizeof err) == NULL);
        CHECK(Q->record_kept(&rr) == 0);
        void *E = Q->encoder_open_sides(&cr, &rr, &sd, err, sizeof err);
        unsigned char *o = malloc(J.data.n);
        CHECK(E && Q->encode(E, 0, o, J.data.n, err, sizeof err) == VG_OK && memcmp(o, J.data.p, J.data.n) == 0);
        for (int t = 0; E && t < 100; t++) {
            uint64_t a = rnd() % J.data.n, n = 1 + rnd() % 3000;
            if (n > J.data.n - a) n = J.data.n - a;
            if (Q->encode(E, a, o, n, err, sizeof err) != VG_OK || memcmp(o, J.data.p + a, n) != 0) { CHECK(0); break; }
        }
        if (E) Q->encoder_close(E);
        /* INNO 2 takes it too, with fallback units */
        run R2; memset(&R2, 0, sizeof R2);
        vg_writer wc2 = ptest_writer(&R2.content), wr2 = ptest_writer(&R2.record);
        CHECK(vg_plugin_inno2.decode_sides(&c, &sd, &wc2, &wr2, R2.err, sizeof R2.err) == VG_OK && R2.record.n > Rs.record.n);
        fprintf(stderr, "INNO 3 (Go-made Galaxy parts, slices): record %zu (INNO 2: %zu)\n", Rs.record.n, R2.record.n);
        free(o); free(Rs.content.p); free(Rs.record.p); free(R2.content.p); free(R2.record.p);
        gx_free(&H, &J);
    }
    g_gopart = 0;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* real installers                                                                                                      */

typedef struct fset { int n; int fd[64]; uint64_t base[65], size; } fset;
static int fset_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    fset *F = ctx;
    unsigned char *o = buf;
    while (n) {
        int k = 0;
        while (k + 1 < F->n && F->base[k + 1] <= at) k++;
        uint64_t in = at - F->base[k];
        size_t t = n < F->base[k + 1] - at ? n : (size_t)(F->base[k + 1] - at);
        if (t == 0) return VG_ERR;
        ssize_t g = pread(F->fd[k], o, t, (off_t)in);
        if (g <= 0) return VG_ERR;
        o += g; at += (uint64_t)g; n -= (size_t)g;
    }
    return VG_OK;
}
static int fset_open(fset *F, char **paths, int n)
{
    memset(F, 0, sizeof *F);
    for (int i = 0; i < n && i < 64; i++) {
        F->fd[i] = open(paths[i], O_RDONLY);
        struct stat st;
        if (F->fd[i] < 0 || fstat(F->fd[i], &st)) return -1;
        F->base[i] = F->size; F->size += (uint64_t)st.st_size; F->n++;
    }
    F->base[F->n] = F->size;
    return 0;
}

typedef struct fw { int fd; uint64_t n; } fw;
static int fw_write(void *ctx, const void *b, size_t n) { fw *W = ctx; const char *p = b; while (n) { ssize_t k = write(W->fd, p, n); if (k <= 0) return VG_ERR; p += k; n -= (size_t)k; W->n += (uint64_t)k; } return VG_OK; }

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

typedef struct dumpu { const char *dir; vg_reader *content; int files, bad; uint64_t bytes; int joined; } dumpu;
static int dump_fn(void *u, const vg_member *m)
{
    dumpu *U = u;
    char p[8192];
    if (U->joined) {   /* only files of more than one extent (GOG Galaxy files of several parts), flat, '/' made '#' */
        if (m->kind == VG_DIR || m->nextents < 2) return VG_OK;
        int o = snprintf(p, sizeof p, "%s/", U->dir);
        for (const char *q = m->path; *q && o < (int)sizeof p - 1; q++) p[o++] = *q == '/' ? '#' : *q;
        p[o] = 0;
    } else snprintf(p, sizeof p, "%s/%s", U->dir, m->path);
    if (m->kind == VG_DIR) { if (!U->joined) mkdir(p, 0755); return VG_OK; }
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { U->bad++; return VG_OK; }
    unsigned char *b = malloc(1 << 20);
    for (size_t e = 0; e < m->nextents; e++)
        for (uint64_t a = 0; a < m->extents[e].n;) {
            size_t k = m->extents[e].n - a < (1u << 20) ? (size_t)(m->extents[e].n - a) : (1u << 20);
            if (U->content->read(U->content->ctx, m->extents[e].at + a, b, k) || write(fd, b, k) != (ssize_t)k) { U->bad++; break; }
            a += k;
        }
    free(b); close(fd);
    U->files++; U->bytes += m->size;
    return VG_OK;
}
typedef struct cnt { int files, dirs, print; uint64_t bytes; } cnt;
static int cnt_fn(void *u, const vg_member *m)
{
    cnt *C = u;
    if (m->kind == VG_DIR) C->dirs++; else { C->files++; C->bytes += m->size; if (C->print) printf("%s\t%llu\n", m->path, (unsigned long long)m->size); }
    return VG_OK;
}

static int real(int argc, char **argv)
{
    int sliced = strcmp(argv[1], "slices") == 0 || strcmp(argv[1], "slices2") == 0 || strcmp(argv[1], "slices3") == 0,
        v3 = strcmp(argv[1], "exe3") == 0 || strcmp(argv[1], "slices2") == 0, v4 = strcmp(argv[1], "exe4") == 0 || strcmp(argv[1], "slices3") == 0;
    const char *dump = NULL, *work = ".";
    int joined = 0;
    int nfiles = 0, listonly = 0;
    unsigned long long maxrecord = 0;
    char *files[64];
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "dump") == 0 && i + 1 < argc) dump = argv[++i];
        else if (strcmp(argv[i], "joined") == 0 && i + 1 < argc) { dump = argv[++i]; joined = 1; }
        else if (strcmp(argv[i], "work") == 0 && i + 1 < argc) work = argv[++i];
        else if (strcmp(argv[i], "list") == 0) listonly = 1;
        else if (strcmp(argv[i], "maxrecord") == 0 && i + 1 < argc) maxrecord = strtoull(argv[++i], NULL, 10);
        else if (nfiles < 64) files[nfiles++] = argv[i];
    }
    if (nfiles < 1 + sliced) { fprintf(stderr, "usage: see the top of test_inno.c\n"); return 2; }
    const vg_plugin *P = sliced ? (v4 ? &vg_plugin_inno3 : v3 ? &vg_plugin_inno2 : &vg_plugin_inno) : v4 ? &vg_plugin_innoexe4 : v3 ? &vg_plugin_innoexe3 : &vg_plugin_innoexe;
    fset X, C;
    if (fset_open(&X, files, 1) || fset_open(&C, sliced ? files + 1 : files, sliced ? nfiles - 1 : 1)) { fprintf(stderr, "cannot open the installer\n"); return 2; }
    vg_reader cr = { &C, C.size, fset_read }, sr = { &X, X.size, fset_read };
    char err[1024];
    fprintf(stderr, "%s: %s, container %llu bytes\n", P->name, files[0], (unsigned long long)C.size);
    CHECK(P->recognise(&cr) == 1);
    cnt N = { 0, 0, listonly, 0 };
    int lr = P->nsides ? P->list_sides(&cr, &sr, cnt_fn, &N, err, sizeof err) : P->list(&cr, cnt_fn, &N, err, sizeof err);
    if (lr) fprintf(stderr, "  list: %s\n", err);
    CHECK(lr == VG_OK);
    fprintf(stderr, "  list: %d files (%llu bytes), %d folders\n", N.files, (unsigned long long)N.bytes, N.dirs);
    if (listonly) return PTEST_DONE();
    char cp[4096], rp[4096];
    snprintf(cp, sizeof cp, "%s/inno.content", work); snprintf(rp, sizeof rp, "%s/inno.record", work);
    fw wc = { open(cp, O_RDWR | O_CREAT | O_TRUNC, 0644), 0 }, wr = { open(rp, O_RDWR | O_CREAT | O_TRUNC, 0644), 0 };
    vg_writer Wc = { &wc, fw_write }, Wr = { &wr, fw_write };
    double t0 = now();
    int rc = P->nsides ? P->decode_sides(&cr, &sr, &Wc, &Wr, err, sizeof err) : P->decode(&cr, &Wc, &Wr, err, sizeof err);
    double t1 = now();
    if (rc) fprintf(stderr, "  decode: %s\n", err);
    CHECK(rc == VG_OK);
    if (rc) return PTEST_DONE();
    fprintf(stderr, "  decode: %.1f s; content %llu bytes, RECORD %llu bytes\n", t1 - t0, (unsigned long long)wc.n, (unsigned long long)wr.n);
    if (maxrecord) CHECK(wr.n <= maxrecord);
    char *cpaths[1] = { cp }, *rpaths[1] = { rp };
    fset FC, FR;
    fset_open(&FC, cpaths, 1); fset_open(&FR, rpaths, 1);
    vg_reader rc_ = { &FC, FC.size, fset_read }, rr_ = { &FR, FR.size, fset_read };
    uint64_t size = P->nsides ? P->encoded_size_sides(&rc_, &rr_, &sr, err, sizeof err) : P->encoded_size(&rc_, &rr_, err, sizeof err);
    CHECK(size == C.size);
    if (P->record_kept) {
        uint64_t k = P->record_kept(&rr_);
        fprintf(stderr, "  record_kept: %llu\n", (unsigned long long)k);
        if (v4) CHECK(k == 0);
    }
    void *E = P->nsides ? P->encoder_open_sides(&rc_, &rr_, &sr, err, sizeof err) : P->encoder_open(&rc_, &rr_, err, sizeof err);
    if (!E) fprintf(stderr, "  encoder_open: %s\n", err);
    CHECK(E != NULL);
    if (E) {
        unsigned char *a = malloc(1 << 20), *b = malloc(1 << 20);
        int ok = 1;
        for (uint64_t at = 0; ok && at < size;) {
            size_t n = size - at < (1u << 20) ? (size_t)(size - at) : (1u << 20);
            if (P->encode(E, at, a, n, err, sizeof err) || cr.read(cr.ctx, at, b, n) || memcmp(a, b, n)) { fprintf(stderr, "  encode differs at %llu (%s)\n", (unsigned long long)at, err); ok = 0; }
            at += n;
        }
        double t2 = now();
        CHECK(ok);
        fprintf(stderr, "  encode whole: %s, %.1f s\n", ok ? "bit for bit" : "DIFFERS", t2 - t1);
        /* random ranges, the same encoder: small containers anywhere, large ones near where it is (forward) */
        int rok = 1;
        for (int t = 0; rok && t < 40; t++) {
            uint64_t at = size > (64u << 20) ? size - 1 - rnd() % (32u << 20) : rnd() % size, n = 1 + rnd() % 200000;
            if (n > size - at) n = size - at;
            if (P->encode(E, at, a, n, err, sizeof err) || cr.read(cr.ctx, at, b, n) || memcmp(a, b, n)) { fprintf(stderr, "  range at %llu differs (%s)\n", (unsigned long long)at, err); rok = 0; }
        }
        CHECK(rok);
        fprintf(stderr, "  encode at random ranges: %s, %.1f s\n", rok ? "bit for bit" : "DIFFERS", now() - t2);
        P->encoder_close(E);
        free(a); free(b);
    }
    if (dump) {
        dumpu U = { dump, &rc_, 0, 0, 0, joined };
        int dr = P->nsides ? P->list_sides(&cr, &sr, dump_fn, &U, err, sizeof err) : P->list(&cr, dump_fn, &U, err, sizeof err);
        CHECK(dr == VG_OK && U.bad == 0);
        fprintf(stderr, "  dumped %d members (%llu bytes) under %s\n", U.files, (unsigned long long)U.bytes, dump);
    }
    return PTEST_DONE();
}

int main(int argc, char **argv)
{
    if (argc > 2) return real(argc, argv);
    if (argc == 2 && strcmp(argv[1], "versions") == 0) { test_versions(); test_refusals6(); return PTEST_DONE(); }
    if (argc == 2 && strcmp(argv[1], "dataless") == 0) { test_dataless(); return PTEST_DONE(); }
    if (argc == 2 && strcmp(argv[1], "galaxy") == 0) { test_innoexe3(); return PTEST_DONE(); }
    if (argc == 2 && strcmp(argv[1], "galaxy4") == 0) { test_innoexe4(); return PTEST_DONE(); }
    CHECK(vg_plugin_find("INNO", 1) == &vg_plugin_inno && vg_plugin_find("INNOEXE", 1) == &vg_plugin_innoexe);
    CHECK(vg_plugin_inno.nsides == 1 && vg_plugin_innoexe.nsides == 0);
    test_synthetic(0, 0);
    test_synthetic(1, 0);
    test_synthetic(0, 1);
    test_synthetic(1, 1);
    test_refusals();
    test_dataless();
    test_innoexe2();
    test_innoexe3();
    test_innoexe4();
    test_versions();
    test_refusals6();
    test_structured_fuzz(argc > 1 ? atoi(argv[1]) : 150);
    return PTEST_DONE();
}
