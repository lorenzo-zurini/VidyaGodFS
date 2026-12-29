/* test_mpq.c - the MPQ plugin (src/plugins/mpq.c): Blizzard MPQ archives. Synthetic archives made here: a Warcraft III
 * map (a 512-byte header before the archive, format 0) and a format 1 archive, with an encrypted listfile, files that are
 * stored, zlib-compressed (encrypted, with the adjusted key), single units, imploded by flag and by mask, Huffman over
 * ADPCM mono and stereo (coded here from the samples, so the plugin meets exceptions), with sector checksums, with
 * incompressible sectors, unnamed (encrypted: kept RAW; not encrypted: listed by block), empty; a sector of junk after
 * its implode stream (kept); damaged archives and records; then real archives given on the command line. */
#include "bz2x.h"
#include "dcl.h"
#include "lzmaenc.h"
#include "mpqhuff.h"
#include "stormsparse.h"

#include "ppc.h"

#include <zlib.h>

static unsigned char *TEXT, *PCM1, *PCM2, *RAND;
static const size_t TEXT_N = 60000, PCM_N = 30000, RAND_N = 9000;

static void make_sources(void)
{
    static const char *words[] = { "war3map ", "footman ", "peasant ", "lumber ", "gold ", "orc ", "\r\n", "trigger " };
    TEXT = malloc(TEXT_N); PCM1 = malloc(PCM_N); PCM2 = malloc(PCM_N); RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < PCM_N / 2; ++i) {   /* a sound: a square wave, loud noise, clipping, 16-bit */
        int v = (int)(9000 * ((i % 40) < 20 ? 1 : -1) * (int)((i / 300) % 3)) + (int)(rnd() % 30000) - 15000;
        if (i % 1000 < 50) v = i % 2 ? 32767 : -32768;
        PCM1[2 * i] = (unsigned char)(v & 0xFF); PCM1[2 * i + 1] = (unsigned char)((v >> 8) & 0xFF);
        int w2 = (int)((i % 100) * 300) - 15000 + (int)(rnd() % 500);
        PCM2[2 * i] = (unsigned char)(w2 & 0xFF); PCM2[2 * i + 1] = (unsigned char)((w2 >> 8) & 0xFF);
    }
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

/* ---- Blizzard's key schedule ------------------------------------------------------------------------------------- */

static uint32_t CT[0x500];
static void ct_init(void)
{
    uint32_t seed = 0x00100001;
    for (unsigned i = 0; i < 0x100; ++i)
        for (unsigned j = 0, idx = i; j < 5; ++j, idx += 0x100) {
            seed = (seed * 125 + 3) % 0x2AAAAB; uint32_t t1 = (seed & 0xFFFF) << 16;
            seed = (seed * 125 + 3) % 0x2AAAAB; CT[idx] = t1 | (seed & 0xFFFF);
        }
}
static uint32_t hs(const char *s, unsigned type)
{
    uint32_t s1 = 0x7FED7FED, s2 = 0xEEEEEEEE;
    for (; *s; ++s) { unsigned ch = (unsigned char)*s; if (ch >= 'a' && ch <= 'z') ch -= 32; if (ch == '/') ch = '\\'; s1 = CT[type * 0x100 + ch] ^ (s1 + s2); s2 = ch + s1 + s2 + (s2 << 5) + 3; }
    return s1;
}
static void enc(unsigned char *p, size_t n, uint32_t key)
{
    uint32_t s2 = 0xEEEEEEEE;
    for (size_t i = 0; i + 4 <= n; i += 4) {
        s2 += CT[0x400 + (key & 0xFF)];
        uint32_t v = g32(p + i);
        p32(p + i, v ^ (key + s2));
        key = ((~key << 0x15) + 0x11111111) | (key >> 0x0B);
        s2 = v + s2 + (s2 << 5) + 3;
    }
}

/* ---- Storm's ADPCM coder, from the samples themselves (StormLib's CompressADPCM) --------------------------------- */

static const int NEXT_STEP[32] = { -1, 0, -1, 4, -1, 2, -1, 6, -1, 1, -1, 5, -1, 3, -1, 7, -1, 1, -1, 5, -1, 3, -1, 7, -1, 2, -1, 4, -1, 6, -1, 8 };
static const int STEP[89] = {
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
    130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060,
    1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132,
    7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767
};
static void adpcm(ptest_buf *o, const unsigned char *pcm, size_t n, int ch, int level)
{
    int shift = level - 1, pred[2], si[2] = { 0x2C, 0x2C };
    w8(o, 0); w8(o, (unsigned)shift);
    size_t i = 0;
    for (int c = 0; c < ch; ++c) { pred[c] = (int16_t)(pcm[i] | pcm[i + 1] << 8); w8(o, pcm[i]); w8(o, pcm[i + 1]); i += 2; }
    int c = ch - 1;
    for (; i + 2 <= n; i += 2) {
        c = (c + 1) % ch;
        int x = (int16_t)(pcm[i] | pcm[i + 1] << 8), e = 0, d = x - pred[c];
        if (d < 0) { d = -d; e |= 0x40; }
        int ss = STEP[si[c]];
        if (d < (ss >> level)) { if (si[c]) si[c]--; w8(o, 0x80); continue; }
        while (d > (ss << 1)) { if (si[c] >= 0x58) break; si[c] += 8; if (si[c] > 0x58) si[c] = 0x58; ss = STEP[si[c]]; w8(o, 0x81); }
        int mb = 1 << (shift - 1); if (mb > 0x20) mb = 0x20;
        int diff = ss >> shift, tot = 0;
        for (int b = 1; b <= mb; b <<= 1) { if (tot + ss <= d) { tot += ss; e |= b; } ss >>= 1; }
        int dd = diff + tot;
        if (e & 0x40) { pred[c] -= dd; if (pred[c] <= -32768) pred[c] = -32768; } else { pred[c] += dd; if (pred[c] >= 32767) pred[c] = 32767; }
        w8(o, (unsigned)e);
        int ni = si[c] + NEXT_STEP[e & 0x1F];
        si[c] = ni < 0 ? 0 : ni > 88 ? 88 : ni;
    }
}

/* ---- implode ------------------------------------------------------------------------------------------------------ */

static void imploded(ptest_buf *o, const unsigned char *d, size_t n)
{
    dcl *w = dcl_new();
    unsigned char *s = malloc(n + n / 2 + 64);
    size_t len;
    dcl_implode(w, d, n, 0, 6, s, n + n / 2 + 64, &len);
    ptest_buf_write(o, s, len);
    free(s);
    dcl_free(w);
}

/* ---- archives ----------------------------------------------------------------------------------------------------- */

#define FE 0x80000000u
#define FI 0x100u
#define FC 0x200u
#define FX 0x10000u
#define FK 0x20000u
#define FS 0x1000000u
#define FCRC 0x4000000u

/* how a file's sectors are compressed: z zlib, p mask 0x08, a Huffman+ADPCM mono, A stereo, j mask 0x08 with junk after;
 * version 2's: b bzip2, s sparse, S sparse then zlib, B sparse then bzip2, l LZMA, k sparse as no Storm codes it (a run of
 * three zeros as literal bytes: kept) */
typedef struct mf { const char *name; const unsigned char *d; size_t n; uint32_t flags; char how; int listed; } mf;

/* sparse coding: Storm's own coder (stormsparse.c); odd: a coder no Storm is (three-zero runs left literal, no final
 * short chunk) */
static void sparse(ptest_buf *o, const unsigned char *d, size_t n, int odd)
{
    if (!odd) {
        unsigned char *z = malloc(n + n / 64 + 64);
        size_t k = stsp_encode(d, n, z, n + n / 64 + 64);
        wbytes(o, z, k);
        free(z);
        return;
    }
    w8(o, (unsigned)(n >> 24)); w8(o, (unsigned)(n >> 16) & 255); w8(o, (unsigned)(n >> 8) & 255); w8(o, (unsigned)n & 255);
    size_t i = 0;
    while (i < n) {
        size_t z = 0;
        while (i + z < n && d[i + z] == 0) ++z;
        if (z >= (odd ? 4u : 3u)) {
            while (z >= 3) { size_t c = z > 130 ? 130 : z; w8(o, (unsigned)(c - 3)); i += c; z -= c; }
            continue;
        }
        size_t j = i;
        while (j < n && j - i < 128) {
            if (d[j] == 0 && j + 2 < n && d[j + 1] == 0 && d[j + 2] == 0 && (!odd || (j + 3 < n && d[j + 3] == 0))) break;
            ++j;
        }
        w8(o, (unsigned)(0x80 | (j - i - 1)));
        wbytes(o, d + i, j - i);
        i = j;
    }
}

static void bz(ptest_buf *o, const unsigned char *d, size_t n)
{
    bz2x_enc *e = bz2x_enc_new();
    unsigned char *z = malloc(n + n / 50 + 700);
    size_t k = bz2x_compress(e, z, n + n / 50 + 700, d, n, 9);
    wbytes(o, z, k);
    free(z);
    bz2x_enc_free(e);
}

static void compress_sector(ptest_buf *o, const unsigned char *d, size_t n, uint32_t flags, char how)
{
    ptest_buf s = { 0 };
    if (flags & FI) imploded(&s, d, n);
    else if (how == 'b') { w8(&s, 0x10); bz(&s, d, n); }
    else if (how == 's' || how == 'k') { w8(&s, 0x20); sparse(&s, d, n, how == 'k'); }
    else if (how == 'B') { ptest_buf t = { 0 }; sparse(&t, d, n, 0); w8(&s, 0x30); bz(&s, t.p, t.n); free(t.p); }
    else if (how == 'S') {
        ptest_buf t = { 0 };
        sparse(&t, d, n, 0);
        uLongf zn = compressBound((uLong)t.n);
        unsigned char *z = malloc(zn);
        compress2(z, &zn, t.p, (uLong)t.n, 6);
        w8(&s, 0x22);
        wbytes(&s, z, zn);
        free(z); free(t.p);
    } else if (how == 'l') {
        unsigned char props[5], *z = malloc(n + n / 2 + 64);
        size_t zn = n + n / 2 + 64;
        lzma_sdk920_encode(d, n, 1u << 16, 3, 0, 2, 32, 1, 1, 4, 0, props, z, &zn);
        w8(&s, 0x12); w8(&s, 0); wbytes(&s, props, 5); w32(&s, (uint32_t)n); w32(&s, 0);
        wbytes(&s, z, zn);
        free(z);
    }
    else if (how == 'a' || how == 'A') {
        ptest_buf ad = { 0 };
        adpcm(&ad, d, n, how == 'A' ? 2 : 1, 5);
        unsigned char *h = malloc(ad.n * 2 + 64);
        size_t k = mph_compress(0, ad.p, ad.n, h, ad.n * 2 + 64);
        w8(&s, how == 'A' ? 0x81 : 0x41);
        wbytes(&s, h, k);
        free(h); free(ad.p);
    } else if (how == 'p' || how == 'j') {
        w8(&s, 0x08);
        imploded(&s, d, n);
        if (how == 'j') for (int k = 0; k < 30; ++k) w8(&s, (unsigned)k);
    } else {
        uLongf zn = compressBound((uLong)n);
        unsigned char *z = malloc(zn);
        compress2(z, &zn, d, (uLong)n, 6);
        w8(&s, 0x02);
        wbytes(&s, z, zn);
        free(z);
    }
    if (s.n >= n) wbytes(o, d, n); else wbytes(o, s.p, s.n);   /* a sector that does not shrink is stored */
    free(s.p);
}

static uint32_t file_key(const char *name, uint32_t off, uint32_t us, uint32_t flags)
{
    const char *b = name;
    for (const char *q = name; *q; ++q) if (*q == '\\' || *q == '/') b = q + 1;
    uint32_t k = hs(b, 3);
    return (flags & FK) ? (k + off) ^ us : k;
}

/* map: 1 a Warcraft III map's 512-byte header before the archive, 2 an 8 KiB program; fmt: the archive's format (0, 1, 3); overlap
 * 2: one more block past the file's end; overlap 1: one more block (named "overlap.bin") whose bytes lie inside the first
 * file's */
static ptest_buf make_mpq(const mf *f0, int nf0, int map, int fmt, int overlap)
{
    int v1 = fmt >= 1;
    /* the listfile, made from the listed names */
    ptest_buf lf = { 0 };
    for (int i = 0; i < nf0; ++i) if (f0[i].listed) { wbytes(&lf, f0[i].name, strlen(f0[i].name)); w8(&lf, '\r'); w8(&lf, '\n'); }
    mf f[20];
    memcpy(f, f0, (size_t)nf0 * sizeof *f);
    mf L = { "(listfile)", lf.p, lf.n, FE | FC | FX | FK, 'z', 0 };
    f[nf0] = L;
    int nf = nf0 + 1;
    ptest_buf a = { 0 };
    size_t base = 0;
    if (map == 1) { wbytes(&a, "HM3W", 4); while (a.n < 512) w8(&a, 0); base = 512; }
    if (map == 2) { wbytes(&a, "MZ", 2); while (a.n < 8192) w8(&a, (unsigned)rnd()); base = 8192; }   /* a program before it */
    size_t hsz = fmt == 3 ? 0xD0 : v1 ? 44 : 32;
    for (size_t k = 0; k < hsz; ++k) w8(&a, 0);
    uint32_t ss = 4096, boff[20], bcs[20];
    for (int i = 0; i < nf; ++i) {
        uint32_t off = (uint32_t)(a.n - base), us = (uint32_t)f[i].n, fl = f[i].flags;
        boff[i] = off;
        uint32_t key = (fl & FX) ? file_key(f[i].name, off, us, fl) : 0;
        if (!(fl & (FI | FC))) {
            size_t at = a.n;
            wbytes(&a, f[i].d, f[i].n);
            if (fl & FX) for (size_t s = 0; s * ss < f[i].n; ++s) enc(a.p + at + s * ss, f[i].n - s * ss < ss ? f[i].n - s * ss : ss, key + (uint32_t)s);
        } else if (fl & FS) {
            size_t at = a.n;
            compress_sector(&a, f[i].d, f[i].n, fl, f[i].how);
            if (fl & FX) enc(a.p + at, a.n - at, key);
        } else {
            size_t ns = (f[i].n + ss - 1) / ss, nt = ns + 1 + ((fl & FCRC) ? 1 : 0), at = a.n;
            for (size_t k = 0; k < nt; ++k) w32(&a, 0);
            uint32_t *offs = calloc(nt, sizeof *offs);
            for (size_t s = 0; s < ns; ++s) {
                offs[s] = (uint32_t)(a.n - at);
                size_t s0 = a.n, k = f[i].n - s * ss < ss ? f[i].n - s * ss : ss;
                compress_sector(&a, f[i].d + s * ss, k, fl, f[i].how);
                if (fl & FX) enc(a.p + s0, a.n - s0, key + (uint32_t)s);
            }
            offs[ns] = (uint32_t)(a.n - at);
            if (fl & FCRC) { for (size_t s = 0; s < ns; ++s) w32(&a, (uint32_t)(0xC0DE0000u + s)); offs[ns + 1] = (uint32_t)(a.n - at); }
            for (size_t k = 0; k < nt; ++k) p32(a.p + at + 4 * k, offs[k]);
            if (fl & FX) enc(a.p + at, 4 * nt, key - 1);
            free(offs);
        }
        bcs[i] = (uint32_t)(a.n - base - off);
    }
    /* the hash table: 64 entries, every file by its name (listed or not) */
    uint32_t hn = 64, hto = (uint32_t)(a.n - base);
    unsigned char ht[64 * 16];
    memset(ht, 0xFF, sizeof ht);
    if (overlap) { boff[nf] = overlap == 2 ? 0x7FFFFF00u : boff[0] + 16; bcs[nf] = 100; f[nf].name = "overlap.bin"; f[nf].n = 100; f[nf].flags = FE; ++nf; }
    for (int i = 0; i < nf; ++i) {
        uint32_t h = hs(f[i].name, 0) % hn;
        while (g32(ht + 16 * h + 12) != 0xFFFFFFFFu) h = (h + 1) % hn;
        p32(ht + 16 * h, hs(f[i].name, 1)); p32(ht + 16 * h + 4, hs(f[i].name, 2)); p32(ht + 16 * h + 8, 0); p32(ht + 16 * h + 12, (uint32_t)i);
    }
    enc(ht, sizeof ht, hs("(hash table)", 3));
    wbytes(&a, ht, sizeof ht);
    uint32_t bto = (uint32_t)(a.n - base);
    size_t bt_at = a.n;
    for (int i = 0; i < nf; ++i) { w32(&a, boff[i]); w32(&a, bcs[i]); w32(&a, (uint32_t)f[i].n); w32(&a, f[i].flags); }
    enc(a.p + bt_at, 16 * (size_t)nf, hs("(block table)", 3));
    size_t hib = 0;
    if (v1) { hib = a.n - base; for (int i = 0; i < nf; ++i) w16(&a, 0); }
    unsigned char *h = a.p + base;
    memcpy(h, "MPQ\x1A", 4); p32(h + 4, (uint32_t)hsz); p32(h + 8, (uint32_t)(a.n - base)); h[12] = (unsigned char)v1; h[13] = 0; h[14] = 3; h[15] = 0;
    p32(h + 16, hto); p32(h + 20, bto); p32(h + 24, hn); p32(h + 28, (uint32_t)nf);
    if (v1) { p32(h + 32, (uint32_t)hib); p32(h + 36, 0); }
    if (fmt == 3) { h[12] = 3; p32(h + 0x2C, (uint32_t)(a.n - base)); p32(h + 0x44, 16 * hn); p32(h + 0x4C, 16 * (uint32_t)nf); p32(h + 0x54, 2 * (uint32_t)nf); }
    if (map) for (int k = 0; k < 20; ++k) w8(&a, (unsigned)(0xA0 + k));   /* bytes after the archive (a map's signature) */
    free(lf.p);
    return a;
}

static void check_all(const char *label, const ptest_buf *a, const mf *f, int nf, const char *want)
{
    listing l;
    char err[256];
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&r));
    int ok = do_list(a->p, a->n, &l, err) == VG_OK;
    CHECK(ok && l.order_ok && l.parents_ok);
    if (!ok) fprintf(stderr, "  %s: list: %s\n", label, err);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip(label, a->p, a->n, &c, &rec, 80, stats));
    if (want && !strstr(stats, want)) { CHECK(0); fprintf(stderr, "  %s: %s (wanted %s)\n", label, stats, want); }
    for (int i = 0; i < nf; ++i) {
        if (!f[i].listed || !f[i].n) continue;
        if (f[i].how == 'a' || f[i].how == 'A') {   /* ADPCM: the member is the decoded samples (the coding loses what they were) */
            char p[256];
            snprintf(p, sizeof p, "%s", f[i].name);
            for (char *q = p; *q; ++q) if (*q == '\\') *q = '/';
            const lmember *m = find_member(&l, p);
            CHECK(m && m->size == f[i].n);
            /* the decoded samples are the sound's, give or take ADPCM's steps: their mean error is small */
            if (m && m->size == f[i].n && m->at + m->size <= c.n) {
                double err_sum = 0;
                for (size_t k = 0; k + 1 < f[i].n; k += 2) {
                    int a = (int16_t)(f[i].d[k] | f[i].d[k + 1] << 8), b = (int16_t)(c.p[m->at + k] | c.p[m->at + k + 1] << 8);
                    err_sum += a > b ? a - b : b - a;
                }
                double mean = err_sum / (double)(f[i].n / 2);
                CHECK(mean < 3000.0);
                if (mean >= 3000.0) fprintf(stderr, "  %s: decoded samples off by %.0f on average\n", p, mean);
            }
            continue;
        }
        char p[256];
        snprintf(p, sizeof p, "%s", f[i].name);
        for (char *q = p; *q; ++q) if (*q == '\\') *q = '/';
        check_member(&l, &c, p, f[i].d, f[i].n);
    }
    free_listing(&l);
    free(c.p); free(rec.p);
}

static void case_mpq(void)
{
    mf f[] = {
        { "war3map.j", TEXT, 20000, FE | FC | FX | FK, 'z', 1 },
        { "war3map.w3e", TEXT + 100, 9000, FE | FC, 'z', 1 },
        { "Units\\stored.txt", TEXT + 7, 5000, FE, 0, 1 },
        { "Units\\secret.txt", TEXT + 9, 5000, FE | FX, 0, 1 },
        { "single.txt", TEXT + 50, 12000, FE | FC | FS | FX, 'z', 1 },
        { "imploded.bin", TEXT + 3, 10000, FE | FI | FX, 0, 1 },
        { "Sound\\mono.wav", PCM1, PCM_N, FE | FC | FX | FK, 'a', 1 },
        { "Sound\\stereo.wav", PCM2, PCM_N, FE | FC, 'A', 1 },
        { "maskimp.bin", TEXT + 11, 8000, FE | FC | FCRC, 'p', 1 },
        { "noise.bin", RAND, RAND_N, FE | FC, 'z', 1 },
        { "junk.bin", TEXT + 13, 3000, FE | FC, 'j', 1 },
        { "hidden.dat", TEXT + 17, 2000, FE | FC | FX, 'z', 0 },
        { "visible.dat", TEXT + 19, 2000, FE | FC, 'z', 0 },
    };
    int nf = 13;
    ptest_buf a = make_mpq(f, nf, 1, 0, 0);
    check_all("map", &a, f, nf, "1 unnamed encrypted blocks");
    {
        listing l;
        char err[256];
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        CHECK(find_member(&l, "%unnamed/12") != NULL);      /* visible.dat: not listed, not encrypted: by its block */
        CHECK(find_member(&l, "(listfile)") != NULL);
        free_listing(&l);
        ptest_buf c, r;
        char stats[256];
        CHECK(do_decode(a.p, a.n, &c, &r, stats) == VG_OK);
        CHECK(strstr(stats, "(1 kept)") != NULL);          /* junk.bin's sector: 30 bytes after its implode stream */
        CHECK(strstr(stats, "41:") && strstr(stats, "81:") && strstr(stats, "08:") && strstr(stats, "02:"));
        unsigned long long ex = 0, smp = 0;
        const char *q = strstr(stats, "ADPCM exceptions ");
        CHECK(q && sscanf(q, "ADPCM exceptions %llu of %llu", &ex, &smp) == 2 && ex > 0 && ex * 10 < smp);   /* exceptions are rare */
        free(c.p); free(r.p);
    }
    fuzz_archive("map", a.p, a.n, 200);
    fuzz_record("map", a.p, a.n, 300);
    free(a.p);
    ptest_buf b = make_mpq(f, 4, 0, 1, 0);
    check_all("format 1", &b, f, 4, "0 unnamed encrypted blocks");
    free(b.p);
    /* damaged: a sector of a method this plugin does not read, a stream that does not decode */
    {
        mf g[] = { { "a.txt", TEXT, 6000, FE | FC, 'z', 1 } };
        ptest_buf x = make_mpq(g, 1, 0, 0, 0);
        size_t at = 32 + 4 * 3;          /* a.txt's first sector: its mask */
        CHECK(x.p[at] == 0x02);
        x.p[at] = 0x10;
        ptest_buf c, r;
        char err[256];
        CHECK(do_decode(x.p, x.n, &c, &r, err) == VG_ERR && strstr(err, "methods 0x10"));
        free(c.p); free(r.p);
        x.p[at] = 0x01;                  /* zlib's bytes read as Huffman: not its size */
        CHECK(do_decode(x.p, x.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        free(x.p);
    }
    /* no header: not recognised */
    {
        unsigned char z[2048] = { 0 };
        ptest_mem m;
        vg_reader r = ptest_reader(&m, z, sizeof z);
        CHECK(!P->recognise(&r));
    }
}

/* decode under P must fail with a message holding want */
static void refused(const char *label, const ptest_buf *a, const char *want)
{
    ptest_buf c, r;
    char err[256] = "";
    int ok = do_decode(a->p, a->n, &c, &r, err) == VG_ERR && (!want || strstr(err, want));
    CHECK(ok);
    if (!ok) fprintf(stderr, "  %s: not refused as wanted (%s): %s\n", label, want ? want : "", err);
    free(c.p); free(r.p);
}

/* version 2: bzip2, LZMA and sparse sectors, a key found for an unnamed encrypted file, an overlapping block skipped,
 * format 3; version 1 refuses what is new, and neither reads the other's records */
/* Storm's sparse coder: known answers (from StormLib's CompressSparse, run once as an oracle: Blizzard's odd case of a
 * 0x81-byte literal run, zero runs over 0x85 and between 0x82 and 0x85, a stream ending in nonzero bytes and in zeros),
 * and its streams decoded back */
static uint64_t fnv64(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }
static void case_sparse(void)
{
    unsigned char d[600], o[1000], back[600];
    size_t n = 0;
    memset(d, 1, 0x81); n = 0x81; memset(d + n, 0, 4); n += 4; d[n++] = 1;
    size_t k = stsp_encode(d, n, o, sizeof o);
    CHECK(k == 138 && fnv64(o, k) == 0x1b589b7e6c70a7e8ull && o[4] == 0x80 && o[6] == 0xFF);
    CHECK(stsp_decode(o, k, back, sizeof back) == n && memcmp(back, d, n) == 0);
    n = 0; d[n++] = 7; memset(d + n, 0, 0x86 + 0x82); n += 0x86 + 0x82; d[n++] = 9; d[n++] = 0; d[n++] = 0;
    k = stsp_encode(d, n, o, sizeof o);
    CHECK(k == 13 && fnv64(o, k) == 0xa9ee613d64fd8a2eull);
    CHECK(stsp_decode(o, k, back, sizeof back) == n && memcmp(back, d, n) == 0);
    n = 0; d[n++] = 5; d[n++] = 0; d[n++] = 0; d[n++] = 6; memset(d + n, 0, 0x84); n += 0x84; d[n++] = 3; memset(d + n, 0, 10); n += 10;
    k = stsp_encode(d, n, o, sizeof o);
    CHECK(k == 14 && fnv64(o, k) == 0x685eaf66eaf23dfaull);
    CHECK(stsp_decode(o, k, back, sizeof back) == n && memcmp(back, d, n) == 0);
    o[3] = (unsigned char)(o[3] + 1);
    CHECK(stsp_decode(o, k, back, sizeof back) == (size_t)-1);       /* a size its literal last chunk does not reach */
    static const unsigned char tail0[7] = { 5, 6, 7, 8, 9, 0, 0 }, want0[11] = { 0, 0, 0, 7, 0x84, 5, 6, 7, 8, 9, 0x7F };
    k = stsp_encode(tail0, 7, o, sizeof o);                           /* ending in zeros: 0x7F, a short last chunk */
    CHECK(k == 11 && memcmp(o, want0, 11) == 0);
    CHECK(stsp_decode(o, k, back, sizeof back) == 7 && memcmp(back, tail0, 7) == 0);
    static const unsigned char extra[8] = { 0, 0, 0, 3, 0x82, 0xAA, 0xBB, 0xCC };
    unsigned char ex2[10];
    memcpy(ex2, extra, 8); ex2[8] = 0x80; ex2[9] = 0xDD;
    CHECK(stsp_decode(extra, 8, back, sizeof back) == 3 && stsp_decode(ex2, 10, back, sizeof back) == (size_t)-1);   /* a chunk past the size */
    CHECK(stsp_encode(d, 4, o, sizeof o) == (size_t)-1);              /* 4 bytes or fewer: Storm's coder gives up */
}

static void case_mpq2(void)
{
    const vg_plugin *P1 = vg_plugin_find("MPQ", 1), *P2 = vg_plugin_find("MPQ", 2);
    CHECK(P1 && P2 && P2->nsides == 0 && P2->decode);
    if (!P1 || !P2) return;
    unsigned char *Z = calloc(1, 20000);   /* sparse data: zero runs of every length around the chunk limits */
    for (size_t i = 0, run = 1; i < 20000; run = run % 300 + 1) {
        for (size_t k = 0; k < (run % 7) + 1 && i < 20000; ++k) Z[i++] = (unsigned char)(1 + rnd() % 255);
        i += run;
    }
    mf f[] = {
        { "bz.txt", TEXT, 20000, FE | FC, 'b', 1 },
        { "sparse.bin", Z, 20000, FE | FC | FX, 's', 1 },
        { "sz.bin", Z + 100, 15000, FE | FC, 'S', 1 },
        { "sb.bin", Z + 300, 12000, FE | FC, 'B', 1 },
        { "lzma.txt", TEXT + 5, 18000, FE | FC | FX | FK, 'l', 1 },
        { "single.bz", TEXT + 70, 9000, FE | FC | FS, 'b', 1 },
        { "odd.bin", Z + 7, 4000, FE | FC, 'k', 1 },
        { "plain.txt", TEXT + 1, 3000, FE | FC, 'z', 1 },
    };
    int nf = 8;
    ptest_buf a = make_mpq(f, nf, 0, 1, 0);
    P = P1;
    refused("new methods, version 1", &a, "methods 0x");
    P = P2;
    check_all("new methods", &a, f, nf, "(1 kept)");
    {
        ptest_buf c, r;
        char stats[256] = "";
        CHECK(do_decode(a.p, a.n, &c, &r, stats) == VG_OK);
        CHECK(strstr(stats, "10:") && strstr(stats, "20:") && strstr(stats, "22:") && strstr(stats, "30:") && strstr(stats, "12:"));
        /* the version 1 encoder does not read version 2's record */
        P = P1;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        char err[256];
        CHECK(do_size(&cr, &rr, err) == UINT64_MAX);
        P = P2;
        free(c.p); free(r.p);
    }
    fuzz_archive("new methods", a.p, a.n, 150);
    fuzz_record("new methods", a.p, a.n, 300);
    free(a.p);

    /* the map of version 1's case: version 2 finds hidden.dat's key from its sector table */
    mf g[] = {
        { "war3map.j", TEXT, 20000, FE | FC | FX | FK, 'z', 1 },
        { "hidden.dat", TEXT + 17, 9000, FE | FC | FX | FK, 'z', 0 },
        { "hidden2.dat", TEXT + 23, 3000, FE | FC | FX | FCRC, 'p', 0 },
        { "secret.txt", TEXT + 9, 5000, FE | FX, 0, 0 },          /* stored, encrypted, unnamed: no table, stays RAW */
        { "tiny.txt", (const unsigned char *)"*\r\n", 3, FE | FX | FK, 0, 0 },   /* under a word: plain as it is */
    };
    ptest_buf m = make_mpq(g, 5, 1, 0, 0);
    P = P2;
    check_all("keys found", &m, g, 5, "1 unnamed encrypted blocks (3 keys found)");
    {
        listing l;
        ptest_buf c, r;
        char err[256];
        CHECK(do_list(m.p, m.n, &l, err) == VG_OK && do_decode(m.p, m.n, &c, &r, err) == VG_OK);
        check_member(&l, &c, "%unnamed/1", TEXT + 17, 9000);
        check_member(&l, &c, "%unnamed/2", TEXT + 23, 3000);
        CHECK(find_member(&l, "%unnamed/3") == NULL);
        check_member(&l, &c, "%unnamed/4", (const unsigned char *)"*\r\n", 3);
        {   /* record_kept (arc-reckept): secret.txt's 5000 bytes stay RAW, an unread block; every other stream is made
               again (zlib family units, implode with its tail) */
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n);
            CHECK(P2->record_kept && P2->record_kept(&rr) == 5000);
            CHECK(P1->record_kept && P1->record_kept(&rr) == UINT64_MAX);   /* version 1 does not read version 2's records */
        }
        free_listing(&l);
        free(c.p); free(r.p);
        P = P1;
        CHECK(do_list(m.p, m.n, &l, err) == VG_OK && find_member(&l, "%unnamed/1") == NULL);
        free_listing(&l);
    }
    free(m.p);

    /* an overlapping block and format 3 */
    ptest_buf o = make_mpq(f + 7, 1, 0, 0, 1);
    P = P1;
    refused("overlap, version 1", &o, "overlaps");
    P = P2;
    check_all("overlap", &o, f + 7, 1, "1 blocks skipped");
    free(o.p);
    ptest_buf pe = make_mpq(f + 7, 1, 0, 0, 2);
    P = P1;
    refused("past the end, version 1", &pe, "runs past the file");
    P = P2;
    check_all("past the end", &pe, f + 7, 1, "1 blocks skipped");
    free(pe.p);
    ptest_buf v3 = make_mpq(f + 7, 1, 0, 3, 0);
    P = P1;
    refused("format 3, version 1", &v3, "format version 3");
    P = P2;
    check_all("format 3", &v3, f + 7, 1, "0 blocks skipped");
    p32(v3.p + 0x4C, 16);   /* a block table of 2 entries stored in 16 bytes: compressed */
    refused("format 3, compressed table", &v3, "compressed");
    free(v3.p);
    /* a patch program: the 8 KiB before the archive are the member %stub.exe (version 1 keeps them in its record) */
    ptest_buf pg = make_mpq(f + 7, 1, 2, 0, 0);
    check_all("program", &pg, f + 7, 1, NULL);
    {
        listing l;
        ptest_buf c, r;
        char err[256];
        CHECK(do_list(pg.p, pg.n, &l, err) == VG_OK && do_decode(pg.p, pg.n, &c, &r, err) == VG_OK);
        check_member(&l, &c, "%stub.exe", pg.p, 8192);
        CHECK(r.n < 8192);
        free_listing(&l);
        free(c.p); free(r.p);
        P = P1;
        CHECK(do_list(pg.p, pg.n, &l, err) == VG_OK && find_member(&l, "%stub.exe") == NULL && l.n == 2);
        free_listing(&l);
        P = P2;
    }
    free(pg.p);
    free(Z);
    P = P1;
}

/* (arc-misc5) record_kept of ADPCM sectors: a sector whose stream Storm's coder makes again from its decoded samples alone
 * (no exception) keeps nothing; its record's one byte "no markers after the last sample" is a parameter (The Frozen
 * Throne's ten scenario maps: all their ADPCM sectors are such, and MPQ 2 counted that byte as kept). A sound coded from
 * its own decoded samples, again until no exception is left (the coder's fixed point), gives record_kept 0; the original
 * sound, whose sectors have exceptions, gives more than 0. */
static void case_adpcm_kept(void)
{
    const vg_plugin *keep = P, *P2 = vg_plugin_find("MPQ", 2);
    if (!P2) { CHECK(0); return; }
    P = P2;
    unsigned char *pcm = malloc(PCM_N);
    memcpy(pcm, PCM1, PCM_N);
    int fixed = 0;
    uint64_t first = 0;
    for (int round = 0; round < 8 && !fixed; ++round) {
        mf f[] = { { "Sound\\mono.wav", pcm, PCM_N, FE | FC | FX | FK, 'a', 1 } };
        ptest_buf a = make_mpq(f, 1, 1, 0, 0), c, r;
        char stats[256] = "";
        listing l;
        CHECK(do_list(a.p, a.n, &l, stats) == VG_OK && do_decode(a.p, a.n, &c, &r, stats) == VG_OK);
        unsigned long long ex = 0, smp = 0;
        const char *q = strstr(stats, "ADPCM exceptions ");
        CHECK(q && sscanf(q, "ADPCM exceptions %llu of %llu", &ex, &smp) == 2 && smp > 0);
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        const uint64_t k = P2->record_kept(&rr);
        if (round == 0) { first = k; CHECK(ex > 0 && k > 0 && k != UINT64_MAX); }
        if (ex == 0) { fixed = 1; CHECK(k == 0); fprintf(stderr, "  ADPCM with no exception (round %d): record_kept 0 (the first round's %llu)\n", round, (unsigned long long)first); }
        const lmember *m = find_member(&l, "Sound/mono.wav");
        CHECK(m && m->size == PCM_N && m->at + m->size <= c.n);
        if (m && m->size == PCM_N && m->at + m->size <= c.n) memcpy(pcm, c.p + m->at, PCM_N);   /* the decoded samples, coded again */
        free_listing(&l);
        free(a.p); free(c.p); free(r.p);
    }
    CHECK(fixed);
    free(pcm);
    P = keep;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("MPQ", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    ct_init();
    make_sources();
    fprintf(stderr, "MPQ archives\n");
    case_mpq();
    fprintf(stderr, "MPQ version 2\n");
    case_sparse();
    case_mpq2();
    case_adpcm_kept();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    P = vg_plugin_find("MPQ", 2);
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    free(TEXT); free(PCM1); free(PCM2); free(RAND);
    return PTEST_DONE();
}
