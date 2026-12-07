/* test_d7z.c - 7-Zip's Deflate encoder emulated (d7z.h), against KNOWN ANSWERS from 7-Zip itself: two generated inputs
 * (text-like, 41 KiB: one block; mixed, 280 KiB: five blocks) whose streams 7-Zip 26.06 made ("7z a -tgzip -mx=9
 * -mfb=32 -mpass=1", the settings Bloodborne's DCX files were made with) are known here by their length and FNV-1a, and
 * the bodies d7z_make wrote for them by their bytes. Each body makes the very stream 7-Zip made (its hash); the stream
 * made decodes to the same body; a body with a correction moved or a block's size changed is refused or makes other
 * bytes, never a crash; zlib's streams are not taken for 7-Zip's; a stream of stored blocks is; a damaged stream is
 * refused.
 *
 * With "--dump N FILE" it writes generated input N (0 or 1) to FILE (how the known answers were made).
 * Extra arguments are real files holding a raw deflate stream after a zlib header at their DCX "DCA" chunk (Bloodborne's
 * .dcx) to make and build again, their numbers printed.
 */
#define _GNU_SOURCE
#include "ptest.h"
#include "d7z.h"

#include <stdint.h>
#include <time.h>
#include <zlib.h>

static uint64_t fnv(const unsigned char *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001b3ull; }
    return h;
}

/* generated input k: words, numbers and repeats (k 0: 41 KiB of text; k 1: 280 KiB, text then binary-like records) */
static unsigned char *gen(int k, size_t *n)
{
    size_t N = k == 0 ? 41000 : 280000;
    unsigned char *d = malloc(N);
    uint64_t s = 0x1234567ull + (uint64_t)k * 77;
    static const char *const w[] = { "the ", "hunter ", "must ", "hunt ", "blood ", "moon ", "yharnam ", "beast ", "\n", "of ",
                                     "church ", "old ", "ones ", "dream ", "insight ", "echoes " };
    size_t i = 0;
    while (i < N) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        unsigned r = (unsigned)(s % 100);
        if (k == 1 && i > N / 2) {
            /* records: a counter, a few fields, some noise */
            unsigned char rec[24];
            for (int j = 0; j < 24; j++) rec[j] = (unsigned char)(j < 4 ? (i >> (8 * j)) : j < 12 ? (s >> (j * 3)) & 7 : j < 20 ? 0 : (s >> 40));
            for (int j = 0; j < 24 && i < N; j++) d[i++] = rec[j];
        } else if (r < 70) { const char *x = w[(s >> 20) & 15]; for (size_t j = 0; x[j] && i < N; j++) d[i++] = (unsigned char)x[j]; }
        else if (r < 85 && i > 300) { size_t from = i - 1 - (size_t)((s >> 24) % (i < 30000 ? i - 1 : 30000)), L = 3 + (s >> 40) % 60; for (size_t j = 0; j < L && i < N; j++, i++) d[i] = d[from + j]; }
        else { int v = (int)((s >> 30) % 100000); char b[16]; int bl = snprintf(b, sizeof b, "%d ", v); for (int j = 0; j < bl && i < N; j++) d[i++] = (unsigned char)b[j]; }
    }
    *n = N;
    return d;
}

/* the known answers (made with 7-Zip 26.06 and d7z_make, see the top) */
static const struct { size_t used; uint64_t hash; const char *body; } KA[2] = {
    { 7842, 0x72d572fc90eccdfaull, "012020a8c002a23d0106a8c002bc2103f208090de91307b9018503050a" },
    { 77325, 0x4f2935e3323be760ull, "012020c08b118ddc040502a0dc03b82f06c10a040a92060c3dca03089901df0111c95201055efd050aee58028bdc0394310002e0cc0382580002c19c0380580006f4e902bb4c00" },
};

static int hexval(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }

static int rdm(void *ctx, uint64_t at, void *b, size_t n) { memcpy(b, (const unsigned char *)ctx + at, n); return VG_OK; }

static void real_dcx(const char *path)
{
    size_t n;
    unsigned char *d = ptest_slurp(path, &n);
    if (!d) { fprintf(stderr, "%s: does not read\n", path); CHECK(0); return; }
    unsigned char *p = memmem(d, n < 256 ? n : 256, "DCA\0", 4);
    if (!p) { fprintf(stderr, "%s: no DCA chunk\n", path); free(d); return; }
    size_t hl = (size_t)p[4] << 24 | (size_t)p[5] << 16 | (size_t)p[6] << 8 | p[7];
    unsigned char *z = p + hl + 2;
    size_t zn = n - (size_t)(z - d);
    vg_reader r = { z, zn, rdm };
    vgu_decode_args a;
    memset(&a, 0, sizeof a);
    a.container = &r; a.n = zn; a.max_out = 1ull << 30;
    d7z_made m;
    char err[256] = "";
    clock_t t0 = clock();
    int rc = d7z_make(&a, &m, err, sizeof err);
    double t1 = (double)(clock() - t0) / CLOCKS_PER_SEC;
    CHECK(rc == 1);
    if (rc == 1) {
        unsigned char *o = malloc(m.used);
        clock_t t2 = clock();
        int b = d7z_build(m.body, m.nbody, m.content, m.produced, o, m.used, err, sizeof err);
        double t3 = (double)(clock() - t2) / CLOCKS_PER_SEC;
        CHECK(b == VG_OK && memcmp(o, z, m.used) == 0);
        printf("REAL %s | %s | stream %llu bytes, content %llu | blocks %llu, corrections %llu | body %zu (%.4f%%) | make %.1f MB/s, build %.1f MB/s\n",
               b == VG_OK && !memcmp(o, z, m.used) ? "EXACT" : "DIFFERS", path, (unsigned long long)m.used, (unsigned long long)m.produced,
               (unsigned long long)m.blocks, (unsigned long long)m.corrections, m.nbody, 100.0 * m.nbody / m.used, m.produced / 1e6 / t1, m.produced / 1e6 / t3);
        free(o); free(m.body); free(m.content);
    } else fprintf(stderr, "%s: %s\n", path, err);
    free(d);
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "--dump")) {
        size_t n;
        unsigned char *d = gen(atoi(argv[2]), &n);
        FILE *f = fopen(argv[3], "wb");
        if (!f || fwrite(d, 1, n, f) != n) return 1;
        fclose(f);
        free(d);
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "--body")) {
        /* the body and hash for a 7-Zip gzip of generated input (how the known answers are made) */
        size_t gn;
        unsigned char *g = ptest_slurp(argv[2], &gn);
        size_t p = 10;
        if (g[3] & 8) while (g[p++]) {}
        vg_reader r = { g + p, gn - p - 8, rdm };
        vgu_decode_args a;
        memset(&a, 0, sizeof a);
        a.container = &r; a.n = gn - p - 8; a.max_out = 1ull << 30;
        d7z_made m;
        char err[256] = "";
        if (d7z_make(&a, &m, err, sizeof err) != 1) { fprintf(stderr, "%s\n", err); return 1; }
        printf("    { %llu, 0x%016llxull, \"", (unsigned long long)m.used, (unsigned long long)fnv(g + p, (size_t)m.used));
        for (size_t i = 0; i < m.nbody; i++) printf("%02x", m.body[i]);
        printf("\" },\n");
        return 0;
    }
    for (int k = 0; k < 2; k++) {
        size_t n, bn = strlen(KA[k].body) / 2;
        unsigned char *d = gen(k, &n), *body = malloc(bn + 1), *o = malloc(KA[k].used + 1);
        for (size_t i = 0; i < bn; i++) body[i] = (unsigned char)(hexval(KA[k].body[2 * i]) << 4 | hexval(KA[k].body[2 * i + 1]));
        char err[256] = "";
        /* the body makes 7-Zip's stream */
        int b = d7z_build(body, bn, d, n, o, KA[k].used, err, sizeof err);
        CHECK(b == VG_OK && fnv(o, KA[k].used) == KA[k].hash);
        if (b != VG_OK) fprintf(stderr, "  input %d: %s\n", k, err);
        /* that stream decodes to the same body, its content the input */
        vg_reader r = { o, KA[k].used, rdm };
        vgu_decode_args a;
        memset(&a, 0, sizeof a);
        a.container = &r; a.n = KA[k].used; a.max_out = 1ull << 30;
        d7z_made m;
        CHECK(d7z_make(&a, &m, err, sizeof err) == 1 && m.nbody == bn && !memcmp(m.body, body, bn) && m.produced == n && !memcmp(m.content, d, n));
        fprintf(stderr, "  input %d: %zu bytes, 7-Zip's stream %zu bytes, body %zu bytes, %llu blocks, %llu corrections\n", k, n, KA[k].used, bn,
                (unsigned long long)m.blocks, (unsigned long long)m.corrections);
        free(m.body); free(m.content);
        /* damaged bodies: refused, or other bytes; never a crash */
        unsigned char *o2 = malloc(KA[k].used + 1);
        for (size_t i = 0; i < bn; i++) {
            unsigned char *x = malloc(bn);
            memcpy(x, body, bn);
            x[i] ^= (unsigned char)(1 + i % 255);
            if (d7z_build(x, bn, d, n, o2, KA[k].used, err, sizeof err) == VG_OK) CHECK(fnv(o2, KA[k].used) != KA[k].hash || i >= bn);
            free(x);
        }
        /* the content changed: the body makes other bytes or is refused */
        d[n / 3] ^= 0x40;
        if (d7z_build(body, bn, d, n, o2, KA[k].used, err, sizeof err) == VG_OK) CHECK(fnv(o2, KA[k].used) != KA[k].hash);
        d[n / 3] ^= 0x40;
        /* the stream damaged: refused, or made as it is */
        for (int t = 0; t < 40; t++) {
            memcpy(o2, o, KA[k].used);
            o2[(size_t)(t * 7919) % KA[k].used] ^= (unsigned char)(1 + t);
            vg_reader r2 = { o2, KA[k].used, rdm };
            a.container = &r2;
            int z = d7z_make(&a, &m, err, sizeof err);
            if (z == 1) {
                unsigned char *o3 = malloc(m.used);
                CHECK(d7z_build(m.body, m.nbody, m.content, m.produced, o3, m.used, err, sizeof err) == VG_OK && !memcmp(o3, o2, m.used));
                free(o3); free(m.body); free(m.content);
            }
        }
        free(o2); free(o); free(body); free(d);
    }
    {   /* zlib's streams (levels 1, 6, 9) are not 7-Zip's; its stored blocks (level 0) are made again */
        size_t n;
        unsigned char *d = gen(1, &n);
        for (int lv = 0; lv <= 9; lv += 3) {
            z_stream zs;
            memset(&zs, 0, sizeof zs);
            unsigned char *o = malloc(n + 1000);
            deflateInit2(&zs, lv, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
            zs.next_in = d; zs.avail_in = (uInt)n; zs.next_out = o; zs.avail_out = (uInt)(n + 1000);
            deflate(&zs, Z_FINISH);
            size_t on = zs.total_out;
            deflateEnd(&zs);
            vg_reader r = { o, on, rdm };
            vgu_decode_args a;
            memset(&a, 0, sizeof a);
            a.container = &r; a.n = on; a.max_out = 1ull << 30;
            d7z_made m;
            char err[256] = "";
            int z = d7z_make(&a, &m, err, sizeof err);
            CHECK(lv == 0 ? z == 1 : z == 0);
            if (z == 1) {
                unsigned char *o3 = malloc(m.used);
                CHECK(d7z_build(m.body, m.nbody, m.content, m.produced, o3, m.used, err, sizeof err) == VG_OK && !memcmp(o3, o, m.used));
                CHECK(m.nbody < 100);
                free(o3); free(m.body); free(m.content);
            }
            free(o);
        }
        free(d);
    }
    {   /* a block whose code lengths are not the rule's (kept in the body): a de Bruijn sequence of 16 letters (every
         * 3 letters once: no match, 4098 literals) coded with lengths 1 to 12 and 15 */
        size_t n = 4098;
        unsigned char *d = malloc(n);
        {   /* B(16, 3) by the prefer-largest rule */
            static unsigned char seen[4096];
            d[0] = d[1] = 0; size_t i = 2;
            while (i < n) {
                int c = 15;
                for (; c >= 0; c--) { unsigned k = (unsigned)d[i - 2] * 256 + d[i - 1] * 16 + (unsigned)c; if (!seen[k]) { seen[k] = 1; break; } }
                if (c < 0) break;
                d[i++] = (unsigned char)c;
            }
            n = i;
            for (size_t j = 0; j < n; j++) d[j] = (unsigned char)('a' + d[j]);
        }
        unsigned char ll[286] = { 0 }, dl[30] = { 0 };
        for (int c = 0; c < 12; c++) ll['a' + c] = (unsigned char)(c + 1);
        for (int c = 12; c < 16; c++) ll['a' + c] = 15;
        ll[256] = 15; ll[283] = 15; ll[284] = 15; ll[285] = 15;
        dl[0] = 15;
        unsigned char body[400];
        size_t bn = 0;
        unsigned char head[] = { 1, 32, 32 };
        memcpy(body, head, 3); bn = 3;
        #define PUTV(v) do { uint64_t _v = (v); do { body[bn] = (unsigned char)(_v & 127); _v >>= 7; if (_v) body[bn] |= 128; bn++; } while (_v); } while (0)
        PUTV(n);
        size_t used_at = bn;
        PUTV(0x3FFF);   /* (the stream's size, 2 bytes: found below) */
        PUTV(1);
        body[bn++] = 2 | 4 | 8;
        PUTV(n); PUTV(n); PUTV(0);
        memset(body + bn, 0, 158);
        for (int s = 0; s < 316; s++) body[bn + s / 2] |= (unsigned char)((s < 286 ? ll[s] : dl[s - 286]) << (4 * (s & 1)));
        bn += 158;
        unsigned char *o = malloc(16384);
        char err[256] = "";
        size_t used = 0;
        for (size_t u = 1000; u < 9000 && !used; u++) {
            size_t b2 = used_at; uint64_t v = u; unsigned char tmp[400]; memcpy(tmp, body, bn);
            /* the size as a 2-byte varint in place */
            tmp[b2] = (unsigned char)((v & 127) | 128); tmp[b2 + 1] = (unsigned char)(v >> 7);
            if (d7z_build(tmp, bn, d, n, o, u, err, sizeof err) == VG_OK) { used = u; memcpy(body, tmp, bn); }
        }
        CHECK(used > 0);
        if (used) {
            vg_reader r = { o, used, rdm };
            vgu_decode_args a;
            memset(&a, 0, sizeof a);
            a.container = &r; a.n = used; a.max_out = 1ull << 30;
            d7z_made m;
            int z = d7z_make(&a, &m, err, sizeof err);
            CHECK(z == 1 && m.nbody == bn && !memcmp(m.body, body, bn));
            if (z != 1) fprintf(stderr, "  kept lengths: %s\n", err);
            if (z == 1) { free(m.body); free(m.content); }
            fprintf(stderr, "  kept code lengths: %zu literals in %zu bytes, body %zu bytes\n", n, used, bn);
        }
        free(o); free(d);
    }
    for (int i = 1; i < argc; i++) real_dcx(argv[i]);
    return PTEST_DONE();
}
