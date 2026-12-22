/* test_lzo999.c - lzo999 (src/plugins/lzo999.c), the clean-room LZO1X encoder of lzo1x_999 + lzo1x_optimize. Known
 * answers: three generated inputs (text with zeros, near and far copies, a periodic pattern) whose streams, as liblzo2
 * 2.10 made them (run once in scratch as a black-box oracle: lengths and FNV-1a hashes below), lzo999 makes again from
 * the corrections recorded here; the corrections it finds for its own stream are none; any corrections it finds for a
 * stream it made under other corrections make that stream again; streams not in its shape (a match coded longer than
 * needed) are refused; damaged and cut corrections are refused or make other bytes, never crash; a decode of every
 * stream it makes gives the input back. */
#include "lzo999.h"
#include "ptest.h"
#pragma GCC diagnostic ignored "-Wunused-function"

static uint64_t st;
static uint32_t rnd(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return (uint32_t)st; }
static void gen(int k, unsigned char *p, size_t n)
{
    static const char *w[] = { "[logic]\r\n", "active = ", "walker@", "sr_idle", "\r\n", "on_info = {+", "}\r\n", "1 ", "texture", "\0\0\0\0" };
    st = 0x9E3779B97F4A7C15ull ^ ((uint64_t)k << 32) ^ n;
    size_t i = 0;
    if (k == 0) while (i < n) { const char *s = w[rnd() % 10]; size_t L = strlen(s); if (!L) L = 4; for (size_t j = 0; j < L && i < n; j++) p[i++] = (unsigned char)s[j]; }
    else if (k == 1) { while (i < n) { if (i > 64 && rnd() % 3) { size_t d = 1 + rnd() % (i < 5000 ? i : 5000), l = 3 + rnd() % 40; for (size_t j = 0; j < l && i < n; j++, i++) p[i] = p[i - d]; } else p[i++] = (unsigned char)rnd(); } }
    else { for (; i < n; i++) p[i] = (unsigned char)(i % 7 == 0 ? rnd() : (i > 16 ? p[i - 16] ^ (rnd() % 5 == 0) : 0x55)); }
}
static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

/* an LZO1X decoder (the format only), to check what lzo999 makes */
static int unlzo(const unsigned char *s, size_t n, unsigned char *o, size_t dn)
{
    size_t i = 0, w = 0; int state = 0;
#define NEED(k) do { if (n - i < (size_t)(k)) return -1; } while (0)
    NEED(1);
    if (s[0] > 17) { size_t L = s[0] - 17u; i = 1; NEED(L); if (L > dn) return -1; memcpy(o, s + 1, L); i += L; w = L; state = L >= 4 ? 4 : (int)L; }
    for (;;) {
        NEED(1);
        unsigned b = s[i++]; size_t len, dist; unsigned tl;
        if (b < 16 && state == 0) {
            size_t L = b; if (!L) { L = 15; while (1) { NEED(1); if (s[i]) { L += s[i++]; break; } L += 255; ++i; } } L += 3;
            NEED(L); if (L > dn - w) return -1; memcpy(o + w, s + i, L); i += L; w += L; state = 4; continue;
        }
        if (b < 16) { NEED(1); if (state < 4) { dist = 1 + (b >> 2) + ((size_t)s[i++] << 2); len = 2; } else { dist = 2049 + (b >> 2) + ((size_t)s[i++] << 2); len = 3; } tl = b & 3; }
        else if (b >= 64) { NEED(1); len = (b >> 5) + 1; dist = ((b >> 2) & 7) + ((size_t)s[i++] << 3) + 1; tl = b & 3; }
        else if (b >= 32) { len = b & 31; if (!len) { len = 31; while (1) { NEED(1); if (s[i]) { len += s[i++]; break; } len += 255; ++i; } } len += 2; NEED(2); unsigned v = s[i] | s[i + 1] << 8; i += 2; dist = (v >> 2) + 1; tl = v & 3; }
        else { len = b & 7; if (!len) { len = 7; while (1) { NEED(1); if (s[i]) { len += s[i++]; break; } len += 255; ++i; } } len += 2; NEED(2); unsigned v = s[i] | s[i + 1] << 8; i += 2;
               dist = ((size_t)(b & 8) << 11) + (v >> 2); tl = v & 3; if (!dist) return (w == dn && i == n) ? 0 : -1; dist += 16384; }
        if (dist > w || len > dn - w) return -1;
        for (size_t k = 0; k < len; ++k, ++w) o[w] = o[w - dist];
        NEED(tl); if (tl > dn - w) return -1; memcpy(o + w, s + i, tl); i += tl; w += tl; state = (int)tl;
    }
#undef NEED
}

typedef struct ka { int kind; size_t n; size_t len; uint64_t hash; size_t cn; const char *corr; } ka;
static const ka K[] = {
    { 0, 6000, 1256, 0xe116da7037934737ull, 48, "\x58\x00\x25\x00\x23\x00\x07\x00\x02\x00\x07\x00\x02\x00\x15\x00\x4d\x00\x08\x00\x1d\x00\x0e\x00\x0a\x00\x2f\x00\x0f\x00\x16\x00\x12\x00\x09\x00\x10\x03\xf6\x07\x04\x00\x06\x00\x12\x00\x07\x00" },
    { 1, 20000, 3297, 0x01fe0e7388676a1cull, 3, "\xf4\x03\x00" },
    { 2, 9000, 6562, 0x6d6b6933b7c9e2ceull, 4, "\xfd\x0f\x01\x10" },
};

int main(void)
{
    lzo999 *w = lzo999_new();
    unsigned char *in = malloc(200000), *o = malloc(400000), *o2 = malloc(400000), *back = malloc(200000);
    fprintf(stderr, "lzo999\n");
    for (size_t k = 0; k < sizeof K / sizeof K[0]; ++k) {
        gen(K[k].kind, in, K[k].n);
        /* the oracle's stream, again, from the recorded corrections */
        size_t m = lzo999_build(w, in, K[k].n, (const unsigned char *)K[k].corr, K[k].cn, o, 400000);
        CHECK(m == K[k].len && fnv(o, m) == K[k].hash);
        if (m != K[k].len || fnv(o, m) != K[k].hash) fprintf(stderr, "  kind %d: %zu bytes %016llx\n", K[k].kind, m, (unsigned long long)fnv(o, m));
        /* and the corrections found for it are those */
        unsigned char *c; size_t cn;
        CHECK(lzo999_corrections(w, o, m, in, K[k].n, &c, &cn) == 0 && cn == K[k].cn && memcmp(c, K[k].corr, cn) == 0);
        free(c);
        /* its own stream (no corrections): none found, and it decodes */
        size_t m0 = lzo999_build(w, in, K[k].n, NULL, 0, o2, 400000);
        CHECK(m0 < 400000 && lzo999_corrections(w, o2, m0, in, K[k].n, &c, &cn) == 0 && cn == 0);
        free(c);
        CHECK(unlzo(o2, m0, back, K[k].n) == 0 && memcmp(back, in, K[k].n) == 0);
        CHECK(unlzo(o, m, back, K[k].n) == 0 && memcmp(back, in, K[k].n) == 0);
        /* damaged and cut corrections: refused or other bytes, never a crash, never past the room */
        for (int r = 0; r < 200; ++r) {
            unsigned char x[64];
            size_t xn = K[k].cn < 64 ? K[k].cn : 64;
            memcpy(x, K[k].corr, xn);
            if (xn && r % 2) x[rnd() % xn] ^= (unsigned char)(1 + rnd() % 255); else xn = xn ? rnd() % xn : 0;
            o2[1000] = 0xA5;
            size_t mm = lzo999_build(w, in, K[k].n, x, xn, o2, 1000);
            CHECK(mm == SIZE_MAX || mm > 1000 || o2[1000] == 0xA5);
        }
    }
    /* random corrections: whatever they make, the corrections found for it make it again */
    gen(1, in, 20000);
    int agree = 0, tried = 0;
    for (int r = 0; r < 60; ++r) {
        unsigned char x[16]; size_t xn = 0;
        x[xn++] = (unsigned char)(rnd() % 120); x[xn++] = 0;                         /* a literal somewhere */
        if (r % 2) { x[xn++] = (unsigned char)(rnd() % 40); x[xn++] = 2; x[xn++] = (unsigned char)(1 + rnd() % 60); }   /* a 3-byte match */
        size_t m = lzo999_build(w, in, 20000, x, xn, o, 400000);
        if (m == SIZE_MAX || m >= 400000) continue;
        ++tried;
        if (unlzo(o, m, back, 20000) != 0 || memcmp(back, in, 20000)) continue;   /* (a match the data does not have) */
        unsigned char *c; size_t cn;
        if (lzo999_corrections(w, o, m, in, 20000, &c, &cn) == 0) {
            size_t m2 = lzo999_build(w, in, 20000, c, cn, o2, 400000);
            CHECK(m2 == m && memcmp(o2, o, m) == 0);
            ++agree;
            free(c);
        }
    }
    CHECK(agree > 10);
    fprintf(stderr, "  random corrections: %d of %d streams found again\n", agree, tried);
    /* a stream not in the shape: a 3-byte match within 2,048 coded in 3 bytes (M3) where 2 do: refused */
    {
        static const unsigned char s[] = { 17 + 4, 'a', 'b', 'c', 'd', 32 | 1, (3 << 2) & 0xFF, 0, 0x11, 0, 0 };   /* "abcd" + M3 len 3 dist 4 */
        unsigned char d[] = { 'a', 'b', 'c', 'd', 'a', 'b', 'c' };
        unsigned char *c; size_t cn;
        CHECK(unlzo(s, sizeof s, back, 7) == 0 && memcmp(back, d, 7) == 0);
        CHECK(lzo999_corrections(w, s, sizeof s, d, 7, &c, &cn) == -1);
    }
    free(in); free(o); free(o2); free(back);
    lzo999_free(w);
    return PTEST_DONE();
}
